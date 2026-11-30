//! Multi-interface UDP egress socket pool and multiplexed [`UDPEgressConn`]
//! (`udp_egress.go`, `udp_egress_conn.go`, & `h_udp_egress.go` 1:1 port).

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use arc_swap::ArcSwapOption;
use parking_lot::{Condvar, Mutex};
use sing_tun_core::{
    default_interface_finder, default_logger, DefaultInterfaceMonitor, InterfaceFinder, IpPrefix,
    Logger, NetInterface,
};

use crate::dns::unmap_ip;
use crate::udp_nat::is_global_unicast_go;

/// Maximum UDP datagram receive buffer size (`65535`, `udp_egress.go:udpEgressBufferSize`).
pub const UDP_EGRESS_BUFFER_SIZE: usize = 65535;

const POOL_PACKET_CHAN_CAPACITY: usize = 128;
const CONN_PACKET_CHAN_CAPACITY: usize = 64;
const READER_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Pre-bind socket control callback (`udp_egress.go:Control`).
///
/// Receives `(network, bind_address, &UdpSocket)` right before the member socket is bound.
pub type SocketControlFunc =
    Arc<dyn Fn(&str, SocketAddr, &UdpSocket) -> io::Result<()> + Send + Sync>;

/// Options for constructing [`UDPEgress`] / [`UDPEgressPool`] (`udp_egress.go:UDPEgressPoolOptions`).
#[derive(Clone)]
pub struct UDPEgressOptions {
    pub logger: Arc<dyn Logger>,
    pub network: String,
    pub control: Option<SocketControlFunc>,
    pub interface_finder: Arc<dyn InterfaceFinder>,
    pub interface_monitor: Option<Arc<dyn DefaultInterfaceMonitor>>,
    pub is_exempt: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    /// When `true`, each interface member UDP socket binds to port `0` (an OS-assigned ephemeral
    /// port) rather than the pool's explicit `port` (`h_udp_egress.go`).
    pub ephemeral_ports: bool,
}

impl Default for UDPEgressOptions {
    fn default() -> Self {
        Self {
            logger: default_logger(),
            network: "udp".to_string(),
            control: None,
            interface_finder: default_interface_finder(),
            interface_monitor: None,
            is_exempt: None,
            ephemeral_ports: false,
        }
    }
}

impl std::fmt::Debug for UDPEgressOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UDPEgressOptions")
            .field("network", &self.network)
            .field("ephemeral_ports", &self.ephemeral_ports)
            .finish()
    }
}

/// Go-compatible type alias for [`UDPEgressOptions`].
pub type UDPEgressPoolOptions = UDPEgressOptions;

/// Interface + address prefix specification for a single egress member socket (`udp_egress.go:udpEgressSpec`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct UDPEgressSpec {
    pub interface_index: u32,
    pub interface_name: String,
    pub prefix: IpPrefix,
}

struct UdpEgressMember {
    prefix: IpPrefix,
    conn: Arc<UdpSocket>,
    stop: Arc<AtomicBool>,
    reader: Option<JoinHandle<()>>,
}

struct PoolChannelState {
    packets: VecDeque<(Vec<u8>, SocketAddr)>,
    closed: bool,
}

struct PoolChannel {
    state: Mutex<PoolChannelState>,
    cv: Condvar,
}

impl PoolChannel {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(PoolChannelState {
                packets: VecDeque::new(),
                closed: false,
            }),
            cv: Condvar::new(),
        })
    }

    fn push(&self, data: Vec<u8>, source: SocketAddr) {
        let mut guard = self.state.lock();
        if guard.closed {
            return;
        }
        if guard.packets.len() < POOL_PACKET_CHAN_CAPACITY {
            guard.packets.push_back((data, source));
            self.cv.notify_one();
        }
    }

    fn close(&self) {
        let mut guard = self.state.lock();
        guard.closed = true;
        guard.packets.clear();
        self.cv.notify_all();
    }
}

struct PoolAccessState {
    port: u16,
    anchor_interface_index: Option<u32>,
    channel: Option<Arc<PoolChannel>>,
    members: HashMap<UDPEgressSpec, UdpEgressMember>,
}

struct UDPEgressInner {
    logger: Arc<dyn Logger>,
    network: String,
    control: Option<SocketControlFunc>,
    interface_finder: Arc<dyn InterfaceFinder>,
    interface_monitor: Option<Arc<dyn DefaultInterfaceMonitor>>,
    is_exempt: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    ephemeral_ports: bool,
    access: Mutex<PoolAccessState>,
    fast_state: ArcSwapOption<Vec<(IpPrefix, Arc<UdpSocket>)>>,
}

impl UDPEgressInner {
    #[inline]
    fn member_port_for(&self, pool_port: u16) -> u16 {
        if self.ephemeral_ports {
            0
        } else {
            pool_port
        }
    }

    fn listen_member_with_port(
        &self,
        spec: &UDPEgressSpec,
        pool_port: u16,
    ) -> io::Result<UdpSocket> {
        let network = if spec.prefix.is_ipv4() {
            "udp4"
        } else {
            "udp6"
        };
        let bind_addr = SocketAddr::new(spec.prefix.addr(), self.member_port_for(pool_port));
        bind_member_socket(
            network,
            bind_addr,
            spec.interface_index,
            &spec.interface_name,
            self.control.as_ref(),
        )
    }

    fn rebuild_locked(&self, guard: &mut PoolAccessState) {
        if guard.port == 0 {
            return;
        }
        let Some(channel) = guard.channel.clone() else {
            return;
        };

        let mut desired_specs = HashSet::new();
        let exempt = self.is_exempt.as_ref().is_some_and(|f| f());
        if !exempt {
            if let Ok(interfaces) = self.interface_finder.interfaces() {
                for iface in interfaces {
                    if (iface.flags & NetInterface::FLAG_UP) == 0
                        || (iface.flags & NetInterface::FLAG_LOOPBACK) != 0
                        || (iface.flags & NetInterface::FLAG_POINT_TO_POINT) != 0
                        || (iface.flags & NetInterface::FLAG_BROADCAST) == 0
                        || guard.anchor_interface_index == Some(iface.index)
                    {
                        continue;
                    }
                    for prefix in iface.addresses {
                        if !is_global_unicast_go(prefix.addr()) {
                            continue;
                        }
                        if self.network == "udp4" && !prefix.is_ipv4() {
                            continue;
                        }
                        if self.network == "udp6" && prefix.is_ipv4() {
                            continue;
                        }
                        desired_specs.insert(UDPEgressSpec {
                            interface_index: iface.index,
                            interface_name: iface.name.clone(),
                            prefix,
                        });
                    }
                }
            }
        }

        let stale_specs: Vec<UDPEgressSpec> = guard
            .members
            .keys()
            .filter(|spec| !desired_specs.contains(*spec))
            .cloned()
            .collect();

        let mut stale_handles = Vec::new();
        for spec in stale_specs {
            if let Some(mut member) = guard.members.remove(&spec) {
                member.stop.store(true, Ordering::Release);
                if let Some(h) = member.reader.take() {
                    stale_handles.push(h);
                }
            }
        }

        let pool_port = guard.port;
        for spec in desired_specs {
            if guard.members.contains_key(&spec) {
                continue;
            }
            match self.listen_member_with_port(&spec, pool_port) {
                Ok(sock) => {
                    let _ = sock.set_read_timeout(Some(READER_POLL_INTERVAL));
                    let sock_arc = Arc::new(sock);
                    let stop = Arc::new(AtomicBool::new(false));
                    let reader_sock = Arc::clone(&sock_arc);
                    let reader_stop = Arc::clone(&stop);
                    let reader_chan = Arc::clone(&channel);
                    let reader = thread::Builder::new()
                        .name(format!("sing-tun-egress-{}", spec.interface_name))
                        .spawn(move || read_member_loop(reader_sock, reader_stop, reader_chan))
                        .ok();
                    guard.members.insert(
                        spec.clone(),
                        UdpEgressMember {
                            prefix: spec.prefix.masked(),
                            conn: sock_arc,
                            stop,
                            reader,
                        },
                    );
                }
                Err(err) => {
                    self.logger.warn(&format!(
                        "listen egress member on {} ({}): {err}",
                        spec.interface_name,
                        spec.prefix.addr()
                    ));
                }
            }
        }

        let mut snapshot: Vec<(IpPrefix, Arc<UdpSocket>)> = guard
            .members
            .values()
            .map(|m| (m.prefix, Arc::clone(&m.conn)))
            .collect();
        snapshot.sort_by_key(|b| std::cmp::Reverse(b.0.bits()));

        if snapshot.is_empty() {
            self.fast_state.store(None);
        } else {
            self.fast_state.store(Some(Arc::new(snapshot)));
        }

        let current_tid = thread::current().id();
        for h in stale_handles {
            if h.thread().id() != current_tid {
                let _ = h.join();
            }
        }
    }

    fn set_egress_port(&self, port: u16) -> bool {
        let mut stale_handles = Vec::new();
        let active = {
            let mut guard = self.access.lock();
            if guard.port == port {
                return self.fast_state.load().is_some();
            }
            if let Some(ch) = guard.channel.take() {
                ch.close();
            }
            guard.port = 0;
            self.fast_state.store(None);
            for (_, mut member) in guard.members.drain() {
                member.stop.store(true, Ordering::Release);
                if let Some(h) = member.reader.take() {
                    stale_handles.push(h);
                }
            }
            guard.anchor_interface_index = None;
            if port == 0 {
                false
            } else {
                guard.port = port;
                if let Some(monitor) = &self.interface_monitor {
                    if let Some(def_iface) = monitor.default_interface() {
                        guard.anchor_interface_index = Some(def_iface.index);
                    }
                }
                guard.channel = Some(PoolChannel::new());
                self.rebuild_locked(&mut guard);
                self.fast_state.load().is_some()
            }
        };

        let current_tid = thread::current().id();
        for h in stale_handles {
            if h.thread().id() != current_tid {
                let _ = h.join();
            }
        }
        active
    }
}

impl Drop for UDPEgressInner {
    fn drop(&mut self) {
        let _ = self.set_egress_port(0);
    }
}

fn read_member_loop(sock: Arc<UdpSocket>, stop: Arc<AtomicBool>, channel: Arc<PoolChannel>) {
    let mut buf = vec![0u8; UDP_EGRESS_BUFFER_SIZE];
    while !stop.load(Ordering::Acquire) {
        match sock.recv_from(&mut buf) {
            Ok((n, source)) => {
                let addr = SocketAddr::new(unmap_ip(source.ip()), source.port());
                channel.push(buf[..n].to_vec(), addr);
            }
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(_) => return,
        }
    }
}

/// Multi-interface UDP egress socket pool (`udp_egress.go:UDPEgressPool`).
#[derive(Clone)]
pub struct UDPEgress {
    inner: Arc<UDPEgressInner>,
}

/// Go-compatible type alias for [`UDPEgress`].
pub type UDPEgressPool = UDPEgress;

impl UDPEgress {
    /// Creates a new [`UDPEgress`] pool (`udp_egress.go:NewUDPEgressPool`).
    pub fn new(options: UDPEgressOptions) -> Self {
        Self {
            inner: Arc::new(UDPEgressInner {
                logger: options.logger,
                network: options.network,
                control: options.control,
                interface_finder: options.interface_finder,
                interface_monitor: options.interface_monitor,
                is_exempt: options.is_exempt,
                ephemeral_ports: options.ephemeral_ports,
                access: Mutex::new(PoolAccessState {
                    port: 0,
                    anchor_interface_index: None,
                    channel: None,
                    members: HashMap::new(),
                }),
                fast_state: ArcSwapOption::empty(),
            }),
        }
    }

    /// Returns the port each member socket binds to (`0` when `ephemeral_ports` is `true`,
    /// otherwise the pool's configured `port`, `h_udp_egress.go:memberPort`).
    pub fn member_port(&self) -> u16 {
        let port = self.inner.access.lock().port;
        self.inner.member_port_for(port)
    }

    /// Sets the pool's nominal port without rebuilding interface members (useful for unit tests
    /// mirroring `h_udp_egress_test.go`).
    pub fn set_port(&self, port: u16) {
        self.inner.access.lock().port = port;
    }

    /// Binds a single member `UdpSocket` for `spec` using `member_port()` (`udp_egress.go:listenMember`).
    pub fn listen_member(&self, spec: &UDPEgressSpec) -> io::Result<UdpSocket> {
        let port = self.inner.access.lock().port;
        self.inner.listen_member_with_port(spec, port)
    }

    /// Activates or tears down (`port == 0`) the egress pool (`udp_egress.go:SetEgressPort`).
    pub fn set_egress_port(&self, port: u16) -> bool {
        self.inner.set_egress_port(port)
    }

    /// Rebuilds the interface member sockets against the current `InterfaceFinder` state.
    pub fn rebuild(&self) {
        let mut guard = self.inner.access.lock();
        self.inner.rebuild_locked(&mut guard);
    }

    /// Looks up a member egress socket whose interface subnet contains `destination`
    /// (`udp_egress.go:LookupEgress`).
    pub fn lookup_egress(&self, destination: SocketAddr) -> Option<Arc<UdpSocket>> {
        let members = self.inner.fast_state.load_full()?;
        let addr = unmap_ip(destination.ip());
        for (prefix, conn) in members.iter() {
            if prefix.contains(addr) {
                return Some(Arc::clone(conn));
            }
        }
        None
    }

    /// Blocks until a datagram arrives on any member socket or the pool closes
    /// (`udp_egress.go:ReceiveEgress`).
    pub fn receive_egress(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let channel = self
            .inner
            .access
            .lock()
            .channel
            .clone()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "closed"))?;

        let mut guard = channel.state.lock();
        loop {
            if let Some((data, src)) = guard.packets.pop_front() {
                let copied = buffer.len().min(data.len());
                buffer[..copied].copy_from_slice(&data[..copied]);
                return Ok((copied, src));
            }
            if guard.closed {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
            }
            channel.cv.wait(&mut guard);
        }
    }

    /// Closes the pool and all member sockets (`udp_egress.go:Close`).
    pub fn close(&self) {
        let _ = self.inner.set_egress_port(0);
    }
}

// ============================================================================
// `UDPEgressConn` Multiplexing Anchor + Pool (`udp_egress_conn.go` 1:1)
// ============================================================================

enum ConnEvent {
    Packet(Vec<u8>, SocketAddr),
    Error(io::Error),
}

struct ConnQueueState {
    events: VecDeque<ConnEvent>,
    closed: bool,
    read_deadline: Option<Instant>,
}

/// Multiplexed UDP socket combining a primary `anchor` socket with a [`UDPEgress`] pool
/// (`udp_egress_conn.go:UDPEgressConn`).
pub struct UDPEgressConn {
    anchor: Arc<UdpSocket>,
    pool: UDPEgress,
    queue: Arc<(Mutex<ConnQueueState>, Condvar)>,
    stop: Arc<AtomicBool>,
    close_once: AtomicBool,
    readers: Mutex<Vec<JoinHandle<()>>>,
}

impl UDPEgressConn {
    /// Wraps `anchor` and `pool` into a multiplexed [`UDPEgressConn`] (`udp_egress_conn.go:NewUDPEgressConn`).
    pub fn new(anchor: UdpSocket, pool: UDPEgress) -> Self {
        let _ = anchor.set_read_timeout(Some(READER_POLL_INTERVAL));
        let anchor = Arc::new(anchor);
        let queue = Arc::new((
            Mutex::new(ConnQueueState {
                events: VecDeque::new(),
                closed: false,
                read_deadline: None,
            }),
            Condvar::new(),
        ));
        let stop = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::with_capacity(2);

        {
            let a = Arc::clone(&anchor);
            let q = Arc::clone(&queue);
            let s = Arc::clone(&stop);
            if let Ok(h) = thread::Builder::new()
                .name("sing-tun-egress-anchor".to_string())
                .spawn(move || Self::read_anchor_loop(a, q, s))
            {
                handles.push(h);
            }
        }
        {
            let p = pool.clone();
            let q = Arc::clone(&queue);
            let s = Arc::clone(&stop);
            if let Ok(h) = thread::Builder::new()
                .name("sing-tun-egress-pool".to_string())
                .spawn(move || Self::read_pool_loop(p, q, s))
            {
                handles.push(h);
            }
        }

        Self {
            anchor,
            pool,
            queue,
            stop,
            close_once: AtomicBool::new(false),
            readers: Mutex::new(handles),
        }
    }

    fn push_event(queue: &Arc<(Mutex<ConnQueueState>, Condvar)>, ev: ConnEvent) -> bool {
        let (lock, cv) = &**queue;
        let mut guard = lock.lock();
        if guard.closed {
            return false;
        }
        if guard.events.len() < CONN_PACKET_CHAN_CAPACITY {
            guard.events.push_back(ev);
            cv.notify_one();
        }
        true
    }

    fn read_anchor_loop(
        anchor: Arc<UdpSocket>,
        queue: Arc<(Mutex<ConnQueueState>, Condvar)>,
        stop: Arc<AtomicBool>,
    ) {
        let mut buf = vec![0u8; UDP_EGRESS_BUFFER_SIZE];
        while !stop.load(Ordering::Acquire) {
            match anchor.recv_from(&mut buf) {
                Ok((n, src)) => {
                    let addr = SocketAddr::new(unmap_ip(src.ip()), src.port());
                    if !Self::push_event(&queue, ConnEvent::Packet(buf[..n].to_vec(), addr)) {
                        return;
                    }
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(err) => {
                    if stop.load(Ordering::Acquire)
                        || matches!(
                            err.kind(),
                            io::ErrorKind::BrokenPipe | io::ErrorKind::NotConnected
                        )
                    {
                        return;
                    }
                    if !Self::push_event(&queue, ConnEvent::Error(err)) {
                        return;
                    }
                }
            }
        }
    }

    fn read_pool_loop(
        pool: UDPEgress,
        queue: Arc<(Mutex<ConnQueueState>, Condvar)>,
        stop: Arc<AtomicBool>,
    ) {
        let mut buf = vec![0u8; UDP_EGRESS_BUFFER_SIZE];
        while !stop.load(Ordering::Acquire) {
            match pool.receive_egress(&mut buf) {
                Ok((n, src)) => {
                    if !Self::push_event(&queue, ConnEvent::Packet(buf[..n].to_vec(), src)) {
                        return;
                    }
                }
                Err(_) => return,
            }
        }
    }

    /// Reads the next datagram arriving on either `anchor` or `pool` (`udp_egress_conn.go:ReadFromUDPAddrPort`).
    pub fn read_from(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let (lock, cv) = &*self.queue;
        let mut guard = lock.lock();
        loop {
            if let Some(dl) = guard.read_deadline {
                if Instant::now() >= dl {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "deadline exceeded"));
                }
            }
            if let Some(ev) = guard.events.pop_front() {
                return match ev {
                    ConnEvent::Packet(data, src) => {
                        let copied = buffer.len().min(data.len());
                        buffer[..copied].copy_from_slice(&data[..copied]);
                        Ok((copied, src))
                    }
                    ConnEvent::Error(err) => Err(err),
                };
            }
            if guard.closed {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
            }
            match guard.read_deadline {
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "deadline exceeded"));
                    }
                    let _ = cv.wait_for(&mut guard, dl - now);
                }
                None => {
                    cv.wait(&mut guard);
                }
            }
        }
    }

    /// Go-named alias for [`Self::read_from`].
    pub fn read_from_udp_addr_port(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.read_from(buffer)
    }

    /// Sends `buffer` to `destination` via a matching interface member socket or falls back to `anchor`
    /// (`udp_egress_conn.go:WriteToUDPAddrPort`).
    pub fn write_to(&self, buffer: &[u8], destination: SocketAddr) -> io::Result<usize> {
        if let Some(member) = self.pool.lookup_egress(destination) {
            return member.send_to(buffer, destination);
        }
        self.anchor.send_to(buffer, destination)
    }

    /// Go-named alias for [`Self::write_to`].
    pub fn write_to_udp_addr_port(
        &self,
        buffer: &[u8],
        destination: SocketAddr,
    ) -> io::Result<usize> {
        self.write_to(buffer, destination)
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.anchor.local_addr()
    }

    pub fn set_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        self.set_read_deadline(deadline)?;
        self.set_write_deadline(deadline)
    }

    pub fn set_read_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        let (lock, cv) = &*self.queue;
        let mut guard = lock.lock();
        guard.read_deadline = deadline;
        cv.notify_all();
        Ok(())
    }

    pub fn set_write_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        let timeout = match deadline {
            None => None,
            Some(dl) => {
                let now = Instant::now();
                Some(if dl > now {
                    dl - now
                } else {
                    Duration::from_nanos(1)
                })
            }
        };
        self.anchor.set_write_timeout(timeout)
    }

    /// Closes `anchor`, `pool`, and drains all reader threads (`udp_egress_conn.go:Close`).
    pub fn close(&self) -> io::Result<()> {
        if self
            .close_once
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(());
        }
        self.stop.store(true, Ordering::Release);
        {
            let (lock, cv) = &*self.queue;
            let mut guard = lock.lock();
            guard.closed = true;
            guard.events.clear();
            cv.notify_all();
        }
        self.pool.close();

        let handles = std::mem::take(&mut *self.readers.lock());
        let current_tid = thread::current().id();
        for h in handles {
            if h.thread().id() != current_tid {
                let _ = h.join();
            }
        }
        Ok(())
    }
}

impl Drop for UDPEgressConn {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

// ============================================================================
// Platform Socket Binding (`SO_REUSEADDR` + `IP_BOUND_IF` / `SO_BINDTODEVICE`)
// ============================================================================

#[cfg(unix)]
#[allow(unsafe_code)]
fn bind_member_socket(
    network: &str,
    bind_addr: SocketAddr,
    interface_index: u32,
    interface_name: &str,
    control: Option<&SocketControlFunc>,
) -> io::Result<UdpSocket> {
    use std::os::fd::{AsRawFd, FromRawFd};

    let domain = match bind_addr {
        SocketAddr::V4(_) => libc::AF_INET,
        SocketAddr::V6(_) => libc::AF_INET6,
    };

    // SAFETY: `libc::socket` returns a valid owned fd on `>= 0` or `-1` on error.
    let fd = unsafe { libc::socket(domain, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    // Wrap immediately in `UdpSocket` so RAII closes `fd` on any error path.
    // SAFETY: `fd` was freshly created by `libc::socket` and is uniquely owned here.
    let socket = unsafe { UdpSocket::from_raw_fd(fd) };

    // Set `FD_CLOEXEC`.
    // SAFETY: `socket.as_raw_fd()` is a valid open socket descriptor.
    unsafe {
        let flags = libc::fcntl(socket.as_raw_fd(), libc::F_GETFD);
        if flags >= 0 {
            let _ = libc::fcntl(socket.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        let enable: libc::c_int = 1;
        // SAFETY: `enable` is a valid `c_int` for `SO_REUSEADDR`.
        let rc = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                (&raw const enable).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }

        if interface_index > 0 {
            let idx = interface_index as libc::c_uint;
            let (level, optname) = match bind_addr {
                SocketAddr::V4(_) => (libc::IPPROTO_IP, libc::IP_BOUND_IF),
                SocketAddr::V6(_) => (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF),
            };
            // SAFETY: `idx` is a valid `c_uint` interface index for `IP_BOUND_IF` / `IPV6_BOUND_IF`.
            let rc = unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    level,
                    optname,
                    (&raw const idx).cast(),
                    std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let _ = interface_name;
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let _ = interface_index;
        if !interface_name.is_empty() {
            let bytes = interface_name.as_bytes();
            // SAFETY: `bytes.as_ptr()` is valid for `bytes.len()` bytes.
            let rc = unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_BINDTODEVICE,
                    bytes.as_ptr().cast(),
                    bytes.len() as libc::socklen_t,
                )
            };
            if rc != 0 {
                let err = io::Error::last_os_error();
                if !matches!(err.raw_os_error(), Some(libc::EPERM | libc::EACCES)) {
                    return Err(err);
                }
            }
        }
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        let _ = (interface_index, interface_name);
    }

    if let Some(ctrl) = control {
        ctrl(network, bind_addr, &socket)?;
    }

    match bind_addr {
        SocketAddr::V4(v4) => {
            // SAFETY: zero-initialized `sockaddr_in` is valid POD.
            let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            {
                sin.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
            }
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = v4.port().to_be();
            sin.sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
            // SAFETY: `sin` is properly initialized with exact `sizeof(sockaddr_in)`.
            let rc = unsafe {
                libc::bind(
                    socket.as_raw_fd(),
                    (&raw const sin).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        SocketAddr::V6(v6) => {
            // SAFETY: zero-initialized `sockaddr_in6` is valid POD.
            let mut sin6: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            {
                sin6.sin6_len = std::mem::size_of::<libc::sockaddr_in6>() as u8;
            }
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = v6.port().to_be();
            sin6.sin6_flowinfo = v6.flowinfo();
            sin6.sin6_addr.s6_addr = v6.ip().octets();
            sin6.sin6_scope_id = v6.scope_id();
            // SAFETY: `sin6` is properly initialized with exact `sizeof(sockaddr_in6)`.
            let rc = unsafe {
                libc::bind(
                    socket.as_raw_fd(),
                    (&raw const sin6).cast(),
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }

    Ok(socket)
}

#[cfg(not(unix))]
fn bind_member_socket(
    network: &str,
    bind_addr: SocketAddr,
    _interface_index: u32,
    _interface_name: &str,
    control: Option<&SocketControlFunc>,
) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind(bind_addr)?;
    if let Some(ctrl) = control {
        ctrl(network, bind_addr, &socket)?;
    }
    Ok(socket)
}
