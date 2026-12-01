//! Userspace UDP sockets (`GoUdpConn`) and NAT session packet connections (`GoUdpSessionConn`),
//! including receive byte budget accounting and `FlowTracker` lifecycle parity
//! (`stack_go_udp.go`, `stack_go_udp_socket.go` parity).

use std::any::Any;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::thread;
use std::time::{Duration, Instant};

use parking_lot::{Condvar, Mutex};
use sing_tun_core::{
    CancelToken, CloseHandlerFunc, FlowCloseReason, FlowHandle, FlowTracker, FlowVerdict, Handler,
    NATFiltering, NATMapping, PacketBuf, PacketWriter, Result, Socksaddr, TunError, UdpPacketConn,
};
use sing_tun_proto::header::{IPV4_MINIMUM_SIZE, UDP_MINIMUM_SIZE};

use crate::conn::{EngineCommand, EngineNotify};
use crate::packet::{
    build_icmp_error, encode_udp_packet, fragment_ipv4_packet, fragment_ipv6_packet, IcmpErrorKind,
};
use crate::profile::RECEIVE_CAPACITY_MAX;
use crate::ring::AtomicWaker;

/// Default per-socket UDP receive buffer budget (`SK_RMEM_MAX = 212992`).
pub const GO_UDP_RECEIVE_CAPACITY: usize = 212_992;

/// Minimum clamped UDP receive buffer budget (`SOCK_MIN_RCVBUF = 2304`).
pub const GO_UDP_RECEIVE_MINIMUM: usize = 2_304;

/// Per-datagram metadata and buffer struct memory cost (`goUDPDatagram.memoryCost` parity),
/// ensuring even 0-byte UDP datagrams consume receive budget.
const UDP_DATAGRAM_OVERHEAD: usize = 112;

/// Pluggable outbound L3 packet link interface so any link (`MemoryTun`, `DarwinTUN`,
/// `LinuxTUN`, `WinTun`, `GVisor` filter, or channel) connects directly to `GoEngine`.
pub trait PacketSink: Send + Sync {
    fn write_packet(&self, packet: &[u8]) -> Result<()>;

    fn write_packets(&self, packets: &[Vec<u8>]) -> Result<()> {
        for pkt in packets {
            self.write_packet(pkt)?;
        }
        Ok(())
    }

    fn mtu(&self) -> u32 {
        1500
    }

    fn tx_checksum_offload(&self) -> bool {
        false
    }

    fn as_any(&self) -> &dyn Any;
}

/// Sends a synthesized UDP packet through `sink`, fragmenting if `packet.len() > sink.mtu()`.
pub(crate) fn transmit_udp_datagram(
    sink: &dyn PacketSink,
    frag_ident: &AtomicU32,
    source: SocketAddr,
    destination: SocketAddr,
    payload: &[u8],
) -> Result<usize> {
    let max_payload = match source.ip() {
        IpAddr::V4(_) => 65535usize.saturating_sub(IPV4_MINIMUM_SIZE + UDP_MINIMUM_SIZE),
        IpAddr::V6(_) => 65535usize.saturating_sub(UDP_MINIMUM_SIZE),
    };
    if payload.len() > max_payload {
        return Err(TunError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("go: UDP payload too large: {}", payload.len()),
        )));
    }
    let ident = frag_ident.fetch_add(1, Ordering::Relaxed) as u16;
    let Some(pkt) = encode_udp_packet(source, destination, payload, ident) else {
        return Err(TunError::invalid("go: mismatched IP family for UDP packet"));
    };
    let pkt_len = pkt.len();
    let mtu = (sink.mtu() as usize).max(68);
    if pkt_len <= mtu {
        sink.write_packet(&pkt)?;
        return Ok(pkt_len);
    }
    let fragments = match source.ip() {
        IpAddr::V4(_) => fragment_ipv4_packet(&pkt, mtu),
        IpAddr::V6(_) => {
            let id32 = frag_ident.fetch_add(1, Ordering::Relaxed);
            fragment_ipv6_packet(&pkt, mtu, id32)
        }
    };
    if let Some(frags) = fragments {
        sink.write_packets(&frags)?;
    }
    Ok(pkt_len)
}

// ============================================================================
// GoUdpConn (`stack_go_udp_socket.go` parity)
// ============================================================================

struct QueuedUdpDatagram {
    payload: Vec<u8>,
    source: SocketAddr,
}

impl QueuedUdpDatagram {
    #[inline]
    fn memory_cost(&self) -> usize {
        self.payload.capacity().max(self.payload.len()) + UDP_DATAGRAM_OVERHEAD
    }
}

struct UdpSocketInner {
    queue: VecDeque<QueuedUdpDatagram>,
    queued_bytes: usize,
    receive_capacity: usize,
    pending_err: Option<io::Error>,
    closed: bool,
    read_deadline: Option<Instant>,
    write_deadline: Option<Instant>,
}

pub(crate) struct UdpSocketShared {
    pub local: SocketAddr,
    pub remote: Option<SocketAddr>,
    inner: Mutex<UdpSocketInner>,
    cv: Condvar,
    read_waker: AtomicWaker,
    sink: Arc<dyn PacketSink>,
    frag_ident: Arc<AtomicU32>,
    notifier: Arc<dyn EngineNotify>,
}

impl UdpSocketShared {
    pub fn new(
        local: SocketAddr,
        remote: Option<SocketAddr>,
        sink: Arc<dyn PacketSink>,
        frag_ident: Arc<AtomicU32>,
        notifier: Arc<dyn EngineNotify>,
    ) -> Arc<Self> {
        let cap = GO_UDP_RECEIVE_CAPACITY.min(RECEIVE_CAPACITY_MAX as usize);
        Arc::new(Self {
            local,
            remote,
            inner: Mutex::new(UdpSocketInner {
                queue: VecDeque::new(),
                queued_bytes: 0,
                receive_capacity: cap,
                pending_err: None,
                closed: false,
                read_deadline: None,
                write_deadline: None,
            }),
            cv: Condvar::new(),
            read_waker: AtomicWaker::new(),
            sink,
            frag_ident,
            notifier,
        })
    }

    pub fn enqueue_inbound(&self, source: SocketAddr, payload: &[u8]) -> bool {
        if let Some(expected_peer) = self.remote {
            if source != expected_peer {
                return false;
            }
        }
        let accepted = {
            let mut g = self.inner.lock();
            if g.closed || g.queued_bytes >= g.receive_capacity {
                false
            } else {
                let dgram = QueuedUdpDatagram {
                    payload: payload.to_vec(),
                    source,
                };
                g.queued_bytes += dgram.memory_cost();
                g.queue.push_back(dgram);
                true
            }
        };
        if accepted {
            self.read_waker.wake();
            self.cv.notify_one();
        }
        accepted
    }

    pub fn deliver_error(&self, err: io::Error) {
        self.inner.lock().pending_err = Some(err);
        self.read_waker.wake();
        self.cv.notify_one();
    }

    pub fn mark_closed(&self) {
        {
            let mut g = self.inner.lock();
            g.closed = true;
            g.queue.clear();
            g.queued_bytes = 0;
        }
        self.read_waker.wake();
        self.cv.notify_all();
    }

    fn wait_datagram(&self) -> io::Result<(Vec<u8>, SocketAddr)> {
        loop {
            let mut g = self.inner.lock();
            if let Some(err) = g.pending_err.take() {
                return Err(err);
            }
            if let Some(dgram) = g.queue.pop_front() {
                let cost = dgram.memory_cost();
                g.queued_bytes = g.queued_bytes.saturating_sub(cost);
                return Ok((dgram.payload, dgram.source));
            }
            if g.closed {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
            }
            if let Some(dl) = g.read_deadline {
                if Instant::now() >= dl {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "read deadline exceeded",
                    ));
                }
                let res = self.cv.wait_until(&mut g, dl);
                if res.timed_out() && g.queue.is_empty() && g.pending_err.is_none() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "read deadline exceeded",
                    ));
                }
            } else {
                self.cv.wait(&mut g);
            }
        }
    }

    fn try_datagram(&self) -> io::Result<Option<(Vec<u8>, SocketAddr)>> {
        let mut g = self.inner.lock();
        if let Some(err) = g.pending_err.take() {
            return Err(err);
        }
        if let Some(dgram) = g.queue.pop_front() {
            let cost = dgram.memory_cost();
            g.queued_bytes = g.queued_bytes.saturating_sub(cost);
            return Ok(Some((dgram.payload, dgram.source)));
        }
        if g.closed {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
        }
        Ok(None)
    }
}

/// Userspace UDP socket bound inside `GoStack` (`GoUDPConn` parity).
#[derive(Clone)]
pub struct GoUdpConn {
    shared: Arc<UdpSocketShared>,
}

impl GoUdpConn {
    pub(crate) fn new(shared: Arc<UdpSocketShared>) -> Self {
        Self { shared }
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.shared.local
    }

    pub fn remote_addr(&self) -> Option<SocketAddr> {
        self.shared.remote
    }

    pub fn set_read_buffer(&self, size: usize) -> io::Result<()> {
        let clamped = size.clamp(GO_UDP_RECEIVE_MINIMUM, RECEIVE_CAPACITY_MAX as usize);
        self.shared.inner.lock().receive_capacity = clamped;
        Ok(())
    }

    pub fn set_write_buffer(&self, _size: usize) -> io::Result<()> {
        Ok(())
    }

    pub fn set_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        self.set_read_deadline(deadline)?;
        self.set_write_deadline(deadline)
    }

    pub fn set_read_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        self.shared.inner.lock().read_deadline = deadline;
        self.shared.cv.notify_all();
        Ok(())
    }

    pub fn set_write_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        self.shared.inner.lock().write_deadline = deadline;
        Ok(())
    }

    pub fn wait_read_packet(&self) -> Result<(PacketBuf, Socksaddr)> {
        let (payload, source) = self.shared.wait_datagram()?;
        Ok((PacketBuf::from_vec(payload), Socksaddr::Ip(source)))
    }

    pub fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let (payload, source) = self.shared.wait_datagram()?;
        let n = buf.len().min(payload.len());
        buf[..n].copy_from_slice(&payload[..n]);
        Ok((n, source))
    }

    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let (n, _) = self.recv_from(buf)?;
        Ok(n)
    }

    pub fn send_to(&self, payload: &[u8], destination: SocketAddr) -> io::Result<usize> {
        {
            let g = self.shared.inner.lock();
            if g.closed {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
            }
            if let Some(dl) = g.write_deadline {
                if Instant::now() >= dl {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "write deadline exceeded",
                    ));
                }
            }
        }
        if destination.port() == 0 || destination.ip().is_ipv4() != self.shared.local.ip().is_ipv4()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("go: invalid UDP destination {destination}"),
            ));
        }
        transmit_udp_datagram(
            self.shared.sink.as_ref(),
            &self.shared.frag_ident,
            self.shared.local,
            destination,
            payload,
        )?;
        Ok(payload.len())
    }

    pub fn write(&self, payload: &[u8]) -> io::Result<usize> {
        let Some(remote) = self.shared.remote else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "go: UDP socket not connected",
            ));
        };
        self.send_to(payload, remote)
    }

    pub fn close(&self) -> io::Result<()> {
        let was_open = {
            let g = self.shared.inner.lock();
            !g.closed
        };
        if was_open {
            self.shared.mark_closed();
            self.shared
                .notifier
                .post_command(EngineCommand::UdpSocketClose(self.shared.local));
        }
        Ok(())
    }
}

impl PacketWriter for GoUdpConn {
    fn write_packet(&self, payload: &[u8], destination: &Socksaddr) -> Result<()> {
        let Some(dst) = destination.socket_addr() else {
            return Err(TunError::invalid(
                "go: UDP destination must be an IP literal",
            ));
        };
        self.send_to(payload, dst)?;
        Ok(())
    }
}

impl UdpPacketConn for GoUdpConn {
    fn read_packet(&self) -> Result<(Vec<u8>, Socksaddr)> {
        let (payload, src) = self.shared.wait_datagram()?;
        Ok((payload, Socksaddr::Ip(src)))
    }

    fn try_read_packet(&self) -> Result<Option<(Vec<u8>, Socksaddr)>> {
        let opt = self.shared.try_datagram()?;
        Ok(opt.map(|(p, s)| (p, Socksaddr::Ip(s))))
    }

    fn local_addr(&self) -> SocketAddr {
        self.shared.local
    }

    fn set_read_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        GoUdpConn::set_read_deadline(self, deadline)
    }

    fn close_conn(&self) -> io::Result<()> {
        self.close()
    }

    fn supports_async_poll(&self) -> bool {
        true
    }

    fn poll_read_packet(&self, cx: &mut Context<'_>) -> Poll<Result<(Vec<u8>, Socksaddr)>> {
        match self.shared.try_datagram() {
            Ok(Some((p, s))) => return Poll::Ready(Ok((p, Socksaddr::Ip(s)))),
            Ok(None) => {}
            Err(e) => return Poll::Ready(Err(TunError::Io(e))),
        }
        self.shared.read_waker.register(cx.waker());
        match self.shared.try_datagram() {
            Ok(Some((p, s))) => Poll::Ready(Ok((p, Socksaddr::Ip(s)))),
            Ok(None) => Poll::Pending,
            Err(e) => Poll::Ready(Err(TunError::Io(e))),
        }
    }
}

// ============================================================================
// GoUdpSessionConn & UdpSessionManager (`stack_go_udp.go` + `udp_nat.go` parity)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct UdpSessionKey {
    pub source: SocketAddr,
    pub destination_ip: Option<IpAddr>,
    pub destination_port: u16,
}

impl UdpSessionKey {
    pub fn compute(mapping: NATMapping, source: SocketAddr, destination: SocketAddr) -> Self {
        match mapping {
            NATMapping::EndpointIndependent => Self {
                source,
                destination_ip: None,
                destination_port: 0,
            },
            NATMapping::AddressDependent => Self {
                source,
                destination_ip: Some(destination.ip()),
                destination_port: 0,
            },
            NATMapping::AddressAndPortDependent => Self {
                source,
                destination_ip: Some(destination.ip()),
                destination_port: destination.port(),
            },
        }
    }
}

struct SessionInner {
    queue: VecDeque<(Vec<u8>, Socksaddr)>,
    read_deadline: Option<Instant>,
    last_active: Instant,
    timeout: Duration,
    closed: bool,
    allowed_ips: HashSet<IpAddr>,
    allowed_endpoints: HashSet<SocketAddr>,
    snapshot: Option<Vec<u8>>,
}

/// Bidirectional UDP NAT session delivered to [`Handler::new_packet_connection_ex`].
pub struct GoUdpSessionConn {
    key: UdpSessionKey,
    client_source: SocketAddr,
    filtering: NATFiltering,
    inner: Mutex<SessionInner>,
    cv: Condvar,
    read_waker: AtomicWaker,
    sink: Arc<dyn PacketSink>,
    frag_ident: Arc<AtomicU32>,
    tracker: Mutex<Option<Arc<dyn FlowTracker>>>,
    tracker_closed: AtomicBool,
}

impl GoUdpSessionConn {
    fn new(
        key: UdpSessionKey,
        client_source: SocketAddr,
        filtering: NATFiltering,
        timeout: Duration,
        first_packet: &[u8],
        sink: Arc<dyn PacketSink>,
        frag_ident: Arc<AtomicU32>,
    ) -> Arc<Self> {
        Arc::new(Self {
            key,
            client_source,
            filtering,
            inner: Mutex::new(SessionInner {
                queue: VecDeque::with_capacity(64),
                read_deadline: None,
                last_active: Instant::now(),
                timeout,
                closed: false,
                allowed_ips: HashSet::new(),
                allowed_endpoints: HashSet::new(),
                snapshot: Some(first_packet.to_vec()),
            }),
            cv: Condvar::new(),
            read_waker: AtomicWaker::new(),
            sink,
            frag_ident,
            tracker: Mutex::new(None),
            tracker_closed: AtomicBool::new(false),
        })
    }

    pub fn is_closed(&self) -> bool {
        self.inner.lock().closed
    }

    pub fn is_expired(&self, now: Instant) -> bool {
        let g = self.inner.lock();
        g.closed || now.saturating_duration_since(g.last_active) > g.timeout
    }

    pub fn set_timeout(&self, timeout: Duration) {
        if !timeout.is_zero() {
            self.inner.lock().timeout = timeout;
        }
    }

    pub fn set_tracker(&self, tracker: Arc<dyn FlowTracker>) {
        *self.tracker.lock() = Some(tracker);
    }

    pub fn handshake_success(&self) -> io::Result<()> {
        self.inner.lock().snapshot = None;
        Ok(())
    }

    pub fn handshake_failure(&self) -> io::Result<()> {
        let snap = self.inner.lock().snapshot.take();
        let Some(pkt) = snap else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "snapshot already consumed",
            ));
        };
        if let Some(icmp) = build_icmp_error(&pkt, IcmpErrorKind::NoRoute) {
            let _ = self.sink.write_packet(&icmp);
        }
        Ok(())
    }

    pub(crate) fn record_outbound_destination(
        &self,
        dst: SocketAddr,
        payload: &[u8],
        pkt_len: usize,
    ) {
        if let Some(tracker) = self.tracker.lock().clone() {
            tracker.count_forward(pkt_len);
        }
        let wake = {
            let mut g = self.inner.lock();
            if g.closed {
                return;
            }
            g.last_active = Instant::now();
            match self.filtering {
                NATFiltering::EndpointIndependent => {}
                NATFiltering::AddressDependent => {
                    g.allowed_ips.insert(dst.ip());
                }
                NATFiltering::AddressAndPortDependent => {
                    g.allowed_endpoints.insert(dst);
                }
            }
            if g.queue.len() < 256 {
                g.queue.push_back((payload.to_vec(), Socksaddr::Ip(dst)));
                true
            } else {
                false
            }
        };
        if wake {
            self.read_waker.wake();
            self.cv.notify_one();
        }
    }

    pub(crate) fn notify_tracker_close_reason(&self, reason: FlowCloseReason) {
        let Some(tracker) = self.tracker.lock().clone() else {
            return;
        };
        if self
            .tracker_closed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            tracker.close_flow(reason);
        }
    }

    pub(crate) fn notify_tracker_close(&self, err: Option<&TunError>) {
        let reason = match err {
            None | Some(TunError::Closed) => FlowCloseReason::Finished,
            Some(TunError::Io(io_err)) => match io_err.kind() {
                io::ErrorKind::TimedOut => FlowCloseReason::Timeout,
                io::ErrorKind::BrokenPipe | io::ErrorKind::Interrupted => FlowCloseReason::Finished,
                _ => FlowCloseReason::Reset,
            },
            Some(_) => FlowCloseReason::Reset,
        };
        self.notify_tracker_close_reason(reason);
    }

    pub(crate) fn close_internal(&self, reason: FlowCloseReason) {
        let changed = {
            let mut g = self.inner.lock();
            if g.closed {
                false
            } else {
                g.closed = true;
                g.queue.clear();
                true
            }
        };
        if changed {
            self.read_waker.wake();
            self.cv.notify_all();
        }
        self.notify_tracker_close_reason(reason);
    }
}

impl FlowHandle for GoUdpSessionConn {
    fn close_flow(&self) {
        self.close_internal(FlowCloseReason::Finished);
    }
}

impl PacketWriter for GoUdpSessionConn {
    fn write_packet(&self, payload: &[u8], destination: &Socksaddr) -> Result<()> {
        let Some(src_peer) = destination.socket_addr() else {
            return Err(TunError::invalid("go: invalid UDP reply source"));
        };
        {
            let mut g = self.inner.lock();
            if g.closed {
                return Err(TunError::Closed);
            }
            match self.filtering {
                NATFiltering::EndpointIndependent => {}
                NATFiltering::AddressDependent => {
                    if !g.allowed_ips.contains(&src_peer.ip()) {
                        return Ok(());
                    }
                }
                NATFiltering::AddressAndPortDependent => {
                    if !g.allowed_endpoints.contains(&src_peer) {
                        return Ok(());
                    }
                }
            }
            g.last_active = Instant::now();
        }
        let pkt_len = transmit_udp_datagram(
            self.sink.as_ref(),
            &self.frag_ident,
            src_peer,
            self.client_source,
            payload,
        )?;
        if let Some(tracker) = self.tracker.lock().clone() {
            tracker.count_reverse(pkt_len);
        }
        Ok(())
    }
}

impl UdpPacketConn for GoUdpSessionConn {
    fn read_packet(&self) -> Result<(Vec<u8>, Socksaddr)> {
        loop {
            let mut g = self.inner.lock();
            if let Some(item) = g.queue.pop_front() {
                return Ok(item);
            }
            if g.closed {
                return Err(TunError::Closed);
            }
            if let Some(dl) = g.read_deadline {
                if Instant::now() >= dl {
                    return Err(TunError::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "read deadline exceeded",
                    )));
                }
                let res = self.cv.wait_until(&mut g, dl);
                if res.timed_out() && g.queue.is_empty() {
                    return Err(TunError::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "read deadline exceeded",
                    )));
                }
            } else {
                self.cv.wait(&mut g);
            }
        }
    }

    fn try_read_packet(&self) -> Result<Option<(Vec<u8>, Socksaddr)>> {
        let mut g = self.inner.lock();
        if let Some(item) = g.queue.pop_front() {
            return Ok(Some(item));
        }
        if g.closed {
            return Err(TunError::Closed);
        }
        Ok(None)
    }

    fn local_addr(&self) -> SocketAddr {
        self.client_source
    }

    fn set_read_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        self.inner.lock().read_deadline = deadline;
        self.read_waker.wake();
        self.cv.notify_all();
        Ok(())
    }

    fn close_conn(&self) -> io::Result<()> {
        let mut g = self.inner.lock();
        if !g.closed {
            g.closed = true;
            g.queue.clear();
            drop(g);
            self.read_waker.wake();
            self.cv.notify_all();
        }
        Ok(())
    }

    fn supports_async_poll(&self) -> bool {
        true
    }

    fn poll_read_packet(&self, cx: &mut Context<'_>) -> Poll<Result<(Vec<u8>, Socksaddr)>> {
        match self.try_read_packet() {
            Ok(Some(item)) => return Poll::Ready(Ok(item)),
            Ok(None) => {}
            Err(e) => return Poll::Ready(Err(e)),
        }
        self.read_waker.register(cx.waker());
        match self.try_read_packet() {
            Ok(Some(item)) => Poll::Ready(Ok(item)),
            Ok(None) => Poll::Pending,
            Err(e) => Poll::Ready(Err(e)),
        }
    }
}

/// Stateless DNS reply writer passed to [`Handler::new_dns_packet`].
pub struct DnsReplyWriter {
    client_source: SocketAddr,
    dns_server: SocketAddr,
    sink: Arc<dyn PacketSink>,
    frag_ident: Arc<AtomicU32>,
}

impl DnsReplyWriter {
    pub fn new(
        client_source: SocketAddr,
        dns_server: SocketAddr,
        sink: Arc<dyn PacketSink>,
        frag_ident: Arc<AtomicU32>,
    ) -> Arc<Self> {
        Arc::new(Self {
            client_source,
            dns_server,
            sink,
            frag_ident,
        })
    }
}

impl PacketWriter for DnsReplyWriter {
    fn write_packet(&self, payload: &[u8], destination: &Socksaddr) -> Result<()> {
        let target_client = destination.socket_addr().unwrap_or(self.client_source);
        transmit_udp_datagram(
            self.sink.as_ref(),
            &self.frag_ident,
            self.dns_server,
            target_client,
            payload,
        )?;
        Ok(())
    }
}

/// Manages active userspace UDP NAT sessions (`UDPNat` parity).
pub(crate) struct UdpSessionManager {
    sessions: HashMap<UdpSessionKey, Arc<GoUdpSessionConn>>,
    mapping: NATMapping,
    filtering: NATFiltering,
    default_timeout: Duration,
    max_sessions: usize,
}

impl UdpSessionManager {
    pub fn new(
        mapping: NATMapping,
        filtering: NATFiltering,
        timeout: Duration,
        max_sessions: usize,
    ) -> Self {
        Self {
            sessions: HashMap::new(),
            mapping,
            filtering,
            default_timeout: if timeout.is_zero() {
                Duration::from_secs(300)
            } else {
                timeout
            },
            max_sessions: max_sessions.max(64),
        }
    }

    pub fn sweep_expired(&mut self, now: Instant) {
        self.sessions.retain(|_, session| {
            if session.is_expired(now) {
                session.close_internal(FlowCloseReason::Timeout);
                false
            } else {
                true
            }
        });
    }

    pub fn purge_all(&mut self) {
        for (_, session) in self.sessions.drain() {
            session.close_internal(FlowCloseReason::Finished);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn dispatch(
        &mut self,
        ctx: &CancelToken,
        handler: &Arc<dyn Handler>,
        sink: &Arc<dyn PacketSink>,
        frag_ident: &Arc<AtomicU32>,
        raw_packet: &[u8],
        source: SocketAddr,
        destination: SocketAddr,
        payload: &[u8],
        verdict: &FlowVerdict,
    ) {
        let key = UdpSessionKey::compute(self.mapping, source, destination);
        if let Some(existing) = self.sessions.get(&key) {
            if !existing.is_closed() {
                existing.record_outbound_destination(destination, payload, raw_packet.len());
                return;
            }
            self.sessions.remove(&key);
        }

        if self.sessions.len() >= self.max_sessions {
            self.sweep_expired(Instant::now());
            if self.sessions.len() >= self.max_sessions {
                if let Some(evict_key) = self.sessions.keys().next().copied() {
                    if let Some(evicted) = self.sessions.remove(&evict_key) {
                        evicted.close_internal(FlowCloseReason::Timeout);
                    }
                }
            }
        }

        let timeout = verdict.udp_timeout.unwrap_or(self.default_timeout);
        let session = GoUdpSessionConn::new(
            key,
            source,
            self.filtering,
            timeout,
            raw_packet,
            Arc::clone(sink),
            Arc::clone(frag_ident),
        );

        // CRITICAL (`TestGoUDPSessionImmediateClose` parity):
        // Attach the FlowTracker BEFORE spawning `new_packet_connection_ex` so an immediate
        // `conn.close_conn()` + `on_close(None)` inside the handler never races ahead of
        // `tracker.attach_flow(...)`!
        if let Some(factory) = &verdict.new_tracker {
            let tracker = factory();
            session.set_tracker(Arc::clone(&tracker));
            tracker.attach_flow(Arc::clone(&session) as Arc<dyn FlowHandle>);
        }

        if session.is_closed() {
            session.notify_tracker_close(Some(&TunError::Closed));
            return;
        }

        session.record_outbound_destination(destination, payload, raw_packet.len());
        self.sessions.insert(key, Arc::clone(&session));

        let handler_clone = Arc::clone(handler);
        let ctx_clone = ctx.clone();
        let session_for_handler: Arc<dyn UdpPacketConn> =
            Arc::clone(&session) as Arc<dyn UdpPacketConn>;
        let session_for_close = Arc::clone(&session);

        let _ = session.key;
        let on_close: CloseHandlerFunc = Box::new(move |err| {
            session_for_close.notify_tracker_close(err.as_ref());
        });
        if handler_clone.is_async_dispatch() {
            handler_clone.new_packet_connection_ex(
                ctx_clone,
                session_for_handler,
                Socksaddr::Ip(source),
                Socksaddr::Ip(destination),
                Some(on_close),
            );
        } else {
            thread::spawn(move || {
                handler_clone.new_packet_connection_ex(
                    ctx_clone,
                    session_for_handler,
                    Socksaddr::Ip(source),
                    Socksaddr::Ip(destination),
                    Some(on_close),
                );
            });
        }
    }
}
