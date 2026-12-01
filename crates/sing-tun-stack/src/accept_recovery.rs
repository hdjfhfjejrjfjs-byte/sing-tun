//! Resilient System-stack TCP accept loop (`h_stack_system_accept.go` parity).
//!
//! Backs off exponentially on temporary OS resource errors (`EMFILE`, `ENFILE`, `ENOBUFS`,
//! `ENOMEM`, `ECONNABORTED`), recreates a dead `TcpListener` on the same bind IP while
//! atomically updating [`TcpNat`]'s target port, and exits quietly when the stack is closing.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use futures_io::{AsyncRead, AsyncWrite};
use parking_lot::Mutex;
use sing_tun_core::{
    default_logger, CancelToken, Handler, Logger, Result, Socksaddr, TcpStreamConn, TunError,
};
use sing_tun_proto::header::TcpFlags;

use crate::system_nat::TcpNat;

/// Wrapper adapting `std::net::TcpStream` to [`TcpStreamConn`].
pub struct StdTcpStreamConn {
    stream: Option<TcpStream>,
    local: SocketAddr,
    remote: SocketAddr,
}

impl StdTcpStreamConn {
    pub fn new(stream: TcpStream) -> io::Result<Self> {
        let _ = stream.set_nodelay(true);
        let local = stream.local_addr()?;
        let remote = stream.peer_addr()?;
        Ok(Self {
            stream: Some(stream),
            local,
            remote,
        })
    }

    #[inline]
    fn stream_ref(&self) -> io::Result<&TcpStream> {
        self.stream
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "tcp stream already taken"))
    }
}

impl Unpin for StdTcpStreamConn {}

impl Read for StdTcpStreamConn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream_ref()?.read(buf)
    }
}

impl Write for StdTcpStreamConn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream_ref()?.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream_ref()?.flush()
    }
}

impl AsyncRead for StdTcpStreamConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(self.read(buf))
    }
}

impl AsyncWrite for StdTcpStreamConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(self.write(buf))
    }

    fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.flush())
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.close_conn())
    }
}

impl TcpStreamConn for StdTcpStreamConn {
    fn local_addr(&self) -> SocketAddr {
        self.local
    }

    fn remote_addr(&self) -> SocketAddr {
        self.remote
    }

    fn set_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        self.set_read_deadline(deadline)?;
        self.set_write_deadline(deadline)
    }

    fn set_read_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        let timeout = deadline.map(|dl| {
            dl.saturating_duration_since(Instant::now())
                .max(Duration::from_nanos(1))
        });
        self.stream_ref()?.set_read_timeout(timeout)
    }

    fn set_write_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        let timeout = deadline.map(|dl| {
            dl.saturating_duration_since(Instant::now())
                .max(Duration::from_nanos(1))
        });
        self.stream_ref()?.set_write_timeout(timeout)
    }

    fn set_no_delay(&self, no_delay: bool) -> io::Result<()> {
        self.stream_ref()?.set_nodelay(no_delay)
    }

    fn close_read(&self) -> io::Result<()> {
        self.stream_ref()?.shutdown(Shutdown::Read)
    }

    fn close_write(&self) -> io::Result<()> {
        self.stream_ref()?.shutdown(Shutdown::Write)
    }

    fn close_conn(&self) -> io::Result<()> {
        self.stream_ref()?.shutdown(Shutdown::Both)
    }

    fn take_std_tcp_stream(&mut self) -> Option<io::Result<TcpStream>> {
        self.stream.take().map(Ok)
    }
}

/// Reports whether an `accept()` error is transient (`temporaryAcceptError` parity in
/// `h_stack_system_accept.go`).
pub fn temporary_accept_error(err: &io::Error) -> bool {
    if let Some(errno) = err.raw_os_error() {
        #[allow(unreachable_patterns)]
        if matches!(
            errno,
            libc::EMFILE
                | libc::ENFILE
                | libc::ENOBUFS
                | libc::ENOMEM
                | libc::ECONNABORTED
                | libc::EINTR
                | libc::EAGAIN
                | libc::EWOULDBLOCK
        ) {
            return true;
        }
    }
    matches!(
        err.kind(),
        io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::OutOfMemory
            | io::ErrorKind::WouldBlock
    )
}

fn retryable_listen_error(err: &io::Error) -> bool {
    if let Some(errno) = err.raw_os_error() {
        if matches!(
            errno,
            libc::EADDRINUSE | libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM
        ) {
            return true;
        }
    }
    matches!(
        err.kind(),
        io::ErrorKind::AddrInUse | io::ErrorKind::OutOfMemory | io::ErrorKind::Interrupted
    )
}

#[cfg(unix)]
struct WakePipe {
    read_fd: i32,
    write_fd: i32,
}

#[cfg(unix)]
impl WakePipe {
    fn new() -> io::Result<Self> {
        let mut fds = [0i32; 2];
        // SAFETY: `fds` is a valid 2-element array for POSIX `pipe()`.
        let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        for &fd in &fds {
            // SAFETY: `fd` was just returned by `pipe()`.
            unsafe {
                let flags = libc::fcntl(fd, libc::F_GETFL);
                if flags >= 0 {
                    let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
                }
                let fd_flags = libc::fcntl(fd, libc::F_GETFD);
                if fd_flags >= 0 {
                    let _ = libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC);
                }
            }
        }
        Ok(Self {
            read_fd: fds[0],
            write_fd: fds[1],
        })
    }

    fn wake(&self) {
        let b = [1u8; 1];
        // SAFETY: `write_fd` is valid and non-blocking for the lifetime of `WakePipe`.
        unsafe {
            let _ = libc::write(self.write_fd, b.as_ptr().cast::<libc::c_void>(), 1);
        }
    }

    fn drain(&self) {
        let mut buf = [0u8; 32];
        loop {
            // SAFETY: `read_fd` is valid and non-blocking.
            let n =
                unsafe { libc::read(self.read_fd, buf.as_mut_ptr().cast::<libc::c_void>(), 32) };
            if n <= 0 {
                break;
            }
        }
    }
}

#[cfg(unix)]
impl Drop for WakePipe {
    fn drop(&mut self) {
        // SAFETY: Both descriptors are owned exclusively by `WakePipe`.
        unsafe {
            let _ = libc::close(self.read_fd);
            let _ = libc::close(self.write_fd);
        }
    }
}

struct ListenerInstance {
    port: u16,
    listener: Mutex<Option<TcpListener>>,
    dead_flag: AtomicBool,
    injected_errors: Mutex<VecDeque<io::Error>>,
    #[cfg(unix)]
    wake_pipe: WakePipe,
}

impl ListenerInstance {
    fn new(listener: TcpListener, port: u16) -> io::Result<Arc<Self>> {
        listener.set_nonblocking(true)?;
        Ok(Arc::new(Self {
            port,
            listener: Mutex::new(Some(listener)),
            dead_flag: AtomicBool::new(false),
            injected_errors: Mutex::new(VecDeque::new()),
            #[cfg(unix)]
            wake_pipe: WakePipe::new()?,
        }))
    }

    /// Closes the underlying `TcpListener` socket and wakes any blocked `accept_one` call.
    fn close_socket(&self) {
        self.dead_flag.store(true, Ordering::Release);
        let _ = self.listener.lock().take();
        #[cfg(unix)]
        self.wake_pipe.wake();
    }

    fn inject_error(&self, err: io::Error) {
        self.injected_errors.lock().push_back(err);
        #[cfg(unix)]
        self.wake_pipe.wake();
    }

    fn accept_one(
        &self,
        ctx: &CancelToken,
        closing: &AtomicBool,
    ) -> io::Result<(TcpStream, SocketAddr)> {
        loop {
            if closing.load(Ordering::Acquire) || ctx.is_cancelled() {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "stack closed"));
            }
            if let Some(injected) = self.injected_errors.lock().pop_front() {
                return Err(injected);
            }
            if self.dead_flag.load(Ordering::Acquire) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "listener closed"));
            }

            #[cfg(unix)]
            let listen_fd = {
                use std::os::fd::AsRawFd;
                let guard = self.listener.lock();
                let Some(l) = guard.as_ref() else {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "listener closed"));
                };
                match l.accept() {
                    Ok((stream, peer)) => {
                        let _ = stream.set_nonblocking(false);
                        return Ok((stream, peer));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => l.as_raw_fd(),
                    Err(e) => return Err(e),
                }
            };

            #[cfg(unix)]
            {
                let mut fds = [
                    libc::pollfd {
                        fd: listen_fd,
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: self.wake_pipe.read_fd,
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                // SAFETY: `fds` has 2 valid `pollfd` entries; 100ms timeout also observes `ctx` cancellation.
                let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, 100) };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() != io::ErrorKind::Interrupted {
                        return Err(err);
                    }
                }
                if (fds[1].revents & libc::POLLIN) != 0 {
                    self.wake_pipe.drain();
                }
            }

            #[cfg(not(unix))]
            {
                {
                    let guard = self.listener.lock();
                    let Some(l) = guard.as_ref() else {
                        return Err(io::Error::new(io::ErrorKind::BrokenPipe, "listener closed"));
                    };
                    match l.accept() {
                        Ok((stream, peer)) => {
                            let _ = stream.set_nonblocking(false);
                            return Ok((stream, peer));
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(e) => return Err(e),
                    }
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

/// Configuration for [`SystemTcpAcceptor`].
pub struct SystemTcpAcceptorOptions {
    pub context: CancelToken,
    pub inet4_address: Option<Ipv4Addr>,
    pub inet6_address: Option<Ipv6Addr>,
    pub tcp_nat4: Option<Arc<TcpNat>>,
    pub tcp_nat6: Option<Arc<TcpNat>>,
    pub handler: Option<Arc<dyn Handler>>,
    pub logger: Arc<dyn Logger>,
    pub temp_backoff_base: Duration,
    pub temp_backoff_max: Duration,
}

impl Default for SystemTcpAcceptorOptions {
    fn default() -> Self {
        Self {
            context: CancelToken::new(),
            inet4_address: None,
            inet6_address: None,
            tcp_nat4: None,
            tcp_nat6: None,
            handler: None,
            logger: default_logger(),
            temp_backoff_base: Duration::from_millis(5),
            temp_backoff_max: Duration::from_secs(1),
        }
    }
}

/// Resilient System-stack TCP listener & accept-loop controller (`h_stack_system_accept.go` 1:1 parity).
pub struct SystemTcpAcceptor {
    ctx: CancelToken,
    inet4_address: Option<Ipv4Addr>,
    inet6_address: Option<Ipv6Addr>,
    tcp_nat4: Option<Arc<TcpNat>>,
    tcp_nat6: Option<Arc<TcpNat>>,
    handler: Option<Arc<dyn Handler>>,
    logger: Arc<dyn Logger>,
    temp_backoff_base: Duration,
    temp_backoff_max: Duration,

    closing: AtomicBool,
    tcp_recoveries: AtomicU32,
    transient_retries: AtomicU32,
    tcp_port4: AtomicU16,
    tcp_port6: AtomicU16,
    listener_access: Mutex<()>,
    listener4: Mutex<Option<Arc<ListenerInstance>>>,
    listener6: Mutex<Option<Arc<ListenerInstance>>>,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl SystemTcpAcceptor {
    pub fn new(options: SystemTcpAcceptorOptions) -> Arc<Self> {
        Arc::new(Self {
            ctx: options.context,
            inet4_address: options.inet4_address,
            inet6_address: options.inet6_address,
            tcp_nat4: options.tcp_nat4,
            tcp_nat6: options.tcp_nat6,
            handler: options.handler,
            logger: options.logger,
            temp_backoff_base: options.temp_backoff_base.max(Duration::from_millis(1)),
            temp_backoff_max: options.temp_backoff_max.max(Duration::from_millis(5)),
            closing: AtomicBool::new(false),
            tcp_recoveries: AtomicU32::new(0),
            transient_retries: AtomicU32::new(0),
            tcp_port4: AtomicU16::new(0),
            tcp_port6: AtomicU16::new(0),
            listener_access: Mutex::new(()),
            listener4: Mutex::new(None),
            listener6: Mutex::new(None),
            threads: Mutex::new(Vec::new()),
        })
    }

    /// Starts the IPv4 (`ipv6 == false`) or IPv6 (`ipv6 == true`) local TCP listener and accept loop
    /// (`System.startTCPListener` parity).
    pub fn start_tcp_listener(self: &Arc<Self>, ipv6: bool) -> Result<()> {
        let bind_ip: IpAddr = if ipv6 {
            IpAddr::V6(
                self.inet6_address
                    .ok_or_else(|| TunError::invalid("missing IPv6 listener address"))?,
            )
        } else {
            IpAddr::V4(
                self.inet4_address
                    .ok_or_else(|| TunError::invalid("missing IPv4 listener address"))?,
            )
        };

        let mut last_err = None;
        let mut bound_listener = None;
        for attempt in 0..3 {
            match TcpListener::bind(SocketAddr::new(bind_ip, 0)) {
                Ok(l) => {
                    bound_listener = Some(l);
                    break;
                }
                Err(e) => {
                    let retry = retryable_listen_error(&e);
                    last_err = Some(e);
                    if !retry {
                        break;
                    }
                    if attempt < 2 {
                        thread::sleep(Duration::from_secs(1));
                    }
                }
            }
        }

        let listener = match bound_listener {
            Some(l) => l,
            None => return Err(TunError::Io(last_err.unwrap())),
        };
        let port = listener.local_addr().map_err(TunError::Io)?.port();
        let instance = ListenerInstance::new(listener, port).map_err(TunError::Io)?;

        {
            let _guard = self.listener_access.lock();
            if self.closing.load(Ordering::Acquire) || self.ctx.is_cancelled() {
                instance.close_socket();
                return Err(TunError::Closed);
            }
            if ipv6 {
                *self.listener6.lock() = Some(Arc::clone(&instance));
                self.tcp_port6.store(port, Ordering::Release);
                if let Some(nat6) = &self.tcp_nat6 {
                    nat6.set_listener_port(port);
                }
            } else {
                *self.listener4.lock() = Some(Arc::clone(&instance));
                self.tcp_port4.store(port, Ordering::Release);
                if let Some(nat4) = &self.tcp_nat4 {
                    nat4.set_listener_port(port);
                }
            }
        }

        let this = Arc::clone(self);
        let handle = thread::Builder::new()
            .name(if ipv6 {
                "sing-tun-sys-accept6".to_string()
            } else {
                "sing-tun-sys-accept4".to_string()
            })
            .spawn(move || {
                this.accept_loop(instance, ipv6);
            })
            .map_err(TunError::Io)?;
        self.threads.lock().push(handle);
        Ok(())
    }

    fn accept_loop(self: &Arc<Self>, mut current: Arc<ListenerInstance>, ipv6: bool) {
        let mut temp_delay = Duration::ZERO;
        let tcp_nat = if ipv6 {
            self.tcp_nat6.clone()
        } else {
            self.tcp_nat4.clone()
        };

        loop {
            match current.accept_one(&self.ctx, &self.closing) {
                Ok((stream, peer_addr)) => {
                    temp_delay = Duration::ZERO;
                    if let (Some(nat), Some(handler)) = (&tcp_nat, &self.handler) {
                        if let Some(session) = nat.lookup_back(peer_addr.port(), TcpFlags::empty())
                        {
                            if let Ok(conn) = StdTcpStreamConn::new(stream) {
                                let handler = Arc::clone(handler);
                                let ctx = self.ctx.clone();
                                if handler.is_async_dispatch() {
                                    handler.new_connection_ex(
                                        ctx,
                                        Box::new(conn),
                                        Socksaddr::Ip(session.source),
                                        Socksaddr::Ip(session.destination),
                                        None,
                                    );
                                } else {
                                    thread::spawn(move || {
                                        handler.new_connection_ex(
                                            ctx,
                                            Box::new(conn),
                                            Socksaddr::Ip(session.source),
                                            Socksaddr::Ip(session.destination),
                                            None,
                                        );
                                    });
                                }
                            }
                        } else {
                            self.logger.trace(&format!(
                                "system stack: unknown session with port {}",
                                peer_addr.port()
                            ));
                        }
                    }
                }
                Err(err) => {
                    let (next_listener, next_delay) =
                        self.recover_accept(&current, &err, ipv6, temp_delay);
                    match next_listener {
                        Some(cont) => {
                            current = cont;
                            temp_delay = next_delay;
                        }
                        None => return,
                    }
                }
            }
        }
    }

    /// Handles an `Accept` error (`System.recoverAccept` parity in `h_stack_system_accept.go`).
    fn recover_accept(
        self: &Arc<Self>,
        listener: &Arc<ListenerInstance>,
        err: &io::Error,
        ipv6: bool,
        mut temp_delay: Duration,
    ) -> (Option<Arc<ListenerInstance>>, Duration) {
        if self.closing.load(Ordering::Acquire) || self.ctx.is_cancelled() {
            return (None, Duration::ZERO);
        }
        if temporary_accept_error(err) {
            temp_delay = (temp_delay.saturating_mul(2))
                .max(self.temp_backoff_base)
                .min(self.temp_backoff_max);
            self.transient_retries.fetch_add(1, Ordering::AcqRel);
            self.logger.warn(&format!(
                "system stack: accept: {err}, retrying in {temp_delay:?}"
            ));
            thread::sleep(temp_delay);
            return (Some(Arc::clone(listener)), temp_delay);
        }

        let old_port = listener.port;
        let net_label = if ipv6 { "tcp6" } else { "tcp4" };
        self.logger.warn(&format!(
            "system stack: {net_label} listener (port {old_port}) accept failed: {err}, recreating listener"
        ));
        listener.close_socket();

        if let Err(recreate_err) = self.start_tcp_listener(ipv6) {
            if !self.closing.load(Ordering::Acquire) {
                self.logger
                    .error(&format!("system stack: recreate listener: {recreate_err}"));
            }
            return (None, Duration::ZERO);
        }

        let recoveries = self.tcp_recoveries.fetch_add(1, Ordering::AcqRel) + 1;
        let new_port = self.current_tcp_port(ipv6);
        self.logger.warn(&format!(
            "system stack: listener recreated (port {old_port} -> {new_port}, recoveries: {recoveries})"
        ));
        // The newly started listener already spawned its own accept loop.
        (None, Duration::ZERO)
    }

    /// Returns the currently active listener port (`System.currentTCPPort` parity).
    #[inline]
    pub fn current_tcp_port(&self, ipv6: bool) -> u16 {
        if ipv6 {
            self.tcp_port6.load(Ordering::Acquire)
        } else {
            self.tcp_port4.load(Ordering::Acquire)
        }
    }

    /// Number of dead-listener recoveries completed (`System.tcpRecoveries` parity).
    #[inline]
    pub fn tcp_recoveries(&self) -> u32 {
        self.tcp_recoveries.load(Ordering::Acquire)
    }

    /// Number of transient `EMFILE`/resource retries executed without recreating the listener.
    #[inline]
    pub fn transient_retries(&self) -> u32 {
        self.transient_retries.load(Ordering::Acquire)
    }

    /// Marks the stack as closing (`s.closing.Store(true)` parity).
    pub fn mark_closing(&self) {
        self.closing.store(true, Ordering::Release);
    }

    /// Closes the active listener behind the stack's back (`s.tcpListener.Close()` parity in
    /// `TestH_SystemAcceptLoopRecreatesListener`).
    pub fn close_active_listener(&self, ipv6: bool) {
        let _guard = self.listener_access.lock();
        let inst = if ipv6 {
            self.listener6.lock().clone()
        } else {
            self.listener4.lock().clone()
        };
        if let Some(i) = inst {
            i.close_socket();
        }
    }

    /// Injects a synthetic `accept()` error (e.g. `libc::EMFILE`) into the active listener.
    pub fn inject_accept_error(&self, ipv6: bool, err: io::Error) {
        let inst = if ipv6 {
            self.listener6.lock().clone()
        } else {
            self.listener4.lock().clone()
        };
        if let Some(i) = inst {
            i.inject_error(err);
        }
    }

    /// Cleanly shuts down the acceptor without triggering listener recreation (`System.Close` parity).
    pub fn close(&self) {
        self.closing.store(true, Ordering::Release);
        {
            let _guard = self.listener_access.lock();
            if let Some(i4) = self.listener4.lock().take() {
                i4.close_socket();
            }
            if let Some(i6) = self.listener6.lock().take() {
                i6.close_socket();
            }
        }
        if let Some(nat4) = &self.tcp_nat4 {
            nat4.close();
        }
        if let Some(nat6) = &self.tcp_nat6 {
            nat6.close();
        }
    }
}

impl Drop for SystemTcpAcceptor {
    fn drop(&mut self) {
        self.close();
    }
}
