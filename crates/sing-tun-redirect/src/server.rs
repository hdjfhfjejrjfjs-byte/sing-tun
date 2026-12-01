//! Transparent TCP redirect & TPROXY server (`redirect_server.go` 1:1 port).

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use futures_io::{AsyncRead, AsyncWrite};
use parking_lot::Mutex;
use sing_tun_core::{
    AutoRedirectHandler, CancelToken, Logger, Result, Socksaddr, TcpStreamConn, TunError,
};

use crate::netns::exec_in_netns;

/// Linux `SO_ORIGINAL_DST` (`linux/netfilter_ipv4.h`).
pub const SO_ORIGINAL_DST: i32 = 80;
/// Linux `IP6T_SO_ORIGINAL_DST` (`linux/netfilter_ipv6/ip6_tables.h`).
pub const IP6T_SO_ORIGINAL_DST: i32 = 80;
/// Linux `IP_TRANSPARENT` (`SOL_IP`).
pub const IP_TRANSPARENT: i32 = 19;
/// Linux `IPV6_TRANSPARENT` (`SOL_IPV6`).
pub const IPV6_TRANSPARENT: i32 = 75;
/// Linux `SO_MARK` (`SOL_SOCKET`).
pub const SO_MARK: i32 = 36;

/// Unwraps IPv4-mapped IPv6 `SocketAddr` (`[::ffff:a.b.c.d]:p`) into IPv4 `SocketAddr`,
/// matching Go's `M.SocksaddrFromNet(...).Unwrap()`.
pub fn unwrap_mapped_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                SocketAddr::new(IpAddr::V4(v4), v6.port())
            } else {
                SocketAddr::V6(v6)
            }
        }
        SocketAddr::V4(v4) => SocketAddr::V4(v4),
    }
}

/// Pluggable original-destination resolver used by [`RedirectServer`].
pub type OriginalDstResolver =
    Arc<dyn Fn(&TcpStream, SocketAddr) -> Result<SocketAddr> + Send + Sync>;

/// Bidirectional `TcpStream` wrapper implementing [`TcpStreamConn`].
pub struct RedirectTcpConn {
    stream: Arc<TcpStream>,
    local: SocketAddr,
    remote: SocketAddr,
}

impl RedirectTcpConn {
    pub fn new(stream: Arc<TcpStream>, local: SocketAddr, remote: SocketAddr) -> Self {
        Self {
            stream,
            local,
            remote,
        }
    }
}

impl Read for RedirectTcpConn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self.stream).read(buf)
    }
}

impl Write for RedirectTcpConn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self.stream).write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        (&*self.stream).flush()
    }
}

impl AsyncRead for RedirectTcpConn {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready((&*self.stream).read(buf))
    }
}

impl AsyncWrite for RedirectTcpConn {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready((&*self.stream).write(buf))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready((&*self.stream).flush())
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.stream.shutdown(Shutdown::Write))
    }
}

impl TcpStreamConn for RedirectTcpConn {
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
        let timeout = deadline.map(|d| {
            d.saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1))
        });
        self.stream.set_read_timeout(timeout)
    }

    fn set_write_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        let timeout = deadline.map(|d| {
            d.saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1))
        });
        self.stream.set_write_timeout(timeout)
    }

    fn set_no_delay(&self, no_delay: bool) -> io::Result<()> {
        self.stream.set_nodelay(no_delay)
    }

    fn set_keep_alive(&self, keep_alive: Option<Duration>) -> io::Result<()> {
        set_socket_keepalive(&self.stream, keep_alive)
    }

    fn set_linger(&self, linger: Option<Duration>) -> io::Result<()> {
        set_socket_linger(&self.stream, linger)
    }

    fn close_read(&self) -> io::Result<()> {
        self.stream.shutdown(Shutdown::Read)
    }

    fn close_write(&self) -> io::Result<()> {
        self.stream.shutdown(Shutdown::Write)
    }

    fn close_conn(&self) -> io::Result<()> {
        let _ = self.stream.shutdown(Shutdown::Both);
        Ok(())
    }

    fn take_std_tcp_stream(&mut self) -> Option<io::Result<TcpStream>> {
        let _ = self.stream.set_nodelay(true);
        Some(self.stream.try_clone())
    }
}

/// Recovers the pre-NAT destination of a redirected `TcpStream` via `SO_ORIGINAL_DST`
/// (`SOL_IP` 80) or `IP6T_SO_ORIGINAL_DST` (`SOL_IPV6` 80).
#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unsafe_code)]
pub fn get_original_destination(stream: &TcpStream, source: SocketAddr) -> Result<SocketAddr> {
    use std::os::fd::AsRawFd;

    let fd = stream.as_raw_fd();
    if source.is_ipv4() {
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        // SAFETY: `getsockopt` with valid `sockaddr_in` buffer for `SO_ORIGINAL_DST`.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_IP,
                SO_ORIGINAL_DST,
                &mut addr as *mut libc::sockaddr_in as *mut libc::c_void,
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error().into());
        }
        let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
        let port = u16::from_be(addr.sin_port);
        Ok(SocketAddr::new(IpAddr::V4(ip), port))
    } else {
        let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        // SAFETY: `getsockopt` with valid `sockaddr_in6` buffer for `IP6T_SO_ORIGINAL_DST`.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_IPV6,
                IP6T_SO_ORIGINAL_DST,
                &mut addr as *mut libc::sockaddr_in6 as *mut libc::c_void,
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error().into());
        }
        let ip = Ipv6Addr::from(addr.sin6_addr.s6_addr);
        let port = u16::from_be(addr.sin6_port);
        Ok(unwrap_mapped_socket_addr(SocketAddr::new(
            IpAddr::V6(ip),
            port,
        )))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn get_original_destination(_stream: &TcpStream, _source: SocketAddr) -> Result<SocketAddr> {
    Err(TunError::Unsupported(
        "SO_ORIGINAL_DST is only supported on Linux and Android",
    ))
}

/// Configures `IPV6_TRANSPARENT` and `SO_MARK` on an externally supplied custom listener FD
/// (`prepareCustomTransparentListener` in `redirect_linux.go`).
#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unsafe_code)]
pub fn configure_custom_transparent_listener_fd(fd: i32, output_mark: u32) -> Result<()> {
    struct FdCloseGuard(i32);
    impl Drop for FdCloseGuard {
        fn drop(&mut self) {
            if self.0 >= 0 {
                // SAFETY: caller transferred duplicated FD ownership per `CustomRedirectListenerFD` contract.
                unsafe { libc::close(self.0) };
            }
        }
    }
    let _guard = FdCloseGuard(fd);
    let one: libc::c_int = 1;
    // SAFETY: `setsockopt` with valid int option.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            IPV6_TRANSPARENT,
            &one as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(TunError::other(format!(
            "set IPV6_TRANSPARENT: {}",
            io::Error::last_os_error()
        )));
    }
    let mark = output_mark as libc::c_int;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            SO_MARK,
            &mark as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(TunError::other(format!(
            "set SO_MARK: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn configure_custom_transparent_listener_fd(_fd: i32, _output_mark: u32) -> Result<()> {
    Err(TunError::Unsupported(
        "IPV6_TRANSPARENT/SO_MARK are only supported on Linux and Android",
    ))
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn set_socket_linger(stream: &TcpStream, linger: Option<Duration>) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let l = libc::linger {
        l_onoff: if linger.is_some() { 1 } else { 0 },
        l_linger: linger.map(|d| d.as_secs() as libc::c_int).unwrap_or(0),
    };
    // SAFETY: `setsockopt(SO_LINGER)` on valid `TcpStream` fd.
    let rc = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            &l as *const libc::linger as *const libc::c_void,
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(unix))]
fn set_socket_linger(_stream: &TcpStream, _linger: Option<Duration>) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn set_socket_keepalive(stream: &TcpStream, keep_alive: Option<Duration>) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let on: libc::c_int = if keep_alive.is_some() { 1 } else { 0 };
    let rc = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            &on as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(d) = keep_alive {
        let secs = d.as_secs().max(1) as libc::c_int;
        let _ = unsafe {
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_KEEPIDLE,
                &secs as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
    }
    Ok(())
}

#[cfg(not(unix))]
fn set_socket_keepalive(_stream: &TcpStream, _keep_alive: Option<Duration>) -> io::Result<()> {
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unsafe_code)]
fn bind_redirect_listener(
    listen_addr: IpAddr,
    transparent: bool,
    external_transparent: bool,
    listen_mark: u32,
) -> Result<TcpListener> {
    use std::os::fd::FromRawFd;

    let domain = if listen_addr.is_ipv6() {
        libc::AF_INET6
    } else {
        libc::AF_INET
    };
    // SAFETY: `socket` with `SOCK_STREAM | SOCK_CLOEXEC`.
    let fd = unsafe { libc::socket(domain, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }

    let one: libc::c_int = 1;
    unsafe {
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &one as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    if listen_addr.is_ipv6() {
        let zero: libc::c_int = 0;
        unsafe {
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_V6ONLY,
                &zero as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }

    if transparent && !external_transparent {
        let (sol, opt) = if listen_addr.is_ipv6() {
            (libc::IPPROTO_IPV6, IPV6_TRANSPARENT)
        } else {
            (libc::IPPROTO_IP, IP_TRANSPARENT)
        };
        let rc = unsafe {
            libc::setsockopt(
                fd,
                sol,
                opt,
                &one as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(TunError::other(format!(
                "set transparent socket option: {err}"
            )));
        }
        if listen_mark != 0 {
            let mark = listen_mark as libc::c_int;
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    SO_MARK,
                    &mark as *const libc::c_int as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                let err = io::Error::last_os_error();
                unsafe { libc::close(fd) };
                return Err(TunError::other(format!("set SO_MARK: {err}")));
            }
        }
    }

    let bind_rc = match listen_addr {
        IpAddr::V4(v4) => {
            let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = 0;
            sin.sin_addr.s_addr = u32::from(v4).to_be();
            unsafe {
                libc::bind(
                    fd,
                    &sin as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        IpAddr::V6(v6) => {
            let mut sin6: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = 0;
            sin6.sin6_addr.s6_addr = v6.octets();
            unsafe {
                libc::bind(
                    fd,
                    &sin6 as *const libc::sockaddr_in6 as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };
    if bind_rc != 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err.into());
    }

    let listen_rc = unsafe { libc::listen(fd, 4096) };
    if listen_rc != 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err.into());
    }

    // SAFETY: `fd` is a valid bound & listening TCP socket owned exclusively here.
    let listener = unsafe { TcpListener::from_raw_fd(fd) };
    Ok(listener)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn bind_redirect_listener(
    listen_addr: IpAddr,
    _transparent: bool,
    _external_transparent: bool,
    _listen_mark: u32,
) -> Result<TcpListener> {
    let listener = TcpListener::bind(SocketAddr::new(listen_addr, 0))?;
    Ok(listener)
}

type ActiveConnMap = HashMap<u64, Arc<TcpStream>>;

/// TCP Redirect / TPROXY listener (`redirect_server.go:RedirectServer`).
pub struct RedirectServer {
    ctx: CancelToken,
    handler: Arc<dyn AutoRedirectHandler>,
    logger: Arc<dyn Logger>,
    listen_address: IpAddr,
    net_ns: String,
    transparent: AtomicBool,
    external_transparent: AtomicBool,
    listen_mark: u32,
    original_dst_resolver: OriginalDstResolver,
    port: AtomicU16,
    closed: Arc<AtomicBool>,
    listener: Mutex<Option<TcpListener>>,
    connections: Arc<Mutex<Option<ActiveConnMap>>>,
    next_conn_id: Arc<AtomicU64>,
    accept_thread: Mutex<Option<JoinHandle<()>>>,
}

impl RedirectServer {
    pub fn new(
        ctx: CancelToken,
        handler: Arc<dyn AutoRedirectHandler>,
        logger: Arc<dyn Logger>,
        listen_address: IpAddr,
    ) -> Self {
        Self {
            ctx,
            handler,
            logger,
            listen_address,
            net_ns: String::new(),
            transparent: AtomicBool::new(false),
            external_transparent: AtomicBool::new(false),
            listen_mark: 0,
            original_dst_resolver: Arc::new(get_original_destination),
            port: AtomicU16::new(0),
            closed: Arc::new(AtomicBool::new(false)),
            listener: Mutex::new(None),
            connections: Arc::new(Mutex::new(Some(HashMap::new()))),
            next_conn_id: Arc::new(AtomicU64::new(1)),
            accept_thread: Mutex::new(None),
        }
    }

    pub fn with_net_ns(mut self, net_ns: impl Into<String>) -> Self {
        self.net_ns = net_ns.into();
        self
    }

    pub fn with_transparent(mut self, transparent: bool, listen_mark: u32) -> Self {
        self.transparent.store(transparent, Ordering::Release);
        self.listen_mark = listen_mark;
        self
    }

    pub fn with_original_dst_resolver(mut self, resolver: OriginalDstResolver) -> Self {
        self.original_dst_resolver = resolver;
        self
    }

    pub fn set_external_transparent(&self) {
        self.transparent.store(true, Ordering::Release);
        self.external_transparent.store(true, Ordering::Release);
    }

    pub fn port(&self) -> u16 {
        self.port.load(Ordering::Acquire)
    }

    #[cfg(unix)]
    #[allow(unsafe_code)]
    pub fn listener_file_descriptor(&self) -> Result<i32> {
        use std::os::fd::AsRawFd;
        let guard = self.listener.lock();
        let listener = guard
            .as_ref()
            .ok_or_else(|| TunError::other("redirect listener not started"))?;
        // SAFETY: `dup` on valid `TcpListener` fd.
        let dup_fd = unsafe { libc::dup(listener.as_raw_fd()) };
        if dup_fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(dup_fd)
    }

    #[cfg(not(unix))]
    pub fn listener_file_descriptor(&self) -> Result<i32> {
        Err(TunError::Unsupported(
            "listener_file_descriptor is only supported on Unix",
        ))
    }

    pub fn start(&self) -> Result<()> {
        let listen_addr = self.listen_address;
        let transparent = self.transparent.load(Ordering::Acquire);
        let ext_transparent = self.external_transparent.load(Ordering::Acquire);
        let listen_mark = self.listen_mark;

        let listener = exec_in_netns(&self.net_ns, move || {
            bind_redirect_listener(listen_addr, transparent, ext_transparent, listen_mark)
        })?;
        let bound_port = listener.local_addr()?.port();
        self.port.store(bound_port, Ordering::Release);
        let accept_listener = listener.try_clone()?;
        *self.listener.lock() = Some(listener);

        let closed = Arc::clone(&self.closed);
        let ctx = self.ctx.clone();
        let handler = Arc::clone(&self.handler);
        let logger = Arc::clone(&self.logger);
        let connections = Arc::clone(&self.connections);
        let next_conn_id = Arc::clone(&self.next_conn_id);
        let resolver = Arc::clone(&self.original_dst_resolver);

        let handle = thread::spawn(move || {
            let mut retry_delay = Duration::ZERO;
            loop {
                match accept_listener.accept() {
                    Ok((stream, raw_peer)) => {
                        if closed.load(Ordering::Acquire) {
                            let _ = set_socket_linger(&stream, Some(Duration::ZERO));
                            return;
                        }
                        retry_delay = Duration::ZERO;
                        let _ = set_socket_keepalive(&stream, Some(Duration::from_secs(600)));

                        let source_sa = unwrap_mapped_socket_addr(raw_peer);
                        let local_sa = stream
                            .local_addr()
                            .map(unwrap_mapped_socket_addr)
                            .unwrap_or(source_sa);

                        let destination_sa = if transparent && !source_sa.is_ipv4() {
                            local_sa
                        } else {
                            match resolver(&stream, source_sa) {
                                Ok(dst) => dst,
                                Err(err) => {
                                    let _ = set_socket_linger(&stream, Some(Duration::ZERO));
                                    logger.error(&format!(
                                        "process redirect connection from {source_sa}: invalid connection: {err}"
                                    ));
                                    continue;
                                }
                            }
                        };

                        let stream_arc = Arc::new(stream);
                        let conn_id = next_conn_id.fetch_add(1, Ordering::Relaxed);
                        {
                            let mut map_guard = connections.lock();
                            let Some(map) = map_guard.as_mut() else {
                                drop(map_guard);
                                let _ = set_socket_linger(&stream_arc, Some(Duration::ZERO));
                                return;
                            };
                            map.insert(conn_id, Arc::clone(&stream_arc));
                        }

                        let conn_box: Box<dyn TcpStreamConn> =
                            Box::new(RedirectTcpConn::new(stream_arc, local_sa, source_sa));
                        let conns_for_close = Arc::clone(&connections);
                        let handler_clone = Arc::clone(&handler);
                        let ctx_clone = ctx.clone();
                        thread::spawn(move || {
                            handler_clone.new_connection_ex(
                                ctx_clone,
                                conn_box,
                                Socksaddr::Ip(source_sa),
                                Socksaddr::Ip(destination_sa),
                                Some(Box::new(move |_err| {
                                    if let Some(map) = conns_for_close.lock().as_mut() {
                                        map.remove(&conn_id);
                                    }
                                })),
                            );
                        });
                    }
                    Err(err) => {
                        if closed.load(Ordering::Acquire) {
                            return;
                        }
                        if matches!(
                            err.kind(),
                            io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                        ) {
                            retry_delay = if retry_delay.is_zero() {
                                Duration::from_millis(5)
                            } else {
                                (retry_delay * 2).min(Duration::from_secs(1))
                            };
                            logger.error(&format!("accept: {err}: retrying in {retry_delay:?}"));
                            thread::sleep(retry_delay);
                            continue;
                        }
                        logger.error(&format!("serve error: {err}"));
                        return;
                    }
                }
            }
        });

        *self.accept_thread.lock() = Some(handle);
        Ok(())
    }

    pub fn close(&self) -> Result<()> {
        self.closed.store(true, Ordering::Release);
        let active_conns = self.connections.lock().take();

        if let Some(listener) = self.listener.lock().take() {
            // Wake blocking `accept()` on Linux/macOS by connecting to loopback self if needed.
            let port = self.port.load(Ordering::Acquire);
            if port != 0 {
                let wake_ip = if self.listen_address.is_ipv6() {
                    IpAddr::V6(Ipv6Addr::LOCALHOST)
                } else {
                    IpAddr::V4(Ipv4Addr::LOCALHOST)
                };
                let _ = TcpStream::connect_timeout(
                    &SocketAddr::new(wake_ip, port),
                    Duration::from_millis(20),
                );
            }
            drop(listener);
        }

        if let Some(conns) = active_conns {
            for (_, stream) in conns {
                let _ = set_socket_linger(&stream, Some(Duration::ZERO));
                let _ = stream.shutdown(Shutdown::Both);
            }
        }

        if let Some(handle) = self.accept_thread.lock().take() {
            let _ = handle.join();
        }
        Ok(())
    }
}
