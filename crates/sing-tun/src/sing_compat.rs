//! Native Tokio async alignment between `sing-tun` and the `sing` foundation crate:
//! - Zero-copy `PacketBuf` & `Socksaddr` conversions;
//! - Zero-thread `TokioTunStream` adapter wrapping `GoConn` / `Box<dyn TcpStreamConn>` directly
//!   into `tokio::io::{AsyncRead, AsyncWrite}` + `sing::AsyncStream` via `futures_io` polling;
//! - `TokioUdpPacketConn` implementing `sing::AsyncPacketConn`;
//! - `AsyncTunHandler` bridging `sing_tun::Handler` into Tokio tasks (`tokio::spawn`);
//! - `SingStackDialer` implementing `sing::Dialer` over `Arc<Go>`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use sing::{ArcPacketConn, AsyncPacketConn, AsyncStream, BoxStream, Dialer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{
    CancelToken as TunCancelToken, CloseHandlerFunc, FlowVerdict, Go, GoUdpConn, Handler,
    PacketBuf as TunPacketBuf, PacketWriter, Socksaddr as TunSocksaddr, TcpStreamConn, TunError,
    UdpPacketConn,
};

#[inline]
pub fn to_sing_socksaddr(addr: &TunSocksaddr) -> sing::Socksaddr {
    match addr {
        TunSocksaddr::Ip(sa) => sing::Socksaddr::from_socket_addr(*sa),
        TunSocksaddr::Fqdn { host, port } => sing::Socksaddr::from_host_port(host, *port),
    }
}

#[inline]
pub fn to_tun_socksaddr(addr: &sing::Socksaddr) -> TunSocksaddr {
    match &addr.host {
        sing::SocksHost::Empty => TunSocksaddr::from_v4(Ipv4Addr::UNSPECIFIED, addr.port),
        sing::SocksHost::Ipv4(v4) => TunSocksaddr::from_v4(*v4, addr.port),
        sing::SocksHost::Ipv6(v6) => TunSocksaddr::from_v6(*v6, addr.port),
        sing::SocksHost::Fqdn(domain) => TunSocksaddr::Fqdn {
            host: domain.clone(),
            port: addr.port,
        },
    }
}

#[inline]
pub fn to_sing_packet_buf(buf: TunPacketBuf) -> sing::PacketBuf {
    let front = buf.front_headroom();
    let rear = buf.rear_space();
    sing::PacketBuf::from_slice_with_headroom(front, buf.as_slice(), rear)
}

#[inline]
pub fn to_tun_packet_buf(buf: sing::PacketBuf) -> TunPacketBuf {
    let front = buf.front_headroom();
    let rear = buf.rear_reserved();
    TunPacketBuf::from_slice_with_space(front, buf.as_slice(), rear)
}

/// Bridges a `sing::CancelToken` into a `sing_tun::CancelToken`.
pub fn tun_cancel_from_sing(cancel: &sing::CancelToken) -> TunCancelToken {
    let tun_tok = TunCancelToken::new();
    if cancel.is_cancelled() {
        tun_tok.cancel();
        return tun_tok;
    }
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        let s_tok = cancel.clone();
        let t_tok = tun_tok.clone();
        rt.spawn(async move {
            s_tok.cancelled().await;
            t_tok.cancel();
        });
    }
    tun_tok
}

/// Native OS-reactor Tokio `AsyncRead + AsyncWrite + sing::AsyncStream` adapter wrapping
/// a kernel `tokio::net::TcpStream` accepted by `SystemTcpAcceptor` or `RedirectServer`.
pub struct TokioSystemTcpStream {
    inner: tokio::net::TcpStream,
    local: SocketAddr,
    remote: SocketAddr,
}

impl TokioSystemTcpStream {
    pub fn new(inner: tokio::net::TcpStream, local: SocketAddr, remote: SocketAddr) -> Self {
        Self {
            inner,
            local,
            remote,
        }
    }
}

impl AsyncRead for TokioSystemTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TokioSystemTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncStream for TokioSystemTcpStream {
    fn local_addr(&self) -> io::Result<sing::Socksaddr> {
        Ok(sing::Socksaddr::from_socket_addr(self.local))
    }

    fn remote_addr(&self) -> io::Result<sing::Socksaddr> {
        Ok(sing::Socksaddr::from_socket_addr(self.remote))
    }
}

/// Converts any `Box<dyn TcpStreamConn>` into a truly non-blocking `sing::BoxStream`.
/// Must be called on or inside an active Tokio runtime so `tokio::net::TcpStream::from_std`
/// registers kernel sockets directly with `kqueue` / `epoll` / `IOCP`.
pub fn into_tokio_box_stream(mut conn: Box<dyn TcpStreamConn>) -> io::Result<BoxStream> {
    let local = conn.local_addr();
    let remote = conn.remote_addr();
    if let Some(std_res) = conn.take_std_tcp_stream() {
        let std_stream = std_res?;
        std_stream.set_nonblocking(true)?;
        let _ = std_stream.set_nodelay(true);
        let tokio_stream = tokio::net::TcpStream::from_std(std_stream)?;
        return Ok(Box::new(TokioSystemTcpStream::new(
            tokio_stream,
            local,
            remote,
        )));
    }
    Ok(Box::new(TokioTunStream::new(conn, local, remote)))
}

/// Zero-thread Tokio `AsyncRead + AsyncWrite + sing::AsyncStream` adapter over any
/// `sing_tun::TcpStreamConn` (such as `GoConn` or `Box<dyn TcpStreamConn>`).
pub struct TokioTunStream<S> {
    inner: S,
    local: SocketAddr,
    remote: SocketAddr,
}

impl<S> TokioTunStream<S> {
    pub fn new(inner: S, local: SocketAddr, remote: SocketAddr) -> Self {
        Self {
            inner,
            local,
            remote,
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl TokioTunStream<Box<dyn TcpStreamConn>> {
    pub fn from_boxed(conn: Box<dyn TcpStreamConn>) -> Self {
        let local = conn.local_addr();
        let remote = conn.remote_addr();
        Self::new(conn, local, remote)
    }
}

impl<S: futures_io::AsyncRead + Unpin> AsyncRead for TokioTunStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let unfilled = buf.initialize_unfilled();
        match Pin::new(&mut self.inner).poll_read(cx, unfilled) {
            Poll::Ready(Ok(n)) => {
                buf.advance(n);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S: futures_io::AsyncWrite + Unpin> AsyncWrite for TokioTunStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_close(cx)
    }
}

impl<S> AsyncStream for TokioTunStream<S>
where
    S: futures_io::AsyncRead + futures_io::AsyncWrite + Unpin + Send + Sync + 'static,
{
    fn local_addr(&self) -> io::Result<sing::Socksaddr> {
        Ok(sing::Socksaddr::from_socket_addr(self.local))
    }

    fn remote_addr(&self) -> io::Result<sing::Socksaddr> {
        Ok(sing::Socksaddr::from_socket_addr(self.remote))
    }
}

/// Tokio `sing::AsyncPacketConn` adapter over `Arc<dyn UdpPacketConn>`.
pub struct TokioUdpPacketConn {
    inner: Arc<dyn UdpPacketConn>,
}

impl TokioUdpPacketConn {
    pub fn new(inner: Arc<dyn UdpPacketConn>) -> Self {
        Self { inner }
    }
}

#[async_trait]
impl AsyncPacketConn for TokioUdpPacketConn {
    async fn read_packet(&self, buf: &mut sing::PacketBuf) -> io::Result<sing::Socksaddr> {
        if self.inner.supports_async_poll() {
            let (payload, addr) = std::future::poll_fn(|cx| self.inner.poll_read_packet(cx))
                .await
                .map_err(tun_err_to_io)?;
            if buf.free_len() < payload.len() {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "short buffer"));
            }
            buf.extend(payload.len()).copy_from_slice(&payload);
            return Ok(to_sing_socksaddr(&addr));
        }
        match self.inner.try_read_packet() {
            Ok(Some((payload, addr))) => {
                if buf.free_len() < payload.len() {
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "short buffer"));
                }
                buf.extend(payload.len()).copy_from_slice(&payload);
                Ok(to_sing_socksaddr(&addr))
            }
            Ok(None) => {
                let conn = Arc::clone(&self.inner);
                let res = tokio::task::spawn_blocking(move || conn.read_packet())
                    .await
                    .map_err(|e| io::Error::other(e.to_string()))?;
                match res {
                    Ok((payload, addr)) => {
                        if buf.free_len() < payload.len() {
                            return Err(io::Error::new(io::ErrorKind::WriteZero, "short buffer"));
                        }
                        buf.extend(payload.len()).copy_from_slice(&payload);
                        Ok(to_sing_socksaddr(&addr))
                    }
                    Err(e) => Err(tun_err_to_io(e)),
                }
            }
            Err(e) => Err(tun_err_to_io(e)),
        }
    }

    async fn write_packet(
        &self,
        packet: sing::PacketBuf,
        destination: &sing::Socksaddr,
    ) -> io::Result<()> {
        let dst = to_tun_socksaddr(destination);
        self.inner
            .write_packet(packet.as_slice(), &dst)
            .map_err(tun_err_to_io)
    }

    fn local_addr(&self) -> io::Result<sing::Socksaddr> {
        Ok(sing::Socksaddr::from_socket_addr(self.inner.local_addr()))
    }

    async fn close(&self) -> io::Result<()> {
        self.inner.close_conn()
    }
}

/// Tokio `sing::AsyncPacketConn` adapter over userspace [`GoUdpConn`].
pub struct TokioGoUdpConn {
    inner: Arc<GoUdpConn>,
}

impl TokioGoUdpConn {
    pub fn new(inner: GoUdpConn) -> Self {
        Self {
            inner: Arc::new(inner),
        }
    }
}

#[async_trait]
impl AsyncPacketConn for TokioGoUdpConn {
    async fn read_packet(&self, buf: &mut sing::PacketBuf) -> io::Result<sing::Socksaddr> {
        let (payload, peer) =
            std::future::poll_fn(|cx| UdpPacketConn::poll_read_packet(&*self.inner, cx))
                .await
                .map_err(tun_err_to_io)?;
        if buf.free_len() < payload.len() {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short buffer"));
        }
        buf.extend(payload.len()).copy_from_slice(&payload);
        Ok(to_sing_socksaddr(&peer))
    }

    async fn write_packet(
        &self,
        packet: sing::PacketBuf,
        destination: &sing::Socksaddr,
    ) -> io::Result<()> {
        let sa = destination.socket_addr().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "GoUdpConn requires resolved IP destination",
            )
        })?;
        self.inner.send_to(packet.as_slice(), sa).map(|_| ())
    }

    fn local_addr(&self) -> io::Result<sing::Socksaddr> {
        Ok(sing::Socksaddr::from_socket_addr(self.inner.local_addr()))
    }

    async fn close(&self) -> io::Result<()> {
        self.inner.close()
    }
}

/// Tokio-native inbound TUN traffic handler trait (`tun.Handler` async equivalent).
#[async_trait]
pub trait AsyncTunHandler: Send + Sync + 'static {
    fn judge_flow(
        &self,
        protocol: u8,
        source: SocketAddr,
        destination: SocketAddr,
        first_packet: &[u8],
    ) -> FlowVerdict {
        let _ = (protocol, source, destination, first_packet);
        FlowVerdict::default()
    }

    async fn handle_tcp_connection(
        &self,
        cancel: sing::CancelToken,
        stream: BoxStream,
        source: sing::Socksaddr,
        destination: sing::Socksaddr,
    ) -> io::Result<()>;

    async fn handle_udp_connection(
        &self,
        cancel: sing::CancelToken,
        conn: ArcPacketConn,
        source: sing::Socksaddr,
        destination: sing::Socksaddr,
    ) -> io::Result<()>;

    async fn handle_dns_packet(
        &self,
        payload: Vec<u8>,
        source: sing::Socksaddr,
        destination: sing::Socksaddr,
        writer: Arc<dyn PacketWriter>,
    ) {
        let _ = (payload, source, destination, writer);
    }
}

/// Adapter implementing `sing_tun::Handler` by spawning Tokio tasks on `tokio::runtime::Handle`.
pub struct TokioHandlerBridge<H> {
    pub runtime: tokio::runtime::Handle,
    pub handler: Arc<H>,
}

impl<H: AsyncTunHandler> TokioHandlerBridge<H> {
    pub fn new(runtime: tokio::runtime::Handle, handler: Arc<H>) -> Arc<Self> {
        Arc::new(Self { runtime, handler })
    }
}

impl<H: AsyncTunHandler> Handler for TokioHandlerBridge<H> {
    fn is_async_dispatch(&self) -> bool {
        true
    }

    fn judge_flow(
        &self,
        protocol: u8,
        source: SocketAddr,
        destination: SocketAddr,
        first_packet: &[u8],
    ) -> FlowVerdict {
        self.handler
            .judge_flow(protocol, source, destination, first_packet)
    }

    fn new_dns_packet(
        &self,
        payload: &[u8],
        source: TunSocksaddr,
        destination: TunSocksaddr,
        writer: Arc<dyn PacketWriter>,
    ) {
        let handler = Arc::clone(&self.handler);
        let data = payload.to_vec();
        let src = to_sing_socksaddr(&source);
        let dst = to_sing_socksaddr(&destination);
        self.runtime.spawn(async move {
            handler.handle_dns_packet(data, src, dst, writer).await;
        });
    }

    fn new_connection_ex(
        &self,
        ctx: TunCancelToken,
        conn: Box<dyn TcpStreamConn>,
        source: TunSocksaddr,
        destination: TunSocksaddr,
        on_close: Option<CloseHandlerFunc>,
    ) {
        let handler = Arc::clone(&self.handler);
        let src = to_sing_socksaddr(&source);
        let dst = to_sing_socksaddr(&destination);
        self.runtime.spawn(async move {
            let stream = match into_tokio_box_stream(conn) {
                Ok(s) => s,
                Err(e) => {
                    if let Some(cb) = on_close {
                        cb(Some(TunError::Io(e)));
                    }
                    return;
                }
            };
            let cancel = sing::CancelToken::new();
            if ctx.is_cancelled() {
                cancel.cancel();
            }
            let res = handler.handle_tcp_connection(cancel, stream, src, dst).await;
            if let Some(cb) = on_close {
                cb(res.err().map(TunError::Io));
            }
        });
    }

    fn new_packet_connection_ex(
        &self,
        ctx: TunCancelToken,
        conn: Arc<dyn UdpPacketConn>,
        source: TunSocksaddr,
        destination: TunSocksaddr,
        on_close: Option<CloseHandlerFunc>,
    ) {
        let handler = Arc::clone(&self.handler);
        let pkt_conn: ArcPacketConn = Arc::new(TokioUdpPacketConn::new(conn));
        let src = to_sing_socksaddr(&source);
        let dst = to_sing_socksaddr(&destination);
        self.runtime.spawn(async move {
            let cancel = sing::CancelToken::new();
            if ctx.is_cancelled() {
                cancel.cancel();
            }
            let res = handler
                .handle_udp_connection(cancel, pkt_conn, src, dst)
                .await;
            if let Some(cb) = on_close {
                cb(res.err().map(TunError::Io));
            }
        });
    }
}

/// Outbound `sing::Dialer` backed directly by a userspace `sing_tun::Go` stack (`transport/device/stack.go` parity).
#[derive(Clone)]
pub struct SingStackDialer {
    pub stack: Arc<Go>,
    pub bind_ipv4: Option<Ipv4Addr>,
    pub bind_ipv6: Option<Ipv6Addr>,
    pub connect_timeout: Duration,
}

impl SingStackDialer {
    pub fn new(stack: Arc<Go>, bind_ipv4: Option<Ipv4Addr>, bind_ipv6: Option<Ipv6Addr>) -> Self {
        Self {
            stack,
            bind_ipv4,
            bind_ipv6,
            connect_timeout: Duration::from_secs(15),
        }
    }

    fn select_bind_ip(&self, dst: SocketAddr) -> io::Result<IpAddr> {
        match dst {
            SocketAddr::V4(_) => self
                .bind_ipv4
                .map(IpAddr::V4)
                .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no IPv4 tunnel address")),
            SocketAddr::V6(_) => self
                .bind_ipv6
                .map(IpAddr::V6)
                .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no IPv6 tunnel address")),
        }
    }
}

#[async_trait]
impl Dialer for SingStackDialer {
    async fn dial_stream(
        &self,
        cancel: &sing::CancelToken,
        destination: &sing::Socksaddr,
    ) -> io::Result<BoxStream> {
        let dst_sa = destination.socket_addr().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "SingStackDialer requires resolved IP destination",
            )
        })?;
        let src_ip = self.select_bind_ip(dst_sa)?;
        let stack = Arc::clone(&self.stack);
        let tun_cancel = tun_cancel_from_sing(cancel);
        let conn = tokio::task::spawn_blocking(move || stack.dial_tcp(&tun_cancel, src_ip, dst_sa))
            .await
            .map_err(|e| io::Error::other(e.to_string()))?
            .map_err(tun_err_to_io)?;
        let local = conn.local_addr();
        let remote = conn.remote_addr();
        Ok(Box::new(TokioTunStream::new(conn, local, remote)))
    }

    async fn listen_packet(
        &self,
        _cancel: &sing::CancelToken,
        destination: &sing::Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let is_v6 = destination.is_ipv6();
        let src_ip = if is_v6 {
            self.bind_ipv6
                .map(IpAddr::V6)
                .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no IPv6 tunnel address"))?
        } else {
            self.bind_ipv4
                .map(IpAddr::V4)
                .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no IPv4 tunnel address"))?
        };
        let udp = self
            .stack
            .listen_udp(SocketAddr::new(src_ip, 0))
            .map_err(tun_err_to_io)?;
        Ok(Arc::new(TokioGoUdpConn::new(udp)))
    }
}

pub fn tun_err_to_io(err: TunError) -> io::Error {
    match err {
        TunError::Io(e) => e,
        TunError::Closed => io::Error::new(io::ErrorKind::BrokenPipe, "tun closed"),
        TunError::NoRoute => io::Error::new(io::ErrorKind::HostUnreachable, "no route"),
        other => io::Error::other(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{IpPrefix, Options, Stack, StackOptions, Tun, VirtualWire};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct EchoAsyncHandler;

    #[async_trait]
    impl AsyncTunHandler for EchoAsyncHandler {
        async fn handle_tcp_connection(
            &self,
            _cancel: sing::CancelToken,
            mut stream: BoxStream,
            _source: sing::Socksaddr,
            _destination: sing::Socksaddr,
        ) -> io::Result<()> {
            let mut buf = [0u8; 1024];
            loop {
                let n = stream.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                stream.write_all(&buf[..n]).await?;
                stream.flush().await?;
            }
            Ok(())
        }

        async fn handle_udp_connection(
            &self,
            _cancel: sing::CancelToken,
            conn: ArcPacketConn,
            _source: sing::Socksaddr,
            _destination: sing::Socksaddr,
        ) -> io::Result<()> {
            let mut buf = sing::PacketBuf::new_packet();
            let peer = conn.read_packet(&mut buf).await?;
            conn.write_packet(buf, &peer).await?;
            Ok(())
        }
    }

    #[test]
    fn socksaddr_and_packet_buf_roundtrip() {
        let tun_v4 = TunSocksaddr::from_v4(Ipv4Addr::new(198, 18, 0, 1), 443);
        let sing_v4 = to_sing_socksaddr(&tun_v4);
        assert_eq!(to_tun_socksaddr(&sing_v4), tun_v4);

        let tun_fqdn = TunSocksaddr::Fqdn {
            host: "example.org".to_string(),
            port: 8443,
        };
        let sing_fqdn = to_sing_socksaddr(&tun_fqdn);
        assert_eq!(to_tun_socksaddr(&sing_fqdn), tun_fqdn);

        let tun_buf = TunPacketBuf::from_slice_with_space(16, b"hello-tun", 24);
        let sing_buf = to_sing_packet_buf(tun_buf);
        assert_eq!(sing_buf.front_headroom(), 16);
        assert_eq!(sing_buf.as_slice(), b"hello-tun");
        let back = to_tun_packet_buf(sing_buf);
        assert_eq!(back.front_headroom(), 16);
        assert_eq!(back.as_slice(), b"hello-tun");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tokio_tun_stream_and_stack_dialer_roundtrip() {
        let wire = VirtualWire::pair(1500);
        let tun_client = Arc::clone(&wire.a) as Arc<dyn Tun>;
        let tun_proxy = Arc::clone(&wire.b) as Arc<dyn Tun>;

        let client_opts = Options {
            inet4_address: vec![
                IpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 24).unwrap(),
            ],
            mtu: 1500,
            ..Options::default()
        };
        let proxy_opts = Options {
            inet4_address: vec![
                IpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 24).unwrap(),
            ],
            mtu: 1500,
            ..Options::default()
        };

        let client_stack = Go::new(StackOptions::new(tun_client, client_opts)).unwrap();

        let bridge = TokioHandlerBridge::new(
            tokio::runtime::Handle::current(),
            Arc::new(EchoAsyncHandler),
        );
        let mut proxy_stack_opts = StackOptions::new(tun_proxy, proxy_opts);
        proxy_stack_opts.udp_timeout = Duration::from_secs(10);
        proxy_stack_opts.handler = Some(bridge);
        let proxy_stack = Go::new(proxy_stack_opts).unwrap();

        proxy_stack.start().unwrap();
        client_stack.start().unwrap();

        let dialer = SingStackDialer::new(
            Arc::clone(&client_stack),
            Some(Ipv4Addr::new(10, 0, 0, 1)),
            None,
        );
        let cancel = sing::CancelToken::new();
        let dst = sing::Socksaddr::from_socket_addr("1.1.1.1:80".parse().unwrap());
        let mut stream = dialer.dial_stream(&cancel, &dst).await.unwrap();
        stream.write_all(b"ping-tokio-tun").await.unwrap();
        stream.flush().await.unwrap();
        let mut out = [0u8; 14];
        stream.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"ping-tokio-tun");
        drop(stream);

        client_stack.close().unwrap();
        proxy_stack.close().unwrap();
    }

    struct RelayToUpstreamHandler {
        upstream_addr: SocketAddr,
    }

    #[async_trait]
    impl AsyncTunHandler for RelayToUpstreamHandler {
        async fn handle_tcp_connection(
            &self,
            _cancel: sing::CancelToken,
            mut inbound_stream: BoxStream,
            _source: sing::Socksaddr,
            _destination: sing::Socksaddr,
        ) -> io::Result<()> {
            let mut upstream = tokio::net::TcpStream::connect(self.upstream_addr).await?;
            let _ = tokio::io::copy_bidirectional(&mut inbound_stream, &mut upstream).await?;
            Ok(())
        }

        async fn handle_udp_connection(
            &self,
            _cancel: sing::CancelToken,
            conn: ArcPacketConn,
            _source: sing::Socksaddr,
            _destination: sing::Socksaddr,
        ) -> io::Result<()> {
            let mut buf = sing::PacketBuf::new_packet();
            let peer = conn.read_packet(&mut buf).await?;
            conn.write_packet(buf, &peer).await?;
            Ok(())
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn system_tcp_stream_copy_bidirectional_never_starves_tokio_workers() {
        // Upstream server simulating Trojan/TLS: reads ClientHello, pauses briefly while inbound
        // has Recv-Q=0, then sends a 5 KB ServerHello, then reads HTTP request and sends reply.
        let upstream_lis = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_lis.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut srv, _)) = upstream_lis.accept().await {
                tokio::spawn(async move {
                    let mut hello = [0u8; 12];
                    if srv.read_exact(&mut hello).await.is_err() {
                        return;
                    }
                    assert_eq!(&hello, b"CLIENT_HELLO");
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    let server_hello = vec![0xABu8; 5336];
                    if srv.write_all(&server_hello).await.is_err() {
                        return;
                    }
                    let mut req = [0u8; 8];
                    if srv.read_exact(&mut req).await.is_err() {
                        return;
                    }
                    assert_eq!(&req, b"GET / OK");
                    let _ = srv.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
                    let _ = srv.shutdown().await;
                });
            }
        });

        let bridge = TokioHandlerBridge::new(
            tokio::runtime::Handle::current(),
            Arc::new(RelayToUpstreamHandler { upstream_addr }),
        );

        // Simulate SystemTcpAcceptor delivering 16 concurrent blocking `StdTcpStreamConn`s
        // onto a 2-worker Tokio runtime (8x oversubscription!).
        let nat_lis = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let nat_addr = nat_lis.local_addr().unwrap();
        let bridge_accept = Arc::clone(&bridge);
        std::thread::spawn(move || {
            for _ in 0..16 {
                let (std_srv, peer) = nat_lis.accept().unwrap();
                let _ = std_srv.set_nonblocking(false);
                let conn = sing_tun_stack::StdTcpStreamConn::new(std_srv).unwrap();
                bridge_accept.new_connection_ex(
                    TunCancelToken::new(),
                    Box::new(conn),
                    TunSocksaddr::Ip(peer),
                    TunSocksaddr::Ip(upstream_addr),
                    None,
                );
            }
        });

        let mut tasks = Vec::new();
        for _ in 0..16 {
            tasks.push(tokio::spawn(async move {
                let mut cli = tokio::net::TcpStream::connect(nat_addr).await.unwrap();
                cli.write_all(b"CLIENT_HELLO").await.unwrap();
                // Client now waits for 5,336-byte ServerHello while `inbound_stream` has Recv-Q=0!
                let mut sh = vec![0u8; 5336];
                cli.read_exact(&mut sh).await.unwrap();
                assert!(sh.iter().all(|&b| b == 0xAB));
                cli.write_all(b"GET / OK").await.unwrap();
                let mut resp = Vec::new();
                cli.read_to_end(&mut resp).await.unwrap();
                assert_eq!(resp, b"HTTP/1.1 200 OK\r\n\r\n");
            }));
        }

        // Verify all 16 relays + runtime timer complete within 2 seconds without starving the 2 workers!
        tokio::time::timeout(Duration::from_secs(2), async {
            for t in tasks {
                t.await.unwrap();
            }
        })
        .await
        .expect("Tokio worker threads must never block in StdTcpStreamConn::poll_read");
    }
}
