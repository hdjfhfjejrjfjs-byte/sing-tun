use std::any::Any;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_io::{AsyncRead, AsyncWrite};

use crate::addr::{IpPrefix, Socksaddr};
use crate::buf::PacketBuf;
use crate::error::{Result, TunError};
use crate::flow::{FlowVerdict, NATFiltering, NATMapping};
use crate::iface::{
    default_interface_finder, default_logger, InterfaceFinder, Logger, NetInterface,
};
use crate::options::Options;

/// Cancellation context token mirroring Go's `context.Context`.
#[derive(Clone, Debug, Default)]
pub struct CancelToken {
    cancelled: Arc<AtomicBool>,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

/// Core TUN device trait (`tun.go:Tun`).
pub trait Tun: Read + Write + Send + Sync {
    fn name(&self) -> Result<String>;
    fn start(&self) -> Result<()>;
    fn close(&self) -> Result<()>;
    fn update_route_options(&self, tun_options: &Options) -> Result<()>;
    fn as_any(&self) -> &dyn Any;

    /// True if IPv6 is unavailable on the host adapter (e.g. Windows IPv6 disabled, `0d36e4b`).
    fn ipv6_unavailable(&self) -> bool {
        false
    }
}

pub type PacketReleaseFunc = Box<dyn FnOnce() + Send>;

/// Windows-specific TUN extension (`tun.go:WinTun`).
pub trait WinTun: Tun {
    fn read_packet(&self) -> Result<(Vec<u8>, PacketReleaseFunc)>;
}

/// Linux-specific batch TUN extension (`tun.go:LinuxTUN`).
pub trait LinuxTUN: Tun {
    fn front_headroom(&self) -> usize;
    fn batch_size(&self) -> usize;
    fn batch_read(
        &self,
        buffers: &mut [Vec<u8>],
        offset: usize,
        read_n: &mut [usize],
    ) -> Result<usize>;
    fn batch_write(&self, buffers: &[&[u8]], offset: usize) -> Result<usize>;
    fn tx_checksum_offload(&self) -> bool;
    fn flush_dns_cache(&self);
}

/// Darwin/iOS-specific batch TUN extension (`tun.go:DarwinTUN`).
pub trait DarwinTUN: Tun {
    fn batch_read(&self, front_headroom: usize, rear_headroom: usize) -> Result<Vec<PacketBuf>>;
    fn batch_write(&self, buffers: &[PacketBuf]) -> Result<()>;
}

/// Outbound packet writer passed to DNS hijacking and UDP handlers (`N.PacketWriter`).
pub trait PacketWriter: Send + Sync {
    fn write_packet(&self, payload: &[u8], destination: &Socksaddr) -> Result<()>;
}

/// Bidirectional TCP connection delivered to `Handler::new_connection_ex`,
/// supporting both synchronous `std::io::{Read, Write}` and `futures_io::{AsyncRead, AsyncWrite}`.
pub trait TcpStreamConn: Read + Write + AsyncRead + AsyncWrite + Unpin + Send + Sync {
    fn local_addr(&self) -> SocketAddr;
    fn remote_addr(&self) -> SocketAddr;
    fn set_deadline(&self, deadline: Option<Instant>) -> io::Result<()>;
    fn set_read_deadline(&self, deadline: Option<Instant>) -> io::Result<()>;
    fn set_write_deadline(&self, deadline: Option<Instant>) -> io::Result<()>;
    fn set_no_delay(&self, no_delay: bool) -> io::Result<()> {
        let _ = no_delay;
        Ok(())
    }
    fn set_keep_alive(&self, keep_alive: Option<Duration>) -> io::Result<()> {
        let _ = keep_alive;
        Ok(())
    }
    fn set_linger(&self, linger: Option<Duration>) -> io::Result<()> {
        let _ = linger;
        Ok(())
    }
    fn close_read(&self) -> io::Result<()>;
    fn close_write(&self) -> io::Result<()>;
    fn close_conn(&self) -> io::Result<()>;

    /// Extracts or clones the underlying OS `std::net::TcpStream` when this connection is backed
    /// by a kernel TCP socket (`System` stack or `AutoRedirect`), allowing Tokio adapters to
    /// register it directly with the OS reactor (`kqueue` / `epoll` / `IOCP`) without blocking
    /// async worker threads.
    fn take_std_tcp_stream(&mut self) -> Option<io::Result<std::net::TcpStream>> {
        None
    }
}

/// Bidirectional UDP session packet connection delivered to `Handler::new_packet_connection_ex`
/// (`N.PacketConn`).
pub trait UdpPacketConn: PacketWriter {
    fn read_packet(&self) -> Result<(Vec<u8>, Socksaddr)>;
    fn try_read_packet(&self) -> Result<Option<(Vec<u8>, Socksaddr)>>;
    fn local_addr(&self) -> SocketAddr;
    fn set_read_deadline(&self, deadline: Option<Instant>) -> io::Result<()>;
    fn close_conn(&self) -> io::Result<()>;

    /// Returns `true` when [`Self::poll_read_packet`] registers `cx.waker()` natively so async
    /// callers can await packets without `spawn_blocking`.
    fn supports_async_poll(&self) -> bool {
        false
    }

    /// Non-blocking waker-registered packet poll for async runtimes.
    fn poll_read_packet(
        &self,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(Vec<u8>, Socksaddr)>> {
        match self.try_read_packet() {
            Ok(Some(item)) => std::task::Poll::Ready(Ok(item)),
            Ok(None) => std::task::Poll::Pending,
            Err(e) => std::task::Poll::Ready(Err(e)),
        }
    }
}

pub type CloseHandlerFunc = Box<dyn FnOnce(Option<TunError>) + Send>;

/// Upstream traffic handler (`tun.go:Handler`).
pub trait Handler: Send + Sync {
    /// Returns `true` when `new_connection_ex` and `new_packet_connection_ex` spawn tasks
    /// asynchronously without blocking the caller thread (e.g. `TokioHandlerBridge`).
    fn is_async_dispatch(&self) -> bool {
        false
    }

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

    fn new_dns_packet(
        &self,
        payload: &[u8],
        source: Socksaddr,
        destination: Socksaddr,
        writer: Arc<dyn PacketWriter>,
    ) {
        let _ = (payload, source, destination, writer);
    }

    fn new_connection_ex(
        &self,
        ctx: CancelToken,
        conn: Box<dyn TcpStreamConn>,
        source: Socksaddr,
        destination: Socksaddr,
        on_close: Option<CloseHandlerFunc>,
    );

    fn new_packet_connection_ex(
        &self,
        ctx: CancelToken,
        conn: Arc<dyn UdpPacketConn>,
        source: Socksaddr,
        destination: Socksaddr,
        on_close: Option<CloseHandlerFunc>,
    );
}

/// Memory pressure levels reported by the host (`stack.go:MemoryPressure`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(u8)]
pub enum MemoryPressure {
    #[default]
    None = 0,
    Warning = 1,
    Critical = 2,
}

/// Userspace / system network stack interface (`stack.go:Stack`).
pub trait Stack: Send + Sync {
    fn start(&self) -> Result<()>;
    fn reset_network(&self);
    fn close(&self) -> Result<()>;
}

/// Options for constructing a `Stack` (`stack.go:StackOptions`).
pub struct StackOptions {
    pub context: CancelToken,
    pub tun: Arc<dyn Tun>,
    pub tun_options: Options,
    pub udp_timeout: Duration,
    pub icmp_timeout: Duration,
    pub udp_mapping: NATMapping,
    pub udp_filtering: NATFiltering,
    pub udp_nat_max: u32,
    pub handler: Option<Arc<dyn Handler>>,
    pub logger: Arc<dyn Logger>,
    pub forwarder_bind_interface: bool,
    pub include_all_networks: bool,
    pub interface_finder: Arc<dyn InterfaceFinder>,
    pub memory_pressure: Option<Arc<dyn Fn() -> MemoryPressure + Send + Sync>>,
    pub tcp_congestion_control: String,
}

impl StackOptions {
    pub fn new(tun: Arc<dyn Tun>, tun_options: Options) -> Self {
        Self {
            context: CancelToken::new(),
            tun,
            tun_options,
            udp_timeout: Duration::from_secs(300),
            icmp_timeout: Duration::from_secs(60),
            udp_mapping: NATMapping::EndpointIndependent,
            udp_filtering: NATFiltering::EndpointIndependent,
            udp_nat_max: 0,
            handler: None,
            logger: default_logger(),
            forwarder_bind_interface: false,
            include_all_networks: false,
            interface_finder: default_interface_finder(),
            memory_pressure: None,
            tcp_congestion_control: String::new(),
        }
    }
}

pub const FLAG_ANDROID_VPN_UPDATE: i32 = 1 << 0;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CallbackToken(pub u64);

pub type NetworkUpdateCallback = Arc<dyn Fn() + Send + Sync>;
pub type DefaultInterfaceUpdateCallback = Arc<dyn Fn(Option<&NetInterface>, i32) + Send + Sync>;

/// OS network change monitor (`monitor.go:NetworkUpdateMonitor`).
pub trait NetworkUpdateMonitor: Send + Sync {
    fn start(&self) -> Result<()>;
    fn close(&self) -> Result<()>;
    fn register_callback(&self, callback: NetworkUpdateCallback) -> CallbackToken;
    fn unregister_callback(&self, token: CallbackToken);
}

/// Default egress interface monitor (`monitor.go:DefaultInterfaceMonitor`).
pub trait DefaultInterfaceMonitor: Send + Sync {
    fn start(&self) -> Result<()>;
    fn close(&self) -> Result<()>;
    fn default_interface(&self) -> Option<NetInterface>;
    fn override_android_vpn(&self) -> bool;
    fn android_vpn_enabled(&self) -> bool;
    fn register_callback(&self, callback: DefaultInterfaceUpdateCallback) -> CallbackToken;
    fn unregister_callback(&self, token: CallbackToken);
    fn register_my_interface(&self, interface_name: &str);
    fn my_interfaces(&self) -> Vec<String>;
}

#[derive(Clone)]
pub struct DefaultInterfaceMonitorOptions {
    pub interface_finder: Arc<dyn InterfaceFinder>,
    pub override_android_vpn: bool,
    pub under_network_extension: bool,
}

impl Default for DefaultInterfaceMonitorOptions {
    fn default() -> Self {
        Self {
            interface_finder: default_interface_finder(),
            override_android_vpn: false,
            under_network_extension: false,
        }
    }
}

/// Linux / Android transparent redirect controller (`redirect.go:AutoRedirect`).
pub trait AutoRedirect: Send + Sync {
    fn start(&self) -> Result<()>;
    fn close(&self) -> Result<()>;
    fn update_route_address_set(&self) -> Result<()>;
}

pub trait AutoRedirectHandler: Send + Sync {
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

    fn new_connection_ex(
        &self,
        ctx: CancelToken,
        conn: Box<dyn TcpStreamConn>,
        source: Socksaddr,
        destination: Socksaddr,
        on_close: Option<CloseHandlerFunc>,
    );
}

pub type RouteAddressSetFunc =
    Arc<dyn Fn() -> Result<(Vec<IpPrefix>, Vec<IpPrefix>)> + Send + Sync>;

pub struct AutoRedirectOptions {
    pub tun_options: Options,
    pub context: CancelToken,
    pub handler: Arc<dyn AutoRedirectHandler>,
    pub logger: Arc<dyn Logger>,
    pub network_monitor: Option<Arc<dyn NetworkUpdateMonitor>>,
    pub interface_finder: Arc<dyn InterfaceFinder>,
    pub table_name: String,
    pub disable_nftables: bool,
    pub custom_redirect_port: Option<Arc<dyn Fn() -> u16 + Send + Sync>>,
    pub custom_redirect_listener_fd: Option<Arc<dyn Fn() -> Result<i32> + Send + Sync>>,
    pub route_address_set: Option<RouteAddressSetFunc>,
    pub android_vpn_service: bool,
}
