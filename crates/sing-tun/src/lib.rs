//! `sing-tun` — Pure-Rust transparent proxy & userspace TCP/IP network stack library.
//!
//! Preserves 1:1 module, trait, struct, and behavioral parity with `github.com/sagernet/sing-tun`:
//! - Root module (`tun` package parity): [`new`], [`new_tun`], [`new_stack`], [`new_go`],
//!   [`new_gvisor`], [`new_system`], [`new_mixed`], [`new_auto_redirect`],
//!   [`new_network_update_monitor`], [`new_default_interface_monitor`], [`cleanup_leftovers`],
//!   [`Options`], [`Tun`], [`LinuxTUN`], [`DarwinTUN`], [`WinTun`], [`MemoryTun`], [`Stack`],
//!   [`StackOptions`], [`Handler`], [`FlowVerdict`], [`FlowAction`], [`ForwardDispatcher`],
//!   [`UDPNat`], [`UDPEgress`], [`AutoRedirect`], [`DefaultInterfaceMonitor`], etc.
//! - [`gtcpip`] module (`gtcpip`, `gtcpip/header`, `gtcpip/checksum`, `gtcpip/seqnum` parity).
//! - [`dnsinfo`] module (`dnsinfo` package parity).
//! - [`ping`] module (`ping` package parity).

pub mod sing_compat;
pub mod stacks;

/// `gtcpip` protocol headers, RFC 1071 checksums, and wrapping TCP sequence numbers.
pub mod gtcpip {
    pub use sing_tun_proto::checksum;
    pub use sing_tun_proto::header;
    pub use sing_tun_proto::seqnum;
    pub use sing_tun_proto::tcpip::*;
}

/// System DNS configuration reader & change watcher (`dnsinfo` package parity).
pub mod dnsinfo {
    pub use sing_tun_monitor::dnsinfo::*;
}

/// Privileged & unprivileged ICMPv4/ICMPv6 ping sockets and flow `Port` (`ping` package parity).
pub mod ping {
    pub use sing_tun_ping::*;
}

/// Android package UID & `sharedUserId` scanner (`packages*.go` parity).
pub mod packages {
    pub use sing_tun_monitor::packages::*;
}

/// L3/L4 flow engine, fragment tracker, NAT rewriter, `UDPNat`, and `UDPEgress`.
pub mod flow {
    pub use sing_tun_flow::*;
}

/// Cross-platform TUN drivers, GSO/GRO offload, `MemoryTun`, and `VirtualWire`.
pub mod device {
    pub use sing_tun_device::*;
}

/// Userspace TCP/IP & UDP stack primitives (`SlabArena`, `TimingWheel`, `Congestion`, `GoConn`, etc.).
pub mod stack {
    pub use sing_tun_stack::*;
}

/// Linux / Android `nftables`, `iptables`, `TPROXY`, `NFQueue`, `netns`, and leftover cleanup.
pub mod redirect {
    pub use sing_tun_redirect::*;
}

/// OS route & default egress interface monitors.
pub mod monitor {
    pub use sing_tun_monitor::monitor::*;
}

// ============================================================================
// Top-Level `package tun` 1:1 Re-exports
// ============================================================================

pub use sing_tun_core::*;

pub use sing_tun_device::{
    apply_addresses_resolving_conflicts, build_auto_route_ranges, build_excluded_ranges,
    conflicting_addresses, generate_guid_by_device_name, gso_split, is_recoverable_io_error,
    is_recoverable_read_error, new_tun, parse_virtio_read, resolve_address_conflicts,
    route_prefixes, segment_gso_packet, segment_virtio_frame, AddressHolder, DequeueCallback,
    GroFlags, GroTable, GsoOptions, GsoType, Guid, MemoryTun, MemoryTunOptions, OffloadError,
    OutboundClass, OutboundHandler, OutboundQueue, ReadRetry, RouteFunc, VirtioNetHdr, VirtualWire,
    VirtualWireConfig, VirtualWireStats, WeakMemoryTun, WireDirection, OFFLOAD_OFFSET,
    PACKET_OFFSET, VIRTIO_NET_HDR_LEN,
};

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub use sing_tun_device::NativeDarwinTun;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use sing_tun_device::NativeLinuxTun;

#[cfg(target_os = "windows")]
pub use sing_tun_device::NativeWindowsTun;

pub use sing_tun_flow::{
    acquire_port_nat, apply_rewrite, build_icmp_error, build_packet_too_big, build_reject_packet,
    clamp_tcp_mss, hijack_dns_packet, ip_transport_protocol, parse_embedded, parse_forward_packet,
    parse_fragment, recompute_checksums, release_port_nat, rewrite_embedded_destination,
    rewrite_embedded_source, DnsResponseWriter, EmbeddedPacket, FlowKey, ForwardDispatcher,
    ForwardFrameMeta, ForwardPacket, ForwardStage, ForwardWriteback, FragmentInfo, FragmentKey,
    FragmentTable, IcmpError, PortNAT, PortReturn, RewriteRule, UDPEgress, UDPEgressConn,
    UDPEgressOptions, UDPNat, UDPNatConn, UDPNatOptions, UDPNatPrepareFunc,
};

pub use sing_tun_monitor::monitor::{
    default_interface_changed, interface_networks, new_default_interface_monitor,
    new_network_update_monitor,
};
pub use sing_tun_monitor::packages::{
    new_package_manager, PackageManager, PackageManagerCallback, PackageManagerOptions,
};

pub use sing_tun_redirect::{cleanup_leftovers, new_auto_redirect};

pub use sing_tun_stack::{
    lookup_congestion_control, CongestionAlgorithm, GoConn, GoListener, GoStack, GoUdpConn,
    GoUdpSessionConn, LingerMode, SlabArena, SlabPool, SpliceOptions, SystemTcpAcceptor,
    SystemTcpAcceptorOptions, TcpNat, TcpSession, TimingWheel,
};

pub use stacks::{
    new_go, new_gvisor, new_mixed, new_stack, new_system, FilterAction, GVisor, Go,
    LinkEndpointFilter, Mixed, System, WITH_GVISOR,
};

/// Alias matching Go's `tun.New(options Options) (Tun, error)`.
#[inline]
pub fn new(options: Options) -> Result<Box<dyn Tun>> {
    new_tun(options)
}
