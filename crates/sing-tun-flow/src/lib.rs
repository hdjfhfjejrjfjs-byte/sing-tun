#![deny(unsafe_code)]
//! `sing-tun-flow`: Stateful L3/L4 flow engine, incremental NAT rewriting, MSS clamping,
//! fragment tracking, ICMP error / TCP RST synthesis, DNS hijacking, `UDPNat`, and `UDPEgress`.

pub mod dispatcher;
pub mod dns;
pub mod fragment;
pub mod icmp_error;
pub mod mtu;
pub mod nat;
pub mod parser;
pub mod reject;
pub mod rewrite;
pub mod udp_egress;
pub mod udp_nat;

// Re-export core flow types for downstream convenience.
pub use sing_tun_core::{
    FlowAction, FlowCloseReason, FlowHandle, FlowTracker, FlowVerdict, NATFiltering, NATMapping,
    Port, Return, SelectorRange, TrackerFactory,
};

pub use dispatcher::{
    ActionAccept, ActionBypass, ActionDrop, ActionFlow, ActionHijackDNS, ActionReject,
    ForwardDispatcher, ForwardFrameMeta, ForwardStage, ForwardWriteback, PortReturn,
    DEFAULT_ICMP_TIMEOUT, DEFAULT_UDP_TIMEOUT, FLOW_HOLD_CAPACITY, FLOW_HOLD_PER_FLOW,
    FLOW_STAGE_CAPACITY, FLOW_SWEEP_INTERVAL, FLOW_SWEEP_LIMIT, FLOW_TABLE_CAPACITY,
    FLOW_TOMBSTONE_TIMEOUT, TCP_CLOSING_TIMEOUT, TCP_ESTABLISHED_TIMEOUT, TCP_TRANSITORY_TIMEOUT,
};
pub use dns::{hijack_dns_packet, DnsResponseWriter};
pub use fragment::{
    parse_fragment, parse_fragment_packet, FragmentEntry, FragmentInfo, FragmentKey, FragmentTable,
    FRAGMENT_SWEEP_INTERVAL, FRAGMENT_TABLE_CAPACITY, FRAGMENT_TIMEOUT,
};
pub use icmp_error::{build_icmp_error, IcmpError, SYNTHESIZED_TTL};
pub use mtu::{
    build_packet_too_big, fragment_ipv4_packet, fragment_ipv6_packet, gso_split, tcp_segment_size,
    GsoOptions, GsoType, SEGMENT_RETAIN_COUNT,
};
pub use nat::{
    acquire_port_nat, release_port_nat, within_ranges, NatShard, PortNAT, NAT_DEFAULT_RANGE,
    NAT_SELECTOR_MAX, NAT_SELECTOR_MIN,
};
pub use parser::{
    ip_transport_protocol, is_icmp_protocol, parse_embedded, parse_forward_packet,
    skip_ipv6_ext_headers_offset, EmbeddedPacket, FlowKey, ForwardPacket,
};
pub use reject::{build_reject_admin_prohibited, build_reject_packet, build_reject_parsed};
pub use rewrite::{
    apply_rewrite, apply_rewrite_addresses, apply_rewrite_parsed, apply_rewrite_raw,
    apply_rewrite_raw_parsed, clamp_tcp_mss, clamp_tcp_mss_parsed, recompute_checksums,
    recompute_checksums_parsed, rewrite_embedded_destination, rewrite_embedded_inner_destination,
    rewrite_embedded_inner_source, rewrite_embedded_source, RewriteRule,
};
pub use udp_egress::{
    SocketControlFunc, UDPEgress, UDPEgressConn, UDPEgressOptions, UDPEgressPool,
    UDPEgressPoolOptions, UDPEgressSpec, UDP_EGRESS_BUFFER_SIZE,
};
pub use udp_nat::{
    UDPNat, UDPNatConn, UDPNatOptions, UDPNatPrepareFunc, UDPNatPrepareResult, UdpNatEgressTable,
    DEFAULT_UDP_NAT_MAX_SIZE, DEFAULT_UDP_NAT_MAX_SIZE_IOS, UDP_NAT_EGRESS_LINEAR_THRESHOLD,
};
