//! `sing-tun-stack`: 100% pure-Rust userspace TCP/IP & UDP protocol kernel (`Go` stack)
//! and `System`-stack TCP NAT + resilient accept recovery (`sing-tun` 1:1 port).

pub mod accept_recovery;
pub mod arena;
pub mod congestion;
pub mod conn;
pub mod engine;
pub mod packet;
pub mod profile;
pub mod rate;
pub mod ring;
pub mod system_nat;
pub mod udp;
pub mod wheel;

pub use accept_recovery::{
    temporary_accept_error, StdTcpStreamConn, SystemTcpAcceptor, SystemTcpAcceptorOptions,
};
pub use arena::{
    SlabArena, SlabBuf, SlabHolder, SlabPool, SLAB_CHUNK_SIZE, SLAB_CHUNK_SLABS, SLAB_SIZE,
};
pub use congestion::{
    go_cubic_root, lookup_congestion_control, AckFlags, AckSample, BbrMode, BbrState, CaEvent,
    CaState, CongestionAlgorithm, CubicState, FlightSummary, RexmitAction, TcpSenderCore,
};
pub use conn::{ConnPhase, GoConn, GoListener, LingerMode, SpliceOptions, SpliceWriteHalf};
pub use engine::{
    FnPacketSink, GoConnHandler, GoStack, MemoryTun, MemoryTunOptions, OutboundBatchCallback,
};
pub use packet::{
    build_icmp_error, build_no_flow_reset, encode_udp_packet, fragment_ipv4_packet,
    fragment_ipv6_packet, is_go_global_unicast, parse_forward_packet, rewrite_echo_reply_ipv4,
    rewrite_echo_reply_ipv6, FlowKey, IcmpErrorKind, ParsedPacket, SYNTHESIZED_TTL,
};
pub use rate::{
    ns_to_stamp, stamp_after, stamp_micros, DeliveryRateEstimator, MinMax, MinMaxSample,
    RateSample, TIME_UNIT_NS,
};
pub use ring::{
    ByteRange, DescriptorFlags, RangeSet, ReceiveRing, SackRange, Scoreboard, SendRing,
    SentDescriptor, SlabChain, MAX_OOO_RANGES, MAX_SACK_BLOCKS,
};
pub use system_nat::{
    rewrite_ipv4_tcp_headers, rewrite_ipv6_tcp_headers, TcpNat, TcpSession, NAT_PORT_START,
};
pub use udp::{
    DnsReplyWriter, GoUdpConn, GoUdpSessionConn, PacketSink, GO_UDP_RECEIVE_CAPACITY,
    GO_UDP_RECEIVE_MINIMUM,
};
pub use wheel::{
    TimerId, TimingWheel, WHEEL_LEVEL0_SLOTS, WHEEL_LEVEL1_SLOTS, WHEEL_LEVEL1_TICKS,
    WHEEL_ROTATION_TICKS, WHEEL_TICK_NS,
};
