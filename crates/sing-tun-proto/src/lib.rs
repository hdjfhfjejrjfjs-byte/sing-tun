#![forbid(unsafe_code)]
//! `sing-tun-proto`: 100% safe, zero-panic network protocol primitives, RFC 1071 checksums,
//! TCP wrapping sequence numbers, and bounds-checked IPv4 / IPv6 / TCP / UDP / ICMP / NDP / Ethernet
//! packet header views (`gtcpip` 1:1 port).

pub mod checksum;
pub mod header;
pub mod seqnum;
pub mod tcpip;

/// Compatibility alias matching Go's `gtcpip` root package name.
pub use tcpip as gtcpip;

pub use tcpip::{
    Address, AddressMask, AddressWithPrefix, Error, LinkAddress, MonotonicTime,
    NetworkProtocolNumber, Subnet, TransportProtocolNumber,
};
