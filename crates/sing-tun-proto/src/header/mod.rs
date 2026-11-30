//! Safe, bounds-checked network and transport protocol header views and encoders (`gtcpip/header` parity).

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::tcpip::{self, Address, LinkAddress, NetworkProtocolNumber, TransportProtocolNumber};

pub mod eth;
pub mod icmpv4;
pub mod icmpv6;
pub mod ipv4;
pub mod ipv6;
pub mod ndp;
pub mod tcp;
pub mod udp;

pub use crate::checksum::pseudo_header_checksum;

pub use eth::{
    ethernet_address_from_multicast_ipv4_address, ethernet_address_from_multicast_ipv6_address,
    is_multicast_ethernet_address, is_valid_unicast_ethernet_address, Ethernet, EthernetFields,
    EthernetMut, ETHERNET_BROADCAST_ADDRESS, ETHERNET_PROTOCOL_ALL, ETHERNET_PROTOCOL_PUP,
    UNSPECIFIED_ETHERNET_ADDRESS,
};
pub use icmpv4::{icmpv4_checksum, Icmpv4, Icmpv4Code, Icmpv4Mut, Icmpv4Type};
pub use icmpv6::{
    icmpv6_checksum, icmpv6_checksum_params, Icmpv6, Icmpv6ChecksumParams, Icmpv6Code, Icmpv6Mut,
    Icmpv6Type,
};
pub use ipv4::{
    is_v4_link_local_multicast_address, is_v4_link_local_unicast_address, is_v4_loopback_address,
    is_v4_multicast_address, Ipv4, Ipv4Fields, Ipv4Mut, IPV4_ALL_ROUTERS_GROUP, IPV4_ALL_SYSTEMS,
    IPV4_ANY, IPV4_BROADCAST, IPV4_FLAG_DONT_FRAGMENT, IPV4_FLAG_MORE_FRAGMENTS, IPV4_IHL_STRIDE,
    IPV4_LOOPBACK, IPV4_TOTAL_LEN_OFFSET,
};
pub use ipv6::{
    ethernet_address_to_modified_eui64, is_solicited_node_addr, is_v4_mapped_address,
    is_v6_link_local_multicast_address, is_v6_link_local_unicast_address, is_v6_loopback_address,
    is_v6_multicast_address, is_v6_unicast_address, link_local_addr, skip_ipv6_extension_headers,
    solicited_node_addr, Ipv6, Ipv6Fields, Ipv6Fragment, Ipv6FragmentMut, Ipv6Mut,
    IPV6_ALL_NODES_MULTICAST, IPV6_ALL_ROUTERS_LINK_LOCAL_MULTICAST, IPV6_ANY, IPV6_LOOPBACK,
    IPV6_NEXT_HEADER_OFFSET, IPV6_PAYLOAD_LEN_OFFSET,
};
pub use tcp::{
    acceptable, add_tcp_option_padding, encode_mss_option, encode_nop, encode_sack_blocks,
    encode_sack_permitted_option, encode_ts_option, encode_ws_option, parse_syn_options,
    parse_tcp_options, SackBlock, Tcp, TcpFields, TcpFlags, TcpMut, TcpOptions, TcpSynOptions,
    TCP_ACK_NUM_OFFSET, TCP_CHECKSUM_OFFSET, TCP_DATA_OFFSET, TCP_DST_PORT_OFFSET, TCP_FLAG_ACK,
    TCP_FLAG_CWR, TCP_FLAG_ECE, TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_RST, TCP_FLAG_SYN,
    TCP_FLAG_URG, TCP_OPTION_EOL, TCP_OPTION_MSS, TCP_OPTION_MSS_LENGTH, TCP_OPTION_NOP,
    TCP_OPTION_SACK, TCP_OPTION_SACK_PERMITTED, TCP_OPTION_SACK_PERMITTED_LENGTH, TCP_OPTION_TS,
    TCP_OPTION_TS_LENGTH, TCP_OPTION_WS, TCP_OPTION_WS_LENGTH, TCP_SEQ_NUM_OFFSET,
    TCP_SRC_PORT_OFFSET, TCP_URGENT_PTR_OFFSET, TCP_WIN_SIZE_OFFSET,
};
pub use udp::{udp_valid, Udp, UdpFields, UdpMut};

// ============================================================================
// Protocol Versions, Header Sizes, MTUs, and Protocol Numbers
// ============================================================================

/// IPv4 version number (`4`).
pub const IPV4_VERSION: u8 = 4;

/// IPv6 version number (`6`).
pub const IPV6_VERSION: u8 = 6;

/// Minimum valid IPv4 header size in bytes (`20`).
pub const IPV4_MINIMUM_SIZE: usize = 20;

/// Maximum IPv4 header size in bytes (`15 * 4 = 60`).
pub const IPV4_MAXIMUM_HEADER_SIZE: usize = 60;

/// Maximum IPv4 options size in bytes (`40`).
pub const IPV4_MAXIMUM_OPTIONS_SIZE: usize = IPV4_MAXIMUM_HEADER_SIZE - IPV4_MINIMUM_SIZE;

/// Maximum IPv4 payload size in bytes (`65536`).
pub const IPV4_MAXIMUM_PAYLOAD_SIZE: usize = 65536;

/// Minimum payload bytes carried by the first IPv4 fragment (`8`).
pub const MIN_IP_FRAGMENT_PAYLOAD_SIZE: usize = 8;

/// IPv4 address size in bytes (`4`).
pub const IPV4_ADDRESS_SIZE: usize = tcpip::IPV4_ADDRESS_SIZE;

/// IPv4 address size in bits (`32`).
pub const IPV4_ADDRESS_SIZE_BITS: usize = 32;

/// Minimum MTU required by IPv4 per RFC 791 section 3.2 (`68`).
pub const IPV4_MINIMUM_MTU: usize = 68;

/// Minimum datagram size every IPv4 host must be able to process/reassemble (`576`).
pub const IPV4_MINIMUM_PROCESSABLE_DATAGRAM_SIZE: usize = 576;

/// Fixed/minimum IPv6 header size in bytes (`40`).
pub const IPV6_MINIMUM_SIZE: usize = 40;

/// Alias for [`IPV6_MINIMUM_SIZE`].
pub const IPV6_FIXED_HEADER_SIZE: usize = IPV6_MINIMUM_SIZE;

/// IPv6 address size in bytes (`16`).
pub const IPV6_ADDRESS_SIZE: usize = tcpip::IPV6_ADDRESS_SIZE;

/// IPv6 address size in bits (`128`).
pub const IPV6_ADDRESS_SIZE_BITS: usize = 128;

/// Maximum IPv6 payload size in bytes excluding jumbograms (`65535`).
pub const IPV6_MAXIMUM_PAYLOAD_SIZE: usize = 65535;

/// Minimum link MTU required by IPv6 per RFC 8200 section 5 (`1280`).
pub const IPV6_MINIMUM_MTU: usize = 1280;

/// Size of an IPv6 Fragment Extension Header in bytes (`8`).
pub const IPV6_FRAGMENT_HEADER_SIZE: usize = 8;

/// Minimum TCP header size in bytes (`20`).
pub const TCP_MINIMUM_SIZE: usize = 20;

/// Maximum TCP options size in bytes (`40`).
pub const TCP_OPTIONS_MAXIMUM_SIZE: usize = 40;

/// Maximum TCP header size in bytes (`60`).
pub const TCP_MAXIMUM_HEADER_SIZE: usize = TCP_MINIMUM_SIZE + TCP_OPTIONS_MAXIMUM_SIZE;

/// Alias for [`TCP_MAXIMUM_HEADER_SIZE`] (`gtcpip` `TCPHeaderMaximumSize`).
pub const TCP_HEADER_MAXIMUM_SIZE: usize = TCP_MAXIMUM_HEADER_SIZE;

/// Maximum total header size across all layers for TCP (`160`).
pub const TCP_TOTAL_HEADER_MAXIMUM_SIZE: usize = 160;

/// Maximum TCP MSS (`0xffff - 40 = 65495`).
pub const TCP_MAXIMUM_MSS: u16 = 0xffff - 40;

/// Default TCP send MSS when peer omits the MSS option (`536`, RFC 1122).
pub const TCP_DEFAULT_MSS: u16 = 536;

/// Minimum sender MSS (`48`, matching Linux `TCP_MIN_SND_MSS` and `gtcpip`).
pub const TCP_MINIMUM_SEND_MSS: u16 =
    (TCP_OPTIONS_MAXIMUM_SIZE + MIN_IP_FRAGMENT_PAYLOAD_SIZE) as u16;

/// Minimum acceptable MSS (`88`, matching `gtcpip` `TCPMinimumMSS`).
pub const TCP_MINIMUM_MSS: u16 =
    (IPV4_MAXIMUM_HEADER_SIZE + TCP_MAXIMUM_HEADER_SIZE + MIN_IP_FRAGMENT_PAYLOAD_SIZE
        - IPV4_MINIMUM_SIZE
        - TCP_MINIMUM_SIZE) as u16;

/// Maximum allowed TCP window scale shift (`14`, RFC 1323).
pub const MAX_WND_SCALE: u8 = 14;

/// Maximum number of SACK blocks in a single TCP option field (`4`).
pub const TCP_MAX_SACK_BLOCKS: usize = 4;

/// Minimum UDP header size in bytes (`8`).
pub const UDP_MINIMUM_SIZE: usize = 8;

/// Maximum UDP packet size in bytes (`65535`).
pub const UDP_MAXIMUM_PACKET_SIZE: usize = 0xffff;

/// Minimum ICMPv4 packet size in bytes (`8`).
pub const ICMPV4_MINIMUM_SIZE: usize = 8;

/// Start offset of ICMPv4 payload (`8`).
pub const ICMPV4_PAYLOAD_OFFSET: usize = 8;

/// Minimum transport bytes included in ICMPv4 error payloads (`8`, RFC 792).
pub const ICMPV4_MINIMUM_ERROR_PAYLOAD_SIZE: usize = 8;

/// Size of the fixed ICMPv6 header (Type, Code, Checksum = `4` bytes).
pub const ICMPV6_HEADER_SIZE: usize = 4;

/// Minimum valid ICMPv6 packet size in bytes (`8`).
pub const ICMPV6_MINIMUM_SIZE: usize = 8;

/// Start offset of ICMPv6 Echo/Error payload (`8`).
pub const ICMPV6_PAYLOAD_OFFSET: usize = 8;

/// Size of an ICMPv6 error message header before the embedded packet (`8`, RFC 4443).
pub const ICMPV6_ERROR_HEADER_SIZE: usize = 8;

/// Required IPv6 Hop Limit for NDP messages (`255`, RFC 4861).
pub const NDP_HOP_LIMIT: u8 = 255;

/// Minimum Ethernet frame header size in bytes (`14`).
pub const ETHERNET_MINIMUM_SIZE: usize = 14;

/// Maximum Ethernet frame header size including 802.1Q tag (`18`).
pub const ETHERNET_MAXIMUM_SIZE: usize = 18;

/// Size of an Ethernet MAC address in bytes (`6`).
pub const ETHERNET_ADDRESS_SIZE: usize = LinkAddress::UNSPECIFIED.0.len();

/// Maximum supported IP packet size excluding jumbograms (`0xffff + 2 * 40 = 65615`).
pub const MAX_IP_PACKET_SIZE: usize = 0xffff + 2 * IPV6_MINIMUM_SIZE;

/// TCP transport protocol number (`6`).
pub const TCP_PROTOCOL_NUMBER: TransportProtocolNumber = 6;

/// UDP transport protocol number (`17`).
pub const UDP_PROTOCOL_NUMBER: TransportProtocolNumber = 17;

/// ICMPv4 transport protocol number (`1`).
pub const ICMPV4_PROTOCOL_NUMBER: TransportProtocolNumber = 1;

/// ICMPv6 transport protocol number (`58`).
pub const ICMPV6_PROTOCOL_NUMBER: TransportProtocolNumber = 58;

/// IPv4 EtherType network protocol number (`0x0800`).
pub const IPV4_PROTOCOL_NUMBER: NetworkProtocolNumber = 0x0800;

/// IPv6 EtherType network protocol number (`0x86dd`).
pub const IPV6_PROTOCOL_NUMBER: NetworkProtocolNumber = 0x86dd;

// IPv6 Extension Header Identifiers (RFC 8200)

/// IPv6 Hop-by-Hop Options extension header ID (`0`).
pub const HOP_BY_HOP: u8 = 0;

/// IPv6 Routing extension header ID (`43`).
pub const ROUTING: u8 = 43;

/// IPv6 Fragment extension header ID (`44`).
pub const FRAGMENT: u8 = 44;

/// IPv6 No Next Header identifier (`59`).
pub const NO_NEXT_HEADER: u8 = 59;

/// IPv6 Destination Options extension header ID (`60`).
pub const DESTINATION_OPTIONS: u8 = 60;

/// Descriptive alias for [`HOP_BY_HOP`].
pub const IPV6_HOP_BY_HOP_EXT_HDR_ID: u8 = HOP_BY_HOP;

/// Descriptive alias for [`ROUTING`].
pub const IPV6_ROUTING_EXT_HDR_ID: u8 = ROUTING;

/// Descriptive alias for [`FRAGMENT`].
pub const IPV6_FRAGMENT_EXT_HDR_ID: u8 = FRAGMENT;

/// Descriptive alias for [`FRAGMENT`] (`gtcpip` `IPv6FragmentHeader`).
pub const IPV6_FRAGMENT_HEADER: u8 = FRAGMENT;

/// Descriptive alias for [`NO_NEXT_HEADER`].
pub const IPV6_NO_NEXT_HEADER_ID: u8 = NO_NEXT_HEADER;

/// Descriptive alias for [`DESTINATION_OPTIONS`].
pub const IPV6_DESTINATION_OPTIONS_EXT_HDR_ID: u8 = DESTINATION_OPTIONS;

/// Reserved experimental IPv6 extension header identifier (`254`).
pub const IPV6_UNKNOWN_EXT_HDR_ID: u8 = 254;

/// Extracts the 4-bit IP version (`pkt[0] >> 4`), returning `0` if `pkt` is empty.
///
/// Never panics on any input.
#[inline]
pub const fn ip_version(pkt: &[u8]) -> u8 {
    match pkt.first() {
        Some(&b) => b >> 4,
        None => 0,
    }
}

// ============================================================================
// Ergonomic Address Conversion Traits
// ============================================================================

/// Converts various IP address representations into a [`tcpip::Address`].
pub trait IntoAddress {
    /// Converts `self` into a [`tcpip::Address`].
    fn into_tcpip_address(self) -> Address;
}

impl IntoAddress for Address {
    #[inline]
    fn into_tcpip_address(self) -> Address {
        self
    }
}

impl IntoAddress for &Address {
    #[inline]
    fn into_tcpip_address(self) -> Address {
        *self
    }
}

impl IntoAddress for Ipv4Addr {
    #[inline]
    fn into_tcpip_address(self) -> Address {
        Address::from_ipv4(self)
    }
}

impl IntoAddress for &Ipv4Addr {
    #[inline]
    fn into_tcpip_address(self) -> Address {
        Address::from_ipv4(*self)
    }
}

impl IntoAddress for Ipv6Addr {
    #[inline]
    fn into_tcpip_address(self) -> Address {
        Address::from_ipv6(self)
    }
}

impl IntoAddress for &Ipv6Addr {
    #[inline]
    fn into_tcpip_address(self) -> Address {
        Address::from_ipv6(*self)
    }
}

impl IntoAddress for IpAddr {
    #[inline]
    fn into_tcpip_address(self) -> Address {
        Address::from_ip_addr(self)
    }
}

impl IntoAddress for &IpAddr {
    #[inline]
    fn into_tcpip_address(self) -> Address {
        Address::from_ip_addr(*self)
    }
}

impl IntoAddress for [u8; 4] {
    #[inline]
    fn into_tcpip_address(self) -> Address {
        Address::from_4(self)
    }
}

impl IntoAddress for &[u8; 4] {
    #[inline]
    fn into_tcpip_address(self) -> Address {
        Address::from_4(*self)
    }
}

impl IntoAddress for [u8; 16] {
    #[inline]
    fn into_tcpip_address(self) -> Address {
        Address::from_16(self)
    }
}

impl IntoAddress for &[u8; 16] {
    #[inline]
    fn into_tcpip_address(self) -> Address {
        Address::from_16(*self)
    }
}

impl IntoAddress for &[u8] {
    #[inline]
    fn into_tcpip_address(self) -> Address {
        Address::from_slice(self)
    }
}

/// Converts IPv4 address types into `[u8; 4]`.
pub trait IntoIpv4Bytes {
    /// Extracts 4 IPv4 octets if valid.
    fn into_ipv4_bytes(self) -> Option<[u8; 4]>;
}

impl IntoIpv4Bytes for Ipv4Addr {
    #[inline]
    fn into_ipv4_bytes(self) -> Option<[u8; 4]> {
        Some(self.octets())
    }
}

impl IntoIpv4Bytes for &Ipv4Addr {
    #[inline]
    fn into_ipv4_bytes(self) -> Option<[u8; 4]> {
        Some(self.octets())
    }
}

impl IntoIpv4Bytes for [u8; 4] {
    #[inline]
    fn into_ipv4_bytes(self) -> Option<[u8; 4]> {
        Some(self)
    }
}

impl IntoIpv4Bytes for &[u8; 4] {
    #[inline]
    fn into_ipv4_bytes(self) -> Option<[u8; 4]> {
        Some(*self)
    }
}

impl IntoIpv4Bytes for Address {
    #[inline]
    fn into_ipv4_bytes(self) -> Option<[u8; 4]> {
        self.as_4()
    }
}

impl IntoIpv4Bytes for &Address {
    #[inline]
    fn into_ipv4_bytes(self) -> Option<[u8; 4]> {
        self.as_4()
    }
}

impl IntoIpv4Bytes for &[u8] {
    #[inline]
    fn into_ipv4_bytes(self) -> Option<[u8; 4]> {
        if self.len() == 4 {
            Some([self[0], self[1], self[2], self[3]])
        } else {
            None
        }
    }
}

/// Converts IPv6 address types into `[u8; 16]`.
pub trait IntoIpv6Bytes {
    /// Extracts 16 IPv6 octets if valid.
    fn into_ipv6_bytes(self) -> Option<[u8; 16]>;
}

impl IntoIpv6Bytes for Ipv6Addr {
    #[inline]
    fn into_ipv6_bytes(self) -> Option<[u8; 16]> {
        Some(self.octets())
    }
}

impl IntoIpv6Bytes for &Ipv6Addr {
    #[inline]
    fn into_ipv6_bytes(self) -> Option<[u8; 16]> {
        Some(self.octets())
    }
}

impl IntoIpv6Bytes for [u8; 16] {
    #[inline]
    fn into_ipv6_bytes(self) -> Option<[u8; 16]> {
        Some(self)
    }
}

impl IntoIpv6Bytes for &[u8; 16] {
    #[inline]
    fn into_ipv6_bytes(self) -> Option<[u8; 16]> {
        Some(*self)
    }
}

impl IntoIpv6Bytes for Address {
    #[inline]
    fn into_ipv6_bytes(self) -> Option<[u8; 16]> {
        self.as_16()
    }
}

impl IntoIpv6Bytes for &Address {
    #[inline]
    fn into_ipv6_bytes(self) -> Option<[u8; 16]> {
        self.as_16()
    }
}

impl IntoIpv6Bytes for &[u8] {
    #[inline]
    fn into_ipv6_bytes(self) -> Option<[u8; 16]> {
        if self.len() == 16 {
            let mut out = [0u8; 16];
            out.copy_from_slice(self);
            Some(out)
        } else {
            None
        }
    }
}

// ============================================================================
// Internal Zero-Panic Bounds-Checked Slice Helpers
// ============================================================================

#[inline]
pub(crate) fn read_u8(buf: &[u8], offset: usize) -> u8 {
    buf.get(offset).copied().unwrap_or(0)
}

#[inline]
pub(crate) fn read_u16_be(buf: &[u8], offset: usize) -> u16 {
    match buf.get(offset..offset.saturating_add(2)) {
        Some([b0, b1]) => u16::from_be_bytes([*b0, *b1]),
        _ => 0,
    }
}

#[inline]
pub(crate) fn read_u16_ne(buf: &[u8], offset: usize) -> u16 {
    match buf.get(offset..offset.saturating_add(2)) {
        Some([b0, b1]) => u16::from_ne_bytes([*b0, *b1]),
        _ => 0,
    }
}

#[inline]
pub(crate) fn read_u32_be(buf: &[u8], offset: usize) -> u32 {
    match buf.get(offset..offset.saturating_add(4)) {
        Some([b0, b1, b2, b3]) => u32::from_be_bytes([*b0, *b1, *b2, *b3]),
        _ => 0,
    }
}

#[inline]
pub(crate) fn read_4(buf: &[u8], offset: usize) -> [u8; 4] {
    match buf.get(offset..offset.saturating_add(4)) {
        Some([b0, b1, b2, b3]) => [*b0, *b1, *b2, *b3],
        _ => [0; 4],
    }
}

#[inline]
pub(crate) fn read_6(buf: &[u8], offset: usize) -> [u8; 6] {
    match buf.get(offset..offset.saturating_add(6)) {
        Some([b0, b1, b2, b3, b4, b5]) => [*b0, *b1, *b2, *b3, *b4, *b5],
        _ => [0; 6],
    }
}

#[inline]
pub(crate) fn read_16(buf: &[u8], offset: usize) -> [u8; 16] {
    if let Some(s) = buf.get(offset..offset.saturating_add(16)) {
        let mut out = [0u8; 16];
        out.copy_from_slice(s);
        out
    } else {
        [0; 16]
    }
}

#[inline]
pub(crate) fn write_u8(buf: &mut [u8], offset: usize, val: u8) {
    if let Some(slot) = buf.get_mut(offset) {
        *slot = val;
    }
}

#[inline]
pub(crate) fn write_u16_be(buf: &mut [u8], offset: usize, val: u16) {
    if let Some(dst) = buf.get_mut(offset..offset.saturating_add(2)) {
        dst.copy_from_slice(&val.to_be_bytes());
    }
}

#[inline]
pub(crate) fn write_u16_ne(buf: &mut [u8], offset: usize, val: u16) {
    if let Some(dst) = buf.get_mut(offset..offset.saturating_add(2)) {
        dst.copy_from_slice(&val.to_ne_bytes());
    }
}

#[inline]
pub(crate) fn write_u32_be(buf: &mut [u8], offset: usize, val: u32) {
    if let Some(dst) = buf.get_mut(offset..offset.saturating_add(4)) {
        dst.copy_from_slice(&val.to_be_bytes());
    }
}

#[inline]
pub(crate) fn write_slice(buf: &mut [u8], offset: usize, src: &[u8]) {
    if let Some(dst) = buf.get_mut(offset..offset.saturating_add(src.len())) {
        dst.copy_from_slice(src);
    }
}
