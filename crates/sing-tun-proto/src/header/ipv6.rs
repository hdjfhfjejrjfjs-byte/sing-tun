//! IPv6 header, Fragment Extension Header, extension-header walker, and address helpers
//! (`gtcpip/header/ipv6.go`, `ipv6_fragment.go`, `ipv6_extension_headers.go`, and `flow_parse.go` parity).

use core::net::Ipv6Addr;

use crate::header::{
    ip_version, read_16, read_u16_be, read_u32_be, read_u8, write_slice, write_u16_be,
    write_u32_be, write_u8, DESTINATION_OPTIONS, FRAGMENT, HOP_BY_HOP, IPV6_ADDRESS_SIZE,
    IPV6_ADDRESS_SIZE_BITS, IPV6_FRAGMENT_HEADER_SIZE, IPV6_MINIMUM_SIZE, IPV6_VERSION,
    NO_NEXT_HEADER, ROUTING,
};
use crate::tcpip::{Address, LinkAddress, TransportProtocolNumber};

const VERS_TC_FL_OFFSET: usize = 0;
/// Offset of the Payload Length field in an IPv6 header (`4`).
pub const IPV6_PAYLOAD_LEN_OFFSET: usize = 4;
/// Offset of the Next Header field in an IPv6 header (`6`).
pub const IPV6_NEXT_HEADER_OFFSET: usize = 6;
const HOP_LIMIT_OFFSET: usize = 7;
const V6_SRC_ADDR_OFFSET: usize = 8;
const V6_DST_ADDR_OFFSET: usize = 24;

const NEXT_HDR_FRAG_OFFSET: usize = 0;
const FRAG_RESERVED_OFFSET: usize = 1;
const FRAG_OFF_OFFSET: usize = 2;
const FRAG_MORE_OFFSET: usize = 3;
const FRAG_ID_OFFSET: usize = 4;

/// Link-local all-nodes multicast IPv6 address (`ff02::1`).
pub const IPV6_ALL_NODES_MULTICAST: Address =
    Address::from_16([0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01]);

/// Link-local all-routers multicast IPv6 address (`ff02::2`).
pub const IPV6_ALL_ROUTERS_LINK_LOCAL_MULTICAST: Address =
    Address::from_16([0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02]);

/// IPv6 loopback address (`::1`).
pub const IPV6_LOOPBACK: Address =
    Address::from_16([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01]);

/// IPv6 unspecified / any address (`::`).
pub const IPV6_ANY: Address = Address::from_16([0; 16]);

const SOLICITED_NODE_MULTICAST_PREFIX: [u8; 13] =
    [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0xff];

/// Fields describing an IPv6 header to be encoded (`gtcpip/header.IPv6Fields`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Fields {
    /// 8-bit Traffic Class (DSCP + ECN).
    pub traffic_class: u8,
    /// 20-bit Flow Label.
    pub flow_label: u32,
    /// Payload length in bytes following the 40-byte fixed IPv6 header.
    pub payload_length: u16,
    /// Next Header / upper-layer transport protocol number.
    pub transport_protocol: TransportProtocolNumber,
    /// Hop Limit.
    pub hop_limit: u8,
    /// Source IPv6 address.
    pub src_addr: Ipv6Addr,
    /// Destination IPv6 address.
    pub dst_addr: Ipv6Addr,
}

impl Default for Ipv6Fields {
    #[inline]
    fn default() -> Self {
        Self {
            traffic_class: 0,
            flow_label: 0,
            payload_length: 0,
            transport_protocol: 0,
            hop_limit: 0,
            src_addr: Ipv6Addr::UNSPECIFIED,
            dst_addr: Ipv6Addr::UNSPECIFIED,
        }
    }
}

/// Bounds-checked view over a fixed 40-byte IPv6 packet header (`Ipv6<&[u8]>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6<T>(pub T);

/// Bounds-checked mutable view over an IPv6 packet header (`Ipv6Mut<&mut [u8]>`).
#[derive(Debug, PartialEq, Eq)]
pub struct Ipv6Mut<T>(pub T);

impl<T: AsRef<[u8]>> AsRef<[u8]> for Ipv6<T> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl<T: AsRef<[u8]>> AsRef<[u8]> for Ipv6Mut<T> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl<T: AsMut<[u8]>> AsMut<[u8]> for Ipv6Mut<T> {
    #[inline]
    fn as_mut(&mut self) -> &mut [u8] {
        self.0.as_mut()
    }
}

macro_rules! impl_ipv6_read {
    ($ty:ident) => {
        impl<T: AsRef<[u8]>> $ty<T> {
            /// Wraps `buf` as an IPv6 view without panicking on short buffers.
            #[inline]
            pub const fn new(buf: T) -> Self {
                Self(buf)
            }

            /// Wraps `buf` and validates `is_valid(buf.len())`.
            #[inline]
            pub fn new_checked(buf: T) -> Option<Self> {
                let len = buf.as_ref().len();
                let view = Self(buf);
                if view.is_valid(len) {
                    Some(view)
                } else {
                    None
                }
            }

            /// Consumes the view and returns the inner buffer.
            #[inline]
            pub fn into_inner(self) -> T {
                self.0
            }

            /// Returns the underlying byte slice.
            #[inline]
            pub fn as_bytes(&self) -> &[u8] {
                self.0.as_ref()
            }

            /// Validates minimum length (`40`), payload length vs `pkt_len`, and IP version (`6`).
            #[inline]
            pub fn is_valid(&self, pkt_len: usize) -> bool {
                let b = self.0.as_ref();
                if b.len() < IPV6_MINIMUM_SIZE || pkt_len < IPV6_MINIMUM_SIZE {
                    return false;
                }
                let dlen = self.payload_length() as usize;
                if dlen > pkt_len - IPV6_MINIMUM_SIZE {
                    return false;
                }
                ip_version(b) == IPV6_VERSION
            }

            /// Returns `(traffic_class, flow_label)` from the first 32 bits (`IPv6.TOS()`).
            #[inline]
            pub fn traffic_class_and_flow_label(&self) -> (u8, u32) {
                let v = read_u32_be(self.0.as_ref(), VERS_TC_FL_OFFSET);
                (((v >> 20) & 0xff) as u8, v & 0x000f_ffff)
            }

            /// Alias for [`Self::traffic_class_and_flow_label`] (`gtcpip` `TOS()`).
            #[inline]
            pub fn tos(&self) -> (u8, u32) {
                self.traffic_class_and_flow_label()
            }

            /// Returns the Payload Length field in bytes.
            #[inline]
            pub fn payload_length(&self) -> u16 {
                read_u16_be(self.0.as_ref(), IPV6_PAYLOAD_LEN_OFFSET)
            }

            /// Returns the Next Header field.
            #[inline]
            pub fn next_header(&self) -> u8 {
                read_u8(self.0.as_ref(), IPV6_NEXT_HEADER_OFFSET)
            }

            /// Returns the Next Header field as a [`TransportProtocolNumber`].
            #[inline]
            pub fn transport_protocol(&self) -> TransportProtocolNumber {
                self.next_header()
            }

            /// Returns the Hop Limit field.
            #[inline]
            pub fn hop_limit(&self) -> u8 {
                read_u8(self.0.as_ref(), HOP_LIMIT_OFFSET)
            }

            /// Returns the source IPv6 address as `Ipv6Addr`.
            #[inline]
            pub fn source_addr(&self) -> Ipv6Addr {
                Ipv6Addr::from(read_16(self.0.as_ref(), V6_SRC_ADDR_OFFSET))
            }

            /// Returns the destination IPv6 address as `Ipv6Addr`.
            #[inline]
            pub fn destination_addr(&self) -> Ipv6Addr {
                Ipv6Addr::from(read_16(self.0.as_ref(), V6_DST_ADDR_OFFSET))
            }

            /// Returns the source IPv6 address as [`Address`].
            #[inline]
            pub fn source_address(&self) -> Address {
                Address::from_16(read_16(self.0.as_ref(), V6_SRC_ADDR_OFFSET))
            }

            /// Returns the destination IPv6 address as [`Address`].
            #[inline]
            pub fn destination_address(&self) -> Address {
                Address::from_16(read_16(self.0.as_ref(), V6_DST_ADDR_OFFSET))
            }

            /// Returns the 16-byte source address slice (or `&[]` if buffer < 24 bytes).
            #[inline]
            pub fn source_address_slice(&self) -> &[u8] {
                self.0
                    .as_ref()
                    .get(V6_SRC_ADDR_OFFSET..V6_SRC_ADDR_OFFSET + IPV6_ADDRESS_SIZE)
                    .unwrap_or(&[])
            }

            /// Returns the 16-byte destination address slice (or `&[]` if buffer < 40 bytes).
            #[inline]
            pub fn destination_address_slice(&self) -> &[u8] {
                self.0
                    .as_ref()
                    .get(V6_DST_ADDR_OFFSET..V6_DST_ADDR_OFFSET + IPV6_ADDRESS_SIZE)
                    .unwrap_or(&[])
            }

            /// Returns the IPv6 payload slice (`b[40..40 + payload_length]`), safely clamped to buffer bounds.
            #[inline]
            pub fn payload(&self) -> &[u8] {
                let b = self.0.as_ref();
                if b.len() <= IPV6_MINIMUM_SIZE {
                    return &[];
                }
                let end = IPV6_MINIMUM_SIZE
                    .saturating_add(self.payload_length() as usize)
                    .min(b.len());
                &b[IPV6_MINIMUM_SIZE..end]
            }
        }
    };
}

macro_rules! impl_ipv6_write {
    ($ty:ident) => {
        impl<T: AsRef<[u8]> + AsMut<[u8]>> $ty<T> {
            /// Returns a mutable slice of the IPv6 payload (`b[40..40 + payload_length]`), safely clamped.
            #[inline]
            pub fn payload_mut(&mut self) -> &mut [u8] {
                let plen = self.payload_length() as usize;
                let b = self.0.as_mut();
                if b.len() <= IPV6_MINIMUM_SIZE {
                    return &mut [];
                }
                let end = IPV6_MINIMUM_SIZE.saturating_add(plen).min(b.len());
                &mut b[IPV6_MINIMUM_SIZE..end]
            }

            /// Sets the IPv6 Version (`6`), `traffic_class`, and 20-bit `flow_label`.
            #[inline]
            pub fn set_traffic_class_and_flow_label(&mut self, traffic_class: u8, flow_label: u32) {
                let vtf = ((IPV6_VERSION as u32) << 28)
                    | ((traffic_class as u32) << 20)
                    | (flow_label & 0x000f_ffff);
                write_u32_be(self.0.as_mut(), VERS_TC_FL_OFFSET, vtf);
            }

            /// Alias for [`Self::set_traffic_class_and_flow_label`] (`gtcpip` `SetTOS`).
            #[inline]
            pub fn set_tos(&mut self, traffic_class: u8, flow_label: u32) {
                self.set_traffic_class_and_flow_label(traffic_class, flow_label);
            }

            /// Sets the Payload Length field.
            #[inline]
            pub fn set_payload_length(&mut self, payload_length: u16) {
                write_u16_be(self.0.as_mut(), IPV6_PAYLOAD_LEN_OFFSET, payload_length);
            }

            /// Sets the Next Header field.
            #[inline]
            pub fn set_next_header(&mut self, next_header: u8) {
                write_u8(self.0.as_mut(), IPV6_NEXT_HEADER_OFFSET, next_header);
            }

            /// Sets the Hop Limit field.
            #[inline]
            pub fn set_hop_limit(&mut self, hop_limit: u8) {
                write_u8(self.0.as_mut(), HOP_LIMIT_OFFSET, hop_limit);
            }

            /// Sets the source IPv6 address from `Ipv6Addr`.
            #[inline]
            pub fn set_source_addr(&mut self, addr: Ipv6Addr) {
                write_slice(self.0.as_mut(), V6_SRC_ADDR_OFFSET, &addr.octets());
            }

            /// Sets the destination IPv6 address from `Ipv6Addr`.
            #[inline]
            pub fn set_destination_addr(&mut self, addr: Ipv6Addr) {
                write_slice(self.0.as_mut(), V6_DST_ADDR_OFFSET, &addr.octets());
            }

            /// Sets the source IPv6 address from [`Address`] (no-op if not 16 bytes).
            #[inline]
            pub fn set_source_address(&mut self, addr: Address) {
                if let Some(octets) = addr.as_16() {
                    write_slice(self.0.as_mut(), V6_SRC_ADDR_OFFSET, &octets);
                }
            }

            /// Sets the destination IPv6 address from [`Address`] (no-op if not 16 bytes).
            #[inline]
            pub fn set_destination_address(&mut self, addr: Address) {
                if let Some(octets) = addr.as_16() {
                    write_slice(self.0.as_mut(), V6_DST_ADDR_OFFSET, &octets);
                }
            }

            /// Encodes the 40-byte fixed IPv6 header from `fields`.
            #[inline]
            pub fn encode(&mut self, fields: &Ipv6Fields) {
                self.set_traffic_class_and_flow_label(fields.traffic_class, fields.flow_label);
                self.set_payload_length(fields.payload_length);
                self.set_next_header(fields.transport_protocol);
                self.set_hop_limit(fields.hop_limit);
                self.set_source_addr(fields.src_addr);
                self.set_destination_addr(fields.dst_addr);
            }
        }
    };
}

impl_ipv6_read!(Ipv6);
impl_ipv6_read!(Ipv6Mut);
impl_ipv6_write!(Ipv6);
impl_ipv6_write!(Ipv6Mut);

// ============================================================================
// IPv6 Fragment Extension Header (RFC 8200 Section 4.5)
// ============================================================================

/// Bounds-checked view over an 8-byte IPv6 Fragment Extension Header (`Ipv6Fragment<&[u8]>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Fragment<T>(pub T);

/// Bounds-checked mutable view over an 8-byte IPv6 Fragment Extension Header (`Ipv6FragmentMut<&mut [u8]>`).
#[derive(Debug, PartialEq, Eq)]
pub struct Ipv6FragmentMut<T>(pub T);

impl<T: AsRef<[u8]>> AsRef<[u8]> for Ipv6Fragment<T> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl<T: AsRef<[u8]>> AsRef<[u8]> for Ipv6FragmentMut<T> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl<T: AsMut<[u8]>> AsMut<[u8]> for Ipv6FragmentMut<T> {
    #[inline]
    fn as_mut(&mut self) -> &mut [u8] {
        self.0.as_mut()
    }
}

macro_rules! impl_ipv6_frag_read {
    ($ty:ident) => {
        impl<T: AsRef<[u8]>> $ty<T> {
            /// Wraps `buf` as an IPv6 Fragment header view.
            #[inline]
            pub const fn new(buf: T) -> Self {
                Self(buf)
            }

            /// Returns `true` if `buf` has at least `IPV6_FRAGMENT_HEADER_SIZE` (`8`) bytes.
            #[inline]
            pub fn is_valid(&self) -> bool {
                self.0.as_ref().len() >= IPV6_FRAGMENT_HEADER_SIZE
            }

            /// Returns the Next Header byte (`b[0]`).
            #[inline]
            pub fn next_header(&self) -> u8 {
                read_u8(self.0.as_ref(), NEXT_HDR_FRAG_OFFSET)
            }

            /// Returns the Next Header field as [`TransportProtocolNumber`].
            #[inline]
            pub fn transport_protocol(&self) -> TransportProtocolNumber {
                self.next_header()
            }

            /// Returns the Fragment Offset in **raw 8-octet units** (`u16::from_be_bytes(b[2..4]) >> 3`),
            /// matching `gtcpip/header/ipv6_fragment.go:FragmentOffset`!
            ///
            /// Multiply by `8` (or call [`Self::fragment_offset_bytes`]) to obtain the byte offset
            /// in the reassembled payload (note: `Ipv4::fragment_offset` returns bytes directly).
            #[inline]
            pub fn fragment_offset(&self) -> u16 {
                read_u16_be(self.0.as_ref(), FRAG_OFF_OFFSET) >> 3
            }

            /// Returns the Fragment Offset converted to **bytes** (`self.fragment_offset() * 8`).
            #[inline]
            pub fn fragment_offset_bytes(&self) -> u16 {
                self.fragment_offset() << 3
            }

            /// Returns `true` if the More (`M`) fragments flag (`b[3] & 1`) is set.
            #[inline]
            pub fn more(&self) -> bool {
                (read_u8(self.0.as_ref(), FRAG_MORE_OFFSET) & 1) != 0
            }

            /// Reports whether this is an atomic fragment (`!more() && fragment_offset() == 0`).
            #[inline]
            pub fn is_atomic(&self) -> bool {
                !self.more() && self.fragment_offset() == 0
            }

            /// Returns the 32-bit Identification field (`b[4..8]`).
            #[inline]
            pub fn id(&self) -> u32 {
                read_u32_be(self.0.as_ref(), FRAG_ID_OFFSET)
            }

            /// Returns the payload slice following the 8-byte Fragment header (or `&[]` if < 8 bytes).
            #[inline]
            pub fn payload(&self) -> &[u8] {
                self.0
                    .as_ref()
                    .get(IPV6_FRAGMENT_HEADER_SIZE..)
                    .unwrap_or(&[])
            }
        }
    };
}

macro_rules! impl_ipv6_frag_write {
    ($ty:ident) => {
        impl<T: AsRef<[u8]> + AsMut<[u8]>> $ty<T> {
            /// Returns a mutable slice of the payload following the 8-byte Fragment header.
            #[inline]
            pub fn payload_mut(&mut self) -> &mut [u8] {
                self.0
                    .as_mut()
                    .get_mut(IPV6_FRAGMENT_HEADER_SIZE..)
                    .unwrap_or(&mut [])
            }

            /// Sets the Next Header field (`b[0]`).
            #[inline]
            pub fn set_next_header(&mut self, next_header: u8) {
                write_u8(self.0.as_mut(), NEXT_HDR_FRAG_OFFSET, next_header);
            }

            /// Sets the Fragment Offset (in **raw 8-octet units**) and More (`M`) flag.
            #[inline]
            pub fn set_fragment_offset_more(&mut self, fragment_offset_units: u16, more: bool) {
                let mut v = fragment_offset_units << 3;
                if more {
                    v |= 1;
                }
                write_u16_be(self.0.as_mut(), FRAG_OFF_OFFSET, v);
            }

            /// Sets the 32-bit Identification field (`b[4..8]`).
            #[inline]
            pub fn set_id(&mut self, id: u32) {
                write_u32_be(self.0.as_mut(), FRAG_ID_OFFSET, id);
            }

            /// Encodes an 8-byte IPv6 Fragment header where `fragment_offset_units` is in **8-octet units**
            /// (matching `IPv6SerializableFragmentExtHdr` in `gtcpip/header/ipv6_fragment.go`).
            #[inline]
            pub fn encode(
                &mut self,
                next_header: u8,
                fragment_offset_units: u16,
                more: bool,
                id: u32,
            ) {
                write_u8(self.0.as_mut(), NEXT_HDR_FRAG_OFFSET, next_header);
                write_u8(self.0.as_mut(), FRAG_RESERVED_OFFSET, 0);
                self.set_fragment_offset_more(fragment_offset_units, more);
                self.set_id(id);
            }

            /// Encodes an 8-byte IPv6 Fragment header given `byte_offset` in **bytes** (matching `flow_mtu.go`).
            #[inline]
            pub fn encode_bytes_offset(
                &mut self,
                next_header: u8,
                byte_offset: u16,
                more: bool,
                id: u32,
            ) {
                self.encode(next_header, byte_offset >> 3, more, id);
            }
        }
    };
}

impl_ipv6_frag_read!(Ipv6Fragment);
impl_ipv6_frag_read!(Ipv6FragmentMut);
impl_ipv6_frag_write!(Ipv6Fragment);
impl_ipv6_frag_write!(Ipv6FragmentMut);

/// Walks IPv6 Hop-by-Hop (`0`), Routing (`43`), and Destination Options (`60`) extension headers.
///
/// Returns `(next_proto, skipped_bytes, is_fragment, transport_present)`:
/// - Stops with `(FRAGMENT, skipped, true, false)` if a Fragment Extension Header (`44`) is encountered.
/// - Stops with `(NO_NEXT_HEADER, skipped, false, false)` if `No Next Header` (`59`) is encountered.
/// - Stops with `(proto, skipped, false, false)` if an extension header is truncated.
/// - Otherwise stops with `(next_proto, skipped, false, true)` at the upper-layer transport header.
pub fn skip_ipv6_extension_headers(mut protocol: u8, payload: &[u8]) -> (u8, usize, bool, bool) {
    let mut skipped = 0usize;
    loop {
        let rem = match payload.get(skipped..) {
            Some(r) => r,
            None => return (protocol, skipped, false, false),
        };
        match protocol {
            HOP_BY_HOP | ROUTING | DESTINATION_OPTIONS => {
                if rem.len() < 2 {
                    return (protocol, skipped, false, false);
                }
                let ext_len = ((rem[1] as usize) + 1) * 8;
                if rem.len() < ext_len {
                    return (protocol, skipped, false, false);
                }
                protocol = rem[0];
                skipped += ext_len;
            }
            FRAGMENT => return (protocol, skipped, true, false),
            NO_NEXT_HEADER => return (protocol, skipped, false, false),
            _ => return (protocol, skipped, false, true),
        }
    }
}

// ============================================================================
// IPv6 Address Classification & EUI-64 / NDP Solicited-Node Helpers
// ============================================================================

/// Reports whether `addr` is an IPv4-mapped IPv6 address (`::ffff:0:0/96`).
#[inline]
pub fn is_v4_mapped_address(addr: Address) -> bool {
    if addr.bit_len() != IPV6_ADDRESS_SIZE_BITS {
        return false;
    }
    match addr.as_16() {
        Some(b) => b[..10] == [0; 10] && b[10] == 0xff && b[11] == 0xff,
        None => false,
    }
}

/// Reports whether `addr` is an IPv6 multicast address (`ff00::/8`).
#[inline]
pub fn is_v6_multicast_address(addr: Address) -> bool {
    addr.bit_len() == IPV6_ADDRESS_SIZE_BITS && addr.as_16().is_some_and(|b| b[0] == 0xff)
}

/// Reports whether `addr` is a specified unicast IPv6 address (not `::` and not `ff00::/8`).
#[inline]
pub fn is_v6_unicast_address(addr: Address) -> bool {
    addr.bit_len() == IPV6_ADDRESS_SIZE_BITS
        && addr != IPV6_ANY
        && addr.as_16().is_some_and(|b| b[0] != 0xff)
}

/// Reports whether `addr` is an IPv6 link-local unicast address (`fe80::/10`, RFC 4291).
#[inline]
pub fn is_v6_link_local_unicast_address(addr: Address) -> bool {
    addr.bit_len() == IPV6_ADDRESS_SIZE_BITS
        && addr
            .as_16()
            .is_some_and(|b| b[0] == 0xfe && (b[1] & 0xc0) == 0x80)
}

/// Reports whether `addr` is an IPv6 link-local multicast address (`ffx2::/16`, RFC 4291).
#[inline]
pub fn is_v6_link_local_multicast_address(addr: Address) -> bool {
    addr.bit_len() == IPV6_ADDRESS_SIZE_BITS
        && addr
            .as_16()
            .is_some_and(|b| b[0] == 0xff && (b[1] & 0x0f) == 0x02)
}

/// Reports whether `addr` is the IPv6 loopback address (`::1`).
#[inline]
pub fn is_v6_loopback_address(addr: Address) -> bool {
    addr == IPV6_LOOPBACK
}

/// Computes the NDP solicited-node multicast address (`ff02::1:ffXX:XXXX`) for a 16-byte IPv6 `addr`.
#[inline]
pub fn solicited_node_addr(addr: Address) -> Address {
    let src = addr.as_16().unwrap_or([0; 16]);
    let mut out = [0u8; 16];
    out[..13].copy_from_slice(&SOLICITED_NODE_MULTICAST_PREFIX);
    out[13..16].copy_from_slice(&src[13..16]);
    Address::from_16(out)
}

/// Reports whether `addr` has the solicited-node multicast prefix `ff02::1:ff00:0/104`.
#[inline]
pub fn is_solicited_node_addr(addr: Address) -> bool {
    addr.as_16()
        .is_some_and(|b| b[..13] == SOLICITED_NODE_MULTICAST_PREFIX)
}

/// Computes the 8-byte modified EUI-64 interface identifier from a 48-bit MAC address (RFC 4291).
#[inline]
pub const fn ethernet_address_to_modified_eui64(link_addr: LinkAddress) -> [u8; 8] {
    let m = link_addr.0;
    [m[0] ^ 0x02, m[1], m[2], 0xff, 0xfe, m[3], m[4], m[5]]
}

/// Computes the SLAAC IPv6 link-local address (`fe80::` + modified EUI-64) from a MAC address.
#[inline]
pub const fn link_local_addr(link_addr: LinkAddress) -> Address {
    let iid = ethernet_address_to_modified_eui64(link_addr);
    Address::from_16([
        0xfe, 0x80, 0, 0, 0, 0, 0, 0, iid[0], iid[1], iid[2], iid[3], iid[4], iid[5], iid[6],
        iid[7],
    ])
}
