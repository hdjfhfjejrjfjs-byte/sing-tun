//! IPv4 packet header views, fields, and address helpers (`gtcpip/header/ipv4.go` parity).

use core::net::Ipv4Addr;

use crate::checksum;
use crate::header::{
    ip_version, read_4, read_u16_be, read_u16_ne, read_u8, write_slice, write_u16_be, write_u16_ne,
    write_u8, IntoIpv4Bytes, IPV4_ADDRESS_SIZE, IPV4_ADDRESS_SIZE_BITS, IPV4_MAXIMUM_HEADER_SIZE,
    IPV4_MAXIMUM_OPTIONS_SIZE, IPV4_MINIMUM_SIZE, IPV4_VERSION,
};
use crate::tcpip::{Address, TransportProtocolNumber};

const VERS_IHL: usize = 0;
const TOS_OFFSET: usize = 1;
/// Byte offset of the Total Length field in an IPv4 header (`2`).
pub const IPV4_TOTAL_LEN_OFFSET: usize = 2;
const ID_OFFSET: usize = 4;
const FLAGS_FO_OFFSET: usize = 6;
const TTL_OFFSET: usize = 8;
const PROTOCOL_OFFSET: usize = 9;
const XSUM_OFFSET: usize = 10;
const SRC_ADDR_OFFSET: usize = 12;
const DST_ADDR_OFFSET: usize = 16;
const OPTIONS_OFFSET: usize = 20;

const IP_VERSION_SHIFT: u8 = 4;
const IP_IHL_MASK: u8 = 0x0f;
/// Stride in bytes of the IPv4 IHL field (`4`).
pub const IPV4_IHL_STRIDE: u8 = 4;

/// IPv4 More Fragments (`MF`) flag (`0x01` in the 3-bit Flags field).
pub const IPV4_FLAG_MORE_FRAGMENTS: u8 = 1 << 0;

/// IPv4 Don't Fragment (`DF`) flag (`0x02` in the 3-bit Flags field).
pub const IPV4_FLAG_DONT_FRAGMENT: u8 = 1 << 1;

/// All-systems IPv4 multicast address (`224.0.0.1`).
pub const IPV4_ALL_SYSTEMS: Address = Address::from_4([0xe0, 0x00, 0x00, 0x01]);

/// All-routers IPv4 multicast address (`224.0.0.2`).
pub const IPV4_ALL_ROUTERS_GROUP: Address = Address::from_4([0xe0, 0x00, 0x00, 0x02]);

/// IPv4 limited broadcast address (`255.255.255.255`).
pub const IPV4_BROADCAST: Address = Address::from_4([0xff, 0xff, 0xff, 0xff]);

/// IPv4 unspecified / any address (`0.0.0.0`).
pub const IPV4_ANY: Address = Address::from_4([0x00, 0x00, 0x00, 0x00]);

/// IPv4 loopback address (`127.0.0.1`).
pub const IPV4_LOOPBACK: Address = Address::from_4([0x7f, 0x00, 0x00, 0x01]);

/// Fields describing an IPv4 header to be encoded (`gtcpip/header.IPv4Fields`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Fields {
    /// Type of Service / DSCP+ECN byte.
    pub tos: u8,
    /// Total datagram length in bytes (header + payload).
    pub total_length: u16,
    /// Identification field.
    pub id: u16,
    /// 3-bit IPv4 flags (`IPV4_FLAG_MORE_FRAGMENTS`, `IPV4_FLAG_DONT_FRAGMENT`).
    pub flags: u8,
    /// Fragment offset **in bytes** (multiple of 8, matching `gtcpip`).
    pub fragment_offset: u16,
    /// Time to Live.
    pub ttl: u8,
    /// Upper-layer IP protocol number.
    pub protocol: u8,
    /// Initial header checksum value (typically `0` before computing wire checksum).
    pub checksum: u16,
    /// Source IPv4 address.
    pub src_addr: Ipv4Addr,
    /// Destination IPv4 address.
    pub dst_addr: Ipv4Addr,
}

impl Default for Ipv4Fields {
    #[inline]
    fn default() -> Self {
        Self {
            tos: 0,
            total_length: 0,
            id: 0,
            flags: 0,
            fragment_offset: 0,
            ttl: 0,
            protocol: 0,
            checksum: 0,
            src_addr: Ipv4Addr::UNSPECIFIED,
            dst_addr: Ipv4Addr::UNSPECIFIED,
        }
    }
}

/// Bounds-checked read/write view over an IPv4 packet buffer (`Ipv4<&[u8]>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4<T>(pub T);

/// Bounds-checked mutable view over an IPv4 packet buffer (`Ipv4Mut<&mut [u8]>`).
#[derive(Debug, PartialEq, Eq)]
pub struct Ipv4Mut<T>(pub T);

impl<T: AsRef<[u8]>> AsRef<[u8]> for Ipv4<T> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl<T: AsRef<[u8]>> AsRef<[u8]> for Ipv4Mut<T> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl<T: AsMut<[u8]>> AsMut<[u8]> for Ipv4Mut<T> {
    #[inline]
    fn as_mut(&mut self) -> &mut [u8] {
        self.0.as_mut()
    }
}

macro_rules! impl_ipv4_read {
    ($ty:ident) => {
        impl<T: AsRef<[u8]>> $ty<T> {
            /// Wraps `buf` as an IPv4 view without panicking on short buffers.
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

            /// Consumes the view and returns the underlying buffer.
            #[inline]
            pub fn into_inner(self) -> T {
                self.0
            }

            /// Returns the underlying byte slice.
            #[inline]
            pub fn as_bytes(&self) -> &[u8] {
                self.0.as_ref()
            }

            /// Validates header length, total length, buffer bounds, and IP version (`4`).
            #[inline]
            pub fn is_valid(&self, pkt_len: usize) -> bool {
                let b = self.0.as_ref();
                if b.len() < IPV4_MINIMUM_SIZE {
                    return false;
                }
                let hlen = self.header_length() as usize;
                let tlen = self.total_length() as usize;
                if hlen < IPV4_MINIMUM_SIZE || hlen > b.len() || hlen > tlen || tlen > pkt_len {
                    return false;
                }
                ip_version(b) == IPV4_VERSION
            }

            /// Returns the IPv4 header length in bytes (`IHL * 4`).
            #[inline]
            pub fn header_length(&self) -> u8 {
                (read_u8(self.0.as_ref(), VERS_IHL) & IP_IHL_MASK) * IPV4_IHL_STRIDE
            }

            /// Returns the Type of Service (`TOS`) byte.
            #[inline]
            pub fn tos(&self) -> u8 {
                read_u8(self.0.as_ref(), TOS_OFFSET)
            }

            /// Returns the Total Length field in bytes.
            #[inline]
            pub fn total_length(&self) -> u16 {
                read_u16_be(self.0.as_ref(), IPV4_TOTAL_LEN_OFFSET)
            }

            /// Returns the Darwin raw socket Total Length (`native_endian_len + header_length`).
            #[inline]
            pub fn total_length_darwin_raw(&self) -> u16 {
                read_u16_ne(self.0.as_ref(), IPV4_TOTAL_LEN_OFFSET)
                    .wrapping_add(self.header_length() as u16)
            }

            /// Returns `total_length - header_length` (saturating to `0` if malformed).
            #[inline]
            pub fn payload_length(&self) -> u16 {
                self.total_length()
                    .saturating_sub(self.header_length() as u16)
            }

            /// Returns the Identification (`ID`) field.
            #[inline]
            pub fn id(&self) -> u16 {
                read_u16_be(self.0.as_ref(), ID_OFFSET)
            }

            /// Returns the 3-bit Flags field (`(flags_frag >> 13) as u8`).
            #[inline]
            pub fn flags(&self) -> u8 {
                (read_u16_be(self.0.as_ref(), FLAGS_FO_OFFSET) >> 13) as u8
            }

            /// Returns the Flags field for Darwin raw IPv4 sockets.
            #[inline]
            pub fn flags_darwin_raw(&self) -> u8 {
                self.flags()
            }

            /// Returns `true` if the More Fragments (`MF`) flag is set.
            #[inline]
            pub fn more(&self) -> bool {
                (self.flags() & IPV4_FLAG_MORE_FRAGMENTS) != 0
            }

            /// Returns `true` if the Don't Fragment (`DF`) flag is set.
            #[inline]
            pub fn dont_fragment(&self) -> bool {
                (self.flags() & IPV4_FLAG_DONT_FRAGMENT) != 0
            }

            /// Returns the Fragment Offset **in bytes** (`(flags_frag & 0x1fff) * 8`), matching `gtcpip`.
            #[inline]
            pub fn fragment_offset(&self) -> u16 {
                (read_u16_be(self.0.as_ref(), FLAGS_FO_OFFSET) & 0x1fff) << 3
            }

            /// Returns the Fragment Offset **in bytes** from a Darwin raw IPv4 socket header.
            #[inline]
            pub fn fragment_offset_darwin_raw(&self) -> u16 {
                read_u16_ne(self.0.as_ref(), FLAGS_FO_OFFSET).wrapping_shl(3)
            }

            /// Returns the Time to Live (`TTL`) field.
            #[inline]
            pub fn ttl(&self) -> u8 {
                read_u8(self.0.as_ref(), TTL_OFFSET)
            }

            /// Returns the Protocol field.
            #[inline]
            pub fn protocol(&self) -> u8 {
                read_u8(self.0.as_ref(), PROTOCOL_OFFSET)
            }

            /// Returns the Transport Protocol number (`protocol()`).
            #[inline]
            pub fn transport_protocol(&self) -> TransportProtocolNumber {
                self.protocol()
            }

            /// Returns the wire Header Checksum field.
            #[inline]
            pub fn checksum(&self) -> u16 {
                read_u16_be(self.0.as_ref(), XSUM_OFFSET)
            }

            /// Returns the source IPv4 address as `Ipv4Addr`.
            #[inline]
            pub fn source_addr(&self) -> Ipv4Addr {
                Ipv4Addr::from(read_4(self.0.as_ref(), SRC_ADDR_OFFSET))
            }

            /// Returns the destination IPv4 address as `Ipv4Addr`.
            #[inline]
            pub fn destination_addr(&self) -> Ipv4Addr {
                Ipv4Addr::from(read_4(self.0.as_ref(), DST_ADDR_OFFSET))
            }

            /// Returns the source IPv4 address as [`Address`].
            #[inline]
            pub fn source_address(&self) -> Address {
                Address::from_4(read_4(self.0.as_ref(), SRC_ADDR_OFFSET))
            }

            /// Returns the destination IPv4 address as [`Address`].
            #[inline]
            pub fn destination_address(&self) -> Address {
                Address::from_4(read_4(self.0.as_ref(), DST_ADDR_OFFSET))
            }

            /// Returns the 4-byte source address slice (or `&[]` if buffer < 16 bytes).
            #[inline]
            pub fn source_address_slice(&self) -> &[u8] {
                self.0
                    .as_ref()
                    .get(SRC_ADDR_OFFSET..SRC_ADDR_OFFSET + IPV4_ADDRESS_SIZE)
                    .unwrap_or(&[])
            }

            /// Returns the 4-byte destination address slice (or `&[]` if buffer < 20 bytes).
            #[inline]
            pub fn destination_address_slice(&self) -> &[u8] {
                self.0
                    .as_ref()
                    .get(DST_ADDR_OFFSET..DST_ADDR_OFFSET + IPV4_ADDRESS_SIZE)
                    .unwrap_or(&[])
            }

            /// Returns the IPv4 options slice (`b[20..header_length]`), or `&[]` if none/truncated.
            #[inline]
            pub fn options(&self) -> &[u8] {
                let b = self.0.as_ref();
                let hlen = (self.header_length() as usize).min(b.len());
                if hlen > OPTIONS_OFFSET {
                    &b[OPTIONS_OFFSET..hlen]
                } else {
                    &[]
                }
            }

            /// Returns the IPv4 payload slice (`b[header_length..total_length]`), clamped safely to buffer bounds.
            #[inline]
            pub fn payload(&self) -> &[u8] {
                let b = self.0.as_ref();
                let hlen = (self.header_length() as usize).min(b.len());
                let tlen = (self.total_length() as usize).min(b.len()).max(hlen);
                &b[hlen..tlen]
            }

            /// Calculates the **UNINVERTED** one's-complement sum of the IPv4 header, skipping
            /// the checksum field (`b[10..12]`), matching `gtcpip/header/ipv4.go:CalculateChecksum`.
            ///
            /// Invert with `!hdr.calculate_checksum()` (or call [`Self::compute_wire_checksum`])
            /// when writing the wire checksum field.
            #[inline]
            pub fn calculate_checksum(&self) -> u16 {
                let b = self.0.as_ref();
                let hlen = (self.header_length() as usize).min(b.len());
                if b.len() < IPV4_MINIMUM_SIZE || hlen < IPV4_MINIMUM_SIZE {
                    let first = b.get(..XSUM_OFFSET.min(hlen)).unwrap_or(&[]);
                    let second = b.get((XSUM_OFFSET + 2).min(hlen)..hlen).unwrap_or(&[]);
                    let xsum = checksum::checksum(first, 0);
                    return checksum::checksum(second, xsum);
                }

                let mut sum = (u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64)
                    + (u32::from_be_bytes([b[4], b[5], b[6], b[7]]) as u64)
                    + (u16::from_be_bytes([b[8], b[9]]) as u64)
                    + (u32::from_be_bytes([b[12], b[13], b[14], b[15]]) as u64)
                    + (u32::from_be_bytes([b[16], b[17], b[18], b[19]]) as u64);

                let mut offset = IPV4_MINIMUM_SIZE;
                while offset + 4 <= hlen {
                    sum += u32::from_be_bytes([
                        b[offset],
                        b[offset + 1],
                        b[offset + 2],
                        b[offset + 3],
                    ]) as u64;
                    offset += 4;
                }
                let folded = checksum::fold(sum);
                if offset < hlen {
                    checksum::checksum(&b[offset..hlen], folded)
                } else {
                    folded
                }
            }

            /// Computes the **inverted** wire checksum (`!self.calculate_checksum()`) ready for [`Ipv4Mut::set_checksum`].
            #[inline]
            pub fn compute_wire_checksum(&self) -> u16 {
                !self.calculate_checksum()
            }

            /// Verifies the IPv4 header checksum per RFC 1071 / RFC 1624 (`combine(calculate_checksum(), checksum()) == 0xffff`).
            #[inline]
            pub fn is_checksum_valid(&self) -> bool {
                if self.0.as_ref().len() < IPV4_MINIMUM_SIZE {
                    return false;
                }
                checksum::combine(self.calculate_checksum(), self.checksum()) == 0xffff
            }
        }
    };
}

macro_rules! impl_ipv4_write {
    ($ty:ident) => {
        impl<T: AsRef<[u8]> + AsMut<[u8]>> $ty<T> {
            /// Returns a mutable slice of the IPv4 payload (`b[header_length..total_length]`), clamped safely.
            #[inline]
            pub fn payload_mut(&mut self) -> &mut [u8] {
                let hlen = self.header_length() as usize;
                let tlen = self.total_length() as usize;
                let b = self.0.as_mut();
                let len = b.len();
                let start = hlen.min(len);
                let end = tlen.min(len).max(start);
                &mut b[start..end]
            }

            /// Sets the Version (`4`) and Internet Header Length (`hdr_len / 4`) byte.
            #[inline]
            pub fn set_header_length(&mut self, hdr_len: u8) {
                let clamped = hdr_len.min(IPV4_MAXIMUM_HEADER_SIZE as u8);
                let val = (IPV4_VERSION << IP_VERSION_SHIFT)
                    | ((clamped / IPV4_IHL_STRIDE) & IP_IHL_MASK);
                write_u8(self.0.as_mut(), VERS_IHL, val);
            }

            /// Sets the Type of Service (`TOS`) byte.
            #[inline]
            pub fn set_tos(&mut self, v: u8) {
                write_u8(self.0.as_mut(), TOS_OFFSET, v);
            }

            /// Sets the Total Length field in bytes.
            #[inline]
            pub fn set_total_length(&mut self, total_length: u16) {
                write_u16_be(self.0.as_mut(), IPV4_TOTAL_LEN_OFFSET, total_length);
            }

            /// Sets the Total Length field in host endianness for Darwin raw IPv4 sockets.
            #[inline]
            pub fn set_total_length_darwin_raw(&mut self, total_length: u16) {
                write_u16_ne(self.0.as_mut(), IPV4_TOTAL_LEN_OFFSET, total_length);
            }

            /// Sets the Identification (`ID`) field.
            #[inline]
            pub fn set_id(&mut self, id: u16) {
                write_u16_be(self.0.as_mut(), ID_OFFSET, id);
            }

            /// Sets the 3-bit `flags` and byte `fragment_offset` (`(flags << 13) | (offset >> 3)`).
            #[inline]
            pub fn set_flags_fragment_offset(&mut self, flags: u8, offset: u16) {
                let v = ((flags as u16) << 13) | ((offset >> 3) & 0x1fff);
                write_u16_be(self.0.as_mut(), FLAGS_FO_OFFSET, v);
            }

            /// Sets the Flags and Fragment Offset in host endianness for Darwin raw IPv4 sockets.
            #[inline]
            pub fn set_flags_fragment_offset_darwin_raw(&mut self, flags: u8, offset: u16) {
                let v = ((flags as u16) << 13) | ((offset >> 3) & 0x1fff);
                write_u16_ne(self.0.as_mut(), FLAGS_FO_OFFSET, v);
            }

            /// Sets the Time to Live (`TTL`) field.
            #[inline]
            pub fn set_ttl(&mut self, ttl: u8) {
                write_u8(self.0.as_mut(), TTL_OFFSET, ttl);
            }

            /// Sets the Protocol field.
            #[inline]
            pub fn set_protocol(&mut self, proto: u8) {
                write_u8(self.0.as_mut(), PROTOCOL_OFFSET, proto);
            }

            /// Sets the wire Header Checksum field.
            #[inline]
            pub fn set_checksum(&mut self, v: u16) {
                checksum::put(
                    self.0
                        .as_mut()
                        .get_mut(XSUM_OFFSET..XSUM_OFFSET + 2)
                        .unwrap_or(&mut []),
                    v,
                );
            }

            /// Sets the source IPv4 address from `Ipv4Addr`.
            #[inline]
            pub fn set_source_addr(&mut self, addr: Ipv4Addr) {
                write_slice(self.0.as_mut(), SRC_ADDR_OFFSET, &addr.octets());
            }

            /// Sets the destination IPv4 address from `Ipv4Addr`.
            #[inline]
            pub fn set_destination_addr(&mut self, addr: Ipv4Addr) {
                write_slice(self.0.as_mut(), DST_ADDR_OFFSET, &addr.octets());
            }

            /// Sets the source IPv4 address from [`Address`] (no-op if not 4 bytes).
            #[inline]
            pub fn set_source_address(&mut self, addr: Address) {
                if let Some(octets) = addr.as_4() {
                    write_slice(self.0.as_mut(), SRC_ADDR_OFFSET, &octets);
                }
            }

            /// Sets the destination IPv4 address from [`Address`] (no-op if not 4 bytes).
            #[inline]
            pub fn set_destination_address(&mut self, addr: Address) {
                if let Some(octets) = addr.as_4() {
                    write_slice(self.0.as_mut(), DST_ADDR_OFFSET, &octets);
                }
            }

            /// Updates the source IPv4 address and incrementally updates the header checksum.
            #[inline]
            pub fn set_source_address_with_checksum_update(
                &mut self,
                new_addr: impl IntoIpv4Bytes,
            ) {
                if self.0.as_ref().len() < IPV4_MINIMUM_SIZE {
                    return;
                }
                if let Some(new_bytes) = new_addr.into_ipv4_bytes() {
                    let old_bytes = read_4(self.0.as_ref(), SRC_ADDR_OFFSET);
                    let updated = !checksum::update_2byte_aligned_address(
                        !self.checksum(),
                        &old_bytes,
                        &new_bytes,
                    );
                    self.set_checksum(updated);
                    write_slice(self.0.as_mut(), SRC_ADDR_OFFSET, &new_bytes);
                }
            }

            /// Updates the destination IPv4 address and incrementally updates the header checksum.
            #[inline]
            pub fn set_destination_address_with_checksum_update(
                &mut self,
                new_addr: impl IntoIpv4Bytes,
            ) {
                if self.0.as_ref().len() < IPV4_MINIMUM_SIZE {
                    return;
                }
                if let Some(new_bytes) = new_addr.into_ipv4_bytes() {
                    let old_bytes = read_4(self.0.as_ref(), DST_ADDR_OFFSET);
                    let updated = !checksum::update_2byte_aligned_address(
                        !self.checksum(),
                        &old_bytes,
                        &new_bytes,
                    );
                    self.set_checksum(updated);
                    write_slice(self.0.as_mut(), DST_ADDR_OFFSET, &new_bytes);
                }
            }

            /// Decrements TTL by 1 (`wrapping_sub(1)`) and incrementally updates the header checksum.
            #[inline]
            pub fn decrease_ttl_with_checksum_update(&mut self) {
                let b = self.0.as_mut();
                if b.len() < IPV4_MINIMUM_SIZE {
                    return;
                }
                let old_word = u16::from_be_bytes([b[TTL_OFFSET], b[PROTOCOL_OFFSET]]);
                b[TTL_OFFSET] = b[TTL_OFFSET].wrapping_sub(1);
                let new_word = u16::from_be_bytes([b[TTL_OFFSET], b[PROTOCOL_OFFSET]]);
                let old_csum = u16::from_be_bytes([b[XSUM_OFFSET], b[XSUM_OFFSET + 1]]);
                let updated = !checksum::update_2byte_aligned_u16(!old_csum, old_word, new_word);
                b[XSUM_OFFSET..XSUM_OFFSET + 2].copy_from_slice(&updated.to_be_bytes());
            }

            /// Encodes a standard 20-byte IPv4 header from `fields`.
            #[inline]
            pub fn encode(&mut self, fields: &Ipv4Fields) {
                self.encode_with_options(fields, &[]);
            }

            /// Encodes an IPv4 header from `fields` plus optional `options` (padded to 4-byte boundary).
            pub fn encode_with_options(&mut self, fields: &Ipv4Fields, options: &[u8]) {
                let opt_len = options.len().min(IPV4_MAXIMUM_OPTIONS_SIZE);
                let padded_opt_len = (opt_len + 3) & !3;
                let hdr_len = (IPV4_MINIMUM_SIZE + padded_opt_len) as u8;

                self.set_header_length(hdr_len);
                self.set_tos(fields.tos);
                self.set_total_length(fields.total_length);
                self.set_id(fields.id);
                self.set_flags_fragment_offset(fields.flags, fields.fragment_offset);
                self.set_ttl(fields.ttl);
                self.set_protocol(fields.protocol);
                self.set_checksum(fields.checksum);
                self.set_source_addr(fields.src_addr);
                self.set_destination_addr(fields.dst_addr);

                if padded_opt_len > 0 {
                    if let Some(dst) = self
                        .0
                        .as_mut()
                        .get_mut(OPTIONS_OFFSET..OPTIONS_OFFSET + padded_opt_len)
                    {
                        dst[..opt_len].copy_from_slice(&options[..opt_len]);
                        dst[opt_len..].fill(0);
                    }
                }
            }

            /// Updates `total_length` and `checksum` from a precomputed `partial_checksum`
            /// (checksum of header excluding total length and checksum fields).
            #[inline]
            pub fn encode_partial(&mut self, partial_checksum: u16, total_length: u16) {
                self.set_total_length(total_length);
                let len_bytes = total_length.to_be_bytes();
                let xsum = checksum::checksum(&len_bytes, partial_checksum);
                self.set_checksum(!xsum);
            }
        }
    };
}

impl_ipv4_read!(Ipv4);
impl_ipv4_read!(Ipv4Mut);
impl_ipv4_write!(Ipv4);
impl_ipv4_write!(Ipv4Mut);

/// Reports whether `addr` is in `224.0.0.0/4` (`0xe0..=0xef`).
#[inline]
pub fn is_v4_multicast_address(addr: Address) -> bool {
    addr.bit_len() == IPV4_ADDRESS_SIZE_BITS && addr.as_4().is_some_and(|b| (b[0] & 0xf0) == 0xe0)
}

/// Reports whether `addr` is in `127.0.0.0/8`.
#[inline]
pub fn is_v4_loopback_address(addr: Address) -> bool {
    addr.bit_len() == IPV4_ADDRESS_SIZE_BITS && addr.as_4().is_some_and(|b| b[0] == 0x7f)
}

/// Reports whether `addr` is in `169.254.0.0/16` (RFC 3927).
#[inline]
pub fn is_v4_link_local_unicast_address(addr: Address) -> bool {
    addr.bit_len() == IPV4_ADDRESS_SIZE_BITS
        && addr.as_4().is_some_and(|b| b[0] == 0xa9 && b[1] == 0xfe)
}

/// Reports whether `addr` is in `224.0.0.0/24` (RFC 5771).
#[inline]
pub fn is_v4_link_local_multicast_address(addr: Address) -> bool {
    addr.bit_len() == IPV4_ADDRESS_SIZE_BITS
        && addr
            .as_4()
            .is_some_and(|b| b[0] == 0xe0 && b[1] == 0x00 && b[2] == 0x00)
}
