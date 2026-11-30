//! ICMPv6 header views, message types/codes, and wire checksum helpers (`gtcpip/header/icmpv6.go` parity).

use crate::checksum;
use crate::header::{
    pseudo_header_checksum, read_u16_be, read_u32_be, read_u8, write_u16_be, write_u32_be,
    write_u8, IntoAddress, ICMPV6_HEADER_SIZE, ICMPV6_MINIMUM_SIZE, ICMPV6_PAYLOAD_OFFSET,
    ICMPV6_PROTOCOL_NUMBER,
};

const ICMPV6_TYPE_OFFSET: usize = 0;
const ICMPV6_CODE_OFFSET: usize = 1;
const ICMPV6_CHECKSUM_OFFSET: usize = 2;
const ICMPV6_POINTER_OFFSET: usize = 4;
const ICMPV6_MTU_OFFSET: usize = 4;
const ICMPV6_IDENT_OFFSET: usize = 4;
const ICMPV6_SEQUENCE_OFFSET: usize = 6;

/// ICMPv6 Type field (RFC 4443 / RFC 4861).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Icmpv6Type(pub u8);

impl Icmpv6Type {
    /// Destination Unreachable (`1`).
    pub const DST_UNREACHABLE: Self = Self(1);
    /// Packet Too Big (`2`).
    pub const PACKET_TOO_BIG: Self = Self(2);
    /// Time Exceeded (`3`).
    pub const TIME_EXCEEDED: Self = Self(3);
    /// Parameter Problem (`4`).
    pub const PARAM_PROBLEM: Self = Self(4);
    /// Echo Request (`128`).
    pub const ECHO_REQUEST: Self = Self(128);
    /// Echo Reply (`129`).
    pub const ECHO_REPLY: Self = Self(129);
    /// Multicast Listener Query (`130`).
    pub const MULTICAST_LISTENER_QUERY: Self = Self(130);
    /// Multicast Listener Report (`131`).
    pub const MULTICAST_LISTENER_REPORT: Self = Self(131);
    /// Multicast Listener Done (`132`).
    pub const MULTICAST_LISTENER_DONE: Self = Self(132);
    /// NDP Router Solicitation (`133`).
    pub const ROUTER_SOLICIT: Self = Self(133);
    /// NDP Router Advertisement (`134`).
    pub const ROUTER_ADVERT: Self = Self(134);
    /// NDP Neighbor Solicitation (`135`).
    pub const NEIGHBOR_SOLICIT: Self = Self(135);
    /// NDP Neighbor Advertisement (`136`).
    pub const NEIGHBOR_ADVERT: Self = Self(136);
    /// NDP Redirect (`137`).
    pub const REDIRECT_MSG: Self = Self(137);
    /// MLDv2 Multicast Listener Report (`143`).
    pub const MULTICAST_LISTENER_V2_REPORT: Self = Self(143);

    /// Returns `true` if this is an ICMPv6 error message (`0..=127`, high bit `0` per RFC 4443 section 2.1).
    #[inline]
    pub const fn is_error_type(self) -> bool {
        (self.0 & 0x80) == 0
    }

    /// Returns the raw `u8` type value.
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self.0
    }
}

impl From<u8> for Icmpv6Type {
    #[inline]
    fn from(v: u8) -> Self {
        Self(v)
    }
}

impl From<Icmpv6Type> for u8 {
    #[inline]
    fn from(t: Icmpv6Type) -> Self {
        t.0
    }
}

/// ICMPv6 Code field (RFC 4443).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Icmpv6Code(pub u8);

impl Icmpv6Code {
    /// Unused / zero code (`0`).
    pub const UNUSED: Self = Self(0);

    // Destination Unreachable (Type 1) codes
    /// No route to destination (`0`).
    pub const NETWORK_UNREACHABLE: Self = Self(0);
    /// Communication with destination administratively prohibited (`1`).
    pub const PROHIBITED: Self = Self(1);
    /// Beyond scope of source address (`2`).
    pub const BEYOND_SCOPE: Self = Self(2);
    /// Address unreachable (`3`).
    pub const ADDRESS_UNREACHABLE: Self = Self(3);
    /// Port unreachable (`4`).
    pub const PORT_UNREACHABLE: Self = Self(4);
    /// Source address failed ingress/egress policy (`5`).
    pub const POLICY: Self = Self(5);
    /// Reject route to destination (`6`).
    pub const REJECT_ROUTE: Self = Self(6);

    // Time Exceeded (Type 3) codes
    /// Hop limit exceeded in transit (`0`).
    pub const HOP_LIMIT_EXCEEDED: Self = Self(0);
    /// Fragment reassembly time exceeded (`1`).
    pub const REASSEMBLY_TIMEOUT: Self = Self(1);

    // Parameter Problem (Type 4) codes
    /// Erroneous header field encountered (`0`).
    pub const ERRONEOUS_HEADER: Self = Self(0);
    /// Unrecognized Next Header type encountered (`1`).
    pub const UNKNOWN_HEADER: Self = Self(1);
    /// Unrecognized IPv6 option encountered (`2`).
    pub const UNKNOWN_OPTION: Self = Self(2);

    /// Returns the raw `u8` code value.
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self.0
    }
}

impl From<u8> for Icmpv6Code {
    #[inline]
    fn from(v: u8) -> Self {
        Self(v)
    }
}

impl From<Icmpv6Code> for u8 {
    #[inline]
    fn from(c: Icmpv6Code) -> Self {
        c.0
    }
}

/// Bounds-checked view over an ICMPv6 packet buffer (`Icmpv6<&[u8]>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Icmpv6<T>(pub T);

/// Bounds-checked mutable view over an ICMPv6 packet buffer (`Icmpv6Mut<&mut [u8]>`).
#[derive(Debug, PartialEq, Eq)]
pub struct Icmpv6Mut<T>(pub T);

impl<T: AsRef<[u8]>> AsRef<[u8]> for Icmpv6<T> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl<T: AsRef<[u8]>> AsRef<[u8]> for Icmpv6Mut<T> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl<T: AsMut<[u8]>> AsMut<[u8]> for Icmpv6Mut<T> {
    #[inline]
    fn as_mut(&mut self) -> &mut [u8] {
        self.0.as_mut()
    }
}

macro_rules! impl_icmpv6_read {
    ($ty:ident) => {
        impl<T: AsRef<[u8]>> $ty<T> {
            /// Wraps `buf` as an ICMPv6 view without panicking on short buffers.
            #[inline]
            pub const fn new(buf: T) -> Self {
                Self(buf)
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

            /// Returns `true` if `buf` has at least `ICMPV6_MINIMUM_SIZE` (`8`) bytes.
            #[inline]
            pub fn is_valid(&self) -> bool {
                self.0.as_ref().len() >= ICMPV6_MINIMUM_SIZE
            }

            /// Returns the ICMPv6 Type field (`b[0]`).
            #[inline]
            pub fn icmp_type(&self) -> Icmpv6Type {
                Icmpv6Type(read_u8(self.0.as_ref(), ICMPV6_TYPE_OFFSET))
            }

            /// Returns the ICMPv6 Code field (`b[1]`).
            #[inline]
            pub fn code(&self) -> Icmpv6Code {
                Icmpv6Code(read_u8(self.0.as_ref(), ICMPV6_CODE_OFFSET))
            }

            /// Returns the wire Checksum field (`b[2..4]`).
            #[inline]
            pub fn checksum(&self) -> u16 {
                read_u16_be(self.0.as_ref(), ICMPV6_CHECKSUM_OFFSET)
            }

            /// Returns the 32-bit type-specific data field (`b[4..8]`).
            #[inline]
            pub fn type_specific(&self) -> u32 {
                read_u32_be(self.0.as_ref(), ICMPV6_POINTER_OFFSET)
            }

            /// Returns the 32-bit MTU field (`b[4..8]`) for Packet Too Big messages.
            #[inline]
            pub fn mtu(&self) -> u32 {
                read_u32_be(self.0.as_ref(), ICMPV6_MTU_OFFSET)
            }

            /// Returns the Echo Request/Reply Identifier field (`b[4..6]`).
            #[inline]
            pub fn ident(&self) -> u16 {
                read_u16_be(self.0.as_ref(), ICMPV6_IDENT_OFFSET)
            }

            /// Returns the Echo Request/Reply Sequence field (`b[6..8]`).
            #[inline]
            pub fn sequence(&self) -> u16 {
                read_u16_be(self.0.as_ref(), ICMPV6_SEQUENCE_OFFSET)
            }

            /// Returns the ICMPv6 message body following the 4-byte fixed header (`b[4..]`, e.g. for NDP).
            #[inline]
            pub fn message_body(&self) -> &[u8] {
                self.0.as_ref().get(ICMPV6_HEADER_SIZE..).unwrap_or(&[])
            }

            /// Returns the ICMPv6 payload following the 8-byte Echo/Error header (`b[8..]`).
            #[inline]
            pub fn payload(&self) -> &[u8] {
                self.0.as_ref().get(ICMPV6_PAYLOAD_OFFSET..).unwrap_or(&[])
            }
        }
    };
}

macro_rules! impl_icmpv6_write {
    ($ty:ident) => {
        impl<T: AsRef<[u8]> + AsMut<[u8]>> $ty<T> {
            /// Returns a mutable slice of the ICMPv6 message body (`b[4..]`).
            #[inline]
            pub fn message_body_mut(&mut self) -> &mut [u8] {
                self.0
                    .as_mut()
                    .get_mut(ICMPV6_HEADER_SIZE..)
                    .unwrap_or(&mut [])
            }

            /// Returns a mutable slice of the ICMPv6 payload (`b[8..]`).
            #[inline]
            pub fn payload_mut(&mut self) -> &mut [u8] {
                self.0
                    .as_mut()
                    .get_mut(ICMPV6_PAYLOAD_OFFSET..)
                    .unwrap_or(&mut [])
            }

            /// Sets the ICMPv6 Type field (`b[0]`).
            #[inline]
            pub fn set_type(&mut self, t: impl Into<Icmpv6Type>) {
                write_u8(self.0.as_mut(), ICMPV6_TYPE_OFFSET, t.into().0);
            }

            /// Sets the ICMPv6 Code field (`b[1]`).
            #[inline]
            pub fn set_code(&mut self, c: impl Into<Icmpv6Code>) {
                write_u8(self.0.as_mut(), ICMPV6_CODE_OFFSET, c.into().0);
            }

            /// Sets the wire Checksum field (`b[2..4]`).
            #[inline]
            pub fn set_checksum(&mut self, cs: u16) {
                checksum::put(
                    self.0
                        .as_mut()
                        .get_mut(ICMPV6_CHECKSUM_OFFSET..ICMPV6_CHECKSUM_OFFSET + 2)
                        .unwrap_or(&mut []),
                    cs,
                );
            }

            /// Sets the 32-bit type-specific field (`b[4..8]`).
            #[inline]
            pub fn set_type_specific(&mut self, val: u32) {
                write_u32_be(self.0.as_mut(), ICMPV6_POINTER_OFFSET, val);
            }

            /// Sets the 32-bit MTU field (`b[4..8]`) for Packet Too Big messages.
            #[inline]
            pub fn set_mtu(&mut self, mtu: u32) {
                write_u32_be(self.0.as_mut(), ICMPV6_MTU_OFFSET, mtu);
            }

            /// Sets the Echo Identifier field (`b[4..6]`).
            #[inline]
            pub fn set_ident(&mut self, ident: u16) {
                write_u16_be(self.0.as_mut(), ICMPV6_IDENT_OFFSET, ident);
            }

            /// Sets the Echo Identifier field (`b[4..6]`) and incrementally updates the wire checksum.
            #[inline]
            pub fn set_ident_with_checksum_update(&mut self, new_ident: u16) {
                if self.0.as_ref().len() < ICMPV6_MINIMUM_SIZE {
                    return;
                }
                let old_ident = self.ident();
                self.set_ident(new_ident);
                let updated =
                    !checksum::update_2byte_aligned_u16(!self.checksum(), old_ident, new_ident);
                self.set_checksum(updated);
            }

            /// Sets the Echo Sequence field (`b[6..8]`).
            #[inline]
            pub fn set_sequence(&mut self, sequence: u16) {
                write_u16_be(self.0.as_mut(), ICMPV6_SEQUENCE_OFFSET, sequence);
            }

            /// Incrementally updates the wire ICMPv6 checksum when a pseudo-header IPv6 address changes.
            #[inline]
            pub fn update_checksum_pseudo_header_address(
                &mut self,
                old: impl IntoAddress,
                new: impl IntoAddress,
            ) {
                if self.0.as_ref().len() < ICMPV6_HEADER_SIZE {
                    return;
                }
                let old_addr = old.into_tcpip_address();
                let new_addr = new.into_tcpip_address();
                let updated = !checksum::update_2byte_aligned_address(
                    !self.checksum(),
                    old_addr.as_slice(),
                    new_addr.as_slice(),
                );
                self.set_checksum(updated);
            }
        }
    };
}

impl_icmpv6_read!(Icmpv6);
impl_icmpv6_read!(Icmpv6Mut);
impl_icmpv6_write!(Icmpv6);
impl_icmpv6_write!(Icmpv6Mut);

/// Parameters for [`icmpv6_checksum_params`] (`gtcpip/header.ICMPv6ChecksumParams`).
#[derive(Debug, Clone, Copy)]
pub struct Icmpv6ChecksumParams<'a> {
    /// Raw ICMPv6 header (or full ICMPv6 message if `payload_len == 0`).
    pub header: &'a [u8],
    /// Source IPv6 address bytes (16 bytes).
    pub src: &'a [u8],
    /// Destination IPv6 address bytes (16 bytes).
    pub dst: &'a [u8],
    /// Uninverted checksum of any detached payload (`0` when `header` contains full message).
    pub payload_csum: u16,
    /// Byte length of any detached payload (`0` when `header` contains full message).
    pub payload_len: usize,
}

/// Calculates the **INVERTED wire checksum** (`!sum`) over the IPv6 pseudo-header, `hdr`
/// (skipping `hdr[2..4]`), and optional detached payload (`payload_csum`, `payload_len`),
/// matching `gtcpip/header/icmpv6.go:ICMPv6Checksum` identically!
#[inline]
pub fn icmpv6_checksum(
    hdr: impl AsRef<[u8]>,
    src: &[u8],
    dst: &[u8],
    payload_csum: u16,
    payload_len: usize,
) -> u16 {
    let h = hdr.as_ref();
    let total_len = h.len().saturating_add(payload_len).min(u16::MAX as usize) as u16;
    let mut xsum = pseudo_header_checksum(ICMPV6_PROTOCOL_NUMBER, src, dst, total_len);
    xsum = checksum::combine(xsum, payload_csum);
    let first = h.get(..ICMPV6_CHECKSUM_OFFSET.min(h.len())).unwrap_or(&[]);
    let rest = h
        .get((ICMPV6_CHECKSUM_OFFSET + 2).min(h.len())..)
        .unwrap_or(&[]);
    xsum = checksum::checksum(first, xsum);
    xsum = checksum::checksum(rest, xsum);
    !xsum
}

/// Calculates the **INVERTED wire checksum** from [`Icmpv6ChecksumParams`].
#[inline]
pub fn icmpv6_checksum_params(params: Icmpv6ChecksumParams<'_>) -> u16 {
    icmpv6_checksum(
        params.header,
        params.src,
        params.dst,
        params.payload_csum,
        params.payload_len,
    )
}
