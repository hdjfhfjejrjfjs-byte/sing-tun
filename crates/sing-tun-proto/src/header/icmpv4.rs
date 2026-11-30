//! ICMPv4 header views, message types/codes, and wire checksum helper (`gtcpip/header/icmpv4.go` parity).

use crate::checksum;
use crate::header::{
    read_u16_be, read_u8, write_u16_be, write_u8, ICMPV4_MINIMUM_SIZE, ICMPV4_PAYLOAD_OFFSET,
};

const ICMPV4_TYPE_OFFSET: usize = 0;
const ICMPV4_CODE_OFFSET: usize = 1;
const ICMPV4_CHECKSUM_OFFSET: usize = 2;
const ICMPV4_IDENT_OFFSET: usize = 4;
const ICMPV4_POINTER_OFFSET: usize = 4;
const ICMPV4_SEQUENCE_OFFSET: usize = 6;
const ICMPV4_MTU_OFFSET: usize = 6;

/// ICMPv4 Type field (RFC 792).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Icmpv4Type(pub u8);

impl Icmpv4Type {
    /// Echo Reply (`0`).
    pub const ECHO_REPLY: Self = Self(0);
    /// Destination Unreachable (`3`).
    pub const DST_UNREACHABLE: Self = Self(3);
    /// Source Quench (`4`).
    pub const SRC_QUENCH: Self = Self(4);
    /// Redirect (`5`).
    pub const REDIRECT: Self = Self(5);
    /// Echo Request (`8`).
    pub const ECHO: Self = Self(8);
    /// Time Exceeded (`11`).
    pub const TIME_EXCEEDED: Self = Self(11);
    /// Parameter Problem (`12`).
    pub const PARAM_PROBLEM: Self = Self(12);
    /// Timestamp Request (`13`).
    pub const TIMESTAMP: Self = Self(13);
    /// Timestamp Reply (`14`).
    pub const TIMESTAMP_REPLY: Self = Self(14);
    /// Information Request (`15`).
    pub const INFO_REQUEST: Self = Self(15);
    /// Information Reply (`16`).
    pub const INFO_REPLY: Self = Self(16);

    /// Reports whether this ICMPv4 type is an ICMP error message (`3, 4, 5, 11, 12`).
    #[inline]
    pub const fn is_error_type(self) -> bool {
        matches!(
            self,
            Self::DST_UNREACHABLE
                | Self::SRC_QUENCH
                | Self::REDIRECT
                | Self::TIME_EXCEEDED
                | Self::PARAM_PROBLEM
        )
    }

    /// Returns the raw `u8` type value.
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self.0
    }
}

impl From<u8> for Icmpv4Type {
    #[inline]
    fn from(v: u8) -> Self {
        Self(v)
    }
}

impl From<Icmpv4Type> for u8 {
    #[inline]
    fn from(t: Icmpv4Type) -> Self {
        t.0
    }
}

/// ICMPv4 Code field (RFC 792 / RFC 1122 / RFC 1812).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Icmpv4Code(pub u8);

impl Icmpv4Code {
    /// Unused / zero code (`0`).
    pub const UNUSED: Self = Self(0);

    // Time Exceeded codes
    /// Time to Live exceeded in transit (`0`).
    pub const TTL_EXCEEDED: Self = Self(0);
    /// Fragment reassembly time exceeded (`1`).
    pub const REASSEMBLY_TIMEOUT: Self = Self(1);

    // Destination Unreachable codes
    /// Network Unreachable (`0`).
    pub const NET_UNREACHABLE: Self = Self(0);
    /// Host Unreachable (`1`).
    pub const HOST_UNREACHABLE: Self = Self(1);
    /// Protocol Unreachable (`2`).
    pub const PROTO_UNREACHABLE: Self = Self(2);
    /// Port Unreachable (`3`).
    pub const PORT_UNREACHABLE: Self = Self(3);
    /// Fragmentation Needed and DF Set (`4`).
    pub const FRAGMENTATION_NEEDED: Self = Self(4);
    /// Source Route Failed (`5`).
    pub const SOURCE_ROUTE_FAILED: Self = Self(5);
    /// Destination Network Unknown (`6`).
    pub const DESTINATION_NETWORK_UNKNOWN: Self = Self(6);
    /// Destination Host Unknown (`7`).
    pub const DESTINATION_HOST_UNKNOWN: Self = Self(7);
    /// Source Host Isolated (`8`).
    pub const SOURCE_HOST_ISOLATED: Self = Self(8);
    /// Network Administratively Prohibited (`9`).
    pub const NET_PROHIBITED: Self = Self(9);
    /// Host Administratively Prohibited (`10`).
    pub const HOST_PROHIBITED: Self = Self(10);
    /// Network Unreachable for ToS (`11`).
    pub const NET_UNREACHABLE_FOR_TOS: Self = Self(11);
    /// Host Unreachable for ToS (`12`).
    pub const HOST_UNREACHABLE_FOR_TOS: Self = Self(12);
    /// Communication Administratively Prohibited (`13`).
    pub const ADMIN_PROHIBITED: Self = Self(13);
    /// Host Precedence Violation (`14`).
    pub const HOST_PRECEDENCE_VIOLATION: Self = Self(14);
    /// Precedence Cutoff in Effect (`15`).
    pub const PRECEDENCE_CUT_IN_EFFECT: Self = Self(15);

    /// Returns the raw `u8` code value.
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self.0
    }
}

impl From<u8> for Icmpv4Code {
    #[inline]
    fn from(v: u8) -> Self {
        Self(v)
    }
}

impl From<Icmpv4Code> for u8 {
    #[inline]
    fn from(c: Icmpv4Code) -> Self {
        c.0
    }
}

/// Bounds-checked view over an ICMPv4 packet buffer (`Icmpv4<&[u8]>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Icmpv4<T>(pub T);

/// Bounds-checked mutable view over an ICMPv4 packet buffer (`Icmpv4Mut<&mut [u8]>`).
#[derive(Debug, PartialEq, Eq)]
pub struct Icmpv4Mut<T>(pub T);

impl<T: AsRef<[u8]>> AsRef<[u8]> for Icmpv4<T> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl<T: AsRef<[u8]>> AsRef<[u8]> for Icmpv4Mut<T> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl<T: AsMut<[u8]>> AsMut<[u8]> for Icmpv4Mut<T> {
    #[inline]
    fn as_mut(&mut self) -> &mut [u8] {
        self.0.as_mut()
    }
}

macro_rules! impl_icmpv4_read {
    ($ty:ident) => {
        impl<T: AsRef<[u8]>> $ty<T> {
            /// Wraps `buf` as an ICMPv4 view without panicking on short buffers.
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

            /// Returns `true` if `buf` has at least `ICMPV4_MINIMUM_SIZE` (`8`) bytes.
            #[inline]
            pub fn is_valid(&self) -> bool {
                self.0.as_ref().len() >= ICMPV4_MINIMUM_SIZE
            }

            /// Returns the ICMPv4 Type field (`b[0]`).
            #[inline]
            pub fn icmp_type(&self) -> Icmpv4Type {
                Icmpv4Type(read_u8(self.0.as_ref(), ICMPV4_TYPE_OFFSET))
            }

            /// Returns the ICMPv4 Code field (`b[1]`).
            #[inline]
            pub fn code(&self) -> Icmpv4Code {
                Icmpv4Code(read_u8(self.0.as_ref(), ICMPV4_CODE_OFFSET))
            }

            /// Returns the wire Checksum field (`b[2..4]`).
            #[inline]
            pub fn checksum(&self) -> u16 {
                read_u16_be(self.0.as_ref(), ICMPV4_CHECKSUM_OFFSET)
            }

            /// Returns the Echo Request/Reply Identifier field (`b[4..6]`).
            #[inline]
            pub fn ident(&self) -> u16 {
                read_u16_be(self.0.as_ref(), ICMPV4_IDENT_OFFSET)
            }

            /// Returns the Echo Request/Reply Sequence field (`b[6..8]`).
            #[inline]
            pub fn sequence(&self) -> u16 {
                read_u16_be(self.0.as_ref(), ICMPV4_SEQUENCE_OFFSET)
            }

            /// Returns the Next-Hop MTU field (`b[6..8]`) for Fragmentation Needed messages.
            #[inline]
            pub fn mtu(&self) -> u16 {
                read_u16_be(self.0.as_ref(), ICMPV4_MTU_OFFSET)
            }

            /// Returns the Parameter Problem Pointer field (`b[4]`).
            #[inline]
            pub fn pointer(&self) -> u8 {
                read_u8(self.0.as_ref(), ICMPV4_POINTER_OFFSET)
            }

            /// Returns the ICMPv4 payload slice (`b[8..]`), or `&[]` if buffer < 8 bytes.
            #[inline]
            pub fn payload(&self) -> &[u8] {
                self.0.as_ref().get(ICMPV4_PAYLOAD_OFFSET..).unwrap_or(&[])
            }
        }
    };
}

macro_rules! impl_icmpv4_write {
    ($ty:ident) => {
        impl<T: AsRef<[u8]> + AsMut<[u8]>> $ty<T> {
            /// Returns a mutable slice of the ICMPv4 payload (`b[8..]`), or `&mut []` if < 8 bytes.
            #[inline]
            pub fn payload_mut(&mut self) -> &mut [u8] {
                self.0
                    .as_mut()
                    .get_mut(ICMPV4_PAYLOAD_OFFSET..)
                    .unwrap_or(&mut [])
            }

            /// Sets the ICMPv4 Type field (`b[0]`).
            #[inline]
            pub fn set_type(&mut self, t: impl Into<Icmpv4Type>) {
                write_u8(self.0.as_mut(), ICMPV4_TYPE_OFFSET, t.into().0);
            }

            /// Sets the ICMPv4 Code field (`b[1]`).
            #[inline]
            pub fn set_code(&mut self, c: impl Into<Icmpv4Code>) {
                write_u8(self.0.as_mut(), ICMPV4_CODE_OFFSET, c.into().0);
            }

            /// Sets the wire Checksum field (`b[2..4]`).
            #[inline]
            pub fn set_checksum(&mut self, cs: u16) {
                checksum::put(
                    self.0
                        .as_mut()
                        .get_mut(ICMPV4_CHECKSUM_OFFSET..ICMPV4_CHECKSUM_OFFSET + 2)
                        .unwrap_or(&mut []),
                    cs,
                );
            }

            /// Sets the Echo Identifier field (`b[4..6]`).
            #[inline]
            pub fn set_ident(&mut self, ident: u16) {
                write_u16_be(self.0.as_mut(), ICMPV4_IDENT_OFFSET, ident);
            }

            /// Sets the Echo Identifier field (`b[4..6]`) and incrementally updates the wire checksum.
            #[inline]
            pub fn set_ident_with_checksum_update(&mut self, new_ident: u16) {
                if self.0.as_ref().len() < ICMPV4_MINIMUM_SIZE {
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
                write_u16_be(self.0.as_mut(), ICMPV4_SEQUENCE_OFFSET, sequence);
            }

            /// Sets the Next-Hop MTU field (`b[6..8]`).
            #[inline]
            pub fn set_mtu(&mut self, mtu: u16) {
                write_u16_be(self.0.as_mut(), ICMPV4_MTU_OFFSET, mtu);
            }

            /// Sets the Parameter Problem Pointer field (`b[4]`).
            #[inline]
            pub fn set_pointer(&mut self, pointer: u8) {
                write_u8(self.0.as_mut(), ICMPV4_POINTER_OFFSET, pointer);
            }
        }
    };
}

impl_icmpv4_read!(Icmpv4);
impl_icmpv4_read!(Icmpv4Mut);
impl_icmpv4_write!(Icmpv4);
impl_icmpv4_write!(Icmpv4Mut);

/// Calculates the **INVERTED wire checksum** (`!sum`) over `hdr` (skipping `hdr[2..4]`) and
/// `payload_csum`, matching `gtcpip/header/icmpv4.go:ICMPv4Checksum` identically!
#[inline]
pub fn icmpv4_checksum(hdr: impl AsRef<[u8]>, payload_csum: u16) -> u16 {
    let h = hdr.as_ref();
    let first = h.get(..ICMPV4_CHECKSUM_OFFSET.min(h.len())).unwrap_or(&[]);
    let rest = h
        .get((ICMPV4_CHECKSUM_OFFSET + 2).min(h.len())..)
        .unwrap_or(&[]);
    let mut xsum = checksum::checksum(first, payload_csum);
    xsum = checksum::checksum(rest, xsum);
    !xsum
}
