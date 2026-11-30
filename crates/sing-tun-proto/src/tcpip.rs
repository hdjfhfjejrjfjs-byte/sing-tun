//! Core network addressing, subnetting, time, and error types (`gtcpip` parity).

use core::borrow::Borrow;
use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::str::FromStr;
use core::time::Duration;

/// Size in bytes of an IEEE 802 MAC address.
pub const LINK_ADDRESS_SIZE: usize = 6;

/// Size in bytes of an IPv4 address.
pub const IPV4_ADDRESS_SIZE: usize = 4;

/// Size in bytes of an IPv6 address.
pub const IPV6_ADDRESS_SIZE: usize = 16;

/// Unspecified IPv4 address bytes.
pub const IPV4_ZERO: [u8; 4] = [0; 4];

/// Unspecified IPv6 address bytes.
pub const IPV6_ZERO: [u8; 16] = [0; 16];

/// Transport layer protocol number (IANA IP protocol number, e.g. TCP = 6, UDP = 17).
pub type TransportProtocolNumber = u8;

/// Network layer protocol number (IEEE 802 EtherType, e.g. IPv4 = `0x0800`, IPv6 = `0x86dd`).
pub type NetworkProtocolNumber = u16;

/// Errors in the `tcpip` address, subnet, and header space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum Error {
    /// A bad or malformed network address was provided.
    #[error("bad address")]
    ErrBadAddress,
    /// A bad or malformed MAC/link address was provided.
    #[error("bad link address")]
    ErrBadLinkAddress,
    /// Subnet address and mask lengths differ.
    #[error("subnet length of address and mask differ")]
    ErrSubnetLengthMismatch,
    /// Subnet address has bits set outside the mask.
    #[error("subnet address has bits set outside the mask")]
    ErrSubnetAddressMasked,
    /// Packet or option header is malformed.
    #[error("malformed header")]
    ErrMalformedHeader,
    /// Provided buffer is too small for the requested operation.
    #[error("buffer too small")]
    ErrBufferTooSmall,
}

impl Error {
    /// Reports whether this error should be excluded from failure counters (`gtcpip.Error.IgnoreStats`).
    #[inline]
    pub const fn ignore_stats(self) -> bool {
        false
    }
}

pub use Error::{
    ErrBadAddress, ErrBadLinkAddress, ErrBufferTooSmall, ErrMalformedHeader,
    ErrSubnetAddressMasked, ErrSubnetLengthMismatch,
};

/// Monotonic clock timestamp stored in nanoseconds (`gtcpip.MonotonicTime`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct MonotonicTime {
    nanoseconds: i64,
}

impl MonotonicTime {
    /// Zero monotonic timestamp.
    pub const ZERO: Self = Self { nanoseconds: 0 };

    /// Infinite monotonic timestamp (`i64::MAX`), matching `MonotonicTimeInfinite()`.
    pub const INFINITE: Self = Self {
        nanoseconds: i64::MAX,
    };

    /// Creates a `MonotonicTime` from raw nanoseconds.
    #[inline]
    pub const fn from_nanos(nanoseconds: i64) -> Self {
        Self { nanoseconds }
    }

    /// Creates a `MonotonicTime` from milliseconds.
    #[inline]
    pub const fn from_millis(milliseconds: i64) -> Self {
        Self {
            nanoseconds: milliseconds.saturating_mul(1_000_000),
        }
    }

    /// Returns the monotonic timestamp furthest in the future (`i64::MAX`).
    #[inline]
    pub const fn infinite() -> Self {
        Self::INFINITE
    }

    /// Returns the raw nanosecond reading.
    #[inline]
    pub const fn nanoseconds(self) -> i64 {
        self.nanoseconds
    }

    /// Returns the reading truncated to milliseconds.
    #[inline]
    pub const fn milliseconds(self) -> i64 {
        self.nanoseconds / 1_000_000
    }

    /// Reports whether `self` is strictly before `other`.
    #[inline]
    pub const fn before(self, other: Self) -> bool {
        self.nanoseconds < other.nanoseconds
    }

    /// Reports whether `self` is strictly after `other`.
    #[inline]
    pub const fn after(self, other: Self) -> bool {
        self.nanoseconds > other.nanoseconds
    }

    /// Adds a `Duration`, saturating at `i64::MAX`.
    #[inline]
    #[allow(clippy::should_implement_trait)]
    pub fn add(self, d: Duration) -> Self {
        let delta = i64::try_from(d.as_nanos()).unwrap_or(i64::MAX);
        Self {
            nanoseconds: self.nanoseconds.saturating_add(delta),
        }
    }

    /// Adds a signed nanosecond delta, saturating on overflow.
    #[inline]
    pub const fn add_signed_nanos(self, delta_ns: i64) -> Self {
        Self {
            nanoseconds: self.nanoseconds.saturating_add(delta_ns),
        }
    }

    /// Returns `self - other` as a non-negative `Duration` (saturating to `Duration::ZERO` if `self <= other`).
    #[inline]
    #[allow(clippy::should_implement_trait)]
    pub const fn sub(self, other: Self) -> Duration {
        if self.nanoseconds <= other.nanoseconds {
            Duration::ZERO
        } else {
            let diff = (self.nanoseconds as i128) - (other.nanoseconds as i128);
            if diff > u64::MAX as i128 {
                Duration::from_nanos(u64::MAX)
            } else {
                Duration::from_nanos(diff as u64)
            }
        }
    }

    /// Returns the signed nanosecond difference `self - other` (clamped to `i64::MIN..=i64::MAX`).
    #[inline]
    pub const fn sub_nanos(self, other: Self) -> i64 {
        let diff = (self.nanoseconds as i128) - (other.nanoseconds as i128);
        if diff > i64::MAX as i128 {
            i64::MAX
        } else if diff < i64::MIN as i128 {
            i64::MIN
        } else {
            diff as i64
        }
    }
}

impl fmt::Display for MonotonicTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.nanoseconds)
    }
}

/// Network-layer IPv4 (4-byte), IPv6 (16-byte), or empty (0-byte) address (`gtcpip.Address`).
///
/// Unused trailing bytes in `addr` are always zeroed so equality, hashing, and ordering
/// are exact and constant-time.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Address {
    addr: [u8; 16],
    length: u8,
}

impl Address {
    /// Empty zero-length address.
    pub const EMPTY: Self = Self {
        addr: [0; 16],
        length: 0,
    };

    /// Constructs an IPv4 `Address` from 4 bytes (`AddrFrom4`).
    #[inline]
    pub const fn from_4(b: [u8; 4]) -> Self {
        let mut addr = [0u8; 16];
        addr[0] = b[0];
        addr[1] = b[1];
        addr[2] = b[2];
        addr[3] = b[3];
        Self { addr, length: 4 }
    }

    /// Constructs an IPv6 `Address` from 16 bytes (`AddrFrom16`).
    #[inline]
    pub const fn from_16(b: [u8; 16]) -> Self {
        Self {
            addr: b,
            length: 16,
        }
    }

    /// Constructs an `Address` from a byte slice (`AddrFromSlice`).
    ///
    /// Returns the empty zero-value `Address` if `slice.len()` is neither 4 nor 16,
    /// matching `gtcpip.AddrFromSlice` without panicking.
    #[inline]
    pub fn from_slice(slice: &[u8]) -> Self {
        match slice.len() {
            4 => Self::from_4([slice[0], slice[1], slice[2], slice[3]]),
            16 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(slice);
                Self::from_16(b)
            }
            _ => Self::EMPTY,
        }
    }

    /// Fallible conversion from a byte slice returning `Err(Error::ErrBadAddress)` if length != 4 and != 16.
    #[inline]
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, Error> {
        let a = Self::from_slice(slice);
        if a.is_empty() {
            Err(Error::ErrBadAddress)
        } else {
            Ok(a)
        }
    }

    /// Constructs an `Address` from `std::net::IpAddr`.
    #[inline]
    pub const fn from_ip_addr(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::from_4(v4.octets()),
            IpAddr::V6(v6) => Self::from_16(v6.octets()),
        }
    }

    /// Constructs an `Address` from `Ipv4Addr`.
    #[inline]
    pub const fn from_ipv4(ip: Ipv4Addr) -> Self {
        Self::from_4(ip.octets())
    }

    /// Constructs an `Address` from `Ipv6Addr`.
    #[inline]
    pub const fn from_ipv6(ip: Ipv6Addr) -> Self {
        Self::from_16(ip.octets())
    }

    /// Converts to `IpAddr`, returning `None` if empty.
    #[inline]
    pub const fn to_ip_addr(&self) -> Option<IpAddr> {
        match self.length {
            4 => Some(IpAddr::V4(Ipv4Addr::new(
                self.addr[0],
                self.addr[1],
                self.addr[2],
                self.addr[3],
            ))),
            16 => Some(IpAddr::V6(Ipv6Addr::from_bits(u128::from_be_bytes(
                self.addr,
            )))),
            _ => None,
        }
    }

    /// Returns the 4-byte array if this is an IPv4 address.
    #[inline]
    pub const fn as_4(&self) -> Option<[u8; 4]> {
        if self.length == 4 {
            Some([self.addr[0], self.addr[1], self.addr[2], self.addr[3]])
        } else {
            None
        }
    }

    /// Returns the 16-byte array if this is an IPv6 address.
    #[inline]
    pub const fn as_16(&self) -> Option<[u8; 16]> {
        if self.length == 16 {
            Some(self.addr)
        } else {
            None
        }
    }

    /// Returns the active address bytes (`0`, `4`, or `16` bytes).
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.addr[..self.length as usize]
    }

    /// Returns the length in bytes (`0`, `4`, or `16`).
    #[inline]
    pub const fn len(&self) -> usize {
        self.length as usize
    }

    /// Returns `true` if this address has length 0.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// Returns the length in bits (`0`, `32`, or `128`).
    #[inline]
    pub const fn bit_len(&self) -> usize {
        (self.length as usize) * 8
    }

    /// Returns `true` if all bytes are zero (including empty address), matching `gtcpip.Address.Unspecified`.
    #[inline]
    pub fn unspecified(&self) -> bool {
        self.addr == [0u8; 16]
    }

    /// Returns the number of matching leading bits with `other`.
    ///
    /// Returns `0` (never panics) if `self` and `other` have different lengths.
    #[inline]
    pub fn matching_prefix(&self, other: impl Borrow<Self>) -> u8 {
        let other = other.borrow();
        if self.length != other.length {
            return 0;
        }
        let mut prefix = 0u8;
        let len = self.length as usize;
        let mut i = 0;
        while i < len {
            let diff = self.addr[i] ^ other.addr[i];
            if diff == 0 {
                prefix += 8;
                i += 1;
            } else {
                prefix += diff.leading_zeros() as u8;
                break;
            }
        }
        prefix
    }

    /// Returns `self` paired with its full bit length as a host `AddressWithPrefix`.
    #[inline]
    pub const fn with_prefix(self) -> AddressWithPrefix {
        AddressWithPrefix {
            address: self,
            prefix_len: self.bit_len(),
        }
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Address({self})")
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.to_ip_addr() {
            Some(ip) => fmt::Display::fmt(&ip, f),
            None => {
                for b in self.as_slice() {
                    write!(f, "{b:02x}")?;
                }
                Ok(())
            }
        }
    }
}

impl From<[u8; 4]> for Address {
    #[inline]
    fn from(b: [u8; 4]) -> Self {
        Self::from_4(b)
    }
}

impl From<[u8; 16]> for Address {
    #[inline]
    fn from(b: [u8; 16]) -> Self {
        Self::from_16(b)
    }
}

impl From<Ipv4Addr> for Address {
    #[inline]
    fn from(ip: Ipv4Addr) -> Self {
        Self::from_ipv4(ip)
    }
}

impl From<Ipv6Addr> for Address {
    #[inline]
    fn from(ip: Ipv6Addr) -> Self {
        Self::from_ipv6(ip)
    }
}

impl From<IpAddr> for Address {
    #[inline]
    fn from(ip: IpAddr) -> Self {
        Self::from_ip_addr(ip)
    }
}

/// Bitmask for a network `Address` (`gtcpip.AddressMask`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct AddressMask {
    mask: [u8; 16],
    length: u8,
}

impl AddressMask {
    /// Constructs a 4-byte IPv4 mask.
    #[inline]
    pub const fn from_4(b: [u8; 4]) -> Self {
        let mut mask = [0u8; 16];
        mask[0] = b[0];
        mask[1] = b[1];
        mask[2] = b[2];
        mask[3] = b[3];
        Self { mask, length: 4 }
    }

    /// Constructs a 16-byte IPv6 mask.
    #[inline]
    pub const fn from_16(b: [u8; 16]) -> Self {
        Self {
            mask: b,
            length: 16,
        }
    }

    /// Constructs a mask from raw bytes (clamped to at most 16 bytes, never panics).
    #[inline]
    pub fn from_bytes(bs: &[u8]) -> Self {
        let len = bs.len().min(16);
        let mut mask = [0u8; 16];
        mask[..len].copy_from_slice(&bs[..len]);
        Self {
            mask,
            length: len as u8,
        }
    }

    /// Constructs a contiguous prefix mask of `prefix_len` ones for an address of `addr_len` bytes.
    #[inline]
    pub fn from_prefix(addr_len: usize, prefix_len: usize) -> Self {
        let len = addr_len.min(16);
        let mut mask = [0u8; 16];
        let mut rem = prefix_len.min(len * 8);
        let mut i = 0;
        while i < len && rem > 0 {
            if rem >= 8 {
                mask[i] = 0xff;
                rem -= 8;
            } else {
                mask[i] = !(0xffu8 >> rem);
                rem = 0;
            }
            i += 1;
        }
        Self {
            mask,
            length: len as u8,
        }
    }

    /// Returns the active mask bytes.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.mask[..self.length as usize]
    }

    /// Returns the mask length in bytes.
    #[inline]
    pub const fn len(&self) -> usize {
        self.length as usize
    }

    /// Returns `true` if the mask has length 0.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// Returns the mask length in bits.
    #[inline]
    pub const fn bit_len(&self) -> usize {
        (self.length as usize) * 8
    }

    /// Returns the number of leading 1 bits, matching `gtcpip.AddressMask.Prefix`.
    #[inline]
    pub fn prefix(&self) -> usize {
        let mut p = 0usize;
        for &b in self.as_slice() {
            p += (!b).leading_zeros() as usize;
        }
        p
    }
}

impl fmt::Debug for AddressMask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AddressMask({self})")
    }
}

impl fmt::Display for AddressMask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for &b in self.as_slice() {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// Network `Address` paired with a prefix length in bits (`gtcpip.AddressWithPrefix`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct AddressWithPrefix {
    /// Network address.
    pub address: Address,
    /// Prefix length in bits.
    pub prefix_len: usize,
}

impl AddressWithPrefix {
    /// Constructs a new `AddressWithPrefix`.
    #[inline]
    pub const fn new(address: Address, prefix_len: usize) -> Self {
        Self {
            address,
            prefix_len,
        }
    }

    /// Converts this `AddressWithPrefix` into a masked `Subnet`, matching `gtcpip.AddressWithPrefix.Subnet`.
    #[inline]
    pub fn subnet(&self) -> Subnet {
        let addr_len = self.address.len();
        let bit_len = addr_len * 8;
        if self.prefix_len == 0 {
            return Subnet {
                address: Address {
                    addr: [0u8; 16],
                    length: addr_len as u8,
                },
                mask: AddressMask {
                    mask: [0u8; 16],
                    length: addr_len as u8,
                },
            };
        }
        if self.prefix_len >= bit_len {
            let mut mask = [0u8; 16];
            let mut i = 0;
            while i < addr_len {
                mask[i] = 0xff;
                i += 1;
            }
            return Subnet {
                address: self.address,
                mask: AddressMask {
                    mask,
                    length: addr_len as u8,
                },
            };
        }

        let mask = AddressMask::from_prefix(addr_len, self.prefix_len);
        let mut masked_addr = [0u8; 16];
        let mut i = 0;
        while i < addr_len {
            masked_addr[i] = self.address.addr[i] & mask.mask[i];
            i += 1;
        }
        Subnet {
            address: Address {
                addr: masked_addr,
                length: addr_len as u8,
            },
            mask,
        }
    }
}

impl fmt::Display for AddressWithPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix_len)
    }
}

/// Network subnet defined by a masked network ID `Address` and `AddressMask` (`gtcpip.Subnet`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Subnet {
    address: Address,
    mask: AddressMask,
}

impl Subnet {
    /// Creates a validated `Subnet`, checking that `address` and `mask` have identical lengths
    /// and that `address` has no host bits set outside `mask` (`gtcpip.NewSubnet`).
    pub fn new(address: Address, mask: AddressMask) -> Result<Self, Error> {
        if address.len() != mask.len() {
            return Err(Error::ErrSubnetLengthMismatch);
        }
        for i in 0..address.len() {
            if address.addr[i] & !mask.mask[i] != 0 {
                return Err(Error::ErrSubnetAddressMasked);
            }
        }
        Ok(Self { address, mask })
    }

    /// Returns `true` iff `addr` has the same byte length and matches this subnet's masked prefix.
    #[inline]
    pub fn contains(&self, addr: impl Borrow<Address>) -> bool {
        let addr = addr.borrow();
        if addr.len() != self.address.len() {
            return false;
        }
        for i in 0..addr.len() {
            if (addr.addr[i] & self.mask.mask[i]) != self.address.addr[i] {
                return false;
            }
        }
        true
    }

    /// Returns `(ones, zeros)` bit counts in the subnet mask.
    #[inline]
    pub fn bits(&self) -> (usize, usize) {
        let ones = self.mask.prefix();
        (ones, self.mask.bit_len().saturating_sub(ones))
    }

    /// Returns the prefix length in bits.
    #[inline]
    pub fn prefix(&self) -> usize {
        self.mask.prefix()
    }

    /// Returns the network ID `Address` of the subnet.
    #[inline]
    pub const fn id(&self) -> Address {
        self.address
    }

    /// Returns the `AddressMask` of the subnet.
    #[inline]
    pub const fn mask(&self) -> AddressMask {
        self.mask
    }

    /// Returns the subnet's broadcast address (`id | !mask`).
    #[inline]
    pub fn broadcast(&self) -> Address {
        let mut copy = self.address;
        for i in 0..copy.len() {
            copy.addr[i] |= !self.mask.mask[i];
        }
        copy
    }

    /// Reports whether `address` is a subnet broadcast address (IPv4 only, prefix <= 30 per RFC 3021).
    #[inline]
    pub fn is_broadcast(&self, address: impl Borrow<Address>) -> bool {
        let address = address.borrow();
        if address.len() != IPV4_ADDRESS_SIZE {
            return false;
        }
        self.prefix() <= 30 && self.broadcast() == *address
    }
}

impl fmt::Display for Subnet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.id(), self.prefix())
    }
}

/// 6-byte IEEE 802 MAC / link-layer address (`gtcpip.LinkAddress`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct LinkAddress(pub [u8; LINK_ADDRESS_SIZE]);

impl LinkAddress {
    /// Unspecified all-zeros MAC address (`00:00:00:00:00:00`).
    pub const UNSPECIFIED: Self = Self([0; LINK_ADDRESS_SIZE]);

    /// Broadcast all-ones MAC address (`ff:ff:ff:ff:ff:ff`).
    pub const BROADCAST: Self = Self([0xff; LINK_ADDRESS_SIZE]);

    /// Constructs a `LinkAddress` from 6 bytes.
    #[inline]
    pub const fn new(bytes: [u8; LINK_ADDRESS_SIZE]) -> Self {
        Self(bytes)
    }

    /// Constructs a `LinkAddress` from an exact 6-byte slice.
    #[inline]
    pub fn from_slice(slice: &[u8]) -> Option<Self> {
        if slice.len() == LINK_ADDRESS_SIZE {
            Some(Self([
                slice[0], slice[1], slice[2], slice[3], slice[4], slice[5],
            ]))
        } else {
            None
        }
    }

    /// Returns the underlying 6-byte slice.
    #[inline]
    pub const fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Returns the underlying 6-byte array.
    #[inline]
    pub const fn octets(&self) -> [u8; LINK_ADDRESS_SIZE] {
        self.0
    }

    /// Parses an IEEE 802 MAC address in `aa:bb:cc:dd:ee:ff` or `aa-bb-cc-dd-ee-ff` format.
    pub fn parse(s: &str) -> Result<Self, Error> {
        let sep = if s.contains(':') {
            if s.contains('-') {
                return Err(Error::ErrBadLinkAddress);
            }
            ':'
        } else if s.contains('-') {
            '-'
        } else {
            return Err(Error::ErrBadLinkAddress);
        };

        let mut out = [0u8; LINK_ADDRESS_SIZE];
        let mut count = 0usize;
        for part in s.split(sep) {
            if count >= LINK_ADDRESS_SIZE || part.is_empty() || part.len() > 2 {
                return Err(Error::ErrBadLinkAddress);
            }
            let byte = u8::from_str_radix(part, 16).map_err(|_| Error::ErrBadLinkAddress)?;
            out[count] = byte;
            count += 1;
        }
        if count != LINK_ADDRESS_SIZE {
            return Err(Error::ErrBadLinkAddress);
        }
        Ok(Self(out))
    }
}

impl FromStr for LinkAddress {
    type Err = Error;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl From<[u8; LINK_ADDRESS_SIZE]> for LinkAddress {
    #[inline]
    fn from(b: [u8; LINK_ADDRESS_SIZE]) -> Self {
        Self(b)
    }
}

impl AsRef<[u8]> for LinkAddress {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for LinkAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LinkAddress({self})")
    }
}

impl fmt::Display for LinkAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

/// Helper alias matching `gtcpip.AddrFrom4`.
#[inline]
pub const fn addr_from_4(b: [u8; 4]) -> Address {
    Address::from_4(b)
}

/// Helper alias matching `gtcpip.AddrFrom16`.
#[inline]
pub const fn addr_from_16(b: [u8; 16]) -> Address {
    Address::from_16(b)
}

/// Helper alias matching `gtcpip.AddrFromSlice`.
#[inline]
pub fn addr_from_slice(slice: &[u8]) -> Address {
    Address::from_slice(slice)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_conversions_and_prefix() {
        let v4 = Address::from_ip_addr(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)));
        assert_eq!(v4.len(), 4);
        assert_eq!(v4.bit_len(), 32);
        assert!(!v4.unspecified());
        assert_eq!(
            v4.to_ip_addr(),
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)))
        );
        assert_eq!(v4.to_string(), "192.168.1.42");

        let v4_peer = Address::from_4([192, 168, 1, 128]);
        assert_eq!(v4.matching_prefix(v4_peer), 24);
        assert_eq!(v4.matching_prefix(v4), 32);

        let v6_ip: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let v6 = Address::from_ip_addr(IpAddr::V6(v6_ip));
        assert_eq!(v6.len(), 16);
        assert_eq!(v6.bit_len(), 128);
        assert_eq!(v6.to_ip_addr(), Some(IpAddr::V6(v6_ip)));
        assert_eq!(v6.to_string(), "2001:db8::1");
        // Mismatched lengths never panic, returning 0.
        assert_eq!(v4.matching_prefix(v6), 0);

        // Invalid slice returns empty Address without panicking.
        let bad = Address::from_slice(&[1, 2, 3]);
        assert!(bad.is_empty());
        assert!(bad.unspecified());
        assert_eq!(bad.to_ip_addr(), None);
    }

    #[test]
    fn subnet_operations_and_broadcast_rfc3021() {
        let net = AddressWithPrefix::new(Address::from_4([192, 168, 1, 99]), 24).subnet();
        assert_eq!(net.id(), Address::from_4([192, 168, 1, 0]));
        assert_eq!(net.prefix(), 24);
        assert_eq!(net.bits(), (24, 8));
        assert!(net.contains(Address::from_4([192, 168, 1, 1])));
        assert!(!net.contains(Address::from_4([192, 168, 2, 1])));
        assert_eq!(net.broadcast(), Address::from_4([192, 168, 1, 255]));
        assert!(net.is_broadcast(Address::from_4([192, 168, 1, 255])));
        assert!(!net.is_broadcast(Address::from_4([192, 168, 1, 1])));

        // /31 and /32 subnets do NOT treat highest address as broadcast (RFC 3021).
        let slash31 = AddressWithPrefix::new(Address::from_4([10, 0, 0, 0]), 31).subnet();
        assert!(!slash31.is_broadcast(Address::from_4([10, 0, 0, 1])));
        let slash32 = Address::from_4([10, 0, 0, 1]).with_prefix().subnet();
        assert!(!slash32.is_broadcast(Address::from_4([10, 0, 0, 1])));

        // Validation errors.
        assert_eq!(
            Subnet::new(
                Address::from_4([10, 0, 0, 1]),
                AddressMask::from_4([255, 255, 255, 0])
            ),
            Err(Error::ErrSubnetAddressMasked)
        );
        assert_eq!(
            Subnet::new(
                Address::from_4([10, 0, 0, 0]),
                AddressMask::from_16([0xff; 16])
            ),
            Err(Error::ErrSubnetLengthMismatch)
        );
    }

    #[test]
    fn link_address_parse_and_display() {
        let mac = LinkAddress::parse("aa:bb:cc:01:02:ff").unwrap();
        assert_eq!(mac.0, [0xaa, 0xbb, 0xcc, 0x01, 0x02, 0xff]);
        assert_eq!(mac.to_string(), "aa:bb:cc:01:02:ff");

        let mac_dash = LinkAddress::parse("AA-BB-CC-01-02-FF").unwrap();
        assert_eq!(mac_dash, mac);

        assert_eq!(
            LinkAddress::parse("aa:bb:cc"),
            Err(Error::ErrBadLinkAddress)
        );
        assert_eq!(
            LinkAddress::parse("aa:bb-cc:01:02:03"),
            Err(Error::ErrBadLinkAddress)
        );
        assert_eq!(
            LinkAddress::parse("zz:bb:cc:01:02:03"),
            Err(Error::ErrBadLinkAddress)
        );
    }

    #[test]
    fn monotonic_time_ops() {
        let t1 = MonotonicTime::from_millis(100);
        let t2 = t1.add(Duration::from_millis(250));
        assert!(t1.before(t2));
        assert!(t2.after(t1));
        assert_eq!(t2.milliseconds(), 350);
        assert_eq!(t2.sub(t1), Duration::from_millis(250));
        assert_eq!(t1.sub(t2), Duration::ZERO);
        assert!(t2.before(MonotonicTime::infinite()));
    }
}
