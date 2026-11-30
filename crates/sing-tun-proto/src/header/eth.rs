//! IEEE 802.3 Ethernet frame header views, fields, and MAC address helpers (`gtcpip/header/eth.go` parity).

use core::net::{Ipv4Addr, Ipv6Addr};

use crate::header::{read_6, read_u16_be, write_slice, write_u16_be, ETHERNET_MINIMUM_SIZE};
use crate::tcpip::{LinkAddress, NetworkProtocolNumber};

const DST_MAC_OFFSET: usize = 0;
const SRC_MAC_OFFSET: usize = 6;
const ETH_TYPE_OFFSET: usize = 12;

/// Unspecified all-zeros Ethernet MAC address (`00:00:00:00:00:00`).
pub const UNSPECIFIED_ETHERNET_ADDRESS: LinkAddress = LinkAddress::UNSPECIFIED;

/// Ethernet broadcast MAC address (`ff:ff:ff:ff:ff:ff`).
pub const ETHERNET_BROADCAST_ADDRESS: LinkAddress = LinkAddress::BROADCAST;

/// Catch-all EtherType (`0x0003`).
pub const ETHERNET_PROTOCOL_ALL: NetworkProtocolNumber = 0x0003;

/// PARC Universal Packet EtherType (`0x0200`).
pub const ETHERNET_PROTOCOL_PUP: NetworkProtocolNumber = 0x0200;

/// Fields describing an Ethernet frame header to be encoded (`gtcpip/header.EthernetFields`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EthernetFields {
    /// Source MAC address.
    pub src_addr: LinkAddress,
    /// Destination MAC address.
    pub dst_addr: LinkAddress,
    /// 16-bit EtherType (`0x0800` for IPv4, `0x86dd` for IPv6).
    pub eth_type: NetworkProtocolNumber,
}

/// Bounds-checked view over a 14-byte Ethernet frame header (`Ethernet<&[u8]>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ethernet<T>(pub T);

/// Bounds-checked mutable view over an Ethernet frame header (`EthernetMut<&mut [u8]>`).
#[derive(Debug, PartialEq, Eq)]
pub struct EthernetMut<T>(pub T);

impl<T: AsRef<[u8]>> AsRef<[u8]> for Ethernet<T> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl<T: AsRef<[u8]>> AsRef<[u8]> for EthernetMut<T> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl<T: AsMut<[u8]>> AsMut<[u8]> for EthernetMut<T> {
    #[inline]
    fn as_mut(&mut self) -> &mut [u8] {
        self.0.as_mut()
    }
}

macro_rules! impl_eth_read {
    ($ty:ident) => {
        impl<T: AsRef<[u8]>> $ty<T> {
            /// Wraps `buf` as an Ethernet frame view without panicking on short buffers.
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

            /// Returns `true` if `buf` has at least `ETHERNET_MINIMUM_SIZE` (`14`) bytes.
            #[inline]
            pub fn is_valid(&self) -> bool {
                self.0.as_ref().len() >= ETHERNET_MINIMUM_SIZE
            }

            /// Returns the Destination MAC address (`b[0..6]`).
            #[inline]
            pub fn destination_address(&self) -> LinkAddress {
                LinkAddress(read_6(self.0.as_ref(), DST_MAC_OFFSET))
            }

            /// Returns the Source MAC address (`b[6..12]`).
            #[inline]
            pub fn source_address(&self) -> LinkAddress {
                LinkAddress(read_6(self.0.as_ref(), SRC_MAC_OFFSET))
            }

            /// Returns the 16-bit EtherType field (`b[12..14]`).
            #[inline]
            pub fn eth_type(&self) -> NetworkProtocolNumber {
                read_u16_be(self.0.as_ref(), ETH_TYPE_OFFSET)
            }

            /// Returns the frame payload following the 14-byte Ethernet header (`b[14..]`).
            #[inline]
            pub fn payload(&self) -> &[u8] {
                self.0.as_ref().get(ETHERNET_MINIMUM_SIZE..).unwrap_or(&[])
            }
        }
    };
}

macro_rules! impl_eth_write {
    ($ty:ident) => {
        impl<T: AsRef<[u8]> + AsMut<[u8]>> $ty<T> {
            /// Returns a mutable slice of the frame payload (`b[14..]`).
            #[inline]
            pub fn payload_mut(&mut self) -> &mut [u8] {
                self.0
                    .as_mut()
                    .get_mut(ETHERNET_MINIMUM_SIZE..)
                    .unwrap_or(&mut [])
            }

            /// Sets the Destination MAC address (`b[0..6]`).
            #[inline]
            pub fn set_destination_address(&mut self, addr: LinkAddress) {
                write_slice(self.0.as_mut(), DST_MAC_OFFSET, &addr.0);
            }

            /// Sets the Source MAC address (`b[6..12]`).
            #[inline]
            pub fn set_source_address(&mut self, addr: LinkAddress) {
                write_slice(self.0.as_mut(), SRC_MAC_OFFSET, &addr.0);
            }

            /// Sets the 16-bit EtherType field (`b[12..14]`).
            #[inline]
            pub fn set_eth_type(&mut self, eth_type: NetworkProtocolNumber) {
                write_u16_be(self.0.as_mut(), ETH_TYPE_OFFSET, eth_type);
            }

            /// Encodes the 14-byte Ethernet header from `fields`.
            #[inline]
            pub fn encode(&mut self, fields: &EthernetFields) {
                self.set_destination_address(fields.dst_addr);
                self.set_source_address(fields.src_addr);
                self.set_eth_type(fields.eth_type);
            }
        }
    };
}

impl_eth_read!(Ethernet);
impl_eth_read!(EthernetMut);
impl_eth_write!(Ethernet);
impl_eth_write!(EthernetMut);

/// Reports whether `addr` has the IEEE 802 group/multicast bit set (`(addr[0] & 1) != 0`).
#[inline]
pub const fn is_multicast_ethernet_address(addr: LinkAddress) -> bool {
    (addr.0[0] & 1) != 0
}

/// Reports whether `addr` is a non-zero unicast Ethernet address.
#[inline]
pub fn is_valid_unicast_ethernet_address(addr: LinkAddress) -> bool {
    addr != UNSPECIFIED_ETHERNET_ADDRESS && !is_multicast_ethernet_address(addr)
}

/// Maps a multicast IPv4 address into its IEEE 802 multicast MAC (`01:00:5e:XX:XX:XX`, RFC 1112).
#[inline]
pub const fn ethernet_address_from_multicast_ipv4_address(addr: Ipv4Addr) -> LinkAddress {
    let b = addr.octets();
    LinkAddress([0x01, 0x00, 0x5e, b[1] & 0x7f, b[2], b[3]])
}

/// Maps a multicast IPv6 address into its IEEE 802 multicast MAC (`33:33:XX:XX:XX:XX`, RFC 2464).
#[inline]
pub const fn ethernet_address_from_multicast_ipv6_address(addr: Ipv6Addr) -> LinkAddress {
    let b = addr.octets();
    LinkAddress([0x33, 0x33, b[12], b[13], b[14], b[15]])
}
