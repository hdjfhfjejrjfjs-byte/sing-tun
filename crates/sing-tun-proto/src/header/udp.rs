//! UDP datagram header views, fields, and checksum helpers (`gtcpip/header/udp.go` parity).

use crate::checksum;
use crate::header::{
    pseudo_header_checksum, read_u16_be, read_u32_be, write_u16_be, IntoAddress,
    IPV4_PROTOCOL_NUMBER, UDP_MINIMUM_SIZE, UDP_PROTOCOL_NUMBER,
};
use crate::tcpip::NetworkProtocolNumber;

const UDP_SRC_PORT_OFFSET: usize = 0;
const UDP_DST_PORT_OFFSET: usize = 2;
const UDP_LENGTH_OFFSET: usize = 4;
const UDP_CHECKSUM_OFFSET: usize = 6;

/// Fields describing a UDP header to be encoded (`gtcpip/header.UDPFields`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UdpFields {
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// Total UDP datagram length in bytes (8-byte header + payload).
    pub length: u16,
    /// Wire checksum (`0` on IPv4 means omitted).
    pub checksum: u16,
}

/// Bounds-checked view over a UDP datagram buffer (`Udp<&[u8]>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Udp<T>(pub T);

/// Bounds-checked mutable view over a UDP datagram buffer (`UdpMut<&mut [u8]>`).
#[derive(Debug, PartialEq, Eq)]
pub struct UdpMut<T>(pub T);

impl<T: AsRef<[u8]>> AsRef<[u8]> for Udp<T> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl<T: AsRef<[u8]>> AsRef<[u8]> for UdpMut<T> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl<T: AsMut<[u8]>> AsMut<[u8]> for UdpMut<T> {
    #[inline]
    fn as_mut(&mut self) -> &mut [u8] {
        self.0.as_mut()
    }
}

macro_rules! impl_udp_read {
    ($ty:ident) => {
        impl<T: AsRef<[u8]>> $ty<T> {
            /// Wraps `buf` as a UDP view without panicking on short buffers.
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

            /// Returns `true` if `buf` has at least `UDP_MINIMUM_SIZE` (`8`) bytes.
            #[inline]
            pub fn is_valid(&self) -> bool {
                self.0.as_ref().len() >= UDP_MINIMUM_SIZE
            }

            /// Returns the Source Port field (`b[0..2]`).
            #[inline]
            pub fn source_port(&self) -> u16 {
                read_u16_be(self.0.as_ref(), UDP_SRC_PORT_OFFSET)
            }

            /// Returns the Destination Port field (`b[2..4]`).
            #[inline]
            pub fn destination_port(&self) -> u16 {
                read_u16_be(self.0.as_ref(), UDP_DST_PORT_OFFSET)
            }

            /// Returns the UDP Length field (`b[4..6]`).
            #[inline]
            pub fn length(&self) -> u16 {
                read_u16_be(self.0.as_ref(), UDP_LENGTH_OFFSET)
            }

            /// Returns the wire Checksum field (`b[6..8]`).
            #[inline]
            pub fn checksum(&self) -> u16 {
                read_u16_be(self.0.as_ref(), UDP_CHECKSUM_OFFSET)
            }

            /// Returns the UDP payload slice (`b[8..]`), or `&[]` if buffer < 8 bytes.
            #[inline]
            pub fn payload(&self) -> &[u8] {
                self.0.as_ref().get(UDP_MINIMUM_SIZE..).unwrap_or(&[])
            }

            /// Calculates the **UNINVERTED** checksum of the UDP header (`b[0..6]`, skipping `b[6..8]`)
            /// combined with `partial_checksum` (pseudo-header + payload checksum),
            /// matching `gtcpip/header/udp.go:CalculateChecksum`.
            ///
            /// Invert with `!udp.calculate_checksum(partial)` (replacing `0x0000` with `0xffff` per RFC 768)
            /// when writing to the wire.
            #[inline]
            pub fn calculate_checksum(&self, partial_checksum: u16) -> u16 {
                let b = self.0.as_ref();
                if b.len() < UDP_CHECKSUM_OFFSET {
                    return checksum::checksum(b, partial_checksum);
                }
                checksum::fold(
                    (partial_checksum as u64)
                        + (read_u32_be(b, UDP_SRC_PORT_OFFSET) as u64)
                        + (read_u16_be(b, UDP_LENGTH_OFFSET) as u64),
                )
            }

            /// Computes the full **inverted** RFC 768 wire checksum (`0x0000` transmitted as `0xffff`).
            #[inline]
            pub fn compute_wire_checksum(&self, src: &[u8], dst: &[u8]) -> u16 {
                let pseudo = pseudo_header_checksum(UDP_PROTOCOL_NUMBER, src, dst, self.length());
                let payload_csum = checksum::checksum(self.payload(), 0);
                let wire = !self.calculate_checksum(checksum::combine(pseudo, payload_csum));
                if wire == 0 {
                    0xffff
                } else {
                    wire
                }
            }

            /// Verifies the UDP checksum against `src`, `dst`, and `payload_checksum`.
            #[inline]
            pub fn is_checksum_valid(
                &self,
                src: impl IntoAddress,
                dst: impl IntoAddress,
                payload_checksum: u16,
            ) -> bool {
                let b = self.0.as_ref();
                if b.len() < UDP_MINIMUM_SIZE {
                    return false;
                }
                let src_addr = src.into_tcpip_address();
                let dst_addr = dst.into_tcpip_address();
                let mut xsum = pseudo_header_checksum(
                    UDP_PROTOCOL_NUMBER,
                    src_addr.as_slice(),
                    dst_addr.as_slice(),
                    self.length(),
                );
                xsum = checksum::combine(xsum, payload_checksum);
                checksum::checksum(&b[..UDP_MINIMUM_SIZE], xsum) == 0xffff
            }
        }
    };
}

macro_rules! impl_udp_write {
    ($ty:ident) => {
        impl<T: AsRef<[u8]> + AsMut<[u8]>> $ty<T> {
            /// Returns a mutable slice of the UDP payload (`b[8..]`), or `&mut []` if < 8 bytes.
            #[inline]
            pub fn payload_mut(&mut self) -> &mut [u8] {
                self.0
                    .as_mut()
                    .get_mut(UDP_MINIMUM_SIZE..)
                    .unwrap_or(&mut [])
            }

            /// Sets the Source Port field.
            #[inline]
            pub fn set_source_port(&mut self, port: u16) {
                write_u16_be(self.0.as_mut(), UDP_SRC_PORT_OFFSET, port);
            }

            /// Sets the Destination Port field.
            #[inline]
            pub fn set_destination_port(&mut self, port: u16) {
                write_u16_be(self.0.as_mut(), UDP_DST_PORT_OFFSET, port);
            }

            /// Sets the Length field.
            #[inline]
            pub fn set_length(&mut self, length: u16) {
                write_u16_be(self.0.as_mut(), UDP_LENGTH_OFFSET, length);
            }

            /// Sets the wire Checksum field.
            #[inline]
            pub fn set_checksum(&mut self, xsum: u16) {
                checksum::put(
                    self.0
                        .as_mut()
                        .get_mut(UDP_CHECKSUM_OFFSET..UDP_CHECKSUM_OFFSET + 2)
                        .unwrap_or(&mut []),
                    xsum,
                );
            }

            /// Encodes all fields of a UDP header from `fields`.
            #[inline]
            pub fn encode(&mut self, fields: &UdpFields) {
                self.set_source_port(fields.src_port);
                self.set_destination_port(fields.dst_port);
                self.set_length(fields.length);
                self.set_checksum(fields.checksum);
            }

            /// Sets the Source Port and incrementally updates the wire checksum.
            #[inline]
            pub fn set_source_port_with_checksum_update(&mut self, new_port: u16) {
                if self.0.as_ref().len() < UDP_MINIMUM_SIZE {
                    return;
                }
                let old_port = self.source_port();
                self.set_source_port(new_port);
                let updated =
                    !checksum::update_2byte_aligned_u16(!self.checksum(), old_port, new_port);
                self.set_checksum(updated);
            }

            /// Sets the Destination Port and incrementally updates the wire checksum.
            #[inline]
            pub fn set_destination_port_with_checksum_update(&mut self, new_port: u16) {
                if self.0.as_ref().len() < UDP_MINIMUM_SIZE {
                    return;
                }
                let old_port = self.destination_port();
                self.set_destination_port(new_port);
                let updated =
                    !checksum::update_2byte_aligned_u16(!self.checksum(), old_port, new_port);
                self.set_checksum(updated);
            }

            /// Incrementally updates the UDP checksum when an address in the pseudo-header changes.
            #[inline]
            pub fn update_checksum_pseudo_header_address(
                &mut self,
                old: impl IntoAddress,
                new: impl IntoAddress,
                full_checksum: bool,
            ) {
                if self.0.as_ref().len() < UDP_MINIMUM_SIZE {
                    return;
                }
                let old_addr = old.into_tcpip_address();
                let new_addr = new.into_tcpip_address();
                let mut xsum = self.checksum();
                if full_checksum {
                    xsum = !xsum;
                }
                xsum = checksum::update_2byte_aligned_address(
                    xsum,
                    old_addr.as_slice(),
                    new_addr.as_slice(),
                );
                if full_checksum {
                    xsum = !xsum;
                }
                self.set_checksum(xsum);
            }
        }
    };
}

impl_udp_read!(Udp);
impl_udp_read!(UdpMut);
impl_udp_write!(Udp);
impl_udp_write!(UdpMut);

/// Validates UDP header length and checksum (`gtcpip/header.UDPValid`).
///
/// Returns `(length_valid, csum_valid)`.
pub fn udp_valid<T: AsRef<[u8]>, F: FnOnce() -> u16>(
    hdr: &Udp<T>,
    payload_checksum: F,
    payload_size: u16,
    net_proto: NetworkProtocolNumber,
    src_addr: impl IntoAddress,
    dst_addr: impl IntoAddress,
    skip_checksum_validation: bool,
) -> (bool, bool) {
    if !hdr.is_valid() {
        return (false, false);
    }
    let length = hdr.length() as usize;
    if length < UDP_MINIMUM_SIZE || length > (payload_size as usize) + UDP_MINIMUM_SIZE {
        return (false, false);
    }
    if skip_checksum_validation {
        return (true, true);
    }
    if net_proto == IPV4_PROTOCOL_NUMBER && hdr.checksum() == 0 {
        return (true, true);
    }
    (
        true,
        hdr.is_checksum_valid(src_addr, dst_addr, payload_checksum()),
    )
}
