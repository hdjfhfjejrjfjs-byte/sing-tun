//! Packet parsing for IPv4/IPv6 forward flows, fragments, and ICMP-embedded packets
//! (`flow_parse.go` & `icmp_error.go:IPTransportProtocol` 1:1 port).

use std::net::{IpAddr, SocketAddr};
use std::ops::Range;

use sing_tun_core::FlowVerdict;
use sing_tun_proto::header::{
    ip_version, Icmpv4, Icmpv4Type, Icmpv6, Icmpv6Type, Ipv4, Ipv6, Tcp, TcpFlags, Udp,
    DESTINATION_OPTIONS, FRAGMENT, HOP_BY_HOP, ICMPV4_MINIMUM_SIZE, ICMPV4_PROTOCOL_NUMBER,
    ICMPV6_ERROR_HEADER_SIZE, ICMPV6_MINIMUM_SIZE, ICMPV6_PROTOCOL_NUMBER, IPV4_MINIMUM_SIZE,
    IPV4_VERSION, IPV6_FRAGMENT_HEADER_SIZE, IPV6_MINIMUM_SIZE, IPV6_VERSION, ROUTING,
    TCP_MINIMUM_SIZE, TCP_PROTOCOL_NUMBER, UDP_MINIMUM_SIZE, UDP_PROTOCOL_NUMBER,
};

/// Five-tuple flow lookup key (`flow_parse.go:flowKey`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub protocol: u8,
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

impl FlowKey {
    #[inline]
    pub const fn new(protocol: u8, source: SocketAddr, destination: SocketAddr) -> Self {
        Self {
            protocol,
            source,
            destination,
        }
    }

    #[inline]
    pub const fn reversed(&self) -> Self {
        Self {
            protocol: self.protocol,
            source: self.destination,
            destination: self.source,
        }
    }
}

/// Reports whether `protocol` is ICMPv4 (`1`) or ICMPv6 (`58`).
#[inline]
pub const fn is_icmp_protocol(protocol: u8) -> bool {
    protocol == ICMPV4_PROTOCOL_NUMBER || protocol == ICMPV6_PROTOCOL_NUMBER
}

/// Parsed IPv4/IPv6 forward packet metadata (`flow_parse.go:forwardPacket`).
///
/// Stores byte offsets (`transport_offset`, `transport_len`) rather than borrowed slices
/// so callers can simultaneously inspect `ForwardPacket` and mutate the packet buffer in-place.
#[derive(Clone, Debug)]
pub struct ForwardPacket {
    pub ip_version: u8,
    pub protocol: u8,
    pub transport_offset: usize,
    pub transport_len: usize,
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub tcp_flags: TcpFlags,
    pub icmp_type: u8,
    pub fragment: bool,
    pub has_flow: bool,
    pub verdict: FlowVerdict,
}

impl ForwardPacket {
    #[inline]
    pub const fn flow_key(&self) -> FlowKey {
        FlowKey {
            protocol: self.protocol,
            source: self.source,
            destination: self.destination,
        }
    }

    #[inline]
    pub fn address_slices<'a>(&self, packet: &'a [u8]) -> (&'a [u8], &'a [u8]) {
        if self.ip_version == IPV4_VERSION {
            let src = packet.get(12..16).unwrap_or(&[]);
            let dst = packet.get(16..20).unwrap_or(&[]);
            (src, dst)
        } else {
            let src = packet.get(8..24).unwrap_or(&[]);
            let dst = packet.get(24..40).unwrap_or(&[]);
            (src, dst)
        }
    }

    #[inline]
    pub fn transport<'a>(&self, packet: &'a [u8]) -> &'a [u8] {
        let end = self.transport_offset.saturating_add(self.transport_len);
        packet.get(self.transport_offset..end).unwrap_or(&[])
    }

    #[inline]
    pub fn transport_mut<'a>(&self, packet: &'a mut [u8]) -> &'a mut [u8] {
        let end = self.transport_offset.saturating_add(self.transport_len);
        packet
            .get_mut(self.transport_offset..end)
            .unwrap_or(&mut [])
    }

    #[inline]
    pub const fn is_tcp_syn(&self) -> bool {
        self.protocol == TCP_PROTOCOL_NUMBER && self.tcp_flags.contains(TcpFlags::SYN)
    }

    #[inline]
    pub const fn is_icmp_error(&self) -> bool {
        match self.protocol {
            ICMPV4_PROTOCOL_NUMBER => Icmpv4Type(self.icmp_type).is_error_type(),
            ICMPV6_PROTOCOL_NUMBER => Icmpv6Type(self.icmp_type).is_error_type(),
            _ => false,
        }
    }

    #[inline]
    pub const fn icmp_error_inner_range(&self) -> Option<Range<usize>> {
        let inner_offset = match self.protocol {
            ICMPV4_PROTOCOL_NUMBER => ICMPV4_MINIMUM_SIZE,
            ICMPV6_PROTOCOL_NUMBER => ICMPV6_ERROR_HEADER_SIZE,
            _ => return None,
        };
        if self.transport_len <= inner_offset {
            return None;
        }
        let start = self.transport_offset.saturating_add(inner_offset);
        let end = self.transport_offset.saturating_add(self.transport_len);
        Some(start..end)
    }

    #[inline]
    pub fn icmp_error_inner<'a>(&self, packet: &'a [u8]) -> Option<&'a [u8]> {
        let range = self.icmp_error_inner_range()?;
        packet.get(range)
    }

    #[inline]
    pub fn icmp_error_inner_mut<'a>(&self, packet: &'a mut [u8]) -> Option<&'a mut [u8]> {
        let range = self.icmp_error_inner_range()?;
        packet.get_mut(range)
    }

    pub fn parse_transport(&mut self, payload: &[u8], transport_offset: usize) {
        self.transport_offset = transport_offset;
        self.transport_len = payload.len();
        match self.protocol {
            TCP_PROTOCOL_NUMBER => {
                if payload.len() < TCP_MINIMUM_SIZE {
                    return;
                }
                let tcp_hdr = Tcp::new(payload);
                let tcp_header_len = usize::from(tcp_hdr.data_offset());
                if tcp_header_len < TCP_MINIMUM_SIZE || tcp_header_len > payload.len() {
                    return;
                }
                self.source.set_port(tcp_hdr.source_port());
                self.destination.set_port(tcp_hdr.destination_port());
                self.tcp_flags = tcp_hdr.flags();
                self.has_flow = true;
            }
            UDP_PROTOCOL_NUMBER => {
                if payload.len() < UDP_MINIMUM_SIZE {
                    return;
                }
                let udp_hdr = Udp::new(payload);
                self.source.set_port(udp_hdr.source_port());
                self.destination.set_port(udp_hdr.destination_port());
                self.has_flow = true;
            }
            ICMPV4_PROTOCOL_NUMBER => {
                if payload.len() < ICMPV4_MINIMUM_SIZE {
                    return;
                }
                let icmp_hdr = Icmpv4::new(payload);
                let icmp_type = icmp_hdr.icmp_type();
                self.icmp_type = icmp_type.as_u8();
                if matches!(icmp_type, Icmpv4Type::ECHO | Icmpv4Type::ECHO_REPLY) {
                    let identifier = icmp_hdr.ident();
                    self.source.set_port(identifier);
                    self.destination.set_port(identifier);
                    self.has_flow = true;
                }
            }
            ICMPV6_PROTOCOL_NUMBER => {
                if payload.len() < ICMPV6_MINIMUM_SIZE {
                    return;
                }
                let icmp_hdr = Icmpv6::new(payload);
                let icmp_type = icmp_hdr.icmp_type();
                self.icmp_type = icmp_type.as_u8();
                if matches!(icmp_type, Icmpv6Type::ECHO_REQUEST | Icmpv6Type::ECHO_REPLY) {
                    let identifier = icmp_hdr.ident();
                    self.source.set_port(identifier);
                    self.destination.set_port(identifier);
                    self.has_flow = true;
                }
            }
            _ => {}
        }
    }
}

/// Parses an IPv4 or IPv6 packet into [`ForwardPacket`] (`flow_parse.go:parseForwardPacket`).
pub fn parse_forward_packet(packet: &[u8]) -> Option<ForwardPacket> {
    match ip_version(packet) {
        IPV4_VERSION => {
            let ip_hdr = Ipv4::new(packet);
            if !ip_hdr.is_valid(packet.len()) {
                return None;
            }
            let hlen = usize::from(ip_hdr.header_length());
            let tlen = usize::from(ip_hdr.total_length());
            let mut parsed = ForwardPacket {
                ip_version: IPV4_VERSION,
                protocol: ip_hdr.transport_protocol(),
                transport_offset: 0,
                transport_len: 0,
                source: SocketAddr::new(IpAddr::V4(ip_hdr.source_addr()), 0),
                destination: SocketAddr::new(IpAddr::V4(ip_hdr.destination_addr()), 0),
                tcp_flags: TcpFlags::empty(),
                icmp_type: 0,
                fragment: false,
                has_flow: false,
                verdict: FlowVerdict::default(),
            };
            if ip_hdr.more() || ip_hdr.fragment_offset() != 0 {
                parsed.fragment = true;
                return Some(parsed);
            }
            parsed.parse_transport(&packet[hlen..tlen], hlen);
            Some(parsed)
        }
        IPV6_VERSION => {
            let ip_hdr = Ipv6::new(packet);
            if !ip_hdr.is_valid(packet.len()) {
                return None;
            }
            let protocol = ip_hdr.transport_protocol();
            let mut parsed = ForwardPacket {
                ip_version: IPV6_VERSION,
                protocol,
                transport_offset: 0,
                transport_len: 0,
                source: SocketAddr::new(IpAddr::V6(ip_hdr.source_addr()), 0),
                destination: SocketAddr::new(IpAddr::V6(ip_hdr.destination_addr()), 0),
                tcp_flags: TcpFlags::empty(),
                icmp_type: 0,
                fragment: false,
                has_flow: false,
                verdict: FlowVerdict::default(),
            };
            match protocol {
                HOP_BY_HOP | ROUTING | DESTINATION_OPTIONS => return None,
                FRAGMENT => {
                    parsed.fragment = true;
                    return Some(parsed);
                }
                _ => {}
            }
            let payload = ip_hdr.payload();
            parsed.parse_transport(payload, IPV6_MINIMUM_SIZE);
            Some(parsed)
        }
        _ => None,
    }
}

/// Walks IPv6 extension headers (`HOP_BY_HOP`, `ROUTING`, `DESTINATION_OPTIONS`),
/// matching `flow_parse.go:skipIPv6ExtensionHeaders` 1:1.
///
/// Returns `(next_protocol, offset_into_payload, is_fragment, transport_present)`.
pub fn skip_ipv6_ext_headers_offset(mut protocol: u8, payload: &[u8]) -> (u8, usize, bool, bool) {
    let mut offset = 0usize;
    loop {
        let rem = match payload.get(offset..) {
            Some(r) => r,
            None => return (protocol, offset, false, false),
        };
        match protocol {
            HOP_BY_HOP | ROUTING | DESTINATION_OPTIONS => {
                if rem.len() < 2 {
                    return (protocol, offset, false, false);
                }
                let extension_len = (usize::from(rem[1]) + 1) * 8;
                if rem.len() < extension_len {
                    return (protocol, offset, false, false);
                }
                protocol = rem[0];
                offset += extension_len;
            }
            FRAGMENT => return (protocol, offset, true, false),
            _ => return (protocol, offset, false, true),
        }
    }
}

/// Parsed inner IP + L4 header embedded inside an ICMP error message (`flow_parse.go:embeddedPacket`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmbeddedPacket {
    pub ip_version: u8,
    pub protocol: u8,
    pub payload_offset: usize,
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

impl EmbeddedPacket {
    #[inline]
    pub const fn flow_key(&self) -> FlowKey {
        FlowKey {
            protocol: self.protocol,
            source: self.source,
            destination: self.destination,
        }
    }

    #[inline]
    pub fn payload<'a>(&self, inner: &'a [u8]) -> &'a [u8] {
        inner.get(self.payload_offset..).unwrap_or(&[])
    }

    #[inline]
    pub fn payload_mut<'a>(&self, inner: &'a mut [u8]) -> &'a mut [u8] {
        inner.get_mut(self.payload_offset..).unwrap_or(&mut [])
    }
}

/// Parses a (potentially truncated) inner IPv4/IPv6 packet from an ICMPv4/ICMPv6 error payload
/// (`flow_parse.go:parseEmbedded`).
pub fn parse_embedded(inner: &[u8]) -> Option<EmbeddedPacket> {
    match ip_version(inner) {
        IPV4_VERSION => {
            if inner.len() < IPV4_MINIMUM_SIZE {
                return None;
            }
            let ip_hdr = Ipv4::new(inner);
            let header_len = usize::from(ip_hdr.header_length());
            if header_len < IPV4_MINIMUM_SIZE || header_len > inner.len() {
                return None;
            }
            parse_embedded_transport(
                IPV4_VERSION,
                header_len,
                &inner[header_len..],
                ip_hdr.transport_protocol(),
                IpAddr::V4(ip_hdr.source_addr()),
                IpAddr::V4(ip_hdr.destination_addr()),
            )
        }
        IPV6_VERSION => {
            if inner.len() < IPV6_MINIMUM_SIZE {
                return None;
            }
            let ip_hdr = Ipv6::new(inner);
            let (protocol, skipped, _, transport_present) = skip_ipv6_ext_headers_offset(
                ip_hdr.transport_protocol(),
                &inner[IPV6_MINIMUM_SIZE..],
            );
            if !transport_present {
                return None;
            }
            let payload_offset = IPV6_MINIMUM_SIZE + skipped;
            parse_embedded_transport(
                IPV6_VERSION,
                payload_offset,
                &inner[payload_offset..],
                protocol,
                IpAddr::V6(ip_hdr.source_addr()),
                IpAddr::V6(ip_hdr.destination_addr()),
            )
        }
        _ => None,
    }
}

fn parse_embedded_transport(
    ip_version: u8,
    payload_offset: usize,
    payload: &[u8],
    protocol: u8,
    source: IpAddr,
    destination: IpAddr,
) -> Option<EmbeddedPacket> {
    let (src_port, dst_port) = match protocol {
        TCP_PROTOCOL_NUMBER | UDP_PROTOCOL_NUMBER => {
            if payload.len() < 4 {
                return None;
            }
            (
                u16::from_be_bytes([payload[0], payload[1]]),
                u16::from_be_bytes([payload[2], payload[3]]),
            )
        }
        ICMPV4_PROTOCOL_NUMBER => {
            if payload.len() < ICMPV4_MINIMUM_SIZE {
                return None;
            }
            let ident = Icmpv4::new(payload).ident();
            (ident, ident)
        }
        ICMPV6_PROTOCOL_NUMBER => {
            if payload.len() < ICMPV6_MINIMUM_SIZE {
                return None;
            }
            let ident = Icmpv6::new(payload).ident();
            (ident, ident)
        }
        _ => return None,
    };

    Some(EmbeddedPacket {
        ip_version,
        protocol,
        payload_offset,
        source: SocketAddr::new(source, src_port),
        destination: SocketAddr::new(destination, dst_port),
    })
}

/// Extracts the upper-layer transport protocol number of an IPv4 or IPv6 packet,
/// including IPv6 extension headers and non-first fragments (`icmp_error.go:IPTransportProtocol` 1:1).
pub fn ip_transport_protocol(packet: &[u8]) -> Option<u8> {
    match ip_version(packet) {
        IPV4_VERSION => {
            let ip_hdr = Ipv4::new(packet);
            if !ip_hdr.is_valid(packet.len()) {
                return None;
            }
            Some(ip_hdr.protocol())
        }
        IPV6_VERSION => {
            let ip_hdr = Ipv6::new(packet);
            if !ip_hdr.is_valid(packet.len()) {
                return None;
            }
            let mut protocol = ip_hdr.next_header();
            let mut payload = ip_hdr.payload();
            loop {
                let (next_proto, skipped, fragment, transport_present) =
                    skip_ipv6_ext_headers_offset(protocol, payload);
                protocol = next_proto;
                payload = &payload[skipped..];
                if transport_present {
                    return Some(protocol);
                }
                if !fragment || payload.len() < IPV6_FRAGMENT_HEADER_SIZE {
                    return None;
                }
                protocol = payload[0];
                if (u16::from_be_bytes([payload[2], payload[3]]) >> 3) != 0 {
                    if matches!(
                        protocol,
                        HOP_BY_HOP | ROUTING | DESTINATION_OPTIONS | FRAGMENT
                    ) {
                        return None;
                    }
                    return Some(protocol);
                }
                payload = &payload[IPV6_FRAGMENT_HEADER_SIZE..];
            }
        }
        _ => None,
    }
}
