//! ICMPv4 / ICMPv6 error packet synthesis with RFC 1812 / RFC 4443 suppression and truncation rules
//! (`icmp_error.go` 1:1 port).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use sing_tun_proto::header::{
    icmpv4_checksum, icmpv6_checksum, ip_version, Icmpv4, Icmpv4Code, Icmpv4Mut, Icmpv4Type,
    Icmpv6, Icmpv6Code, Icmpv6Mut, Icmpv6Type, Ipv4, Ipv4Fields, Ipv4Mut, Ipv6, Ipv6Fields,
    Ipv6Mut, ICMPV4_MINIMUM_SIZE, ICMPV4_PROTOCOL_NUMBER, ICMPV6_ERROR_HEADER_SIZE,
    ICMPV6_MINIMUM_SIZE, ICMPV6_PROTOCOL_NUMBER, IPV4_MINIMUM_MTU,
    IPV4_MINIMUM_PROCESSABLE_DATAGRAM_SIZE, IPV4_MINIMUM_SIZE, IPV4_VERSION, IPV6_MINIMUM_MTU,
    IPV6_MINIMUM_SIZE, IPV6_VERSION,
};

use crate::parser::ForwardPacket;

/// Default TTL / Hop Limit used for synthesized control packets (`flow_mtu.go:synthesizedTTL`).
pub const SYNTHESIZED_TTL: u8 = 64;

/// High-level ICMP error reason (`icmp_error.go:ICMPError`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum IcmpError {
    NoRoute = 0,
    AddressUnreachable = 1,
    PortUnreachable = 2,
    SourcePolicy = 3,
    HopLimitExceeded = 4,
    PacketTooBig = 5,
}

/// Synthesizes an IPv4+ICMPv4 or IPv6+ICMPv6 error message for `packet` with `headroom` leading zero bytes,
/// enforcing exact RFC 1812 / RFC 4443 suppression and payload truncation rules (`icmp_error.go:BuildICMPError`).
pub fn build_icmp_error(
    packet: &[u8],
    error_type: IcmpError,
    source: Option<IpAddr>,
    mtu: u32,
    headroom: usize,
) -> Option<Vec<u8>> {
    match ip_version(packet) {
        IPV4_VERSION => {
            let ip_hdr = Ipv4::new(packet);
            if !ip_hdr.is_valid(packet.len()) || ip_hdr.fragment_offset() != 0 {
                return None;
            }
            let source_addr = ip_hdr.source_addr();
            if source_addr.is_unspecified() || source_addr.is_multicast() {
                return None;
            }
            let destination_addr = ip_hdr.destination_addr();
            if destination_addr.is_multicast() || destination_addr == Ipv4Addr::BROADCAST {
                return None;
            }
            if ip_hdr.transport_protocol() == ICMPV4_PROTOCOL_NUMBER {
                let payload = ip_hdr.payload();
                if payload.len() < ICMPV4_MINIMUM_SIZE {
                    return None;
                }
                if Icmpv4::new(payload).icmp_type().is_error_type() {
                    return None;
                }
            }
            let src_v4 = match source {
                Some(IpAddr::V4(v4)) if !v4.is_unspecified() => v4,
                _ => destination_addr,
            };
            Some(build_icmpv4_error(
                packet, &ip_hdr, error_type, src_v4, mtu, headroom,
            ))
        }
        IPV6_VERSION => {
            let ip_hdr = Ipv6::new(packet);
            if !ip_hdr.is_valid(packet.len()) {
                return None;
            }
            let source_addr = ip_hdr.source_addr();
            if source_addr.is_unspecified() || source_addr.is_multicast() {
                return None;
            }
            let destination_addr = ip_hdr.destination_addr();
            if destination_addr.is_multicast() && error_type != IcmpError::PacketTooBig {
                return None;
            }
            if ip_hdr.transport_protocol() == ICMPV6_PROTOCOL_NUMBER {
                let payload = ip_hdr.payload();
                if payload.len() < ICMPV6_MINIMUM_SIZE {
                    return None;
                }
                let icmp_type = Icmpv6::new(payload).icmp_type();
                if icmp_type.as_u8() < Icmpv6Type::ECHO_REQUEST.as_u8()
                    || icmp_type == Icmpv6Type::REDIRECT_MSG
                {
                    return None;
                }
            }
            let src_v6 = match source {
                Some(IpAddr::V6(v6)) if !v6.is_unspecified() && v6.to_ipv4_mapped().is_none() => v6,
                _ => destination_addr,
            };
            Some(build_icmpv6_error(
                packet, &ip_hdr, error_type, src_v6, mtu, headroom,
            ))
        }
        _ => None,
    }
}

pub(crate) fn build_icmp_error_for_forward(
    packet: &[u8],
    parsed: &ForwardPacket,
    error_type: IcmpError,
    mtu: u32,
    headroom: usize,
) -> Option<Vec<u8>> {
    if let Some(built) = build_icmp_error(packet, error_type, None, mtu, headroom) {
        return Some(built);
    }
    if parsed.ip_version == IPV4_VERSION && packet.len() >= IPV4_MINIMUM_SIZE {
        let ip_hdr = Ipv4::new(packet);
        return Some(build_icmpv4_error(
            packet,
            &ip_hdr,
            error_type,
            ip_hdr.destination_addr(),
            mtu,
            headroom,
        ));
    }
    if parsed.ip_version == IPV6_VERSION && packet.len() >= IPV6_MINIMUM_SIZE {
        let ip_hdr = Ipv6::new(packet);
        return Some(build_icmpv6_error(
            packet,
            &ip_hdr,
            error_type,
            ip_hdr.destination_addr(),
            mtu,
            headroom,
        ));
    }
    None
}

pub(crate) fn build_icmpv4_error(
    raw_packet: &[u8],
    packet: &Ipv4<&[u8]>,
    error_type: IcmpError,
    source: Ipv4Addr,
    mtu: u32,
    headroom: usize,
) -> Vec<u8> {
    let (icmp_type, icmp_code) = match error_type {
        IcmpError::NoRoute | IcmpError::AddressUnreachable => {
            (Icmpv4Type::DST_UNREACHABLE, Icmpv4Code::HOST_UNREACHABLE)
        }
        IcmpError::PortUnreachable => (Icmpv4Type::DST_UNREACHABLE, Icmpv4Code::PORT_UNREACHABLE),
        IcmpError::SourcePolicy => (Icmpv4Type::DST_UNREACHABLE, Icmpv4Code::ADMIN_PROHIBITED),
        IcmpError::HopLimitExceeded => (Icmpv4Type::TIME_EXCEEDED, Icmpv4Code::TTL_EXCEEDED),
        IcmpError::PacketTooBig => (
            Icmpv4Type::DST_UNREACHABLE,
            Icmpv4Code::FRAGMENTATION_NEEDED,
        ),
    };

    const MAX_PAYLOAD_LEN: usize =
        IPV4_MINIMUM_PROCESSABLE_DATAGRAM_SIZE - IPV4_MINIMUM_SIZE - ICMPV4_MINIMUM_SIZE;
    let payload_len = usize::from(packet.total_length())
        .min(raw_packet.len())
        .min(MAX_PAYLOAD_LEN);
    let size = IPV4_MINIMUM_SIZE + ICMPV4_MINIMUM_SIZE + payload_len;
    let mut buffer = vec![0u8; headroom + size];

    {
        let mut response = Ipv4Mut::new(&mut buffer[headroom..]);
        response.encode(&Ipv4Fields {
            tos: 0,
            total_length: size as u16,
            id: 0,
            flags: 0,
            fragment_offset: 0,
            ttl: SYNTHESIZED_TTL,
            protocol: ICMPV4_PROTOCOL_NUMBER,
            checksum: 0,
            src_addr: source,
            dst_addr: packet.source_addr(),
        });
        let ip_csum = !response.calculate_checksum();
        response.set_checksum(ip_csum);

        let mut icmp_hdr = Icmpv4Mut::new(response.payload_mut());
        icmp_hdr.set_type(icmp_type);
        icmp_hdr.set_code(icmp_code);
        if error_type == IcmpError::PacketTooBig {
            let clamped_mtu = mtu.max(IPV4_MINIMUM_MTU as u32).min(0xffff) as u16;
            icmp_hdr.set_mtu(clamped_mtu);
        }
        icmp_hdr.payload_mut()[..payload_len].copy_from_slice(&raw_packet[..payload_len]);
        let wire_csum = icmpv4_checksum(icmp_hdr.as_bytes(), 0);
        icmp_hdr.set_checksum(wire_csum);
    }

    buffer
}

pub(crate) fn build_icmpv6_error(
    raw_packet: &[u8],
    packet: &Ipv6<&[u8]>,
    error_type: IcmpError,
    source: Ipv6Addr,
    mtu: u32,
    headroom: usize,
) -> Vec<u8> {
    let (icmp_type, icmp_code) = match error_type {
        IcmpError::NoRoute => (Icmpv6Type::DST_UNREACHABLE, Icmpv6Code::NETWORK_UNREACHABLE),
        IcmpError::AddressUnreachable => {
            (Icmpv6Type::DST_UNREACHABLE, Icmpv6Code::ADDRESS_UNREACHABLE)
        }
        IcmpError::PortUnreachable => (Icmpv6Type::DST_UNREACHABLE, Icmpv6Code::PORT_UNREACHABLE),
        IcmpError::SourcePolicy => (Icmpv6Type::DST_UNREACHABLE, Icmpv6Code::POLICY),
        IcmpError::HopLimitExceeded => (Icmpv6Type::TIME_EXCEEDED, Icmpv6Code::HOP_LIMIT_EXCEEDED),
        IcmpError::PacketTooBig => (Icmpv6Type::PACKET_TOO_BIG, Icmpv6Code::UNUSED),
    };

    const MAX_PAYLOAD_LEN: usize = IPV6_MINIMUM_MTU - IPV6_MINIMUM_SIZE - ICMPV6_ERROR_HEADER_SIZE;
    let payload_len = (IPV6_MINIMUM_SIZE + usize::from(packet.payload_length()))
        .min(raw_packet.len())
        .min(MAX_PAYLOAD_LEN);
    let size = IPV6_MINIMUM_SIZE + ICMPV6_ERROR_HEADER_SIZE + payload_len;
    let mut buffer = vec![0u8; headroom + size];

    {
        let mut response = Ipv6Mut::new(&mut buffer[headroom..]);
        response.encode(&Ipv6Fields {
            traffic_class: 0,
            flow_label: 0,
            payload_length: (ICMPV6_ERROR_HEADER_SIZE + payload_len) as u16,
            transport_protocol: ICMPV6_PROTOCOL_NUMBER,
            hop_limit: SYNTHESIZED_TTL,
            src_addr: source,
            dst_addr: packet.source_addr(),
        });
        let src_bytes = source.octets();
        let dst_bytes = packet.source_addr().octets();

        let mut icmp_hdr = Icmpv6Mut::new(response.payload_mut());
        icmp_hdr.set_type(icmp_type);
        icmp_hdr.set_code(icmp_code);
        if error_type == IcmpError::PacketTooBig {
            icmp_hdr.set_mtu(mtu.max(IPV6_MINIMUM_MTU as u32));
        }
        icmp_hdr.payload_mut()[..payload_len].copy_from_slice(&raw_packet[..payload_len]);
        let wire_csum = icmpv6_checksum(icmp_hdr.as_bytes(), &src_bytes, &dst_bytes, 0, 0);
        icmp_hdr.set_checksum(wire_csum);
    }

    buffer
}
