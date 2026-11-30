#![allow(dead_code)]

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

use sing_tun_proto::checksum::{self, pseudo_header_checksum};
use sing_tun_proto::header::{
    icmpv4_checksum, icmpv6_checksum, ip_version, Icmpv4, Icmpv4Code, Icmpv4Mut, Icmpv4Type,
    Icmpv6, Icmpv6Code, Icmpv6Mut, Icmpv6Type, Ipv4, Ipv4Fields, Ipv4Mut, Ipv6, Ipv6Fields,
    Ipv6Mut, Tcp, TcpFields, TcpFlags, TcpMut, Udp, UdpFields, UdpMut, ICMPV4_MINIMUM_SIZE,
    ICMPV4_PROTOCOL_NUMBER, ICMPV6_MINIMUM_SIZE, ICMPV6_PROTOCOL_NUMBER, IPV4_FLAG_DONT_FRAGMENT,
    IPV4_MINIMUM_SIZE, IPV4_VERSION, IPV6_MINIMUM_SIZE, IPV6_VERSION, TCP_MINIMUM_SIZE,
    TCP_PROTOCOL_NUMBER, UDP_MINIMUM_SIZE, UDP_PROTOCOL_NUMBER,
};

#[allow(clippy::too_many_arguments)]
pub fn build_ipv4_tcp(
    src: SocketAddrV4,
    dst: SocketAddrV4,
    seq: u32,
    ack: u32,
    flags: TcpFlags,
    options: &[u8],
    payload: &[u8],
    df: bool,
) -> Vec<u8> {
    let padded_opt_len = (options.len() + 3) & !3;
    let tcp_hdr_len = TCP_MINIMUM_SIZE + padded_opt_len;
    let total_len = IPV4_MINIMUM_SIZE + tcp_hdr_len + payload.len();
    let mut pkt = vec![0u8; total_len];

    {
        let mut ip = Ipv4Mut::new(&mut pkt[..IPV4_MINIMUM_SIZE]);
        ip.encode(&Ipv4Fields {
            tos: 0,
            total_length: total_len as u16,
            id: 0x1234,
            flags: if df { IPV4_FLAG_DONT_FRAGMENT } else { 0 },
            fragment_offset: 0,
            ttl: 64,
            protocol: TCP_PROTOCOL_NUMBER,
            checksum: 0,
            src_addr: *src.ip(),
            dst_addr: *dst.ip(),
        });
        let ip_csum = !ip.calculate_checksum();
        ip.set_checksum(ip_csum);
    }

    {
        let tcp_slice = &mut pkt[IPV4_MINIMUM_SIZE..];
        tcp_slice[TCP_MINIMUM_SIZE..TCP_MINIMUM_SIZE + options.len()].copy_from_slice(options);
        tcp_slice[tcp_hdr_len..].copy_from_slice(payload);
        let mut tcp = TcpMut::new(tcp_slice);
        tcp.encode(&TcpFields {
            src_port: src.port(),
            dst_port: dst.port(),
            seq_num: seq,
            ack_num: ack,
            data_offset: tcp_hdr_len as u8,
            flags,
            window_size: 65535,
            checksum: 0,
            urgent_pointer: 0,
        });
        let wire = tcp.compute_wire_checksum(&src.ip().octets(), &dst.ip().octets());
        tcp.set_checksum(wire);
    }

    pkt
}

pub fn build_ipv6_tcp(
    src: SocketAddrV6,
    dst: SocketAddrV6,
    seq: u32,
    ack: u32,
    flags: TcpFlags,
    options: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let padded_opt_len = (options.len() + 3) & !3;
    let tcp_hdr_len = TCP_MINIMUM_SIZE + padded_opt_len;
    let tcp_total = tcp_hdr_len + payload.len();
    let mut pkt = vec![0u8; IPV6_MINIMUM_SIZE + tcp_total];

    {
        let mut ip = Ipv6Mut::new(&mut pkt[..IPV6_MINIMUM_SIZE]);
        ip.encode(&Ipv6Fields {
            traffic_class: 0,
            flow_label: 0x12345,
            payload_length: tcp_total as u16,
            transport_protocol: TCP_PROTOCOL_NUMBER,
            hop_limit: 64,
            src_addr: *src.ip(),
            dst_addr: *dst.ip(),
        });
    }

    {
        let tcp_slice = &mut pkt[IPV6_MINIMUM_SIZE..];
        tcp_slice[TCP_MINIMUM_SIZE..TCP_MINIMUM_SIZE + options.len()].copy_from_slice(options);
        tcp_slice[tcp_hdr_len..].copy_from_slice(payload);
        let mut tcp = TcpMut::new(tcp_slice);
        tcp.encode(&TcpFields {
            src_port: src.port(),
            dst_port: dst.port(),
            seq_num: seq,
            ack_num: ack,
            data_offset: tcp_hdr_len as u8,
            flags,
            window_size: 65535,
            checksum: 0,
            urgent_pointer: 0,
        });
        let wire = tcp.compute_wire_checksum(&src.ip().octets(), &dst.ip().octets());
        tcp.set_checksum(wire);
    }

    pkt
}

pub fn build_ipv4_udp(
    src: SocketAddrV4,
    dst: SocketAddrV4,
    payload: &[u8],
    zero_checksum: bool,
    df: bool,
) -> Vec<u8> {
    let udp_len = UDP_MINIMUM_SIZE + payload.len();
    let total_len = IPV4_MINIMUM_SIZE + udp_len;
    let mut pkt = vec![0u8; total_len];

    {
        let mut ip = Ipv4Mut::new(&mut pkt[..IPV4_MINIMUM_SIZE]);
        ip.encode(&Ipv4Fields {
            tos: 0,
            total_length: total_len as u16,
            id: 0x4321,
            flags: if df { IPV4_FLAG_DONT_FRAGMENT } else { 0 },
            fragment_offset: 0,
            ttl: 64,
            protocol: UDP_PROTOCOL_NUMBER,
            checksum: 0,
            src_addr: *src.ip(),
            dst_addr: *dst.ip(),
        });
        let ip_csum = !ip.calculate_checksum();
        ip.set_checksum(ip_csum);
    }

    {
        let udp_slice = &mut pkt[IPV4_MINIMUM_SIZE..];
        udp_slice[UDP_MINIMUM_SIZE..].copy_from_slice(payload);
        let mut udp = UdpMut::new(udp_slice);
        udp.encode(&UdpFields {
            src_port: src.port(),
            dst_port: dst.port(),
            length: udp_len as u16,
            checksum: 0,
        });
        if !zero_checksum {
            let wire = udp.compute_wire_checksum(&src.ip().octets(), &dst.ip().octets());
            udp.set_checksum(wire);
        }
    }

    pkt
}

pub fn build_ipv6_udp(src: SocketAddrV6, dst: SocketAddrV6, payload: &[u8]) -> Vec<u8> {
    let udp_len = UDP_MINIMUM_SIZE + payload.len();
    let mut pkt = vec![0u8; IPV6_MINIMUM_SIZE + udp_len];

    {
        let mut ip = Ipv6Mut::new(&mut pkt[..IPV6_MINIMUM_SIZE]);
        ip.encode(&Ipv6Fields {
            traffic_class: 0,
            flow_label: 0,
            payload_length: udp_len as u16,
            transport_protocol: UDP_PROTOCOL_NUMBER,
            hop_limit: 64,
            src_addr: *src.ip(),
            dst_addr: *dst.ip(),
        });
    }

    {
        let udp_slice = &mut pkt[IPV6_MINIMUM_SIZE..];
        udp_slice[UDP_MINIMUM_SIZE..].copy_from_slice(payload);
        let mut udp = UdpMut::new(udp_slice);
        udp.encode(&UdpFields {
            src_port: src.port(),
            dst_port: dst.port(),
            length: udp_len as u16,
            checksum: 0,
        });
        let wire = udp.compute_wire_checksum(&src.ip().octets(), &dst.ip().octets());
        udp.set_checksum(wire);
    }

    pkt
}

pub fn build_ipv4_icmp_echo(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    icmp_type: Icmpv4Type,
    ident: u16,
    seq: u16,
    payload: &[u8],
) -> Vec<u8> {
    let icmp_len = ICMPV4_MINIMUM_SIZE + payload.len();
    let total_len = IPV4_MINIMUM_SIZE + icmp_len;
    let mut pkt = vec![0u8; total_len];

    {
        let mut ip = Ipv4Mut::new(&mut pkt[..IPV4_MINIMUM_SIZE]);
        ip.encode(&Ipv4Fields {
            tos: 0,
            total_length: total_len as u16,
            id: 0x2222,
            flags: 0,
            fragment_offset: 0,
            ttl: 64,
            protocol: ICMPV4_PROTOCOL_NUMBER,
            checksum: 0,
            src_addr: src,
            dst_addr: dst,
        });
        let ip_csum = !ip.calculate_checksum();
        ip.set_checksum(ip_csum);
    }

    {
        let icmp_slice = &mut pkt[IPV4_MINIMUM_SIZE..];
        icmp_slice[ICMPV4_MINIMUM_SIZE..].copy_from_slice(payload);
        let mut icmp = Icmpv4Mut::new(icmp_slice);
        icmp.set_type(icmp_type);
        icmp.set_code(Icmpv4Code::UNUSED);
        icmp.set_ident(ident);
        icmp.set_sequence(seq);
        let wire = icmpv4_checksum(icmp.as_bytes(), 0);
        icmp.set_checksum(wire);
    }

    pkt
}

pub fn build_ipv6_icmp_echo(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    icmp_type: Icmpv6Type,
    ident: u16,
    seq: u16,
    payload: &[u8],
) -> Vec<u8> {
    let icmp_len = ICMPV6_MINIMUM_SIZE + payload.len();
    let mut pkt = vec![0u8; IPV6_MINIMUM_SIZE + icmp_len];

    {
        let mut ip = Ipv6Mut::new(&mut pkt[..IPV6_MINIMUM_SIZE]);
        ip.encode(&Ipv6Fields {
            traffic_class: 0,
            flow_label: 0,
            payload_length: icmp_len as u16,
            transport_protocol: ICMPV6_PROTOCOL_NUMBER,
            hop_limit: 64,
            src_addr: src,
            dst_addr: dst,
        });
    }

    {
        let icmp_slice = &mut pkt[IPV6_MINIMUM_SIZE..];
        icmp_slice[ICMPV6_MINIMUM_SIZE..].copy_from_slice(payload);
        let mut icmp = Icmpv6Mut::new(icmp_slice);
        icmp.set_type(icmp_type);
        icmp.set_code(Icmpv6Code::UNUSED);
        icmp.set_ident(ident);
        icmp.set_sequence(seq);
        let wire = icmpv6_checksum(icmp.as_bytes(), &src.octets(), &dst.octets(), 0, 0);
        icmp.set_checksum(wire);
    }

    pkt
}

/// Asserts that the IPv4 header checksum and L4 (TCP / UDP / ICMPv4 / ICMPv6) checksum
/// evaluate to `0xffff` in one's-complement arithmetic!
pub fn assert_valid_checksums(packet: &[u8]) {
    match ip_version(packet) {
        IPV4_VERSION => {
            let ip = Ipv4::new(packet);
            assert!(ip.is_valid(packet.len()), "invalid IPv4 header");
            let hlen = usize::from(ip.header_length());
            let tlen = usize::from(ip.total_length());
            assert_eq!(
                checksum::checksum(&packet[..hlen], 0),
                0xffff,
                "IPv4 header checksum did not sum to 0xffff"
            );
            if ip.more() || ip.fragment_offset() != 0 {
                return;
            }
            let src = ip.source_address_slice();
            let dst = ip.destination_address_slice();
            let l4 = &packet[hlen..tlen];
            verify_l4_checksum(IPV4_VERSION, ip.protocol(), src, dst, l4);
        }
        IPV6_VERSION => {
            let ip = Ipv6::new(packet);
            assert!(ip.is_valid(packet.len()), "invalid IPv6 header");
            let src = ip.source_address_slice();
            let dst = ip.destination_address_slice();
            let l4 = ip.payload();
            if ip.next_header() == 44 {
                return;
            }
            verify_l4_checksum(IPV6_VERSION, ip.next_header(), src, dst, l4);
        }
        v => panic!("unexpected IP version {v}"),
    }
}

fn verify_l4_checksum(ip_ver: u8, proto: u8, src: &[u8], dst: &[u8], l4: &[u8]) {
    match proto {
        TCP_PROTOCOL_NUMBER => {
            let tcp = Tcp::new(l4);
            assert!(tcp.is_valid(), "invalid TCP header");
            let pseudo = pseudo_header_checksum(TCP_PROTOCOL_NUMBER, src, dst, l4.len() as u16);
            assert_eq!(
                checksum::checksum(l4, pseudo),
                0xffff,
                "TCP checksum did not sum to 0xffff"
            );
        }
        UDP_PROTOCOL_NUMBER => {
            let udp = Udp::new(l4);
            assert!(udp.is_valid(), "invalid UDP header");
            if ip_ver == IPV4_VERSION && udp.checksum() == 0 {
                return;
            }
            assert_ne!(udp.checksum(), 0, "UDP wire checksum must not be 0x0000");
            let pseudo = pseudo_header_checksum(UDP_PROTOCOL_NUMBER, src, dst, udp.length());
            assert_eq!(
                checksum::checksum(l4, pseudo),
                0xffff,
                "UDP checksum did not sum to 0xffff"
            );
        }
        ICMPV4_PROTOCOL_NUMBER => {
            let icmp = Icmpv4::new(l4);
            assert!(icmp.is_valid(), "invalid ICMPv4 header");
            assert_eq!(
                checksum::checksum(l4, 0),
                0xffff,
                "ICMPv4 checksum did not sum to 0xffff"
            );
        }
        ICMPV6_PROTOCOL_NUMBER => {
            let icmp = Icmpv6::new(l4);
            assert!(icmp.is_valid(), "invalid ICMPv6 header");
            let pseudo = pseudo_header_checksum(ICMPV6_PROTOCOL_NUMBER, src, dst, l4.len() as u16);
            assert_eq!(
                checksum::checksum(l4, pseudo),
                0xffff,
                "ICMPv6 checksum did not sum to 0xffff"
            );
        }
        _ => {}
    }
}
