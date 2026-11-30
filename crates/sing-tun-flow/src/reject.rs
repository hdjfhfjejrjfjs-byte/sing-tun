//! Reject packet synthesis: RFC 793 TCP RST and ICMP Destination Unreachable (`flow_reject.go` 1:1 port).

use sing_tun_proto::checksum::pseudo_header_checksum;
use sing_tun_proto::header::{
    Ipv4, Ipv4Fields, Ipv4Mut, Ipv6, Ipv6Fields, Ipv6Mut, Tcp, TcpFields, TcpFlags, TcpMut,
    IPV4_MINIMUM_SIZE, IPV4_VERSION, IPV6_MINIMUM_SIZE, TCP_MINIMUM_SIZE, TCP_PROTOCOL_NUMBER,
    UDP_PROTOCOL_NUMBER,
};

use crate::icmp_error::{build_icmp_error, IcmpError, SYNTHESIZED_TTL};
use crate::parser::{parse_forward_packet, ForwardPacket};

/// Synthesizes a reject response packet (`TCP RST`, `ICMP Port Unreachable` for UDP,
/// or `ICMP Address/Host Unreachable` for other protocols) for an already-parsed [`ForwardPacket`]
/// (`flow_reject.go:buildReject`).
pub fn build_reject_parsed(
    packet: &[u8],
    parsed: &ForwardPacket,
    headroom: usize,
) -> Option<Vec<u8>> {
    if parsed.fragment {
        return None;
    }
    match parsed.protocol {
        TCP_PROTOCOL_NUMBER => {
            let transport = parsed.transport(packet);
            if transport.len() < TCP_MINIMUM_SIZE {
                return None;
            }
            let orig_tcp = Tcp::new(transport);
            if orig_tcp.flags().contains(TcpFlags::RST) {
                return None;
            }
            if parsed.ip_version == IPV4_VERSION {
                Some(build_reset_ipv4(&Ipv4::new(packet), &orig_tcp, headroom))
            } else {
                Some(build_reset_ipv6(&Ipv6::new(packet), &orig_tcp, headroom))
            }
        }
        UDP_PROTOCOL_NUMBER => {
            build_icmp_error(packet, IcmpError::PortUnreachable, None, 0, headroom)
        }
        _ => build_icmp_error(packet, IcmpError::AddressUnreachable, None, 0, headroom),
    }
}

/// Parses `packet` and synthesizes a reject response (`TCP RST` per RFC 793 or ICMP unreachable)
/// with `headroom` leading zero bytes (`flow_reject.go:buildReject`).
pub fn build_reject_packet(packet: &[u8], headroom: usize) -> Option<Vec<u8>> {
    let parsed = parse_forward_packet(packet)?;
    build_reject_parsed(packet, &parsed, headroom)
}

/// Synthesizes an ICMP Administratively Prohibited (`SourcePolicy`) reject packet, or TCP RST for TCP.
pub fn build_reject_admin_prohibited(packet: &[u8], headroom: usize) -> Option<Vec<u8>> {
    let parsed = parse_forward_packet(packet)?;
    if parsed.fragment {
        return None;
    }
    if parsed.protocol == TCP_PROTOCOL_NUMBER {
        return build_reject_parsed(packet, &parsed, headroom);
    }
    build_icmp_error(packet, IcmpError::SourcePolicy, None, 0, headroom)
}

fn build_reset_ipv4(orig_ip: &Ipv4<&[u8]>, orig_tcp: &Tcp<&[u8]>, headroom: usize) -> Vec<u8> {
    let size = IPV4_MINIMUM_SIZE + TCP_MINIMUM_SIZE;
    let mut buffer = vec![0u8; headroom + size];
    {
        let mut ip_hdr = Ipv4Mut::new(&mut buffer[headroom..]);
        let src = orig_ip.destination_addr();
        let dst = orig_ip.source_addr();
        ip_hdr.encode(&Ipv4Fields {
            tos: 0,
            total_length: size as u16,
            id: 0,
            flags: 0,
            fragment_offset: 0,
            ttl: SYNTHESIZED_TTL,
            protocol: TCP_PROTOCOL_NUMBER,
            checksum: 0,
            src_addr: src,
            dst_addr: dst,
        });
        {
            let mut tcp_hdr = TcpMut::new(ip_hdr.payload_mut());
            encode_reset_tcp(&mut tcp_hdr, orig_tcp);
            let pseudo = pseudo_header_checksum(
                TCP_PROTOCOL_NUMBER,
                &src.octets(),
                &dst.octets(),
                TCP_MINIMUM_SIZE as u16,
            );
            let wire = !tcp_hdr.calculate_checksum(pseudo);
            tcp_hdr.set_checksum(wire);
        }
        let ip_csum = !ip_hdr.calculate_checksum();
        ip_hdr.set_checksum(ip_csum);
    }
    buffer
}

fn build_reset_ipv6(orig_ip: &Ipv6<&[u8]>, orig_tcp: &Tcp<&[u8]>, headroom: usize) -> Vec<u8> {
    let size = IPV6_MINIMUM_SIZE + TCP_MINIMUM_SIZE;
    let mut buffer = vec![0u8; headroom + size];
    {
        let mut ip_hdr = Ipv6Mut::new(&mut buffer[headroom..]);
        let src = orig_ip.destination_addr();
        let dst = orig_ip.source_addr();
        ip_hdr.encode(&Ipv6Fields {
            traffic_class: 0,
            flow_label: 0,
            payload_length: TCP_MINIMUM_SIZE as u16,
            transport_protocol: TCP_PROTOCOL_NUMBER,
            hop_limit: SYNTHESIZED_TTL,
            src_addr: src,
            dst_addr: dst,
        });
        let mut tcp_hdr = TcpMut::new(ip_hdr.payload_mut());
        encode_reset_tcp(&mut tcp_hdr, orig_tcp);
        let pseudo = pseudo_header_checksum(
            TCP_PROTOCOL_NUMBER,
            &src.octets(),
            &dst.octets(),
            TCP_MINIMUM_SIZE as u16,
        );
        let wire = !tcp_hdr.calculate_checksum(pseudo);
        tcp_hdr.set_checksum(wire);
    }
    buffer
}

fn encode_reset_tcp(tcp_hdr: &mut TcpMut<&mut [u8]>, orig_tcp: &Tcp<&[u8]>) {
    let mut fields = TcpFields {
        src_port: orig_tcp.destination_port(),
        dst_port: orig_tcp.source_port(),
        seq_num: 0,
        ack_num: 0,
        data_offset: TCP_MINIMUM_SIZE as u8,
        flags: TcpFlags::RST,
        window_size: 0,
        checksum: 0,
        urgent_pointer: 0,
    };
    if orig_tcp.flags().contains(TcpFlags::ACK) {
        fields.seq_num = orig_tcp.ack_number();
    } else {
        fields.flags |= TcpFlags::ACK;
        let mut ack_num = orig_tcp
            .sequence_number()
            .wrapping_add(orig_tcp.payload().len() as u32);
        if orig_tcp.flags().contains(TcpFlags::SYN) {
            ack_num = ack_num.wrapping_add(1);
        }
        if orig_tcp.flags().contains(TcpFlags::FIN) {
            ack_num = ack_num.wrapping_add(1);
        }
        fields.ack_num = ack_num;
    }
    tcp_hdr.encode(&fields);
}
