use std::net::{Ipv4Addr, Ipv6Addr};

use sing_tun_proto::checksum;
use sing_tun_proto::header::{
    encode_nop, encode_ts_option, pseudo_header_checksum, Ipv4, Ipv4Fields, Ipv4Mut, Ipv6,
    Ipv6Fields, Ipv6Mut, Tcp, TcpFields, TcpFlags, TcpMut, Udp, UdpFields, UdpMut,
    IPV4_FLAG_DONT_FRAGMENT, TCP_PROTOCOL_NUMBER, UDP_PROTOCOL_NUMBER,
};

use sing_tun_device::offload::{
    segment_gso_packet, segment_virtio_frame, GroTable, VirtioNetHdr, FLAGS_NEEDS_CSUM, GSO_ECN,
    GSO_NONE, GSO_TCPV4, GSO_TCPV6, GSO_UDP, GSO_UDP_L4, VIRTIO_NET_HDR_LEN,
};

fn deterministic_payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i * 37 + (i >> 5) * 13) as u8))
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn build_tcpv4_super_packet(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq_num: u32,
    ack_num: u32,
    flags: TcpFlags,
    ip_id: u16,
    with_ts_opt: bool,
    payload: &[u8],
) -> Vec<u8> {
    let opt_len = if with_ts_opt { 12 } else { 0 };
    let tcp_hlen = 20 + opt_len;
    let total_len = 20 + tcp_hlen + payload.len();
    let mut pkt = vec![0u8; total_len];

    {
        let mut ip = Ipv4Mut::new(&mut pkt[..20]);
        ip.encode(&Ipv4Fields {
            tos: 0,
            total_length: total_len as u16,
            id: ip_id,
            flags: IPV4_FLAG_DONT_FRAGMENT,
            fragment_offset: 0,
            ttl: 64,
            protocol: TCP_PROTOCOL_NUMBER,
            checksum: 0,
            src_addr: src_ip,
            dst_addr: dst_ip,
        });
        let csum = ip.compute_wire_checksum();
        ip.set_checksum(csum);
    }

    let partial_psum = pseudo_header_checksum(
        TCP_PROTOCOL_NUMBER,
        &src_ip.octets(),
        &dst_ip.octets(),
        (tcp_hlen + payload.len()) as u16,
    );

    {
        let mut tcp = TcpMut::new(&mut pkt[20..20 + tcp_hlen]);
        tcp.encode(&TcpFields {
            src_port,
            dst_port,
            seq_num,
            ack_num,
            data_offset: tcp_hlen as u8,
            flags,
            window_size: 65535,
            checksum: partial_psum,
            urgent_pointer: 0,
        });
        if with_ts_opt {
            let opts = tcp.options_mut();
            encode_nop(&mut opts[0..1]);
            encode_nop(&mut opts[1..2]);
            encode_ts_option(0x1122_3344, 0x5566_7788, &mut opts[2..12]);
        }
    }
    pkt[20 + tcp_hlen..].copy_from_slice(payload);
    pkt
}

#[allow(clippy::too_many_arguments)]
fn build_tcpv6_super_packet(
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    seq_num: u32,
    ack_num: u32,
    flags: TcpFlags,
    payload: &[u8],
) -> Vec<u8> {
    let tcp_hlen = 20usize;
    let payload_len = tcp_hlen + payload.len();
    let mut pkt = vec![0u8; 40 + payload_len];

    {
        let mut ip6 = Ipv6Mut::new(&mut pkt[..40]);
        ip6.encode(&Ipv6Fields {
            traffic_class: 0,
            flow_label: 0x12345,
            payload_length: payload_len as u16,
            transport_protocol: TCP_PROTOCOL_NUMBER,
            hop_limit: 64,
            src_addr: src_ip,
            dst_addr: dst_ip,
        });
    }

    let partial_psum = pseudo_header_checksum(
        TCP_PROTOCOL_NUMBER,
        &src_ip.octets(),
        &dst_ip.octets(),
        payload_len as u16,
    );
    {
        let mut tcp = TcpMut::new(&mut pkt[40..60]);
        tcp.encode(&TcpFields {
            src_port,
            dst_port,
            seq_num,
            ack_num,
            data_offset: 20,
            flags,
            window_size: 32768,
            checksum: partial_psum,
            urgent_pointer: 0,
        });
    }
    pkt[60..].copy_from_slice(payload);
    pkt
}

fn build_udpv4_super_packet(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    ip_id: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len];

    {
        let mut ip = Ipv4Mut::new(&mut pkt[..20]);
        ip.encode(&Ipv4Fields {
            tos: 0,
            total_length: total_len as u16,
            id: ip_id,
            flags: IPV4_FLAG_DONT_FRAGMENT,
            fragment_offset: 0,
            ttl: 64,
            protocol: UDP_PROTOCOL_NUMBER,
            checksum: 0,
            src_addr: src_ip,
            dst_addr: dst_ip,
        });
        let csum = ip.compute_wire_checksum();
        ip.set_checksum(csum);
    }

    let psum = pseudo_header_checksum(
        UDP_PROTOCOL_NUMBER,
        &src_ip.octets(),
        &dst_ip.octets(),
        udp_len as u16,
    );
    {
        let mut udp = UdpMut::new(&mut pkt[20..28]);
        udp.encode(&UdpFields {
            src_port,
            dst_port,
            length: udp_len as u16,
            checksum: psum,
        });
    }
    pkt[28..].copy_from_slice(payload);
    pkt
}

fn build_udpv6_super_packet(
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let mut pkt = vec![0u8; 40 + udp_len];

    {
        let mut ip6 = Ipv6Mut::new(&mut pkt[..40]);
        ip6.encode(&Ipv6Fields {
            traffic_class: 0,
            flow_label: 0,
            payload_length: udp_len as u16,
            transport_protocol: UDP_PROTOCOL_NUMBER,
            hop_limit: 64,
            src_addr: src_ip,
            dst_addr: dst_ip,
        });
    }

    let psum = pseudo_header_checksum(
        UDP_PROTOCOL_NUMBER,
        &src_ip.octets(),
        &dst_ip.octets(),
        udp_len as u16,
    );
    {
        let mut udp = UdpMut::new(&mut pkt[40..48]);
        udp.encode(&UdpFields {
            src_port,
            dst_port,
            length: udp_len as u16,
            checksum: psum,
        });
    }
    pkt[48..].copy_from_slice(payload);
    pkt
}

#[test]
fn virtio_net_hdr_constants_and_codec_roundtrip() {
    assert_eq!(VIRTIO_NET_HDR_LEN, 10);
    assert_eq!(FLAGS_NEEDS_CSUM, 1);
    assert_eq!(GSO_NONE, 0);
    assert_eq!(GSO_TCPV4, 1);
    assert_eq!(GSO_UDP, 3);
    assert_eq!(GSO_TCPV6, 4);
    assert_eq!(GSO_UDP_L4, 5);
    assert_eq!(GSO_ECN, 0x80);

    let hdr = VirtioNetHdr {
        flags: FLAGS_NEEDS_CSUM,
        gso_type: GSO_TCPV4 | GSO_ECN,
        hdr_len: 52,
        gso_size: 1448,
        csum_start: 20,
        csum_offset: 16,
    };
    let mut buf = [0u8; VIRTIO_NET_HDR_LEN];
    hdr.encode(&mut buf).unwrap();
    let decoded = VirtioNetHdr::decode(&buf).unwrap();
    assert_eq!(decoded, hdr);

    let gso_opts = decoded.to_gso_options().unwrap();
    assert!(gso_opts.needs_csum);
    assert!(gso_opts.ecn);
    assert_eq!(gso_opts.gso_size, 1448);

    // GSO_UDP (legacy UFO = 3) is rejected by to_gso_options.
    let ufo_hdr = VirtioNetHdr {
        gso_type: GSO_UDP,
        ..VirtioNetHdr::default()
    };
    assert!(ufo_hdr.to_gso_options().is_err());
}

#[test]
fn tcpv4_gso_segmentation_flags_seq_wrap_and_gro_roundtrip() {
    let src_ip = Ipv4Addr::new(172, 19, 0, 1);
    let dst_ip = Ipv4Addr::new(93, 184, 216, 34);
    let mss = 1000u16;
    let payload = deterministic_payload(3457, 0x3a);

    // 1. Test CWR (first segment only) + PSH|FIN (last segment only) + wrapping sequence numbers!
    let initial_seq: u32 = 0xFFFF_FC00; // wraps past u32::MAX across the 4 segments!
    let super_cwr_fin = build_tcpv4_super_packet(
        src_ip,
        dst_ip,
        51234,
        443,
        initial_seq,
        0x0102_0304,
        TcpFlags::ACK | TcpFlags::CWR | TcpFlags::PSH | TcpFlags::FIN,
        0x4200,
        true,
        &payload,
    );
    let hdr_cwr = VirtioNetHdr {
        flags: FLAGS_NEEDS_CSUM,
        gso_type: GSO_TCPV4 | GSO_ECN,
        hdr_len: 52,
        gso_size: mss,
        csum_start: 20,
        csum_offset: 16,
    };

    let segs = segment_gso_packet(&hdr_cwr, &super_cwr_fin).unwrap();
    assert_eq!(segs.len(), 4);

    let mut reassembled = Vec::new();
    for (idx, seg) in segs.iter().enumerate() {
        let ip = Ipv4::new_checked(seg.as_slice()).expect("valid IPv4 segment");
        assert!(
            ip.is_checksum_valid(),
            "segment {idx} IPv4 checksum invalid"
        );
        assert_eq!(ip.id(), 0x4200u16.wrapping_add(idx as u16));

        let tcp = Tcp::new(ip.payload());
        assert!(tcp.is_valid());
        let expected_payload_len = if idx < 3 { 1000 } else { 457 };
        assert_eq!(tcp.payload().len(), expected_payload_len);
        assert_eq!(
            tcp.sequence_number(),
            initial_seq.wrapping_add((idx as u32) * u32::from(mss))
        );

        let payload_csum = checksum::checksum(tcp.payload(), 0);
        assert!(
            tcp.is_checksum_valid(src_ip, dst_ip, payload_csum, tcp.payload().len() as u16),
            "segment {idx} TCP checksum invalid"
        );
        assert_eq!(
            tcp.checksum(),
            tcp.compute_wire_checksum(&src_ip.octets(), &dst_ip.octets())
        );

        let flags = tcp.flags();
        if idx == 0 {
            assert_eq!(flags, TcpFlags::ACK | TcpFlags::CWR);
        } else if idx < 3 {
            assert_eq!(flags, TcpFlags::ACK);
        } else {
            assert_eq!(flags, TcpFlags::ACK | TcpFlags::PSH | TcpFlags::FIN);
        }
        reassembled.extend_from_slice(tcp.payload());
    }
    assert_eq!(reassembled, payload);

    // 2. Test full GSO -> GRO -> GSO byte-for-byte roundtrip on ACK + tail PSH!
    let super_gro = build_tcpv4_super_packet(
        src_ip,
        dst_ip,
        51235,
        443,
        10_000,
        20_000,
        TcpFlags::ACK | TcpFlags::PSH,
        0x1000,
        true,
        &payload,
    );
    let hdr_gro = VirtioNetHdr {
        flags: FLAGS_NEEDS_CSUM,
        gso_type: GSO_TCPV4,
        hdr_len: 52,
        gso_size: mss,
        csum_start: 20,
        csum_offset: 16,
    };
    let wire_segments = segment_gso_packet(&hdr_gro, &super_gro).unwrap();
    assert_eq!(wire_segments.len(), 4);

    let mut gro = GroTable::new();
    let coalesced = gro.coalesce_packets(&wire_segments).unwrap();
    assert_eq!(coalesced.len(), 1);
    let (coal_hdr, coal_pkt) = &coalesced[0];
    assert_eq!(coal_hdr.flags, FLAGS_NEEDS_CSUM);
    assert_eq!(coal_hdr.gso_type, GSO_TCPV4);
    assert_eq!(coal_hdr.gso_size, mss);
    assert!(Ipv4::new_checked(coal_pkt.as_slice())
        .unwrap()
        .is_checksum_valid());

    let resegmented = segment_gso_packet(coal_hdr, coal_pkt).unwrap();
    assert_eq!(resegmented, wire_segments);

    // 3. Test out-of-order TCP GRO prepend: feed `[seg1, seg0, seg2, seg3]`!
    let out_of_order = vec![
        wire_segments[1].clone(),
        wire_segments[0].clone(),
        wire_segments[2].clone(),
        wire_segments[3].clone(),
    ];
    let coalesced_ooo = gro.coalesce_packets(&out_of_order).unwrap();
    assert_eq!(coalesced_ooo.len(), 1);
    let mut reseg_ooo = segment_gso_packet(&coalesced_ooo[0].0, &coalesced_ooo[0].1).unwrap();
    // Note IP ID starts from seg0's ID (0x1000) because seg0 became the head on prepend!
    assert_eq!(reseg_ooo.len(), 4);
    assert_eq!(reseg_ooo, wire_segments);

    // 4. Corrupting a segment's TCP checksum must prevent GRO from merging corrupt data!
    reseg_ooo[2][48] ^= 0xff;
    let unmerged = gro.coalesce_packets(&reseg_ooo).unwrap();
    assert!(unmerged.len() >= 2);
}

#[test]
fn tcpv6_gso_and_gro_roundtrip_with_checksums() {
    let src_ip: Ipv6Addr = "2001:db8:1::10".parse().unwrap();
    let dst_ip: Ipv6Addr = "2001:4860:4860::8888".parse().unwrap();
    let payload = deterministic_payload(4123, 0x91);
    let mss = 1200u16;

    let super_pkt = build_tcpv6_super_packet(
        src_ip,
        dst_ip,
        60000,
        8443,
        500_000,
        900_000,
        TcpFlags::ACK | TcpFlags::PSH,
        &payload,
    );
    let hdr = VirtioNetHdr {
        flags: FLAGS_NEEDS_CSUM,
        gso_type: GSO_TCPV6,
        hdr_len: 60,
        gso_size: mss,
        csum_start: 40,
        csum_offset: 16,
    };

    let mut framed = Vec::with_capacity(VIRTIO_NET_HDR_LEN + super_pkt.len());
    framed.extend_from_slice(&hdr.to_bytes());
    framed.extend_from_slice(&super_pkt);

    let segments = segment_virtio_frame(&framed).unwrap();
    assert_eq!(segments.len(), 4);

    for (idx, seg) in segments.iter().enumerate() {
        let ip6 = Ipv6::new_checked(seg.as_slice()).expect("valid IPv6 segment");
        let tcp = Tcp::new(ip6.payload());
        assert!(tcp.is_valid());
        let payload_csum = checksum::checksum(tcp.payload(), 0);
        assert!(tcp.is_checksum_valid(src_ip, dst_ip, payload_csum, tcp.payload().len() as u16));
        if idx < 3 {
            assert_eq!(tcp.flags(), TcpFlags::ACK);
        } else {
            assert_eq!(tcp.flags(), TcpFlags::ACK | TcpFlags::PSH);
        }
    }

    let mut gro = GroTable::new();
    let coalesced = gro.coalesce_packets(&segments).unwrap();
    assert_eq!(coalesced.len(), 1);
    assert_eq!(coalesced[0].0.gso_type, GSO_TCPV6);
    assert_eq!(coalesced[0].0.gso_size, mss);

    let resegmented = segment_gso_packet(&coalesced[0].0, &coalesced[0].1).unwrap();
    assert_eq!(resegmented, segments);
}

#[test]
fn udp_l4_ipv4_and_ipv6_gso_and_gro_roundtrip() {
    // 1. UDPv4 USO + GRO roundtrip
    let src4 = Ipv4Addr::new(10, 0, 0, 2);
    let dst4 = Ipv4Addr::new(1, 1, 1, 1);
    let payload4 = deterministic_payload(3850, 0x5c);
    let gso_size = 1100u16;

    let super4 = build_udpv4_super_packet(src4, dst4, 53000, 443, 0x7700, &payload4);
    let hdr4 = VirtioNetHdr {
        flags: FLAGS_NEEDS_CSUM,
        gso_type: GSO_UDP_L4,
        hdr_len: 28,
        gso_size,
        csum_start: 20,
        csum_offset: 6,
    };

    let segs4 = segment_gso_packet(&hdr4, &super4).unwrap();
    assert_eq!(segs4.len(), 4);
    let mut joined4 = Vec::new();
    for (idx, seg) in segs4.iter().enumerate() {
        let ip = Ipv4::new_checked(seg.as_slice()).unwrap();
        assert!(ip.is_checksum_valid());
        assert_eq!(ip.id(), 0x7700 + idx as u16);

        let udp = Udp::new(ip.payload());
        assert!(udp.is_valid());
        assert_ne!(udp.checksum(), 0);
        let pcsum = checksum::checksum(udp.payload(), 0);
        assert!(udp.is_checksum_valid(src4, dst4, pcsum));
        assert_eq!(
            udp.checksum(),
            udp.compute_wire_checksum(&src4.octets(), &dst4.octets())
        );
        joined4.extend_from_slice(udp.payload());
    }
    assert_eq!(joined4, payload4);

    let mut gro = GroTable::new();
    let coal4 = gro.coalesce_packets(&segs4).unwrap();
    assert_eq!(coal4.len(), 1);
    assert_eq!(coal4[0].0.gso_type, GSO_UDP_L4);
    assert_eq!(coal4[0].0.gso_size, gso_size);
    let reseg4 = segment_gso_packet(&coal4[0].0, &coal4[0].1).unwrap();
    assert_eq!(reseg4, segs4);

    // 2. UDPv6 USO + GRO roundtrip
    let src6: Ipv6Addr = "fd00::1".parse().unwrap();
    let dst6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
    let payload6 = deterministic_payload(2501, 0xa7);
    let super6 = build_udpv6_super_packet(src6, dst6, 54000, 443, &payload6);
    let hdr6 = VirtioNetHdr {
        flags: FLAGS_NEEDS_CSUM,
        gso_type: GSO_UDP_L4,
        hdr_len: 48,
        gso_size: 1000,
        csum_start: 40,
        csum_offset: 6,
    };

    let segs6 = segment_gso_packet(&hdr6, &super6).unwrap();
    assert_eq!(segs6.len(), 3);
    for seg in &segs6 {
        let ip6 = Ipv6::new_checked(seg.as_slice()).unwrap();
        let udp = Udp::new(ip6.payload());
        let pcsum = checksum::checksum(udp.payload(), 0);
        assert!(udp.is_checksum_valid(src6, dst6, pcsum));
    }

    let coal6 = gro.coalesce_packets(&segs6).unwrap();
    assert_eq!(coal6.len(), 1);
    let reseg6 = segment_gso_packet(&coal6[0].0, &coal6[0].1).unwrap();
    assert_eq!(reseg6, segs6);

    // 3. GSO_NONE with FLAGS_NEEDS_CSUM finalizes partial transport checksum on single packet.
    let single_payload = b"single-needs-csum-datagram";
    let single_partial = build_udpv4_super_packet(src4, dst4, 12345, 53, 1, single_payload);
    let hdr_none = VirtioNetHdr {
        flags: FLAGS_NEEDS_CSUM,
        gso_type: GSO_NONE,
        hdr_len: 0,
        gso_size: 0,
        csum_start: 20,
        csum_offset: 6,
    };
    let finalized = segment_gso_packet(&hdr_none, &single_partial).unwrap();
    assert_eq!(finalized.len(), 1);
    let udp_single = Udp::new(&finalized[0][20..]);
    let pcsum = checksum::checksum(udp_single.payload(), 0);
    assert!(udp_single.is_checksum_valid(src4, dst4, pcsum));
}
