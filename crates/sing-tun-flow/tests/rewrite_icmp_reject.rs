mod common;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

use sing_tun_flow::{
    apply_rewrite, apply_rewrite_raw, build_icmp_error, build_reject_packet, clamp_tcp_mss,
    fragment_ipv4_packet, fragment_ipv6_packet, gso_split, parse_embedded, parse_forward_packet,
    recompute_checksums, rewrite_embedded_destination, rewrite_embedded_source, GsoOptions,
    GsoType, IcmpError, RewriteRule,
};
use sing_tun_proto::header::{
    Icmpv4, Icmpv4Code, Icmpv4Type, Icmpv6, Icmpv6Code, Icmpv6Type, Ipv4, Ipv6, Tcp, TcpFlags, Udp,
    IPV4_MINIMUM_PROCESSABLE_DATAGRAM_SIZE, IPV6_MINIMUM_MTU, TCP_CHECKSUM_OFFSET,
};

use common::{
    assert_valid_checksums, build_ipv4_icmp_echo, build_ipv4_tcp, build_ipv4_udp,
    build_ipv6_icmp_echo, build_ipv6_tcp, build_ipv6_udp,
};

#[test]
fn test_incremental_nat_rewrite_all_protocols_and_udp_edge_cases() {
    let src4 = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 2), 12345);
    let dst4 = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), 8080);
    let snat4 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));
    let dnat4 = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));

    let rule4 = RewriteRule {
        source_address: Some(snat4),
        source_port: 55001,
        rewrite_source_port: true,
        destination_address: Some(dnat4),
        destination_port: 443,
        rewrite_destination_port: true,
    };

    // 1. IPv4 TCP
    let mut tcp4 = build_ipv4_tcp(
        src4,
        dst4,
        0xdead_beef,
        0x0102_0304,
        TcpFlags::ACK | TcpFlags::PSH,
        &[],
        b"GET / HTTP/1.1\r\n\r\n",
        true,
    );
    let mut tcp4_expected = tcp4.clone();
    apply_rewrite(&mut tcp4, &rule4);
    apply_rewrite_raw(&mut tcp4_expected, &rule4);
    recompute_checksums(&mut tcp4_expected);
    assert_valid_checksums(&tcp4);
    assert_eq!(tcp4, tcp4_expected);

    // 2. IPv4 UDP with normal checksum
    let mut udp4 = build_ipv4_udp(src4, dst4, b"quic-handshake-payload", false, true);
    let mut udp4_expected = udp4.clone();
    apply_rewrite(&mut udp4, &rule4);
    apply_rewrite_raw(&mut udp4_expected, &rule4);
    recompute_checksums(&mut udp4_expected);
    assert_valid_checksums(&udp4);
    assert_eq!(udp4, udp4_expected);

    // 3. IPv4 UDP with 0-checksum MUST preserve 0-checksum
    let mut udp4_zero = build_ipv4_udp(src4, dst4, b"unchecksummed-udp", true, true);
    assert_eq!(Udp::new(&udp4_zero[20..]).checksum(), 0);
    apply_rewrite(&mut udp4_zero, &rule4);
    assert_valid_checksums(&udp4_zero);
    assert_eq!(Udp::new(&udp4_zero[20..]).checksum(), 0);
    assert_eq!(Udp::new(&udp4_zero[20..]).source_port(), 55001);
    assert_eq!(Udp::new(&udp4_zero[20..]).destination_port(), 443);

    // 4. IPv4 UDP checksum 0x0000 -> 0xffff folding test!
    // Construct a 2-byte UDP payload crafted so after rewriting source_port to `target_port`,
    // the raw uninverted sum of pseudo-header + UDP header + payload is 0xffff (`!0xffff == 0x0000` -> `0xffff`).
    let mut probe = build_ipv4_udp(
        SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 1000),
        SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 2000),
        &[0, 0],
        false,
        true,
    );
    assert_valid_checksums(&probe);
    // Current wire checksum `c` satisfies `!c + delta == 0xffff (mod 0xffff)` when `new_port` shifts sum to `0xffff`.
    let cur_wire = Udp::new(&probe[20..]).checksum();
    // Adding `cur_wire` to the 16-bit source port `1000` (without carry overflow if `1000 + cur_wire <= 65535`)
    // makes the new uninverted sum `!cur_wire + cur_wire == 0xffff`!
    let base_port = if u32::from(cur_wire) + 1000 <= 65535 {
        1000u16 + cur_wire
    } else {
        // Rebuild with source_port = 60000 so we can subtract or wrap cleanly
        probe = build_ipv4_udp(
            SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 1),
            SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 1),
            &[0x12, 0x34],
            false,
            true,
        );
        let cw = Udp::new(&probe[20..]).checksum();
        1u16.wrapping_add(cw)
    };
    let fold_rule = RewriteRule {
        source_port: base_port,
        rewrite_source_port: true,
        ..Default::default()
    };
    apply_rewrite(&mut probe, &fold_rule);
    assert_eq!(
        Udp::new(&probe[20..]).checksum(),
        0xffff,
        "0x0000 UDP checksum must fold to 0xffff"
    );
    assert_valid_checksums(&probe);

    // 5. IPv4 ICMP Echo ident rewrite
    let mut icmp4 = build_ipv4_icmp_echo(
        *src4.ip(),
        *dst4.ip(),
        Icmpv4Type::ECHO,
        0x1111,
        7,
        b"echo-data",
    );
    apply_rewrite(&mut icmp4, &rule4);
    assert_valid_checksums(&icmp4);
    assert_eq!(Icmpv4::new(&icmp4[20..]).ident(), 55001);

    // 6. IPv6 TCP, UDP, and ICMPv6 Echo
    let src6 = SocketAddrV6::new("fd00::2".parse().unwrap(), 41111, 0, 0);
    let dst6 = SocketAddrV6::new("2001:db8::99".parse().unwrap(), 8443, 0, 0);
    let snat6 = IpAddr::V6("2001:db8:1::100".parse().unwrap());
    let dnat6 = IpAddr::V6("2606:4700:4700::1111".parse().unwrap());
    let rule6 = RewriteRule {
        source_address: Some(snat6),
        source_port: 61234,
        rewrite_source_port: true,
        destination_address: Some(dnat6),
        destination_port: 443,
        rewrite_destination_port: true,
    };

    let mut tcp6 = build_ipv6_tcp(src6, dst6, 500, 600, TcpFlags::ACK, &[], b"ipv6-tcp-body");
    apply_rewrite(&mut tcp6, &rule6);
    assert_valid_checksums(&tcp6);
    assert_eq!(Tcp::new(&tcp6[40..]).source_port(), 61234);
    assert_eq!(Tcp::new(&tcp6[40..]).destination_port(), 443);

    let mut udp6 = build_ipv6_udp(src6, dst6, b"ipv6-udp-body-odd");
    apply_rewrite(&mut udp6, &rule6);
    assert_valid_checksums(&udp6);

    let mut icmp6 = build_ipv6_icmp_echo(
        *src6.ip(),
        *dst6.ip(),
        Icmpv6Type::ECHO_REQUEST,
        0x2233,
        9,
        b"icmp6-echo-payload",
    );
    apply_rewrite(&mut icmp6, &rule6);
    assert_valid_checksums(&icmp6);
    assert_eq!(Icmpv6::new(&icmp6[40..]).ident(), 61234);
}

#[test]
fn test_clamp_tcp_mss_even_and_odd_option_offsets_with_checksum() {
    let src4 = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 2), 50000);
    let dst4 = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443);

    // Even-aligned MSS option: [Kind=2, Len=4, 1460 (0x05b4)]
    let mut syn_even = build_ipv4_tcp(
        src4,
        dst4,
        1000,
        0,
        TcpFlags::SYN,
        &[2, 4, 0x05, 0xb4],
        &[],
        true,
    );
    assert_valid_checksums(&syn_even);
    clamp_tcp_mss(&mut syn_even, 1400); // max MSS = 1400 - 20 - 20 = 1360
    assert_valid_checksums(&syn_even);
    assert_eq!(Tcp::new(&syn_even[20..]).parse_syn_options(false).mss, 1360);

    // Odd-aligned MSS option after single NOP: [NOP=1, Kind=2, Len=4, 1460 (0x05b4), WS=3, Len=3, 7]
    let odd_opts = [1, 2, 4, 0x05, 0xb4, 3, 3, 7];
    let mut syn_odd6 = build_ipv6_tcp(
        SocketAddrV6::new("2001:db8::1".parse().unwrap(), 50001, 0, 0),
        SocketAddrV6::new("2001:db8::2".parse().unwrap(), 443, 0, 0),
        2000,
        0,
        TcpFlags::SYN,
        &odd_opts,
        &[],
    );
    assert_valid_checksums(&syn_odd6);
    clamp_tcp_mss(&mut syn_odd6, 1280); // max MSS = 1280 - 40 - 20 = 1220
    assert_valid_checksums(&syn_odd6);
    let parsed_opts = Tcp::new(&syn_odd6[40..]).parse_syn_options(false);
    assert_eq!(parsed_opts.mss, 1220);
    assert_eq!(parsed_opts.ws, 7);
}

#[test]
fn test_embedded_icmp_rewrite_validates_inner_and_outer_checksums() {
    // 1. IPv4 outer ICMPv4 Frag-Needed wrapping inner IPv4 UDP (with valid non-zero checksum)
    let nat_src = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 100), 59000);
    let server = SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 8443);
    let orig_udp4 = build_ipv4_udp(nat_src, server, b"embedded-udp-test", false, true);

    let mut icmp_err4 = build_icmp_error(
        &orig_udp4,
        IcmpError::PacketTooBig,
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
        1380,
        0,
    )
    .expect("build icmpv4 error");
    assert_valid_checksums(&icmp_err4);

    let client_ip = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2));
    let client_orig_dst = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 254));
    assert!(rewrite_embedded_source(
        &mut icmp_err4,
        client_ip,
        12345,
        true
    ));
    assert!(rewrite_embedded_destination(
        &mut icmp_err4,
        client_orig_dst,
        443,
        true
    ));

    // Outer ICMPv4 & Outer IPv4 checksums MUST equal 0xffff!
    assert_valid_checksums(&icmp_err4);
    // And since `orig_udp4` was short enough not to be truncated, inner IPv4 + inner UDP checksums MUST ALSO equal 0xffff!
    let outer_parsed = parse_forward_packet(&icmp_err4).unwrap();
    let inner_bytes = outer_parsed.icmp_error_inner(&icmp_err4).unwrap();
    assert_valid_checksums(inner_bytes);
    let emb = parse_embedded(inner_bytes).unwrap();
    assert_eq!(emb.source, std::net::SocketAddr::new(client_ip, 12345));
    assert_eq!(
        emb.destination,
        std::net::SocketAddr::new(client_orig_dst, 443)
    );

    // 2. IPv6 outer ICMPv6 Packet-Too-Big wrapping inner IPv6 ICMPv6 Echo Request
    let nat_src6: Ipv6Addr = "2001:db8:a::100".parse().unwrap();
    let server6: Ipv6Addr = "2001:4860:4860::8888".parse().unwrap();
    let orig_echo6 =
        build_ipv6_icmp_echo(nat_src6, server6, Icmpv6Type::ECHO_REQUEST, 59999, 1, b"v6");

    let mut icmp_err6 = build_icmp_error(
        &orig_echo6,
        IcmpError::PacketTooBig,
        Some(IpAddr::V6("2001:db8:f::1".parse().unwrap())),
        1280,
        0,
    )
    .expect("build icmpv6 error");
    assert_valid_checksums(&icmp_err6);

    let client_ip6 = IpAddr::V6("fd00::2".parse().unwrap());
    assert!(rewrite_embedded_source(
        &mut icmp_err6,
        client_ip6,
        0x4455,
        true
    ));
    assert_valid_checksums(&icmp_err6);
    let outer_parsed6 = parse_forward_packet(&icmp_err6).unwrap();
    let inner_bytes6 = outer_parsed6.icmp_error_inner(&icmp_err6).unwrap();
    assert_valid_checksums(inner_bytes6);
    assert_eq!(Icmpv6::new(&inner_bytes6[40..]).ident(), 0x4455);
}

#[test]
fn test_build_icmp_error_suppression_truncation_and_codes() {
    let src4 = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 2), 11111);
    let dst4 = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 80);

    // Large 1500-byte IPv4 packet must be truncated so total ICMPv4 datagram == 576 bytes
    let jumbo4 = build_ipv4_udp(src4, dst4, &[0x55u8; 1472], false, true);
    let ptb4 =
        build_icmp_error(&jumbo4, IcmpError::PacketTooBig, None, 1420, 16).expect("ICMPv4 PTB");
    assert_eq!(&ptb4[..16], &[0u8; 16], "headroom must be zero-filled");
    let body4 = &ptb4[16..];
    assert_eq!(body4.len(), IPV4_MINIMUM_PROCESSABLE_DATAGRAM_SIZE);
    assert_valid_checksums(body4);
    assert_eq!(Ipv4::new(body4).source_addr(), *dst4.ip());
    assert_eq!(Ipv4::new(body4).destination_addr(), *src4.ip());
    let icmp4 = Icmpv4::new(&body4[20..]);
    assert_eq!(icmp4.icmp_type(), Icmpv4Type::DST_UNREACHABLE);
    assert_eq!(icmp4.code(), Icmpv4Code::FRAGMENTATION_NEEDED);
    assert_eq!(icmp4.mtu(), 1420);

    // Suppression: broadcast destination, multicast destination, unspecified source, ICMP error
    let bcast = build_ipv4_udp(
        src4,
        SocketAddrV4::new(Ipv4Addr::BROADCAST, 9999),
        b"x",
        false,
        true,
    );
    assert!(build_icmp_error(&bcast, IcmpError::PortUnreachable, None, 0, 0).is_none());

    let mcast4 = build_ipv4_udp(
        src4,
        SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 1), 9999),
        b"x",
        false,
        true,
    );
    assert!(build_icmp_error(&mcast4, IcmpError::PacketTooBig, None, 1300, 0).is_none());

    assert!(
        build_icmp_error(body4, IcmpError::HopLimitExceeded, None, 0, 0).is_none(),
        "never elicit ICMP error from an ICMP error"
    );

    // IPv6: multicast destination suppresses PortUnreachable, but ALLOWS PacketTooBig per RFC 4443!
    let src6 = SocketAddrV6::new("2001:db8::1".parse().unwrap(), 1000, 0, 0);
    let mcast_dst6 = SocketAddrV6::new("ff02::1".parse().unwrap(), 2000, 0, 0);
    let mcast6 = build_ipv6_udp(src6, mcast_dst6, &[0xaa; 1400]);
    assert!(build_icmp_error(&mcast6, IcmpError::PortUnreachable, None, 0, 0).is_none());
    let ptb6 = build_icmp_error(
        &mcast6,
        IcmpError::PacketTooBig,
        Some(IpAddr::V6("2001:db8::fe".parse().unwrap())),
        1280,
        8,
    )
    .expect("RFC 4443 allows PacketTooBig for IPv6 multicast");
    let body6 = &ptb6[8..];
    assert_eq!(body6.len(), IPV6_MINIMUM_MTU);
    assert_valid_checksums(body6);
    let icmp6 = Icmpv6::new(&body6[40..]);
    assert_eq!(icmp6.icmp_type(), Icmpv6Type::PACKET_TOO_BIG);
    assert_eq!(icmp6.code(), Icmpv6Code::UNUSED);
    assert_eq!(icmp6.mtu(), 1280);
}

#[test]
fn test_build_reject_packet_tcp_rst_and_icmp_unreachables() {
    let src4 = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 2), 45678);
    let dst4 = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443);

    // 1. TCP SYN (no ACK) -> RST|ACK with seq=0, ack=orig_seq+1
    let syn = build_ipv4_tcp(src4, dst4, 1000, 0, TcpFlags::SYN, &[], &[], true);
    let rst_syn = build_reject_packet(&syn, 4).expect("reject TCP SYN");
    assert_valid_checksums(&rst_syn[4..]);
    let tcp_r1 = Tcp::new(&rst_syn[4 + 20..]);
    assert_eq!(tcp_r1.flags(), TcpFlags::RST | TcpFlags::ACK);
    assert_eq!(tcp_r1.sequence_number(), 0);
    assert_eq!(tcp_r1.ack_number(), 1001);
    assert_eq!(tcp_r1.source_port(), 443);
    assert_eq!(tcp_r1.destination_port(), 45678);

    // 2. TCP ACK+PSH -> RST (no ACK) with seq=orig_ack
    let ack_pkt = build_ipv4_tcp(
        src4,
        dst4,
        2000,
        7777,
        TcpFlags::ACK | TcpFlags::PSH,
        &[],
        b"abc",
        true,
    );
    let rst_ack = build_reject_packet(&ack_pkt, 0).expect("reject TCP ACK");
    assert_valid_checksums(&rst_ack);
    let tcp_r2 = Tcp::new(&rst_ack[20..]);
    assert_eq!(tcp_r2.flags(), TcpFlags::RST);
    assert_eq!(tcp_r2.sequence_number(), 7777);
    assert_eq!(tcp_r2.ack_number(), 0);

    // 3. Incoming TCP RST must NOT generate a RST
    assert!(build_reject_packet(&rst_ack, 0).is_none());

    // 4. IPv6 UDP -> ICMPv6 Port Unreachable
    let src6 = SocketAddrV6::new("2001:db8::2".parse().unwrap(), 50000, 0, 0);
    let dst6 = SocketAddrV6::new("2001:db8::9".parse().unwrap(), 9000, 0, 0);
    let udp6 = build_ipv6_udp(src6, dst6, b"hello");
    let rej_udp6 = build_reject_packet(&udp6, 0).expect("reject IPv6 UDP");
    assert_valid_checksums(&rej_udp6);
    assert_eq!(Ipv6::new(&rej_udp6).next_header(), 58);
    assert_eq!(
        Icmpv6::new(&rej_udp6[40..]).code(),
        Icmpv6Code::PORT_UNREACHABLE
    );
}

#[test]
fn test_gso_split_and_ip_fragmentation_checksums() {
    let src4 = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 2), 34567);
    let dst4 = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443);
    let payload = vec![0x42u8; 2500];
    let super_pkt = build_ipv4_tcp(
        src4,
        dst4,
        10_000,
        20_000,
        TcpFlags::ACK | TcpFlags::PSH | TcpFlags::FIN,
        &[],
        &payload,
        true,
    );

    let mut out_bufs = vec![vec![0u8; 1600]; 4];
    let mut sizes = vec![0usize; 4];
    let n = gso_split(
        &super_pkt,
        GsoOptions {
            gso_type: GsoType::TcpV4,
            hdr_len: 40,
            csum_start: 20,
            csum_offset: TCP_CHECKSUM_OFFSET as u16,
            gso_size: 1000,
            needs_csum: false,
        },
        0,
        &mut out_bufs,
        &mut sizes,
        8,
    )
    .expect("GSO split");
    assert_eq!(n, 3);
    assert_eq!(&sizes[..3], &[1040, 1040, 540]);

    for i in 0..n {
        let seg = &out_bufs[i][8..8 + sizes[i]];
        assert_valid_checksums(seg);
        let tcp = Tcp::new(&seg[20..]);
        assert_eq!(tcp.sequence_number(), 10_000 + (i as u32) * 1000);
        if i < n - 1 {
            // FIN and PSH cleared on non-last segments
            assert!(!tcp.flags().contains(TcpFlags::FIN));
            assert!(!tcp.flags().contains(TcpFlags::PSH));
        } else {
            assert!(tcp.flags().contains(TcpFlags::FIN));
            assert!(tcp.flags().contains(TcpFlags::PSH));
        }
    }

    // Verify IPv4 & IPv6 fragmentation headers
    let frags4 = fragment_ipv4_packet(&super_pkt, 1000, 4).expect("fragment IPv4");
    assert!(frags4.len() >= 3);
    for f in &frags4 {
        assert_valid_checksums(&f[4..]);
    }
    let super6 = build_ipv6_udp(
        SocketAddrV6::new("2001:db8::1".parse().unwrap(), 10, 0, 0),
        SocketAddrV6::new("2001:db8::2".parse().unwrap(), 20, 0, 0),
        &payload,
    );
    let frags6 = fragment_ipv6_packet(&super6, 1280, 777, 0).expect("fragment IPv6");
    assert!(frags6.len() >= 3);
    for f in &frags6 {
        assert_valid_checksums(f);
    }
}
