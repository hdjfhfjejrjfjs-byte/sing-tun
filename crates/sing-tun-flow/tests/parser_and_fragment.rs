mod common;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use sing_tun_flow::{
    build_icmp_error, fragment_ipv4_packet, fragment_ipv6_packet, ip_transport_protocol,
    parse_embedded, parse_forward_packet, parse_fragment, parse_fragment_packet, FragmentInfo,
    FragmentKey, FragmentTable, IcmpError, FRAGMENT_SWEEP_INTERVAL, FRAGMENT_TABLE_CAPACITY,
    FRAGMENT_TIMEOUT,
};
use sing_tun_proto::header::{
    Icmpv4Type, Icmpv6Type, TcpFlags, DESTINATION_OPTIONS, FRAGMENT, HOP_BY_HOP,
    ICMPV4_PROTOCOL_NUMBER, ICMPV6_PROTOCOL_NUMBER, IPV6_MINIMUM_SIZE, ROUTING,
    TCP_PROTOCOL_NUMBER, UDP_PROTOCOL_NUMBER,
};

use common::{
    build_ipv4_icmp_echo, build_ipv4_tcp, build_ipv4_udp, build_ipv6_icmp_echo, build_ipv6_tcp,
    build_ipv6_udp,
};

#[test]
fn test_parse_forward_ipv4_and_ipv6_protocols() {
    let src4 = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 2), 54321);
    let dst4 = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443);

    let tcp4 = build_ipv4_tcp(
        src4,
        dst4,
        100,
        0,
        TcpFlags::SYN,
        &[2, 4, 5, 0xb4],
        &[],
        true,
    );
    let p_tcp4 = parse_forward_packet(&tcp4).expect("valid IPv4 TCP SYN");
    assert_eq!(p_tcp4.ip_version, 4);
    assert_eq!(p_tcp4.protocol, TCP_PROTOCOL_NUMBER);
    assert_eq!(p_tcp4.source, SocketAddr::V4(src4));
    assert_eq!(p_tcp4.destination, SocketAddr::V4(dst4));
    assert!(p_tcp4.has_flow);
    assert!(!p_tcp4.fragment);
    assert!(p_tcp4.is_tcp_syn());
    assert!(!p_tcp4.is_icmp_error());
    assert_eq!(p_tcp4.flow_key().reversed().source, SocketAddr::V4(dst4));

    let udp4 = build_ipv4_udp(src4, dst4, b"hello", false, true);
    let p_udp4 = parse_forward_packet(&udp4).expect("valid IPv4 UDP");
    assert_eq!(p_udp4.protocol, UDP_PROTOCOL_NUMBER);
    assert!(p_udp4.has_flow);
    assert_eq!(p_udp4.source.port(), 54321);
    assert_eq!(p_udp4.destination.port(), 443);

    let echo4 = build_ipv4_icmp_echo(*src4.ip(), *dst4.ip(), Icmpv4Type::ECHO, 0x7788, 1, b"ping");
    let p_echo4 = parse_forward_packet(&echo4).expect("valid IPv4 ICMP Echo");
    assert_eq!(p_echo4.protocol, ICMPV4_PROTOCOL_NUMBER);
    assert!(p_echo4.has_flow);
    assert!(!p_echo4.is_icmp_error());
    assert_eq!(p_echo4.source.port(), 0x7788);
    assert_eq!(p_echo4.destination.port(), 0x7788);

    // IPv6 tests
    let src6 = SocketAddrV6::new("2001:db8::2".parse().unwrap(), 51000, 0, 0);
    let dst6 = SocketAddrV6::new("2001:4860:4860::8888".parse().unwrap(), 853, 0, 0);

    let tcp6 = build_ipv6_tcp(
        src6,
        dst6,
        999,
        100,
        TcpFlags::ACK | TcpFlags::PSH,
        &[],
        b"tls",
    );
    let p_tcp6 = parse_forward_packet(&tcp6).expect("valid IPv6 TCP");
    assert_eq!(p_tcp6.ip_version, 6);
    assert_eq!(p_tcp6.protocol, TCP_PROTOCOL_NUMBER);
    assert!(p_tcp6.has_flow);
    assert!(!p_tcp6.is_tcp_syn());

    let echo6 = build_ipv6_icmp_echo(
        *src6.ip(),
        *dst6.ip(),
        Icmpv6Type::ECHO_REQUEST,
        0x99aa,
        2,
        b"ping6",
    );
    let p_echo6 = parse_forward_packet(&echo6).expect("valid IPv6 ICMPv6 Echo");
    assert_eq!(p_echo6.protocol, ICMPV6_PROTOCOL_NUMBER);
    assert!(p_echo6.has_flow);
    assert!(!p_echo6.is_icmp_error());
    assert_eq!(p_echo6.source.port(), 0x99aa);
    assert_eq!(p_echo6.destination.port(), 0x99aa);

    // Reject IPv6 packets with Hop-by-Hop / Routing / Destination Options in `parse_forward_packet`
    for ext in [HOP_BY_HOP, ROUTING, DESTINATION_OPTIONS] {
        let mut ext_pkt = build_ipv6_udp(src6, dst6, b"x");
        ext_pkt[6] = ext;
        assert!(parse_forward_packet(&ext_pkt).is_none());
    }
}

#[test]
fn test_parse_fragments_and_ip_transport_protocol() {
    let src4 = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 12345);
    let dst4 = SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53);
    let big_udp4 = build_ipv4_udp(src4, dst4, &[0xabu8; 2000], false, false);

    let frags4 = fragment_ipv4_packet(&big_udp4, 600, 0).expect("fragment IPv4");
    assert!(frags4.len() >= 4);
    for (idx, frag) in frags4.iter().enumerate() {
        let (parsed, info) = parse_fragment_packet(frag).expect("valid IPv4 fragment");
        assert!(parsed.fragment);
        assert!(!parsed.has_flow);
        assert_eq!(info.protocol, UDP_PROTOCOL_NUMBER);
        assert_eq!(info.id, 0x4321);
        assert_eq!(info.more, idx + 1 < frags4.len());
        if idx == 0 {
            assert_eq!(info.offset, 0);
        } else {
            assert!(info.offset > 0);
        }
        assert_eq!(ip_transport_protocol(frag), Some(UDP_PROTOCOL_NUMBER));
    }

    // IPv6 fragments + extension header walking in `ip_transport_protocol`
    let src6 = SocketAddrV6::new("2001:db8::10".parse().unwrap(), 33333, 0, 0);
    let dst6 = SocketAddrV6::new("2001:db8::20".parse().unwrap(), 44444, 0, 0);
    let big_udp6 = build_ipv6_udp(src6, dst6, &[0xcdu8; 2500]);

    let frags6 = fragment_ipv6_packet(&big_udp6, 1280, 0xdead_beef, 0).expect("fragment IPv6");
    assert!(frags6.len() >= 3);
    for (idx, frag) in frags6.iter().enumerate() {
        let parsed = parse_forward_packet(frag).expect("parse forward v6 frag");
        assert!(parsed.fragment);
        assert_eq!(parsed.protocol, FRAGMENT);
        let info = parse_fragment(frag, &parsed).expect("parse v6 fragment info");
        assert_eq!(info.protocol, UDP_PROTOCOL_NUMBER);
        assert_eq!(info.id, 0xdead_beef);
        assert_eq!(info.more, idx + 1 < frags6.len());
        assert_eq!(ip_transport_protocol(frag), Some(UDP_PROTOCOL_NUMBER));
    }

    // IPv6 packet with Hop-by-Hop (8B) -> Destination Options (8B) -> non-first Fragment -> TCP:
    let mut chained = vec![0u8; IPV6_MINIMUM_SIZE + 8 + 8 + 8 + 16];
    chained[0] = 0x60;
    let plen = (8 + 8 + 8 + 16) as u16;
    chained[4..6].copy_from_slice(&plen.to_be_bytes());
    chained[6] = HOP_BY_HOP;
    chained[7] = 64;
    // Hop-by-Hop at 40..48: next=DESTINATION_OPTIONS, hdr_ext_len=0 (8 bytes)
    chained[40] = DESTINATION_OPTIONS;
    chained[41] = 0;
    // Destination Options at 48..56: next=FRAGMENT, hdr_ext_len=0 (8 bytes)
    chained[48] = FRAGMENT;
    chained[49] = 0;
    // Fragment header at 56..64: next=TCP, offset=185 units (non-zero), M=0
    chained[56] = TCP_PROTOCOL_NUMBER;
    chained[58..60].copy_from_slice(&(185u16 << 3).to_be_bytes());
    assert_eq!(ip_transport_protocol(&chained), Some(TCP_PROTOCOL_NUMBER));

    // Non-first IPv6 fragment whose next-header is another extension header must return None
    chained[56] = ROUTING;
    assert_eq!(ip_transport_protocol(&chained), None);
}

#[test]
fn test_parse_embedded_icmp_v4_and_v6_with_extension_headers() {
    let src4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 40000);
    let dst4 = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 20), 8080);
    let orig_tcp4 = build_ipv4_tcp(src4, dst4, 1, 2, TcpFlags::ACK, &[], &[0u8; 900], true);

    let icmp_err4 =
        build_icmp_error(&orig_tcp4, IcmpError::PacketTooBig, None, 1400, 0).expect("icmpv4 err");
    let outer4 = parse_forward_packet(&icmp_err4).expect("parse outer icmpv4");
    assert!(outer4.is_icmp_error());
    let inner4 = outer4
        .icmp_error_inner(&icmp_err4)
        .expect("icmpv4 inner slice");
    let emb4 = parse_embedded(inner4).expect("parse truncated inner IPv4+TCP");
    assert_eq!(emb4.ip_version, 4);
    assert_eq!(emb4.protocol, TCP_PROTOCOL_NUMBER);
    assert_eq!(emb4.source, SocketAddr::V4(src4));
    assert_eq!(emb4.destination, SocketAddr::V4(dst4));

    // Inner IPv6 with Routing Extension Header (8B) + truncated 4-byte UDP ports inside ICMPv6 error
    let src6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let dst6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
    let mut inner6 = vec![0u8; IPV6_MINIMUM_SIZE + 8 + 4];
    inner6[0] = 0x60;
    inner6[4..6].copy_from_slice(&1400u16.to_be_bytes()); // Original un-truncated payload_length!
    inner6[6] = ROUTING;
    inner6[7] = 64;
    inner6[8..24].copy_from_slice(&src6.octets());
    inner6[24..40].copy_from_slice(&dst6.octets());
    // Routing ext hdr (8 bytes) -> UDP
    inner6[40] = UDP_PROTOCOL_NUMBER;
    inner6[41] = 0;
    // First 4 bytes of UDP: src_port=5353, dst_port=1053
    inner6[48..50].copy_from_slice(&5353u16.to_be_bytes());
    inner6[50..52].copy_from_slice(&1053u16.to_be_bytes());

    let emb6 = parse_embedded(&inner6).expect("parse embedded IPv6 with ext hdr");
    assert_eq!(emb6.ip_version, 6);
    assert_eq!(emb6.protocol, UDP_PROTOCOL_NUMBER);
    assert_eq!(emb6.source, SocketAddr::new(IpAddr::V6(src6), 5353));
    assert_eq!(emb6.destination, SocketAddr::new(IpAddr::V6(dst6), 1053));
}

#[test]
fn test_fragment_table_out_of_order_completion_timeout_and_capacity() {
    let table: FragmentTable<u32> = FragmentTable::new();
    let key = FragmentKey::new(
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        UDP_PROTOCOL_NUMBER,
        99,
    );

    // Fragment 0: 1000 bytes at offset 0 (more = true)
    table.insert(key, 42, None, 1000, 1_000);
    assert_eq!(table.len(), 1);

    // Out-of-order Fragment 2 arrives BEFORE Fragment 1: offset=2000, len=400, more=false -> total=2400, received=1400
    let frag2 = FragmentInfo {
        protocol: UDP_PROTOCOL_NUMBER,
        id: 99,
        offset: 2000,
        more: false,
        payload: &[0u8; 400],
        payload_offset: 20,
    };
    let e2 = table.lookup(&key, &frag2, 2_000).expect("frag2 matched");
    assert_eq!(e2.flow, 42);
    assert_eq!(e2.total, 2400);
    assert_eq!(e2.received, 1400);
    assert_eq!(table.len(), 1, "not yet complete because frag1 is missing");

    // Fragment 1 arrives: offset=1000, len=1000, more=true -> received=2400 == total=2400 -> auto-evicted!
    let frag1 = FragmentInfo {
        protocol: UDP_PROTOCOL_NUMBER,
        id: 99,
        offset: 1000,
        more: true,
        payload: &[0u8; 1000],
        payload_offset: 20,
    };
    let e1 = table.lookup(&key, &frag1, 3_000).expect("frag1 matched");
    assert_eq!(e1.flow, 42);
    assert_eq!(table.len(), 0, "auto-evicted upon byte completion");

    // Timeout test (30s)
    let timeout_ns = FRAGMENT_TIMEOUT.as_nanos() as i64;
    table.insert(key, 77, None, 500, 10_000);
    assert!(table
        .lookup(&key, &frag2, 10_000 + timeout_ns + 1)
        .is_none());
    assert!(table.is_empty());

    // Capacity & sweep throttling (4096 entries)
    let base_now = 1_000_000_000i64;
    for i in 0..FRAGMENT_TABLE_CAPACITY {
        let k = FragmentKey::new(
            IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)),
            IpAddr::V4(Ipv4Addr::new(3, 3, 3, 3)),
            UDP_PROTOCOL_NUMBER,
            i as u32,
        );
        table.insert(k, i as u32, None, 8, base_now);
    }
    assert_eq!(table.len(), FRAGMENT_TABLE_CAPACITY);

    // Extra insert before timeout / sweep interval is ignored
    let extra_key = FragmentKey::new(
        IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        UDP_PROTOCOL_NUMBER,
        999_999,
    );
    table.insert(extra_key, 1, None, 8, base_now + 100);
    assert!(table.lookup(&extra_key, &frag2, base_now + 100).is_none());

    // Advance past 30s timeout + 1s sweep interval: sweep reclaims expired entries and inserts extra_key!
    let after_expiry = base_now + timeout_ns + (FRAGMENT_SWEEP_INTERVAL.as_nanos() as i64) + 1;
    table.insert(extra_key, 888, None, 500, after_expiry);
    assert_eq!(table.len(), 1);
    let hit = table
        .lookup(&extra_key, &frag2, after_expiry + 1)
        .expect("inserted after sweep");
    assert_eq!(hit.flow, 888);
}
