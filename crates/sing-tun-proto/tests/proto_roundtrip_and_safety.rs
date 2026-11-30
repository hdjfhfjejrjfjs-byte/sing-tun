use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use rand::{Rng, RngCore, SeedableRng};

use sing_tun_proto::checksum::{
    self, checksum_delta_address, checksum_delta_u16, pseudo_header_checksum, update_checksum,
};
use sing_tun_proto::header::ndp::{
    self, MtuOption, NdpOption, NdpOptionError, NeighborAdvert, NeighborAdvertMut, NeighborSolicit,
    NeighborSolicitMut, PrefixInformation, RecursiveDnsServer, RoutePreference, RouterAdvert,
    RouterAdvertMut, RouterSolicit, RouterSolicitMut, SourceLinkLayerAddress,
    TargetLinkLayerAddress,
};
use sing_tun_proto::header::{
    add_tcp_option_padding, encode_mss_option, encode_nop, encode_sack_blocks,
    encode_sack_permitted_option, encode_ts_option, encode_ws_option,
    ethernet_address_from_multicast_ipv4_address, ethernet_address_from_multicast_ipv6_address,
    icmpv4_checksum, icmpv6_checksum, ip_version, is_multicast_ethernet_address,
    is_valid_unicast_ethernet_address, parse_syn_options, parse_tcp_options,
    skip_ipv6_extension_headers, udp_valid, Ethernet, EthernetFields, EthernetMut, Icmpv4,
    Icmpv4Code, Icmpv4Mut, Icmpv4Type, Icmpv6, Icmpv6Code, Icmpv6Mut, Icmpv6Type, Ipv4, Ipv4Fields,
    Ipv4Mut, Ipv6, Ipv6Fields, Ipv6Fragment, Ipv6FragmentMut, Ipv6Mut, SackBlock, Tcp, TcpFields,
    TcpFlags, TcpMut, Udp, UdpFields, UdpMut, DESTINATION_OPTIONS, ETHERNET_MINIMUM_SIZE, FRAGMENT,
    HOP_BY_HOP, ICMPV4_MINIMUM_SIZE, ICMPV4_PROTOCOL_NUMBER, ICMPV6_MINIMUM_SIZE,
    ICMPV6_PROTOCOL_NUMBER, IPV4_FLAG_DONT_FRAGMENT, IPV4_FLAG_MORE_FRAGMENTS, IPV4_MINIMUM_SIZE,
    IPV4_PROTOCOL_NUMBER, IPV4_VERSION, IPV6_FRAGMENT_HEADER_SIZE, IPV6_MINIMUM_SIZE,
    IPV6_PROTOCOL_NUMBER, IPV6_VERSION, NO_NEXT_HEADER, ROUTING, TCP_MAXIMUM_MSS, TCP_MINIMUM_SIZE,
    TCP_PROTOCOL_NUMBER, UDP_MINIMUM_SIZE, UDP_PROTOCOL_NUMBER,
};
use sing_tun_proto::seqnum::{self, Size, Value};
use sing_tun_proto::tcpip::{Address, LinkAddress};

#[test]
fn ipv4_encode_decode_checksum_and_incremental_updates() {
    assert_eq!(ICMPV4_PROTOCOL_NUMBER, 1);
    let payload = b"hello ipv4 world";
    let total_len = (IPV4_MINIMUM_SIZE + payload.len()) as u16;
    let mut buf = vec![0u8; total_len as usize];

    let src = Ipv4Addr::new(10, 1, 2, 3);
    let dst = Ipv4Addr::new(93, 184, 216, 34);
    {
        let mut ip = Ipv4Mut::new(&mut buf[..]);
        ip.encode(&Ipv4Fields {
            tos: 0x28,
            total_length: total_len,
            id: 0xbeef,
            flags: IPV4_FLAG_DONT_FRAGMENT | IPV4_FLAG_MORE_FRAGMENTS,
            fragment_offset: 160, // in bytes (20 * 8)
            ttl: 64,
            protocol: UDP_PROTOCOL_NUMBER,
            checksum: 0,
            src_addr: src,
            dst_addr: dst,
        });
        let wire_csum = !ip.calculate_checksum();
        ip.set_checksum(wire_csum);
        ip.payload_mut().copy_from_slice(payload);
    }

    assert_eq!(ip_version(&buf), IPV4_VERSION);
    let ip = Ipv4::new(&buf[..]);
    assert!(ip.is_valid(buf.len()));
    assert!(ip.is_checksum_valid());
    assert_eq!(ip.header_length(), 20);
    assert_eq!(ip.total_length(), total_len);
    assert_eq!(ip.tos(), 0x28);
    assert_eq!(ip.id(), 0xbeef);
    assert!(ip.more());
    assert!(ip.dont_fragment());
    assert_eq!(ip.fragment_offset(), 160);
    assert_eq!(ip.ttl(), 64);
    assert_eq!(ip.protocol(), UDP_PROTOCOL_NUMBER);
    assert_eq!(ip.transport_protocol(), UDP_PROTOCOL_NUMBER);
    assert_eq!(ip.source_addr(), src);
    assert_eq!(ip.destination_addr(), dst);
    assert_eq!(ip.source_address_slice(), &[10, 1, 2, 3]);
    assert_eq!(ip.destination_address_slice(), &[93, 184, 216, 34]);
    assert_eq!(ip.payload(), payload);

    // Incremental NAT address rewrites & TTL decrement must match full checksum recomputation!
    let mut ip_mut = Ipv4Mut::new(&mut buf[..]);
    let new_src = Ipv4Addr::new(100, 64, 0, 9);
    let new_dst = Ipv4Addr::new(1, 1, 1, 1);
    ip_mut.set_source_address_with_checksum_update(new_src);
    assert!(ip_mut.is_checksum_valid());
    ip_mut.set_destination_address_with_checksum_update(new_dst);
    assert!(ip_mut.is_checksum_valid());
    ip_mut.decrease_ttl_with_checksum_update();
    assert_eq!(ip_mut.ttl(), 63);
    assert!(ip_mut.is_checksum_valid());
    assert_eq!(ip_mut.checksum(), !ip_mut.calculate_checksum());
}

#[test]
fn ipv6_fragment_and_extension_header_skip() {
    let src: Ipv6Addr = "2001:db8:1::10".parse().unwrap();
    let dst: Ipv6Addr = "2001:db8:2::20".parse().unwrap();

    // Hop-by-Hop (8 bytes) + Routing (16 bytes) + Fragment (8 bytes) + 12-byte payload
    let ext_and_payload_len = 8 + 16 + IPV6_FRAGMENT_HEADER_SIZE + 12;
    let mut pkt = vec![0u8; IPV6_MINIMUM_SIZE + ext_and_payload_len];

    {
        let mut ip6 = Ipv6Mut::new(&mut pkt[..]);
        ip6.encode(&Ipv6Fields {
            traffic_class: 0x88,
            flow_label: 0xabcde,
            payload_length: ext_and_payload_len as u16,
            transport_protocol: HOP_BY_HOP,
            hop_limit: 55,
            src_addr: src,
            dst_addr: dst,
        });
        let p = ip6.payload_mut();
        // Hop-by-Hop: next = ROUTING (43), hdr_ext_len = 0 -> (0+1)*8 = 8 bytes
        p[0] = ROUTING;
        p[1] = 0;
        // Routing: next = FRAGMENT (44), hdr_ext_len = 1 -> (1+1)*8 = 16 bytes
        p[8] = FRAGMENT;
        p[9] = 1;
        // Fragment header at p[24..32]: next = TCP, offset = 184 bytes (23 * 8 units), M = true, id = 0x12345678
        let mut frag = Ipv6FragmentMut::new(&mut p[24..]);
        frag.encode(TCP_PROTOCOL_NUMBER, 23, true, 0x1234_5678);
        frag.payload_mut().copy_from_slice(b"twelve_bytes");
    }

    assert_eq!(ip_version(&pkt), IPV6_VERSION);
    let ip6 = Ipv6::new(&pkt[..]);
    assert!(ip6.is_valid(pkt.len()));
    assert_eq!(ip6.traffic_class_and_flow_label(), (0x88, 0xabcde));
    assert_eq!(ip6.next_header(), HOP_BY_HOP);
    assert_eq!(ip6.hop_limit(), 55);
    assert_eq!(ip6.source_addr(), src);
    assert_eq!(ip6.destination_addr(), dst);

    let (next_proto, skipped, is_frag, transport_present) =
        skip_ipv6_extension_headers(ip6.next_header(), ip6.payload());
    assert_eq!(next_proto, FRAGMENT);
    assert_eq!(skipped, 24);
    assert!(is_frag);
    assert!(!transport_present);

    let frag = Ipv6Fragment::new(&ip6.payload()[skipped..]);
    assert!(frag.is_valid());
    assert_eq!(frag.next_header(), TCP_PROTOCOL_NUMBER);
    assert_eq!(frag.fragment_offset(), 23); // 8-octet units!
    assert_eq!(frag.fragment_offset_bytes(), 184);
    assert!(frag.more());
    assert!(!frag.is_atomic());
    assert_eq!(frag.id(), 0x1234_5678);
    assert_eq!(frag.payload(), b"twelve_bytes");

    // Destination options -> UDP (non-fragmented)
    let mut ext_udp = [0u8; 8 + 8];
    ext_udp[0] = UDP_PROTOCOL_NUMBER;
    ext_udp[1] = 0; // 8 bytes
    assert_eq!(
        skip_ipv6_extension_headers(DESTINATION_OPTIONS, &ext_udp),
        (UDP_PROTOCOL_NUMBER, 8, false, true)
    );

    // No Next Header
    assert_eq!(
        skip_ipv6_extension_headers(NO_NEXT_HEADER, &[]),
        (NO_NEXT_HEADER, 0, false, false)
    );
}

#[test]
fn tcp_syn_sack_ts_options_and_incremental_checksum() {
    assert_eq!(TCP_MAXIMUM_MSS, 0xffff - 40);

    // Encode SYN-ACK with MSS + SACK Permitted + TS + NOP + WS
    let mut opt_buf = [0u8; 40];
    let mut off = 0;
    off += encode_mss_option(1460, &mut opt_buf[off..]);
    off += encode_sack_permitted_option(&mut opt_buf[off..]);
    off += encode_ts_option(0x1122_3344, 0x5566_7788, &mut opt_buf[off..]);
    off += encode_nop(&mut opt_buf[off..]);
    off += encode_ws_option(7, &mut opt_buf[off..]);
    off += add_tcp_option_padding(&mut opt_buf, off);
    assert_eq!(off & 3, 0);

    let syn_opts = parse_syn_options(&opt_buf[..off], true);
    assert_eq!(syn_opts.mss, 1460);
    assert_eq!(syn_opts.ws, 7);
    assert!(syn_opts.ts);
    assert_eq!(syn_opts.ts_val, 0x1122_3344);
    assert_eq!(syn_opts.ts_ecr, 0x5566_7788);
    assert!(syn_opts.sack_permitted);

    // Encode ACK options with TS + 3 SACK blocks
    let blocks = [
        SackBlock::new(Value(1000), Value(2000)),
        SackBlock::new(Value(3000), Value(4500)),
        SackBlock::new(Value(0xffff_fff0), Value(0x0000_0020)),
    ];
    let mut ack_opt_buf = [0u8; 40];
    let mut aoff = 0;
    aoff += encode_nop(&mut ack_opt_buf[aoff..]);
    aoff += encode_nop(&mut ack_opt_buf[aoff..]);
    aoff += encode_ts_option(999, 888, &mut ack_opt_buf[aoff..]);
    aoff += encode_nop(&mut ack_opt_buf[aoff..]);
    aoff += encode_nop(&mut ack_opt_buf[aoff..]);
    aoff += encode_sack_blocks(&blocks, &mut ack_opt_buf[aoff..]);
    assert_eq!(aoff, 40);

    let hdr_len = TCP_MINIMUM_SIZE + aoff;
    let payload = b"tcp segment payload data!";
    let mut seg = vec![0u8; hdr_len + payload.len()];
    let src4 = Ipv4Addr::new(192, 0, 2, 10);
    let dst4 = Ipv4Addr::new(198, 51, 100, 20);

    {
        let mut tcp = TcpMut::new(&mut seg[..]);
        tcp.encode(&TcpFields {
            src_port: 54321,
            dst_port: 443,
            seq_num: 0x0102_0304,
            ack_num: 0x0506_0708,
            data_offset: hdr_len as u8,
            flags: TcpFlags::ACK | TcpFlags::PSH,
            window_size: 65535,
            checksum: 0,
            urgent_pointer: 0,
        });
        tcp.options_mut().copy_from_slice(&ack_opt_buf[..aoff]);
        tcp.payload_mut().copy_from_slice(payload);

        let pseudo = pseudo_header_checksum(
            TCP_PROTOCOL_NUMBER,
            &src4.octets(),
            &dst4.octets(),
            tcp.as_bytes().len() as u16,
        );
        let payload_csum = checksum::checksum(tcp.payload(), 0);
        let csum = !tcp.calculate_checksum(checksum::combine(pseudo, payload_csum));
        tcp.set_checksum(csum);
    }

    let tcp = Tcp::new(&seg[..]);
    assert!(tcp.is_valid());
    assert_eq!(tcp.source_port(), 54321);
    assert_eq!(tcp.destination_port(), 443);
    assert_eq!(tcp.data_offset(), hdr_len as u8);
    assert_eq!(tcp.flags(), TcpFlags::ACK | TcpFlags::PSH);
    let parsed_opts = tcp.parsed_options();
    assert!(parsed_opts.ts);
    assert_eq!(parsed_opts.ts_val, 999);
    assert_eq!(parsed_opts.ts_ecr, 888);
    assert_eq!(parsed_opts.sack_blocks, blocks);
    assert!(tcp.is_checksum_valid(
        src4,
        dst4,
        checksum::checksum(payload, 0),
        payload.len() as u16
    ));

    // Incremental port & pseudo-header address rewrite equivalence
    let new_src4 = Ipv4Addr::new(203, 0, 113, 77);
    let new_dst4 = Ipv4Addr::new(8, 8, 4, 4);
    let mut tcp_mut = TcpMut::new(&mut seg[..]);
    tcp_mut.set_source_port_with_checksum_update(12345);
    tcp_mut.set_destination_port_with_checksum_update(8443);
    tcp_mut.update_checksum_pseudo_header_address(src4, new_src4, true);
    tcp_mut.update_checksum_pseudo_header_address(dst4, new_dst4, true);

    assert!(tcp_mut.is_checksum_valid(
        new_src4,
        new_dst4,
        checksum::checksum(payload, 0),
        payload.len() as u16
    ));
    assert_eq!(
        tcp_mut.checksum(),
        tcp_mut.compute_wire_checksum(&new_src4.octets(), &new_dst4.octets())
    );
}

#[test]
fn udp_encode_decode_and_incremental_checksum() {
    let payload = b"dns query payload";
    let udp_len = (UDP_MINIMUM_SIZE + payload.len()) as u16;
    let mut buf = vec![0u8; udp_len as usize];
    let src6: Ipv6Addr = "fe80::1".parse().unwrap();
    let dst6: Ipv6Addr = "fe80::2".parse().unwrap();

    {
        let mut udp = UdpMut::new(&mut buf[..]);
        udp.encode(&UdpFields {
            src_port: 53000,
            dst_port: 53,
            length: udp_len,
            checksum: 0,
        });
        udp.payload_mut().copy_from_slice(payload);
        let csum = udp.compute_wire_checksum(&src6.octets(), &dst6.octets());
        udp.set_checksum(csum);
    }

    let udp = Udp::new(&buf[..]);
    assert_eq!(udp.source_port(), 53000);
    assert_eq!(udp.destination_port(), 53);
    assert_eq!(udp.length(), udp_len);
    assert_eq!(udp.payload(), payload);
    assert_eq!(
        udp_valid(
            &udp,
            || checksum::checksum(payload, 0),
            payload.len() as u16,
            IPV6_PROTOCOL_NUMBER,
            src6,
            dst6,
            false
        ),
        (true, true)
    );

    // Rewrite via delta helpers AND via UdpMut methods, compare against full recompute!
    let mut buf_delta = buf.clone();
    let new_src6: Ipv6Addr = "2001:4860:4860::8888".parse().unwrap();
    let delta = checksum_delta_address(&src6.octets(), &new_src6.octets())
        + checksum_delta_u16(53000, 60000)
        + checksum_delta_u16(53, 5353);
    {
        let mut u = UdpMut::new(&mut buf_delta[..]);
        u.set_source_port(60000);
        u.set_destination_port(5353);
        let mut updated = update_checksum(u.checksum(), delta);
        if updated == 0 {
            updated = 0xffff;
        }
        u.set_checksum(updated);
    }

    let mut udp_mut = UdpMut::new(&mut buf[..]);
    udp_mut.update_checksum_pseudo_header_address(src6, new_src6, true);
    udp_mut.set_source_port_with_checksum_update(60000);
    udp_mut.set_destination_port_with_checksum_update(5353);

    assert!(udp_mut.is_checksum_valid(new_src6, dst6, checksum::checksum(payload, 0)));
    assert_eq!(udp_mut.checksum(), Udp::new(&buf_delta[..]).checksum());
}

#[test]
fn icmpv4_and_icmpv6_wire_checksums_and_ident_updates() {
    // ICMPv4 Echo Request
    let mut icmp4_buf = vec![0u8; ICMPV4_MINIMUM_SIZE + 10];
    {
        let mut icmp4 = Icmpv4Mut::new(&mut icmp4_buf[..]);
        icmp4.set_type(Icmpv4Type::ECHO);
        icmp4.set_code(Icmpv4Code::UNUSED);
        icmp4.set_ident(0x1111);
        icmp4.set_sequence(7);
        icmp4.payload_mut().copy_from_slice(b"0123456789");
        // icmpv4_checksum returns INVERTED wire checksum!
        let csum = icmpv4_checksum(&icmp4, 0);
        icmp4.set_checksum(csum);
    }
    assert_eq!(checksum::checksum(&icmp4_buf, 0), 0xffff);

    {
        let mut icmp4 = Icmpv4Mut::new(&mut icmp4_buf[..]);
        assert!(!icmp4.icmp_type().is_error_type());
        assert!(Icmpv4Type::DST_UNREACHABLE.is_error_type());
        icmp4.set_ident_with_checksum_update(0x9999);
        assert_eq!(icmp4.ident(), 0x9999);
    }
    assert_eq!(checksum::checksum(&icmp4_buf, 0), 0xffff);
    assert_eq!(
        Icmpv4::new(&icmp4_buf[..]).checksum(),
        icmpv4_checksum(&icmp4_buf, 0)
    );

    // ICMPv6 Packet Too Big + Echo Request
    let src6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst6: Ipv6Addr = "2001:db8::2".parse().unwrap();
    assert!(Icmpv6Type::PACKET_TOO_BIG.is_error_type());
    assert!(Icmpv6Type::DST_UNREACHABLE.is_error_type());
    assert!(!Icmpv6Type::ECHO_REQUEST.is_error_type());
    assert!(!Icmpv6Type::NEIGHBOR_SOLICIT.is_error_type());

    let mut icmp6_buf = vec![0u8; ICMPV6_MINIMUM_SIZE + 16];
    {
        let mut icmp6 = Icmpv6Mut::new(&mut icmp6_buf[..]);
        icmp6.set_type(Icmpv6Type::ECHO_REQUEST);
        icmp6.set_code(Icmpv6Code::UNUSED);
        icmp6.set_ident(0x2222);
        icmp6.set_sequence(42);
        icmp6.payload_mut().copy_from_slice(b"sixteen_byte_pld");
        let csum = icmpv6_checksum(&icmp6, &src6.octets(), &dst6.octets(), 0, 0);
        icmp6.set_checksum(csum);
    }
    let pseudo = pseudo_header_checksum(
        ICMPV6_PROTOCOL_NUMBER,
        &src6.octets(),
        &dst6.octets(),
        icmp6_buf.len() as u16,
    );
    assert_eq!(checksum::checksum(&icmp6_buf, pseudo), 0xffff);

    // Update pseudo-header address + ident incrementally
    let new_src6: Ipv6Addr = "2001:db8::99".parse().unwrap();
    {
        let mut icmp6 = Icmpv6Mut::new(&mut icmp6_buf[..]);
        icmp6.update_checksum_pseudo_header_address(src6, new_src6);
        icmp6.set_ident_with_checksum_update(0x7777);
    }
    let expected_wire = icmpv6_checksum(&icmp6_buf, &new_src6.octets(), &dst6.octets(), 0, 0);
    assert_eq!(Icmpv6::new(&icmp6_buf[..]).checksum(), expected_wire);
}

#[test]
fn ndp_messages_and_options_roundtrip() {
    let mac = LinkAddress::parse("02:42:ac:11:00:02").unwrap();
    let prefix_v6: Ipv6Addr = "2001:db8:abcd::".parse().unwrap();
    let dns1: Ipv6Addr = "2001:4860:4860::8888".parse().unwrap();
    let dns2: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();

    let pi_body = PrefixInformation::encode_body(64, true, true, 86400, 14400, prefix_v6);
    let rdnss_body = RecursiveDnsServer::encode_body(3600, &[dns1, dns2]);

    let opts_to_encode = [
        NdpOption::SourceLinkLayerAddress(SourceLinkLayerAddress::new(&mac.0)),
        NdpOption::Mtu(MtuOption::new(1420)),
        NdpOption::PrefixInformation(PrefixInformation::new(&pi_body)),
        NdpOption::RecursiveDnsServer(RecursiveDnsServer::new(&rdnss_body)),
    ];

    let mut ra_buf = [0u8; ndp::NDP_RA_MINIMUM_SIZE + 8 + 8 + 32 + 40];
    {
        let mut ra = RouterAdvertMut::new(&mut ra_buf[..]);
        ra.set_curr_hop_limit(64);
        ra.set_flags(false, true, RoutePreference::High);
        ra.set_router_lifetime_secs(1800);
        ra.set_reachable_time_ms(30_000);
        ra.set_retrans_timer_ms(1_000);
        let written = ndp::serialize_options(&opts_to_encode, ra.options_mut());
        assert_eq!(written, 8 + 8 + 32 + 40);
    }

    let ra = RouterAdvert::new(&ra_buf[..]);
    assert!(ra.is_valid());
    assert_eq!(ra.curr_hop_limit(), 64);
    assert!(!ra.managed_addr_conf_flag());
    assert!(ra.other_conf_flag());
    assert_eq!(ra.default_router_preference(), RoutePreference::High);
    assert_eq!(ra.router_lifetime(), Duration::from_secs(1800));
    assert_eq!(ra.reachable_time(), Duration::from_millis(30_000));
    assert_eq!(ra.retrans_timer(), Duration::from_millis(1_000));

    let decoded: Vec<NdpOption<'_>> = ra
        .options()
        .iter_checked(true)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(decoded.len(), 4);

    match decoded[0] {
        NdpOption::SourceLinkLayerAddress(slla) => assert_eq!(slla.ethernet_address(), Some(mac)),
        other => panic!("unexpected opt 0: {other:?}"),
    }
    match decoded[1] {
        NdpOption::Mtu(m) => assert_eq!(m.mtu(), 1420),
        other => panic!("unexpected opt 1: {other:?}"),
    }
    match decoded[2] {
        NdpOption::PrefixInformation(pi) => {
            assert_eq!(pi.prefix_length(), 64);
            assert!(pi.on_link_flag());
            assert!(pi.autonomous_address_configuration_flag());
            assert_eq!(pi.valid_lifetime_secs(), 86400);
            assert_eq!(pi.preferred_lifetime_secs(), 14400);
            assert_eq!(pi.prefix(), prefix_v6);
        }
        other => panic!("unexpected opt 2: {other:?}"),
    }
    match decoded[3] {
        NdpOption::RecursiveDnsServer(rdnss) => {
            assert_eq!(rdnss.lifetime_secs(), 3600);
            assert_eq!(rdnss.addresses().unwrap(), vec![dns1, dns2]);
        }
        other => panic!("unexpected opt 3: {other:?}"),
    }

    // Neighbor Solicit & Neighbor Advert & Router Solicit
    let target: Ipv6Addr = "fe80::1234".parse().unwrap();
    let mut ns_buf = [0u8; 28];
    {
        let mut ns = NeighborSolicitMut::new(&mut ns_buf[..]);
        ns.set_target_addr(target);
        let opts = [NdpOption::SourceLinkLayerAddress(
            SourceLinkLayerAddress::new(&mac.0),
        )];
        ndp::serialize_options(&opts, ns.options_mut());
    }
    let ns = NeighborSolicit::new(&ns_buf[..]);
    assert!(ns.is_valid());
    assert_eq!(ns.target_addr(), target);

    let mut na_buf = [0u8; 28];
    {
        let mut na = NeighborAdvertMut::new(&mut na_buf[..]);
        na.set_router_flag(true);
        na.set_solicited_flag(true);
        na.set_override_flag(false);
        na.set_target_addr(target);
        let opts = [NdpOption::TargetLinkLayerAddress(
            TargetLinkLayerAddress::new(&mac.0),
        )];
        ndp::serialize_options(&opts, na.options_mut());
    }
    let na = NeighborAdvert::new(&na_buf[..]);
    assert!(na.is_valid());
    assert!(na.router_flag());
    assert!(na.solicited_flag());
    assert!(!na.override_flag());
    assert_eq!(na.target_addr(), target);

    let mut rs_buf = [0u8; 4];
    RouterSolicitMut::new(&mut rs_buf[..]).clear_reserved();
    assert!(RouterSolicit::new(&rs_buf[..]).is_valid());

    // Malformed zero-length NDP option returns error without panicking
    let bad_opt = [1u8, 0u8, 0, 0, 0, 0, 0, 0];
    assert_eq!(
        ndp::Options::new(&bad_opt[..])
            .iter_checked(true)
            .unwrap_err(),
        NdpOptionError::MalformedHeader
    );
}

#[test]
fn ethernet_roundtrip_and_multicast_mac_mapping() {
    let src_mac = LinkAddress::parse("02:00:00:00:00:01").unwrap();
    let dst_mac = LinkAddress::parse("02:00:00:00:00:02").unwrap();
    let mut frame = [0u8; ETHERNET_MINIMUM_SIZE + 4];
    {
        let mut eth = EthernetMut::new(&mut frame[..]);
        eth.encode(&EthernetFields {
            src_addr: src_mac,
            dst_addr: dst_mac,
            eth_type: IPV4_PROTOCOL_NUMBER,
        });
        eth.payload_mut().copy_from_slice(&[1, 2, 3, 4]);
    }
    let eth = Ethernet::new(&frame[..]);
    assert!(eth.is_valid());
    assert_eq!(eth.source_address(), src_mac);
    assert_eq!(eth.destination_address(), dst_mac);
    assert_eq!(eth.eth_type(), IPV4_PROTOCOL_NUMBER);
    assert_eq!(eth.payload(), &[1, 2, 3, 4]);

    assert!(is_valid_unicast_ethernet_address(src_mac));
    assert!(!is_valid_unicast_ethernet_address(LinkAddress::UNSPECIFIED));
    assert!(is_multicast_ethernet_address(LinkAddress::BROADCAST));

    assert_eq!(
        ethernet_address_from_multicast_ipv4_address(Ipv4Addr::new(224, 129, 1, 2)),
        LinkAddress([0x01, 0x00, 0x5e, 0x01, 0x01, 0x02])
    );
    assert_eq!(
        ethernet_address_from_multicast_ipv6_address("ff02::1:ffab:cdef".parse().unwrap()),
        LinkAddress([0x33, 0x33, 0xff, 0xab, 0xcd, 0xef])
    );
}

/// Fuzz-like zero-panic safety test across 0..=48 byte truncated and adversarial buffers
/// (`0x00`, `0xff`, random bytes, bogus IHL=15 / DataOffset=60 / TotalLength=65535).
#[test]
fn zero_panic_on_truncated_and_malformed_packets() {
    let mut rng = rand::rngs::StdRng::seed_from_u64(0xbad_cab1e);

    for len in 0..=48usize {
        for mode in 0..4 {
            let mut buf = vec![0u8; len];
            match mode {
                0 => buf.fill(0x00),
                1 => buf.fill(0xff), // IHL=15 (60B), TotalLength=65535, DataOffset=60B, SACK len=255!
                2 => rng.fill_bytes(&mut buf),
                _ => {
                    rng.fill_bytes(&mut buf);
                    if !buf.is_empty() {
                        buf[0] = if rng.gen() { 0x4f } else { 0x60 };
                    }
                }
            }

            let _ = ip_version(&buf);

            // IPv4 read + write
            {
                let v4 = Ipv4::new(&buf[..]);
                let _ = v4.is_valid(buf.len());
                let _ = v4.header_length();
                let _ = v4.total_length();
                let _ = v4.payload_length();
                let _ = v4.id();
                let _ = v4.flags();
                let _ = v4.more();
                let _ = v4.fragment_offset();
                let _ = v4.ttl();
                let _ = v4.protocol();
                let _ = v4.checksum();
                let _ = v4.source_addr();
                let _ = v4.destination_addr();
                let _ = v4.source_address_slice();
                let _ = v4.destination_address_slice();
                let _ = v4.options();
                let _ = v4.payload();
                let _ = v4.calculate_checksum();
                let _ = v4.is_checksum_valid();

                let mut copy = buf.clone();
                let mut v4m = Ipv4Mut::new(&mut copy[..]);
                v4m.encode(&Ipv4Fields::default());
                v4m.set_source_address_with_checksum_update(Ipv4Addr::LOCALHOST);
                v4m.set_destination_address_with_checksum_update(Ipv4Addr::LOCALHOST);
                v4m.decrease_ttl_with_checksum_update();
                let _ = v4m.payload_mut();
            }

            // IPv6 + Fragment + extension header skip
            {
                let v6 = Ipv6::new(&buf[..]);
                let _ = v6.is_valid(buf.len());
                let _ = v6.payload_length();
                let _ = v6.next_header();
                let _ = v6.hop_limit();
                let _ = v6.traffic_class_and_flow_label();
                let _ = v6.source_addr();
                let _ = v6.destination_addr();
                let _ = v6.source_address_slice();
                let _ = v6.destination_address_slice();
                let _ = v6.payload();
                let _ = skip_ipv6_extension_headers(HOP_BY_HOP, &buf);
                let _ = skip_ipv6_extension_headers(v6.next_header(), &buf);

                let frag = Ipv6Fragment::new(&buf[..]);
                let _ = frag.is_valid();
                let _ = frag.next_header();
                let _ = frag.fragment_offset();
                let _ = frag.more();
                let _ = frag.id();
                let _ = frag.payload();

                let mut copy = buf.clone();
                let mut v6m = Ipv6Mut::new(&mut copy[..]);
                v6m.encode(&Ipv6Fields::default());
                let _ = v6m.payload_mut();
                let mut fm = Ipv6FragmentMut::new(&mut copy[..]);
                fm.encode(TCP_PROTOCOL_NUMBER, 1, true, 7);
            }

            // TCP + option parsers/encoders
            {
                let tcp = Tcp::new(&buf[..]);
                let _ = tcp.is_valid();
                let _ = tcp.source_port();
                let _ = tcp.destination_port();
                let _ = tcp.sequence_number();
                let _ = tcp.ack_number();
                let _ = tcp.data_offset();
                let _ = tcp.flags();
                let _ = tcp.window_size();
                let _ = tcp.checksum();
                let _ = tcp.urgent_pointer();
                let _ = tcp.options();
                let _ = tcp.parsed_options();
                let _ = tcp.payload();
                let _ = tcp.calculate_checksum(0);
                let _ = parse_syn_options(&buf, true);
                let _ = parse_tcp_options(&buf);

                let mut copy = buf.clone();
                let _ = encode_mss_option(1460, &mut copy);
                let _ = encode_ws_option(7, &mut copy);
                let _ = encode_ts_option(1, 2, &mut copy);
                let _ = encode_sack_permitted_option(&mut copy);
                let _ = encode_sack_blocks(&[SackBlock::new(Value(1), Value(2))], &mut copy);
                let _ = encode_nop(&mut copy);
                let mut tm = TcpMut::new(&mut copy[..]);
                tm.encode(&TcpFields::default());
                tm.set_source_port_with_checksum_update(80);
                tm.set_destination_port_with_checksum_update(8080);
                tm.update_checksum_pseudo_header_address(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    true,
                );
                let _ = tm.options_mut();
                let _ = tm.payload_mut();
            }

            // UDP + ICMPv4 + ICMPv6 + NDP + Ethernet
            {
                let udp = Udp::new(&buf[..]);
                let _ = udp.is_valid();
                let _ = udp.source_port();
                let _ = udp.destination_port();
                let _ = udp.length();
                let _ = udp.checksum();
                let _ = udp.payload();
                let _ = udp.calculate_checksum(0);

                let i4 = Icmpv4::new(&buf[..]);
                let _ = i4.icmp_type();
                let _ = i4.code();
                let _ = i4.checksum();
                let _ = i4.ident();
                let _ = i4.sequence();
                let _ = i4.mtu();
                let _ = i4.pointer();
                let _ = i4.payload();
                let _ = icmpv4_checksum(i4, 0);

                let i6 = Icmpv6::new(&buf[..]);
                let _ = i6.icmp_type();
                let _ = i6.code();
                let _ = i6.checksum();
                let _ = i6.ident();
                let _ = i6.sequence();
                let _ = i6.mtu();
                let _ = i6.message_body();
                let _ = i6.payload();
                let _ = icmpv6_checksum(i6, &[0; 16], &[0; 16], 0, 0);

                for opt_res in ndp::Options::new(&buf[..]).iter() {
                    let _ = opt_res;
                }
                let _ = RouterSolicit::new(&buf[..]).options();
                let _ = RouterAdvert::new(&buf[..]).curr_hop_limit();
                let _ = NeighborSolicit::new(&buf[..]).target_addr();
                let _ = NeighborAdvert::new(&buf[..]).target_addr();

                let eth = Ethernet::new(&buf[..]);
                let _ = eth.source_address();
                let _ = eth.destination_address();
                let _ = eth.eth_type();
                let _ = eth.payload();

                let _ = Address::from_slice(&buf);
                let _ = seqnum::Value(len as u32).in_window(Value(0), Size(10));
            }
        }
    }
}
