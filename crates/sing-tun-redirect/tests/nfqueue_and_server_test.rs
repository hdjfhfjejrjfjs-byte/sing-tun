use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Barrier};
use std::time::Duration;

use parking_lot::Mutex;
use sing_tun_core::{
    AutoRedirectHandler, CancelToken, CloseHandlerFunc, FlowAction, FlowVerdict, NoopLogger,
    Result, Socksaddr, TcpStreamConn,
};
use sing_tun_proto::header::{
    Icmpv4Code, Icmpv4Mut, Icmpv4Type, Icmpv6Code, Icmpv6Mut, Icmpv6Type, Ipv4Fields, Ipv4Mut,
    Ipv6Fields, Ipv6FragmentMut, Ipv6Mut, TcpFields, TcpFlags, TcpMut, UdpFields, UdpMut, FRAGMENT,
    HOP_BY_HOP, ICMPV4_PROTOCOL_NUMBER, ICMPV6_PROTOCOL_NUMBER, NO_NEXT_HEADER,
    TCP_PROTOCOL_NUMBER, UDP_PROTOCOL_NUMBER,
};
use sing_tun_redirect::nftables::iter_nlmsgs;
use sing_tun_redirect::{
    compute_verdict_decision, decode_nfq_verdict, encode_nfq_config_bind, encode_nfq_config_unbind,
    encode_nfq_packet_msg, encode_nfq_verdict, parse_nfq_packet_msg, parse_pre_match_packet,
    NfqPacketAttr, NfqueueCoalescer, NfqueueMarks, QueuedPacket, RedirectServer, VerdictDecision,
    VerdictSink, NF_ACCEPT, NF_DROP, NF_REPEAT,
};

fn build_ipv4_tcp_packet(
    src: Ipv4Addr,
    sport: u16,
    dst: Ipv4Addr,
    dport: u16,
    flags: TcpFlags,
    frag_offset_bytes: u16,
) -> Vec<u8> {
    let mut pkt = vec![0u8; 40];
    let mut ip = Ipv4Mut::new(&mut pkt[..20]);
    ip.encode(&Ipv4Fields {
        tos: 0,
        total_length: 40,
        id: 1,
        flags: 0,
        fragment_offset: frag_offset_bytes,
        ttl: 64,
        protocol: TCP_PROTOCOL_NUMBER,
        checksum: 0,
        src_addr: src,
        dst_addr: dst,
    });
    let mut tcp = TcpMut::new(&mut pkt[20..40]);
    tcp.encode(&TcpFields {
        src_port: sport,
        dst_port: dport,
        seq_num: 100,
        ack_num: 0,
        data_offset: 20,
        flags,
        window_size: 65535,
        checksum: 0,
        urgent_pointer: 0,
    });
    pkt
}

fn build_ipv4_udp_packet(
    src: Ipv4Addr,
    sport: u16,
    dst: Ipv4Addr,
    dport: u16,
    payload: &[u8],
    trailing_pad: usize,
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_ip_len = 20 + udp_len;
    let mut pkt = vec![0u8; usize::from(total_ip_len) + trailing_pad];
    Ipv4Mut::new(&mut pkt[..20]).encode(&Ipv4Fields {
        total_length: total_ip_len,
        ttl: 64,
        protocol: UDP_PROTOCOL_NUMBER,
        src_addr: src,
        dst_addr: dst,
        ..Default::default()
    });
    UdpMut::new(&mut pkt[20..28]).encode(&UdpFields {
        src_port: sport,
        dst_port: dport,
        length: udp_len,
        checksum: 0,
    });
    pkt[28..28 + payload.len()].copy_from_slice(payload);
    pkt
}

#[test]
fn test_nfqueue_prematch_packet_parser_ipv4_ipv6_ext_headers() {
    // 1. Valid IPv4 TCP SYN
    let syn = build_ipv4_tcp_packet(
        Ipv4Addr::new(192, 168, 1, 10),
        54321,
        Ipv4Addr::new(1, 1, 1, 1),
        443,
        TcpFlags::SYN,
        0,
    );
    let parsed = parse_pre_match_packet(&syn).expect("valid TCP SYN");
    assert_eq!(parsed.protocol, TCP_PROTOCOL_NUMBER);
    assert_eq!(parsed.source, "192.168.1.10:54321".parse().unwrap());
    assert_eq!(parsed.destination, "1.1.1.1:443".parse().unwrap());
    assert!(parsed.first_packet.is_empty());

    // 2. TCP SYN+ACK and non-zero IPv4 fragment offset are rejected
    let syn_ack = build_ipv4_tcp_packet(
        Ipv4Addr::new(192, 168, 1, 10),
        54321,
        Ipv4Addr::new(1, 1, 1, 1),
        443,
        TcpFlags::SYN | TcpFlags::ACK,
        0,
    );
    assert!(parse_pre_match_packet(&syn_ack).is_none());

    let frag = build_ipv4_tcp_packet(
        Ipv4Addr::new(192, 168, 1, 10),
        54321,
        Ipv4Addr::new(1, 1, 1, 1),
        443,
        TcpFlags::SYN,
        8,
    );
    assert!(parse_pre_match_packet(&frag).is_none());

    // 3. UDP clamps trailing bytes beyond UDP header length and extracts payload
    let udp = build_ipv4_udp_packet(
        Ipv4Addr::new(10, 0, 0, 2),
        12345,
        Ipv4Addr::new(8, 8, 8, 8),
        53,
        b"dns-query",
        12,
    );
    let parsed_udp = parse_pre_match_packet(&udp).expect("valid UDP");
    assert_eq!(parsed_udp.protocol, UDP_PROTOCOL_NUMBER);
    assert_eq!(parsed_udp.first_packet, b"dns-query");

    // 4. ICMPv4 Echo Request maps Ident to both source and destination port
    let mut icmp4 = vec![0u8; 28];
    Ipv4Mut::new(&mut icmp4[..20]).encode(&Ipv4Fields {
        total_length: 28,
        ttl: 64,
        protocol: ICMPV4_PROTOCOL_NUMBER,
        src_addr: Ipv4Addr::new(10, 0, 0, 2),
        dst_addr: Ipv4Addr::new(1, 1, 1, 1),
        ..Default::default()
    });
    let mut ic4 = Icmpv4Mut::new(&mut icmp4[20..28]);
    ic4.set_type(Icmpv4Type::ECHO);
    ic4.set_code(Icmpv4Code::UNUSED);
    ic4.set_ident(0x1337);
    let parsed_icmp4 = parse_pre_match_packet(&icmp4).expect("valid ICMPv4 echo");
    assert_eq!(parsed_icmp4.source.port(), 0x1337);
    assert_eq!(parsed_icmp4.destination.port(), 0x1337);

    // 5. IPv6 with Hop-by-Hop (8B) + Fragment (offset 0, 8B) + AH (proto 51, 8B) + ICMPv6 Echo Request (8B)
    let mut v6_pkt = vec![0u8; 40 + 8 + 8 + 8 + 8];
    let src6: Ipv6Addr = "2001:db8::10".parse().unwrap();
    let dst6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
    Ipv6Mut::new(&mut v6_pkt[..40]).encode(&Ipv6Fields {
        payload_length: 32,
        transport_protocol: HOP_BY_HOP,
        hop_limit: 64,
        src_addr: src6,
        dst_addr: dst6,
        ..Default::default()
    });
    // Hop-by-Hop -> FRAGMENT, len = (0 + 1) * 8 = 8
    v6_pkt[40] = FRAGMENT;
    v6_pkt[41] = 0;
    // Fragment -> AH (51), offset = 0, more = true
    Ipv6FragmentMut::new(&mut v6_pkt[48..56]).encode(51, 0, true, 0xdead_beef);
    // AH -> ICMPV6, hdrlen = 0 -> (0 + 2) * 4 = 8 bytes
    v6_pkt[56] = ICMPV6_PROTOCOL_NUMBER;
    v6_pkt[57] = 0;
    // ICMPv6 Echo Request
    let mut ic6 = Icmpv6Mut::new(&mut v6_pkt[64..72]);
    ic6.set_type(Icmpv6Type::ECHO_REQUEST);
    ic6.set_code(Icmpv6Code::UNUSED);
    ic6.set_ident(0x4242);

    let parsed_v6 = parse_pre_match_packet(&v6_pkt).expect("valid IPv6 ext + ICMPv6");
    assert_eq!(parsed_v6.protocol, ICMPV6_PROTOCOL_NUMBER);
    assert_eq!(parsed_v6.source, SocketAddr::new(IpAddr::V6(src6), 0x4242));
    assert_eq!(
        parsed_v6.destination,
        SocketAddr::new(IpAddr::V6(dst6), 0x4242)
    );

    // Non-zero IPv6 fragment offset rejected; No Next Header rejected
    Ipv6FragmentMut::new(&mut v6_pkt[48..56]).encode(51, 1, false, 0xdead_beef);
    assert!(parse_pre_match_packet(&v6_pkt).is_none());

    v6_pkt[40] = NO_NEXT_HEADER;
    assert!(parse_pre_match_packet(&v6_pkt).is_none());
}

#[test]
fn test_nfqueue_netlink_wire_roundtrip_and_verdict_mark_preservation() {
    let payload = build_ipv4_tcp_packet(
        Ipv4Addr::new(10, 0, 0, 1),
        10000,
        Ipv4Addr::new(93, 184, 216, 34),
        80,
        TcpFlags::SYN,
        0,
    );
    let encoded_pkt = encode_nfq_packet_msg(100, 77, 0x0800, 0, Some(0x0001_0064), &payload, 5);
    let msgs = iter_nlmsgs(&encoded_pkt);
    assert_eq!(msgs.len(), 1);
    let attr = parse_nfq_packet_msg(&msgs[0]).expect("parse NFQNL_MSG_PACKET");
    assert_eq!(attr.queue_num, 100);
    assert_eq!(attr.packet_id, Some(77));
    assert_eq!(attr.mark, Some(0x0001_0064));
    assert_eq!(attr.payload.as_deref(), Some(payload.as_slice()));

    let pkt = parse_pre_match_packet(&payload).unwrap();
    // Android iptables marks: preserve low netd netId/explicit bits (0x0001_0064) outside mark_mask!
    let marks = NfqueueMarks {
        input_mark: 0x0040_0000,
        output_mark: 0x0020_0000,
        reset_mark: 0x0060_0000,
        tproxy_mark: 0x0080_0000,
        mark_mask: 0x00e0_0000,
        repeat_on_accept: true,
    };
    let queued = QueuedPacket {
        id: 77,
        mark: 0x0001_0064,
    };

    // Bypass -> NF_REPEAT with output_mark OR'd onto preserved netd bits
    let bypass_dec = compute_verdict_decision(
        queued,
        &pkt,
        &FlowVerdict {
            action: FlowAction::Bypass,
            ..Default::default()
        },
        &marks,
    );
    assert_eq!(
        bypass_dec,
        VerdictDecision {
            packet_id: 77,
            verdict: NF_REPEAT,
            mark: Some(0x0021_0064),
        }
    );

    // Reject on TCP -> NF_REPEAT + reset_mark; Drop -> NF_DROP + None; Accept on IPv4 TCP -> NF_ACCEPT + None
    let reject_dec = compute_verdict_decision(
        queued,
        &pkt,
        &FlowVerdict {
            action: FlowAction::Reject,
            ..Default::default()
        },
        &marks,
    );
    assert_eq!(reject_dec.verdict, NF_REPEAT);
    assert_eq!(reject_dec.mark, Some(0x0061_0064));

    let drop_dec = compute_verdict_decision(
        queued,
        &pkt,
        &FlowVerdict {
            action: FlowAction::Drop,
            ..Default::default()
        },
        &marks,
    );
    assert_eq!(drop_dec.verdict, NF_DROP);
    assert_eq!(drop_dec.mark, None);

    let accept_v4_tcp = compute_verdict_decision(queued, &pkt, &FlowVerdict::default(), &marks);
    assert_eq!(accept_v4_tcp.verdict, NF_ACCEPT);
    assert_eq!(accept_v4_tcp.mark, None);

    // Encode & decode verdict Netlink message
    let verdict_wire = encode_nfq_verdict(100, bypass_dec, 9);
    let vmsgs = iter_nlmsgs(&verdict_wire);
    let (q, dec) = decode_nfq_verdict(&vmsgs[0]).expect("decode verdict");
    assert_eq!(q, 100);
    assert_eq!(dec, bypass_dec);

    // Config bind / unbind messages form valid Netlink headers
    assert_eq!(
        iter_nlmsgs(&encode_nfq_config_bind(100, 0xFFFF, 4096, true, 1)).len(),
        1
    );
    assert_eq!(iter_nlmsgs(&encode_nfq_config_unbind(100, 2)).len(), 1);
}

#[test]
fn test_nfqueue_concurrent_same_flow_coalescing() {
    struct SlowJudgingHandler {
        calls: AtomicUsize,
        entered_tx: Mutex<Option<mpsc::Sender<()>>>,
        release_barrier: Arc<Barrier>,
    }

    impl AutoRedirectHandler for SlowJudgingHandler {
        fn judge_flow(
            &self,
            _protocol: u8,
            _source: SocketAddr,
            destination: SocketAddr,
            _first_packet: &[u8],
        ) -> FlowVerdict {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if destination.port() == 443 {
                if let Some(tx) = self.entered_tx.lock().take() {
                    let _ = tx.send(());
                }
                self.release_barrier.wait();
            }
            FlowVerdict {
                action: FlowAction::Bypass,
                ..Default::default()
            }
        }

        fn new_connection_ex(
            &self,
            _ctx: CancelToken,
            _conn: Box<dyn TcpStreamConn>,
            _source: Socksaddr,
            _destination: Socksaddr,
            _on_close: Option<CloseHandlerFunc>,
        ) {
        }
    }

    struct RecordingSink {
        tx: mpsc::Sender<VerdictDecision>,
    }

    impl VerdictSink for RecordingSink {
        fn send_verdict(&self, decision: VerdictDecision) -> Result<()> {
            let _ = self.tx.send(decision);
            Ok(())
        }
    }

    let (entered_tx, entered_rx) = mpsc::channel();
    let barrier = Arc::new(Barrier::new(2));
    let handler = Arc::new(SlowJudgingHandler {
        calls: AtomicUsize::new(0),
        entered_tx: Mutex::new(Some(entered_tx)),
        release_barrier: Arc::clone(&barrier),
    });

    let (verdict_tx, verdict_rx) = mpsc::channel();
    let sink = Arc::new(RecordingSink { tx: verdict_tx });

    let marks = NfqueueMarks {
        input_mark: 0x0040_0000,
        output_mark: 0x0020_0000,
        reset_mark: 0x0060_0000,
        tproxy_mark: 0,
        mark_mask: 0x00e0_0000,
        repeat_on_accept: true,
    };

    let coalescer = NfqueueCoalescer::new(handler.clone(), sink, Arc::new(NoopLogger), marks);

    let same_flow_pkt = build_ipv4_udp_packet(
        Ipv4Addr::new(10, 0, 0, 5),
        50000,
        Ipv4Addr::new(8, 8, 8, 8),
        443,
        b"quic-initial",
        0,
    );
    let other_flow_pkt = build_ipv4_udp_packet(
        Ipv4Addr::new(10, 0, 0, 5),
        50001,
        Ipv4Addr::new(1, 1, 1, 1),
        53,
        b"dns",
        0,
    );

    // Dispatch packet #1 of flow A -> enters `judge_flow` and pauses at barrier
    coalescer.handle_packet(NfqPacketAttr {
        queue_num: 100,
        packet_id: Some(1),
        hw_protocol: 0x0800,
        hook: 0,
        mark: Some(0x1),
        payload: Some(same_flow_pkt.clone()),
    });
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("worker entered judge_flow");

    // Dispatch 9 more packets of the EXACT same flow A while #1 is judging, plus 1 packet of flow B
    for id in 2..=10u32 {
        coalescer.handle_packet(NfqPacketAttr {
            queue_num: 100,
            packet_id: Some(id),
            hw_protocol: 0x0800,
            hook: 0,
            mark: Some(id),
            payload: Some(same_flow_pkt.clone()),
        });
    }
    coalescer.handle_packet(NfqPacketAttr {
        queue_num: 100,
        packet_id: Some(99),
        hw_protocol: 0x0800,
        hook: 0,
        mark: Some(0x7),
        payload: Some(other_flow_pkt),
    });

    // Release flow A!
    barrier.wait();

    let mut received = Vec::new();
    for _ in 0..11 {
        received.push(
            verdict_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("verdict received"),
        );
    }

    // Crucial invariant: 10 packets of flow A + 1 packet of flow B => ONLY 2 `judge_flow` calls!
    assert_eq!(handler.calls.load(Ordering::SeqCst), 2);

    received.sort_by_key(|d| d.packet_id);
    assert_eq!(received.len(), 11);
    for id in 1..=10u32 {
        let d = received[(id - 1) as usize];
        assert_eq!(d.packet_id, id);
        assert_eq!(d.verdict, NF_REPEAT);
        assert_eq!(d.mark, Some(0x0020_0000 | id));
    }
    assert_eq!(received[10].packet_id, 99);
    assert_eq!(received[10].mark, Some(0x0020_0007));
}

#[test]
fn test_redirect_server_accept_and_original_destination_dispatch() {
    struct EchoRedirectHandler {
        conn_tx: mpsc::Sender<(Socksaddr, Socksaddr, Vec<u8>)>,
    }

    impl AutoRedirectHandler for EchoRedirectHandler {
        fn new_connection_ex(
            &self,
            _ctx: CancelToken,
            mut conn: Box<dyn TcpStreamConn>,
            source: Socksaddr,
            destination: Socksaddr,
            on_close: Option<CloseHandlerFunc>,
        ) {
            let mut buf = [0u8; 4];
            conn.read_exact(&mut buf).expect("read from client");
            conn.write_all(b"pong").expect("write to client");
            let _ = conn.close_write();
            let _ = self.conn_tx.send((source, destination, buf.to_vec()));
            if let Some(cb) = on_close {
                cb(None);
            }
        }
    }

    let (tx, rx) = mpsc::channel();
    let handler = Arc::new(EchoRedirectHandler { conn_tx: tx });
    let fake_orig_dst: SocketAddr = "93.184.216.34:443".parse().unwrap();

    let server = RedirectServer::new(
        CancelToken::new(),
        handler,
        Arc::new(NoopLogger),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    )
    .with_original_dst_resolver(Arc::new(move |_stream, _src| Ok(fake_orig_dst)));

    server.start().expect("start RedirectServer");
    let port = server.port();
    assert_ne!(port, 0);

    let mut client = TcpStream::connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
        .expect("connect to RedirectServer");
    let expected_src = client.local_addr().unwrap();
    client.write_all(b"ping").unwrap();
    let mut reply = [0u8; 4];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"pong");

    let (src, dst, payload) = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("handler invoked");
    assert_eq!(src, Socksaddr::Ip(expected_src));
    assert_eq!(dst, Socksaddr::Ip(fake_orig_dst));
    assert_eq!(payload, b"ping");

    server.close().expect("close RedirectServer");
}
