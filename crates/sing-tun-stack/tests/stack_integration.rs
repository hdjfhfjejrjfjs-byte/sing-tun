//! End-to-end integration and regression tests for `GoStack`, `GoConn`, `GoListener`,
//! `GoUdpConn`, `TcpNat`, and `SystemTcpAcceptor`:
//! - Lossy & reordered multi-MB userspace TCP stream transfer (CUBIC & BBR, SACK + RACK recovery)
//! - AsyncRead/AsyncWrite, `GoConn::splice`, lazy handshake, Path MTU `ICMP Packet Too Big`,
//!   IPv4/IPv6 fragment reassembly, and ICMPv4/v6 Echo Reply
//! - Exact Hiddify TCP close regression tests (`TestH_GoClosedConnectionResetsAPeerThatKeepsSending`,
//!   `TestH_GoResetTakesTheAcknowledgedSequence`)
//! - Exact UDP regression tests (`TestGoUDPSessionImmediateClose`, `TestGoUDPReceiveBudget`)
//! - Exact System `TcpNat` & accept-loop regression tests (`TestH_SystemAcceptLoopRecreatesListener`,
//!   `TestH_SystemAcceptLoopQuietOnClose`)

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use futures_executor::block_on;
use parking_lot::{Mutex, RwLock};
use sing_tun_core::{
    CancelToken, CloseHandlerFunc, FlowAction, FlowCloseReason, FlowHandle, FlowTracker,
    FlowVerdict, Handler, IpPrefix, Options, PacketWriter, Port, Result as TunResult, Return,
    Socksaddr, Stack, StackOptions, TcpStreamConn, UdpPacketConn, DNS_MODE_HIJACK,
};
use sing_tun_proto::checksum;
use sing_tun_proto::header::{
    ip_version, Ipv4, Ipv4Fields, Ipv4Mut, Ipv6, Ipv6Fields, Ipv6Mut, Tcp, TcpFields, TcpFlags,
    TcpMut, Udp, IPV4_MINIMUM_SIZE, IPV6_MINIMUM_SIZE, TCP_MINIMUM_SIZE, TCP_OPTION_SACK,
    TCP_PROTOCOL_NUMBER,
};
use sing_tun_stack::{
    encode_udp_packet, fragment_ipv4_packet, fragment_ipv6_packet, parse_forward_packet, GoStack,
    MemoryTun, MemoryTunOptions, SpliceOptions, SystemTcpAcceptor, SystemTcpAcceptorOptions,
    TcpNat,
};

// ============================================================================
// Test Helpers: Paired Userspace Stacks Over Configurable Packet Link
// ============================================================================

type PacketFilter = Arc<dyn Fn(Vec<u8>) -> Vec<Vec<u8>> + Send + Sync>;

struct LinkDirection {
    peer_tun: RwLock<Option<Arc<MemoryTun>>>,
    filter: RwLock<Option<PacketFilter>>,
    packets_forwarded: AtomicUsize,
}

impl LinkDirection {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            peer_tun: RwLock::new(None),
            filter: RwLock::new(None),
            packets_forwarded: AtomicUsize::new(0),
        })
    }

    fn set_filter(&self, filter: Option<PacketFilter>) {
        *self.filter.write() = filter;
    }

    fn forward_batch(&self, batch: Vec<Vec<u8>>) {
        let Some(peer) = self.peer_tun.read().clone() else {
            return;
        };
        let filter = self.filter.read().clone();
        let mut out = Vec::with_capacity(batch.len());
        for pkt in batch {
            if let Some(f) = &filter {
                let mut transformed = f(pkt);
                out.append(&mut transformed);
            } else {
                out.push(pkt);
            }
        }
        if !out.is_empty() {
            self.packets_forwarded
                .fetch_add(out.len(), Ordering::Relaxed);
            let _ = peer.write_packets(&out);
        }
    }
}

struct PeerPair {
    client_stack: GoStack,
    server_stack: GoStack,
    c2s: Arc<LinkDirection>,
    s2c: Arc<LinkDirection>,
}

impl PeerPair {
    fn new(
        client_handler: Option<Arc<dyn Handler>>,
        server_handler: Option<Arc<dyn Handler>>,
        cc_algo: &str,
        mtu: u32,
    ) -> Self {
        let c2s = LinkDirection::new();
        let s2c = LinkDirection::new();

        let c2s_cb = Arc::clone(&c2s);
        let client_tun = MemoryTun::new(MemoryTunOptions {
            mtu,
            batch_size: 256,
            outbound: Some(Arc::new(move |batch| c2s_cb.forward_batch(batch))),
        });

        let s2c_cb = Arc::clone(&s2c);
        let server_tun = MemoryTun::new(MemoryTunOptions {
            mtu,
            batch_size: 256,
            outbound: Some(Arc::new(move |batch| s2c_cb.forward_batch(batch))),
        });

        *c2s.peer_tun.write() = Some(Arc::clone(&server_tun));
        *s2c.peer_tun.write() = Some(Arc::clone(&client_tun));

        let client_tun_opts = Options {
            mtu,
            inet4_address: vec![IpPrefix::v4(Ipv4Addr::new(10, 0, 0, 1), 24)],
            inet6_address: vec![IpPrefix::v6("fd00::1".parse::<Ipv6Addr>().unwrap(), 64)],
            ..Options::default()
        };
        let mut client_opts = StackOptions::new(client_tun, client_tun_opts);
        client_opts.handler = client_handler;
        client_opts.tcp_congestion_control = cc_algo.to_string();

        let server_tun_opts = Options {
            mtu,
            inet4_address: vec![IpPrefix::v4(Ipv4Addr::new(10, 0, 0, 2), 24)],
            inet6_address: vec![IpPrefix::v6("fd00::2".parse::<Ipv6Addr>().unwrap(), 64)],
            ..Options::default()
        };
        let mut server_opts = StackOptions::new(server_tun, server_tun_opts);
        server_opts.handler = server_handler;
        server_opts.tcp_congestion_control = cc_algo.to_string();

        let client_stack = GoStack::new(client_opts).unwrap();
        let server_stack = GoStack::new(server_opts).unwrap();
        client_stack.start().unwrap();
        server_stack.start().unwrap();

        Self {
            client_stack,
            server_stack,
            c2s,
            s2c,
        }
    }

    fn total_packets(&self) -> usize {
        self.c2s.packets_forwarded.load(Ordering::Relaxed)
            + self.s2c.packets_forwarded.load(Ordering::Relaxed)
    }

    fn shutdown(&self) {
        let _ = self.client_stack.close();
        let _ = self.server_stack.close();
    }
}

fn has_tcp_flag(packet: &[u8], flag: TcpFlags) -> bool {
    let Some(parsed) = parse_forward_packet(packet) else {
        return false;
    };
    if parsed.protocol != TCP_PROTOCOL_NUMBER {
        return false;
    }
    let transport = parsed.transport_slice(packet);
    if transport.len() < TCP_MINIMUM_SIZE {
        return false;
    }
    Tcp::new(transport).flags().contains(flag)
}

fn packet_has_sack_option(packet: &[u8]) -> bool {
    let Some(parsed) = parse_forward_packet(packet) else {
        return false;
    };
    if parsed.protocol != TCP_PROTOCOL_NUMBER {
        return false;
    }
    let transport = parsed.transport_slice(packet);
    if transport.len() < TCP_MINIMUM_SIZE {
        return false;
    }
    let tcp = Tcp::new(transport);
    let opts = tcp.options();
    let mut i = 0;
    while i < opts.len() {
        match opts[i] {
            0 => break,
            1 => i += 1,
            kind => {
                if i + 1 >= opts.len() {
                    break;
                }
                let len = opts[i + 1] as usize;
                if len < 2 || i + len > opts.len() {
                    break;
                }
                if kind == TCP_OPTION_SACK {
                    return true;
                }
                i += len;
            }
        }
    }
    false
}

fn deterministic_payload(len: usize) -> Vec<u8> {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut out = vec![0u8; len];
    for chunk in out.chunks_mut(8) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let bytes = state.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    out
}

// ============================================================================
// 1. Multi-MB Lossy & Reordered End-to-End TCP Stream Transfer
// ============================================================================

struct EchoServerHandler {
    accepted: mpsc::Sender<(Box<dyn TcpStreamConn>, Socksaddr, Socksaddr)>,
}

impl Handler for EchoServerHandler {
    fn new_connection_ex(
        &self,
        _ctx: CancelToken,
        conn: Box<dyn TcpStreamConn>,
        source: Socksaddr,
        destination: Socksaddr,
        _on_close: Option<CloseHandlerFunc>,
    ) {
        let _ = self.accepted.send((conn, source, destination));
    }

    fn new_packet_connection_ex(
        &self,
        _ctx: CancelToken,
        _conn: Arc<dyn UdpPacketConn>,
        _source: Socksaddr,
        _destination: Socksaddr,
        _on_close: Option<CloseHandlerFunc>,
    ) {
    }
}

#[test]
fn test_e2e_lossy_reordered_multi_mb_tcp_transfer_and_sack() {
    for algo in ["cubic", "bbr"] {
        let (tx_accept, rx_accept) = mpsc::channel();
        let handler = Arc::new(EchoServerHandler {
            accepted: tx_accept,
        });
        let pair = PeerPair::new(None, Some(handler), algo, 1500);

        // Inject deterministic ~2.5% data packet drops AND periodic 2-packet reordering on c2s,
        // while counting SACK blocks emitted by the receiver on s2c!
        let seq_counter = Arc::new(AtomicUsize::new(0));
        let held_pkt: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
        let dropped_count = Arc::new(AtomicUsize::new(0));
        let reordered_count = Arc::new(AtomicUsize::new(0));

        {
            let seq_counter = Arc::clone(&seq_counter);
            let held_pkt = Arc::clone(&held_pkt);
            let dropped_count = Arc::clone(&dropped_count);
            let reordered_count = Arc::clone(&reordered_count);
            pair.c2s.set_filter(Some(Arc::new(move |pkt: Vec<u8>| {
                // Let pure SYN / FIN control packets pass cleanly so we specifically stress data stream recovery,
                // and drop/reorder payload segments deterministically.
                let is_syn_or_fin =
                    has_tcp_flag(&pkt, TcpFlags::SYN) || has_tcp_flag(&pkt, TcpFlags::FIN);
                if is_syn_or_fin || pkt.len() <= 80 {
                    let mut out = Vec::new();
                    if let Some(prev) = held_pkt.lock().take() {
                        out.push(prev);
                    }
                    out.push(pkt);
                    return out;
                }

                let idx = seq_counter.fetch_add(1, Ordering::Relaxed) + 1;
                // Drop every 43rd data segment (~2.3% loss)
                if idx.is_multiple_of(43) {
                    dropped_count.fetch_add(1, Ordering::Relaxed);
                    return Vec::new();
                }
                // Reorder every 19th data segment by holding it behind the 20th
                if idx.is_multiple_of(19) {
                    let mut slot = held_pkt.lock();
                    if slot.is_none() {
                        *slot = Some(pkt);
                        reordered_count.fetch_add(1, Ordering::Relaxed);
                        return Vec::new();
                    }
                }
                let mut out = vec![pkt];
                if let Some(prev) = held_pkt.lock().take() {
                    out.push(prev);
                }
                out
            })));
        }

        let sack_seen = Arc::new(AtomicUsize::new(0));
        {
            let sack_seen = Arc::clone(&sack_seen);
            pair.s2c.set_filter(Some(Arc::new(move |pkt: Vec<u8>| {
                if packet_has_sack_option(&pkt) {
                    sack_seen.fetch_add(1, Ordering::Relaxed);
                }
                vec![pkt]
            })));
        }

        // Transfer 3 MiB over IPv4 passive Handler path!
        let total_bytes = 3 * 1024 * 1024;
        let expected = Arc::new(deterministic_payload(total_bytes));
        let expected_rx = Arc::clone(&expected);

        let reader_thread = thread::spawn(move || {
            let (mut server_conn, src, dst) =
                rx_accept.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_eq!(src.ip(), Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
            assert_eq!(
                dst,
                Socksaddr::Ip("198.51.100.99:8443".parse::<SocketAddr>().unwrap())
            );
            let mut received = Vec::with_capacity(total_bytes);
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = server_conn.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&buf[..n]);
            }
            assert_eq!(received.len(), expected_rx.len());
            assert_eq!(received, *expected_rx, "byte mismatch under {algo}");
            server_conn.write_all(b"DONE-OK").unwrap();
            server_conn.close_write().unwrap();
        });

        let ctx = CancelToken::new();
        let mut client_conn = pair
            .client_stack
            .dial_tcp(
                &ctx,
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                "198.51.100.99:8443".parse().unwrap(),
            )
            .unwrap();
        client_conn.set_no_delay(true).unwrap();

        for chunk in expected.chunks(64 * 1024) {
            client_conn.write_all(chunk).unwrap();
        }
        // Flush any held packet on the link before closing write
        client_conn.close_write().unwrap();

        let mut ack_msg = Vec::new();
        client_conn.read_to_end(&mut ack_msg).unwrap();
        assert_eq!(ack_msg, b"DONE-OK");

        reader_thread.join().unwrap();

        assert!(
            dropped_count.load(Ordering::Relaxed) >= 40,
            "expected >= 40 dropped segments in {algo}, got {}",
            dropped_count.load(Ordering::Relaxed)
        );
        assert!(
            reordered_count.load(Ordering::Relaxed) >= 80,
            "expected >= 80 reordered segments in {algo}, got {}",
            reordered_count.load(Ordering::Relaxed)
        );
        assert!(
            sack_seen.load(Ordering::Relaxed) > 0,
            "expected receiver to emit SACK blocks in {algo}"
        );

        pair.shutdown();
    }
}

#[test]
fn test_async_io_splice_lazy_handshake_pmtu_fragments_and_icmp_echo() {
    // 1. GoListener + AsyncRead/AsyncWrite over IPv6 + GoConn::splice relay
    let (tx_accept, rx_accept) = mpsc::channel();
    let handler = Arc::new(EchoServerHandler {
        accepted: tx_accept,
    });
    let pair = PeerPair::new(None, Some(handler), "cubic", 1500);

    let listen_addr: SocketAddr = "[fd00::2]:9000".parse().unwrap();
    let listener = pair.server_stack.listen_tcp(listen_addr).unwrap();
    assert!(pair.server_stack.has_endpoint(
        TCP_PROTOCOL_NUMBER,
        listen_addr,
        "[fd00::1]:55555".parse().unwrap()
    ));

    let accept_handle = thread::spawn(move || {
        let mut srv = listener.accept_tcp().unwrap();
        block_on(async {
            use futures_util::io::{AsyncReadExt, AsyncWriteExt};
            let mut msg = vec![0u8; 128 * 1024];
            AsyncReadExt::read_exact(&mut srv, &mut msg).await.unwrap();
            // Reverse bytes and echo back via AsyncWrite
            msg.reverse();
            AsyncWriteExt::write_all(&mut srv, &msg).await.unwrap();
            AsyncWriteExt::close(&mut srv).await.unwrap();
        });
    });

    let ctx = CancelToken::new();
    let mut cli = pair
        .client_stack
        .dial_tcp(&ctx, IpAddr::V6("fd00::1".parse().unwrap()), listen_addr)
        .unwrap();
    let orig = deterministic_payload(128 * 1024);
    let mut echoed = Vec::new();
    block_on(async {
        use futures_util::io::{AsyncReadExt, AsyncWriteExt};
        AsyncWriteExt::write_all(&mut cli, &orig).await.unwrap();
        Write::flush(&mut cli).unwrap();
        cli.close_write().unwrap();
        AsyncReadExt::read_to_end(&mut cli, &mut echoed)
            .await
            .unwrap();
    });
    accept_handle.join().unwrap();
    let mut expected_rev = orig;
    expected_rev.reverse();
    assert_eq!(echoed, expected_rev);

    // 2. Lazy handshake (`set_lazy_handshake(true)`): `handshake_failure` rejects with RST,
    //    `handshake_success` completes 3WHS, and `GoConn::splice` relays two GoConns zero-copy!
    let (go_tx, go_rx) = mpsc::channel();
    pair.server_stack.set_lazy_handshake(true);
    pair.server_stack
        .set_go_conn_handler(Some(Arc::new(move |_ctx, conn, src, dst| {
            let _ = go_tx.send((conn, src, dst));
        })));

    // Spawn dial in thread because lazy handshake withholds SYN-ACK until server calls handshake_success/failure!
    let client_dial_fail = thread::scope(|s| {
        let dial_res = s.spawn(|| {
            pair.client_stack.dial_tcp(
                &ctx,
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                "198.51.100.77:443".parse().unwrap(),
            )
        });
        let (lazy_conn, _, _) = go_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(lazy_conn.need_handshake_for_read());
        lazy_conn
            .handshake_failure(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "rejected upstream",
            ))
            .unwrap();
        dial_res.join().unwrap()
    });
    assert!(
        client_dial_fail.is_err(),
        "expected dial_tcp to fail when lazy handshake_failure sends RST"
    );

    // Now test `handshake_success()` + `GoConn::splice` directly between two GoConns!
    let echo_listener = pair
        .server_stack
        .listen_tcp("10.0.0.2:9091".parse().unwrap())
        .unwrap();
    let upstream_echo = thread::spawn(move || {
        let mut up = echo_listener.accept_tcp().unwrap();
        let mut data = Vec::new();
        up.read_to_end(&mut data).unwrap();
        up.write_all(&data).unwrap();
        up.close_write().unwrap();
    });

    thread::scope(|s| {
        let ctx_ref = &ctx;
        let pair_ref = &pair;
        let relay_worker = s.spawn(move || {
            let (inbound_go, _, _) = go_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            assert!(inbound_go.need_handshake_for_read());
            inbound_go.handshake_success().unwrap();
            assert!(!inbound_go.need_handshake_for_read());

            let outbound_go = pair_ref
                .client_stack
                .dial_tcp(
                    ctx_ref,
                    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                    "10.0.0.2:9091".parse().unwrap(),
                )
                .unwrap();
            let (done_tx, done_rx) = mpsc::channel();
            inbound_go
                .splice(
                    outbound_go,
                    SpliceOptions {
                        on_close: Some(Box::new(move |err| {
                            let _ = done_tx.send(err);
                        })),
                        ..SpliceOptions::default()
                    },
                )
                .unwrap();
            let close_err = done_rx.recv_timeout(Duration::from_secs(3)).unwrap();
            assert!(
                close_err.is_none(),
                "unexpected splice error: {close_err:?}"
            );
        });

        let mut c = pair
            .client_stack
            .dial_tcp(
                &ctx,
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                "198.51.100.77:8080".parse().unwrap(),
            )
            .unwrap();
        let splice_payload = deterministic_payload(96 * 1024);
        c.write_all(&splice_payload).unwrap();
        c.close_write().unwrap();
        let mut got = Vec::new();
        c.read_to_end(&mut got).unwrap();
        assert_eq!(got, splice_payload);
        relay_worker.join().unwrap();
    });
    upstream_echo.join().unwrap();
    pair.server_stack.set_go_conn_handler(None);
    pair.server_stack.set_lazy_handshake(false);

    // 3. Path MTU Discovery (`ICMP Packet Too Big` reduces TCP segment size <= 1000 bytes!)
    let max_seen_len = Arc::new(AtomicUsize::new(0));
    let pmtu_triggered = Arc::new(AtomicBool::new(false));
    {
        let max_seen_len = Arc::clone(&max_seen_len);
        let pmtu_triggered = Arc::clone(&pmtu_triggered);
        let s2c_back = Arc::clone(&pair.s2c);
        pair.c2s.set_filter(Some(Arc::new(move |pkt: Vec<u8>| {
            if pkt.len() > 1000 {
                pmtu_triggered.store(true, Ordering::Release);
                if let Some(ptb) = build_icmpv4_frag_needed(&pkt, 1000) {
                    s2c_back.forward_batch(vec![ptb]);
                }
                return Vec::new();
            }
            max_seen_len.fetch_max(pkt.len(), Ordering::Relaxed);
            vec![pkt]
        })));
    }

    let pmtu_reader = thread::spawn(move || {
        let (mut srv, _, _) = rx_accept.recv_timeout(Duration::from_secs(3)).unwrap();
        let mut out = Vec::new();
        srv.read_to_end(&mut out).unwrap();
        out
    });
    let mut pmtu_cli = pair
        .client_stack
        .dial_tcp(
            &ctx,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            "198.51.100.88:443".parse().unwrap(),
        )
        .unwrap();
    let pmtu_data = deterministic_payload(128 * 1024);
    pmtu_cli.write_all(&pmtu_data).unwrap();
    pmtu_cli.close_write().unwrap();
    let pmtu_got = pmtu_reader.join().unwrap();
    assert_eq!(pmtu_got, pmtu_data);
    assert!(pmtu_triggered.load(Ordering::Acquire));
    assert!(max_seen_len.load(Ordering::Relaxed) <= 1000);
    pair.c2s.set_filter(None);

    // 4. IPv4 & IPv6 Fragmented UDP Reassembly + ICMP Echo Reply
    let udp4 = pair
        .server_stack
        .listen_udp("10.0.0.2:7777".parse().unwrap())
        .unwrap();
    let big_udp = deterministic_payload(3500);
    let raw_udp4 = encode_udp_packet(
        "10.0.0.1:44444".parse().unwrap(),
        "10.0.0.2:7777".parse().unwrap(),
        &big_udp,
        0x1234,
    )
    .unwrap();
    let mut frags4 = fragment_ipv4_packet(&raw_udp4, 1000).unwrap();
    assert!(frags4.len() >= 4);
    // Deliver fragments in reverse order to test out-of-order IPv4 reassembly!
    frags4.reverse();
    pair.server_stack.inject_packets(&frags4).unwrap();
    let (pkt_buf4, from4) = udp4.wait_read_packet().unwrap();
    assert_eq!(pkt_buf4.as_slice(), big_udp.as_slice());
    assert_eq!(from4, Socksaddr::Ip("10.0.0.1:44444".parse().unwrap()));

    let udp6 = pair
        .server_stack
        .listen_udp("[fd00::2]:7778".parse().unwrap())
        .unwrap();
    let raw_udp6 = encode_udp_packet(
        "[fd00::1]:44445".parse().unwrap(),
        "[fd00::2]:7778".parse().unwrap(),
        &big_udp,
        0,
    )
    .unwrap();
    let mut frags6 = fragment_ipv6_packet(&raw_udp6, 1000, 0xABCD_EF01).unwrap();
    assert!(frags6.len() >= 4);
    frags6.reverse();
    pair.server_stack.inject_packets(&frags6).unwrap();
    let (pkt_buf6, from6) = udp6.wait_read_packet().unwrap();
    assert_eq!(pkt_buf6.as_slice(), big_udp.as_slice());
    assert_eq!(from6, Socksaddr::Ip("[fd00::1]:44445".parse().unwrap()));

    // ICMPv4 Echo Request -> Echo Reply verification
    let echo_replies = Arc::new(Mutex::new(Vec::new()));
    {
        let echo_replies = Arc::clone(&echo_replies);
        pair.s2c.set_filter(Some(Arc::new(move |pkt: Vec<u8>| {
            if ip_version(&pkt) == 4 && Ipv4::new(&pkt).protocol() == 1 {
                echo_replies.lock().push(pkt.clone());
            }
            vec![pkt]
        })));
    }
    let ping_pkt = build_icmpv4_echo_request(
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(10, 0, 0, 2),
        0x42,
        1,
        b"ping-payload",
    );
    pair.server_stack.inject_packet(&ping_pkt).unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    while echo_replies.lock().is_empty() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    let replies = echo_replies.lock();
    assert_eq!(replies.len(), 1);
    let rep_ip = Ipv4::new(&replies[0]);
    assert!(rep_ip.is_checksum_valid());
    assert_eq!(rep_ip.source_addr(), Ipv4Addr::new(10, 0, 0, 2));
    assert_eq!(rep_ip.destination_addr(), Ipv4Addr::new(10, 0, 0, 1));
    assert_eq!(rep_ip.payload()[0], 0); // Echo Reply type == 0
    drop(replies);

    pair.shutdown();
}

// ============================================================================
// 2. Exact Hiddify TCP Close Regression Tests (`h_stack_go_close_test.go` 1:1)
// ============================================================================

#[test]
fn test_h_go_closed_connection_resets_a_peer_that_keeps_sending() {
    let pair = PeerPair::new(None, None, "cubic", 1500);
    let peer_addr: SocketAddr = "10.0.0.2:443".parse().unwrap();
    let listener = pair.server_stack.listen_tcp(peer_addr).unwrap();

    let accept_thread = thread::spawn(move || listener.accept_tcp().unwrap());
    let ctx = CancelToken::new();
    let mut client_conn = pair
        .client_stack
        .dial_tcp(&ctx, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), peer_addr)
        .unwrap();
    let mut peer_conn = accept_thread.join().unwrap();

    // 1. Stream 8 MiB from peer -> client before closing client
    let initial_bytes = 8 * 1024 * 1024;
    let writer_initial = thread::spawn(move || {
        let chunk = vec![0x55u8; 64 * 1024];
        let mut rem = initial_bytes;
        while rem > 0 {
            let step = rem.min(chunk.len());
            peer_conn.write_all(&chunk[..step]).unwrap();
            rem -= step;
        }
        peer_conn
    });

    let mut read_total = 0usize;
    let mut rbuf = vec![0u8; 64 * 1024];
    while read_total < initial_bytes {
        let n = client_conn.read(&mut rbuf).unwrap();
        assert!(n > 0);
        read_total += n;
    }
    let mut peer_conn = writer_initial.join().unwrap();

    // 2. Application closes `client_conn` (`close_conn()`), setting `reset_on_data = true`
    let packets_before_close = pair.total_packets();
    client_conn.close_conn().unwrap();

    // 3. Peer ignores close and keeps sending 64 KiB chunks -> must receive RST within < 500ms and < 5000 packets!
    let start = Instant::now();
    peer_conn
        .set_write_deadline(Some(Instant::now() + Duration::from_secs(2)))
        .unwrap();
    let chunk = vec![0x77u8; 64 * 1024];
    let mut write_err = None;
    for _ in 0..512 {
        if let Err(e) = peer_conn.write_all(&chunk) {
            write_err = Some(e);
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }
    let elapsed = start.elapsed();
    let e = write_err.expect("expected peer write to fail with RST after client close_conn");
    assert_ne!(
        e.kind(),
        io::ErrorKind::TimedOut,
        "peer write timed out instead of receiving RST: {e}"
    );
    assert!(
        elapsed < Duration::from_millis(500),
        "expected peer reset within 500ms, took {elapsed:?}"
    );

    let delta_packets = pair.total_packets() - packets_before_close;
    assert!(
        delta_packets < 5000,
        "expected < 5000 packets after close (no ACK storm), saw {delta_packets}"
    );

    // Wait briefly for in-flight packets to settle, then verify zero ongoing ping-pong traffic!
    thread::sleep(Duration::from_millis(40));
    let settled_start = pair.total_packets();
    thread::sleep(Duration::from_millis(40));
    let settled_end = pair.total_packets();
    assert_eq!(
        settled_end, settled_start,
        "expected zero packet traffic after RST teardown"
    );

    pair.shutdown();
}

#[test]
fn test_h_go_reset_takes_the_acknowledged_sequence() {
    let pair = PeerPair::new(None, None, "cubic", 1500);
    let peer_addr: SocketAddr = "10.0.0.2:8443".parse().unwrap();
    let listener = pair.server_stack.listen_tcp(peer_addr).unwrap();

    let accept_thread = thread::spawn(move || listener.accept_tcp().unwrap());
    let ctx = CancelToken::new();
    let mut client_conn = pair
        .client_stack
        .dial_tcp(&ctx, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), peer_addr)
        .unwrap();
    let mut peer_conn = accept_thread.join().unwrap();

    // 1. Stream 8 MiB from peer -> client so sequence space advances well beyond ISN
    let initial_bytes = 8 * 1024 * 1024;
    let writer_initial = thread::spawn(move || {
        let chunk = vec![0x33u8; 64 * 1024];
        let mut rem = initial_bytes;
        while rem > 0 {
            let step = rem.min(chunk.len());
            peer_conn.write_all(&chunk[..step]).unwrap();
            rem -= step;
        }
        peer_conn
    });

    let mut read_total = 0usize;
    let mut rbuf = vec![0u8; 64 * 1024];
    while read_total < initial_bytes {
        let n = client_conn.read(&mut rbuf).unwrap();
        assert!(n > 0);
        read_total += n;
    }
    let mut peer_conn = writer_initial.join().unwrap();

    // Track the latest `ack_number` emitted by peer -> client, AND drop EVERY `FIN` from client -> peer!
    let last_peer_ack = Arc::new(Mutex::new(None::<u32>));
    {
        let last_peer_ack = Arc::clone(&last_peer_ack);
        pair.s2c.set_filter(Some(Arc::new(move |pkt: Vec<u8>| {
            if let Some(parsed) = parse_forward_packet(&pkt) {
                if parsed.protocol == TCP_PROTOCOL_NUMBER {
                    let tcp = Tcp::new(parsed.transport_slice(&pkt));
                    if tcp.flags().contains(TcpFlags::ACK) {
                        *last_peer_ack.lock() = Some(tcp.ack_number());
                    }
                }
            }
            vec![pkt]
        })));
    }

    let dropped_fins = Arc::new(AtomicUsize::new(0));
    let rst_seqs = Arc::new(Mutex::new(Vec::<u32>::new()));
    {
        let dropped_fins = Arc::clone(&dropped_fins);
        let rst_seqs = Arc::clone(&rst_seqs);
        pair.c2s.set_filter(Some(Arc::new(move |pkt: Vec<u8>| {
            if let Some(parsed) = parse_forward_packet(&pkt) {
                if parsed.protocol == TCP_PROTOCOL_NUMBER {
                    let tcp = Tcp::new(parsed.transport_slice(&pkt));
                    if tcp.flags().contains(TcpFlags::FIN) {
                        dropped_fins.fetch_add(1, Ordering::Relaxed);
                        return Vec::new();
                    }
                    if tcp.flags().contains(TcpFlags::RST) {
                        rst_seqs.lock().push(tcp.sequence_number());
                    }
                }
            }
            vec![pkt]
        })));
    }

    // 2. Close `client_conn`: its FIN is dropped by the filter, so peer stays ESTABLISHED
    //    expecting `seq == peer_ack_number` (1 byte BELOW client's post-FIN sendNext!).
    let packets_before_close = pair.total_packets();
    client_conn.close_conn().unwrap();

    // Give engine a moment to emit (and drop) the initial FIN
    let fin_wait = Instant::now() + Duration::from_millis(200);
    while dropped_fins.load(Ordering::Relaxed) == 0 && Instant::now() < fin_wait {
        thread::sleep(Duration::from_millis(2));
    }
    assert!(
        dropped_fins.load(Ordering::Relaxed) >= 1,
        "expected at least 1 FIN packet to be dropped"
    );

    // 3. Peer keeps writing -> client emits RST at `tcp_hdr.ack_number()`, which matches peer's exact `rcv_nxt`!
    let start = Instant::now();
    peer_conn
        .set_write_deadline(Some(Instant::now() + Duration::from_secs(2)))
        .unwrap();
    let chunk = vec![0x99u8; 64 * 1024];
    let mut write_err = None;
    for _ in 0..512 {
        if let Err(e) = peer_conn.write_all(&chunk) {
            write_err = Some(e);
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }
    let elapsed = start.elapsed();
    let e = write_err.expect("expected peer write to fail with RST despite dropped FIN");
    assert_ne!(e.kind(), io::ErrorKind::TimedOut);
    assert!(
        elapsed < Duration::from_millis(500),
        "expected immediate reset without challenge-ACK loop (< 500ms), took {elapsed:?}"
    );
    assert!(pair.total_packets() - packets_before_close < 5000);

    let expected_seq = last_peer_ack
        .lock()
        .expect("peer sent ACK carrying expected sequence");
    let emitted_rsts = rst_seqs.lock().clone();
    assert!(
        !emitted_rsts.is_empty(),
        "expected client to emit at least one RST"
    );
    assert!(
        emitted_rsts.contains(&expected_seq),
        "expected RST sequence {expected_seq} (peer's ack_number), got {emitted_rsts:?}"
    );

    pair.shutdown();
}

// ============================================================================
// 3. Exact UDP Regression Tests (`stack_go_udp_test.go` 1:1)
// ============================================================================

struct UnavailableAddrPort;

impl Port for UnavailableAddrPort {
    fn port_id(&self) -> usize {
        999_999
    }

    fn port_addresses(&self) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) {
        // Intentionally unavailable for IPv4/IPv6 so Flow falls through to Accept while keeping verdict!
        (None, None)
    }

    fn port_mtu(&self) -> u32 {
        1500
    }

    fn attach_return(&self, _return_path: Arc<dyn Return>) -> TunResult<()> {
        Ok(())
    }

    fn detach_return(&self, _return_id: usize) -> TunResult<()> {
        Ok(())
    }

    fn write_packets(&self, _packets: &[Vec<u8>]) -> TunResult<()> {
        Ok(())
    }
}

struct ImmediateCloseTracker {
    attached: AtomicBool,
    closed_tx: Mutex<Option<mpsc::SyncSender<FlowCloseReason>>>,
}

impl FlowTracker for ImmediateCloseTracker {
    fn attach_flow(&self, _handle: Arc<dyn FlowHandle>) {
        self.attached.store(true, Ordering::Release);
    }

    fn count_forward(&self, _n: usize) {}
    fn count_reverse(&self, _n: usize) {}
    fn flow_established(&self) {}

    fn close_flow(&self, reason: FlowCloseReason) {
        if let Some(tx) = self.closed_tx.lock().take() {
            let _ = tx.send(reason);
        }
    }
}

struct ImmediateCloseUdpHandler {
    port: Arc<dyn Port>,
    tracker: Arc<ImmediateCloseTracker>,
    finished: Arc<(Mutex<bool>, parking_lot::Condvar)>,
}

impl Handler for ImmediateCloseUdpHandler {
    fn judge_flow(
        &self,
        _protocol: u8,
        _source: SocketAddr,
        _destination: SocketAddr,
        _first_packet: &[u8],
    ) -> FlowVerdict {
        let tracker = Arc::clone(&self.tracker);
        let finished = Arc::clone(&self.finished);
        FlowVerdict {
            action: FlowAction::Flow,
            port: Some(Arc::clone(&self.port)),
            destination: None,
            udp_timeout: Some(Duration::from_secs(30)),
            new_tracker: Some(Arc::new(move || {
                // Mirror Go `TestGoUDPSessionImmediateClose`: delay up to 50ms unless `finished`
                // already fired, catching any buggy implementation that spawns `new_packet_connection_ex`
                // before `new_tracker()` + `attach_flow()` complete!
                let mut done = finished.0.lock();
                if !*done {
                    let _ = finished.1.wait_for(&mut done, Duration::from_millis(50));
                }
                tracker.clone() as Arc<dyn FlowTracker>
            })),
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

    fn new_packet_connection_ex(
        &self,
        _ctx: CancelToken,
        conn: Arc<dyn UdpPacketConn>,
        _source: Socksaddr,
        _destination: Socksaddr,
        on_close: Option<CloseHandlerFunc>,
    ) {
        let _ = conn.close_conn();
        if let Some(cb) = on_close {
            cb(None);
        }
        *self.finished.0.lock() = true;
        self.finished.1.notify_all();
    }
}

#[test]
fn test_go_udp_session_immediate_close() {
    let (closed_tx, closed_rx) = mpsc::sync_channel(1);
    let tracker = Arc::new(ImmediateCloseTracker {
        attached: AtomicBool::new(false),
        closed_tx: Mutex::new(Some(closed_tx)),
    });
    let finished = Arc::new((Mutex::new(false), parking_lot::Condvar::new()));
    let handler = Arc::new(ImmediateCloseUdpHandler {
        port: Arc::new(UnavailableAddrPort),
        tracker: Arc::clone(&tracker),
        finished: Arc::clone(&finished),
    });

    let tun = MemoryTun::new(MemoryTunOptions::default());
    let tun_opts = Options {
        mtu: 1500,
        inet4_address: vec![IpPrefix::v4(Ipv4Addr::new(10, 0, 0, 1), 24)],
        ..Options::default()
    };
    let mut stack_opts = StackOptions::new(tun, tun_opts);
    stack_opts.handler = Some(handler);

    let stack = GoStack::new(stack_opts).unwrap();
    stack.start().unwrap();

    let pkt = encode_udp_packet(
        "10.0.0.2:50000".parse().unwrap(),
        "198.51.100.1:53".parse().unwrap(),
        b"immediate-close-check",
        1,
    )
    .unwrap();
    stack.inject_packet(&pkt).unwrap();

    let reason = closed_rx
        .recv_timeout(Duration::from_secs(1))
        .expect("tracker.close_flow was not called within 1s");
    assert!(
        tracker.attached.load(Ordering::Acquire),
        "attach_flow MUST run before new_packet_connection_ex can close the session"
    );
    assert_eq!(reason, FlowCloseReason::Finished);
    assert!(*finished.0.lock());

    stack.close().unwrap();
}

#[test]
fn test_go_udp_receive_budget() {
    let tun = MemoryTun::new(MemoryTunOptions::default());
    let tun_opts = Options {
        mtu: 1500,
        inet4_address: vec![IpPrefix::v4(Ipv4Addr::new(10, 0, 0, 1), 24)],
        ..Options::default()
    };
    let stack = GoStack::new(StackOptions::new(tun, tun_opts)).unwrap();
    stack.start().unwrap();

    for payload_size in [0usize, 1usize] {
        let target_addr: SocketAddr = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            15000 + payload_size as u16,
        );
        let barrier_addr: SocketAddr = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            16000 + payload_size as u16,
        );

        let sock = stack.listen_udp(target_addr).unwrap();
        let barrier_sock = stack.listen_udp(barrier_addr).unwrap();

        // Clamps to GO_UDP_RECEIVE_MINIMUM (2304 bytes)
        sock.set_read_buffer(1).unwrap();

        let peer_addr: SocketAddr = "198.51.100.25:42424".parse().unwrap();
        let payload = vec![0xABu8; payload_size];
        let mut burst = Vec::with_capacity(201);
        for i in 0..200u16 {
            burst.push(encode_udp_packet(peer_addr, target_addr, &payload, i + 1).unwrap());
        }
        burst.push(encode_udp_packet(peer_addr, barrier_addr, b"barrier", 999).unwrap());
        stack.inject_packets(&burst).unwrap();

        // Wait on barrier socket so we know all 200 packets were processed by GoEngine
        barrier_sock
            .set_read_deadline(Some(Instant::now() + Duration::from_secs(1)))
            .unwrap();
        let (barrier_pkt, _) = barrier_sock.wait_read_packet().unwrap();
        assert_eq!(barrier_pkt.as_slice(), b"barrier");

        // Drain `sock` non-blockingly / with short timeout
        sock.set_read_deadline(Some(Instant::now() + Duration::from_millis(15)))
            .unwrap();
        let mut received = 0usize;
        let mut buf = [0u8; 64];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            assert_eq!(n, payload_size);
            assert_eq!(from, peer_addr);
            received += 1;
        }
        assert!(
            received > 0 && received < 200,
            "payload_size={payload_size}: expected 0 < received < 200 under minimum receive budget, got {received}"
        );

        // Verify receive budget is restored once queued datagrams have been drained!
        let restored_msg = b"capacity restored after reading";
        let after_pkt = encode_udp_packet(peer_addr, target_addr, restored_msg, 1001).unwrap();
        stack.inject_packet(&after_pkt).unwrap();

        sock.set_read_deadline(Some(Instant::now() + Duration::from_secs(1)))
            .unwrap();
        let (restored_buf, restored_from) = sock.wait_read_packet().unwrap();
        assert_eq!(restored_buf.as_slice(), restored_msg);
        assert_eq!(restored_from, Socksaddr::Ip(peer_addr));

        sock.close().unwrap();
        barrier_sock.close().unwrap();
    }

    // Also verify DNS hijack dispatch (`new_dns_packet` + `DnsReplyWriter`)!
    let (dns_tx, dns_rx) = mpsc::channel();
    struct DnsTestHandler(mpsc::Sender<Vec<u8>>);
    impl Handler for DnsTestHandler {
        fn new_dns_packet(
            &self,
            payload: &[u8],
            source: Socksaddr,
            _destination: Socksaddr,
            writer: Arc<dyn PacketWriter>,
        ) {
            let _ = self.0.send(payload.to_vec());
            let _ = writer.write_packet(b"dns-reply-bytes", &source);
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
        fn new_packet_connection_ex(
            &self,
            _ctx: CancelToken,
            _conn: Arc<dyn UdpPacketConn>,
            _source: Socksaddr,
            _destination: Socksaddr,
            _on_close: Option<CloseHandlerFunc>,
        ) {
        }
    }
    stack.close().unwrap();

    let dns_tun = MemoryTun::new(MemoryTunOptions::default());
    let dns_tun_opts = Options {
        mtu: 1500,
        inet4_address: vec![IpPrefix::v4(Ipv4Addr::new(172, 19, 0, 1), 30)],
        dns_mode: DNS_MODE_HIJACK.to_string(),
        dns_address: vec![IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2))],
        ..Options::default()
    };
    let mut dns_stack_opts = StackOptions::new(Arc::clone(&dns_tun) as _, dns_tun_opts);
    dns_stack_opts.handler = Some(Arc::new(DnsTestHandler(dns_tx)));
    let dns_stack = GoStack::new(dns_stack_opts).unwrap();
    dns_stack.start().unwrap();

    let query_pkt = encode_udp_packet(
        "172.19.0.1:51234".parse().unwrap(),
        "172.19.0.2:53".parse().unwrap(),
        b"dns-query",
        77,
    )
    .unwrap();
    dns_stack.inject_packet(&query_pkt).unwrap();
    let got_q = dns_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    assert_eq!(got_q, b"dns-query");
    let reply_raw = dns_tun
        .pop_outbound(Some(Duration::from_secs(1)))
        .expect("expected DNS reply packet on MemoryTun");
    let parsed_rep = parse_forward_packet(&reply_raw).unwrap();
    assert_eq!(
        Udp::new(parsed_rep.transport_slice(&reply_raw)).payload(),
        b"dns-reply-bytes"
    );
    dns_stack.close().unwrap();
}

// ============================================================================
// 4. System `TcpNat` & Resilient Accept Loop Regression Tests
// ============================================================================

#[test]
fn test_system_tcp_nat_bidirectional_ipv4_and_ipv6() {
    // 1. IPv4 bidirectional rewrite + checksum verification + timeout sweep
    let nat4 = TcpNat::new_unmanaged(Duration::from_secs(60));
    nat4.set_listener_port(31234);

    let orig_src4: SocketAddr = "172.19.0.1:54321".parse().unwrap();
    let orig_dst4: SocketAddr = "93.184.216.34:443".parse().unwrap();
    let listen_ip4 = Ipv4Addr::new(172, 19, 0, 1);
    let nat_client_ip4 = Ipv4Addr::new(172, 19, 0, 2);

    let mut syn4 = build_tcp_ipv4_packet(
        Ipv4Addr::new(172, 19, 0, 1),
        Ipv4Addr::new(93, 184, 216, 34),
        54321,
        443,
        1000,
        0,
        TcpFlags::SYN,
        b"",
    );
    assert!(nat4
        .rewrite_packet(
            &mut syn4,
            IpAddr::V4(listen_ip4),
            IpAddr::V4(nat_client_ip4),
            &[],
            false,
        )
        .unwrap());

    let ip4_after = Ipv4::new(&syn4);
    assert!(ip4_after.is_checksum_valid());
    assert_eq!(ip4_after.source_addr(), nat_client_ip4);
    assert_eq!(ip4_after.destination_addr(), listen_ip4);
    let tcp4_after = Tcp::new(ip4_after.payload());
    let allocated_nat_port = tcp4_after.source_port();
    assert!(allocated_nat_port >= 10_000);
    assert_eq!(tcp4_after.destination_port(), 31234);
    assert_eq!(
        tcp4_after.compute_wire_checksum(&nat_client_ip4.octets(), &listen_ip4.octets()),
        tcp4_after.checksum()
    );

    // LookupBack returns original client/target tuple!
    let sess = nat4
        .lookup_back(allocated_nat_port, TcpFlags::empty())
        .unwrap();
    assert_eq!(sess.source, orig_src4);
    assert_eq!(sess.destination, orig_dst4);

    // Reverse SYN-ACK from local listener -> rewritten back to `93.184.216.34:443 -> 172.19.0.1:54321`!
    let mut synack4 = build_tcp_ipv4_packet(
        listen_ip4,
        nat_client_ip4,
        31234,
        allocated_nat_port,
        2000,
        1001,
        TcpFlags::SYN | TcpFlags::ACK,
        b"hi",
    );
    assert!(nat4
        .rewrite_packet(
            &mut synack4,
            IpAddr::V4(listen_ip4),
            IpAddr::V4(nat_client_ip4),
            &[],
            false,
        )
        .unwrap());
    let rev_ip4 = Ipv4::new(&synack4);
    assert!(rev_ip4.is_checksum_valid());
    assert_eq!(rev_ip4.source_addr(), Ipv4Addr::new(93, 184, 216, 34));
    assert_eq!(rev_ip4.destination_addr(), Ipv4Addr::new(172, 19, 0, 1));
    let rev_tcp4 = Tcp::new(rev_ip4.payload());
    assert_eq!(rev_tcp4.source_port(), 443);
    assert_eq!(rev_tcp4.destination_port(), 54321);
    assert_eq!(
        rev_tcp4.compute_wire_checksum(
            &Ipv4Addr::new(93, 184, 216, 34).octets(),
            &Ipv4Addr::new(172, 19, 0, 1).octets()
        ),
        rev_tcp4.checksum()
    );

    // Expire session via `check_timeout_at`
    assert_eq!(nat4.active_session_count(), 1);
    nat4.check_timeout_at(Instant::now() + Duration::from_secs(65));
    assert_eq!(nat4.active_session_count(), 0);

    // 2. IPv6 bidirectional rewrite + checksum verification
    let nat6 = TcpNat::new_unmanaged(Duration::from_secs(60));
    nat6.set_listener_port(41234);
    let listen_ip6: Ipv6Addr = "fd00::1".parse().unwrap();
    let nat_client_ip6: Ipv6Addr = "fd00::2".parse().unwrap();
    let dst_ip6: Ipv6Addr = "2001:4860:4860::8888".parse().unwrap();

    let mut syn6 =
        build_tcp_ipv6_packet(listen_ip6, dst_ip6, 55111, 443, 10, 0, TcpFlags::SYN, b"");
    assert!(nat6
        .rewrite_packet(
            &mut syn6,
            IpAddr::V6(listen_ip6),
            IpAddr::V6(nat_client_ip6),
            &[],
            false,
        )
        .unwrap());
    let ip6_after = Ipv6::new(&syn6);
    assert_eq!(ip6_after.source_addr(), nat_client_ip6);
    assert_eq!(ip6_after.destination_addr(), listen_ip6);
    let tcp6_after = Tcp::new(ip6_after.payload());
    let nat_port6 = tcp6_after.source_port();
    assert_eq!(tcp6_after.destination_port(), 41234);
    assert_eq!(
        tcp6_after.compute_wire_checksum(&nat_client_ip6.octets(), &listen_ip6.octets()),
        tcp6_after.checksum()
    );

    let mut synack6 = build_tcp_ipv6_packet(
        listen_ip6,
        nat_client_ip6,
        41234,
        nat_port6,
        20,
        11,
        TcpFlags::SYN | TcpFlags::ACK,
        b"",
    );
    assert!(nat6
        .rewrite_packet(
            &mut synack6,
            IpAddr::V6(listen_ip6),
            IpAddr::V6(nat_client_ip6),
            &[],
            false,
        )
        .unwrap());
    let rev_ip6 = Ipv6::new(&synack6);
    assert_eq!(rev_ip6.source_addr(), dst_ip6);
    assert_eq!(rev_ip6.destination_addr(), listen_ip6);
    let rev_tcp6 = Tcp::new(rev_ip6.payload());
    assert_eq!(rev_tcp6.source_port(), 443);
    assert_eq!(rev_tcp6.destination_port(), 55111);
    assert_eq!(
        rev_tcp6.compute_wire_checksum(&dst_ip6.octets(), &listen_ip6.octets()),
        rev_tcp6.checksum()
    );
}

#[test]
fn test_h_system_accept_loop_recreates_listener() {
    let ctx = CancelToken::new();
    let nat4 = TcpNat::new_unmanaged(Duration::from_secs(60));
    let (accepted_tx, accepted_rx) = mpsc::channel();
    let handler = Arc::new(EchoServerHandler {
        accepted: accepted_tx,
    });

    let acceptor = SystemTcpAcceptor::new(SystemTcpAcceptorOptions {
        context: ctx.clone(),
        inet4_address: Some(Ipv4Addr::LOCALHOST),
        tcp_nat4: Some(Arc::clone(&nat4)),
        handler: Some(handler),
        temp_backoff_base: Duration::from_millis(2),
        temp_backoff_max: Duration::from_millis(10),
        ..SystemTcpAcceptorOptions::default()
    });

    acceptor.start_tcp_listener(false).unwrap();
    let initial_port = acceptor.current_tcp_port(false);
    assert_ne!(initial_port, 0);
    assert_eq!(nat4.listener_port(), initial_port);

    // 1. Transient error (`EMFILE`) backs off and retries WITHOUT recreating the listener!
    acceptor.inject_accept_error(false, io::Error::from_raw_os_error(libc::EMFILE));
    let retry_deadline = Instant::now() + Duration::from_secs(1);
    while acceptor.transient_retries() == 0 && Instant::now() < retry_deadline {
        thread::sleep(Duration::from_millis(2));
    }
    assert!(acceptor.transient_retries() >= 1);
    assert_eq!(acceptor.tcp_recoveries(), 0);
    assert_eq!(acceptor.current_tcp_port(false), initial_port);

    // 2. Close active listener behind the stack's back (`s.tcpListener.Close()` parity)!
    acceptor.close_active_listener(false);

    let recover_deadline = Instant::now() + Duration::from_secs(2);
    while acceptor.tcp_recoveries() == 0 && Instant::now() < recover_deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(acceptor.tcp_recoveries(), 1);

    let new_port = acceptor.current_tcp_port(false);
    assert_ne!(new_port, 0);
    assert_eq!(
        nat4.listener_port(),
        new_port,
        "TcpNat target port must be atomically updated to recreated listener port"
    );

    // 3. Dial the newly recreated listener (pre-registering NAT mapping on a bound local socket)
    //    to prove the recreated listener is live, accepting, and dispatching original destinations!
    let (mut client_sock, expected_dst) = bind_and_connect_via_nat(new_port, &nat4);
    let (mut srv_conn, src, dst) = accepted_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("recreated listener did not dispatch accepted stream to Handler");
    assert_eq!(
        src,
        Socksaddr::Ip("10.10.10.5:43210".parse::<SocketAddr>().unwrap())
    );
    assert_eq!(dst, Socksaddr::Ip(expected_dst));

    client_sock.write_all(b"ping-after-recreate").unwrap();
    let mut got = [0u8; 19];
    srv_conn.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"ping-after-recreate");

    acceptor.close();
}

#[test]
fn test_h_system_accept_loop_quiet_on_close() {
    let ctx = CancelToken::new();
    let nat4 = TcpNat::new_unmanaged(Duration::from_secs(60));
    let acceptor = SystemTcpAcceptor::new(SystemTcpAcceptorOptions {
        context: ctx,
        inet4_address: Some(Ipv4Addr::LOCALHOST),
        tcp_nat4: Some(nat4),
        ..SystemTcpAcceptorOptions::default()
    });

    acceptor.start_tcp_listener(false).unwrap();
    assert_ne!(acceptor.current_tcp_port(false), 0);

    // Mark stack closing BEFORE closing active listener (`TestH_SystemAcceptLoopQuietOnClose` parity)
    acceptor.mark_closing();
    acceptor.close_active_listener(false);

    thread::sleep(Duration::from_millis(50));
    assert_eq!(
        acceptor.tcp_recoveries(),
        0,
        "closing stack must NOT recreate listener"
    );
    acceptor.close();
}

// ============================================================================
// Packet Construction & Socket Helpers for Tests
// ============================================================================

#[cfg(unix)]
fn bind_and_connect_via_nat(listener_port: u16, nat4: &TcpNat) -> (TcpStream, SocketAddr) {
    use std::os::fd::FromRawFd;

    for attempt in 0..32u16 {
        let orig_src: SocketAddr = "10.10.10.5:43210".parse().unwrap();
        let orig_dst: SocketAddr =
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443 + attempt);
        let nat_port = nat4.lookup(orig_src, orig_dst, TcpFlags::SYN);
        assert_ne!(nat_port, 0);

        unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
            assert!(fd >= 0);
            let one: libc::c_int = 1;
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                (&raw const one).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );

            let mut local_sin: libc::sockaddr_in = std::mem::zeroed();
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            {
                local_sin.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
            }
            local_sin.sin_family = libc::AF_INET as _;
            local_sin.sin_port = nat_port.to_be();
            local_sin.sin_addr.s_addr = u32::from(Ipv4Addr::LOCALHOST).to_be();

            if libc::bind(
                fd,
                (&raw const local_sin).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            ) != 0
            {
                libc::close(fd);
                continue;
            }

            let mut dst_sin = local_sin;
            dst_sin.sin_port = listener_port.to_be();
            if libc::connect(
                fd,
                (&raw const dst_sin).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            ) == 0
            {
                return (TcpStream::from_raw_fd(fd), orig_dst);
            }
            libc::close(fd);
        }
    }
    panic!("failed to bind local NAT port and connect to recreated listener");
}

fn build_icmpv4_frag_needed(orig_pkt: &[u8], next_hop_mtu: u16) -> Option<Vec<u8>> {
    if ip_version(orig_pkt) != 4 {
        return None;
    }
    let ip = Ipv4::new_checked(orig_pkt)?;
    let quoted_len = orig_pkt.len().min((ip.header_length() as usize) + 32);
    let total_len = IPV4_MINIMUM_SIZE + 8 + quoted_len;
    let mut out = vec![0u8; total_len];
    {
        let mut resp_ip = Ipv4Mut::new(&mut out[..IPV4_MINIMUM_SIZE]);
        resp_ip.encode(&Ipv4Fields {
            total_length: total_len as u16,
            id: 99,
            ttl: 64,
            protocol: 1,
            src_addr: ip.destination_addr(),
            dst_addr: ip.source_addr(),
            ..Ipv4Fields::default()
        });
        let ip_csum = resp_ip.compute_wire_checksum();
        resp_ip.set_checksum(ip_csum);
    }
    out[IPV4_MINIMUM_SIZE] = 3; // Destination Unreachable
    out[IPV4_MINIMUM_SIZE + 1] = 4; // Fragmentation Needed & DF Set
    out[IPV4_MINIMUM_SIZE + 6..IPV4_MINIMUM_SIZE + 8].copy_from_slice(&next_hop_mtu.to_be_bytes());
    out[IPV4_MINIMUM_SIZE + 8..].copy_from_slice(&orig_pkt[..quoted_len]);
    let icmp_csum = !checksum::checksum(&out[IPV4_MINIMUM_SIZE..], 0);
    out[IPV4_MINIMUM_SIZE + 2..IPV4_MINIMUM_SIZE + 4].copy_from_slice(&icmp_csum.to_be_bytes());
    Some(out)
}

fn build_icmpv4_echo_request(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    ident: u16,
    seq: u16,
    payload: &[u8],
) -> Vec<u8> {
    let icmp_len = 8 + payload.len();
    let total_len = IPV4_MINIMUM_SIZE + icmp_len;
    let mut buf = vec![0u8; total_len];
    {
        let mut ip = Ipv4Mut::new(&mut buf[..IPV4_MINIMUM_SIZE]);
        ip.encode(&Ipv4Fields {
            total_length: total_len as u16,
            id: 1,
            ttl: 64,
            protocol: 1,
            src_addr: src,
            dst_addr: dst,
            ..Ipv4Fields::default()
        });
        let ip_csum = ip.compute_wire_checksum();
        ip.set_checksum(ip_csum);
    }
    buf[IPV4_MINIMUM_SIZE] = 8; // Echo Request
    buf[IPV4_MINIMUM_SIZE + 1] = 0;
    buf[IPV4_MINIMUM_SIZE + 4..IPV4_MINIMUM_SIZE + 6].copy_from_slice(&ident.to_be_bytes());
    buf[IPV4_MINIMUM_SIZE + 6..IPV4_MINIMUM_SIZE + 8].copy_from_slice(&seq.to_be_bytes());
    buf[IPV4_MINIMUM_SIZE + 8..].copy_from_slice(payload);
    let icmp_csum = !checksum::checksum(&buf[IPV4_MINIMUM_SIZE..], 0);
    buf[IPV4_MINIMUM_SIZE + 2..IPV4_MINIMUM_SIZE + 4].copy_from_slice(&icmp_csum.to_be_bytes());
    buf
}

#[allow(clippy::too_many_arguments)]
fn build_tcp_ipv4_packet(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: TcpFlags,
    payload: &[u8],
) -> Vec<u8> {
    let tcp_len = TCP_MINIMUM_SIZE + payload.len();
    let total_len = IPV4_MINIMUM_SIZE + tcp_len;
    let mut buf = vec![0u8; total_len];
    {
        let mut ip = Ipv4Mut::new(&mut buf[..IPV4_MINIMUM_SIZE]);
        ip.encode(&Ipv4Fields {
            total_length: total_len as u16,
            id: 7,
            ttl: 64,
            protocol: TCP_PROTOCOL_NUMBER,
            src_addr: src_ip,
            dst_addr: dst_ip,
            ..Ipv4Fields::default()
        });
        let ip_csum = ip.compute_wire_checksum();
        ip.set_checksum(ip_csum);
    }
    buf[IPV4_MINIMUM_SIZE + TCP_MINIMUM_SIZE..].copy_from_slice(payload);
    {
        let mut tcp = TcpMut::new(&mut buf[IPV4_MINIMUM_SIZE..]);
        tcp.encode(&TcpFields {
            src_port,
            dst_port,
            seq_num: seq,
            ack_num: ack,
            data_offset: TCP_MINIMUM_SIZE as u8,
            flags,
            window_size: 65535,
            checksum: 0,
            urgent_pointer: 0,
        });
        let csum = tcp.compute_wire_checksum(&src_ip.octets(), &dst_ip.octets());
        tcp.set_checksum(csum);
    }
    buf
}

#[allow(clippy::too_many_arguments)]
fn build_tcp_ipv6_packet(
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: TcpFlags,
    payload: &[u8],
) -> Vec<u8> {
    let tcp_len = TCP_MINIMUM_SIZE + payload.len();
    let total_len = IPV6_MINIMUM_SIZE + tcp_len;
    let mut buf = vec![0u8; total_len];
    {
        let mut ip = Ipv6Mut::new(&mut buf[..IPV6_MINIMUM_SIZE]);
        ip.encode(&Ipv6Fields {
            payload_length: tcp_len as u16,
            transport_protocol: TCP_PROTOCOL_NUMBER,
            hop_limit: 64,
            src_addr: src_ip,
            dst_addr: dst_ip,
            ..Ipv6Fields::default()
        });
    }
    buf[IPV6_MINIMUM_SIZE + TCP_MINIMUM_SIZE..].copy_from_slice(payload);
    {
        let mut tcp = TcpMut::new(&mut buf[IPV6_MINIMUM_SIZE..]);
        tcp.encode(&TcpFields {
            src_port,
            dst_port,
            seq_num: seq,
            ack_num: ack,
            data_offset: TCP_MINIMUM_SIZE as u8,
            flags,
            window_size: 65535,
            checksum: 0,
            urgent_pointer: 0,
        });
        let csum = tcp.compute_wire_checksum(&src_ip.octets(), &dst_ip.octets());
        tcp.set_checksum(csum);
    }
    buf
}
