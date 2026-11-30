use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use sing_tun_core::{
    default_interface_finder, default_logger, CancelToken, CloseHandlerFunc, Handler,
    InterfaceFinder, IpPrefix, NATFiltering, NATMapping, NetInterface, PacketWriter, Result,
    Socksaddr, TcpStreamConn, UdpPacketConn,
};
use sing_tun_flow::{
    UDPEgress, UDPEgressConn, UDPEgressOptions, UDPEgressSpec, UDPNat, UDPNatOptions,
};

struct RecordingWriter {
    sent: Mutex<Vec<(Vec<u8>, Socksaddr)>>,
}

impl RecordingWriter {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            sent: Mutex::new(Vec::new()),
        })
    }

    fn take(&self) -> Vec<(Vec<u8>, Socksaddr)> {
        std::mem::take(&mut *self.sent.lock())
    }
}

impl PacketWriter for RecordingWriter {
    fn write_packet(&self, payload: &[u8], destination: &Socksaddr) -> Result<()> {
        self.sent
            .lock()
            .push((payload.to_vec(), destination.clone()));
        Ok(())
    }
}

struct ChannelUdpHandler {
    tx: Mutex<mpsc::Sender<Arc<dyn UdpPacketConn>>>,
}

impl Handler for ChannelUdpHandler {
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
        _on_close: Option<CloseHandlerFunc>,
    ) {
        let _ = self.tx.lock().send(conn);
    }
}

#[test]
fn test_udp_nat_all_3x3_mapping_and_filtering_matrix_ipv4_and_ipv6() {
    let mappings = [
        NATMapping::EndpointIndependent,
        NATMapping::AddressDependent,
        NATMapping::AddressAndPortDependent,
    ];
    let filterings = [
        NATFiltering::EndpointIndependent,
        NATFiltering::AddressDependent,
        NATFiltering::AddressAndPortDependent,
    ];

    for &mapping in &mappings {
        for &filtering in &filterings {
            for ipv6 in [false, true] {
                let writer = RecordingWriter::new();
                let (tx, rx) = mpsc::channel();
                let handler = Arc::new(ChannelUdpHandler { tx: Mutex::new(tx) });
                let writer_for_prep = writer.clone();

                let nat = UDPNat::new(UDPNatOptions {
                    handler: Some(handler),
                    prepare: Some(Arc::new(move |_src, _dst, _ud| {
                        Some((CancelToken::new(), writer_for_prep.clone(), None))
                    })),
                    timeout: Duration::from_secs(30),
                    shared: true,
                    mapping,
                    filtering,
                    max_size: 256,
                    interface_finder: None,
                });
                nat.start().expect("start UDPNat");

                let (source, peers): (Socksaddr, [Socksaddr; 5]) = if !ipv6 {
                    let ip1 = Ipv4Addr::new(203, 0, 113, 1);
                    let ip2 = Ipv4Addr::new(203, 0, 113, 2);
                    let ip3 = Ipv4Addr::new(203, 0, 113, 3);
                    (
                        Socksaddr::from_v4(Ipv4Addr::new(198, 18, 0, 2), 50000),
                        [
                            Socksaddr::from_v4(ip1, 20000),
                            Socksaddr::from_v4(ip1, 20001),
                            Socksaddr::from_v4(ip2, 20002),
                            Socksaddr::from_v4(ip1, 20003),
                            Socksaddr::from_v4(ip3, 20004),
                        ],
                    )
                } else {
                    let ip1: Ipv6Addr = "2001:db8::1".parse().unwrap();
                    let ip2: Ipv6Addr = "2001:db8::2".parse().unwrap();
                    let ip3: Ipv6Addr = "2001:db8::3".parse().unwrap();
                    (
                        Socksaddr::from_v6("fd00::2".parse().unwrap(), 50000),
                        [
                            Socksaddr::from_v6(ip1, 20000),
                            Socksaddr::from_v6(ip1, 20001),
                            Socksaddr::from_v6(ip2, 20002),
                            Socksaddr::from_v6(ip1, 20003),
                            Socksaddr::from_v6(ip3, 20004),
                        ],
                    )
                };

                // Send outbound packets to peers[0], peers[1] (same IP, diff port), peers[2] (diff IP)
                let mut first_conn: Option<Arc<dyn UdpPacketConn>> = None;
                for (index, peer) in peers[..3].iter().enumerate() {
                    let payload = [index as u8 + 1];
                    nat.new_packet(&[&payload], source.clone(), peer.clone(), None);

                    let expect_new_session = index == 0
                        || mapping == NATMapping::AddressAndPortDependent
                        || (mapping == NATMapping::AddressDependent && index == 2);

                    let conn = if expect_new_session {
                        rx.recv_timeout(Duration::from_secs(1)).unwrap_or_else(|_| {
                            panic!(
                                "missing expected independent UDP session: mapping={mapping:?} filtering={filtering:?} ipv6={ipv6} idx={index}"
                            )
                        })
                    } else {
                        assert!(
                            rx.recv_timeout(Duration::from_millis(20)).is_err(),
                            "unexpected new UDP session created: mapping={mapping:?} idx={index}"
                        );
                        first_conn.clone().unwrap()
                    };

                    if index == 0 {
                        first_conn = Some(conn.clone());
                    }

                    conn.set_read_deadline(Some(Instant::now() + Duration::from_secs(1)))
                        .unwrap();
                    let (read_data, read_dst) = conn.read_packet().expect("read outbound packet");
                    assert_eq!(read_data, payload);
                    assert_eq!(&read_dst, peer);
                }

                // Now test inbound return packets on `first_conn` from all 5 peers!
                // Mirrors exact truth table from `TestGoKernelPacketMapping` (`stack_go_integration_packet_flow_test.go:259-270`)!
                let first = first_conn.unwrap();
                for (index, peer) in peers.iter().enumerate() {
                    let mut allowed = filtering == NATFiltering::EndpointIndependent || index == 0;
                    if filtering == NATFiltering::AddressDependent && (index == 1 || index == 3) {
                        allowed = true;
                    }
                    if index == 1 && mapping != NATMapping::AddressAndPortDependent {
                        allowed = true;
                    }
                    if index == 2 && mapping == NATMapping::EndpointIndependent {
                        allowed = true;
                    }

                    let reply = [index as u8 + 31];
                    first
                        .write_packet(&reply, peer)
                        .expect("write return packet");
                    let delivered = writer.take();
                    if allowed {
                        assert_eq!(
                            delivered.len(),
                            1,
                            "expected allowed peer {index} for mapping={mapping:?} filtering={filtering:?} ipv6={ipv6}"
                        );
                        assert_eq!(delivered[0].0, reply);
                        assert_eq!(&delivered[0].1, peer);
                    } else {
                        assert!(
                            delivered.is_empty(),
                            "expected filtered peer {index} for mapping={mapping:?} filtering={filtering:?} ipv6={ipv6}"
                        );
                    }
                }

                nat.close().expect("close UDPNat");
            }
        }
    }
}

#[test]
fn test_udp_nat_idle_cleanup_egress_256_buckets_and_interface_eviction() {
    let writer = RecordingWriter::new();
    let (tx, rx) = mpsc::channel();
    let handler = Arc::new(ChannelUdpHandler { tx: Mutex::new(tx) });
    let writer_prep = writer.clone();

    let nat = UDPNat::new(UDPNatOptions {
        handler: Some(handler),
        prepare: Some(Arc::new(move |_src, _dst, _ud| {
            Some((CancelToken::new(), writer_prep.clone(), None))
        })),
        timeout: Duration::from_millis(120),
        shared: true,
        mapping: NATMapping::EndpointIndependent,
        filtering: NATFiltering::EndpointIndependent,
        max_size: 16,
        interface_finder: None,
    });
    nat.start().unwrap();

    // Populate > 8 prefixes (triggers 256-bucket table, including a < /8 short prefix `16.0.0.0/4`)!
    let mut addrs_if1 = Vec::new();
    for i in 1..=9u8 {
        addrs_if1.push(IpPrefix::v4(Ipv4Addr::new(10, i, 0, 1), 16));
    }
    let if1 = NetInterface {
        index: 11,
        mtu: 1500,
        name: "eth0".to_string(),
        hardware_addr: None,
        flags: NetInterface::FLAG_UP | NetInterface::FLAG_BROADCAST | NetInterface::FLAG_RUNNING,
        addresses: addrs_if1,
    };
    let if2 = NetInterface {
        index: 22,
        mtu: 1500,
        name: "eth1".to_string(),
        hardware_addr: None,
        flags: NetInterface::FLAG_UP | NetInterface::FLAG_BROADCAST | NetInterface::FLAG_RUNNING,
        addresses: vec![IpPrefix::v4(Ipv4Addr::new(16, 0, 0, 1), 4)],
    };
    nat.update_interfaces(&[if1.clone(), if2.clone()]);

    assert_eq!(
        nat.classify(&Socksaddr::from_v4(Ipv4Addr::new(10, 5, 9, 9), 53)),
        11
    );
    assert_eq!(
        nat.classify(&Socksaddr::from_v4(Ipv4Addr::new(23, 1, 2, 3), 53)),
        22
    );

    // Create a session classified to interface 22, then remove interface 22 -> session must be closed!
    let src_if2 = Socksaddr::from_v4(Ipv4Addr::new(198, 18, 0, 10), 40000);
    let dst_if2 = Socksaddr::from_v4(Ipv4Addr::new(20, 1, 1, 1), 443);
    nat.new_packet(&[b"hi"], src_if2, dst_if2, None);
    let conn_if2 = rx.recv_timeout(Duration::from_secs(1)).unwrap();
    let _ = conn_if2.read_packet().unwrap();

    nat.update_interfaces(&[if1]);
    let err = conn_if2
        .read_packet()
        .expect_err("session bound to removed interface must close");
    let io_err: io::Error = err.into();
    assert_eq!(io_err.kind(), io::ErrorKind::BrokenPipe);

    // Idle cleanup test: `idle` session expires at ~120ms while `active` session stays alive across 5*45ms=225ms!
    let src_idle = Socksaddr::from_v4(Ipv4Addr::new(198, 18, 0, 11), 40001);
    let src_active = Socksaddr::from_v4(Ipv4Addr::new(198, 18, 0, 12), 40002);
    let dst_ext = Socksaddr::from_v4(Ipv4Addr::new(1, 1, 1, 1), 443);

    nat.new_packet(&[b"idle"], src_idle, dst_ext.clone(), None);
    let conn_idle = rx.recv_timeout(Duration::from_secs(1)).unwrap();
    let _ = conn_idle.read_packet().unwrap();
    conn_idle
        .set_read_deadline(Some(Instant::now() + Duration::from_secs(2)))
        .unwrap();

    nat.new_packet(&[b"act0"], src_active.clone(), dst_ext.clone(), None);
    let conn_active = rx.recv_timeout(Duration::from_secs(1)).unwrap();
    let _ = conn_active.read_packet().unwrap();

    for step in 1..=5u8 {
        std::thread::sleep(Duration::from_millis(45));
        nat.new_packet(&[&[step]], src_active.clone(), dst_ext.clone(), None);
        conn_active
            .set_read_deadline(Some(Instant::now() + Duration::from_secs(1)))
            .unwrap();
        let (pkt, _) = conn_active
            .read_packet()
            .expect("active session must stay alive");
        assert_eq!(pkt, vec![step]);
    }

    // `conn_idle` must have been closed by the background cleanup queue (BrokenPipe, not TimedOut)!
    let idle_err: io::Error = conn_idle.read_packet().unwrap_err().into();
    assert_eq!(idle_err.kind(), io::ErrorKind::BrokenPipe);

    // And once traffic stops, `conn_active` must also expire ~120ms later (well before 600ms deadline)!
    conn_active
        .set_read_deadline(Some(Instant::now() + Duration::from_millis(600)))
        .unwrap();
    let active_err: io::Error = conn_active.read_packet().unwrap_err().into();
    assert_eq!(active_err.kind(), io::ErrorKind::BrokenPipe);

    nat.close().unwrap();
}

#[test]
fn test_h_udp_egress_member_port_and_multiplexed_conn() {
    let finder = default_interface_finder();
    let interfaces = finder.interfaces().expect("list interfaces");
    let lo_iface = interfaces
        .into_iter()
        .find(|i| i.is_loopback())
        .expect("loopback interface exists");

    let spec = UDPEgressSpec {
        interface_index: lo_iface.index,
        interface_name: lo_iface.name.clone(),
        prefix: "127.0.0.1/8".parse().unwrap(),
    };

    // Reserve and release an unused ephemeral port just like `h_udp_egress_test.go:40-45`
    let probe = UdpSocket::bind("127.0.0.1:0").expect("bind probe");
    let explicit_port = probe.local_addr().unwrap().port();
    drop(probe);

    for ephemeral in [true, false] {
        let bound_addrs: Arc<Mutex<Vec<SocketAddr>>> = Arc::new(Mutex::new(Vec::new()));
        let recorded = bound_addrs.clone();

        let pool = UDPEgress::new(UDPEgressOptions {
            logger: default_logger(),
            network: "udp4".to_string(),
            interface_finder: default_interface_finder(),
            interface_monitor: None,
            is_exempt: None,
            ephemeral_ports: ephemeral,
            control: Some(Arc::new(move |_net, addr, _sock| {
                recorded.lock().push(addr);
                Ok(())
            })),
        });
        pool.set_port(explicit_port);
        assert_eq!(
            pool.member_port(),
            if ephemeral { 0 } else { explicit_port }
        );

        let sock = pool
            .listen_member(&spec)
            .expect("listen_member on loopback");
        let actual_local = sock.local_addr().unwrap();
        drop(sock);

        let seen = bound_addrs.lock().clone();
        assert_eq!(seen.len(), 1);
        if ephemeral {
            assert_eq!(
                seen[0].port(),
                0,
                "ephemeral=true must request port 0 before bind"
            );
            assert_ne!(
                actual_local.port(),
                0,
                "kernel assigns concrete ephemeral port"
            );
        } else {
            assert_eq!(
                seen[0].port(),
                explicit_port,
                "ephemeral=false must bind pool's explicit port"
            );
            assert_eq!(actual_local.port(), explicit_port);
        }
    }

    // Also test UDPEgressConn end-to-end datagram send & receive!
    struct FakeNonLoopbackFinder(u32, String);
    impl InterfaceFinder for FakeNonLoopbackFinder {
        fn interfaces(&self) -> Result<Vec<NetInterface>> {
            Ok(vec![NetInterface {
                index: self.0,
                mtu: 1500,
                name: self.1.clone(),
                hardware_addr: None,
                flags: NetInterface::FLAG_UP
                    | NetInterface::FLAG_BROADCAST
                    | NetInterface::FLAG_RUNNING,
                // Note: 127.0.0.1 is filtered out by `is_global_unicast_go` in `rebuild`,
                // so test `UDPEgressConn` anchor send/receive cleanly on loopback!
                addresses: vec![IpPrefix::v4(Ipv4Addr::new(127, 0, 0, 1), 8)],
            }])
        }
    }

    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let anchor = UdpSocket::bind("127.0.0.1:0").unwrap();
    let anchor_port = anchor.local_addr().unwrap().port();

    let pool = UDPEgress::new(UDPEgressOptions {
        logger: default_logger(),
        network: "udp4".to_string(),
        control: None,
        interface_finder: Arc::new(FakeNonLoopbackFinder(lo_iface.index, lo_iface.name)),
        interface_monitor: None,
        is_exempt: None,
        ephemeral_ports: true,
    });
    let _ = pool.set_egress_port(anchor_port);
    let egress_conn = UDPEgressConn::new(anchor, pool);

    egress_conn
        .write_to(b"ping-egress", peer_addr)
        .expect("write_to peer");
    let mut recv_buf = [0u8; 64];
    let (n, from) = peer.recv_from(&mut recv_buf).expect("peer recv");
    assert_eq!(&recv_buf[..n], b"ping-egress");

    peer.send_to(b"pong-egress", from).expect("peer reply");
    egress_conn
        .set_read_deadline(Some(Instant::now() + Duration::from_secs(1)))
        .unwrap();
    let (rn, rsrc) = egress_conn
        .read_from(&mut recv_buf)
        .expect("egress_conn read_from");
    assert_eq!(&recv_buf[..rn], b"pong-egress");
    assert_eq!(
        rsrc,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), peer_addr.port())
    );

    egress_conn.close().expect("close UDPEgressConn");
}

#[test]
fn test_udp_nat_bounded_lru_eviction_and_custom_set_timeout() {
    let writer = RecordingWriter::new();
    let (tx, rx) = mpsc::channel();
    let handler = Arc::new(ChannelUdpHandler { tx: Mutex::new(tx) });
    let writer_prep = writer.clone();

    // Bounded LRU with `max_size = 2`
    let nat = UDPNat::new(UDPNatOptions {
        handler: Some(handler),
        prepare: Some(Arc::new(move |_src, _dst, _ud| {
            Some((CancelToken::new(), writer_prep.clone(), None))
        })),
        timeout: Duration::from_secs(60),
        shared: true,
        mapping: NATMapping::EndpointIndependent,
        filtering: NATFiltering::EndpointIndependent,
        max_size: 2,
        interface_finder: None,
    });
    nat.start().unwrap();

    let dst = Socksaddr::from_v4(Ipv4Addr::new(8, 8, 8, 8), 53);
    let s1 = Socksaddr::from_v4(Ipv4Addr::new(198, 18, 0, 1), 1001);
    let s2 = Socksaddr::from_v4(Ipv4Addr::new(198, 18, 0, 2), 1002);
    let s3 = Socksaddr::from_v4(Ipv4Addr::new(198, 18, 0, 3), 1003);

    nat.new_packet(&[b"a"], s1.clone(), dst.clone(), None);
    let c1 = rx.recv_timeout(Duration::from_secs(1)).unwrap();
    let _ = c1.read_packet().unwrap();

    nat.new_packet(&[b"b"], s2, dst.clone(), None);
    let c2 = rx.recv_timeout(Duration::from_secs(1)).unwrap();
    let _ = c2.read_packet().unwrap();

    // Refresh `s1` so `s2` becomes the LRU tail, then insert `s3` -> `c2` must be evicted and closed!
    nat.new_packet(&[b"a2"], s1, dst.clone(), None);
    let _ = c1.read_packet().unwrap();

    nat.new_packet(&[b"c"], s3, dst, None);
    let c3 = rx.recv_timeout(Duration::from_secs(1)).unwrap();
    let _ = c3.read_packet().unwrap();

    let c2_err: io::Error = c2
        .read_packet()
        .expect_err("LRU tail c2 must be evicted")
        .into();
    assert_eq!(c2_err.kind(), io::ErrorKind::BrokenPipe);

    // `c1` and `c3` remain open until `purge()` / `reset_network()`
    nat.reset_network();
    assert!(c1.read_packet().is_err());
    assert!(c3.read_packet().is_err());

    nat.close().unwrap();
}
