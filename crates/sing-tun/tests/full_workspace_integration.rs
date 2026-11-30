use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use parking_lot::Mutex;
use sing_tun::gtcpip::checksum;
use sing_tun::gtcpip::header::{
    Icmpv4, Icmpv4Mut, Icmpv4Type, Ipv4, Ipv4Fields, Ipv4Mut, Tcp, TcpFields, TcpFlags, TcpMut,
    Udp, UdpFields, UdpMut, ICMPV4_MINIMUM_SIZE, ICMPV4_PROTOCOL_NUMBER, IPV4_MINIMUM_SIZE,
    TCP_MINIMUM_SIZE, TCP_PROTOCOL_NUMBER, UDP_MINIMUM_SIZE, UDP_PROTOCOL_NUMBER,
};
use sing_tun::{
    broadcast_addr, cleanup_leftovers, has_next_address, new_gvisor, new_mixed, new_stack,
    new_system, CancelToken, CloseHandlerFunc, FilterAction, FlowAction, FlowVerdict, Handler,
    LinkEndpointFilter, MemoryTun, Options, PacketWriter, Socksaddr, Stack, StackOptions,
    TcpStreamConn, Tun, TunError, UdpPacketConn, VirtualWire, WITH_GVISOR,
};

struct EchoAndJudgeHandler {
    dns_queries: AtomicUsize,
    tcp_accepted: AtomicUsize,
    reject_port: u16,
}

impl Handler for EchoAndJudgeHandler {
    fn judge_flow(
        &self,
        _protocol: u8,
        _source: SocketAddr,
        destination: SocketAddr,
        _first_packet: &[u8],
    ) -> FlowVerdict {
        if destination.port() == self.reject_port {
            return FlowVerdict {
                action: FlowAction::Reject,
                ..FlowVerdict::default()
            };
        }
        if destination.port() == 53 {
            return FlowVerdict {
                action: FlowAction::HijackDNS,
                ..FlowVerdict::default()
            };
        }
        FlowVerdict {
            action: FlowAction::Accept,
            ..FlowVerdict::default()
        }
    }

    fn new_dns_packet(
        &self,
        payload: &[u8],
        _source: Socksaddr,
        destination: Socksaddr,
        writer: Arc<dyn PacketWriter>,
    ) {
        self.dns_queries.fetch_add(1, Ordering::AcqRel);
        let mut reply = b"DNS-REPLY:".to_vec();
        reply.extend_from_slice(payload);
        let _ = writer.write_packet(&reply, &destination);
    }

    fn new_connection_ex(
        &self,
        _ctx: CancelToken,
        mut conn: Box<dyn TcpStreamConn>,
        _source: Socksaddr,
        _destination: Socksaddr,
        on_close: Option<CloseHandlerFunc>,
    ) {
        self.tcp_accepted.fetch_add(1, Ordering::AcqRel);
        thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = conn.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if conn.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            let _ = conn.close_conn();
            if let Some(cb) = on_close {
                cb(None);
            }
        });
    }

    fn new_packet_connection_ex(
        &self,
        _ctx: CancelToken,
        conn: Arc<dyn UdpPacketConn>,
        _source: Socksaddr,
        destination: Socksaddr,
        on_close: Option<CloseHandlerFunc>,
    ) {
        thread::spawn(move || {
            if let Ok((data, _peer)) = conn.read_packet() {
                let mut echoed = b"UDP-ECHO:".to_vec();
                echoed.extend_from_slice(&data);
                let _ = conn.write_packet(&echoed, &destination);
            }
            let _ = conn.close_conn();
            if let Some(cb) = on_close {
                cb(None);
            }
        });
    }
}

fn default_tun_options() -> Options {
    Options {
        auto_route: true,
        mtu: 1500,
        inet4_address: vec!["172.19.0.1/30".parse().unwrap()],
        inet6_address: vec!["fdfe:dcba:9876::1/126".parse().unwrap()],
        ..Options::default()
    }
}

fn build_ipv4_icmp_echo(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    ident: u16,
    seq: u16,
    payload: &[u8],
) -> Vec<u8> {
    let total = IPV4_MINIMUM_SIZE + ICMPV4_MINIMUM_SIZE + payload.len();
    let mut pkt = vec![0u8; total];
    {
        let mut ip = Ipv4Mut::new(&mut pkt[..IPV4_MINIMUM_SIZE]);
        ip.encode(&Ipv4Fields {
            total_length: total as u16,
            id: 42,
            ttl: 64,
            protocol: ICMPV4_PROTOCOL_NUMBER,
            src_addr: src,
            dst_addr: dst,
            ..Ipv4Fields::default()
        });
        let csum = ip.compute_wire_checksum();
        ip.set_checksum(csum);
    }
    {
        let mut icmp = Icmpv4Mut::new(&mut pkt[IPV4_MINIMUM_SIZE..]);
        icmp.set_type(Icmpv4Type::ECHO);
        icmp.set_ident(ident);
        icmp.set_sequence(seq);
        icmp.payload_mut().copy_from_slice(payload);
        let csum =
            sing_tun::gtcpip::header::icmpv4_checksum(Icmpv4::new(&pkt[IPV4_MINIMUM_SIZE..]), 0);
        Icmpv4Mut::new(&mut pkt[IPV4_MINIMUM_SIZE..]).set_checksum(csum);
    }
    pkt
}

fn build_ipv4_udp(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) = (src.ip(), dst.ip()) else {
        panic!("expected IPv4");
    };
    let udp_len = (UDP_MINIMUM_SIZE + payload.len()) as u16;
    let total = IPV4_MINIMUM_SIZE + udp_len as usize;
    let mut pkt = vec![0u8; total];
    {
        let mut ip = Ipv4Mut::new(&mut pkt[..IPV4_MINIMUM_SIZE]);
        ip.encode(&Ipv4Fields {
            total_length: total as u16,
            id: 77,
            ttl: 64,
            protocol: UDP_PROTOCOL_NUMBER,
            src_addr: src_ip,
            dst_addr: dst_ip,
            ..Ipv4Fields::default()
        });
        let csum = ip.compute_wire_checksum();
        ip.set_checksum(csum);
    }
    {
        let mut udp = UdpMut::new(&mut pkt[IPV4_MINIMUM_SIZE..]);
        udp.encode(&UdpFields {
            src_port: src.port(),
            dst_port: dst.port(),
            length: udp_len,
            checksum: 0,
        });
        udp.payload_mut().copy_from_slice(payload);
        let csum = Udp::new(&pkt[IPV4_MINIMUM_SIZE..])
            .compute_wire_checksum(&src_ip.octets(), &dst_ip.octets());
        UdpMut::new(&mut pkt[IPV4_MINIMUM_SIZE..]).set_checksum(csum);
    }
    pkt
}

fn build_ipv4_tcp_syn(src: SocketAddr, dst: SocketAddr, seq: u32) -> Vec<u8> {
    let (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) = (src.ip(), dst.ip()) else {
        panic!("expected IPv4");
    };
    let total = IPV4_MINIMUM_SIZE + TCP_MINIMUM_SIZE;
    let mut pkt = vec![0u8; total];
    {
        let mut ip = Ipv4Mut::new(&mut pkt[..IPV4_MINIMUM_SIZE]);
        ip.encode(&Ipv4Fields {
            total_length: total as u16,
            id: 99,
            ttl: 64,
            protocol: TCP_PROTOCOL_NUMBER,
            src_addr: src_ip,
            dst_addr: dst_ip,
            ..Ipv4Fields::default()
        });
        let csum = ip.compute_wire_checksum();
        ip.set_checksum(csum);
    }
    {
        let mut tcp = TcpMut::new(&mut pkt[IPV4_MINIMUM_SIZE..]);
        tcp.encode(&TcpFields {
            src_port: src.port(),
            dst_port: dst.port(),
            seq_num: seq,
            ack_num: 0,
            data_offset: TCP_MINIMUM_SIZE as u8,
            flags: TcpFlags::SYN,
            window_size: 65535,
            checksum: 0,
            urgent_pointer: 0,
        });
        let csum = Tcp::new(&pkt[IPV4_MINIMUM_SIZE..])
            .compute_wire_checksum(&src_ip.octets(), &dst_ip.octets());
        TcpMut::new(&mut pkt[IPV4_MINIMUM_SIZE..]).set_checksum(csum);
    }
    pkt
}

#[test]
fn test_new_stack_factory_and_validation_rules() {
    const { assert!(WITH_GVISOR) };
    let tun_opts = default_tun_options();
    assert!(has_next_address(tun_opts.inet4_address[0], 1));
    assert_eq!(
        broadcast_addr(&tun_opts.inet4_address),
        Some(Ipv4Addr::new(172, 19, 0, 3))
    );

    // `include_all_networks` must reject `system` and `mixed` (`ErrIncludeAllNetworks`)
    for mode in ["system", "mixed"] {
        let mem = Arc::new(MemoryTun::with_mtu(1500));
        let mut sopts = StackOptions::new(mem, tun_opts.clone());
        sopts.include_all_networks = true;
        let res = new_stack(mode, sopts);
        assert!(matches!(res, Err(TunError::IncludeAllNetworks)));
    }

    // Unknown stack name returns `UnknownStack`
    {
        let mem = Arc::new(MemoryTun::with_mtu(1500));
        let sopts = StackOptions::new(mem, tun_opts.clone());
        assert!(matches!(
            new_stack("nonexistent", sopts),
            Err(TunError::UnknownStack(_))
        ));
    }

    // System stack rejects `/32` prefix lacking a `.Next()` address
    {
        let mem = Arc::new(MemoryTun::with_mtu(1500));
        let single_opts = Options {
            inet4_address: vec!["172.19.0.1/32".parse().unwrap()],
            ..Options::default()
        };
        let sopts = StackOptions::new(mem, single_opts);
        let err = new_system(sopts).err().expect("must reject /32");
        assert!(err.to_string().contains("need one more IPv4 address"));
    }

    // All 4 valid stack names ("", "go", "gvisor", "system", "mixed") start, reset, and close cleanly
    for mode in ["", "go", "gvisor", "system", "mixed"] {
        let mem = Arc::new(MemoryTun::with_mtu(1500));
        let mut sopts = StackOptions::new(mem.clone(), tun_opts.clone());
        sopts.tcp_congestion_control = "bbr".to_string();
        let stack = new_stack(mode, sopts).unwrap_or_else(|e| panic!("new_stack({mode}): {e}"));
        stack.start().unwrap();
        stack.reset_network();
        stack.close().unwrap();
        mem.close().unwrap();
    }
}

#[test]
fn test_virtual_wire_two_go_stacks_end_to_end_tcp_echo() {
    let wire = VirtualWire::pair(1500);
    let tun_client = Arc::clone(&wire.a);
    let tun_proxy = Arc::clone(&wire.b);

    let client_opts = Options {
        mtu: 1500,
        inet4_address: vec!["10.0.0.1/24".parse().unwrap()],
        ..Options::default()
    };

    let proxy_opts = Options {
        mtu: 1500,
        inet4_address: vec!["10.0.0.2/24".parse().unwrap()],
        ..Options::default()
    };

    let handler = Arc::new(EchoAndJudgeHandler {
        dns_queries: AtomicUsize::new(0),
        tcp_accepted: AtomicUsize::new(0),
        reject_port: 9999,
    });

    let client_stack = sing_tun::new_go(StackOptions::new(
        Arc::clone(&tun_client) as Arc<dyn Tun>,
        client_opts,
    ))
    .unwrap();
    let mut proxy_sopts = StackOptions::new(Arc::clone(&tun_proxy) as Arc<dyn Tun>, proxy_opts);
    proxy_sopts.handler = Some(Arc::clone(&handler) as Arc<dyn Handler>);
    proxy_sopts.tcp_congestion_control = "cubic".to_string();
    let proxy_stack = sing_tun::new_go(proxy_sopts).unwrap();

    client_stack.start().unwrap();
    proxy_stack.start().unwrap();

    let ctx = CancelToken::new();
    let mut stream = client_stack
        .dial_tcp(
            &ctx,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 443),
        )
        .expect("dial_tcp across VirtualWire");

    let payload = vec![0x5Au8; 64 * 1024];
    stream.write_all(&payload).unwrap();
    stream.close_write().unwrap();

    let mut echoed = Vec::new();
    stream.read_to_end(&mut echoed).unwrap();
    assert_eq!(echoed.len(), payload.len());
    assert_eq!(echoed, payload);
    assert_eq!(handler.tcp_accepted.load(Ordering::Acquire), 1);

    client_stack.close().unwrap();
    proxy_stack.close().unwrap();
}

#[test]
fn test_gvisor_stack_filter_dns_hijack_reject_and_self_icmp() {
    let received: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let recv_clone = Arc::clone(&received);
    let mem = Arc::new(MemoryTun::new(sing_tun::MemoryTunOptions {
        mtu: 1500,
        outbound: Some(Arc::new(move |batch| {
            let mut guard = recv_clone.lock();
            for pkt in batch {
                guard.push(pkt.into_vec());
            }
        })),
        ..Default::default()
    }));

    let mut tun_opts = default_tun_options();
    tun_opts.inet4_loopback_address = vec![Ipv4Addr::new(127, 0, 0, 1)];

    // Unit-check LinkEndpointFilter classification parity
    let filter = LinkEndpointFilter::from_tun_options(&tun_opts);
    let bcast_pkt = build_ipv4_icmp_echo(
        Ipv4Addr::new(172, 19, 0, 1),
        Ipv4Addr::new(172, 19, 0, 3),
        1,
        1,
        b"bcast",
    );
    assert_eq!(filter.classify(&bcast_pkt), FilterAction::BounceToWriter);

    let self_ping = build_ipv4_icmp_echo(
        Ipv4Addr::new(172, 19, 0, 2),
        Ipv4Addr::new(172, 19, 0, 1),
        0x1234,
        7,
        b"hello-gvisor",
    );
    assert_eq!(
        filter.classify(&self_ping),
        FilterAction::BypassDispatcherToStack
    );

    let handler = Arc::new(EchoAndJudgeHandler {
        dns_queries: AtomicUsize::new(0),
        tcp_accepted: AtomicUsize::new(0),
        reject_port: 8443,
    });
    let mut sopts = StackOptions::new(Arc::clone(&mem) as Arc<dyn Tun>, tun_opts);
    sopts.handler = Some(Arc::clone(&handler) as Arc<dyn Handler>);
    let gvisor = new_gvisor(sopts).unwrap();
    gvisor.start().unwrap();

    // 1. Self ICMP Echo Request -> receives valid ICMP Echo Reply
    mem.write_packets(&[&self_ping]).unwrap();
    // 2. Hijacked DNS UDP/53 query -> receives DNS-REPLY UDP packet
    let dns_query = build_ipv4_udp(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54321),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
        b"example.com",
    );
    mem.write_packets(&[&dns_query]).unwrap();
    // 3. Rejected TCP SYN to port 8443 -> receives TCP RST
    let syn_reject = build_ipv4_tcp_syn(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54322),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 8443),
        1000,
    );
    mem.write_packets(&[&syn_reject]).unwrap();

    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let mut saw_echo_reply = false;
    let mut saw_dns_reply = false;
    let mut saw_tcp_rst = false;
    while std::time::Instant::now() < deadline && !(saw_echo_reply && saw_dns_reply && saw_tcp_rst)
    {
        for pkt in received.lock().iter() {
            if let Some(ip) = Ipv4::new_checked(pkt) {
                assert!(ip.is_checksum_valid());
                match ip.protocol() {
                    ICMPV4_PROTOCOL_NUMBER => {
                        let icmp = Icmpv4::new(ip.payload());
                        if icmp.icmp_type() == Icmpv4Type::ECHO_REPLY
                            && icmp.ident() == 0x1234
                            && icmp.payload() == b"hello-gvisor"
                        {
                            saw_echo_reply = true;
                        }
                    }
                    UDP_PROTOCOL_NUMBER => {
                        let udp = Udp::new(ip.payload());
                        if udp.source_port() == 53 && udp.payload() == b"DNS-REPLY:example.com" {
                            saw_dns_reply = true;
                        }
                    }
                    TCP_PROTOCOL_NUMBER => {
                        let tcp = Tcp::new(ip.payload());
                        if tcp.source_port() == 8443 && tcp.flags().contains(TcpFlags::RST) {
                            saw_tcp_rst = true;
                        }
                    }
                    _ => {}
                }
            }
        }
        if !(saw_echo_reply && saw_dns_reply && saw_tcp_rst) {
            thread::sleep(Duration::from_millis(10));
        }
    }

    assert!(saw_echo_reply, "expected ICMP Echo Reply from GVisor stack");
    assert!(saw_dns_reply, "expected hijacked DNS reply");
    assert!(saw_tcp_rst, "expected TCP RST for FlowAction::Reject");
    assert_eq!(handler.dns_queries.load(Ordering::Acquire), 1);

    gvisor.close().unwrap();
}

#[test]
fn test_public_submodules_and_cleanup_leftovers_surface() {
    // Verify `gtcpip`, `dnsinfo`, `ping`, and `cleanup_leftovers` re-exports work cleanly
    assert_eq!(checksum::combine(0x1234, 0x0001), 0x1235);
    let dns_cfg = sing_tun::dnsinfo::parse_resolv_conf("nameserver 1.1.1.1\nsearch corp.example\n");
    assert!(dns_cfg.select(0).is_some());
    let prog = sing_tun::ping::ident_filter_program(false, 0x4321);
    assert!(!prog.is_empty());
    let _ = new_mixed;
    cleanup_leftovers(Options::default(), "sing-box");
}
