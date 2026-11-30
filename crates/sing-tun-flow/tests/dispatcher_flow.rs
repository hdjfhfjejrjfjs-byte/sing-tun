mod common;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use parking_lot::{Condvar, Mutex};
use sing_tun_core::{
    default_logger, CancelToken, CloseHandlerFunc, FlowCloseReason, FlowHandle, FlowTracker,
    FlowVerdict, Handler, PacketWriter, Port, Result, Return, SelectorRange, Socksaddr,
    TcpStreamConn, UdpPacketConn,
};
use sing_tun_flow::{
    acquire_port_nat, build_icmp_error, fragment_ipv4_packet, fragment_ipv6_packet, parse_embedded,
    parse_forward_packet, release_port_nat, ActionAccept, ActionBypass, ActionDrop, ActionFlow,
    ActionHijackDNS, ActionReject, ForwardDispatcher, ForwardStage, ForwardWriteback, IcmpError,
    NatShard, PortNAT, UDPNatOptions,
};
use sing_tun_proto::header::{
    Icmpv4, Icmpv4Type, Icmpv6, Icmpv6Type, Ipv4, Ipv6, Tcp, TcpFlags, Udp,
};

use common::{
    assert_valid_checksums, build_ipv4_icmp_echo, build_ipv4_tcp, build_ipv4_udp,
    build_ipv6_icmp_echo, build_ipv6_udp,
};

static NEXT_PORT_ID: AtomicUsize = AtomicUsize::new(100);

struct MockWriteback {
    headroom: usize,
    packets: Mutex<Vec<Vec<u8>>>,
    cv: Condvar,
}

impl MockWriteback {
    fn new(headroom: usize) -> Arc<Self> {
        Arc::new(Self {
            headroom,
            packets: Mutex::new(Vec::new()),
            cv: Condvar::new(),
        })
    }

    fn take_packets(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut *self.packets.lock())
    }

    fn wait_for_count(&self, min_count: usize) -> Vec<Vec<u8>> {
        let mut guard = self.packets.lock();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while guard.len() < min_count {
            let now = std::time::Instant::now();
            assert!(now < deadline, "timed out waiting for writeback packets");
            let _ = self.cv.wait_for(&mut guard, deadline - now);
        }
        std::mem::take(&mut *guard)
    }
}

impl ForwardWriteback for MockWriteback {
    fn return_headroom(&self) -> usize {
        self.headroom
    }

    fn write_return_packets(&self, packets: &[Vec<u8>]) -> Result<()> {
        let mut guard = self.packets.lock();
        guard.extend(packets.iter().cloned());
        self.cv.notify_all();
        Ok(())
    }
}

struct MockPort {
    id: usize,
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
    mtu: u32,
    return_path: Mutex<Option<Arc<dyn Return>>>,
    sent: Mutex<Vec<Vec<u8>>>,
    ranges: Mutex<Option<Vec<SelectorRange>>>,
    expanded_ranges: Option<Vec<SelectorRange>>,
    reserved: Mutex<Vec<(u8, SocketAddr)>>,
}

impl MockPort {
    fn new(v4: Option<Ipv4Addr>, v6: Option<Ipv6Addr>, mtu: u32) -> Arc<Self> {
        Arc::new(Self {
            id: NEXT_PORT_ID.fetch_add(1, Ordering::Relaxed),
            v4,
            v6,
            mtu,
            return_path: Mutex::new(None),
            sent: Mutex::new(Vec::new()),
            ranges: Mutex::new(None),
            expanded_ranges: None,
            reserved: Mutex::new(Vec::new()),
        })
    }

    fn take_sent(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut *self.sent.lock())
    }

    fn inject_return(&self, packets: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        let ret = self
            .return_path
            .lock()
            .clone()
            .expect("return path attached");
        let hr = ret.return_headroom();
        let with_hr: Vec<Vec<u8>> = packets
            .into_iter()
            .map(|p| {
                let mut buf = vec![0u8; hr + p.len()];
                buf[hr..].copy_from_slice(&p);
                buf
            })
            .collect();
        ret.return_packets(with_hr)
    }
}

impl Port for MockPort {
    fn port_id(&self) -> usize {
        self.id
    }

    fn port_addresses(&self) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) {
        (self.v4, self.v6)
    }

    fn port_mtu(&self) -> u32 {
        self.mtu
    }

    fn attach_return(&self, return_path: Arc<dyn Return>) -> Result<()> {
        *self.return_path.lock() = Some(return_path);
        Ok(())
    }

    fn detach_return(&self, _return_id: usize) -> Result<()> {
        *self.return_path.lock() = None;
        Ok(())
    }

    fn write_packets(&self, packets: &[Vec<u8>]) -> Result<()> {
        self.sent.lock().extend(packets.iter().cloned());
        Ok(())
    }

    fn selector_ranges(&self, _protocol: u8) -> Option<Vec<SelectorRange>> {
        self.ranges.lock().clone()
    }

    fn expand_selector_ranges(&self, _protocol: u8) -> bool {
        if let Some(exp) = &self.expanded_ranges {
            *self.ranges.lock() = Some(exp.clone());
            true
        } else {
            false
        }
    }

    fn reserve_selector(&self, protocol: u8, address: SocketAddr) -> Option<bool> {
        let mut guard = self.reserved.lock();
        if guard.contains(&(protocol, address)) {
            return Some(false);
        }
        guard.push((protocol, address));
        Some(true)
    }

    fn release_selector(&self, protocol: u8, address: SocketAddr) {
        self.reserved
            .lock()
            .retain(|&(p, a)| !(p == protocol && a == address));
    }
}

struct MockTracker {
    handle: Mutex<Option<Arc<dyn FlowHandle>>>,
    forward_bytes: AtomicUsize,
    reverse_bytes: AtomicUsize,
    established: AtomicBool,
    close_reason: Mutex<Option<FlowCloseReason>>,
}

impl MockTracker {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            handle: Mutex::new(None),
            forward_bytes: AtomicUsize::new(0),
            reverse_bytes: AtomicUsize::new(0),
            established: AtomicBool::new(false),
            close_reason: Mutex::new(None),
        })
    }
}

impl FlowTracker for MockTracker {
    fn attach_flow(&self, handle: Arc<dyn FlowHandle>) {
        *self.handle.lock() = Some(handle);
    }

    fn count_forward(&self, n: usize) {
        self.forward_bytes.fetch_add(n, Ordering::Relaxed);
    }

    fn count_reverse(&self, n: usize) {
        self.reverse_bytes.fetch_add(n, Ordering::Relaxed);
    }

    fn flow_established(&self) {
        self.established.store(true, Ordering::Release);
    }

    fn close_flow(&self, reason: FlowCloseReason) {
        *self.close_reason.lock() = Some(reason);
    }
}

type DecideFn = Box<dyn Fn(u8, SocketAddr, SocketAddr, &[u8]) -> FlowVerdict + Send + Sync>;

struct TestHandler {
    decide: DecideFn,
    dns_reply: Option<Vec<u8>>,
}

impl Handler for TestHandler {
    fn judge_flow(
        &self,
        protocol: u8,
        source: SocketAddr,
        destination: SocketAddr,
        first_packet: &[u8],
    ) -> FlowVerdict {
        (self.decide)(protocol, source, destination, first_packet)
    }

    fn new_dns_packet(
        &self,
        payload: &[u8],
        _source: Socksaddr,
        destination: Socksaddr,
        writer: Arc<dyn PacketWriter>,
    ) {
        if let Some(reply_prefix) = &self.dns_reply {
            let mut resp = reply_prefix.clone();
            resp.extend_from_slice(payload);
            writer
                .write_packet(&resp, &destination)
                .expect("write DNS response");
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
        _conn: Arc<dyn UdpPacketConn>,
        _source: Socksaddr,
        _destination: Socksaddr,
        _on_close: Option<CloseHandlerFunc>,
    ) {
    }
}

fn setup_stage_with_sync_resume(
    dispatcher: &ForwardDispatcher,
    unhandled: Arc<Mutex<Vec<Vec<u8>>>>,
) -> (ForwardStage, Arc<(Mutex<usize>, Condvar)>) {
    let stage_cell: Arc<OnceLock<ForwardStage>> = Arc::new(OnceLock::new());
    let signal = Arc::new((Mutex::new(0usize), Condvar::new()));

    let cell_clone = Arc::clone(&stage_cell);
    let sig_clone = Arc::clone(&signal);
    let unhandled_clone = Arc::clone(&unhandled);

    let stage = dispatcher.new_stage(
        None,
        Arc::new(move || {
            if let Some(st) = cell_clone.get() {
                st.resume_judged(|pkt, _meta| {
                    unhandled_clone.lock().push(pkt);
                });
                st.flush();
            }
            let (lock, cv) = &*sig_clone;
            *lock.lock() += 1;
            cv.notify_all();
        }),
    );
    let _ = stage_cell.set(stage.clone());
    (stage, signal)
}

fn wait_resumed(signal: &Arc<(Mutex<usize>, Condvar)>, target: usize) {
    let (lock, cv) = &**signal;
    let mut guard = lock.lock();
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while *guard < target {
        let now = std::time::Instant::now();
        assert!(now < deadline, "timed out waiting for stage resume");
        let _ = cv.wait_for(&mut guard, deadline - now);
    }
}

#[test]
fn test_port_nat_cache_line_alignment_and_refcounting() {
    assert_eq!(std::mem::align_of::<PortNAT>(), 64);
    assert_eq!(std::mem::align_of::<NatShard>(), 64);

    let port = MockPort::new(Some(Ipv4Addr::new(192, 168, 1, 10)), None, 1500);
    let nat1 = acquire_port_nat(port.clone());
    let nat2 = acquire_port_nat(port.clone());
    assert!(Arc::ptr_eq(&nat1, &nat2));
    assert!(nat1.shard_count().is_power_of_two());
    release_port_nat(&nat1);
    release_port_nat(&nat2);
}

#[test]
fn test_dispatcher_tcp_bidirectional_dnat_mss_clamp_and_tracker_accounting() {
    let port_v4 = Ipv4Addr::new(192, 168, 10, 5);
    let port = MockPort::new(Some(port_v4), None, 1380);
    let tracker = MockTracker::new();
    let writeback = MockWriteback::new(4);

    let real_server = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 8443));
    let port_for_handler = port.clone();
    let tracker_for_handler = tracker.clone();

    let handler = Arc::new(TestHandler {
        decide: Box::new(move |_proto, _src, _dst, _first| FlowVerdict {
            action: ActionFlow,
            port: Some(port_for_handler.clone()),
            destination: Some(real_server),
            udp_timeout: None,
            new_tracker: Some(Arc::new({
                let t = tracker_for_handler.clone();
                move || t.clone()
            })),
        }),
        dns_reply: None,
    });

    let dispatcher = ForwardDispatcher::new(
        handler,
        writeback.clone(),
        default_logger(),
        1500,
        UDPNatOptions::default(),
        Duration::from_secs(60),
    );
    let unhandled = Arc::new(Mutex::new(Vec::new()));
    let (stage, resume_sig) = setup_stage_with_sync_resume(&dispatcher, unhandled);

    let client = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 2), 51234);
    let virtual_dst = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 99), 443);

    // 1. Forward TCP SYN with MSS=1460 -> judged -> SNAT + DNAT + MSS clamped to 1380-40=1340!
    let mut syn = build_ipv4_tcp(
        client,
        virtual_dst,
        1000,
        0,
        TcpFlags::SYN,
        &[2, 4, 0x05, 0xb4],
        &[],
        true,
    );
    let syn_len = syn.len();
    assert!(stage.dispatch(&mut syn));
    stage.flush();
    wait_resumed(&resume_sig, 1);

    let sent = port.take_sent();
    assert_eq!(sent.len(), 1);
    assert_valid_checksums(&sent[0]);
    let fwd_ip = Ipv4::new(&sent[0]);
    let fwd_tcp = Tcp::new(&sent[0][20..]);
    assert_eq!(fwd_ip.source_addr(), port_v4);
    assert_eq!(fwd_ip.destination_addr(), Ipv4Addr::new(93, 184, 216, 34));
    assert_eq!(fwd_tcp.destination_port(), 8443);
    assert_eq!(
        fwd_tcp.parse_syn_options(false).mss,
        1340,
        "MSS clamped to port MTU 1380"
    );
    let nat_port = fwd_tcp.source_port();
    assert!(tracker.handle.lock().is_some());
    assert!(!tracker.established.load(Ordering::Acquire));

    // 2. Server returns SYN-ACK -> reverse translated to virtual_dst -> client, `flow_established` fires!
    let syn_ack = build_ipv4_tcp(
        SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 8443),
        SocketAddrV4::new(port_v4, nat_port),
        5000,
        1001,
        TcpFlags::SYN | TcpFlags::ACK,
        &[2, 4, 0x05, 0xb4],
        &[],
        true,
    );
    let syn_ack_len = syn_ack.len();
    let pass = port.inject_return(vec![syn_ack]);
    assert!(pass.is_empty());
    assert!(tracker.established.load(Ordering::Acquire));

    let ret_pkts = writeback.take_packets();
    assert_eq!(ret_pkts.len(), 1);
    let rev_raw = &ret_pkts[0][4..];
    assert_valid_checksums(rev_raw);
    assert_eq!(Ipv4::new(rev_raw).source_addr(), *virtual_dst.ip());
    assert_eq!(Ipv4::new(rev_raw).destination_addr(), *client.ip());
    assert_eq!(Tcp::new(&rev_raw[20..]).source_port(), 443);
    assert_eq!(Tcp::new(&rev_raw[20..]).destination_port(), 51234);
    assert_eq!(
        Tcp::new(&rev_raw[20..]).parse_syn_options(true).mss,
        1340,
        "reverse SYN-ACK MSS also clamped"
    );

    // 3. Forward FIN, Reverse FIN, Forward final ACK -> FlowCloseReason::Finished!
    let mut fin_fwd = build_ipv4_tcp(
        client,
        virtual_dst,
        1001,
        5001,
        TcpFlags::FIN | TcpFlags::ACK,
        &[],
        b"bye",
        true,
    );
    let fin_fwd_len = fin_fwd.len();
    assert!(stage.dispatch(&mut fin_fwd));
    stage.flush();

    let fin_rev = build_ipv4_tcp(
        SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 8443),
        SocketAddrV4::new(port_v4, nat_port),
        5001,
        1005,
        TcpFlags::FIN | TcpFlags::ACK,
        &[],
        &[],
        true,
    );
    let fin_rev_len = fin_rev.len();
    assert!(port.inject_return(vec![fin_rev]).is_empty());

    let mut final_ack = build_ipv4_tcp(
        client,
        virtual_dst,
        1005,
        5002,
        TcpFlags::ACK,
        &[],
        &[],
        true,
    );
    let final_ack_len = final_ack.len();
    assert!(stage.dispatch(&mut final_ack));
    stage.flush();

    assert_eq!(
        tracker.forward_bytes.load(Ordering::Relaxed),
        syn_len + fin_fwd_len + final_ack_len
    );
    assert_eq!(
        tracker.reverse_bytes.load(Ordering::Relaxed),
        syn_ack_len + fin_rev_len
    );
    assert_eq!(
        *tracker.close_reason.lock(),
        Some(FlowCloseReason::Finished)
    );

    dispatcher.close();
    assert!(port.reserved.lock().is_empty());
}

#[test]
fn test_dispatcher_udp_fragments_icmp_error_echo_and_dns_hijack() {
    let port_v4 = Ipv4Addr::new(10, 10, 0, 5);
    let port_v6: Ipv6Addr = "2001:db8:10::5".parse().unwrap();
    let port = MockPort::new(Some(port_v4), Some(port_v6), 1500);
    let writeback = MockWriteback::new(8);

    let port_for_handler = port.clone();
    let handler = Arc::new(TestHandler {
        decide: Box::new(move |_proto, _src, dst, _first| {
            if dst.port() == 53 {
                FlowVerdict {
                    action: ActionHijackDNS,
                    ..Default::default()
                }
            } else if dst.port() == 9999 {
                FlowVerdict {
                    action: ActionReject,
                    ..Default::default()
                }
            } else if dst.port() == 9998 {
                FlowVerdict {
                    action: ActionDrop,
                    ..Default::default()
                }
            } else if dst.port() == 9997 {
                FlowVerdict {
                    action: ActionAccept,
                    ..Default::default()
                }
            } else {
                // Use ActionBypass + Port to verify upgrade to ActionFlow!
                FlowVerdict {
                    action: ActionBypass,
                    port: Some(port_for_handler.clone()),
                    ..Default::default()
                }
            }
        }),
        dns_reply: Some(b"DNS_OK:".to_vec()),
    });

    let dispatcher = ForwardDispatcher::new(
        handler,
        writeback.clone(),
        default_logger(),
        1500,
        UDPNatOptions::default(),
        Duration::from_secs(60),
    );
    let unhandled = Arc::new(Mutex::new(Vec::new()));
    let (stage, resume_sig) = setup_stage_with_sync_resume(&dispatcher, unhandled.clone());

    let client4 = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 2), 40001);
    let server4 = SocketAddrV4::new(Ipv4Addr::new(8, 8, 4, 4), 4433);

    // 1. Burst of 3 UDP packets held while judging, all forwarded in order!
    for i in 0..3u8 {
        let mut pkt = build_ipv4_udp(client4, server4, &[i], false, true);
        assert!(stage.dispatch(&mut pkt));
    }
    wait_resumed(&resume_sig, 1);
    let sent_udp = port.take_sent();
    assert_eq!(sent_udp.len(), 3);
    for (idx, spkt) in sent_udp.iter().enumerate() {
        assert_valid_checksums(spkt);
        assert_eq!(Udp::new(&spkt[20..]).payload(), &[idx as u8]);
    }
    let nat_udp_port = Udp::new(&sent_udp[0][20..]).source_port();

    // 2. Server returns a large fragmented IPv4 UDP datagram (3 fragments, out-of-order: 0, 2, 1)!
    let big_reply = build_ipv4_udp(
        server4,
        SocketAddrV4::new(port_v4, nat_udp_port),
        &[0x7au8; 1800],
        false,
        false,
    );
    let frags = fragment_ipv4_packet(&big_reply, 700, 0).expect("3 fragments");
    assert_eq!(frags.len(), 3);
    let pass_frags = port.inject_return(vec![frags[0].clone(), frags[2].clone(), frags[1].clone()]);
    assert!(pass_frags.is_empty());
    let ret_frags = writeback.take_packets();
    assert_eq!(ret_frags.len(), 3);
    for rf in &ret_frags {
        let slice = &rf[8..];
        assert_valid_checksums(slice);
        assert_eq!(Ipv4::new(slice).destination_addr(), *client4.ip());
    }
    assert_eq!(Udp::new(&ret_frags[0][8 + 20..]).destination_port(), 40001);

    // 3. Intermediate router returns ICMPv4 PacketTooBig embedding the NATted outbound UDP packet!
    let router_icmp_err = build_icmp_error(
        &sent_udp[0],
        IcmpError::PacketTooBig,
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 254))),
        1280,
        0,
    )
    .expect("router ICMP error");
    assert!(port.inject_return(vec![router_icmp_err]).is_empty());
    let ret_icmp = writeback.take_packets();
    assert_eq!(ret_icmp.len(), 1);
    let translated_icmp = &ret_icmp[0][8..];
    assert_valid_checksums(translated_icmp);
    assert_eq!(Ipv4::new(translated_icmp).destination_addr(), *client4.ip());
    let inner_translated = parse_forward_packet(translated_icmp)
        .unwrap()
        .icmp_error_inner(translated_icmp)
        .unwrap();
    assert_valid_checksums(inner_translated);
    let emb = parse_embedded(inner_translated).unwrap();
    assert_eq!(emb.source, SocketAddr::V4(client4));

    // 4. IPv4 & IPv6 ICMP Echo Request / Echo Reply NAT ident translation (plus IPv6 fragmented return!)
    let mut echo4 = build_ipv4_icmp_echo(
        *client4.ip(),
        *server4.ip(),
        Icmpv4Type::ECHO,
        0x1357,
        1,
        b"ping4",
    );
    assert!(stage.dispatch(&mut echo4));
    wait_resumed(&resume_sig, 2);
    let sent_echo4 = port.take_sent();
    assert_eq!(sent_echo4.len(), 1);
    assert_valid_checksums(&sent_echo4[0]);
    let mapped_ident4 = Icmpv4::new(&sent_echo4[0][20..]).ident();

    let echo_reply4 = build_ipv4_icmp_echo(
        *server4.ip(),
        port_v4,
        Icmpv4Type::ECHO_REPLY,
        mapped_ident4,
        1,
        b"ping4",
    );
    assert!(port.inject_return(vec![echo_reply4]).is_empty());
    let rev_echo4 = writeback.take_packets();
    assert_eq!(rev_echo4.len(), 1);
    assert_valid_checksums(&rev_echo4[0][8..]);
    assert_eq!(Icmpv4::new(&rev_echo4[0][8 + 20..]).ident(), 0x1357);

    let client6: Ipv6Addr = "fd00::10".parse().unwrap();
    let server6: Ipv6Addr = "2001:4860:4860::8888".parse().unwrap();
    let mut echo6 = build_ipv6_icmp_echo(
        client6,
        server6,
        Icmpv6Type::ECHO_REQUEST,
        0x2468,
        5,
        b"ping6",
    );
    assert!(stage.dispatch(&mut echo6));
    wait_resumed(&resume_sig, 3);
    let sent_echo6 = port.take_sent();
    assert_eq!(sent_echo6.len(), 1);
    assert_valid_checksums(&sent_echo6[0]);
    let mapped_ident6 = Icmpv6::new(&sent_echo6[0][40..]).ident();

    let big_echo_reply6 = build_ipv6_icmp_echo(
        server6,
        port_v6,
        Icmpv6Type::ECHO_REPLY,
        mapped_ident6,
        5,
        &[0x33u8; 1600],
    );
    let frags6 = fragment_ipv6_packet(&big_echo_reply6, 1280, 0xabcd, 0).unwrap();
    assert_eq!(frags6.len(), 2);
    assert!(port.inject_return(frags6).is_empty());
    let rev_echo6 = writeback.take_packets();
    assert_eq!(rev_echo6.len(), 2);
    assert_eq!(Ipv6::new(&rev_echo6[0][8..]).destination_addr(), client6);
    assert_eq!(Icmpv6::new(&rev_echo6[0][8 + 48..]).ident(), 0x2468);

    // 5. DNS Hijack (UDP/53) on both IPv4 and IPv6
    let mut dns4 = build_ipv4_udp(
        client4,
        SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53),
        b"\x12\x34query",
        false,
        true,
    );
    assert!(stage.dispatch(&mut dns4));
    let dns_resp4 = writeback.wait_for_count(1);
    assert_valid_checksums(&dns_resp4[0][8..]);
    assert_eq!(
        Udp::new(&dns_resp4[0][8 + 20..]).payload(),
        b"DNS_OK:\x12\x34query"
    );

    let mut dns6 = build_ipv6_udp(
        SocketAddrV6::new(client6, 53000, 0, 0),
        SocketAddrV6::new(server6, 53, 0, 0),
        b"\x56\x78query6",
    );
    assert!(stage.dispatch(&mut dns6));
    let dns_resp6 = writeback.wait_for_count(1);
    assert_valid_checksums(&dns_resp6[0][8..]);
    assert_eq!(
        Udp::new(&dns_resp6[0][8 + 40..]).payload(),
        b"DNS_OK:\x56\x78query6"
    );

    // 6. ActionReject, ActionDrop, and ActionAccept (`accepted_verdict`)
    let mut rej_tcp = build_ipv4_tcp(
        client4,
        SocketAddrV4::new(*server4.ip(), 9999),
        700,
        0,
        TcpFlags::SYN,
        &[],
        &[],
        true,
    );
    assert!(stage.dispatch(&mut rej_tcp));
    let rej_wb = writeback.wait_for_count(1);
    assert_valid_checksums(&rej_wb[0][8..]);
    assert!(Tcp::new(&rej_wb[0][8 + 20..])
        .flags()
        .contains(TcpFlags::RST));

    let mut drop_udp = build_ipv4_udp(
        client4,
        SocketAddrV4::new(*server4.ip(), 9998),
        b"drop-me",
        false,
        true,
    );
    assert!(stage.dispatch(&mut drop_udp));
    wait_resumed(&resume_sig, 7);
    assert!(port.take_sent().is_empty());

    let accept_dst = SocketAddrV4::new(*server4.ip(), 9997);
    let mut accept_udp = build_ipv4_udp(client4, accept_dst, b"pass-to-stack", false, true);
    assert!(stage.dispatch(&mut accept_udp));
    wait_resumed(&resume_sig, 8);
    assert_eq!(unhandled.lock().len(), 1);
    let cached = dispatcher
        .accepted_verdict(17, SocketAddr::V4(client4), SocketAddr::V4(accept_dst))
        .expect("accepted verdict cached");
    assert_eq!(cached.action, ActionAccept);

    dispatcher.close();
}

#[test]
fn test_dispatcher_selector_expansion_exhaustion_abort_and_udp_mapping_modes() {
    let port_v4 = Ipv4Addr::new(192, 168, 50, 5);
    let mut mock_port = MockPort {
        id: NEXT_PORT_ID.fetch_add(1, Ordering::Relaxed),
        v4: Some(port_v4),
        v6: None,
        mtu: 1500,
        return_path: Mutex::new(None),
        sent: Mutex::new(Vec::new()),
        // Initially only 1 selector (60000), expandable to 2 selectors (60000..=60001)
        ranges: Mutex::new(Some(vec![SelectorRange::new(60000, 1)])),
        expanded_ranges: Some(vec![SelectorRange::new(60000, 2)]),
        reserved: Mutex::new(Vec::new()),
    };
    let _ = &mut mock_port;
    let port = Arc::new(mock_port);
    let writeback = MockWriteback::new(0);
    let tracker1 = MockTracker::new();
    let tracker1_clone = tracker1.clone();

    let port_for_handler = port.clone();
    let first_tracker_used = AtomicBool::new(false);
    let handler = Arc::new(TestHandler {
        decide: Box::new(move |_proto, _src, _dst, _first| {
            let new_tracker: Option<sing_tun_core::TrackerFactory> =
                if !first_tracker_used.swap(true, Ordering::AcqRel) {
                    let t = tracker1_clone.clone();
                    Some(Arc::new(move || t.clone() as Arc<dyn FlowTracker>))
                } else {
                    None
                };
            FlowVerdict {
                action: ActionFlow,
                port: Some(port_for_handler.clone()),
                new_tracker,
                ..Default::default()
            }
        }),
        dns_reply: None,
    });

    // Use AddressAndPortDependent so each destination claims its own UDP selector!
    let udp_opts = UDPNatOptions {
        mapping: sing_tun_core::NATMapping::AddressAndPortDependent,
        ..Default::default()
    };

    let dispatcher = ForwardDispatcher::new(
        handler,
        writeback.clone(),
        default_logger(),
        1500,
        udp_opts,
        Duration::from_secs(60),
    );
    let unhandled = Arc::new(Mutex::new(Vec::new()));
    let (stage, resume_sig) = setup_stage_with_sync_resume(&dispatcher, unhandled);

    let client = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 2), 55555);
    let dst1 = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 1001);
    let dst2 = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 2), 1002);
    let dst3 = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 3), 1003);

    // Flow 1 claims selector 60000
    let mut p1 = build_ipv4_udp(client, dst1, b"1", false, true);
    assert!(stage.dispatch(&mut p1));
    wait_resumed(&resume_sig, 1);
    assert_eq!(Udp::new(&port.take_sent()[0][20..]).source_port(), 60000);

    // Flow 2 exhausts [60000..60001), triggers `expand_selector_ranges`, and claims 60001!
    let mut p2 = build_ipv4_udp(client, dst2, b"2", false, true);
    assert!(stage.dispatch(&mut p2));
    wait_resumed(&resume_sig, 2);
    assert_eq!(Udp::new(&port.take_sent()[0][20..]).source_port(), 60001);

    // Flow 3 exhausts expanded [60000..60002) -> rejected with ICMP Port Unreachable!
    let mut p3 = build_ipv4_udp(client, dst3, b"3", false, true);
    assert!(stage.dispatch(&mut p3));
    wait_resumed(&resume_sig, 3);
    assert!(port.take_sent().is_empty());
    let rej = writeback.take_packets();
    assert_eq!(rej.len(), 1);
    assert_valid_checksums(&rej[0]);

    // Test external `FlowHandle::close_flow()` abort on Flow 1
    let handle = tracker1.handle.lock().clone().expect("attached handle");
    handle.close_flow();
    assert_eq!(*tracker1.close_reason.lock(), Some(FlowCloseReason::Reset));

    // Test `reset_network()` clearing all stage entries and releasing port reservations
    dispatcher.reset_network();
    stage.flush();
    assert!(port.reserved.lock().is_empty());

    dispatcher.close();
}

#[test]
fn test_dispatcher_mtu_tso_segmentation_df_fragmentation_and_packet_too_big() {
    let port_v4 = Ipv4Addr::new(172, 16, 0, 2);
    // Constrained upstream Port MTU = 600 bytes!
    let port = MockPort::new(Some(port_v4), None, 600);
    let writeback = MockWriteback::new(0);

    let port_for_handler = port.clone();
    let handler = Arc::new(TestHandler {
        decide: Box::new(move |_proto, _src, _dst, _first| FlowVerdict {
            action: ActionFlow,
            port: Some(port_for_handler.clone()),
            ..Default::default()
        }),
        dns_reply: None,
    });

    let dispatcher = ForwardDispatcher::new(
        handler,
        writeback.clone(),
        default_logger(),
        1500,
        UDPNatOptions::default(),
        Duration::from_secs(60),
    );
    let unhandled = Arc::new(Mutex::new(Vec::new()));
    let (stage, resume_sig) = setup_stage_with_sync_resume(&dispatcher, unhandled);

    let client = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 2), 41000);
    let server = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443);

    // 1. Establish TCP flow, then send 1400B TSO aggregate -> segmented into <=600B TCP segments!
    let mut syn = build_ipv4_tcp(client, server, 1, 0, TcpFlags::SYN, &[], &[], true);
    assert!(stage.dispatch(&mut syn));
    wait_resumed(&resume_sig, 1);
    let _ = port.take_sent();

    let mut big_tcp = build_ipv4_tcp(
        client,
        server,
        2,
        1,
        TcpFlags::ACK | TcpFlags::PSH,
        &[],
        &[0x5au8; 1300],
        true,
    );
    assert!(stage.dispatch(&mut big_tcp));
    stage.flush();
    let tcp_segs = port.take_sent();
    assert_eq!(
        tcp_segs.len(),
        3,
        "1300B TCP payload split across 560B MSS segments"
    );
    for seg in &tcp_segs {
        assert!(seg.len() <= 600);
        assert_valid_checksums(seg);
    }

    // 2. UDP with DF=0 exceeding MTU 600 -> fragmented into IPv4 fragments!
    let client_udp1 = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 2), 41001);
    let mut udp_df0 = build_ipv4_udp(client_udp1, server, &[0x11u8; 1100], false, false);
    assert!(stage.dispatch(&mut udp_df0));
    wait_resumed(&resume_sig, 2);
    let udp_frags = port.take_sent();
    assert!(udp_frags.len() >= 2);
    for frag in &udp_frags {
        assert!(frag.len() <= 600);
        assert_valid_checksums(frag);
    }

    // 3. UDP with DF=1 exceeding MTU 600 -> elicits ICMPv4 Fragmentation Needed (MTU 600) on writeback!
    let client_udp2 = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 2), 41002);
    let mut udp_df1 = build_ipv4_udp(client_udp2, server, &[0x22u8; 1100], false, true);
    assert!(stage.dispatch(&mut udp_df1));
    wait_resumed(&resume_sig, 3);
    assert!(port.take_sent().is_empty());
    let wb_ptb = writeback.take_packets();
    assert_eq!(wb_ptb.len(), 1);
    assert_valid_checksums(&wb_ptb[0]);
    assert_eq!(Icmpv4::new(&wb_ptb[0][20..]).mtu(), 600);

    dispatcher.close();
}
