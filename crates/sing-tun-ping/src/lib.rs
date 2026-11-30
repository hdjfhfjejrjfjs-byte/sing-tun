#![deny(unsafe_op_in_unsafe_fn)]
//! Pure Rust ICMP Echo / traceroute socket, destination session tracker, and `sing_tun_core::Port`
//! implementation (`sing-tun/ping` 1:1 port).

pub mod cmsg;
pub mod conn;
pub mod destination;
pub mod filter;
pub mod port;
pub mod socket;
pub mod unprivileged;

pub use cmsg::{
    parse_ipv4_control_message, parse_ipv6_control_message, parse_ipv6_control_message_windows,
    Ipv4ControlMessage, Ipv6ControlMessage, WIN_IPV6_HOPLIMIT, WIN_IPV6_RECVTCLASS,
    WIN_IPV6_TCLASS,
};
pub use conn::{connect, Conn};
pub use destination::{
    connect_destination, is_permission_error, Destination, PacketWriter, REQUESTS_LIMIT,
};
pub use filter::{eval_bpf_filter, ident_filter_program, IdentFilterState, SockFilter};
pub use port::{new_port, Port, PortControlFunc, DEFAULT_FLOW_TIMEOUT};
pub use socket::ControlFunc;
pub use unprivileged::{UnprivilegedConn, MAX_ICMP_PACKET_SIZE};

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{mpsc, Arc};
    use std::thread;
    use std::time::{Duration, Instant};

    use parking_lot::Mutex;
    use rand::Rng;
    use sing_tun_core::{
        default_logger, CancelToken, NoopLogger, PacketBuf, Port as CorePort, Result, Return,
        TunError,
    };
    use sing_tun_proto::checksum;
    use sing_tun_proto::header::{
        icmpv4_checksum, icmpv6_checksum, Icmpv4, Icmpv4Code, Icmpv4Mut, Icmpv4Type, Icmpv6,
        Icmpv6Mut, Icmpv6Type, Ipv4, Ipv4Fields, Ipv4Mut, Ipv6, Ipv6Fields, Ipv6Mut,
        ICMPV4_MINIMUM_SIZE, ICMPV4_PAYLOAD_OFFSET, ICMPV4_PROTOCOL_NUMBER, ICMPV6_MINIMUM_SIZE,
        ICMPV6_PROTOCOL_NUMBER, IPV4_FLAG_DONT_FRAGMENT, IPV4_MINIMUM_SIZE, IPV6_MINIMUM_SIZE,
    };

    use crate::conn::{
        prepare_packet_buf, prepare_write_ip_v4, prepare_write_ip_v6, rewrite_received_ipv4_packet,
        synthesize_ipv4_from_icmp, synthesize_ipv6_from_icmp,
    };
    use crate::destination::{rewrite_icmpv4_error, PingRequest, RequestTracker};

    /// Serializes live loopback ICMP socket tests because Darwin unprivileged `SOCK_DGRAM` ICMP
    /// sockets and raw ICMP sockets deliver all loopback ICMP packets to every open socket.
    static LOOPBACK_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn build_ipv4_echo_packet(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        ttl: u8,
        ident: u16,
        seq: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let total_len = IPV4_MINIMUM_SIZE + ICMPV4_MINIMUM_SIZE + payload.len();
        let mut buf = vec![0u8; total_len];
        let mut ip = Ipv4Mut::new(&mut buf);
        ip.encode(&Ipv4Fields {
            tos: 0,
            total_length: total_len as u16,
            id: 0x1234,
            flags: IPV4_FLAG_DONT_FRAGMENT,
            fragment_offset: 0,
            ttl,
            protocol: ICMPV4_PROTOCOL_NUMBER,
            checksum: 0,
            src_addr: src,
            dst_addr: dst,
        });
        let ip_csum = ip.compute_wire_checksum();
        ip.set_checksum(ip_csum);

        let mut icmp = Icmpv4Mut::new(ip.payload_mut());
        icmp.set_type(Icmpv4Type::ECHO);
        icmp.set_code(Icmpv4Code::UNUSED);
        icmp.set_ident(ident);
        icmp.set_sequence(seq);
        icmp.payload_mut().copy_from_slice(payload);
        let icmp_csum = icmpv4_checksum(icmp.as_bytes(), 0);
        icmp.set_checksum(icmp_csum);
        buf
    }

    fn build_ipv6_echo_packet(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        hop_limit: u8,
        ident: u16,
        seq: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let payload_len = ICMPV6_MINIMUM_SIZE + payload.len();
        let mut buf = vec![0u8; IPV6_MINIMUM_SIZE + payload_len];
        let mut ip = Ipv6Mut::new(&mut buf);
        ip.encode(&Ipv6Fields {
            traffic_class: 0x20,
            flow_label: 0,
            payload_length: payload_len as u16,
            transport_protocol: ICMPV6_PROTOCOL_NUMBER,
            hop_limit,
            src_addr: src,
            dst_addr: dst,
        });
        let mut icmp = Icmpv6Mut::new(ip.payload_mut());
        icmp.set_type(Icmpv6Type::ECHO_REQUEST);
        icmp.set_ident(ident);
        icmp.set_sequence(seq);
        icmp.payload_mut().copy_from_slice(payload);
        let csum = icmpv6_checksum(icmp.as_bytes(), &src.octets(), &dst.octets(), 0, 0);
        icmp.set_checksum(csum);
        buf
    }

    // =========================================================================
    // Pure Packet Synthesis, Darwin Raw Quirk, and Checksum Unit Tests
    // =========================================================================

    #[test]
    fn test_ipv4_write_and_read_synthesis_ident_inversion() {
        let client_ip = Ipv4Addr::new(172, 19, 0, 1);
        let target_ip = Ipv4Addr::new(1, 1, 1, 1);
        let orig_ident = 0x51a6u16;
        let seq = 7u16;
        let body = b"sing-tun-rust-ping";

        let req_pkt = build_ipv4_echo_packet(client_ip, target_ip, 55, orig_ident, seq, body);

        // 1. Privileged / Darwin mode (`invert_ident = true`): wire ident is `!orig_ident`
        let (src, ttl, wire_ident, wire_icmp) = prepare_write_ip_v4(&req_pkt, true).unwrap();
        assert_eq!(src, client_ip);
        assert_eq!(ttl, 55);
        assert_eq!(wire_ident, Some(!orig_ident));
        assert_eq!(Icmpv4::new(&wire_icmp).ident(), !orig_ident);
        assert_eq!(checksum::checksum(&wire_icmp, 0), 0xffff);

        // Simulate Echo Reply coming back on Darwin raw/dgram socket (with Darwin host-endian ip_len & ip_off!)
        let total_len = IPV4_MINIMUM_SIZE + wire_icmp.len();
        let mut darwin_raw_buf = PacketBuf::with_capacity(0, total_len, 0);
        darwin_raw_buf.extend_tail(total_len);
        {
            let mut ip = Ipv4Mut::new(darwin_raw_buf.as_mut_slice());
            ip.set_header_length(IPV4_MINIMUM_SIZE as u8);
            ip.set_tos(0);
            // On Darwin raw/dgram ICMPv4 sockets, kernel sets `ip_len = payload_len` in host endian!
            ip.set_total_length_darwin_raw(wire_icmp.len() as u16);
            ip.set_flags_fragment_offset_darwin_raw(0, 0);
            ip.set_ttl(58);
            ip.set_protocol(ICMPV4_PROTOCOL_NUMBER);
            ip.set_source_addr(target_ip);
            ip.set_destination_addr(Ipv4Addr::new(192, 168, 1, 100));
            let raw_slice = ip.into_inner();
            raw_slice[IPV4_MINIMUM_SIZE..].copy_from_slice(&wire_icmp);
            let mut icmp = Icmpv4Mut::new(&mut raw_slice[IPV4_MINIMUM_SIZE..]);
            icmp.set_type(Icmpv4Type::ECHO_REPLY);
            let csum = icmpv4_checksum(icmp.as_bytes(), 0);
            icmp.set_checksum(csum);
        }

        rewrite_received_ipv4_packet(&mut darwin_raw_buf, client_ip, true, true).unwrap();
        let parsed_ip = Ipv4::new(darwin_raw_buf.as_slice());
        assert!(parsed_ip.is_valid(darwin_raw_buf.len()));
        assert!(parsed_ip.is_checksum_valid());
        assert_eq!(parsed_ip.source_addr(), target_ip);
        assert_eq!(parsed_ip.destination_addr(), client_ip);
        assert_eq!(parsed_ip.ttl(), 58);

        let parsed_icmp = Icmpv4::new(parsed_ip.payload());
        assert_eq!(parsed_icmp.icmp_type(), Icmpv4Type::ECHO_REPLY);
        assert_eq!(parsed_icmp.ident(), orig_ident);
        assert_eq!(parsed_icmp.sequence(), seq);
        assert_eq!(parsed_icmp.payload(), body);
        assert_eq!(checksum::checksum(parsed_icmp.as_bytes(), 0), 0xffff);

        // 2. Linux unprivileged mode (`invert_ident = false`): synthesize IPv4 header from ICMP + cmsg TTL
        let (_, _, no_inv_id, unpriv_icmp) = prepare_write_ip_v4(&req_pkt, false).unwrap();
        assert_eq!(no_inv_id, None);
        assert_eq!(Icmpv4::new(&unpriv_icmp).ident(), orig_ident);

        let mut synth_buf = PacketBuf::with_capacity(0, 128, 0);
        prepare_packet_buf(&mut synth_buf, IPV4_MINIMUM_SIZE, 128);
        synth_buf.free_bytes_mut()[..unpriv_icmp.len()].copy_from_slice(&unpriv_icmp);
        synth_buf.truncate(unpriv_icmp.len());
        {
            let mut reply_icmp = Icmpv4Mut::new(synth_buf.as_mut_slice());
            reply_icmp.set_type(Icmpv4Type::ECHO_REPLY);
            let csum = icmpv4_checksum(reply_icmp.as_bytes(), 0);
            reply_icmp.set_checksum(csum);
        }
        synthesize_ipv4_from_icmp(&mut synth_buf, target_ip, client_ip, 52, false);
        let synth_ip = Ipv4::new(synth_buf.as_slice());
        assert!(synth_ip.is_valid(synth_buf.len()));
        assert!(synth_ip.is_checksum_valid());
        assert_eq!(synth_ip.ttl(), 52);
        assert_eq!(synth_ip.source_addr(), target_ip);
        assert_eq!(synth_ip.destination_addr(), client_ip);
        assert_eq!(Icmpv4::new(synth_ip.payload()).ident(), orig_ident);
    }

    #[test]
    fn test_ipv6_write_and_read_synthesis_ident_and_hoplimit() {
        let client_ip: Ipv6Addr = "fdfe:dcba:9876::1".parse().unwrap();
        let target_ip: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let orig_ident = 0x9988u16;
        let seq = 42u16;
        let body = b"ipv6-echo-payload";

        let req_pkt = build_ipv6_echo_packet(client_ip, target_ip, 61, orig_ident, seq, body);
        let (src, hl, wire_ident, mut wire_icmp) = prepare_write_ip_v6(&req_pkt, true).unwrap();
        assert_eq!(src, client_ip);
        assert_eq!(hl, 61);
        assert_eq!(wire_ident, Some(!orig_ident));
        assert_eq!(Icmpv6::new(&wire_icmp).ident(), !orig_ident);

        // Turn wire_icmp into an Echo Reply from target_ip
        {
            let mut icmp = Icmpv6Mut::new(&mut wire_icmp);
            icmp.set_type(Icmpv6Type::ECHO_REPLY);
        }
        let mut buf = PacketBuf::from_vec(Vec::new());
        prepare_packet_buf(&mut buf, IPV6_MINIMUM_SIZE, 256);
        buf.free_bytes_mut()[..wire_icmp.len()].copy_from_slice(&wire_icmp);
        buf.truncate(wire_icmp.len());

        synthesize_ipv6_from_icmp(&mut buf, target_ip, client_ip, 59, 0x28, true).unwrap();

        let ip6 = Ipv6::new(buf.as_slice());
        assert!(ip6.is_valid(buf.len()));
        assert_eq!(ip6.hop_limit(), 59);
        assert_eq!(ip6.tos(), (0x28, 0));
        assert_eq!(ip6.source_addr(), target_ip);
        assert_eq!(ip6.destination_addr(), client_ip);

        let icmp6 = Icmpv6::new(ip6.payload());
        assert_eq!(icmp6.icmp_type(), Icmpv6Type::ECHO_REPLY);
        assert_eq!(icmp6.ident(), orig_ident);
        assert_eq!(icmp6.sequence(), seq);
        assert_eq!(icmp6.payload(), body);
        // Verify ICMPv6 pseudo-header + message checksum == 0xffff!
        let ph = checksum::pseudo_header_checksum(
            ICMPV6_PROTOCOL_NUMBER,
            &target_ip.octets(),
            &client_ip.octets(),
            icmp6.as_bytes().len() as u16,
        );
        assert_eq!(checksum::checksum(icmp6.as_bytes(), ph), 0xffff);
    }

    // =========================================================================
    // RequestTracker & Traceroute ICMPv4 Error Rewriting Tests
    // =========================================================================

    #[test]
    fn test_request_tracker_limit_eviction_and_pruning() {
        let mut tracker = RequestTracker::new();
        let t0 = Instant::now();
        let timeout = Duration::from_secs(10);
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));

        for seq in 0..(REQUESTS_LIMIT as u16 + 10) {
            tracker.register(
                PingRequest {
                    source: src,
                    destination: dst,
                    identifier: 1,
                    sequence: seq,
                },
                t0,
                timeout,
            );
        }
        assert_eq!(tracker.len(), REQUESTS_LIMIT);
        // Oldest 10 (0..10) must have been evicted; 10..1034 must remain.
        assert!(!tracker.contains(&PingRequest {
            source: src,
            destination: dst,
            identifier: 1,
            sequence: 0,
        }));
        assert!(tracker.contains(&PingRequest {
            source: src,
            destination: dst,
            identifier: 1,
            sequence: 10,
        }));

        // Advance past timeout -> prune removes expired entries
        tracker.prune(t0 + Duration::from_secs(11), timeout);
        assert_eq!(tracker.len(), 0);
    }

    #[test]
    fn test_rewrite_icmpv4_error_restores_inner_ident_and_checksums() {
        let tun_client = Ipv4Addr::new(172, 19, 0, 1);
        let host_egress = Ipv4Addr::new(192, 168, 1, 50);
        let transit_router = Ipv4Addr::new(203, 0, 113, 1);
        let final_target = Ipv4Addr::new(8, 8, 8, 8);
        let orig_ident = 0x3344u16;
        let wire_ident = !orig_ident;
        let seq = 9u16;

        // Inner quoted packet as seen on wire (with host_egress source and `!orig_ident`)
        let inner_wire =
            build_ipv4_echo_packet(host_egress, final_target, 1, wire_ident, seq, b"trace");

        // Build outer TimeExceeded packet after `Conn::read_ip` has rewritten outer dst -> tun_client
        let outer_total = IPV4_MINIMUM_SIZE + ICMPV4_PAYLOAD_OFFSET + inner_wire.len();
        let mut pkt = vec![0u8; outer_total];
        {
            let mut outer_ip = Ipv4Mut::new(&mut pkt);
            outer_ip.encode(&Ipv4Fields {
                total_length: outer_total as u16,
                ttl: 250,
                protocol: ICMPV4_PROTOCOL_NUMBER,
                src_addr: transit_router,
                dst_addr: tun_client,
                ..Default::default()
            });
            let csum = outer_ip.compute_wire_checksum();
            outer_ip.set_checksum(csum);

            let mut outer_icmp = Icmpv4Mut::new(outer_ip.payload_mut());
            outer_icmp.set_type(Icmpv4Type::TIME_EXCEEDED);
            outer_icmp.set_code(Icmpv4Code::TTL_EXCEEDED);
            outer_icmp.payload_mut().copy_from_slice(&inner_wire);
            let icmp_csum = icmpv4_checksum(outer_icmp.as_bytes(), 0);
            outer_icmp.set_checksum(icmp_csum);
        }

        // Unmatched tracker rejects packet
        assert_eq!(rewrite_icmpv4_error(&mut pkt, |_| false), None);

        // Matched tracker rewrites inner ident, inner source IP, and all checksums
        let expected_req = PingRequest {
            source: IpAddr::V4(tun_client),
            destination: IpAddr::V4(final_target),
            identifier: orig_ident,
            sequence: seq,
        };
        let matched_seq = rewrite_icmpv4_error(&mut pkt, |r| *r == expected_req);
        assert_eq!(matched_seq, Some(seq));

        let outer_ip = Ipv4::new(&pkt);
        assert!(outer_ip.is_checksum_valid());
        let outer_icmp = Icmpv4::new(outer_ip.payload());
        assert_eq!(checksum::checksum(outer_icmp.as_bytes(), 0), 0xffff);

        let inner_ip = Ipv4::new(outer_icmp.payload());
        assert!(inner_ip.is_checksum_valid());
        assert_eq!(inner_ip.source_addr(), tun_client);
        assert_eq!(inner_ip.destination_addr(), final_target);

        let inner_icmp = Icmpv4::new(inner_ip.payload());
        assert_eq!(inner_icmp.ident(), orig_ident);
        assert_eq!(inner_icmp.sequence(), seq);
        assert_eq!(checksum::checksum(inner_icmp.as_bytes(), 0), 0xffff);
    }

    // =========================================================================
    // Port Lifecycle, Return Headroom, and Non-Echo Filtering Unit Tests
    // =========================================================================

    struct TestReturn {
        id: usize,
        headroom: usize,
        consume: bool,
        received: Mutex<Vec<Vec<u8>>>,
    }

    impl Return for TestReturn {
        fn return_id(&self) -> usize {
            self.id
        }

        fn return_headroom(&self) -> usize {
            self.headroom
        }

        fn return_packets(&self, packets: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
            self.received.lock().extend(packets.iter().cloned());
            if self.consume {
                Vec::new()
            } else {
                packets
            }
        }
    }

    #[test]
    fn test_port_metadata_attach_detach_and_non_echo_filtering() {
        let ctx = CancelToken::new();
        let port_a = new_port(ctx.clone(), default_logger(), None, Duration::ZERO);
        let port_b = new_port(ctx, default_logger(), None, Duration::from_secs(5));
        assert_ne!(port_a.port_id(), port_b.port_id());
        assert_eq!(
            port_a.port_addresses(),
            (Some(Ipv4Addr::UNSPECIFIED), Some(Ipv6Addr::UNSPECIFIED))
        );
        assert_eq!(port_a.port_mtu(), 0);

        let ret1 = Arc::new(TestReturn {
            id: 101,
            headroom: 16,
            consume: false,
            received: Mutex::new(Vec::new()),
        });
        let ret2 = Arc::new(TestReturn {
            id: 102,
            headroom: 24,
            consume: true,
            received: Mutex::new(Vec::new()),
        });

        port_a.attach_return(ret1.clone()).unwrap();
        // Duplicate attach is a no-op
        port_a.attach_return(ret1.clone()).unwrap();
        port_a.attach_return(ret2.clone()).unwrap();
        port_a.detach_return(101).unwrap();

        // Non-Echo packets (short, non-IP, Echo Reply) must be ignored without opening sockets
        let mut echo_reply =
            build_ipv4_echo_packet(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, 64, 1, 1, b"reply");
        Icmpv4Mut::new(Ipv4Mut::new(&mut echo_reply).payload_mut())
            .set_type(Icmpv4Type::ECHO_REPLY);

        port_a
            .write_packets(&[vec![], vec![0x45, 0x00], echo_reply])
            .unwrap();
        port_a.close().unwrap();
    }

    // =========================================================================
    // Live Loopback Socket Tests (1:1 Port of ping_test.go & destination_test.go)
    // =========================================================================

    fn skip_if_permission_denied<T>(res: Result<T>) -> Option<T> {
        match res {
            Ok(val) => Some(val),
            Err(err) if is_permission_error(&err) => {
                eprintln!("skipping ICMP socket test due to sandbox permission: {err}");
                None
            }
            Err(TunError::Unsupported(msg)) => {
                eprintln!("skipping ICMP socket test on unsupported platform: {msg}");
                None
            }
            Err(err) => panic!("unexpected ICMP error: {err}"),
        }
    }

    fn skip_if_ipv6_unavailable<T>(res: Result<T>) -> Option<T> {
        match res {
            Ok(val) => Some(val),
            Err(err) if is_permission_error(&err) => {
                eprintln!("skipping ICMPv6 test due to sandbox permission: {err}");
                None
            }
            Err(TunError::Io(ref io_err))
                if matches!(
                    io_err.kind(),
                    io::ErrorKind::AddrNotAvailable | io::ErrorKind::NetworkUnreachable
                ) =>
            {
                eprintln!("skipping ICMPv6 test (IPv6 loopback unavailable): {io_err}");
                None
            }
            #[cfg(unix)]
            Err(TunError::Io(ref io_err))
                if matches!(
                    io_err.raw_os_error(),
                    Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT | libc::ENETUNREACH)
                ) =>
            {
                eprintln!("skipping ICMPv6 test (IPv6 unsupported on host): {io_err}");
                None
            }
            Err(TunError::Unsupported(msg)) => {
                eprintln!("skipping ICMPv6 test: {msg}");
                None
            }
            Err(err) => panic!("unexpected ICMPv6 error: {err}"),
        }
    }

    #[test]
    fn test_control_func_invoked_and_propagates_error() {
        let _guard = LOOPBACK_TEST_LOCK.lock();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);
        let ctrl: ControlFunc = Some(Arc::new(move |fd| {
            assert!(fd >= 0);
            calls_clone.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }));

        let Some(conn) = skip_if_permission_denied(Conn::connect(
            CancelToken::new(),
            false,
            ctrl,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Duration::ZERO,
        )) else {
            return;
        };
        assert!(calls.load(Ordering::SeqCst) >= 1);
        conn.close().unwrap();

        let failing_ctrl: ControlFunc =
            Some(Arc::new(|_fd| Err(TunError::other("custom control error"))));
        let err = Conn::connect(
            CancelToken::new(),
            false,
            failing_ctrl,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Duration::ZERO,
        )
        .err()
        .expect("failing control_fn must abort connect");
        assert!(err.to_string().contains("custom control error"));
    }

    #[test]
    fn test_ping_ipv4_unprivileged_loopback() {
        let _guard = LOOPBACK_TEST_LOCK.lock();
        let addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let mut rng = rand::thread_rng();

        // 1. read_icmp (`testPingIPv4ReadICMP`)
        {
            let Some(conn) = skip_if_permission_denied(Conn::connect(
                CancelToken::new(),
                false,
                None,
                addr,
                Duration::ZERO,
            )) else {
                return;
            };
            let ident: u16 = rng.gen();
            let mut req = [0u8; ICMPV4_MINIMUM_SIZE];
            {
                let mut icmp = Icmpv4Mut::new(&mut req);
                icmp.set_type(Icmpv4Type::ECHO);
                icmp.set_ident(ident);
                icmp.set_sequence(1);
                let csum = icmpv4_checksum(icmp.as_bytes(), 0);
                icmp.set_checksum(csum);
            }
            if skip_if_permission_denied(conn.write_icmp(&req)).is_none() {
                return;
            }
            conn.set_read_deadline(Some(Instant::now() + Duration::from_secs(3)))
                .unwrap();

            let mut resp = [0u8; 256];
            loop {
                let (n, src_ip) = conn.read_icmp(&mut resp).unwrap();
                let icmp = Icmpv4::new(&resp[..n]);
                if icmp.icmp_type() == Icmpv4Type::ECHO_REPLY && icmp.ident() == ident {
                    assert_eq!(src_ip, addr);
                    break;
                }
            }
            conn.close().unwrap();
        }

        // 2. read_ip (`testPingIPv4ReadIP`)
        {
            let Some(conn) = skip_if_permission_denied(Conn::connect(
                CancelToken::new(),
                false,
                None,
                addr,
                Duration::ZERO,
            )) else {
                return;
            };
            let ident: u16 = rng.gen();
            let mut req = [0u8; ICMPV4_MINIMUM_SIZE];
            {
                let mut icmp = Icmpv4Mut::new(&mut req);
                icmp.set_type(Icmpv4Type::ECHO);
                icmp.set_ident(ident);
                icmp.set_sequence(2);
                let csum = icmpv4_checksum(icmp.as_bytes(), 0);
                icmp.set_checksum(csum);
            }
            if skip_if_permission_denied(conn.write_icmp(&req)).is_none() {
                return;
            }
            conn.set_local_addr(addr).unwrap();
            conn.set_read_deadline(Some(Instant::now() + Duration::from_secs(3)))
                .unwrap();

            let mut response = PacketBuf::with_capacity(0, MAX_ICMP_PACKET_SIZE, 0);
            loop {
                conn.read_ip(&mut response).unwrap();
                let ip = Ipv4::new(response.as_slice());
                let icmp = Icmpv4::new(ip.payload());
                if icmp.icmp_type() == Icmpv4Type::ECHO_REPLY && icmp.ident() == ident {
                    assert!(ip.ttl() > 0, "TTL must be populated");
                    assert_eq!(ip.destination_addr(), Ipv4Addr::LOCALHOST);
                    break;
                }
            }
            conn.close().unwrap();
        }

        // 3. write_ip (`testPingIPv4WriteIP`)
        {
            let Some(conn) = skip_if_permission_denied(Conn::connect(
                CancelToken::new(),
                false,
                None,
                addr,
                Duration::ZERO,
            )) else {
                return;
            };
            let ident: u16 = rng.gen();
            let packet = build_ipv4_echo_packet(
                Ipv4Addr::LOCALHOST,
                Ipv4Addr::LOCALHOST,
                64,
                ident,
                3,
                b"hello",
            );
            conn.set_local_addr(addr).unwrap();
            if skip_if_permission_denied(conn.write_ip(&packet)).is_none() {
                return;
            }
            conn.set_read_deadline(Some(Instant::now() + Duration::from_secs(3)))
                .unwrap();

            let mut response = PacketBuf::with_capacity(0, MAX_ICMP_PACKET_SIZE, 0);
            loop {
                conn.read_ip(&mut response).unwrap();
                let ip = Ipv4::new(response.as_slice());
                let icmp = Icmpv4::new(ip.payload());
                if icmp.icmp_type() == Icmpv4Type::ECHO_REPLY && icmp.ident() == ident {
                    assert!(ip.ttl() > 0);
                    assert_eq!(icmp.payload(), b"hello");
                    break;
                }
            }
            conn.close().unwrap();
        }
    }

    #[test]
    fn test_ping_ipv6_unprivileged_loopback() {
        let _guard = LOOPBACK_TEST_LOCK.lock();
        let addr = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let mut rng = rand::thread_rng();

        // 1. read_icmp (`testPingIPv6ReadICMP`)
        {
            let Some(conn) = skip_if_ipv6_unavailable(Conn::connect(
                CancelToken::new(),
                false,
                None,
                addr,
                Duration::ZERO,
            )) else {
                return;
            };
            let ident: u16 = rng.gen();
            let mut req = [0u8; ICMPV6_MINIMUM_SIZE];
            {
                let mut icmp = Icmpv6Mut::new(&mut req);
                icmp.set_type(Icmpv6Type::ECHO_REQUEST);
                icmp.set_ident(ident);
                icmp.set_sequence(1);
            }
            if skip_if_ipv6_unavailable(conn.write_icmp(&req)).is_none() {
                return;
            }
            conn.set_read_deadline(Some(Instant::now() + Duration::from_secs(3)))
                .unwrap();

            let mut resp = [0u8; 256];
            loop {
                let (n, _src_ip) = conn.read_icmp(&mut resp).unwrap();
                let icmp = Icmpv6::new(&resp[..n]);
                if icmp.icmp_type() == Icmpv6Type::ECHO_REPLY && icmp.ident() == ident {
                    break;
                }
            }
            conn.close().unwrap();
        }

        // 2. read_ip (`testPingIPv6ReadIP`)
        {
            let Some(conn) = skip_if_ipv6_unavailable(Conn::connect(
                CancelToken::new(),
                false,
                None,
                addr,
                Duration::ZERO,
            )) else {
                return;
            };
            let ident: u16 = rng.gen();
            let mut req = [0u8; ICMPV6_MINIMUM_SIZE];
            {
                let mut icmp = Icmpv6Mut::new(&mut req);
                icmp.set_type(Icmpv6Type::ECHO_REQUEST);
                icmp.set_ident(ident);
                icmp.set_sequence(2);
            }
            if skip_if_ipv6_unavailable(conn.write_icmp(&req)).is_none() {
                return;
            }
            conn.set_local_addr(addr).unwrap();
            conn.set_read_deadline(Some(Instant::now() + Duration::from_secs(3)))
                .unwrap();

            let mut response = PacketBuf::with_capacity(0, MAX_ICMP_PACKET_SIZE, 0);
            loop {
                conn.read_ip(&mut response).unwrap();
                let ip = Ipv6::new(response.as_slice());
                let icmp = Icmpv6::new(ip.payload());
                if icmp.icmp_type() == Icmpv6Type::ECHO_REPLY && icmp.ident() == ident {
                    assert!(ip.hop_limit() > 0, "HopLimit must be populated from cmsg");
                    assert_eq!(ip.destination_addr(), Ipv6Addr::LOCALHOST);
                    break;
                }
            }
            conn.close().unwrap();
        }

        // 3. write_ip (`testPingIPv6WriteIP`)
        {
            let Some(conn) = skip_if_ipv6_unavailable(Conn::connect(
                CancelToken::new(),
                false,
                None,
                addr,
                Duration::ZERO,
            )) else {
                return;
            };
            let ident: u16 = rng.gen();
            let packet = build_ipv6_echo_packet(
                Ipv6Addr::LOCALHOST,
                Ipv6Addr::LOCALHOST,
                64,
                ident,
                3,
                b"v6ping",
            );
            conn.set_local_addr(addr).unwrap();
            if skip_if_ipv6_unavailable(conn.write_ip(&packet)).is_none() {
                return;
            }
            conn.set_read_deadline(Some(Instant::now() + Duration::from_secs(3)))
                .unwrap();

            let mut response = PacketBuf::with_capacity(0, MAX_ICMP_PACKET_SIZE, 0);
            loop {
                conn.read_ip(&mut response).unwrap();
                let ip = Ipv6::new(response.as_slice());
                let icmp = Icmpv6::new(ip.payload());
                if icmp.icmp_type() == Icmpv6Type::ECHO_REPLY && icmp.ident() == ident {
                    assert!(ip.hop_limit() > 0);
                    assert_eq!(icmp.payload(), b"v6ping");
                    break;
                }
            }
            conn.close().unwrap();
        }
    }

    #[test]
    fn test_unprivileged_conn_methods_and_timeout() {
        let _guard = LOOPBACK_TEST_LOCK.lock();
        let addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let Some(uconn) = skip_if_permission_denied(UnprivilegedConn::new(
            CancelToken::new(),
            None,
            addr,
            Duration::from_secs(2),
        )) else {
            return;
        };

        assert_eq!(uconn.local_addr().ip(), IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(uconn.remote_addr().ip(), addr);
        assert!(uconn.set_deadline(None).is_err());
        assert!(uconn.set_write_deadline(None).is_err());

        // Past read deadline returns TimedOut immediately
        uconn
            .set_read_deadline(Some(Instant::now() - Duration::from_millis(10)))
            .unwrap();
        let mut scratch = [0u8; 64];
        assert!(uconn.read(&mut scratch).is_err());

        uconn.close().unwrap();
        assert!(uconn.is_closed());
        assert!(matches!(uconn.read(&mut scratch), Err(TunError::Closed)));
    }

    #[test]
    fn test_destination_is_closed_and_idle_expiry_and_port_roundtrip() {
        let _guard = LOOPBACK_TEST_LOCK.lock();

        // 1. `TestIsClosed` (`destination_test.go`)
        {
            let Some(destination) = skip_if_permission_denied(connect_destination(
                CancelToken::new(),
                Arc::new(NoopLogger),
                None,
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                None,
                Duration::from_secs(30),
            )) else {
                return;
            };
            thread::sleep(Duration::from_millis(200));
            assert!(!destination.is_closed());
            destination.close().unwrap();
            assert!(destination.is_closed());
        }

        // 2. `TestDestinationIdleExpiry` (`destination_test.go`)
        {
            let loopback = Ipv4Addr::LOCALHOST;
            let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(16);
            let writer: Arc<dyn PacketWriter> = Arc::new(move |pkt: &[u8]| {
                let _ = tx.try_send(pkt.to_vec());
                Ok(())
            });

            let Some(destination) = skip_if_permission_denied(connect_destination(
                CancelToken::new(),
                Arc::new(NoopLogger),
                None,
                IpAddr::V4(loopback),
                Some(writer),
                Duration::from_millis(800),
            )) else {
                return;
            };

            let req1 = build_ipv4_echo_packet(loopback, loopback, 64, 0x1111, 1, b"ping1");
            if skip_if_permission_denied(destination.write_packet(&req1)).is_none() {
                let _ = destination.close();
                return;
            }

            let reply = rx
                .recv_timeout(Duration::from_secs(3))
                .expect("expected ICMPv4 echo reply from Destination");
            let reply_ip = Ipv4::new(&reply);
            let reply_icmp = Icmpv4::new(reply_ip.payload());
            assert_eq!(reply_icmp.icmp_type(), Icmpv4Type::ECHO_REPLY);
            assert_eq!(reply_icmp.ident(), 0x1111);

            let noise = connect_destination(
                CancelToken::new(),
                Arc::new(NoopLogger),
                None,
                IpAddr::V4(loopback),
                None,
                Duration::from_secs(30),
            )
            .unwrap();

            let deadline = Instant::now() + Duration::from_secs(5);
            let mut seq = 0u16;
            while Instant::now() < deadline {
                seq = seq.wrapping_add(1);
                let noise_pkt =
                    build_ipv4_echo_packet(loopback, loopback, 64, 0x2222, seq, b"noise");
                let _ = noise.write_packet(&noise_pkt);
                if destination.is_closed() {
                    break;
                }
                thread::sleep(Duration::from_millis(120));
            }
            let _ = noise.close();
            assert!(
                destination.is_closed(),
                "flow must close after idle timeout despite unrelated ICMP traffic"
            );
        }

        // 3. End-to-end `ping::Port` Echo Request -> `Return` Echo Reply with headroom
        {
            let loopback = Ipv4Addr::LOCALHOST;
            let port = new_port(
                CancelToken::new(),
                Arc::new(NoopLogger),
                None,
                Duration::from_secs(5),
            );

            let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(8);
            struct ChannelReturn {
                tx: mpsc::SyncSender<Vec<u8>>,
            }
            impl Return for ChannelReturn {
                fn return_id(&self) -> usize {
                    777
                }
                fn return_headroom(&self) -> usize {
                    12
                }
                fn return_packets(&self, packets: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
                    for pkt in packets {
                        let _ = self.tx.try_send(pkt);
                    }
                    Vec::new()
                }
            }

            port.attach_return(Arc::new(ChannelReturn { tx })).unwrap();
            let echo_req = build_ipv4_echo_packet(loopback, loopback, 64, 0x7788, 10, b"port-e2e");
            if skip_if_permission_denied(port.write_packets(&[echo_req])).is_none() {
                let _ = port.close();
                return;
            }

            let returned = rx
                .recv_timeout(Duration::from_secs(3))
                .expect("expected Echo Reply returned through ping::Port Return path");
            // First 12 bytes are zeroed headroom requested by Return::return_headroom()
            assert_eq!(&returned[..12], &[0u8; 12]);
            let ip = Ipv4::new(&returned[12..]);
            assert!(ip.is_valid(returned.len() - 12));
            let icmp = Icmpv4::new(ip.payload());
            assert_eq!(icmp.icmp_type(), Icmpv4Type::ECHO_REPLY);
            assert_eq!(icmp.ident(), 0x7788);
            assert_eq!(icmp.sequence(), 10);
            assert_eq!(icmp.payload(), b"port-e2e");

            port.detach_return(777).unwrap();
            port.close().unwrap();
        }
    }
}
