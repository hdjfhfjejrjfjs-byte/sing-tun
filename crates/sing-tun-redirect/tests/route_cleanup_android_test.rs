use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use sing_tun_core::{
    default_interface_finder, AutoRedirectHandler, AutoRedirectOptions, CancelToken,
    CloseHandlerFunc, IpPrefix, NetInterface, NoopLogger, Options, Socksaddr, TcpStreamConn,
    TunError, UidRange, DEFAULT_IPROUTE2_AUTO_REDIRECT_FALLBACK_RULE_INDEX,
    DEFAULT_IPROUTE2_RULE_INDEX, DNS_MODE_HIJACK,
};
use sing_tun_redirect::{
    build_android_vpn_service_rules_for_family, build_bypass_routes, bypass_address_set,
    calculate_redirect_route_changes, cleanup_leftovers, cleanup_leftovers_with,
    decode_route_nlmsg, decode_rule_nlmsg, discover_android_vpn_service_tables,
    encode_ingress_discard_value, encode_route_nlmsg, encode_rule_nlmsg, exec_in_netns,
    ingress_discard_value_matches, ipv4_to_ingress_discard_key, new_auto_redirect,
    normalize_cleanup_options, rebuild_bypass_route_family, resolve_netns_path, MockRouteBackend,
    NetNs, RecordingIptablesExecutor, RouteBackend, RtRoute, RtRule, AF_INET6_U8, AF_INET_U8,
    ANDROID_NET_ID_MASK, REDIRECT_ROUTE_RULE_PRIORITY,
};

struct DummyHandler;
impl AutoRedirectHandler for DummyHandler {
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

#[test]
fn test_redirect_route_reconciliation_and_rtnetlink_roundtrip() {
    let eth0 = NetInterface {
        index: 2,
        mtu: 1500,
        name: "eth0".to_string(),
        hardware_addr: None,
        flags: NetInterface::FLAG_UP,
        addresses: vec![
            "192.168.1.5/24".parse().unwrap(),
            "2001:db8::5/64".parse().unwrap(),
        ],
    };
    let stale = RtRoute {
        family: AF_INET_U8,
        dst: Some(IpPrefix::v4(Ipv4Addr::LOCALHOST, 32)),
        link_index: 99,
        table: 4000,
        ..Default::default()
    };

    let (to_add, to_del) =
        calculate_redirect_route_changes(4000, &[eth0], std::slice::from_ref(&stale), true, true);
    assert_eq!(to_del, vec![stale]);
    assert_eq!(to_add.len(), 2);
    assert!(to_add
        .iter()
        .any(|r| r.family == AF_INET_U8 && r.link_index == 2));
    assert!(to_add
        .iter()
        .any(|r| r.family == AF_INET6_U8 && r.link_index == 2));

    // RTNETLINK Route & Rule wire round-trip (including table > 255, mark/mask, uid_range, dport + invert)
    let mut route = to_add[0].clone();
    route.gateway = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
    route.priority = 100;
    let route_wire = encode_route_nlmsg(24, 0x0001, 1, &route);
    let decoded_route = decode_route_nlmsg(&route_wire[16..]).expect("decode route");
    assert_eq!(decoded_route.table, 4000);
    assert_eq!(decoded_route.link_index, 2);
    assert_eq!(decoded_route.dst, route.dst);
    assert_eq!(decoded_route.gateway, route.gateway);
    assert_eq!(decoded_route.priority, 100);

    let mut rule = RtRule::new(AF_INET6_U8);
    rule.priority = 9000;
    rule.table = 1010;
    rule.mark = Some(0x0040_0000);
    rule.mask = Some(0x00e0_0000);
    rule.iif_name = "lo".to_string();
    rule.uid_range = Some(UidRange::new(10000, 19999));
    rule.dport_range = Some((53, 53));
    rule.invert = true;
    rule.dst = Some(IpPrefix::v6(
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
        32,
    ));

    let rule_wire = encode_rule_nlmsg(32, 0x0001, 2, &rule);
    let decoded_rule = decode_rule_nlmsg(&rule_wire[16..]).expect("decode rule");
    assert_eq!(decoded_rule.priority, 9000);
    assert_eq!(decoded_rule.table, 1010);
    assert_eq!(decoded_rule.mark, Some(0x0040_0000));
    assert_eq!(decoded_rule.mask, Some(0x00e0_0000));
    assert_eq!(decoded_rule.iif_name, "lo");
    assert_eq!(decoded_rule.uid_range, Some(UidRange::new(10000, 19999)));
    assert_eq!(decoded_rule.dport_range, Some((53, 53)));
    assert!(decoded_rule.invert);
    assert_eq!(decoded_rule.dst, rule.dst);
}

#[test]
fn test_android_vpn_service_rules_bypass_routes_and_bpf_helpers() {
    let opts = Options {
        name: "tun0".to_string(),
        auto_route: true,
        dns_mode: DNS_MODE_HIJACK.to_string(),
        inet4_address: vec!["172.19.0.1/30".parse().unwrap()],
        auto_redirect_input_mark: 0x0040_0000,
        auto_redirect_output_mark: 0x0020_0000,
        auto_redirect_reset_mark: 0x0060_0000,
        ..Default::default()
    };

    let mut local_rule = RtRule::new(AF_INET_U8);
    local_rule.priority = 12000;
    local_rule.table = 97;
    local_rule.iif_name = "tun0".to_string();

    let mut wlan_rule = RtRule::new(AF_INET_U8);
    wlan_rule.priority = 22000;
    wlan_rule.table = 1020;
    wlan_rule.mark = Some(0);
    wlan_rule.mask = Some(ANDROID_NET_ID_MASK);

    let tables =
        discover_android_vpn_service_tables(&[local_rule.clone(), wlan_rule.clone()], "tun0");
    assert_eq!(tables.local_network, 97);
    assert_eq!(tables.physical, vec![1020]);

    let vpn_rules = build_android_vpn_service_rules_for_family(
        &opts,
        AF_INET_U8,
        10,
        &[local_rule.clone(), wlan_rule.clone()],
    );
    // input -> 1010, reset -> 97, local output (iif lo) -> 97, physical output (iif lo) -> 1020
    assert_eq!(vpn_rules.len(), 4);
    assert_eq!(vpn_rules[0].table, 1010);
    assert_eq!(vpn_rules[1].table, 97);
    assert_eq!(vpn_rules[2].iif_name, "lo");
    assert_eq!(vpn_rules[3].table, 1020);

    // Bypass route builder against MockRouteBackend
    let mut backend = MockRouteBackend::new();
    backend.rules.push(local_rule);
    backend.rules.push(wlan_rule);
    backend.routes.push(RtRoute {
        family: AF_INET_U8,
        dst: Some("192.168.1.0/24".parse().unwrap()),
        link_index: 20,
        table: 97,
        ..Default::default()
    });
    backend.routes.push(RtRoute {
        family: AF_INET_U8,
        dst: None, // 0.0.0.0/0 default route
        gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
        link_index: 20,
        table: 1020,
        ..Default::default()
    });

    let exclude: Vec<IpPrefix> = vec![
        "192.168.1.128/25".parse().unwrap(),
        "10.0.0.0/8".parse().unwrap(),
    ];
    rebuild_bypass_route_family(
        &mut backend,
        &opts,
        AF_INET_U8,
        5555,
        &[],
        &exclude,
        &NoopLogger,
    )
    .expect("rebuild bypass routes");

    let built = backend.route_list_filtered(Some(AF_INET_U8), 5555).unwrap();
    assert_eq!(built.len(), 2);
    // 192.168.1.128/25 matched specific table 97 (no gateway); 10.0.0.0/8 matched default table 1020 (with gateway)
    assert!(built
        .iter()
        .any(|r| r.dst == Some("192.168.1.128/25".parse().unwrap()) && r.gateway.is_none()));
    assert!(built
        .iter()
        .any(|r| r.dst == Some("10.0.0.0/8".parse().unwrap())
            && r.gateway == Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))));

    // Bypass rule uses `! dport 53` when DNS hijack is active
    assert!(backend
        .rules
        .iter()
        .any(|r| r.table == 5555 && r.invert && r.dport_range == Some((53, 53))));

    // Direct bypass_address_set subtracts TUN subnet
    let set = bypass_address_set(
        AF_INET_U8,
        &["1.1.1.1/32".parse().unwrap()],
        &[],
        &opts.inet4_address,
    );
    assert!(!set.contains(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
    assert!(!set.contains(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1))));
    assert!(set.contains(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    let direct_routes = build_bypass_routes(AF_INET_U8, &set, &built, 7777);
    assert!(!direct_routes.is_empty());

    // BPF ingress discard map helpers
    let key = ipv4_to_ingress_discard_key(Ipv4Addr::new(172, 19, 0, 1));
    assert_eq!(
        key,
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 172, 19, 0, 1]
    );
    let val = encode_ingress_discard_value(10);
    assert!(ingress_discard_value_matches(val, 10));
    assert!(!ingress_discard_value_matches(val, 11));
}

#[test]
fn test_cleanup_leftovers_normalization_and_cross_platform_safety() {
    let opts = Options {
        iproute2_rule_index: 0,
        iproute2_auto_redirect_fallback_rule_index: 0,
        auto_redirect_mark_mode: true,
        auto_redirect_tproxy_mark: 0x2026,
        ..Default::default()
    };

    let mut norm = opts.clone();
    normalize_cleanup_options(&mut norm);
    assert_eq!(norm.iproute2_rule_index, DEFAULT_IPROUTE2_RULE_INDEX);
    assert_eq!(
        norm.iproute2_auto_redirect_fallback_rule_index,
        DEFAULT_IPROUTE2_AUTO_REDIRECT_FALLBACK_RULE_INDEX
    );
    assert!(norm.auto_route);
    assert_eq!(norm.file_descriptor, 0);

    // Test full `cleanup_leftovers_with` against MockRouteBackend + RecordingIptablesExecutor
    let mut route_backend = MockRouteBackend::new();
    // Stale TUN rule at 9001, fallback rule at 32768, unrelated user rule at 500
    for prio in [500u32, 9001, 32768] {
        let mut r = RtRule::new(AF_INET_U8);
        r.priority = prio;
        r.table = 2022;
        route_backend.rules.push(r);
    }
    // Stale redirect rule at priority 1 -> table 4321 + route inside table 4321
    let mut redir_rule = RtRule::new(AF_INET_U8);
    redir_rule.priority = REDIRECT_ROUTE_RULE_PRIORITY;
    redir_rule.table = 4321;
    route_backend.rules.push(redir_rule);
    route_backend.routes.push(RtRoute {
        family: AF_INET_U8,
        dst: Some(IpPrefix::v4(Ipv4Addr::LOCALHOST, 32)),
        table: 4321,
        ..Default::default()
    });
    // Stale TPROXY rule at priority 1 with mark 0x2026 -> table 4322
    let mut tproxy_rule = RtRule::new(AF_INET6_U8);
    tproxy_rule.priority = REDIRECT_ROUTE_RULE_PRIORITY;
    tproxy_rule.mark = Some(0x2026);
    tproxy_rule.table = 4322;
    route_backend.rules.push(tproxy_rule);

    let mut ipt_exec = RecordingIptablesExecutor::new().with_save_output(
        "/sbin/iptables",
        "nat",
        "-N sing-box-prerouting\n-A PREROUTING -j sing-box-prerouting\n",
    );
    let mut deleted_nft_tables = Vec::new();

    cleanup_leftovers_with(
        opts.clone(),
        "sing-box",
        &mut route_backend,
        &mut ipt_exec,
        &["/sbin/iptables".to_string()],
        |tbl| deleted_nft_tables.push(tbl.to_string()),
    );

    // Only unrelated priority 500 rule survives; table 4321 routes flushed; nftables & iptables cleaned!
    assert_eq!(route_backend.rules.len(), 1);
    assert_eq!(route_backend.rules[0].priority, 500);
    assert!(route_backend.routes.is_empty());
    assert_eq!(deleted_nft_tables, vec!["sing-box".to_string()]);
    assert!(ipt_exec
        .invocations
        .iter()
        .any(|i| i.args.join(" ") == "-w -t nat -X sing-box-prerouting"));

    // Public `cleanup_leftovers` is safe to invoke on non-Linux (no-op)
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        cleanup_leftovers(opts, "sing-box");

        let redirect_res = new_auto_redirect(AutoRedirectOptions {
            tun_options: Options::default(),
            context: CancelToken::new(),
            handler: Arc::new(DummyHandler),
            logger: Arc::new(NoopLogger),
            network_monitor: None,
            interface_finder: default_interface_finder(),
            table_name: "sing-box".to_string(),
            disable_nftables: false,
            custom_redirect_port: None,
            custom_redirect_listener_fd: None,
            route_address_set: None,
            android_vpn_service: false,
        });
        assert!(matches!(redirect_res, Err(TunError::Unsupported(_))));
    }

    // NetNs helpers
    assert_eq!(resolve_netns_path(""), "");
    assert_eq!(resolve_netns_path("container1"), "/run/netns/container1");
    assert_eq!(resolve_netns_path("/proc/123/ns/net"), "/proc/123/ns/net");
    let ns = NetNs::new("");
    assert!(ns.is_empty());
    assert_eq!(exec_in_netns("", || Ok(42)).unwrap(), 42);
    let _ = &cleanup_leftovers;
    let _ = &new_auto_redirect;
}
