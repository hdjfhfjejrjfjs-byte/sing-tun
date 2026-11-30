//! Comprehensive unit and lifecycle tests for `sing-tun-monitor`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use sing_tun_core::{
    default_interface_finder, default_logger, DefaultInterfaceMonitorOptions, InterfaceFinder,
    IpPrefix, NetInterface, Result, TunError,
};
use sing_tun_monitor::dnsinfo::{
    self, parse_resolv_conf, parse_scutil_dns, Configuration, Resolver,
};
use sing_tun_monitor::monitor::route_parse::{
    ANDROID_RULE_MASK_DEFAULT, ANDROID_RULE_MASK_VPN, DARWIN_AF_INET, DARWIN_AF_INET6,
    DARWIN_AF_UNSPEC, DARWIN_RTA_DST, DARWIN_RTF_GATEWAY, DARWIN_RTF_IFSCOPE, DARWIN_RTF_UP,
    DARWIN_RTM_GET, DARWIN_RTM_VERSION, DARWIN_SIZEOF_RT_MSGHDR, LINUX_FRA_FWMASK, LINUX_FRA_TABLE,
    LINUX_FRA_UID_RANGE, LINUX_RTA_DST, LINUX_RTA_OIF, LINUX_RTA_PRIORITY, LINUX_RTA_TABLE,
    LINUX_RTM_NEWROUTE, LINUX_RTM_NEWRULE, LINUX_RTN_UNICAST, LINUX_RT_TABLE_MAIN, NLMSG_DONE,
};
use sing_tun_monitor::monitor::{
    build_darwin_rtm_get_v4, darwin_has_relevant_route_event, default_interface_changed,
    interface_networks, new_default_interface_monitor, new_network_update_monitor,
    parse_darwin_rib_routes, parse_netlink_routes, parse_netlink_rules,
    select_android_default_interface, select_darwin_default_interface,
    select_linux_default_interface, NetlinkRoute,
};
use sing_tun_monitor::packages::{
    new_package_manager, new_package_manager_with_paths, parse_packages_abx, parse_packages_list,
    parse_packages_text_xml, parse_packages_xml, PackageManagerOptions, ABX_MAGIC_V0,
};

#[derive(Clone)]
struct MockInterfaceFinder {
    ifaces: Vec<NetInterface>,
}

impl InterfaceFinder for MockInterfaceFinder {
    fn interfaces(&self) -> Result<Vec<NetInterface>> {
        Ok(self.ifaces.clone())
    }
}

fn make_iface(index: u32, name: &str, flags: u32, cidrs: &[&str]) -> NetInterface {
    NetInterface {
        index,
        mtu: 1500,
        name: name.to_string(),
        hardware_addr: Some([0x02, 0x00, 0x00, 0x00, 0x00, index as u8]),
        flags,
        addresses: cidrs.iter().map(|c| c.parse().unwrap()).collect(),
    }
}

// ============================================================================
// 1. `dnsinfo` Configuration::select & parser tests
// ============================================================================

#[test]
fn test_dnsinfo_configuration_select_parity() {
    let default_v4: SocketAddr = "1.1.1.1:53".parse().unwrap();
    let en0_v4: SocketAddr = "192.168.1.1:53".parse().unwrap();
    let corp_v4: SocketAddr = "10.10.0.53:5353".parse().unwrap();

    let cfg = Configuration {
        resolvers: vec![
            // Domain-specific split DNS resolver -> must NOT be chosen as default.
            Resolver {
                interface_index: 0,
                domain: "corp.internal".into(),
                servers: vec![corp_v4],
                search: vec![],
                timeout: Duration::from_secs(5),
            },
            // Empty-domain resolver with missing servers -> must be skipped!
            Resolver {
                interface_index: 0,
                domain: String::new(),
                servers: vec![],
                search: vec!["local".into()],
                timeout: Duration::from_secs(5),
            },
            // Valid global default empty-domain resolver.
            Resolver {
                interface_index: 5,
                domain: String::new(),
                servers: vec![default_v4],
                search: vec!["lan".into()],
                timeout: Duration::from_secs(2),
            },
        ],
        scoped_resolvers: vec![
            // Scoped resolver with empty servers -> must be skipped!
            Resolver {
                interface_index: 17,
                domain: String::new(),
                servers: vec![],
                search: vec![],
                timeout: Duration::ZERO,
            },
            // Scoped resolver for interface 17 with valid servers.
            Resolver {
                interface_index: 17,
                domain: String::new(),
                servers: vec![en0_v4],
                search: vec!["home.arpa".into()],
                timeout: Duration::from_secs(5),
            },
        ],
    };

    // 1. Scoped interface match (index 17) skips empty-server entry and returns the populated one.
    let sel_17 = cfg.select(17).expect("scoped resolver for if_index 17");
    assert_eq!(sel_17.interface_index, 17);
    assert_eq!(sel_17.servers, vec![en0_v4]);

    // 2. Non-existent scoped interface (index 99) falls back to default empty-domain resolver.
    let sel_99 = cfg.select(99).expect("fallback to global default resolver");
    assert_eq!(sel_99.domain, "");
    assert_eq!(sel_99.servers, vec![default_v4]);

    // 3. interface_index == 0 ignores scoped_resolvers and selects default empty-domain resolver.
    let sel_0 = cfg.select(0).expect("global default resolver for index 0");
    assert_eq!(sel_0.servers, vec![default_v4]);

    // 4. Configuration with only domain-specific / server-less resolvers returns None.
    let empty_servers_cfg = Configuration {
        resolvers: vec![Resolver {
            interface_index: 0,
            domain: "local".into(),
            servers: vec![],
            search: vec![],
            timeout: Duration::from_secs(5),
        }],
        scoped_resolvers: vec![Resolver {
            interface_index: 17,
            domain: String::new(),
            servers: vec![],
            search: vec![],
            timeout: Duration::ZERO,
        }],
    };
    assert_eq!(empty_servers_cfg.select(17), None);
    assert_eq!(empty_servers_cfg.select(0), None);
}

#[test]
fn test_parse_scutil_dns_scoped_unscoped_ipv4_ipv6_ports_search_timeout() {
    let fixture = r#"
DNS configuration

resolver #1
  search domain[0] : corp.example.com
  search domain[1] : prod.example.com
  nameserver[0] : 172.19.0.2
  nameserver[1] : 2001:4860:4860::8888
  if_index : 24 (utun4)
  timeout  : 3
  flags    : Request A records, Request AAAA records
  reach    : 0x00000002 (Reachable)

resolver #2
  domain   : consul.local
  nameserver[0] : 127.0.0.1
  port     : 8600
  timeout  : 5
  order    : 100000

resolver #3
  domain   : local
  options  : mdns
  timeout  : 5
  order    : 300000

DNS configuration (for scoped queries)

resolver #1
  search domain[0] : home.arpa
  nameserver[0] : 192.168.1.1
  nameserver[1] : [2606:4700:4700::1111]:5353
  nameserver[2] : fe80::1%en0
  if_index : 17 (en0)
  timeout  : 10
  flags    : Scoped, Request A records
  reach    : 0x00000002 (Reachable)

DNS configuration (for supplemental, service-specific queries)

resolver #1
  nameserver[0] : 100.100.100.100
  if_index : 30 (utun9)
"#;

    let cfg = parse_scutil_dns(fixture);
    assert_eq!(cfg.resolvers.len(), 3);
    assert_eq!(cfg.scoped_resolvers.len(), 1);

    // Unscoped #1
    let r1 = &cfg.resolvers[0];
    assert_eq!(r1.interface_index, 24);
    assert_eq!(r1.domain, "");
    assert_eq!(r1.search, vec!["corp.example.com", "prod.example.com"]);
    assert_eq!(r1.timeout, Duration::from_secs(3));
    assert_eq!(
        r1.servers,
        vec![
            "172.19.0.2:53".parse::<SocketAddr>().unwrap(),
            "[2001:4860:4860::8888]:53".parse::<SocketAddr>().unwrap(),
        ]
    );

    // Unscoped #2 with custom `port : 8600`
    let r2 = &cfg.resolvers[1];
    assert_eq!(r2.domain, "consul.local");
    assert_eq!(
        r2.servers,
        vec!["127.0.0.1:8600".parse::<SocketAddr>().unwrap()]
    );
    assert_eq!(r2.timeout, Duration::from_secs(5));

    // Scoped #1 on en0 (if_index 17) with IPv4, IPv6 custom port, and link-local %en0
    let s1 = &cfg.scoped_resolvers[0];
    assert_eq!(s1.interface_index, 17);
    assert_eq!(s1.search, vec!["home.arpa"]);
    assert_eq!(s1.timeout, Duration::from_secs(10));
    assert_eq!(s1.servers.len(), 3);
    assert_eq!(
        s1.servers[0],
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 1), 53))
    );
    assert_eq!(
        s1.servers[1],
        "[2606:4700:4700::1111]:5353".parse::<SocketAddr>().unwrap()
    );
    // Link-local fe80::1%en0 resolves scope_id from `if_index : 17 (en0)`!
    assert_eq!(
        s1.servers[2],
        SocketAddr::V6(SocketAddrV6::new(
            "fe80::1".parse::<Ipv6Addr>().unwrap(),
            53,
            0,
            17
        ))
    );

    // Selecting en0 (17) bypasses utun4 global resolver #1 and returns physical en0 DNS!
    let selected = cfg.select(17).unwrap();
    assert_eq!(selected.interface_index, 17);
    assert_eq!(
        selected.servers[0].ip(),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))
    );
}

#[test]
fn test_parse_resolv_conf_ipv4_ipv6_ports_search_domain_and_timeout() {
    let resolv = r#"
# Generated by NetworkManager
; secondary comment style
domain fallback.example.org.
search internal.corp. dev.corp
nameserver 8.8.8.8
nameserver 127.0.0.53:5353
nameserver 2001:4860:4860::8844
nameserver [::1]:5300
nameserver 9.9.9.9#9953
options ndots:2 timeout:4 attempts:3
"#;

    let cfg = parse_resolv_conf(resolv);
    assert_eq!(cfg.resolvers.len(), 1);
    assert!(cfg.scoped_resolvers.is_empty());

    let r = cfg.select(0).expect("resolv.conf default resolver");
    assert_eq!(r.domain, "");
    assert_eq!(r.search, vec!["internal.corp", "dev.corp"]);
    assert_eq!(r.timeout, Duration::from_secs(4));
    assert_eq!(
        r.servers,
        vec![
            "8.8.8.8:53".parse::<SocketAddr>().unwrap(),
            "127.0.0.53:5353".parse::<SocketAddr>().unwrap(),
            "[2001:4860:4860::8844]:53".parse::<SocketAddr>().unwrap(),
            "[::1]:5300".parse::<SocketAddr>().unwrap(),
            "9.9.9.9:9953".parse::<SocketAddr>().unwrap(),
        ]
    );

    // Also verify `domain` directive populates `search` when `search` is absent.
    let domain_only = parse_resolv_conf("domain corp.local.\nnameserver 1.1.1.1\n");
    let r_dom = domain_only.select(5).unwrap();
    assert_eq!(r_dom.search, vec!["corp.local"]);
    assert_eq!(
        r_dom.servers,
        vec!["1.1.1.1:53".parse::<SocketAddr>().unwrap()]
    );
}

// ============================================================================
// 2. Linux Netlink route/rule parsing & `my_interfaces` exclusion tests
// ============================================================================

fn push_nl_attr(buf: &mut Vec<u8>, rta_type: u16, payload: &[u8]) {
    let rta_len = (4 + payload.len()) as u16;
    buf.extend_from_slice(&rta_len.to_ne_bytes());
    buf.extend_from_slice(&rta_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    while (buf.len() & 3) != 0 {
        buf.push(0);
    }
}

fn append_nl_route_msg(
    stream: &mut Vec<u8>,
    family: u8,
    dst_len: u8,
    table: u32,
    oif: u32,
    priority: u32,
    dst_bytes: Option<&[u8]>,
) {
    let mut body = vec![0u8; 12];
    body[0] = family;
    body[1] = dst_len;
    body[4] = if table <= 255 { table as u8 } else { 254 };
    body[7] = LINUX_RTN_UNICAST;

    if let Some(dst) = dst_bytes {
        push_nl_attr(&mut body, LINUX_RTA_DST, dst);
    }
    push_nl_attr(&mut body, LINUX_RTA_TABLE, &table.to_ne_bytes());
    push_nl_attr(&mut body, LINUX_RTA_OIF, &oif.to_ne_bytes());
    push_nl_attr(&mut body, LINUX_RTA_PRIORITY, &priority.to_ne_bytes());

    let total_len = (16 + body.len()) as u32;
    stream.extend_from_slice(&total_len.to_ne_bytes());
    stream.extend_from_slice(&LINUX_RTM_NEWROUTE.to_ne_bytes());
    stream.extend_from_slice(&0x0002u16.to_ne_bytes()); // NLM_F_MULTI
    stream.extend_from_slice(&1u32.to_ne_bytes());
    stream.extend_from_slice(&1000u32.to_ne_bytes());
    stream.extend_from_slice(&body);
}

fn append_nl_done(stream: &mut Vec<u8>) {
    stream.extend_from_slice(&20u32.to_ne_bytes());
    stream.extend_from_slice(&NLMSG_DONE.to_ne_bytes());
    stream.extend_from_slice(&0u16.to_ne_bytes());
    stream.extend_from_slice(&1u32.to_ne_bytes());
    stream.extend_from_slice(&1000u32.to_ne_bytes());
    stream.extend_from_slice(&0i32.to_ne_bytes());
}

#[test]
fn test_linux_netlink_route_selection_and_my_interfaces_exclusion() {
    let finder = MockInterfaceFinder {
        ifaces: vec![
            make_iface(
                1,
                "lo",
                NetInterface::FLAG_UP | NetInterface::FLAG_LOOPBACK,
                &["127.0.0.1/8"],
            ),
            make_iface(
                2,
                "tun0",
                NetInterface::FLAG_UP | NetInterface::FLAG_POINT_TO_POINT,
                &["172.19.0.1/30"],
            ),
            make_iface(3, "wlan0", NetInterface::FLAG_UP, &["192.168.1.20/24"]),
            make_iface(4, "eth0", NetInterface::FLAG_UP, &["10.0.0.15/24"]),
        ],
    };

    let mut nl_buf = Vec::new();
    // 1. Custom policy table default route -> ignored (not RT_TABLE_MAIN).
    append_nl_route_msg(&mut nl_buf, 2, 0, 2022, 2, 1, None);
    // 2. Specific subnet route 192.168.1.0/24 in RT_TABLE_MAIN -> ignored (dst_len != 0).
    append_nl_route_msg(
        &mut nl_buf,
        2,
        24,
        LINUX_RT_TABLE_MAIN,
        3,
        10,
        Some(&[192, 168, 1, 0]),
    );
    // 3. Loopback default route -> excluded!
    append_nl_route_msg(&mut nl_buf, 2, 0, LINUX_RT_TABLE_MAIN, 1, 5, None);
    // 4. Our own TUN default route (`tun0`) with metric 20 -> excluded when in `my_interfaces`!
    append_nl_route_msg(&mut nl_buf, 2, 0, LINUX_RT_TABLE_MAIN, 2, 20, None);
    // 5. Wi-Fi default route (`wlan0`) with metric 600.
    append_nl_route_msg(&mut nl_buf, 2, 0, LINUX_RT_TABLE_MAIN, 3, 600, None);
    // 6. Ethernet default route (`eth0`) with metric 100 -> should win over `wlan0`!
    append_nl_route_msg(&mut nl_buf, 2, 0, LINUX_RT_TABLE_MAIN, 4, 100, None);
    append_nl_done(&mut nl_buf);

    let routes = parse_netlink_routes(&nl_buf).expect("parse netlink routes");
    assert_eq!(routes.len(), 6);

    // Without registering `tun0` in `my_interfaces`, `tun0` (metric 20) would be picked (while `lo` is still skipped).
    let without_exclusion = select_linux_default_interface(&routes, &finder, &[]).unwrap();
    assert_eq!(without_exclusion.name, "tun0");

    // With `tun0` registered in `my_interfaces`, `tun0` is excluded and `eth0` (metric 100 < 600) wins!
    let my_ifaces = vec!["tun0".to_string()];
    let selected = select_linux_default_interface(&routes, &finder, &my_ifaces).unwrap();
    assert_eq!(selected.name, "eth0");
    assert_eq!(selected.index, 4);

    // Excluding all non-loopback default interfaces returns `TunError::NoRoute`.
    let all_excluded = vec!["tun0".to_string(), "eth0".to_string(), "wlan0".to_string()];
    let err = select_linux_default_interface(&routes, &finder, &all_excluded).unwrap_err();
    assert!(matches!(err, TunError::NoRoute));
}

#[test]
fn test_android_netlink_vpn_rule_and_override_selection() {
    let finder = MockInterfaceFinder {
        ifaces: vec![
            make_iface(10, "tun0", NetInterface::FLAG_UP, &["172.19.0.1/30"]),
            make_iface(11, "wlan0", NetInterface::FLAG_UP, &["192.168.10.5/24"]),
        ],
    };

    let mut rules_buf = Vec::new();
    let append_rule =
        |buf: &mut Vec<u8>, fwmask: u32, table: u32, uid_range: Option<(u32, u32)>| {
            let mut body = vec![0u8; 12];
            body[0] = 2; // AF_INET
            push_nl_attr(&mut body, LINUX_FRA_FWMASK, &fwmask.to_ne_bytes());
            push_nl_attr(&mut body, LINUX_FRA_TABLE, &table.to_ne_bytes());
            if let Some((start, end)) = uid_range {
                let mut range_bytes = [0u8; 8];
                range_bytes[0..4].copy_from_slice(&start.to_ne_bytes());
                range_bytes[4..8].copy_from_slice(&end.to_ne_bytes());
                push_nl_attr(&mut body, LINUX_FRA_UID_RANGE, &range_bytes);
            }
            let total_len = (16 + body.len()) as u32;
            buf.extend_from_slice(&total_len.to_ne_bytes());
            buf.extend_from_slice(&LINUX_RTM_NEWRULE.to_ne_bytes());
            buf.extend_from_slice(&0x0002u16.to_ne_bytes());
            buf.extend_from_slice(&1u32.to_ne_bytes());
            buf.extend_from_slice(&1u32.to_ne_bytes());
            buf.extend_from_slice(&body);
        };

    // VPN rule without UID range -> ignored (`monitor_android.go:19`)
    append_rule(&mut rules_buf, ANDROID_RULE_MASK_VPN, 999, None);
    // Active Android VPN rule with UID range -> table 1002 (`tun0`)
    append_rule(
        &mut rules_buf,
        ANDROID_RULE_MASK_VPN,
        1002,
        Some((10000, 99999)),
    );
    // Underlying physical network rule -> table 1003 (`wlan0`)
    append_rule(&mut rules_buf, ANDROID_RULE_MASK_DEFAULT, 1003, None);
    append_nl_done(&mut rules_buf);

    let rules = parse_netlink_rules(&rules_buf).expect("parse netlink rules");
    assert_eq!(rules.len(), 3);

    let routes_provider = |_table: u32| -> Result<Vec<NetlinkRoute>> {
        Ok(vec![
            NetlinkRoute {
                family: 2,
                dst_len: 0,
                has_dst: false,
                table: 1002,
                link_index: 10,
                priority: 0,
                scope: 0,
                route_type: LINUX_RTN_UNICAST,
            },
            NetlinkRoute {
                family: 2,
                dst_len: 0,
                has_dst: false,
                table: 1003,
                link_index: 11,
                priority: 0,
                scope: 0,
                route_type: LINUX_RTN_UNICAST,
            },
        ])
    };

    // When `override_android_vpn == false`, detects `vpn_enabled == true` and selects `wlan0` (table 1003).
    let (iface_normal, vpn_normal) =
        select_android_default_interface(&rules, routes_provider, &finder, &[], false).unwrap();
    assert!(vpn_normal);
    assert_eq!(iface_normal.name, "wlan0");

    // When `override_android_vpn == true`, selects the VPN table 1002 (`tun0`).
    let (iface_override, vpn_override) =
        select_android_default_interface(&rules, routes_provider, &finder, &[], true).unwrap();
    assert!(vpn_override);
    assert_eq!(iface_override.name, "tun0");
}

#[test]
fn test_darwin_rib_parsing_and_utun_my_interface_exclusion() {
    let finder = MockInterfaceFinder {
        ifaces: vec![
            make_iface(
                1,
                "lo0",
                NetInterface::FLAG_UP | NetInterface::FLAG_LOOPBACK,
                &["127.0.0.1/8"],
            ),
            make_iface(20, "utun4", NetInterface::FLAG_UP, &["172.19.0.1/30"]),
            make_iface(21, "bridge100", NetInterface::FLAG_UP, &["192.168.64.1/24"]),
            make_iface(17, "en0", NetInterface::FLAG_UP, &["192.168.1.50/24"]),
        ],
    };

    // Helper building a raw Darwin `rt_msghdr` with compressed 0-length `/0` netmask (`[0,0,0,0]`).
    let build_darwin_default_v4 = |if_index: u16, flags: i32| -> Vec<u8> {
        let mut msg = vec![0u8; DARWIN_SIZEOF_RT_MSGHDR];
        // RTAX_DST (16 bytes sockaddr_in 0.0.0.0) + RTAX_GATEWAY (16 bytes) + RTAX_NETMASK (4 bytes sa_len=0!)
        let mut dst_sa = [0u8; 16];
        dst_sa[0] = 16;
        dst_sa[1] = DARWIN_AF_INET;
        let mut gw_sa = [0u8; 16];
        gw_sa[0] = 16;
        gw_sa[1] = DARWIN_AF_INET;
        gw_sa[4..8].copy_from_slice(&[192, 168, 1, 1]);
        let mask_sa = [0u8, DARWIN_AF_UNSPEC, 0, 0]; // Compressed XNU /0 radix mask!

        msg.extend_from_slice(&dst_sa);
        msg.extend_from_slice(&gw_sa);
        msg.extend_from_slice(&mask_sa);

        let msglen = msg.len() as u16;
        msg[0..2].copy_from_slice(&msglen.to_ne_bytes());
        msg[2] = DARWIN_RTM_VERSION;
        msg[3] = DARWIN_RTM_GET;
        msg[4..6].copy_from_slice(&if_index.to_ne_bytes());
        msg[8..12].copy_from_slice(&flags.to_ne_bytes());
        let addrs: i32 = DARWIN_RTA_DST | 0x2 | 0x4; // RTA_DST | RTA_GATEWAY | RTA_NETMASK
        msg[12..16].copy_from_slice(&addrs.to_ne_bytes());
        msg
    };

    let mut rib = Vec::new();
    // 1. `utun4` default route -> automatically excluded (`utun*`)
    rib.extend_from_slice(&build_darwin_default_v4(
        20,
        DARWIN_RTF_UP | DARWIN_RTF_GATEWAY,
    ));
    // 2. `bridge100` registered in `my_interfaces` -> excluded
    rib.extend_from_slice(&build_darwin_default_v4(
        21,
        DARWIN_RTF_UP | DARWIN_RTF_GATEWAY,
    ));
    // 3. Scoped `en0` vs unscoped `en0`
    rib.extend_from_slice(&build_darwin_default_v4(
        17,
        DARWIN_RTF_UP | DARWIN_RTF_GATEWAY | DARWIN_RTF_IFSCOPE,
    ));

    assert!(darwin_has_relevant_route_event(&rib));
    let parsed = parse_darwin_rib_routes(&rib);
    assert_eq!(parsed.len(), 3);
    assert_eq!(parsed[0].netmask_ones, Some(0));

    let chosen =
        select_darwin_default_interface(&parsed, &finder, &["bridge100".to_string()]).unwrap();
    assert_eq!(chosen.name, "en0");
    assert_eq!(chosen.index, 17);

    // Also verify `build_darwin_rtm_get_v4` round-trips through `parse_darwin_rib_routes`.
    let rtm_get = build_darwin_rtm_get_v4(Ipv4Addr::new(8, 8, 8, 8), 42, 1234);
    let get_parsed = parse_darwin_rib_routes(&rtm_get);
    assert_eq!(get_parsed.len(), 1);
    assert_eq!(get_parsed[0].seq, 42);
    assert_eq!(get_parsed[0].pid, 1234);
    assert_eq!(
        get_parsed[0].dst,
        Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))
    );

    // Verify IPv6 ::/0 fallback when no IPv4 default route exists.
    let mut rib6 = vec![0u8; DARWIN_SIZEOF_RT_MSGHDR];
    let mut dst6 = [0u8; 28];
    dst6[0] = 28;
    dst6[1] = DARWIN_AF_INET6;
    let mask6 = [0u8, DARWIN_AF_UNSPEC, 0, 0];
    rib6.extend_from_slice(&dst6);
    rib6.extend_from_slice(&mask6);
    let len6 = rib6.len() as u16;
    rib6[0..2].copy_from_slice(&len6.to_ne_bytes());
    rib6[2] = DARWIN_RTM_VERSION;
    rib6[3] = DARWIN_RTM_GET;
    rib6[4..6].copy_from_slice(&17u16.to_ne_bytes());
    rib6[8..12].copy_from_slice(&(DARWIN_RTF_UP | DARWIN_RTF_GATEWAY).to_ne_bytes());
    rib6[12..16].copy_from_slice(&(DARWIN_RTA_DST | 0x4i32).to_ne_bytes());
    let parsed6 = parse_darwin_rib_routes(&rib6);
    let chosen6 = select_darwin_default_interface(&parsed6, &finder, &[]).unwrap();
    assert_eq!(chosen6.name, "en0");
}

#[test]
fn test_default_interface_changed_ipv6_privacy_address_rotation() {
    let base = make_iface(
        17,
        "en0",
        NetInterface::FLAG_UP,
        &[
            "192.168.1.50/24",
            "2001:db8:abcd:1234:1111:2222:3333:4444/64",
        ],
    );
    let rotated_slaac = make_iface(
        17,
        "en0",
        NetInterface::FLAG_UP,
        &[
            "192.168.1.50/24",
            "2001:db8:abcd:1234:aaaa:bbbb:cccc:dddd/64",
            "2001:db8:abcd:1234::99/128",
        ],
    );
    let new_v6_subnet = make_iface(
        17,
        "en0",
        NetInterface::FLAG_UP,
        &["192.168.1.50/24", "2001:db8:abcd:9999::1/64"],
    );

    assert_eq!(
        interface_networks(&base.addresses),
        vec![
            "192.168.1.50/24".parse::<IpPrefix>().unwrap(),
            "2001:db8:abcd:1234::/64".parse::<IpPrefix>().unwrap(),
        ]
    );
    assert!(default_interface_changed(None, &base));
    assert!(!default_interface_changed(Some(&base), &rotated_slaac));
    assert!(default_interface_changed(Some(&base), &new_v6_subnet));
}

// ============================================================================
// 3. Android `packages.list`, text `packages.xml`, and `ABX\0` binary XML tests
// ============================================================================

#[test]
fn test_parse_packages_list_and_text_xml() {
    let list_fixture = r#"
# Android packages.list
com.android.chrome 10142 0 /data/user/0/com.android.chrome default:targetSdkVersion=34 3003,3002
com.android.settings 1000 0 /data/user_de/0/com.android.settings platform:privapp:targetSdkVersion=34 none
com.android.systemui 1000 0 /data/user_de/0/com.android.systemui platform:privapp:targetSdkVersion=34 1065,3002
io.nekohasekai.sfa 10288 0 /data/user/0/io.nekohasekai.sfa default:targetSdkVersion=34 3003
"#;

    let list_table = parse_packages_list(list_fixture).expect("parse packages.list");
    assert_eq!(
        list_table.id_by_package.get("com.android.chrome"),
        Some(&10142)
    );
    assert_eq!(
        list_table.id_by_package.get("io.nekohasekai.sfa"),
        Some(&10288)
    );
    assert_eq!(list_table.package_id_count(), 3); // UIDs: 1000, 10142, 10288
    assert_eq!(
        list_table.package_by_id.get(&1000).unwrap(),
        &vec![
            "com.android.settings".to_string(),
            "com.android.systemui".to_string()
        ]
    );

    let xml_fixture = r#"<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
<packages>
    <!-- Ignored comment: <package name="com.fake.injected" userId="65534" /> -->
    <version sdkVersion="34" databaseVersion="3" fingerprint="google/husky/husky:14" />
    <shared-user name="android.uid.system" userId="1000">
        <sigs count="1"><cert index="0" /></sigs>
    </shared-user>
    <shared-user name='android.uid.phone' userId='1001' />
    <package name="com.android.systemui" codePath="/system_ext/priv-app/SystemUI" sharedUserId="1000" version="34">
        <sigs count="1" />
    </package>
    <package name="com.android.settings" codePath="/system_ext/priv-app/Settings" sharedUserId="1000" />
    <package name="io.nekohasekai.sfa" codePath="/data/app/sfa" userId="10288" label="sing-box &amp; VPN" />
</packages>
"#;

    let xml_table = parse_packages_text_xml(xml_fixture).expect("parse text packages.xml");
    assert_eq!(xml_table.id_by_package.get("com.fake.injected"), None);
    assert_eq!(
        xml_table.id_by_package.get("io.nekohasekai.sfa"),
        Some(&10288)
    );
    assert_eq!(
        xml_table.id_by_package.get("com.android.systemui"),
        Some(&1000)
    );
    assert_eq!(
        xml_table.shared_by_package.get("android.uid.system"),
        Some(&1000)
    );
    assert_eq!(
        xml_table.shared_by_package.get("android.uid.phone"),
        Some(&1001)
    );
    assert_eq!(
        xml_table.shared_by_id.get(&1000).map(String::as_str),
        Some("android.uid.system")
    );
    assert_eq!(xml_table.package_id_count(), 2); // 1000 & 10288
    assert_eq!(xml_table.shared_user_count(), 2); // 1000 & 1001
}

#[test]
fn test_parse_packages_abx_binary_xml_and_package_manager_lifecycle() {
    // Build a realistic Android 12+ BinaryXmlSerializer (`ABX\0`) stream using interned strings,
    // TypeInt, TypeIntHex, TypeString, TypeBooleanTrue, and COMMENT tokens.
    let mut abx = Vec::new();
    abx.extend_from_slice(&ABX_MAGIC_V0);
    abx.push(0); // START_DOCUMENT

    let push_utf = |b: &mut Vec<u8>, s: &str| {
        b.extend_from_slice(&(s.len() as u16).to_be_bytes());
        b.extend_from_slice(s.as_bytes());
    };
    let push_new_interned = |b: &mut Vec<u8>, s: &str| {
        b.extend_from_slice(&0xFFFFu16.to_be_bytes());
        push_utf(b, s);
    };
    let push_interned_ref = |b: &mut Vec<u8>, idx: u16| {
        b.extend_from_slice(&idx.to_be_bytes());
    };

    // <packages> (intern #0 = "packages")
    abx.push(2); // START_TAG
    push_new_interned(&mut abx, "packages");

    // <!-- binary comment -->
    abx.push(9); // COMMENT
    push_utf(&mut abx, "abx comment");

    // <shared-user name="android.uid.system" userId=1000 />
    // intern #1 = "shared-user", #2 = "name", #3 = "userId"
    abx.push(2); // START_TAG
    push_new_interned(&mut abx, "shared-user");
    abx.push((2 << 4) | 15); // ATTRIBUTE | TypeString
    push_new_interned(&mut abx, "name");
    push_utf(&mut abx, "android.uid.system");
    abx.push((6 << 4) | 15); // ATTRIBUTE | TypeInt
    push_new_interned(&mut abx, "userId");
    abx.extend_from_slice(&1000i32.to_be_bytes());
    abx.push(3); // END_TAG
    push_interned_ref(&mut abx, 1);

    // <package name="com.android.phone" sharedUserId=1000 enabled=true />
    // intern #4 = "package", #5 = "sharedUserId", #6 = "enabled"
    abx.push(2); // START_TAG
    push_new_interned(&mut abx, "package");
    abx.push((2 << 4) | 15); // ATTRIBUTE | TypeString
    push_interned_ref(&mut abx, 2); // "name"
    push_utf(&mut abx, "com.android.phone");
    abx.push((6 << 4) | 15); // ATTRIBUTE | TypeInt
    push_new_interned(&mut abx, "sharedUserId");
    abx.extend_from_slice(&1000i32.to_be_bytes());
    abx.push((12 << 4) | 15); // ATTRIBUTE | TypeBooleanTrue
    push_new_interned(&mut abx, "enabled");
    abx.push(3); // END_TAG
    push_interned_ref(&mut abx, 4);

    // <package name="io.nekohasekai.sfa" userId=0x2830 (10288) /> using interned refs!
    abx.push(2); // START_TAG
    push_interned_ref(&mut abx, 4); // "package"
    abx.push((2 << 4) | 15); // ATTRIBUTE | TypeString
    push_interned_ref(&mut abx, 2); // "name"
    push_utf(&mut abx, "io.nekohasekai.sfa");
    abx.push((7 << 4) | 15); // ATTRIBUTE | TypeIntHex
    push_interned_ref(&mut abx, 3); // "userId"
    abx.extend_from_slice(&10288i32.to_be_bytes());
    abx.push(3); // END_TAG
    push_interned_ref(&mut abx, 4);

    // </packages>
    abx.push(3); // END_TAG
    push_interned_ref(&mut abx, 0);
    abx.push(1); // END_DOCUMENT

    let table = parse_packages_abx(&abx).expect("parse ABX binary XML");
    assert_eq!(parse_packages_xml(&abx).unwrap(), table);
    assert_eq!(table.id_by_package.get("com.android.phone"), Some(&1000));
    assert_eq!(table.id_by_package.get("io.nekohasekai.sfa"), Some(&10288));
    assert_eq!(
        table.shared_by_package.get("android.uid.system"),
        Some(&1000)
    );

    // Exercise `new_package_manager_with_paths` lifecycle with temp files!
    let tmp_dir =
        std::env::temp_dir().join(format!("sing-tun-monitor-pkg-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let xml_path = tmp_dir.join("packages.xml");
    let list_path = tmp_dir.join("packages.list");
    std::fs::write(&xml_path, &abx).unwrap();

    let updated_pkgs = Arc::new(AtomicUsize::new(0));
    let updated_shared = Arc::new(AtomicUsize::new(0));
    let up_p = Arc::clone(&updated_pkgs);
    let up_s = Arc::clone(&updated_shared);

    let pm = new_package_manager_with_paths(
        PackageManagerOptions {
            callback: Some(Arc::new(move |pkgs: usize, shared: usize| {
                up_p.store(pkgs, Ordering::SeqCst);
                up_s.store(shared, Ordering::SeqCst);
            })),
            logger: default_logger(),
        },
        &xml_path,
        &list_path,
    );

    pm.start().expect("start package manager");
    assert_eq!(updated_pkgs.load(Ordering::SeqCst), 2);
    assert_eq!(updated_shared.load(Ordering::SeqCst), 1);
    assert_eq!(pm.id_by_package("io.nekohasekai.sfa"), Some(10288));
    assert_eq!(pm.shared_id_by_package("android.uid.system"), Some(1000));
    assert_eq!(
        pm.package_by_id(10288).as_deref(),
        Some("io.nekohasekai.sfa")
    );
    assert_eq!(
        pm.shared_package_by_id(1000).as_deref(),
        Some("android.uid.system")
    );
    pm.close().expect("close package manager");

    // Verify fallback to `packages.list` when `packages.xml` is absent!
    std::fs::remove_file(&xml_path).unwrap();
    std::fs::write(
        &list_path,
        "org.mozilla.firefox 10301 0 /data/user/0/org.mozilla.firefox default 3003\n",
    )
    .unwrap();
    let pm_fallback =
        new_package_manager_with_paths(PackageManagerOptions::default(), &xml_path, &list_path);
    pm_fallback.start().expect("fallback to packages.list");
    assert_eq!(
        pm_fallback.id_by_package("org.mozilla.firefox"),
        Some(10301)
    );
    pm_fallback.close().unwrap();

    let _ = std::fs::remove_dir_all(&tmp_dir);

    #[cfg(not(target_os = "android"))]
    {
        assert!(matches!(
            new_package_manager(PackageManagerOptions::default()),
            Err(TunError::Unsupported(_))
        ));
    }
}

// ============================================================================
// 4. Live NetworkUpdateMonitor + DefaultInterfaceMonitor + dnsinfo lifecycle test
// ============================================================================

#[test]
fn test_live_monitor_and_dnsinfo_lifecycle() {
    // 1. Live `dnsinfo::copy` and `dnsinfo::new_watcher` start/close lifecycle.
    let dns_cfg = dnsinfo::copy().expect("dnsinfo::copy should succeed");
    let _ = dns_cfg.select(0);
    let dns_watcher = dnsinfo::new_watcher(|| {}).expect("dnsinfo::new_watcher");
    dns_watcher.close().expect("dns_watcher.close");

    // 2. Live `NetworkUpdateMonitor` + `DefaultInterfaceMonitor` lifecycle.
    let logger = default_logger();
    let net_mon =
        new_network_update_monitor(Arc::clone(&logger)).expect("new_network_update_monitor");

    let net_cb_hits = Arc::new(AtomicUsize::new(0));
    let net_cb_hits_clone = Arc::clone(&net_cb_hits);
    let net_token = net_mon.register_callback(Arc::new(move || {
        net_cb_hits_clone.fetch_add(1, Ordering::SeqCst);
    }));

    net_mon.start().expect("net_mon.start()");

    let def_mon = new_default_interface_monitor(
        Arc::clone(&net_mon),
        logger,
        DefaultInterfaceMonitorOptions {
            interface_finder: default_interface_finder(),
            override_android_vpn: false,
            under_network_extension: false,
        },
    )
    .expect("new_default_interface_monitor");

    def_mon.register_my_interface("utun99");
    def_mon.register_my_interface("utun99"); // duplicate registration should be deduplicated
    assert_eq!(def_mon.my_interfaces(), vec!["utun99".to_string()]);
    assert!(!def_mon.override_android_vpn());
    assert!(!def_mon.android_vpn_enabled());

    let iface_cb_count = Arc::new(AtomicUsize::new(0));
    let iface_cb_clone = Arc::clone(&iface_cb_count);
    let def_token = def_mon.register_callback(Arc::new(move |_iface, _flags| {
        iface_cb_clone.fetch_add(1, Ordering::SeqCst);
    }));

    def_mon.start().expect("def_mon.start()");
    assert!(
        iface_cb_count.load(Ordering::SeqCst) >= 1,
        "DefaultInterfaceMonitor::start() must emit initial state (either valid egress interface or NoRoute)"
    );

    if let Some(iface) = def_mon.default_interface() {
        assert!(
            !iface.is_loopback(),
            "default interface must never be loopback"
        );
        assert_ne!(
            iface.name, "utun99",
            "default interface must exclude my_interfaces"
        );
        #[cfg(target_os = "macos")]
        assert!(
            !iface.name.starts_with("utun"),
            "Darwin default interface must exclude utun* tunnels, got {}",
            iface.name
        );
    }

    def_mon.unregister_callback(def_token);
    net_mon.unregister_callback(net_token);

    let close_start = std::time::Instant::now();
    def_mon.close().expect("def_mon.close()");
    net_mon.close().expect("net_mon.close()");
    assert!(
        close_start.elapsed() < Duration::from_secs(1),
        "closing monitors should unblock and join threads immediately"
    );
}
