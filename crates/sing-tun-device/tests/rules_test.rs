use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

use sing_tun_core::{IpPrefix, Options, TargetOs, UidRange};
use sing_tun_device::linux::netlink::{
    build_linux_policy_rules, build_linux_routes, decode_rule_summaries, encode_rule_msg,
    FR_ACT_GOTO, FR_ACT_TO_TBL, FR_ACT_UNREACHABLE, LINUX_AF_INET, LINUX_AF_INET6,
};
use sing_tun_device::rules::{
    build_android_rules, build_auto_route_ranges_for_os, build_excluded_ranges, excluded_ranges,
    route_prefixes, route_prefixes_for_os, PackageManager, ANDROID_USER_RANGE, USER_END,
};

fn p(s: &str) -> IpPrefix {
    s.parse().expect("valid prefix")
}

fn prefixes_contain(prefixes: &[IpPrefix], ip: IpAddr) -> bool {
    prefixes.iter().any(|pfx| pfx.contains(ip))
}

#[test]
fn route_prefixes_ipv4_and_ipv6_exclusion_splits_around_cidrs() {
    let mut opts = Options {
        auto_route: true,
        inet4_address: vec![p("172.19.0.1/30")],
        inet6_address: vec![p("fdfe:dcba:9876::1/126")],
        inet4_route_exclude_address: vec![p("192.168.0.0/16")],
        inet6_route_exclude_address: vec![p("fc00::/7")],
        ..Options::default()
    };

    let (v4, v6) = route_prefixes(&opts);

    // Excluding 192.168.0.0/16 (in 128.0.0.0/1) keeps 0.0.0.0/1 intact and splits 128.0.0.0/1!
    assert_eq!(v4[0], p("0.0.0.0/1"));
    assert!(prefixes_contain(&v4, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
    assert!(prefixes_contain(
        &v4,
        IpAddr::V4(Ipv4Addr::new(192, 167, 255, 255))
    ));
    assert!(!prefixes_contain(
        &v4,
        IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0))
    ));
    assert!(!prefixes_contain(
        &v4,
        IpAddr::V4(Ipv4Addr::new(192, 168, 255, 255))
    ));
    assert!(prefixes_contain(
        &v4,
        IpAddr::V4(Ipv4Addr::new(192, 169, 0, 0))
    ));
    assert!(prefixes_contain(
        &v4,
        IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255))
    ));

    // Excluding fc00::/7 (in 8000::/1) keeps ::/1 intact and splits 8000::/1!
    assert_eq!(v6[0], p("::/1"));
    assert!(prefixes_contain(
        &v6,
        "2001:4860:4860::8888".parse().unwrap()
    ));
    assert!(prefixes_contain(
        &v6,
        "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()
    ));
    assert!(!prefixes_contain(&v6, "fc00::1".parse().unwrap()));
    assert!(!prefixes_contain(&v6, "fdff:ffff::1".parse().unwrap()));
    assert!(prefixes_contain(&v6, "fe00::1".parse().unwrap()));
    assert!(prefixes_contain(
        &v6,
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()
    ));

    // Now exclude in the lower half (10.0.0.0/8 and 2001:db8::/32) -> upper half 128.0.0.0/1 and 8000::/1 remain intact!
    opts.inet4_route_exclude_address = vec![p("10.0.0.0/8")];
    opts.inet6_route_exclude_address = vec![p("2001:db8::/32")];
    let (v4_low, v6_low) = route_prefixes(&opts);
    assert_eq!(*v4_low.last().unwrap(), p("128.0.0.0/1"));
    assert_eq!(*v6_low.last().unwrap(), p("8000::/1"));
    assert!(!prefixes_contain(
        &v4_low,
        IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))
    ));
    assert!(prefixes_contain(
        &v4_low,
        IpAddr::V4(Ipv4Addr::new(9, 255, 255, 255))
    ));
    assert!(prefixes_contain(
        &v4_low,
        IpAddr::V4(Ipv4Addr::new(11, 0, 0, 0))
    ));
    assert!(!prefixes_contain(
        &v6_low,
        "2001:db8::dead:beef".parse().unwrap()
    ));
    assert!(prefixes_contain(
        &v6_low,
        "2001:db7:ffff::1".parse().unwrap()
    ));
    assert!(prefixes_contain(&v6_low, "2001:db9::1".parse().unwrap()));
}

#[test]
fn route_prefixes_strict_route_auto_route_and_custom_include_exclude() {
    // 1. strict_route without exclusions splits into /1 pairs:
    //    `0.0.0.0/1` + `128.0.0.0/1` and `::/1` + `8000::/1`.
    let strict_opts = Options {
        auto_route: true,
        strict_route: true,
        inet4_address: vec![p("172.19.0.1/30")],
        inet6_address: vec![p("fdfe:dcba:9876::1/126")],
        ..Options::default()
    };
    let (sv4, sv6) = route_prefixes(&strict_opts);
    assert_eq!(sv4, vec![p("0.0.0.0/1"), p("128.0.0.0/1")]);
    assert_eq!(sv6, vec![p("::/1"), p("8000::/1")]);

    // 2. auto_route without strict_route and without exclusions returns 0.0.0.0/0 and ::/0.
    let auto_opts = Options {
        auto_route: true,
        strict_route: false,
        inet4_address: vec![p("172.19.0.1/30")],
        inet6_address: vec![p("fdfe:dcba:9876::1/126")],
        ..Options::default()
    };
    let (av4, av6) = route_prefixes(&auto_opts);
    assert_eq!(av4, vec![p("0.0.0.0/0")]);
    assert_eq!(av6, vec![p("::/0")]);

    // 3. Custom include minus exclude: 10.0.0.0/8 minus 10.128.0.0/9 => 10.0.0.0/9!
    let custom_opts = Options {
        auto_route: true,
        inet4_address: vec![p("172.19.0.1/30")],
        inet6_address: vec![p("fdfe:dcba:9876::1/126")],
        inet4_route_address: vec![p("10.0.0.0/8"), p("192.168.0.0/23")],
        inet4_route_exclude_address: vec![p("10.128.0.0/9"), p("192.168.1.128/25")],
        inet6_route_address: vec![p("2001:db8::/32")],
        inet6_route_exclude_address: vec![p("2001:db8:8000::/33")],
        ..Options::default()
    };
    let (cv4, cv6) = route_prefixes(&custom_opts);
    assert_eq!(
        cv4,
        vec![p("10.0.0.0/9"), p("192.168.0.0/24"), p("192.168.1.0/25")]
    );
    assert_eq!(cv6, vec![p("2001:db8::/33")]);
}

#[test]
fn darwin_and_network_extension_route_ranges_parity() {
    let opts = Options {
        auto_route: true,
        inet4_address: vec![p("172.19.0.1/30")],
        inet6_address: vec![p("fdfe:dcba:9876::1/126")],
        ..Options::default()
    };

    // Standard Darwin utun uses 8 sub-ranges covering 1.0.0.0..=255.255.255.255 and 0100::..=ffff:...
    let (dv4, dv6) = route_prefixes_for_os(&opts, TargetOs::Darwin, false);
    assert_eq!(dv4.len(), 8);
    assert_eq!(dv4[0], p("1.0.0.0/8"));
    assert_eq!(dv4[7], p("128.0.0.0/1"));
    assert_eq!(dv6.len(), 8);
    assert_eq!(dv6[0], p("100::/8"));
    assert_eq!(dv6[7], p("8000::/1"));

    // Under iOS/macOS Network Extension, uses 0.0.0.0/0 and ::/0.
    let ne_ranges = build_auto_route_ranges_for_os(&opts, TargetOs::Darwin, true).unwrap();
    assert_eq!(ne_ranges, vec![p("0.0.0.0/0"), p("::/0")]);
}

struct MockPackageManager {
    packages: HashMap<String, u32>,
    shared: HashMap<String, u32>,
}

impl PackageManager for MockPackageManager {
    fn id_by_package(&self, package_name: &str) -> Option<u32> {
        self.packages.get(package_name).copied()
    }

    fn id_by_shared_package(&self, shared_package: &str) -> Option<u32> {
        self.shared.get(shared_package).copied()
    }
}

#[test]
fn uid_range_exclusions_and_android_rules_parity() {
    // Only include UID 1000..=1005 minus 1002..=1003 => excluded should be [0..999, 1002..1003, 1006..USER_END].
    let excluded =
        build_excluded_ranges(&[UidRange::new(1000, 1005)], &[UidRange::new(1002, 1003)]);
    assert_eq!(
        excluded,
        vec![
            UidRange::new(0, 999),
            UidRange::new(1002, 1003),
            UidRange::new(1006, USER_END),
        ]
    );

    let mut pm = MockPackageManager {
        packages: HashMap::new(),
        shared: HashMap::new(),
    };
    pm.packages.insert("org.mozilla.firefox".into(), 10123);
    pm.shared.insert("android.uid.system".into(), 1000);

    let mut opts = Options {
        include_android_user: vec![0, 10],
        include_package: vec!["org.mozilla.firefox".into()],
        exclude_package: vec!["android.uid.system".into()],
        ..Options::default()
    };
    build_android_rules(&mut opts, &pm);
    assert_eq!(
        opts.include_uid,
        vec![
            UidRange::single(10123),
            UidRange::single(10123 + 10 * ANDROID_USER_RANGE),
        ]
    );
    let final_excluded = excluded_ranges(&opts);
    // Firefox in user 0 (10123) and user 10 (1010123) must NOT be excluded, while system (1000) MUST be excluded.
    assert!(final_excluded.iter().any(|r| r.contains(1000)));
    assert!(!final_excluded.iter().any(|r| r.contains(10123)));
    assert!(!final_excluded
        .iter()
        .any(|r| r.contains(10123 + 10 * ANDROID_USER_RANGE)));
}

#[test]
fn linux_policy_rules_and_netlink_wire_encoding() {
    let opts = Options {
        name: "tun0".into(),
        auto_route: true,
        strict_route: true,
        inet4_address: vec![p("172.19.0.1/30")],
        exclude_uid: vec![UidRange::new(1000, 1000)],
        exclude_interface: vec!["eth0".into()],
        ..Options::default()
    };

    let routes = build_linux_routes(&opts, TargetOs::Linux, 7).unwrap();
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].dst, p("0.0.0.0/0"));
    assert_eq!(routes[0].link_index, 7);

    let rules = build_linux_policy_rules(&opts, TargetOs::Linux, -1);
    // Should contain UID exclusion goto rule, eth0 iif exclusion rule, IPv6 strict unreachable rule, and table lookup rules.
    assert!(rules.iter().any(|r| {
        r.family == LINUX_AF_INET
            && r.uid_range == Some(UidRange::new(1000, 1000))
            && r.effective_action() == FR_ACT_GOTO
    }));
    assert!(rules.iter().any(|r| {
        r.family == LINUX_AF_INET
            && r.iif_name.as_deref() == Some("eth0")
            && r.effective_action() == FR_ACT_GOTO
    }));
    assert!(rules
        .iter()
        .any(|r| { r.family == LINUX_AF_INET6 && r.effective_action() == FR_ACT_UNREACHABLE }));
    assert!(rules.iter().any(|r| {
        r.family == LINUX_AF_INET
            && r.table == opts.iproute2_table_index
            && r.effective_action() == FR_ACT_TO_TBL
    }));

    // Verify Netlink RTM_NEWRULE wire encoding roundtrips through `decode_rule_summaries` when wrapped as RTM_NEWRULE.
    let mut dump_stream = Vec::new();
    for (idx, rule) in rules.iter().enumerate() {
        let encoded = encode_rule_msg(rule, true, (idx + 1) as u32);
        assert!(encoded.len() >= 28);
        assert_eq!(encoded.len() % 4, 0);
        dump_stream.extend_from_slice(&encoded);
    }
    let summaries = decode_rule_summaries(&dump_stream);
    assert_eq!(summaries.len(), rules.len());
    assert_eq!(summaries[0].0, rules[0].family);
    assert_eq!(summaries[0].1, rules[0].priority);
}
