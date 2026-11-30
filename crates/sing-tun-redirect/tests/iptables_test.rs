use std::net::Ipv4Addr;
use std::sync::Arc;

use parking_lot::Mutex;
use sing_tun_core::{
    IpPrefix, Logger, Options, TargetOs, UidRange, DEFAULT_AUTO_REDIRECT_INPUT_MARK_ANDROID,
    DEFAULT_AUTO_REDIRECT_OUTPUT_MARK_ANDROID, DNS_MODE_HIJACK,
};
use sing_tun_redirect::{
    cleanup_iptables_for_family, normalize_redirect_marks, owns_iptables_chain,
    parse_cleanup_commands, refresh_local_chains, setup_iptables, IptablesConfig,
    RecordingIptablesExecutor,
};

#[derive(Default)]
struct CapturingLogger {
    warnings: Mutex<Vec<String>>,
}

impl Logger for CapturingLogger {
    fn warn(&self, msg: &str) {
        self.warnings.lock().push(msg.to_string());
    }
}

#[test]
fn test_normalize_redirect_marks_android_reserved_warning() {
    let logger = Arc::new(CapturingLogger::default());
    let mut opts = Options {
        auto_redirect_output_mark: 0x2024, // overlaps ANDROID_RESERVED_MARK_MASK
        ..Default::default()
    };

    normalize_redirect_marks(&mut opts, TargetOs::Android, &*logger);
    assert_eq!(
        opts.auto_redirect_input_mark,
        DEFAULT_AUTO_REDIRECT_INPUT_MARK_ANDROID
    );
    assert_eq!(
        opts.auto_redirect_output_mark,
        DEFAULT_AUTO_REDIRECT_OUTPUT_MARK_ANDROID
    );
    let warns = logger.warnings.lock();
    assert_eq!(warns.len(), 1);
    assert!(warns[0].contains("0x2024"));
    assert!(warns[0].contains("0x200000"));
}

#[test]
fn test_iptables_linux_tproxy_uid_mac_dns_hijack_and_strict_route() {
    let mut opts = Options {
        name: "tun0".to_string(),
        auto_route: true,
        strict_route: true,
        dns_mode: DNS_MODE_HIJACK.to_string(),
        inet4_address: vec!["172.19.0.1/30".parse().unwrap()],
        inet6_address: vec!["fdfe:dcba:9876::1/126".parse().unwrap()],
        include_uid: vec![UidRange::single(1000), UidRange::new(2000, 2010)],
        exclude_uid: vec![UidRange::single(0)],
        // Single MAC must STILL allocate an `-include-` subchain because xt_mac has no negative form!
        include_mac_address: vec![[0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33]],
        inet4_loopback_address: vec![Ipv4Addr::new(127, 0, 0, 1)],
        ..Default::default()
    };

    normalize_redirect_marks(&mut opts, TargetOs::Linux, &CapturingLogger::default());

    let local_addrs: Vec<IpPrefix> = vec![
        "192.168.1.0/24".parse().unwrap(),
        "2001:db8::/64".parse().unwrap(),
    ];

    let cfg = IptablesConfig {
        table_name: "sing",
        tun_options: &opts,
        redirect_port: 8443,
        android_vpn_service: false,
        target_os: TargetOs::Linux,
        enable_ipv4: true,
        enable_ipv6: true,
        tproxy: true,
        iptables_path: "/sbin/iptables",
        ip6tables_path: "/sbin/ip6tables",
        local_addresses: &local_addrs,
    };

    let mut exec = RecordingIptablesExecutor::new();
    let local_chains = setup_iptables(&cfg, &mut exec, None).expect("setup iptables");
    assert!(!local_chains.is_empty());

    // Every invocation begins with `-w`
    for inv in &exec.invocations {
        assert_eq!(inv.args.first().map(String::as_str), Some("-w"));
    }

    let v4_cmds: Vec<String> = exec
        .invocations
        .iter()
        .filter(|i| i.binary == "/sbin/iptables")
        .map(|i| i.args.join(" "))
        .collect();
    let v6_cmds: Vec<String> = exec
        .invocations
        .iter()
        .filter(|i| i.binary == "/sbin/ip6tables")
        .map(|i| i.args.join(" "))
        .collect();

    // Verify IPv4 NAT REDIRECT, UID range owner match, MAC subchain, and UDP DNS DNAT
    assert!(v4_cmds
        .iter()
        .any(|c| c.contains("-p tcp -j REDIRECT --to-ports 8443")));
    assert!(v4_cmds
        .iter()
        .any(|c| c.contains("-m owner --uid-owner 2000-2010 -j sing-include-")));
    assert!(v4_cmds
        .iter()
        .any(|c| c.contains("-m mac --mac-source aa:bb:cc:11:22:33 -j sing-include-")));
    assert!(v4_cmds
        .iter()
        .any(|c| c.contains("-p udp --dport 53 -j DNAT --to-destination 172.19.0.2")));
    assert!(v4_cmds
        .iter()
        .any(|c| c.contains("-m addrtype --dst-type LOCAL -j RETURN")));

    // Verify IPv6 TPROXY chains and input rule
    assert!(v6_cmds.iter().any(|c| c.contains("-N sing-output-tproxy")));
    assert!(v6_cmds
        .iter()
        .any(|c| c.contains("-N sing-prerouting-tproxy")));
    assert!(v6_cmds
        .iter()
        .any(|c| c.contains("-p tcp -j TPROXY --on-port 8443 --tproxy-mark 0x2026/0x2027")));
    assert!(v6_cmds.iter().any(
        |c| c.contains("-m connmark ! --mark 0x2026/0x2027 -j REJECT --reject-with tcp-reset")
    ));

    // Verify base chain `-I` insertions happen in reverse order so loopback/prematch end up at top!
    let v4_mangle_output_inserts: Vec<&String> = v4_cmds
        .iter()
        .filter(|c| c.starts_with("-w -t mangle -I OUTPUT "))
        .collect();
    assert!(v4_mangle_output_inserts
        .last()
        .unwrap()
        .ends_with("-j sing-output-loopback"));

    // Verify local address chain refresh (`-F` + repopulate)
    let mut refresh_exec = RecordingIptablesExecutor::new();
    let updated_local: Vec<IpPrefix> = vec!["10.10.0.0/16".parse().unwrap()];
    refresh_local_chains(
        &mut refresh_exec,
        &local_chains,
        &updated_local,
        TargetOs::Linux,
    )
    .expect("refresh local chains");
    assert!(refresh_exec
        .invocations
        .iter()
        .any(|i| i.args.join(" ").contains("-F sing-local-")));
    assert!(refresh_exec
        .invocations
        .iter()
        .any(|i| i.args.join(" ").contains("-d 10.10.0.0/16 -j RETURN")));
}

#[test]
fn test_iptables_android_vpn_service_and_strict_unreachable() {
    let mut opts = Options {
        name: "tun0".to_string(),
        auto_route: true,
        strict_route: true,
        inet4_address: vec!["172.19.0.1/30".parse().unwrap()],
        ..Default::default()
    };
    normalize_redirect_marks(&mut opts, TargetOs::Android, &CapturingLogger::default());

    let cfg = IptablesConfig {
        table_name: "tun0",
        tun_options: &opts,
        redirect_port: 1080,
        android_vpn_service: true,
        target_os: TargetOs::Android,
        enable_ipv4: true,
        enable_ipv6: false,
        tproxy: false,
        iptables_path: "/system/bin/iptables",
        ip6tables_path: "/system/bin/ip6tables",
        local_addresses: &[],
    };

    let mut exec = RecordingIptablesExecutor::new();
    setup_iptables(&cfg, &mut exec, Some("/system/bin/ip6tables")).expect("setup android iptables");

    let all: Vec<String> = exec
        .invocations
        .iter()
        .map(|i| format!("{} {}", i.binary, i.args.join(" ")))
        .collect();

    // Android VpnService specific chains: prerouting-local, postrouting MASQUERADE + TCPMSS, output-protect, forward
    assert!(all.iter().any(|c| c.contains("-N tun0-prerouting-local")));
    assert!(all.iter().any(|c| c.contains("-j MASQUERADE")));
    assert!(all
        .iter()
        .any(|c| c.contains("-j TCPMSS --clamp-mss-to-pmtu")));
    assert!(all
        .iter()
        .any(|c| c.contains("--sport 1080 -j MARK --set-xmark 0x20000/0x20000")));
    assert!(all.iter().any(|c| c.contains("-N tun0-forward")));
    // Android omits `-m addrtype --dst-type LOCAL`
    assert!(!all.iter().any(|c| c.contains("addrtype")));
    // Disabled IPv6 family with strict_route gets unreachable chains on ip6tables!
    assert!(all
        .iter()
        .any(|c| c.contains("/system/bin/ip6tables -w -t filter -N tun0-unreachable-output")));
    assert!(all
        .iter()
        .any(|c| c.contains("/system/bin/ip6tables -w -t filter -N tun0-unreachable-forward")));
}

#[test]
fn test_iptables_chain_ownership_and_cleanup_teardown_sequence() {
    assert!(owns_iptables_chain("sing", "sing-prerouting-prematch"));
    assert!(owns_iptables_chain("sing", "sing-include-12"));
    assert!(owns_iptables_chain("sing", "sing-local-3"));
    assert!(!owns_iptables_chain("sing", "sing-custom"));
    assert!(!owns_iptables_chain("sing", "sing-include-notanumber"));
    assert!(!owns_iptables_chain("sing", "DOCKER-USER"));

    let mangle_save = "\
-P PREROUTING ACCEPT
-P OUTPUT ACCEPT
-N DOCKER-MARK
-N sing-output-prematch
-N sing-cont-1
-N sing-local-2
-A PREROUTING -j DOCKER-MARK
-A OUTPUT -j sing-output-prematch
-A sing-output-prematch -j sing-local-2
-A sing-local-2 -j sing-cont-1
";
    let cmds = parse_cleanup_commands("sing", "mangle", mangle_save);
    assert_eq!(
        cmds,
        vec![
            vec!["-t", "mangle", "-D", "OUTPUT", "-j", "sing-output-prematch"],
            vec!["-t", "mangle", "-F", "sing-output-prematch"],
            vec!["-t", "mangle", "-F", "sing-cont-1"],
            vec!["-t", "mangle", "-F", "sing-local-2"],
            vec!["-t", "mangle", "-X", "sing-output-prematch"],
            vec!["-t", "mangle", "-X", "sing-cont-1"],
            vec!["-t", "mangle", "-X", "sing-local-2"],
        ]
        .into_iter()
        .map(|v| v.into_iter().map(String::from).collect::<Vec<_>>())
        .collect::<Vec<_>>()
    );

    let mut exec =
        RecordingIptablesExecutor::new().with_save_output("/sbin/iptables", "mangle", mangle_save);
    cleanup_iptables_for_family(&mut exec, "/sbin/iptables", "sing");
    let ran: Vec<String> = exec.invocations.iter().map(|i| i.args.join(" ")).collect();
    assert!(ran.contains(&"-w -t mangle -D OUTPUT -j sing-output-prematch".to_string()));
    assert!(ran.contains(&"-w -t mangle -X sing-local-2".to_string()));
}
