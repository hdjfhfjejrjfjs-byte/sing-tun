use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use sing_tun_core::{
    IpPrefix, Options, UidRange, DEFAULT_AUTO_REDIRECT_INPUT_MARK,
    DEFAULT_AUTO_REDIRECT_OUTPUT_MARK, DEFAULT_AUTO_REDIRECT_RESET_MARK,
    DEFAULT_AUTO_REDIRECT_TPROXY_MARK, DNS_MODE_HIJACK,
};
use sing_tun_redirect::nftables::expr::{
    CmpOp, ExthdrOp, MetaKey, NatType, NftExpr, PayloadBase, RejectType, NFT_QUEUE_FLAG_BYPASS,
    TCP_OPTION_MPTCP,
};
use sing_tun_redirect::{
    build_ip_set_elements, build_local_address_sets_update, build_nftables_ruleset,
    decode_nft_batch, docker_compatibility_comment, docker_compatibility_rule,
    docker_compatibility_rule_matches, encode_delete_table_batch, encode_docker_reconcile_batch,
    encode_setup_ruleset_batch, encode_update_sets_batch, is_docker_firewall_event_relevant,
    openwrt_fw4_rule_path, plan_cleanup_docker_firewall_rules,
    plan_reconcile_docker_firewall_rules, render_nft_ruleset, render_openwrt_fw4_rules, ChainHook,
    ChainType, DecodedNftMessage, DockerMonitorEvent, NftBuildConfig, NftChain, NftTable,
    TableFamily, VerdictKind,
};

fn sample_options() -> Options {
    Options {
        name: "tun0".to_string(),
        auto_route: true,
        inet4_address: vec!["172.19.0.1/30".parse().unwrap()],
        inet6_address: vec!["fdfe:dcba:9876::1/126".parse().unwrap()],
        auto_redirect_input_mark: DEFAULT_AUTO_REDIRECT_INPUT_MARK,
        auto_redirect_output_mark: DEFAULT_AUTO_REDIRECT_OUTPUT_MARK,
        auto_redirect_reset_mark: DEFAULT_AUTO_REDIRECT_RESET_MARK,
        auto_redirect_tproxy_mark: DEFAULT_AUTO_REDIRECT_TPROXY_MARK,
        ..Default::default()
    }
}

#[test]
fn test_ip_interval_set_coalescing_and_boundaries() {
    // Two adjacent /25s coalesce into a single [10.0.0.0, 10.0.1.0) interval
    let prefixes: Vec<IpPrefix> = vec![
        "10.0.0.0/25".parse().unwrap(),
        "10.0.0.128/25".parse().unwrap(),
        "255.255.255.255/32".parse().unwrap(),
    ];
    let elems = build_ip_set_elements(TableFamily::Ipv4, &[], &prefixes, false);
    // [10.0.0.0 (start), 10.0.1.0 (end), 255.255.255.255 (start, no end since max IP)]
    assert_eq!(elems.len(), 3);
    assert_eq!(elems[0].key, vec![10, 0, 0, 0]);
    assert!(!elems[0].interval_end);
    assert_eq!(elems[1].key, vec![10, 0, 1, 0]);
    assert!(elems[1].interval_end);
    assert_eq!(elems[2].key, vec![255, 255, 255, 255]);
    assert!(!elems[2].interval_end);

    // Empty with append_default = true adds [0.0.0.0, 0.0.0.0(end)]
    let default_elems = build_ip_set_elements(TableFamily::Ipv4, &[], &[], true);
    assert_eq!(default_elems.len(), 2);
    assert!(!default_elems[0].interval_end);
    assert!(default_elems[1].interval_end);
}

#[test]
fn test_nftables_mark_mode_uid_mac_mptcp_dns_hijack_and_netlink_roundtrip() {
    let mut opts = sample_options();
    opts.auto_redirect_mark_mode = true;
    opts.dns_mode = DNS_MODE_HIJACK.to_string();
    opts.strict_route = false;
    opts.exclude_mptcp = false;
    opts.include_uid = vec![UidRange::new(1000, 2000)];
    opts.exclude_uid = vec![UidRange::single(0)];
    opts.include_mac_address = vec![
        [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
        [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02],
    ];
    opts.exclude_mac_address = vec![[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]];
    opts.include_interface = vec!["eth0".to_string(), "lo".to_string()];
    opts.exclude_interface = vec!["wlan0".to_string()];
    opts.bridge_interface = vec!["br0".to_string()];
    opts.inet4_loopback_address = vec![Ipv4Addr::new(127, 0, 0, 1)];
    opts.inet6_loopback_address = vec![Ipv6Addr::LOCALHOST];
    opts.inet4_route_address = vec!["1.0.0.0/8".parse().unwrap()];
    opts.inet4_route_exclude_address = vec!["192.168.0.0/16".parse().unwrap()];

    let local_addrs: Vec<IpPrefix> = vec![
        "127.0.0.1/8".parse().unwrap(),
        "192.168.1.10/24".parse().unwrap(),
        "2001:db8::1/64".parse().unwrap(),
    ];

    let cfg = NftBuildConfig {
        table_name: "sing-box",
        tun_options: &opts,
        enable_ipv4: true,
        enable_ipv6: true,
        redirect_port: 12345,
        has_redirect_server: true,
        local_addresses: &local_addrs,
    };

    let ruleset = build_nftables_ruleset(&cfg).expect("build ruleset");
    assert_eq!(ruleset.table.name, "sing-box");
    assert_eq!(ruleset.table.family, TableFamily::Inet);

    // Verify all expected chains exist with exact hooks, types, and priorities
    let expected_chains = [
        (
            "prerouting_prematch",
            ChainHook::Prerouting,
            -101,
            ChainType::Filter,
        ),
        ("output_prematch", ChainHook::Output, -149, ChainType::Route),
        ("output", ChainHook::Output, -148, ChainType::Nat),
        ("output_route", ChainHook::Output, -148, ChainType::Route),
        ("output_udp_icmp", ChainHook::Output, -148, ChainType::Route),
        ("input", ChainHook::Input, 0, ChainType::Filter),
        ("prerouting", ChainHook::Prerouting, -98, ChainType::Nat),
        (
            "prerouting_filter",
            ChainHook::Prerouting,
            -98,
            ChainType::Filter,
        ),
        (
            "prerouting_udp_icmp",
            ChainHook::Prerouting,
            -97,
            ChainType::Filter,
        ),
    ];
    for (name, hook, prio, ctype) in expected_chains {
        let ch = ruleset
            .chain(name)
            .unwrap_or_else(|| panic!("missing chain {name}"));
        assert_eq!(ch.hook, Some(hook));
        assert_eq!(ch.priority, Some(prio));
        assert_eq!(ch.chain_type, Some(ctype));
    }

    // Named sets: local v4 (5), local v6 (6), loopback v4 (7), loopback v6 (8)
    assert!(ruleset.set_by_name("inet4_local_address_set").is_some());
    assert!(ruleset.set_by_name("inet6_local_address_set").is_some());
    assert!(ruleset
        .set_by_name("inet4_local_redirect_address_set")
        .is_some());
    assert!(ruleset
        .set_by_name("inet6_local_redirect_address_set")
        .is_some());

    // Verify UID range rule in `output` chain has "not a bug :(" comment and SKUID lookup
    let output_rules = ruleset.rules_for_chain("output");
    assert!(output_rules.iter().any(|r| {
        r.comment().as_deref() == Some("not a bug :(")
            && r.exprs.iter().any(|e| {
                matches!(
                    e,
                    NftExpr::Meta {
                        key: MetaKey::Skuid,
                        source_register: false,
                        ..
                    }
                )
            })
    }));

    // Verify MAC filter in `prerouting` checks ARPHRD_ETHER and LLHeader@6:6
    let prerouting_rules = ruleset.rules_for_chain("prerouting");
    assert!(prerouting_rules.iter().any(|r| {
        r.exprs.iter().any(|e| {
            matches!(
                e,
                NftExpr::Meta {
                    key: MetaKey::Iiftype,
                    ..
                }
            )
        })
    }));
    assert!(prerouting_rules.iter().any(|r| {
        r.exprs.iter().any(|e| {
            matches!(
                e,
                NftExpr::PayloadLoad {
                    base: PayloadBase::LLHeader,
                    offset: 6,
                    len: 6,
                    ..
                }
            )
        })
    }));

    // Verify MPTCP rule in NAT chain drops when exclude_mptcp == false
    assert!(prerouting_rules.iter().any(|r| {
        let has_mptcp = r.exprs.iter().any(|e| {
            matches!(
                e,
                NftExpr::Exthdr {
                    ext_type: TCP_OPTION_MPTCP,
                    op: ExthdrOp::Tcpopt,
                    ..
                }
            )
        });
        let has_drop = r.exprs.iter().any(|e| {
            matches!(
                e,
                NftExpr::Verdict {
                    kind: VerdictKind::Drop,
                    ..
                }
            )
        });
        has_mptcp && has_drop
    }));

    // Verify DNS hijack in `prerouting` NAT chain emits DNAT to 172.19.0.2
    assert!(prerouting_rules.iter().any(|r| {
        let has_dnat = r.exprs.iter().any(|e| {
            matches!(
                e,
                NftExpr::Nat {
                    nat_type: NatType::Dnat,
                    ..
                }
            )
        });
        let has_dns_ip = r.exprs.iter().any(|e| {
            matches!(
                e,
                NftExpr::Immediate { data, .. } if data.as_slice() == [172, 19, 0, 2]
            )
        });
        has_dnat && has_dns_ip
    }));

    // Verify Queue bypass rules in `prerouting_prematch`
    let pre_rules = ruleset.rules_for_chain("prerouting_prematch");
    let queue_count = pre_rules
        .iter()
        .filter(|r| {
            r.exprs.iter().any(|e| {
                matches!(
                    e,
                    NftExpr::Queue {
                        num: 100,
                        flags: NFT_QUEUE_FLAG_BYPASS,
                        ..
                    }
                )
            })
        })
        .count();
    // TCP + UDP + ICMPv4 Echo + ICMPv6 EchoRequest = 4 queue rules
    assert_eq!(queue_count, 4);

    // Verify `render_nft_ruleset` renders table, sets, and chains cleanly
    let rendered = render_nft_ruleset(&ruleset);
    assert!(rendered.contains("table inet sing-box {"));
    assert!(rendered.contains("set inet4_local_address_set {"));
    assert!(rendered.contains("chain prerouting_prematch {"));
    assert!(rendered.contains("queue num 100 bypass"));

    // Verify Netlink `NFNL_SUBSYS_NFTABLES` batch encode & decode round-trip!
    let batch = encode_setup_ruleset_batch(&ruleset, 1);
    let decoded = decode_nft_batch(&batch);
    assert_eq!(decoded.first(), Some(&DecodedNftMessage::BatchBegin));
    assert_eq!(decoded.last(), Some(&DecodedNftMessage::BatchEnd));

    let decoded_rules: Vec<_> = decoded
        .iter()
        .filter_map(|m| match m {
            DecodedNftMessage::NewRule { rule, append } => Some((rule, *append)),
            _ => None,
        })
        .collect();
    assert_eq!(decoded_rules.len(), ruleset.rules.len());
    for ((dec_rule, append), orig_rule) in decoded_rules.iter().zip(ruleset.rules.iter()) {
        assert!(append);
        assert_eq!(dec_rule.chain, orig_rule.chain);
        assert_eq!(dec_rule.exprs, orig_rule.exprs);
        assert_eq!(dec_rule.comment(), orig_rule.comment());
    }
}

#[test]
fn test_nftables_exclude_mptcp_and_non_mark_mode_and_strict_route() {
    let mut opts = sample_options();
    opts.inet6_address.clear();
    opts.auto_redirect_mark_mode = false;
    opts.exclude_mptcp = true;
    opts.strict_route = true;

    let cfg = NftBuildConfig {
        table_name: "sing-tun",
        tun_options: &opts,
        enable_ipv4: true,
        enable_ipv6: false,
        redirect_port: 9876,
        has_redirect_server: false,
        local_addresses: &[],
    };
    let ruleset = build_nftables_ruleset(&cfg).expect("build non-mark ruleset");

    // `input` omitted because has_redirect_server == false; `output_udp_icmp` omitted because !mark_mode
    assert!(ruleset.chain("input").is_none());
    assert!(ruleset.chain("output_udp_icmp").is_none());

    // `output` in non-mark mode has a single redirect rule gated on `oifname == "tun0"`
    let out_rules = ruleset.rules_for_chain("output");
    assert_eq!(out_rules.len(), 1);
    assert!(out_rules[0].exprs.iter().any(|e| matches!(
        e,
        NftExpr::Meta {
            key: MetaKey::Oifname,
            ..
        }
    )));

    // `exclude_mptcp = true` emits VerdictKind::Return in `prerouting_prematch` as well as `prerouting`
    for chain_name in ["prerouting_prematch", "prerouting"] {
        let rules = ruleset.rules_for_chain(chain_name);
        assert!(rules.iter().any(|r| {
            let has_mptcp = r.exprs.iter().any(|e| {
                matches!(
                    e,
                    NftExpr::Exthdr {
                        ext_type: TCP_OPTION_MPTCP,
                        ..
                    }
                )
            });
            let has_return = r.exprs.iter().any(|e| {
                matches!(
                    e,
                    NftExpr::Verdict {
                        kind: VerdictKind::Return,
                        ..
                    }
                )
            });
            has_mptcp && has_return
        }));
    }

    // StrictRoute with IPv6 disabled emits IPv6 Reject in `prerouting`
    let pre_rules = ruleset.rules_for_chain("prerouting");
    assert!(pre_rules.iter().any(|r| {
        let matches_v6 = r.exprs.iter().any(|e| {
            matches!(e, NftExpr::Cmp { op: CmpOp::Eq, data, .. } if data.as_slice() == [TableFamily::Ipv6 as u8])
        });
        let has_reject = r.exprs.iter().any(|e| {
            matches!(e, NftExpr::Reject { reject_type: RejectType::IcmpUnreach, .. })
        });
        matches_v6 && has_reject
    }));
}

#[test]
fn test_nftables_docker_and_openwrt_and_set_update_batches() {
    // OpenWrt fw4
    assert_eq!(
        openwrt_fw4_rule_path("sing-box"),
        "/etc/nftables.d/0-sing-box-auto-redirect.nft"
    );
    let fw4 = render_openwrt_fw4_rules("sing-box", "tun0");
    assert!(fw4.contains(
        "iifname \"tun0\" counter accept comment \"!sing-box: Accept traffic from tun\""
    ));
    assert!(fw4.contains("chain forward {"));

    // Docker DOCKER-USER reconciliation
    let out_comment = docker_compatibility_comment("sing-box", "output to tun");
    let mut existing_out =
        docker_compatibility_rule(TableFamily::Ipv4, "tun0", MetaKey::Oifname, &out_comment);
    existing_out.handle = 42;
    let mut stale_rule = docker_compatibility_rule(
        TableFamily::Ipv4,
        "old_tun",
        MetaKey::Iifname,
        &docker_compatibility_comment("sing-box", "input from tun"),
    );
    stale_rule.handle = 99;

    assert!(docker_compatibility_rule_matches(
        &existing_out,
        "tun0",
        MetaKey::Oifname,
        &out_comment
    ));

    let plan = plan_reconcile_docker_firewall_rules(
        "sing-box",
        "tun0",
        TableFamily::Ipv4,
        &[existing_out.clone(), stale_rule],
    );
    assert_eq!(plan.rules_to_delete.len(), 1);
    assert_eq!(plan.rules_to_delete[0].handle, 99);
    // Only missing `input from tun` needs to be head-inserted
    assert_eq!(plan.rules_to_insert.len(), 1);
    assert_eq!(
        plan.rules_to_insert[0].comment().as_deref(),
        Some("!sing-box: Docker compatibility input from tun")
    );

    let docker_batch = encode_docker_reconcile_batch(&plan, 10);
    let decoded = decode_nft_batch(&docker_batch);
    assert!(decoded
        .iter()
        .any(|m| matches!(m, DecodedNftMessage::DelRule(r) if r.handle == 99)));
    assert!(decoded
        .iter()
        .any(|m| matches!(m, DecodedNftMessage::NewRule { append: false, .. })));

    let cleanup = plan_cleanup_docker_firewall_rules("sing-box", &[existing_out]);
    assert_eq!(cleanup.rules_to_delete.len(), 1);
    assert!(cleanup.rules_to_insert.is_empty());

    // Monitor event filtering
    assert!(is_docker_firewall_event_relevant(
        &DockerMonitorEvent::Chain(NftChain {
            name: "DOCKER-USER".to_string(),
            table: "filter".to_string(),
            family: TableFamily::Ipv4,
            hook: None,
            priority: None,
            chain_type: None,
            policy_accept: None,
        })
    ));
    assert!(!is_docker_firewall_event_relevant(
        &DockerMonitorEvent::Table(NftTable {
            name: "sing-box".to_string(),
            family: TableFamily::Inet,
        })
    ));

    // Set update & delete table batches
    let old_addrs: Vec<IpPrefix> = vec!["192.168.1.2/24".parse().unwrap()];
    let new_addrs: Vec<IpPrefix> = vec!["10.0.0.5/24".parse().unwrap()];
    let updates = build_local_address_sets_update("sing-box", true, false, &new_addrs, &old_addrs);
    assert_eq!(updates.len(), 1);
    let update_batch = encode_update_sets_batch(&updates, 1);
    let dec_upd = decode_nft_batch(&update_batch);
    assert!(dec_upd.iter().any(|m| matches!(m, DecodedNftMessage::FlushSet { set_name, .. } if set_name == "inet4_local_address_set")));
    assert!(dec_upd.iter().any(|m| matches!(m, DecodedNftMessage::NewSetElem { set_name, .. } if set_name == "inet4_local_address_set")));

    let del_batch = encode_delete_table_batch(
        &NftTable {
            name: "sing-box".to_string(),
            family: TableFamily::Inet,
        },
        1,
    );
    let dec_del = decode_nft_batch(&del_batch);
    assert!(dec_del
        .iter()
        .any(|m| matches!(m, DecodedNftMessage::DelTable(t) if t.name == "sing-box")));

    let _ = IpAddr::V4(Ipv4Addr::LOCALHOST);
}
