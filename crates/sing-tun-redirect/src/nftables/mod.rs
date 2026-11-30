//! Pure-Rust nftables ruleset builder, `nft` text renderer, Netlink batch codec,
//! OpenWrt `fw4` hook integration, and Docker `DOCKER-USER` compatibility.

pub mod docker;
pub mod expr;
pub mod netlink;
pub mod openwrt;
pub mod rules;

use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

pub use docker::{
    docker_compatibility_comment, docker_compatibility_comment_prefix, docker_compatibility_rule,
    docker_compatibility_rule_matches, is_docker_compatibility_rule,
    is_docker_firewall_event_relevant, is_docker_firewall_table,
    plan_cleanup_docker_firewall_rules, plan_reconcile_docker_firewall_rules, DockerMonitorEvent,
    DockerReconcilePlan, DOCKER_FILTER_TABLE, DOCKER_USER_CHAIN,
};
pub use expr::{
    decode_ifname, decode_userdata_comment, encode_userdata_comment, nftables_ifname, ChainHook,
    ChainType, CmpOp, CtKey, ExthdrOp, MetaKey, NatType, NftChain, NftExpr, NftRule, NftSet,
    NftSetDatatype, NftSetElement, NftTable, PayloadBase, RejectType, TableFamily, VerdictKind,
    ARPHRD_ETHER, CONNTRACK_STATUS_DST_NAT, IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP,
    NFT_EXTHDR_F_PRESENT, NFT_QUEUE_FLAG_BYPASS, NF_NAT_RANGE_PROTO_SPECIFIED, PRIORITY_FILTER,
    PRIORITY_MANGLE, PRIORITY_NAT_DEST, RTN_LOCAL, TCP_OPTION_MPTCP, UDATA_TYPE_COMMENT,
};
pub use netlink::{
    decode_nft_batch, decode_nft_message, encode_delete_table_batch, encode_docker_reconcile_batch,
    encode_setup_ruleset_batch, encode_update_sets_batch, iter_nlmsgs, monitor_event_from_nlmsg,
    nft_nlmsg_type, probe_nftables_support, DecodedNftMessage, NlMsgView,
};
pub use openwrt::{configure_openwrt_firewall4, openwrt_fw4_rule_path, render_openwrt_fw4_rules};
pub use rules::{
    build_id_range_elements, build_ip_const_elements, build_ip_set_elements,
    build_local_address_sets_update, build_nftables_ruleset, destination_ip_set_exprs,
    effective_nfqueue, gid_match_exprs, masquerade_exprs, should_skip_output_chain,
    tproxy_port_exprs, NftBuildConfig, NftRuleset, LOCAL_ADDRESS_SET_V4_ID,
    LOCAL_ADDRESS_SET_V4_NAME, LOCAL_ADDRESS_SET_V6_ID, LOCAL_ADDRESS_SET_V6_NAME,
    LOOPBACK_REDIRECT_SET_V4_ID, LOOPBACK_REDIRECT_SET_V4_NAME, LOOPBACK_REDIRECT_SET_V6_ID,
    LOOPBACK_REDIRECT_SET_V6_NAME,
};

/// Renders an [`NftRuleset`] into `nft -f` text syntax for inspection, debugging, and testing.
pub fn render_nft_ruleset(ruleset: &NftRuleset) -> String {
    let mut out = String::with_capacity(2048);
    let _ = writeln!(
        out,
        "table {} {} {{",
        ruleset.table.family, ruleset.table.name
    );

    for set in &ruleset.sets {
        if set.anonymous {
            continue;
        }
        let _ = writeln!(out, "\tset {} {{", set.name);
        let _ = writeln!(out, "\t\ttype {}", set.key_type.as_nft_str());
        let mut flags = Vec::new();
        if set.constant {
            flags.push("constant");
        }
        if set.interval {
            flags.push("interval");
        }
        if !flags.is_empty() {
            let _ = writeln!(out, "\t\tflags {}", flags.join(", "));
        }
        if !set.elements.is_empty() {
            let formatted = format_set_elements(set);
            if !formatted.is_empty() {
                let _ = writeln!(out, "\t\telements = {{ {} }}", formatted.join(", "));
            }
        }
        let _ = writeln!(out, "\t}}");
    }

    for chain in &ruleset.chains {
        let _ = writeln!(out, "\tchain {} {{", chain.name);
        if let (Some(ct), Some(hook), Some(prio)) = (chain.chain_type, chain.hook, chain.priority) {
            let _ = writeln!(
                out,
                "\t\ttype {} hook {} priority {};",
                ct.as_str(),
                hook.as_str(),
                prio
            );
        }
        for rule in ruleset.rules_for_chain(&chain.name) {
            let rendered = render_nft_rule(rule, &ruleset.sets);
            let _ = writeln!(out, "\t\t{rendered}");
        }
        let _ = writeln!(out, "\t}}");
    }

    let _ = writeln!(out, "}}");
    out
}

fn format_set_elements(set: &NftSet) -> Vec<String> {
    let mut items = Vec::new();
    if set.interval {
        let mut idx = 0;
        while idx < set.elements.len() {
            let start = &set.elements[idx];
            if start.interval_end {
                idx += 1;
                continue;
            }
            let start_s = format_elem_key(set.key_type, &start.key);
            if let Some(end) = set.elements.get(idx + 1).filter(|e| e.interval_end) {
                if start.key != end.key {
                    let end_s = format_interval_inclusive_end(set.key_type, &end.key);
                    items.push(format!("{start_s}-{end_s}"));
                }
                idx += 2;
            } else {
                let max_s = match set.key_type {
                    NftSetDatatype::IpAddr => "255.255.255.255".to_string(),
                    NftSetDatatype::Ip6Addr => {
                        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".to_string()
                    }
                    _ => start_s.clone(),
                };
                items.push(format!("{start_s}-{max_s}"));
                idx += 1;
            }
        }
    } else {
        for el in &set.elements {
            items.push(format_elem_key(set.key_type, &el.key));
        }
    }
    items
}

fn format_elem_key(dt: NftSetDatatype, key: &[u8]) -> String {
    match dt {
        NftSetDatatype::IpAddr if key.len() == 4 => {
            Ipv4Addr::new(key[0], key[1], key[2], key[3]).to_string()
        }
        NftSetDatatype::Ip6Addr if key.len() == 16 => {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(key);
            Ipv6Addr::from(arr).to_string()
        }
        NftSetDatatype::InetProto if !key.is_empty() => match key[0] {
            IPPROTO_TCP => "tcp".to_string(),
            IPPROTO_UDP => "udp".to_string(),
            IPPROTO_ICMP => "icmp".to_string(),
            IPPROTO_ICMPV6 => "icmpv6".to_string(),
            other => other.to_string(),
        },
        NftSetDatatype::IfName => format!("\"{}\"", decode_ifname(key)),
        NftSetDatatype::EtherAddr if key.len() == 6 => format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            key[0], key[1], key[2], key[3], key[4], key[5]
        ),
        NftSetDatatype::Uid | NftSetDatatype::Gid if key.len() == 4 => {
            u32::from_ne_bytes([key[0], key[1], key[2], key[3]]).to_string()
        }
        _ => format!("{key:?}"),
    }
}

fn format_interval_inclusive_end(dt: NftSetDatatype, end_exclusive: &[u8]) -> String {
    match dt {
        NftSetDatatype::IpAddr if end_exclusive.len() == 4 => {
            let v = u32::from_be_bytes([
                end_exclusive[0],
                end_exclusive[1],
                end_exclusive[2],
                end_exclusive[3],
            ])
            .saturating_sub(1);
            Ipv4Addr::from(v).to_string()
        }
        NftSetDatatype::Ip6Addr if end_exclusive.len() == 16 => {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(end_exclusive);
            let v = u128::from_be_bytes(arr).saturating_sub(1);
            Ipv6Addr::from(v).to_string()
        }
        NftSetDatatype::Uid | NftSetDatatype::Gid if end_exclusive.len() == 4 => {
            let v = u32::from_ne_bytes([
                end_exclusive[0],
                end_exclusive[1],
                end_exclusive[2],
                end_exclusive[3],
            ])
            .saturating_sub(1);
            v.to_string()
        }
        _ => format_elem_key(dt, end_exclusive),
    }
}

fn render_nft_rule(rule: &NftRule, sets: &[NftSet]) -> String {
    let mut parts = Vec::new();
    for expr in &rule.exprs {
        match expr {
            NftExpr::Meta {
                key,
                source_register: false,
                ..
            } => parts.push(format!("meta {key:?}")),
            NftExpr::Meta {
                key,
                source_register: true,
                ..
            } => parts.push(format!("meta {key:?} set")),
            NftExpr::Cmp { op, data, .. } => parts.push(format!("cmp {op:?} {data:02x?}")),
            NftExpr::Lookup {
                set_id,
                set_name,
                invert,
                ..
            } => {
                let op = if *invert { "!=" } else { "==" };
                if let Some(s) = sets.iter().find(|s| s.id == *set_id && s.anonymous) {
                    let elems = format_set_elements(s).join(", ");
                    parts.push(format!("{op} {{ {elems} }}"));
                } else {
                    parts.push(format!("{op} @{set_name}"));
                }
            }
            NftExpr::PayloadLoad {
                base, offset, len, ..
            } => parts.push(format!("payload {base:?}@{offset}:{len}")),
            NftExpr::Bitwise { mask, xor, .. } => {
                parts.push(format!("bitwise mask {mask:02x?} xor {xor:02x?}"))
            }
            NftExpr::Immediate { data, .. } => parts.push(format!("imm {data:02x?}")),
            NftExpr::Verdict { kind, chain } => match chain {
                Some(c) => parts.push(format!("{kind:?} {c}").to_lowercase()),
                None => parts.push(format!("{kind:?}").to_lowercase()),
            },
            NftExpr::Ct {
                key,
                source_register: false,
                ..
            } => parts.push(format!("ct {key:?}")),
            NftExpr::Ct {
                key,
                source_register: true,
                ..
            } => parts.push(format!("ct {key:?} set")),
            NftExpr::Counter { .. } => parts.push("counter".to_string()),
            NftExpr::Reject { reject_type, .. } => match reject_type {
                RejectType::TcpRst => parts.push("reject with tcp reset".to_string()),
                _ => parts.push("reject".to_string()),
            },
            NftExpr::Queue { num, flags, .. } => {
                if (*flags & NFT_QUEUE_FLAG_BYPASS) != 0 {
                    parts.push(format!("queue num {num} bypass"));
                } else {
                    parts.push(format!("queue num {num}"));
                }
            }
            NftExpr::Redir { .. } => parts.push("redirect to :reg1".to_string()),
            NftExpr::Nat { nat_type, .. } => {
                parts.push(format!("{nat_type:?} to reg1").to_lowercase())
            }
            NftExpr::Masq { .. } => parts.push("masquerade".to_string()),
            NftExpr::TProxy { .. } => parts.push("tproxy to :reg1".to_string()),
            NftExpr::Fib { .. } => parts.push("fib daddr type".to_string()),
            NftExpr::Exthdr { ext_type, .. } => parts.push(format!("tcp option {ext_type} exists")),
        }
    }
    if let Some(comment) = rule.comment() {
        parts.push(format!("comment \"{comment}\""));
    }
    parts.join(" ")
}
