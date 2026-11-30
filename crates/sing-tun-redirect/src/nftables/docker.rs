//! Docker `DOCKER-USER` chain compatibility and monitor (`redirect_nftables_docker.go` 1:1 port).

use crate::nftables::expr::{
    nftables_ifname, CmpOp, MetaKey, NftChain, NftExpr, NftRule, NftTable, TableFamily, VerdictKind,
};

pub const DOCKER_FILTER_TABLE: &str = "filter";
pub const DOCKER_USER_CHAIN: &str = "DOCKER-USER";

pub fn docker_compatibility_comment_prefix(table_name: &str) -> String {
    format!("!{table_name}: Docker compatibility ")
}

pub fn docker_compatibility_comment(table_name: &str, direction: &str) -> String {
    format!(
        "{}{direction}",
        docker_compatibility_comment_prefix(table_name)
    )
}

pub fn is_docker_firewall_table(table: &NftTable) -> bool {
    table.name == DOCKER_FILTER_TABLE
        && matches!(table.family, TableFamily::Ipv4 | TableFamily::Ipv6)
}

/// Builds a Docker compatibility rule (`iifname`/`oifname` == `if_name` counter accept + comment).
pub fn docker_compatibility_rule(
    family: TableFamily,
    if_name: &str,
    if_name_key: MetaKey,
    comment: &str,
) -> NftRule {
    NftRule::new(
        DOCKER_FILTER_TABLE,
        family,
        DOCKER_USER_CHAIN,
        vec![
            NftExpr::Meta {
                key: if_name_key,
                register: 1,
                source_register: false,
            },
            NftExpr::Cmp {
                op: CmpOp::Eq,
                register: 1,
                data: nftables_ifname(if_name),
            },
            NftExpr::Counter {
                bytes: 0,
                packets: 0,
            },
            NftExpr::Verdict {
                kind: VerdictKind::Accept,
                chain: None,
            },
        ],
    )
    .with_comment(comment)
}

/// Checks if `rule` matches the expected Docker compatibility rule (`nftablesDockerCompatibilityRuleMatches`).
pub fn docker_compatibility_rule_matches(
    rule: &NftRule,
    if_name: &str,
    if_name_key: MetaKey,
    comment: &str,
) -> bool {
    if rule.comment().as_deref() != Some(comment) || rule.exprs.len() != 4 {
        return false;
    }
    let matches_meta = matches!(
        &rule.exprs[0],
        NftExpr::Meta {
            key,
            register: 1,
            source_register: false,
        } if *key == if_name_key
    );
    if !matches_meta {
        return false;
    }
    let expected_ifname = nftables_ifname(if_name);
    let matches_cmp = matches!(
        &rule.exprs[1],
        NftExpr::Cmp {
            op: CmpOp::Eq,
            register: 1,
            data,
        } if data.as_slice() == expected_ifname.as_slice()
    );
    if !matches_cmp {
        return false;
    }
    if !matches!(&rule.exprs[2], NftExpr::Counter { .. }) {
        return false;
    }
    matches!(
        &rule.exprs[3],
        NftExpr::Verdict {
            kind: VerdictKind::Accept,
            ..
        }
    )
}

/// Checks if `rule` carries our `!{table_name}: Docker compatibility ` comment prefix.
pub fn is_docker_compatibility_rule(table_name: &str, rule: &NftRule) -> bool {
    let prefix = docker_compatibility_comment_prefix(table_name);
    rule.comment().is_some_and(|c| c.starts_with(&prefix))
}

/// Planned mutations for reconciling or cleaning up `DOCKER-USER`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DockerReconcilePlan {
    /// Rules (carrying kernel `handle`) to delete via `NFT_MSG_DELRULE`.
    pub rules_to_delete: Vec<NftRule>,
    /// Rules to insert at the head of `DOCKER-USER` (`NFT_MSG_NEWRULE` without `NLM_F_APPEND`).
    pub rules_to_insert: Vec<NftRule>,
}

/// Computes the exact deletions and head-insertions to reconcile `DOCKER-USER`
/// (`reconcileDockerFirewallRules` in `redirect_nftables_docker.go`).
pub fn plan_reconcile_docker_firewall_rules(
    table_name: &str,
    tun_name: &str,
    family: TableFamily,
    existing_rules: &[NftRule],
) -> DockerReconcilePlan {
    let output_comment = docker_compatibility_comment(table_name, "output to tun");
    let input_comment = docker_compatibility_comment(table_name, "input from tun");
    let mut has_output_rule = false;
    let mut has_input_rule = false;
    let mut plan = DockerReconcilePlan::default();

    for rule in existing_rules {
        if docker_compatibility_rule_matches(rule, tun_name, MetaKey::Oifname, &output_comment)
            && !has_output_rule
        {
            has_output_rule = true;
        } else if docker_compatibility_rule_matches(
            rule,
            tun_name,
            MetaKey::Iifname,
            &input_comment,
        ) && !has_input_rule
        {
            has_input_rule = true;
        } else if is_docker_compatibility_rule(table_name, rule) {
            plan.rules_to_delete.push(rule.clone());
        }
    }

    if !has_output_rule {
        plan.rules_to_insert.push(docker_compatibility_rule(
            family,
            tun_name,
            MetaKey::Oifname,
            &output_comment,
        ));
    }
    if !has_input_rule {
        plan.rules_to_insert.push(docker_compatibility_rule(
            family,
            tun_name,
            MetaKey::Iifname,
            &input_comment,
        ));
    }

    plan
}

/// Computes the rules to delete when cleaning up `DOCKER-USER` (`cleanupDockerFirewallRules`).
pub fn plan_cleanup_docker_firewall_rules(
    table_name: &str,
    existing_rules: &[NftRule],
) -> DockerReconcilePlan {
    let rules_to_delete = existing_rules
        .iter()
        .filter(|r| is_docker_compatibility_rule(table_name, r))
        .cloned()
        .collect();
    DockerReconcilePlan {
        rules_to_delete,
        rules_to_insert: Vec::new(),
    }
}

/// Monitor event object decoded from `NFNLGRP_NFTABLES` notifications.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DockerMonitorEvent {
    Table(NftTable),
    Chain(NftChain),
    Rule(NftRule),
    Other,
}

/// Checks if a monitor event touches `ip`/`ip6` table `filter` or chain `DOCKER-USER`
/// (`nftablesDockerFirewallEventRelevant`).
pub fn is_docker_firewall_event_relevant(event: &DockerMonitorEvent) -> bool {
    match event {
        DockerMonitorEvent::Table(t) => is_docker_firewall_table(t),
        DockerMonitorEvent::Chain(c) => {
            c.name == DOCKER_USER_CHAIN
                && is_docker_firewall_table(&NftTable {
                    name: c.table.clone(),
                    family: c.family,
                })
        }
        DockerMonitorEvent::Rule(r) => {
            r.chain == DOCKER_USER_CHAIN
                && is_docker_firewall_table(&NftTable {
                    name: r.table.clone(),
                    family: r.family,
                })
        }
        DockerMonitorEvent::Other => false,
    }
}
