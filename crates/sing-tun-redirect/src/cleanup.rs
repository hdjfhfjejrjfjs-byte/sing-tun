//! Crash-recovery leftover cleanup for `auto_route` and `auto_redirect`
//! (`cleanup_linux.go` Hiddify fix `e507acb` and `cleanup_stub.go` 1:1 port).

use sing_tun_core::{
    Options, DEFAULT_IPROUTE2_AUTO_REDIRECT_FALLBACK_RULE_INDEX, DEFAULT_IPROUTE2_RULE_INDEX,
};

use crate::iptables::{cleanup_iptables_for_family, IptablesExecutor};
use crate::route::{cleanup_stale_route_rules, RouteBackend, RtRule, REDIRECT_ROUTE_RULE_PRIORITY};

/// Normalizes default rule indices on `options` before leftover cleanup
/// (`CleanupLeftovers` in `cleanup_linux.go`).
pub fn normalize_cleanup_options(options: &mut Options) {
    if options.iproute2_rule_index == 0 {
        options.iproute2_rule_index = DEFAULT_IPROUTE2_RULE_INDEX;
    }
    if options.iproute2_auto_redirect_fallback_rule_index == 0 {
        options.iproute2_auto_redirect_fallback_rule_index =
            DEFAULT_IPROUTE2_AUTO_REDIRECT_FALLBACK_RULE_INDEX;
    }
    options.auto_route = true;
    options.file_descriptor = 0;
}

/// Reports whether `rule` belongs to the TUN's `auto_route` / `auto_redirect` fallback priority range
/// (`NativeTun.unsetRules` in `tun_linux.go`).
pub fn should_delete_leftover_tun_rule(rule: &RtRule, options: &Options) -> bool {
    let rule_start = options.iproute2_rule_index.max(0) as u32;
    let rule_end = rule_start.saturating_add(10);
    let in_auto_route_band = rule.priority >= rule_start && rule.priority <= rule_end;
    let is_fallback = options.auto_redirect_mark_mode
        && rule.priority == (options.iproute2_auto_redirect_fallback_rule_index.max(0) as u32);
    in_auto_route_band || is_fallback
}

/// Executes the complete `CleanupLeftovers` sequence against pluggable backends
/// (enabling deterministic cross-platform verification on macOS as well as Linux).
pub fn cleanup_leftovers_with<R, E, F>(
    mut options: Options,
    table_name: &str,
    route_backend: &mut R,
    iptables_exec: &mut E,
    iptables_paths: &[String],
    mut delete_nft_table: F,
) where
    R: RouteBackend,
    E: IptablesExecutor,
    F: FnMut(&str),
{
    normalize_cleanup_options(&mut options);

    // 1. Unset leftover TUN policy rules (`(&NativeTun{options: options}).unsetRules()`)
    if let Ok(rules) = route_backend.rule_list(None) {
        for rule in rules {
            if should_delete_leftover_tun_rule(&rule, &options) {
                let mut del = RtRule::new(rule.family);
                del.priority = rule.priority;
                let _ = route_backend.rule_del(&del);
            }
        }
    }

    if !options.auto_redirect_mark_mode || table_name.is_empty() {
        return;
    }

    // 2. Clean up stale redirect & TPROXY route rules at priority 1
    cleanup_stale_route_rules(route_backend, REDIRECT_ROUTE_RULE_PRIORITY, 0);
    if options.auto_redirect_tproxy_mark != 0 {
        cleanup_stale_route_rules(
            route_backend,
            REDIRECT_ROUTE_RULE_PRIORITY,
            options.auto_redirect_tproxy_mark,
        );
    }

    // 3. Delete nftables `inet <table_name>` table
    delete_nft_table(table_name);

    // 4. Clean up iptables & ip6tables chains
    for path in iptables_paths {
        cleanup_iptables_for_family(iptables_exec, path, table_name);
    }
}

/// Takes down leftover policy rules, redirect route tables, nftables table, and iptables chains
/// left behind by a killed TUN process (`CleanupLeftovers` in `cleanup_linux.go` / `cleanup_stub.go`).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn cleanup_leftovers(options: Options, table_name: &str) {
    use crate::iptables::{find_iptables_binary, SystemIptablesExecutor};
    use crate::nftables::{
        encode_delete_table_batch, netlink::NftNetlinkSocket, NftTable, TableFamily,
    };
    use crate::route::LinuxNetlinkRouteBackend;

    let mut route_backend = LinuxNetlinkRouteBackend::new();
    let mut iptables_exec = SystemIptablesExecutor;
    let mut paths = Vec::new();
    for is_v6 in [false, true] {
        if let Ok(p) = find_iptables_binary(is_v6) {
            if !paths.contains(&p) {
                paths.push(p);
            }
        }
    }

    cleanup_leftovers_with(
        options,
        table_name,
        &mut route_backend,
        &mut iptables_exec,
        &paths,
        |tbl_name| {
            if let Ok(mut sock) = NftNetlinkSocket::open() {
                let batch = encode_delete_table_batch(
                    &NftTable {
                        name: tbl_name.to_string(),
                        family: TableFamily::Inet,
                    },
                    1,
                );
                let _ = sock.send_and_check_acks(&batch);
            }
        },
    );
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn cleanup_leftovers(mut options: Options, _table_name: &str) {
    normalize_cleanup_options(&mut options);
}
