//! Pure-Rust transparent traffic redirection (`auto_redirect`) for `sing-tun`:
//! - `nftables` ruleset & Netlink `NFNL_SUBSYS_NFTABLES` batch engine (+ OpenWrt `fw4` & Docker `DOCKER-USER`)
//! - `iptables` / `ip6tables` fallback rule planner & teardown engine
//! - `RedirectServer` (`SO_ORIGINAL_DST` / `IP6T_SO_ORIGINAL_DST` / `IPV6_TRANSPARENT` TPROXY)
//! - `NfqueueHandler` (`NFNL_SUBSYS_QUEUE` packet parser, fwmark verdict engine & flow coalescer)
//! - Policy routing, Android `VpnService` / bypass routes / BPF ingress discard map, `NetNs`, and `cleanup_leftovers`.

pub mod android;
pub mod cleanup;
pub mod ipset;
pub mod iptables;
pub mod netns;
pub mod nfqueue;
pub mod nftables;
pub mod redirect;
pub mod route;
pub mod server;

pub use android::{
    android_vpn_service_rule_equals, android_vpn_service_rule_priority,
    build_android_vpn_service_rules_for_family, build_bypass_routes, bypass_address_set,
    bypass_route_equals, bypass_route_rule, cleanup_bypass_route, collect_bypass_route_sources,
    discover_android_vpn_service_tables, encode_ingress_discard_value,
    ingress_discard_value_matches, ipv4_to_ingress_discard_key, rebuild_bypass_route_family,
    remove_android_ingress_discard_rules, restore_android_ingress_discard_rules,
    AndroidVpnServiceTables, ANDROID_BYPASSABLE_VPN_MASK, ANDROID_EXPLICIT_SELECT_MASK,
    ANDROID_INGRESS_DISCARD_MAP_PATH, ANDROID_NET_ID_MASK, ANDROID_ROUTE_TABLE_OFFSET_FROM_INDEX,
};
pub use cleanup::{
    cleanup_leftovers, cleanup_leftovers_with, normalize_cleanup_options,
    should_delete_leftover_tun_rule,
};
pub use ipset::{
    collect_local_addresses, is_global_unicast, is_ipv4_in_ipv6, IpAddrRange, IpRangeSet,
    IpRangeSetBuilder,
};
pub use iptables::{
    cleanup_all_iptables, cleanup_iptables_for_family, effective_mark_mask, fill_local_chain,
    find_iptables_binary, find_iptables_binary_for_os, format_mac, iptables_hex, iptables_mark,
    iptables_uid_range, owns_iptables_chain, parse_cleanup_commands, refresh_local_chains,
    setup_iptables, IptablesChainKind, IptablesConfig, IptablesExecutor, IptablesFamily,
    IptablesHook, IptablesInvocation, IptablesLocalChain, RecordingIptablesExecutor,
    SystemIptablesExecutor, ANDROID_SECURE_VPN_MASK, IPTABLES_TABLE_FILTER, IPTABLES_TABLE_MANGLE,
    IPTABLES_TABLE_NAT,
};
pub use netns::{exec_in_netns, resolve_netns_path, switch_netns, NetNs, NetNsInterfaceFinder};
pub use nfqueue::{
    accept_verdict, compute_verdict_decision, decode_nfq_verdict, encode_nfq_config_bind,
    encode_nfq_config_unbind, encode_nfq_packet_msg, encode_nfq_verdict, parse_nfq_packet_msg,
    parse_pre_match_ipv6_transport, parse_pre_match_packet, FlowKey, NfqPacketAttr,
    NfqueueCoalescer, NfqueueHandler, NfqueueMarks, PreMatchPacket, QueuedPacket, VerdictDecision,
    VerdictSink, NFQNL_CFG_CMD_BIND, NFQNL_CFG_CMD_UNBIND, NFQNL_COPY_PACKET, NFQNL_MSG_CONFIG,
    NFQNL_MSG_PACKET, NFQNL_MSG_VERDICT, NF_ACCEPT, NF_DROP, NF_QUEUE, NF_REPEAT, NF_STOLEN,
};
pub use nftables::{
    build_id_range_elements, build_ip_const_elements, build_ip_set_elements,
    build_local_address_sets_update, build_nftables_ruleset, configure_openwrt_firewall4,
    decode_nft_batch, decode_nft_message, docker_compatibility_comment, docker_compatibility_rule,
    docker_compatibility_rule_matches, effective_nfqueue, encode_delete_table_batch,
    encode_docker_reconcile_batch, encode_setup_ruleset_batch, encode_update_sets_batch,
    is_docker_compatibility_rule, is_docker_firewall_event_relevant, nftables_ifname,
    openwrt_fw4_rule_path, plan_cleanup_docker_firewall_rules,
    plan_reconcile_docker_firewall_rules, render_nft_ruleset, render_openwrt_fw4_rules,
    should_skip_output_chain, ChainHook, ChainType, DecodedNftMessage, DockerMonitorEvent,
    DockerReconcilePlan, NftBuildConfig, NftChain, NftExpr, NftRule, NftRuleset, NftSet,
    NftSetDatatype, NftSetElement, NftTable, TableFamily, VerdictKind,
};
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use redirect::LinuxAutoRedirect;
pub use redirect::{new_auto_redirect, normalize_redirect_marks};
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use route::LinuxNetlinkRouteBackend;
pub use route::{
    calculate_redirect_route_changes, choose_route_table_index, choose_route_table_index_with,
    cleanup_stale_route_rules, current_redirect_interfaces, decode_route_nlmsg, decode_rule_nlmsg,
    default_destination, encode_route_nlmsg, encode_rule_nlmsg, flush_route_table,
    flush_route_table_family, new_redirect_route, redirect_route_address_families,
    redirect_route_key_from_route, route_table_occupied, tproxy_route_rule, MockRouteBackend,
    RedirectRouteKey, RouteBackend, RtRoute, RtRule, AF_INET6_U8, AF_INET_U8,
    REDIRECT_ROUTE_RULE_PRIORITY,
};
pub use server::{
    configure_custom_transparent_listener_fd, get_original_destination, unwrap_mapped_socket_addr,
    OriginalDstResolver, RedirectServer, RedirectTcpConn, IP6T_SO_ORIGINAL_DST, IPV6_TRANSPARENT,
    IP_TRANSPARENT, SO_MARK, SO_ORIGINAL_DST,
};

pub use sing_tun_core::{AutoRedirect, AutoRedirectHandler, AutoRedirectOptions};
