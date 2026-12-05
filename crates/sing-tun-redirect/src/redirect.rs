//! `AutoRedirect` orchestrator (`redirect.go`, `redirect_linux.go`, and `redirect_stub.go` 1:1 port).

use sing_tun_core::{
    effective_mark_for_os, AutoRedirect, AutoRedirectOptions, Logger, Options, Result, TargetOs,
    TunError, DEFAULT_AUTO_REDIRECT_INPUT_MARK, DEFAULT_AUTO_REDIRECT_INPUT_MARK_ANDROID,
    DEFAULT_AUTO_REDIRECT_OUTPUT_MARK, DEFAULT_AUTO_REDIRECT_OUTPUT_MARK_ANDROID,
    DEFAULT_AUTO_REDIRECT_RESET_MARK, DEFAULT_AUTO_REDIRECT_RESET_MARK_ANDROID,
    DEFAULT_AUTO_REDIRECT_TPROXY_MARK, DEFAULT_AUTO_REDIRECT_TPROXY_MARK_ANDROID,
};

use crate::iptables::iptables_hex;

/// Normalizes all four `auto_redirect_*_mark` fields on `options` for `os`, logging a warning if an
/// Android-reserved fwmark bit was replaced (`NewAutoRedirect` in `redirect_linux.go`).
pub fn normalize_redirect_marks(options: &mut Options, os: TargetOs, logger: &dyn Logger) {
    let entries = [
        (
            &mut options.auto_redirect_input_mark,
            DEFAULT_AUTO_REDIRECT_INPUT_MARK,
            DEFAULT_AUTO_REDIRECT_INPUT_MARK_ANDROID,
        ),
        (
            &mut options.auto_redirect_output_mark,
            DEFAULT_AUTO_REDIRECT_OUTPUT_MARK,
            DEFAULT_AUTO_REDIRECT_OUTPUT_MARK_ANDROID,
        ),
        (
            &mut options.auto_redirect_reset_mark,
            DEFAULT_AUTO_REDIRECT_RESET_MARK,
            DEFAULT_AUTO_REDIRECT_RESET_MARK_ANDROID,
        ),
        (
            &mut options.auto_redirect_tproxy_mark,
            DEFAULT_AUTO_REDIRECT_TPROXY_MARK,
            DEFAULT_AUTO_REDIRECT_TPROXY_MARK_ANDROID,
        ),
    ];

    for (field, default_val, android_default_val) in entries {
        let configured = *field;
        let value = effective_mark_for_os(os, configured, default_val, android_default_val);
        if configured != 0 && configured != value {
            logger.warn(&format!(
                "configured mark {} overlaps the fwmark bits reserved by Android and is replaced by {}",
                iptables_hex(configured),
                iptables_hex(value)
            ));
        }
        *field = value;
    }
}

/// Constructs a platform `AutoRedirect` controller (`NewAutoRedirect` in `redirect_linux.go` / `redirect_stub.go`).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn new_auto_redirect(options: AutoRedirectOptions) -> Result<Box<dyn AutoRedirect>> {
    Ok(Box::new(LinuxAutoRedirect::new(options)))
}

/// Non-Linux stub returning `TunError::Unsupported` (`redirect_stub.go`).
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn new_auto_redirect(_options: AutoRedirectOptions) -> Result<Box<dyn AutoRedirect>> {
    Err(TunError::Unsupported(
        "auto_redirect is only supported on Linux and Android",
    ))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux_impl {
    use super::*;
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;

    use parking_lot::Mutex;
    use sing_tun_core::{
        default_interface_finder, AutoRedirectHandler, CallbackToken, CancelToken,
        DefaultInterfaceUpdateCallback, InterfaceFinder, IpPrefix, NetworkUpdateCallback,
        NetworkUpdateMonitor,
    };
    use sing_tun_monitor::new_network_update_monitor;

    use crate::android::{
        android_vpn_service_rule_equals, android_vpn_service_rule_priority,
        build_android_vpn_service_rules_for_family, cleanup_bypass_route,
        rebuild_bypass_route_family, remove_android_ingress_discard_rules,
        restore_android_ingress_discard_rules,
    };
    use crate::ipset::collect_local_addresses;
    use crate::iptables::{
        cleanup_all_iptables, effective_mark_mask, find_iptables_binary, refresh_local_chains,
        setup_iptables, IptablesConfig, IptablesExecutor, IptablesLocalChain,
        SystemIptablesExecutor, IPTABLES_TABLE_NAT,
    };
    use crate::netns::{exec_in_netns, NetNsInterfaceFinder};
    use crate::nfqueue::{NfqueueHandler, NfqueueMarks};
    use crate::nftables::{
        build_local_address_sets_update, build_nftables_ruleset, configure_openwrt_firewall4,
        effective_nfqueue, encode_delete_table_batch, encode_setup_ruleset_batch,
        encode_update_sets_batch,
        netlink::{
            apply_docker_firewall, probe_nftables_support, DockerFirewallMonitor, NftNetlinkSocket,
        },
        NftBuildConfig, NftTable, TableFamily,
    };
    use crate::route::{
        calculate_redirect_route_changes, choose_route_table_index, cleanup_stale_route_rules,
        current_redirect_interfaces, default_destination, flush_route_table, select_tunnel_routes,
        tproxy_route_rule, LinuxNetlinkRouteBackend, RouteBackend, RtRoute, RtRule, AF_INET6_U8,
        AF_INET_U8, REDIRECT_ROUTE_RULE_PRIORITY, RTN_LOCAL_U8, RT_SCOPE_HOST,
    };
    use crate::server::{configure_custom_transparent_listener_fd, RedirectServer};

    struct MutableState {
        use_nftables: bool,
        enable_ipv4: bool,
        enable_ipv6: bool,
        iptables_path: String,
        ip6tables_path: String,
        custom_redirect_port: u16,
        custom_redirect_transparent: bool,
        local_addresses: Vec<IpPrefix>,
        iptables_local_chains: Vec<IptablesLocalChain>,
        redirect_server: Option<Arc<RedirectServer>>,
        nfqueue_handler: Option<Arc<NfqueueHandler>>,
        network_monitor: Option<Arc<dyn NetworkUpdateMonitor>>,
        owned_network_monitor: bool,
        network_listener: Option<CallbackToken>,
        interface_listener: Option<CallbackToken>,
        docker_monitor: Option<DockerFirewallMonitor>,
        redirect_route_table_index: u32,
        tproxy_route_table_index: u32,
        redirect_routes_active: bool,
        bypass_route_table_index: u32,
        bypass_route_active: bool,
        bypass_include_addresses: Vec<IpPrefix>,
        bypass_exclude_addresses: Vec<IpPrefix>,
        android_vpn_service_rules: Vec<RtRule>,
        android_vpn_service_rules_active: bool,
        android_ingress_discard_values: HashMap<Ipv4Addr, [u8; 8]>,
    }

    struct AutoRedirectInner {
        tun_options: Options,
        ctx: CancelToken,
        handler: Arc<dyn AutoRedirectHandler>,
        logger: Arc<dyn Logger>,
        interface_finder: Arc<dyn InterfaceFinder>,
        table_name: String,
        android_vpn_service: bool,
        custom_redirect_port_fn: Option<Arc<dyn Fn() -> u16 + Send + Sync>>,
        custom_redirect_listener_fd_fn: Option<Arc<dyn Fn() -> Result<i32> + Send + Sync>>,
        route_address_set_fn:
            Option<Arc<dyn Fn() -> Result<(Vec<IpPrefix>, Vec<IpPrefix>)> + Send + Sync>>,
        state: Mutex<MutableState>,
    }

    impl AutoRedirectInner {
        fn tproxy_enabled(st: &MutableState, android_vpn_service: bool) -> bool {
            !st.use_nftables
                && st.enable_ipv6
                && (!android_vpn_service || st.custom_redirect_transparent)
        }

        fn redirect_port(st: &MutableState) -> u16 {
            if st.custom_redirect_port > 0 {
                st.custom_redirect_port
            } else {
                st.redirect_server.as_ref().map_or(0, |s| s.port())
            }
        }

        fn initialize_backend(&self) -> Result<()> {
            let os = TargetOs::current();
            let mut st = self.state.lock();

            if self.tun_options.exclude_mptcp && !st.use_nftables {
                return Err(TunError::invalid("exclude_mptcp requires nftables"));
            }

            if os == TargetOs::Android {
                // SAFETY: `geteuid` has no preconditions.
                if unsafe { libc::geteuid() } != 0 {
                    return Err(TunError::other("auto_redirect requires root"));
                }
                if !self.tun_options.inet4_address.is_empty() {
                    st.iptables_path = find_iptables_binary(false)
                        .map_err(|e| TunError::other(format!("iptables is required: {e}")))?;
                    st.enable_ipv4 = true;
                }
                if !self.tun_options.inet6_address.is_empty() {
                    st.ip6tables_path = find_iptables_binary(true)
                        .map_err(|e| TunError::other(format!("ip6tables is required: {e}")))?;
                    st.enable_ipv6 = true;
                }
                return Ok(());
            }

            if !self.tun_options.net_ns.is_empty() && !st.use_nftables {
                return Err(TunError::invalid(
                    "auto_redirect in network namespace requires nftables",
                ));
            }

            if st.use_nftables {
                if let Err(err) = exec_in_netns(&self.tun_options.net_ns, probe_nftables_support) {
                    if !self.tun_options.net_ns.is_empty() || self.tun_options.exclude_mptcp {
                        return Err(TunError::other(format!("missing nftables support: {err}")));
                    }
                    self.logger.warn(&format!(
                        "missing nftables support, falling back to iptables: {err}"
                    ));
                    st.use_nftables = false;
                }
            }

            if !self.tun_options.inet4_address.is_empty() {
                st.enable_ipv4 = true;
                if !st.use_nftables {
                    st.iptables_path = find_iptables_binary(false)
                        .map_err(|e| TunError::other(format!("iptables is required: {e}")))?;
                    let mut exec = SystemIptablesExecutor;
                    exec.run(
                        &st.iptables_path,
                        &[
                            "-t".to_string(),
                            IPTABLES_TABLE_NAT.to_string(),
                            "-S".to_string(),
                        ],
                    )
                    .map_err(|e| TunError::other(format!("iptables nat table is required: {e}")))?;
                }
            }

            if !self.tun_options.inet6_address.is_empty() {
                st.enable_ipv6 = true;
                if !st.use_nftables {
                    st.ip6tables_path = find_iptables_binary(true)
                        .map_err(|e| TunError::other(format!("ip6tables is required: {e}")))?;
                }
            }

            Ok(())
        }

        fn start_redirect_server(&self) -> Result<()> {
            let mut st = self.state.lock();
            if let Some(ref port_fn) = self.custom_redirect_port_fn {
                st.custom_redirect_port = port_fn();
            }
            if st.custom_redirect_port > 0 {
                if !st.use_nftables
                    && st.enable_ipv6
                    && self.android_vpn_service
                    && self.custom_redirect_listener_fd_fn.is_some()
                {
                    let fd_fn = self.custom_redirect_listener_fd_fn.as_ref().unwrap();
                    match fd_fn().and_then(|fd| {
                        configure_custom_transparent_listener_fd(
                            fd,
                            self.tun_options.auto_redirect_output_mark,
                        )
                    }) {
                        Ok(()) => st.custom_redirect_transparent = true,
                        Err(e) => self.logger.warn(&format!(
                            "IPv6 TCP falls back to the tun stack: prepare transparent listener: {e}"
                        )),
                    }
                }
                return Ok(());
            }

            let listen_addr = if st.enable_ipv6 {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            };
            let tproxy = Self::tproxy_enabled(&st, self.android_vpn_service);
            let mut server = RedirectServer::new(
                self.ctx.clone(),
                Arc::clone(&self.handler),
                Arc::clone(&self.logger),
                listen_addr,
            )
            .with_net_ns(self.tun_options.net_ns.clone());
            if tproxy {
                server = server.with_transparent(true, self.tun_options.auto_redirect_output_mark);
            }
            server
                .start()
                .map_err(|e| TunError::other(format!("start redirect server: {e}")))?;
            st.redirect_server = Some(Arc::new(server));
            Ok(())
        }

        fn start_nfqueue(&self) -> Result<()> {
            let mut st = self.state.lock();
            let mark_mask = if !st.use_nftables {
                effective_mark_mask(&self.tun_options)
            } else {
                0
            };
            let tproxy_mark = if Self::tproxy_enabled(&st, self.android_vpn_service) {
                self.tun_options.auto_redirect_tproxy_mark
            } else {
                0
            };
            let marks = NfqueueMarks {
                input_mark: self.tun_options.auto_redirect_input_mark,
                output_mark: self.tun_options.auto_redirect_output_mark,
                reset_mark: self.tun_options.auto_redirect_reset_mark,
                tproxy_mark,
                mark_mask,
                repeat_on_accept: !st.use_nftables,
            };
            let nfq = Arc::new(NfqueueHandler::new(
                Arc::clone(&self.handler),
                Arc::clone(&self.logger),
                effective_nfqueue(&self.tun_options),
                marks,
            ));
            let nfq_start = Arc::clone(&nfq);
            exec_in_netns(&self.tun_options.net_ns, move || nfq_start.start())
                .map_err(|e| TunError::other(format!("start nfqueue: {e}")))?;
            st.nfqueue_handler = Some(nfq);
            Ok(())
        }

        fn with_tunnel_routes(
            &self,
            mut local: Vec<IpPrefix>,
            interfaces: &[sing_tun_core::NetInterface],
            dedup: bool,
        ) -> Vec<IpPrefix> {
            if TargetOs::current() == TargetOs::Android {
                return local;
            }
            let backend = LinuxNetlinkRouteBackend::new();
            let main_routes = backend.main_unicast_routes(&*self.logger);
            for pfx in select_tunnel_routes(&main_routes, interfaces, &self.tun_options.name) {
                if !dedup || !local.contains(&pfx) {
                    local.push(pfx);
                }
            }
            local
        }

        fn setup_nftables_locked(&self, st: &mut MutableState) -> Result<()> {
            self.interface_finder.update()?;
            let interfaces = self.interface_finder.interfaces()?;
            st.local_addresses =
                self.with_tunnel_routes(collect_local_addresses(&interfaces, false), &interfaces, false);

            let cfg = NftBuildConfig {
                table_name: &self.table_name,
                tun_options: &self.tun_options,
                enable_ipv4: st.enable_ipv4,
                enable_ipv6: st.enable_ipv6,
                redirect_port: Self::redirect_port(st),
                has_redirect_server: st.redirect_server.is_some(),
                local_addresses: &st.local_addresses,
            };
            let ruleset = build_nftables_ruleset(&cfg)?;

            let mut sock = NftNetlinkSocket::open()
                .map_err(|e| TunError::other(format!("create nftables connection: {e}")))?;
            let fw4_present = sock.table_exists("fw4", TableFamily::Inet).unwrap_or(false);
            let batch = encode_setup_ruleset_batch(&ruleset, 1);
            sock.send_and_check_acks(&batch)
                .map_err(|e| TunError::other(format!("flush nftables: {e}")))?;

            configure_openwrt_firewall4(
                fw4_present,
                &self.table_name,
                &self.tun_options.name,
                false,
            )?;

            if self.tun_options.net_ns.is_empty() {
                if st.docker_monitor.is_none() {
                    match DockerFirewallMonitor::start(
                        self.table_name.clone(),
                        self.tun_options.name.clone(),
                        st.enable_ipv4,
                        st.enable_ipv6,
                        Arc::clone(&self.logger),
                    ) {
                        Ok(mon) => st.docker_monitor = Some(mon),
                        Err(e) => self.logger.warn(&format!("start nftables monitor: {e}")),
                    }
                }
                if let Err(e) = apply_docker_firewall(
                    &self.table_name,
                    &self.tun_options.name,
                    st.enable_ipv4,
                    st.enable_ipv6,
                    false,
                ) {
                    self.logger.warn(&format!("configure docker firewall: {e}"));
                }
            }

            Ok(())
        }

        fn cleanup_nftables_locked(&self, st: &mut MutableState) {
            if let Some(mut mon) = st.docker_monitor.take() {
                mon.stop();
            }
            if let Ok(mut sock) = NftNetlinkSocket::open() {
                let fw4_present = sock.table_exists("fw4", TableFamily::Inet).unwrap_or(false);
                let batch = encode_delete_table_batch(
                    &NftTable {
                        name: self.table_name.clone(),
                        family: TableFamily::Inet,
                    },
                    1,
                );
                let _ = sock.send_and_check_acks(&batch);
                let _ = configure_openwrt_firewall4(
                    fw4_present,
                    &self.table_name,
                    &self.tun_options.name,
                    true,
                );
            }
            if self.tun_options.net_ns.is_empty() {
                if let Err(e) = apply_docker_firewall(
                    &self.table_name,
                    &self.tun_options.name,
                    st.enable_ipv4,
                    st.enable_ipv6,
                    true,
                ) {
                    self.logger.warn(&format!("cleanup docker firewall: {e}"));
                }
            }
        }

        fn setup_redirect_routes_locked(&self, st: &mut MutableState) -> Result<()> {
            self.interface_finder.update()?;
            let interfaces = self.interface_finder.interfaces()?;
            let redirect_ifaces = current_redirect_interfaces(&interfaces, &self.tun_options.name);

            let mut backend = LinuxNetlinkRouteBackend::new();
            st.redirect_routes_active = false;
            self.cleanup_redirect_routes_locked(st, &mut backend);
            cleanup_stale_route_rules(&mut backend, REDIRECT_ROUTE_RULE_PRIORITY, 0);
            let tproxy = Self::tproxy_enabled(st, self.android_vpn_service);
            if tproxy {
                cleanup_stale_route_rules(
                    &mut backend,
                    REDIRECT_ROUTE_RULE_PRIORITY,
                    self.tun_options.auto_redirect_tproxy_mark,
                );
            }
            st.redirect_route_table_index = choose_route_table_index(
                &backend,
                &[
                    self.tun_options.iproute2_table_index.max(0) as u32,
                    st.tproxy_route_table_index,
                ],
            );

            let setup_res = (|| -> Result<()> {
                let current_routes =
                    backend.route_list_filtered(None, st.redirect_route_table_index)?;
                let (to_add, to_del) = calculate_redirect_route_changes(
                    st.redirect_route_table_index,
                    &redirect_ifaces,
                    &current_routes,
                    st.enable_ipv4,
                    st.enable_ipv6,
                );
                for r in &to_del {
                    backend.route_del(r)?;
                }
                for r in &to_add {
                    backend.route_append(r)?;
                }
                if st.enable_ipv4 {
                    let mut rule = RtRule::new(AF_INET_U8);
                    rule.priority = REDIRECT_ROUTE_RULE_PRIORITY;
                    rule.table = st.redirect_route_table_index;
                    backend.rule_add(&rule)?;
                }
                if st.enable_ipv6 {
                    let mut rule = RtRule::new(AF_INET6_U8);
                    rule.priority = REDIRECT_ROUTE_RULE_PRIORITY;
                    rule.table = st.redirect_route_table_index;
                    backend.rule_add(&rule)?;
                }
                if tproxy {
                    st.tproxy_route_table_index = choose_route_table_index(
                        &backend,
                        &[
                            self.tun_options.iproute2_table_index.max(0) as u32,
                            st.redirect_route_table_index,
                        ],
                    );
                    let lo_idx = backend.link_index_by_name("lo")?;
                    let tproxy_route = RtRoute {
                        family: AF_INET6_U8,
                        dst: Some(default_destination(AF_INET6_U8)),
                        src: None,
                        pref_src: None,
                        gateway: None,
                        link_index: lo_idx,
                        table: st.tproxy_route_table_index,
                        route_type: RTN_LOCAL_U8,
                        scope: RT_SCOPE_HOST,
                        protocol: 3,
                        priority: 0,
                    };
                    backend.route_add(&tproxy_route)?;
                    let rule = tproxy_route_rule(
                        self.tun_options.auto_redirect_tproxy_mark,
                        effective_mark_mask(&self.tun_options),
                        st.tproxy_route_table_index,
                    );
                    backend.rule_add(&rule)?;
                }
                Ok(())
            })();

            if let Err(err) = setup_res {
                self.cleanup_redirect_routes_locked(st, &mut backend);
                return Err(err);
            }
            st.redirect_routes_active = true;
            Ok(())
        }

        fn update_redirect_routes_locked(&self, st: &mut MutableState) -> Result<()> {
            if !st.redirect_routes_active {
                return Ok(());
            }
            self.interface_finder.update()?;
            let interfaces = self.interface_finder.interfaces()?;
            let redirect_ifaces = current_redirect_interfaces(&interfaces, &self.tun_options.name);
            let mut backend = LinuxNetlinkRouteBackend::new();
            let current_routes =
                backend.route_list_filtered(None, st.redirect_route_table_index)?;
            let (to_add, to_del) = calculate_redirect_route_changes(
                st.redirect_route_table_index,
                &redirect_ifaces,
                &current_routes,
                st.enable_ipv4,
                st.enable_ipv6,
            );
            for r in &to_del {
                backend.route_del(r)?;
            }
            for r in &to_add {
                backend.route_append(r)?;
            }
            Ok(())
        }

        fn cleanup_redirect_routes_locked(
            &self,
            st: &mut MutableState,
            backend: &mut LinuxNetlinkRouteBackend,
        ) {
            st.redirect_routes_active = false;
            if st.redirect_route_table_index == 0 {
                return;
            }
            flush_route_table(backend, st.redirect_route_table_index);
            if st.enable_ipv4 {
                let mut rule = RtRule::new(AF_INET_U8);
                rule.priority = REDIRECT_ROUTE_RULE_PRIORITY;
                rule.table = st.redirect_route_table_index;
                let _ = backend.rule_del(&rule);
            }
            if st.enable_ipv6 {
                let mut rule = RtRule::new(AF_INET6_U8);
                rule.priority = REDIRECT_ROUTE_RULE_PRIORITY;
                rule.table = st.redirect_route_table_index;
                let _ = backend.rule_del(&rule);
            }
            if st.tproxy_route_table_index != 0 {
                flush_route_table(backend, st.tproxy_route_table_index);
                let _ = backend.rule_del(&tproxy_route_rule(
                    self.tun_options.auto_redirect_tproxy_mark,
                    effective_mark_mask(&self.tun_options),
                    st.tproxy_route_table_index,
                ));
            }
        }

        fn setup_android_vpn_rules_locked(&self, st: &mut MutableState) -> Result<()> {
            let mut backend = LinuxNetlinkRouteBackend::new();
            let priority = android_vpn_service_rule_priority(&self.tun_options);
            let marks = [
                self.tun_options.auto_redirect_input_mark,
                self.tun_options.auto_redirect_output_mark,
                self.tun_options.auto_redirect_reset_mark,
            ];
            for fam in [AF_INET_U8, AF_INET6_U8] {
                if let Ok(existing) = backend.rule_list(Some(fam)) {
                    for stale in existing {
                        if stale.priority == priority && marks.contains(&stale.effective_mark()) {
                            let mut del = RtRule::new(fam);
                            del.priority = priority;
                            del.mark = stale.mark;
                            del.mask = stale.mask;
                            let _ = backend.rule_del(&del);
                        }
                    }
                }
            }

            let tun_ifindex = backend.link_index_by_name(&self.tun_options.name)?;
            let mut rules = Vec::new();
            for (enabled, fam) in [(st.enable_ipv4, AF_INET_U8), (st.enable_ipv6, AF_INET6_U8)] {
                if !enabled {
                    continue;
                }
                let fam_rules = backend.rule_list(Some(fam))?;
                rules.extend(build_android_vpn_service_rules_for_family(
                    &self.tun_options,
                    fam,
                    tun_ifindex,
                    &fam_rules,
                ));
            }

            st.android_vpn_service_rules_active = true;
            for rule in rules {
                if let Err(TunError::Io(ref e)) = backend.rule_add(&rule) {
                    if e.raw_os_error() != Some(libc::EEXIST) {
                        return Err(TunError::other(format!("add vpn service rule: {e}")));
                    }
                }
                st.android_vpn_service_rules.push(rule);
            }

            remove_android_ingress_discard_rules(
                st.enable_ipv4,
                tun_ifindex,
                &self.tun_options.inet4_address,
                &mut st.android_ingress_discard_values,
                &*self.logger,
            )
        }

        fn update_android_vpn_rules_locked(&self, st: &mut MutableState) -> Result<()> {
            if !st.android_vpn_service_rules_active {
                return Ok(());
            }
            let mut backend = LinuxNetlinkRouteBackend::new();
            let Ok(tun_ifindex) = backend.link_index_by_name(&self.tun_options.name) else {
                return Ok(());
            };
            let mut desired = Vec::new();
            for (enabled, fam) in [(st.enable_ipv4, AF_INET_U8), (st.enable_ipv6, AF_INET6_U8)] {
                if !enabled {
                    continue;
                }
                let fam_rules = backend.rule_list(Some(fam))?;
                desired.extend(build_android_vpn_service_rules_for_family(
                    &self.tun_options,
                    fam,
                    tun_ifindex,
                    &fam_rules,
                ));
            }
            let current = backend.rule_list(None)?;
            let mut installed = Vec::new();
            for prev in &st.android_vpn_service_rules {
                if desired
                    .iter()
                    .any(|d| android_vpn_service_rule_equals(d, prev))
                {
                    continue;
                }
                let _ = backend.rule_del(prev);
            }
            for rule in desired {
                if !current
                    .iter()
                    .any(|c| android_vpn_service_rule_equals(c, &rule))
                {
                    if let Err(TunError::Io(ref e)) = backend.rule_add(&rule) {
                        if e.raw_os_error() != Some(libc::EEXIST) {
                            continue;
                        }
                    }
                }
                installed.push(rule);
            }
            st.android_vpn_service_rules = installed;
            remove_android_ingress_discard_rules(
                st.enable_ipv4,
                tun_ifindex,
                &self.tun_options.inet4_address,
                &mut st.android_ingress_discard_values,
                &*self.logger,
            )
        }

        fn cleanup_android_vpn_rules_locked(&self, st: &mut MutableState) {
            st.android_vpn_service_rules_active = false;
            let mut backend = LinuxNetlinkRouteBackend::new();
            if let Ok(tun_ifindex) = backend.link_index_by_name(&self.tun_options.name) {
                restore_android_ingress_discard_rules(
                    tun_ifindex,
                    &mut st.android_ingress_discard_values,
                    &*self.logger,
                );
            }
            for rule in st.android_vpn_service_rules.drain(..) {
                let _ = backend.rule_del(&rule);
            }
        }

        fn setup_bypass_route_locked(&self, st: &mut MutableState) {
            let Some(ref addr_set_fn) = self.route_address_set_fn else {
                return;
            };
            let mut backend = LinuxNetlinkRouteBackend::new();
            cleanup_stale_route_rules(
                &mut backend,
                android_vpn_service_rule_priority(&self.tun_options),
                0,
            );
            st.bypass_route_table_index = choose_route_table_index(
                &backend,
                &[
                    self.tun_options.iproute2_table_index.max(0) as u32,
                    st.redirect_route_table_index,
                    st.tproxy_route_table_index,
                ],
            );
            let res = addr_set_fn().and_then(|(inc, exc)| {
                st.bypass_include_addresses = inc;
                st.bypass_exclude_addresses = exc;
                self.rebuild_bypass_routes_locked(st, &mut backend)
            });
            if let Err(err) = res {
                cleanup_bypass_route(&mut backend, &self.tun_options, st.bypass_route_table_index);
                self.logger.warn(&format!(
                    "address set destinations keep their pre-match bypass: setup bypass route: {err}"
                ));
                return;
            }
            st.bypass_route_active = true;
        }

        fn rebuild_bypass_routes_locked(
            &self,
            st: &MutableState,
            backend: &mut LinuxNetlinkRouteBackend,
        ) -> Result<()> {
            for (enabled, fam) in [(st.enable_ipv4, AF_INET_U8), (st.enable_ipv6, AF_INET6_U8)] {
                if !enabled {
                    continue;
                }
                rebuild_bypass_route_family(
                    backend,
                    &self.tun_options,
                    fam,
                    st.bypass_route_table_index,
                    &st.bypass_include_addresses,
                    &st.bypass_exclude_addresses,
                    &*self.logger,
                )?;
            }
            Ok(())
        }

        fn setup_iptables_locked(&self, st: &mut MutableState) -> Result<()> {
            self.interface_finder.update()?;
            let interfaces = self.interface_finder.interfaces()?;
            st.local_addresses =
                self.with_tunnel_routes(collect_local_addresses(&interfaces, true), &interfaces, true);

            let disabled_bin =
                if self.tun_options.strict_route && (st.enable_ipv4 != st.enable_ipv6) {
                    match find_iptables_binary(st.enable_ipv4) {
                        Ok(p) => Some(p),
                        Err(e) => {
                            self.logger.warn(&format!(
                                "strict route is not available for the disabled address family: {e}"
                            ));
                            None
                        }
                    }
                } else {
                    None
                };

            let cfg = IptablesConfig {
                table_name: &self.table_name,
                tun_options: &self.tun_options,
                redirect_port: Self::redirect_port(st),
                android_vpn_service: self.android_vpn_service,
                target_os: TargetOs::current(),
                enable_ipv4: st.enable_ipv4,
                enable_ipv6: st.enable_ipv6,
                tproxy: Self::tproxy_enabled(st, self.android_vpn_service),
                iptables_path: &st.iptables_path,
                ip6tables_path: &st.ip6tables_path,
                local_addresses: &st.local_addresses,
            };
            let mut exec = SystemIptablesExecutor;
            st.iptables_local_chains = setup_iptables(&cfg, &mut exec, disabled_bin.as_deref())?;
            Ok(())
        }

        fn update_nftables_network(&self) -> Result<()> {
            let mut st = self.state.lock();
            self.interface_finder.update()?;
            let interfaces = self.interface_finder.interfaces()?;
            let new_local =
                self.with_tunnel_routes(collect_local_addresses(&interfaces, false), &interfaces, false);
            if new_local != st.local_addresses {
                let updated_sets = build_local_address_sets_update(
                    &self.table_name,
                    st.enable_ipv4,
                    st.enable_ipv6,
                    &new_local,
                    &st.local_addresses,
                );
                if !updated_sets.is_empty() {
                    let mut sock = NftNetlinkSocket::open()?;
                    let batch = encode_update_sets_batch(&updated_sets, 1);
                    sock.send_and_check_acks(&batch)?;
                }
                st.local_addresses = new_local;
            }
            if self.tun_options.auto_redirect_mark_mode {
                self.update_redirect_routes_locked(&mut st)?;
            }
            Ok(())
        }

        fn update_iptables_network(&self) -> Result<()> {
            let mut st = self.state.lock();
            self.interface_finder.update()?;
            let interfaces = self.interface_finder.interfaces()?;
            let new_local =
                self.with_tunnel_routes(collect_local_addresses(&interfaces, true), &interfaces, true);
            if new_local != st.local_addresses {
                let mut exec = SystemIptablesExecutor;
                refresh_local_chains(
                    &mut exec,
                    &st.iptables_local_chains,
                    &new_local,
                    TargetOs::current(),
                )?;
                st.local_addresses = new_local;
            }
            self.update_redirect_routes_locked(&mut st)?;
            if self.android_vpn_service {
                self.update_android_vpn_rules_locked(&mut st)?;
                if st.bypass_route_active {
                    let mut backend = LinuxNetlinkRouteBackend::new();
                    self.rebuild_bypass_routes_locked(&st, &mut backend)?;
                }
            }
            Ok(())
        }

        fn register_network_callback(&self, cb: NetworkUpdateCallback) {
            let mut st = self.state.lock();
            if let Some(ref mon) = st.network_monitor {
                let token = mon.register_callback(cb);
                st.network_listener = Some(token);
                return;
            }
            if let Some(ref if_mon) = self.tun_options.interface_monitor {
                let adapter: DefaultInterfaceUpdateCallback = Arc::new(move |_iface, _flags| cb());
                let token = if_mon.register_callback(adapter);
                st.interface_listener = Some(token);
                return;
            }
            self.logger
                .warn("no network monitor available, address and route updates are disabled");
        }

        fn unregister_network_callback(&self, st: &mut MutableState) {
            if let (Some(ref mon), Some(token)) = (&st.network_monitor, st.network_listener.take())
            {
                mon.unregister_callback(token);
            }
            if let (Some(ref if_mon), Some(token)) = (
                &self.tun_options.interface_monitor,
                st.interface_listener.take(),
            ) {
                if_mon.unregister_callback(token);
            }
        }
    }

    /// Linux / Android `AutoRedirect` implementation (`autoRedirect` in `redirect_linux.go`).
    pub struct LinuxAutoRedirect {
        inner: Arc<AutoRedirectInner>,
    }

    impl LinuxAutoRedirect {
        pub fn new(mut options: AutoRedirectOptions) -> Self {
            let os = TargetOs::current();
            normalize_redirect_marks(&mut options.tun_options, os, &*options.logger);
            let interface_finder: Arc<dyn InterfaceFinder> =
                if !options.tun_options.net_ns.is_empty() {
                    Arc::new(NetNsInterfaceFinder::new(
                        default_interface_finder(),
                        options.tun_options.net_ns.clone(),
                    ))
                } else {
                    options.interface_finder
                };
            let use_nftables = os != TargetOs::Android && !options.disable_nftables;

            Self {
                inner: Arc::new(AutoRedirectInner {
                    tun_options: options.tun_options,
                    ctx: options.context,
                    handler: options.handler,
                    logger: options.logger,
                    interface_finder,
                    table_name: options.table_name,
                    android_vpn_service: options.android_vpn_service,
                    custom_redirect_port_fn: options.custom_redirect_port,
                    custom_redirect_listener_fd_fn: options.custom_redirect_listener_fd,
                    route_address_set_fn: options.route_address_set,
                    state: Mutex::new(MutableState {
                        use_nftables,
                        enable_ipv4: false,
                        enable_ipv6: false,
                        iptables_path: String::new(),
                        ip6tables_path: String::new(),
                        custom_redirect_port: 0,
                        custom_redirect_transparent: false,
                        local_addresses: Vec::new(),
                        iptables_local_chains: Vec::new(),
                        redirect_server: None,
                        nfqueue_handler: None,
                        network_monitor: options.network_monitor,
                        owned_network_monitor: false,
                        network_listener: None,
                        interface_listener: None,
                        docker_monitor: None,
                        redirect_route_table_index: 0,
                        tproxy_route_table_index: 0,
                        redirect_routes_active: false,
                        bypass_route_table_index: 0,
                        bypass_route_active: false,
                        bypass_include_addresses: Vec::new(),
                        bypass_exclude_addresses: Vec::new(),
                        android_vpn_service_rules: Vec::new(),
                        android_vpn_service_rules_active: false,
                        android_ingress_discard_values: HashMap::new(),
                    }),
                }),
            }
        }
    }

    impl AutoRedirect for LinuxAutoRedirect {
        fn start(&self) -> Result<()> {
            self.inner.initialize_backend()?;
            self.inner.start_redirect_server()?;
            if let Err(err) = self.inner.start_nfqueue() {
                let _ = self.close();
                return Err(err);
            }

            let use_nft = self.inner.state.lock().use_nftables;
            if use_nft {
                if !self.inner.tun_options.net_ns.is_empty() {
                    let monitor = match new_network_update_monitor(Arc::clone(&self.inner.logger)) {
                        Ok(m) => m,
                        Err(e) => {
                            let _ = self.close();
                            return Err(TunError::other(format!(
                                "create netns network monitor: {e}"
                            )));
                        }
                    };
                    let mon_ref = &monitor;
                    if let Err(e) =
                        exec_in_netns(&self.inner.tun_options.net_ns, || mon_ref.start())
                    {
                        let _ = monitor.close();
                        let _ = self.close();
                        return Err(TunError::other(format!("start netns network monitor: {e}")));
                    }
                    let mut st = self.inner.state.lock();
                    st.network_monitor = Some(monitor);
                    st.owned_network_monitor = true;
                }

                let inner_ref = &self.inner;
                let setup_res = exec_in_netns(&self.inner.tun_options.net_ns, || {
                    let mut st = inner_ref.state.lock();
                    inner_ref.cleanup_nftables_locked(&mut st);
                    inner_ref
                        .setup_nftables_locked(&mut st)
                        .map_err(|e| TunError::other(format!("setup nftables: {e}")))?;
                    if inner_ref.tun_options.auto_redirect_mark_mode {
                        inner_ref
                            .setup_redirect_routes_locked(&mut st)
                            .map_err(|e| TunError::other(format!("setup redirect routes: {e}")))?;
                    }
                    Ok(())
                });
                if let Err(err) = setup_res {
                    let _ = self.close();
                    return Err(err);
                }

                let weak = Arc::downgrade(&self.inner);
                self.inner.register_network_callback(Arc::new(move || {
                    if let Some(strong) = weak.upgrade() {
                        let s_ref = &strong;
                        if let Err(e) = exec_in_netns(&strong.tun_options.net_ns, || {
                            s_ref.update_nftables_network()
                        }) {
                            strong.logger.error(&e.to_string());
                        }
                    }
                }));
                return Ok(());
            }

            // iptables backend
            {
                let mut st = self.inner.state.lock();
                st.iptables_local_chains.clear();
                cleanup_all_iptables(&self.inner.table_name);
                if let Err(e) = self.inner.setup_redirect_routes_locked(&mut st) {
                    drop(st);
                    let _ = self.close();
                    return Err(TunError::other(format!("setup redirect routes: {e}")));
                }
                if self.inner.android_vpn_service {
                    if let Err(e) = self.inner.setup_android_vpn_rules_locked(&mut st) {
                        drop(st);
                        let _ = self.close();
                        return Err(TunError::other(format!(
                            "setup android vpn service rules: {e}"
                        )));
                    }
                    self.inner.setup_bypass_route_locked(&mut st);
                }
                if let Err(e) = self.inner.setup_iptables_locked(&mut st) {
                    drop(st);
                    let _ = self.close();
                    return Err(TunError::other(format!("setup iptables: {e}")));
                }
            }

            let weak = Arc::downgrade(&self.inner);
            self.inner.register_network_callback(Arc::new(move || {
                if let Some(strong) = weak.upgrade() {
                    if let Err(e) = strong.update_iptables_network() {
                        strong.logger.error(&e.to_string());
                    }
                }
            }));
            Ok(())
        }

        fn close(&self) -> Result<()> {
            let mut close_err: Option<TunError> = None;

            let server = self.inner.state.lock().redirect_server.take();
            if let Some(srv) = server {
                if let Err(e) = srv.close() {
                    close_err = Some(e);
                }
            }

            let use_nft = self.inner.state.lock().use_nftables;
            if use_nft {
                {
                    let mut st = self.inner.state.lock();
                    self.inner.unregister_network_callback(&mut st);
                }
                let inner_ref = &self.inner;
                let _ = exec_in_netns(&self.inner.tun_options.net_ns, || {
                    let mut st = inner_ref.state.lock();
                    inner_ref.cleanup_nftables_locked(&mut st);
                    let mut backend = LinuxNetlinkRouteBackend::new();
                    inner_ref.cleanup_redirect_routes_locked(&mut st, &mut backend);
                    Ok(())
                });
                let owned_mon = {
                    let mut st = self.inner.state.lock();
                    if st.owned_network_monitor {
                        st.owned_network_monitor = false;
                        st.network_monitor.take()
                    } else {
                        None
                    }
                };
                if let Some(m) = owned_mon {
                    let _ = m.close();
                }
            } else {
                let mut st = self.inner.state.lock();
                self.inner.unregister_network_callback(&mut st);
                st.iptables_local_chains.clear();
                cleanup_all_iptables(&self.inner.table_name);
                let mut backend = LinuxNetlinkRouteBackend::new();
                self.inner
                    .cleanup_redirect_routes_locked(&mut st, &mut backend);
                if self.inner.android_vpn_service {
                    cleanup_bypass_route(
                        &mut backend,
                        &self.inner.tun_options,
                        st.bypass_route_table_index,
                    );
                    st.bypass_route_active = false;
                    self.inner.cleanup_android_vpn_rules_locked(&mut st);
                }
            }

            let nfq = self.inner.state.lock().nfqueue_handler.take();
            if let Some(h) = nfq {
                let _ = h.close();
            }

            match close_err {
                Some(e) => Err(e),
                None => Ok(()),
            }
        }

        fn update_route_address_set(&self) -> Result<()> {
            let mut st = self.inner.state.lock();
            if !st.bypass_route_active {
                return Ok(());
            }
            let Some(ref addr_set_fn) = self.inner.route_address_set_fn else {
                return Ok(());
            };
            let (inc, exc) = addr_set_fn()?;
            st.bypass_include_addresses = inc;
            st.bypass_exclude_addresses = exc;
            let mut backend = LinuxNetlinkRouteBackend::new();
            self.inner.rebuild_bypass_routes_locked(&st, &mut backend)
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use linux_impl::LinuxAutoRedirect;
