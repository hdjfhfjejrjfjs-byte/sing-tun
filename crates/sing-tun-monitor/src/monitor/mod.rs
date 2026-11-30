//! OS network change monitoring and default egress interface tracking (`monitor*.go`).

pub mod route_parse;

#[cfg(any(target_os = "macos", target_os = "ios"))]
mod darwin;
#[cfg(any(target_os = "macos", target_os = "ios"))]
use darwin as platform;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(any(target_os = "linux", target_os = "android"))]
use linux as platform;

#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
use windows as platform;

#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "linux",
    target_os = "android",
    target_os = "windows"
)))]
mod other;
#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "linux",
    target_os = "android",
    target_os = "windows"
)))]
use other as platform;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwapOption;
use parking_lot::Mutex;
use sing_tun_core::{
    CallbackToken, DefaultInterfaceMonitor, DefaultInterfaceMonitorOptions,
    DefaultInterfaceUpdateCallback, InterfaceFinder, IpPrefix, Logger, NetInterface,
    NetworkUpdateMonitor, Result, TunError, FLAG_ANDROID_VPN_UPDATE,
};

use crate::wakeup::DelayScheduler;

pub use route_parse::{
    build_darwin_rtm_get_v4, build_netlink_dump_request, darwin_has_relevant_route_event,
    is_excluded_interface, parse_darwin_rib_routes, parse_netlink_routes,
    parse_netlink_routes_chunk, parse_netlink_rules, parse_netlink_rules_chunk,
    select_android_default_interface, select_darwin_default_interface,
    select_linux_default_interface, DarwinRouteEntry, NetlinkRoute, NetlinkRule,
};

/// Ordered thread-safe callback registry mirroring `sing/common/x/list.List`.
pub(crate) struct CallbackRegistry<F> {
    next_id: AtomicU64,
    entries: Mutex<Vec<(CallbackToken, F)>>,
}

impl<F: Clone> CallbackRegistry<F> {
    pub(crate) fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            entries: Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn register(&self, callback: F) -> CallbackToken {
        let token = CallbackToken(self.next_id.fetch_add(1, Ordering::Relaxed));
        self.entries.lock().push((token, callback));
        token
    }

    pub(crate) fn unregister(&self, token: CallbackToken) {
        self.entries.lock().retain(|(t, _)| *t != token);
    }

    pub(crate) fn snapshot(&self) -> Vec<F> {
        self.entries
            .lock()
            .iter()
            .map(|(_, cb)| cb.clone())
            .collect()
    }
}

/// Creates a platform [`NetworkUpdateMonitor`] (`NewNetworkUpdateMonitor`).
pub fn new_network_update_monitor(
    logger: Arc<dyn Logger>,
) -> Result<Arc<dyn NetworkUpdateMonitor>> {
    Ok(Arc::new(platform::PlatformNetworkUpdateMonitor::new(
        logger,
    )?))
}

/// Creates a [`DefaultInterfaceMonitor`] backed by `network_monitor` (`NewDefaultInterfaceMonitor`).
pub fn new_default_interface_monitor(
    network_monitor: Arc<dyn NetworkUpdateMonitor>,
    logger: Arc<dyn Logger>,
    options: DefaultInterfaceMonitorOptions,
) -> Result<Arc<dyn DefaultInterfaceMonitor>> {
    Ok(Arc::new(DefaultInterfaceMonitorImpl::new(
        network_monitor,
        logger,
        options,
    )))
}

struct MonitorCore {
    interface_finder: Arc<dyn InterfaceFinder>,
    override_android_vpn: bool,
    under_network_extension: bool,
    default_interface: ArcSwapOption<NetInterface>,
    default_dns_servers: Mutex<Vec<IpAddr>>,
    android_vpn_enabled: AtomicBool,
    no_route: AtomicBool,
    network_monitor: Arc<dyn NetworkUpdateMonitor>,
    logger: Arc<dyn Logger>,
    check_access: Mutex<()>,
    delay_timer: Mutex<Option<DelayScheduler>>,
    network_cb_token: Mutex<Option<CallbackToken>>,
    callbacks: CallbackRegistry<DefaultInterfaceUpdateCallback>,
    my_interfaces: Mutex<Vec<String>>,
}

impl MonitorCore {
    fn delay_check_update(&self) {
        if let Some(timer) = self.delay_timer.lock().as_ref() {
            timer.reset(Duration::from_secs(1));
        }
    }

    fn post_check_update(&self) {
        let _guard = self.check_access.lock();
        if let Err(err) = self.interface_finder.update() {
            self.logger.error(&format!("update interface: {err}"));
            self.delay_check_update();
            return;
        }
        match self.check_update() {
            Err(TunError::NoRoute) => {
                if !self.no_route.swap(true, Ordering::AcqRel) {
                    self.default_interface.store(None);
                    self.emit(None, 0);
                }
            }
            Err(err) => {
                self.logger.error(&format!("check interface: {err}"));
                self.delay_check_update();
            }
            Ok(()) => {
                self.no_route.store(false, Ordering::Release);
            }
        }
    }

    fn check_update(&self) -> Result<()> {
        let my_ifaces = self.my_interfaces.lock().clone();
        let (new_iface, dns_servers, maybe_android_vpn) = platform::check_default_interface(
            &*self.interface_finder,
            &my_ifaces,
            self.under_network_extension,
            self.override_android_vpn,
        )?;

        if let Some(vpn_enabled) = maybe_android_vpn {
            let old_vpn = self.android_vpn_enabled.swap(vpn_enabled, Ordering::AcqRel);
            let old_iface = self
                .default_interface
                .swap(Some(Arc::new(new_iface.clone())));
            if !default_interface_changed(old_iface.as_deref(), &new_iface)
                && old_vpn == vpn_enabled
            {
                return Ok(());
            }
            let flags = if old_vpn != vpn_enabled {
                FLAG_ANDROID_VPN_UPDATE
            } else {
                0
            };
            self.emit(Some(&new_iface), flags);
            return Ok(());
        }

        let old_iface = self
            .default_interface
            .swap(Some(Arc::new(new_iface.clone())));
        let dns_changed = {
            let mut prev_dns = self.default_dns_servers.lock();
            let changed = *prev_dns != dns_servers;
            *prev_dns = dns_servers;
            changed
        };
        if !default_interface_changed(old_iface.as_deref(), &new_iface) && !dns_changed {
            return Ok(());
        }
        self.emit(Some(&new_iface), 0);
        Ok(())
    }

    fn emit(&self, default_iface: Option<&NetInterface>, flags: i32) {
        for cb in self.callbacks.snapshot() {
            cb(default_iface, flags);
        }
    }
}

struct DefaultInterfaceMonitorImpl {
    core: Arc<MonitorCore>,
}

impl DefaultInterfaceMonitorImpl {
    fn new(
        network_monitor: Arc<dyn NetworkUpdateMonitor>,
        logger: Arc<dyn Logger>,
        options: DefaultInterfaceMonitorOptions,
    ) -> Self {
        Self {
            core: Arc::new(MonitorCore {
                interface_finder: options.interface_finder,
                override_android_vpn: options.override_android_vpn,
                under_network_extension: options.under_network_extension,
                default_interface: ArcSwapOption::empty(),
                default_dns_servers: Mutex::new(Vec::new()),
                android_vpn_enabled: AtomicBool::new(false),
                no_route: AtomicBool::new(false),
                network_monitor,
                logger,
                check_access: Mutex::new(()),
                delay_timer: Mutex::new(None),
                network_cb_token: Mutex::new(None),
                callbacks: CallbackRegistry::new(),
                my_interfaces: Mutex::new(Vec::new()),
            }),
        }
    }
}

impl Drop for DefaultInterfaceMonitorImpl {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

impl DefaultInterfaceMonitor for DefaultInterfaceMonitorImpl {
    fn start(&self) -> Result<()> {
        {
            let mut timer_guard = self.core.delay_timer.lock();
            if timer_guard.is_none() {
                let weak_core = Arc::downgrade(&self.core);
                *timer_guard = Some(DelayScheduler::new(move || {
                    if let Some(core) = weak_core.upgrade() {
                        core.post_check_update();
                    }
                }));
            }
        }
        {
            let mut token_guard = self.core.network_cb_token.lock();
            if token_guard.is_none() {
                let weak_core = Arc::downgrade(&self.core);
                let token = self
                    .core
                    .network_monitor
                    .register_callback(Arc::new(move || {
                        if let Some(core) = weak_core.upgrade() {
                            core.delay_check_update();
                        }
                    }));
                *token_guard = Some(token);
            }
        }
        self.core.post_check_update();
        Ok(())
    }

    fn close(&self) -> Result<()> {
        if let Some(token) = self.core.network_cb_token.lock().take() {
            self.core.network_monitor.unregister_callback(token);
        }
        if let Some(timer) = self.core.delay_timer.lock().take() {
            timer.close();
        }
        Ok(())
    }

    fn default_interface(&self) -> Option<NetInterface> {
        self.core
            .default_interface
            .load_full()
            .map(|arc| (*arc).clone())
    }

    fn override_android_vpn(&self) -> bool {
        self.core.override_android_vpn
    }

    fn android_vpn_enabled(&self) -> bool {
        self.core.android_vpn_enabled.load(Ordering::Acquire)
    }

    fn register_callback(&self, callback: DefaultInterfaceUpdateCallback) -> CallbackToken {
        self.core.callbacks.register(callback)
    }

    fn unregister_callback(&self, token: CallbackToken) {
        self.core.callbacks.unregister(token);
    }

    fn register_my_interface(&self, interface_name: &str) {
        let mut list = self.core.my_interfaces.lock();
        if !list.iter().any(|existing| existing == interface_name) {
            list.push(interface_name.to_string());
        }
    }

    fn my_interfaces(&self) -> Vec<String> {
        self.core.my_interfaces.lock().clone()
    }
}

/// Compares two [`NetInterface`] snapshots for meaningful network/link changes,
/// matching `monitor_shared.go:defaultInterfaceChanged` 1:1.
pub fn default_interface_changed(
    old_interface: Option<&NetInterface>,
    new_interface: &NetInterface,
) -> bool {
    let Some(old_if) = old_interface else {
        return true;
    };
    if old_if.index != new_interface.index
        || old_if.mtu != new_interface.mtu
        || old_if.name != new_interface.name
        || old_if.hardware_addr != new_interface.hardware_addr
        || old_if.flags != new_interface.flags
    {
        return true;
    }
    let old_networks = interface_networks(&old_if.addresses);
    let new_networks = interface_networks(&new_interface.addresses);
    old_networks.len() != new_networks.len()
        || !old_networks.iter().all(|it| new_networks.contains(it))
}

/// Computes normalized interface prefixes (`monitor_shared.go:interfaceNetworks`):
/// IPv6 addresses are masked to at most `/64` so privacy address rotation within the same
/// subnet does not trigger spurious interface-change events.
pub fn interface_networks(addresses: &[IpPrefix]) -> Vec<IpPrefix> {
    let mut networks = Vec::with_capacity(addresses.len());
    for &address in addresses {
        let normalized = if address.is_ipv6() {
            IpPrefix::new(address.addr(), address.bits().min(64))
                .unwrap_or(address)
                .masked()
        } else {
            address
        };
        if !networks.contains(&normalized) {
            networks.push(normalized);
        }
    }
    networks
}

/// Cross-platform UDP `connect` + `getsockname` route probe to `8.8.8.8:53` / `1.1.1.1:53`
/// (with IPv6 fallback `[2606:4700:4700::1111]:53` / `[2001:4860:4860::8888]:53`), matching the
/// selected local address against `finder` while excluding loopback, `my_interfaces`, and
/// optionally `utun*` on Darwin.
pub(crate) fn find_default_interface_by_udp_connect(
    finder: &dyn InterfaceFinder,
    my_interfaces: &[String],
    exclude_darwin_utun: bool,
) -> Option<NetInterface> {
    let v4_targets = [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
    ];
    for target in v4_targets {
        if let Ok(sock) = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)) {
            if sock.connect(target).is_ok() {
                if let Ok(local) = sock.local_addr() {
                    let ip = local.ip();
                    if !ip.is_unspecified() && !ip.is_loopback() {
                        if let Some(iface) =
                            match_interface_by_ip(finder, ip, my_interfaces, exclude_darwin_utun)
                        {
                            return Some(iface);
                        }
                    }
                }
            }
        }
    }

    let v6_targets = [
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
            53,
        ),
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
            53,
        ),
    ];
    for target in v6_targets {
        if let Ok(sock) = UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)) {
            if sock.connect(target).is_ok() {
                if let Ok(local) = sock.local_addr() {
                    let ip = local.ip();
                    if !ip.is_unspecified() && !ip.is_loopback() {
                        if let Some(iface) =
                            match_interface_by_ip(finder, ip, my_interfaces, exclude_darwin_utun)
                        {
                            return Some(iface);
                        }
                    }
                }
            }
        }
    }

    None
}

fn match_interface_by_ip(
    finder: &dyn InterfaceFinder,
    ip: IpAddr,
    my_interfaces: &[String],
    exclude_darwin_utun: bool,
) -> Option<NetInterface> {
    let ifaces = finder.interfaces().ok()?;
    // First pass: exact interface host address match.
    for iface in &ifaces {
        if is_excluded_interface(iface, my_interfaces, exclude_darwin_utun) {
            continue;
        }
        if iface.addresses.iter().any(|p| p.addr() == ip) {
            return Some(iface.clone());
        }
    }
    // Second pass: subnet containment match.
    for iface in &ifaces {
        if is_excluded_interface(iface, my_interfaces, exclude_darwin_utun) {
            continue;
        }
        if iface.addresses.iter().any(|p| p.contains(ip)) {
            return Some(iface.clone());
        }
    }
    None
}
