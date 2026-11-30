//! Pure-Rust network interface & route monitoring, Android package UID tracking,
//! and system DNS configuration discovery for `sing-tun`.

pub mod dnsinfo;
pub mod monitor;
pub mod packages;
pub(crate) mod wakeup;

pub use dnsinfo::{
    Configuration as DnsConfiguration, Resolver as DnsResolver, Watcher as DnsWatcher,
};
pub use monitor::{
    default_interface_changed, interface_networks, is_excluded_interface,
    new_default_interface_monitor, new_network_update_monitor,
};
pub use packages::{
    new_package_manager, new_package_manager_with_paths, AndroidPackageManager, PackageManager,
    PackageManagerCallback, PackageManagerOptions, PackageTable,
};
pub use sing_tun_core::{
    CallbackToken, DefaultInterfaceMonitor, DefaultInterfaceMonitorOptions,
    DefaultInterfaceUpdateCallback, NetworkUpdateCallback, NetworkUpdateMonitor,
    FLAG_ANDROID_VPN_UPDATE,
};
