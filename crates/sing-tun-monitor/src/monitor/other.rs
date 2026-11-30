//! Clean no-op fallback monitor for platforms outside macOS/iOS, Linux/Android, and Windows.

use std::net::IpAddr;
use std::sync::Arc;

use sing_tun_core::{
    CallbackToken, InterfaceFinder, Logger, NetInterface, NetworkUpdateCallback,
    NetworkUpdateMonitor, Result, TunError,
};

use super::{find_default_interface_by_udp_connect, CallbackRegistry};

pub(super) struct PlatformNetworkUpdateMonitor {
    callbacks: CallbackRegistry<NetworkUpdateCallback>,
}

impl PlatformNetworkUpdateMonitor {
    pub(super) fn new(_logger: Arc<dyn Logger>) -> Result<Self> {
        Ok(Self {
            callbacks: CallbackRegistry::new(),
        })
    }
}

impl NetworkUpdateMonitor for PlatformNetworkUpdateMonitor {
    fn start(&self) -> Result<()> {
        Ok(())
    }

    fn close(&self) -> Result<()> {
        Ok(())
    }

    fn register_callback(&self, callback: NetworkUpdateCallback) -> CallbackToken {
        self.callbacks.register(callback)
    }

    fn unregister_callback(&self, token: CallbackToken) {
        self.callbacks.unregister(token);
    }
}

pub(super) fn check_default_interface(
    finder: &dyn InterfaceFinder,
    my_interfaces: &[String],
    _under_network_extension: bool,
    _override_android_vpn: bool,
) -> Result<(NetInterface, Vec<IpAddr>, Option<bool>)> {
    let Some(default_iface) = find_default_interface_by_udp_connect(finder, my_interfaces, false)
    else {
        return Err(TunError::NoRoute);
    };
    let updated = finder
        .by_index(default_iface.index)
        .unwrap_or(default_iface);
    Ok((updated, Vec::new(), None))
}
