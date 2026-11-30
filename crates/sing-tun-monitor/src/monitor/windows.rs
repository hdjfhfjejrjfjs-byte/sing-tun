//! Windows IP Helper (`iphlpapi.dll`) route & interface change notifications (`monitor_windows.go`).

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::net::IpAddr;
use std::ptr;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use sing_tun_core::{
    CallbackToken, InterfaceFinder, Logger, NetInterface, NetworkUpdateCallback,
    NetworkUpdateMonitor, Result, TunError,
};

use crate::wakeup::BurstCoalescer;

use super::{find_default_interface_by_udp_connect, CallbackRegistry};

const AF_UNSPEC: u16 = 0;
const NO_ERROR: u32 = 0;

type MibChangeCallback = unsafe extern "system" fn(
    caller_context: *const c_void,
    row: *const c_void,
    notification_type: i32,
);

#[link(name = "iphlpapi")]
extern "system" {
    fn NotifyIpInterfaceChange(
        family: u16,
        callback: MibChangeCallback,
        caller_context: *const c_void,
        initial_notification: u8,
        notification_handle: *mut *mut c_void,
    ) -> u32;

    fn NotifyRouteChange2(
        family: u16,
        callback: MibChangeCallback,
        caller_context: *const c_void,
        initial_notification: u8,
        notification_handle: *mut *mut c_void,
    ) -> u32;

    fn CancelMibChangeNotify2(notification_handle: *mut c_void) -> u32;
}

unsafe extern "system" fn on_mib_changed(
    caller_context: *const c_void,
    _row: *const c_void,
    _notification_type: i32,
) {
    if !caller_context.is_null() {
        // SAFETY: `caller_context` points to an `Arc<BurstCoalescer>` kept alive until after
        // `CancelMibChangeNotify2` completes in `close()`.
        let coalescer = unsafe { &*(caller_context as *const BurstCoalescer) };
        coalescer.notify();
    }
}

struct ActiveWindowsMonitor {
    route_handle: usize,
    iface_handle: usize,
    coalescer: Arc<BurstCoalescer>,
}

/// Windows `NotifyRouteChange2` + `NotifyIpInterfaceChange` implementation of [`NetworkUpdateMonitor`].
pub(super) struct PlatformNetworkUpdateMonitor {
    callbacks: Arc<CallbackRegistry<NetworkUpdateCallback>>,
    logger: Arc<dyn Logger>,
    state: Mutex<Option<ActiveWindowsMonitor>>,
}

impl PlatformNetworkUpdateMonitor {
    pub(super) fn new(logger: Arc<dyn Logger>) -> Result<Self> {
        Ok(Self {
            callbacks: Arc::new(CallbackRegistry::new()),
            logger,
            state: Mutex::new(None),
        })
    }
}

impl Drop for PlatformNetworkUpdateMonitor {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

impl NetworkUpdateMonitor for PlatformNetworkUpdateMonitor {
    fn start(&self) -> Result<()> {
        let mut guard = self.state.lock();
        if guard.is_some() {
            return Ok(());
        }

        let callbacks = Arc::clone(&self.callbacks);
        let coalescer = Arc::new(BurstCoalescer::new(Duration::from_millis(250), move || {
            for cb in callbacks.snapshot() {
                cb();
            }
        }));
        let ctx_ptr = Arc::as_ptr(&coalescer) as *const c_void;

        let mut route_handle: *mut c_void = ptr::null_mut();
        // SAFETY: registering callback with valid context pointer kept alive until CancelMibChangeNotify2.
        let rc_route =
            unsafe { NotifyRouteChange2(AF_UNSPEC, on_mib_changed, ctx_ptr, 0, &mut route_handle) };
        if rc_route != NO_ERROR {
            coalescer.close();
            let err = std::io::Error::from_raw_os_error(rc_route as i32);
            self.logger
                .error(&format!("NotifyRouteChange2 failed: {err}"));
            return Err(err.into());
        }

        let mut iface_handle: *mut c_void = ptr::null_mut();
        // SAFETY: registering callback with valid context pointer kept alive until CancelMibChangeNotify2.
        let rc_iface = unsafe {
            NotifyIpInterfaceChange(AF_UNSPEC, on_mib_changed, ctx_ptr, 0, &mut iface_handle)
        };
        if rc_iface != NO_ERROR {
            if !route_handle.is_null() {
                unsafe {
                    CancelMibChangeNotify2(route_handle);
                }
            }
            coalescer.close();
            let err = std::io::Error::from_raw_os_error(rc_iface as i32);
            self.logger
                .error(&format!("NotifyIpInterfaceChange failed: {err}"));
            return Err(err.into());
        }

        *guard = Some(ActiveWindowsMonitor {
            route_handle: route_handle as usize,
            iface_handle: iface_handle as usize,
            coalescer,
        });
        Ok(())
    }

    fn close(&self) -> Result<()> {
        if let Some(active) = self.state.lock().take() {
            if active.route_handle != 0 {
                // SAFETY: valid notification handle; blocks until any in-flight callback finishes.
                unsafe {
                    CancelMibChangeNotify2(active.route_handle as *mut c_void);
                }
            }
            if active.iface_handle != 0 {
                // SAFETY: valid notification handle; blocks until any in-flight callback finishes.
                unsafe {
                    CancelMibChangeNotify2(active.iface_handle as *mut c_void);
                }
            }
            active.coalescer.close();
        }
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
