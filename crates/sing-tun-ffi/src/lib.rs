//! C-ABI Foreign Function Interface (`include/sing_tun.h`) for `sing-tun`.

#![allow(unsafe_code, clippy::missing_safety_doc)]

use std::ffi::{c_char, CStr};
use std::ptr;
use std::sync::Arc;
use std::time::Duration;

use sing_tun::{
    cleanup_leftovers, gtcpip::checksum, new_stack, new_tun, MemoryTun, NATFiltering, NATMapping,
    Options, Stack, StackOptions, Tun, TunError,
};

const VERSION_CSTR: &[u8] = b"0.1.0\0";

pub const SING_TUN_OK: i32 = 0;
pub const SING_TUN_ERR_INVALID_ARG: i32 = -1;
pub const SING_TUN_ERR_IO: i32 = -2;
pub const SING_TUN_ERR_UNSUPPORTED: i32 = -3;
pub const SING_TUN_ERR_CLOSED: i32 = -4;
pub const SING_TUN_ERR_CONFLICT: i32 = -5;
pub const SING_TUN_ERR_OTHER: i32 = -99;

pub struct SingTunHandle {
    tun: Arc<dyn Tun>,
}

pub struct SingStackHandle {
    stack: Box<dyn Stack>,
}

#[repr(C)]
pub struct SingTunCConfig {
    pub name: *const c_char,
    pub inet4_prefix: *const c_char,
    pub inet6_prefix: *const c_char,
    pub mtu: u32,
    pub auto_route: bool,
    pub strict_route: bool,
    pub gso: bool,
    pub multi_queue: bool,
    pub file_descriptor: i32,
}

#[repr(C)]
pub struct SingStackCConfig {
    pub stack_name: *const c_char,
    pub tcp_congestion_control: *const c_char,
    pub udp_timeout_ms: u64,
    pub icmp_timeout_ms: u64,
    pub udp_mapping: u8,
    pub udp_filtering: u8,
    pub udp_nat_max: u32,
    pub include_all_networks: bool,
}

fn map_err(err: &TunError) -> i32 {
    match err {
        TunError::InvalidConfig(_)
        | TunError::UnknownStack(_)
        | TunError::UnknownCongestionControl(_)
        | TunError::IncludeAllNetworks => SING_TUN_ERR_INVALID_ARG,
        TunError::Io(_) => SING_TUN_ERR_IO,
        TunError::Unsupported(_) | TunError::GVisorUnsupported => SING_TUN_ERR_UNSUPPORTED,
        TunError::Closed => SING_TUN_ERR_CLOSED,
        TunError::AddressConflict { .. } => SING_TUN_ERR_CONFLICT,
        TunError::NoRoute | TunError::Other(_) => SING_TUN_ERR_OTHER,
    }
}

unsafe fn opt_cstr(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees NUL-terminated C string when non-null.
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .ok()
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

unsafe fn options_from_c(cfg: *const SingTunCConfig) -> Result<Options, i32> {
    let mut opts = Options::default();
    if cfg.is_null() {
        return Ok(opts);
    }
    // SAFETY: Non-null pointer validated by caller.
    let c = unsafe { &*cfg };
    if let Some(name) = unsafe { opt_cstr(c.name) } {
        opts.name = name;
    }
    if let Some(v4) = unsafe { opt_cstr(c.inet4_prefix) } {
        let parsed = v4.parse().map_err(|_| SING_TUN_ERR_INVALID_ARG)?;
        opts.inet4_address.push(parsed);
    }
    if let Some(v6) = unsafe { opt_cstr(c.inet6_prefix) } {
        let parsed = v6.parse().map_err(|_| SING_TUN_ERR_INVALID_ARG)?;
        opts.inet6_address.push(parsed);
    }
    if c.mtu > 0 {
        opts.mtu = c.mtu;
    }
    opts.auto_route = c.auto_route;
    opts.strict_route = c.strict_route;
    opts.gso = c.gso;
    opts.multi_queue = c.multi_queue;
    opts.file_descriptor = c.file_descriptor;
    Ok(opts)
}

#[no_mangle]
pub extern "C" fn sing_tun_version() -> *const c_char {
    VERSION_CSTR.as_ptr().cast::<c_char>()
}

#[no_mangle]
pub unsafe extern "C" fn sing_tun_checksum(data: *const u8, len: usize, initial: u16) -> u16 {
    if data.is_null() || len == 0 {
        return checksum::checksum(&[], initial);
    }
    // SAFETY: Caller passes valid buffer `[data..data + len]`.
    let slice = unsafe { std::slice::from_raw_parts(data, len) };
    checksum::checksum(slice, initial)
}

#[no_mangle]
pub unsafe extern "C" fn sing_tun_open_memory(mtu: u32, out_tun: *mut *mut SingTunHandle) -> i32 {
    if out_tun.is_null() {
        return SING_TUN_ERR_INVALID_ARG;
    }
    let mem = MemoryTun::with_mtu(if mtu == 0 { 1500 } else { mtu });
    let handle = Box::new(SingTunHandle { tun: Arc::new(mem) });
    // SAFETY: `out_tun` is non-null.
    unsafe {
        *out_tun = Box::into_raw(handle);
    }
    SING_TUN_OK
}

#[no_mangle]
pub unsafe extern "C" fn sing_tun_open_native(
    config: *const SingTunCConfig,
    out_tun: *mut *mut SingTunHandle,
) -> i32 {
    if out_tun.is_null() {
        return SING_TUN_ERR_INVALID_ARG;
    }
    let opts = match unsafe { options_from_c(config) } {
        Ok(o) => o,
        Err(rc) => return rc,
    };
    match new_tun(opts) {
        Ok(boxed_tun) => {
            let arc_tun: Arc<dyn Tun> = Arc::from(boxed_tun);
            let handle = Box::new(SingTunHandle { tun: arc_tun });
            // SAFETY: `out_tun` is non-null.
            unsafe {
                *out_tun = Box::into_raw(handle);
            }
            SING_TUN_OK
        }
        Err(e) => map_err(&e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn sing_tun_start(tun: *mut SingTunHandle) -> i32 {
    if tun.is_null() {
        return SING_TUN_ERR_INVALID_ARG;
    }
    // SAFETY: `tun` was allocated by `sing_tun_open_*`.
    let h = unsafe { &*tun };
    match h.tun.start() {
        Ok(()) => SING_TUN_OK,
        Err(e) => map_err(&e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn sing_tun_write_packet(
    tun: *mut SingTunHandle,
    packet: *const u8,
    len: usize,
) -> i32 {
    if tun.is_null() || (packet.is_null() && len > 0) {
        return SING_TUN_ERR_INVALID_ARG;
    }
    if len == 0 {
        return SING_TUN_OK;
    }
    // SAFETY: Validated non-null pointers.
    let h = unsafe { &*tun };
    let slice = unsafe { std::slice::from_raw_parts(packet, len) };
    if let Some(mem) = h.tun.as_any().downcast_ref::<MemoryTun>() {
        return match mem.write_packets(&[slice]) {
            Ok(_) => SING_TUN_OK,
            Err(e) => map_err(&e),
        };
    }
    SING_TUN_ERR_UNSUPPORTED
}

#[no_mangle]
pub unsafe extern "C" fn sing_tun_close(tun: *mut SingTunHandle) -> i32 {
    if tun.is_null() {
        return SING_TUN_ERR_INVALID_ARG;
    }
    // SAFETY: Valid handle pointer.
    let h = unsafe { &*tun };
    match h.tun.close() {
        Ok(()) => SING_TUN_OK,
        Err(e) => map_err(&e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn sing_tun_free(tun: *mut SingTunHandle) {
    if !tun.is_null() {
        // SAFETY: Allocated by `Box::into_raw` in `sing_tun_open_*`.
        unsafe {
            drop(Box::from_raw(tun));
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn sing_stack_new(
    tun: *mut SingTunHandle,
    tun_config: *const SingTunCConfig,
    stack_config: *const SingStackCConfig,
    out_stack: *mut *mut SingStackHandle,
) -> i32 {
    if tun.is_null() || out_stack.is_null() {
        return SING_TUN_ERR_INVALID_ARG;
    }
    let tun_opts = match unsafe { options_from_c(tun_config) } {
        Ok(o) => o,
        Err(rc) => return rc,
    };
    // SAFETY: `tun` is non-null.
    let tun_arc = Arc::clone(&unsafe { &*tun }.tun);
    let mut stack_opts = StackOptions::new(tun_arc, tun_opts);
    let mut stack_name = String::new();

    if !stack_config.is_null() {
        // SAFETY: `stack_config` is non-null.
        let sc = unsafe { &*stack_config };
        if let Some(sn) = unsafe { opt_cstr(sc.stack_name) } {
            stack_name = sn;
        }
        if let Some(cc) = unsafe { opt_cstr(sc.tcp_congestion_control) } {
            stack_opts.tcp_congestion_control = cc;
        }
        if sc.udp_timeout_ms > 0 {
            stack_opts.udp_timeout = Duration::from_millis(sc.udp_timeout_ms);
        }
        if sc.icmp_timeout_ms > 0 {
            stack_opts.icmp_timeout = Duration::from_millis(sc.icmp_timeout_ms);
        }
        stack_opts.udp_mapping = match sc.udp_mapping {
            1 => NATMapping::AddressDependent,
            2 => NATMapping::AddressAndPortDependent,
            _ => NATMapping::EndpointIndependent,
        };
        stack_opts.udp_filtering = match sc.udp_filtering {
            1 => NATFiltering::AddressDependent,
            2 => NATFiltering::AddressAndPortDependent,
            _ => NATFiltering::EndpointIndependent,
        };
        stack_opts.udp_nat_max = sc.udp_nat_max;
        stack_opts.include_all_networks = sc.include_all_networks;
    }

    match new_stack(&stack_name, stack_opts) {
        Ok(stack) => {
            let handle = Box::new(SingStackHandle { stack });
            // SAFETY: `out_stack` is non-null.
            unsafe {
                *out_stack = Box::into_raw(handle);
            }
            SING_TUN_OK
        }
        Err(e) => {
            // SAFETY: `out_stack` is non-null.
            unsafe {
                *out_stack = ptr::null_mut();
            }
            map_err(&e)
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn sing_stack_start(stack: *mut SingStackHandle) -> i32 {
    if stack.is_null() {
        return SING_TUN_ERR_INVALID_ARG;
    }
    // SAFETY: Valid handle pointer.
    match unsafe { &*stack }.stack.start() {
        Ok(()) => SING_TUN_OK,
        Err(e) => map_err(&e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn sing_stack_reset_network(stack: *mut SingStackHandle) {
    if !stack.is_null() {
        // SAFETY: Valid handle pointer.
        unsafe { &*stack }.stack.reset_network();
    }
}

#[no_mangle]
pub unsafe extern "C" fn sing_stack_close(stack: *mut SingStackHandle) -> i32 {
    if stack.is_null() {
        return SING_TUN_ERR_INVALID_ARG;
    }
    // SAFETY: Valid handle pointer.
    match unsafe { &*stack }.stack.close() {
        Ok(()) => SING_TUN_OK,
        Err(e) => map_err(&e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn sing_stack_free(stack: *mut SingStackHandle) {
    if !stack.is_null() {
        // SAFETY: Allocated by `Box::into_raw` in `sing_stack_new`.
        unsafe {
            drop(Box::from_raw(stack));
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn sing_tun_cleanup_leftovers(
    iproute2_rule_index: i32,
    fallback_rule_index: i32,
    auto_redirect_mark_mode: bool,
    tproxy_mark: u32,
    table_name: *const c_char,
) {
    let mut opts = Options::default();
    if iproute2_rule_index > 0 {
        opts.iproute2_rule_index = iproute2_rule_index;
    }
    if fallback_rule_index > 0 {
        opts.iproute2_auto_redirect_fallback_rule_index = fallback_rule_index;
    }
    opts.auto_redirect_mark_mode = auto_redirect_mark_mode;
    opts.auto_redirect_tproxy_mark = tproxy_mark;
    let tbl = unsafe { opt_cstr(table_name) }.unwrap_or_default();
    cleanup_leftovers(opts, &tbl);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn test_ffi_memory_tun_and_all_stacks_lifecycle() {
        unsafe {
            let ver = CStr::from_ptr(sing_tun_version()).to_str().unwrap();
            assert_eq!(ver, "0.1.0");

            let payload = b"sing-tun-ffi-checksum";
            let csum = sing_tun_checksum(payload.as_ptr(), payload.len(), 0);
            assert_eq!(csum, checksum::checksum(payload, 0));

            let v4 = CString::new("172.19.0.1/30").unwrap();
            let v6 = CString::new("fdfe:dcba:9876::1/126").unwrap();
            let tun_cfg = SingTunCConfig {
                name: ptr::null(),
                inet4_prefix: v4.as_ptr(),
                inet6_prefix: v6.as_ptr(),
                mtu: 1500,
                auto_route: true,
                strict_route: false,
                gso: false,
                multi_queue: false,
                file_descriptor: 0,
            };

            for mode in ["go", "gvisor", "system", "mixed"] {
                let mut tun_handle: *mut SingTunHandle = ptr::null_mut();
                assert_eq!(sing_tun_open_memory(1500, &mut tun_handle), SING_TUN_OK);
                assert!(!tun_handle.is_null());
                assert_eq!(sing_tun_start(tun_handle), SING_TUN_OK);

                let mode_c = CString::new(mode).unwrap();
                let cc_c = CString::new("bbr").unwrap();
                let sc = SingStackCConfig {
                    stack_name: mode_c.as_ptr(),
                    tcp_congestion_control: cc_c.as_ptr(),
                    udp_timeout_ms: 30_000,
                    icmp_timeout_ms: 10_000,
                    udp_mapping: 0,
                    udp_filtering: 0,
                    udp_nat_max: 512,
                    include_all_networks: false,
                };

                let mut stack_handle: *mut SingStackHandle = ptr::null_mut();
                assert_eq!(
                    sing_stack_new(tun_handle, &tun_cfg, &sc, &mut stack_handle),
                    SING_TUN_OK,
                    "failed creating stack {mode}"
                );
                assert_eq!(sing_stack_start(stack_handle), SING_TUN_OK);
                sing_stack_reset_network(stack_handle);
                assert_eq!(sing_stack_close(stack_handle), SING_TUN_OK);
                sing_stack_free(stack_handle);

                assert_eq!(sing_tun_close(tun_handle), SING_TUN_OK);
                sing_tun_free(tun_handle);
            }
        }
    }
}
