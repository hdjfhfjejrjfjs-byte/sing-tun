//! Native Windows Wintun adapter, `iphlpapi` IP/route/DNS configuration, and WFP strict-route
//! firewall (`tun_windows.go`, `tun_interface_windows.go`, `h_address_conflict_windows.go`,
//! `internal/wintun`, `internal/winipcfg`, `internal/winfw`).

use std::any::Any;
use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use parking_lot::{Condvar, Mutex};
use sing_tun_core::{
    CallbackToken, IpPrefix, Options, Result, TargetOs, Tun, TunError, WinTun, DNS_MODE_DISABLED,
    DNS_MODE_HIJACK,
};

use super::conflict::{apply_addresses_resolving_conflicts, AddressHolder};
use super::guid::{generate_guid_by_device_name, md5_digest, Guid};
use super::sys::*;
use crate::rules::build_auto_route_ranges_for_os;

/// Embedded official `wintun.dll` for `x86_64` Windows.
#[cfg(target_arch = "x86_64")]
pub const WINTUN_DLL_BYTES: &[u8] = include_bytes!("../../assets/wintun/amd64/wintun.dll");

/// Embedded official `wintun.dll` for `aarch64` Windows.
#[cfg(target_arch = "aarch64")]
pub const WINTUN_DLL_BYTES: &[u8] = include_bytes!("../../assets/wintun/arm64/wintun.dll");

/// Embedded official `wintun.dll` for `arm` Windows.
#[cfg(target_arch = "arm")]
pub const WINTUN_DLL_BYTES: &[u8] = include_bytes!("../../assets/wintun/arm/wintun.dll");

/// Embedded official `wintun.dll` for `x86` Windows.
#[cfg(target_arch = "x86")]
pub const WINTUN_DLL_BYTES: &[u8] = include_bytes!("../../assets/wintun/x86/wintun.dll");

pub const TUNNEL_TYPE: &str = "sing-tun";
const WINTUN_RING_CAPACITY: u32 = 0x80_0000; // 8 MiB (`tun_windows.go:74`)

const RATE_MEASUREMENT_GRANULARITY_NS: u64 = 500_000_000; // 500ms
const SPINLOOP_RATE_THRESHOLD: u64 = 800_000_000 / 8; // 800 Mbps
const SPINLOOP_DURATION_NS: u64 = 12_500; // 1ms / 80

type WintunAdapterHandle = isize;
type WintunSessionHandle = isize;

struct WintunApi {
    create_adapter:
        unsafe extern "system" fn(*const u16, *const u16, *const Guid) -> WintunAdapterHandle,
    open_adapter: unsafe extern "system" fn(*const u16) -> WintunAdapterHandle,
    close_adapter: unsafe extern "system" fn(WintunAdapterHandle),
    get_adapter_luid: unsafe extern "system" fn(WintunAdapterHandle, *mut NET_LUID),
    start_session: unsafe extern "system" fn(WintunAdapterHandle, u32) -> WintunSessionHandle,
    end_session: unsafe extern "system" fn(WintunSessionHandle),
    get_read_wait_event: unsafe extern "system" fn(WintunSessionHandle) -> HANDLE,
    receive_packet: unsafe extern "system" fn(WintunSessionHandle, *mut u32) -> *mut u8,
    release_receive_packet: unsafe extern "system" fn(WintunSessionHandle, *const u8),
    allocate_send_packet: unsafe extern "system" fn(WintunSessionHandle, u32) -> *mut u8,
    send_packet: unsafe extern "system" fn(WintunSessionHandle, *const u8),
}

static WINTUN_API: OnceLock<std::result::Result<WintunApi, String>> = OnceLock::new();

fn to_utf16_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn from_utf16_ptr(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: caller passes valid NUL-terminated UTF-16 pointer.
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: bounded by NUL terminator found above.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(slice)
}

fn load_wintun_api() -> Result<&'static WintunApi> {
    let init = WINTUN_API.get_or_init(|| {
        let bare = to_utf16_nul("wintun.dll");
        // SAFETY: try loading pre-installed wintun.dll from application or System32 directory first.
        let mut hmod: HMODULE = unsafe {
            LoadLibraryExW(
                bare.as_ptr(),
                0,
                LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if hmod == 0 {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_SHARE_READ: u32 = 0x0000_0001;

            let digest = md5_digest(WINTUN_DLL_BYTES);
            let mut hex = String::with_capacity(32);
            for b in digest {
                use std::fmt::Write as _;
                let _ = write!(&mut hex, "{b:02x}");
            }

            let file_name = format!("sing-tun-wintun-{}-{hex}.dll", std::env::consts::ARCH);
            let target_dir = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.to_path_buf()))
                .filter(|d| {
                    fs::OpenOptions::new()
                        .create(true)
                        .write(true)
                        .truncate(true)
                        .open(d.join(".wintun_probe"))
                        .map(|f| {
                            drop(f);
                            let _ = fs::remove_file(d.join(".wintun_probe"));
                            true
                        })
                        .unwrap_or(false)
                })
                .or_else(|| {
                    let pd = std::env::var_os("ProgramData")
                        .map(std::path::PathBuf::from)
                        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\ProgramData"))
                        .join("Hiddify")
                        .join("wintun");
                    fs::create_dir_all(&pd).ok().map(|()| pd)
                })
                .unwrap_or_else(std::env::temp_dir);

            let dll_path = target_dir.join(&file_name);
            let needs_write = match fs::read(&dll_path) {
                Ok(existing) => existing.as_slice() != WINTUN_DLL_BYTES,
                Err(_) => true,
            };
            if needs_write {
                let stage_path = target_dir.join(format!("{file_name}.{}.tmp", std::process::id()));
                fs::write(&stage_path, WINTUN_DLL_BYTES).map_err(|e| {
                    format!("extract embedded wintun.dll to {}: {e}", stage_path.display())
                })?;
                if fs::rename(&stage_path, &dll_path).is_err() {
                    let _ = fs::remove_file(&stage_path);
                    fs::write(&dll_path, WINTUN_DLL_BYTES).map_err(|e| {
                        format!("write embedded wintun.dll to {}: {e}", dll_path.display())
                    })?;
                }
            }

            // Hold an exclusive-write-deny handle (`FILE_SHARE_READ` only) while verifying bytes
            // and calling `LoadLibraryExW`, eliminating any `%TEMP%` TOCTOU swap window.
            let mut locked_file = fs::OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ)
                .open(&dll_path)
                .map_err(|e| format!("lock wintun.dll at {}: {e}", dll_path.display()))?;
            let mut verified = Vec::with_capacity(WINTUN_DLL_BYTES.len());
            locked_file
                .read_to_end(&mut verified)
                .map_err(|e| format!("verify wintun.dll at {}: {e}", dll_path.display()))?;
            if verified.as_slice() != WINTUN_DLL_BYTES {
                return Err(format!(
                    "integrity mismatch in extracted wintun.dll at {}",
                    dll_path.display()
                ));
            }

            let wide_path = to_utf16_nul(&dll_path.to_string_lossy());
            // SAFETY: loading byte-verified official signed `wintun.dll` while holding read-share lock.
            hmod = unsafe { LoadLibraryExW(wide_path.as_ptr(), 0, LOAD_WITH_ALTERED_SEARCH_PATH) };
            drop(locked_file);
            if hmod == 0 {
                // SAFETY: `GetLastError` immediately after `LoadLibraryExW`.
                let code = unsafe { GetLastError() };
                return Err(format!(
                    "LoadLibraryExW(wintun.dll) failed with error {code}"
                ));
            }
        }

        macro_rules! sym {
            ($name:literal) => {{
                // SAFETY: resolving exported C symbol from loaded `wintun.dll`.
                let p = unsafe { GetProcAddress(hmod, concat!($name, "\0").as_ptr()) };
                if p.is_null() {
                    return Err(format!("missing symbol {} in wintun.dll", $name));
                }
                // SAFETY: function signature matches official Wintun C header `wintun.h`.
                unsafe { mem::transmute(p) }
            }};
        }

        Ok(WintunApi {
            create_adapter: sym!("WintunCreateAdapter"),
            open_adapter: sym!("WintunOpenAdapter"),
            close_adapter: sym!("WintunCloseAdapter"),
            get_adapter_luid: sym!("WintunGetAdapterLUID"),
            start_session: sym!("WintunStartSession"),
            end_session: sym!("WintunEndSession"),
            get_read_wait_event: sym!("WintunGetReadWaitEvent"),
            receive_packet: sym!("WintunReceivePacket"),
            release_receive_packet: sym!("WintunReleaseReceivePacket"),
            allocate_send_packet: sym!("WintunAllocateSendPacket"),
            send_packet: sym!("WintunSendPacket"),
        })
    });

    match init {
        Ok(api) => Ok(api),
        Err(msg) => Err(TunError::other(msg.clone())),
    }
}

struct RateJuggler {
    epoch: Instant,
    current: AtomicU64,
    next_byte_count: AtomicU64,
    next_start_ns: AtomicU64,
    changing: AtomicI32,
}

impl RateJuggler {
    fn new() -> Self {
        Self {
            epoch: Instant::now(),
            current: AtomicU64::new(0),
            next_byte_count: AtomicU64::new(0),
            next_start_ns: AtomicU64::new(0),
            changing: AtomicI32::new(0),
        }
    }

    fn now_ns(&self) -> u64 {
        self.epoch.elapsed().as_nanos() as u64
    }

    fn update(&self, packet_len: u64) {
        let now = self.now_ns();
        let total = self
            .next_byte_count
            .fetch_add(packet_len, Ordering::Relaxed)
            + packet_len;
        let period = now.saturating_sub(self.next_start_ns.load(Ordering::Relaxed));
        if period >= RATE_MEASUREMENT_GRANULARITY_NS
            && self
                .changing
                .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
        {
            self.next_start_ns.store(now, Ordering::Release);
            let bps = total.saturating_mul(1_000_000_000) / period.max(1);
            self.current.store(bps, Ordering::Release);
            self.next_byte_count.store(0, Ordering::Release);
            self.changing.store(0, Ordering::Release);
        }
    }

    fn should_spin(&self, start_ns: u64) -> bool {
        self.current.load(Ordering::Relaxed) >= SPINLOOP_RATE_THRESHOLD
            && start_ns.saturating_sub(self.next_start_ns.load(Ordering::Relaxed))
                <= RATE_MEASUREMENT_GRANULARITY_NS * 2
    }
}

struct RunningTracker {
    active: AtomicUsize,
    lock: Mutex<()>,
    cond: Condvar,
}

impl RunningTracker {
    fn new() -> Self {
        Self {
            active: AtomicUsize::new(0),
            lock: Mutex::new(()),
            cond: Condvar::new(),
        }
    }

    fn enter(&self) {
        self.active.fetch_add(1, Ordering::AcqRel);
    }

    fn leave(&self) {
        if self.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            let _g = self.lock.lock();
            self.cond.notify_all();
        }
    }

    fn wait_zero(&self) {
        let mut g = self.lock.lock();
        while self.active.load(Ordering::Acquire) > 0 {
            self.cond.wait(&mut g);
        }
    }
}

struct RunningGuard<'a>(&'a RunningTracker);
impl Drop for RunningGuard<'_> {
    fn drop(&mut self) {
        self.0.leave();
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct InterfaceFamily {
    luid: NET_LUID,
    family: u16,
}

struct WinTunControlState {
    options: Options,
    fwpm_session: HANDLE,
    interface_notify_handle: HANDLE,
    default_iface_token: Option<CallbackToken>,
    route_families: Vec<u16>,
    forwarding_warned: Vec<InterfaceFamily>,
    weak_host_send_disabled: HashMap<InterfaceFamily, String>,
}

/// Shared state kept alive across zero-copy `WinTun::read_packet` release closures and
/// `NotifyIpInterfaceChange` callbacks.
struct NativeWindowsShared {
    api: &'static WintunApi,
    adapter: WintunAdapterHandle,
    session: WintunSessionHandle,
    luid: NET_LUID,
    read_wait: HANDLE,
    close_event: HANDLE,
    closing: AtomicBool,
    ipv6_unavailable: AtomicBool,
    mtu: AtomicUsize,
    rate: RateJuggler,
    running: RunningTracker,
    ctrl: Mutex<WinTunControlState>,
}

/// Native Windows TUN device backed by `wintun.dll`, `iphlpapi.dll`, and WFP (`tun_windows.go`).
pub struct NativeWindowsTun {
    shared: Arc<NativeWindowsShared>,
    notify_ctx_ptr: Mutex<usize>,
}

impl std::fmt::Debug for NativeWindowsTun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeWindowsTun")
            .field("luid", &self.shared.luid)
            .field("mtu", &self.shared.mtu.load(Ordering::Relaxed))
            .field(
                "ipv6_unavailable",
                &self.shared.ipv6_unavailable.load(Ordering::Relaxed),
            )
            .field("closing", &self.shared.closing.load(Ordering::Relaxed))
            .finish()
    }
}

impl NativeWindowsTun {
    /// Creates and configures a native Windows Wintun adapter (`tun_windows.go:New`).
    pub fn new(mut options: Options) -> Result<Self> {
        if options.file_descriptor != 0 {
            return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
        }
        let api = load_wintun_api()?;
        let name_w = to_utf16_nul(&options.name);
        let type_w = to_utf16_nul(TUNNEL_TYPE);
        let guid = generate_guid_by_device_name(&options.name);

        // SAFETY: `WintunCreateAdapter` with valid UTF-16 strings and deterministic GUID.
        let mut adapter = unsafe { (api.create_adapter)(name_w.as_ptr(), type_w.as_ptr(), &guid) };
        if adapter == 0 {
            // SAFETY: `GetLastError` after `WintunCreateAdapter`.
            let create_code = unsafe { GetLastError() };
            if create_code != ERROR_ALREADY_EXISTS && create_code != ERROR_OBJECT_ALREADY_EXISTS {
                return Err(io::Error::from_raw_os_error(create_code as i32).into());
            }
            // SAFETY: fallback `WintunOpenAdapter` when adapter already exists.
            adapter = unsafe { (api.open_adapter)(name_w.as_ptr()) };
            if adapter == 0 {
                let open_code = unsafe { GetLastError() };
                return Err(io::Error::from_raw_os_error(open_code as i32).into());
            }
        }

        // SAFETY: `WintunStartSession` on valid adapter handle.
        let session = unsafe { (api.start_session)(adapter, WINTUN_RING_CAPACITY) };
        if session == 0 {
            let code = unsafe { GetLastError() };
            unsafe {
                (api.close_adapter)(adapter);
            }
            return Err(io::Error::from_raw_os_error(code as i32).into());
        }

        let mut luid: NET_LUID = 0;
        // SAFETY: `WintunGetAdapterLUID` writes 64-bit `NET_LUID`.
        unsafe {
            (api.get_adapter_luid)(adapter, &mut luid);
        }
        // SAFETY: `WintunGetReadWaitEvent` returns session event handle owned by Wintun.
        let read_wait = unsafe { (api.get_read_wait_event)(session) };
        // SAFETY: manual-reset close wakeup event.
        let close_event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if close_event == 0 {
            let code = unsafe { GetLastError() };
            unsafe {
                (api.end_session)(session);
                (api.close_adapter)(adapter);
            }
            return Err(io::Error::from_raw_os_error(code as i32).into());
        }

        let mtu = if options.mtu == 0 {
            1500usize
        } else {
            options.mtu as usize
        };

        let mut ipv6_unavailable = false;
        if let Err(err) = configure_adapter(luid, &mut options, &mut ipv6_unavailable) {
            unsafe {
                CloseHandle(close_event);
                (api.end_session)(session);
                (api.close_adapter)(adapter);
            }
            return Err(err);
        }

        let shared = Arc::new(NativeWindowsShared {
            api,
            adapter,
            session,
            luid,
            read_wait,
            close_event,
            closing: AtomicBool::new(false),
            ipv6_unavailable: AtomicBool::new(ipv6_unavailable),
            mtu: AtomicUsize::new(mtu),
            rate: RateJuggler::new(),
            running: RunningTracker::new(),
            ctrl: Mutex::new(WinTunControlState {
                options,
                fwpm_session: 0,
                interface_notify_handle: 0,
                default_iface_token: None,
                route_families: Vec::new(),
                forwarding_warned: Vec::new(),
                weak_host_send_disabled: HashMap::new(),
            }),
        });

        Ok(Self {
            shared,
            notify_ctx_ptr: Mutex::new(0),
        })
    }

    #[inline]
    pub fn luid(&self) -> u64 {
        self.shared.luid
    }

    #[inline]
    pub fn mtu(&self) -> usize {
        self.shared.mtu.load(Ordering::Acquire)
    }

    pub fn force_mtu(&self, mtu: usize) {
        if mtu > 0 {
            self.shared.mtu.store(mtu, Ordering::Release);
            self.shared.ctrl.lock().options.mtu = mtu as u32;
        }
    }

    fn wait_readable_or_closed(&self) -> bool {
        let handles = [self.shared.read_wait, self.shared.close_event];
        // SAFETY: waiting on Wintun read event and manual-reset close event.
        let rc = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
        rc == WAIT_OBJECT_0 && !self.shared.closing.load(Ordering::Acquire)
    }

    fn read_into(&self, dst: &mut [u8]) -> io::Result<usize> {
        self.shared.running.enter();
        let _guard = RunningGuard(&self.shared.running);

        loop {
            if self.shared.closing.load(Ordering::Acquire) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
            }
            let start = self.shared.rate.now_ns();
            let should_spin = self.shared.rate.should_spin(start);

            loop {
                if self.shared.closing.load(Ordering::Acquire) {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
                }
                let mut pkt_size: u32 = 0;
                // SAFETY: `WintunReceivePacket` returns ring packet pointer + size or NULL.
                let ptr =
                    unsafe { (self.shared.api.receive_packet)(self.shared.session, &mut pkt_size) };
                if !ptr.is_null() {
                    let len = (pkt_size as usize).min(dst.len());
                    // SAFETY: `ptr` points to `pkt_size` bytes in Wintun ring until released.
                    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
                    dst[..len].copy_from_slice(slice);
                    // SAFETY: releasing received packet back to Wintun ring.
                    unsafe {
                        (self.shared.api.release_receive_packet)(self.shared.session, ptr);
                    }
                    self.shared.rate.update(len as u64);
                    return Ok(len);
                }

                let code = unsafe { GetLastError() };
                match code {
                    ERROR_NO_MORE_ITEMS => {
                        if !should_spin
                            || self.shared.rate.now_ns().saturating_sub(start)
                                >= SPINLOOP_DURATION_NS
                        {
                            if !self.wait_readable_or_closed() {
                                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
                            }
                            break;
                        }
                        std::hint::spin_loop();
                    }
                    ERROR_HANDLE_EOF => {
                        return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
                    }
                    ERROR_INVALID_DATA => {
                        return Err(io::Error::other("send ring corrupt"));
                    }
                    other => {
                        return Err(io::Error::from_raw_os_error(other as i32));
                    }
                }
            }
        }
    }

    fn write_packet_bytes(&self, src: &[u8]) -> io::Result<usize> {
        self.shared.running.enter();
        let _guard = RunningGuard(&self.shared.running);

        if self.shared.closing.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
        }
        self.shared.rate.update(src.len() as u64);
        // SAFETY: `WintunAllocateSendPacket` allocates `src.len()` bytes in Wintun TX ring.
        let dst = unsafe {
            (self.shared.api.allocate_send_packet)(self.shared.session, src.len() as u32)
        };
        if !dst.is_null() {
            // SAFETY: copying `src.len()` bytes into newly allocated Wintun TX packet.
            unsafe {
                ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len());
                (self.shared.api.send_packet)(self.shared.session, dst);
            }
            return Ok(src.len());
        }

        let code = unsafe { GetLastError() };
        match code {
            ERROR_HANDLE_EOF => Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed")),
            // Drop gracefully when ring is full (`tun_windows.go:602`).
            ERROR_BUFFER_OVERFLOW => Ok(0),
            other => Err(io::Error::from_raw_os_error(other as i32)),
        }
    }
}

impl Read for NativeWindowsTun {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_into(buf)
    }
}

impl Write for NativeWindowsTun {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_packet_bytes(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Tun for NativeWindowsTun {
    fn name(&self) -> Result<String> {
        Ok(self.shared.ctrl.lock().options.name.clone())
    }

    fn start(&self) -> Result<()> {
        let opts = self.shared.ctrl.lock().options.clone();
        if opts.exp_external_configuration || !opts.auto_route {
            return Ok(());
        }
        if let Some(monitor) = &opts.interface_monitor {
            monitor.register_my_interface(&opts.name);
        }

        let route_ranges = build_auto_route_ranges_for_os(&opts, TargetOs::Windows, false)?;
        let mut route_families = Vec::new();
        if route_ranges.iter().any(IpPrefix::is_ipv4) {
            route_families.push(AF_INET_WIN);
        }
        if route_ranges.iter().any(IpPrefix::is_ipv6) {
            route_families.push(AF_INET6_WIN);
        }
        {
            let mut ctrl = self.shared.ctrl.lock();
            ctrl.route_families = route_families;
            ctrl.weak_host_send_disabled.clear();
        }

        // Register `NotifyIpInterfaceChange` listener (`tun_windows.go:213`).
        let weak_shared = Arc::downgrade(&self.shared);
        let boxed_ctx = Box::new(weak_shared);
        let ctx_raw = Box::into_raw(boxed_ctx);
        let mut notify_handle: HANDLE = 0;
        // SAFETY: registering Win32 MIB interface change callback with heap-pinned `Weak`.
        let notify_rc = unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC_WIN,
                Some(on_ip_interface_change),
                ctx_raw.cast(),
                0,
                &mut notify_handle,
            )
        };
        if notify_rc != NO_ERROR {
            // SAFETY: reclaim `ctx_raw` since registration failed.
            unsafe {
                drop(Box::from_raw(ctx_raw));
            }
            return Err(io::Error::from_raw_os_error(notify_rc as i32).into());
        }
        *self.notify_ctx_ptr.lock() = ctx_raw as usize;

        let default_tok = opts.interface_monitor.as_ref().map(|monitor| {
            let weak_for_mon = Arc::downgrade(&self.shared);
            monitor.register_callback(Arc::new(move |_iface, _flags| {
                if let Some(sh) = weak_for_mon.upgrade() {
                    enforce_interface_options(&sh);
                }
            }))
        });
        {
            let mut ctrl = self.shared.ctrl.lock();
            ctrl.interface_notify_handle = notify_handle;
            ctrl.default_iface_token = default_tok;
        }

        enforce_interface_options(&self.shared);

        let gw4 = opts.inet4_gateway_addr_for_os(TargetOs::Windows);
        let gw6 = opts.inet6_gateway_addr_for_os(TargetOs::Windows);
        add_route_list(self.shared.luid, &route_ranges, gw4, gw6, 0)?;

        // SAFETY: flushing Windows DNS resolver cache.
        unsafe {
            let _ = DnsFlushResolverCache();
        }

        if opts.strict_route {
            let engine = setup_strict_route_wfp(self.shared.luid, &opts)?;
            self.shared.ctrl.lock().fwpm_session = engine;
        }
        Ok(())
    }

    fn close(&self) -> Result<()> {
        if self.shared.closing.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        // SAFETY: signal both close event and Wintun read event, then wait for in-flight I/O.
        unsafe {
            SetEvent(self.shared.close_event);
            SetEvent(self.shared.read_wait);
        }
        self.shared.running.wait_zero();

        let (notify_handle, default_tok, monitor_opt, fwpm, auto_route) = {
            let mut ctrl = self.shared.ctrl.lock();
            let nh = mem::replace(&mut ctrl.interface_notify_handle, 0);
            let dt = ctrl.default_iface_token.take();
            let mon = ctrl.options.interface_monitor.clone();
            let fw = mem::replace(&mut ctrl.fwpm_session, 0);
            (nh, dt, mon, fw, ctrl.options.auto_route)
        };

        if notify_handle != 0 {
            // SAFETY: `CancelMibChangeNotify2` blocks until no callback is executing.
            unsafe {
                let _ = CancelMibChangeNotify2(notify_handle);
            }
        }
        let ctx_addr = mem::replace(&mut *self.notify_ctx_ptr.lock(), 0);
        if ctx_addr != 0 {
            // SAFETY: `CancelMibChangeNotify2` has completed, safe to free context box.
            unsafe {
                drop(Box::from_raw(
                    ctx_addr as *mut std::sync::Weak<NativeWindowsShared>,
                ));
            }
        }

        if let (Some(tok), Some(mon)) = (default_tok, monitor_opt) {
            mon.unregister_callback(tok);
        }

        restore_weak_host_send(&self.shared);

        if fwpm != 0 {
            // SAFETY: closing dynamic WFP session automatically removes all session filters/sublayers.
            unsafe {
                let _ = FwpmEngineClose0(fwpm);
            }
        }

        // SAFETY: ending Wintun session and closing adapter + close event.
        unsafe {
            (self.shared.api.end_session)(self.shared.session);
            (self.shared.api.close_adapter)(self.shared.adapter);
            CloseHandle(self.shared.close_event);
            if auto_route {
                let _ = DnsFlushResolverCache();
            }
        }
        Ok(())
    }

    fn update_route_options(&self, tun_options: &Options) -> Result<()> {
        let mut updated = tun_options.clone();
        if self.shared.ipv6_unavailable.load(Ordering::Acquire) {
            updated.inet6_address.clear();
        }
        self.shared.ctrl.lock().options = updated.clone();
        if updated.exp_external_configuration || !updated.auto_route {
            return Ok(());
        }
        let gw4 = updated.inet4_gateway_addr_for_os(TargetOs::Windows);
        let gw6 = updated.inet6_gateway_addr_for_os(TargetOs::Windows);
        let route_ranges = build_auto_route_ranges_for_os(&updated, TargetOs::Windows, false)?;
        flush_routes_for_luid(self.shared.luid, AF_UNSPEC_WIN)?;
        add_route_list(self.shared.luid, &route_ranges, gw4, gw6, 0)?;
        // SAFETY: flushing DNS resolver cache.
        unsafe {
            let _ = DnsFlushResolverCache();
        }
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn ipv6_unavailable(&self) -> bool {
        self.shared.ipv6_unavailable.load(Ordering::Acquire)
    }
}

impl WinTun for NativeWindowsTun {
    fn read_packet(&self) -> Result<(Vec<u8>, Box<dyn FnOnce() + Send>)> {
        self.shared.running.enter();
        loop {
            if self.shared.closing.load(Ordering::Acquire) {
                self.shared.running.leave();
                return Err(TunError::Closed);
            }
            let start = self.shared.rate.now_ns();
            let should_spin = self.shared.rate.should_spin(start);

            loop {
                if self.shared.closing.load(Ordering::Acquire) {
                    self.shared.running.leave();
                    return Err(TunError::Closed);
                }
                let mut pkt_size: u32 = 0;
                // SAFETY: `WintunReceivePacket` returns ring packet pointer + size or NULL.
                let ptr =
                    unsafe { (self.shared.api.receive_packet)(self.shared.session, &mut pkt_size) };
                if !ptr.is_null() {
                    let size = pkt_size as usize;
                    // SAFETY: `ptr` valid for `size` bytes until `WintunReleaseReceivePacket`.
                    let data = unsafe { std::slice::from_raw_parts(ptr, size) }.to_vec();
                    self.shared.rate.update(size as u64);
                    let raw_addr = ptr as usize;
                    let shared_clone = Arc::clone(&self.shared);
                    let release = Box::new(move || {
                        // SAFETY: releasing Wintun ring packet before decrementing `running` so
                        // `WintunEndSession` in `close()` waits for all outstanding packets!
                        unsafe {
                            (shared_clone.api.release_receive_packet)(
                                shared_clone.session,
                                raw_addr as *const u8,
                            );
                        }
                        shared_clone.running.leave();
                    });
                    return Ok((data, release));
                }

                let code = unsafe { GetLastError() };
                match code {
                    ERROR_NO_MORE_ITEMS => {
                        if !should_spin
                            || self.shared.rate.now_ns().saturating_sub(start)
                                >= SPINLOOP_DURATION_NS
                        {
                            if !self.wait_readable_or_closed() {
                                self.shared.running.leave();
                                return Err(TunError::Closed);
                            }
                            break;
                        }
                        std::hint::spin_loop();
                    }
                    ERROR_HANDLE_EOF => {
                        self.shared.running.leave();
                        return Err(TunError::Closed);
                    }
                    ERROR_INVALID_DATA => {
                        self.shared.running.leave();
                        return Err(TunError::other("send ring corrupt"));
                    }
                    other => {
                        self.shared.running.leave();
                        return Err(io::Error::from_raw_os_error(other as i32).into());
                    }
                }
            }
        }
    }
}

impl Drop for NativeWindowsTun {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

unsafe extern "system" fn on_ip_interface_change(
    caller_context: *mut core::ffi::c_void,
    _row: *mut MibIpInterfaceRow,
    _notification_type: i32,
) {
    if caller_context.is_null() {
        return;
    }
    // SAFETY: `caller_context` points to `Weak<NativeWindowsShared>` kept alive until after `CancelMibChangeNotify2`.
    let weak = unsafe { &*(caller_context as *const std::sync::Weak<NativeWindowsShared>) };
    if let Some(shared) = weak.upgrade() {
        enforce_interface_options(&shared);
    }
}

fn configure_adapter(
    luid: NET_LUID,
    options: &mut Options,
    ipv6_unavailable: &mut bool,
) -> Result<()> {
    if options.exp_external_configuration {
        return Ok(());
    }

    // `0d36e4b`: Probe IPv6 interface availability first; gracefully drop IPv6 on `ERROR_NOT_FOUND`.
    if !options.inet6_address.is_empty() {
        match get_ip_interface_row(luid, AF_INET6_WIN) {
            Ok(_) => {}
            Err(code) if code == ERROR_NOT_FOUND => {
                options
                    .logger
                    .warn("IPv6 is disabled on this system; the tunnel uses IPv4 only");
                *ipv6_unavailable = true;
                options.inet6_address.clear();
            }
            Err(_) => {}
        }
    }

    if !options.inet4_address.is_empty() {
        set_ip_addresses_with_reclaim(luid, AF_INET_WIN, &options.inet4_address, options)?;
        let dns4 = if options.dns_mode_or_default() != DNS_MODE_DISABLED {
            options
                .inet4_dns_address()?
                .into_iter()
                .map(IpAddr::V4)
                .collect()
        } else {
            Vec::new()
        };
        set_interface_dns(luid, AF_INET_WIN, &dns4)?;
    }

    if !options.inet6_address.is_empty() {
        set_ip_addresses_with_reclaim(luid, AF_INET6_WIN, &options.inet6_address, options)?;
        let dns6 = if options.dns_mode_or_default() != DNS_MODE_DISABLED {
            options
                .inet6_dns_address()?
                .into_iter()
                .map(IpAddr::V6)
                .collect()
        } else {
            Vec::new()
        };
        set_interface_dns(luid, AF_INET6_WIN, &dns6)?;
    }

    if !options.inet4_address.is_empty() || !options.inet6_address.is_empty() {
        let _ = disable_dns_registration(luid);
    }

    let mtu = if options.mtu == 0 { 1500 } else { options.mtu };
    if !options.inet4_address.is_empty() {
        let mut row = get_ip_interface_row(luid, AF_INET_WIN)
            .map_err(|c| TunError::Io(io::Error::from_raw_os_error(c as i32)))?;
        row.forwarding_enabled = 1;
        row.router_discovery_behavior = ROUTER_DISCOVERY_DISABLED;
        row.dad_transmits = 0;
        row.managed_address_configuration_supported = 0;
        row.other_stateful_configuration_supported = 0;
        row.nl_mtu = mtu;
        if options.auto_route {
            row.disable_default_routes = 0;
            row.use_automatic_metric = 0;
            row.metric = 0;
        }
        // SAFETY: `SetIpInterfaceEntry` with initialized & patched `MIB_IPINTERFACE_ROW`.
        let rc = unsafe { SetIpInterfaceEntry(&mut row) };
        if rc != NO_ERROR {
            return Err(io::Error::from_raw_os_error(rc as i32).into());
        }
    }

    if !options.inet6_address.is_empty() {
        let mut row = get_ip_interface_row(luid, AF_INET6_WIN)
            .map_err(|c| TunError::Io(io::Error::from_raw_os_error(c as i32)))?;
        row.router_discovery_behavior = ROUTER_DISCOVERY_DISABLED;
        row.dad_transmits = 0;
        row.managed_address_configuration_supported = 0;
        row.other_stateful_configuration_supported = 0;
        row.nl_mtu = mtu;
        if options.auto_route {
            row.disable_default_routes = 0;
            row.use_automatic_metric = 0;
            row.metric = 0;
        }
        // SAFETY: `SetIpInterfaceEntry` with initialized & patched `MIB_IPINTERFACE_ROW`.
        let rc = unsafe { SetIpInterfaceEntry(&mut row) };
        if rc != NO_ERROR {
            return Err(io::Error::from_raw_os_error(rc as i32).into());
        }
    }

    Ok(())
}

fn get_ip_interface_row(
    luid: NET_LUID,
    family: u16,
) -> std::result::Result<MibIpInterfaceRow, u32> {
    // SAFETY: zeroed `MibIpInterfaceRow` initialized via `InitializeIpInterfaceEntry`.
    let mut row: MibIpInterfaceRow = unsafe { mem::zeroed() };
    unsafe {
        InitializeIpInterfaceEntry(&mut row);
    }
    row.interface_luid = luid;
    row.family = family;
    // SAFETY: `GetIpInterfaceEntry` populates `row`.
    let rc = unsafe { GetIpInterfaceEntry(&mut row) };
    if rc != NO_ERROR {
        return Err(rc);
    }
    if family == AF_INET_WIN && row.site_prefix_length > 32 {
        row.site_prefix_length = 0;
    } else if family == AF_INET6_WIN && row.site_prefix_length > 128 {
        row.site_prefix_length = 128;
    }
    Ok(row)
}

fn fill_sockaddr_inet(dst: &mut SockaddrInet, ip: IpAddr) {
    *dst = SockaddrInet::default();
    match ip {
        IpAddr::V4(v4) => {
            dst.ipv4 = SockaddrIn4Win {
                sin_family: AF_INET_WIN,
                sin_port: 0,
                sin_addr: v4.octets(),
                sin_zero: [0; 8],
            };
        }
        IpAddr::V6(v6) => {
            dst.ipv6 = SockaddrIn6Win {
                sin6_family: AF_INET6_WIN,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: v6.octets(),
                sin6_scope_id: 0,
            };
        }
    }
}

fn sockaddr_to_ip(sa: &SockaddrInet) -> Option<IpAddr> {
    // SAFETY: reading common `si_family` discriminant from `SOCKADDR_INET` union.
    let family = unsafe { sa.si_family };
    match family {
        AF_INET_WIN => {
            let octets = unsafe { sa.ipv4.sin_addr };
            Some(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        AF_INET6_WIN => {
            let octets = unsafe { sa.ipv6.sin6_addr };
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

fn flush_ip_addresses_for_luid(luid: NET_LUID, family: u16) -> Result<()> {
    let mut table: *mut MibUnicastIpAddressTable = ptr::null_mut();
    // SAFETY: `GetUnicastIpAddressTable` allocates table freed by `FreeMibTable`.
    let rc = unsafe { GetUnicastIpAddressTable(family, &mut table) };
    if rc != NO_ERROR {
        return Err(io::Error::from_raw_os_error(rc as i32).into());
    }
    // SAFETY: `table` non-null on `NO_ERROR`.
    unsafe {
        let count = (*table).num_entries as usize;
        let rows = std::slice::from_raw_parts((*table).table.as_ptr(), count);
        for row in rows {
            if row.interface_luid == luid {
                let _ = DeleteUnicastIpAddressEntry(row);
            }
        }
        FreeMibTable(table.cast());
    }
    Ok(())
}

fn add_ip_address_for_luid(luid: NET_LUID, prefix: IpPrefix) -> Result<()> {
    // SAFETY: zeroed `MibUnicastIpAddressRow` initialized via `InitializeUnicastIpAddressEntry`.
    let mut row: MibUnicastIpAddressRow = unsafe { mem::zeroed() };
    unsafe {
        InitializeUnicastIpAddressEntry(&mut row);
    }
    row.interface_luid = luid;
    row.dad_state = DAD_STATE_PREFERRED;
    row.valid_lifetime = 0xffff_ffff;
    row.preferred_lifetime = 0xffff_ffff;
    fill_sockaddr_inet(&mut row.address, prefix.addr());
    row.on_link_prefix_length = prefix.bits();
    // SAFETY: `CreateUnicastIpAddressEntry` creates the unicast IP entry.
    let rc = unsafe { CreateUnicastIpAddressEntry(&row) };
    if rc != NO_ERROR {
        return Err(io::Error::from_raw_os_error(rc as i32).into());
    }
    Ok(())
}

fn delete_ip_address_for_luid(luid: NET_LUID, prefix: IpPrefix) -> Result<()> {
    let mut row: MibUnicastIpAddressRow = unsafe { mem::zeroed() };
    unsafe {
        InitializeUnicastIpAddressEntry(&mut row);
    }
    row.interface_luid = luid;
    fill_sockaddr_inet(&mut row.address, prefix.addr());
    row.on_link_prefix_length = prefix.bits();
    // SAFETY: `DeleteUnicastIpAddressEntry` removes the unicast IP entry.
    let rc = unsafe { DeleteUnicastIpAddressEntry(&row) };
    if rc != NO_ERROR {
        return Err(io::Error::from_raw_os_error(rc as i32).into());
    }
    Ok(())
}

fn set_ip_addresses_for_family(luid: NET_LUID, family: u16, addresses: &[IpPrefix]) -> Result<()> {
    flush_ip_addresses_for_luid(luid, family)?;
    for &addr in addresses {
        if family == AF_INET_WIN && !addr.is_ipv4() {
            continue;
        }
        if family == AF_INET6_WIN && !addr.is_ipv6() {
            continue;
        }
        add_ip_address_for_luid(luid, addr)?;
    }
    Ok(())
}

fn list_other_adapter_holders(
    exclude_luid: NET_LUID,
    family: u16,
) -> Result<Vec<AddressHolder<NET_LUID>>> {
    let mut size: ULONG = 16384;
    let mut buf: Vec<u8>;
    loop {
        buf = vec![0u8; size as usize];
        // SAFETY: `GetAdaptersAddresses` writes into `buf` up to `size`.
        let rc = unsafe {
            GetAdaptersAddresses(
                u32::from(family),
                0,
                ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if rc == NO_ERROR {
            break;
        }
        if rc != ERROR_BUFFER_OVERFLOW || (size as usize) <= buf.len() {
            return Err(io::Error::from_raw_os_error(rc as i32).into());
        }
    }

    let mut holders = Vec::new();
    let mut cur = buf.as_ptr() as *const IpAdapterAddressesLh;
    while !cur.is_null() {
        // SAFETY: linked list within `buf` returned by `GetAdaptersAddresses`.
        let adapter = unsafe { &*cur };
        if adapter.luid != exclude_luid {
            let friendly = unsafe { from_utf16_ptr(adapter.friendly_name) };
            let up = adapter.oper_status == IF_OPER_STATUS_UP;
            let mut uni = adapter.first_unicast_address;
            while !uni.is_null() {
                let u = unsafe { &*uni };
                if !u.address.lp_sockaddr.is_null() {
                    if let Some(ip) = unsafe { sockaddr_to_ip(&*u.address.lp_sockaddr) } {
                        let max_bits = if ip.is_ipv4() { 32 } else { 128 };
                        if let Ok(prefix) = IpPrefix::new(ip, u.on_link_prefix_length.min(max_bits))
                        {
                            holders.push(AddressHolder::with_id(
                                adapter.luid,
                                friendly.clone(),
                                up,
                                prefix,
                            ));
                        }
                    }
                }
                uni = u.next;
            }
        }
        cur = adapter.next;
    }
    Ok(holders)
}

fn set_ip_addresses_with_reclaim(
    luid: NET_LUID,
    family: u16,
    addresses: &[IpPrefix],
    options: &Options,
) -> Result<()> {
    apply_addresses_resolving_conflicts(
        addresses,
        Some(options.logger.as_ref()),
        |addrs| set_ip_addresses_for_family(luid, family, addrs),
        |err| {
            matches!(
                err,
                TunError::Io(e)
                    if e.raw_os_error() == Some(ERROR_OBJECT_ALREADY_EXISTS as i32)
                        || e.raw_os_error() == Some(ERROR_ALREADY_EXISTS as i32)
            )
        },
        || list_other_adapter_holders(luid, family),
        |holder| delete_ip_address_for_luid(holder.id, holder.prefix),
    )
}

fn call_set_interface_dns_settings(guid: Guid, settings: &DnsInterfaceSettings) -> Result<()> {
    let iphlp_w = to_utf16_nul("iphlpapi.dll");
    // SAFETY: loading `iphlpapi.dll` from System32.
    let hmod = unsafe { LoadLibraryExW(iphlp_w.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if hmod == 0 {
        return Ok(());
    }
    // SAFETY: looking up optional Win10 1809+ `SetInterfaceDnsSettings`.
    let proc = unsafe { GetProcAddress(hmod, b"SetInterfaceDnsSettings\0".as_ptr()) };
    if proc.is_null() {
        return Ok(());
    }
    type SetDnsFn = unsafe extern "system" fn(Guid, *const DnsInterfaceSettings) -> ULONG;
    // SAFETY: Rust `extern "system"` handles `GUID` by-value ABI per architecture (`x86_64`, `aarch64`, `x86`, `arm`).
    let set_fn: SetDnsFn = unsafe { mem::transmute(proc) };
    let rc = unsafe { set_fn(guid, settings) };
    if rc != NO_ERROR {
        return Err(io::Error::from_raw_os_error(rc as i32).into());
    }
    Ok(())
}

fn luid_to_guid(luid: NET_LUID) -> Result<Guid> {
    let mut guid = Guid::default();
    // SAFETY: `ConvertInterfaceLuidToGuid` converts 64-bit `NET_LUID` to `GUID`.
    let rc = unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) };
    if rc != NO_ERROR {
        return Err(io::Error::from_raw_os_error(rc as i32).into());
    }
    Ok(guid)
}

fn set_interface_dns(luid: NET_LUID, family: u16, servers: &[IpAddr]) -> Result<()> {
    let guid = luid_to_guid(luid)?;
    let joined: String = servers
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let servers_w = to_utf16_nul(&joined);
    let empty_w = [0u16];
    let mut flags = DNS_SETTING_NAMESERVER | DNS_SETTING_SEARCHLIST;
    if family == AF_INET6_WIN {
        flags |= DNS_SETTING_IPV6;
    }
    let settings = DnsInterfaceSettings {
        version: DNS_INTERFACE_SETTINGS_VERSION1,
        _pad: 0,
        flags,
        domain: ptr::null(),
        name_server: servers_w.as_ptr(),
        search_list: empty_w.as_ptr(),
        registration_enabled: 0,
        register_adapter_name: 0,
        enable_llmnr: 0,
        query_adapter_name: 0,
        profile_name_server: ptr::null(),
    };
    call_set_interface_dns_settings(guid, &settings)
}

fn disable_dns_registration(luid: NET_LUID) -> Result<()> {
    let guid = luid_to_guid(luid)?;
    let settings = DnsInterfaceSettings {
        version: DNS_INTERFACE_SETTINGS_VERSION1,
        _pad: 0,
        flags: DNS_SETTING_REGISTRATION_ENABLED,
        domain: ptr::null(),
        name_server: ptr::null(),
        search_list: ptr::null(),
        registration_enabled: 0,
        register_adapter_name: 0,
        enable_llmnr: 0,
        query_adapter_name: 0,
        profile_name_server: ptr::null(),
    };
    call_set_interface_dns_settings(guid, &settings)
}

fn add_route_list(
    luid: NET_LUID,
    destinations: &[IpPrefix],
    gw4: Ipv4Addr,
    gw6: Ipv6Addr,
    metric: u32,
) -> Result<()> {
    let mut row: MibIpForwardRow2 = unsafe { mem::zeroed() };
    unsafe {
        InitializeIpForwardEntry(&mut row);
    }
    row.interface_luid = luid;
    row.metric = metric;

    let mut next_hop4 = SockaddrInet::default();
    fill_sockaddr_inet(&mut next_hop4, IpAddr::V4(gw4));
    let mut next_hop6 = SockaddrInet::default();
    fill_sockaddr_inet(&mut next_hop6, IpAddr::V6(gw6));

    for &dest in destinations {
        fill_sockaddr_inet(&mut row.destination_prefix.prefix, dest.masked().addr());
        row.destination_prefix.prefix_length = dest.bits();
        row.next_hop = if dest.is_ipv4() { next_hop4 } else { next_hop6 };
        // SAFETY: `CreateIpForwardEntry2` adds route row.
        let rc = unsafe { CreateIpForwardEntry2(&row) };
        if rc != NO_ERROR && rc != ERROR_OBJECT_ALREADY_EXISTS {
            return Err(io::Error::from_raw_os_error(rc as i32).into());
        }
    }
    Ok(())
}

fn flush_routes_for_luid(luid: NET_LUID, family: u16) -> Result<()> {
    let mut table: *mut MibIpForwardTable2 = ptr::null_mut();
    // SAFETY: `GetIpForwardTable2` allocates table freed via `FreeMibTable`.
    let rc = unsafe { GetIpForwardTable2(family, &mut table) };
    if rc != NO_ERROR {
        return Err(io::Error::from_raw_os_error(rc as i32).into());
    }
    let mut last_err: Option<u32> = None;
    unsafe {
        let count = (*table).num_entries as usize;
        let rows = std::slice::from_raw_parts((*table).table.as_ptr(), count);
        for row in rows {
            if row.interface_luid == luid {
                let del_rc = DeleteIpForwardEntry2(row);
                if del_rc != NO_ERROR {
                    last_err = Some(del_rc);
                }
            }
        }
        FreeMibTable(table.cast());
    }
    if let Some(code) = last_err {
        return Err(io::Error::from_raw_os_error(code as i32).into());
    }
    Ok(())
}

fn enforce_interface_options(shared: &NativeWindowsShared) {
    if shared.closing.load(Ordering::Acquire) {
        return;
    }
    let mut ctrl = shared.ctrl.lock();
    if shared.closing.load(Ordering::Acquire) {
        return;
    }
    let default_iface = ctrl
        .options
        .interface_monitor
        .as_ref()
        .and_then(|m| m.default_interface());
    let families = ctrl.route_families.clone();

    for family in families {
        let mut table: *mut MibIpInterfaceTable = ptr::null_mut();
        // SAFETY: `GetIpInterfaceTable` allocates table freed via `FreeMibTable`.
        let rc = unsafe { GetIpInterfaceTable(family, &mut table) };
        if rc != NO_ERROR {
            continue;
        }
        let rows: Vec<MibIpInterfaceRow> = unsafe {
            let count = (*table).num_entries as usize;
            let slice = std::slice::from_raw_parts((*table).table.as_ptr(), count);
            let vec = slice.to_vec();
            FreeMibTable(table.cast());
            vec
        };

        let fam_name = if family == AF_INET_WIN {
            "IPv4"
        } else {
            "IPv6"
        };
        for row in rows {
            if row.interface_luid == shared.luid {
                if row.disable_default_routes == 0
                    && row.use_automatic_metric == 0
                    && row.metric == 0
                {
                    continue;
                }
                let mut tun_row: MibIpInterfaceRow = unsafe { mem::zeroed() };
                unsafe {
                    InitializeIpInterfaceEntry(&mut tun_row);
                }
                tun_row.family = family;
                tun_row.interface_luid = shared.luid;
                tun_row.disable_default_routes = 0;
                tun_row.use_automatic_metric = 0;
                tun_row.metric = 0;
                let _ = unsafe { SetIpInterfaceEntry(&mut tun_row) };
                continue;
            }

            let key = InterfaceFamily {
                luid: row.interface_luid,
                family,
            };
            if row.forwarding_enabled != 0 {
                if let Some(ref def_if) = default_iface {
                    if row.interface_index == def_if.index && !ctrl.forwarding_warned.contains(&key)
                    {
                        ctrl.forwarding_warned.push(key);
                        ctrl.options.logger.warn(&format!(
                            "{fam_name} forwarding is enabled on {}, which makes Windows ignore interface binding",
                            def_if.name
                        ));
                    }
                }
            }
            if row.weak_host_send == 0 {
                continue;
            }
            let iface_label = row.interface_index.to_string();
            if set_weak_host_send(row.interface_luid, family, false).is_ok() {
                ctrl.weak_host_send_disabled
                    .entry(key)
                    .or_insert(iface_label);
            }
        }
    }
}

fn restore_weak_host_send(shared: &NativeWindowsShared) {
    let disabled = {
        let mut ctrl = shared.ctrl.lock();
        mem::take(&mut ctrl.weak_host_send_disabled)
    };
    for (key, _name) in disabled {
        if get_ip_interface_row(key.luid, key.family).is_ok() {
            let _ = set_weak_host_send(key.luid, key.family, true);
        }
    }
}

fn set_weak_host_send(luid: NET_LUID, family: u16, enabled: bool) -> Result<()> {
    let mut row: MibIpInterfaceRow = unsafe { mem::zeroed() };
    unsafe {
        InitializeIpInterfaceEntry(&mut row);
    }
    row.family = family;
    row.interface_luid = luid;
    row.weak_host_send = u8::from(enabled);
    let rc = unsafe { SetIpInterfaceEntry(&mut row) };
    if rc != NO_ERROR {
        return Err(io::Error::from_raw_os_error(rc as i32).into());
    }
    Ok(())
}

fn setup_strict_route_wfp(luid: NET_LUID, options: &Options) -> Result<HANDLE> {
    let mut major: ULONG = 0;
    let mut minor: ULONG = 0;
    let mut build: ULONG = 0;
    // SAFETY: querying NT kernel version numbers.
    unsafe {
        RtlGetNtVersionNumbers(&mut major, &mut minor, &mut build);
    }
    if major < 10 {
        options
            .logger
            .warn("strict routing is not supported on Windows versions below 10");
        return Ok(0);
    }

    let mut session: FwpmSession0 = unsafe { mem::zeroed() };
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    let mut engine: HANDLE = 0;
    // SAFETY: opening dynamic WFP engine session.
    let rc = unsafe {
        FwpmEngineOpen0(
            ptr::null(),
            RPC_C_AUTHN_DEFAULT,
            ptr::null(),
            &session,
            &mut engine,
        )
    };
    if rc != NO_ERROR {
        return Err(io::Error::from_raw_os_error(rc as i32).into());
    }

    let setup_res: Result<()> = (|| {
        let mut sub_layer_key = Guid::default();
        // SAFETY: generating fresh sublayer GUID via `CoCreateGuid`.
        if unsafe { CoCreateGuid(&mut sub_layer_key) } != 0 {
            return Err(TunError::other("CoCreateGuid failed"));
        }

        let tunnel_w = to_utf16_nul(TUNNEL_TYPE);
        let sub_desc_w = to_utf16_nul("auto-route rules");
        let mut sub_layer: FwpmSubLayer0 = unsafe { mem::zeroed() };
        sub_layer.sub_layer_key = sub_layer_key;
        sub_layer.display_data = FwpmDisplayData0 {
            name: tunnel_w.as_ptr(),
            description: sub_desc_w.as_ptr(),
        };
        sub_layer.weight = u16::MAX;
        let rc = unsafe { FwpmSubLayerAdd0(engine, &sub_layer, ptr::null()) };
        if rc != NO_ERROR {
            return Err(io::Error::from_raw_os_error(rc as i32).into());
        }

        // Resolve current executable AppID blob.
        let mut exe_buf = vec![0u16; 32768];
        let exe_len = unsafe { GetModuleFileNameW(0, exe_buf.as_mut_ptr(), exe_buf.len() as u32) };
        if exe_len == 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut app_id_blob: *mut FwpByteBlob = ptr::null_mut();
        let rc = unsafe { FwpmGetAppIdFromFileName0(exe_buf.as_ptr(), &mut app_id_blob) };
        if rc != NO_ERROR {
            return Err(io::Error::from_raw_os_error(rc as i32).into());
        }

        struct AppIdGuard(*mut FwpByteBlob);
        impl Drop for AppIdGuard {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe {
                        let mut raw = self.0.cast::<core::ffi::c_void>();
                        FwpmFreeMemory0(&mut raw);
                    }
                }
            }
        }
        let _app_guard = AppIdGuard(app_id_blob);

        let mut filter_id: u64 = 0;
        let permit_cond = FwpmFilterCondition0 {
            field_key: FWPM_CONDITION_ALE_APP_ID,
            match_type: FWP_MATCH_EQUAL,
            condition_value: FwpValue0 {
                value_type: FWP_BYTE_BLOB_TYPE,
                value: app_id_blob as usize,
            },
        };

        for (layer, desc) in [
            (FWPM_LAYER_ALE_AUTH_CONNECT_V4, "protect ipv4"),
            (FWPM_LAYER_ALE_AUTH_CONNECT_V6, "protect ipv6"),
        ] {
            let desc_w = to_utf16_nul(desc);
            let mut filter: FwpmFilter0 = unsafe { mem::zeroed() };
            filter.display_data = FwpmDisplayData0 {
                name: tunnel_w.as_ptr(),
                description: desc_w.as_ptr(),
            };
            filter.sub_layer_key = sub_layer_key;
            filter.layer_key = layer;
            filter.num_filter_conditions = 1;
            filter.filter_condition = &permit_cond;
            filter.action.action_type = FWP_ACTION_PERMIT;
            filter.weight = FwpValue0 {
                value_type: FWP_UINT8,
                value: 13,
            };
            filter.flags = FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
            let rc = unsafe { FwpmFilterAdd0(engine, &filter, ptr::null(), &mut filter_id) };
            if rc != NO_ERROR {
                return Err(io::Error::from_raw_os_error(rc as i32).into());
            }
        }

        if options.inet6_address.is_empty() {
            let mut all_routers = FwpByteArray16 {
                byte_array16: [0; 16],
            };
            all_routers.byte_array16[0] = 0xff;
            all_routers.byte_array16[1] = 0x02;
            all_routers.byte_array16[15] = 0x02;

            let mut ndp_conds = [
                FwpmFilterCondition0 {
                    field_key: FWPM_CONDITION_IP_PROTOCOL,
                    match_type: FWP_MATCH_EQUAL,
                    condition_value: FwpValue0 {
                        value_type: FWP_UINT8,
                        value: usize::from(IPPROTO_ICMPV6_WIN),
                    },
                },
                FwpmFilterCondition0 {
                    field_key: FWPM_CONDITION_IP_LOCAL_PORT,
                    match_type: FWP_MATCH_EQUAL,
                    condition_value: FwpValue0 {
                        value_type: FWP_UINT16,
                        value: 0,
                    },
                },
                FwpmFilterCondition0 {
                    field_key: FWPM_CONDITION_IP_REMOTE_PORT,
                    match_type: FWP_MATCH_EQUAL,
                    condition_value: FwpValue0 {
                        value_type: FWP_UINT16,
                        value: 0,
                    },
                },
                FwpmFilterCondition0 {
                    field_key: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    match_type: FWP_MATCH_EQUAL,
                    condition_value: FwpValue0 {
                        value_type: FWP_BYTE_ARRAY16_TYPE,
                        value: (&all_routers as *const FwpByteArray16) as usize,
                    },
                },
            ];

            for (desc, icmp_type, num_conds) in [
                ("allow ipv6 router solicitation", 133usize, 4u32),
                ("allow ipv6 neighbor solicitation", 135usize, 3u32),
                ("allow ipv6 neighbor advertisement", 136usize, 3u32),
            ] {
                ndp_conds[1].condition_value.value = icmp_type;
                let desc_w = to_utf16_nul(desc);
                let mut f: FwpmFilter0 = unsafe { mem::zeroed() };
                f.display_data = FwpmDisplayData0 {
                    name: tunnel_w.as_ptr(),
                    description: desc_w.as_ptr(),
                };
                f.sub_layer_key = sub_layer_key;
                f.layer_key = FWPM_LAYER_ALE_AUTH_CONNECT_V6;
                f.num_filter_conditions = num_conds;
                f.filter_condition = ndp_conds.as_ptr();
                f.action.action_type = FWP_ACTION_PERMIT;
                f.weight = FwpValue0 {
                    value_type: FWP_UINT8,
                    value: 13,
                };
                let rc = unsafe { FwpmFilterAdd0(engine, &f, ptr::null(), &mut filter_id) };
                if rc != NO_ERROR {
                    return Err(io::Error::from_raw_os_error(rc as i32).into());
                }
            }

            let block6_w = to_utf16_nul("block ipv6");
            let mut block6: FwpmFilter0 = unsafe { mem::zeroed() };
            block6.display_data = FwpmDisplayData0 {
                name: tunnel_w.as_ptr(),
                description: block6_w.as_ptr(),
            };
            block6.sub_layer_key = sub_layer_key;
            block6.layer_key = FWPM_LAYER_ALE_AUTH_CONNECT_V6;
            block6.action.action_type = FWP_ACTION_BLOCK;
            block6.weight = FwpValue0 {
                value_type: FWP_UINT8,
                value: 12,
            };
            let rc = unsafe { FwpmFilterAdd0(engine, &block6, ptr::null(), &mut filter_id) };
            if rc != NO_ERROR {
                return Err(io::Error::from_raw_os_error(rc as i32).into());
            }
        }

        let mut if_index: u32 = 0;
        let rc = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut if_index) };
        if rc != NO_ERROR {
            return Err(io::Error::from_raw_os_error(rc as i32).into());
        }
        let tun_cond = FwpmFilterCondition0 {
            field_key: FWPM_CONDITION_LOCAL_INTERFACE_INDEX,
            match_type: FWP_MATCH_EQUAL,
            condition_value: FwpValue0 {
                value_type: FWP_UINT32,
                value: if_index as usize,
            },
        };

        if !options.inet4_address.is_empty() {
            let desc_w = to_utf16_nul("allow ipv4");
            let mut f4: FwpmFilter0 = unsafe { mem::zeroed() };
            f4.display_data = FwpmDisplayData0 {
                name: tunnel_w.as_ptr(),
                description: desc_w.as_ptr(),
            };
            f4.sub_layer_key = sub_layer_key;
            f4.layer_key = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
            f4.num_filter_conditions = 1;
            f4.filter_condition = &tun_cond;
            f4.action.action_type = FWP_ACTION_PERMIT;
            f4.weight = FwpValue0 {
                value_type: FWP_UINT8,
                value: 11,
            };
            let rc = unsafe { FwpmFilterAdd0(engine, &f4, ptr::null(), &mut filter_id) };
            if rc != NO_ERROR {
                return Err(io::Error::from_raw_os_error(rc as i32).into());
            }
        }

        if !options.inet6_address.is_empty() {
            let desc_w = to_utf16_nul("allow ipv6");
            let mut f6: FwpmFilter0 = unsafe { mem::zeroed() };
            f6.display_data = FwpmDisplayData0 {
                name: tunnel_w.as_ptr(),
                description: desc_w.as_ptr(),
            };
            f6.sub_layer_key = sub_layer_key;
            f6.layer_key = FWPM_LAYER_ALE_AUTH_CONNECT_V6;
            f6.num_filter_conditions = 1;
            f6.filter_condition = &tun_cond;
            f6.action.action_type = FWP_ACTION_PERMIT;
            f6.weight = FwpValue0 {
                value_type: FWP_UINT8,
                value: 11,
            };
            let rc = unsafe { FwpmFilterAdd0(engine, &f6, ptr::null(), &mut filter_id) };
            if rc != NO_ERROR {
                return Err(io::Error::from_raw_os_error(rc as i32).into());
            }
        }

        if options.dns_mode_or_default() == DNS_MODE_HIJACK {
            let dns_cond = FwpmFilterCondition0 {
                field_key: FWPM_CONDITION_IP_REMOTE_PORT,
                match_type: FWP_MATCH_EQUAL,
                condition_value: FwpValue0 {
                    value_type: FWP_UINT16,
                    value: 53,
                },
            };
            for (layer, desc) in [
                (FWPM_LAYER_ALE_AUTH_CONNECT_V4, "block ipv4 dns"),
                (FWPM_LAYER_ALE_AUTH_CONNECT_V6, "block ipv6 dns"),
            ] {
                let desc_w = to_utf16_nul(desc);
                let mut fdns: FwpmFilter0 = unsafe { mem::zeroed() };
                fdns.display_data = FwpmDisplayData0 {
                    name: tunnel_w.as_ptr(),
                    description: desc_w.as_ptr(),
                };
                fdns.sub_layer_key = sub_layer_key;
                fdns.layer_key = layer;
                fdns.num_filter_conditions = 1;
                fdns.filter_condition = &dns_cond;
                fdns.action.action_type = FWP_ACTION_BLOCK;
                fdns.weight = FwpValue0 {
                    value_type: FWP_UINT8,
                    value: 10,
                };
                let rc = unsafe { FwpmFilterAdd0(engine, &fdns, ptr::null(), &mut filter_id) };
                if rc != NO_ERROR {
                    return Err(io::Error::from_raw_os_error(rc as i32).into());
                }
            }
        }
        Ok(())
    })();

    if let Err(err) = setup_res {
        unsafe {
            let _ = FwpmEngineClose0(engine);
        }
        return Err(err);
    }
    Ok(engine)
}
