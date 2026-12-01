//! macOS / iOS `PF_ROUTE` routing socket monitor and RIB / `RTM_GET` / UDP default route lookup.

#![allow(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr};
use std::ptr;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use parking_lot::Mutex;
use sing_tun_core::{
    CallbackToken, InterfaceFinder, Logger, NetInterface, NetworkUpdateCallback,
    NetworkUpdateMonitor, Result, TunError,
};

use crate::dnsinfo;
use crate::wakeup::{poll_with_wakeup, set_cloexec_nonblock, BurstCoalescer, WakeupPipe};

#[cfg(target_os = "macos")]
use super::route_parse::DARWIN_SIZEOF_RT_MSGHDR;
use super::route_parse::{
    build_darwin_rtm_get_v4, darwin_has_relevant_route_event, is_excluded_interface,
    parse_darwin_rib_routes, select_darwin_default_interface, DARWIN_RTM_GET,
};
use super::{find_default_interface_by_udp_connect, CallbackRegistry};

#[cfg(target_os = "macos")]
const _: () = assert!(std::mem::size_of::<libc::rt_msghdr>() == DARWIN_SIZEOF_RT_MSGHDR);

static RTM_SEQ_COUNTER: AtomicI32 = AtomicI32::new(1);

struct ActiveDarwinMonitor {
    route_fd: libc::c_int,
    wakeup: Arc<WakeupPipe>,
    worker: JoinHandle<()>,
    dns_watcher: dnsinfo::Watcher,
    coalescer: Arc<BurstCoalescer>,
}

/// BSD `PF_ROUTE` + `dnsinfo::Watcher` implementation of [`NetworkUpdateMonitor`] (`monitor_darwin.go`).
pub(super) struct PlatformNetworkUpdateMonitor {
    callbacks: Arc<CallbackRegistry<NetworkUpdateCallback>>,
    logger: Arc<dyn Logger>,
    state: Mutex<Option<ActiveDarwinMonitor>>,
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
        let coalescer = Arc::new(BurstCoalescer::new(Duration::from_millis(200), move || {
            for cb in callbacks.snapshot() {
                cb();
            }
        }));

        let dns_coalescer = Arc::clone(&coalescer);
        let dns_watcher = dnsinfo::new_watcher_with_logger(
            move || {
                dns_coalescer.notify();
            },
            Arc::clone(&self.logger),
        )
        .map_err(|e| TunError::other(format!("watch DNS configuration: {e}")))?;

        // SAFETY: `socket(AF_ROUTE, SOCK_RAW, 0)` opens a BSD routing socket (unprivileged read allowed on Darwin).
        let route_fd = unsafe { libc::socket(libc::AF_ROUTE, libc::SOCK_RAW, 0) };
        if route_fd < 0 {
            let err = std::io::Error::last_os_error();
            let _ = dns_watcher.close();
            coalescer.close();
            return Err(err.into());
        }

        if let Err(err) = set_cloexec_nonblock(route_fd) {
            // SAFETY: owned `route_fd`.
            unsafe {
                libc::close(route_fd);
            }
            let _ = dns_watcher.close();
            coalescer.close();
            return Err(err.into());
        }

        let wakeup = match WakeupPipe::new() {
            Ok(p) => Arc::new(p),
            Err(err) => {
                // SAFETY: owned `route_fd`.
                unsafe {
                    libc::close(route_fd);
                }
                let _ = dns_watcher.close();
                coalescer.close();
                return Err(err.into());
            }
        };

        let thread_wakeup = Arc::clone(&wakeup);
        let thread_coalescer = Arc::clone(&coalescer);
        let thread_logger = Arc::clone(&self.logger);

        let worker = match thread::Builder::new()
            .name("sing-tun-darwin-route".into())
            .spawn(move || {
                let mut buf = vec![0u8; 65536];
                loop {
                    match poll_with_wakeup(route_fd, thread_wakeup.read_fd()) {
                        Ok(false) => break,
                        Ok(true) => {
                            let mut saw_relevant = false;
                            loop {
                                // SAFETY: `route_fd` remains open until after `worker.join()` in `close()`.
                                let n = unsafe {
                                    libc::read(route_fd, buf.as_mut_ptr().cast(), buf.len())
                                };
                                if n > 0 {
                                    if darwin_has_relevant_route_event(&buf[..n as usize]) {
                                        saw_relevant = true;
                                    }
                                    continue;
                                }
                                if n == 0 {
                                    return;
                                }
                                let err = std::io::Error::last_os_error();
                                if err.kind() == std::io::ErrorKind::Interrupted {
                                    continue;
                                }
                                if err.kind() == std::io::ErrorKind::WouldBlock {
                                    break;
                                }
                                // Ignore ENOBUFS on routing socket overruns and emit an update.
                                if err.raw_os_error() == Some(libc::ENOBUFS) {
                                    saw_relevant = true;
                                    continue;
                                }
                                thread_logger.error(&format!("listen network update: {err}"));
                                return;
                            }
                            if saw_relevant {
                                thread_coalescer.notify();
                            }
                        }
                        Err(err) => {
                            thread_logger.error(&format!("poll routing socket: {err}"));
                            break;
                        }
                    }
                }
            }) {
            Ok(handle) => handle,
            Err(err) => {
                // SAFETY: owned `route_fd`.
                unsafe {
                    libc::close(route_fd);
                }
                let _ = dns_watcher.close();
                coalescer.close();
                return Err(std::io::Error::other(err).into());
            }
        };

        *guard = Some(ActiveDarwinMonitor {
            route_fd,
            wakeup,
            worker,
            dns_watcher,
            coalescer,
        });
        Ok(())
    }

    fn close(&self) -> Result<()> {
        if let Some(active) = self.state.lock().take() {
            active.wakeup.wake();
            if active.worker.thread().id() != thread::current().id() {
                let _ = active.worker.join();
            }
            // SAFETY: reader thread has joined; safe to close `route_fd`.
            unsafe {
                libc::close(active.route_fd);
            }
            let _ = active.dns_watcher.close();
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

/// Resolves the active Darwin default egress interface and associated DNS server IPs.
pub(super) fn check_default_interface(
    finder: &dyn InterfaceFinder,
    my_interfaces: &[String],
    under_network_extension: bool,
    _override_android_vpn: bool,
) -> Result<(NetInterface, Vec<IpAddr>, Option<bool>)> {
    let candidate = if under_network_extension {
        find_default_interface_by_udp_connect(finder, my_interfaces, true)
            .or_else(|| find_default_interface_by_tcp_socket(finder, my_interfaces))
    } else {
        let from_rib = fetch_darwin_rib().ok().and_then(|rib| {
            let routes = parse_darwin_rib_routes(&rib);
            select_darwin_default_interface(&routes, finder, my_interfaces)
        });
        from_rib
            .or_else(|| find_default_interface_by_rtm_get(finder, my_interfaces))
            .or_else(|| find_default_interface_by_udp_connect(finder, my_interfaces, true))
    };

    let Some(default_iface) = candidate else {
        return Err(TunError::NoRoute);
    };

    let updated_iface = finder
        .by_index(default_iface.index)
        .unwrap_or(default_iface);

    let dns_servers: Vec<IpAddr> = dnsinfo::copy()
        .ok()
        .and_then(|cfg| cfg.select(updated_iface.index))
        .map(|resolver| resolver.servers.into_iter().map(|sa| sa.ip()).collect())
        .unwrap_or_default();

    Ok((updated_iface, dns_servers, None))
}

/// Reads the Darwin kernel routing table via `sysctl([CTL_NET, AF_ROUTE, 0, AF_UNSPEC, NET_RT_DUMP, 0])`
/// (`golang.org/x/net/route.FetchRIB`).
fn fetch_darwin_rib() -> std::io::Result<Vec<u8>> {
    let mut mib = [
        libc::CTL_NET,
        libc::AF_ROUTE,
        0,
        libc::AF_UNSPEC,
        libc::NET_RT_DUMP,
        0,
    ];
    for _ in 0..4 {
        let mut needed: libc::size_t = 0;
        // SAFETY: `mib` has 6 ints; querying buffer size with `oldp = null`.
        if unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                ptr::null_mut(),
                &mut needed,
                ptr::null_mut(),
                0,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        if needed == 0 {
            return Ok(Vec::new());
        }
        // Add slack in case routes are inserted concurrently between the two `sysctl` calls.
        let mut buf = vec![0u8; needed + 1024];
        let mut actual = buf.len();
        // SAFETY: `buf` has length `actual`.
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                buf.as_mut_ptr().cast(),
                &mut actual,
                ptr::null_mut(),
                0,
            )
        };
        if rc == 0 {
            buf.truncate(actual);
            return Ok(buf);
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOMEM) {
            continue;
        }
        return Err(err);
    }
    Err(std::io::Error::from_raw_os_error(libc::ENOMEM))
}

/// Queries the kernel routing table via a `PF_ROUTE` `RTM_GET` message for `8.8.8.8` / `1.1.1.1`.
fn find_default_interface_by_rtm_get(
    finder: &dyn InterfaceFinder,
    my_interfaces: &[String],
) -> Option<NetInterface> {
    // SAFETY: open short-lived routing socket.
    let fd = unsafe { libc::socket(libc::AF_ROUTE, libc::SOCK_RAW, libc::AF_INET) };
    if fd < 0 {
        return None;
    }
    struct FdGuard(libc::c_int);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            // SAFETY: owned fd.
            unsafe {
                libc::close(self.0);
            }
        }
    }
    let _guard = FdGuard(fd);
    let _ = set_cloexec_nonblock(fd);

    // SAFETY: `getpid()` is always safe.
    let pid = unsafe { libc::getpid() };

    for target in [Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(1, 1, 1, 1)] {
        let seq = RTM_SEQ_COUNTER.fetch_add(1, Ordering::Relaxed);
        let req = build_darwin_rtm_get_v4(target, seq, pid);
        // SAFETY: valid fd and buffer.
        let written = unsafe { libc::write(fd, req.as_ptr().cast(), req.len()) };
        if written < 0 {
            continue;
        }

        let mut poll_fd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let mut resp = [0u8; 2048];
        for _ in 0..8 {
            // SAFETY: single `pollfd` with 100ms timeout.
            let prc = unsafe { libc::poll(&mut poll_fd, 1, 100) };
            if prc <= 0 {
                break;
            }
            // SAFETY: valid fd and stack buffer.
            let n = unsafe { libc::read(fd, resp.as_mut_ptr().cast(), resp.len()) };
            if n <= 0 {
                break;
            }
            for entry in parse_darwin_rib_routes(&resp[..n as usize]) {
                if entry.msg_type == DARWIN_RTM_GET
                    && entry.pid == pid
                    && entry.seq == seq
                    && entry.errno == 0
                    && entry.index != 0
                {
                    if let Some(iface) = finder.by_index(entry.index) {
                        if !is_excluded_interface(&iface, my_interfaces, true) {
                            return Some(iface);
                        }
                    }
                }
            }
        }
    }

    None
}

/// Non-blocking TCP `connect` probe to `10.255.255.255:80` + `getsockname` mirroring
/// `monitor_darwin.go:getDefaultInterfaceBySocket` for NetworkExtension sandboxes.
fn find_default_interface_by_tcp_socket(
    finder: &dyn InterfaceFinder,
    my_interfaces: &[String],
) -> Option<NetInterface> {
    // SAFETY: create IPv4 stream socket.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return None;
    }
    struct FdGuard(libc::c_int);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            // SAFETY: owned fd.
            unsafe {
                libc::close(self.0);
            }
        }
    }
    let _guard = FdGuard(fd);
    if set_cloexec_nonblock(fd).is_err() {
        return None;
    }

    let sin = libc::sockaddr_in {
        sin_len: std::mem::size_of::<libc::sockaddr_in>() as u8,
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 80u16.to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from(Ipv4Addr::new(10, 255, 255, 255)).to_be(),
        },
        sin_zero: [0; 8],
    };
    // SAFETY: non-blocking connect to dummy RFC1918 address to trigger kernel source IP selection.
    let _ = unsafe {
        libc::connect(
            fd,
            (&sin as *const libc::sockaddr_in).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };

    for _ in 0..20 {
        let mut local: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        // SAFETY: `local` is properly sized `sockaddr_in`.
        if unsafe { libc::getsockname(fd, (&mut local as *mut libc::sockaddr_in).cast(), &mut len) }
            == 0
            && local.sin_family == libc::AF_INET as libc::sa_family_t
        {
            let ip = Ipv4Addr::from(u32::from_be(local.sin_addr.s_addr));
            if !ip.is_unspecified() {
                if let Some(iface) = finder.by_addr(IpAddr::V4(ip)) {
                    if !is_excluded_interface(&iface, my_interfaces, true) {
                        return Some(iface);
                    }
                }
                break;
            }
        }
        thread::sleep(Duration::from_millis(10));
    }

    None
}
