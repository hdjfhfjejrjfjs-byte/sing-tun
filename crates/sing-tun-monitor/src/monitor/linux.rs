//! Linux & Android `NETLINK_ROUTE` monitor and route/rule dump default interface lookup.

#![allow(unsafe_code)]

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use parking_lot::Mutex;
use sing_tun_core::{
    CallbackToken, InterfaceFinder, Logger, NetInterface, NetworkUpdateCallback,
    NetworkUpdateMonitor, Result, TunError,
};

use crate::wakeup::{poll_with_wakeup, BurstCoalescer, WakeupPipe};

use super::route_parse::{
    build_netlink_dump_request, parse_netlink_routes_chunk, parse_netlink_rules_chunk,
    select_android_default_interface, select_linux_default_interface, NetlinkRoute, NetlinkRule,
    LINUX_RTM_GETROUTE, LINUX_RTM_GETRULE,
};
use super::{find_default_interface_by_udp_connect, CallbackRegistry};

const RTMGRP_LINK: u32 = 0x1;
const RTMGRP_IPV4_IFADDR: u32 = 0x10;
const RTMGRP_IPV4_ROUTE: u32 = 0x40;
const RTMGRP_IPV4_RULE: u32 = 0x80;
const RTMGRP_IPV6_IFADDR: u32 = 0x100;
const RTMGRP_IPV6_ROUTE: u32 = 0x400;
const RTNLGRP_IPV6_RULE_MASK: u32 = 1 << (19 - 1);

const NETLINK_GROUPS_BASE: u32 =
    RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE;
const NETLINK_RCVBUF_SIZE: libc::c_int = 1 << 20;

pub const ERR_NETLINK_BANNED: &str = "netlink socket in Android is banned by Google, \
use the root or system (ADB) user to run sing-box, \
or switch to the sing-box Android graphical interface client";

static NL_SEQ_COUNTER: AtomicU32 = AtomicU32::new(1);

struct ActiveNetlinkMonitor {
    nl_fd: libc::c_int,
    wakeup: Arc<WakeupPipe>,
    worker: JoinHandle<()>,
    coalescer: Arc<BurstCoalescer>,
}

/// Netlink `NETLINK_ROUTE` implementation of [`NetworkUpdateMonitor`] (`monitor_linux.go`).
pub(super) struct PlatformNetworkUpdateMonitor {
    callbacks: Arc<CallbackRegistry<NetworkUpdateCallback>>,
    logger: Arc<dyn Logger>,
    state: Mutex<Option<ActiveNetlinkMonitor>>,
    closed: AtomicBool,
}

impl PlatformNetworkUpdateMonitor {
    pub(super) fn new(logger: Arc<dyn Logger>) -> Result<Self> {
        #[cfg(target_os = "android")]
        {
            // Probe whether Google's SELinux policy blocks AF_NETLINK (`monitor_linux.go`).
            let probe_fd = unsafe {
                libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                    libc::NETLINK_ROUTE,
                )
            };
            if probe_fd < 0 {
                return Err(TunError::other(ERR_NETLINK_BANNED));
            }
            let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            let bind_rc = unsafe {
                libc::bind(
                    probe_fd,
                    (&addr as *const libc::sockaddr_nl).cast(),
                    std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            unsafe {
                libc::close(probe_fd);
            }
            if bind_rc != 0 {
                return Err(TunError::other(ERR_NETLINK_BANNED));
            }
        }

        Ok(Self {
            callbacks: Arc::new(CallbackRegistry::new()),
            logger,
            state: Mutex::new(None),
            closed: AtomicBool::new(false),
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
        self.closed.store(false, Ordering::Release);

        let nl_fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                libc::NETLINK_ROUTE,
            )
        };
        if nl_fd < 0 {
            let err = std::io::Error::last_os_error();
            return Err(TunError::other(format!("create netlink socket: {err}")));
        }

        let mut groups = NETLINK_GROUPS_BASE;
        if cfg!(target_os = "android") {
            groups |= RTMGRP_IPV4_RULE | RTNLGRP_IPV6_RULE_MASK;
        }

        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        addr.nl_groups = groups;

        let bind_rc = unsafe {
            libc::bind(
                nl_fd,
                (&addr as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if bind_rc != 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::close(nl_fd);
            }
            // gVisor rejects multicast netlink groups with EOPNOTSUPP / EACCES (`monitor_linux.go`).
            if matches!(
                err.raw_os_error(),
                Some(libc::EOPNOTSUPP) | Some(libc::EACCES)
            ) {
                return Ok(());
            }
            return Err(TunError::other(format!("subscribe netlink groups: {err}")));
        }

        let rcv_rc = unsafe {
            libc::setsockopt(
                nl_fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUFFORCE,
                (&NETLINK_RCVBUF_SIZE as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rcv_rc != 0 {
            let _ = unsafe {
                libc::setsockopt(
                    nl_fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    (&NETLINK_RCVBUF_SIZE as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
        }

        let wakeup = match WakeupPipe::new() {
            Ok(p) => Arc::new(p),
            Err(err) => {
                unsafe {
                    libc::close(nl_fd);
                }
                return Err(err.into());
            }
        };

        let callbacks = Arc::clone(&self.callbacks);
        let coalescer = Arc::new(BurstCoalescer::new(Duration::from_secs(1), move || {
            for cb in callbacks.snapshot() {
                cb();
            }
        }));

        let thread_wakeup = Arc::clone(&wakeup);
        let thread_coalescer = Arc::clone(&coalescer);
        let thread_logger = Arc::clone(&self.logger);
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as usize;

        let worker = match thread::Builder::new()
            .name("sing-tun-netlink".into())
            .spawn(move || {
                let mut buf = vec![0u8; page_size];
                loop {
                    match poll_with_wakeup(nl_fd, thread_wakeup.read_fd()) {
                        Ok(false) => break,
                        Ok(true) => {
                            let mut saw_event = false;
                            loop {
                                let n = unsafe {
                                    libc::recv(nl_fd, buf.as_mut_ptr().cast(), buf.len(), 0)
                                };
                                if n > 0 {
                                    saw_event = true;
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
                                // `monitor_linux.go:100`: ENOBUFS must NOT terminate the loop;
                                // instead trigger an update and continue reading!
                                if err.raw_os_error() == Some(libc::ENOBUFS) {
                                    saw_event = true;
                                    continue;
                                }
                                thread_logger.error(&format!("read netlink socket: {err}"));
                                return;
                            }
                            if saw_event {
                                thread_coalescer.notify();
                            }
                        }
                        Err(err) => {
                            thread_logger.error(&format!("poll netlink socket: {err}"));
                            break;
                        }
                    }
                }
            }) {
            Ok(h) => h,
            Err(err) => {
                unsafe {
                    libc::close(nl_fd);
                }
                coalescer.close();
                return Err(std::io::Error::other(err).into());
            }
        };

        *guard = Some(ActiveNetlinkMonitor {
            nl_fd,
            wakeup,
            worker,
            coalescer,
        });
        Ok(())
    }

    fn close(&self) -> Result<()> {
        if self.closed.swap(true, Ordering::AcqRel) {
            return Err(TunError::Closed);
        }
        if let Some(active) = self.state.lock().take() {
            active.wakeup.wake();
            if active.worker.thread().id() != thread::current().id() {
                let _ = active.worker.join();
            }
            unsafe {
                libc::close(active.nl_fd);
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
    override_android_vpn: bool,
) -> Result<(NetInterface, Vec<IpAddr>, Option<bool>)> {
    #[cfg(target_os = "android")]
    {
        let rules =
            netlink_dump_rules().map_err(|e| TunError::other(format!("list rules: {e}")))?;
        let (iface, vpn_enabled) = select_android_default_interface(
            &rules,
            |_table| {
                netlink_dump_routes().map_err(|e| TunError::other(format!("list routes: {e}")))
            },
            finder,
            my_interfaces,
            override_android_vpn,
        )?;
        let updated = finder.by_index(iface.index).unwrap_or(iface);
        Ok((updated, Vec::new(), Some(vpn_enabled)))
    }

    #[cfg(not(target_os = "android"))]
    {
        let _ = override_android_vpn;
        match netlink_dump_routes() {
            Ok(routes) => {
                let iface = select_linux_default_interface(&routes, finder, my_interfaces)?;
                let updated = finder.by_index(iface.index).unwrap_or(iface);
                Ok((updated, Vec::new(), None))
            }
            Err(err) => {
                if let Some(iface) =
                    find_default_interface_by_udp_connect(finder, my_interfaces, false)
                {
                    let updated = finder.by_index(iface.index).unwrap_or(iface);
                    return Ok((updated, Vec::new(), None));
                }
                Err(TunError::other(format!("list routes: {err}")))
            }
        }
    }
}

fn netlink_dump_raw(nlmsg_type: u16) -> Result<Vec<Vec<u8>>> {
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    struct FdGuard(libc::c_int);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.0);
            }
        }
    }
    let _guard = FdGuard(fd);

    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    if unsafe {
        libc::bind(
            fd,
            (&addr as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error().into());
    }

    let seq = NL_SEQ_COUNTER.fetch_add(1, Ordering::Relaxed);
    let req = build_netlink_dump_request(nlmsg_type, seq);
    if unsafe { libc::send(fd, req.as_ptr().cast(), req.len(), 0) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }

    let mut chunks = Vec::new();
    let mut buf = vec![0u8; 65536];
    loop {
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err.into());
        }
        if n == 0 {
            break;
        }
        chunks.push(buf[..n as usize].to_vec());

        // Check whether this datagram contained NLMSG_DONE or NLMSG_ERROR.
        let mut cursor = &buf[..n as usize];
        let mut saw_end = false;
        while cursor.len() >= 16 {
            let len = u32::from_ne_bytes([cursor[0], cursor[1], cursor[2], cursor[3]]) as usize;
            if len < 16 || len > cursor.len() {
                break;
            }
            let mtype = u16::from_ne_bytes([cursor[4], cursor[5]]);
            if mtype == 2 || mtype == 3 {
                saw_end = true;
                break;
            }
            let step = ((len + 3) & !3).min(cursor.len());
            cursor = &cursor[step..];
        }
        if saw_end {
            break;
        }
    }

    Ok(chunks)
}

fn netlink_dump_routes() -> Result<Vec<NetlinkRoute>> {
    let chunks = netlink_dump_raw(LINUX_RTM_GETROUTE)?;
    let mut all = Vec::new();
    for chunk in &chunks {
        let (part, done) = parse_netlink_routes_chunk(chunk)?;
        all.extend(part);
        if done {
            break;
        }
    }
    Ok(all)
}

#[cfg(target_os = "android")]
fn netlink_dump_rules() -> Result<Vec<NetlinkRule>> {
    let chunks = netlink_dump_raw(LINUX_RTM_GETRULE)?;
    let mut all = Vec::new();
    for chunk in &chunks {
        let (part, done) = parse_netlink_rules_chunk(chunk)?;
        all.extend(part);
        if done {
            break;
        }
    }
    Ok(all)
}

#[cfg(not(target_os = "android"))]
#[allow(dead_code)]
fn _unused_rule_imports() {
    let _ = (
        LINUX_RTM_GETRULE,
        parse_netlink_rules_chunk as fn(&[u8]) -> Result<(Vec<NetlinkRule>, bool)>,
        select_android_default_interface::<fn(u32) -> Result<Vec<NetlinkRoute>>>,
    );
}
