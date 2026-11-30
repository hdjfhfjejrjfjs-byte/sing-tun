//! Native Linux / Android `/dev/net/tun` device (`tun_linux.go`, `tun_linux_flags.go`, `cleanup_linux.go`).

use std::any::Any;
use std::ffi::{CStr, CString};
use std::fs;
use std::io::{self, Read, Write};
use std::mem;
use std::os::fd::RawFd;
use std::path::Path;
use std::process::Command;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};
use std::thread;

use parking_lot::Mutex;
use rand::Rng;
use sing_tun_core::{
    CallbackToken, LinuxTUN, Options, Result, TargetOs, Tun, TunError,
    DEFAULT_IPROUTE2_AUTO_REDIRECT_FALLBACK_RULE_INDEX, DEFAULT_IPROUTE2_RULE_INDEX,
    DNS_MODE_DISABLED, FLAG_ANDROID_VPN_UPDATE,
};

use super::netlink::{
    build_linux_policy_rules, build_linux_routes, decode_link_index, decode_rule_summaries,
    encode_addr_msg, encode_get_link_by_name, encode_get_rules_dump, encode_route_msg,
    encode_rule_msg, encode_set_link_mtu, encode_set_link_up, LinuxPolicyRule, FR_ACT_UNREACHABLE,
    LINUX_AF_INET6, LINUX_AF_UNSPEC, NLMSG_DONE, NLMSG_ERROR, REDIRECT_ROUTE_RULE_PRIORITY,
};
use crate::offload::{
    gso_split, parse_virtio_read, GroTable, GsoOptions, OffloadError, GSO_MAX_SIZE,
    IDEAL_BATCH_SIZE, VIRTIO_NET_HDR_LEN,
};

// `<linux/if_tun.h>` & `<linux/sockios.h>` & `<linux/ethtool.h>`
const IFF_TUN: u16 = 0x0001;
const IFF_MULTI_QUEUE: u16 = 0x0100;
const IFF_NO_PI: u16 = 0x1000;
const IFF_VNET_HDR: u16 = 0x4000;

const TUNSETIFF: libc::Ioctl = 0x4004_54cau32 as libc::Ioctl;
const TUNSETOFFLOAD: libc::Ioctl = 0x4004_54d0u32 as libc::Ioctl;
const TUNGETIFF: libc::Ioctl = 0x8004_54d2u32 as libc::Ioctl;

const TUN_F_CSUM: libc::c_uint = 0x01;
const TUN_F_TSO4: libc::c_uint = 0x02;
const TUN_F_TSO6: libc::c_uint = 0x04;
const TUN_F_USO4: libc::c_uint = 0x20;
const TUN_F_USO6: libc::c_uint = 0x40;

const TUN_TCP_OFFLOADS: libc::c_uint = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6;
const TUN_UDP_OFFLOADS: libc::c_uint = TUN_F_USO4 | TUN_F_USO6;

const SIOCETHTOOL_LINUX: libc::Ioctl = 0x8946u32 as libc::Ioctl;
const ETHTOOL_GRXCSUM: u32 = 0x0000_0014;
const ETHTOOL_SRXCSUM: u32 = 0x0000_0015;
const ETHTOOL_GTXCSUM: u32 = 0x0000_0016;
const ETHTOOL_STXCSUM: u32 = 0x0000_0017;

#[repr(C)]
struct IfreqFlags {
    ifr_name: [u8; libc::IFNAMSIZ],
    ifr_flags: u16,
    _pad: [u8; 22],
}

#[repr(C)]
struct EthtoolValue {
    cmd: u32,
    data: u32,
}

#[repr(C)]
struct IfreqData {
    ifr_name: [u8; libc::IFNAMSIZ],
    ifr_data: *mut EthtoolValue,
    _pad: [u8; 16],
}

fn tun_control_path() -> &'static CStr {
    if Path::new("/dev/tun").exists() {
        c"/dev/tun"
    } else {
        c"/dev/net/tun"
    }
}

/// Runs `f` inside the specified Linux network namespace (`netns_linux.go:execInNetworkNamespace`).
pub fn exec_in_netns<T, F>(net_ns: &str, f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    if net_ns.is_empty() {
        return f();
    }
    let ns_path = if net_ns.starts_with('/') {
        net_ns.to_string()
    } else {
        format!("/run/netns/{net_ns}")
    };
    let handle = thread::Builder::new()
        .name("sing-tun-netns".into())
        .spawn(move || -> Result<T> {
            let c_path = CString::new(ns_path.clone())
                .map_err(|_| TunError::invalid(format!("invalid netns path: {ns_path}")))?;
            // SAFETY: opening netns descriptor read-only + cloexec.
            let ns_fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            if ns_fd < 0 {
                return Err(io::Error::last_os_error().into());
            }
            // SAFETY: switching dedicated worker thread into target network namespace.
            let rc = unsafe { libc::setns(ns_fd, libc::CLONE_NEWNET) };
            let setns_err = if rc != 0 {
                Some(io::Error::last_os_error())
            } else {
                None
            };
            // SAFETY: close netns fd immediately after `setns`.
            unsafe {
                libc::close(ns_fd);
            }
            if let Some(err) = setns_err {
                return Err(err.into());
            }
            f()
        })
        .map_err(TunError::Io)?;

    handle
        .join()
        .map_err(|_| TunError::other("netns worker thread panicked"))?
}

struct NetlinkSocket {
    fd: RawFd,
    seq: AtomicU32,
}

impl NetlinkSocket {
    fn open() -> Result<Self> {
        // SAFETY: opening `AF_NETLINK` / `NETLINK_ROUTE` raw socket.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: zero-initialized `sockaddr_nl` binds kernel-assigned port id.
        let mut local: libc::sockaddr_nl = unsafe { mem::zeroed() };
        local.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // SAFETY: binding valid netlink socket.
        let rc = unsafe {
            libc::bind(
                fd,
                (&local as *const libc::sockaddr_nl).cast(),
                mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            // SAFETY: close fd on bind error.
            unsafe {
                libc::close(fd);
            }
            return Err(err.into());
        }
        Ok(Self {
            fd,
            seq: AtomicU32::new(1),
        })
    }

    fn next_seq(&self) -> u32 {
        self.seq.fetch_add(1, Ordering::Relaxed)
    }

    fn request(&self, msg: &[u8], is_dump: bool) -> Result<Vec<u8>> {
        // SAFETY: sending Netlink request buffer on bound `AF_NETLINK` socket.
        let sent = unsafe { libc::send(self.fd, msg.as_ptr().cast(), msg.len(), 0) };
        if sent < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut all = Vec::new();
        let mut buf = vec![0u8; 32768];
        loop {
            // SAFETY: receiving Netlink reply frames into `buf`.
            let n = unsafe { libc::recv(self.fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err.into());
            }
            if n == 0 {
                break;
            }
            let chunk = &buf[..n as usize];
            all.extend_from_slice(chunk);

            let mut offset = 0usize;
            let mut done = false;
            while offset + 16 <= chunk.len() {
                let len = u32::from_ne_bytes([
                    chunk[offset],
                    chunk[offset + 1],
                    chunk[offset + 2],
                    chunk[offset + 3],
                ]) as usize;
                if len < 16 || offset + len > chunk.len() {
                    break;
                }
                let nl_type = u16::from_ne_bytes([chunk[offset + 4], chunk[offset + 5]]);
                if nl_type == NLMSG_ERROR && len >= 20 {
                    let code = i32::from_ne_bytes([
                        chunk[offset + 16],
                        chunk[offset + 17],
                        chunk[offset + 18],
                        chunk[offset + 19],
                    ]);
                    if code < 0 {
                        return Err(io::Error::from_raw_os_error(-code).into());
                    }
                    done = true;
                    break;
                }
                if nl_type == NLMSG_DONE {
                    done = true;
                    break;
                }
                offset += (len + 3) & !3;
            }
            if done || !is_dump {
                break;
            }
        }
        Ok(all)
    }

    fn link_by_name(&self, name: &str) -> Result<u32> {
        let req = encode_get_link_by_name(name, self.next_seq());
        let resp = self.request(&req, false)?;
        decode_link_index(&resp)
    }
}

impl Drop for NetlinkSocket {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: `fd` owned by `NetlinkSocket`.
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}

struct ReadOffloadState {
    read_buffer: Vec<u8>,
    pending_payload: Option<Vec<u8>>,
    pending_options: GsoOptions,
    pending_segment: usize,
}

struct WriteOffloadState {
    gro_table: GroTable,
    to_write: Vec<usize>,
}

/// Native Linux / Android TUN device implementing [`Tun`] and [`LinuxTUN`]
/// (`tun_linux.go:NativeTun`).
pub struct NativeLinuxTun {
    tun_fd: AtomicI32,
    multi_queue: bool,
    vnet_hdr: AtomicBool,
    is_socket_fd: bool,
    tx_checksum_offload: bool,
    closed: AtomicBool,
    options: Mutex<Options>,
    interface_callback: Mutex<Option<CallbackToken>>,
    read_state: Mutex<ReadOffloadState>,
    write_state: Mutex<WriteOffloadState>,
}

impl std::fmt::Debug for NativeLinuxTun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeLinuxTun")
            .field("tun_fd", &self.tun_fd.load(Ordering::Relaxed))
            .field("multi_queue", &self.multi_queue)
            .field("vnet_hdr", &self.vnet_hdr.load(Ordering::Relaxed))
            .field("closed", &self.closed.load(Ordering::Relaxed))
            .finish()
    }
}

impl NativeLinuxTun {
    /// Opens `/dev/net/tun` (or `/dev/tun` on Android) or wraps `options.file_descriptor`
    /// (`tun_linux.go:New`).
    pub fn new(options: Options) -> Result<Self> {
        if options.file_descriptor <= 0 {
            let net_ns = options.net_ns.clone();
            exec_in_netns(&net_ns, move || Self::open_and_configure(options))
        } else {
            let fd = options.file_descriptor;
            let _ = set_nonblock(fd);
            let is_socket_fd = check_is_socket(fd);
            let tun = Self {
                tun_fd: AtomicI32::new(fd),
                multi_queue: false,
                vnet_hdr: AtomicBool::new(false),
                is_socket_fd,
                tx_checksum_offload: false,
                closed: AtomicBool::new(false),
                options: Mutex::new(options.clone()),
                interface_callback: Mutex::new(None),
                read_state: Mutex::new(ReadOffloadState {
                    read_buffer: Vec::new(),
                    pending_payload: None,
                    pending_options: GsoOptions::default(),
                    pending_segment: 0,
                }),
                write_state: Mutex::new(WriteOffloadState {
                    gro_table: GroTable::new(),
                    to_write: Vec::new(),
                }),
            };
            if options.gso {
                if let Err(err) = tun.enable_gso(&options) {
                    options.logger.warn(&err.to_string());
                }
            }
            Ok(tun)
        }
    }

    fn open_and_configure(options: Options) -> Result<Self> {
        let (tun_fd, multi_queue) =
            open_tun_with_mq(&options.name, options.gso, options.multi_queue)?;
        let nl = match NetlinkSocket::open() {
            Ok(nl) => nl,
            Err(err) => {
                // SAFETY: close newly opened `tun_fd` on error.
                unsafe {
                    libc::close(tun_fd);
                }
                return Err(err);
            }
        };
        let link_index = match nl.link_by_name(&options.name) {
            Ok(idx) => idx,
            Err(err) => {
                // SAFETY: close newly opened `tun_fd` on error.
                unsafe {
                    libc::close(tun_fd);
                }
                return Err(err);
            }
        };

        let mut tx_csum = false;
        let cfg_res: Result<()> = (|| {
            let mtu = if options.mtu == 0 { 1500 } else { options.mtu };
            let mtu_req = encode_set_link_mtu(link_index, mtu, nl.next_seq());
            match nl.request(&mtu_req, false) {
                Ok(_) => {}
                Err(TunError::Io(ref e)) if e.raw_os_error() == Some(libc::EPERM) => {
                    return Ok(());
                }
                Err(e) => return Err(e),
            }

            if !options.exp_external_configuration {
                for &addr4 in &options.inet4_address {
                    let req = encode_addr_msg(link_index, addr4, true, nl.next_seq());
                    if let Err(err) = nl.request(&req, false) {
                        if !is_errno(&err, libc::EEXIST) {
                            return Err(err);
                        }
                    }
                }
                for &addr6 in &options.inet6_address {
                    let req = encode_addr_msg(link_index, addr6, true, nl.next_seq());
                    if let Err(err) = nl.request(&req, false) {
                        if !is_errno(&err, libc::EEXIST) {
                            return Err(err);
                        }
                    }
                }
            }

            if let Ok(false) = check_checksum_offload(&options.name, ETHTOOL_GRXCSUM) {
                let _ = set_checksum_offload(&options.name, ETHTOOL_SRXCSUM);
            }
            if options.tx_checksum_offload {
                let enabled = check_checksum_offload(&options.name, ETHTOOL_GTXCSUM)?;
                if !enabled {
                    set_checksum_offload(&options.name, ETHTOOL_STXCSUM)?;
                }
                tx_csum = true;
            }
            Ok(())
        })();

        if let Err(err) = cfg_res {
            // SAFETY: close `tun_fd` on configuration failure.
            unsafe {
                libc::close(tun_fd);
            }
            return Err(err);
        }

        let is_socket_fd = check_is_socket(tun_fd);
        let tun = Self {
            tun_fd: AtomicI32::new(tun_fd),
            multi_queue,
            vnet_hdr: AtomicBool::new(false),
            is_socket_fd,
            tx_checksum_offload: tx_csum,
            closed: AtomicBool::new(false),
            options: Mutex::new(options.clone()),
            interface_callback: Mutex::new(None),
            read_state: Mutex::new(ReadOffloadState {
                read_buffer: Vec::new(),
                pending_payload: None,
                pending_options: GsoOptions::default(),
                pending_segment: 0,
            }),
            write_state: Mutex::new(WriteOffloadState {
                gro_table: GroTable::new(),
                to_write: Vec::new(),
            }),
        };

        if options.gso {
            if let Err(err) = tun.enable_gso(&options) {
                options.logger.warn(&err.to_string());
            }
        }
        Ok(tun)
    }

    /// Underlying TUN file descriptor (`-1` once closed).
    #[inline]
    pub fn raw_fd(&self) -> RawFd {
        self.tun_fd.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_multi_queue(&self) -> bool {
        self.multi_queue
    }

    /// Opens an additional queue file descriptor on a multi-queue TUN interface (`NativeTun.openQueue`).
    pub fn open_queue(&self) -> Result<RawFd> {
        if !self.multi_queue {
            return Err(TunError::other("tun device is not multi-queue"));
        }
        let opts = self.options.lock().clone();
        let mut flags = IFF_TUN | IFF_NO_PI | IFF_MULTI_QUEUE;
        if opts.gso {
            flags |= IFF_VNET_HDR;
        }
        let name = opts.name.clone();
        exec_in_netns(&opts.net_ns, move || open_tun_fd(&name, flags))
    }

    fn enable_gso(&self, options: &Options) -> Result<()> {
        let fd = self.raw_fd();
        if !check_vnet_hdr_enabled(fd, &options.name)? {
            return Err(TunError::other("enable offload: IFF_VNET_HDR not enabled"));
        }
        self.vnet_hdr.store(true, Ordering::Release);
        let mut ws = self.write_state.lock();
        if let Err(err) = set_tcp_offload(fd) {
            if !(is_errno(&err, libc::EPERM) && options.file_descriptor != 0) {
                options
                    .logger
                    .warn(&format!("enable offload: set tcp offload: {err}"));
                ws.gro_table.flags.tcp_enabled = false;
                ws.gro_table.flags.udp_enabled = false;
            }
        } else if let Err(err) = set_udp_offload(fd) {
            options
                .logger
                .warn(&format!("enable offload: set udp offload: {err}"));
            ws.gro_table.flags.udp_enabled = false;
        }
        Ok(())
    }

    fn read_fd_blocking(&self, dst: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.closed.load(Ordering::Acquire) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
            }
            let fd = self.raw_fd();
            if fd < 0 {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
            }
            // SAFETY: `read` into valid `dst`.
            let n = unsafe { libc::read(fd, dst.as_mut_ptr().cast(), dst.len()) };
            if n > 0 {
                return Ok(n as usize);
            }
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(code) if code == libc::EAGAIN || code == libc::EWOULDBLOCK => {
                    let mut pfd = libc::pollfd {
                        fd,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    // SAFETY: polling single valid `fd` with 250ms timeout so `close()` is noticed promptly.
                    let rc = unsafe { libc::poll(&mut pfd, 1, 250) };
                    if rc < 0 {
                        let perr = io::Error::last_os_error();
                        if perr.raw_os_error() == Some(libc::EINTR) {
                            continue;
                        }
                        return Err(perr);
                    }
                    if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                        return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
                    }
                }
                Some(libc::EBADF) => {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
                }
                _ => return Err(err),
            }
        }
    }

    fn read_fd_nonblocking(&self, dst: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.closed.load(Ordering::Acquire) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
            }
            let fd = self.raw_fd();
            if fd < 0 {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
            }
            // SAFETY: non-blocking `read` into valid `dst`.
            let n = unsafe { libc::read(fd, dst.as_mut_ptr().cast(), dst.len()) };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(code) if code == libc::EAGAIN || code == libc::EWOULDBLOCK => return Ok(0),
                Some(libc::EBADF) => {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
                }
                _ => return Err(err),
            }
        }
    }

    /// Writes a single frame to `tun_fd`, tolerating `ENOBUFS` / `EAGAIN` without fatal error (`79ed065`).
    fn write_single_frame(&self, frame: &[u8]) -> Result<usize> {
        loop {
            if self.closed.load(Ordering::Acquire) {
                return Err(TunError::Closed);
            }
            let fd = self.raw_fd();
            if fd < 0 {
                return Err(TunError::Closed);
            }
            // SAFETY: `write` from valid immutable `frame`.
            let n = unsafe { libc::write(fd, frame.as_ptr().cast(), frame.len()) };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                // `79ed065` fix: tolerate transient skb/backlog exhaustion (`ENOBUFS` / `EAGAIN`)
                // by dropping the packet cleanly without resetting connections.
                Some(code)
                    if code == libc::ENOBUFS
                        || code == libc::EAGAIN
                        || code == libc::EWOULDBLOCK =>
                {
                    return Ok(0);
                }
                Some(libc::EBADF) => return Err(TunError::Closed),
                _ => return Err(err.into()),
            }
        }
    }

    /// Sends multiple frames in a single `sendmmsg` syscall when backed by a socket FD,
    /// tolerating `ENOBUFS` / `EAGAIN` (`79ed065`).
    fn write_mmsg_frames(&self, frames: &[&[u8]]) -> Option<Result<usize>> {
        if !self.is_socket_fd || frames.is_empty() {
            return None;
        }
        let fd = self.raw_fd();
        if fd < 0 {
            return Some(Err(TunError::Closed));
        }
        let mut iovecs: Vec<libc::iovec> = frames
            .iter()
            .map(|s| libc::iovec {
                iov_base: s.as_ptr().cast_mut().cast(),
                iov_len: s.len(),
            })
            .collect();
        // SAFETY: `mmsghdr` is a repr(C) POD struct.
        let mut hdrs: Vec<libc::mmsghdr> = iovecs
            .iter_mut()
            .map(|iov| {
                let mut h: libc::mmsghdr = unsafe { mem::zeroed() };
                h.msg_hdr.msg_iov = iov;
                h.msg_hdr.msg_iovlen = 1;
                h
            })
            .collect();

        // SAFETY: `sendmmsg` on valid socket `fd` with `MSG_DONTWAIT`.
        let sent = unsafe {
            libc::sendmmsg(
                fd,
                hdrs.as_mut_ptr(),
                hdrs.len() as libc::c_uint,
                libc::MSG_DONTWAIT as _,
            )
        };
        if sent >= 0 {
            let total_bytes: usize = hdrs[..sent as usize]
                .iter()
                .map(|h| h.msg_len as usize)
                .sum();
            return Some(Ok(total_bytes));
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::ENOTSOCK) => None,
            Some(code)
                if code == libc::ENOBUFS || code == libc::EAGAIN || code == libc::EWOULDBLOCK =>
            {
                Some(Ok(0))
            }
            Some(libc::EBADF) => Some(Err(TunError::Closed)),
            _ => Some(Err(err.into())),
        }
    }

    /// Receives multiple datagrams via `recvmmsg` when `tun_fd` is a socket and `!vnet_hdr`.
    fn read_mmsg_frames(
        &self,
        buffers: &mut [Vec<u8>],
        offset: usize,
        read_n: &mut [usize],
    ) -> Option<Result<usize>> {
        if !self.is_socket_fd || buffers.is_empty() {
            return None;
        }
        let count = buffers.len().min(read_n.len());
        let fd = self.raw_fd();
        if fd < 0 {
            return Some(Err(TunError::Closed));
        }
        for buf in &mut buffers[..count] {
            if buf.len() < offset + 2048 {
                buf.resize(offset + GSO_MAX_SIZE, 0);
            }
        }
        let mut iovecs: Vec<libc::iovec> = buffers[..count]
            .iter_mut()
            .map(|b| {
                let slice = &mut b[offset..];
                libc::iovec {
                    iov_base: slice.as_mut_ptr().cast(),
                    iov_len: slice.len(),
                }
            })
            .collect();
        // SAFETY: `mmsghdr` is a repr(C) POD struct.
        let mut hdrs: Vec<libc::mmsghdr> = iovecs
            .iter_mut()
            .map(|iov| {
                let mut h: libc::mmsghdr = unsafe { mem::zeroed() };
                h.msg_hdr.msg_iov = iov;
                h.msg_hdr.msg_iovlen = 1;
                h
            })
            .collect();

        // SAFETY: `recvmmsg` with `MSG_WAITFORONE` blocks for first packet and drains remaining immediately.
        let rcvd = unsafe {
            libc::recvmmsg(
                fd,
                hdrs.as_mut_ptr(),
                hdrs.len() as libc::c_uint,
                libc::MSG_WAITFORONE as _,
                ptr::null_mut(),
            )
        };
        if rcvd >= 0 {
            let rcvd = rcvd as usize;
            for (dst_len, hdr) in read_n.iter_mut().zip(&hdrs[..rcvd]) {
                *dst_len = hdr.msg_len as usize;
            }
            return Some(Ok(rcvd));
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::ENOTSOCK) => None,
            Some(libc::EBADF) => Some(Err(TunError::Closed)),
            _ => Some(Err(err.into())),
        }
    }
}

impl Read for NativeLinuxTun {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.vnet_hdr.load(Ordering::Acquire) {
            return self.read_fd_blocking(buf);
        }
        let mut bufs = vec![vec![0u8; buf.len()]];
        let mut sizes = [0usize; 1];
        let count =
            LinuxTUN::batch_read(self, &mut bufs, 0, &mut sizes).map_err(io::Error::from)?;
        if count == 0 {
            return Ok(0);
        }
        let n = sizes[0].min(buf.len());
        buf[..n].copy_from_slice(&bufs[0][..n]);
        Ok(n)
    }
}

impl Write for NativeLinuxTun {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.vnet_hdr.load(Ordering::Acquire) {
            let mut framed = Vec::with_capacity(VIRTIO_NET_HDR_LEN + buf.len());
            framed.resize(VIRTIO_NET_HDR_LEN, 0);
            framed.extend_from_slice(buf);
            let slices = [framed.as_slice()];
            LinuxTUN::batch_write(self, &slices, VIRTIO_NET_HDR_LEN).map_err(io::Error::from)?;
            return Ok(buf.len());
        }
        let _ = self.write_single_frame(buf).map_err(io::Error::from)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Tun for NativeLinuxTun {
    fn name(&self) -> Result<String> {
        let fd = self.raw_fd();
        if fd < 0 {
            return Err(TunError::Closed);
        }
        let mut ifr = IfreqFlags {
            ifr_name: [0; libc::IFNAMSIZ],
            ifr_flags: 0,
            _pad: [0; 22],
        };
        // SAFETY: `TUNGETIFF` populates `ifr.ifr_name`.
        if unsafe { libc::ioctl(fd, TUNGETIFF, &mut ifr) } == 0 {
            if let Ok(cstr) = CStr::from_bytes_until_nul(&ifr.ifr_name) {
                return Ok(cstr.to_string_lossy().into_owned());
            }
        }
        let opts = self.options.lock();
        if !opts.name.is_empty() {
            Ok(opts.name.clone())
        } else {
            Err(io::Error::last_os_error().into())
        }
    }

    fn start(&self) -> Result<()> {
        let mut opts = self.options.lock().clone();
        if opts.file_descriptor <= 0 {
            if !opts.exp_external_configuration && opts.net_ns.is_empty() {
                if let Some(monitor) = &opts.interface_monitor {
                    monitor.register_my_interface(&opts.name);
                }
            }
            let mut opts_for_ns = opts.clone();
            let updated_table = exec_in_netns(&opts.net_ns, move || {
                start_netlink_and_routes(&mut opts_for_ns)?;
                Ok(opts_for_ns.iproute2_table_index)
            })?;
            opts.iproute2_table_index = updated_table;
            *self.options.lock() = opts.clone();

            if opts.auto_route && matches!(TargetOs::current(), TargetOs::Android) {
                if let Some(monitor) = opts.interface_monitor.clone() {
                    let opts_cb = opts.clone();
                    let tok =
                        monitor.register_callback(std::sync::Arc::new(move |_iface, flags| {
                            if (flags & FLAG_ANDROID_VPN_UPDATE) == 0 {
                                return;
                            }
                            let o = opts_cb.clone();
                            let _ = exec_in_netns(&o.net_ns, move || {
                                let nl = NetlinkSocket::open()?;
                                let _ = unset_rules_nl(&nl, &o);
                                set_rules_nl(&nl, &o)
                            });
                        }));
                    *self.interface_callback.lock() = Some(tok);
                }
            }
        }
        Ok(())
    }

    fn close(&self) -> Result<()> {
        if self.closed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let opts = self.options.lock().clone();
        if let Some(tok) = self.interface_callback.lock().take() {
            if let Some(monitor) = &opts.interface_monitor {
                monitor.unregister_callback(tok);
            }
        }

        let mut teardown_res = Ok(());
        if !opts.exp_external_configuration {
            if opts.dns_mode_or_default() != DNS_MODE_DISABLED && opts.net_ns.is_empty() {
                unset_systemd_resolved(&opts.name);
            }
            let opts_ns = opts.clone();
            teardown_res = exec_in_netns(&opts.net_ns, move || {
                if opts_ns.file_descriptor > 0 {
                    return Ok(());
                }
                let nl = NetlinkSocket::open()?;
                unset_addresses_nl(&nl, &opts_ns);
                let r1 = unset_routes_nl(&nl, &opts_ns);
                let r2 = unset_rules_nl(&nl, &opts_ns);
                r1.and(r2)
            });
        }

        let fd = self.tun_fd.swap(-1, Ordering::AcqRel);
        let fd_res = if fd >= 0 {
            // SAFETY: `fd` owned by `NativeLinuxTun` and swapped to -1 once.
            if unsafe { libc::close(fd) } != 0 {
                Err(TunError::Io(io::Error::last_os_error()))
            } else {
                Ok(())
            }
        } else {
            Ok(())
        };

        teardown_res.and(fd_res)
    }

    fn update_route_options(&self, tun_options: &Options) -> Result<()> {
        let prev = self.options.lock().clone();
        if prev.file_descriptor > 0 {
            return Ok(());
        }
        if prev.exp_external_configuration || !prev.auto_route {
            *self.options.lock() = tun_options.clone();
            return Ok(());
        }
        let next = tun_options.clone();
        let net_ns = prev.net_ns.clone();
        exec_in_netns(&net_ns, move || {
            let nl = NetlinkSocket::open()?;
            unset_routes_nl(&nl, &prev)?;
            set_routes_nl(&nl, &next)
        })?;
        *self.options.lock() = tun_options.clone();
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl LinuxTUN for NativeLinuxTun {
    fn front_headroom(&self) -> usize {
        if self.vnet_hdr.load(Ordering::Acquire) {
            VIRTIO_NET_HDR_LEN
        } else {
            0
        }
    }

    fn batch_size(&self) -> usize {
        if self.vnet_hdr.load(Ordering::Acquire) || self.is_socket_fd {
            IDEAL_BATCH_SIZE
        } else {
            1
        }
    }

    fn batch_read(
        &self,
        buffers: &mut [Vec<u8>],
        offset: usize,
        read_n: &mut [usize],
    ) -> Result<usize> {
        let max_packets = buffers.len().min(read_n.len());
        if max_packets == 0 {
            return Ok(0);
        }
        if !self.vnet_hdr.load(Ordering::Acquire) {
            if let Some(res) = self.read_mmsg_frames(buffers, offset, read_n) {
                return res;
            }
            if buffers[0].len() < offset + 2048 {
                buffers[0].resize(offset + GSO_MAX_SIZE, 0);
            }
            let n = self.read_fd_blocking(&mut buffers[0][offset..])?;
            read_n[0] = n;
            return Ok(1);
        }

        let mut rs = self.read_state.lock();
        if rs.read_buffer.is_empty() {
            rs.read_buffer.resize(VIRTIO_NET_HDR_LEN + GSO_MAX_SIZE, 0);
        }
        let mut used = 0usize;
        while used < max_packets {
            if rs.pending_payload.is_none() {
                let read_len = if used == 0 {
                    self.read_fd_blocking(&mut rs.read_buffer)?
                } else {
                    match self.read_fd_nonblocking(&mut rs.read_buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    }
                };
                match parse_virtio_read(&rs.read_buffer[..read_len]) {
                    Ok((payload, opts)) => {
                        rs.pending_payload = Some(payload.to_vec());
                        rs.pending_options = opts;
                        rs.pending_segment = 0;
                    }
                    Err(_) => continue,
                }
            }

            let payload = rs.pending_payload.as_ref().expect("pending_payload set");
            match gso_split(
                payload,
                rs.pending_options,
                rs.pending_segment,
                &mut buffers[used..max_packets],
                &mut read_n[used..max_packets],
                offset,
            ) {
                Ok(count) => {
                    used += count;
                    rs.pending_payload = None;
                }
                Err(OffloadError::TooManySegments { populated }) => {
                    used += populated;
                    rs.pending_segment += populated;
                    break;
                }
                Err(_) => {
                    rs.pending_payload = None;
                }
            }
        }
        Ok(used)
    }

    fn batch_write(&self, buffers: &[&[u8]], offset: usize) -> Result<usize> {
        if buffers.is_empty() {
            return Ok(0);
        }
        if !self.vnet_hdr.load(Ordering::Acquire) {
            let trimmed: Vec<&[u8]> = buffers
                .iter()
                .filter_map(|b| b.get(offset..))
                .filter(|s| !s.is_empty())
                .collect();
            if let Some(res) = self.write_mmsg_frames(&trimmed) {
                return res;
            }
            let mut total = 0usize;
            for frame in trimmed {
                total += self.write_single_frame(frame)?;
            }
            return Ok(total);
        }

        let mut ws = self.write_state.lock();
        let eff_offset = offset.max(VIRTIO_NET_HDR_LEN);
        let mut owned: Vec<Vec<u8>> = buffers
            .iter()
            .map(|b| {
                let pkt = b.get(offset..).unwrap_or(&[]);
                let mut v = Vec::with_capacity(eff_offset + pkt.len());
                v.resize(eff_offset, 0);
                v.extend_from_slice(pkt);
                v
            })
            .collect();

        let WriteOffloadState {
            gro_table,
            to_write,
        } = &mut *ws;
        to_write.clear();
        let gro_res = gro_table.handle_gro(&mut owned, eff_offset, to_write);
        gro_table.reset();
        gro_res?;

        let wire_start = eff_offset - VIRTIO_NET_HDR_LEN;
        let frames: Vec<&[u8]> = to_write
            .iter()
            .map(|&idx| &owned[idx][wire_start..])
            .collect();
        if let Some(res) = self.write_mmsg_frames(&frames) {
            return res;
        }

        let mut total = 0usize;
        for frame in frames {
            total += self.write_single_frame(frame)?;
        }
        Ok(total)
    }

    fn tx_checksum_offload(&self) -> bool {
        self.tx_checksum_offload
    }

    fn flush_dns_cache(&self) {
        let opts = self.options.lock().clone();
        if opts.file_descriptor != 0
            || opts.exp_external_configuration
            || opts.dns_mode_or_default() == DNS_MODE_DISABLED
            || !opts.net_ns.is_empty()
        {
            return;
        }
        let _ = thread::Builder::new()
            .name("sing-tun-resolvectl".into())
            .spawn(|| {
                let _ = Command::new("resolvectl").arg("flush-caches").status();
            });
    }
}

impl Drop for NativeLinuxTun {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

/// Cleans up leftover policy routing rules from a killed TUN instance (`cleanup_linux.go`).
pub fn cleanup_leftovers(mut options: Options) {
    if options.iproute2_rule_index == 0 {
        options.iproute2_rule_index = DEFAULT_IPROUTE2_RULE_INDEX;
    }
    if options.iproute2_auto_redirect_fallback_rule_index == 0 {
        options.iproute2_auto_redirect_fallback_rule_index =
            DEFAULT_IPROUTE2_AUTO_REDIRECT_FALLBACK_RULE_INDEX;
    }
    options.auto_route = true;
    options.file_descriptor = 0;
    if let Ok(nl) = NetlinkSocket::open() {
        let _ = unset_rules_nl(&nl, &options);
    }
}

fn is_errno(err: &TunError, errno: i32) -> bool {
    matches!(err, TunError::Io(e) if e.raw_os_error() == Some(errno))
}

fn check_is_socket(fd: RawFd) -> bool {
    // SAFETY: `fstat` on valid `fd` with zeroed `stat`.
    let mut st: libc::stat = unsafe { mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } == 0 {
        (st.st_mode & libc::S_IFMT) == libc::S_IFSOCK
    } else {
        false
    }
}

fn set_nonblock(fd: RawFd) -> io::Result<()> {
    // SAFETY: `fcntl` on valid `fd`.
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        if fl < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn copy_ifname(dst: &mut [u8; libc::IFNAMSIZ], name: &str) -> Result<()> {
    let bytes = name.as_bytes();
    if bytes.len() >= libc::IFNAMSIZ {
        return Err(TunError::invalid(format!(
            "interface name too long: {name}"
        )));
    }
    dst.fill(0);
    dst[..bytes.len()].copy_from_slice(bytes);
    Ok(())
}

fn open_tun_with_mq(name: &str, vnet_hdr: bool, multi_queue: bool) -> Result<(RawFd, bool)> {
    let mut flags = IFF_TUN | IFF_NO_PI;
    if vnet_hdr {
        flags |= IFF_VNET_HDR;
    }
    if multi_queue {
        match open_tun_fd(name, flags | IFF_MULTI_QUEUE) {
            Ok(fd) => return Ok((fd, true)),
            Err(err) if is_errno(&err, libc::EINVAL) => {}
            Err(err) => return Err(err),
        }
    }
    let fd = open_tun_fd(name, flags)?;
    Ok((fd, false))
}

fn open_tun_fd(name: &str, flags: u16) -> Result<RawFd> {
    let ctl = tun_control_path();
    // SAFETY: opening `/dev/net/tun` or `/dev/tun` with `O_RDWR | O_CLOEXEC`.
    let fd = unsafe { libc::open(ctl.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let mut ifr = IfreqFlags {
        ifr_name: [0; libc::IFNAMSIZ],
        ifr_flags: flags,
        _pad: [0; 22],
    };
    if let Err(err) = copy_ifname(&mut ifr.ifr_name, name) {
        // SAFETY: close `fd` on error.
        unsafe {
            libc::close(fd);
        }
        return Err(err);
    }
    // SAFETY: `TUNSETIFF` attaches/creates the TUN interface.
    if unsafe { libc::ioctl(fd, TUNSETIFF, &ifr) } < 0 {
        let err = io::Error::last_os_error();
        // SAFETY: close `fd` on ioctl error.
        unsafe {
            libc::close(fd);
        }
        return Err(err.into());
    }
    if let Err(err) = set_nonblock(fd) {
        // SAFETY: close `fd` on error.
        unsafe {
            libc::close(fd);
        }
        return Err(err.into());
    }
    Ok(fd)
}

fn check_vnet_hdr_enabled(fd: RawFd, name: &str) -> Result<bool> {
    let mut ifr = IfreqFlags {
        ifr_name: [0; libc::IFNAMSIZ],
        ifr_flags: 0,
        _pad: [0; 22],
    };
    copy_ifname(&mut ifr.ifr_name, name)?;
    // SAFETY: `TUNGETIFF` queries active TUN flags.
    if unsafe { libc::ioctl(fd, TUNGETIFF, &mut ifr) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok((ifr.ifr_flags & IFF_VNET_HDR) != 0)
}

fn set_tcp_offload(fd: RawFd) -> Result<()> {
    // SAFETY: `TUNSETOFFLOAD` takes integer bitmask by value.
    if unsafe { libc::ioctl(fd, TUNSETOFFLOAD, TUN_TCP_OFFLOADS as libc::c_ulong) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

fn set_udp_offload(fd: RawFd) -> Result<()> {
    let mask = (TUN_TCP_OFFLOADS | TUN_UDP_OFFLOADS) as libc::c_ulong;
    // SAFETY: `TUNSETOFFLOAD` takes integer bitmask by value.
    if unsafe { libc::ioctl(fd, TUNSETOFFLOAD, mask) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

fn check_checksum_offload(name: &str, cmd: u32) -> Result<bool> {
    // SAFETY: opening temporary IPv4 datagram socket for `SIOCETHTOOL`.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let mut val = EthtoolValue { cmd, data: 0 };
    let mut ifr = IfreqData {
        ifr_name: [0; libc::IFNAMSIZ],
        ifr_data: &mut val,
        _pad: [0; 16],
    };
    let copy_res = copy_ifname(&mut ifr.ifr_name, name);
    let res = copy_res.and_then(|()| {
        // SAFETY: `SIOCETHTOOL` reads/writes `EthtoolValue` via `ifr_data`.
        if unsafe { libc::ioctl(fd, SIOCETHTOOL_LINUX, &mut ifr) } < 0 {
            Err(io::Error::last_os_error().into())
        } else {
            Ok(val.data == 0)
        }
    });
    // SAFETY: closing temporary socket.
    unsafe {
        libc::close(fd);
    }
    res
}

fn set_checksum_offload(name: &str, cmd: u32) -> Result<()> {
    // SAFETY: opening temporary IPv4 datagram socket for `SIOCETHTOOL`.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let mut val = EthtoolValue { cmd, data: 0 };
    let mut ifr = IfreqData {
        ifr_name: [0; libc::IFNAMSIZ],
        ifr_data: &mut val,
        _pad: [0; 16],
    };
    let res = copy_ifname(&mut ifr.ifr_name, name).and_then(|()| {
        // SAFETY: `SIOCETHTOOL` sets `EthtoolValue` via `ifr_data`.
        if unsafe { libc::ioctl(fd, SIOCETHTOOL_LINUX, &mut ifr) } < 0 {
            Err(io::Error::last_os_error().into())
        } else {
            Ok(())
        }
    });
    // SAFETY: closing temporary socket.
    unsafe {
        libc::close(fd);
    }
    res
}

fn start_netlink_and_routes(options: &mut Options) -> Result<()> {
    let nl = NetlinkSocket::open()?;
    let link_index = nl.link_by_name(&options.name)?;
    let up_req = encode_set_link_up(link_index, nl.next_seq());
    nl.request(&up_req, false)?;

    if options.exp_external_configuration {
        return Ok(());
    }

    // Relax strict `rp_filter == 1` to loose mode `2` (`tun_linux.go:376-393`).
    let mut rp_filter = 0i32;
    for proc_path in [
        "/proc/sys/net/ipv4/conf/all/rp_filter".to_string(),
        format!("/proc/sys/net/ipv4/conf/{}/rp_filter", options.name),
    ] {
        if let Ok(text) = fs::read_to_string(proc_path) {
            if let Ok(val) = text.trim().parse::<i32>() {
                rp_filter = rp_filter.max(val);
            }
        }
    }
    if rp_filter == 1 {
        let _ = fs::write(
            format!("/proc/sys/net/ipv4/conf/{}/rp_filter", options.name),
            b"2",
        );
    }

    if options.iproute2_table_index == 0 {
        let mut rng = rand::thread_rng();
        options.iproute2_table_index = (rng.gen_range(256..0x7fff_ffff)) as i32;
    }

    if let Err(err) = set_routes_nl(&nl, options) {
        let _ = unset_routes_nl(&nl, options);
        return Err(err);
    }
    unset_rules_nl(&nl, options)?;
    if let Err(err) = set_rules_nl(&nl, options) {
        let _ = unset_rules_nl(&nl, options);
        return Err(err);
    }

    if options.dns_mode_or_default() != DNS_MODE_DISABLED && options.net_ns.is_empty() {
        configure_systemd_resolved(options)?;
    }
    Ok(())
}

fn set_routes_nl(nl: &NetlinkSocket, options: &Options) -> Result<()> {
    let link_index = nl.link_by_name(&options.name)?;
    let routes = build_linux_routes(options, TargetOs::current(), link_index)?;
    for route in &routes {
        let req = encode_route_msg(route, true, nl.next_seq());
        nl.request(&req, false)?;
    }
    Ok(())
}

fn unset_routes_nl(nl: &NetlinkSocket, options: &Options) -> Result<()> {
    if options.file_descriptor > 0 {
        return Ok(());
    }
    let link_index = nl.link_by_name(&options.name)?;
    if let Ok(routes) = build_linux_routes(options, TargetOs::current(), link_index) {
        for route in &routes {
            let req = encode_route_msg(route, false, nl.next_seq());
            let _ = nl.request(&req, false);
        }
    }
    Ok(())
}

fn next_index6_nl(nl: &NetlinkSocket) -> i32 {
    let dump_req = encode_get_rules_dump(LINUX_AF_INET6, nl.next_seq());
    let Ok(resp) = nl.request(&dump_req, true) else {
        return -1;
    };
    let mut min_index = 0i32;
    for (_, prio, _) in decode_rule_summaries(&resp) {
        if prio > REDIRECT_ROUTE_RULE_PRIORITY && (min_index == 0 || prio < min_index) {
            min_index = prio;
        }
    }
    (min_index - 1).max(REDIRECT_ROUTE_RULE_PRIORITY + 1)
}

fn set_rules_nl(nl: &NetlinkSocket, options: &Options) -> Result<()> {
    let next6 = if !options.auto_route && !options.inet6_address.is_empty() {
        next_index6_nl(nl)
    } else {
        -1
    };
    let rules = build_linux_policy_rules(options, TargetOs::current(), next6);
    for rule in &rules {
        let req = encode_rule_msg(rule, true, nl.next_seq());
        if let Err(err) = nl.request(&req, false) {
            if rule.action == FR_ACT_UNREACHABLE && is_errno(&err, libc::EAFNOSUPPORT) {
                let family = libc::c_int::from(rule.family);
                // SAFETY: probing kernel address family support.
                let sock =
                    unsafe { libc::socket(family, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
                if sock >= 0 {
                    // SAFETY: close probe socket.
                    unsafe {
                        libc::close(sock);
                    }
                } else if io::Error::last_os_error().raw_os_error() == Some(libc::EAFNOSUPPORT) {
                    continue;
                }
            }
            return Err(err);
        }
    }
    Ok(())
}

fn unset_rules_nl(nl: &NetlinkSocket, options: &Options) -> Result<()> {
    if options.file_descriptor > 0 {
        return Ok(());
    }
    if !options.auto_route && !options.inet6_address.is_empty() && options.iproute2_table_index != 0
    {
        let mut r = LinuxPolicyRule::new(LINUX_AF_INET6);
        r.oif_name = Some(options.name.clone());
        r.table = options.iproute2_table_index;
        let req = encode_rule_msg(&r, false, nl.next_seq());
        if let Err(err) = nl.request(&req, false) {
            if !is_errno(&err, libc::ENOENT) {
                return Err(err);
            }
        }
    }
    if options.auto_route {
        let dump_req = encode_get_rules_dump(LINUX_AF_UNSPEC, nl.next_seq());
        let resp = nl.request(&dump_req, true)?;
        let rule_start = options.iproute2_rule_index;
        let rule_end = rule_start + 10;
        for (family, priority, _) in decode_rule_summaries(&resp) {
            let matches_range = (rule_start..=rule_end).contains(&priority);
            let matches_fallback = options.auto_redirect_mark_mode
                && priority == options.iproute2_auto_redirect_fallback_rule_index;
            if matches_range || matches_fallback {
                let mut del = LinuxPolicyRule::new(family);
                del.priority = priority;
                let req = encode_rule_msg(&del, false, nl.next_seq());
                nl.request(&req, false)?;
            }
        }
    }
    Ok(())
}

fn unset_addresses_nl(nl: &NetlinkSocket, options: &Options) {
    if options.file_descriptor > 0 {
        return;
    }
    let Ok(link_index) = nl.link_by_name(&options.name) else {
        return;
    };
    for &addr4 in &options.inet4_address {
        let req = encode_addr_msg(link_index, addr4, false, nl.next_seq());
        let _ = nl.request(&req, false);
    }
    for &addr6 in &options.inet6_address {
        let req = encode_addr_msg(link_index, addr6, false, nl.next_seq());
        let _ = nl.request(&req, false);
    }
}

fn configure_systemd_resolved(options: &Options) -> Result<()> {
    let dns_servers = options.dns_server_address()?;
    if dns_servers.is_empty() {
        return Ok(());
    }
    let name = options.name.clone();
    let _ = thread::Builder::new()
        .name("sing-tun-resolved".into())
        .spawn(move || {
            let _ = Command::new("resolvectl")
                .args(["domain", &name, "~."])
                .status();
            let _ = Command::new("resolvectl")
                .args(["default-route", &name, "true"])
                .status();
            let mut cmd = Command::new("resolvectl");
            cmd.arg("dns").arg(&name);
            for ip in dns_servers {
                cmd.arg(ip.to_string());
            }
            let _ = cmd.status();
        });
    Ok(())
}

fn unset_systemd_resolved(name: &str) {
    let _ = Command::new("resolvectl").args(["revert", name]).status();
}
