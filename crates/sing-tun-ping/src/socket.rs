//! Low-level platform ICMP socket (`socket_unix.go` / `socket_windows.go`).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use parking_lot::{Mutex, RwLock};
use sing_tun_core::{CancelToken, Result, TunError};

/// Optional socket configuration callback invoked with the raw OS socket descriptor before
/// `bind`/`connect` (`sing/common/control.Func` equivalent).
pub type ControlFunc = Option<Arc<dyn Fn(i32) -> Result<()> + Send + Sync>>;

#[cfg(unix)]
mod unix_imp {
    use super::*;
    use std::os::fd::RawFd;

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const OPT_IPV6_RECVTCLASS: libc::c_int = 35;
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    const OPT_IPV6_RECVTCLASS: libc::c_int = libc::IPV6_RECVTCLASS;

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const OPT_IPV6_RECVHOPLIMIT: libc::c_int = 37;
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    const OPT_IPV6_RECVHOPLIMIT: libc::c_int = libc::IPV6_RECVHOPLIMIT;

    struct FdGuard(RawFd);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            if self.0 >= 0 {
                // SAFETY: `self.0` is an owned file descriptor not yet transferred out.
                unsafe {
                    libc::close(self.0);
                }
            }
        }
    }
    impl FdGuard {
        fn into_raw(mut self) -> RawFd {
            let fd = self.0;
            self.0 = -1;
            fd
        }
    }

    #[derive(Clone, Copy)]
    enum RawSockAddr {
        V4(libc::sockaddr_in),
        V6(libc::sockaddr_in6),
    }

    impl RawSockAddr {
        fn from_ip(ip: IpAddr, port: u16) -> Self {
            match ip {
                IpAddr::V4(v4) => {
                    // SAFETY: all-zero `sockaddr_in` is valid.
                    let mut sin: libc::sockaddr_in = unsafe { core::mem::zeroed() };
                    #[cfg(any(
                        target_os = "macos",
                        target_os = "ios",
                        target_os = "freebsd",
                        target_os = "openbsd",
                        target_os = "netbsd",
                        target_os = "dragonfly"
                    ))]
                    {
                        sin.sin_len = core::mem::size_of::<libc::sockaddr_in>() as u8;
                    }
                    sin.sin_family = libc::AF_INET as libc::sa_family_t;
                    sin.sin_port = port.to_be();
                    sin.sin_addr.s_addr = u32::from_ne_bytes(v4.octets());
                    Self::V4(sin)
                }
                IpAddr::V6(v6) => {
                    // SAFETY: all-zero `sockaddr_in6` is valid.
                    let mut sin6: libc::sockaddr_in6 = unsafe { core::mem::zeroed() };
                    #[cfg(any(
                        target_os = "macos",
                        target_os = "ios",
                        target_os = "freebsd",
                        target_os = "openbsd",
                        target_os = "netbsd",
                        target_os = "dragonfly"
                    ))]
                    {
                        sin6.sin6_len = core::mem::size_of::<libc::sockaddr_in6>() as u8;
                    }
                    sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                    sin6.sin6_port = port.to_be();
                    sin6.sin6_addr.s6_addr = v6.octets();
                    Self::V6(sin6)
                }
            }
        }

        fn as_ptr_and_len(&self) -> (*const libc::sockaddr, libc::socklen_t) {
            match self {
                Self::V4(sin) => (
                    (sin as *const libc::sockaddr_in).cast(),
                    core::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                ),
                Self::V6(sin6) => (
                    (sin6 as *const libc::sockaddr_in6).cast(),
                    core::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                ),
            }
        }
    }

    fn set_cloexec_and_nonblock(fd: RawFd) -> io::Result<()> {
        // SAFETY: valid `fd`.
        unsafe {
            let fd_flags = libc::fcntl(fd, libc::F_GETFD);
            if fd_flags < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) < 0 {
                return Err(io::Error::last_os_error());
            }
            let fl_flags = libc::fcntl(fd, libc::F_GETFL);
            if fl_flags < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(fd, libc::F_SETFL, fl_flags | libc::O_NONBLOCK) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    fn setsockopt_int(
        fd: RawFd,
        level: libc::c_int,
        optname: libc::c_int,
        val: libc::c_int,
    ) -> io::Result<()> {
        // SAFETY: `fd` is valid and `val` is a valid `c_int`.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                level,
                optname,
                (&val as *const libc::c_int).cast(),
                core::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(crate) struct PlatformSocket {
        ctx: CancelToken,
        fd: RwLock<RawFd>,
        wake_read_fd: RawFd,
        wake_write_fd: Mutex<RawFd>,
        destination: IpAddr,
        unconnected_target: Option<RawSockAddr>,
        read_deadline: Mutex<Option<Instant>>,
        closed: AtomicBool,
    }

    impl PlatformSocket {
        pub(crate) fn connect(
            ctx: CancelToken,
            privileged: bool,
            control_fn: ControlFunc,
            destination: IpAddr,
        ) -> Result<Self> {
            let (domain, sock_type, proto) = match (destination.is_ipv4(), privileged) {
                (true, false) => (libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP),
                (true, true) => (libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP),
                (false, false) => (libc::AF_INET6, libc::SOCK_DGRAM, libc::IPPROTO_ICMPV6),
                (false, true) => (libc::AF_INET6, libc::SOCK_RAW, libc::IPPROTO_ICMPV6),
            };

            // SAFETY: standard POSIX `socket()`.
            let raw_fd = unsafe { libc::socket(domain, sock_type, proto) };
            if raw_fd < 0 {
                return Err(io::Error::last_os_error().into());
            }
            let sock_guard = FdGuard(raw_fd);
            set_cloexec_and_nonblock(raw_fd)?;

            if let Some(ctrl) = control_fn {
                ctrl(raw_fd)?;
            }

            if destination.is_ipv4() && cfg!(any(target_os = "linux", target_os = "android")) {
                setsockopt_int(raw_fd, libc::IPPROTO_IP, libc::IP_RECVTTL, 1)?;
            }
            if destination.is_ipv6() {
                setsockopt_int(raw_fd, libc::IPPROTO_IPV6, OPT_IPV6_RECVHOPLIMIT, 1)?;
                setsockopt_int(raw_fd, libc::IPPROTO_IPV6, OPT_IPV6_RECVTCLASS, 1)?;
            }

            let bind_ip = if destination.is_ipv4() {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            } else {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            };
            let bind_sa = RawSockAddr::from_ip(bind_ip, 0);
            let (bind_ptr, bind_len) = bind_sa.as_ptr_and_len();
            // SAFETY: `bind_ptr` and `bind_len` match `RawSockAddr`.
            if unsafe { libc::bind(raw_fd, bind_ptr, bind_len) } != 0 {
                return Err(io::Error::last_os_error().into());
            }

            let use_unconnected = (cfg!(any(target_os = "macos", target_os = "ios"))
                && !privileged)
                || (cfg!(any(target_os = "linux", target_os = "android")) && privileged);

            let dst_sa = RawSockAddr::from_ip(destination, 0);
            let unconnected_target = if use_unconnected {
                Some(dst_sa)
            } else {
                let (dst_ptr, dst_len) = dst_sa.as_ptr_and_len();
                // SAFETY: `dst_ptr` and `dst_len` match `RawSockAddr`.
                if unsafe { libc::connect(raw_fd, dst_ptr, dst_len) } != 0 {
                    return Err(io::Error::last_os_error().into());
                }
                None
            };

            let mut pipe_fds = [-1i32; 2];
            // SAFETY: `pipe_fds` has 2 elements.
            if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } != 0 {
                return Err(io::Error::last_os_error().into());
            }
            let wake_r_guard = FdGuard(pipe_fds[0]);
            let wake_w_guard = FdGuard(pipe_fds[1]);
            set_cloexec_and_nonblock(pipe_fds[0])?;
            set_cloexec_and_nonblock(pipe_fds[1])?;

            Ok(Self {
                ctx,
                fd: RwLock::new(sock_guard.into_raw()),
                wake_read_fd: wake_r_guard.into_raw(),
                wake_write_fd: Mutex::new(wake_w_guard.into_raw()),
                destination,
                unconnected_target,
                read_deadline: Mutex::new(None),
                closed: AtomicBool::new(false),
            })
        }

        pub(crate) fn with_fd<R>(&self, f: impl FnOnce(RawFd) -> R) -> Result<R> {
            let guard = self.fd.read();
            if *guard < 0 || self.closed.load(Ordering::Acquire) {
                return Err(TunError::Closed);
            }
            Ok(f(*guard))
        }

        pub(crate) fn set_ttl(&self, ttl: i32) -> Result<()> {
            let guard = self.fd.read();
            if *guard < 0 || self.closed.load(Ordering::Acquire) {
                return Err(TunError::Closed);
            }
            setsockopt_int(*guard, libc::IPPROTO_IP, libc::IP_TTL, ttl as libc::c_int)?;
            Ok(())
        }

        pub(crate) fn set_hop_limit(&self, hop_limit: i32) -> Result<()> {
            let guard = self.fd.read();
            if *guard < 0 || self.closed.load(Ordering::Acquire) {
                return Err(TunError::Closed);
            }
            setsockopt_int(
                *guard,
                libc::IPPROTO_IPV6,
                libc::IPV6_UNICAST_HOPS,
                hop_limit as libc::c_int,
            )?;
            Ok(())
        }

        pub(crate) fn set_read_deadline(&self, deadline: Option<Instant>) -> Result<()> {
            *self.read_deadline.lock() = deadline;
            self.notify_wake();
            Ok(())
        }

        fn notify_wake(&self) {
            let guard = self.wake_write_fd.lock();
            if *guard >= 0 {
                let b = [1u8];
                // SAFETY: valid non-blocking pipe write fd.
                unsafe {
                    let _ = libc::write(*guard, b.as_ptr().cast(), 1);
                }
            }
        }

        fn drain_wake(&self) {
            let mut scratch = [0u8; 64];
            loop {
                // SAFETY: `wake_read_fd` stays valid until `Drop` of `PlatformSocket`.
                let rc = unsafe {
                    libc::read(
                        self.wake_read_fd,
                        scratch.as_mut_ptr().cast(),
                        scratch.len(),
                    )
                };
                if rc <= 0 {
                    break;
                }
            }
        }

        pub(crate) fn write(&self, buf: &[u8]) -> Result<usize> {
            loop {
                if self.closed.load(Ordering::Acquire) || self.ctx.is_cancelled() {
                    return Err(TunError::Closed);
                }
                let poll_fd = {
                    let fd_guard = self.fd.read();
                    let fd = *fd_guard;
                    if fd < 0 {
                        return Err(TunError::Closed);
                    }
                    // SAFETY: valid socket `fd` and slice `buf`.
                    let rc = unsafe {
                        if let Some(ref target) = self.unconnected_target {
                            let (dst_ptr, dst_len) = target.as_ptr_and_len();
                            libc::sendto(fd, buf.as_ptr().cast(), buf.len(), 0, dst_ptr, dst_len)
                        } else {
                            libc::send(fd, buf.as_ptr().cast(), buf.len(), 0)
                        }
                    };
                    if rc >= 0 {
                        return Ok(rc as usize);
                    }
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    if err.kind() != io::ErrorKind::WouldBlock {
                        return Err(err.into());
                    }
                    fd
                };

                let mut pfds = [
                    libc::pollfd {
                        fd: poll_fd,
                        events: libc::POLLOUT,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: self.wake_read_fd,
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                // SAFETY: `pfds` has 2 valid pollfd entries.
                let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, 5_000) };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err.into());
                }
                if pfds[1].revents & libc::POLLIN != 0 {
                    self.drain_wake();
                }
            }
        }

        pub(crate) fn read_msg(
            &self,
            buf: &mut [u8],
            oob: &mut [u8],
        ) -> Result<(usize, usize, IpAddr)> {
            loop {
                if self.closed.load(Ordering::Acquire) || self.ctx.is_cancelled() {
                    return Err(TunError::Closed);
                }

                let deadline = *self.read_deadline.lock();
                if let Some(dl) = deadline {
                    if Instant::now() >= dl {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout").into());
                    }
                }

                let poll_fd = {
                    let fd_guard = self.fd.read();
                    let fd = *fd_guard;
                    if fd < 0 {
                        return Err(TunError::Closed);
                    }
                    match try_recvmsg(fd, buf, oob, self.destination) {
                        Ok(res) => return Ok(res),
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => fd,
                        Err(err) => return Err(err.into()),
                    }
                };

                let timeout_ms = match *self.read_deadline.lock() {
                    None => -1,
                    Some(dl) => {
                        let now = Instant::now();
                        if now >= dl {
                            return Err(
                                io::Error::new(io::ErrorKind::TimedOut, "i/o timeout").into()
                            );
                        }
                        let dur = dl.duration_since(now);
                        dur.as_millis().clamp(1, i32::MAX as u128) as i32
                    }
                };

                let mut pfds = [
                    libc::pollfd {
                        fd: poll_fd,
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: self.wake_read_fd,
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                // SAFETY: `pfds` has 2 entries.
                let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, timeout_ms) };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err.into());
                }
                if rc == 0 {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout").into());
                }
                if pfds[1].revents & libc::POLLIN != 0 {
                    self.drain_wake();
                }
            }
        }

        pub(crate) fn close(&self) -> Result<()> {
            self.closed.store(true, Ordering::Release);
            {
                let mut fd_guard = self.fd.write();
                if *fd_guard >= 0 {
                    // SAFETY: closing owned socket fd once under exclusive write lock.
                    unsafe {
                        libc::close(*fd_guard);
                    }
                    *fd_guard = -1;
                }
            }
            {
                let mut wake_w = self.wake_write_fd.lock();
                if *wake_w >= 0 {
                    // Closing write end delivers permanent `POLLHUP` to all `poll` waiters on `wake_read_fd`.
                    // SAFETY: closing owned pipe write end once.
                    unsafe {
                        libc::close(*wake_w);
                    }
                    *wake_w = -1;
                }
            }
            Ok(())
        }
    }

    impl Drop for PlatformSocket {
        fn drop(&mut self) {
            let _ = self.close();
            if self.wake_read_fd >= 0 {
                // SAFETY: `wake_read_fd` is exclusively owned in `Drop`.
                unsafe {
                    libc::close(self.wake_read_fd);
                }
            }
        }
    }

    fn try_recvmsg(
        fd: RawFd,
        buf: &mut [u8],
        oob: &mut [u8],
        fallback_peer: IpAddr,
    ) -> io::Result<(usize, usize, IpAddr)> {
        // SAFETY: zeroed `sockaddr_storage` and `msghdr` are valid on all Unix targets.
        let mut storage: libc::sockaddr_storage = unsafe { core::mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut hdr: libc::msghdr = unsafe { core::mem::zeroed() };
        hdr.msg_name = (&mut storage as *mut libc::sockaddr_storage).cast();
        hdr.msg_namelen = core::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        hdr.msg_iov = &mut iov;
        hdr.msg_iovlen = 1;
        if !oob.is_empty() {
            hdr.msg_control = oob.as_mut_ptr().cast();
            hdr.msg_controllen = oob.len() as _;
        }

        // SAFETY: all pointers inside `hdr` remain valid for the duration of `recvmsg`.
        let rc = unsafe { libc::recvmsg(fd, &mut hdr, 0) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let n = rc as usize;
        let oob_n = (hdr.msg_controllen as usize).min(oob.len());
        let addr = decode_sockaddr(&storage, hdr.msg_namelen as usize).unwrap_or(fallback_peer);
        Ok((n, oob_n, addr))
    }

    fn decode_sockaddr(storage: &libc::sockaddr_storage, namelen: usize) -> Option<IpAddr> {
        if namelen < 4 {
            return None;
        }
        let family = storage.ss_family as libc::c_int;
        if family == libc::AF_INET && namelen >= core::mem::size_of::<libc::sockaddr_in>() {
            // SAFETY: `namelen >= size_of::<sockaddr_in>()` verified above.
            let sin = unsafe {
                core::ptr::read_unaligned(
                    (storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>(),
                )
            };
            Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                sin.sin_addr.s_addr,
            ))))
        } else if family == libc::AF_INET6 && namelen >= core::mem::size_of::<libc::sockaddr_in6>()
        {
            // SAFETY: `namelen >= size_of::<sockaddr_in6>()` verified above.
            let sin6 = unsafe {
                core::ptr::read_unaligned(
                    (storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>(),
                )
            };
            Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)))
        } else {
            None
        }
    }
}

#[cfg(unix)]
pub(crate) use unix_imp::PlatformSocket;

#[cfg(windows)]
mod windows_imp {
    use super::*;
    use crate::cmsg::{WIN_IPV6_HOPLIMIT, WIN_IPV6_RECVTCLASS};

    type Socket = usize;
    const INVALID_SOCKET: Socket = !0usize;
    const SOCKET_ERROR: i32 = -1;

    const AF_INET: i32 = 2;
    const AF_INET6: i32 = 23;
    const SOCK_RAW: i32 = 3;
    const IPPROTO_IP: i32 = 0;
    const IPPROTO_ICMP: i32 = 1;
    const IPPROTO_IPV6: i32 = 41;
    const IPPROTO_ICMPV6: i32 = 58;
    const SOL_SOCKET: i32 = 0xffff;
    const SO_RCVTIMEO: i32 = 0x1006;
    const IP_TTL: i32 = 4;
    const IPV6_UNICAST_HOPS: i32 = 4;
    const WSAETIMEDOUT: i32 = 10060;
    const WSAEINTR: i32 = 10004;
    const WSAENOTSOCK: i32 = 10038;
    const SIO_GET_EXTENSION_FUNCTION_POINTER: u32 = 0xc800_0006;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    const WSAID_WSARECVMSG: Guid = Guid {
        data1: 0xf689_d7c8,
        data2: 0x6f1f,
        data3: 0x436b,
        data4: [0x8a, 0x53, 0xe5, 0x4f, 0xe3, 0x51, 0xc3, 0x22],
    };

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockAddrIn {
        sin_family: u16,
        sin_port: u16,
        sin_addr: [u8; 4],
        sin_zero: [u8; 8],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockAddrIn6 {
        sin6_family: u16,
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        sin6_scope_id: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockAddrStorage {
        ss_family: u16,
        pad: [u8; 126],
    }

    #[repr(C)]
    struct WsaBuf {
        len: u32,
        buf: *mut u8,
    }

    #[repr(C)]
    struct WsaMsg {
        name: *mut u8,
        namelen: i32,
        buffers: *mut WsaBuf,
        buffer_count: u32,
        control: WsaBuf,
        flags: u32,
    }

    type LpfnWsaRecvMsg = unsafe extern "system" fn(
        s: Socket,
        lp_msg: *mut WsaMsg,
        lpdw_number_of_bytes_recvd: *mut u32,
        lp_overlapped: *mut core::ffi::c_void,
        lp_completion_routine: *mut core::ffi::c_void,
    ) -> i32;

    #[repr(C)]
    struct WsaData {
        raw: [u8; 408],
    }

    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAStartup(version_requested: u16, wsa_data: *mut WsaData) -> i32;
        fn WSAGetLastError() -> i32;
        fn socket(af: i32, ty: i32, protocol: i32) -> Socket;
        fn bind(s: Socket, name: *const u8, namelen: i32) -> i32;
        fn sendto(
            s: Socket,
            buf: *const u8,
            len: i32,
            flags: i32,
            to: *const u8,
            tolen: i32,
        ) -> i32;
        fn recvfrom(
            s: Socket,
            buf: *mut u8,
            len: i32,
            flags: i32,
            from: *mut u8,
            fromlen: *mut i32,
        ) -> i32;
        fn setsockopt(s: Socket, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
        fn closesocket(s: Socket) -> i32;
        fn WSAIoctl(
            s: Socket,
            dw_io_control_code: u32,
            lpv_in_buffer: *const core::ffi::c_void,
            cb_in_buffer: u32,
            lpv_out_buffer: *mut core::ffi::c_void,
            cb_out_buffer: u32,
            lpcb_bytes_returned: *mut u32,
            lp_overlapped: *mut core::ffi::c_void,
            lp_completion_routine: *mut core::ffi::c_void,
        ) -> i32;
    }

    #[derive(Clone, Copy)]
    enum WinSockAddr {
        V4(SockAddrIn),
        V6(SockAddrIn6),
    }

    impl WinSockAddr {
        fn from_ip(ip: IpAddr) -> Self {
            match ip {
                IpAddr::V4(v4) => Self::V4(SockAddrIn {
                    sin_family: AF_INET as u16,
                    sin_port: 0,
                    sin_addr: v4.octets(),
                    sin_zero: [0; 8],
                }),
                IpAddr::V6(v6) => Self::V6(SockAddrIn6 {
                    sin6_family: AF_INET6 as u16,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: v6.octets(),
                    sin6_scope_id: 0,
                }),
            }
        }

        fn as_ptr_and_len(&self) -> (*const u8, i32) {
            match self {
                Self::V4(sin) => (
                    (sin as *const SockAddrIn).cast(),
                    core::mem::size_of::<SockAddrIn>() as i32,
                ),
                Self::V6(sin6) => (
                    (sin6 as *const SockAddrIn6).cast(),
                    core::mem::size_of::<SockAddrIn6>() as i32,
                ),
            }
        }
    }

    fn last_wsa_error() -> io::Error {
        // SAFETY: `WSAGetLastError` is thread-local Winsock state.
        let code = unsafe { WSAGetLastError() };
        io::Error::from_raw_os_error(code)
    }

    fn win_setsockopt_int(s: Socket, level: i32, optname: i32, val: i32) -> io::Result<()> {
        // SAFETY: `s` is valid and `val` is a 4-byte `i32`.
        let rc = unsafe { setsockopt(s, level, optname, (&val as *const i32).cast(), 4) };
        if rc == SOCKET_ERROR {
            return Err(last_wsa_error());
        }
        Ok(())
    }

    pub(crate) struct PlatformSocket {
        ctx: CancelToken,
        sock: RwLock<Socket>,
        wsa_recv_msg: Option<LpfnWsaRecvMsg>,
        destination: IpAddr,
        target: WinSockAddr,
        read_deadline: Mutex<Option<Instant>>,
        closed: AtomicBool,
    }

    impl PlatformSocket {
        pub(crate) fn connect(
            ctx: CancelToken,
            _privileged: bool,
            control_fn: ControlFunc,
            destination: IpAddr,
        ) -> Result<Self> {
            // SAFETY: idempotent Winsock 2.2 initialization.
            unsafe {
                let mut wsa: WsaData = core::mem::zeroed();
                let rc = WSAStartup(0x0202, &mut wsa);
                if rc != 0 {
                    return Err(io::Error::from_raw_os_error(rc).into());
                }
            }

            let (af, proto) = if destination.is_ipv4() {
                (AF_INET, IPPROTO_ICMP)
            } else {
                (AF_INET6, IPPROTO_ICMPV6)
            };
            // SAFETY: standard Winsock `socket()`.
            let s = unsafe { socket(af, SOCK_RAW, proto) };
            if s == INVALID_SOCKET {
                return Err(last_wsa_error().into());
            }

            let close_on_err = |sock: Socket| {
                // SAFETY: closing newly opened socket on setup failure.
                unsafe {
                    closesocket(sock);
                }
            };

            if let Some(ctrl) = control_fn {
                if let Err(err) = ctrl(s as i32) {
                    close_on_err(s);
                    return Err(err);
                }
            }

            if destination.is_ipv6() {
                if let Err(err) = win_setsockopt_int(s, IPPROTO_IPV6, WIN_IPV6_HOPLIMIT, 1)
                    .and_then(|()| win_setsockopt_int(s, IPPROTO_IPV6, WIN_IPV6_RECVTCLASS, 1))
                {
                    close_on_err(s);
                    return Err(err.into());
                }
            }

            let bind_sa = WinSockAddr::from_ip(if destination.is_ipv4() {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            } else {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            });
            let (bptr, blen) = bind_sa.as_ptr_and_len();
            // SAFETY: valid socket and sockaddr.
            if unsafe { bind(s, bptr, blen) } == SOCKET_ERROR {
                let err = last_wsa_error();
                close_on_err(s);
                return Err(err.into());
            }

            let mut fn_ptr: Option<LpfnWsaRecvMsg> = None;
            let mut bytes_ret = 0u32;
            // SAFETY: querying `WSAID_WSARECVMSG` extension function pointer.
            let ioctl_rc = unsafe {
                WSAIoctl(
                    s,
                    SIO_GET_EXTENSION_FUNCTION_POINTER,
                    (&WSAID_WSARECVMSG as *const Guid).cast(),
                    core::mem::size_of::<Guid>() as u32,
                    (&mut fn_ptr as *mut Option<LpfnWsaRecvMsg>).cast(),
                    core::mem::size_of::<Option<LpfnWsaRecvMsg>>() as u32,
                    &mut bytes_ret,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                )
            };
            let wsa_recv_msg = if ioctl_rc == 0 { fn_ptr } else { None };

            Ok(Self {
                ctx,
                sock: RwLock::new(s),
                wsa_recv_msg,
                destination,
                target: WinSockAddr::from_ip(destination),
                read_deadline: Mutex::new(None),
                closed: AtomicBool::new(false),
            })
        }

        pub(crate) fn with_fd<R>(&self, f: impl FnOnce(i32) -> R) -> Result<R> {
            let guard = self.sock.read();
            if *guard == INVALID_SOCKET || self.closed.load(Ordering::Acquire) {
                return Err(TunError::Closed);
            }
            Ok(f(*guard as i32))
        }

        pub(crate) fn set_ttl(&self, ttl: i32) -> Result<()> {
            let guard = self.sock.read();
            if *guard == INVALID_SOCKET || self.closed.load(Ordering::Acquire) {
                return Err(TunError::Closed);
            }
            win_setsockopt_int(*guard, IPPROTO_IP, IP_TTL, ttl)?;
            Ok(())
        }

        pub(crate) fn set_hop_limit(&self, hop_limit: i32) -> Result<()> {
            let guard = self.sock.read();
            if *guard == INVALID_SOCKET || self.closed.load(Ordering::Acquire) {
                return Err(TunError::Closed);
            }
            win_setsockopt_int(*guard, IPPROTO_IPV6, IPV6_UNICAST_HOPS, hop_limit)?;
            Ok(())
        }

        pub(crate) fn set_read_deadline(&self, deadline: Option<Instant>) -> Result<()> {
            *self.read_deadline.lock() = deadline;
            Ok(())
        }

        pub(crate) fn write(&self, buf: &[u8]) -> Result<usize> {
            if self.closed.load(Ordering::Acquire) || self.ctx.is_cancelled() {
                return Err(TunError::Closed);
            }
            let guard = self.sock.read();
            if *guard == INVALID_SOCKET {
                return Err(TunError::Closed);
            }
            let (dptr, dlen) = self.target.as_ptr_and_len();
            // SAFETY: valid socket, buffer, and target sockaddr.
            let rc = unsafe { sendto(*guard, buf.as_ptr(), buf.len() as i32, 0, dptr, dlen) };
            if rc == SOCKET_ERROR {
                return Err(last_wsa_error().into());
            }
            Ok(rc as usize)
        }

        pub(crate) fn read_msg(
            &self,
            buf: &mut [u8],
            oob: &mut [u8],
        ) -> Result<(usize, usize, IpAddr)> {
            if self.closed.load(Ordering::Acquire) || self.ctx.is_cancelled() {
                return Err(TunError::Closed);
            }
            let s = {
                let guard = self.sock.read();
                if *guard == INVALID_SOCKET {
                    return Err(TunError::Closed);
                }
                *guard
            };

            let timeout_ms: i32 = match *self.read_deadline.lock() {
                None => 0,
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout").into());
                    }
                    dl.duration_since(now)
                        .as_millis()
                        .clamp(1, i32::MAX as u128) as i32
                }
            };
            win_setsockopt_int(s, SOL_SOCKET, SO_RCVTIMEO, timeout_ms)?;

            let mut storage = SockAddrStorage {
                ss_family: 0,
                pad: [0; 126],
            };

            if let Some(recv_msg_fn) = self.wsa_recv_msg {
                let mut data_buf = WsaBuf {
                    len: buf.len() as u32,
                    buf: buf.as_mut_ptr(),
                };
                let mut msg = WsaMsg {
                    name: (&mut storage as *mut SockAddrStorage).cast(),
                    namelen: core::mem::size_of::<SockAddrStorage>() as i32,
                    buffers: &mut data_buf,
                    buffer_count: 1,
                    control: WsaBuf {
                        len: oob.len() as u32,
                        buf: oob.as_mut_ptr(),
                    },
                    flags: 0,
                };
                let mut recvd = 0u32;
                // SAFETY: valid `WsaMsg` buffers for duration of `WSARecvMsg`.
                let rc = unsafe {
                    recv_msg_fn(
                        s,
                        &mut msg,
                        &mut recvd,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                    )
                };
                if rc == SOCKET_ERROR {
                    return Err(map_wsa_read_err(last_wsa_error(), &self.closed));
                }
                let oob_n = (msg.control.len as usize).min(oob.len());
                let addr =
                    decode_win_sockaddr(&storage, msg.namelen as usize).unwrap_or(self.destination);
                Ok((recvd as usize, oob_n, addr))
            } else {
                let mut fromlen = core::mem::size_of::<SockAddrStorage>() as i32;
                // SAFETY: valid socket, buffer, and `SockAddrStorage`.
                let rc = unsafe {
                    recvfrom(
                        s,
                        buf.as_mut_ptr(),
                        buf.len() as i32,
                        0,
                        (&mut storage as *mut SockAddrStorage).cast(),
                        &mut fromlen,
                    )
                };
                if rc == SOCKET_ERROR {
                    return Err(map_wsa_read_err(last_wsa_error(), &self.closed));
                }
                let addr =
                    decode_win_sockaddr(&storage, fromlen as usize).unwrap_or(self.destination);
                Ok((rc as usize, 0, addr))
            }
        }

        pub(crate) fn close(&self) -> Result<()> {
            self.closed.store(true, Ordering::Release);
            let mut guard = self.sock.write();
            if *guard != INVALID_SOCKET {
                // SAFETY: closing owned Winsock handle once.
                unsafe {
                    closesocket(*guard);
                }
                *guard = INVALID_SOCKET;
            }
            Ok(())
        }
    }

    impl Drop for PlatformSocket {
        fn drop(&mut self) {
            let _ = self.close();
        }
    }

    fn map_wsa_read_err(err: io::Error, closed: &AtomicBool) -> TunError {
        if closed.load(Ordering::Acquire) {
            return TunError::Closed;
        }
        match err.raw_os_error() {
            Some(WSAETIMEDOUT) => io::Error::new(io::ErrorKind::TimedOut, "i/o timeout").into(),
            Some(WSAEINTR | WSAENOTSOCK) => TunError::Closed,
            _ => err.into(),
        }
    }

    fn decode_win_sockaddr(storage: &SockAddrStorage, namelen: usize) -> Option<IpAddr> {
        if storage.ss_family == AF_INET as u16 && namelen >= core::mem::size_of::<SockAddrIn>() {
            // SAFETY: `namelen >= size_of::<SockAddrIn>()` verified.
            let sin = unsafe {
                core::ptr::read_unaligned((storage as *const SockAddrStorage).cast::<SockAddrIn>())
            };
            Some(IpAddr::V4(Ipv4Addr::from(sin.sin_addr)))
        } else if storage.ss_family == AF_INET6 as u16
            && namelen >= core::mem::size_of::<SockAddrIn6>()
        {
            // SAFETY: `namelen >= size_of::<SockAddrIn6>()` verified.
            let sin6 = unsafe {
                core::ptr::read_unaligned((storage as *const SockAddrStorage).cast::<SockAddrIn6>())
            };
            Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr)))
        } else {
            None
        }
    }
}

#[cfg(windows)]
pub(crate) use windows_imp::PlatformSocket;

#[cfg(not(any(unix, windows)))]
mod non_unix_imp {
    use super::*;

    pub(crate) struct PlatformSocket;

    impl PlatformSocket {
        pub(crate) fn connect(
            _ctx: CancelToken,
            _privileged: bool,
            _control_fn: ControlFunc,
            _destination: IpAddr,
        ) -> Result<Self> {
            Err(TunError::Unsupported(
                "raw ICMP socket requires Unix platform",
            ))
        }

        pub(crate) fn with_fd<R>(&self, _f: impl FnOnce(i32) -> R) -> Result<R> {
            Err(TunError::Unsupported(
                "raw ICMP socket requires Unix platform",
            ))
        }

        pub(crate) fn set_ttl(&self, _ttl: i32) -> Result<()> {
            Err(TunError::Unsupported(
                "raw ICMP socket requires Unix platform",
            ))
        }

        pub(crate) fn set_hop_limit(&self, _hop_limit: i32) -> Result<()> {
            Err(TunError::Unsupported(
                "raw ICMP socket requires Unix platform",
            ))
        }

        pub(crate) fn set_read_deadline(&self, _deadline: Option<Instant>) -> Result<()> {
            Ok(())
        }

        pub(crate) fn write(&self, _buf: &[u8]) -> Result<usize> {
            Err(TunError::Closed)
        }

        pub(crate) fn read_msg(
            &self,
            _buf: &mut [u8],
            _oob: &mut [u8],
        ) -> Result<(usize, usize, IpAddr)> {
            Err(TunError::Closed)
        }

        pub(crate) fn close(&self) -> Result<()> {
            Ok(())
        }
    }
}

#[cfg(not(any(unix, windows)))]
pub(crate) use non_unix_imp::PlatformSocket;
