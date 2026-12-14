//! macOS / iOS native `utun` device (`tun_darwin.go`, `stopfd_darwin`, `rawfile_darwin`).

use sing_tun_core::{IpPrefix, Result, TunError};
use sing_tun_proto::header::{ip_version, IPV4_VERSION, IPV6_VERSION};

/// 4-byte BSD/Darwin UTUN family header length (`tun_darwin.go:PacketOffset`).
pub const DARWIN_PACKET_OFFSET: usize = 4;

/// Darwin `AF_INET` family byte (`2`).
pub const UTUN_AF_INET: u8 = 2;

/// Darwin `AF_INET6` family byte (`30`).
pub const UTUN_AF_INET6: u8 = 30;

/// 4-byte UTUN header for IPv4 frames (`[0, 0, 0, 2]`).
pub const PACKET_HEADER_INET4: [u8; 4] = [0x00, 0x00, 0x00, UTUN_AF_INET];

/// 4-byte UTUN header for IPv6 frames (`[0, 0, 0, 30]`).
pub const PACKET_HEADER_INET6: [u8; 4] = [0x00, 0x00, 0x00, UTUN_AF_INET6];

/// Returns the 4-byte Darwin UTUN family header (`[0, 0, 0, 2]` or `[0, 0, 0, 30]`)
/// corresponding to the IP version of `packet`.
#[inline]
pub fn utun_header_for_packet(packet: &[u8]) -> Result<[u8; 4]> {
    match ip_version(packet) {
        IPV4_VERSION => Ok(PACKET_HEADER_INET4),
        IPV6_VERSION => Ok(PACKET_HEADER_INET6),
        ver => Err(TunError::invalid(format!(
            "invalid IP version for UTUN packet: {ver}"
        ))),
    }
}

/// Strips a 4-byte Darwin UTUN family header from `frame`, returning `(family, ip_payload)`.
#[inline]
pub fn strip_utun_header(frame: &[u8]) -> Result<(u8, &[u8])> {
    if frame.len() < DARWIN_PACKET_OFFSET {
        return Err(TunError::invalid("UTUN frame shorter than 4-byte header"));
    }
    let family = frame[3];
    if frame[0] != 0
        || frame[1] != 0
        || frame[2] != 0
        || (family != UTUN_AF_INET && family != UTUN_AF_INET6)
    {
        return Err(TunError::invalid(format!(
            "invalid UTUN family header: {:02x?}",
            &frame[..4]
        )));
    }
    Ok((family, &frame[DARWIN_PACKET_OFFSET..]))
}

/// Parses `"utun<N>"` into its numeric unit index `N` (`tun_darwin.go:105`).
pub fn parse_utun_index(name: &str) -> Result<u32> {
    let suffix = name
        .strip_prefix("utun")
        .ok_or_else(|| TunError::invalid(format!("bad tun name: {name}")))?;
    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return Err(TunError::invalid(format!("bad tun name: {name}")));
    }
    suffix
        .parse::<u32>()
        .map_err(|_| TunError::invalid(format!("bad tun name: {name}")))
}

#[allow(dead_code)]
pub(crate) fn prefix_netmask_v4(prefix: IpPrefix) -> [u8; 4] {
    match prefix {
        IpPrefix::V4 { bits, .. } => IpPrefix::v4_mask(bits).to_be_bytes(),
        IpPrefix::V6 { .. } => [0; 4],
    }
}

#[allow(dead_code)]
pub(crate) fn prefix_netmask_v6(prefix: IpPrefix) -> [u8; 16] {
    match prefix {
        IpPrefix::V6 { bits, .. } => IpPrefix::v6_mask(bits).to_be_bytes(),
        IpPrefix::V4 { .. } => [0; 16],
    }
}

// ============================================================================
// Native macOS / iOS Implementation
// ============================================================================

#[cfg(any(target_os = "macos", target_os = "ios"))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code, unused_imports))]
mod imp {
    use std::any::Any;
    use std::ffi::CStr;
    use std::io::{self, Read, Write};
    use std::mem;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::os::fd::RawFd;
    use std::process::Command;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
    use std::thread;

    use parking_lot::Mutex;
    use sing_tun_core::{
        next_ip, DarwinTUN, IpPrefix, Options, PacketBuf, Result, TargetOs, Tun, TunError,
    };

    use super::{
        parse_utun_index, prefix_netmask_v4, prefix_netmask_v6, utun_header_for_packet,
        DARWIN_PACKET_OFFSET, UTUN_AF_INET, UTUN_AF_INET6,
    };
    use crate::rules::build_auto_route_ranges_for_os;

    const SYSPROTO_CONTROL: libc::c_int = 2;
    const UTUN_OPT_IFNAME: libc::c_int = 2;
    const UTUN_OPT_MAX_PENDING_PACKETS: libc::c_int = 16;
    const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";

    const UTUN_RCVBUF_TARGET: libc::c_int = 8 << 20;
    const UTUN_RCVBUF_MINIMUM: libc::c_int = 1 << 20;
    const UTUN_RCVBUF_DEFAULT: libc::c_int = 512 << 10;
    const UTUN_MAX_PENDING_PACKETS: libc::c_int = 64;

    // `<sys/sockio.h>` & `<netinet6/in6_var.h>`
    const SIOCAIFADDR_DARWIN: libc::c_ulong = 0x8040_691a;
    const SIOCAIFADDR_IN6_DARWIN: libc::c_ulong = 0x8080_691a;
    const IN6_IFF_NODAD: u32 = 0x0020;
    const IN6_IFF_SECURED: u32 = 0x0400;
    const ND6_INFINITE_LIFETIME: u32 = 0xFFFF_FFFF;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct IfAliasReq4 {
        ifra_name: [u8; libc::IFNAMSIZ],
        ifra_addr: libc::sockaddr_in,
        ifra_dstaddr: libc::sockaddr_in,
        ifra_mask: libc::sockaddr_in,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct AddrLifetime6 {
        ia6t_expire: f64,
        ia6t_preferred: f64,
        ia6t_vltime: u32,
        ia6t_pltime: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct IfAliasReq6 {
        ifra_name: [u8; libc::IFNAMSIZ],
        ifra_addr: libc::sockaddr_in6,
        ifra_dstaddr: libc::sockaddr_in6,
        ifra_mask: libc::sockaddr_in6,
        ifra_flags: u32,
        ifra_lifetime: AddrLifetime6,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct IfreqMtu {
        ifr_name: [u8; libc::IFNAMSIZ],
        ifr_mtu: i32,
    }

    fn set_nonblock_and_cloexec(fd: RawFd, set_cloexec: bool) -> io::Result<()> {
        // SAFETY: `fcntl` on valid `fd`.
        unsafe {
            if set_cloexec {
                let fd_flags = libc::fcntl(fd, libc::F_GETFD);
                if fd_flags >= 0 {
                    let _ = libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC);
                }
            }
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

    /// Non-blocking wakeup pipe mirroring `internal/stopfd_darwin/stopfd.go`.
    #[derive(Debug)]
    pub struct StopFd {
        read_fd: AtomicI32,
        write_fd: AtomicI32,
    }

    impl StopFd {
        pub fn new() -> io::Result<Self> {
            let mut fds = [-1i32; 2];
            // SAFETY: `pipe` writes two valid file descriptors on return 0.
            let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            if let Err(err) = set_nonblock_and_cloexec(fds[0], true)
                .and_then(|()| set_nonblock_and_cloexec(fds[1], true))
            {
                // SAFETY: closing newly opened pipe ends on setup failure.
                unsafe {
                    libc::close(fds[0]);
                    libc::close(fds[1]);
                }
                return Err(err);
            }
            Ok(Self {
                read_fd: AtomicI32::new(fds[0]),
                write_fd: AtomicI32::new(fds[1]),
            })
        }

        #[inline]
        pub fn read_fd(&self) -> RawFd {
            self.read_fd.load(Ordering::Acquire)
        }

        /// Writes a 1-byte stop signal to wake all `kqueue` waiters immediately.
        pub fn stop(&self) {
            let wfd = self.write_fd.load(Ordering::Acquire);
            if wfd >= 0 {
                let signal = [1u8];
                // SAFETY: writing 1 byte to non-blocking pipe; `EAGAIN` means already signaled.
                unsafe {
                    let _ = libc::write(wfd, signal.as_ptr().cast(), 1);
                }
            }
        }

        pub fn close(&self) -> io::Result<()> {
            let rfd = self.read_fd.swap(-1, Ordering::AcqRel);
            let wfd = self.write_fd.swap(-1, Ordering::AcqRel);
            let mut res = Ok(());
            if rfd >= 0 {
                // SAFETY: `rfd` owned by `StopFd` and swapped to -1 once.
                if unsafe { libc::close(rfd) } != 0 {
                    res = Err(io::Error::last_os_error());
                }
            }
            if wfd >= 0 {
                // SAFETY: `wfd` owned by `StopFd` and swapped to -1 once.
                if unsafe { libc::close(wfd) } != 0 && res.is_ok() {
                    res = Err(io::Error::last_os_error());
                }
            }
            res
        }
    }

    impl Drop for StopFd {
        fn drop(&mut self) {
            let _ = self.close();
        }
    }

    /// `kqueue` poller waiting on both `stop_fd` and `tun_fd` (`internal/rawfile_darwin/rawfile.go`).
    #[derive(Debug)]
    pub struct Poller {
        kq: AtomicI32,
        efd: RawFd,
        fd: RawFd,
    }

    impl Poller {
        pub fn new(efd: RawFd, fd: RawFd) -> io::Result<Self> {
            // SAFETY: `kqueue` creates a new kernel event queue descriptor.
            let kq = unsafe { libc::kqueue() };
            if kq < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: set FD_CLOEXEC on kq.
            unsafe {
                let flags = libc::fcntl(kq, libc::F_GETFD);
                if flags >= 0 {
                    let _ = libc::fcntl(kq, libc::F_SETFD, flags | libc::FD_CLOEXEC);
                }
            }

            let changes = [
                libc::kevent {
                    ident: efd as usize,
                    filter: libc::EVFILT_READ,
                    flags: libc::EV_ADD | libc::EV_ENABLE,
                    fflags: 0,
                    data: 0,
                    udata: ptr::null_mut(),
                },
                libc::kevent {
                    ident: fd as usize,
                    filter: libc::EVFILT_READ,
                    flags: libc::EV_ADD | libc::EV_ENABLE,
                    fflags: 0,
                    data: 0,
                    udata: ptr::null_mut(),
                },
            ];

            // SAFETY: registering two read filters on valid `kq`.
            let rc = unsafe {
                libc::kevent(
                    kq,
                    changes.as_ptr(),
                    changes.len() as libc::c_int,
                    ptr::null_mut(),
                    0,
                    ptr::null(),
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                // SAFETY: closing `kq` on registration failure.
                unsafe {
                    libc::close(kq);
                }
                return Err(err);
            }

            Ok(Self {
                kq: AtomicI32::new(kq),
                efd,
                fd,
            })
        }

        /// Blocks until `fd` is readable or `efd` (`StopFd`) is signaled.
        /// Returns `Ok(true)` if stopped, `Ok(false)` if `fd` is readable.
        pub fn wait(&self) -> io::Result<bool> {
            let kq = self.kq.load(Ordering::Acquire);
            if kq < 0 {
                return Ok(true);
            }
            // SAFETY: `libc::kevent` is POD.
            let mut revents: [libc::kevent; 2] = unsafe { mem::zeroed() };
            loop {
                // SAFETY: waiting on valid `kq` into 2-element stack array.
                let n = unsafe {
                    libc::kevent(
                        kq,
                        ptr::null(),
                        0,
                        revents.as_mut_ptr(),
                        revents.len() as libc::c_int,
                        ptr::null(),
                    )
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    if err.raw_os_error() == Some(libc::EBADF) {
                        return Ok(true);
                    }
                    return Err(err);
                }

                let mut stopped = false;
                let mut fd_err: Option<i32> = None;
                for ev in &revents[..n as usize] {
                    if ev.ident == self.efd as usize && ev.filter == libc::EVFILT_READ {
                        stopped = true;
                    }
                    if ev.ident == self.fd as usize {
                        if (ev.flags & libc::EV_EOF) != 0 {
                            fd_err = Some(libc::ECONNRESET);
                        } else if (ev.flags & libc::EV_ERROR) != 0 {
                            fd_err = Some(if ev.data != 0 {
                                ev.data as i32
                            } else {
                                libc::ECONNRESET
                            });
                        }
                    }
                }
                if stopped {
                    return Ok(true);
                }
                if let Some(errno) = fd_err {
                    return Err(io::Error::from_raw_os_error(errno));
                }
                return Ok(false);
            }
        }

        pub fn close(&self) -> io::Result<()> {
            let kq = self.kq.swap(-1, Ordering::AcqRel);
            if kq >= 0 {
                // SAFETY: `kq` owned by `Poller` and swapped to -1 once.
                if unsafe { libc::close(kq) } != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        }
    }

    impl Drop for Poller {
        fn drop(&mut self) {
            let _ = self.close();
        }
    }

    struct RouteState {
        options: Options,
        route_set: bool,
        #[cfg(target_os = "macos")]
        saved_dns: Vec<(String, Vec<String>)>,
    }

    /// Native macOS / iOS UTUN device implementing [`Tun`] and [`DarwinTUN`]
    /// (`tun_darwin.go:NativeTun`).
    pub struct NativeDarwinTun {
        tun_fd: AtomicI32,
        batch_size: usize,
        mtu: usize,
        stop_fd: StopFd,
        read_poller: Poller,
        read_lock: Mutex<()>,
        write_lock: Mutex<()>,
        state: Mutex<RouteState>,
        closed: AtomicBool,
    }

    impl std::fmt::Debug for NativeDarwinTun {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("NativeDarwinTun")
                .field("tun_fd", &self.tun_fd.load(Ordering::Relaxed))
                .field("batch_size", &self.batch_size)
                .field("mtu", &self.mtu)
                .field("closed", &self.closed.load(Ordering::Relaxed))
                .finish()
        }
    }

    impl NativeDarwinTun {
        /// Opens and configures a native Darwin `utun` interface or wraps `options.file_descriptor`
        /// (`tun_darwin.go:New`).
        pub fn new(mut options: Options) -> Result<Self> {
            let mtu = if options.mtu == 0 {
                1500usize
            } else {
                options.mtu as usize
            };
            let batch_size = ((512 * 1024) / mtu) + 1;

            let tun_fd = if options.file_descriptor <= 0 {
                if options.name.is_empty() {
                    options.name = sing_tun_core::calculate_interface_name("");
                }
                let sc_unit = if options.name.is_empty() {
                    0u32
                } else {
                    parse_utun_index(&options.name)?.saturating_add(1)
                };
                // SAFETY: opening kernel control socket (`AF_SYSTEM`, `SOCK_DGRAM`, `SYSPROTO_CONTROL`).
                let fd =
                    unsafe { libc::socket(libc::AF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL) };
                if fd < 0 {
                    return Err(io::Error::last_os_error().into());
                }
                if let Err(err) = create_utun(fd, sc_unit, &mut options)
                    .and_then(|()| configure_utun(fd, options.exp_multi_pending_packets, mtu))
                {
                    // SAFETY: close newly created socket on initialization error.
                    unsafe {
                        libc::close(fd);
                    }
                    return Err(err);
                }
                fd
            } else {
                let fd = options.file_descriptor;
                configure_utun(fd, options.exp_multi_pending_packets, mtu)?;
                if options.name.is_empty() {
                    if let Some(assigned) = query_utun_ifname(fd) {
                        options.name = assigned;
                    }
                }
                fd
            };

            let stop_fd = StopFd::new().map_err(|err| {
                if options.file_descriptor <= 0 {
                    // SAFETY: close owned socket on setup failure.
                    unsafe {
                        libc::close(tun_fd);
                    }
                }
                TunError::Io(err)
            })?;

            let read_poller = Poller::new(stop_fd.read_fd(), tun_fd).map_err(|err| {
                if options.file_descriptor <= 0 {
                    // SAFETY: close owned socket on setup failure.
                    unsafe {
                        libc::close(tun_fd);
                    }
                }
                TunError::Io(err)
            })?;

            Ok(Self {
                tun_fd: AtomicI32::new(tun_fd),
                batch_size,
                mtu,
                stop_fd,
                read_poller,
                read_lock: Mutex::new(()),
                write_lock: Mutex::new(()),
                state: Mutex::new(RouteState {
                    options,
                    route_set: false,
                    #[cfg(target_os = "macos")]
                    saved_dns: Vec::new(),
                }),
                closed: AtomicBool::new(false),
            })
        }

        /// Underlying UTUN file descriptor (`-1` after [`Self::close`]).
        #[inline]
        pub fn raw_fd(&self) -> RawFd {
            self.tun_fd.load(Ordering::Acquire)
        }

        #[inline]
        pub fn batch_size(&self) -> usize {
            self.batch_size
        }

        #[inline]
        pub fn mtu(&self) -> usize {
            self.mtu
        }

        /// Enables `UTUN_OPT_MAX_PENDING_PACKETS` derived from socket `SO_RCVBUF`.
        pub fn enable_max_pending_packets(&self) -> Result<()> {
            let fd = self.raw_fd();
            if fd < 0 {
                return Err(TunError::Closed);
            }
            configure_utun(fd, true, self.mtu)
        }

        /// Reads a single L3 IP packet (stripping the 4-byte UTUN header via `readv`),
        /// blocking until readable or woken by [`Self::close`].
        pub fn read_ip_packet(&self, dst: &mut [u8]) -> Result<usize> {
            let _guard = self.read_lock.lock();
            loop {
                if self.closed.load(Ordering::Acquire) {
                    return Err(TunError::Closed);
                }
                let fd = self.raw_fd();
                if fd < 0 {
                    return Err(TunError::Closed);
                }
                let mut hdr = [0u8; DARWIN_PACKET_OFFSET];
                let mut iov = [
                    libc::iovec {
                        iov_base: hdr.as_mut_ptr().cast(),
                        iov_len: DARWIN_PACKET_OFFSET,
                    },
                    libc::iovec {
                        iov_base: dst.as_mut_ptr().cast(),
                        iov_len: dst.len(),
                    },
                ];
                // SAFETY: scatter-gather `readv` into valid stack header and caller slice.
                let n = unsafe { libc::readv(fd, iov.as_mut_ptr(), 2) };
                if n >= 0 {
                    let n = n as usize;
                    if n <= DARWIN_PACKET_OFFSET {
                        continue;
                    }
                    return Ok((n - DARWIN_PACKET_OFFSET).min(dst.len()));
                }
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(code) if code == libc::EAGAIN || code == libc::EWOULDBLOCK => {
                        if self.read_poller.wait()? {
                            return Err(TunError::Closed);
                        }
                    }
                    Some(libc::EBADF) => return Err(TunError::Closed),
                    _ => return Err(err.into()),
                }
            }
        }

        /// Writes a single L3 IP packet (prepending the 4-byte BSD UTUN family header via `writev`).
        pub fn write_ip_packet(&self, packet: &[u8]) -> Result<usize> {
            if self.closed.load(Ordering::Acquire) {
                return Err(TunError::Closed);
            }
            let fd = self.raw_fd();
            if fd < 0 {
                return Err(TunError::Closed);
            }
            let hdr = utun_header_for_packet(packet)?;
            let _guard = self.write_lock.lock();
            writev_utun_frame(fd, &hdr, packet)?;
            Ok(packet.len())
        }

        fn read_raw_blocking(&self, buf: &mut [u8]) -> io::Result<usize> {
            let _guard = self.read_lock.lock();
            loop {
                if self.closed.load(Ordering::Acquire) {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
                }
                let fd = self.raw_fd();
                if fd < 0 {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
                }
                // SAFETY: `read` into valid `buf`.
                let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
                if n >= 0 {
                    return Ok(n as usize);
                }
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(code) if code == libc::EAGAIN || code == libc::EWOULDBLOCK => {
                        if self.read_poller.wait()? {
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

        fn write_raw_or_ip(&self, buf: &[u8]) -> io::Result<usize> {
            if self.closed.load(Ordering::Acquire) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
            }
            let fd = self.raw_fd();
            if fd < 0 {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
            }
            if buf.is_empty() {
                return Ok(0);
            }
            let _guard = self.write_lock.lock();
            if buf.len() >= DARWIN_PACKET_OFFSET
                && buf[0] == 0
                && buf[1] == 0
                && buf[2] == 0
                && (buf[3] == UTUN_AF_INET || buf[3] == UTUN_AF_INET6)
            {
                loop {
                    // SAFETY: `write` from valid `buf`.
                    let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
                    if n >= 0 {
                        return Ok(n as usize);
                    }
                    let err = io::Error::last_os_error();
                    match err.raw_os_error() {
                        Some(libc::EINTR) => continue,
                        Some(code) if code == libc::EAGAIN || code == libc::EWOULDBLOCK => {
                            let mut pfd = libc::pollfd {
                                fd,
                                events: libc::POLLOUT,
                                revents: 0,
                            };
                            let rc = unsafe { libc::poll(&mut pfd, 1, 50) };
                            if rc > 0 {
                                continue;
                            }
                            return Ok(buf.len());
                        }
                        Some(libc::ENOBUFS) => return Ok(buf.len()),
                        Some(libc::EBADF) => {
                            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
                        }
                        _ => return Err(err),
                    }
                }
            } else {
                let hdr = utun_header_for_packet(buf).map_err(io::Error::from)?;
                writev_utun_frame(fd, &hdr, buf).map_err(io::Error::from)?;
                Ok(buf.len())
            }
        }
    }

    impl Read for NativeDarwinTun {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.read_raw_blocking(buf)
        }
    }

    impl Write for NativeDarwinTun {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.write_raw_or_ip(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Tun for NativeDarwinTun {
        fn name(&self) -> Result<String> {
            let fd = self.raw_fd();
            if fd < 0 {
                return Err(TunError::Closed);
            }
            if let Some(ifname) = query_utun_ifname(fd) {
                return Ok(ifname);
            }
            // Fallback when wrapping a pre-opened or non-UTUN file descriptor.
            let st = self.state.lock();
            if !st.options.name.is_empty() {
                Ok(st.options.name.clone())
            } else {
                Err(io::Error::last_os_error().into())
            }
        }

        fn start(&self) -> Result<()> {
            let mut st = self.state.lock();
            if st.options.exp_external_configuration {
                return Ok(());
            }
            if let Some(monitor) = &st.options.interface_monitor {
                monitor.register_my_interface(&st.options.name);
            }
            set_routes(&mut st)
        }

        fn close(&self) -> Result<()> {
            if self.closed.swap(true, Ordering::AcqRel) {
                return Ok(());
            }
            // Signal `stop_fd` FIRST so any blocked reader wakes immediately!
            self.stop_fd.stop();

            let (external, unset_res) = {
                let mut st = self.state.lock();
                if st.options.exp_external_configuration {
                    (true, Ok(()))
                } else {
                    (false, unset_routes(&mut st))
                }
            };

            let fd = self.tun_fd.swap(-1, Ordering::AcqRel);
            let close_fd_res = if fd >= 0 {
                // SAFETY: `fd` owned by `NativeDarwinTun` and swapped to -1 once.
                if unsafe { libc::close(fd) } != 0 {
                    Err(TunError::Io(io::Error::last_os_error()))
                } else {
                    Ok(())
                }
            } else {
                Ok(())
            };

            let _ = self.read_poller.close();
            let _ = self.stop_fd.close();

            if !external {
                flush_dns_cache();
            }

            unset_res.and(close_fd_res)
        }

        fn update_route_options(&self, tun_options: &Options) -> Result<()> {
            let mut st = self.state.lock();
            if tun_options.exp_external_configuration {
                st.options = tun_options.clone();
                return Ok(());
            }
            unset_routes(&mut st)?;
            st.options = tun_options.clone();
            set_routes(&mut st)
        }

        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    impl DarwinTUN for NativeDarwinTun {
        fn batch_read(
            &self,
            front_headroom: usize,
            rear_headroom: usize,
        ) -> Result<Vec<PacketBuf>> {
            let _guard = self.read_lock.lock();
            let mut batch = Vec::new();

            loop {
                if self.closed.load(Ordering::Acquire) {
                    return Err(TunError::Closed);
                }
                let fd = self.raw_fd();
                if fd < 0 {
                    return Err(TunError::Closed);
                }

                let mut hdr = [0u8; DARWIN_PACKET_OFFSET];
                let mut pkt = PacketBuf::with_capacity(front_headroom, self.mtu, rear_headroom);
                let payload_buf = &mut pkt.free_bytes_mut()[..self.mtu];
                let mut iov = [
                    libc::iovec {
                        iov_base: hdr.as_mut_ptr().cast(),
                        iov_len: DARWIN_PACKET_OFFSET,
                    },
                    libc::iovec {
                        iov_base: payload_buf.as_mut_ptr().cast(),
                        iov_len: payload_buf.len(),
                    },
                ];

                // SAFETY: scatter-gather `readv` into 4-byte stack header + `PacketBuf` free tail.
                let n = unsafe { libc::readv(fd, iov.as_mut_ptr(), 2) };
                if n >= 0 {
                    let n = n as usize;
                    if n > DARWIN_PACKET_OFFSET {
                        let ip_len = (n - DARWIN_PACKET_OFFSET).min(self.mtu);
                        pkt.resize(front_headroom, ip_len);
                        if batch.capacity() == 0 {
                            batch.reserve(self.batch_size.min(32));
                        }
                        batch.push(pkt);
                        if batch.len() >= self.batch_size {
                            return Ok(batch);
                        }
                    }
                    continue;
                }

                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(code) if code == libc::EAGAIN || code == libc::EWOULDBLOCK => {
                        if !batch.is_empty() {
                            return Ok(batch);
                        }
                        if self.read_poller.wait()? {
                            return Err(TunError::Closed);
                        }
                    }
                    Some(libc::EBADF) => {
                        if !batch.is_empty() {
                            return Ok(batch);
                        }
                        return Err(TunError::Closed);
                    }
                    _ => {
                        if !batch.is_empty() {
                            return Ok(batch);
                        }
                        return Err(err.into());
                    }
                }
            }
        }

        fn batch_write(&self, buffers: &[PacketBuf]) -> Result<()> {
            if self.closed.load(Ordering::Acquire) {
                return Err(TunError::Closed);
            }
            let fd = self.raw_fd();
            if fd < 0 {
                return Err(TunError::Closed);
            }
            let _guard = self.write_lock.lock();
            for buf in buffers {
                let slice = buf.as_slice();
                if slice.is_empty() {
                    continue;
                }
                let hdr = utun_header_for_packet(slice)?;
                writev_utun_frame(fd, &hdr, slice)?;
            }
            Ok(())
        }
    }

    impl Drop for NativeDarwinTun {
        fn drop(&mut self) {
            let _ = self.close();
        }
    }

    fn writev_utun_frame(
        fd: RawFd,
        hdr: &[u8; DARWIN_PACKET_OFFSET],
        payload: &[u8],
    ) -> Result<()> {
        let iov = [
            libc::iovec {
                iov_base: hdr.as_ptr().cast_mut().cast(),
                iov_len: DARWIN_PACKET_OFFSET,
            },
            libc::iovec {
                iov_base: payload.as_ptr().cast_mut().cast(),
                iov_len: payload.len(),
            },
        ];
        loop {
            // SAFETY: `writev` with two valid immutable slices.
            let n = unsafe { libc::writev(fd, iov.as_ptr(), 2) };
            if n >= 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(code) if code == libc::EAGAIN || code == libc::EWOULDBLOCK => {
                    let mut pfd = libc::pollfd {
                        fd,
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    let rc = unsafe { libc::poll(&mut pfd, 1, 50) };
                    if rc > 0 {
                        continue;
                    }
                    return Ok(());
                }
                // Tolerate transient kernel buffer pressure without tearing down the TUN.
                Some(libc::ENOBUFS) => return Ok(()),
                Some(libc::EBADF) => return Err(TunError::Closed),
                _ => return Err(err.into()),
            }
        }
    }

    fn with_temp_socket<F>(
        domain: libc::c_int,
        sock_type: libc::c_int,
        proto: libc::c_int,
        f: F,
    ) -> Result<()>
    where
        F: FnOnce(RawFd) -> Result<()>,
    {
        // SAFETY: creating temporary BSD control socket.
        let fd = unsafe { libc::socket(domain, sock_type, proto) };
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let res = f(fd);
        // SAFETY: closing temporary socket.
        unsafe {
            libc::close(fd);
        }
        res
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

    fn make_sockaddr_in(ip: Ipv4Addr) -> libc::sockaddr_in {
        libc::sockaddr_in {
            sin_len: mem::size_of::<libc::sockaddr_in>() as u8,
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(ip.octets()),
            },
            sin_zero: [0; 8],
        }
    }

    fn make_sockaddr_in6(ip: Ipv6Addr) -> libc::sockaddr_in6 {
        libc::sockaddr_in6 {
            sin6_len: mem::size_of::<libc::sockaddr_in6>() as u8,
            sin6_family: libc::AF_INET6 as libc::sa_family_t,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: libc::in6_addr {
                s6_addr: ip.octets(),
            },
            sin6_scope_id: 0,
        }
    }

    fn query_utun_ifname(fd: RawFd) -> Option<String> {
        // Note: on XNU `AF_SYSTEM` (`com.apple.net.utun_control`), `getsockname()` fails with
        // `EINVAL` / `ENOTSUP`, whereas `getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, ...)`
        // directly returns `"utun<N>\0"`. Validating the `"utun"` + digits prefix safely rejects
        // any non-UTUN `AF_UNIX` `LOCAL_PEERCRED` (`xucred` version struct) alias.
        let mut buf = [0u8; libc::IFNAMSIZ + 16];
        let mut len = buf.len() as libc::socklen_t;
        // SAFETY: `getsockopt` with `SYSPROTO_CONTROL` / `UTUN_OPT_IFNAME` into stack buffer.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                SYSPROTO_CONTROL,
                UTUN_OPT_IFNAME,
                buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if rc == 0 && len > 0 {
            let candidate = if let Ok(cstr) = CStr::from_bytes_until_nul(&buf[..len as usize]) {
                cstr.to_str().ok()?.to_string()
            } else {
                let trimmed = &buf[..(len as usize).saturating_sub(1)];
                std::str::from_utf8(trimmed).ok()?.to_string()
            };
            if parse_utun_index(&candidate).is_ok() {
                return Some(candidate);
            }
        }
        None
    }

    #[cfg(target_os = "macos")]
    fn create_utun(tun_fd: RawFd, sc_unit: u32, options: &mut Options) -> Result<()> {
        // SAFETY: `ctl_info` is a C POD struct.
        let mut ctl_info: libc::ctl_info = unsafe { mem::zeroed() };
        for (dst, &src) in ctl_info.ctl_name.iter_mut().zip(UTUN_CONTROL_NAME.iter()) {
            *dst = src as libc::c_char;
        }
        // SAFETY: `CTLIOCGINFO` populates `ctl_info.ctl_id` for `com.apple.net.utun_control`.
        if unsafe { libc::ioctl(tun_fd, libc::CTLIOCGINFO, &mut ctl_info) } < 0 {
            return Err(io::Error::last_os_error().into());
        }

        let mut sc = libc::sockaddr_ctl {
            sc_len: mem::size_of::<libc::sockaddr_ctl>() as u8,
            sc_family: libc::AF_SYSTEM as u8,
            ss_sysaddr: libc::AF_SYS_CONTROL as u16,
            sc_id: ctl_info.ctl_id,
            sc_unit,
            sc_reserved: [0; 5],
        };
        // SAFETY: connecting kernel control socket to `utun` unit (`0` = kernel auto-assigned).
        let mut rc = unsafe {
            libc::connect(
                tun_fd,
                (&sc as *const libc::sockaddr_ctl).cast(),
                mem::size_of::<libc::sockaddr_ctl>() as libc::socklen_t,
            )
        };
        if rc < 0 && sc_unit != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EBUSY)
        {
            // Calculated unit raced with another process; let XNU auto-assign a free unit (`0`).
            sc.sc_unit = 0;
            options.name.clear();
            rc = unsafe {
                libc::connect(
                    tun_fd,
                    (&sc as *const libc::sockaddr_ctl).cast(),
                    mem::size_of::<libc::sockaddr_ctl>() as libc::socklen_t,
                )
            };
        }
        if rc < 0 {
            return Err(io::Error::last_os_error().into());
        }

        if let Some(assigned) = query_utun_ifname(tun_fd) {
            options.name = assigned;
        }
        if options.name.is_empty() {
            return Err(TunError::other(
                "failed to determine kernel-assigned utun interface name",
            ));
        }

        let mtu = if options.mtu == 0 { 1500 } else { options.mtu };
        with_temp_socket(libc::AF_INET, libc::SOCK_DGRAM, 0, |sock| {
            let mut ifr = IfreqMtu {
                ifr_name: [0; libc::IFNAMSIZ],
                ifr_mtu: mtu as i32,
            };
            copy_ifname(&mut ifr.ifr_name, &options.name)?;
            // SAFETY: `SIOCSIFMTU` takes `struct ifreq` with `ifr_mtu`.
            if unsafe { libc::ioctl(sock, libc::SIOCSIFMTU, &ifr) } < 0 {
                if mtu > 1500 && io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
                    ifr.ifr_mtu = 1500;
                    options.mtu = 1500;
                    if unsafe { libc::ioctl(sock, libc::SIOCSIFMTU, &ifr) } == 0 {
                        return Ok(());
                    }
                }
                return Err(io::Error::last_os_error().into());
            }
            Ok(())
        })?;

        if options.exp_external_configuration {
            return Ok(());
        }

        for &address in &options.inet4_address {
            if let IpPrefix::V4 { addr, .. } = address {
                let mask_ip = Ipv4Addr::from(prefix_netmask_v4(address));
                let mut req = IfAliasReq4 {
                    ifra_name: [0; libc::IFNAMSIZ],
                    ifra_addr: make_sockaddr_in(addr),
                    ifra_dstaddr: make_sockaddr_in(addr),
                    ifra_mask: make_sockaddr_in(mask_ip),
                };
                copy_ifname(&mut req.ifra_name, &options.name)?;
                with_temp_socket(libc::AF_INET, libc::SOCK_DGRAM, 0, |sock| {
                    // SAFETY: `SIOCAIFADDR` takes `struct ifaliasreq`.
                    if unsafe { libc::ioctl(sock, SIOCAIFADDR_DARWIN, &req) } < 0 {
                        return Err(io::Error::last_os_error().into());
                    }
                    Ok(())
                })?;
            }
        }

        for &address in &options.inet6_address {
            if let IpPrefix::V6 { addr, bits } = address {
                let mask_ip = Ipv6Addr::from(prefix_netmask_v6(address));
                // SAFETY: zero-initializing POD `IfAliasReq6`.
                let mut req6: IfAliasReq6 = unsafe { mem::zeroed() };
                copy_ifname(&mut req6.ifra_name, &options.name)?;
                req6.ifra_addr = make_sockaddr_in6(addr);
                req6.ifra_mask = make_sockaddr_in6(mask_ip);
                req6.ifra_flags = IN6_IFF_NODAD | IN6_IFF_SECURED;
                req6.ifra_lifetime = AddrLifetime6 {
                    ia6t_expire: 0.0,
                    ia6t_preferred: 0.0,
                    ia6t_vltime: ND6_INFINITE_LIFETIME,
                    ia6t_pltime: ND6_INFINITE_LIFETIME,
                };
                if bits == 128 {
                    if let Some(IpAddr::V6(next)) = next_ip(IpAddr::V6(addr)) {
                        req6.ifra_dstaddr = make_sockaddr_in6(next);
                    }
                }
                with_temp_socket(libc::AF_INET6, libc::SOCK_DGRAM, 0, |sock| {
                    // SAFETY: `SIOCAIFADDR_IN6` takes `struct in6_aliasreq`.
                    if unsafe { libc::ioctl(sock, SIOCAIFADDR_IN6_DARWIN, &req6) } < 0 {
                        return Err(io::Error::last_os_error().into());
                    }
                    Ok(())
                })?;
            }
        }

        Ok(())
    }

    #[cfg(not(target_os = "macos"))]
    fn create_utun(_tun_fd: RawFd, _sc_unit: u32, _options: &mut Options) -> Result<()> {
        Err(TunError::other(
            "kernel utun creation requires NetworkExtension file_descriptor on iOS/tvOS",
        ))
    }

    fn configure_utun(tun_fd: RawFd, multi_pending_packets: bool, mtu: usize) -> Result<()> {
        set_nonblock_and_cloexec(tun_fd, false)?;
        if !multi_pending_packets {
            return Ok(());
        }
        let rcvbuf = raise_receive_buffer(tun_fd) as usize;
        let denom = mtu.saturating_add(DARWIN_PACKET_OFFSET).max(1);
        let pending =
            ((rcvbuf / 8) * 7 / denom).clamp(1, UTUN_MAX_PENDING_PACKETS as usize) as libc::c_int;
        // SAFETY: `setsockopt` for `UTUN_OPT_MAX_PENDING_PACKETS`.
        let rc = unsafe {
            libc::setsockopt(
                tun_fd,
                SYSPROTO_CONTROL,
                UTUN_OPT_MAX_PENDING_PACKETS,
                (&pending as *const libc::c_int).cast(),
                mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(())
    }

    fn raise_receive_buffer(tun_fd: RawFd) -> libc::c_int {
        let mut size = UTUN_RCVBUF_TARGET;
        while size >= UTUN_RCVBUF_MINIMUM {
            // SAFETY: attempting to raise `SO_RCVBUF`.
            let rc = unsafe {
                libc::setsockopt(
                    tun_fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    (&size as *const libc::c_int).cast(),
                    mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if rc == 0 {
                break;
            }
            size /= 2;
        }
        let mut current: libc::c_int = 0;
        let mut optlen = mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: querying effective `SO_RCVBUF`.
        let rc = unsafe {
            libc::getsockopt(
                tun_fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&mut current as *mut libc::c_int).cast(),
                &mut optlen,
            )
        };
        if rc != 0 || current <= 0 {
            UTUN_RCVBUF_DEFAULT
        } else {
            current
        }
    }

    #[cfg(target_os = "macos")]
    fn set_routes(st: &mut RouteState) -> Result<()> {
        if st.options.file_descriptor > 0 {
            return Ok(());
        }
        let route_ranges = build_auto_route_ranges_for_os(&st.options, TargetOs::Darwin, false)?;
        if route_ranges.is_empty() {
            return Ok(());
        }
        let gw4 = IpAddr::V4(st.options.inet4_gateway_addr_for_os(TargetOs::Darwin));
        let gw6 = IpAddr::V6(st.options.inet6_gateway_addr_for_os(TargetOs::Darwin));
        let iface_index = if st.options.interface_scope {
            st.options
                .interface_finder
                .by_name(&st.options.name)
                .ok_or_else(|| {
                    TunError::other(format!("interface not found: {}", st.options.name))
                })?
                .index as u16
        } else {
            0
        };

        for destination in route_ranges {
            let gw = if destination.is_ipv4() { gw4 } else { gw6 };
            match exec_route(
                libc::RTM_ADD as u8,
                st.options.interface_scope,
                iface_index,
                destination,
                gw,
            ) {
                Ok(()) => {}
                Err(TunError::Io(ref io_err)) if io_err.raw_os_error() == Some(libc::EEXIST) => {
                    exec_route(libc::RTM_DELETE as u8, false, 0, destination, gw)?;
                    exec_route(
                        libc::RTM_ADD as u8,
                        st.options.interface_scope,
                        iface_index,
                        destination,
                        gw,
                    )?;
                }
                Err(err) => return Err(err),
            }
        }
        apply_macos_tun_dns(st);
        flush_dns_cache();
        st.route_set = true;
        Ok(())
    }

    #[cfg(not(target_os = "macos"))]
    fn set_routes(_st: &mut RouteState) -> Result<()> {
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn unset_routes(st: &mut RouteState) -> Result<()> {
        if !st.route_set {
            return Ok(());
        }
        st.route_set = false;
        restore_macos_tun_dns(st);
        let route_ranges = build_auto_route_ranges_for_os(&st.options, TargetOs::Darwin, false)?;
        let gw4 = IpAddr::V4(st.options.inet4_gateway_addr_for_os(TargetOs::Darwin));
        let gw6 = IpAddr::V6(st.options.inet6_gateway_addr_for_os(TargetOs::Darwin));
        let mut first_err: Option<TunError> = None;
        for destination in route_ranges {
            let gw = if destination.is_ipv4() { gw4 } else { gw6 };
            if let Err(err) = exec_route(libc::RTM_DELETE as u8, false, 0, destination, gw) {
                if let TunError::Io(ref io_err) = err {
                    if io_err.raw_os_error() == Some(libc::ESRCH) {
                        continue;
                    }
                }
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    #[cfg(not(target_os = "macos"))]
    fn unset_routes(st: &mut RouteState) -> Result<()> {
        st.route_set = false;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn append_sockaddr<T: Copy>(buf: &mut Vec<u8>, sa: &T) {
        let size = mem::size_of::<T>();
        // SAFETY: `sockaddr_in` / `sockaddr_in6` are repr(C) POD structs.
        let bytes = unsafe { std::slice::from_raw_parts((sa as *const T).cast::<u8>(), size) };
        buf.extend_from_slice(bytes);
        let rounded = if size == 0 { 4 } else { (size + 3) & !3 };
        if rounded > size {
            buf.resize(buf.len() + (rounded - size), 0);
        }
    }

    #[cfg(target_os = "macos")]
    fn exec_route(
        rtm_type: u8,
        interface_scope: bool,
        interface_index: u16,
        destination: IpPrefix,
        gateway: IpAddr,
    ) -> Result<()> {
        // SAFETY: `rt_msghdr` is a repr(C) POD struct from `<net/route.h>`.
        let mut hdr: libc::rt_msghdr = unsafe { mem::zeroed() };
        hdr.rtm_version = libc::RTM_VERSION as u8;
        hdr.rtm_type = rtm_type;
        hdr.rtm_flags = libc::RTF_STATIC | libc::RTF_GATEWAY;
        if i32::from(rtm_type) == libc::RTM_ADD {
            hdr.rtm_flags |= libc::RTF_UP;
            if interface_scope {
                hdr.rtm_flags |= libc::RTF_IFSCOPE;
                hdr.rtm_index = interface_index;
            }
        }
        hdr.rtm_addrs = libc::RTA_DST | libc::RTA_GATEWAY | libc::RTA_NETMASK;
        hdr.rtm_seq = 1;

        let hdr_size = mem::size_of::<libc::rt_msghdr>();
        let mut msg = Vec::with_capacity(hdr_size + 28 * 3);
        msg.resize(hdr_size, 0);

        // BSD PF_ROUTE address order MUST follow bit index: RTAX_DST (0), RTAX_GATEWAY (1), RTAX_NETMASK (2).
        match (destination, gateway) {
            (IpPrefix::V4 { addr, .. }, IpAddr::V4(gw4)) => {
                let dst_sa = make_sockaddr_in(addr);
                let gw_sa = make_sockaddr_in(gw4);
                let mask_sa = make_sockaddr_in(Ipv4Addr::from(prefix_netmask_v4(destination)));
                append_sockaddr(&mut msg, &dst_sa);
                append_sockaddr(&mut msg, &gw_sa);
                append_sockaddr(&mut msg, &mask_sa);
            }
            (IpPrefix::V6 { addr, .. }, IpAddr::V6(gw6)) => {
                let dst_sa = make_sockaddr_in6(addr);
                let gw_sa = make_sockaddr_in6(gw6);
                let mask_sa = make_sockaddr_in6(Ipv6Addr::from(prefix_netmask_v6(destination)));
                append_sockaddr(&mut msg, &dst_sa);
                append_sockaddr(&mut msg, &gw_sa);
                append_sockaddr(&mut msg, &mask_sa);
            }
            _ => {
                return Err(TunError::invalid(
                    "mismatched destination and gateway IP families",
                ));
            }
        }

        hdr.rtm_msglen = msg.len() as u16;
        // SAFETY: copying `rt_msghdr` into prefix of `msg`.
        unsafe {
            ptr::copy_nonoverlapping(
                (&hdr as *const libc::rt_msghdr).cast::<u8>(),
                msg.as_mut_ptr(),
                hdr_size,
            );
        }

        with_temp_socket(libc::AF_ROUTE, libc::SOCK_RAW, 0, |sock| {
            // SAFETY: writing marshaled `PF_ROUTE` request to routing socket.
            let n = unsafe { libc::write(sock, msg.as_ptr().cast(), msg.len()) };
            if n < 0 {
                return Err(io::Error::last_os_error().into());
            }
            Ok(())
        })
    }

    #[cfg(target_os = "macos")]
    fn is_synthetic_tun_dns(ip: &str, target_tun_dns: &str) -> bool {
        let trimmed = ip.trim();
        trimmed == target_tun_dns
            || matches!(
                trimmed,
                "172.19.0.2" | "172.18.0.2" | "fdfe:dcba:9876::2"
            )
    }

    #[cfg(target_os = "macos")]
    fn parse_scutil_primary_interface(output: &str) -> Option<String> {
        for line in output.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("PrimaryInterface") {
                if let Some((_, val)) = rest.split_once(':') {
                    let iface = val.trim();
                    if !iface.is_empty() {
                        return Some(iface.to_string());
                    }
                }
            }
        }
        None
    }

    #[cfg(target_os = "macos")]
    fn parse_networkserviceorder(output: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut pending_service: Option<String> = None;
        for raw in output.lines() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            if let Some(rest) = line.strip_prefix('(') {
                if let Some((prefix, tail)) = rest.split_once(')') {
                    let prefix = prefix.trim();
                    if prefix.chars().all(|c| c.is_ascii_digit()) && !prefix.is_empty() {
                        let svc = tail.trim();
                        if !svc.is_empty() && !svc.starts_with('*') {
                            pending_service = Some(svc.to_string());
                        } else {
                            pending_service = None;
                        }
                        continue;
                    }
                }
            }
            if let Some(svc) = pending_service.take() {
                if let Some(idx) = line.find("Device:") {
                    let dev = line[idx + "Device:".len()..]
                        .trim()
                        .trim_end_matches(')')
                        .trim();
                    if !dev.is_empty() {
                        out.push((svc, dev.to_string()));
                    }
                }
            }
        }
        out
    }

    #[cfg(target_os = "macos")]
    fn parse_getdnsservers(output: &str) -> Vec<String> {
        let mut servers = Vec::new();
        for raw in output.lines() {
            let line = raw.trim();
            if line.is_empty() || line.contains("There aren't any DNS Servers") {
                continue;
            }
            if line.parse::<IpAddr>().is_ok() {
                servers.push(line.to_string());
            }
        }
        servers
    }

    #[cfg(target_os = "macos")]
    fn detect_primary_macos_service() -> Option<String> {
        let sc_out = Command::new("/usr/sbin/scutil")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .and_then(|mut child| {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = std::io::Write::write_all(
                        &mut stdin,
                        b"show State:/Network/Global/IPv4\n",
                    );
                }
                child.wait_with_output()
            })
            .ok()?;
        let primary_iface =
            parse_scutil_primary_interface(&String::from_utf8_lossy(&sc_out.stdout))?;
        let order_out = Command::new("/usr/sbin/networksetup")
            .arg("-listnetworkserviceorder")
            .output()
            .ok()?;
        if !order_out.status.success() {
            return None;
        }
        let pairs = parse_networkserviceorder(&String::from_utf8_lossy(&order_out.stdout));
        pairs
            .into_iter()
            .find(|(_, dev)| dev == &primary_iface)
            .map(|(svc, _)| svc)
    }

    #[cfg(target_os = "macos")]
    fn apply_macos_tun_dns(st: &mut RouteState) {
        if !st.options.auto_route || st.options.file_descriptor > 0 {
            return;
        }
        let Ok(dns_v4) = st.options.inet4_dns_address() else {
            return;
        };
        let Some(target_ip) = dns_v4.first().map(|ip| ip.to_string()) else {
            return;
        };
        let Some(service) = detect_primary_macos_service() else {
            return;
        };
        let current_out = match Command::new("/usr/sbin/networksetup")
            .args(["-getdnsservers", &service])
            .output()
        {
            Ok(out) if out.status.success() => out,
            _ => return,
        };
        let current_servers = parse_getdnsservers(&String::from_utf8_lossy(&current_out.stdout));
        if current_servers.len() == 1 && current_servers[0] == target_ip {
            return;
        }
        if !st.saved_dns.iter().any(|(svc, _)| svc == &service) {
            let orig: Vec<String> = current_servers
                .into_iter()
                .filter(|ip| !is_synthetic_tun_dns(ip, &target_ip))
                .collect();
            st.saved_dns.push((service.clone(), orig));
        }
        let _ = Command::new("/usr/sbin/networksetup")
            .args(["-setdnsservers", &service, &target_ip])
            .status();
    }

    #[cfg(target_os = "macos")]
    fn restore_macos_tun_dns(st: &mut RouteState) {
        if st.saved_dns.is_empty() {
            return;
        }
        let entries = std::mem::take(&mut st.saved_dns);
        for (service, orig_servers) in entries {
            let mut cmd = Command::new("/usr/sbin/networksetup");
            cmd.args(["-setdnsservers", &service]);
            if orig_servers.is_empty() {
                cmd.arg("Empty");
            } else {
                for ip in &orig_servers {
                    cmd.arg(ip);
                }
            }
            let _ = cmd.status();
        }
    }

    #[cfg(target_os = "macos")]
    fn flush_dns_cache() {
        let _ = thread::Builder::new()
            .name("sing-tun-dnsflush".into())
            .spawn(|| {
                let _ = Command::new("/usr/bin/dscacheutil").arg("-flushcache").status();
                let _ = Command::new("/usr/bin/killall")
                    .args(["-HUP", "mDNSResponder"])
                    .status();
            });
    }

    #[cfg(not(target_os = "macos"))]
    fn flush_dns_cache() {}
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub use imp::{NativeDarwinTun, Poller, StopFd};
