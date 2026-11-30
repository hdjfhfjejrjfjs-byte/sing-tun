//! Linux/Android unprivileged ICMP echo socket multiplexer (`socket_linux_unprivileged.go`).
//!
//! Linux unprivileged `SOCK_DGRAM` `IPPROTO_ICMP` / `IPPROTO_ICMPV6` sockets rewrite the ICMP
//! identifier to an ephemeral kernel-assigned port per socket. `UnprivilegedConn` maintains a
//! per-identifier socket map with idle-timeout cleanup and restores the caller's identifier on
//! received replies.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use parking_lot::{Condvar, Mutex};
use sing_tun_core::{CancelToken, Result, TunError};
use sing_tun_proto::header::{
    icmpv4_checksum, Icmpv4, Icmpv4Mut, Icmpv6, Icmpv6Mut, ICMPV4_MINIMUM_SIZE, ICMPV6_MINIMUM_SIZE,
};

use crate::socket::{ControlFunc, PlatformSocket};

/// Buffer size used for incoming ICMP messages (`destination.go:maxICMPPacketSize`).
pub const MAX_ICMP_PACKET_SIZE: usize = 2048;
const MAX_CMSG_SIZE: usize = 1024;
const RECEIVE_QUEUE_CAPACITY: usize = 256;

struct UnprivilegedResponse {
    data: Vec<u8>,
    cmsg: Vec<u8>,
    addr: IpAddr,
}

struct ReceiveState {
    queue: VecDeque<UnprivilegedResponse>,
    read_deadline: Option<Instant>,
    closed: bool,
}

struct SharedUnprivileged {
    ctx: CancelToken,
    control_fn: ControlFunc,
    destination: IpAddr,
    idle_timeout: Duration,
    closed: AtomicBool,
    mapping: Mutex<HashMap<u16, Arc<PlatformSocket>>>,
    recv_state: Mutex<ReceiveState>,
    recv_readable: Condvar,
    recv_writable: Condvar,
}

/// Unprivileged per-identifier ICMP `SOCK_DGRAM` connection multiplexer (`socket_linux_unprivileged.go`).
pub struct UnprivilegedConn {
    inner: Arc<SharedUnprivileged>,
}

impl UnprivilegedConn {
    /// Creates a new `UnprivilegedConn` after probing that unprivileged `SOCK_DGRAM` ICMP sockets
    /// are permitted on the host (`newUnprivilegedConn`).
    pub fn new(
        ctx: CancelToken,
        control_fn: ControlFunc,
        destination: IpAddr,
        idle_timeout: Duration,
    ) -> Result<Self> {
        let probe = PlatformSocket::connect(ctx.clone(), false, control_fn.clone(), destination)?;
        let _ = probe.close();

        Ok(Self {
            inner: Arc::new(SharedUnprivileged {
                ctx,
                control_fn,
                destination,
                idle_timeout,
                closed: AtomicBool::new(false),
                mapping: Mutex::new(HashMap::new()),
                recv_state: Mutex::new(ReceiveState {
                    queue: VecDeque::new(),
                    read_deadline: None,
                    closed: false,
                }),
                recv_readable: Condvar::new(),
                recv_writable: Condvar::new(),
            }),
        })
    }

    /// Reads the next ICMP packet payload, discarding ancillary control messages (`UnprivilegedConn.Read`).
    pub fn read(&self, buf: &mut [u8]) -> Result<usize> {
        let (n, _, _) = self.read_msg(buf, &mut [])?;
        Ok(n)
    }

    /// Reads the next ICMP packet payload, ancillary control message bytes, and peer IP address
    /// (`UnprivilegedConn.ReadMsg`).
    pub fn read_msg(&self, buf: &mut [u8], oob: &mut [u8]) -> Result<(usize, usize, IpAddr)> {
        let mut guard = self.inner.recv_state.lock();
        loop {
            if let Some(pkt) = guard.queue.pop_front() {
                self.inner.recv_writable.notify_one();
                drop(guard);
                let n = pkt.data.len().min(buf.len());
                buf[..n].copy_from_slice(&pkt.data[..n]);
                let oob_n = pkt.cmsg.len().min(oob.len());
                oob[..oob_n].copy_from_slice(&pkt.cmsg[..oob_n]);
                return Ok((n, oob_n, pkt.addr));
            }
            if guard.closed
                || self.inner.closed.load(Ordering::Acquire)
                || self.inner.ctx.is_cancelled()
            {
                return Err(TunError::Closed);
            }
            if let Some(dl) = guard.read_deadline {
                let now = Instant::now();
                if now >= dl {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "deadline exceeded").into());
                }
                let timeout = dl.duration_since(now);
                let wait_res = self.inner.recv_readable.wait_for(&mut guard, timeout);
                if wait_res.timed_out() && guard.queue.is_empty() {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "deadline exceeded").into());
                }
            } else {
                self.inner.recv_readable.wait(&mut guard);
            }
        }
    }

    /// Sends an ICMP packet on the ephemeral socket mapped to the packet's ICMP identifier
    /// (`UnprivilegedConn.Write`).
    pub fn write(&self, buf: &[u8]) -> Result<usize> {
        let identifier = if !self.inner.destination.is_ipv6() {
            if buf.len() < ICMPV4_MINIMUM_SIZE {
                return Err(TunError::invalid("ICMPv4 packet shorter than 8 bytes"));
            }
            Icmpv4::new(buf).ident()
        } else {
            if buf.len() < ICMPV6_MINIMUM_SIZE {
                return Err(TunError::invalid("ICMPv6 packet shorter than 8 bytes"));
            }
            Icmpv6::new(buf).ident()
        };

        let sock = {
            let mut map = self.inner.mapping.lock();
            if self.inner.closed.load(Ordering::Acquire) || self.inner.ctx.is_cancelled() {
                return Err(TunError::Closed);
            }
            if let Some(existing) = map.get(&identifier) {
                Arc::clone(existing)
            } else {
                let created = Arc::new(PlatformSocket::connect(
                    self.inner.ctx.clone(),
                    false,
                    self.inner.control_fn.clone(),
                    self.inner.destination,
                )?);
                map.insert(identifier, Arc::clone(&created));
                let inner_clone = Arc::clone(&self.inner);
                let sock_clone = Arc::clone(&created);
                thread::Builder::new()
                    .name(format!("sing-tun-ping-id-{identifier}"))
                    .spawn(move || fetch_response(inner_clone, sock_clone, identifier))
                    .map_err(TunError::Io)?;
                created
            }
        };

        match sock.write(buf) {
            Ok(n) => Ok(n),
            Err(err) => {
                remove_conn(&self.inner, &sock, identifier);
                Err(err)
            }
        }
    }

    /// Returns the local unspecified socket address (`UnprivilegedConn.LocalAddr`).
    pub fn local_addr(&self) -> SocketAddr {
        let ip = if self.inner.destination.is_ipv6() {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        };
        SocketAddr::new(ip, 0)
    }

    /// Returns the remote target socket address (`UnprivilegedConn.RemoteAddr`).
    pub fn remote_addr(&self) -> SocketAddr {
        SocketAddr::new(self.inner.destination, 0)
    }

    /// Always returns `InvalidInput`, mirroring `UnprivilegedConn.SetDeadline` (`os.ErrInvalid`).
    pub fn set_deadline(&self, _deadline: Option<Instant>) -> Result<()> {
        Err(io::Error::from(io::ErrorKind::InvalidInput).into())
    }

    /// Updates the read deadline and wakes any waiting reader (`UnprivilegedConn.SetReadDeadline`).
    pub fn set_read_deadline(&self, deadline: Option<Instant>) -> Result<()> {
        let mut guard = self.inner.recv_state.lock();
        guard.read_deadline = deadline;
        self.inner.recv_readable.notify_all();
        Ok(())
    }

    /// Always returns `InvalidInput`, mirroring `UnprivilegedConn.SetWriteDeadline` (`os.ErrInvalid`).
    pub fn set_write_deadline(&self, _deadline: Option<Instant>) -> Result<()> {
        Err(io::Error::from(io::ErrorKind::InvalidInput).into())
    }

    /// Closes all active per-identifier sockets and wakes any blocked readers (`UnprivilegedConn.Close`).
    pub fn close(&self) -> Result<()> {
        self.inner.closed.store(true, Ordering::Release);
        {
            let mut recv = self.inner.recv_state.lock();
            recv.closed = true;
            self.inner.recv_readable.notify_all();
            self.inner.recv_writable.notify_all();
        }
        let sockets: Vec<Arc<PlatformSocket>> = {
            let mut map = self.inner.mapping.lock();
            map.drain().map(|(_, s)| s).collect()
        };
        for sock in sockets {
            let _ = sock.close();
        }
        Ok(())
    }

    /// Reports whether this `UnprivilegedConn` has been closed.
    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire)
    }
}

impl Drop for UnprivilegedConn {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

fn fetch_response(inner: Arc<SharedUnprivileged>, sock: Arc<PlatformSocket>, identifier: u16) {
    let mut pkt_buf = vec![0u8; MAX_ICMP_PACKET_SIZE];
    let mut cmsg_buf = vec![0u8; MAX_CMSG_SIZE];

    loop {
        if inner.closed.load(Ordering::Acquire) || inner.ctx.is_cancelled() {
            break;
        }
        if !inner.idle_timeout.is_zero()
            && sock
                .set_read_deadline(Some(Instant::now() + inner.idle_timeout))
                .is_err()
        {
            break;
        }
        let Ok((n, oob_n, addr)) = sock.read_msg(&mut pkt_buf, &mut cmsg_buf) else {
            break;
        };

        let mut data = pkt_buf[..n].to_vec();
        if !inner.destination.is_ipv6() {
            if data.len() >= ICMPV4_MINIMUM_SIZE {
                let mut icmp_hdr = Icmpv4Mut::new(&mut data);
                icmp_hdr.set_ident(identifier);
                let csum = icmpv4_checksum(icmp_hdr.as_bytes(), 0);
                icmp_hdr.set_checksum(csum);
            }
        } else if data.len() >= ICMPV6_MINIMUM_SIZE {
            let mut icmp_hdr = Icmpv6Mut::new(&mut data);
            icmp_hdr.set_ident(identifier);
            // Checksum is recomputed in `Conn::read_ip` once pseudo-header addresses are bound.
        }

        let response = UnprivilegedResponse {
            data,
            cmsg: cmsg_buf[..oob_n].to_vec(),
            addr,
        };

        let mut recv = inner.recv_state.lock();
        while recv.queue.len() >= RECEIVE_QUEUE_CAPACITY
            && !recv.closed
            && !inner.closed.load(Ordering::Acquire)
            && !inner.ctx.is_cancelled()
        {
            inner.recv_writable.wait(&mut recv);
        }
        if recv.closed || inner.closed.load(Ordering::Acquire) || inner.ctx.is_cancelled() {
            break;
        }
        recv.queue.push_back(response);
        inner.recv_readable.notify_one();
    }

    remove_conn(&inner, &sock, identifier);
}

fn remove_conn(inner: &SharedUnprivileged, sock: &Arc<PlatformSocket>, identifier: u16) {
    {
        let mut map = inner.mapping.lock();
        if let Some(mapped) = map.get(&identifier) {
            if Arc::ptr_eq(mapped, sock) {
                map.remove(&identifier);
            }
        }
    }
    let _ = sock.close();
}
