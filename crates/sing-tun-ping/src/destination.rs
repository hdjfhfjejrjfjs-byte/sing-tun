//! Per-destination ICMP Echo / Error session tracker (`destination.go`).

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use sing_tun_core::{CancelToken, Logger, PacketBuf, Result, TunError};
use sing_tun_proto::header::{
    icmpv4_checksum, Icmpv4, Icmpv4Mut, Icmpv4Type, Icmpv6, Icmpv6Type, Ipv4, Ipv4Mut, Ipv6,
    ICMPV4_MINIMUM_SIZE, ICMPV4_PAYLOAD_OFFSET, ICMPV4_PROTOCOL_NUMBER, ICMPV6_MINIMUM_SIZE,
    IPV4_MINIMUM_SIZE,
};

use crate::conn::Conn;
use crate::socket::ControlFunc;
use crate::unprivileged::MAX_ICMP_PACKET_SIZE;

/// Maximum number of concurrent in-flight ICMP Echo requests tracked per destination (`destination.go`).
pub const REQUESTS_LIMIT: usize = 1024;

/// Callback sink receiving reconstructed IP packets (Echo Replies and rewritten ICMP errors)
/// from a [`Destination`] (`ping.PacketWriter`).
pub trait PacketWriter: Send + Sync {
    fn write_packet(&self, packet: &[u8]) -> Result<()>;
}

impl<F> PacketWriter for F
where
    F: Fn(&[u8]) -> Result<()> + Send + Sync,
{
    fn write_packet(&self, packet: &[u8]) -> Result<()> {
        self(packet)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct PingRequest {
    pub(crate) source: IpAddr,
    pub(crate) destination: IpAddr,
    pub(crate) identifier: u16,
    pub(crate) sequence: u16,
}

#[derive(Clone, Debug)]
struct TrackedPingRequest {
    request: Option<PingRequest>,
    created_at: Instant,
    previous: Option<usize>,
    next: Option<usize>,
}

#[derive(Debug, Default)]
pub(crate) struct RequestTracker {
    requests: HashMap<PingRequest, usize>,
    slots: Vec<TrackedPingRequest>,
    head: Option<usize>,
    tail: Option<usize>,
    free: Option<usize>,
}

impl RequestTracker {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.requests.len()
    }

    pub(crate) fn contains(&self, req: &PingRequest) -> bool {
        self.requests.contains_key(req)
    }

    pub(crate) fn register(&mut self, request: PingRequest, now: Instant, timeout: Duration) {
        self.prune(now, timeout);
        if let Some(&existing_idx) = self.requests.get(&request) {
            self.remove_at(existing_idx);
        }
        if self.requests.len() >= REQUESTS_LIMIT {
            if let Some(head_idx) = self.head {
                self.remove_at(head_idx);
            }
        }
        let slot_idx = if let Some(free_idx) = self.free {
            self.free = self.slots[free_idx].next;
            self.slots[free_idx] = TrackedPingRequest {
                request: Some(request),
                created_at: now,
                previous: self.tail,
                next: None,
            };
            free_idx
        } else {
            let idx = self.slots.len();
            self.slots.push(TrackedPingRequest {
                request: Some(request),
                created_at: now,
                previous: self.tail,
                next: None,
            });
            idx
        };

        if let Some(tail_idx) = self.tail {
            self.slots[tail_idx].next = Some(slot_idx);
        } else {
            self.head = Some(slot_idx);
        }
        self.tail = Some(slot_idx);
        self.requests.insert(request, slot_idx);
    }

    pub(crate) fn prune(&mut self, now: Instant, timeout: Duration) {
        while let Some(head_idx) = self.head {
            if now.saturating_duration_since(self.slots[head_idx].created_at) > timeout {
                self.remove_at(head_idx);
            } else {
                break;
            }
        }
    }

    pub(crate) fn remove(&mut self, request: &PingRequest) -> bool {
        let Some(&idx) = self.requests.get(request) else {
            return false;
        };
        self.remove_at(idx);
        true
    }

    fn remove_at(&mut self, idx: usize) {
        let prev = self.slots[idx].previous;
        let next = self.slots[idx].next;
        if let Some(prev_idx) = prev {
            self.slots[prev_idx].next = next;
        } else {
            self.head = next;
        }
        if let Some(next_idx) = next {
            self.slots[next_idx].previous = prev;
        } else {
            self.tail = prev;
        }
        if let Some(req) = self.slots[idx].request.take() {
            self.requests.remove(&req);
        }
        self.slots[idx].previous = None;
        self.slots[idx].next = self.free;
        self.free = Some(idx);
    }
}

/// Active ICMP destination session with automatic request correlation, traceroute error rewriting,
/// and idle-timeout expiration (`ping.Destination`).
pub struct Destination {
    conn: Conn,
    ctx: CancelToken,
    logger: Arc<dyn Logger>,
    destination: IpAddr,
    writer: Option<Arc<dyn PacketWriter>>,
    timeout: Duration,
    last_active: Mutex<Instant>,
    tracker: Mutex<RequestTracker>,
}

/// Opens a [`Destination`] session to `destination` and spawns its background reply reader loop
/// (`ping.ConnectDestination`).
///
/// On Darwin/iOS/Windows, uses unprivileged socket mode directly; on Linux/Android/other Unix,
/// attempts privileged `SOCK_RAW` first and automatically falls back to unprivileged `SOCK_DGRAM`
/// on `PermissionDenied` (`EPERM` / `EACCES`).
pub fn connect_destination(
    ctx: CancelToken,
    logger: Arc<dyn Logger>,
    control_fn: ControlFunc,
    destination: IpAddr,
    writer: Option<Arc<dyn PacketWriter>>,
    timeout: Duration,
) -> Result<Arc<Destination>> {
    Destination::connect(ctx, logger, control_fn, destination, writer, timeout)
}

impl Destination {
    /// Opens a [`Destination`] session and spawns its background reply reader loop.
    pub fn connect(
        ctx: CancelToken,
        logger: Arc<dyn Logger>,
        control_fn: ControlFunc,
        destination: IpAddr,
        writer: Option<Arc<dyn PacketWriter>>,
        timeout: Duration,
    ) -> Result<Arc<Self>> {
        let conn = if cfg!(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "windows"
        )) {
            Conn::connect(ctx.clone(), false, control_fn, destination, timeout)?
        } else {
            match Conn::connect(ctx.clone(), true, control_fn.clone(), destination, timeout) {
                Ok(c) => c,
                Err(err) if is_permission_error(&err) => {
                    Conn::connect(ctx.clone(), false, control_fn, destination, timeout)?
                }
                Err(err) => return Err(err),
            }
        };

        let dest = Arc::new(Self {
            conn,
            ctx,
            logger,
            destination,
            writer,
            timeout,
            last_active: Mutex::new(Instant::now()),
            tracker: Mutex::new(RequestTracker::new()),
        });

        let dest_clone = Arc::clone(&dest);
        thread::Builder::new()
            .name(format!("sing-tun-ping-dst-{destination}"))
            .spawn(move || dest_clone.loop_read())
            .map_err(TunError::Io)?;

        Ok(dest)
    }

    #[inline]
    fn need_filter(&self) -> bool {
        !self.conn.is_linux_unprivileged()
    }

    fn loop_read(&self) {
        let mut buffer = PacketBuf::with_capacity(0, MAX_ICMP_PACKET_SIZE, 0);
        loop {
            if self.ctx.is_cancelled() || self.conn.is_closed() {
                break;
            }
            let deadline = *self.last_active.lock() + self.timeout;
            if Instant::now() >= deadline {
                break;
            }
            if let Err(err) = self.conn.set_read_deadline(Some(deadline)) {
                self.logger
                    .error(&format!("set read deadline for ICMP conn: {err}"));
            }
            if let Err(err) = self.conn.read_ip(&mut buffer) {
                if is_timeout_error(&err) {
                    continue;
                }
                if !is_closed_error(&err) && !self.conn.is_closed() && !self.ctx.is_cancelled() {
                    self.logger
                        .error(&format!("receive ICMP echo reply: {err}"));
                }
                break;
            }

            if !self.destination.is_ipv6() {
                let pkt_len = buffer.len();
                let ip_hdr = Ipv4::new(buffer.as_slice());
                if !ip_hdr.is_valid(pkt_len) {
                    self.logger.error("invalid IPv4 header received");
                    continue;
                }
                if (ip_hdr.payload_length() as usize) < ICMPV4_MINIMUM_SIZE {
                    self.logger.error("invalid ICMPv4 header received");
                    continue;
                }
                let src_addr = ip_hdr.source_addr();
                let dst_addr = ip_hdr.destination_addr();
                let icmp_hdr = Icmpv4::new(ip_hdr.payload());
                let icmp_type = icmp_hdr.icmp_type();
                let ident = icmp_hdr.ident();
                let seq = icmp_hdr.sequence();

                if self.need_filter() {
                    match icmp_type {
                        Icmpv4Type::ECHO_REPLY => {
                            let req = PingRequest {
                                source: IpAddr::V4(dst_addr),
                                destination: IpAddr::V4(src_addr),
                                identifier: ident,
                                sequence: seq,
                            };
                            let matched = self.tracker.lock().remove(&req);
                            if !matched {
                                continue;
                            }
                            self.logger.trace(&format!(
                                "read ICMPv4 echo reply from {src_addr} to {dst_addr} id {ident} seq {seq}"
                            ));
                        }
                        Icmpv4Type::TIME_EXCEEDED | Icmpv4Type::DST_UNREACHABLE => {
                            let rewritten = rewrite_icmpv4_error(buffer.as_mut_slice(), |req| {
                                self.tracker.lock().contains(req)
                            });
                            let Some(inner_seq) = rewritten else {
                                continue;
                            };
                            self.logger.trace(&format!(
                                "read ICMPv4 error type {} from {src_addr} seq {inner_seq}",
                                icmp_type.as_u8()
                            ));
                        }
                        _ => continue,
                    }
                } else {
                    self.logger.trace(&format!(
                        "read ICMPv4 echo reply from {src_addr} to {dst_addr} id {ident} seq {seq}"
                    ));
                }
            } else {
                let pkt_len = buffer.len();
                let ip_hdr = Ipv6::new(buffer.as_slice());
                if !ip_hdr.is_valid(pkt_len) {
                    self.logger.error("invalid IPv6 header received");
                    continue;
                }
                if (ip_hdr.payload_length() as usize) < ICMPV6_MINIMUM_SIZE {
                    self.logger.error("invalid ICMPv6 header received");
                    continue;
                }
                let src_addr = ip_hdr.source_addr();
                let dst_addr = ip_hdr.destination_addr();
                let icmp_hdr = Icmpv6::new(ip_hdr.payload());
                let icmp_type = icmp_hdr.icmp_type();
                let ident = icmp_hdr.ident();
                let seq = icmp_hdr.sequence();

                if self.need_filter() {
                    if icmp_type != Icmpv6Type::ECHO_REPLY {
                        continue;
                    }
                    let req = PingRequest {
                        source: IpAddr::V6(dst_addr),
                        destination: IpAddr::V6(src_addr),
                        identifier: ident,
                        sequence: seq,
                    };
                    let matched = self.tracker.lock().remove(&req);
                    if !matched {
                        continue;
                    }
                }
                self.logger.trace(&format!(
                    "read ICMPv6 echo reply from {src_addr} to {dst_addr} id {ident} seq {seq}"
                ));
            }

            *self.last_active.lock() = Instant::now();
            if let Some(ref writer) = self.writer {
                if let Err(err) = writer.write_packet(buffer.as_slice()) {
                    self.logger.error(&format!("write ICMP echo reply: {err}"));
                }
            }
        }

        let _ = self.close();
    }

    /// Validates, records, and sends an outbound IPv4 or IPv6 ICMP Echo Request packet
    /// (`Destination.WritePacket`).
    pub fn write_packet(&self, packet: &[u8]) -> Result<()> {
        let now = Instant::now();
        *self.last_active.lock() = now;

        if !self.destination.is_ipv6() {
            let ip_hdr = Ipv4::new(packet);
            if !ip_hdr.is_valid(packet.len()) {
                return Err(TunError::invalid("invalid IPv4 header"));
            }
            if (ip_hdr.payload_length() as usize) < ICMPV4_MINIMUM_SIZE {
                return Err(TunError::invalid("invalid ICMPv4 header"));
            }
            let icmp_hdr = Icmpv4::new(ip_hdr.payload());
            if self.need_filter() {
                self.tracker.lock().register(
                    PingRequest {
                        source: IpAddr::V4(ip_hdr.source_addr()),
                        destination: IpAddr::V4(ip_hdr.destination_addr()),
                        identifier: icmp_hdr.ident(),
                        sequence: icmp_hdr.sequence(),
                    },
                    now,
                    self.timeout,
                );
            }
            self.logger.trace(&format!(
                "write ICMPv4 echo request from {} to {} id {} seq {}",
                ip_hdr.source_addr(),
                ip_hdr.destination_addr(),
                icmp_hdr.ident(),
                icmp_hdr.sequence()
            ));
        } else {
            let ip_hdr = Ipv6::new(packet);
            if !ip_hdr.is_valid(packet.len()) {
                return Err(TunError::invalid("invalid IPv6 header"));
            }
            if (ip_hdr.payload_length() as usize) < ICMPV6_MINIMUM_SIZE {
                return Err(TunError::invalid("invalid IPv6 header"));
            }
            let icmp_hdr = Icmpv6::new(ip_hdr.payload());
            if self.need_filter() {
                self.tracker.lock().register(
                    PingRequest {
                        source: IpAddr::V6(ip_hdr.source_addr()),
                        destination: IpAddr::V6(ip_hdr.destination_addr()),
                        identifier: icmp_hdr.ident(),
                        sequence: icmp_hdr.sequence(),
                    },
                    now,
                    self.timeout,
                );
            }
            self.logger.trace(&format!(
                "write ICMPv6 echo request from {} to {} id {} seq {}",
                ip_hdr.source_addr(),
                ip_hdr.destination_addr(),
                icmp_hdr.ident(),
                icmp_hdr.sequence()
            ));
        }

        self.conn.write_ip(packet)
    }

    /// Closes this destination session and its underlying socket (`Destination.Close`).
    pub fn close(&self) -> Result<()> {
        self.conn.close()
    }

    /// Reports whether this destination session has been closed (`Destination.IsClosed`).
    pub fn is_closed(&self) -> bool {
        self.conn.is_closed()
    }
}

/// Rewrites an incoming ICMPv4 `TimeExceeded` / `DstUnreachable` packet's quoted inner IPv4+ICMPv4
/// Echo Request header back to the original client source IP and un-inverted identifier if it
/// matches an active request (`destination.go:rewriteICMPv4Error`), returning `Some(sequence)`.
pub(crate) fn rewrite_icmpv4_error(
    packet: &mut [u8],
    has_request: impl FnOnce(&PingRequest) -> bool,
) -> Option<u16> {
    let outer_ip = Ipv4::new(&*packet);
    if !outer_ip.is_valid(packet.len()) {
        return None;
    }
    let outer_dst = outer_ip.destination_addr();
    let outer_hlen = outer_ip.header_length() as usize;
    let outer_tlen = (outer_ip.total_length() as usize).min(packet.len());
    if outer_tlen < outer_hlen + ICMPV4_PAYLOAD_OFFSET + IPV4_MINIMUM_SIZE {
        return None;
    }

    let inner_start = outer_hlen + ICMPV4_PAYLOAD_OFFSET;
    let inner_slice = &packet[inner_start..outer_tlen];
    let inner_ip = Ipv4::new(inner_slice);
    let inner_hlen = inner_ip.header_length() as usize;
    if inner_hlen < IPV4_MINIMUM_SIZE || inner_slice.len() < inner_hlen + ICMPV4_MINIMUM_SIZE {
        return None;
    }
    if inner_ip.transport_protocol() != ICMPV4_PROTOCOL_NUMBER {
        return None;
    }
    let inner_dst = inner_ip.destination_addr();

    let inner_icmp = Icmpv4::new(&inner_slice[inner_hlen..]);
    if inner_icmp.icmp_type() != Icmpv4Type::ECHO {
        return None;
    }
    let original_ident = !inner_icmp.ident();
    let sequence = inner_icmp.sequence();

    let req = PingRequest {
        source: IpAddr::V4(outer_dst),
        destination: IpAddr::V4(inner_dst),
        identifier: original_ident,
        sequence,
    };
    if !has_request(&req) {
        return None;
    }

    // 1. Restore inner ICMPv4 Echo Request identifier and checksum.
    {
        let mut inner_icmp_mut = Icmpv4Mut::new(&mut packet[inner_start + inner_hlen..outer_tlen]);
        inner_icmp_mut.set_ident(original_ident);
        let csum = icmpv4_checksum(inner_icmp_mut.as_bytes(), 0);
        inner_icmp_mut.set_checksum(csum);
    }
    // 2. Restore inner IPv4 source address and header checksum.
    {
        let mut inner_ip_mut = Ipv4Mut::new(&mut packet[inner_start..outer_tlen]);
        inner_ip_mut.set_source_addr(outer_dst);
        let csum = inner_ip_mut.compute_wire_checksum();
        inner_ip_mut.set_checksum(csum);
    }
    // 3. Recompute outer ICMPv4 error message checksum.
    {
        let mut outer_icmp_mut = Icmpv4Mut::new(&mut packet[outer_hlen..outer_tlen]);
        let csum = icmpv4_checksum(outer_icmp_mut.as_bytes(), 0);
        outer_icmp_mut.set_checksum(csum);
    }

    Some(sequence)
}

pub fn is_permission_error(err: &TunError) -> bool {
    match err {
        TunError::Io(io_err) => {
            if io_err.kind() == io::ErrorKind::PermissionDenied {
                return true;
            }
            #[cfg(unix)]
            if matches!(io_err.raw_os_error(), Some(libc::EPERM | libc::EACCES)) {
                return true;
            }
            false
        }
        _ => false,
    }
}

fn is_timeout_error(err: &TunError) -> bool {
    matches!(
        err,
        TunError::Io(io_err)
            if matches!(
                io_err.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            )
    )
}

fn is_closed_error(err: &TunError) -> bool {
    match err {
        TunError::Closed => true,
        TunError::Io(io_err) => matches!(
            io_err.kind(),
            io::ErrorKind::BrokenPipe
                | io::ErrorKind::NotConnected
                | io::ErrorKind::ConnectionAborted
        ),
        _ => false,
    }
}
