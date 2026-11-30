//! ICMP socket connection (`ping.go`), supporting both full IP packet framing (`read_ip` /
//! `write_ip`) and raw ICMP message framing (`read_icmp` / `write_icmp`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use sing_tun_core::{CancelToken, PacketBuf, Result, TunError};
use sing_tun_proto::header::{
    icmpv4_checksum, icmpv6_checksum, Icmpv4Mut, Icmpv4Type, Icmpv6Mut, Ipv4, Ipv4Fields, Ipv4Mut,
    Ipv6, Ipv6Fields, Ipv6Mut, ICMPV4_MINIMUM_SIZE, ICMPV4_PROTOCOL_NUMBER, ICMPV6_MINIMUM_SIZE,
    ICMPV6_PROTOCOL_NUMBER, IPV4_MAXIMUM_HEADER_SIZE, IPV4_MINIMUM_SIZE, IPV6_MINIMUM_SIZE,
};

use crate::cmsg::{parse_ipv4_control_message, parse_ipv6_control_message};
use crate::filter::IdentFilterState;
use crate::socket::{ControlFunc, PlatformSocket};
use crate::unprivileged::{UnprivilegedConn, MAX_ICMP_PACKET_SIZE};

enum ConnBackend {
    Direct(PlatformSocket),
    Unprivileged(UnprivilegedConn),
}

#[derive(Debug)]
struct WriteState {
    last_ttl: i32,
    last_hop_limit: i32,
}

/// Bidirectional ICMP Echo / Error socket connection (`ping.Conn`).
pub struct Conn {
    privileged: bool,
    backend: ConnBackend,
    destination: IpAddr,
    source: RwLock<Option<IpAddr>>,
    closed: AtomicBool,
    ident_filter: IdentFilterState,
    write_access: Mutex<WriteState>,
}

/// Convenience constructor alias for [`Conn::connect`] (`ping.Connect`).
pub fn connect(
    ctx: CancelToken,
    privileged: bool,
    control_fn: ControlFunc,
    destination: IpAddr,
    idle_timeout: Duration,
) -> Result<Conn> {
    Conn::connect(ctx, privileged, control_fn, destination, idle_timeout)
}

impl Conn {
    /// Opens an ICMP connection toward `destination` (`ping.Connect`).
    ///
    /// - When `privileged` is `true`, opens `SOCK_RAW` (`IPPROTO_ICMP` / `IPPROTO_ICMPV6`).
    /// - When `privileged` is `false`:
    ///   - On Linux / Android, multiplexes ephemeral `SOCK_DGRAM` sockets per ICMP identifier via [`UnprivilegedConn`].
    ///   - On macOS / iOS / BSD, opens an unprivileged `SOCK_DGRAM` (`IPPROTO_ICMP` / `IPPROTO_ICMPV6`) socket.
    pub fn connect(
        ctx: CancelToken,
        privileged: bool,
        control_fn: ControlFunc,
        destination: IpAddr,
        idle_timeout: Duration,
    ) -> Result<Self> {
        let is_linux_unprivileged =
            cfg!(any(target_os = "linux", target_os = "android")) && !privileged;

        let backend = if is_linux_unprivileged {
            ConnBackend::Unprivileged(UnprivilegedConn::new(
                ctx,
                control_fn,
                destination,
                idle_timeout,
            )?)
        } else {
            ConnBackend::Direct(PlatformSocket::connect(
                ctx,
                privileged,
                control_fn,
                destination,
            )?)
        };

        Ok(Self {
            privileged,
            backend,
            destination,
            source: RwLock::new(None),
            closed: AtomicBool::new(false),
            ident_filter: IdentFilterState::default(),
            write_access: Mutex::new(WriteState {
                last_ttl: -1,
                last_hop_limit: -1,
            }),
        })
    }

    /// Reports whether this connection uses Linux/Android unprivileged `SOCK_DGRAM` multiplexing.
    #[inline]
    pub fn is_linux_unprivileged(&self) -> bool {
        matches!(self.backend, ConnBackend::Unprivileged(_))
    }

    /// Returns the target IP address of this connection.
    #[inline]
    pub fn destination(&self) -> IpAddr {
        self.destination
    }

    #[inline]
    pub(crate) fn source_v4(&self) -> Ipv4Addr {
        match *self.source.read() {
            Some(IpAddr::V4(v4)) => v4,
            _ => Ipv4Addr::UNSPECIFIED,
        }
    }

    #[inline]
    pub(crate) fn source_v6(&self) -> Ipv6Addr {
        match *self.source.read() {
            Some(IpAddr::V6(v6)) => v6,
            _ => Ipv6Addr::UNSPECIFIED,
        }
    }

    fn read_msg_raw(&self, buf: &mut [u8], oob: &mut [u8]) -> Result<(usize, usize, IpAddr)> {
        match &self.backend {
            ConnBackend::Direct(sock) => sock.read_msg(buf, oob),
            ConnBackend::Unprivileged(uconn) => uconn.read_msg(buf, oob),
        }
    }

    fn write_raw(&self, buf: &[u8]) -> Result<usize> {
        match &self.backend {
            ConnBackend::Direct(sock) => sock.write(buf),
            ConnBackend::Unprivileged(uconn) => uconn.write(buf),
        }
    }

    /// Reads an incoming ICMP packet and writes a complete IPv4 or IPv6 packet (including
    /// reconstructed or rewritten IP header, TTL / HopLimit, `!ident` restoration, and wire
    /// checksums) into `buffer` (`Conn.ReadIP`).
    pub fn read_ip(&self, buffer: &mut PacketBuf) -> Result<()> {
        if self.destination.is_ipv6() || self.is_linux_unprivileged() {
            if !self.destination.is_ipv6() {
                prepare_packet_buf(buffer, IPV4_MINIMUM_SIZE, MAX_ICMP_PACKET_SIZE);
                let mut oob = [0u8; 256];
                let (n, oob_n, addr) = self.read_msg_raw(buffer.free_bytes_mut(), &mut oob)?;
                buffer.truncate(n);

                let ttl = if oob_n > 0 {
                    parse_ipv4_control_message(&oob[..oob_n])?.ttl
                } else {
                    0
                };
                let src_v4 = match addr {
                    IpAddr::V4(v4) => v4,
                    IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
                };
                let dst_v4 = self.source_v4();
                synthesize_ipv4_from_icmp(
                    buffer,
                    src_v4,
                    dst_v4,
                    ttl,
                    !self.is_linux_unprivileged(),
                );
            } else {
                prepare_packet_buf(buffer, IPV6_MINIMUM_SIZE, MAX_ICMP_PACKET_SIZE);
                let mut oob = [0u8; 1024];
                let (n, oob_n, addr) = self.read_msg_raw(buffer.free_bytes_mut(), &mut oob)?;
                buffer.truncate(n);
                if n < ICMPV6_MINIMUM_SIZE {
                    return Err(TunError::other("invalid ICMPv6 header received"));
                }
                let (hop_limit, traffic_class) = if oob_n > 0 {
                    let cm = parse_ipv6_control_message(&oob[..oob_n])?;
                    (cm.hop_limit, cm.traffic_class)
                } else {
                    (0, 0)
                };
                let src_v6 = match addr {
                    IpAddr::V6(v6) => v6,
                    IpAddr::V4(_) => Ipv6Addr::UNSPECIFIED,
                };
                let dst_v6 = self.source_v6();
                synthesize_ipv6_from_icmp(
                    buffer,
                    src_v6,
                    dst_v6,
                    hop_limit,
                    traffic_class,
                    !self.is_linux_unprivileged(),
                )?;
            }
        } else {
            let keep_headroom = buffer.front_headroom();
            prepare_packet_buf(buffer, keep_headroom, MAX_ICMP_PACKET_SIZE);
            let (n, _, _) = self.read_msg_raw(buffer.free_bytes_mut(), &mut [])?;
            buffer.truncate(n);

            if !self.destination.is_ipv6() {
                let dst_v4 = self.source_v4();
                let darwin_raw = cfg!(any(target_os = "macos", target_os = "ios"));
                rewrite_received_ipv4_packet(
                    buffer,
                    dst_v4,
                    darwin_raw,
                    !self.is_linux_unprivileged(),
                )?;
            }
        }
        Ok(())
    }

    /// Reads an incoming ICMP message (stripping any kernel-prepended IPv4 header and restoring
    /// `!ident` and wire checksum) into `payload`, returning `(bytes_written, source_ip)`
    /// (`Conn.ReadICMP`).
    pub fn read_icmp(&self, payload: &mut [u8]) -> Result<(usize, IpAddr)> {
        if !self.is_linux_unprivileged() && !self.destination.is_ipv6() {
            let tmp_len = (payload.len() + IPV4_MAXIMUM_HEADER_SIZE).max(MAX_ICMP_PACKET_SIZE);
            let mut tmp = vec![0u8; tmp_len];
            let (n, _, fallback_addr) = self.read_msg_raw(&mut tmp, &mut [])?;
            if n < IPV4_MINIMUM_SIZE {
                return Err(TunError::other("invalid IPv4 header received"));
            }
            let ip_hdr = Ipv4::new(&tmp[..n]);
            let hlen = ip_hdr.header_length() as usize;
            if hlen < IPV4_MINIMUM_SIZE || hlen > n {
                return Err(TunError::other("invalid IPv4 header received"));
            }
            let src_ip = if ip_hdr.source_addr() != Ipv4Addr::UNSPECIFIED {
                IpAddr::V4(ip_hdr.source_addr())
            } else {
                fallback_addr
            };
            let icmp_slice = &mut tmp[hlen..n];
            if icmp_slice.len() >= ICMPV4_MINIMUM_SIZE {
                let mut icmp_hdr = Icmpv4Mut::new(&mut *icmp_slice);
                icmp_hdr.set_ident(!icmp_hdr.ident());
                let csum = icmpv4_checksum(icmp_hdr.as_bytes(), 0);
                icmp_hdr.set_checksum(csum);
            }
            let copy_len = icmp_slice.len().min(payload.len());
            payload[..copy_len].copy_from_slice(&icmp_slice[..copy_len]);
            return Ok((copy_len, src_ip));
        }

        let (n, _, addr) = self.read_msg_raw(payload, &mut [])?;
        if self.destination.is_ipv6() && !self.is_linux_unprivileged() && n >= ICMPV6_MINIMUM_SIZE {
            let src_v6 = match self.destination {
                IpAddr::V6(v6) => v6,
                IpAddr::V4(_) => Ipv6Addr::UNSPECIFIED,
            };
            let dst_v6 = self.source_v6();
            let mut icmp_hdr = Icmpv6Mut::new(&mut payload[..n]);
            icmp_hdr.set_ident(!icmp_hdr.ident());
            let csum = icmpv6_checksum(
                icmp_hdr.as_bytes(),
                &src_v6.octets(),
                &dst_v6.octets(),
                0,
                0,
            );
            icmp_hdr.set_checksum(csum);
        }
        Ok((n, addr))
    }

    /// Sends a complete IPv4 or IPv6 ICMP packet, synchronizing the socket's outgoing TTL /
    /// HopLimit, recording the packet's source IP for reply synthesis, inverting `ident` on wire
    /// when applicable, and updating the Linux cBPF identifier filter (`Conn.WriteIP`).
    pub fn write_ip(&self, packet: &[u8]) -> Result<()> {
        let mut write_guard = self.write_access.lock();
        if !self.destination.is_ipv6() {
            let (src_v4, ttl_u8, wire_ident, icmp_payload) =
                prepare_write_ip_v4(packet, !self.is_linux_unprivileged())?;
            if let ConnBackend::Direct(ref sock) = self.backend {
                let ttl = ttl_u8 as i32;
                if ttl != write_guard.last_ttl {
                    sock.set_ttl(ttl)?;
                    write_guard.last_ttl = ttl;
                }
                if let Some(id) = wire_ident {
                    let _ = sock.with_fd(|fd| {
                        self.ident_filter
                            .update_on_fd(self.privileged, false, id, fd);
                    });
                }
            }
            *self.source.write() = Some(IpAddr::V4(src_v4));
            self.write_raw(&icmp_payload)?;
            Ok(())
        } else {
            let (src_v6, hop_limit_u8, wire_ident, icmp_payload) =
                prepare_write_ip_v6(packet, !self.is_linux_unprivileged())?;
            if let ConnBackend::Direct(ref sock) = self.backend {
                let hop_limit = hop_limit_u8 as i32;
                if hop_limit != write_guard.last_hop_limit {
                    sock.set_hop_limit(hop_limit)?;
                    write_guard.last_hop_limit = hop_limit;
                }
                if let Some(id) = wire_ident {
                    let _ = sock.with_fd(|fd| {
                        self.ident_filter
                            .update_on_fd(self.privileged, true, id, fd);
                    });
                }
            }
            *self.source.write() = Some(IpAddr::V6(src_v6));
            self.write_raw(&icmp_payload)?;
            Ok(())
        }
    }

    /// Sends a raw ICMPv4 or ICMPv6 payload without an outer IP header (`Conn.WriteICMP`).
    pub fn write_icmp(&self, payload: &[u8]) -> Result<()> {
        if !self.is_linux_unprivileged() {
            let mut buf = payload.to_vec();
            if !self.destination.is_ipv6() {
                if buf.len() < ICMPV4_MINIMUM_SIZE {
                    return Err(TunError::invalid("invalid ICMPv4 header"));
                }
                let mut icmp_hdr = Icmpv4Mut::new(&mut buf);
                icmp_hdr.set_ident(!icmp_hdr.ident());
                let csum = icmpv4_checksum(icmp_hdr.as_bytes(), 0);
                icmp_hdr.set_checksum(csum);
            } else {
                if buf.len() < ICMPV6_MINIMUM_SIZE {
                    return Err(TunError::invalid("invalid ICMPv6 header"));
                }
                let src_v6 = self.source_v6();
                let dst_v6 = match self.destination {
                    IpAddr::V6(v6) => v6,
                    IpAddr::V4(_) => Ipv6Addr::UNSPECIFIED,
                };
                let mut icmp_hdr = Icmpv6Mut::new(&mut buf);
                icmp_hdr.set_ident(!icmp_hdr.ident());
                let csum = icmpv6_checksum(
                    icmp_hdr.as_bytes(),
                    &src_v6.octets(),
                    &dst_v6.octets(),
                    0,
                    0,
                );
                icmp_hdr.set_checksum(csum);
            }
            self.write_raw(&buf)?;
            Ok(())
        } else {
            self.write_raw(payload)?;
            Ok(())
        }
    }

    /// Sets the local IP address used as destination address when synthesizing incoming IP packets
    /// (`Conn.SetLocalAddr`).
    pub fn set_local_addr(&self, addr: IpAddr) -> Result<()> {
        if addr.is_ipv6() != self.destination.is_ipv6() {
            return Err(TunError::invalid(format!(
                "local address {addr} family does not match destination {}",
                self.destination
            )));
        }
        *self.source.write() = Some(addr);
        Ok(())
    }

    /// Sets or clears the read deadline on the underlying ICMP socket (`Conn.SetReadDeadline`).
    pub fn set_read_deadline(&self, deadline: Option<Instant>) -> Result<()> {
        match &self.backend {
            ConnBackend::Direct(sock) => sock.set_read_deadline(deadline),
            ConnBackend::Unprivileged(uconn) => uconn.set_read_deadline(deadline),
        }
    }

    /// Closes the underlying ICMP socket (`Conn.Close`).
    pub fn close(&self) -> Result<()> {
        self.closed.store(true, Ordering::Release);
        match &self.backend {
            ConnBackend::Direct(sock) => sock.close(),
            ConnBackend::Unprivileged(uconn) => uconn.close(),
        }
    }

    /// Reports whether [`Self::close`] has been called (`Conn.IsClosed`).
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

/// Ensures `buffer` has at least `headroom` front bytes and sufficient free tail capacity
/// to receive a packet, resetting `len` to `0` (`start == end == headroom`).
pub(crate) fn prepare_packet_buf(buffer: &mut PacketBuf, headroom: usize, min_payload_cap: usize) {
    let min_needed = headroom + 128;
    if buffer.capacity() < min_needed {
        buffer.resize(0, 0);
        buffer.extend_tail(headroom + min_payload_cap);
    }
    buffer.resize(headroom, 0);
}

pub(crate) fn synthesize_ipv4_from_icmp(
    buffer: &mut PacketBuf,
    src_addr: Ipv4Addr,
    dst_addr: Ipv4Addr,
    ttl: u8,
    invert_ident: bool,
) {
    if invert_ident && buffer.len() >= ICMPV4_MINIMUM_SIZE {
        let mut icmp_hdr = Icmpv4Mut::new(buffer.as_mut_slice());
        icmp_hdr.set_ident(!icmp_hdr.ident());
        let csum = icmpv4_checksum(icmp_hdr.as_bytes(), 0);
        icmp_hdr.set_checksum(csum);
    }
    let _ = buffer.extend_header(IPV4_MINIMUM_SIZE);
    let total_len = buffer.len() as u16;
    let mut ip_hdr = Ipv4Mut::new(buffer.as_mut_slice());
    ip_hdr.encode(&Ipv4Fields {
        tos: 0,
        total_length: total_len,
        id: 0,
        flags: 0,
        fragment_offset: 0,
        ttl,
        protocol: ICMPV4_PROTOCOL_NUMBER,
        checksum: 0,
        src_addr,
        dst_addr,
    });
    let ip_csum = ip_hdr.compute_wire_checksum();
    ip_hdr.set_checksum(ip_csum);
}

pub(crate) fn synthesize_ipv6_from_icmp(
    buffer: &mut PacketBuf,
    src_addr: Ipv6Addr,
    dst_addr: Ipv6Addr,
    hop_limit: u8,
    traffic_class: u8,
    invert_ident: bool,
) -> Result<()> {
    if buffer.len() < ICMPV6_MINIMUM_SIZE {
        return Err(TunError::other("invalid ICMPv6 header received"));
    }
    {
        let mut icmp_hdr = Icmpv6Mut::new(buffer.as_mut_slice());
        if invert_ident {
            icmp_hdr.set_ident(!icmp_hdr.ident());
        }
        let csum = icmpv6_checksum(
            icmp_hdr.as_bytes(),
            &src_addr.octets(),
            &dst_addr.octets(),
            0,
            0,
        );
        icmp_hdr.set_checksum(csum);
    }
    let payload_len = buffer.len() as u16;
    let _ = buffer.extend_header(IPV6_MINIMUM_SIZE);
    let mut ip_hdr = Ipv6Mut::new(buffer.as_mut_slice());
    ip_hdr.encode(&Ipv6Fields {
        traffic_class,
        flow_label: 0,
        payload_length: payload_len,
        transport_protocol: ICMPV6_PROTOCOL_NUMBER,
        hop_limit,
        src_addr,
        dst_addr,
    });
    Ok(())
}

pub(crate) fn rewrite_received_ipv4_packet(
    buffer: &mut PacketBuf,
    dst_addr: Ipv4Addr,
    darwin_raw_quirk: bool,
    invert_ident: bool,
) -> Result<()> {
    let pkt_len = buffer.len();
    let mut ip_hdr = Ipv4Mut::new(buffer.as_mut_slice());
    if darwin_raw_quirk {
        let total_len = ip_hdr.total_length_darwin_raw();
        let flags = ip_hdr.flags_darwin_raw();
        let frag_off = ip_hdr.fragment_offset_darwin_raw();
        ip_hdr.set_total_length(total_len);
        ip_hdr.set_flags_fragment_offset(flags, frag_off);
    }
    if !ip_hdr.is_valid(pkt_len) {
        return Err(TunError::other("invalid IPv4 header received"));
    }
    if (ip_hdr.payload_length() as usize) < ICMPV4_MINIMUM_SIZE {
        return Err(TunError::other("invalid ICMPv4 header received"));
    }
    ip_hdr.set_destination_addr(dst_addr);
    let ip_csum = ip_hdr.compute_wire_checksum();
    ip_hdr.set_checksum(ip_csum);

    let mut icmp_hdr = Icmpv4Mut::new(ip_hdr.payload_mut());
    if icmp_hdr.icmp_type() == Icmpv4Type::ECHO_REPLY {
        if invert_ident {
            icmp_hdr.set_ident(!icmp_hdr.ident());
        }
        let icmp_csum = icmpv4_checksum(icmp_hdr.as_bytes(), 0);
        icmp_hdr.set_checksum(icmp_csum);
    }
    Ok(())
}

pub(crate) fn prepare_write_ip_v4(
    packet: &[u8],
    invert_ident: bool,
) -> Result<(Ipv4Addr, u8, Option<u16>, Vec<u8>)> {
    let ip_hdr = Ipv4::new(packet);
    if !ip_hdr.is_valid(packet.len()) {
        return Err(TunError::invalid("invalid IPv4 header"));
    }
    if (ip_hdr.payload_length() as usize) < ICMPV4_MINIMUM_SIZE {
        return Err(TunError::invalid("invalid ICMPv4 header"));
    }
    let mut icmp_payload = ip_hdr.payload().to_vec();
    let wire_ident = if invert_ident {
        let mut icmp_hdr = Icmpv4Mut::new(&mut icmp_payload);
        let id = !icmp_hdr.ident();
        icmp_hdr.set_ident(id);
        let csum = icmpv4_checksum(icmp_hdr.as_bytes(), 0);
        icmp_hdr.set_checksum(csum);
        Some(id)
    } else {
        None
    };
    Ok((ip_hdr.source_addr(), ip_hdr.ttl(), wire_ident, icmp_payload))
}

pub(crate) fn prepare_write_ip_v6(
    packet: &[u8],
    invert_ident: bool,
) -> Result<(Ipv6Addr, u8, Option<u16>, Vec<u8>)> {
    let ip_hdr = Ipv6::new(packet);
    if !ip_hdr.is_valid(packet.len()) {
        return Err(TunError::invalid("invalid IPv6 header"));
    }
    if (ip_hdr.payload_length() as usize) < ICMPV6_MINIMUM_SIZE {
        return Err(TunError::invalid("invalid ICMPv6 header"));
    }
    let mut icmp_payload = ip_hdr.payload().to_vec();
    let wire_ident = if invert_ident {
        let mut icmp_hdr = Icmpv6Mut::new(&mut icmp_payload);
        let id = !icmp_hdr.ident();
        icmp_hdr.set_ident(id);
        let csum = icmpv6_checksum(
            icmp_hdr.as_bytes(),
            ip_hdr.source_address_slice(),
            ip_hdr.destination_address_slice(),
            0,
            0,
        );
        icmp_hdr.set_checksum(csum);
        Some(id)
    } else {
        None
    };
    Ok((
        ip_hdr.source_addr(),
        ip_hdr.hop_limit(),
        wire_ident,
        icmp_payload,
    ))
}
