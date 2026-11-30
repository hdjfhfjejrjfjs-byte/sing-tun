//! Bidirectional System-stack `TcpNat` session table and IPv4/IPv6 TCP packet rewriter
//! (`stack_system_nat.go` & `stack_system.go:processIPv4TCP/processIPv6TCP` parity).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use parking_lot::RwLock;
use sing_tun_core::{CancelToken, Result, TunError};
use sing_tun_proto::header::{
    ip_version, Ipv4, Ipv4Mut, Ipv6, Ipv6Mut, Tcp, TcpFlags, TcpMut, IPV4_VERSION, IPV6_VERSION,
    TCP_MINIMUM_SIZE, TCP_PROTOCOL_NUMBER,
};

use crate::packet::is_go_global_unicast;

pub const NAT_PORT_START: u16 = 10_000;
pub const TCP_CLOSING_TIMEOUT: Duration = Duration::from_secs(10);
pub const FLOW_SWEEP_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct TcpNatKey {
    source: SocketAddr,
    destination: SocketAddr,
}

/// Snapshot / state of a NAT-translated TCP session (`TCPSession` parity).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpSession {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub last_active: Instant,
    pub fin_forward: bool,
    pub fin_reverse: bool,
    pub closed: bool,
}

impl TcpSession {
    fn observe(&mut self, flags: TcpFlags, reverse: bool, now: Instant) -> bool {
        if self.closed
            && !reverse
            && flags.contains(TcpFlags::SYN)
            && !flags.contains(TcpFlags::ACK)
        {
            return false;
        }
        if flags.contains(TcpFlags::RST) {
            self.closed = true;
        } else if flags.contains(TcpFlags::FIN) {
            if reverse {
                self.fin_reverse = true;
            } else {
                self.fin_forward = true;
            }
            self.closed = self.fin_forward && self.fin_reverse;
        } else if now.saturating_duration_since(self.last_active) <= Duration::from_secs(1) {
            return true;
        }
        self.last_active = now;
        true
    }
}

struct NatTables {
    port_index: u16,
    addr_map: HashMap<TcpNatKey, u16>,
    port_map: HashMap<u16, TcpSession>,
}

impl NatTables {
    fn allocate_port(&mut self) -> Option<u16> {
        let total = (u16::MAX - NAT_PORT_START) as usize + 1;
        for _ in 0..total {
            let candidate = if self.port_index < NAT_PORT_START {
                self.port_index = NAT_PORT_START + 1;
                NAT_PORT_START
            } else {
                let cur = self.port_index;
                self.port_index = if cur == u16::MAX {
                    NAT_PORT_START
                } else {
                    cur + 1
                };
                cur
            };
            if !self.port_map.contains_key(&candidate) {
                return Some(candidate);
            }
        }
        None
    }
}

/// Bidirectional TCP NAT table and packet rewriter (`TCPNat` parity).
pub struct TcpNat {
    timeout: Duration,
    listener_port: AtomicU16,
    closed: AtomicBool,
    tables: RwLock<NatTables>,
}

impl TcpNat {
    /// Creates a new `TcpNat` and spawns its background session-expiration sweep thread (`NewNat` parity).
    pub fn new(ctx: CancelToken, timeout: Duration) -> Arc<Self> {
        let nat = Self::new_unmanaged(timeout);
        let nat_bg = Arc::clone(&nat);
        let sweep_interval = nat
            .timeout
            .min(FLOW_SWEEP_INTERVAL)
            .max(Duration::from_millis(50));
        thread::Builder::new()
            .name("sing-tun-tcp-nat".to_string())
            .spawn(move || {
                while !ctx.is_cancelled() && !nat_bg.closed.load(Ordering::Acquire) {
                    thread::sleep(sweep_interval);
                    if ctx.is_cancelled() || nat_bg.closed.load(Ordering::Acquire) {
                        break;
                    }
                    nat_bg.check_timeout_at(Instant::now());
                }
            })
            .ok();
        nat
    }

    /// Creates a `TcpNat` without spawning a background thread (for deterministic unit testing).
    pub fn new_unmanaged(timeout: Duration) -> Arc<Self> {
        Arc::new(Self {
            timeout: if timeout.is_zero() {
                Duration::from_secs(300)
            } else {
                timeout
            },
            listener_port: AtomicU16::new(0),
            closed: AtomicBool::new(false),
            tables: RwLock::new(NatTables {
                port_index: NAT_PORT_START,
                addr_map: HashMap::new(),
                port_map: HashMap::new(),
            }),
        })
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }

    /// Atomically updates the local TCP listener port targeted by inbound rewrites.
    #[inline]
    pub fn set_listener_port(&self, port: u16) {
        self.listener_port.store(port, Ordering::Release);
    }

    /// Returns the currently configured local TCP listener target port.
    #[inline]
    pub fn listener_port(&self) -> u16 {
        self.listener_port.load(Ordering::Acquire)
    }

    pub fn active_session_count(&self) -> usize {
        self.tables.read().port_map.len()
    }

    /// Sweeps expired sessions (`TCPNat.checkTimeout` parity).
    pub fn check_timeout(&self) {
        self.check_timeout_at(Instant::now());
    }

    pub fn check_timeout_at(&self, now: Instant) {
        let mut t = self.tables.write();
        let timeout = self.timeout;
        let mut expired_ports = Vec::new();
        for (&port, session) in &t.port_map {
            let max_idle = if session.closed {
                TCP_CLOSING_TIMEOUT
            } else {
                timeout
            };
            if now.saturating_duration_since(session.last_active) > max_idle {
                expired_ports.push((port, session.source, session.destination));
            }
        }
        for (port, src, dst) in expired_ports {
            t.port_map.remove(&port);
            let key = TcpNatKey {
                source: src,
                destination: dst,
            };
            if t.addr_map.get(&key) == Some(&port) {
                t.addr_map.remove(&key);
            }
        }
    }

    /// Looks up or allocates the NAT source port for `(source, destination)` (`TCPNat.Lookup` parity).
    /// Returns `0` only if all ports in `10000..=65535` are simultaneously occupied.
    pub fn lookup(&self, source: SocketAddr, destination: SocketAddr, flags: TcpFlags) -> u16 {
        let now = Instant::now();
        let key = TcpNatKey {
            source,
            destination,
        };
        let mut t = self.tables.write();
        if let Some(&existing_port) = t.addr_map.get(&key) {
            if let Some(session) = t.port_map.get_mut(&existing_port) {
                if session.observe(flags, false, now) {
                    return existing_port;
                }
            }
        }
        let old_port = t.addr_map.get(&key).copied();
        let Some(next_port) = t.allocate_port() else {
            return 0;
        };
        if let Some(old) = old_port {
            t.port_map.remove(&old);
        }
        let mut session = TcpSession {
            source,
            destination,
            last_active: now,
            fin_forward: false,
            fin_reverse: false,
            closed: false,
        };
        let _ = session.observe(flags, false, now);
        t.port_map.insert(next_port, session);
        t.addr_map.insert(key, next_port);
        next_port
    }

    /// Reverse-looks up the original `(source, destination)` session for `nat_port` (`TCPNat.LookupBack` parity).
    pub fn lookup_back(&self, nat_port: u16, flags: TcpFlags) -> Option<TcpSession> {
        let now = Instant::now();
        let mut t = self.tables.write();
        let session = t.port_map.get_mut(&nat_port)?;
        session.observe(flags, true, now);
        Some(*session)
    }

    /// Bidirectionally rewrites an IPv4 or IPv6 TCP packet in-place using the current atomic
    /// `listener_port` (`processIPv4TCP` / `processIPv6TCP` parity).
    ///
    /// Returns `Ok(true)` when `packet` was rewritten and should be written back to the TUN.
    pub fn rewrite_packet(
        &self,
        packet: &mut [u8],
        listener_ip: IpAddr,
        nat_client_ip: IpAddr,
        loopback_addrs: &[IpAddr],
        tx_checksum_offload: bool,
    ) -> Result<bool> {
        let target_port = self.listener_port();
        if target_port == 0 {
            return Ok(false);
        }
        match (ip_version(packet), listener_ip, nat_client_ip) {
            (IPV4_VERSION, IpAddr::V4(listen_v4), IpAddr::V4(client_v4)) => {
                let loop4: Vec<Ipv4Addr> = loopback_addrs
                    .iter()
                    .filter_map(|ip| match ip {
                        IpAddr::V4(v4) => Some(*v4),
                        IpAddr::V6(_) => None,
                    })
                    .collect();
                self.rewrite_ipv4_packet(
                    packet,
                    listen_v4,
                    target_port,
                    client_v4,
                    &loop4,
                    tx_checksum_offload,
                )
            }
            (IPV6_VERSION, IpAddr::V6(listen_v6), IpAddr::V6(client_v6)) => {
                let loop6: Vec<Ipv6Addr> = loopback_addrs
                    .iter()
                    .filter_map(|ip| match ip {
                        IpAddr::V6(v6) => Some(*v6),
                        IpAddr::V4(_) => None,
                    })
                    .collect();
                self.rewrite_ipv6_packet(
                    packet,
                    listen_v6,
                    target_port,
                    client_v6,
                    &loop6,
                    tx_checksum_offload,
                )
            }
            _ => Err(TunError::invalid(
                "system_nat: mismatched or invalid IP version",
            )),
        }
    }

    pub fn rewrite_ipv4_packet(
        &self,
        packet: &mut [u8],
        listener_ip: Ipv4Addr,
        listener_port: u16,
        nat_client_ip: Ipv4Addr,
        loopback_addrs: &[Ipv4Addr],
        tx_checksum_offload: bool,
    ) -> Result<bool> {
        let Some(ip_ro) = Ipv4::new_checked(&*packet) else {
            return Err(TunError::other("ipv4: invalid packet"));
        };
        if ip_ro.protocol() != TCP_PROTOCOL_NUMBER {
            return Ok(false);
        }
        if ip_ro.more() || ip_ro.fragment_offset() != 0 {
            return Err(TunError::other("ipv4: tcp: fragment dropped"));
        }
        let hlen = ip_ro.header_length() as usize;
        let tlen = ip_ro.total_length() as usize;
        if tlen < hlen + TCP_MINIMUM_SIZE {
            return Err(TunError::other("ipv4: tcp: invalid packet"));
        }
        let src_ip = ip_ro.source_addr();
        let dst_ip = ip_ro.destination_addr();
        let (src_port, dst_port, flags, valid_tcp) = {
            let tcp = Tcp::new(&packet[hlen..tlen]);
            (
                tcp.source_port(),
                tcp.destination_port(),
                tcp.flags(),
                tcp.is_valid(),
            )
        };
        if !valid_tcp {
            return Err(TunError::other("ipv4: tcp: invalid header offset"));
        }
        if !is_go_global_unicast(IpAddr::V4(dst_ip)) && !dst_ip.is_loopback() {
            return Ok(false);
        }

        if src_ip == listener_ip && src_port == listener_port {
            let session = self.lookup_back(dst_port, flags).ok_or_else(|| {
                TunError::other(format!("ipv4: tcp: session not found: {dst_port}"))
            })?;
            let (IpAddr::V4(orig_src), IpAddr::V4(orig_dst)) =
                (session.source.ip(), session.destination.ip())
            else {
                return Err(TunError::other("ipv4: tcp: session family mismatch"));
            };
            rewrite_ipv4_tcp_headers(
                &mut packet[..tlen],
                hlen,
                tx_checksum_offload,
                orig_dst,
                Some(session.destination.port()),
                orig_src,
                Some(session.source.port()),
            );
            return Ok(true);
        }

        if loopback_addrs.contains(&dst_ip) {
            rewrite_ipv4_tcp_headers(
                &mut packet[..tlen],
                hlen,
                tx_checksum_offload,
                dst_ip,
                None,
                src_ip,
                None,
            );
            return Ok(true);
        }

        let source = SocketAddr::new(IpAddr::V4(src_ip), src_port);
        let destination = SocketAddr::new(IpAddr::V4(dst_ip), dst_port);
        let nat_port = self.lookup(source, destination, flags);
        if nat_port == 0 {
            return Err(TunError::other("ipv4: tcp: NAT port space exhausted"));
        }
        rewrite_ipv4_tcp_headers(
            &mut packet[..tlen],
            hlen,
            tx_checksum_offload,
            nat_client_ip,
            Some(nat_port),
            listener_ip,
            Some(listener_port),
        );
        Ok(true)
    }

    pub fn rewrite_ipv6_packet(
        &self,
        packet: &mut [u8],
        listener_ip: Ipv6Addr,
        listener_port: u16,
        nat_client_ip: Ipv6Addr,
        loopback_addrs: &[Ipv6Addr],
        tx_checksum_offload: bool,
    ) -> Result<bool> {
        let Some(ip_ro) = Ipv6::new_checked(&*packet) else {
            return Err(TunError::other("ipv6: invalid packet"));
        };
        if ip_ro.next_header() != TCP_PROTOCOL_NUMBER {
            return Ok(false);
        }
        let plen = ip_ro.payload_length() as usize;
        if plen < TCP_MINIMUM_SIZE {
            return Err(TunError::other("ipv6: tcp: invalid packet"));
        }
        let hlen = sing_tun_proto::header::IPV6_MINIMUM_SIZE;
        let tlen = hlen + plen;
        let src_ip = ip_ro.source_addr();
        let dst_ip = ip_ro.destination_addr();
        let (src_port, dst_port, flags, valid_tcp) = {
            let tcp = Tcp::new(&packet[hlen..tlen]);
            (
                tcp.source_port(),
                tcp.destination_port(),
                tcp.flags(),
                tcp.is_valid(),
            )
        };
        if !valid_tcp {
            return Err(TunError::other("ipv6: tcp: invalid header offset"));
        }
        if !is_go_global_unicast(IpAddr::V6(dst_ip)) && !dst_ip.is_loopback() {
            return Ok(false);
        }

        if src_ip == listener_ip && src_port == listener_port {
            let session = self.lookup_back(dst_port, flags).ok_or_else(|| {
                TunError::other(format!("ipv6: tcp: session not found: {dst_port}"))
            })?;
            let (IpAddr::V6(orig_src), IpAddr::V6(orig_dst)) =
                (session.source.ip(), session.destination.ip())
            else {
                return Err(TunError::other("ipv6: tcp: session family mismatch"));
            };
            rewrite_ipv6_tcp_headers(
                &mut packet[..tlen],
                hlen,
                tx_checksum_offload,
                orig_dst,
                Some(session.destination.port()),
                orig_src,
                Some(session.source.port()),
            );
            return Ok(true);
        }

        if loopback_addrs.contains(&dst_ip) {
            rewrite_ipv6_tcp_headers(
                &mut packet[..tlen],
                hlen,
                tx_checksum_offload,
                dst_ip,
                None,
                src_ip,
                None,
            );
            return Ok(true);
        }

        let source = SocketAddr::new(IpAddr::V6(src_ip), src_port);
        let destination = SocketAddr::new(IpAddr::V6(dst_ip), dst_port);
        let nat_port = self.lookup(source, destination, flags);
        if nat_port == 0 {
            return Err(TunError::other("ipv6: tcp: NAT port space exhausted"));
        }
        rewrite_ipv6_tcp_headers(
            &mut packet[..tlen],
            hlen,
            tx_checksum_offload,
            nat_client_ip,
            Some(nat_port),
            listener_ip,
            Some(listener_port),
        );
        Ok(true)
    }
}

/// Incremental IPv4 + TCP header rewriter (`rewriteIPv4TCP` parity).
pub fn rewrite_ipv4_tcp_headers(
    packet: &mut [u8],
    ip_hlen: usize,
    tx_checksum_offload: bool,
    new_src: Ipv4Addr,
    new_src_port: Option<u16>,
    new_dst: Ipv4Addr,
    new_dst_port: Option<u16>,
) {
    let (old_src, old_dst) = {
        let ip = Ipv4::new(&packet[..ip_hlen]);
        (ip.source_addr(), ip.destination_addr())
    };
    if new_src != old_src {
        Ipv4Mut::new(&mut packet[..ip_hlen]).set_source_address_with_checksum_update(new_src);
        if !tx_checksum_offload {
            TcpMut::new(&mut packet[ip_hlen..])
                .update_checksum_pseudo_header_address(old_src, new_src, true);
        }
    }
    if new_dst != old_dst {
        Ipv4Mut::new(&mut packet[..ip_hlen]).set_destination_address_with_checksum_update(new_dst);
        if !tx_checksum_offload {
            TcpMut::new(&mut packet[ip_hlen..])
                .update_checksum_pseudo_header_address(old_dst, new_dst, true);
        }
    }
    let mut tcp = TcpMut::new(&mut packet[ip_hlen..]);
    if tx_checksum_offload {
        if let Some(sp) = new_src_port {
            tcp.set_source_port(sp);
        }
        if let Some(dp) = new_dst_port {
            tcp.set_destination_port(dp);
        }
        tcp.set_checksum(0);
    } else {
        if let Some(sp) = new_src_port {
            tcp.set_source_port_with_checksum_update(sp);
        }
        if let Some(dp) = new_dst_port {
            tcp.set_destination_port_with_checksum_update(dp);
        }
    }
}

/// Incremental IPv6 + TCP header rewriter (`rewriteIPv6TCP` parity).
pub fn rewrite_ipv6_tcp_headers(
    packet: &mut [u8],
    ip_hlen: usize,
    tx_checksum_offload: bool,
    new_src: Ipv6Addr,
    new_src_port: Option<u16>,
    new_dst: Ipv6Addr,
    new_dst_port: Option<u16>,
) {
    let (old_src, old_dst) = {
        let ip = Ipv6::new(&packet[..ip_hlen]);
        (ip.source_addr(), ip.destination_addr())
    };
    if new_src != old_src {
        Ipv6Mut::new(&mut packet[..ip_hlen]).set_source_addr(new_src);
        if !tx_checksum_offload {
            TcpMut::new(&mut packet[ip_hlen..])
                .update_checksum_pseudo_header_address(old_src, new_src, true);
        }
    }
    if new_dst != old_dst {
        Ipv6Mut::new(&mut packet[..ip_hlen]).set_destination_addr(new_dst);
        if !tx_checksum_offload {
            TcpMut::new(&mut packet[ip_hlen..])
                .update_checksum_pseudo_header_address(old_dst, new_dst, true);
        }
    }
    let mut tcp = TcpMut::new(&mut packet[ip_hlen..]);
    if tx_checksum_offload {
        if let Some(sp) = new_src_port {
            tcp.set_source_port(sp);
        }
        if let Some(dp) = new_dst_port {
            tcp.set_destination_port(dp);
        }
        tcp.set_checksum(0);
    } else {
        if let Some(sp) = new_src_port {
            tcp.set_source_port_with_checksum_update(sp);
        }
        if let Some(dp) = new_dst_port {
            tcp.set_destination_port_with_checksum_update(dp);
        }
    }
}
