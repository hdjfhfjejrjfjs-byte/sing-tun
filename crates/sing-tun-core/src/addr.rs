use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::str::FromStr;

use crate::error::{Result, TunError};

/// Returns the next sequential IP address within the same address family,
/// returning `None` on overflow (`255.255.255.255` or `ffff:...:ffff`).
/// Mirrors Go's `netip.Addr.Next()`.
pub fn next_ip(addr: IpAddr) -> Option<IpAddr> {
    match addr {
        IpAddr::V4(v4) => u32::from(v4)
            .checked_add(1)
            .map(|n| IpAddr::V4(Ipv4Addr::from(n))),
        IpAddr::V6(v6) => u128::from(v6)
            .checked_add(1)
            .map(|n| IpAddr::V6(Ipv6Addr::from(n))),
    }
}

/// Host-preserving IP prefix, faithfully mirroring Go's `netip.Prefix`.
///
/// Unlike network-normalizing types, `172.19.0.1/30` retains `addr() == 172.19.0.1`
/// while `masked()` yields `172.19.0.0/30`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IpPrefix {
    V4 { addr: Ipv4Addr, bits: u8 },
    V6 { addr: Ipv6Addr, bits: u8 },
}

impl IpPrefix {
    pub fn new(addr: IpAddr, bits: u8) -> Result<Self> {
        match addr {
            IpAddr::V4(v4) => {
                if bits > 32 {
                    return Err(TunError::invalid(format!(
                        "IPv4 prefix bits out of range: {bits}"
                    )));
                }
                Ok(Self::V4 { addr: v4, bits })
            }
            IpAddr::V6(v6) => {
                if bits > 128 {
                    return Err(TunError::invalid(format!(
                        "IPv6 prefix bits out of range: {bits}"
                    )));
                }
                Ok(Self::V6 { addr: v6, bits })
            }
        }
    }

    pub const fn v4(addr: Ipv4Addr, bits: u8) -> Self {
        assert!(bits <= 32, "IPv4 prefix bits > 32");
        Self::V4 { addr, bits }
    }

    pub const fn v6(addr: Ipv6Addr, bits: u8) -> Self {
        assert!(bits <= 128, "IPv6 prefix bits > 128");
        Self::V6 { addr, bits }
    }

    pub const fn addr(&self) -> IpAddr {
        match *self {
            Self::V4 { addr, .. } => IpAddr::V4(addr),
            Self::V6 { addr, .. } => IpAddr::V6(addr),
        }
    }

    pub const fn bits(&self) -> u8 {
        match *self {
            Self::V4 { bits, .. } | Self::V6 { bits, .. } => bits,
        }
    }

    pub const fn is_ipv4(&self) -> bool {
        matches!(self, Self::V4 { .. })
    }

    pub const fn is_ipv6(&self) -> bool {
        matches!(self, Self::V6 { .. })
    }

    pub const fn is_single_ip(&self) -> bool {
        match *self {
            Self::V4 { bits, .. } => bits == 32,
            Self::V6 { bits, .. } => bits == 128,
        }
    }

    pub const fn v4_mask(bits: u8) -> u32 {
        if bits == 0 {
            0
        } else if bits >= 32 {
            u32::MAX
        } else {
            !0u32 << (32 - bits)
        }
    }

    pub const fn v6_mask(bits: u8) -> u128 {
        if bits == 0 {
            0
        } else if bits >= 128 {
            u128::MAX
        } else {
            !0u128 << (128 - bits)
        }
    }

    pub fn masked(&self) -> Self {
        match *self {
            Self::V4 { addr, bits } => {
                let net = u32::from(addr) & Self::v4_mask(bits);
                Self::V4 {
                    addr: Ipv4Addr::from(net),
                    bits,
                }
            }
            Self::V6 { addr, bits } => {
                let net = u128::from(addr) & Self::v6_mask(bits);
                Self::V6 {
                    addr: Ipv6Addr::from(net),
                    bits,
                }
            }
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (Self::V4 { addr, bits }, IpAddr::V4(target)) => {
                let mask = Self::v4_mask(bits);
                (u32::from(addr) & mask) == (u32::from(target) & mask)
            }
            (Self::V6 { addr, bits }, IpAddr::V6(target)) => {
                let mask = Self::v6_mask(bits);
                (u128::from(addr) & mask) == (u128::from(target) & mask)
            }
            _ => false,
        }
    }

    pub fn broadcast_v4(&self) -> Option<Ipv4Addr> {
        match *self {
            Self::V4 { addr, bits } => {
                let mask = Self::v4_mask(bits);
                Some(Ipv4Addr::from((u32::from(addr) & mask) | !mask))
            }
            Self::V6 { .. } => None,
        }
    }
}

impl fmt::Display for IpPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::V4 { addr, bits } => write!(f, "{addr}/{bits}"),
            Self::V6 { addr, bits } => write!(f, "{addr}/{bits}"),
        }
    }
}

impl FromStr for IpPrefix {
    type Err = TunError;

    fn from_str(s: &str) -> Result<Self> {
        let (addr_str, bits_str) = s
            .split_once('/')
            .ok_or_else(|| TunError::invalid(format!("missing '/' in prefix: {s}")))?;
        let addr: IpAddr = addr_str
            .parse()
            .map_err(|e| TunError::invalid(format!("invalid IP in prefix '{s}': {e}")))?;
        let bits: u8 = bits_str
            .parse()
            .map_err(|e| TunError::invalid(format!("invalid bits in prefix '{s}': {e}")))?;
        Self::new(addr, bits)
    }
}

/// Mirrors `tun.HasNextAddress(prefix, count)` from `stack.go`.
pub fn has_next_address(prefix: IpPrefix, count: usize) -> bool {
    let mut check = prefix.addr();
    for _ in 0..count {
        match next_ip(check) {
            Some(next) => check = next,
            None => return false,
        }
    }
    prefix.contains(check)
}

/// Mirrors `tun.BroadcastAddr(inet4Address)` from `stack.go`
/// (returns `None` for `/31` RFC 3021 point-to-point links and `/32` host prefixes where `bcast == prefix.addr()`).
pub fn broadcast_addr(inet4_address: &[IpPrefix]) -> Option<Ipv4Addr> {
    let first = inet4_address.first()?;
    let bcast = first.broadcast_v4()?;
    if IpAddr::V4(bcast) != first.addr() && first.bits() < 31 {
        Some(bcast)
    } else {
        None
    }
}

/// Endpoint address supporting both IP literals and domain names (`metadata.Socksaddr`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Socksaddr {
    Ip(SocketAddr),
    Fqdn { host: String, port: u16 },
}

impl Socksaddr {
    pub fn from_ip(addr: IpAddr, port: u16) -> Self {
        Self::Ip(SocketAddr::new(addr, port))
    }

    pub const fn from_v4(addr: Ipv4Addr, port: u16) -> Self {
        Self::Ip(SocketAddr::V4(SocketAddrV4::new(addr, port)))
    }

    pub const fn from_v6(addr: Ipv6Addr, port: u16) -> Self {
        Self::Ip(SocketAddr::V6(SocketAddrV6::new(addr, port, 0, 0)))
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(sa) => sa.port(),
            Self::Fqdn { port, .. } => *port,
        }
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Self::Ip(sa) => Some(sa.ip()),
            Self::Fqdn { .. } => None,
        }
    }

    pub fn socket_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Ip(sa) => Some(*sa),
            Self::Fqdn { .. } => None,
        }
    }
}

impl From<SocketAddr> for Socksaddr {
    fn from(value: SocketAddr) -> Self {
        Self::Ip(value)
    }
}

impl fmt::Display for Socksaddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(sa) => fmt::Display::fmt(sa, f),
            Self::Fqdn { host, port } => write!(f, "{host}:{port}"),
        }
    }
}

/// Inclusive UID or numeric range (`sing/common/ranges.Range[uint32]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UidRange {
    pub start: u32,
    pub end: u32,
}

impl UidRange {
    pub const fn new(start: u32, end: u32) -> Self {
        Self { start, end }
    }

    pub const fn single(uid: u32) -> Self {
        Self {
            start: uid,
            end: uid,
        }
    }

    pub const fn contains(&self, uid: u32) -> bool {
        uid >= self.start && uid <= self.end
    }
}
