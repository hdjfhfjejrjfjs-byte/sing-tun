//! Pure-Rust IPv4/IPv6 interval set (`go4.org/netipx.IPSet` parity) and local address helpers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use sing_tun_core::{IpPrefix, NetInterface};

/// Inclusive IP address range `[from, to]`, mirroring `netipx.IPRange`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpAddrRange {
    V4 { from: Ipv4Addr, to: Ipv4Addr },
    V6 { from: Ipv6Addr, to: Ipv6Addr },
}

impl IpAddrRange {
    pub const fn v4(from: Ipv4Addr, to: Ipv4Addr) -> Self {
        Self::V4 { from, to }
    }

    pub const fn v6(from: Ipv6Addr, to: Ipv6Addr) -> Self {
        Self::V6 { from, to }
    }

    pub const fn is_ipv4(&self) -> bool {
        matches!(self, Self::V4 { .. })
    }

    pub const fn is_ipv6(&self) -> bool {
        matches!(self, Self::V6 { .. })
    }

    pub const fn from_addr(&self) -> IpAddr {
        match *self {
            Self::V4 { from, .. } => IpAddr::V4(from),
            Self::V6 { from, .. } => IpAddr::V6(from),
        }
    }

    pub const fn to_addr(&self) -> IpAddr {
        match *self {
            Self::V4 { to, .. } => IpAddr::V4(to),
            Self::V6 { to, .. } => IpAddr::V6(to),
        }
    }

    /// Returns `to + 1`, or `None` if `to` is the maximum address in its family.
    pub fn next_after_end(&self) -> Option<IpAddr> {
        match *self {
            Self::V4 { to, .. } => u32::from(to)
                .checked_add(1)
                .map(|n| IpAddr::V4(Ipv4Addr::from(n))),
            Self::V6 { to, .. } => u128::from(to)
                .checked_add(1)
                .map(|n| IpAddr::V6(Ipv6Addr::from(n))),
        }
    }
}

/// Disjoint, sorted, coalesced set of IPv4 and IPv6 address intervals (`netipx.IPSet`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpRangeSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl IpRangeSet {
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    pub fn ranges(&self) -> Vec<IpAddrRange> {
        let mut out = Vec::with_capacity(self.v4.len() + self.v6.len());
        for &(s, e) in &self.v4 {
            out.push(IpAddrRange::V4 {
                from: Ipv4Addr::from(s),
                to: Ipv4Addr::from(e),
            });
        }
        for &(s, e) in &self.v6 {
            out.push(IpAddrRange::V6 {
                from: Ipv6Addr::from(s),
                to: Ipv6Addr::from(e),
            });
        }
        out
    }

    pub fn prefixes(&self) -> Vec<IpPrefix> {
        let mut out = Vec::new();
        for &(start, end) in &self.v4 {
            decompose_v4_range(start, end, &mut out);
        }
        for &(start, end) in &self.v6 {
            decompose_v6_range(start, end, &mut out);
        }
        out
    }

    pub fn contains(&self, addr: IpAddr) -> bool {
        match addr {
            IpAddr::V4(v4) => {
                let x = u32::from(v4);
                self.v4
                    .binary_search_by(|&(s, e)| {
                        if x < s {
                            std::cmp::Ordering::Greater
                        } else if x > e {
                            std::cmp::Ordering::Less
                        } else {
                            std::cmp::Ordering::Equal
                        }
                    })
                    .is_ok()
            }
            IpAddr::V6(v6) => {
                let x = u128::from(v6);
                self.v6
                    .binary_search_by(|&(s, e)| {
                        if x < s {
                            std::cmp::Ordering::Greater
                        } else if x > e {
                            std::cmp::Ordering::Less
                        } else {
                            std::cmp::Ordering::Equal
                        }
                    })
                    .is_ok()
            }
        }
    }
}

/// Builder for [`IpRangeSet`] (`netipx.IPSetBuilder`).
#[derive(Clone, Debug, Default)]
pub struct IpRangeSetBuilder {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl IpRangeSetBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_prefix(&mut self, prefix: IpPrefix) {
        match prefix {
            IpPrefix::V4 { addr, bits } => {
                let mask = IpPrefix::v4_mask(bits);
                let start = u32::from(addr) & mask;
                let end = start | !mask;
                self.v4.push((start, end));
                normalize_v4(&mut self.v4);
            }
            IpPrefix::V6 { addr, bits } => {
                let mask = IpPrefix::v6_mask(bits);
                let start = u128::from(addr) & mask;
                let end = start | !mask;
                self.v6.push((start, end));
                normalize_v6(&mut self.v6);
            }
        }
    }

    pub fn remove_prefix(&mut self, prefix: IpPrefix) {
        match prefix {
            IpPrefix::V4 { addr, bits } => {
                let mask = IpPrefix::v4_mask(bits);
                let start = u32::from(addr) & mask;
                let end = start | !mask;
                normalize_v4(&mut self.v4);
                self.v4 = subtract_v4(&self.v4, start, end);
            }
            IpPrefix::V6 { addr, bits } => {
                let mask = IpPrefix::v6_mask(bits);
                let start = u128::from(addr) & mask;
                let end = start | !mask;
                normalize_v6(&mut self.v6);
                self.v6 = subtract_v6(&self.v6, start, end);
            }
        }
    }

    pub fn add_set(&mut self, set: &IpRangeSet) {
        self.v4.extend_from_slice(&set.v4);
        self.v6.extend_from_slice(&set.v6);
        normalize_v4(&mut self.v4);
        normalize_v6(&mut self.v6);
    }

    pub fn remove_set(&mut self, set: &IpRangeSet) {
        normalize_v4(&mut self.v4);
        for &(s, e) in &set.v4 {
            self.v4 = subtract_v4(&self.v4, s, e);
        }
        normalize_v6(&mut self.v6);
        for &(s, e) in &set.v6 {
            self.v6 = subtract_v6(&self.v6, s, e);
        }
    }

    pub fn intersect(&mut self, set: &IpRangeSet) {
        normalize_v4(&mut self.v4);
        normalize_v6(&mut self.v6);
        self.v4 = intersect_v4(&self.v4, &set.v4);
        self.v6 = intersect_v6(&self.v6, &set.v6);
    }

    pub fn build(&self) -> IpRangeSet {
        let mut v4 = self.v4.clone();
        let mut v6 = self.v6.clone();
        normalize_v4(&mut v4);
        normalize_v6(&mut v6);
        IpRangeSet { v4, v6 }
    }
}

fn normalize_v4(ranges: &mut Vec<(u32, u32)>) {
    if ranges.len() <= 1 {
        return;
    }
    ranges.sort_unstable_by_key(|&(s, _)| s);
    let mut out: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for &(s, e) in ranges.iter() {
        if let Some(last) = out.last_mut() {
            if s <= last.1.saturating_add(1) {
                if e > last.1 {
                    last.1 = e;
                }
                continue;
            }
        }
        out.push((s, e));
    }
    *ranges = out;
}

fn normalize_v6(ranges: &mut Vec<(u128, u128)>) {
    if ranges.len() <= 1 {
        return;
    }
    ranges.sort_unstable_by_key(|&(s, _)| s);
    let mut out: Vec<(u128, u128)> = Vec::with_capacity(ranges.len());
    for &(s, e) in ranges.iter() {
        if let Some(last) = out.last_mut() {
            if s <= last.1.saturating_add(1) {
                if e > last.1 {
                    last.1 = e;
                }
                continue;
            }
        }
        out.push((s, e));
    }
    *ranges = out;
}

fn subtract_v4(ranges: &[(u32, u32)], rem_start: u32, rem_end: u32) -> Vec<(u32, u32)> {
    let mut out = Vec::with_capacity(ranges.len());
    for &(s, e) in ranges {
        if e < rem_start || s > rem_end {
            out.push((s, e));
            continue;
        }
        if s < rem_start {
            out.push((s, rem_start - 1));
        }
        if e > rem_end {
            out.push((rem_end + 1, e));
        }
    }
    out
}

fn subtract_v6(ranges: &[(u128, u128)], rem_start: u128, rem_end: u128) -> Vec<(u128, u128)> {
    let mut out = Vec::with_capacity(ranges.len());
    for &(s, e) in ranges {
        if e < rem_start || s > rem_end {
            out.push((s, e));
            continue;
        }
        if s < rem_start {
            out.push((s, rem_start - 1));
        }
        if e > rem_end {
            out.push((rem_end + 1, e));
        }
    }
    out
}

fn intersect_v4(a: &[(u32, u32)], b: &[(u32, u32)]) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        let s = a[i].0.max(b[j].0);
        let e = a[i].1.min(b[j].1);
        if s <= e {
            out.push((s, e));
        }
        if a[i].1 < b[j].1 {
            i += 1;
        } else {
            j += 1;
        }
    }
    out
}

fn intersect_v6(a: &[(u128, u128)], b: &[(u128, u128)]) -> Vec<(u128, u128)> {
    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        let s = a[i].0.max(b[j].0);
        let e = a[i].1.min(b[j].1);
        if s <= e {
            out.push((s, e));
        }
        if a[i].1 < b[j].1 {
            i += 1;
        } else {
            j += 1;
        }
    }
    out
}

fn decompose_v4_range(mut cur: u32, end: u32, out: &mut Vec<IpPrefix>) {
    loop {
        if cur == 0 && end == u32::MAX {
            out.push(IpPrefix::v4(Ipv4Addr::UNSPECIFIED, 0));
            return;
        }
        let tz = cur.trailing_zeros().min(32);
        let rem = u64::from(end) - u64::from(cur) + 1;
        let max_pow = 63 - rem.leading_zeros();
        let host_bits = tz.min(max_pow);
        let prefix_bits = (32 - host_bits) as u8;
        out.push(IpPrefix::v4(Ipv4Addr::from(cur), prefix_bits));
        let block = 1u64 << host_bits;
        let next = u64::from(cur) + block;
        if next > u64::from(end) {
            break;
        }
        cur = next as u32;
    }
}

fn decompose_v6_range(mut cur: u128, end: u128, out: &mut Vec<IpPrefix>) {
    loop {
        if cur == 0 && end == u128::MAX {
            out.push(IpPrefix::v6(Ipv6Addr::UNSPECIFIED, 0));
            return;
        }
        let tz = cur.trailing_zeros().min(128);
        // `end - cur` fits in u128; since !(cur == 0 && end == u128::MAX), `diff < u128::MAX`,
        // so `count = (end - cur) + 1` fits in `u128` without overflow!
        let count = (end - cur) + 1;
        let max_pow = 127 - count.leading_zeros();
        let host_bits = tz.min(max_pow);
        let prefix_bits = (128 - host_bits) as u8;
        out.push(IpPrefix::v6(Ipv6Addr::from(cur), prefix_bits));
        let block_minus_one = if host_bits == 0 {
            0u128
        } else {
            (1u128 << host_bits) - 1
        };
        if cur >= end - block_minus_one {
            break;
        }
        cur += block_minus_one + 1;
    }
}

/// Reports whether `addr` is a global unicast address per Go's `netip.Addr.IsGlobalUnicast()`.
///
/// Note: in Go `net/netip`, RFC 1918 private IPv4 and RFC 4193 ULA IPv6 addresses ARE global unicast;
/// excluded addresses are unspecified, IPv4 broadcast (`255.255.255.255`), loopback, multicast,
/// and link-local unicast (`169.254.0.0/16`, `fe80::/10`).
pub fn is_global_unicast(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            !v4.is_unspecified()
                && v4 != Ipv4Addr::BROADCAST
                && !v4.is_loopback()
                && !v4.is_multicast()
                && !v4.is_link_local()
        }
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            let is_link_local_unicast = octets[0] == 0xfe && (octets[1] & 0xc0) == 0x80;
            !v6.is_unspecified()
                && !v6.is_loopback()
                && !v6.is_multicast()
                && !is_link_local_unicast
        }
    }
}

/// Reports whether `v6` is an IPv4-mapped IPv6 address (`::ffff:0:0/96`), matching `netip.Addr.Is4In6()`.
pub const fn is_ipv4_in_ipv6(v6: Ipv6Addr) -> bool {
    let b = v6.octets();
    b[0] == 0
        && b[1] == 0
        && b[2] == 0
        && b[3] == 0
        && b[4] == 0
        && b[5] == 0
        && b[6] == 0
        && b[7] == 0
        && b[8] == 0
        && b[9] == 0
        && b[10] == 0xff
        && b[11] == 0xff
}

/// Extracts local interface prefixes (`iface.name == "lo" || is_global_unicast(prefix.addr())`).
///
/// When `mask_and_dedup` is `true`, prefixes are masked and deduplicated while preserving order
/// (matching `redirect_iptables.go:findLocalAddresses`); when `false`, host bits are preserved
/// (matching `redirect_nftables.go:setupNFTables`).
pub fn collect_local_addresses(interfaces: &[NetInterface], mask_and_dedup: bool) -> Vec<IpPrefix> {
    let mut out = Vec::new();
    for iface in interfaces {
        for &prefix in &iface.addresses {
            if iface.name == "lo" || is_global_unicast(prefix.addr()) {
                let item = if mask_and_dedup {
                    prefix.masked()
                } else {
                    prefix
                };
                if !mask_and_dedup || !out.contains(&item) {
                    out.push(item);
                }
            }
        }
    }
    out
}
