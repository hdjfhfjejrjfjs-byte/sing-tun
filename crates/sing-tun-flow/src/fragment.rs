//! Stateful IPv4/IPv6 fragment correlation table (`flow_fragment.go` 1:1 port).

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use parking_lot::Mutex;
use sing_tun_proto::header::{
    Ipv4, Ipv6, Ipv6Fragment, IPV4_VERSION, IPV6_FRAGMENT_HEADER_SIZE, IPV6_MINIMUM_SIZE,
};

use crate::parser::{parse_forward_packet, ForwardPacket};
use crate::rewrite::RewriteRule;

/// Fragment reassembly tracking timeout (`30s`, `flow_fragment.go:fragmentTimeout`).
pub const FRAGMENT_TIMEOUT: Duration = Duration::from_secs(30);

/// Minimum interval between capacity-pressure table sweeps (`1s`, `flow_fragment.go:fragmentSweepInterval`).
pub const FRAGMENT_SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// Maximum concurrent tracked fragmented datagrams (`4096`, `flow_fragment.go:fragmentTableCapacity`).
pub const FRAGMENT_TABLE_CAPACITY: usize = 4096;

/// Four-tuple IP fragment identification key (`flow_fragment.go:fragmentKey`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FragmentKey {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub protocol: u8,
    pub id: u32,
}

impl FragmentKey {
    #[inline]
    pub const fn new(source: IpAddr, destination: IpAddr, protocol: u8, id: u32) -> Self {
        Self {
            source,
            destination,
            protocol,
            id,
        }
    }
}

/// Parsed IPv4 or IPv6 fragment header metadata (`flow_fragment.go:fragmentInfo`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FragmentInfo<'a> {
    pub protocol: u8,
    pub id: u32,
    /// Byte offset into the unfragmented transport payload (`multiple of 8`).
    pub offset: usize,
    pub more: bool,
    pub payload: &'a [u8],
    /// Byte offset of `payload` from the start of the outer IP packet.
    pub payload_offset: usize,
}

/// Extracts [`FragmentInfo`] from a packet and its [`ForwardPacket`] (`flow_fragment.go:parseFragment`).
pub fn parse_fragment<'a>(packet: &'a [u8], parsed: &ForwardPacket) -> Option<FragmentInfo<'a>> {
    if parsed.ip_version == IPV4_VERSION {
        let ip_hdr = Ipv4::new(packet);
        let hlen = usize::from(ip_hdr.header_length()).min(packet.len());
        let tlen = usize::from(ip_hdr.total_length())
            .min(packet.len())
            .max(hlen);
        let payload = &packet[hlen..tlen];
        return Some(FragmentInfo {
            protocol: parsed.protocol,
            id: u32::from(ip_hdr.id()),
            offset: usize::from(ip_hdr.fragment_offset()),
            more: ip_hdr.more(),
            payload,
            payload_offset: hlen,
        });
    }

    if packet.len() <= IPV6_MINIMUM_SIZE {
        return None;
    }
    let v6 = Ipv6::new(packet);
    let end = IPV6_MINIMUM_SIZE
        .saturating_add(usize::from(v6.payload_length()))
        .min(packet.len());
    let ipv6_payload = &packet[IPV6_MINIMUM_SIZE..end];
    let fragment_header = Ipv6Fragment::new(ipv6_payload);
    if !fragment_header.is_valid() {
        return None;
    }
    let payload_offset = IPV6_MINIMUM_SIZE + IPV6_FRAGMENT_HEADER_SIZE;
    Some(FragmentInfo {
        protocol: fragment_header.next_header(),
        id: fragment_header.id(),
        offset: usize::from(fragment_header.fragment_offset()) * 8,
        more: fragment_header.more(),
        payload: &packet[payload_offset..end],
        payload_offset,
    })
}

/// Convenience helper parsing a raw IP packet directly into `(ForwardPacket, FragmentInfo)`.
pub fn parse_fragment_packet(packet: &[u8]) -> Option<(ForwardPacket, FragmentInfo<'_>)> {
    let parsed = parse_forward_packet(packet)?;
    if !parsed.fragment {
        return None;
    }
    let info = parse_fragment(packet, &parsed)?;
    Some((parsed, info))
}

/// Tracked fragment state entry (`flow_fragment.go:fragmentEntry`).
#[derive(Clone, Debug)]
pub struct FragmentEntry<V> {
    pub flow: V,
    pub rule: Option<RewriteRule>,
    pub deadline_ns: i64,
    pub received: usize,
    pub total: isize,
}

struct FragmentTableInner<V> {
    entries: HashMap<FragmentKey, FragmentEntry<V>>,
    last_sweep_ns: i64,
}

/// Bounded fragment tracking table with 30s timeout, 1s sweep interval, 4096 capacity,
/// and exact byte-completion auto-eviction (`flow_fragment.go:fragmentTable`).
pub struct FragmentTable<V = ()> {
    inner: Mutex<FragmentTableInner<V>>,
}

impl<V> Default for FragmentTable<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V> FragmentTable<V> {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(FragmentTableInner {
                entries: HashMap::new(),
                last_sweep_ns: 0,
            }),
        }
    }

    pub fn len(&self) -> usize {
        self.inner.lock().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.lock().entries.is_empty()
    }

    pub fn insert(
        &self,
        key: FragmentKey,
        flow: V,
        rule: Option<RewriteRule>,
        received: usize,
        now_ns: i64,
    ) {
        let mut guard = self.inner.lock();
        if guard.entries.len() >= FRAGMENT_TABLE_CAPACITY {
            if now_ns.saturating_sub(guard.last_sweep_ns)
                < FRAGMENT_SWEEP_INTERVAL.as_nanos() as i64
            {
                return;
            }
            guard.last_sweep_ns = now_ns;
            guard.entries.retain(|_, entry| entry.deadline_ns >= now_ns);
            if guard.entries.len() >= FRAGMENT_TABLE_CAPACITY {
                return;
            }
        }
        guard.entries.insert(
            key,
            FragmentEntry {
                flow,
                rule,
                deadline_ns: now_ns.saturating_add(FRAGMENT_TIMEOUT.as_nanos() as i64),
                received,
                total: -1,
            },
        );
    }

    pub fn remove(&self, key: &FragmentKey) {
        self.inner.lock().entries.remove(key);
    }
}

impl<V: Clone> FragmentTable<V> {
    pub fn lookup(
        &self,
        key: &FragmentKey,
        info: &FragmentInfo<'_>,
        now_ns: i64,
    ) -> Option<FragmentEntry<V>> {
        let mut guard = self.inner.lock();
        let expired = match guard.entries.get(key) {
            None => return None,
            Some(entry) => entry.deadline_ns < now_ns,
        };
        if expired {
            guard.entries.remove(key);
            return None;
        }

        let (result, completed) = {
            let entry = guard.entries.get_mut(key)?;
            entry.received = entry.received.saturating_add(info.payload.len());
            if !info.more {
                entry.total = info.offset.saturating_add(info.payload.len()) as isize;
            }
            let done = entry.total >= 0 && (entry.received as isize) >= entry.total;
            (entry.clone(), done)
        };

        if completed {
            guard.entries.remove(key);
        }
        Some(result)
    }
}
