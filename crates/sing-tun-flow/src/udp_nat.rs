//! Stateful userspace UDP NAT table with bounded LRU session/filter caches, 3×3 RFC 4787
//! mapping × filtering matrix, 256-bucket prefix egress classifier, and background idle cleanup
//! (`udp_nat.go` & `udp_nat_cleanup.go` 1:1 port).

use std::any::Any;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use arc_swap::ArcSwapOption;
use parking_lot::{Condvar, Mutex};
use sing_tun_core::{
    CancelToken, CloseHandlerFunc, Handler, InterfaceFinder, IpPrefix, NATFiltering, NATMapping,
    NetInterface, PacketWriter, Result, Socksaddr, TunError, UdpPacketConn,
};

use crate::dns::unmap_ip;

/// Default maximum UDP NAT sessions on iOS (`4096`, `udp_nat.go`).
pub const DEFAULT_UDP_NAT_MAX_SIZE_IOS: u32 = 4096;

/// Default maximum UDP NAT sessions on non-iOS platforms (`16384`, `udp_nat.go`).
pub const DEFAULT_UDP_NAT_MAX_SIZE: u32 = 16384;

/// Prefix count threshold above which `UDPNat` switches from linear scan to 256-bucket lookup
/// (`udp_nat.go:udpNatEgressLinearThreshold`).
pub const UDP_NAT_EGRESS_LINEAR_THRESHOLD: usize = 8;

const UDP_NAT_STATE_CREATED: u32 = 0;
const UDP_NAT_STATE_STARTED: u32 = 1;
const UDP_NAT_STATE_CLOSED: u32 = 2;

const PACKET_CHAN_CAPACITY: usize = 64;

/// Return value of [`UDPNatPrepareFunc`] when accepting a new UDP NAT session.
pub type UDPNatPrepareResult = (CancelToken, Arc<dyn PacketWriter>, Option<CloseHandlerFunc>);

/// Callback invoked before creating a new [`UDPNatConn`] session (`udp_nat.go:UDPNatPrepareFunc`).
pub type UDPNatPrepareFunc = Arc<
    dyn Fn(&Socksaddr, &Socksaddr, Option<&(dyn Any + Send + Sync)>) -> Option<UDPNatPrepareResult>
        + Send
        + Sync,
>;

/// Configuration options for [`UDPNat`] (`udp_nat.go:UDPNatOptions`).
#[derive(Clone)]
pub struct UDPNatOptions {
    pub handler: Option<Arc<dyn Handler>>,
    pub prepare: Option<UDPNatPrepareFunc>,
    pub timeout: Duration,
    pub shared: bool,
    pub mapping: NATMapping,
    pub filtering: NATFiltering,
    pub max_size: u32,
    pub interface_finder: Option<Arc<dyn InterfaceFinder>>,
}

impl Default for UDPNatOptions {
    fn default() -> Self {
        Self {
            handler: None,
            prepare: None,
            timeout: Duration::from_secs(300),
            shared: true,
            mapping: NATMapping::EndpointIndependent,
            filtering: NATFiltering::EndpointIndependent,
            max_size: 0,
            interface_finder: None,
        }
    }
}

impl std::fmt::Debug for UDPNatOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UDPNatOptions")
            .field("timeout", &self.timeout)
            .field("shared", &self.shared)
            .field("mapping", &self.mapping)
            .field("filtering", &self.filtering)
            .field("max_size", &self.max_size)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct UdpNatSessionKey {
    source_addr: IpAddr,
    destination_addr: Option<IpAddr>,
    source_port: u16,
    destination_port: u16,
    interface_index: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct UdpNatFilterKey {
    session_id: u64,
    peer: SocketAddr,
}

// ============================================================================
// 100% Safe O(1) Bounded Arena-Linked LRU Cache (`freelru` parity)
// ============================================================================

const LRU_NONE: u32 = u32::MAX;

struct LruNode<K, V> {
    key: K,
    value: V,
    ttl: Duration,
    expires_at: Option<Instant>,
    prev: u32,
    next: u32,
}

struct BoundedLruInner<K, V> {
    map: HashMap<K, u32>,
    nodes: Vec<Option<LruNode<K, V>>>,
    free_slots: Vec<u32>,
    head: u32,
    tail: u32,
    capacity: usize,
    default_ttl: Duration,
}

impl<K: Copy + Eq + Hash, V: Clone> BoundedLruInner<K, V> {
    fn new(capacity: usize, default_ttl: Duration) -> Self {
        Self {
            map: HashMap::new(),
            nodes: Vec::new(),
            free_slots: Vec::new(),
            head: LRU_NONE,
            tail: LRU_NONE,
            capacity: capacity.max(1),
            default_ttl,
        }
    }

    fn detach(&mut self, idx: u32) {
        let (prev, next) = {
            let Some(node) = self.nodes[idx as usize].as_mut() else {
                return;
            };
            let p = node.prev;
            let n = node.next;
            node.prev = LRU_NONE;
            node.next = LRU_NONE;
            (p, n)
        };
        if prev != LRU_NONE {
            if let Some(pnode) = self.nodes[prev as usize].as_mut() {
                pnode.next = next;
            }
        } else {
            self.head = next;
        }
        if next != LRU_NONE {
            if let Some(nnode) = self.nodes[next as usize].as_mut() {
                nnode.prev = prev;
            }
        } else {
            self.tail = prev;
        }
    }

    fn attach_front(&mut self, idx: u32) {
        let old_head = self.head;
        if let Some(node) = self.nodes[idx as usize].as_mut() {
            node.prev = LRU_NONE;
            node.next = old_head;
        }
        if old_head != LRU_NONE {
            if let Some(hnode) = self.nodes[old_head as usize].as_mut() {
                hnode.prev = idx;
            }
        } else {
            self.tail = idx;
        }
        self.head = idx;
    }

    fn move_to_front(&mut self, idx: u32) {
        if self.head == idx {
            return;
        }
        self.detach(idx);
        self.attach_front(idx);
    }

    fn remove_idx(&mut self, idx: u32) -> Option<(K, V)> {
        self.detach(idx);
        let node = self.nodes[idx as usize].take()?;
        self.map.remove(&node.key);
        self.free_slots.push(idx);
        Some((node.key, node.value))
    }

    fn evict_tail(&mut self) -> Option<(K, V)> {
        if self.tail == LRU_NONE {
            return None;
        }
        self.remove_idx(self.tail)
    }

    fn alloc_slot(&mut self, node: LruNode<K, V>) -> u32 {
        if let Some(idx) = self.free_slots.pop() {
            self.nodes[idx as usize] = Some(node);
            idx
        } else {
            let idx = self.nodes.len() as u32;
            self.nodes.push(Some(node));
            idx
        }
    }
}

struct SessionLru {
    inner: Mutex<BoundedLruInner<UdpNatSessionKey, Arc<UDPNatConn>>>,
}

type SessionFetchResult = (Option<(Arc<UDPNatConn>, bool)>, Vec<Arc<UDPNatConn>>);
type SessionPeekResult = (
    Option<(Arc<UDPNatConn>, Option<Instant>)>,
    Option<Arc<UDPNatConn>>,
);

impl SessionLru {
    fn new(capacity: usize, default_ttl: Duration) -> Self {
        Self {
            inner: Mutex::new(BoundedLruInner::new(capacity, default_ttl)),
        }
    }

    fn get_and_refresh_or_add<F>(&self, key: UdpNatSessionKey, construct: F) -> SessionFetchResult
    where
        F: FnOnce() -> Option<Arc<UDPNatConn>>,
    {
        let mut evicted = Vec::new();
        let mut guard = self.inner.lock();
        let now = Instant::now();

        if let Some(idx) = guard.map.get(&key).copied() {
            let healthy_and_live = guard.nodes[idx as usize].as_ref().is_some_and(|node| {
                !node.value.is_closed() && node.expires_at.is_none_or(|exp| now < exp)
            });
            if healthy_and_live {
                let val = {
                    let node = guard.nodes[idx as usize].as_mut().expect("present");
                    let ttl = node.ttl;
                    node.expires_at = if ttl.is_zero() { None } else { Some(now + ttl) };
                    Arc::clone(&node.value)
                };
                guard.move_to_front(idx);
                return (Some((val, true)), evicted);
            }
            if let Some((_, old_conn)) = guard.remove_idx(idx) {
                evicted.push(old_conn);
            }
        }

        let Some(new_conn) = construct() else {
            return (None, evicted);
        };

        while guard.map.len() >= guard.capacity {
            if let Some((_, tail_conn)) = guard.evict_tail() {
                evicted.push(tail_conn);
            } else {
                break;
            }
        }

        let ttl = guard.default_ttl;
        let expires_at = if ttl.is_zero() { None } else { Some(now + ttl) };
        let idx = guard.alloc_slot(LruNode {
            key,
            value: Arc::clone(&new_conn),
            ttl,
            expires_at,
            prev: LRU_NONE,
            next: LRU_NONE,
        });
        guard.map.insert(key, idx);
        guard.attach_front(idx);
        (Some((new_conn, false)), evicted)
    }

    fn peek_with_lifetime(&self, key: &UdpNatSessionKey) -> SessionPeekResult {
        let mut guard = self.inner.lock();
        let Some(idx) = guard.map.get(key).copied() else {
            return (None, None);
        };
        let now = Instant::now();
        let expired_or_closed = guard.nodes[idx as usize].as_ref().is_none_or(|node| {
            node.value.is_closed() || node.expires_at.is_some_and(|exp| now >= exp)
        });
        if expired_or_closed {
            let evicted = guard.remove_idx(idx).map(|(_, c)| c);
            return (None, evicted);
        }
        let node = guard.nodes[idx as usize].as_ref().expect("present");
        (Some((Arc::clone(&node.value), node.expires_at)), None)
    }

    fn update_lifetime(
        &self,
        key: &UdpNatSessionKey,
        conn: &Arc<UDPNatConn>,
        timeout: Duration,
    ) -> (bool, Option<Arc<UDPNatConn>>) {
        let mut guard = self.inner.lock();
        let Some(idx) = guard.map.get(key).copied() else {
            return (false, None);
        };
        let now = Instant::now();
        let valid = guard.nodes[idx as usize].as_ref().is_some_and(|node| {
            Arc::ptr_eq(&node.value, conn)
                && !node.value.is_closed()
                && node.expires_at.is_none_or(|exp| now < exp)
        });
        if !valid {
            let matches_ptr = guard.nodes[idx as usize]
                .as_ref()
                .is_some_and(|n| Arc::ptr_eq(&n.value, conn));
            let evicted = if matches_ptr {
                guard.remove_idx(idx).map(|(_, c)| c)
            } else {
                None
            };
            return (false, evicted);
        }
        let node = guard.nodes[idx as usize].as_mut().expect("present");
        node.ttl = timeout;
        node.expires_at = if timeout.is_zero() {
            None
        } else {
            Some(now + timeout)
        };
        (true, None)
    }

    fn drain_all(&self) -> Vec<Arc<UDPNatConn>> {
        let mut guard = self.inner.lock();
        let mut out = Vec::with_capacity(guard.map.len());
        let mut cur = guard.head;
        while cur != LRU_NONE {
            let next = guard.nodes[cur as usize]
                .as_ref()
                .map(|n| n.next)
                .unwrap_or(LRU_NONE);
            if let Some(node) = guard.nodes[cur as usize].take() {
                out.push(node.value);
            }
            cur = next;
        }
        guard.map.clear();
        guard.nodes.clear();
        guard.free_slots.clear();
        guard.head = LRU_NONE;
        guard.tail = LRU_NONE;
        out
    }

    fn drain_expired(&self) -> Vec<Arc<UDPNatConn>> {
        let mut guard = self.inner.lock();
        let now = Instant::now();
        let mut expired_indices = Vec::new();
        for (&_, &idx) in &guard.map {
            if let Some(node) = guard.nodes[idx as usize].as_ref() {
                if node.value.is_closed() || node.expires_at.is_some_and(|exp| now >= exp) {
                    expired_indices.push(idx);
                }
            }
        }
        let mut out = Vec::with_capacity(expired_indices.len());
        for idx in expired_indices {
            if let Some((_, conn)) = guard.remove_idx(idx) {
                out.push(conn);
            }
        }
        out
    }
}

struct FilterLru {
    inner: Mutex<BoundedLruInner<UdpNatFilterKey, Weak<UDPNatConn>>>,
}

impl FilterLru {
    fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(BoundedLruInner::new(capacity, Duration::ZERO)),
        }
    }

    fn add(
        &self,
        key: UdpNatFilterKey,
        conn: Weak<UDPNatConn>,
    ) -> Vec<(UdpNatFilterKey, Weak<UDPNatConn>)> {
        let mut evicted = Vec::new();
        let mut guard = self.inner.lock();
        if let Some(idx) = guard.map.get(&key).copied() {
            if let Some(old) = guard.remove_idx(idx) {
                evicted.push(old);
            }
        }
        while guard.map.len() >= guard.capacity {
            if let Some(tail) = guard.evict_tail() {
                evicted.push(tail);
            } else {
                break;
            }
        }
        let idx = guard.alloc_slot(LruNode {
            key,
            value: conn,
            ttl: Duration::ZERO,
            expires_at: None,
            prev: LRU_NONE,
            next: LRU_NONE,
        });
        guard.map.insert(key, idx);
        guard.attach_front(idx);
        evicted
    }

    fn get(&self, key: &UdpNatFilterKey) -> Option<Arc<UDPNatConn>> {
        let mut guard = self.inner.lock();
        let idx = *guard.map.get(key)?;
        let upgraded = guard.nodes[idx as usize]
            .as_ref()
            .and_then(|n| n.value.upgrade());
        if upgraded.is_some() {
            guard.move_to_front(idx);
        } else {
            let _ = guard.remove_idx(idx);
        }
        upgraded
    }

    fn peek(&self, key: &UdpNatFilterKey) -> Option<Arc<UDPNatConn>> {
        let guard = self.inner.lock();
        let idx = *guard.map.get(key)?;
        guard.nodes[idx as usize]
            .as_ref()
            .and_then(|n| n.value.upgrade())
    }

    fn remove(&self, key: &UdpNatFilterKey) {
        let mut guard = self.inner.lock();
        if let Some(idx) = guard.map.get(key).copied() {
            let _ = guard.remove_idx(idx);
        }
    }

    fn purge(&self) -> Vec<(UdpNatFilterKey, Weak<UDPNatConn>)> {
        let mut guard = self.inner.lock();
        let mut out = Vec::with_capacity(guard.map.len());
        let mut cur = guard.head;
        while cur != LRU_NONE {
            let next = guard.nodes[cur as usize]
                .as_ref()
                .map(|n| n.next)
                .unwrap_or(LRU_NONE);
            if let Some(node) = guard.nodes[cur as usize].take() {
                out.push((node.key, node.value));
            }
            cur = next;
        }
        guard.map.clear();
        guard.nodes.clear();
        guard.free_slots.clear();
        guard.head = LRU_NONE;
        guard.tail = LRU_NONE;
        out
    }
}

// ============================================================================
// 256-Bucket Longest-Prefix Egress Classifier (`udp_nat.go:233-289`)
// ============================================================================

#[derive(Clone, Copy, Debug)]
struct UdpNatEgressEntry {
    prefix: IpPrefix,
    interface_index: u32,
}

struct UdpNatEgressBuckets {
    inet4: Box<[Vec<UdpNatEgressEntry>; 256]>,
    inet6: Box<[Vec<UdpNatEgressEntry>; 256]>,
}

/// 256-bucket prefix egress lookup table (`udp_nat.go:udpNatEgressTable`).
pub struct UdpNatEgressTable {
    entries: Vec<UdpNatEgressEntry>,
    buckets: Option<UdpNatEgressBuckets>,
}

impl UdpNatEgressTable {
    fn new(mut entries: Vec<UdpNatEgressEntry>) -> Self {
        entries.sort_by_key(|b| Reverse(b.prefix.bits()));
        if entries.len() <= UDP_NAT_EGRESS_LINEAR_THRESHOLD {
            return Self {
                entries,
                buckets: None,
            };
        }

        let mut inet4: Box<[Vec<UdpNatEgressEntry>; 256]> =
            Box::new(std::array::from_fn(|_| Vec::new()));
        let mut inet6: Box<[Vec<UdpNatEgressEntry>; 256]> =
            Box::new(std::array::from_fn(|_| Vec::new()));

        for &entry in &entries {
            let addr = unmap_ip(entry.prefix.addr());
            let bits = entry.prefix.bits();
            let (target, mut first_byte): (&mut [Vec<UdpNatEgressEntry>; 256], u8) = match addr {
                IpAddr::V4(v4) => (&mut inet4, v4.octets()[0]),
                IpAddr::V6(v6) => (&mut inet6, v6.octets()[0]),
            };
            if bits >= 8 {
                target[usize::from(first_byte)].push(entry);
                continue;
            }
            let mask = if bits > 0 { !0u8 << (8 - bits) } else { 0 };
            first_byte &= mask;
            let span = 1usize << (8 - bits);
            for offset in 0..span {
                let bucket_idx = usize::from(first_byte) + offset;
                target[bucket_idx].push(entry);
            }
        }

        Self {
            entries,
            buckets: Some(UdpNatEgressBuckets { inet4, inet6 }),
        }
    }

    pub fn lookup(&self, address: IpAddr) -> u32 {
        let addr = unmap_ip(address);
        let candidates: &[UdpNatEgressEntry] = match &self.buckets {
            Some(buckets) => match addr {
                IpAddr::V4(v4) => &buckets.inet4[usize::from(v4.octets()[0])],
                IpAddr::V6(v6) => &buckets.inet6[usize::from(v6.octets()[0])],
            },
            None => &self.entries,
        };
        for entry in candidates {
            if entry.prefix.contains(addr) {
                return entry.interface_index;
            }
        }
        0
    }
}

/// Reports whether `addr` is a global unicast IP matching Go's `netip.Addr.IsGlobalUnicast()`.
#[inline]
pub(crate) fn is_global_unicast_go(addr: IpAddr) -> bool {
    match unmap_ip(addr) {
        IpAddr::V4(v4) => {
            !v4.is_unspecified()
                && !v4.is_loopback()
                && !v4.is_multicast()
                && !v4.is_link_local()
                && v4 != Ipv4Addr::BROADCAST
        }
        IpAddr::V6(v6) => {
            let b = v6.octets();
            let is_link_local_unicast = b[0] == 0xfe && (b[1] & 0xc0) == 0x80;
            !v6.is_unspecified()
                && !v6.is_loopback()
                && !v6.is_multicast()
                && !is_link_local_unicast
        }
    }
}

// ============================================================================
// Async Min-Heap Idle Cleanup Queue (`udp_nat_cleanup.go` 1:1)
// ============================================================================

struct CleanupState {
    deadlines: HashMap<u64, (Instant, UdpNatSessionKey, Weak<UDPNatConn>)>,
    heap: BinaryHeap<Reverse<(Instant, u64)>>,
    shutdown: bool,
}

struct CleanupQueue {
    state: Mutex<CleanupState>,
    cv: Condvar,
}

impl CleanupQueue {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(CleanupState {
                deadlines: HashMap::new(),
                heap: BinaryHeap::new(),
                shutdown: false,
            }),
            cv: Condvar::new(),
        })
    }

    fn add_or_update(&self, conn: &Arc<UDPNatConn>, mut deadline: Instant) {
        let mut guard = self.state.lock();
        if guard.shutdown {
            return;
        }
        let now = Instant::now();
        if conn.is_closed() && deadline > now {
            deadline = now;
        }
        guard
            .deadlines
            .insert(conn.cleanup_id, (deadline, conn.key, Arc::downgrade(conn)));
        guard.heap.push(Reverse((deadline, conn.cleanup_id)));
        self.cv.notify_one();
    }

    fn remove(&self, cleanup_id: u64) {
        let mut guard = self.state.lock();
        if guard.deadlines.remove(&cleanup_id).is_some() {
            self.cv.notify_one();
        }
    }

    fn clear_and_shutdown(&self) {
        let mut guard = self.state.lock();
        guard.shutdown = true;
        guard.deadlines.clear();
        guard.heap.clear();
        self.cv.notify_all();
    }

    fn clear(&self) {
        let mut guard = self.state.lock();
        guard.deadlines.clear();
        guard.heap.clear();
        self.cv.notify_one();
    }

    fn pop_due(&self, now: Instant) -> Option<(UdpNatSessionKey, Weak<UDPNatConn>)> {
        let mut guard = self.state.lock();
        while let Some(&Reverse((deadline, id))) = guard.heap.peek() {
            let current = guard.deadlines.get(&id).map(|(d, _, _)| *d);
            if current != Some(deadline) {
                guard.heap.pop();
                continue;
            }
            if deadline > now {
                return None;
            }
            guard.heap.pop();
            if let Some((_, key, weak)) = guard.deadlines.remove(&id) {
                return Some((key, weak));
            }
        }
        None
    }

    fn next_deadline(&self) -> Option<Instant> {
        let mut guard = self.state.lock();
        while let Some(&Reverse((deadline, id))) = guard.heap.peek() {
            let current = guard.deadlines.get(&id).map(|(d, _, _)| *d);
            if current != Some(deadline) {
                guard.heap.pop();
                continue;
            }
            return Some(deadline);
        }
        None
    }
}

// ============================================================================
// `UDPNat` Service & `UDPNatConn` Session Connection
// ============================================================================

static NEXT_CLEANUP_ID: AtomicU64 = AtomicU64::new(1);

struct UDPNatInner {
    handler: Option<Arc<dyn Handler>>,
    prepare: Option<UDPNatPrepareFunc>,
    timeout: Duration,
    mapping: NATMapping,
    filtering: NATFiltering,
    cache: SessionLru,
    filter_cache: Option<FilterLru>,
    next_filter_session_id: AtomicU64,
    interface_finder: Option<Arc<dyn InterfaceFinder>>,
    egress: ArcSwapOption<UdpNatEgressTable>,
    class_conns: Mutex<HashMap<u32, HashMap<u64, Weak<UDPNatConn>>>>,
    cleanup: Arc<CleanupQueue>,
    state: AtomicU32,
    lifecycle_access: Mutex<Option<JoinHandle<()>>>,
}

impl UDPNatInner {
    fn filter_peer(&self, destination: &Socksaddr) -> Option<SocketAddr> {
        let ip = unmap_ip(destination.ip()?);
        if self.filtering == NATFiltering::AddressDependent {
            Some(SocketAddr::new(ip, 0))
        } else {
            Some(SocketAddr::new(ip, destination.port()))
        }
    }

    fn classify(&self, destination: &Socksaddr) -> u32 {
        let Some(ip) = destination.ip() else {
            return 0;
        };
        let Some(table) = self.egress.load_full() else {
            return 0;
        };
        table.lookup(ip)
    }

    fn session_key(&self, source: &Socksaddr, destination: &Socksaddr) -> Option<UdpNatSessionKey> {
        let src_ip = unmap_ip(source.ip()?);
        let mut key = UdpNatSessionKey {
            source_addr: src_ip,
            destination_addr: None,
            source_port: source.port(),
            destination_port: 0,
            interface_index: 0,
        };
        match self.mapping {
            NATMapping::EndpointIndependent => {
                key.interface_index = self.classify(destination);
            }
            NATMapping::AddressDependent => {
                key.destination_addr = destination.ip().map(unmap_ip);
            }
            NATMapping::AddressAndPortDependent => {
                key.destination_addr = destination.ip().map(unmap_ip);
                key.destination_port = destination.port();
            }
        }
        Some(key)
    }

    fn register_class(&self, conn: &Arc<UDPNatConn>) {
        if conn.interface_index == 0 {
            return;
        }
        let mut guard = self.class_conns.lock();
        let entry = guard.entry(conn.interface_index).or_default();
        entry.insert(conn.cleanup_id, Arc::downgrade(conn));
    }

    fn unregister_class(&self, interface_index: u32, cleanup_id: u64) {
        if interface_index == 0 {
            return;
        }
        let mut guard = self.class_conns.lock();
        if let Some(conns) = guard.get_mut(&interface_index) {
            conns.remove(&cleanup_id);
            if conns.is_empty() {
                guard.remove(&interface_index);
            }
        }
    }

    fn cleanup_loop(weak_self: Weak<Self>, queue: Arc<CleanupQueue>) {
        loop {
            let next_opt = queue.next_deadline();
            match next_opt {
                None => {
                    let mut guard = queue.state.lock();
                    if guard.shutdown {
                        return;
                    }
                    if guard.heap.is_empty() {
                        queue.cv.wait(&mut guard);
                    }
                    if guard.shutdown {
                        return;
                    }
                }
                Some(deadline) => {
                    let now = Instant::now();
                    if deadline > now {
                        let wait = deadline - now;
                        let mut guard = queue.state.lock();
                        if !guard.shutdown {
                            let _ = queue.cv.wait_for(&mut guard, wait);
                        }
                        if guard.shutdown {
                            return;
                        }
                    }
                    let Some(service) = weak_self.upgrade() else {
                        return;
                    };
                    while let Some((key, weak_conn)) = queue.pop_due(Instant::now()) {
                        let (peeked, evicted) = service.cache.peek_with_lifetime(&key);
                        if let Some(ev) = evicted {
                            ev.close_from_cache();
                        }
                        let Some((cached_conn, Some(lifetime))) = peeked else {
                            continue;
                        };
                        let Some(entry_conn) = weak_conn.upgrade() else {
                            continue;
                        };
                        if !Arc::ptr_eq(&cached_conn, &entry_conn) {
                            continue;
                        }
                        let target = if cached_conn.is_closed() {
                            Instant::now()
                        } else {
                            lifetime
                        };
                        queue.add_or_update(&cached_conn, target);
                    }
                }
            }
        }
    }

    fn close_inner(&self) {
        let handle = {
            let mut lc = self.lifecycle_access.lock();
            let prev = self.state.swap(UDP_NAT_STATE_CLOSED, Ordering::AcqRel);
            self.cleanup.clear_and_shutdown();
            if prev == UDP_NAT_STATE_STARTED {
                lc.take()
            } else {
                None
            }
        };
        if let Some(h) = handle {
            if h.thread().id() != thread::current().id() {
                let _ = h.join();
            }
        }
        for conn in self.cache.drain_all() {
            conn.close_from_cache();
        }
        if let Some(fc) = &self.filter_cache {
            for (k, w) in fc.purge() {
                if let Some(c) = w.upgrade() {
                    c.remove_filter_peer(k.peer);
                }
            }
        }
        self.cleanup.clear();
    }
}

impl Drop for UDPNatInner {
    fn drop(&mut self) {
        self.close_inner();
    }
}

/// Userspace UDP NAT session manager (`udp_nat.go:UDPNat`).
#[derive(Clone)]
pub struct UDPNat {
    inner: Arc<UDPNatInner>,
}

impl UDPNat {
    /// Creates a new [`UDPNat`] service (`udp_nat.go:NewUDPNat`).
    ///
    /// # Panics
    /// Panics if `options.timeout.is_zero()`, matching Go's `if options.Timeout == 0 { panic("invalid timeout") }`.
    pub fn new(options: UDPNatOptions) -> Self {
        assert!(!options.timeout.is_zero(), "invalid timeout");
        let max_size = if options.max_size == 0 {
            if cfg!(target_os = "ios") {
                DEFAULT_UDP_NAT_MAX_SIZE_IOS as usize
            } else {
                DEFAULT_UDP_NAT_MAX_SIZE as usize
            }
        } else {
            options.max_size as usize
        };

        let filter_cache = if (options.filtering as u8) > (options.mapping as u8) {
            Some(FilterLru::new(max_size))
        } else {
            None
        };

        Self {
            inner: Arc::new(UDPNatInner {
                handler: options.handler,
                prepare: options.prepare,
                timeout: options.timeout,
                mapping: options.mapping,
                filtering: options.filtering,
                cache: SessionLru::new(max_size, options.timeout),
                filter_cache,
                next_filter_session_id: AtomicU64::new(0),
                interface_finder: options.interface_finder,
                egress: ArcSwapOption::empty(),
                class_conns: Mutex::new(HashMap::new()),
                cleanup: CleanupQueue::new(),
                state: AtomicU32::new(UDP_NAT_STATE_CREATED),
                lifecycle_access: Mutex::new(None),
            }),
        }
    }

    /// Starts the background idle cleanup thread and loads initial egress interfaces
    /// (`udp_nat_cleanup.go:Start`).
    pub fn start(&self) -> Result<()> {
        let mut lc = self.inner.lifecycle_access.lock();
        match self.inner.state.load(Ordering::Acquire) {
            UDP_NAT_STATE_CREATED => {
                if self.inner.interface_finder.is_some() {
                    self.reload_interfaces();
                }
                self.inner
                    .state
                    .store(UDP_NAT_STATE_STARTED, Ordering::Release);
                let weak = Arc::downgrade(&self.inner);
                let queue = Arc::clone(&self.inner.cleanup);
                let handle = thread::Builder::new()
                    .name("sing-tun-udp-nat-cleanup".to_string())
                    .spawn(move || UDPNatInner::cleanup_loop(weak, queue))?;
                *lc = Some(handle);
                Ok(())
            }
            UDP_NAT_STATE_STARTED => Ok(()),
            _ => Err(TunError::Closed),
        }
    }

    /// Closes the UDP NAT service and all active sessions (`udp_nat.go:Close`).
    pub fn close(&self) -> Result<()> {
        self.inner.close_inner();
        Ok(())
    }

    /// Reloads egress interfaces from the configured `InterfaceFinder` (`udp_nat.go:reloadInterfaces`).
    pub fn reload_interfaces(&self) {
        if let Some(finder) = &self.inner.interface_finder {
            if let Ok(interfaces) = finder.interfaces() {
                self.update_interfaces(&interfaces);
            }
        }
    }

    /// Rebuilds the 256-bucket prefix egress table and closes sessions bound to disappeared
    /// interfaces (`udp_nat.go:updateInterfaces`).
    pub fn update_interfaces(&self, interfaces: &[NetInterface]) {
        let mut entries = Vec::new();
        let mut active_indices = HashSet::new();

        for iface in interfaces {
            if (iface.flags & NetInterface::FLAG_UP) == 0
                || (iface.flags & NetInterface::FLAG_LOOPBACK) != 0
                || (iface.flags & NetInterface::FLAG_POINT_TO_POINT) != 0
                || (iface.flags & NetInterface::FLAG_BROADCAST) == 0
            {
                continue;
            }
            for &prefix in &iface.addresses {
                if !is_global_unicast_go(prefix.addr()) {
                    continue;
                }
                entries.push(UdpNatEgressEntry {
                    prefix: prefix.masked(),
                    interface_index: iface.index,
                });
                active_indices.insert(iface.index);
            }
        }

        self.inner
            .egress
            .store(Some(Arc::new(UdpNatEgressTable::new(entries))));

        let mut close_conns = Vec::new();
        {
            let mut guard = self.inner.class_conns.lock();
            let stale_keys: Vec<u32> = guard
                .keys()
                .copied()
                .filter(|idx| !active_indices.contains(idx))
                .collect();
            for idx in stale_keys {
                if let Some(conns) = guard.remove(&idx) {
                    for (_, weak) in conns {
                        if let Some(conn) = weak.upgrade() {
                            close_conns.push(conn);
                        }
                    }
                }
            }
        }

        for conn in close_conns {
            let _ = conn.close();
        }
    }

    /// Classifies `destination` against the active egress prefix table (`0` if unmatched).
    pub fn classify(&self, destination: &Socksaddr) -> u32 {
        self.inner.classify(destination)
    }

    /// Purges all active UDP NAT sessions (`udp_nat.go:Purge`).
    pub fn purge(&self) {
        if let Some(fc) = &self.inner.filter_cache {
            for (k, w) in fc.purge() {
                if let Some(c) = w.upgrade() {
                    c.remove_filter_peer(k.peer);
                }
            }
        }
        for conn in self.inner.cache.drain_all() {
            conn.close_from_cache();
        }
    }

    /// Alias for [`Self::purge`] matching `Stack::reset_network` workflows.
    pub fn reset_network(&self) {
        self.purge();
    }

    /// Purges only expired UDP NAT sessions (`udp_nat.go:PurgeExpired`).
    pub fn purge_expired(&self) {
        for conn in self.inner.cache.drain_expired() {
            conn.close_from_cache();
        }
    }

    /// Delivers a scattered outbound UDP packet from `source` to `destination` (`udp_nat.go:NewPacket`).
    pub fn new_packet(
        &self,
        buffer_slices: &[&[u8]],
        source: Socksaddr,
        destination: Socksaddr,
        user_data: Option<&(dyn Any + Send + Sync)>,
    ) {
        let Some(key) = self.inner.session_key(&source, &destination) else {
            return;
        };
        let Some(conn) = self.get_or_create(key, &source, &destination, user_data) else {
            return;
        };
        let total_len: usize = buffer_slices.iter().map(|s| s.len()).sum();
        let mut payload = Vec::with_capacity(total_len);
        for slice in buffer_slices {
            payload.extend_from_slice(slice);
        }
        conn.enqueue(payload, destination);
    }

    /// Delivers a batch of outbound UDP datagrams sharing `destination` (`udp_nat.go:NewPacketBatch`).
    pub fn new_packet_batch(
        &self,
        buffers: &[Vec<u8>],
        sources: &[Socksaddr],
        destination: Socksaddr,
        user_data: Option<&(dyn Any + Send + Sync)>,
    ) {
        if buffers.len() != sources.len() {
            return;
        }
        for (buf, src) in buffers.iter().zip(sources.iter()) {
            let Some(key) = self.inner.session_key(src, &destination) else {
                continue;
            };
            let Some(conn) = self.get_or_create(key, src, &destination, user_data) else {
                continue;
            };
            conn.enqueue(buf.clone(), destination.clone());
        }
    }

    fn get_or_create(
        &self,
        key: UdpNatSessionKey,
        source: &Socksaddr,
        destination: &Socksaddr,
        user_data: Option<&(dyn Any + Send + Sync)>,
    ) -> Option<Arc<UDPNatConn>> {
        if self.inner.state.load(Ordering::Acquire) != UDP_NAT_STATE_STARTED {
            return None;
        }

        let mut prepared_ctx_and_close: Option<(CancelToken, Option<CloseHandlerFunc>)> = None;

        let (result, evicted) = self.inner.cache.get_and_refresh_or_add(key, || {
            let prepare = self.inner.prepare.as_ref()?;
            let (ctx, writer, on_close) = prepare(source, destination, user_data)?;

            let filter_peer = if self.inner.filtering != NATFiltering::EndpointIndependent {
                self.inner.filter_peer(destination)
            } else {
                None
            };

            let filter_session_id = if self.inner.filtering != NATFiltering::EndpointIndependent
                && self.inner.filter_cache.is_some()
            {
                let mut sid = self
                    .inner
                    .next_filter_session_id
                    .fetch_add(1, Ordering::Relaxed)
                    .wrapping_add(1);
                if sid == 0 {
                    sid = self
                        .inner
                        .next_filter_session_id
                        .fetch_add(1, Ordering::Relaxed)
                        .wrapping_add(1);
                }
                sid
            } else {
                0
            };

            let interface_index = if self.inner.mapping == NATMapping::EndpointIndependent {
                key.interface_index
            } else {
                self.inner.classify(destination)
            };

            let conn = Arc::new(UDPNatConn {
                cleanup_id: NEXT_CLEANUP_ID.fetch_add(1, Ordering::Relaxed),
                service: Arc::downgrade(&self.inner),
                key,
                interface_index,
                writer,
                local_addr: source.clone(),
                queue: Mutex::new(PacketQueueState {
                    packets: VecDeque::new(),
                    closed: false,
                    read_deadline: None,
                    write_deadline: None,
                }),
                queue_cv: Condvar::new(),
                read_waker: Mutex::new(None),
                close_once: AtomicBool::new(false),
                filter_session_id,
                filter_peer,
                filter_peers: Mutex::new(HashSet::new()),
            });

            if interface_index != 0 {
                self.inner.register_class(&conn);
            }
            prepared_ctx_and_close = Some((ctx, on_close));
            Some(conn)
        });

        for ev in evicted {
            ev.close_from_cache();
        }

        let (conn, loaded) = result?;

        if self.inner.state.load(Ordering::Acquire) != UDP_NAT_STATE_STARTED {
            let _ = conn.close();
            let (_, ev) = self.inner.cache.peek_with_lifetime(&key);
            if let Some(c) = ev {
                c.close_from_cache();
            }
            return None;
        }

        if !loaded {
            self.inner
                .cleanup
                .add_or_update(&conn, Instant::now() + self.inner.timeout);
            let (ctx, on_close) =
                prepared_ctx_and_close.unwrap_or_else(|| (CancelToken::new(), None));
            if conn.is_closed() {
                if let Some(cb) = on_close {
                    cb(Some(TunError::Closed));
                }
                return None;
            }
            if let Some(handler) = self.inner.handler.clone() {
                let conn_for_handler: Arc<dyn UdpPacketConn> =
                    Arc::clone(&conn) as Arc<dyn UdpPacketConn>;
                let src_clone = source.clone();
                let dst_clone = destination.clone();
                if handler.is_async_dispatch() {
                    handler.new_packet_connection_ex(
                        ctx,
                        conn_for_handler,
                        src_clone,
                        dst_clone,
                        on_close,
                    );
                } else {
                    let _ = thread::Builder::new()
                        .name("sing-tun-udp-session".to_string())
                        .spawn(move || {
                            handler.new_packet_connection_ex(
                                ctx,
                                conn_for_handler,
                                src_clone,
                                dst_clone,
                                on_close,
                            );
                        });
                }
            }
        }

        conn.add_filter_peer(destination);
        Some(conn)
    }
}

struct PacketQueueState {
    packets: VecDeque<(Vec<u8>, Socksaddr)>,
    closed: bool,
    read_deadline: Option<Instant>,
    write_deadline: Option<Instant>,
}

/// Active bidirectional UDP NAT session connection (`udp_nat.go:UDPNatConn`).
pub struct UDPNatConn {
    cleanup_id: u64,
    service: Weak<UDPNatInner>,
    key: UdpNatSessionKey,
    interface_index: u32,
    writer: Arc<dyn PacketWriter>,
    local_addr: Socksaddr,
    queue: Mutex<PacketQueueState>,
    queue_cv: Condvar,
    read_waker: Mutex<Option<std::task::Waker>>,
    close_once: AtomicBool,
    filter_session_id: u64,
    filter_peer: Option<SocketAddr>,
    filter_peers: Mutex<HashSet<SocketAddr>>,
}

impl UDPNatConn {
    fn wake_reader(&self) {
        if let Some(w) = self.read_waker.lock().take() {
            w.wake();
        }
    }

    fn enqueue(&self, payload: Vec<u8>, destination: Socksaddr) {
        let pushed = {
            let mut guard = self.queue.lock();
            if guard.closed {
                return;
            }
            if guard.packets.len() < PACKET_CHAN_CAPACITY {
                guard.packets.push_back((payload, destination));
                self.queue_cv.notify_one();
                true
            } else {
                false
            }
        };
        if pushed {
            self.wake_reader();
        }
    }

    fn add_filter_peer(self: &Arc<Self>, destination: &Socksaddr) {
        if self.filter_session_id == 0 || destination.ip().is_none() {
            return;
        }
        let Some(service) = self.service.upgrade() else {
            return;
        };
        let Some(peer) = service.filter_peer(destination) else {
            return;
        };
        if self.filter_peer == Some(peer) {
            return;
        }
        if self.is_closed() || service.state.load(Ordering::Acquire) != UDP_NAT_STATE_STARTED {
            return;
        }
        let Some(filter_cache) = &service.filter_cache else {
            return;
        };
        let fkey = UdpNatFilterKey {
            session_id: self.filter_session_id,
            peer,
        };
        let evicted = filter_cache.add(fkey, Arc::downgrade(self));
        for (ev_key, ev_weak) in evicted {
            if let Some(ev_conn) = ev_weak.upgrade() {
                ev_conn.remove_filter_peer(ev_key.peer);
            }
        }

        {
            let mut peers = self.filter_peers.lock();
            if self.is_closed() || service.state.load(Ordering::Acquire) != UDP_NAT_STATE_STARTED {
                drop(peers);
                filter_cache.remove(&fkey);
                return;
            }
            peers.insert(peer);
        }

        let still_ours = filter_cache
            .peek(&fkey)
            .is_some_and(|c| Arc::ptr_eq(&c, self));
        if !still_ours {
            self.remove_filter_peer(peer);
            return;
        }
        if self.is_closed() || service.state.load(Ordering::Acquire) != UDP_NAT_STATE_STARTED {
            filter_cache.remove(&fkey);
        }
    }

    fn remove_filter_peer(&self, peer: SocketAddr) {
        self.filter_peers.lock().remove(&peer);
    }

    fn clear_filter_peers(&self) {
        if self.filter_session_id == 0 {
            return;
        }
        let peers = std::mem::take(&mut *self.filter_peers.lock());
        if let Some(service) = self.service.upgrade() {
            if let Some(filter_cache) = &service.filter_cache {
                for peer in peers {
                    filter_cache.remove(&UdpNatFilterKey {
                        session_id: self.filter_session_id,
                        peer,
                    });
                }
            }
        }
    }

    /// Checks inbound return packet filtering policy (`udp_nat.go:allowPeer`).
    pub fn allow_peer(self: &Arc<Self>, destination: &Socksaddr) -> bool {
        self.allow_peer_ref(destination)
    }

    fn allow_peer_ref(&self, destination: &Socksaddr) -> bool {
        let Some(service) = self.service.upgrade() else {
            return false;
        };
        if service.filtering == NATFiltering::EndpointIndependent || destination.ip().is_none() {
            return true;
        }
        let Some(peer) = service.filter_peer(destination) else {
            return true;
        };
        if self.filter_peer == Some(peer) {
            return true;
        }
        if self.filter_session_id == 0 {
            return false;
        }
        let Some(filter_cache) = &service.filter_cache else {
            return false;
        };
        filter_cache
            .get(&UdpNatFilterKey {
                session_id: self.filter_session_id,
                peer,
            })
            .is_some_and(|c| std::ptr::eq(Arc::as_ptr(&c), self))
    }

    /// Reports whether this session connection has been closed.
    #[inline]
    pub fn is_closed(&self) -> bool {
        self.close_once.load(Ordering::Acquire)
    }

    /// Returns the local `Socksaddr` associated with this session.
    pub fn local_socksaddr(&self) -> &Socksaddr {
        &self.local_addr
    }

    /// Returns the remaining idle timeout of this session (`udp_nat.go:Timeout`).
    pub fn timeout(self: &Arc<Self>) -> Duration {
        let Some(service) = self.service.upgrade() else {
            return Duration::ZERO;
        };
        let (peeked, evicted) = service.cache.peek_with_lifetime(&self.key);
        if let Some(ev) = evicted {
            ev.close_from_cache();
        }
        let Some((cached, Some(lifetime))) = peeked else {
            return Duration::ZERO;
        };
        if !Arc::ptr_eq(&cached, self) {
            return Duration::ZERO;
        }
        lifetime.saturating_duration_since(Instant::now())
    }

    /// Updates the idle timeout of this session (`udp_nat.go:SetTimeout`).
    pub fn set_timeout(self: &Arc<Self>, timeout: Duration) -> bool {
        let Some(service) = self.service.upgrade() else {
            return false;
        };
        let (updated, evicted) = service.cache.update_lifetime(&self.key, self, timeout);
        if let Some(ev) = evicted {
            ev.close_from_cache();
        }
        if !updated {
            return false;
        }
        if timeout.is_zero() {
            service.cleanup.remove(self.cleanup_id);
        } else {
            service
                .cleanup
                .add_or_update(self, Instant::now() + timeout);
        }
        true
    }

    /// Reads up to `batch_size` queued datagrams once at least one arrives (`udp_nat.go:WaitReadPackets`).
    pub fn wait_read_packets(&self, batch_size: usize) -> Result<Vec<(Vec<u8>, Socksaddr)>> {
        let first = self.read_packet()?;
        let max_batch = batch_size.max(1);
        let mut out = Vec::with_capacity(max_batch);
        out.push(first);
        if max_batch > 1 {
            let mut guard = self.queue.lock();
            while out.len() < max_batch {
                if let Some(pkt) = guard.packets.pop_front() {
                    out.push(pkt);
                } else {
                    break;
                }
            }
        }
        Ok(out)
    }

    pub fn set_write_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        if self.is_closed() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed pipe"));
        }
        let mut guard = self.queue.lock();
        guard.write_deadline = deadline;
        Ok(())
    }

    pub fn set_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        if self.is_closed() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed pipe"));
        }
        let mut guard = self.queue.lock();
        guard.read_deadline = deadline;
        guard.write_deadline = deadline;
        self.queue_cv.notify_all();
        Ok(())
    }

    /// Closes this UDP NAT session (`udp_nat.go:Close`).
    pub fn close(self: &Arc<Self>) -> io::Result<()> {
        self.close_internal();
        if let Some(service) = self.service.upgrade() {
            if service.state.load(Ordering::Acquire) == UDP_NAT_STATE_STARTED {
                service.cleanup.add_or_update(self, Instant::now());
            }
        }
        Ok(())
    }

    fn close_from_cache(&self) {
        self.close_internal();
        if let Some(service) = self.service.upgrade() {
            service.cleanup.remove(self.cleanup_id);
        }
    }

    fn close_internal(&self) {
        if self
            .close_once
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        {
            let mut guard = self.queue.lock();
            guard.closed = true;
            guard.packets.clear();
            self.queue_cv.notify_all();
        }
        self.wake_reader();
        self.clear_filter_peers();
        if self.interface_index != 0 {
            if let Some(service) = self.service.upgrade() {
                service.unregister_class(self.interface_index, self.cleanup_id);
            }
        }
    }

    fn write_error(&self) -> Option<TunError> {
        if self.is_closed() {
            return Some(TunError::Closed);
        }
        let deadline = self.queue.lock().write_deadline;
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                return Some(io::Error::new(io::ErrorKind::TimedOut, "deadline exceeded").into());
            }
        }
        None
    }
}

impl PacketWriter for UDPNatConn {
    fn write_packet(&self, payload: &[u8], destination: &Socksaddr) -> Result<()> {
        if let Some(err) = self.write_error() {
            return Err(err);
        }
        if !self.allow_peer_ref(destination) {
            return Ok(());
        }
        self.writer.write_packet(payload, destination)
    }
}

impl UdpPacketConn for UDPNatConn {
    fn read_packet(&self) -> Result<(Vec<u8>, Socksaddr)> {
        let mut guard = self.queue.lock();
        loop {
            if let Some(dl) = guard.read_deadline {
                if Instant::now() >= dl {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "deadline exceeded").into());
                }
            }
            if let Some(pkt) = guard.packets.pop_front() {
                return Ok(pkt);
            }
            if guard.closed {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed pipe").into());
            }
            match guard.read_deadline {
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        return Err(
                            io::Error::new(io::ErrorKind::TimedOut, "deadline exceeded").into()
                        );
                    }
                    let _ = self.queue_cv.wait_for(&mut guard, dl - now);
                }
                None => {
                    self.queue_cv.wait(&mut guard);
                }
            }
        }
    }

    fn try_read_packet(&self) -> Result<Option<(Vec<u8>, Socksaddr)>> {
        let mut guard = self.queue.lock();
        if let Some(pkt) = guard.packets.pop_front() {
            return Ok(Some(pkt));
        }
        if guard.closed {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed pipe").into());
        }
        Ok(None)
    }

    fn local_addr(&self) -> SocketAddr {
        self.local_addr
            .socket_addr()
            .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
    }

    fn set_read_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        if self.is_closed() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed pipe"));
        }
        let mut guard = self.queue.lock();
        guard.read_deadline = deadline;
        self.queue_cv.notify_all();
        Ok(())
    }

    fn close_conn(&self) -> io::Result<()> {
        self.close_internal();
        Ok(())
    }

    fn supports_async_poll(&self) -> bool {
        true
    }

    fn poll_read_packet(
        &self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(Vec<u8>, Socksaddr)>> {
        let mut guard = self.queue.lock();
        if let Some(pkt) = guard.packets.pop_front() {
            return std::task::Poll::Ready(Ok(pkt));
        }
        if guard.closed {
            return std::task::Poll::Ready(Err(
                io::Error::new(io::ErrorKind::BrokenPipe, "closed pipe").into(),
            ));
        }
        {
            let mut slot = self.read_waker.lock();
            match slot.as_ref() {
                Some(existing) if existing.will_wake(cx.waker()) => {}
                _ => *slot = Some(cx.waker().clone()),
            }
        }
        std::task::Poll::Pending
    }
}
