//! Cache-line aligned sharded `PortNAT` table, selector allocation, and 3-mode UDP NAT mapping/filtering
//! (`flow_nat.go` 1:1 port).

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};

use parking_lot::{Mutex, RwLock};
use rand::Rng;
use sing_tun_core::{NATFiltering, NATMapping, Port, SelectorRange};
use sing_tun_proto::header::UDP_PROTOCOL_NUMBER;

use crate::dispatcher::ForwardFlow;
use crate::parser::{is_icmp_protocol, FlowKey};
use crate::rewrite::RewriteRule;

/// Default minimum ephemeral NAT selector (`flow_nat.go:natSelectorMin`).
pub const NAT_SELECTOR_MIN: u16 = 49152;

/// Default maximum ephemeral NAT selector (`flow_nat.go:natSelectorMax`).
pub const NAT_SELECTOR_MAX: u16 = 65535;

/// Default selector range `49152..=65535` (`16384` selectors).
pub const NAT_DEFAULT_RANGE: SelectorRange =
    SelectorRange::new(NAT_SELECTOR_MIN, NAT_SELECTOR_MAX - NAT_SELECTOR_MIN + 1);

struct GlobalPortNatEntry {
    nat: Arc<PortNAT>,
    references: usize,
}

fn port_nat_registry() -> &'static Mutex<HashMap<usize, GlobalPortNatEntry>> {
    static REGISTRY: OnceLock<Mutex<HashMap<usize, GlobalPortNatEntry>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Cache-line aligned (`64` bytes) reverse-flow lookup shard eliminating false sharing across cores.
#[repr(align(64))]
pub struct NatShard {
    flows: RwLock<HashMap<FlowKey, Option<Arc<ForwardFlow>>>>,
}

impl Default for NatShard {
    fn default() -> Self {
        Self {
            flows: RwLock::new(HashMap::new()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct NatSelectorKey {
    pub protocol: u8,
    pub port_address: IpAddr,
    pub selector: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct NatMappingKey {
    pub dispatcher_id: usize,
    pub port_address: IpAddr,
    pub client: SocketAddr,
    pub server: Option<SocketAddr>,
}

struct NatSelector {
    references: u32,
    mapping: Option<NatMappingKey>,
}

pub(crate) struct NatMapping {
    pub udp_filtering: NATFiltering,
    pub selector: u16,
    pub reverse_rule: RewriteRule,
    pub flows: Vec<Arc<ForwardFlow>>,
    pub anchor: Option<Arc<ForwardFlow>>,
}

impl NatMapping {
    fn live_flow_locked(&self) -> Option<Arc<ForwardFlow>> {
        let mut fallback = None;
        for flow in &self.flows {
            if !flow.closed.load(Ordering::Acquire) {
                return Some(Arc::clone(flow));
            }
            fallback = Some(Arc::clone(flow));
        }
        fallback
    }
}

pub(crate) struct NatReservation {
    pub selector_key: NatSelectorKey,
    pub reverse_key: FlowKey,
    pub mapping_key: Option<NatMappingKey>,
}

struct PortNatState {
    selectors: HashMap<NatSelectorKey, NatSelector>,
    mappings: HashMap<NatMappingKey, NatMapping>,
    counter: u32,
    mapping_counter: u32,
}

/// Cache-line aligned (`64` bytes), sharded per-`Port` NAT table (`flow_nat.go:portNAT`).
#[repr(align(64))]
pub struct PortNAT {
    port: Arc<dyn Port>,
    routed: bool,
    seed: u64,
    shard_mask: u32,
    shards: Box<[NatShard]>,
    state: RwLock<PortNatState>,
}

impl std::fmt::Debug for PortNAT {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortNAT")
            .field("port_id", &self.port.port_id())
            .field("routed", &self.routed)
            .field("shard_count", &self.shards.len())
            .finish()
    }
}

/// Acquires (or increments the reference count of) the shared [`PortNAT`] instance for `port`
/// (`flow_nat.go:acquirePortNAT`).
pub fn acquire_port_nat(port: Arc<dyn Port>) -> Arc<PortNAT> {
    let mut registry = port_nat_registry().lock();
    let id = port.port_id();
    if let Some(entry) = registry.get_mut(&id) {
        entry.references += 1;
        return Arc::clone(&entry.nat);
    }

    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let shard_count = cpus.next_power_of_two().max(1);
    let mut shards = Vec::with_capacity(shard_count);
    for _ in 0..shard_count {
        shards.push(NatShard::default());
    }

    let routed = port.is_routed();
    let seed: u64 = rand::thread_rng().gen();
    let nat = Arc::new(PortNAT {
        port,
        routed,
        seed,
        shard_mask: (shard_count - 1) as u32,
        shards: shards.into_boxed_slice(),
        state: RwLock::new(PortNatState {
            selectors: HashMap::new(),
            mappings: HashMap::new(),
            counter: 0,
            mapping_counter: 0,
        }),
    });

    registry.insert(
        id,
        GlobalPortNatEntry {
            nat: Arc::clone(&nat),
            references: 1,
        },
    );
    nat
}

/// Releases a reference to `nat`, removing it from the global registry when the last reference drops
/// (`flow_nat.go:releasePortNAT`).
pub fn release_port_nat(nat: &Arc<PortNAT>) {
    let mut registry = port_nat_registry().lock();
    let id = nat.port.port_id();
    if let Some(entry) = registry.get_mut(&id) {
        entry.references = entry.references.saturating_sub(1);
        if entry.references == 0 {
            registry.remove(&id);
        }
    }
}

impl PortNAT {
    #[inline]
    pub fn port(&self) -> &Arc<dyn Port> {
        &self.port
    }

    #[inline]
    pub fn is_routed(&self) -> bool {
        self.routed
    }

    #[inline]
    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    #[inline]
    fn hash_key(&self, key: &FlowKey) -> u32 {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        self.seed.hash(&mut hasher);
        key.hash(&mut hasher);
        let h = hasher.finish();
        ((h >> 32) as u32) ^ (h as u32)
    }

    #[inline]
    fn shard(&self, key: &FlowKey) -> &NatShard {
        let idx = (self.hash_key(key) & self.shard_mask) as usize;
        &self.shards[idx]
    }

    pub(crate) fn lookup(&self, key: &FlowKey) -> Option<Arc<ForwardFlow>> {
        let shard = self.shard(key);
        let guard = shard.flows.read();
        guard.get(key).and_then(|opt| opt.clone())
    }

    fn insert_if_absent(&self, key: FlowKey, flow: Option<Arc<ForwardFlow>>) -> bool {
        let shard = self.shard(&key);
        let mut guard = shard.flows.write();
        if guard.contains_key(&key) {
            return false;
        }
        guard.insert(key, flow);
        true
    }

    fn replace(&self, key: FlowKey, flow: Arc<ForwardFlow>) {
        let shard = self.shard(&key);
        shard.flows.write().insert(key, Some(flow));
    }

    fn delete(&self, key: &FlowKey, flow: &Arc<ForwardFlow>) {
        let shard = self.shard(key);
        let mut guard = shard.flows.write();
        if guard
            .get(key)
            .and_then(|opt| opt.as_ref())
            .is_some_and(|existing| Arc::ptr_eq(existing, flow))
        {
            guard.remove(key);
        }
    }

    #[inline]
    pub fn reverse_key_for(
        protocol: u8,
        port_address: IpAddr,
        server: SocketAddr,
        selector: u16,
    ) -> FlowKey {
        if is_icmp_protocol(protocol) {
            FlowKey {
                protocol,
                source: SocketAddr::new(server.ip(), selector),
                destination: SocketAddr::new(port_address, selector),
            }
        } else {
            FlowKey {
                protocol,
                source: server,
                destination: SocketAddr::new(port_address, selector),
            }
        }
    }

    pub fn selector_ranges(&self, protocol: u8) -> (Vec<SelectorRange>, bool) {
        if is_icmp_protocol(protocol) {
            return (vec![NAT_DEFAULT_RANGE], false);
        }
        match self.port.selector_ranges(protocol) {
            Some(ranges) => (ranges, true),
            None => (vec![NAT_DEFAULT_RANGE], false),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reserve(
        &self,
        dispatcher_id: usize,
        udp_mapping: NATMapping,
        udp_filtering: NATFiltering,
        protocol: u8,
        port_address: IpAddr,
        client: SocketAddr,
        server: SocketAddr,
    ) -> Option<NatReservation> {
        let is_udp = protocol == UDP_PROTOCOL_NUMBER;
        let mapping_key = if is_udp {
            let mapped_server = match udp_mapping {
                NATMapping::EndpointIndependent => None,
                NATMapping::AddressDependent => Some(SocketAddr::new(server.ip(), 0)),
                NATMapping::AddressAndPortDependent => Some(server),
            };
            Some(NatMappingKey {
                dispatcher_id,
                port_address,
                client,
                server: mapped_server,
            })
        } else {
            None
        };

        let mut state = self.state.write();

        if let Some(mkey) = mapping_key {
            if let Some(existing_selector) = state.mappings.get(&mkey).map(|m| m.selector) {
                let reverse_key =
                    Self::reverse_key_for(protocol, port_address, server, existing_selector);
                if self.insert_if_absent(reverse_key, None) {
                    let selector_key = NatSelectorKey {
                        protocol,
                        port_address,
                        selector: existing_selector,
                    };
                    if let Some(sel) = state.selectors.get_mut(&selector_key) {
                        sel.references += 1;
                    }
                    return Some(NatReservation {
                        selector_key,
                        reverse_key,
                        mapping_key: Some(mkey),
                    });
                }
            }
        }

        let had_existing_mapping = mapping_key.is_some_and(|k| state.mappings.contains_key(&k));
        let (ranges, ranged) = self.selector_ranges(protocol);
        let mut chosen: Option<(NatSelectorKey, FlowKey)> = None;

        {
            let mut try_claim = |selectors: &mut HashMap<NatSelectorKey, NatSelector>,
                                 candidate: u16|
             -> bool {
                let selector_key = NatSelectorKey {
                    protocol,
                    port_address,
                    selector: candidate,
                };
                let reverse_key = Self::reverse_key_for(protocol, port_address, server, candidate);
                if let Some(entry) = selectors.get_mut(&selector_key) {
                    if is_udp || !self.insert_if_absent(reverse_key, None) {
                        return false;
                    }
                    entry.references += 1;
                } else {
                    let addr = SocketAddr::new(port_address, candidate);
                    let mut port_reserved = false;
                    if !self.routed {
                        match self.port.reserve_selector(protocol, addr) {
                            Some(false) => return false,
                            Some(true) => port_reserved = true,
                            None => {}
                        }
                    }
                    if !self.insert_if_absent(reverse_key, None) {
                        if port_reserved {
                            self.port.release_selector(protocol, addr);
                        }
                        return false;
                    }
                    selectors.insert(
                        selector_key,
                        NatSelector {
                            references: 1,
                            mapping: None,
                        },
                    );
                }
                chosen = Some((selector_key, reverse_key));
                true
            };

            let preferred_claimed = client.port() != 0
                && (!ranged || within_ranges(&ranges, client.port()))
                && try_claim(&mut state.selectors, client.port());

            if !preferred_claimed {
                let mut counter_val = if is_udp {
                    state.mapping_counter
                } else {
                    state.counter
                };
                let allocated = allocate_selector(&ranges, &mut counter_val, |candidate| {
                    try_claim(&mut state.selectors, candidate)
                });
                if is_udp {
                    state.mapping_counter = counter_val;
                } else {
                    state.counter = counter_val;
                }
                if !allocated {
                    return None;
                }
            }
        }

        let (selector_key, reverse_key) = chosen?;
        let mut final_mapping_key = None;
        if is_udp && !had_existing_mapping {
            if let Some(mkey) = mapping_key {
                let mapping = NatMapping {
                    udp_filtering,
                    selector: selector_key.selector,
                    reverse_rule: RewriteRule {
                        source_address: None,
                        source_port: 0,
                        rewrite_source_port: false,
                        destination_address: Some(client.ip()),
                        destination_port: client.port(),
                        rewrite_destination_port: true,
                    },
                    flows: Vec::new(),
                    anchor: None,
                };
                state.mappings.insert(mkey, mapping);
                if let Some(sel) = state.selectors.get_mut(&selector_key) {
                    sel.mapping = Some(mkey);
                }
                final_mapping_key = Some(mkey);
            }
        }

        Some(NatReservation {
            selector_key,
            reverse_key,
            mapping_key: final_mapping_key,
        })
    }

    pub(crate) fn publish(&self, flow: Arc<ForwardFlow>) {
        if flow.mapping_key.is_none() {
            let rev_key = flow.reverse_key;
            self.replace(rev_key, flow);
            return;
        }
        let mut state = self.state.write();
        if let Some(mkey) = flow.mapping_key {
            if let Some(mapping) = state.mappings.get_mut(&mkey) {
                mapping.flows.push(Arc::clone(&flow));
                let replace_anchor = match &mapping.anchor {
                    None => true,
                    Some(a) => a.closed.load(Ordering::Acquire),
                };
                if replace_anchor {
                    mapping.anchor = Some(Arc::clone(&flow));
                }
            }
        }
        let rev_key = flow.reverse_key;
        self.replace(rev_key, flow);
    }

    pub(crate) fn release(&self, flow: &Arc<ForwardFlow>) {
        self.delete(&flow.reverse_key, flow);
        let should_release_port = {
            let mut state = self.state.write();
            if let Some(mkey) = flow.mapping_key {
                if let Some(mapping) = state.mappings.get_mut(&mkey) {
                    mapping.flows.retain(|owned| !Arc::ptr_eq(owned, flow));
                    if mapping
                        .anchor
                        .as_ref()
                        .is_some_and(|a| Arc::ptr_eq(a, flow))
                    {
                        mapping.anchor = mapping.live_flow_locked();
                    }
                }
            }
            let Some(entry) = state.selectors.get_mut(&flow.selector_key) else {
                return;
            };
            entry.references = entry.references.saturating_sub(1);
            if entry.references > 0 {
                return;
            }
            state.selectors.remove(&flow.selector_key);
            if let Some(mkey) = flow.mapping_key {
                state.mappings.remove(&mkey);
            }
            !self.routed
        };

        if should_release_port {
            self.port.release_selector(
                flow.protocol,
                SocketAddr::new(flow.selector_key.port_address, flow.selector_key.selector),
            );
        }
    }

    pub(crate) fn lookup_mapping(
        &self,
        dispatcher_id: usize,
        port_address: IpAddr,
        selector: u16,
        peer: IpAddr,
    ) -> Option<(RewriteRule, Arc<ForwardFlow>)> {
        let state = self.state.read();
        let entry = state.selectors.get(&NatSelectorKey {
            protocol: UDP_PROTOCOL_NUMBER,
            port_address,
            selector,
        })?;
        let mkey = entry.mapping?;
        if mkey.dispatcher_id != dispatcher_id {
            return None;
        }
        let mapping = state.mappings.get(&mkey)?;
        match mapping.udp_filtering {
            NATFiltering::AddressAndPortDependent => return None,
            NATFiltering::AddressDependent => {
                if !mapping.flows.iter().any(|f| f.server_address == peer) {
                    return None;
                }
            }
            NATFiltering::EndpointIndependent => {}
        }
        let mut flow = mapping.anchor.clone();
        if flow
            .as_ref()
            .is_none_or(|f| f.closed.load(Ordering::Acquire))
        {
            flow = mapping.live_flow_locked();
        }
        let anchor = flow?;
        Some((mapping.reverse_rule, anchor))
    }
}

#[inline]
pub fn within_ranges(ranges: &[SelectorRange], selector: u16) -> bool {
    ranges.iter().any(|r| r.contains(selector))
}

fn allocate_selector<F>(ranges: &[SelectorRange], counter: &mut u32, mut claim: F) -> bool
where
    F: FnMut(u16) -> bool,
{
    let total: u32 = ranges.iter().map(|r| u32::from(r.count)).sum();
    if total == 0 {
        return false;
    }
    for _ in 0..total {
        *counter = counter.wrapping_add(1);
        let mut index = *counter % total;
        for range in ranges {
            let count = u32::from(range.count);
            if index < count {
                let candidate = range.start.wrapping_add(index as u16);
                if claim(candidate) {
                    return true;
                }
                break;
            }
            index -= count;
        }
    }
    false
}
