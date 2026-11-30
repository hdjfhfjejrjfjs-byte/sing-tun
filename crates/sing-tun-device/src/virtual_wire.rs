//! Deterministic userspace bidirectional virtual wire connecting two [`MemoryTun`] endpoints
//! with configurable MTU enforcement, packet drop, reordering, and pause controls.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use parking_lot::Mutex;
use sing_tun_core::{PacketBuf, Result, Tun};

use crate::memory::{MemoryTun, MemoryTunOptions, WeakMemoryTun, MEMORY_TUN_DEFAULT_BATCH_SIZE};

/// Direction of a packet traversing a [`VirtualWire`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WireDirection {
    AToB,
    BToA,
}

/// Optional packet predicate returning `true` to forward or `false` to drop.
pub type WireFilterFunc = Arc<dyn Fn(WireDirection, &[u8]) -> bool + Send + Sync>;

/// Construction options for [`VirtualWire::pair_with_config`].
#[derive(Clone)]
pub struct VirtualWireConfig {
    pub headroom: usize,
    pub rear_space: usize,
    pub batch_size: usize,
    /// If `true`, outbound transfers use [`MemoryTun::wait_write_packets`] for lossless
    /// backpressure when the peer's inbound ring is full; otherwise uses non-blocking
    /// [`MemoryTun::write_packets`].
    pub backpressure: bool,
    pub drop_every_nth: usize,
    pub reorder: bool,
    pub filter: Option<WireFilterFunc>,
}

impl Default for VirtualWireConfig {
    fn default() -> Self {
        Self {
            headroom: 0,
            rear_space: 0,
            batch_size: MEMORY_TUN_DEFAULT_BATCH_SIZE,
            backpressure: false,
            drop_every_nth: 0,
            reorder: false,
            filter: None,
        }
    }
}

impl std::fmt::Debug for VirtualWireConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VirtualWireConfig")
            .field("headroom", &self.headroom)
            .field("rear_space", &self.rear_space)
            .field("batch_size", &self.batch_size)
            .field("backpressure", &self.backpressure)
            .field("drop_every_nth", &self.drop_every_nth)
            .field("reorder", &self.reorder)
            .finish()
    }
}

/// Snapshot of [`VirtualWire`] traffic and impairment counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtualWireStats {
    pub forwarded_a_to_b: u64,
    pub forwarded_b_to_a: u64,
    pub dropped_mtu: u64,
    pub dropped_rule: u64,
    pub reordered: u64,
}

struct DirectionPipe {
    direction: WireDirection,
    peer: OnceLock<WeakMemoryTun>,
    drop_next: AtomicUsize,
    seen_counter: AtomicU64,
    forwarded: AtomicU64,
    held_reorder: Mutex<Option<Vec<u8>>>,
    paused_queue: Mutex<Vec<Vec<u8>>>,
}

impl DirectionPipe {
    fn new(direction: WireDirection) -> Self {
        Self {
            direction,
            peer: OnceLock::new(),
            drop_next: AtomicUsize::new(0),
            seen_counter: AtomicU64::new(0),
            forwarded: AtomicU64::new(0),
            held_reorder: Mutex::new(None),
            paused_queue: Mutex::new(Vec::new()),
        }
    }
}

struct VirtualWireShared {
    mtu: AtomicU32,
    backpressure: AtomicBool,
    paused: AtomicBool,
    reorder: AtomicBool,
    drop_every_nth: AtomicUsize,
    filter: Mutex<Option<WireFilterFunc>>,
    dropped_mtu: AtomicU64,
    dropped_rule: AtomicU64,
    reordered: AtomicU64,
    a_to_b: DirectionPipe,
    b_to_a: DirectionPipe,
}

impl VirtualWireShared {
    fn deliver(&self, pipe: &DirectionPipe, packets: Vec<Vec<u8>>) {
        if packets.is_empty() {
            return;
        }
        let Some(weak_peer) = pipe.peer.get() else {
            return;
        };
        let Some(peer) = weak_peer.upgrade() else {
            return;
        };
        let count = packets.len() as u64;
        let res = if self.backpressure.load(Ordering::Acquire) {
            peer.wait_write_packets(&packets).map(|()| packets.len())
        } else {
            peer.write_packets(&packets)
        };
        if let Ok(accepted) = res {
            pipe.forwarded
                .fetch_add((accepted as u64).min(count), Ordering::Relaxed);
        }
    }

    fn process_batch(&self, pipe: &DirectionPipe, buffers: Vec<PacketBuf>) {
        let mtu = self.mtu.load(Ordering::Acquire) as usize;
        let every_nth = self.drop_every_nth.load(Ordering::Acquire) as u64;
        let reorder_enabled = self.reorder.load(Ordering::Acquire);
        let filter_fn = self.filter.lock().clone();

        let mut ready: Vec<Vec<u8>> = Vec::with_capacity(buffers.len() + 1);
        for buf in buffers {
            let slice = buf.as_slice();
            if slice.is_empty() {
                continue;
            }
            if mtu > 0 && slice.len() > mtu {
                self.dropped_mtu.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let drop_rem = pipe.drop_next.load(Ordering::Acquire);
            if drop_rem > 0
                && pipe
                    .drop_next
                    .compare_exchange(drop_rem, drop_rem - 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                self.dropped_rule.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let seq = pipe.seen_counter.fetch_add(1, Ordering::Relaxed) + 1;
            if every_nth > 0 && seq.is_multiple_of(every_nth) {
                self.dropped_rule.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if let Some(f) = &filter_fn {
                if !f(pipe.direction, slice) {
                    self.dropped_rule.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            }

            let raw = slice.to_vec();
            if reorder_enabled {
                let mut held = pipe.held_reorder.lock();
                if let Some(first) = held.take() {
                    // Emit `[second, first]` deterministically!
                    ready.push(raw);
                    ready.push(first);
                    self.reordered.fetch_add(1, Ordering::Relaxed);
                } else {
                    *held = Some(raw);
                }
            } else {
                if let Some(first) = pipe.held_reorder.lock().take() {
                    ready.push(first);
                }
                ready.push(raw);
            }
        }

        if ready.is_empty() {
            return;
        }

        if self.paused.load(Ordering::Acquire) {
            pipe.paused_queue.lock().extend(ready);
            return;
        }
        self.deliver(pipe, ready);
    }

    fn flush_direction(&self, pipe: &DirectionPipe) {
        let mut to_send = Vec::new();
        if let Some(held) = pipe.held_reorder.lock().take() {
            to_send.push(held);
        }
        if !self.paused.load(Ordering::Acquire) {
            let mut paused = pipe.paused_queue.lock();
            to_send.extend(paused.drain(..));
        }
        self.deliver(pipe, to_send);
    }
}

/// Bidirectional userspace virtual wire connecting two [`MemoryTun`] devices (`a` <-> `b`).
///
/// Outbound packets written via `a` (`DarwinTUN::batch_write` / `outbound()` / `send_outbound_packets`)
/// traverse the A->B pipe (applying optional MTU, drop, reorder, and pause rules) and arrive in `b`'s
/// inbound ring (`read_inbound_batch` / `DarwinTUN::batch_read`), and vice versa from `b` to `a`.
#[derive(Clone)]
pub struct VirtualWire {
    pub a: Arc<MemoryTun>,
    pub b: Arc<MemoryTun>,
    shared: Arc<VirtualWireShared>,
}

impl std::fmt::Debug for VirtualWire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VirtualWire")
            .field("mtu", &self.mtu())
            .field("stats", &self.stats())
            .finish()
    }
}

impl VirtualWire {
    /// Creates a connected bidirectional pair of [`MemoryTun`] devices with the given `mtu`.
    pub fn pair(mtu: u32) -> Self {
        Self::pair_with_config(mtu, VirtualWireConfig::default())
    }

    /// Creates a connected bidirectional pair of [`MemoryTun`] devices with custom link config.
    pub fn pair_with_config(mtu: u32, config: VirtualWireConfig) -> Self {
        let effective_mtu = if mtu == 0 { 1500 } else { mtu };
        let shared = Arc::new(VirtualWireShared {
            mtu: AtomicU32::new(effective_mtu),
            backpressure: AtomicBool::new(config.backpressure),
            paused: AtomicBool::new(false),
            reorder: AtomicBool::new(config.reorder),
            drop_every_nth: AtomicUsize::new(config.drop_every_nth),
            filter: Mutex::new(config.filter),
            dropped_mtu: AtomicU64::new(0),
            dropped_rule: AtomicU64::new(0),
            reordered: AtomicU64::new(0),
            a_to_b: DirectionPipe::new(WireDirection::AToB),
            b_to_a: DirectionPipe::new(WireDirection::BToA),
        });

        let shared_ab = Arc::clone(&shared);
        let tun_a = Arc::new(MemoryTun::new(MemoryTunOptions {
            mtu: effective_mtu,
            headroom: config.headroom,
            rear_space: config.rear_space,
            batch_size: config.batch_size,
            outbound: Some(Arc::new(move |pkts| {
                shared_ab.process_batch(&shared_ab.a_to_b, pkts);
            })),
            route: None,
            attached: true,
        }));

        let shared_ba = Arc::clone(&shared);
        let tun_b = Arc::new(MemoryTun::new(MemoryTunOptions {
            mtu: effective_mtu,
            headroom: config.headroom,
            rear_space: config.rear_space,
            batch_size: config.batch_size,
            outbound: Some(Arc::new(move |pkts| {
                shared_ba.process_batch(&shared_ba.b_to_a, pkts);
            })),
            route: None,
            attached: true,
        }));

        let _ = shared.a_to_b.peer.set(tun_b.downgrade());
        let _ = shared.b_to_a.peer.set(tun_a.downgrade());

        Self {
            a: tun_a,
            b: tun_b,
            shared,
        }
    }

    #[inline]
    pub fn side_a(&self) -> &Arc<MemoryTun> {
        &self.a
    }

    #[inline]
    pub fn side_b(&self) -> &Arc<MemoryTun> {
        &self.b
    }

    pub fn into_parts(self) -> (Arc<MemoryTun>, Arc<MemoryTun>) {
        (self.a, self.b)
    }

    #[inline]
    pub fn mtu(&self) -> u32 {
        self.shared.mtu.load(Ordering::Acquire)
    }

    /// Updates the wire MTU filter as well as both endpoint `MemoryTun` MTUs.
    pub fn set_mtu(&self, mtu: u32) {
        self.shared.mtu.store(mtu, Ordering::Release);
        self.a.update_mtu(mtu);
        self.b.update_mtu(mtu);
    }

    /// Enables or disables lossless backpressure (`wait_write_packets`) across the wire.
    pub fn set_backpressure(&self, enabled: bool) {
        self.shared.backpressure.store(enabled, Ordering::Release);
    }

    /// Deterministically drops the next `count` packets sent from `a` to `b`.
    pub fn set_drop_next_a_to_b(&self, count: usize) {
        self.shared.a_to_b.drop_next.store(count, Ordering::Release);
    }

    /// Deterministically drops the next `count` packets sent from `b` to `a`.
    pub fn set_drop_next_b_to_a(&self, count: usize) {
        self.shared.b_to_a.drop_next.store(count, Ordering::Release);
    }

    /// Deterministically drops every `n`-th packet in each direction (`0` disables periodic drop).
    pub fn set_drop_every_nth(&self, n: usize) {
        self.shared.drop_every_nth.store(n, Ordering::Release);
    }

    /// Sets or clears a custom packet inspection/drop filter.
    pub fn set_filter(&self, filter: Option<WireFilterFunc>) {
        *self.shared.filter.lock() = filter;
    }

    /// Enables or disables deterministic pair-wise packet reordering.
    /// Disabling flushes any single held packet immediately.
    pub fn set_reorder(&self, enabled: bool) {
        self.shared.reorder.store(enabled, Ordering::Release);
        if !enabled {
            self.flush_reordered();
        }
    }

    /// Flushes any trailing packet currently held by the reordering buffer in either direction.
    pub fn flush_reordered(&self) {
        self.shared.flush_direction(&self.shared.a_to_b);
        self.shared.flush_direction(&self.shared.b_to_a);
    }

    /// Pauses or resumes delivery across the wire. Resuming flushes all buffered packets in order.
    pub fn set_paused(&self, paused: bool) {
        let prev = self.shared.paused.swap(paused, Ordering::AcqRel);
        if prev && !paused {
            self.shared.flush_direction(&self.shared.a_to_b);
            self.shared.flush_direction(&self.shared.b_to_a);
        }
    }

    /// Returns a snapshot of wire delivery and impairment statistics.
    pub fn stats(&self) -> VirtualWireStats {
        VirtualWireStats {
            forwarded_a_to_b: self.shared.a_to_b.forwarded.load(Ordering::Relaxed),
            forwarded_b_to_a: self.shared.b_to_a.forwarded.load(Ordering::Relaxed),
            dropped_mtu: self.shared.dropped_mtu.load(Ordering::Relaxed),
            dropped_rule: self.shared.dropped_rule.load(Ordering::Relaxed),
            reordered: self.shared.reordered.load(Ordering::Relaxed),
        }
    }

    /// Closes both endpoints of the virtual wire.
    pub fn close(&self) -> Result<()> {
        let r1 = self.a.close();
        let r2 = self.b.close();
        r1.and(r2)
    }
}
