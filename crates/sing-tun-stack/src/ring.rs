//! Slab-backed `ReceiveRing` and `SendRing`, out-of-order `RangeSet` (RFC 2018 SACK),
//! and TCP sender `Scoreboard` (`stack_go_ring.go` parity).

use std::io::{self, IoSlice, IoSliceMut};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use bitflags::bitflags;
use parking_lot::{Condvar, Mutex};

use crate::arena::{SlabBuf, SlabHolder, SlabPool, SLAB_SIZE};
use crate::profile::{RECEIVE_CAPACITY_BASE, RECEIVE_CAPACITY_MAX, TRANSMIT_CAPACITY_MAX};

const SLAB_CHAIN_MIN_SLOTS: usize = 4;
pub const TRANSMIT_READ_AHEAD: u64 = 64 << 10;

/// Thread-safe async task waker slot with an atomic fast-path when no task is waiting.
pub struct AtomicWaker {
    registered: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

impl Default for AtomicWaker {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicWaker {
    pub const fn new() -> Self {
        Self {
            registered: AtomicBool::new(false),
            waker: Mutex::new(None),
        }
    }

    pub fn register(&self, waker: &Waker) {
        let mut guard = self.waker.lock();
        match guard.as_ref() {
            Some(existing) if existing.will_wake(waker) => {}
            _ => *guard = Some(waker.clone()),
        }
        self.registered.store(true, Ordering::SeqCst);
    }

    pub fn wake(&self) {
        if !self.registered.load(Ordering::SeqCst) {
            return;
        }
        let w = {
            let mut guard = self.waker.lock();
            self.registered.store(false, Ordering::SeqCst);
            guard.take()
        };
        if let Some(waker) = w {
            waker.wake();
        }
    }
}

// ============================================================================
// SlabChain
// ============================================================================

struct SlabChainInner {
    slots: Vec<Option<SlabBuf>>,
    released_index: u64,
}

impl SlabChainInner {
    fn slot_of(slots_len: usize, offset: u64) -> usize {
        ((offset / (SLAB_SIZE as u64)) % (slots_len as u64)) as usize
    }
}

/// Circular chain of 32 KiB slabs indexed by stream byte offset (`goSlabChain` parity).
pub struct SlabChain {
    inner: Mutex<SlabChainInner>,
    pool: Arc<SlabPool>,
    holder: Arc<SlabHolder>,
    held: AtomicI32,
    max_slots: usize,
}

impl SlabChain {
    pub fn new(pool: Arc<SlabPool>, holder: Arc<SlabHolder>, max_slots: usize) -> Self {
        Self {
            inner: Mutex::new(SlabChainInner {
                slots: Vec::new(),
                released_index: 0,
            }),
            pool,
            holder,
            held: AtomicI32::new(0),
            max_slots: max_slots.max(SLAB_CHAIN_MIN_SLOTS),
        }
    }

    fn acquire_slab(&self) -> SlabBuf {
        let slab = self.pool.acquire();
        self.held.fetch_add(1, Ordering::AcqRel);
        self.holder.increment(&self.pool);
        slab
    }

    fn release_slab(&self, slab: SlabBuf) {
        self.held.fetch_sub(1, Ordering::AcqRel);
        self.holder.decrement(&self.pool);
        self.pool.release(slab);
    }

    #[inline]
    pub fn held_slabs(&self) -> i32 {
        self.held.load(Ordering::Acquire)
    }

    #[inline]
    pub fn held_bytes(&self) -> u64 {
        (self.held.load(Ordering::Acquire).max(0) as u64) * (SLAB_SIZE as u64)
    }

    fn ensure_locked(inner: &mut SlabChainInner, last_slab: u64, max_slots: usize) {
        let required = (last_slab.saturating_sub(inner.released_index) + 1) as usize;
        let cur_len = inner.slots.len();
        if required <= cur_len {
            return;
        }
        let doubled = (2 * cur_len).max(SLAB_CHAIN_MIN_SLOTS).min(max_slots);
        let new_len = required.max(doubled);
        let mut grown: Vec<Option<SlabBuf>> = (0..new_len).map(|_| None).collect();
        if cur_len > 0 {
            for idx in inner.released_index..inner.released_index + (cur_len as u64) {
                let old_slot = (idx % (cur_len as u64)) as usize;
                let new_slot = (idx % (new_len as u64)) as usize;
                grown[new_slot] = inner.slots[old_slot].take();
            }
        }
        inner.slots = grown;
    }

    /// Ensures slabs covering `[offset, offset + length)` are allocated.
    pub fn reserve(&self, offset: u64, length: usize) {
        if length == 0 {
            return;
        }
        let first = offset / (SLAB_SIZE as u64);
        let last = (offset + (length as u64) - 1) / (SLAB_SIZE as u64);
        let mut inner = self.inner.lock();
        Self::ensure_locked(&mut inner, last, self.max_slots);
        let slots_len = inner.slots.len();
        for idx in first..=last {
            let slot = (idx % (slots_len as u64)) as usize;
            if inner.slots[slot].is_none() {
                inner.slots[slot] = Some(self.acquire_slab());
            }
        }
    }

    /// Writes `data` starting at stream `offset`, automatically reserving needed slabs.
    pub fn write_at(&self, mut offset: u64, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let first = offset / (SLAB_SIZE as u64);
        let last = (offset + (data.len() as u64) - 1) / (SLAB_SIZE as u64);
        let mut inner = self.inner.lock();
        Self::ensure_locked(&mut inner, last, self.max_slots);
        let slots_len = inner.slots.len();
        for idx in first..=last {
            let slot = (idx % (slots_len as u64)) as usize;
            if inner.slots[slot].is_none() {
                inner.slots[slot] = Some(self.acquire_slab());
            }
        }
        while !data.is_empty() {
            let slot = SlabChainInner::slot_of(slots_len, offset);
            let slab = inner.slots[slot]
                .as_mut()
                .expect("slab reserved for write_at");
            let start = (offset % (SLAB_SIZE as u64)) as usize;
            let n = (SLAB_SIZE - start).min(data.len());
            slab[start..start + n].copy_from_slice(&data[..n]);
            data = &data[n..];
            offset += n as u64;
        }
    }

    /// Reads `target.len()` bytes starting at stream `offset` into `target`.
    pub fn read_at(&self, mut offset: u64, target: &mut [u8]) {
        if target.is_empty() {
            return;
        }
        let inner = self.inner.lock();
        let slots_len = inner.slots.len();
        assert!(slots_len > 0, "SlabChain::read_at on empty chain");
        let mut copied = 0;
        while copied < target.len() {
            let slot = SlabChainInner::slot_of(slots_len, offset);
            let slab = inner.slots[slot]
                .as_ref()
                .expect("slab present for read_at");
            let start = (offset % (SLAB_SIZE as u64)) as usize;
            let n = (SLAB_SIZE - start).min(target.len() - copied);
            target[copied..copied + n].copy_from_slice(&slab[start..start + n]);
            copied += n;
            offset += n as u64;
        }
    }

    /// Zero-copy scatter/gather inspection of `[offset, offset + length)` across slabs.
    pub fn with_segments<R, F: FnOnce(&[&[u8]]) -> R>(
        &self,
        mut offset: u64,
        mut length: usize,
        f: F,
    ) -> R {
        if length == 0 {
            return f(&[]);
        }
        let inner = self.inner.lock();
        let slots_len = inner.slots.len();
        assert!(slots_len > 0, "SlabChain::with_segments on empty chain");
        let mut refs: Vec<&[u8]> = Vec::with_capacity(length / SLAB_SIZE + 2);
        while length > 0 {
            let slot = SlabChainInner::slot_of(slots_len, offset);
            let slab = inner.slots[slot]
                .as_ref()
                .expect("slab present for with_segments");
            let start = (offset % (SLAB_SIZE as u64)) as usize;
            let n = (SLAB_SIZE - start).min(length);
            refs.push(&slab.as_slice()[start..start + n]);
            offset += n as u64;
            length -= n;
        }
        f(&refs)
    }

    fn release_range_locked(&self, inner: &mut SlabChainInner, first: u64, last: u64) {
        let slots_len = inner.slots.len();
        if slots_len == 0 || first > last {
            return;
        }
        let mut to_release = Vec::new();
        for idx in first..=last {
            let slot = (idx % (slots_len as u64)) as usize;
            if let Some(slab) = inner.slots[slot].take() {
                to_release.push(slab);
            }
        }
        for slab in to_release {
            self.release_slab(slab);
        }
    }

    /// Releases all complete slabs strictly below `offset / SLAB_SIZE`.
    pub fn release_below(&self, offset: u64) {
        let target = offset / (SLAB_SIZE as u64);
        let mut inner = self.inner.lock();
        if target <= inner.released_index {
            return;
        }
        let slots_len = inner.slots.len() as u64;
        let end = target.min(inner.released_index + slots_len);
        if end > inner.released_index {
            let first = inner.released_index;
            self.release_range_locked(&mut inner, first, end - 1);
        }
        inner.released_index = target;
    }

    /// Releases all slabs up to and including the slab at `offset` when fully drained.
    pub fn release_drained(&self, offset: u64) {
        let target = offset / (SLAB_SIZE as u64);
        let mut inner = self.inner.lock();
        if target > inner.released_index {
            let slots_len = inner.slots.len() as u64;
            let end = target.min(inner.released_index + slots_len);
            if end > inner.released_index {
                let first = inner.released_index;
                self.release_range_locked(&mut inner, first, end - 1);
            }
            inner.released_index = target;
        }
        self.release_range_locked(&mut inner, target, target);
    }

    /// Shrinks speculative tail reservation back to `tail`.
    pub fn shrink_reserve(&self, tail: u64, reserve_tail: u64) {
        if tail >= reserve_tail {
            return;
        }
        let first = tail.div_ceil(SLAB_SIZE as u64);
        let last = (reserve_tail - 1) / (SLAB_SIZE as u64);
        if first <= last {
            let mut inner = self.inner.lock();
            self.release_range_locked(&mut inner, first, last);
        }
    }

    /// Releases every slab held by this chain.
    pub fn release_all(&self) {
        let mut to_release = Vec::new();
        {
            let mut inner = self.inner.lock();
            for slot in &mut inner.slots {
                if let Some(slab) = slot.take() {
                    to_release.push(slab);
                }
            }
        }
        for slab in to_release {
            self.release_slab(slab);
        }
    }
}

impl Drop for SlabChain {
    fn drop(&mut self) {
        self.release_all();
    }
}

// ============================================================================
// ReceiveRing & SendRing
// ============================================================================

struct ReceiveRingState {
    consumed: u64,
    available: u64,
    receive_next: u64,
    published_edge: u64,
    sent_edge: u64,
    capacity: u64,
    capacity_max: u64,
    window_shift: u8,
    effective_mss: u32,
    fin_received: bool,
    read_shut: bool,
    discard_receive: bool,
    user_closed: bool,
    dead: bool,
    drainable: bool,
    err: Option<io::Error>,
    deadline: Option<Instant>,
}

impl ReceiveRingState {
    fn window_update_threshold(&self) -> u64 {
        (self.effective_mss as u64).min(self.capacity / 2).max(1)
    }

    fn publish_window(&mut self) -> bool {
        let base = if self.discard_receive {
            self.receive_next
        } else {
            self.consumed
        };
        let edge = base + self.capacity;
        if edge > self.published_edge
            && (base >= self.receive_next
                || edge.saturating_sub(self.sent_edge) >= self.window_update_threshold())
        {
            self.published_edge = edge;
            return true;
        }
        false
    }

    fn check_eof_or_err(&self) -> Option<io::Result<usize>> {
        if let Some(err) = &self.err {
            return Some(Err(io::Error::new(err.kind(), err.to_string())));
        }
        if self.user_closed {
            return Some(Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed")));
        }
        if self.read_shut || self.fin_received || (self.dead && !self.drainable) {
            return Some(Ok(0));
        }
        if self.dead && self.available <= self.consumed {
            return Some(Ok(0));
        }
        None
    }
}

/// Slab-backed TCP receive ring supporting zero-copy scatter/gather reads,
/// `AtomicWaker` (`AsyncRead`), and `Condvar` (`std::io::Read` with deadlines).
pub struct ReceiveRing {
    chain: SlabChain,
    state: Mutex<ReceiveRingState>,
    condvar: Condvar,
    waker: AtomicWaker,
}

impl ReceiveRing {
    pub fn new(pool: Arc<SlabPool>, holder: Arc<SlabHolder>, initial_offset: u64) -> Self {
        let capacity = RECEIVE_CAPACITY_BASE;
        let max_slots = (RECEIVE_CAPACITY_MAX as usize) / SLAB_SIZE + 2;
        Self {
            chain: SlabChain::new(pool, holder, max_slots),
            state: Mutex::new(ReceiveRingState {
                consumed: initial_offset,
                available: initial_offset,
                receive_next: initial_offset,
                published_edge: initial_offset + capacity,
                sent_edge: initial_offset + capacity,
                capacity,
                capacity_max: RECEIVE_CAPACITY_MAX,
                window_shift: 7,
                effective_mss: 1460,
                fin_received: false,
                read_shut: false,
                discard_receive: false,
                user_closed: false,
                dead: false,
                drainable: false,
                err: None,
                deadline: None,
            }),
            condvar: Condvar::new(),
            waker: AtomicWaker::new(),
        }
    }

    fn notify(&self) {
        self.waker.wake();
        self.condvar.notify_all();
    }

    pub fn configure_session(
        &self,
        initial_offset: u64,
        window_shift: u8,
        effective_mss: u32,
    ) -> u64 {
        let mut s = self.state.lock();
        s.window_shift = window_shift;
        s.effective_mss = effective_mss.max(1);
        let bound = s.capacity_max.min(0xffffu64 << window_shift);
        s.capacity = RECEIVE_CAPACITY_BASE.min(bound);
        s.consumed = initial_offset;
        s.available = initial_offset;
        s.receive_next = initial_offset;
        s.published_edge = initial_offset + s.capacity;
        s.sent_edge = s.published_edge;
        s.published_edge
    }

    pub fn set_max_capacity(&self, size: usize) {
        let mut s = self.state.lock();
        s.capacity_max = (size as u64).clamp(SLAB_SIZE as u64, RECEIVE_CAPACITY_MAX);
    }

    pub fn set_capacity(&self, new_capacity: u64) {
        let mut s = self.state.lock();
        let bound = s.capacity_max.min(0xffffu64 << s.window_shift);
        s.capacity = new_capacity.clamp(RECEIVE_CAPACITY_BASE.min(bound), bound);
        s.publish_window();
    }

    pub fn set_effective_mss(&self, mss: u32) {
        self.state.lock().effective_mss = mss.max(1);
    }

    pub fn set_deadline(&self, deadline: Option<Instant>) {
        self.state.lock().deadline = deadline;
        self.notify();
    }

    /// Returns `(receive_next, published_edge, capacity, discard_receive, fin_received)`.
    pub fn snapshot_window(&self) -> (u64, u64, u64, bool, bool) {
        let s = self.state.lock();
        (
            s.receive_next,
            s.published_edge,
            s.capacity,
            s.discard_receive,
            s.fin_received,
        )
    }

    /// Returns `(receive_next_ack, scaled_window_u16)` and updates `sent_edge`.
    pub fn advertise_window(&self) -> (u64, u16) {
        let mut s = self.state.lock();
        s.publish_window();
        let ack = s.receive_next;
        let edge = s.published_edge;
        s.sent_edge = s.sent_edge.max(edge);
        let win = if edge > ack {
            ((edge - ack) >> s.window_shift).min(0xffff) as u16
        } else {
            0
        };
        (ack, win)
    }

    pub fn unread_bytes(&self) -> u64 {
        let s = self.state.lock();
        s.available.saturating_sub(s.consumed)
    }

    pub fn consumed(&self) -> u64 {
        self.state.lock().consumed
    }

    /// Delivers contiguous in-order bytes at `receive_next`.
    pub fn write_in_order(&self, data: &[u8]) -> u64 {
        if data.is_empty() {
            return self.state.lock().receive_next;
        }
        let (write_offset, discard, consumed) = {
            let s = self.state.lock();
            (s.receive_next, s.discard_receive, s.consumed)
        };
        self.chain.release_below(consumed);
        if !discard {
            self.chain.write_at(write_offset, data);
        }
        let new_next = {
            let mut s = self.state.lock();
            s.receive_next = write_offset + (data.len() as u64);
            if !s.discard_receive {
                s.available = s.receive_next;
            }
            s.publish_window();
            s.receive_next
        };
        if !discard {
            self.notify();
        }
        new_next
    }

    /// Stores out-of-order segment payload into the slab chain without advancing `available`.
    pub fn write_out_of_order(&self, offset: u64, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let (discard, consumed) = {
            let s = self.state.lock();
            (s.discard_receive, s.consumed)
        };
        self.chain.release_below(consumed);
        if !discard {
            self.chain.write_at(offset, data);
        }
    }

    /// Advances `receive_next` and `available` when out-of-order segments become contiguous.
    pub fn advance_in_order(&self, new_receive_next: u64) {
        let wake = {
            let mut s = self.state.lock();
            if new_receive_next <= s.receive_next {
                false
            } else {
                s.receive_next = new_receive_next;
                if !s.discard_receive {
                    s.available = new_receive_next;
                }
                s.publish_window();
                !s.discard_receive
            }
        };
        if wake {
            self.notify();
        }
    }

    /// Records an in-order `FIN` (advancing `receive_next` by 1) and wakes readers with EOF.
    pub fn mark_fin(&self) -> bool {
        let first_time = {
            let mut s = self.state.lock();
            if s.fin_received {
                false
            } else {
                s.fin_received = true;
                s.receive_next += 1;
                s.publish_window();
                true
            }
        };
        if first_time {
            self.notify();
        }
        first_time
    }

    pub fn close_read(&self, has_ooo: bool) {
        let consumed = {
            let mut s = self.state.lock();
            s.read_shut = true;
            s.discard_receive = true;
            s.consumed = s.available;
            s.publish_window();
            s.consumed
        };
        if !has_ooo {
            self.chain.release_drained(consumed);
        } else {
            self.chain.release_below(consumed);
        }
        self.notify();
    }

    pub fn mark_user_closed(&self) {
        let consumed = {
            let mut s = self.state.lock();
            s.user_closed = true;
            s.read_shut = true;
            s.discard_receive = true;
            s.consumed = s.available;
            s.publish_window();
            s.consumed
        };
        self.chain.release_drained(consumed);
        self.notify();
    }

    pub fn mark_dead(&self, err: Option<io::Error>, allow_drain: bool) {
        let release_all = {
            let mut s = self.state.lock();
            if let Some(e) = err {
                if s.err.is_none() {
                    s.err = Some(e);
                }
            }
            s.drainable =
                allow_drain && s.available > s.consumed && !s.user_closed && s.err.is_none();
            s.dead = true;
            !s.drainable
        };
        if release_all {
            self.chain.release_all();
        }
        self.notify();
    }

    pub fn release_all(&self) {
        self.chain.release_all();
    }

    /// Non-blocking drain step shared by `read_blocking` and `poll_read`.
    /// Returns `Some(Ok((n, window_updated)))`, `Some(Err(e))`, or `None` if would block.
    fn try_read_step(&self, buf: &mut [u8]) -> Option<io::Result<(usize, bool)>> {
        let (consumed, to_copy, deadline, eof_res) = {
            let s = self.state.lock();
            if s.available > s.consumed
                && (!s.dead || s.drainable)
                && !s.user_closed
                && s.err.is_none()
            {
                if buf.is_empty() {
                    return Some(Ok((0, false)));
                }
                let avail = (s.available - s.consumed) as usize;
                (s.consumed, buf.len().min(avail), s.deadline, None)
            } else {
                (s.consumed, 0, s.deadline, s.check_eof_or_err())
            }
        };

        if to_copy > 0 {
            self.chain.read_at(consumed, &mut buf[..to_copy]);
            let (new_consumed, window_updated) = {
                let mut s = self.state.lock();
                s.consumed = s.consumed.max(consumed + (to_copy as u64));
                let win_up = s.publish_window();
                (s.consumed, win_up)
            };
            self.chain.release_below(new_consumed);
            return Some(Ok((to_copy, window_updated)));
        }

        if let Some(res) = eof_res {
            return Some(res.map(|n| (n, false)));
        }

        if buf.is_empty() {
            return Some(Ok((0, false)));
        }

        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                return Some(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "read deadline exceeded",
                )));
            }
        }

        None
    }

    /// Blocking read with `Condvar` + optional deadline.
    /// Returns `(bytes_read, window_edge_advanced)`.
    pub fn read_blocking(&self, buf: &mut [u8]) -> io::Result<(usize, bool)> {
        loop {
            if let Some(res) = self.try_read_step(buf) {
                return res;
            }
            let mut s = self.state.lock();
            if s.available > s.consumed || s.check_eof_or_err().is_some() {
                continue;
            }
            if let Some(dl) = s.deadline {
                if Instant::now() >= dl {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "read deadline exceeded",
                    ));
                }
                let wait_res = self.condvar.wait_until(&mut s, dl);
                if wait_res.timed_out()
                    && s.available <= s.consumed
                    && s.check_eof_or_err().is_none()
                {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "read deadline exceeded",
                    ));
                }
            } else {
                self.condvar.wait(&mut s);
            }
        }
    }

    /// Vectored scatter read across multiple slices (`IoSliceMut`).
    pub fn read_vectored_blocking(&self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<(usize, bool)> {
        for b in bufs {
            if !b.is_empty() {
                return self.read_blocking(b);
            }
        }
        self.read_blocking(&mut [])
    }

    /// Zero-copy inspection of currently unread contiguous bytes in the receive ring,
    /// consuming the byte count returned by `f`.
    pub fn read_with_segments<F: FnOnce(&[&[u8]]) -> usize>(
        &self,
        max_len: usize,
        f: F,
    ) -> (usize, bool) {
        let (consumed, avail) = {
            let s = self.state.lock();
            let a = s.available.saturating_sub(s.consumed) as usize;
            (s.consumed, a.min(max_len))
        };
        if avail == 0 {
            return (0, false);
        }
        let taken = self.chain.with_segments(consumed, avail, f).min(avail);
        if taken == 0 {
            return (0, false);
        }
        let (new_consumed, win_up) = {
            let mut s = self.state.lock();
            s.consumed = s.consumed.max(consumed + (taken as u64));
            let w = s.publish_window();
            (s.consumed, w)
        };
        self.chain.release_below(new_consumed);
        (taken, win_up)
    }

    /// Asynchronous non-blocking `poll_read` registering `cx.waker()` via `AtomicWaker`.
    pub fn poll_read(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<(usize, bool)>> {
        if let Some(res) = self.try_read_step(buf) {
            return Poll::Ready(res);
        }
        self.waker.register(cx.waker());
        if let Some(res) = self.try_read_step(buf) {
            return Poll::Ready(res);
        }
        Poll::Pending
    }
}

struct SendRingState {
    released: u64,
    unacked: u64,
    sent: u64,
    buffered: u64,
    permit: u64,
    window_limited_permit: bool,
    capacity: u64,
    write_shut: bool,
    dead: bool,
    err: Option<io::Error>,
    deadline: Option<Instant>,
}

impl SendRingState {
    fn write_budget(&self, pending: usize, pool: &SlabPool, holder: &SlabHolder) -> usize {
        let stored = self.buffered.saturating_sub(self.released);
        if stored >= self.capacity {
            return 0;
        }
        if stored >= TRANSMIT_READ_AHEAD {
            let share = pool.share_bytes();
            if share > 0 && holder.held_bytes() >= share {
                return 0;
            }
        }
        let permit = self.permit.max(self.unacked);
        let read_ahead = permit.saturating_sub(self.unacked).max(TRANSMIT_READ_AHEAD);
        let limit = (permit + read_ahead).min(self.released + self.capacity);
        let budget = (limit as i64) - (self.buffered as i64);
        if budget <= 0 {
            return 0;
        }
        let b = budget as usize;
        if pending > 0 {
            b.min(pending)
        } else {
            b
        }
    }

    fn check_err(&self) -> Option<io::Error> {
        if self.dead {
            if let Some(e) = &self.err {
                return Some(io::Error::new(e.kind(), e.to_string()));
            }
            return Some(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
        }
        if self.write_shut {
            return Some(io::Error::new(io::ErrorKind::BrokenPipe, "write closed"));
        }
        None
    }
}

/// Slab-backed TCP send ring supporting zero-copy scatter/gather writes,
/// `AtomicWaker` (`AsyncWrite`), and `Condvar` (`std::io::Write` with deadlines).
pub struct SendRing {
    chain: SlabChain,
    pool: Arc<SlabPool>,
    holder: Arc<SlabHolder>,
    state: Mutex<SendRingState>,
    condvar: Condvar,
    waker: AtomicWaker,
}

impl SendRing {
    pub fn new(pool: Arc<SlabPool>, holder: Arc<SlabHolder>, initial_offset: u64) -> Self {
        let max_slots = (TRANSMIT_CAPACITY_MAX as usize) / SLAB_SIZE + 2;
        Self {
            chain: SlabChain::new(Arc::clone(&pool), Arc::clone(&holder), max_slots),
            pool,
            holder,
            state: Mutex::new(SendRingState {
                released: initial_offset,
                unacked: initial_offset,
                sent: initial_offset,
                buffered: initial_offset,
                permit: initial_offset + TRANSMIT_READ_AHEAD,
                window_limited_permit: true,
                capacity: TRANSMIT_CAPACITY_MAX,
                write_shut: false,
                dead: false,
                err: None,
                deadline: None,
            }),
            condvar: Condvar::new(),
            waker: AtomicWaker::new(),
        }
    }

    fn notify(&self) {
        self.waker.wake();
        self.condvar.notify_all();
    }

    pub fn configure_session(&self, initial_offset: u64, initial_permit: u64) {
        let mut s = self.state.lock();
        s.released = initial_offset;
        s.unacked = initial_offset;
        s.sent = initial_offset;
        s.buffered = initial_offset;
        s.permit = initial_offset + initial_permit;
    }

    pub fn set_capacity(&self, size: usize) {
        self.state.lock().capacity = (size as u64).clamp(SLAB_SIZE as u64, TRANSMIT_CAPACITY_MAX);
        self.notify();
    }

    pub fn set_deadline(&self, deadline: Option<Instant>) {
        self.state.lock().deadline = deadline;
        self.notify();
    }

    pub fn chain(&self) -> &SlabChain {
        &self.chain
    }

    /// Returns `(unacked, sent, buffered, permit, window_limited_permit)`.
    pub fn snapshot(&self) -> (u64, u64, u64, u64, bool) {
        let s = self.state.lock();
        (
            s.unacked,
            s.sent,
            s.buffered,
            s.permit,
            s.window_limited_permit,
        )
    }

    pub fn buffered(&self) -> u64 {
        self.state.lock().buffered
    }

    pub fn sent(&self) -> u64 {
        self.state.lock().sent
    }

    pub fn unacked(&self) -> u64 {
        self.state.lock().unacked
    }

    pub fn advance_sent(&self, new_sent: u64) {
        let mut s = self.state.lock();
        if new_sent > s.sent {
            s.sent = new_sent;
        }
    }

    /// Updates `unacked` and `permit` upon ACK arrival, releasing acknowledged slabs and waking writers.
    pub fn update_ack_and_permit(
        &self,
        new_unacked: u64,
        new_permit: u64,
        window_limited_permit: bool,
    ) {
        let release_to = {
            let mut s = self.state.lock();
            if new_unacked > s.unacked {
                s.unacked = new_unacked;
            }
            s.permit = new_permit.max(s.unacked);
            s.window_limited_permit = window_limited_permit;
            let edge = s.unacked.min(s.sent);
            if edge > s.released {
                s.released = edge;
                Some(edge)
            } else {
                None
            }
        };
        if let Some(edge) = release_to {
            self.chain.release_below(edge);
        }
        self.notify();
    }

    pub fn close_write(&self) {
        self.state.lock().write_shut = true;
        self.notify();
    }

    pub fn mark_dead(&self, err: Option<io::Error>) {
        {
            let mut s = self.state.lock();
            if let Some(e) = err {
                if s.err.is_none() {
                    s.err = Some(e);
                }
            }
            s.dead = true;
        }
        self.chain.release_all();
        self.notify();
    }

    pub fn release_all(&self) {
        self.chain.release_all();
    }

    /// Reads `[offset, offset + dst.len())` out of the send ring.
    pub fn read_at(&self, offset: u64, dst: &mut [u8]) {
        self.chain.read_at(offset, dst);
    }

    /// Zero-copy slice inspection over `[offset, offset + len)` in the send ring.
    pub fn with_segments<R, F: FnOnce(&[&[u8]]) -> R>(&self, offset: u64, len: usize, f: F) -> R {
        self.chain.with_segments(offset, len, f)
    }

    fn try_write_chunk(&self, buf: &[u8]) -> Option<io::Result<usize>> {
        let (write_offset, budget, deadline) = {
            let s = self.state.lock();
            if let Some(err) = s.check_err() {
                return Some(Err(err));
            }
            if buf.is_empty() {
                return Some(Ok(0));
            }
            let b = s.write_budget(buf.len(), &self.pool, &self.holder);
            (s.buffered, b, s.deadline)
        };

        if budget > 0 {
            self.chain.write_at(write_offset, &buf[..budget]);
            let mut s = self.state.lock();
            if let Some(err) = s.check_err() {
                return Some(Err(err));
            }
            s.buffered = write_offset + (budget as u64);
            return Some(Ok(budget));
        }

        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                return Some(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "write deadline exceeded",
                )));
            }
        }
        None
    }

    /// Blocking write with `Condvar` + optional deadline (`GoConn.writeLocked` parity).
    /// Invokes `on_chunk_buffered()` each time new bytes are committed so the engine transmits immediately.
    pub fn write_blocking<F: FnMut()>(
        &self,
        mut buf: &[u8],
        mut on_chunk_buffered: F,
    ) -> io::Result<usize> {
        if buf.is_empty() {
            if let Some(err) = self.state.lock().check_err() {
                return Err(err);
            }
            return Ok(0);
        }
        let mut total = 0usize;
        while !buf.is_empty() {
            match self.try_write_chunk(buf) {
                Some(Ok(n)) => {
                    total += n;
                    buf = &buf[n..];
                    on_chunk_buffered();
                }
                Some(Err(e)) => {
                    if total > 0 {
                        return Ok(total);
                    }
                    return Err(e);
                }
                None => {
                    let mut s = self.state.lock();
                    if s.check_err().is_some()
                        || s.write_budget(buf.len(), &self.pool, &self.holder) > 0
                    {
                        continue;
                    }
                    if let Some(dl) = s.deadline {
                        if Instant::now() >= dl {
                            return if total > 0 {
                                Ok(total)
                            } else {
                                Err(io::Error::new(
                                    io::ErrorKind::TimedOut,
                                    "write deadline exceeded",
                                ))
                            };
                        }
                        let wait_res = self.condvar.wait_until(&mut s, dl);
                        if wait_res.timed_out()
                            && s.write_budget(buf.len(), &self.pool, &self.holder) == 0
                        {
                            return if total > 0 {
                                Ok(total)
                            } else {
                                Err(io::Error::new(
                                    io::ErrorKind::TimedOut,
                                    "write deadline exceeded",
                                ))
                            };
                        }
                    } else {
                        self.condvar.wait(&mut s);
                    }
                }
            }
        }
        Ok(total)
    }

    /// Vectored gather write across multiple slices (`IoSlice`).
    pub fn write_vectored_blocking<F: FnMut()>(
        &self,
        bufs: &[IoSlice<'_>],
        mut on_chunk_buffered: F,
    ) -> io::Result<usize> {
        let mut total = 0;
        for slice in bufs {
            if slice.is_empty() {
                continue;
            }
            match self.write_blocking(slice, &mut on_chunk_buffered) {
                Ok(n) => total += n,
                Err(e) => {
                    if total > 0 {
                        return Ok(total);
                    }
                    return Err(e);
                }
            }
        }
        if total == 0 {
            if let Some(err) = self.state.lock().check_err() {
                return Err(err);
            }
        }
        Ok(total)
    }

    /// Asynchronous non-blocking `poll_write` registering `cx.waker()` via `AtomicWaker`.
    pub fn poll_write<F: FnOnce()>(
        &self,
        cx: &mut Context<'_>,
        buf: &[u8],
        on_chunk_buffered: F,
    ) -> Poll<io::Result<usize>> {
        if let Some(res) = self.try_write_chunk(buf) {
            if matches!(res, Ok(n) if n > 0) {
                on_chunk_buffered();
            }
            return Poll::Ready(res);
        }
        self.waker.register(cx.waker());
        if let Some(res) = self.try_write_chunk(buf) {
            if matches!(res, Ok(n) if n > 0) {
                on_chunk_buffered();
            }
            return Poll::Ready(res);
        }
        Poll::Pending
    }
}

// ============================================================================
// RangeSet (Out-of-Order TCP Segments & RFC 2018 SACK Block Ordering)
// ============================================================================

/// Maximum out-of-order disjoint intervals tracked per connection (`32`).
pub const MAX_OOO_RANGES: usize = 32;

/// Maximum SACK blocks per RFC 2018 (`4`).
pub const MAX_SACK_BLOCKS: usize = 4;

/// Maximum SACK blocks when TCP Timestamps option (12 bytes) is also carried (`3`).
pub const MAX_SACK_BLOCKS_WITH_TS: usize = 3;

/// Contiguous byte range `[start, end)` in stream offset space.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ByteRange {
    pub start: u64,
    pub end: u64,
    pub fin: bool,
}

/// Stream-offset SACK range `[start, end)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SackRange {
    pub start: u64,
    pub end: u64,
}

/// Fixed-capacity coalescing interval set for out-of-order TCP segments (`goRangeSet` parity),
/// maintaining MRU ordering for up to 4 SACK blocks per RFC 2018 Section 4.
#[derive(Clone, Debug)]
pub struct RangeSet {
    ranges: [ByteRange; MAX_OOO_RANGES],
    count: usize,
    recent: [Option<u64>; MAX_SACK_BLOCKS],
}

impl Default for RangeSet {
    fn default() -> Self {
        Self::new()
    }
}

impl RangeSet {
    pub const fn new() -> Self {
        Self {
            ranges: [ByteRange {
                start: 0,
                end: 0,
                fin: false,
            }; MAX_OOO_RANGES],
            count: 0,
            recent: [None; MAX_SACK_BLOCKS],
        }
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.count
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn clear(&mut self) {
        self.count = 0;
        self.recent = [None; MAX_SACK_BLOCKS];
    }

    fn touch(&mut self, start: u64) {
        if self.recent[0] == Some(start) {
            return;
        }
        // Remove existing occurrence if already in `recent` so MRU order has no duplicates.
        if let Some(pos) = self.recent.iter().position(|&r| r == Some(start)) {
            for i in (1..=pos).rev() {
                self.recent[i] = self.recent[i - 1];
            }
            self.recent[0] = Some(start);
        } else {
            for i in (1..MAX_SACK_BLOCKS).rev() {
                self.recent[i] = self.recent[i - 1];
            }
            self.recent[0] = Some(start);
        }
    }

    /// Inserts `[start, end)` (and optional `fin`), coalescing overlapping or adjacent ranges.
    /// Returns `false` only if `MAX_OOO_RANGES` is full and `[start, end)` is disjoint from all existing ranges.
    pub fn insert(&mut self, start: u64, end: u64, fin: bool) -> bool {
        let mut index = 0;
        while index < self.count && self.ranges[index].end < start {
            index += 1;
        }
        if index == self.count || self.ranges[index].start > end {
            if self.count == MAX_OOO_RANGES {
                return false;
            }
            self.ranges.copy_within(index..self.count, index + 1);
            self.ranges[index] = ByteRange { start, end, fin };
            self.count += 1;
            self.touch(start);
            return true;
        }
        let merged_start = start.min(self.ranges[index].start);
        let mut merged_end = end;
        let mut merged_fin = fin;
        let mut merge_end = index;
        while merge_end < self.count && self.ranges[merge_end].start <= end {
            merged_end = merged_end.max(self.ranges[merge_end].end);
            merged_fin = merged_fin || self.ranges[merge_end].fin;
            merge_end += 1;
        }
        self.ranges[index] = ByteRange {
            start: merged_start,
            end: merged_end,
            fin: merged_fin,
        };
        if merge_end > index + 1 {
            self.ranges.copy_within(merge_end..self.count, index + 1);
            self.count -= merge_end - index - 1;
        }
        self.touch(merged_start);
        true
    }

    /// Returns the lowest-offset range if non-empty.
    #[inline]
    pub fn first(&self) -> Option<ByteRange> {
        if self.count == 0 {
            None
        } else {
            Some(self.ranges[0])
        }
    }

    /// Removes or trims all ranges below `offset` (retaining a zero-length `fin` marker at `offset`).
    pub fn remove_below(&mut self, offset: u64) {
        let mut kept = 0;
        for idx in 0..self.count {
            let r = self.ranges[idx];
            if r.end < offset || (r.end == offset && !r.fin) {
                continue;
            }
            let mut trimmed = r;
            if trimmed.start < offset {
                trimmed.start = offset;
            }
            self.ranges[kept] = trimmed;
            kept += 1;
        }
        self.count = kept;
    }

    /// Returns the first intersection `[overlap_start, overlap_end)` with `[start, end)`, if any.
    pub fn overlap(&self, start: u64, end: u64) -> Option<(u64, u64)> {
        for idx in 0..self.count {
            let candidate = self.ranges[idx];
            if candidate.end <= start || candidate.start >= end {
                continue;
            }
            return Some((start.max(candidate.start), end.min(candidate.end)));
        }
        None
    }

    /// Total out-of-order payload bytes buffered across all intervals.
    pub fn bytes(&self) -> u64 {
        let mut total = 0u64;
        for idx in 0..self.count {
            total += self.ranges[idx].end - self.ranges[idx].start;
        }
        total
    }

    /// Fills `out[base..max_blocks]` with SACK blocks in RFC 2018 order (most recently updated first),
    /// returning the new total count in `out`. Zero heap allocations.
    pub fn fill_sack_blocks(
        &self,
        out: &mut [SackRange; MAX_SACK_BLOCKS],
        base: usize,
        max_blocks: usize,
    ) -> usize {
        let limit = max_blocks.min(MAX_SACK_BLOCKS);
        let mut emitted = base.min(limit);

        for start_opt in self.recent {
            if emitted >= limit {
                break;
            }
            let Some(start) = start_opt else {
                continue;
            };
            if out[base..emitted].iter().any(|b| b.start == start) {
                continue;
            }
            if let Some(found) = self.ranges[..self.count]
                .iter()
                .find(|c| c.start == start && c.end > start)
            {
                out[emitted] = SackRange {
                    start: found.start,
                    end: found.end,
                };
                emitted += 1;
            }
        }

        for idx in 0..self.count {
            if emitted >= limit {
                break;
            }
            let r = self.ranges[idx];
            if r.start == r.end || out[base..emitted].iter().any(|b| b.start == r.start) {
                continue;
            }
            out[emitted] = SackRange {
                start: r.start,
                end: r.end,
            };
            emitted += 1;
        }

        emitted
    }

    /// Returns up to 4 SACK blocks in RFC 2018 order (most recently inserted/coalesced block first).
    pub fn sack_blocks(&self) -> Vec<SackRange> {
        let mut out = [SackRange::default(); MAX_SACK_BLOCKS];
        let n = self.fill_sack_blocks(&mut out, 0, MAX_SACK_BLOCKS);
        out[..n].to_vec()
    }
}

// ============================================================================
// SentDescriptor & Scoreboard
// ============================================================================

bitflags! {
    /// Per-segment metadata flags in [`Scoreboard`] (`goDescriptor*` parity).
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct DescriptorFlags: u16 {
        const RETRANSMITTED  = 1 << 0;
        const NO_SAMPLE      = 1 << 1;
        const SACKED         = 1 << 2;
        const DROPPED        = 1 << 3;
        const AMEND          = 1 << 4;
        const RETRANSMIT_OUT = 1 << 5;
        const RATED          = 1 << 6;
        const APP_LIMITED    = 1 << 7;
        const TX_START       = 1 << 8;
        const LOST           = 1 << 9;
    }
}

/// Metadata for an unacknowledged sent TCP segment (`goSentDescriptor` parity).
#[derive(Clone, Copy, Debug, Default)]
pub struct SentDescriptor {
    pub end_offset: u64,
    pub sent_at: i32,
    pub delivered_stamp: i32,
    pub first_sent_stamp: i32,
    pub delivered: u32,
    pub flags: DescriptorFlags,
}

const SCOREBOARD_INLINE_CAP: usize = 16;

/// Ordered list of unacknowledged transmitted segments (`goScoreboard` parity).
#[derive(Clone, Debug, Default)]
pub struct Scoreboard {
    pub entries: Vec<SentDescriptor>,
}

impl Scoreboard {
    pub fn new() -> Self {
        Self {
            entries: Vec::with_capacity(SCOREBOARD_INLINE_CAP),
        }
    }

    #[inline]
    pub fn push(&mut self, entry: SentDescriptor) {
        self.entries.push(entry);
    }

    pub fn amend(&mut self, start: u64, end: u64, flags: DescriptorFlags) {
        let first = self.entries.partition_point(|e| e.end_offset <= start);
        for entry in &mut self.entries[first..] {
            if entry.end_offset > end {
                break;
            }
            entry.flags |= flags;
        }
    }

    pub fn advance(&mut self, acked: u64) {
        let dropped = self.entries.partition_point(|e| e.end_offset <= acked);
        if dropped > 0 {
            self.entries.drain(..dropped);
        }
    }

    #[inline]
    pub fn start_of(&self, index: usize, unacked: u64) -> u64 {
        if index == 0 {
            unacked
        } else {
            self.entries[index - 1].end_offset
        }
    }

    pub fn split(&mut self, index: usize, offset: u64) {
        let entry = self.entries[index];
        if entry.end_offset == offset {
            return;
        }
        let mut head_part = entry;
        head_part.end_offset = offset;
        self.entries.insert(index, head_part);
    }

    pub fn trim(&mut self) {
        if self.entries.is_empty() && self.entries.capacity() > SCOREBOARD_INLINE_CAP {
            self.entries = Vec::new();
        }
    }
}
