//! Zero-allocation Vec-indexed 2-level hierarchical timing wheel (`stack_go_wheel.go` parity).
//!
//! - Tick resolution: `1 ms` (`WHEEL_TICK_NS = 1_000_000` ns)
//! - Level 0: `128` slots (`1 ms` .. `127 ms`)
//! - Level 1: `64` slots (`128 ms` per slot, covering `8.192 s`)
//! - Overflow list: deadlines `>= 8.192 s`, cascaded at rotation boundaries (`8192` ticks)

/// Tick duration in nanoseconds (`1 ms`).
pub const WHEEL_TICK_NS: i64 = 1_000_000;

/// Number of Level-0 slots (`128`).
pub const WHEEL_LEVEL0_SLOTS: usize = 128;

/// Number of Level-1 slots (`64`).
pub const WHEEL_LEVEL1_SLOTS: usize = 64;

/// Ticks per Level-1 slot (`128`).
pub const WHEEL_LEVEL1_TICKS: i64 = WHEEL_LEVEL0_SLOTS as i64;

/// Ticks per full wheel rotation (`64 * 128 = 8192`).
pub const WHEEL_ROTATION_TICKS: i64 = (WHEEL_LEVEL1_SLOTS as i64) * WHEEL_LEVEL1_TICKS;

const NIL: u32 = u32::MAX;

/// Handle to a pre-allocated node inside a [`TimingWheel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TimerId(pub u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Bucket {
    None,
    Level0(u8),
    Level1(u8),
    Overflow,
}

#[derive(Clone, Debug)]
struct WheelNode<T> {
    token: T,
    prev: u32,
    next: u32,
    bucket: Bucket,
    deadline: i64,
    occupied: bool,
}

/// 2-level hierarchical timing wheel with overflow list (`goWheel` 1:1 parity).
///
/// Once a [`TimerId`] is allocated via [`Self::insert_node`], [`Self::schedule`],
/// [`Self::cancel`], [`Self::poll_expired`], [`Self::advance`], and [`Self::next_deadline`]
/// perform **zero heap allocations**.
pub struct TimingWheel<T: Copy> {
    nodes: Vec<WheelNode<T>>,
    free_head: u32,
    level0: [u32; WHEEL_LEVEL0_SLOTS],
    level1: [u32; WHEEL_LEVEL1_SLOTS],
    overflow: u32,
    current_tick: i64,
    overflow_min: i64,
    scheduled: usize,
    level0_count: usize,
    level1_count: usize,
    firing_slot: Option<u8>,
    step_iterations: u64,
}

impl<T: Copy> Default for TimingWheel<T> {
    fn default() -> Self {
        Self::new(0)
    }
}

impl<T: Copy> TimingWheel<T> {
    /// Creates a new `TimingWheel` starting at `initial_now_ns`.
    pub fn new(initial_now_ns: i64) -> Self {
        Self::with_capacity(initial_now_ns, 64)
    }

    /// Creates a new `TimingWheel` with pre-reserved node capacity.
    pub fn with_capacity(initial_now_ns: i64, capacity: usize) -> Self {
        Self {
            nodes: Vec::with_capacity(capacity),
            free_head: NIL,
            level0: [NIL; WHEEL_LEVEL0_SLOTS],
            level1: [NIL; WHEEL_LEVEL1_SLOTS],
            overflow: NIL,
            current_tick: initial_now_ns.max(0) / WHEEL_TICK_NS,
            overflow_min: 0,
            scheduled: 0,
            level0_count: 0,
            level1_count: 0,
            firing_slot: None,
            step_iterations: 0,
        }
    }

    #[inline]
    pub fn current_tick(&self) -> i64 {
        self.current_tick
    }

    #[inline]
    pub fn scheduled_count(&self) -> usize {
        self.scheduled
    }

    #[inline]
    pub fn level0_count(&self) -> usize {
        self.level0_count
    }

    #[inline]
    pub fn level1_count(&self) -> usize {
        self.level1_count
    }

    /// Diagnostic counter of loop iterations executed in `advance`/`poll_expired`
    /// (verifies O(1) boundary fast-forwarding across empty ticks).
    #[inline]
    pub fn step_iterations(&self) -> u64 {
        self.step_iterations
    }

    /// Allocates a reusable [`TimerId`] slot associated with `token` (reusing freed slots in O(1)).
    pub fn insert_node(&mut self, token: T) -> TimerId {
        if self.free_head != NIL {
            let idx = self.free_head;
            let node = &mut self.nodes[idx as usize];
            self.free_head = node.next;
            node.token = token;
            node.prev = NIL;
            node.next = NIL;
            node.bucket = Bucket::None;
            node.deadline = 0;
            node.occupied = true;
            TimerId(idx)
        } else {
            let idx = self.nodes.len() as u32;
            self.nodes.push(WheelNode {
                token,
                prev: NIL,
                next: NIL,
                bucket: Bucket::None,
                deadline: 0,
                occupied: true,
            });
            TimerId(idx)
        }
    }

    /// Frees a [`TimerId`] back to the wheel's internal freelist (cancelling it first if scheduled).
    pub fn remove_node(&mut self, id: TimerId) {
        let idx = id.0 as usize;
        if idx >= self.nodes.len() || !self.nodes[idx].occupied {
            return;
        }
        self.cancel(id);
        let node = &mut self.nodes[idx];
        node.occupied = false;
        node.prev = NIL;
        node.next = self.free_head;
        self.free_head = id.0;
    }

    /// Returns `true` if `id` is currently scheduled in the wheel.
    #[inline]
    pub fn is_scheduled(&self, id: TimerId) -> bool {
        self.nodes
            .get(id.0 as usize)
            .is_some_and(|n| n.occupied && n.bucket != Bucket::None)
    }

    /// Schedules (or reschedules) `id` to expire at `deadline_ns` with zero heap allocations.
    pub fn schedule(&mut self, id: TimerId, deadline_ns: i64) {
        let idx = id.0 as usize;
        assert!(
            idx < self.nodes.len() && self.nodes[idx].occupied,
            "TimingWheel::schedule on invalid TimerId"
        );
        if self.nodes[idx].bucket != Bucket::None {
            self.unlink(id.0);
        } else {
            self.scheduled += 1;
        }
        self.nodes[idx].deadline = deadline_ns;
        self.file(id.0);
    }

    /// Cancels `id` if currently scheduled, returning `true` if it was active. Zero heap allocations.
    pub fn cancel(&mut self, id: TimerId) -> bool {
        let idx = id.0 as usize;
        if idx >= self.nodes.len()
            || !self.nodes[idx].occupied
            || self.nodes[idx].bucket == Bucket::None
        {
            return false;
        }
        self.unlink(id.0);
        self.scheduled -= 1;
        true
    }

    fn bucket_head_mut(&mut self, bucket: Bucket) -> &mut u32 {
        match bucket {
            Bucket::Level0(s) => &mut self.level0[s as usize],
            Bucket::Level1(s) => &mut self.level1[s as usize],
            Bucket::Overflow => &mut self.overflow,
            Bucket::None => unreachable!(),
        }
    }

    fn file(&mut self, idx: u32) {
        let deadline = self.nodes[idx as usize].deadline;
        let raw_tick = if deadline <= 0 {
            0
        } else {
            (deadline + WHEEL_TICK_NS - 1) / WHEEL_TICK_NS
        };
        let tick = raw_tick.max(self.current_tick + 1);

        let bucket = if tick - self.current_tick < (WHEEL_LEVEL0_SLOTS as i64) {
            let slot = (tick % (WHEEL_LEVEL0_SLOTS as i64)) as u8;
            self.level0_count += 1;
            Bucket::Level0(slot)
        } else if tick / WHEEL_LEVEL1_TICKS - self.current_tick / WHEEL_LEVEL1_TICKS
            < (WHEEL_LEVEL1_SLOTS as i64)
        {
            let slot = ((tick / WHEEL_LEVEL1_TICKS) % (WHEEL_LEVEL1_SLOTS as i64)) as u8;
            self.level1_count += 1;
            Bucket::Level1(slot)
        } else {
            if self.overflow == NIL || tick < self.overflow_min {
                self.overflow_min = tick;
            }
            Bucket::Overflow
        };

        let old_head = *self.bucket_head_mut(bucket);
        if old_head != NIL {
            self.nodes[old_head as usize].prev = idx;
        }
        let node = &mut self.nodes[idx as usize];
        node.prev = NIL;
        node.next = old_head;
        node.bucket = bucket;
        *self.bucket_head_mut(bucket) = idx;
    }

    fn unlink(&mut self, idx: u32) {
        let (prev, next, bucket) = {
            let n = &self.nodes[idx as usize];
            (n.prev, n.next, n.bucket)
        };
        if prev != NIL {
            self.nodes[prev as usize].next = next;
        } else {
            *self.bucket_head_mut(bucket) = next;
        }
        if next != NIL {
            self.nodes[next as usize].prev = prev;
        }
        let n = &mut self.nodes[idx as usize];
        n.prev = NIL;
        n.next = NIL;
        n.bucket = Bucket::None;

        match bucket {
            Bucket::Level0(_) => self.level0_count -= 1,
            Bucket::Level1(_) => self.level1_count -= 1,
            Bucket::Overflow | Bucket::None => {}
        }
    }

    fn refile_chain(&mut self, mut chain: u32) {
        while chain != NIL {
            let node_idx = chain;
            let (next, bucket) = {
                let n = &mut self.nodes[node_idx as usize];
                let nx = n.next;
                let b = n.bucket;
                n.prev = NIL;
                n.next = NIL;
                n.bucket = Bucket::None;
                (nx, b)
            };
            chain = next;
            if matches!(bucket, Bucket::Level1(_)) {
                self.level1_count -= 1;
            }
            self.file(node_idx);
        }
    }

    /// Advances the wheel toward `now_ns`, yielding one expired `(TimerId, T)` at a time.
    ///
    /// Because `self` is released between calls, the caller may freely reschedule or cancel
    /// timers on `&mut self` while handling each expiration without borrow conflicts or Vec allocations.
    pub fn poll_expired(&mut self, now_ns: i64) -> Option<(TimerId, T)> {
        let target_tick = now_ns.max(0) / WHEEL_TICK_NS;
        loop {
            if let Some(slot) = self.firing_slot {
                let head = self.level0[slot as usize];
                if head != NIL {
                    let token = self.nodes[head as usize].token;
                    self.unlink(head);
                    self.scheduled -= 1;
                    return Some((TimerId(head), token));
                }
                self.firing_slot = None;
            }

            if self.current_tick >= target_tick {
                return None;
            }

            if self.scheduled == 0 {
                self.current_tick = target_tick;
                return None;
            }

            self.step_iterations += 1;

            if self.level0_count == 0 {
                let mut boundary =
                    (self.current_tick / WHEEL_LEVEL1_TICKS + 1) * WHEEL_LEVEL1_TICKS;
                if self.level1_count == 0 {
                    let rotation =
                        (self.current_tick / WHEEL_ROTATION_TICKS + 1) * WHEEL_ROTATION_TICKS;
                    let landing = (self.overflow_min / WHEEL_ROTATION_TICKS) * WHEEL_ROTATION_TICKS;
                    boundary = rotation.max(landing);
                }
                if boundary > target_tick {
                    self.current_tick = target_tick;
                    return None;
                }
                self.current_tick = boundary;
            } else {
                self.current_tick += 1;
            }

            if self.current_tick % WHEEL_LEVEL1_TICKS == 0 {
                if self.current_tick % WHEEL_ROTATION_TICKS == 0 {
                    let ovf = self.overflow;
                    self.overflow = NIL;
                    self.overflow_min = 0;
                    self.refile_chain(ovf);
                }
                let l1_slot = ((self.current_tick / WHEEL_LEVEL1_TICKS)
                    % (WHEEL_LEVEL1_SLOTS as i64)) as usize;
                let l1_chain = self.level1[l1_slot];
                self.level1[l1_slot] = NIL;
                self.refile_chain(l1_chain);
            }

            let l0_slot = (self.current_tick % (WHEEL_LEVEL0_SLOTS as i64)) as u8;
            if self.level0[l0_slot as usize] != NIL {
                self.firing_slot = Some(l0_slot);
            }
        }
    }

    /// Advances the wheel to `now_ns`, invoking `on_expire(id, token, now_ns)` for every expired timer.
    pub fn advance<F: FnMut(TimerId, T, i64)>(&mut self, now_ns: i64, mut on_expire: F) {
        while let Some((id, token)) = self.poll_expired(now_ns) {
            on_expire(id, token, now_ns);
        }
    }

    /// Returns the earliest next wakeup deadline in nanoseconds (`goWheel.nextDeadline` parity),
    /// or `None` if no timers are scheduled.
    pub fn next_deadline(&self) -> Option<i64> {
        if self.scheduled == 0 {
            return None;
        }
        let mut deadline = i64::MAX;

        if self.level0_count > 0 {
            for offset in 1..(WHEEL_LEVEL0_SLOTS as i64) {
                let tick = self.current_tick + offset;
                let slot = (tick % (WHEEL_LEVEL0_SLOTS as i64)) as usize;
                if self.level0[slot] != NIL {
                    deadline = tick * WHEEL_TICK_NS;
                    break;
                }
            }
        }

        if self.level1_count > 0 {
            let level1_index = self.current_tick / WHEEL_LEVEL1_TICKS;
            for offset in 1..(WHEEL_LEVEL1_SLOTS as i64) {
                let index = level1_index + offset;
                let slot = (index % (WHEEL_LEVEL1_SLOTS as i64)) as usize;
                if self.level1[slot] != NIL {
                    deadline = deadline.min(index * WHEEL_LEVEL1_TICKS * WHEEL_TICK_NS);
                    break;
                }
            }
        }

        if self.overflow != NIL {
            let rotation = (self.current_tick / WHEEL_ROTATION_TICKS + 1) * WHEEL_ROTATION_TICKS;
            let landing = (self.overflow_min / WHEEL_ROTATION_TICKS) * WHEEL_ROTATION_TICKS;
            deadline = deadline.min(rotation.max(landing) * WHEEL_TICK_NS);
        }

        Some(deadline)
    }
}
