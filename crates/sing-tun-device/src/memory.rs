//! In-memory zero-syscall TUN device and fair multi-class outbound packet queue
//! (`tun_memory.go`, `tun_memory_queue.go`).

use std::any::Any;
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::task::Waker;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use parking_lot::{Condvar, Mutex};
use sing_tun_core::{DarwinTUN, Options, PacketBuf, Result, Tun, TunError};

/// Default batch size for [`MemoryTun`] (`tun_memory.go:memoryTunDefaultBatchSize`).
pub const MEMORY_TUN_DEFAULT_BATCH_SIZE: usize = 128;

/// Maximum packet size accepted by [`MemoryTun`] (`tun_memory.go:memoryTunMaxPacketSize`).
pub const MEMORY_TUN_MAX_PACKET_SIZE: usize = 65535;

const PACKET_RING_INITIAL_SIZE: usize = 16;

/// Outbound packet delivery callback (`func(packets []*buf.Buffer)`).
pub type OutboundHandler = Arc<dyn Fn(Vec<PacketBuf>) + Send + Sync>;

/// Optional per-packet routing hook selecting an [`OutboundQueue`] (`MemoryTunOptions.Route`).
pub type RouteFunc = Arc<dyn Fn(&[u8]) -> Option<Arc<OutboundQueue>> + Send + Sync>;

/// Optional callback invoked when a queued data frame is dequeued or released
/// (`owner.frameDequeued(len, segmentEnd)`).
pub type DequeueCallback = Box<dyn FnOnce(usize, u64) + Send>;

/// Traffic class within [`OutboundQueue`] (`stack_go_io_memory.go:goOutboundClass`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OutboundClass {
    Control,
    Datagram,
    Data,
}

/// Configuration for [`MemoryTun`] (`tun_memory.go:MemoryTunOptions`).
#[derive(Clone)]
pub struct MemoryTunOptions {
    pub mtu: u32,
    pub headroom: usize,
    pub rear_space: usize,
    pub batch_size: usize,
    pub outbound: Option<OutboundHandler>,
    pub route: Option<RouteFunc>,
    pub attached: bool,
}

impl Default for MemoryTunOptions {
    fn default() -> Self {
        Self {
            mtu: 1500,
            headroom: 0,
            rear_space: 0,
            batch_size: MEMORY_TUN_DEFAULT_BATCH_SIZE,
            outbound: None,
            route: None,
            attached: true,
        }
    }
}

impl std::fmt::Debug for MemoryTunOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryTunOptions")
            .field("mtu", &self.mtu)
            .field("headroom", &self.headroom)
            .field("rear_space", &self.rear_space)
            .field("batch_size", &self.batch_size)
            .field("attached", &self.attached)
            .finish()
    }
}

struct PacketEntry {
    packet: PacketBuf,
    on_dequeue: Option<DequeueCallback>,
    segment_end: u64,
}

struct PacketRing {
    entries: VecDeque<PacketEntry>,
    capacity: usize,
}

impl PacketRing {
    fn new(capacity: usize) -> Self {
        Self {
            entries: VecDeque::with_capacity(capacity.min(PACKET_RING_INITIAL_SIZE)),
            capacity,
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    fn is_full(&self) -> bool {
        self.entries.len() >= self.capacity
    }

    #[inline]
    fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    fn remaining_capacity(&self) -> usize {
        self.capacity.saturating_sub(self.entries.len())
    }

    fn push(&mut self, packet: PacketBuf, on_dequeue: Option<DequeueCallback>, segment_end: u64) {
        debug_assert!(!self.is_full());
        self.entries.push_back(PacketEntry {
            packet,
            on_dequeue,
            segment_end,
        });
    }

    fn pop(&mut self) -> Option<PacketEntry> {
        self.entries.pop_front()
    }

    fn release_all(&mut self) {
        while let Some(entry) = self.entries.pop_front() {
            if let Some(cb) = entry.on_dequeue {
                cb(entry.packet.len(), entry.segment_end);
            }
        }
    }
}

struct SignalState {
    notified: bool,
    closed: bool,
    waker: Option<Waker>,
}

struct Signal {
    state: Mutex<SignalState>,
    cond: Condvar,
}

impl Signal {
    fn new() -> Self {
        Self {
            state: Mutex::new(SignalState {
                notified: false,
                closed: false,
                waker: None,
            }),
            cond: Condvar::new(),
        }
    }

    fn register_waker(&self, waker: &Waker) {
        let mut st = self.state.lock();
        if st.closed || st.notified {
            waker.wake_by_ref();
            return;
        }
        match &mut st.waker {
            Some(existing) if existing.will_wake(waker) => {}
            slot => *slot = Some(waker.clone()),
        }
    }

    fn notify(&self) {
        let waker = {
            let mut st = self.state.lock();
            if st.closed {
                return;
            }
            st.notified = true;
            st.waker.take()
        };
        self.cond.notify_one();
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn close(&self) {
        let waker = {
            let mut st = self.state.lock();
            st.closed = true;
            st.notified = true;
            st.waker.take()
        };
        self.cond.notify_all();
        if let Some(w) = waker {
            w.wake();
        }
    }

    /// Waits for a notification or closure. Returns `false` if closed.
    fn wait(&self, timeout: Option<Duration>) -> bool {
        let mut st = self.state.lock();
        if st.closed {
            return false;
        }
        if st.notified {
            st.notified = false;
            return true;
        }
        match timeout {
            None => {
                while !st.notified && !st.closed {
                    self.cond.wait(&mut st);
                }
            }
            Some(dur) => {
                if !dur.is_zero() {
                    let _ = self.cond.wait_for(&mut st, dur);
                }
            }
        }
        if st.closed {
            return false;
        }
        st.notified = false;
        true
    }
}

struct OutboundQueueState {
    control: PacketRing,
    datagram: PacketRing,
    data: PacketRing,
    data_turn: bool,
    transmit_interest: bool,
    writable_queued: bool,
}

impl OutboundQueueState {
    fn is_empty(&self) -> bool {
        self.control.is_empty() && self.datagram.is_empty() && self.data.is_empty()
    }

    fn pop(&mut self, data_queued: &AtomicUsize) -> Option<PacketEntry> {
        if !self.control.is_empty() {
            return self.control.pop();
        }
        if !self.datagram.is_empty() && (self.data.is_empty() || !self.data_turn) {
            self.data_turn = true;
            return self.datagram.pop();
        }
        if !self.data.is_empty() {
            self.data_turn = false;
            data_queued.fetch_sub(1, Ordering::AcqRel);
            return self.data.pop();
        }
        None
    }
}

/// Fair multi-class outbound packet queue (`tun_memory_queue.go:OutboundQueue`).
///
/// Prioritizes control frames (`OutboundClass::Control`) ahead of alternating
/// `Datagram` and `Data` rings, draining batches on a dedicated worker thread.
pub struct OutboundQueue {
    tun: Weak<MemoryTunInner>,
    batch_size: usize,
    headroom: usize,
    rear_space: usize,
    handler: OutboundHandler,
    state: Mutex<OutboundQueueState>,
    data_queued: AtomicUsize,
    closed: AtomicBool,
    reader_wake: Signal,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for OutboundQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboundQueue")
            .field("batch_size", &self.batch_size)
            .field("data_queued", &self.data_queued())
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl OutboundQueue {
    fn spawn(
        tun: Weak<MemoryTunInner>,
        batch_size: usize,
        headroom: usize,
        rear_space: usize,
        handler: OutboundHandler,
    ) -> Arc<Self> {
        let queue = Arc::new(Self {
            tun,
            batch_size,
            headroom,
            rear_space,
            handler,
            state: Mutex::new(OutboundQueueState {
                control: PacketRing::new(2 * batch_size),
                datagram: PacketRing::new(2 * batch_size),
                data: PacketRing::new(2 * batch_size),
                data_turn: false,
                transmit_interest: false,
                writable_queued: false,
            }),
            data_queued: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            reader_wake: Signal::new(),
            worker: Mutex::new(None),
        });

        let worker_queue = Arc::clone(&queue);
        let handle = thread::Builder::new()
            .name("sing-tun-memq".into())
            .spawn(move || worker_queue.loop_handle())
            .expect("spawn OutboundQueue worker");
        *queue.worker.lock() = Some(handle);
        queue
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    #[inline]
    pub fn data_queued(&self) -> usize {
        self.data_queued.load(Ordering::Acquire)
    }

    /// Enqueues datagram buffers (`OutboundQueue.WriteBuffers` in `tun_memory_queue.go`).
    pub fn write_buffers(&self, buffers: Vec<PacketBuf>) {
        let notify = {
            let mut st = self.state.lock();
            if self.is_closed() {
                return;
            }
            let was_empty = st.is_empty();
            for buf in buffers {
                if buf.is_empty() || st.datagram.is_full() {
                    continue;
                }
                st.datagram.push(buf, None, 0);
            }
            was_empty && !st.is_empty()
        };
        if notify {
            self.reader_wake.notify();
        }
    }

    /// Enqueues a single packet or pre-built MTU fragments under `class`
    /// (`OutboundQueue.enqueue` in `tun_memory_queue.go`).
    pub fn enqueue(
        &self,
        packet: PacketBuf,
        fragments: Option<&[Vec<u8>]>,
        class: OutboundClass,
        mut on_dequeue: Option<DequeueCallback>,
        segment_end: u64,
    ) -> Result<()> {
        let needed = fragments.map_or(1, |f| f.len().max(1));
        let was_empty = {
            let mut st = self.state.lock();
            if self.is_closed() {
                return Err(TunError::Closed);
            }
            let was_empty = st.is_empty();
            let ring = match class {
                OutboundClass::Control => &mut st.control,
                OutboundClass::Datagram => &mut st.datagram,
                OutboundClass::Data => &mut st.data,
            };
            if ring.is_full() && class == OutboundClass::Data {
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "transmit blocked").into());
            }
            if ring.remaining_capacity() < needed {
                return Err(TunError::other("frame dropped: outbound ring full"));
            }
            if let Some(frags) = fragments {
                let last_idx = frags.len().saturating_sub(1);
                for (i, frag) in frags.iter().enumerate() {
                    let buf =
                        PacketBuf::from_slice_with_space(self.headroom, frag, self.rear_space);
                    let cb = if i == last_idx {
                        on_dequeue.take()
                    } else {
                        None
                    };
                    if class == OutboundClass::Data {
                        self.data_queued.fetch_add(1, Ordering::AcqRel);
                    }
                    ring.push(buf, cb, segment_end);
                }
            } else {
                if class == OutboundClass::Data {
                    self.data_queued.fetch_add(1, Ordering::AcqRel);
                }
                ring.push(packet, on_dequeue, segment_end);
            }
            was_empty
        };
        if was_empty {
            self.reader_wake.notify();
        }
        Ok(())
    }

    /// Arms a one-shot writable notification when the `Data` ring is full
    /// (`goMemoryIO.armTransmitWritable`). Returns `true` if armed.
    pub fn arm_transmit_writable(&self) -> bool {
        let mut st = self.state.lock();
        let armed = !self.is_closed() && st.data.is_full();
        if armed {
            st.transmit_interest = true;
        }
        armed
    }

    /// Closes this outbound queue and releases any queued frames (`OutboundQueue.Close`).
    pub fn close(self: &Arc<Self>) -> Result<()> {
        self.close_internal(true);
        Ok(())
    }

    fn close_internal(self: &Arc<Self>, join_worker: bool) {
        {
            let mut st = self.state.lock();
            if self.closed.swap(true, Ordering::AcqRel) {
                drop(st);
                if join_worker {
                    self.join_worker_if_not_current();
                }
                return;
            }
            st.control.release_all();
            st.datagram.release_all();
            st.data.release_all();
            self.data_queued.store(0, Ordering::Release);
            st.transmit_interest = false;
        }
        self.reader_wake.close();
        if let Some(tun) = self.tun.upgrade() {
            tun.queue_writable(Arc::clone(self));
        }
        if join_worker {
            self.join_worker_if_not_current();
        }
    }

    fn join_worker_if_not_current(&self) {
        let handle_opt = self.worker.lock().take();
        if let Some(handle) = handle_opt {
            if handle.thread().id() != thread::current().id() {
                let _ = handle.join();
            }
        }
    }

    fn loop_handle(self: &Arc<Self>) {
        loop {
            let batch = self.drain();
            if !batch.is_empty() {
                (self.handler)(batch);
                continue;
            }
            if !self.reader_wake.wait(None) {
                // Drain once more in case packets arrived right before close, otherwise exit.
                return;
            }
        }
    }

    fn drain(self: &Arc<Self>) -> Vec<PacketBuf> {
        let (batch, writable) = {
            let mut st = self.state.lock();
            if self.is_closed() {
                return Vec::new();
            }
            let mut out = Vec::new();
            while out.len() < self.batch_size {
                let Some(entry) = st.pop(&self.data_queued) else {
                    break;
                };
                if out.capacity() == 0 {
                    out.reserve(self.batch_size.min(16));
                }
                if let Some(cb) = entry.on_dequeue {
                    cb(entry.packet.len(), entry.segment_end);
                }
                out.push(entry.packet);
            }
            let writable = st.transmit_interest && !st.data.is_full();
            if writable {
                st.transmit_interest = false;
            }
            (out, writable)
        };
        if writable {
            if let Some(tun) = self.tun.upgrade() {
                tun.queue_writable(Arc::clone(self));
            }
        }
        batch
    }
}

pub(crate) struct MemoryTunInner {
    mtu: AtomicU32,
    headroom: usize,
    rear_space: usize,
    batch_size: usize,
    route: Option<RouteFunc>,
    attached: AtomicBool,
    closed: AtomicBool,
    inbound: Mutex<PacketRing>,
    inbound_writable: Condvar,
    inbound_headroom: AtomicUsize,
    inbound_rear_space: AtomicUsize,
    outbound: OnceLock<Arc<OutboundQueue>>,
    writable: Mutex<Vec<Arc<OutboundQueue>>>,
    writable_pending: AtomicBool,
    engine_wake: Signal,
}

impl MemoryTunInner {
    fn queue_writable(&self, queue: Arc<OutboundQueue>) {
        {
            let mut writable = self.writable.lock();
            let mut q_state = queue.state.lock();
            if q_state.writable_queued {
                return;
            }
            q_state.writable_queued = true;
            drop(q_state);
            writable.push(queue);
            self.writable_pending.store(true, Ordering::Release);
        }
        self.engine_wake.notify();
    }

    fn close_all(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        {
            let mut inbound = self.inbound.lock();
            inbound.release_all();
            self.inbound_writable.notify_all();
        }
        self.engine_wake.close();
        if let Some(outbound) = self.outbound.get() {
            outbound.close_internal(true);
        }
    }
}

impl Drop for MemoryTunInner {
    fn drop(&mut self) {
        self.close_all();
    }
}

/// Weak handle to a [`MemoryTun`] avoiding `Arc` reference cycles in bidirectional links.
#[derive(Clone)]
pub struct WeakMemoryTun {
    inner: Weak<MemoryTunInner>,
}

impl WeakMemoryTun {
    pub fn upgrade(&self) -> Option<MemoryTun> {
        self.inner.upgrade().map(|inner| MemoryTun { inner })
    }
}

/// Pure-Rust in-memory TUN device (`tun_memory.go:MemoryTun`) implementing [`Tun`] and [`DarwinTUN`].
#[derive(Clone)]
pub struct MemoryTun {
    inner: Arc<MemoryTunInner>,
}

impl std::fmt::Debug for MemoryTun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryTun")
            .field("mtu", &self.mtu())
            .field("batch_size", &self.batch_size())
            .field("attached", &self.is_attached())
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl MemoryTun {
    /// Creates a new [`MemoryTun`] from `options` (`NewMemoryTun`).
    pub fn new(options: MemoryTunOptions) -> Self {
        let batch_size = if options.batch_size == 0 {
            MEMORY_TUN_DEFAULT_BATCH_SIZE
        } else {
            options.batch_size
        };
        let mtu = if options.mtu == 0 { 1500 } else { options.mtu };
        let outbound_handler: OutboundHandler = options
            .outbound
            .unwrap_or_else(|| Arc::new(|_packets: Vec<PacketBuf>| {}));

        let inner = Arc::new(MemoryTunInner {
            mtu: AtomicU32::new(mtu),
            headroom: options.headroom,
            rear_space: options.rear_space,
            batch_size,
            route: options.route,
            attached: AtomicBool::new(options.attached),
            closed: AtomicBool::new(false),
            inbound: Mutex::new(PacketRing::new(4 * batch_size)),
            inbound_writable: Condvar::new(),
            inbound_headroom: AtomicUsize::new(options.headroom),
            inbound_rear_space: AtomicUsize::new(options.rear_space),
            outbound: OnceLock::new(),
            writable: Mutex::new(Vec::new()),
            writable_pending: AtomicBool::new(false),
            engine_wake: Signal::new(),
        });

        let default_queue = OutboundQueue::spawn(
            Arc::downgrade(&inner),
            batch_size,
            options.headroom,
            options.rear_space,
            outbound_handler,
        );
        let _ = inner.outbound.set(default_queue);

        Self { inner }
    }

    /// Convenience constructor with the given `mtu` and default options.
    pub fn with_mtu(mtu: u32) -> Self {
        Self::new(MemoryTunOptions {
            mtu,
            ..MemoryTunOptions::default()
        })
    }

    /// Creates a weak reference to this [`MemoryTun`].
    pub fn downgrade(&self) -> WeakMemoryTun {
        WeakMemoryTun {
            inner: Arc::downgrade(&self.inner),
        }
    }

    /// Spawns an additional [`OutboundQueue`] bound to this `MemoryTun` (`MemoryTun.NewOutboundQueue`).
    pub fn new_outbound_queue(&self, handler: OutboundHandler) -> Arc<OutboundQueue> {
        OutboundQueue::spawn(
            Arc::downgrade(&self.inner),
            self.inner.batch_size,
            self.inner.headroom,
            self.inner.rear_space,
            handler,
        )
    }

    /// Default [`OutboundQueue`] for this `MemoryTun`.
    pub fn outbound(&self) -> &Arc<OutboundQueue> {
        self.inner
            .outbound
            .get()
            .expect("MemoryTun default OutboundQueue initialized")
    }

    #[inline]
    pub fn mtu(&self) -> u32 {
        self.inner.mtu.load(Ordering::Acquire)
    }

    #[inline]
    pub fn update_mtu(&self, mtu: u32) {
        self.inner.mtu.store(mtu, Ordering::Release);
    }

    #[inline]
    pub fn batch_size(&self) -> usize {
        self.inner.batch_size
    }

    #[inline]
    pub fn headroom(&self) -> usize {
        self.inner.headroom
    }

    #[inline]
    pub fn rear_space(&self) -> usize {
        self.inner.rear_space
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_attached(&self) -> bool {
        self.inner.attached.load(Ordering::Acquire)
    }

    /// Attaches or detaches a stack consumer. Detaching drains pending inbound packets and
    /// unblocks any writers waiting in [`Self::wait_write_packets`].
    pub fn set_attached(&self, attached: bool) {
        self.inner.attached.store(attached, Ordering::Release);
        if !attached {
            let mut inbound = self.inner.inbound.lock();
            inbound.release_all();
            self.inner.inbound_writable.notify_all();
        }
    }

    /// Allocates an outbound [`PacketBuf`] with configured front headroom and rear space.
    pub fn new_outbound_packet(&self, payload_len: usize) -> PacketBuf {
        PacketBuf::with_capacity(self.inner.headroom, payload_len, self.inner.rear_space)
    }

    /// Non-blocking inbound batch write (`MemoryTun.WritePackets`).
    ///
    /// Returns the number of packets accepted into the inbound ring.
    pub fn write_packets<P: AsRef<[u8]>>(&self, packets: &[P]) -> Result<usize> {
        self.write_packets_internal(packets, false)
    }

    /// Backpressured inbound batch write (`MemoryTun.WaitWritePackets`).
    ///
    /// Blocks whenever the inbound ring is full until consumer reads make space, `close()` is
    /// called, or the stack detaches.
    pub fn wait_write_packets<P: AsRef<[u8]>>(&self, packets: &[P]) -> Result<()> {
        let _ = self.write_packets_internal(packets, true)?;
        Ok(())
    }

    fn write_packets_internal<P: AsRef<[u8]>>(&self, packets: &[P], wait: bool) -> Result<usize> {
        let mut inbound = self.inner.inbound.lock();
        if self.is_closed() {
            return Err(TunError::Closed);
        }
        if !self.is_attached() {
            return Ok(0);
        }
        let mut headroom = self.inner.inbound_headroom.load(Ordering::Acquire);
        let mut rear_space = self.inner.inbound_rear_space.load(Ordering::Acquire);
        let mut accepted = 0usize;
        let mut notify = false;

        for pkt_ref in packets {
            let packet = pkt_ref.as_ref();
            if packet.is_empty() || packet.len() > MEMORY_TUN_MAX_PACKET_SIZE {
                continue;
            }
            while wait && inbound.is_full() {
                if notify {
                    notify = false;
                    self.inner.engine_wake.notify();
                }
                self.inner.inbound_writable.wait(&mut inbound);
                if self.is_closed() {
                    return Err(TunError::Closed);
                }
                if !self.is_attached() {
                    return Ok(accepted);
                }
                headroom = self.inner.inbound_headroom.load(Ordering::Acquire);
                rear_space = self.inner.inbound_rear_space.load(Ordering::Acquire);
            }
            if inbound.is_full() {
                continue;
            }
            if inbound.is_empty() {
                notify = true;
            }
            let buf = PacketBuf::from_slice_with_space(headroom, packet, rear_space);
            inbound.push(buf, None, 0);
            accepted += 1;
        }
        drop(inbound);
        if notify {
            self.inner.engine_wake.notify();
        }
        Ok(accepted)
    }

    /// Returns `true` if at least one inbound packet is queued (`goMemoryIO.inboundReady`).
    pub fn inbound_ready(&self) -> Result<bool> {
        if self.is_closed() {
            return Err(TunError::Closed);
        }
        Ok(!self.inner.inbound.lock().is_empty())
    }

    /// Current number of packets queued in the inbound ring.
    pub fn inbound_len(&self) -> usize {
        self.inner.inbound.lock().len()
    }

    /// Reads up to `max_packets` from the inbound ring, ensuring each returned [`PacketBuf`]
    /// has at least `front_headroom` and `rear_space`, and waking blocked writers
    /// (`goMemoryIO.readBurst`).
    pub fn read_inbound_batch(
        &self,
        max_packets: usize,
        front_headroom: usize,
        rear_space: usize,
    ) -> Result<Vec<PacketBuf>> {
        if self.is_closed() {
            return Err(TunError::Closed);
        }
        self.inner
            .inbound_headroom
            .store(front_headroom, Ordering::Release);
        self.inner
            .inbound_rear_space
            .store(rear_space, Ordering::Release);

        let mut inbound = self.inner.inbound.lock();
        if self.is_closed() {
            return Err(TunError::Closed);
        }
        let limit = max_packets.min(inbound.len());
        let mut out = Vec::with_capacity(limit);
        for _ in 0..limit {
            let Some(entry) = inbound.pop() else {
                break;
            };
            let mut buf = entry.packet;
            if buf.front_headroom() < front_headroom || buf.rear_space() < rear_space {
                buf = PacketBuf::from_slice_with_space(front_headroom, buf.as_slice(), rear_space);
            }
            out.push(buf);
        }
        let popped = out.len();
        for _ in 0..popped {
            self.inner.inbound_writable.notify_one();
        }
        Ok(out)
    }

    /// Blocks up to `timeout` (`None` = indefinite) waiting for inbound packets, writable
    /// queue notifications, [`Self::wake`], or [`Self::close`].
    ///
    /// Returns `Ok(true)` if inbound packets are ready, `Ok(false)` on timeout/spurious wakeup,
    /// or `Err(TunError::Closed)` if closed.
    pub fn wait_inbound(&self, timeout: Option<Duration>) -> Result<bool> {
        if self.inbound_ready()? {
            return Ok(true);
        }
        if matches!(timeout, Some(d) if d.is_zero()) {
            return self.inbound_ready();
        }
        if !self.inner.engine_wake.wait(timeout) {
            return Err(TunError::Closed);
        }
        self.inbound_ready()
    }

    /// Explicitly wakes any consumer blocked in [`Self::wait_inbound`] or async waker (`goMemoryIO.wake`).
    pub fn wake(&self) {
        self.inner.engine_wake.notify();
    }

    /// Registers an async [`Waker`] notified whenever inbound packets or writable queues arrive.
    pub fn register_waker(&self, waker: &Waker) {
        self.inner.engine_wake.register_waker(waker);
    }

    /// Routes and enqueues an outbound packet into either the custom `route` queue or the
    /// default [`OutboundQueue`].
    pub fn enqueue_outbound(
        &self,
        packet: PacketBuf,
        fragments: Option<&[Vec<u8>]>,
        class: OutboundClass,
        on_dequeue: Option<DequeueCallback>,
        segment_end: u64,
    ) -> Result<()> {
        if self.is_closed() || !self.is_attached() {
            return Err(TunError::Closed);
        }
        let queue = self
            .inner
            .route
            .as_ref()
            .and_then(|route_fn| route_fn(packet.as_slice()))
            .unwrap_or_else(|| Arc::clone(self.outbound()));
        queue.enqueue(packet, fragments, class, on_dequeue, segment_end)
    }

    /// Convenience helper sending raw L3 packet slices out through the outbound queue(s).
    pub fn send_outbound_packets<P: AsRef<[u8]>>(&self, packets: &[P]) -> Result<()> {
        if self.is_closed() {
            return Err(TunError::Closed);
        }
        for pkt_ref in packets {
            let slice = pkt_ref.as_ref();
            if slice.is_empty() {
                continue;
            }
            let buf =
                PacketBuf::from_slice_with_space(self.inner.headroom, slice, self.inner.rear_space);
            let queue = self
                .inner
                .route
                .as_ref()
                .and_then(|route_fn| route_fn(buf.as_slice()))
                .unwrap_or_else(|| Arc::clone(self.outbound()));
            queue.write_buffers(vec![buf]);
        }
        Ok(())
    }

    /// Takes all [`OutboundQueue`]s that have transitioned back to writable (`MemoryTun.takeWritable`).
    pub fn take_writable(&self) -> Vec<Arc<OutboundQueue>> {
        if !self.inner.writable_pending.swap(false, Ordering::AcqRel) {
            return Vec::new();
        }
        let mut writable = self.inner.writable.lock();
        let queues = std::mem::take(&mut *writable);
        for q in &queues {
            q.state.lock().writable_queued = false;
        }
        queues
    }
}

impl Read for MemoryTun {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MemoryTun::read is unsupported; use read_inbound_batch or DarwinTUN::batch_read",
        ))
    }
}

impl Write for MemoryTun {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_packets(&[buf]).map_err(io::Error::from)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Tun for MemoryTun {
    fn name(&self) -> Result<String> {
        Ok("memory".to_string())
    }

    fn start(&self) -> Result<()> {
        self.set_attached(true);
        Ok(())
    }

    fn close(&self) -> Result<()> {
        self.inner.close_all();
        Ok(())
    }

    fn update_route_options(&self, _tun_options: &Options) -> Result<()> {
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl DarwinTUN for MemoryTun {
    fn batch_read(&self, front_headroom: usize, rear_headroom: usize) -> Result<Vec<PacketBuf>> {
        loop {
            let batch =
                self.read_inbound_batch(self.inner.batch_size, front_headroom, rear_headroom)?;
            if !batch.is_empty() {
                return Ok(batch);
            }
            self.wait_inbound(None)?;
        }
    }

    fn batch_write(&self, buffers: &[PacketBuf]) -> Result<()> {
        if self.is_closed() {
            return Err(TunError::Closed);
        }
        if let Some(route_fn) = &self.inner.route {
            for buf in buffers {
                if buf.is_empty() {
                    continue;
                }
                let queue = route_fn(buf.as_slice()).unwrap_or_else(|| Arc::clone(self.outbound()));
                queue.write_buffers(vec![buf.clone()]);
            }
        } else {
            self.outbound().write_buffers(buffers.to_vec());
        }
        Ok(())
    }
}
