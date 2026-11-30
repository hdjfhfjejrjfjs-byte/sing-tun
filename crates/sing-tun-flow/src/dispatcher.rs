//! Stateful L3/L4 flow dispatcher, per-thread stage, reverse `PortReturn` path, and `FlowTracker` accounting
//! (`flow_dispatch.go` 1:1 port).

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use parking_lot::{Condvar, Mutex};
use sing_tun_core::{
    FlowAction, FlowCloseReason, FlowHandle, FlowTracker, FlowVerdict, Handler, Logger,
    NATFiltering, NATMapping, Port, Result, Return, TunError,
};
use sing_tun_proto::checksum;
use sing_tun_proto::header::{
    Ipv4, Tcp, TcpFlags, Udp, IPV4_FLAG_DONT_FRAGMENT, IPV4_MINIMUM_SIZE, IPV4_VERSION,
    IPV6_MINIMUM_MTU, IPV6_VERSION, TCP_CHECKSUM_OFFSET, TCP_PROTOCOL_NUMBER, UDP_PROTOCOL_NUMBER,
};

use crate::dns::hijack_dns_packet;
use crate::fragment::{parse_fragment, FragmentKey, FragmentTable};
use crate::icmp_error::{build_icmp_error_for_forward, IcmpError};
use crate::mtu::{
    fragment_ipv4_packet, gso_split, tcp_segment_size, GsoOptions, GsoType, SEGMENT_RETAIN_COUNT,
};
use crate::nat::{acquire_port_nat, release_port_nat, NatMappingKey, NatSelectorKey, PortNAT};
use crate::parser::{
    is_icmp_protocol, parse_embedded, parse_forward_packet, FlowKey, ForwardPacket,
};
use crate::reject::build_reject_parsed;
use crate::rewrite::{
    apply_rewrite_addresses, apply_rewrite_parsed, apply_rewrite_raw_parsed, clamp_tcp_mss_parsed,
    recompute_checksums_parsed, rewrite_embedded_inner_destination, rewrite_embedded_inner_source,
    RewriteRule,
};
use crate::udp_nat::UDPNatOptions;

/// Go-compatible `FlowAction` constants (`flow.go`).
#[allow(non_upper_case_globals)]
pub const ActionAccept: FlowAction = FlowAction::Accept;
#[allow(non_upper_case_globals)]
pub const ActionFlow: FlowAction = FlowAction::Flow;
#[allow(non_upper_case_globals)]
pub const ActionReject: FlowAction = FlowAction::Reject;
#[allow(non_upper_case_globals)]
pub const ActionDrop: FlowAction = FlowAction::Drop;
#[allow(non_upper_case_globals)]
pub const ActionBypass: FlowAction = FlowAction::Bypass;
#[allow(non_upper_case_globals)]
pub const ActionHijackDNS: FlowAction = FlowAction::HijackDNS;

/// TCP established idle timeout (`2h4m`, `flow_dispatch.go:tcpEstablishedTimeout`).
pub const TCP_ESTABLISHED_TIMEOUT: Duration = Duration::from_secs(2 * 3600 + 4 * 60);

/// TCP transitory (SYN/handshake) idle timeout (`4m`, `flow_dispatch.go:tcpTransitoryTimeout`).
pub const TCP_TRANSITORY_TIMEOUT: Duration = Duration::from_secs(4 * 60);

/// TCP dual-FIN closing timeout (`10s`, `flow_dispatch.go:tcpClosingTimeout`).
pub const TCP_CLOSING_TIMEOUT: Duration = Duration::from_secs(10);

/// Default UDP flow idle timeout (`5m`, `flow_dispatch.go:defaultUDPTimeout`).
pub const DEFAULT_UDP_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// Default ICMP Echo flow idle timeout (`1m`, `flow_dispatch.go:defaultICMPTimeout`).
pub const DEFAULT_ICMP_TIMEOUT: Duration = Duration::from_secs(60);

/// Closed flow tombstone retention timeout (`4m`, `flow_dispatch.go:flowTombstoneTimeout`).
pub const FLOW_TOMBSTONE_TIMEOUT: Duration = Duration::from_secs(4 * 60);

/// Total flow table target capacity (`16384`, `flow_dispatch.go:flowTableCapacity`).
pub const FLOW_TABLE_CAPACITY: usize = 16384;

/// Minimum per-stage flow table capacity (`1024`, `flow_dispatch.go:flowStageCapacity`).
pub const FLOW_STAGE_CAPACITY: usize = 1024;

/// Periodic flow table sweep interval (`30s`, `flow_dispatch.go:flowSweepInterval`).
pub const FLOW_SWEEP_INTERVAL: Duration = Duration::from_secs(30);

/// Maximum entries visited per sweep/eviction pass (`2048`, `flow_dispatch.go:flowSweepLimit`).
pub const FLOW_SWEEP_LIMIT: usize = FLOW_TABLE_CAPACITY
    / ((FLOW_TOMBSTONE_TIMEOUT.as_secs() / FLOW_SWEEP_INTERVAL.as_secs()) as usize);

/// Total packets held across all flows awaiting async `judge_flow` (`512`, `flow_dispatch.go:flowHoldCapacity`).
pub const FLOW_HOLD_CAPACITY: usize = 512;

/// Maximum packets held per flow awaiting async `judge_flow` (`16`, `flow_dispatch.go:flowHoldPerFlow`).
pub const FLOW_HOLD_PER_FLOW: usize = 16;

const EXHAUSTED_LOG_INTERVAL: Duration = Duration::from_secs(5);

static NEXT_DISPATCHER_ID: AtomicUsize = AtomicUsize::new(1);
static NEXT_RETURN_ID: AtomicUsize = AtomicUsize::new(1);
static NEXT_JUDGEMENT_ID: AtomicU64 = AtomicU64::new(1);

/// Writeback sink for packets returning to the local TUN interface (`flow_dispatch.go:ForwardWriteback`).
pub trait ForwardWriteback: Send + Sync {
    fn return_headroom(&self) -> usize;
    fn write_return_packets(&self, packets: &[Vec<u8>]) -> Result<()>;
}

/// Offload metadata associated with a frame entering [`ForwardStage`] (`flow_dispatch.go:ForwardFrameMeta`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ForwardFrameMeta {
    pub needs_checksum: bool,
    pub checksum_start: u16,
    pub checksum_offset: u16,
    pub gso_type: u8,
    pub gso_size: u16,
}

impl ForwardFrameMeta {
    /// Finalizes a partial (pseudo-header) transport checksum in `raw` (`flow_dispatch.go:completeChecksum`).
    pub fn complete_checksum(&mut self, raw: &mut [u8]) {
        if !self.needs_checksum {
            return;
        }
        self.needs_checksum = false;
        let csum_start = usize::from(self.checksum_start);
        let checksum_at = csum_start.saturating_add(usize::from(self.checksum_offset));
        if csum_start >= raw.len() || checksum_at.saturating_add(2) > raw.len() {
            return;
        }
        let initial = u16::from_be_bytes([raw[checksum_at], raw[checksum_at + 1]]);
        raw[checksum_at] = 0;
        raw[checksum_at + 1] = 0;
        let mut transport_csum = !checksum::checksum(&raw[csum_start..], initial);
        if transport_csum == 0 {
            transport_csum = 0xffff;
        }
        raw[checksum_at..checksum_at + 2].copy_from_slice(&transport_csum.to_be_bytes());
    }
}

/// Active NAT-forwarded flow entry (`flow_dispatch.go:forwardFlow`).
pub(crate) struct ForwardFlow {
    pub nat: Weak<PortNAT>,
    pub mapping_key: Option<NatMappingKey>,
    pub selector_key: NatSelectorKey,
    pub reverse_key: FlowKey,
    pub forward_rule: RewriteRule,
    pub reverse_rule: RewriteRule,
    pub owner_writeback: Arc<dyn ForwardWriteback>,
    pub dispatcher_id: usize,
    pub effective_mtu: u32,
    pub protocol: u8,
    pub udp_timeout: Duration,
    pub tracker: Option<Arc<dyn FlowTracker>>,

    pub client_address: IpAddr,
    pub client_selector: u16,
    pub client_destination_address: IpAddr,
    pub client_destination_port: u16,
    pub server_address: IpAddr,
    pub dnat_address: bool,
    pub dnat_port: bool,

    pub fin_forward: AtomicBool,
    pub established: AtomicBool,
    pub fin_reverse: AtomicBool,
    pub reported: AtomicBool,
    pub closed: AtomicBool,
    pub aborted: AtomicBool,
    pub last_reverse: AtomicI64,
}

impl ForwardFlow {
    fn report(&self, reason: FlowCloseReason) {
        if self
            .reported
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        if let Some(tracker) = &self.tracker {
            tracker.close_flow(reason);
        }
    }

    fn close(&self, reason: FlowCloseReason) {
        if self
            .closed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        self.report(reason);
    }

    fn close_flow_handle(&self) {
        self.aborted.store(true, Ordering::Release);
        self.close(FlowCloseReason::Reset);
    }

    pub(crate) fn observe_reverse(&self, packet: &ForwardPacket, now_ns: i64) {
        self.last_reverse.store(now_ns, Ordering::Release);
        if packet.protocol != TCP_PROTOCOL_NUMBER {
            return;
        }
        if self
            .established
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            if let Some(tracker) = &self.tracker {
                tracker.flow_established();
            }
        }
        if packet.tcp_flags.contains(TcpFlags::RST) {
            self.close(FlowCloseReason::Reset);
            return;
        }
        if packet.tcp_flags.contains(TcpFlags::FIN) {
            self.fin_reverse.store(true, Ordering::Release);
        } else if self.fin_reverse.load(Ordering::Acquire)
            && self.fin_forward.load(Ordering::Acquire)
        {
            self.report(FlowCloseReason::Finished);
        }
    }
}

struct WeakFlowHandle(Weak<ForwardFlow>);

impl FlowHandle for WeakFlowHandle {
    fn close_flow(&self) {
        if let Some(flow) = self.0.upgrade() {
            flow.close_flow_handle();
        }
    }
}

struct FlowEntry {
    action: FlowAction,
    deadline_ns: i64,
    idle: Duration,
    flow: Option<Arc<ForwardFlow>>,
    verdict: FlowVerdict,
}

#[derive(Clone)]
struct HeldPacket {
    packet: Vec<u8>,
    transport_len: usize,
    meta: ForwardFrameMeta,
}

struct FlowJudgement {
    id: u64,
    key: FlowKey,
    packets: Vec<HeldPacket>,
    verdict: FlowVerdict,
}

struct JudgeQueueState {
    tasks: VecDeque<Box<dyn FnOnce() + Send>>,
    shutdown: bool,
}

pub(crate) struct JudgePool {
    state: Mutex<JudgeQueueState>,
    cv: Condvar,
    workers: Mutex<Vec<JoinHandle<()>>>,
    started: OnceLock<()>,
}

impl JudgePool {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(JudgeQueueState {
                tasks: VecDeque::new(),
                shutdown: false,
            }),
            cv: Condvar::new(),
            workers: Mutex::new(Vec::new()),
            started: OnceLock::new(),
        })
    }

    fn ensure_started(self: &Arc<Self>) {
        self.started.get_or_init(|| {
            let worker_count = thread::available_parallelism()
                .map(|n| n.get().clamp(2, 4))
                .unwrap_or(2);
            let mut handles = self.workers.lock();
            for idx in 0..worker_count {
                let pool = Arc::clone(self);
                if let Ok(handle) = thread::Builder::new()
                    .name(format!("sing-tun-judge-{idx}"))
                    .spawn(move || pool.worker_loop())
                {
                    handles.push(handle);
                }
            }
        });
    }

    fn submit(self: &Arc<Self>, task: impl FnOnce() + Send + 'static) {
        self.ensure_started();
        let mut guard = self.state.lock();
        if guard.shutdown {
            return;
        }
        guard.tasks.push_back(Box::new(task));
        self.cv.notify_one();
    }

    fn shutdown(&self) {
        {
            let mut guard = self.state.lock();
            guard.shutdown = true;
            guard.tasks.clear();
            self.cv.notify_all();
        }
        let handles = std::mem::take(&mut *self.workers.lock());
        let current = thread::current().id();
        for handle in handles {
            if handle.thread().id() != current {
                let _ = handle.join();
            }
        }
    }

    fn worker_loop(&self) {
        loop {
            let task = {
                let mut guard = self.state.lock();
                while guard.tasks.is_empty() && !guard.shutdown {
                    self.cv.wait(&mut guard);
                }
                if guard.shutdown && guard.tasks.is_empty() {
                    return;
                }
                guard.tasks.pop_front()
            };
            if let Some(job) = task {
                job();
            }
        }
    }
}

pub(crate) struct DispatcherInner {
    pub id: usize,
    pub epoch: Instant,
    pub handler: Arc<dyn Handler>,
    pub writeback: Arc<dyn ForwardWriteback>,
    pub logger: Arc<dyn Logger>,
    pub mtu: u32,
    pub udp_timeout: Duration,
    pub udp_mapping: NATMapping,
    pub udp_filtering: NATFiltering,
    pub icmp_timeout: Duration,

    pub closed: AtomicBool,
    pub ports: Mutex<HashMap<usize, Arc<PortReturn>>>,
    pub returns_access: Mutex<()>,
    pub returns: ArcSwap<Vec<Arc<PortReturn>>>,
    pub stages: Mutex<Vec<Weak<StageInner>>>,
    pub stage_count: AtomicUsize,
    pub reset_generation: AtomicU32,
    pub identification: AtomicU32,
    pub judge_pool: Arc<JudgePool>,
}

impl DispatcherInner {
    #[inline]
    pub fn now_ns(&self) -> i64 {
        self.epoch.elapsed().as_nanos().min(i64::MAX as u128) as i64
    }

    pub fn idle_timeout(&self, protocol: u8, established: bool) -> Duration {
        match protocol {
            TCP_PROTOCOL_NUMBER => {
                if established {
                    TCP_ESTABLISHED_TIMEOUT
                } else {
                    TCP_TRANSITORY_TIMEOUT
                }
            }
            UDP_PROTOCOL_NUMBER => self.udp_timeout,
            _ => self.icmp_timeout,
        }
    }

    pub fn flow_idle(&self, flow: &ForwardFlow) -> Duration {
        if flow.protocol == TCP_PROTOCOL_NUMBER
            && flow.fin_forward.load(Ordering::Acquire)
            && flow.fin_reverse.load(Ordering::Acquire)
        {
            return TCP_CLOSING_TIMEOUT;
        }
        if !flow.udp_timeout.is_zero() {
            return flow.udp_timeout;
        }
        let established = flow.established.load(Ordering::Acquire)
            && !flow.fin_forward.load(Ordering::Acquire)
            && !flow.fin_reverse.load(Ordering::Acquire);
        self.idle_timeout(flow.protocol, established)
    }

    fn nat_for(self: &Arc<Self>, port: &Arc<dyn Port>) -> Option<Arc<PortNAT>> {
        let mut ports = self.ports.lock();
        let pid = port.port_id();
        if let Some(existing) = ports.get(&pid) {
            return Some(Arc::clone(&existing.nat));
        }

        let nat = acquire_port_nat(Arc::clone(port));
        let return_path = Arc::new(PortReturn {
            return_id: NEXT_RETURN_ID.fetch_add(1, Ordering::Relaxed),
            dispatcher: Arc::downgrade(self),
            nat: Arc::clone(&nat),
            fragments: FragmentTable::new(),
        });
        let as_return: Arc<dyn Return> = return_path.clone();
        if let Err(err) = port.attach_return(as_return) {
            release_port_nat(&nat);
            self.logger.trace(&format!("attach return path: {err}"));
            return None;
        }
        ports.insert(pid, return_path);
        Some(nat)
    }

    fn close_inner(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.judge_pool.shutdown();

        let stage_weaks = std::mem::take(&mut *self.stages.lock());
        for weak in stage_weaks {
            if let Some(stage) = weak.upgrade() {
                stage.clear_all(FlowCloseReason::Reset);
            }
        }

        self.returns.store(Arc::new(Vec::new()));
        let return_paths: Vec<Arc<PortReturn>> =
            self.ports.lock().drain().map(|(_, v)| v).collect();
        for return_path in return_paths {
            let _ = return_path.nat.port().detach_return(return_path.return_id);
            release_port_nat(&return_path.nat);
        }
    }
}

impl Drop for DispatcherInner {
    fn drop(&mut self) {
        self.close_inner();
    }
}

/// Multi-stage L3/L4 packet flow dispatcher (`flow_dispatch.go:ForwardDispatcher`).
#[derive(Clone)]
pub struct ForwardDispatcher {
    inner: Arc<DispatcherInner>,
}

impl ForwardDispatcher {
    /// Creates a new [`ForwardDispatcher`] (`flow_dispatch.go:NewForwardDispatcher`).
    pub fn new(
        handler: Arc<dyn Handler>,
        writeback: Arc<dyn ForwardWriteback>,
        logger: Arc<dyn Logger>,
        mtu: u32,
        udp_options: UDPNatOptions,
        icmp_timeout: Duration,
    ) -> Self {
        let udp_timeout = if udp_options.timeout.is_zero() {
            DEFAULT_UDP_TIMEOUT
        } else {
            udp_options.timeout
        };
        let icmp_timeout = if icmp_timeout.is_zero() {
            DEFAULT_ICMP_TIMEOUT
        } else {
            icmp_timeout
        };

        Self {
            inner: Arc::new(DispatcherInner {
                id: NEXT_DISPATCHER_ID.fetch_add(1, Ordering::Relaxed),
                epoch: Instant::now(),
                handler,
                writeback,
                logger,
                mtu,
                udp_timeout,
                udp_mapping: udp_options.mapping,
                udp_filtering: udp_options.filtering,
                icmp_timeout,
                closed: AtomicBool::new(false),
                ports: Mutex::new(HashMap::new()),
                returns_access: Mutex::new(()),
                returns: ArcSwap::from_pointee(Vec::new()),
                stages: Mutex::new(Vec::new()),
                stage_count: AtomicUsize::new(0),
                reset_generation: AtomicU32::new(0),
                identification: AtomicU32::new(0),
                judge_pool: JudgePool::new(),
            }),
        }
    }

    /// Creates and registers a new [`ForwardStage`] (`flow_dispatch.go:NewStage`).
    pub fn new_stage(
        &self,
        writeback: Option<Arc<dyn ForwardWriteback>>,
        resume: Arc<dyn Fn() + Send + Sync>,
    ) -> ForwardStage {
        let wb = writeback.unwrap_or_else(|| Arc::clone(&self.inner.writeback));
        let reset_seen = self.inner.reset_generation.load(Ordering::Acquire);
        let stage_inner = Arc::new(StageInner {
            dispatcher: Arc::clone(&self.inner),
            writeback: wb,
            resume,
            state: Mutex::new(StageState {
                table: HashMap::new(),
                judging: HashMap::new(),
                judged: Vec::new(),
                held: 0,
                last_sweep_ns: 0,
                reset_seen,
                exhausted_log_at_ns: 0,
            }),
            buffers: Mutex::new(StageBuffers::default()),
        });

        let mut stages = self.inner.stages.lock();
        stages.retain(|w| w.strong_count() > 0);
        stages.push(Arc::downgrade(&stage_inner));
        self.inner
            .stage_count
            .store(stages.len(), Ordering::Release);
        drop(stages);

        ForwardStage { inner: stage_inner }
    }

    /// Queries cached `ActionAccept` verdict across active stages (`flow_dispatch.go:acceptedVerdict`).
    pub fn accepted_verdict(
        &self,
        protocol: u8,
        source: SocketAddr,
        destination: SocketAddr,
    ) -> Option<FlowVerdict> {
        if self.inner.closed.load(Ordering::Acquire) {
            return None;
        }
        let key = FlowKey::new(protocol, source, destination);
        let now = self.inner.now_ns();
        let stage_weaks = self.inner.stages.lock().clone();
        for weak in stage_weaks {
            if let Some(stage) = weak.upgrade() {
                let mut state = stage.state.lock();
                if let Some(entry) = state.table.get_mut(&key) {
                    if entry.action == FlowAction::Accept && !entry_expired(entry, now) {
                        return Some(entry.verdict.clone());
                    }
                }
            }
        }
        None
    }

    /// Attaches an inbound `PortReturn` path when this stack acts as a `RoutedPort`
    /// (`flow_dispatch.go:attachReturn`).
    pub fn attach_return(&self, return_path: Arc<dyn Return>) -> Result<()> {
        let id = return_path.return_id();
        let port_return = self
            .inner
            .ports
            .lock()
            .values()
            .find(|pr| pr.return_id == id)
            .cloned();

        // Also allow external `PortReturn` created by another `ForwardDispatcher`!
        let _guard = self.inner.returns_access.lock();
        let current = self.inner.returns.load_full();
        if current.iter().any(|r| r.return_id == id) {
            return Ok(());
        }
        if let Some(pr) = port_return {
            let mut updated = (*current).clone();
            updated.push(pr);
            self.inner.returns.store(Arc::new(updated));
            return Ok(());
        }
        // Check global port return registry for cross-dispatcher RoutedPort attachment
        if let Some(pr) = lookup_port_return_by_id(id) {
            let mut updated = (*current).clone();
            updated.push(pr);
            self.inner.returns.store(Arc::new(updated));
            return Ok(());
        }
        Err(TunError::other("unsupported return path"))
    }

    /// Detaches a `Return` path by `return_id` (`flow_dispatch.go:detachReturn`).
    pub fn detach_return(&self, return_id: usize) {
        let _guard = self.inner.returns_access.lock();
        let current = self.inner.returns.load_full();
        if !current.iter().any(|r| r.return_id == return_id) {
            return;
        }
        let updated: Vec<Arc<PortReturn>> = current
            .iter()
            .filter(|r| r.return_id != return_id)
            .cloned()
            .collect();
        self.inner.returns.store(Arc::new(updated));
    }

    /// Bumps the network reset generation so all stages clear active flows on their next `flush()`
    /// (`flow_dispatch.go:ResetNetwork`).
    pub fn reset_network(&self) {
        self.inner.reset_generation.fetch_add(1, Ordering::AcqRel);
    }

    /// Closes the dispatcher, tearing down all active flows and detaching all upstream ports
    /// (`flow_dispatch.go:Close`).
    pub fn close(&self) {
        self.inner.close_inner();
    }
}

fn port_return_registry() -> &'static Mutex<HashMap<usize, Weak<PortReturn>>> {
    static REG: OnceLock<Mutex<HashMap<usize, Weak<PortReturn>>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(HashMap::new()))
}

fn register_port_return(pr: &Arc<PortReturn>) {
    let mut reg = port_return_registry().lock();
    reg.retain(|_, w| w.strong_count() > 0);
    reg.insert(pr.return_id, Arc::downgrade(pr));
}

fn lookup_port_return_by_id(id: usize) -> Option<Arc<PortReturn>> {
    port_return_registry()
        .lock()
        .get(&id)
        .and_then(Weak::upgrade)
}

struct StagedPort {
    nat: Arc<PortNAT>,
    packets: Vec<Vec<u8>>,
}

struct ReturnBatch {
    writeback: Arc<dyn ForwardWriteback>,
    packets: Vec<Vec<u8>>,
}

#[derive(Default)]
struct StageBuffers {
    ports: Vec<StagedPort>,
    returns: Vec<ReturnBatch>,
    writeback_batch: Vec<Vec<u8>>,
    segment_buffers: Vec<Vec<u8>>,
    segment_sizes: Vec<usize>,
    segment_used: usize,
}

impl StageBuffers {
    fn reserve_segments(&mut self, count: usize, size: usize) -> (&mut [Vec<u8>], &mut [usize]) {
        let start = self.segment_used;
        let end = start + count;
        while self.segment_buffers.len() < end {
            self.segment_buffers.push(vec![0u8; size]);
            self.segment_sizes.push(0);
        }
        for i in start..end {
            if self.segment_buffers[i].len() != size {
                self.segment_buffers[i].resize(size, 0);
            }
            self.segment_sizes[i] = 0;
        }
        self.segment_used = end;
        (
            &mut self.segment_buffers[start..end],
            &mut self.segment_sizes[start..end],
        )
    }

    fn take_reserved_segments(&self, start: usize, count: usize, headroom: usize) -> Vec<Vec<u8>> {
        let mut out = Vec::with_capacity(count);
        for i in start..start + count {
            let total = headroom + self.segment_sizes[i];
            out.push(self.segment_buffers[i][..total].to_vec());
        }
        out
    }

    fn stage_port(&mut self, nat: &Arc<PortNAT>, packet: Vec<u8>) {
        for entry in &mut self.ports {
            if Arc::ptr_eq(&entry.nat, nat) {
                entry.packets.push(packet);
                return;
            }
        }
        self.ports.push(StagedPort {
            nat: Arc::clone(nat),
            packets: vec![packet],
        });
    }

    fn stage_return(&mut self, writeback: &Arc<dyn ForwardWriteback>, packet: Vec<u8>) {
        for entry in &mut self.returns {
            if std::ptr::addr_eq(Arc::as_ptr(&entry.writeback), Arc::as_ptr(writeback)) {
                entry.packets.push(packet);
                return;
            }
        }
        self.returns.push(ReturnBatch {
            writeback: Arc::clone(writeback),
            packets: vec![packet],
        });
    }
}

struct StageState {
    table: HashMap<FlowKey, FlowEntry>,
    judging: HashMap<FlowKey, FlowJudgement>,
    judged: Vec<FlowJudgement>,
    held: usize,
    last_sweep_ns: i64,
    reset_seen: u32,
    exhausted_log_at_ns: i64,
}

pub(crate) struct StageInner {
    dispatcher: Arc<DispatcherInner>,
    writeback: Arc<dyn ForwardWriteback>,
    resume: Arc<dyn Fn() + Send + Sync>,
    state: Mutex<StageState>,
    buffers: Mutex<StageBuffers>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CreateFlowResult {
    Unsupported,
    Exhausted,
}

impl StageInner {
    fn clear_all(&self, reason: FlowCloseReason) {
        let mut state = self.state.lock();
        let drained: Vec<(FlowKey, FlowEntry)> = state.table.drain().collect();
        state.judging.clear();
        state.judged.clear();
        state.held = 0;
        drop(state);

        for (_, entry) in drained {
            finalize_removed_entry(entry, reason);
        }
    }

    fn dispatch_inner(
        self: &Arc<Self>,
        packet: &mut [u8],
        parsed: &mut ForwardPacket,
        meta: Option<ForwardFrameMeta>,
    ) -> bool {
        if parsed.fragment || !parsed.has_flow {
            return false;
        }
        let key = parsed.flow_key();
        let now = self.dispatcher.now_ns();
        let mut state = self.state.lock();

        if let Some(expired) = state.table.get_mut(&key).map(|e| entry_expired(e, now)) {
            if expired {
                if let Some(removed) = state.table.remove(&key) {
                    finalize_removed_entry(removed, FlowCloseReason::Timeout);
                }
            } else {
                let (handled, remove) = {
                    let entry = state.table.get_mut(&key).expect("checked present");
                    self.handle_hit(entry, parsed, packet, now, meta)
                };
                if remove {
                    if let Some(removed) = state.table.remove(&key) {
                        finalize_removed_entry(removed, FlowCloseReason::Reset);
                    }
                }
                return handled;
            }
        }

        if state.judging.contains_key(&key) {
            let can_hold = state.held < FLOW_HOLD_CAPACITY
                && state
                    .judging
                    .get(&key)
                    .is_some_and(|j| j.packets.len() < FLOW_HOLD_PER_FLOW);
            if can_hold {
                if let Some(judgement) = state.judging.get_mut(&key) {
                    judgement.packets.push(HeldPacket {
                        packet: packet.to_vec(),
                        transport_len: parsed.transport_len,
                        meta: meta.unwrap_or_default(),
                    });
                    state.held += 1;
                }
            }
            return true;
        }

        if parsed.protocol == TCP_PROTOCOL_NUMBER
            && (!parsed.tcp_flags.contains(TcpFlags::SYN)
                || parsed.tcp_flags.contains(TcpFlags::ACK))
        {
            return false;
        }

        if state.held >= FLOW_HOLD_CAPACITY {
            return true;
        }

        let judgement_id = NEXT_JUDGEMENT_ID.fetch_add(1, Ordering::Relaxed);
        let judgement = FlowJudgement {
            id: judgement_id,
            key,
            packets: vec![HeldPacket {
                packet: packet.to_vec(),
                transport_len: parsed.transport_len,
                meta: meta.unwrap_or_default(),
            }],
            verdict: FlowVerdict::default(),
        };
        state.held += 1;
        state.judging.insert(key, judgement);
        drop(state);

        let first_packet = if parsed.protocol == UDP_PROTOCOL_NUMBER {
            let transport = parsed.transport(packet);
            if transport.len() >= 8 {
                Udp::new(transport).payload().to_vec()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        let stage = Arc::clone(self);
        self.dispatcher.judge_pool.submit(move || {
            stage.run_judge(key, judgement_id, first_packet);
        });
        true
    }

    fn run_judge(&self, key: FlowKey, judgement_id: u64, first_packet: Vec<u8>) {
        let mut verdict = self.dispatcher.handler.judge_flow(
            key.protocol,
            key.source,
            key.destination,
            &first_packet,
        );
        if verdict.action == FlowAction::Bypass && verdict.port.is_some() {
            verdict.action = FlowAction::Flow;
        }

        {
            let mut state = self.state.lock();
            let matches = state
                .judging
                .get(&key)
                .is_some_and(|j| j.id == judgement_id);
            if !matches {
                return;
            }
            if let Some(j) = state.judging.get_mut(&key) {
                j.verdict = verdict.clone();
                let ready = FlowJudgement {
                    id: j.id,
                    key: j.key,
                    packets: j.packets.clone(),
                    verdict,
                };
                state.judged.push(ready);
            }
        }
        (self.resume)();
    }

    fn handle_hit(
        &self,
        entry: &mut FlowEntry,
        packet: &mut ForwardPacket,
        raw: &mut [u8],
        now_ns: i64,
        meta: Option<ForwardFrameMeta>,
    ) -> (bool, bool) {
        match entry.action {
            FlowAction::Flow => {
                let Some(flow) = entry.flow.clone() else {
                    return (false, true);
                };
                if flow.closed.load(Ordering::Acquire) {
                    tombstone_entry(entry, now_ns);
                    return (true, false);
                }
                let mut flow_finished = false;
                if packet.protocol == TCP_PROTOCOL_NUMBER {
                    if packet.tcp_flags.contains(TcpFlags::RST) {
                        self.forward_to_port(&flow, packet, raw, meta);
                        flow.close(FlowCloseReason::Reset);
                        tombstone_entry(entry, now_ns);
                        return (true, false);
                    }
                    if packet.tcp_flags.contains(TcpFlags::FIN) {
                        flow.fin_forward.store(true, Ordering::Release);
                    } else if flow.fin_forward.load(Ordering::Acquire)
                        && flow.fin_reverse.load(Ordering::Acquire)
                    {
                        flow_finished = true;
                    }
                }
                entry.idle = self.dispatcher.flow_idle(&flow);
                entry.deadline_ns = now_ns.saturating_add(entry.idle.as_nanos() as i64);
                self.forward_to_port(&flow, packet, raw, meta);
                if flow_finished {
                    flow.report(FlowCloseReason::Finished);
                }
                (true, false)
            }
            FlowAction::Accept => {
                if packet.protocol == TCP_PROTOCOL_NUMBER {
                    if !packet.tcp_flags.contains(TcpFlags::SYN) {
                        return (false, true);
                    }
                } else if packet.protocol == UDP_PROTOCOL_NUMBER {
                    packet.verdict = entry.verdict.clone();
                }
                entry.deadline_ns = now_ns.saturating_add(entry.idle.as_nanos() as i64);
                (false, false)
            }
            FlowAction::Reject => {
                entry.deadline_ns = now_ns.saturating_add(entry.idle.as_nanos() as i64);
                self.stage_reject(packet, raw, meta);
                (true, false)
            }
            _ => {
                entry.deadline_ns = now_ns.saturating_add(entry.idle.as_nanos() as i64);
                (true, false)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn install(
        &self,
        state: &mut StageState,
        key: FlowKey,
        packet: &mut ForwardPacket,
        raw: &mut [u8],
        meta: ForwardFrameMeta,
        verdict: &FlowVerdict,
        now_ns: i64,
    ) -> bool {
        if let Some(expired) = state.table.get_mut(&key).map(|e| entry_expired(e, now_ns)) {
            if expired {
                if let Some(removed) = state.table.remove(&key) {
                    finalize_removed_entry(removed, FlowCloseReason::Timeout);
                }
            } else {
                let (handled, remove) = {
                    let entry = state.table.get_mut(&key).expect("checked present");
                    self.handle_hit(entry, packet, raw, now_ns, Some(meta))
                };
                if remove {
                    if let Some(removed) = state.table.remove(&key) {
                        finalize_removed_entry(removed, FlowCloseReason::Reset);
                    }
                }
                return handled;
            }
        }

        match verdict.action {
            FlowAction::Flow => {
                if verdict.port.is_some() {
                    match self.create_flow(packet, verdict) {
                        Ok(flow) => {
                            let idle = self.dispatcher.flow_idle(&flow);
                            let entry = FlowEntry {
                                action: FlowAction::Flow,
                                deadline_ns: now_ns.saturating_add(idle.as_nanos() as i64),
                                idle,
                                flow: Some(Arc::clone(&flow)),
                                verdict: FlowVerdict::default(),
                            };
                            self.insert_entry(state, key, entry, now_ns);
                            self.forward_to_port(&flow, packet, raw, Some(meta));
                            return true;
                        }
                        Err(CreateFlowResult::Exhausted) => {
                            if now_ns.saturating_sub(state.exhausted_log_at_ns)
                                >= EXHAUSTED_LOG_INTERVAL.as_nanos() as i64
                            {
                                state.exhausted_log_at_ns = now_ns;
                                self.dispatcher.logger.warn(&format!(
                                    "port selector range exhausted, rejecting flow to {}",
                                    packet.destination
                                ));
                            }
                            self.install_simple(
                                state,
                                key,
                                FlowAction::Reject,
                                packet.protocol,
                                now_ns,
                                FlowVerdict::default(),
                            );
                            self.stage_reject(packet, raw, Some(meta));
                            return true;
                        }
                        Err(CreateFlowResult::Unsupported) => {}
                    }
                }
                self.install_accept(state, key, packet, verdict.clone(), now_ns);
                false
            }
            FlowAction::Reject => {
                self.install_simple(
                    state,
                    key,
                    FlowAction::Reject,
                    packet.protocol,
                    now_ns,
                    FlowVerdict::default(),
                );
                self.stage_reject(packet, raw, Some(meta));
                true
            }
            FlowAction::Drop => {
                self.install_simple(
                    state,
                    key,
                    FlowAction::Drop,
                    packet.protocol,
                    now_ns,
                    FlowVerdict::default(),
                );
                true
            }
            FlowAction::HijackDNS => {
                if packet.protocol == UDP_PROTOCOL_NUMBER {
                    hijack_dns_packet(
                        self.dispatcher.handler.as_ref(),
                        Arc::clone(&self.dispatcher.writeback),
                        Arc::new(AtomicU32::new(
                            self.dispatcher
                                .identification
                                .fetch_add(1, Ordering::Relaxed),
                        )),
                        raw,
                        packet,
                    );
                    return true;
                }
                self.install_accept(state, key, packet, verdict.clone(), now_ns);
                false
            }
            _ => {
                self.install_accept(state, key, packet, verdict.clone(), now_ns);
                false
            }
        }
    }

    fn install_simple(
        &self,
        state: &mut StageState,
        key: FlowKey,
        action: FlowAction,
        protocol: u8,
        now_ns: i64,
        verdict: FlowVerdict,
    ) {
        let idle = self.dispatcher.idle_timeout(protocol, false);
        let entry = FlowEntry {
            action,
            deadline_ns: now_ns.saturating_add(idle.as_nanos() as i64),
            idle,
            flow: None,
            verdict,
        };
        self.insert_entry(state, key, entry, now_ns);
    }

    fn install_accept(
        &self,
        state: &mut StageState,
        key: FlowKey,
        packet: &mut ForwardPacket,
        verdict: FlowVerdict,
        now_ns: i64,
    ) {
        if packet.protocol == UDP_PROTOCOL_NUMBER {
            packet.verdict = verdict.clone();
        }
        self.install_simple(
            state,
            key,
            FlowAction::Accept,
            packet.protocol,
            now_ns,
            verdict,
        );
    }

    fn insert_entry(&self, state: &mut StageState, key: FlowKey, entry: FlowEntry, now_ns: i64) {
        let stage_count = self.dispatcher.stage_count.load(Ordering::Acquire).max(1);
        let cap = (FLOW_TABLE_CAPACITY / stage_count).max(FLOW_STAGE_CAPACITY);
        if state.table.len() >= cap {
            evict_entries(state, now_ns);
        }
        state.table.insert(key, entry);
    }

    fn create_flow(
        &self,
        packet: &ForwardPacket,
        verdict: &FlowVerdict,
    ) -> std::result::Result<Arc<ForwardFlow>, CreateFlowResult> {
        let port = verdict.port.as_ref().ok_or(CreateFlowResult::Unsupported)?;
        let (inet4_addr, inet6_addr) = port.port_addresses();
        let port_address = if packet.ip_version == IPV6_VERSION {
            inet6_addr.map(IpAddr::V6)
        } else {
            inet4_addr.map(IpAddr::V4)
        }
        .ok_or(CreateFlowResult::Unsupported)?;

        let mut effective_mtu = port.port_mtu();
        if self.dispatcher.mtu != 0 && (effective_mtu == 0 || self.dispatcher.mtu < effective_mtu) {
            effective_mtu = self.dispatcher.mtu;
        }
        if packet.ip_version == IPV6_VERSION
            && effective_mtu != 0
            && (effective_mtu as usize) < IPV6_MINIMUM_MTU
        {
            return Err(CreateFlowResult::Unsupported);
        }

        let is_icmp = is_icmp_protocol(packet.protocol);
        let client_dest_addr = packet.destination.ip();
        let client_dest_port = packet.destination.port();
        let mut server_addr = client_dest_addr;
        let mut server_port = client_dest_port;

        if let Some(dest_override) = verdict.destination {
            let override_ip = dest_override.ip();
            if !override_ip.is_unspecified() {
                if override_ip.is_ipv4() != client_dest_addr.is_ipv4() {
                    return Err(CreateFlowResult::Unsupported);
                }
                server_addr = override_ip;
            }
            if dest_override.port() != 0 && !is_icmp {
                server_port = dest_override.port();
            }
        }

        let nat = self
            .dispatcher
            .nat_for(port)
            .ok_or(CreateFlowResult::Unsupported)?;
        if let Some(pr) = self.dispatcher.ports.lock().get(&port.port_id()) {
            register_port_return(pr);
        }

        let server = SocketAddr::new(server_addr, server_port);
        let nat_address = if nat.is_routed() {
            packet.source.ip()
        } else {
            port_address
        };

        let mut reservation = nat.reserve(
            self.dispatcher.id,
            self.dispatcher.udp_mapping,
            self.dispatcher.udp_filtering,
            packet.protocol,
            nat_address,
            packet.source,
            server,
        );
        if reservation.is_none() && port.expand_selector_ranges(packet.protocol) {
            reservation = nat.reserve(
                self.dispatcher.id,
                self.dispatcher.udp_mapping,
                self.dispatcher.udp_filtering,
                packet.protocol,
                nat_address,
                packet.source,
                server,
            );
        }
        let reservation = reservation.ok_or(CreateFlowResult::Exhausted)?;

        let udp_timeout = if packet.protocol == UDP_PROTOCOL_NUMBER {
            verdict.udp_timeout.unwrap_or(Duration::ZERO)
        } else {
            Duration::ZERO
        };

        let dnat_address = server_addr != client_dest_addr;
        let dnat_port = server_port != client_dest_port && !is_icmp;

        let forward_rule = RewriteRule {
            source_address: if nat.is_routed() {
                None
            } else {
                Some(port_address)
            },
            source_port: reservation.selector_key.selector,
            rewrite_source_port: true,
            destination_address: if dnat_address {
                Some(server_addr)
            } else {
                None
            },
            destination_port: if dnat_port { server_port } else { 0 },
            rewrite_destination_port: dnat_port,
        };

        let reverse_rule = RewriteRule {
            source_address: if dnat_address {
                Some(client_dest_addr)
            } else {
                None
            },
            source_port: if dnat_port { client_dest_port } else { 0 },
            rewrite_source_port: dnat_port,
            destination_address: Some(packet.source.ip()),
            destination_port: packet.source.port(),
            rewrite_destination_port: true,
        };

        let tracker = verdict.new_tracker.as_ref().map(|factory| factory());

        let flow = Arc::new(ForwardFlow {
            nat: Arc::downgrade(&nat),
            mapping_key: reservation.mapping_key,
            selector_key: reservation.selector_key,
            reverse_key: reservation.reverse_key,
            forward_rule,
            reverse_rule,
            owner_writeback: Arc::clone(&self.writeback),
            dispatcher_id: self.dispatcher.id,
            effective_mtu,
            protocol: packet.protocol,
            udp_timeout,
            tracker: tracker.clone(),
            client_address: packet.source.ip(),
            client_selector: packet.source.port(),
            client_destination_address: client_dest_addr,
            client_destination_port: client_dest_port,
            server_address: server_addr,
            dnat_address,
            dnat_port,
            fin_forward: AtomicBool::new(false),
            established: AtomicBool::new(false),
            fin_reverse: AtomicBool::new(false),
            reported: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            aborted: AtomicBool::new(false),
            last_reverse: AtomicI64::new(0),
        });

        if let Some(t) = tracker {
            t.attach_flow(Arc::new(WeakFlowHandle(Arc::downgrade(&flow))));
        }

        nat.publish(Arc::clone(&flow));
        Ok(flow)
    }

    fn forward_to_port(
        &self,
        flow: &Arc<ForwardFlow>,
        packet: &ForwardPacket,
        raw: &mut [u8],
        meta: Option<ForwardFrameMeta>,
    ) {
        let Some(nat) = flow.nat.upgrade() else {
            return;
        };
        let mut bufs = self.buffers.lock();
        let mut target = StagePortTarget {
            buffers: &mut bufs,
            nat: &nat,
            writeback_headroom: self.writeback.return_headroom(),
        };
        relay_flow(
            &mut target,
            self.dispatcher.logger.as_ref(),
            flow,
            Some(&flow.forward_rule),
            packet,
            raw,
            meta,
            false,
        );
    }

    fn stage_reject(&self, packet: &ForwardPacket, raw: &mut [u8], meta: Option<ForwardFrameMeta>) {
        if let Some(mut m) = meta {
            m.complete_checksum(raw);
        }
        if let Some(reply) = build_reject_parsed(raw, packet, self.writeback.return_headroom()) {
            self.buffers.lock().writeback_batch.push(reply);
        }
    }
}

trait RelayTarget {
    fn relay_headroom(&self) -> usize;
    fn relay_segments(
        &mut self,
        count: usize,
        size: usize,
        populate: impl FnOnce(&mut [Vec<u8>], &mut [usize]) -> Result<usize>,
    ) -> Result<()>;
    fn relay_packet(&mut self, packet: &[u8]);
    fn relay_owned_segment(&mut self, segment: Vec<u8>);
    fn relay_too_big(&mut self, packet: &[u8], parsed: &ForwardPacket, mtu: u32);
}

struct StagePortTarget<'a> {
    buffers: &'a mut StageBuffers,
    nat: &'a Arc<PortNAT>,
    writeback_headroom: usize,
}

impl RelayTarget for StagePortTarget<'_> {
    fn relay_headroom(&self) -> usize {
        0
    }

    fn relay_segments(
        &mut self,
        count: usize,
        size: usize,
        populate: impl FnOnce(&mut [Vec<u8>], &mut [usize]) -> Result<usize>,
    ) -> Result<()> {
        let start = self.buffers.segment_used;
        let (bufs, sizes) = self.buffers.reserve_segments(count, size);
        let n = populate(bufs, sizes)?;
        let built = self.buffers.take_reserved_segments(start, n, 0);
        for seg in built {
            self.buffers.stage_port(self.nat, seg);
        }
        Ok(())
    }

    fn relay_packet(&mut self, packet: &[u8]) {
        self.buffers.stage_port(self.nat, packet.to_vec());
    }

    fn relay_owned_segment(&mut self, segment: Vec<u8>) {
        self.buffers.stage_port(self.nat, segment);
    }

    fn relay_too_big(&mut self, packet: &[u8], parsed: &ForwardPacket, mtu: u32) {
        if let Some(err_pkt) = build_icmp_error_for_forward(
            packet,
            parsed,
            IcmpError::PacketTooBig,
            mtu,
            self.writeback_headroom,
        ) {
            self.buffers.writeback_batch.push(err_pkt);
        }
    }
}

struct StageReturnTarget<'a> {
    buffers: &'a mut StageBuffers,
    writeback: &'a Arc<dyn ForwardWriteback>,
    stage_writeback_headroom: usize,
}

impl RelayTarget for StageReturnTarget<'_> {
    fn relay_headroom(&self) -> usize {
        self.writeback.return_headroom()
    }

    fn relay_segments(
        &mut self,
        count: usize,
        size: usize,
        populate: impl FnOnce(&mut [Vec<u8>], &mut [usize]) -> Result<usize>,
    ) -> Result<()> {
        let headroom = self.relay_headroom();
        let start = self.buffers.segment_used;
        let (bufs, sizes) = self.buffers.reserve_segments(count, size);
        let n = populate(bufs, sizes)?;
        let built = self.buffers.take_reserved_segments(start, n, headroom);
        for seg in built {
            self.buffers.stage_return(self.writeback, seg);
        }
        Ok(())
    }

    fn relay_packet(&mut self, packet: &[u8]) {
        let headroom = self.relay_headroom();
        let mut buf = vec![0u8; headroom + packet.len()];
        buf[headroom..].copy_from_slice(packet);
        self.buffers.stage_return(self.writeback, buf);
    }

    fn relay_owned_segment(&mut self, segment: Vec<u8>) {
        self.buffers.stage_return(self.writeback, segment);
    }

    fn relay_too_big(&mut self, packet: &[u8], parsed: &ForwardPacket, mtu: u32) {
        if let Some(err_pkt) = build_icmp_error_for_forward(
            packet,
            parsed,
            IcmpError::PacketTooBig,
            mtu,
            self.stage_writeback_headroom,
        ) {
            self.buffers.writeback_batch.push(err_pkt);
        }
    }
}

struct DirectReturnTarget<'a> {
    return_path: &'a PortReturn,
    writeback: &'a Arc<dyn ForwardWriteback>,
    batches: &'a mut Vec<ReturnBatch>,
}

impl RelayTarget for DirectReturnTarget<'_> {
    fn relay_headroom(&self) -> usize {
        self.writeback.return_headroom()
    }

    fn relay_segments(
        &mut self,
        count: usize,
        size: usize,
        populate: impl FnOnce(&mut [Vec<u8>], &mut [usize]) -> Result<usize>,
    ) -> Result<()> {
        let headroom = self.relay_headroom();
        let mut bufs = vec![vec![0u8; size]; count];
        let mut sizes = vec![0usize; count];
        let n = populate(&mut bufs, &mut sizes)?;
        for (mut b, sz) in bufs.into_iter().zip(sizes).take(n) {
            b.truncate(headroom + sz);
            self.relay_owned_segment(b);
        }
        Ok(())
    }

    fn relay_packet(&mut self, packet: &[u8]) {
        let headroom = self.relay_headroom();
        let mut buf = vec![0u8; headroom + packet.len()];
        buf[headroom..].copy_from_slice(packet);
        self.relay_owned_segment(buf);
    }

    fn relay_owned_segment(&mut self, segment: Vec<u8>) {
        for batch in self.batches.iter_mut() {
            if std::ptr::addr_eq(Arc::as_ptr(&batch.writeback), Arc::as_ptr(self.writeback)) {
                batch.packets.push(segment);
                return;
            }
        }
        self.batches.push(ReturnBatch {
            writeback: Arc::clone(self.writeback),
            packets: vec![segment],
        });
    }

    fn relay_too_big(&mut self, packet: &[u8], parsed: &ForwardPacket, mtu: u32) {
        if let Some(err_pkt) =
            build_icmp_error_for_forward(packet, parsed, IcmpError::PacketTooBig, mtu, 0)
        {
            if let Err(err) = self.return_path.nat.port().write_packets(&[err_pkt]) {
                if let Some(disp) = self.return_path.dispatcher.upgrade() {
                    disp.logger.trace(&format!("write packet too big: {err}"));
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn relay_flow<T: RelayTarget>(
    output: &mut T,
    log: &dyn Logger,
    flow: &ForwardFlow,
    rule: Option<&RewriteRule>,
    packet: &ForwardPacket,
    raw: &mut [u8],
    meta: Option<ForwardFrameMeta>,
    reverse: bool,
) {
    let mut effective_mtu = flow.effective_mtu;
    if let Some(mut m) = meta {
        m.complete_checksum(raw);
        if m.gso_size != 0 && packet.protocol == TCP_PROTOCOL_NUMBER {
            let transport = packet.transport(raw);
            if transport.len() >= 20 {
                let header_len =
                    packet.transport_offset + usize::from(Tcp::new(transport).data_offset());
                let offload_mtu = (header_len as u32).saturating_add(u32::from(m.gso_size));
                if effective_mtu == 0 || offload_mtu < effective_mtu {
                    effective_mtu = offload_mtu;
                }
            }
        }
    }

    if effective_mtu != 0 && (raw.len() as u32) > effective_mtu {
        if packet.protocol == TCP_PROTOCOL_NUMBER {
            if let Some((header_len, segment_size)) = tcp_segment_size(raw, packet, effective_mtu) {
                count_relay(flow, raw.len(), reverse);
                rewrite_packet(raw, packet, rule, flow.effective_mtu);
                let headroom = output.relay_headroom();
                let gso_type = if packet.ip_version == IPV6_VERSION {
                    GsoType::TcpV6
                } else {
                    GsoType::TcpV4
                };
                let needed = raw
                    .len()
                    .saturating_sub(header_len)
                    .div_ceil(segment_size)
                    .max(1);
                let csum_start = packet.transport_offset as u16;
                let res = output.relay_segments(
                    needed,
                    headroom + header_len + segment_size,
                    |bufs, sizes| {
                        gso_split(
                            raw,
                            GsoOptions {
                                gso_type,
                                hdr_len: header_len as u16,
                                csum_start,
                                csum_offset: TCP_CHECKSUM_OFFSET as u16,
                                gso_size: segment_size as u16,
                                needs_csum: false,
                            },
                            0,
                            bufs,
                            sizes,
                            headroom,
                        )
                    },
                );
                if let Err(err) = res {
                    log.trace(&format!("segment packet: {err}"));
                }
                return;
            }
        } else if packet.ip_version == IPV4_VERSION
            && (Ipv4::new(&*raw).flags() & IPV4_FLAG_DONT_FRAGMENT) == 0
        {
            count_relay(flow, raw.len(), reverse);
            rewrite_packet(raw, packet, rule, flow.effective_mtu);
            if let Some(fragments) =
                fragment_ipv4_packet(raw, flow.effective_mtu, output.relay_headroom())
            {
                for frag in fragments {
                    output.relay_owned_segment(frag);
                }
            }
            return;
        }
        output.relay_too_big(raw, packet, flow.effective_mtu);
        return;
    }

    count_relay(flow, raw.len(), reverse);
    rewrite_packet(raw, packet, rule, flow.effective_mtu);
    output.relay_packet(raw);
}

#[inline]
fn count_relay(flow: &ForwardFlow, n: usize, reverse: bool) {
    if let Some(tracker) = &flow.tracker {
        if reverse {
            tracker.count_reverse(n);
        } else {
            tracker.count_forward(n);
        }
    }
}

fn rewrite_packet(
    raw: &mut [u8],
    packet: &ForwardPacket,
    rule: Option<&RewriteRule>,
    effective_mtu: u32,
) {
    let Some(rule) = rule else {
        return;
    };
    if packet.fragment {
        if packet.has_flow {
            apply_rewrite_parsed(raw, packet, rule);
        } else {
            apply_rewrite_addresses(raw, packet, rule);
        }
        return;
    }
    if packet.is_tcp_syn() {
        apply_rewrite_raw_parsed(raw, packet, rule);
        clamp_tcp_mss_parsed(raw, packet, effective_mtu, false);
        recompute_checksums_parsed(raw, packet);
    } else {
        apply_rewrite_parsed(raw, packet, rule);
    }
}

fn entry_expired(entry: &mut FlowEntry, now_ns: i64) -> bool {
    if let Some(flow) = &entry.flow {
        if flow.aborted.load(Ordering::Acquire) {
            return true;
        }
    }
    if now_ns <= entry.deadline_ns {
        return false;
    }
    if entry.action == FlowAction::Flow {
        if let Some(flow) = &entry.flow {
            let last_rev = flow.last_reverse.load(Ordering::Acquire);
            let rev_deadline = last_rev.saturating_add(entry.idle.as_nanos() as i64);
            if last_rev != 0 && now_ns <= rev_deadline {
                entry.deadline_ns = rev_deadline;
                return false;
            }
        }
    }
    true
}

fn tombstone_entry(entry: &mut FlowEntry, now_ns: i64) {
    entry.action = FlowAction::Drop;
    entry.idle = FLOW_TOMBSTONE_TIMEOUT;
    entry.deadline_ns = now_ns.saturating_add(FLOW_TOMBSTONE_TIMEOUT.as_nanos() as i64);
}

fn finalize_removed_entry(entry: FlowEntry, mut reason: FlowCloseReason) {
    if let Some(flow) = entry.flow {
        if reason == FlowCloseReason::Timeout
            && flow.fin_forward.load(Ordering::Acquire)
            && flow.fin_reverse.load(Ordering::Acquire)
        {
            reason = FlowCloseReason::Finished;
        }
        flow.close(reason);
        if let Some(nat) = flow.nat.upgrade() {
            nat.release(&flow);
        }
    }
}

fn evict_entries(state: &mut StageState, now_ns: i64) {
    let mut expired_keys = Vec::new();
    let mut oldest: Option<(FlowKey, i64)> = None;
    for (&key, entry) in state.table.iter_mut().take(FLOW_SWEEP_LIMIT) {
        if entry_expired(entry, now_ns) {
            expired_keys.push(key);
        } else if oldest.is_none_or(|(_, d)| entry.deadline_ns < d) {
            oldest = Some((key, entry.deadline_ns));
        }
    }
    if !expired_keys.is_empty() {
        for key in expired_keys {
            if let Some(removed) = state.table.remove(&key) {
                finalize_removed_entry(removed, FlowCloseReason::Timeout);
            }
        }
    } else if let Some((oldest_key, _)) = oldest {
        if let Some(removed) = state.table.remove(&oldest_key) {
            finalize_removed_entry(removed, FlowCloseReason::Reset);
        }
    }
}

fn sweep_table(state: &mut StageState, now_ns: i64) {
    let mut expired_keys = Vec::new();
    for (&key, entry) in state.table.iter_mut().take(FLOW_SWEEP_LIMIT) {
        if entry_expired(entry, now_ns) {
            expired_keys.push(key);
        } else if entry.action == FlowAction::Flow
            && entry
                .flow
                .as_ref()
                .is_some_and(|f| f.closed.load(Ordering::Acquire))
        {
            tombstone_entry(entry, now_ns);
        }
    }
    for key in expired_keys {
        if let Some(removed) = state.table.remove(&key) {
            finalize_removed_entry(removed, FlowCloseReason::Timeout);
        }
    }
}

/// Per-worker packet dispatch stage (`flow_dispatch.go:ForwardStage`).
#[derive(Clone)]
pub struct ForwardStage {
    inner: Arc<StageInner>,
}

impl ForwardStage {
    /// Parses and dispatches `packet`, returning `true` if claimed by the flow engine
    /// (`flow_dispatch.go:Dispatch`).
    pub fn dispatch(&self, packet: &mut [u8]) -> bool {
        if self.inner.dispatcher.closed.load(Ordering::Acquire) {
            return false;
        }
        let Some(mut parsed) = parse_forward_packet(packet) else {
            return false;
        };
        self.inner.dispatch_inner(packet, &mut parsed, None)
    }

    /// Dispatches a pre-parsed packet with GSO/checksum offload metadata (`flow_dispatch.go:DispatchParsed`).
    pub fn dispatch_parsed(
        &self,
        packet: &mut [u8],
        meta: ForwardFrameMeta,
        parsed: &mut ForwardPacket,
    ) -> bool {
        if self.inner.dispatcher.closed.load(Ordering::Acquire) {
            return false;
        }
        self.inner.dispatch_inner(packet, parsed, Some(meta))
    }

    /// Processes packets returning through an attached `RoutedPort` (`flow_dispatch.go:ReturnParsed`).
    pub fn return_parsed(
        &self,
        packet: &mut [u8],
        meta: ForwardFrameMeta,
        parsed: &mut ForwardPacket,
    ) -> bool {
        if self.inner.dispatcher.closed.load(Ordering::Acquire) {
            return false;
        }
        let returns = self.inner.dispatcher.returns.load_full();
        for return_path in returns.iter() {
            let Some(ret_disp) = return_path.dispatcher.upgrade() else {
                continue;
            };
            let now = ret_disp.now_ns();
            let (decision, flow_opt, rule_opt) =
                return_path.classify(&ret_disp, packet, parsed, now);
            match decision {
                ReturnDecision::Write => {
                    if let Some(flow) = flow_opt {
                        let mut bufs = self.inner.buffers.lock();
                        let mut target = StageReturnTarget {
                            buffers: &mut bufs,
                            writeback: &flow.owner_writeback,
                            stage_writeback_headroom: self.inner.writeback.return_headroom(),
                        };
                        relay_flow(
                            &mut target,
                            self.inner.dispatcher.logger.as_ref(),
                            &flow,
                            rule_opt.as_ref(),
                            parsed,
                            packet,
                            Some(meta),
                            true,
                        );
                    }
                    return true;
                }
                ReturnDecision::Drop => return true,
                ReturnDecision::Pass => {}
            }
        }
        false
    }

    /// Installs asynchronously judged flows and passes `ActionAccept` packets to `process`
    /// (`flow_dispatch.go:ResumeJudged`).
    pub fn resume_judged<F>(&self, mut process: F)
    where
        F: FnMut(Vec<u8>, ForwardFrameMeta),
    {
        let mut unhandled = Vec::new();
        {
            let mut state = self.inner.state.lock();
            if self.inner.dispatcher.closed.load(Ordering::Acquire) {
                return;
            }
            let now = self.inner.dispatcher.now_ns();
            let judged = std::mem::take(&mut state.judged);
            for judgement in judged {
                state.judging.remove(&judgement.key);
                state.held = state.held.saturating_sub(judgement.packets.len());
                for mut held in judgement.packets {
                    if let Some(mut parsed) = parse_forward_packet(&held.packet) {
                        parsed.transport_len = parsed.transport_len.min(held.transport_len);
                        if !self.inner.install(
                            &mut state,
                            judgement.key,
                            &mut parsed,
                            &mut held.packet,
                            held.meta,
                            &judgement.verdict,
                            now,
                        ) {
                            unhandled.push(held);
                        }
                    }
                }
            }
        }
        for held in unhandled {
            process(held.packet, held.meta);
        }
    }

    /// Flushes staged port batches, return batches, reject/ICMP writebacks, and periodic table sweeps
    /// (`flow_dispatch.go:Flush`).
    pub fn flush(&self) {
        if self.inner.dispatcher.closed.load(Ordering::Acquire) {
            return;
        }
        let now = self.inner.dispatcher.now_ns();
        let generation = self
            .inner
            .dispatcher
            .reset_generation
            .load(Ordering::Acquire);

        let needs_reset = self.inner.state.lock().reset_seen != generation;
        if needs_reset {
            self.inner.state.lock().reset_seen = generation;
            self.inner.clear_all(FlowCloseReason::Reset);
        }

        let (ports, returns, writeback_batch) = {
            let mut bufs = self.inner.buffers.lock();
            let mut out_ports = Vec::new();
            for staged in &mut bufs.ports {
                if !staged.packets.is_empty() {
                    out_ports.push((Arc::clone(&staged.nat), std::mem::take(&mut staged.packets)));
                }
            }
            let mut out_returns = Vec::new();
            for staged in &mut bufs.returns {
                if !staged.packets.is_empty() {
                    out_returns.push((
                        Arc::clone(&staged.writeback),
                        std::mem::take(&mut staged.packets),
                    ));
                }
            }
            let retain = bufs.segment_used.max(SEGMENT_RETAIN_COUNT);
            if bufs.segment_buffers.len() > retain {
                bufs.segment_buffers.truncate(retain);
                bufs.segment_sizes.truncate(retain);
            }
            bufs.segment_used = 0;
            let wb = std::mem::take(&mut bufs.writeback_batch);
            (out_ports, out_returns, wb)
        };

        for (nat, packets) in ports {
            if let Err(err) = nat.port().write_packets(&packets) {
                self.inner
                    .dispatcher
                    .logger
                    .trace(&format!("forward packets: {err}"));
            }
        }
        for (wb, packets) in returns {
            if let Err(err) = wb.write_return_packets(&packets) {
                self.inner
                    .dispatcher
                    .logger
                    .trace(&format!("return packets: {err}"));
            }
        }
        if !writeback_batch.is_empty() {
            if let Err(err) = self.inner.writeback.write_return_packets(&writeback_batch) {
                self.inner
                    .dispatcher
                    .logger
                    .trace(&format!("write back packets: {err}"));
            }
        }

        let mut state = self.inner.state.lock();
        if now.saturating_sub(state.last_sweep_ns) >= FLOW_SWEEP_INTERVAL.as_nanos() as i64 {
            state.last_sweep_ns = now;
            sweep_table(&mut state, now);
        }
    }

    /// Tears down a single flow entry by key (`flow_dispatch.go:teardownFlow`).
    pub fn teardown_flow(&self, key: FlowKey, reason: FlowCloseReason) {
        if self.inner.dispatcher.closed.load(Ordering::Acquire) {
            return;
        }
        let removed = self.inner.state.lock().table.remove(&key);
        if let Some(entry) = removed {
            finalize_removed_entry(entry, reason);
        }
    }

    /// Returns the remaining duration until the next scheduled table sweep, or `None` if empty
    /// (`flow_dispatch.go:sweepDue`).
    pub fn sweep_due(&self) -> Option<Duration> {
        let state = self.inner.state.lock();
        if state.table.is_empty() {
            return None;
        }
        let next_ns = state
            .last_sweep_ns
            .saturating_add(FLOW_SWEEP_INTERVAL.as_nanos() as i64);
        let now_ns = self.inner.dispatcher.now_ns();
        let rem_ns = next_ns.saturating_sub(now_ns).max(0) as u64;
        Some(Duration::from_nanos(rem_ns))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReturnDecision {
    Pass,
    Write,
    Drop,
}

/// Reverse packet return path attached to an upstream [`Port`] (`flow_dispatch.go:portReturn`).
pub struct PortReturn {
    return_id: usize,
    dispatcher: Weak<DispatcherInner>,
    nat: Arc<PortNAT>,
    fragments: FragmentTable<Arc<ForwardFlow>>,
}

impl Return for PortReturn {
    fn return_id(&self) -> usize {
        self.return_id
    }

    fn return_headroom(&self) -> usize {
        self.dispatcher
            .upgrade()
            .map(|d| d.writeback.return_headroom())
            .unwrap_or(0)
    }

    fn return_packets(&self, packets: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        let Some(disp) = self.dispatcher.upgrade() else {
            return packets;
        };
        if disp.closed.load(Ordering::Acquire) {
            return packets;
        }
        let headroom = disp.writeback.return_headroom();
        let now = disp.now_ns();
        let mut unconsumed = Vec::new();
        let mut batches: Vec<ReturnBatch> = Vec::new();

        for mut raw in packets {
            if raw.len() < headroom + IPV4_MINIMUM_SIZE {
                unconsumed.push(raw);
                continue;
            }
            let Some(mut parsed) = parse_forward_packet(&raw[headroom..]) else {
                unconsumed.push(raw);
                continue;
            };
            let (decision, flow_opt, rule_opt) =
                self.classify(&disp, &mut raw[headroom..], &mut parsed, now);
            match decision {
                ReturnDecision::Write => {
                    if let Some(flow) = flow_opt {
                        let wb_headroom = flow.owner_writeback.return_headroom();
                        let pkt_len = raw.len() - headroom;
                        if flow.effective_mtu == 0 || (pkt_len as u32) <= flow.effective_mtu {
                            count_relay(&flow, pkt_len, true);
                            rewrite_packet(
                                &mut raw[headroom..],
                                &parsed,
                                rule_opt.as_ref(),
                                flow.effective_mtu,
                            );
                            if wb_headroom == headroom {
                                push_batch(&mut batches, &flow.owner_writeback, raw);
                            } else {
                                let mut adjusted = vec![0u8; wb_headroom + pkt_len];
                                adjusted[wb_headroom..].copy_from_slice(&raw[headroom..]);
                                push_batch(&mut batches, &flow.owner_writeback, adjusted);
                            }
                        } else {
                            let mut target = DirectReturnTarget {
                                return_path: self,
                                writeback: &flow.owner_writeback,
                                batches: &mut batches,
                            };
                            relay_flow(
                                &mut target,
                                disp.logger.as_ref(),
                                &flow,
                                rule_opt.as_ref(),
                                &parsed,
                                &mut raw[headroom..],
                                None,
                                true,
                            );
                        }
                    }
                }
                ReturnDecision::Drop => {}
                ReturnDecision::Pass => unconsumed.push(raw),
            }
        }

        for batch in batches {
            if let Err(err) = batch.writeback.write_return_packets(&batch.packets) {
                disp.logger.trace(&format!("write return packets: {err}"));
            }
        }

        unconsumed
    }
}

fn push_batch(
    batches: &mut Vec<ReturnBatch>,
    writeback: &Arc<dyn ForwardWriteback>,
    packet: Vec<u8>,
) {
    for batch in batches.iter_mut() {
        if std::ptr::addr_eq(Arc::as_ptr(&batch.writeback), Arc::as_ptr(writeback)) {
            batch.packets.push(packet);
            return;
        }
    }
    batches.push(ReturnBatch {
        writeback: Arc::clone(writeback),
        packets: vec![packet],
    });
}

impl PortReturn {
    fn classify(
        &self,
        disp: &DispatcherInner,
        packet: &mut [u8],
        parsed: &mut ForwardPacket,
        now_ns: i64,
    ) -> (
        ReturnDecision,
        Option<Arc<ForwardFlow>>,
        Option<RewriteRule>,
    ) {
        if parsed.fragment {
            return self.classify_fragment(disp, packet, parsed, now_ns);
        }
        if !parsed.has_flow {
            if parsed.is_icmp_error() {
                if let Some(flow) = self.return_icmp_error(disp, packet, parsed) {
                    return (ReturnDecision::Write, Some(flow), None);
                }
            }
            return (ReturnDecision::Pass, None, None);
        }
        let (flow_opt, rule_opt) = self.match_reverse(disp.id, parsed);
        let Some(flow) = flow_opt else {
            return (ReturnDecision::Pass, None, None);
        };
        if flow.closed.load(Ordering::Acquire) {
            return (ReturnDecision::Drop, None, None);
        }
        flow.observe_reverse(parsed, now_ns);
        (ReturnDecision::Write, Some(flow), rule_opt)
    }

    fn classify_fragment(
        &self,
        disp: &DispatcherInner,
        packet: &mut [u8],
        parsed: &mut ForwardPacket,
        now_ns: i64,
    ) -> (
        ReturnDecision,
        Option<Arc<ForwardFlow>>,
        Option<RewriteRule>,
    ) {
        let (key, offset, more, payload_len, payload_offset, info_proto) = {
            let Some(info) = parse_fragment(packet, parsed) else {
                return (ReturnDecision::Pass, None, None);
            };
            let key = FragmentKey {
                source: parsed.source.ip(),
                destination: parsed.destination.ip(),
                protocol: info.protocol,
                id: info.id,
            };
            (
                key,
                info.offset,
                info.more,
                info.payload.len(),
                info.payload_offset,
                info.protocol,
            )
        };

        if offset == 0 {
            parsed.protocol = info_proto;
            let end = payload_offset.saturating_add(payload_len).min(packet.len());
            parsed.parse_transport(&packet[payload_offset..end], payload_offset);
            let (flow_opt, rule_opt) = if parsed.has_flow {
                self.match_reverse(disp.id, parsed)
            } else {
                (None, None)
            };
            let Some(flow) = flow_opt else {
                self.fragments.remove(&key);
                return (ReturnDecision::Pass, None, None);
            };
            if more {
                self.fragments
                    .insert(key, Arc::clone(&flow), rule_opt, payload_len, now_ns);
            }
            if flow.closed.load(Ordering::Acquire) {
                return (ReturnDecision::Drop, None, None);
            }
            flow.observe_reverse(parsed, now_ns);
            return (ReturnDecision::Write, Some(flow), rule_opt);
        }

        let entry = {
            let Some(info) = parse_fragment(packet, parsed) else {
                return (ReturnDecision::Pass, None, None);
            };
            self.fragments.lookup(&key, &info, now_ns)
        };
        let Some(entry) = entry else {
            return (ReturnDecision::Pass, None, None);
        };
        if entry.flow.closed.load(Ordering::Acquire) {
            return (ReturnDecision::Drop, None, None);
        }
        entry.flow.last_reverse.store(now_ns, Ordering::Release);
        (ReturnDecision::Write, Some(entry.flow), entry.rule)
    }

    fn match_reverse(
        &self,
        dispatcher_id: usize,
        parsed: &ForwardPacket,
    ) -> (Option<Arc<ForwardFlow>>, Option<RewriteRule>) {
        let key = parsed.flow_key();
        if let Some(flow) = self.nat.lookup(&key) {
            if flow.dispatcher_id != dispatcher_id {
                return (None, None);
            }
            let rule = flow.reverse_rule;
            return (Some(flow), Some(rule));
        }
        if parsed.protocol != UDP_PROTOCOL_NUMBER {
            return (None, None);
        }
        if let Some((rule, anchor)) = self.nat.lookup_mapping(
            dispatcher_id,
            key.destination.ip(),
            key.destination.port(),
            key.source.ip(),
        ) {
            return (Some(anchor), Some(rule));
        }
        (None, None)
    }

    fn return_icmp_error(
        &self,
        disp: &DispatcherInner,
        packet: &mut [u8],
        parsed: &ForwardPacket,
    ) -> Option<Arc<ForwardFlow>> {
        let range = parsed.icmp_error_inner_range()?;
        let embedded = packet.get(range.clone()).and_then(parse_embedded)?;
        let flow = self.nat.lookup(&embedded.flow_key().reversed())?;
        if flow.dispatcher_id != disp.id || flow.closed.load(Ordering::Acquire) {
            return None;
        }

        if let Some(inner) = packet.get_mut(range) {
            rewrite_embedded_inner_source(
                inner,
                &embedded,
                flow.client_address,
                flow.client_selector,
                true,
            );
            if flow.dnat_address || flow.dnat_port {
                rewrite_embedded_inner_destination(
                    inner,
                    &embedded,
                    flow.client_destination_address,
                    flow.client_destination_port,
                    flow.dnat_port,
                );
            }
        } else {
            return None;
        }

        if parsed.ip_version == IPV4_VERSION {
            if let IpAddr::V4(client_v4) = flow.client_address {
                packet[16..20].copy_from_slice(&client_v4.octets());
            }
            if parsed.source.ip() == flow.server_address {
                if let IpAddr::V4(dest_v4) = flow.client_destination_address {
                    packet[12..16].copy_from_slice(&dest_v4.octets());
                }
            }
        } else if parsed.ip_version == IPV6_VERSION {
            if let IpAddr::V6(client_v6) = flow.client_address {
                packet[24..40].copy_from_slice(&client_v6.octets());
            }
            if parsed.source.ip() == flow.server_address {
                if let IpAddr::V6(dest_v6) = flow.client_destination_address {
                    packet[8..24].copy_from_slice(&dest_v6.octets());
                }
            }
        }

        recompute_checksums_parsed(packet, parsed);
        Some(flow)
    }
}
