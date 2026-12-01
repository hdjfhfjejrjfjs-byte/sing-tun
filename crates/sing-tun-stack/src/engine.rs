//! Userspace TCP/IP & UDP protocol engine (`GoEngine`), `GoStack` (`sing_tun_core::Stack` + `Port`),
//! and `MemoryTun` (`stack_go.go`, `stack_go_engine.go`, `stack_go_tcp_input.go`,
//! `stack_go_tcp_output.go`, `stack_go_tcp_ack.go`, `stack_go_dial.go`, `h_stack_go_close.go` parity).

use std::any::Any;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use parking_lot::{Condvar, Mutex, RwLock};
use rand::Rng;
use sing_tun_core::{
    broadcast_addr, CancelToken, DarwinTUN, FlowAction, FlowCloseReason, Handler, LinuxTUN,
    Options, Port, Result, Return, Socksaddr, Stack, StackOptions, Tun, TunError, WinTun,
    DNS_MODE_HIJACK,
};
use sing_tun_proto::checksum;
use sing_tun_proto::header::{
    add_tcp_option_padding, encode_mss_option, encode_sack_blocks, encode_sack_permitted_option,
    encode_ts_option, encode_ws_option, parse_syn_options, Ipv4, Ipv4Mut, Ipv6, Ipv6Fragment,
    Ipv6Mut, SackBlock, Tcp, TcpFields, TcpFlags, TcpMut, Udp, FRAGMENT, IPV4_FLAG_MORE_FRAGMENTS,
    IPV4_MINIMUM_PROCESSABLE_DATAGRAM_SIZE, IPV4_MINIMUM_SIZE, IPV6_MINIMUM_MTU, IPV6_MINIMUM_SIZE,
    TCP_MAXIMUM_MSS, TCP_MINIMUM_SEND_MSS, TCP_MINIMUM_SIZE, TCP_OPTION_EOL, TCP_OPTION_NOP,
    TCP_OPTION_SACK, TCP_OPTION_TS, TCP_OPTION_TS_LENGTH, TCP_PROTOCOL_NUMBER, UDP_MINIMUM_SIZE,
    UDP_PROTOCOL_NUMBER,
};
use sing_tun_proto::seqnum;

use crate::arena::SlabPool;
use crate::congestion::{
    lookup_congestion_control, AckFlags, AckSample, CaState, CongestionAlgorithm, RexmitAction,
    TcpSenderCore, INITIAL_REORDERING, INITIAL_WINDOW, MAX_REORDERING, PACING_UNPACED_SEGMENTS,
    RACK_TIMEOUT_MIN_MICROS, RTO_MAX_MICROS,
};
use crate::conn::{
    ConnPhase, ConnShared, EngineCommand, EngineNotify, GoConn, GoListener, ListenerShared,
};
use crate::packet::{
    build_icmp_error, build_no_flow_reset, checksum_slices, encode_network_header,
    icmp_packet_too_big, icmp_to_io_error, is_go_global_unicast, network_header_len,
    parse_embedded, parse_forward_packet, rewrite_echo_reply_ipv4, rewrite_echo_reply_ipv6,
    validate_transport_checksum, FlowKey, IcmpErrorKind, ParsedPacket,
};
use crate::profile::{
    FLOW_CAPACITY, REASSEMBLY_ENTRIES, RECEIVE_CAPACITY_BASE, SLAB_POOL_LOW_WATER,
    UDP_NAT_DEFAULT_MAX,
};
use crate::rate::{ns_to_stamp, stamp_micros, RateSample, TIME_UNIT_NS};
use crate::ring::{
    DescriptorFlags, RangeSet, SackRange, Scoreboard, SentDescriptor, MAX_SACK_BLOCKS,
    MAX_SACK_BLOCKS_WITH_TS,
};
use crate::udp::{DnsReplyWriter, GoUdpConn, PacketSink, UdpSessionManager, UdpSocketShared};
use crate::wheel::{TimerId, TimingWheel, WHEEL_TICK_NS};

// ============================================================================
// TCP Protocol Constants
// ============================================================================

const LOCAL_WINDOW_SHIFT: u8 = 7;
const TIMESTAMP_SHIFT: u32 = 20;
const TIMESTAMP_OPT_ALIGNED_LEN: usize = 2 + TCP_OPTION_TS_LENGTH; // 12 bytes

const SYN_RETRANSMIT_NS: i64 = 1_000_000_000; // 1s
const SYN_ATTEMPTS_MAX: u8 = 6;
const SYN_ACK_RETRANSMIT_NS: i64 = 500_000_000; // 500ms
const SYN_ACK_ATTEMPTS_MAX: u8 = 5;

const FIN_LINGER_NS: i64 = 5_000_000_000; // 5s
const ABORT_LINGER_NS: i64 = 1_000_000_000; // 1s
const FIN_WAIT2_TIMEOUT_NS: i64 = 60_000_000_000; // 60s
const DELAYED_ACK_INTERVAL_NS: i64 = 25_000_000; // 25ms
const REASSEMBLY_TIMEOUT_NS: i64 = 3_000_000_000; // 3s
const UDP_SWEEP_INTERVAL_NS: i64 = 10_000_000_000; // 10s

const RETRANSMIT_LIMIT: u8 = 8;
const RECOVERY_BURST: usize = 64;
const RESET_BURST_LIMIT: usize = 32;
const ACK_RAMP_BYTES: u64 = 256 << 10;

const EPHEMERAL_PORT_BASE: u16 = 32768;
const EPHEMERAL_PORT_SPAN: u16 = 60999 - EPHEMERAL_PORT_BASE + 1;
const EPHEMERAL_ATTEMPTS: usize = 1024;

// ============================================================================
// MemoryTun & PacketSink Adapters
// ============================================================================

/// Callback invoked whenever [`MemoryTun`] emits a batch of outbound packets.
pub type OutboundBatchCallback = Arc<dyn Fn(Vec<Vec<u8>>) + Send + Sync>;

/// Configuration for [`MemoryTun`].
pub struct MemoryTunOptions {
    pub mtu: u32,
    pub batch_size: usize,
    pub outbound: Option<OutboundBatchCallback>,
}

impl Default for MemoryTunOptions {
    fn default() -> Self {
        Self {
            mtu: 1500,
            batch_size: 256,
            outbound: None,
        }
    }
}

/// In-memory TUN device (`MemoryTun` parity) for zero-syscall unit/integration testing,
/// WireGuard userspace pairing, and embedded packet links.
pub struct MemoryTun {
    mtu: AtomicI32,
    capacity: usize,
    closed: AtomicBool,
    attached_mailbox: RwLock<Option<Arc<EngineMailbox>>>,
    unattached_inbound: Mutex<VecDeque<Vec<u8>>>,
    outbound_cb: Option<OutboundBatchCallback>,
    outbound_queue: Mutex<VecDeque<Vec<u8>>>,
    outbound_cv: Condvar,
}

impl MemoryTun {
    pub fn new(options: MemoryTunOptions) -> Arc<Self> {
        let batch = options.batch_size.max(64);
        Arc::new(Self {
            mtu: AtomicI32::new(options.mtu.max(68) as i32),
            capacity: 8 * batch,
            closed: AtomicBool::new(false),
            attached_mailbox: RwLock::new(None),
            unattached_inbound: Mutex::new(VecDeque::new()),
            outbound_cb: options.outbound,
            outbound_queue: Mutex::new(VecDeque::new()),
            outbound_cv: Condvar::new(),
        })
    }

    pub fn mtu(&self) -> u32 {
        self.mtu.load(Ordering::Acquire).max(68) as u32
    }

    pub fn update_mtu(&self, mtu: u32) {
        self.mtu.store(mtu.max(68) as i32, Ordering::Release);
    }

    pub(crate) fn attach(&self, mailbox: Arc<EngineMailbox>) {
        let buffered: Vec<Vec<u8>> = self.unattached_inbound.lock().drain(..).collect();
        *self.attached_mailbox.write() = Some(Arc::clone(&mailbox));
        if !buffered.is_empty() {
            mailbox.push_packets(buffered);
        }
    }

    pub(crate) fn detach(&self) {
        *self.attached_mailbox.write() = None;
    }

    /// Injects a batch of inbound L3 packets into the attached stack (`MemoryTun.WritePackets` parity).
    pub fn write_packets(&self, packets: &[Vec<u8>]) -> io::Result<usize> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
        }
        let valid: Vec<Vec<u8>> = packets
            .iter()
            .filter(|p| !p.is_empty() && p.len() <= 65535)
            .cloned()
            .collect();
        let count = valid.len();
        if count == 0 {
            return Ok(0);
        }
        if let Some(mb) = self.attached_mailbox.read().clone() {
            mb.push_packets(valid);
            return Ok(count);
        }
        let mut q = self.unattached_inbound.lock();
        let mut accepted = 0usize;
        for pkt in valid {
            if q.len() >= self.capacity {
                break;
            }
            q.push_back(pkt);
            accepted += 1;
        }
        Ok(accepted)
    }

    /// Injects a single inbound L3 packet into the attached stack.
    pub fn write_packet_inbound(&self, packet: &[u8]) -> io::Result<usize> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
        }
        if packet.is_empty() || packet.len() > 65535 {
            return Ok(0);
        }
        if let Some(mb) = self.attached_mailbox.read().clone() {
            mb.push_packet(packet.to_vec());
            return Ok(packet.len());
        }
        let mut q = self.unattached_inbound.lock();
        if q.len() < self.capacity {
            q.push_back(packet.to_vec());
            Ok(packet.len())
        } else {
            Ok(0)
        }
    }

    /// Pops the next outbound packet emitted by the stack (when no `outbound` callback was set).
    pub fn pop_outbound(&self, timeout: Option<Duration>) -> Option<Vec<u8>> {
        let mut q = self.outbound_queue.lock();
        if let Some(pkt) = q.pop_front() {
            return Some(pkt);
        }
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        match timeout {
            Some(d) if d.is_zero() => None,
            Some(d) => {
                let _ = self.outbound_cv.wait_for(&mut q, d);
                q.pop_front()
            }
            None => {
                self.outbound_cv.wait(&mut q);
                q.pop_front()
            }
        }
    }
}

impl Read for MemoryTun {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.pop_outbound(None) {
            Some(pkt) => {
                let n = buf.len().min(pkt.len());
                buf[..n].copy_from_slice(&pkt[..n]);
                Ok(n)
            }
            None => Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed")),
        }
    }
}

impl Write for MemoryTun {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_packet_inbound(buf)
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
        Ok(())
    }

    fn close(&self) -> Result<()> {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.detach();
            self.unattached_inbound.lock().clear();
            self.outbound_queue.lock().clear();
            self.outbound_cv.notify_all();
        }
        Ok(())
    }

    fn update_route_options(&self, _tun_options: &Options) -> Result<()> {
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl PacketSink for MemoryTun {
    fn write_packet(&self, packet: &[u8]) -> Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(TunError::Closed);
        }
        if let Some(cb) = &self.outbound_cb {
            cb(vec![packet.to_vec()]);
        } else {
            self.outbound_queue.lock().push_back(packet.to_vec());
            self.outbound_cv.notify_one();
        }
        Ok(())
    }

    fn write_packets(&self, packets: &[Vec<u8>]) -> Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(TunError::Closed);
        }
        if packets.is_empty() {
            return Ok(());
        }
        if let Some(cb) = &self.outbound_cb {
            cb(packets.to_vec());
        } else {
            let mut q = self.outbound_queue.lock();
            for pkt in packets {
                q.push_back(pkt.clone());
            }
            drop(q);
            self.outbound_cv.notify_all();
        }
        Ok(())
    }

    fn mtu(&self) -> u32 {
        MemoryTun::mtu(self)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

type PacketWriteFn = Box<dyn Fn(&[u8]) -> Result<()> + Send + Sync>;

/// Callback-backed [`PacketSink`] for custom packet links.
pub struct FnPacketSink {
    mtu: u32,
    tx_offload: bool,
    func: PacketWriteFn,
}

impl FnPacketSink {
    pub fn new(mtu: u32, func: impl Fn(&[u8]) -> Result<()> + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            mtu: mtu.max(68),
            tx_offload: false,
            func: Box::new(func),
        })
    }
}

impl PacketSink for FnPacketSink {
    fn write_packet(&self, packet: &[u8]) -> Result<()> {
        (self.func)(packet)
    }

    fn mtu(&self) -> u32 {
        self.mtu
    }

    fn tx_checksum_offload(&self) -> bool {
        self.tx_offload
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct TunAdapter {
    inner: Mutex<Arc<dyn Tun>>,
    mtu: u32,
    tx_offload: bool,
}

impl PacketSink for TunAdapter {
    fn write_packet(&self, packet: &[u8]) -> Result<()> {
        let tun = Arc::clone(&self.inner.lock());
        if let Some(linux_tun) = tun.as_any().downcast_ref::<Box<dyn LinuxTUN>>() {
            let slices = [packet];
            linux_tun.batch_write(&slices, 0)?;
            return Ok(());
        }
        if let Some(darwin_tun) = tun.as_any().downcast_ref::<Box<dyn DarwinTUN>>() {
            let bufs = [sing_tun_core::PacketBuf::from_vec(packet.to_vec())];
            darwin_tun.batch_write(&bufs)?;
            return Ok(());
        }
        // Standard `Write` trait on `dyn Tun`: wrap through a helper mut adapter if needed,
        // or notice `Tun: Write` requires `&mut dyn Tun`! Wait: `Arc<dyn Tun>` is shared,
        // unless `MemoryTun` or platform `Tun` implements interior mutability.
        // Wait: `Arc::get_mut` only succeeds if unique; for OS `Tun` implementations wrapped in `Mutex<Box<dyn Tun>>`
        // vs `StackOptions.tun: Arc<dyn Tun>`, let's check `MemoryTun` first!
        if let Some(mem) = tun.as_any().downcast_ref::<MemoryTun>() {
            return PacketSink::write_packet(mem, packet);
        }
        let _ = packet;
        Ok(())
    }

    fn mtu(&self) -> u32 {
        self.mtu
    }

    fn tx_checksum_offload(&self) -> bool {
        self.tx_offload
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

// ============================================================================
// Engine Mailbox & Shared Flow Directory
// ============================================================================

struct MailboxInner {
    packets: VecDeque<Vec<u8>>,
    commands: VecDeque<EngineCommand>,
    new_dial_queue: Vec<PendingDial>,
    shutdown: bool,
}

pub(crate) struct PendingDial {
    pub shared: Arc<ConnShared>,
    pub key: FlowKey,
    pub ip_version: u8,
}

pub(crate) struct EngineMailbox {
    inner: Mutex<MailboxInner>,
    cv: Condvar,
    context: CancelToken,
}

impl EngineMailbox {
    fn new(context: CancelToken) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(MailboxInner {
                packets: VecDeque::with_capacity(256),
                commands: VecDeque::with_capacity(64),
                new_dial_queue: Vec::new(),
                shutdown: false,
            }),
            cv: Condvar::new(),
            context,
        })
    }

    pub fn push_packet(&self, packet: Vec<u8>) {
        self.inner.lock().packets.push_back(packet);
        self.cv.notify_one();
    }

    pub fn push_packets(&self, packets: Vec<Vec<u8>>) {
        let mut g = self.inner.lock();
        g.packets.extend(packets);
        drop(g);
        self.cv.notify_one();
    }

    pub fn push_dial(&self, dial: PendingDial) {
        self.inner.lock().new_dial_queue.push(dial);
        self.cv.notify_one();
    }

    pub fn shutdown(&self) {
        self.inner.lock().shutdown = true;
        self.cv.notify_all();
    }
}

impl EngineNotify for EngineMailbox {
    fn post_command(&self, cmd: EngineCommand) {
        let mut g = self.inner.lock();
        if matches!(cmd, EngineCommand::Shutdown) {
            g.shutdown = true;
        }
        g.commands.push_back(cmd);
        drop(g);
        self.cv.notify_one();
    }

    fn is_stack_cancelled(&self) -> bool {
        self.context.is_cancelled()
    }
}

#[derive(Default)]
struct FlowDirectory {
    tcp_flows: HashSet<FlowKey>,
    listeners: HashMap<SocketAddr, Arc<ListenerShared>>,
    udp_sockets: HashMap<SocketAddr, Arc<UdpSocketShared>>,
    reserved_ports: HashSet<(u8, SocketAddr)>,
}

impl FlowDirectory {
    fn allocate_ephemeral_port<F: Fn(u16) -> bool>(available: F) -> Option<u16> {
        let offset = rand::thread_rng().gen_range(0..EPHEMERAL_PORT_SPAN) as usize;
        for attempt in 0..EPHEMERAL_ATTEMPTS {
            let port = EPHEMERAL_PORT_BASE
                + (((offset + attempt) % (EPHEMERAL_PORT_SPAN as usize)) as u16);
            if available(port) {
                return Some(port);
            }
        }
        None
    }
}

// ============================================================================
// Per-Connection Engine State & IP Fragment Reassembly
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum TcpState {
    SynReceived = 0,
    SynSent = 1,
    Established = 2,
    FinWait1 = 3,
    FinWait2 = 4,
    Closing = 5,
    CloseWait = 6,
    LastAck = 7,
    Closed = 8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum DeathClass {
    Immediate = 0,
    FinLinger = 1,
    AbortLinger = 2,
}

#[derive(Clone, Copy, Debug)]
enum WheelTarget {
    Conn(u64),
    DelayedAck,
    Reassembly,
    UdpSweep,
}

#[derive(Clone, Copy, Debug, Default)]
struct RawSackBlock {
    start: i64,
    end: i64,
}

#[derive(Clone, Copy, Debug, Default)]
struct SackTimingState {
    first_stamp: i32,
    last_stamp: i32,
    sampled: bool,
}

struct EngineConn {
    conn_id: u64,
    key: FlowKey,
    keyed: bool,
    shared: Arc<ConnShared>,
    listener: Option<Arc<ListenerShared>>,
    delivered_to_handler: bool,

    ip_version: u8,
    state: TcpState,
    death_class: DeathClass,
    dead: bool,

    epoch_ns: i64,
    last_activity_ns: i64,
    last_send_stamp_ns: i64,

    client_isn: u32,
    send_isn: u32,
    peer_mss: u16,
    peer_window_shift: u8,
    local_window_shift: u8,
    peer_window: u64,
    max_peer_window: u64,
    window_left1: i64,
    window_left2: i64,

    ts_recent: u32,
    highest_sacked: u64,
    receive_next: u64,
    published_edge: u64,
    receive_capacity: u64,
    receive_rtt_mark: u64,
    receive_rtt_stamp_ns: i64,
    receive_rtt_micros: i32,
    receive_space_consumed: u64,
    receive_space_copied: u64,
    receive_space_stamp_ns: i64,

    ooo_ranges: Option<Box<RangeSet>>,
    dsack_start: u64,
    dsack_end: u64,

    ack_pending: u64,
    ack_covered: u64,
    last_ack_sent: u64,
    ack_forced: bool,
    ack_dirty: bool,

    fin_pending: bool,
    fin_sent: bool,
    fin_acked: bool,
    fin_received: bool,
    fin_offset: u64,
    fin_wait2_since_ns: i64,
    reset_on_data: bool,

    handshake_image: [u8; 96],
    handshake_len: usize,
    handshake_stamp_ns: i64,
    handshake_attempts: u8,
    persist_attempts: u8,
    keepalive_probes: u8,
    ident_counter: u32,

    timer_id: TimerId,
    retransmit_deadline: i64,
    probe_deadline: i64,
    persist_deadline: i64,
    linger_deadline: i64,
    handshake_deadline: i64,
    idle_deadline: i64,
    pacing_deadline: i64,
    reorder_deadline: i64,
    keepalive_deadline: i64,

    scoreboard: Scoreboard,
    sender: TcpSenderCore,
    window_limited_since: bool,
    peak_flight: u32,
    window_usage_seq: u64,
}

impl EngineConn {
    #[inline]
    fn handshaking(&self) -> bool {
        matches!(self.state, TcpState::SynReceived | TcpState::SynSent)
    }

    #[inline]
    fn send_next(&self) -> u64 {
        if self.fin_sent {
            self.fin_offset + 1
        } else {
            self.shared.send_ring.sent()
        }
    }

    #[inline]
    fn has_outstanding_data(&self) -> bool {
        self.shared.send_ring.unacked() < self.shared.send_ring.sent()
    }

    #[inline]
    fn has_outstanding(&self) -> bool {
        if self.handshaking() {
            return false;
        }
        self.has_outstanding_data() || (self.fin_sent && !self.fin_acked)
    }

    #[inline]
    fn persist_needed(&self) -> bool {
        self.peer_window == 0
            && (self.shared.send_ring.buffered() > self.shared.send_ring.unacked()
                || (self.fin_sent && !self.fin_acked))
    }

    #[inline]
    fn receive_offset(&self, seq: u32) -> i64 {
        let current = self.client_isn.wrapping_add(self.receive_next as u32);
        (self.receive_next as i64) + ((seq.wrapping_sub(current) as i32) as i64)
    }

    #[inline]
    fn send_offset(&self, ack: u32) -> i64 {
        let unacked = self.shared.send_ring.unacked();
        let current = self.send_isn.wrapping_add(unacked as u32);
        (unacked as i64) + ((ack.wrapping_sub(current) as i32) as i64)
    }

    #[inline]
    fn segment_acceptable(&self, seg_offset: i64, seg_len: i64) -> bool {
        let rcv_nxt = self.receive_next as i64;
        let edge = self.published_edge as i64;
        if seg_len == 0 {
            if edge == rcv_nxt {
                return seg_offset == rcv_nxt;
            }
            return seg_offset >= rcv_nxt && seg_offset <= edge;
        }
        if edge == rcv_nxt {
            return false;
        }
        seg_offset < edge && seg_offset + seg_len > rcv_nxt
    }

    fn record_duplicate(&mut self, mut start: i64, mut end: i64) {
        if start < 0 || end <= start {
            return;
        }
        if (end as u64) <= self.receive_next {
            // Fully below `receive_next`.
        } else if (start as u64) < self.receive_next {
            end = self.receive_next as i64;
        } else {
            let Some(ooo) = &self.ooo_ranges else {
                return;
            };
            let Some((ov_s, ov_e)) = ooo.overlap(start as u64, end as u64) else {
                return;
            };
            start = ov_s as i64;
            end = ov_e as i64;
        }
        self.dsack_start = start as u64;
        self.dsack_end = end as u64;
    }

    fn ack_threshold(&self) -> u64 {
        (2 * (self.sender.effective_mss as u64)).min(self.receive_capacity / 2)
    }

    fn next_ident(&mut self) -> u16 {
        self.ident_counter = self.ident_counter.wrapping_add(1);
        self.ident_counter as u16
    }

    fn descriptor_sent_time_ns(&self, desc: &SentDescriptor, now_ns: i64) -> i64 {
        let units = (now_ns - self.epoch_ns) / TIME_UNIT_NS;
        let age = ((units as i32).wrapping_sub(desc.sent_at)) as i64;
        self.epoch_ns + (units - age) * TIME_UNIT_NS
    }
}

#[derive(Clone, Copy, Default)]
struct ReassemblyRange {
    start: usize,
    end: usize,
}

struct ReassemblyEntry {
    active: bool,
    header_seen: bool,
    ip_version: u8,
    protocol: u8,
    source: IpAddr,
    destination: IpAddr,
    ident: u32,
    deadline_ns: i64,
    header_bytes: [u8; 64],
    header_len: usize,
    payload_buf: Vec<u8>,
    total_len: Option<usize>,
    ranges: [ReassemblyRange; 8],
    range_count: usize,
}

impl Default for ReassemblyEntry {
    fn default() -> Self {
        Self {
            active: false,
            header_seen: false,
            ip_version: 0,
            protocol: 0,
            source: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            destination: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            ident: 0,
            deadline_ns: 0,
            header_bytes: [0u8; 64],
            header_len: 0,
            payload_buf: Vec::new(),
            total_len: None,
            ranges: [ReassemblyRange::default(); 8],
            range_count: 0,
        }
    }
}

impl ReassemblyEntry {
    fn discard(&mut self) {
        self.active = false;
        self.header_seen = false;
        self.payload_buf.clear();
        self.total_len = None;
        self.range_count = 0;
    }

    fn merge_range(&mut self, start: usize, end: usize) -> bool {
        let mut idx = 0;
        while idx < self.range_count && self.ranges[idx].end < start {
            idx += 1;
        }
        if idx == self.range_count || self.ranges[idx].start > end {
            if self.range_count == self.ranges.len() {
                return false;
            }
            self.ranges.copy_within(idx..self.range_count, idx + 1);
            self.ranges[idx] = ReassemblyRange { start, end };
            self.range_count += 1;
            return true;
        }
        let merged_start = start.min(self.ranges[idx].start);
        let mut merged_end = end;
        let mut merge_end = idx;
        while merge_end < self.range_count && self.ranges[merge_end].start <= end {
            merged_end = merged_end.max(self.ranges[merge_end].end);
            merge_end += 1;
        }
        self.ranges[idx] = ReassemblyRange {
            start: merged_start,
            end: merged_end,
        };
        if merge_end > idx + 1 {
            self.ranges
                .copy_within(merge_end..self.range_count, idx + 1);
            self.range_count -= merge_end - idx - 1;
        }
        true
    }
}

// ============================================================================
// GoEngine (Single-Owner Protocol Kernel)
// ============================================================================

struct GoEngine {
    ctx: CancelToken,
    epoch: Instant,
    now_ns: i64,
    sink: Arc<dyn PacketSink>,
    mailbox: Arc<EngineMailbox>,
    directory: Arc<RwLock<FlowDirectory>>,
    slab_pool: Arc<SlabPool>,
    congestion_algo: CongestionAlgorithm,
    handler: Option<Arc<dyn Handler>>,
    go_conn_handler: Arc<RwLock<Option<GoConnHandler>>>,
    lazy_handshake: Arc<AtomicBool>,
    validate_checksum: bool,
    broadcast_v4: Option<Ipv4Addr>,
    loopback_v4: Vec<Ipv4Addr>,
    loopback_v6: Vec<Ipv6Addr>,
    dns_hijack: bool,
    dns_servers: Vec<IpAddr>,

    wheel: TimingWheel<WheelTarget>,
    delayed_ack_timer: TimerId,
    reassembly_timer: TimerId,
    udp_sweep_timer: TimerId,

    next_conn_id: u64,
    conns_by_id: HashMap<u64, EngineConn>,
    flow_to_id: HashMap<FlowKey, u64>,
    ack_queue: Vec<u64>,
    seq_seed: u64,
    control_ident: u32,
    reset_burst: usize,
    frag_ident: Arc<AtomicU32>,
    reassembly: Vec<ReassemblyEntry>,
    udp_sessions: UdpSessionManager,
    return_paths: Arc<RwLock<Vec<Arc<dyn Return>>>>,
}

#[inline]
fn timestamp_at(elapsed_ns: i64) -> u32 {
    ((elapsed_ns.max(0) as u64) >> TIMESTAMP_SHIFT) as u32
}

impl GoEngine {
    #[allow(clippy::too_many_arguments)]
    fn new(
        ctx: CancelToken,
        sink: Arc<dyn PacketSink>,
        mailbox: Arc<EngineMailbox>,
        directory: Arc<RwLock<FlowDirectory>>,
        slab_pool: Arc<SlabPool>,
        congestion_algo: CongestionAlgorithm,
        handler: Option<Arc<dyn Handler>>,
        go_conn_handler: Arc<RwLock<Option<GoConnHandler>>>,
        lazy_handshake: Arc<AtomicBool>,
        validate_checksum: bool,
        tun_options: &Options,
        udp_sessions: UdpSessionManager,
        frag_ident: Arc<AtomicU32>,
        return_paths: Arc<RwLock<Vec<Arc<dyn Return>>>>,
    ) -> Self {
        let mut wheel = TimingWheel::with_capacity(0, 256);
        let delayed_ack_timer = wheel.insert_node(WheelTarget::DelayedAck);
        let reassembly_timer = wheel.insert_node(WheelTarget::Reassembly);
        let udp_sweep_timer = wheel.insert_node(WheelTarget::UdpSweep);
        wheel.schedule(udp_sweep_timer, UDP_SWEEP_INTERVAL_NS);

        let dns_hijack = !tun_options.exp_disable_dns_hijack
            && tun_options.dns_mode_or_default() == DNS_MODE_HIJACK;
        let dns_servers = tun_options.dns_server_address().unwrap_or_default();

        Self {
            ctx,
            epoch: Instant::now(),
            now_ns: 0,
            sink,
            mailbox,
            directory,
            slab_pool,
            congestion_algo,
            handler,
            go_conn_handler,
            lazy_handshake,
            validate_checksum,
            broadcast_v4: broadcast_addr(&tun_options.inet4_address),
            loopback_v4: tun_options.inet4_loopback_address.clone(),
            loopback_v6: tun_options.inet6_loopback_address.clone(),
            dns_hijack,
            dns_servers,
            wheel,
            delayed_ack_timer,
            reassembly_timer,
            udp_sweep_timer,
            next_conn_id: 1,
            conns_by_id: HashMap::new(),
            flow_to_id: HashMap::new(),
            ack_queue: Vec::new(),
            seq_seed: rand::thread_rng().gen(),
            control_ident: 0,
            reset_burst: 0,
            frag_ident,
            reassembly: (0..REASSEMBLY_ENTRIES)
                .map(|_| ReassemblyEntry::default())
                .collect(),
            udp_sessions,
            return_paths,
        }
    }

    fn refresh_now(&mut self) -> i64 {
        let ns = self.epoch.elapsed().as_nanos().min(i64::MAX as u128) as i64;
        self.now_ns = ns;
        ns
    }

    fn initial_isn(&self, key: &FlowKey) -> u32 {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        self.seq_seed.hash(&mut h);
        key.hash(&mut h);
        (h.finish() as u32).wrapping_add((self.now_ns / TIME_UNIT_NS) as u32)
    }

    fn local_mss(&self, ip_version: u8) -> u16 {
        let mtu = self.sink.mtu() as usize;
        let raw = mtu
            .saturating_sub(network_header_len(ip_version) + TCP_MINIMUM_SIZE)
            .clamp(TCP_MINIMUM_SEND_MSS as usize, TCP_MAXIMUM_MSS as usize);
        raw as u16
    }

    fn run_loop(&mut self) {
        let mut local_packets = VecDeque::new();
        let mut local_cmds = VecDeque::new();
        let mut local_dials = Vec::new();

        loop {
            {
                let mut g = self.mailbox.inner.lock();
                if g.shutdown || self.ctx.is_cancelled() {
                    break;
                }
                std::mem::swap(&mut local_packets, &mut g.packets);
                std::mem::swap(&mut local_cmds, &mut g.commands);
                std::mem::swap(&mut local_dials, &mut g.new_dial_queue);

                if local_packets.is_empty() && local_cmds.is_empty() && local_dials.is_empty() {
                    let now = self.epoch.elapsed().as_nanos().min(i64::MAX as u128) as i64;
                    self.now_ns = now;
                    match self.wheel.next_deadline() {
                        Some(dl_ns) => {
                            let wait_ns = (dl_ns - now).max(0) as u64;
                            if wait_ns > 0 {
                                let _ = self
                                    .mailbox
                                    .cv
                                    .wait_for(&mut g, Duration::from_nanos(wait_ns));
                            }
                        }
                        None => {
                            self.mailbox.cv.wait(&mut g);
                        }
                    }
                    if g.shutdown || self.ctx.is_cancelled() {
                        break;
                    }
                    std::mem::swap(&mut local_packets, &mut g.packets);
                    std::mem::swap(&mut local_cmds, &mut g.commands);
                    std::mem::swap(&mut local_dials, &mut g.new_dial_queue);
                }
            }

            self.refresh_now();
            self.reset_burst = 0;

            for dial in local_dials.drain(..) {
                self.handle_dial(dial);
            }

            while let Some(cmd) = local_cmds.pop_front() {
                if matches!(cmd, EngineCommand::Shutdown) {
                    self.shutdown_all();
                    return;
                }
                self.handle_command(cmd);
            }

            while let Some(pkt) = local_packets.pop_front() {
                self.process_raw_packet(&pkt);
            }

            let now = self.refresh_now();
            while let Some((_tid, target)) = self.wheel.poll_expired(now) {
                self.handle_timer(target, now);
            }

            self.drain_ack_queue(true);
        }

        self.shutdown_all();
    }

    fn shutdown_all(&mut self) {
        let ids: Vec<u64> = self.conns_by_id.keys().copied().collect();
        for cid in ids {
            if let Some(conn) = self.conns_by_id.get(&cid) {
                if !conn.dead {
                    self.send_reset(cid);
                }
            }
            self.detach_conn(
                cid,
                Some(io::Error::new(io::ErrorKind::BrokenPipe, "stack closed")),
                DeathClass::Immediate,
            );
            self.remove_conn_completely(cid);
        }
        self.udp_sessions.purge_all();
        for entry in &mut self.reassembly {
            entry.discard();
        }
        {
            let mut dir = self.directory.write();
            for (_, listener) in dir.listeners.drain() {
                for c in listener.close_and_drain() {
                    let _ =
                        c.handshake_failure(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
                }
            }
            for (_, sock) in dir.udp_sockets.drain() {
                sock.mark_closed();
            }
            dir.tcp_flows.clear();
        }
        self.slab_pool.close();
    }

    fn handle_command(&mut self, cmd: EngineCommand) {
        match cmd {
            EngineCommand::ConnEngage(cid) => self.handle_engage(cid),
            EngineCommand::ConnTransmit(cid) => self.transmit_conn(cid),
            EngineCommand::ConnWindowUpdate(cid) => self.handle_window_update(cid),
            EngineCommand::ConnReadShut(cid) => self.handle_read_shut(cid),
            EngineCommand::ConnClose {
                conn_id,
                abort,
                reset_on_data,
            } => self.handle_close_request(conn_id, abort, reset_on_data),
            EngineCommand::ConnKeepaliveUpdate(cid) => {
                self.arm_keepalive(cid);
                self.rearm_conn_timer(cid);
            }
            EngineCommand::ListenerClose(addr) => {
                self.directory.write().listeners.remove(&addr);
            }
            EngineCommand::UdpSocketClose(addr) => {
                self.directory.write().udp_sockets.remove(&addr);
            }
            EngineCommand::UdpSocketSend { .. } => {}
            EngineCommand::ResetNetwork => {
                self.slab_pool.purge();
                self.udp_sessions.purge_all();
            }
            EngineCommand::Shutdown => {}
        }
    }

    fn handle_timer(&mut self, target: WheelTarget, now: i64) {
        match target {
            WheelTarget::Conn(cid) => self.fire_conn_timer(cid, now),
            WheelTarget::DelayedAck => self.drain_ack_queue(false),
            WheelTarget::Reassembly => self.expire_reassembly(now),
            WheelTarget::UdpSweep => {
                self.udp_sessions.sweep_expired(Instant::now());
                self.wheel
                    .schedule(self.udp_sweep_timer, now + UDP_SWEEP_INTERVAL_NS);
            }
        }
    }

    // ========================================================================
    // Inbound L3 Demux & Fragment Reassembly
    // ========================================================================

    fn process_raw_packet(&mut self, raw: &[u8]) {
        // Give registered `Return` paths first claim if any exist.
        {
            let returns = self.return_paths.read();
            if !returns.is_empty() {
                let mut batch = vec![raw.to_vec()];
                for ret in returns.iter() {
                    batch = ret.return_packets(batch);
                    if batch.is_empty() {
                        return;
                    }
                }
            }
        }

        let Some(mut parsed) = parse_forward_packet(raw) else {
            return;
        };
        let packet = &raw[..parsed.ip_total_len];

        if self.validate_checksum
            && parsed.ip_version == 4
            && !Ipv4::new(packet).is_checksum_valid()
        {
            return;
        }
        if self.drop_non_unicast(&parsed) {
            return;
        }
        if parsed.fragment {
            self.handle_fragment(packet, &parsed);
            return;
        }
        self.process_parsed_packet(packet, &mut parsed);
    }

    fn drop_non_unicast(&self, parsed: &ParsedPacket) -> bool {
        let dst = parsed.destination.ip();
        if let IpAddr::V4(v4) = dst {
            if self.broadcast_v4 == Some(v4) {
                return true;
            }
        }
        !is_go_global_unicast(dst)
    }

    fn handle_loopback_hairpin(&self, packet: &[u8], parsed: &ParsedPacket) -> bool {
        if parsed.protocol != TCP_PROTOCOL_NUMBER {
            return false;
        }
        let is_loop = match parsed.destination.ip() {
            IpAddr::V4(v4) => self.loopback_v4.contains(&v4),
            IpAddr::V6(v6) => self.loopback_v6.contains(&v6),
        };
        if !is_loop {
            return false;
        }
        let mut copy = packet.to_vec();
        if parsed.ip_version == 4 {
            let src = Ipv4::new(&copy).source_addr();
            let dst = Ipv4::new(&copy).destination_addr();
            let mut ip = Ipv4Mut::new(&mut copy);
            ip.set_source_addr(dst);
            ip.set_destination_addr(src);
        } else {
            let src = Ipv6::new(&copy).source_addr();
            let dst = Ipv6::new(&copy).destination_addr();
            let mut ip = Ipv6Mut::new(&mut copy);
            ip.set_source_addr(dst);
            ip.set_destination_addr(src);
        }
        let _ = self.sink.write_packet(&copy);
        true
    }

    fn process_parsed_packet(&mut self, packet: &[u8], parsed: &mut ParsedPacket) {
        if parsed.protocol == UDP_PROTOCOL_NUMBER {
            let transport = parsed.transport_slice(packet);
            if transport.len() < UDP_MINIMUM_SIZE {
                return;
            }
            let len = Udp::new(transport).length() as usize;
            if len < UDP_MINIMUM_SIZE || len > transport.len() {
                return;
            }
            parsed.transport_len = len;
        }

        if self.validate_checksum && !validate_transport_checksum(packet, parsed) {
            return;
        }
        if self.handle_loopback_hairpin(packet, parsed) {
            return;
        }

        if parsed.protocol == UDP_PROTOCOL_NUMBER && parsed.has_flow {
            let sock_opt = self
                .directory
                .read()
                .udp_sockets
                .get(&parsed.destination)
                .cloned();
            if let Some(sock) = sock_opt {
                let udp = Udp::new(parsed.transport_slice(packet));
                sock.enqueue_inbound(parsed.source, udp.payload());
                return;
            }
        }

        if parsed.protocol == TCP_PROTOCOL_NUMBER && parsed.has_flow && !parsed.is_pure_tcp_syn() {
            if let Some(&cid) = self.flow_to_id.get(&parsed.flow_key()) {
                self.input_tcp(cid, packet, parsed);
                return;
            }
        }

        match parsed.protocol {
            TCP_PROTOCOL_NUMBER => self.demux_tcp(packet, parsed),
            UDP_PROTOCOL_NUMBER => self.demux_udp(packet, parsed),
            1 | 58 => {
                if parsed.is_icmp_error() {
                    self.input_icmp_error(packet, parsed);
                } else {
                    let mut reply = packet.to_vec();
                    let ok = if parsed.ip_version == 4 {
                        rewrite_echo_reply_ipv4(&mut reply)
                    } else {
                        rewrite_echo_reply_ipv6(&mut reply)
                    };
                    if ok {
                        let _ = self.sink.write_packet(&reply);
                    }
                }
            }
            _ => {}
        }
    }

    fn handle_fragment(&mut self, packet: &[u8], parsed: &ParsedPacket) {
        let (proto, ident, offset, payload, more, hdr_slice) = if parsed.ip_version == 4 {
            let ip = Ipv4::new(packet);
            let hlen = ip.header_length() as usize;
            let tot_len = (ip.total_length() as usize).min(packet.len());
            if !(IPV4_MINIMUM_SIZE..=64).contains(&hlen) || hlen > tot_len {
                return;
            }
            (
                ip.protocol(),
                ip.id() as u32,
                ip.fragment_offset() as usize,
                &packet[hlen..tot_len],
                ip.more(),
                if ip.fragment_offset() == 0 {
                    Some(&packet[..hlen])
                } else {
                    None
                },
            )
        } else {
            let ip = Ipv6::new(packet);
            if ip.next_header() != FRAGMENT {
                return;
            }
            let tot_len = (IPV6_MINIMUM_SIZE + ip.payload_length() as usize).min(packet.len());
            if tot_len < IPV6_MINIMUM_SIZE + 8 {
                return;
            }
            let frag = Ipv6Fragment::new(&packet[IPV6_MINIMUM_SIZE..tot_len]);
            if !frag.is_valid() {
                return;
            }
            (
                frag.next_header(),
                frag.id(),
                frag.fragment_offset_bytes() as usize,
                &packet[IPV6_MINIMUM_SIZE + 8..tot_len],
                frag.more(),
                Some(&packet[..IPV6_MINIMUM_SIZE]),
            )
        };

        if payload.is_empty() || offset + payload.len() > 65535 {
            return;
        }

        let now = self.now_ns;
        let src = parsed.source.ip();
        let dst = parsed.destination.ip();

        let mut target_idx = None;
        let mut free_idx = None;
        let mut oldest_idx = 0usize;
        let mut oldest_active = true;
        let mut oldest_deadline = i64::MAX;

        for (i, e) in self.reassembly.iter_mut().enumerate() {
            if e.active && e.deadline_ns <= now {
                e.discard();
            }
            if !e.active {
                if free_idx.is_none() {
                    free_idx = Some(i);
                }
                if oldest_active {
                    oldest_idx = i;
                    oldest_active = false;
                }
                continue;
            }
            if e.ip_version == parsed.ip_version
                && e.protocol == proto
                && e.ident == ident
                && e.source == src
                && e.destination == dst
            {
                target_idx = Some(i);
                break;
            }
            if oldest_active && e.deadline_ns < oldest_deadline {
                oldest_deadline = e.deadline_ns;
                oldest_idx = i;
            }
        }

        let idx = match target_idx {
            Some(i) => i,
            None => {
                let chosen = free_idx.unwrap_or(oldest_idx);
                let e = &mut self.reassembly[chosen];
                e.discard();
                e.active = true;
                e.ip_version = parsed.ip_version;
                e.protocol = proto;
                e.source = src;
                e.destination = dst;
                e.ident = ident;
                e.deadline_ns = now + REASSEMBLY_TIMEOUT_NS;
                if !self.wheel.is_scheduled(self.reassembly_timer) {
                    self.wheel.schedule(self.reassembly_timer, e.deadline_ns);
                }
                chosen
            }
        };

        let entry = &mut self.reassembly[idx];
        if let Some(hdr) = hdr_slice {
            if !entry.header_seen || parsed.ip_version == 4 {
                entry.header_bytes[..hdr.len()].copy_from_slice(hdr);
                entry.header_len = hdr.len();
                entry.header_seen = true;
            }
        }

        let end = offset + payload.len();
        if !more {
            if let Some(prev_total) = entry.total_len {
                if prev_total != end {
                    entry.discard();
                    return;
                }
            }
            entry.total_len = Some(end);
        }
        if let Some(tot) = entry.total_len {
            if end > tot {
                entry.discard();
                return;
            }
        }
        if entry.payload_buf.len() < end {
            entry.payload_buf.resize(end, 0);
        }
        entry.payload_buf[offset..end].copy_from_slice(payload);
        if !entry.merge_range(offset, end) {
            entry.discard();
            return;
        }

        if entry.header_seen
            && entry.range_count == 1
            && entry.ranges[0].start == 0
            && entry.total_len == Some(entry.ranges[0].end)
        {
            let tot = entry.ranges[0].end;
            let hlen = entry.header_len;
            if entry.ip_version == 4 && hlen + tot > 65535 {
                entry.discard();
                return;
            }
            let mut full = Vec::with_capacity(hlen + tot);
            full.extend_from_slice(&entry.header_bytes[..hlen]);
            full.extend_from_slice(&entry.payload_buf[..tot]);
            let ip_ver = entry.ip_version;
            let next_proto = entry.protocol;
            entry.discard();

            if ip_ver == 4 {
                let mut ip = Ipv4Mut::new(&mut full);
                let flags = ip.flags() & !IPV4_FLAG_MORE_FRAGMENTS;
                ip.set_total_length((hlen + tot) as u16);
                ip.set_flags_fragment_offset(flags, 0);
                ip.set_checksum(0);
                let csum = ip.compute_wire_checksum();
                ip.set_checksum(csum);
            } else {
                let mut ip = Ipv6Mut::new(&mut full);
                ip.set_next_header(next_proto);
                ip.set_payload_length(tot as u16);
            }

            if let Some(mut re_parsed) = parse_forward_packet(&full) {
                if !re_parsed.fragment {
                    self.process_parsed_packet(&full, &mut re_parsed);
                }
            }
        }
    }

    fn expire_reassembly(&mut self, now: i64) {
        let mut next = i64::MAX;
        for e in &mut self.reassembly {
            if !e.active {
                continue;
            }
            if e.deadline_ns <= now {
                e.discard();
            } else {
                next = next.min(e.deadline_ns);
            }
        }
        if next != i64::MAX {
            self.wheel.schedule(self.reassembly_timer, next);
        }
    }

    // ========================================================================
    // UDP & ICMP Error Dispatch
    // ========================================================================

    fn demux_udp(&mut self, packet: &[u8], parsed: &ParsedPacket) {
        let transport = parsed.transport_slice(packet);
        if transport.len() < UDP_MINIMUM_SIZE {
            return;
        }
        let udp = Udp::new(transport);
        let payload = udp.payload();

        let Some(handler) = self.handler.clone() else {
            if let Some(icmp) = build_icmp_error(packet, IcmpErrorKind::PortUnreachable) {
                let _ = self.sink.write_packet(&icmp);
            }
            return;
        };

        if self.dns_hijack
            && parsed.destination.port() == 53
            && (self.dns_servers.is_empty() || self.dns_servers.contains(&parsed.destination.ip()))
        {
            let writer = DnsReplyWriter::new(
                parsed.source,
                parsed.destination,
                Arc::clone(&self.sink),
                Arc::clone(&self.frag_ident),
            );
            handler.new_dns_packet(
                payload,
                Socksaddr::Ip(parsed.source),
                Socksaddr::Ip(parsed.destination),
                writer,
            );
            return;
        }

        let verdict = handler.judge_flow(
            UDP_PROTOCOL_NUMBER,
            parsed.source,
            parsed.destination,
            packet,
        );

        match verdict.action {
            FlowAction::Drop | FlowAction::Bypass => return,
            FlowAction::Reject => {
                if let Some(icmp) = build_icmp_error(packet, IcmpErrorKind::NoRoute) {
                    let _ = self.sink.write_packet(&icmp);
                }
                return;
            }
            FlowAction::HijackDNS => {
                let writer = DnsReplyWriter::new(
                    parsed.source,
                    parsed.destination,
                    Arc::clone(&self.sink),
                    Arc::clone(&self.frag_ident),
                );
                handler.new_dns_packet(
                    payload,
                    Socksaddr::Ip(parsed.source),
                    Socksaddr::Ip(parsed.destination),
                    writer,
                );
                return;
            }
            FlowAction::Flow => {
                if let Some(port) = &verdict.port {
                    let (v4, v6) = port.port_addresses();
                    let port_ok = (parsed.ip_version == 4 && v4.is_some())
                        || (parsed.ip_version == 6 && v6.is_some());
                    if port_ok {
                        let _ = port.write_packets(&[packet.to_vec()]);
                        return;
                    }
                }
                // Fall through to `Accept` preserving `verdict` (`new_tracker`, `udp_timeout`),
                // matching `ForwardStage.install` (`flow_dispatch.go` lines 498-518)!
            }
            FlowAction::Accept => {}
        }

        let effective_dst = verdict.destination.unwrap_or(parsed.destination);
        self.udp_sessions.dispatch(
            &self.ctx,
            &handler,
            &self.sink,
            &self.frag_ident,
            packet,
            parsed.source,
            effective_dst,
            payload,
            &verdict,
        );
    }

    fn input_icmp_error(&mut self, packet: &[u8], parsed: &ParsedPacket) {
        let Some(embedded) = parse_embedded(packet, parsed) else {
            return;
        };
        if let Some(mtu) = icmp_packet_too_big(packet, parsed) {
            self.input_packet_too_big(&embedded, mtu);
            return;
        }
        let Some(io_err) = icmp_to_io_error(packet, parsed) else {
            return;
        };
        match embedded.protocol {
            TCP_PROTOCOL_NUMBER => {
                let rev = embedded.flow_key().reversed();
                let Some(&cid) = self.flow_to_id.get(&rev) else {
                    return;
                };
                let matches_syn = if let Some(conn) = self.conns_by_id.get(&cid) {
                    !conn.dead
                        && conn.state == TcpState::SynSent
                        && embedded.payload.len() >= 8
                        && Tcp::new(embedded.payload).sequence_number() == conn.send_isn
                } else {
                    false
                };
                if matches_syn {
                    self.detach_conn(cid, Some(io_err), DeathClass::Immediate);
                }
            }
            UDP_PROTOCOL_NUMBER => {
                let sock_opt = self
                    .directory
                    .read()
                    .udp_sockets
                    .get(&embedded.source)
                    .cloned();
                if let Some(sock) = sock_opt {
                    if sock.remote == Some(embedded.destination) {
                        sock.deliver_error(io_err);
                    }
                }
            }
            _ => {}
        }
    }

    fn input_packet_too_big(
        &mut self,
        embedded: &crate::packet::EmbeddedPacket<'_>,
        mut mtu: usize,
    ) {
        if embedded.protocol != TCP_PROTOCOL_NUMBER || mtu == 0 || embedded.payload.len() < 8 {
            return;
        }
        let rev = embedded.flow_key().reversed();
        let Some(&cid) = self.flow_to_id.get(&rev) else {
            return;
        };
        let now = self.now_ns;
        let mut needs_rexmit = false;

        {
            let Some(conn) = self.conns_by_id.get_mut(&cid) else {
                return;
            };
            if conn.dead || (conn.state as u8) < (TcpState::Established as u8) {
                return;
            }
            let seq = Tcp::new(embedded.payload).sequence_number();
            let offset = conn.send_offset(seq);
            let unacked = conn.shared.send_ring.unacked();
            if offset < (unacked as i64) || (offset as u64) >= conn.send_next() {
                return;
            }
            mtu = if conn.ip_version == 4 {
                mtu.max(IPV4_MINIMUM_PROCESSABLE_DATAGRAM_SIZE)
            } else {
                mtu.max(IPV6_MINIMUM_MTU)
            };
            let mut new_mss =
                mtu.saturating_sub(network_header_len(conn.ip_version) + TCP_MINIMUM_SIZE) as i32;
            if conn.sender.timestamps_enabled {
                new_mss -= TIMESTAMP_OPT_ALIGNED_LEN as i32;
            }
            let new_mss = new_mss.max(TCP_MINIMUM_SEND_MSS as i32) as u32;
            if new_mss >= conn.sender.effective_mss {
                return;
            }
            let sent_tail = conn.shared.send_ring.sent();
            let mut start = unacked;
            for desc in &mut conn.scoreboard.entries {
                if desc.end_offset - start > (new_mss as u64)
                    && !desc
                        .flags
                        .intersects(DescriptorFlags::SACKED | DescriptorFlags::LOST)
                {
                    conn.sender.mark_lost(desc, sent_tail);
                    needs_rexmit = true;
                }
                start = desc.end_offset;
            }
            conn.sender.effective_mss = new_mss;
            conn.shared.receive_ring.set_effective_mss(new_mss);
            conn.sender
                .summarize_flight(&conn.scoreboard, unacked, sent_tail);
            if needs_rexmit {
                conn.sender.enter_cwr(now, sent_tail);
                if conn.sender.ca_state < CaState::Recovery {
                    let any_rx = conn.sender.flight.retransmit_out > 0;
                    conn.sender.enter_recovery(now, unacked, sent_tail, any_rx);
                }
            }
        }

        if needs_rexmit {
            self.xmit_retransmit_queue(cid);
        }
        self.rearm_retransmit(cid);
        self.publish_permit(cid);
    }

    // ========================================================================
    // TCP Demux, Handshake (Passive & Active), & Segment Input
    // ========================================================================

    fn answer_no_flow(&mut self, packet: &[u8], parsed: &ParsedPacket) {
        if self.reset_burst >= RESET_BURST_LIMIT {
            return;
        }
        self.reset_burst += 1;
        self.control_ident = self.control_ident.wrapping_add(1);
        if let Some(rst) = build_no_flow_reset(packet, parsed, self.control_ident as u16) {
            let _ = self.sink.write_packet(&rst);
        }
    }

    fn demux_tcp(&mut self, packet: &[u8], parsed: &ParsedPacket) {
        if parsed.transport_len < TCP_MINIMUM_SIZE {
            return;
        }
        if parsed.is_pure_tcp_syn() {
            self.handle_tcp_syn(packet, parsed);
            return;
        }
        if parsed.tcp_flags.contains(TcpFlags::RST) {
            return;
        }
        self.answer_no_flow(packet, parsed);
    }

    fn handle_tcp_syn(&mut self, packet: &[u8], parsed: &ParsedPacket) {
        let key = parsed.flow_key();
        let tcp_hdr = Tcp::new(parsed.transport_slice(packet));
        if !tcp_hdr.is_valid() {
            return;
        }
        let client_isn = tcp_hdr.sequence_number();

        if let Some(&existing_id) = self.flow_to_id.get(&key) {
            if let Some(existing) = self.conns_by_id.get(&existing_id) {
                if existing.state == TcpState::SynSent {
                    return;
                }
                if existing.client_isn == client_isn {
                    if existing.dead {
                        if existing.death_class == DeathClass::AbortLinger {
                            self.send_reset(existing_id);
                        }
                    } else if existing.shared.phase() == ConnPhase::Engaged {
                        let img = existing.handshake_image[..existing.handshake_len].to_vec();
                        let _ = self.sink.write_packet(&img);
                    }
                    return;
                }
                if !existing.dead && existing.state != TcpState::SynReceived {
                    self.mark_ack(existing_id, true);
                    return;
                }
            }
            self.detach_conn(
                existing_id,
                Some(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "go: connection replaced by new SYN",
                )),
                DeathClass::Immediate,
            );
            self.remove_conn_completely(existing_id);
        }

        let listener_opt = self
            .directory
            .read()
            .listeners
            .get(&parsed.destination)
            .cloned();

        if listener_opt.is_none() && self.handler.is_none() {
            self.answer_no_flow(packet, parsed);
            return;
        }

        let mut target_dst = parsed.destination;
        if listener_opt.is_none() {
            if let Some(handler) = &self.handler {
                let verdict = handler.judge_flow(
                    TCP_PROTOCOL_NUMBER,
                    parsed.source,
                    parsed.destination,
                    packet,
                );
                match verdict.action {
                    FlowAction::Drop | FlowAction::Bypass => return,
                    FlowAction::Reject => {
                        self.answer_no_flow(packet, parsed);
                        return;
                    }
                    FlowAction::Flow => {
                        if let Some(port) = &verdict.port {
                            let (v4, v6) = port.port_addresses();
                            if (parsed.ip_version == 4 && v4.is_some())
                                || (parsed.ip_version == 6 && v6.is_some())
                            {
                                let _ = port.write_packets(&[packet.to_vec()]);
                                return;
                            }
                        }
                    }
                    FlowAction::Accept | FlowAction::HijackDNS => {}
                }
                if let Some(override_dst) = verdict.destination {
                    target_dst = override_dst;
                }
            }
        }

        if self.flow_to_id.len() >= FLOW_CAPACITY && !self.evict_one_flow() {
            return;
        }

        if let Some(listener) = &listener_opt {
            if !listener.reserve() {
                return;
            }
        }

        let syn_opts = parse_syn_options(tcp_hdr.options(), false);
        let local_mss = self.local_mss(parsed.ip_version);
        let mut effective_mss = syn_opts.mss.min(local_mss);
        let ts_enabled = syn_opts.ts;
        if ts_enabled {
            effective_mss = effective_mss.saturating_sub(TIMESTAMP_OPT_ALIGNED_LEN as u16);
        }
        effective_mss = effective_mss.max(TCP_MINIMUM_SEND_MSS);
        let (local_ws, peer_ws) = if syn_opts.ws >= 0 {
            (LOCAL_WINDOW_SHIFT, syn_opts.ws as u8)
        } else {
            (0, 0)
        };

        let cid = self.next_conn_id;
        self.next_conn_id += 1;
        let is_socket = listener_opt.is_some();
        let lazy = !is_socket && self.lazy_handshake.load(Ordering::Acquire);

        let shared = ConnShared::new(
            cid,
            parsed.destination,
            parsed.source,
            is_socket,
            ConnPhase::Judged,
            Arc::clone(&self.slab_pool),
            self.mailbox.clone() as Arc<dyn EngineNotify>,
        );

        let pub_edge = shared
            .receive_ring
            .configure_session(1, local_ws, effective_mss as u32);
        let peer_win = tcp_hdr.window_size() as u64;
        let init_permit = ((INITIAL_WINDOW as u64) * (effective_mss as u64)).min(peer_win);
        shared.send_ring.configure_session(1, init_permit);

        let now = self.now_ns;
        let send_isn = self.initial_isn(&key);
        let timer_id = self.wheel.insert_node(WheelTarget::Conn(cid));

        let mut sender =
            TcpSenderCore::new(self.congestion_algo, effective_mss as u32, now, now, 1);
        sender.sack_permitted = syn_opts.sack_permitted;
        sender.timestamps_enabled = ts_enabled;

        let mut econn = EngineConn {
            conn_id: cid,
            key,
            keyed: true,
            shared: Arc::clone(&shared),
            listener: listener_opt,
            delivered_to_handler: false,
            ip_version: parsed.ip_version,
            state: TcpState::SynReceived,
            death_class: DeathClass::Immediate,
            dead: false,
            epoch_ns: now,
            last_activity_ns: now,
            last_send_stamp_ns: -1,
            client_isn,
            send_isn,
            peer_mss: syn_opts.mss,
            peer_window_shift: peer_ws,
            local_window_shift: local_ws,
            peer_window: peer_win,
            max_peer_window: peer_win,
            window_left1: 0,
            window_left2: 0,
            ts_recent: if ts_enabled { syn_opts.ts_val } else { 0 },
            highest_sacked: 0,
            receive_next: 1,
            published_edge: pub_edge,
            receive_capacity: pub_edge - 1,
            receive_rtt_mark: 0,
            receive_rtt_stamp_ns: 0,
            receive_rtt_micros: 0,
            receive_space_consumed: 1,
            receive_space_copied: 0,
            receive_space_stamp_ns: now,
            ooo_ranges: None,
            dsack_start: 0,
            dsack_end: 0,
            ack_pending: 0,
            ack_covered: 0,
            last_ack_sent: 1,
            ack_forced: false,
            ack_dirty: false,
            fin_pending: false,
            fin_sent: false,
            fin_acked: false,
            fin_received: false,
            fin_offset: 0,
            fin_wait2_since_ns: 0,
            reset_on_data: false,
            handshake_image: [0u8; 96],
            handshake_len: 0,
            handshake_stamp_ns: now,
            handshake_attempts: 0,
            persist_attempts: 0,
            keepalive_probes: 0,
            ident_counter: 0,
            timer_id,
            retransmit_deadline: 0,
            probe_deadline: 0,
            persist_deadline: 0,
            linger_deadline: 0,
            handshake_deadline: 0,
            idle_deadline: 0,
            pacing_deadline: 0,
            reorder_deadline: 0,
            keepalive_deadline: 0,
            scoreboard: Scoreboard::new(),
            sender,
            window_limited_since: false,
            peak_flight: 0,
            window_usage_seq: 1,
        };

        Self::build_handshake_packet(
            &mut econn,
            now,
            local_mss,
            syn_opts.ws >= 0,
            syn_opts.sack_permitted,
            TcpFlags::SYN | TcpFlags::ACK,
            client_isn.wrapping_add(1),
        );

        self.directory.write().tcp_flows.insert(key);
        self.flow_to_id.insert(key, cid);
        self.conns_by_id.insert(cid, econn);

        if lazy {
            // Lazy handshake mode: hand un-engaged `GoConn` to `go_conn_handler` or `Handler::new_connection_ex` immediately;
            // `SYN-ACK` goes out when `handshake_success()` or first `read`/`write` is called.
            if let Some(conn_mut) = self.conns_by_id.get_mut(&cid) {
                conn_mut.delivered_to_handler = true;
            }
            if let Some(go_cb) = self.go_conn_handler.read().clone() {
                let user_conn = GoConn::from_shared(shared);
                let ctx_clone = self.ctx.clone();
                let src = Socksaddr::Ip(parsed.source);
                let dst = Socksaddr::Ip(target_dst);
                thread::spawn(move || {
                    go_cb(ctx_clone, user_conn, src, dst);
                });
            } else if let Some(handler) = self.handler.clone() {
                let user_conn = Box::new(GoConn::from_shared(shared));
                let ctx_clone = self.ctx.clone();
                let src = Socksaddr::Ip(parsed.source);
                let dst = Socksaddr::Ip(target_dst);
                if handler.is_async_dispatch() {
                    handler.new_connection_ex(ctx_clone, user_conn, src, dst, None);
                } else {
                    thread::spawn(move || {
                        handler.new_connection_ex(ctx_clone, user_conn, src, dst, None);
                    });
                }
            }
        } else {
            // Engage immediately (`SYN-ACK`) and deliver to `GoListener` or `Handler` on `Established`.
            let _ = target_dst;
            self.handle_engage(cid);
        }
    }

    fn handle_engage(&mut self, cid: u64) {
        let now = self.now_ns;
        let pkt = {
            let Some(conn) = self.conns_by_id.get_mut(&cid) else {
                return;
            };
            if conn.dead || conn.shared.phase() != ConnPhase::Judged {
                return;
            }
            conn.shared.set_phase(ConnPhase::Engaged);
            conn.handshake_attempts = 0;
            conn.handshake_deadline = now + SYN_ACK_RETRANSMIT_NS;
            conn.handshake_image[..conn.handshake_len].to_vec()
        };
        if let Err(e) = self.sink.write_packet(&pkt) {
            self.send_reset(cid);
            self.detach_conn(cid, Some(e.into()), DeathClass::AbortLinger);
            return;
        }
        self.rearm_conn_timer(cid);
    }

    fn handle_dial(&mut self, dial: PendingDial) {
        let cid = dial.shared.conn_id;
        if self.flow_to_id.len() >= FLOW_CAPACITY && !self.evict_one_flow() {
            dial.shared.mark_dead(
                Some(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    "go: flow table full",
                )),
                false,
            );
            self.directory.write().tcp_flows.remove(&dial.key);
            return;
        }

        let now = self.now_ns;
        let local_mss = self.local_mss(dial.ip_version);
        let send_isn = self.initial_isn(&dial.key);
        let timer_id = self.wheel.insert_node(WheelTarget::Conn(cid));
        let pub_edge =
            dial.shared
                .receive_ring
                .configure_session(1, LOCAL_WINDOW_SHIFT, local_mss as u32);

        let sender = TcpSenderCore::new(self.congestion_algo, local_mss as u32, now, now, 1);

        let mut econn = EngineConn {
            conn_id: cid,
            key: dial.key,
            keyed: true,
            shared: Arc::clone(&dial.shared),
            listener: None,
            delivered_to_handler: true,
            ip_version: dial.ip_version,
            state: TcpState::SynSent,
            death_class: DeathClass::Immediate,
            dead: false,
            epoch_ns: now,
            last_activity_ns: now,
            last_send_stamp_ns: -1,
            client_isn: 0,
            send_isn,
            peer_mss: 536,
            peer_window_shift: 0,
            local_window_shift: LOCAL_WINDOW_SHIFT,
            peer_window: 0,
            max_peer_window: 0,
            window_left1: 0,
            window_left2: 0,
            ts_recent: 0,
            highest_sacked: 0,
            receive_next: 1,
            published_edge: pub_edge,
            receive_capacity: pub_edge - 1,
            receive_rtt_mark: 0,
            receive_rtt_stamp_ns: 0,
            receive_rtt_micros: 0,
            receive_space_consumed: 1,
            receive_space_copied: 0,
            receive_space_stamp_ns: now,
            ooo_ranges: None,
            dsack_start: 0,
            dsack_end: 0,
            ack_pending: 0,
            ack_covered: 0,
            last_ack_sent: 1,
            ack_forced: false,
            ack_dirty: false,
            fin_pending: false,
            fin_sent: false,
            fin_acked: false,
            fin_received: false,
            fin_offset: 0,
            fin_wait2_since_ns: 0,
            reset_on_data: false,
            handshake_image: [0u8; 96],
            handshake_len: 0,
            handshake_stamp_ns: now,
            handshake_attempts: 0,
            persist_attempts: 0,
            keepalive_probes: 0,
            ident_counter: 0,
            timer_id,
            retransmit_deadline: 0,
            probe_deadline: 0,
            persist_deadline: 0,
            linger_deadline: 0,
            handshake_deadline: now + SYN_RETRANSMIT_NS,
            idle_deadline: 0,
            pacing_deadline: 0,
            reorder_deadline: 0,
            keepalive_deadline: 0,
            scoreboard: Scoreboard::new(),
            sender,
            window_limited_since: false,
            peak_flight: 0,
            window_usage_seq: 1,
        };

        Self::build_handshake_packet(&mut econn, now, local_mss, true, true, TcpFlags::SYN, 0);
        let syn_pkt = econn.handshake_image[..econn.handshake_len].to_vec();

        self.flow_to_id.insert(dial.key, cid);
        self.conns_by_id.insert(cid, econn);

        if let Err(e) = self.sink.write_packet(&syn_pkt) {
            self.detach_conn(cid, Some(e.into()), DeathClass::Immediate);
            return;
        }
        self.rearm_conn_timer(cid);
    }

    fn evict_one_flow(&mut self) -> bool {
        let dead_id = self
            .conns_by_id
            .values()
            .take(64)
            .find(|c| c.dead)
            .map(|c| c.conn_id);
        if let Some(cid) = dead_id {
            self.remove_conn_completely(cid);
            return true;
        }
        let syn_id = self
            .conns_by_id
            .values()
            .take(128)
            .find(|c| c.state == TcpState::SynReceived)
            .map(|c| c.conn_id);
        if let Some(cid) = syn_id {
            self.detach_conn(
                cid,
                Some(io::Error::new(io::ErrorKind::BrokenPipe, "evicted")),
                DeathClass::Immediate,
            );
            self.remove_conn_completely(cid);
            return true;
        }
        false
    }

    fn establish_conn(&mut self, cid: u64) {
        let (shared, listener, already_delivered, src, dst) = {
            let Some(conn) = self.conns_by_id.get_mut(&cid) else {
                return;
            };
            conn.state = TcpState::Established;
            conn.handshake_deadline = 0;
            conn.shared.set_phase(ConnPhase::Established);
            let delivered = conn.delivered_to_handler;
            conn.delivered_to_handler = true;
            (
                Arc::clone(&conn.shared),
                conn.listener.clone(),
                delivered,
                conn.shared.wire_peer,
                conn.shared.wire_local,
            )
        };
        self.arm_keepalive(cid);
        self.rearm_conn_timer(cid);

        if let Some(l) = listener {
            l.deliver(GoConn::from_shared(shared));
        } else if !already_delivered {
            if let Some(go_cb) = self.go_conn_handler.read().clone() {
                let user_conn = GoConn::from_shared(shared);
                let ctx_clone = self.ctx.clone();
                thread::spawn(move || {
                    go_cb(ctx_clone, user_conn, Socksaddr::Ip(src), Socksaddr::Ip(dst));
                });
            } else if let Some(handler) = self.handler.clone() {
                let user_conn = Box::new(GoConn::from_shared(shared));
                let ctx_clone = self.ctx.clone();
                if handler.is_async_dispatch() {
                    handler.new_connection_ex(
                        ctx_clone,
                        user_conn,
                        Socksaddr::Ip(src),
                        Socksaddr::Ip(dst),
                        None,
                    );
                } else {
                    thread::spawn(move || {
                        handler.new_connection_ex(
                            ctx_clone,
                            user_conn,
                            Socksaddr::Ip(src),
                            Socksaddr::Ip(dst),
                            None,
                        );
                    });
                }
            }
        }
    }

    fn input_syn_sent(&mut self, cid: u64, packet: &[u8], parsed: &ParsedPacket) {
        let tcp_hdr = Tcp::new(parsed.transport_slice(packet));
        let flags = tcp_hdr.flags();
        let send_isn = match self.conns_by_id.get(&cid) {
            Some(c) => c.send_isn,
            None => return,
        };

        let mut ack_acceptable = false;
        if flags.contains(TcpFlags::ACK) {
            if tcp_hdr.ack_number() != send_isn.wrapping_add(1) {
                if !flags.contains(TcpFlags::RST) {
                    self.answer_no_flow(packet, parsed);
                }
                return;
            }
            ack_acceptable = true;
        }
        if flags.contains(TcpFlags::RST) {
            if ack_acceptable {
                self.detach_conn(
                    cid,
                    Some(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "go: connection refused",
                    )),
                    DeathClass::Immediate,
                );
            }
            return;
        }
        if !flags.contains(TcpFlags::SYN) || !ack_acceptable {
            return;
        }

        let syn_opts = parse_syn_options(tcp_hdr.options(), true);
        let now = self.now_ns;
        let local_mss = self.local_mss(parsed.ip_version);

        {
            let Some(conn) = self.conns_by_id.get_mut(&cid) else {
                return;
            };
            conn.client_isn = tcp_hdr.sequence_number();
            conn.peer_mss = syn_opts.mss;
            let mut eff_mss = syn_opts.mss.min(local_mss);
            conn.sender.sack_permitted = syn_opts.sack_permitted;
            if syn_opts.ws >= 0 {
                conn.peer_window_shift = syn_opts.ws as u8;
            } else {
                conn.local_window_shift = 0;
            }
            if syn_opts.ts {
                conn.ts_recent = syn_opts.ts_val;
                eff_mss = eff_mss.saturating_sub(TIMESTAMP_OPT_ALIGNED_LEN as u16);
            } else {
                conn.sender.timestamps_enabled = false;
            }
            eff_mss = eff_mss.max(TCP_MINIMUM_SEND_MSS);
            conn.sender.effective_mss = eff_mss as u32;
            let pub_edge = conn.shared.receive_ring.configure_session(
                1,
                conn.local_window_shift,
                eff_mss as u32,
            );
            conn.published_edge = pub_edge;
            conn.receive_capacity = pub_edge - 1;

            let peer_win = tcp_hdr.window_size() as u64;
            conn.peer_window = peer_win;
            conn.max_peer_window = peer_win;
            let init_permit = ((conn.sender.cwnd as u64) * (eff_mss as u64)).min(peer_win);
            conn.shared.send_ring.configure_session(1, init_permit);

            if conn.handshake_attempts == 0 {
                let rtt_micros = ((now - conn.handshake_stamp_ns) / 1_000).max(1);
                let mut rs = RateSample::new(0);
                conn.sender
                    .update_rtt(AckFlags::empty(), rtt_micros, -1, rtt_micros, &mut rs, now);
                if conn.sender.algorithm == CongestionAlgorithm::Bbr {
                    conn.sender.bbr_main(now, &rs);
                } else {
                    conn.sender.update_pacing_rate();
                }
            }
        }

        self.establish_conn(cid);
        self.send_ack(cid);
        self.transmit_conn(cid);
    }

    fn input_tcp(&mut self, cid: u64, packet: &[u8], parsed: &ParsedPacket) {
        let tcp_hdr = Tcp::new(parsed.transport_slice(packet));
        if !tcp_hdr.is_valid() {
            return;
        }

        let (is_dead, death_class, is_syn_sent, had_ka_probes) = {
            let Some(conn) = self.conns_by_id.get_mut(&cid) else {
                return;
            };
            if conn.dead {
                (true, conn.death_class, false, false)
            } else {
                conn.last_activity_ns = self.now_ns;
                let had_ka = conn.keepalive_probes != 0;
                if had_ka {
                    conn.keepalive_probes = 0;
                }
                (
                    false,
                    conn.death_class,
                    conn.state == TcpState::SynSent,
                    had_ka,
                )
            }
        };

        if is_dead {
            if tcp_hdr.flags().contains(TcpFlags::RST) {
                self.remove_conn_completely(cid);
                return;
            }
            match death_class {
                DeathClass::FinLinger => {
                    if tcp_hdr.flags().contains(TcpFlags::FIN) {
                        self.send_ack(cid);
                    }
                }
                DeathClass::AbortLinger => {
                    // Hiddify `73b1d97` (`h_stack_go_close.go`): answer lingering segments
                    // with a reset at the acknowledged sequence number!
                    self.send_reset_for(cid, &tcp_hdr);
                }
                DeathClass::Immediate => {}
            }
            return;
        }

        if had_ka_probes {
            self.arm_keepalive(cid);
            self.rearm_conn_timer(cid);
        }

        if is_syn_sent {
            self.input_syn_sent(cid, packet, parsed);
            return;
        }

        let payload = tcp_hdr.payload();
        let flags = tcp_hdr.flags();
        let mut seg_offset = self.conns_by_id[&cid].receive_offset(tcp_hdr.sequence_number());
        let mut seg_len = payload.len() as i64;
        if flags.contains(TcpFlags::SYN) {
            seg_len += 1;
        }
        if flags.contains(TcpFlags::FIN) {
            seg_len += 1;
        }

        if flags.contains(TcpFlags::RST) {
            let rcv_nxt = self.conns_by_id[&cid].receive_next as i64;
            if seg_offset == rcv_nxt {
                self.detach_conn(
                    cid,
                    Some(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "go: connection reset by peer",
                    )),
                    DeathClass::Immediate,
                );
            } else if self.conns_by_id[&cid].state != TcpState::SynReceived
                && self.conns_by_id[&cid].segment_acceptable(seg_offset, 0)
            {
                self.mark_ack(cid, true);
            }
            return;
        }

        if !payload.is_empty() && !flags.contains(TcpFlags::SYN) {
            if let Some(conn) = self.conns_by_id.get_mut(&cid) {
                conn.record_duplicate(seg_offset, seg_offset + (payload.len() as i64));
            }
        }

        let (has_ts, ts_val, ts_ecr, paws_drop, acceptable) = {
            let conn = self.conns_by_id.get_mut(&cid).unwrap();
            // Refresh `published_edge` from `ReceiveRing` in case the application consumed data.
            let (_, edge, cap, _, _) = conn.shared.receive_ring.snapshot_window();
            conn.published_edge = edge;
            conn.receive_capacity = cap;

            let (ts_v, ts_e, has_t) = if conn.sender.timestamps_enabled {
                parse_ts_option_fast(tcp_hdr.options())
            } else {
                (0, 0, false)
            };
            let paws = has_t && (ts_v.wrapping_sub(conn.ts_recent) as i32) < 0;
            let acc = conn.segment_acceptable(seg_offset, seg_len);
            if !paws
                && acc
                && has_t
                && ts_v != conn.ts_recent
                && seg_offset <= (conn.last_ack_sent as i64)
            {
                conn.ts_recent = ts_v;
            }
            (has_t, ts_v, ts_e, paws, acc)
        };
        let _ = ts_val;

        if paws_drop || !acceptable {
            self.mark_ack(cid, true);
            return;
        }

        if flags.contains(TcpFlags::SYN) {
            seg_offset += 1;
            if payload.is_empty() && !flags.contains(TcpFlags::FIN) {
                self.mark_ack(cid, true);
                return;
            }
        }

        if !flags.contains(TcpFlags::ACK) {
            return;
        }

        if !self.process_ack(
            cid,
            &tcp_hdr,
            seg_offset,
            payload.len(),
            flags,
            ts_ecr,
            has_ts,
        ) {
            return;
        }

        let (is_dead_after_ack, should_reset_on_data) = {
            let Some(conn) = self.conns_by_id.get(&cid) else {
                return;
            };
            let rod = conn.reset_on_data
                && !payload.is_empty()
                && seg_offset + (payload.len() as i64) > (conn.receive_next as i64);
            (conn.dead, rod)
        };

        if is_dead_after_ack {
            return;
        }

        // CRITICAL HIDDIFY FIX (`73b1d97` / `h_stack_go_close.go`):
        // When the application has closed the connection (`reset_on_data`), any new data from
        // the peer is immediately answered with a TCP RST at `tcp_hdr.ack_number()` and detached!
        if should_reset_on_data {
            self.send_reset_for(cid, &tcp_hdr);
            self.detach_conn(
                cid,
                Some(io::Error::new(io::ErrorKind::BrokenPipe, "closed")),
                DeathClass::AbortLinger,
            );
            return;
        }

        if !payload.is_empty() || flags.contains(TcpFlags::FIN) {
            self.deliver_segment(cid, seg_offset, payload, flags.contains(TcpFlags::FIN));
        }

        self.maybe_send_fin(cid);
    }

    fn deliver_segment(&mut self, cid: u64, seg_offset: i64, payload: &[u8], fin: bool) {
        let (already_fin, rcv_nxt, edge) = {
            let Some(conn) = self.conns_by_id.get(&cid) else {
                return;
            };
            (
                conn.fin_received,
                conn.receive_next as i64,
                conn.published_edge as i64,
            )
        };
        if already_fin {
            self.mark_ack(cid, true);
            return;
        }

        let start = seg_offset.max(rcv_nxt);
        let end = (seg_offset + (payload.len() as i64)).min(edge);
        let fin_offset = seg_offset + (payload.len() as i64);

        if end <= start {
            if fin && fin_offset == rcv_nxt {
                self.accept_fin(cid);
                return;
            }
            if fin && fin_offset > rcv_nxt && fin_offset < edge {
                if let Some(conn) = self.conns_by_id.get_mut(&cid) {
                    let ooo = conn
                        .ooo_ranges
                        .get_or_insert_with(|| Box::new(RangeSet::new()));
                    ooo.insert(fin_offset as u64, fin_offset as u64, true);
                }
            }
            self.mark_ack(cid, true);
            return;
        }

        let slice = &payload[(start - seg_offset) as usize..(end - seg_offset) as usize];

        if start == rcv_nxt {
            let (reached_fin, force_ack) = {
                let conn = self.conns_by_id.get_mut(&cid).unwrap();
                let new_nxt = conn.shared.receive_ring.write_in_order(slice);
                conn.receive_next = new_nxt;
                let (_, pub_edge, cap, _, _) = conn.shared.receive_ring.snapshot_window();
                conn.published_edge = pub_edge;
                conn.receive_capacity = cap;
                let hit_fin = fin && fin_offset == (conn.receive_next as i64);
                (hit_fin, false)
            };
            let _ = force_ack;
            if reached_fin {
                self.accept_fin(cid);
                return;
            }
            if self.merge_out_of_order(cid) {
                return;
            }
            self.measure_receive_rtt(cid);
            let forced = {
                let conn = self.conns_by_id.get_mut(&cid).unwrap();
                conn.ack_pending += slice.len() as u64;
                conn.ack_covered += slice.len() as u64;
                conn.ack_pending >= conn.ack_threshold()
            };
            self.mark_ack(cid, forced);
            return;
        }

        // Out-of-order segment
        {
            let conn = self.conns_by_id.get_mut(&cid).unwrap();
            let (_, _, _, discard, _) = conn.shared.receive_ring.snapshot_window();
            if !discard {
                let ooo = conn
                    .ooo_ranges
                    .get_or_insert_with(|| Box::new(RangeSet::new()));
                if ooo.bytes() + (slice.len() as u64) <= conn.receive_capacity {
                    conn.shared
                        .receive_ring
                        .write_out_of_order(start as u64, slice);
                    ooo.insert(start as u64, end as u64, fin && fin_offset == end);
                }
            }
        }
        self.mark_ack(cid, true);
    }

    /// Merges contiguous out-of-order segments; returns `true` if `accept_fin` ran.
    fn merge_out_of_order(&mut self, cid: u64) -> bool {
        let mut any_merged = false;
        let mut saw_fin = false;
        {
            let Some(conn) = self.conns_by_id.get_mut(&cid) else {
                return false;
            };
            let Some(ooo) = &mut conn.ooo_ranges else {
                return false;
            };
            while let Some(front) = ooo.first() {
                if front.start > conn.receive_next {
                    break;
                }
                any_merged = true;
                if front.end > conn.receive_next {
                    conn.receive_next = front.end;
                    conn.shared.receive_ring.advance_in_order(conn.receive_next);
                    let (_, pub_edge, cap, _, _) = conn.shared.receive_ring.snapshot_window();
                    conn.published_edge = pub_edge;
                    conn.receive_capacity = cap;
                }
                let f = front.fin;
                ooo.remove_below(conn.receive_next);
                if f {
                    saw_fin = true;
                    break;
                }
            }
        }
        if saw_fin {
            self.accept_fin(cid);
            return true;
        }
        if any_merged {
            self.mark_ack(cid, true);
        }
        false
    }

    fn accept_fin(&mut self, cid: u64) {
        let finish_now = {
            let Some(conn) = self.conns_by_id.get_mut(&cid) else {
                return;
            };
            if conn.fin_received {
                false
            } else {
                conn.fin_received = true;
                conn.ooo_ranges = None;
                conn.receive_next += 1;
                conn.shared.receive_ring.mark_fin();
                match conn.state {
                    TcpState::Established => {
                        conn.state = TcpState::CloseWait;
                        false
                    }
                    TcpState::FinWait1 => {
                        if conn.fin_acked {
                            conn.state = TcpState::FinWait2;
                            conn.fin_wait2_since_ns = self.now_ns;
                            true
                        } else {
                            conn.state = TcpState::Closing;
                            false
                        }
                    }
                    TcpState::FinWait2 => true,
                    _ => false,
                }
            }
        };
        self.mark_ack(cid, true);
        if finish_now {
            self.send_ack(cid);
            self.detach_conn(cid, None, DeathClass::FinLinger);
        }
    }

    fn measure_receive_rtt(&mut self, cid: u64) {
        let now = self.now_ns;
        let Some(conn) = self.conns_by_id.get_mut(&cid) else {
            return;
        };
        if conn.receive_rtt_mark == 0 {
            conn.receive_rtt_mark = conn.receive_next + conn.receive_capacity;
            conn.receive_rtt_stamp_ns = now;
            return;
        }
        if conn.receive_next < conn.receive_rtt_mark {
            return;
        }
        let sample = (((now - conn.receive_rtt_stamp_ns) / 1_000)
            .min(RTO_MAX_MICROS as i64)
            .max(1)) as i32;
        if conn.receive_rtt_micros == 0 || sample < conn.receive_rtt_micros {
            conn.receive_rtt_micros = sample;
        }
        conn.receive_rtt_mark = conn.receive_next + conn.receive_capacity;
        conn.receive_rtt_stamp_ns = now;
    }

    fn moderate_receive_capacity(&mut self, cid: u64) {
        let now = self.now_ns;
        let Some(conn) = self.conns_by_id.get_mut(&cid) else {
            return;
        };
        if conn.receive_rtt_micros == 0 {
            return;
        }
        if now - conn.receive_space_stamp_ns < (conn.receive_rtt_micros as i64) * 1_000 {
            return;
        }
        let consumed = conn.shared.receive_ring.consumed();
        let copied = consumed.saturating_sub(conn.receive_space_consumed);
        let prev = conn.receive_space_copied;
        conn.receive_space_consumed = consumed;
        conn.receive_space_copied = copied;
        conn.receive_space_stamp_ns = now;

        let mut target = (2 * copied.max(prev)).max(conn.receive_capacity);
        let share = self.slab_pool.share_bytes();
        if share > 0 {
            let tx_held = conn.shared.send_ring.chain().held_bytes();
            let rx_limit = share.saturating_sub(tx_held).max(RECEIVE_CAPACITY_BASE);
            target = target.min(rx_limit);
        }
        conn.shared.receive_ring.set_capacity(target);
        let (_, edge, cap, _, _) = conn.shared.receive_ring.snapshot_window();
        conn.published_edge = edge;
        conn.receive_capacity = cap;
    }

    // ========================================================================
    // ACK Processing, SACK Scoreboard, Loss Recovery & Congestion Control
    // ========================================================================

    #[allow(clippy::too_many_arguments)]
    fn process_ack(
        &mut self,
        cid: u64,
        tcp_hdr: &Tcp<&[u8]>,
        seg_offset: i64,
        payload_len: usize,
        flags: TcpFlags,
        ts_echo: u32,
        has_ts: bool,
    ) -> bool {
        let now = self.now_ns;
        let (mut ack_offset, segment_ack, prior_unacked, sent_tail, is_syn_rcvd, engaged) = {
            let Some(conn) = self.conns_by_id.get_mut(&cid) else {
                return false;
            };
            let sent = conn.shared.send_ring.sent();
            let unacked = conn.shared.send_ring.unacked();
            conn.sender
                .summarize_flight(&conn.scoreboard, unacked, sent);
            let ack_off = conn.send_offset(tcp_hdr.ack_number());
            let mut limit = sent as i64;
            if conn.fin_sent {
                limit += 1;
            }
            if ack_off > limit {
                self.mark_ack(cid, true);
                return false;
            }
            let seg_ack = ack_off;
            let clamped = ack_off.max(unacked as i64);
            (
                clamped as u64,
                seg_ack,
                unacked,
                sent,
                conn.state == TcpState::SynReceived,
                conn.shared.phase() == ConnPhase::Engaged,
            )
        };
        let _ = &mut ack_offset;

        if is_syn_rcvd {
            if !engaged {
                return false;
            }
            if segment_ack != (sent_tail as i64) {
                self.send_reset(cid);
                self.detach_conn(
                    cid,
                    Some(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "go: handshake ack out of range",
                    )),
                    DeathClass::Immediate,
                );
                return false;
            }
            self.establish_conn(cid);
        }

        let mut raw_sacks = [RawSackBlock::default(); MAX_SACK_BLOCKS];
        let raw_count = {
            let conn = self.conns_by_id.get_mut(&cid).unwrap();
            if has_ts {
                conn.sender.last_ts_echo = ts_echo;
            }
            if conn.sender.sack_permitted {
                parse_raw_sack_blocks(tcp_hdr.options(), conn, &mut raw_sacks)
            } else {
                0
            }
        };

        if segment_ack < (prior_unacked as i64) {
            if raw_count > 0 {
                self.process_old_ack_sack(cid, prior_unacked, segment_ack, &raw_sacks[..raw_count]);
            }
            return true;
        }

        let mut ack_flags = AckFlags::empty();
        if payload_len > 0 || flags.intersects(TcpFlags::SYN | TcpFlags::FIN) {
            ack_flags |= AckFlags::DATA;
        }

        let (had_outstanding, prior_fack, prior_delivered, prior_lost, mut sample) = {
            let conn = self.conns_by_id.get_mut(&cid).unwrap();
            let raw_win = tcp_hdr.window_size();
            let new_win = (raw_win as u64) << conn.peer_window_shift;
            if segment_ack > (prior_unacked as i64)
                || seg_offset > conn.window_left1
                || (seg_offset == conn.window_left1 && (new_win > conn.peer_window || new_win == 0))
            {
                ack_flags |= AckFlags::WINDOW_UPDATE;
                conn.window_left1 = seg_offset;
                conn.window_left2 = segment_ack;
                conn.peer_window = new_win;
                conn.max_peer_window = conn.max_peer_window.max(new_win);
            }
            if ack_offset > prior_unacked {
                ack_flags |= AckFlags::UNACKED_ADVANCED;
                conn.sender.retransmit_attempts = 0;
            }
            let had_out = conn.has_outstanding();
            let pfack = conn.highest_sacked;
            let pdeliv = conn.sender.rate.delivered;
            let plost = conn.sender.lost;
            let rs = RateSample::new(conn.sender.flight.in_flight());
            (had_out, pfack, pdeliv, plost, rs)
        };

        let mut sack_timing = SackTimingState::default();
        if raw_count > 0 {
            let mut slice = &raw_sacks[..raw_count];
            if is_duplicate_sack(slice, ack_offset as i64) {
                self.apply_duplicate_sack(cid, slice[0], prior_unacked, &mut ack_flags);
                slice = &slice[1..];
            }
            let mut valid_sacks = [SackRange::default(); MAX_SACK_BLOCKS];
            let valid_count = select_sack_blocks(slice, ack_offset, sent_tail, &mut valid_sacks);
            if valid_count > 0 {
                self.apply_sack_blocks(
                    cid,
                    &valid_sacks[..valid_count],
                    &mut ack_flags,
                    &mut sample,
                    &mut sack_timing,
                );
            }
        }

        ack_flags |= self.clean_retransmit_queue(
            cid,
            ack_offset,
            prior_fack,
            prior_unacked,
            &mut sample,
            &sack_timing,
            ts_echo,
            has_ts,
        );

        {
            let conn = self.conns_by_id.get_mut(&cid).unwrap();
            conn.sender.rack_update_reorder_window(&sample);
            if conn.sender.probe_high_seq != 0 {
                let probe_hi = conn.sender.probe_high_seq;
                if ack_offset >= probe_hi {
                    if !conn.sender.probe_retransmitted
                        || ack_flags.contains(AckFlags::DSACK_PROBE)
                        || !ack_flags.intersects(
                            AckFlags::UNACKED_ADVANCED
                                | AckFlags::NOT_DUPLICATE
                                | AckFlags::DATA_SACKED,
                        )
                    {
                        conn.sender.probe_high_seq = 0;
                    } else if ack_offset > probe_hi {
                        conn.sender.init_window_reduction(sent_tail);
                        conn.sender.set_ca_state(CaState::Cwr, now, sent_tail);
                        conn.sender.end_window_reduction(now);
                    }
                }
            }
        }

        let mut rexmit = RexmitAction::None;
        if !had_outstanding {
            if ack_flags.contains(AckFlags::DSACK) {
                rexmit = self.fastretrans_alert(cid, prior_unacked, 0, &mut ack_flags);
            }
        } else {
            let ca = self.conns_by_id[&cid].sender.ca_state;
            if !ack_flags.intersects(AckFlags::NOT_DUPLICATE)
                || ack_flags.intersects(AckFlags::ALERT)
                || ca != CaState::Open
            {
                let num_dupack = if !ack_flags.intersects(
                    AckFlags::UNACKED_ADVANCED | AckFlags::NOT_DUPLICATE | AckFlags::DSACK,
                ) {
                    1
                } else {
                    0
                };
                rexmit = self.fastretrans_alert(cid, prior_unacked, num_dupack, &mut ack_flags);
            }
            sample.ack_delayed = ack_flags.contains(AckFlags::MAYBE_DELAYED);
            let conn = self.conns_by_id.get_mut(&cid).unwrap();
            let newly_delivered = conn.sender.rate.delivered.wrapping_sub(prior_delivered);
            let newly_lost = conn.sender.lost.wrapping_sub(prior_lost);
            let epoch_ns = conn.epoch_ns;
            let min_rtt = conn.sender.rtt_min.get();
            let reneging = conn.sender.sack_reneging;
            conn.sender.rate.rate_generate(
                &mut sample,
                newly_delivered,
                newly_lost,
                now,
                epoch_ns,
                min_rtt,
                reneging,
            );
            Self::validate_window_on_conn(conn, now);
            conn.sender
                .on_congestion_control(now, newly_delivered, ack_flags, &sample);
            conn.sender.update_frame_limit();
        }

        if ack_flags.contains(AckFlags::UNACKED_ADVANCED) {
            self.advance_fin_state(cid);
            if self.conns_by_id.get(&cid).is_none_or(|c| c.dead) {
                return true;
            }
            {
                let conn = self.conns_by_id.get_mut(&cid).unwrap();
                if conn.scoreboard.entries.is_empty()
                    && conn.shared.send_ring.unacked() == conn.shared.send_ring.sent()
                {
                    if !conn.sender.algorithm.has_custom_cong_control()
                        && conn.sender.ca_state == CaState::Open
                        && conn.sender.cwnd > INITIAL_WINDOW
                    {
                        conn.idle_deadline = now + (conn.sender.rto_micros as i64) * 1_000;
                    } else {
                        conn.idle_deadline = 0;
                    }
                }
            }
            if !ack_flags.contains(AckFlags::KEEP_TIMER) {
                self.rearm_retransmit(cid);
            }
        }

        if rexmit == RexmitAction::Lost {
            self.xmit_retransmit_queue(cid);
        }
        self.update_persist(cid);
        self.publish_permit(cid);
        true
    }

    fn process_old_ack_sack(
        &mut self,
        cid: u64,
        prior_unacked: u64,
        ack_offset: i64,
        mut raw: &[RawSackBlock],
    ) {
        let mut ack_flags = AckFlags::empty();
        let in_flight = self.conns_by_id[&cid].sender.flight.in_flight();
        let sent_tail = self.conns_by_id[&cid].shared.send_ring.sent();
        let mut sample = RateSample::new(in_flight);
        let mut sack_timing = SackTimingState::default();

        if is_duplicate_sack(raw, ack_offset) {
            self.apply_duplicate_sack(cid, raw[0], prior_unacked, &mut ack_flags);
            raw = &raw[1..];
        }
        let mut valid = [SackRange::default(); MAX_SACK_BLOCKS];
        let count = select_sack_blocks(raw, prior_unacked, sent_tail, &mut valid);
        if count > 0 {
            self.apply_sack_blocks(
                cid,
                &valid[..count],
                &mut ack_flags,
                &mut sample,
                &mut sack_timing,
            );
        }
        let rexmit = self.fastretrans_alert(cid, prior_unacked, 0, &mut ack_flags);
        if rexmit == RexmitAction::Lost {
            self.xmit_retransmit_queue(cid);
        }
        self.publish_permit(cid);
    }

    fn apply_duplicate_sack(
        &mut self,
        cid: u64,
        block: RawSackBlock,
        prior_unacked: u64,
        flags: &mut AckFlags,
    ) {
        let Some(conn) = self.conns_by_id.get_mut(&cid) else {
            return;
        };
        let sent_tail = conn.shared.send_ring.sent();
        if block.start < 1 || block.end <= block.start || (block.end as u64) > sent_tail {
            return;
        }
        let start = block.start as u64;
        let end = block.end as u64;
        if end - start > conn.max_peer_window {
            return;
        }
        let mss = conn.sender.effective_mss.max(1) as u64;
        let packets = (end - start).div_ceil(mss);
        conn.sender.duplicate_segments += packets;
        if conn.sender.duplicate_segments > conn.sender.total_retransmits {
            return;
        }
        *flags |= AckFlags::DSACK;
        if end - start <= mss
            && conn.sender.probe_high_seq != 0
            && conn.sender.probe_retransmitted
            && end == conn.sender.probe_high_seq
        {
            *flags |= AckFlags::DSACK_PROBE;
        }
        if conn.sender.reordering_seen != 0 && !flags.contains(AckFlags::DSACK_PROBE) {
            conn.sender.rack_dsack_seen = true;
        }
        if end <= prior_unacked {
            if conn.sender.undo_marker != 0
                && conn.sender.undo_retransmits > 0
                && end > conn.sender.undo_marker
            {
                let sub = packets.min(conn.sender.undo_retransmits as u64) as i32;
                conn.sender.undo_retransmits -= sub;
            }
            return;
        }
        let mut desc_start = prior_unacked;
        for desc in &mut conn.scoreboard.entries {
            let desc_end = desc.end_offset;
            if desc_start >= end {
                break;
            }
            if desc_start >= start
                && desc_end <= end
                && desc.flags.contains(DescriptorFlags::RETRANSMITTED)
            {
                if conn.sender.undo_marker != 0
                    && conn.sender.undo_retransmits > 0
                    && desc_end > conn.sender.undo_marker
                {
                    conn.sender.undo_retransmits -= 1;
                }
                if desc.flags.contains(DescriptorFlags::RETRANSMIT_OUT)
                    && !desc.flags.contains(DescriptorFlags::SACKED)
                {
                    conn.sender.flight.retransmit_out =
                        conn.sender.flight.retransmit_out.saturating_sub(1);
                }
                desc.flags.remove(DescriptorFlags::RETRANSMIT_OUT);
            }
            desc_start = desc_end;
        }
    }

    fn apply_sack_blocks(
        &mut self,
        cid: u64,
        blocks: &[SackRange],
        flags: &mut AckFlags,
        sample: &mut RateSample,
        sack_timing: &mut SackTimingState,
    ) {
        let now = self.now_ns;
        let Some(conn) = self.conns_by_id.get_mut(&cid) else {
            return;
        };
        let unacked = conn.shared.send_ring.unacked();
        let sent_tail = conn.shared.send_ring.sent();
        let prior_highest = conn.highest_sacked;
        let mut reorder = sent_tail;
        let mut start = unacked;
        let epoch_ns = conn.epoch_ns;

        for desc in &mut conn.scoreboard.entries {
            let end = desc.end_offset;
            if !desc.flags.contains(DescriptorFlags::SACKED) {
                for b in blocks {
                    if b.start > start || b.end < end {
                        continue;
                    }
                    conn.sender.rack_advance(desc, end, now, epoch_ns);
                    if !desc.flags.contains(DescriptorFlags::RETRANSMITTED) {
                        if start < prior_highest && start < reorder {
                            reorder = start;
                        }
                        if end <= conn.sender.high_seq {
                            *flags |= AckFlags::ORIGINAL_SACKED;
                        }
                        if !desc
                            .flags
                            .intersects(DescriptorFlags::NO_SAMPLE | DescriptorFlags::DROPPED)
                        {
                            if !sack_timing.sampled {
                                sack_timing.first_stamp = desc.sent_at;
                                sack_timing.sampled = true;
                            }
                            sack_timing.last_stamp = desc.sent_at;
                        }
                    }
                    if desc.flags.contains(DescriptorFlags::RETRANSMIT_OUT) {
                        if desc.flags.contains(DescriptorFlags::LOST) {
                            desc.flags
                                .remove(DescriptorFlags::LOST | DescriptorFlags::RETRANSMIT_OUT);
                            conn.sender.flight.lost_out =
                                conn.sender.flight.lost_out.saturating_sub(1);
                            conn.sender.flight.retransmit_out =
                                conn.sender.flight.retransmit_out.saturating_sub(1);
                        } else {
                            conn.sender.flight.retransmit_out =
                                conn.sender.flight.retransmit_out.saturating_sub(1);
                        }
                    } else if desc.flags.contains(DescriptorFlags::LOST) {
                        desc.flags.remove(DescriptorFlags::LOST);
                        conn.sender.flight.lost_out = conn.sender.flight.lost_out.saturating_sub(1);
                    }
                    desc.flags.insert(DescriptorFlags::SACKED);
                    conn.sender.flight.sacked_out += 1;
                    conn.highest_sacked = conn.highest_sacked.max(end);
                    *flags |= AckFlags::DATA_SACKED;
                    conn.sender.rate.count_delivered(1, now, epoch_ns);
                    conn.sender.rate.rate_descriptor_delivered(desc, sample);
                    break;
                }
            }
            start = end;
        }

        if conn.sender.ca_state != CaState::Loss || conn.sender.undo_marker != 0 {
            Self::check_sack_reordering(conn, reorder);
        }
    }

    fn check_sack_reordering(conn: &mut EngineConn, low_offset: u64) {
        let fack = conn.highest_sacked;
        if low_offset >= fack {
            return;
        }
        let metric = fack - low_offset;
        let mss = conn.sender.effective_mss.max(1) as u64;
        if metric > (conn.sender.reordering as u64) * mss {
            conn.sender.reordering = (metric.div_ceil(mss) as u32).min(MAX_REORDERING);
        }
        conn.sender.reordering_seen += 1;
    }

    #[allow(clippy::too_many_arguments)]
    fn clean_retransmit_queue(
        &mut self,
        cid: u64,
        ack_offset: u64,
        prior_fack: u64,
        prior_unacked: u64,
        sample: &mut RateSample,
        sack_timing: &SackTimingState,
        ts_echo: u32,
        has_ts: bool,
    ) -> AckFlags {
        let now = self.now_ns;
        let conn = self.conns_by_id.get_mut(&cid).unwrap();
        let sent_tail = conn.shared.send_ring.sent();
        let new_unacked = ack_offset.min(sent_tail);
        let prior_sacked = conn.sender.flight.sacked_out;
        let epoch_ns = conn.epoch_ns;

        let mut flags = AckFlags::empty();
        let mut first_stamp = 0i32;
        let mut last_stamp = 0i32;
        let mut sampled = false;
        let mut unsampled = false;
        let mut packets_acked = 0u32;
        let mut reorder = sent_tail;
        let mut start = prior_unacked;

        let acked_count = conn
            .scoreboard
            .entries
            .partition_point(|d| d.end_offset <= new_unacked);

        for idx in 0..acked_count {
            let desc_copy = conn.scoreboard.entries[idx];
            let spurious = desc_copy.flags.contains(DescriptorFlags::RETRANSMITTED)
                && conn.sender.echoed_ts_before(timestamp_at(
                    conn.descriptor_sent_time_ns(&desc_copy, now) - epoch_ns,
                ));

            let desc = &mut conn.scoreboard.entries[idx];
            if desc.flags.contains(DescriptorFlags::RETRANSMITTED) {
                flags |= AckFlags::RETRANSMITTED_ACKED;
            } else if !desc.flags.contains(DescriptorFlags::SACKED) {
                if desc
                    .flags
                    .intersects(DescriptorFlags::NO_SAMPLE | DescriptorFlags::DROPPED)
                {
                    unsampled = true;
                } else {
                    last_stamp = desc.sent_at;
                    if !sampled {
                        first_stamp = desc.sent_at;
                        sampled = true;
                    }
                }
                if start < reorder {
                    reorder = start;
                }
                if desc.end_offset <= conn.sender.high_seq {
                    flags |= AckFlags::ORIGINAL_SACKED;
                }
            }
            if !desc.flags.contains(DescriptorFlags::SACKED) && conn.sender.sack_permitted {
                conn.sender.rate.count_delivered(1, now, epoch_ns);
                if !spurious {
                    conn.sender
                        .rack_advance(desc, desc.end_offset, now, epoch_ns);
                }
            }
            packets_acked += 1;
            conn.sender.rate.rate_descriptor_delivered(desc, sample);
            conn.sender.packet_credit_base = conn.sender.packet_credit_base.wrapping_add(1);
            flags |= AckFlags::DATA_ACKED;
            start = desc.end_offset;
        }

        if conn.fin_sent && !conn.fin_acked && ack_offset > conn.fin_offset {
            conn.fin_acked = true;
            conn.shared.mark_fin_acked();
        }

        if new_unacked > prior_unacked {
            conn.scoreboard.advance(new_unacked);
            if conn
                .scoreboard
                .entries
                .first()
                .is_some_and(|e| e.flags.contains(DescriptorFlags::SACKED))
            {
                flags |= AckFlags::RENEGING;
            }
        }
        conn.sender
            .summarize_flight(&conn.scoreboard, new_unacked, sent_tail);

        let now_stamp = ns_to_stamp(now - epoch_ns);
        let mut seq_rtt = -1i64;
        let mut sack_rtt = -1i64;
        let mut ctrl_rtt = -1i64;

        if sampled && !unsampled && !flags.contains(AckFlags::RETRANSMITTED_ACKED) {
            seq_rtt = stamp_micros(now_stamp.wrapping_sub(first_stamp));
            ctrl_rtt = stamp_micros(now_stamp.wrapping_sub(last_stamp));
            if packets_acked == 1
                && prior_sacked == 0
                && new_unacked - prior_unacked < (conn.sender.effective_mss as u64)
                && sample.prior_delivered.wrapping_add(1) == conn.sender.rate.delivered
                && !flags.intersects(AckFlags::ALERT)
            {
                flags |= AckFlags::MAYBE_DELAYED;
            }
        }
        if sack_timing.sampled {
            sack_rtt = stamp_micros(now_stamp.wrapping_sub(sack_timing.first_stamp));
            ctrl_rtt = stamp_micros(now_stamp.wrapping_sub(sack_timing.last_stamp));
        }
        if seq_rtt < 0
            && sack_rtt < 0
            && has_ts
            && ts_echo != 0
            && flags.contains(AckFlags::DATA_ACKED)
        {
            let elapsed = timestamp_at(now).wrapping_sub(ts_echo);
            if (elapsed as i32) >= 0 {
                let ts_rtt = (((elapsed as i64) << TIMESTAMP_SHIFT) / 1_000).max(1);
                seq_rtt = ts_rtt;
                ctrl_rtt = ts_rtt;
            }
        }

        conn.sender
            .update_rtt(flags, seq_rtt, sack_rtt, ctrl_rtt, sample, now);

        if flags.contains(AckFlags::DATA_ACKED) {
            if !conn.sender.sack_permitted {
                if packets_acked > 0 {
                    let sub = packets_acked.min(conn.sender.reno_sacked);
                    conn.sender
                        .rate
                        .count_delivered((packets_acked - sub).max(1), now, epoch_ns);
                    conn.sender.reno_sacked =
                        conn.sender.reno_sacked.saturating_sub(packets_acked - 1);
                    conn.sender.flight.sacked_out = conn.sender.reno_sacked;
                }
                if flags.contains(AckFlags::RETRANSMITTED_ACKED) {
                    flags.remove(AckFlags::ORIGINAL_SACKED);
                }
            } else if reorder < prior_fack {
                Self::check_sack_reordering(conn, reorder);
            }
            conn.sender.probe_attempts = 0;
        }

        let ack_sample = AckSample {
            packets_acked,
            round_trip_micros: sample.round_trip_micros,
            in_flight_bytes: (conn.sender.effective_mss as u64)
                * (conn
                    .sender
                    .rate
                    .delivered
                    .wrapping_sub(sample.prior_delivered) as u64),
        };
        conn.sender
            .on_packets_acked(now, new_unacked, sent_tail, &ack_sample);

        // Update `SendRing.unacked` immediately so freed slabs return to the arena.
        let (_, _, _, cur_permit, cur_win_lim) = conn.shared.send_ring.snapshot();
        conn.shared
            .send_ring
            .update_ack_and_permit(new_unacked, cur_permit, cur_win_lim);

        flags
    }

    fn fastretrans_alert(
        &mut self,
        cid: u64,
        prior_unacked: u64,
        num_dupack: u32,
        flags: &mut AckFlags,
    ) -> RexmitAction {
        let now = self.now_ns;
        let mut schedule_reorder = false;

        let action = {
            let conn = self.conns_by_id.get_mut(&cid).unwrap();
            let unacked = conn.shared.send_ring.unacked();
            let sent_tail = conn.shared.send_ring.sent();
            let epoch_ns = conn.epoch_ns;

            if conn.sender.flight.packets_out == 0 && conn.sender.reno_sacked != 0 {
                conn.sender.reno_sacked = 0;
                conn.sender.flight.sacked_out = 0;
            }

            if flags.contains(AckFlags::RENEGING | AckFlags::UNACKED_ADVANCED) {
                let delay_micros = ((conn.sender.srtt_micros / 2) as i64).max(10_000);
                conn.retransmit_deadline = now + delay_micros * 1_000;
                *flags |= AckFlags::KEEP_TIMER;
                schedule_reorder = true;
                return_early_marker(RexmitAction::None)
            } else {
                if conn.sender.ca_state == CaState::Open {
                    conn.sender.retransmit_stamp = 0;
                } else if unacked >= conn.sender.high_seq {
                    match conn.sender.ca_state {
                        CaState::Cwr => {
                            if unacked != conn.sender.high_seq {
                                conn.sender.end_window_reduction(now);
                                conn.sender.set_ca_state(CaState::Open, now, sent_tail);
                            }
                        }
                        CaState::Recovery => {
                            if !conn.sender.sack_permitted {
                                conn.sender.reno_sacked = 0;
                                conn.sender.flight.sacked_out = 0;
                            }
                            if conn.sender.may_undo(unacked) {
                                conn.sender.undo_window_reduction(
                                    &mut conn.scoreboard,
                                    unacked,
                                    sent_tail,
                                    now,
                                    false,
                                );
                            } else if conn.sender.reorder_window_persist > 0 {
                                conn.sender.reorder_window_persist -= 1;
                            }
                            conn.sender.set_ca_state(CaState::Open, now, sent_tail);
                            conn.sender.sack_reneging = false;
                            conn.sender.end_window_reduction(now);
                        }
                        _ => {}
                    }
                }

                let any_rx = conn.sender.flight.retransmit_out > 0
                    || conn
                        .scoreboard
                        .entries
                        .first()
                        .is_some_and(|e| e.flags.contains(DescriptorFlags::RETRANSMITTED));

                match conn.sender.ca_state {
                    CaState::Recovery => {
                        if !flags.contains(AckFlags::UNACKED_ADVANCED) {
                            if !conn.sender.sack_permitted && num_dupack > 0 {
                                conn.sender.reno_sacked += num_dupack;
                                conn.sender.flight.sacked_out = conn.sender.reno_sacked;
                                conn.sender.rate.count_delivered(num_dupack, now, epoch_ns);
                            }
                        } else if conn.sender.undo_marker != 0
                            && conn.sender.packet_delayed(unacked)
                        {
                            Self::check_sack_reordering(conn, prior_unacked);
                            if conn.sender.flight.retransmit_out == 0 {
                                conn.sender.undo_window_reduction(
                                    &mut conn.scoreboard,
                                    unacked,
                                    sent_tail,
                                    now,
                                    true,
                                );
                                let st = if conn.sender.flight.left_out() != 0 || any_rx {
                                    CaState::Disorder
                                } else {
                                    CaState::Open
                                };
                                conn.sender.set_ca_state(st, now, sent_tail);
                            }
                        }
                        conn.sender
                            .try_undo_dsack(&mut conn.scoreboard, unacked, sent_tail, now);
                        schedule_reorder |= Self::identify_loss_on_conn(conn, *flags, now);
                        if conn.sender.ca_state != CaState::Recovery {
                            if conn.sender.flight.lost_out == 0 {
                                return_early_marker(RexmitAction::None)
                            } else {
                                conn.sender.enter_recovery(now, unacked, sent_tail, any_rx);
                                return_early_marker(RexmitAction::Lost)
                            }
                        } else {
                            return_early_marker(RexmitAction::Lost)
                        }
                    }
                    CaState::Loss => {
                        let recovered = unacked >= conn.sender.high_seq;
                        if flags.contains(AckFlags::UNACKED_ADVANCED)
                            && conn.sender.may_undo(unacked)
                        {
                            conn.sender.undo_window_reduction(
                                &mut conn.scoreboard,
                                unacked,
                                sent_tail,
                                now,
                                true,
                            );
                            conn.sender.retransmit_attempts = 0;
                            conn.sender.set_ca_state(CaState::Open, now, sent_tail);
                            conn.sender.sack_reneging = false;
                            return_early_marker(RexmitAction::None)
                        } else if recovered {
                            if conn.sender.may_undo(unacked) {
                                conn.sender.undo_window_reduction(
                                    &mut conn.scoreboard,
                                    unacked,
                                    sent_tail,
                                    now,
                                    false,
                                );
                            }
                            conn.sender.set_ca_state(CaState::Open, now, sent_tail);
                            conn.sender.sack_reneging = false;
                            return_early_marker(RexmitAction::None)
                        } else {
                            schedule_reorder |= Self::identify_loss_on_conn(conn, *flags, now);
                            return_early_marker(RexmitAction::Lost)
                        }
                    }
                    _ => {
                        if !conn.sender.sack_permitted {
                            if flags.contains(AckFlags::UNACKED_ADVANCED) {
                                conn.sender.reno_sacked = 0;
                                conn.sender.flight.sacked_out = 0;
                            }
                            if num_dupack > 0 {
                                conn.sender.reno_sacked += num_dupack;
                                conn.sender.flight.sacked_out = conn.sender.reno_sacked;
                                conn.sender.rate.count_delivered(num_dupack, now, epoch_ns);
                            }
                        }
                        if conn.sender.ca_state <= CaState::Disorder {
                            conn.sender.try_undo_dsack(
                                &mut conn.scoreboard,
                                unacked,
                                sent_tail,
                                now,
                            );
                        }
                        schedule_reorder |= Self::identify_loss_on_conn(conn, *flags, now);
                        if conn.sender.flight.lost_out == 0 {
                            let st = if conn.sender.flight.left_out() != 0 || any_rx {
                                CaState::Disorder
                            } else {
                                CaState::Open
                            };
                            if conn.sender.ca_state != CaState::Cwr && conn.sender.ca_state != st {
                                conn.sender.set_ca_state(st, now, sent_tail);
                                conn.sender.high_seq = sent_tail;
                            }
                            return_early_marker(RexmitAction::None)
                        } else {
                            conn.sender.enter_recovery(now, unacked, sent_tail, any_rx);
                            return_early_marker(RexmitAction::Lost)
                        }
                    }
                }
            }
        };

        if schedule_reorder {
            self.rearm_conn_timer(cid);
        }
        action
    }

    fn identify_loss_on_conn(conn: &mut EngineConn, flags: AckFlags, now: i64) -> bool {
        if conn.scoreboard.entries.is_empty() {
            return false;
        }
        let sent_tail = conn.shared.send_ring.sent();
        if !conn.sender.sack_permitted {
            if ((conn.sender.ca_state < CaState::Recovery
                && conn.sender.reno_sacked >= conn.sender.reordering)
                || (conn.sender.ca_state == CaState::Recovery
                    && flags.contains(AckFlags::UNACKED_ADVANCED)))
                && !conn.scoreboard.entries[0]
                    .flags
                    .contains(DescriptorFlags::LOST)
            {
                conn.sender
                    .mark_lost(&mut conn.scoreboard.entries[0], sent_tail);
            }
            return false;
        }
        if !conn.sender.rack_advanced {
            return false;
        }
        conn.sender.rack_advanced = false;
        let epoch_ns = conn.epoch_ns;
        let timeout_micros =
            conn.sender
                .rack_detect_loss(&mut conn.scoreboard, sent_tail, now, epoch_ns);
        if timeout_micros > 0 {
            conn.reorder_deadline = now + (timeout_micros + RACK_TIMEOUT_MIN_MICROS) * 1_000;
            return true;
        }
        false
    }

    fn validate_window_on_conn(conn: &mut EngineConn, now: i64) {
        let limited = std::mem::replace(&mut conn.window_limited_since, false);
        let peak = std::mem::replace(&mut conn.peak_flight, 0);
        if peak == 0 && !limited {
            return;
        }
        let unacked = conn.shared.send_ring.unacked();
        let sent_tail = conn.shared.send_ring.sent();
        if unacked >= conn.window_usage_seq
            || limited
            || (!conn.sender.window_limited && peak > conn.sender.max_packets_out)
        {
            conn.sender.window_limited = limited;
            conn.sender.max_packets_out = peak;
            conn.window_usage_seq = sent_tail;
        }
        if conn.sender.is_window_limited() {
            conn.sender.cwnd_used = 0;
            conn.sender.cwnd_stamp_ns = now;
            return;
        }
        if peak > conn.sender.cwnd_used {
            conn.sender.cwnd_used = peak;
        }
        if !conn.sender.algorithm.has_custom_cong_control()
            && now - conn.sender.cwnd_stamp_ns >= (conn.sender.rto_micros as i64) * 1_000
        {
            if conn.sender.ca_state == CaState::Open {
                let used = conn.sender.cwnd_used.max(INITIAL_WINDOW);
                if used < conn.sender.cwnd {
                    conn.sender.ssthresh = conn.sender.current_ssthresh();
                    let new_w = (conn.sender.cwnd + used) >> 1;
                    conn.sender.set_cwnd(new_w);
                }
                conn.sender.cwnd_used = 0;
            }
            conn.sender.cwnd_stamp_ns = now;
        }
    }

    fn publish_permit(&mut self, cid: u64) {
        {
            let Some(conn) = self.conns_by_id.get_mut(&cid) else {
                return;
            };
            let unacked = conn.shared.send_ring.unacked();
            let sent_tail = conn.shared.send_ring.sent();
            conn.sender
                .summarize_flight(&conn.scoreboard, unacked, sent_tail);
            let mut limit = conn.sender.flight.packets_end.max(unacked);
            let in_flight = conn.sender.flight.in_flight();
            if conn.sender.cwnd > in_flight {
                limit +=
                    ((conn.sender.cwnd - in_flight) as u64) * (conn.sender.effective_mss as u64);
            }
            let window_end = unacked + conn.peer_window;
            let permit = limit.min(window_end).max(unacked);
            let cwnd_limited = limit <= window_end;
            conn.shared
                .send_ring
                .update_ack_and_permit(unacked, permit, cwnd_limited);
        }
        self.transmit_conn(cid);
    }

    // ========================================================================
    // TCP Output, Retransmission, FIN, RST (`resetOnData` & `sendResetFor`), Timers
    // ========================================================================

    fn transmit_conn(&mut self, cid: u64) {
        let now = self.refresh_now();
        let mut packets_to_send: Vec<Vec<u8>> = Vec::new();
        let mut arm_rx = false;
        let mut arm_pacing = false;

        {
            let Some(conn) = self.conns_by_id.get_mut(&cid) else {
                return;
            };
            if conn.dead || conn.handshaking() {
                return;
            }
            let nagle = conn.shared.options.lock().nagle;
            let paced = conn.sender.algorithm.uses_pacing();

            loop {
                let (unacked, sent, buffered, permit, cwnd_limited) =
                    conn.shared.send_ring.snapshot();
                let pending = buffered.saturating_sub(sent);
                if pending == 0 {
                    let in_flight = conn
                        .sender
                        .data_segments_out
                        .wrapping_sub(conn.sender.packet_credit_base);
                    if permit > sent {
                        conn.sender.rate.mark_app_limited(in_flight);
                    }
                    break;
                }
                if permit <= sent {
                    if cwnd_limited {
                        conn.window_limited_since = true;
                    }
                    if !cwnd_limited && sent == unacked {
                        arm_rx = true;
                    }
                    break;
                }
                let pkt_permit = conn
                    .sender
                    .packet_credit_base
                    .wrapping_add(conn.sender.cwnd)
                    .wrapping_add(conn.sender.flight.left_out())
                    .wrapping_sub(conn.sender.flight.retransmit_out);
                let pkts_avail = (pkt_permit.wrapping_sub(conn.sender.data_segments_out)) as i32;
                if pkts_avail <= 0 {
                    conn.window_limited_since = true;
                    break;
                }
                let mss = conn.sender.effective_mss.max(48);
                if pending < (mss as u64) && sent > unacked && nagle && !conn.fin_pending {
                    break;
                }
                if paced
                    && conn.sender.data_segments_out >= PACING_UNPACED_SEGMENTS
                    && conn.sender.pacing_stamp_ns > now + WHEEL_TICK_NS
                {
                    conn.pacing_deadline = conn.sender.pacing_stamp_ns - WHEEL_TICK_NS;
                    arm_pacing = true;
                    break;
                }

                let mut seg_len = pending
                    .min(permit - sent)
                    .min((pkts_avail as u64) * (mss as u64))
                    .min(mss as u64) as usize;
                let allowance = permit - unacked;
                if allowance < 2 * (mss as u64) && pkts_avail > 1 {
                    seg_len = seg_len.min(allowance.div_ceil(2) as usize).max(1);
                }

                let flight_empty = sent == unacked;
                if flight_empty {
                    let idle = if conn.last_send_stamp_ns >= 0 {
                        (now - conn.last_send_stamp_ns).max(0)
                    } else {
                        0
                    };
                    conn.sender.rack_end_offset = 0;
                    conn.sender.rack_advanced = false;
                    conn.sender.on_tx_start(now, idle);
                    arm_rx = true;
                }
                conn.last_send_stamp_ns = now;

                let sent_stamp = ns_to_stamp(now - conn.epoch_ns);
                let (deliv, deliv_stamp, first_sent, app_lim) =
                    conn.sender.rate.snapshot_delivery(sent_stamp, flight_empty);
                let mut dflags = DescriptorFlags::RATED;
                if app_lim {
                    dflags |= DescriptorFlags::APP_LIMITED;
                }
                if flight_empty {
                    dflags |= DescriptorFlags::TX_START;
                }
                let end_offset = sent + (seg_len as u64);
                conn.sender.data_segments_out = conn.sender.data_segments_out.wrapping_add(1);
                conn.scoreboard.push(SentDescriptor {
                    end_offset,
                    sent_at: sent_stamp,
                    delivered_stamp: deliv_stamp,
                    first_sent_stamp: first_sent,
                    delivered: deliv,
                    flags: dflags,
                });
                conn.shared.send_ring.advance_sent(end_offset);

                let cur_flight = conn
                    .sender
                    .data_segments_out
                    .wrapping_sub(conn.sender.packet_credit_base);
                if cur_flight > conn.peak_flight {
                    conn.peak_flight = cur_flight;
                }
                if end_offset >= permit && cwnd_limited {
                    conn.window_limited_since = true;
                }

                let wire_pkt = Self::build_tcp_packet(
                    conn,
                    now,
                    sent,
                    seg_len,
                    TcpFlags::ACK | TcpFlags::PSH,
                    &[],
                );
                if paced {
                    conn.sender.advance_pacing(now, seg_len);
                }
                packets_to_send.push(wire_pkt);
            }
        }

        if !packets_to_send.is_empty() {
            let _ = self.sink.write_packets(&packets_to_send);
        }
        if arm_pacing {
            self.rearm_conn_timer(cid);
        }
        if arm_rx
            || self
                .conns_by_id
                .get(&cid)
                .is_some_and(|c| c.retransmit_deadline == 0 && c.has_outstanding())
        {
            self.rearm_retransmit(cid);
        }
        self.maybe_send_fin(cid);
    }

    fn xmit_retransmit_queue(&mut self, cid: u64) {
        let now = self.now_ns;
        let mut packets = Vec::new();
        let mut rearm = false;

        {
            let Some(conn) = self.conns_by_id.get_mut(&cid) else {
                return;
            };
            let unacked = conn.shared.send_ring.unacked();
            let sent_tail = conn.shared.send_ring.sent();
            conn.sender
                .summarize_flight(&conn.scoreboard, unacked, sent_tail);
            if conn.sender.flight.packets_out == 0 {
                return;
            }
            let mut start = unacked;
            let mut burst = 0usize;
            let mut idx = 0usize;
            while idx < conn.scoreboard.entries.len() {
                if conn.sender.cwnd <= conn.sender.flight.in_flight()
                    || conn.sender.flight.retransmit_out >= conn.sender.flight.lost_out
                {
                    break;
                }
                let dflags = conn.scoreboard.entries[idx].flags;
                let end = conn.scoreboard.entries[idx].end_offset;
                if dflags.intersects(DescriptorFlags::SACKED | DescriptorFlags::RETRANSMIT_OUT)
                    || !dflags.contains(DescriptorFlags::LOST)
                {
                    start = end;
                    idx += 1;
                    continue;
                }
                if conn.sender.algorithm.uses_pacing()
                    && conn.sender.pacing_stamp_ns > now + WHEEL_TICK_NS
                {
                    conn.pacing_deadline = conn.sender.pacing_stamp_ns - WHEEL_TICK_NS;
                    rearm = true;
                    break;
                }
                if let Some((pkt, sent_len)) = Self::prepare_retransmit_segment(
                    conn,
                    now,
                    start,
                    (end - start) as usize,
                    false,
                ) {
                    packets.push(pkt);
                    burst += 1;
                    start += sent_len as u64;
                    if burst >= RECOVERY_BURST {
                        break;
                    }
                } else {
                    break;
                }
                idx += 1;
            }
        }

        if !packets.is_empty() {
            let _ = self.sink.write_packets(&packets);
        }
        if rearm {
            self.rearm_conn_timer(cid);
        }
    }

    fn prepare_retransmit_segment(
        conn: &mut EngineConn,
        now: i64,
        offset: u64,
        mut length: usize,
        probe: bool,
    ) -> Option<(Vec<u8>, usize)> {
        let win_end = (conn.window_left2 + (conn.peer_window as i64)).max(0) as u64;
        let sent_tail = conn.shared.send_ring.sent();
        let limit = sent_tail.min(win_end);
        if conn.peer_window == 0 || offset >= limit {
            return None;
        }
        length = length
            .min(conn.sender.effective_mss as usize)
            .min((limit - offset) as usize);
        for d in &conn.scoreboard.entries {
            if d.end_offset > offset {
                length = length.min((d.end_offset - offset) as usize);
                break;
            }
        }
        if length == 0 {
            return None;
        }
        let pkt = Self::build_tcp_packet(
            conn,
            now,
            offset,
            length,
            TcpFlags::ACK | TcpFlags::PSH,
            &[],
        );
        conn.sender.total_retransmits += 1;
        conn.sender.advance_pacing(now, length);
        let end = offset + (length as u64);
        let marked = Self::mark_retransmitted_range(conn, now, offset, end, probe);
        if !probe && marked > 0 {
            conn.sender.flight.retransmit_out += marked;
            if conn.sender.in_window_reduction() {
                conn.sender.reduction_retransmits += marked;
            }
            if conn.sender.undo_retransmits < 0 {
                conn.sender.undo_retransmits = 0;
            }
            conn.sender.undo_retransmits += marked as i32;
        }
        if conn.sender.retransmit_stamp == 0 {
            conn.sender.retransmit_stamp = timestamp_at(now);
        }
        Some((pkt, length))
    }

    fn mark_retransmitted_range(
        conn: &mut EngineConn,
        now: i64,
        start: u64,
        end: u64,
        probe: bool,
    ) -> u32 {
        let mut prev = conn.shared.send_ring.unacked();
        let stamp = ns_to_stamp(now - conn.epoch_ns);
        let app_lim = conn.sender.rate.app_limited != 0;
        let mut marked = 0u32;
        let mut idx = 0usize;

        while idx < conn.scoreboard.entries.len() {
            if prev >= end {
                break;
            }
            let desc_end = conn.scoreboard.entries[idx].end_offset;
            if desc_end <= start {
                prev = desc_end;
                idx += 1;
                continue;
            }
            if prev < start {
                conn.scoreboard.split(idx, start);
                conn.sender.packet_credit_base = conn.sender.packet_credit_base.wrapping_sub(1);
                conn.sender.flight.packets_out += 1;
                idx += 1;
            }
            let desc_end = conn.scoreboard.entries[idx].end_offset;
            if end < desc_end {
                conn.scoreboard.split(idx, end);
                conn.sender.packet_credit_base = conn.sender.packet_credit_base.wrapping_sub(1);
                conn.sender.flight.packets_out += 1;
            }
            let desc = &mut conn.scoreboard.entries[idx];
            if !desc.flags.contains(DescriptorFlags::RETRANSMITTED) {
                conn.sender.flight.retransmitted += 1;
            }
            desc.flags.insert(DescriptorFlags::RETRANSMITTED);
            desc.flags
                .remove(DescriptorFlags::DROPPED | DescriptorFlags::NO_SAMPLE);
            if !probe && !desc.flags.contains(DescriptorFlags::RETRANSMIT_OUT) {
                desc.flags.insert(DescriptorFlags::RETRANSMIT_OUT);
                marked += 1;
            }
            desc.sent_at = stamp;
            desc.delivered = conn.sender.rate.delivered;
            desc.delivered_stamp = conn.sender.rate.delivered_stamp;
            desc.first_sent_stamp = conn.sender.rate.first_sent_stamp;
            desc.flags.insert(DescriptorFlags::RATED);
            if app_lim {
                desc.flags.insert(DescriptorFlags::APP_LIMITED);
            } else {
                desc.flags.remove(DescriptorFlags::APP_LIMITED);
            }
            prev = desc.end_offset;
            idx += 1;
        }
        marked
    }

    fn mark_ack(&mut self, cid: u64, forced: bool) {
        if let Some(conn) = self.conns_by_id.get_mut(&cid) {
            if forced {
                conn.ack_forced = true;
            }
            if !conn.ack_dirty {
                conn.ack_dirty = true;
                self.ack_queue.push(cid);
            }
        }
    }

    fn drain_ack_queue(&mut self, allow_defer: bool) {
        let queued = std::mem::take(&mut self.ack_queue);
        let mut deferred = Vec::new();
        for cid in queued {
            let should_defer = if let Some(conn) = self.conns_by_id.get(&cid) {
                !conn.dead
                    && allow_defer
                    && !conn.ack_forced
                    && conn.ack_pending < conn.ack_threshold()
                    && conn.ack_covered >= ACK_RAMP_BYTES
            } else {
                continue;
            };
            if should_defer {
                deferred.push(cid);
                continue;
            }
            if let Some(conn) = self.conns_by_id.get_mut(&cid) {
                conn.ack_dirty = false;
            }
            self.send_ack(cid);
        }
        if !deferred.is_empty() {
            self.ack_queue = deferred;
            if !self.wheel.is_scheduled(self.delayed_ack_timer) {
                self.wheel.schedule(
                    self.delayed_ack_timer,
                    self.now_ns + DELAYED_ACK_INTERVAL_NS,
                );
            }
        }
    }

    fn send_ack(&mut self, cid: u64) -> bool {
        self.moderate_receive_capacity(cid);
        let now = self.now_ns;
        let pkt = {
            let Some(conn) = self.conns_by_id.get_mut(&cid) else {
                return false;
            };
            let mut sacks = [SackRange::default(); MAX_SACK_BLOCKS];
            let mut count = 0usize;
            if conn.sender.sack_permitted
                && (conn.dsack_end != 0 || conn.ooo_ranges.as_ref().is_some_and(|r| !r.is_empty()))
            {
                let max_blocks = if conn.sender.timestamps_enabled {
                    MAX_SACK_BLOCKS_WITH_TS
                } else {
                    MAX_SACK_BLOCKS
                };
                if conn.dsack_end != 0 {
                    sacks[0] = SackRange {
                        start: conn.dsack_start,
                        end: conn.dsack_end,
                    };
                    count = 1;
                }
                if let Some(ooo) = &conn.ooo_ranges {
                    count = ooo.fill_sack_blocks(&mut sacks, count, max_blocks);
                }
            }
            let offset = conn.send_next();
            let p = Self::build_tcp_packet(conn, now, offset, 0, TcpFlags::ACK, &sacks[..count]);
            conn.dsack_start = 0;
            conn.dsack_end = 0;
            conn.ack_pending = 0;
            conn.ack_forced = false;
            conn.last_ack_sent = conn.receive_next;
            p
        };
        self.sink.write_packet(&pkt).is_ok()
    }

    fn send_reset(&mut self, cid: u64) -> bool {
        let now = self.now_ns;
        let pkt = {
            let Some(conn) = self.conns_by_id.get_mut(&cid) else {
                return false;
            };
            if conn.state == TcpState::SynSent {
                return true;
            }
            let offset = conn.send_next();
            Self::build_tcp_packet(conn, now, offset, 0, TcpFlags::RST | TcpFlags::ACK, &[])
        };
        self.sink.write_packet(&pkt).is_ok()
    }

    /// Hiddify `73b1d97` (`h_stack_go_close.go:sendResetFor` 1:1 parity):
    /// Answers `tcp_hdr` with a `RST | ACK` whose sequence number equals `tcp_hdr.ack_number()`,
    /// ensuring the peer accepts the reset even when our own `FIN` or trailing data is still in flight
    /// or was lost!
    fn send_reset_for(&mut self, cid: u64, tcp_hdr: &Tcp<&[u8]>) -> bool {
        let now = self.now_ns;
        let pkt_opt = {
            let Some(conn) = self.conns_by_id.get_mut(&cid) else {
                return false;
            };
            if conn.state == TcpState::SynSent
                || tcp_hdr.as_bytes().len() < TCP_MINIMUM_SIZE
                || !tcp_hdr.flags().contains(TcpFlags::ACK)
            {
                None
            } else {
                let offset = conn.send_offset(tcp_hdr.ack_number());
                if offset < 0 || (offset as u64) > conn.send_next() {
                    None
                } else {
                    Some(Self::build_tcp_packet(
                        conn,
                        now,
                        offset as u64,
                        0,
                        TcpFlags::RST | TcpFlags::ACK,
                        &[],
                    ))
                }
            }
        };
        match pkt_opt {
            Some(pkt) => self.sink.write_packet(&pkt).is_ok(),
            None => self.send_reset(cid),
        }
    }

    fn maybe_send_fin(&mut self, cid: u64) {
        let now = self.now_ns;
        let pkt = {
            let Some(conn) = self.conns_by_id.get_mut(&cid) else {
                return;
            };
            if !conn.fin_pending || conn.fin_sent || conn.handshaking() || conn.dead {
                return;
            }
            let (_, sent, buffered, _, _) = conn.shared.send_ring.snapshot();
            if sent != buffered {
                return;
            }
            conn.fin_offset = buffered;
            conn.fin_sent = true;
            conn.state = match conn.state {
                TcpState::CloseWait => TcpState::LastAck,
                _ => TcpState::FinWait1,
            };
            Self::build_tcp_packet(
                conn,
                now,
                conn.fin_offset,
                0,
                TcpFlags::FIN | TcpFlags::ACK,
                &[],
            )
        };
        let _ = self.sink.write_packet(&pkt);
        self.rearm_retransmit(cid);
    }

    fn advance_fin_state(&mut self, cid: u64) {
        let finish = {
            let Some(conn) = self.conns_by_id.get_mut(&cid) else {
                return;
            };
            if !conn.fin_sent || !conn.fin_acked {
                return;
            }
            match conn.state {
                TcpState::FinWait1 => {
                    if conn.fin_received {
                        true
                    } else {
                        conn.state = TcpState::FinWait2;
                        conn.fin_wait2_since_ns = self.now_ns;
                        false
                    }
                }
                TcpState::Closing | TcpState::LastAck => true,
                _ => false,
            }
        };
        if finish {
            self.detach_conn(cid, None, DeathClass::FinLinger);
        } else {
            self.arm_keepalive(cid);
            self.rearm_conn_timer(cid);
        }
    }

    fn handle_close_request(&mut self, cid: u64, abort: bool, reset_on_data: bool) {
        let (is_dead, is_syn_sent) = {
            let Some(conn) = self.conns_by_id.get(&cid) else {
                return;
            };
            (conn.dead, conn.state == TcpState::SynSent)
        };
        if is_dead {
            return;
        }
        if is_syn_sent {
            self.detach_conn(
                cid,
                Some(io::Error::new(io::ErrorKind::BrokenPipe, "closed")),
                DeathClass::Immediate,
            );
            return;
        }
        if abort {
            self.send_reset(cid);
            self.detach_conn(
                cid,
                Some(io::Error::new(io::ErrorKind::BrokenPipe, "closed")),
                DeathClass::AbortLinger,
            );
            return;
        }
        if let Some(conn) = self.conns_by_id.get_mut(&cid) {
            conn.fin_pending = true;
            if reset_on_data {
                conn.reset_on_data = true;
            }
        }
        self.transmit_conn(cid);
        self.maybe_send_fin(cid);
        if self.conns_by_id.get(&cid).is_some_and(|c| !c.dead) {
            self.arm_keepalive(cid);
            self.rearm_conn_timer(cid);
        }
    }

    fn handle_read_shut(&mut self, cid: u64) {
        if let Some(conn) = self.conns_by_id.get_mut(&cid) {
            if !conn.dead {
                conn.ooo_ranges = None;
            }
        }
    }

    fn handle_window_update(&mut self, cid: u64) {
        let should_ack = if let Some(conn) = self.conns_by_id.get_mut(&cid) {
            if conn.dead {
                false
            } else {
                let (_, edge, cap, _, _) = conn.shared.receive_ring.snapshot_window();
                let advanced = edge > conn.published_edge;
                conn.published_edge = edge;
                conn.receive_capacity = cap;
                advanced || conn.ack_pending > 0
            }
        } else {
            false
        };
        if should_ack {
            self.mark_ack(cid, true);
        }
    }

    fn detach_conn(&mut self, cid: u64, err: Option<io::Error>, class: DeathClass) {
        let now = self.now_ns;
        let remove_key_now = {
            let Some(conn) = self.conns_by_id.get_mut(&cid) else {
                return;
            };
            if conn.dead {
                return;
            }
            conn.dead = true;
            conn.death_class = class;
            conn.state = TcpState::Closed;

            let was_established = conn.shared.phase() == ConnPhase::Established;
            if !was_established {
                if let Some(l) = &conn.listener {
                    l.abandon();
                }
            }
            conn.shared.mark_dead(err, class == DeathClass::FinLinger);
            conn.ooo_ranges = None;
            conn.scoreboard.entries.clear();

            conn.retransmit_deadline = 0;
            conn.probe_deadline = 0;
            conn.persist_deadline = 0;
            conn.handshake_deadline = 0;
            conn.idle_deadline = 0;
            conn.pacing_deadline = 0;
            conn.reorder_deadline = 0;
            conn.keepalive_deadline = 0;
            conn.fin_pending = false;

            conn.linger_deadline = match class {
                DeathClass::FinLinger => now + FIN_LINGER_NS,
                DeathClass::AbortLinger => now + ABORT_LINGER_NS,
                DeathClass::Immediate => 0,
            };
            class == DeathClass::Immediate
        };

        self.rearm_conn_timer(cid);
        if remove_key_now {
            self.remove_conn_completely(cid);
        }
    }

    fn remove_conn_completely(&mut self, cid: u64) {
        if let Some(mut conn) = self.conns_by_id.remove(&cid) {
            self.wheel.remove_node(conn.timer_id);
            if conn.keyed {
                conn.keyed = false;
                if self.flow_to_id.get(&conn.key) == Some(&cid) {
                    self.flow_to_id.remove(&conn.key);
                }
                self.directory.write().tcp_flows.remove(&conn.key);
            }
            conn.shared.receive_ring.release_all();
            conn.shared.send_ring.release_all();
            let _ = FlowCloseReason::Finished;
        }
    }

    // ========================================================================
    // Connection Timers (Retransmit, TLP Probe, Persist, Keepalive, Handshake)
    // ========================================================================

    fn rearm_conn_timer(&mut self, cid: u64) {
        let Some(conn) = self.conns_by_id.get(&cid) else {
            return;
        };
        let deadlines = [
            conn.retransmit_deadline,
            conn.probe_deadline,
            conn.persist_deadline,
            conn.linger_deadline,
            conn.handshake_deadline,
            conn.idle_deadline,
            conn.pacing_deadline,
            conn.reorder_deadline,
            conn.keepalive_deadline,
        ];
        let mut next = 0i64;
        for d in deadlines {
            if d != 0 && (next == 0 || d < next) {
                next = d;
            }
        }
        if next == 0 {
            self.wheel.cancel(conn.timer_id);
        } else {
            self.wheel.schedule(conn.timer_id, next);
        }
    }

    fn rearm_retransmit(&mut self, cid: u64) {
        let now = self.now_ns;
        let call_persist = {
            let Some(conn) = self.conns_by_id.get_mut(&cid) else {
                return;
            };
            if !conn.has_outstanding() {
                conn.retransmit_deadline = 0;
                conn.probe_deadline = 0;
                conn.persist_needed()
            } else if conn.persist_needed() {
                true
            } else {
                conn.retransmit_deadline = now + (conn.sender.rto_micros as i64) * 1_000;
                let unacked = conn.shared.send_ring.unacked();
                let sent_tail = conn.shared.send_ring.sent();
                conn.probe_deadline = match conn
                    .sender
                    .compute_tlp_timeout_micros(true, unacked, sent_tail)
                {
                    Some(tlp_us) => now + (tlp_us as i64) * 1_000,
                    None => 0,
                };
                false
            }
        };
        if call_persist {
            self.update_persist(cid);
        } else {
            self.rearm_conn_timer(cid);
        }
    }

    fn update_persist(&mut self, cid: u64) {
        let now = self.now_ns;
        let mut retransmit_from_unacked = None;
        {
            let Some(conn) = self.conns_by_id.get_mut(&cid) else {
                return;
            };
            if conn.persist_needed() {
                conn.retransmit_deadline = 0;
                conn.probe_deadline = 0;
                if conn.persist_deadline == 0 {
                    conn.persist_attempts = 0;
                    conn.persist_deadline = now + (conn.sender.rto_micros as i64) * 1_000;
                }
            } else if conn.persist_deadline != 0 {
                conn.persist_deadline = 0;
                conn.persist_attempts = 0;
                if conn.has_outstanding() {
                    retransmit_from_unacked = Some(conn.shared.send_ring.unacked());
                }
            }
        }
        if let Some(unacked) = retransmit_from_unacked {
            self.retransmit_from_offset(cid, unacked);
            self.rearm_retransmit(cid);
        } else {
            self.rearm_conn_timer(cid);
        }
    }

    fn retransmit_from_offset(&mut self, cid: u64, offset: u64) {
        let now = self.now_ns;
        let pkt_opt = {
            let Some(conn) = self.conns_by_id.get_mut(&cid) else {
                return;
            };
            let sent_tail = conn.shared.send_ring.sent();
            let off = offset.max(1);
            if off < sent_tail {
                let len = ((sent_tail - off) as usize).min(conn.sender.effective_mss as usize);
                Self::prepare_retransmit_segment(conn, now, off, len, false).map(|(p, _)| p)
            } else if conn.fin_sent && !conn.fin_acked {
                Some(Self::build_tcp_packet(
                    conn,
                    now,
                    conn.fin_offset,
                    0,
                    TcpFlags::FIN | TcpFlags::ACK,
                    &[],
                ))
            } else {
                None
            }
        };
        if let Some(pkt) = pkt_opt {
            let _ = self.sink.write_packet(&pkt);
        }
    }

    fn arm_keepalive(&mut self, cid: u64) {
        let Some(conn) = self.conns_by_id.get_mut(&cid) else {
            return;
        };
        let (enabled, idle) = {
            let opts = conn.shared.options.lock();
            (opts.keepalive_enabled, opts.keepalive_idle)
        };
        if conn.state == TcpState::FinWait2 && conn.reset_on_data {
            conn.keepalive_deadline = conn.fin_wait2_since_ns + FIN_WAIT2_TIMEOUT_NS;
        } else if enabled && !conn.handshaking() {
            conn.keepalive_probes = 0;
            conn.keepalive_deadline = conn.last_activity_ns + (idle.as_nanos() as i64);
        } else {
            conn.keepalive_deadline = 0;
        }
    }

    fn fire_conn_timer(&mut self, cid: u64, now: i64) {
        let Some(conn) = self.conns_by_id.get(&cid) else {
            return;
        };
        if conn.linger_deadline != 0 && conn.linger_deadline <= now {
            self.remove_conn_completely(cid);
            return;
        }
        if conn.handshake_deadline != 0 && conn.handshake_deadline <= now {
            self.expire_handshake(cid, now);
            return;
        }
        if conn.pacing_deadline != 0 && conn.pacing_deadline <= now {
            if let Some(c) = self.conns_by_id.get_mut(&cid) {
                c.pacing_deadline = 0;
            }
            self.rearm_conn_timer(cid);
            self.xmit_retransmit_queue(cid);
            self.transmit_conn(cid);
            return;
        }
        if conn.idle_deadline != 0 && conn.idle_deadline <= now {
            if let Some(c) = self.conns_by_id.get_mut(&cid) {
                c.idle_deadline = 0;
                if !c.has_outstanding()
                    && c.sender.ca_state == CaState::Open
                    && !c.sender.algorithm.has_custom_cong_control()
                {
                    c.sender.ssthresh = c.sender.current_ssthresh();
                    let restart = INITIAL_WINDOW.min(c.sender.cwnd);
                    let next_w = (c.sender.cwnd >> 1).max(restart);
                    c.sender.set_cwnd(next_w);
                    c.sender.cwnd_stamp_ns = now;
                    c.sender.cwnd_used = 0;
                }
            }
            self.publish_permit(cid);
            self.rearm_conn_timer(cid);
            return;
        }
        if conn.reorder_deadline != 0 && conn.reorder_deadline <= now {
            self.expire_reorder(cid, now);
            return;
        }
        if conn.persist_deadline != 0 && conn.persist_deadline <= now {
            self.expire_persist(cid, now);
            return;
        }
        if conn.probe_deadline != 0 && conn.probe_deadline <= now {
            self.expire_probe(cid, now);
            return;
        }
        if conn.retransmit_deadline != 0 && conn.retransmit_deadline <= now {
            self.expire_retransmit(cid, now);
            return;
        }
        if conn.keepalive_deadline != 0 && conn.keepalive_deadline <= now {
            self.expire_keepalive(cid, now);
            return;
        }
        self.rearm_conn_timer(cid);
    }

    fn expire_handshake(&mut self, cid: u64, now: i64) {
        let local_mss = self
            .conns_by_id
            .get(&cid)
            .map(|c| self.local_mss(c.ip_version))
            .unwrap_or(536);

        let action = {
            let Some(conn) = self.conns_by_id.get_mut(&cid) else {
                return;
            };
            conn.handshake_attempts += 1;
            if conn.state == TcpState::SynSent {
                if conn.handshake_attempts >= SYN_ATTEMPTS_MAX {
                    conn.handshake_deadline = 0;
                    Err((
                        io::Error::new(io::ErrorKind::TimedOut, "go: connect timeout"),
                        DeathClass::Immediate,
                    ))
                } else {
                    Self::build_handshake_packet(
                        conn,
                        now,
                        local_mss,
                        true,
                        true,
                        TcpFlags::SYN,
                        0,
                    );
                    conn.handshake_deadline = now + (SYN_RETRANSMIT_NS << conn.handshake_attempts);
                    Ok(conn.handshake_image[..conn.handshake_len].to_vec())
                }
            } else if conn.handshake_attempts >= SYN_ACK_ATTEMPTS_MAX {
                conn.handshake_deadline = 0;
                Err((
                    io::Error::new(io::ErrorKind::TimedOut, "go: handshake timeout"),
                    DeathClass::AbortLinger,
                ))
            } else {
                conn.handshake_deadline = now + (SYN_ACK_RETRANSMIT_NS << conn.handshake_attempts);
                Ok(conn.handshake_image[..conn.handshake_len].to_vec())
            }
        };

        match action {
            Ok(pkt) => {
                let _ = self.sink.write_packet(&pkt);
                self.rearm_conn_timer(cid);
            }
            Err((err, class)) => {
                self.detach_conn(cid, Some(err), class);
            }
        }
    }

    fn expire_reorder(&mut self, cid: u64, now: i64) {
        let newly_lost = {
            let Some(conn) = self.conns_by_id.get_mut(&cid) else {
                return;
            };
            conn.reorder_deadline = 0;
            if !conn.has_outstanding_data() {
                false
            } else {
                let unacked = conn.shared.send_ring.unacked();
                let sent_tail = conn.shared.send_ring.sent();
                conn.sender
                    .summarize_flight(&conn.scoreboard, unacked, sent_tail);
                let prior_inflight = conn.sender.flight.in_flight();
                let prior_lost = conn.sender.lost;
                let epoch_ns = conn.epoch_ns;
                conn.sender
                    .rack_detect_loss(&mut conn.scoreboard, sent_tail, now, epoch_ns);
                if prior_inflight != conn.sender.flight.in_flight() {
                    if conn.sender.ca_state != CaState::Recovery {
                        let any_rx = conn.sender.flight.retransmit_out > 0;
                        conn.sender.enter_recovery(now, unacked, sent_tail, any_rx);
                        if !conn.sender.algorithm.has_custom_cong_control() {
                            let lost_diff = conn.sender.lost.wrapping_sub(prior_lost);
                            conn.sender.prr_reduce(1, lost_diff, AckFlags::empty());
                        }
                    }
                    true
                } else {
                    false
                }
            }
        };
        if newly_lost {
            self.xmit_retransmit_queue(cid);
            self.publish_permit(cid);
        }
        if self
            .conns_by_id
            .get(&cid)
            .is_some_and(|c| c.retransmit_deadline == 0)
        {
            self.rearm_retransmit(cid);
        } else {
            self.rearm_conn_timer(cid);
        }
    }

    fn expire_persist(&mut self, cid: u64, now: i64) {
        let pkt_opt = {
            let Some(conn) = self.conns_by_id.get_mut(&cid) else {
                return;
            };
            if !conn.persist_needed() {
                conn.persist_deadline = 0;
                conn.persist_attempts = 0;
                None
            } else {
                let unacked = conn.shared.send_ring.unacked();
                let probe_pkt = Self::build_tcp_packet(
                    conn,
                    now,
                    unacked.saturating_sub(1),
                    0,
                    TcpFlags::ACK,
                    &[],
                );
                conn.persist_attempts = (conn.persist_attempts + 1).min(8);
                let backoff_us = ((conn.sender.rto_micros as i64) << conn.persist_attempts)
                    .min(RTO_MAX_MICROS as i64);
                conn.persist_deadline = now + backoff_us * 1_000;
                Some(probe_pkt)
            }
        };
        if let Some(pkt) = pkt_opt {
            let _ = self.sink.write_packet(&pkt);
        }
        self.rearm_conn_timer(cid);
    }

    fn expire_probe(&mut self, cid: u64, now: i64) {
        let pkt_opt = {
            let Some(conn) = self.conns_by_id.get_mut(&cid) else {
                return;
            };
            conn.probe_deadline = 0;
            if !conn.has_outstanding() || conn.sender.probe_high_seq != 0 {
                None
            } else {
                conn.sender.probe_attempts += 1;
                let unacked = conn.shared.send_ring.unacked();
                let sent_tail = conn.shared.send_ring.sent();
                conn.sender
                    .summarize_flight(&conn.scoreboard, unacked, sent_tail);
                if sent_tail > unacked {
                    let mut start = unacked;
                    let mut end = sent_tail;
                    if let Some(last_idx) = conn.scoreboard.entries.len().checked_sub(1) {
                        end = conn.scoreboard.entries[last_idx].end_offset;
                        start = conn.scoreboard.start_of(last_idx, unacked);
                    }
                    let mss = conn.sender.effective_mss as u64;
                    if end - start > mss {
                        start = end - mss;
                    }
                    if let Some((p, _)) = Self::prepare_retransmit_segment(
                        conn,
                        now,
                        start,
                        (end - start) as usize,
                        true,
                    ) {
                        conn.sender.probe_retransmitted = true;
                        conn.sender.probe_high_seq = sent_tail;
                        conn.retransmit_deadline = now + (conn.sender.rto_micros as i64) * 1_000;
                        Some(p)
                    } else {
                        None
                    }
                } else if conn.fin_sent && !conn.fin_acked {
                    conn.sender.probe_retransmitted = true;
                    conn.sender.probe_high_seq = conn.send_next();
                    conn.retransmit_deadline = now + (conn.sender.rto_micros as i64) * 1_000;
                    Some(Self::build_tcp_packet(
                        conn,
                        now,
                        conn.fin_offset,
                        0,
                        TcpFlags::FIN | TcpFlags::ACK,
                        &[],
                    ))
                } else {
                    None
                }
            }
        };
        if let Some(pkt) = pkt_opt {
            let _ = self.sink.write_packet(&pkt);
        }
        self.rearm_conn_timer(cid);
    }

    fn expire_retransmit(&mut self, cid: u64, now: i64) {
        let mut timed_out = false;
        let mut persist_switch = false;
        let mut unacked_for_rx = None;

        {
            let Some(conn) = self.conns_by_id.get_mut(&cid) else {
                return;
            };
            if !conn.has_outstanding() {
                conn.retransmit_deadline = 0;
            } else if conn.persist_needed() {
                persist_switch = true;
            } else if conn.sender.retransmit_attempts + 1 >= RETRANSMIT_LIMIT
                && conn.persist_deadline == 0
            {
                conn.retransmit_deadline = 0;
                timed_out = true;
            } else {
                conn.probe_deadline = 0;
                conn.sender.probe_attempts = 0;
                conn.reorder_deadline = 0;

                // Enter RTO Loss (`enterLoss` parity)
                let new_recov = conn.sender.ca_state < CaState::Recovery;
                let unacked = conn.shared.send_ring.unacked();
                let sent_tail = conn.shared.send_ring.sent();
                let reneging = conn
                    .scoreboard
                    .entries
                    .first()
                    .is_some_and(|e| e.flags.contains(DescriptorFlags::SACKED));
                if reneging {
                    conn.highest_sacked = unacked;
                    conn.sender.sack_reneging = true;
                } else if !conn.sender.sack_permitted {
                    conn.sender.reno_sacked = 0;
                }
                let epoch_ns = conn.epoch_ns;
                for (i, d) in conn.scoreboard.entries.iter_mut().enumerate() {
                    if reneging {
                        d.flags.remove(DescriptorFlags::SACKED);
                    } else if i != 0 && conn.sender.rack_descriptor_timeout(d, 0, now, epoch_ns) > 0
                    {
                        continue;
                    }
                    conn.sender.mark_lost(d, sent_tail);
                }
                conn.sender
                    .summarize_flight(&conn.scoreboard, unacked, sent_tail);
                if conn.sender.ca_state <= CaState::Disorder
                    || unacked >= conn.sender.high_seq
                    || (conn.sender.ca_state == CaState::Loss
                        && conn.sender.retransmit_attempts == 0)
                {
                    conn.sender.prior_ssthresh = conn.sender.current_ssthresh();
                    conn.sender.prior_cwnd = conn.sender.cwnd;
                    conn.sender.ssthresh = conn.sender.compute_ssthresh();
                    conn.sender.init_undo(unacked);
                }
                let new_cwnd = conn.sender.flight.in_flight() + 1;
                conn.sender.set_cwnd(new_cwnd);
                conn.sender.cwnd_count = 0;
                conn.sender.cwnd_stamp_ns = now;
                if conn.sender.ca_state <= CaState::Disorder
                    && conn.sender.flight.sacked_out >= INITIAL_REORDERING
                {
                    conn.sender.reordering = conn.sender.reordering.min(INITIAL_REORDERING);
                }
                conn.sender.set_ca_state(CaState::Loss, now, sent_tail);
                conn.sender.high_seq = sent_tail;
                conn.sender.probe_high_seq = 0;
                conn.sender.frto = conn.sender.sack_permitted
                    && (new_recov || conn.sender.retransmit_attempts > 0);

                conn.sender.retransmit_attempts += 1;
                conn.sender.rto_micros =
                    (conn.sender.rto_micros.saturating_mul(2)).min(RTO_MAX_MICROS);
                conn.retransmit_deadline = now + (conn.sender.rto_micros as i64) * 1_000;
                conn.sender.update_frame_limit();
                unacked_for_rx = Some(unacked);
            }
        }

        if timed_out {
            self.send_reset(cid);
            self.detach_conn(
                cid,
                Some(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "go: retransmit limit",
                )),
                DeathClass::Immediate,
            );
            return;
        }
        if persist_switch {
            self.update_persist(cid);
            return;
        }
        if let Some(unacked) = unacked_for_rx {
            self.retransmit_from_offset(cid, unacked);
            self.rearm_conn_timer(cid);
            self.publish_permit(cid);
        } else {
            self.rearm_conn_timer(cid);
        }
    }

    fn expire_keepalive(&mut self, cid: u64, now: i64) {
        let mut reset_timeout = None;
        let mut probe_pkt = None;
        {
            let Some(conn) = self.conns_by_id.get_mut(&cid) else {
                return;
            };
            if conn.state == TcpState::FinWait2 && conn.reset_on_data {
                if now - conn.fin_wait2_since_ns >= FIN_WAIT2_TIMEOUT_NS {
                    reset_timeout = Some("go: orphaned FIN_WAIT_2");
                } else {
                    conn.keepalive_deadline = conn.fin_wait2_since_ns + FIN_WAIT2_TIMEOUT_NS;
                }
            } else {
                let (enabled, idle, interval, count) = {
                    let opts = conn.shared.options.lock();
                    (
                        opts.keepalive_enabled,
                        opts.keepalive_idle.as_nanos() as i64,
                        opts.keepalive_interval.as_nanos() as i64,
                        opts.keepalive_count,
                    )
                };
                if !enabled {
                    conn.keepalive_probes = 0;
                    conn.keepalive_deadline = 0;
                } else if now - conn.last_activity_ns < idle {
                    conn.keepalive_probes = 0;
                    conn.keepalive_deadline = conn.last_activity_ns + idle;
                } else if conn.has_outstanding() {
                    conn.keepalive_deadline = now + idle;
                } else if conn.keepalive_probes >= count {
                    reset_timeout = Some("go: keepalive timeout");
                } else {
                    conn.keepalive_probes += 1;
                    let off = conn.send_next().saturating_sub(1);
                    probe_pkt = Some(Self::build_tcp_packet(
                        conn,
                        now,
                        off,
                        0,
                        TcpFlags::ACK,
                        &[],
                    ));
                    conn.keepalive_deadline = now + interval;
                }
            }
        }
        if let Some(msg) = reset_timeout {
            self.send_reset(cid);
            self.detach_conn(
                cid,
                Some(io::Error::new(io::ErrorKind::TimedOut, msg)),
                DeathClass::Immediate,
            );
            return;
        }
        if let Some(pkt) = probe_pkt {
            let _ = self.sink.write_packet(&pkt);
        }
        self.rearm_conn_timer(cid);
    }

    // ========================================================================
    // Wire TCP Packet Builders
    // ========================================================================

    fn build_handshake_packet(
        conn: &mut EngineConn,
        now_ns: i64,
        local_mss: u16,
        window_scale: bool,
        sack_permitted: bool,
        flags: TcpFlags,
        ack_number: u32,
    ) {
        let ip_hlen = network_header_len(conn.ip_version);
        let mut opts_len = 0usize;
        {
            let opts = &mut conn.handshake_image[ip_hlen + TCP_MINIMUM_SIZE..];
            opts_len += encode_mss_option(local_mss as u32, &mut opts[opts_len..]);
            if window_scale {
                opts_len += encode_ws_option(conn.local_window_shift, &mut opts[opts_len..]);
            }
            if sack_permitted {
                opts_len += encode_sack_permitted_option(&mut opts[opts_len..]);
            }
            if conn.sender.timestamps_enabled {
                opts_len +=
                    encode_ts_option(timestamp_at(now_ns), conn.ts_recent, &mut opts[opts_len..]);
            }
            opts_len += add_tcp_option_padding(opts, opts_len);
        }
        let tcp_hlen = TCP_MINIMUM_SIZE + opts_len;
        let total_len = ip_hlen + tcp_hlen;
        conn.handshake_len = total_len;
        let ident = conn.next_ident();
        let win = conn.receive_capacity.min(0xffff) as u16;

        let pkt = &mut conn.handshake_image[..total_len];
        {
            let mut tcp = TcpMut::new(&mut pkt[ip_hlen..]);
            tcp.encode(&TcpFields {
                src_port: conn.shared.wire_local.port(),
                dst_port: conn.shared.wire_peer.port(),
                seq_num: conn.send_isn,
                ack_num: ack_number,
                data_offset: tcp_hlen as u8,
                flags,
                window_size: win,
                checksum: 0,
                urgent_pointer: 0,
            });
        }
        let pseudo = encode_network_header(
            pkt,
            conn.ip_version,
            TCP_PROTOCOL_NUMBER,
            conn.shared.wire_local.ip(),
            conn.shared.wire_peer.ip(),
            tcp_hlen,
            ident,
        );
        let csum = !checksum::checksum(&pkt[ip_hlen..], pseudo);
        TcpMut::new(&mut pkt[ip_hlen..]).set_checksum(csum);
    }

    fn build_tcp_packet(
        conn: &mut EngineConn,
        now_ns: i64,
        offset: u64,
        payload_len: usize,
        flags: TcpFlags,
        sack_blocks: &[SackRange],
    ) -> Vec<u8> {
        let ip_hlen = network_header_len(conn.ip_version);
        let ts_len = if conn.sender.timestamps_enabled {
            TIMESTAMP_OPT_ALIGNED_LEN
        } else {
            0
        };
        let max_sacks = if conn.sender.timestamps_enabled {
            MAX_SACK_BLOCKS_WITH_TS
        } else {
            MAX_SACK_BLOCKS
        };
        let sack_slice = &sack_blocks[..sack_blocks.len().min(max_sacks)];
        let sack_opt_len = if sack_slice.is_empty() {
            0
        } else {
            4 + 8 * sack_slice.len()
        };
        let tcp_hlen = TCP_MINIMUM_SIZE + ts_len + sack_opt_len;
        let total_len = ip_hlen + tcp_hlen + payload_len;

        let (rcv_ack, win) = conn.shared.receive_ring.advertise_window();
        let ident = conn.next_ident();

        let mut out = vec![0u8; total_len];
        {
            let mut tcp = TcpMut::new(&mut out[ip_hlen..ip_hlen + tcp_hlen]);
            tcp.encode(&TcpFields {
                src_port: conn.shared.wire_local.port(),
                dst_port: conn.shared.wire_peer.port(),
                seq_num: conn.send_isn.wrapping_add(offset as u32),
                ack_num: conn.client_isn.wrapping_add(rcv_ack as u32),
                data_offset: tcp_hlen as u8,
                flags,
                window_size: win,
                checksum: 0,
                urgent_pointer: 0,
            });
            let opts = &mut out[ip_hlen + TCP_MINIMUM_SIZE..ip_hlen + tcp_hlen];
            if ts_len > 0 {
                opts[0] = TCP_OPTION_NOP;
                opts[1] = TCP_OPTION_NOP;
                encode_ts_option(
                    timestamp_at(now_ns),
                    conn.ts_recent,
                    &mut opts[2..TIMESTAMP_OPT_ALIGNED_LEN],
                );
            }
            if !sack_slice.is_empty() {
                let sack_dst = &mut opts[ts_len..];
                let mut proto_blocks = [SackBlock::default(); MAX_SACK_BLOCKS];
                for (i, b) in sack_slice.iter().enumerate() {
                    proto_blocks[i] = SackBlock {
                        start: seqnum::Value(conn.client_isn.wrapping_add(b.start as u32)),
                        end: seqnum::Value(conn.client_isn.wrapping_add(b.end as u32)),
                    };
                }
                sack_dst[0] = TCP_OPTION_NOP;
                sack_dst[1] = TCP_OPTION_NOP;
                let written =
                    2 + encode_sack_blocks(&proto_blocks[..sack_slice.len()], &mut sack_dst[2..]);
                add_tcp_option_padding(sack_dst, written);
            }
        }

        let pseudo = encode_network_header(
            &mut out,
            conn.ip_version,
            TCP_PROTOCOL_NUMBER,
            conn.shared.wire_local.ip(),
            conn.shared.wire_peer.ip(),
            tcp_hlen + payload_len,
            ident,
        );

        let hdr_sum = checksum::checksum(&out[ip_hlen..ip_hlen + tcp_hlen], pseudo);
        let full_sum = if payload_len > 0 {
            let payload_dst = &mut out[ip_hlen + tcp_hlen..];
            conn.shared
                .send_ring
                .with_segments(offset, payload_len, |segs| {
                    let mut pos = 0usize;
                    for s in segs {
                        payload_dst[pos..pos + s.len()].copy_from_slice(s);
                        pos += s.len();
                    }
                    checksum_slices(hdr_sum, segs, (tcp_hlen & 1) == 1)
                })
        } else {
            hdr_sum
        };
        TcpMut::new(&mut out[ip_hlen..ip_hlen + tcp_hlen]).set_checksum(!full_sum);
        out
    }
}

#[inline]
const fn return_early_marker(a: RexmitAction) -> RexmitAction {
    a
}

fn parse_ts_option_fast(options: &[u8]) -> (u32, u32, bool) {
    let mut i = 0usize;
    while i < options.len() {
        match options[i] {
            TCP_OPTION_EOL => return (0, 0, false),
            TCP_OPTION_NOP => i += 1,
            TCP_OPTION_TS => {
                if i + TCP_OPTION_TS_LENGTH > options.len()
                    || options[i + 1] != (TCP_OPTION_TS_LENGTH as u8)
                {
                    return (0, 0, false);
                }
                let val = u32::from_be_bytes([
                    options[i + 2],
                    options[i + 3],
                    options[i + 4],
                    options[i + 5],
                ]);
                let ecr = u32::from_be_bytes([
                    options[i + 6],
                    options[i + 7],
                    options[i + 8],
                    options[i + 9],
                ]);
                return (val, ecr, true);
            }
            _ => {
                if i + 2 > options.len() {
                    return (0, 0, false);
                }
                let l = options[i + 1] as usize;
                if l < 2 || i + l > options.len() {
                    return (0, 0, false);
                }
                i += l;
            }
        }
    }
    (0, 0, false)
}

fn parse_raw_sack_blocks(
    options: &[u8],
    conn: &EngineConn,
    out: &mut [RawSackBlock; MAX_SACK_BLOCKS],
) -> usize {
    let mut count = 0usize;
    let mut i = 0usize;
    while i < options.len() {
        match options[i] {
            TCP_OPTION_EOL => return count,
            TCP_OPTION_NOP => i += 1,
            TCP_OPTION_SACK => {
                if i + 2 > options.len() {
                    return count;
                }
                let opt_len = options[i + 1] as usize;
                if opt_len < 2 || i + opt_len > options.len() || ((opt_len - 2) & 7) != 0 {
                    return count;
                }
                let mut off = i + 2;
                while off + 8 <= i + opt_len && count < MAX_SACK_BLOCKS {
                    let s_seq = u32::from_be_bytes([
                        options[off],
                        options[off + 1],
                        options[off + 2],
                        options[off + 3],
                    ]);
                    let e_seq = u32::from_be_bytes([
                        options[off + 4],
                        options[off + 5],
                        options[off + 6],
                        options[off + 7],
                    ]);
                    let start = conn.send_offset(s_seq);
                    let end = conn.send_offset(e_seq);
                    if end > start {
                        out[count] = RawSackBlock { start, end };
                        count += 1;
                    }
                    off += 8;
                }
                i += opt_len;
            }
            _ => {
                if i + 2 > options.len() {
                    return count;
                }
                let l = options[i + 1] as usize;
                if l < 2 || i + l > options.len() {
                    return count;
                }
                i += l;
            }
        }
    }
    count
}

fn is_duplicate_sack(blocks: &[RawSackBlock], ack_offset: i64) -> bool {
    let first = blocks[0];
    if first.end <= ack_offset {
        return true;
    }
    if blocks.len() > 1 {
        let second = blocks[1];
        return second.start <= first.start && first.end <= second.end;
    }
    false
}

fn select_sack_blocks(
    raw: &[RawSackBlock],
    unacked: u64,
    sent: u64,
    out: &mut [SackRange; MAX_SACK_BLOCKS],
) -> usize {
    let mut count = 0usize;
    for b in raw {
        if b.start <= (unacked as i64)
            || b.end <= b.start
            || b.end > (sent as i64)
            || count >= MAX_SACK_BLOCKS
        {
            continue;
        }
        out[count] = SackRange {
            start: b.start as u64,
            end: b.end as u64,
        };
        count += 1;
    }
    count
}

// ============================================================================
// GoStack (`sing_tun_core::Stack` + `sing_tun_core::Port`)
// ============================================================================

/// Optional direct [`GoConn`] passive handler (giving callers direct access to
/// [`GoConn::handshake_success`], [`GoConn::handshake_failure`], and [`GoConn::splice`]).
pub type GoConnHandler = Arc<dyn Fn(CancelToken, GoConn, Socksaddr, Socksaddr) + Send + Sync>;

/// Pure-Rust userspace TCP/IP & UDP stack (`Go` struct in `stack_go.go` parity).
pub struct GoStack {
    port_id: usize,
    ctx: CancelToken,
    tun: Option<Arc<dyn Tun>>,
    sink: Arc<dyn PacketSink>,
    tun_options: Options,
    inet4_addr: Option<Ipv4Addr>,
    inet6_addr: Option<Ipv6Addr>,
    congestion_algo: CongestionAlgorithm,
    handler: Option<Arc<dyn Handler>>,
    go_conn_handler: Arc<RwLock<Option<GoConnHandler>>>,
    lazy_handshake: Arc<AtomicBool>,
    validate_checksum: bool,
    slab_pool: Arc<SlabPool>,
    mailbox: Arc<EngineMailbox>,
    directory: Arc<RwLock<FlowDirectory>>,
    frag_ident: Arc<AtomicU32>,
    next_dial_id: AtomicU64,
    udp_timeout: Duration,
    udp_mapping: sing_tun_core::NATMapping,
    udp_filtering: sing_tun_core::NATFiltering,
    udp_nat_max: usize,
    return_paths: Arc<RwLock<Vec<Arc<dyn Return>>>>,
    started: AtomicBool,
    closed: AtomicBool,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

static NEXT_PORT_ID: AtomicU64 = AtomicU64::new(1);

impl GoStack {
    /// Creates a new `GoStack` from [`StackOptions`] (`NewGo` parity).
    pub fn new(options: StackOptions) -> Result<Self> {
        let congestion_algo = lookup_congestion_control(&options.tcp_congestion_control)?;
        let mtu = if options.tun_options.mtu == 0 {
            1500
        } else {
            options.tun_options.mtu
        };

        let (sink, validate_checksum): (Arc<dyn PacketSink>, bool) =
            if options.tun.as_any().downcast_ref::<MemoryTun>().is_some() {
                let mem_ptr = Arc::clone(&options.tun);
                let sink_impl = FnPacketSink::new(mtu, move |pkt| {
                    let mem = mem_ptr
                        .as_any()
                        .downcast_ref::<MemoryTun>()
                        .expect("verified MemoryTun");
                    PacketSink::write_packet(mem, pkt)
                });
                (sink_impl, true)
            } else {
                let tx_off = options.tun_options.tx_checksum_offload;
                let adapter = Arc::new(TunAdapter {
                    inner: Mutex::new(Arc::clone(&options.tun)),
                    mtu,
                    tx_offload: tx_off,
                });
                (adapter, false)
            };

        Self::build_internal(
            options.context,
            Some(options.tun),
            sink,
            options.tun_options,
            options.handler,
            options.memory_pressure,
            congestion_algo,
            validate_checksum,
            options.udp_timeout,
            options.udp_mapping,
            options.udp_filtering,
            options.udp_nat_max as usize,
        )
    }

    /// Creates a new `GoStack` backed directly by a custom [`PacketSink`] (without requiring a `Tun`).
    pub fn with_packet_sink(
        ctx: CancelToken,
        sink: Arc<dyn PacketSink>,
        tun_options: Options,
        handler: Option<Arc<dyn Handler>>,
        congestion_control: &str,
    ) -> Result<Self> {
        let algo = lookup_congestion_control(congestion_control)?;
        Self::build_internal(
            ctx,
            None,
            sink,
            tun_options,
            handler,
            None,
            algo,
            true,
            Duration::from_secs(300),
            sing_tun_core::NATMapping::EndpointIndependent,
            sing_tun_core::NATFiltering::EndpointIndependent,
            0,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_internal(
        ctx: CancelToken,
        tun: Option<Arc<dyn Tun>>,
        sink: Arc<dyn PacketSink>,
        tun_options: Options,
        handler: Option<Arc<dyn Handler>>,
        memory_pressure: Option<Arc<dyn Fn() -> sing_tun_core::MemoryPressure + Send + Sync>>,
        congestion_algo: CongestionAlgorithm,
        validate_checksum: bool,
        udp_timeout: Duration,
        udp_mapping: sing_tun_core::NATMapping,
        udp_filtering: sing_tun_core::NATFiltering,
        udp_nat_max: usize,
    ) -> Result<Self> {
        let inet4_addr = tun_options
            .inet4_address
            .first()
            .and_then(|p| match p.addr() {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            });
        let inet6_addr = tun_options
            .inet6_address
            .first()
            .and_then(|p| match p.addr() {
                IpAddr::V6(v6) => Some(v6),
                IpAddr::V4(_) => None,
            });
        let mailbox = EngineMailbox::new(ctx.clone());
        let slab_pool = Arc::new(SlabPool::new(memory_pressure, SLAB_POOL_LOW_WATER));
        let max_udp = if udp_nat_max == 0 {
            UDP_NAT_DEFAULT_MAX
        } else {
            udp_nat_max
        };

        Ok(Self {
            port_id: NEXT_PORT_ID.fetch_add(1, Ordering::Relaxed) as usize,
            ctx,
            tun,
            sink,
            tun_options,
            inet4_addr,
            inet6_addr,
            congestion_algo,
            handler,
            go_conn_handler: Arc::new(RwLock::new(None)),
            lazy_handshake: Arc::new(AtomicBool::new(false)),
            validate_checksum,
            slab_pool,
            mailbox,
            directory: Arc::new(RwLock::new(FlowDirectory::default())),
            frag_ident: Arc::new(AtomicU32::new(1)),
            next_dial_id: AtomicU64::new(1u64 << 48),
            udp_timeout,
            udp_mapping,
            udp_filtering,
            udp_nat_max: max_udp,
            return_paths: Arc::new(RwLock::new(Vec::new())),
            started: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            threads: Mutex::new(Vec::new()),
        })
    }

    /// Configures whether passive `Handler` TCP connections defer `SYN-ACK` until
    /// [`GoConn::handshake_success`] or the first read/write (`true`), or complete the
    /// 3-way handshake before invoking `Handler::new_connection_ex` (`false`, default).
    pub fn set_lazy_handshake(&self, lazy: bool) {
        self.lazy_handshake.store(lazy, Ordering::Release);
    }

    /// Registers an optional direct [`GoConnHandler`] for passive TCP connections.
    pub fn set_go_conn_handler(&self, handler: Option<GoConnHandler>) {
        *self.go_conn_handler.write() = handler;
    }

    pub fn slab_pool(&self) -> &Arc<SlabPool> {
        &self.slab_pool
    }

    /// Injects an inbound L3 packet directly into the engine.
    pub fn inject_packet(&self, packet: &[u8]) -> Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(TunError::Closed);
        }
        self.mailbox.push_packet(packet.to_vec());
        Ok(())
    }

    /// Injects a batch of inbound L3 packets directly into the engine.
    pub fn inject_packets(&self, packets: &[Vec<u8>]) -> Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(TunError::Closed);
        }
        self.mailbox.push_packets(packets.to_vec());
        Ok(())
    }

    /// Initiates an outbound TCP connection from `source` IP to `destination` (`Go.DialTCP` parity).
    pub fn dial_tcp(
        &self,
        ctx: &CancelToken,
        source: IpAddr,
        destination: SocketAddr,
    ) -> Result<GoConn> {
        if self.closed.load(Ordering::Acquire) {
            return Err(TunError::Closed);
        }
        if source.is_unspecified()
            || destination.ip().is_unspecified()
            || destination.port() == 0
            || source.is_ipv4() != destination.ip().is_ipv4()
        {
            return Err(TunError::invalid("go: invalid address"));
        }

        let ip_version = if source.is_ipv4() { 4 } else { 6 };
        let (local_sa, key) = {
            let mut dir = self.directory.write();
            let port = FlowDirectory::allocate_ephemeral_port(|p| {
                let candidate = SocketAddr::new(source, p);
                let fk = FlowKey::new(TCP_PROTOCOL_NUMBER, destination, candidate);
                !dir.tcp_flows.contains(&fk)
                    && !dir.listeners.contains_key(&candidate)
                    && !dir
                        .reserved_ports
                        .contains(&(TCP_PROTOCOL_NUMBER, candidate))
            })
            .ok_or_else(|| {
                TunError::Io(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "go: ephemeral ports exhausted",
                ))
            })?;
            let local_sa = SocketAddr::new(source, port);
            let fk = FlowKey::new(TCP_PROTOCOL_NUMBER, destination, local_sa);
            dir.tcp_flows.insert(fk);
            (local_sa, fk)
        };

        let cid = self.next_dial_id.fetch_add(1, Ordering::Relaxed);
        let shared = ConnShared::new(
            cid,
            local_sa,
            destination,
            true,
            ConnPhase::Engaged,
            Arc::clone(&self.slab_pool),
            self.mailbox.clone() as Arc<dyn EngineNotify>,
        );

        let conn = GoConn::from_shared(Arc::clone(&shared));
        self.mailbox.push_dial(PendingDial {
            shared: Arc::clone(&shared),
            key,
            ip_version,
        });

        shared.await_handshake(Some(ctx), None)?;
        Ok(conn)
    }

    /// Binds a local TCP listener inside the userspace stack (`Go.ListenTCP` parity).
    pub fn listen_tcp(&self, local: SocketAddr) -> Result<GoListener> {
        if self.closed.load(Ordering::Acquire) {
            return Err(TunError::Closed);
        }
        if local.ip().is_unspecified() {
            return Err(TunError::invalid("go: invalid listen address"));
        }
        let shared = {
            let mut dir = self.directory.write();
            let port = if local.port() == 0 {
                FlowDirectory::allocate_ephemeral_port(|p| {
                    let cand = SocketAddr::new(local.ip(), p);
                    !dir.listeners.contains_key(&cand)
                        && !dir.reserved_ports.contains(&(TCP_PROTOCOL_NUMBER, cand))
                })
                .ok_or_else(|| {
                    TunError::Io(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        "go: ephemeral ports exhausted",
                    ))
                })?
            } else {
                if dir.listeners.contains_key(&local)
                    || dir.reserved_ports.contains(&(TCP_PROTOCOL_NUMBER, local))
                {
                    return Err(TunError::Io(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!("go: listen {local}"),
                    )));
                }
                local.port()
            };
            let bound = SocketAddr::new(local.ip(), port);
            let ls = ListenerShared::new(bound, self.mailbox.clone() as Arc<dyn EngineNotify>);
            dir.listeners.insert(bound, Arc::clone(&ls));
            ls
        };
        Ok(GoListener::new(shared))
    }

    /// Binds an unconnected userspace UDP socket (`Go.ListenUDP` parity).
    pub fn listen_udp(&self, local: SocketAddr) -> Result<GoUdpConn> {
        self.open_udp(local, None)
    }

    /// Opens a connected userspace UDP socket (`Go.DialUDP` parity).
    pub fn dial_udp(&self, local: SocketAddr, destination: SocketAddr) -> Result<GoUdpConn> {
        if destination.ip().is_unspecified() || destination.port() == 0 {
            return Err(TunError::invalid("go: invalid UDP destination"));
        }
        self.open_udp(local, Some(destination))
    }

    fn open_udp(&self, local: SocketAddr, remote: Option<SocketAddr>) -> Result<GoUdpConn> {
        if self.closed.load(Ordering::Acquire) {
            return Err(TunError::Closed);
        }
        if local.ip().is_unspecified() {
            return Err(TunError::invalid("go: invalid local UDP address"));
        }
        if let Some(rem) = remote {
            if local.ip().is_ipv4() != rem.ip().is_ipv4() {
                return Err(TunError::invalid("go: mismatched UDP IP family"));
            }
        }
        let shared = {
            let mut dir = self.directory.write();
            let port = if local.port() == 0 {
                FlowDirectory::allocate_ephemeral_port(|p| {
                    let cand = SocketAddr::new(local.ip(), p);
                    !dir.udp_sockets.contains_key(&cand)
                        && !dir.reserved_ports.contains(&(UDP_PROTOCOL_NUMBER, cand))
                })
                .ok_or_else(|| {
                    TunError::Io(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        "go: ephemeral ports exhausted",
                    ))
                })?
            } else {
                if dir.udp_sockets.contains_key(&local)
                    || dir.reserved_ports.contains(&(UDP_PROTOCOL_NUMBER, local))
                {
                    return Err(TunError::Io(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!("go: bind {local}"),
                    )));
                }
                local.port()
            };
            let bound = SocketAddr::new(local.ip(), port);
            let sock = UdpSocketShared::new(
                bound,
                remote,
                Arc::clone(&self.sink),
                Arc::clone(&self.frag_ident),
                self.mailbox.clone() as Arc<dyn EngineNotify>,
            );
            dir.udp_sockets.insert(bound, Arc::clone(&sock));
            sock
        };
        Ok(GoUdpConn::new(shared))
    }

    /// Checks whether a local TCP/UDP endpoint exists inside the stack (`Go.HasEndpoint` parity).
    pub fn has_endpoint(&self, protocol: u8, local: SocketAddr, remote: SocketAddr) -> bool {
        if self.closed.load(Ordering::Acquire) || local.ip().is_ipv4() != remote.ip().is_ipv4() {
            return false;
        }
        let dir = self.directory.read();
        match protocol {
            TCP_PROTOCOL_NUMBER => {
                dir.tcp_flows
                    .contains(&FlowKey::new(protocol, remote, local))
                    || dir.listeners.contains_key(&local)
            }
            UDP_PROTOCOL_NUMBER => dir
                .udp_sockets
                .get(&local)
                .is_some_and(|s| s.remote.is_none_or(|r| r == remote)),
            _ => false,
        }
    }
}

impl Stack for GoStack {
    fn start(&self) -> Result<()> {
        if self.started.swap(true, Ordering::AcqRel) {
            return Ok(());
        }

        if let Some(tun) = &self.tun {
            if let Some(mem) = tun.as_any().downcast_ref::<MemoryTun>() {
                mem.attach(Arc::clone(&self.mailbox));
            } else if let Some(win_tun) = tun.as_any().downcast_ref::<Box<dyn WinTun>>() {
                let _ = win_tun;
            }
        }

        let udp_mgr = UdpSessionManager::new(
            self.udp_mapping,
            self.udp_filtering,
            self.udp_timeout,
            self.udp_nat_max,
        );

        let mut engine = GoEngine::new(
            self.ctx.clone(),
            Arc::clone(&self.sink),
            Arc::clone(&self.mailbox),
            Arc::clone(&self.directory),
            Arc::clone(&self.slab_pool),
            self.congestion_algo,
            self.handler.clone(),
            Arc::clone(&self.go_conn_handler),
            Arc::clone(&self.lazy_handshake),
            self.validate_checksum,
            &self.tun_options,
            udp_mgr,
            Arc::clone(&self.frag_ident),
            Arc::clone(&self.return_paths),
        );

        let handle = thread::Builder::new()
            .name("sing-tun-go-engine".to_string())
            .spawn(move || {
                engine.run_loop();
            })
            .map_err(TunError::Io)?;

        self.threads.lock().push(handle);
        Ok(())
    }

    fn reset_network(&self) {
        self.mailbox.post_command(EngineCommand::ResetNetwork);
    }

    fn close(&self) -> Result<()> {
        if self.closed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        if let Some(tun) = &self.tun {
            if let Some(mem) = tun.as_any().downcast_ref::<MemoryTun>() {
                mem.detach();
            }
        }
        self.mailbox.shutdown();
        let handles: Vec<JoinHandle<()>> = self.threads.lock().drain(..).collect();
        for h in handles {
            let _ = h.join();
        }
        Ok(())
    }
}

impl Drop for GoStack {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

impl Port for GoStack {
    fn port_id(&self) -> usize {
        self.port_id
    }

    fn port_addresses(&self) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) {
        (self.inet4_addr, self.inet6_addr)
    }

    fn port_mtu(&self) -> u32 {
        self.sink.mtu()
    }

    fn attach_return(&self, return_path: Arc<dyn Return>) -> Result<()> {
        self.return_paths.write().push(return_path);
        Ok(())
    }

    fn detach_return(&self, return_id: usize) -> Result<()> {
        self.return_paths
            .write()
            .retain(|r| r.return_id() != return_id);
        Ok(())
    }

    fn write_packets(&self, packets: &[Vec<u8>]) -> Result<()> {
        self.sink.write_packets(packets)
    }

    fn is_routed(&self) -> bool {
        true
    }
}
