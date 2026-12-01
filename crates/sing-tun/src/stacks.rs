//! Top-level multi-stack orchestrators (`stack.go`, `stack_go.go`, `stack_gvisor.go`,
//! `stack_gvisor_filter.go`, `stack_system.go`, `stack_mixed.go` 1:1 parity).

use std::any::Any;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use parking_lot::Mutex;
#[cfg(any(target_os = "macos", target_os = "ios"))]
use sing_tun_core::DarwinTUN;
#[cfg(any(target_os = "linux", target_os = "android"))]
use sing_tun_core::LinuxTUN;
#[cfg(target_os = "windows")]
use sing_tun_core::WinTun;
use sing_tun_core::{
    broadcast_addr, has_next_address, next_ip, CancelToken, Handler, IpPrefix, Logger, Options,
    PacketBuf, PacketWriter, Port, Result, Return, Socksaddr, Stack, StackOptions, Tun, TunError,
    DNS_MODE_HIJACK,
};
#[cfg(any(target_os = "macos", target_os = "ios"))]
use sing_tun_device::PACKET_OFFSET;
use sing_tun_device::{is_recoverable_io_error, MemoryTun as DeviceMemoryTun, ReadRetry};
use sing_tun_flow::{
    hijack_dns_packet, parse_forward_packet, ForwardDispatcher, ForwardFrameMeta, ForwardStage,
    ForwardWriteback, UDPNat, UDPNatOptions, UDPNatPrepareFunc,
};
use sing_tun_proto::header::{
    ip_version, Ipv4, Ipv6, Udp, ICMPV4_PROTOCOL_NUMBER, ICMPV6_PROTOCOL_NUMBER, IPV4_MINIMUM_SIZE,
    IPV4_VERSION, IPV6_VERSION, TCP_PROTOCOL_NUMBER, UDP_MINIMUM_SIZE, UDP_PROTOCOL_NUMBER,
};
use sing_tun_stack::{
    is_go_global_unicast, rewrite_echo_reply_ipv4, rewrite_echo_reply_ipv6, GoConn, GoListener,
    GoStack, GoUdpConn, MemoryTun as StackMemoryTun, PacketSink, SystemTcpAcceptor,
    SystemTcpAcceptorOptions, TcpNat,
};

/// Indicates `gvisor`-compatible stack mode is compiled in (`stack_gvisor.go:WithGVisor`).
pub const WITH_GVISOR: bool = true;

// ============================================================================
// Unified TUN Packet Sink & Reader Pump
// ============================================================================

struct TunPacketBridge {
    tun: Arc<dyn Tun>,
    mtu: u32,
    tx_checksum_offload: bool,
}

impl TunPacketBridge {
    fn new(tun: Arc<dyn Tun>, mtu: u32, tx_checksum_offload: bool) -> Arc<Self> {
        let effective_mtu = if mtu == 0 { 1500 } else { mtu };
        Arc::new(Self {
            tun,
            mtu: effective_mtu,
            tx_checksum_offload,
        })
    }

    fn send_l3_packet(&self, packet: &[u8]) -> Result<()> {
        if packet.is_empty() {
            return Ok(());
        }
        if let Some(dev_mem) = self.tun.as_any().downcast_ref::<DeviceMemoryTun>() {
            return dev_mem.send_outbound_packets(&[packet]);
        }
        if let Some(stk_mem) = self.tun.as_any().downcast_ref::<StackMemoryTun>() {
            return PacketSink::write_packet(stk_mem, packet);
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        if let Some(darwin) = self
            .tun
            .as_any()
            .downcast_ref::<sing_tun_device::NativeDarwinTun>()
        {
            let buf = PacketBuf::from_slice_with_space(PACKET_OFFSET, packet, 0);
            return DarwinTUN::batch_write(darwin, &[buf]);
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(linux) = self
            .tun
            .as_any()
            .downcast_ref::<sing_tun_device::NativeLinuxTun>()
        {
            let mut framed = vec![0u8; linux.front_headroom() + packet.len()];
            let off = linux.front_headroom();
            framed[off..].copy_from_slice(packet);
            let slice: &[u8] = &framed;
            let _ = linux.batch_write(&[slice], off)?;
            return Ok(());
        }
        Ok(())
    }

    fn send_l3_batch(&self, packets: &[Vec<u8>]) -> Result<()> {
        if packets.is_empty() {
            return Ok(());
        }
        if let Some(dev_mem) = self.tun.as_any().downcast_ref::<DeviceMemoryTun>() {
            return dev_mem.send_outbound_packets(packets);
        }
        if let Some(stk_mem) = self.tun.as_any().downcast_ref::<StackMemoryTun>() {
            return PacketSink::write_packets(stk_mem, packets);
        }
        for pkt in packets {
            self.send_l3_packet(pkt)?;
        }
        Ok(())
    }
}

impl PacketSink for TunPacketBridge {
    fn write_packet(&self, packet: &[u8]) -> Result<()> {
        self.send_l3_packet(packet)
    }

    fn write_packets(&self, packets: &[Vec<u8>]) -> Result<()> {
        self.send_l3_batch(packets)
    }

    fn mtu(&self) -> u32 {
        if let Some(dev_mem) = self.tun.as_any().downcast_ref::<DeviceMemoryTun>() {
            return dev_mem.mtu();
        }
        if let Some(stk_mem) = self.tun.as_any().downcast_ref::<StackMemoryTun>() {
            return stk_mem.mtu();
        }
        self.mtu
    }

    fn tx_checksum_offload(&self) -> bool {
        self.tx_checksum_offload
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl ForwardWriteback for TunPacketBridge {
    fn return_headroom(&self) -> usize {
        0
    }

    fn write_return_packets(&self, packets: &[Vec<u8>]) -> Result<()> {
        self.send_l3_batch(packets)
    }
}

/// Spawns an inbound packet reader pump for `DeviceMemoryTun` or native OS TUNs.
fn spawn_tun_reader_loop<F>(
    name: &str,
    tun: Arc<dyn Tun>,
    mtu: u32,
    closing: Arc<AtomicBool>,
    ctx: CancelToken,
    logger: Arc<dyn Logger>,
    mut on_packets: F,
) -> Option<JoinHandle<()>>
where
    F: FnMut(Vec<Vec<u8>>) + Send + 'static,
{
    if tun.as_any().is::<StackMemoryTun>() {
        return None;
    }

    thread::Builder::new()
        .name(name.to_string())
        .spawn(move || {
            if let Some(dev_mem) = tun.as_any().downcast_ref::<DeviceMemoryTun>() {
                let batch_max = dev_mem.batch_size().max(32);
                while !closing.load(Ordering::Acquire) && !ctx.is_cancelled() {
                    match dev_mem.read_inbound_batch(batch_max, 0, 0) {
                        Ok(batch) if !batch.is_empty() => {
                            let raw: Vec<Vec<u8>> =
                                batch.into_iter().map(PacketBuf::into_vec).collect();
                            on_packets(raw);
                        }
                        Ok(_) => {
                            if dev_mem
                                .wait_inbound(Some(Duration::from_millis(50)))
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                return;
            }

            #[cfg(any(target_os = "macos", target_os = "ios"))]
            if let Some(darwin) = tun
                .as_any()
                .downcast_ref::<sing_tun_device::NativeDarwinTun>()
            {
                let mut retry = ReadRetry::new();
                while !closing.load(Ordering::Acquire) && !ctx.is_cancelled() {
                    match DarwinTUN::batch_read(darwin, 0, 0) {
                        Ok(batch) => {
                            retry.reset();
                            if !batch.is_empty() {
                                let raw: Vec<Vec<u8>> =
                                    batch.into_iter().map(PacketBuf::into_vec).collect();
                                on_packets(raw);
                            }
                        }
                        Err(TunError::Io(ref e)) if is_recoverable_io_error(e) => {
                            logger.debug(&format!("read packet: {e}"));
                            retry.wait();
                        }
                        Err(TunError::Closed) => break,
                        Err(e) => {
                            if !closing.load(Ordering::Acquire) {
                                logger.error(&format!("read packet: {e}"));
                            }
                            break;
                        }
                    }
                }
                return;
            }

            #[cfg(any(target_os = "linux", target_os = "android"))]
            if let Some(linux) = tun
                .as_any()
                .downcast_ref::<sing_tun_device::NativeLinuxTun>()
            {
                let batch_sz = linux.batch_size().max(1);
                let off = linux.front_headroom();
                let buf_cap = off + (mtu.max(1500) as usize) + 64;
                let mut buffers = vec![vec![0u8; buf_cap]; batch_sz];
                let mut read_n = vec![0usize; batch_sz];
                let mut retry = ReadRetry::new();
                while !closing.load(Ordering::Acquire) && !ctx.is_cancelled() {
                    match linux.batch_read(&mut buffers, off, &mut read_n) {
                        Ok(count) if count > 0 => {
                            retry.reset();
                            let mut batch = Vec::with_capacity(count);
                            for i in 0..count {
                                let n = read_n[i];
                                if n >= IPV4_MINIMUM_SIZE && off + n <= buffers[i].len() {
                                    batch.push(buffers[i][off..off + n].to_vec());
                                }
                            }
                            if !batch.is_empty() {
                                on_packets(batch);
                            }
                        }
                        Ok(_) => {}
                        Err(TunError::Io(ref e)) if is_recoverable_io_error(e) => {
                            logger.debug(&format!("read packet: {e}"));
                            retry.wait();
                        }
                        Err(TunError::Closed) => break,
                        Err(e) => {
                            if !closing.load(Ordering::Acquire) {
                                logger.error(&format!("read packet: {e}"));
                            }
                            break;
                        }
                    }
                }
                return;
            }

            #[cfg(target_os = "windows")]
            if let Some(wintun) = tun
                .as_any()
                .downcast_ref::<sing_tun_device::NativeWindowsTun>()
            {
                while !closing.load(Ordering::Acquire) && !ctx.is_cancelled() {
                    match WinTun::read_packet(wintun) {
                        Ok((pkt, release)) => {
                            release();
                            if pkt.len() >= IPV4_MINIMUM_SIZE {
                                on_packets(vec![pkt]);
                            }
                        }
                        Err(_) => break,
                    }
                }
                return;
            }

            let _ = (mtu, &logger, IPV4_MINIMUM_SIZE);
        })
        .ok()
}

fn wake_tun_on_close(tun: &Arc<dyn Tun>) {
    if let Some(dev_mem) = tun.as_any().downcast_ref::<DeviceMemoryTun>() {
        dev_mem.wake();
    }
}

trait StackOptionsCloneHelper {
    fn clone_for_go(&self) -> StackOptions;
}

impl StackOptionsCloneHelper for StackOptions {
    fn clone_for_go(&self) -> StackOptions {
        StackOptions {
            context: self.context.clone(),
            tun: Arc::clone(&self.tun),
            tun_options: self.tun_options.clone(),
            udp_timeout: self.udp_timeout,
            icmp_timeout: self.icmp_timeout,
            udp_mapping: self.udp_mapping,
            udp_filtering: self.udp_filtering,
            udp_nat_max: self.udp_nat_max,
            handler: self.handler.clone(),
            logger: Arc::clone(&self.logger),
            forwarder_bind_interface: self.forwarder_bind_interface,
            include_all_networks: self.include_all_networks,
            interface_finder: Arc::clone(&self.interface_finder),
            memory_pressure: self.memory_pressure.clone(),
            tcp_congestion_control: self.tcp_congestion_control.clone(),
        }
    }
}

// ============================================================================
// 1. `Go` Stack (`stack_go.go`)
// ============================================================================

/// High-performance userspace TCP/IP + UDP stack (`stack_go.go:Go`).
pub struct Go {
    inner: Arc<GoStack>,
    tun: Arc<dyn Tun>,
    mtu: u32,
    logger: Arc<dyn Logger>,
    ctx: CancelToken,
    dispatcher: Option<ForwardDispatcher>,
    closing: Arc<AtomicBool>,
    reader_thread: Mutex<Option<JoinHandle<()>>>,
}

impl Go {
    pub fn new(options: StackOptions) -> Result<Arc<Self>> {
        let mtu = if options.tun_options.mtu == 0 {
            1500
        } else {
            options.tun_options.mtu
        };
        let tun = Arc::clone(&options.tun);
        let bridge = TunPacketBridge::new(
            Arc::clone(&tun),
            mtu,
            options.tun_options.tx_checksum_offload,
        );

        let dispatcher = options.handler.as_ref().map(|h| {
            ForwardDispatcher::new(
                Arc::clone(h),
                bridge.clone() as Arc<dyn ForwardWriteback>,
                Arc::clone(&options.logger),
                mtu,
                UDPNatOptions {
                    handler: None,
                    prepare: None,
                    timeout: options.udp_timeout,
                    shared: false,
                    mapping: options.udp_mapping,
                    filtering: options.udp_filtering,
                    max_size: options.udp_nat_max,
                    interface_finder: Some(Arc::clone(&options.interface_finder)),
                },
                options.icmp_timeout,
            )
        });

        let inner = if tun.as_any().is::<StackMemoryTun>() {
            Arc::new(GoStack::new(options.clone_for_go())?)
        } else {
            Arc::new(GoStack::with_packet_sink(
                options.context.clone(),
                bridge as Arc<dyn PacketSink>,
                options.tun_options.clone(),
                options.handler.clone(),
                &options.tcp_congestion_control,
            )?)
        };

        Ok(Arc::new(Self {
            inner,
            tun,
            mtu,
            logger: options.logger,
            ctx: options.context,
            dispatcher,
            closing: Arc::new(AtomicBool::new(false)),
            reader_thread: Mutex::new(None),
        }))
    }

    pub fn inner_stack(&self) -> &Arc<GoStack> {
        &self.inner
    }

    pub fn dial_tcp(
        &self,
        ctx: &CancelToken,
        source: IpAddr,
        destination: SocketAddr,
    ) -> Result<GoConn> {
        self.inner.dial_tcp(ctx, source, destination)
    }

    pub fn listen_tcp(&self, local: SocketAddr) -> Result<GoListener> {
        self.inner.listen_tcp(local)
    }

    pub fn listen_udp(&self, local: SocketAddr) -> Result<GoUdpConn> {
        self.inner.listen_udp(local)
    }

    pub fn dial_udp(&self, local: SocketAddr, destination: SocketAddr) -> Result<GoUdpConn> {
        self.inner.dial_udp(local, destination)
    }

    pub fn has_endpoint(&self, protocol: u8, local: SocketAddr, remote: SocketAddr) -> bool {
        self.inner.has_endpoint(protocol, local, remote)
    }

    pub fn inject_packet(&self, packet: &[u8]) -> Result<()> {
        self.inner.inject_packet(packet)
    }
}

impl Stack for Go {
    fn start(&self) -> Result<()> {
        self.inner.start()?;
        let stage_holder: Arc<Mutex<Option<ForwardStage>>> = Arc::new(Mutex::new(None));
        if let Some(disp) = &self.dispatcher {
            let inner_for_resume = Arc::clone(&self.inner);
            let holder_for_resume = Arc::clone(&stage_holder);
            let stage = disp.new_stage(
                None,
                Arc::new(move || {
                    if let Some(st) = holder_for_resume.lock().clone() {
                        st.resume_judged(|pkt, _meta| {
                            let _ = inner_for_resume.inject_packet(&pkt);
                        });
                        st.flush();
                    }
                }),
            );
            *stage_holder.lock() = Some(stage);
        }

        let inner_stack = Arc::clone(&self.inner);
        let stage_opt = stage_holder.lock().clone();
        let reader = spawn_tun_reader_loop(
            "sing-tun-go-io",
            Arc::clone(&self.tun),
            self.mtu,
            Arc::clone(&self.closing),
            self.ctx.clone(),
            Arc::clone(&self.logger),
            move |mut batch| {
                let mut accepted = Vec::with_capacity(batch.len());
                for pkt in &mut batch {
                    let claimed = stage_opt.as_ref().is_some_and(|st| st.dispatch(pkt));
                    if !claimed {
                        accepted.push(std::mem::take(pkt));
                    }
                }
                if let Some(st) = &stage_opt {
                    st.flush();
                }
                if !accepted.is_empty() {
                    let _ = inner_stack.inject_packets(&accepted);
                }
            },
        );
        *self.reader_thread.lock() = reader;
        Ok(())
    }

    fn reset_network(&self) {
        if let Some(disp) = &self.dispatcher {
            disp.reset_network();
        }
        self.inner.reset_network();
    }

    fn close(&self) -> Result<()> {
        if self.closing.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        if let Some(disp) = &self.dispatcher {
            disp.close();
        }
        let _ = self.inner.close();
        wake_tun_on_close(&self.tun);
        if let Some(handle) = self.reader_thread.lock().take() {
            if handle.thread().id() != thread::current().id() {
                let _ = handle.join();
            }
        }
        Ok(())
    }
}

impl Drop for Go {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

impl Port for Go {
    fn port_id(&self) -> usize {
        self.inner.port_id()
    }
    fn port_addresses(&self) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) {
        self.inner.port_addresses()
    }
    fn port_mtu(&self) -> u32 {
        self.inner.port_mtu()
    }
    fn attach_return(&self, return_path: Arc<dyn Return>) -> Result<()> {
        self.inner.attach_return(return_path)
    }
    fn detach_return(&self, return_id: usize) -> Result<()> {
        self.inner.detach_return(return_id)
    }
    fn write_packets(&self, packets: &[Vec<u8>]) -> Result<()> {
        self.inner.write_packets(packets)
    }
    fn is_routed(&self) -> bool {
        true
    }
}

// ============================================================================
// 2. `LinkEndpointFilter` & `GVisor` Stack (`stack_gvisor.go` + `stack_gvisor_filter.go`)
// ============================================================================

/// Pre-stack network packet filter mirroring `stack_gvisor_filter.go:LinkEndpointFilter`.
#[derive(Clone)]
pub struct LinkEndpointFilter {
    pub broadcast_address: Option<Ipv4Addr>,
    pub inet4_address: Option<Ipv4Addr>,
    pub inet6_address: Option<Ipv6Addr>,
    pub inet4_loopback_address: Vec<Ipv4Addr>,
    pub inet6_loopback_address: Vec<Ipv6Addr>,
}

/// Disposition decided by [`LinkEndpointFilter::classify`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterAction {
    BounceToWriter,
    BypassDispatcherToStack,
    DispatchThenStack,
}

impl LinkEndpointFilter {
    pub fn from_tun_options(options: &Options) -> Self {
        let inet4_address = options.inet4_address.first().and_then(|p| match p.addr() {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        });
        let inet6_address = options.inet6_address.first().and_then(|p| match p.addr() {
            IpAddr::V6(v6) => Some(v6),
            IpAddr::V4(_) => None,
        });
        Self {
            broadcast_address: broadcast_addr(&options.inet4_address),
            inet4_address,
            inet6_address,
            inet4_loopback_address: options.inet4_loopback_address.clone(),
            inet6_loopback_address: options.inet6_loopback_address.clone(),
        }
    }

    pub fn classify(&self, packet: &[u8]) -> FilterAction {
        match ip_version(packet) {
            IPV4_VERSION => {
                let Some(ip4) = Ipv4::new_checked(packet) else {
                    return FilterAction::BypassDispatcherToStack;
                };
                let dst = ip4.destination_addr();
                if Some(dst) == self.broadcast_address || !is_go_global_unicast(IpAddr::V4(dst)) {
                    if self.inet4_loopback_address.contains(&dst) {
                        return FilterAction::BypassDispatcherToStack;
                    }
                    return FilterAction::BounceToWriter;
                }
                match ip4.protocol() {
                    TCP_PROTOCOL_NUMBER if self.inet4_loopback_address.contains(&dst) => {
                        FilterAction::BypassDispatcherToStack
                    }
                    ICMPV4_PROTOCOL_NUMBER if Some(dst) == self.inet4_address => {
                        FilterAction::BypassDispatcherToStack
                    }
                    _ => FilterAction::DispatchThenStack,
                }
            }
            IPV6_VERSION => {
                let Some(ip6) = Ipv6::new_checked(packet) else {
                    return FilterAction::BypassDispatcherToStack;
                };
                let dst = ip6.destination_addr();
                if !is_go_global_unicast(IpAddr::V6(dst)) {
                    if self.inet6_loopback_address.contains(&dst) {
                        return FilterAction::BypassDispatcherToStack;
                    }
                    return FilterAction::BounceToWriter;
                }
                match ip6.next_header() {
                    TCP_PROTOCOL_NUMBER if self.inet6_loopback_address.contains(&dst) => {
                        FilterAction::BypassDispatcherToStack
                    }
                    ICMPV6_PROTOCOL_NUMBER if Some(dst) == self.inet6_address => {
                        FilterAction::BypassDispatcherToStack
                    }
                    _ => FilterAction::DispatchThenStack,
                }
            }
            _ => FilterAction::BypassDispatcherToStack,
        }
    }
}

/// Userspace `GVisor`-compatible stack backed by the high-performance Rust TCP/IP kernel
/// plus [`LinkEndpointFilter`] and lazy-handshake semantics (Consensus Decision 2A).
pub struct GVisor {
    inner: Arc<GoStack>,
    tun: Arc<dyn Tun>,
    bridge: Arc<TunPacketBridge>,
    filter: LinkEndpointFilter,
    mtu: u32,
    logger: Arc<dyn Logger>,
    ctx: CancelToken,
    dispatcher: Option<ForwardDispatcher>,
    closing: Arc<AtomicBool>,
    reader_thread: Mutex<Option<JoinHandle<()>>>,
}

impl GVisor {
    pub fn new(options: StackOptions) -> Result<Arc<Self>> {
        let mtu = if options.tun_options.mtu == 0 {
            1500
        } else {
            options.tun_options.mtu
        };
        let tun = Arc::clone(&options.tun);
        let bridge = TunPacketBridge::new(
            Arc::clone(&tun),
            mtu,
            options.tun_options.tx_checksum_offload,
        );
        let filter = LinkEndpointFilter::from_tun_options(&options.tun_options);

        let dispatcher = options.handler.as_ref().map(|h| {
            ForwardDispatcher::new(
                Arc::clone(h),
                bridge.clone() as Arc<dyn ForwardWriteback>,
                Arc::clone(&options.logger),
                0,
                UDPNatOptions {
                    handler: None,
                    prepare: None,
                    timeout: options.udp_timeout,
                    shared: false,
                    mapping: options.udp_mapping,
                    filtering: options.udp_filtering,
                    max_size: options.udp_nat_max,
                    interface_finder: Some(Arc::clone(&options.interface_finder)),
                },
                options.icmp_timeout,
            )
        });

        let inner = if tun.as_any().is::<StackMemoryTun>() {
            Arc::new(GoStack::new(options.clone_for_go())?)
        } else {
            Arc::new(GoStack::with_packet_sink(
                options.context.clone(),
                bridge.clone() as Arc<dyn PacketSink>,
                options.tun_options.clone(),
                options.handler.clone(),
                &options.tcp_congestion_control,
            )?)
        };

        Ok(Arc::new(Self {
            inner,
            tun,
            bridge,
            filter,
            mtu,
            logger: options.logger,
            ctx: options.context,
            dispatcher,
            closing: Arc::new(AtomicBool::new(false)),
            reader_thread: Mutex::new(None),
        }))
    }

    pub fn set_lazy_handshake(&self, lazy: bool) {
        self.inner.set_lazy_handshake(lazy);
    }

    pub fn inner_stack(&self) -> &Arc<GoStack> {
        &self.inner
    }
}

impl Stack for GVisor {
    fn start(&self) -> Result<()> {
        self.inner.start()?;
        let stage_holder: Arc<Mutex<Option<ForwardStage>>> = Arc::new(Mutex::new(None));
        if let Some(disp) = &self.dispatcher {
            let inner_for_resume = Arc::clone(&self.inner);
            let holder_for_resume = Arc::clone(&stage_holder);
            let stage = disp.new_stage(
                None,
                Arc::new(move || {
                    if let Some(st) = holder_for_resume.lock().clone() {
                        st.resume_judged(|pkt, _meta| {
                            let _ = inner_for_resume.inject_packet(&pkt);
                        });
                        st.flush();
                    }
                }),
            );
            *stage_holder.lock() = Some(stage);
        }

        let inner_stack = Arc::clone(&self.inner);
        let bridge = Arc::clone(&self.bridge);
        let filter = self.filter.clone();
        let stage_opt = stage_holder.lock().clone();
        let reader = spawn_tun_reader_loop(
            "sing-tun-gvisor-io",
            Arc::clone(&self.tun),
            self.mtu,
            Arc::clone(&self.closing),
            self.ctx.clone(),
            Arc::clone(&self.logger),
            move |mut batch| {
                let mut accepted = Vec::with_capacity(batch.len());
                for pkt in &mut batch {
                    match filter.classify(pkt) {
                        FilterAction::BounceToWriter => {
                            let _ = bridge.send_l3_packet(pkt);
                        }
                        FilterAction::BypassDispatcherToStack => {
                            accepted.push(std::mem::take(pkt));
                        }
                        FilterAction::DispatchThenStack => {
                            let claimed = stage_opt.as_ref().is_some_and(|st| st.dispatch(pkt));
                            if !claimed {
                                accepted.push(std::mem::take(pkt));
                            }
                        }
                    }
                }
                if let Some(st) = &stage_opt {
                    st.flush();
                }
                if !accepted.is_empty() {
                    let _ = inner_stack.inject_packets(&accepted);
                }
            },
        );
        *self.reader_thread.lock() = reader;
        Ok(())
    }

    fn reset_network(&self) {
        if let Some(disp) = &self.dispatcher {
            disp.reset_network();
        }
        self.inner.reset_network();
    }

    fn close(&self) -> Result<()> {
        if self.closing.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        if let Some(disp) = &self.dispatcher {
            disp.close();
        }
        let _ = self.inner.close();
        wake_tun_on_close(&self.tun);
        if let Some(handle) = self.reader_thread.lock().take() {
            if handle.thread().id() != thread::current().id() {
                let _ = handle.join();
            }
        }
        Ok(())
    }
}

impl Drop for GVisor {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

// ============================================================================
// 3. `System` Stack (`stack_system.go`)
// ============================================================================

/// System TCP NAT + userspace UDP stack (`stack_system.go:System`).
pub struct System {
    ctx: CancelToken,
    tun: Arc<dyn Tun>,
    bridge: Arc<TunPacketBridge>,
    mtu: u32,
    handler: Option<Arc<dyn Handler>>,
    logger: Arc<dyn Logger>,
    inet4_address: Option<Ipv4Addr>,
    inet4_next_address: Option<Ipv4Addr>,
    inet6_address: Option<Ipv6Addr>,
    inet6_next_address: Option<Ipv6Addr>,
    broadcast_addr: Option<Ipv4Addr>,
    hijack_dns: bool,
    dns_servers: Vec<IpAddr>,
    tx_checksum_offload: bool,
    identification: Arc<AtomicU32>,
    tcp_nat4: Option<Arc<TcpNat>>,
    tcp_nat6: Option<Arc<TcpNat>>,
    acceptor: Arc<SystemTcpAcceptor>,
    udp_nat: Option<UDPNat>,
    dispatcher: Option<ForwardDispatcher>,
    closing: Arc<AtomicBool>,
    reader_thread: Mutex<Option<JoinHandle<()>>>,
}

impl System {
    pub fn new(options: StackOptions) -> Result<Arc<Self>> {
        if options.include_all_networks {
            return Err(TunError::IncludeAllNetworks);
        }

        let mut inet4_address = None;
        let mut inet4_next_address = None;
        if let Some(first4) = options.tun_options.inet4_address.first().copied() {
            if !has_next_address(first4, 1) {
                return Err(TunError::other(
                    "need one more IPv4 address in first prefix for system stack",
                ));
            }
            if let IpPrefix::V4 { addr, .. } = first4 {
                inet4_address = Some(addr);
                if let Some(IpAddr::V4(next)) = next_ip(IpAddr::V4(addr)) {
                    inet4_next_address = Some(next);
                }
            }
        }

        let mut inet6_address = None;
        let mut inet6_next_address = None;
        if !options.tun.ipv6_unavailable() {
            if let Some(first6) = options.tun_options.inet6_address.first().copied() {
                if !has_next_address(first6, 1) {
                    return Err(TunError::other(
                        "need one more IPv6 address in first prefix for system stack",
                    ));
                }
                if let IpPrefix::V6 { addr, .. } = first6 {
                    inet6_address = Some(addr);
                    if let Some(IpAddr::V6(next)) = next_ip(IpAddr::V6(addr)) {
                        inet6_next_address = Some(next);
                    }
                }
            }
        }

        if inet4_next_address.is_none() && inet6_next_address.is_none() {
            return Err(TunError::other("missing interface address"));
        }

        let mtu = if options.tun_options.mtu == 0 {
            1500
        } else {
            options.tun_options.mtu
        };
        let tun = Arc::clone(&options.tun);
        let bridge = TunPacketBridge::new(
            Arc::clone(&tun),
            mtu,
            options.tun_options.tx_checksum_offload,
        );

        let tcp_timeout = Duration::from_secs(2 * 3600 + 4 * 60);
        let tcp_nat4 = inet4_address.map(|_| TcpNat::new(options.context.clone(), tcp_timeout));
        let tcp_nat6 = inet6_address.map(|_| TcpNat::new(options.context.clone(), tcp_timeout));

        let is_mem_tun =
            tun.as_any().is::<DeviceMemoryTun>() || tun.as_any().is::<StackMemoryTun>();
        let listen_v4 = if is_mem_tun {
            inet4_address.map(|_| Ipv4Addr::LOCALHOST)
        } else {
            inet4_address
        };
        let listen_v6 = if is_mem_tun {
            inet6_address.map(|_| Ipv6Addr::LOCALHOST)
        } else {
            inet6_address
        };

        let acceptor = SystemTcpAcceptor::new(SystemTcpAcceptorOptions {
            context: options.context.clone(),
            inet4_address: listen_v4,
            inet6_address: listen_v6,
            tcp_nat4: tcp_nat4.clone(),
            tcp_nat6: tcp_nat6.clone(),
            handler: options.handler.clone(),
            logger: Arc::clone(&options.logger),
            ..SystemTcpAcceptorOptions::default()
        });

        let udp_timeout = if options.udp_timeout.is_zero() {
            Duration::from_secs(300)
        } else {
            options.udp_timeout
        };

        let ident = Arc::new(AtomicU32::new(1));
        let udp_nat = options.handler.as_ref().map(|h| {
            let bridge_for_prep = Arc::clone(&bridge);
            let ctx_for_prep = options.context.clone();
            let ident_for_prep = Arc::clone(&ident);
            let prepare: UDPNatPrepareFunc = Arc::new(move |source, _dest, _user| {
                let src_sa = source.socket_addr()?;
                let writer: Arc<dyn PacketWriter> = Arc::new(SystemUdpWriteback {
                    bridge: Arc::clone(&bridge_for_prep),
                    client_addr: src_sa,
                    ident: Arc::clone(&ident_for_prep),
                });
                Some((ctx_for_prep.clone(), writer, None))
            });
            UDPNat::new(UDPNatOptions {
                handler: Some(Arc::clone(h)),
                prepare: Some(prepare),
                timeout: udp_timeout,
                shared: true,
                mapping: options.udp_mapping,
                filtering: options.udp_filtering,
                max_size: options.udp_nat_max,
                interface_finder: Some(Arc::clone(&options.interface_finder)),
            })
        });

        let dispatcher = options.handler.as_ref().map(|h| {
            ForwardDispatcher::new(
                Arc::clone(h),
                bridge.clone() as Arc<dyn ForwardWriteback>,
                Arc::clone(&options.logger),
                mtu,
                UDPNatOptions {
                    handler: None,
                    prepare: None,
                    timeout: udp_timeout,
                    shared: false,
                    mapping: options.udp_mapping,
                    filtering: options.udp_filtering,
                    max_size: options.udp_nat_max,
                    interface_finder: Some(Arc::clone(&options.interface_finder)),
                },
                options.icmp_timeout,
            )
        });

        let hijack_dns = !options.tun_options.exp_disable_dns_hijack
            && options.tun_options.dns_mode_or_default() == DNS_MODE_HIJACK;
        let dns_servers = options.tun_options.dns_server_address().unwrap_or_default();

        Ok(Arc::new(Self {
            ctx: options.context,
            tun,
            bridge,
            mtu,
            handler: options.handler,
            logger: options.logger,
            inet4_address: listen_v4,
            inet4_next_address,
            inet6_address: listen_v6,
            inet6_next_address,
            broadcast_addr: broadcast_addr(&options.tun_options.inet4_address),
            hijack_dns,
            dns_servers,
            tx_checksum_offload: options.tun_options.tx_checksum_offload,
            identification: ident,
            tcp_nat4,
            tcp_nat6,
            acceptor,
            udp_nat,
            dispatcher,
            closing: Arc::new(AtomicBool::new(false)),
            reader_thread: Mutex::new(None),
        }))
    }

    pub fn acceptor(&self) -> &Arc<SystemTcpAcceptor> {
        &self.acceptor
    }

    pub fn tcp_recoveries(&self) -> u32 {
        self.acceptor.tcp_recoveries()
    }

    pub(crate) fn start_listeners_only(&self) -> Result<()> {
        if self.inet4_address.is_some() {
            self.acceptor.start_tcp_listener(false)?;
        }
        if self.inet6_address.is_some() {
            self.acceptor.start_tcp_listener(true)?;
        }
        if let Some(unat) = &self.udp_nat {
            unat.start()?;
        }
        Ok(())
    }

    /// Processes a single L3 packet in `System` stack mode; returns `Some(reply)` if a frame
    /// (rewritten TCP NAT packet or ICMP Echo Reply) should be written back to the TUN.
    pub fn process_packet(&self, packet: &mut [u8], handle_udp: bool) -> Option<Vec<u8>> {
        match ip_version(packet) {
            IPV4_VERSION => {
                let ip4 = Ipv4::new_checked(&*packet)?;
                let dst = ip4.destination_addr();
                if Some(dst) == self.broadcast_addr {
                    return None;
                }
                match ip4.protocol() {
                    TCP_PROTOCOL_NUMBER => {
                        let (Some(nat4), Some(listen4), Some(next4)) =
                            (&self.tcp_nat4, self.inet4_address, self.inet4_next_address)
                        else {
                            return None;
                        };
                        if nat4
                            .rewrite_ipv4_packet(
                                packet,
                                listen4,
                                nat4.listener_port(),
                                next4,
                                &[],
                                self.tx_checksum_offload,
                            )
                            .unwrap_or(false)
                        {
                            return Some(packet.to_vec());
                        }
                        None
                    }
                    UDP_PROTOCOL_NUMBER if handle_udp => {
                        self.process_udp_packet(packet);
                        None
                    }
                    ICMPV4_PROTOCOL_NUMBER => {
                        let mut reply = packet.to_vec();
                        if rewrite_echo_reply_ipv4(&mut reply) {
                            Some(reply)
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            }
            IPV6_VERSION => {
                let ip6 = Ipv6::new_checked(&*packet)?;
                match ip6.next_header() {
                    TCP_PROTOCOL_NUMBER => {
                        let (Some(nat6), Some(listen6), Some(next6)) =
                            (&self.tcp_nat6, self.inet6_address, self.inet6_next_address)
                        else {
                            return None;
                        };
                        if nat6
                            .rewrite_ipv6_packet(
                                packet,
                                listen6,
                                nat6.listener_port(),
                                next6,
                                &[],
                                self.tx_checksum_offload,
                            )
                            .unwrap_or(false)
                        {
                            return Some(packet.to_vec());
                        }
                        None
                    }
                    UDP_PROTOCOL_NUMBER if handle_udp => {
                        self.process_udp_packet(packet);
                        None
                    }
                    ICMPV6_PROTOCOL_NUMBER => {
                        let mut reply = packet.to_vec();
                        if rewrite_echo_reply_ipv6(&mut reply) {
                            Some(reply)
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn process_udp_packet(&self, packet: &[u8]) {
        let Some(handler) = &self.handler else {
            return;
        };
        let Some(parsed) = parse_forward_packet(packet) else {
            return;
        };
        if parsed.protocol != UDP_PROTOCOL_NUMBER || !parsed.has_flow {
            return;
        }
        let transport = parsed.transport(packet);
        if transport.len() < UDP_MINIMUM_SIZE {
            return;
        }
        let udp = Udp::new(transport);
        let dst = parsed.destination;

        if self.hijack_dns && (dst.port() == 53 || self.dns_servers.contains(&dst.ip())) {
            let wb = self.bridge.clone() as Arc<dyn ForwardWriteback>;
            hijack_dns_packet(
                handler.as_ref(),
                wb,
                Arc::clone(&self.identification),
                packet,
                &parsed,
            );
            return;
        }

        if let Some(unat) = &self.udp_nat {
            unat.new_packet(
                &[udp.payload()],
                Socksaddr::Ip(parsed.source),
                Socksaddr::Ip(dst),
                None,
            );
        }
    }
}

struct SystemUdpWriteback {
    bridge: Arc<TunPacketBridge>,
    client_addr: SocketAddr,
    ident: Arc<AtomicU32>,
}

impl PacketWriter for SystemUdpWriteback {
    fn write_packet(&self, payload: &[u8], source: &Socksaddr) -> Result<()> {
        let Some(src_sa) = source.socket_addr() else {
            return Err(TunError::invalid(
                "UDP writeback requires IP source address",
            ));
        };
        let id = self.ident.fetch_add(1, Ordering::Relaxed) as u16;
        if let Some(frame) =
            sing_tun_stack::encode_udp_packet(src_sa, self.client_addr, payload, id)
        {
            self.bridge.send_l3_packet(&frame)?;
        }
        Ok(())
    }
}

impl Stack for System {
    fn start(self: &System) -> Result<()> {
        self.start_listeners_only()?;

        let stage_holder: Arc<Mutex<Option<ForwardStage>>> = Arc::new(Mutex::new(None));
        if let Some(disp) = &self.dispatcher {
            let holder_for_resume = Arc::clone(&stage_holder);
            let bridge_for_resume = Arc::clone(&self.bridge);
            let tcp_nat4 = self.tcp_nat4.clone();
            let tcp_nat6 = self.tcp_nat6.clone();
            let listen4 = self.inet4_address;
            let next4 = self.inet4_next_address;
            let listen6 = self.inet6_address;
            let next6 = self.inet6_next_address;
            let tx_off = self.tx_checksum_offload;

            let stage = disp.new_stage(
                None,
                Arc::new(move || {
                    if let Some(st) = holder_for_resume.lock().clone() {
                        st.resume_judged(|mut pkt, _: ForwardFrameMeta| match ip_version(&pkt) {
                            IPV4_VERSION => {
                                if let (Some(n4), Some(l4), Some(nx4)) = (&tcp_nat4, listen4, next4)
                                {
                                    if n4
                                        .rewrite_ipv4_packet(
                                            &mut pkt,
                                            l4,
                                            n4.listener_port(),
                                            nx4,
                                            &[],
                                            tx_off,
                                        )
                                        .unwrap_or(false)
                                    {
                                        let _ = bridge_for_resume.send_l3_packet(&pkt);
                                    }
                                }
                            }
                            IPV6_VERSION => {
                                if let (Some(n6), Some(l6), Some(nx6)) = (&tcp_nat6, listen6, next6)
                                {
                                    if n6
                                        .rewrite_ipv6_packet(
                                            &mut pkt,
                                            l6,
                                            n6.listener_port(),
                                            nx6,
                                            &[],
                                            tx_off,
                                        )
                                        .unwrap_or(false)
                                    {
                                        let _ = bridge_for_resume.send_l3_packet(&pkt);
                                    }
                                }
                            }
                            _ => {}
                        });
                        st.flush();
                    }
                }),
            );
            *stage_holder.lock() = Some(stage);
        }

        let stage_opt = stage_holder.lock().clone();
        let bridge = Arc::clone(&self.bridge);
        let tcp_nat4 = self.tcp_nat4.clone();
        let tcp_nat6 = self.tcp_nat6.clone();
        let listen4 = self.inet4_address;
        let next4 = self.inet4_next_address;
        let listen6 = self.inet6_address;
        let next6 = self.inet6_next_address;
        let bcast = self.broadcast_addr;
        let tx_off = self.tx_checksum_offload;
        let udp_nat = self.udp_nat.clone();
        let handler = self.handler.clone();
        let hijack_dns = self.hijack_dns;
        let dns_servers = self.dns_servers.clone();
        let ident = Arc::clone(&self.identification);

        let reader = spawn_tun_reader_loop(
            "sing-tun-system-io",
            Arc::clone(&self.tun),
            self.mtu,
            Arc::clone(&self.closing),
            self.ctx.clone(),
            Arc::clone(&self.logger),
            move |mut batch| {
                for pkt in &mut batch {
                    let claimed = stage_opt.as_ref().is_some_and(|st| st.dispatch(pkt));
                    if claimed {
                        continue;
                    }
                    match ip_version(pkt) {
                        IPV4_VERSION => {
                            let Some(ip4) = Ipv4::new_checked(&*pkt) else {
                                continue;
                            };
                            if Some(ip4.destination_addr()) == bcast {
                                continue;
                            }
                            match ip4.protocol() {
                                TCP_PROTOCOL_NUMBER => {
                                    if let (Some(n4), Some(l4), Some(nx4)) =
                                        (&tcp_nat4, listen4, next4)
                                    {
                                        if n4
                                            .rewrite_ipv4_packet(
                                                pkt,
                                                l4,
                                                n4.listener_port(),
                                                nx4,
                                                &[],
                                                tx_off,
                                            )
                                            .unwrap_or(false)
                                        {
                                            let _ = bridge.send_l3_packet(pkt);
                                        }
                                    }
                                }
                                UDP_PROTOCOL_NUMBER => {
                                    if let Some(h) = &handler {
                                        if let Some(parsed) = parse_forward_packet(pkt) {
                                            let transport = parsed.transport(pkt);
                                            if parsed.has_flow
                                                && transport.len() >= UDP_MINIMUM_SIZE
                                            {
                                                let udp = Udp::new(transport);
                                                let dst = parsed.destination;
                                                if hijack_dns
                                                    && (dst.port() == 53
                                                        || dns_servers.contains(&dst.ip()))
                                                {
                                                    hijack_dns_packet(
                                                        h.as_ref(),
                                                        bridge.clone() as Arc<dyn ForwardWriteback>,
                                                        Arc::clone(&ident),
                                                        pkt,
                                                        &parsed,
                                                    );
                                                } else if let Some(unat) = &udp_nat {
                                                    unat.new_packet(
                                                        &[udp.payload()],
                                                        Socksaddr::Ip(parsed.source),
                                                        Socksaddr::Ip(dst),
                                                        None,
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                                ICMPV4_PROTOCOL_NUMBER if rewrite_echo_reply_ipv4(pkt) => {
                                    let _ = bridge.send_l3_packet(pkt);
                                }
                                _ => {}
                            }
                        }
                        IPV6_VERSION => {
                            let Some(ip6) = Ipv6::new_checked(&*pkt) else {
                                continue;
                            };
                            match ip6.next_header() {
                                TCP_PROTOCOL_NUMBER => {
                                    if let (Some(n6), Some(l6), Some(nx6)) =
                                        (&tcp_nat6, listen6, next6)
                                    {
                                        if n6
                                            .rewrite_ipv6_packet(
                                                pkt,
                                                l6,
                                                n6.listener_port(),
                                                nx6,
                                                &[],
                                                tx_off,
                                            )
                                            .unwrap_or(false)
                                        {
                                            let _ = bridge.send_l3_packet(pkt);
                                        }
                                    }
                                }
                                UDP_PROTOCOL_NUMBER => {
                                    if let Some(h) = &handler {
                                        if let Some(parsed) = parse_forward_packet(pkt) {
                                            let transport = parsed.transport(pkt);
                                            if parsed.has_flow
                                                && transport.len() >= UDP_MINIMUM_SIZE
                                            {
                                                let udp = Udp::new(transport);
                                                let dst = parsed.destination;
                                                if hijack_dns
                                                    && (dst.port() == 53
                                                        || dns_servers.contains(&dst.ip()))
                                                {
                                                    hijack_dns_packet(
                                                        h.as_ref(),
                                                        bridge.clone() as Arc<dyn ForwardWriteback>,
                                                        Arc::clone(&ident),
                                                        pkt,
                                                        &parsed,
                                                    );
                                                } else if let Some(unat) = &udp_nat {
                                                    unat.new_packet(
                                                        &[udp.payload()],
                                                        Socksaddr::Ip(parsed.source),
                                                        Socksaddr::Ip(dst),
                                                        None,
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                                ICMPV6_PROTOCOL_NUMBER if rewrite_echo_reply_ipv6(pkt) => {
                                    let _ = bridge.send_l3_packet(pkt);
                                }
                                _ => {}
                            }
                        }
                        _ => {}
                    }
                }
                if let Some(st) = &stage_opt {
                    st.flush();
                }
            },
        );
        *self.reader_thread.lock() = reader;
        Ok(())
    }

    fn reset_network(&self) {
        if let Some(disp) = &self.dispatcher {
            disp.reset_network();
        }
        if let Some(unat) = &self.udp_nat {
            unat.reset_network();
        }
    }

    fn close(&self) -> Result<()> {
        if self.closing.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        self.acceptor.close();
        if let Some(disp) = &self.dispatcher {
            disp.close();
        }
        if let Some(unat) = &self.udp_nat {
            let _ = unat.close();
        }
        wake_tun_on_close(&self.tun);
        if let Some(handle) = self.reader_thread.lock().take() {
            if handle.thread().id() != thread::current().id() {
                let _ = handle.join();
            }
        }
        Ok(())
    }
}

impl Drop for System {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

// ============================================================================
// 4. `Mixed` Stack (`stack_mixed.go`)
// ============================================================================

/// Hybrid stack combining `System` TCP NAT listener with userspace `GoStack` UDP/ICMP engine
/// (`stack_mixed.go:Mixed`).
pub struct Mixed {
    system: Arc<System>,
    udp_engine: Arc<GoStack>,
    closing: Arc<AtomicBool>,
    reader_thread: Mutex<Option<JoinHandle<()>>>,
}

impl Mixed {
    pub fn new(options: StackOptions) -> Result<Arc<Self>> {
        if options.include_all_networks {
            return Err(TunError::IncludeAllNetworks);
        }
        let system = System::new(options.clone_for_go())?;
        let udp_engine = Arc::new(GoStack::with_packet_sink(
            options.context,
            system.bridge.clone() as Arc<dyn PacketSink>,
            options.tun_options,
            options.handler,
            &options.tcp_congestion_control,
        )?);
        Ok(Arc::new(Self {
            system,
            udp_engine,
            closing: Arc::new(AtomicBool::new(false)),
            reader_thread: Mutex::new(None),
        }))
    }

    pub fn system(&self) -> &Arc<System> {
        &self.system
    }

    pub fn udp_engine(&self) -> &Arc<GoStack> {
        &self.udp_engine
    }
}

impl Stack for Mixed {
    fn start(&self) -> Result<()> {
        self.system.start_listeners_only()?;
        self.udp_engine.start()?;

        let stage_holder: Arc<Mutex<Option<ForwardStage>>> = Arc::new(Mutex::new(None));
        if let Some(disp) = &self.system.dispatcher {
            let sys_for_resume = Arc::clone(&self.system);
            let udp_for_resume = Arc::clone(&self.udp_engine);
            let holder_for_resume = Arc::clone(&stage_holder);
            let stage = disp.new_stage(
                None,
                Arc::new(move || {
                    if let Some(st) = holder_for_resume.lock().clone() {
                        st.resume_judged(|mut pkt, _: ForwardFrameMeta| {
                            if let Some(reply) = sys_for_resume.process_packet(&mut pkt, false) {
                                let _ = sys_for_resume.bridge.send_l3_packet(&reply);
                            } else {
                                let _ = udp_for_resume.inject_packet(&pkt);
                            }
                        });
                        st.flush();
                    }
                }),
            );
            *stage_holder.lock() = Some(stage);
        }

        let sys = Arc::clone(&self.system);
        let udp_eng = Arc::clone(&self.udp_engine);
        let stage_opt = stage_holder.lock().clone();
        let reader = spawn_tun_reader_loop(
            "sing-tun-mixed-io",
            Arc::clone(&self.system.tun),
            self.system.mtu,
            Arc::clone(&self.closing),
            self.system.ctx.clone(),
            Arc::clone(&self.system.logger),
            move |mut batch| {
                let mut to_udp_stack = Vec::new();
                for pkt in &mut batch {
                    let claimed = stage_opt.as_ref().is_some_and(|st| st.dispatch(pkt));
                    if claimed {
                        continue;
                    }
                    let is_udp = match ip_version(pkt) {
                        IPV4_VERSION => Ipv4::new_checked(&*pkt)
                            .is_some_and(|ip| ip.protocol() == UDP_PROTOCOL_NUMBER),
                        IPV6_VERSION => Ipv6::new_checked(&*pkt)
                            .is_some_and(|ip| ip.next_header() == UDP_PROTOCOL_NUMBER),
                        _ => false,
                    };
                    if is_udp {
                        to_udp_stack.push(std::mem::take(pkt));
                    } else if let Some(reply) = sys.process_packet(pkt, false) {
                        let _ = sys.bridge.send_l3_packet(&reply);
                    }
                }
                if let Some(st) = &stage_opt {
                    st.flush();
                }
                if !to_udp_stack.is_empty() {
                    let _ = udp_eng.inject_packets(&to_udp_stack);
                }
            },
        );
        *self.reader_thread.lock() = reader;
        Ok(())
    }

    fn reset_network(&self) {
        self.system.reset_network();
        self.udp_engine.reset_network();
    }

    fn close(&self) -> Result<()> {
        if self.closing.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let _ = self.udp_engine.close();
        let _ = self.system.close();
        if let Some(handle) = self.reader_thread.lock().take() {
            if handle.thread().id() != thread::current().id() {
                let _ = handle.join();
            }
        }
        Ok(())
    }
}

impl Drop for Mixed {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

// ============================================================================
// 5. Unified `NewStack` Factory (`stack.go:NewStack`)
// ============================================================================

struct ArcStackWrapper<S>(Arc<S>);

impl<S: Stack + 'static> Stack for ArcStackWrapper<S> {
    fn start(&self) -> Result<()> {
        self.0.start()
    }
    fn reset_network(&self) {
        self.0.reset_network();
    }
    fn close(&self) -> Result<()> {
        self.0.close()
    }
}

pub fn new_go(options: StackOptions) -> Result<Arc<Go>> {
    Go::new(options)
}

pub fn new_gvisor(options: StackOptions) -> Result<Arc<GVisor>> {
    GVisor::new(options)
}

pub fn new_system(options: StackOptions) -> Result<Arc<System>> {
    System::new(options)
}

pub fn new_mixed(options: StackOptions) -> Result<Arc<Mixed>> {
    Mixed::new(options)
}

/// Constructs a network stack by name (`""` / `"go"`, `"gvisor"`, `"mixed"`, `"system"`),
/// mirroring `stack.go:NewStack` 1:1.
pub fn new_stack(stack: &str, options: StackOptions) -> Result<Box<dyn Stack>> {
    match stack {
        "" | "go" => Ok(Box::new(ArcStackWrapper(new_go(options)?))),
        "gvisor" => Ok(Box::new(ArcStackWrapper(new_gvisor(options)?))),
        "mixed" => {
            if options.include_all_networks {
                return Err(TunError::IncludeAllNetworks);
            }
            Ok(Box::new(ArcStackWrapper(new_mixed(options)?)))
        }
        "system" => {
            if options.include_all_networks {
                return Err(TunError::IncludeAllNetworks);
            }
            Ok(Box::new(ArcStackWrapper(new_system(options)?)))
        }
        other => Err(TunError::UnknownStack(other.to_string())),
    }
}
