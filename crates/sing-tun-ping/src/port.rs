//! Outbound ICMP flow-forwarding `Port` (`port.go`), implementing [`sing_tun_core::Port`].

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use sing_tun_core::{CancelToken, Logger, Port as CorePort, Result, Return, TunError};
use sing_tun_proto::header::{
    ip_version, Icmpv4, Icmpv4Code, Icmpv4Type, Icmpv6, Icmpv6Code, Icmpv6Type, Ipv4, Ipv6,
    ICMPV4_MINIMUM_SIZE, ICMPV4_PROTOCOL_NUMBER, ICMPV6_MINIMUM_SIZE, ICMPV6_PROTOCOL_NUMBER,
    IPV4_VERSION, IPV6_VERSION,
};

use crate::destination::{connect_destination, Destination, PacketWriter};
use crate::socket::ControlFunc;

/// Default idle timeout for per-flow ICMP destinations (`port.go:defaultFlowTimeout` = 1 minute).
pub const DEFAULT_FLOW_TIMEOUT: Duration = Duration::from_secs(60);

/// Factory returning an optional socket [`ControlFunc`] per destination IP address
/// (`func(destination netip.Addr) control.Func`).
pub type PortControlFunc = Option<Arc<dyn Fn(IpAddr) -> ControlFunc + Send + Sync>>;

static NEXT_PING_PORT_ID: AtomicUsize = AtomicUsize::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct FlowKey {
    source: IpAddr,
    destination: IpAddr,
    identifier: u16,
}

struct FlowTable {
    flows: HashMap<FlowKey, Arc<Destination>>,
    last_sweep: Option<Instant>,
}

/// Outbound ICMP Echo forwarding port implementing [`sing_tun_core::Port`] (`ping.Port`).
pub struct Port {
    id: usize,
    self_weak: Weak<Self>,
    ctx: CancelToken,
    logger: Arc<dyn Logger>,
    control_fn: PortControlFunc,
    timeout: Duration,
    return_paths: Mutex<Vec<Arc<dyn Return>>>,
    flow_table: Mutex<FlowTable>,
}

/// Constructs a new [`Port`] for routing `FlowAction::Flow` ICMP Echo traffic (`ping.NewPort`).
pub fn new_port(
    ctx: CancelToken,
    logger: Arc<dyn Logger>,
    control_fn: PortControlFunc,
    timeout: Duration,
) -> Arc<Port> {
    Port::new(ctx, logger, control_fn, timeout)
}

impl Port {
    /// Constructs a new [`Port`] (`ping.NewPort`).
    ///
    /// If `timeout` is zero, defaults to [`DEFAULT_FLOW_TIMEOUT`] (`60s`).
    pub fn new(
        ctx: CancelToken,
        logger: Arc<dyn Logger>,
        control_fn: PortControlFunc,
        timeout: Duration,
    ) -> Arc<Self> {
        let effective_timeout = if timeout.is_zero() {
            DEFAULT_FLOW_TIMEOUT
        } else {
            timeout
        };
        let id = NEXT_PING_PORT_ID.fetch_add(1, Ordering::Relaxed);
        Arc::new_cyclic(|weak| Self {
            id,
            self_weak: Weak::clone(weak),
            ctx,
            logger,
            control_fn,
            timeout: effective_timeout,
            return_paths: Mutex::new(Vec::new()),
            flow_table: Mutex::new(FlowTable {
                flows: HashMap::new(),
                last_sweep: None,
            }),
        })
    }

    fn write_packet(&self, packet: &[u8]) -> Result<()> {
        let (source, destination, identifier) = match ip_version(packet) {
            IPV4_VERSION => {
                let ip_hdr = Ipv4::new(packet);
                if !ip_hdr.is_valid(packet.len())
                    || ip_hdr.transport_protocol() != ICMPV4_PROTOCOL_NUMBER
                    || (ip_hdr.payload_length() as usize) < ICMPV4_MINIMUM_SIZE
                {
                    return Ok(());
                }
                let icmp_hdr = Icmpv4::new(ip_hdr.payload());
                if icmp_hdr.icmp_type() != Icmpv4Type::ECHO || icmp_hdr.code() != Icmpv4Code::UNUSED
                {
                    return Ok(());
                }
                (
                    IpAddr::V4(ip_hdr.source_addr()),
                    IpAddr::V4(ip_hdr.destination_addr()),
                    icmp_hdr.ident(),
                )
            }
            IPV6_VERSION => {
                let ip_hdr = Ipv6::new(packet);
                if !ip_hdr.is_valid(packet.len())
                    || ip_hdr.transport_protocol() != ICMPV6_PROTOCOL_NUMBER
                    || (ip_hdr.payload_length() as usize) < ICMPV6_MINIMUM_SIZE
                {
                    return Ok(());
                }
                let icmp_hdr = Icmpv6::new(ip_hdr.payload());
                if icmp_hdr.icmp_type() != Icmpv6Type::ECHO_REQUEST
                    || icmp_hdr.code() != Icmpv6Code::UNUSED
                {
                    return Ok(());
                }
                (
                    IpAddr::V6(ip_hdr.source_addr()),
                    IpAddr::V6(ip_hdr.destination_addr()),
                    icmp_hdr.ident(),
                )
            }
            _ => return Ok(()),
        };

        let flow = self.flow_for(source, destination, identifier)?;
        if let Err(err) = flow.write_packet(packet) {
            let _ = flow.close();
            return Err(err);
        }
        Ok(())
    }

    fn flow_for(
        &self,
        source: IpAddr,
        destination: IpAddr,
        identifier: u16,
    ) -> Result<Arc<Destination>> {
        let key = FlowKey {
            source,
            destination,
            identifier,
        };
        let mut table = self.flow_table.lock();
        let now = Instant::now();
        let should_sweep = match table.last_sweep {
            Some(last) => now.saturating_duration_since(last) >= self.timeout,
            None => true,
        };
        if should_sweep {
            table.last_sweep = Some(now);
            table.flows.retain(|_, old_flow| !old_flow.is_closed());
        }
        if let Some(existing) = table.flows.get(&key) {
            if !existing.is_closed() {
                return Ok(Arc::clone(existing));
            }
        }
        let control_fn = self.control_fn.as_ref().and_then(|f| f(destination));
        let writer: Arc<dyn PacketWriter> = Arc::new(PortWriter {
            port: Weak::clone(&self.self_weak),
        });
        let flow = connect_destination(
            self.ctx.clone(),
            Arc::clone(&self.logger),
            control_fn,
            destination,
            Some(writer),
            self.timeout,
        )?;
        table.flows.insert(key, Arc::clone(&flow));
        Ok(flow)
    }

    /// Closes all active ICMP destination flows managed by this port (`Port.Close`).
    pub fn close(&self) -> Result<()> {
        let flows: Vec<Arc<Destination>> = {
            let mut table = self.flow_table.lock();
            table.flows.drain().map(|(_, f)| f).collect()
        };
        let mut first_err: Option<TunError> = None;
        for flow in flows {
            if let Err(err) = flow.close() {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

impl CorePort for Port {
    fn port_id(&self) -> usize {
        self.id
    }

    fn port_addresses(&self) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) {
        (Some(Ipv4Addr::UNSPECIFIED), Some(Ipv6Addr::UNSPECIFIED))
    }

    fn port_mtu(&self) -> u32 {
        0
    }

    fn attach_return(&self, return_path: Arc<dyn Return>) -> Result<()> {
        let mut paths = self.return_paths.lock();
        let id = return_path.return_id();
        if paths.iter().any(|existing| existing.return_id() == id) {
            return Ok(());
        }
        paths.push(return_path);
        Ok(())
    }

    fn detach_return(&self, return_id: usize) -> Result<()> {
        let mut paths = self.return_paths.lock();
        paths.retain(|existing| existing.return_id() != return_id);
        Ok(())
    }

    fn write_packets(&self, packets: &[Vec<u8>]) -> Result<()> {
        let mut errs: Vec<String> = Vec::new();
        for packet in packets {
            if let Err(err) = self.write_packet(packet) {
                errs.push(err.to_string());
            }
        }
        if errs.is_empty() {
            Ok(())
        } else if errs.len() == 1 {
            Err(TunError::other(errs.into_iter().next().unwrap_or_default()))
        } else {
            Err(TunError::other(errs.join("; ")))
        }
    }
}

struct PortWriter {
    port: Weak<Port>,
}

impl PacketWriter for PortWriter {
    fn write_packet(&self, packet: &[u8]) -> Result<()> {
        let Some(port) = self.port.upgrade() else {
            return Ok(());
        };
        let return_paths: Vec<Arc<dyn Return>> = port.return_paths.lock().clone();
        for return_path in return_paths {
            let headroom = return_path.return_headroom();
            let mut buffer = vec![0u8; headroom + packet.len()];
            buffer[headroom..].copy_from_slice(packet);
            let unconsumed = return_path.return_packets(vec![buffer]);
            if unconsumed.is_empty() {
                return Ok(());
            }
        }
        Ok(())
    }
}
