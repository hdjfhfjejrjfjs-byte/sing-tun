use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use crate::error::Result;

/// Verdict action returned by `Handler::judge_flow` (`flow.go`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[repr(u8)]
pub enum FlowAction {
    #[default]
    Accept = 0,
    Flow = 1,
    Reject = 2,
    Drop = 3,
    Bypass = 4,
    HijackDNS = 5,
}

/// Reason a forwarded flow was closed (`flow.go`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[repr(u8)]
pub enum FlowCloseReason {
    #[default]
    Reset = 0,
    Finished = 1,
    Timeout = 2,
}

impl fmt::Display for FlowCloseReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Finished => "finished",
            Self::Timeout => "idle timeout",
            Self::Reset => "connection reset",
        };
        f.write_str(s)
    }
}

pub trait FlowHandle: Send + Sync {
    fn close_flow(&self);
}

pub trait FlowTracker: Send + Sync {
    fn attach_flow(&self, handle: Arc<dyn FlowHandle>);
    fn count_forward(&self, n: usize);
    fn count_reverse(&self, n: usize);
    fn flow_established(&self);
    fn close_flow(&self, reason: FlowCloseReason);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SelectorRange {
    pub start: u16,
    pub count: u16,
}

impl SelectorRange {
    pub const fn new(start: u16, count: u16) -> Self {
        Self { start, count }
    }

    pub const fn contains(&self, selector: u16) -> bool {
        selector >= self.start && selector.wrapping_sub(self.start) < self.count
    }
}

/// Reverse packet return path attached to an outbound `Port` (`flow.go`).
pub trait Return: Send + Sync {
    fn return_id(&self) -> usize;
    fn return_headroom(&self) -> usize;
    /// Processes packets returning from the upstream port and returns packets
    /// that were NOT claimed by this return path (pass-through).
    fn return_packets(&self, packets: Vec<Vec<u8>>) -> Vec<Vec<u8>>;
}

/// Upstream packet-forwarding port (`flow.go`), unifying `Port`, `RoutedPort`,
/// `PortWithSelectorRange`, `PortWithSelectorReservation`, and `PortWithUpstream`.
pub trait Port: Send + Sync {
    /// Stable identity key used to share `portNAT` instances per `Port` (`flow_nat.go`).
    fn port_id(&self) -> usize;
    fn port_addresses(&self) -> (Option<Ipv4Addr>, Option<Ipv6Addr>);
    fn port_mtu(&self) -> u32;
    fn attach_return(&self, return_path: Arc<dyn Return>) -> Result<()>;
    fn detach_return(&self, return_id: usize) -> Result<()>;
    fn write_packets(&self, packets: &[Vec<u8>]) -> Result<()>;

    /// Equivalent to implementing `RoutedPort`.
    fn is_routed(&self) -> bool {
        self.upstream_port().is_some_and(|u| u.is_routed())
    }

    /// Equivalent to `PortWithSelectorRange::PortSelectorRanges`.
    fn selector_ranges(&self, protocol: u8) -> Option<Vec<SelectorRange>> {
        self.upstream_port()
            .and_then(|u| u.selector_ranges(protocol))
    }

    /// Equivalent to `PortWithSelectorRange::ExpandSelectorRanges`.
    fn expand_selector_ranges(&self, protocol: u8) -> bool {
        self.upstream_port()
            .is_some_and(|u| u.expand_selector_ranges(protocol))
    }

    /// Equivalent to `PortWithSelectorReservation`: returns `Some(accepted)` if supported,
    /// or `None` if reservation is not required.
    fn reserve_selector(&self, protocol: u8, address: SocketAddr) -> Option<bool> {
        self.upstream_port()
            .and_then(|u| u.reserve_selector(protocol, address))
    }

    fn release_selector(&self, protocol: u8, address: SocketAddr) {
        if let Some(u) = self.upstream_port() {
            u.release_selector(protocol, address);
        }
    }

    /// Equivalent to `PortWithUpstream::UpstreamPort`.
    fn upstream_port(&self) -> Option<&dyn Port> {
        None
    }
}

pub type TrackerFactory = Arc<dyn Fn() -> Arc<dyn FlowTracker> + Send + Sync>;

/// Flow decision returned by `Handler::judge_flow` (`flow.go`).
#[derive(Clone, Default)]
pub struct FlowVerdict {
    pub action: FlowAction,
    pub port: Option<Arc<dyn Port>>,
    pub destination: Option<SocketAddr>,
    pub udp_timeout: Option<Duration>,
    pub new_tracker: Option<TrackerFactory>,
}

impl fmt::Debug for FlowVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FlowVerdict")
            .field("action", &self.action)
            .field("has_port", &self.port.is_some())
            .field("destination", &self.destination)
            .field("udp_timeout", &self.udp_timeout)
            .finish()
    }
}

/// NAT mapping behavior (`udp_nat.go` / RFC 4787).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(u8)]
pub enum NATMapping {
    #[default]
    EndpointIndependent = 0,
    AddressDependent = 1,
    AddressAndPortDependent = 2,
}

/// NAT filtering behavior (`udp_nat.go` / RFC 4787).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(u8)]
pub enum NATFiltering {
    #[default]
    EndpointIndependent = 0,
    AddressDependent = 1,
    AddressAndPortDependent = 2,
}
