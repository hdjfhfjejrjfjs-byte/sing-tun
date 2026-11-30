use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use crate::addr::{has_next_address, next_ip, IpPrefix, UidRange};
use crate::error::{Result, TargetOs, TunError};
use crate::iface::{default_interface_finder, default_logger, InterfaceFinder, Logger};
use crate::traits::DefaultInterfaceMonitor;

pub const DEFAULT_IPROUTE2_TABLE_INDEX: i32 = 2022;
pub const DEFAULT_IPROUTE2_RULE_INDEX: i32 = 9000;
pub const DEFAULT_IPROUTE2_AUTO_REDIRECT_FALLBACK_RULE_INDEX: i32 = 32768;

pub const DNS_MODE_DISABLED: &str = "disabled";
pub const DNS_MODE_NATIVE: &str = "native";
pub const DNS_MODE_HIJACK: &str = "hijack";

pub const DEFAULT_AUTO_REDIRECT_INPUT_MARK: u32 = 0x2023;
pub const DEFAULT_AUTO_REDIRECT_OUTPUT_MARK: u32 = 0x2024;
pub const DEFAULT_AUTO_REDIRECT_RESET_MARK: u32 = 0x2025;
pub const DEFAULT_AUTO_REDIRECT_TPROXY_MARK: u32 = 0x2026;
pub const DEFAULT_AUTO_REDIRECT_NFQUEUE: u16 = 100;

pub const DEFAULT_AUTO_REDIRECT_INPUT_MARK_ANDROID: u32 = 0x40_0000;
pub const DEFAULT_AUTO_REDIRECT_OUTPUT_MARK_ANDROID: u32 = 0x20_0000;
pub const DEFAULT_AUTO_REDIRECT_RESET_MARK_ANDROID: u32 = 0x60_0000;
pub const DEFAULT_AUTO_REDIRECT_TPROXY_MARK_ANDROID: u32 = 0x80_0000;

/// Android netd reserved fwmark bits (`redirect.go`).
pub const ANDROID_RESERVED_MARK_MASK: u32 = 0xE31F_FFFF;

/// Computes effective mark for the current OS (`redirect.go:effectiveMark`).
pub fn effective_mark(value: u32, default_value: u32, android_default_value: u32) -> u32 {
    effective_mark_for_os(
        TargetOs::current(),
        value,
        default_value,
        android_default_value,
    )
}

pub const fn effective_mark_for_os(
    os: TargetOs,
    value: u32,
    default_value: u32,
    android_default_value: u32,
) -> u32 {
    if matches!(os, TargetOs::Android) {
        if value != 0 && (value & ANDROID_RESERVED_MARK_MASK) == 0 {
            return value;
        }
        return android_default_value;
    }
    if value != 0 {
        return value;
    }
    default_value
}

/// TUN configuration options mirroring `tun.Options` in `tun.go` 1:1.
#[derive(Clone)]
pub struct Options {
    pub name: String,
    pub net_ns: String,
    pub inet4_address: Vec<IpPrefix>,
    pub inet6_address: Vec<IpPrefix>,
    pub mtu: u32,
    pub gso: bool,
    pub multi_queue: bool,
    pub auto_route: bool,
    pub interface_scope: bool,
    pub inet4_gateway: Option<Ipv4Addr>,
    pub inet6_gateway: Option<Ipv6Addr>,
    pub dns_mode: String,
    pub dns_address: Vec<IpAddr>,
    pub iproute2_table_index: i32,
    pub iproute2_rule_index: i32,
    pub iproute2_auto_redirect_fallback_rule_index: i32,
    pub auto_redirect_mark_mode: bool,
    pub auto_redirect_input_mark: u32,
    pub auto_redirect_output_mark: u32,
    pub auto_redirect_reset_mark: u32,
    pub auto_redirect_tproxy_mark: u32,
    pub auto_redirect_nfqueue: u16,
    pub exclude_mptcp: bool,
    pub inet4_loopback_address: Vec<Ipv4Addr>,
    pub inet6_loopback_address: Vec<Ipv6Addr>,
    pub strict_route: bool,
    pub inet4_route_address: Vec<IpPrefix>,
    pub inet6_route_address: Vec<IpPrefix>,
    pub inet4_route_exclude_address: Vec<IpPrefix>,
    pub inet6_route_exclude_address: Vec<IpPrefix>,
    pub include_interface: Vec<String>,
    pub exclude_interface: Vec<String>,
    pub bridge_interface: Vec<String>,
    pub include_uid: Vec<UidRange>,
    pub exclude_uid: Vec<UidRange>,
    pub include_android_user: Vec<i32>,
    pub include_package: Vec<String>,
    pub exclude_package: Vec<String>,
    pub include_mac_address: Vec<[u8; 6]>,
    pub exclude_mac_address: Vec<[u8; 6]>,
    pub interface_finder: Arc<dyn InterfaceFinder>,
    pub interface_monitor: Option<Arc<dyn DefaultInterfaceMonitor>>,
    pub file_descriptor: i32,
    pub logger: Arc<dyn Logger>,
    pub tx_checksum_offload: bool,
    pub exp_disable_dns_hijack: bool,
    pub exp_external_configuration: bool,
    pub exp_multi_pending_packets: bool,
    pub exp_send_msg_x: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            name: String::new(),
            net_ns: String::new(),
            inet4_address: Vec::new(),
            inet6_address: Vec::new(),
            mtu: 1500,
            gso: false,
            multi_queue: false,
            auto_route: false,
            interface_scope: false,
            inet4_gateway: None,
            inet6_gateway: None,
            dns_mode: String::new(),
            dns_address: Vec::new(),
            iproute2_table_index: DEFAULT_IPROUTE2_TABLE_INDEX,
            iproute2_rule_index: DEFAULT_IPROUTE2_RULE_INDEX,
            iproute2_auto_redirect_fallback_rule_index:
                DEFAULT_IPROUTE2_AUTO_REDIRECT_FALLBACK_RULE_INDEX,
            auto_redirect_mark_mode: false,
            auto_redirect_input_mark: 0,
            auto_redirect_output_mark: 0,
            auto_redirect_reset_mark: 0,
            auto_redirect_tproxy_mark: 0,
            auto_redirect_nfqueue: 0,
            exclude_mptcp: false,
            inet4_loopback_address: Vec::new(),
            inet6_loopback_address: Vec::new(),
            strict_route: false,
            inet4_route_address: Vec::new(),
            inet6_route_address: Vec::new(),
            inet4_route_exclude_address: Vec::new(),
            inet6_route_exclude_address: Vec::new(),
            include_interface: Vec::new(),
            exclude_interface: Vec::new(),
            bridge_interface: Vec::new(),
            include_uid: Vec::new(),
            exclude_uid: Vec::new(),
            include_android_user: Vec::new(),
            include_package: Vec::new(),
            exclude_package: Vec::new(),
            include_mac_address: Vec::new(),
            exclude_mac_address: Vec::new(),
            interface_finder: default_interface_finder(),
            interface_monitor: None,
            file_descriptor: 0,
            logger: default_logger(),
            tx_checksum_offload: false,
            exp_disable_dns_hijack: false,
            exp_external_configuration: false,
            exp_multi_pending_packets: false,
            exp_send_msg_x: false,
        }
    }
}

impl std::fmt::Debug for Options {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Options")
            .field("name", &self.name)
            .field("inet4_address", &self.inet4_address)
            .field("inet6_address", &self.inet6_address)
            .field("mtu", &self.mtu)
            .field("auto_route", &self.auto_route)
            .field("strict_route", &self.strict_route)
            .finish()
    }
}

impl Options {
    pub fn dns_mode_or_default(&self) -> &str {
        if self.dns_mode.is_empty() {
            if self.auto_route {
                DNS_MODE_HIJACK
            } else {
                DNS_MODE_DISABLED
            }
        } else {
            &self.dns_mode
        }
    }

    pub fn auto_redirect_output_mark_or_default(&self) -> u32 {
        effective_mark(
            self.auto_redirect_output_mark,
            DEFAULT_AUTO_REDIRECT_OUTPUT_MARK,
            DEFAULT_AUTO_REDIRECT_OUTPUT_MARK_ANDROID,
        )
    }

    pub fn dns_server_address(&self) -> Result<Vec<IpAddr>> {
        let mut out = self
            .inet4_dns_address()?
            .into_iter()
            .map(IpAddr::V4)
            .collect::<Vec<_>>();
        out.extend(self.inet6_dns_address()?.into_iter().map(IpAddr::V6));
        Ok(out)
    }

    pub fn inet4_dns_address(&self) -> Result<Vec<Ipv4Addr>> {
        if self.inet4_address.is_empty() {
            return Ok(Vec::new());
        }
        if !self.dns_address.is_empty() {
            return Ok(self
                .dns_address
                .iter()
                .filter_map(|ip| match ip {
                    IpAddr::V4(v4) => Some(*v4),
                    IpAddr::V6(_) => None,
                })
                .collect());
        }
        if has_next_address(self.inet4_address[0], 1) {
            if let Some(IpAddr::V4(next)) = next_ip(self.inet4_address[0].addr()) {
                return Ok(vec![next]);
            }
        }
        if self.inet6_address.is_empty() || !has_next_address(self.inet6_address[0], 1) {
            let shown = self
                .inet6_address
                .first()
                .copied()
                .unwrap_or(self.inet4_address[0]);
            return Err(TunError::other(format!(
                "no IPv4 server configured and no usable next address in {shown} for DNS"
            )));
        }
        Ok(Vec::new())
    }

    pub fn inet6_dns_address(&self) -> Result<Vec<Ipv6Addr>> {
        if self.inet6_address.is_empty() {
            return Ok(Vec::new());
        }
        if !self.dns_address.is_empty() {
            return Ok(self
                .dns_address
                .iter()
                .filter_map(|ip| match ip {
                    IpAddr::V6(v6) => Some(*v6),
                    IpAddr::V4(_) => None,
                })
                .collect());
        }
        if has_next_address(self.inet6_address[0], 1) {
            if let Some(IpAddr::V6(next)) = next_ip(self.inet6_address[0].addr()) {
                return Ok(vec![next]);
            }
        }
        if self.inet4_address.is_empty() || !has_next_address(self.inet4_address[0], 1) {
            return Err(TunError::other(format!(
                "no IPv6 server configured and no usable next address in {} for DNS",
                self.inet6_address[0]
            )));
        }
        Ok(Vec::new())
    }

    pub fn inet4_gateway_addr(&self) -> Ipv4Addr {
        self.inet4_gateway_addr_for_os(TargetOs::current())
    }

    pub fn inet4_gateway_addr_for_os(&self, os: TargetOs) -> Ipv4Addr {
        if let Some(gw) = self.inet4_gateway {
            return gw;
        }
        if let Some(IpPrefix::V4 { addr, .. }) = self.inet4_address.first().copied() {
            let prefix = self.inet4_address[0];
            match os {
                TargetOs::Android => {}
                TargetOs::Linux => {
                    if has_next_address(prefix, 1) {
                        if let Some(IpAddr::V4(next)) = next_ip(IpAddr::V4(addr)) {
                            return next;
                        }
                    }
                }
                TargetOs::Darwin => return addr,
                _ => {
                    if !self.interface_scope {
                        if has_next_address(prefix, 1) {
                            if let Some(IpAddr::V4(next)) = next_ip(IpAddr::V4(addr)) {
                                return next;
                            }
                        }
                        return addr;
                    }
                }
            }
        }
        Ipv4Addr::UNSPECIFIED
    }

    pub fn inet6_gateway_addr(&self) -> Ipv6Addr {
        self.inet6_gateway_addr_for_os(TargetOs::current())
    }

    pub fn inet6_gateway_addr_for_os(&self, os: TargetOs) -> Ipv6Addr {
        if let Some(gw) = self.inet6_gateway {
            return gw;
        }
        if let Some(IpPrefix::V6 { addr, .. }) = self.inet6_address.first().copied() {
            let prefix = self.inet6_address[0];
            match os {
                TargetOs::Android => {}
                TargetOs::Linux => {
                    if has_next_address(prefix, 1) {
                        if let Some(IpAddr::V6(next)) = next_ip(IpAddr::V6(addr)) {
                            return next;
                        }
                    }
                }
                TargetOs::Darwin => return addr,
                _ => {
                    if !self.interface_scope {
                        if has_next_address(prefix, 1) {
                            if let Some(IpAddr::V6(next)) = next_ip(IpAddr::V6(addr)) {
                                return next;
                            }
                        }
                        return addr;
                    }
                }
            }
        }
        Ipv6Addr::UNSPECIFIED
    }
}

/// Calculates the next available TUN interface name (`tun.go:CalculateInterfaceName`).
pub fn calculate_interface_name(name: &str) -> String {
    let existing: Vec<String> = default_interface_finder()
        .interfaces()
        .unwrap_or_default()
        .into_iter()
        .map(|i| i.name)
        .collect();
    calculate_interface_name_with_os(TargetOs::current(), name, &existing)
}

pub fn calculate_interface_name_with_os(
    os: TargetOs,
    name: &str,
    existing_names: &[String],
) -> String {
    let prefix = if matches!(os, TargetOs::Darwin | TargetOs::Ios) {
        "utun"
    } else if !name.is_empty() {
        name
    } else {
        "tun"
    };
    let mut tun_index: u32 = 0;
    for iface_name in existing_names {
        if let Some(rest) = iface_name.strip_prefix(prefix) {
            if let Ok(idx) = rest.parse::<u16>() {
                if u32::from(idx) >= tun_index {
                    tun_index = u32::from(idx) + 1;
                }
            }
        }
    }
    format!("{prefix}{tun_index}")
}
