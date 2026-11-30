//! Pure-Rust Linux `NETLINK_ROUTE` wire protocol codecs and policy routing rule builder
//! (`tun_linux.go:678-1246`).
//!
//! Cross-platform and 100% safe Rust so Netlink serialization and policy routing rules can be
//! unit-tested on any host OS.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use sing_tun_core::{
    effective_mark_for_os, IpPrefix, Options, Result, TargetOs, TunError, UidRange,
    DEFAULT_AUTO_REDIRECT_INPUT_MARK, DEFAULT_AUTO_REDIRECT_INPUT_MARK_ANDROID,
    DEFAULT_AUTO_REDIRECT_OUTPUT_MARK, DEFAULT_AUTO_REDIRECT_OUTPUT_MARK_ANDROID,
    DEFAULT_AUTO_REDIRECT_RESET_MARK, DEFAULT_AUTO_REDIRECT_RESET_MARK_ANDROID,
    DEFAULT_AUTO_REDIRECT_TPROXY_MARK, DEFAULT_AUTO_REDIRECT_TPROXY_MARK_ANDROID,
};

use crate::rules::{build_auto_route_ranges_for_os, excluded_ranges};

// Linux UAPI address families
pub const LINUX_AF_UNSPEC: u8 = 0;
pub const LINUX_AF_INET: u8 = 2;
pub const LINUX_AF_INET6: u8 = 10;

// Netlink message types (`linux/rtnetlink.h`)
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;

pub const RTM_NEWLINK: u16 = 16;
pub const RTM_GETLINK: u16 = 18;
pub const RTM_NEWADDR: u16 = 20;
pub const RTM_DELADDR: u16 = 21;
pub const RTM_NEWROUTE: u16 = 24;
pub const RTM_DELROUTE: u16 = 25;
pub const RTM_GETROUTE: u16 = 26;
pub const RTM_NEWRULE: u16 = 32;
pub const RTM_DELRULE: u16 = 33;
pub const RTM_GETRULE: u16 = 34;

// Netlink flags (`linux/netlink.h`)
pub const NLM_F_REQUEST: u16 = 0x0001;
pub const NLM_F_MULTI: u16 = 0x0002;
pub const NLM_F_ACK: u16 = 0x0004;
pub const NLM_F_ROOT: u16 = 0x0100;
pub const NLM_F_MATCH: u16 = 0x0200;
pub const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;
pub const NLM_F_EXCL: u16 = 0x0200;
pub const NLM_F_CREATE: u16 = 0x0400;
pub const NLM_F_REPLACE: u16 = 0x0100;

// Link flags & attributes (`linux/if.h`, `linux/if_link.h`)
pub const LINUX_IFF_UP: u32 = 1 << 0;
pub const IFLA_IFNAME: u16 = 3;
pub const IFLA_MTU: u16 = 4;

// Address attributes (`linux/if_addr.h`)
pub const IFA_ADDRESS: u16 = 1;
pub const IFA_LOCAL: u16 = 2;
pub const RT_SCOPE_UNIVERSE: u8 = 0;

// Route types, tables, protocols, and attributes (`linux/rtnetlink.h`)
pub const RTN_UNICAST: u8 = 1;
pub const RTPROT_BOOT: u8 = 3;
pub const RT_TABLE_UNSPEC: u8 = 0;
pub const RT_TABLE_MAIN: i32 = 254;

pub const RTA_DST: u16 = 1;
pub const RTA_SRC: u16 = 2;
pub const RTA_OIF: u16 = 4;
pub const RTA_GATEWAY: u16 = 5;
pub const RTA_TABLE: u16 = 15;

// FIB rule actions, flags, and attributes (`linux/fib_rules.h`)
pub const FR_ACT_UNSPEC: u8 = 0;
pub const FR_ACT_TO_TBL: u8 = 1;
pub const FR_ACT_GOTO: u8 = 2;
pub const FR_ACT_NOP: u8 = 3;
pub const FR_ACT_UNREACHABLE: u8 = 7;

pub const FIB_RULE_INVERT: u32 = 0x0000_0002;

pub const FRA_DST: u16 = 1;
pub const FRA_SRC: u16 = 2;
pub const FRA_IIFNAME: u16 = 3;
pub const FRA_GOTO: u16 = 4;
pub const FRA_PRIORITY: u16 = 6;
pub const FRA_FWMARK: u16 = 10;
pub const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
pub const FRA_TABLE: u16 = 15;
pub const FRA_FWMASK: u16 = 16;
pub const FRA_OIFNAME: u16 = 17;
pub const FRA_UID_RANGE: u16 = 20;
pub const FRA_DPORT_RANGE: u16 = 24;

pub const REDIRECT_ROUTE_RULE_PRIORITY: i32 = 1;
const PROTECTED_FROM_VPN_MARK: u32 = 0x20000;

/// Represents a Linux routing table entry (`netlink.Route` in `tun_linux.go:678`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxRoute {
    pub dst: IpPrefix,
    pub gateway: Option<IpAddr>,
    pub link_index: u32,
    pub table: i32,
}

/// Represents a Linux FIB policy routing rule (`netlink.Rule` in `tun_linux.go:718`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxPolicyRule {
    pub family: u8,
    pub priority: i32,
    pub table: i32,
    pub goto: i32,
    pub action: u8,
    pub invert: bool,
    pub mark: Option<u32>,
    pub mask: Option<u32>,
    pub iif_name: Option<String>,
    pub oif_name: Option<String>,
    pub src: Option<IpPrefix>,
    pub dst: Option<IpPrefix>,
    pub uid_range: Option<UidRange>,
    pub dport_range: Option<(u16, u16)>,
    pub suppress_prefixlen: Option<i32>,
}

impl LinuxPolicyRule {
    pub fn new(family: u8) -> Self {
        Self {
            family,
            priority: -1,
            table: 0,
            goto: -1,
            action: FR_ACT_UNSPEC,
            invert: false,
            mark: None,
            mask: None,
            iif_name: None,
            oif_name: None,
            src: None,
            dst: None,
            uid_range: None,
            dport_range: None,
            suppress_prefixlen: None,
        }
    }

    pub fn effective_action(&self) -> u8 {
        if self.action != FR_ACT_UNSPEC {
            self.action
        } else if self.goto >= 0 {
            FR_ACT_GOTO
        } else if self.table > 0 {
            FR_ACT_TO_TBL
        } else {
            FR_ACT_NOP
        }
    }
}

/// Computes the Linux routing table entries for `tun_link_index` (`NativeTun.routes` in `tun_linux.go`).
pub fn build_linux_routes(
    options: &Options,
    os: TargetOs,
    tun_link_index: u32,
) -> Result<Vec<LinuxRoute>> {
    let mut route_ranges = build_auto_route_ranges_for_os(options, os, false)?;
    if !options.auto_route
        && !options.inet6_address.is_empty()
        && options.inet6_route_address.is_empty()
    {
        route_ranges.push(IpPrefix::v6(Ipv6Addr::UNSPECIFIED, 0));
    }
    let gw4 = options.inet4_gateway_addr_for_os(os);
    let gw6 = options.inet6_gateway_addr_for_os(os);

    Ok(route_ranges
        .into_iter()
        .map(|dst| {
            let gateway = if dst.is_ipv4() && !gw4.is_unspecified() {
                Some(IpAddr::V4(gw4))
            } else if dst.is_ipv6() && !gw6.is_unspecified() {
                Some(IpAddr::V6(gw6))
            } else {
                None
            };
            LinuxRoute {
                dst,
                gateway,
                link_index: tun_link_index,
                table: options.iproute2_table_index,
            }
        })
        .collect())
}

/// Computes the full ordered list of Linux FIB policy rules (`NativeTun.rules` in `tun_linux.go:718-1139`).
pub fn build_linux_policy_rules(
    options: &Options,
    os: TargetOs,
    next_index6: i32,
) -> Vec<LinuxPolicyRule> {
    let is_android = matches!(os, TargetOs::Android);

    if !options.auto_route {
        if !options.inet6_address.is_empty() {
            let mut rule = LinuxPolicyRule::new(LINUX_AF_INET6);
            rule.priority = next_index6;
            rule.table = options.iproute2_table_index;
            rule.oif_name = Some(options.name.clone());
            return vec![rule];
        }
        return Vec::new();
    }

    let p4 = !options.inet4_address.is_empty();
    let p6 = !options.inet6_address.is_empty();
    if !p4 && !p6 {
        return Vec::new();
    }

    let mut rules = Vec::new();
    let exclude_ranges = excluded_ranges(options);
    let rule_start = options.iproute2_rule_index;
    let mut priority = rule_start;
    let mut priority6 = rule_start;

    if options.auto_redirect_mark_mode {
        let input_mark = effective_mark_for_os(
            os,
            options.auto_redirect_input_mark,
            DEFAULT_AUTO_REDIRECT_INPUT_MARK,
            DEFAULT_AUTO_REDIRECT_INPUT_MARK_ANDROID,
        );
        let output_mark = effective_mark_for_os(
            os,
            options.auto_redirect_output_mark,
            DEFAULT_AUTO_REDIRECT_OUTPUT_MARK,
            DEFAULT_AUTO_REDIRECT_OUTPUT_MARK_ANDROID,
        );
        let reset_mark = effective_mark_for_os(
            os,
            options.auto_redirect_reset_mark,
            DEFAULT_AUTO_REDIRECT_RESET_MARK,
            DEFAULT_AUTO_REDIRECT_RESET_MARK_ANDROID,
        );
        let tproxy_mark = effective_mark_for_os(
            os,
            options.auto_redirect_tproxy_mark,
            DEFAULT_AUTO_REDIRECT_TPROXY_MARK,
            DEFAULT_AUTO_REDIRECT_TPROXY_MARK_ANDROID,
        );
        let mark_mask = input_mark | output_mark | reset_mark | tproxy_mark;

        if p4 {
            let mut r = LinuxPolicyRule::new(LINUX_AF_INET);
            r.priority = priority;
            r.mark = Some(output_mark);
            r.mask = Some(mark_mask);
            r.goto = priority + 2;
            rules.push(r);
            priority += 1;

            let mut r = LinuxPolicyRule::new(LINUX_AF_INET);
            r.priority = priority;
            r.mark = Some(input_mark);
            r.mask = Some(mark_mask);
            r.table = options.iproute2_table_index;
            rules.push(r);
            priority += 1;

            let mut r = LinuxPolicyRule::new(LINUX_AF_INET);
            r.priority = priority;
            rules.push(r);
        }
        if p6 {
            let mut r = LinuxPolicyRule::new(LINUX_AF_INET6);
            r.priority = priority6;
            r.mark = Some(output_mark);
            r.mask = Some(mark_mask);
            r.goto = priority6 + 2;
            rules.push(r);
            priority6 += 1;

            let mut r = LinuxPolicyRule::new(LINUX_AF_INET6);
            r.priority = priority6;
            r.mark = Some(input_mark);
            r.mask = Some(mark_mask);
            r.table = options.iproute2_table_index;
            rules.push(r);
            priority6 += 1;

            let mut r = LinuxPolicyRule::new(LINUX_AF_INET6);
            r.priority = priority6;
            rules.push(r);
        }
        if p4 {
            let mut r = LinuxPolicyRule::new(LINUX_AF_INET);
            r.priority = options.iproute2_auto_redirect_fallback_rule_index;
            r.mark = Some(output_mark);
            r.mask = Some(mark_mask);
            r.invert = true;
            r.table = options.iproute2_table_index;
            rules.push(r);
        }
        if p6 {
            let mut r = LinuxPolicyRule::new(LINUX_AF_INET6);
            r.priority = options.iproute2_auto_redirect_fallback_rule_index;
            r.mark = Some(output_mark);
            r.mask = Some(mark_mask);
            r.invert = true;
            r.table = options.iproute2_table_index;
            rules.push(r);
        }
        return rules;
    }

    let nop_priority = rule_start + 10;
    for &ex_range in &exclude_ranges {
        if p4 {
            let mut r = LinuxPolicyRule::new(LINUX_AF_INET);
            r.priority = priority;
            r.uid_range = Some(ex_range);
            r.goto = nop_priority;
            rules.push(r);
        }
        if p6 {
            let mut r = LinuxPolicyRule::new(LINUX_AF_INET6);
            r.priority = priority6;
            r.uid_range = Some(ex_range);
            r.goto = nop_priority;
            rules.push(r);
        }
    }
    if !exclude_ranges.is_empty() {
        if p4 {
            priority += 1;
        }
        if p6 {
            priority6 += 1;
        }
    }

    if !options.include_interface.is_empty() {
        let match_priority = priority + 2;
        let match_priority6 = priority6 + 2;
        for iface in &options.include_interface {
            if p4 {
                let mut r = LinuxPolicyRule::new(LINUX_AF_INET);
                r.priority = priority;
                r.iif_name = Some(iface.clone());
                r.goto = match_priority;
                rules.push(r);
            }
            if p6 {
                let mut r = LinuxPolicyRule::new(LINUX_AF_INET6);
                r.priority = priority6;
                r.iif_name = Some(iface.clone());
                r.goto = match_priority6;
                rules.push(r);
            }
        }
        if p4 {
            priority += 1;
        }
        if p6 {
            priority6 += 1;
        }
        if p4 {
            let mut r = LinuxPolicyRule::new(LINUX_AF_INET);
            r.priority = priority;
            r.goto = nop_priority;
            rules.push(r);
            priority += 1;

            let mut r = LinuxPolicyRule::new(LINUX_AF_INET);
            r.priority = match_priority;
            rules.push(r);
            priority += 1;
        }
        if p6 {
            let mut r = LinuxPolicyRule::new(LINUX_AF_INET6);
            r.priority = priority6;
            r.goto = nop_priority;
            rules.push(r);
            priority6 += 1;

            let mut r = LinuxPolicyRule::new(LINUX_AF_INET6);
            r.priority = match_priority6;
            rules.push(r);
            priority6 += 1;
        }
    } else if !options.exclude_interface.is_empty() {
        for iface in &options.exclude_interface {
            if p4 {
                let mut r = LinuxPolicyRule::new(LINUX_AF_INET);
                r.priority = priority;
                r.iif_name = Some(iface.clone());
                r.goto = nop_priority;
                rules.push(r);
            }
            if p6 {
                let mut r = LinuxPolicyRule::new(LINUX_AF_INET6);
                r.priority = priority6;
                r.iif_name = Some(iface.clone());
                r.goto = nop_priority;
                rules.push(r);
            }
        }
        if p4 {
            priority += 1;
        }
        if p6 {
            priority6 += 1;
        }
    }

    if is_android {
        if let Some(monitor) = &options.interface_monitor {
            if monitor.android_vpn_enabled() {
                if p4 {
                    let mut r = LinuxPolicyRule::new(LINUX_AF_INET);
                    if monitor.override_android_vpn() {
                        r.mark = Some(PROTECTED_FROM_VPN_MARK);
                    }
                    r.mask = Some(PROTECTED_FROM_VPN_MARK);
                    r.priority = priority;
                    r.goto = nop_priority;
                    rules.push(r);
                    priority += 1;
                }
                if p6 {
                    let mut r = LinuxPolicyRule::new(LINUX_AF_INET6);
                    if monitor.override_android_vpn() {
                        r.mark = Some(PROTECTED_FROM_VPN_MARK);
                    }
                    r.mask = Some(PROTECTED_FROM_VPN_MARK);
                    r.priority = priority6;
                    r.goto = nop_priority;
                    rules.push(r);
                    priority6 += 1;
                }
            }
        }
    }

    if options.strict_route {
        if !p4 {
            let mut r = LinuxPolicyRule::new(LINUX_AF_INET);
            r.priority = priority;
            r.action = FR_ACT_UNREACHABLE;
            rules.push(r);
            priority += 1;
        }
        if !p6 {
            let mut r = LinuxPolicyRule::new(LINUX_AF_INET6);
            r.priority = priority6;
            r.action = FR_ACT_UNREACHABLE;
            rules.push(r);
            priority6 += 1;
        }
    }

    if !is_android {
        if p4 {
            for address in &options.inet4_address {
                let mut r = LinuxPolicyRule::new(LINUX_AF_INET);
                r.priority = priority;
                r.dst = Some(address.masked());
                r.table = options.iproute2_table_index;
                rules.push(r);
            }
            priority += 1;

            let mut r = LinuxPolicyRule::new(LINUX_AF_INET);
            r.priority = priority;
            r.table = options.iproute2_table_index;
            r.suppress_prefixlen = Some(0);
            rules.push(r);
            priority += 1;
        }
        if p6 {
            let mut r = LinuxPolicyRule::new(LINUX_AF_INET6);
            r.priority = priority6;
            r.table = options.iproute2_table_index;
            r.suppress_prefixlen = Some(0);
            rules.push(r);
            priority6 += 1;
        }
        if p4 {
            let mut r = LinuxPolicyRule::new(LINUX_AF_INET);
            r.priority = priority;
            r.invert = true;
            r.dport_range = Some((53, 53));
            r.table = RT_TABLE_MAIN;
            r.suppress_prefixlen = Some(0);
            rules.push(r);
        }
        if p6 {
            let mut r = LinuxPolicyRule::new(LINUX_AF_INET6);
            r.priority = priority6;
            r.invert = true;
            r.dport_range = Some((53, 53));
            r.table = RT_TABLE_MAIN;
            r.suppress_prefixlen = Some(0);
            rules.push(r);
        }
    }

    if p4 {
        let mut r = LinuxPolicyRule::new(LINUX_AF_INET);
        r.priority = priority;
        r.iif_name = Some(options.name.clone());
        r.goto = nop_priority;
        rules.push(r);
        priority += 1;

        let mut r = LinuxPolicyRule::new(LINUX_AF_INET);
        r.priority = priority;
        r.invert = true;
        r.iif_name = Some("lo".into());
        r.table = options.iproute2_table_index;
        rules.push(r);

        let mut r = LinuxPolicyRule::new(LINUX_AF_INET);
        r.priority = priority;
        r.iif_name = Some("lo".into());
        r.src = Some(IpPrefix::v4(Ipv4Addr::UNSPECIFIED, 32));
        r.table = options.iproute2_table_index;
        rules.push(r);

        for address in &options.inet4_address {
            let mut r = LinuxPolicyRule::new(LINUX_AF_INET);
            r.priority = priority;
            r.iif_name = Some("lo".into());
            r.src = Some(address.masked());
            r.table = options.iproute2_table_index;
            rules.push(r);
        }
    }

    if p6 {
        let mut r = LinuxPolicyRule::new(LINUX_AF_INET6);
        r.priority = priority6;
        r.iif_name = Some(options.name.clone());
        r.goto = nop_priority;
        rules.push(r);
        priority6 += 1;

        for address in &options.inet6_address {
            let mut r = LinuxPolicyRule::new(LINUX_AF_INET6);
            r.priority = priority6;
            r.iif_name = Some("lo".into());
            r.src = Some(address.masked());
            r.table = options.iproute2_table_index;
            rules.push(r);
        }
        priority6 += 1;

        let mut r = LinuxPolicyRule::new(LINUX_AF_INET6);
        r.priority = priority6;
        r.iif_name = Some("lo".into());
        r.src = Some(IpPrefix::v6(Ipv6Addr::UNSPECIFIED, 1));
        r.goto = nop_priority;
        rules.push(r);

        let mut r = LinuxPolicyRule::new(LINUX_AF_INET6);
        r.priority = priority6;
        r.iif_name = Some("lo".into());
        r.src = Some(IpPrefix::v6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0), 1));
        r.goto = nop_priority;
        rules.push(r);
        priority6 += 1;

        let mut r = LinuxPolicyRule::new(LINUX_AF_INET6);
        r.priority = priority6;
        r.table = options.iproute2_table_index;
        rules.push(r);
    }

    if p4 {
        let mut r = LinuxPolicyRule::new(LINUX_AF_INET);
        r.priority = nop_priority;
        rules.push(r);
    }
    if p6 {
        let mut r = LinuxPolicyRule::new(LINUX_AF_INET6);
        r.priority = nop_priority;
        rules.push(r);
    }

    rules
}

// ============================================================================
// Pure-Rust Netlink Packet Encoders & Decoders
// ============================================================================

#[inline]
fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
}

pub fn put_rtattr(buf: &mut Vec<u8>, rta_type: u16, payload: &[u8]) {
    let rta_len = (4 + payload.len()) as u16;
    buf.extend_from_slice(&rta_len.to_ne_bytes());
    buf.extend_from_slice(&rta_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = nlmsg_align(payload.len()) - payload.len();
    if pad > 0 {
        buf.resize(buf.len() + pad, 0);
    }
}

pub fn put_rtattr_str(buf: &mut Vec<u8>, rta_type: u16, s: &str) {
    let mut bytes = Vec::with_capacity(s.len() + 1);
    bytes.extend_from_slice(s.as_bytes());
    bytes.push(0);
    put_rtattr(buf, rta_type, &bytes);
}

fn finalize_nlmsg(mut body: Vec<u8>, msg_type: u16, flags: u16, seq: u32) -> Vec<u8> {
    let total_len = (16 + body.len()) as u32;
    let mut out = Vec::with_capacity(total_len as usize);
    out.extend_from_slice(&total_len.to_ne_bytes());
    out.extend_from_slice(&msg_type.to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid = 0 (kernel)
    out.append(&mut body);
    out
}

/// Encodes an `RTM_GETLINK` lookup by interface name (`IFLA_IFNAME`).
pub fn encode_get_link_by_name(name: &str, seq: u32) -> Vec<u8> {
    // struct ifinfomsg: family(1), pad(1), type(2), index(4), flags(4), change(4) = 16 bytes
    let mut body = vec![0u8; 16];
    put_rtattr_str(&mut body, IFLA_IFNAME, name);
    finalize_nlmsg(body, RTM_GETLINK, NLM_F_REQUEST | NLM_F_ACK, seq)
}

/// Decodes the interface index (`ifi_index`) from an `RTM_NEWLINK` response.
pub fn decode_link_index(packet: &[u8]) -> Result<u32> {
    let mut offset = 0usize;
    while offset + 16 <= packet.len() {
        let nlmsg_len = u32::from_ne_bytes([
            packet[offset],
            packet[offset + 1],
            packet[offset + 2],
            packet[offset + 3],
        ]) as usize;
        if nlmsg_len < 16 || offset + nlmsg_len > packet.len() {
            break;
        }
        let nlmsg_type = u16::from_ne_bytes([packet[offset + 4], packet[offset + 5]]);
        if nlmsg_type == NLMSG_ERROR && nlmsg_len >= 20 {
            let code = i32::from_ne_bytes([
                packet[offset + 16],
                packet[offset + 17],
                packet[offset + 18],
                packet[offset + 19],
            ]);
            if code < 0 {
                return Err(std::io::Error::from_raw_os_error(-code).into());
            }
        } else if nlmsg_type == RTM_NEWLINK && nlmsg_len >= 32 {
            let ifi_index = i32::from_ne_bytes([
                packet[offset + 20],
                packet[offset + 21],
                packet[offset + 22],
                packet[offset + 23],
            ]);
            if ifi_index > 0 {
                return Ok(ifi_index as u32);
            }
        }
        offset += nlmsg_align(nlmsg_len);
    }
    Err(TunError::other(
        "netlink: RTM_NEWLINK response missing ifi_index",
    ))
}

/// Encodes an `RTM_NEWLINK` request setting interface MTU (`IFLA_MTU`).
pub fn encode_set_link_mtu(if_index: u32, mtu: u32, seq: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(24);
    body.extend_from_slice(&[0u8, 0, 0, 0]);
    body.extend_from_slice(&(if_index as i32).to_ne_bytes());
    body.extend_from_slice(&0u32.to_ne_bytes());
    body.extend_from_slice(&0u32.to_ne_bytes());
    put_rtattr(&mut body, IFLA_MTU, &mtu.to_ne_bytes());
    finalize_nlmsg(body, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq)
}

/// Encodes an `RTM_NEWLINK` request bringing an interface `IFF_UP`.
pub fn encode_set_link_up(if_index: u32, seq: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(16);
    body.extend_from_slice(&[0u8, 0, 0, 0]);
    body.extend_from_slice(&(if_index as i32).to_ne_bytes());
    body.extend_from_slice(&LINUX_IFF_UP.to_ne_bytes());
    body.extend_from_slice(&LINUX_IFF_UP.to_ne_bytes());
    finalize_nlmsg(body, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq)
}

/// Encodes an `RTM_NEWADDR` (`add == true`) or `RTM_DELADDR` (`add == false`) message.
pub fn encode_addr_msg(if_index: u32, prefix: IpPrefix, add: bool, seq: u32) -> Vec<u8> {
    // struct ifaddrmsg: family(1), prefixlen(1), flags(1), scope(1), index(4) = 8 bytes
    let (family, bits, octets): (u8, u8, Vec<u8>) = match prefix {
        IpPrefix::V4 { addr, bits } => (LINUX_AF_INET, bits, addr.octets().to_vec()),
        IpPrefix::V6 { addr, bits } => (LINUX_AF_INET6, bits, addr.octets().to_vec()),
    };
    let mut body = Vec::with_capacity(32);
    body.push(family);
    body.push(bits);
    body.push(0);
    body.push(RT_SCOPE_UNIVERSE);
    body.extend_from_slice(&if_index.to_ne_bytes());
    put_rtattr(&mut body, IFA_LOCAL, &octets);
    put_rtattr(&mut body, IFA_ADDRESS, &octets);

    let (msg_type, flags) = if add {
        (
            RTM_NEWADDR,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        )
    } else {
        (RTM_DELADDR, NLM_F_REQUEST | NLM_F_ACK)
    };
    finalize_nlmsg(body, msg_type, flags, seq)
}

/// Encodes an `RTM_NEWROUTE` (`add == true`) or `RTM_DELROUTE` (`add == false`) message.
pub fn encode_route_msg(route: &LinuxRoute, add: bool, seq: u32) -> Vec<u8> {
    // struct rtmsg: family(1), dst_len(1), src_len(1), tos(1), table(1), protocol(1),
    //               scope(1), type(1), flags(4) = 12 bytes
    let (family, dst_bits, dst_bytes): (u8, u8, Vec<u8>) = match route.dst.masked() {
        IpPrefix::V4 { addr, bits } => (LINUX_AF_INET, bits, addr.octets().to_vec()),
        IpPrefix::V6 { addr, bits } => (LINUX_AF_INET6, bits, addr.octets().to_vec()),
    };
    let table_u8 = if (1..=255).contains(&route.table) {
        route.table as u8
    } else {
        RT_TABLE_UNSPEC
    };

    let mut body = Vec::with_capacity(64);
    body.push(family);
    body.push(dst_bits);
    body.push(0); // rtm_src_len
    body.push(0); // rtm_tos
    body.push(table_u8);
    body.push(if add { RTPROT_BOOT } else { 0 });
    body.push(RT_SCOPE_UNIVERSE);
    body.push(if add { RTN_UNICAST } else { 0 });
    body.extend_from_slice(&0u32.to_ne_bytes());

    if dst_bits > 0 {
        put_rtattr(&mut body, RTA_DST, &dst_bytes);
    }
    if let Some(gw) = route.gateway {
        match gw {
            IpAddr::V4(v4) => put_rtattr(&mut body, RTA_GATEWAY, &v4.octets()),
            IpAddr::V6(v6) => put_rtattr(&mut body, RTA_GATEWAY, &v6.octets()),
        }
    }
    if route.link_index > 0 {
        put_rtattr(&mut body, RTA_OIF, &route.link_index.to_ne_bytes());
    }
    if route.table > 255 {
        put_rtattr(&mut body, RTA_TABLE, &(route.table as u32).to_ne_bytes());
    }

    let (msg_type, flags) = if add {
        (
            RTM_NEWROUTE,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        )
    } else {
        (RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK)
    };
    finalize_nlmsg(body, msg_type, flags, seq)
}

/// Encodes an `RTM_NEWRULE` (`add == true`) or `RTM_DELRULE` (`add == false`) FIB policy rule message.
pub fn encode_rule_msg(rule: &LinuxPolicyRule, add: bool, seq: u32) -> Vec<u8> {
    // struct fib_rule_hdr (same 12-byte shape as rtmsg):
    // family(1), dst_len(1), src_len(1), tos(1), table(1), res1(1), res2(1), action(1), flags(4)
    let dst_bits = rule.dst.map_or(0, |p| p.bits());
    let src_bits = rule.src.map_or(0, |p| p.bits());
    let table_u8 = if (1..=255).contains(&rule.table) {
        rule.table as u8
    } else {
        RT_TABLE_UNSPEC
    };
    let flags_u32 = if rule.invert { FIB_RULE_INVERT } else { 0 };
    let action = if add {
        rule.effective_action()
    } else if rule.action != FR_ACT_UNSPEC {
        rule.action
    } else {
        FR_ACT_UNSPEC
    };

    let mut body = Vec::with_capacity(96);
    body.push(rule.family);
    body.push(dst_bits);
    body.push(src_bits);
    body.push(0);
    body.push(table_u8);
    body.push(0);
    body.push(0);
    body.push(action);
    body.extend_from_slice(&flags_u32.to_ne_bytes());

    if rule.priority >= 0 {
        put_rtattr(
            &mut body,
            FRA_PRIORITY,
            &(rule.priority as u32).to_ne_bytes(),
        );
    }
    if rule.table > 255 {
        put_rtattr(&mut body, FRA_TABLE, &(rule.table as u32).to_ne_bytes());
    }
    if rule.goto >= 0 {
        put_rtattr(&mut body, FRA_GOTO, &(rule.goto as u32).to_ne_bytes());
    }
    if let Some(mark) = rule.mark {
        put_rtattr(&mut body, FRA_FWMARK, &mark.to_ne_bytes());
    }
    if let Some(mask) = rule.mask {
        put_rtattr(&mut body, FRA_FWMASK, &mask.to_ne_bytes());
    }
    if let Some(ref iif) = rule.iif_name {
        put_rtattr_str(&mut body, FRA_IIFNAME, iif);
    }
    if let Some(ref oif) = rule.oif_name {
        put_rtattr_str(&mut body, FRA_OIFNAME, oif);
    }
    if let Some(src) = rule.src {
        match src.masked() {
            IpPrefix::V4 { addr, .. } => put_rtattr(&mut body, FRA_SRC, &addr.octets()),
            IpPrefix::V6 { addr, .. } => put_rtattr(&mut body, FRA_SRC, &addr.octets()),
        }
    }
    if let Some(dst) = rule.dst {
        match dst.masked() {
            IpPrefix::V4 { addr, .. } => put_rtattr(&mut body, FRA_DST, &addr.octets()),
            IpPrefix::V6 { addr, .. } => put_rtattr(&mut body, FRA_DST, &addr.octets()),
        }
    }
    if let Some(uid) = rule.uid_range {
        let mut uid_bytes = [0u8; 8];
        uid_bytes[..4].copy_from_slice(&uid.start.to_ne_bytes());
        uid_bytes[4..8].copy_from_slice(&uid.end.to_ne_bytes());
        put_rtattr(&mut body, FRA_UID_RANGE, &uid_bytes);
    }
    if let Some((dport_start, dport_end)) = rule.dport_range {
        let mut dport_bytes = [0u8; 4];
        dport_bytes[..2].copy_from_slice(&dport_start.to_ne_bytes());
        dport_bytes[2..4].copy_from_slice(&dport_end.to_ne_bytes());
        put_rtattr(&mut body, FRA_DPORT_RANGE, &dport_bytes);
    }
    if let Some(suppress) = rule.suppress_prefixlen {
        put_rtattr(&mut body, FRA_SUPPRESS_PREFIXLEN, &suppress.to_ne_bytes());
    }

    let (msg_type, nl_flags) = if add {
        (
            RTM_NEWRULE,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        )
    } else {
        (RTM_DELRULE, NLM_F_REQUEST | NLM_F_ACK)
    };
    finalize_nlmsg(body, msg_type, nl_flags, seq)
}

/// Encodes an `RTM_GETRULE` dump request for `family` (`LINUX_AF_UNSPEC`, `LINUX_AF_INET`, `LINUX_AF_INET6`).
pub fn encode_get_rules_dump(family: u8, seq: u32) -> Vec<u8> {
    let mut body = vec![0u8; 12];
    body[0] = family;
    finalize_nlmsg(body, RTM_GETRULE, NLM_F_REQUEST | NLM_F_DUMP, seq)
}

/// Decodes `(family, priority, table)` tuples from a stream of `RTM_NEWRULE` dump messages.
pub fn decode_rule_summaries(packet: &[u8]) -> Vec<(u8, i32, i32)> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset + 16 <= packet.len() {
        let nlmsg_len = u32::from_ne_bytes([
            packet[offset],
            packet[offset + 1],
            packet[offset + 2],
            packet[offset + 3],
        ]) as usize;
        if nlmsg_len < 16 || offset + nlmsg_len > packet.len() {
            break;
        }
        let nlmsg_type = u16::from_ne_bytes([packet[offset + 4], packet[offset + 5]]);
        if nlmsg_type == RTM_NEWRULE && nlmsg_len >= 28 {
            let family = packet[offset + 16];
            let mut table = i32::from(packet[offset + 20]);
            let mut priority: i32 = 0;

            let mut attr_off = offset + 28;
            let msg_end = offset + nlmsg_len;
            while attr_off + 4 <= msg_end {
                let rta_len = u16::from_ne_bytes([packet[attr_off], packet[attr_off + 1]]) as usize;
                let rta_type =
                    u16::from_ne_bytes([packet[attr_off + 2], packet[attr_off + 3]]) & 0x3fff;
                if rta_len < 4 || attr_off + rta_len > msg_end {
                    break;
                }
                let val = &packet[attr_off + 4..attr_off + rta_len];
                if rta_type == FRA_PRIORITY && val.len() >= 4 {
                    priority = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]) as i32;
                } else if rta_type == FRA_TABLE && val.len() >= 4 {
                    table = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]) as i32;
                }
                attr_off += nlmsg_align(rta_len);
            }
            out.push((family, priority, table));
        }
        offset += nlmsg_align(nlmsg_len);
    }
    out
}
