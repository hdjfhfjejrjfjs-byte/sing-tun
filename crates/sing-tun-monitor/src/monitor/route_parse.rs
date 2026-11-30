//! Cross-platform pure-Rust parsers and default-interface selectors for BSD `PF_ROUTE` / RIB
//! (macOS / iOS) and Linux / Android `NETLINK_ROUTE` (`RTM_GETROUTE` / `RTM_GETRULE`).
//!
//! Kept free of OS-specific syscalls so unit tests on every host platform can exercise
//! Darwin RIB parsing, Linux route metric & `my_interfaces` exclusion, and Android VPN rule selection.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use sing_tun_core::{InterfaceFinder, NetInterface, Result, TunError};

/// Returns `true` if `iface` must be excluded from upstream default interface selection.
///
/// Always excludes loopback interfaces and any interface registered via `register_my_interface`.
/// When `exclude_darwin_utun` is `true` (macOS/iOS), also excludes `utun*` tunnel interfaces.
pub fn is_excluded_interface(
    iface: &NetInterface,
    my_interfaces: &[String],
    exclude_darwin_utun: bool,
) -> bool {
    if iface.is_loopback() || iface.name == "lo" || iface.name == "lo0" {
        return true;
    }
    if exclude_darwin_utun && iface.name.starts_with("utun") {
        return true;
    }
    my_interfaces.iter().any(|mine| mine == &iface.name)
}

// ============================================================================
// Darwin / BSD PF_ROUTE & sysctl NET_RT_DUMP wire format
// ============================================================================

pub const DARWIN_RTM_VERSION: u8 = 5;
pub const DARWIN_SIZEOF_RT_MSGHDR: usize = 92;

pub const DARWIN_RTM_ADD: u8 = 0x1;
pub const DARWIN_RTM_DELETE: u8 = 0x2;
pub const DARWIN_RTM_CHANGE: u8 = 0x3;
pub const DARWIN_RTM_GET: u8 = 0x4;
pub const DARWIN_RTM_LOSING: u8 = 0x5;
pub const DARWIN_RTM_REDIRECT: u8 = 0x6;
pub const DARWIN_RTM_MISS: u8 = 0x7;
pub const DARWIN_RTM_LOCK: u8 = 0x8;
pub const DARWIN_RTM_RESOLVE: u8 = 0xb;
pub const DARWIN_RTM_NEWADDR: u8 = 0xc;
pub const DARWIN_RTM_DELADDR: u8 = 0xd;
pub const DARWIN_RTM_IFINFO: u8 = 0xe;
pub const DARWIN_RTM_IFINFO2: u8 = 0x12;
pub const DARWIN_RTM_GET2: u8 = 0x14;

pub const DARWIN_RTF_UP: i32 = 0x1;
pub const DARWIN_RTF_GATEWAY: i32 = 0x2;
pub const DARWIN_RTF_HOST: i32 = 0x4;
pub const DARWIN_RTF_REJECT: i32 = 0x8;
pub const DARWIN_RTF_BLACKHOLE: i32 = 0x1000;
pub const DARWIN_RTF_IFSCOPE: i32 = 0x0100_0000;

pub const DARWIN_RTA_DST: i32 = 0x1;
pub const DARWIN_RTAX_DST: usize = 0;
pub const DARWIN_RTAX_GATEWAY: usize = 1;
pub const DARWIN_RTAX_NETMASK: usize = 2;
pub const DARWIN_RTAX_MAX: usize = 8;

pub const DARWIN_AF_UNSPEC: u8 = 0;
pub const DARWIN_AF_INET: u8 = 2;
pub const DARWIN_AF_LINK: u8 = 18;
pub const DARWIN_AF_INET6: u8 = 30;

/// Parsed Darwin RIB route message (`rt_msghdr` / `rt_msghdr2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DarwinRouteEntry {
    pub msg_type: u8,
    pub index: u32,
    pub flags: i32,
    pub errno: i32,
    pub seq: i32,
    pub pid: i32,
    pub dst: Option<IpAddr>,
    pub netmask_ones: Option<u8>,
    pub gateway: Option<IpAddr>,
}

#[inline]
fn darwin_roundup(len: usize) -> usize {
    if len > 0 {
        1 + ((len - 1) | 3)
    } else {
        4
    }
}

/// Checks whether a raw `PF_ROUTE` read buffer contains at least one route or interface/address
/// change message (`monitor_darwin.go:loopUpdate1`).
pub fn darwin_has_relevant_route_event(mut buf: &[u8]) -> bool {
    while buf.len() >= 4 {
        let msglen = u16::from_ne_bytes([buf[0], buf[1]]) as usize;
        if msglen < 4 || msglen > buf.len() {
            break;
        }
        let version = buf[2];
        let msg_type = buf[3];
        if version == DARWIN_RTM_VERSION
            && matches!(
                msg_type,
                DARWIN_RTM_ADD
                    | DARWIN_RTM_DELETE
                    | DARWIN_RTM_CHANGE
                    | DARWIN_RTM_GET
                    | DARWIN_RTM_LOSING
                    | DARWIN_RTM_REDIRECT
                    | DARWIN_RTM_NEWADDR
                    | DARWIN_RTM_DELADDR
                    | DARWIN_RTM_IFINFO
                    | DARWIN_RTM_IFINFO2
            )
        {
            return true;
        }
        buf = &buf[msglen..];
    }
    false
}

/// Builds a 108-byte Darwin `RTM_GET` host lookup packet (`rt_msghdr` + `sockaddr_in` destination).
pub fn build_darwin_rtm_get_v4(dst: Ipv4Addr, seq: i32, pid: i32) -> [u8; 108] {
    let mut pkt = [0u8; 108];
    let msglen = 108u16;
    pkt[0..2].copy_from_slice(&msglen.to_ne_bytes());
    pkt[2] = DARWIN_RTM_VERSION;
    pkt[3] = DARWIN_RTM_GET;
    let flags: i32 = DARWIN_RTF_UP | DARWIN_RTF_HOST;
    let addrs: i32 = DARWIN_RTA_DST;
    pkt[8..12].copy_from_slice(&flags.to_ne_bytes());
    pkt[12..16].copy_from_slice(&addrs.to_ne_bytes());
    pkt[16..20].copy_from_slice(&pid.to_ne_bytes());
    pkt[20..24].copy_from_slice(&seq.to_ne_bytes());

    // `sockaddr_in` at offset 92 (16 bytes)
    let sa = &mut pkt[DARWIN_SIZEOF_RT_MSGHDR..DARWIN_SIZEOF_RT_MSGHDR + 16];
    sa[0] = 16; // sin_len
    sa[1] = DARWIN_AF_INET; // sin_family
    sa[4..8].copy_from_slice(&dst.octets());
    pkt
}

/// Parses Darwin `NET_RT_DUMP` or `PF_ROUTE` socket buffers into [`DarwinRouteEntry`] records,
/// faithfully handling XNU's 4-byte sockaddr alignment and compressed radix netmasks.
pub fn parse_darwin_rib_routes(mut buf: &[u8]) -> Vec<DarwinRouteEntry> {
    let mut entries = Vec::new();

    while buf.len() >= 4 {
        let msglen = u16::from_ne_bytes([buf[0], buf[1]]) as usize;
        if msglen < 4 || msglen > buf.len() {
            break;
        }
        let msg = &buf[..msglen];
        buf = &buf[msglen..];

        if msg.len() < DARWIN_SIZEOF_RT_MSGHDR || msg[2] != DARWIN_RTM_VERSION {
            continue;
        }
        let msg_type = msg[3];
        let is_rtm = matches!(
            msg_type,
            DARWIN_RTM_ADD
                | DARWIN_RTM_DELETE
                | DARWIN_RTM_CHANGE
                | DARWIN_RTM_GET
                | DARWIN_RTM_LOSING
                | DARWIN_RTM_REDIRECT
                | DARWIN_RTM_MISS
                | DARWIN_RTM_LOCK
                | DARWIN_RTM_RESOLVE
                | DARWIN_RTM_GET2
        );
        if !is_rtm {
            continue;
        }

        let index = u16::from_ne_bytes([msg[4], msg[5]]) as u32;
        let flags = i32::from_ne_bytes([msg[8], msg[9], msg[10], msg[11]]);
        let addrs = i32::from_ne_bytes([msg[12], msg[13], msg[14], msg[15]]) as u32;
        let (pid, seq, errno) = if msg_type == DARWIN_RTM_GET2 {
            (0, 0, 0)
        } else {
            (
                i32::from_ne_bytes([msg[16], msg[17], msg[18], msg[19]]),
                i32::from_ne_bytes([msg[20], msg[21], msg[22], msg[23]]),
                i32::from_ne_bytes([msg[24], msg[25], msg[26], msg[27]]),
            )
        };

        let mut payload = &msg[DARWIN_SIZEOF_RT_MSGHDR..];
        let mut af: u8 = DARWIN_AF_UNSPEC;
        let mut dst: Option<IpAddr> = None;
        let mut netmask_ones: Option<u8> = None;
        let mut gateway: Option<IpAddr> = None;

        for slot in 0..DARWIN_RTAX_MAX {
            if (addrs & (1 << slot)) == 0 {
                continue;
            }
            if payload.len() < 4 {
                break;
            }
            let sa_len = payload[0] as usize;
            let sa_family = payload[1];
            let is_mask = slot == DARWIN_RTAX_NETMASK || slot == 3; // RTAX_GENMASK = 3
            let is_inet_family = sa_family == DARWIN_AF_INET || sa_family == DARWIN_AF_INET6;

            let advance = darwin_roundup(sa_len);
            if payload.len() < advance {
                break;
            }
            let sa_bytes = &payload[..advance];

            if is_inet_family {
                af = sa_family;
            }
            let effective_af = if is_inet_family {
                sa_family
            } else if is_mask {
                af
            } else {
                sa_family
            };

            match effective_af {
                DARWIN_AF_INET => {
                    let ip = parse_darwin_inet4(sa_bytes, sa_len);
                    match slot {
                        DARWIN_RTAX_DST => dst = Some(IpAddr::V4(ip)),
                        DARWIN_RTAX_GATEWAY => gateway = Some(IpAddr::V4(ip)),
                        DARWIN_RTAX_NETMASK => {
                            netmask_ones = Some(u32::from(ip).leading_ones() as u8);
                        }
                        _ => {}
                    }
                }
                DARWIN_AF_INET6 => {
                    let ip = parse_darwin_inet6(sa_bytes, sa_len);
                    match slot {
                        DARWIN_RTAX_DST => dst = Some(IpAddr::V6(ip)),
                        DARWIN_RTAX_GATEWAY => gateway = Some(IpAddr::V6(ip)),
                        DARWIN_RTAX_NETMASK => {
                            netmask_ones = Some(u128::from(ip).leading_ones() as u8);
                        }
                        _ => {}
                    }
                }
                DARWIN_AF_LINK => {}
                _ => {}
            }

            payload = &payload[advance..];
        }

        entries.push(DarwinRouteEntry {
            msg_type,
            index,
            flags,
            errno,
            seq,
            pid,
            dst,
            netmask_ones,
            gateway,
        });
    }

    entries
}

fn parse_darwin_inet4(sa_bytes: &[u8], sa_len: usize) -> Ipv4Addr {
    let mut octets = [0u8; 4];
    let actual_len = sa_len.min(sa_bytes.len());
    if actual_len > 4 {
        let copy_end = actual_len.min(8);
        octets[..copy_end - 4].copy_from_slice(&sa_bytes[4..copy_end]);
    }
    Ipv4Addr::from(octets)
}

fn parse_darwin_inet6(sa_bytes: &[u8], sa_len: usize) -> Ipv6Addr {
    let mut octets = [0u8; 16];
    let actual_len = sa_len.min(sa_bytes.len());
    if actual_len > 8 {
        let copy_end = actual_len.min(24);
        octets[..copy_end - 8].copy_from_slice(&sa_bytes[8..copy_end]);
        // Strip KAME embedded scope ID on link-local/interface-local IPv6 addresses.
        if (octets[0] == 0xfe && (octets[1] & 0xc0) == 0x80)
            || (octets[0] == 0xff && ((octets[1] & 0x0f) == 0x01 || (octets[1] & 0x0f) == 0x02))
        {
            octets[2] = 0;
            octets[3] = 0;
        }
    }
    Ipv6Addr::from(octets)
}

/// Selects the Darwin default interface from parsed `NET_RT_DUMP` RIB entries, matching
/// `monitor_darwin.go:checkUpdate` while excluding loopback, `utun*`, and `my_interfaces`.
pub fn select_darwin_default_interface(
    routes: &[DarwinRouteEntry],
    finder: &dyn InterfaceFinder,
    my_interfaces: &[String],
) -> Option<NetInterface> {
    // Pass 1: unscoped IPv4 0.0.0.0/0 default route, then scoped IPv4 0.0.0.0/0 if no unscoped exists.
    for allow_ifscope in [false, true] {
        for route in routes {
            if (route.flags & DARWIN_RTF_UP) == 0 || (route.flags & DARWIN_RTF_GATEWAY) == 0 {
                continue;
            }
            if (route.flags & (DARWIN_RTF_REJECT | DARWIN_RTF_BLACKHOLE)) != 0 {
                continue;
            }
            if !allow_ifscope && (route.flags & DARWIN_RTF_IFSCOPE) != 0 {
                continue;
            }
            if route.dst != Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)) {
                continue;
            }
            if route.netmask_ones != Some(0) {
                continue;
            }
            let Some(iface) = finder.by_index(route.index) else {
                continue;
            };
            if is_excluded_interface(&iface, my_interfaces, true) {
                continue;
            }
            return Some(iface);
        }
    }

    // Pass 2: IPv6 ::/0 default route fallback for IPv6-only networks.
    for allow_ifscope in [false, true] {
        for route in routes {
            if (route.flags & DARWIN_RTF_UP) == 0 || (route.flags & DARWIN_RTF_GATEWAY) == 0 {
                continue;
            }
            if (route.flags & (DARWIN_RTF_REJECT | DARWIN_RTF_BLACKHOLE)) != 0 {
                continue;
            }
            if !allow_ifscope && (route.flags & DARWIN_RTF_IFSCOPE) != 0 {
                continue;
            }
            if route.dst != Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)) {
                continue;
            }
            if route.netmask_ones != Some(0) {
                continue;
            }
            let Some(iface) = finder.by_index(route.index) else {
                continue;
            };
            if is_excluded_interface(&iface, my_interfaces, true) {
                continue;
            }
            return Some(iface);
        }
    }

    None
}

// ============================================================================
// Linux & Android NETLINK_ROUTE wire format (`RTM_GETROUTE` & `RTM_GETRULE`)
// ============================================================================

pub const NLMSG_NOOP: u16 = 1;
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;

pub const NLM_F_REQUEST: u16 = 0x0001;
pub const NLM_F_DUMP: u16 = 0x0300;

pub const LINUX_RTM_NEWROUTE: u16 = 24;
pub const LINUX_RTM_GETROUTE: u16 = 26;
pub const LINUX_RTM_NEWRULE: u16 = 32;
pub const LINUX_RTM_GETRULE: u16 = 34;

pub const LINUX_RT_TABLE_MAIN: u32 = 254;
pub const LINUX_RTN_UNICAST: u8 = 1;

pub const LINUX_RTA_DST: u16 = 1;
pub const LINUX_RTA_OIF: u16 = 4;
pub const LINUX_RTA_PRIORITY: u16 = 6;
pub const LINUX_RTA_TABLE: u16 = 15;

pub const LINUX_FRA_PRIORITY: u16 = 6;
pub const LINUX_FRA_FWMARK: u16 = 10;
pub const LINUX_FRA_TABLE: u16 = 15;
pub const LINUX_FRA_FWMASK: u16 = 16;
pub const LINUX_FRA_UID_RANGE: u16 = 20;

pub const ANDROID_RULE_MASK_VPN: u32 = 0x20000;
pub const ANDROID_RULE_MASK_DEFAULT: u32 = 0xFFFF;

/// Parsed Linux/Android Netlink `rtmsg` entry (`RTM_NEWROUTE`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetlinkRoute {
    pub family: u8,
    pub dst_len: u8,
    pub has_dst: bool,
    pub table: u32,
    pub link_index: u32,
    pub priority: u32,
    pub scope: u8,
    pub route_type: u8,
}

/// Parsed Linux/Android Netlink `fib_rule_hdr` entry (`RTM_NEWRULE`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetlinkRule {
    pub family: u8,
    pub priority: u32,
    pub table: u32,
    pub fwmark: u32,
    pub fwmask: u32,
    pub uid_range: Option<(u32, u32)>,
}

#[inline]
const fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
}

/// Builds a 28-byte Netlink dump request (`nlmsghdr` 16 bytes + `rtmsg`/`fib_rule_hdr` 12 bytes).
pub fn build_netlink_dump_request(nlmsg_type: u16, seq: u32) -> [u8; 28] {
    let mut req = [0u8; 28];
    let len = 28u32;
    let flags = NLM_F_REQUEST | NLM_F_DUMP;
    req[0..4].copy_from_slice(&len.to_ne_bytes());
    req[4..6].copy_from_slice(&nlmsg_type.to_ne_bytes());
    req[6..8].copy_from_slice(&flags.to_ne_bytes());
    req[8..12].copy_from_slice(&seq.to_ne_bytes());
    // pid = 0 (kernel assigns port ID), rtmsg = all zeros (AF_UNSPEC)
    req
}

/// Parses one or more Netlink datagrams containing `RTM_NEWROUTE` messages.
/// Returns `Ok((routes, saw_done))`.
pub fn parse_netlink_routes_chunk(mut buf: &[u8]) -> Result<(Vec<NetlinkRoute>, bool)> {
    let mut routes = Vec::new();
    let mut done = false;

    while buf.len() >= 16 {
        let msg_len = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        if msg_len < 16 || msg_len > buf.len() {
            break;
        }
        let msg_type = u16::from_ne_bytes([buf[4], buf[5]]);
        let body = &buf[16..msg_len];
        let step = nlmsg_align(msg_len).min(buf.len());
        buf = &buf[step..];

        match msg_type {
            NLMSG_NOOP => continue,
            NLMSG_DONE => {
                done = true;
                break;
            }
            NLMSG_ERROR => {
                if body.len() >= 4 {
                    let errno = i32::from_ne_bytes([body[0], body[1], body[2], body[3]]);
                    if errno != 0 {
                        return Err(std::io::Error::from_raw_os_error(-errno).into());
                    }
                }
                done = true;
                break;
            }
            LINUX_RTM_NEWROUTE => {
                if body.len() < 12 {
                    continue;
                }
                let family = body[0];
                let dst_len = body[1];
                let mut table = body[4] as u32;
                let scope = body[6];
                let route_type = body[7];

                let mut has_dst = dst_len != 0;
                let mut link_index = 0u32;
                let mut priority = 0u32;

                let mut attrs = &body[12..];
                while attrs.len() >= 4 {
                    let rta_len = u16::from_ne_bytes([attrs[0], attrs[1]]) as usize;
                    let rta_type = u16::from_ne_bytes([attrs[2], attrs[3]]) & 0x3fff;
                    if rta_len < 4 || rta_len > attrs.len() {
                        break;
                    }
                    let val = &attrs[4..rta_len];
                    match rta_type {
                        LINUX_RTA_DST => {
                            if dst_len > 0 || val.iter().any(|&b| b != 0) {
                                has_dst = true;
                            }
                        }
                        LINUX_RTA_OIF if val.len() >= 4 => {
                            link_index = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                        }
                        LINUX_RTA_PRIORITY if val.len() >= 4 => {
                            priority = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                        }
                        LINUX_RTA_TABLE if val.len() >= 4 => {
                            table = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                        }
                        _ => {}
                    }
                    let next = nlmsg_align(rta_len).min(attrs.len());
                    attrs = &attrs[next..];
                }

                routes.push(NetlinkRoute {
                    family,
                    dst_len,
                    has_dst,
                    table,
                    link_index,
                    priority,
                    scope,
                    route_type,
                });
            }
            _ => {}
        }
    }

    Ok((routes, done))
}

/// Parses a complete Netlink route dump buffer.
pub fn parse_netlink_routes(buf: &[u8]) -> Result<Vec<NetlinkRoute>> {
    let (routes, _) = parse_netlink_routes_chunk(buf)?;
    Ok(routes)
}

/// Parses one or more Netlink datagrams containing `RTM_NEWRULE` messages.
/// Returns `Ok((rules, saw_done))`.
pub fn parse_netlink_rules_chunk(mut buf: &[u8]) -> Result<(Vec<NetlinkRule>, bool)> {
    let mut rules = Vec::new();
    let mut done = false;

    while buf.len() >= 16 {
        let msg_len = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        if msg_len < 16 || msg_len > buf.len() {
            break;
        }
        let msg_type = u16::from_ne_bytes([buf[4], buf[5]]);
        let body = &buf[16..msg_len];
        let step = nlmsg_align(msg_len).min(buf.len());
        buf = &buf[step..];

        match msg_type {
            NLMSG_NOOP => continue,
            NLMSG_DONE => {
                done = true;
                break;
            }
            NLMSG_ERROR => {
                if body.len() >= 4 {
                    let errno = i32::from_ne_bytes([body[0], body[1], body[2], body[3]]);
                    if errno != 0 {
                        return Err(std::io::Error::from_raw_os_error(-errno).into());
                    }
                }
                done = true;
                break;
            }
            LINUX_RTM_NEWRULE => {
                if body.len() < 12 {
                    continue;
                }
                let family = body[0];
                let mut table = body[4] as u32;
                let mut priority = 0u32;
                let mut fwmark = 0u32;
                let mut fwmask = 0u32;
                let mut uid_range: Option<(u32, u32)> = None;

                let mut attrs = &body[12..];
                while attrs.len() >= 4 {
                    let rta_len = u16::from_ne_bytes([attrs[0], attrs[1]]) as usize;
                    let rta_type = u16::from_ne_bytes([attrs[2], attrs[3]]) & 0x3fff;
                    if rta_len < 4 || rta_len > attrs.len() {
                        break;
                    }
                    let val = &attrs[4..rta_len];
                    match rta_type {
                        LINUX_FRA_PRIORITY if val.len() >= 4 => {
                            priority = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                        }
                        LINUX_FRA_FWMARK if val.len() >= 4 => {
                            fwmark = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                        }
                        LINUX_FRA_FWMASK if val.len() >= 4 => {
                            fwmask = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                        }
                        LINUX_FRA_TABLE if val.len() >= 4 => {
                            table = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                        }
                        LINUX_FRA_UID_RANGE if val.len() >= 8 => {
                            let start = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                            let end = u32::from_ne_bytes([val[4], val[5], val[6], val[7]]);
                            uid_range = Some((start, end));
                        }
                        _ => {}
                    }
                    let next = nlmsg_align(rta_len).min(attrs.len());
                    attrs = &attrs[next..];
                }

                rules.push(NetlinkRule {
                    family,
                    priority,
                    table,
                    fwmark,
                    fwmask,
                    uid_range,
                });
            }
            _ => {}
        }
    }

    Ok((rules, done))
}

/// Parses a complete Netlink rule dump buffer.
pub fn parse_netlink_rules(buf: &[u8]) -> Result<Vec<NetlinkRule>> {
    let (rules, _) = parse_netlink_rules_chunk(buf)?;
    Ok(rules)
}

/// Selects the Linux default interface from `RT_TABLE_MAIN` (`monitor_linux_default.go`),
/// ordering default routes (`dst_len == 0 && !has_dst`) by metric (`priority`, preserving dump
/// order on ties) and excluding loopback interfaces and `my_interfaces`.
pub fn select_linux_default_interface(
    routes: &[NetlinkRoute],
    finder: &dyn InterfaceFinder,
    my_interfaces: &[String],
) -> Result<NetInterface> {
    let mut candidates: Vec<(usize, &NetlinkRoute)> = routes
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            r.table == LINUX_RT_TABLE_MAIN
                && r.dst_len == 0
                && !r.has_dst
                && r.link_index != 0
                && (r.route_type == 0 || r.route_type == LINUX_RTN_UNICAST)
        })
        .collect();

    candidates.sort_by_key(|(order, r)| (r.priority, *order));

    for (_, route) in candidates {
        let Some(iface) = finder.by_index(route.link_index) else {
            continue;
        };
        if is_excluded_interface(&iface, my_interfaces, false) {
            continue;
        }
        return Ok(iface);
    }

    Err(TunError::NoRoute)
}

/// Selects the Android default interface and VPN state from Netlink policy rules and routes
/// (`monitor_android.go:checkUpdate` 1:1).
///
/// Returns `Ok((default_interface, android_vpn_enabled))`.
pub fn select_android_default_interface<F>(
    rules: &[NetlinkRule],
    mut routes_for_table: F,
    finder: &dyn InterfaceFinder,
    my_interfaces: &[String],
    override_android_vpn: bool,
) -> Result<(NetInterface, bool)>
where
    F: FnMut(u32) -> Result<Vec<NetlinkRoute>>,
{
    let mut default_table_index: u32 = 0;
    let mut vpn_enabled = false;

    for rule in rules {
        if rule.fwmask == ANDROID_RULE_MASK_VPN {
            if rule.uid_range.is_none() {
                continue;
            }
            vpn_enabled = true;
            if override_android_vpn {
                default_table_index = rule.table;
                break;
            }
        }
        if rule.fwmask == ANDROID_RULE_MASK_DEFAULT {
            default_table_index = rule.table;
            break;
        }
    }

    if default_table_index == 0 {
        return Err(TunError::NoRoute);
    }

    let routes = routes_for_table(default_table_index)?;
    for route in &routes {
        if route.table != default_table_index || route.link_index == 0 {
            continue;
        }
        let Some(iface) = finder.by_index(route.link_index) else {
            continue;
        };
        if is_excluded_interface(&iface, my_interfaces, false) {
            continue;
        }
        return Ok((iface, vpn_enabled));
    }

    Err(TunError::NoRoute)
}
