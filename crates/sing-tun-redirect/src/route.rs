//! Policy routing & loopback redirect route reconciliation (`redirect_route_linux.go` 1:1 port),
//! plus pure-Rust RTNETLINK (`NETLINK_ROUTE`) wire codec and Linux kernel executor.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rand::Rng;
use sing_tun_core::{IpPrefix, NetInterface, Result, TunError, UidRange};

use crate::ipset::is_ipv4_in_ipv6;
use crate::nftables::netlink::{iter_nlas, nl_align, push_nla, push_nla_str};

pub const REDIRECT_ROUTE_RULE_PRIORITY: u32 = 1;

pub const AF_INET_U8: u8 = 2;
pub const AF_INET6_U8: u8 = 10;

pub const RTN_UNICAST: u8 = 1;
pub const RTN_LOCAL_U8: u8 = 2;

pub const RT_SCOPE_UNIVERSE: u8 = 0;
pub const RT_SCOPE_HOST: u8 = 254;

pub const RTPROT_BOOT: u8 = 3;
pub const RTPROT_STATIC: u8 = 4;

pub const FR_ACT_TO_TBL: u8 = 1;
pub const FR_ACT_GOTO: u8 = 2;
pub const FR_ACT_NOP: u8 = 6;
pub const FR_ACT_UNREACHABLE: u8 = 7;

pub const FIB_RULE_INVERT: u32 = 0x0000_0002;

// RTNETLINK message types & attribute IDs
pub const RTM_NEWROUTE: u16 = 24;
pub const RTM_DELROUTE: u16 = 25;
pub const RTM_GETROUTE: u16 = 26;
pub const RTM_NEWRULE: u16 = 32;
pub const RTM_DELRULE: u16 = 33;
pub const RTM_GETRULE: u16 = 34;

const RTA_DST: u16 = 1;
const RTA_SRC: u16 = 2;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_PREFSRC: u16 = 7;
const RTA_MULTIPATH: u16 = 9;
const RTA_TABLE: u16 = 15;

pub const RT_TABLE_MAIN: u32 = 254;

const FRA_DST: u16 = 1;
const FRA_SRC: u16 = 2;
const FRA_IIFNAME: u16 = 3;
const FRA_GOTO: u16 = 4;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_TABLE: u16 = 15;
const FRA_FWMASK: u16 = 16;
const FRA_OIFNAME: u16 = 17;
const FRA_UID_RANGE: u16 = 20;
const FRA_DPORT_RANGE: u16 = 24;

/// Pure-Rust representation of a Linux routing table entry (`netlink.Route`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RtRoute {
    pub family: u8,
    pub dst: Option<IpPrefix>,
    pub src: Option<IpPrefix>,
    pub pref_src: Option<IpAddr>,
    pub gateway: Option<IpAddr>,
    pub link_index: u32,
    pub table: u32,
    pub route_type: u8,
    pub scope: u8,
    pub protocol: u8,
    pub priority: u32,
}

impl Default for RtRoute {
    fn default() -> Self {
        Self {
            family: AF_INET_U8,
            dst: None,
            src: None,
            pref_src: None,
            gateway: None,
            link_index: 0,
            table: 254,
            route_type: RTN_UNICAST,
            scope: RT_SCOPE_UNIVERSE,
            protocol: RTPROT_BOOT,
            priority: 0,
        }
    }
}

/// Pure-Rust representation of a Linux FIB policy rule (`netlink.Rule`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RtRule {
    pub family: u8,
    pub priority: u32,
    pub table: u32,
    pub action: u8,
    pub mark: Option<u32>,
    pub mask: Option<u32>,
    pub iif_name: String,
    pub oif_name: String,
    pub goto_priority: Option<u32>,
    pub uid_range: Option<UidRange>,
    pub dport_range: Option<(u16, u16)>,
    pub invert: bool,
    pub dst: Option<IpPrefix>,
    pub src: Option<IpPrefix>,
}

impl RtRule {
    pub fn new(family: u8) -> Self {
        Self {
            family,
            priority: 0,
            table: 0,
            action: FR_ACT_TO_TBL,
            mark: None,
            mask: None,
            iif_name: String::new(),
            oif_name: String::new(),
            goto_priority: None,
            uid_range: None,
            dport_range: None,
            invert: false,
            dst: None,
            src: None,
        }
    }

    pub fn effective_mark(&self) -> u32 {
        self.mark.unwrap_or(0)
    }

    pub fn effective_mask(&self) -> u32 {
        self.mask.unwrap_or(0)
    }
}

/// Pluggable routing & FIB rule backend (implemented by `LinuxNetlinkRouteBackend` and `MockRouteBackend`).
pub trait RouteBackend: Send {
    fn link_index_by_name(&self, name: &str) -> Result<u32>;
    fn route_list_filtered(&self, family: Option<u8>, table: u32) -> Result<Vec<RtRoute>>;
    fn route_add(&mut self, route: &RtRoute) -> Result<()>;
    fn route_append(&mut self, route: &RtRoute) -> Result<()>;
    fn route_replace(&mut self, route: &RtRoute) -> Result<()>;
    fn route_del(&mut self, route: &RtRoute) -> Result<()>;
    fn rule_list(&self, family: Option<u8>) -> Result<Vec<RtRule>>;
    fn rule_add(&mut self, rule: &RtRule) -> Result<()>;
    fn rule_del(&mut self, rule: &RtRule) -> Result<()>;
}

/// In-memory [`RouteBackend`] for deterministic cross-platform unit tests.
#[derive(Clone, Debug, Default)]
pub struct MockRouteBackend {
    pub links: Vec<(String, u32)>,
    pub routes: Vec<RtRoute>,
    pub rules: Vec<RtRule>,
}

impl MockRouteBackend {
    pub fn new() -> Self {
        Self {
            links: vec![("lo".to_string(), 1), ("tun0".to_string(), 10)],
            routes: Vec::new(),
            rules: Vec::new(),
        }
    }
}

impl RouteBackend for MockRouteBackend {
    fn link_index_by_name(&self, name: &str) -> Result<u32> {
        self.links
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, idx)| *idx)
            .ok_or_else(|| TunError::other(format!("link not found: {name}")))
    }

    fn route_list_filtered(&self, family: Option<u8>, table: u32) -> Result<Vec<RtRoute>> {
        Ok(self
            .routes
            .iter()
            .filter(|r| r.table == table && family.is_none_or(|f| r.family == f))
            .cloned()
            .collect())
    }

    fn route_add(&mut self, route: &RtRoute) -> Result<()> {
        self.routes.push(route.clone());
        Ok(())
    }

    fn route_append(&mut self, route: &RtRoute) -> Result<()> {
        self.routes.push(route.clone());
        Ok(())
    }

    fn route_replace(&mut self, route: &RtRoute) -> Result<()> {
        self.routes.retain(|r| {
            !(r.family == route.family
                && r.table == route.table
                && r.dst == route.dst
                && r.priority == route.priority)
        });
        self.routes.push(route.clone());
        Ok(())
    }

    fn route_del(&mut self, route: &RtRoute) -> Result<()> {
        self.routes.retain(|r| {
            !(r.family == route.family
                && r.table == route.table
                && r.dst == route.dst
                && (route.link_index == 0 || r.link_index == route.link_index))
        });
        Ok(())
    }

    fn rule_list(&self, family: Option<u8>) -> Result<Vec<RtRule>> {
        Ok(self
            .rules
            .iter()
            .filter(|r| family.is_none_or(|f| r.family == f))
            .cloned()
            .collect())
    }

    fn rule_add(&mut self, rule: &RtRule) -> Result<()> {
        self.rules.push(rule.clone());
        Ok(())
    }

    fn rule_del(&mut self, rule: &RtRule) -> Result<()> {
        if let Some(pos) = self.rules.iter().position(|r| {
            r.family == rule.family
                && r.priority == rule.priority
                && (rule.table == 0 || r.table == rule.table)
                && (rule.mark.is_none() || r.mark == rule.mark)
                && (rule.iif_name.is_empty() || r.iif_name == rule.iif_name)
        }) {
            self.rules.remove(pos);
        }
        Ok(())
    }
}

/// Main routing table destination and egress link indices (`hMainRoute`, `d760980`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MainRoute {
    pub destination: IpPrefix,
    pub links: Vec<u32>,
}

/// Selects main-table route destinations carried exclusively over point-to-point tunnel
/// interfaces other than our own `tun_name` (`hTunnelRoutes`, `d760980` / `hiddify-app#2489`).
pub fn select_tunnel_routes(
    routes: &[MainRoute],
    interfaces: &[NetInterface],
    tun_name: &str,
) -> Vec<IpPrefix> {
    let tunnels: HashSet<u32> = interfaces
        .iter()
        .filter(|it| (it.flags & NetInterface::FLAG_POINT_TO_POINT) != 0 && it.name != tun_name)
        .map(|it| it.index)
        .collect();
    if tunnels.is_empty() {
        return Vec::new();
    }

    let mut prefixes = Vec::new();
    for route in routes {
        if route.destination.bits() == 0 || route.links.is_empty() {
            continue;
        }
        if route.links.iter().all(|link| tunnels.contains(link)) {
            prefixes.push(route.destination.masked());
        }
    }
    prefixes.sort_by(|a, b| a.addr().cmp(&b.addr()).then_with(|| a.bits().cmp(&b.bits())));
    prefixes.dedup();
    prefixes
}

/// Decodes a Linux `RTM_NEWROUTE` payload (including `RTA_MULTIPATH` hops) into `(table, MainRoute)`
/// when `rtm_type == RTN_UNICAST` and a non-empty destination is present (`hMainRoutes`, `d760980`).
pub fn decode_main_route_nlmsg(payload: &[u8]) -> Option<(u32, MainRoute)> {
    if payload.len() < 12 {
        return None;
    }
    let family = payload[0];
    let dst_len = payload[1];
    let mut table = u32::from(payload[4]);
    let route_type = payload[7];
    if route_type != RTN_UNICAST || dst_len == 0 {
        return None;
    }

    let mut dst_ip = None;
    let mut links = Vec::new();
    for (t, v) in iter_nlas(&payload[12..]) {
        match t {
            RTA_DST => dst_ip = parse_ip_bytes(family, v),
            RTA_OIF if v.len() >= 4 => {
                let idx = u32::from_ne_bytes([v[0], v[1], v[2], v[3]]);
                if idx > 0 {
                    links.push(idx);
                }
            }
            RTA_MULTIPATH => {
                let mut mp = v;
                while mp.len() >= 8 {
                    let rtnh_len = u16::from_ne_bytes([mp[0], mp[1]]) as usize;
                    if rtnh_len < 8 || rtnh_len > mp.len() {
                        break;
                    }
                    let ifindex = i32::from_ne_bytes([mp[4], mp[5], mp[6], mp[7]]);
                    if ifindex > 0 {
                        links.push(ifindex as u32);
                    }
                    let step = nl_align(rtnh_len);
                    if step >= mp.len() {
                        break;
                    }
                    mp = &mp[step..];
                }
            }
            RTA_TABLE if v.len() >= 4 => {
                table = u32::from_ne_bytes([v[0], v[1], v[2], v[3]]);
            }
            _ => {}
        }
    }

    let ip = dst_ip?;
    let unmapped = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        other => other,
    };
    let dst = IpPrefix::new(unmapped, dst_len).ok()?;
    Some((
        table,
        MainRoute {
            destination: dst,
            links,
        },
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RedirectRouteKey {
    pub link_index: u32,
    pub family: u8,
}

/// Filters eligible non-loopback, non-TUN `UP` interfaces (`currentRedirectInterfaces`).
pub fn current_redirect_interfaces(
    interfaces: &[NetInterface],
    tun_name: &str,
) -> Vec<NetInterface> {
    interfaces
        .iter()
        .filter(|it| it.name != "lo" && it.name != tun_name && it.is_up())
        .cloned()
        .collect()
}

/// Reports `(has_ipv4, has_ipv6)` for an interface (`redirectRouteAddressFamilies`).
pub fn redirect_route_address_families(iface: &NetInterface) -> (bool, bool) {
    let mut has_v4 = false;
    let mut has_v6 = false;
    for prefix in &iface.addresses {
        match prefix {
            IpPrefix::V4 { .. } => has_v4 = true,
            IpPrefix::V6 { addr, .. } => {
                if !is_ipv4_in_ipv6(*addr) {
                    has_v6 = true;
                }
            }
        }
    }
    (has_v4, has_v6)
}

pub fn default_destination(family: u8) -> IpPrefix {
    if family == AF_INET6_U8 {
        IpPrefix::v6(Ipv6Addr::UNSPECIFIED, 0)
    } else {
        IpPrefix::v4(Ipv4Addr::UNSPECIFIED, 0)
    }
}

pub fn new_redirect_route(table_index: u32, key: RedirectRouteKey) -> RtRoute {
    let dst = if key.family == AF_INET_U8 {
        IpPrefix::v4(Ipv4Addr::LOCALHOST, 32)
    } else {
        IpPrefix::v6(Ipv6Addr::LOCALHOST, 128)
    };
    RtRoute {
        family: key.family,
        dst: Some(dst),
        src: None,
        pref_src: None,
        gateway: None,
        link_index: key.link_index,
        table: table_index,
        route_type: RTN_LOCAL_U8,
        scope: RT_SCOPE_HOST,
        protocol: RTPROT_BOOT,
        priority: 0,
    }
}

pub fn redirect_route_key_from_route(route: &RtRoute) -> Option<RedirectRouteKey> {
    match route.dst {
        Some(IpPrefix::V4 { addr, bits: 32 }) if addr == Ipv4Addr::LOCALHOST => {
            Some(RedirectRouteKey {
                link_index: route.link_index,
                family: AF_INET_U8,
            })
        }
        Some(IpPrefix::V6 { addr, bits: 128 }) if addr == Ipv6Addr::LOCALHOST => {
            Some(RedirectRouteKey {
                link_index: route.link_index,
                family: AF_INET6_U8,
            })
        }
        _ => None,
    }
}

/// Computes `(routes_to_add, routes_to_delete)` to reconcile loopback `RTN_LOCAL` redirect routes
/// (`calculateRedirectRouteChanges` in `redirect_route_linux.go`).
pub fn calculate_redirect_route_changes(
    table_index: u32,
    redirect_interfaces: &[NetInterface],
    current_routes: &[RtRoute],
    enable_ipv4: bool,
    enable_ipv6: bool,
) -> (Vec<RtRoute>, Vec<RtRoute>) {
    let mut desired: HashSet<RedirectRouteKey> =
        HashSet::with_capacity(redirect_interfaces.len() * 2);
    // Keep deterministic insertion order alongside HashSet lookup
    let mut desired_order: Vec<RedirectRouteKey> =
        Vec::with_capacity(redirect_interfaces.len() * 2);

    for iface in redirect_interfaces {
        let (has_v4, has_v6) = redirect_route_address_families(iface);
        if enable_ipv4 && has_v4 {
            let k = RedirectRouteKey {
                link_index: iface.index,
                family: AF_INET_U8,
            };
            if desired.insert(k) {
                desired_order.push(k);
            }
        }
        if enable_ipv6 && has_v6 {
            let k = RedirectRouteKey {
                link_index: iface.index,
                family: AF_INET6_U8,
            };
            if desired.insert(k) {
                desired_order.push(k);
            }
        }
    }

    let mut routes_to_delete = Vec::new();
    for route in current_routes {
        let Some(key) = redirect_route_key_from_route(route) else {
            continue;
        };
        if desired.remove(&key) {
            continue;
        }
        routes_to_delete.push(route.clone());
    }

    let routes_to_add = desired_order
        .into_iter()
        .filter(|k| desired.contains(k))
        .map(|k| new_redirect_route(table_index, k))
        .collect();

    (routes_to_add, routes_to_delete)
}

/// Picks an unoccupied routing table index `> 255` not in `excluded_indexes` (`chooseRouteTableIndex`).
pub fn choose_route_table_index_with(
    excluded_indexes: &[u32],
    is_occupied: impl Fn(u32) -> bool,
) -> u32 {
    let mut rng = rand::thread_rng();
    loop {
        let candidate = rng.gen::<u32>() & 0x7fff_ffff;
        if candidate <= 255 || excluded_indexes.contains(&candidate) {
            continue;
        }
        if !is_occupied(candidate) {
            return candidate;
        }
    }
}

pub fn choose_route_table_index<B: RouteBackend>(backend: &B, excluded: &[u32]) -> u32 {
    choose_route_table_index_with(excluded, |tbl| route_table_occupied(backend, tbl))
}

pub fn route_table_occupied<B: RouteBackend>(backend: &B, table_index: u32) -> bool {
    for fam in [AF_INET_U8, AF_INET6_U8] {
        if let Ok(routes) = backend.route_list_filtered(Some(fam), table_index) {
            if !routes.is_empty() {
                return true;
            }
        }
    }
    false
}

pub fn flush_route_table_family<B: RouteBackend>(backend: &mut B, table_index: u32, family: u8) {
    if let Ok(routes) = backend.route_list_filtered(Some(family), table_index) {
        for mut route in routes {
            if route.dst.is_none() {
                route.dst = Some(default_destination(family));
            }
            let _ = backend.route_del(&route);
        }
    }
}

pub fn flush_route_table<B: RouteBackend>(backend: &mut B, table_index: u32) {
    for fam in [AF_INET_U8, AF_INET6_U8] {
        flush_route_table_family(backend, table_index, fam);
    }
}

pub fn tproxy_route_rule(tproxy_mark: u32, mark_mask: u32, table_index: u32) -> RtRule {
    let mut rule = RtRule::new(AF_INET6_U8);
    rule.priority = REDIRECT_ROUTE_RULE_PRIORITY;
    rule.mark = Some(tproxy_mark);
    rule.mask = Some(mark_mask);
    rule.table = table_index;
    rule
}

/// Cleans up stale FIB policy rules at `priority` with `mark` (`cleanupStaleRouteRules`).
pub fn cleanup_stale_route_rules<B: RouteBackend>(backend: &mut B, priority: u32, mark: u32) {
    for fam in [AF_INET_U8, AF_INET6_U8] {
        let Ok(rules) = backend.rule_list(Some(fam)) else {
            continue;
        };
        for stale in rules {
            if stale.priority != priority || stale.effective_mark() != mark || stale.table <= 255 {
                continue;
            }
            flush_route_table(backend, stale.table);
            let _ = backend.rule_del(&stale);
        }
    }
}

// ============================================================================
// Pure-Rust RTNETLINK Wire Encoder / Decoder
// ============================================================================

fn push_rt_nlmsg(
    out: &mut Vec<u8>,
    msg_type: u16,
    flags: u16,
    seq: u32,
    hdr: &[u8; 12],
    attrs: &[u8],
) {
    let total_len = 16 + 12 + nl_align(attrs.len());
    out.extend_from_slice(&(total_len as u32).to_ne_bytes());
    out.extend_from_slice(&msg_type.to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    out.extend_from_slice(hdr);
    out.extend_from_slice(attrs);
    let pad = nl_align(attrs.len()) - attrs.len();
    for _ in 0..pad {
        out.push(0);
    }
}

pub fn encode_route_nlmsg(msg_type: u16, flags: u16, seq: u32, route: &RtRoute) -> Vec<u8> {
    let dst_len = route.dst.as_ref().map_or(0, IpPrefix::bits);
    let src_len = route.src.as_ref().map_or(0, IpPrefix::bits);
    let rtm_table = if route.table <= 255 {
        route.table as u8
    } else {
        0
    };
    let hdr = [
        route.family,
        dst_len,
        src_len,
        0, // tos
        rtm_table,
        route.protocol,
        route.scope,
        route.route_type,
        0,
        0,
        0,
        0, // rtm_flags
    ];
    let mut attrs = Vec::with_capacity(64);
    if route.table > 0 {
        push_nla(&mut attrs, RTA_TABLE, &route.table.to_ne_bytes());
    }
    if let Some(dst) = route.dst {
        if dst.bits() > 0 {
            match dst.masked().addr() {
                IpAddr::V4(v4) => push_nla(&mut attrs, RTA_DST, &v4.octets()),
                IpAddr::V6(v6) => push_nla(&mut attrs, RTA_DST, &v6.octets()),
            }
        }
    }
    if let Some(src) = route.src {
        if src.bits() > 0 {
            match src.masked().addr() {
                IpAddr::V4(v4) => push_nla(&mut attrs, RTA_SRC, &v4.octets()),
                IpAddr::V6(v6) => push_nla(&mut attrs, RTA_SRC, &v6.octets()),
            }
        }
    }
    if let Some(psrc) = route.pref_src {
        match psrc {
            IpAddr::V4(v4) => push_nla(&mut attrs, RTA_PREFSRC, &v4.octets()),
            IpAddr::V6(v6) => push_nla(&mut attrs, RTA_PREFSRC, &v6.octets()),
        }
    }
    if let Some(gw) = route.gateway {
        match gw {
            IpAddr::V4(v4) if !v4.is_unspecified() => {
                push_nla(&mut attrs, RTA_GATEWAY, &v4.octets())
            }
            IpAddr::V6(v6) if !v6.is_unspecified() => {
                push_nla(&mut attrs, RTA_GATEWAY, &v6.octets())
            }
            _ => {}
        }
    }
    if route.link_index != 0 {
        push_nla(&mut attrs, RTA_OIF, &route.link_index.to_ne_bytes());
    }
    if route.priority != 0 {
        push_nla(&mut attrs, RTA_PRIORITY, &route.priority.to_ne_bytes());
    }
    let mut out = Vec::with_capacity(96);
    push_rt_nlmsg(&mut out, msg_type, flags, seq, &hdr, &attrs);
    out
}

pub fn decode_route_nlmsg(payload: &[u8]) -> Option<RtRoute> {
    if payload.len() < 12 {
        return None;
    }
    let family = payload[0];
    let dst_len = payload[1];
    let src_len = payload[2];
    let mut table = u32::from(payload[4]);
    let protocol = payload[5];
    let scope = payload[6];
    let route_type = payload[7];

    let mut dst_ip = None;
    let mut src_ip = None;
    let mut pref_src = None;
    let mut gateway = None;
    let mut link_index = 0u32;
    let mut priority = 0u32;

    for (t, v) in iter_nlas(&payload[12..]) {
        match t {
            RTA_DST => dst_ip = parse_ip_bytes(family, v),
            RTA_SRC => src_ip = parse_ip_bytes(family, v),
            RTA_PREFSRC => pref_src = parse_ip_bytes(family, v),
            RTA_GATEWAY => gateway = parse_ip_bytes(family, v),
            RTA_OIF if v.len() >= 4 => {
                link_index = u32::from_ne_bytes([v[0], v[1], v[2], v[3]]);
            }
            RTA_PRIORITY if v.len() >= 4 => {
                priority = u32::from_ne_bytes([v[0], v[1], v[2], v[3]]);
            }
            RTA_TABLE if v.len() >= 4 => {
                table = u32::from_ne_bytes([v[0], v[1], v[2], v[3]]);
            }
            _ => {}
        }
    }

    let dst = if dst_len == 0 {
        dst_ip.and_then(|ip| IpPrefix::new(ip, 0).ok())
    } else {
        let ip = dst_ip.unwrap_or_else(|| default_destination(family).addr());
        IpPrefix::new(ip, dst_len).ok()
    };
    let src = if src_len == 0 {
        None
    } else {
        let ip = src_ip.unwrap_or_else(|| default_destination(family).addr());
        IpPrefix::new(ip, src_len).ok()
    };

    Some(RtRoute {
        family,
        dst,
        src,
        pref_src,
        gateway,
        link_index,
        table,
        route_type,
        scope,
        protocol,
        priority,
    })
}

pub fn encode_rule_nlmsg(msg_type: u16, flags: u16, seq: u32, rule: &RtRule) -> Vec<u8> {
    let dst_len = rule.dst.as_ref().map_or(0, IpPrefix::bits);
    let src_len = rule.src.as_ref().map_or(0, IpPrefix::bits);
    let rtm_table = if rule.table <= 255 {
        rule.table as u8
    } else {
        0
    };
    let action = if rule.goto_priority.is_some() {
        FR_ACT_GOTO
    } else if rule.table != 0 && rule.action == FR_ACT_NOP {
        FR_ACT_TO_TBL
    } else {
        rule.action
    };
    let rule_flags = if rule.invert { FIB_RULE_INVERT } else { 0u32 };
    let mut hdr = [0u8; 12];
    hdr[0] = rule.family;
    hdr[1] = dst_len;
    hdr[2] = src_len;
    hdr[4] = rtm_table;
    hdr[7] = action;
    hdr[8..12].copy_from_slice(&rule_flags.to_ne_bytes());

    let mut attrs = Vec::with_capacity(64);
    push_nla(&mut attrs, FRA_PRIORITY, &rule.priority.to_ne_bytes());
    if rule.table != 0 {
        push_nla(&mut attrs, FRA_TABLE, &rule.table.to_ne_bytes());
    }
    if let Some(mark) = rule.mark {
        push_nla(&mut attrs, FRA_FWMARK, &mark.to_ne_bytes());
    }
    if let Some(mask) = rule.mask {
        push_nla(&mut attrs, FRA_FWMASK, &mask.to_ne_bytes());
    }
    if !rule.iif_name.is_empty() {
        push_nla_str(&mut attrs, FRA_IIFNAME, &rule.iif_name);
    }
    if !rule.oif_name.is_empty() {
        push_nla_str(&mut attrs, FRA_OIFNAME, &rule.oif_name);
    }
    if let Some(goto_prio) = rule.goto_priority {
        push_nla(&mut attrs, FRA_GOTO, &goto_prio.to_ne_bytes());
    }
    if let Some(uid) = rule.uid_range {
        let mut b = [0u8; 8];
        b[..4].copy_from_slice(&uid.start.to_ne_bytes());
        b[4..8].copy_from_slice(&uid.end.to_ne_bytes());
        push_nla(&mut attrs, FRA_UID_RANGE, &b);
    }
    if let Some((start, end)) = rule.dport_range {
        let mut b = [0u8; 4];
        b[..2].copy_from_slice(&start.to_ne_bytes());
        b[2..4].copy_from_slice(&end.to_ne_bytes());
        push_nla(&mut attrs, FRA_DPORT_RANGE, &b);
    }
    if let Some(dst) = rule.dst {
        if dst.bits() > 0 {
            match dst.masked().addr() {
                IpAddr::V4(v4) => push_nla(&mut attrs, FRA_DST, &v4.octets()),
                IpAddr::V6(v6) => push_nla(&mut attrs, FRA_DST, &v6.octets()),
            }
        }
    }
    if let Some(src) = rule.src {
        if src.bits() > 0 {
            match src.masked().addr() {
                IpAddr::V4(v4) => push_nla(&mut attrs, FRA_SRC, &v4.octets()),
                IpAddr::V6(v6) => push_nla(&mut attrs, FRA_SRC, &v6.octets()),
            }
        }
    }

    let mut out = Vec::with_capacity(96);
    push_rt_nlmsg(&mut out, msg_type, flags, seq, &hdr, &attrs);
    out
}

pub fn decode_rule_nlmsg(payload: &[u8]) -> Option<RtRule> {
    if payload.len() < 12 {
        return None;
    }
    let family = payload[0];
    let dst_len = payload[1];
    let src_len = payload[2];
    let mut table = u32::from(payload[4]);
    let action = payload[7];
    let rule_flags = u32::from_ne_bytes([payload[8], payload[9], payload[10], payload[11]]);

    let mut rule = RtRule::new(family);
    rule.action = action;
    rule.invert = (rule_flags & FIB_RULE_INVERT) != 0;
    let mut dst_ip = None;
    let mut src_ip = None;

    for (t, v) in iter_nlas(&payload[12..]) {
        match t {
            FRA_PRIORITY if v.len() >= 4 => {
                rule.priority = u32::from_ne_bytes([v[0], v[1], v[2], v[3]]);
            }
            FRA_TABLE if v.len() >= 4 => {
                table = u32::from_ne_bytes([v[0], v[1], v[2], v[3]]);
            }
            FRA_FWMARK if v.len() >= 4 => {
                rule.mark = Some(u32::from_ne_bytes([v[0], v[1], v[2], v[3]]));
            }
            FRA_FWMASK if v.len() >= 4 => {
                rule.mask = Some(u32::from_ne_bytes([v[0], v[1], v[2], v[3]]));
            }
            FRA_IIFNAME => rule.iif_name = parse_nul_str(v),
            FRA_OIFNAME => rule.oif_name = parse_nul_str(v),
            FRA_GOTO if v.len() >= 4 => {
                rule.goto_priority = Some(u32::from_ne_bytes([v[0], v[1], v[2], v[3]]));
            }
            FRA_UID_RANGE if v.len() >= 8 => {
                let start = u32::from_ne_bytes([v[0], v[1], v[2], v[3]]);
                let end = u32::from_ne_bytes([v[4], v[5], v[6], v[7]]);
                rule.uid_range = Some(UidRange::new(start, end));
            }
            FRA_DPORT_RANGE if v.len() >= 4 => {
                let s = u16::from_ne_bytes([v[0], v[1]]);
                let e = u16::from_ne_bytes([v[2], v[3]]);
                rule.dport_range = Some((s, e));
            }
            FRA_DST => dst_ip = parse_ip_bytes(family, v),
            FRA_SRC => src_ip = parse_ip_bytes(family, v),
            _ => {}
        }
    }

    rule.table = table;
    if dst_len > 0 {
        let ip = dst_ip.unwrap_or_else(|| default_destination(family).addr());
        rule.dst = IpPrefix::new(ip, dst_len).ok();
    }
    if src_len > 0 {
        let ip = src_ip.unwrap_or_else(|| default_destination(family).addr());
        rule.src = IpPrefix::new(ip, src_len).ok();
    }
    Some(rule)
}

fn parse_ip_bytes(family: u8, b: &[u8]) -> Option<IpAddr> {
    if family == AF_INET_U8 && b.len() >= 4 {
        Some(IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])))
    } else if family == AF_INET6_U8 && b.len() >= 16 {
        let mut arr = [0u8; 16];
        arr.copy_from_slice(&b[..16]);
        Some(IpAddr::V6(Ipv6Addr::from(arr)))
    } else {
        None
    }
}

fn parse_nul_str(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

// ============================================================================
// Linux Kernel RTNETLINK Backend
// ============================================================================

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unsafe_code)]
mod linux_rt {
    use super::*;
    use std::ffi::CString;
    use std::io;
    use std::sync::atomic::{AtomicU32, Ordering};

    use crate::nftables::netlink::{
        iter_nlmsgs, NLMSG_DONE, NLMSG_ERROR, NLM_F_ACK, NLM_F_APPEND, NLM_F_CREATE, NLM_F_DUMP,
        NLM_F_EXCL, NLM_F_REQUEST,
    };

    const NETLINK_ROUTE: libc::c_int = 0;
    const NLM_F_REPLACE: u16 = 0x0100;

    pub struct LinuxNetlinkRouteBackend {
        seq: AtomicU32,
    }

    impl Default for LinuxNetlinkRouteBackend {
        fn default() -> Self {
            Self::new()
        }
    }

    impl LinuxNetlinkRouteBackend {
        pub const fn new() -> Self {
            Self {
                seq: AtomicU32::new(1),
            }
        }

        /// Lists `RT_TABLE_MAIN` unicast routes across IPv4 and IPv6 (`hWithTunnelRoutes`, `d760980`).
        pub fn main_unicast_routes(&self, logger: &dyn sing_tun_core::Logger) -> Vec<MainRoute> {
            let mut routes = Vec::new();
            for fam in [AF_INET_U8, AF_INET6_U8] {
                match self.dump(RTM_GETROUTE, fam) {
                    Ok(payloads) => {
                        for p in &payloads {
                            if let Some((table, mr)) = decode_main_route_nlmsg(p) {
                                if table == RT_TABLE_MAIN {
                                    routes.push(mr);
                                }
                            }
                        }
                    }
                    Err(err) => {
                        logger.debug(&format!("list main routes: {err}"));
                    }
                }
            }
            routes
        }

        fn open_rt_socket(&self) -> Result<i32> {
            // SAFETY: open `AF_NETLINK` `NETLINK_ROUTE` socket.
            let fd = unsafe {
                libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                    NETLINK_ROUTE,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error().into());
            }
            let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            addr.nl_family = libc::AF_NETLINK as u16;
            let rc = unsafe {
                libc::bind(
                    fd,
                    &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                unsafe { libc::close(fd) };
                return Err(err.into());
            }
            Ok(fd)
        }

        fn transact(&self, req: &[u8]) -> Result<()> {
            let fd = self.open_rt_socket()?;
            struct Guard(i32);
            impl Drop for Guard {
                fn drop(&mut self) {
                    unsafe { libc::close(self.0) };
                }
            }
            let _g = Guard(fd);

            let sent = unsafe { libc::send(fd, req.as_ptr() as *const libc::c_void, req.len(), 0) };
            if sent < 0 {
                return Err(io::Error::last_os_error().into());
            }
            let mut buf = [0u8; 4096];
            let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
            if n < 0 {
                return Err(io::Error::last_os_error().into());
            }
            for msg in iter_nlmsgs(&buf[..n as usize]) {
                if msg.msg_type == NLMSG_ERROR && msg.payload.len() >= 4 {
                    let code = i32::from_ne_bytes([
                        msg.payload[0],
                        msg.payload[1],
                        msg.payload[2],
                        msg.payload[3],
                    ]);
                    if code < 0 {
                        return Err(io::Error::from_raw_os_error(-code).into());
                    }
                }
            }
            Ok(())
        }

        fn dump(&self, msg_type: u16, family: u8) -> Result<Vec<Vec<u8>>> {
            let fd = self.open_rt_socket()?;
            struct Guard(i32);
            impl Drop for Guard {
                fn drop(&mut self) {
                    unsafe { libc::close(self.0) };
                }
            }
            let _g = Guard(fd);

            let seq = self.seq.fetch_add(1, Ordering::Relaxed);
            let mut hdr = [0u8; 12];
            hdr[0] = family;
            let mut req = Vec::with_capacity(32);
            push_rt_nlmsg(
                &mut req,
                msg_type,
                NLM_F_REQUEST | NLM_F_DUMP,
                seq,
                &hdr,
                &[],
            );

            let sent = unsafe { libc::send(fd, req.as_ptr() as *const libc::c_void, req.len(), 0) };
            if sent < 0 {
                return Err(io::Error::last_os_error().into());
            }

            let mut out = Vec::new();
            let mut buf = vec![0u8; 65536];
            'outer: loop {
                let n =
                    unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
                if n < 0 {
                    return Err(io::Error::last_os_error().into());
                }
                if n == 0 {
                    break;
                }
                for msg in iter_nlmsgs(&buf[..n as usize]) {
                    if msg.msg_type == NLMSG_DONE {
                        break 'outer;
                    }
                    if msg.msg_type == NLMSG_ERROR && msg.payload.len() >= 4 {
                        let code = i32::from_ne_bytes([
                            msg.payload[0],
                            msg.payload[1],
                            msg.payload[2],
                            msg.payload[3],
                        ]);
                        if code < 0 {
                            return Err(io::Error::from_raw_os_error(-code).into());
                        }
                        break 'outer;
                    }
                    out.push(msg.payload.to_vec());
                }
            }
            Ok(out)
        }
    }

    impl RouteBackend for LinuxNetlinkRouteBackend {
        fn link_index_by_name(&self, name: &str) -> Result<u32> {
            let cname = CString::new(name)
                .map_err(|_| TunError::invalid(format!("invalid interface name: {name}")))?;
            // SAFETY: `cname` is a valid NUL-terminated string.
            let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
            if idx == 0 {
                return Err(io::Error::from_raw_os_error(libc::ENODEV).into());
            }
            Ok(idx)
        }

        fn route_list_filtered(&self, family: Option<u8>, table: u32) -> Result<Vec<RtRoute>> {
            let payloads = self.dump(RTM_GETROUTE, family.unwrap_or(0))?;
            Ok(payloads
                .iter()
                .filter_map(|p| decode_route_nlmsg(p))
                .filter(|r| r.table == table && family.is_none_or(|f| r.family == f))
                .collect())
        }

        fn route_add(&mut self, route: &RtRoute) -> Result<()> {
            let seq = self.seq.fetch_add(1, Ordering::Relaxed);
            let msg = encode_route_nlmsg(
                RTM_NEWROUTE,
                NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK,
                seq,
                route,
            );
            self.transact(&msg)
        }

        fn route_append(&mut self, route: &RtRoute) -> Result<()> {
            let seq = self.seq.fetch_add(1, Ordering::Relaxed);
            let msg = encode_route_nlmsg(
                RTM_NEWROUTE,
                NLM_F_REQUEST | NLM_F_CREATE | NLM_F_APPEND | NLM_F_ACK,
                seq,
                route,
            );
            self.transact(&msg)
        }

        fn route_replace(&mut self, route: &RtRoute) -> Result<()> {
            let seq = self.seq.fetch_add(1, Ordering::Relaxed);
            let msg = encode_route_nlmsg(
                RTM_NEWROUTE,
                NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE | NLM_F_ACK,
                seq,
                route,
            );
            self.transact(&msg)
        }

        fn route_del(&mut self, route: &RtRoute) -> Result<()> {
            let seq = self.seq.fetch_add(1, Ordering::Relaxed);
            let msg = encode_route_nlmsg(RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK, seq, route);
            match self.transact(&msg) {
                Err(TunError::Io(ref e))
                    if matches!(e.raw_os_error(), Some(libc::ESRCH | libc::ENOENT)) =>
                {
                    Ok(())
                }
                other => other,
            }
        }

        fn rule_list(&self, family: Option<u8>) -> Result<Vec<RtRule>> {
            let families: Vec<u8> = match family {
                Some(f) => vec![f],
                None => vec![AF_INET_U8, AF_INET6_U8],
            };
            let mut out = Vec::new();
            for fam in families {
                if let Ok(payloads) = self.dump(RTM_GETRULE, fam) {
                    out.extend(payloads.iter().filter_map(|p| decode_rule_nlmsg(p)));
                }
            }
            Ok(out)
        }

        fn rule_add(&mut self, rule: &RtRule) -> Result<()> {
            let seq = self.seq.fetch_add(1, Ordering::Relaxed);
            let msg = encode_rule_nlmsg(
                RTM_NEWRULE,
                NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK,
                seq,
                rule,
            );
            self.transact(&msg)
        }

        fn rule_del(&mut self, rule: &RtRule) -> Result<()> {
            let seq = self.seq.fetch_add(1, Ordering::Relaxed);
            let msg = encode_rule_nlmsg(RTM_DELRULE, NLM_F_REQUEST | NLM_F_ACK, seq, rule);
            match self.transact(&msg) {
                Err(TunError::Io(ref e))
                    if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) =>
                {
                    Ok(())
                }
                other => other,
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use linux_rt::LinuxNetlinkRouteBackend;

#[cfg(test)]
mod tunnel_route_tests {
    use super::*;

    #[test]
    fn test_select_tunnel_routes_hiddify_d760980() {
        let iface = |index: u32, name: &str, flags: u32| NetInterface {
            index,
            mtu: 1500,
            name: name.to_string(),
            hardware_addr: None,
            flags,
            addresses: Vec::new(),
        };
        let interfaces = vec![
            iface(1, "lo", NetInterface::FLAG_LOOPBACK | NetInterface::FLAG_UP),
            iface(2, "eth0", NetInterface::FLAG_BROADCAST | NetInterface::FLAG_UP),
            iface(3, "tun0", NetInterface::FLAG_POINT_TO_POINT | NetInterface::FLAG_UP),
            iface(4, "hiddify-tun", NetInterface::FLAG_POINT_TO_POINT | NetInterface::FLAG_UP),
            iface(5, "wg0", NetInterface::FLAG_POINT_TO_POINT | NetInterface::FLAG_UP),
        ];
        let pfx = |s: &str| s.parse::<IpPrefix>().unwrap();
        let routes = vec![
            MainRoute { destination: pfx("0.0.0.0/0"), links: vec![2] },
            MainRoute { destination: pfx("192.168.1.0/24"), links: vec![2] },
            MainRoute { destination: pfx("100.64.0.0/10"), links: vec![2] }, // DHCP option 121 over eth0
            MainRoute { destination: pfx("10.10.1.7/16"), links: vec![3] }, // OpenVPN, host bits set
            MainRoute { destination: pfx("10.200.205.0/25"), links: vec![3] }, // OpenVPN subnet
            MainRoute { destination: pfx("172.19.0.0/30"), links: vec![4] }, // our own TUN
            MainRoute { destination: pfx("fd00:1::/64"), links: vec![5] }, // WireGuard IPv6
            MainRoute { destination: pfx("10.30.0.0/16"), links: vec![3, 5] }, // multipath, both tunnels
            MainRoute { destination: pfx("10.40.0.0/16"), links: vec![3, 2] }, // multipath, one hop non-tunnel
            MainRoute { destination: pfx("10.50.0.0/16"), links: vec![9] }, // vanished interface
            MainRoute { destination: pfx("10.60.0.0/16"), links: vec![] }, // blackhole
            MainRoute { destination: pfx("10.10.0.0/16"), links: vec![3] }, // duplicate
            MainRoute { destination: pfx("::/0"), links: vec![5] }, // default route over tunnel
        ];

        assert_eq!(
            select_tunnel_routes(&routes, &interfaces, "hiddify-tun"),
            vec![
                pfx("10.10.0.0/16"),
                pfx("10.30.0.0/16"),
                pfx("10.200.205.0/25"),
                pfx("fd00:1::/64"),
            ]
        );
        assert!(select_tunnel_routes(&routes, &[], "hiddify-tun").is_empty());

        // Verify `decode_main_route_nlmsg` parses `RTA_MULTIPATH` hops cleanly on all platforms.
        let mut attrs = Vec::new();
        push_nla(&mut attrs, RTA_DST, &[10, 30, 0, 0]);
        push_nla(&mut attrs, RTA_TABLE, &RT_TABLE_MAIN.to_ne_bytes());
        let mut mp = Vec::new();
        for ifidx in [3i32, 5i32] {
            mp.extend_from_slice(&8u16.to_ne_bytes());
            mp.extend_from_slice(&[0u8, 0u8]);
            mp.extend_from_slice(&ifidx.to_ne_bytes());
        }
        push_nla(&mut attrs, RTA_MULTIPATH, &mp);
        let mut payload = vec![AF_INET_U8, 16, 0, 0, 254, RTPROT_BOOT, RT_SCOPE_UNIVERSE, RTN_UNICAST, 0, 0, 0, 0];
        payload.extend_from_slice(&attrs);
        let (tbl, parsed) = decode_main_route_nlmsg(&payload).unwrap();
        assert_eq!(tbl, RT_TABLE_MAIN);
        assert_eq!(parsed.destination, pfx("10.30.0.0/16"));
        assert_eq!(parsed.links, vec![3, 5]);
    }
}
