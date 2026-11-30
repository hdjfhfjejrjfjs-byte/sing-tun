//! Android `VpnService` policy rules, route-address-set bypass routes, and BPF ingress discard map
//! (`redirect_route_vpnservice_android.go`, `redirect_route_bypass_android.go`,
//! and `redirect_ingress_discard_android.go` 1:1 port).

use std::collections::HashMap;
use std::net::Ipv4Addr;

use sing_tun_core::{
    IpPrefix, Logger, Options, Result, DEFAULT_IPROUTE2_RULE_INDEX, DNS_MODE_HIJACK,
};

use crate::ipset::{IpRangeSet, IpRangeSetBuilder};
use crate::iptables::effective_mark_mask;
use crate::route::{
    default_destination, flush_route_table, flush_route_table_family, RouteBackend, RtRoute,
    RtRule, AF_INET6_U8, AF_INET_U8, RTN_UNICAST, RTPROT_STATIC,
};

pub const ANDROID_ROUTE_TABLE_OFFSET_FROM_INDEX: u32 = 1000;
pub const ANDROID_EXPLICIT_SELECT_MASK: u32 = 0x1_0000;
pub const ANDROID_SECURE_VPN_MASK: u32 = 0x2_0000;
pub const ANDROID_BYPASSABLE_VPN_MASK: u32 = 0x3_0000;
pub const ANDROID_NET_ID_MASK: u32 = 0xFFFF;

pub const ANDROID_INGRESS_DISCARD_MAP_PATH: &str =
    "/sys/fs/bpf/netd_shared/map_netd_ingress_discard_map";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AndroidVpnServiceTables {
    pub physical: Vec<u32>,
    pub local_network: u32,
}

pub fn android_vpn_service_rule_priority(options: &Options) -> u32 {
    if options.iproute2_rule_index > 0 {
        options.iproute2_rule_index as u32
    } else {
        DEFAULT_IPROUTE2_RULE_INDEX as u32
    }
}

/// Discovers physical default-network tables and the local-network table from netd FIB rules
/// (`discoverAndroidVPNServiceTables` in `redirect_route_vpnservice_android.go`).
pub fn discover_android_vpn_service_tables(
    rules: &[RtRule],
    tun_interface_name: &str,
) -> AndroidVpnServiceTables {
    let mut tables = AndroidVpnServiceTables::default();
    for rule in rules {
        if rule.table > 0
            && rule.uid_range.is_none()
            && rule.effective_mark() == 0
            && rule.effective_mask() == ANDROID_NET_ID_MASK
            && !tables.physical.contains(&rule.table)
        {
            tables.physical.push(rule.table);
        }
        if rule.table > 0
            && rule.effective_mark() == 0
            && rule.uid_range.is_none()
            && rule.iif_name == tun_interface_name
            && rule.oif_name.is_empty()
            && tables.local_network == 0
        {
            tables.local_network = rule.table;
        }
    }
    tables
}

/// Builds Android `VpnService` FIB rules for a single address family (`discoverAndroidVPNServiceRules`).
pub fn build_android_vpn_service_rules_for_family(
    options: &Options,
    family: u8,
    tun_ifindex: u32,
    existing_family_rules: &[RtRule],
) -> Vec<RtRule> {
    let priority = android_vpn_service_rule_priority(options);
    let mask = effective_mark_mask(options);
    let vpn_table = tun_ifindex + ANDROID_ROUTE_TABLE_OFFSET_FROM_INDEX;
    let tables = discover_android_vpn_service_tables(existing_family_rules, &options.name);
    let mut rules = Vec::new();

    let mut input_rule = RtRule::new(family);
    input_rule.priority = priority;
    input_rule.mark = Some(options.auto_redirect_input_mark);
    input_rule.mask = Some(mask);
    input_rule.table = vpn_table;
    rules.push(input_rule);

    if tables.local_network > 0 {
        let mut reset_rule = RtRule::new(family);
        reset_rule.priority = priority;
        reset_rule.mark = Some(options.auto_redirect_reset_mark);
        reset_rule.mask = Some(mask);
        reset_rule.table = tables.local_network;
        rules.push(reset_rule);
    }

    if family == AF_INET6_U8 {
        return rules;
    }

    if tables.local_network > 0 {
        let mut local_out = RtRule::new(family);
        local_out.priority = priority;
        local_out.mark = Some(options.auto_redirect_output_mark);
        local_out.mask = Some(mask);
        local_out.iif_name = "lo".to_string();
        local_out.table = tables.local_network;
        rules.push(local_out);
    }

    for phys_table in tables.physical {
        let mut out_rule = RtRule::new(family);
        out_rule.priority = priority;
        out_rule.mark = Some(options.auto_redirect_output_mark);
        out_rule.mask = Some(mask);
        out_rule.iif_name = "lo".to_string();
        out_rule.table = phys_table;
        rules.push(out_rule);
    }

    rules
}

pub fn android_vpn_service_rule_equals(left: &RtRule, right: &RtRule) -> bool {
    left.family == right.family
        && left.priority == right.priority
        && left.effective_mark() == right.effective_mark()
        && left.effective_mask() == right.effective_mask()
        && left.iif_name == right.iif_name
        && left.table == right.table
}

// ============================================================================
// Android Bypass Route Calculation (`redirect_route_bypass_android.go`)
// ============================================================================

fn prefix_matches_family(family: u8, prefix: IpPrefix) -> bool {
    (family == AF_INET_U8) == prefix.is_ipv4()
}

/// Computes the IP address range set that should bypass the VPN (`bypassAddressSet`).
pub fn bypass_address_set(
    family: u8,
    include: &[IpPrefix],
    exclude: &[IpPrefix],
    tun_prefixes: &[IpPrefix],
) -> IpRangeSet {
    let mut builder = IpRangeSetBuilder::new();
    for &p in exclude {
        if prefix_matches_family(family, p) {
            builder.add_prefix(p);
        }
    }
    if !include.is_empty() {
        builder.add_prefix(default_destination(family));
        for &p in include {
            if prefix_matches_family(family, p) {
                builder.remove_prefix(p);
            }
        }
    }
    for &p in tun_prefixes {
        if prefix_matches_family(family, p) {
            builder.remove_prefix(p.masked());
        }
    }
    builder.build()
}

/// Builds concrete bypass routes by intersecting `set` against ordered physical/local `sources`
/// (`buildBypassRoutes` in `redirect_route_bypass_android.go`).
pub fn build_bypass_routes(
    family: u8,
    set: &IpRangeSet,
    sources: &[RtRoute],
    table_index: u32,
) -> Vec<RtRoute> {
    let mut remaining = set.clone();
    let mut routes = Vec::new();

    for source in sources {
        if remaining.is_empty() {
            break;
        }
        let destination = source.dst.unwrap_or_else(|| default_destination(family));
        if !prefix_matches_family(family, destination) {
            continue;
        }
        let mut p_builder = IpRangeSetBuilder::new();
        p_builder.add_prefix(destination);
        let prefix_set = p_builder.build();

        let mut inter_builder = IpRangeSetBuilder::new();
        inter_builder.add_set(&remaining);
        inter_builder.intersect(&prefix_set);
        let part = inter_builder.build();
        if part.is_empty() {
            continue;
        }

        for prefix in part.prefixes() {
            let mut route = source.clone();
            route.dst = Some(prefix.masked());
            route.table = table_index;
            route.protocol = RTPROT_STATIC;
            routes.push(route);
        }

        let mut rem_builder = IpRangeSetBuilder::new();
        rem_builder.add_set(&remaining);
        rem_builder.remove_set(&part);
        remaining = rem_builder.build();
    }

    routes
}

pub fn bypass_route_rule(options: &Options, family: u8, table_index: u32) -> RtRule {
    let mut rule = RtRule::new(family);
    rule.priority = android_vpn_service_rule_priority(options);
    rule.table = table_index;
    if options.dns_mode_or_default() == DNS_MODE_HIJACK {
        rule.invert = true;
        rule.dport_range = Some((53, 53));
    }
    rule
}

pub fn bypass_route_equals(left: &RtRoute, right: &RtRoute) -> bool {
    left.link_index == right.link_index
        && left.scope == right.scope
        && left.priority == right.priority
        && left.gateway == right.gateway
        && left.src == right.src
        && left.pref_src == right.pref_src
}

pub fn collect_bypass_route_sources<B: RouteBackend>(
    backend: &B,
    family: u8,
    rule_list: &[RtRule],
    tun_name: &str,
) -> Vec<RtRoute> {
    let tables = discover_android_vpn_service_tables(rule_list, tun_name);
    let mut source_tables = Vec::new();
    if tables.local_network > 0 {
        source_tables.push(tables.local_network);
    }
    source_tables.extend(tables.physical);

    let mut specific_routes = Vec::new();
    let mut default_routes = Vec::new();
    for tbl in source_tables {
        let Ok(routes) = backend.route_list_filtered(Some(family), tbl) else {
            continue;
        };
        for route in routes {
            if route.route_type != 0 && route.route_type != RTN_UNICAST {
                continue;
            }
            let bits = route.dst.as_ref().map_or(0, IpPrefix::bits);
            if bits == 0 {
                default_routes.push(route);
            } else {
                specific_routes.push(route);
            }
        }
    }
    specific_routes.sort_by_key(|r| std::cmp::Reverse(r.dst.as_ref().map_or(0, IpPrefix::bits)));
    specific_routes.extend(default_routes);
    specific_routes
}

pub fn rebuild_bypass_route_family<B: RouteBackend>(
    backend: &mut B,
    options: &Options,
    family: u8,
    table_index: u32,
    include: &[IpPrefix],
    exclude: &[IpPrefix],
    logger: &dyn Logger,
) -> Result<()> {
    let tun_prefixes = if family == AF_INET6_U8 {
        &options.inet6_address
    } else {
        &options.inet4_address
    };
    let set = bypass_address_set(family, include, exclude, tun_prefixes);
    let rule = bypass_route_rule(options, family, table_index);
    if set.is_empty() {
        let _ = backend.rule_del(&rule);
        flush_route_table_family(backend, table_index, family);
        return Ok(());
    }
    let rule_list = backend.rule_list(Some(family))?;
    let sources = collect_bypass_route_sources(backend, family, &rule_list, &options.name);
    if sources.is_empty() {
        logger.debug(&format!(
            "bypass route family {family}: no source tables, keeping current routes"
        ));
        return Ok(());
    }
    let desired = build_bypass_routes(family, &set, &sources, table_index);
    if desired.is_empty() {
        logger.debug(&format!(
            "bypass route family {family}: no routes built from {} sources, keeping current routes",
            sources.len()
        ));
        return Ok(());
    }

    let current = backend.route_list_filtered(Some(family), table_index)?;
    let desired_by_dst: HashMap<IpPrefix, &RtRoute> = desired
        .iter()
        .map(|r| (r.dst.unwrap_or_else(|| default_destination(family)), r))
        .collect();
    let mut matched: HashMap<IpPrefix, bool> = HashMap::new();
    let mut changed = 0usize;

    for mut cur in current {
        let dst = cur.dst.unwrap_or_else(|| default_destination(family));
        cur.dst = Some(dst);
        if let Some(want) = desired_by_dst.get(&dst) {
            if bypass_route_equals(&cur, want) {
                matched.insert(dst, true);
                continue;
            }
            if cur.priority != want.priority {
                let _ = backend.route_del(&cur);
                changed += 1;
            }
        } else {
            let _ = backend.route_del(&cur);
            changed += 1;
        }
    }

    for want in &desired {
        let dst = want.dst.unwrap_or_else(|| default_destination(family));
        if matched.get(&dst).copied().unwrap_or(false) {
            continue;
        }
        backend.route_replace(want)?;
        changed += 1;
    }

    if changed > 0 {
        logger.debug(&format!(
            "bypass route family {family}: {changed} of {} routes changed, from {} sources",
            desired.len(),
            sources.len()
        ));
    }

    if !rule_list.iter().any(|r| r.table == table_index) {
        backend.rule_add(&rule)?;
    }
    Ok(())
}

pub fn cleanup_bypass_route<B: RouteBackend>(backend: &mut B, options: &Options, table_index: u32) {
    if table_index == 0 {
        return;
    }
    for fam in [AF_INET_U8, AF_INET6_U8] {
        let _ = backend.rule_del(&bypass_route_rule(options, fam, table_index));
    }
    flush_route_table(backend, table_index);
}

// ============================================================================
// Android BPF Ingress Discard Map (`redirect_ingress_discard_android.go`)
// ============================================================================

/// Encodes an IPv4 address as its 16-byte IPv4-mapped IPv6 key (`::ffff:a.b.c.d`),
/// matching `address.As16()` in `redirect_ingress_discard_android.go`.
pub const fn ipv4_to_ingress_discard_key(addr: Ipv4Addr) -> [u8; 16] {
    addr.to_ipv6_mapped().octets()
}

/// Encodes a dual-slot `(ifindex, ifindex)` 8-byte BPF map value in native endian.
pub const fn encode_ingress_discard_value(tun_ifindex: u32) -> [u8; 8] {
    let b = tun_ifindex.to_ne_bytes();
    [b[0], b[1], b[2], b[3], b[0], b[1], b[2], b[3]]
}

/// Checks whether both `u32` slots in `value` match `tun_ifindex`.
pub const fn ingress_discard_value_matches(value: [u8; 8], tun_ifindex: u32) -> bool {
    let first = u32::from_ne_bytes([value[0], value[1], value[2], value[3]]);
    let second = u32::from_ne_bytes([value[4], value[5], value[6], value[7]]);
    first == tun_ifindex && second == tun_ifindex
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unsafe_code)]
mod linux_bpf {
    use super::*;
    use sing_tun_core::TunError;
    use std::ffi::CString;
    use std::io;
    use std::path::Path;

    const BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
    const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
    const BPF_MAP_DELETE_ELEM: libc::c_long = 3;
    const BPF_OBJ_GET: libc::c_long = 7;
    const BPF_OBJ_GET_INFO_BY_FD: libc::c_long = 15;
    const BPF_MAP_TYPE_HASH: u32 = 1;
    const BPF_NOEXIST: u64 = 1;

    #[repr(C)]
    struct BpfObjectAttr {
        pathname: u64,
        bpf_fd: u32,
        file_flags: u32,
    }

    #[repr(C)]
    struct BpfMapAttr {
        map_fd: u32,
        _pad: u32,
        key: u64,
        value: u64,
        flags: u64,
    }

    #[repr(C)]
    struct BpfObjInfoAttr {
        bpf_fd: u32,
        info_len: u32,
        info: u64,
    }

    #[repr(C)]
    struct BpfMapInfoPrefix {
        map_type: u32,
        id: u32,
        key_size: u32,
        value_size: u32,
    }

    fn bpf_obj_get(path: &str) -> std::result::Result<i32, io::Error> {
        let cpath = CString::new(path)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid bpf path"))?;
        let attr = BpfObjectAttr {
            pathname: cpath.as_ptr() as usize as u64,
            bpf_fd: 0,
            file_flags: 0,
        };
        // SAFETY: `SYS_bpf` with `BPF_OBJ_GET` and valid stack `attr` + pinned `cpath`.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_OBJ_GET,
                &attr as *const BpfObjectAttr,
                std::mem::size_of::<BpfObjectAttr>() as libc::c_long,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = fd as i32;
        let mut info = BpfMapInfoPrefix {
            map_type: 0,
            id: 0,
            key_size: 0,
            value_size: 0,
        };
        let info_attr = BpfObjInfoAttr {
            bpf_fd: fd as u32,
            info_len: std::mem::size_of::<BpfMapInfoPrefix>() as u32,
            info: &mut info as *mut BpfMapInfoPrefix as usize as u64,
        };
        let rc = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_OBJ_GET_INFO_BY_FD,
                &info_attr as *const BpfObjInfoAttr,
                std::mem::size_of::<BpfObjInfoAttr>() as libc::c_long,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }
        if info.map_type != BPF_MAP_TYPE_HASH || info.key_size != 16 || info.value_size != 8 {
            unsafe { libc::close(fd) };
            return Err(io::Error::other(format!(
                "unexpected ingress discard map layout: type {}, key {}, value {}",
                info.map_type, info.key_size, info.value_size
            )));
        }
        Ok(fd)
    }

    fn bpf_map_call(
        cmd: libc::c_long,
        map_fd: i32,
        key: &[u8; 16],
        value: Option<&mut [u8; 8]>,
        flags: u64,
    ) -> std::result::Result<(), io::Error> {
        let attr = BpfMapAttr {
            map_fd: map_fd as u32,
            _pad: 0,
            key: key.as_ptr() as usize as u64,
            value: value.map_or(0, |v| v.as_mut_ptr() as usize as u64),
            flags,
        };
        let rc = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                cmd,
                &attr as *const BpfMapAttr,
                std::mem::size_of::<BpfMapAttr>() as libc::c_long,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn remove_android_ingress_discard_rules(
        enable_ipv4: bool,
        tun_ifindex: u32,
        inet4_addresses: &[IpPrefix],
        saved: &mut HashMap<Ipv4Addr, [u8; 8]>,
        logger: &dyn Logger,
    ) -> Result<()> {
        if !enable_ipv4 || !Path::new(ANDROID_INGRESS_DISCARD_MAP_PATH).exists() {
            return Ok(());
        }
        let map_fd = match bpf_obj_get(ANDROID_INGRESS_DISCARD_MAP_PATH) {
            Ok(fd) => fd,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(()),
            Err(e) => return Err(TunError::other(format!("open ingress discard map: {e}"))),
        };
        struct Guard(i32);
        impl Drop for Guard {
            fn drop(&mut self) {
                unsafe { libc::close(self.0) };
            }
        }
        let _g = Guard(map_fd);

        for prefix in inet4_addresses {
            let IpPrefix::V4 { addr, .. } = *prefix else {
                continue;
            };
            let key = ipv4_to_ingress_discard_key(addr);
            let mut value = [0u8; 8];
            match bpf_map_call(BPF_MAP_LOOKUP_ELEM, map_fd, &key, Some(&mut value), 0) {
                Ok(()) => {}
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
                Err(e) => {
                    return Err(TunError::other(format!(
                        "read ingress discard rule for {addr}: {e}"
                    )))
                }
            }
            if !ingress_discard_value_matches(value, tun_ifindex) {
                continue;
            }
            if let Err(e) = bpf_map_call(BPF_MAP_DELETE_ELEM, map_fd, &key, None, 0) {
                if e.raw_os_error() != Some(libc::ENOENT) {
                    return Err(TunError::other(format!(
                        "remove ingress discard rule for {addr}: {e}"
                    )));
                }
            }
            saved.insert(addr, value);
            logger.debug(&format!("removed ingress discard rule for {addr}"));
        }
        Ok(())
    }

    pub fn restore_android_ingress_discard_rules(
        tun_ifindex: u32,
        saved: &mut HashMap<Ipv4Addr, [u8; 8]>,
        logger: &dyn Logger,
    ) {
        if saved.is_empty() {
            return;
        }
        let values = std::mem::take(saved);
        let map_fd = match bpf_obj_get(ANDROID_INGRESS_DISCARD_MAP_PATH) {
            Ok(fd) => fd,
            Err(e) => {
                logger.error(&format!("restore ingress discard rules: open map: {e}"));
                return;
            }
        };
        struct Guard(i32);
        impl Drop for Guard {
            fn drop(&mut self) {
                unsafe { libc::close(self.0) };
            }
        }
        let _g = Guard(map_fd);

        for (addr, mut value) in values {
            let first = u32::from_ne_bytes([value[0], value[1], value[2], value[3]]);
            if first != tun_ifindex {
                continue;
            }
            let key = ipv4_to_ingress_discard_key(addr);
            if let Err(e) = bpf_map_call(
                BPF_MAP_UPDATE_ELEM,
                map_fd,
                &key,
                Some(&mut value),
                BPF_NOEXIST,
            ) {
                if e.raw_os_error() != Some(libc::EEXIST) {
                    logger.error(&format!("restore ingress discard rule for {addr}: {e}"));
                }
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use linux_bpf::{remove_android_ingress_discard_rules, restore_android_ingress_discard_rules};

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn remove_android_ingress_discard_rules(
    _enable_ipv4: bool,
    _tun_ifindex: u32,
    _inet4_addresses: &[IpPrefix],
    _saved: &mut HashMap<Ipv4Addr, [u8; 8]>,
    _logger: &dyn Logger,
) -> Result<()> {
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn restore_android_ingress_discard_rules(
    _tun_ifindex: u32,
    saved: &mut HashMap<Ipv4Addr, [u8; 8]>,
    _logger: &dyn Logger,
) {
    saved.clear();
}
