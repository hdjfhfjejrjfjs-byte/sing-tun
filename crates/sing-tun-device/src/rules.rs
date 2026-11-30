//! Route CIDR prefix computation, CIDR exclusion splitting, and UID/Android rule builders (`tun_rules.go`).

use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};

use sing_tun_core::{IpPrefix, Options, Result, TargetOs, UidRange};

/// Per-user Android UID block size (`tun_rules.go:androidUserRange`).
pub const ANDROID_USER_RANGE: u32 = 100_000;

/// Maximum UID tracked in policy routing rules (`0xFFFFFFFF - 1`, `tun_rules.go:userEnd`).
pub const USER_END: u32 = 0xFFFF_FFFE;

/// Android package UID resolver mirroring `tun.PackageManager` (`packages.go`).
pub trait PackageManager: Send + Sync {
    fn id_by_package(&self, package_name: &str) -> Option<u32>;
    fn id_by_shared_package(&self, shared_package: &str) -> Option<u32>;
}

// ============================================================================
// Exact Disjoint Interval Sets for IPv4, IPv6, and UID Ranges
// ============================================================================

/// Exact IPv4 address set backed by sorted, merged, disjoint inclusive `[start, end]` intervals,
/// mirroring `go4.org/netipx.IPSetBuilder` / `IPSet` for IPv4.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpSetV4 {
    intervals: Vec<(u32, u32)>,
}

impl IpSetV4 {
    pub const fn new() -> Self {
        Self {
            intervals: Vec::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.intervals.is_empty()
    }

    pub fn add_range(&mut self, start: u32, end: u32) {
        if start > end {
            return;
        }
        let mut merged_start = start;
        let mut merged_end = end;
        let mut out = Vec::with_capacity(self.intervals.len() + 1);
        let mut inserted = false;

        for &(s, e) in &self.intervals {
            if e < merged_start && e.saturating_add(1) < merged_start {
                out.push((s, e));
            } else if merged_end < s && merged_end.saturating_add(1) < s {
                if !inserted {
                    out.push((merged_start, merged_end));
                    inserted = true;
                }
                out.push((s, e));
            } else {
                merged_start = merged_start.min(s);
                merged_end = merged_end.max(e);
            }
        }
        if !inserted {
            out.push((merged_start, merged_end));
        }
        self.intervals = out;
    }

    pub fn remove_range(&mut self, start: u32, end: u32) {
        if start > end || self.intervals.is_empty() {
            return;
        }
        let mut out = Vec::with_capacity(self.intervals.len() + 1);
        for &(s, e) in &self.intervals {
            if e < start || s > end {
                out.push((s, e));
                continue;
            }
            if s < start {
                out.push((s, start - 1));
            }
            if e > end {
                out.push((end + 1, e));
            }
        }
        self.intervals = out;
    }

    pub fn add_prefix(&mut self, prefix: IpPrefix) {
        if let IpPrefix::V4 { addr, bits } = prefix {
            let bits = bits.min(32);
            let mask = IpPrefix::v4_mask(bits);
            let start = u32::from(addr) & mask;
            let end = start | !mask;
            self.add_range(start, end);
        }
    }

    pub fn remove_prefix(&mut self, prefix: IpPrefix) {
        if let IpPrefix::V4 { addr, bits } = prefix {
            let bits = bits.min(32);
            let mask = IpPrefix::v4_mask(bits);
            let start = u32::from(addr) & mask;
            let end = start | !mask;
            self.remove_range(start, end);
        }
    }

    pub fn contains(&self, addr: Ipv4Addr) -> bool {
        let target = u32::from(addr);
        self.intervals
            .binary_search_by(|&(s, e)| {
                if target < s {
                    std::cmp::Ordering::Greater
                } else if target > e {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .is_ok()
    }

    /// Decomposes the IPv4 set into the minimal canonical sorted list of aligned [`IpPrefix`]es
    /// (`netipx.IPSet.Prefixes()`).
    pub fn prefixes(&self) -> Vec<IpPrefix> {
        let mut out = Vec::new();
        for &(start, end) in &self.intervals {
            let mut cur = start;
            loop {
                let rem = end - cur;
                let k = if rem == u32::MAX {
                    32
                } else {
                    let span = rem + 1;
                    let k_fit = 31 - span.leading_zeros();
                    let k_align = if cur == 0 { 32 } else { cur.trailing_zeros() };
                    k_align.min(k_fit)
                };
                let bits = (32 - k) as u8;
                out.push(IpPrefix::v4(Ipv4Addr::from(cur), bits));
                let block_end = if k == 32 {
                    u32::MAX
                } else {
                    cur + ((1u32 << k) - 1)
                };
                if block_end == end {
                    break;
                }
                cur = block_end + 1;
            }
        }
        out
    }
}

/// Exact IPv6 address set backed by sorted, merged, disjoint inclusive `[start, end]` intervals,
/// mirroring `go4.org/netipx.IPSetBuilder` / `IPSet` for IPv6.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpSetV6 {
    intervals: Vec<(u128, u128)>,
}

impl IpSetV6 {
    pub const fn new() -> Self {
        Self {
            intervals: Vec::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.intervals.is_empty()
    }

    pub fn add_range(&mut self, start: u128, end: u128) {
        if start > end {
            return;
        }
        let mut merged_start = start;
        let mut merged_end = end;
        let mut out = Vec::with_capacity(self.intervals.len() + 1);
        let mut inserted = false;

        for &(s, e) in &self.intervals {
            if e < merged_start && e.saturating_add(1) < merged_start {
                out.push((s, e));
            } else if merged_end < s && merged_end.saturating_add(1) < s {
                if !inserted {
                    out.push((merged_start, merged_end));
                    inserted = true;
                }
                out.push((s, e));
            } else {
                merged_start = merged_start.min(s);
                merged_end = merged_end.max(e);
            }
        }
        if !inserted {
            out.push((merged_start, merged_end));
        }
        self.intervals = out;
    }

    pub fn remove_range(&mut self, start: u128, end: u128) {
        if start > end || self.intervals.is_empty() {
            return;
        }
        let mut out = Vec::with_capacity(self.intervals.len() + 1);
        for &(s, e) in &self.intervals {
            if e < start || s > end {
                out.push((s, e));
                continue;
            }
            if s < start {
                out.push((s, start - 1));
            }
            if e > end {
                out.push((end + 1, e));
            }
        }
        self.intervals = out;
    }

    pub fn add_prefix(&mut self, prefix: IpPrefix) {
        if let IpPrefix::V6 { addr, bits } = prefix {
            let bits = bits.min(128);
            let mask = IpPrefix::v6_mask(bits);
            let start = u128::from(addr) & mask;
            let end = start | !mask;
            self.add_range(start, end);
        }
    }

    pub fn remove_prefix(&mut self, prefix: IpPrefix) {
        if let IpPrefix::V6 { addr, bits } = prefix {
            let bits = bits.min(128);
            let mask = IpPrefix::v6_mask(bits);
            let start = u128::from(addr) & mask;
            let end = start | !mask;
            self.remove_range(start, end);
        }
    }

    pub fn contains(&self, addr: Ipv6Addr) -> bool {
        let target = u128::from(addr);
        self.intervals
            .binary_search_by(|&(s, e)| {
                if target < s {
                    std::cmp::Ordering::Greater
                } else if target > e {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .is_ok()
    }

    /// Decomposes the IPv6 set into the minimal canonical sorted list of aligned [`IpPrefix`]es
    /// (`netipx.IPSet.Prefixes()`).
    pub fn prefixes(&self) -> Vec<IpPrefix> {
        let mut out = Vec::new();
        for &(start, end) in &self.intervals {
            let mut cur = start;
            loop {
                let rem = end - cur;
                let k = if rem == u128::MAX {
                    128
                } else {
                    let span = rem + 1;
                    let k_fit = 127 - span.leading_zeros();
                    let k_align = if cur == 0 { 128 } else { cur.trailing_zeros() };
                    k_align.min(k_fit)
                };
                let bits = (128 - k) as u8;
                out.push(IpPrefix::v6(Ipv6Addr::from(cur), bits));
                let block_end = if k == 128 {
                    u128::MAX
                } else {
                    cur + ((1u128 << k) - 1)
                };
                if block_end == end {
                    break;
                }
                cur = block_end + 1;
            }
        }
        out
    }
}

// ============================================================================
// Route Prefix Computation (`tun_rules.go`)
// ============================================================================

const DARWIN_IPV4_SUB_RANGES: [IpPrefix; 8] = [
    IpPrefix::v4(Ipv4Addr::new(1, 0, 0, 0), 8),
    IpPrefix::v4(Ipv4Addr::new(2, 0, 0, 0), 7),
    IpPrefix::v4(Ipv4Addr::new(4, 0, 0, 0), 6),
    IpPrefix::v4(Ipv4Addr::new(8, 0, 0, 0), 5),
    IpPrefix::v4(Ipv4Addr::new(16, 0, 0, 0), 4),
    IpPrefix::v4(Ipv4Addr::new(32, 0, 0, 0), 3),
    IpPrefix::v4(Ipv4Addr::new(64, 0, 0, 0), 2),
    IpPrefix::v4(Ipv4Addr::new(128, 0, 0, 0), 1),
];

const DARWIN_IPV6_SUB_RANGES: [IpPrefix; 8] = [
    IpPrefix::v6(Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, 0), 8),
    IpPrefix::v6(Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 0), 7),
    IpPrefix::v6(Ipv6Addr::new(0x0400, 0, 0, 0, 0, 0, 0, 0), 6),
    IpPrefix::v6(Ipv6Addr::new(0x0800, 0, 0, 0, 0, 0, 0, 0), 5),
    IpPrefix::v6(Ipv6Addr::new(0x1000, 0, 0, 0, 0, 0, 0, 0), 4),
    IpPrefix::v6(Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3),
    IpPrefix::v6(Ipv6Addr::new(0x4000, 0, 0, 0, 0, 0, 0, 0), 2),
    IpPrefix::v6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0), 1),
];

/// Cross-platform route prefix computation returning `(inet4_prefixes, inet6_prefixes)`.
///
/// Computes exact `auto_route` / `strict_route` / `inet4_route_address` / `inet6_route_address`
/// minus `inet4_route_exclude_address` / `inet6_route_exclude_address` subnet splits:
/// - When `inet4_route_address` / `inet6_route_address` are specified, uses those prefixes.
/// - Otherwise when `auto_route` or `strict_route` is enabled, uses the full address space
///   (`0.0.0.0/0` / `::/0`, or split `0.0.0.0/1` + `128.0.0.0/1` and `::/1` + `8000::/1` around
///   excluded CIDRs, or split `/1` pairs when `strict_route && !auto_route`).
/// - Subtracts `inet4_route_exclude_address` / `inet6_route_exclude_address` via [`IpSetV4`] /
///   [`IpSetV6`], splitting `0.0.0.0/1` + `128.0.0.0/1` and `::/1` + `8000::/1` around excluded
///   CIDRs identically to `tun_rules.go`!
pub fn route_prefixes(options: &Options) -> (Vec<IpPrefix>, Vec<IpPrefix>) {
    let both_addrs_unset = options.inet4_address.is_empty() && options.inet6_address.is_empty();
    let enable_v4 = !options.inet4_address.is_empty()
        || (both_addrs_unset
            && (!options.inet4_route_address.is_empty()
                || ((options.auto_route || options.strict_route)
                    && options.inet6_route_address.is_empty())));
    let enable_v6 = !options.inet6_address.is_empty()
        || (both_addrs_unset
            && (!options.inet6_route_address.is_empty()
                || ((options.auto_route || options.strict_route)
                    && options.inet4_route_address.is_empty())));

    let v4 = if enable_v4 {
        let base_v4: Vec<IpPrefix> = if !options.inet4_route_address.is_empty() {
            options.inet4_route_address.clone()
        } else if options.strict_route && options.inet4_route_exclude_address.is_empty() {
            vec![
                IpPrefix::v4(Ipv4Addr::new(0, 0, 0, 0), 1),
                IpPrefix::v4(Ipv4Addr::new(128, 0, 0, 0), 1),
            ]
        } else if options.auto_route || options.strict_route {
            vec![IpPrefix::v4(Ipv4Addr::UNSPECIFIED, 0)]
        } else {
            Vec::new()
        };

        if options.inet4_route_exclude_address.is_empty() {
            base_v4
        } else {
            let mut set = IpSetV4::new();
            for p in base_v4 {
                set.add_prefix(p);
            }
            for ex in &options.inet4_route_exclude_address {
                set.remove_prefix(*ex);
            }
            set.prefixes()
        }
    } else {
        Vec::new()
    };

    let v6 = if enable_v6 {
        let base_v6: Vec<IpPrefix> = if !options.inet6_route_address.is_empty() {
            options.inet6_route_address.clone()
        } else if options.strict_route && options.inet6_route_exclude_address.is_empty() {
            vec![
                IpPrefix::v6(Ipv6Addr::UNSPECIFIED, 1),
                IpPrefix::v6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0), 1),
            ]
        } else if options.auto_route || options.strict_route {
            vec![IpPrefix::v6(Ipv6Addr::UNSPECIFIED, 0)]
        } else {
            Vec::new()
        };

        if options.inet6_route_exclude_address.is_empty() {
            base_v6
        } else {
            let mut set = IpSetV6::new();
            for p in base_v6 {
                set.add_prefix(p);
            }
            for ex in &options.inet6_route_exclude_address {
                set.remove_prefix(*ex);
            }
            set.prefixes()
        }
    } else {
        Vec::new()
    };

    (v4, v6)
}

/// Computes OS-specific `(inet4_routes, inet6_routes)` mirroring `Options.BuildAutoRouteRanges`
/// in `tun_rules.go` 1:1 (including Darwin's 8 sub-ranges when `!under_network_extension` and
/// interface subnet routes).
pub fn route_prefixes_for_os(
    options: &Options,
    os: TargetOs,
    under_network_extension: bool,
) -> (Vec<IpPrefix>, Vec<IpPrefix>) {
    let is_darwin = matches!(os, TargetOs::Darwin);
    let use_sub_ranges = is_darwin && !under_network_extension;

    let v4 = if !options.inet4_address.is_empty() {
        let mut inet4_ranges = Vec::new();
        if !options.inet4_route_address.is_empty() {
            inet4_ranges.extend_from_slice(&options.inet4_route_address);
            if is_darwin {
                for address in &options.inet4_address {
                    if address.bits() < 32 {
                        inet4_ranges.push(address.masked());
                    }
                }
            }
        } else if options.auto_route {
            if use_sub_ranges {
                inet4_ranges.extend_from_slice(&DARWIN_IPV4_SUB_RANGES);
            } else {
                inet4_ranges.push(IpPrefix::v4(Ipv4Addr::UNSPECIFIED, 0));
            }
        } else if is_darwin {
            for address in &options.inet4_address {
                if address.bits() < 32 {
                    inet4_ranges.push(address.masked());
                }
            }
        }

        if options.inet4_route_exclude_address.is_empty() {
            inet4_ranges
        } else {
            let mut set = IpSetV4::new();
            for r in inet4_ranges {
                set.add_prefix(r);
            }
            for ex in &options.inet4_route_exclude_address {
                set.remove_prefix(*ex);
            }
            set.prefixes()
        }
    } else {
        Vec::new()
    };

    let v6 = if !options.inet6_address.is_empty() {
        let mut inet6_ranges = Vec::new();
        if !options.inet6_route_address.is_empty() {
            inet6_ranges.extend_from_slice(&options.inet6_route_address);
            if is_darwin {
                for address in &options.inet6_address {
                    // Matches `if address.Bits() < 32` in `tun_rules.go` lines 167 & 189.
                    if address.bits() < 32 {
                        inet6_ranges.push(address.masked());
                    }
                }
            }
        } else if options.auto_route {
            if use_sub_ranges {
                inet6_ranges.extend_from_slice(&DARWIN_IPV6_SUB_RANGES);
            } else {
                inet6_ranges.push(IpPrefix::v6(Ipv6Addr::UNSPECIFIED, 0));
            }
        } else if is_darwin {
            for address in &options.inet6_address {
                if address.bits() < 32 {
                    inet6_ranges.push(address.masked());
                }
            }
        }

        if options.inet6_route_exclude_address.is_empty() {
            inet6_ranges
        } else {
            let mut set = IpSetV6::new();
            for r in inet6_ranges {
                set.add_prefix(r);
            }
            for ex in &options.inet6_route_exclude_address {
                set.remove_prefix(*ex);
            }
            set.prefixes()
        }
    } else {
        Vec::new()
    };

    (v4, v6)
}

/// Mirrors `(o *Options) BuildAutoRouteRanges(underNetworkExtension bool) ([]netip.Prefix, error)`
/// in `tun_rules.go` for the current host OS.
pub fn build_auto_route_ranges(
    options: &Options,
    under_network_extension: bool,
) -> Result<Vec<IpPrefix>> {
    build_auto_route_ranges_for_os(options, TargetOs::current(), under_network_extension)
}

/// Mirrors `Options.BuildAutoRouteRanges` parameterized by `TargetOs`.
pub fn build_auto_route_ranges_for_os(
    options: &Options,
    os: TargetOs,
    under_network_extension: bool,
) -> Result<Vec<IpPrefix>> {
    let (mut v4, v6) = route_prefixes_for_os(options, os, under_network_extension);
    v4.extend(v6);
    Ok(v4)
}

// ============================================================================
// UID Range Operations & Android Rule Builders (`tun_rules.go:22-105`)
// ============================================================================

/// Merges overlapping or adjacent [`UidRange`]s into sorted disjoint ranges (`ranges.Merge`).
pub fn merge_uid_ranges(ranges: &[UidRange]) -> Vec<UidRange> {
    let mut set = IpSetV4::new();
    for r in ranges {
        if r.start <= r.end {
            set.add_range(r.start, r.end);
        }
    }
    set.intervals
        .into_iter()
        .map(|(start, end)| UidRange::new(start, end))
        .collect()
}

/// Subtracts `exclude` from `include` (`ranges.Exclude`).
pub fn exclude_uid_ranges(include: &[UidRange], exclude: &[UidRange]) -> Vec<UidRange> {
    let mut set = IpSetV4::new();
    for r in include {
        if r.start <= r.end {
            set.add_range(r.start, r.end);
        }
    }
    for r in exclude {
        if r.start <= r.end {
            set.remove_range(r.start, r.end);
        }
    }
    set.intervals
        .into_iter()
        .map(|(start, end)| UidRange::new(start, end))
        .collect()
}

/// Computes the complement of `ranges` within `[range_start, range_end]` (`ranges.Revert`).
pub fn revert_uid_ranges(range_start: u32, range_end: u32, ranges: &[UidRange]) -> Vec<UidRange> {
    let mut set = IpSetV4::new();
    set.add_range(range_start, range_end);
    for r in ranges {
        if r.start <= r.end {
            set.remove_range(r.start, r.end);
        }
    }
    set.intervals
        .into_iter()
        .map(|(start, end)| UidRange::new(start, end))
        .collect()
}

/// Computes excluded UID ranges from `include_uid` and `exclude_uid` (`tun_rules.go:ExcludedRanges`).
pub fn excluded_ranges(options: &Options) -> Vec<UidRange> {
    build_excluded_ranges(&options.include_uid, &options.exclude_uid)
}

/// Mirrors `buildExcludedRanges` in `tun_rules.go`.
pub fn build_excluded_ranges(
    include_ranges: &[UidRange],
    exclude_ranges: &[UidRange],
) -> Vec<UidRange> {
    if !include_ranges.is_empty() {
        let filtered = exclude_uid_ranges(include_ranges, exclude_ranges);
        revert_uid_ranges(0, USER_END, &filtered)
    } else {
        merge_uid_ranges(exclude_ranges)
    }
}

fn dedup_preserve_order<T: PartialEq + Clone>(items: &mut Vec<T>) {
    let mut out = Vec::with_capacity(items.len());
    for item in items.drain(..) {
        if !out.contains(&item) {
            out.push(item);
        }
    }
    *items = out;
}

/// Populates `options.include_uid` and `options.exclude_uid` from Android multi-user and
/// package rules, mirroring `(o *Options) BuildAndroidRules` in `tun_rules.go`.
pub fn build_android_rules(options: &mut Options, package_manager: &dyn PackageManager) {
    let mut include_user: Vec<u32> = Vec::new();
    if !options.include_android_user.is_empty() {
        options.include_android_user.sort_unstable();
        options.include_android_user.dedup();
        let mut user_include_ranges = Vec::with_capacity(options.include_android_user.len());
        for &android_user in &options.include_android_user {
            if android_user < 0 {
                continue;
            }
            let u = android_user as u32;
            include_user.push(u);
            let start = u.saturating_mul(ANDROID_USER_RANGE);
            let end = (u + 1).saturating_mul(ANDROID_USER_RANGE).saturating_sub(1);
            user_include_ranges.push(UidRange::new(start, end));
        }
        let reverted = revert_uid_ranges(0, USER_END, &user_include_ranges);
        options.exclude_uid.extend(reverted);
    }

    if include_user.is_empty() {
        if let Ok(entries) = fs::read_dir("/data/user") {
            for entry in entries.flatten() {
                if let Ok(name) = entry.file_name().into_string() {
                    if let Ok(uid) = name.parse::<u32>() {
                        include_user.push(uid);
                    }
                }
            }
        }
    }
    if include_user.is_empty() {
        include_user.push(0);
    }

    if !options.include_package.is_empty() {
        dedup_preserve_order(&mut options.include_package);
        for package_name in &options.include_package {
            if let Some(shared_id) = package_manager.id_by_shared_package(package_name) {
                for &u in &include_user {
                    options
                        .include_uid
                        .push(UidRange::single(shared_id + u * ANDROID_USER_RANGE));
                }
                continue;
            }
            if let Some(user_id) = package_manager.id_by_package(package_name) {
                for &u in &include_user {
                    options
                        .include_uid
                        .push(UidRange::single(user_id + u * ANDROID_USER_RANGE));
                }
                continue;
            }
            options
                .logger
                .debug(&format!("package to include not found: {package_name}"));
        }
    }

    if !options.exclude_package.is_empty() {
        dedup_preserve_order(&mut options.exclude_package);
        for package_name in &options.exclude_package {
            let mut matched = false;
            if let Some(shared_id) = package_manager.id_by_shared_package(package_name) {
                for &u in &include_user {
                    options
                        .exclude_uid
                        .push(UidRange::single(shared_id + u * ANDROID_USER_RANGE));
                }
                matched = true;
            }
            if let Some(user_id) = package_manager.id_by_package(package_name) {
                for &u in &include_user {
                    options
                        .exclude_uid
                        .push(UidRange::single(user_id + u * ANDROID_USER_RANGE));
                }
                matched = true;
            }
            if !matched {
                options
                    .logger
                    .debug(&format!("package to exclude not found: {package_name}"));
            }
        }
    }
}
