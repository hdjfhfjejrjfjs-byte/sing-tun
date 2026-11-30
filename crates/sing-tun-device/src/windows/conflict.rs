//! Cross-platform tunnel IP address conflict detection and stale disconnected-adapter reclamation
//! (`h_address_conflict.go`, `h_address_conflict_windows.go`, `h_address_conflict_test.go`).

use std::collections::HashSet;
use std::net::IpAddr;

use sing_tun_core::{IpPrefix, Logger, Result, TunError};

/// Normalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d` -> `a.b.c.d`),
/// mirroring Go's `netip.Addr.Unmap()`.
#[inline]
pub fn unmap_ip(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Describes an address currently assigned to another network interface (`h_address_conflict.go:addressHolder`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressHolder<Id = u64> {
    pub id: Id,
    pub interface: String,
    pub up: bool,
    pub prefix: IpPrefix,
}

impl AddressHolder<u64> {
    pub fn new(interface: impl Into<String>, up: bool, prefix: IpPrefix) -> Self {
        Self {
            id: 0,
            interface: interface.into(),
            up,
            prefix,
        }
    }
}

impl<Id> AddressHolder<Id> {
    pub fn with_id(id: Id, interface: impl Into<String>, up: bool, prefix: IpPrefix) -> Self {
        Self {
            id,
            interface: interface.into(),
            up,
            prefix,
        }
    }
}

/// Partitions `holders` whose IP matches any address in `addresses` into `(stale_indices, live_indices)`
/// (`h_address_conflict.go:conflictingAddresses`).
///
/// - `stale` (`!holder.up`): disconnected/down interfaces whose stale addresses can be reclaimed.
/// - `live` (`holder.up`): active interfaces currently holding the address.
pub fn conflicting_addresses<Id>(
    addresses: &[IpPrefix],
    holders: &[AddressHolder<Id>],
) -> (Vec<usize>, Vec<usize>) {
    let wanted: HashSet<IpAddr> = addresses.iter().map(|p| unmap_ip(p.addr())).collect();
    let mut stale = Vec::new();
    let mut live = Vec::new();

    for (i, holder) in holders.iter().enumerate() {
        if !wanted.contains(&unmap_ip(holder.prefix.addr())) {
            continue;
        }
        if holder.up {
            live.push(i);
        } else {
            stale.push(i);
        }
    }
    (stale, live)
}

/// Resolves tunnel IP address conflicts against `holders` (`h_address_conflict_windows.go`):
/// - Reclaims addresses held by down/disconnected (`!up`) adapters via `reclaim_stale`.
/// - Returns `Err(TunError::AddressConflict { addr, interface })` naming the active (`up`)
///   interface if any active interface holds one of `addresses`.
/// - Otherwise returns `Ok(reclaimed_count)`.
pub fn resolve_address_conflicts<Id, F>(
    addresses: &[IpPrefix],
    holders: &[AddressHolder<Id>],
    logger: Option<&dyn Logger>,
    mut reclaim_stale: F,
) -> Result<usize>
where
    F: FnMut(&AddressHolder<Id>) -> Result<()>,
{
    let (stale, live) = conflicting_addresses(addresses, holders);
    for &idx in &stale {
        let holder = &holders[idx];
        if let Some(log) = logger {
            log.warn(&format!(
                "removing the stale address {} from the disconnected interface {}",
                holder.prefix, holder.interface
            ));
        }
        let _ = reclaim_stale(holder);
    }
    if let Some(&first_live) = live.first() {
        let holder = &holders[first_live];
        return Err(TunError::AddressConflict {
            addr: unmap_ip(holder.prefix.addr()),
            interface: holder.interface.clone(),
        });
    }
    Ok(stale.len())
}

/// Executes an address-assignment operation `set_addresses` with full stale-adapter reclamation
/// and retry on `already_exists` (`h_address_conflict_windows.go:setIPAddresses`).
pub fn apply_addresses_resolving_conflicts<Id, SetFn, IsExistsFn, ListFn, ReclaimFn>(
    addresses: &[IpPrefix],
    logger: Option<&dyn Logger>,
    mut set_addresses: SetFn,
    is_already_exists: IsExistsFn,
    mut list_holders: ListFn,
    mut reclaim_stale: ReclaimFn,
) -> Result<()>
where
    SetFn: FnMut(&[IpPrefix]) -> Result<()>,
    IsExistsFn: Fn(&TunError) -> bool,
    ListFn: FnMut() -> Result<Vec<AddressHolder<Id>>>,
    ReclaimFn: FnMut(&AddressHolder<Id>) -> Result<()>,
{
    let initial_err = match set_addresses(addresses) {
        Ok(()) => return Ok(()),
        Err(err) => {
            if !is_already_exists(&err) {
                return Err(err);
            }
            err
        }
    };

    let Ok(holders) = list_holders() else {
        return Err(initial_err);
    };

    let (stale, live) = conflicting_addresses(addresses, &holders);
    for &idx in &stale {
        let holder = &holders[idx];
        if let Some(log) = logger {
            log.warn(&format!(
                "removing the stale address {} from the disconnected interface {}",
                holder.prefix, holder.interface
            ));
        }
        let _ = reclaim_stale(holder);
    }

    let mut latest_err = initial_err;
    if !stale.is_empty() {
        match set_addresses(addresses) {
            Ok(()) => return Ok(()),
            Err(retry_err) => {
                if !is_already_exists(&retry_err) {
                    return Err(retry_err);
                }
                latest_err = retry_err;
            }
        }
    }

    if let Some(&first_live) = live.first() {
        let holder = &holders[first_live];
        return Err(TunError::AddressConflict {
            addr: unmap_ip(holder.prefix.addr()),
            interface: holder.interface.clone(),
        });
    }

    Err(latest_err)
}
