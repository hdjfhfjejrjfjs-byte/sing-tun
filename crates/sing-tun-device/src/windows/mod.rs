//! Windows TUN device (`wintun.dll` + `iphlpapi.dll` + WFP `fwpuclnt.dll`) and cross-platform
//! address-conflict resolution and deterministic GUID helpers.

pub mod conflict;
pub mod guid;

#[cfg(target_os = "windows")]
pub mod sys;

#[cfg(target_os = "windows")]
pub mod device;

pub use conflict::{
    apply_addresses_resolving_conflicts, conflicting_addresses, resolve_address_conflicts,
    unmap_ip, AddressHolder,
};
pub use guid::{generate_guid_by_device_name, md5_digest, Guid};

#[cfg(target_os = "windows")]
pub use device::{NativeWindowsTun, TUNNEL_TYPE, WINTUN_DLL_BYTES};
