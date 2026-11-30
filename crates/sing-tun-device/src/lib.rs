//! `sing-tun-device`: Pure-Rust cross-platform TUN device backends (`darwin`, `linux`, `windows`),
//! `MemoryTun` + `OutboundQueue` + `VirtualWire`, route prefix & UID rule builders, address-conflict
//! reclamation, and Virtio software GSO/GRO offload.

pub mod darwin;
pub mod linux;
pub mod memory;
pub mod offload;
pub mod read_error;
pub mod rules;
pub mod virtual_wire;
pub mod windows;

use sing_tun_core::{Options, Result, Tun};

/// Platform packet front header offset (`4` on macOS/iOS for BSD UTUN family header, `0` elsewhere).
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub const PACKET_OFFSET: usize = darwin::DARWIN_PACKET_OFFSET;

/// Platform packet front header offset (`4` on macOS/iOS for BSD UTUN family header, `0` elsewhere).
#[cfg(not(any(target_os = "macos", target_os = "ios")))]
pub const PACKET_OFFSET: usize = 0;

/// Platform Virtio offload header offset (`10` on Linux/Android, `0` elsewhere).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub const OFFLOAD_OFFSET: usize = offload::VIRTIO_NET_HDR_LEN;

/// Platform Virtio offload header offset (`10` on Linux/Android, `0` elsewhere).
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub const OFFLOAD_OFFSET: usize = 0;

// Re-export primary public types and helpers at the crate root.
pub use memory::{
    DequeueCallback, MemoryTun, MemoryTunOptions, OutboundClass, OutboundHandler, OutboundQueue,
    RouteFunc, WeakMemoryTun, MEMORY_TUN_DEFAULT_BATCH_SIZE, MEMORY_TUN_MAX_PACKET_SIZE,
};
pub use offload::{
    gso_split, parse_virtio_read, segment_gso_packet, segment_virtio_frame, GroFlags, GroTable,
    GsoOptions, GsoType, OffloadError, VirtioNetHdr, FLAGS_DATA_VALID, FLAGS_NEEDS_CSUM, GSO_ECN,
    GSO_MAX_SIZE, GSO_NONE, GSO_TCPV4, GSO_TCPV6, GSO_UDP, GSO_UDP_L4, IDEAL_BATCH_SIZE,
    VIRTIO_NET_HDR_LEN,
};
pub use read_error::{is_recoverable_io_error, is_recoverable_read_error, ReadRetry};
pub use rules::{
    build_android_rules, build_auto_route_ranges, build_auto_route_ranges_for_os,
    build_excluded_ranges, exclude_uid_ranges, excluded_ranges, merge_uid_ranges,
    revert_uid_ranges, route_prefixes, route_prefixes_for_os, IpSetV4, IpSetV6, PackageManager,
    ANDROID_USER_RANGE, USER_END,
};
pub use virtual_wire::{
    VirtualWire, VirtualWireConfig, VirtualWireStats, WireDirection, WireFilterFunc,
};
pub use windows::{
    apply_addresses_resolving_conflicts, conflicting_addresses, generate_guid_by_device_name,
    resolve_address_conflicts, AddressHolder, Guid,
};

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub use darwin::NativeDarwinTun;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use linux::{cleanup_leftovers, NativeLinuxTun};

#[cfg(target_os = "windows")]
pub use windows::NativeWindowsTun;

/// Constructs a platform-native [`Tun`] device from `options` (`tun.New(options Options) (Tun, error)`),
/// dispatching by target OS and `options.file_descriptor > 0`.
pub fn new_tun(options: Options) -> Result<Box<dyn Tun>> {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        let tun = darwin::NativeDarwinTun::new(options)?;
        Ok(Box::new(tun))
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let tun = linux::NativeLinuxTun::new(options)?;
        Ok(Box::new(tun))
    }

    #[cfg(target_os = "windows")]
    {
        let tun = windows::NativeWindowsTun::new(options)?;
        Ok(Box::new(tun))
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "linux",
        target_os = "android",
        target_os = "windows"
    )))]
    {
        let _ = options;
        Err(sing_tun_core::TunError::Unsupported("native tun"))
    }
}
