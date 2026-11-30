use std::net::IpAddr;
use std::sync::Arc;

use crate::addr::IpPrefix;
use crate::error::Result;

/// Network interface descriptor mirroring `sing/common/control.Interface`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetInterface {
    pub index: u32,
    pub mtu: u32,
    pub name: String,
    pub hardware_addr: Option<[u8; 6]>,
    pub flags: u32,
    pub addresses: Vec<IpPrefix>,
}

impl NetInterface {
    pub const FLAG_UP: u32 = 1 << 0;
    pub const FLAG_BROADCAST: u32 = 1 << 1;
    pub const FLAG_LOOPBACK: u32 = 1 << 2;
    pub const FLAG_POINT_TO_POINT: u32 = 1 << 3;
    pub const FLAG_MULTICAST: u32 = 1 << 4;
    pub const FLAG_RUNNING: u32 = 1 << 5;

    pub fn is_up(&self) -> bool {
        self.flags & Self::FLAG_UP != 0
    }

    pub fn is_loopback(&self) -> bool {
        self.flags & Self::FLAG_LOOPBACK != 0
    }
}

/// Interface lookup abstraction mirroring `sing/common/control.InterfaceFinder`.
pub trait InterfaceFinder: Send + Sync {
    fn update(&self) -> Result<()> {
        Ok(())
    }

    fn interfaces(&self) -> Result<Vec<NetInterface>>;

    fn by_name(&self, name: &str) -> Option<NetInterface> {
        self.interfaces()
            .ok()?
            .into_iter()
            .find(|iface| iface.name == name)
    }

    fn by_index(&self, index: u32) -> Option<NetInterface> {
        self.interfaces()
            .ok()?
            .into_iter()
            .find(|iface| iface.index == index)
    }

    fn by_addr(&self, addr: IpAddr) -> Option<NetInterface> {
        self.interfaces().ok()?.into_iter().find(|iface| {
            iface
                .addresses
                .iter()
                .any(|p| p.addr() == addr || p.contains(addr))
        })
    }
}

/// Default OS-backed `InterfaceFinder` using `getifaddrs` on Unix.
#[derive(Clone, Debug, Default)]
pub struct SystemInterfaceFinder;

impl InterfaceFinder for SystemInterfaceFinder {
    fn interfaces(&self) -> Result<Vec<NetInterface>> {
        os_list_interfaces()
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn os_list_interfaces() -> Result<Vec<NetInterface>> {
    use std::collections::BTreeMap;
    use std::ffi::CStr;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::ptr;

    let mut ifap: *mut libc::ifaddrs = ptr::null_mut();
    // SAFETY: `getifaddrs` initializes `ifap` on return 0 and must be freed via `freeifaddrs`.
    let rc = unsafe { libc::getifaddrs(&mut ifap) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }

    struct Guard(*mut libc::ifaddrs);
    impl Drop for Guard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: pointer came from a successful `getifaddrs`.
                unsafe { libc::freeifaddrs(self.0) };
            }
        }
    }
    let _guard = Guard(ifap);

    let mut by_name: BTreeMap<String, NetInterface> = BTreeMap::new();
    let mut cur = ifap;
    while !cur.is_null() {
        // SAFETY: `cur` is a valid node in the linked list returned by `getifaddrs`.
        let ifa = unsafe { &*cur };
        if !ifa.ifa_name.is_null() {
            // SAFETY: `ifa_name` is a valid NUL-terminated C string.
            let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
                .to_string_lossy()
                .into_owned();
            let raw_flags = ifa.ifa_flags as i32;
            let mut flags = 0u32;
            if raw_flags & libc::IFF_UP != 0 {
                flags |= NetInterface::FLAG_UP;
            }
            if raw_flags & libc::IFF_BROADCAST != 0 {
                flags |= NetInterface::FLAG_BROADCAST;
            }
            if raw_flags & libc::IFF_LOOPBACK != 0 {
                flags |= NetInterface::FLAG_LOOPBACK;
            }
            if raw_flags & libc::IFF_POINTOPOINT != 0 {
                flags |= NetInterface::FLAG_POINT_TO_POINT;
            }
            if raw_flags & libc::IFF_MULTICAST != 0 {
                flags |= NetInterface::FLAG_MULTICAST;
            }
            if raw_flags & libc::IFF_RUNNING != 0 {
                flags |= NetInterface::FLAG_RUNNING;
            }

            let entry = by_name.entry(name.clone()).or_insert_with(|| {
                // SAFETY: `ifa_name` is valid NUL-terminated string.
                let idx = unsafe { libc::if_nametoindex(ifa.ifa_name) };
                NetInterface {
                    index: idx,
                    mtu: 1500,
                    name,
                    hardware_addr: None,
                    flags,
                    addresses: Vec::new(),
                }
            });
            entry.flags |= flags;

            if !ifa.ifa_addr.is_null() {
                // SAFETY: `ifa_addr` non-null; read `sa_family`.
                let family = unsafe { (*ifa.ifa_addr).sa_family } as i32;
                if family == libc::AF_INET {
                    // SAFETY: `sa_family == AF_INET` guarantees `sockaddr_in`.
                    let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    let bits = if !ifa.ifa_netmask.is_null() {
                        // SAFETY: netmask for AF_INET is `sockaddr_in`.
                        let mask_sin = unsafe { &*(ifa.ifa_netmask as *const libc::sockaddr_in) };
                        u32::from_be(mask_sin.sin_addr.s_addr).leading_ones() as u8
                    } else {
                        32
                    };
                    entry.addresses.push(IpPrefix::v4(ip, bits.min(32)));
                } else if family == libc::AF_INET6 {
                    // SAFETY: `sa_family == AF_INET6` guarantees `sockaddr_in6`.
                    let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                    let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                    let bits = if !ifa.ifa_netmask.is_null() {
                        // SAFETY: netmask for AF_INET6 is `sockaddr_in6`.
                        let mask_sin6 = unsafe { &*(ifa.ifa_netmask as *const libc::sockaddr_in6) };
                        u128::from_be_bytes(mask_sin6.sin6_addr.s6_addr).leading_ones() as u8
                    } else {
                        128
                    };
                    entry.addresses.push(IpPrefix::v6(ip, bits.min(128)));
                }
                #[cfg(any(target_os = "macos", target_os = "ios"))]
                if family == libc::AF_LINK {
                    // SAFETY: AF_LINK on Darwin corresponds to `sockaddr_dl`.
                    let sdl = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_dl) };
                    if sdl.sdl_alen == 6 {
                        let base = sdl.sdl_data.as_ptr() as *const u8;
                        // SAFETY: `sdl_nlen + 6` lies within `sockaddr_dl` link-layer address.
                        let mac_slice = unsafe {
                            std::slice::from_raw_parts(base.add(sdl.sdl_nlen as usize), 6)
                        };
                        let mut mac = [0u8; 6];
                        mac.copy_from_slice(mac_slice);
                        entry.hardware_addr = Some(mac);
                    }
                }
            }
        }
        cur = ifa.ifa_next;
    }

    Ok(by_name.into_values().collect())
}

#[cfg(not(unix))]
fn os_list_interfaces() -> Result<Vec<NetInterface>> {
    Ok(Vec::new())
}

/// Structured logger trait mirroring `sing/common/logger.Logger`.
pub trait Logger: Send + Sync {
    fn trace(&self, _msg: &str) {}
    fn debug(&self, _msg: &str) {}
    fn info(&self, _msg: &str) {}
    fn warn(&self, _msg: &str) {}
    fn error(&self, _msg: &str) {}
}

#[derive(Clone, Copy, Debug, Default)]
pub struct NoopLogger;

impl Logger for NoopLogger {}

#[derive(Clone, Copy, Debug, Default)]
pub struct StderrLogger;

impl Logger for StderrLogger {
    fn debug(&self, msg: &str) {
        eprintln!("[DEBUG] {msg}");
    }
    fn info(&self, msg: &str) {
        eprintln!("[INFO] {msg}");
    }
    fn warn(&self, msg: &str) {
        eprintln!("[WARN] {msg}");
    }
    fn error(&self, msg: &str) {
        eprintln!("[ERROR] {msg}");
    }
}

pub fn default_logger() -> Arc<dyn Logger> {
    Arc::new(NoopLogger)
}

pub fn default_interface_finder() -> Arc<dyn InterfaceFinder> {
    Arc::new(SystemInterfaceFinder)
}
