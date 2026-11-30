//! Linux / Android TUN backend, Netlink wire protocol codecs, and policy routing rule builders.

pub mod netlink;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod device;

pub use netlink::{
    build_linux_policy_rules, build_linux_routes, LinuxPolicyRule, LinuxRoute, LINUX_AF_INET,
    LINUX_AF_INET6,
};

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use device::{cleanup_leftovers, exec_in_netns, NativeLinuxTun};
