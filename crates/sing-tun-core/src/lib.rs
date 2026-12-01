//! Core types, options, buffers, and traits for `sing-tun`.

pub mod addr;
pub mod buf;
pub mod error;
pub mod flow;
pub mod iface;
pub mod options;
pub mod traits;

pub use addr::{broadcast_addr, has_next_address, next_ip, IpPrefix, Socksaddr, UidRange};
pub use buf::PacketBuf;
pub use error::{Result, TargetOs, TunError};
pub use flow::{
    FlowAction, FlowCloseReason, FlowHandle, FlowTracker, FlowVerdict, NATFiltering, NATMapping,
    Port, Return, SelectorRange, TrackerFactory,
};
pub use iface::{
    default_interface_finder, default_logger, InterfaceFinder, Logger, NetInterface, NoopLogger,
    StderrLogger, SystemInterfaceFinder,
};
pub use options::{
    calculate_interface_name, calculate_interface_name_with_os, effective_mark,
    effective_mark_for_os, Options, ANDROID_RESERVED_MARK_MASK, DEFAULT_AUTO_REDIRECT_INPUT_MARK,
    DEFAULT_AUTO_REDIRECT_INPUT_MARK_ANDROID, DEFAULT_AUTO_REDIRECT_NFQUEUE,
    DEFAULT_AUTO_REDIRECT_OUTPUT_MARK, DEFAULT_AUTO_REDIRECT_OUTPUT_MARK_ANDROID,
    DEFAULT_AUTO_REDIRECT_RESET_MARK, DEFAULT_AUTO_REDIRECT_RESET_MARK_ANDROID,
    DEFAULT_AUTO_REDIRECT_TPROXY_MARK, DEFAULT_AUTO_REDIRECT_TPROXY_MARK_ANDROID,
    DEFAULT_IPROUTE2_AUTO_REDIRECT_FALLBACK_RULE_INDEX, DEFAULT_IPROUTE2_RULE_INDEX,
    DEFAULT_IPROUTE2_TABLE_INDEX, DNS_MODE_DISABLED, DNS_MODE_HIJACK, DNS_MODE_NATIVE,
};
pub use traits::{
    AutoRedirect, AutoRedirectHandler, AutoRedirectOptions, CallbackToken, CancelToken,
    CloseHandlerFunc, DarwinTUN, DefaultInterfaceMonitor, DefaultInterfaceMonitorOptions,
    DefaultInterfaceUpdateCallback, Handler, LinuxTUN, MemoryPressure, NetworkUpdateCallback,
    NetworkUpdateMonitor, PacketReleaseFunc, PacketWriter, RouteAddressSetFunc, Stack,
    StackOptions, TcpStreamConn, Tun, UdpPacketConn, WinTun, FLAG_ANDROID_VPN_UPDATE,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn test_ip_prefix_preserves_host_and_computes_next_and_broadcast() {
        let p: IpPrefix = "172.19.0.1/30".parse().unwrap();
        assert_eq!(p.addr(), IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)));
        assert_eq!(p.masked(), IpPrefix::v4(Ipv4Addr::new(172, 19, 0, 0), 30));
        assert!(has_next_address(p, 1)); // 172.19.0.2
        assert!(has_next_address(p, 2)); // 172.19.0.3
        assert!(!has_next_address(p, 3)); // 172.19.0.4 outside /30
        assert_eq!(broadcast_addr(&[p]), Some(Ipv4Addr::new(172, 19, 0, 3)));

        let single: IpPrefix = "172.19.0.1/32".parse().unwrap();
        assert!(!has_next_address(single, 1));
        assert_eq!(broadcast_addr(&[single]), None);
        let p2p: IpPrefix = "172.19.0.2/31".parse().unwrap();
        assert_eq!(broadcast_addr(&[p2p]), None);
    }

    #[test]
    fn test_options_dns_and_gateway_parity() {
        let mut opts = Options::default();
        assert_eq!(opts.dns_mode_or_default(), DNS_MODE_DISABLED);
        opts.auto_route = true;
        assert_eq!(opts.dns_mode_or_default(), DNS_MODE_HIJACK);

        opts.inet4_address = vec!["172.19.0.1/30".parse().unwrap()];
        opts.inet6_address = vec!["fdfe:dcba:9876::1/126".parse().unwrap()];

        assert_eq!(
            opts.inet4_dns_address().unwrap(),
            vec![Ipv4Addr::new(172, 19, 0, 2)]
        );
        assert_eq!(
            opts.inet6_dns_address().unwrap(),
            vec!["fdfe:dcba:9876::2".parse::<Ipv6Addr>().unwrap()]
        );

        assert_eq!(
            opts.inet4_gateway_addr_for_os(TargetOs::Linux),
            Ipv4Addr::new(172, 19, 0, 2)
        );
        assert_eq!(
            opts.inet4_gateway_addr_for_os(TargetOs::Darwin),
            Ipv4Addr::new(172, 19, 0, 1)
        );
        assert_eq!(
            opts.inet4_gateway_addr_for_os(TargetOs::Android),
            Ipv4Addr::UNSPECIFIED
        );
        assert_eq!(
            opts.inet4_gateway_addr_for_os(TargetOs::Windows),
            Ipv4Addr::new(172, 19, 0, 2)
        );
    }

    #[test]
    fn test_effective_mark_android_mask() {
        // Reserved bits on Android fall back to Android default
        assert_eq!(
            effective_mark_for_os(
                TargetOs::Android,
                0x2024,
                DEFAULT_AUTO_REDIRECT_OUTPUT_MARK,
                DEFAULT_AUTO_REDIRECT_OUTPUT_MARK_ANDROID
            ),
            DEFAULT_AUTO_REDIRECT_OUTPUT_MARK_ANDROID
        );
        // Clean bit 21-23 mark on Android is preserved
        assert_eq!(
            effective_mark_for_os(
                TargetOs::Android,
                0x0040_0000,
                DEFAULT_AUTO_REDIRECT_OUTPUT_MARK,
                DEFAULT_AUTO_REDIRECT_OUTPUT_MARK_ANDROID
            ),
            0x0040_0000
        );
        // Linux uses custom mark directly
        assert_eq!(
            effective_mark_for_os(
                TargetOs::Linux,
                0x2024,
                DEFAULT_AUTO_REDIRECT_OUTPUT_MARK,
                DEFAULT_AUTO_REDIRECT_OUTPUT_MARK_ANDROID
            ),
            0x2024
        );
    }

    #[test]
    fn test_calculate_interface_name() {
        let existing = vec!["utun0".to_string(), "utun3".to_string(), "en0".to_string()];
        assert_eq!(
            calculate_interface_name_with_os(TargetOs::Darwin, "custom", &existing),
            "utun4"
        );
        let linux_existing = vec!["tun0".to_string(), "tun1".to_string()];
        assert_eq!(
            calculate_interface_name_with_os(TargetOs::Linux, "", &linux_existing),
            "tun2"
        );
    }

    #[test]
    fn test_packet_buf_headroom_and_tail() {
        let mut buf = PacketBuf::with_capacity(20, 64, 16);
        assert_eq!(buf.front_headroom(), 20);
        buf.write_slice(b"hello");
        assert_eq!(buf.as_slice(), b"hello");
        let hdr = buf.extend_header(4);
        hdr.copy_from_slice(b"TCP:");
        assert_eq!(buf.as_slice(), b"TCP:hello");
        buf.advance(4);
        assert_eq!(buf.as_slice(), b"hello");
    }
}
