use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};

use parking_lot::Mutex;
use sing_tun_core::{IpPrefix, Logger, TunError};
use sing_tun_device::windows::md5_digest;
use sing_tun_device::{
    apply_addresses_resolving_conflicts, conflicting_addresses, generate_guid_by_device_name,
    resolve_address_conflicts, AddressHolder,
};

fn p(s: &str) -> IpPrefix {
    s.parse().expect("valid prefix")
}

struct CapturingLogger {
    warnings: Mutex<Vec<String>>,
}

impl CapturingLogger {
    fn new() -> Self {
        Self {
            warnings: Mutex::new(Vec::new()),
        }
    }
}

impl Logger for CapturingLogger {
    fn warn(&self, msg: &str) {
        self.warnings.lock().push(msg.to_string());
    }
}

/// Exact parity with `TestH_ConflictingAddresses` in `h_address_conflict_test.go`!
#[test]
fn test_h_conflicting_addresses_parity() {
    let addresses = vec![p("172.19.0.1/28"), p("fdfe:dcba:9876::1/126")];
    let holders = vec![
        AddressHolder::new("Ethernet", true, p("192.168.1.10/24")),
        AddressHolder::new("tun0", false, p("172.19.0.1/30")),
        AddressHolder::new("other-vpn", true, p("fdfe:dcba:9876::1/64")),
        AddressHolder::new("Wi-Fi", false, p("172.19.0.2/28")),
    ];

    let (stale, live) = conflicting_addresses(&addresses, &holders);
    assert_eq!(stale.len(), 1);
    assert_eq!(holders[stale[0]].interface, "tun0");
    assert_eq!(live.len(), 1);
    assert_eq!(holders[live[0]].interface, "other-vpn");

    // `resolve_address_conflicts` reclaims `tun0` AND returns `TunError::AddressConflict` naming `other-vpn`!
    let logger = CapturingLogger::new();
    let mut reclaimed = Vec::new();
    let err = resolve_address_conflicts(&addresses, &holders, Some(&logger), |h| {
        reclaimed.push(h.interface.clone());
        Ok(())
    })
    .expect_err("must fail because active interface other-vpn holds fdfe:dcba:9876::1");

    assert_eq!(reclaimed, vec!["tun0".to_string()]);
    assert_eq!(logger.warnings.lock().len(), 1);
    assert!(logger.warnings.lock()[0].contains("tun0"));

    match err {
        TunError::AddressConflict { addr, interface } => {
            assert_eq!(addr, "fdfe:dcba:9876::1".parse::<IpAddr>().unwrap());
            assert_eq!(interface, "other-vpn");
        }
        other => panic!("expected TunError::AddressConflict, got {other:?}"),
    }
}

#[test]
fn resolve_address_conflicts_succeeds_after_reclaiming_disconnected_adapter() {
    let addresses = vec![p("172.19.0.1/30")];
    let stale_holders = Mutex::new(vec![
        AddressHolder::with_id(42u64, "stale-wintun", false, p("172.19.0.1/30")),
        AddressHolder::with_id(99u64, "Ethernet", true, p("192.168.1.50/24")),
    ]);

    let attempts = AtomicUsize::new(0);
    apply_addresses_resolving_conflicts(
        &addresses,
        None,
        |_addrs| {
            attempts.fetch_add(1, Ordering::SeqCst);
            let holders = stale_holders.lock();
            if holders
                .iter()
                .any(|h| h.prefix.addr() == addresses[0].addr())
            {
                Err(TunError::Io(io::Error::from_raw_os_error(5010)))
            } else {
                Ok(())
            }
        },
        |err| matches!(err, TunError::Io(e) if e.raw_os_error() == Some(5010)),
        || Ok(stale_holders.lock().clone()),
        |holder| {
            stale_holders.lock().retain(|h| h.id != holder.id);
            Ok(())
        },
    )
    .expect("retry must succeed after reclaiming stale disconnected adapter");

    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(stale_holders.lock().len(), 1);
    assert_eq!(stale_holders.lock()[0].interface, "Ethernet");
}

#[test]
fn deterministic_wintun_guid_and_rfc1321_md5_vectors() {
    // RFC 1321 test vectors
    assert_eq!(
        md5_digest(b""),
        [
            0xd4, 0x1d, 0x8c, 0xd9, 0x8f, 0x00, 0xb2, 0x04, 0xe9, 0x80, 0x09, 0x98, 0xec, 0xf8,
            0x42, 0x7e
        ]
    );
    assert_eq!(
        md5_digest(b"abc"),
        [
            0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0, 0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1,
            0x7f, 0x72
        ]
    );

    let g1 = generate_guid_by_device_name("sing-tun0");
    let g2 = generate_guid_by_device_name("sing-tun0");
    let g3 = generate_guid_by_device_name("sing-tun1");
    assert_eq!(g1, g2);
    assert_ne!(g1, g3);
}
