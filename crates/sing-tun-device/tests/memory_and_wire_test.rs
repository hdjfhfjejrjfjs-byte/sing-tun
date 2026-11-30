use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Duration;

use sing_tun_core::{DarwinTUN, PacketBuf, Tun, TunError};
use sing_tun_device::{
    is_recoverable_read_error, MemoryTun, MemoryTunOptions, OutboundClass, ReadRetry, VirtualWire,
    VirtualWireConfig, WireDirection,
};

#[test]
fn memory_tun_concurrent_batch_io_backpressure_mtu_and_close_wakeup() {
    let (out_tx, out_rx) = mpsc::channel::<Vec<Vec<u8>>>();
    let batch_size = 8usize; // inbound ring capacity = 4 * 8 = 32 packets

    let mem = Arc::new(MemoryTun::new(MemoryTunOptions {
        mtu: 1400,
        headroom: 16,
        rear_space: 8,
        batch_size,
        outbound: Some(Arc::new(move |pkts| {
            let vecs: Vec<Vec<u8>> = pkts.into_iter().map(|b| b.as_slice().to_vec()).collect();
            let _ = out_tx.send(vecs);
        })),
        route: None,
        attached: true,
    }));

    assert_eq!(mem.name().unwrap(), "memory");
    assert_eq!(mem.mtu(), 1400);
    mem.update_mtu(9000);
    assert_eq!(mem.mtu(), 9000);

    // 1. Fill inbound ring beyond capacity (32) with non-blocking `write_packets`:
    let initial_packets: Vec<Vec<u8>> = (0u8..40).map(|i| vec![i; 32]).collect();
    let accepted = mem.write_packets(&initial_packets).unwrap();
    assert_eq!(accepted, 4 * batch_size);

    // 2. Spawn a producer using `wait_write_packets` while inbound ring is full -> must block on backpressure!
    let mem_writer = Arc::clone(&mem);
    let writer_finished = Arc::new(AtomicBool::new(false));
    let writer_finished_clone = Arc::clone(&writer_finished);
    let writer_handle = thread::spawn(move || {
        let more: Vec<Vec<u8>> = (100u8..120).map(|i| vec![i; 24]).collect();
        mem_writer.wait_write_packets(&more).unwrap();
        writer_finished_clone.store(true, Ordering::Release);
    });

    thread::sleep(Duration::from_millis(25));
    assert!(
        !writer_finished.load(Ordering::Acquire),
        "wait_write_packets must block while inbound ring is full"
    );

    // Drain all 32 + 20 = 52 packets and verify headroom/rear_space and ordering!
    let mut drained = Vec::new();
    while drained.len() < 52 {
        let batch = mem.read_inbound_batch(16, 20, 12).unwrap();
        if batch.is_empty() {
            mem.wait_inbound(Some(Duration::from_millis(200))).unwrap();
            continue;
        }
        for b in batch {
            assert!(b.front_headroom() >= 20);
            assert!(b.rear_space() >= 12);
            drained.push(b.as_slice()[0]);
        }
    }
    writer_handle.join().unwrap();
    assert!(writer_finished.load(Ordering::Acquire));
    assert_eq!(drained.len(), 52);
    assert_eq!(&drained[..32], &(0u8..32).collect::<Vec<u8>>()[..]);
    assert_eq!(&drained[32..], &(100u8..120).collect::<Vec<u8>>()[..]);

    // 3. Test OutboundQueue multi-class delivery + dequeue callbacks:
    let dequeued_bytes = Arc::new(AtomicUsize::new(0));
    for i in 0..10u8 {
        let mut p = mem.new_outbound_packet(16);
        p.write_slice(&[i; 16]);
        let db = Arc::clone(&dequeued_bytes);
        mem.enqueue_outbound(
            p,
            None,
            OutboundClass::Data,
            Some(Box::new(move |len, _seg| {
                db.fetch_add(len, Ordering::Relaxed);
            })),
            u64::from(i),
        )
        .unwrap();
    }
    let mut received_outbound = 0usize;
    while received_outbound < 10 {
        let batch = out_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        received_outbound += batch.len();
    }
    assert_eq!(received_outbound, 10);
    assert_eq!(dequeued_bytes.load(Ordering::Relaxed), 160);

    // 4. Test `close()` immediately wakes blocked `DarwinTUN::batch_read` AND `wait_inbound`!
    let mem_reader1 = Arc::clone(&mem);
    let r1 = thread::spawn(move || mem_reader1.batch_read(4, 4));
    let mem_reader2 = Arc::clone(&mem);
    let r2 = thread::spawn(move || mem_reader2.wait_inbound(None));

    thread::sleep(Duration::from_millis(25));
    mem.close().unwrap();

    assert!(matches!(r1.join().unwrap(), Err(TunError::Closed)));
    assert!(matches!(r2.join().unwrap(), Err(TunError::Closed)));
}

#[test]
fn virtual_wire_bidirectional_mtu_drop_reorder_and_pause() {
    let wire = VirtualWire::pair_with_config(
        100,
        VirtualWireConfig {
            backpressure: true,
            ..VirtualWireConfig::default()
        },
    );

    // 1. Bidirectional transfer: A -> B and B -> A
    wire.a
        .send_outbound_packets(&[b"hello-from-a".as_slice(), b"second-from-a".as_slice()])
        .unwrap();
    wire.b
        .send_outbound_packets(&[b"reply-from-b".as_slice()])
        .unwrap();

    let mut b_in = Vec::new();
    while b_in.len() < 2 {
        b_in.extend(wire.b.batch_read(0, 0).unwrap());
    }
    assert_eq!(b_in[0].as_slice(), b"hello-from-a");
    assert_eq!(b_in[1].as_slice(), b"second-from-a");

    let a_in = wire.a.batch_read(0, 0).unwrap();
    assert_eq!(a_in.len(), 1);
    assert_eq!(a_in[0].as_slice(), b"reply-from-b");

    // 2. MTU filter: frame of 150 bytes (> MTU 100) is dropped; frame of 80 bytes passes!
    let oversized = vec![0xeeu8; 150];
    let fits = vec![0x11u8; 80];
    wire.a
        .batch_write(&[
            PacketBuf::from_vec(oversized),
            PacketBuf::from_vec(fits.clone()),
        ])
        .unwrap();
    let received_mtu = wire.b.batch_read(0, 0).unwrap();
    assert_eq!(received_mtu.len(), 1);
    assert_eq!(received_mtu[0].as_slice(), fits.as_slice());
    assert_eq!(wire.stats().dropped_mtu, 1);

    // 3. Deterministic drop_next_a_to_b(2): drops 2 packets, delivers the 3rd!
    wire.set_drop_next_a_to_b(2);
    wire.a
        .send_outbound_packets(&[
            b"drop-1".as_slice(),
            b"drop-2".as_slice(),
            b"keep-3".as_slice(),
        ])
        .unwrap();
    let kept = wire.b.batch_read(0, 0).unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].as_slice(), b"keep-3");
    assert_eq!(wire.stats().dropped_rule, 2);

    // 4. Deterministic pair-wise reordering: [p0, p1, p2, p3] -> [p1, p0, p3, p2]!
    wire.set_reorder(true);
    wire.b
        .send_outbound_packets(&[
            b"p0".as_slice(),
            b"p1".as_slice(),
            b"p2".as_slice(),
            b"p3".as_slice(),
        ])
        .unwrap();
    let mut reordered_in = Vec::new();
    while reordered_in.len() < 4 {
        reordered_in.extend(wire.a.batch_read(0, 0).unwrap());
    }
    let labels: Vec<&[u8]> = reordered_in.iter().map(PacketBuf::as_slice).collect();
    assert_eq!(labels, vec![b"p1".as_slice(), b"p0", b"p3", b"p2"]);
    assert_eq!(wire.stats().reordered, 2);
    wire.set_reorder(false);

    // 5. Custom directional filter + pause/resume:
    wire.set_filter(Some(Arc::new(|dir, pkt| {
        !(dir == WireDirection::AToB && pkt == b"blocked")
    })));
    wire.set_paused(true);
    wire.a
        .send_outbound_packets(&[
            b"blocked".as_slice(),
            b"queued-1".as_slice(),
            b"queued-2".as_slice(),
        ])
        .unwrap();
    thread::sleep(Duration::from_millis(20));
    assert!(!wire.b.inbound_ready().unwrap());
    wire.set_paused(false);

    let mut resumed = Vec::new();
    while resumed.len() < 2 {
        resumed.extend(wire.b.batch_read(0, 0).unwrap());
    }
    assert_eq!(resumed[0].as_slice(), b"queued-1");
    assert_eq!(resumed[1].as_slice(), b"queued-2");

    wire.close().unwrap();
}

#[test]
fn read_retry_backoff_and_recoverable_errors() {
    let mut retry = ReadRetry::new();
    assert_eq!(retry.current_delay(), Duration::ZERO);
    assert_eq!(retry.next_delay(), Duration::from_millis(5));
    assert_eq!(retry.next_delay(), Duration::from_millis(10));
    assert_eq!(retry.next_delay(), Duration::from_millis(20));
    for _ in 0..16 {
        let _ = retry.next_delay();
    }
    assert_eq!(retry.current_delay(), Duration::from_secs(1));
    retry.reset();
    assert_eq!(retry.current_delay(), Duration::ZERO);

    assert!(is_recoverable_read_error(&TunError::Io(io::Error::from(
        io::ErrorKind::WouldBlock
    ))));
    assert!(is_recoverable_read_error(&TunError::Io(io::Error::from(
        io::ErrorKind::Interrupted
    ))));
    assert!(!is_recoverable_read_error(&TunError::Closed));
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
#[test]
fn native_darwin_tun_fd_mode_scatter_gather_framing_and_stopfd_wakeup() {
    use sing_tun_core::Options;
    use sing_tun_device::darwin::{
        strip_utun_header, utun_header_for_packet, NativeDarwinTun, PACKET_HEADER_INET4,
        PACKET_HEADER_INET6,
    };

    let mut fds = [-1i32; 2];
    let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
    assert_eq!(rc, 0, "socketpair(AF_UNIX, SOCK_DGRAM) failed");
    let tun_side = fds[0];
    let peer_side = fds[1];

    let tun = Arc::new(
        NativeDarwinTun::new(Options {
            name: "utun99".into(),
            mtu: 1500,
            file_descriptor: tun_side,
            exp_external_configuration: true,
            ..Options::default()
        })
        .expect("wrap socketpair fd in NativeDarwinTun"),
    );

    assert_eq!(tun.name().unwrap(), "utun99");
    tun.start().unwrap();

    // 1. Write IPv4 (`0x45...`) and IPv6 (`0x60...`) packets through `DarwinTUN::batch_write`
    //    and verify the peer socket receives the exact 4-byte `[0, 0, 0, 2]` / `[0, 0, 0, 30]` prefix!
    let mut ipv4_pkt = vec![0u8; 28];
    ipv4_pkt[0] = 0x45;
    ipv4_pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
    let mut ipv6_pkt = vec![0u8; 48];
    ipv6_pkt[0] = 0x60;
    ipv6_pkt[4..6].copy_from_slice(&8u16.to_be_bytes());

    tun.batch_write(&[
        PacketBuf::from_vec(ipv4_pkt.clone()),
        PacketBuf::from_vec(ipv6_pkt.clone()),
    ])
    .unwrap();

    let mut raw_buf = [0u8; 256];
    let n1 = unsafe { libc::recv(peer_side, raw_buf.as_mut_ptr().cast(), raw_buf.len(), 0) };
    assert_eq!(n1 as usize, 4 + ipv4_pkt.len());
    assert_eq!(&raw_buf[..4], &PACKET_HEADER_INET4);
    let (_, stripped4) = strip_utun_header(&raw_buf[..n1 as usize]).unwrap();
    assert_eq!(stripped4, ipv4_pkt.as_slice());

    let n2 = unsafe { libc::recv(peer_side, raw_buf.as_mut_ptr().cast(), raw_buf.len(), 0) };
    assert_eq!(n2 as usize, 4 + ipv6_pkt.len());
    assert_eq!(&raw_buf[..4], &PACKET_HEADER_INET6);
    let (_, stripped6) = strip_utun_header(&raw_buf[..n2 as usize]).unwrap();
    assert_eq!(stripped6, ipv6_pkt.as_slice());

    // 2. Inject a UTUN-prefixed IPv4 frame from `peer_side` and read via `DarwinTUN::batch_read`!
    let mut inbound_frame = Vec::new();
    inbound_frame.extend_from_slice(&utun_header_for_packet(&ipv4_pkt).unwrap());
    inbound_frame.extend_from_slice(&ipv4_pkt);
    let sent = unsafe {
        libc::send(
            peer_side,
            inbound_frame.as_ptr().cast(),
            inbound_frame.len(),
            0,
        )
    };
    assert_eq!(sent as usize, inbound_frame.len());

    let read_batch = tun.batch_read(16, 8).unwrap();
    assert_eq!(read_batch.len(), 1);
    assert_eq!(read_batch[0].front_headroom(), 16);
    assert_eq!(read_batch[0].as_slice(), ipv4_pkt.as_slice());

    // 3. Block a reader thread in `DarwinTUN::batch_read`, call `tun.close()`, and verify `StopFd` wakes it immediately!
    let tun_reader = Arc::clone(&tun);
    let blocked_reader = thread::spawn(move || tun_reader.batch_read(8, 8));
    thread::sleep(Duration::from_millis(25));
    tun.close().unwrap();

    let close_res = blocked_reader.join().unwrap();
    assert!(matches!(close_res, Err(TunError::Closed)));

    unsafe {
        libc::close(peer_side);
    }
}
