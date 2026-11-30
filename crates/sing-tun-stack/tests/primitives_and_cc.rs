//! Unit tests for `SlabArena`/`SlabPool`, `ReceiveRing`/`SendRing`/`RangeSet`,
//! `TimingWheel`, `DeliveryRateEstimator`, and `TcpSenderCore` (Reno, CUBIC, BBRv1, PRR, RACK-TLP).

use std::io::{ErrorKind, IoSlice, IoSliceMut};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use futures_executor::block_on;
use futures_util::future::poll_fn;
use sing_tun_core::{MemoryPressure, TunError};
use sing_tun_stack::arena::{SlabArena, SlabHolder, SlabPool, SLAB_CHUNK_SLABS, SLAB_SIZE};
use sing_tun_stack::congestion::{
    go_cubic_root, lookup_congestion_control, AckFlags, AckSample, BbrMode, CaState,
    CongestionAlgorithm, TcpSenderCore, INFINITE_SSTHRESH, INITIAL_WINDOW,
};
use sing_tun_stack::rate::{ns_to_stamp, MinMax, RateSample};
use sing_tun_stack::ring::{
    ByteRange, DescriptorFlags, RangeSet, ReceiveRing, SackRange, Scoreboard, SendRing,
    SentDescriptor,
};
use sing_tun_stack::wheel::{TimingWheel, WHEEL_TICK_NS};

// ============================================================================
// 1. SlabArena & SlabPool Tests
// ============================================================================

#[test]
fn test_slab_arena_acquire_release_lifo_eviction_and_trim() {
    let low_water = 8;
    let arena = SlabArena::new(low_water);

    // Acquire 2 full chunks worth of slabs (64 * 32 KiB = 2 MiB).
    let total = SLAB_CHUNK_SLABS * 2;
    let mut slabs = Vec::with_capacity(total);
    for i in 0..total {
        let mut s = arena.acquire();
        assert_eq!(s.len(), SLAB_SIZE);
        s[0] = (i & 0xff) as u8;
        s[SLAB_SIZE - 1] = ((i >> 1) & 0xff) as u8;
        slabs.push(s);
    }
    #[cfg(unix)]
    assert_eq!(arena.chunk_count(), 2);

    // Release 4 slabs into hot cache and verify LIFO reuse returns the most recently released slab.
    let mut last_released_ptr = 0usize;
    for _ in 0..4 {
        let s = slabs.pop().unwrap();
        last_released_ptr = s.as_slice().as_ptr() as usize;
        arena.release(s, false);
    }
    assert_eq!(arena.cached_count(), 4);

    let reacquired = arena.acquire();
    assert_eq!(reacquired.as_slice().as_ptr() as usize, last_released_ptr);
    assert_eq!(arena.cached_count(), 3);
    arena.release(reacquired, false);

    // Release all remaining slabs: hot cache caps at `low_water` via FIFO eviction.
    for s in slabs {
        arena.release(s, false);
    }
    assert_eq!(arena.cached_count(), low_water);

    // Purge parks all cached slabs and trims excess idle chunks down to 1 warm chunk.
    arena.purge();
    assert_eq!(arena.cached_count(), 0);
    #[cfg(unix)]
    assert_eq!(arena.chunk_count(), 1);

    // Closing unmaps all remaining idle chunks immediately.
    arena.close();
    assert_eq!(arena.chunk_count(), 0);
}

#[test]
fn test_slab_arena_enomem_graceful_purge_and_heap_fallback() {
    let arena = SlabArena::new(16);

    // Warm 1 chunk (32 slabs), hold 31 live and put 1 in the hot cache.
    let mut live = Vec::with_capacity(SLAB_CHUNK_SLABS);
    for _ in 0..SLAB_CHUNK_SLABS {
        live.push(arena.acquire());
    }
    let cached_one = live.pop().unwrap();
    arena.release(cached_one, false);
    assert_eq!(arena.cached_count(), 1);
    assert_eq!(arena.heap_fallback_count(), 0);

    // Simulate iOS 15MB limit / ENOMEM on subsequent mmap calls.
    arena.set_force_mmap_fail(true);

    // First acquire hits the hot cache; second acquire triggers ENOMEM -> purge + heap fallback with ZERO panic!
    let mut from_cache = arena.acquire();
    from_cache[0] = 0xAA;

    // Also test when a slab is parked via release(discard=false) while mmap fails:
    // put `from_cache` back in cache so ENOMEM path exercises `purge_locked()` -> `take_reusable_or_fresh()`.
    let another_live = arena.acquire();
    assert!(!another_live.is_arena_backed());
    assert_eq!(arena.heap_fallback_count(), 1);

    // Even under sustained ENOMEM, acquiring dozens of slabs succeeds cleanly via heap fallback.
    let mut fallback_slabs = Vec::new();
    for i in 0..20 {
        let mut s = arena.acquire();
        assert!(!s.is_arena_backed());
        s[123] = i as u8;
        fallback_slabs.push(s);
    }
    assert_eq!(arena.heap_fallback_count(), 21);

    for s in fallback_slabs {
        arena.release(s, true);
    }
    arena.release(another_live, true);
    arena.release(from_cache, true);
    for s in live {
        arena.release(s, true);
    }
    arena.close();
}

#[test]
fn test_slab_pool_memory_pressure_shrinking() {
    let level = Arc::new(AtomicU8::new(0));
    let level_cb = Arc::clone(&level);
    let pool = Arc::new(SlabPool::new(
        Some(Arc::new(move || match level_cb.load(Ordering::Acquire) {
            1 => MemoryPressure::Warning,
            2 => MemoryPressure::Critical,
            _ => MemoryPressure::None,
        })),
        16,
    ));

    assert_eq!(pool.pressure_level(), MemoryPressure::None);
    assert_eq!(pool.share_bytes(), 0);

    let holder1 = Arc::new(SlabHolder::new());
    let holder2 = Arc::new(SlabHolder::new());
    let ring1 = SendRing::new(Arc::clone(&pool), Arc::clone(&holder1), 0);
    let ring2 = SendRing::new(Arc::clone(&pool), Arc::clone(&holder2), 0);

    // Buffer 10 slabs (320 KiB) in ring1 and 6 slabs (192 KiB) in ring2 -> 16 in_use across 2 holders.
    let payload1 = vec![0x41u8; 10 * SLAB_SIZE];
    let payload2 = vec![0x42u8; 6 * SLAB_SIZE];
    ring1.configure_session(0, 1 << 20);
    ring2.configure_session(0, 1 << 20);
    ring1.write_blocking(&payload1, || {}).unwrap();
    ring2.write_blocking(&payload2, || {}).unwrap();

    assert_eq!(pool.holders(), 2);
    assert_eq!(pool.in_use(), 16);

    // Warning pressure: share_bytes = (16 / 2) * 32 KiB = 256 KiB; released slabs bypass hot cache.
    level.store(1, Ordering::Release);
    assert_eq!(pool.pressure_level(), MemoryPressure::Warning);
    assert_eq!(pool.share_bytes(), (8 * SLAB_SIZE) as u64);

    // Pre-populate hot cache under None, then verify Critical release purges the entire hot cache!
    level.store(0, Ordering::Release);
    let extra = pool.acquire();
    pool.release(extra);
    assert!(pool.arena().cached_count() >= 1);

    level.store(2, Ordering::Release);
    assert_eq!(pool.pressure_level(), MemoryPressure::Critical);
    assert_eq!(pool.share_bytes(), (4 * SLAB_SIZE) as u64);

    let crit_slab = pool.acquire();
    pool.release(crit_slab);
    assert_eq!(pool.arena().cached_count(), 0);

    ring1.release_all();
    ring2.release_all();
    assert_eq!(pool.holders(), 0);
    assert_eq!(pool.in_use(), 0);
}

// ============================================================================
// 2. ReceiveRing, SendRing & RangeSet Tests
// ============================================================================

#[test]
fn test_receive_and_send_ring_blocking_deadlines_and_async() {
    let pool = Arc::new(SlabPool::default());
    let rx_holder = Arc::new(SlabHolder::new());
    let tx_holder = Arc::new(SlabHolder::new());

    let rx = Arc::new(ReceiveRing::new(Arc::clone(&pool), rx_holder, 1000));
    rx.set_max_capacity(512 << 10);
    rx.set_capacity(256 << 10);

    // 1. Deadline timeout on empty ReceiveRing
    rx.set_deadline(Some(Instant::now() + Duration::from_millis(15)));
    let mut tmp = [0u8; 32];
    let err = rx.read_blocking(&mut tmp).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::TimedOut);
    rx.set_deadline(None);

    // 2. Multi-slab (> 100 KiB) scatter/gather write -> read_with_segments + read_vectored_blocking
    let pattern: Vec<u8> = (0..(100 * 1024))
        .map(|i| ((i * 31 + 7) & 0xff) as u8)
        .collect();
    rx.write_in_order(&pattern[..50_000]);

    // Async poll_read via AtomicWaker while producer delivers remaining 52,400 bytes + FIN from another thread
    let rx_prod = Arc::clone(&rx);
    let rest = pattern[50_000..].to_vec();
    let prod_handle = thread::spawn(move || {
        thread::sleep(Duration::from_millis(10));
        rx_prod.write_in_order(&rest);
        rx_prod.mark_fin();
    });

    let mut collected = Vec::with_capacity(pattern.len());
    // Drain first 20_000 via zero-copy segments
    let (seg_read, _) = rx.read_with_segments(20_000, |segs| {
        let mut n = 0;
        for s in segs {
            collected.extend_from_slice(s);
            n += s.len();
        }
        n
    });
    assert_eq!(seg_read, 20_000);

    // Drain next 16_000 via vectored read
    let mut v1 = vec![0u8; 8_000];
    let mut v2 = vec![0u8; 8_000];
    let (vec_n, _) = rx
        .read_vectored_blocking(&mut [IoSliceMut::new(&mut v1), IoSliceMut::new(&mut v2)])
        .unwrap();
    assert!(vec_n > 0);
    collected.extend_from_slice(&v1[..vec_n.min(8_000)]);
    if vec_n > 8_000 {
        collected.extend_from_slice(&v2[..(vec_n - 8_000)]);
    }

    // Drain remaining bytes until EOF via AsyncRead `poll_read` (AtomicWaker)
    block_on(async {
        let mut chunk = vec![0u8; 16_384];
        loop {
            let (n, _) = poll_fn(|cx| rx.poll_read(cx, &mut chunk)).await.unwrap();
            if n == 0 {
                break;
            }
            collected.extend_from_slice(&chunk[..n]);
        }
    });
    prod_handle.join().unwrap();
    assert_eq!(collected, pattern);

    // 3. SendRing: permit + 64 KiB read-ahead backpressure, deadline timeout, and async wakeup on ACK advance
    let tx = Arc::new(SendRing::new(pool, tx_holder, 500));
    tx.configure_session(500, 32 * 1024); // 32 KiB permit + 64 KiB TRANSMIT_READ_AHEAD = 96 KiB budget

    let big = vec![0x5Au8; 160 * 1024];
    tx.set_deadline(Some(Instant::now() + Duration::from_millis(15)));
    // First 96 KiB fits, then blocks until deadline -> returns partial write of 96 KiB!
    let partial = tx.write_blocking(&big, || {}).unwrap();
    assert_eq!(partial, 96 * 1024);

    // Next write hits deadline immediately with 0 budget -> TimedOut
    let tx_err = tx.write_blocking(&big[partial..], || {}).unwrap_err();
    assert_eq!(tx_err.kind(), ErrorKind::TimedOut);
    tx.set_deadline(None);

    // Advance permit asynchronously on background thread while `poll_write` awaits AtomicWaker
    let tx_ack = Arc::clone(&tx);
    let ack_thread = thread::spawn(move || {
        thread::sleep(Duration::from_millis(10));
        tx_ack.advance_sent(500 + 64 * 1024);
        tx_ack.update_ack_and_permit(500 + 64 * 1024, 500 + 160 * 1024, false);
    });

    let mut written_async = 0;
    block_on(async {
        while written_async < big.len() - partial {
            let n = poll_fn(|cx| tx.poll_write(cx, &big[partial + written_async..], || {}))
                .await
                .unwrap();
            written_async += n;
        }
    });
    ack_thread.join().unwrap();

    // Vectored gather write + zero-copy segment verify
    let tail_a = b"hello ";
    let tail_b = b"world!";
    let vn = tx
        .write_vectored_blocking(&[IoSlice::new(tail_a), IoSlice::new(tail_b)], || {})
        .unwrap();
    assert_eq!(vn, 12);
    let mut readback = [0u8; 12];
    tx.read_at(500 + (big.len() as u64), &mut readback);
    assert_eq!(&readback, b"hello world!");
}

#[test]
fn test_rangeset_coalesce_overlap_and_rfc2018_sack_blocks() {
    let mut rs = RangeSet::new();
    assert!(rs.is_empty());

    // Include offset 0 explicitly to verify Option<u64> MRU tracking handles 0 cleanly!
    assert!(rs.insert(0, 100, false));
    assert!(rs.insert(200, 300, false));
    assert!(rs.insert(400, 500, false));
    assert!(rs.insert(600, 700, false));
    assert!(rs.insert(800, 900, true));

    assert_eq!(rs.len(), 5);
    assert_eq!(rs.bytes(), 500);

    // RFC 2018 Section 4: first SACK block MUST be the most recently received segment [800, 900),
    // followed by the preceding blocks in reverse arrival order, capped at 4 blocks!
    assert_eq!(
        rs.sack_blocks(),
        vec![
            SackRange {
                start: 800,
                end: 900
            },
            SackRange {
                start: 600,
                end: 700
            },
            SackRange {
                start: 400,
                end: 500
            },
            SackRange {
                start: 200,
                end: 300
            },
        ]
    );

    // Bridging [100, 200) coalesces [0, 100) + [100, 200) + [200, 300) into [0, 300)
    // and promotes [0, 300) to the FIRST SACK block!
    assert!(rs.insert(100, 200, false));
    assert_eq!(rs.len(), 4);
    assert_eq!(
        rs.first(),
        Some(ByteRange {
            start: 0,
            end: 300,
            fin: false
        })
    );
    assert_eq!(rs.overlap(250, 450), Some((250, 300)));
    assert_eq!(rs.overlap(300, 400), None);
    assert_eq!(rs.sack_blocks()[0], SackRange { start: 0, end: 300 });

    // Remove below 850 trims [800, 900, fin=true] -> [850, 900, fin=true];
    // Remove below 900 retains zero-length FIN marker [900, 900, fin=true]!
    rs.remove_below(850);
    assert_eq!(rs.len(), 1);
    assert_eq!(
        rs.first(),
        Some(ByteRange {
            start: 850,
            end: 900,
            fin: true
        })
    );
    rs.remove_below(900);
    assert_eq!(
        rs.first(),
        Some(ByteRange {
            start: 900,
            end: 900,
            fin: true
        })
    );
}

// ============================================================================
// 3. TimingWheel Tests
// ============================================================================

#[test]
fn test_timing_wheel_l0_l1_overflow_cancel_and_fast_forward() {
    let mut wheel = TimingWheel::<u32>::new(0);

    let t_l0_fast = wheel.insert_node(1);
    let t_l0_edge = wheel.insert_node(2);
    let t_l1_mid = wheel.insert_node(3);
    let t_l1_edge = wheel.insert_node(4);
    let t_ovf_1 = wheel.insert_node(5);
    let t_ovf_far = wheel.insert_node(6);
    let t_cancelled = wheel.insert_node(99);

    wheel.schedule(t_l0_fast, 5 * WHEEL_TICK_NS); // 5ms (L0)
    wheel.schedule(t_l0_edge, 127 * WHEEL_TICK_NS); // 127ms (L0)
    wheel.schedule(t_l1_mid, 600 * WHEEL_TICK_NS); // 600ms (L1)
    wheel.schedule(t_l1_edge, 8_191 * WHEEL_TICK_NS); // 8191ms (L1)
    wheel.schedule(t_ovf_1, 10_000 * WHEEL_TICK_NS); // 10s (Overflow)
    wheel.schedule(t_ovf_far, 300_000 * WHEEL_TICK_NS); // 300s (Overflow)
    wheel.schedule(t_cancelled, 50 * WHEEL_TICK_NS);

    assert_eq!(wheel.scheduled_count(), 7);
    assert_eq!(wheel.next_deadline(), Some(5 * WHEEL_TICK_NS));
    assert!(wheel.cancel(t_cancelled));
    assert!(!wheel.cancel(t_cancelled));
    assert_eq!(wheel.scheduled_count(), 6);

    // Reschedule `t_l1_mid` from 600ms to 450ms (zero-alloc relink)
    wheel.schedule(t_l1_mid, 450 * WHEEL_TICK_NS);

    let mut fired = Vec::new();
    for step_ms in [5i64, 127, 450, 8_191, 10_000] {
        wheel.advance(step_ms * WHEEL_TICK_NS, |_, tok, _| {
            fired.push((step_ms, tok))
        });
    }
    assert_eq!(
        fired,
        vec![(5, 1), (127, 2), (450, 3), (8_191, 4), (10_000, 5)]
    );

    // Next deadline jumps straight to the landing rotation boundary (`(300_000 / 8192) * 8192 = 294_912 ms`)!
    let expected_cascade = (300_000i64 / 8192) * 8192 * WHEEL_TICK_NS;
    assert_eq!(wheel.next_deadline(), Some(expected_cascade));

    // Advance across 290,000 empty ticks (290 seconds) in one call and verify O(1) rotation skipping!
    let before_iters = wheel.step_iterations();
    wheel.advance(300_000 * WHEEL_TICK_NS, |_, tok, _| {
        fired.push((300_000, tok))
    });
    let delta_iters = wheel.step_iterations() - before_iters;

    assert_eq!(fired.last(), Some(&(300_000, 6)));
    assert_eq!(wheel.scheduled_count(), 0);
    assert_eq!(wheel.next_deadline(), None);
    // 290,000 ms (~35 rotations) fast-forwards empty rotations in O(1) (~170 steps total, NOT 290,000!)
    assert!(
        delta_iters < 250,
        "expected fast-forward < 250 iterations, got {delta_iters}"
    );

    // Even a 1-hour jump (3,600,000 ticks) takes < 250 steps!
    wheel.schedule(t_ovf_far, 3_900_000 * WHEEL_TICK_NS);
    let before_hour = wheel.step_iterations();
    wheel.advance(3_900_000 * WHEEL_TICK_NS, |_, _, _| {});
    let hour_iters = wheel.step_iterations() - before_hour;
    assert!(
        hour_iters < 250,
        "expected 1-hour jump < 250 iterations, got {hour_iters}"
    );
}

// ============================================================================
// 4. Congestion Control (Reno, CUBIC, BBRv1), PRR, RACK-TLP & RTO Tests
// ============================================================================

#[test]
fn test_congestion_control_registry() {
    assert_eq!(
        lookup_congestion_control("").unwrap(),
        CongestionAlgorithm::Cubic
    );
    assert_eq!(
        lookup_congestion_control("cubic").unwrap(),
        CongestionAlgorithm::Cubic
    );
    assert_eq!(
        lookup_congestion_control("bbr").unwrap(),
        CongestionAlgorithm::Bbr
    );
    assert_eq!(
        lookup_congestion_control("reno").unwrap(),
        CongestionAlgorithm::Reno
    );
    match lookup_congestion_control("illinois") {
        Err(TunError::UnknownCongestionControl(name)) => assert_eq!(name, "illinois"),
        other => panic!("expected UnknownCongestionControl, got {other:?}"),
    }
}

#[test]
fn test_reno_slow_start_and_cong_avoid() {
    let mut reno = TcpSenderCore::new(CongestionAlgorithm::Reno, 1460, 0, 0, 0);
    reno.ssthresh = 16;
    assert_eq!(reno.cwnd, INITIAL_WINDOW);

    // Slow start from 10 -> 16 consumes 6 ACKs, remaining 16 ACKs add +1 in congestion avoidance -> 17!
    reno.run_cong_avoid(10_000_000, 6 + 16);
    assert_eq!(reno.cwnd, 17);

    // Loss threshold halves cwnd (17 >> 1 = 8)
    assert_eq!(reno.compute_ssthresh(), 8);
}

#[test]
fn test_cubic_root_table_concave_convex_and_hystart() {
    assert_eq!(go_cubic_root(0), 0);
    assert_eq!(go_cubic_root(1), 1);
    assert_eq!(go_cubic_root(8), 2);
    assert_eq!(go_cubic_root(27), 3);
    assert_eq!(go_cubic_root(64), 4);
    assert_eq!(go_cubic_root(1_000_000), 100);
    // Exact Linux/Go `(x * 341) >> 10` fixed-point Newton-Raphson results
    assert_eq!(go_cubic_root(1_000_000_000_000), 9_999);
    assert_eq!(go_cubic_root(u64::MAX), 2_641_850);

    // 1. HyStart delay exit during slow start
    let mut sender = TcpSenderCore::new(CongestionAlgorithm::Cubic, 1460, 0, 0, 0);
    sender.cwnd = 20; // >= HYSTART_LOW_WINDOW (16)
    assert_eq!(sender.ssthresh, INFINITE_SSTHRESH);

    // Feed 8 baseline RTT samples at 20ms in round 1
    let mut now = 2_000_000i64;
    for i in 0..8 {
        now += 1_000_000;
        sender.on_packets_acked(
            now,
            (i + 1) * 1460,
            20 * 1460,
            &AckSample {
                packets_acked: 1,
                round_trip_micros: 20_000,
                in_flight_bytes: 20 * 1460,
            },
        );
    }
    assert!(!sender.cubic_state().unwrap().found);

    // Advance to next round (`send_unacked >= round_end`) and feed 9 inflated RTT samples (30ms > 20ms + 4ms)
    let round2_end = 45 * 1460;
    for i in 0..9 {
        now += 1_000_000;
        sender.on_packets_acked(
            now,
            20 * 1460 + (i + 1) * 1460,
            round2_end,
            &AckSample {
                packets_acked: 1,
                round_trip_micros: 30_000,
                in_flight_bytes: 20 * 1460,
            },
        );
    }
    assert!(sender.cubic_state().unwrap().found);
    assert_eq!(sender.ssthresh, 20);

    // 2. Loss reduction (717/1024 ~= 0.7x) -> concave recovery -> convex growth + idle epoch shift
    sender.cwnd = 100;
    let new_ssthresh = sender.compute_ssthresh();
    assert_eq!(new_ssthresh, 70); // (100 * 717) / 1024 == 70
    sender.ssthresh = new_ssthresh;
    sender.cwnd = new_ssthresh;

    let mut t = 1_000_000_000i64;
    // Concave region (`t < K ~= 4.2s`): grows rapidly toward W_max = 100 without overshooting
    for _ in 0..40 {
        t += 50_000_000;
        sender.run_cong_avoid(t, 10);
    }
    assert!(sender.cwnd > 85 && sender.cwnd <= 100);

    // Convex region (`t > K ~= 4.2s`): accelerates past W_max = 100
    for _ in 0..80 {
        t += 50_000_000;
        sender.run_cong_avoid(t, 20);
    }
    assert!(
        sender.cwnd > 100,
        "expected CUBIC to grow past prior W_max=100 into convex region, got {}",
        sender.cwnd
    );

    let epoch_before = sender.cubic_state().unwrap().epoch_start;
    sender.on_tx_start(t + 500_000_000, 500_000_000);
    let epoch_after = sender.cubic_state().unwrap().epoch_start;
    assert!(epoch_after > epoch_before);
}

#[test]
fn test_bbrv1_lifecycle_startup_drain_probebw_probertt_and_lt_bw() {
    let mss = 1460u32;
    let mut now = 10_000_000i64; // 10ms
    let mut bbr_sender = TcpSenderCore::new(CongestionAlgorithm::Bbr, mss, now, 0, 0);
    assert_eq!(bbr_sender.bbr_state().unwrap().mode, BbrMode::Startup);

    // Helper to simulate one RTT round of delivery at a given bandwidth (packets per 20ms RTT)
    let run_round = |sender: &mut TcpSenderCore,
                     now_ns: &mut i64,
                     pkts_delivered: u32,
                     rtt_us: i64,
                     inflight: u32,
                     losses: u32| {
        let prior_delivered = sender.rate.delivered;
        *now_ns += rtt_us * 1_000;
        sender.rate.delivered = sender.rate.delivered.wrapping_add(pkts_delivered);
        sender.rate.delivered_time_ns = *now_ns;
        sender.flight.packets_out = inflight;
        sender.lost = sender.lost.wrapping_add(losses);

        let mut rs = RateSample::new(inflight);
        rs.valid = true;
        rs.delivered = pkts_delivered as i64;
        rs.acked_sacked = pkts_delivered;
        rs.losses = losses;
        rs.prior_delivered = prior_delivered;
        rs.interval_micros = rtt_us;
        rs.send_interval_micros = rtt_us;
        rs.receive_interval_micros = rtt_us;
        rs.round_trip_micros = rtt_us;
        rs.app_limited = false;
        sender.bbr_main(*now_ns, &rs);
    };

    // 1. Startup: grow bandwidth (20 -> 40 -> 80 pkts/RTT), then plateau at 80 pkts/RTT for 4 rounds
    run_round(&mut bbr_sender, &mut now, 20, 20_000, 40, 0);
    run_round(&mut bbr_sender, &mut now, 40, 20_000, 80, 0);
    run_round(&mut bbr_sender, &mut now, 80, 20_000, 200, 0);
    assert_eq!(bbr_sender.bbr_state().unwrap().mode, BbrMode::Startup);

    // Keep inflight = 240 (> BDP=80) across plateau so Startup transitions into Drain first!
    for _ in 0..4 {
        run_round(&mut bbr_sender, &mut now, 80, 20_000, 240, 0);
    }
    assert!(bbr_sender.bbr_state().unwrap().full_bw_reached);
    assert_eq!(bbr_sender.bbr_state().unwrap().mode, BbrMode::Drain);

    // 2. Drain -> ProbeBw once inflight drops <= BDP (80)
    run_round(&mut bbr_sender, &mut now, 80, 20_000, 70, 0);
    assert_eq!(bbr_sender.bbr_state().unwrap().mode, BbrMode::ProbeBw);

    // 3. ProbeBw cycles through all 8 gain phases (in phase 0, 1.25x gain raises inflight >= 1.25 * BDP)
    let start_cycle = bbr_sender.bbr_state().unwrap().cycle_index;
    let mut distinct_cycles = std::collections::HashSet::new();
    distinct_cycles.insert(start_cycle);
    for _ in 0..16 {
        let inflight = if bbr_sender.bbr_state().unwrap().cycle_index == 0 {
            115
        } else {
            80
        };
        run_round(&mut bbr_sender, &mut now, 80, 21_000, inflight, 0);
        distinct_cycles.insert(bbr_sender.bbr_state().unwrap().cycle_index);
    }
    assert_eq!(
        distinct_cycles.len(),
        8,
        "expected ProbeBW to visit all 8 phases, visited {:?}",
        distinct_cycles
    );
    let cwnd_before_probe_rtt = bbr_sender.cwnd;
    assert!(cwnd_before_probe_rtt >= 80);

    // 4. Advance > 10 seconds with slightly higher RTT (25ms > 20ms min_rtt) -> triggers ProbeRTT!
    now += 11_000_000_000;
    run_round(&mut bbr_sender, &mut now, 80, 25_000, 80, 0);
    assert_eq!(bbr_sender.bbr_state().unwrap().mode, BbrMode::ProbeRtt);
    assert_eq!(bbr_sender.cwnd, 4); // BBR_CWND_MIN_TARGET == 4

    // Hold inflight <= 4 for > 200ms -> exits ProbeRTT back to ProbeBw and restores prior_cwnd!
    run_round(&mut bbr_sender, &mut now, 4, 25_000, 4, 0);
    now += 250_000_000;
    run_round(&mut bbr_sender, &mut now, 4, 25_000, 4, 0);
    assert_eq!(bbr_sender.bbr_state().unwrap().mode, BbrMode::ProbeBw);
    assert!(bbr_sender.cwnd >= cwnd_before_probe_rtt);

    // 5. Long-Term Bandwidth policer detection: sustained >= 20% loss across two 4+ round intervals
    for _ in 0..12 {
        run_round(&mut bbr_sender, &mut now, 50, 20_000, 50, 15);
    }
    assert!(
        bbr_sender.bbr_state().unwrap().lt_use_bw,
        "expected BBR policer detector to engage lt_use_bw"
    );
}

#[test]
fn test_prr_rack_tlp_and_jacobson_rto() {
    let mut mm = MinMax::new(0, u32::MAX);
    assert_eq!(mm.running_min(100, 10, 50), 50);
    assert_eq!(mm.running_min(100, 20, 60), 50);
    assert_eq!(mm.running_min(100, 150, 60), 60);

    let mut sender = TcpSenderCore::new(CongestionAlgorithm::Cubic, 1000, 0, 0, 5000);
    let mut rs = RateSample::new(5);

    // 1. Jacobson/Karels RTT & RTO
    sender.update_rtt(
        AckFlags::DATA_ACKED,
        40_000,
        -1,
        40_000,
        &mut rs,
        40_000_000,
    );
    assert_eq!(sender.srtt_micros, 40_000);
    assert_eq!(sender.rttvar_micros, 20_000);
    // 40ms + 4*20ms = 120ms, clamped to RTO_FLOOR_MICROS (300ms)
    assert_eq!(sender.rto_micros, 300_000);

    // 2. TLP timeout calculation (`srtt = 40ms`, `rto = 300ms`):
    // - single packet in flight: 2*40ms + 200ms delayed-ACK = 280ms (< 300ms RTO)
    // - multi packet in flight: 2*40ms = 80ms (< 300ms RTO)
    let tlp_single = sender.compute_tlp_timeout_micros(true, 0, 1000).unwrap();
    let tlp_multi = sender.compute_tlp_timeout_micros(true, 0, 5000).unwrap();
    assert_eq!(tlp_single, 280_000);
    assert_eq!(tlp_multi, 80_000);

    sender.update_rtt(
        AckFlags::DATA_ACKED,
        200_000,
        -1,
        200_000,
        &mut rs,
        240_000_000,
    );
    assert!(sender.srtt_micros > 40_000);
    assert!(sender.rto_micros >= 300_000);

    // 3. RACK loss detection
    let mut sb = Scoreboard::new();
    sb.push(SentDescriptor {
        end_offset: 1000,
        sent_at: ns_to_stamp(10_000_000),
        flags: DescriptorFlags::empty(),
        ..Default::default()
    });
    sb.push(SentDescriptor {
        end_offset: 2000,
        sent_at: ns_to_stamp(11_000_000),
        flags: DescriptorFlags::SACKED,
        ..Default::default()
    });
    let sacked_desc = sb.entries[1];
    sender.rack_advance(&sacked_desc, 2000, 51_000_000, 0);
    assert!(sender.rack_advanced);

    // Wait past reorder window (min_rtt/4 = 10ms) -> at t=65ms, packet 1 (sent at 10ms) is marked LOST!
    let rem = sender.rack_detect_loss(&mut sb, 2000, 65_000_000, 0);
    assert_eq!(rem, 0);
    assert!(sb.entries[0].flags.contains(DescriptorFlags::LOST));
    assert_eq!(sender.flight.lost_out, 1);

    // 4. PRR reduction (`prr_reduce`) + DSACK undo
    sender.cwnd = 40;
    sender.flight.packets_out = 35;
    sender.flight.lost_out = 1;
    sender.enter_recovery(65_000_000, 1000, 6000, false);
    assert_eq!(sender.ca_state, CaState::Recovery);
    let reduced_ssthresh = sender.ssthresh;
    assert_eq!(reduced_ssthresh, 28);

    // in_flight = 34 > ssthresh (28): send_count = ceil(28 * 4 / 40) = 3 -> cwnd = 34 + 3 = 37 (< prior 40)
    sender.prr_reduce(4, 0, AckFlags::DATA_ACKED | AckFlags::UNACKED_ADVANCED);
    assert_eq!(sender.cwnd, 37);

    // Undo on spurious recovery (undo_retransmits == 0 when `init_undo` had 0 -> -1, set 0 for DSACK test)
    sender.undo_retransmits = 0;
    assert!(sender.try_undo_dsack(&mut sb, 1000, 5000, 70_000_000));
    assert_eq!(sender.cwnd, 40);
}
