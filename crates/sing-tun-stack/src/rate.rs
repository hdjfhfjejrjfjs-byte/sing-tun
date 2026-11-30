//! Windowed `MinMax` filter (`lib/win_minmax.c`) and TCP delivery rate estimator
//! (`stack_go_tcp_rate.go` parity).

use crate::ring::{DescriptorFlags, SentDescriptor};

/// Granularity of per-connection delivery timestamps in nanoseconds (`4096 ns`).
pub const TIME_UNIT_NS: i64 = 4096;

/// Converts `TIME_UNIT_NS` ticks to microseconds (`units * 4096 / 1000`).
#[inline]
pub const fn stamp_micros(units: i32) -> i64 {
    (units as i64) * TIME_UNIT_NS / 1_000
}

/// Converts nanoseconds elapsed since connection epoch into 32-bit `TIME_UNIT_NS` units.
#[inline]
pub const fn ns_to_stamp(elapsed_ns: i64) -> i32 {
    (elapsed_ns / TIME_UNIT_NS) as i32
}

/// Returns `true` if `(stamp1, offset1)` was transmitted strictly after `(stamp2, offset2)`.
#[inline]
pub const fn stamp_after(stamp1: i32, stamp2: i32, offset1: u64, offset2: u64) -> bool {
    let delta = stamp1.wrapping_sub(stamp2);
    delta > 0 || (delta == 0 && offset1 > offset2)
}

/// Single `(time, value)` entry inside [`MinMax`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MinMaxSample {
    pub time: u32,
    pub value: u32,
}

/// Kathleen Nichols' 3-sample windowed min/max filter (`lib/win_minmax.c` & `goMinMax` parity).
#[derive(Clone, Copy, Debug, Default)]
pub struct MinMax {
    samples: [MinMaxSample; 3],
}

impl MinMax {
    pub const fn new(time: u32, value: u32) -> Self {
        let s = MinMaxSample { time, value };
        Self { samples: [s, s, s] }
    }

    #[inline]
    pub const fn get(&self) -> u32 {
        self.samples[0].value
    }

    pub fn reset(&mut self, time: u32, value: u32) -> u32 {
        let s = MinMaxSample { time, value };
        self.samples = [s, s, s];
        value
    }

    fn subwindow_update(&mut self, window: u32, sample: MinMaxSample) -> u32 {
        let dt = sample.time.wrapping_sub(self.samples[0].time);
        if dt > window {
            self.samples[0] = self.samples[1];
            self.samples[1] = self.samples[2];
            self.samples[2] = sample;
            if sample.time.wrapping_sub(self.samples[0].time) > window {
                self.samples[0] = self.samples[1];
                self.samples[1] = self.samples[2];
                self.samples[2] = sample;
            }
        } else if self.samples[1].time == self.samples[0].time && dt > window / 4 {
            self.samples[2] = sample;
            self.samples[1] = sample;
        } else if self.samples[2].time == self.samples[1].time && dt > window / 2 {
            self.samples[2] = sample;
        }
        self.samples[0].value
    }

    /// Updates windowed running maximum over `window` time units.
    pub fn running_max(&mut self, window: u32, time: u32, value: u32) -> u32 {
        let sample = MinMaxSample { time, value };
        if value >= self.samples[0].value || time.wrapping_sub(self.samples[2].time) > window {
            return self.reset(time, value);
        }
        if value >= self.samples[1].value {
            self.samples[2] = sample;
            self.samples[1] = sample;
        } else if value >= self.samples[2].value {
            self.samples[2] = sample;
        }
        self.subwindow_update(window, sample)
    }

    /// Updates windowed running minimum over `window` time units.
    pub fn running_min(&mut self, window: u32, time: u32, value: u32) -> u32 {
        let sample = MinMaxSample { time, value };
        if value <= self.samples[0].value || time.wrapping_sub(self.samples[2].time) > window {
            return self.reset(time, value);
        }
        if value <= self.samples[1].value {
            self.samples[2] = sample;
            self.samples[1] = sample;
        } else if value <= self.samples[2].value {
            self.samples[2] = sample;
        }
        self.subwindow_update(window, sample)
    }
}

/// Bandwidth and RTT measurement produced per ACK (`goRateSample` parity).
#[derive(Clone, Copy, Debug)]
pub struct RateSample {
    pub valid: bool,
    pub prior_stamp: i32,
    pub prior_delivered: u32,
    pub delivered: i64,
    pub interval_micros: i64,
    pub send_interval_micros: i64,
    pub receive_interval_micros: i64,
    pub round_trip_micros: i64,
    pub losses: u32,
    pub acked_sacked: u32,
    pub prior_in_flight: u32,
    pub last_end_offset: u64,
    pub app_limited: bool,
    pub retransmitted: bool,
    pub ack_delayed: bool,
}

impl Default for RateSample {
    fn default() -> Self {
        Self::new(0)
    }
}

impl RateSample {
    pub const fn new(prior_in_flight: u32) -> Self {
        Self {
            valid: false,
            prior_stamp: 0,
            prior_delivered: 0,
            delivered: 0,
            interval_micros: 0,
            send_interval_micros: 0,
            receive_interval_micros: 0,
            round_trip_micros: -1,
            losses: 0,
            acked_sacked: 0,
            prior_in_flight,
            last_end_offset: 0,
            app_limited: false,
            retransmitted: false,
            ack_delayed: false,
        }
    }
}

/// Per-connection delivery rate estimator (`stack_go_tcp_rate.go` parity).
#[derive(Clone, Debug, Default)]
pub struct DeliveryRateEstimator {
    pub delivered: u32,
    pub delivered_time_ns: i64,
    pub delivered_stamp: i32,
    pub first_sent_stamp: i32,
    pub app_limited: u32,
    pub rate_delivered: u32,
    pub rate_interval_micros: u32,
    pub rate_app_limited: bool,
}

impl DeliveryRateEstimator {
    pub fn new(now_ns: i64, epoch_ns: i64) -> Self {
        let stamp = ns_to_stamp(now_ns - epoch_ns);
        Self {
            delivered: 0,
            delivered_time_ns: now_ns,
            delivered_stamp: stamp,
            first_sent_stamp: stamp,
            app_limited: 0,
            rate_delivered: 0,
            rate_interval_micros: 0,
            rate_app_limited: false,
        }
    }

    /// Captures delivery snapshot when transmitting a new segment (`GoConn.snapshotDelivery` parity).
    /// Returns `(delivered, delivered_stamp, first_sent_stamp, is_app_limited)`.
    pub fn snapshot_delivery(&mut self, sent_at: i32, flight_empty: bool) -> (u32, i32, i32, bool) {
        if flight_empty {
            self.delivered_stamp = sent_at;
            self.first_sent_stamp = sent_at;
        }
        (
            self.delivered,
            self.delivered_stamp,
            self.first_sent_stamp,
            self.app_limited != 0,
        )
    }

    /// Increments `delivered` packet counter and refreshes delivery timestamps.
    pub fn count_delivered(&mut self, packets: u32, now_ns: i64, epoch_ns: i64) {
        self.delivered = self.delivered.wrapping_add(packets);
        self.delivered_time_ns = now_ns;
        self.delivered_stamp = ns_to_stamp(now_ns - epoch_ns);
    }

    /// Updates `sample` when `descriptor` is newly acknowledged or SACKed (`rateDescriptorDelivered` parity).
    pub fn rate_descriptor_delivered(
        &mut self,
        descriptor: &mut SentDescriptor,
        sample: &mut RateSample,
    ) {
        if !descriptor.flags.contains(DescriptorFlags::RATED)
            || descriptor
                .flags
                .intersects(DescriptorFlags::NO_SAMPLE | DescriptorFlags::DROPPED)
        {
            return;
        }
        if !sample.valid
            || stamp_after(
                descriptor.sent_at,
                self.first_sent_stamp,
                descriptor.end_offset,
                sample.last_end_offset,
            )
        {
            sample.valid = true;
            sample.prior_delivered = descriptor.delivered;
            sample.prior_stamp = descriptor.delivered_stamp;
            sample.app_limited = descriptor.flags.contains(DescriptorFlags::APP_LIMITED);
            sample.retransmitted = descriptor.flags.contains(DescriptorFlags::RETRANSMITTED);
            sample.last_end_offset = descriptor.end_offset;
            self.first_sent_stamp = descriptor.sent_at;
            sample.send_interval_micros =
                stamp_micros(descriptor.sent_at.wrapping_sub(descriptor.first_sent_stamp));
        }
        if descriptor.flags.contains(DescriptorFlags::SACKED) {
            descriptor.flags.remove(DescriptorFlags::RATED);
        }
    }

    /// Completes a [`RateSample`] at the end of ACK processing (`rateGenerate` parity).
    #[allow(clippy::too_many_arguments)]
    pub fn rate_generate(
        &mut self,
        sample: &mut RateSample,
        newly_delivered: u32,
        lost: u32,
        now_ns: i64,
        epoch_ns: i64,
        min_rtt_micros: u32,
        sack_reneging: bool,
    ) {
        if self.app_limited != 0 && (self.delivered.wrapping_sub(self.app_limited) as i32) > 0 {
            self.app_limited = 0;
        }
        let stamp = ns_to_stamp(now_ns - epoch_ns);
        if newly_delivered > 0 {
            self.delivered_time_ns = now_ns;
            self.delivered_stamp = stamp;
        }
        sample.acked_sacked = newly_delivered;
        sample.losses = lost;
        if !sample.valid || sack_reneging {
            sample.delivered = -1;
            sample.interval_micros = -1;
            return;
        }
        sample.delivered = self.delivered.wrapping_sub(sample.prior_delivered) as i64;
        let send_micros = sample.send_interval_micros;
        let recv_micros = stamp_micros(stamp.wrapping_sub(sample.prior_stamp));
        sample.interval_micros = send_micros.max(recv_micros);
        sample.receive_interval_micros = recv_micros;
        if min_rtt_micros != u32::MAX && sample.interval_micros < (min_rtt_micros as i64) {
            sample.interval_micros = -1;
            return;
        }
        if !sample.app_limited
            || (sample.delivered as u128) * (self.rate_interval_micros as u128)
                >= (self.rate_delivered as u128) * (sample.interval_micros as u128)
        {
            self.rate_delivered = sample.delivered as u32;
            self.rate_interval_micros = sample.interval_micros as u32;
            self.rate_app_limited = sample.app_limited;
        }
    }

    /// Marks the connection application-limited if the send buffer is under-supplied.
    pub fn mark_app_limited(&mut self, in_flight: u32) {
        self.app_limited = self.delivered.wrapping_add(in_flight).max(1);
    }
}
