//! TCP congestion control (Reno, CUBIC, BBRv1), PRR, Pacing, RACK-TLP,
//! Jacobson/Karels SRTT/RTTVAR/RTO, and DSACK/undo (`stack_go_tcp_cong.go`,
//! `stack_go_tcp_cubic.go`, `stack_go_tcp_bbr.go`, `stack_go_tcp_ack.go` parity).

use bitflags::bitflags;
use rand::Rng;
use sing_tun_core::{Result, TunError};

use crate::rate::{
    ns_to_stamp, stamp_after, stamp_micros, DeliveryRateEstimator, MinMax, RateSample,
};
use crate::ring::{DescriptorFlags, Scoreboard, SentDescriptor};
use crate::wheel::WHEEL_TICK_NS;

// ============================================================================
// Core Constants & Types
// ============================================================================

pub const INITIAL_WINDOW: u32 = 10;
pub const INFINITE_SSTHRESH: u32 = 0x7fff_ffff;
pub const INITIAL_REORDERING: u32 = 3;
pub const MAX_REORDERING: u32 = 300;
pub const MIN_RTT_WINDOW_MS: u32 = 300_000; // 300s
pub const PACING_SLOW_START_RATIO: u64 = 200;
pub const PACING_AVOIDANCE_RATIO: u64 = 120;
pub const MIN_TSO_SEGMENTS: u32 = 2;
pub const TSO_RTT_SHIFT: u32 = 9;
pub const PACING_SHIFT: u32 = 10;
pub const PACING_UNPACED_SEGMENTS: u32 = 10;
pub const RACK_RECOVERY_THRESHOLD: u8 = 16;
pub const RACK_TIMEOUT_MIN_MICROS: i64 = 2_000;
pub const MAX_CONGESTION_SIZE: u64 = 4 << 20;
pub const HEADER_SCRATCH_SIZE: usize = 128;

pub const RTO_FLOOR_MICROS: i32 = 300_000;
pub const RTO_INITIAL_MICROS: i32 = 1_000_000;
pub const RTO_MAX_MICROS: i32 = 60_000_000;
pub const RTO_GRANULARITY_MICROS: i32 = (WHEEL_TICK_NS / 1_000) as i32;

pub const PROBE_FLOOR_MICROS: i32 = 50_000;
pub const PROBE_DELAYED_ACK_MICROS: i32 = 200_000;
pub const PROBE_NO_SAMPLE_MICROS: i32 = 1_000_000;
pub const PROBE_ATTEMPTS_MAX: u8 = 1;

/// Supported congestion control algorithms (`goCongestionRegistry` parity).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum CongestionAlgorithm {
    #[default]
    Cubic,
    Bbr,
    Reno,
}

impl CongestionAlgorithm {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Cubic => "cubic",
            Self::Bbr => "bbr",
            Self::Reno => "reno",
        }
    }

    pub const fn uses_pacing(self) -> bool {
        matches!(self, Self::Bbr)
    }

    pub const fn has_custom_cong_control(self) -> bool {
        matches!(self, Self::Bbr)
    }
}

/// Resolves a congestion control name (`""` -> `"cubic"`, `"cubic"`, `"bbr"`, `"reno"`),
/// returning `TunError::UnknownCongestionControl` on unknown names (`goLookupCongestionControl` parity).
pub fn lookup_congestion_control(name: &str) -> Result<CongestionAlgorithm> {
    match name {
        "" | "cubic" => Ok(CongestionAlgorithm::Cubic),
        "bbr" => Ok(CongestionAlgorithm::Bbr),
        "reno" => Ok(CongestionAlgorithm::Reno),
        other => Err(TunError::UnknownCongestionControl(other.to_string())),
    }
}

/// Linux TCP congestion avoidance state (`tcp_ca_state` / `goCongestion*` parity).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum CaState {
    #[default]
    Open = 0,
    Disorder = 1,
    Cwr = 2,
    Recovery = 3,
    Loss = 4,
}

/// Congestion window lifecycle events (`goCongestionEvent*` parity).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CaEvent {
    WindowRestart = 0,
    CompleteCwr = 1,
    Loss = 2,
}

/// Retransmission action returned by fast-retransmit / loss alert processing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RexmitAction {
    None = 0,
    Lost = 1,
    New = 2,
}

bitflags! {
    /// Per-ACK classification flags (`goAckFlags` parity).
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct AckFlags: u32 {
        const DATA                = 1 << 0;
        const WINDOW_UPDATE       = 1 << 1;
        const DATA_ACKED          = 1 << 2;
        const RETRANSMITTED_ACKED = 1 << 3;
        const DATA_SACKED         = 1 << 4;
        const ORIGINAL_SACKED     = 1 << 5;
        const UNACKED_ADVANCED    = 1 << 6;
        const DSACK               = 1 << 7;
        const MAYBE_DELAYED       = 1 << 8;
        const DSACK_PROBE         = 1 << 9;
        const RENEGING            = 1 << 10;
        const KEEP_TIMER          = 1 << 11;

        const NOT_DUPLICATE    = Self::DATA.bits() | Self::WINDOW_UPDATE.bits() | Self::DATA_ACKED.bits();
        const ALERT            = Self::DATA_SACKED.bits() | Self::DSACK.bits();
        const FORWARD_PROGRESS = Self::DATA_ACKED.bits() | Self::DATA_SACKED.bits();
    }
}

/// ACK timing sample passed to `packets_acked` hooks (`goAckSample` parity).
#[derive(Clone, Copy, Debug, Default)]
pub struct AckSample {
    pub packets_acked: u32,
    pub round_trip_micros: i64,
    pub in_flight_bytes: u64,
}

/// Summary of packets currently in the scoreboard (`goFlightSummary` parity).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlightSummary {
    pub packets_end: u64,
    pub packets_out: u32,
    pub sacked_out: u32,
    pub lost_out: u32,
    pub retransmit_out: u32,
    pub retransmitted: u32,
}

impl FlightSummary {
    #[inline]
    pub const fn in_flight(&self) -> u32 {
        self.packets_out
            .saturating_sub(self.sacked_out.saturating_add(self.lost_out))
            .saturating_add(self.retransmit_out)
    }

    #[inline]
    pub const fn left_out(&self) -> u32 {
        self.sacked_out.saturating_add(self.lost_out)
    }
}

// ============================================================================
// CUBIC (`net/ipv4/tcp_cubic.c` & `stack_go_tcp_cubic.go` 1:1 parity)
// ============================================================================

const CUBIC_BETA_SCALE: u32 = 1024;
const CUBIC_HZ: u32 = 10;
const CUBIC_BETA: u32 = 717;
const CUBIC_SCALE: u64 = 41;
const CUBIC_HYSTART_ACK_TRAIN: u8 = 1;
const CUBIC_HYSTART_DELAY: u8 = 2;
const CUBIC_HYSTART_DETECT: u8 = CUBIC_HYSTART_ACK_TRAIN | CUBIC_HYSTART_DELAY;
const CUBIC_HYSTART_MIN_SAMPLES: u8 = 8;
const CUBIC_HYSTART_DELAY_MIN: u32 = 4_000;
const CUBIC_HYSTART_DELAY_MAX: u32 = 16_000;
const CUBIC_HYSTART_LOW_WINDOW: u32 = 16;
const CUBIC_HYSTART_ACK_DELTA: i64 = 2_000;
const CUBIC_JIFFIES_PER_SECOND: u64 = 1_000;
const CUBIC_UPDATE_INTERVAL: i32 = (CUBIC_JIFFIES_PER_SECOND / 32) as i32;

const CUBIC_BETA_SCALE_FACTOR: u32 =
    8 * (CUBIC_BETA_SCALE + CUBIC_BETA) / 3 / (CUBIC_BETA_SCALE - CUBIC_BETA);
const CUBIC_RTT_SCALE: u64 = CUBIC_SCALE * 10;
const CUBIC_FACTOR: u64 = (1u64 << (10 + 3 * CUBIC_HZ)) / (CUBIC_SCALE * 10);

const CUBIC_ROOT_TABLE: [u8; 64] = [
    0, 54, 54, 54, 118, 118, 118, 118, 123, 129, 134, 138, 143, 147, 151, 156, 157, 161, 164, 168,
    170, 173, 176, 179, 181, 185, 187, 190, 192, 194, 197, 199, 200, 202, 204, 206, 209, 211, 213,
    215, 217, 219, 221, 222, 224, 225, 227, 229, 231, 232, 234, 236, 237, 239, 240, 242, 244, 245,
    246, 248, 250, 251, 252, 254,
];

/// Exact Linux/Go integer cube-root routine (`cubic_root` / `goCubicRoot`).
pub const fn go_cubic_root(a: u64) -> u32 {
    let b = 64 - a.leading_zeros();
    if b < 7 {
        return ((CUBIC_ROOT_TABLE[a as usize] as u32) + 35) >> 6;
    }
    let b = ((b * 84) >> 8) - 1;
    let shift = (a >> (b * 3)) as usize;
    let x = (((CUBIC_ROOT_TABLE[shift] as u32) + 10) << b) >> 6;
    let x = 2 * x + (a / ((x as u64) * ((x - 1) as u64))) as u32;
    (x * 341) >> 10
}

#[inline]
const fn cubic_clamp_delay(val: u32) -> u32 {
    if val < CUBIC_HYSTART_DELAY_MIN {
        CUBIC_HYSTART_DELAY_MIN
    } else if val > CUBIC_HYSTART_DELAY_MAX {
        CUBIC_HYSTART_DELAY_MAX
    } else {
        val
    }
}

#[inline]
pub const fn cubic_jiffies(now_ns: i64) -> u32 {
    ((now_ns / 1_000_000) as u32).wrapping_add(1)
}

#[inline]
pub const fn cubic_micros(now_ns: i64) -> i64 {
    now_ns / 1_000
}

/// CUBIC congestion control state (`goCubicState` parity).
#[derive(Clone, Debug, Default)]
pub struct CubicState {
    pub count: u32,
    pub last_max_window: u32,
    pub last_window: u32,
    pub last_time: u32,
    pub origin_point: u32,
    pub time_to_origin: u32,
    pub min_delay: u32,
    pub epoch_start: u32,
    pub ack_count: u32,
    pub reno_window: u32,
    pub sample_count: u8,
    pub found: bool,
    pub round_start: i64,
    pub end_offset: u64,
    pub last_ack: i64,
    pub current_round_trip: u32,
}

impl CubicState {
    pub fn new(now_ns: i64, sent_tail: u64) -> Self {
        let mut s = Self::default();
        s.reset();
        s.hystart_reset(now_ns, sent_tail);
        s
    }

    pub fn reset(&mut self) {
        self.count = 0;
        self.last_max_window = 0;
        self.last_window = 0;
        self.last_time = 0;
        self.origin_point = 0;
        self.time_to_origin = 0;
        self.min_delay = 0;
        self.epoch_start = 0;
        self.ack_count = 0;
        self.reno_window = 0;
        self.found = false;
    }

    pub fn hystart_reset(&mut self, now_ns: i64, sent_tail: u64) {
        let now = cubic_micros(now_ns);
        self.round_start = now;
        self.last_ack = now;
        self.end_offset = sent_tail;
        self.current_round_trip = u32::MAX;
        self.sample_count = 0;
    }

    pub fn on_tx_start(&mut self, now_ns: i64, idle_ns: i64) {
        let delta_ms = idle_ns / 1_000_000;
        if self.epoch_start != 0 && delta_ms > 0 {
            let now = cubic_jiffies(now_ns);
            self.epoch_start = self.epoch_start.wrapping_add(delta_ms as u32);
            if (self.epoch_start.wrapping_sub(now) as i32) > 0 {
                self.epoch_start = now;
            }
        }
    }

    pub fn update(&mut self, now_ns: i64, window: u32, acked: u32) {
        let now = cubic_jiffies(now_ns);
        self.ack_count = self.ack_count.saturating_add(acked);
        if self.last_window == window
            && (now.wrapping_sub(self.last_time) as i32) <= CUBIC_UPDATE_INTERVAL
        {
            return;
        }
        if self.epoch_start == 0 || now != self.last_time {
            self.last_window = window;
            self.last_time = now;
            if self.epoch_start == 0 {
                self.epoch_start = now;
                self.ack_count = acked;
                self.reno_window = window;
                if self.last_max_window <= window {
                    self.time_to_origin = 0;
                    self.origin_point = window;
                } else {
                    self.time_to_origin =
                        go_cubic_root(CUBIC_FACTOR * ((self.last_max_window - window) as u64));
                    self.origin_point = self.last_max_window;
                }
            }
            let mut t = now.wrapping_sub(self.epoch_start) as u64;
            t += (self.min_delay as u64).div_ceil(1000);
            t <<= CUBIC_HZ;
            t /= CUBIC_JIFFIES_PER_SECOND;
            let t_origin = self.time_to_origin as u64;
            let offset = t.abs_diff(t_origin);
            let delta = (((CUBIC_RTT_SCALE as u128)
                * (offset as u128)
                * (offset as u128)
                * (offset as u128))
                >> (10 + 3 * CUBIC_HZ)) as u32;
            let target = if t < t_origin {
                self.origin_point.saturating_sub(delta)
            } else {
                self.origin_point.saturating_add(delta)
            };
            if target > window {
                self.count = window / (target - window);
            } else {
                self.count = 100 * window;
            }
            if self.last_max_window == 0 && self.count > 20 {
                self.count = 20;
            }
        }
        let friendly_delta = (window * CUBIC_BETA_SCALE_FACTOR) >> 3;
        if friendly_delta > 0 {
            while self.ack_count > friendly_delta {
                self.ack_count -= friendly_delta;
                self.reno_window += 1;
            }
        }
        if self.reno_window > window {
            let max_count = window / (self.reno_window - window);
            if self.count > max_count {
                self.count = max_count;
            }
        }
        self.count = self.count.max(2);
    }

    pub fn slow_start_threshold(&mut self, window: u32) -> u32 {
        self.epoch_start = 0;
        if window < self.last_max_window {
            self.last_max_window = ((window as u64) * ((CUBIC_BETA_SCALE + CUBIC_BETA) as u64)
                / (2 * CUBIC_BETA_SCALE as u64)) as u32;
        } else {
            self.last_max_window = window;
        }
        (((window as u64) * (CUBIC_BETA as u64) / (CUBIC_BETA_SCALE as u64)) as u32).max(2)
    }

    fn hystart_ack_delay(pacing_rate: u64, gso_max_size: u32) -> u32 {
        if pacing_rate == 0 {
            return 0;
        }
        let micros_per_ms = 1_000u64;
        let calc = (gso_max_size as u64) * 4 * 1_000_000 / pacing_rate;
        micros_per_ms.min(calc) as u32
    }

    #[allow(clippy::too_many_arguments)]
    pub fn hystart_update(
        &mut self,
        now_ns: i64,
        send_unacked: u64,
        sent_tail: u64,
        cwnd: u32,
        ssthresh: &mut u32,
        pacing_rate: u64,
        gso_max_size: u32,
        paced: bool,
        delay: u32,
    ) {
        if send_unacked > self.end_offset {
            self.hystart_reset(now_ns, sent_tail);
        }
        if cwnd < CUBIC_HYSTART_LOW_WINDOW {
            return;
        }
        if (CUBIC_HYSTART_DETECT & CUBIC_HYSTART_ACK_TRAIN) != 0 {
            let now = cubic_micros(now_ns);
            if now - self.last_ack <= CUBIC_HYSTART_ACK_DELTA {
                self.last_ack = now;
                let mut threshold =
                    (self.min_delay + Self::hystart_ack_delay(pacing_rate, gso_max_size)) as i64;
                if !paced {
                    threshold >>= 1;
                }
                if now - self.round_start > threshold {
                    self.found = true;
                    *ssthresh = cwnd;
                }
            }
        }
        if (CUBIC_HYSTART_DETECT & CUBIC_HYSTART_DELAY) != 0 {
            if self.current_round_trip > delay {
                self.current_round_trip = delay;
            }
            if self.sample_count < CUBIC_HYSTART_MIN_SAMPLES {
                self.sample_count += 1;
            } else if self.current_round_trip
                > self.min_delay + cubic_clamp_delay(self.min_delay >> 3)
            {
                self.found = true;
                *ssthresh = cwnd;
            }
        }
    }
}

// ============================================================================
// BBRv1 (`net/ipv4/tcp_bbr.c` & `stack_go_tcp_bbr.go` 1:1 parity)
// ============================================================================

pub const BBR_BW_SCALE: u32 = 24;
pub const BBR_BW_UNIT: u64 = 1 << BBR_BW_SCALE;
pub const BBR_SCALE: u32 = 8;
pub const BBR_UNIT: u32 = 1 << BBR_SCALE;
pub const BBR_CYCLE_LENGTH: usize = 8;

const BBR_BW_ROUNDS: u32 = (BBR_CYCLE_LENGTH as u32) + 2;
pub const BBR_MIN_RTT_WINDOW_MS: u32 = 10_000;
pub const BBR_PROBE_RTT_MODE_MS: u32 = 200;
const BBR_MIN_TSO_RATE: u64 = 1_200_000;
const BBR_PACING_MARGIN_PERCENT: u64 = 1;
pub const BBR_HIGH_GAIN: u32 = BBR_UNIT * 2885 / 1000 + 1;
pub const BBR_DRAIN_GAIN: u32 = BBR_UNIT * 1000 / 2885;
pub const BBR_WINDOW_GAIN: u32 = BBR_UNIT * 2;
const BBR_CYCLE_RANDOM: u32 = 7;
pub const BBR_CWND_MIN_TARGET: u32 = 4;
const BBR_FULL_BW_THRESH: u32 = BBR_UNIT * 5 / 4;
const BBR_FULL_BW_COUNT: u32 = 3;
const BBR_LT_MIN_ROUNDS: u32 = 4;
const BBR_LT_LOSS_THRESH: u64 = 50;
const BBR_LT_BW_RATIO: u64 = (BBR_UNIT / 8) as u64;
const BBR_LT_BW_DIFF: u64 = 4000 / 8;
const BBR_LT_MAX_ROUNDS: u32 = 48;
const BBR_EXTRA_ACKED_GAIN: u32 = BBR_UNIT;
const BBR_EXTRA_ACKED_WIN_ROUNDS: u32 = 5;
const BBR_ACK_EPOCH_RESET_THRESH: u32 = 1 << 20;
const BBR_EXTRA_ACKED_MAX_MICROS: u64 = 100_000;

pub const BBR_PACING_GAINS: [u32; BBR_CYCLE_LENGTH] = [
    BBR_UNIT * 5 / 4,
    BBR_UNIT * 3 / 4,
    BBR_UNIT,
    BBR_UNIT,
    BBR_UNIT,
    BBR_UNIT,
    BBR_UNIT,
    BBR_UNIT,
];

/// Operating phase of BBRv1 (`goBBRMode*` parity).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum BbrMode {
    #[default]
    Startup = 0,
    Drain = 1,
    ProbeBw = 2,
    ProbeRtt = 3,
}

#[inline]
const fn bbr_jiffies(now_ns: i64) -> u32 {
    (now_ns / 1_000_000) as u32
}

#[inline]
const fn bbr_after(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

/// Full BBRv1 congestion controller state (`goBBRState` parity).
#[derive(Clone, Debug)]
pub struct BbrState {
    pub min_rtt_micros: u32,
    pub min_rtt_stamp: u32,
    pub probe_rtt_done: u32,
    pub bandwidth: MinMax,
    pub round_trip_count: u32,
    pub next_round_delivered: u32,
    pub cycle_stamp_ns: i64,
    pub mode: BbrMode,
    pub prev_ca_state: CaState,
    pub packet_conservation: bool,
    pub round_start: bool,
    pub idle_restart: bool,
    pub probe_rtt_round_done: bool,
    pub lt_sampling: bool,
    pub lt_rounds: u32,
    pub lt_use_bw: bool,
    pub lt_bw: u32,
    pub lt_last_delivered: u32,
    pub lt_last_stamp_ns: i64,
    pub lt_last_lost: u32,
    pub pacing_gain: u32,
    pub cwnd_gain: u32,
    pub full_bw_reached: bool,
    pub full_bw_count: u32,
    pub cycle_index: usize,
    pub seen_rtt: bool,
    pub prior_cwnd: u32,
    pub full_bw: u32,
    pub ack_epoch_stamp_ns: i64,
    pub extra_acked: [u32; 2],
    pub ack_epoch_acked: u32,
    pub extra_acked_win_rounds: u32,
    pub extra_acked_win_idx: usize,
}

impl Default for BbrState {
    fn default() -> Self {
        Self::new(0, 0, u32::MAX)
    }
}

impl BbrState {
    pub fn new(now_ns: i64, delivered: u32, min_rtt_micros: u32) -> Self {
        Self {
            min_rtt_micros,
            min_rtt_stamp: bbr_jiffies(now_ns),
            probe_rtt_done: 0,
            bandwidth: MinMax::new(0, 0),
            round_trip_count: 0,
            next_round_delivered: delivered,
            cycle_stamp_ns: now_ns,
            mode: BbrMode::Startup,
            prev_ca_state: CaState::Open,
            packet_conservation: false,
            round_start: false,
            idle_restart: false,
            probe_rtt_round_done: false,
            lt_sampling: false,
            lt_rounds: 0,
            lt_use_bw: false,
            lt_bw: 0,
            lt_last_delivered: delivered,
            lt_last_stamp_ns: now_ns,
            lt_last_lost: 0,
            pacing_gain: BBR_HIGH_GAIN,
            cwnd_gain: BBR_HIGH_GAIN,
            full_bw_reached: false,
            full_bw_count: 0,
            cycle_index: 0,
            seen_rtt: false,
            prior_cwnd: 0,
            full_bw: 0,
            ack_epoch_stamp_ns: now_ns,
            extra_acked: [0, 0],
            ack_epoch_acked: 0,
            extra_acked_win_rounds: 0,
            extra_acked_win_idx: 0,
        }
    }

    #[inline]
    pub fn current_bw(&self) -> u32 {
        if self.lt_use_bw {
            self.lt_bw
        } else {
            self.bandwidth.get()
        }
    }

    #[inline]
    pub fn extra_acked_max(&self) -> u32 {
        self.extra_acked[0].max(self.extra_acked[1])
    }

    pub fn rate_bytes_per_sec(mss: u32, rate: u64, gain: u32) -> u64 {
        let mut r = (rate as u128) * (mss as u128);
        r *= gain as u128;
        r >>= BBR_SCALE;
        r *= (1_000_000 / 100 * (100 - BBR_PACING_MARGIN_PERCENT)) as u128;
        (r >> BBR_BW_SCALE) as u64
    }

    pub fn min_tso_segments(pacing_rate: u64) -> u32 {
        if pacing_rate < (BBR_MIN_TSO_RATE >> 3) {
            1
        } else {
            2
        }
    }

    pub fn tso_segments_goal(pacing_rate: u64, mss: u32) -> u32 {
        let max_frame = (0xffff - 1 - HEADER_SCRATCH_SIZE) as u64;
        let bytes = (pacing_rate >> PACING_SHIFT).min(max_frame);
        let segs = ((bytes / (mss.max(1) as u64)) as u32).max(Self::min_tso_segments(pacing_rate));
        segs.min(0x7f)
    }

    pub fn bdp(&self, bw: u32, gain: u32) -> u32 {
        if self.min_rtt_micros == u32::MAX {
            return INITIAL_WINDOW;
        }
        let w = (bw as u64) * (self.min_rtt_micros as u64);
        ((((w as u128) * (gain as u128)) >> BBR_SCALE).saturating_add((BBR_BW_UNIT - 1) as u128)
            / (BBR_BW_UNIT as u128)) as u32
    }

    pub fn quantization_budget(&self, pacing_rate: u64, mss: u32, mut window: u32) -> u32 {
        window += 3 * Self::tso_segments_goal(pacing_rate, mss);
        window = (window + 1) & !1;
        if self.mode == BbrMode::ProbeBw && self.cycle_index == 0 {
            window += 2;
        }
        window
    }

    pub fn inflight(&self, pacing_rate: u64, mss: u32, bw: u32, gain: u32) -> u32 {
        self.quantization_budget(pacing_rate, mss, self.bdp(bw, gain))
    }

    pub fn ack_aggregation_window(&self) -> u32 {
        if BBR_EXTRA_ACKED_GAIN == 0 || !self.full_bw_reached {
            return 0;
        }
        let max_aggr =
            ((self.current_bw() as u64) * BBR_EXTRA_ACKED_MAX_MICROS / BBR_BW_UNIT) as u32;
        let aggr = (BBR_EXTRA_ACKED_GAIN * self.extra_acked_max()) >> BBR_SCALE;
        aggr.min(max_aggr)
    }

    fn save_cwnd(&mut self, cwnd: u32) {
        if self.prev_ca_state < CaState::Recovery && self.mode != BbrMode::ProbeRtt {
            self.prior_cwnd = cwnd;
        } else {
            self.prior_cwnd = self.prior_cwnd.max(cwnd);
        }
    }

    fn reset_lt_interval(&mut self, delivered_time_ns: i64, delivered: u32, lost: u32) {
        self.lt_last_stamp_ns = delivered_time_ns;
        self.lt_last_delivered = delivered;
        self.lt_last_lost = lost;
        self.lt_rounds = 0;
    }

    fn reset_lt_sampling(&mut self, delivered_time_ns: i64, delivered: u32, lost: u32) {
        self.lt_bw = 0;
        self.lt_use_bw = false;
        self.lt_sampling = false;
        self.reset_lt_interval(delivered_time_ns, delivered, lost);
    }

    fn lt_interval_done(
        &mut self,
        mss: u32,
        delivered_time_ns: i64,
        delivered: u32,
        lost: u32,
        bw: u32,
    ) {
        if self.lt_bw != 0 {
            let diff = bw.abs_diff(self.lt_bw);
            if (diff as u64) * (BBR_UNIT as u64) <= BBR_LT_BW_RATIO * (self.lt_bw as u64)
                || Self::rate_bytes_per_sec(mss, diff as u64, BBR_UNIT) <= BBR_LT_BW_DIFF
            {
                self.lt_bw = (bw + self.lt_bw) >> 1;
                self.lt_use_bw = true;
                self.pacing_gain = BBR_UNIT;
                self.lt_rounds = 0;
                return;
            }
        }
        self.lt_bw = bw;
        self.reset_lt_interval(delivered_time_ns, delivered, lost);
    }

    fn advance_cycle_phase(&mut self, delivered_time_ns: i64) {
        self.cycle_index = (self.cycle_index + 1) & (BBR_CYCLE_LENGTH - 1);
        self.cycle_stamp_ns = delivered_time_ns;
    }

    fn reset_probe_bw_mode(&mut self, delivered_time_ns: i64) {
        self.mode = BbrMode::ProbeBw;
        let rnd = rand::thread_rng().gen_range(0..BBR_CYCLE_RANDOM) as usize;
        self.cycle_index = BBR_CYCLE_LENGTH - 1 - rnd;
        self.advance_cycle_phase(delivered_time_ns);
    }

    fn reset_mode(&mut self, delivered_time_ns: i64) {
        if !self.full_bw_reached {
            self.mode = BbrMode::Startup;
        } else {
            self.reset_probe_bw_mode(delivered_time_ns);
        }
    }

    pub fn update_gains(&mut self) {
        match self.mode {
            BbrMode::Startup => {
                self.pacing_gain = BBR_HIGH_GAIN;
                self.cwnd_gain = BBR_HIGH_GAIN;
            }
            BbrMode::Drain => {
                self.pacing_gain = BBR_DRAIN_GAIN;
                self.cwnd_gain = BBR_HIGH_GAIN;
            }
            BbrMode::ProbeBw => {
                self.pacing_gain = if self.lt_use_bw {
                    BBR_UNIT
                } else {
                    BBR_PACING_GAINS[self.cycle_index]
                };
                self.cwnd_gain = BBR_WINDOW_GAIN;
            }
            BbrMode::ProbeRtt => {
                self.pacing_gain = BBR_UNIT;
                self.cwnd_gain = BBR_UNIT;
            }
        }
    }
}

// ============================================================================
// Unified TCP Sender Core (Congestion + PRR + Pacing + RACK-TLP + RTT/RTO + Undo)
// ============================================================================

#[derive(Clone, Debug)]
enum AlgoState {
    Reno,
    Cubic(CubicState),
    Bbr(BbrState),
}

/// Complete sender-side congestion, RTT/RTO, pacing, PRR, and RACK-TLP state machine.
#[derive(Clone, Debug)]
pub struct TcpSenderCore {
    pub algorithm: CongestionAlgorithm,
    algo_state: AlgoState,
    pub ca_state: CaState,
    pub cwnd: u32,
    pub ssthresh: u32,
    pub cwnd_clamp: u32,
    pub cwnd_count: u32,
    pub cwnd_used: u32,
    pub cwnd_stamp_ns: i64,
    pub prior_cwnd: u32,
    pub prior_ssthresh: u32,
    pub reduction_delivered: u32,
    pub reduction_retransmits: u32,
    pub reduction_segments_out: u32,

    pub srtt_micros: i32,
    pub rttvar_micros: i32,
    pub rto_micros: i32,
    pub rtt_min: MinMax,

    pub rate: DeliveryRateEstimator,
    pub flight: FlightSummary,
    pub pacing_rate: u64,
    pub pacing_stamp_ns: i64,
    pub frame_limit: u32,

    pub effective_mss: u32,
    pub sack_permitted: bool,
    pub timestamps_enabled: bool,
    pub gso_enabled: bool,

    pub window_limited: bool,
    pub max_packets_out: u32,
    pub data_segments_out: u32,
    pub packet_credit_base: u32,

    pub lost: u32,
    pub reno_sacked: u32,
    pub reordering: u32,
    pub reordering_seen: u32,
    pub total_retransmits: u64,
    pub duplicate_segments: u64,

    pub undo_marker: u64,
    pub undo_retransmits: i32,
    pub high_seq: u64,
    pub probe_high_seq: u64,
    pub probe_retransmitted: bool,
    pub probe_attempts: u8,
    pub retransmit_attempts: u8,
    pub retransmit_stamp: u32,
    pub last_ts_echo: u32,
    pub frto: bool,
    pub sack_reneging: bool,

    pub rack_end_offset: u64,
    pub rack_rtt_micros: i64,
    pub rack_stamp: i32,
    pub rack_advanced: bool,
    pub rack_dsack_seen: bool,
    pub rack_last_delivered: u32,
    pub reorder_window_steps: u32,
    pub reorder_window_persist: u8,
}

impl TcpSenderCore {
    pub fn new(
        algorithm: CongestionAlgorithm,
        effective_mss: u32,
        now_ns: i64,
        epoch_ns: i64,
        sent_tail: u64,
    ) -> Self {
        let mss = effective_mss.max(48);
        let cwnd_clamp = ((MAX_CONGESTION_SIZE / (mss as u64)) as u32).max(2);
        let rate = DeliveryRateEstimator::new(now_ns, epoch_ns);
        let rtt_min = MinMax::new(0, u32::MAX);

        let mut core = Self {
            algorithm,
            algo_state: AlgoState::Reno,
            ca_state: CaState::Open,
            cwnd: INITIAL_WINDOW,
            ssthresh: INFINITE_SSTHRESH,
            cwnd_clamp,
            cwnd_count: 0,
            cwnd_used: 0,
            cwnd_stamp_ns: now_ns,
            prior_cwnd: 0,
            prior_ssthresh: 0,
            reduction_delivered: 0,
            reduction_retransmits: 0,
            reduction_segments_out: 0,
            srtt_micros: 0,
            rttvar_micros: 0,
            rto_micros: RTO_INITIAL_MICROS,
            rtt_min,
            rate,
            flight: FlightSummary::default(),
            pacing_rate: 0,
            pacing_stamp_ns: now_ns,
            frame_limit: 0,
            effective_mss: mss,
            sack_permitted: true,
            timestamps_enabled: true,
            gso_enabled: false,
            window_limited: true,
            max_packets_out: INITIAL_WINDOW,
            data_segments_out: 0,
            packet_credit_base: 0,
            lost: 0,
            reno_sacked: 0,
            reordering: INITIAL_REORDERING,
            reordering_seen: 0,
            total_retransmits: 0,
            duplicate_segments: 0,
            undo_marker: 0,
            undo_retransmits: -1,
            high_seq: sent_tail,
            probe_high_seq: 0,
            probe_retransmitted: false,
            probe_attempts: 0,
            retransmit_attempts: 0,
            retransmit_stamp: 0,
            last_ts_echo: 0,
            frto: false,
            sack_reneging: false,
            rack_end_offset: 0,
            rack_rtt_micros: 0,
            rack_stamp: 0,
            rack_advanced: false,
            rack_dsack_seen: false,
            rack_last_delivered: 0,
            reorder_window_steps: 1,
            reorder_window_persist: 0,
        };

        match algorithm {
            CongestionAlgorithm::Reno => {
                core.algo_state = AlgoState::Reno;
                core.update_pacing_rate();
            }
            CongestionAlgorithm::Cubic => {
                core.algo_state = AlgoState::Cubic(CubicState::new(now_ns, sent_tail));
                core.update_pacing_rate();
            }
            CongestionAlgorithm::Bbr => {
                let mut bbr = BbrState::new(now_ns, 0, core.rtt_min.get());
                core.bbr_init_pacing_rate(&mut bbr);
                core.algo_state = AlgoState::Bbr(bbr);
            }
        }
        core
    }

    pub fn cubic_state(&self) -> Option<&CubicState> {
        match &self.algo_state {
            AlgoState::Cubic(c) => Some(c),
            _ => None,
        }
    }

    pub fn bbr_state(&self) -> Option<&BbrState> {
        match &self.algo_state {
            AlgoState::Bbr(b) => Some(b),
            _ => None,
        }
    }

    pub fn bbr_state_mut(&mut self) -> Option<&mut BbrState> {
        match &mut self.algo_state {
            AlgoState::Bbr(b) => Some(b),
            _ => None,
        }
    }

    fn bbr_init_pacing_rate(&mut self, bbr: &mut BbrState) {
        let mut rtt = 1_000u64;
        if self.srtt_micros > 0 {
            rtt = (self.srtt_micros.max(1)) as u64;
            bbr.seen_rtt = true;
        }
        let bw = (self.cwnd as u64) * BBR_BW_UNIT / rtt;
        self.pacing_rate = BbrState::rate_bytes_per_sec(self.effective_mss, bw, BBR_HIGH_GAIN);
    }

    #[inline]
    pub const fn in_slow_start(&self) -> bool {
        self.cwnd < self.ssthresh
    }

    #[inline]
    pub const fn in_window_reduction(&self) -> bool {
        matches!(self.ca_state, CaState::Cwr | CaState::Recovery)
    }

    #[inline]
    pub fn current_ssthresh(&self) -> u32 {
        if self.in_window_reduction() {
            self.ssthresh
        } else {
            self.ssthresh.max((self.cwnd >> 1) + (self.cwnd >> 2))
        }
    }

    #[inline]
    pub fn set_cwnd(&mut self, window: u32) {
        self.cwnd = window.clamp(1, self.cwnd_clamp);
    }

    #[inline]
    pub const fn is_window_limited(&self) -> bool {
        if self.window_limited {
            return true;
        }
        if self.in_slow_start() {
            return self.cwnd < 2 * self.max_packets_out;
        }
        false
    }

    pub fn gso_max_size(&self) -> u32 {
        let mss = self.effective_mss.max(1);
        if self.gso_enabled {
            (61440 / mss * mss).max(mss)
        } else {
            (0xffff / mss * mss).max(mss)
        }
    }

    /// Standard slow-start exponential growth (`GoConn.slowStart` parity).
    pub fn slow_start(&mut self, acked: u32) -> u32 {
        let window = self.cwnd.saturating_add(acked).min(self.ssthresh);
        let remaining = acked - (window - self.cwnd);
        self.set_cwnd(window);
        remaining
    }

    /// Standard additive-increase step (`GoConn.congAvoidAI` parity).
    pub fn cong_avoid_ai(&mut self, w: u32, acked: u32) {
        let w = w.max(1);
        if self.cwnd_count >= w {
            self.cwnd_count = 0;
            self.set_cwnd(self.cwnd + 1);
        }
        self.cwnd_count = self.cwnd_count.saturating_add(acked);
        if self.cwnd_count >= w {
            let delta = self.cwnd_count / w;
            self.cwnd_count -= delta * w;
            self.set_cwnd(self.cwnd + delta);
        }
    }

    pub fn compute_ssthresh(&mut self) -> u32 {
        let cwnd = self.cwnd;
        match &mut self.algo_state {
            AlgoState::Reno => (cwnd >> 1).max(2),
            AlgoState::Cubic(cubic) => cubic.slow_start_threshold(cwnd),
            AlgoState::Bbr(bbr) => {
                bbr.save_cwnd(cwnd);
                self.ssthresh
            }
        }
    }

    pub fn undo_cwnd(&mut self) -> u32 {
        let cwnd = self.cwnd;
        let prior = self.prior_cwnd;
        let delivered_time = self.rate.delivered_time_ns;
        let delivered = self.rate.delivered;
        let lost = self.lost;
        match &mut self.algo_state {
            AlgoState::Reno | AlgoState::Cubic(_) => cwnd.max(prior),
            AlgoState::Bbr(bbr) => {
                bbr.full_bw = 0;
                bbr.full_bw_count = 0;
                bbr.reset_lt_sampling(delivered_time, delivered, lost);
                cwnd
            }
        }
    }

    pub fn set_ca_state(&mut self, new_state: CaState, now_ns: i64, sent_tail: u64) {
        if new_state == CaState::Loss {
            match &mut self.algo_state {
                AlgoState::Reno => {}
                AlgoState::Cubic(cubic) => {
                    cubic.reset();
                    cubic.hystart_reset(now_ns, sent_tail);
                }
                AlgoState::Bbr(bbr) => {
                    bbr.prev_ca_state = CaState::Loss;
                    bbr.full_bw = 0;
                    bbr.round_start = true;
                    let mut loss_sample = RateSample::new(self.flight.in_flight());
                    loss_sample.losses = 1;
                    self.bbr_lt_sample(&loss_sample);
                }
            }
        }
        self.ca_state = new_state;
    }

    pub fn on_tx_start(&mut self, now_ns: i64, idle_ns: i64) {
        let app_limited = self.rate.app_limited != 0;
        let cwnd = self.cwnd;
        let srtt = self.srtt_micros;
        let mss = self.effective_mss;
        match &mut self.algo_state {
            AlgoState::Reno => {}
            AlgoState::Cubic(cubic) => cubic.on_tx_start(now_ns, idle_ns),
            AlgoState::Bbr(bbr) => {
                if app_limited {
                    bbr.idle_restart = true;
                    bbr.ack_epoch_stamp_ns = now_ns;
                    bbr.ack_epoch_acked = 0;
                    match bbr.mode {
                        BbrMode::ProbeBw => {
                            let bw = bbr.current_bw();
                            let rate = BbrState::rate_bytes_per_sec(mss, bw as u64, BBR_UNIT);
                            if bbr.full_bw_reached || rate > self.pacing_rate {
                                self.pacing_rate = rate;
                            }
                        }
                        BbrMode::ProbeRtt
                            if bbr.probe_rtt_done != 0
                                && bbr_after(bbr_jiffies(now_ns), bbr.probe_rtt_done) =>
                        {
                            bbr.min_rtt_stamp = bbr_jiffies(now_ns);
                            let restored = cwnd.max(bbr.prior_cwnd);
                            bbr.reset_mode(self.rate.delivered_time_ns);
                            let _ = srtt;
                            self.set_cwnd(restored);
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    pub fn on_packets_acked(
        &mut self,
        now_ns: i64,
        send_unacked: u64,
        sent_tail: u64,
        sample: &AckSample,
    ) {
        if sample.round_trip_micros < 0 {
            return;
        }
        let gso_max = self.gso_max_size();
        let pacing_rate = self.pacing_rate;
        let paced = self.algorithm.uses_pacing();
        let in_ss = self.in_slow_start();
        let cwnd = self.cwnd;
        if let AlgoState::Cubic(cubic) = &mut self.algo_state {
            if cubic.epoch_start != 0
                && (cubic_jiffies(now_ns).wrapping_sub(cubic.epoch_start) as i32)
                    < (CUBIC_JIFFIES_PER_SECOND as i32)
            {
                return;
            }
            let delay = (sample.round_trip_micros.max(1)) as u32;
            if cubic.min_delay == 0 || cubic.min_delay > delay {
                cubic.min_delay = delay;
            }
            if !cubic.found && in_ss {
                cubic.hystart_update(
                    now_ns,
                    send_unacked,
                    sent_tail,
                    cwnd,
                    &mut self.ssthresh,
                    pacing_rate,
                    gso_max,
                    paced,
                    delay,
                );
            }
        }
    }

    /// Proportional Rate Reduction (`net/ipv4/tcp_input.c:tcp_cwnd_reduction` / `reduceWindow` parity).
    pub fn prr_reduce(&mut self, newly_acked_sacked: u32, newly_lost: u32, flags: AckFlags) {
        if newly_acked_sacked == 0 || self.prior_cwnd == 0 {
            return;
        }
        let in_flight = self.flight.in_flight();
        self.reduction_delivered = self.reduction_delivered.saturating_add(newly_acked_sacked);
        let out = self.reduction_retransmits.wrapping_add(
            self.data_segments_out
                .wrapping_sub(self.reduction_segments_out),
        );
        let delta = (self.ssthresh as i64) - (in_flight as i64);
        let mut send_count = if delta < 0 {
            let dividend = (self.ssthresh as u64) * (self.reduction_delivered as u64)
                + (self.prior_cwnd as u64)
                - 1;
            ((dividend / (self.prior_cwnd as u64)) as i64) - (out as i64)
        } else {
            let mut sc =
                ((self.reduction_delivered as i64) - (out as i64)).max(newly_acked_sacked as i64);
            if flags.contains(AckFlags::UNACKED_ADVANCED) && newly_lost == 0 {
                sc += 1;
            }
            delta.min(sc)
        };
        send_count = if out == 0 {
            send_count.max(1)
        } else {
            send_count.max(0)
        };
        self.set_cwnd(in_flight.saturating_add(send_count as u32));
    }

    pub fn init_window_reduction(&mut self, sent_tail: u64) {
        self.high_seq = sent_tail;
        self.probe_high_seq = 0;
        self.cwnd_count = 0;
        self.prior_cwnd = self.cwnd;
        self.reduction_delivered = 0;
        self.reduction_retransmits = 0;
        self.reduction_segments_out = self.data_segments_out;
        self.ssthresh = self.compute_ssthresh();
    }

    pub fn end_window_reduction(&mut self, now_ns: i64) {
        if self.algorithm.has_custom_cong_control() {
            return;
        }
        if self.ssthresh < INFINITE_SSTHRESH
            && (self.ca_state == CaState::Cwr || self.undo_marker != 0)
        {
            self.set_cwnd(self.ssthresh);
            self.cwnd_stamp_ns = now_ns;
        }
    }

    pub fn init_undo(&mut self, send_unacked: u64) {
        self.undo_marker = send_unacked;
        self.undo_retransmits = self.flight.retransmit_out as i32;
        if self.probe_high_seq != 0 && self.probe_retransmitted {
            self.undo_retransmits += 1;
        }
        if self.undo_retransmits == 0 {
            self.undo_retransmits = -1;
        }
    }

    pub fn enter_cwr(&mut self, now_ns: i64, sent_tail: u64) {
        self.prior_ssthresh = 0;
        if self.ca_state < CaState::Cwr {
            self.undo_marker = 0;
            self.init_window_reduction(sent_tail);
            self.set_ca_state(CaState::Cwr, now_ns, sent_tail);
        }
    }

    pub fn enter_recovery(
        &mut self,
        now_ns: i64,
        send_unacked: u64,
        sent_tail: u64,
        any_rexmit: bool,
    ) {
        if !any_rexmit {
            self.retransmit_stamp = 0;
        }
        self.prior_ssthresh = 0;
        self.init_undo(send_unacked);
        if !self.in_window_reduction() {
            self.prior_ssthresh = self.current_ssthresh();
            self.init_window_reduction(sent_tail);
        }
        self.set_ca_state(CaState::Recovery, now_ns, sent_tail);
    }

    /// Runs congestion control update for an ACK (`congestionControl` parity).
    pub fn on_congestion_control(
        &mut self,
        now_ns: i64,
        acked_sacked: u32,
        flags: AckFlags,
        sample: &RateSample,
    ) {
        if self.algorithm == CongestionAlgorithm::Bbr {
            self.bbr_main(now_ns, sample);
            return;
        }
        if self.in_window_reduction() {
            self.prr_reduce(acked_sacked, sample.losses, flags);
        } else if self.may_raise_window(flags) {
            self.run_cong_avoid(now_ns, acked_sacked);
            self.cwnd_stamp_ns = now_ns;
        }
        self.update_pacing_rate();
    }

    fn may_raise_window(&self, flags: AckFlags) -> bool {
        if self.reordering > INITIAL_REORDERING {
            flags.intersects(AckFlags::FORWARD_PROGRESS)
        } else {
            flags.contains(AckFlags::DATA_ACKED)
        }
    }

    pub fn run_cong_avoid(&mut self, now_ns: i64, mut acked: u32) {
        if !self.is_window_limited() {
            return;
        }
        if self.in_slow_start() {
            acked = self.slow_start(acked);
            if acked == 0 {
                return;
            }
        }
        match self.algorithm {
            CongestionAlgorithm::Reno => {
                let w = self.cwnd;
                self.cong_avoid_ai(w, acked);
            }
            CongestionAlgorithm::Cubic => {
                let cwnd = self.cwnd;
                let count = if let AlgoState::Cubic(cubic) = &mut self.algo_state {
                    cubic.update(now_ns, cwnd, acked);
                    cubic.count
                } else {
                    cwnd
                };
                self.cong_avoid_ai(count, acked);
            }
            CongestionAlgorithm::Bbr => {}
        }
    }

    fn bbr_lt_sample(&mut self, sample: &RateSample) {
        let delivered_time = self.rate.delivered_time_ns;
        let delivered = self.rate.delivered;
        let lost_total = self.lost;
        let mss = self.effective_mss;
        let AlgoState::Bbr(bbr) = &mut self.algo_state else {
            return;
        };
        if bbr.lt_use_bw {
            if bbr.mode == BbrMode::ProbeBw && bbr.round_start {
                bbr.lt_rounds += 1;
                if bbr.lt_rounds >= BBR_LT_MAX_ROUNDS {
                    bbr.reset_lt_sampling(delivered_time, delivered, lost_total);
                    bbr.reset_probe_bw_mode(delivered_time);
                }
            }
            return;
        }
        if !bbr.lt_sampling {
            if sample.losses == 0 {
                return;
            }
            bbr.reset_lt_interval(delivered_time, delivered, lost_total);
            bbr.lt_sampling = true;
        }
        if sample.app_limited {
            bbr.reset_lt_sampling(delivered_time, delivered, lost_total);
            return;
        }
        if bbr.round_start {
            bbr.lt_rounds += 1;
        }
        if bbr.lt_rounds < BBR_LT_MIN_ROUNDS {
            return;
        }
        if bbr.lt_rounds > 4 * BBR_LT_MIN_ROUNDS {
            bbr.reset_lt_sampling(delivered_time, delivered, lost_total);
            return;
        }
        if sample.losses == 0 {
            return;
        }
        let lost = lost_total.wrapping_sub(bbr.lt_last_lost);
        let deliv = delivered.wrapping_sub(bbr.lt_last_delivered);
        if deliv == 0 || ((lost as u64) << BBR_SCALE) < BBR_LT_LOSS_THRESH * (deliv as u64) {
            return;
        }
        let t_ms = (delivered_time - bbr.lt_last_stamp_ns) / 1_000_000;
        if t_ms < 1 {
            return;
        }
        if t_ms >= (u32::MAX as i64) / 1000 {
            bbr.reset_lt_sampling(delivered_time, delivered, lost_total);
            return;
        }
        let bw = (deliv as u64) * BBR_BW_UNIT / ((t_ms as u64) * 1000);
        bbr.lt_interval_done(mss, delivered_time, delivered, lost_total, bw as u32);
    }

    fn bbr_packets_in_net_at_departure(
        &self,
        bbr: &BbrState,
        now_ns: i64,
        inflight_now: u32,
    ) -> u32 {
        let departure = self.pacing_stamp_ns.max(now_ns);
        let interval_micros = ((departure - now_ns) / 1_000) as u64;
        let interval_delivered =
            (((bbr.current_bw() as u64) * interval_micros) >> BBR_BW_SCALE) as u32;
        let mut inflight_at_dep = inflight_now;
        if bbr.pacing_gain > BBR_UNIT {
            inflight_at_dep += BbrState::tso_segments_goal(self.pacing_rate, self.effective_mss);
        }
        inflight_at_dep.saturating_sub(interval_delivered)
    }

    /// Main BBRv1 state machine step (`goBBRMain` parity).
    pub fn bbr_main(&mut self, now_ns: i64, sample: &RateSample) {
        // 1. Update bandwidth & round tracking
        {
            let delivered = self.rate.delivered;
            if let AlgoState::Bbr(bbr) = &mut self.algo_state {
                bbr.round_start = false;
                if sample.delivered >= 0
                    && sample.interval_micros > 0
                    && (sample
                        .prior_delivered
                        .wrapping_sub(bbr.next_round_delivered) as i32)
                        >= 0
                {
                    bbr.next_round_delivered = delivered;
                    bbr.round_trip_count = bbr.round_trip_count.wrapping_add(1);
                    bbr.round_start = true;
                    bbr.packet_conservation = false;
                }
            }
        }
        if sample.delivered >= 0 && sample.interval_micros > 0 {
            self.bbr_lt_sample(sample);
            if let AlgoState::Bbr(bbr) = &mut self.algo_state {
                let bw = ((sample.delivered as u128) * (BBR_BW_UNIT as u128)
                    / (sample.interval_micros as u128))
                    .min(u32::MAX as u128) as u32;
                if !sample.app_limited || bw >= bbr.bandwidth.get() {
                    bbr.bandwidth
                        .running_max(BBR_BW_ROUNDS, bbr.round_trip_count, bw);
                }
            }
        }

        // 2. Update ACK aggregation (ExtraAcked)
        {
            let delivered_time = self.rate.delivered_time_ns;
            let cwnd = self.cwnd;
            if let AlgoState::Bbr(bbr) = &mut self.algo_state {
                if BBR_EXTRA_ACKED_GAIN != 0
                    && sample.acked_sacked > 0
                    && sample.delivered >= 0
                    && sample.interval_micros > 0
                {
                    if bbr.round_start {
                        bbr.extra_acked_win_rounds = (bbr.extra_acked_win_rounds + 1).min(0x1f);
                        if bbr.extra_acked_win_rounds >= BBR_EXTRA_ACKED_WIN_ROUNDS {
                            bbr.extra_acked_win_rounds = 0;
                            bbr.extra_acked_win_idx = 1 - bbr.extra_acked_win_idx;
                            bbr.extra_acked[bbr.extra_acked_win_idx] = 0;
                        }
                    }
                    let epoch_micros =
                        ((delivered_time - bbr.ack_epoch_stamp_ns) / 1_000).max(0) as u64;
                    let prod = (bbr.current_bw() as u128) * (epoch_micros as u128);
                    let mut expected_acked = BBR_ACK_EPOCH_RESET_THRESH;
                    if prod < (BBR_ACK_EPOCH_RESET_THRESH as u128) * (BBR_BW_UNIT as u128) {
                        expected_acked = (prod / (BBR_BW_UNIT as u128)) as u32;
                    }
                    if bbr.ack_epoch_acked <= expected_acked
                        || bbr.ack_epoch_acked + sample.acked_sacked >= BBR_ACK_EPOCH_RESET_THRESH
                    {
                        bbr.ack_epoch_acked = 0;
                        bbr.ack_epoch_stamp_ns = delivered_time;
                        expected_acked = 0;
                    }
                    bbr.ack_epoch_acked = (bbr.ack_epoch_acked + sample.acked_sacked).min(0xf_ffff);
                    let extra = (bbr.ack_epoch_acked - expected_acked).min(cwnd);
                    if extra > bbr.extra_acked[bbr.extra_acked_win_idx] {
                        bbr.extra_acked[bbr.extra_acked_win_idx] = extra;
                    }
                }
            }
        }

        // 3. Update ProbeBW cycle phase
        {
            let delivered_time = self.rate.delivered_time_ns;
            let pacing_rate = self.pacing_rate;
            let mss = self.effective_mss;
            let next_phase = if let AlgoState::Bbr(bbr) = &self.algo_state {
                if bbr.mode == BbrMode::ProbeBw {
                    let full_len =
                        delivered_time - bbr.cycle_stamp_ns > (bbr.min_rtt_micros as i64) * 1_000;
                    if bbr.pacing_gain == BBR_UNIT {
                        full_len
                    } else {
                        let inflight = self.bbr_packets_in_net_at_departure(
                            bbr,
                            now_ns,
                            sample.prior_in_flight,
                        );
                        let bw = bbr.bandwidth.get();
                        if bbr.pacing_gain > BBR_UNIT {
                            full_len
                                && (sample.losses > 0
                                    || inflight
                                        >= bbr.inflight(pacing_rate, mss, bw, bbr.pacing_gain))
                        } else {
                            full_len || inflight <= bbr.inflight(pacing_rate, mss, bw, BBR_UNIT)
                        }
                    }
                } else {
                    false
                }
            } else {
                false
            };
            if next_phase {
                if let AlgoState::Bbr(bbr) = &mut self.algo_state {
                    bbr.advance_cycle_phase(delivered_time);
                }
            }
        }

        // 4. Check full bandwidth reached & Drain transition
        {
            let delivered_time = self.rate.delivered_time_ns;
            let pacing_rate = self.pacing_rate;
            let mss = self.effective_mss;
            let cur_inflight = self.flight.in_flight();
            let mut new_ssthresh = None;
            let mut exit_drain = false;
            if let AlgoState::Bbr(bbr) = &mut self.algo_state {
                if !bbr.full_bw_reached && bbr.round_start && !sample.app_limited {
                    let thresh =
                        (((bbr.full_bw as u64) * (BBR_FULL_BW_THRESH as u64)) >> BBR_SCALE) as u32;
                    if bbr.bandwidth.get() >= thresh {
                        bbr.full_bw = bbr.bandwidth.get();
                        bbr.full_bw_count = 0;
                    } else {
                        bbr.full_bw_count += 1;
                        bbr.full_bw_reached = bbr.full_bw_count >= BBR_FULL_BW_COUNT;
                    }
                }
                if bbr.mode == BbrMode::Startup && bbr.full_bw_reached {
                    bbr.mode = BbrMode::Drain;
                    new_ssthresh =
                        Some(bbr.inflight(pacing_rate, mss, bbr.bandwidth.get(), BBR_UNIT));
                }
            }
            if let Some(ss) = new_ssthresh {
                self.ssthresh = ss;
            }
            if let AlgoState::Bbr(bbr) = &self.algo_state {
                if bbr.mode == BbrMode::Drain {
                    let dep_inflight =
                        self.bbr_packets_in_net_at_departure(bbr, now_ns, cur_inflight);
                    if dep_inflight <= bbr.inflight(pacing_rate, mss, bbr.bandwidth.get(), BBR_UNIT)
                    {
                        exit_drain = true;
                    }
                }
            }
            if exit_drain {
                if let AlgoState::Bbr(bbr) = &mut self.algo_state {
                    bbr.reset_probe_bw_mode(delivered_time);
                }
            }
        }

        // 5. Update min RTT & ProbeRTT mode
        {
            let now_jiffies = bbr_jiffies(now_ns);
            let cur_inflight = self.flight.in_flight();
            let delivered = self.rate.delivered;
            let delivered_time = self.rate.delivered_time_ns;
            let cwnd = self.cwnd;
            let mut restore_cwnd = None;
            let mut mark_app_lim = false;
            if let AlgoState::Bbr(bbr) = &mut self.algo_state {
                let filter_expired = bbr_after(
                    now_jiffies,
                    bbr.min_rtt_stamp.wrapping_add(BBR_MIN_RTT_WINDOW_MS),
                );
                if sample.round_trip_micros >= 0
                    && ((sample.round_trip_micros as u32) < bbr.min_rtt_micros
                        || (filter_expired && !sample.ack_delayed))
                {
                    bbr.min_rtt_micros = sample.round_trip_micros as u32;
                    bbr.min_rtt_stamp = now_jiffies;
                }
                if BBR_PROBE_RTT_MODE_MS > 0
                    && filter_expired
                    && !bbr.idle_restart
                    && bbr.mode != BbrMode::ProbeRtt
                {
                    bbr.mode = BbrMode::ProbeRtt;
                    bbr.save_cwnd(cwnd);
                    bbr.probe_rtt_done = 0;
                }
                if bbr.mode == BbrMode::ProbeRtt {
                    mark_app_lim = true;
                    if bbr.probe_rtt_done == 0 && cur_inflight <= BBR_CWND_MIN_TARGET {
                        bbr.probe_rtt_done = now_jiffies.wrapping_add(BBR_PROBE_RTT_MODE_MS);
                        bbr.probe_rtt_round_done = false;
                        bbr.next_round_delivered = delivered;
                    } else if bbr.probe_rtt_done != 0 {
                        if bbr.round_start {
                            bbr.probe_rtt_round_done = true;
                        }
                        if bbr.probe_rtt_round_done && bbr_after(now_jiffies, bbr.probe_rtt_done) {
                            bbr.min_rtt_stamp = now_jiffies;
                            restore_cwnd = Some(cwnd.max(bbr.prior_cwnd));
                            bbr.reset_mode(delivered_time);
                        }
                    }
                }
                if sample.delivered > 0 {
                    bbr.idle_restart = false;
                }
            }
            if mark_app_lim {
                self.rate.mark_app_limited(cur_inflight);
            }
            if let Some(restored) = restore_cwnd {
                self.set_cwnd(restored);
            }
        }

        // 6. Update gains, pacing rate, and target cwnd
        let (bw, pacing_gain, cwnd_gain, seen_rtt, full_reached) =
            if let AlgoState::Bbr(bbr) = &mut self.algo_state {
                bbr.update_gains();
                (
                    bbr.current_bw(),
                    bbr.pacing_gain,
                    bbr.cwnd_gain,
                    bbr.seen_rtt,
                    bbr.full_bw_reached,
                )
            } else {
                return;
            };

        if !seen_rtt && self.srtt_micros > 0 {
            let mut tmp_bbr = match &self.algo_state {
                AlgoState::Bbr(b) => b.clone(),
                _ => unreachable!(),
            };
            self.bbr_init_pacing_rate(&mut tmp_bbr);
            if let AlgoState::Bbr(bbr) = &mut self.algo_state {
                bbr.seen_rtt = tmp_bbr.seen_rtt;
            }
        }
        let rate = BbrState::rate_bytes_per_sec(self.effective_mss, bw as u64, pacing_gain);
        if full_reached || rate > self.pacing_rate {
            self.pacing_rate = rate;
        }

        let acked = sample.acked_sacked;
        let in_flight = self.flight.in_flight();
        let delivered = self.rate.delivered;
        let ca_state = self.ca_state;
        let pacing_rate = self.pacing_rate;
        let mss = self.effective_mss;
        let mut window = self.cwnd;
        let mut is_probe_rtt = false;

        if let AlgoState::Bbr(bbr) = &mut self.algo_state {
            if acked != 0 {
                let prev_state = bbr.prev_ca_state;
                if sample.losses > 0 {
                    window = ((window as i64) - (sample.losses as i64)).max(1) as u32;
                }
                if ca_state == CaState::Recovery && prev_state != CaState::Recovery {
                    bbr.packet_conservation = true;
                    bbr.next_round_delivered = delivered;
                    window = in_flight + acked;
                } else if prev_state >= CaState::Recovery && ca_state < CaState::Recovery {
                    window = window.max(bbr.prior_cwnd);
                    bbr.packet_conservation = false;
                }
                bbr.prev_ca_state = ca_state;
                if bbr.packet_conservation {
                    window = window.max(in_flight + acked);
                } else {
                    let mut target = bbr.bdp(bw, cwnd_gain);
                    target += bbr.ack_aggregation_window();
                    target = bbr.quantization_budget(pacing_rate, mss, target);
                    if bbr.full_bw_reached {
                        window = (window + acked).min(target);
                    } else if window < target || delivered < INITIAL_WINDOW {
                        window += acked;
                    }
                    window = window.max(BBR_CWND_MIN_TARGET);
                }
            }
            is_probe_rtt = bbr.mode == BbrMode::ProbeRtt;
        }
        self.set_cwnd(window);
        if is_probe_rtt {
            let clamped = self.cwnd.min(BBR_CWND_MIN_TARGET);
            self.set_cwnd(clamped);
        }
    }

    // ========================================================================
    // Pacing, TSO Frame Sizing, Jacobson/Karels RTT & RTO, RACK-TLP & Undo
    // ========================================================================

    pub fn update_pacing_rate(&mut self) {
        let mut rate = (self.effective_mss as u64) * (1_000_000 / 100);
        if self.cwnd < self.ssthresh / 2 {
            rate *= PACING_SLOW_START_RATIO;
        } else {
            rate *= PACING_AVOIDANCE_RATIO;
        }
        rate *= self.cwnd.max(self.flight.packets_out) as u64;
        if self.srtt_micros > 0 {
            rate /= self.srtt_micros as u64;
        }
        self.pacing_rate = rate;
    }

    pub fn advance_pacing(&mut self, now_ns: i64, length: usize) {
        if self.pacing_rate == 0 || self.data_segments_out < PACING_UNPACED_SEGMENTS {
            self.pacing_stamp_ns = now_ns;
            return;
        }
        let prior = self.pacing_stamp_ns;
        let stamp = prior.max(now_ns);
        let mut len_ns = ((length as u128) * 1_000_000_000u128 / (self.pacing_rate as u128)) as i64;
        let credit = stamp - prior;
        len_ns -= (len_ns / 2).min(credit);
        self.pacing_stamp_ns = stamp + len_ns;
    }

    pub fn update_frame_limit(&mut self) {
        if self.pacing_rate == 0 {
            self.frame_limit = 0;
            return;
        }
        let mut bytes = self.pacing_rate >> PACING_SHIFT;
        let shift = self.rtt_min.get() >> TSO_RTT_SHIFT;
        let gso_max = self.gso_max_size() as u64;
        if shift < 64 {
            bytes += gso_max >> shift;
        }
        bytes = bytes.min(gso_max);
        let min_segs = match self.algorithm {
            CongestionAlgorithm::Bbr => BbrState::min_tso_segments(self.pacing_rate),
            _ => MIN_TSO_SEGMENTS,
        };
        let mss = self.effective_mss.max(1) as u64;
        let segs = ((bytes / mss) as u32).max(min_segs);
        self.frame_limit = ((segs as u64) * mss).min(gso_max) as u32;
    }

    /// Jacobson/Karels SRTT, RTTVAR, and RTO update (`ackUpdateRoundTrip` parity).
    pub fn update_rtt(
        &mut self,
        flags: AckFlags,
        mut seq_rtt_micros: i64,
        sack_rtt_micros: i64,
        mut ctrl_rtt_micros: i64,
        sample: &mut RateSample,
        now_ns: i64,
    ) {
        if seq_rtt_micros < 0 {
            seq_rtt_micros = sack_rtt_micros;
        }
        sample.round_trip_micros = ctrl_rtt_micros;
        if seq_rtt_micros < 0 {
            return;
        }
        if ctrl_rtt_micros < 0 {
            ctrl_rtt_micros = seq_rtt_micros;
            sample.round_trip_micros = ctrl_rtt_micros;
        }
        let clamped_ctrl = ctrl_rtt_micros.min(RTO_MAX_MICROS as i64).max(1) as u32;
        if !(flags.contains(AckFlags::MAYBE_DELAYED) && clamped_ctrl > self.rtt_min.get()) {
            self.rtt_min
                .running_min(MIN_RTT_WINDOW_MS, (now_ns / 1_000_000) as u32, clamped_ctrl);
        }
        let measured = seq_rtt_micros.min(RTO_MAX_MICROS as i64).max(1) as i32;
        if self.srtt_micros == 0 {
            self.srtt_micros = measured;
            self.rttvar_micros = measured / 2;
        } else {
            let diff = (measured - self.srtt_micros).abs();
            self.rttvar_micros += (diff - self.rttvar_micros) / 4;
            self.srtt_micros += (measured - self.srtt_micros) / 8;
        }
        let deviation = (4 * self.rttvar_micros).max(RTO_GRANULARITY_MICROS);
        self.rto_micros = (self.srtt_micros + deviation).clamp(RTO_FLOOR_MICROS, RTO_MAX_MICROS);
    }

    /// Advances RACK reference point (`rackAdvance` parity).
    pub fn rack_advance(
        &mut self,
        descriptor: &SentDescriptor,
        end_offset: u64,
        now_ns: i64,
        epoch_ns: i64,
    ) {
        if descriptor
            .flags
            .intersects(DescriptorFlags::NO_SAMPLE | DescriptorFlags::DROPPED)
        {
            return;
        }
        let now_stamp = ns_to_stamp(now_ns - epoch_ns);
        let rtt = stamp_micros(now_stamp.wrapping_sub(descriptor.sent_at));
        let min_rtt = self.rtt_min.get();
        if min_rtt != u32::MAX
            && rtt < (min_rtt as i64)
            && descriptor.flags.contains(DescriptorFlags::RETRANSMITTED)
        {
            return;
        }
        self.rack_advanced = true;
        self.rack_rtt_micros = rtt;
        if self.rack_end_offset == 0
            || stamp_after(
                descriptor.sent_at,
                self.rack_stamp,
                end_offset,
                self.rack_end_offset,
            )
        {
            self.rack_stamp = descriptor.sent_at;
            self.rack_end_offset = end_offset;
        }
    }

    pub fn rack_reorder_window(&self) -> i64 {
        if self.reordering_seen == 0 {
            if self.ca_state >= CaState::Recovery {
                return 0;
            }
            if self.flight.sacked_out >= self.reordering {
                return 0;
            }
        }
        let min_rtt = self.rtt_min.get();
        if min_rtt == u32::MAX {
            return 0;
        }
        let quarter = ((min_rtt >> 2) as i64) * (self.reorder_window_steps as i64);
        quarter.min(self.srtt_micros as i64)
    }

    pub fn rack_descriptor_timeout(
        &self,
        descriptor: &SentDescriptor,
        reorder_window: i64,
        now_ns: i64,
        epoch_ns: i64,
    ) -> i64 {
        let now_stamp = ns_to_stamp(now_ns - epoch_ns);
        self.rack_rtt_micros + reorder_window
            - stamp_micros(now_stamp.wrapping_sub(descriptor.sent_at))
    }

    /// Scans `scoreboard` using RACK timestamps, marking lost segments and returning any positive
    /// remaining reorder timer wait in microseconds (`rackDetectLoss` parity).
    pub fn rack_detect_loss(
        &mut self,
        scoreboard: &mut Scoreboard,
        transmitted_tail: u64,
        now_ns: i64,
        epoch_ns: i64,
    ) -> i64 {
        if self.rack_end_offset == 0 {
            return 0;
        }
        let reorder_win = self.rack_reorder_window();
        let mut timeout = 0i64;
        let ordered = self.flight.retransmitted == 0;

        for descriptor in &mut scoreboard.entries {
            if descriptor.flags.contains(DescriptorFlags::SACKED) {
                continue;
            }
            if descriptor.flags.contains(DescriptorFlags::LOST)
                && !descriptor.flags.contains(DescriptorFlags::RETRANSMIT_OUT)
            {
                continue;
            }
            if !stamp_after(
                self.rack_stamp,
                descriptor.sent_at,
                self.rack_end_offset,
                descriptor.end_offset,
            ) {
                if ordered {
                    break;
                }
                continue;
            }
            let remaining = self.rack_descriptor_timeout(descriptor, reorder_win, now_ns, epoch_ns);
            if remaining <= 0 {
                self.mark_lost(descriptor, transmitted_tail);
            } else {
                timeout = timeout.max(remaining);
            }
        }
        timeout
    }

    pub fn mark_lost(&mut self, descriptor: &mut SentDescriptor, transmitted_tail: u64) {
        if descriptor.flags.contains(DescriptorFlags::SACKED)
            || descriptor.end_offset > transmitted_tail
        {
            return;
        }
        if descriptor.flags.contains(DescriptorFlags::LOST) {
            if descriptor.flags.contains(DescriptorFlags::RETRANSMIT_OUT) {
                descriptor.flags.remove(DescriptorFlags::RETRANSMIT_OUT);
                self.flight.retransmit_out = self.flight.retransmit_out.saturating_sub(1);
                self.lost = self.lost.wrapping_add(1);
            }
            return;
        }
        descriptor.flags.insert(DescriptorFlags::LOST);
        self.flight.lost_out += 1;
        self.lost = self.lost.wrapping_add(1);
    }

    pub fn rack_update_reorder_window(&mut self, sample: &RateSample) {
        if !self.sack_permitted || !sample.valid {
            return;
        }
        if (sample
            .prior_delivered
            .wrapping_sub(self.rack_last_delivered) as i32)
            < 0
        {
            self.rack_dsack_seen = false;
        }
        if self.rack_dsack_seen {
            self.reorder_window_steps = (self.reorder_window_steps + 1).min(0xff);
            self.rack_dsack_seen = false;
            self.rack_last_delivered = self.rate.delivered;
            self.reorder_window_persist = RACK_RECOVERY_THRESHOLD;
        } else if self.reorder_window_persist == 0 {
            self.reorder_window_steps = 1;
        }
    }

    /// Computes Tail Loss Probe (TLP) timeout in microseconds if eligible (`armProbe` parity).
    pub fn compute_tlp_timeout_micros(
        &self,
        has_outstanding: bool,
        unacked: u64,
        sent_tail: u64,
    ) -> Option<i32> {
        if self.probe_attempts >= PROBE_ATTEMPTS_MAX
            || !has_outstanding
            || !self.sack_permitted
            || !matches!(self.ca_state, CaState::Open | CaState::Cwr)
        {
            return None;
        }
        let mut timeout = if self.srtt_micros > 0 {
            (2 * self.srtt_micros).max(PROBE_FLOOR_MICROS)
        } else {
            PROBE_NO_SAMPLE_MICROS
        };
        if sent_tail.saturating_sub(unacked) <= 2 * (self.effective_mss as u64) {
            timeout += PROBE_DELAYED_ACK_MICROS;
        }
        if timeout >= self.rto_micros {
            return None;
        }
        Some(timeout)
    }

    pub fn summarize_flight(&mut self, scoreboard: &Scoreboard, send_unacked: u64, sent_tail: u64) {
        let mut summary = FlightSummary::default();
        for d in &scoreboard.entries {
            if d.flags.contains(DescriptorFlags::RETRANSMITTED) {
                summary.retransmitted += 1;
            }
            if d.flags.contains(DescriptorFlags::SACKED) {
                summary.sacked_out += 1;
                continue;
            }
            if d.flags.contains(DescriptorFlags::LOST) {
                summary.lost_out += 1;
            }
            if d.flags.contains(DescriptorFlags::RETRANSMIT_OUT) {
                summary.retransmit_out += 1;
            }
        }
        if !self.sack_permitted {
            summary.sacked_out = self.reno_sacked;
        }
        let mut end = send_unacked;
        if let Some(last) = scoreboard.entries.last() {
            end = last.end_offset;
        }
        if sent_tail > end {
            end = sent_tail;
        }
        summary.packets_out = self.data_segments_out.wrapping_sub(self.packet_credit_base);
        summary.packets_end = end;
        self.flight = summary;
    }

    pub fn echoed_ts_before(&self, stamp: u32) -> bool {
        self.timestamps_enabled
            && self.last_ts_echo != 0
            && (self.last_ts_echo.wrapping_sub(stamp) as i32) < 0
    }

    pub fn packet_delayed(&self, send_unacked: u64) -> bool {
        if self.retransmit_stamp != 0 {
            return self.echoed_ts_before(self.retransmit_stamp);
        }
        if !self.sack_permitted && send_unacked >= self.high_seq {
            return false;
        }
        true
    }

    pub fn may_undo(&self, send_unacked: u64) -> bool {
        self.undo_marker != 0 && (self.undo_retransmits == 0 || self.packet_delayed(send_unacked))
    }

    pub fn undo_window_reduction(
        &mut self,
        scoreboard: &mut Scoreboard,
        send_unacked: u64,
        sent_tail: u64,
        now_ns: i64,
        unmark_loss: bool,
    ) {
        if unmark_loss {
            for d in &mut scoreboard.entries {
                d.flags.remove(DescriptorFlags::LOST);
            }
            self.summarize_flight(scoreboard, send_unacked, sent_tail);
        }
        if self.prior_ssthresh != 0 {
            let w = self.undo_cwnd();
            self.set_cwnd(w);
            if self.prior_ssthresh > self.ssthresh {
                self.ssthresh = self.prior_ssthresh;
            }
        }
        self.cwnd_stamp_ns = now_ns;
        self.undo_marker = 0;
        self.rack_advanced = true;
    }

    pub fn try_undo_dsack(
        &mut self,
        scoreboard: &mut Scoreboard,
        send_unacked: u64,
        sent_tail: u64,
        now_ns: i64,
    ) -> bool {
        if self.undo_marker != 0 && self.undo_retransmits == 0 {
            self.reorder_window_persist =
                (self.reorder_window_persist + 1).min(RACK_RECOVERY_THRESHOLD);
            self.undo_window_reduction(scoreboard, send_unacked, sent_tail, now_ns, false);
            return true;
        }
        false
    }
}
