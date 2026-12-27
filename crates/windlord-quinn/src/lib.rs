//! Zero-business-coupling `quinn-proto` congestion control adapter and shared factory backed by
//! the `104-Byte` pure fixed-point [`windlord_prob::ProbEngine`].

#![forbid(unsafe_code)]
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::module_name_repetitions,
    clippy::must_use_candidate
)]

use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use quinn_proto::RttEstimator;
use quinn_proto::congestion::{
    BbrConfig, Controller, ControllerFactory, ControllerMetrics, CubicConfig, NewRenoConfig,
};
use serde::{Deserialize, Serialize};
use windlord_prob::{BudgetPacer, ProbControlCore, ProbEngine, ProbParams, RttSnapshot};

/// Default high-BDP maximum congestion window for HTTP/3 QUIC endpoints (`32 MiB`).
pub const DEFAULT_H3_MAX_WINDOW_BYTES: u64 = 32 * 1024 * 1024;
/// Upper bound on configurable `h3_max_window_bytes` (`256 MiB`).
pub const MAX_H3_MAX_WINDOW_BYTES: u64 = 256 * 1024 * 1024;

const TICK_SCALE_US: u32 = 1000;
const DEFAULT_INITIAL_WINDOW_PACKETS: u64 = 10;
const MIN_MTU_BYTES: u32 = 576;
const CWND_MIN_SEGS: u64 = 2;
const RTT_SAMPLE_MAX_US: u128 = 30_000_000;
const DEFAULT_RTT_BASE_EXPIRE: Duration = Duration::from_secs(10);
// Fixed 4096-slot ring (~128 KiB/conn) capturing send-time `tx_inflight` for Form B attribution.
const SENT_RING_CAP: usize = 4096;
const SENT_RING_MASK: usize = SENT_RING_CAP - 1;

/// Selectable QUIC congestion control algorithm for HTTP/3 server and client endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum H3CongestionAlgo {
    /// `SSCP-PROB` (Form B self-attributed delay + noise-gated marginal loss derivative).
    #[default]
    #[serde(alias = "sscp-prob")]
    Prob,
    /// `quinn-proto` BBR congestion control.
    Bbr,
    /// RFC 9438 CUBIC congestion control.
    Cubic,
    /// RFC 9002 `NewReno` baseline congestion control.
    #[serde(alias = "newreno")]
    NewReno,
}

impl H3CongestionAlgo {
    /// Returns the canonical kebab-case identifier used in config and Prometheus labels.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prob => "prob",
            Self::Bbr => "bbr",
            Self::Cubic => "cubic",
            Self::NewReno => "new-reno",
        }
    }
}

/// Transport-level tuning options shared by QUIC server and upstream client endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H3TransportOptions {
    /// Selected QUIC congestion control algorithm.
    pub congestion: H3CongestionAlgo,
    /// Maximum congestion / send window in bytes (default: `32 MiB`).
    pub max_window_bytes: u64,
}

impl Default for H3TransportOptions {
    fn default() -> Self {
        Self {
            congestion: H3CongestionAlgo::Prob,
            max_window_bytes: DEFAULT_H3_MAX_WINDOW_BYTES,
        }
    }
}

/// Point-in-time snapshot of aggregated QUIC `PROB` telemetry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProbTelemetrySnapshot {
    /// Most recently observed smoothed congestion probability `cong_q_ema` (`0..=65535`).
    pub last_cong_q_ema: u16,
    /// Total ACK-frame `PROB` evaluations performed across attached connections.
    pub eval_total: u64,
    /// Total evaluations where `PROB` was in `DEC` due to loss / derivative `K` (policer indicator).
    pub dec_by_loss_total: u64,
}

impl ProbTelemetrySnapshot {
    /// Returns `dec_by_loss_total / eval_total` in basis points (`0..=10_000`).
    #[must_use]
    pub fn policer_ratio_bps(self) -> u16 {
        if self.eval_total == 0 {
            return 0;
        }
        ((u128::from(self.dec_by_loss_total) * 10_000) / u128::from(self.eval_total)).min(10_000)
            as u16
    }
}

/// Lock-free atomic telemetry sink attached to [`WindlordProbConfig`] factories.
#[derive(Debug, Default)]
pub struct ProbTelemetryCollector {
    last_cong_q_ema: AtomicU16,
    eval_total: AtomicU64,
    dec_by_loss_total: AtomicU64,
}

impl ProbTelemetryCollector {
    /// Creates an empty collector.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            last_cong_q_ema: AtomicU16::new(0),
            eval_total: AtomicU64::new(0),
            dec_by_loss_total: AtomicU64::new(0),
        }
    }

    /// Records one ACK-frame evaluation outcome without locking.
    #[inline]
    pub fn record(&self, cong_q_ema: u16, dec_by_loss: bool) {
        self.last_cong_q_ema.store(cong_q_ema, Ordering::Relaxed);
        self.eval_total.fetch_add(1, Ordering::Relaxed);
        if dec_by_loss {
            self.dec_by_loss_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Returns a point-in-time [`ProbTelemetrySnapshot`].
    #[must_use]
    pub fn snapshot(&self) -> ProbTelemetrySnapshot {
        ProbTelemetrySnapshot {
            last_cong_q_ema: self.last_cong_q_ema.load(Ordering::Relaxed),
            eval_total: self.eval_total.load(Ordering::Relaxed),
            dec_by_loss_total: self.dec_by_loss_total.load(Ordering::Relaxed),
        }
    }
}

/// Builds a `quinn-proto` [`ControllerFactory`] for `opts`.
#[must_use]
pub fn build_controller_factory(
    opts: H3TransportOptions,
) -> Arc<dyn ControllerFactory + Send + Sync + 'static> {
    build_controller_factory_with_telemetry(opts, None)
}

/// Builds a `quinn-proto` [`ControllerFactory`] for `opts`, optionally reporting `PROB`
/// telemetry into `telemetry`.
#[must_use]
pub fn build_controller_factory_with_telemetry(
    opts: H3TransportOptions,
    telemetry: Option<Arc<ProbTelemetryCollector>>,
) -> Arc<dyn ControllerFactory + Send + Sync + 'static> {
    let max_window = opts.max_window_bytes.clamp(65_536, MAX_H3_MAX_WINDOW_BYTES);
    match opts.congestion {
        H3CongestionAlgo::Prob => {
            let mut cfg = WindlordProbConfig::default().with_max_window(max_window);
            if let Some(col) = telemetry {
                cfg = cfg.with_telemetry(col);
            }
            Arc::new(cfg)
        }
        H3CongestionAlgo::Bbr => Arc::new(BbrConfig::default()),
        H3CongestionAlgo::Cubic => Arc::new(CubicConfig::default()),
        H3CongestionAlgo::NewReno => Arc::new(NewRenoConfig::default()),
    }
}

/// Configuration factory implementing [`quinn_proto::congestion::ControllerFactory`].
#[derive(Clone, Debug)]
pub struct WindlordProbConfig {
    /// Initial congestion window in units of path MTU.
    pub initial_window_packets: u64,
    /// Maximum congestion window in bytes (clamped to `[64 KiB, 256 MiB]`).
    pub max_window: u64,
    /// Minimum-RTT baseline expiry duration (defaults to 10 seconds).
    pub rtt_base_expire: Duration,
    /// Optional lock-free telemetry collector.
    pub telemetry: Option<Arc<ProbTelemetryCollector>>,
}

/// Alias matching `nozdormu-edge-h3`'s Phase 1 public factory type name.
pub type ProbConfig = WindlordProbConfig;
/// Alias matching `nozdormu-edge-h3`'s Phase 1 public controller type name.
pub type ProbController = WindlordProbController;

impl Default for WindlordProbConfig {
    fn default() -> Self {
        Self {
            initial_window_packets: DEFAULT_INITIAL_WINDOW_PACKETS,
            max_window: DEFAULT_H3_MAX_WINDOW_BYTES,
            rtt_base_expire: DEFAULT_RTT_BASE_EXPIRE,
            telemetry: None,
        }
    }
}

impl WindlordProbConfig {
    /// Sets the initial congestion window in units of current path MTU.
    #[must_use]
    pub const fn with_initial_window_packets(mut self, packets: u64) -> Self {
        self.initial_window_packets = if packets < CWND_MIN_SEGS {
            CWND_MIN_SEGS
        } else {
            packets
        };
        self
    }

    /// Sets the upper bound on congestion window in bytes.
    #[must_use]
    pub const fn with_max_window(mut self, bytes: u64) -> Self {
        self.max_window = if bytes < 65_536 {
            65_536
        } else if bytes > MAX_H3_MAX_WINDOW_BYTES {
            MAX_H3_MAX_WINDOW_BYTES
        } else {
            bytes
        };
        self
    }

    /// Sets the minimum-RTT baseline expiry duration (defaults to 10 seconds).
    #[must_use]
    pub const fn with_rtt_base_expire(mut self, duration: Duration) -> Self {
        self.rtt_base_expire = duration;
        self
    }

    /// Attaches a lock-free [`ProbTelemetryCollector`].
    #[must_use]
    pub fn with_telemetry(mut self, telemetry: Arc<ProbTelemetryCollector>) -> Self {
        self.telemetry = Some(telemetry);
        self
    }
}

impl ControllerFactory for WindlordProbConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(WindlordProbController::from_config(&self, now, current_mtu))
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct SentSample {
    pkt_num: u64,
    sent: Option<Instant>,
    tx_inflight: u64,
}

/// Pure-Rust `quinn-proto` [`Controller`] wrapping [`ProbEngine`] (`104 B`), [`BudgetPacer`]
/// (`16 B`), send-time `SentSample` ring, per-ACK-frame monotonic gating, expiring `rtt_base`,
/// correct `app_limited` semantics, ECN CE penalty accounting, and optional lock-free telemetry.
#[derive(Clone, Debug)]
pub struct WindlordProbController {
    engine: ProbEngine,
    pacer: BudgetPacer,
    params: ProbParams,
    initial_window_packets: u64,
    rtt_base_expire: Duration,
    telemetry: Option<Arc<ProbTelemetryCollector>>,
    origin: Instant,
    in_flight: u64,
    sent_ring: Box<[SentSample]>,
    max_acked_sent: Option<Instant>,
    batch_acked_bytes: u64,
    batch_latest_sent: Option<Instant>,
    delivered_rem_bytes: u64,
    lost_rem_bytes: u64,
    last_srtt_us: u32,
    quinn_srtt_us: u32,
    last_rtt_us: u32,
    last_jitter_us: u32,
    rtt_base_us: u32,
    rtt_base_updated_at: Option<Instant>,
}

impl WindlordProbController {
    /// Constructs a fresh controller from explicit `max_window` bytes anchored at `now`.
    pub fn new(now: Instant, current_mtu: u16, max_window: u32) -> Self {
        let cfg = WindlordProbConfig::default().with_max_window(u64::from(max_window));
        Self::from_config(&cfg, now, current_mtu)
    }

    /// Constructs a fresh controller from [`WindlordProbConfig`].
    pub fn from_config(cfg: &WindlordProbConfig, now: Instant, current_mtu: u16) -> Self {
        let mss = u32::from(current_mtu).max(MIN_MTU_BYTES);
        let cwnd_max = cfg.max_window.clamp(
            u64::from(CWND_MIN_SEGS as u32 * mss),
            MAX_H3_MAX_WINDOW_BYTES,
        ) as u32;
        let params = ProbParams {
            tick_scale: TICK_SCALE_US,
            mss,
            cwnd_max,
        };
        let mut engine = ProbEngine::new(params);
        let iw = cfg
            .initial_window_packets
            .saturating_mul(u64::from(mss))
            .clamp(
                CWND_MIN_SEGS.saturating_mul(u64::from(mss)),
                u64::from(cwnd_max),
            ) as u32;
        engine.cwnd = iw;

        Self {
            engine,
            pacer: BudgetPacer::new(0),
            params,
            initial_window_packets: cfg.initial_window_packets,
            rtt_base_expire: cfg.rtt_base_expire,
            telemetry: cfg.telemetry.clone(),
            origin: now,
            in_flight: 0,
            sent_ring: vec![SentSample::default(); SENT_RING_CAP].into_boxed_slice(),
            max_acked_sent: None,
            batch_acked_bytes: 0,
            batch_latest_sent: None,
            delivered_rem_bytes: 0,
            lost_rem_bytes: 0,
            last_srtt_us: 0,
            quinn_srtt_us: 0,
            last_rtt_us: 0,
            last_jitter_us: 0,
            rtt_base_us: 0,
            rtt_base_updated_at: None,
        }
    }

    #[inline]
    fn now32(&self, now: Instant) -> u32 {
        now.saturating_duration_since(self.origin).as_micros() as u32
    }

    #[inline]
    fn update_rtt_base(&mut self, now: Instant, raw_rtt_us: u32) {
        let expired = self
            .rtt_base_updated_at
            .is_none_or(|ts| now.saturating_duration_since(ts) >= self.rtt_base_expire);
        if self.rtt_base_us == 0 || raw_rtt_us <= self.rtt_base_us || expired {
            self.rtt_base_us = raw_rtt_us;
            self.rtt_base_updated_at = Some(now);
        }
    }

    #[inline]
    fn snapshot(&self, now: Instant, in_flight: u64) -> RttSnapshot {
        let srtt = if self.last_srtt_us > 0 {
            self.last_srtt_us
        } else {
            self.quinn_srtt_us
        };
        RttSnapshot {
            now32: self.now32(now),
            srtt,
            rtt_sample: self.last_rtt_us,
            rtt_base: self.rtt_base_us,
            rtt_jitter: self.last_jitter_us,
            flight: in_flight.min(u64::from(u32::MAX)) as u32,
        }
    }

    #[inline]
    fn drain_outcome_segs(&mut self) -> (u32, u32) {
        let mss = u64::from(self.params.mss.max(1));
        let d_segs = self.delivered_rem_bytes / mss;
        self.delivered_rem_bytes %= mss;
        let l_segs = self.lost_rem_bytes / mss;
        self.lost_rem_bytes %= mss;
        (
            d_segs.min(u64::from(u32::MAX)) as u32,
            l_segs.min(u64::from(u32::MAX)) as u32,
        )
    }

    /// Returns a read-only view of the underlying `104-Byte` [`ProbEngine`].
    #[inline]
    pub const fn engine(&self) -> &ProbEngine {
        &self.engine
    }

    /// Returns the currently tracked expiring minimum RTT baseline in microseconds.
    #[inline]
    pub const fn rtt_base_us(&self) -> u32 {
        self.rtt_base_us
    }
}

impl Controller for WindlordProbController {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.in_flight = self.in_flight.saturating_add(bytes);
        let idx = usize::try_from(last_packet_number).unwrap_or(0) & SENT_RING_MASK;
        self.sent_ring[idx] = SentSample {
            pkt_num: last_packet_number,
            sent: Some(now),
            tx_inflight: self.in_flight,
        };
    }

    fn on_ack(
        &mut self,
        _now: Instant,
        sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        // Always accumulate acked bytes even when `app_limited` so `on_end_acks` can still run
        // loss accounting, phase evaluation, and `DEC` shrinkage. Keep `quinn`'s ack-delay-adjusted
        // SRTT separate from our raw-RTT `last_srtt_us` so `jitter` never includes fake ack_delay.
        self.batch_acked_bytes = self.batch_acked_bytes.saturating_add(bytes);
        if self.batch_latest_sent.is_none_or(|prev| sent > prev) {
            self.batch_latest_sent = Some(sent);
        }
        self.quinn_srtt_us = rtt.get().as_micros().clamp(1, RTT_SAMPLE_MAX_US) as u32;
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.in_flight = in_flight;
        let acked = core::mem::take(&mut self.batch_acked_bytes);
        let latest_sent = self.batch_latest_sent.take();
        if acked == 0 {
            return;
        }

        self.delivered_rem_bytes = self.delivered_rem_bytes.saturating_add(acked);

        // Gate by `latest_sent` monotonicity (not packet number) because QUIC resets packet
        // numbers across Initial, Handshake, and Application Data spaces.
        if let Some(sent_ts) = latest_sent
            && self.max_acked_sent.is_none_or(|prev| sent_ts > prev)
        {
            self.max_acked_sent = Some(sent_ts);
            let tx_inflight = largest_packet_num_acked
                .map(|pkt| self.sent_ring[usize::try_from(pkt).unwrap_or(0) & SENT_RING_MASK])
                .filter(|slot| {
                    Some(slot.pkt_num) == largest_packet_num_acked
                        && slot.tx_inflight > 0
                        && slot.sent == Some(sent_ts)
                })
                .map_or_else(
                    || {
                        in_flight
                            .saturating_add(acked)
                            .max(u64::from(self.params.mss))
                    },
                    |slot| slot.tx_inflight,
                )
                .min(u64::from(u32::MAX)) as u32;

            let raw_rtt_us = now
                .saturating_duration_since(sent_ts)
                .as_micros()
                .clamp(1, RTT_SAMPLE_MAX_US) as u32;
            self.last_rtt_us = raw_rtt_us;
            self.update_rtt_base(now, raw_rtt_us);
            if self.last_srtt_us == 0 {
                self.last_srtt_us = raw_rtt_us;
                self.last_jitter_us = 0;
            } else {
                let delta = i64::from(raw_rtt_us) - i64::from(self.last_srtt_us);
                self.last_srtt_us = (i64::from(self.last_srtt_us) + delta / 8).max(1) as u32;
                let abs_delta = delta.unsigned_abs() as i64;
                let next_jit = i64::from(self.last_jitter_us)
                    + (abs_delta - i64::from(self.last_jitter_us)) / 4;
                self.last_jitter_us = next_jit.max(0) as u32;
            }
            let now32 = self.now32(now);
            ProbControlCore::on_rtt(
                &mut self.engine,
                self.params,
                now32,
                raw_rtt_us,
                self.rtt_base_us,
            );
            if !app_limited {
                let snap = self.snapshot(now, in_flight);
                ProbControlCore::on_sample(&mut self.engine, self.params, snap, tx_inflight);
            }
        }

        let (d_segs, l_segs) = self.drain_outcome_segs();
        if d_segs > 0 || l_segs > 0 {
            ProbControlCore::record_outcomes(&mut self.engine, d_segs, l_segs);
        }

        let snap = self.snapshot(now, in_flight);
        ProbControlCore::update_pacer_gain(
            &self.engine,
            &mut self.pacer,
            snap.now32,
            snap.srtt,
            false,
            0,
        );
        let acked_u32 = acked.min(u64::from(u32::MAX)) as u32;
        ProbControlCore::on_ack_gated(
            &mut self.engine,
            &mut self.pacer,
            self.params,
            snap,
            acked_u32,
            app_limited,
        );

        if let Some(telemetry) = &self.telemetry {
            telemetry.record(self.engine.cong_q_ema, self.engine.is_dec_by_loss());
        }
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.in_flight = self.in_flight.saturating_sub(lost_bytes);
        let penalty_bytes = if lost_bytes > 0 {
            lost_bytes
        } else {
            // Treat ECN CE (`lost_bytes == 0`) as a one-MSS congestion event.
            u64::from(self.params.mss)
        };
        self.lost_rem_bytes = self.lost_rem_bytes.saturating_add(penalty_bytes);
        if is_persistent_congestion {
            ProbControlCore::on_persistent_congestion(&mut self.engine);
        }
        self.pacer.reset(self.now32(now));
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.params.mss = u32::from(new_mtu).max(MIN_MTU_BYTES);
        let floor = (CWND_MIN_SEGS as u32).saturating_mul(self.params.mss);
        if self.engine.cwnd < floor {
            self.engine.cwnd = floor;
        }
    }

    fn window(&self) -> u64 {
        u64::from(self.engine.cwnd)
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut m = ControllerMetrics::default();
        m.congestion_window = self.window();
        m.ssthresh = if self.engine.is_slow_start() {
            None
        } else {
            Some(u64::from(self.engine.cwnd))
        };
        if self.last_srtt_us > 0 {
            let bps =
                (u128::from(self.engine.cwnd) * 8 * 1_000_000) / u128::from(self.last_srtt_us);
            m.pacing_rate = Some(bps.min(u128::from(u64::MAX)) as u64);
        }
        m
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.initial_window_packets
            .saturating_mul(u64::from(self.params.mss))
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sent_ring_uses_send_time_tx_inflight() {
        let start = Instant::now();
        let mut ctrl = WindlordProbController::new(start, 1200, DEFAULT_H3_MAX_WINDOW_BYTES as u32);
        // Send 10 packets totaling 12_000 bytes in flight when packet 10 leaves.
        for pkt in 1..=10u64 {
            ctrl.on_sent(start, 1200, pkt);
        }
        // Simulate ACK arriving after 9 packets already cleared (post-ACK in_flight = 1200).
        ctrl.batch_acked_bytes = 1200;
        ctrl.batch_latest_sent = Some(start);
        ctrl.on_end_acks(start + Duration::from_millis(40), 1200, false, Some(10));
        // Form B should have recorded tx_inflight=12_000 (12_000 >> 6 = 187), NOT post-ACK 1200 (18).
        assert_eq!(ctrl.engine().adapt_n, 1);
        assert!(
            ctrl.engine().adapt_sum_f >= 180,
            "expected send-time tx_inflight (~187), got {}",
            ctrl.engine().adapt_sum_f
        );
    }

    #[test]
    fn app_limited_blocks_growth_but_allows_loss_and_dec() {
        let start = Instant::now();
        let telemetry = Arc::new(ProbTelemetryCollector::new());
        let cfg = WindlordProbConfig::default().with_telemetry(Arc::clone(&telemetry));
        let mut ctrl = WindlordProbController::from_config(&cfg, start, 1200);
        let initial = ctrl.window();

        // App-limited ACK with zero loss must NOT grow cwnd.
        ctrl.on_sent(start, 1200, 1);
        ctrl.batch_acked_bytes = 1200;
        ctrl.batch_latest_sent = Some(start);
        ctrl.on_end_acks(start + Duration::from_millis(20), 0, true, Some(1));
        assert_eq!(
            ctrl.window(),
            initial,
            "app_limited must suppress INC growth"
        );

        // Sustained persistent congestion + app_limited ACK must STILL evaluate loss and shrink.
        let mut t = start + Duration::from_millis(40);
        for i in 0..8u64 {
            ctrl.on_congestion_event(t, start, true, 1200);
            ctrl.on_sent(t, 1200, 10 + i);
            ctrl.batch_acked_bytes = 1200;
            ctrl.batch_latest_sent = Some(t);
            t += Duration::from_millis(25);
            ctrl.on_end_acks(t, 1200, true, Some(10 + i));
        }
        assert!(
            ctrl.window() < initial,
            "app_limited must still run DEC shrinkage under loss (cwnd={} initial={})",
            ctrl.window(),
            initial
        );
        assert!(telemetry.snapshot().eval_total >= 8);
    }

    #[test]
    fn rtt_base_expires_after_configured_window() {
        let start = Instant::now();
        let cfg = WindlordProbConfig::default().with_rtt_base_expire(Duration::from_secs(10));
        let mut ctrl = WindlordProbController::from_config(&cfg, start, 1200);

        ctrl.on_sent(start, 1200, 1);
        ctrl.batch_acked_bytes = 1200;
        ctrl.batch_latest_sent = Some(start);
        ctrl.on_end_acks(start + Duration::from_millis(20), 0, false, Some(1));
        assert_eq!(ctrl.rtt_base_us(), 20_000);

        // Route change raises RTT to 80 ms after 11 s -> rtt_base must refresh.
        let t2 = start + Duration::from_secs(11);
        ctrl.on_sent(t2, 1200, 2);
        ctrl.batch_acked_bytes = 1200;
        ctrl.batch_latest_sent = Some(t2);
        ctrl.on_end_acks(t2 + Duration::from_millis(80), 0, false, Some(2));
        assert_eq!(ctrl.rtt_base_us(), 80_000);
    }

    #[test]
    fn ecn_ce_zero_lost_bytes_registers_penalty() {
        let start = Instant::now();
        let mut ctrl = WindlordProbController::new(start, 1200, DEFAULT_H3_MAX_WINDOW_BYTES as u32);
        ctrl.on_congestion_event(start, start, false, 0);
        assert_eq!(ctrl.lost_rem_bytes, 1200);
    }

    #[test]
    fn monotonic_sent_gate_ignores_older_out_of_order_ack() {
        let start = Instant::now();
        let mut ctrl = WindlordProbController::new(start, 1200, DEFAULT_H3_MAX_WINDOW_BYTES as u32);
        let t_new = start + Duration::from_millis(50);
        let t_old = start + Duration::from_millis(10);

        ctrl.on_sent(t_new, 1200, 5);
        ctrl.batch_acked_bytes = 1200;
        ctrl.batch_latest_sent = Some(t_new);
        ctrl.on_end_acks(t_new + Duration::from_millis(20), 0, false, Some(5));
        assert_eq!(ctrl.engine().adapt_n, 1);

        // Older packet acked later (e.g. packet-number space reset) must NOT add a stale Form B sample.
        ctrl.on_sent(t_old, 1200, 1);
        ctrl.batch_acked_bytes = 1200;
        ctrl.batch_latest_sent = Some(t_old);
        ctrl.on_end_acks(t_new + Duration::from_millis(25), 0, false, Some(1));
        assert_eq!(ctrl.engine().adapt_n, 1);
    }

    #[test]
    fn shared_factory_builds_all_algorithms() {
        let start = Instant::now();
        let telemetry = Arc::new(ProbTelemetryCollector::new());
        for algo in [
            H3CongestionAlgo::Prob,
            H3CongestionAlgo::Bbr,
            H3CongestionAlgo::Cubic,
            H3CongestionAlgo::NewReno,
        ] {
            let f = build_controller_factory_with_telemetry(
                H3TransportOptions {
                    congestion: algo,
                    max_window_bytes: DEFAULT_H3_MAX_WINDOW_BYTES,
                },
                Some(Arc::clone(&telemetry)),
            );
            let c = f.build(start, 1280);
            assert!(c.window() > 0);
        }
    }
}
