//! Zero-business-coupling `quinn-proto` congestion control adapter backed by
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
use std::time::Instant;

use quinn_proto::RttEstimator;
use quinn_proto::congestion::{Controller, ControllerFactory, ControllerMetrics};
use windlord_prob::{BudgetPacer, ProbControlCore, ProbEngine, ProbParams, RttSnapshot};

const TICK_SCALE_US: u32 = 1000;
const DEFAULT_CWND_MAX: u32 = 64 * 1024 * 1024;

/// Configuration factory implementing [`quinn_proto::congestion::ControllerFactory`].
#[derive(Clone, Debug)]
pub struct WindlordProbConfig {
    /// Maximum congestion window in bytes.
    pub max_window: u32,
}

impl Default for WindlordProbConfig {
    fn default() -> Self {
        Self {
            max_window: DEFAULT_CWND_MAX,
        }
    }
}

impl ControllerFactory for WindlordProbConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(WindlordProbController::new(
            now,
            current_mtu,
            self.max_window,
        ))
    }
}

/// Pure-Rust `quinn-proto` [`Controller`] wrapping [`ProbEngine`] (`104 B`) and [`BudgetPacer`] (`16 B`).
#[derive(Clone, Debug)]
pub struct WindlordProbController {
    engine: ProbEngine,
    pacer: BudgetPacer,
    params: ProbParams,
    origin: Instant,
    in_flight: u64,
    last_srtt_us: u32,
    last_min_rtt_us: u32,
    last_rtt_us: u32,
    last_jitter_us: u32,
    ack_bytes_batch: u64,
    ack_segs_batch: u32,
    lost_segs_batch: u32,
}

impl WindlordProbController {
    /// Constructs a fresh controller anchored at `now`.
    pub fn new(now: Instant, current_mtu: u16, max_window: u32) -> Self {
        let params = ProbParams {
            tick_scale: TICK_SCALE_US,
            mss: u32::from(current_mtu).max(1200),
            cwnd_max: max_window.max(2400),
        };
        Self {
            engine: ProbEngine::new(params),
            pacer: BudgetPacer::new(0),
            params,
            origin: now,
            in_flight: 0,
            last_srtt_us: 0,
            last_min_rtt_us: 0,
            last_rtt_us: 0,
            last_jitter_us: 0,
            ack_bytes_batch: 0,
            ack_segs_batch: 0,
            lost_segs_batch: 0,
        }
    }

    #[inline]
    fn now32(&self, now: Instant) -> u32 {
        now.saturating_duration_since(self.origin).as_micros() as u32
    }

    #[inline]
    fn snapshot(&self, now: Instant, in_flight: u64) -> RttSnapshot {
        RttSnapshot {
            now32: self.now32(now),
            srtt: self.last_srtt_us,
            rtt_sample: self.last_rtt_us,
            rtt_base: self.last_min_rtt_us,
            rtt_jitter: self.last_jitter_us,
            flight: in_flight.min(u64::from(u32::MAX)) as u32,
        }
    }

    /// Returns a read-only view of the underlying `104-Byte` [`ProbEngine`].
    #[inline]
    pub const fn engine(&self) -> &ProbEngine {
        &self.engine
    }
}

impl Controller for WindlordProbController {
    fn on_sent(&mut self, _now: Instant, bytes: u64, _last_packet_number: u64) {
        self.in_flight = self.in_flight.saturating_add(bytes);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.in_flight = self.in_flight.saturating_sub(bytes);
        let rtt_sample = now
            .saturating_duration_since(sent)
            .as_micros()
            .clamp(1, u128::from(u32::MAX)) as u32;
        let srtt = rtt.get().as_micros().clamp(1, u128::from(u32::MAX)) as u32;
        let min_rtt = rtt.min().as_micros().clamp(1, u128::from(u32::MAX)) as u32;
        let jitter = rtt_sample.abs_diff(srtt);

        self.last_rtt_us = rtt_sample;
        self.last_srtt_us = srtt;
        self.last_min_rtt_us = min_rtt;
        self.last_jitter_us = (self.last_jitter_us.saturating_mul(3).saturating_add(jitter)) >> 2;

        let now32 = self.now32(now);
        ProbControlCore::on_rtt(&mut self.engine, self.params, now32, rtt_sample, min_rtt);

        if !app_limited {
            self.ack_bytes_batch = self.ack_bytes_batch.saturating_add(bytes);
            self.ack_segs_batch = self.ack_segs_batch.saturating_add(1);
            let snap = self.snapshot(now, self.in_flight);
            ProbControlCore::on_sample(&mut self.engine, self.params, snap, snap.flight);
        }
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        _app_limited: bool,
        _largest_packet_num_acked: Option<u64>,
    ) {
        self.in_flight = in_flight;
        if self.ack_segs_batch > 0 || self.lost_segs_batch > 0 {
            ProbControlCore::record_outcomes(
                &mut self.engine,
                self.ack_segs_batch,
                self.lost_segs_batch,
            );
            self.ack_segs_batch = 0;
            self.lost_segs_batch = 0;
        }
        let acked = self.ack_bytes_batch.min(u64::from(u32::MAX)) as u32;
        self.ack_bytes_batch = 0;
        if acked > 0 {
            let snap = self.snapshot(now, in_flight);
            ProbControlCore::update_pacer_gain(
                &self.engine,
                &mut self.pacer,
                snap.now32,
                snap.srtt,
                false,
                0,
            );
            ProbControlCore::on_ack(&mut self.engine, &mut self.pacer, self.params, snap, acked);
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
        if is_persistent_congestion {
            ProbControlCore::on_timeout(&mut self.engine);
            self.pacer.reset(self.now32(now));
            return;
        }
        let lost_segs = (lost_bytes.div_ceil(u64::from(self.params.mss.max(1))))
            .max(u64::from(lost_bytes > 0)) as u32;
        self.lost_segs_batch = self.lost_segs_batch.saturating_add(lost_segs);
        self.pacer.reset(self.now32(now));
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.params.mss = u32::from(new_mtu).max(1200);
        let floor = 2u32.saturating_mul(self.params.mss);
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
        u64::from(10u32.saturating_mul(self.params.mss))
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn quinn_prob_controller_lifecycle() {
        let start = Instant::now();
        let factory = Arc::new(WindlordProbConfig::default());
        let boxed = factory.build(start, 1200);
        assert_eq!(boxed.initial_window(), 12_000);
        let mut ctrl = WindlordProbController::new(start, 1200, DEFAULT_CWND_MAX);
        let initial = ctrl.initial_window();
        assert_eq!(initial, 12_000);
        assert_eq!(ctrl.window(), 12_000);

        // Drive public Controller callbacks (RttEstimator::new is pub(crate) in quinn-proto).
        ctrl.on_sent(start, 12_000, 1);
        ctrl.last_rtt_us = 40_000;
        ctrl.last_srtt_us = 40_000;
        ctrl.last_min_rtt_us = 40_000;
        ctrl.ack_bytes_batch = 2400;
        ctrl.ack_segs_batch = 2;
        ctrl.on_end_acks(start + Duration::from_millis(40), 9600, false, Some(2));
        assert!(
            ctrl.window() > initial,
            "window should grow in clean slow start"
        );

        ctrl.on_congestion_event(start + Duration::from_millis(80), start, false, 1200);
        ctrl.on_congestion_event(start + Duration::from_millis(200), start, true, 1200);
        ctrl.on_mtu_update(1400);
        assert!(ctrl.metrics().pacing_rate.is_some());
        assert_eq!(ctrl.clone_box().window(), ctrl.window());
    }
}
