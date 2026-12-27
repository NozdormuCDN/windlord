//! Pure integer RFC 9438 CUBIC + HyStart congestion controller mirroring C `sscp_cubic_*`.

use crate::prob::core::{IW_SEGS, ProbParams, RttSnapshot};
use crate::prob::math::icbrt_u128;
use crate::prob::pacer::pacing_work_from_window;

/// Pure fixed-point RFC 9438 CUBIC state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CubicEngine {
    /// Current congestion window in bytes.
    pub cwnd: u32,
    /// Slow-start threshold in bytes.
    pub ssthresh: u32,
    /// Fractional congestion-avoidance byte accumulator.
    pub cwnd_cnt: u32,
    /// Wrapping epoch start timestamp (`0` when idle / reset).
    pub epoch_start32: u32,
    /// `true` once `epoch_start32` is active.
    pub epoch_active: bool,
    /// Last pre-loss maximum window `W_max`.
    pub w_max: u32,
    /// Cubic origin window.
    pub origin: u32,
    /// Time `K` (in ticks) to reach `W_max`.
    pub k_ticks: u32,
    /// Reno-friendly window estimate `W_est`.
    pub tcp_cwnd: u32,
    /// Fractional byte accumulator for `tcp_cwnd`.
    pub ack_cnt: u32,
}

impl CubicEngine {
    /// Initializes a [`CubicEngine`] at `10 * MSS`.
    #[inline]
    pub const fn new(params: ProbParams) -> Self {
        let iw = IW_SEGS.saturating_mul(params.mss);
        Self {
            cwnd: if iw > params.cwnd_max {
                params.cwnd_max
            } else {
                iw
            },
            ssthresh: params.cwnd_max,
            cwnd_cnt: 0,
            epoch_start32: 0,
            epoch_active: false,
            w_max: 0,
            origin: 0,
            k_ticks: 0,
            tcp_cwnd: 0,
            ack_cnt: 0,
        }
    }

    /// Computes `K = tps * cbrt(2.5 * (origin - w) / mss)` in pure integer arithmetic.
    #[inline]
    fn compute_k(params: ProbParams, origin: u32, w: u32) -> u32 {
        if origin <= w || params.mss == 0 {
            return 0;
        }
        let tps = u128::from(1000u32.saturating_mul(params.tick_scale));
        let tps3 = tps.saturating_mul(tps).saturating_mul(tps);
        let diff = u128::from(origin - w);
        // Scale carefully to avoid u128 overflow when tick_scale == 1000 (tps = 10^6, tps^3 = 10^18).
        let arg = tps3
            .saturating_mul(5)
            .checked_mul(diff)
            .map_or(u128::MAX, |v| v / (2 * u128::from(params.mss)));
        icbrt_u128(arg).min(u64::from(u32::MAX)) as u32
    }

    #[inline]
    fn dw_rtt(&self, params: ProbParams, snap: RttSnapshot, w: u32) -> u32 {
        let rtt = if snap.rtt_base > 0 {
            snap.rtt_base
        } else if snap.srtt > 0 {
            snap.srtt
        } else {
            snap.rtt_sample
        };
        let (elapsed, origin, k, tcp_base) = if self.epoch_active {
            let el = snap.now32.wrapping_sub(self.epoch_start32);
            (el, self.origin, self.k_ticks, self.tcp_cwnd)
        } else if self.w_max <= w {
            (0, w, 0, w)
        } else {
            (0, self.w_max, Self::compute_k(params, self.w_max, w), w)
        };

        let tcp_slope = if tcp_base < origin {
            (9 * params.mss) / 17
        } else {
            params.mss
        };
        let tcp_target = u64::from(tcp_base).saturating_add(u64::from(tcp_slope));

        let tps = i128::from(1000u32.saturating_mul(params.tick_scale)).max(1);
        let dt_ticks = i128::from(elapsed.saturating_add(rtt)) - i128::from(k);
        // Scale dt to milliseconds*1024? Even simpler: keep dt in ticks and divide by tps^3 using step-wise division.
        // term = 0.4 * mss * (dt / tps)^3 = (2 * mss * dt^3) / (5 * tps^3).
        let abs_dt = dt_ticks.unsigned_abs();
        let neg = dt_ticks < 0;
        // Scale down abs_dt if huge to guarantee no u128 overflow.
        let dt_ms = (abs_dt * 1000) / tps.unsigned_abs(); // Wait: abs_dt is ticks, tps = ticks/s -> (abs_dt / tps) in seconds.
        let _ = dt_ms;
        // Represent |dt| in Q10 seconds (1/1024 s): avoids overflow up to dt = 10^6 s!
        let dt_q10 = ((abs_dt << 10) / tps.unsigned_abs()).min(1_000_000);
        let dt3_q30 = dt_q10 * dt_q10 * dt_q10;
        let mag = ((2u128 * u128::from(params.mss) * dt3_q30) / 5) >> 30;
        let target = if neg {
            i128::from(origin) - (mag as i128)
        } else {
            i128::from(origin) + (mag as i128)
        };

        let target_u = target.max(i128::from(tcp_target));
        let w_i = i128::from(w);
        if target_u <= w_i {
            return (params.mss / 100).max(1);
        }
        let delta = target_u - w_i;
        let cap = i128::from(w >> 1).max(1);
        delta.min(cap) as u32
    }

    /// Processes `acked` bytes during non-recovery ACK handling.
    #[inline]
    pub fn on_ack(&mut self, params: ProbParams, snap: RttSnapshot, acked: u32) {
        if acked == 0 {
            return;
        }
        if self.cwnd < self.ssthresh {
            let thresh = (snap.rtt_jitter << 2)
                .max(snap.rtt_base >> 3)
                .max(4u32.saturating_mul(params.tick_scale));
            if self.w_max == 0
                && self.cwnd >= 16u32.saturating_mul(params.mss)
                && snap.srtt > snap.rtt_base.saturating_add(thresh)
            {
                self.ssthresh = self.cwnd;
            } else {
                self.cwnd = self.cwnd.saturating_add(acked).min(params.cwnd_max);
                return;
            }
        }

        if !self.epoch_active {
            self.epoch_active = true;
            self.epoch_start32 = snap.now32;
            self.cwnd_cnt = 0;
            self.tcp_cwnd = self.cwnd;
            self.ack_cnt = 0;
            if self.w_max <= self.cwnd {
                self.w_max = self.cwnd;
                self.origin = self.cwnd;
                self.k_ticks = 0;
            } else {
                self.origin = self.w_max;
                self.k_ticks = Self::compute_k(params, self.w_max, self.cwnd);
            }
        }

        let dw_rtt = self.dw_rtt(params, snap, self.cwnd);
        let cwnd_safe = u64::from(self.cwnd.max(1));

        let tcp_slope = if self.tcp_cwnd < self.w_max {
            (9 * params.mss) / 17
        } else {
            params.mss
        };
        let tcp_num = u64::from(tcp_slope) * u64::from(acked) + u64::from(self.ack_cnt);
        let tcp_inc = tcp_num / cwnd_safe;
        self.ack_cnt = (tcp_num - tcp_inc * cwnd_safe) as u32;
        self.tcp_cwnd = u64::from(self.tcp_cwnd)
            .saturating_add(tcp_inc)
            .min(u64::from(params.cwnd_max)) as u32;

        let num = u64::from(dw_rtt) * u64::from(acked) + u64::from(self.cwnd_cnt);
        let inc = num / cwnd_safe;
        self.cwnd_cnt = (num - inc * cwnd_safe) as u32;

        let mut next = u64::from(self.cwnd)
            .saturating_add(inc)
            .min(u64::from(params.cwnd_max)) as u32;
        if next < self.tcp_cwnd {
            next = self.tcp_cwnd;
            self.cwnd_cnt = 0;
        }
        self.cwnd = next;
    }

    /// Multiplicative decrease (`beta = 0.7`) with RFC 9438 fast convergence.
    #[inline]
    pub const fn on_loss(&mut self, params: ProbParams) {
        if self.cwnd < self.w_max {
            self.w_max = ((self.cwnd as u64 * 17) / 20) as u32;
        } else {
            self.w_max = self.cwnd;
        }
        let reduced = ((self.cwnd as u64 * 7) / 10) as u32;
        let min_s = params.mss.saturating_mul(2);
        self.ssthresh = if reduced > min_s { reduced } else { min_s };
        self.cwnd = self.ssthresh;
        self.cwnd_cnt = 0;
        self.epoch_active = false;
    }

    /// RTO timeout reset.
    #[inline]
    pub const fn on_timeout(&mut self, params: ProbParams) {
        let reduced = ((self.cwnd as u64 * 7) / 10) as u32;
        let min_s = params.mss.saturating_mul(2);
        self.ssthresh = if reduced > min_s { reduced } else { min_s };
        self.cwnd = params.mss;
        self.cwnd_cnt = 0;
        self.w_max = 0;
        self.epoch_active = false;
    }

    /// Resets epoch after idle transmission gap.
    #[inline]
    pub const fn on_tx_start(&mut self) {
        self.epoch_active = false;
    }

    /// Computes predicted pacing work (`Q32.32`).
    #[inline]
    pub fn pacing_work_q32(
        &self,
        params: ProbParams,
        snap: RttSnapshot,
        snd_wnd: u32,
        frag_len: u32,
    ) -> u64 {
        let mut w = u64::from(self.cwnd);
        let dw: u64;
        if w < u64::from(self.ssthresh) {
            let ss_room = u64::from(self.ssthresh) - w;
            if u64::from(snap.flight) < ss_room {
                w += u64::from(snap.flight);
                dw = u64::from(frag_len);
            } else {
                let dw_rtt = u64::from(self.dw_rtt(params, snap, self.ssthresh));
                let ssth = u64::from(self.ssthresh.max(1));
                w = ssth + ((u64::from(snap.flight) - ss_room) * dw_rtt) / ssth;
                dw = (dw_rtt * u64::from(frag_len)) / w.max(1);
            }
        } else {
            let dw_rtt = u64::from(self.dw_rtt(params, snap, self.cwnd));
            w += (u64::from(snap.flight) * dw_rtt) / w.max(1);
            dw = (dw_rtt * u64::from(frag_len)) / w.max(1);
        }
        pacing_work_from_window(params.cwnd_max, snd_wnd, w, w + dw, frag_len)
    }
}
