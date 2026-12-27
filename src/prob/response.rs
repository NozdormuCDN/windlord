use super::core::{
    CWND_MIN_SEGS, FLAG_DEC_BY_LOSS, FLAG_ENV_INIT, FLAG_PHASE_DEC, FLAG_SLOW_START,
};
use super::{BudgetPacer, GAIN_ONE_Q16, ProbEngine, ProbParams, RttSnapshot};

#[doc = "Per-sender loss response for paths with a stable RTT envelope."]
#[derive(Clone, Copy, Debug, Default)]
pub struct LossResponse {
    noisy_until: Option<u32>,
    peak: u32,
    credit: u32,
}

impl LossResponse {
    const ADDITIVE_THRESHOLD_SEGS: u64 = 300;
    const STABILIZATION_RTTS: u32 = 4;

    pub(super) fn observe(&mut self, snap: RttSnapshot) {
        let base = snap.rtt_base;
        if base == 0 || snap.rtt_sample == 0 {
            return;
        }
        if snap.rtt_jitter > base / 32 || snap.rtt_sample.saturating_sub(base) > base / 16 {
            self.noisy_until = Some(
                snap.now32
                    .wrapping_add(base.saturating_mul(Self::STABILIZATION_RTTS)),
            );
            self.peak = 0;
        } else if self
            .noisy_until
            .is_some_and(|end| (snap.now32.wrapping_sub(end) as i32) >= 0)
        {
            self.noisy_until = None;
        }
    }

    pub(super) fn on_loss(
        &mut self,
        engine: &mut ProbEngine,
        pacer: &mut BudgetPacer,
        params: ProbParams,
    ) {
        if self.noisy_until.is_some() || engine.flags & FLAG_ENV_INIT == 0 {
            return;
        }
        let reduced = if self.active() {
            (u64::from(engine.cwnd) * 4 / 5) as u32
        } else {
            let Some((rate, _)) = engine.loss_window(params) else {
                return;
            };
            let rising = engine.loss_wnd_segs != 0 && rate > engine.last_p_q16;
            let stable =
                engine.rtt_env_prev.abs_diff(engine.rtt_env_curr) <= engine.rtt_env_curr / 64;
            let threshold = if rising && stable { 1 << 14 } else { 1 << 15 };
            if engine.lost_acc_segs < 4
                || rate < threshold
                || rate <= engine.p_ema_q16.saturating_mul(2)
            {
                return;
            }
            engine.cwnd / 2
        };
        pacer.gain_q16 = GAIN_ONE_Q16;
        self.peak = engine.cwnd;
        self.credit = 0;
        engine.flags &= !(FLAG_SLOW_START | FLAG_DEC_BY_LOSS | FLAG_PHASE_DEC);
        engine.cwnd = reduced
            .max(params.mss.saturating_mul(CWND_MIN_SEGS))
            .min(params.cwnd_max);
    }

    pub(super) const fn active(&self) -> bool {
        self.peak != 0
    }

    pub(super) fn on_ack(&mut self, engine: &mut ProbEngine, params: ProbParams, acked: u32) {
        let window = u64::from(engine.cwnd.max(1));
        let mss = u64::from(params.mss);
        let growth = if engine.cwnd > self.peak {
            window / 5
        } else {
            let reference = Self::ADDITIVE_THRESHOLD_SEGS * mss;
            let additive = mss / 3;
            let catch_up = additive.saturating_mul(reference) / window;
            let catch_up = catch_up.saturating_mul(reference) / window;
            (window / 8).min(additive.max(catch_up))
        }
        .max(1);
        let credit = u64::from(self.credit) + growth * u64::from(acked);
        self.credit = (credit % window) as u32;
        engine.cwnd = (window + credit / window).min(u64::from(params.cwnd_max)) as u32;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prob::{CongestionAlgo, CongestionController};

    fn stable_rtt() -> RttSnapshot {
        RttSnapshot {
            rtt_base: 50_000,
            rtt_sample: 50_000,
            srtt: 50_000,
            ..RttSnapshot::default()
        }
    }

    #[test]
    fn isolated_loss_on_a_stable_path_keeps_prob_in_control() {
        let params = ProbParams::WAN_BENCH_DEFAULT;
        let mut cc = CongestionController::new(CongestionAlgo::Prob, params, 0);
        let snap = stable_rtt();
        cc.on_rtt(params, snap);
        let initial = cc.cwnd();
        cc.record_outcomes(7, 1);
        cc.on_loss(params, 1);
        cc.on_ack(params, snap, 7 * params.mss, true, 0);
        assert!(cc.cwnd() >= initial);
    }

    #[test]
    fn sustained_background_loss_does_not_pin_the_window_at_its_floor() {
        let params = ProbParams::WAN_BENCH_DEFAULT;
        let mut cc = CongestionController::new(CongestionAlgo::Prob, params, 0);
        let mut snap = stable_rtt();
        let initial = cc.cwnd();
        for _ in 0..32 {
            snap.now32 += snap.srtt;
            cc.on_rtt(params, snap);
            cc.record_outcomes(12, 4);
            cc.on_loss(params, snap.now32);
            cc.on_ack(params, snap, 11 * params.mss, true, 0);
            cc.on_ack(params, snap, params.mss, false, 0);
        }
        assert!(cc.cwnd() > initial, "cwnd={}", cc.cwnd());
    }

    #[test]
    fn recovery_freezes_growth_and_uses_the_current_window_for_pacing() {
        let params = ProbParams::WAN_BENCH_DEFAULT;
        let mut cc = CongestionController::new(CongestionAlgo::Prob, params, 0);
        let snap = stable_rtt();
        let initial = cc.cwnd();
        cc.on_rtt(params, snap);
        cc.record_outcomes(0, 1);
        cc.on_loss(params, 1);
        cc.pacer_mut().gain_q16 = GAIN_ONE_Q16 / 2;
        cc.record_outcomes(4, 3);
        cc.on_ack(params, snap, 4 * params.mss, true, 0);
        let reduced = initial / 2;
        assert_eq!(cc.cwnd(), reduced);
        cc.on_ack(params, snap, params.mss, true, 0);
        assert_eq!(cc.cwnd(), reduced);
        let (work, _) = cc.pacing_time(params, snap, u32::MAX, params.mss, true);
        assert_eq!(work, (u64::from(params.mss) << 32) / u64::from(reduced));
        assert_eq!(cc.pacer().gain_q16, GAIN_ONE_Q16);
        cc.on_pkt_free(work);
        cc.on_ack(params, snap, params.mss, false, 0);
        assert!(cc.cwnd() > reduced);
        assert_eq!(cc.pacer().work_sum_q32, 0);
    }

    #[test]
    fn noisy_path_returns_to_prob_across_clock_wrap() {
        let params = ProbParams::WAN_BENCH_DEFAULT;
        let mut cc = CongestionController::new(CongestionAlgo::Prob, params, 0);
        let mut snap = RttSnapshot {
            now32: u32::MAX - 100_000,
            ..stable_rtt()
        };
        cc.on_rtt(params, snap);
        cc.record_outcomes(4, 4);
        cc.on_loss(params, snap.now32);
        cc.on_ack(params, snap, 4 * params.mss, true, 0);
        let window = cc.cwnd();
        snap.rtt_jitter = 5_000;
        cc.on_rtt(params, snap);
        snap.rtt_jitter = 0;
        cc.record_outcomes(4, 4);
        snap.now32 = 50_000;
        cc.on_rtt(params, snap);
        cc.on_loss(params, snap.now32);
        assert_eq!(cc.cwnd(), window);
        snap.now32 = 130_000;
        cc.on_rtt(params, snap);
        cc.on_loss(params, snap.now32);
        assert_eq!(cc.cwnd(), window / 2);
    }
}
