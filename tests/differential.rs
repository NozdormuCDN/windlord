//! Differential trajectory tests comparing fixed-point `ProbEngine` against an exact
//! `f32`/`f64` port of C `SSCP/sscp.c` (`sscp_prob_*`), plus boundary/wraparound checks.

use windlord::prob::{
    BudgetPacer, CongestionAlgo, CongestionController, ProbControlCore, ProbEngine, ProbParams,
    RttSnapshot,
};

#[derive(Clone, Debug)]
struct FloatRefProb {
    cwnd: u32,
    ssthresh: u32,
    deliv_acc: u32,
    lost_acc: u32,
    p: u32,
    p_ema: u32,
    last_p_sample: u32,
    gamma_q16: i32,
    beta_q16: i32,
    span_ms: f32,
    cong_q: u16,
    cong_q_ema: u16,
    cong_q_delay: u16,
    phase_dec: bool,
    dec_by_loss: bool,
    dec_until: u64,
    w_fast: u32,
    w_slow: u32,
    loss_wnd: u32,
    p_diff2_ema: f32,
    win_f_sum: u64,
    win_f_cnt: u32,
    rtt_env_win_ts: u64,
    rtt_env_prev: u32,
    rtt_env_curr: u32,
    adapt_next_ts: u64,
    adapt_n: u32,
    adapt_mf: f64,
    adapt_mr: f64,
    adapt_m2f: f64,
    adapt_m2r: f64,
    adapt_cfr: f64,
    adapt_mr0: f64,
}

impl FloatRefProb {
    fn logistic(z: i32) -> u16 {
        let zf = (z as f32 / 65536.0).clamp(-20.0, 20.0);
        let qf = 1.0 / (1.0 + (-zf).exp());
        (qf * 65535.0) as u16
    }

    fn new(params: ProbParams) -> Self {
        let q0 = Self::logistic(-39859);
        Self {
            cwnd: 10 * params.mss,
            ssthresh: params.cwnd_max,
            deliv_acc: 0,
            lost_acc: 0,
            p: 0,
            p_ema: 0,
            last_p_sample: 0,
            gamma_q16: -39859,
            beta_q16: 2214,
            span_ms: 24.0,
            cong_q: q0,
            cong_q_ema: q0,
            cong_q_delay: q0,
            phase_dec: false,
            dec_by_loss: false,
            dec_until: 0,
            w_fast: 0,
            w_slow: 0,
            loss_wnd: 0,
            p_diff2_ema: 0.0,
            win_f_sum: 0,
            win_f_cnt: 0,
            rtt_env_win_ts: 0,
            rtt_env_prev: 0,
            rtt_env_curr: 0,
            adapt_next_ts: 0,
            adapt_n: 0,
            adapt_mf: 0.0,
            adapt_mr: 0.0,
            adapt_m2f: 0.0,
            adapt_m2r: 0.0,
            adapt_cfr: 0.0,
            adapt_mr0: 0.0,
        }
    }

    fn on_rtt(&mut self, params: ProbParams, now: u64, rtt: u32, rtt_base: u32) {
        if rtt == 0 {
            return;
        }
        let min_w = 20 * params.tick_scale;
        let max_w = 50 * params.tick_scale;
        let win = if rtt_base > 0 { rtt_base >> 2 } else { min_w }.clamp(min_w, max_w);
        if self.rtt_env_curr == 0 {
            self.rtt_env_prev = rtt;
            self.rtt_env_curr = rtt;
            self.rtt_env_win_ts = now;
        } else if now.saturating_sub(self.rtt_env_win_ts) >= u64::from(win) {
            self.rtt_env_prev = self.rtt_env_curr;
            self.rtt_env_curr = rtt;
            self.rtt_env_win_ts = now;
        } else if rtt < self.rtt_env_curr {
            self.rtt_env_curr = rtt;
        }
    }

    fn on_sample(
        &mut self,
        params: ProbParams,
        now: u64,
        rtt: u32,
        rtt_base: u32,
        tx_inflight: u32,
    ) {
        if rtt == 0 || rtt_base == 0 {
            return;
        }
        if self.adapt_next_ts == 0 {
            self.adapt_next_ts = now + u64::from((rtt_base * 25).max(params.tick_scale));
        }
        let scale = f64::from(params.tick_scale);
        let f_mss = f64::from(tx_inflight) / f64::from(params.mss);
        self.win_f_sum += u64::from(tx_inflight);
        self.win_f_cnt += 1;
        let r_ms = f64::from(rtt) / scale;
        let r0_ms = f64::from(rtt_base) / scale;
        self.adapt_n += 1;
        let inv_n = 1.0 / f64::from(self.adapt_n);
        let df = f_mss - self.adapt_mf;
        let dr = r_ms - self.adapt_mr;
        self.adapt_mf += df * inv_n;
        self.adapt_mr += dr * inv_n;
        self.adapt_m2f += df * (f_mss - self.adapt_mf);
        self.adapt_m2r += dr * (r_ms - self.adapt_mr);
        self.adapt_cfr += df * (r_ms - self.adapt_mr);
        self.adapt_mr0 += (r0_ms - self.adapt_mr0) * inv_n;

        if now < self.adapt_next_ts {
            return;
        }
        self.adapt_next_ts = now + u64::from((rtt_base * 25).max(params.tick_scale));
        if self.adapt_n >= 10 && self.adapt_mr0 > 0.0 {
            let p_k = if self.adapt_m2f > 1e-12 && self.adapt_m2r > 1e-12 && self.adapt_cfr > 0.0 {
                ((self.adapt_cfr * self.adapt_cfr) / (self.adapt_m2f * self.adapt_m2r)).min(1.0)
            } else {
                0.0
            };
            let excess = (self.adapt_mr - self.adapt_mr0).max(0.0);
            let s_star =
                (0.125 * self.adapt_mr0 + (1.0 - p_k) * excess).clamp(0.1, 2.0 * self.adapt_mr0);
            let s_new = 0.5 * (f64::from(self.span_ms) + s_star);
            self.span_ms = s_new as f32;
            self.beta_q16 = ((53145.0 / s_new + 0.5) as i32).max(1);
        }
        self.adapt_n = 0;
        self.adapt_mf = 0.0;
        self.adapt_mr = 0.0;
        self.adapt_m2f = 0.0;
        self.adapt_m2r = 0.0;
        self.adapt_cfr = 0.0;
        self.adapt_mr0 = 0.0;
    }

    fn on_ack(
        &mut self,
        params: ProbParams,
        now: u64,
        srtt: u32,
        rtt_base: u32,
        jitter: u32,
        flight: u32,
        acked: u32,
    ) {
        let total = self.deliv_acc + self.lost_acc;
        let wnd = ((self.cwnd / params.mss) >> 2).clamp(8, 512);
        if total >= wnd {
            let p_sample = ((u64::from(self.lost_acc) << 16) / u64::from(total)).min(65535) as u32;
            self.loss_wnd = total;
            let w_sample = if self.win_f_cnt > 0 {
                (self.win_f_sum / u64::from(self.win_f_cnt)) as u32
            } else {
                self.cwnd
            }
            .max(params.mss);
            self.win_f_sum = 0;
            self.win_f_cnt = 0;
            if self.w_fast == 0 {
                self.w_fast = w_sample;
                self.w_slow = w_sample;
            } else {
                let dp_s = (p_sample as f32 - self.last_p_sample as f32) / 65536.0;
                let half_d2 = 0.5 * dp_s * dp_s;
                if self.p_diff2_ema <= 0.0 && half_d2 > 0.0 {
                    self.p_diff2_ema = half_d2;
                } else {
                    self.p_diff2_ema = (self.p_diff2_ema * 15.0 + half_d2) / 16.0;
                }
                self.w_fast = (self.w_fast * 3 + w_sample) >> 2;
                self.w_slow = (self.w_slow * 15 + w_sample) >> 4;
            }
            self.last_p_sample = p_sample;
            self.p = (self.p * 3 + p_sample) >> 2;
            self.p_ema = (self.p_ema * 15 + p_sample) >> 4;
            self.deliv_acc = 0;
            self.lost_acc = 0;
        }

        let rtt_filt = if self.rtt_env_curr == 0 {
            srtt
        } else if self.rtt_env_prev > 0 && self.rtt_env_prev < self.rtt_env_curr {
            self.rtt_env_prev
        } else {
            self.rtt_env_curr
        };
        let mut d_q_ms = 0.0f32;
        if rtt_base > 0 && rtt_filt > rtt_base {
            d_q_ms = (rtt_filt - rtt_base) as f32 / params.tick_scale as f32;
            d_q_ms -= 1.5 * (jitter as f32 / params.tick_scale as f32);
            d_q_ms = d_q_ms.max(0.0);
        }
        let gamma = self.gamma_q16 as f32 / 65536.0;
        let beta_d = self.beta_q16 as f32 / 65536.0;
        let p = (self.p.min(self.p_ema) as f32 / 65536.0).min(0.98);
        let z_delay = (gamma + beta_d * d_q_ms).clamp(-20.0, 20.0);
        let z_loss = gamma + 5.38 * ((p * p) / (1.0 - p));
        let z_total = z_delay.max(z_loss).clamp(-20.0, 20.0);
        self.cong_q_delay = Self::logistic((z_delay * 65536.0) as i32);
        let q_cap = Self::logistic((z_total * 65536.0) as i32);
        let q_deriv = if self.w_fast > 0 && self.w_slow > 0 {
            let pf = self.p as f32 / 65536.0;
            let ps = self.p_ema as f32 / 65536.0;
            let var_iid = (ps * (1.0 - ps)) / (self.loss_wnd.max(8) as f32);
            let gate = 3.0 * (var_iid.max(self.p_diff2_ema) / 14.316).sqrt();
            let (dp, dw_rel) = if self.w_fast > self.w_slow && self.p > self.p_ema {
                (
                    pf - ps,
                    (self.w_fast - self.w_slow) as f32 / self.w_fast as f32,
                )
            } else if self.dec_by_loss
                && self.last_p_sample > 0
                && self.w_fast < self.w_slow
                && self.p < self.p_ema
            {
                (
                    ps - pf,
                    (self.w_slow - self.w_fast) as f32 / self.w_fast as f32,
                )
            } else {
                (0.0, 0.0)
            };
            if dp > gate {
                (((dp / (1.0 - ps).max(0.02)) / dw_rel.max(1e-4)).min(1.0) * 65535.0) as u16
            } else {
                0
            }
        } else {
            0
        };
        self.cong_q = q_cap.max(q_deriv);
        self.cong_q_ema = if self.cong_q_ema == 0 {
            self.cong_q
        } else {
            ((u32::from(self.cong_q_ema) * 7 + u32::from(self.cong_q)) >> 3) as u16
        };

        let q = f32::from(self.cong_q) / 65535.0;
        if self.phase_dec {
            if self.dec_by_loss {
                if now >= self.dec_until && self.cong_q < 39321 {
                    self.dec_by_loss = false;
                    self.phase_dec = false;
                }
            } else if self.cong_q_delay <= 26214 && self.cong_q < 39321 && now >= self.dec_until {
                self.phase_dec = false;
            }
        } else if self.cong_q >= 39321 {
            self.phase_dec = true;
            if self.cong_q_delay < 39321 {
                self.dec_by_loss = true;
                self.dec_until = now + u64::from(srtt.max(rtt_base));
            } else {
                self.dec_by_loss = false;
                self.dec_until = now;
            }
            self.ssthresh = 0;
        }

        let mut w = self.cwnd as f32;
        if self.phase_dec {
            let rate = 0.30 * (q / 0.6);
            let mut denom = (flight + acked).max(self.cwnd) as f32;
            if self.dec_by_loss {
                denom *= (1.0 - self.p as f32 / 65536.0).max(0.25);
            }
            if denom > 1.0 {
                w -= rate * w * (acked as f32 / denom);
            }
        } else {
            let q0 = f32::from(Self::logistic(self.gamma_q16)) / 65535.0;
            let mod_v = ((1.0 - q) / (1.0 - q0)).clamp(0.0, 1.0);
            if self.cwnd < self.ssthresh {
                w += mod_v * acked as f32;
            } else {
                let mut gain = (params.mss as f32 / w.max(1.0)).sqrt() * mod_v;
                if srtt >= 4 * params.tick_scale
                    && self.cong_q < 26214
                    && self.cong_q_ema < 26214
                    && self.p < 2621
                {
                    gain *= 1.5;
                }
                w += gain * acked as f32;
            }
        }
        self.cwnd = (w.clamp((2 * params.mss) as f32, params.cwnd_max as f32) + 0.5) as u32;
    }
}

#[test]
fn fixed_point_prob_matches_float_reference_within_half_percent() {
    let params = ProbParams::UDP_DEFAULT;
    let mut fx = ProbEngine::new(params);
    let mut pacer = BudgetPacer::new(0);
    let mut rf = FloatRefProb::new(params);

    let rtt_base = 40_000u32; // 40 ms
    let mut now = 1_000u64;
    let mut max_rel_err = 0.0f64;

    for step in 0..800u32 {
        now += 2_000;
        // Exercise delay ramp, steady queue, drain, and periodic loss.
        let q_ticks = if step < 200 {
            0
        } else if step < 400 {
            (step - 200) * 180
        } else if step < 600 {
            36_000 - (step - 400) * 180
        } else {
            2_000
        };
        let rtt = rtt_base + q_ticks;
        let jit = 1_000u32;
        let snap = RttSnapshot {
            now32: now as u32,
            srtt: rtt,
            rtt_sample: rtt,
            rtt_base,
            rtt_jitter: jit,
            flight: fx.cwnd.min(200_000),
        };
        ProbControlCore::on_rtt(&mut fx, params, snap.now32, rtt, rtt_base);
        rf.on_rtt(params, now, rtt, rtt_base);

        ProbControlCore::on_sample(&mut fx, params, snap, snap.flight);
        rf.on_sample(params, now, rtt, rtt_base, snap.flight);

        let lost = u32::from(step >= 600 && step.is_multiple_of(5));
        ProbControlCore::record_outcomes(&mut fx, 2, lost);
        rf.deliv_acc += 2;
        rf.lost_acc += lost;

        ProbControlCore::on_ack(&mut fx, &mut pacer, params, snap, params.mss * 2);
        rf.on_ack(params, now, rtt, rtt_base, jit, snap.flight, params.mss * 2);

        let err = (f64::from(fx.cwnd) - f64::from(rf.cwnd)).abs() / f64::from(rf.cwnd.max(1));
        if err > 0.01 && max_rel_err <= 0.01 {
            eprintln!(
                "first >1% drift at step={step}: fx=(cwnd={} q={} qd={} p={} pe={} beta={} dec={} dl={} ss={}) rf=(cwnd={} q={} qd={} p={} pe={} beta={} dec={} dl={} ss={})",
                fx.cwnd,
                fx.cong_q,
                fx.cong_q_delay,
                fx.p_q16,
                fx.p_ema_q16,
                fx.beta_q16,
                fx.is_dec(),
                fx.is_dec_by_loss(),
                fx.is_slow_start(),
                rf.cwnd,
                rf.cong_q,
                rf.cong_q_delay,
                rf.p,
                rf.p_ema,
                rf.beta_q16,
                rf.phase_dec,
                rf.dec_by_loss,
                rf.cwnd < rf.ssthresh
            );
        }
        if err > max_rel_err {
            max_rel_err = err;
        }
    }

    assert!(
        max_rel_err < 0.005,
        "max relative cwnd drift {:.4}% >= 0.5%",
        max_rel_err * 100.0
    );
}

#[test]
fn prob_handles_sub_50us_rtt_extreme_loss_and_u32_wraparound() {
    let params = ProbParams::UDP_DEFAULT;
    let mut e = ProbEngine::new(params);
    let mut p = BudgetPacer::new(u32::MAX - 5000);
    let base_ts = u32::MAX - 5000;

    for i in 0..200u32 {
        let now32 = base_ts.wrapping_add(i * 100);
        let rtt = 35 + (i % 15); // sub-50 us LAN RTT
        let snap = RttSnapshot {
            now32,
            srtt: rtt,
            rtt_sample: rtt,
            rtt_base: 35,
            rtt_jitter: 3,
            flight: 20_000,
        };
        ProbControlCore::on_rtt(&mut e, params, now32, rtt, 35);
        ProbControlCore::on_sample(&mut e, params, snap, 20_000 + i * 200);
        ProbControlCore::record_outcomes(&mut e, 3, u32::from(i.is_multiple_of(4)));
        ProbControlCore::on_ack(&mut e, &mut p, params, snap, 1430);
    }
    assert!(e.cwnd >= 2 * params.mss && e.cwnd <= params.cwnd_max);

    // Extreme 25s RTT (25,000,000 ticks > 2^24) must bump tick_shift safely without overflow.
    let snap_hi = RttSnapshot {
        now32: 100_000,
        srtt: 25_000_000,
        rtt_sample: 25_000_000,
        rtt_base: 25_000_000,
        rtt_jitter: 100_000,
        flight: 500_000,
    };
    for _ in 0..40 {
        ProbControlCore::on_sample(&mut e, params, snap_hi, 500_000);
    }
    assert!(e.beta_q16 >= 1);

    // Verify CongestionController enum works for all 3 algorithms.
    for algo in [
        CongestionAlgo::Prob,
        CongestionAlgo::Cubic,
        CongestionAlgo::Aimd,
    ] {
        let mut cc = CongestionController::new(algo, params, 0);
        let snap = RttSnapshot {
            now32: 50_000,
            srtt: 50_000,
            rtt_sample: 50_000,
            rtt_base: 50_000,
            rtt_jitter: 1_000,
            flight: 14_300,
        };
        cc.on_rtt(params, snap);
        cc.on_ack(params, snap, 1430, false, 0);
        let (_work, interval) = cc.pacing_time(params, snap, 1 << 24, 1430, true);
        assert!(interval > 0);
        cc.on_loss(params, 60_000);
        cc.on_timeout(params, 70_000);
        assert!(cc.cwnd() >= params.mss);
    }
}

#[test]
fn low_latency_dc_link_anchors_beta_and_rotates_envelope_within_sub_ms() {
    let params = ProbParams::UDP_DEFAULT;
    let mut e = ProbEngine::new(params);
    let mut p = BudgetPacer::new(0);
    let rtt_base = 37u32; // 37 us 40GbE SR-IOV VF baseline RTT

    // First RTT sample on a < 2 ms path immediately anchors beta_q16 away from 24 ms WAN default.
    ProbControlCore::on_rtt(&mut e, params, 100, rtt_base, rtt_base);
    assert!(
        e.beta_q16 > windlord::prob::core::BETA_DEFAULT_Q16 * 10,
        "expected sub-ms beta_q16 anchor, got {}",
        e.beta_q16
    );

    // Build standing 550 us queueing delay for 700 us (> 2 x 250 us adaptive envelope windows):
    // envelope must rotate out the initial 37 us sample instead of staying blind for 40 ms,
    // driving cong_q_delay >= Q_HIGH_U16 and exiting slow start before shallow NIC rings overflow.
    for step in 1..=14u32 {
        let now32 = 100 + step * 60;
        let rtt = rtt_base + 550;
        let snap = RttSnapshot {
            now32,
            srtt: rtt,
            rtt_sample: rtt,
            rtt_base,
            rtt_jitter: 5,
            flight: e.cwnd,
        };
        ProbControlCore::on_rtt(&mut e, params, now32, rtt, rtt_base);
        ProbControlCore::on_sample(&mut e, params, snap, snap.flight);
        ProbControlCore::record_outcomes(&mut e, 8, 0);
        ProbControlCore::on_ack(&mut e, &mut p, params, snap, 8 * params.mss);
    }

    assert!(
        e.rtt_env_prev > rtt_base + 400 && e.rtt_env_curr > rtt_base + 400,
        "adaptive min-RTT envelope did not rotate within sub-ms window: prev={} curr={}",
        e.rtt_env_prev,
        e.rtt_env_curr
    );
    assert!(
        !e.is_slow_start() && e.is_dec(),
        "expected sub-ms standing delay to exit slow start and enter DEC (flags={:#x} q_delay={})",
        e.flags,
        e.cong_q_delay
    );
}

#[test]
fn sub_4ms_multi_flow_symmetric_growth_converges_fairly() {
    let params = ProbParams::UDP_DEFAULT;
    let mut small = ProbEngine::new(params);
    let mut large = ProbEngine::new(params);
    let mut ps = BudgetPacer::new(0);
    let mut pl = BudgetPacer::new(0);

    // Exit slow start with a 10x initial window asymmetry (80 KB vs 800 KB).
    small.flags &= !windlord::prob::core::FLAG_SLOW_START;
    large.flags &= !windlord::prob::core::FLAG_SLOW_START;
    small.cwnd = 80_000;
    large.cwnd = 800_000;
    small.w_slow = 80_000;
    large.w_slow = 800_000;
    small.flags |= windlord::prob::core::FLAG_W_INIT;
    large.flags |= windlord::prob::core::FLAG_W_INIT;

    let rtt_base = 37u32;
    let mut now = 1_000u32;
    let mut tot_s = 0.0f64;
    let mut tot_l = 0.0f64;
    for cycle in 0..40_000u32 {
        let total = f64::from(small.cwnd) + f64::from(large.cwnd);
        let q_us = if total > 600_000.0 {
            ((total - 600_000.0) / 500.0) as u32
        } else {
            0
        };
        let rtt = rtt_base + q_us;
        now = now.wrapping_add(rtt);

        let ack_s = (small.cwnd / 4).max(params.mss);
        let ack_l = (large.cwnd / 4).max(params.mss);
        let snap_s = RttSnapshot {
            now32: now,
            srtt: rtt,
            rtt_sample: rtt,
            rtt_base,
            rtt_jitter: 5,
            flight: small.cwnd,
        };
        let snap_l = RttSnapshot {
            now32: now,
            srtt: rtt,
            rtt_sample: rtt,
            rtt_base,
            rtt_jitter: 5,
            flight: large.cwnd,
        };

        ProbControlCore::on_rtt(&mut small, params, now, rtt, rtt_base);
        ProbControlCore::on_rtt(&mut large, params, now, rtt, rtt_base);
        ProbControlCore::on_ack(&mut small, &mut ps, params, snap_s, ack_s);
        ProbControlCore::on_ack(&mut large, &mut pl, params, snap_l, ack_l);
        if cycle >= 30_000 {
            tot_s += f64::from(small.cwnd);
            tot_l += f64::from(large.cwnd);
        }
    }

    let jain = (tot_s + tot_l).powi(2) / (2.0 * (tot_s.powi(2) + tot_l.powi(2)));
    assert!(
        jain >= 0.98,
        "expected sub-4ms symmetric convergence Jain >= 0.98, got {jain:.4} (small={} large={})",
        small.cwnd,
        large.cwnd
    );
}
