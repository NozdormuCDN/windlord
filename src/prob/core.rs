//! Exact `104-Byte` pure fixed-point `SSCP-PROB` engine (`ProbEngine`) and
//! transport-agnostic control core (`ProbControlCore`).

use crate::prob::math::{isqrt_u64, logistic_q16};
use crate::prob::pacer::{BudgetPacer, GAIN_ONE_Q16, pacing_work_from_window};

/// Hysteresis lower boundary `q_low = 0.4` (`26214 / 65535`).
pub const Q_LOW_U16: u16 = 26214;
/// Hysteresis upper boundary `q_high = 0.6` (`39321 / 65535`).
pub const Q_HIGH_U16: u16 = 39321;

/// Invariant delay logit intercept `gamma = -1.5 * ln(1.5)` in `Q16.16`.
pub const GAMMA_DEFAULT_Q16: i32 = -39859;
/// Delay logit span constant `2 * ln(1.5)` in `Q16.16`.
pub const LOGIT_46_SPAN_Q16: u32 = 53145;
/// Initial delay sensitivity slope (`span = 24 ms`).
pub const BETA_DEFAULT_Q16: u32 = 2214;
/// Backstop loss slope `beta_p = 5.38` in `Q16.16` (`round(5.38 * 65536)`).
const BETA_P_Q16: u64 = 352_584;
/// Multiplicative decrease rate `beta_dec = 0.30` in `Q16.16` (`round(0.30 * 65536)`).
const BETA_DEC_Q16: u64 = 19_661;
/// `3.0 / sqrt(14.316) * 65536 = 51962` (`Q16.16` noise gate multiplier for derivative `K`).
const DP_GATE_SCALE_Q16: u64 = 51_962;
/// `0.125` in `Q16.16` (`8192`).
const FORM_B_ALPHA0_NUM: u128 = 1;
const FORM_B_ALPHA0_SHIFT: u32 = 3;
/// Minimum Form B samples before committing a new span.
const FORM_B_MIN_SAMPLES: u16 = 10;
/// Maximum Form B samples before forced commit (prevents `u64` square-sum overflow).
const FORM_B_MAX_SAMPLES: u16 = u16::MAX;
/// Form B update window in RTTs.
const FORM_B_UPD_RTTS: u32 = 25;
/// Initial window size in MSS segments.
pub const IW_SEGS: u32 = 10;
/// Minimum cwnd in MSS segments.
pub const CWND_MIN_SEGS: u32 = 2;

/// Status flag bit definitions in [`ProbEngine::flags`].
pub const FLAG_PHASE_DEC: u8 = 1 << 0;
/// Current `DEC` episode was entered due to loss rather than delay.
pub const FLAG_DEC_BY_LOSS: u8 = 1 << 1;
/// Slow-start active (equivalent to C `ssthresh == CWND_WIN_MAX`).
pub const FLAG_SLOW_START: u8 = 1 << 2;
/// Dual-window min-RTT envelope initialized.
pub const FLAG_ENV_INIT: u8 = 1 << 3;
/// Form B deadline initialized.
pub const FLAG_ADAPT_INIT: u8 = 1 << 4;
/// Loss-derivative fast/slow windows initialized.
pub const FLAG_W_INIT: u8 = 1 << 5;
/// Loss-derivative variance initialized.
pub const FLAG_P_DIFF_INIT: u8 = 1 << 6;
/// Smoothed `cong_q_ema` initialized.
pub const FLAG_CONG_EMA_INIT: u8 = 1 << 7;

/// Immutable protocol parameters passed into [`ProbControlCore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbParams {
    /// Clock ticks per millisecond (`1`, `10`, `100`, or `1000`).
    pub tick_scale: u32,
    /// Maximum segment payload size in bytes (`MTU - 30`).
    pub mss: u32,
    /// Maximum congestion window in bytes.
    pub cwnd_max: u32,
}

impl ProbParams {
    /// Default parameters matching C `sscp_udp` (`1 µs` ticks, `MTU = 1460`, `64 MiB` cap).
    pub const UDP_DEFAULT: Self = Self {
        tick_scale: 1000,
        mss: 1430,
        cwnd_max: 67_108_864,
    };

    #[doc = "WAN benchmark parameters at microsecond resolution."]
    pub const WAN_BENCH_DEFAULT: Self = Self {
        mss: 1250,
        ..Self::UDP_DEFAULT
    };
}

/// Per-event timing and flight snapshot provided by the transport layer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RttSnapshot {
    /// Current wrapping 32-bit timestamp in ticks.
    pub now32: u32,
    /// Smoothed RTT in ticks.
    pub srtt: u32,
    /// Most recent RTT sample in ticks.
    pub rtt_sample: u32,
    /// Running minimum RTT (`rtt_base`) in ticks.
    pub rtt_base: u32,
    /// Smoothed `|rtt_sample - srtt|` in ticks.
    pub rtt_jitter: u32,
    /// Bytes currently in flight *after* confirmed segments are removed.
    pub flight: u32,
}

/// Exact `104-Byte` `#[repr(C)]` pure fixed-point `SSCP-PROB` per-stream state.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProbEngine {
    // --- 0..24 (3 x u64 = 24B): Form B exact integer second moments ---
    /// `∑ f_tilde²` (`f_tilde = tx_inflight >> 6 <= 2^20`).
    pub adapt_sum_f2: u64,
    /// `∑ r_tilde²` (`r_tilde = rtt_sample >> tick_shift <= 2^20`).
    pub adapt_sum_r2: u64,
    /// `∑ f_tilde * r_tilde`.
    pub adapt_sum_fr: u64,

    // --- 24..80 (14 x u32 = 56B): first moments, windows, wrapping timestamps ---
    /// `∑ f_tilde`.
    pub adapt_sum_f: u32,
    /// `∑ r_tilde`.
    pub adapt_sum_r: u32,
    /// `∑ r0_tilde`.
    pub adapt_sum_r0: u32,
    /// Current congestion window in bytes.
    pub cwnd: u32,
    /// 1/4-RTT fast flight EMA in bytes.
    pub w_fast: u32,
    /// 1/4-RTT slow flight EMA in bytes.
    pub w_slow: u32,
    /// Current loss-window sum of `tx_inflight >> 6`.
    pub win_f_sum_scaled: u32,
    /// Von Neumann successive-difference loss variance EMA (`Q0.32`).
    pub p_diff2_ema_q32: u32,
    /// Adaptive delay sensitivity slope `beta_d` (`Q16.16`, bijective with `span_ms`).
    pub beta_q16: u32,
    /// Previous dual-window min-RTT envelope (ticks).
    pub rtt_env_prev: u32,
    /// Current dual-window min-RTT envelope (ticks).
    pub rtt_env_curr: u32,
    /// Envelope window start timestamp (wrapping `u32` ticks).
    pub rtt_env_win_ts32: u32,
    /// Loss-triggered 1-RTT DEC hold deadline (wrapping `u32` ticks).
    pub dec_until_ts32: u32,
    /// Form B commit deadline (wrapping `u32` ticks).
    pub adapt_next_ts32: u32,

    // --- 80..102 (11 x u16 = 22B): Q16 probabilities and window counters ---
    /// Fast loss rate EMA (`[0, 65535]`).
    pub p_q16: u16,
    /// Slow loss rate EMA (`[0, 65535]`).
    pub p_ema_q16: u16,
    /// Previous raw loss-window sample (`[0, 65535]`).
    pub last_p_q16: u16,
    /// Combined congestion probability `q = max(q_delay, q_loss, K)`.
    pub cong_q: u16,
    /// Smoothed congestion probability `cong_q_ema`.
    pub cong_q_ema: u16,
    /// Pure delay congestion probability `q_delay`.
    pub cong_q_delay: u16,
    /// Accumulated delivered segments in current loss window.
    pub deliv_acc_segs: u16,
    /// Accumulated lost segments in current loss window.
    pub lost_acc_segs: u16,
    /// Total segments in last closed loss window (`[8, 512]`).
    pub loss_wnd_segs: u16,
    /// Number of flight samples in `win_f_sum_scaled`.
    pub win_f_cnt: u16,
    /// Number of samples in current Form B window (`<= 65535`).
    pub adapt_n: u16,

    // --- 102..104 (2 x u8 = 2B): flags & adaptive shifts ---
    /// Bit flags (`FLAG_*`).
    pub flags: u8,
    /// Packed 4-bit dynamic shifts: low nibble = `r_shift` (`0..=15`), high nibble = `f_shift` (`0..=15`).
    pub tick_shift: u8,
}

const _: () = assert!(core::mem::size_of::<ProbEngine>() == 104);
const _: () = assert!(core::mem::align_of::<ProbEngine>() == 8);

impl ProbEngine {
    /// Creates an initialized `104-Byte` [`ProbEngine`] matching `sscp_prob_init`.
    #[inline]
    pub const fn new(params: ProbParams) -> Self {
        let q0 = logistic_q16(GAMMA_DEFAULT_Q16);
        let iw = IW_SEGS.saturating_mul(params.mss);
        let cwnd = if iw > params.cwnd_max {
            params.cwnd_max
        } else {
            iw
        };
        Self {
            adapt_sum_f2: 0,
            adapt_sum_r2: 0,
            adapt_sum_fr: 0,
            adapt_sum_f: 0,
            adapt_sum_r: 0,
            adapt_sum_r0: 0,
            cwnd,
            w_fast: 0,
            w_slow: 0,
            win_f_sum_scaled: 0,
            p_diff2_ema_q32: 0,
            beta_q16: BETA_DEFAULT_Q16,
            rtt_env_prev: 0,
            rtt_env_curr: 0,
            rtt_env_win_ts32: 0,
            dec_until_ts32: 0,
            adapt_next_ts32: 0,
            p_q16: 0,
            p_ema_q16: 0,
            last_p_q16: 0,
            cong_q: q0,
            cong_q_ema: q0,
            cong_q_delay: q0,
            deliv_acc_segs: 0,
            lost_acc_segs: 0,
            loss_wnd_segs: 0,
            win_f_cnt: 0,
            adapt_n: 0,
            flags: FLAG_SLOW_START | FLAG_CONG_EMA_INIT,
            tick_shift: 0,
        }
    }

    /// Returns `true` if currently in `DEC` phase.
    #[inline]
    pub const fn is_dec(&self) -> bool {
        (self.flags & FLAG_PHASE_DEC) != 0
    }

    /// Returns `true` if currently in `SLOW_START`.
    #[inline]
    pub const fn is_slow_start(&self) -> bool {
        (self.flags & FLAG_SLOW_START) != 0
    }

    /// Returns `true` if current `DEC` phase was triggered by loss.
    #[inline]
    pub const fn is_dec_by_loss(&self) -> bool {
        (self.flags & FLAG_DEC_BY_LOSS) != 0
    }

    pub(super) fn loss_window(&self, params: ProbParams) -> Option<(u16, u16)> {
        let lost = u32::from(self.lost_acc_segs);
        let total = lost + u32::from(self.deliv_acc_segs);
        let segments = (self.cwnd / params.mss.max(1) / 4).clamp(8, 512);
        if total < segments {
            return None;
        }
        let rate = (lost << 16) / total;
        Some((
            rate.min(u32::from(u16::MAX)) as u16,
            total.min(u32::from(u16::MAX)) as u16,
        ))
    }
}

/// Transport- and storage-agnostic pure fixed-point `SSCP-PROB` operators.
pub struct ProbControlCore;

impl ProbControlCore {
    #[inline]
    const fn q0() -> u16 {
        logistic_q16(GAMMA_DEFAULT_Q16)
    }

    #[inline]
    const fn adapt_reset(e: &mut ProbEngine) {
        e.adapt_n = 0;
        e.adapt_sum_f = 0;
        e.adapt_sum_r = 0;
        e.adapt_sum_r0 = 0;
        e.adapt_sum_f2 = 0;
        e.adapt_sum_r2 = 0;
        e.adapt_sum_fr = 0;
        e.tick_shift = 0;
    }

    /// Right-shifts existing RTT moment accumulators in-place to stay below `2^16` per sample.
    #[inline]
    const fn bump_r_shift(e: &mut ProbEngine, add_shift: u8) {
        let r_shift = e.tick_shift & 0x0F;
        let f_shift = e.tick_shift >> 4;
        let room = 15u8.saturating_sub(r_shift);
        let eff = if add_shift > room { room } else { add_shift };
        if eff == 0 {
            return;
        }
        let s = eff as u32;
        e.adapt_sum_r >>= s;
        e.adapt_sum_r0 >>= s;
        e.adapt_sum_r2 >>= s.saturating_mul(2);
        e.adapt_sum_fr >>= s;
        e.tick_shift = (f_shift << 4) | (r_shift + eff);
    }

    /// Right-shifts existing flight moment accumulators in-place to stay below `2^16` per sample.
    #[inline]
    const fn bump_f_shift(e: &mut ProbEngine, add_shift: u8) {
        let r_shift = e.tick_shift & 0x0F;
        let f_shift = e.tick_shift >> 4;
        let room = 15u8.saturating_sub(f_shift);
        let eff = if add_shift > room { room } else { add_shift };
        if eff == 0 {
            return;
        }
        let s = eff as u32;
        e.adapt_sum_f >>= s;
        e.adapt_sum_f2 >>= s.saturating_mul(2);
        e.adapt_sum_fr >>= s;
        e.tick_shift = ((f_shift + eff) << 4) | r_shift;
    }

    /// Commits accumulated Form B exact integer moments into `beta_q16`.
    ///
    /// Matches C `sscp_prob_adapt_commit`:
    /// `p_k = r^2(F, R)` when `cov > 0`, else `0`;
    /// `S* = clamp(0.125 * r0 + (1 - p_k) * max(E[r] - r0, 0), 0.1, 2 * r0)`;
    /// `S_new = 0.5 * (S_old + S*)`; `beta_q16 = round(53145 / S_new)`.
    #[inline]
    pub fn adapt_commit(e: &mut ProbEngine, tick_scale: u32) {
        let n = u128::from(e.adapt_n);
        if e.adapt_n < FORM_B_MIN_SAMPLES || e.adapt_sum_r0 == 0 || tick_scale == 0 {
            return;
        }

        let sf = u128::from(e.adapt_sum_f);
        let sr = u128::from(e.adapt_sum_r);
        let sr0 = u128::from(e.adapt_sum_r0);
        let sf2 = u128::from(e.adapt_sum_f2);
        let sr2 = u128::from(e.adapt_sum_r2);
        let sfr = u128::from(e.adapt_sum_fr);

        // Exact centered cross-products: S_FF, S_RR, S_FR (all <= 2^64 safely inside u128).
        let s_ff = (n * sf2).saturating_sub(sf * sf);
        let s_rr = (n * sr2).saturating_sub(sr * sr);
        let n_sfr = n * sfr;
        let sf_sr = sf * sr;

        let p_k_q16: u64 = if s_ff > 0 && s_rr > 0 && n_sfr > sf_sr {
            let s_fr = n_sfr - sf_sr;
            // Normalize so (s_fr * s_fr) and (s_ff * s_rr) fit inside u128 without overflow.
            let max_val = s_fr.max(s_ff).max(s_rr);
            let bits = 128 - max_val.leading_zeros();
            let shr = bits.saturating_sub(55);
            let sfr_n = s_fr >> shr;
            let sff_n = s_ff >> shr;
            let srr_n = s_rr >> shr;
            let denom = sff_n.saturating_mul(srr_n);
            let num = sfr_n.saturating_mul(sfr_n) << 16;
            num.checked_div(denom).map_or(0, |pk| pk.min(65536) as u64)
        } else {
            0
        };

        // Express E[r] and r0 in Q16.16 milliseconds: (sum_r << (r_shift + 16)) / (n * tick_scale).
        let ts_n = n * u128::from(tick_scale);
        let shift = u32::from(e.tick_shift & 0x0F);
        let r_mean_ms_q16 = (sr << shift)
            .checked_shl(16)
            .map_or_else(|| ((sr << shift) / ts_n) << 16, |v| v / ts_n);
        let r0_ms_q16 = (sr0 << shift)
            .checked_shl(16)
            .map_or_else(|| ((sr0 << shift) / ts_n) << 16, |v| v / ts_n);
        if r0_ms_q16 == 0 {
            return;
        }

        let excess_q16 = r_mean_ms_q16.saturating_sub(r0_ms_q16);
        let one_minus_pk = u128::from(65536u64.saturating_sub(p_k_q16));
        let alpha0_r0_q16 = (r0_ms_q16 * FORM_B_ALPHA0_NUM) >> FORM_B_ALPHA0_SHIFT;
        let s_star_raw = alpha0_r0_q16 + ((one_minus_pk * excess_q16) >> 16);

        // Clamp S* to [0.1 ms, max(2 * r0_ms, 0.25 ms)] so sub-125us links neither invert
        // s_max < s_min nor crush uncorrelated NAPI/interrupt-coalescing jitter.
        let s_min_q16 = 6554u128; // round(0.1 * 65536)
        let s_max_q16 = r0_ms_q16.saturating_mul(2).max(16_384);
        let s_star_q16 = s_star_raw.max(s_min_q16).min(s_max_q16).max(1);

        let s_old_q16 = if e.beta_q16 > 0 {
            (u128::from(LOGIT_46_SPAN_Q16) << 16) / u128::from(e.beta_q16)
        } else {
            alpha0_r0_q16.max(s_min_q16)
        };
        let s_new_q16 = (s_old_q16 + s_star_q16).div_ceil(2).max(s_min_q16);
        let beta = ((u128::from(LOGIT_46_SPAN_Q16) << 16) + (s_new_q16 >> 1)) / s_new_q16;
        e.beta_q16 = (beta.clamp(1, u128::from(u32::MAX))) as u32;
    }

    /// Feeds one clean `(tx_inflight, rtt_sample, rtt_base)` sample into Form B moments.
    #[inline]
    pub fn on_sample(e: &mut ProbEngine, params: ProbParams, snap: RttSnapshot, tx_inflight: u32) {
        if snap.rtt_sample == 0 || snap.rtt_base == 0 {
            return;
        }
        if (e.flags & FLAG_ADAPT_INIT) == 0 {
            let win = snap
                .rtt_base
                .saturating_mul(FORM_B_UPD_RTTS)
                .max(params.tick_scale);
            e.adapt_next_ts32 = snap.now32.wrapping_add(win);
            e.flags |= FLAG_ADAPT_INIT;
        }

        // Accumulate flight for the 1/4-RTT loss-derivative window.
        let f_scaled = tx_inflight >> 6; // 64-byte units
        if e.win_f_cnt < u16::MAX {
            e.win_f_sum_scaled = e.win_f_sum_scaled.saturating_add(f_scaled);
            e.win_f_cnt += 1;
        }

        // Keep r_tilde, r0_tilde, and f_tilde strictly < 2^16 via packed 4-bit shifts
        // so n <= 65535 guarantees adapt_sum_* <= u32::MAX and n * adapt_sum_*2 <= u64::MAX.
        let r_max = snap.rtt_sample.max(snap.rtt_base);
        let r_shift = e.tick_shift & 0x0F;
        let mut need_r = 0u8;
        while (r_shift + need_r) < 15 && (r_max >> u32::from(r_shift + need_r)) >= (1u32 << 16) {
            need_r += 1;
        }
        if need_r > 0 {
            Self::bump_r_shift(e, need_r);
        }

        let f_shift = e.tick_shift >> 4;
        let mut need_f = 0u8;
        while (f_shift + need_f) < 15 && (f_scaled >> u32::from(f_shift + need_f)) >= (1u32 << 16) {
            need_f += 1;
        }
        if need_f > 0 {
            Self::bump_f_shift(e, need_f);
        }

        let r_sh = u32::from(e.tick_shift & 0x0F);
        let f_sh = u32::from(e.tick_shift >> 4);
        let f_tilde = (f_scaled >> f_sh).min(65_535);
        let r_tilde = (snap.rtt_sample >> r_sh).min(65_535);
        let r0_tilde = (snap.rtt_base >> r_sh).min(65_535);

        let f64_v = u64::from(f_tilde);
        let r64_v = u64::from(r_tilde);
        e.adapt_sum_f = e.adapt_sum_f.saturating_add(f_tilde);
        e.adapt_sum_r = e.adapt_sum_r.saturating_add(r_tilde);
        e.adapt_sum_r0 = e.adapt_sum_r0.saturating_add(r0_tilde);
        e.adapt_sum_f2 = e.adapt_sum_f2.saturating_add(f64_v * f64_v);
        e.adapt_sum_r2 = e.adapt_sum_r2.saturating_add(r64_v * r64_v);
        e.adapt_sum_fr = e.adapt_sum_fr.saturating_add(f64_v * r64_v);
        e.adapt_n = e.adapt_n.saturating_add(1);

        let expired = (snap.now32.wrapping_sub(e.adapt_next_ts32) as i32) >= 0;
        if expired || e.adapt_n == FORM_B_MAX_SAMPLES {
            let win = snap
                .rtt_base
                .saturating_mul(FORM_B_UPD_RTTS)
                .max(params.tick_scale);
            e.adapt_next_ts32 = snap.now32.wrapping_add(win);
            Self::adapt_commit(e, params.tick_scale);
            Self::adapt_reset(e);
        }
    }

    /// Vectorized batch ingestion of Form B samples using `windlord-simd` when enabled.
    ///
    /// Automatically chunks batches into <= 64-sample SIMD tiles bounded by `FORM_B_MAX_SAMPLES`
    /// (`65535`) and adapts packed 4-bit `(f_shift, r_shift)` so every sample fits `< 2^16`.
    #[cfg(feature = "simd")]
    pub fn on_sample_batch(
        e: &mut ProbEngine,
        params: ProbParams,
        now32: u32,
        rtt_base: u32,
        f_tilde: &[u32],
        r_tilde: &[u32],
        r0_tilde: &[u32],
    ) {
        let len = f_tilde.len();
        if len == 0 || r_tilde.len() != len || r0_tilde.len() != len {
            return;
        }
        let mut off = 0usize;
        let mut fb = [0u32; 64];
        let mut rb = [0u32; 64];
        let mut r0b = [0u32; 64];
        while off < len {
            let room = usize::from(FORM_B_MAX_SAMPLES.saturating_sub(e.adapt_n)).max(1);
            let take = (len - off).min(64).min(room);
            let fc = &f_tilde[off..off + take];
            let rc = &r_tilde[off..off + take];
            let r0c = &r0_tilde[off..off + take];

            let mut max_f = 0u32;
            let mut max_r = 0u32;
            for i in 0..take {
                max_f = max_f.max(fc[i]);
                max_r = max_r.max(rc[i]).max(r0c[i]);
            }

            let r_shift = e.tick_shift & 0x0F;
            let mut need_r = 0u8;
            while (r_shift + need_r) < 15 && (max_r >> u32::from(r_shift + need_r)) >= (1u32 << 16)
            {
                need_r += 1;
            }
            if need_r > 0 {
                Self::bump_r_shift(e, need_r);
            }

            let f_shift = e.tick_shift >> 4;
            let mut need_f = 0u8;
            while (f_shift + need_f) < 15 && (max_f >> u32::from(f_shift + need_f)) >= (1u32 << 16)
            {
                need_f += 1;
            }
            if need_f > 0 {
                Self::bump_f_shift(e, need_f);
            }

            let r_sh = u32::from(e.tick_shift & 0x0F);
            let f_sh = u32::from(e.tick_shift >> 4);
            for i in 0..take {
                fb[i] = (fc[i] >> f_sh).min(65_535);
                rb[i] = (rc[i] >> r_sh).min(65_535);
                r0b[i] = (r0c[i] >> r_sh).min(65_535);
            }

            let d =
                crate::simd::prob_batch::accumulate_moments(&fb[..take], &rb[..take], &r0b[..take]);
            e.adapt_sum_f = e
                .adapt_sum_f
                .saturating_add(d.sum_f.min(u64::from(u32::MAX)) as u32);
            e.adapt_sum_r = e
                .adapt_sum_r
                .saturating_add(d.sum_r.min(u64::from(u32::MAX)) as u32);
            e.adapt_sum_r0 = e
                .adapt_sum_r0
                .saturating_add(d.sum_r0.min(u64::from(u32::MAX)) as u32);
            e.adapt_sum_f2 = e.adapt_sum_f2.saturating_add(d.sum_f2);
            e.adapt_sum_r2 = e.adapt_sum_r2.saturating_add(d.sum_r2);
            e.adapt_sum_fr = e.adapt_sum_fr.saturating_add(d.sum_fr);
            e.adapt_n = e.adapt_n.saturating_add(take as u16);

            if (e.flags & FLAG_ADAPT_INIT) == 0 {
                let win = rtt_base
                    .saturating_mul(FORM_B_UPD_RTTS)
                    .max(params.tick_scale);
                e.adapt_next_ts32 = now32.wrapping_add(win);
                e.flags |= FLAG_ADAPT_INIT;
            }
            let expired = (now32.wrapping_sub(e.adapt_next_ts32) as i32) >= 0;
            if expired || e.adapt_n == FORM_B_MAX_SAMPLES {
                let win = rtt_base
                    .saturating_mul(FORM_B_UPD_RTTS)
                    .max(params.tick_scale);
                e.adapt_next_ts32 = now32.wrapping_add(win);
                Self::adapt_commit(e, params.tick_scale);
                Self::adapt_reset(e);
            }
            off += take;
        }
    }

    /// Updates the dual-window min-RTT envelope matching C `sscp_prob_on_rtt`, with adaptive
    /// sub-10ms window scaling and first-RTT `< 2 ms` span anchoring for low-latency links.
    #[inline]
    pub const fn on_rtt(
        e: &mut ProbEngine,
        params: ProbParams,
        now32: u32,
        rtt_sample: u32,
        rtt_base: u32,
    ) {
        if rtt_sample == 0 {
            return;
        }
        let floor_20ms = 20u32.saturating_mul(params.tick_scale);
        let dc_floor = if (params.tick_scale >> 2) > 0 {
            params.tick_scale >> 2
        } else {
            1
        };
        let min_win = if rtt_base > 0 {
            let two_rtt = rtt_base.saturating_mul(2);
            let adaptive = if two_rtt < floor_20ms {
                two_rtt
            } else {
                floor_20ms
            };
            if adaptive < dc_floor {
                dc_floor
            } else {
                adaptive
            }
        } else {
            floor_20ms
        };
        let max_win = 50u32.saturating_mul(params.tick_scale);
        let mut win = if rtt_base > 0 { rtt_base >> 2 } else { min_win };
        if win < min_win {
            win = min_win;
        }
        if win > max_win {
            win = max_win;
        }

        if (e.flags & FLAG_ENV_INIT) == 0 {
            e.rtt_env_prev = rtt_sample;
            e.rtt_env_curr = rtt_sample;
            e.rtt_env_win_ts32 = now32;
            e.flags |= FLAG_ENV_INIT;

            let r0 = if rtt_base > 0 && rtt_base < rtt_sample {
                rtt_base
            } else {
                rtt_sample
            };
            if params.tick_scale > 0
                && r0 < 2u32.saturating_mul(params.tick_scale)
                && e.beta_q16 == BETA_DEFAULT_Q16
            {
                let r0_ms_q16 = ((r0 as u64) << 16) / (params.tick_scale as u64);
                let mut s_init_q16 = r0_ms_q16.saturating_mul(2);
                if s_init_q16 < 16_384 {
                    s_init_q16 = 16_384; // 0.25 ms floor
                }
                if s_init_q16 > (24u64 << 16) {
                    s_init_q16 = 24u64 << 16;
                }
                let beta = (((LOGIT_46_SPAN_Q16 as u64) << 16) + (s_init_q16 >> 1)) / s_init_q16;
                e.beta_q16 = if beta < 1 {
                    1
                } else if beta > (u32::MAX as u64) {
                    u32::MAX
                } else {
                    beta as u32
                };
            }
        } else if now32.wrapping_sub(e.rtt_env_win_ts32) >= win {
            e.rtt_env_prev = e.rtt_env_curr;
            e.rtt_env_curr = rtt_sample;
            e.rtt_env_win_ts32 = now32;
        } else if rtt_sample < e.rtt_env_curr {
            e.rtt_env_curr = rtt_sample;
        }
    }

    /// Records newly delivered and lost segment counts for the 1/4-RTT loss window.
    #[inline]
    pub const fn record_outcomes(e: &mut ProbEngine, delivered_segs: u32, lost_segs: u32) {
        let d = (e.deliv_acc_segs as u32).saturating_add(delivered_segs);
        let l = (e.lost_acc_segs as u32).saturating_add(lost_segs);
        e.deliv_acc_segs = if d > (u16::MAX as u32) {
            u16::MAX
        } else {
            d as u16
        };
        e.lost_acc_segs = if l > (u16::MAX as u32) {
            u16::MAX
        } else {
            l as u16
        };
    }

    pub(super) fn observe_ack(e: &mut ProbEngine, params: ProbParams, snap: RttSnapshot) {
        Self::update_loss(e, params);
        Self::eval(e, params, snap);
    }

    /// Closes a 1/4-RTT loss outcome window if enough segments have been observed.
    #[inline]
    fn update_loss(e: &mut ProbEngine, params: ProbParams) {
        let Some((p_sample, total)) = e.loss_window(params) else {
            return;
        };

        e.loss_wnd_segs = total;

        let mut w_sample = e.cwnd;
        if e.win_f_cnt > 0 {
            w_sample = ((u64::from(e.win_f_sum_scaled) << 6) / u64::from(e.win_f_cnt))
                .min(u64::from(u32::MAX)) as u32;
        }
        w_sample = w_sample.max(params.mss);
        e.win_f_sum_scaled = 0;
        e.win_f_cnt = 0;

        if (e.flags & FLAG_W_INIT) == 0 {
            e.w_fast = w_sample;
            e.w_slow = w_sample;
            e.flags |= FLAG_W_INIT;
        } else {
            // 0.5 * (p_sample - last_p_sample)^2 in Q0.32: dp_q16^2 >> 1.
            let dp = i32::from(p_sample) - i32::from(e.last_p_q16);
            let dp_abs = u64::from(dp.unsigned_abs());
            let half_d2_q32 = ((dp_abs * dp_abs) >> 1).min(u64::from(u32::MAX)) as u32;
            if (e.flags & FLAG_P_DIFF_INIT) == 0 && half_d2_q32 > 0 {
                e.p_diff2_ema_q32 = half_d2_q32;
                e.flags |= FLAG_P_DIFF_INIT;
            } else {
                e.p_diff2_ema_q32 =
                    ((u64::from(e.p_diff2_ema_q32) * 15 + u64::from(half_d2_q32)) >> 4) as u32;
            }
            e.w_fast = ((u64::from(e.w_fast) * 3 + u64::from(w_sample)) >> 2) as u32;
            e.w_slow = ((u64::from(e.w_slow) * 15 + u64::from(w_sample)) >> 4) as u32;
        }

        e.last_p_q16 = p_sample;
        e.p_q16 = ((u32::from(e.p_q16) * 3 + u32::from(p_sample)) >> 2) as u16;
        e.p_ema_q16 = ((u32::from(e.p_ema_q16) * 15 + u32::from(p_sample)) >> 4) as u16;
        e.deliv_acc_segs = 0;
        e.lost_acc_segs = 0;
    }

    #[inline]
    const fn rtt_filt(e: &ProbEngine, srtt: u32) -> u32 {
        if (e.flags & FLAG_ENV_INIT) == 0 || e.rtt_env_curr == 0 {
            return srtt;
        }
        if e.rtt_env_prev > 0 && e.rtt_env_prev < e.rtt_env_curr {
            e.rtt_env_prev
        } else {
            e.rtt_env_curr
        }
    }

    #[inline]
    const fn rtt_est(params: ProbParams, srtt: u32, rtt_base: u32) -> u32 {
        if srtt > 0 {
            srtt
        } else if rtt_base > 0 {
            rtt_base
        } else {
            200u32.saturating_mul(params.tick_scale)
        }
    }

    /// Marginal loss derivative `K` gated by `max(i.i.d. binomial var, von Neumann diff var)`.
    #[inline]
    fn loss_deriv(e: &ProbEngine) -> u16 {
        if (e.flags & FLAG_W_INIT) == 0 || e.w_fast == 0 || e.w_slow == 0 {
            return 0;
        }
        let pf = u64::from(e.p_q16);
        let ps = u64::from(e.p_ema_q16);
        let n_wnd = u64::from(e.loss_wnd_segs.max(8));

        // Binomial variance ps*(1-ps)/N in Q0.32: ps * (65536 - ps) / N.
        let var_iid_q32 = (ps * (65536u64.saturating_sub(ps))) / n_wnd;
        let var_q32 = var_iid_q32.max(u64::from(e.p_diff2_ema_q32));
        // sqrt(var_q32) is in Q0.16! Multiply by DP_GATE_SCALE_Q16 (3/sqrt(14.316) in Q16.16).
        let std_q16 = u64::from(isqrt_u64(var_q32));
        let gate_q16 = (DP_GATE_SCALE_Q16 * std_q16) >> 16;

        let (dp_q16, dw_num) = if e.w_fast > e.w_slow && e.p_q16 > e.p_ema_q16 {
            (pf - ps, u64::from(e.w_fast - e.w_slow))
        } else if e.is_dec_by_loss()
            && e.last_p_q16 > 0
            && e.w_fast < e.w_slow
            && e.p_q16 < e.p_ema_q16
        {
            (ps - pf, u64::from(e.w_slow - e.w_fast))
        } else {
            return 0;
        };

        if dp_q16 <= gate_q16 {
            return 0;
        }

        // K = (dp / max(1-ps, 0.02)) / max(dw/w_fast, 1e-4) in u128 without coarse Q16 dw_rel quantization.
        let one_minus_ps_q16 = 65536u128.saturating_sub(u128::from(ps)).max(1311);
        let dw_scaled = (u128::from(dw_num) * 10_000).max(u128::from(e.w_fast));
        let num = u128::from(dp_q16) * 65535u128 * 10_000u128 * u128::from(e.w_fast);
        let den = one_minus_ps_q16 * dw_scaled;
        (num / den.max(1)).min(65535) as u16
    }

    /// Evaluates `q = max(q_delay, q_loss, K)` matching C `sscp_prob_eval`.
    #[inline]
    pub fn eval(e: &mut ProbEngine, params: ProbParams, snap: RttSnapshot) {
        let rtt_filt = Self::rtt_filt(e, snap.srtt);
        let d_q_ms_q16: i64 =
            if snap.rtt_base > 0 && rtt_filt > snap.rtt_base && params.tick_scale > 0 {
                let excess_ticks = u64::from(rtt_filt - snap.rtt_base);
                let jit_term = (u64::from(snap.rtt_jitter) * 3) >> 1; // 1.5 * jitter
                let net_ticks = excess_ticks.saturating_sub(jit_term);
                ((u128::from(net_ticks) << 16) / u128::from(params.tick_scale))
                    .min(1_000_000u128 << 16) as i64
            } else {
                0
            };

        let z_delay_i64 =
            i64::from(GAMMA_DEFAULT_Q16) + ((i64::from(e.beta_q16) * d_q_ms_q16) >> 16);
        let z_delay_q16 = z_delay_i64.clamp(-(20 << 16), 20 << 16) as i32;

        // Backstop loss logit: gamma + 5.38 * p^2 / (1 - p), p clamped to 0.98 (64225).
        let p_eff = u64::from(e.p_q16.min(e.p_ema_q16)).min(64_225);
        let one_minus_p = 65536u64 - p_eff;
        let p2_over_1mp_q16 = (p_eff * p_eff) / one_minus_p;
        let z_loss_i64 =
            i64::from(GAMMA_DEFAULT_Q16) + (((BETA_P_Q16 * p2_over_1mp_q16) >> 16) as i64);
        let z_total_q16 = z_delay_i64.max(z_loss_i64).clamp(-(20 << 16), 20 << 16) as i32;

        e.cong_q_delay = logistic_q16(z_delay_q16);
        let q_cap = logistic_q16(z_total_q16);
        let q_deriv = Self::loss_deriv(e);
        e.cong_q = q_cap.max(q_deriv);

        if (e.flags & FLAG_CONG_EMA_INIT) == 0 || e.cong_q_ema == 0 {
            e.cong_q_ema = e.cong_q;
            e.flags |= FLAG_CONG_EMA_INIT;
        } else {
            e.cong_q_ema = ((u32::from(e.cong_q_ema) * 7 + u32::from(e.cong_q)) >> 3) as u16;
        }
    }

    #[inline]
    fn update_phase(
        e: &mut ProbEngine,
        pacer: &mut BudgetPacer,
        params: ProbParams,
        snap: RttSnapshot,
    ) {
        let was_dec = e.is_dec();
        if !was_dec {
            if e.cong_q >= Q_HIGH_U16 {
                e.flags |= FLAG_PHASE_DEC;
                e.flags &= !FLAG_SLOW_START;
                if e.cong_q_delay < Q_HIGH_U16 {
                    e.flags |= FLAG_DEC_BY_LOSS;
                    e.dec_until_ts32 =
                        snap.now32
                            .wrapping_add(Self::rtt_est(params, snap.srtt, snap.rtt_base));
                } else {
                    e.flags &= !FLAG_DEC_BY_LOSS;
                    e.dec_until_ts32 = snap.now32;
                }
            }
        } else if e.is_dec_by_loss() {
            let held = (snap.now32.wrapping_sub(e.dec_until_ts32) as i32) >= 0;
            if held && e.cong_q < Q_HIGH_U16 {
                e.flags &= !(FLAG_PHASE_DEC | FLAG_DEC_BY_LOSS);
            }
        } else {
            let held = (snap.now32.wrapping_sub(e.dec_until_ts32) as i32) >= 0;
            if e.cong_q_delay <= Q_LOW_U16 && e.cong_q < Q_HIGH_U16 && held {
                e.flags &= !FLAG_PHASE_DEC;
            }
        }

        let is_dec = e.is_dec();
        if is_dec == was_dec {
            return;
        }
        pacer.next_tick32 = snap.now32;
        if is_dec {
            // dec_gain = clamp(1 - 0.30 * (q / 0.6), 0.5, 1.0)
            let rate_q16 = (BETA_DEC_Q16 * u64::from(e.cong_q)) / u64::from(Q_HIGH_U16);
            let dec_gain_q16 = 65536u64.saturating_sub(rate_q16).clamp(32768, 65536);
            pacer.gain_q16 = dec_gain_q16 as u32;
        } else {
            pacer.gain_q16 = GAIN_ONE_Q16;
        }
    }

    #[inline]
    const fn inc_mod_q16(q: u16) -> u32 {
        let q0 = Self::q0() as u32;
        let denom = 65535u32.saturating_sub(q0);
        if denom < 656 {
            return 65536;
        }
        let num = (65535u32.saturating_sub(q as u32)) << 16;
        let m = num / denom;
        if m > 65536 { 65536 } else { m }
    }

    /// Updates `pacer.gain_q16` using PROB's phase-dependent gain bounds.
    #[inline]
    pub const fn update_pacer_gain(
        e: &ProbEngine,
        pacer: &mut BudgetPacer,
        now32: u32,
        srtt: u32,
        fr_active: bool,
        timeout_count: u16,
    ) {
        if fr_active || timeout_count != 0 {
            return;
        }
        if (now32.wrapping_sub(pacer.next_tick32) as i32) < 0 {
            return;
        }
        let gain = (pacer.work_sum_q32.saturating_add(1u64 << 15)) >> 16;
        let (g_min, g_max) = if e.is_dec() {
            ((GAIN_ONE_Q16 >> 1) as u64, GAIN_ONE_Q16 as u64)
        } else if e.is_slow_start() {
            (GAIN_ONE_Q16 as u64, (GAIN_ONE_Q16 as u64) << 1)
        } else {
            // Clean empty pipe (<2% loss, delay/total q <= 0.4): offset BudgetPacer's
            // +0.5*jitter denominator pad so pacing tracks cwnd/srtt on jittery 5G/Wi-Fi.
            let min_gain = if e.cong_q_delay <= Q_LOW_U16 && e.cong_q < Q_LOW_U16 && e.p_q16 < 1311
            {
                70_779u64 // 1.08x
            } else {
                GAIN_ONE_Q16 as u64
            };
            (min_gain, ((GAIN_ONE_Q16 as u64) * 5) / 4)
        };
        let clamped = if gain < g_min {
            g_min
        } else if gain > g_max {
            g_max
        } else {
            gain
        };
        pacer.gain_q16 = clamped as u32;
        pacer.next_tick32 = now32.wrapping_add(srtt);
    }

    /// Processes `acked` newly acknowledged bytes matching C `sscp_prob_on_ack`.
    #[inline]
    pub fn on_ack(
        e: &mut ProbEngine,
        pacer: &mut BudgetPacer,
        params: ProbParams,
        snap: RttSnapshot,
        acked: u32,
    ) {
        Self::on_ack_gated(e, pacer, params, snap, acked, false);
    }

    /// Processes `acked` newly acknowledged bytes with explicit `app_limited` growth gating.
    ///
    /// When `app_limited` is `true`, loss accounting, `eval`, phase hysteresis, and `Dec`
    /// shrinkage still execute while `Inc` window growth is suppressed.
    #[inline]
    pub fn on_ack_gated(
        e: &mut ProbEngine,
        pacer: &mut BudgetPacer,
        params: ProbParams,
        snap: RttSnapshot,
        acked: u32,
        app_limited: bool,
    ) {
        if acked == 0 {
            return;
        }
        Self::observe_ack(e, params, snap);
        Self::update_phase(e, pacer, params, snap);

        let w_min = CWND_MIN_SEGS.saturating_mul(params.mss);
        let mut w = u64::from(e.cwnd);

        if e.is_dec() {
            let rate_q16 = (BETA_DEC_Q16 * u64::from(e.cong_q)) / u64::from(Q_HIGH_U16);
            let pipe = u64::from(snap.flight.saturating_add(acked));
            let mut denom = pipe.max(w);
            if e.is_dec_by_loss() {
                let one_minus_pf_q16 = 65536u64.saturating_sub(u64::from(e.p_q16)).max(16384); // >= 0.25
                denom = (denom * one_minus_pf_q16) >> 16;
            }
            if denom > 1 {
                let num = u128::from(rate_q16) * u128::from(w) * u128::from(acked);
                let den = u128::from(denom) << 16;
                let dec = ((num + (den >> 1)) / den) as u64;
                w = w.saturating_sub(dec);
            }
        } else if !app_limited {
            let mod_q16 = u64::from(Self::inc_mod_q16(e.cong_q));
            if e.is_slow_start() {
                let inc = (mod_q16 * u64::from(acked) + 32768) >> 16;
                w = w.saturating_add(inc);
            } else {
                // CA: w += sqrt(mss / w) * mod * acked
                // Compute sqrt((mss << 32) / max(w, 1)) -> Q16.16.
                let w_safe = u64::from(e.cwnd.max(1));
                let ratio_q32 = (u64::from(params.mss) << 32) / w_safe;
                let sqrt_q16 = u64::from(isqrt_u64(ratio_q32));
                let mut gain_q16 = (sqrt_q16 * mod_q16) >> 16;
                let four_ms = 4u32.saturating_mul(params.tick_scale);
                if params.tick_scale >= 100 && snap.srtt > 0 && snap.srtt < four_ms {
                    // Flow-symmetric sub-4ms DC/LAN CA scaling preserves strict sqrt(mss/w)
                    // concavity so smaller flows always grow faster than larger flows.
                    let srtt = u64::from(snap.srtt);
                    gain_q16 = (gain_q16 * srtt + 1100) / 2200;
                    if gain_q16 == 0 && mod_q16 > 0 {
                        gain_q16 = 1;
                    }
                } else if snap.srtt >= four_ms
                    && e.cong_q < Q_LOW_U16
                    && e.cong_q_ema < Q_LOW_U16
                    && e.p_q16 < 2621
                {
                    // Empty-pipe step-off/recovery boost (1.5x) on high-BDP WAN.
                    gain_q16 = gain_q16.saturating_add(gain_q16 >> 1);
                }
                let inc = (gain_q16 * u64::from(acked) + 32768) >> 16;
                w = w.saturating_add(inc);
            }
        }

        e.cwnd = w.clamp(u64::from(w_min), u64::from(params.cwnd_max)) as u32;
    }

    /// Handles RTO timeout: pushes fast loss estimate toward 1.0 (`p = (7*p + 65535) >> 3`).
    #[inline]
    pub const fn on_timeout(e: &mut ProbEngine) {
        e.p_q16 = ((e.p_q16 as u32 * 7 + 65535) >> 3) as u16;
    }

    /// Handles QUIC persistent congestion: pushes both fast and slow loss estimates toward 1.0
    /// so `p_eff = min(p_q16, p_ema_q16)` registers sustained blackouts without wiping `cwnd`.
    #[inline]
    pub const fn on_persistent_congestion(e: &mut ProbEngine) {
        e.p_q16 = ((e.p_q16 as u32 * 7 + 65535) >> 3) as u16;
        e.p_ema_q16 = ((e.p_ema_q16 as u32 * 7 + 65535) >> 3) as u16;
    }

    /// Computes predicted pacing work (`Q32.32`) for a segment about to enter flight.
    #[inline]
    pub fn pacing_work_q32(
        e: &ProbEngine,
        params: ProbParams,
        flight: u32,
        snd_wnd: u32,
        frag_len: u32,
    ) -> u64 {
        let w_min = u64::from(CWND_MIN_SEGS.saturating_mul(params.mss));
        let w = u64::from(e.cwnd).max(w_min);
        let q = if e.cong_q > 0 {
            u64::from(e.cong_q)
        } else {
            u64::from(Self::q0())
        };

        if e.is_dec() {
            let rate_q16 = (BETA_DEC_Q16 * q) / u64::from(Q_HIGH_U16);
            let w_pred = w
                .saturating_sub((rate_q16 * u64::from(flight) + 32768) >> 16)
                .max(w_min);
            let next_w = w_pred
                .saturating_sub((rate_q16 * u64::from(frag_len) + 32768) >> 16)
                .max(w_min);
            let shrink = w_pred.saturating_sub(next_w);
            let release = u64::from(frag_len).saturating_sub(shrink);
            return (release << 32) / next_w.max(1);
        }

        let mod_q16 = u64::from(Self::inc_mod_q16(q as u16));
        let (w_pred, dw_f) = if e.is_slow_start() {
            let ss_room = u64::from(params.cwnd_max.saturating_sub(e.cwnd));
            let ss_add = (mod_q16 * u64::from(flight)) >> 16;
            if ss_add < ss_room {
                (w + ss_add, (mod_q16 * u64::from(frag_len)) >> 16)
            } else {
                let rem = if mod_q16 > 656 {
                    u64::from(flight).saturating_sub((ss_room << 16) / mod_q16)
                } else {
                    0
                };
                let thresh = u64::from(params.cwnd_max.max(1));
                let s_t = u64::from(isqrt_u64((u64::from(params.mss) << 32) / thresh));
                let wp = thresh + ((((s_t * mod_q16) >> 16) * rem) >> 16);
                let s_p = u64::from(isqrt_u64((u64::from(params.mss) << 32) / wp.max(1)));
                let dw = (((s_p * mod_q16) >> 16) * u64::from(frag_len)) >> 16;
                (wp, dw)
            }
        } else {
            let s_w = u64::from(isqrt_u64((u64::from(params.mss) << 32) / w.max(1)));
            let wp = w + ((((s_w * mod_q16) >> 16) * u64::from(flight)) >> 16);
            let s_p = u64::from(isqrt_u64((u64::from(params.mss) << 32) / wp.max(1)));
            let dw = (((s_p * mod_q16) >> 16) * u64::from(frag_len)) >> 16;
            (wp, dw)
        };

        pacing_work_from_window(params.cwnd_max, snd_wnd, w_pred, w_pred + dw_f, frag_len)
    }
}
