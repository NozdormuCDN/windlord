//! `16-Byte` predictive budget pacer (`sscp_bp` exact pure-integer port).

/// Fixed-point shift for pacing intervals (`Q32.32` ticks per packet).
pub const PACING_SHIFT: u32 = 32;
/// Unit pacing gain (`1.0` in `Q16.16`).
pub const GAIN_ONE_Q16: u32 = 1 << 16;

/// Exact `16-Byte` predictive pacing state mirroring C `struct sscp_bp`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BudgetPacer {
    /// Sum of predicted in-flight pacing work (`Q32.32`).
    pub work_sum_q32: u64,
    /// Current pacing gain (`Q16.16`, clamped to `[0.5x, 2.0x]`).
    pub gain_q16: u32,
    /// Next wrapping 32-bit tick allowed to update `gain_q16`.
    pub next_tick32: u32,
}

const _: () = assert!(core::mem::size_of::<BudgetPacer>() == 16);
const _: () = assert!(core::mem::align_of::<BudgetPacer>() == 8);

impl BudgetPacer {
    /// Initializes a new [`BudgetPacer`] at `now32`.
    #[inline]
    pub const fn new(now32: u32) -> Self {
        Self {
            work_sum_q32: 0,
            gain_q16: GAIN_ONE_Q16,
            next_tick32: now32,
        }
    }

    /// Resets pacing gain to `1.0x` (preserving `work_sum_q32` for still-in-flight segments).
    #[inline]
    pub const fn reset(&mut self, now32: u32) {
        self.gain_q16 = GAIN_ONE_Q16;
        self.next_tick32 = now32;
    }

    /// Adds predicted segment pacing work (`Q32.32`).
    #[inline]
    pub const fn add_work(&mut self, work_q32: u64) {
        self.work_sum_q32 = self.work_sum_q32.saturating_add(work_q32);
    }

    /// Removes predicted segment pacing work when a segment leaves flight.
    #[inline]
    pub const fn sub_work(&mut self, work_q32: u64) {
        self.work_sum_q32 = self.work_sum_q32.saturating_sub(work_q32);
    }

    /// Default gain update for AIMD/CUBIC (`[1.0x, ∞)` unclamped lower bound `1.0x`).
    #[inline]
    pub const fn update_gain_default(
        &mut self,
        now32: u32,
        srtt: u32,
        fr_active: bool,
        timeout_count: u16,
    ) {
        if fr_active || timeout_count != 0 {
            return;
        }
        if (now32.wrapping_sub(self.next_tick32) as i32) < 0 {
            return;
        }
        let gain = (self.work_sum_q32.saturating_add(1u64 << 15)) >> 16;
        let g = if gain < (GAIN_ONE_Q16 as u64) {
            GAIN_ONE_Q16
        } else if gain > (u32::MAX as u64) {
            u32::MAX
        } else {
            gain as u32
        };
        self.gain_q16 = g;
        self.next_tick32 = now32.wrapping_add(srtt);
    }

    /// Computes inter-packet pacing interval in `Q32.32` ticks matching `sscp_bp_interval`.
    #[inline]
    pub const fn interval_q32(
        &self,
        tick_scale: u32,
        srtt: u32,
        rtt_jitter: u32,
        cwnd: u32,
        frag_len: u32,
    ) -> u64 {
        if srtt == 0 || cwnd == 0 {
            return (tick_scale as u64) << PACING_SHIFT;
        }
        let j_half = rtt_jitter >> 1;
        let s_qtr = srtt >> 2;
        let pad = if j_half < s_qtr { j_half } else { s_qtr };
        let rtt = srtt.saturating_add(pad);
        let gain = if self.gain_q16 == 0 {
            GAIN_ONE_Q16
        } else {
            self.gain_q16
        };
        let inv_gain_q16 = ((GAIN_ONE_Q16 as u64) << 16) / (gain as u64);
        let scaled = (frag_len as u128) * (rtt as u128) * (inv_gain_q16 as u128);
        let cwnd128 = cwnd as u128;
        let hi = scaled / cwnd128;
        let rem = scaled % cwnd128;
        let res = (hi << 16) + ((rem << 16) / cwnd128);
        if res > (u64::MAX as u128) {
            u64::MAX
        } else {
            res as u64
        }
    }
}

/// Shared pacing work conversion matching `sscp_pacing_work_from_window`.
#[inline]
pub const fn pacing_work_from_window(
    cwnd_max: u32,
    snd_wnd: u32,
    w: u64,
    next_w: u64,
    frag_len: u32,
) -> u64 {
    let max_u64 = cwnd_max as u64;
    let w_c = if w > max_u64 { max_u64 } else { w };
    let mut nw_c = if next_w > max_u64 { max_u64 } else { next_w };
    if nw_c < 1 {
        nw_c = 1;
    }
    let w_eff = if (w_c as u32) < snd_wnd {
        w_c as u32
    } else {
        snd_wnd
    };
    let nw_eff = if (nw_c as u32) < snd_wnd {
        nw_c as u32
    } else {
        snd_wnd
    };
    let dw = nw_eff.saturating_sub(w_eff) as u64;
    ((frag_len as u64 + dw) << 32) / nw_c
}
