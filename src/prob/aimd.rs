//! Pure integer AIMD / NewReno congestion controller mirroring C `sscp_aimd_*`.

use crate::prob::core::{IW_SEGS, ProbParams};
use crate::prob::pacer::pacing_work_from_window;

/// AIMD congestion control state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AimdEngine {
    /// Current congestion window in bytes.
    pub cwnd: u32,
    /// Slow-start threshold in bytes.
    pub ssthresh: u32,
    /// Fractional congestion-avoidance byte accumulator.
    pub cwnd_cnt: u32,
}

impl AimdEngine {
    /// Initializes an [`AimdEngine`] at `10 * MSS`.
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
        }
    }

    /// Processes `acked` bytes during non-recovery ACK handling.
    #[inline]
    pub const fn on_ack(&mut self, params: ProbParams, acked: u32) {
        if acked == 0 {
            return;
        }
        let next = if self.cwnd < self.ssthresh {
            (self.cwnd as u64) + (acked as u64)
        } else {
            let cwnd_safe = if self.cwnd == 0 { 1 } else { self.cwnd } as u64;
            let num = (params.mss as u64) * (acked as u64) + (self.cwnd_cnt as u64);
            let inc = num / cwnd_safe;
            self.cwnd_cnt = (num - inc * cwnd_safe) as u32;
            (self.cwnd as u64) + inc
        };
        let min_c = params.mss as u64;
        let max_c = params.cwnd_max as u64;
        self.cwnd = if next > max_c {
            max_c as u32
        } else if next < min_c {
            min_c as u32
        } else {
            next as u32
        };
    }

    /// Multiplicative decrease (`0.5x`, min `2 * MSS`).
    #[inline]
    pub const fn on_loss(&mut self, params: ProbParams) {
        let half = self.cwnd >> 1;
        let min_s = params.mss.saturating_mul(2);
        self.ssthresh = if half > min_s { half } else { min_s };
        self.cwnd = self.ssthresh;
        self.cwnd_cnt = 0;
    }

    /// RTO timeout reset (`cwnd = MSS`, `ssthresh = max(cwnd / 2, 2 * MSS)`).
    #[inline]
    pub const fn on_timeout(&mut self, params: ProbParams) {
        let half = self.cwnd >> 1;
        let min_s = params.mss.saturating_mul(2);
        self.ssthresh = if half > min_s { half } else { min_s };
        self.cwnd = params.mss;
        self.cwnd_cnt = 0;
    }

    /// Computes predicted pacing work (`Q32.32`).
    #[inline]
    pub const fn pacing_work_q32(
        &self,
        params: ProbParams,
        flight: u32,
        snd_wnd: u32,
        frag_len: u32,
    ) -> u64 {
        let mut w = self.cwnd as u64;
        let dw: u64;
        if w < (self.ssthresh as u64) {
            let ss_room = (self.ssthresh as u64) - w;
            if (flight as u64) < ss_room {
                w += flight as u64;
                dw = frag_len as u64;
            } else {
                let ssth = if self.ssthresh == 0 { 1 } else { self.ssthresh } as u64;
                w = ssth + ((flight as u64 - ss_room) * (params.mss as u64)) / ssth;
                let w_safe = if w == 0 { 1 } else { w };
                dw = ((params.mss as u64) * (frag_len as u64)) / w_safe;
            }
        } else {
            let w_safe = if w == 0 { 1 } else { w };
            w += ((flight as u64) * (params.mss as u64)) / w_safe;
            let w_safe2 = if w == 0 { 1 } else { w };
            dw = ((params.mss as u64) * (frag_len as u64)) / w_safe2;
        }
        pacing_work_from_window(params.cwnd_max, snd_wnd, w, w + dw, frag_len)
    }
}
