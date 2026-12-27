//! Pure fixed-point, `#![no_std]`, zero-`alloc`, zero-FPU congestion control engines.
//!
//! Includes:
//! - [`ProbEngine`]: exact `104-Byte` `#[repr(C)]` `SSCP-PROB` state fitting both
//!   `20 KB` SRAM MCUs and Linux `ICSK_CA_PRIV_SIZE`.
//! - [`BudgetPacer`]: exact `16-Byte` `sscp_bp` predictive pacing state.
//! - [`CubicEngine`]: pure integer RFC 9438 CUBIC + HyStart baseline.
//! - [`AimdEngine`]: pure integer NewReno/AIMD baseline.

pub mod aimd;
pub mod core;
pub mod cubic;
pub mod math;
pub mod pacer;
mod response;

pub use aimd::AimdEngine;
pub use core::{ProbControlCore, ProbEngine, ProbParams, RttSnapshot};
pub use cubic::CubicEngine;
pub use math::{icbrt_u128, isqrt_u64, isqrt_u128, logistic_q16};
pub use pacer::{BudgetPacer, GAIN_ONE_Q16, PACING_SHIFT};
pub use response::LossResponse;

/// Congestion control algorithm selector matching C `enum sscp_cc_id`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CongestionAlgo {
    /// `SSCP-PROB` (`SSCP_CC_PROB = 0`).
    #[default]
    Prob = 0,
    /// AIMD / NewReno (`SSCP_CC_AIMD = 1`).
    Aimd = 1,
    /// RFC 9438 CUBIC (`SSCP_CC_CUBIC = 2`).
    Cubic = 2,
}

impl CongestionAlgo {
    /// Decodes a wire/CLI integer identifier (`0=Prob, 1=Aimd, 2=Cubic`).
    #[inline]
    pub const fn from_id(id: u8) -> Option<Self> {
        match id {
            0 => Some(Self::Prob),
            1 => Some(Self::Aimd),
            2 => Some(Self::Cubic),
            _ => None,
        }
    }

    /// Parses a CLI name (`prob`, `aimd`, `cubic`).
    #[inline]
    pub fn from_name(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("prob") {
            Some(Self::Prob)
        } else if name.eq_ignore_ascii_case("aimd") || name.eq_ignore_ascii_case("pacing") {
            Some(Self::Aimd)
        } else if name.eq_ignore_ascii_case("cubic") {
            Some(Self::Cubic)
        } else {
            None
        }
    }
}

/// Unified per-stream congestion controller pairing algorithm state with [`BudgetPacer`].
#[derive(Clone, Copy, Debug)]
pub enum CongestionController {
    #[doc = "Fixed-point PROB with per-stream loss response and budget pacing."]
    Prob {
        /// Fixed-point PROB engine state.
        engine: ProbEngine,
        #[doc = "Path noise and loss-limited window state."]
        response: LossResponse,
        /// Predictive budget pacer.
        pacer: BudgetPacer,
    },
    /// Pure integer RFC 9438 CUBIC + `BudgetPacer`.
    Cubic {
        /// CUBIC state.
        engine: CubicEngine,
        /// Predictive budget pacer.
        pacer: BudgetPacer,
    },
    /// Pure integer AIMD + `BudgetPacer`.
    Aimd {
        /// AIMD state.
        engine: AimdEngine,
        /// Predictive budget pacer.
        pacer: BudgetPacer,
    },
}

impl CongestionController {
    /// Creates and initializes a controller for `algo`.
    pub fn new(algo: CongestionAlgo, params: ProbParams, now32: u32) -> Self {
        let mut pacer = BudgetPacer::new(now32);
        pacer.reset(now32);
        match algo {
            CongestionAlgo::Prob => Self::Prob {
                engine: ProbEngine::new(params),
                response: LossResponse::default(),
                pacer,
            },
            CongestionAlgo::Cubic => Self::Cubic {
                engine: CubicEngine::new(params),
                pacer,
            },
            CongestionAlgo::Aimd => Self::Aimd {
                engine: AimdEngine::new(params),
                pacer,
            },
        }
    }

    /// Returns the active [`CongestionAlgo`].
    #[inline]
    pub const fn algo(&self) -> CongestionAlgo {
        match self {
            Self::Prob { .. } => CongestionAlgo::Prob,
            Self::Cubic { .. } => CongestionAlgo::Cubic,
            Self::Aimd { .. } => CongestionAlgo::Aimd,
        }
    }

    /// Returns the current congestion window in bytes.
    #[inline]
    pub const fn cwnd(&self) -> u32 {
        match self {
            Self::Prob { engine, .. } => engine.cwnd,
            Self::Cubic { engine, .. } => engine.cwnd,
            Self::Aimd { engine, .. } => engine.cwnd,
        }
    }

    /// Returns a reference to the stream's [`BudgetPacer`].
    #[inline]
    pub const fn pacer(&self) -> &BudgetPacer {
        match self {
            Self::Prob { pacer, .. } | Self::Cubic { pacer, .. } | Self::Aimd { pacer, .. } => {
                pacer
            }
        }
    }

    /// Returns a mutable reference to the stream's [`BudgetPacer`].
    #[inline]
    pub const fn pacer_mut(&mut self) -> &mut BudgetPacer {
        match self {
            Self::Prob { pacer, .. } | Self::Cubic { pacer, .. } | Self::Aimd { pacer, .. } => {
                pacer
            }
        }
    }

    /// Called when a fresh RTT sample arrives.
    #[inline]
    pub fn on_rtt(&mut self, params: ProbParams, snap: RttSnapshot) {
        if let Self::Prob {
            engine, response, ..
        } = self
        {
            response.observe(snap);
            ProbControlCore::on_rtt(engine, params, snap.now32, snap.rtt_sample, snap.rtt_base);
        }
    }

    /// Called when an RTT sample is cleanly paired with a non-retransmitted `tx_inflight`.
    #[inline]
    pub fn on_sample(&mut self, params: ProbParams, snap: RttSnapshot, tx_inflight: u32) {
        if let Self::Prob { engine, .. } = self {
            ProbControlCore::on_sample(engine, params, snap, tx_inflight);
        }
    }

    /// Records newly delivered and newly lost segment counts since last `on_ack`.
    #[inline]
    pub fn record_outcomes(&mut self, delivered_segs: u32, lost_segs: u32) {
        if let Self::Prob { engine, .. } = self {
            ProbControlCore::record_outcomes(engine, delivered_segs, lost_segs);
        }
    }

    /// Called when `acked` bytes have been confirmed.
    #[inline]
    pub fn on_ack(
        &mut self,
        params: ProbParams,
        snap: RttSnapshot,
        acked: u32,
        fr_active: bool,
        timeout_count: u16,
    ) {
        match self {
            Self::Prob {
                engine,
                pacer,
                response,
            } => {
                if acked == 0 {
                    return;
                }
                if fr_active && !response.active() && engine.lost_acc_segs > 0 {
                    response.on_loss(engine, pacer, params);
                }
                if response.active() {
                    ProbControlCore::observe_ack(engine, params, snap);
                    if !fr_active {
                        response.on_ack(engine, params, acked);
                    }
                    return;
                }
                ProbControlCore::update_pacer_gain(
                    engine,
                    pacer,
                    snap.now32,
                    snap.srtt,
                    fr_active,
                    timeout_count,
                );
                ProbControlCore::on_ack(engine, pacer, params, snap, acked);
            }
            Self::Cubic { engine, pacer } => {
                if !fr_active {
                    pacer.update_gain_default(snap.now32, snap.srtt, fr_active, timeout_count);
                    engine.on_ack(params, snap, acked);
                }
            }
            Self::Aimd { engine, pacer } => {
                if !fr_active {
                    pacer.update_gain_default(snap.now32, snap.srtt, fr_active, timeout_count);
                    engine.on_ack(params, acked);
                }
            }
        }
    }

    /// Called when entering fast recovery.
    #[inline]
    pub fn on_loss(&mut self, params: ProbParams, now32: u32) {
        match self {
            Self::Prob {
                engine,
                pacer,
                response,
            } => {
                response.on_loss(engine, pacer, params);
                pacer.reset(now32);
            }
            Self::Cubic { engine, pacer } => {
                engine.on_loss(params);
                pacer.reset(now32);
            }
            Self::Aimd { engine, pacer } => {
                engine.on_loss(params);
                pacer.reset(now32);
            }
        }
    }

    /// Called on RTO expiration.
    #[inline]
    pub fn on_timeout(&mut self, params: ProbParams, now32: u32) {
        match self {
            Self::Prob { engine, pacer, .. } => {
                ProbControlCore::on_timeout(engine);
                pacer.reset(now32);
            }
            Self::Cubic { engine, pacer } => {
                engine.on_timeout(params);
                pacer.reset(now32);
            }
            Self::Aimd { engine, pacer } => {
                engine.on_timeout(params);
                pacer.reset(now32);
            }
        }
    }

    /// Called when transmission resumes from idle (`flight == 0`).
    #[inline]
    pub fn on_tx_start(&mut self) {
        if let Self::Cubic { engine, .. } = self {
            engine.on_tx_start();
        }
    }

    /// Computes predicted pacing work (for a new segment) and returns inter-packet interval (`Q32.32` ticks).
    #[inline]
    pub fn pacing_time(
        &mut self,
        params: ProbParams,
        snap: RttSnapshot,
        snd_wnd: u32,
        frag_len: u32,
        track_work: bool,
    ) -> (u64, u64) {
        let work = if track_work {
            match self {
                Self::Prob {
                    engine,
                    pacer,
                    response,
                } => {
                    let w = if response.active() {
                        (u64::from(frag_len) << PACING_SHIFT) / u64::from(engine.cwnd.max(1))
                    } else {
                        ProbControlCore::pacing_work_q32(
                            engine,
                            params,
                            snap.flight,
                            snd_wnd,
                            frag_len,
                        )
                    };
                    pacer.add_work(w);
                    w
                }
                Self::Cubic { engine, pacer } => {
                    let w = engine.pacing_work_q32(params, snap, snd_wnd, frag_len);
                    pacer.add_work(w);
                    w
                }
                Self::Aimd { engine, pacer } => {
                    let w = engine.pacing_work_q32(params, snap.flight, snd_wnd, frag_len);
                    pacer.add_work(w);
                    w
                }
            }
        } else {
            0
        };
        let cwnd = self.cwnd();
        let interval = self.pacer().interval_q32(
            params.tick_scale,
            snap.srtt,
            snap.rtt_jitter,
            cwnd,
            frag_len,
        );
        (work, interval)
    }

    /// Subtracts a segment's tracked `pacing_work_q32` when leaving flight.
    #[inline]
    pub fn on_pkt_free(&mut self, work_q32: u64) {
        self.pacer_mut().sub_work(work_q32);
    }
}
