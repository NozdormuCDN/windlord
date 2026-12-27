//! Protocol timing, MTU, memory, and cookie configuration parameters.

use crate::prob::ProbParams;

use crate::proto::wire::SSCP_HDR_LEN;

/// Configuration mirroring C `SSCP` compile-time macros (`SSCP_TICK_SCALE`, `MTU`, etc.).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EngineConfig {
    /// Clock ticks per millisecond (`1`, `10`, `100`, or `1000`).
    pub tick_scale: u32,
    /// Link MTU in bytes (payload `MSS = mtu - 30`).
    pub mtu: usize,
    /// Maximum congestion window in bytes (`CWND_WIN_MAX`).
    pub cwnd_win_max: u32,
    /// Receive buffer limit in bytes (`SSCP_RECV_LIMIT`).
    pub recv_limit: u32,
    /// Initial advertised send window in bytes (`SEND_WIN_INIT`).
    pub send_win_init: u32,
    /// Initial advertised receive window in bytes (`RECV_WIN_INIT`).
    pub recv_win_init: u32,
    /// Max send memory per stream (`SEND_MEM_MAX`).
    pub send_mem_max: u32,
    /// Max recv memory per stream (`RECV_MEM_MAX`).
    pub recv_mem_max: u32,
    /// Maximum consecutive data RTO retries (`RETRANS_COUNT_MAX`).
    pub retrans_count_max: u16,
    /// Maximum consecutive control (SYN/FIN) retries (`CTRL_RETRANS_COUNT_MAX`).
    pub ctrl_retrans_count_max: u8,
    /// Server-side 0-RTT Cookie secret key.
    pub cookie_key: u32,
    /// Deterministic PRNG seed for ISS generation.
    pub rng_seed: u32,
}

impl EngineConfig {
    /// Default configuration matching C `sscp_udp` (`1 µs` ticks, `MTU = 1460`, `64 MiB` cwnd cap).
    pub const UDP_DEFAULT: Self = Self {
        tick_scale: 1000,
        mtu: 1460,
        cwnd_win_max: 67_108_864,
        recv_limit: 134_217_728,
        send_win_init: 134_217_728,
        recv_win_init: 134_217_728,
        send_mem_max: 1 << 30,
        recv_mem_max: 1 << 30,
        retrans_count_max: 15,
        ctrl_retrans_count_max: 5,
        cookie_key: 0xA5A5_5A5A,
        rng_seed: 0x9E37_79B9,
    };

    /// Default configuration matching C `wan_bench` (`100 µs` ticks, `MTU = 1280`, `64 MiB` cwnd cap).
    pub const WAN_BENCH_DEFAULT: Self = Self {
        tick_scale: 10,
        mtu: 1280,
        cwnd_win_max: 67_108_864,
        recv_limit: 134_217_728,
        send_win_init: 134_217_728,
        recv_win_init: 134_217_728,
        send_mem_max: 1 << 30,
        recv_mem_max: 1 << 30,
        retrans_count_max: 15,
        ctrl_retrans_count_max: 5,
        cookie_key: 0xA5A5_5A5A,
        rng_seed: 0x9E37_79B9,
    };

    /// Compact `#![no_std]` MCU configuration (`MTU = 1280`, `16 KiB`-class buffers).
    pub const EMBEDDED_DEFAULT: Self = Self {
        tick_scale: 1000,
        mtu: 1280,
        cwnd_win_max: 16 * 1250,
        recv_limit: 16 * 1024,
        send_win_init: 16 * 1024,
        recv_win_init: 16 * 1024,
        send_mem_max: 16 * 1024,
        recv_mem_max: 16 * 1024,
        retrans_count_max: 15,
        ctrl_retrans_count_max: 5,
        cookie_key: 0x51F7_9B13,
        rng_seed: 0x9E37_79B9,
    };

    /// Maximum payload bytes per `DATA` segment (`MTU - 30`).
    #[inline]
    pub const fn mss(&self) -> usize {
        self.mtu.saturating_sub(SSCP_HDR_LEN)
    }

    /// Converts protocol parameters into [`ProbParams`].
    #[inline]
    pub const fn prob_params(&self) -> ProbParams {
        ProbParams {
            tick_scale: self.tick_scale,
            mss: self.mss() as u32,
            cwnd_max: self.cwnd_win_max,
        }
    }

    /// Initial RTO (`500 ms` in ticks).
    #[inline]
    pub const fn rto_init(&self) -> u32 {
        500u32.saturating_mul(self.tick_scale)
    }

    /// Minimum RTO (`200 ms` in ticks).
    #[inline]
    pub const fn rto_min(&self) -> u32 {
        200u32.saturating_mul(self.tick_scale)
    }

    /// Maximum RTO (`120 s` in ticks).
    #[inline]
    pub const fn rto_max(&self) -> u32 {
        120_000u32.saturating_mul(self.tick_scale)
    }

    /// `rtt_base` expiration window (`10 s` in ticks).
    #[inline]
    pub const fn rtt_base_expire(&self) -> u64 {
        10_000u64.saturating_mul(self.tick_scale as u64)
    }

    /// Maximum acceptable RTT sample (`30 s` in ticks).
    #[inline]
    pub const fn rtt_sample_max(&self) -> u64 {
        30_000u64.saturating_mul(self.tick_scale as u64)
    }

    /// Maximum delayed ACK timer delay (`4 ms` in ticks).
    #[inline]
    pub const fn ack_delay_max(&self) -> u32 {
        4u32.saturating_mul(self.tick_scale)
    }

    /// Zero-window persist probe interval (`200 ms` in ticks).
    #[inline]
    pub const fn persist_interval(&self) -> u32 {
        200u32.saturating_mul(self.tick_scale)
    }

    /// Generates the stateless 0-RTT Cookie matching C `sscp_cookie_gen`.
    #[inline]
    pub const fn cookie_gen(&self, peer: u32) -> u32 {
        let c = (peer ^ self.cookie_key).wrapping_mul(2_654_435_761);
        if c == 0 { 1 } else { c }
    }
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self::UDP_DEFAULT
    }
}
