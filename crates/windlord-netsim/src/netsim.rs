//! 1:1 pure-Rust port of `SSCP/test/wan_baseline/netsim.h`.

use std::fs;
use std::path::Path;

/// Bottleneck scheduling/dropping discipline.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BottleneckMode {
    /// Drop-tail serialized FIFO queue.
    #[default]
    Fifo,
    /// Zero-buffer token-bucket policer.
    Policer,
    /// Mahimahi delivery-opportunity replay.
    Mahimahi,
}

/// One time-indexed trace slot.
#[derive(Clone, Copy, Debug, Default)]
pub struct NetsimSlot {
    /// Timestamp in milliseconds.
    pub t_ms: f64,
    /// Downlink one-way delay jitter/offset in ms.
    pub dn_ms: f64,
    /// Uplink one-way delay jitter/offset in ms.
    pub up_ms: f64,
    /// Mean downlink loss probability `[0, 1]`.
    pub p_dn: f64,
    /// Mean uplink loss probability `[0, 1]`.
    pub p_up: f64,
    /// Deterministic downlink blackout flag.
    pub blk_dn: bool,
    /// Deterministic uplink blackout flag.
    pub blk_up: bool,
    /// Legacy v1 hard-slot drop flag.
    pub legacy_lost: bool,
}

#[derive(Clone, Copy, Debug, Default)]
struct CtmcGe {
    enabled: bool,
    tau_b_ms: f64,
    p_b: f64,
    p_g: f64,
    inited: bool,
    state: u8,
    next_trans_ms: f64,
    rng: u64,
}

#[derive(Clone, Debug, Default)]
struct DirChannel {
    pkt_rng: u64,
    ge: CtmcGe,
    cursor: usize,
    last_deliv_ms: Vec<f64>,

    bn_enabled: bool,
    bn_mode: BottleneckMode,
    cap_mbps: f64,
    max_q_ms: f64,
    next_tx_ms: f64,

    tb_burst_bytes: f64,
    tb_tokens_bytes: f64,
    tb_last_ms: f64,

    mm_opps_ms: Vec<f64>,
    mm_idx: usize,
    mm_period_ms: f64,
    mm_wraps: u64,

    tx_pkts: u64,
    tx_bytes: u64,
    rand_drops: u64,
    blk_drops: u64,
    q_drops: u64,
    policer_drops: u64,
}

/// Deterministic bidirectional WAN link emulator.
#[derive(Clone, Debug)]
pub struct NetsimLink {
    slots: Vec<NetsimSlot>,
    trace_span_ms: f64,
    base_rtt_ms: f64,
    seed: u64,
    ch: [DirChannel; 2],
}

#[inline]
fn rng_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[inline]
fn prob_to_u32(p: f64) -> u32 {
    if p <= 0.0 {
        return 0;
    }
    if p >= 1.0 {
        return u32::MAX;
    }
    let scaled = p * 4_294_967_296.0;
    if scaled >= 4_294_967_295.0 {
        u32::MAX
    } else {
        scaled as u32
    }
}

#[inline]
fn rng_u01_open(state: &mut u64) -> f64 {
    let v = rng_next(state) >> 11;
    (v as f64 + 0.5) * (1.0 / 9_007_199_254_740_992.0)
}

#[inline]
fn bern_drop(rng: &mut u64, p: f64) -> bool {
    if p <= 0.0 {
        return false;
    }
    if p >= 1.0 {
        return true;
    }
    let r = (rng_next(rng) >> 32) as u32;
    r < prob_to_u32(p)
}

impl NetsimLink {
    /// Creates a new link emulator with exact `netsim.h` directional seed derivation.
    pub fn new(base_rtt_ms: f64, seed: u64) -> Self {
        let s = if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        };
        let mut nl = Self {
            slots: Vec::new(),
            trace_span_ms: 0.0,
            base_rtt_ms,
            seed: s,
            ch: [DirChannel::default(), DirChannel::default()],
        };
        nl.reseed(s);
        nl
    }

    fn reseed(&mut self, seed: u64) {
        self.seed = if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        };
        self.ch[0].pkt_rng = self.seed ^ 0x1111_1111_1111_1111;
        self.ch[1].pkt_rng = self.seed ^ 0x2222_2222_2222_2222;
        self.ch[0].ge.rng = self.seed ^ 0x3333_3333_3333_3333;
        self.ch[1].ge.rng = self.seed ^ 0x4444_4444_4444_4444;
        let _ = rng_next(&mut self.ch[0].pkt_rng);
        let _ = rng_next(&mut self.ch[1].pkt_rng);
        let _ = rng_next(&mut self.ch[0].ge.rng);
        let _ = rng_next(&mut self.ch[1].ge.rng);
    }

    /// Enables/disables continuous-time 2-state Gilbert-Elliott loss on `dir`.
    pub fn set_ge(&mut self, dir: usize, tau_b_ms: f64, p_b: f64, p_g: f64) {
        let ge = &mut self.ch[dir & 1].ge;
        if tau_b_ms > 0.0 && p_b > p_g {
            ge.enabled = true;
            ge.tau_b_ms = tau_b_ms;
            ge.p_b = p_b;
            ge.p_g = p_g;
            ge.inited = false;
        } else {
            ge.enabled = false;
            ge.inited = false;
        }
    }

    /// Configures a drop-tail FIFO bottleneck on `dir`.
    pub fn set_fifo(&mut self, dir: usize, cap_mbps: f64, max_q_ms: f64) {
        let c = &mut self.ch[dir & 1];
        c.bn_enabled = true;
        c.bn_mode = BottleneckMode::Fifo;
        c.cap_mbps = cap_mbps;
        c.max_q_ms = max_q_ms;
        c.next_tx_ms = 0.0;
    }

    /// Configures a zero-buffer token-bucket policer on `dir`.
    pub fn set_policer(&mut self, dir: usize, cap_mbps: f64, burst_kb: f64) {
        let c = &mut self.ch[dir & 1];
        c.bn_enabled = true;
        c.bn_mode = BottleneckMode::Policer;
        c.cap_mbps = cap_mbps;
        c.tb_burst_bytes = burst_kb * 1024.0;
        c.tb_tokens_bytes = c.tb_burst_bytes;
        c.tb_last_ms = 0.0;
    }

    /// Configures Mahimahi delivery opportunities on `dir`.
    pub fn set_mahimahi(&mut self, dir: usize, opps_ms: Vec<f64>, period_ms: f64, max_q_ms: f64) {
        if opps_ms.is_empty() || period_ms <= 0.0 {
            return;
        }
        let c = &mut self.ch[dir & 1];
        c.mm_opps_ms = opps_ms;
        c.mm_idx = 0;
        c.mm_period_ms = period_ms;
        c.mm_wraps = 0;
        c.bn_enabled = true;
        c.bn_mode = BottleneckMode::Mahimahi;
        c.max_q_ms = max_q_ms;
    }

    /// Loads a v1 or v2 trace CSV file identically to `netsim_load_trace`.
    pub fn load_trace(&mut self, path: &Path) -> Result<(), String> {
        let text = fs::read_to_string(path)
            .map_err(|e| format!("failed to read trace {}: {e}", path.display()))?;
        let mut is_v2 = false;
        let mut file_seed = self.seed;
        let mut file_tau_b = 0.0f64;
        let mut file_p_b = 0.85f64;
        let mut file_p_g = 0.01f64;
        let mut slots = Vec::with_capacity(4096);

        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('#') {
                if line.contains("v2") {
                    is_v2 = true;
                }
                if let Some(pos) = line.find("seed=0x") {
                    let tok: String = line[pos + 7..]
                        .chars()
                        .take_while(char::is_ascii_hexdigit)
                        .collect();
                    if let Ok(v) = u64::from_str_radix(&tok, 16) {
                        file_seed = v;
                    }
                }
                if let Some(v) = parse_header_f64(line, "tau_b_ms=") {
                    file_tau_b = v;
                }
                if let Some(v) = parse_header_f64(line, "p_b=") {
                    file_p_b = v;
                }
                if let Some(v) = parse_header_f64(line, "p_g=") {
                    file_p_g = v;
                }
                continue;
            }
            if line.starts_with("t_ms,") {
                is_v2 = true;
                continue;
            }
            if line.starts_with("seq,") {
                is_v2 = false;
                continue;
            }
            let parts: Vec<&str> = line.split(',').collect();
            if is_v2 {
                if parts.len() < 7 {
                    continue;
                }
                let Ok(t_ms) = parts[0].parse::<f64>() else {
                    continue;
                };
                let dn_ms = parts[1].parse::<f64>().unwrap_or(0.0).max(0.0);
                let up_ms = parts[2].parse::<f64>().unwrap_or(0.0).max(0.0);
                let p_dn = parts[3].parse::<f64>().unwrap_or(0.0);
                let p_up = parts[4].parse::<f64>().unwrap_or(0.0);
                let blk_dn = parts[5].parse::<i32>().unwrap_or(0) != 0;
                let blk_up = parts[6].parse::<i32>().unwrap_or(0) != 0;
                slots.push(NetsimSlot {
                    t_ms,
                    dn_ms,
                    up_ms,
                    p_dn,
                    p_up,
                    blk_dn,
                    blk_up,
                    legacy_lost: false,
                });
            } else {
                if parts.len() < 5 {
                    continue;
                }
                let Ok(t_ms) = parts[1].parse::<f64>() else {
                    continue;
                };
                let lost = parts[2].parse::<i32>().unwrap_or(0) != 0;
                let up_ms = parts[3].parse::<f64>().unwrap_or(0.0).max(0.0);
                let dn_ms = parts[4].parse::<f64>().unwrap_or(0.0).max(0.0);
                slots.push(NetsimSlot {
                    t_ms,
                    dn_ms,
                    up_ms,
                    p_dn: if lost { 1.0 } else { 0.0 },
                    p_up: 0.0,
                    blk_dn: false,
                    blk_up: false,
                    legacy_lost: lost,
                });
            }
        }

        if slots.len() < 2 {
            return Err(format!("trace {} has fewer than 2 slots", path.display()));
        }
        let first_t = slots[0].t_ms;
        let last_t = slots[slots.len() - 1].t_ms;
        let mut dt_est = (last_t - first_t) / ((slots.len() - 1) as f64);
        if dt_est <= 0.0 {
            dt_est = 50.0;
        }
        self.trace_span_ms = (last_t - first_t) + dt_est;
        self.slots = slots;

        if is_v2 {
            self.reseed(file_seed);
            if file_tau_b > 0.0 {
                self.set_ge(0, file_tau_b, file_p_b, file_p_g);
            }
        }
        Ok(())
    }

    #[inline]
    fn lookup_slot(&mut self, dir: usize, now_ms: f64) -> Option<NetsimSlot> {
        if self.slots.is_empty() {
            return None;
        }
        let c = &mut self.ch[dir & 1];
        let mut t_rel = now_ms;
        if self.trace_span_ms > 0.0 && t_rel >= self.trace_span_ms {
            t_rel %= self.trace_span_ms;
        }
        t_rel += self.slots[0].t_ms;
        if c.cursor >= self.slots.len() || self.slots[c.cursor].t_ms > t_rel {
            c.cursor = 0;
        }
        while c.cursor + 1 < self.slots.len() && self.slots[c.cursor + 1].t_ms <= t_rel {
            c.cursor += 1;
        }
        Some(self.slots[c.cursor])
    }

    #[inline]
    fn ctmc_ge_prob(ge: &mut CtmcGe, now_ms: f64, p_bar: f64) -> f64 {
        if !ge.enabled || ge.tau_b_ms <= 0.0 || ge.p_b <= ge.p_g {
            return p_bar;
        }
        if p_bar <= ge.p_g || p_bar >= ge.p_b {
            return p_bar;
        }
        let pi_b = (p_bar - ge.p_g) / (ge.p_b - ge.p_g);
        if pi_b <= 1e-6 || pi_b >= 1.0 - 1e-6 {
            return p_bar;
        }
        let tau_b = ge.tau_b_ms;
        let tau_g = tau_b * (1.0 - pi_b) / pi_b;

        if !ge.inited {
            ge.inited = true;
            ge.state = u8::from(rng_u01_open(&mut ge.rng) < pi_b);
            let mean_h = if ge.state != 0 { tau_b } else { tau_g };
            ge.next_trans_ms = now_ms - mean_h * rng_u01_open(&mut ge.rng).ln();
        }

        let mut guard = 0;
        while now_ms >= ge.next_trans_ms && guard < 10_000 {
            ge.state ^= 1;
            let mean_h = if ge.state != 0 { tau_b } else { tau_g };
            ge.next_trans_ms += -mean_h * rng_u01_open(&mut ge.rng).ln();
            guard += 1;
        }
        if guard >= 10_000 {
            ge.state = u8::from(rng_u01_open(&mut ge.rng) < pi_b);
            let mean_h = if ge.state != 0 { tau_b } else { tau_g };
            ge.next_trans_ms = now_ms - mean_h * rng_u01_open(&mut ge.rng).ln();
        }
        if ge.state != 0 { ge.p_b } else { ge.p_g }
    }

    /// Processes one packet through `dir` (`0` = downlink/forward, `1` = uplink/reverse).
    /// Returns `Some(deliv_ms)` if delivered, or `None` if dropped.
    pub fn transmit(&mut self, dir: usize, now_ms: f64, wire_bytes: f64) -> Option<f64> {
        self.transmit_flow(dir, 0, now_ms, wire_bytes)
    }

    pub(crate) fn transmit_flow(
        &mut self,
        dir: usize,
        flow: usize,
        now_ms: f64,
        wire_bytes: f64,
    ) -> Option<f64> {
        let d = dir & 1;
        let slot_opt = self.lookup_slot(d, now_ms);
        let c = &mut self.ch[d];
        c.tx_pkts += 1;
        c.tx_bytes += wire_bytes as u64;

        let mut prop_ms = 0.5 * self.base_rtt_ms;
        if let Some(s) = slot_opt {
            let (blk, p_bar, delay) = if d == 0 {
                (s.blk_dn, s.p_dn, s.dn_ms)
            } else {
                (s.blk_up, s.p_up, s.up_ms)
            };
            prop_ms += delay;
            if blk {
                c.blk_drops += 1;
                return None;
            }
            let p_inst = Self::ctmc_ge_prob(&mut c.ge, now_ms, p_bar);
            if bern_drop(&mut c.pkt_rng, p_inst) {
                c.rand_drops += 1;
                return None;
            }
        }

        let mut q_ms = 0.0;
        if c.bn_enabled {
            match c.bn_mode {
                BottleneckMode::Policer => {
                    let dt_ms = now_ms - c.tb_last_ms;
                    if dt_ms > 0.0 {
                        c.tb_tokens_bytes = (c.tb_tokens_bytes + (c.cap_mbps * 125.0) * dt_ms)
                            .min(c.tb_burst_bytes);
                        c.tb_last_ms = now_ms;
                    }
                    if c.tb_tokens_bytes < wire_bytes {
                        c.policer_drops += 1;
                        return None;
                    }
                    c.tb_tokens_bytes -= wire_bytes;
                }
                BottleneckMode::Fifo => {
                    let start = c.next_tx_ms.max(now_ms);
                    let ser_ms = (wire_bytes * 8.0) / (c.cap_mbps * 1000.0);
                    if c.max_q_ms > 0.0 && (start - now_ms) + ser_ms > c.max_q_ms {
                        c.q_drops += 1;
                        return None;
                    }
                    c.next_tx_ms = start + ser_ms;
                    q_ms = c.next_tx_ms - now_ms;
                }
                BottleneckMode::Mahimahi => {
                    let mut opp_t = c.mm_opps_ms[c.mm_idx] + (c.mm_wraps as f64) * c.mm_period_ms;
                    while opp_t < now_ms {
                        c.mm_idx += 1;
                        if c.mm_idx >= c.mm_opps_ms.len() {
                            c.mm_idx = 0;
                            c.mm_wraps += 1;
                        }
                        opp_t = c.mm_opps_ms[c.mm_idx] + (c.mm_wraps as f64) * c.mm_period_ms;
                    }
                    if c.max_q_ms > 0.0 && (opp_t - now_ms) > c.max_q_ms {
                        c.q_drops += 1;
                        return None;
                    }
                    q_ms = opp_t - now_ms;
                    c.mm_idx += 1;
                    if c.mm_idx >= c.mm_opps_ms.len() {
                        c.mm_idx = 0;
                        c.mm_wraps += 1;
                    }
                }
            }
        }

        if flow >= c.last_deliv_ms.len() {
            c.last_deliv_ms.resize(flow + 1, 0.0);
        }
        let last = &mut c.last_deliv_ms[flow];
        *last = last.max(now_ms + prop_ms + q_ms);
        Some(*last)
    }

    /// Current FIFO queue delay at `now_ms`.
    #[inline]
    pub fn queue_delay_ms(&self, dir: usize, now_ms: f64) -> f64 {
        let c = &self.ch[dir & 1];
        if c.bn_mode == BottleneckMode::Fifo && c.next_tx_ms > now_ms {
            c.next_tx_ms - now_ms
        } else {
            0.0
        }
    }

    /// Total wire bytes injected into `dir`.
    #[inline]
    pub fn tx_bytes(&self, dir: usize) -> u64 {
        self.ch[dir & 1].tx_bytes
    }

    /// Total FIFO queue drops on `dir`.
    #[inline]
    pub fn q_drops(&self, dir: usize) -> u64 {
        self.ch[dir & 1].q_drops
    }
}

fn parse_header_f64(line: &str, key: &str) -> Option<f64> {
    let pos = line.find(key)?;
    let tok: String = line[pos + key.len()..]
        .chars()
        .take_while(|ch| {
            ch.is_ascii_digit() || *ch == '.' || *ch == '-' || *ch == 'e' || *ch == 'E'
        })
        .collect();
    tok.parse::<f64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delay_decreases_preserve_order_only_within_a_flow() {
        let mut link = NetsimLink::new(20.0, 1);
        link.slots = vec![
            NetsimSlot {
                dn_ms: 100.0,
                ..NetsimSlot::default()
            },
            NetsimSlot {
                t_ms: 1.0,
                ..NetsimSlot::default()
            },
        ];
        assert_eq!(link.transmit_flow(0, 0, 0.0, 1280.0), Some(110.0));
        assert_eq!(link.transmit_flow(0, 128, 1.0, 1280.0), Some(11.0));
        assert_eq!(link.transmit(0, 2.0, 1280.0), Some(110.0));
        assert_eq!(link.transmit(1, 2.0, 1280.0), Some(12.0));
    }
}
