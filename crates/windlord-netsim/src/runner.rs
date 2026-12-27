//! Exact port of `SSCP/test/wan_baseline/wan_bench.c` and the 29-case suite runner.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use windlord::prob::CongestionAlgo;
use windlord::proto::{Endpoint, EngineConfig, StreamState};

use crate::netsim::NetsimLink;

/// Scenario category matching `run_wan_baseline.py`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScenarioKind {
    /// Single bulk flow over a trace CSV.
    Single,
    /// Synthetic zero-buffer token-bucket policer.
    Policer,
    /// Synthetic shallow drop-tail FIFO.
    Shallow,
    /// Mixed 8 long + 50×256 KiB short flows over a trace CSV.
    Mixed,
    /// Staggered N-flow convergence over a trace CSV.
    Multiflow,
}

/// One scenario specification from the 29-case real-WAN suite.
#[derive(Clone, Copy, Debug)]
pub struct ScenarioSpec {
    /// Scenario id (e.g. `R01_clean_5g`).
    pub id: &'static str,
    /// Scenario category.
    pub kind: ScenarioKind,
    /// Trace CSV file name (for trace-backed scenarios).
    pub trace: &'static str,
    /// Number of long flows.
    pub nflows: usize,
    /// Duration in simulated seconds.
    pub dur_s: f64,
    /// Bottleneck capacity in Mbps.
    pub cap_mbps: f64,
    /// Base RTT in ms (for synthetic scenarios).
    pub rtt_ms: f64,
    /// Policer burst size in KiB.
    pub burst_kb: f64,
    /// Shallow buffer limit in ms.
    pub max_q_ms: f64,
    /// Human-readable description.
    pub desc: &'static str,
}

/// Full 29-case real-WAN golden dataset matching `SSCP/test/wan_baseline/run_wan_baseline.py`.
pub const SCENARIOS: &[ScenarioSpec] = &[
    ScenarioSpec {
        id: "R01_clean_5g",
        kind: ScenarioKind::Single,
        trace: "R01_clean_5g.csv",
        nflows: 1,
        dur_s: 120.0,
        cap_mbps: 100.0,
        rtt_ms: 180.0,
        burst_kb: 0.0,
        max_q_ms: 250.0,
        desc: "Clean 5G (0.0% loss, 195ms)",
    },
    ScenarioSpec {
        id: "R19_phone_morning",
        kind: ScenarioKind::Single,
        trace: "R19_phone_morning.csv",
        nflows: 1,
        dur_s: 120.0,
        cap_mbps: 100.0,
        rtt_ms: 180.0,
        burst_kb: 0.0,
        max_q_ms: 250.0,
        desc: "Phone Hotspot Morning (0.2% loss)",
    },
    ScenarioSpec {
        id: "R14_home_wifi_ripple",
        kind: ScenarioKind::Single,
        trace: "R14_home_wifi_ripple.csv",
        nflows: 1,
        dur_s: 120.0,
        cap_mbps: 100.0,
        rtt_ms: 180.0,
        burst_kb: 0.0,
        max_q_ms: 250.0,
        desc: "Home WiFi 50ms Ripple + Blackout (3.7%)",
    },
    ScenarioSpec {
        id: "R24_subpoisson_7pct",
        kind: ScenarioKind::Single,
        trace: "R24_subpoisson_7pct.csv",
        nflows: 1,
        dur_s: 120.0,
        cap_mbps: 100.0,
        rtt_ms: 180.0,
        burst_kb: 0.0,
        max_q_ms: 250.0,
        desc: "Sub-Poisson 7.5% Dropper (0.34x iid)",
    },
    ScenarioSpec {
        id: "R32_usb_subpoisson_7pct",
        kind: ScenarioKind::Single,
        trace: "R32_usb_subpoisson_7pct.csv",
        nflows: 1,
        dur_s: 120.0,
        cap_mbps: 100.0,
        rtt_ms: 180.0,
        burst_kb: 0.0,
        max_q_ms: 250.0,
        desc: "USB 5G Extreme Sub-Poisson 8.1% (maxB=2)",
    },
    ScenarioSpec {
        id: "R26_peak_9pct",
        kind: ScenarioKind::Single,
        trace: "R26_peak_9pct.csv",
        nflows: 1,
        dur_s: 120.0,
        cap_mbps: 100.0,
        rtt_ms: 180.0,
        burst_kb: 0.0,
        max_q_ms: 250.0,
        desc: "Evening Peak 9.4% Fast Lane",
    },
    ScenarioSpec {
        id: "R08_office_wifi_peak",
        kind: ScenarioKind::Single,
        trace: "R08_office_wifi_peak.csv",
        nflows: 1,
        dur_s: 120.0,
        cap_mbps: 100.0,
        rtt_ms: 180.0,
        burst_kb: 0.0,
        max_q_ms: 250.0,
        desc: "Office WiFi Peak (9.6% bursty)",
    },
    ScenarioSpec {
        id: "R07_usb_peak",
        kind: ScenarioKind::Single,
        trace: "R07_usb_peak.csv",
        nflows: 1,
        dur_s: 120.0,
        cap_mbps: 100.0,
        rtt_ms: 180.0,
        burst_kb: 0.0,
        max_q_ms: 250.0,
        desc: "Home USB 5G Peak (22:00)",
    },
    ScenarioSpec {
        id: "R17_2000_step_onset",
        kind: ScenarioKind::Single,
        trace: "R17_2000_step_onset.csv",
        nflows: 1,
        dur_s: 130.0,
        cap_mbps: 100.0,
        rtt_ms: 180.0,
        burst_kb: 0.0,
        max_q_ms: 250.0,
        desc: "20:00 Exact Step-Onset (+89ms, 0->47%)",
    },
    ScenarioSpec {
        id: "R21_2300_step_off",
        kind: ScenarioKind::Single,
        trace: "R21_2300_step_off.csv",
        nflows: 1,
        dur_s: 170.0,
        cap_mbps: 100.0,
        rtt_ms: 180.0,
        burst_kb: 0.0,
        max_q_ms: 250.0,
        desc: "23:00 Exact Step-Off (-92ms, 47->0%)",
    },
    ScenarioSpec {
        id: "R38_home_wifi_stepoff",
        kind: ScenarioKind::Single,
        trace: "R38_home_wifi_stepoff.csv",
        nflows: 1,
        dur_s: 170.0,
        cap_mbps: 100.0,
        rtt_ms: 180.0,
        burst_kb: 0.0,
        max_q_ms: 250.0,
        desc: "Home WiFi 23:00 Step-Off (-93ms, 48->3%)",
    },
    ScenarioSpec {
        id: "R39_overnight_tier2_to_1",
        kind: ScenarioKind::Single,
        trace: "R39_overnight_tier2_to_1.csv",
        nflows: 1,
        dur_s: 170.0,
        cap_mbps: 100.0,
        rtt_ms: 180.0,
        burst_kb: 0.0,
        max_q_ms: 250.0,
        desc: "Overnight SlowBucket Step-Down (58->33%)",
    },
    ScenarioSpec {
        id: "R55_inverse_step_onset",
        kind: ScenarioKind::Single,
        trace: "R55_inverse_step_onset.csv",
        nflows: 1,
        dur_s: 170.0,
        cap_mbps: 100.0,
        rtt_ms: 180.0,
        burst_kb: 0.0,
        max_q_ms: 250.0,
        desc: "Post-23:00 Inverse Step-Onset (+119ms, 2->38%)",
    },
    ScenarioSpec {
        id: "R57_tier1_to_tier2_61pct",
        kind: ScenarioKind::Single,
        trace: "R57_tier1_to_tier2_61pct.csv",
        nflows: 1,
        dur_s: 170.0,
        cap_mbps: 100.0,
        rtt_ms: 180.0,
        burst_kb: 0.0,
        max_q_ms: 250.0,
        desc: "20:00 Tier-1->Tier-2 Step-Onset (+80ms, 37->61%)",
    },
    ScenarioSpec {
        id: "R40_predawn_lowjitter_21pct",
        kind: ScenarioKind::Single,
        trace: "R40_predawn_lowjitter_21pct.csv",
        nflows: 1,
        dur_s: 120.0,
        cap_mbps: 100.0,
        rtt_ms: 180.0,
        burst_kb: 0.0,
        max_q_ms: 250.0,
        desc: "Pre-Dawn Low-Jitter Pure Loss (26.0%)",
    },
    ScenarioSpec {
        id: "R25_usb_1s_bloat",
        kind: ScenarioKind::Single,
        trace: "R25_usb_1s_bloat.csv",
        nflows: 1,
        dur_s: 120.0,
        cap_mbps: 100.0,
        rtt_ms: 180.0,
        burst_kb: 0.0,
        max_q_ms: 250.0,
        desc: "Extreme 1.0-2.4s Cellular Bufferbloat",
    },
    ScenarioSpec {
        id: "R43_office_wifi_ul_burst",
        kind: ScenarioKind::Single,
        trace: "R43_office_wifi_ul_burst.csv",
        nflows: 1,
        dur_s: 120.0,
        cap_mbps: 100.0,
        rtt_ms: 180.0,
        burst_kb: 0.0,
        max_q_ms: 250.0,
        desc: "Office 5G WiFi UL Burst Stalls (5.1%, 1.75s)",
    },
    ScenarioSpec {
        id: "R44_office_wifi_iid14pct",
        kind: ScenarioKind::Single,
        trace: "R44_office_wifi_iid14pct.csv",
        nflows: 1,
        dur_s: 120.0,
        cap_mbps: 100.0,
        rtt_ms: 180.0,
        burst_kb: 0.0,
        max_q_ms: 250.0,
        desc: "Office 5G WiFi Pure i.i.d. 13.5% DL",
    },
    ScenarioSpec {
        id: "R46_office_wifi_peak10pct",
        kind: ScenarioKind::Single,
        trace: "R46_office_wifi_peak10pct.csv",
        nflows: 1,
        dur_s: 120.0,
        cap_mbps: 100.0,
        rtt_ms: 180.0,
        burst_kb: 0.0,
        max_q_ms: 250.0,
        desc: "Office 5G WiFi Peak Low-Jitter (10.1%)",
    },
    ScenarioSpec {
        id: "R61_bipkt_overnight_blk9s",
        kind: ScenarioKind::Single,
        trace: "R61_bipkt_overnight_blk9s.csv",
        nflows: 1,
        dur_s: 140.0,
        cap_mbps: 100.0,
        rtt_ms: 180.0,
        burst_kb: 0.0,
        max_q_ms: 250.0,
        desc: "Bi-Packet 1ms-i.i.d. 20% + 9.5s Blackout",
    },
    ScenarioSpec {
        id: "R63_bipkt_peak_ge24ms",
        kind: ScenarioKind::Single,
        trace: "R63_bipkt_peak_ge24ms.csv",
        nflows: 1,
        dur_s: 120.0,
        cap_mbps: 100.0,
        rtt_ms: 180.0,
        burst_kb: 0.0,
        max_q_ms: 250.0,
        desc: "Bi-Packet Peak CTMC-GE (8.6%, tau=24ms)",
    },
    ScenarioSpec {
        id: "R64_bipkt_tier1_to_2_exc",
        kind: ScenarioKind::Single,
        trace: "R64_bipkt_tier1_to_2_excursion.csv",
        nflows: 1,
        dur_s: 300.0,
        cap_mbps: 100.0,
        rtt_ms: 180.0,
        burst_kb: 0.0,
        max_q_ms: 250.0,
        desc: "Bi-Packet 1ms-i.i.d. 36% +/-84ms Excursion",
    },
    ScenarioSpec {
        id: "R67_bipkt_midnight_ge14ms",
        kind: ScenarioKind::Single,
        trace: "R67_bipkt_midnight_ge14ms.csv",
        nflows: 1,
        dur_s: 140.0,
        cap_mbps: 100.0,
        rtt_ms: 180.0,
        burst_kb: 0.0,
        max_q_ms: 250.0,
        desc: "Bi-Packet Midnight CTMC-GE (8.4%, tau=14ms) + 3.4s Blackout",
    },
    ScenarioSpec {
        id: "R69_bipkt_clean_ul_blk3s",
        kind: ScenarioKind::Single,
        trace: "R69_bipkt_clean_ul_blk3s.csv",
        nflows: 1,
        dur_s: 140.0,
        cap_mbps: 100.0,
        rtt_ms: 180.0,
        burst_kb: 0.0,
        max_q_ms: 250.0,
        desc: "Bi-Packet Clean 0% DL + Periodic 3.2s UL Freeze",
    },
    ScenarioSpec {
        id: "P1_policer_1F_30M",
        kind: ScenarioKind::Policer,
        trace: "",
        nflows: 1,
        dur_s: 90.0,
        cap_mbps: 30.0,
        rtt_ms: 180.0,
        burst_kb: 32.0,
        max_q_ms: 0.0,
        desc: "Zero-Buffer Policer 1F 30M",
    },
    ScenarioSpec {
        id: "P2_policer_2F_30M",
        kind: ScenarioKind::Policer,
        trace: "",
        nflows: 2,
        dur_s: 90.0,
        cap_mbps: 30.0,
        rtt_ms: 180.0,
        burst_kb: 32.0,
        max_q_ms: 0.0,
        desc: "Zero-Buffer Policer 2F 30M",
    },
    ScenarioSpec {
        id: "S1_shallow_8ms_2F",
        kind: ScenarioKind::Shallow,
        trace: "",
        nflows: 2,
        dur_s: 90.0,
        cap_mbps: 50.0,
        rtt_ms: 180.0,
        burst_kb: 0.0,
        max_q_ms: 8.0,
        desc: "Shallow 8ms Drop-Tail 2F 50M",
    },
    ScenarioSpec {
        id: "M1_mixed_fct_R14",
        kind: ScenarioKind::Mixed,
        trace: "R14_home_wifi_ripple.csv",
        nflows: 8,
        dur_s: 120.0,
        cap_mbps: 100.0,
        rtt_ms: 180.0,
        burst_kb: 0.0,
        max_q_ms: 250.0,
        desc: "Mixed 8 Long + 50x256KiB Short (R14)",
    },
    ScenarioSpec {
        id: "M2_16f_conv_R14",
        kind: ScenarioKind::Multiflow,
        trace: "R14_home_wifi_ripple.csv",
        nflows: 16,
        dur_s: 110.0,
        cap_mbps: 150.0,
        rtt_ms: 180.0,
        burst_kb: 0.0,
        max_q_ms: 250.0,
        desc: "16-Flow Staggered Convergence (R14)",
    },
];

/// Result metrics for one `(scenario, cc)` run.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BenchResult {
    /// Steady-state goodput in Mbps (or aggregate long-flow Mbps for `mixed`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub goodput_mbps: Option<f64>,
    /// Median queue delay in ms.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub q50_ms: Option<f64>,
    /// 95th percentile queue delay in ms.
    pub q95_ms: f64,
    /// Wire amplification ratio (`tx_bytes / goodput_bytes`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wire_amp: Option<f64>,
    /// Jain fairness index across flows.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jain: Option<f64>,
    /// Minimum per-flow throughput in Mbps.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_flow_mbps: Option<f64>,
    /// Total FIFO queue drops.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qdrops: Option<u64>,
    /// Aggregate long-flow goodput (`mixed`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub long_mbps: Option<f64>,
    /// Long-flow Jain fairness (`mixed`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub long_jain: Option<f64>,
    /// Completed short flows (`mixed`, e.g. `"50/50"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub short_comp: Option<String>,
    /// Short-flow p50 FCT in ms (`mixed`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fct_p50_ms: Option<f64>,
    /// Short-flow p95 FCT in ms (`mixed`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fct_p95_ms: Option<f64>,
}

const WHEEL_SIZE: usize = 65_536;
const WHEEL_MASK: usize = WHEEL_SIZE - 1;

struct Wheel {
    buckets: Vec<Vec<Vec<u8>>>,
    last_deliv: [[u64; 128]; 2],
}

impl Wheel {
    fn new() -> Self {
        Self {
            buckets: (0..WHEEL_SIZE).map(|_| Vec::new()).collect(),
            last_deliv: [[0; 128]; 2],
        }
    }

    #[inline]
    fn route_pkt(pkt: &[u8], n_long: usize) -> Option<(usize, usize)> {
        if pkt.len() < 16 {
            return None;
        }
        let dst = u32::from_be_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]);
        // Sender FDs are even (100+2i, 300+2j); receiver FDs are odd (101+2i, 301+2j).
        // Odd dst => Sender -> Receiver (forward/downlink, dir = 0).
        // Even dst => Receiver -> Sender (reverse/uplink, dir = 1).
        let dir = usize::from((dst & 1) == 0);
        let fid = if dst >= 300 {
            n_long + ((dst - 300) / 2) as usize
        } else {
            ((dst.saturating_sub(100)) / 2) as usize
        };
        Some((dir, fid))
    }

    #[inline]
    fn send(
        &mut self,
        link: &mut NetsimLink,
        dir: usize,
        fid: usize,
        now_tick: u64,
        tick_scale: u64,
        pkt: &[u8],
    ) {
        let now_ms = (now_tick as f64) / (tick_scale as f64);
        let wire_len = (pkt.len() as f64) + 42.0;
        let Some(deliv_ms) = link.transmit(dir, now_ms, wire_len) else {
            return;
        };
        let mut deliv = (deliv_ms * (tick_scale as f64) + 0.5) as u64;
        if deliv <= now_tick {
            deliv = now_tick + 1;
        }
        let f = fid & 127;
        if deliv < self.last_deliv[dir][f] {
            deliv = self.last_deliv[dir][f];
        }
        self.last_deliv[dir][f] = deliv;
        let slot = (deliv as usize) & WHEEL_MASK;
        self.buckets[slot].push(pkt.to_vec());
    }
}

/// Runs a single scenario for one congestion control algorithm.
pub fn run_scenario(
    sc: &ScenarioSpec,
    traces_dir: &Path,
    cc: CongestionAlgo,
) -> Result<BenchResult, String> {
    let mut link = NetsimLink::new(sc.rtt_ms, 0x9E37_79B9_7F4A_7C15);
    match sc.kind {
        ScenarioKind::Single | ScenarioKind::Mixed | ScenarioKind::Multiflow => {
            link.load_trace(&traces_dir.join(sc.trace))?;
            link.set_fifo(0, sc.cap_mbps, sc.max_q_ms);
        }
        ScenarioKind::Policer => {
            link.set_policer(0, sc.cap_mbps, sc.burst_kb);
        }
        ScenarioKind::Shallow => {
            link.set_fifo(0, sc.cap_mbps, sc.max_q_ms);
        }
    }

    if sc.kind == ScenarioKind::Mixed {
        Ok(run_mixed(&mut link, sc.dur_s, cc))
    } else {
        Ok(run_nflows(
            &mut link,
            sc.nflows,
            sc.dur_s,
            cc,
            sc.kind == ScenarioKind::Multiflow,
        ))
    }
}

fn run_nflows(
    link: &mut NetsimLink,
    nflows: usize,
    dur_s: f64,
    cc: CongestionAlgo,
    staggered: bool,
) -> BenchResult {
    let cfg = EngineConfig::WAN_BENCH_DEFAULT;
    let tpm = u64::from(cfg.tick_scale);
    let tps = 1000 * tpm;
    let nf = nflows.min(32);

    let mut ep = Endpoint::new(cfg, 128, 0);
    let mut wheel = Wheel::new();

    let mut started = vec![false; nf];
    let mut rx_all = vec![0u64; nf];
    let mut rx_ss = vec![0u64; nf];
    let starts: Vec<u64> = (0..nf)
        .map(|i| {
            if staggered {
                let div = if nf >= 4 { nf / 4 } else { 1 };
                ((i / div) as u64) * 15_000 * tpm
            } else {
                0
            }
        })
        .collect();

    let sbuf = vec![0x5Au8; 4096];
    let mut rbuf = vec![0u8; 16_384];
    let dur_ticks = (dur_s * (tps as f64)) as u64;
    let mut m_after = if staggered {
        55_000 * tpm
    } else if dur_ticks > 15_000 * tpm {
        5_000 * tpm
    } else {
        0
    };
    if m_after >= dur_ticks {
        m_after = dur_ticks / 2;
    }

    let mut qs = Vec::with_capacity((dur_s * 100.0 + 32.0) as usize);

    for t in 0..dur_ticks {
        for i in 0..nf {
            if !started[i] && t >= starts[i] {
                let sfd = (100 + i * 2) as u32;
                let rfd = (101 + i * 2) as u32;
                let _ = ep.alloc_stream(sfd, rfd, cc, t);
                let _ = ep.alloc_stream(rfd, sfd, CongestionAlgo::Aimd, t);
                let _ = ep.connect(sfd, 0, &[], t, &mut |p: &[u8]| {
                    wheel.send(link, 0, i, t, tpm, p);
                    true
                });
                started[i] = true;
            }
        }
        // Pump wheel bucket at slot t.
        let slot = (t as usize) & WHEEL_MASK;
        let ready = std::mem::take(&mut wheel.buckets[slot]);
        for pkt in ready {
            let _ = ep.on_datagram(&pkt, t, &mut |p: &[u8]| {
                if let Some((dir, fid)) = Wheel::route_pkt(p, 0) {
                    wheel.send(link, dir, fid, t, tpm, p);
                }
                true
            });
        }
        ep.poll_timers(t, &mut |p: &[u8]| {
            if let Some((dir, fid)) = Wheel::route_pkt(p, 0) {
                wheel.send(link, dir, fid, t, tpm, p);
            }
            true
        });

        for i in 0..nf {
            if !started[i] {
                continue;
            }
            let sfd = (100 + i * 2) as u32;
            let rfd = (101 + i * 2) as u32;
            if ep.state(sfd) == StreamState::Established {
                for _ in 0..16 {
                    let backlog = ep
                        .stream(sfd)
                        .map_or(u32::MAX, |s| s.snd_seq_q.wrapping_sub(s.snd_nxt));
                    if backlog >= 6 * 1024 * 1024 {
                        break;
                    }
                    if ep
                        .send(sfd, &sbuf, t, &mut |p: &[u8]| {
                            wheel.send(link, 0, i, t, tpm, p);
                            true
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            }
            if ep.state(rfd) == StreamState::Established {
                for _ in 0..16 {
                    match ep.recv(rfd, &mut rbuf, t, &mut |p: &[u8]| {
                        wheel.send(link, 1, i, t, tpm, p);
                        true
                    }) {
                        Ok(n) if n > 0 => {
                            rx_all[i] += n as u64;
                            if t >= m_after {
                                rx_ss[i] += n as u64;
                            }
                        }
                        _ => break,
                    }
                }
            }
        }

        if (t % (10 * tpm)) == 0 && t >= m_after {
            let now_ms = (t as f64) / (tpm as f64);
            qs.push(link.queue_delay_ms(0, now_ms));
        }
    }

    qs.sort_by(f64::total_cmp);
    let q50 = if qs.is_empty() { 0.0 } else { qs[qs.len() / 2] };
    let q95 = if qs.is_empty() {
        0.0
    } else {
        qs[(qs.len() as f64 * 0.95) as usize]
    };

    let ss_s = ((dur_ticks - m_after) as f64) / (tps as f64);
    let mut tot_all = 0u64;
    let mut tot_ss = 0u64;
    let mut sum_r = 0.0f64;
    let mut sum_r2 = 0.0f64;
    let mut min_r = 1e9f64;
    for i in 0..nf {
        tot_all += rx_all[i];
        tot_ss += rx_ss[i];
        let r = (rx_ss[i] as f64) * 8.0 / (ss_s * 1e6);
        sum_r += r;
        sum_r2 += r * r;
        min_r = min_r.min(r);
    }
    let mbps = (tot_ss as f64) * 8.0 / (ss_s * 1e6);
    let wire = if tot_all > 0 {
        (link.tx_bytes(0) as f64) / (tot_all as f64)
    } else {
        0.0
    };
    let jain = if nf > 1 && sum_r2 > 1e-12 {
        (sum_r * sum_r) / ((nf as f64) * sum_r2)
    } else {
        1.0
    };

    BenchResult {
        goodput_mbps: Some((mbps * 100.0).round() / 100.0),
        q50_ms: Some((q50 * 100.0).round() / 100.0),
        q95_ms: (q95 * 100.0).round() / 100.0,
        wire_amp: Some((wire * 1000.0).round() / 1000.0),
        jain: Some((jain * 10_000.0).round() / 10_000.0),
        min_flow_mbps: Some(((if nf > 1 { min_r } else { mbps }) * 100.0).round() / 100.0),
        qdrops: Some(link.q_drops(0)),
        ..BenchResult::default()
    }
}

fn run_mixed(link: &mut NetsimLink, dur_s: f64, cc: CongestionAlgo) -> BenchResult {
    const NL: usize = 8;
    const NS: usize = 50;
    const SHORT_BYTES: usize = 256 * 1024;
    let cfg = EngineConfig::WAN_BENCH_DEFAULT;
    let tpm = u64::from(cfg.tick_scale);
    let tps = 1000 * tpm;

    let mut ep = Endpoint::new(cfg, 160, 0);
    let mut wheel = Wheel::new();

    for i in 0..NL {
        let sfd = (100 + i * 2) as u32;
        let rfd = (101 + i * 2) as u32;
        let _ = ep.alloc_stream(sfd, rfd, cc, 0);
        let _ = ep.alloc_stream(rfd, sfd, CongestionAlgo::Aimd, 0);
        let _ = ep.connect(sfd, 0, &[], 0, &mut |p: &[u8]| {
            wheel.send(link, 0, i, 0, tpm, p);
            true
        });
    }

    let mut l_rx_ss = [0u64; NL];
    let s_start: Vec<u64> = (0..NS)
        .map(|j| (10_000 + (j as u64) * 2_000) * tpm)
        .collect();
    let mut s_sent = [0usize; NS];
    let mut s_recv = [0usize; NS];
    let mut s_done_ms = [0.0f64; NS];
    let mut s_active = [false; NS];
    let mut s_done = [false; NS];

    let sbuf = vec![0x5Au8; 4096];
    let mut rbuf = vec![0u8; 16_384];
    let dur_ticks = (dur_s * (tps as f64)) as u64;
    let m_after = 10_000 * tpm;
    let mut qs = Vec::with_capacity((dur_s * 100.0 + 32.0) as usize);

    for t in 0..dur_ticks {
        for j in 0..NS {
            if !s_active[j] && !s_done[j] && t >= s_start[j] {
                let sfd = (300 + j * 2) as u32;
                let rfd = (301 + j * 2) as u32;
                let _ = ep.alloc_stream(sfd, rfd, cc, t);
                let _ = ep.alloc_stream(rfd, sfd, CongestionAlgo::Aimd, t);
                let _ = ep.connect(sfd, 0, &[], t, &mut |p: &[u8]| {
                    wheel.send(link, 0, NL + j, t, tpm, p);
                    true
                });
                s_active[j] = true;
            }
        }

        let slot = (t as usize) & WHEEL_MASK;
        let ready = std::mem::take(&mut wheel.buckets[slot]);
        for pkt in ready {
            let _ = ep.on_datagram(&pkt, t, &mut |p: &[u8]| {
                if let Some((dir, fid)) = Wheel::route_pkt(p, NL) {
                    wheel.send(link, dir, fid, t, tpm, p);
                }
                true
            });
        }
        ep.poll_timers(t, &mut |p: &[u8]| {
            if let Some((dir, fid)) = Wheel::route_pkt(p, NL) {
                wheel.send(link, dir, fid, t, tpm, p);
            }
            true
        });

        for (i, rx_slot) in l_rx_ss.iter_mut().enumerate() {
            let sfd = (100 + i * 2) as u32;
            let rfd = (101 + i * 2) as u32;
            if ep.state(sfd) == StreamState::Established {
                for _ in 0..16 {
                    let backlog = ep
                        .stream(sfd)
                        .map_or(u32::MAX, |s| s.snd_seq_q.wrapping_sub(s.snd_nxt));
                    if backlog >= 6 * 1024 * 1024 {
                        break;
                    }
                    if ep
                        .send(sfd, &sbuf, t, &mut |p: &[u8]| {
                            wheel.send(link, 0, i, t, tpm, p);
                            true
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            }
            if ep.state(rfd) == StreamState::Established {
                for _ in 0..16 {
                    match ep.recv(rfd, &mut rbuf, t, &mut |p: &[u8]| {
                        wheel.send(link, 1, i, t, tpm, p);
                        true
                    }) {
                        Ok(n) if n > 0 => {
                            if t >= m_after {
                                *rx_slot += n as u64;
                            }
                        }
                        _ => break,
                    }
                }
            }
        }

        for j in 0..NS {
            if !s_active[j] || s_done[j] {
                continue;
            }
            let sfd = (300 + j * 2) as u32;
            let rfd = (301 + j * 2) as u32;
            if ep.state(sfd) == StreamState::Established && s_sent[j] < SHORT_BYTES {
                for _ in 0..16 {
                    if s_sent[j] >= SHORT_BYTES {
                        break;
                    }
                    let ch = (SHORT_BYTES - s_sent[j]).min(sbuf.len());
                    if ep
                        .send(sfd, &sbuf[..ch], t, &mut |p: &[u8]| {
                            wheel.send(link, 0, NL + j, t, tpm, p);
                            true
                        })
                        .is_err()
                    {
                        break;
                    }
                    s_sent[j] += ch;
                }
            }
            if ep.state(rfd) == StreamState::Established {
                for _ in 0..16 {
                    match ep.recv(rfd, &mut rbuf, t, &mut |p: &[u8]| {
                        wheel.send(link, 1, NL + j, t, tpm, p);
                        true
                    }) {
                        Ok(n) if n > 0 => s_recv[j] += n,
                        _ => break,
                    }
                }
                if s_recv[j] >= SHORT_BYTES {
                    s_done[j] = true;
                    s_active[j] = false;
                    s_done_ms[j] = ((t - s_start[j]) as f64) / (tpm as f64);
                    ep.free_stream(sfd);
                    ep.free_stream(rfd);
                }
            }
        }

        if (t % (10 * tpm)) == 0 && t >= m_after {
            let now_ms = (t as f64) / (tpm as f64);
            qs.push(link.queue_delay_ms(0, now_ms));
        }
    }

    qs.sort_by(f64::total_cmp);
    let q95 = if qs.is_empty() {
        0.0
    } else {
        qs[(qs.len() as f64 * 0.95) as usize]
    };

    let ss_s = ((dur_ticks - m_after) as f64) / (tps as f64);
    let mut s1 = 0.0f64;
    let mut s2 = 0.0f64;
    for &b in &l_rx_ss {
        let r = (b as f64) * 8.0 / (ss_s * 1e6);
        s1 += r;
        s2 += r * r;
    }
    let jain = if s2 > 1e-12 {
        (s1 * s1) / ((NL as f64) * s2)
    } else {
        0.0
    };

    let mut fcts: Vec<f64> = (0..NS)
        .filter(|&j| s_done[j])
        .map(|j| s_done_ms[j])
        .collect();
    fcts.sort_by(f64::total_cmp);
    let p50 = if fcts.is_empty() {
        99_999.0
    } else {
        fcts[fcts.len() / 2]
    };
    let p95 = if fcts.is_empty() {
        99_999.0
    } else {
        fcts[(fcts.len() as f64 * 0.95) as usize]
    };

    BenchResult {
        long_mbps: Some((s1 * 100.0).round() / 100.0),
        long_jain: Some((jain * 10_000.0).round() / 10_000.0),
        short_comp: Some(format!("{}/{NS}", fcts.len())),
        fct_p50_ms: Some(p50.round()),
        fct_p95_ms: Some(p95.round()),
        q95_ms: (q95 * 100.0).round() / 100.0,
        ..BenchResult::default()
    }
}

/// JSON suite payload format compatible with C `run_wan_baseline.py`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SuitePayload {
    /// Engine label.
    pub engine: String,
    /// Congestion control algorithms executed.
    pub ccs: Vec<String>,
    /// Elapsed wall-clock seconds.
    pub elapsed_s: f64,
    /// Map `scenario_id -> cc_name -> BenchResult`.
    pub results: BTreeMap<String, BTreeMap<String, BenchResult>>,
}

/// Runs the full 29-case real-WAN benchmark suite in parallel using `std::thread::scope`.
pub fn run_suite(
    traces_dir: &Path,
    out_dir: &Path,
    ccs: &[CongestionAlgo],
    jobs: usize,
) -> Result<SuitePayload, String> {
    type WorkerOut = Result<Vec<(&'static str, &'static str, BenchResult)>, String>;
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create {}: {e}", out_dir.display()))?;

    let mut tasks = Vec::with_capacity(SCENARIOS.len() * ccs.len());
    for sc in SCENARIOS {
        for &cc in ccs {
            tasks.push((sc, cc));
        }
    }

    let t0 = Instant::now();
    let workers = jobs.max(1).min(tasks.len());
    let chunk_results: Vec<WorkerOut> = std::thread::scope(|scope| {
        let chunk_size = tasks.len().div_ceil(workers);
        let handles: Vec<_> = tasks
            .chunks(chunk_size)
            .map(|chunk| {
                scope.spawn(move || {
                    let mut out = Vec::with_capacity(chunk.len());
                    for &(sc, cc) in chunk {
                        let res = run_scenario(sc, traces_dir, cc)?;
                        let name = match cc {
                            CongestionAlgo::Prob => "prob",
                            CongestionAlgo::Cubic => "cubic",
                            CongestionAlgo::Aimd => "aimd",
                        };
                        out.push((sc.id, name, res));
                    }
                    Ok(out)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().map_err(|_| "worker thread panicked".to_string())?)
            .collect()
    });

    let mut results: BTreeMap<String, BTreeMap<String, BenchResult>> = BTreeMap::new();
    for res in chunk_results {
        for (sid, cc_name, metrics) in res? {
            results
                .entry(sid.to_string())
                .or_default()
                .insert(cc_name.to_string(), metrics);
        }
    }

    let cc_names: Vec<String> = ccs
        .iter()
        .map(|cc| {
            match cc {
                CongestionAlgo::Prob => "prob",
                CongestionAlgo::Cubic => "cubic",
                CongestionAlgo::Aimd => "aimd",
            }
            .to_string()
        })
        .collect();
    let payload = SuitePayload {
        engine: "windlord-rust".to_string(),
        ccs: cc_names,
        elapsed_s: t0.elapsed().as_secs_f64(),
        results,
    };

    let json =
        serde_json::to_string_pretty(&payload).map_err(|e| format!("json serialize error: {e}"))?;
    fs::write(out_dir.join("results.json"), json)
        .map_err(|e| format!("write results.json failed: {e}"))?;
    Ok(payload)
}
