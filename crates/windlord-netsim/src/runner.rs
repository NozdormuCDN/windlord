#![doc = "Deterministic WAN benchmark scenarios and event driver."]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use windlord::prob::CongestionAlgo;
use windlord::proto::{Endpoint, EngineConfig, ProtoError, SscpHeader, StreamState};

use crate::Capture;
use crate::events::Events;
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

#[doc = "WAN scenario specification."]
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

const fn single(
    id: &'static str,
    trace: &'static str,
    dur_s: f64,
    desc: &'static str,
) -> ScenarioSpec {
    ScenarioSpec {
        id,
        kind: ScenarioKind::Single,
        trace,
        nflows: 1,
        dur_s,
        cap_mbps: 100.0,
        rtt_ms: 180.0,
        burst_kb: 0.0,
        max_q_ms: 250.0,
        desc,
    }
}

#[doc = "Scenario catalog matching SSCP's run_wan_baseline.py."]
pub const SCENARIOS: &[ScenarioSpec] = &[
    single(
        "R01_clean_5g",
        "R01_clean_5g.csv",
        120.0,
        "Clean 5G (0.0% loss, 195ms)",
    ),
    single(
        "R19_phone_morning",
        "R19_phone_morning.csv",
        120.0,
        "Phone Hotspot Morning (0.2% loss)",
    ),
    single(
        "R14_home_wifi_ripple",
        "R14_home_wifi_ripple.csv",
        120.0,
        "Home WiFi 50ms Ripple + Blackout (3.7%)",
    ),
    single(
        "R24_subpoisson_7pct",
        "R24_subpoisson_7pct.csv",
        120.0,
        "Sub-Poisson 7.5% Dropper (0.34x iid)",
    ),
    single(
        "R32_usb_subpoisson_7pct",
        "R32_usb_subpoisson_7pct.csv",
        120.0,
        "USB 5G Extreme Sub-Poisson 8.1% (maxB=2)",
    ),
    single(
        "R26_peak_9pct",
        "R26_peak_9pct.csv",
        120.0,
        "Evening Peak 9.4% Fast Lane",
    ),
    single(
        "R08_office_wifi_peak",
        "R08_office_wifi_peak.csv",
        120.0,
        "Office WiFi Peak (9.6% bursty)",
    ),
    single(
        "R07_usb_peak",
        "R07_usb_peak.csv",
        120.0,
        "Home USB 5G Peak (22:00)",
    ),
    single(
        "R17_2000_step_onset",
        "R17_2000_step_onset.csv",
        130.0,
        "20:00 Exact Step-Onset (+89ms, 0->47%)",
    ),
    single(
        "R21_2300_step_off",
        "R21_2300_step_off.csv",
        170.0,
        "23:00 Exact Step-Off (-92ms, 47->0%)",
    ),
    single(
        "R38_home_wifi_stepoff",
        "R38_home_wifi_stepoff.csv",
        170.0,
        "Home WiFi 23:00 Step-Off (-93ms, 48->3%)",
    ),
    single(
        "R39_overnight_tier2_to_1",
        "R39_overnight_tier2_to_1.csv",
        170.0,
        "Overnight SlowBucket Step-Down (58->33%)",
    ),
    single(
        "R55_inverse_step_onset",
        "R55_inverse_step_onset.csv",
        170.0,
        "Post-23:00 Inverse Step-Onset (+119ms, 2->38%)",
    ),
    single(
        "R57_tier1_to_tier2_61pct",
        "R57_tier1_to_tier2_61pct.csv",
        170.0,
        "20:00 Tier-1->Tier-2 Step-Onset (+80ms, 37->61%)",
    ),
    single(
        "R40_predawn_lowjitter_21pct",
        "R40_predawn_lowjitter_21pct.csv",
        120.0,
        "Pre-Dawn Low-Jitter Pure Loss (26.0%)",
    ),
    single(
        "R25_usb_1s_bloat",
        "R25_usb_1s_bloat.csv",
        120.0,
        "Extreme 1.0-2.4s Cellular Bufferbloat",
    ),
    single(
        "R43_office_wifi_ul_burst",
        "R43_office_wifi_ul_burst.csv",
        120.0,
        "Office 5G WiFi UL Burst Stalls (5.1%, 1.75s)",
    ),
    single(
        "R44_office_wifi_iid14pct",
        "R44_office_wifi_iid14pct.csv",
        120.0,
        "Office 5G WiFi Pure i.i.d. 13.5% DL",
    ),
    single(
        "R46_office_wifi_peak10pct",
        "R46_office_wifi_peak10pct.csv",
        120.0,
        "Office 5G WiFi Peak Low-Jitter (10.1%)",
    ),
    single(
        "R61_bipkt_overnight_blk9s",
        "R61_bipkt_overnight_blk9s.csv",
        140.0,
        "Bi-Packet 1ms-i.i.d. 20% + 9.5s Blackout",
    ),
    single(
        "R63_bipkt_peak_ge24ms",
        "R63_bipkt_peak_ge24ms.csv",
        120.0,
        "Bi-Packet Peak CTMC-GE (8.6%, tau=24ms)",
    ),
    single(
        "R64_bipkt_tier1_to_2_exc",
        "R64_bipkt_tier1_to_2_excursion.csv",
        300.0,
        "Bi-Packet 1ms-i.i.d. 36% +/-84ms Excursion",
    ),
    single(
        "R67_bipkt_midnight_ge14ms",
        "R67_bipkt_midnight_ge14ms.csv",
        140.0,
        "Bi-Packet Midnight CTMC-GE (8.4%, tau=14ms) + 3.4s Blackout",
    ),
    single(
        "R69_bipkt_clean_ul_blk3s",
        "R69_bipkt_clean_ul_blk3s.csv",
        140.0,
        "Bi-Packet Clean 0% DL + Periodic 3.2s UL Freeze",
    ),
    single(
        "R70_bipkt_clean_dlbloat",
        "R70_bipkt_clean_dlbloat1460ms.csv",
        140.0,
        "Clean downlink with bufferbloat waves",
    ),
    single(
        "R71_bipkt_midday_step_ge20",
        "R71_bipkt_midday_step_ge20ms.csv",
        180.0,
        "Midday delay step with burst loss and uplink blackout",
    ),
    single(
        "R72_bipkt_direct_wifi_7pct",
        "R72_bipkt_direct_wifi_7pct.csv",
        140.0,
        "Direct Wi-Fi with 7.7% downlink loss",
    ),
    single(
        "R73_bipkt_peak_step_onset",
        "R73_bipkt_peak_step_onset.csv",
        170.0,
        "Peak-hour delay and loss onset",
    ),
    single(
        "R74_bipkt_peak_step_off",
        "R74_bipkt_peak_step_off.csv",
        170.0,
        "Peak-hour delay and loss recovery",
    ),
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
    #[doc = "Steady-state long-flow goodput in sender order, in Mbps."]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flow_mbps: Vec<f64>,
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

const FIRST_FD: u32 = 100;
const SHORT_BYTES: u64 = 256 * 1024;

#[derive(Default)]
struct Flow {
    start: u64,
    sent: u64,
    received: u64,
    steady: u64,
    completed_ms: Option<f64>,
}

#[doc = "Runs a benchmark with a single congestion algorithm."]
pub fn run_scenario(
    sc: &ScenarioSpec,
    traces_dir: &Path,
    cc: CongestionAlgo,
) -> Result<BenchResult, String> {
    run_flows(sc, traces_dir, &[cc], None, Capture::Live)
}

#[doc = "Cycles algorithms in sender order and optionally spaces long-flow launches in microseconds."]
pub fn run_flows(
    sc: &ScenarioSpec,
    traces_dir: &Path,
    ccs: &[CongestionAlgo],
    stagger_us: Option<u64>,
    mut capture: Capture<'_>,
) -> Result<BenchResult, String> {
    let mixed = sc.kind == ScenarioKind::Mixed;
    let short_count = if mixed { 50 } else { 0 };
    if !(1..=256 - short_count).contains(&sc.nflows) || ccs.is_empty() || ccs.len() > sc.nflows {
        return Err(
            "expected 1..=256 total flows and one or more algorithms for the long flows".into(),
        );
    }
    let cfg = EngineConfig::WAN_BENCH_DEFAULT;
    let tpm = u64::from(cfg.tick_scale);
    let second = 1000 * tpm;
    let end = (sc.dur_s * second as f64).round() as u64;
    if !sc.dur_s.is_finite() || end == 0 || end == u64::MAX {
        return Err("invalid scenario duration".into());
    }
    let mut starts = Vec::new();
    for i in 0..sc.nflows {
        let time = match stagger_us {
            Some(dt) => dt.saturating_mul(i as u64),
            None if sc.kind == ScenarioKind::Multiflow => (i * 4 / sc.nflows) as u64 * 15 * second,
            None => 0,
        };
        if time >= end {
            return Err("long-flow start exceeds scenario duration".into());
        }
        starts.push((time, i));
    }
    let last_start = starts[sc.nflows - 1].0;
    for i in 0..short_count {
        starts.push(((10 + 2 * i as u64) * second, sc.nflows + i));
    }
    starts.sort_unstable();
    let warmup = match sc.kind {
        ScenarioKind::Multiflow if stagger_us.is_none() => 55 * second,
        ScenarioKind::Mixed => 10 * second,
        _ if end > 15 * second => 5 * second,
        _ => 0,
    };
    let steady = last_start.max(if warmup < end { warmup } else { end / 2 });
    let mut link = NetsimLink::new(sc.rtt_ms, 0x9E37_79B9_7F4A_7C15);
    if !matches!(capture, Capture::Live) {
        let identity = format!("windlord-wan-v1 {sc:?} {ccs:?} {stagger_us:?} {tpm}");
        capture.value(0, identity.as_bytes(), || 0)?;
    }
    if sc.kind == ScenarioKind::Policer {
        link.set_policer(0, sc.cap_mbps, sc.burst_kb);
    } else {
        if sc.kind != ScenarioKind::Shallow && !matches!(capture, Capture::Replay(_)) {
            link.load_trace(&traces_dir.join(sc.trace))?;
        }
        link.set_fifo(0, sc.cap_mbps, sc.max_q_ms);
    }

    let mut ep = Endpoint::new(cfg, starts.len() * 2, 0);
    let mut flows: Vec<Flow> = (0..starts.len()).map(|_| Flow::default()).collect();
    let mut events = Events::default();
    let mut ready = Vec::new();
    let mut launches = starts.into_iter().peekable();
    let mut sample = steady;
    let mut queues = Vec::new();
    let mut now = 0;
    let mut buffer = [0u8; 16_384];
    while now < end {
        let now_ms = now as f64 / tpm as f64;
        events.drain(now, &mut ready);
        let mut failure = None;
        let mut transmit = |packet: &[u8]| {
            let Some(header) = SscpHeader::decode_unchecked(packet) else {
                return false;
            };
            let dir = usize::from(header.fd & 1 == 0);
            let flow = ((header.fd - FIRST_FD) / 2) as usize;
            match capture.value(now, packet, || {
                link.transmit_flow(dir, flow, now_ms, (packet.len() + 42) as f64)
                    .map_or(0, |ms| ((ms * tpm as f64).round() as u64).max(now + 1))
            }) {
                Ok(0) => {}
                Ok(delivery) => events.schedule(delivery, packet),
                Err(e) => {
                    failure = Some(e);
                    return false;
                }
            }
            true
        };
        while let Some((_, i)) = launches.next_if(|(t, _)| *t == now) {
            flows[i].start = now;
            let fd = FIRST_FD + 2 * i as u32;
            ep.alloc_stream(fd, fd + 1, ccs[i % ccs.len()], now)
                .and_then(|()| ep.alloc_stream(fd + 1, fd, CongestionAlgo::Aimd, now))
                .and_then(|()| ep.connect(fd, 0, &[], now, &mut transmit))
                .map_err(|e| format!("flow {i} setup failed: {e:?}"))?;
        }
        for packet in ready.drain(..) {
            match ep.on_datagram(&packet, now, &mut transmit) {
                Ok(()) | Err(ProtoError::UnknownStream) => {}
                Err(e) => return Err(format!("delivery failed at {now}: {e:?}")),
            }
        }
        ep.poll_timers(now, &mut transmit);
        for (i, flow) in flows.iter_mut().enumerate() {
            let fd = FIRST_FD + 2 * i as u32;
            let Some(sender) = ep.stream(fd) else {
                continue;
            };
            if sender.state != StreamState::Established {
                continue;
            }
            let short = i >= sc.nflows;
            let mut backlog = sender.snd_seq_q.wrapping_sub(sender.snd_nxt);
            while backlog < 64 * 1024 && (!short || flow.sent < SHORT_BYTES) {
                let n = ep
                    .send(fd, &[0x5a; 4096], now, &mut transmit)
                    .map_err(|e| format!("flow {i} send failed: {e:?}"))?;
                backlog += n as u32;
                flow.sent += n as u64;
            }
            if ep.stream(fd + 1).is_none_or(|s| s.rcv.deliv_is_empty()) {
                continue;
            }
            loop {
                let n = ep
                    .recv(fd + 1, &mut buffer, now, &mut transmit)
                    .map_err(|e| format!("flow {i} receive failed: {e:?}"))?;
                flow.received += n as u64;
                if now >= steady {
                    flow.steady += n as u64;
                }
                if n < buffer.len() {
                    break;
                }
            }
            if short && flow.received == SHORT_BYTES {
                flow.completed_ms = Some((now - flow.start) as f64 / tpm as f64);
                ep.free_stream(fd);
                ep.free_stream(fd + 1);
            }
        }
        if let Some(e) = failure {
            return Err(e);
        }
        if now == sample {
            let delay =
                capture.value(now, b"queue", || link.queue_delay_ms(0, now_ms).to_bits())?;
            queues.push(f64::from_bits(delay));
            sample += 10 * tpm;
        }
        let start = launches.peek().map_or(end, |(t, _)| *t);
        let next = events.next(&ep, end.min(sample).min(start));
        if next <= now {
            return Err(format!("timer stalled at tick {now}"));
        }
        now = next;
    }

    queues.sort_by(f64::total_cmp);
    let (long, short) = flows.split_at(sc.nflows);
    let seconds = (end - steady) as f64 / second as f64;
    let rates: Vec<_> = long
        .iter()
        .map(|f| f.steady as f64 * 8.0 / (seconds * 1e6))
        .collect();
    let sum = rates.iter().sum::<f64>();
    let squares = rates.iter().map(|x| x * x).sum::<f64>();
    let min = rates.iter().copied().fold(f64::INFINITY, f64::min);
    let jain = if squares > 0.0 {
        sum * sum / (rates.len() as f64 * squares)
    } else {
        0.0
    };
    let mut result = BenchResult {
        min_flow_mbps: Some((min * 100.0).round() / 100.0),
        flow_mbps: rates,
        q95_ms: (queues[queues.len() * 95 / 100] * 100.0).round() / 100.0,
        ..BenchResult::default()
    };
    let jain = Some((jain * 10_000.0).round() / 10_000.0);
    let goodput = Some((sum * 100.0).round() / 100.0);
    if mixed {
        let mut fcts: Vec<_> = short.iter().filter_map(|f| f.completed_ms).collect();
        fcts.sort_by(f64::total_cmp);
        result.long_mbps = goodput;
        result.long_jain = jain;
        result.short_comp = Some(format!("{}/{short_count}", fcts.len()));
        result.fct_p50_ms = fcts.get(fcts.len() / 2).map(|v| v.round());
        result.fct_p95_ms = fcts.get(fcts.len() * 95 / 100).map(|v| v.round());
    } else {
        let received = long.iter().map(|f| f.received).sum::<u64>();
        let amp = if received > 0 {
            capture.value(end, b"bytes", || link.tx_bytes(0))? as f64 / received as f64
        } else {
            0.0
        };
        result.goodput_mbps = goodput;
        result.jain = jain;
        result.q50_ms = Some((queues[queues.len() / 2] * 100.0).round() / 100.0);
        result.qdrops = Some(capture.value(end, b"drops", || link.q_drops(0))?);
        result.wire_amp = Some((amp * 1000.0).round() / 1000.0);
    }
    capture.value(end, b"end", || 0)?;
    capture.finish()?;
    Ok(result)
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

#[doc = "Runs the WAN catalog in parallel."]
pub fn run_suite(
    traces_dir: &Path,
    out_dir: &Path,
    ccs: &[CongestionAlgo],
    jobs: usize,
) -> Result<SuitePayload, String> {
    type WorkerOut = Result<Vec<(&'static str, &'static str, BenchResult)>, String>;
    if ccs.is_empty() {
        return Err("select at least one congestion algorithm".into());
    }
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn shallow() -> ScenarioSpec {
        *SCENARIOS
            .iter()
            .find(|sc| sc.kind == ScenarioKind::Shallow)
            .unwrap()
    }

    #[test]
    fn wan_catalog_uses_microseconds() {
        assert_eq!(EngineConfig::WAN_BENCH_DEFAULT.tick_scale, 1000);
        assert_eq!(SCENARIOS.len(), 34);
        assert_eq!(
            SCENARIOS.iter().filter(|s| s.id.starts_with("R7")).count(),
            5
        );
    }

    #[test]
    fn absolute_deadlines_preserve_long_propagation_delay() {
        let sc = ScenarioSpec {
            dur_s: 0.25,
            ..shallow()
        };
        let metrics = run_scenario(&sc, Path::new("."), CongestionAlgo::Prob).unwrap();
        assert_eq!(metrics.goodput_mbps, Some(0.0));
        assert_eq!(metrics.jain, Some(0.0));
    }

    #[test]
    fn all_256_flows_deliver_and_invalid_counts_fail() {
        let mut sc = ScenarioSpec {
            nflows: 256,
            dur_s: 0.45,
            cap_mbps: 10000.0,
            max_q_ms: 100.0,
            ..shallow()
        };
        let metrics = run_scenario(&sc, Path::new("."), CongestionAlgo::Prob).unwrap();
        assert_eq!(metrics.flow_mbps.len(), 256);
        assert!(metrics.flow_mbps.iter().all(|r| *r > 0.0));
        for invalid in [0, 257] {
            sc.nflows = invalid;
            assert!(run_scenario(&sc, Path::new("."), CongestionAlgo::Prob).is_err());
        }
    }

    #[test]
    fn replay_verifies_events_and_requires_an_exact_recording() {
        let sc = ScenarioSpec {
            dur_s: 1.2,
            ..shallow()
        };
        let ccs = [CongestionAlgo::Prob, CongestionAlgo::Cubic];
        let run = |capture| run_flows(&sc, Path::new("."), &ccs, Some(37), capture);
        let mut bytes = Vec::new();
        let original = run(Capture::Record(&mut bytes)).unwrap();
        let replay = |mut input: &[u8]| {
            run_flows(
                &sc,
                Path::new("."),
                &ccs,
                Some(37),
                Capture::Replay(&mut input),
            )
        };
        let copy = replay(&bytes).unwrap();
        assert_eq!(
            serde_json::to_string(&original).unwrap(),
            serde_json::to_string(&copy).unwrap()
        );
        assert!(replay(&bytes[..bytes.len() - 1]).is_err());
        bytes.push(1);
        assert!(replay(&bytes).is_err());
        bytes.pop();
        bytes[100] ^= 1;
        assert!(replay(&bytes).is_err());
    }

    fn policer() -> ScenarioSpec {
        *SCENARIOS
            .iter()
            .find(|s| s.kind == ScenarioKind::Policer && s.nflows == 2)
            .unwrap()
    }

    #[test]
    fn prob_policer_fairness() {
        check_fairness(&policer(), 10.0, 25.0);
    }

    #[test]
    fn prob_shallow_fairness() {
        check_fairness(&shallow(), 18.0, 42.0);
    }

    fn check_fairness(sc: &ScenarioSpec, minimum: f64, aggregate: f64) {
        for dt in [0, 1, 1_000_000] {
            let m = run_flows(
                sc,
                Path::new("."),
                &[CongestionAlgo::Prob],
                Some(dt),
                Capture::Live,
            )
            .unwrap();
            assert!(
                m.jain.unwrap() >= 0.95
                    && m.min_flow_mbps.unwrap() >= minimum
                    && m.goodput_mbps.unwrap() >= aggregate
                    && m.q95_ms <= sc.max_q_ms,
                "stagger={dt}: {m:?}"
            );
        }
    }

    #[test]
    fn coexistence_with_loss_based_senders() {
        for sc in [policer(), shallow()] {
            for peer in [CongestionAlgo::Cubic, CongestionAlgo::Aimd] {
                for ccs in [[CongestionAlgo::Prob, peer], [peer, CongestionAlgo::Prob]] {
                    for dt in [0, 1, 1_000_000] {
                        let m =
                            run_flows(&sc, Path::new("."), &ccs, Some(dt), Capture::Live).unwrap();
                        let (jain, share) = if dt == 0 { (0.9, 0.25) } else { (0.8, 0.2) };
                        assert!(
                            m.jain.unwrap() >= jain
                                && m.min_flow_mbps.unwrap() >= sc.cap_mbps * share
                                && m.goodput_mbps.unwrap() >= sc.cap_mbps * 0.75
                                && m.q95_ms <= sc.max_q_ms,
                            "{} {ccs:?} stagger={dt}: {m:?}",
                            sc.id
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn coexistence_under_simultaneous_start() {
        let sc = ScenarioSpec {
            nflows: 256,
            ..policer()
        };
        let m = run_scenario(&sc, Path::new("."), CongestionAlgo::Prob).unwrap();
        let active = m.flow_mbps.iter().filter(|r| **r > 0.0).count();
        assert_eq!(active, sc.nflows);
        assert!(
            m.jain.unwrap() >= 0.98
                && m.goodput_mbps.unwrap() >= sc.cap_mbps * 0.85
                && m.flow_mbps
                    .iter()
                    .all(|r| *r >= sc.cap_mbps / (2 * sc.nflows) as f64)
                && m.wire_amp.unwrap() < 1.5,
            "{m:?}"
        );
    }
}
