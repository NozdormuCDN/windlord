//! SIMD kernel microbenchmarks and 1 GiB high-loss deterministic integrity torture test.

use std::collections::VecDeque;
use std::hint::black_box;
use std::time::Instant;

use sha2::{Digest, Sha256};
use windlord::proto::{CongestionAlgo, Endpoint, EngineConfig, SscpFlags, SscpHeader, StreamState};
use windlord::simd::SimdLevel;
use windlord::simd::cksum::checksum_rfc1071_with_level;
use windlord::simd::demux::{CTRL_EMPTY, probe_h2_group32_with_level};
use windlord::simd::prob_batch::accumulate_moments_with_level;
use windlord::simd::rack_soa::{RackScanParams, rack_scan_slice_with_level};
use windlord::simd::reasm::reasm_scan_intervals64_with_level;
use windlord::simd::sack::sack_diff_and_count_with_level;

/// Runs SIMD kernel microbenchmarks across `Scalar`, `Sse42`, and `Avx2`.
pub fn run_simd_microbench() {
    let levels = [SimdLevel::Scalar, SimdLevel::Sse42, SimdLevel::Avx2];
    let pkt = vec![0xA5u8; 1460];
    let iters = 200_000usize;

    println!(
        "=== Windlord SIMD Microbenchmarks (host={:?}) ===",
        windlord::simd::host_platform()
    );
    for level in levels {
        let t0 = Instant::now();
        let mut acc = 0u64;
        for _ in 0..iters {
            acc = acc.wrapping_add(u64::from(checksum_rfc1071_with_level(
                black_box(&pkt),
                level,
            )));
        }
        let dt = t0.elapsed().as_secs_f64();
        let gbps = ((pkt.len() * iters) as f64) / dt / 1e9;
        println!(
            "cksum(1460B)   {level:7?}: {:6.2} ns/pkt ({gbps:5.2} GB/s) [sink={acc}]",
            dt * 1e9 / (iters as f64)
        );
    }

    let wire = vec![0x5Au8; 64 * 4];
    let already = [0x0Fu32; 64];
    let mut out = [0u32; 64];
    for level in levels {
        let t0 = Instant::now();
        let mut acc = 0u64;
        for _ in 0..iters {
            acc = acc.wrapping_add(u64::from(sack_diff_and_count_with_level(
                black_box(&mut out),
                black_box(&wire),
                black_box(&already),
                64,
                level,
            )));
        }
        let dt = t0.elapsed().as_secs_f64();
        println!(
            "sack_diff(64w) {level:7?}: {:6.2} ns/op [sink={acc}]",
            dt * 1e9 / (iters as f64)
        );
    }

    let ends: Vec<u32> = (1..=512).map(|i| i * 1250).collect();
    let txs: Vec<u32> = (0..512).map(|i| 1000 + i * 5).collect();
    let flgs = vec![1u8; 512];
    let mut mask = vec![0u64; 8];
    let p = RackScanParams {
        fack_rel: 500 * 1250,
        rack_xmit_rel: 3500,
        rack_end_rel: 500 * 1250,
        now_rel: 4200,
        rack_rtt: 1000,
        reo_wnd_normal: 250,
        reo_wnd_rtx: 400,
        pto: 2000,
        fast_3dup_bytes: None,
    };
    let r_iters = 50_000usize;
    for level in levels {
        let t0 = Instant::now();
        let mut acc = 0u64;
        for _ in 0..r_iters {
            let (e, m) = rack_scan_slice_with_level(
                black_box(&ends),
                black_box(&txs),
                black_box(&flgs),
                p,
                black_box(&mut mask),
                level,
            );
            acc = acc.wrapping_add(u64::from(e) + u64::from(m));
        }
        let dt = t0.elapsed().as_secs_f64();
        println!(
            "rack_scan(512) {level:7?}: {:6.2} ns/op [sink={acc}]",
            dt * 1e9 / (r_iters as f64)
        );
    }

    let mut ctrl = [CTRL_EMPTY; 32];
    ctrl[19] = 0x42;
    for level in levels {
        let t0 = Instant::now();
        let mut acc = 0u64;
        for _ in 0..iters {
            acc = acc.wrapping_add(u64::from(probe_h2_group32_with_level(
                black_box(&ctrl),
                0x42,
                level,
            )));
        }
        let dt = t0.elapsed().as_secs_f64();
        println!(
            "demux32        {level:7?}: {:6.2} ns/op [sink={acc}]",
            dt * 1e9 / (iters as f64)
        );
    }

    let f = vec![1024u32; 64];
    let r = vec![40_000u32; 64];
    let r0 = vec![20_000u32; 64];
    for level in levels {
        let t0 = Instant::now();
        let mut acc = 0u64;
        for _ in 0..iters {
            let d =
                accumulate_moments_with_level(black_box(&f), black_box(&r), black_box(&r0), level);
            acc = acc.wrapping_add(d.sum_fr);
        }
        let dt = t0.elapsed().as_secs_f64();
        println!(
            "prob_batch(64) {level:7?}: {:6.2} ns/op [sink={acc}]",
            dt * 1e9 / (iters as f64)
        );
    }

    let mut starts = [0u32; 64];
    let mut ends64 = [0u32; 64];
    for i in 0..64 {
        starts[i] = (i as u32) * 2500;
        ends64[i] = starts[i] + 1250;
    }
    for level in levels {
        let t0 = Instant::now();
        let mut acc = 0u64;
        for _ in 0..iters {
            let res = reasm_scan_intervals64_with_level(
                black_box(&starts),
                black_box(&ends64),
                64,
                90_000,
                91_250,
                level,
            );
            acc = acc.wrapping_add(res.insert_idx as u64);
        }
        let dt = t0.elapsed().as_secs_f64();
        println!(
            "reasm64        {level:7?}: {:6.2} ns/op [sink={acc}]",
            dt * 1e9 / (iters as f64)
        );
    }
}

/// Runs a deterministic high-loss transfer integrity check (default `1 GiB = 1_073_741_824`).
pub fn run_integrity_torture(
    total_bytes: u64,
    loss_ppm: u32,
    cc: CongestionAlgo,
) -> Result<(), String> {
    let cfg = EngineConfig::WAN_BENCH_DEFAULT;
    let mut ep = Endpoint::new(cfg, 8, 1);
    ep.alloc_stream(1, 2, cc, 1).map_err(|_| "alloc 1")?;
    ep.alloc_stream(2, 1, CongestionAlgo::Aimd, 1)
        .map_err(|_| "alloc 2")?;

    let mut now = 1u64;
    let mut q = VecDeque::<(u64, bool, Vec<u8>)>::new();
    let _ = ep.connect(1, 0, &[], now, &mut |p: &[u8]| {
        q.push_back((now + 10, true, p.to_vec()));
        true
    });

    let mut rng = 0x9E37_79B9_7F4A_7C15u64;
    let mut next_u32 = || {
        rng = rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = rng;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        ((z ^ (z >> 31)) >> 32) as u32
    };

    let mut tx_hasher = Sha256::new();
    let mut rx_hasher = Sha256::new();
    let chunk_size = 32_768usize;
    let mut send_buf = vec![0u8; chunk_size];
    for (i, b) in send_buf.iter_mut().enumerate() {
        *b = ((i * 73 + 19) ^ (i >> 7)) as u8;
    }
    let mut recv_buf = vec![0u8; 65_536];
    let mut sent = 0u64;
    let mut recvd = 0u64;
    let mut drops = 0u64;
    let mut closed = false;
    let start = Instant::now();

    while recvd < total_bytes || !closed || !ep.is_closed(1) || !ep.is_closed(2) {
        now += 10;
        let mut ready = Vec::new();
        while let Some(front) = q.front() {
            if front.0 <= now {
                if let Some(item) = q.pop_front() {
                    ready.push(item);
                }
            } else {
                break;
            }
        }
        for (_, to_b, pkt) in ready {
            let mut out = Vec::new();
            let _ = ep.on_datagram(&pkt, now, &mut |p: &[u8]| {
                out.push(p.to_vec());
                true
            });
            for p in out {
                if !to_b {
                    if let Some(h) = SscpHeader::decode_unchecked(&p) {
                        if h.flags == SscpFlags::DATA && (next_u32() % 1_000_000) < loss_ppm {
                            drops += 1;
                            continue;
                        }
                    }
                }
                q.push_back((now + 10, !to_b, p));
            }
        }
        let mut t_out = Vec::new();
        ep.poll_timers(now, &mut |p: &[u8]| {
            t_out.push(p.to_vec());
            true
        });
        for p in t_out {
            let to_b = SscpHeader::decode_unchecked(&p).is_some_and(|h| h.fd == 2);
            if to_b {
                if let Some(h) = SscpHeader::decode_unchecked(&p) {
                    if h.flags == SscpFlags::DATA && (next_u32() % 1_000_000) < loss_ppm {
                        drops += 1;
                        continue;
                    }
                }
            }
            q.push_back((now + 10, to_b, p));
        }

        if ep.state(1) == StreamState::Established && sent < total_bytes {
            while sent < total_bytes {
                let backlog = ep
                    .stream(1)
                    .map_or(u32::MAX, |s| s.snd_seq_q.wrapping_sub(s.snd_nxt));
                if backlog >= 2 * 1024 * 1024 {
                    break;
                }
                let take = (total_bytes - sent).min(chunk_size as u64) as usize;
                let mut tx = Vec::new();
                if ep
                    .send(1, &send_buf[..take], now, &mut |p: &[u8]| {
                        tx.push(p.to_vec());
                        true
                    })
                    .is_err()
                {
                    break;
                }
                tx_hasher.update(&send_buf[..take]);
                sent += take as u64;
                for p in tx {
                    if let Some(h) = SscpHeader::decode_unchecked(&p) {
                        if h.flags == SscpFlags::DATA && (next_u32() % 1_000_000) < loss_ppm {
                            drops += 1;
                            continue;
                        }
                    }
                    q.push_back((now + 10, true, p));
                }
            }
        }

        if !ep.is_closed(2) {
            loop {
                let mut tx = Vec::new();
                match ep.recv(2, &mut recv_buf, now, &mut |p: &[u8]| {
                    tx.push(p.to_vec());
                    true
                }) {
                    Ok(n) if n > 0 => {
                        rx_hasher.update(&recv_buf[..n]);
                        recvd += n as u64;
                        for p in tx {
                            q.push_back((now + 10, false, p));
                        }
                    }
                    _ => break,
                }
            }
        }

        if recvd == total_bytes && !closed {
            closed = true;
            let mut tx = Vec::new();
            ep.close(1, now, &mut |p: &[u8]| {
                tx.push(p.to_vec());
                true
            });
            for p in tx {
                q.push_back((now + 10, true, p));
            }
        }
    }

    let tx_sha = tx_hasher.finalize();
    let rx_sha = rx_hasher.finalize();
    if tx_sha != rx_sha {
        return Err("SHA-256 mismatch!".to_string());
    }
    if ep.live_pool_slots() != 0 || ep.active_timers() != 0 {
        return Err(format!(
            "resource leak: live_pool_slots={}, active_timers={}",
            ep.live_pool_slots(),
            ep.active_timers()
        ));
    }
    println!(
        "PASS integrity torture: bytes={total_bytes} loss_ppm={loss_ppm} drops={drops} elapsed={:.2}s sha256={:x}",
        start.elapsed().as_secs_f64(),
        rx_sha
    );
    Ok(())
}
