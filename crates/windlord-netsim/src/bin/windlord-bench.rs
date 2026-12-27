//! CLI runner for Windlord 29-case WAN benchmark, SIMD microbenchmarks, and 1 GiB integrity torture.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::process::ExitCode;

use windlord::prob::CongestionAlgo;
use windlord_netsim::microbench::{run_integrity_torture, run_simd_microbench};
use windlord_netsim::runner::{SCENARIOS, run_scenario, run_suite};

fn parse_cc(s: &str) -> CongestionAlgo {
    CongestionAlgo::from_name(s).unwrap_or(CongestionAlgo::Prob)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!(
            "usage: windlord-bench <simd-bench | torture-1gib [bytes] [loss_ppm] | suite --traces <dir> --out <dir> [--jobs N] [--cc prob,cubic,aimd] | single <id> <traces_dir> <cc>>"
        );
        return ExitCode::from(2);
    }

    match args[1].as_str() {
        "simd-bench" => {
            run_simd_microbench();
            ExitCode::SUCCESS
        }
        "torture-1gib" => {
            let bytes: u64 = args
                .get(2)
                .and_then(|s| s.parse().ok())
                .unwrap_or(1_073_741_824);
            let loss_ppm: u32 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(1000);
            let cc = args.get(4).map_or(CongestionAlgo::Prob, |s| parse_cc(s));
            match run_integrity_torture(bytes, loss_ppm, cc) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("FAIL: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "single" => {
            if args.len() < 5 {
                eprintln!("usage: windlord-bench single <id> <traces_dir> <cc>");
                return ExitCode::from(2);
            }
            let Some(sc) = SCENARIOS.iter().find(|s| s.id == args[2]) else {
                eprintln!("unknown scenario: {}", args[2]);
                return ExitCode::from(2);
            };
            let cc = parse_cc(&args[4]);
            match run_scenario(sc, &PathBuf::from(&args[3]), cc) {
                Ok(res) => {
                    println!("{}", serde_json::to_string(&res).unwrap_or_default());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "suite" => {
            let mut traces_dir = PathBuf::from("../SSCP/test/wan_baseline/traces");
            let mut out_dir = PathBuf::from("target/wan_bench");
            let mut jobs = std::thread::available_parallelism()
                .map_or(4, std::num::NonZero::get)
                .min(8);
            let mut ccs = vec![
                CongestionAlgo::Prob,
                CongestionAlgo::Cubic,
                CongestionAlgo::Aimd,
            ];
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--traces" if i + 1 < args.len() => {
                        traces_dir = PathBuf::from(&args[i + 1]);
                        i += 2;
                    }
                    "--out" if i + 1 < args.len() => {
                        out_dir = PathBuf::from(&args[i + 1]);
                        i += 2;
                    }
                    "--jobs" if i + 1 < args.len() => {
                        jobs = args[i + 1].parse().unwrap_or(jobs);
                        i += 2;
                    }
                    "--cc" if i + 1 < args.len() => {
                        ccs = args[i + 1].split(',').map(parse_cc).collect();
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            match run_suite(&traces_dir, &out_dir, &ccs, jobs) {
                Ok(payload) => {
                    println!(
                        "Completed {} scenarios x {} CCs in {:.1}s -> {}",
                        payload.results.len(),
                        payload.ccs.len(),
                        payload.elapsed_s,
                        out_dir.join("results.json").display()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        other => {
            eprintln!("unknown subcommand: {other}");
            ExitCode::from(2)
        }
    }
}
