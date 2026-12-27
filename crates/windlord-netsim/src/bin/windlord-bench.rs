#![doc = "CLI for the Windlord WAN benchmark, SIMD microbenchmarks and integrity tests."]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs::File;
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use windlord::prob::CongestionAlgo;
use windlord_netsim::microbench::{run_integrity_torture, run_simd_microbench};
use windlord_netsim::{BenchResult, Capture, SCENARIOS, run_flows, run_suite};

fn parse_cc(s: &str) -> Result<CongestionAlgo, String> {
    CongestionAlgo::from_name(s).ok_or_else(|| format!("unknown algorithm: {s}"))
}

fn single(args: &[String]) -> Result<BenchResult, String> {
    let [id, dir, names, options @ ..] = args else {
        return Err("usage: windlord-bench single <id> <traces_dir> <cc[,cc...]> [--flows N] [--stagger-us N] [--record FILE | --replay FILE]".into());
    };
    let mut sc = *SCENARIOS
        .iter()
        .find(|s| s.id == id)
        .ok_or_else(|| format!("unknown scenario: {id}"))?;
    let ccs = names
        .split(',')
        .map(parse_cc)
        .collect::<Result<Vec<_>, _>>()?;
    let mut stagger = None;
    let mut file = None;
    for pair in options.chunks(2) {
        let [flag, arg] = pair else {
            return Err(format!("missing argument for {}", pair[0]));
        };
        match flag.as_str() {
            "--flows" => sc.nflows = arg.parse().map_err(|_| "invalid flow count")?,
            "--stagger-us" => stagger = Some(arg.parse().map_err(|_| "invalid stagger")?),
            "--record" | "--replay" if file.is_none() => file = Some((flag.as_str(), arg)),
            _ => return Err(format!("invalid option: {flag}")),
        }
    }
    let run = |capture| run_flows(&sc, Path::new(dir), &ccs, stagger, capture);
    match file {
        None => run(Capture::Live),
        Some(("--record", path)) => {
            let output = File::create_new(path).map_err(|e| format!("{path}: {e}"))?;
            let result = run(Capture::Record(&mut BufWriter::new(output)));
            if result.is_err() {
                let _ = std::fs::remove_file(path);
            }
            result
        }
        Some((_, path)) => {
            let input = File::open(path).map_err(|e| format!("{path}: {e}"))?;
            run(Capture::Replay(&mut BufReader::new(input)))
        }
    }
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
            let cc = args
                .get(4)
                .map_or(Ok(CongestionAlgo::Prob), |s| parse_cc(s));
            match cc.and_then(|algo| run_integrity_torture(bytes, loss_ppm, algo)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("FAIL: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "single" => match single(&args[2..]) {
            Ok(res) => {
                println!("{}", serde_json::to_string(&res).unwrap_or_default());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                ExitCode::FAILURE
            }
        },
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
                        ccs = match args[i + 1].split(',').map(parse_cc).collect() {
                            Ok(names) => names,
                            Err(e) => {
                                eprintln!("{e}");
                                return ExitCode::from(2);
                            }
                        };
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
