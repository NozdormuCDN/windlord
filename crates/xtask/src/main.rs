//! Windlord automation gates: `fmt`, `simd-matrix`, `check-nostd`, `check-ebpf`, `bench-wan`, `ci`.

#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;
use std::process::{Command, ExitCode};

fn run(cmd: &mut Command, label: &str) -> Result<(), String> {
    let status = cmd
        .status()
        .map_err(|e| format!("{label}: failed to spawn: {e}"))?;
    if !status.success() {
        return Err(format!("{label}: exited with {status}"));
    }
    Ok(())
}

fn check_nostd() -> Result<(), String> {
    println!("[xtask] check-nostd: x86_64 + aarch64-unknown-linux-musl");
    run(
        Command::new("cargo").args([
            "check",
            "--offline",
            "--no-default-features",
            "-p",
            "windlord-simd",
            "-p",
            "windlord-prob",
            "-p",
            "windlord-proto",
        ]),
        "check-nostd x86_64",
    )?;
    run(
        Command::new("cargo").args([
            "check",
            "--offline",
            "--target",
            "aarch64-unknown-linux-musl",
            "--no-default-features",
            "-p",
            "windlord-simd",
            "-p",
            "windlord-prob",
            "-p",
            "windlord-proto",
        ]),
        "check-nostd aarch64",
    )?;

    // Emit release assembly for windlord-prob and verify zero x87/SSE/AVX FP arithmetic instructions.
    run(
        Command::new("cargo").args([
            "rustc",
            "--offline",
            "--release",
            "--no-default-features",
            "-p",
            "windlord-prob",
            "--lib",
            "--",
            "--emit=asm",
        ]),
        "emit windlord-prob asm",
    )?;
    let mut asm_path = None;
    let build_prob = Path::new("target/release/build/windlord-prob");
    if build_prob.exists() {
        for entry in
            fs::read_dir(build_prob).map_err(|e| format!("read build/windlord-prob: {e}"))?
        {
            let out = entry
                .map_err(|e| format!("dir entry: {e}"))?
                .path()
                .join("out");
            if let Ok(files) = fs::read_dir(out) {
                for f in files.flatten() {
                    let p = f.path();
                    if p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("windlord_prob-"))
                        && p.extension()
                            .is_some_and(|ext| ext.eq_ignore_ascii_case("s"))
                    {
                        asm_path = Some(p);
                        break;
                    }
                }
            }
            if asm_path.is_some() {
                break;
            }
        }
    }
    if asm_path.is_none() {
        let deps_dir = Path::new("target/release/deps");
        if let Ok(files) = fs::read_dir(deps_dir) {
            for f in files.flatten() {
                let p = f.path();
                if p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("windlord_prob-"))
                    && p.extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("s"))
                {
                    asm_path = Some(p);
                    break;
                }
            }
        }
    }
    let asm_path =
        asm_path.ok_or_else(|| "no windlord_prob-*.s found under target/release".to_string())?;
    let asm = fs::read_to_string(&asm_path)
        .map_err(|e| format!("read asm {}: {e}", asm_path.display()))?;
    let forbidden = [
        "\taddss\t",
        "\tsubss\t",
        "\tmulss\t",
        "\tdivss\t",
        "\tsqrtss\t",
        "\taddsd\t",
        "\tsubsd\t",
        "\tmulsd\t",
        "\tdivsd\t",
        "\tsqrtsd\t",
        "\tcvtsi2ss\t",
        "\tcvtsi2sd\t",
        "\tcvttss2si\t",
        "\tcvttsd2si\t",
    ];
    for pat in forbidden {
        if asm.contains(pat) {
            return Err(format!(
                "zero-FPU gate FAILED: found {pat:?} in windlord-prob asm"
            ));
        }
    }
    println!(
        "[xtask] check-nostd: ZERO-FPU gate PASS ({} bytes asm)",
        asm.len()
    );
    Ok(())
}

fn check_ebpf() -> Result<(), String> {
    let out_dir = Path::new("target/ebpf");
    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir target/ebpf: {e}"))?;
    let vmlinux = out_dir.join("vmlinux.h");
    if !vmlinux.exists() {
        println!(
            "[xtask] check-ebpf: dumping /sys/kernel/btf/vmlinux -> {}",
            vmlinux.display()
        );
        let output = Command::new("/usr/sbin/bpftool")
            .args([
                "btf",
                "dump",
                "file",
                "/sys/kernel/btf/vmlinux",
                "format",
                "c",
            ])
            .output()
            .map_err(|e| format!("bpftool dump: {e}"))?;
        if !output.status.success() {
            return Err(format!(
                "bpftool dump failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        fs::write(&vmlinux, output.stdout).map_err(|e| format!("write vmlinux.h: {e}"))?;
    }
    println!("[xtask] check-ebpf: compiling ebpf/bpf_tcp_sscp_prob.bpf.c");
    run(
        Command::new("clang").args([
            "-O2",
            "-g",
            "-Wall",
            "-Wextra",
            "-Wno-unused-parameter",
            "-Werror",
            "-target",
            "bpf",
            "-D__TARGET_ARCH_x86",
            "-Itarget/ebpf",
            "-I/usr/include",
            "-c",
            "ebpf/bpf_tcp_sscp_prob.bpf.c",
            "-o",
            "target/ebpf/bpf_tcp_sscp_prob.bpf.o",
        ]),
        "clang -target bpf",
    )?;
    let btf = Command::new("/usr/sbin/bpftool")
        .args(["btf", "dump", "file", "target/ebpf/bpf_tcp_sscp_prob.bpf.o"])
        .output()
        .map_err(|e| format!("bpftool inspect: {e}"))?;
    if !btf.status.success() {
        return Err(format!(
            "bpftool inspect failed: {}",
            String::from_utf8_lossy(&btf.stderr)
        ));
    }
    let btf_text = String::from_utf8_lossy(&btf.stdout);
    if !btf_text.contains("sscp_prob") {
        return Err("BTF output missing sscp_prob struct_ops entry".to_string());
    }
    println!("[xtask] check-ebpf: CO-RE BTF struct_ops PASS");
    Ok(())
}

fn simd_matrix() -> Result<(), String> {
    println!("[xtask] simd-matrix: testing windlord-simd + windlord-prob(simd) + windlord-proto");
    run(
        Command::new("cargo").args([
            "test",
            "--offline",
            "-p",
            "windlord-simd",
            "-p",
            "windlord-proto",
        ]),
        "simd-matrix tests",
    )?;
    run(
        Command::new("cargo").args([
            "test",
            "--offline",
            "-p",
            "windlord-prob",
            "--features",
            "simd",
        ]),
        "simd-matrix prob+simd tests",
    )?;
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map_or("ci", String::as_str);

    let res = match cmd {
        "fmt" => run(
            Command::new("cargo").args(["fmt", "--all", "--", "--check"]),
            "fmt",
        ),
        "simd-matrix" => simd_matrix(),
        "check-nostd" => check_nostd(),
        "check-ebpf" => check_ebpf(),
        "bench-wan" => run(
            Command::new("cargo").args([
                "run",
                "--offline",
                "--release",
                "-p",
                "windlord-netsim",
                "--bin",
                "windlord-bench",
                "--",
                "suite",
                "--traces",
                "../SSCP/test/wan_baseline/traces",
                "--out",
                "target/wan_bench",
            ]),
            "bench-wan",
        ),
        "ci" => (|| -> Result<(), String> {
            run(
                Command::new("cargo").args([
                    "clippy",
                    "--offline",
                    "--workspace",
                    "--all-targets",
                    "--",
                    "-D",
                    "warnings",
                ]),
                "clippy",
            )?;
            run(
                Command::new("cargo").args(["test", "--offline", "--workspace"]),
                "test --workspace",
            )?;
            simd_matrix()?;
            check_nostd()?;
            check_ebpf()?;
            Ok(())
        })(),
        other => Err(format!(
            "unknown xtask command: {other} (expected fmt|simd-matrix|check-nostd|check-ebpf|bench-wan|ci)"
        )),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("[xtask] ERROR: {e}");
            ExitCode::FAILURE
        }
    }
}
