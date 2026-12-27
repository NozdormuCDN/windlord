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
        Command::new("cargo").args(["check", "--no-default-features", "-p", "windlord"]),
        "check-nostd x86_64 core",
    )?;
    run(
        Command::new("cargo").args([
            "check",
            "--no-default-features",
            "--features",
            "simd,proto",
            "-p",
            "windlord",
        ]),
        "check-nostd x86_64 simd+proto",
    )?;
    run(
        Command::new("cargo").args([
            "check",
            "--target",
            "aarch64-unknown-linux-musl",
            "--no-default-features",
            "-p",
            "windlord",
        ]),
        "check-nostd aarch64 core",
    )?;
    run(
        Command::new("cargo").args([
            "check",
            "--target",
            "aarch64-unknown-linux-musl",
            "--no-default-features",
            "--features",
            "simd,proto",
            "-p",
            "windlord",
        ]),
        "check-nostd aarch64 simd+proto",
    )?;

    // Emit release assembly for pure no_std `windlord` (prob-only) and verify zero FP instructions.
    run(
        Command::new("cargo").args([
            "rustc",
            "--release",
            "--no-default-features",
            "-p",
            "windlord",
            "--lib",
            "--",
            "--emit=asm",
        ]),
        "emit windlord asm",
    )?;
    let mut best: Option<(std::time::SystemTime, std::path::PathBuf)> = None;
    let mut consider_dir = |dir: &Path| {
        if let Ok(files) = fs::read_dir(dir) {
            for f in files.flatten() {
                let p = f.path();
                if p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("windlord-"))
                    && p.extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("s"))
                {
                    let mtime = f
                        .metadata()
                        .and_then(|m| m.modified())
                        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                    if best.as_ref().is_none_or(|(prev, _)| mtime >= *prev) {
                        best = Some((mtime, p));
                    }
                }
            }
        }
    };
    let build_dir = Path::new("target/release/build/windlord");
    if let Ok(entries) = fs::read_dir(build_dir) {
        for entry in entries.flatten() {
            consider_dir(&entry.path().join("out"));
        }
    }
    consider_dir(Path::new("target/release/deps"));
    let (_, asm_path) =
        best.ok_or_else(|| "no windlord-*.s found under target/release".to_string())?;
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
                "zero-FPU gate FAILED: found {pat:?} in windlord asm ({})",
                asm_path.display()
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
    println!("[xtask] simd-matrix: testing windlord no-default, default, quinn, all-features");
    run(
        Command::new("cargo").args(["test", "-p", "windlord", "--no-default-features"]),
        "simd-matrix no-default-features",
    )?;
    run(
        Command::new("cargo").args(["test", "-p", "windlord"]),
        "simd-matrix default",
    )?;
    run(
        Command::new("cargo").args([
            "check",
            "-p",
            "windlord",
            "--no-default-features",
            "--features",
            "quinn",
        ]),
        "simd-matrix quinn-only (forbid unsafe_code)",
    )?;
    run(
        Command::new("cargo").args(["test", "-p", "windlord", "--all-features"]),
        "simd-matrix all-features",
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
                    "--workspace",
                    "--all-targets",
                    "--all-features",
                    "--",
                    "-D",
                    "warnings",
                ]),
                "clippy",
            )?;
            run(
                Command::new("cargo").args(["test", "--workspace", "--all-features"]),
                "test --workspace --all-features",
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
