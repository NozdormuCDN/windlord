# Windlord

Pure-Rust, multi-ISA SIMD-accelerated rewrite of the **SSCP** reliable UDP stream protocol and **`104-Byte` pure fixed-point `SSCP-PROB`** congestion controller (`Rust Edition 2024`, `MIT`).

## Workspace Crates

| Crate | `no_std` | Safety | Role |
| :--- | :---: | :--- | :--- |
| `crates/windlord-simd` | Yes (`std` optional) | `#![forbid(unsafe_op_in_unsafe_fn)]` | Multi-ISA dispatch (`Scalar`, `Neon`, `Sse42`, `Avx2`, `Avx512Bw`, `Avx512Icelake`) & 6 vector kernels (`cksum`, `sack`, `rack_soa`, `demux`, `prob_batch`, `reasm`) |
| `crates/windlord-prob` | Pure `#![no_std]` | `#![forbid(unsafe_code)]` | `104-Byte` `ProbEngine`, `16-Byte` `BudgetPacer`, pure-integer `CubicEngine` (RFC 9438) & `AimdEngine` (zero FPU) |
| `crates/windlord-proto` | Yes (`alloc`/`std` optional) | `#![forbid(unsafe_code)]` | Sans-IO wire-compatible `SSCP` stack (`30B` header, `2048-bit` SACK, `SendWindowSoA`, `RecvAssembler`, `SimdStreamTable`, `HierarchicalTimerWheel`, `StaticSlab` / `ArenaPool`) |
| `crates/windlord-netsim` | `std` | `#![forbid(unsafe_code)]` | 1:1 `netsim.h` WAN emulator, 29-case real-trace benchmark runner, SIMD microbenchmarks & 1 GiB integrity torture |
| `crates/windlord-tokio` | `std` | `#![forbid(unsafe_code)]` | Async Tokio UDP runtime (`AsyncRead + AsyncWrite`), impairment proxy & C-compatible `windlord-udp` CLI |
| `crates/windlord-quinn` | `std` | `#![forbid(unsafe_code)]` | Zero-business-coupling `quinn-proto` `Controller` / `ControllerFactory` adapter backed by `ProbEngine` |
| `ebpf/` | Linux CO-RE BTF | Verifier-ready | `bpf_tcp_sscp_prob.bpf.c` (`struct_ops` `tcp_congestion_ops` with exact `104B` `icsk_ca_priv` layout) |
| `crates/xtask` | `std` | `#![forbid(unsafe_code)]` | CI gates: `fmt`, `simd-matrix`, `check-nostd`, `check-ebpf`, `bench-wan`, `ci` |

## Common Commands

```bash
cargo xtask ci          # clippy + workspace tests + simd-matrix + check-nostd (zero-FPU asm) + check-ebpf
cargo xtask bench-wan   # 29-case real-WAN trace suite against ../SSCP/test/wan_baseline/traces
cargo run --release -p windlord-netsim --bin windlord-bench -- simd-bench
cargo run --release -p windlord-netsim --bin windlord-bench -- torture-1gib
```

## Documentation

- [docs/ARCHITECTURE_PLAN.zh-CN.md](docs/ARCHITECTURE_PLAN.zh-CN.md)
- [docs/BENCHMARK_REPORT.zh-CN.md](docs/BENCHMARK_REPORT.zh-CN.md)

> **Scope note**: This repository is standalone and intentionally excludes integration with `nozdormu-*` services.
