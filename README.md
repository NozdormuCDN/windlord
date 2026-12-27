<div align="center">

```text
 ██╗    ██╗██╗███╗   ██╗██████╗ ██╗      ██████╗ ██████╗ ██████╗
 ██║    ██║██║████╗  ██║██╔══██╗██║     ██╔═══██╗██╔══██╗██╔══██╗
 ██║ █╗ ██║██║██╔██╗ ██║██║  ██║██║     ██║   ██║██████╔╝██║  ██║
 ██║███╗██║██║██║╚██╗██║██║  ██║██║     ██║   ██║██╔══██╗██║  ██║
 ╚███╔███╔╝██║██║ ╚████║██████╔╝███████╗╚██████╔╝██║  ██║██████╔╝
  ╚══╝╚══╝ ╚═╝╚═╝  ╚═══╝╚═════╝ ╚══════╝ ╚═════╝ ╚═╝  ╚═╝╚═════╝
       ━━━  S S C P   &   S S C P - P R O B   T R A N S P O R T   E N G I N E  ━━━
```

### 🌪️ 纯 Rust · 多指令集 SIMD 加速的 SSCP 协议栈与 104 字节零浮点 SSCP-PROB 拥塞控制引擎

**`104B` 零浮点 `ProbEngine` · 6 档 ISA SIMD 派发 · `46.28 GB/s` AVX2 校验和 · `#![no_std]` 嵌入式 · `quinn` HTTP/3 适配 · Linux CO-RE eBPF**

<p>
  <img alt="Rust Edition 2024" src="https://img.shields.io/badge/Rust-2024%20Edition-f74c00?style=for-the-badge&logo=rust&logoColor=white" />
  <img alt="ProbEngine 104B Zero-FPU" src="https://img.shields.io/badge/ProbEngine-104B%20%C2%B7%20Zero--FPU-2ea44f?style=for-the-badge" />
  <img alt="AVX2 cksum 46.28 GB/s" src="https://img.shields.io/badge/AVX2%20cksum-46.28%20GB%2Fs-0969da?style=for-the-badge" />
  <img alt="no_std MCU CO-RE eBPF" src="https://img.shields.io/badge/Target-no__std%20%C2%B7%20MCU%20%C2%B7%20CO--RE%20eBPF-blueviolet?style=for-the-badge" />
  <img alt="Safety forbid unsafe_code" src="https://img.shields.io/badge/Safety-%23!%5Bforbid(unsafe__code)%5D-success?style=for-the-badge" />
  <img alt="License MITNC-1.0" src="https://img.shields.io/badge/License-MITNC--1.0-lightgrey?style=for-the-badge" />
</p>

<p>
  <a href="#-核心亮点">核心亮点</a> •
  <a href="#-架构分层与数据流">架构分层</a> •
  <a href="#-实测基准与质量门禁">实测基准</a> •
  <a href="#-工作区结构">工作区结构</a> •
  <a href="#-快速上手">快速上手</a> •
  <a href="#-文档与致谢">文档与致谢</a>
</p>

</div>

---

## ✨ 核心亮点

**Windlord** 是对 **[SSCP](https://github.com/Jormungendr/SSCP)** 可靠 UDP 流协议与 **`SSCP-PROB`** 拥塞控制算法的纯 Rust 重构实现，面向 **高丢包弱网传输、嵌入式 `#![no_std]` 设备、HTTP/3 QUIC 边缘节点以及 Linux 内核态 eBPF `struct_ops`** 提供统一、可验证、零浮点的拥塞控制与高性能协议栈内核。

<table>
  <tr>
    <td width="50%">
      <strong>🎯 104 字节零浮点 <code>SSCP-PROB</code> 内核</strong><br/>
      实现 Form B 自归因时延统计与噪声门控边际丢包导数 <code>K</code>；通过 <code>tick_shift</code> 双 4 位动态移位在不膨胀体积的前提下覆盖完整 25-RTT 统计窗口。实测 <code>size_of::&lt;ProbEngine&gt;() == 104</code>、<code>BudgetPacer == 16</code>，编译产出的 <code>2,123 bytes</code> 汇编零 <code>xmm</code>/<code>ymm</code>/<code>zmm</code>/浮点指令，直接适配 MCU SRAM 与 Linux <code>ICSK_CA_PRIV_SIZE</code>。
    </td>
    <td width="50%">
      <strong>⚡ 6 档 ISA 多指令集 SIMD 加速</strong><br/>
      <code>windlord-simd</code> 运行时探测 CPU 能力并安全回退 <code>Scalar</code> / <code>Neon</code> / <code>Sse42</code> / <code>Avx2</code> / <code>Avx512Bw</code> / <code>Avx512Icelake</code>，提供 6 个热路径向量算子（<code>cksum</code> <b>46.28 GB/s</b> <code>3.62×</code>、<code>rack_scan</code> <code>3.22×</code>、<code>sack_diff</code> <code>2.68×</code>、<code>reasm64</code> <code>1.72×</code>）。除 <code>windlord-simd</code> 外全工作区强制 <code>#![forbid(unsafe_code)]</code> 并禁用 <code>unwrap</code>/<code>expect</code>。
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>🧩 Sans-IO 协议栈 + <code>quinn</code> HTTP/3 零耦合适配</strong><br/>
      <code>windlord-proto</code> 完整实现线缆兼容的 <code>30B</code> SSCP 帧头、<code>2048-bit</code> SACK、<code>SendWindowSoA</code>、<code>RecvAssembler</code>、4 级 64 叉 FIFO 时间轮与 <code>StaticSlab</code>/<code>ArenaPool</code>；<code>windlord-quinn</code> 以零 <code>unsafe</code> 封装 <code>quinn-proto 0.11</code>，内置 <code>H3CongestionAlgo</code> 工厂与无锁原子遥测 <code>ProbTelemetryCollector</code>。
    </td>
    <td width="50%">
      <strong>🐧 全栈一致：MCU · Tokio · QUIC · Linux eBPF</strong><br/>
      同一套 <code>104B</code> 算法内核横跨 <code>#![no_std]</code> 嵌入式、Tokio 异步 UDP（<code>AsyncRead</code>/<code>AsyncWrite</code>）、HTTP/3 QUIC 与 Linux CO-RE BTF <code>struct_ops</code>（<code>ebpf/bpf_tcp_sscp_prob.bpf.c</code>）。对比精确浮点 C 参考实现全轨迹 <code>cwnd</code> 误差 <b>&lt; 0.5%</b>，跨语言双流实网互通公平性达 <b><code>Jain = 1.000000000</code></b>。
    </td>
  </tr>
</table>

---

## 🏗️ 架构分层与数据流

```mermaid
flowchart TB
    subgraph L3["应用运行时 · 仿真验证 · 自动化门禁"]
        Tokio["windlord-tokio<br/>AsyncRead/AsyncWrite · windlord-udp"]
        Netsim["windlord-netsim<br/>29-Case WAN Emulator · SIMD Bench · 1 GiB Torture"]
        Xtask["xtask<br/>fmt · clippy · simd-matrix · check-nostd · check-ebpf"]
    end

    subgraph L2["协议栈 · HTTP/3 适配 · 内核态模块"]
        Proto["windlord-proto<br/>Sans-IO SSCP (30B Header · 2048-bit SACK · FIFO Wheel)"]
        Quinn["windlord-quinn<br/>quinn-proto Controller · H3CongestionAlgo · Telemetry"]
        Ebpf["ebpf/bpf_tcp_sscp_prob.bpf.c<br/>Linux CO-RE BTF tcp_congestion_ops (104B)"]
    end

    subgraph L1["零浮点核心 · 多指令集硬件抽象"]
        Prob["windlord-prob (Pure #![no_std] · Zero-FPU)<br/>104B ProbEngine · 16B BudgetPacer · Cubic · Aimd"]
        Simd["windlord-simd (6-ISA Dispatch)<br/>cksum · sack · rack_soa · demux · prob_batch · reasm"]
    end

    Tokio --> Proto
    Netsim --> Proto
    Netsim --> Simd
    Proto --> Prob
    Proto --> Simd
    Quinn --> Prob
    Ebpf -. "1:1 104B Layout Mirror" .- Prob
    Xtask -. "CI Gates" .- L2
    Xtask -. "Zero-FPU & ISA Matrix" .- L1
```

---

## 📊 实测基准与质量门禁

完整测试方法、全部 29 条真实 WAN 轨迹数据及根因修复记录见 [docs/BENCHMARK_REPORT.zh-CN.md](docs/BENCHMARK_REPORT.zh-CN.md)。

### 1. 工程与正确性门禁

| 验证项 | 状态 | 关键指标 / 说明 |
| :--- | :---: | :--- |
| **`ProbEngine` 内存布局** | PASS | `size_of::<ProbEngine>() == 104`、`align == 8`，精确适配 MCU SRAM 与 Linux `ICSK_CA_PRIV_SIZE` |
| **`BudgetPacer` 内存布局** | PASS | `size_of::<BudgetPacer>() == 16`、`align == 8`，零动态分配 |
| **零浮点（Zero-FPU）汇编门禁** | PASS | `x86_64` + `aarch64-unknown-linux-musl` `no_std` 通过；`2,123 bytes` 汇编零 `xmm`/`ymm`/`zmm`/浮点指令 |
| **6 档 ISA SIMD 矩阵测试** | PASS | `Scalar` / `Neon` / `Sse42` / `Avx2` / `Avx512Bw` / `Avx512Icelake` 全算子与标量位精确一致 |
| **差分轨迹精度** | PASS | 定点 `ProbEngine` 对比精确 `f32`/`f64` C 参考实现，全轨迹最大相对 `cwnd` 误差 **`< 0.5%`** |
| **`1 GiB` 有损端到端完整性压测** | PASS | `0.1%` 随机丢包（注入 `803` 个），耗时 `43.99 s`，SHA-256 端到端位精确一致，零池/定时器泄漏 |
| **Linux CO-RE eBPF 模块** | PASS | `ebpf/bpf_tcp_sscp_prob.bpf.c` 通过 `clang -target bpf` BTF `struct_ops` 编译验证 |
| **安全与代码规范门禁** | PASS | 除 `windlord-simd` 外全工作区 `#![forbid(unsafe_code)]`，`unwrap_used`/`expect_used = "deny"` |

### 2. SIMD 微基准（`x86_64`，`AVX2` vs `SSE4.2` vs `Scalar`）

| 算子 | Scalar | SSE4.2 | AVX2 | AVX2 vs Scalar 加速比 |
| :--- | ---: | ---: | ---: | ---: |
| `cksum(1460B)` | `114.22 ns/pkt` (`12.78 GB/s`) | `88.31 ns/pkt` (`16.53 GB/s`) | **`31.55 ns/pkt` (`46.28 GB/s`)** | **`3.62×`** |
| `rack_scan(512)` | `981.72 ns/op` | `952.19 ns/op` | **`304.80 ns/op`** | **`3.22×`** |
| `sack_diff(64w)` | `43.72 ns/op` | `37.36 ns/op` | **`16.32 ns/op`** | **`2.68×`** |
| `reasm64` | `9.62 ns/op` | `11.24 ns/op` | **`5.59 ns/op`** | **`1.72×`** |

> 说明：极小切片算子 `demux32`（Scalar `1.11 ns/op` vs AVX2 `3.70 ns/op`）与 `prob_batch(64)`（Scalar `18.08 ns/op` vs AVX2 `24.26 ns/op`）受间接分派或编译器自动向量化影响，因此热路径不会盲目强制宽向量化。

### 3. 29 例真实 WAN 数据集代表场景对比（Rust `PROB` vs `CUBIC` vs `AIMD`）

运行参数：`MTU = 1280`、`SSCP_TICK_SCALE = 10`（`100 µs/tick`）、`CWND_WIN_MAX = 64 MiB`（节选 10 条代表轨迹）：

| 场景 ID | 特征 | Rust `PROB`（吞吐 / 延迟 / 放大 / 公平） | Rust `CUBIC` | Rust `AIMD` |
| :--- | :--- | :--- | ---: | ---: |
| `R01_clean_5g` | 净网 5G | **`83.54M`** (`q95=31.9 ms`, `w=1.072×`, `J=1.000`) | `93.43M` (`q95=244.4 ms`) | `93.33M` |
| `R14_home_wifi_ripple` | 家用 Wi-Fi 抖动 | **`43.23M`** (`q95=1.4 ms`, `w=1.105×`, `J=1.000`) | `0.37M` | `0.29M` |
| `R24_subpoisson_7pct` | 7% 亚泊松丢包 | **`75.97M`** (`q95=32.6 ms`, `w=1.186×`, `J=1.000`) | `0.18M` | `0.15M` |
| `R26_peak_9pct` | 9% 晚高峰丢包 | **`72.33M`** (`q95=33.4 ms`, `w=1.208×`, `J=1.000`) | `0.15M` | `0.13M` |
| `R40_predawn_lowjitter_21pct` | 21% 低抖动高丢包 | **`84.03M`** (`q95=31.0 ms`, `w=1.460×`, `J=1.000`) | `0.08M` | `0.07M` |
| `R44_office_wifi_iid14pct` | 14% 独立随机丢包 | **`84.88M`** (`q95=37.0 ms`, `w=1.237×`, `J=1.000`) | `0.14M` | `0.12M` |
| `P2_policer_2F_30M` | 30M 双流令牌桶限速 | **`26.31M`** (`q95=0.0 ms`, `w=1.149×`, `J=0.992`) | `24.66M` | `21.13M` |
| `S1_shallow_8ms_2F` | 8 ms 浅缓冲双流 | **`44.48M`** (`q95=7.9 ms`, `w=1.150×`, `J=0.996`) | `42.21M` | `37.18M` |
| `M1_mixed_fct_R14` | 混合短流 FCT | **`68.68M`** (`J=0.995`, `p95=3653 ms`, `50/50`) | `3.01M` | `2.40M` |
| `M2_16f_conv_R14` | 16 流收敛 | **`108.18M`** (`q95=43.9 ms`, `w=1.101×`, `J=0.986`) | `7.17M` | `5.76M` |

<details>
<summary><b>🔗 查看 C <code>sscp_udp</code> ↔ Rust <code>windlord-udp</code> 跨语言实网/弱网互通结果</b></summary>

双方共用 `30B` 大端协议头、原生字节序 RFC 1071 校验和及 `6 + 4*N` 字节 SACK 扩展，以 FNV-1a 64 位摘要校验数据完整性：

| # | 测试场景 | 方向 / 参数 | 结果 | 关键观测 |
| :---: | :--- | :--- | :---: | :--- |
| 1 | 净网单流 `100 MiB` | `C A → Rust B` (`prob`) | PASS | `checksum=37847ed4529e459e`，`782 ms`（`~1.07 Gbps`） |
| 2 | 净网单流 `100 MiB` | `Rust A → C B` (`prob`) | PASS | `checksum=37847ed4529e459e` |
| 3 | 双流并发公平性 | `C A → Rust B` (`prob-prob`, `3.0s`) | PASS | `777.27 + 777.27 Mbps`，**`Jain = 1.000000000`** |
| 4 | 弱网单流 `100 MiB` | `C A → Proxy(80M, 20ms, 1% loss, 0.5% reorder) → Rust B` | PASS | `11.78 s`，`wire_amp = 1.032×` |
| 5 | 弱网单流 `100 MiB` | `Rust A → Proxy(80M, 20ms, 1% loss, 0.5% reorder) → C B` | PASS | `checksum=37847ed4529e459e` |

</details>

---

## 📦 包与模块结构（单包 `windlord`）

| 模块 / Crate | `no_std` | 安全约束 | 核心职责 |
| :--- | :---: | :--- | :--- |
| **`src/simd/`** (`feature = "simd"`) | ✅（`std` 可选） | `#![forbid(unsafe_op_in_unsafe_fn)]` | 6 档 ISA 动态派发与 6 个热路径向量算子（`cksum`, `sack`, `rack_soa`, `demux`, `prob_batch`, `reasm`） |
| **`src/prob/`**（默认始终编译） | ✅ 纯 `#![no_std]` | `#[forbid(unsafe_code)]` | `104B` `ProbEngine`、`16B` `BudgetPacer`、纯整数 `CubicEngine` (RFC 9438) 与 `AimdEngine`（零 FPU） |
| **`src/proto/`** (`feature = "proto"`) | ✅（`alloc`/`std` 可选） | `#[forbid(unsafe_code)]` | Sans-IO 线缆兼容 `SSCP` 协议栈（`30B` 头、`2048-bit` SACK、`SendWindowSoA`、`RecvAssembler`、4 级 64 叉 FIFO 时间轮、`StaticSlab` / `ArenaPool`） |
| **`src/quinn.rs`** (`feature = "quinn"`) | `std` | `#[forbid(unsafe_code)]` | 零业务耦合 `quinn-proto 0.11` `Controller` / `ControllerFactory` 适配器、`H3TransportOptions` 与无锁遥测 |
| **`src/tokio.rs`** (`feature = "tokio"`) | `std` | `#[forbid(unsafe_code)]` | Tokio 异步 UDP 运行时（`AsyncRead + AsyncWrite`）、弱网损伤代理与 C 兼容 `windlord-udp` CLI |
| **`crates/windlord-netsim`** | `std` | `#![forbid(unsafe_code)]` | 1:1 `netsim.h` WAN 仿真器、29 例真实轨迹基准运行器、SIMD 微基准与 `1 GiB` 完整性压测 |
| **`crates/xtask`** | `std` | `#![forbid(unsafe_code)]` | 自动化 CI 门禁：`fmt`、`simd-matrix`、`check-nostd`、`check-ebpf`、`bench-wan`、`ci` |
| **`ebpf/`** | Linux CO-RE BTF | Verifier-ready | `bpf_tcp_sscp_prob.bpf.c`（`struct_ops` `tcp_congestion_ops`，精确 `104B` `icsk_ca_priv` 布局） |

---

## 🚀 快速上手

### 1. 在 `quinn` / HTTP/3 中启用 `SSCP-PROB` 拥塞控制

```rust
use std::sync::Arc;
use windlord::quinn::{
    build_controller_factory_with_telemetry, DEFAULT_H3_MAX_WINDOW_BYTES,
    H3CongestionAlgo, H3TransportOptions, ProbTelemetryCollector,
};

let telemetry = Arc::new(ProbTelemetryCollector::new());
let factory = build_controller_factory_with_telemetry(
    H3TransportOptions {
        congestion: H3CongestionAlgo::Prob,
        max_window_bytes: DEFAULT_H3_MAX_WINDOW_BYTES, // 32 MiB
    },
    Some(Arc::clone(&telemetry)),
);

// 挂载到 quinn::TransportConfig::congestion_controller_factory(factory)
let snap = telemetry.snapshot();
let _policer_bps = snap.policer_ratio_bps();
```

### 2. 在 `#![no_std]` 环境中直接使用 `104B` `ProbEngine`

```rust
use core::mem::size_of;
use windlord::prob::{BudgetPacer, ProbControlCore, ProbEngine, ProbParams, RttSnapshot};

assert_eq!(size_of::<ProbEngine>(), 104);
assert_eq!(size_of::<BudgetPacer>(), 16);

let params = ProbParams::UDP_DEFAULT;
let mut engine = ProbEngine::new(params);
let mut pacer = BudgetPacer::new(0);
let snap = RttSnapshot::default();

// 在 ACK 回调中推进零浮点拥塞窗口与 Pacer 增益
ProbControlCore::on_ack(&mut engine, &mut pacer, params, snap, 1430);
```

### 3. 常用验证与基准命令

```bash
# 全量 CI 门禁：clippy + 工作区测试 + simd-matrix + check-nostd（零浮点汇编）+ check-ebpf
cargo xtask ci

# 分项门禁
cargo xtask check-nostd     # x86_64 + aarch64-unknown-linux-musl no_std 与零浮点检查
cargo xtask simd-matrix     # 6 档 ISA SIMD 位精确矩阵验证
cargo xtask check-ebpf      # Linux CO-RE BTF struct_ops 编译验证

# 性能与稳定性压测
cargo run --release -p windlord-netsim --bin windlord-bench -- simd-bench
cargo run --release -p windlord-netsim --bin windlord-bench -- torture-1gib
cargo xtask bench-wan       # 对齐 ../SSCP/test/wan_baseline/traces 运行 29 例真实 WAN 基准
```

---

## 📚 文档与致谢

- 架构设计与演进方案：[docs/ARCHITECTURE_PLAN.zh-CN.md](docs/ARCHITECTURE_PLAN.zh-CN.md)
- 完整基准测试与互通报告：[docs/BENCHMARK_REPORT.zh-CN.md](docs/BENCHMARK_REPORT.zh-CN.md)
- 致谢：协议规范与 `SSCP-PROB` 算法思想源自上游开源项目 [Jormungendr/SSCP](https://github.com/Jormungendr/SSCP)。

> **Scope note**：Windlord 是独立开源传输引擎仓库，不包含特定业务服务集成代码。

---

## 📄 License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) © 2026 NozdormuCDN Contributors
