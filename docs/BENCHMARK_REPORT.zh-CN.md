# Windlord 基准测试与跨语言互通报告

本文记录 **Windlord**（纯 Rust、`#![no_std]` 友好、多指令集 SIMD 加速的 `SSCP` + `104-Byte` 纯定点 `SSCP-PROB` 重构实现）的完整验证结果，包括 CI 门禁、SIMD 微基准、`1 GiB` 有损完整性压测、C `sscp_udp` ↔ Rust `windlord-udp` 跨语言互通，以及 29 例真实跨洋/蜂窝/Wi-Fi WAN 与合成队列基准对比。

---

## 1. 核心指标与门禁总览

| 验证项 | 结果 | 关键指标 / 说明 |
| :--- | :---: | :--- |
| **`ProbEngine` 内存布局** | PASS | `size_of::<ProbEngine>() == 104`、`align == 8`，精确适配 MCU SRAM 与 Linux `ICSK_CA_PRIV_SIZE` |
| **`BudgetPacer` 内存布局** | PASS | `size_of::<BudgetPacer>() == 16`、`align == 8`，零动态分配 |
| **零浮点（Zero-FPU）汇编门禁** | PASS | `cargo xtask check-nostd` 通过（`x86_64` + `aarch64-unknown-linux-musl` + `2123 bytes asm` 零 `xmm`/`ymm`/`zmm`/`float` 指令） |
| **多指令集 SIMD 矩阵测试** | PASS | `Scalar` / `Neon` / `Sse42` / `Avx2` / `Avx512Bw` / `Avx512Icelake` 结果与标量位精确一致 |
| **差分轨迹精度** | PASS | 定点 `ProbEngine` 对比精确 `f32`/`f64` C 参考实现，全轨迹最大相对 `cwnd` 误差 `< 0.5%` |
| **安全约束** | PASS | 除 `windlord-simd` 外全工作区 `#![forbid(unsafe_code)]`，`unwrap_used`/`expect_used = "deny"`，`windlord-simd` 开启 `#![forbid(unsafe_op_in_unsafe_fn)]` |
| **Linux CO-RE eBPF 模块** | PASS | `ebpf/bpf_tcp_sscp_prob.bpf.c` 通过 `clang -target bpf` BTF `struct_ops` 编译验证（`_Static_assert(sizeof == 104)`） |
| **`quinn-proto` 零耦合适配** | PASS | `windlord-quinn` 封装 `quinn-proto 0.11.19` `Controller` / `ControllerFactory` 单元测试通过 |
| **Clippy / 格式 / 全量单测** | PASS | `cargo fmt --all -- --check`、`cargo clippy --offline --workspace --all-targets -- -D warnings` 0 警告，全部工作区测试通过（含 4 级 64 叉 FIFO 时间轮测试） |

---

## 2. SIMD 微基准（`x86_64`, `Avx2` vs `Sse42` vs `Scalar`）

命令：`target/release/windlord-bench simd-bench`

| 算子 | Scalar | SSE4.2 | AVX2 | AVX2 vs Scalar 加速比 |
| :--- | ---: | ---: | ---: | ---: |
| `cksum(1460B)` | `114.22 ns/pkt` (`12.78 GB/s`) | `88.31 ns/pkt` (`16.53 GB/s`) | **`31.55 ns/pkt` (`46.28 GB/s`)** | **`3.62×`** |
| `sack_diff(64w)` | `43.72 ns/op` | `37.36 ns/op` | **`16.32 ns/op`** | **`2.68×`** |
| `rack_scan(512)` | `981.72 ns/op` | `952.19 ns/op` | **`304.80 ns/op`** | **`3.22×`** |
| `reasm64` | `9.62 ns/op` | `11.24 ns/op` | **`5.59 ns/op`** | **`1.72×`** |
| `demux32` | **`1.11 ns/op`** | `4.80 ns/op` | `3.70 ns/op` | `0.30×`（单组 32 槽受函数分派开销主导） |
| `prob_batch(64)` | **`18.08 ns/op`** | `19.92 ns/op` | `24.26 ns/op` | `0.75×`（64 元素小切片已被编译器自动向量化） |

---

## 3. `1 GiB` 有损端到端完整性压测

命令：`target/release/windlord-bench torture-1gib`

- 参数：`loss_ppm = 1000`（`0.1%` 随机丢包），累计注入丢包 `803` 个
- 耗时：`43.99 s`
- 端到端 SHA-256：`9ee6fcabdabb0f110ad506c192b5c43917b7a68bb0e5b6542d7dc2beca7f917c`（发送端与接收端完全一致）
- 资源检查：零未释放内存池槽位、零泄漏定时器

---

## 4. C `sscp_udp` ↔ Rust `windlord-udp` 跨语言实网/弱网 UDP 互通

双方使用完全相同的 `30B` 大端协议头、原生字节序 RFC 1071 校验和以及 `6 + 4*N` 字节 SACK 扩展，数据完整性以 FNV-1a 64 位摘要校验。

| # | 测试场景 | 参数 / 方向 | 结果 | 关键观测 |
| :---: | :--- | :--- | :---: | :--- |
| 1 | 净网单流 `100 MiB` | `C A → Rust B` (`prob`) | PASS | `checksum=37847ed4529e459e`，`782 ms`（`~1.07 Gbps`） |
| 2 | 净网单流 `100 MiB` | `Rust A → C B` (`prob`) | PASS | `checksum=37847ed4529e459e` |
| 3 | 双流并发公平性 | `C A → Rust B` (`prob-prob`, `3.0s`) | PASS | `777.27 + 777.27 Mbps`，**`Jain = 1.000000000`** |
| 4 | 弱网单流 `100 MiB` | `C A → Proxy(80M, 20ms RTT, 1% loss, 0.5% reorder) → Rust B` (`prob`) | PASS | `checksum=37847ed4529e459e`，`11.78 s`，`wire_amp = 1.032×` |
| 5 | 弱网单流 `100 MiB` | `Rust A → Proxy(80M, 20ms RTT, 1% loss, 0.5% reorder) → C B` (`prob`) | PASS | `checksum=37847ed4529e459e`（审计修复后已复测通过） |

---

## 5. 29 例真实 WAN 黄金数据集基准对比（C `SSCP` vs Rust `windlord`）

运行参数：`MTU = 1280`、`SSCP_TICK_SCALE = 10`（`100 µs/tick`）、`CWND_WIN_MAX = 64 MiB`，共 `29 × 3 = 87` 组实验。

- **C `wan_bench`** 耗时：`92.1 s`（8 并发）
- **Rust `windlord-bench`** 耗时：`140.5 s`（8 并发；经 4 级 64 叉 FIFO 时间轮 + Form B 25-RTT 窗口修正后由 `179.8 s` 优化至 `140.5 s`）

| 场景 ID | C `PROB` | Rust `PROB` | C `CUBIC` | Rust `CUBIC` | C `AIMD` | Rust `AIMD` |
| :--- | :--- | :--- | :--- | :--- | ---: | ---: |
| `R01_clean_5g` | `84.29M` (q95=31.8, w=1.072x, J=1.000) | `83.54M` (q95=31.9, w=1.072x, J=1.000) | `93.43M` (q95=244.4) | `93.43M` (q95=244.4) | `93.33M` | `93.33M` |
| `R19_phone_morning` | `83.45M` (q95=29.8, w=1.072x, J=1.000) | `83.39M` (q95=28.6, w=1.072x, J=1.000) | `75.44M` (q95=239.0) | `75.45M` (q95=239.2) | `17.15M` | `17.15M` |
| `R14_home_wifi_ripple` | `43.72M` (q95=0.2, w=1.109x, J=1.000) | `43.23M` (q95=1.4, w=1.105x, J=1.000) | `0.35M` (q95=0.0) | `0.37M` (q95=0.0) | `0.29M` | `0.29M` |
| `R24_subpoisson_7pct` | `77.69M` (q95=36.0, w=1.185x, J=1.000) | `75.97M` (q95=32.6, w=1.186x, J=1.000) | `0.18M` (q95=0.0) | `0.18M` (q95=0.0) | `0.15M` | `0.15M` |
| `R32_usb_subpoisson_7pct` | `77.62M` (q95=24.0, w=1.175x, J=1.000) | `76.79M` (q95=24.7, w=1.176x, J=1.000) | `0.17M` (q95=0.0) | `0.17M` (q95=0.0) | `0.15M` | `0.15M` |
| `R26_peak_9pct` | `71.68M` (q95=31.2, w=1.209x, J=1.000) | `72.33M` (q95=33.4, w=1.208x, J=1.000) | `0.15M` (q95=0.0) | `0.15M` (q95=0.0) | `0.13M` | `0.13M` |
| `R08_office_wifi_peak` | `22.29M` (q95=0.1, w=1.200x, J=1.000) | `22.22M` (q95=0.1, w=1.203x, J=1.000) | `0.15M` (q95=0.0) | `0.14M` (q95=0.0) | `0.12M` | `0.12M` |
| `R07_usb_peak` | `80.75M` (q95=41.6, w=1.179x, J=1.000) | `81.34M` (q95=47.0, w=1.180x, J=1.000) | `0.18M` (q95=0.0) | `0.17M` (q95=0.0) | `0.15M` | `0.15M` |
| `R17_2000_step_onset` | `0.64M` (q95=0.0, w=1.645x, J=1.000) | `0.72M` (q95=0.0, w=1.659x, J=1.000) | `0.57M` (q95=0.0) | `0.48M` (q95=0.0) | `4.75M` | `4.40M` |
| `R21_2300_step_off` | `0.12M` (q95=0.0, w=1.327x, J=1.000) | `0.44M` (q95=0.0, w=1.261x, J=1.000) | `0.06M` (q95=0.0) | `0.06M` (q95=0.0) | `0.05M` | `0.05M` |
| `R38_home_wifi_stepoff` | `39.77M` (q95=22.1, w=1.072x, J=1.000) | `39.92M` (q95=22.2, w=1.072x, J=1.000) | `46.20M` (q95=232.9) | `46.20M` (q95=232.9) | `6.12M` | `6.12M` |
| `R39_overnight_tier2_to_1` | `0.05M` (q95=0.0, w=1.922x, J=1.000) | `0.05M` (q95=0.0, w=1.909x, J=1.000) | `0.03M` (q95=0.0) | `0.03M` (q95=0.0) | `0.03M` | `0.03M` |
| `R55_inverse_step_onset` | `38.87M` (q95=24.2, w=1.139x, J=1.000) | `39.69M` (q95=26.9, w=1.138x, J=1.000) | `0.16M` (q95=0.0) | `0.16M` (q95=0.0) | `0.16M` | `0.16M` |
| `R57_tier1_to_tier2_61pct` | `0.74M` (q95=0.0, w=1.754x, J=1.000) | `0.37M` (q95=0.0, w=1.742x, J=1.000) | `0.03M` (q95=0.0) | `0.03M` (q95=0.0) | `0.03M` | `0.03M` |
| `R40_predawn_lowjitter_21pct` | `83.56M` (q95=28.5, w=1.459x, J=1.000) | `84.03M` (q95=31.0, w=1.460x, J=1.000) | `0.08M` (q95=0.0) | `0.08M` (q95=0.0) | `0.07M` | `0.07M` |
| `R25_usb_1s_bloat` | `0.67M` (q95=0.0, w=1.186x, J=1.000) | `0.61M` (q95=0.0, w=1.180x, J=1.000) | `0.53M` (q95=0.0) | `0.54M` (q95=0.0) | `0.22M` | `0.22M` |
| `R43_office_wifi_ul_burst` | `22.67M` (q95=0.1, w=1.075x, J=1.000) | `23.08M` (q95=0.1, w=1.075x, J=1.000) | `12.84M` (q95=27.1) | `13.84M` (q95=23.4) | `1.30M` | `1.30M` |
| `R44_office_wifi_iid14pct` | `85.49M` (q95=37.7, w=1.241x, J=1.000) | `84.88M` (q95=37.0, w=1.237x, J=1.000) | `0.14M` (q95=0.0) | `0.14M` (q95=0.0) | `0.12M` | `0.12M` |
| `R46_office_wifi_peak10pct` | `62.04M` (q95=30.6, w=1.203x, J=1.000) | `60.30M` (q95=26.4, w=1.197x, J=1.000) | `0.19M` (q95=0.0) | `0.19M` (q95=0.0) | `0.15M` | `0.15M` |
| `R61_bipkt_overnight_blk9s` | `73.14M` (q95=23.0, w=1.336x, J=1.000) | `74.31M` (q95=29.8, w=1.336x, J=1.000) | `0.10M` (q95=0.0) | `0.10M` (q95=0.0) | `0.09M` | `0.09M` |
| `R63_bipkt_peak_ge24ms` | `19.32M` (q95=0.1, w=1.179x, J=1.000) | `21.02M` (q95=0.1, w=1.177x, J=1.000) | `0.21M` (q95=0.0) | `0.22M` (q95=0.0) | `0.17M` | `0.17M` |
| `R64_bipkt_tier1_to_2_exc` | `1.49M` (q95=0.0, w=1.567x, J=1.000) | `1.51M` (q95=0.0, w=1.564x, J=1.000) | `0.04M` (q95=0.0) | `0.04M` (q95=0.0) | `0.04M` | `0.04M` |
| `R67_bipkt_midnight_ge14ms` | `14.62M` (q95=0.1, w=1.184x, J=1.000) | `16.26M` (q95=0.1, w=1.183x, J=1.000) | `0.16M` (q95=0.0) | `0.15M` (q95=0.0) | `0.13M` | `0.13M` |
| `R69_bipkt_clean_ul_blk3s` | `70.84M` (q95=28.7, w=1.074x, J=1.000) | `69.80M` (q95=27.2, w=1.075x, J=1.000) | `82.02M` (q95=233.4) | `82.01M` (q95=233.1) | `53.44M` | `53.42M` |
| `P1_policer_1F_30M` | `25.47M` (q95=0.0, w=1.132x, J=1.000) | `25.47M` (q95=0.0, w=1.137x, J=1.000) | `24.57M` (q95=0.0) | `24.57M` (q95=0.0) | `20.83M` | `20.83M` |
| `P2_policer_2F_30M` | `26.49M` (q95=0.0, w=1.164x, J=1.000) | `26.31M` (q95=0.0, w=1.149x, J=0.992) | `24.51M` (q95=0.0) | `24.66M` (q95=0.0) | `21.13M` | `21.13M` |
| `S1_shallow_8ms_2F` | `44.85M` (q95=7.9, w=1.151x, J=0.998) | `44.48M` (q95=7.9, w=1.150x, J=0.996) | `41.86M` (q95=6.4) | `42.21M` (q95=6.5) | `37.18M` | `37.18M` |
| `M1_mixed_fct_R14` | `69.36M` (J=0.994, p95=4025ms, 50/50) | `68.68M` (J=0.995, p95=3653ms, 50/50) | `2.98M` | `3.01M` | `2.42M` | `2.40M` |
| `M2_16f_conv_R14` | `111.82M` (q95=50.1, w=1.100x, J=0.980) | `108.18M` (q95=43.9, w=1.101x, J=0.986) | `6.95M` (q95=0.1) | `7.17M` (q95=0.1) | `5.86M` | `5.76M` |

---

## 6. 关键根因修复记录

1. **Form B 25-RTT 窗口截断（`R01` `q95` `179.7ms → 31.9ms`）**：早期 `FORM_B_MAX_SAMPLES = 4095` 在高带宽场景下不到 1 秒即强制提交 `adapt_commit`，导致相位滞后的 `cov(F, R) <= 0` 并拉大 `span_ms`。改为在 `ProbEngine::tick_shift: u8` 中打包双 4 位动态移位（低 4 位 `r_shift`、高 4 位 `f_shift`），在保持 `104 Bytes` 不变的前提下将安全窗口扩至 `65535` 样本，完整对齐 C 的 25-RTT 统计窗口；同步镜像至 `ebpf/bpf_tcp_sscp_prob.bpf.c`。
2. **时间轮 LIFO 饥饿（`P2` Jain `0.536 → 0.992`，`S1` Jain `0.514 → 0.996`）**：替换为 4 级 64 叉基数位图 FIFO 时间轮（`heads` + `tails`），消除同 tick 多流定时器 LIFO 抢占饥饿，并同步将 `netsim.rs` 的 `enforce_fifo_order` 修正为 `true` 及改为即时 `wheel.send`。
3. **审计问题清零**：补齐 `RecvAssembler` 部分重叠与 `ooo_bytes` 记账、`Stream` `rcv_wnd`/`recv_mem_max` 流控与全量 RACK 回放、`enqueue` 回滚 `snd_pkt_seq`、`tick_scale.max(1)` 防除零、`MAX_MTU_BUF = 9216`，以及 `WindlordStream::poll_write`/`poll_shutdown` 丢失唤醒修复与代理非负延迟钳位。
