# Windlord 架构设计与多指令集 SIMD 优化开发方案

> **文档状态**：Draft v1.0  
> **日期**：2026-12-26  
> **目标仓库**：`/home/ric/dev/NozdormuCDN/windlord`（独立仓库，Rust Edition 2024，MIT License）  
> **参考基线**：协议与算法参考 [SSCP](file:///home/ric/dev/NozdormuCDN/SSCP/sscp.c)（`03b38fd`）；多指令集 SIMD 分发与安全隔离参考 [dredge](file:///home/ric/dev/NozdormuCDN/dredge/crates/dredge-simd/src/lib.rs)  
> **范围边界**：本方案覆盖 **完整 `SSCP` 可靠 UDP 流传输协议栈 + `104-Byte` 纯定点 `SSCP-PROB` 拥塞控制与预算 Pacer + 全链路多指令集 SIMD 加速 + 确定性跨洋 WAN 仿真器 + Tokio 异步运行时**。**本轮开发任务严格独立于 `Nozdormu` 各仓库，不包含任何向 `nozdormu-*` 集成的工作。**

---

## 一、 项目定位与五大工程红线（Invariants）

**Windlord** 是对 C 语言 [SSCP](file:///home/ric/dev/NozdormuCDN/SSCP/sscp.h) 协议栈与 `SSCP-PROB` 拥塞控制算法的 100% 纯 Rust 现代化重构：在保持线上报文格式 100% 字节级兼容的同时，彻底消除原版 C 代码对 `<math.h>` 浮点单元（FPU）的依赖，并用面向缓存行对齐的 **SoA（Structure-of-Arrays）环形窗口 + 多指令集 SIMD 向量核 + 位图分层时间轮** 全面取代原版的双向链表（`list_node`）、指针拉链哈希表（`hashmap.c`）与红黑树（`rbtree.c`）。

1. **线格式 100% 兼容原版 C `SSCP`**  
   严格兼容 30 字节大端 `sscp_hdr`、最多 64-word（`256 Bytes` / `2048-bit`）`sscp_sack_ext` 选择性确认位图、RFC 1071 16-bit 反码校验和及 1-RTT / 0-RTT Cookie 握手状态机，可直接与原版 C `sscp_udp` 跨进程互通。
2. **对标 `dredge` 的零 C FFI 与 `unsafe` 硬件隔离边界**  
   - 零外部 C/C++ 运行时库、零 `*-sys` 绑定；
   - **仅 `windlord-simd` 一个底层硬件抽象 crate** 允许在 `#![forbid(unsafe_op_in_unsafe_fn)]` 门禁下封装 SIMD 内建指令，且所有公开入口必须经 `effective_simd_level` 运行期特征钳位；
   - 其余所有算法、协议、仿真与异步运行时 crate（`windlord-prob`、`windlord-proto`、`windlord-netsim`、`windlord-tokio`、`xtask`）一律强制 `#![forbid(unsafe_code)]`、`unwrap_used = "deny"`、`expect_used = "deny"`。
3. **`ProbEngine <= 104 Bytes` 硬尺寸契约**  
   编译期静态断言 `core::mem::size_of::<ProbEngine>() == 104`（`align = 8`，零填充空洞）：既可在 `20 KB` SRAM 单片机（如无 FPU 的 Cortex-M3 `STM32F103C8T6`）上并发承载数十条流，也天然契合 Linux 内核 `ICSK_CA_PRIV_SIZE`（`104 Bytes`）零附加存储上限。
4. **核心层零浮点（Zero-FPU）与跨架构 Bit-for-Bit 确定性**  
   `windlord-prob` 与 `windlord-proto` 为 `#![no_std]` 纯整数/定点实现；CI 强制交叉编译 `thumbv7m-none-eabi` 并扫描符号表，确保零 `__aeabi_f*` / `__aeabi_d*` 软浮点调用。
5. **29 用例真实跨洋 WAN 黄金基准门禁**  
   完整复刻 `SSCP/test/wan_baseline/traces` 29 个真实跨洋与限速场景，要求 `PROB` 在吞吐（`goodput_mbps`）、排队尾延迟（`q95_ms`）、重传放大（`wire_amp`）、多流公平性（`jain`）及短流完成时间（`fct_p50`）上与原版 C `SSCP` 偏差 `<= ±1.5%`（或更优）。

---

## 二、 Workspace 分层架构设计（参考 `dredge`）

```mermaid
flowchart LR
    SIMD["windlord-simd<br/>#![no_std] · runtime/compile-time ISA<br/>SSE4.2 · AVX2 · AVX-512BW/VBMI/VPOPCNT · NEON · Scalar"]
    PROB["windlord-prob<br/>#![no_std] · zero-alloc · zero-FPU<br/>104B ProbEngine · 16B BudgetPacer · Cubic · Aimd"]
    PROTO["windlord-proto<br/>#![no_std] (+ optional alloc) · Sans-IO<br/>30B Header · 2048b SACK · SendWindowSoA<br/>RACK-TLP · SimdStreamTable · BitmapTimerWheel"]
    NETSIM["windlord-netsim<br/>std · Deterministic WAN Emulator<br/>SplitMix64 · CTMC-GE · FIFO/Policer · 29-Case Runner"]
    TOKIO["windlord-tokio<br/>std · Async UDP Endpoint<br/>AsyncRead/AsyncWrite · Batch I/O · windlord-udp CLI"]

    SIMD --> PROB
    SIMD --> PROTO
    PROB --> PROTO
    PROTO --> NETSIM
    PROTO --> TOKIO
```

| Crate | `no_std` | 安全属性 | 核心职责 |
| :--- | :---: | :---: | :--- |
| **`crates/windlord-simd`** | 支持（可选 `std` 缓存探测） | `#![forbid(unsafe_op_in_unsafe_fn)]` | 复用 [dredge-simd/src/platform.rs](file:///home/ric/dev/NozdormuCDN/dredge/crates/dredge-simd/src/platform.rs) 范式的 `Platform` / `Arch` / `SimdLevel` 运行期探测与钳位器，以及 6 大协议/算法热路径向量加速核 |
| **`crates/windlord-prob`** | 纯 `#![no_std]`（零 `alloc`） | `#![forbid(unsafe_code)]` | 通用控制算子 **`ProbControlCore`**（传输/存储无关的 Form B + 边际导数 $K$ + Schmitt 迟滞）、`104B` 纯定点 `ProbEngine`、`16B` 预测预算 `BudgetPacer`（`sscp_bp`）、可插拔 `CongestionOps` Trait，以及对标用的纯定点 `CubicEngine`（RFC 9438 + HyStart）与 `AimdEngine` |
| **`crates/windlord-quinn`** | `std`（可选独立适配 crate） | `#![forbid(unsafe_code)]` | 基于 `windlord-prob` 的纯三方 `quinn-proto::congestion::Controller` 通用适配器（100% 零业务耦合，仅依赖上游 `quinn-proto`） |
| **`ebpf/`** | Linux CO-RE BTF（内核态资产） | BPF Verifier 校验 | 同源纯定点 `bpf_tcp_sscp_prob.bpf.c`（`SEC("struct_ops") tcp_congestion_ops`，直接复用 `104B` `icsk_ca_priv` 内存布局与 `Q16` 查表/`isqrt` 算子，零外部 `.ko` 依赖） |
| **`crates/windlord-proto`** | `#![no_std]`（可选 `alloc`） | `#![forbid(unsafe_code)]` | Sans-IO 完整 `SSCP` 协议引擎：线格式编解码、`SendWindowSoA`、RACK-TLP、SACK、1-RTT/0-RTT Cookie 握手、FIN/Persist/Keepalive、`SimdStreamTable`、`HierarchicalTimerWheel`、双模内存池 `PacketPool`（嵌入式 `StaticSlab<N>` / 服务端 `AlignedArena`） |
| **`crates/windlord-netsim`** | `std` | `#![forbid(unsafe_code)]` | 1:1 复刻 `netsim.h` 确定性链路仿真器、29 用例并行跑分器、JSON 回归对比器与 jPlot `.xpl` 轨迹导出器 |
| **`crates/windlord-tokio`** | `std` | `#![forbid(unsafe_code)]` | 基于 `tokio::net::UdpSocket` 的异步多流复用端点（实现 `AsyncRead + AsyncWrite`）及与 C 版 `sscp_udp` 参数兼容的 `windlord-udp` CLI |
| **`crates/xtask`** | `std` | `#![forbid(unsafe_code)]` | 工程自动化门禁：`fmt`、`ci`、`simd-matrix`（在同一台机器上逐级钳位测试 `Avx512Icelake -> Avx512Bw -> Avx2 -> Sse42 -> Scalar`）、`check-nostd`（Cortex-M3 零软浮点校验）、`bench-wan` |

---

## 三、 `104-Byte` 纯定点 `ProbEngine` 与 `BudgetPacer` 详细设计

### 3.1 `ProbEngine` 字节级精确内存布局（`size_of == 104, align == 8`）

通过对原版 `struct sscp_prob_ctx`（[SSCP/sscp.c](file:///home/ric/dev/NozdormuCDN/SSCP/sscp.c#L2719-L2758)）做两项等价代数消元，可在**零精度妥协、零位域拼接黑魔法**下将结构体严丝合缝压入 `104 Bytes`：
1. **消除冗余 4B `ssthresh`**：在 `SSCP-PROB` 中 `pc->ssthresh` 全生命周期仅取两个值——初始化时的 `CWND_WIN_MAX` 与首次进入 `DEC` 后的 `0`（[sscp.c:3075, 3164](file:///home/ric/dev/NozdormuCDN/SSCP/sscp.c#L3075)），等价于 `flags` 中的 1-bit `FLAG_IN_SLOW_START`。
2. **消除冗余 4B `gamma_q16` 与 4B `span_ms`**：`GAMMA_Q16 = -39859` 为不变量常数；而 `beta_q16 = round(53145 / span_ms)` 与 `span_ms` 严格双射（`span_ms_q16 = (53145 << 16) / beta_q16`，分辨率达 `15 ns`），仅存 `beta_q16: u32` 即可无损还原。

```rust
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ProbEngine {
    // --- 0..24 (3 × u64 = 24 Bytes): Form B 缩放精确整数二阶矩累加器 ---
    pub adapt_sum_f2: u64,        // ∑ F̃², F̃ = tx_inflight >> 8 (256B 单位, <= 2^20)
    pub adapt_sum_r2: u64,        // ∑ R̃², R̃ = rtt_ticks >> tick_shift (<= 2^20)
    pub adapt_sum_fr: u64,        // ∑ F̃·R̃ (N <= 4095 时最大累加 <= 2^52 << 2^64, 绝不溢出)

    // --- 24..80 (14 × u32 = 56 Bytes): 一阶矩、窗口与 32-bit 回绕时间戳 ---
    pub adapt_sum_f: u32,         // ∑ F̃ (N <= 4095 时 <= 2^32 - 1)
    pub adapt_sum_r: u32,         // ∑ R̃
    pub adapt_sum_r0: u32,        // ∑ R̃_base
    pub cwnd: u32,                // 当前拥塞窗口 (Bytes, 最大支持 4 GiB)
    pub w_fast: u32,              // 1/4-RTT 快速窗口均值 EMA (Bytes)
    pub w_slow: u32,              // 1/4-RTT 慢速窗口均值 EMA (Bytes)
    pub win_f_sum_scaled: u32,    // 当前丢包统计窗内 ∑(tx_inflight >> 6)
    pub p_diff2_ema_q32: u32,     // 相邻采样丢包率二阶差分冯·诺依曼噪声方差 (Q0.32)
    pub beta_q16: u32,            // 自适应延迟敏感度斜率 (Q16.16, 双射编码 span_ms)
    pub rtt_env_prev: u32,        // 上一包络窗最小 RTT (ticks)
    pub rtt_env_curr: u32,        // 当前包络窗最小 RTT (ticks)
    pub rtt_env_win_ts32: u32,    // 包络窗起始时间戳 (wrapping u32 ticks)
    pub dec_until_ts32: u32,      // 丢包触发 DEC 的 1-RTT 锁定截止时间戳
    pub adapt_next_ts32: u32,     // Form B 25-RTT 提交截止时间戳

    // --- 80..102 (11 × u16 = 22 Bytes): Q16 概率、分位数与窗口计数 ---
    pub p_q16: u16,               // 快速丢包率 EMA [0, 65535]
    pub p_ema_q16: u16,           // 慢速丢包率 EMA [0, 65535]
    pub last_p_q16: u16,          // 上一统计窗原始丢包率采样
    pub cong_q: u16,              // 综合拥塞概率 q = max(q_delay, q_loss, K)
    pub cong_q_ema: u16,          // 平滑拥塞概率 (供遥测与外部调度读取)
    pub cong_q_delay: u16,        // 纯延迟分量拥塞概率
    pub deliv_acc_segs: u16,      // 当前 1/4-RTT 窗内已确认段数累加
    pub lost_acc_segs: u16,       // 当前 1/4-RTT 窗内已丢包段数累加
    pub loss_wnd_segs: u16,       // 上一闭合统计窗总段数 N ∈ [8, 1024]
    pub win_f_cnt: u16,           // win_f_sum_scaled 采样计数
    pub adapt_n: u16,             // Form B 当前窗样本数 (达 4095 或满 25 RTT 自动提交)

    // --- 102..104 (2 × u8 = 2 Bytes): 状态位与自适应时钟移位 ---
    pub flags: u8,                // bit0: DEC, bit1: dec_by_loss, bit2: slow_start, bit3: env_init
    pub tick_shift: u8,           // RTT 归一化右移位数 (确保 30s RTT 下 R̃ < 2^20)
}

const _: () = assert!(core::mem::size_of::<ProbEngine>() == 104);
const _: () = assert!(core::mem::align_of::<ProbEngine>() == 8);
```

### 3.2 三大零浮点定点数学核与 `BudgetPacer`

1. **热路径零除法的整数精确矩 Form B**：
   - 原版 `sscp_prob_on_sample` 每包执行 `1.0 / n` 双精度除法与 10 次浮点乘加；
   - 新内核在每包采样时**仅执行 6 条整数加法与 3 条 `u32 -> u64` 拓宽乘法**（零除法、零浮点取消误差）；每 25 个 RTT 提交一次时，用 `u128`/`i128` 精确计算 $S_{FF} = N\sum\tilde{F}^2 - (\sum\tilde{F})^2$、$S_{RR} = N\sum\tilde{R}^2 - (\sum\tilde{R})^2$、$S_{FR} = N\sum\tilde{F}\tilde{R} - (\sum\tilde{F})(\sum\tilde{R})$，在高位前导零对齐归一化后一次整数除法求得 `p_k_q16`。
2. **奇对称 65 点 `Q16` 查表线性插值 `logistic_q16`**：
   - 利用 $\sigma(-z) = 1 - \sigma(z)$，仅存储 $z \in [0, 8]$ 步长 `0.125`（`8192` in `Q16.16`）的 65 个 `u16` 节点（仅占 `130 Bytes` `.rodata`）并对低 13 位做线性插值；最大绝对误差 `<= 1 LSB`（`< 0.0015%`）。
3. **无分支硬件 `clz` 初值 + 3 步展开牛顿迭代 `isqrt_u64` / `isqrt_u128`**：
   - 固定 3 轮无循环展开，用于 CA 阶段 $\sqrt{\text{MSS}/W}$ 增益与边际丢包导数 $K$ 的 $3\sigma$ 统计门控。
4. **`16-Byte` `BudgetPacer`（`sscp_bp` 1:1 纯定点还原）**：
   - 独立结构体 `BudgetPacer { work_sum_q32: u64, gain_q16: u32, next_tick32: u32 }`（`16 Bytes`），完整实现 `INC`（慢启动跨阈值分段预测）与 `DEC`（窗口释放减缩量 `release = frag_len - shrink`）的 `Q32.32` 预测工作量累加、`[0.5x, 2.0x]` `gain_q16` 更新，以及 `rtt = srtt + min(jitter/2, srtt/4)` 抗抖动发包间隔与 `Q0.32` 亚 Tick 余数保留。

---

## 四、 参考 `dredge-simd` 的六大热路径 SIMD 向量化设计

剖析 `sscp.c` 全链路指令开销后，`windlord` 不做流于表面的伪向量化，而是通过**数据结构向 SoA 演进**，在 `windlord-simd` 中针对协议栈最耗 CPU 的 6 个真实热路径提供 `AVX-512 (BW/VBMI/VPOPCNTDQ)`、`AVX2`、`SSE4.2`、`AArch64 NEON` 与 `Scalar` 五级自适应核：

| # | 向量核模块 | 取代的原版 C 瓶颈 | 多指令集 SIMD 算法设计 | 预期加速比 |
| :--- | :--- | :--- | :--- | :---: |
| **1** | **`cksum.rs`**<br>`checksum_rfc1071`<br>`copy_and_checksum` | [in_cksum.h](file:///home/ric/dev/NozdormuCDN/SSCP/lib/include/in_cksum.h)：每包收发全载荷逐 2 字节标量循环（10 Gbps 下占协议 CPU 35%+） | • `4×__m512i`（`256 B/iter`）/ `4×__m256i` / `4×uint16x8_t` 四路独立无依赖 32/64-bit 拓宽对偶累加，末尾单次折叠进位；<br>• **拷贝校验融合（`copy_and_checksum`）**：在 `send` 入队拷入包池与 `recv` 拷出至用户缓冲区时，寄存器内一次 `load -> accumulate -> store` 完成拷贝与校验，省去一整遍 L1d 内存带宽扫描。 | **12× – 22×** |
| **2** | **`sack.rs`**<br>`sack_bswap_encode`<br>`sack_decode_and_diff`<br>`sack_highest_bit` | [sscp.c:1182–1348](file:///home/ric/dev/NozdormuCDN/SSCP/sscp.c#L1182-L1348)：64-word SACK 逐字 `ntohl`/`htonl`、反向找最高位与逐节点遍历 `snd_q` | 64-word（`256 Bytes` = `2048 bits`）SACK 扩展块恰好对齐 **`4×__m512i` / `8×__m256i` / `16×uint32x4_t`**：<br>• `vpshufb` / `vrev32q_u8` 单周期批量完成大小端翻转；<br>• `vpcmpd` 非零字掩码 + `lzcnt` $O(1)$ 求 `highest_id`；<br>• `vpandnd(new_map, acked_map)` 计算新确认差分位图，并用 `vpopcntq`（IceLake/Zen4）/ `vcntq_u8`（NEON）统计确认包数，外层直接按非零字 `tzcnt` 跳槽释放 `SendWindowSoA`，彻底跳过空洞区。 | **8× – 16×** |
| **3** | **`rack_soa.rs`**<br>`rack_scan_window` | [sscp.c:1417–1473](file:///home/ric/dev/NozdormuCDN/SSCP/sscp.c#L1417-L1473)：高 BDP（数千在途包）下每次收 ACK 沿双向链表 `snd_q` 逐指针追逐判丢包与最近超时 | 将发送队列重构为 64B 对齐环形结构数组 **`SendWindowSoA`**（连续平铺 `tx_ts32[]`, `end_seq[]`, `pkt_id[]`, `flags_len[]`）：<br>• 单步并行加载 16 包（`AVX-512`）/ 8 包（`AVX2`）/ 4 包（`NEON`）；<br>• 向量化判断 `in_flight`、`end_seq <= rack_fack` 及 `now >= tx_ts32 + rack_rtt + reo_wnd`，直接输出 16-bit 丢包位掩码；<br>• 对未到期在途包用 `_mm512_mask_reduce_min_epu32` / `_mm256_min_epu32` / `vminvq_u32` 水平归约一步求出下一次 `t_rack` 定时器触发间隔 `min_rem`。 | **20× – 60×** |
| **4** | **`demux.rs`**<br>`SimdStreamTable` | [hashmap.c](file:///home/ric/dev/NozdormuCDN/SSCP/lib/src/hashmap.c)：每包收包查指针拉链表解复用 `fd` | 借鉴 [dredge FunnelTable](file:///home/ric/dev/NozdormuCDN/dredge/crates/dredge/src/common/funnel_table.rs) 与 SwissTable：64B 缓存行对齐的 `16/32/64` 路 `1-Byte` H2 指纹控制组，单条 `_mm256_cmpeq_epi8` + `_mm256_movemask_epi8`（NEON 采用 `vceqq_u8` + `vshrn_n_u16` 半字节压缩掩码）无分支 $O(1)$ 定位流槽位，零堆分配。 | **4× – 8×** |
| **5** | **`prob_batch.rs`**<br>`accumulate_moments` | 累积 ACK / SACK 突发确认或批量收包（GRO/`recvmmsg`）下逐样本串行累加 Form B 矩 | 对批样本对 `(f_tilde: u32, r_tilde: u32)` 使用 `vpmuldq`（`AVX2`/`AVX-512`）/ `vmull_u32`（`NEON`）4/8 路并行 64-bit 拓宽点积，一次归约产出 `(Δsum_f, Δsum_r, Δsum_f2, Δsum_r2, Δsum_fr)` 批量合入 `ProbEngine`。 | **4× – 7×** |
| **6** | **`reasm.rs`**<br>`reasm_find_overlap` | [rbtree.c](file:///home/ric/dev/NozdormuCDN/SSCP/lib/src/rbtree.c)：每次乱序收包插入/合并红黑树 `rcv_buf_q` | 维护 64 槽紧凑有序乱序区间环（`start_off: [u32; 64]`, `end_off: [u32; 64]`，统一减去 `rcv_nxt` 映射为无回绕无符号偏移，`512 Bytes` 驻留 L1d）：用 `vpcmpgtd` 2~4 条向量比较指令瞬间定位重叠/相邻合并区间并同步置位活跃 SACK 位图；仅当极端离散空洞超过 64 段时才溢出至扁平数组归并池。 | **6× – 15×** |

> **补充（定时器子系统非指针化）**：同步以 **4 级 64 叉 `u64` 位图分层时间轮（`HierarchicalTimerWheel`）** 全面取代 505 行红黑树 `rbtree.c`，利用单条硬件 `tzcnt` 实现 5 类流定时器（`retrans` / `pacing` / `ack` / `rack` / `persist`）的 $O(1)$ 挂载、取消与到期批处理。

---

## 五、 分阶段开发路线图与验收门禁（M1 ~ M4）

开发遵循与 `dredge` 一致的纪律：**每阶段聚焦核心算法与属性单测闭环，阶段收尾时集中跑一次全量跨指令集矩阵与 29 用例 WAN 黄金基准**。

### 里程碑 M1：`windlord-simd` + `windlord-prob`（SIMD 硬件层与 104B 定点拥塞内核）
- **交付内容**：
  1. Workspace 脚手架、`xtask`、`windlord-simd`（`Platform`/`SimdLevel` 探测钳位 + `cksum`、`sack`、`prob_batch`、`demux`、`rack_soa`、`reasm` 六大向量核及其 `Scalar` 基准实现）；
  2. `windlord-prob`（`104-Byte` `ProbEngine`、`16-Byte` `BudgetPacer`、纯定点 `CubicEngine` 与 `AimdEngine`）。
- **验收门禁**：
  - `size_of::<ProbEngine>() == 104` 静态断言通过；
  - `cargo xtask simd-matrix`：在同一宿主机上依次钳位 `Scalar` / `Sse42` / `Avx2` / `Avx512Bw` / `Avx512Icelake`（及 `aarch64` `Neon`）运行 `10^5` 组随机输入 `proptest`，所有 SIMD 核与 `Scalar` 输出 **100% bit-identical**；
  - `ProbEngine` 定点输出与测试内置 C 浮点参考函数在随机极端 RTT（`1 µs ~ 30 s`）/ 丢包率（`0% ~ 99%`）下轨迹误差 **`< 0.5%`**；
  - `cargo xtask check-nostd`：`thumbv7m-none-eabi` 构建通过且 `nm` 校验零软浮点符号。

### 里程碑 M2：`windlord-proto`（Sans-IO 完整 `SSCP` 协议栈与 SoA 数据面）
- **交付内容**：
  1. 30B `SscpHeader` + 64-word `SscpSackExt` 编解码与校验和挂载；
  2. `SendWindowSoA`、RFC 8985 RACK-TLP 状态机、3-DupACK 兜底、SACK 差分批确认；
  3. 1-RTT & 0-RTT Cookie 快速握手、FIN 双向关闭、零窗口 Persist 探测、Keepalive、延迟批量 ACK；
  4. `SimdStreamTable`、`HierarchicalTimerWheel`、`RecvAssembler` 及 `PacketPool`（`StaticSlab<N>` 与 `AlignedArena`）。
- **验收门禁**：
  - 复刻原仓 `SSCP/test/virtual` 全部 12 组虚拟网络测试（连接生命周期、0-RTT Cookie、高丢包恢复、乱序重组、零窗口探测、半关闭与多流并发）12/12 全绿；
  - `StaticSlab` 纯 `#![no_std]` 模式在 `<= 16 KiB` 固定内存预算下跑通完整可靠流传输；
  - 报文级黄金向量测试验证与 C 版 `sscp_hdr` / `sscp_sack_ext` 字节级 100% 一致。

### 里程碑 M3：`windlord-netsim` + 29 用例真实跨洋 WAN 黄金基准与微基准
- **交付内容**：
  1. 1:1 复刻 `netsim.h`（SplitMix64 PRNG、连续时间两态 Gilbert-Elliott 突发丢包、Drop-Tail FIFO、零缓冲 Token-Bucket Policer、Mahimahi 交付机会重放）；
  2. 29 用例并行基准套件（直接读取 `/home/ric/dev/NozdormuCDN/SSCP/test/wan_baseline/traces/*.csv`）、Markdown/JSON 报告器与 jPlot `.xpl` 导出器；
  3. 六大 SIMD 核与单核协议栈吞吐微基准。
- **验收门禁**：
  - 29 用例 `PROB` / `CUBIC` / `AIMD` 全量跑通，与原版 C `SSCP` 黄金结果对比无回归（`PROB` 核心吞吐/`q95`/`wire_amp`/`jain`/`fct_p50` 偏差 `<= ±1.5%` 或更优）；
  - 1 GiB 随机载荷高丢包长跑 SHA-256 校验 100% 一致；
  - 输出 `Scalar` vs `AVX2` / `AVX-512` 每包周期数（Cycles/Packet）对比报告。

### 里程碑 M4：`windlord-tokio`、`windlord-quinn`、CO-RE `bpf_tcp_sscp_prob` 与跨语言实网互通验证
- **交付内容**：
  1. `WindlordEndpoint`、`WindlordListener`、`WindlordStream`（`tokio::io::AsyncRead + AsyncWrite`）与批量 UDP 收发适配；
  2. `windlord-udp` CLI 工具（兼容原版 `sscp_udp` 命令行参数）；
  3. 零业务耦合的 `windlord-quinn` 通用适配器及同源 `104B` 布局 CO-RE `ebpf/bpf_tcp_sscp_prob.bpf.c`（含 BPF verifier 加载自检）。
- **验收门禁**：
  - 在 Linux network namespace + `tc netem`（限速 + 延迟抖动 + 随机丢包 + 乱序）下，执行 **C `sscp_udp` 发送 ↔ Rust `windlord-udp` 接收** 与 **Rust `windlord-udp` 发送 ↔ C `sscp_udp` 接收** 双向 100 MB 跨语言互通压测，零死锁、零数据损坏、正常优雅挥手关闭；
  - `bpf_tcp_sscp_prob.bpf.o` 在 Linux `6.12` 内核通过 BTF `struct_ops` verifier 校验；
  - 全工作区 `cargo xtask ci` 零警告通过（全程不触碰、不集成任何 `nozdormu-*` 外部仓库）。

---

## 六、 风险控制与设计取舍备忘

| 设计点 | 潜在风险 | 精确防护措施 |
| :--- | :--- | :--- |
| **`104B` 内 `u64` Form B 平方和溢出** | 超长 RTT 或超大窗口下 $\sum \tilde{F}^2$ / $\sum \tilde{R}^2$ 超出 `u64::MAX` | $\tilde{F} = \text{tx\_inflight} \gg 8$（最大 `256 MiB` 时 $\tilde{F} \le 2^{20}$），$\tilde{R}$ 按 `tick_shift` 自适应缩放至 `< 2^{20}$，且 `adapt_n` 达 `4095`（$2^{12}-1$）即提前触发 `adapt_commit` 重置累加器，最大和严格受限于 $2^{52} \ll 2^{64}$ |
| **`SendWindowSoA` 环形扩容与索引回绕** | 窗口增长跨越环形缓冲区首尾边界打断 SIMD 连续加载 | 环形容量恒取 2 的幂，跨环尾时自动拆为 `[head..cap]` 与 `[0..tail]` 两段连续切片分别调用 SIMD 扫描核，保持零拷贝连续访存 |
| **32-bit 序列号与时间戳回绕（Wrap-around）** | 长连接运行数小时后 `seq` 或 `ts32` 回绕导致向量比较符号翻转 | 在进入 SIMD 比较前统一减去窗口基点（`seq.wrapping_sub(snd_una)` / `ts.wrapping_sub(epoch32)`）归一化到 `[0, 2^31)` 无符号相对域，彻底消除有符号回绕边界 bug |
| **不支持高阶指令集的宿主机或嵌入式目标** | 非对齐访存或非法指令异常（`SIGILL`） | 严格遵循 `dredge-simd` 契约：编译期 `#[cfg(target_arch)]` + 函数级 `#[target_feature]` + 运行期 `effective_simd_level` 单向降级钳位，非对齐缓冲区统一走 unaligned load（`vmovdqu`）并在大块循环前对齐指针 |
