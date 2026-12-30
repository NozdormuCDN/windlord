//! Pure fixed-point `#![no_std]` zero-FPU `SSCP-PROB` congestion control engine, runtime
//! multi-ISA SIMD transport kernels, sans-IO `SSCP` UDP protocol stack, and `quinn-proto` /
//! `tokio` adapters.
//!
//! Feature flags:
//! - `alloc` / `std`: heap and standard-library support (off for bare-metal / MCU `#![no_std]`).
//! - `simd`: runtime-dispatched 6-ISA SIMD kernels (`cksum`, `SACK`, `RACK`, reassembly).
//! - `proto`: sans-IO `SSCP` reliable UDP stream stack (`implies simd`).
//! - `quinn`: zero-`unsafe` `quinn-proto` HTTP/3 QUIC congestion controller adapter and telemetry.
//! - `tokio`: async UDP stream runtime (`AsyncRead`/`AsyncWrite`) and `windlord-udp` binary.

#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(not(feature = "simd"), forbid(unsafe_code))]
#![forbid(unsafe_op_in_unsafe_fn)]

#[cfg(all(feature = "alloc", feature = "proto"))]
extern crate alloc;

#[forbid(unsafe_code)]
pub mod prob;

#[cfg(feature = "simd")]
#[allow(clippy::cast_ptr_alignment)]
pub mod simd;

#[cfg(feature = "proto")]
#[forbid(unsafe_code)]
pub mod proto;

#[cfg(feature = "quinn")]
#[forbid(unsafe_code)]
pub mod quinn;

#[cfg(feature = "tokio")]
#[forbid(unsafe_code)]
pub mod tokio;

/// Embedded Linux CO-RE BTF `struct_ops` `sscp_prob` TCP congestion control C source
/// (`ebpf/bpf_tcp_sscp_prob.bpf.c`) for downstream OS/dataplane builders.
pub const BPF_TCP_SSCP_PROB_C: &str = include_str!("../ebpf/bpf_tcp_sscp_prob.bpf.c");

pub use prob::{
    AimdEngine, BudgetPacer, CongestionAlgo, CubicEngine, GAIN_ONE_Q16, PACING_SHIFT,
    ProbControlCore, ProbEngine, ProbParams, RttSnapshot, icbrt_u128, isqrt_u64, isqrt_u128,
    logistic_q16,
};
