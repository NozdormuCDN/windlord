//! Runtime-dispatched multi-ISA SIMD hardware abstraction and hot-path protocol kernels.
//!
//! Only this module encapsulates target-feature intrinsics, guarded by
//! `#![forbid(unsafe_op_in_unsafe_fn)]` and runtime capability clamping via
//! [`effective_simd_level`].

pub mod cksum;
pub mod demux;
pub mod platform;
pub mod prob_batch;
pub mod rack_soa;
pub mod reasm;
pub mod sack;

pub use platform::{Arch, Platform, SimdLevel, effective_simd_level, host_platform};
