//! Multi-ISA SIMD hardware abstraction and hot-path protocol kernels for Windlord.
//!
//! Only this crate encapsulates target-feature intrinsics, guarded by
//! `#![forbid(unsafe_op_in_unsafe_fn)]` and runtime capability clamping via
//! [`effective_simd_level`].

#![cfg_attr(not(feature = "std"), no_std)]
#![allow(unsafe_code)]
#![forbid(unsafe_op_in_unsafe_fn)]
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_ptr_alignment,
    clippy::cast_sign_loss,
    clippy::module_name_repetitions,
    clippy::must_use_candidate,
    clippy::similar_names,
    clippy::too_many_lines
)]

pub mod cksum;
pub mod demux;
pub mod platform;
pub mod prob_batch;
pub mod rack_soa;
pub mod reasm;
pub mod sack;

pub use platform::{Arch, Platform, SimdLevel, effective_simd_level, host_platform};
