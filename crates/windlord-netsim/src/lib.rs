#![doc = "Deterministic WAN link emulator, trace runner and microbenchmarks."]
#![forbid(unsafe_code)]
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::module_name_repetitions,
    clippy::must_use_candidate
)]

mod capture;
mod events;
pub mod microbench;
pub mod netsim;
pub mod runner;

pub use capture::Capture;
pub use netsim::{BottleneckMode, NetsimLink, NetsimSlot};
pub use runner::{BenchResult, SCENARIOS, ScenarioSpec, run_flows, run_scenario, run_suite};
