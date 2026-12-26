//! Sans-IO pure-Rust `SSCP` reliable UDP stream protocol stack.
//!
//! Wire-compatible with C `SSCP` (`30B` big-endian header, RFC 1071 checksum,
//! up to 64-word `2048-bit` SACK extension, 1-RTT/0-RTT Cookie handshake,
//! RFC 8985 RACK-TLP, delayed ACK hold compensation, zero-window persist, and FIN close).
//!
//! Supports both pure `#![no_std]` zero-`alloc` embedded mode via [`StaticSlab`]
//! and `alloc`/`std` multi-stream server mode via [`Endpoint`].

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::module_name_repetitions,
    clippy::must_use_candidate
)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod config;
#[cfg(feature = "alloc")]
pub mod endpoint;
pub mod pool;
pub mod recv_asm;
pub mod send_win;
pub mod stream;
#[cfg(feature = "alloc")]
pub mod stream_table;
#[cfg(feature = "alloc")]
pub mod timer_wheel;
pub mod wire;

pub use config::EngineConfig;
#[cfg(feature = "alloc")]
pub use endpoint::{Endpoint, ProtoError};
#[cfg(feature = "alloc")]
pub use pool::ArenaPool;
pub use pool::{PacketPool, PoolHandle, StaticSlab};
pub use stream::{Stream, StreamState, TxSink};
pub use windlord_prob::CongestionAlgo;
pub use wire::{
    SSCP_ACK_PKT_MAX, SSCP_HDR_LEN, SSCP_SACK_EXT_HDR_LEN, SSCP_SACK_MAX_BITS, SSCP_SACK_MAX_WORDS,
    SscpFlags, SscpHeader, SscpSackBlock,
};
