//! Byte-level wire codec for C `SSCP` `30-Byte` header and `6 + 4*N` SACK extension.

use windlord_simd::{cksum, sack};

/// Size of `struct sscp_hdr` on the wire (`30 Bytes`, packed).
pub const SSCP_HDR_LEN: usize = 30;
/// Size of `struct sscp_sack_ext` fixed prefix (`base_id: u32`, `map_words: u16`).
pub const SSCP_SACK_EXT_HDR_LEN: usize = 6;
/// Maximum number of `u32` words in a SACK bitmap (`64`).
pub const SSCP_SACK_MAX_WORDS: usize = 64;
/// Maximum number of bits in a SACK bitmap (`2048`).
pub const SSCP_SACK_MAX_BITS: u32 = (SSCP_SACK_MAX_WORDS as u32) * 32;
/// Maximum size of an ACK packet carrying a full 64-word SACK bitmap.
pub const SSCP_ACK_PKT_MAX: usize = SSCP_HDR_LEN + SSCP_SACK_EXT_HDR_LEN + SSCP_SACK_MAX_WORDS * 4;

/// Bit flags matching `SSCP_FLAG_*` in `SSCP/sscp.h`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SscpFlags(pub u16);

impl SscpFlags {
    /// `SSCP_FLAG_DATA` (`0x01`).
    pub const DATA: u16 = 0x01;
    /// `SSCP_FLAG_ACK` (`0x02`).
    pub const ACK: u16 = 0x02;
    /// `SSCP_FLAG_RST` (`0x04`).
    pub const RST: u16 = 0x04;
    /// `SSCP_FLAG_CONNECT` (`0x08`).
    pub const CONNECT: u16 = 0x08;
    /// `SSCP_FLAG_PING` (`0x10`).
    pub const PING: u16 = 0x10;
    /// `SSCP_FLAG_RESEND` (`0x20`).
    pub const RESEND: u16 = 0x20;
    /// `SSCP_FLAG_CONNECT_ACK` (`0x40`).
    pub const CONNECT_ACK: u16 = 0x40;
    /// `SSCP_FLAG_FIN` (`0x80`).
    pub const FIN: u16 = 0x80;
    /// `SSCP_FLAG_SACK` (`0x100`).
    pub const SACK: u16 = 0x100;

    /// Returns `true` if all bits in `mask` are set.
    #[inline]
    pub const fn contains(self, mask: u16) -> bool {
        (self.0 & mask) == mask
    }

    /// Returns `true` for a pure ACK (with or without `SACK`), matching `sscp_ack_rtt_sample`.
    #[inline]
    pub const fn is_pure_ack(self) -> bool {
        (self.0 & !Self::SACK) == Self::ACK
    }
}

/// Decoded `30-Byte` SSCP packet header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SscpHeader {
    /// Sequence number (network big-endian on wire).
    pub seq: u32,
    /// Acknowledgement number (network big-endian on wire).
    pub ack: u32,
    /// Monotonic 1-based DATA packet id (echoed by ACK).
    pub pkt_id: u32,
    /// Destination stream id (`dst_fd`).
    pub fd: u32,
    /// Advertised receive window.
    pub wnd: u32,
    /// Payload/extension length following the 30-byte header.
    pub len: u16,
    /// Raw native-endian RFC 1071 checksum word.
    pub cksum: u16,
    /// Header flags (`SscpFlags::*`).
    pub flags: u16,
    /// Echoed/transmit timestamp in ticks.
    pub time_val: u32,
}

impl SscpHeader {
    /// Encodes header fields into `buf[..30]` with `cksum = 0`.
    ///
    /// # Panics
    ///
    /// Panics if `buf.len() < SSCP_HDR_LEN`.
    #[inline]
    pub fn encode_zero_cksum(&self, buf: &mut [u8]) {
        buf[0..4].copy_from_slice(&self.seq.to_be_bytes());
        buf[4..8].copy_from_slice(&self.ack.to_be_bytes());
        buf[8..12].copy_from_slice(&self.pkt_id.to_be_bytes());
        buf[12..16].copy_from_slice(&self.fd.to_be_bytes());
        buf[16..20].copy_from_slice(&self.wnd.to_be_bytes());
        buf[20..22].copy_from_slice(&self.len.to_be_bytes());
        buf[22..24].copy_from_slice(&[0, 0]);
        buf[24..26].copy_from_slice(&self.flags.to_be_bytes());
        buf[26..30].copy_from_slice(&self.time_val.to_be_bytes());
    }

    /// Encodes header into `pkt[..30]` and fills the RFC 1071 checksum over all of `pkt`.
    #[inline]
    pub fn encode_and_checksum(&self, pkt: &mut [u8]) {
        self.encode_zero_cksum(pkt);
        let ck = cksum::checksum_rfc1071(pkt);
        pkt[22..24].copy_from_slice(&ck.to_ne_bytes());
    }

    /// Decodes a header from `buf[..30]` without verifying checksum.
    #[inline]
    pub fn decode_unchecked(buf: &[u8]) -> Option<Self> {
        if buf.len() < SSCP_HDR_LEN {
            return None;
        }
        Some(Self {
            seq: u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
            ack: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
            pkt_id: u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]),
            fd: u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]),
            wnd: u32::from_be_bytes([buf[16], buf[17], buf[18], buf[19]]),
            len: u16::from_be_bytes([buf[20], buf[21]]),
            cksum: u16::from_ne_bytes([buf[22], buf[23]]),
            flags: u16::from_be_bytes([buf[24], buf[25]]),
            time_val: u32::from_be_bytes([buf[26], buf[27], buf[28], buf[29]]),
        })
    }

    /// Validates length, MTU bound, and RFC 1071 checksum, returning decoded header.
    #[inline]
    pub fn decode_and_verify(pkt: &[u8], max_mtu: usize) -> Option<Self> {
        if pkt.len() < SSCP_HDR_LEN || pkt.len() > max_mtu {
            return None;
        }
        let hdr = Self::decode_unchecked(pkt)?;
        if usize::from(hdr.len) != pkt.len() - SSCP_HDR_LEN {
            return None;
        }
        if cksum::checksum_rfc1071(pkt) != 0 {
            return None;
        }
        Some(hdr)
    }

    /// Returns typed flags helper.
    #[inline]
    pub const fn flags(&self) -> SscpFlags {
        SscpFlags(self.flags)
    }
}

/// Decoded SSCP SACK extension (`base_id`, `map_words`, host-order `words`).
#[derive(Clone, Copy, Debug)]
pub struct SscpSackBlock {
    /// Packet id represented by bit 0 of `words[0]`.
    pub base_id: u32,
    /// Number of valid words in `words` (`1..=64`).
    pub map_words: usize,
    /// Host-order bitmap words.
    pub words: [u32; SSCP_SACK_MAX_WORDS],
}

impl SscpSackBlock {
    /// Decodes a SACK extension payload (the bytes immediately after the 30-byte header).
    pub fn decode(ext: &[u8]) -> Option<Self> {
        if ext.len() < SSCP_SACK_EXT_HDR_LEN {
            return None;
        }
        let base_id = u32::from_be_bytes([ext[0], ext[1], ext[2], ext[3]]);
        let map_words = usize::from(u16::from_be_bytes([ext[4], ext[5]]));
        if map_words == 0 || map_words > SSCP_SACK_MAX_WORDS {
            return None;
        }
        let expected_len = SSCP_SACK_EXT_HDR_LEN + map_words * 4;
        if ext.len() != expected_len {
            return None;
        }
        let mut words = [0u32; SSCP_SACK_MAX_WORDS];
        let mut empty = [0u32; SSCP_SACK_MAX_WORDS];
        let _ =
            sack::sack_diff_and_count(&mut words, &ext[SSCP_SACK_EXT_HDR_LEN..], &empty, map_words);
        empty[0] = 0; // silence unused mut lint when needed
        let _ = empty;
        Some(Self {
            base_id,
            map_words,
            words,
        })
    }

    /// Encodes this SACK extension into `out`, returning bytes written (`6 + 4 * map_words`).
    pub fn encode(&self, out: &mut [u8]) -> usize {
        let len = SSCP_SACK_EXT_HDR_LEN + self.map_words * 4;
        out[0..4].copy_from_slice(&self.base_id.to_be_bytes());
        out[4..6].copy_from_slice(&(self.map_words as u16).to_be_bytes());
        let mut swapped = [0u32; SSCP_SACK_MAX_WORDS];
        sack::sack_bswap32_copy(
            &mut swapped[..self.map_words],
            &self.words[..self.map_words],
        );
        for (i, word) in swapped[..self.map_words].iter().enumerate() {
            let off = SSCP_SACK_EXT_HDR_LEN + i * 4;
            // word already has BE byte order in native u32.
            out[off..off + 4].copy_from_slice(&word.to_ne_bytes());
        }
        len
    }

    /// Tests bit `bit` in `[0, map_words * 32)`.
    #[inline]
    pub const fn test_bit(&self, bit: u32) -> bool {
        let w = (bit >> 5) as usize;
        if w >= self.map_words {
            return false;
        }
        (self.words[w] & (1u32 << (bit & 31))) != 0
    }

    /// Finds the highest SACKed packet id `<= snd_pkt_seq` using SIMD `sack_highest_bit`.
    #[inline]
    pub fn highest_id(&self, snd_pkt_seq: u32) -> Option<u32> {
        let span = snd_pkt_seq.wrapping_sub(self.base_id);
        if (span as i32) < 0 {
            return None;
        }
        let max_bits = (self.map_words as u32) * 32;
        let nbits = span.saturating_add(1).min(max_bits);
        let bit = sack::sack_highest_bit(&self.words[..self.map_words], nbits)?;
        Some(self.base_id.wrapping_add(bit))
    }
}

/// Wrapping 32-bit sequence comparison (`(a - b) as i32 > 0`).
#[inline]
pub const fn seq_gt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

/// Wrapping 32-bit sequence comparison (`(a - b) as i32 >= 0`).
#[inline]
pub const fn seq_geq(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) >= 0
}

/// Wrapping 32-bit sequence comparison (`(a - b) as i32 < 0`).
#[inline]
pub const fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

/// Wrapping 32-bit sequence comparison (`(a - b) as i32 <= 0`).
#[inline]
pub const fn seq_leq(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}
