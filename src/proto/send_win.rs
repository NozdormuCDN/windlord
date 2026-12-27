//! Cache-friendly power-of-two SoA send window (`SendWindowSoA`) with SIMD RACK scanning.

#[cfg(feature = "alloc")]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::simd::rack_soa::{
    RACK_FLAG_IN_FLIGHT, RACK_FLAG_RETRANSMITTED, RackScanParams, rack_scan_slice,
};

use crate::proto::pool::{PacketPool, PoolHandle};
use crate::proto::wire::{SscpSackBlock, seq_geq, seq_gt, seq_leq, seq_lt};

/// Segment flag: currently counted in `flight`.
pub const SEG_IN_FLIGHT: u8 = RACK_FLAG_IN_FLIGHT;
/// Segment flag: has been retransmitted at least once.
pub const SEG_RETRANSMITTED: u8 = RACK_FLAG_RETRANSMITTED;
/// Segment flag: has been transmitted at least once.
pub const SEG_SENT_ONCE: u8 = 1 << 2;
/// Segment flag: already selectively confirmed by SACK (slot retained until `snd_una` passes).
pub const SEG_SACKED: u8 = 1 << 3;

/// Read-only view of a single segment slot inside [`SendWindowSoA`].
#[derive(Clone, Copy, Debug)]
pub struct SegView {
    /// Starting sequence number.
    pub seq: u32,
    /// Payload length in bytes.
    pub len: u16,
    /// 1-based monotonic DATA packet id.
    pub pkt_id: u32,
    /// Bytes in flight at initial transmission (`0` once retransmitted).
    pub tx_inflight: u32,
    /// Most recent transmit tick.
    pub last_tx_time: u64,
    /// Predicted pacing work (`Q32.32`).
    pub pacing_work_q32: u64,
    /// Slot status flags (`SEG_*`).
    pub flags: u8,
    /// Payload pool handle.
    pub handle: PoolHandle,
}

/// Summary returned by cumulative or selective acknowledgement processing.
#[derive(Clone, Copy, Debug, Default)]
pub struct AckReleaseSummary {
    /// Total payload bytes newly confirmed.
    pub delivered_bytes: u32,
    /// Total segments newly confirmed.
    pub delivered_segs: u32,
    /// Total `pacing_work_q32` subtracted from the stream's pacer.
    pub released_work_q32: u64,
    /// Optional clean `(tx_inflight)` paired with `rtt_echo_pkt_id` for Form B.
    pub matched_flight: Option<u32>,
    /// True if `rtt_echo_pkt_id` was seen and consumed.
    pub echo_consumed: bool,
    /// Clean `tx_inflight` of the last cumulatively confirmed segment.
    pub last_clean_flight: u32,
    /// Newly observed RACK updates `(last_tx_time, end_seq, retransmitted, tx_inflight)`.
    pub rack_update: Option<RackAckInfo>,
}

/// Metadata for updating RFC 8985 RACK state from the latest confirmed segment.
#[derive(Clone, Copy, Debug)]
pub struct RackAckInfo {
    /// Transmit tick of the segment.
    pub last_tx_time: u64,
    /// End sequence (`seq + len`).
    pub end_seq: u32,
    /// `true` if segment was retransmitted.
    pub retransmitted: bool,
    /// Initial in-flight bytes (`0` if retransmitted).
    pub tx_inflight: u32,
    /// `true` if reordering check should run (first segment in cumulative ACK or SACKed).
    pub check_reord: bool,
}

/// Contiguous SoA ring storing unacknowledged outgoing segments.
///
/// Under `alloc`/`std` the ring grows dynamically in powers of two (starting at 64).
/// Under pure `#![no_std]` it uses a fixed 16-slot stack array (zero heap allocation).
#[cfg(feature = "alloc")]
#[derive(Debug)]
pub struct SendWindowSoA {
    cap: usize,
    mask: usize,
    head: usize,
    len: usize,
    /// Offset of earliest candidate `!in_flight && !sacked` segment from `head` (`usize::MAX` if none).
    tx_next_rel: usize,
    seq: Vec<u32>,
    pkt_id: Vec<u32>,
    tx_inflight: Vec<u32>,
    last_tx_time: Vec<u64>,
    pacing_work_q32: Vec<u64>,
    seg_len: Vec<u16>,
    flags: Vec<u8>,
    handles: Vec<PoolHandle>,
    // Scratch buffers reused during SIMD RACK scans (zero steady-state allocs).
    rack_end_rel: Vec<u32>,
    rack_tx_rel: Vec<u32>,
    rack_mask: Vec<u64>,
}

#[cfg(not(feature = "alloc"))]
const STATIC_SND_CAP: usize = 16;

/// Zero-`alloc` `#![no_std]` fixed-capacity SoA send window (16 slots).
#[cfg(not(feature = "alloc"))]
#[derive(Debug)]
pub struct SendWindowSoA {
    head: usize,
    len: usize,
    tx_next_rel: usize,
    seq: [u32; STATIC_SND_CAP],
    pkt_id: [u32; STATIC_SND_CAP],
    tx_inflight: [u32; STATIC_SND_CAP],
    last_tx_time: [u64; STATIC_SND_CAP],
    pacing_work_q32: [u64; STATIC_SND_CAP],
    seg_len: [u16; STATIC_SND_CAP],
    flags: [u8; STATIC_SND_CAP],
    handles: [PoolHandle; STATIC_SND_CAP],
}

impl Default for SendWindowSoA {
    fn default() -> Self {
        Self::new()
    }
}

impl SendWindowSoA {
    /// Creates an empty send window.
    #[cfg(feature = "alloc")]
    pub fn new() -> Self {
        Self::with_capacity(64)
    }

    /// Creates an empty send window with power-of-two capacity (`>= 16`).
    #[cfg(feature = "alloc")]
    pub fn with_capacity(min_cap: usize) -> Self {
        let cap = min_cap.max(16).next_power_of_two();
        Self {
            cap,
            mask: cap - 1,
            head: 0,
            len: 0,
            tx_next_rel: usize::MAX,
            seq: vec![0; cap],
            pkt_id: vec![0; cap],
            tx_inflight: vec![0; cap],
            last_tx_time: vec![0; cap],
            pacing_work_q32: vec![0; cap],
            seg_len: vec![0; cap],
            flags: vec![0; cap],
            handles: vec![PoolHandle::NONE; cap],
            rack_end_rel: Vec::new(),
            rack_tx_rel: Vec::new(),
            rack_mask: Vec::new(),
        }
    }

    /// Creates a fixed-capacity zero-`alloc` `#![no_std]` send window (16 slots).
    #[cfg(not(feature = "alloc"))]
    pub const fn new() -> Self {
        Self {
            head: 0,
            len: 0,
            tx_next_rel: usize::MAX,
            seq: [0; STATIC_SND_CAP],
            pkt_id: [0; STATIC_SND_CAP],
            tx_inflight: [0; STATIC_SND_CAP],
            last_tx_time: [0; STATIC_SND_CAP],
            pacing_work_q32: [0; STATIC_SND_CAP],
            seg_len: [0; STATIC_SND_CAP],
            flags: [0; STATIC_SND_CAP],
            handles: [PoolHandle::NONE; STATIC_SND_CAP],
        }
    }

    #[inline]
    const fn capacity(&self) -> usize {
        #[cfg(feature = "alloc")]
        {
            self.cap
        }
        #[cfg(not(feature = "alloc"))]
        {
            STATIC_SND_CAP
        }
    }

    #[inline]
    const fn idx(&self, rel: usize) -> usize {
        #[cfg(feature = "alloc")]
        {
            (self.head + rel) & self.mask
        }
        #[cfg(not(feature = "alloc"))]
        {
            (self.head + rel) & (STATIC_SND_CAP - 1)
        }
    }

    /// Number of queued (possibly SACK-hole) segments.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no unacknowledged segments remain.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` if a fixed `#![no_std]` window has no free slots.
    #[inline]
    pub const fn is_full(&self) -> bool {
        #[cfg(feature = "alloc")]
        {
            false
        }
        #[cfg(not(feature = "alloc"))]
        {
            self.len >= STATIC_SND_CAP
        }
    }

    #[cfg(feature = "alloc")]
    fn grow(&mut self) {
        let new_cap = self.cap * 2;
        let mut seq = vec![0; new_cap];
        let mut pkt_id = vec![0; new_cap];
        let mut tx_inflight = vec![0; new_cap];
        let mut last_tx_time = vec![0; new_cap];
        let mut pacing_work_q32 = vec![0; new_cap];
        let mut seg_len = vec![0; new_cap];
        let mut flags = vec![0; new_cap];
        let mut handles = vec![PoolHandle::NONE; new_cap];

        for r in 0..self.len {
            let i = self.idx(r);
            seq[r] = self.seq[i];
            pkt_id[r] = self.pkt_id[i];
            tx_inflight[r] = self.tx_inflight[i];
            last_tx_time[r] = self.last_tx_time[i];
            pacing_work_q32[r] = self.pacing_work_q32[i];
            seg_len[r] = self.seg_len[i];
            flags[r] = self.flags[i];
            handles[r] = self.handles[i];
        }

        self.cap = new_cap;
        self.mask = new_cap - 1;
        self.head = 0;
        self.seq = seq;
        self.pkt_id = pkt_id;
        self.tx_inflight = tx_inflight;
        self.last_tx_time = last_tx_time;
        self.pacing_work_q32 = pacing_work_q32;
        self.seg_len = seg_len;
        self.flags = flags;
        self.handles = handles;
    }

    /// Appends a new unsent segment at the tail. Returns `false` if `#![no_std]` window is full.
    pub fn push(&mut self, seq: u32, len: u16, pkt_id: u32, handle: PoolHandle) -> bool {
        #[cfg(feature = "alloc")]
        if self.len == self.cap {
            self.grow();
        }
        #[cfg(not(feature = "alloc"))]
        if self.len >= STATIC_SND_CAP {
            return false;
        }
        let rel = self.len;
        let i = self.idx(rel);
        self.seq[i] = seq;
        self.seg_len[i] = len;
        self.pkt_id[i] = pkt_id;
        self.tx_inflight[i] = 0;
        self.last_tx_time[i] = 0;
        self.pacing_work_q32[i] = 0;
        self.flags[i] = 0;
        self.handles[i] = handle;
        self.len += 1;
        if self.tx_next_rel == usize::MAX {
            self.tx_next_rel = rel;
        }
        true
    }

    /// Returns a view of the segment at relative offset `rel` (`0..len`).
    #[inline]
    pub fn get(&self, rel: usize) -> Option<SegView> {
        if rel >= self.len {
            return None;
        }
        let i = self.idx(rel);
        Some(SegView {
            seq: self.seq[i],
            len: self.seg_len[i],
            pkt_id: self.pkt_id[i],
            tx_inflight: self.tx_inflight[i],
            last_tx_time: self.last_tx_time[i],
            pacing_work_q32: self.pacing_work_q32[i],
            flags: self.flags[i],
            handle: self.handles[i],
        })
    }

    /// Returns the front (oldest unacked) segment.
    #[inline]
    pub fn front(&self) -> Option<SegView> {
        self.get(0)
    }

    /// Returns the relative index of the next ready (`!in_flight && !sacked`) segment.
    #[inline]
    pub fn tx_next_rel(&self) -> Option<usize> {
        (self.tx_next_rel < self.len).then_some(self.tx_next_rel)
    }

    /// Advances `tx_next_rel` starting from `from_rel`.
    pub fn advance_tx_next(&mut self, from_rel: usize) {
        let mut r = from_rel;
        while r < self.len {
            let f = self.flags[self.idx(r)];
            if (f & (SEG_IN_FLIGHT | SEG_SACKED)) == 0 {
                self.tx_next_rel = r;
                return;
            }
            r += 1;
        }
        self.tx_next_rel = usize::MAX;
    }

    /// Marks segment `rel` as transmitted and in-flight.
    pub fn mark_sent(
        &mut self,
        rel: usize,
        now: u64,
        inflight_after: u32,
        pacing_work_q32: u64,
    ) -> bool {
        let i = self.idx(rel);
        let was_sent = (self.flags[i] & SEG_SENT_ONCE) != 0;
        if was_sent {
            self.flags[i] |= SEG_RETRANSMITTED;
            self.tx_inflight[i] = 0;
        } else {
            self.flags[i] |= SEG_SENT_ONCE;
            if self.tx_inflight[i] == 0 {
                self.tx_inflight[i] = inflight_after;
            }
        }
        self.last_tx_time[i] = now;
        self.pacing_work_q32[i] = pacing_work_q32;
        self.flags[i] |= SEG_IN_FLIGHT;
        if self.tx_next_rel == rel {
            self.advance_tx_next(rel + 1);
        }
        was_sent
    }

    /// Records a Tail Loss Probe transmission on segment `rel`.
    pub fn mark_tlp_sent(&mut self, rel: usize, now: u64) {
        let i = self.idx(rel);
        self.flags[i] |= SEG_RETRANSMITTED;
        self.tx_inflight[i] = 0;
        self.last_tx_time[i] = now;
    }

    /// Marks an in-flight segment ready for retransmission; returns `(flight_freed, work_freed)`.
    pub fn mark_ready(&mut self, rel: usize) -> Option<(u32, u64)> {
        let i = self.idx(rel);
        if (self.flags[i] & SEG_IN_FLIGHT) == 0 {
            return None;
        }
        self.flags[i] &= !SEG_IN_FLIGHT;
        let len = u32::from(self.seg_len[i]);
        let work = self.pacing_work_q32[i];
        self.pacing_work_q32[i] = 0;
        if self.tx_next_rel == usize::MAX || rel < self.tx_next_rel {
            self.tx_next_rel = rel;
        }
        Some((len, work))
    }

    /// Finds the highest-sequence currently in-flight segment (for TLP).
    pub fn tlp_tail_rel(&self, snd_nxt: u32) -> Option<usize> {
        let mut r = self.len;
        while r > 0 {
            r -= 1;
            let i = self.idx(r);
            if seq_geq(self.seq[i], snd_nxt) {
                continue;
            }
            if (self.flags[i] & SEG_IN_FLIGHT) != 0 {
                return Some(r);
            }
        }
        None
    }

    /// Frees all segments whose `end_seq <= ack` cumulatively.
    pub fn ack_cumulative<P: PacketPool>(
        &mut self,
        ack: u32,
        echo_pkt_id: u32,
        pool: &mut P,
        flight: &mut u32,
        on_rack: impl FnMut(RackAckInfo),
    ) -> AckReleaseSummary {
        let mut on_rack = on_rack;
        let mut sum = AckReleaseSummary::default();
        let mut first = true;

        while self.len > 0 {
            let i = self.head;
            let seg_len = u32::from(self.seg_len[i]);
            let end_seq = self.seq[i].wrapping_add(seg_len);
            if !seq_leq(end_seq, ack) {
                break;
            }

            let flg = self.flags[i];
            let already_sacked = (flg & SEG_SACKED) != 0;
            let pkt_id = self.pkt_id[i];
            let tx_inf = self.tx_inflight[i];
            let last_tx = self.last_tx_time[i];
            let is_rtx = (flg & SEG_RETRANSMITTED) != 0;

            if (flg & SEG_IN_FLIGHT) != 0 {
                *flight = flight.saturating_sub(seg_len);
                sum.released_work_q32 = sum
                    .released_work_q32
                    .saturating_add(self.pacing_work_q32[i]);
                self.pacing_work_q32[i] = 0;
            }

            if !already_sacked {
                on_rack(RackAckInfo {
                    last_tx_time: last_tx,
                    end_seq,
                    retransmitted: is_rtx,
                    tx_inflight: tx_inf,
                    check_reord: first,
                });
                first = false;
                sum.delivered_bytes = sum.delivered_bytes.saturating_add(seg_len);
                sum.delivered_segs += 1;
                if echo_pkt_id != 0 && pkt_id == echo_pkt_id {
                    sum.echo_consumed = true;
                    if !is_rtx && tx_inf > 0 {
                        sum.matched_flight = Some(tx_inf);
                    }
                }
                sum.last_clean_flight = if !is_rtx && tx_inf > 0 { tx_inf } else { 0 };
            }

            let h = self.handles[i];
            if h.is_valid() {
                pool.free(h);
                self.handles[i] = PoolHandle::NONE;
            }

            self.head = (self.head + 1) & (self.capacity() - 1);
            self.len -= 1;
            if self.tx_next_rel != usize::MAX {
                if self.tx_next_rel == 0 {
                    self.tx_next_rel = usize::MAX;
                } else {
                    self.tx_next_rel -= 1;
                }
            }
        }

        if self.tx_next_rel == usize::MAX && self.len > 0 {
            self.advance_tx_next(0);
        }
        sum
    }

    /// Applies a decoded SACK block, releasing matching segments and returning confirmed counts.
    pub fn apply_sack<P: PacketPool>(
        &mut self,
        sack: &SscpSackBlock,
        snd_nxt: u32,
        snd_pkt_seq: u32,
        echo_pkt_id: u32,
        pool: &mut P,
        flight: &mut u32,
        mut on_rack: impl FnMut(RackAckInfo),
    ) -> (bool, AckReleaseSummary) {
        let mut sum = AckReleaseSummary::default();
        if self.len == 0 {
            return (false, sum);
        }
        let Some(highest_id) = sack.highest_id(snd_pkt_seq) else {
            return (false, sum);
        };
        let head_pkt_id = self.pkt_id[self.head];
        if seq_lt(highest_id, head_pkt_id) {
            return (false, sum);
        }

        for r in 0..self.len {
            let i = self.idx(r);
            if seq_geq(self.seq[i], snd_nxt) || seq_gt(self.pkt_id[i], highest_id) {
                break;
            }
            let flg = self.flags[i];
            if (flg & SEG_SACKED) != 0 {
                continue;
            }
            let pid = self.pkt_id[i];
            if !seq_geq(pid, sack.base_id) {
                continue;
            }
            let bit = pid.wrapping_sub(sack.base_id);
            if !sack.test_bit(bit) {
                continue;
            }

            let seg_len = u32::from(self.seg_len[i]);
            let end_seq = self.seq[i].wrapping_add(seg_len);
            let tx_inf = self.tx_inflight[i];
            let is_rtx = (flg & SEG_RETRANSMITTED) != 0;
            let last_tx = self.last_tx_time[i];

            if (flg & SEG_IN_FLIGHT) != 0 {
                *flight = flight.saturating_sub(seg_len);
                sum.released_work_q32 = sum
                    .released_work_q32
                    .saturating_add(self.pacing_work_q32[i]);
                self.pacing_work_q32[i] = 0;
            }
            self.flags[i] = (flg & !SEG_IN_FLIGHT) | SEG_SACKED;
            let h = self.handles[i];
            if h.is_valid() {
                pool.free(h);
                self.handles[i] = PoolHandle::NONE;
            }
            if self.tx_next_rel == r {
                self.advance_tx_next(r + 1);
            }

            if echo_pkt_id != 0 && pid == echo_pkt_id {
                sum.echo_consumed = true;
                if !is_rtx && tx_inf > 0 {
                    sum.matched_flight = Some(tx_inf);
                }
            }
            sum.delivered_bytes = sum.delivered_bytes.saturating_add(seg_len);
            sum.delivered_segs += 1;
            on_rack(RackAckInfo {
                last_tx_time: last_tx,
                end_seq,
                retransmitted: is_rtx,
                tx_inflight: tx_inf,
                check_reord: true,
            });
        }
        (true, sum)
    }

    /// Scans active in-flight segments with `crate::simd::rack_soa::rack_scan_slice`,
    /// marking expired gaps ready for retransmission and returning `(marked_count, freed_bytes, freed_work, min_rem)`.
    #[allow(clippy::too_many_arguments)]
    pub fn rack_detect_loss(
        &mut self,
        snd_una: u32,
        snd_nxt: u32,
        fack: u32,
        rack_xmit_ts: u64,
        rack_end_seq: u32,
        now: u64,
        rack_rtt: u32,
        reo_wnd_normal: u32,
        reo_wnd_rtx: u32,
        pto: u32,
        fast_3dup_bytes: Option<u32>,
    ) -> (u32, u32, u64, u32) {
        if self.len == 0 {
            return (0, 0, 0, 0);
        }
        // Only scan up to the first segment past snd_nxt or past fack.
        let mut scan_n = 0usize;
        let mut epoch = now.min(rack_xmit_ts);
        while scan_n < self.len {
            let i = self.idx(scan_n);
            if seq_geq(self.seq[i], snd_nxt) {
                break;
            }
            let end_seq = self.seq[i].wrapping_add(u32::from(self.seg_len[i]));
            if seq_gt(end_seq, fack) {
                break;
            }
            if (self.flags[i] & SEG_IN_FLIGHT) != 0 && self.last_tx_time[i] < epoch {
                epoch = self.last_tx_time[i];
            }
            scan_n += 1;
        }
        if scan_n == 0 {
            return (0, 0, 0, 0);
        }
        // Ensure relative timestamps fit in u32 cleanly.
        if now.saturating_sub(epoch) >= (1u64 << 31) {
            return self.rack_detect_loss_scalar(
                scan_n,
                fack,
                rack_xmit_ts,
                rack_end_seq,
                now,
                rack_rtt,
                reo_wnd_normal,
                reo_wnd_rtx,
                pto,
                fast_3dup_bytes,
            );
        }

        let params = RackScanParams {
            fack_rel: fack.wrapping_sub(snd_una),
            rack_xmit_rel: rack_xmit_ts.saturating_sub(epoch) as u32,
            rack_end_rel: rack_end_seq.wrapping_sub(snd_una),
            now_rel: now.saturating_sub(epoch) as u32,
            rack_rtt,
            reo_wnd_normal,
            reo_wnd_rtx,
            pto,
            fast_3dup_bytes,
        };

        #[cfg(feature = "alloc")]
        {
            self.rack_end_rel.clear();
            self.rack_tx_rel.clear();
            self.rack_end_rel.reserve(scan_n);
            self.rack_tx_rel.reserve(scan_n);
            let mut flags_tmp = Vec::with_capacity(scan_n);
            for r in 0..scan_n {
                let i = self.idx(r);
                let end_seq = self.seq[i].wrapping_add(u32::from(self.seg_len[i]));
                self.rack_end_rel.push(end_seq.wrapping_sub(snd_una));
                self.rack_tx_rel
                    .push(self.last_tx_time[i].saturating_sub(epoch) as u32);
                flags_tmp.push(self.flags[i]);
            }
            let mask_words = scan_n.div_ceil(64);
            self.rack_mask.resize(mask_words, 0);
            let (_exp, min_rem) = rack_scan_slice(
                &self.rack_end_rel,
                &self.rack_tx_rel,
                &flags_tmp,
                params,
                &mut self.rack_mask,
            );
            let mut marked = 0u32;
            let mut freed_bytes = 0u32;
            let mut freed_work = 0u64;
            for wi in 0..mask_words {
                let mut m = self.rack_mask[wi];
                while m != 0 {
                    let bit = m.trailing_zeros() as usize;
                    m &= m - 1;
                    let rel = wi * 64 + bit;
                    if let Some((b, w)) = self.mark_ready(rel) {
                        marked += 1;
                        freed_bytes = freed_bytes.saturating_add(b);
                        freed_work = freed_work.saturating_add(w);
                    }
                }
            }
            (marked, freed_bytes, freed_work, min_rem)
        }

        #[cfg(not(feature = "alloc"))]
        {
            let mut end_rel = [0u32; STATIC_SND_CAP];
            let mut tx_rel = [0u32; STATIC_SND_CAP];
            let mut flgs = [0u8; STATIC_SND_CAP];
            for r in 0..scan_n {
                let i = self.idx(r);
                let end_seq = self.seq[i].wrapping_add(u32::from(self.seg_len[i]));
                end_rel[r] = end_seq.wrapping_sub(snd_una);
                tx_rel[r] = self.last_tx_time[i].saturating_sub(epoch) as u32;
                flgs[r] = self.flags[i];
            }
            let mut mask = [0u64; 1];
            let (_exp, min_rem) = rack_scan_slice(
                &end_rel[..scan_n],
                &tx_rel[..scan_n],
                &flgs[..scan_n],
                params,
                &mut mask,
            );
            let mut marked = 0u32;
            let mut freed_bytes = 0u32;
            let mut freed_work = 0u64;
            let mut m = mask[0];
            while m != 0 {
                let rel = m.trailing_zeros() as usize;
                m &= m - 1;
                if let Some((b, w)) = self.mark_ready(rel) {
                    marked += 1;
                    freed_bytes = freed_bytes.saturating_add(b);
                    freed_work = freed_work.saturating_add(w);
                }
            }
            (marked, freed_bytes, freed_work, min_rem)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn rack_detect_loss_scalar(
        &mut self,
        scan_n: usize,
        fack: u32,
        rack_xmit_ts: u64,
        rack_end_seq: u32,
        now: u64,
        rack_rtt: u32,
        reo_wnd_normal: u32,
        reo_wnd_rtx: u32,
        pto: u32,
        fast_3dup_bytes: Option<u32>,
    ) -> (u32, u32, u64, u32) {
        let mut marked = 0u32;
        let mut freed_bytes = 0u32;
        let mut freed_work = 0u64;
        let mut min_rem = u32::MAX;
        for r in 0..scan_n {
            let i = self.idx(r);
            let flg = self.flags[i];
            if (flg & SEG_IN_FLIGHT) == 0 {
                continue;
            }
            let end_seq = self.seq[i].wrapping_add(u32::from(self.seg_len[i]));
            let tx_ts = self.last_tx_time[i];
            let is_rtx = (flg & SEG_RETRANSMITTED) != 0;
            let sent_after =
                rack_xmit_ts > tx_ts || (rack_xmit_ts == tx_ts && seq_gt(rack_end_seq, end_seq));
            let expire = if sent_after {
                let reo = if is_rtx {
                    reo_wnd_rtx
                } else if fast_3dup_bytes.is_some_and(|th| seq_geq(fack, end_seq.wrapping_add(th)))
                {
                    0
                } else {
                    reo_wnd_normal
                };
                tx_ts
                    .saturating_add(u64::from(rack_rtt))
                    .saturating_add(u64::from(reo))
            } else if is_rtx {
                tx_ts.saturating_add(u64::from(pto))
            } else {
                continue;
            };
            if now >= expire {
                if let Some((b, w)) = self.mark_ready(r) {
                    marked += 1;
                    freed_bytes = freed_bytes.saturating_add(b);
                    freed_work = freed_work.saturating_add(w);
                }
            } else {
                let rem = (expire - now).min(u64::from(u32::MAX)) as u32;
                if rem < min_rem {
                    min_rem = rem;
                }
            }
        }
        (
            marked,
            freed_bytes,
            freed_work,
            if min_rem == u32::MAX { 0 } else { min_rem },
        )
    }

    /// Marks the first in-flight segment ready (3-DupACK fallback).
    pub fn mark_first_inflight_ready(&mut self, snd_nxt: u32) -> Option<(u32, u64)> {
        for r in 0..self.len {
            let i = self.idx(r);
            if seq_geq(self.seq[i], snd_nxt) {
                break;
            }
            if (self.flags[i] & SEG_IN_FLIGHT) != 0 {
                return self.mark_ready(r);
            }
        }
        None
    }

    /// Marks first and RTO-expired in-flight segments ready on timeout.
    pub fn mark_rto_ready(&mut self, snd_nxt: u32, now: u64, rto: u32) -> (u32, u32, u64) {
        let mut marked = 0u32;
        let mut freed_bytes = 0u32;
        let mut freed_work = 0u64;
        let mut first = true;
        for r in 0..self.len {
            let i = self.idx(r);
            if seq_geq(self.seq[i], snd_nxt) {
                break;
            }
            if (self.flags[i] & SEG_IN_FLIGHT) == 0 {
                continue;
            }
            if first || now >= self.last_tx_time[i].saturating_add(u64::from(rto)) {
                if let Some((b, w)) = self.mark_ready(r) {
                    marked += 1;
                    freed_bytes = freed_bytes.saturating_add(b);
                    freed_work = freed_work.saturating_add(w);
                }
            }
            first = false;
        }
        (marked, freed_bytes, freed_work)
    }

    /// Frees all held pool handles when tearing down the stream.
    pub fn clear<P: PacketPool>(&mut self, pool: &mut P) {
        while self.len > 0 {
            let h = self.handles[self.head];
            if h.is_valid() {
                pool.free(h);
                self.handles[self.head] = PoolHandle::NONE;
            }
            self.head = (self.head + 1) & (self.capacity() - 1);
            self.len -= 1;
        }
        self.tx_next_rel = usize::MAX;
    }

    /// Drops segments pushed past `target_len` (used to roll back partial `enqueue` failures).
    pub fn truncate_tail<P: PacketPool>(&mut self, target_len: usize, pool: &mut P) {
        while self.len > target_len {
            let rel = self.len - 1;
            let i = self.idx(rel);
            let h = self.handles[i];
            if h.is_valid() {
                pool.free(h);
                self.handles[i] = PoolHandle::NONE;
            }
            self.len -= 1;
            if self.tx_next_rel != usize::MAX && self.tx_next_rel >= self.len {
                self.tx_next_rel = usize::MAX;
            }
        }
    }
}
