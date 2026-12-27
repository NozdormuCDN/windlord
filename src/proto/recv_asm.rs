//! Receive assembler (`RecvAssembler`): 64-slot L1-resident SIMD out-of-order array
//! + optional `alloc` overflow + in-order delivery FIFO + exact C `sscp_sack_build`.

#[cfg(feature = "alloc")]
use alloc::collections::VecDeque;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::simd::reasm::reasm_scan_intervals64;

use crate::proto::pool::{PacketPool, PoolHandle};
use crate::proto::wire::{
    SSCP_SACK_MAX_BITS, SSCP_SACK_MAX_WORDS, SscpSackBlock, seq_gt, seq_leq, seq_lt,
};

#[derive(Clone, Copy, Debug)]
struct RecvSeg {
    #[cfg(feature = "alloc")]
    seq: u32,
    len: u16,
    off: u16,
    #[cfg(feature = "alloc")]
    pkt_id: u32,
    handle: PoolHandle,
}

#[cfg(not(feature = "alloc"))]
const STATIC_DELIV_CAP: usize = 16;

/// Out-of-order reassembly buffer and in-order delivery queue for one stream.
#[derive(Debug)]
pub struct RecvAssembler {
    // 64-slot hot SIMD out-of-order interval arrays (sorted by seq, relative to rcv_nxt on query).
    ooo_len: usize,
    ooo_bytes: u32,
    ooo_seq: [u32; 64],
    ooo_pkt_id: [u32; 64],
    ooo_seg_len: [u16; 64],
    ooo_handles: [PoolHandle; 64],
    #[cfg(feature = "alloc")]
    ooo_overflow: Vec<RecvSeg>,
    // In-order delivered segments waiting for recv().
    #[cfg(feature = "alloc")]
    deliv: VecDeque<RecvSeg>,
    #[cfg(not(feature = "alloc"))]
    deliv: [RecvSeg; STATIC_DELIV_CAP],
    #[cfg(not(feature = "alloc"))]
    deliv_head: usize,
    #[cfg(not(feature = "alloc"))]
    deliv_len: usize,
}

impl Default for RecvAssembler {
    fn default() -> Self {
        Self::new()
    }
}

impl RecvAssembler {
    /// Creates an empty receive assembler.
    pub const fn new() -> Self {
        #[cfg(not(feature = "alloc"))]
        const EMPTY_SEG: RecvSeg = RecvSeg {
            len: 0,
            off: 0,
            handle: PoolHandle::NONE,
        };
        Self {
            ooo_len: 0,
            ooo_bytes: 0,
            ooo_seq: [0; 64],
            ooo_pkt_id: [0; 64],
            ooo_seg_len: [0; 64],
            ooo_handles: [PoolHandle::NONE; 64],
            #[cfg(feature = "alloc")]
            ooo_overflow: Vec::new(),
            #[cfg(feature = "alloc")]
            deliv: VecDeque::new(),
            #[cfg(not(feature = "alloc"))]
            deliv: [EMPTY_SEG; STATIC_DELIV_CAP],
            #[cfg(not(feature = "alloc"))]
            deliv_head: 0,
            #[cfg(not(feature = "alloc"))]
            deliv_len: 0,
        }
    }

    /// Total payload bytes currently buffered out-of-order.
    #[inline]
    pub const fn ooo_bytes(&self) -> u32 {
        self.ooo_bytes
    }

    /// Returns `true` if no unread in-order data awaits `recv()`.
    #[inline]
    pub fn deliv_is_empty(&self) -> bool {
        #[cfg(feature = "alloc")]
        {
            self.deliv.is_empty()
        }
        #[cfg(not(feature = "alloc"))]
        {
            self.deliv_len == 0
        }
    }

    /// Pushes an in-order segment to the delivery queue.
    pub fn push_delivered<P: PacketPool>(
        &mut self,
        seq: u32,
        pkt_id: u32,
        payload: &[u8],
        pool: &mut P,
    ) -> bool {
        let Some(handle) = pool.alloc(payload.len()) else {
            return false;
        };
        pool.get_mut(handle)[..payload.len()].copy_from_slice(payload);
        let seg = RecvSeg {
            #[cfg(feature = "alloc")]
            seq,
            len: payload.len() as u16,
            off: 0,
            #[cfg(feature = "alloc")]
            pkt_id,
            handle,
        };
        #[cfg(not(feature = "alloc"))]
        let _ = (seq, pkt_id);
        #[cfg(feature = "alloc")]
        {
            self.deliv.push_back(seg);
            true
        }
        #[cfg(not(feature = "alloc"))]
        {
            if self.deliv_len >= STATIC_DELIV_CAP {
                pool.free(handle);
                return false;
            }
            let idx = (self.deliv_head + self.deliv_len) & (STATIC_DELIV_CAP - 1);
            self.deliv[idx] = seg;
            self.deliv_len += 1;
            true
        }
    }

    /// Copies up to `out.len()` unread delivered bytes into `out`.
    pub fn drain_delivered<P: PacketPool>(&mut self, out: &mut [u8], pool: &mut P) -> usize {
        let mut copied = 0usize;
        while copied < out.len() {
            #[cfg(feature = "alloc")]
            let seg_opt = self.deliv.front_mut();
            #[cfg(not(feature = "alloc"))]
            let seg_opt = if self.deliv_len > 0 {
                Some(&mut self.deliv[self.deliv_head])
            } else {
                None
            };
            let Some(seg) = seg_opt else { break };
            let avail = usize::from(seg.len - seg.off);
            let take = avail.min(out.len() - copied);
            let start = usize::from(seg.off);
            out[copied..copied + take].copy_from_slice(&pool.get(seg.handle)[start..start + take]);
            copied += take;
            if take == avail {
                let h = seg.handle;
                #[cfg(feature = "alloc")]
                {
                    self.deliv.pop_front();
                }
                #[cfg(not(feature = "alloc"))]
                {
                    self.deliv_head = (self.deliv_head + 1) & (STATIC_DELIV_CAP - 1);
                    self.deliv_len -= 1;
                }
                pool.free(h);
            } else {
                seg.off += take as u16;
            }
        }
        copied
    }

    /// Drops buffered out-of-order segments already covered by `rcv_nxt`.
    pub fn drop_obsolete<P: PacketPool>(&mut self, rcv_nxt: u32, pool: &mut P) {
        let mut drop_n = 0usize;
        while drop_n < self.ooo_len {
            let end = self.ooo_seq[drop_n].wrapping_add(u32::from(self.ooo_seg_len[drop_n]));
            if !seq_leq(end, rcv_nxt) {
                break;
            }
            let h = self.ooo_handles[drop_n];
            if h.is_valid() {
                pool.free(h);
                self.ooo_handles[drop_n] = PoolHandle::NONE;
            }
            self.ooo_bytes = self
                .ooo_bytes
                .saturating_sub(u32::from(self.ooo_seg_len[drop_n]));
            drop_n += 1;
        }
        if drop_n > 0 {
            self.shift_left_hot(drop_n);
        }
        #[cfg(feature = "alloc")]
        {
            while let Some(front) = self.ooo_overflow.first() {
                let end = front.seq.wrapping_add(u32::from(front.len));
                if !seq_leq(end, rcv_nxt) {
                    break;
                }
                let s = self.ooo_overflow.remove(0);
                self.ooo_bytes = self.ooo_bytes.saturating_sub(u32::from(s.len));
                if s.handle.is_valid() {
                    pool.free(s.handle);
                }
            }
            self.refill_hot_from_overflow();
        }
    }

    fn shift_left_hot(&mut self, n: usize) {
        let rem = self.ooo_len - n;
        for i in 0..rem {
            self.ooo_seq[i] = self.ooo_seq[i + n];
            self.ooo_pkt_id[i] = self.ooo_pkt_id[i + n];
            self.ooo_seg_len[i] = self.ooo_seg_len[i + n];
            self.ooo_handles[i] = self.ooo_handles[i + n];
        }
        for i in rem..self.ooo_len {
            self.ooo_handles[i] = PoolHandle::NONE;
        }
        self.ooo_len = rem;
    }

    #[cfg(feature = "alloc")]
    fn refill_hot_from_overflow(&mut self) {
        while self.ooo_len < 64 && !self.ooo_overflow.is_empty() {
            let s = self.ooo_overflow.remove(0);
            let i = self.ooo_len;
            self.ooo_seq[i] = s.seq;
            self.ooo_pkt_id[i] = s.pkt_id;
            self.ooo_seg_len[i] = s.len;
            self.ooo_handles[i] = s.handle;
            self.ooo_len += 1;
        }
    }

    /// Moves any contiguous out-of-order segments starting at or overlapping `*rcv_nxt` to `deliv`.
    /// Returns `(delivered_bytes, filled_hole)`.
    pub fn drain_ooo<P: PacketPool>(&mut self, rcv_nxt: &mut u32, pool: &mut P) -> (u32, bool) {
        let mut bytes = 0u32;
        let mut filled = false;
        while self.ooo_len > 0 {
            let s = self.ooo_seq[0];
            let len = self.ooo_seg_len[0];
            let end = s.wrapping_add(u32::from(len));
            if seq_leq(end, *rcv_nxt) {
                let h = self.ooo_handles[0];
                if h.is_valid() {
                    pool.free(h);
                }
                self.ooo_bytes = self.ooo_bytes.saturating_sub(u32::from(len));
                self.shift_left_hot(1);
                #[cfg(feature = "alloc")]
                self.refill_hot_from_overflow();
                continue;
            }
            if seq_gt(s, *rcv_nxt) {
                break;
            }
            let trim = (*rcv_nxt).wrapping_sub(s) as u16;
            let new_bytes = u32::from(len - trim);
            let seg = RecvSeg {
                #[cfg(feature = "alloc")]
                seq: s,
                len,
                off: trim,
                #[cfg(feature = "alloc")]
                pkt_id: self.ooo_pkt_id[0],
                handle: self.ooo_handles[0],
            };
            #[cfg(feature = "alloc")]
            {
                self.deliv.push_back(seg);
            }
            #[cfg(not(feature = "alloc"))]
            {
                if self.deliv_len >= STATIC_DELIV_CAP {
                    break;
                }
                let idx = (self.deliv_head + self.deliv_len) & (STATIC_DELIV_CAP - 1);
                self.deliv[idx] = seg;
                self.deliv_len += 1;
            }
            self.ooo_bytes = self.ooo_bytes.saturating_sub(u32::from(len));
            self.shift_left_hot(1);
            #[cfg(feature = "alloc")]
            self.refill_hot_from_overflow();
            *rcv_nxt = end;
            bytes = bytes.saturating_add(new_bytes);
            filled = true;
        }
        (bytes, filled)
    }

    /// Inserts an out-of-order segment using the 64-slot SIMD interval scanner.
    ///
    /// Returns `(is_duplicate, new_hole, stored)`.
    pub fn insert_ooo<P: PacketPool>(
        &mut self,
        rcv_nxt: u32,
        seq: u32,
        pkt_id: u32,
        payload: &[u8],
        pool: &mut P,
    ) -> (bool, bool, bool) {
        let end = seq.wrapping_add(payload.len() as u32);
        let seg_start_rel = seq.wrapping_sub(rcv_nxt);
        let seg_end_rel = end.wrapping_sub(rcv_nxt);

        let mut starts = [0u32; 64];
        let mut ends = [0u32; 64];
        for i in 0..self.ooo_len {
            let s = self.ooo_seq[i].wrapping_sub(rcv_nxt);
            starts[i] = s;
            ends[i] = s.wrapping_add(u32::from(self.ooo_seg_len[i]));
        }

        let scan = reasm_scan_intervals64(&starts, &ends, self.ooo_len, seg_start_rel, seg_end_rel);
        if scan.covered {
            return (true, false, false);
        }

        #[cfg(feature = "alloc")]
        if scan.insert_idx == 64 && self.ooo_len == 64 {
            // Check and insert into sorted overflow array.
            let pos = self.ooo_overflow.partition_point(|s| seq_lt(s.seq, seq));
            if pos < self.ooo_overflow.len() && self.ooo_overflow[pos].seq == seq {
                let exist_len = self.ooo_overflow[pos].len;
                let exist_end = self.ooo_overflow[pos]
                    .seq
                    .wrapping_add(u32::from(exist_len));
                if !seq_lt(exist_end, end) {
                    return (true, false, false);
                }
                let Some(handle) = pool.alloc(payload.len()) else {
                    return (false, true, false);
                };
                pool.get_mut(handle)[..payload.len()].copy_from_slice(payload);
                let old_h = self.ooo_overflow[pos].handle;
                if old_h.is_valid() {
                    pool.free(old_h);
                }
                self.ooo_bytes = self
                    .ooo_bytes
                    .saturating_sub(u32::from(exist_len))
                    .saturating_add(payload.len() as u32);
                self.ooo_overflow[pos] = RecvSeg {
                    seq,
                    len: payload.len() as u16,
                    off: 0,
                    pkt_id,
                    handle,
                };
                return (false, false, true);
            }
            let new_hole = if pos > 0 {
                let prev_end = self.ooo_overflow[pos - 1]
                    .seq
                    .wrapping_add(u32::from(self.ooo_overflow[pos - 1].len));
                if seq_gt(prev_end, seq) && !seq_lt(prev_end, end) {
                    return (true, false, false);
                }
                prev_end != seq
            } else {
                let hot_last_end = self.ooo_seq[63].wrapping_add(u32::from(self.ooo_seg_len[63]));
                if seq_gt(hot_last_end, seq) && !seq_lt(hot_last_end, end) {
                    return (true, false, false);
                }
                hot_last_end != seq
            };
            let Some(handle) = pool.alloc(payload.len()) else {
                return (false, true, false);
            };
            pool.get_mut(handle)[..payload.len()].copy_from_slice(payload);
            self.ooo_overflow.insert(
                pos,
                RecvSeg {
                    seq,
                    len: payload.len() as u16,
                    off: 0,
                    pkt_id,
                    handle,
                },
            );
            self.ooo_bytes = self.ooo_bytes.saturating_add(payload.len() as u32);
            return (false, new_hole, true);
        }

        let Some(handle) = pool.alloc(payload.len()) else {
            return (false, true, false);
        };
        pool.get_mut(handle)[..payload.len()].copy_from_slice(payload);

        let idx = scan.insert_idx;
        if idx < self.ooo_len && self.ooo_seq[idx] == seq {
            let old_h = self.ooo_handles[idx];
            let old_len = self.ooo_seg_len[idx];
            if old_h.is_valid() {
                pool.free(old_h);
            }
            self.ooo_bytes = self
                .ooo_bytes
                .saturating_sub(u32::from(old_len))
                .saturating_add(payload.len() as u32);
            self.ooo_pkt_id[idx] = pkt_id;
            self.ooo_seg_len[idx] = payload.len() as u16;
            self.ooo_handles[idx] = handle;
            return (false, scan.new_hole, true);
        }
        if self.ooo_len == 64 {
            #[cfg(feature = "alloc")]
            {
                let evicted = RecvSeg {
                    seq: self.ooo_seq[63],
                    len: self.ooo_seg_len[63],
                    off: 0,
                    pkt_id: self.ooo_pkt_id[63],
                    handle: self.ooo_handles[63],
                };
                self.ooo_overflow.insert(0, evicted);
                self.ooo_len = 63;
            }
            #[cfg(not(feature = "alloc"))]
            {
                pool.free(handle);
                return (false, scan.new_hole, false);
            }
        }

        for i in (idx..self.ooo_len).rev() {
            self.ooo_seq[i + 1] = self.ooo_seq[i];
            self.ooo_pkt_id[i + 1] = self.ooo_pkt_id[i];
            self.ooo_seg_len[i + 1] = self.ooo_seg_len[i];
            self.ooo_handles[i + 1] = self.ooo_handles[i];
        }
        self.ooo_seq[idx] = seq;
        self.ooo_pkt_id[idx] = pkt_id;
        self.ooo_seg_len[idx] = payload.len() as u16;
        self.ooo_handles[idx] = handle;
        self.ooo_len += 1;
        self.ooo_bytes = self.ooo_bytes.saturating_add(payload.len() as u32);

        (false, scan.new_hole, true)
    }

    /// Builds an exact C-compatible `SscpSackBlock` matching `sscp_sack_build`.
    pub fn build_sack(&self, anchor_seq: Option<u32>, anchor_pkt_id: u32) -> Option<SscpSackBlock> {
        if self.ooo_len == 0 {
            return None;
        }
        let first_id = self.ooo_pkt_id[0];
        #[cfg_attr(not(feature = "alloc"), allow(unused_mut))]
        let mut last_id = self.ooo_pkt_id[self.ooo_len - 1];
        #[cfg(feature = "alloc")]
        if let Some(ov_last) = self.ooo_overflow.last() {
            last_id = ov_last.pkt_id;
        }

        let mut end_id = last_id;
        if end_id.wrapping_sub(first_id) >= SSCP_SACK_MAX_BITS && anchor_pkt_id != 0 {
            if let Some(aseq) = anchor_seq {
                if self.contains_seq_id(aseq, anchor_pkt_id) {
                    end_id = anchor_pkt_id;
                }
            }
        }

        let base_id = if end_id.wrapping_sub(first_id) >= SSCP_SACK_MAX_BITS {
            end_id.wrapping_sub(SSCP_SACK_MAX_BITS - 1)
        } else {
            first_id
        };

        let mut words = [0u32; SSCP_SACK_MAX_WORDS];
        let mut map_words = 0usize;

        #[cfg(feature = "alloc")]
        for seg in self.ooo_overflow.iter().rev() {
            if seq_lt(seg.pkt_id, base_id) {
                break;
            }
            let off = seg.pkt_id.wrapping_sub(base_id);
            if off < SSCP_SACK_MAX_BITS {
                let w = (off >> 5) as usize;
                words[w] |= 1u32 << (off & 31);
                map_words = map_words.max(w + 1);
            }
        }

        for i in (0..self.ooo_len).rev() {
            let pid = self.ooo_pkt_id[i];
            if seq_lt(pid, base_id) {
                break;
            }
            let off = pid.wrapping_sub(base_id);
            if off < SSCP_SACK_MAX_BITS {
                let w = (off >> 5) as usize;
                words[w] |= 1u32 << (off & 31);
                map_words = map_words.max(w + 1);
            }
        }

        if map_words == 0 {
            return None;
        }
        Some(SscpSackBlock {
            base_id,
            map_words,
            words,
        })
    }

    fn contains_seq_id(&self, seq: u32, pkt_id: u32) -> bool {
        for i in 0..self.ooo_len {
            if self.ooo_seq[i] == seq {
                return self.ooo_pkt_id[i] == pkt_id;
            }
        }
        #[cfg(feature = "alloc")]
        if let Ok(idx) = self.ooo_overflow.binary_search_by(|s| {
            if s.seq == seq {
                core::cmp::Ordering::Equal
            } else if seq_lt(s.seq, seq) {
                core::cmp::Ordering::Less
            } else {
                core::cmp::Ordering::Greater
            }
        }) {
            return self.ooo_overflow[idx].pkt_id == pkt_id;
        }
        false
    }

    /// Drops all buffered out-of-order segments while keeping unread in-order data.
    pub fn clear_ooo<P: PacketPool>(&mut self, pool: &mut P) {
        for i in 0..self.ooo_len {
            let h = self.ooo_handles[i];
            if h.is_valid() {
                pool.free(h);
                self.ooo_handles[i] = PoolHandle::NONE;
            }
        }
        self.ooo_len = 0;
        self.ooo_bytes = 0;
        #[cfg(feature = "alloc")]
        for seg in self.ooo_overflow.drain(..) {
            if seg.handle.is_valid() {
                pool.free(seg.handle);
            }
        }
    }

    /// Frees both out-of-order and unread in-order slots.
    pub fn clear_all<P: PacketPool>(&mut self, pool: &mut P) {
        self.clear_ooo(pool);
        #[cfg(feature = "alloc")]
        while let Some(seg) = self.deliv.pop_front() {
            if seg.handle.is_valid() {
                pool.free(seg.handle);
            }
        }
        #[cfg(not(feature = "alloc"))]
        while self.deliv_len > 0 {
            let h = self.deliv[self.deliv_head].handle;
            if h.is_valid() {
                pool.free(h);
            }
            self.deliv_head = (self.deliv_head + 1) & (STATIC_DELIV_CAP - 1);
            self.deliv_len -= 1;
        }
    }
}
