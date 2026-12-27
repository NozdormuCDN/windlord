//! 4-level 64-ary radix bitmap timer wheel with strict FIFO ordering per slot.

use alloc::vec;
use alloc::vec::Vec;

/// The 5 per-stream protocol timers replacing C `sscp_timer` red-black tree nodes.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TimerKind {
    /// Retransmission / handshake / FIN timer.
    Retrans = 0,
    /// Zero-window persist / keepalive timer.
    Persist = 1,
    /// Predictive pacing timer.
    Pacing = 2,
    /// Delayed/batched ACK timer.
    Ack = 3,
    /// RACK reordering / TLP timer.
    Rack = 4,
}

impl TimerKind {
    /// Number of timer kinds per stream.
    pub const COUNT: usize = 5;

    /// Converts an index `0..5` back into a [`TimerKind`].
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Retrans),
            1 => Some(Self::Persist),
            2 => Some(Self::Pacing),
            3 => Some(Self::Ack),
            4 => Some(Self::Rack),
            _ => None,
        }
    }
}

const LEVELS: usize = 4;
const WHEEL_SLOTS: usize = 64;
const OVERFLOW_LEVEL: u8 = 4;
const NONE_NODE: u32 = u32::MAX;

#[derive(Clone, Copy, Debug)]
struct WheelNode {
    expire: u64,
    prev: u32,
    next: u32,
    /// `0..=3` radix level, or `4` for overflow list.
    level: u8,
    /// `0..=63` slot within `level` (`0` for overflow).
    slot: u8,
    active: bool,
}

impl Default for WheelNode {
    fn default() -> Self {
        Self {
            expire: 0,
            prev: NONE_NODE,
            next: NONE_NODE,
            level: OVERFLOW_LEVEL,
            slot: 0,
            active: false,
        }
    }
}

/// Zero-pointer 4-level 64-ary radix bitmap timer wheel indexed by `(stream_idx, TimerKind)`.
///
/// Covers `64^4 = 16,777,216` ticks in O(1) slots with an overflow list beyond that horizon.
/// Each slot maintains a doubly-linked **FIFO** queue (`heads` + `tails`) so equal-deadline
/// timers fire strictly in insertion order without starving earlier flows.
#[derive(Debug)]
pub struct HierarchicalTimerWheel {
    nodes: Vec<WheelNode>,
    heads: [[u32; WHEEL_SLOTS]; LEVELS],
    tails: [[u32; WHEEL_SLOTS]; LEVELS],
    bitmaps: [u64; LEVELS],
    ov_head: u32,
    ov_tail: u32,
    active_count: usize,
    cur_tick: u64,
}

impl HierarchicalTimerWheel {
    /// Creates a wheel pre-sized for `max_streams` streams.
    pub fn new(max_streams: usize, now: u64) -> Self {
        Self {
            nodes: vec![WheelNode::default(); max_streams * TimerKind::COUNT],
            heads: [[NONE_NODE; WHEEL_SLOTS]; LEVELS],
            tails: [[NONE_NODE; WHEEL_SLOTS]; LEVELS],
            bitmaps: [0; LEVELS],
            ov_head: NONE_NODE,
            ov_tail: NONE_NODE,
            active_count: 0,
            cur_tick: now,
        }
    }

    #[inline]
    const fn node_idx(stream_idx: usize, kind: TimerKind) -> usize {
        stream_idx * TimerKind::COUNT + (kind as usize)
    }

    fn ensure_capacity(&mut self, stream_idx: usize) {
        let need = (stream_idx + 1) * TimerKind::COUNT;
        if self.nodes.len() < need {
            self.nodes.resize(need, WheelNode::default());
        }
    }

    #[inline]
    const fn locate(cur_tick: u64, expire: u64) -> (u8, u8) {
        if expire <= cur_tick {
            return (0, (cur_tick as u8) & 63);
        }
        let xor = expire ^ cur_tick;
        if xor < 64 {
            (0, (expire as u8) & 63)
        } else if xor < 4096 {
            (1, ((expire >> 6) as u8) & 63)
        } else if xor < 262_144 {
            (2, ((expire >> 12) as u8) & 63)
        } else if xor < 16_777_216 {
            (3, ((expire >> 18) as u8) & 63)
        } else {
            (OVERFLOW_LEVEL, 0)
        }
    }

    #[inline]
    fn link_tail(&mut self, idx: usize, level: u8, slot: u8) {
        let idx_u32 = idx as u32;
        if level < OVERFLOW_LEVEL {
            let lv = usize::from(level);
            let sl = usize::from(slot);
            let old_tail = self.tails[lv][sl];
            self.nodes[idx].prev = old_tail;
            self.nodes[idx].next = NONE_NODE;
            self.nodes[idx].level = level;
            self.nodes[idx].slot = slot;
            if old_tail == NONE_NODE {
                self.heads[lv][sl] = idx_u32;
            } else {
                self.nodes[old_tail as usize].next = idx_u32;
            }
            self.tails[lv][sl] = idx_u32;
            self.bitmaps[lv] |= 1u64 << sl;
        } else {
            let old_tail = self.ov_tail;
            self.nodes[idx].prev = old_tail;
            self.nodes[idx].next = NONE_NODE;
            self.nodes[idx].level = OVERFLOW_LEVEL;
            self.nodes[idx].slot = 0;
            if old_tail == NONE_NODE {
                self.ov_head = idx_u32;
            } else {
                self.nodes[old_tail as usize].next = idx_u32;
            }
            self.ov_tail = idx_u32;
        }
    }

    #[inline]
    fn unlink(&mut self, idx: usize) {
        let node = self.nodes[idx];
        let prev = node.prev;
        let next = node.next;
        if node.level < OVERFLOW_LEVEL {
            let lv = usize::from(node.level);
            let sl = usize::from(node.slot);
            if prev == NONE_NODE {
                self.heads[lv][sl] = next;
            } else {
                self.nodes[prev as usize].next = next;
            }
            if next == NONE_NODE {
                self.tails[lv][sl] = prev;
            } else {
                self.nodes[next as usize].prev = prev;
            }
            if self.heads[lv][sl] == NONE_NODE {
                self.bitmaps[lv] &= !(1u64 << sl);
            }
        } else {
            if prev == NONE_NODE {
                self.ov_head = next;
            } else {
                self.nodes[prev as usize].next = next;
            }
            if next == NONE_NODE {
                self.ov_tail = prev;
            } else {
                self.nodes[next as usize].prev = prev;
            }
        }
    }

    fn cascade_slot(&mut self, level: usize, slot: usize) {
        let mut cur = self.heads[level][slot];
        if cur == NONE_NODE {
            return;
        }
        self.heads[level][slot] = NONE_NODE;
        self.tails[level][slot] = NONE_NODE;
        self.bitmaps[level] &= !(1u64 << slot);
        while cur != NONE_NODE {
            let next = self.nodes[cur as usize].next;
            let expire = self.nodes[cur as usize].expire;
            let (nlv, nsl) = Self::locate(self.cur_tick, expire);
            self.link_tail(cur as usize, nlv, nsl);
            cur = next;
        }
    }

    fn cascade_overflow(&mut self) {
        let mut cur = self.ov_head;
        if cur == NONE_NODE {
            return;
        }
        self.ov_head = NONE_NODE;
        self.ov_tail = NONE_NODE;
        while cur != NONE_NODE {
            let next = self.nodes[cur as usize].next;
            let expire = self.nodes[cur as usize].expire;
            let (nlv, nsl) = Self::locate(self.cur_tick, expire);
            self.link_tail(cur as usize, nlv, nsl);
            cur = next;
        }
    }

    /// Number of currently armed timers.
    #[inline]
    pub const fn active_count(&self) -> usize {
        self.active_count
    }

    /// Returns `true` if the specified timer is armed.
    #[inline]
    pub fn is_active(&self, stream_idx: usize, kind: TimerKind) -> bool {
        let idx = Self::node_idx(stream_idx, kind);
        self.nodes.get(idx).is_some_and(|n| n.active)
    }

    /// Returns the exact expiration tick if armed.
    #[inline]
    pub fn expire_of(&self, stream_idx: usize, kind: TimerKind) -> Option<u64> {
        let idx = Self::node_idx(stream_idx, kind);
        self.nodes.get(idx).filter(|n| n.active).map(|n| n.expire)
    }

    /// Arms or reschedules `(stream_idx, kind)` to fire at `expire`.
    pub fn schedule(&mut self, stream_idx: usize, kind: TimerKind, expire: u64) {
        self.ensure_capacity(stream_idx);
        let idx = Self::node_idx(stream_idx, kind);
        if self.nodes[idx].active {
            if self.nodes[idx].expire == expire {
                return;
            }
            self.cancel(stream_idx, kind);
        }
        let (lv, sl) = Self::locate(self.cur_tick, expire);
        self.nodes[idx].expire = expire;
        self.nodes[idx].active = true;
        self.link_tail(idx, lv, sl);
        self.active_count += 1;
    }

    /// Cancels `(stream_idx, kind)` in O(1).
    pub fn cancel(&mut self, stream_idx: usize, kind: TimerKind) {
        let idx = Self::node_idx(stream_idx, kind);
        if idx >= self.nodes.len() || !self.nodes[idx].active {
            return;
        }
        self.unlink(idx);
        self.nodes[idx] = WheelNode::default();
        self.active_count -= 1;
    }

    /// Cancels all 5 timers belonging to `stream_idx`.
    pub fn cancel_stream(&mut self, stream_idx: usize) {
        for k in 0..TimerKind::COUNT {
            if let Some(kind) = TimerKind::from_u8(k as u8) {
                self.cancel(stream_idx, kind);
            }
        }
    }

    /// Pops one timer whose `expire <= now` in chronological + FIFO order.
    pub fn pop_expired(&mut self, now: u64) -> Option<(usize, TimerKind)> {
        if self.active_count == 0 {
            self.cur_tick = self.cur_tick.max(now);
            return None;
        }
        while self.cur_tick <= now {
            let s0 = (self.cur_tick as usize) & 63;
            let head = self.heads[0][s0];
            if head != NONE_NODE {
                let sidx = (head as usize) / TimerKind::COUNT;
                let kind = TimerKind::from_u8(((head as usize) % TimerKind::COUNT) as u8)?;
                self.cancel(sidx, kind);
                return Some((sidx, kind));
            }
            if self.cur_tick == now {
                return None;
            }
            let rem0 = if s0 < 63 {
                self.bitmaps[0] >> (s0 + 1)
            } else {
                0
            };
            if rem0 != 0 {
                let next_t = self.cur_tick + 1 + u64::from(rem0.trailing_zeros());
                if next_t <= now {
                    self.cur_tick = next_t;
                    continue;
                }
                self.cur_tick = now;
                return None;
            }

            let mut next_t = (self.cur_tick & !63) + 64;
            if next_t <= now {
                let s1 = ((next_t >> 6) as usize) & 63;
                if s1 != 0 {
                    let rem1 = self.bitmaps[1] >> s1;
                    if rem1 != 0 {
                        next_t += u64::from(rem1.trailing_zeros()) << 6;
                    } else {
                        next_t = (next_t & !4095) + 4096;
                    }
                }
                if next_t.trailing_zeros() >= 12 && next_t <= now {
                    let s2 = ((next_t >> 12) as usize) & 63;
                    if s2 != 0 && self.bitmaps[1] == 0 {
                        let rem2 = self.bitmaps[2] >> s2;
                        if rem2 != 0 {
                            next_t += u64::from(rem2.trailing_zeros()) << 12;
                        } else {
                            next_t = (next_t & !262_143) + 262_144;
                        }
                    }
                }
                if next_t.trailing_zeros() >= 18 && next_t <= now {
                    let s3 = ((next_t >> 18) as usize) & 63;
                    if s3 != 0 && self.bitmaps[1] == 0 && self.bitmaps[2] == 0 {
                        let rem3 = self.bitmaps[3] >> s3;
                        if rem3 != 0 {
                            next_t += u64::from(rem3.trailing_zeros()) << 18;
                        } else {
                            next_t = (next_t & !16_777_215) + 16_777_216;
                        }
                    }
                }
            }

            if next_t > now {
                self.cur_tick = now;
                return None;
            }

            self.cur_tick = next_t;
            if next_t.trailing_zeros() >= 24 {
                self.cascade_overflow();
            }
            if next_t.trailing_zeros() >= 18 {
                self.cascade_slot(3, ((next_t >> 18) as usize) & 63);
            }
            if next_t.trailing_zeros() >= 12 {
                self.cascade_slot(2, ((next_t >> 12) as usize) & 63);
            }
            self.cascade_slot(1, ((next_t >> 6) as usize) & 63);
        }
        None
    }

    /// Returns the earliest armed expiration tick across all active timers.
    pub fn next_deadline(&self) -> Option<u64> {
        if self.active_count == 0 {
            return None;
        }
        let mut best = u64::MAX;
        for lv in 0..LEVELS {
            let mut mask = self.bitmaps[lv];
            while mask != 0 {
                let sl = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                let mut cur = self.heads[lv][sl];
                while cur != NONE_NODE {
                    let n = self.nodes[cur as usize];
                    if n.expire < best {
                        best = n.expire;
                    }
                    cur = n.next;
                }
            }
        }
        let mut cur = self.ov_head;
        while cur != NONE_NODE {
            let n = self.nodes[cur as usize];
            if n.expire < best {
                best = n.expire;
            }
            cur = n.next;
        }
        (best != u64::MAX).then_some(best)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fifo_order_across_levels_and_cascades() {
        let mut w = HierarchicalTimerWheel::new(16, 0);
        // Same-tick timers in level 0 must fire strictly in insertion order.
        for s in 0..4 {
            w.schedule(s, TimerKind::Pacing, 10);
        }
        // Cascaded same-tick timers across level 1, 2, 3, and overflow.
        for s in 4..7 {
            w.schedule(s, TimerKind::Retrans, 128);
        }
        for s in 7..10 {
            w.schedule(s, TimerKind::Persist, 5000);
        }
        for s in 10..12 {
            w.schedule(s, TimerKind::Rack, 300_000);
        }
        w.schedule(12, TimerKind::Ack, 20_000_000);
        w.schedule(13, TimerKind::Ack, 20_000_000);

        let mut out = Vec::new();
        for t in [10u64, 128, 5000, 300_000, 20_000_000] {
            while let Some((s, _k)) = w.pop_expired(t) {
                out.push((t, s));
            }
        }
        assert_eq!(
            out,
            vec![
                (10, 0),
                (10, 1),
                (10, 2),
                (10, 3),
                (128, 4),
                (128, 5),
                (128, 6),
                (5000, 7),
                (5000, 8),
                (5000, 9),
                (300_000, 10),
                (300_000, 11),
                (20_000_000, 12),
                (20_000_000, 13),
            ]
        );
        assert_eq!(w.active_count(), 0);
        assert_eq!(w.next_deadline(), None);
    }

    #[test]
    fn large_jump_drains_all_deadlines_in_order() {
        let mut w = HierarchicalTimerWheel::new(8, 0);
        let times = [5u64, 63, 64, 4095, 4096, 262_144, 16_777_216, 35_000_000];
        for (i, &t) in times.iter().enumerate().rev() {
            w.schedule(i, TimerKind::Retrans, t);
        }
        let mut got = Vec::new();
        while let Some((i, _)) = w.pop_expired(40_000_000) {
            got.push(times[i]);
        }
        assert_eq!(got, times);
    }
}
