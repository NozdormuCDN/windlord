//! SIMD 16-way H2-fingerprinted open-addressed stream lookup table (`fd -> StreamIdx`).

use alloc::vec;
use alloc::vec::Vec;
use windlord_simd::demux::{CTRL_DELETED, CTRL_EMPTY, probe_free_group16, probe_h2_group16};

const GROUP_SIZE: usize = 16;

#[inline]
const fn hash_fd(fd: u32) -> u64 {
    (fd as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

#[inline]
const fn h2(h: u64) -> u8 {
    ((h >> 57) as u8) & 0x7F
}

/// Flat open-addressed `u32 -> u32` table accelerated by `windlord-simd::demux`.
#[derive(Debug)]
pub struct SimdStreamTable {
    ctrl: Vec<u8>,
    keys: Vec<u32>,
    vals: Vec<u32>,
    mask: usize,
    len: usize,
}

impl SimdStreamTable {
    /// Creates a table with power-of-two capacity (`>= 16`).
    pub fn with_capacity(min_cap: usize) -> Self {
        let cap = min_cap.max(GROUP_SIZE).next_power_of_two();
        Self {
            ctrl: vec![CTRL_EMPTY; cap],
            keys: vec![0; cap],
            vals: vec![0; cap],
            mask: cap - 1,
            len: 0,
        }
    }

    /// Number of live entries.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if empty.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Looks up `fd` using 16-way SIMD H2 tag probing.
    #[inline]
    pub fn get(&self, fd: u32) -> Option<u32> {
        let h = hash_fd(fd);
        let tag = h2(h);
        let num_groups = self.ctrl.len() / GROUP_SIZE;
        let mut g = ((h as usize) & self.mask) / GROUP_SIZE;
        for _ in 0..num_groups {
            let base = g * GROUP_SIZE;
            let group: &[u8; GROUP_SIZE] = self.ctrl[base..base + GROUP_SIZE].try_into().ok()?;
            let mut m = probe_h2_group16(group, tag);
            while m != 0 {
                let bit = m.trailing_zeros() as usize;
                let idx = base + bit;
                if self.keys[idx] == fd {
                    return Some(self.vals[idx]);
                }
                m &= m - 1;
            }
            if probe_h2_group16(group, CTRL_EMPTY) != 0 {
                return None;
            }
            g = (g + 1) & (num_groups - 1);
        }
        None
    }

    /// Inserts or updates `(fd, stream_idx)`.
    pub fn insert(&mut self, fd: u32, val: u32) {
        if (self.len + 1) * 4 >= self.ctrl.len() * 3 {
            self.resize(self.ctrl.len() * 2);
        }
        let h = hash_fd(fd);
        let tag = h2(h);
        let num_groups = self.ctrl.len() / GROUP_SIZE;
        let mut g = ((h as usize) & self.mask) / GROUP_SIZE;
        let mut first_free: Option<usize> = None;

        for _ in 0..num_groups {
            let base = g * GROUP_SIZE;
            if let Ok(group) = <&[u8; GROUP_SIZE]>::try_from(&self.ctrl[base..base + GROUP_SIZE]) {
                let mut m = probe_h2_group16(group, tag);
                while m != 0 {
                    let bit = m.trailing_zeros() as usize;
                    let idx = base + bit;
                    if self.keys[idx] == fd {
                        self.vals[idx] = val;
                        return;
                    }
                    m &= m - 1;
                }
                if first_free.is_none() {
                    let free = probe_free_group16(group);
                    if free != 0 {
                        first_free = Some(base + free.trailing_zeros() as usize);
                    }
                }
                if probe_h2_group16(group, CTRL_EMPTY) != 0 {
                    break;
                }
            }
            g = (g + 1) & (num_groups - 1);
        }

        if let Some(idx) = first_free {
            self.ctrl[idx] = tag;
            self.keys[idx] = fd;
            self.vals[idx] = val;
            self.len += 1;
        }
    }

    /// Removes `fd`, returning its stored value if present.
    pub fn remove(&mut self, fd: u32) -> Option<u32> {
        let h = hash_fd(fd);
        let tag = h2(h);
        let num_groups = self.ctrl.len() / GROUP_SIZE;
        let mut g = ((h as usize) & self.mask) / GROUP_SIZE;
        for _ in 0..num_groups {
            let base = g * GROUP_SIZE;
            let group: &[u8; GROUP_SIZE] = self.ctrl[base..base + GROUP_SIZE].try_into().ok()?;
            let mut m = probe_h2_group16(group, tag);
            while m != 0 {
                let bit = m.trailing_zeros() as usize;
                let idx = base + bit;
                if self.keys[idx] == fd {
                    let prev = self.vals[idx];
                    let has_empty = probe_h2_group16(group, CTRL_EMPTY) != 0;
                    self.ctrl[idx] = if has_empty { CTRL_EMPTY } else { CTRL_DELETED };
                    self.len -= 1;
                    return Some(prev);
                }
                m &= m - 1;
            }
            if probe_h2_group16(group, CTRL_EMPTY) != 0 {
                return None;
            }
            g = (g + 1) & (num_groups - 1);
        }
        None
    }

    fn resize(&mut self, new_cap: usize) {
        let old_ctrl = core::mem::take(&mut self.ctrl);
        let old_keys = core::mem::take(&mut self.keys);
        let old_vals = core::mem::take(&mut self.vals);
        *self = Self::with_capacity(new_cap);
        for (i, &c) in old_ctrl.iter().enumerate() {
            if (c & 0x80) == 0 {
                self.insert(old_keys[i], old_vals[i]);
            }
        }
    }
}
