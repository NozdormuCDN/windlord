//! Dual-mode packet payload pool: `#![no_std]` [`StaticSlab`] and `alloc` [`ArenaPool`].

#[cfg(feature = "alloc")]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

/// Opaque index referencing a live payload slot inside a [`PacketPool`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PoolHandle(pub u32);

impl PoolHandle {
    /// Sentinel value for an empty/unallocated handle.
    pub const NONE: Self = Self(u32::MAX);

    /// Returns `true` if the handle refers to a live slot.
    #[inline]
    pub const fn is_valid(self) -> bool {
        self.0 != u32::MAX
    }
}

/// Fixed-MTU packet payload allocator backing send/receive queues with zero per-packet syscalls.
pub trait PacketPool {
    /// Allocates a slot holding up to `len` payload bytes.
    fn alloc(&mut self, len: usize) -> Option<PoolHandle>;
    /// Returns a slot to the pool.
    fn free(&mut self, handle: PoolHandle);
    /// Returns an immutable slice over the slot's full capacity.
    fn get(&self, handle: PoolHandle) -> &[u8];
    /// Returns a mutable slice over the slot's full capacity.
    fn get_mut(&mut self, handle: PoolHandle) -> &mut [u8];
    /// Maximum payload bytes per slot.
    fn slot_size(&self) -> usize;
    /// Number of currently allocated slots (for leak checks).
    fn live_slots(&self) -> usize;
}

/// Zero-`alloc` `#![no_std]` fixed-size slab pool (up to 64 slots via a single `u64` bitmap).
#[derive(Debug)]
pub struct StaticSlab<const SLOTS: usize, const SLOT_SIZE: usize> {
    data: [[u8; SLOT_SIZE]; SLOTS],
    free_mask: u64,
}

impl<const SLOTS: usize, const SLOT_SIZE: usize> StaticSlab<SLOTS, SLOT_SIZE> {
    /// Creates an empty slab; compile-time asserts `SLOTS <= 64`.
    pub const fn new() -> Self {
        const { assert!(SLOTS > 0 && SLOTS <= 64, "StaticSlab supports 1..=64 slots") };
        let mask = if SLOTS == 64 {
            u64::MAX
        } else {
            (1u64 << SLOTS) - 1
        };
        Self {
            data: [[0u8; SLOT_SIZE]; SLOTS],
            free_mask: mask,
        }
    }

    /// Total static payload storage bytes.
    #[inline]
    pub const fn storage_bytes(&self) -> usize {
        SLOTS * SLOT_SIZE
    }
}

impl<const SLOTS: usize, const SLOT_SIZE: usize> Default for StaticSlab<SLOTS, SLOT_SIZE> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const SLOTS: usize, const SLOT_SIZE: usize> PacketPool for StaticSlab<SLOTS, SLOT_SIZE> {
    #[inline]
    fn alloc(&mut self, len: usize) -> Option<PoolHandle> {
        if len > SLOT_SIZE || self.free_mask == 0 {
            return None;
        }
        let idx = self.free_mask.trailing_zeros();
        self.free_mask &= !(1u64 << idx);
        Some(PoolHandle(idx))
    }

    #[inline]
    fn free(&mut self, handle: PoolHandle) {
        if handle.0 < SLOTS as u32 {
            self.free_mask |= 1u64 << handle.0;
        }
    }

    #[inline]
    fn get(&self, handle: PoolHandle) -> &[u8] {
        &self.data[handle.0 as usize]
    }

    #[inline]
    fn get_mut(&mut self, handle: PoolHandle) -> &mut [u8] {
        &mut self.data[handle.0 as usize]
    }

    #[inline]
    fn slot_size(&self) -> usize {
        SLOT_SIZE
    }

    #[inline]
    fn live_slots(&self) -> usize {
        SLOTS - (self.free_mask.count_ones() as usize)
    }
}

/// Growable fixed-slot arena pool for `alloc`/`std` endpoints (zero steady-state allocations).
#[cfg(feature = "alloc")]
#[derive(Debug)]
pub struct ArenaPool {
    slot_size: usize,
    storage: Vec<u8>,
    free: Vec<u32>,
    total_slots: usize,
}

#[cfg(feature = "alloc")]
impl ArenaPool {
    /// Creates an arena pre-allocated with `initial_slots` slots of `slot_size` bytes.
    pub fn new(slot_size: usize, initial_slots: usize) -> Self {
        let mut free = Vec::with_capacity(initial_slots);
        for i in (0..initial_slots).rev() {
            free.push(i as u32);
        }
        Self {
            slot_size,
            storage: vec![0u8; slot_size * initial_slots],
            free,
            total_slots: initial_slots,
        }
    }

    fn grow(&mut self) {
        let add = self.total_slots.clamp(256, 16_384);
        let old = self.total_slots;
        self.storage
            .resize(self.storage.len() + add * self.slot_size, 0);
        self.free.reserve(add);
        for i in (old..(old + add)).rev() {
            self.free.push(i as u32);
        }
        self.total_slots += add;
    }
}

#[cfg(feature = "alloc")]
impl PacketPool for ArenaPool {
    #[inline]
    fn alloc(&mut self, len: usize) -> Option<PoolHandle> {
        if len > self.slot_size {
            return None;
        }
        if self.free.is_empty() {
            self.grow();
        }
        self.free.pop().map(PoolHandle)
    }

    #[inline]
    fn free(&mut self, handle: PoolHandle) {
        if handle.is_valid() && (handle.0 as usize) < self.total_slots {
            self.free.push(handle.0);
        }
    }

    #[inline]
    fn get(&self, handle: PoolHandle) -> &[u8] {
        let start = (handle.0 as usize) * self.slot_size;
        &self.storage[start..start + self.slot_size]
    }

    #[inline]
    fn get_mut(&mut self, handle: PoolHandle) -> &mut [u8] {
        let start = (handle.0 as usize) * self.slot_size;
        &mut self.storage[start..start + self.slot_size]
    }

    #[inline]
    fn slot_size(&self) -> usize {
        self.slot_size
    }

    #[inline]
    fn live_slots(&self) -> usize {
        self.total_slots.saturating_sub(self.free.len())
    }
}
