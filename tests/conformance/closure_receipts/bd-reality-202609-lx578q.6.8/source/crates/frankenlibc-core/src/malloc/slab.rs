//! Lock-free 2 MiB-aligned superblock slab geometry and metadata engine.
//!
//! Provides the `#![deny(unsafe_code)]` clean-room slab/superblock foundation
//! shared between `frankenlibc-core` and deployed `frankenlibc-abi`:
//! - Exact 2 MiB superblock alignment (`ptr & SUPERBLOCK_MASK` in 1 bitwise AND)
//! - `RLIMIT_DATA`/`RLIMIT_AS`-safe 4 MiB `PROT_NONE | MAP_NORESERVE` trim plan
//! - Demand-committed 32 KiB granules (64 granules per 2 MiB superblock)
//! - Division-free slot indexing via [`size_class::slot_index_from_reciprocal`]
//! - Lock-free per-superblock bump cursor and spill-bitmap coordination

use super::size_class::{
    SizeClassIndex, size_for_index, slot_index_from_reciprocal, slot_index_reciprocal,
};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// Log2 of a superblock size (`2 MiB = 1 << 21`).
pub const SUPERBLOCK_SHIFT: usize = 21;

/// Size and alignment of one superblock (`2 MiB`).
pub const SUPERBLOCK_SIZE: usize = 1 << SUPERBLOCK_SHIFT;

/// Bitmask extracting the 2 MiB-aligned superblock base from any interior address.
pub const SUPERBLOCK_MASK: usize = !(SUPERBLOCK_SIZE - 1);

/// Demand-committed write granule inside a superblock (`32 KiB`).
pub const SUPERBLOCK_GRANULE: usize = 32 * 1024;

/// Number of `32 KiB` granules inside one `2 MiB` superblock (`64`).
pub const SUPERBLOCK_GRANULES: usize = SUPERBLOCK_SIZE / SUPERBLOCK_GRANULE;

/// Number of consecutive slots claimed per slow-path bump refill.
pub const SUPERBLOCK_BUMP_CHUNK: u32 = 32;

/// Minimum slot alignment/size supported by hardened superblocks (32 bytes,
/// matching `AllocationArena`'s `>= 32`-byte fingerprint header alignment).
pub const SUPERBLOCK_MIN_SLOT_SIZE: usize = 32;

/// Maximum slot count in any superblock (`2 MiB / 32B = 65,536`).
pub const SUPERBLOCK_MAX_SLOTS: usize = SUPERBLOCK_SIZE / SUPERBLOCK_MIN_SLOT_SIZE;

/// Number of 64-bit atomic words in one superblock's lock-free spill bitmap (`1,024`).
pub const SUPERBLOCK_SPILL_WORDS: usize = SUPERBLOCK_MAX_SLOTS / 64;

/// Exact trim plan converting an arbitrary page-aligned `2 * SUPERBLOCK_SIZE`
/// (`4 MiB`) `PROT_NONE | MAP_NORESERVE` reservation into one `2 MiB`-aligned
/// `2 MiB` superblock window with zero wasted virtual address space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuperblockTrimPlan {
    /// Leading unaligned region to `munmap` (`len == 0` when already aligned).
    pub prefix_base: usize,
    pub prefix_len: usize,
    /// Resulting exact `2 MiB`-aligned superblock base.
    pub aligned_base: usize,
    /// Trailing slack region to `munmap` (`len == 0` when ending on alignment).
    pub suffix_base: usize,
    pub suffix_len: usize,
}

impl SuperblockTrimPlan {
    /// Compute the exact leading/trailing trim plan for a `raw_len`-byte
    /// mapping starting at `raw_base`. Returns `None` if `raw_len < 2 * SUPERBLOCK_SIZE`
    /// or arithmetic overflows.
    #[must_use]
    pub const fn plan(raw_base: usize, raw_len: usize) -> Option<Self> {
        if raw_base == 0 || raw_len < SUPERBLOCK_SIZE * 2 {
            return None;
        }
        let Some(raw_end) = raw_base.checked_add(raw_len) else {
            return None;
        };
        let Some(aligned_plus) = raw_base.checked_add(SUPERBLOCK_SIZE - 1) else {
            return None;
        };
        let aligned_base = aligned_plus & SUPERBLOCK_MASK;
        let Some(aligned_end) = aligned_base.checked_add(SUPERBLOCK_SIZE) else {
            return None;
        };
        if aligned_end > raw_end {
            return None;
        }
        let prefix_len = aligned_base - raw_base;
        let suffix_len = raw_end - aligned_end;
        Some(Self {
            prefix_base: raw_base,
            prefix_len,
            aligned_base,
            suffix_base: aligned_end,
            suffix_len,
        })
    }
}

/// Immutable per-class geometry of a `2 MiB`-aligned superblock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuperblockLayout {
    pub class_index: u32,
    pub slot_size: u32,
    pub slot_count: u32,
    pub slot_reciprocal: u32,
}

impl SuperblockLayout {
    /// Build the exact superblock layout for a validated size class.
    #[must_use]
    pub fn for_class(class: SizeClassIndex) -> Option<Self> {
        let class_index = class.get();
        let slot_size = size_for_index(class);
        if !(SUPERBLOCK_MIN_SLOT_SIZE..=SUPERBLOCK_SIZE).contains(&slot_size) {
            return None;
        }
        let slot_count = SUPERBLOCK_SIZE / slot_size;
        let slot_reciprocal = slot_index_reciprocal(class_index)?;
        Some(Self {
            class_index: class_index as u32,
            slot_size: slot_size as u32,
            slot_count: slot_count as u32,
            slot_reciprocal,
        })
    }

    /// Derive the `2 MiB`-aligned superblock base address in 1 bitwise AND.
    #[inline(always)]
    #[must_use]
    pub const fn superblock_base(addr: usize) -> usize {
        addr & SUPERBLOCK_MASK
    }

    /// Return the exact starting address of `slot_index` inside `base`.
    #[inline(always)]
    #[must_use]
    pub const fn slot_addr(self, base: usize, slot_index: u32) -> usize {
        base + (slot_index as usize) * (self.slot_size as usize)
    }

    /// Resolve `addr` inside a superblock starting at `base` to its exact slot
    /// index without hardware division. Returns `None` if `addr` is outside
    /// `[base, base + slot_count * slot_size)` or not aligned to the slot base.
    #[inline(always)]
    #[must_use]
    pub fn exact_slot_index(self, base: usize, addr: usize) -> Option<u32> {
        if addr < base {
            return None;
        }
        let offset = addr - base;
        let used_bytes = (self.slot_count as usize) * (self.slot_size as usize);
        if offset >= used_bytes {
            return None;
        }
        let idx = slot_index_from_reciprocal(self.slot_reciprocal, offset);
        if idx >= self.slot_count as usize || idx * (self.slot_size as usize) != offset {
            return None;
        }
        Some(idx as u32)
    }

    /// Return the 64-bit mask of `32 KiB` granules touched by slots `start..end`.
    #[inline(always)]
    #[must_use]
    pub const fn granule_mask_for_slots(self, start: u32, end: u32) -> u64 {
        if start >= end || end > self.slot_count {
            return 0;
        }
        let first_byte = (start as usize) * (self.slot_size as usize);
        let last_byte = (end as usize) * (self.slot_size as usize) - 1;
        let first_g = first_byte / SUPERBLOCK_GRANULE;
        let last_g = last_byte / SUPERBLOCK_GRANULE;
        if last_g >= SUPERBLOCK_GRANULES {
            return 0;
        }
        let width = last_g - first_g + 1;
        let raw_mask = if width >= 64 {
            u64::MAX
        } else {
            (1u64 << width) - 1
        };
        raw_mask << first_g
    }
}

/// Superblock descriptor lifecycle sentinels for [`SuperblockDescriptor::base`].
pub const SUPERBLOCK_STATE_UNUSED: usize = 0;
pub const SUPERBLOCK_STATE_INITIALIZING: usize = 1;

/// Out-of-band lock-free superblock descriptor (all-zero = unused, `.bss`-safe).
///
/// Storing descriptors out-of-band keeps superblock metadata unreachable from
/// caller heap overflows and allows `O(1)` lookup by masking `addr & SUPERBLOCK_MASK`.
#[repr(C, align(32))]
pub struct SuperblockDescriptor {
    /// `0` = unused, `1` = initializing, otherwise exact `2 MiB`-aligned base.
    pub base: AtomicUsize,
    /// Size-class index in `0..NUM_SIZE_CLASSES`.
    pub class_index: AtomicU32,
    /// Slot size in bytes.
    pub slot_size: AtomicU32,
    /// Total number of slots in this superblock.
    pub slot_count: AtomicU32,
    /// Magic reciprocal for division-free slot index calculation.
    pub slot_reciprocal: AtomicU32,
    /// 64-bit mask of `32 KiB` granules already promoted to `PROT_READ | PROT_WRITE`.
    pub writable_granules: AtomicU64,
    /// Lock-free bump cursor (`0..=slot_count`).
    pub next_unused_slot: AtomicU32,
    /// Exact atomic count of slots currently published in this superblock's spill bitmap.
    pub has_spills: AtomicU32,
    /// Relaxed starting word index hint for `O(1)` spill-bitmap refill scans.
    pub spill_hint: AtomicU32,
}

impl SuperblockDescriptor {
    /// Create an all-zero unused descriptor suitable for `.bss` static arrays.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            base: AtomicUsize::new(SUPERBLOCK_STATE_UNUSED),
            class_index: AtomicU32::new(0),
            slot_size: AtomicU32::new(0),
            slot_count: AtomicU32::new(0),
            slot_reciprocal: AtomicU32::new(0),
            writable_granules: AtomicU64::new(0),
            next_unused_slot: AtomicU32::new(0),
            has_spills: AtomicU32::new(0),
            spill_hint: AtomicU32::new(0),
        }
    }

    /// Attempt to claim this unused descriptor for initialization.
    #[inline]
    pub fn try_claim_init(&self) -> bool {
        self.base
            .compare_exchange(
                SUPERBLOCK_STATE_UNUSED,
                SUPERBLOCK_STATE_INITIALIZING,
                Ordering::AcqRel,
                Ordering::Relaxed,
            )
            .is_ok()
    }

    /// Abort initialization and return this descriptor to `UNUSED`.
    #[inline]
    pub fn abort_init(&self) {
        self.base.store(SUPERBLOCK_STATE_UNUSED, Ordering::Release);
    }

    /// Publish immutable layout metadata and the aligned base address.
    #[inline]
    pub fn publish(&self, base: usize, layout: SuperblockLayout) {
        debug_assert_eq!(base & !SUPERBLOCK_MASK, 0);
        debug_assert!(base > SUPERBLOCK_STATE_INITIALIZING);
        self.class_index
            .store(layout.class_index, Ordering::Relaxed);
        self.slot_size.store(layout.slot_size, Ordering::Relaxed);
        self.slot_count.store(layout.slot_count, Ordering::Relaxed);
        self.slot_reciprocal
            .store(layout.slot_reciprocal, Ordering::Relaxed);
        self.writable_granules.store(0, Ordering::Relaxed);
        self.next_unused_slot.store(0, Ordering::Relaxed);
        self.has_spills.store(0, Ordering::Relaxed);
        self.spill_hint.store(0, Ordering::Relaxed);
        self.base.store(base, Ordering::Release);
    }

    /// Return the published `(base, layout)` if live, else `None`.
    #[inline(always)]
    pub fn live_layout(&self) -> Option<(usize, SuperblockLayout)> {
        let base = self.base.load(Ordering::Acquire);
        if base <= SUPERBLOCK_STATE_INITIALIZING {
            return None;
        }
        Some((
            base,
            SuperblockLayout {
                class_index: self.class_index.load(Ordering::Relaxed),
                slot_size: self.slot_size.load(Ordering::Relaxed),
                slot_count: self.slot_count.load(Ordering::Relaxed),
                slot_reciprocal: self.slot_reciprocal.load(Ordering::Relaxed),
            },
        ))
    }

    /// Lock-free claim of up to `chunk_slots` fresh slots from the bump cursor.
    /// Returns `Some((start_slot, end_slot))` with `start_slot < end_slot <= slot_count`.
    #[inline]
    pub fn claim_bump_chunk(&self, chunk_slots: u32) -> Option<(u32, u32)> {
        let slot_count = self.slot_count.load(Ordering::Relaxed);
        let chunk = chunk_slots.max(1);
        let mut current = self.next_unused_slot.load(Ordering::Relaxed);
        loop {
            if current >= slot_count {
                return None;
            }
            let end = current.saturating_add(chunk).min(slot_count);
            match self.next_unused_slot.compare_exchange_weak(
                current,
                end,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some((current, end)),
                Err(observed) => current = observed,
            }
        }
    }

    /// Compute the bitmask of `32 KiB` granules within `required_mask` that
    /// have not yet been marked writable.
    #[inline(always)]
    pub fn missing_granules(&self, required_mask: u64) -> u64 {
        required_mask & !self.writable_granules.load(Ordering::Acquire)
    }

    /// Record that `promoted_mask` granules are now `PROT_READ | PROT_WRITE`.
    #[inline(always)]
    pub fn mark_granules_writable(&self, promoted_mask: u64) {
        if promoted_mask != 0 {
            self.writable_granules
                .fetch_or(promoted_mask, Ordering::Release);
        }
    }
}

impl Default for SuperblockDescriptor {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::malloc::size_class::{NUM_SIZE_CLASSES, aligned_bin_index, size_class_index};

    #[test]
    fn trim_plan_produces_exact_2mib_alignment() {
        for offset in [0usize, 4096, 65536, SUPERBLOCK_SIZE - 4096, SUPERBLOCK_SIZE] {
            let raw_base = 0x7000_0000_0000usize + offset;
            let raw_len = SUPERBLOCK_SIZE * 2;
            let plan = SuperblockTrimPlan::plan(raw_base, raw_len).expect("valid trim plan");
            assert_eq!(plan.aligned_base & !SUPERBLOCK_MASK, 0);
            assert!(plan.aligned_base >= raw_base);
            assert!(plan.aligned_base + SUPERBLOCK_SIZE <= raw_base + raw_len);
            assert_eq!(plan.prefix_len + SUPERBLOCK_SIZE + plan.suffix_len, raw_len);
            assert_eq!(plan.prefix_base + plan.prefix_len, plan.aligned_base);
            assert_eq!(plan.aligned_base + SUPERBLOCK_SIZE, plan.suffix_base);
        }
    }

    #[test]
    fn superblock_layout_roundtrips_every_eligible_size_class() {
        let base = 0x7000_0020_0000usize;
        for raw_idx in 0..NUM_SIZE_CLASSES {
            let class = size_class_index(raw_idx, "test").unwrap();
            let size = size_for_index(class);
            if size < SUPERBLOCK_MIN_SLOT_SIZE {
                assert!(SuperblockLayout::for_class(class).is_none());
                continue;
            }
            let layout = SuperblockLayout::for_class(class).expect("eligible class");
            assert!(layout.slot_count >= 64);
            for slot in [0, 1, layout.slot_count / 2, layout.slot_count - 1] {
                let addr = layout.slot_addr(base, slot);
                assert_eq!(SuperblockLayout::superblock_base(addr), base);
                assert_eq!(layout.exact_slot_index(base, addr), Some(slot));
                // Interior offset must fail exact_slot_index.
                assert_eq!(layout.exact_slot_index(base, addr + 1), None);
            }
            let mask_first = layout.granule_mask_for_slots(0, 1);
            assert_eq!(mask_first, 1);
            let mask_all = layout.granule_mask_for_slots(0, layout.slot_count);
            assert_ne!(mask_all, 0);
        }
    }

    #[test]
    fn aligned_bin_slots_honor_requested_alignment() {
        let base = 0x7000_0020_0000usize;
        for align in [32usize, 64, 128, 256, 512, 1024, 2048, 4096] {
            for size in [1usize, 32, 48, 64, 100, 300, 1000, 4096, 16384, 32768] {
                let class = aligned_bin_index(size, align).expect("must find class");
                let layout = SuperblockLayout::for_class(class).expect("layout");
                assert!(layout.slot_size as usize >= size);
                assert_eq!((layout.slot_size as usize) % align, 0);
                for slot in 0..layout.slot_count.min(16) {
                    let addr = layout.slot_addr(base, slot);
                    assert_eq!(addr % align, 0);
                }
            }
        }
    }

    #[test]
    fn descriptor_lifecycle_bump_and_granule_tracking() {
        let desc = SuperblockDescriptor::new();
        assert!(desc.live_layout().is_none());
        assert!(desc.try_claim_init());
        assert!(!desc.try_claim_init());
        let class = aligned_bin_index(64, 32).unwrap();
        let layout = SuperblockLayout::for_class(class).unwrap();
        desc.publish(0x7000_0040_0000, layout);
        let (base, live) = desc.live_layout().expect("live");
        assert_eq!(base, 0x7000_0040_0000);
        assert_eq!(live, layout);

        let (s0, e0) = desc.claim_bump_chunk(32).expect("chunk 0");
        assert_eq!((s0, e0), (0, 32));
        let req = live.granule_mask_for_slots(s0, e0);
        assert_eq!(desc.missing_granules(req), req);
        desc.mark_granules_writable(req);
        assert_eq!(desc.missing_granules(req), 0);
    }
}
