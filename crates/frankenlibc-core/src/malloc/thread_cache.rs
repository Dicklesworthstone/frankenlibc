//! Thread-local magazine cache for malloc.
//!
//! Each thread maintains a small cache of recently freed objects per size class,
//! reducing contention on the central allocator. This follows a "magazine"
//! design where batches of objects are moved between the thread cache and
//! the central freelist.

use super::size_class::{NUM_SIZE_CLASSES, SizeClassIndex, size_class_index};

/// Maximum number of cached objects per size class per thread.
pub const MAGAZINE_CAPACITY: usize = 64;

/// Fixed-capacity, zero-allocation LIFO magazine suitable for `.bss` /
/// demand-zeroed per-thread ABI storage.
///
/// Entries are non-zero `u64` tokens (`0` = empty), so an all-zero instance is
/// a valid empty magazine. For `CAP = 31`, `size_of::<FixedMagazine<31>>() == 256`
/// (exact power-of-two stride for 1-cycle shift indexing across the 32 size classes).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct FixedMagazine<const CAP: usize> {
    pub len: usize,
    pub entries: [u64; CAP],
}

impl<const CAP: usize> FixedMagazine<CAP> {
    /// Sentinel denoting an unoccupied slot.
    pub const EMPTY: u64 = 0;

    /// Create an all-zero empty magazine.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            len: 0,
            entries: [Self::EMPTY; CAP],
        }
    }

    /// Pop the most recently pushed non-zero token, or `None` if empty.
    #[inline(always)]
    pub fn pop(&mut self) -> Option<u64> {
        let next_len = self.len.wrapping_sub(1);
        if next_len >= CAP {
            return None;
        }
        self.len = next_len;
        let entry = self.entries[next_len];
        if entry == Self::EMPTY {
            return None;
        }
        Some(entry)
    }

    /// Push a non-zero token into the magazine; returns `false` when full.
    #[inline(always)]
    pub fn push(&mut self, entry: u64) -> bool {
        let index = self.len;
        if index >= CAP {
            return false;
        }
        self.entries[index] = entry;
        self.len = index + 1;
        true
    }

    /// Number of currently cached entries.
    #[inline(always)]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the magazine holds zero entries.
    #[inline(always)]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Drain up to `count` entries in LIFO order into `sink`.
    #[inline]
    pub fn drain_up_to(&mut self, count: usize, mut sink: impl FnMut(u64)) -> usize {
        let mut drained = 0;
        while drained < count {
            let Some(entry) = self.pop() else {
                break;
            };
            sink(entry);
            drained += 1;
        }
        drained
    }
}

impl<const CAP: usize> Default for FixedMagazine<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

const _: () = assert!(std::mem::size_of::<FixedMagazine<31>>() == 256);
const _: () = assert!(std::mem::size_of::<FixedMagazine<63>>() == 512);

/// Per-thread bump cursor over a disjoint claimed slot range in an active slab/segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlabBumpCursor {
    /// 1-based active segment/superblock index (`0` = none active).
    pub active_segment: u16,
    /// Next slot index to dispense from the claimed range.
    pub next_unused_slot: u32,
    /// Exclusive upper bound of the claimed slot range.
    pub bump_end: u32,
}

impl SlabBumpCursor {
    /// Sentinel denoting no active segment/superblock.
    pub const NO_ACTIVE: u16 = 0;

    /// Create an all-zero empty cursor suitable for `.bss` placement.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            active_segment: Self::NO_ACTIVE,
            next_unused_slot: 0,
            bump_end: 0,
        }
    }

    /// Claim the next slot from the local bump cursor without atomics.
    #[inline(always)]
    pub fn next_slot(&mut self) -> Option<(usize, u32)> {
        if self.active_segment == Self::NO_ACTIVE || self.next_unused_slot >= self.bump_end {
            return None;
        }
        let slot = self.next_unused_slot;
        self.next_unused_slot = slot + 1;
        Some(((self.active_segment as usize) - 1, slot))
    }

    /// Reset this cursor to inactive.
    #[inline(always)]
    pub fn clear(&mut self) {
        self.active_segment = Self::NO_ACTIVE;
        self.next_unused_slot = 0;
        self.bump_end = 0;
    }
}

impl Default for SlabBumpCursor {
    fn default() -> Self {
        Self::new()
    }
}

/// Per-size-class magazine (stack of free object offsets).
#[derive(Debug, Clone)]
pub struct Magazine {
    /// Stack of free object offsets.
    objects: Vec<usize>,
    /// Maximum capacity.
    capacity: usize,
}

impl Magazine {
    /// Creates a new empty magazine with the given capacity.
    fn new(capacity: usize) -> Self {
        Self {
            objects: Vec::new(),
            capacity,
        }
    }

    /// Attempts to pop a cached object from this magazine.
    fn pop(&mut self) -> Option<usize> {
        self.objects.pop()
    }

    /// Pushes an object into this magazine.
    ///
    /// Returns `true` if the object was cached, `false` if the magazine is full.
    fn push(&mut self, ptr: usize) -> bool {
        if self.objects.len() < self.capacity {
            self.objects.push(ptr);
            true
        } else {
            false
        }
    }

    /// Returns true if the magazine is full.
    fn is_full(&self) -> bool {
        self.objects.len() >= self.capacity
    }

    /// Drains all objects from the magazine, returning them.
    fn drain(&mut self) -> Vec<usize> {
        std::mem::take(&mut self.objects)
    }
}

/// Per-thread cache containing one magazine per size class.
pub struct ThreadCache {
    /// One magazine per size class bin.
    magazines: Vec<Magazine>,
    /// Total number of cached objects across all magazines.
    total_cached: usize,
}

impl ThreadCache {
    /// Creates a new empty thread cache.
    pub fn new() -> Self {
        Self::default()
    }

    fn magazine(&self, index: SizeClassIndex) -> &Magazine {
        &self.magazines[index.get()]
    }

    fn magazine_mut(&mut self, index: SizeClassIndex) -> &mut Magazine {
        &mut self.magazines[index.get()]
    }

    /// Attempts to allocate from the thread cache for the given size class.
    ///
    /// Returns an object offset from the magazine, or `None` if the magazine
    /// is empty (caller should fall back to central allocator).
    pub fn alloc(&mut self, raw_size_class_index: usize) -> Option<usize> {
        let Ok(index) = size_class_index(raw_size_class_index, "ThreadCache::alloc") else {
            return None;
        };
        self.alloc_index(index)
    }

    /// Attempts to allocate from a pre-validated size class.
    pub(crate) fn alloc_index(&mut self, index: SizeClassIndex) -> Option<usize> {
        let result = self.magazine_mut(index).pop();
        if result.is_some() {
            self.total_cached -= 1;
        }
        result
    }

    /// Returns an object to the thread cache for the given size class.
    ///
    /// Returns `true` if the object was cached. Returns `false` if the
    /// magazine is full (caller should return to central allocator instead).
    pub fn dealloc(&mut self, raw_size_class_index: usize, ptr: usize) -> bool {
        let Ok(index) = size_class_index(raw_size_class_index, "ThreadCache::dealloc") else {
            return false;
        };
        self.dealloc_index(index, ptr)
    }

    /// Returns an object to a pre-validated size class.
    pub(crate) fn dealloc_index(&mut self, index: SizeClassIndex, ptr: usize) -> bool {
        let cached = self.magazine_mut(index).push(ptr);
        if cached {
            self.total_cached += 1;
        }
        cached
    }

    /// Returns whether this magazine can accept a displaced hot-slot object
    /// while the caller keeps one object outside the magazine for the same bin.
    pub(crate) fn can_accept_hot_slot_displacement(&self, index: SizeClassIndex) -> bool {
        self.magazine(index).objects.len() < MAGAZINE_CAPACITY - 1
    }

    /// Returns the total number of cached objects across all magazines.
    pub fn total_cached(&self) -> usize {
        self.total_cached
    }

    /// Drains a specific magazine, returning all cached objects.
    pub fn drain_magazine(&mut self, raw_size_class_index: usize) -> Vec<usize> {
        let Ok(index) = size_class_index(raw_size_class_index, "ThreadCache::drain_magazine")
        else {
            return Vec::new();
        };
        let drained = self.magazine_mut(index).drain();
        self.total_cached -= drained.len();
        drained
    }

    /// Returns true if the magazine for the given size class is full.
    pub fn is_full(&self, raw_size_class_index: usize) -> bool {
        let Ok(index) = size_class_index(raw_size_class_index, "ThreadCache::is_full") else {
            return true;
        };
        self.magazine(index).is_full()
    }
}

impl Default for ThreadCache {
    fn default() -> Self {
        Self {
            magazines: (0..NUM_SIZE_CLASSES)
                .map(|_| Magazine::new(MAGAZINE_CAPACITY))
                .collect(),
            total_cached: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_new_cache_empty() {
        let cache = ThreadCache::new();
        assert_eq!(cache.total_cached(), 0);
    }

    #[test]
    fn test_alloc_empty_returns_none() {
        let mut cache = ThreadCache::new();
        assert!(cache.alloc(0).is_none());
        assert!(cache.alloc(5).is_none());
    }

    #[test]
    fn test_dealloc_and_alloc() {
        let mut cache = ThreadCache::new();
        assert!(cache.dealloc(0, 0x1000));
        assert!(cache.dealloc(0, 0x2000));
        assert_eq!(cache.total_cached(), 2);

        // LIFO order
        assert_eq!(cache.alloc(0), Some(0x2000));
        assert_eq!(cache.alloc(0), Some(0x1000));
        assert!(cache.alloc(0).is_none());
        assert_eq!(cache.total_cached(), 0);
    }

    #[test]
    fn test_different_size_classes() {
        let mut cache = ThreadCache::new();
        assert!(cache.dealloc(0, 0x1000));
        assert!(cache.dealloc(5, 0x2000));

        assert_eq!(cache.alloc(0), Some(0x1000));
        assert!(cache.alloc(0).is_none());
        assert_eq!(cache.alloc(5), Some(0x2000));
        assert!(cache.alloc(5).is_none());
    }

    #[test]
    fn test_magazine_full() {
        let mut cache = ThreadCache::new();
        for i in 0..MAGAZINE_CAPACITY {
            assert!(cache.dealloc(0, i));
        }
        assert!(!cache.dealloc(0, 999)); // Should fail - full
        assert!(cache.is_full(0));
    }

    #[test]
    fn test_out_of_range() {
        let mut cache = ThreadCache::new();
        assert!(cache.alloc(NUM_SIZE_CLASSES).is_none());
        assert!(!cache.dealloc(NUM_SIZE_CLASSES, 0x1000));
    }

    #[test]
    fn test_drain_magazine() {
        let mut cache = ThreadCache::new();
        cache.dealloc(3, 0x1000);
        cache.dealloc(3, 0x2000);
        cache.dealloc(3, 0x3000);

        let drained = cache.drain_magazine(3);
        assert_eq!(drained.len(), 3);
        assert_eq!(cache.total_cached(), 0);
        assert!(cache.alloc(3).is_none());
    }

    #[test]
    fn test_drain_empty_magazine_is_noop() {
        let mut cache = ThreadCache::new();
        let drained = cache.drain_magazine(0);
        assert!(drained.is_empty());
        assert_eq!(cache.total_cached(), 0);
        assert!(cache.alloc(0).is_none());
    }

    #[test]
    fn test_total_cached_matches_magazine_population_under_trace() {
        fn lcg(state: &mut u64) -> u64 {
            *state = state
                .wrapping_mul(2862933555777941757)
                .wrapping_add(3037000493);
            *state
        }

        let mut cache = ThreadCache::new();
        let mut rng = 0x1234_5678_9ABC_DEF0u64;

        for _ in 0..5000 {
            let r = lcg(&mut rng);
            let class = (r as usize) % NUM_SIZE_CLASSES;

            match r % 3 {
                0 => {
                    let ptr = ((r >> 12) as usize) | 0x1000;
                    let _ = cache.dealloc(class, ptr);
                }
                1 => {
                    let _ = cache.alloc(class);
                }
                _ => {
                    let _ = cache.drain_magazine(class);
                }
            }

            let observed: usize = cache.magazines.iter().map(|m| m.objects.len()).sum();
            assert_eq!(cache.total_cached(), observed);
            assert!(cache.total_cached() <= NUM_SIZE_CLASSES * MAGAZINE_CAPACITY);
        }
    }
}
