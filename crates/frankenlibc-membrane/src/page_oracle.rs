//! Two-level page bitmap for ownership queries.
//!
//! Level 1 (L1): Fixed-size array covering the address space in 16M-pointer
//! chunks. Each entry is a flag indicating whether any allocation exists
//! in that chunk.
//!
//! Level 2 (L2): On-demand 512-byte bitmaps tracking individual pages
//! within a chunk.
//!
//! This provides O(1) "is this page ours?" queries without scanning
//! the full arena.

use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use crate::bravo::BravoRwLock;
use crate::util::{ArtifactHashMap, artifact_hash_map};

/// Page size assumed for the oracle (4KB).
const PAGE_SIZE: usize = 4096;

/// Monotonic process-wide virtual-memory & arena page-ownership epoch.
///
/// Bumped with `Ordering::Release` whenever a new 4 KiB page enters
/// `PageOracle` ownership (`0 -> 1` transition in `PageOracle::insert`) and
/// whenever ABI mapping transitions (`mmap`/`munmap`/`mremap`/`mprotect`/
/// `shmdt`/`brk`/fork-child adoption/non-arena registration) can reclassify
/// an address range.
///
/// Paired with `arena_mapping_epoch()` (`Ordering::Acquire`) in
/// `TlsValidationCache`'s 2-slot bloom-negative foreign-page cache so any
/// address whose page becomes arena-owned is invalidated immediately across
/// all threads without waiting for cache eviction.
static ARENA_MAPPING_EPOCH: AtomicU64 = AtomicU64::new(1);

/// Read the current monotonic arena/mapping invalidation epoch.
#[must_use]
#[inline(always)]
pub fn arena_mapping_epoch() -> u64 {
    ARENA_MAPPING_EPOCH.load(Ordering::Acquire)
}

/// Advance the monotonic arena/mapping invalidation epoch, invalidating all
/// thread-local bloom-negative foreign-page cache entries on subsequent lookups.
#[inline]
pub fn bump_arena_mapping_epoch() -> u64 {
    ARENA_MAPPING_EPOCH
        .fetch_add(1, Ordering::Release)
        .wrapping_add(1)
}

/// Number of pages per L2 bitmap (512 bytes * 8 bits = 4096 pages = 16MB).
const PAGES_PER_L2: usize = 4096;
/// Lock-free approximate filter over L1 chunks.
///
/// Each bit means "some chunk hashing here has had an L2 bitmap published."
/// The filter is monotone: removals never clear bits, so it can only produce
/// false positives. A zero bit is enough to skip the read-side map lock.
const L1_FILTER_WORDS: usize = 1024;
const L1_FILTER_BITS: usize = L1_FILTER_WORDS * u64::BITS as usize;

/// Lock-free 100%-safe direct-mapped cache from L1 chunk index to its
/// permanently-owned `Arc<L2Bitmap>` (256 buckets = 4 GiB of distinct 16 MiB
/// chunks cached without `BravoRwLock`, `HashMap`, or `Arc::clone` on hit).
const L2_CACHE_SLOTS: usize = 256;

/// Two-level page ownership bitmap.
pub struct PageOracle {
    /// L2 bitmaps keyed by L1 index (chunk number). Monotonically growing:
    /// inserted `Arc<L2Bitmap>` allocations live until `PageOracle` is dropped.
    l2_maps: BravoRwLock<ArtifactHashMap<usize, Arc<L2Bitmap>>>,
    /// Lock-free direct-mapped L1 -> `Arc<L2Bitmap>` cache avoiding
    /// `BravoRwLock`, `HashMap`, and `Arc` refcount traffic on 99.9%+ of ops.
    l2_cache: Box<[OnceLock<Arc<L2Bitmap>>; L2_CACHE_SLOTS]>,
    /// Approximate lock-free L1 presence filter for fast negative queries.
    l1_presence_filter: Box<[AtomicU64; L1_FILTER_WORDS]>,
    /// Number of pages currently marked owned across all L2 bitmaps.
    owned_pages: AtomicUsize,
    /// Non-zero while `atfork_prepare` holds the fork write guard, forcing all
    /// concurrent `insert`/`query`/`remove` calls through `l2_maps.read()`.
    fork_quiescing: AtomicUsize,
}

/// A bitmap covering PAGES_PER_L2 pages.
struct L2Bitmap {
    /// Immutable L1 chunk key owning this bitmap, used to validate lock-free
    /// `l2_cache` hits with a single `AtomicPtr` load and zero tearing.
    l1_idx: usize,
    /// Atomic array for lock-free refcounting.
    counts: Box<[AtomicU32; PAGES_PER_L2]>,
}

impl L2Bitmap {
    fn new(l1_idx: usize) -> Self {
        let counts: Box<[AtomicU32; PAGES_PER_L2]> =
            std::array::from_fn(|_| AtomicU32::new(0)).into();
        Self { l1_idx, counts }
    }

    #[inline(always)]
    fn set(&self, page_within_chunk: usize) -> bool {
        let slot = &self.counts[page_within_chunk];
        // Fast path: well below u32::MAX saturation, a single `lock xadd`
        // avoids the CAS loop while preserving exact 0->1 transition detection.
        if slot.load(Ordering::Relaxed) < u32::MAX - 4096 {
            return slot.fetch_add(1, Ordering::Release) == 0;
        }
        // Saturating increment near u32::MAX.
        slot.try_update(Ordering::Release, Ordering::Relaxed, |x| {
            Some(if x == u32::MAX { u32::MAX } else { x + 1 })
        })
        .is_ok_and(|previous| previous == 0)
    }

    fn get(&self, page_within_chunk: usize) -> bool {
        self.counts[page_within_chunk].load(Ordering::Acquire) > 0
    }

    fn clear(&self, page_within_chunk: usize) -> bool {
        // Saturating decrement
        self.counts[page_within_chunk]
            .try_update(Ordering::AcqRel, Ordering::Acquire, |x| {
                match x {
                    0 => Some(0),               // Should not happen if balanced
                    u32::MAX => Some(u32::MAX), // Saturated, sticky
                    _ => Some(x - 1),
                }
            })
            .is_ok_and(|previous| previous == 1)
    }
}

/// The page oracle's lock, held across `fork`.
#[must_use]
pub struct PageOracleForkGuard<'a> {
    // Dropped before `fork_quiescing` decrements in `Drop::drop` so readers
    // only resume the lock-free cache once the write guard is released.
    _guard: Option<crate::bravo::BravoForkGuard<'a, ArtifactHashMap<usize, Arc<L2Bitmap>>>>,
    fork_quiescing: &'a AtomicUsize,
}

impl Drop for PageOracleForkGuard<'_> {
    fn drop(&mut self) {
        self._guard = None;
        self.fork_quiescing.fetch_sub(1, Ordering::Release);
    }
}

impl PageOracle {
    /// Hold the L2 map lock across `fork`; see `BravoRwLock::fork_guard`.
    pub fn atfork_prepare(&self) -> PageOracleForkGuard<'_> {
        self.fork_quiescing.fetch_add(1, Ordering::SeqCst);
        let guard = self.l2_maps.fork_guard();
        PageOracleForkGuard {
            _guard: Some(guard),
            fork_quiescing: &self.fork_quiescing,
        }
    }

    /// Create a new empty page oracle.
    #[must_use]
    pub fn new() -> Self {
        Self {
            l2_maps: BravoRwLock::new(artifact_hash_map()),
            l2_cache: std::array::from_fn(|_| OnceLock::new()).into(),
            l1_presence_filter: std::array::from_fn(|_| AtomicU64::new(0)).into(),
            owned_pages: AtomicUsize::new(0),
            fork_quiescing: AtomicUsize::new(0),
        }
    }

    #[inline(always)]
    fn fast_lookup_l2(&self, l1_idx: usize) -> Option<&L2Bitmap> {
        if self.fork_quiescing.load(Ordering::Acquire) != 0 {
            return None;
        }
        let slot = Self::mix_l1_index(l1_idx) & (L2_CACHE_SLOTS - 1);
        let bitmap = self.l2_cache[slot].get()?;
        (bitmap.l1_idx == l1_idx).then_some(bitmap.as_ref())
    }

    #[inline]
    fn cache_l2(&self, l1_idx: usize, bitmap: &Arc<L2Bitmap>) {
        let slot = Self::mix_l1_index(l1_idx) & (L2_CACHE_SLOTS - 1);
        if self.l2_cache[slot].get().is_none() {
            let _ = self.l2_cache[slot].set(Arc::clone(bitmap));
        }
    }

    /// Returns true if no pages are currently marked owned.
    #[must_use]
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.owned_pages.load(Ordering::Acquire) == 0
    }

    /// Lock-free pre-check for whether `addr` could possibly reside in an owned L1 chunk.
    ///
    /// If this returns `false`, [`Self::query`] is guaranteed to return `false`
    /// without acquiring the `l2_maps` read lock.
    #[must_use]
    #[inline(always)]
    pub fn may_contain_addr_lockfree(&self, addr: usize) -> bool {
        if self.is_empty() {
            return false;
        }
        let page = addr / PAGE_SIZE;
        let (l1_idx, _) = Self::decompose(page);
        self.l1_chunk_may_be_present(l1_idx)
    }

    /// Mark all pages covered by an allocation as owned.
    pub fn insert(&self, base: usize, size: usize) {
        if size == 0 {
            return;
        }

        let start_page = base / PAGE_SIZE;
        let end_page = Self::end_page(base, size);

        let mut last_marked_l1 = None;
        for page in start_page..=end_page {
            let (l1_idx, l2_page) = Self::decompose(page);
            if last_marked_l1 != Some(l1_idx) {
                self.mark_l1_chunk_maybe_present(l1_idx);
                last_marked_l1 = Some(l1_idx);
            }

            // Lock-free fast path: hit direct-mapped L2 cache without touching
            // `BravoRwLock` or `HashMap`.
            if let Some(bitmap) = self.fast_lookup_l2(l1_idx) {
                if bitmap.set(l2_page) {
                    self.owned_pages.fetch_add(1, Ordering::Release);
                    bump_arena_mapping_epoch();
                }
                continue;
            }

            // Reader fast path: check if L2 already exists and populate cache.
            {
                let maps = self.l2_maps.read();
                if let Some(bitmap) = maps.get(&l1_idx) {
                    self.cache_l2(l1_idx, bitmap);
                    if bitmap.set(l2_page) {
                        self.owned_pages.fetch_add(1, Ordering::Release);
                        bump_arena_mapping_epoch();
                    }
                    continue;
                }
            }

            // Slow path: create L2 bitmap
            self.l2_maps.with_write(|maps| {
                let bitmap = maps
                    .entry(l1_idx)
                    .or_insert_with(|| Arc::new(L2Bitmap::new(l1_idx)));
                self.cache_l2(l1_idx, bitmap);
                if bitmap.set(l2_page) {
                    self.owned_pages.fetch_add(1, Ordering::Release);
                    bump_arena_mapping_epoch();
                }
            });
        }
    }

    /// Query whether a page is marked as owned.
    ///
    /// No false negatives: if we inserted it, we'll find it.
    #[must_use]
    pub fn query(&self, addr: usize) -> bool {
        if self.is_empty() {
            return false;
        }

        let page = addr / PAGE_SIZE;
        let (l1_idx, l2_page) = Self::decompose(page);
        if !self.l1_chunk_may_be_present(l1_idx) {
            return false;
        }
        if let Some(bitmap) = self.fast_lookup_l2(l1_idx) {
            return bitmap.get(l2_page);
        }

        let maps = self.l2_maps.read();
        if let Some(bitmap) = maps.get(&l1_idx) {
            self.cache_l2(l1_idx, bitmap);
            bitmap.get(l2_page)
        } else {
            false
        }
    }

    /// Lock-free, allocation-free, async-signal-safe page ownership probe.
    ///
    /// Returns:
    /// - `Some(false)` when `addr` is guaranteed not to reside in any owned page,
    /// - `Some(true)` when `addr`'s page is confirmed owned via the lock-free L2 cache,
    /// - `None` when the L2 cache missed or `atfork_prepare` is quiescing (cannot
    ///   decide without acquiring `l2_maps`).
    #[must_use]
    #[inline]
    pub fn query_lockfree(&self, addr: usize) -> Option<bool> {
        if self.is_empty() {
            return Some(false);
        }
        let page = addr / PAGE_SIZE;
        let (l1_idx, l2_page) = Self::decompose(page);
        if !self.l1_chunk_may_be_present(l1_idx) {
            return Some(false);
        }
        self.fast_lookup_l2(l1_idx)
            .map(|bitmap| bitmap.get(l2_page))
    }

    /// Remove ownership marks for pages covered by an allocation.
    pub fn remove(&self, base: usize, size: usize) {
        if size == 0 {
            return;
        }

        let start_page = base / PAGE_SIZE;
        let end_page = Self::end_page(base, size);

        if start_page == end_page {
            let (l1_idx, l2_page) = Self::decompose(start_page);
            if let Some(bitmap) = self.fast_lookup_l2(l1_idx) {
                if bitmap.clear(l2_page) {
                    self.owned_pages.fetch_sub(1, Ordering::Release);
                }
                return;
            }
        }

        let maps = self.l2_maps.read();
        for page in start_page..=end_page {
            let (l1_idx, l2_page) = Self::decompose(page);
            if let Some(bitmap) = maps.get(&l1_idx) {
                self.cache_l2(l1_idx, bitmap);
                if bitmap.clear(l2_page) {
                    self.owned_pages.fetch_sub(1, Ordering::Release);
                }
            }
        }
    }

    /// Decompose a global page number into (L1 index, L2 page offset).
    #[inline(always)]
    fn decompose(page: usize) -> (usize, usize) {
        let l1_idx = page / PAGES_PER_L2;
        let l2_page = page % PAGES_PER_L2;
        (l1_idx, l2_page)
    }

    #[inline(always)]
    fn end_page(base: usize, size: usize) -> usize {
        base.saturating_add(size.saturating_sub(1)) / PAGE_SIZE
    }

    #[inline(always)]
    fn mark_l1_chunk_maybe_present(&self, l1_idx: usize) {
        let (word, mask) = Self::l1_filter_word_and_mask(l1_idx);
        let slot = &self.l1_presence_filter[word];
        if slot.load(Ordering::Relaxed) & mask == 0 {
            slot.fetch_or(mask, Ordering::Release);
        }
    }

    #[inline(always)]
    fn l1_chunk_may_be_present(&self, l1_idx: usize) -> bool {
        let (word, mask) = Self::l1_filter_word_and_mask(l1_idx);
        self.l1_presence_filter[word].load(Ordering::Acquire) & mask != 0
    }

    #[inline(always)]
    fn l1_filter_word_and_mask(l1_idx: usize) -> (usize, u64) {
        let bit = Self::mix_l1_index(l1_idx) & (L1_FILTER_BITS - 1);
        (
            bit / u64::BITS as usize,
            1_u64 << (bit % u64::BITS as usize),
        )
    }

    #[inline(always)]
    fn mix_l1_index(value: usize) -> usize {
        let value = value as u64;
        // The filter consumes only the low 16 bits. XOR-folding every 16-bit
        // lane is balanced over each 2^16-sized block: with the upper lanes
        // fixed, the low lane remains a bijection onto all filter buckets.
        // That gives the monotone presence filter the dispersion it needs
        // without two dependent 64-bit multiplies on every negative query.
        (value ^ (value >> 16) ^ (value >> 32) ^ (value >> 48)) as usize
    }
}

impl Default for PageOracle {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l2_refcounts_report_only_ownership_transitions() {
        let bitmap = L2Bitmap::new(0);
        assert!(!bitmap.clear(0));
        assert!(!bitmap.get(0));
        assert!(bitmap.set(0));
        assert!(!bitmap.set(0));
        assert!(!bitmap.clear(0));
        assert!(bitmap.get(0));
        assert!(bitmap.clear(0));
        assert!(!bitmap.get(0));
        assert!(!bitmap.clear(0));
    }

    #[test]
    fn l2_saturated_refcount_stays_owned() {
        let bitmap = L2Bitmap::new(0);
        bitmap.counts[0].store(u32::MAX - 1, Ordering::Relaxed);
        assert!(!bitmap.set(0));
        assert_eq!(bitmap.counts[0].load(Ordering::Acquire), u32::MAX);
        assert!(!bitmap.set(0));
        assert!(!bitmap.clear(0));
        assert_eq!(bitmap.counts[0].load(Ordering::Acquire), u32::MAX);
        assert!(bitmap.get(0));
        assert!(!bitmap.get(1));
    }

    #[test]
    fn insert_and_query() {
        let oracle = PageOracle::new();
        let base = 0x1000; // page-aligned
        assert!(oracle.is_empty());
        oracle.insert(base, 4096);

        assert!(!oracle.is_empty());
        assert!(oracle.query(base));
        assert!(oracle.query(base + 2048));
        assert!(!oracle.query(base + 8192));
    }

    #[test]
    fn multi_page_allocation() {
        let oracle = PageOracle::new();
        let base = 0x10000;
        oracle.insert(base, 3 * PAGE_SIZE);

        assert!(oracle.query(base));
        assert!(oracle.query(base + PAGE_SIZE));
        assert!(oracle.query(base + 2 * PAGE_SIZE));
        assert!(!oracle.query(base + 3 * PAGE_SIZE));
    }

    #[test]
    fn no_false_negatives() {
        let oracle = PageOracle::new();
        let allocations: Vec<(usize, usize)> = (0..100)
            .map(|i| (0x100000 + i * 0x10000, (i + 1) * 256))
            .collect();

        for &(base, size) in &allocations {
            oracle.insert(base, size);
        }

        for &(base, _size) in &allocations {
            assert!(oracle.query(base), "false negative at {base:#x}");
        }
    }

    #[test]
    fn remove_works() {
        let oracle = PageOracle::new();
        let base = 0x2000;
        oracle.insert(base, 4096);
        assert!(oracle.query(base));

        oracle.remove(base, 4096);
        assert!(oracle.is_empty());
        assert!(!oracle.query(base));
    }

    #[test]
    fn empty_oracle_returns_false() {
        let oracle = PageOracle::new();
        assert!(!oracle.query(0x1000));
        assert!(!oracle.query(0xDEAD_BEEF));
    }

    #[test]
    fn l1_presence_filter_is_monotone() {
        let oracle = PageOracle::new();
        let base = 0x4000_0000;
        let (l1_idx, _) = PageOracle::decompose(base / PAGE_SIZE);

        assert!(!oracle.l1_chunk_may_be_present(l1_idx));
        oracle.insert(base, 4096);
        assert!(oracle.l1_chunk_may_be_present(l1_idx));
        oracle.remove(base, 4096);
        assert!(oracle.l1_chunk_may_be_present(l1_idx));
        assert!(!oracle.query(base));
    }

    #[test]
    fn l1_filter_fold_is_balanced_for_each_low_lane() {
        for upper_lanes in [0usize, 0x1234_5678_9abc_0000_u64 as usize] {
            let mut seen = [false; L1_FILTER_BITS];
            for low_lane in 0..L1_FILTER_BITS {
                let bit = PageOracle::mix_l1_index(upper_lanes | low_lane) & (L1_FILTER_BITS - 1);
                assert!(!seen[bit], "duplicate filter bucket {bit}");
                seen[bit] = true;
            }
            assert!(seen.into_iter().all(|present| present));
        }
    }

    #[test]
    fn insert_and_remove_saturate_ranges_at_address_space_end() {
        let oracle = PageOracle::new();
        let base = usize::MAX - 7;
        let size = 9;

        oracle.insert(base, size);
        assert!(oracle.query(base));
        assert!(oracle.query(usize::MAX));

        oracle.remove(base, size);
        assert!(oracle.is_empty());
        assert!(!oracle.query(base));
        assert!(!oracle.query(usize::MAX));
    }
}
