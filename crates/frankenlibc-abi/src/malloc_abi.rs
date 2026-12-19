//! ABI layer for memory allocation functions (`malloc`, `free`, `calloc`, `realloc`).
//!
//! These functions integrate with the membrane's generational arena for temporal safety.
//! All allocations are tracked with fingerprint headers and canaries for buffer overflow
//! detection. Double-free and use-after-free are caught via generation counters and
//! quarantine queues.
//!
//! In test mode, this module is suppressed to avoid shadowing the system allocator
//! (which would cause infinite recursion in the test binary itself).

use std::cell::UnsafeCell;
use std::ffi::{c_int, c_void};
use std::fmt::Write as _;
use std::sync::OnceLock;
use std::sync::atomic::{
    AtomicBool, AtomicI32, AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};

use frankenlibc_core::errno::{EINVAL, ENOMEM};
use frankenlibc_core::malloc::large::LargeAllocator;
use frankenlibc_core::malloc::size_class::{
    MAX_SLOT_OFFSET, MAX_SMALL_SIZE, NUM_SIZE_CLASSES, aligned_bin_index, bin_size,
    slot_index_from_reciprocal, slot_index_reciprocal, small_bin_index,
};
use frankenlibc_core::malloc::slab::{
    SUPERBLOCK_BUMP_CHUNK, SUPERBLOCK_GRANULE, SUPERBLOCK_GRANULES, SUPERBLOCK_MASK,
    SUPERBLOCK_SHIFT, SUPERBLOCK_SIZE, SUPERBLOCK_SPILL_WORDS, SuperblockDescriptor,
    SuperblockLayout, SuperblockTrimPlan,
};
use frankenlibc_core::malloc::thread_cache::{FixedMagazine, SlabBumpCursor};
use frankenlibc_membrane::MEMBRANE_SCHEMA_VERSION;
use frankenlibc_membrane::arena::{AllocationArena, CachedIntegrityVerdict, FreeResult};
use frankenlibc_membrane::check_oracle::CheckStage;
use frankenlibc_membrane::fingerprint::{AllocationFingerprint, CANARY_SIZE, FINGERPRINT_SIZE};
use frankenlibc_membrane::galois::PointerAbstraction;
use frankenlibc_membrane::heal::{HealingAction, RepairLogContext, global_healing_policy};
use frankenlibc_membrane::lattice::SafetyState;
use frankenlibc_membrane::runtime_math::{ApiFamily, MembraneAction};
use frankenlibc_membrane::util::now_utc_iso_like;

use crate::errno_abi::set_abi_errno;
use crate::htm_fast_path::HtmSite;
use crate::runtime_policy;
use crate::signal_abi::{SignalCriticalSectionKind, enter_signal_critical_section};
use frankenlibc_core::syscall as raw_syscall;

#[path = "segment_mapping.rs"]
mod segment_mapping;
#[cfg(debug_assertions)]
#[doc(hidden)]
pub use segment_mapping::tests as segment_mapping_tests;

type HostMallocFn = unsafe extern "C" fn(usize) -> *mut c_void;
type HostCallocFn = unsafe extern "C" fn(usize, usize) -> *mut c_void;
type HostReallocFn = unsafe extern "C" fn(*mut c_void, usize) -> *mut c_void;
type HostFreeFn = unsafe extern "C" fn(*mut c_void);
type HostMemalignFn = unsafe extern "C" fn(usize, usize) -> *mut c_void;
type HostMallocUsableSizeFn = unsafe extern "C" fn(*mut c_void) -> usize;

static HOST_MALLOC_FN: OnceLock<usize> = OnceLock::new();
static HOST_CALLOC_FN: OnceLock<usize> = OnceLock::new();
static HOST_REALLOC_FN: OnceLock<usize> = OnceLock::new();
static HOST_FREE_FN: OnceLock<usize> = OnceLock::new();
static HOST_MEMALIGN_FN: OnceLock<usize> = OnceLock::new();
static HOST_MALLOC_USABLE_SIZE_FN: OnceLock<usize> = OnceLock::new();
static HOST_ALLOCATOR_RAW_FALLBACK_HITS: AtomicU64 = AtomicU64::new(0);
static HOST_ALLOCATOR_DLVSYM_FALLBACK_HITS: AtomicU64 = AtomicU64::new(0);
static SIZE_CLASS_OBSERVE_TICKS: AtomicU32 = AtomicU32::new(0);
#[cfg(not(feature = "standalone"))]
static HOST_ALLOCATOR_INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Bootstrap-safe, immortal storage whose unused pages are not charged to
/// RLIMIT_DATA. Permissions only increase. There is deliberately no initializing
/// lock: a signal handler or fork child can finish an interrupted reservation or
/// permission upgrade instead of waiting for a thread that cannot run.
struct DemandZeroRegion {
    len: usize,
    base: AtomicUsize,
    writable: [AtomicU64; 64],
}

impl DemandZeroRegion {
    const GRANULE: usize = 64 * 1024;
    const MAX_LEN: usize = 64 * 64 * Self::GRANULE;

    const fn new(len: usize) -> Self {
        assert!(len > 0 && len <= Self::MAX_LEN);
        Self {
            len: len.next_multiple_of(Self::GRANULE),
            base: AtomicUsize::new(0),
            writable: [const { AtomicU64::new(0) }; 64],
        }
    }

    #[cold]
    fn reserve(&self) -> Option<usize> {
        let existing = self.base.load(Ordering::Acquire);
        if existing != 0 {
            return Some(existing);
        }
        let mapping_len = self.len + Self::GRANULE;
        // SAFETY: the kernel chooses a fresh inaccessible anonymous mapping.
        // The raw syscall does not allocate or enter our interposed ABI.
        let mapping = unsafe {
            raw_syscall::sys_mmap(
                std::ptr::null_mut(),
                mapping_len,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                -1,
                0,
            )
        }
        .ok()?;
        let aligned = (mapping as usize + Self::GRANULE - 1) & !(Self::GRANULE - 1);
        match self
            .base
            .compare_exchange(0, aligned, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Some(aligned),
            Err(published) => {
                // SAFETY: this losing reservation was never published, has no
                // users, and is distinct from the winning mapping.
                let _ = unsafe { raw_syscall::sys_munmap(mapping, mapping_len) };
                Some(published)
            }
        }
    }

    #[inline]
    fn range_is_writable(&self, start: usize, end: usize) -> bool {
        if start >= end || end > self.len {
            return false;
        }
        let first = start / Self::GRANULE;
        let last = (end - 1) / Self::GRANULE;
        for granule in first..=last {
            if self.writable[granule / 64].load(Ordering::Acquire) & (1u64 << (granule % 64)) == 0 {
                return false;
            }
        }
        true
    }

    #[inline]
    fn enable(&self, start: usize, end: usize) -> Option<usize> {
        if start >= end || end > self.len {
            return None;
        }
        let mut base = self.base.load(Ordering::Acquire);
        if base == 0 {
            base = self.reserve()?;
        }
        if !self.range_is_writable(start, end) {
            self.enable_cold(base, start, end)?;
        }
        Some(base)
    }

    #[cold]
    fn enable_cold(&self, base: usize, start: usize, end: usize) -> Option<()> {
        let first = start / Self::GRANULE;
        let last = (end - 1) / Self::GRANULE;
        // SAFETY: this aligned range is entirely within our immortal mapping.
        // Concurrent upgrades are idempotent, and no caller clears or unmaps
        // published storage. Only successful upgrades publish permission bits.
        unsafe {
            raw_syscall::sys_mprotect(
                (base + first * Self::GRANULE) as *mut u8,
                (last - first + 1) * Self::GRANULE,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        }
        .ok()?;
        for granule in first..=last {
            self.writable[granule / 64].fetch_or(1u64 << (granule % 64), Ordering::Release);
        }
        Some(())
    }
}

/// Types used in demand-zero storage must have a valid all-zero representation
/// equivalent to their empty constructor, with no initialization side effects.
///
/// # Safety
/// Every zero byte pattern (including padding) must initialize a valid `Self`;
/// references are shared only under the type's existing synchronization rules.
unsafe trait DemandZero: Sync {}

// SAFETY: AtomicUsize::new(0) has an all-zero representation.
unsafe impl DemandZero for AtomicUsize {}

struct DemandZeroArray<T: DemandZero, const N: usize> {
    region: DemandZeroRegion,
    marker: std::marker::PhantomData<T>,
}

impl<T: DemandZero, const N: usize> DemandZeroArray<T, N> {
    const fn new() -> Self {
        assert!(std::mem::align_of::<T>() <= DemandZeroRegion::GRANULE);
        assert!(std::mem::size_of::<T>() > 0);
        Self {
            region: DemandZeroRegion::new(N * std::mem::size_of::<T>()),
            marker: std::marker::PhantomData,
        }
    }

    #[cfg(debug_assertions)]
    #[inline]
    fn as_ptr(&self) -> *const T {
        self.region.base.load(Ordering::Acquire) as *const T
    }

    #[inline]
    fn get(&self, index: usize) -> Option<&T> {
        if index >= N {
            return None;
        }
        let start = index * std::mem::size_of::<T>();
        let base = self
            .region
            .enable(start, start + std::mem::size_of::<T>())?;
        // SAFETY: the complete aligned element is writable, demand-zero bytes
        // are a valid empty T, and published regions are never unmapped.
        Some(unsafe { &*((base + start) as *const T) })
    }

    #[cfg(debug_assertions)]
    #[inline]
    fn get_existing(&self, index: usize) -> Option<&T> {
        if index >= N {
            return None;
        }
        let start = index * std::mem::size_of::<T>();
        if !self
            .region
            .range_is_writable(start, start + std::mem::size_of::<T>())
        {
            return None;
        }
        // SAFETY: Acquire permission loads certify complete initialization;
        // an untouched granule contains no table entries and is never read.
        Some(unsafe { &*self.as_ptr().add(index) })
    }
}

#[cfg(debug_assertions)]
impl<const N: usize> DemandZeroArray<AtomicUsize, N> {
    #[inline]
    fn load(&self, index: usize, order: Ordering) -> usize {
        self.get_existing(index)
            .map_or(0, |value| value.load(order))
    }
}

// Like segment_mapping_tests, these run through malloc_abi_test.rs against
// this module's real non-test build; lib.rs excludes malloc_abi from --lib tests.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub mod demand_storage_tests {
    use super::*;

    fn permissions(addr: usize) -> String {
        for line in std::fs::read_to_string("/proc/self/maps").unwrap().lines() {
            let mut fields = line.split_whitespace();
            let (lo, hi) = fields.next().unwrap().split_once('-').unwrap();
            let lo = usize::from_str_radix(lo, 16).unwrap();
            let hi = usize::from_str_radix(hi, 16).unwrap();
            if lo <= addr && addr < hi {
                return fields.next().unwrap().to_owned();
            }
        }
        panic!("missing demand-storage mapping");
    }

    pub fn read_only_misses_reserve_nothing() {
        let table = DemandZeroArray::<AtomicUsize, 4096>::new();
        assert_eq!(table.load(0, Ordering::Relaxed), 0);
        assert_eq!(table.load(4095, Ordering::Relaxed), 0);
        assert_eq!(table.region.base.load(Ordering::Acquire), 0);
        assert!(table.get(4096).is_none());
        assert!(table.region.enable(0, 0).is_none());
        assert!(table.region.enable(0, table.region.len + 1).is_none());
        assert_eq!(table.region.base.load(Ordering::Acquire), 0);
    }

    pub fn only_requested_granules_are_writable() {
        const WORDS: usize = DemandZeroRegion::GRANULE / std::mem::size_of::<AtomicUsize>();
        let table = DemandZeroArray::<AtomicUsize, { WORDS * 3 }>::new();
        let base = table.region.reserve().unwrap();
        for offset in [0, DemandZeroRegion::GRANULE, 2 * DemandZeroRegion::GRANULE] {
            assert_eq!(&permissions(base + offset)[..3], "---");
        }
        let first = table.get(WORDS - 1).unwrap();
        assert_eq!(first.load(Ordering::Relaxed), 0);
        first.store(0x1357, Ordering::Release);
        assert_eq!(&permissions(base)[..3], "rw-");
        assert_eq!(&permissions(base + DemandZeroRegion::GRANULE)[..3], "---");
        assert!(table.get_existing(WORDS).is_none());
        let last = table.get(3 * WORDS - 1).unwrap();
        assert_eq!(last.load(Ordering::Relaxed), 0);
        last.store(0x2468, Ordering::Release);
        assert_eq!(
            &permissions(base + 2 * DemandZeroRegion::GRANULE)[..3],
            "rw-"
        );
        assert_eq!(&permissions(base + DemandZeroRegion::GRANULE)[..3], "---");
        assert_eq!(table.load(WORDS - 1, Ordering::Acquire), 0x1357);
        assert_eq!(table.load(3 * WORDS - 1, Ordering::Acquire), 0x2468);
    }

    pub fn segment_refill_geometry_bounds_new_writable_pages() {
        let granule = segment_mapping::GRANULE;
        for class_index in 0..NUM_SIZE_CLASSES {
            let class_size = bin_size(class_index);
            let chunk_slots = segment_bump_chunk_slots(class_size);
            let slot_count = ((SEGMENT_SIZE - SEGMENT_HEADER_BYTES) / class_size) as u32;
            assert!((1..=SEGMENT_BUMP_CHUNK).contains(&chunk_slots));
            if class_size <= granule / SEGMENT_BUMP_CHUNK as usize {
                assert_eq!(chunk_slots, SEGMENT_BUMP_CHUNK);
            }
            // Include every possible cursor, not just the aligned cursors
            // reached by one thread. This covers non-divisor classes, racing
            // claims, and the segment's final partial chunk.
            for start in 0..slot_count {
                let end = start.saturating_add(chunk_slots).min(slot_count);
                let first_byte = SEGMENT_HEADER_BYTES + start as usize * class_size;
                let end_byte = SEGMENT_HEADER_BYTES + end as usize * class_size;
                assert!(start < end && end <= slot_count);
                assert!(end_byte <= SEGMENT_SIZE);
                assert!(end_byte - first_byte <= granule);
                // Earlier contiguous claims already made the prefix writable.
                // The next refill may overlap its final granule, but it must
                // never charge more than one additional granule to RLIMIT_DATA.
                assert!(end_byte.div_ceil(granule) - first_byte.div_ceil(granule) <= 1);
            }
        }
    }

    pub fn large_segment_refills_leave_unused_payload_inaccessible() {
        let class_index = small_bin_index(MAX_SMALL_SIZE).unwrap().get();
        let index = initialize_segment(class_index).expect("new large-class segment");
        let base = segment_base(index).unwrap();
        let payload = base + SEGMENT_HEADER_BYTES;
        let granule = segment_mapping::GRANULE;
        assert_eq!(&permissions(payload)[..3], "---");

        let (start, end) = claim_segment_bump_chunk(index, class_index).unwrap();
        assert_eq!(start, 0);
        assert_eq!((end - start) as usize * MAX_SMALL_SIZE, granule);
        assert_eq!(&permissions(payload)[..3], "rw-");
        assert_eq!(&permissions(payload + granule)[..3], "---");
        // SAFETY: this fresh segment and the claimed chunk are test-owned;
        // the successful claim has enabled every byte in this first granule.
        unsafe {
            (payload as *mut u8).write_volatile(0x35);
            ((payload + granule - 1) as *mut u8).write_volatile(0x79);
        }

        let (next_start, next_end) = claim_segment_bump_chunk(index, class_index).unwrap();
        assert_eq!(next_start, end);
        assert_eq!((next_end - next_start) as usize * MAX_SMALL_SIZE, granule);
        assert_eq!(&permissions(payload + granule)[..3], "rw-");
        assert_eq!(&permissions(payload + 2 * granule)[..3], "---");
        // SAFETY: later permission upgrades preserve the still-live first
        // chunk. No allocator operation can claim this test's private slots.
        unsafe {
            assert_eq!((payload as *const u8).read_volatile(), 0x35);
            assert_eq!(((payload + granule - 1) as *const u8).read_volatile(), 0x79);
        }
    }

    pub fn concurrent_first_touch_preserves_published_values() {
        const WORKERS: usize = 16;
        const WORDS: usize = DemandZeroRegion::GRANULE / std::mem::size_of::<AtomicUsize>();
        let table = DemandZeroArray::<AtomicUsize, { WORKERS * WORDS }>::new();
        let barrier = std::sync::Barrier::new(WORKERS);
        std::thread::scope(|scope| {
            for worker in 0..WORKERS {
                let table = &table;
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    table
                        .get(worker * WORDS)
                        .unwrap()
                        .store(worker + 1, Ordering::Release);
                    // A second upgrade of the same granule must not clear any
                    // earlier data or replace the published reservation.
                    table
                        .get(worker * WORDS + 1)
                        .unwrap()
                        .store(0x55aa, Ordering::Release);
                });
            }
        });
        for worker in 0..WORKERS {
            assert_eq!(table.load(worker * WORDS, Ordering::Acquire), worker + 1);
            assert_eq!(table.load(worker * WORDS + 1, Ordering::Acquire), 0x55aa);
        }
    }

    pub fn fork_child_extends_inherited_mapping_without_locks() {
        const WORDS: usize = DemandZeroRegion::GRANULE / std::mem::size_of::<AtomicUsize>();
        let table = DemandZeroArray::<AtomicUsize, { WORDS * 2 }>::new();
        table.get(0).unwrap().store(0x1234, Ordering::Release);
        // SAFETY: the child executes only raw demand-storage operations and
        // exits without running Rust destructors or acquiring inherited locks.
        let child = raw_syscall::sys_clone_fork(libc::SIGCHLD as usize)
            .expect("raw clone fork in demand_zero_tests");
        assert!(child >= 0);
        if child == 0 {
            let inherited = table.load(0, Ordering::Acquire) == 0x1234;
            let extended = table.get(WORDS).is_some_and(|slot| {
                let zero = slot.load(Ordering::Relaxed) == 0;
                slot.store(0x5678, Ordering::Release);
                zero && slot.load(Ordering::Acquire) == 0x5678
            });
            raw_syscall::sys_exit_group(if inherited && extended { 0 } else { 1 });
        }
        let mut status = 0;
        // SAFETY: this test owns the child and its writable wait-status cell.
        assert_eq!(
            unsafe { raw_syscall::sys_wait4(child, &mut status, 0, std::ptr::null_mut()) },
            Ok(child)
        );
        assert_eq!(status, 0);
        assert_eq!(table.load(0, Ordering::Acquire), 0x1234);
        assert!(table.get_existing(WORDS).is_none());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostAllocatorResolutionMetrics {
    pub raw_host_fallback_hits: u64,
    pub direct_dlvsym_fallback_hits: u64,
}

// ---------------------------------------------------------------------------
// Pre-TLS bootstrap bump allocator
// ---------------------------------------------------------------------------
// During early process startup, TLS is not initialized and the TLS-based
// reentry guard in `malloc` returns None. The host allocator path therefore
// must bypass our interposed exports and resolve the next libc implementation
// directly. When that resolution is unavailable or re-enters during bootstrap,
// we fall back to a small bump allocator to break recursive startup cycles.
//
// The bump allocator breaks this cycle. When the atomic reentry guard
// detects recursion, raw syscalls reserve and commit an allocation-free arena.
// This is sufficient for the handful of allocations during startup (Rust
// runtime init, format strings in mode/policy setup) before TLS becomes
// available and the normal allocator path takes over.

// Recursion guards for the host allocator trampolines. This path must not use
// Rust TLS or OwnedTlsCache: both can touch allocator/bootstrap machinery before
// malloc is safe. A process-global AtomicBool previously caused cross-thread
// false positives (bd-wbqeo), so this table is keyed by raw kernel TID and uses
// only atomics plus the gettid syscall. If a slot cannot be acquired, callers
// keep the existing fail-closed behavior and use the bump fallback.
const ALLOCATOR_REENTRY_SLOT_COUNT: usize = 4096;
const ALLOCATOR_REENTRY_SLOT_MASK: usize = ALLOCATOR_REENTRY_SLOT_COUNT - 1;
const ALLOCATOR_REENTRY_SLOT_PROBE_LIMIT: usize = 64;
#[allow(dead_code)]
const NATIVE_REENTRY_MALLOC: u8 = 1 << 0;
#[allow(dead_code)]
const NATIVE_REENTRY_CALLOC: u8 = 1 << 1;
#[allow(dead_code)]
const NATIVE_REENTRY_REALLOC: u8 = 1 << 2;
#[allow(dead_code)]
const NATIVE_REENTRY_FREE: u8 = 1 << 3;
#[allow(dead_code)]
const NATIVE_REENTRY_MEMALIGN: u8 = 1 << 4;
#[allow(dead_code)]
const NATIVE_REENTRY_MALLOC_USABLE_SIZE: u8 = 1 << 5;

#[repr(C, align(64))]
struct AllocatorReentrySlot {
    // Cache line 0 (offset 0..64): write-once identity fields read on lookup.
    // Isolated from `allocator_depth` so any probe of a non-owned slot hits a
    // shared (`S`) cache line and never snoops or invalidates the owner's hot mutable line.
    tid: AtomicI32,
    thread_key: AtomicUsize,
    _identity_pad: [u8; 48],

    // Cache line 1 (offset 64..128): hot owner-mutable control state.
    allocator_depth: AtomicU32,
    /// Stack address of the innermost user signal handler frame entered on
    /// this thread through signal_abi's trampolines, 0 when none; see
    /// `in_signal_handler`.
    signal_handler_sp: AtomicUsize,
    /// True when `(*segment_local.get()).stats` holds unflushed single-threaded
    /// deltas that must be merged once `MULTI_THREADED` latches or a snapshot runs.
    st_stats_dirty: AtomicBool,
    native_guard_bits: AtomicU8,
    /// Set (by this thread only) from just before it takes the native-fallback
    /// table lock until just after it releases it; see
    /// `fallback_table_entered_on_this_thread`.
    in_fallback_table: AtomicBool,
    /// Set (by this thread only) while `StringMembraneGuard` is active on this
    /// thread, avoiding a separate TLS macro lookup on entry and drop.
    string_membrane_active: AtomicBool,
    /// Per-thread compact fast-PCC explainability word (`(mode_raw << 8) | pcc_index`).
    last_fast_pcc_packed: AtomicU16,
    /// Per-TID wide-I/O nesting depth used when `NATIVE_THREAD_BACKEND` is active
    /// (packed into existing padding before `fallback_cache_index`).
    wide_io_depth: AtomicU16,
    fallback_cache_index: AtomicUsize,
    /// Cumulative owner-only fast-PCC decisions (`Relaxed` load + `wrapping_add(1)` + `store`,
    /// zero `LOCK` prefix on x86_64), summed into `RuntimeRouteCountsSnapshot::ffi_pcc_decisions`.
    fast_pcc_decisions: AtomicU64,
    /// Per-thread pointer mirror of `frankenlibc_membrane::tls_cache` per-thread
    /// validation cache, cleared automatically on drop/retire/fork and thread exit
    /// so guarded string fast paths resolve the cache in one load with zero syscalls.
    tls_cache_ptr: AtomicUsize,
    /// Mirror of this thread's lifecycle-owned validation-cache slot. The
    /// owned-cache provider pins the slot while borrowing its payload and
    /// withdraws this mirror before destruction; this word never owns it.
    #[cfg(feature = "owned-tls-cache")]
    owned_validation_cache_ptr: AtomicUsize,
    /// Epoch-stamped 2-slot per-thread cache of verified non-arena (foreign) 4 KiB pages.
    /// Checked directly on `StringMembraneGuard` entry in ~3 instructions without `RefCell`
    /// or `OwnedTlsCache` initialization overhead; invalidated globally on every VM mapping
    /// change or arena/fallback/bump page insertion via `ARENA_MAPPING_EPOCH`.
    foreign_page_epoch: AtomicU64,
    foreign_page_0: AtomicUsize,
    foreign_page_1: AtomicUsize,

    /// Multi-threaded stats: cumulative counters only this slot's thread
    /// writes, and the values already folded into the global stats (touched
    /// only under the global combiner lock); see `record_slot_mt_stats`.
    mt_counts: SlotMtCounters,
    mt_folded: UnsafeCell<SlotMtFolded>,
    segment_local: UnsafeCell<SegmentLocalState>,
}

const _: () = assert!(std::mem::offset_of!(AllocatorReentrySlot, allocator_depth) == 64);

// SAFETY: a live thread owns exactly one reentry slot: keyed by its TCB self
// pointer, or (tid path) by its kernel tid; both are unique among live threads.  The outer allocator
// guard changes `allocator_depth` from zero to one before any access to
// `segment_local`, so only that owner can obtain its mutable reference.  A
// signal/reentrant allocation fails the guard and uses the host/bootstrap path;
// a recycled tid can reuse the local cache only after the previous thread exits.
unsafe impl Sync for AllocatorReentrySlot {}

impl AllocatorReentrySlot {
    // Kept as the explicit zero-representation contract for DemandZero.
    #[allow(dead_code)]
    const fn new() -> Self {
        Self {
            tid: AtomicI32::new(0),
            thread_key: AtomicUsize::new(0),
            _identity_pad: [0; 48],
            allocator_depth: AtomicU32::new(0),
            signal_handler_sp: AtomicUsize::new(0),
            st_stats_dirty: AtomicBool::new(false),
            native_guard_bits: AtomicU8::new(0),
            in_fallback_table: AtomicBool::new(false),
            string_membrane_active: AtomicBool::new(false),
            last_fast_pcc_packed: AtomicU16::new(0),
            wide_io_depth: AtomicU16::new(0),
            // Stored as `index + 1` so `0` means "empty" and the entire
            // reentry-slot table is zero-initialized in `.bss` / demand-zero slab
            // (bd-rc0923-epic-eeuy4f.25).
            fallback_cache_index: AtomicUsize::new(0),
            fast_pcc_decisions: AtomicU64::new(0),
            tls_cache_ptr: AtomicUsize::new(0),
            #[cfg(feature = "owned-tls-cache")]
            owned_validation_cache_ptr: AtomicUsize::new(0),
            foreign_page_epoch: AtomicU64::new(0),
            foreign_page_0: AtomicUsize::new(0),
            foreign_page_1: AtomicUsize::new(0),
            mt_counts: SlotMtCounters::new(),
            mt_folded: UnsafeCell::new(SlotMtFolded::new()),
            segment_local: UnsafeCell::new(SegmentLocalState::new()),
        }
    }
}

/// An address in the caller's stack frame (stacks grow down on every target).
#[inline(always)]
fn current_stack_address() -> usize {
    let probe = 0u8;
    core::hint::black_box(&probe) as *const u8 as usize
}

/// True while this thread runs a user signal handler (or anything it calls).
///
/// Recorded as the trampoline's stack address rather than a depth: a handler
/// that leaves by `siglongjmp` never runs its exit code, and a depth would then
/// stay raised forever. A stack address goes stale harmlessly -- once control
/// is back above the trampoline's frame, the current stack address is above it.
#[inline(always)]
fn in_signal_handler(slot: &AllocatorReentrySlot) -> bool {
    let handler_sp = slot.signal_handler_sp.load(Ordering::Relaxed);
    if handler_sp == 0 {
        return false;
    }
    in_signal_handler_slow(slot, handler_sp)
}

#[cold]
#[inline(never)]
fn in_signal_handler_slow(slot: &AllocatorReentrySlot, handler_sp: usize) -> bool {
    if current_stack_address() <= handler_sp {
        return true;
    }
    // Control is above the recorded signal handler frame, so the handler exited
    // non-locally (e.g. via `siglongjmp`/`longjmp`). Clear the stale marker now
    // so subsequent deeper stack frames cannot cross back below `handler_sp` and
    // falsely appear to be inside a signal handler.
    slot.signal_handler_sp.store(0, Ordering::Relaxed);
    false
}

/// `in_signal_handler` for the calling thread. `None` means the bounded slot
/// lookup could not identify this thread, not that it is known to be outside a
/// handler; evidence callers must select their signal-safe path in that case.
pub(crate) fn signal_handler_context_now() -> Option<bool> {
    current_allocator_reentry_slot().map(in_signal_handler)
}

/// Marks a user signal handler running on this thread (bd-na6ede). While it
/// runs, every allocator entry takes the reentrant path, which uses only the
/// lock-free bump heap: the interrupted frame may hold any allocator lock --
/// fl's or the host allocator's under the hardened arena -- and the handler
/// waiting for it would never end. Restores the outer handler's mark on drop.
pub(crate) struct SignalHandlerAllocScope {
    slot: Option<&'static AllocatorReentrySlot>,
    previous: usize,
}

impl Drop for SignalHandlerAllocScope {
    fn drop(&mut self) {
        if let Some(slot) = self.slot {
            core::sync::atomic::compiler_fence(Ordering::SeqCst);
            slot.signal_handler_sp
                .store(self.previous, Ordering::Relaxed);
        }
    }
}

/// Kept out of line so the release-artifact signal gate can prove both kernel
/// trampolines establish this marker before their first TLS-resolving call.
#[inline(never)]
pub(crate) fn enter_signal_handler_alloc_scope() -> SignalHandlerAllocScope {
    let slot = current_allocator_reentry_slot();
    let mut previous = 0;
    if let Some(slot) = slot {
        let here = current_stack_address();
        previous = slot.signal_handler_sp.load(Ordering::Relaxed);
        // An outer mark below this frame is stale (its handler was left by
        // siglongjmp); keep only one that still encloses us.
        if previous != 0 && previous < here {
            previous = 0;
        }
        slot.signal_handler_sp.store(here, Ordering::Relaxed);
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
    SignalHandlerAllocScope { slot, previous }
}

const DEMAND_WORD_SPAN: usize = 64 * segment_mapping::GRANULE;

/// Demand-paged `PROT_NONE` virtual reservation upgraded in 64 KiB granules via
/// `sys_mprotect(PROT_READ | PROT_WRITE)`.
///
/// Linux `may_expand_vm` charges private writable VMAs (including static `.bss`)
/// immediately against `RLIMIT_DATA`, whereas `PROT_NONE` reservations cost zero
/// `RLIMIT_DATA` until individual granules are promoted. Base initialization is
/// lock-free and fork-safe (`CAS(0 -> aligned)` with `sys_munmap` on race loss).
struct DemandSlab<const WORDS: usize> {
    base: AtomicUsize,
    len: usize,
    writable: [segment_mapping::WritablePages; WORDS],
}

impl<const WORDS: usize> DemandSlab<WORDS> {
    const fn new(raw_len: usize) -> Self {
        let len = raw_len.next_multiple_of(segment_mapping::GRANULE);
        assert!(len > 0 && len <= WORDS * DEMAND_WORD_SPAN);
        Self {
            base: AtomicUsize::new(0),
            len,
            writable: [const { segment_mapping::WritablePages::new() }; WORDS],
        }
    }

    #[inline]
    fn base_if_ready(&self) -> Option<usize> {
        let base = self.base.load(Ordering::Acquire);
        if base == 0 { None } else { Some(base) }
    }

    #[cold]
    fn ensure_base(&self) -> Option<usize> {
        if let Some(base) = self.base_if_ready() {
            return Some(base);
        }
        let reserve_len = self.len.checked_add(segment_mapping::GRANULE)?;
        // SAFETY: raw anonymous `PROT_NONE` reservation cannot recurse into libc.
        let raw = unsafe {
            raw_syscall::sys_mmap(
                std::ptr::null_mut(),
                reserve_len,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                -1,
                0,
            )
        }
        .ok()? as usize;
        let aligned = (raw + segment_mapping::GRANULE - 1) & !(segment_mapping::GRANULE - 1);
        if aligned > raw {
            // SAFETY: trim unused head slack BEFORE publishing `aligned` so no
            // concurrent `mprotect` on `[aligned, aligned + len)` races a VMA split.
            let _ = unsafe { raw_syscall::sys_munmap(raw as *mut u8, aligned - raw) };
        }
        let end = aligned + self.len;
        let raw_end = raw + reserve_len;
        if raw_end > end {
            // SAFETY: trim unused tail slack BEFORE publishing `aligned`.
            let _ = unsafe { raw_syscall::sys_munmap(end as *mut u8, raw_end - end) };
        }
        match self
            .base
            .compare_exchange(0, aligned, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Some(aligned),
            Err(winner) => {
                // SAFETY: another thread published first; discard our trimmed reservation.
                let _ = unsafe { raw_syscall::sys_munmap(aligned as *mut u8, self.len) };
                Some(winner)
            }
        }
    }

    /// Returns `Some(base)` iff `[start, end)` has already been promoted RW.
    /// Never faults or issues a syscall; unwritten granules are provably all-zero.
    #[inline]
    fn writable_base_if_ready(&self, start: usize, end: usize) -> Option<usize> {
        if start >= end || end > self.len {
            return None;
        }
        let base = self.base_if_ready()?;
        let first_word = start / DEMAND_WORD_SPAN;
        let last_word = (end - 1) / DEMAND_WORD_SPAN;
        for w in first_word..=last_word {
            let w_offset = w * DEMAND_WORD_SPAN;
            let w_len = (self.len - w_offset).min(DEMAND_WORD_SPAN);
            let local_start = start.saturating_sub(w_offset);
            let local_end = (end - w_offset).min(w_len);
            if !self.writable[w].is_ready(w_len, local_start, local_end) {
                return None;
            }
        }
        Some(base)
    }

    #[inline]
    fn ensure_writable(&self, start: usize, end: usize) -> Option<usize> {
        if let Some(base) = self.writable_base_if_ready(start, end) {
            return Some(base);
        }
        self.ensure_writable_slow(start, end)
    }

    #[cold]
    fn ensure_writable_slow(&self, start: usize, end: usize) -> Option<usize> {
        if start >= end || end > self.len {
            return None;
        }
        let base = self.ensure_base()?;
        let first_word = start / DEMAND_WORD_SPAN;
        let last_word = (end - 1) / DEMAND_WORD_SPAN;
        for w in first_word..=last_word {
            let w_offset = w * DEMAND_WORD_SPAN;
            let w_len = (self.len - w_offset).min(DEMAND_WORD_SPAN);
            let local_start = start.saturating_sub(w_offset);
            let local_end = (end - w_offset).min(w_len);
            // SAFETY: `[base + w_offset, base + w_offset + w_len)` is an owned,
            // GRANULE-aligned sub-reservation whose permissions only increase.
            if !unsafe { self.writable[w].enable(base + w_offset, w_len, local_start, local_end) } {
                return None;
            }
        }
        Some(base)
    }
}

const REENTRY_COMPACT_GRANULE_SLOTS: usize = 16;
const REENTRY_SLAB_SLOT_COUNT: usize = ALLOCATOR_REENTRY_SLOT_COUNT - REENTRY_COMPACT_GRANULE_SLOTS;
const REENTRY_SLOTS_BYTES: usize =
    REENTRY_SLAB_SLOT_COUNT * std::mem::size_of::<AllocatorReentrySlot>();
const _: () = assert!(
    REENTRY_COMPACT_GRANULE_SLOTS * std::mem::size_of::<AllocatorReentrySlot>()
        <= 3 * segment_mapping::GRANULE
);

/// Primary inline reentry slots (`16 * 9,952 B = 155.5 KiB` `.bss`, demand-paged at 4 KiB)
/// so processes with <= 16 concurrent threads claim a slot with zero `mmap`/`mprotect`
/// syscalls and zero dynamic-TLS (`__tls_get_addr`) relocations under `dlopen`.
static PRIMARY_REENTRY_SLOTS: [AllocatorReentrySlot; REENTRY_COMPACT_GRANULE_SLOTS] =
    [const { AllocatorReentrySlot::new() }; REENTRY_COMPACT_GRANULE_SLOTS];
static REENTRY_SLOTS_SLAB: DemandSlab<11> = DemandSlab::new(REENTRY_SLOTS_BYTES);
/// Single static fallback slot used only if `REENTRY_SLOTS_SLAB` cannot map under
/// extreme pre-existing `RLIMIT_AS` exhaustion.
static BOOTSTRAP_REENTRY_SLOT: AllocatorReentrySlot = AllocatorReentrySlot::new();
static BOOTSTRAP_SLOT_CLAIMED: AtomicBool = AtomicBool::new(false);

const KEY_SLOT_DIR_LEN: usize = 512;
/// Direct-mapped `(thread_key -> *const AllocatorReentrySlot)` hint directory
/// (`4 KiB` single page `.bss`, 0 `.tbss` / 0 dynamic-TLS relocations). Multiplication-free
/// `((key >> 12) + (key >> 21)) & 511` is a bijection across 512 consecutive
/// `0x801000`-strided (`gcd(2053, 512) == 1`) and `0x200000`-strided (`gcd(513, 512) == 1`)
/// pthread TCBs, and every non-zero entry points to an immortal `KEY_CLAIMED_TID`
/// slot verified by `slot.thread_key == key` (`key != 0`).
static KEY_SLOT_DIR: [AtomicUsize; KEY_SLOT_DIR_LEN] =
    [const { AtomicUsize::new(0) }; KEY_SLOT_DIR_LEN];

const STRICT_HOT_MODE_SLOW: u8 = 0;
const STRICT_HOT_MODE_ST: u8 = 1;
const STRICT_HOT_MODE_MT: u8 = 2;
const STRICT_HOT_SLOW_GATE_STEP: u64 = 4;

/// Lock-free combined strict-passthrough selector + active slow-gate counter:
/// bits `0..2` store the desired strict mode (`0` = slow/general, `1` = strict ST,
/// `2` = strict MT); bits `2..64` count active `PolicyReentryGuard` /
/// `ThreadingPolicyGuard` slow gates (`STRICT_HOT_SLOW_GATE_STEP` per gate).
/// `state.wrapping_sub(1) < 2` holds **iff** `slow_gate_count == 0` and mode is
/// `1` or `2` — async-signal-safe and spinlock-free across `fork()`.
static STRICT_HOT_MODE_STATE: AtomicU64 = AtomicU64::new(STRICT_HOT_MODE_SLOW as u64);

const LOCAL_SMALL_BIN_LUT_LEN: usize = MAX_SMALL_SIZE >> 4;
const LOCAL_SIZE_TABLE: [usize; frankenlibc_core::malloc::size_class::NUM_SIZE_CLASSES] = [
    16, 32, 48, 64, 80, 96, 112, 128, 160, 192, 224, 256, 288, 320, 352, 384, 448, 512, 640, 768,
    896, 1024, 1280, 1536, 2048, 2560, 3072, 4096, 8192, 16384, 24576, 32768,
];
static LOCAL_SMALL_BIN_LUT: [u8; LOCAL_SMALL_BIN_LUT_LEN] = {
    let mut lut = [0u8; LOCAL_SMALL_BIN_LUT_LEN];
    let mut g = 0;
    while g < LOCAL_SMALL_BIN_LUT_LEN {
        let size = (g + 1) * 16;
        let mut i = 0;
        while i < LOCAL_SIZE_TABLE.len() {
            if size <= LOCAL_SIZE_TABLE[i] {
                lut[g] = i as u8;
                break;
            }
            i += 1;
        }
        g += 1;
    }
    lut
};

/// Fast RIP-relative size-class lookup for `req` in `1..=MAX_SMALL_SIZE`, avoiding
/// cross-crate GOT indirection and panic bounds checks on every `malloc`.
#[inline(always)]
fn local_small_bin_index_unchecked(size: usize) -> usize {
    debug_assert!(size <= MAX_SMALL_SIZE);
    let granule = (size.saturating_sub(1) >> 4) & (LOCAL_SMALL_BIN_LUT_LEN - 1);
    (LOCAL_SMALL_BIN_LUT[granule] as usize)
        & (frankenlibc_core::malloc::size_class::NUM_SIZE_CLASSES - 1)
}

#[cold]
#[inline(never)]
pub(crate) fn enter_alloc_slow_gate() {
    STRICT_HOT_MODE_STATE.fetch_add(STRICT_HOT_SLOW_GATE_STEP, Ordering::AcqRel);
}

#[cold]
#[inline(never)]
pub(crate) fn leave_alloc_slow_gate() {
    let prev = STRICT_HOT_MODE_STATE.fetch_sub(STRICT_HOT_SLOW_GATE_STEP, Ordering::AcqRel);
    if (prev >> 2) == 1 {
        refresh_strict_hot_mode();
    }
}

#[inline]
fn compute_desired_strict_hot_mode() -> u64 {
    if cfg!(test)
        || NATIVE_THREAD_BACKEND.load(Ordering::SeqCst)
        || !runtime_policy::is_runtime_ready()
        || !runtime_policy::explicit_strict_passthrough_resolved()
        || GLOBAL_ALLOC_STATS.get().is_none()
        || crate::htm_fast_path::htm_forced_mode_active_for_tests()
    {
        return STRICT_HOT_MODE_SLOW as u64;
    }
    if MULTI_THREADED.load(Ordering::SeqCst)
        || !crate::glibc_internal_abi::host_single_threaded_allows_st_fast()
    {
        STRICT_HOT_MODE_MT as u64
    } else {
        STRICT_HOT_MODE_ST as u64
    }
}

#[cold]
#[inline(never)]
pub(crate) fn refresh_strict_hot_mode() {
    let mut cur = STRICT_HOT_MODE_STATE.load(Ordering::SeqCst);
    loop {
        let desired = compute_desired_strict_hot_mode();
        if (cur & 3) == desired {
            return;
        }
        match STRICT_HOT_MODE_STATE.compare_exchange_weak(
            cur,
            (cur & !3) | desired,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => {
                let recheck = compute_desired_strict_hot_mode();
                if recheck == desired {
                    return;
                }
                cur = STRICT_HOT_MODE_STATE.load(Ordering::SeqCst);
            }
            Err(actual) => cur = actual,
        }
    }
}

#[inline(always)]
fn mix_thread_key(key: usize) -> u64 {
    // glibc pthread stacks step by `0x801000` (`(1 << 23) + (1 << 12)`), so fold
    // bits 23, 12, and 4 into the low word before the 64-bit Fibonacci multiply.
    let k = key as u64;
    (k ^ (k >> 23) ^ (k >> 12) ^ (k >> 4)).wrapping_mul(0x9e37_79b1_85eb_ca87)
}

#[inline(always)]
fn key_slot_dir_index(key: usize) -> usize {
    (key >> 12).wrapping_add(key >> 21) & (KEY_SLOT_DIR_LEN - 1)
}

#[inline(always)]
fn lookup_key_slot_dir(key: usize) -> Option<&'static AllocatorReentrySlot> {
    debug_assert_ne!(key, 0);
    let ptr = KEY_SLOT_DIR[key_slot_dir_index(key)].load(Ordering::Acquire);
    if ptr != 0 {
        // SAFETY: non-zero entries in `KEY_SLOT_DIR` are exclusively published by
        // `record_key_slot_dir` from immortal `KEY_CLAIMED_TID` `&'static AllocatorReentrySlot`
        // references, and `adopt_in_fork_child` clears `KEY_SLOT_DIR` before resetting slots.
        let slot = unsafe { &*(ptr as *const AllocatorReentrySlot) };
        if slot.thread_key.load(Ordering::Acquire) == key {
            return Some(slot);
        }
    }
    None
}

#[inline]
fn record_key_slot_dir(key: usize, slot: &'static AllocatorReentrySlot) {
    if key == 0 || std::ptr::eq(slot, &BOOTSTRAP_REENTRY_SLOT) {
        return;
    }
    let encoded = slot as *const AllocatorReentrySlot as usize;
    KEY_SLOT_DIR[key_slot_dir_index(key)].store(encoded, Ordering::Release);
}

#[cold]
#[inline(never)]
fn reentry_slot_if_ready_slab(index: usize) -> Option<&'static AllocatorReentrySlot> {
    if !(REENTRY_COMPACT_GRANULE_SLOTS..ALLOCATOR_REENTRY_SLOT_COUNT).contains(&index) {
        return None;
    }
    let slab_index = index - REENTRY_COMPACT_GRANULE_SLOTS;
    let start = slab_index * std::mem::size_of::<AllocatorReentrySlot>();
    let end = start + std::mem::size_of::<AllocatorReentrySlot>();
    let base = REENTRY_SLOTS_SLAB.writable_base_if_ready(start, end)?;
    // SAFETY: `start..end` is verified writable and zero-initialized (`AllocatorReentrySlot::new()`).
    Some(unsafe { &*((base + start) as *const AllocatorReentrySlot) })
}

#[inline]
fn reentry_slot_if_ready(index: usize) -> Option<&'static AllocatorReentrySlot> {
    if let Some(slot) = PRIMARY_REENTRY_SLOTS.get(index) {
        return Some(slot);
    }
    reentry_slot_if_ready_slab(index)
}

#[inline]
fn ensure_reentry_slot(index: usize) -> Option<&'static AllocatorReentrySlot> {
    if let Some(slot) = PRIMARY_REENTRY_SLOTS.get(index) {
        return Some(slot);
    }
    if index >= ALLOCATOR_REENTRY_SLOT_COUNT {
        return None;
    }
    let slab_index = index - REENTRY_COMPACT_GRANULE_SLOTS;
    let start = slab_index * std::mem::size_of::<AllocatorReentrySlot>();
    let end = start + std::mem::size_of::<AllocatorReentrySlot>();
    let base = REENTRY_SLOTS_SLAB.ensure_writable(start, end)?;
    // SAFETY: `start..end` is promoted RW in our immortal demand-zero slab, and
    // all-zero bytes equal `AllocatorReentrySlot::new()`.
    Some(unsafe { &*((base + start) as *const AllocatorReentrySlot) })
}

#[inline]
fn reentry_slot_index(slot: &AllocatorReentrySlot) -> usize {
    let slot_addr = slot as *const AllocatorReentrySlot as usize;
    let primary_base = PRIMARY_REENTRY_SLOTS.as_ptr() as usize;
    let primary_end = primary_base + std::mem::size_of_val(&PRIMARY_REENTRY_SLOTS);
    if (primary_base..primary_end).contains(&slot_addr) {
        return (slot_addr - primary_base) / std::mem::size_of::<AllocatorReentrySlot>();
    }
    if std::ptr::eq(slot, &BOOTSTRAP_REENTRY_SLOT) {
        return ALLOCATOR_REENTRY_SLOT_COUNT;
    }
    let base = REENTRY_SLOTS_SLAB.base.load(Ordering::Relaxed);
    if base == 0 {
        return ALLOCATOR_REENTRY_SLOT_COUNT;
    }
    REENTRY_COMPACT_GRANULE_SLOTS + (slot_addr - base) / std::mem::size_of::<AllocatorReentrySlot>()
}

/// One bit per slot that has ever been claimed (by thread key or by tid); bits
/// are never cleared. Only a claimed slot can have its stats lock taken, so
/// walks that must visit every possibly-locked slot use this instead of
/// touching unclaimed granules.
static ALLOCATOR_REENTRY_SLOTS_CLAIMED: [AtomicU64; ALLOCATOR_REENTRY_SLOT_COUNT / 64] =
    [const { AtomicU64::new(0) }; ALLOCATOR_REENTRY_SLOT_COUNT / 64];

/// Record that `slot` at `index` has been claimed.
#[inline]
fn note_slot_claimed_index(index: usize) {
    if index < ALLOCATOR_REENTRY_SLOT_COUNT {
        ALLOCATOR_REENTRY_SLOTS_CLAIMED[index / 64].fetch_or(1 << (index % 64), Ordering::Release);
    } else {
        BOOTSTRAP_SLOT_CLAIMED.store(true, Ordering::Release);
    }
}

/// Call `f` on every slot that has ever been claimed.
#[inline]
fn for_each_claimed_slot(mut f: impl FnMut(&'static AllocatorReentrySlot)) {
    if BOOTSTRAP_SLOT_CLAIMED.load(Ordering::Acquire) {
        f(&BOOTSTRAP_REENTRY_SLOT);
    }
    for (word_index, word) in ALLOCATOR_REENTRY_SLOTS_CLAIMED.iter().enumerate() {
        let mut bits = word.load(Ordering::Acquire);
        while bits != 0 {
            let bit = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            if let Some(slot) = reentry_slot_if_ready(word_index * 64 + bit) {
                f(slot);
            }
        }
    }
}

// Global last-thread cache: the slot the single thread used last.
// Stores (1 << 32) | slot_index. Zero means "cache empty".
//
// SAFETY: For single-threaded programs (like Python startup), this provides O(1) lookup
// with zero syscalls after the first allocation. The syscall-free fast path keys on the
// glibc TCB self pointer alone. For a key-claimed slot that is always conclusive; for a
// tid-claimed slot only while single-threaded (see `current_allocator_reentry_slot`).
static LAST_THREAD_CACHE: AtomicU64 = AtomicU64::new(0);

// Soundness latch for the syscall-free fast path (bd-35hjg.3.1).
//
// `current_allocator_reentry_slot`'s fast path accepts a cached slot purely on a glibc
// TCB self-pointer match (`current_thread_key`). That is conclusive only while the
// process has never had more than one thread: the kernel can only recycle a tid, and
// glibc can only recycle a TCB address, *after* the owning thread has exited, so a
// single-threaded process can never alias one thread's reentry slot onto another. Once a
// second thread is seen, a freshly created thread can inherit an exited thread's recycled
// TCB address (matching the cached slot by key) while the kernel independently recycles
// the exited thread's tid for a third thread. The fast path must then fall back to
// verifying the kernel tid, which is unique among concurrently live threads.
//
// `MULTI_THREADED` is a one-way latch: set the first time two distinct tids reach the
// slot machinery and never cleared. `FIRST_OBSERVED_TID` records the first tid seen.
static MULTI_THREADED: AtomicBool = AtomicBool::new(false);
static FIRST_OBSERVED_TID: AtomicI32 = AtomicI32::new(0);

/// Reports whether `tid` is the second distinct tid recorded in `first`, which proves the
/// process is (or has been) multi-threaded. The first non-zero tid is stored; a later
/// different tid returns `true`. Non-positive tids are ignored.
#[inline]
fn observe_distinct_tid(first: &AtomicI32, tid: i32) -> bool {
    if tid <= 0 {
        return false;
    }
    match first.compare_exchange(0, tid, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => false,
        Err(previous) => previous != tid,
    }
}

/// Latches `MULTI_THREADED` once a second distinct tid reaches the reentry-slot
/// machinery, after which kernel tids and glibc TCB addresses may have been recycled and
/// the thread-key-only fast path is no longer sound on its own.
#[inline]
fn note_thread_tid(tid: i32) {
    if observe_distinct_tid(&FIRST_OBSERVED_TID, tid) {
        crate::pthread_abi::clear_single_threaded_pthread_self_cache();
        crate::glibc_internal_abi::__libc_single_threaded.store(0, Ordering::Release);
        MULTI_THREADED.store(true, Ordering::SeqCst);
        refresh_strict_hot_mode();
    }
}

/// `tid` of a slot claimed by thread key rather than by kernel tid. Never a real tid,
/// so the tid path neither matches nor claims such a slot: the two key spaces stay
/// disjoint.
const KEY_CLAIMED_TID: i32 = -1;
/// Tombstone marker for a reentry slot vacated by an exited native worker thread;
/// preserves probe chains while allowing subsequent native threads to reuse the slot.
const REENTRY_RETIRED_TID: i32 = -2;

/// Returns `true` once any second thread has been created or observed in this process.
#[inline(always)]
pub(crate) fn is_multi_threaded() -> bool {
    MULTI_THREADED.load(Ordering::Relaxed)
}

/// Latch `MULTI_THREADED` and `__libc_single_threaded = 0` synchronously before
/// spawning a hosted OS thread so single-threaded unlocked fast paths in the
/// parent cannot race with the newly created child thread.
pub(crate) fn latch_multi_threaded_before_thread_create() {
    crate::stdio_abi::drain_st_fast_mem_tls_on_mt_transition();
    crate::pthread_abi::clear_single_threaded_pthread_self_cache();
    crate::glibc_internal_abi::__libc_single_threaded.store(0, Ordering::Release);
    if !MULTI_THREADED.swap(true, Ordering::SeqCst) {
        refresh_strict_hot_mode();
    }
}

/// Set, together with `MULTI_THREADED`, before FrankenLibC's own thread backend clones
/// its first thread. Those threads are created without `CLONE_SETTLS` and share their
/// creator's TCB self pointer, so from then on a thread key no longer identifies one
/// live thread and slots are found by kernel tid only. (Latching `MULTI_THREADED` here
/// also stops the single-threaded cache handing such a thread its creator's slot.)
static NATIVE_THREAD_BACKEND: AtomicBool = AtomicBool::new(false);
#[cfg(not(all(feature = "standalone", feature = "owned-tls-cache")))]
static RAW_SHARED_TLS_CLONE_ACTIVE: AtomicBool = AtomicBool::new(false);
static FIRST_OBSERVED_KEY: AtomicUsize = AtomicUsize::new(0);
static HOST_ALLOCATOR_NATIVE_THREAD_OWNER_TID: AtomicI32 = AtomicI32::new(0);
static HOST_ALLOCATOR_NATIVE_THREAD_DEPTH: AtomicU32 = AtomicU32::new(0);

#[inline(always)]
pub(crate) fn native_thread_backend_active() -> bool {
    NATIVE_THREAD_BACKEND.load(Ordering::Relaxed)
}

#[cfg(not(all(feature = "standalone", feature = "owned-tls-cache")))]
#[inline(always)]
pub(crate) fn raw_shared_tls_clone_active() -> bool {
    RAW_SHARED_TLS_CLONE_ACTIVE.load(Ordering::Relaxed)
}

/// Latch before raw `clone()` with `CLONE_THREAD` or non-vfork `CLONE_VM` and
/// without `CLONE_SETTLS`: those children share `%fs` compiler TLS without a
/// managed `ThreadHandle`, so compiler-TLS caches are no longer thread-private.
pub(crate) fn note_raw_shared_tls_clone() {
    #[cfg(not(all(feature = "standalone", feature = "owned-tls-cache")))]
    RAW_SHARED_TLS_CLONE_ACTIVE.store(true, Ordering::SeqCst);
    note_native_thread_backend();
}

#[inline]
fn acquire_host_allocator_native_thread_lock(tid: i32) {
    let tid = if tid > 0 {
        tid
    } else {
        raw_syscall::sys_gettid().max(1)
    };
    if HOST_ALLOCATOR_NATIVE_THREAD_OWNER_TID.load(Ordering::Relaxed) == tid {
        HOST_ALLOCATOR_NATIVE_THREAD_DEPTH.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let mut spins = 0u32;
    while HOST_ALLOCATOR_NATIVE_THREAD_OWNER_TID
        .compare_exchange_weak(0, tid, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        if spins < 64 {
            spins += 1;
            std::hint::spin_loop();
        } else {
            raw_syscall::sys_sched_yield();
        }
    }
    HOST_ALLOCATOR_NATIVE_THREAD_DEPTH.store(1, Ordering::Relaxed);
}

#[inline]
fn release_host_allocator_native_thread_lock() {
    let prev = HOST_ALLOCATOR_NATIVE_THREAD_DEPTH.fetch_sub(1, Ordering::Relaxed);
    if prev <= 1 {
        HOST_ALLOCATOR_NATIVE_THREAD_OWNER_TID.store(0, Ordering::Release);
    }
}

/// Called by the native `pthread_create` before it clones WITH `CLONE_SETTLS`
/// (an owned, independent TCB per worker).
///
/// Unlike `note_native_thread_backend()`, each worker receives its own unique
/// `%fs:0` / `tpidr_el0` TCB self-pointer and static TLS block, so persistent
/// `TLS_CACHE`, `KEY_SLOT_DIR` TCB-keyed allocator slots, compiler-TLS stdio
/// caches, and `CACHED_TID` remain sound and active without disabling them.
pub(crate) fn note_native_settls_thread_backend() {
    ensure_host_allocator_initialized();
    crate::stdio_abi::drain_st_fast_mem_tls_on_mt_transition();
    crate::pthread_abi::clear_single_threaded_pthread_self_cache();
    crate::pthread_abi::disable_pthread_self_tcb_fast();
    crate::glibc_internal_abi::clear_host_single_threaded_for_native_threads();
    frankenlibc_core::pthread::tls::note_native_threads_exist();
    if !MULTI_THREADED.swap(true, Ordering::SeqCst) {
        refresh_strict_hot_mode();
    }
}

/// Called by the native `pthread_create` (or raw shared-TLS `clone`) before
/// cloning a thread WITHOUT `CLONE_SETTLS` whose `%fs` aliases its creator.
pub(crate) fn note_native_thread_backend() {
    #[cfg(not(feature = "owned-tls-cache"))]
    {
        // Initialize std::thread::current() once on the creator's TCB before any
        // native clone without CLONE_SETTLS shares `%fs`, preventing concurrent
        // `init_current()` transitions through std's `DESTROYED` sentinel.
        let _ = std::thread::current();
    }
    crate::pthread_abi::clear_single_threaded_pthread_self_cache();
    crate::pthread_abi::disable_pthread_self_tcb_fast();
    MULTI_THREADED.store(true, Ordering::SeqCst);
    crate::glibc_internal_abi::clear_host_single_threaded_for_native_threads();
    // Drain creator compiler-TLS stdio caches and any parked ST fmemopen slot
    // BEFORE latching `NATIVE_THREAD_BACKEND = true` (which suppresses compiler
    // TLS access) and BEFORE any clone child shares `%fs`.
    crate::stdio_abi::drain_creator_compiler_tls_for_native_threads();
    frankenlibc_membrane::tls_cache::disable_compiler_tls_cache_for_native_threads();
    frankenlibc_core::pthread::tls::disable_tid_cache();
    let first_native = !NATIVE_THREAD_BACKEND.swap(true, Ordering::SeqCst);
    if first_native {
        refresh_strict_hot_mode();
    }
}

/// `note_thread_tid` for the keyed path: a second distinct live key is a second thread.
#[inline]
fn note_thread_key(key: usize) {
    // Read-only once latched: a compare-exchange here on every multi-threaded
    // allocation bounced this line between all allocating cores.
    if MULTI_THREADED.load(Ordering::Relaxed) {
        return;
    }
    if let Err(previous) =
        FIRST_OBSERVED_KEY.compare_exchange(0, key, Ordering::AcqRel, Ordering::Acquire)
        && previous != key
    {
        crate::pthread_abi::clear_single_threaded_pthread_self_cache();
        crate::glibc_internal_abi::__libc_single_threaded.store(0, Ordering::Release);
        MULTI_THREADED.store(true, Ordering::SeqCst);
        refresh_strict_hot_mode();
    }
}

/// The slot owned by the thread whose TCB self pointer is `key`.
///
/// A TCB address belongs to one live thread at a time and is reused only after that
/// thread has exited, so a key-claimed slot is never shared by two live threads, and a
/// thread that inherits a dead thread's TCB inherits its idle slot and local caches.
/// Exited `CLONE_SETTLS` native threads also retire their key-claimed slot to
/// `REENTRY_RETIRED_TID` so arbitrary heap-backed TCB churn recycles slots cleanly.
fn allocator_reentry_slot_for_key(key: usize) -> Option<&'static AllocatorReentrySlot> {
    let hash = mix_thread_key(key);
    // Probe `PRIMARY_REENTRY_SLOTS` (16 inline `.bss` slots) first so processes
    // with <= 16 concurrent threads claim a slot with zero `mmap`/`mprotect`
    // syscalls while scattering 8 MiB-strided pthread TCBs evenly.
    let compact_start = ((hash >> 60) as usize) & (REENTRY_COMPACT_GRANULE_SLOTS - 1);
    let start = (hash >> 52) as usize;

    'retry: for _ in 0..8 {
        let mut first_reusable: Option<(usize, &'static AllocatorReentrySlot, i32)> = None;
        for offset in 0..REENTRY_COMPACT_GRANULE_SLOTS {
            let idx = (compact_start + offset) & (REENTRY_COMPACT_GRANULE_SLOTS - 1);
            let Some(slot) = ensure_reentry_slot(idx) else {
                continue;
            };
            let observed = slot.tid.load(Ordering::Acquire);
            if observed == KEY_CLAIMED_TID && slot.thread_key.load(Ordering::Acquire) == key {
                return Some(slot);
            }
            if (observed == 0 || observed == REENTRY_RETIRED_TID) && first_reusable.is_none() {
                first_reusable = Some((idx, slot, observed));
            }
        }

        for offset in 0..ALLOCATOR_REENTRY_SLOT_PROBE_LIMIT {
            let idx = (start + offset) & ALLOCATOR_REENTRY_SLOT_MASK;
            let Some(slot) = (if first_reusable.is_some() {
                reentry_slot_if_ready(idx)
            } else {
                ensure_reentry_slot(idx)
            }) else {
                if first_reusable.is_some() {
                    break;
                }
                continue;
            };
            let observed = slot.tid.load(Ordering::Acquire);
            if observed == KEY_CLAIMED_TID && slot.thread_key.load(Ordering::Acquire) == key {
                return Some(slot);
            }
            if (observed == 0 || observed == REENTRY_RETIRED_TID) && first_reusable.is_none() {
                first_reusable = Some((idx, slot, observed));
            }
            if observed == 0 {
                break;
            }
        }

        let boot_obs = BOOTSTRAP_REENTRY_SLOT.tid.load(Ordering::Acquire);
        if boot_obs == KEY_CLAIMED_TID
            && BOOTSTRAP_REENTRY_SLOT.thread_key.load(Ordering::Acquire) == key
        {
            return Some(&BOOTSTRAP_REENTRY_SLOT);
        }

        if let Some((idx, slot, expected)) = first_reusable {
            match slot.tid.compare_exchange(
                expected,
                KEY_CLAIMED_TID,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    note_slot_claimed_index(idx);
                    bind_slot_to_thread_key(slot, Some(key));
                    return Some(slot);
                }
                Err(_) => continue 'retry,
            }
        }

        // Extreme RLIMIT_AS fallback when anonymous slab mapping is denied.
        if (boot_obs == 0 || boot_obs == REENTRY_RETIRED_TID)
            && BOOTSTRAP_REENTRY_SLOT
                .tid
                .compare_exchange(
                    boot_obs,
                    KEY_CLAIMED_TID,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
        {
            note_slot_claimed_index(ALLOCATOR_REENTRY_SLOT_COUNT);
            bind_slot_to_thread_key(&BOOTSTRAP_REENTRY_SLOT, Some(key));
            return Some(&BOOTSTRAP_REENTRY_SLOT);
        }
        break;
    }
    None
}

#[inline]
fn allocator_reentry_slot_start(tid: i32) -> usize {
    (tid as usize).wrapping_mul(0x9e37_79b1_85eb_ca87) & ALLOCATOR_REENTRY_SLOT_MASK
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn current_thread_key() -> Option<usize> {
    let key: usize;
    unsafe {
        // SAFETY: reading fs:0 is a register-relative load of the Linux x86_64
        // thread-control-block self pointer. It does not call into libc or touch
        // allocator/TLS initialization machinery.
        core::arch::asm!(
            "mov {}, qword ptr fs:[0]",
            lateout(reg) key,
            options(nostack, preserves_flags, readonly)
        );
    }
    (key != 0).then_some(key)
}

#[cfg(target_arch = "aarch64")]
#[inline]
fn current_thread_key() -> Option<usize> {
    let key: usize;
    unsafe {
        // SAFETY: tpidr_el0 is the userspace thread-pointer register on Linux
        // aarch64. Reading it is side-effect free and does not invoke libc.
        core::arch::asm!(
            "mrs {out}, tpidr_el0",
            out = lateout(reg) key,
            options(nostack, preserves_flags, readonly)
        );
    }
    (key != 0).then_some(key)
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
#[inline]
fn current_thread_key() -> Option<usize> {
    None
}

#[inline]
pub(crate) fn fast_thread_owner_key() -> Option<usize> {
    if NATIVE_THREAD_BACKEND.load(Ordering::Relaxed) {
        return None;
    }
    current_thread_key().map(|key| key | 1)
}

#[inline]
fn slot_matches_thread_key(slot: &AllocatorReentrySlot, thread_key: Option<usize>) -> bool {
    let Some(thread_key) = thread_key else {
        return false;
    };
    thread_key != 0 && slot.thread_key.load(Ordering::Acquire) == thread_key
}

#[inline]
fn bind_slot_to_thread_key(slot: &AllocatorReentrySlot, thread_key: Option<usize>) {
    let Some(thread_key) = thread_key else {
        return;
    };
    if thread_key == 0 {
        return;
    }
    let previous = slot.thread_key.swap(thread_key, Ordering::AcqRel);
    if previous != 0 && previous != thread_key {
        slot.native_guard_bits.store(0, Ordering::Release);
        slot.allocator_depth.store(0, Ordering::Release);
        slot.wide_io_depth.store(0, Ordering::Release);
        slot.fallback_cache_index.store(0, Ordering::Release);
    }
}

fn allocator_reentry_slot_for_tid(
    tid: i32,
    thread_key: Option<usize>,
) -> Option<&'static AllocatorReentrySlot> {
    if tid <= 0 {
        return None;
    }
    let compact_start =
        (tid as usize).wrapping_mul(0x9e37_79b1_85eb_ca87) & (REENTRY_COMPACT_GRANULE_SLOTS - 1);
    let start = allocator_reentry_slot_start(tid);

    'retry: for _ in 0..8 {
        let mut first_reusable: Option<(usize, &'static AllocatorReentrySlot, i32)> = None;
        for offset in 0..REENTRY_COMPACT_GRANULE_SLOTS {
            let idx = (compact_start + offset) & (REENTRY_COMPACT_GRANULE_SLOTS - 1);
            let Some(slot) = ensure_reentry_slot(idx) else {
                continue;
            };
            let observed = slot.tid.load(Ordering::Acquire);
            if observed == tid {
                bind_slot_to_thread_key(slot, thread_key);
                return Some(slot);
            }
            if (observed == 0 || observed == REENTRY_RETIRED_TID) && first_reusable.is_none() {
                first_reusable = Some((idx, slot, observed));
            }
        }

        for offset in 0..ALLOCATOR_REENTRY_SLOT_PROBE_LIMIT {
            let idx = (start + offset) & ALLOCATOR_REENTRY_SLOT_MASK;
            let Some(slot) = (if first_reusable.is_some() {
                reentry_slot_if_ready(idx)
            } else {
                ensure_reentry_slot(idx)
            }) else {
                if first_reusable.is_some() {
                    // Unmapped slab slots have never been claimed (tid == 0), so
                    // `tid`'s probe chain cannot extend past this point.
                    break;
                }
                continue;
            };
            let observed = slot.tid.load(Ordering::Acquire);
            if observed == tid {
                bind_slot_to_thread_key(slot, thread_key);
                return Some(slot);
            }
            if (observed == 0 || observed == REENTRY_RETIRED_TID) && first_reusable.is_none() {
                first_reusable = Some((idx, slot, observed));
            }
            if observed == 0 {
                break;
            }
        }

        let boot_obs = BOOTSTRAP_REENTRY_SLOT.tid.load(Ordering::Acquire);
        if boot_obs == tid {
            bind_slot_to_thread_key(&BOOTSTRAP_REENTRY_SLOT, thread_key);
            return Some(&BOOTSTRAP_REENTRY_SLOT);
        }

        if let Some((idx, slot, expected)) = first_reusable {
            match slot
                .tid
                .compare_exchange(expected, tid, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    note_slot_claimed_index(idx);
                    bind_slot_to_thread_key(slot, thread_key);
                    return Some(slot);
                }
                Err(actual) if actual == tid => {
                    bind_slot_to_thread_key(slot, thread_key);
                    return Some(slot);
                }
                Err(_) => continue 'retry,
            }
        }

        if (boot_obs == 0 || boot_obs == REENTRY_RETIRED_TID)
            && BOOTSTRAP_REENTRY_SLOT
                .tid
                .compare_exchange(boot_obs, tid, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            note_slot_claimed_index(ALLOCATOR_REENTRY_SLOT_COUNT);
            bind_slot_to_thread_key(&BOOTSTRAP_REENTRY_SLOT, thread_key);
            return Some(&BOOTSTRAP_REENTRY_SLOT);
        }
        break;
    }
    None
}

/// Release the reentry slot of an exiting native worker thread (`tid`, or its
/// TCB-keyed `KEY_CLAIMED_TID` slot under `CLONE_SETTLS`) so per-thread state
/// is cleared and sequential thread churn beyond 4,096 threads recycles slots
/// cleanly without losing magazine/stat state.
pub(crate) fn retire_native_thread_reentry_slot(tid: i32) {
    if tid <= 0 {
        return;
    }
    let current_key = (!NATIVE_THREAD_BACKEND.load(Ordering::Relaxed))
        .then(current_thread_key)
        .flatten();
    for_each_claimed_slot(|slot| {
        let observed = slot.tid.load(Ordering::Acquire);
        let matches_tid = observed == tid;
        let matches_key = observed == KEY_CLAIMED_TID
            && current_key.is_some_and(|key| slot.thread_key.load(Ordering::Acquire) == key);
        if matches_tid || matches_key {
            if matches_key && let Some(key) = current_key {
                let _ = KEY_SLOT_DIR[key_slot_dir_index(key)].compare_exchange(
                    slot as *const AllocatorReentrySlot as usize,
                    0,
                    Ordering::Release,
                    Ordering::Relaxed,
                );
            }
            slot.native_guard_bits.store(0, Ordering::Release);
            slot.allocator_depth.store(0, Ordering::Release);
            slot.wide_io_depth.store(0, Ordering::Release);
            slot.fallback_cache_index.store(0, Ordering::Release);
            slot.in_fallback_table.store(false, Ordering::Release);
            slot.string_membrane_active.store(false, Ordering::Release);
            slot.tls_cache_ptr.store(0, Ordering::Release);
            #[cfg(feature = "owned-tls-cache")]
            slot.owned_validation_cache_ptr.store(0, Ordering::Release);
            slot.foreign_page_epoch.store(0, Ordering::Release);
            slot.foreign_page_0.store(0, Ordering::Relaxed);
            slot.foreign_page_1.store(0, Ordering::Relaxed);
            slot.last_fast_pcc_packed.store(0, Ordering::Release);
            slot.signal_handler_sp.store(0, Ordering::Release);
            slot.thread_key.store(0, Ordering::Release);
            // SAFETY: this thread is exiting and owns `slot`; drain any
            // hardened quarantine ring entries back to the segment spill bitmap
            // so exiting threads never leak quarantined small allocations.
            unsafe {
                (*slot.segment_local.get()).hardened_quarantine_ptr = 0;
                drain_hardened_quarantine_for_slot(reentry_slot_index(slot));
            }
            let _ = slot.tid.compare_exchange(
                observed,
                REENTRY_RETIRED_TID,
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
        }
    });
    frankenlibc_membrane::tls_cache::retire_owned_tls_cache_for_current_thread();
}

/// Get the reentry slot for the current thread, without a syscall unless FrankenLibC's
/// own thread backend is in use.
#[inline(always)]
fn current_allocator_reentry_slot() -> Option<&'static AllocatorReentrySlot> {
    let thread_key = current_thread_key();
    let keyed = thread_key.is_some() && !NATIVE_THREAD_BACKEND.load(Ordering::Relaxed);

    // Direct RIP-relative `.bss` probe through the read-only `KEY_SLOT_DIR`
    // directory: 0 dynamic-TLS (`__tls_get_addr`) relocations under `dlopen`,
    // 0 `.tbss` bytes, and 0 cross-thread probes of non-owned slots.
    if keyed
        && let Some(key) = thread_key
        && let Some(slot) = lookup_key_slot_dir(key)
    {
        return Some(slot);
    }

    current_allocator_reentry_slot_slow(thread_key, keyed)
}

#[cold]
#[inline(never)]
fn current_allocator_reentry_slot_slow(
    thread_key: Option<usize>,
    keyed: bool,
) -> Option<&'static AllocatorReentrySlot> {
    if !MULTI_THREADED.load(Ordering::Relaxed) {
        let cached = LAST_THREAD_CACHE.load(Ordering::Relaxed);
        if cached != 0 {
            let cached_slot_idx = (cached & 0xFFFF_FFFF) as usize;
            let maybe_slot = if cached_slot_idx == ALLOCATOR_REENTRY_SLOT_COUNT {
                BOOTSTRAP_SLOT_CLAIMED
                    .load(Ordering::Acquire)
                    .then_some(&BOOTSTRAP_REENTRY_SLOT)
            } else {
                reentry_slot_if_ready(cached_slot_idx)
            };
            if let Some(slot) = maybe_slot
                && slot_matches_thread_key(slot, thread_key)
                && (!MULTI_THREADED.load(Ordering::Relaxed)
                    || (keyed && slot.tid.load(Ordering::Relaxed) == KEY_CLAIMED_TID))
            {
                return Some(slot);
            }
        }
    }

    let slot = if let (true, Some(key)) = (keyed, thread_key) {
        note_thread_key(key);
        let claimed = allocator_reentry_slot_for_key(key)?;
        record_key_slot_dir(key, claimed);
        claimed
    } else {
        let tid = raw_syscall::sys_gettid();
        if tid <= 0 {
            return None;
        }
        // Record this tid so a second distinct thread latches `MULTI_THREADED` and
        // disables the syscall-free fast path before tid/TCB recycling can alias slots.
        note_thread_tid(tid);
        allocator_reentry_slot_for_tid(tid, thread_key)?
    };

    // Only while single-threaded: once several threads allocate, a shared last-thread
    // word would bounce between their caches on every miss.
    if !MULTI_THREADED.load(Ordering::Relaxed) {
        let slot_idx = reentry_slot_index(slot);
        LAST_THREAD_CACHE.store(slot_idx as u64 | (1 << 32), Ordering::Relaxed);
    }
    Some(slot)
}

#[allow(dead_code)]
struct NativeAllocatorReentryGuard {
    slot: &'static AllocatorReentrySlot,
    mask: u8,
    host_lock_acquired: bool,
}

impl Drop for NativeAllocatorReentryGuard {
    fn drop(&mut self) {
        if self.host_lock_acquired {
            release_host_allocator_native_thread_lock();
        }
        self.slot
            .native_guard_bits
            .fetch_and(!self.mask, Ordering::AcqRel);
    }
}

#[inline]
#[allow(dead_code)]
fn enter_native_reentry_guard(mask: u8) -> Option<NativeAllocatorReentryGuard> {
    let slot = current_allocator_reentry_slot()?;
    enter_native_reentry_guard_for_slot(slot, mask)
}

#[inline]
#[allow(dead_code)]
fn enter_native_reentry_guard_for_slot(
    slot: &'static AllocatorReentrySlot,
    mask: u8,
) -> Option<NativeAllocatorReentryGuard> {
    let native_threads = NATIVE_THREAD_BACKEND.load(Ordering::Relaxed);
    if native_threads && in_signal_handler(slot) {
        return None;
    }
    let previous = slot.native_guard_bits.fetch_or(mask, Ordering::AcqRel);
    if previous & mask == 0 {
        if native_threads {
            acquire_host_allocator_native_thread_lock(slot.tid.load(Ordering::Relaxed));
        }
        Some(NativeAllocatorReentryGuard {
            slot,
            mask,
            host_lock_acquired: native_threads,
        })
    } else {
        None
    }
}

static BUMP_POS: AtomicUsize = AtomicUsize::new(0);
static EARLY_BUMP_POS: AtomicUsize = AtomicUsize::new(0);
const EARLY_BUMP_SIZE: usize = 16 * 1024;
/// Standalone builds have no host allocator: the bump heap is all there is.
#[cfg(feature = "standalone")]
const BUMP_SIZE: usize = 256 * 1024 * 1024;
/// Preloaded, the bump heap only serves allocations made before the host
/// allocator resolves or re-entrantly inside it: 0 bytes for echo, sort, git,
/// perl, bash, python3 and claude in strict mode, ~52 KiB in hardened;
/// anything beyond spills into reclaimable overflow mappings. Backed by a
/// demand-paged `PROT_NONE` slab so untouched capacity costs 0 `.bss` and 0
/// `RLIMIT_DATA`.
#[cfg(not(feature = "standalone"))]
const BUMP_SIZE: usize = 8 * 1024 * 1024;
const BUMP_SLAB_WORDS: usize = BUMP_SIZE
    .next_multiple_of(segment_mapping::GRANULE)
    .div_ceil(DEMAND_WORD_SPAN);
const BUMP_ALIGN: usize = 16;
const BUMP_HEADER_WORDS: usize = 2;
const BUMP_HEADER_SIZE: usize = std::mem::size_of::<usize>() * BUMP_HEADER_WORDS;
const BUMP_MAGIC: usize = 0x4652_414E_4B42_554D;
/// Magic prefix for recyclable bump slab allocations; low 8 bits encode the
/// power-of-two recycle bin index (`0..BUMP_RECYCLE_BIN_COUNT`).
const BUMP_RECYCLE_MAGIC_BASE: usize = 0x4652_414E_4B52_4500;
const BUMP_RECYCLE_MAGIC_MASK: usize = !0xFFusize;
/// Sentinel stored in `header[0]` while a bump block resides on a recycle list
/// so double-frees are cleanly ignored instead of corrupting the freelist.
const BUMP_FREED_MAGIC: usize = 0x4652_414E_4B46_5245;
const BUMP_RECYCLE_MIN_SHIFT: u32 = 5; // 32 B
const BUMP_RECYCLE_BIN_COUNT: usize = 10; // 32 B ..= 16384 B
const BUMP_RECYCLE_MAX_CLASS: usize =
    1usize << (BUMP_RECYCLE_MIN_SHIFT + (BUMP_RECYCLE_BIN_COUNT as u32) - 1);

#[repr(align(16))]
struct BumpRecycleBin {
    /// Non-blocking try-lock (`0` = unlocked, `1` = held) to stay 100% async-signal-safe
    /// and reentrancy-safe without mutexes or ABA pointer-tagging hazards.
    lock: AtomicU8,
    head: std::cell::UnsafeCell<usize>,
}

// SAFETY: `head` is only accessed while the corresponding `lock` CAS succeeded (`0 -> 1`).
unsafe impl Sync for BumpRecycleBin {}

impl BumpRecycleBin {
    const fn new() -> Self {
        Self {
            lock: AtomicU8::new(0),
            head: std::cell::UnsafeCell::new(0),
        }
    }
}

static BUMP_RECYCLE_BINS: [BumpRecycleBin; BUMP_RECYCLE_BIN_COUNT] =
    [const { BumpRecycleBin::new() }; BUMP_RECYCLE_BIN_COUNT];

#[inline]
fn bump_recycle_bin_for_size(request: usize) -> Option<(usize, usize)> {
    if request > BUMP_RECYCLE_MAX_CLASS {
        return None;
    }
    let cap = request
        .max(1usize << BUMP_RECYCLE_MIN_SHIFT)
        .next_power_of_two();
    let idx = (cap.trailing_zeros() - BUMP_RECYCLE_MIN_SHIFT) as usize;
    (idx < BUMP_RECYCLE_BIN_COUNT).then_some((idx, cap))
}

#[inline]
unsafe fn bump_recycle_pop(bin_idx: usize, request: usize) -> *mut c_void {
    let bin = &BUMP_RECYCLE_BINS[bin_idx];
    if bin
        .lock
        .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return std::ptr::null_mut();
    }
    // SAFETY: exclusive ownership while `bin.lock == 1`.
    let head_slot = unsafe { &mut *bin.head.get() };
    let ptr = *head_slot;
    if ptr != 0 {
        // SAFETY: freed bump block stores next pointer in its first user word (`cap >= 32`).
        let next = unsafe { *(ptr as *const usize) };
        *head_slot = next;
    }
    bin.lock.store(0, Ordering::Release);
    if ptr == 0 {
        return std::ptr::null_mut();
    }
    // SAFETY: `ptr` came from `BUMP_HEAP_SLAB` with a live 2-word header and `cap >= request`.
    unsafe {
        let header = (ptr as *mut u8).sub(BUMP_HEADER_SIZE).cast::<usize>();
        let magic_slot = &*(header as *const AtomicUsize);
        magic_slot.store(BUMP_RECYCLE_MAGIC_BASE | bin_idx, Ordering::Release);
        header.add(1).write(request);
        // Zero user bytes so callers like `native_libc_calloc` observe zero-initialized memory.
        std::ptr::write_bytes(ptr as *mut u8, 0, request);
    }
    ptr as *mut c_void
}

#[repr(align(16))]
struct EarlyBumpHeap(std::cell::UnsafeCell<[u8; EARLY_BUMP_SIZE]>);
// SAFETY: concurrent access is serialized by EARLY_BUMP_POS atomic CAS.
unsafe impl Sync for EarlyBumpHeap {}
static EARLY_BUMP_HEAP: EarlyBumpHeap =
    EarlyBumpHeap(std::cell::UnsafeCell::new([0u8; EARLY_BUMP_SIZE]));
static BUMP_HEAP_SLAB: DemandSlab<BUMP_SLAB_WORDS> = DemandSlab::new(BUMP_SIZE);

// ---------------------------------------------------------------------------
// Strict-mode small-allocation segment heap
// ---------------------------------------------------------------------------
//
// The deployed strict allocator historically delegated every allocation to the
// host and then inserted the pointer into FALLBACK_ALLOC_PTRS.  That makes a
// later ownership/size query depend on a contended hash table.  The segment heap
// replaces that table only for ordinary post-bootstrap small allocations:
//
//   address range + one bitmap bit -> immutable segment header -> slot sidecar
//
// The sidecar is allocator-owned memory that is never exposed to the caller.
// Requested size and lifecycle state therefore remain trustworthy even if C
// code underruns its returned buffer.  Published segments and sidecars are kept
// mapped for process lifetime, so an Acquire membership hit makes every
// subsequent metadata read fault-free without an epoch/unmap protocol.

const SEGMENT_SHIFT: usize = 22;
const SEGMENT_SIZE: usize = 1 << SEGMENT_SHIFT;
const SEGMENT_MASK: usize = SEGMENT_SIZE - 1;
const SEGMENT_COUNT: usize = 64;
const SEGMENT_ARENA_SIZE: usize = SEGMENT_COUNT * SEGMENT_SIZE;
// One reservation holds the arena (plus alignment slack) AND every segment's
// slot sidecar, at `SEGMENT_SIDECAR_STRIDE` apart just past the arena. A
// separate mmap per sidecar cost a syscall and a VMA per size class in every
// process (bd-rc0923-epic-eeuy4f.25); untouched sidecar pages stay demand-zero.
const SEGMENT_SIDECAR_BYTES: usize =
    SEGMENT_MAX_SLOT_COUNT * std::mem::size_of::<SegmentSlotMeta>();
const SEGMENT_SIDECAR_STRIDE: usize = SEGMENT_SIDECAR_BYTES.next_multiple_of(SEGMENT_HEADER_BYTES);
const SEGMENT_RESERVE_SIZE: usize =
    SEGMENT_ARENA_SIZE + SEGMENT_SIZE + SEGMENT_COUNT * SEGMENT_SIDECAR_STRIDE;

// The magic reciprocals behind `slot_index_in_class` are derived for offsets
// below `MAX_SLOT_OFFSET`. A segment that outgrew that range would still
// compile and would return a WRONG slot index for high offsets -- a silent
// cross-slot free -- so the bound is asserted here rather than trusted.
const _: () = assert!(
    SEGMENT_SIZE <= MAX_SLOT_OFFSET,
    "SEGMENT_SIZE outgrew the range slot_index_in_class reciprocals are exact for"
);
// Payload slots start this far into a segment. The span once held the
// segment's header, mprotected read-only (64K so that no page size in use --
// 4K, 16K or 64K -- shared a protected page with payload); the header now
// lives in `SEGMENT_HEADERS`. The offset is kept so slot geometry, and the
// reciprocals derived from it, are unchanged; untouched, it costs no memory.
const SEGMENT_HEADER_BYTES: usize = 64 * 1024;
const SEGMENT_ARENA_UNINITIALIZED: u8 = 0;
const SEGMENT_ARENA_INITIALIZING: u8 = 1;
const SEGMENT_ARENA_READY: u8 = 2;
const SEGMENT_ARENA_FAILED: u8 = 3;

static SEGMENT_ARENA_STATE: AtomicU8 = AtomicU8::new(SEGMENT_ARENA_UNINITIALIZED);
static SEGMENT_ARENA_BASE: AtomicUsize = AtomicUsize::new(0);

// WHICH PATH DID malloc TAKE? bd-e0y02p proposes replacing the arena insert, the
// size index and the malloc-side spinlock with an address-derived slab -- and the
// segment allocator below ALREADY does that, skipping
// `fallback_insert_sized_for_slot` entirely whenever `segment_allocate` succeeds.
// So the design's premise turns on a fact nobody has measured: does
// `segment_allocate` actually succeed in the configuration where fl was measured
// at ~133 ns of fixed overhead over glibc?
//
// The existing per-size-class stats CANNOT answer it. Both paths bin by size --
// `record_stats` uses `StatsBin::for_size(size)` and `record_stats_binned` uses
// `StatsBin::from_size_class(class_index)` -- so a small allocation lands in the
// same bin either way. These two counters are the missing discriminator.
//
// Relaxed, and deliberately not per-thread: an uncontended relaxed increment is
// ~1 ns against the 133 ns under investigation, so it cannot move the number it
// exists to explain, and keeping them global avoids touching the stats combiner's
// flush path (which would be a larger change than the question deserves).
static SEGMENT_PATH_ALLOCS: AtomicUsize = AtomicUsize::new(0);
static FALLBACK_PATH_ALLOCS: AtomicUsize = AtomicUsize::new(0);
// `malloc` has THREE paths, and the two counters above only ever covered the
// first. Both reading zero therefore means "the instrumented branch was not
// entered", NOT "segments lost" -- which is exactly the false verdict
// bd-e0y02p's probes were reporting. This counter covers the third path so the
// three are mutually exclusive and their sum is the call count.
static NONSTRICT_PATH_ALLOCS: AtomicUsize = AtomicUsize::new(0);
// `malloc` also returns EARLY, before any of the three paths above, when the
// reentry guard is unavailable or bootstrap passthrough is active. Both hand the
// request straight to the host allocator. Until these were counted the accounting
// could not be closed, and an unaccounted run was being read as a verdict.
static BOOTSTRAP_PATH_ALLOCS: AtomicUsize = AtomicUsize::new(0);

/// Bump a path counter, compiled out unless `alloc-path-telemetry` is on.
///
/// These sit on the allocator hot path. malloc is a headline number for this
/// campaign, so the default build must not pay for a diagnostic: without the
/// feature this is a no-op and the counters stay zero, which the probes report as
/// INCONCLUSIVE rather than turning into a verdict.
#[inline(always)]
fn bump_path_counter(counter: &AtomicUsize) {
    #[cfg(feature = "alloc-path-telemetry")]
    counter.fetch_add(1, Ordering::Relaxed);
    #[cfg(not(feature = "alloc-path-telemetry"))]
    let _ = counter;
}
static SEGMENT_OWNED_BITMAP: AtomicU64 = AtomicU64::new(0);
static SEGMENT_SIDECAR_WRITABLE: AtomicU64 = AtomicU64::new(0);
// Segment ids are claimed only when a thread exhausts its local class segment.
// This counter is deliberately absent from the warmed allocation/free cycle.
static SEGMENT_NEXT_UNUSED: AtomicU32 = AtomicU32::new(0);

const SEGMENT_MAGAZINE_CAPACITY: usize = 31;
const SEGMENT_MAGAZINE_BATCH: usize = 15;
const SEGMENT_BUMP_CHUNK: u32 = 512;
const SEGMENT_NO_ACTIVE: u16 = 0;
const HARDENED_SEGMENT_HEADER_BYTES: usize = 32;
const HARDENED_SEGMENT_CANARY_BYTES: usize = 8;
const HARDENED_SEGMENT_OVERHEAD_BYTES: usize =
    HARDENED_SEGMENT_HEADER_BYTES + HARDENED_SEGMENT_CANARY_BYTES;
const MAX_HARDENED_SEGMENT_SIZE: usize = 16344;
const HARDENED_QUARANTINE_CLASSES: usize = 30;
const HARDENED_QUARANTINE_MAX_DEPTH: usize = 32;
const SEGMENT_SLOT_HARDENED_BIT: u16 = 0x8000;
const SEGMENT_SLOT_HARDENED_MAX: u16 = SEGMENT_SLOT_HARDENED_BIT + MAX_HARDENED_SEGMENT_SIZE as u16;
const SEGMENT_SLOT_QUARANTINED: u16 = u16::MAX - 1;
const SEGMENT_SLOT_FREE: u16 = u16::MAX;

#[derive(Clone, Copy, PartialEq, Eq)]
enum SegmentSlotState {
    Unused,
    Free,
    Quarantined,
    LiveStrict(usize),
    LiveHardened(usize),
    Corrupted,
}

#[inline(always)]
const fn decode_segment_slot_state(raw: u16, class_size: usize) -> SegmentSlotState {
    if raw == 0 {
        SegmentSlotState::Unused
    } else if raw == SEGMENT_SLOT_FREE {
        SegmentSlotState::Free
    } else if raw == SEGMENT_SLOT_QUARANTINED {
        SegmentSlotState::Quarantined
    } else if raw > SEGMENT_SLOT_HARDENED_BIT && raw <= SEGMENT_SLOT_HARDENED_MAX {
        let req = (raw - SEGMENT_SLOT_HARDENED_BIT) as usize;
        if req + HARDENED_SEGMENT_OVERHEAD_BYTES <= class_size {
            SegmentSlotState::LiveHardened(req)
        } else {
            SegmentSlotState::Corrupted
        }
    } else if (raw as usize) <= class_size {
        SegmentSlotState::LiveStrict(raw as usize)
    } else {
        SegmentSlotState::Corrupted
    }
}

/// Reflected stochastic-control quarantine watermark `W_c*` per size class.
///
/// Caps worst-case per-thread quarantined RSS at `<= 320 KiB` (well below the
/// `2 MiB/thread` ceiling) while keeping deterministic UAF detection depth
/// `>= 8..32` frees per class and eliminating central arena futexes.
#[inline(always)]
fn hardened_quarantine_watermark(class_index: usize) -> usize {
    let sz = bin_size(class_index);
    if sz <= 512 {
        32
    } else if sz <= 2048 {
        16
    } else if sz <= 4096 {
        8
    } else {
        4
    }
}

const HARDENED_HDR_M0: u64 = 0xD1B5_4A32_D192_ED03;
const HARDENED_HDR_M1: u64 = 0x94D0_49BB_1331_11EB;
const HARDENED_HDR_M2: u64 = 0xBF58_476D_1CE4_E5B9;
const HARDENED_HDR_M3: u64 = 0x9E37_79B9_7F4A_7C15;
const HARDENED_TAIL_M0: u64 = 0x2545_F491_4F6C_DD1D;

static HARDENED_SEG_KEYS_STATE: AtomicU8 = AtomicU8::new(0);
static HARDENED_SEG_KEY0: AtomicU64 = AtomicU64::new(0);
static HARDENED_SEG_KEY1: AtomicU64 = AtomicU64::new(0);
static HARDENED_SEG_KEY2: AtomicU64 = AtomicU64::new(0);

#[cold]
#[inline(never)]
fn init_hardened_segment_keys() -> (u64, u64, u64) {
    // Derive 3 independent 64-bit process keys from the membrane's fail-closed
    // `SYS_GETRANDOM` SipHash-1-3 tail key (zero deterministic fallback).
    let k0 = frankenlibc_membrane::fingerprint::Canary::derive(
        0x4853_4547_4B30_0001usize,
        1,
        1,
        HARDENED_HDR_M0,
    )
    .as_u64()
        | 1;
    let k1 = frankenlibc_membrane::fingerprint::Canary::derive(
        0x4853_4547_4B31_0002usize,
        2,
        2,
        HARDENED_HDR_M1,
    )
    .as_u64()
        | 1;
    let k2 = frankenlibc_membrane::fingerprint::Canary::derive(
        0x4853_4547_4B32_0003usize,
        3,
        3,
        HARDENED_TAIL_M0,
    )
    .as_u64()
        | 1;
    if HARDENED_SEG_KEYS_STATE
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        HARDENED_SEG_KEY0.store(k0, Ordering::Relaxed);
        HARDENED_SEG_KEY1.store(k1, Ordering::Relaxed);
        HARDENED_SEG_KEY2.store(k2, Ordering::Relaxed);
        HARDENED_SEG_KEYS_STATE.store(2, Ordering::Release);
        return (k0, k1, k2);
    }
    while HARDENED_SEG_KEYS_STATE.load(Ordering::Acquire) != 2 {
        core::hint::spin_loop();
    }
    (
        HARDENED_SEG_KEY0.load(Ordering::Relaxed),
        HARDENED_SEG_KEY1.load(Ordering::Relaxed),
        HARDENED_SEG_KEY2.load(Ordering::Relaxed),
    )
}

#[inline(always)]
fn hardened_segment_keys() -> (u64, u64, u64) {
    if HARDENED_SEG_KEYS_STATE.load(Ordering::Acquire) == 2 {
        (
            HARDENED_SEG_KEY0.load(Ordering::Relaxed),
            HARDENED_SEG_KEY1.load(Ordering::Relaxed),
            HARDENED_SEG_KEY2.load(Ordering::Relaxed),
        )
    } else {
        init_hardened_segment_keys()
    }
}

#[inline(always)]
fn hardened_segment_tag(user_ptr: usize, req: usize) -> u64 {
    let (k0, k1, k2) = hardened_segment_keys();
    let a = (user_ptr as u64) ^ k0;
    let b = (req as u64).wrapping_mul(HARDENED_HDR_M3) ^ k1;
    let m1 = (a as u128).wrapping_mul(b as u128);
    let x = (m1 as u64) ^ ((m1 >> 64) as u64) ^ k2;
    let m2 = (x as u128).wrapping_mul(((k0 ^ k1) | 1) as u128);
    (m2 as u64) ^ ((m2 >> 64) as u64)
}

/// Stamp both the 32-byte leading authenticated header (`[user_ptr - 32 .. user_ptr)`)
/// and the 8-byte trailing canary (`[user_ptr + req .. user_ptr + req + 8)`).
#[inline(always)]
unsafe fn write_hardened_segment_guards(user_ptr: usize, req: usize) {
    let tag = hardened_segment_tag(user_ptr, req);
    // SAFETY: hardened segment slots always reserve `32 + req + 8 <= class_size`
    // starting at `user_ptr - 32`.
    unsafe {
        let hdr = (user_ptr - HARDENED_SEGMENT_HEADER_BYTES) as *mut u64;
        std::ptr::write(hdr, tag ^ HARDENED_HDR_M0);
        std::ptr::write(hdr.add(1), tag ^ HARDENED_HDR_M1);
        std::ptr::write(hdr.add(2), tag ^ HARDENED_HDR_M2);
        std::ptr::write(hdr.add(3), tag ^ HARDENED_HDR_M3);
        std::ptr::write_unaligned((user_ptr + req) as *mut u64, tag ^ HARDENED_TAIL_M0);
    }
}

/// Verify both the 32-byte leading header and 8-byte trailing canary separately
/// (for `mprobe` distinguishing `MCHECK_HEAD` vs `MCHECK_TAIL`).
#[inline(always)]
fn verify_hardened_segment_guards(user_ptr: usize, req: usize) -> (bool, bool) {
    let tag = hardened_segment_tag(user_ptr, req);
    // SAFETY: caller proved slot is `LiveHardened(req)` inside our immortal segment arena.
    unsafe {
        let hdr = (user_ptr - HARDENED_SEGMENT_HEADER_BYTES) as *const u64;
        let h0 = std::ptr::read(hdr) ^ HARDENED_HDR_M0;
        let h1 = std::ptr::read(hdr.add(1)) ^ HARDENED_HDR_M1;
        let h2 = std::ptr::read(hdr.add(2)) ^ HARDENED_HDR_M2;
        let h3 = std::ptr::read(hdr.add(3)) ^ HARDENED_HDR_M3;
        let tc = std::ptr::read_unaligned((user_ptr + req) as *const u64) ^ HARDENED_TAIL_M0;
        let hdr_ok = ((h0 ^ tag) | (h1 ^ tag) | (h2 ^ tag) | (h3 ^ tag)) == 0;
        (hdr_ok, tc == tag)
    }
}

/// Branchless verification of all 32 leading header bytes AND all 8 trailing canary bytes.
#[inline(always)]
fn verify_hardened_segment_integrity(user_ptr: usize, req: usize) -> bool {
    let tag = hardened_segment_tag(user_ptr, req);
    // SAFETY: caller proved slot is `LiveHardened(req)` inside our immortal segment arena.
    unsafe {
        let hdr = (user_ptr - HARDENED_SEGMENT_HEADER_BYTES) as *const u64;
        let h0 = std::ptr::read(hdr) ^ HARDENED_HDR_M0;
        let h1 = std::ptr::read(hdr.add(1)) ^ HARDENED_HDR_M1;
        let h2 = std::ptr::read(hdr.add(2)) ^ HARDENED_HDR_M2;
        let h3 = std::ptr::read(hdr.add(3)) ^ HARDENED_HDR_M3;
        let tc = std::ptr::read_unaligned((user_ptr + req) as *const u64) ^ HARDENED_TAIL_M0;
        ((h0 ^ tag) | (h1 ^ tag) | (h2 ^ tag) | (h3 ^ tag) | (tc ^ tag)) == 0
    }
}

#[cold]
#[inline(never)]
fn record_hardened_segment_corruption(addr: usize) {
    frankenlibc_membrane::metrics::MembraneMetrics::inc(
        &frankenlibc_membrane::metrics::global_metrics().canary_failures,
    );
    global_healing_policy().record(
        "pointer_validation",
        "segment_canary",
        &HealingAction::ClampSize {
            requested: 1,
            clamped: 0,
        },
        RepairLogContext::new(0, Some(addr)),
    );
}

/// Per-class FIFO ring holding quarantined hardened segment slots before reuse.
///
/// All-zero is the valid empty state for `DemandSlab` placement (zero `.bss`
/// and zero mapping overhead in strict mode).
#[repr(C)]
#[derive(Clone, Copy)]
struct HardenedQuarantineRing {
    head: u8,
    len: u8,
    _pad: [u8; 6],
    entries: [u64; HARDENED_QUARANTINE_MAX_DEPTH],
}

impl HardenedQuarantineRing {
    #[inline(always)]
    fn push_and_evict(
        &mut self,
        entry: SegmentMagazineEntry,
        watermark: usize,
    ) -> Option<SegmentMagazineEntry> {
        let cap = watermark.clamp(1, HARDENED_QUARANTINE_MAX_DEPTH);
        debug_assert!(cap.is_power_of_two());
        let mask = cap - 1;
        let cur_len = self.len as usize;
        if cur_len < cap {
            let tail = ((self.head as usize) + cur_len) & mask;
            self.entries[tail] = entry.0;
            self.len = (cur_len + 1) as u8;
            None
        } else {
            let h = (self.head as usize) & mask;
            let evicted = SegmentMagazineEntry(self.entries[h]);
            self.entries[h] = entry.0;
            self.head = ((h + 1) & mask) as u8;
            (evicted.0 != SegmentMagazineEntry::EMPTY.0).then_some(evicted)
        }
    }
}

#[repr(C, align(64))]
struct HardenedThreadQuarantine {
    rings: UnsafeCell<[HardenedQuarantineRing; HARDENED_QUARANTINE_CLASSES]>,
}

// SAFETY: indexed exclusively by the thread's live `AllocatorReentrySlot` index
// while `allocator_depth == 1` (or in the single-threaded fork child / thread exit).
unsafe impl Sync for HardenedThreadQuarantine {}

const HARDENED_QUARANTINE_SLOTS_BYTES: usize =
    ALLOCATOR_REENTRY_SLOT_COUNT * std::mem::size_of::<HardenedThreadQuarantine>();
static HARDENED_QUARANTINE_SLAB: DemandSlab<9> = DemandSlab::new(HARDENED_QUARANTINE_SLOTS_BYTES);

#[inline]
fn hardened_quarantine_for_slot(slot_index: usize) -> Option<&'static HardenedThreadQuarantine> {
    if slot_index >= ALLOCATOR_REENTRY_SLOT_COUNT {
        return None;
    }
    let start = slot_index * std::mem::size_of::<HardenedThreadQuarantine>();
    let end = start + std::mem::size_of::<HardenedThreadQuarantine>();
    let base = HARDENED_QUARANTINE_SLAB.ensure_writable(start, end)?;
    // SAFETY: `start..end` is promoted RW in our immortal demand-zero slab.
    Some(unsafe { &*((base + start) as *const HardenedThreadQuarantine) })
}

#[inline]
fn hardened_quarantine_if_ready(slot_index: usize) -> Option<&'static HardenedThreadQuarantine> {
    if slot_index >= ALLOCATOR_REENTRY_SLOT_COUNT {
        return None;
    }
    let start = slot_index * std::mem::size_of::<HardenedThreadQuarantine>();
    let end = start + std::mem::size_of::<HardenedThreadQuarantine>();
    let base = HARDENED_QUARANTINE_SLAB.writable_base_if_ready(start, end)?;
    // SAFETY: `start..end` is verified writable in our immortal slab.
    Some(unsafe { &*((base + start) as *const HardenedThreadQuarantine) })
}

#[cold]
fn spill_segment_entry(entry: SegmentMagazineEntry) {
    if entry.0 == SegmentMagazineEntry::EMPTY.0 {
        return;
    }
    let user_offset = (entry.0 as u32) as usize;
    let segment_index = user_offset >> SEGMENT_SHIFT;
    let Some(header) = segment_header(segment_index) else {
        return;
    };
    let in_segment = user_offset & (SEGMENT_SIZE - 1);
    let Some(payload_relative) = in_segment.checked_sub(SEGMENT_HEADER_BYTES) else {
        return;
    };
    let slot_index = slot_index_from_reciprocal(header.slot_reciprocal, payload_relative);
    if slot_index >= header.slot_count as usize {
        return;
    }
    let word_index = slot_index >> 6;
    if word_index >= SEGMENT_SPILL_WORDS {
        return;
    }
    spill_segment_bits(segment_index, word_index, 1u64 << (slot_index & 63));
}

/// Drain a retiring thread's hardened quarantine rings back to the segment spill
/// bitmap so exited threads never leak quarantined small blocks.
#[cold]
unsafe fn drain_hardened_quarantine_for_slot(slot_index: usize) {
    let Some(holder) = hardened_quarantine_if_ready(slot_index) else {
        return;
    };
    let Some(arena_base) = segment_arena_base_if_ready() else {
        return;
    };
    // SAFETY: caller owns this exiting thread's slot exclusively.
    let rings = unsafe { &mut *holder.rings.get() };
    for ring in rings.iter_mut() {
        for slot_entry in ring.entries.iter_mut() {
            let raw = *slot_entry;
            *slot_entry = 0;
            if raw == SegmentMagazineEntry::EMPTY.0 {
                continue;
            }
            let entry = SegmentMagazineEntry(raw);
            let (_, meta) = entry.decode(arena_base);
            meta.requested_size
                .store(SEGMENT_SLOT_FREE, Ordering::Release);
            spill_segment_entry(entry);
        }
        ring.head = 0;
        ring.len = 0;
    }
}

/// Reset a dead sibling thread's hardened quarantine rings in a single-threaded fork child.
#[cold]
unsafe fn reset_hardened_quarantine_for_slot(slot_index: usize) {
    if let Some(holder) = hardened_quarantine_if_ready(slot_index) {
        // SAFETY: single-threaded fork child; dead sibling thread no longer exists.
        let rings = unsafe { &mut *holder.rings.get() };
        for ring in rings.iter_mut() {
            ring.head = 0;
            ring.len = 0;
            ring.entries = [0; HARDENED_QUARANTINE_MAX_DEPTH];
        }
    }
}

/// Move a surviving thread's hardened quarantine state when re-homed to slot 0 after fork.
#[cold]
unsafe fn move_hardened_quarantine_for_slot(src_slot_index: usize, dst_slot_index: usize) {
    if src_slot_index == dst_slot_index {
        return;
    }
    let Some(src) = hardened_quarantine_if_ready(src_slot_index) else {
        return;
    };
    if let Some(dst) = hardened_quarantine_for_slot(dst_slot_index) {
        // SAFETY: single-threaded fork child holds exclusive ownership of both slots.
        unsafe {
            let src_rings = &mut *src.rings.get();
            let dst_rings = &mut *dst.rings.get();
            *dst_rings = *src_rings;
            for ring in src_rings.iter_mut() {
                ring.head = 0;
                ring.len = 0;
                ring.entries = [0; HARDENED_QUARANTINE_MAX_DEPTH];
            }
        }
    }
}
const SEGMENT_MAX_SLOT_COUNT: usize = (SEGMENT_SIZE - SEGMENT_HEADER_BYTES) / BUMP_ALIGN;
const SEGMENT_SPILL_WORDS: usize = SEGMENT_MAX_SLOT_COUNT.div_ceil(64);
const _: () = assert!(
    SEGMENT_RESERVE_SIZE < u32::MAX as usize,
    "segment magazine offsets no longer fit in their packed representation"
);

/// A segment's size-class header, as read by the allocator paths.
#[derive(Clone, Copy)]
struct SegmentMemoryHeader {
    class_size: u32,
    slot_count: u32,
    class_index: u32,
    /// Magic reciprocal for `payload_offset / class_size`, from
    /// `slot_index_reciprocal(class_index)`.
    ///
    /// It lives HERE, in the segment's own header, rather than in a table keyed
    /// by class, because the free path already loads this cache line for
    /// `class_size` and `slot_count`. A per-class static table was implemented
    /// and MEASURED FIRST: same instruction count (+0.02%) but 4.6% and 34% MORE
    /// CYCLES across two runs, because it added a dependent load from a cold
    /// array to a path that was otherwise hitting one hot line. Occupying the
    /// former `_reserved` word keeps the header at its existing size.
    slot_reciprocal: u32,
}

/// Where a segment's header is stored: written once by `initialize_segment`
/// before the segment's ownership bit is published, and never again.
///
/// The header used to sit on the segment's first page, mprotected read-only
/// so that a heap overflow could not rewrite it. That cost one mprotect (a VMA
/// split) and one page fault per size class a process touched, ~190 us for
/// /bin/true's nine (bd-rc0923-epic-eeuy4f.25). In this static table it is out
/// of reach of heap overflows at no cost. Lookup is still one line at an
/// address derived from the segment index the caller holds, not the dependent
/// per-class load measured slower (see `slot_reciprocal`).
#[repr(align(16))]
struct SegmentHeaderCell {
    class_size: AtomicU32,
    /// Zero until the header is complete: stored last, with Release.
    slot_count: AtomicU32,
    class_index: AtomicU32,
    slot_reciprocal: AtomicU32,
}

impl SegmentHeaderCell {
    const fn new() -> Self {
        Self {
            class_size: AtomicU32::new(0),
            slot_count: AtomicU32::new(0),
            class_index: AtomicU32::new(0),
            slot_reciprocal: AtomicU32::new(0),
        }
    }
}

static SEGMENT_HEADERS: [SegmentHeaderCell; SEGMENT_COUNT] =
    [const { SegmentHeaderCell::new() }; SEGMENT_COUNT];

#[repr(transparent)]
struct SegmentSlotMeta {
    // Zero means never used, `SEGMENT_SLOT_FREE` means retired, and every live
    // small request fits in 1..=32768.  Packing lifecycle and exact requested
    // bytes into one word shrinks the former 16-byte record to two bytes.
    requested_size: AtomicU16,
}

impl SegmentSlotMeta {
    #[allow(dead_code)]
    const fn new() -> Self {
        Self {
            requested_size: AtomicU16::new(0),
        }
    }
}

pub(super) struct SegmentDescriptor {
    // Only chunk refills consult this permission bitmap.
    writable: segment_mapping::WritablePages,
    meta_base: AtomicUsize,
    // Threads claim disjoint fixed-size ranges only when their private cursor
    // empties.  The atomic never participates in the warmed depth-one cycle.
    next_unused_slot: AtomicU32,
    // Set once at least one spill bit has been published into `SEGMENT_SPILL_SLAB`
    // for this segment, keeping both `.bss` (1.5 KiB total) and cold `VmData` tiny.
    has_spills: AtomicU32,
}

impl SegmentDescriptor {
    // Kept as the explicit zero-representation contract for DemandZero.
    #[allow(dead_code)]
    const fn new() -> Self {
        Self {
            writable: segment_mapping::WritablePages::new(),
            meta_base: AtomicUsize::new(0),
            next_unused_slot: AtomicU32::new(0),
            has_spills: AtomicU32::new(0),
        }
    }
}

// SAFETY: all descriptor fields, including WritablePages and spill atomics,
// have valid all-zero empty states. Publication uses the existing ownership bit.
unsafe impl DemandZero for SegmentDescriptor {}
static SEGMENT_DESCRIPTORS: DemandZeroArray<SegmentDescriptor, SEGMENT_COUNT> =
    DemandZeroArray::new();

const SEGMENT_SPILL_SEGMENT_BYTES: usize = SEGMENT_SPILL_WORDS * std::mem::size_of::<AtomicU64>();
const SEGMENT_SPILL_TOTAL_BYTES: usize = SEGMENT_COUNT * SEGMENT_SPILL_SEGMENT_BYTES;
static SEGMENT_SPILL_SLAB: DemandSlab<1> = DemandSlab::new(SEGMENT_SPILL_TOTAL_BYTES);

#[inline]
pub(super) fn segment_descriptor(index: usize) -> Option<&'static SegmentDescriptor> {
    SEGMENT_DESCRIPTORS.get(index)
}

#[inline]
fn ensure_segment_descriptor(index: usize) -> Option<&'static SegmentDescriptor> {
    SEGMENT_DESCRIPTORS.get(index)
}

/// A retired slot cached by one thread for its next allocation in this class.
///
/// Both addresses lie in the allocator's one immortal segment reservation, so
/// storing their 32-bit offsets from `SEGMENT_ARENA_BASE` preserves the direct
/// payload/sidecar lookup in one word.  The previous magazine stored only an
/// encoded segment/slot pair; every pop then rebuilt a [`SegmentSlotView`] by
/// reloading the segment header, descriptor and sidecar base.  That repeated
/// immutable address derivation on every warmed allocation.
#[derive(Clone, Copy)]
struct SegmentMagazineEntry(u64);

impl SegmentMagazineEntry {
    // Zero is never a valid packed entry because `user_offset >= SEGMENT_HEADER_BYTES`
    // (64 KiB) and `meta_offset >= SEGMENT_ARENA_SIZE` (256 MiB). Using 0 as EMPTY
    // makes `SegmentMagazine::new()` all-zero for `.bss` placement (bd-rc0923-epic-eeuy4f.25).
    const EMPTY: Self = Self(0);

    #[inline(always)]
    fn from_view(view: SegmentSlotView, arena_base: usize) -> Self {
        let meta_addr = view.meta as *const SegmentSlotMeta as usize;
        debug_assert!(view.user_base >= arena_base);
        debug_assert!(meta_addr >= arena_base);
        let user_offset = view.user_base - arena_base;
        let meta_offset = meta_addr - arena_base;
        debug_assert!(user_offset < SEGMENT_RESERVE_SIZE);
        debug_assert!(meta_offset < SEGMENT_RESERVE_SIZE);
        let packed = user_offset as u64 | ((meta_offset as u64) << 32);
        debug_assert_ne!(packed, Self::EMPTY.0);
        Self(packed)
    }

    #[inline(always)]
    fn decode(self, arena_base: usize) -> (usize, &'static SegmentSlotMeta) {
        debug_assert_ne!(self.0, Self::EMPTY.0);
        let user_base = arena_base + (self.0 as u32) as usize;
        let meta_addr = arena_base + (self.0 >> 32) as usize;
        // SAFETY: entries are constructed only from a published SegmentSlotView.
        // The sidecar is allocator-private and the encompassing reservation is
        // immortal, so the recorded metadata address remains valid forever.
        let meta = unsafe { &*(meta_addr as *const SegmentSlotMeta) };
        (user_base, meta)
    }
}

#[repr(transparent)]
#[derive(Clone, Copy)]
struct SegmentMagazine(FixedMagazine<SEGMENT_MAGAZINE_CAPACITY>);

// Exact 256-byte (`1 << 8`) stride turns `[SegmentMagazine; NUM_SIZE_CLASSES]`
// indexing from a 3-cycle `imul $0x118` into a 1-cycle `shl $8` on both `malloc`
// and `free` critical paths.
const _: () = assert!(std::mem::size_of::<SegmentMagazine>() == 256);

impl SegmentMagazine {
    const fn new() -> Self {
        Self(FixedMagazine::new())
    }

    #[inline(always)]
    fn pop(&mut self) -> Option<SegmentMagazineEntry> {
        self.0.pop().map(SegmentMagazineEntry)
    }

    #[inline(always)]
    fn push(&mut self, entry: SegmentMagazineEntry) -> bool {
        self.0.push(entry.0)
    }
}

type SegmentBumpCursor = SlabBumpCursor;

struct SegmentLocalState {
    magazines: [SegmentMagazine; NUM_SIZE_CLASSES],
    cursors: [SegmentBumpCursor; NUM_SIZE_CLASSES],
    /// Lazily cached pointer to this thread's `HardenedThreadQuarantine` inside
    /// `HARDENED_QUARANTINE_SLAB` (0 until first hardened free on this thread).
    hardened_quarantine_ptr: usize,
    /// Single-threaded stats accumulator, written non-atomically ONLY while the allocator reentry
    /// guard is held (exclusive per-thread access, same invariant as `magazines`). Lets the common
    /// single-threaded malloc/free skip the global stats combiner-lock CAS (~6 ns/pair). Correct
    /// single-threaded (no cross-thread frees); once `MULTI_THREADED` latches, this is flushed once
    /// into the global combiner and all further records use the global path.
    stats: MallocStatsState,
}

impl SegmentLocalState {
    const fn new() -> Self {
        Self {
            magazines: [SegmentMagazine::new(); NUM_SIZE_CLASSES],
            cursors: [SegmentBumpCursor::new(); NUM_SIZE_CLASSES],
            hardened_quarantine_ptr: 0,
            stats: MallocStatsState::new(),
        }
    }
}

#[derive(Clone, Copy)]
struct SegmentSlotView {
    segment_index: usize,
    class_index: usize,
    class_size: usize,
    slot_index: u32,
    user_base: usize,
    meta: &'static SegmentSlotMeta,
}

/// Where a segment slot came from before being activated.
///
/// Bump chunks are monotonically claimed from slots that have never been
/// exposed, while magazine and spill entries can only have arrived through a
/// prior free.  Keeping that distinction at the producer avoids reloading the
/// sidecar atomic merely to rediscover it on the fresh `calloc` growth path.
#[derive(Clone, Copy)]
enum SegmentSlotOrigin {
    Fresh,
    Recycled,
}

/// Why a segment-owned pointer could not be freed.
#[derive(Clone, Copy)]
enum InvalidFree {
    /// The slot is already free. Carries its class size for glibc's wording.
    DoubleFree { class_size: u16 },
    /// Not the start of a live block: interior, never-allocated slot.
    InvalidPointer,
    /// The slot's recorded size exceeds its class: corrupted metadata.
    InvalidSize,
}

enum SegmentFreeResult {
    NotOwned,
    OwnedInvalid(InvalidFree),
    /// The slot was retired. `size` is the requested size recorded on it; `bin` is
    /// the size class it lived in, carried out so the stats accumulator does not
    /// have to recompute from `size` what the segment already knows (see
    /// [`StatsBin`]).
    Freed {
        size: u16,
        bin: u8,
    },
}

// A register-sized result avoids the hidden return pointer and stack-backed
// 24-byte enum that the warmed free path previously paid for. Segment requests
// are already restricted to `u16`, and there are only 32 size classes.
const _: () = assert!(std::mem::size_of::<SegmentFreeResult>() <= 8);

#[inline]
fn segment_arena_base_if_ready() -> Option<usize> {
    // Written as plain branches, not `.then(..).filter(..)`. The combinator
    // form is identical in meaning and NOT identical in codegen: LLVM
    // materialised the `filter` predicate as a boolean
    // (`xor/test/setne/cmp $1/je`) instead of branching on it, so the fast path
    // spent nine instructions where six do, and the failure edge spent three
    // instructions to reach an unconditional jump. Measured on the
    // callgrind profile of the deployed malloc/free pair, which is straight-line
    // code with no loop to amortise it.
    //
    // ONE global, not two. `SEGMENT_ARENA_BASE` is stored exactly once -- at the
    // end of `initialize_segment_arena`, immediately before the READY publish --
    // and every failure edge there returns without storing it, so it is nonzero
    // if and only if the state is READY. Testing the state byte first was
    // therefore re-deriving a fact the base already carries, at the price of a
    // load, a compare and a branch off a second global cache line on EVERY
    // allocator-metadata probe: not just malloc/free, but every bounded string
    // scan, since `known_remaining` opens here. Instruction-level callgrind of
    // deployed `strlen` on a heap pointer put the pair at 3 of the entry's 81
    // straight-line instructions.
    //
    // The store side now carries `Release` (it was `Relaxed`, with the READY
    // publish providing the fence), so this single `Acquire` load reproduces the
    // exact happens-before the state byte used to: an observer that sees a
    // nonzero base also sees the arena mapping that was written before it.
    let base = SEGMENT_ARENA_BASE.load(Ordering::Acquire);
    if base == 0 {
        return None;
    }
    Some(base)
}

#[cold]
fn initialize_segment_arena() -> Option<usize> {
    loop {
        match SEGMENT_ARENA_STATE.load(Ordering::Acquire) {
            SEGMENT_ARENA_READY => return segment_arena_base_if_ready(),
            SEGMENT_ARENA_FAILED => return None,
            // Never wait inside malloc.  Concurrent first users (and a child
            // that inherited INITIALIZING across fork) safely retain the host
            // fallback until a ready arena is visible.
            SEGMENT_ARENA_INITIALIZING => return None,
            SEGMENT_ARENA_UNINITIALIZED => {
                if SEGMENT_ARENA_STATE
                    .compare_exchange(
                        SEGMENT_ARENA_UNINITIALIZED,
                        SEGMENT_ARENA_INITIALIZING,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_err()
                {
                    continue;
                }

                // SAFETY: this is a direct raw Linux mmap syscall.  It cannot
                // recurse through the exported mmap/malloc ABI.  The oversized
                // immortal reservation contains one 4 MiB-aligned 256 MiB
                // arena. Reserve it inaccessible: MAP_NORESERVE alone does
                // not stop writable mappings from counting against RLIMIT_DATA.
                // Sidecars become readable before ownership publication, and
                // payload granules become writable before chunk publication.
                let mapping = unsafe {
                    raw_syscall::sys_mmap(
                        std::ptr::null_mut(),
                        SEGMENT_RESERVE_SIZE,
                        libc::PROT_NONE,
                        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                        -1,
                        0,
                    )
                };
                let Ok(raw_base) = mapping else {
                    SEGMENT_ARENA_STATE.store(SEGMENT_ARENA_FAILED, Ordering::Release);
                    return None;
                };
                let raw_base = raw_base as usize;
                let Some(aligned_input) = raw_base.checked_add(SEGMENT_MASK) else {
                    SEGMENT_ARENA_STATE.store(SEGMENT_ARENA_FAILED, Ordering::Release);
                    return None;
                };
                let aligned_base = aligned_input & !SEGMENT_MASK;
                // The arena, then every segment's sidecar.
                let Some(arena_end) = aligned_base
                    .checked_add(SEGMENT_ARENA_SIZE + SEGMENT_COUNT * SEGMENT_SIDECAR_STRIDE)
                else {
                    SEGMENT_ARENA_STATE.store(SEGMENT_ARENA_FAILED, Ordering::Release);
                    return None;
                };
                let Some(mapping_end) = raw_base.checked_add(SEGMENT_RESERVE_SIZE) else {
                    SEGMENT_ARENA_STATE.store(SEGMENT_ARENA_FAILED, Ordering::Release);
                    return None;
                };
                if arena_end > mapping_end {
                    SEGMENT_ARENA_STATE.store(SEGMENT_ARENA_FAILED, Ordering::Release);
                    return None;
                }

                // `Release`, not `Relaxed`: `segment_arena_base_if_ready` now
                // reads THIS global alone, so this store is the publication
                // point for the arena mapping written above it.
                SEGMENT_ARENA_BASE.store(aligned_base, Ordering::Release);
                SEGMENT_ARENA_STATE.store(SEGMENT_ARENA_READY, Ordering::Release);
                frankenlibc_membrane::page_oracle::bump_arena_mapping_epoch();
                return Some(aligned_base);
            }
            _ => return None,
        }
    }
}

#[inline]
fn segment_owned_index(addr: usize) -> Option<usize> {
    segment_owned_location(addr).map(|(index, _)| index)
}

/// The owning segment's index AND its base address, for a pointer into the
/// arena.
///
/// The base is a by-product this function already has: the ownership test
/// computes `addr - arena_base` and shifts it to get the index, so
/// `arena_base + (index << SEGMENT_SHIFT)` costs one shift-add of values already
/// in registers. Returning it lets the free path build a slot view without
/// re-entering `segment_arena_base_if_ready`, which it otherwise did twice more
/// per call -- once inside `segment_header` and once inside `segment_base` --
/// for a value that is immutable once the arena is READY.
#[inline]
fn segment_owned_location(addr: usize) -> Option<(usize, usize)> {
    let arena_base = segment_arena_base_if_ready()?;
    let relative = addr.wrapping_sub(arena_base);
    if relative >= SEGMENT_ARENA_SIZE {
        return None;
    }
    let index = relative >> SEGMENT_SHIFT;
    let owned = SEGMENT_OWNED_BITMAP.load(Ordering::Acquire);
    if owned & (1u64 << index) == 0 {
        return None;
    }
    // `relative < SEGMENT_ARENA_SIZE` and `SEGMENT_ARENA_SIZE == SEGMENT_COUNT
    // << SEGMENT_SHIFT`, so the index is in range by construction -- which is
    // also what makes the `1u64 << index` above well-defined. `segment_base`
    // re-checks this; callers that take the base from here do not need to.
    debug_assert!(index < SEGMENT_COUNT);
    Some((index, arena_base + (index << SEGMENT_SHIFT)))
}

#[inline]
fn segment_base(index: usize) -> Option<usize> {
    let arena_base = segment_arena_base_if_ready()?;
    (index < SEGMENT_COUNT).then(|| arena_base + (index << SEGMENT_SHIFT))
}

/// The header of published segment `index`; `None` for an unpublished or
/// inconsistent one.
#[inline]
fn segment_header(index: usize) -> Option<SegmentMemoryHeader> {
    let cell = SEGMENT_HEADERS.get(index)?;
    // Acquire pairs with the Release store of `slot_count`, which completes
    // the header; zero means not (yet) initialized.
    let slot_count = cell.slot_count.load(Ordering::Acquire);
    let header = SegmentMemoryHeader {
        class_size: cell.class_size.load(Ordering::Relaxed),
        slot_count,
        class_index: cell.class_index.load(Ordering::Relaxed),
        slot_reciprocal: cell.slot_reciprocal.load(Ordering::Relaxed),
    };
    if slot_count == 0
        || header.class_index as usize >= NUM_SIZE_CLASSES
        || header.class_size as usize != bin_size(header.class_index as usize)
    {
        return None;
    }
    Some(header)
}

/// Fast header read for `segment_index < SEGMENT_COUNT` after the caller has
/// already acquired its published bit in `SEGMENT_OWNED_BITMAP` (`initialize_segment`
/// writes all four allocator-private `.bss` fields before `SEGMENT_OWNED_BITMAP.fetch_or(..., Release)`).
#[inline(always)]
fn segment_header_in_owned_segment(segment_index: usize) -> SegmentMemoryHeader {
    debug_assert!(segment_index < SEGMENT_COUNT);
    let cell = &SEGMENT_HEADERS[segment_index & (SEGMENT_COUNT - 1)];
    let header = SegmentMemoryHeader {
        class_size: cell.class_size.load(Ordering::Relaxed),
        slot_count: cell.slot_count.load(Ordering::Relaxed),
        class_index: cell.class_index.load(Ordering::Relaxed) & ((NUM_SIZE_CLASSES - 1) as u32),
        slot_reciprocal: cell.slot_reciprocal.load(Ordering::Relaxed),
    };
    debug_assert!(
        header.slot_count > 0
            && (header.class_index as usize) < NUM_SIZE_CLASSES
            && header.class_size as usize == bin_size(header.class_index as usize)
    );
    header
}

#[inline]
fn segment_slot_meta(
    segment_index: usize,
    slot_index: u32,
    slot_count: u32,
) -> Option<&'static SegmentSlotMeta> {
    if slot_index >= slot_count {
        return None;
    }
    let descriptor = segment_descriptor(segment_index)?;
    let meta_base = descriptor.meta_base.load(Ordering::Acquire);
    if meta_base == 0 {
        return None;
    }
    // SAFETY: the sidecar contains `slot_count` initialized SegmentSlotMeta
    // objects, is allocator-private, and remains mapped for process lifetime.
    Some(unsafe { &*((meta_base as *const SegmentSlotMeta).add(slot_index as usize)) })
}

#[inline]
fn segment_slot_view(addr: usize) -> Option<SegmentSlotView> {
    let (segment_index, base) = segment_owned_location(addr)?;
    segment_slot_view_in_owned_segment(addr, segment_index, base)
}

/// Builds a slot view after the caller has acquired a published ownership bit.
///
/// `segment_owned_index` is deliberately kept at public lookup boundaries. The
/// strict free path has already performed that acquire before it reaches this
/// helper, so repeating the arena-base and bitmap loads would add work without
/// strengthening the ownership proof.
///
/// `base` is that segment's base address, which the ownership test computed on
/// the way in ([`segment_owned_location`]). It is a parameter rather than a
/// third derivation because deriving it here re-entered the arena atomic twice
/// per free -- once for `segment_header`, once for `segment_base` -- to
/// reconstruct a value the caller was already holding.
#[inline]
fn segment_slot_view_in_owned_segment(
    addr: usize,
    segment_index: usize,
    base: usize,
) -> Option<SegmentSlotView> {
    let header = segment_header_in_owned_segment(segment_index);
    let relative = addr.wrapping_sub(base);
    if relative < SEGMENT_HEADER_BYTES {
        return None;
    }
    let class_size = header.class_size as usize;
    let payload_relative = relative - SEGMENT_HEADER_BYTES;
    // Division-free slot derivation. `payload_relative / class_size` reads its
    // divisor from a segment header at runtime, so the compiler cannot strength-
    // reduce it and it survives as a 64-bit `div` on EVERY free of a
    // segment-owned pointer -- the common case -- as well as on realloc and
    // malloc_usable_size. `slot_index_in_class` replaces it with the class's
    // compile-time magic reciprocal (a multiply and a shift), derived from the
    // same SIZE_TABLE that produced `class_size`.
    //
    // Using `class_index` rather than `class_size` as the key is exact, not an
    // approximation: `segment_header` above has already rejected any header
    // whose `class_size` disagrees with `bin_size(class_index)`, so the two name
    // the same class by construction.
    let slot_index = slot_index_from_reciprocal(header.slot_reciprocal, payload_relative);
    if slot_index >= header.slot_count as usize {
        return None;
    }
    let user_base = base + SEGMENT_HEADER_BYTES + slot_index * class_size;
    if addr >= user_base + class_size {
        return None;
    }
    // `segment_owned_location` acquired this segment's published ownership bit,
    // which is stored only after `initialize_segment` upgrades the sidecar RW
    // and records `meta_base` at this exact fixed offset from `arena_base`.
    let arena_base = base - (segment_index << SEGMENT_SHIFT);
    let meta_base = arena_base + SEGMENT_ARENA_SIZE + segment_index * SEGMENT_SIDECAR_STRIDE;
    debug_assert_eq!(
        Some(meta_base),
        segment_descriptor(segment_index).map(|d| d.meta_base.load(Ordering::Acquire))
    );
    // SAFETY: `slot_index < header.slot_count` inside an owned, published segment's
    // immortal allocator-private sidecar.
    let meta = unsafe { &*((meta_base as *const SegmentSlotMeta).add(slot_index)) };
    Some(SegmentSlotView {
        segment_index,
        class_index: header.class_index as usize,
        class_size,
        slot_index: slot_index as u32,
        user_base,
        meta,
    })
}

#[inline]
fn segment_remaining(addr: usize) -> Option<usize> {
    segment_remaining_inner::<true>(addr)
}

#[inline(always)]
fn segment_remaining_inner<const VERIFY_CANARY: bool>(addr: usize) -> Option<usize> {
    let view = segment_slot_view(addr)?;
    let raw = view.meta.requested_size.load(Ordering::Acquire);
    match decode_segment_slot_state(raw, view.class_size) {
        SegmentSlotState::LiveStrict(requested) => {
            let offset = addr.wrapping_sub(view.user_base);
            (offset < requested).then_some(requested - offset)
        }
        SegmentSlotState::LiveHardened(requested) => {
            let user_ptr = view.user_base + HARDENED_SEGMENT_HEADER_BYTES;
            if addr < user_ptr {
                // Pointer targets the leading 32-byte authenticated header redzone.
                return Some(0);
            }
            if VERIFY_CANARY && !verify_hardened_segment_integrity(user_ptr, requested) {
                record_hardened_segment_corruption(addr);
                return Some(0);
            }
            let offset = addr - user_ptr;
            if offset < requested {
                Some(requested - offset)
            } else {
                // Pointer stepped into the trailing canary/redzone of a live hardened slot.
                Some(0)
            }
        }
        SegmentSlotState::Quarantined => {
            // Deterministic in-quarantine UAF clamping (`Some(0)` remaining).
            Some(0)
        }
        SegmentSlotState::Unused | SegmentSlotState::Free | SegmentSlotState::Corrupted => None,
    }
}

#[inline(always)]
fn segment_remaining_hardened_for_slot<const IS_WRITE: bool>(
    _slot: StringMembraneSlot,
    addr: usize,
) -> KnownRemaining {
    // Always verify all 32 leading header bytes + 8 trailing canary bytes on
    // every hardened read and write (branchless ~4ns check against CSPRNG tag).
    KnownRemaining::from_option(segment_remaining_inner::<true>(addr))
}

#[inline]
fn segment_exact_live_view(ptr: *mut c_void) -> Option<(SegmentSlotView, usize)> {
    let view = segment_slot_view(ptr as usize)?;
    let raw = view.meta.requested_size.load(Ordering::Acquire);
    match decode_segment_slot_state(raw, view.class_size) {
        SegmentSlotState::LiveStrict(req) if ptr as usize == view.user_base => Some((view, req)),
        SegmentSlotState::LiveHardened(req)
            if ptr as usize == view.user_base + HARDENED_SEGMENT_HEADER_BYTES =>
        {
            Some((view, req))
        }
        _ => None,
    }
}

#[cold]
fn initialize_segment(class_index: usize) -> Option<usize> {
    let arena_base = initialize_segment_arena()?;
    let (raw_index, _descriptor) = loop {
        let current = SEGMENT_NEXT_UNUSED.load(Ordering::Acquire);
        if current as usize >= SEGMENT_COUNT {
            return None;
        }
        // Prepare fallible descriptor storage before consuming a segment or
        // charging its sidecar to RLIMIT_DATA. A failed commit leaves the
        // claim cursor and all segment publication state untouched.
        let descriptor = SEGMENT_DESCRIPTORS.get(current as usize)?;
        if SEGMENT_NEXT_UNUSED
            .compare_exchange_weak(current, current + 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            break (current as usize, descriptor);
        }
    };
    let class_size = bin_size(class_index);
    if class_size == 0 || class_size > MAX_SMALL_SIZE {
        return None;
    }
    let slot_count = ((SEGMENT_SIZE - SEGMENT_HEADER_BYTES) / class_size) as u32;
    if slot_count == 0 {
        return None;
    }
    let meta_bytes = (slot_count as usize).checked_mul(std::mem::size_of::<SegmentSlotMeta>())?;
    if meta_bytes > SEGMENT_SIDECAR_STRIDE {
        return None;
    }
    let descriptor = ensure_segment_descriptor(raw_index)?;
    // This segment's sidecar, in the arena reservation past the segments
    // themselves: private to the allocator and, like the reservation,
    // immortal.
    let meta_base = arena_base + SEGMENT_ARENA_SIZE + raw_index * SEGMENT_SIDECAR_STRIDE;
    // Every slot lookup in an owned segment may read its metadata, even
    // when that slot has never been allocated. Enable only this segment's
    // required `meta_bytes` (page-aligned on 4 KiB x86_64, granule-aligned
    // elsewhere) rather than a 16 MiB 32-sidecar batch: Linux `may_expand_vm`
    // charges private RW `mprotect` spans immediately against `RLIMIT_DATA`,
    // so a 16 MiB batch broke `ulimit -d 10240` on the very first malloc.
    if SEGMENT_SIDECAR_WRITABLE.load(Ordering::Acquire) & (1u64 << raw_index) == 0 {
        #[cfg(target_arch = "x86_64")]
        const MIN_SIDE_PAGE: usize = 4096;
        #[cfg(not(target_arch = "x86_64"))]
        const MIN_SIDE_PAGE: usize = segment_mapping::GRANULE;
        let meta_writable = meta_bytes.checked_next_multiple_of(MIN_SIDE_PAGE)?;
        // SAFETY: this uniquely claimed, unpublished sidecar lies wholly inside
        // our immortal reservation (`SEGMENT_SIDECAR_STRIDE` is 64 KiB-aligned).
        // No libc trampoline or allocator is entered.
        if unsafe {
            raw_syscall::sys_mprotect(
                meta_base as *mut u8,
                meta_writable,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        }
        .is_err()
        {
            return None;
        }
        SEGMENT_SIDECAR_WRITABLE.fetch_or(1u64 << raw_index, Ordering::Release);
    }
    // The reservation is demand-zero, and an all-zero word IS
    // `SegmentSlotMeta::new()` (`requested_size` 0 = never used), so every slot
    // is already initialized. Writing them anyway committed the whole sidecar
    // (~1.1 MiB across a trivial process's startup segments), which every fork
    // then copies (bd-rc0923-epic-eeuy4f.25).
    const _: () = assert!(std::mem::size_of::<SegmentSlotMeta>() == 2);

    // Derived once per segment, at initialization, off the same class index the
    // header records; `segment_header` re-validates that index on every read.
    let slot_reciprocal = slot_index_reciprocal(class_index)?;
    // This segment is uniquely claimed and not yet published, so its header
    // cell is written by this thread alone, and only this once.
    let header = &SEGMENT_HEADERS[raw_index];
    header
        .class_size
        .store(class_size as u32, Ordering::Relaxed);
    header
        .class_index
        .store(class_index as u32, Ordering::Relaxed);
    header
        .slot_reciprocal
        .store(slot_reciprocal, Ordering::Relaxed);
    header.slot_count.store(slot_count, Ordering::Release);

    descriptor.meta_base.store(meta_base, Ordering::Release);
    descriptor.next_unused_slot.store(0, Ordering::Relaxed);
    SEGMENT_OWNED_BITMAP.fetch_or(1u64 << raw_index, Ordering::Release);
    runtime_policy::observe_size_class_mapping(
        class_size,
        class_size,
        small_bin_index(class_size).map(|idx| idx.get()) == Some(class_index),
    );
    Some(raw_index)
}

/// Bound a refill by writable bytes as well as by slot count. A fixed 64-slot
/// refill charged 2 MiB to RLIMIT_DATA for the first 32 KiB request, even when
/// the other 63 slots were never used. Small classes keep their existing batch.
#[inline]
fn segment_bump_chunk_slots(class_size: usize) -> u32 {
    let slots_per_granule = (segment_mapping::GRANULE / class_size).max(1);
    SEGMENT_BUMP_CHUNK.min(slots_per_granule as u32)
}

#[cold]
fn claim_segment_bump_chunk(segment_index: usize, class_index: usize) -> Option<(u32, u32)> {
    let header = segment_header(segment_index)?;
    if header.class_index as usize != class_index {
        return None;
    }
    let descriptor = segment_descriptor(segment_index)?;
    loop {
        let start = descriptor.next_unused_slot.load(Ordering::Acquire);
        if start >= header.slot_count {
            return None;
        }
        let chunk_slots = segment_bump_chunk_slots(header.class_size as usize);
        let end = start.saturating_add(chunk_slots).min(header.slot_count);
        let base = segment_base(segment_index)?;
        let first_byte = SEGMENT_HEADER_BYTES + start as usize * header.class_size as usize;
        let end_byte = SEGMENT_HEADER_BYTES + end as usize * header.class_size as usize;
        // Upgrade before claiming: failure leaves the cursor untouched, so
        // resource pressure cannot consume chunks or expose inaccessible slots.
        // SAFETY: the descriptor uniquely identifies this immortal segment;
        // permissions only increase, including across concurrent refills/fork.
        if !unsafe {
            descriptor
                .writable
                .enable(base, SEGMENT_SIZE, first_byte, end_byte)
        } {
            return None;
        }
        if descriptor
            .next_unused_slot
            .compare_exchange_weak(start, end, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return Some((start, end));
        }
    }
}

#[cold]
fn claim_existing_class_chunk(cursor: &mut SegmentBumpCursor, class_index: usize) -> bool {
    let owned = SEGMENT_OWNED_BITMAP.load(Ordering::Acquire);
    for segment_index in 0..SEGMENT_COUNT {
        if owned & (1u64 << segment_index) == 0 {
            continue;
        }
        let Some((start, end)) = claim_segment_bump_chunk(segment_index, class_index) else {
            continue;
        };
        cursor.active_segment = (segment_index as u16) + 1;
        cursor.next_unused_slot = start;
        cursor.bump_end = end;
        return true;
    }
    false
}

#[inline]
fn activate_segment_slot(
    view: SegmentSlotView,
    requested: usize,
    zeroed: bool,
    origin: SegmentSlotOrigin,
) -> Option<*mut c_void> {
    activate_segment_slot_parts(
        view.user_base,
        view.meta,
        view.class_size,
        requested,
        zeroed,
        origin,
    )
}

#[inline(always)]
fn activate_segment_slot_parts(
    user_base: usize,
    meta: &'static SegmentSlotMeta,
    class_size: usize,
    requested: usize,
    zeroed: bool,
    origin: SegmentSlotOrigin,
) -> Option<*mut c_void> {
    if requested == 0 || requested > u16::MAX as usize {
        return None;
    }
    let requested = requested as u16;
    let mapped_class_size = u32::try_from(class_size).ok()?;
    let class_membership_valid =
        small_bin_index(class_size).is_some_and(|class| bin_size(class.get()) == class_size);
    if usize::from(requested) > class_size || !class_membership_valid {
        runtime_policy::observe_allocator_size_class_selection(
            requested,
            mapped_class_size,
            class_membership_valid,
        );
        return None;
    }
    debug_assert!(matches!(
        (origin, meta.requested_size.load(Ordering::Relaxed)),
        (SegmentSlotOrigin::Fresh, 0) | (SegmentSlotOrigin::Recycled, SEGMENT_SLOT_FREE)
    ));
    if zeroed && matches!(origin, SegmentSlotOrigin::Recycled) {
        // A slot that has NEVER been handed out still holds the pages the arena
        // was mapped with, and that mapping is `MAP_PRIVATE | MAP_ANONYMOUS`,
        // which the kernel guarantees zero-filled on first touch. Zeroing it
        // again is pure work, so `calloc` skips it.
        //
        // `origin` carries that distinction from the allocation path, and the
        // debug assertion above checks the matching metadata state: `Fresh`
        // means never activated, `Recycled` means live-then-retired. Only the
        // second can hold a previous caller's bytes.
        //
        // THREE FACTS MAKE THE ELISION SOUND, all checked rather than assumed:
        //   1. the arena mapping is MAP_ANONYMOUS (see `initialize_segment_arena`),
        //      so untouched payload pages read as zero;
        //   2. slot metadata lives in a SEPARATE sidecar mapping
        //      (`SegmentDescriptor::meta_base`), so fl never writes into a
        //      slot's payload to bookkeep it;
        //   3. nothing writes a poison or canary pattern into a freed payload --
        //      the only zero-fills in this file are this one and the non-strict
        //      `calloc` path.
        // If any of those three ever changes, `calloc_reuses_a_freed_slot_zeroed`
        // fails, because it frees a slot it has filled with 0xAA and re-callocs it.
        //
        // SAFETY: the caller exclusively removed this slot from its local
        // magazine/spill bitmap. The pointer is not externally observable until
        // this function returns.
        unsafe {
            std::ptr::write_bytes(user_base as *mut u8, 0, requested as usize);
        }
    }
    // Magazine pop, spill-bit CAS, and the owner-only bump cursor are three
    // disjoint proofs of exclusive slot ownership.  Publish with one store;
    // the warmed malloc path therefore performs no shared metadata RMW.
    meta.requested_size.store(requested, Ordering::Release);
    runtime_policy::observe_allocator_size_class_selection(
        requested,
        mapped_class_size,
        class_membership_valid,
    );
    Some(user_base as *mut c_void)
}

#[inline]
fn segment_slot_view_at(segment_index: usize, slot_index: u32) -> Option<SegmentSlotView> {
    // The base is derived ONCE and handed to the header check, rather than
    // `segment_header` and `segment_base` each re-reading the arena atomic for
    // the same immutable value. Same checks, same result.
    let base = segment_base(segment_index)?;
    let header = segment_header(segment_index)?;
    if slot_index >= header.slot_count {
        return None;
    }
    let meta = segment_slot_meta(segment_index, slot_index, header.slot_count)?;
    Some(SegmentSlotView {
        segment_index,
        class_index: header.class_index as usize,
        class_size: header.class_size as usize,
        slot_index,
        user_base: base + SEGMENT_HEADER_BYTES + slot_index as usize * header.class_size as usize,
        meta,
    })
}

#[cold]
fn spill_segment_bits(segment_index: usize, word_index: usize, mask: u64) {
    if mask == 0 || word_index >= SEGMENT_SPILL_WORDS {
        return;
    }
    let Some(descriptor) = segment_descriptor(segment_index) else {
        return;
    };
    let byte_offset =
        segment_index * SEGMENT_SPILL_SEGMENT_BYTES + word_index * std::mem::size_of::<AtomicU64>();
    let Some(base) = SEGMENT_SPILL_SLAB
        .ensure_writable(byte_offset, byte_offset + std::mem::size_of::<AtomicU64>())
    else {
        return;
    };
    // SAFETY: `byte_offset..+8` is aligned and promoted RW in `SEGMENT_SPILL_SLAB`.
    let word = unsafe { &*((base + byte_offset) as *const AtomicU64) };
    word.fetch_or(mask, Ordering::Release);
    if descriptor.has_spills.load(Ordering::Relaxed) == 0 {
        descriptor.has_spills.store(1, Ordering::Release);
    }
}

#[cold]
fn spill_segment_slot(view: SegmentSlotView) {
    let word_index = view.slot_index as usize >> 6;
    spill_segment_bits(
        view.segment_index,
        word_index,
        1u64 << (view.slot_index & 63),
    );
}

#[cold]
fn flush_half_magazine_and_push(magazine: &mut SegmentMagazine, new_entry: SegmentMagazineEntry) {
    debug_assert_eq!(magazine.0.len, SEGMENT_MAGAZINE_CAPACITY);
    let mut batches = [(u16::MAX, 0u16, 0u64); 4];
    for raw_entry in &magazine.0.entries[..SEGMENT_MAGAZINE_BATCH] {
        let entry = SegmentMagazineEntry(*raw_entry);
        if entry.0 == SegmentMagazineEntry::EMPTY.0 {
            continue;
        }
        let user_offset = (entry.0 as u32) as usize;
        let segment_index = user_offset >> SEGMENT_SHIFT;
        let Some(header) = segment_header(segment_index) else {
            continue;
        };
        let in_segment = user_offset & (SEGMENT_SIZE - 1);
        let Some(payload_relative) = in_segment.checked_sub(SEGMENT_HEADER_BYTES) else {
            continue;
        };
        let slot_index = slot_index_from_reciprocal(header.slot_reciprocal, payload_relative);
        if slot_index >= header.slot_count as usize {
            continue;
        }
        let word_index = slot_index >> 6;
        if word_index >= SEGMENT_SPILL_WORDS {
            continue;
        }
        let bit = 1u64 << (slot_index & 63);
        let seg_u16 = segment_index as u16;
        let word_u16 = word_index as u16;
        let mut merged = false;
        for slot in &mut batches {
            if slot.0 == seg_u16 && slot.1 == word_u16 {
                slot.2 |= bit;
                merged = true;
                break;
            }
            if slot.0 == u16::MAX {
                *slot = (seg_u16, word_u16, bit);
                merged = true;
                break;
            }
        }
        if !merged {
            spill_segment_bits(segment_index, word_index, bit);
        }
    }
    for (seg, word, mask) in batches {
        if seg != u16::MAX && mask != 0 {
            spill_segment_bits(seg as usize, word as usize, mask);
        }
    }
    // Keep the newest (L1-warmest) half of the magazine at `0..kept` and append
    // `new_entry`, providing `±15` hysteresis against spill/refill thrashing.
    let kept = SEGMENT_MAGAZINE_CAPACITY - SEGMENT_MAGAZINE_BATCH;
    magazine
        .0
        .entries
        .copy_within(SEGMENT_MAGAZINE_BATCH..SEGMENT_MAGAZINE_CAPACITY, 0);
    magazine.0.entries[kept] = new_entry.0;
    magazine.0.len = kept + 1;
}

#[cold]
fn allocate_from_spill(
    magazine: &mut SegmentMagazine,
    class_index: usize,
    requested: usize,
    zeroed: bool,
) -> Option<*mut c_void> {
    let owned = SEGMENT_OWNED_BITMAP.load(Ordering::Acquire);
    let arena_base = segment_arena_base_if_ready()?;
    for segment_index in 0..SEGMENT_COUNT {
        if owned & (1u64 << segment_index) == 0 {
            continue;
        }
        let Some(header) = segment_header(segment_index) else {
            continue;
        };
        if header.class_index as usize != class_index {
            continue;
        }
        let descriptor = segment_descriptor(segment_index)?;
        if descriptor.has_spills.load(Ordering::Acquire) == 0 {
            continue;
        }
        let word_count = (header.slot_count as usize)
            .div_ceil(64)
            .min(SEGMENT_SPILL_WORDS);
        for word_index in 0..word_count {
            let byte_offset = segment_index * SEGMENT_SPILL_SEGMENT_BYTES
                + word_index * std::mem::size_of::<AtomicU64>();
            let Some(base) = SEGMENT_SPILL_SLAB.writable_base_if_ready(
                byte_offset,
                byte_offset + std::mem::size_of::<AtomicU64>(),
            ) else {
                continue;
            };
            // SAFETY: `byte_offset..+8` is aligned and verified writable in `SEGMENT_SPILL_SLAB`.
            let word = unsafe { &*((base + byte_offset) as *const AtomicU64) };
            loop {
                let observed = word.load(Ordering::Acquire);
                if observed == 0 {
                    break;
                }
                let max_claim = 1 + SEGMENT_MAGAZINE_BATCH.saturating_sub(magazine.0.len);
                let mut claim_mask = 0u64;
                let mut rem = observed;
                for _ in 0..max_claim {
                    if rem == 0 {
                        break;
                    }
                    let lsb = rem.isolate_lowest_one();
                    claim_mask |= lsb;
                    rem &= !lsb;
                }
                if word
                    .compare_exchange_weak(
                        observed,
                        observed & !claim_mask,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_err()
                {
                    continue;
                }
                let mut result: Option<*mut c_void> = None;
                let mut claimed = claim_mask;
                while claimed != 0 {
                    let bit_index = claimed.trailing_zeros();
                    claimed &= claimed - 1;
                    let slot_index = (word_index as u32) * 64 + bit_index;
                    let Some(view) = segment_slot_view_at(segment_index, slot_index) else {
                        continue;
                    };
                    if result.is_none() {
                        result = activate_segment_slot(
                            view,
                            requested,
                            zeroed,
                            SegmentSlotOrigin::Recycled,
                        );
                        if result.is_none() {
                            spill_segment_slot(view);
                        }
                    } else if !magazine.push(SegmentMagazineEntry::from_view(view, arena_base)) {
                        spill_segment_slot(view);
                    }
                }
                if let Some(ptr) = result {
                    return Some(ptr);
                }
                break;
            }
        }
    }
    None
}

#[inline]
fn allocate_from_local_class(
    magazine: &mut SegmentMagazine,
    cursor: &mut SegmentBumpCursor,
    class_index: usize,
    requested: usize,
    zeroed: bool,
) -> Option<*mut c_void> {
    while let Some(entry) = magazine.pop() {
        let arena_base = segment_arena_base_if_ready()?;
        let (user_base, meta) = entry.decode(arena_base);
        // This is not the previously rejected removal of the redundant class
        // check from the encoded-slot path: that path still rebuilt the whole
        // view and regressed branch prediction. The cached entry removes those
        // dependent header/descriptor loads as one indivisible rewrite, whose
        // wall-clock result is gated by the live allocator A/B.
        if let Some(ptr) = activate_segment_slot_parts(
            user_base,
            meta,
            bin_size(class_index),
            requested,
            zeroed,
            SegmentSlotOrigin::Recycled,
        ) {
            return Some(ptr);
        }
    }

    loop {
        let segment_index = cursor.active_segment.checked_sub(1)? as usize;
        let Some(header) = segment_header(segment_index) else {
            cursor.active_segment = SEGMENT_NO_ACTIVE;
            return None;
        };
        if header.class_index as usize != class_index {
            cursor.active_segment = SEGMENT_NO_ACTIVE;
            return None;
        }
        if cursor.next_unused_slot >= cursor.bump_end || cursor.bump_end > header.slot_count {
            cursor.active_segment = SEGMENT_NO_ACTIVE;
            return None;
        }
        let slot_index = cursor.next_unused_slot;
        cursor.next_unused_slot += 1;
        let Some(view) = segment_slot_view_at(segment_index, slot_index) else {
            continue;
        };
        if let Some(ptr) = activate_segment_slot(view, requested, zeroed, SegmentSlotOrigin::Fresh)
        {
            return Some(ptr);
        }
    }
}

/// Snapshot actual segment-class feedback without allocating by default.
///
/// Setting `initialize_kernel` explicitly opts into the diagnostic slow path:
/// initialize the runtime kernel and drain observations retained by strict
/// allocation. Allocation hooks never request this initialization.
#[must_use]
pub fn malloc_size_class_telemetry_snapshot(
    initialize_kernel: bool,
) -> frankenlibc_membrane::runtime_math::allocator_telemetry::SegmentSizeClassTelemetrySnapshot {
    if initialize_kernel {
        runtime_policy::prewarm_kernel();
    }
    runtime_policy::allocator_size_class_telemetry_snapshot()
}

#[doc(hidden)]
pub fn malloc_runtime_kernel_ready_for_tests() -> bool {
    runtime_policy::runtime_kernel_is_ready()
}

/// Allocate from the segment arena, returning the pointer AND the size class it
/// came from.
///
/// The class is returned rather than recovered later because it is computed here
/// anyway (`small_bin_index` on the next line) and is exactly the stats bin --
/// see [`StatsBin`]. Every path below allocates from `class_index` specifically:
/// `allocate_from_local_class` skips any slot whose `class_index` differs, so the
/// returned pointer is always in the class named here and never promoted to a
/// larger one.
#[inline(always)]
fn segment_allocate(
    slot: &'static AllocatorReentrySlot,
    requested: usize,
    zeroed: bool,
) -> Option<(*mut c_void, usize)> {
    let class = small_bin_index(requested)?;
    let class_index = class.get();
    // SAFETY: all callers hold the successful outer allocator guard associated
    // with this slot; reentrant paths never call `segment_allocate`.
    let local_state = unsafe { &mut *slot.segment_local.get() };

    if let Some(arena_base) = segment_arena_base_if_ready()
        && let Some(entry) = local_state.magazines[class_index].pop()
    {
        let (user_base, meta) = entry.decode(arena_base);
        debug_assert!(requested <= bin_size(class_index));
        if let Some(ptr) = activate_segment_slot_parts(
            user_base,
            meta,
            bin_size(class_index),
            requested,
            zeroed,
            SegmentSlotOrigin::Recycled,
        ) {
            return Some((ptr, class_index));
        }
    }

    segment_allocate_slow(local_state, class_index, requested, zeroed)
}

#[inline(always)]
fn cached_hardened_quarantine(
    slot: &'static AllocatorReentrySlot,
    local_state: &mut SegmentLocalState,
) -> Option<&'static HardenedThreadQuarantine> {
    let ptr = local_state.hardened_quarantine_ptr;
    if ptr != 0 {
        // SAFETY: lazily cached from `hardened_quarantine_for_slot`, cleared on
        // thread retirement and fork re-homing, inside our immortal `DemandSlab`.
        return Some(unsafe { &*(ptr as *const HardenedThreadQuarantine) });
    }
    let holder = hardened_quarantine_for_slot(reentry_slot_index(slot))?;
    local_state.hardened_quarantine_ptr = holder as *const HardenedThreadQuarantine as usize;
    Some(holder)
}

/// Lock-free per-thread hardened slab allocation (`1..=4056` bytes) with
/// out-of-band uncorruptible sidecar metadata, a 32-byte CSPRNG-authenticated
/// leading underflow header (`[user_ptr - 32 .. user_ptr)`), and an 8-byte
/// trailing overflow canary (`[user_ptr + requested .. user_ptr + requested + 8)`).
#[inline]
fn segment_allocate_hardened(
    slot: &'static AllocatorReentrySlot,
    requested: usize,
    zeroed: bool,
) -> Option<(*mut c_void, usize)> {
    if requested == 0 || requested > MAX_HARDENED_SEGMENT_SIZE {
        return None;
    }
    let total_with_guards = requested + HARDENED_SEGMENT_OVERHEAD_BYTES;
    let class = small_bin_index(total_with_guards)?;
    let class_index = class.get();
    if class_index >= HARDENED_QUARANTINE_CLASSES {
        return None;
    }
    // SAFETY: caller holds this thread's outer `AllocatorReentryGuard`.
    let local_state = unsafe { &mut *slot.segment_local.get() };

    if let Some(arena_base) = segment_arena_base_if_ready()
        && let Some(entry) = local_state.magazines[class_index].pop()
    {
        let (slot_base, meta) = entry.decode(arena_base);
        let user_ptr = slot_base + HARDENED_SEGMENT_HEADER_BYTES;
        debug_assert!(total_with_guards <= bin_size(class_index));
        debug_assert_eq!(
            meta.requested_size.load(Ordering::Relaxed),
            SEGMENT_SLOT_FREE
        );
        if zeroed {
            // SAFETY: slot exclusively popped from this thread's magazine.
            unsafe { zero_recycled_segment_slot(user_ptr, requested) };
        }
        // SAFETY: `32 + requested + 8 <= bin_size(class_index)` inside exclusive slot.
        unsafe { write_hardened_segment_guards(user_ptr, requested) };
        meta.requested_size.store(
            SEGMENT_SLOT_HARDENED_BIT + requested as u16,
            Ordering::Release,
        );
        return Some((user_ptr as *mut c_void, class_index));
    }

    let (raw_slot_ptr, resolved_class) =
        segment_allocate_slow(local_state, class_index, total_with_guards, zeroed)?;
    let slot_base = raw_slot_ptr as usize;
    let user_ptr = slot_base + HARDENED_SEGMENT_HEADER_BYTES;
    let view = segment_slot_view(slot_base)?;
    // SAFETY: newly claimed slot has not escaped to any caller yet; stamp both
    // leading header + trailing canary and flip metadata to `LiveHardened(requested)`.
    unsafe { write_hardened_segment_guards(user_ptr, requested) };
    view.meta.requested_size.store(
        SEGMENT_SLOT_HARDENED_BIT + requested as u16,
        Ordering::Release,
    );
    Some((user_ptr as *mut c_void, resolved_class))
}

enum HardenedSegmentFreeOutcome {
    Freed {
        size: usize,
        bin: usize,
        canary_corrupted: bool,
    },
    DoubleFree,
    InvalidPointer,
    Corrupted,
}

#[inline]
fn segment_free_hardened(
    slot: &'static AllocatorReentrySlot,
    ptr: *mut c_void,
    segment_index: usize,
    base: usize,
) -> HardenedSegmentFreeOutcome {
    let addr = ptr as usize;
    let Some(view) = segment_slot_view_in_owned_segment(addr, segment_index, base) else {
        return HardenedSegmentFreeOutcome::InvalidPointer;
    };
    let hardened_user = view.user_base + HARDENED_SEGMENT_HEADER_BYTES;
    if addr == hardened_user {
        let previous = view
            .meta
            .requested_size
            .swap(SEGMENT_SLOT_QUARANTINED, Ordering::AcqRel);
        return match decode_segment_slot_state(previous, view.class_size) {
            SegmentSlotState::LiveHardened(requested) => {
                let canary_corrupted = !verify_hardened_segment_integrity(hardened_user, requested);
                if canary_corrupted {
                    frankenlibc_membrane::metrics::MembraneMetrics::inc(
                        &frankenlibc_membrane::metrics::global_metrics().canary_failures,
                    );
                }
                // Poison prefix of freed block so UAF reads observe deterministic poison.
                // SAFETY: exclusive ownership established by atomic swap to QUARANTINED.
                unsafe {
                    std::ptr::write_bytes(hardened_user as *mut u8, 0xDE, requested.min(16));
                }
                let arena_base = base - (segment_index << SEGMENT_SHIFT);
                let entry = SegmentMagazineEntry::from_view(view, arena_base);
                // SAFETY: caller holds this thread's outer `AllocatorReentryGuard`.
                let local_state = unsafe { &mut *slot.segment_local.get() };
                if view.class_index < HARDENED_QUARANTINE_CLASSES
                    && let Some(holder) = cached_hardened_quarantine(slot, local_state)
                {
                    let watermark = hardened_quarantine_watermark(view.class_index);
                    // SAFETY: exclusive per-thread ownership under `AllocatorReentryGuard`.
                    let ring = unsafe { &mut (*holder.rings.get())[view.class_index] };
                    if let Some(evicted) = ring.push_and_evict(entry, watermark) {
                        let (_, evicted_meta) = evicted.decode(arena_base);
                        evicted_meta
                            .requested_size
                            .store(SEGMENT_SLOT_FREE, Ordering::Release);
                        if let Some(magazine) = local_state.magazines.get_mut(view.class_index) {
                            if !magazine.push(evicted) {
                                flush_half_magazine_and_push(magazine, evicted);
                            }
                        } else {
                            spill_segment_entry(evicted);
                        }
                    }
                } else {
                    // Fallback under extreme RLIMIT_AS exhaustion where quarantine slab cannot map.
                    view.meta
                        .requested_size
                        .store(SEGMENT_SLOT_FREE, Ordering::Release);
                    spill_segment_slot(view);
                }
                HardenedSegmentFreeOutcome::Freed {
                    size: requested,
                    bin: view.class_index,
                    canary_corrupted,
                }
            }
            SegmentSlotState::Quarantined => HardenedSegmentFreeOutcome::DoubleFree,
            SegmentSlotState::Free => {
                let _ = view.meta.requested_size.compare_exchange(
                    SEGMENT_SLOT_QUARANTINED,
                    SEGMENT_SLOT_FREE,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                );
                HardenedSegmentFreeOutcome::DoubleFree
            }
            SegmentSlotState::Unused => {
                let _ = view.meta.requested_size.compare_exchange(
                    SEGMENT_SLOT_QUARANTINED,
                    0,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                );
                HardenedSegmentFreeOutcome::InvalidPointer
            }
            SegmentSlotState::LiveStrict(_) => {
                // Interior `+32` pointer into a live strict-mode allocation: restore and reject.
                let _ = view.meta.requested_size.compare_exchange(
                    SEGMENT_SLOT_QUARANTINED,
                    previous,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                );
                HardenedSegmentFreeOutcome::InvalidPointer
            }
            SegmentSlotState::Corrupted => HardenedSegmentFreeOutcome::Corrupted,
        };
    }

    if addr == view.user_base {
        let peek = view.meta.requested_size.load(Ordering::Acquire);
        return match decode_segment_slot_state(peek, view.class_size) {
            SegmentSlotState::LiveStrict(requested) => {
                if view
                    .meta
                    .requested_size
                    .compare_exchange(peek, SEGMENT_SLOT_FREE, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
                {
                    return HardenedSegmentFreeOutcome::DoubleFree;
                }
                let arena_base = base - (segment_index << SEGMENT_SHIFT);
                let entry = SegmentMagazineEntry::from_view(view, arena_base);
                let local_state = unsafe { &mut *slot.segment_local.get() };
                if let Some(magazine) = local_state.magazines.get_mut(view.class_index) {
                    if !magazine.push(entry) {
                        flush_half_magazine_and_push(magazine, entry);
                    }
                } else {
                    spill_segment_slot(view);
                }
                HardenedSegmentFreeOutcome::Freed {
                    size: requested,
                    bin: view.class_index,
                    canary_corrupted: false,
                }
            }
            SegmentSlotState::Free => HardenedSegmentFreeOutcome::DoubleFree,
            _ => HardenedSegmentFreeOutcome::InvalidPointer,
        };
    }

    HardenedSegmentFreeOutcome::InvalidPointer
}

#[cold]
#[inline(never)]
fn segment_allocate_slow(
    local_state: &mut SegmentLocalState,
    class_index: usize,
    requested: usize,
    zeroed: bool,
) -> Option<(*mut c_void, usize)> {
    let magazine = &mut local_state.magazines[class_index];
    let cursor = &mut local_state.cursors[class_index];
    if let Some(ptr) = allocate_from_local_class(magazine, cursor, class_index, requested, zeroed) {
        return Some((ptr, class_index));
    }

    if claim_existing_class_chunk(cursor, class_index) {
        return allocate_from_local_class(magazine, cursor, class_index, requested, zeroed)
            .map(|ptr| (ptr, class_index));
    }

    if let Some(ptr) = allocate_from_spill(magazine, class_index, requested, zeroed) {
        return Some((ptr, class_index));
    }

    let segment_index = initialize_segment(class_index)?;
    let (start, end) = claim_segment_bump_chunk(segment_index, class_index)?;
    cursor.active_segment = (segment_index as u16) + 1;
    cursor.next_unused_slot = start;
    cursor.bump_end = end;
    allocate_from_local_class(magazine, cursor, class_index, requested, zeroed)
        .map(|ptr| (ptr, class_index))
}

#[inline(always)]
fn segment_free(
    slot: Option<&'static AllocatorReentrySlot>,
    ptr: *mut c_void,
) -> SegmentFreeResult {
    let addr = ptr as usize;
    let Some((segment_index, base)) = segment_owned_location(addr) else {
        return SegmentFreeResult::NotOwned;
    };
    let Some(view) = segment_slot_view_in_owned_segment(addr, segment_index, base) else {
        return SegmentFreeResult::OwnedInvalid(InvalidFree::InvalidPointer);
    };
    if addr != view.user_base {
        return SegmentFreeResult::OwnedInvalid(InvalidFree::InvalidPointer);
    }
    // Retire the slot. The atomic SWAP is what makes concurrent frees of the same
    // pointer safe: exactly one freer observes a live `previous` and every other
    // observes `SEGMENT_SLOT_FREE` and bails out as `OwnedInvalid`.
    //
    // MEASURED AND REJECTED (2026-08-16): eliding this to a load+store while
    // `MULTI_THREADED` is unlatched is semantically exact — no second thread can
    // interleave — but it is SLOWER. Both arms certified in one window, complete
    // separation across 8 paired groups in the WRONG direction: 6.5322-6.5704
    // with the swap against 6.6450-6.6788 without it, i.e. 1.53% worse. The
    // branch on the latch costs more than the `lock xchg` saves on a line already
    // exclusive in L1. Consistent with the guard-CAS refutation already on
    // record: atomics are not this allocator's cost. Do not retry without new
    // evidence; see docs/NEGATIVE_EVIDENCE.md.
    let previous = view
        .meta
        .requested_size
        .swap(SEGMENT_SLOT_FREE, Ordering::AcqRel);
    let requested = match decode_segment_slot_state(previous, view.class_size) {
        SegmentSlotState::LiveStrict(req) | SegmentSlotState::LiveHardened(req) => req,
        SegmentSlotState::Free | SegmentSlotState::Quarantined => {
            return SegmentFreeResult::OwnedInvalid(InvalidFree::DoubleFree {
                class_size: view.class_size as u16,
            });
        }
        SegmentSlotState::Unused => {
            let _ = view.meta.requested_size.compare_exchange(
                SEGMENT_SLOT_FREE,
                0,
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
            return SegmentFreeResult::OwnedInvalid(InvalidFree::InvalidPointer);
        }
        SegmentSlotState::Corrupted => {
            let _ = view.meta.requested_size.compare_exchange(
                SEGMENT_SLOT_FREE,
                previous,
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
            return SegmentFreeResult::OwnedInvalid(InvalidFree::InvalidSize);
        }
    };
    let previous = requested as u16;

    // The stats bin carried out below is `view.class_index` rather than a bin
    // recomputed from `requested` (see [`StatsBin`]).
    //
    // The invariant that licenses that is CONTAINMENT, not equality: the class a
    // block lives in must always be big enough for its current requested size.
    // Equality holds at allocation -- `segment_allocate` picks
    // `small_bin_index(requested)` and `allocate_from_local_class` skips slots of
    // any other class, so there is no promotion -- but it does NOT survive a
    // shrinking `realloc`: `segment_resize_in_place` rewrites the requested-size
    // field while leaving the block in its original, larger class. An earlier
    // version of this assertion demanded equality and fired on exactly that,
    // in `malloc_abi_test::test_realloc_shrink`, which is how the accompanying
    // stats-binning bug was found rather than shipped.
    //
    // Containment is the property that actually matters here, because binning by
    // class is only sound while every site agrees to bin by class; the resize
    // path was corrected to do so. If a future change ever violates containment
    // -- a best-fit search, or a resize that lets a block outgrow its slot -- the
    // alloc would be counted in one histogram bin and the free subtracted from
    // another, `saturating_sub` would floor the wrong bin at zero, and a phantom
    // count would sit in the right one forever. Nothing else would catch it,
    // because every individual number still looks plausible.
    //
    // Debug only: free in the measured release build, and the integration gate
    // `conformance_diff_malloc_stats_binning` drives a full size sweep in debug
    // so this fires if containment ever breaks.
    debug_assert!(
        small_bin_index(requested).is_some_and(|c| c.get() <= view.class_index),
        "segment slot class {} cannot hold its own requested size {}; \
         stats binning by class_index would count the alloc and the free in different bins",
        view.class_index,
        requested,
    );

    if let Some(slot) = slot {
        // SAFETY: the public free path holds this slot's successful outer guard.
        let local_state = unsafe { &mut *slot.segment_local.get() };
        // `segment_owned_location` already returned this segment's base after
        // proving it belongs to the immortal arena. Recover the arena base from
        // that value without another global load or a slot-geometry rebuild.
        let arena_base = base - (segment_index << SEGMENT_SHIFT);
        let entry = SegmentMagazineEntry::from_view(view, arena_base);
        if let Some(magazine) = local_state.magazines.get_mut(view.class_index) {
            if !magazine.push(entry) {
                flush_half_magazine_and_push(magazine, entry);
            }
            return SegmentFreeResult::Freed {
                size: previous,
                bin: view.class_index as u8,
            };
        }
    }

    let bin = view.class_index;
    spill_segment_slot(view);
    SegmentFreeResult::Freed {
        size: previous,
        bin: bin as u8,
    }
}

#[inline]
fn segment_resize_in_place(ptr: *mut c_void, requested: usize) -> Option<usize> {
    let (view, old_requested) = segment_exact_live_view(ptr)?;
    if requested == 0 || requested > view.class_size || requested > u16::MAX as usize {
        return None;
    }
    view.meta
        .requested_size
        .compare_exchange(
            old_requested as u16,
            requested as u16,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .ok()?;
    Some(old_requested)
}

#[doc(hidden)]
pub fn malloc_segment_owned_for_tests(ptr: *const c_void) -> bool {
    segment_owned_index(ptr as usize).is_some()
}

/// Retire one exact segment slot without a thread-local magazine.
///
/// This test-only observation point makes the slot-state linearization
/// directly observable: concurrent callers may collectively retire a live
/// slot exactly once.  The normal `free` entrypoint supplies its reentry slot
/// and therefore retains the allocation in that thread's local magazine.
#[doc(hidden)]
pub fn malloc_segment_retire_for_tests(ptr: *mut c_void) -> bool {
    matches!(segment_free(None, ptr), SegmentFreeResult::Freed { .. })
}

/// Raw allocator for internal ABI use.
///
/// Uses the native host-resolution path with the same bump fallback and
/// reentry protection as the public allocator entrypoints.
pub(crate) unsafe fn raw_alloc(size: usize) -> *mut c_void {
    let ptr = unsafe { native_libc_malloc(size) };
    // SAFETY: this fresh allocation has not escaped to the caller.
    unsafe { register_fallback_allocation(None, ptr, size.max(1)) }
}

/// Raw free for internally-allocated memory.
///
/// Uses the native host-resolution free path so internal allocations stay on
/// the same ownership model as `raw_alloc`.
pub(crate) unsafe fn raw_free(ptr: *mut c_void) {
    let _ = fallback_remove(ptr);
    unsafe { native_libc_free(ptr) }
}

/// Host allocator passthrough for ABI internals that must preserve libc heap ownership.
pub(crate) unsafe fn host_passthrough_malloc(size: usize) -> *mut c_void {
    unsafe { native_libc_malloc(size) }
}

/// Host realloc passthrough for ABI internals that must preserve libc heap ownership.
pub(crate) unsafe fn host_passthrough_realloc(ptr: *mut c_void, size: usize) -> *mut c_void {
    unsafe { native_libc_realloc(ptr, size) }
}

/// Host free passthrough for ABI internals that must preserve libc heap ownership.
pub(crate) unsafe fn host_passthrough_free(ptr: *mut c_void) {
    unsafe { native_libc_free(ptr) }
}

/// Move a caller buffer out of a native heap before handing it to a host
/// libc API that may call the host allocator's `realloc` internally.
///
/// Host pointers keep their address, but any stale fallback-table row
/// is removed because the host may replace that allocation without crossing
/// our exported `realloc`.  The caller must invoke
/// [`finish_host_realloc_buffer`] with the returned pointer/capacity after the
/// host call, including host error returns that leave a buffer allocated.
pub(crate) unsafe fn prepare_host_realloc_buffer(
    ptr: *mut c_void,
    capacity: usize,
) -> Option<*mut c_void> {
    if ptr.is_null() {
        return Some(ptr);
    }
    if let Some((segment_index, base)) = segment_owned_location(ptr as usize) {
        let (view, requested) = segment_exact_live_view(ptr)?;
        // An exact live pointer is either the strict slot base or the user
        // address after a hardened header. Never hand a damaged slot to the
        // host, or retire its header as if it were a strict allocation.
        let guarded = if ptr as usize == view.user_base {
            None
        } else {
            if !verify_hardened_segment_integrity(ptr as usize, requested) {
                record_hardened_segment_corruption(ptr as usize);
                return None;
            }
            Some(enter_allocator_reentry_guard()?)
        };
        // SAFETY: this allocation is intentionally host-owned because the
        // next operation may invoke host realloc directly.
        let host = unsafe { native_libc_malloc(capacity.max(1)) };
        if host.is_null() {
            return None;
        }
        if is_bump_ptr(host) {
            // SAFETY: release a reclaiming overflow mapping if host resolution
            // itself fell back; static bump storage remains process-lifetime.
            unsafe { native_libc_free(host) };
            return None;
        }
        // SAFETY: both buffers are live; a valid getdelim/getline capacity
        // describes the caller-accessible prefix of the source allocation.
        unsafe {
            std::ptr::copy_nonoverlapping(
                ptr.cast::<u8>(),
                host.cast::<u8>(),
                requested.min(capacity),
            );
        }
        let retired = if let Some(guard) = guarded {
            let _signal_guard =
                enter_signal_critical_section(SignalCriticalSectionKind::MallocFastbinMutation);
            // SAFETY: the live guard owns the thread's quarantine. The caller
            // exclusively owns this exact, verified slot until retirement.
            unsafe { free_hardened_segment_and_record(guard, ptr, segment_index, base) }
        } else {
            matches!(segment_free(None, ptr), SegmentFreeResult::Freed { .. })
        };
        if !retired {
            // SAFETY: `host` was allocated immediately above and has not
            // escaped if the segment lifecycle check unexpectedly failed.
            unsafe { native_libc_free(host) };
            return None;
        }
        return Some(host);
    }

    if let Some(requested) = unsafe { bump_allocation_size(ptr) } {
        // A host API may call realloc internally, so an overflow mapping cannot
        // cross this boundary under its mmap ownership. Move the live prefix to
        // a host allocation first, then retire the old mapping.
        // SAFETY: this allocation is intentionally host-owned for the upcoming
        // host realloc operation.
        let host = unsafe { native_libc_malloc(capacity.max(1)) };
        if host.is_null() {
            return None;
        }
        if is_bump_ptr(host) {
            // SAFETY: release a reclaiming overflow mapping if host resolution
            // itself fell back; static bump storage remains process-lifetime.
            unsafe { native_libc_free(host) };
            return None;
        }
        // SAFETY: both allocations are live for the copied prefix.
        unsafe {
            std::ptr::copy_nonoverlapping(
                ptr.cast::<u8>(),
                host.cast::<u8>(),
                requested.min(capacity),
            );
        }
        let _ = fallback_remove_sized(ptr);
        // SAFETY: exact overflow mappings are reclaimed; static bump pointers
        // intentionally remain process-lifetime allocations.
        let _ = unsafe { bump_mmap_release(ptr) };
        return Some(host);
    }

    // The fallback table contains host allocations, never live arena slots.
    // Retire its row before the host can realloc behind our public boundary.
    if fallback_remove_sized(ptr).is_some() {
        return Some(ptr);
    }

    if let Some(pipeline) = crate::membrane_state::ready_pipeline()
        && let Some(slot) = pipeline.arena.lookup(ptr as usize)
    {
        // Arena allocations include a private header and cannot be passed to
        // host realloc. Only a live allocation's exact user pointer may move.
        if slot.user_base != ptr as usize || !slot.state.is_live() {
            return None;
        }
        // Arena retirement may allocate bookkeeping storage. Reuse the public
        // allocator's recursion and signal guards while moving this ownership.
        let _reentry_guard = enter_allocator_reentry_guard()?;
        let _signal_guard =
            enter_signal_critical_section(SignalCriticalSectionKind::MallocFastbinMutation);
        // SAFETY: this buffer must be host-owned for the upcoming host API.
        let host = unsafe { native_libc_malloc(capacity.max(1)) };
        if host.is_null() {
            return None;
        }
        if is_bump_ptr(host) {
            // SAFETY: the failed host resolution's fallback has not escaped.
            unsafe { native_libc_free(host) };
            return None;
        }
        // SAFETY: a valid caller owns the live arena allocation exclusively;
        // both buffers are disjoint and this prefix fits both allocations.
        unsafe {
            std::ptr::copy_nonoverlapping(
                ptr.cast::<u8>(),
                host.cast::<u8>(),
                slot.user_size.min(capacity),
            );
        }
        let free_res = pipeline.free(ptr.cast());
        if !matches!(
            free_res,
            FreeResult::Freed
                | FreeResult::FreedWithCanaryCorruption
                | FreeResult::FreedWithFingerprintCorruption
        ) {
            // SAFETY: only the unexposed replacement allocation is released.
            unsafe { native_libc_free(host) };
            return None;
        }
        if matches!(free_res, FreeResult::FreedWithCanaryCorruption)
            && runtime_policy::mode().heals_enabled()
        {
            let _errno_guard = runtime_policy::ErrnoTransparencyGuard::capture();
            global_healing_policy().record(
                "allocator",
                "realloc",
                &HealingAction::ClampSize {
                    requested: slot.user_size.max(1),
                    clamped: 0,
                },
                RepairLogContext::new(0, Some(ptr as usize)),
            );
        }
        return Some(host);
    }

    Some(ptr)
}

/// Re-establish exact fallback-table bounds after a host API may have
/// reallocated a caller-owned line buffer behind our ABI boundary.
pub(crate) fn finish_host_realloc_buffer(ptr: *mut c_void, capacity: usize) {
    if !ptr.is_null() {
        fallback_insert_sized(ptr, capacity.max(1));
    }
}

#[cold]
unsafe fn bump_alloc(size: usize) -> *mut c_void {
    let request = size.max(1);
    let Some((bin_idx, bin_cap)) = bump_recycle_bin_for_size(request) else {
        // Large bootstrap/reentrant allocations use reclaimable mmap mappings
        // (freed via `bump_mmap_release`) so they never exhaust the static bump slab.
        return unsafe { bump_alloc_overflow(request, BUMP_ALIGN) };
    };
    let recycled = unsafe { bump_recycle_pop(bin_idx, request) };
    if !recycled.is_null() {
        return recycled;
    }
    let total = BUMP_HEADER_SIZE.saturating_add(bin_cap);
    if total <= EARLY_BUMP_SIZE && BUMP_HEAP_SLAB.base_if_ready().is_none() {
        loop {
            let pos = EARLY_BUMP_POS.load(Ordering::Relaxed);
            let aligned_pos = (pos + BUMP_ALIGN - 1) & !(BUMP_ALIGN - 1);
            let new_pos = aligned_pos.saturating_add(total);
            if new_pos > EARLY_BUMP_SIZE {
                break;
            }
            if EARLY_BUMP_POS
                .compare_exchange_weak(pos, new_pos, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                let base = EARLY_BUMP_HEAP.0.get().cast::<u8>();
                // SAFETY: aligned_pos..new_pos is reserved in EARLY_BUMP_HEAP.
                unsafe {
                    let header = base.add(aligned_pos).cast::<usize>();
                    header.write(BUMP_MAGIC);
                    header.add(1).write(request);
                    return header.add(BUMP_HEADER_WORDS).cast();
                }
            }
        }
    }
    loop {
        let pos = BUMP_POS.load(Ordering::Relaxed);
        let aligned_pos = (pos + BUMP_ALIGN - 1) & !(BUMP_ALIGN - 1);
        let new_pos = aligned_pos.saturating_add(total);
        if new_pos > BUMP_SIZE {
            // Demand-paged bump slab exhausted — create a reclaimable overflow mapping.
            return unsafe { bump_alloc_overflow(request, BUMP_ALIGN) };
        }
        let Some(base_addr) = BUMP_HEAP_SLAB.ensure_writable(aligned_pos, new_pos) else {
            return unsafe { bump_alloc_overflow(request, BUMP_ALIGN) };
        };
        if BUMP_POS
            .compare_exchange_weak(pos, new_pos, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            let base = base_addr as *mut u8;
            // SAFETY: aligned_pos..new_pos is promoted RW and uniquely reserved.
            unsafe {
                let header = base.add(aligned_pos).cast::<usize>();
                let magic_slot = &*(header as *const AtomicUsize);
                magic_slot.store(BUMP_RECYCLE_MAGIC_BASE | bin_idx, Ordering::Release);
                header.add(1).write(request);
                return header.add(BUMP_HEADER_WORDS).cast();
            }
        }
    }
}

#[cold]
unsafe fn bump_alloc_aligned(size: usize, alignment: usize) -> *mut c_void {
    let request = size.max(1);
    let Some(alignment) = alignment.max(BUMP_ALIGN).checked_next_power_of_two() else {
        return std::ptr::null_mut();
    };
    let total = request
        .saturating_add(alignment)
        .saturating_add(BUMP_HEADER_SIZE);
    if total <= EARLY_BUMP_SIZE {
        loop {
            let pos = EARLY_BUMP_POS.load(Ordering::Relaxed);
            let aligned_pos = (pos + BUMP_ALIGN - 1) & !(BUMP_ALIGN - 1);
            let new_pos = aligned_pos.saturating_add(total);
            if new_pos > EARLY_BUMP_SIZE {
                break;
            }
            if EARLY_BUMP_POS
                .compare_exchange_weak(pos, new_pos, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                let base = EARLY_BUMP_HEAP.0.get().cast::<u8>();
                // SAFETY: aligned_pos..new_pos is reserved in EARLY_BUMP_HEAP.
                unsafe {
                    let reservation = base.add(aligned_pos) as usize;
                    let user_addr =
                        (reservation + BUMP_HEADER_SIZE + alignment - 1) & !(alignment - 1);
                    let header = (user_addr - BUMP_HEADER_SIZE) as *mut usize;
                    header.write(BUMP_MAGIC);
                    header.add(1).write(request);
                    return user_addr as *mut c_void;
                }
            }
        }
    }
    loop {
        let pos = BUMP_POS.load(Ordering::Relaxed);
        let aligned_pos = (pos + BUMP_ALIGN - 1) & !(BUMP_ALIGN - 1);
        let new_pos = aligned_pos.saturating_add(total);
        if new_pos > BUMP_SIZE {
            // Demand-paged bump slab exhausted — create a reclaimable overflow mapping.
            // (bd-ummyux: this used to return NULL, while the unaligned sibling
            // returned an unmanaged mmap. Both now share one owned lifecycle.)
            return unsafe { bump_alloc_overflow(request, alignment) };
        }
        let Some(base_addr) = BUMP_HEAP_SLAB.ensure_writable(aligned_pos, new_pos) else {
            return unsafe { bump_alloc_overflow(request, alignment) };
        };
        if BUMP_POS
            .compare_exchange_weak(pos, new_pos, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            let base = base_addr as *mut u8;
            // SAFETY: aligned_pos..new_pos is promoted RW and uniquely reserved.
            // The header is written immediately before the aligned user
            // pointer so the existing bump metadata lookup still works.
            unsafe {
                let reservation = base.add(aligned_pos) as usize;
                let user_addr = (reservation + BUMP_HEADER_SIZE + alignment - 1) & !(alignment - 1);
                let header = (user_addr - BUMP_HEADER_SIZE) as *mut usize;
                header.write(BUMP_MAGIC);
                header.add(1).write(request);
                return user_addr as *mut c_void;
            }
        }
    }
}

/// Map one anonymous region.  No symbol resolution or libc calls — pure
/// syscall, so it is usable during early bootstrap and from inside the
/// allocator's own reentrancy guard.
#[inline]
fn mmap_allocation_len(size: usize) -> Option<usize> {
    const MIN_LINUX_PAGE_SIZE: usize = 4096;
    size.max(1)
        .checked_add(MIN_LINUX_PAGE_SIZE - 1)
        .map(|value| value & !(MIN_LINUX_PAGE_SIZE - 1))
}

#[cold]
unsafe fn mmap_alloc(size: usize) -> *mut c_void {
    // Hard-coded 4096: this runs during early bootstrap before sysconf is
    // available.  4096 is the minimum page size on all Linux architectures,
    // so rounding up to it is always safe (just potentially wastes alignment
    // headroom on 16K/64K page systems).
    let Some(alloc_size) = mmap_allocation_len(size) else {
        return std::ptr::null_mut();
    };
    let result = unsafe {
        raw_syscall::sys_mmap(
            std::ptr::null_mut(),
            alloc_size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    match result {
        Ok(ptr) => ptr as *mut c_void,
        Err(_) => std::ptr::null_mut(),
    }
}

// ---------------------------------------------------------------------------
// Reclaiming bump-overflow mappings (bd-ummyux / bd-uj3sg7)
// ---------------------------------------------------------------------------
//
// INVARIANTS RESTORED:
//   1. Every pointer returned after the static bump heap fills has an explicit
//      ownership record, so no free/realloc path can hand it to host glibc.
//   2. Every successful free/realloc retires that record and munmaps exactly the
//      region created for it. Cumulative churn therefore cannot consume the VMA
//      limit or an immortal byte cap; capacity is bounded by the simultaneous
//      live overflow set.
//   3. Record publication is claim -> metadata -> release-published key. Readers
//      that acquire-load a live key always observe a complete record.
//
// The previous exhaustion path broke the invariant: it returned `mmap_alloc(total)`,
// i.e. the RAW mmap base as the user pointer, with no `BUMP_MAGIC` header and an
// address outside the static heap. `is_bump_ptr` therefore rejected it, and the
// pointer flowed onward to host glibc `free()` — freeing an `mmap(MAP_ANONYMOUS)`
// block glibc never allocated. Worse, nothing ever unmapped those regions, so the
// process leaked one VMA per allocation until `vm.max_map_count` was reached, at
// which point both `mmap` and glibc's own heap extension start failing and a
// 2048-byte Rust allocation aborts with `handle_alloc_error`.
//
// A first revision fixed the invalid host-free by allocating from 32 immortal
// 64-MiB chunks. Review caught that it only moved the monotone NULL point from
// 256 MiB to 2.25 GiB. These records implement the stronger lifecycle prescribed
// by bd-uj3sg7: one mapping per live overflow allocation, reclaimed on free.

const BUMP_MMAP_HEADER_WORDS: usize = 4;
const BUMP_MMAP_HEADER_SIZE: usize = std::mem::size_of::<usize>() * BUMP_MMAP_HEADER_WORDS;
const BUMP_MMAP_MAGIC: usize = 0x4652_414E_4B4D_4D50;

// Demand-paged fixed table bounding the overflow/native-fallback path at
// 131,072 simultaneously live mappings (4 MiB virtual, 0 bytes RSS until
// granules are promoted; fits inside `DemandSlab<1>` just like
// `FALLBACK_TABLE_SLAB`). Because native clone workers (`ce6e0cd3d`) route
// fresh membrane/arena allocations through `bump_alloc_overflow`, this capacity
// must comfortably exceed hardened mode's multi-thousand-entry quarantine
// window (previously 4,096 slots overflowed in `probe_mt_calloc` hardened
// native=1 with `ENOMEM` / `handle_alloc_error`). Historical churn cannot
// consume capacity after mappings are freed and tombstoned.
const BUMP_MMAP_RECORD_SLOTS: usize = 131_072;
const BUMP_MMAP_RECORD_MASK: usize = BUMP_MMAP_RECORD_SLOTS - 1;
const BUMP_MMAP_RECORD_EMPTY: usize = 0;
const BUMP_MMAP_RECORD_BUSY: usize = 1;
const BUMP_MMAP_RECORD_TOMBSTONE: usize = 2;

struct BumpMmapRecordSlot {
    // EMPTY | BUSY | TOMBSTONE | exact user pointer.
    key: AtomicUsize,
    mapping_base: AtomicUsize,
    mapping_len: AtomicUsize,
    requested: AtomicUsize,
}

const BUMP_MMAP_RECORDS_BYTES: usize =
    BUMP_MMAP_RECORD_SLOTS * std::mem::size_of::<BumpMmapRecordSlot>();
static BUMP_MMAP_RECORDS_SLAB: DemandSlab<1> = DemandSlab::new(BUMP_MMAP_RECORDS_BYTES);

#[inline]
fn bump_mmap_slot_if_ready(index: usize) -> Option<&'static BumpMmapRecordSlot> {
    if index >= BUMP_MMAP_RECORD_SLOTS {
        return None;
    }
    let start = index * std::mem::size_of::<BumpMmapRecordSlot>();
    let end = start + std::mem::size_of::<BumpMmapRecordSlot>();
    let base = BUMP_MMAP_RECORDS_SLAB.writable_base_if_ready(start, end)?;
    // SAFETY: `start..end` is verified writable and demand-zeroed (`BumpMmapRecordSlot::new()`).
    Some(unsafe { &*((base + start) as *const BumpMmapRecordSlot) })
}

#[cold]
fn ensure_bump_mmap_slot(index: usize) -> Option<&'static BumpMmapRecordSlot> {
    if index >= BUMP_MMAP_RECORD_SLOTS {
        return None;
    }
    let start = index * std::mem::size_of::<BumpMmapRecordSlot>();
    let end = start + std::mem::size_of::<BumpMmapRecordSlot>();
    let base = BUMP_MMAP_RECORDS_SLAB.ensure_writable(start, end)?;
    // SAFETY: `start..end` is promoted RW in our immortal demand-zero slab.
    Some(unsafe { &*((base + start) as *const BumpMmapRecordSlot) })
}
/// One-way publication gate. It is a correctness gate, so readers use Acquire.
static BUMP_OVERFLOW_ACTIVE: AtomicBool = AtomicBool::new(false);
static BUMP_MMAP_MAPPINGS_CREATED: AtomicUsize = AtomicUsize::new(0);
static BUMP_MMAP_MAPPINGS_RELEASED: AtomicUsize = AtomicUsize::new(0);
static BUMP_MMAP_LIVE: AtomicUsize = AtomicUsize::new(0);
static BUMP_OVERFLOW_FAILURES: AtomicUsize = AtomicUsize::new(0);
static BUMP_MMAP_MIN_ADDR: AtomicUsize = AtomicUsize::new(usize::MAX);
static BUMP_MMAP_MAX_ADDR: AtomicUsize = AtomicUsize::new(0);
const BUMP_MMAP_CHUNK_SHIFT: usize = 16;
const BUMP_MMAP_CHUNK_FILTER_WORDS: usize = 64;
static BUMP_MMAP_CHUNK_FILTER: [AtomicU64; BUMP_MMAP_CHUNK_FILTER_WORDS] =
    [const { AtomicU64::new(0) }; BUMP_MMAP_CHUNK_FILTER_WORDS];

#[inline(always)]
fn bump_mmap_chunk_bit(chunk: usize) -> (usize, u64) {
    let h = chunk.wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_right(26);
    let word = (h >> 6) & (BUMP_MMAP_CHUNK_FILTER_WORDS - 1);
    let bit = 1u64 << (h & 63);
    (word, bit)
}

#[inline(always)]
fn bump_mmap_chunk_may_contain(addr: usize) -> bool {
    let (word, bit) = bump_mmap_chunk_bit(addr >> BUMP_MMAP_CHUNK_SHIFT);
    BUMP_MMAP_CHUNK_FILTER[word].load(Ordering::Acquire) & bit != 0
}

#[inline]
fn publish_bump_mmap_range(key: usize, size: usize) {
    let end = key.saturating_add(size.max(1));
    if key < BUMP_MMAP_MIN_ADDR.load(Ordering::Acquire) {
        BUMP_MMAP_MIN_ADDR.fetch_min(key, Ordering::AcqRel);
    }
    if end > BUMP_MMAP_MAX_ADDR.load(Ordering::Acquire) {
        BUMP_MMAP_MAX_ADDR.fetch_max(end, Ordering::AcqRel);
    }
    let first_chunk = key >> BUMP_MMAP_CHUNK_SHIFT;
    let last_chunk = end.saturating_sub(1) >> BUMP_MMAP_CHUNK_SHIFT;
    if last_chunk.saturating_sub(first_chunk) >= BUMP_MMAP_CHUNK_FILTER_WORDS * 64 {
        for word in &BUMP_MMAP_CHUNK_FILTER {
            word.store(u64::MAX, Ordering::Release);
        }
        return;
    }
    for chunk in first_chunk..=last_chunk {
        let (word, bit) = bump_mmap_chunk_bit(chunk);
        if BUMP_MMAP_CHUNK_FILTER[word].load(Ordering::Relaxed) & bit == 0 {
            BUMP_MMAP_CHUNK_FILTER[word].fetch_or(bit, Ordering::Release);
        }
    }
}

// Lock-free, tombstone-free O(1) interior-pointer index for `bump_mmap_remaining`.
//
// Each 64 KiB chunk (`addr >> 16`) hashes to one fixed 16-entry bucket in a
// demand-paged slab (0 bytes `.bss`, 0 bytes RSS until overflow mappings exist).
// Deletion CASes directly back to `EMPTY` (0) so unlimited churn never degrades
// probe length. Mappings spanning > 32 chunks (> 2 MiB) or overflowing a bucket
// register in `BUMP_MMAP_HUGE_SLOTS`; if even that overflows, `BUMP_MMAP_INDEX_OVERFLOW`
// falls back to the full record-slab scan so correctness is unconditionally fail-safe.
const BUMP_MMAP_CHUNK_BUCKETS: usize = 16_384;
const BUMP_MMAP_CHUNK_BUCKET_MASK: usize = BUMP_MMAP_CHUNK_BUCKETS - 1;
const BUMP_MMAP_CHUNK_BUCKET_WAY: usize = 16;
const BUMP_MMAP_CHUNK_ENTRY_EMPTY: usize = 0;
const BUMP_MMAP_CHUNK_ENTRY_BUSY: usize = 1;
const BUMP_MMAP_CHUNK_MAX_DIRECT_CHUNKS: usize = 32;
const BUMP_MMAP_HUGE_SLOTS_LEN: usize = 512;

#[repr(C)]
struct BumpMmapChunkEntry {
    // 0 = EMPTY, 1 = BUSY, >= 2 = chunk.wrapping_add(2).
    chunk_tag: AtomicUsize,
    slot_idx: AtomicU32,
    _pad: u32,
}

const BUMP_MMAP_CHUNK_BUCKET_BYTES: usize =
    BUMP_MMAP_CHUNK_BUCKET_WAY * std::mem::size_of::<BumpMmapChunkEntry>();
const BUMP_MMAP_CHUNK_BUCKETS_BYTES: usize = BUMP_MMAP_CHUNK_BUCKETS * BUMP_MMAP_CHUNK_BUCKET_BYTES;
static BUMP_MMAP_CHUNK_BUCKETS_SLAB: DemandSlab<1> = DemandSlab::new(BUMP_MMAP_CHUNK_BUCKETS_BYTES);
// Stores `slot_idx + 1` (0 = empty) for mappings > 2 MiB or 16-way bucket spills.
static BUMP_MMAP_HUGE_SLOTS: [AtomicU32; BUMP_MMAP_HUGE_SLOTS_LEN] =
    [const { AtomicU32::new(0) }; BUMP_MMAP_HUGE_SLOTS_LEN];
static BUMP_MMAP_HUGE_LIVE: AtomicUsize = AtomicUsize::new(0);
static BUMP_MMAP_HUGE_HIGH_WATER: AtomicUsize = AtomicUsize::new(0);
static BUMP_MMAP_INDEX_OVERFLOW: AtomicBool = AtomicBool::new(false);

#[inline(always)]
fn bump_mmap_chunk_bucket_index(chunk: usize) -> usize {
    let shift = usize::BITS - BUMP_MMAP_CHUNK_BUCKETS.trailing_zeros();
    (chunk.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> shift) & BUMP_MMAP_CHUNK_BUCKET_MASK
}

#[inline]
fn bump_mmap_chunk_bucket_if_ready(
    bucket: usize,
) -> Option<&'static [BumpMmapChunkEntry; BUMP_MMAP_CHUNK_BUCKET_WAY]> {
    let start = bucket * BUMP_MMAP_CHUNK_BUCKET_BYTES;
    let end = start + BUMP_MMAP_CHUNK_BUCKET_BYTES;
    let base = BUMP_MMAP_CHUNK_BUCKETS_SLAB.writable_base_if_ready(start, end)?;
    // SAFETY: `start..end` is verified writable and demand-zeroed in our immortal slab.
    Some(unsafe { &*((base + start) as *const [BumpMmapChunkEntry; BUMP_MMAP_CHUNK_BUCKET_WAY]) })
}

#[cold]
fn ensure_bump_mmap_chunk_bucket(
    bucket: usize,
) -> Option<&'static [BumpMmapChunkEntry; BUMP_MMAP_CHUNK_BUCKET_WAY]> {
    let start = bucket * BUMP_MMAP_CHUNK_BUCKET_BYTES;
    let end = start + BUMP_MMAP_CHUNK_BUCKET_BYTES;
    let base = BUMP_MMAP_CHUNK_BUCKETS_SLAB.ensure_writable(start, end)?;
    // SAFETY: `start..end` is promoted RW in our immortal demand-zero slab.
    Some(unsafe { &*((base + start) as *const [BumpMmapChunkEntry; BUMP_MMAP_CHUNK_BUCKET_WAY]) })
}

#[cold]
fn bump_mmap_huge_insert(slot_idx: usize) {
    let encoded = (slot_idx as u32).saturating_add(1);
    for (i, cell) in BUMP_MMAP_HUGE_SLOTS.iter().enumerate() {
        if cell
            .compare_exchange(0, encoded, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            let next_hw = i + 1;
            if next_hw > BUMP_MMAP_HUGE_HIGH_WATER.load(Ordering::Acquire) {
                BUMP_MMAP_HUGE_HIGH_WATER.fetch_max(next_hw, Ordering::AcqRel);
            }
            BUMP_MMAP_HUGE_LIVE.fetch_add(1, Ordering::AcqRel);
            return;
        }
    }
    BUMP_MMAP_INDEX_OVERFLOW.store(true, Ordering::Release);
}

#[cold]
fn bump_mmap_huge_remove(slot_idx: usize) -> bool {
    let encoded = (slot_idx as u32).saturating_add(1);
    let hw = BUMP_MMAP_HUGE_HIGH_WATER
        .load(Ordering::Acquire)
        .min(BUMP_MMAP_HUGE_SLOTS_LEN);
    for cell in &BUMP_MMAP_HUGE_SLOTS[..hw] {
        if cell.load(Ordering::Acquire) == encoded
            && cell
                .compare_exchange(encoded, 0, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            BUMP_MMAP_HUGE_LIVE.fetch_sub(1, Ordering::Release);
            return true;
        }
    }
    false
}

#[cold]
fn bump_mmap_index_insert(slot_idx: usize, key: usize, requested: usize) {
    let end = key.saturating_add(requested.max(1));
    let first_chunk = key >> BUMP_MMAP_CHUNK_SHIFT;
    let last_chunk = end.saturating_sub(1) >> BUMP_MMAP_CHUNK_SHIFT;
    if last_chunk.saturating_sub(first_chunk) >= BUMP_MMAP_CHUNK_MAX_DIRECT_CHUNKS {
        bump_mmap_huge_insert(slot_idx);
        return;
    }
    let mut spilled_to_huge = false;
    for chunk in first_chunk..=last_chunk {
        let Some(tag) = chunk.checked_add(2) else {
            spilled_to_huge = true;
            break;
        };
        let bucket_idx = bump_mmap_chunk_bucket_index(chunk);
        let Some(bucket) = ensure_bump_mmap_chunk_bucket(bucket_idx) else {
            spilled_to_huge = true;
            break;
        };
        let mut inserted = false;
        for entry in bucket.iter() {
            if entry
                .chunk_tag
                .compare_exchange(
                    BUMP_MMAP_CHUNK_ENTRY_EMPTY,
                    BUMP_MMAP_CHUNK_ENTRY_BUSY,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                )
                .is_ok()
            {
                entry.slot_idx.store(slot_idx as u32, Ordering::Relaxed);
                entry.chunk_tag.store(tag, Ordering::Release);
                inserted = true;
                break;
            }
        }
        if !inserted {
            spilled_to_huge = true;
        }
    }
    if spilled_to_huge {
        bump_mmap_huge_insert(slot_idx);
    }
}

#[cold]
fn bump_mmap_index_remove(slot_idx: usize, key: usize, requested: usize) {
    let end = key.saturating_add(requested.max(1));
    let first_chunk = key >> BUMP_MMAP_CHUNK_SHIFT;
    let last_chunk = end.saturating_sub(1) >> BUMP_MMAP_CHUNK_SHIFT;
    if last_chunk.saturating_sub(first_chunk) >= BUMP_MMAP_CHUNK_MAX_DIRECT_CHUNKS {
        let _ = bump_mmap_huge_remove(slot_idx);
        return;
    }
    let mut missed = false;
    for chunk in first_chunk..=last_chunk {
        let Some(tag) = chunk.checked_add(2) else {
            missed = true;
            continue;
        };
        let bucket_idx = bump_mmap_chunk_bucket_index(chunk);
        let Some(bucket) = bump_mmap_chunk_bucket_if_ready(bucket_idx) else {
            missed = true;
            continue;
        };
        let mut removed = false;
        for entry in bucket.iter() {
            if entry.chunk_tag.load(Ordering::Acquire) == tag
                && entry.slot_idx.load(Ordering::Relaxed) == slot_idx as u32
                && entry
                    .chunk_tag
                    .compare_exchange(
                        tag,
                        BUMP_MMAP_CHUNK_ENTRY_EMPTY,
                        Ordering::AcqRel,
                        Ordering::Relaxed,
                    )
                    .is_ok()
            {
                removed = true;
                break;
            }
        }
        if !removed {
            missed = true;
        }
    }
    if missed && BUMP_MMAP_HUGE_LIVE.load(Ordering::Acquire) > 0 {
        let _ = bump_mmap_huge_remove(slot_idx);
    }
}

#[inline(always)]
fn bump_mmap_slot_remaining(slot_idx: usize, addr: usize) -> Option<usize> {
    let slot = bump_mmap_slot_if_ready(slot_idx)?;
    let base = slot.key.load(Ordering::Acquire);
    if base <= BUMP_MMAP_RECORD_TOMBSTONE {
        return None;
    }
    let requested = slot.requested.load(Ordering::Relaxed);
    core::sync::atomic::fence(Ordering::Acquire);
    if slot.key.load(Ordering::Acquire) != base {
        return None;
    }
    let end = base.checked_add(requested)?;
    if base <= addr && addr < end {
        Some(end - addr)
    } else {
        None
    }
}

#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BumpOverflowStats {
    pub mappings_created: usize,
    pub mappings_released: usize,
    pub live_mappings: usize,
    pub failures: usize,
    pub static_bytes_used: usize,
}

#[derive(Clone, Copy)]
struct BumpMmapRecord {
    index: usize,
    mapping_base: usize,
    mapping_len: usize,
    requested: usize,
}

/// Create one reclaimable overflow mapping with a distinct header and publish
/// its ownership record before returning the user pointer.
#[cold]
unsafe fn bump_alloc_overflow(request: usize, alignment: usize) -> *mut c_void {
    let Some(alignment) = alignment.max(BUMP_ALIGN).checked_next_power_of_two() else {
        BUMP_OVERFLOW_FAILURES.fetch_add(1, Ordering::Relaxed);
        return std::ptr::null_mut();
    };
    let Some(span) = BUMP_MMAP_HEADER_SIZE
        .checked_add(alignment - 1)
        .and_then(|v| v.checked_add(request))
    else {
        BUMP_OVERFLOW_FAILURES.fetch_add(1, Ordering::Relaxed);
        return std::ptr::null_mut();
    };
    let Some(mapping_len) = mmap_allocation_len(span) else {
        BUMP_OVERFLOW_FAILURES.fetch_add(1, Ordering::Relaxed);
        return std::ptr::null_mut();
    };
    // SAFETY: anonymous private mapping, with no fd or allocator dependency.
    let mapping = unsafe { mmap_alloc(span) };
    if mapping.is_null() {
        BUMP_OVERFLOW_FAILURES.fetch_add(1, Ordering::Relaxed);
        return mapping;
    }
    let mapping_base = mapping as usize;
    let Some(user_addr) = mapping_base
        .checked_add(BUMP_MMAP_HEADER_SIZE)
        .and_then(|value| value.checked_add(alignment - 1))
        .map(|value| value & !(alignment - 1))
    else {
        // SAFETY: this mapping has not been published or returned.
        let _ = unsafe { raw_syscall::sys_munmap(mapping.cast::<u8>(), mapping_len) };
        BUMP_OVERFLOW_FAILURES.fetch_add(1, Ordering::Relaxed);
        return std::ptr::null_mut();
    };

    // The header is diagnostic integrity evidence; registry membership remains
    // authoritative so caller underruns cannot make an owned pointer reach glibc.
    // SAFETY: `span` reserved header + alignment slack + request bytes.
    unsafe {
        let header = (user_addr - BUMP_MMAP_HEADER_SIZE) as *mut usize;
        header.write(BUMP_MMAP_MAGIC);
        header.add(1).write(request);
        header.add(2).write(mapping_base);
        header.add(3).write(mapping_len);
    }

    if !bump_mmap_register(user_addr, mapping_base, mapping_len, request) {
        // SAFETY: registration failed, so no reader can own this mapping.
        let _ = unsafe { raw_syscall::sys_munmap(mapping.cast::<u8>(), mapping_len) };
        BUMP_OVERFLOW_FAILURES.fetch_add(1, Ordering::Relaxed);
        return std::ptr::null_mut();
    }
    user_addr as *mut c_void
}

#[inline]
fn bump_mmap_record_start(key: usize) -> usize {
    // Overflow user pointers are `page_base + header_offset` (`mapping_base + 32`
    // for alignment <= 32), so bits below bit 12 are constant across 4 KiB-aligned
    // mappings. Hash the page number with a Fibonacci multiplier and select the
    // upper `log2(BUMP_MMAP_RECORD_SLOTS)` bits so distinct mappings distribute
    // across all 131,072 slots instead of clustering into 512 buckets.
    let shift = usize::BITS - BUMP_MMAP_RECORD_SLOTS.trailing_zeros();
    ((key >> 12).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> shift) & BUMP_MMAP_RECORD_MASK
}

/// Test hook exposing the overflow hash bucket for dispersion checks.
#[doc(hidden)]
#[must_use]
pub fn malloc_bump_mmap_bucket_for_tests(ptr: *const c_void) -> usize {
    bump_mmap_record_start(ptr as usize)
}

/// Publish a complete record under the exact user pointer.
///
/// The key has three states. A writer first CASes an EMPTY/TOMBSTONE slot to
/// BUSY, writes all metadata, publishes the address range/live count/active
/// gate, then release-stores the user key. This claim-before-metadata order is
/// load-bearing: publishing metadata before claiming lets two writers cross-wire
/// mappings and unmap the region described by the winning slot.
#[cold]
fn bump_mmap_register(
    user_key: usize,
    mapping_base: usize,
    mapping_len: usize,
    requested: usize,
) -> bool {
    if user_key <= BUMP_MMAP_RECORD_TOMBSTONE {
        return false;
    }
    let start = bump_mmap_record_start(user_key);
    for probe in 0..BUMP_MMAP_RECORD_SLOTS {
        let slot_index = (start + probe) & BUMP_MMAP_RECORD_MASK;
        let Some(slot) = ensure_bump_mmap_slot(slot_index) else {
            return false;
        };
        let observed = slot.key.load(Ordering::Acquire);
        if observed == user_key {
            return false;
        }
        if observed != BUMP_MMAP_RECORD_EMPTY && observed != BUMP_MMAP_RECORD_TOMBSTONE {
            continue;
        }
        if slot
            .key
            .compare_exchange(
                observed,
                BUMP_MMAP_RECORD_BUSY,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            continue;
        }
        slot.mapping_base.store(mapping_base, Ordering::Relaxed);
        slot.mapping_len.store(mapping_len, Ordering::Relaxed);
        slot.requested.store(requested, Ordering::Relaxed);
        publish_bump_mmap_range(user_key, requested);
        bump_mmap_index_insert(slot_index, user_key, requested);
        BUMP_MMAP_LIVE.fetch_add(1, Ordering::AcqRel);
        BUMP_OVERFLOW_ACTIVE.store(true, Ordering::Release);
        slot.key.store(user_key, Ordering::Release);
        frankenlibc_membrane::page_oracle::bump_arena_mapping_epoch();
        BUMP_MMAP_MAPPINGS_CREATED.fetch_add(1, Ordering::Relaxed);
        return true;
    }
    false
}

#[inline]
fn bump_mmap_record(ptr: *mut c_void) -> Option<BumpMmapRecord> {
    if !BUMP_OVERFLOW_ACTIVE.load(Ordering::Acquire) || BUMP_MMAP_LIVE.load(Ordering::Acquire) == 0
    {
        return None;
    }
    let key = ptr as usize;
    if key <= BUMP_MMAP_RECORD_TOMBSTONE {
        return None;
    }
    if key < BUMP_MMAP_MIN_ADDR.load(Ordering::Acquire)
        || key >= BUMP_MMAP_MAX_ADDR.load(Ordering::Acquire)
        || !bump_mmap_chunk_may_contain(key)
    {
        return None;
    }
    let start = bump_mmap_record_start(key);
    for probe in 0..BUMP_MMAP_RECORD_SLOTS {
        let index = (start + probe) & BUMP_MMAP_RECORD_MASK;
        let slot = bump_mmap_slot_if_ready(index)?;
        let observed = slot.key.load(Ordering::Acquire);
        if observed == key {
            let mapping_base = slot.mapping_base.load(Ordering::Relaxed);
            let mapping_len = slot.mapping_len.load(Ordering::Relaxed);
            let requested = slot.requested.load(Ordering::Relaxed);
            core::sync::atomic::fence(Ordering::Acquire);
            if slot.key.load(Ordering::Acquire) != key {
                continue;
            }
            return Some(BumpMmapRecord {
                index,
                mapping_base,
                mapping_len,
                requested,
            });
        }
        if observed == BUMP_MMAP_RECORD_EMPTY {
            return None;
        }
        if observed == BUMP_MMAP_RECORD_BUSY || observed == BUMP_MMAP_RECORD_TOMBSTONE {
            continue;
        }
    }
    None
}

/// Return remaining bytes for an exact or interior overflow address in O(1).
#[inline]
fn bump_mmap_remaining(addr: usize) -> Option<usize> {
    if !BUMP_OVERFLOW_ACTIVE.load(Ordering::Acquire) || BUMP_MMAP_LIVE.load(Ordering::Acquire) == 0
    {
        return None;
    }
    if addr < BUMP_MMAP_MIN_ADDR.load(Ordering::Acquire)
        || addr >= BUMP_MMAP_MAX_ADDR.load(Ordering::Acquire)
        || !bump_mmap_chunk_may_contain(addr)
    {
        return None;
    }
    let chunk = addr >> BUMP_MMAP_CHUNK_SHIFT;
    if let Some(tag) = chunk.checked_add(2)
        && let Some(bucket) = bump_mmap_chunk_bucket_if_ready(bump_mmap_chunk_bucket_index(chunk))
    {
        for entry in bucket.iter() {
            if entry.chunk_tag.load(Ordering::Acquire) == tag {
                let slot_idx = entry.slot_idx.load(Ordering::Relaxed) as usize;
                if let Some(rem) = bump_mmap_slot_remaining(slot_idx, addr) {
                    return Some(rem);
                }
            }
        }
    }
    if BUMP_MMAP_HUGE_LIVE.load(Ordering::Acquire) > 0 {
        let hw = BUMP_MMAP_HUGE_HIGH_WATER
            .load(Ordering::Acquire)
            .min(BUMP_MMAP_HUGE_SLOTS_LEN);
        for cell in &BUMP_MMAP_HUGE_SLOTS[..hw] {
            let encoded = cell.load(Ordering::Acquire);
            if encoded != 0
                && let Some(rem) = bump_mmap_slot_remaining((encoded - 1) as usize, addr)
            {
                return Some(rem);
            }
        }
    }
    if !BUMP_MMAP_INDEX_OVERFLOW.load(Ordering::Acquire) {
        return None;
    }
    // Fail-safe fallback scan only if >512 huge mappings/bucket overflows occurred.
    let slot_size = std::mem::size_of::<BumpMmapRecordSlot>();
    let slots_per_granule = segment_mapping::GRANULE / slot_size;
    for chunk_base in (0..BUMP_MMAP_RECORD_SLOTS).step_by(slots_per_granule) {
        let chunk_end = (chunk_base + slots_per_granule).min(BUMP_MMAP_RECORD_SLOTS);
        let byte_start = chunk_base * slot_size;
        let byte_end = chunk_end * slot_size;
        let Some(slab_base) = BUMP_MMAP_RECORDS_SLAB.writable_base_if_ready(byte_start, byte_end)
        else {
            continue;
        };
        let chunk_ptr = (slab_base + byte_start) as *const BumpMmapRecordSlot;
        for offset in 0..(chunk_end - chunk_base) {
            // SAFETY: `byte_start..byte_end` is verified writable in our immortal slab.
            let slot = unsafe { &*chunk_ptr.add(offset) };
            let base = slot.key.load(Ordering::Acquire);
            if base <= BUMP_MMAP_RECORD_TOMBSTONE {
                continue;
            }
            let requested = slot.requested.load(Ordering::Relaxed);
            core::sync::atomic::fence(Ordering::Acquire);
            if slot.key.load(Ordering::Acquire) != base {
                continue;
            }
            let Some(end) = base.checked_add(requested) else {
                continue;
            };
            if base <= addr && addr < end {
                return Some(end - addr);
            }
        }
    }
    None
}

/// Claim and retire an exact live overflow record.
///
/// Returning `Some` means the pointer is allocator-owned even if `munmap`
/// unexpectedly failed; in that case the record is restored and the caller must
/// still never hand the pointer to host glibc.
#[cold]
unsafe fn bump_mmap_release(ptr: *mut c_void) -> Option<usize> {
    let key = ptr as usize;
    let record = bump_mmap_record(ptr)?;
    let slot = bump_mmap_slot_if_ready(record.index)?;
    slot.key
        .compare_exchange(
            key,
            BUMP_MMAP_RECORD_BUSY,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .ok()?;
    Some(unsafe { bump_mmap_release_claimed(key, slot, record) })
}

#[cold]
unsafe fn bump_mmap_release_claimed(
    key: usize,
    slot: &BumpMmapRecordSlot,
    record: BumpMmapRecord,
) -> usize {
    // SAFETY: the BUSY claim makes this thread the sole lifecycle writer.
    if unsafe { raw_syscall::sys_munmap(record.mapping_base as *mut u8, record.mapping_len) }
        .is_err()
    {
        BUMP_OVERFLOW_FAILURES.fetch_add(1, Ordering::Relaxed);
        slot.key.store(key, Ordering::Release);
        return record.requested;
    }

    bump_mmap_index_remove(record.index, key, record.requested);
    slot.mapping_base.store(0, Ordering::Relaxed);
    slot.mapping_len.store(0, Ordering::Relaxed);
    slot.requested.store(0, Ordering::Relaxed);
    slot.key
        .store(BUMP_MMAP_RECORD_TOMBSTONE, Ordering::Release);
    BUMP_MMAP_MAPPINGS_RELEASED.fetch_add(1, Ordering::Relaxed);
    BUMP_MMAP_LIVE.fetch_sub(1, Ordering::Release);
    record.requested
}

/// Diagnostics for falsifying the bd-ummyux root-cause inference without timing.
#[doc(hidden)]
#[must_use]
pub fn malloc_bump_overflow_stats() -> BumpOverflowStats {
    BumpOverflowStats {
        mappings_created: BUMP_MMAP_MAPPINGS_CREATED.load(Ordering::Relaxed),
        mappings_released: BUMP_MMAP_MAPPINGS_RELEASED.load(Ordering::Relaxed),
        live_mappings: BUMP_MMAP_LIVE.load(Ordering::Relaxed),
        failures: BUMP_OVERFLOW_FAILURES.load(Ordering::Relaxed),
        static_bytes_used: EARLY_BUMP_POS
            .load(Ordering::Relaxed)
            .saturating_add(BUMP_POS.load(Ordering::Relaxed)),
    }
}

/// Test hook (bd-ummyux): allocate directly from the overflow-mmap path.
///
/// Exercising the path this way rather than by driving `BUMP_POS` to 256 MiB keeps
/// the regression test deterministic and side-effect-free for other tests sharing
/// the process — the static heap cursor is untouched.
///
/// # Safety
///
/// Returns a live allocator-owned mapping of `request` bytes, or null on mapping
/// or simultaneous-live-record exhaustion. The caller must eventually free it.
#[doc(hidden)]
#[must_use]
pub unsafe fn malloc_bump_overflow_alloc_for_tests(
    request: usize,
    alignment: usize,
) -> *mut c_void {
    // SAFETY: delegating to the allocator's own overflow path.
    unsafe { bump_alloc_overflow(request, alignment) }
}

/// Verify the distinct mmap header against the authoritative live record.
///
/// # Safety
///
/// `ptr` must be a pointer previously returned by the allocator. A retired
/// pointer is accepted and returns false without dereferencing it.
#[doc(hidden)]
#[must_use]
pub unsafe fn malloc_bump_overflow_header_valid_for_tests(ptr: *mut c_void) -> bool {
    let Some(record) = bump_mmap_record(ptr) else {
        return false;
    };
    let user = ptr as usize;
    let Some(header_addr) = user.checked_sub(BUMP_MMAP_HEADER_SIZE) else {
        return false;
    };
    let Some(mapping_end) = record.mapping_base.checked_add(record.mapping_len) else {
        return false;
    };
    let Some(requested_end) = user.checked_add(record.requested) else {
        return false;
    };
    if header_addr < record.mapping_base || requested_end > mapping_end {
        return false;
    }
    // SAFETY: the authoritative live record proves the full header is mapped.
    let header = header_addr as *const usize;
    unsafe {
        header.read() == BUMP_MMAP_MAGIC
            && header.add(1).read() == record.requested
            && header.add(2).read() == record.mapping_base
            && header.add(3).read() == record.mapping_len
    }
}

/// Test hook (bd-ummyux / bd-reality-202609-lx578q.6.8): interior-pointer lookup
/// into the O(1) overflow-mmap chunk bucket index.
#[doc(hidden)]
#[must_use]
pub fn malloc_bump_mmap_remaining_for_tests(addr: usize) -> Option<usize> {
    bump_mmap_remaining(addr)
}

/// Test hook (bd-ummyux): the predicate every free path uses to decide that a
/// pointer is bump-owned and must NEVER be handed to the host allocator.
#[doc(hidden)]
#[must_use]
pub fn malloc_is_bump_ptr_for_tests(ptr: *mut c_void) -> bool {
    is_bump_ptr(ptr)
}

/// Test hook (bd-ummyux): exact requested size recorded in a bump allocation's
/// header, or `None` when the pointer is not bump-owned.
///
/// # Safety
///
/// `ptr` must be a pointer previously returned by the allocator.
#[doc(hidden)]
#[must_use]
pub unsafe fn malloc_bump_allocation_size_for_tests(ptr: *mut c_void) -> Option<usize> {
    // SAFETY: delegating to the allocator's ownership-aware size reader.
    unsafe { bump_allocation_size(ptr) }
}

#[inline]
fn is_live_bump_magic(magic: usize) -> bool {
    magic == BUMP_MAGIC
        || ((magic & BUMP_RECYCLE_MAGIC_MASK) == BUMP_RECYCLE_MAGIC_BASE
            && (magic & 0xFF) < BUMP_RECYCLE_BIN_COUNT)
}

#[inline]
fn is_static_bump_ptr(ptr: *mut c_void) -> bool {
    let addr = ptr as usize;
    if !addr.is_multiple_of(BUMP_ALIGN) {
        return false;
    }
    let early_base = EARLY_BUMP_HEAP.0.get() as usize;
    if addr >= early_base + BUMP_HEADER_SIZE && addr < early_base + EARLY_BUMP_SIZE {
        // SAFETY: range + alignment check proves the header lies inside EARLY_BUMP_HEAP.
        let header = unsafe { (ptr as *mut u8).sub(BUMP_HEADER_SIZE).cast::<usize>() };
        return unsafe { header.read_unaligned() == BUMP_MAGIC };
    }
    if let Some(slab_base) = BUMP_HEAP_SLAB.base_if_ready()
        && addr >= slab_base + BUMP_HEADER_SIZE
        && addr < slab_base + BUMP_SIZE
    {
        let header_off = (addr - BUMP_HEADER_SIZE) - slab_base;
        if BUMP_HEAP_SLAB
            .writable_base_if_ready(header_off, header_off + BUMP_HEADER_SIZE)
            .is_some()
        {
            // SAFETY: `writable_base_if_ready` proves the header granule is promoted RW.
            let header = unsafe { (ptr as *mut u8).sub(BUMP_HEADER_SIZE).cast::<usize>() };
            return is_live_bump_magic(unsafe { header.read_unaligned() });
        }
    }
    false
}

/// Reclaim a static bump allocation if `ptr` belongs to `EARLY_BUMP_HEAP` or
/// `BUMP_HEAP_SLAB`. Recyclable slab blocks are returned to their segregated
/// power-of-two freelist (non-blocking try-lock, async-signal-safe, double-free-safe).
/// Returns `true` if `ptr` belonged to the static bump domain.
#[inline]
fn try_recycle_static_bump_ptr(ptr: *mut c_void) -> bool {
    let addr = ptr as usize;
    if !addr.is_multiple_of(BUMP_ALIGN) {
        return false;
    }
    let early_base = EARLY_BUMP_HEAP.0.get() as usize;
    if addr >= early_base + BUMP_HEADER_SIZE && addr < early_base + EARLY_BUMP_SIZE {
        let header = unsafe { (ptr as *mut u8).sub(BUMP_HEADER_SIZE).cast::<usize>() };
        return unsafe { header.read_unaligned() == BUMP_MAGIC };
    }
    if let Some(slab_base) = BUMP_HEAP_SLAB.base_if_ready()
        && addr >= slab_base + BUMP_HEADER_SIZE
        && addr < slab_base + BUMP_SIZE
    {
        let header_off = (addr - BUMP_HEADER_SIZE) - slab_base;
        if BUMP_HEAP_SLAB
            .writable_base_if_ready(header_off, header_off + BUMP_HEADER_SIZE)
            .is_some()
        {
            // SAFETY: header granule is promoted RW and aligned to `BUMP_ALIGN` (16 >= align_of::<AtomicUsize>()).
            let magic_slot = unsafe { &*((addr - BUMP_HEADER_SIZE) as *const AtomicUsize) };
            let magic = magic_slot.load(Ordering::Acquire);
            if magic == BUMP_MAGIC || magic == BUMP_FREED_MAGIC {
                return true;
            }
            if (magic & BUMP_RECYCLE_MAGIC_MASK) == BUMP_RECYCLE_MAGIC_BASE {
                let bin_idx = magic & 0xFF;
                if bin_idx < BUMP_RECYCLE_BIN_COUNT {
                    // Atomically transition LIVE -> FREED so concurrent or duplicate
                    // frees can never push the same block onto the recycle list twice.
                    if magic_slot
                        .compare_exchange(
                            magic,
                            BUMP_FREED_MAGIC,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok()
                    {
                        let bin = &BUMP_RECYCLE_BINS[bin_idx];
                        if bin
                            .lock
                            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
                            .is_ok()
                        {
                            // SAFETY: exclusive ownership while `bin.lock == 1`, and user block >= 32 B.
                            unsafe {
                                let head_slot = &mut *bin.head.get();
                                *(addr as *mut usize) = *head_slot;
                                *head_slot = addr;
                            }
                            bin.lock.store(0, Ordering::Release);
                        }
                    }
                    return true;
                }
            }
        }
    }
    false
}

#[inline]
fn is_bump_ptr(ptr: *mut c_void) -> bool {
    is_static_bump_ptr(ptr) || bump_mmap_record(ptr).is_some()
}

#[inline]
unsafe fn bump_allocation_size(ptr: *mut c_void) -> Option<usize> {
    if is_static_bump_ptr(ptr) {
        // SAFETY: the static ownership check proved this header is mapped.
        let header = unsafe { (ptr as *mut u8).sub(BUMP_HEADER_SIZE).cast::<usize>() };
        // SAFETY: second header word stores the requested user size.
        return Some(unsafe { header.add(1).read() });
    }
    bump_mmap_record(ptr).map(|record| record.requested)
}

#[cfg(not(feature = "standalone"))]
#[inline]
unsafe fn resolve_host_allocator_symbol(name: &'static [u8]) -> *mut c_void {
    let symbol = name.strip_suffix(b"\0").unwrap_or(name);
    let Ok(symbol) = core::str::from_utf8(symbol) else {
        return std::ptr::null_mut();
    };
    crate::host_resolve::resolve_host_symbol_raw(symbol)
        .map(|addr| addr as *mut c_void)
        .unwrap_or_default()
}

/// Safe accessor: returns cached host fn or None (bump fallback).
/// Does NOT call get_or_init — that deadlocks during _dl_init.
macro_rules! host_fn_accessor {
    ($name:ident, $lock:ident, $ty:ty) => {
        #[allow(dead_code)]
        #[inline]
        unsafe fn $name() -> Option<$ty> {
            if let Some(&ptr) = $lock.get() {
                if ptr != 0 {
                    return Some(unsafe { std::mem::transmute::<usize, $ty>(ptr) });
                }
            }
            None
        }
    };
}

host_fn_accessor!(host_malloc_fn, HOST_MALLOC_FN, HostMallocFn);
host_fn_accessor!(host_calloc_fn, HOST_CALLOC_FN, HostCallocFn);
host_fn_accessor!(host_realloc_fn, HOST_REALLOC_FN, HostReallocFn);
host_fn_accessor!(host_free_fn, HOST_FREE_FN, HostFreeFn);
host_fn_accessor!(host_memalign_fn, HOST_MEMALIGN_FN, HostMemalignFn);
host_fn_accessor!(
    host_malloc_usable_size_fn,
    HOST_MALLOC_USABLE_SIZE_FN,
    HostMallocUsableSizeFn
);

/// Returns `true` when the calling thread is a legacy shared-TLS native clone
/// (`has_owned_tls == false`) whose `%fs` / `tpidr_el0` aliases its creator.
///
/// Threads spawned via `CLONE_SETTLS` (`has_owned_tls == true`) own an
/// independent glibc TCB, `tcache`, and `thread_arena` (with host
/// `__libc_single_threaded == 0`), so they can safely call the host allocator
/// without exhausting `bump_alloc_overflow` / `vm.max_map_count`.
#[cfg(not(feature = "standalone"))]
#[inline]
fn current_thread_shares_host_tls() -> bool {
    frankenlibc_core::pthread::thread::current_thread_handle().is_some_and(|handle| {
        // SAFETY: `current_thread_handle()` returns a live `ThreadHandle` for
        // the calling thread; `has_owned_tls` is immutable after startup.
        !unsafe { (*handle).has_owned_tls }
    })
}

/// Finish the host allocator's cold initialization before hosted workers run.
///
/// Resolving its symbols does not initialize its arena state. Interposing the
/// public allocation entrypoints can leave that state cold until two workers
/// concurrently reach hidden host allocations, including stdio cleanup. The
/// startup prewarm and the first hosted `pthread_create` must perform one real
/// allocation on their creator thread before publishing another thread.
pub(crate) fn ensure_host_allocator_initialized() {
    #[cfg(not(feature = "standalone"))]
    {
        if HOST_ALLOCATOR_INITIALIZED.load(Ordering::Acquire) || current_thread_shares_host_tls() {
            // Shared-TLS native clones still borrow their creator's hardware TLS
            // and must not enter the host allocator through its arena/tcache.
            return;
        }

        // SAFETY: this leaf addresses the caller's canonical errno slot
        // without allocating or resolving a symbol. Initialization is an
        // internal operation and must preserve the caller's error state.
        let errno = unsafe { crate::errno_abi::__errno_location() };
        let saved_errno = unsafe { std::ptr::read_volatile(errno) };
        let mut initialized = false;
        if let Some(_reentry_guard) = enter_native_reentry_guard(NATIVE_REENTRY_MALLOC)
            && let (Some(host_malloc), Some(host_free)) = (
                crate::host_resolve::host_malloc_raw(),
                crate::host_resolve::host_free_raw(),
            )
        {
            // SAFETY: both functions resolve directly from the same host
            // libc. A raw pair avoids the application's interposed allocator
            // and our bootstrap fallback, neither of which warms that heap.
            let ptr = unsafe { host_malloc(1) };
            if !ptr.is_null() {
                unsafe { host_free(ptr) };
                initialized = true;
            }
        }
        // SAFETY: this caller still owns the errno slot obtained above.
        unsafe { std::ptr::write_volatile(errno, saved_errno) };
        if initialized {
            // Record completion only: a fork child or recursive caller must
            // never wait for an inherited in-progress initialization latch.
            // The first hosted create calls here before any worker starts.
            HOST_ALLOCATOR_INITIALIZED.store(true, Ordering::Release);
        }
    }
}

/// Resolve, cache and initialize the host allocator.
/// Called from __libc_start_main AFTER _dl_init, when dlvsym is safe.
pub(crate) fn prewarm_host_allocator_symbols() {
    #[cfg(not(feature = "standalone"))]
    {
        crate::host_resolve::bootstrap_host_symbols();
        // SAFETY: called after dynamic linker init; dlvsym_next is safe.
        unsafe {
            let malloc_ptr = crate::host_resolve::host_malloc_raw()
                .map(|host_fn| host_fn as usize)
                .unwrap_or_else(|| resolve_host_allocator_symbol(b"malloc\0") as usize);
            let calloc_ptr = crate::host_resolve::host_calloc_raw()
                .map(|host_fn| host_fn as usize)
                .unwrap_or_else(|| resolve_host_allocator_symbol(b"calloc\0") as usize);
            let realloc_ptr = crate::host_resolve::host_realloc_raw()
                .map(|host_fn| host_fn as usize)
                .unwrap_or_else(|| resolve_host_allocator_symbol(b"realloc\0") as usize);
            let free_ptr = crate::host_resolve::host_free_raw()
                .map(|host_fn| host_fn as usize)
                .unwrap_or_else(|| resolve_host_allocator_symbol(b"free\0") as usize);
            let memalign_ptr = resolve_host_allocator_symbol(b"memalign\0") as usize;
            let malloc_usable_size_ptr =
                resolve_host_allocator_symbol(b"malloc_usable_size\0") as usize;

            let _ = HOST_MALLOC_FN.get_or_init(|| malloc_ptr);
            let _ = HOST_CALLOC_FN.get_or_init(|| calloc_ptr);
            let _ = HOST_REALLOC_FN.get_or_init(|| realloc_ptr);
            let _ = HOST_FREE_FN.get_or_init(|| free_ptr);
            // An early lookup may precede the host image becoming resolvable.
            // Leave this cache retryable so later arena allocations can resolve it.
            if memalign_ptr != 0 {
                let _ = HOST_MEMALIGN_FN.set(memalign_ptr);
            }
            let _ = HOST_MALLOC_USABLE_SIZE_FN.get_or_init(|| malloc_usable_size_ptr);
        }
    }
    let _ = GLOBAL_ALLOC_STATS.get_or_init(FlatCombiningStats::new);
    refresh_strict_hot_mode();
    ensure_host_allocator_initialized();
}

#[doc(hidden)]
pub fn prewarm_host_allocator_symbols_for_test() {
    prewarm_host_allocator_symbols();
}

#[doc(hidden)]
pub fn host_allocator_symbols_prewarmed_for_test() -> bool {
    let Some(&malloc_ptr) = HOST_MALLOC_FN.get() else {
        return false;
    };
    let Some(&calloc_ptr) = HOST_CALLOC_FN.get() else {
        return false;
    };
    let Some(&realloc_ptr) = HOST_REALLOC_FN.get() else {
        return false;
    };
    let Some(&free_ptr) = HOST_FREE_FN.get() else {
        return false;
    };
    malloc_ptr != 0 && calloc_ptr != 0 && realloc_ptr != 0 && free_ptr != 0
}

#[doc(hidden)]
pub fn reset_host_allocator_resolution_metrics_for_test() {
    HOST_ALLOCATOR_RAW_FALLBACK_HITS.store(0, Ordering::Relaxed);
    HOST_ALLOCATOR_DLVSYM_FALLBACK_HITS.store(0, Ordering::Relaxed);
}

#[doc(hidden)]
pub fn host_allocator_resolution_metrics_for_test() -> HostAllocatorResolutionMetrics {
    HostAllocatorResolutionMetrics {
        raw_host_fallback_hits: HOST_ALLOCATOR_RAW_FALLBACK_HITS.load(Ordering::Relaxed),
        direct_dlvsym_fallback_hits: HOST_ALLOCATOR_DLVSYM_FALLBACK_HITS.load(Ordering::Relaxed),
    }
}

#[doc(hidden)]
pub fn malloc_stats_init_for_tests() {
    let _ = GLOBAL_ALLOC_STATS.get_or_init(FlatCombiningStats::new);
    refresh_strict_hot_mode();
}

#[doc(hidden)]
pub fn malloc_stats_reset_for_harness() {
    let stats = GLOBAL_ALLOC_STATS.get_or_init(FlatCombiningStats::new);
    if let Some(guard) = enter_allocator_reentry_guard() {
        // SAFETY: `guard` holds exclusive ownership of `guard.slot.segment_local`.
        unsafe { flush_slot_stats(guard.slot, stats) };
    }
    merge_all_slot_mt_stats(stats);
    stats.reset();
}

#[doc(hidden)]
pub fn malloc_stats_record_alloc_for_harness(size: usize) {
    let _ = GLOBAL_ALLOC_STATS.get_or_init(FlatCombiningStats::new);
    record_alloc_stats(None, size);
}

#[doc(hidden)]
pub fn malloc_stats_record_free_for_harness(size: usize) {
    let _ = GLOBAL_ALLOC_STATS.get_or_init(FlatCombiningStats::new);
    record_free_stats(None, size);
}

#[doc(hidden)]
pub fn malloc_htm_reset_for_tests() {
    MALLOC_STATS_HTM_SITE.reset_for_tests();
}

#[doc(hidden)]
#[must_use]
pub fn malloc_htm_snapshot_for_tests() -> crate::htm_fast_path::HtmSiteSnapshot {
    MALLOC_STATS_HTM_SITE.snapshot()
}

#[inline]
#[allow(clippy::needless_return)]
unsafe fn native_libc_malloc(size: usize) -> *mut c_void {
    // In standalone mode, use bump allocator directly (no host glibc)
    #[cfg(feature = "standalone")]
    {
        return unsafe { bump_alloc(size) };
    }
    #[cfg(not(feature = "standalone"))]
    {
        // Legacy shared-TLS native clones (`has_owned_tls == false`) still
        // inherit their creator's hardware TLS. Calling the host allocator here
        // would concurrently reuse its arena/tcache. Reuse the owned mapping
        // path and exact provenance registry so either the worker or another
        // thread can later reclaim the allocation.
        if current_thread_shares_host_tls() {
            return host_alloc_result(unsafe { bump_alloc_overflow(size.max(1), BUMP_ALIGN) });
        }
        let Some(_reentry_guard) = enter_native_reentry_guard(NATIVE_REENTRY_MALLOC) else {
            return unsafe { bump_alloc(size) };
        };
        let ptr = if let Some(&ptr) = HOST_MALLOC_FN.get() {
            ptr
        } else if let Some(raw_host_malloc) = crate::host_resolve::host_malloc_raw() {
            HOST_ALLOCATOR_RAW_FALLBACK_HITS.fetch_add(1, Ordering::Relaxed);
            raw_host_malloc as usize
        } else {
            HOST_ALLOCATOR_DLVSYM_FALLBACK_HITS.fetch_add(1, Ordering::Relaxed);
            let resolved = unsafe { resolve_host_allocator_symbol(b"malloc\0") as usize };
            let _ = HOST_MALLOC_FN.set(resolved);
            resolved
        };
        if ptr != 0 {
            let f: HostMallocFn = unsafe { std::mem::transmute(ptr) }; // ubs:ignore - host malloc symbol is resolved as this exact ABI fn pointer.
            host_alloc_result(unsafe { f(size) })
        } else {
            unsafe { bump_alloc(size) }
        }
    }
}

#[inline]
#[allow(clippy::needless_return)]
unsafe fn native_libc_calloc(nmemb: usize, size: usize) -> *mut c_void {
    // In standalone mode, use bump allocator directly (no host glibc)
    #[cfg(feature = "standalone")]
    {
        let Some(total) = nmemb.checked_mul(size) else {
            return std::ptr::null_mut();
        };
        return unsafe { bump_alloc(total) };
    }
    #[cfg(not(feature = "standalone"))]
    {
        let Some(slot) = current_allocator_reentry_slot() else {
            let Some(total) = nmemb.checked_mul(size) else {
                return std::ptr::null_mut();
            };
            // bump_alloc returns zeroed memory (static initializer).
            return unsafe { bump_alloc(total) };
        };
        unsafe { native_libc_calloc_with_slot(slot, nmemb, size) }
    }
}

#[inline]
#[allow(clippy::needless_return)]
#[cfg_attr(feature = "standalone", allow(unused_variables))]
unsafe fn native_libc_calloc_with_slot(
    slot: &'static AllocatorReentrySlot,
    nmemb: usize,
    size: usize,
) -> *mut c_void {
    // In standalone mode, use bump allocator directly (no host glibc)
    #[cfg(feature = "standalone")]
    {
        let Some(total) = nmemb.checked_mul(size) else {
            return std::ptr::null_mut();
        };
        return unsafe { bump_alloc(total) };
    }
    #[cfg(not(feature = "standalone"))]
    {
        if current_thread_shares_host_tls() {
            let Some(total) = nmemb.checked_mul(size) else {
                return host_alloc_result(std::ptr::null_mut());
            };
            // Anonymous mappings are zeroed and do not use a host TLS cache.
            return host_alloc_result(unsafe { bump_alloc_overflow(total.max(1), BUMP_ALIGN) });
        }
        let Some(_reentry_guard) = enter_native_reentry_guard_for_slot(slot, NATIVE_REENTRY_CALLOC)
        else {
            let Some(total) = nmemb.checked_mul(size) else {
                return std::ptr::null_mut();
            };
            // bump_alloc returns zeroed memory (static initializer).
            return unsafe { bump_alloc(total) };
        };
        let ptr = if let Some(&ptr) = HOST_CALLOC_FN.get() {
            ptr
        } else if let Some(raw_host_calloc) = crate::host_resolve::host_calloc_raw() {
            HOST_ALLOCATOR_RAW_FALLBACK_HITS.fetch_add(1, Ordering::Relaxed);
            raw_host_calloc as usize
        } else {
            HOST_ALLOCATOR_DLVSYM_FALLBACK_HITS.fetch_add(1, Ordering::Relaxed);
            let resolved = unsafe { resolve_host_allocator_symbol(b"calloc\0") as usize };
            let _ = HOST_CALLOC_FN.set(resolved);
            resolved
        };
        if ptr != 0 {
            let host_calloc: HostCallocFn = unsafe { std::mem::transmute(ptr) }; // ubs:ignore - host calloc symbol is resolved as this exact ABI fn pointer.
            host_alloc_result(unsafe { host_calloc(nmemb, size) })
        } else {
            let total = nmemb.checked_mul(size).unwrap_or(0);
            if total == 0 && nmemb != 0 && size != 0 {
                // Overflow: return null
                std::ptr::null_mut()
            } else {
                unsafe { bump_alloc(total) }
            }
        }
    }
}

#[inline]
#[allow(clippy::needless_return)]
unsafe fn native_libc_realloc(ptr: *mut c_void, size: usize) -> *mut c_void {
    if ptr.is_null() {
        return unsafe { native_libc_malloc(size) };
    }
    if let Some(old_size) = unsafe { bump_allocation_size(ptr) } {
        let out = unsafe { native_libc_malloc(size) };
        if !out.is_null() {
            let copy_size = old_size.min(size);
            unsafe {
                std::ptr::copy_nonoverlapping(ptr.cast::<u8>(), out.cast::<u8>(), copy_size);
            }
            // SAFETY: successful realloc transfers ownership to `out`; retire an
            // mmap-backed old pointer. Static bump pointers remain no-op frees.
            let _ = unsafe { bump_mmap_release(ptr) };
        }
        return out;
    }
    // In standalone mode, bump blocks are handled above; copy live blocks or fail cleanly.
    #[cfg(feature = "standalone")]
    {
        if size == 0 {
            return std::ptr::null_mut();
        }
        let Some(old_size) = segment_exact_live_view(ptr)
            .map(|(_, sz)| sz)
            .or_else(|| arena_block_size_lockfree(ptr))
            .or_else(|| fallback_size_lockfree(ptr))
        else {
            unsafe { set_abi_errno(ENOMEM as c_int) };
            return std::ptr::null_mut();
        };
        let out = unsafe { bump_alloc(size) };
        if !out.is_null() {
            unsafe {
                std::ptr::copy_nonoverlapping(
                    ptr.cast::<u8>(),
                    out.cast::<u8>(),
                    old_size.min(size),
                );
            }
        }
        return out;
    }
    #[cfg(not(feature = "standalone"))]
    {
        let Some(_reentry_guard) = enter_native_reentry_guard(NATIVE_REENTRY_REALLOC) else {
            if size == 0 {
                return std::ptr::null_mut();
            }
            let Some(old_size) = segment_exact_live_view(ptr)
                .map(|(_, sz)| sz)
                .or_else(|| fallback_size_lockfree(ptr))
                .or_else(|| arena_block_size_lockfree(ptr))
            else {
                unsafe { set_abi_errno(ENOMEM as c_int) };
                return std::ptr::null_mut();
            };
            let out = unsafe { bump_alloc(size) };
            if !out.is_null() {
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        ptr.cast::<u8>(),
                        out.cast::<u8>(),
                        old_size.min(size),
                    );
                }
            }
            return out;
        };
        let host_ptr = if let Some(&host_ptr) = HOST_REALLOC_FN.get() {
            host_ptr
        } else if let Some(raw_host_realloc) = crate::host_resolve::host_realloc_raw() {
            HOST_ALLOCATOR_RAW_FALLBACK_HITS.fetch_add(1, Ordering::Relaxed);
            raw_host_realloc as usize
        } else {
            HOST_ALLOCATOR_DLVSYM_FALLBACK_HITS.fetch_add(1, Ordering::Relaxed);
            let resolved = unsafe { resolve_host_allocator_symbol(b"realloc\0") as usize };
            let _ = HOST_REALLOC_FN.set(resolved);
            resolved
        };
        if host_ptr != 0 {
            let host_realloc: HostReallocFn = unsafe { std::mem::transmute(host_ptr) }; // ubs:ignore - host realloc symbol is resolved as this exact ABI fn pointer.
            let out = unsafe { host_realloc(ptr, size) };
            // realloc(p, 0) legitimately returns NULL after freeing.
            if size == 0 {
                out
            } else {
                host_alloc_result(out)
            }
        } else {
            if size == 0 {
                return std::ptr::null_mut();
            }
            let Some(old_size) = segment_exact_live_view(ptr)
                .map(|(_, sz)| sz)
                .or_else(|| fallback_size_lockfree(ptr))
                .or_else(|| arena_block_size_lockfree(ptr))
            else {
                unsafe { set_abi_errno(ENOMEM as c_int) };
                return std::ptr::null_mut();
            };
            let out = unsafe { bump_alloc(size) };
            if !out.is_null() {
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        ptr.cast::<u8>(),
                        out.cast::<u8>(),
                        old_size.min(size),
                    );
                }
            }
            out
        }
    }
}

/// Returns the host allocator's physical capacity for a fallback-tracked pointer.
///
/// Callers establish host ownership through the fallback table or the valid
/// realloc contract after excluding all of our native ownership classes.
/// Returning `None` leaves the old allocation intact when resolution is
/// unavailable or this call would re-enter the allocator.
#[inline]
unsafe fn native_libc_malloc_usable_size(ptr: *mut c_void) -> Option<usize> {
    #[cfg(feature = "standalone")]
    {
        let _ = ptr;
        None
    }
    #[cfg(not(feature = "standalone"))]
    {
        let _reentry_guard = enter_native_reentry_guard(NATIVE_REENTRY_MALLOC_USABLE_SIZE)?;
        let host_ptr = if let Some(&host_ptr) = HOST_MALLOC_USABLE_SIZE_FN.get() {
            host_ptr
        } else {
            let resolved =
                unsafe { resolve_host_allocator_symbol(b"malloc_usable_size\0") as usize };
            let _ = HOST_MALLOC_USABLE_SIZE_FN.set(resolved);
            resolved
        };
        if host_ptr == 0 {
            return None;
        }
        let host_malloc_usable_size: HostMallocUsableSizeFn =
            unsafe { std::mem::transmute(host_ptr) }; // ubs:ignore - host malloc_usable_size symbol is resolved as this exact ABI fn pointer.
        Some(unsafe { host_malloc_usable_size(ptr) })
    }
}

#[inline]
#[allow(clippy::needless_return)]
unsafe fn native_libc_free(ptr: *mut c_void) {
    // SAFETY: exact registry membership prevents arbitrary pointers from being
    // unmapped or handed to the host allocator.
    if unsafe { bump_mmap_release(ptr) }.is_some() {
        return;
    }
    if try_recycle_static_bump_ptr(ptr) {
        return;
    }
    // In standalone mode, non-bump pointers are owned by the segment/arena allocators.
    #[cfg(feature = "standalone")]
    {
        return;
    }
    #[cfg(not(feature = "standalone"))]
    {
        let Some(slot) = current_allocator_reentry_slot() else {
            return; // Reentrant free of non-bump ptr: no-op to avoid recursion.
        };
        unsafe { native_libc_free_host_only(slot, ptr) };
    }
}

#[inline]
#[allow(clippy::needless_return)]
unsafe fn native_libc_free_with_slot(slot: &'static AllocatorReentrySlot, ptr: *mut c_void) {
    // SAFETY: exact registry membership prevents arbitrary pointers from being
    // unmapped or handed to the host allocator.
    if unsafe { bump_mmap_release(ptr) }.is_some() {
        return;
    }
    if try_recycle_static_bump_ptr(ptr) {
        return;
    }
    // SAFETY: the two ownership probes above have answered, so the pointer is
    // neither an overflow mapping nor a static bump allocation.
    unsafe { native_libc_free_host_only(slot, ptr) }
}

/// [`native_libc_free_with_slot`] for a caller that has ALREADY run the two
/// ownership probes and had both decline.
///
/// Every public `free` path re-ran them. `free` tests `bump_mmap_release` and
/// `is_static_bump_ptr` itself — it has to, because each owns a different
/// retirement action — and then handed the pointer to a helper that opened by
/// testing exactly the same two things, which by construction could only answer
/// the same way. An overflow mapping or a bump pointer never reaches the call;
/// it returned several lines earlier.
///
/// Split rather than deleted because the probes are load-bearing for the OTHER
/// callers: [`native_libc_free_with_slot`] is still reached from paths that have
/// established nothing about the pointer, and those keep the full form.
///
/// # Safety
///
/// `ptr` must be a host-allocator allocation: not an overflow mapping (
/// `bump_mmap_release` must have declined) and not a static bump pointer (
/// `is_static_bump_ptr` must be false). Calling this with either would leak the
/// mapping or hand the host allocator memory it does not own.
#[inline]
#[allow(clippy::needless_return)]
unsafe fn native_libc_free_host_only(slot: &'static AllocatorReentrySlot, ptr: *mut c_void) {
    // In standalone mode, free is a no-op (bump allocator doesn't support freeing)
    #[cfg(feature = "standalone")]
    {
        let _ = (slot, ptr);
        return;
    }
    #[cfg(not(feature = "standalone"))]
    {
        let Some(_reentry_guard) = enter_native_reentry_guard_for_slot(slot, NATIVE_REENTRY_FREE)
        else {
            return; // Reentrant free of non-bump ptr: no-op to avoid recursion.
        };
        let host_ptr = if let Some(&host_ptr) = HOST_FREE_FN.get() {
            host_ptr
        } else if let Some(raw_host_free) = crate::host_resolve::host_free_raw() {
            HOST_ALLOCATOR_RAW_FALLBACK_HITS.fetch_add(1, Ordering::Relaxed);
            raw_host_free as usize
        } else {
            HOST_ALLOCATOR_DLVSYM_FALLBACK_HITS.fetch_add(1, Ordering::Relaxed);
            let resolved = unsafe { resolve_host_allocator_symbol(b"free\0") as usize };
            let _ = HOST_FREE_FN.set(resolved);
            resolved
        };
        if host_ptr != 0 {
            let host_free: HostFreeFn = unsafe { std::mem::transmute(host_ptr) }; // ubs:ignore - host free symbol is resolved as this exact ABI fn pointer.
            unsafe { host_free(ptr) };
        }
    }
}

/// Bench-only probe: the bare host (main-namespace, real glibc) `calloc` that
/// the deployed `calloc` delegates to in strict mode, with NO membrane
/// bookkeeping (no fallback-table insert, no stats, no decide/observe). Lets a
/// head-to-head bench separate the membrane's own per-call cost from the cost of
/// the host allocator operating on the busy main-namespace heap. Diagnostic for
/// bd-f874go. On native clones the raw backend instead uses owned mappings:
/// those threads cannot safely call through inherited host allocator TLS.
/// Also used by the native allocation ownership regression.
#[doc(hidden)]
#[must_use]
pub unsafe fn native_calloc_probe_for_bench(nmemb: usize, size: usize) -> *mut c_void {
    unsafe { native_libc_calloc(nmemb, size) }
}

/// Bench-only probe: raw backend free, including owned mappings. See
/// [`native_calloc_probe_for_bench`].
#[doc(hidden)]
pub unsafe fn native_free_probe_for_bench(ptr: *mut c_void) {
    unsafe { native_libc_free(ptr) };
}

#[inline]
unsafe fn native_libc_posix_memalign(
    memptr: *mut *mut c_void,
    alignment: usize,
    size: usize,
) -> c_int {
    if memptr.is_null()
        || !alignment.is_power_of_two()
        || !alignment.is_multiple_of(std::mem::size_of::<usize>())
    {
        return EINVAL as c_int;
    }
    let req = size.max(1);
    // This interface reports allocation errors through its return value.
    // Keep native allocation and provenance rollback from changing errno.
    let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
    // SAFETY: direct call to libc allocator symbol.
    let ptr = unsafe { native_libc_memalign(alignment, req) };
    // SAFETY: registration owns this fresh allocation until it publishes it.
    let ptr = unsafe { register_fallback_allocation(None, ptr, req) };
    unsafe { set_abi_errno(saved_errno) };
    if ptr.is_null() {
        return ENOMEM as c_int;
    }
    // SAFETY: memptr non-null and caller-provided writable out pointer.
    unsafe { *memptr = ptr };
    0
}

#[inline]
#[allow(clippy::needless_return)]
unsafe fn native_libc_memalign(alignment: usize, size: usize) -> *mut c_void {
    // In standalone mode, use bump allocator directly
    #[cfg(feature = "standalone")]
    {
        return unsafe { bump_alloc_aligned(size, alignment) };
    }
    #[cfg(not(feature = "standalone"))]
    {
        if current_thread_shares_host_tls() {
            return host_alloc_result(unsafe { bump_alloc_overflow(size.max(1), alignment) });
        }
        let Some(_reentry_guard) = enter_native_reentry_guard(NATIVE_REENTRY_MEMALIGN) else {
            return unsafe { bump_alloc_aligned(size, alignment) };
        };
        let mut host_memalign = unsafe { host_memalign_fn() };
        if host_memalign.is_none() {
            // Late-loaded libraries and direct Rust callers do not pass through
            // our process-startup prewarm. Resolve from the host's ELF image,
            // as malloc/calloc do, instead of permanently consuming bootstrap
            // storage for every membrane arena block. The native reentry guard
            // stays held: a recursive call still takes the bump fallback.
            // SAFETY: the existing raw resolver selects the host ELF symbol,
            // with the same public C ABI used by the startup prewarm.
            let resolved = unsafe { resolve_host_allocator_symbol(b"memalign\0") };
            if !resolved.is_null() {
                // Publish only a successful lookup. Never hold a OnceLock
                // initializer across resolution or poison it with an early miss.
                let _ = HOST_MEMALIGN_FN.set(resolved as usize);
                host_memalign =
                    Some(unsafe { std::mem::transmute::<*mut c_void, HostMemalignFn>(resolved) });
            }
        }
        match host_memalign {
            Some(host_memalign) => host_alloc_result(unsafe { host_memalign(alignment, size) }),
            None => unsafe { bump_alloc_aligned(size, alignment) },
        }
    }
}

/// A host allocator failure sets glibc's internal errno, which is not the
/// `__errno_location` slot the application reads under fl, so the caller saw
/// NULL with errno 0 (e.g. `malloc(1 << 62)`). Mirror ENOMEM into fl's errno.
/// Also used where the membrane arena reports an allocation failure.
#[inline(always)]
fn host_alloc_result(out: *mut c_void) -> *mut c_void {
    if out.is_null() {
        unsafe { set_abi_errno(ENOMEM as c_int) };
    }
    out
}

// Native 2 MiB-aligned superblock + FixedMagazine<31> + LargeAllocator backing
// engine for `AllocationArena` (`bd-reality-202609-lx578q.6.8`).
//
// Zero calls to host `native_libc_memalign`/`native_libc_free`:
// - Small/medium hardened blocks (`size <= MAX_SMALL_SIZE && align <= 4096`)
//   use `frankenlibc_core::malloc::{size_class::aligned_bin_index, slab, thread_cache::FixedMagazine}`
//   over 2 MiB-aligned `PROT_NONE | MAP_NORESERVE` superblocks with demand-committed
//   64 KiB granules (`RLIMIT_DATA=10MB`-safe, `O(1)` `addr & SUPERBLOCK_MASK` lookup).
// - Large or over-aligned blocks (`> MAX_SMALL_SIZE` or `align > 4096`, or tight
//   `RLIMIT_AS` fallback) use `frankenlibc_core::malloc::large::LargeAllocator::mapped_size_for`
//   with direct native `sys_mmap` / `sys_munmap`.
// - Zero mutexes anywhere: 100% lock-free & fork-safe.
const ARENA_SB_MAX: usize = 512;
const ARENA_SB_DIR_LEN: usize = 1024;
const ARENA_SB_DIR_MASK: usize = ARENA_SB_DIR_LEN - 1;
const ARENA_SB_MAGAZINE_CAP: usize = 63;
const ARENA_SB_MAGAZINE_BATCH: usize = 31;

static ARENA_SB_DESCS: [SuperblockDescriptor; ARENA_SB_MAX] =
    [const { SuperblockDescriptor::new() }; ARENA_SB_MAX];
// Immortal open-addressed directory: each non-zero entry packs
// `sb_base | (desc_idx + 1)` (`sb_base` is 2 MiB-aligned so low 21 bits are 0).
static ARENA_SB_DIR: [AtomicUsize; ARENA_SB_DIR_LEN] =
    [const { AtomicUsize::new(0) }; ARENA_SB_DIR_LEN];
static ARENA_SB_COUNT: AtomicU32 = AtomicU32::new(0);
static ARENA_SB_HIGH_WATER: AtomicU32 = AtomicU32::new(0);
static ARENA_SB_MIN_ADDR: AtomicUsize = AtomicUsize::new(usize::MAX);
static ARENA_SB_MAX_ADDR: AtomicUsize = AtomicUsize::new(0);
// Active superblock (`desc_idx + 1`, 0 = none) per size class.
static ARENA_SB_CLASS_ACTIVE: [AtomicU32; NUM_SIZE_CLASSES] =
    [const { AtomicU32::new(0) }; NUM_SIZE_CLASSES];

const ARENA_SB_SPILL_BYTES_PER_SB: usize =
    SUPERBLOCK_SPILL_WORDS * std::mem::size_of::<AtomicU64>();
const ARENA_SB_SPILL_TOTAL_BYTES: usize = ARENA_SB_MAX * ARENA_SB_SPILL_BYTES_PER_SB;
static ARENA_SB_SPILL_SLAB: DemandSlab<1> = DemandSlab::new(ARENA_SB_SPILL_TOTAL_BYTES);

#[repr(C, align(64))]
struct ArenaThreadMagazines {
    in_use: AtomicBool,
    sb_allocs: AtomicU64,
    sb_frees: AtomicU64,
    magazines: UnsafeCell<[FixedMagazine<ARENA_SB_MAGAZINE_CAP>; NUM_SIZE_CLASSES]>,
}

const ARENA_SB_MAGAZINES_SLOT_COUNT: usize = ALLOCATOR_REENTRY_SLOT_COUNT + 1;
const ARENA_SB_MAGAZINES_TOTAL_BYTES: usize =
    ARENA_SB_MAGAZINES_SLOT_COUNT * std::mem::size_of::<ArenaThreadMagazines>();
const ARENA_SB_MAGAZINES_SLAB_WORDS: usize =
    ARENA_SB_MAGAZINES_TOTAL_BYTES.div_ceil(segment_mapping::GRANULE * 64);
static ARENA_SB_MAGAZINES_SLAB: DemandSlab<ARENA_SB_MAGAZINES_SLAB_WORDS> =
    DemandSlab::new(ARENA_SB_MAGAZINES_TOTAL_BYTES);

static ARENA_SUPERBLOCK_ALLOCS: AtomicU64 = AtomicU64::new(0);
static ARENA_SUPERBLOCK_FREES: AtomicU64 = AtomicU64::new(0);
static ARENA_LARGE_MMAP_ALLOCS: AtomicU64 = AtomicU64::new(0);
static ARENA_LARGE_MMAP_FREES: AtomicU64 = AtomicU64::new(0);
static ARENA_HOST_BACKING_CALLS: AtomicU64 = AtomicU64::new(0);

/// Diagnostics for unified allocator convergence (`bd-reality-202609-lx578q.6.8`/`.6.9`).
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnifiedAllocatorTelemetry {
    pub arena_superblock_allocs: u64,
    pub arena_superblock_frees: u64,
    pub arena_large_mmap_allocs: u64,
    pub arena_large_mmap_frees: u64,
    pub arena_host_backing_calls: u64,
    pub arena_superblocks_mapped: u32,
}

#[doc(hidden)]
#[must_use]
pub fn malloc_unified_allocator_telemetry() -> UnifiedAllocatorTelemetry {
    let mut sb_allocs = ARENA_SUPERBLOCK_ALLOCS.load(Ordering::Relaxed);
    let mut sb_frees = ARENA_SUPERBLOCK_FREES.load(Ordering::Relaxed);
    if ARENA_SB_MAGAZINES_SLAB.base_if_ready().is_some() {
        for slot_index in 0..ARENA_SB_MAGAZINES_SLOT_COUNT {
            if let Some(holder) = arena_sb_magazines_if_ready(slot_index) {
                sb_allocs = sb_allocs.wrapping_add(holder.sb_allocs.load(Ordering::Relaxed));
                sb_frees = sb_frees.wrapping_add(holder.sb_frees.load(Ordering::Relaxed));
            }
        }
    }
    UnifiedAllocatorTelemetry {
        arena_superblock_allocs: sb_allocs,
        arena_superblock_frees: sb_frees,
        arena_large_mmap_allocs: ARENA_LARGE_MMAP_ALLOCS.load(Ordering::Relaxed),
        arena_large_mmap_frees: ARENA_LARGE_MMAP_FREES.load(Ordering::Relaxed),
        arena_host_backing_calls: ARENA_HOST_BACKING_CALLS.load(Ordering::Relaxed),
        arena_superblocks_mapped: ARENA_SB_COUNT.load(Ordering::Acquire),
    }
}

#[inline(always)]
fn arena_sb_dir_hash(sb_base: usize) -> usize {
    let shift = usize::BITS - ARENA_SB_DIR_LEN.trailing_zeros();
    ((sb_base >> SUPERBLOCK_SHIFT).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> shift) & ARENA_SB_DIR_MASK
}

#[inline(always)]
fn find_arena_superblock(addr: usize) -> Option<(usize, usize, SuperblockLayout)> {
    let min_addr = ARENA_SB_MIN_ADDR.load(Ordering::Acquire);
    let max_addr = ARENA_SB_MAX_ADDR.load(Ordering::Acquire);
    if addr < min_addr || addr >= max_addr {
        return None;
    }
    let sb_base = SuperblockLayout::superblock_base(addr);
    let start = arena_sb_dir_hash(sb_base);
    for probe in 0..ARENA_SB_DIR_LEN {
        let entry = ARENA_SB_DIR[(start + probe) & ARENA_SB_DIR_MASK].load(Ordering::Acquire);
        if entry == 0 {
            return None;
        }
        if (entry & SUPERBLOCK_MASK) == sb_base {
            let desc_idx = (entry & !SUPERBLOCK_MASK).checked_sub(1)?;
            if desc_idx >= ARENA_SB_MAX {
                return None;
            }
            let (live_base, layout) = ARENA_SB_DESCS[desc_idx].live_layout()?;
            if live_base == sb_base {
                return Some((desc_idx, live_base, layout));
            }
            return None;
        }
    }
    None
}

#[cold]
fn register_arena_superblock_dir(sb_base: usize, desc_idx: usize) -> bool {
    debug_assert_eq!(sb_base & !SUPERBLOCK_MASK, 0);
    debug_assert!(desc_idx < ARENA_SB_MAX);
    let encoded = sb_base | (desc_idx + 1);
    let start = arena_sb_dir_hash(sb_base);
    for probe in 0..ARENA_SB_DIR_LEN {
        let cell = &ARENA_SB_DIR[(start + probe) & ARENA_SB_DIR_MASK];
        if cell
            .compare_exchange(0, encoded, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            if sb_base < ARENA_SB_MIN_ADDR.load(Ordering::Acquire) {
                ARENA_SB_MIN_ADDR.fetch_min(sb_base, Ordering::AcqRel);
            }
            let sb_end = sb_base.saturating_add(SUPERBLOCK_SIZE);
            if sb_end > ARENA_SB_MAX_ADDR.load(Ordering::Acquire) {
                ARENA_SB_MAX_ADDR.fetch_max(sb_end, Ordering::AcqRel);
            }
            return true;
        }
    }
    false
}

#[inline]
fn arena_sb_magazines_for_slot(slot_index: usize) -> Option<&'static ArenaThreadMagazines> {
    if slot_index >= ARENA_SB_MAGAZINES_SLOT_COUNT {
        return None;
    }
    let start = slot_index * std::mem::size_of::<ArenaThreadMagazines>();
    let end = start + std::mem::size_of::<ArenaThreadMagazines>();
    let base = ARENA_SB_MAGAZINES_SLAB.ensure_writable(start, end)?;
    // SAFETY: `start..end` is promoted RW in our immortal demand-zero slab; all-zero
    // matches `in_use = false` and empty `FixedMagazine::new()`.
    Some(unsafe { &*((base + start) as *const ArenaThreadMagazines) })
}

#[inline]
fn arena_sb_magazines_if_ready(slot_index: usize) -> Option<&'static ArenaThreadMagazines> {
    if slot_index >= ARENA_SB_MAGAZINES_SLOT_COUNT {
        return None;
    }
    let start = slot_index * std::mem::size_of::<ArenaThreadMagazines>();
    let end = start + std::mem::size_of::<ArenaThreadMagazines>();
    let base = ARENA_SB_MAGAZINES_SLAB.writable_base_if_ready(start, end)?;
    // SAFETY: `start..end` is verified writable in our immortal slab.
    Some(unsafe { &*((base + start) as *const ArenaThreadMagazines) })
}

/// Reset a dead sibling thread's arena superblock magazines in a single-threaded fork child.
#[cold]
unsafe fn reset_arena_superblock_magazines_for_slot(slot_index: usize) {
    if let Some(holder) = arena_sb_magazines_if_ready(slot_index) {
        holder.in_use.store(false, Ordering::Relaxed);
        // SAFETY: single-threaded fork child; dead sibling thread no longer exists.
        unsafe {
            let mags = &mut *holder.magazines.get();
            for mag in mags.iter_mut() {
                mag.len = 0;
            }
        }
    }
}

#[inline]
fn arena_sb_spill_word_if_ready(desc_idx: usize, word_index: usize) -> Option<&'static AtomicU64> {
    if desc_idx >= ARENA_SB_MAX || word_index >= SUPERBLOCK_SPILL_WORDS {
        return None;
    }
    let byte_offset =
        desc_idx * ARENA_SB_SPILL_BYTES_PER_SB + word_index * std::mem::size_of::<AtomicU64>();
    let base = ARENA_SB_SPILL_SLAB
        .writable_base_if_ready(byte_offset, byte_offset + std::mem::size_of::<AtomicU64>())?;
    // SAFETY: verified writable 8-byte aligned AtomicU64 in our immortal demand-zero slab.
    Some(unsafe { &*((base + byte_offset) as *const AtomicU64) })
}

#[cold]
fn ensure_arena_sb_spill_word(desc_idx: usize, word_index: usize) -> Option<&'static AtomicU64> {
    if desc_idx >= ARENA_SB_MAX || word_index >= SUPERBLOCK_SPILL_WORDS {
        return None;
    }
    let byte_offset =
        desc_idx * ARENA_SB_SPILL_BYTES_PER_SB + word_index * std::mem::size_of::<AtomicU64>();
    let base = ARENA_SB_SPILL_SLAB
        .ensure_writable(byte_offset, byte_offset + std::mem::size_of::<AtomicU64>())?;
    // SAFETY: promoted RW 8-byte aligned AtomicU64 in our immortal demand-zero slab.
    Some(unsafe { &*((base + byte_offset) as *const AtomicU64) })
}

#[cold]
fn arena_sb_promote_granules(
    desc: &SuperblockDescriptor,
    sb_base: usize,
    required_mask: u64,
) -> bool {
    let mut missing = desc.missing_granules(required_mask);
    if missing == 0 {
        return true;
    }
    let mut promoted = 0u64;
    while missing != 0 {
        let g = missing.trailing_zeros() as usize;
        missing &= missing - 1;
        if g >= SUPERBLOCK_GRANULES {
            return false;
        }
        let addr = sb_base + g * SUPERBLOCK_GRANULE;
        // SAFETY: `[addr, addr + SUPERBLOCK_GRANULE)` is inside our live 2 MiB
        // `PROT_NONE` superblock; idempotent `mprotect(READ|WRITE)` is safe under concurrency.
        if unsafe {
            raw_syscall::sys_mprotect(
                addr as *mut u8,
                SUPERBLOCK_GRANULE,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        }
        .is_err()
        {
            desc.mark_granules_writable(promoted);
            return false;
        }
        promoted |= 1u64 << g;
    }
    desc.mark_granules_writable(promoted);
    true
}

#[cold]
fn arena_sb_create_superblock(class_index: usize, layout: SuperblockLayout) -> Option<usize> {
    let reserve_len = SUPERBLOCK_SIZE * 2;
    // SAFETY: raw anonymous `PROT_NONE | MAP_NORESERVE` mapping costs 0 `VmData` / 0 `RSS`.
    let raw = unsafe {
        raw_syscall::sys_mmap(
            std::ptr::null_mut(),
            reserve_len,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
            -1,
            0,
        )
    }
    .ok()? as usize;
    let Some(plan) = SuperblockTrimPlan::plan(raw, reserve_len) else {
        let _ = unsafe { raw_syscall::sys_munmap(raw as *mut u8, reserve_len) };
        return None;
    };
    if plan.prefix_len > 0 {
        let _ = unsafe { raw_syscall::sys_munmap(plan.prefix_base as *mut u8, plan.prefix_len) };
    }
    if plan.suffix_len > 0 {
        let _ = unsafe { raw_syscall::sys_munmap(plan.suffix_base as *mut u8, plan.suffix_len) };
    }

    // Claim an unused descriptor slot.
    let mut claimed: Option<usize> = None;
    for (idx, desc) in ARENA_SB_DESCS.iter().enumerate() {
        if desc.try_claim_init() {
            claimed = Some(idx);
            break;
        }
    }
    let Some(desc_idx) = claimed else {
        let _ = unsafe { raw_syscall::sys_munmap(plan.aligned_base as *mut u8, SUPERBLOCK_SIZE) };
        return None;
    };

    ARENA_SB_DESCS[desc_idx].publish(plan.aligned_base, layout);
    if !register_arena_superblock_dir(plan.aligned_base, desc_idx) {
        ARENA_SB_DESCS[desc_idx].abort_init();
        let _ = unsafe { raw_syscall::sys_munmap(plan.aligned_base as *mut u8, SUPERBLOCK_SIZE) };
        return None;
    }
    ARENA_SB_COUNT.fetch_add(1, Ordering::AcqRel);
    ARENA_SB_HIGH_WATER.fetch_max((desc_idx as u32) + 1, Ordering::AcqRel);
    ARENA_SB_CLASS_ACTIVE[class_index].store((desc_idx as u32) + 1, Ordering::Release);
    Some(desc_idx)
}

#[cold]
fn arena_sb_spill_addr(addr: usize) {
    let Some((desc_idx, sb_base, layout)) = find_arena_superblock(addr) else {
        return;
    };
    let Some(slot_index) = layout.exact_slot_index(sb_base, addr) else {
        return;
    };
    let word_index = (slot_index as usize) >> 6;
    let bit = 1u64 << (slot_index & 63);
    if let Some(word) = ensure_arena_sb_spill_word(desc_idx, word_index) {
        let desc = &ARENA_SB_DESCS[desc_idx];
        // Increment exact spill counter BEFORE setting the bit so `has_spills`
        // is always >= the number of set bits (zero lost wakeups, zero underflow).
        desc.has_spills.fetch_add(1, Ordering::Relaxed);
        let prev = word.fetch_or(bit, Ordering::AcqRel);
        if prev & bit != 0 {
            desc.has_spills.fetch_sub(1, Ordering::Relaxed);
        } else {
            desc.spill_hint.store(word_index as u32, Ordering::Relaxed);
        }
    }
}

#[cold]
fn arena_sb_refill_from_spill(
    class_index: usize,
    mut mag: Option<&mut FixedMagazine<ARENA_SB_MAGAZINE_CAP>>,
) -> Option<*mut u8> {
    let count = (ARENA_SB_HIGH_WATER.load(Ordering::Acquire) as usize).min(ARENA_SB_MAX);
    let mut first: Option<*mut u8> = None;
    let mut refilled = 0usize;
    let target_batch = if mag.is_some() {
        ARENA_SB_MAGAZINE_BATCH
    } else {
        1
    };

    for (desc_idx, desc) in ARENA_SB_DESCS.iter().enumerate().take(count) {
        if desc.has_spills.load(Ordering::Acquire) == 0 {
            continue;
        }
        let Some((sb_base, layout)) = desc.live_layout() else {
            continue;
        };
        if layout.class_index as usize != class_index {
            continue;
        }
        let word_count = (layout.slot_count as usize).div_ceil(64);
        let start_word = (desc.spill_hint.load(Ordering::Relaxed) as usize) % word_count;
        for step in 0..word_count {
            let word_index = (start_word + step) % word_count;
            let Some(word) = arena_sb_spill_word_if_ready(desc_idx, word_index) else {
                continue;
            };
            let observed = word.load(Ordering::Acquire);
            if observed == 0 {
                continue;
            }
            // Select up to `target_batch - refilled` set bits from `observed`.
            let want = target_batch - refilled;
            let mut claim_mask = 0u64;
            let mut tmp = observed;
            let mut picked = 0usize;
            while tmp != 0 && picked < want {
                let bit = tmp.isolate_lowest_one();
                claim_mask |= bit;
                tmp ^= bit;
                picked += 1;
            }
            if claim_mask == 0 {
                continue;
            }
            // Atomically clear ONLY the bits we claim; `won` is the exact subset
            // that transitioned `1 -> 0` for THIS thread (zero double-allocations).
            let prev = word.fetch_and(!claim_mask, Ordering::AcqRel);
            let mut won = prev & claim_mask;
            let won_count = won.count_ones();
            if won_count > 0 {
                desc.has_spills.fetch_sub(won_count, Ordering::Release);
            }
            while won != 0 {
                let bit_idx = won.trailing_zeros() as usize;
                won &= won - 1;
                let slot_index = ((word_index << 6) + bit_idx) as u32;
                if slot_index < layout.slot_count {
                    let addr = layout.slot_addr(sb_base, slot_index);
                    if first.is_none() {
                        first = Some(addr as *mut u8);
                        refilled += 1;
                    } else if let Some(m) = mag.as_deref_mut() {
                        if m.push(addr as u64) {
                            refilled += 1;
                        } else {
                            arena_sb_spill_addr(addr);
                        }
                    } else {
                        arena_sb_spill_addr(addr);
                    }
                }
            }
            if refilled >= target_batch {
                return first;
            }
        }
    }
    first
}

enum ArenaSbBumpRefill {
    Allocated(*mut u8),
    Exhausted,
    OutOfMemory,
}

#[cold]
fn arena_sb_refill_from_bump(
    desc_idx: usize,
    mut mag: Option<&mut FixedMagazine<ARENA_SB_MAGAZINE_CAP>>,
) -> ArenaSbBumpRefill {
    let desc = &ARENA_SB_DESCS[desc_idx];
    let Some((sb_base, layout)) = desc.live_layout() else {
        return ArenaSbBumpRefill::Exhausted;
    };
    let granule_slots = (SUPERBLOCK_GRANULE / layout.slot_size as usize).max(1) as u32;
    let chunk = if mag.is_some() {
        SUPERBLOCK_BUMP_CHUNK
            .min(ARENA_SB_MAGAZINE_BATCH as u32 + 1)
            .min(granule_slots)
    } else {
        1
    };
    let Some((start, end)) = desc.claim_bump_chunk(chunk) else {
        return ArenaSbBumpRefill::Exhausted;
    };
    let required_granules = layout.granule_mask_for_slots(start, end);
    if !arena_sb_promote_granules(desc, sb_base, required_granules) {
        return ArenaSbBumpRefill::OutOfMemory;
    }
    let first = layout.slot_addr(sb_base, start) as *mut u8;
    for slot_idx in (start + 1)..end {
        let addr = layout.slot_addr(sb_base, slot_idx);
        if let Some(m) = mag.as_deref_mut() {
            if !m.push(addr as u64) {
                arena_sb_spill_addr(addr);
            }
        } else {
            arena_sb_spill_addr(addr);
        }
    }
    ArenaSbBumpRefill::Allocated(first)
}

// Size-partitioned lock-free reuse cache for hardened `> 32 KiB` native `mmap` blocks.
// 8 power-of-two size buckets (<=64 KiB .. <=8 MiB) x 32 ways = 256 slots prevents small
// large-blocks (e.g. 64 KiB) from ever crowding out larger ones (e.g. 1 MiB) and bounds
// probe length to 32 slots. 100% mutex-free, fork-safe, <= 32 MiB cap, purged on OOM/trim.
const ARENA_LARGE_CACHE_BUCKETS: usize = 8;
const ARENA_LARGE_CACHE_WAYS: usize = 32;
const ARENA_LARGE_CACHE_SLOTS: usize = ARENA_LARGE_CACHE_BUCKETS * ARENA_LARGE_CACHE_WAYS;
const ARENA_LARGE_CACHE_MAX_BLOCK: usize = 4 * 1024 * 1024;
const ARENA_LARGE_CACHE_MAX_BYTES: usize = 32 * 1024 * 1024;
const ARENA_LARGE_CACHE_EMPTY: usize = 0;
const ARENA_LARGE_CACHE_BUSY: usize = 1;

#[inline(always)]
fn arena_large_cache_bucket(mapped_len: usize) -> usize {
    // Bucket 0: <=64 KiB, 1: <=128 KiB, 2: <=256 KiB, 3: <=512 KiB,
    // 4: <=1 MiB, 5: <=2 MiB, 6: <=4 MiB, 7: >4 MiB.
    let pages = mapped_len.div_ceil(4096).max(1);
    let log2_pages = pages.next_power_of_two().trailing_zeros() as usize;
    log2_pages
        .saturating_sub(4)
        .min(ARENA_LARGE_CACHE_BUCKETS - 1)
}

#[repr(C, align(32))]
struct ArenaLargeCacheSlot {
    ptr: AtomicUsize,
    mapped_len: AtomicUsize,
}

impl ArenaLargeCacheSlot {
    const fn new() -> Self {
        Self {
            ptr: AtomicUsize::new(ARENA_LARGE_CACHE_EMPTY),
            mapped_len: AtomicUsize::new(0),
        }
    }
}

static ARENA_LARGE_CACHE: [ArenaLargeCacheSlot; ARENA_LARGE_CACHE_SLOTS] =
    [const { ArenaLargeCacheSlot::new() }; ARENA_LARGE_CACHE_SLOTS];
static ARENA_LARGE_CACHE_COUNT: AtomicU32 = AtomicU32::new(0);
static ARENA_LARGE_CACHE_BYTES: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn arena_large_cache_pop(mapped_len: usize, align: usize) -> Option<*mut u8> {
    if mapped_len > ARENA_LARGE_CACHE_MAX_BLOCK
        || ARENA_LARGE_CACHE_COUNT.load(Ordering::Acquire) == 0
    {
        return None;
    }
    let base = arena_large_cache_bucket(mapped_len) * ARENA_LARGE_CACHE_WAYS;
    for slot in &ARENA_LARGE_CACHE[base..base + ARENA_LARGE_CACHE_WAYS] {
        let p = slot.ptr.load(Ordering::Acquire);
        if p <= ARENA_LARGE_CACHE_BUSY {
            continue;
        }
        if slot.mapped_len.load(Ordering::Relaxed) != mapped_len || (p & (align - 1)) != 0 {
            continue;
        }
        if slot
            .ptr
            .compare_exchange(
                p,
                ARENA_LARGE_CACHE_BUSY,
                Ordering::AcqRel,
                Ordering::Relaxed,
            )
            .is_err()
        {
            continue;
        }
        if slot.mapped_len.load(Ordering::Acquire) == mapped_len {
            slot.mapped_len.store(0, Ordering::Relaxed);
            slot.ptr.store(ARENA_LARGE_CACHE_EMPTY, Ordering::Release);
            ARENA_LARGE_CACHE_COUNT.fetch_sub(1, Ordering::Release);
            ARENA_LARGE_CACHE_BYTES.fetch_sub(mapped_len, Ordering::Release);
            return Some(p as *mut u8);
        }
        // Concurrent slot replacement between filter read and CAS: restore intact.
        slot.ptr.store(p, Ordering::Release);
    }
    None
}

#[inline]
fn arena_large_cache_push(ptr: *mut u8, mapped_len: usize) -> bool {
    let addr = ptr as usize;
    if addr <= ARENA_LARGE_CACHE_BUSY || mapped_len > ARENA_LARGE_CACHE_MAX_BLOCK {
        return false;
    }
    // Atomically reserve byte budget before claiming a slot.
    let mut cur_bytes = ARENA_LARGE_CACHE_BYTES.load(Ordering::Relaxed);
    loop {
        let Some(next) = cur_bytes.checked_add(mapped_len) else {
            return false;
        };
        if next > ARENA_LARGE_CACHE_MAX_BYTES {
            return false;
        }
        match ARENA_LARGE_CACHE_BYTES.compare_exchange_weak(
            cur_bytes,
            next,
            Ordering::AcqRel,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(obs) => cur_bytes = obs,
        }
    }
    let base = arena_large_cache_bucket(mapped_len) * ARENA_LARGE_CACHE_WAYS;
    for slot in &ARENA_LARGE_CACHE[base..base + ARENA_LARGE_CACHE_WAYS] {
        if slot.ptr.load(Ordering::Relaxed) != ARENA_LARGE_CACHE_EMPTY {
            continue;
        }
        if slot
            .ptr
            .compare_exchange(
                ARENA_LARGE_CACHE_EMPTY,
                ARENA_LARGE_CACHE_BUSY,
                Ordering::AcqRel,
                Ordering::Relaxed,
            )
            .is_ok()
        {
            // Increment COUNT before publishing `ptr` so COUNT is always >= published
            // slots (prevents underflow under concurrent pop/purge).
            ARENA_LARGE_CACHE_COUNT.fetch_add(1, Ordering::Relaxed);
            slot.mapped_len.store(mapped_len, Ordering::Relaxed);
            slot.ptr.store(addr, Ordering::Release);
            return true;
        }
    }
    ARENA_LARGE_CACHE_BYTES.fetch_sub(mapped_len, Ordering::Release);
    false
}

#[cfg(debug_assertions)]
static FAIL_TRIM_UNMAP: AtomicUsize = AtomicUsize::new(0);

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn malloc_fail_next_trim_unmap_for_tests(address: usize) {
    FAIL_TRIM_UNMAP.store(address, Ordering::Release);
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn malloc_idle_cache_for_tests() -> (u32, usize) {
    (
        ARENA_LARGE_CACHE_COUNT.load(Ordering::Acquire),
        ARENA_LARGE_CACHE_BYTES.load(Ordering::Acquire),
    )
}

/// Exercise the arena's large-block path without waiting for quarantine eviction.
/// The returned address is for mapping queries only. The caller never owns it.
#[cfg(any(debug_assertions, feature = "conformance-testing"))]
#[doc(hidden)]
pub fn malloc_cache_idle_mapping_for_tests(size: usize) -> Option<usize> {
    if !(65536..=ARENA_LARGE_CACHE_MAX_BLOCK).contains(&size) {
        return None;
    }
    // SAFETY: the alignment is a power of two and the size is bounded above.
    let ptr = unsafe { arena_large_mmap_alloc(size, 4096) };
    if ptr.is_null() {
        return None;
    }
    let address = ptr as usize;
    // SAFETY: this is the exact live allocation above and has no other users.
    unsafe { arena_large_mmap_dealloc(ptr, size) };
    Some(address)
}

#[cold]
unsafe fn arena_large_cache_purge() -> usize {
    let mut freed_bytes = 0usize;
    if ARENA_LARGE_CACHE_COUNT.load(Ordering::Acquire) == 0 {
        return 0;
    }
    for slot in &ARENA_LARGE_CACHE {
        let p = slot.ptr.load(Ordering::Acquire);
        if p <= ARENA_LARGE_CACHE_BUSY {
            continue;
        }
        if slot
            .ptr
            .compare_exchange(
                p,
                ARENA_LARGE_CACHE_BUSY,
                Ordering::AcqRel,
                Ordering::Relaxed,
            )
            .is_err()
        {
            continue;
        }
        // Keep the slot and its byte reservation until the kernel commits.
        // Reinserting after a failure could race another push into a full bucket.
        let len = slot.mapped_len.load(Ordering::Relaxed);
        #[cfg(debug_assertions)]
        let inject_failure = FAIL_TRIM_UNMAP
            .compare_exchange(p, 0, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok();
        #[cfg(not(debug_assertions))]
        let inject_failure = false;
        // SAFETY: acquiring BUSY gives us sole ownership of this idle mapping
        // and the exact mapped length published with its address.
        if inject_failure || unsafe { raw_syscall::sys_munmap(p as *mut u8, len) }.is_err() {
            slot.ptr.store(p, Ordering::Release);
            continue;
        }
        slot.mapped_len.store(0, Ordering::Relaxed);
        ARENA_LARGE_CACHE_COUNT.fetch_sub(1, Ordering::Release);
        ARENA_LARGE_CACHE_BYTES.fetch_sub(len, Ordering::Release);
        slot.ptr.store(ARENA_LARGE_CACHE_EMPTY, Ordering::Release);
        freed_bytes += len;
    }
    freed_bytes
}

#[cold]
unsafe fn arena_large_mmap_alloc(size: usize, align: usize) -> *mut u8 {
    let Some(mapped_len) = LargeAllocator::mapped_size_for(size.max(1)) else {
        return std::ptr::null_mut();
    };
    if let Some(cached) = arena_large_cache_pop(mapped_len, align) {
        ARENA_LARGE_MMAP_ALLOCS.fetch_add(1, Ordering::Relaxed);
        return cached;
    }
    for attempt in 0..2 {
        if align <= 4096 {
            // SAFETY: Linux `mmap` guarantees page (`>= 4096`) alignment.
            if let Ok(ptr) = unsafe {
                raw_syscall::sys_mmap(
                    std::ptr::null_mut(),
                    mapped_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            } {
                ARENA_LARGE_MMAP_ALLOCS.fetch_add(1, Ordering::Relaxed);
                return ptr;
            }
        } else {
            let Some(reserve_len) = mapped_len.checked_add(align) else {
                return std::ptr::null_mut();
            };
            // SAFETY: reserve `PROT_NONE | MAP_NORESERVE`, trim to exact `align`, then `mprotect(RW)`.
            if let Ok(raw_ptr) = unsafe {
                raw_syscall::sys_mmap(
                    std::ptr::null_mut(),
                    reserve_len,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                    -1,
                    0,
                )
            } {
                let raw = raw_ptr as usize;
                let Some(aligned) = raw.checked_add(align - 1).map(|v| v & !(align - 1)) else {
                    let _ = unsafe { raw_syscall::sys_munmap(raw_ptr, reserve_len) };
                    return std::ptr::null_mut();
                };
                let end = aligned + mapped_len;
                let raw_end = raw + reserve_len;
                if aligned > raw {
                    let _ = unsafe { raw_syscall::sys_munmap(raw_ptr, aligned - raw) };
                }
                if raw_end > end {
                    let _ = unsafe { raw_syscall::sys_munmap(end as *mut u8, raw_end - end) };
                }
                if unsafe {
                    raw_syscall::sys_mprotect(
                        aligned as *mut u8,
                        mapped_len,
                        libc::PROT_READ | libc::PROT_WRITE,
                    )
                }
                .is_ok()
                {
                    ARENA_LARGE_MMAP_ALLOCS.fetch_add(1, Ordering::Relaxed);
                    return aligned as *mut u8;
                }
                let _ = unsafe { raw_syscall::sys_munmap(aligned as *mut u8, mapped_len) };
            }
        }
        // Release any cached large blocks before reporting ENOMEM under tight RLIMIT_AS.
        if attempt == 0 && unsafe { arena_large_cache_purge() } > 0 {
            continue;
        }
        break;
    }
    std::ptr::null_mut()
}

#[cold]
unsafe fn arena_large_mmap_dealloc(ptr: *mut u8, size: usize) {
    if ptr.is_null() {
        return;
    }
    if let Some(mapped_len) = LargeAllocator::mapped_size_for(size.max(1)) {
        if arena_large_cache_push(ptr, mapped_len) {
            ARENA_LARGE_MMAP_FREES.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // SAFETY: `ptr` came from `arena_large_mmap_alloc` with exact `mapped_len`.
        let _ = unsafe { raw_syscall::sys_munmap(ptr, mapped_len) };
        ARENA_LARGE_MMAP_FREES.fetch_add(1, Ordering::Relaxed);
    }
}

#[inline]
unsafe fn arena_native_block_alloc(size: usize, align: usize) -> *mut u8 {
    let eff_align = align.max(32);
    if let Some(class) = aligned_bin_index(size, eff_align)
        && let Some(layout) = SuperblockLayout::for_class(class)
    {
        let class_index = class.get();
        // Try per-thread `FixedMagazine<31>` first (lock-free, ~3 ns, zero global RMW).
        let mag_holder = current_allocator_reentry_slot()
            .and_then(|slot| arena_sb_magazines_for_slot(reentry_slot_index(slot)));
        let acquired_mag = mag_holder.filter(|h| !h.in_use.swap(true, Ordering::Acquire));
        if let Some(holder) = acquired_mag {
            // SAFETY: `in_use` transitioned `false -> true` exclusively for this frame.
            let mag = unsafe { &mut (*holder.magazines.get())[class_index] };
            let out = if let Some(addr) = mag.pop() {
                Some(addr as *mut u8)
            } else {
                arena_sb_alloc_slow(class_index, layout, Some(mag))
            };
            if out.is_some() {
                let prev = holder.sb_allocs.load(Ordering::Relaxed);
                holder
                    .sb_allocs
                    .store(prev.wrapping_add(1), Ordering::Relaxed);
            }
            holder.in_use.store(false, Ordering::Release);
            if let Some(ptr) = out {
                return ptr;
            }
        } else if let Some(ptr) = arena_sb_alloc_slow(class_index, layout, None) {
            ARENA_SUPERBLOCK_ALLOCS.fetch_add(1, Ordering::Relaxed);
            return ptr;
        }
        // Tight RLIMIT_AS / RLIMIT_DATA fallback: reuse a slot from an
        // already-mapped larger superblock class without issuing a new mmap.
        // `arena_native_block_dealloc` resolves the owning class from the
        // superblock descriptor address, so frees return to the exact class.
        if let Some(ptr) = arena_sb_alloc_from_larger_active_class(class_index, size, eff_align) {
            ARENA_SUPERBLOCK_ALLOCS.fetch_add(1, Ordering::Relaxed);
            return ptr;
        }
    }
    // Large (`> 32 KiB`), over-aligned (`> 4096`), or tight `RLIMIT_AS` fallback.
    unsafe { arena_large_mmap_alloc(size, eff_align) }
}

#[cold]
fn arena_sb_alloc_from_larger_active_class(
    min_class_index: usize,
    size: usize,
    eff_align: usize,
) -> Option<*mut u8> {
    for (higher_idx, active_slot) in ARENA_SB_CLASS_ACTIVE
        .iter()
        .enumerate()
        .skip(min_class_index + 1)
    {
        let active = active_slot.load(Ordering::Acquire);
        if active == 0 {
            continue;
        }
        let desc_idx = (active - 1) as usize;
        let Some((_sb_base, layout)) = ARENA_SB_DESCS[desc_idx].live_layout() else {
            continue;
        };
        let slot_size = layout.slot_size as usize;
        if slot_size < size || (slot_size & (eff_align - 1)) != 0 {
            continue;
        }
        if let Some(ptr) = arena_sb_refill_from_spill(higher_idx, None) {
            return Some(ptr);
        }
        if let ArenaSbBumpRefill::Allocated(ptr) = arena_sb_refill_from_bump(desc_idx, None) {
            return Some(ptr);
        }
    }
    None
}

#[cold]
fn arena_sb_alloc_slow(
    class_index: usize,
    layout: SuperblockLayout,
    mut mag: Option<&mut FixedMagazine<ARENA_SB_MAGAZINE_CAP>>,
) -> Option<*mut u8> {
    if let Some(ptr) = arena_sb_refill_from_spill(class_index, mag.as_deref_mut()) {
        return Some(ptr);
    }
    let active = ARENA_SB_CLASS_ACTIVE[class_index].load(Ordering::Acquire);
    if active != 0 {
        match arena_sb_refill_from_bump((active - 1) as usize, mag.as_deref_mut()) {
            ArenaSbBumpRefill::Allocated(ptr) => return Some(ptr),
            ArenaSbBumpRefill::OutOfMemory => return None,
            ArenaSbBumpRefill::Exhausted => {}
        }
    }
    let new_desc = arena_sb_create_superblock(class_index, layout)?;
    match arena_sb_refill_from_bump(new_desc, mag) {
        ArenaSbBumpRefill::Allocated(ptr) => Some(ptr),
        ArenaSbBumpRefill::Exhausted | ArenaSbBumpRefill::OutOfMemory => None,
    }
}

#[inline]
unsafe fn arena_native_block_dealloc(ptr: *mut u8, size: usize, _align: usize) {
    if ptr.is_null() {
        return;
    }
    let addr = ptr as usize;
    if let Some((_desc_idx, _sb_base, layout)) = find_arena_superblock(addr) {
        let class_index = layout.class_index as usize;
        let mag_holder = current_allocator_reentry_slot()
            .and_then(|slot| arena_sb_magazines_for_slot(reentry_slot_index(slot)));
        let acquired_mag = mag_holder.filter(|h| !h.in_use.swap(true, Ordering::Acquire));
        if let Some(holder) = acquired_mag {
            // SAFETY: `in_use` transitioned `false -> true` exclusively for this frame.
            let mag = unsafe { &mut (*holder.magazines.get())[class_index] };
            if !mag.push(addr as u64) {
                mag.drain_up_to(ARENA_SB_MAGAZINE_BATCH, |entry| {
                    arena_sb_spill_addr(entry as usize);
                });
                let _ = mag.push(addr as u64);
            }
            let prev = holder.sb_frees.load(Ordering::Relaxed);
            holder
                .sb_frees
                .store(prev.wrapping_add(1), Ordering::Relaxed);
            holder.in_use.store(false, Ordering::Release);
        } else {
            arena_sb_spill_addr(addr);
            ARENA_SUPERBLOCK_FREES.fetch_add(1, Ordering::Relaxed);
        }
        return;
    }
    unsafe { arena_large_mmap_dealloc(ptr, size) };
}

#[cold]
fn prewarm_arena_superblocks_for_rlimit() {
    // Pre-commit one 64 KiB granule for anchor hardened classes up to 4 KiB
    // so subsequent hardened `malloc`/`realloc` and internal Rust allocations
    // succeed after tight `RLIMIT_AS` clamps without issuing new `mmap`s.
    for size in [64usize, 128, 256, 512, 2048, 4096] {
        let ptr = unsafe { arena_native_block_alloc(size, 32) };
        if !ptr.is_null() {
            unsafe { arena_native_block_dealloc(ptr, size, 32) };
        }
    }
}

/// Install the zero-host native `2 MiB`-superblock + `FixedMagazine` + `LargeAllocator`
/// block allocator into `AllocationArena` before the pipeline allocates any blocks.
/// Hardened `AllocationArena` executes with zero calls to host `native_libc_memalign`/`free`.
///
/// Global `fork()` lock-order discipline (`bd-reality-202609-lx578q.6.8`):
/// `malloc_abi` superblock/magazine paths are 100% lock-free (zero mutexes);
/// `MallocForkGuard` acquires `FLAT_COMBINER` -> `AllocationArena` shards ->
/// `owned_unwind_abi::FRAME_REGISTRY` -> `stdio` stream registry -> `ValidationContext`
/// so multithreaded `fork()` never deadlocks across allocator/unwind/stdio boundaries.
pub(crate) fn install_arena_block_allocator() {
    unsafe fn alloc(size: usize, align: usize) -> *mut u8 {
        unsafe { arena_native_block_alloc(size, align) }
    }
    unsafe fn dealloc(ptr: *mut u8, size: usize, align: usize) {
        unsafe { arena_native_block_dealloc(ptr, size, align) }
    }
    let _ = frankenlibc_membrane::arena::install_raw_block_allocator(
        frankenlibc_membrane::arena::RawBlockAllocator { alloc, dealloc },
    );
}

static HEADROOM_PREWARMED: std::sync::Once = std::sync::Once::new();

/// Reserve and immediately release a 96 KiB block in the host `main_arena`
/// (`< M_MMAP_THRESHOLD = 128 KiB` and `< M_TRIM_THRESHOLD = 128 KiB`), pinned
/// below a 16-byte fencepost chunk so glibc's `_int_free` places the 96 KiB
/// chunk in `unsorted_chunks` instead of coalescing into `top` and trimming it
/// back via `systrim`. This keeps 96 KiB of mapped `sbrk` heap available for
/// programs that immediately cap `RLIMIT_AS` or `RLIMIT_DATA` in `main`.
///
/// Guarded by `HEADROOM_PREWARMED` (`Once` so concurrent `setrlimit` callers
/// wait for prewarm completion without clobbering `errno`) so callers like
/// gnulib's `get_rusage_as_via_setrlimit` (64 bisection `setrlimit` calls) do
/// not leak 64 fencepost chunks. In hardened mode, also pre-initializes the
/// global validation pipeline before the caller clamps `RLIMIT_AS`.
pub(crate) fn prewarm_host_heap_headroom() {
    let _errno_guard = runtime_policy::ErrnoTransparencyGuard::capture();
    let maybe_pipeline = if !strict_allocator_host_path_active()
        && !crate::membrane_state::pipeline_initialization_active()
    {
        crate::membrane_state::try_global_pipeline()
    } else {
        None
    };
    HEADROOM_PREWARMED.call_once(|| {
        let _ = BUMP_HEAP_SLAB.ensure_writable(0, segment_mapping::GRANULE);
        let _ = FALLBACK_TABLE_SLAB.ensure_base();
        if let Some(pipeline) = maybe_pipeline {
            // Hold the allocator reentry guard while reserving `shard.slots` Vec
            // storage under each shard mutex so `Global::alloc` routes to the
            // lock-free bump heap instead of re-entering `pipeline.arena`.
            let _reentry = enter_allocator_reentry_guard();
            prewarm_arena_superblocks_for_rlimit();
            pipeline.arena.prewarm_for_rlimit();
        }
        const HEADROOM_BYTES: usize = 96 * 1024;
        // SAFETY: transient host allocations + immediate release below 16-byte
        // fencepost chunks that remain live for process lifetime, keeping two
        // 96 KiB free blocks in `main_arena` before `RLIMIT_AS`/`RLIMIT_DATA` clamps.
        unsafe {
            let ptr1 = native_libc_malloc(HEADROOM_BYTES);
            let _fence1 = native_libc_malloc(16);
            let ptr2 = native_libc_malloc(HEADROOM_BYTES);
            let _fence2 = native_libc_malloc(16);
            if !ptr1.is_null() {
                native_libc_free(ptr1);
            }
            if !ptr2.is_null() {
                native_libc_free(ptr2);
            }
        }
    });
}

#[inline]
unsafe fn native_libc_aligned_alloc(alignment: usize, size: usize) -> *mut c_void {
    // SAFETY: direct call to libc allocator symbol.
    unsafe { native_libc_memalign(alignment, size) }
}

const MALLOC_STATS_BIN_COUNT: usize = frankenlibc_core::malloc::size_class::NUM_SIZE_CLASSES + 1;
const FC_OP_ALLOC: usize = 1;
const FC_OP_FREE: usize = 2;
const FC_OP_SNAPSHOT: usize = 3;
static MALLOC_STATS_HTM_SITE: HtmSite = HtmSite::new("malloc_stats_combiner");

#[derive(Debug, Clone, Copy, Default)]
struct MallocStatsSnapshot {
    allocation_events: usize,
    free_events: usize,
    total_allocated: usize,
    total_freed: usize,
    active_allocations: usize,
    live_bytes: usize,
    peak_usage: usize,
}

#[derive(Debug, Clone, Copy)]
struct MallocStatsState {
    allocation_events: usize,
    free_events: usize,
    total_allocated: usize,
    total_freed: usize,
    active_allocations: usize,
    live_bytes: usize,
    peak_usage: usize,
    per_size_class: [usize; MALLOC_STATS_BIN_COUNT],
}

impl MallocStatsState {
    const fn new() -> Self {
        Self {
            allocation_events: 0,
            free_events: 0,
            total_allocated: 0,
            total_freed: 0,
            active_allocations: 0,
            live_bytes: 0,
            peak_usage: 0,
            per_size_class: [0; MALLOC_STATS_BIN_COUNT],
        }
    }

    const fn snapshot(self) -> MallocStatsSnapshot {
        MallocStatsSnapshot {
            allocation_events: self.allocation_events,
            free_events: self.free_events,
            total_allocated: self.total_allocated,
            total_freed: self.total_freed,
            active_allocations: self.active_allocations,
            live_bytes: self.live_bytes,
            peak_usage: self.peak_usage,
        }
    }
}

struct FlatCombiningStats {
    combiner_lock: AtomicBool,
    state: UnsafeCell<MallocStatsState>,
    deferred: DeferredStats,
}

/// Unslotted stats events (`record_mutation`) that found `combiner_lock` held.
///
/// Those events come from allocator calls without a reentry slot: above all a
/// signal handler that allocates while its thread is inside malloc/free. That
/// thread may be the lock's holder (merging its slot delta, flushing, taking a
/// snapshot), so waiting for the lock from the handler never ends -- and every
/// other thread then queues behind it: 8 allocating threads plus a SIGPROF
/// handler that mallocs hung at 100% CPU in both modes where glibc takes 42 ms.
/// Instead the event is added here with plain atomic adds and folded into the
/// state by the next reader under the lock. Net fields are two's complement.
struct DeferredStats {
    allocation_events: AtomicUsize,
    free_events: AtomicUsize,
    total_allocated: AtomicUsize,
    total_freed: AtomicUsize,
    active_allocations: AtomicUsize,
    live_bytes: AtomicUsize,
    per_size_class: [AtomicUsize; MALLOC_STATS_BIN_COUNT],
}

impl DeferredStats {
    fn new() -> Self {
        Self {
            allocation_events: AtomicUsize::new(0),
            free_events: AtomicUsize::new(0),
            total_allocated: AtomicUsize::new(0),
            total_freed: AtomicUsize::new(0),
            active_allocations: AtomicUsize::new(0),
            live_bytes: AtomicUsize::new(0),
            per_size_class: std::array::from_fn(|_| AtomicUsize::new(0)),
        }
    }

    fn add(&self, op: usize, size: usize, bin: usize) {
        match op {
            FC_OP_ALLOC => {
                self.total_allocated.fetch_add(size, Ordering::Relaxed);
                self.active_allocations.fetch_add(1, Ordering::Relaxed);
                self.live_bytes.fetch_add(size, Ordering::Relaxed);
                self.per_size_class[bin].fetch_add(1, Ordering::Relaxed);
                // Counted last: a reader that sees no events skips the drain.
                self.allocation_events.fetch_add(1, Ordering::Release);
            }
            FC_OP_FREE => {
                self.total_freed.fetch_add(size, Ordering::Relaxed);
                self.active_allocations.fetch_sub(1, Ordering::Relaxed);
                self.live_bytes.fetch_sub(size, Ordering::Relaxed);
                self.per_size_class[bin].fetch_sub(1, Ordering::Relaxed);
                self.free_events.fetch_add(1, Ordering::Release);
            }
            _ => {}
        }
    }

    fn is_empty(&self) -> bool {
        self.allocation_events.load(Ordering::Acquire) == 0
            && self.free_events.load(Ordering::Acquire) == 0
    }

    /// Move everything recorded so far into `state`. Caller holds `combiner_lock`.
    fn drain_into(&self, state: &mut MallocStatsState) {
        fn add_signed(total: usize, delta: usize) -> usize {
            if (delta as isize) < 0 {
                total.saturating_sub(delta.wrapping_neg())
            } else {
                total.saturating_add(delta)
            }
        }
        let take = |counter: &AtomicUsize| counter.swap(0, Ordering::AcqRel);
        state.allocation_events = state
            .allocation_events
            .saturating_add(take(&self.allocation_events));
        state.free_events = state.free_events.saturating_add(take(&self.free_events));
        state.total_allocated = state
            .total_allocated
            .saturating_add(take(&self.total_allocated));
        state.total_freed = state.total_freed.saturating_add(take(&self.total_freed));
        state.active_allocations =
            add_signed(state.active_allocations, take(&self.active_allocations));
        state.live_bytes = add_signed(state.live_bytes, take(&self.live_bytes));
        state.peak_usage = state.peak_usage.max(state.live_bytes);
        for (total, counter) in state.per_size_class.iter_mut().zip(&self.per_size_class) {
            *total = add_signed(*total, take(counter));
        }
    }
}

// SAFETY: access to `state` is serialized by `combiner_lock` on the fallback
// path or by HTM conflict detection on the optimistic path.
unsafe impl Sync for FlatCombiningStats {}

impl FlatCombiningStats {
    #[allow(dead_code)]
    fn new() -> Self {
        Self {
            combiner_lock: AtomicBool::new(false),
            state: UnsafeCell::new(MallocStatsState::new()),
            deferred: DeferredStats::new(),
        }
    }

    /// Fold `deferred` into the state (reader side of `record_mutation`).
    fn drain_deferred(&self) {
        if self.deferred.is_empty() {
            return;
        }
        while self
            .combiner_lock
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            std::hint::spin_loop();
        }
        // SAFETY: `combiner_lock` is held exclusively for this merge.
        unsafe { self.deferred.drain_into(&mut *self.state.get()) };
        self.combiner_lock.store(false, Ordering::Release);
    }

    fn apply_op(&self, op: usize, size: usize, bin: usize) -> MallocStatsSnapshot {
        if let Ok(Some(snapshot)) = MALLOC_STATS_HTM_SITE.run(|| {
            if self.combiner_lock.load(Ordering::Acquire) {
                return None;
            }

            // SAFETY: speculative mutation is safe because any conflicting
            // fallback combiner mutates either `combiner_lock` or `state`,
            // which forces the transaction to abort before commit.
            let state = unsafe { &mut *self.state.get() };
            Self::apply_locked(state, op, size, bin.min(MALLOC_STATS_BIN_COUNT - 1));
            Some(state.snapshot())
        }) {
            return snapshot;
        }

        self.apply_op_with_lock(op, size, bin.min(MALLOC_STATS_BIN_COUNT - 1))
    }

    /// Merge a per-slot single-threaded accumulator into the global state under the combiner lock,
    /// then reset it. Called when `MULTI_THREADED` latches (and on snapshot) to publish a thread's
    /// single-threaded-era counts. The accumulator is self-consistent (no cross-thread frees), so a
    /// field-wise add is exact for cumulative and net counters; `peak_usage` merges via max.
    fn merge_and_reset(&self, delta: &mut MallocStatsState) {
        if delta.allocation_events == 0 && delta.free_events == 0 {
            return;
        }
        while self
            .combiner_lock
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            std::hint::spin_loop();
        }
        // SAFETY: `combiner_lock` is held exclusively for this merge.
        unsafe {
            let s = &mut *self.state.get();
            s.allocation_events = s.allocation_events.saturating_add(delta.allocation_events);
            s.free_events = s.free_events.saturating_add(delta.free_events);
            s.total_allocated = s.total_allocated.saturating_add(delta.total_allocated);
            s.total_freed = s.total_freed.saturating_add(delta.total_freed);
            s.active_allocations = s
                .active_allocations
                .saturating_add(delta.active_allocations);
            s.live_bytes = s.live_bytes.saturating_add(delta.live_bytes);
            s.peak_usage = s.peak_usage.max(s.live_bytes).max(delta.peak_usage);
            for i in 0..MALLOC_STATS_BIN_COUNT {
                s.per_size_class[i] = s.per_size_class[i].saturating_add(delta.per_size_class[i]);
            }
        }
        *delta = MallocStatsState::new();
        self.combiner_lock.store(false, Ordering::Release);
    }

    /// Fold `slot`'s multi-threaded counters into the global state: whatever
    /// changed since the last fold, which moves its watermark. The net fields
    /// (`active_allocations`, `live_bytes`, `per_size_class`) can go down -- a
    /// thread frees blocks other threads allocated -- so their changes are
    /// applied as two's-complement deltas.
    ///
    /// # Safety
    ///
    /// The caller holds `combiner_lock` (it guards `state` and every slot's
    /// `mt_folded`).
    unsafe fn fold_slot_locked(&self, slot: &AllocatorReentrySlot) {
        fn add_signed(total: usize, delta: usize) -> usize {
            if (delta as isize) < 0 {
                total.saturating_sub(delta.wrapping_neg())
            } else {
                total.saturating_add(delta)
            }
        }
        fn take(counter: &AtomicUsize, folded: &mut usize) -> usize {
            let now = counter.load(Ordering::Relaxed);
            let delta = now.wrapping_sub(*folded);
            *folded = now;
            delta
        }
        let c = &slot.mt_counts;
        // SAFETY: the caller holds `combiner_lock`.
        let (s, f) = unsafe { (&mut *self.state.get(), &mut *slot.mt_folded.get()) };
        let d_alloc = take(&c.allocation_events, &mut f.allocation_events);
        let d_free = take(&c.free_events, &mut f.free_events);
        let d_bytes_alloc = take(&c.total_allocated, &mut f.total_allocated);
        let d_bytes_freed = take(&c.total_freed, &mut f.total_freed);
        s.allocation_events = s.allocation_events.saturating_add(d_alloc);
        s.free_events = s.free_events.saturating_add(d_free);
        s.total_allocated = s.total_allocated.saturating_add(d_bytes_alloc);
        s.total_freed = s.total_freed.saturating_add(d_bytes_freed);
        s.active_allocations = add_signed(s.active_allocations, d_alloc.wrapping_sub(d_free));
        s.live_bytes = add_signed(s.live_bytes, d_bytes_alloc.wrapping_sub(d_bytes_freed));
        s.peak_usage = s.peak_usage.max(s.live_bytes);
        for i in 0..MALLOC_STATS_BIN_COUNT {
            let d_bin = take(&c.alloc_per_class[i], &mut f.alloc_per_class[i])
                .wrapping_sub(take(&c.free_per_class[i], &mut f.free_per_class[i]));
            s.per_size_class[i] = add_signed(s.per_size_class[i], d_bin);
        }
    }

    /// [`fold_slot_locked`](Self::fold_slot_locked) unless another thread holds
    /// the combiner lock (the slot keeps counting; a later fold catches up).
    fn try_fold_slot(&self, slot: &AllocatorReentrySlot) -> bool {
        if self.combiner_lock.load(Ordering::Relaxed)
            || self
                .combiner_lock
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return false;
        }
        // SAFETY: `combiner_lock` is held.
        unsafe { self.fold_slot_locked(slot) };
        self.combiner_lock.store(false, Ordering::Release);
        true
    }

    /// Fold every slot that ever recorded multi-threaded stats.
    fn fold_all_slots(&self) {
        while self
            .combiner_lock
            .compare_exchange_weak(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            std::hint::spin_loop();
        }
        // SAFETY: `combiner_lock` is held.
        for_each_claimed_slot(|slot| unsafe { self.fold_slot_locked(slot) });
        self.combiner_lock.store(false, Ordering::Release);
    }

    fn apply_locked(state: &mut MallocStatsState, op: usize, size: usize, bin: usize) {
        match op {
            FC_OP_ALLOC => {
                state.allocation_events = state.allocation_events.saturating_add(1);
                state.total_allocated = state.total_allocated.saturating_add(size);
                state.active_allocations = state.active_allocations.saturating_add(1);
                state.live_bytes = state.live_bytes.saturating_add(size);
                state.peak_usage = state.peak_usage.max(state.live_bytes);
                state.per_size_class[bin] = state.per_size_class[bin].saturating_add(1);
            }
            FC_OP_FREE => {
                state.free_events = state.free_events.saturating_add(1);
                state.total_freed = state.total_freed.saturating_add(size);
                state.active_allocations = state.active_allocations.saturating_sub(1);
                state.live_bytes = state.live_bytes.saturating_sub(size);
                state.per_size_class[bin] = state.per_size_class[bin].saturating_sub(1);
            }
            FC_OP_SNAPSHOT => {}
            _ => {}
        }
    }

    fn apply_op_with_lock(&self, op: usize, size: usize, bin: usize) -> MallocStatsSnapshot {
        while self
            .combiner_lock
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            std::hint::spin_loop();
        }

        // SAFETY: `combiner_lock` is held exclusively for this stats update.
        let snapshot = unsafe {
            let state = &mut *self.state.get();
            Self::apply_locked(state, op, size, bin);
            state.snapshot()
        };
        self.combiner_lock.store(false, Ordering::Release);
        snapshot
    }

    fn record_alloc(&self, size: usize, bin: usize) {
        self.record_mutation(FC_OP_ALLOC, size, bin);
    }

    fn record_free(&self, size: usize, bin: usize) {
        self.record_mutation(FC_OP_FREE, size, bin);
    }

    /// Lean per-alloc/per-free counter update. Unlike `apply_op`, this does NOT build
    /// the `MallocStatsSnapshot` (which `record_alloc`/`record_free` immediately
    /// discarded — pure waste ×2 per alloc+free) and, in the DEPLOYED path, does NOT
    /// attempt the `MALLOC_STATS_HTM_SITE` transaction (whose `run()` pays
    /// `current_test_mode` + `real_htm_supported` + fallback-telemetry on every call,
    /// and on the common TSX-less CPU always falls back to the lock anyway). Measured:
    /// `record_alloc+free` 25.4ns → the flat-combining HTM+snapshot machinery, >half of
    /// the malloc/free-vs-glibc gap. The optimistic HTM path is preserved verbatim
    /// under a forced HTM test mode so the HTM-site tests still exercise it; the lean
    /// path takes the SAME `combiner_lock`, so it stays correct vs concurrent snapshots.
    #[inline]
    fn record_mutation(&self, op: usize, size: usize, bin: usize) {
        if crate::htm_fast_path::htm_forced_mode_active_for_tests() {
            let _ = self.apply_op(op, size, bin);
            return;
        }
        let bin = bin.min(MALLOC_STATS_BIN_COUNT - 1);
        // Never wait: this is the path of slot-less (signal-handler / bootstrap)
        // allocations, whose own thread may hold the lock -- see `DeferredStats`.
        if self
            .combiner_lock
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            self.deferred.add(op, size, bin);
            return;
        }
        // SAFETY: `combiner_lock` is held exclusively for this mutation.
        unsafe {
            Self::apply_locked(&mut *self.state.get(), op, size, bin);
        }
        self.combiner_lock.store(false, Ordering::Release);
    }

    /// Copy the per-size-class histogram out under the combiner lock.
    ///
    /// WHY THIS EXISTS. `per_size_class` was WRITE-ONLY: incremented on every
    /// alloc, decremented on every free, merged across threads -- and read by
    /// nothing. It reached neither `MallocStatsSnapshot` nor `malloc_stats` nor
    /// `malloc_info`, so the allocator paid for it on every call and no caller
    /// could ever observe it.
    ///
    /// Meanwhile `malloc_info` emitted an EMPTY sizes block, where host glibc
    /// publishes one size element per occupied bin -- 24 of them on a live probe
    /// of this host's glibc 2.42. So fl was maintaining exactly the data it was
    /// failing to report.
    ///
    /// Reading it here retires both at once: the dead work becomes live
    /// functionality and the sizes divergence closes. Taken under the same
    /// `combiner_lock` as `record_mutation`, so a concurrent alloc cannot tear
    /// the array mid-copy.
    fn per_size_class_snapshot(&self) -> [usize; MALLOC_STATS_BIN_COUNT] {
        while self
            .combiner_lock
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            std::hint::spin_loop();
        }
        // SAFETY: `combiner_lock` is held exclusively for this read.
        let copy = unsafe {
            let state = &mut *self.state.get();
            self.deferred.drain_into(state);
            state.per_size_class
        };
        self.combiner_lock.store(false, Ordering::Release);
        copy
    }

    fn snapshot(&self) -> MallocStatsSnapshot {
        self.drain_deferred();
        self.apply_op(FC_OP_SNAPSHOT, 0, 0)
    }

    fn reset(&self) {
        while self
            .combiner_lock
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            std::hint::spin_loop();
        }

        // SAFETY: `combiner_lock` is held exclusively for this reset.
        unsafe {
            let state = &mut *self.state.get();
            // Discard deferred events along with the state they belong to.
            self.deferred.drain_into(state);
            *state = MallocStatsState::new();
        }

        self.combiner_lock.store(false, Ordering::Release);
    }
}

static GLOBAL_ALLOC_STATS: OnceLock<FlatCombiningStats> = OnceLock::new();

/// Holds the allocator's stats spin lock across `fork` (bd-rc0923-epic-eeuy4f.5).
/// Another thread holding it at the instant of the clone left it held forever
/// in the child, whose next malloc/free spun at 100% CPU. Acquire it
/// immediately before the clone and drop the guard immediately after, in the
/// parent and in the child, before anything else allocates or frees.
///
/// The native-fallback table's spin lock is held across the clone for the same
/// reason: a thread inside `fallback_insert_sized` at that instant left it held
/// in the child, whose next host-delegated allocation (posix_memalign in
/// fixture_fork_mt) spun forever -- found under load, 1 run in ~240, after the
/// host-fork change removed the more frequent arena-lock hang. The two locks
/// are never nested elsewhere (a malloc inserts into the table, then records
/// stats), so taking both here cannot deadlock.
struct NativeHostAllocForkGuard;

impl Drop for NativeHostAllocForkGuard {
    fn drop(&mut self) {
        release_host_allocator_native_thread_lock();
    }
}

pub(crate) struct MallocForkGuard {
    surviving_slot_addr: usize,
    stats: Option<&'static FlatCombiningStats>,
    _fallback_table: FallbackAllocTableGuard,
    _native_host_alloc: Option<NativeHostAllocForkGuard>,
}

pub(crate) fn malloc_fork_prepare() -> MallocForkGuard {
    let surviving_slot_addr =
        current_allocator_reentry_slot().map_or(0, |s| s as *const AllocatorReentrySlot as usize);
    let native_host_alloc = if NATIVE_THREAD_BACKEND.load(Ordering::Acquire) {
        acquire_host_allocator_native_thread_lock(0);
        Some(NativeHostAllocForkGuard)
    } else {
        None
    };
    let fallback_table = lock_fallback_alloc_table();
    let stats = GLOBAL_ALLOC_STATS.get();
    if let Some(stats) = stats {
        while stats
            .combiner_lock
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            std::hint::spin_loop();
        }
    }
    MallocForkGuard {
        surviving_slot_addr,
        stats,
        _fallback_table: fallback_table,
        _native_host_alloc: native_host_alloc,
    }
}

impl MallocForkGuard {
    /// Reset dead sibling threads' `AllocatorReentrySlot`s in a freshly forked
    /// child so recycled glibc TCBs (`stack_cache`) never inherit torn magazine
    /// pointers or stuck `allocator_depth` / `string_membrane_active` flags.
    ///
    /// # Safety
    /// Must only be called in the single surviving thread of a freshly forked child.
    pub(crate) unsafe fn adopt_in_fork_child(&self) {
        let surviving = self.surviving_slot_addr;
        let child_tid = raw_syscall::sys_gettid().max(1);
        if self._native_host_alloc.is_some() {
            HOST_ALLOCATOR_NATIVE_THREAD_OWNER_TID.store(child_tid, Ordering::Relaxed);
        } else {
            HOST_ALLOCATOR_NATIVE_THREAD_DEPTH.store(0, Ordering::Relaxed);
            HOST_ALLOCATOR_NATIVE_THREAD_OWNER_TID.store(0, Ordering::Release);
        }
        LAST_THREAD_CACHE.store(0, Ordering::Relaxed);
        for entry in &KEY_SLOT_DIR {
            entry.store(0, Ordering::Relaxed);
        }
        let mut surviving_slab_tid_slot: Option<&'static AllocatorReentrySlot> = None;
        for_each_claimed_slot(|slot| {
            let addr = slot as *const AllocatorReentrySlot as usize;
            if addr == surviving {
                let slot_tid = slot.tid.load(Ordering::Relaxed);
                if slot_tid > 0 {
                    if !std::ptr::eq(slot, &BOOTSTRAP_REENTRY_SLOT)
                        && reentry_slot_index(slot) >= REENTRY_COMPACT_GRANULE_SLOTS
                    {
                        surviving_slab_tid_slot = Some(slot);
                    } else {
                        slot.tid.store(child_tid, Ordering::Release);
                    }
                } else if slot_tid == KEY_CLAIMED_TID {
                    record_key_slot_dir(slot.thread_key.load(Ordering::Relaxed), slot);
                }
            } else {
                slot.native_guard_bits.store(0, Ordering::Relaxed);
                slot.allocator_depth.store(0, Ordering::Relaxed);
                slot.wide_io_depth.store(0, Ordering::Relaxed);
                slot.fallback_cache_index.store(0, Ordering::Relaxed);
                slot.in_fallback_table.store(false, Ordering::Relaxed);
                slot.st_stats_dirty.store(false, Ordering::Relaxed);
                slot.string_membrane_active.store(false, Ordering::Relaxed);
                #[cfg(feature = "owned-tls-cache")]
                slot.owned_validation_cache_ptr.store(0, Ordering::Relaxed);
                slot.foreign_page_epoch.store(0, Ordering::Relaxed);
                slot.foreign_page_0.store(0, Ordering::Relaxed);
                slot.foreign_page_1.store(0, Ordering::Relaxed);
                slot.last_fast_pcc_packed.store(0, Ordering::Relaxed);
                slot.signal_handler_sp.store(0, Ordering::Relaxed);
                slot.fast_pcc_decisions.store(0, Ordering::Relaxed);
                slot.mt_counts.reset_relaxed();
                // SAFETY: single-threaded fork child holds `combiner_lock` via `MallocForkGuard`,
                // and dead sibling threads no longer exist; zero torn MT deltas and magazines.
                unsafe {
                    *slot.mt_folded.get() = SlotMtFolded::new();
                    reset_arena_superblock_magazines_for_slot(reentry_slot_index(slot));
                    reset_hardened_quarantine_for_slot(reentry_slot_index(slot));
                    *slot.segment_local.get() = SegmentLocalState::new();
                }
                slot.thread_key.store(0, Ordering::Relaxed);
                slot.tid.store(0, Ordering::Release);
            }
        });
        if let Some(old_slot) = surviving_slab_tid_slot {
            // Re-home a surviving slab TID slot into `PRIMARY_REENTRY_SLOTS[0]`
            // (which was just cleared above) so `allocator_reentry_slot_for_tid(child_tid)`
            // finds it on its primary scan instead of hashing `child_tid` to a different
            // slab chain and allocating a duplicate slot.
            let dst = &PRIMARY_REENTRY_SLOTS[0];
            dst.thread_key.store(
                old_slot.thread_key.swap(0, Ordering::Relaxed),
                Ordering::Relaxed,
            );
            dst.allocator_depth.store(
                old_slot.allocator_depth.swap(0, Ordering::Relaxed),
                Ordering::Relaxed,
            );
            dst.signal_handler_sp.store(
                old_slot.signal_handler_sp.swap(0, Ordering::Relaxed),
                Ordering::Relaxed,
            );
            dst.st_stats_dirty.store(
                old_slot.st_stats_dirty.swap(false, Ordering::Relaxed),
                Ordering::Relaxed,
            );
            dst.native_guard_bits.store(
                old_slot.native_guard_bits.swap(0, Ordering::Relaxed),
                Ordering::Relaxed,
            );
            dst.in_fallback_table.store(
                old_slot.in_fallback_table.swap(false, Ordering::Relaxed),
                Ordering::Relaxed,
            );
            dst.string_membrane_active.store(
                old_slot
                    .string_membrane_active
                    .swap(false, Ordering::Relaxed),
                Ordering::Relaxed,
            );
            dst.last_fast_pcc_packed.store(
                old_slot.last_fast_pcc_packed.swap(0, Ordering::Relaxed),
                Ordering::Relaxed,
            );
            dst.wide_io_depth.store(
                old_slot.wide_io_depth.swap(0, Ordering::Relaxed),
                Ordering::Relaxed,
            );
            dst.fallback_cache_index.store(
                old_slot.fallback_cache_index.swap(0, Ordering::Relaxed),
                Ordering::Relaxed,
            );
            dst.fast_pcc_decisions.store(
                old_slot.fast_pcc_decisions.swap(0, Ordering::Relaxed),
                Ordering::Relaxed,
            );
            dst.mt_counts.move_relaxed_from(&old_slot.mt_counts);
            // SAFETY: single-threaded fork child holds `combiner_lock` via `MallocForkGuard`.
            unsafe {
                *dst.mt_folded.get() =
                    core::mem::replace(&mut *old_slot.mt_folded.get(), SlotMtFolded::new());
                reset_arena_superblock_magazines_for_slot(reentry_slot_index(old_slot));
                move_hardened_quarantine_for_slot(reentry_slot_index(old_slot), 0);
                *dst.segment_local.get() = core::mem::replace(
                    &mut *old_slot.segment_local.get(),
                    SegmentLocalState::new(),
                );
                (*dst.segment_local.get()).hardened_quarantine_ptr = 0;
            }
            dst.foreign_page_epoch.store(0, Ordering::Relaxed);
            old_slot.foreign_page_epoch.store(0, Ordering::Relaxed);
            note_slot_claimed_index(0);
            old_slot.tid.store(0, Ordering::Release);
            dst.tid.store(child_tid, Ordering::Release);
        }
        // The survivor keeps its private cache allocation, but cached bounds
        // must be re-established after adopting the child's allocator state.
        // This is a fixed-size atomic update, with no allocator or cache lock.
        #[cfg(feature = "owned-tls-cache")]
        frankenlibc_membrane::tls_cache::bump_tls_cache_epoch();
        #[cfg(not(test))]
        {
            let active_gates = crate::runtime_policy::reset_policy_reentry_in_fork_child()
                + crate::pthread_abi::reset_threading_policy_in_fork_child();
            let desired = compute_desired_strict_hot_mode();
            STRICT_HOT_MODE_STATE.store((active_gates << 2) | desired, Ordering::Release);
        }
    }
}

impl Drop for MallocForkGuard {
    fn drop(&mut self) {
        if let Some(stats) = self.stats {
            stats.combiner_lock.store(false, Ordering::Release);
        }
        // `_fallback_table` and `_native_host_alloc` release in declaration order after this.
    }
}

fn global_alloc_stats() -> Option<&'static FlatCombiningStats> {
    // Use get() not get_or_init() — OnceLock futex deadlocks during early init.
    // Stats are populated after prewarm. Before that, returns None (stats skipped).
    GLOBAL_ALLOC_STATS.get()
}

#[inline]
fn stats_bin_for_size(size: usize) -> usize {
    frankenlibc_core::malloc::size_class::bin_index(size.max(1)).min(MALLOC_STATS_BIN_COUNT - 1)
}

#[inline]
fn same_small_malloc_size_class(a: usize, b: usize) -> bool {
    let a_bin = frankenlibc_core::malloc::size_class::bin_index(a.max(1));
    let b_bin = frankenlibc_core::malloc::size_class::bin_index(b.max(1));
    a_bin < frankenlibc_core::malloc::size_class::NUM_SIZE_CLASSES && a_bin == b_bin
}

/// Per-slot multi-threaded stats counters, split into disjoint `malloc` vs `free`
/// monotonic streams so `free` + `malloc` pairs never contend on a store-to-load
/// forwarding dependency chain across shared net counters (`active_allocations`,
/// `live_bytes`, `per_size_class`, or `mt_unfolded_events`). Signed net deltas
/// are derived algebraically at fold time (`fold_slot_locked`).
struct SlotMtCounters {
    allocation_events: AtomicUsize,
    total_allocated: AtomicUsize,
    alloc_per_class: [AtomicUsize; MALLOC_STATS_BIN_COUNT],
    free_events: AtomicUsize,
    total_freed: AtomicUsize,
    free_per_class: [AtomicUsize; MALLOC_STATS_BIN_COUNT],
}

impl SlotMtCounters {
    const fn new() -> Self {
        Self {
            allocation_events: AtomicUsize::new(0),
            total_allocated: AtomicUsize::new(0),
            alloc_per_class: [const { AtomicUsize::new(0) }; MALLOC_STATS_BIN_COUNT],
            free_events: AtomicUsize::new(0),
            total_freed: AtomicUsize::new(0),
            free_per_class: [const { AtomicUsize::new(0) }; MALLOC_STATS_BIN_COUNT],
        }
    }

    fn reset_relaxed(&self) {
        self.allocation_events.store(0, Ordering::Relaxed);
        self.total_allocated.store(0, Ordering::Relaxed);
        for entry in &self.alloc_per_class {
            entry.store(0, Ordering::Relaxed);
        }
        self.free_events.store(0, Ordering::Relaxed);
        self.total_freed.store(0, Ordering::Relaxed);
        for entry in &self.free_per_class {
            entry.store(0, Ordering::Relaxed);
        }
    }

    fn move_relaxed_from(&self, src: &Self) {
        self.allocation_events.store(
            src.allocation_events.swap(0, Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.total_allocated.store(
            src.total_allocated.swap(0, Ordering::Relaxed),
            Ordering::Relaxed,
        );
        for (dst, s) in self.alloc_per_class.iter().zip(&src.alloc_per_class) {
            dst.store(s.swap(0, Ordering::Relaxed), Ordering::Relaxed);
        }
        self.free_events.store(
            src.free_events.swap(0, Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.total_freed.store(
            src.total_freed.swap(0, Ordering::Relaxed),
            Ordering::Relaxed,
        );
        for (dst, s) in self.free_per_class.iter().zip(&src.free_per_class) {
            dst.store(s.swap(0, Ordering::Relaxed), Ordering::Relaxed);
        }
    }
}

struct SlotMtFolded {
    allocation_events: usize,
    total_allocated: usize,
    alloc_per_class: [usize; MALLOC_STATS_BIN_COUNT],
    free_events: usize,
    total_freed: usize,
    free_per_class: [usize; MALLOC_STATS_BIN_COUNT],
}

impl SlotMtFolded {
    const fn new() -> Self {
        Self {
            allocation_events: 0,
            total_allocated: 0,
            alloc_per_class: [0; MALLOC_STATS_BIN_COUNT],
            free_events: 0,
            total_freed: 0,
            free_per_class: [0; MALLOC_STATS_BIN_COUNT],
        }
    }
}

/// Power-of-two allocation-event mask for periodic background combiner folds.
const MT_STATS_MERGE_MASK: usize = 65_535;

#[inline(always)]
fn record_slot_mt_stats(
    slot: &AllocatorReentrySlot,
    global: &FlatCombiningStats,
    op: usize,
    size: usize,
    bin: usize,
) {
    #[inline(always)]
    fn add(counter: &AtomicUsize, delta: usize) -> usize {
        let next = counter.load(Ordering::Relaxed).wrapping_add(delta);
        counter.store(next, Ordering::Relaxed);
        next
    }
    let c = &slot.mt_counts;
    match op {
        FC_OP_ALLOC => {
            let events = add(&c.allocation_events, 1);
            add(&c.total_allocated, size);
            add(&c.alloc_per_class[bin], 1);
            if (events & MT_STATS_MERGE_MASK) == 0 {
                fold_slot_mt_stats_on_threshold(slot, global);
            }
        }
        FC_OP_FREE => {
            let events = add(&c.free_events, 1);
            add(&c.total_freed, size);
            add(&c.free_per_class[bin], 1);
            if (events & MT_STATS_MERGE_MASK) == 0 {
                fold_slot_mt_stats_on_threshold(slot, global);
            }
        }
        _ => {}
    }
}

#[cold]
#[inline(never)]
fn fold_slot_mt_stats_on_threshold(slot: &AllocatorReentrySlot, global: &FlatCombiningStats) {
    // Never wait for the combiner here: if contended, keep counting locally until
    // the next `MT_STATS_MERGE_MASK` rollover or reader fold (`fold_all_slots`).
    let _ = global.try_fold_slot(slot);
}

/// Fold every thread's multi-threaded counters into `global`.
fn merge_all_slot_mt_stats(global: &FlatCombiningStats) {
    global.fold_all_slots();
}

/// Publish a thread's single-threaded-era stats accumulator into the global combiner.
///
/// # Safety
/// The caller must hold the allocator reentry guard for `slot` (exclusive access to `segment_local`).
#[inline(always)]
unsafe fn flush_slot_stats(slot: &AllocatorReentrySlot, global: &FlatCombiningStats) {
    if !slot.st_stats_dirty.load(Ordering::Relaxed) {
        return;
    }
    // SAFETY: caller holds the outer allocator reentry guard for `slot`.
    unsafe { flush_slot_stats_slow(slot, global) };
}

#[cold]
#[inline(never)]
unsafe fn flush_slot_stats_slow(slot: &AllocatorReentrySlot, global: &FlatCombiningStats) {
    slot.st_stats_dirty.store(false, Ordering::Relaxed);
    // SAFETY: exclusive per-thread access to `segment_local` per the contract above.
    let pending = unsafe { &mut (*slot.segment_local.get()).stats };
    global.merge_and_reset(pending);
}

/// Record one alloc/free into the malloc stats. `slot` is the caller's guard slot when the allocator
/// reentry guard is held (hot path), else `None` (bootstrap/reentrant/foreign — no exclusive slot
/// access), which routes to the global combiner. Single-threaded + guarded records accumulate
/// non-atomically in the slot, skipping the combiner-lock CAS.
#[inline]
fn record_stats(slot: Option<&AllocatorReentrySlot>, op: usize, size: usize) {
    record_stats_binned(slot, op, size, StatsBin::for_size(size));
}

/// A stats bin the allocator has ALREADY determined, passed in rather than recomputed.
///
/// The stats histogram is indexed by size class -- `MALLOC_STATS_BIN_COUNT` is
/// `NUM_SIZE_CLASSES + 1`, the classes plus one large-allocation bin -- so for any
/// segment-backed allocation the bin IS the class the object lives in, and the
/// allocator has that in hand at both ends:
///
///   alloc  `segment_allocate` computes `small_bin_index(requested)` (the class it
///          then allocates from, and `allocate_from_local_class` skips any slot whose
///          `class_index` differs, so no promotion to a larger class can occur).
///   free   `segment_free` reads `view.class_index` off the slot it is retiring.
///
/// Deriving the bin from `size` again therefore recomputes a value that is already
/// known, through a 2KB granule LUT, twice per malloc/free pair. Measured under
/// callgrind (see docs/NEGATIVE_EVIDENCE.md, 2026-08-16): `size_class::bin_index`
/// costs 22.0 instructions per pair and is reached ONLY from stats binning -- it
/// falls to zero when the stats accumulator is ablated, while `small_bin_index`
/// (the allocator's own call) is unchanged.
///
/// This is a newtype rather than a bare `usize` on purpose: `record_stats_binned`
/// takes an index that is trusted to be a real size class, and an ordinary `usize`
/// parameter would let a *size* be passed where a *bin* belongs -- silently writing
/// a 1024-byte allocation into whatever histogram slot index 1024 clamps to. The
/// only two constructors are the size-derived one and the allocator-derived one.
#[derive(Clone, Copy)]
struct StatsBin(usize);

impl StatsBin {
    /// Derive the bin from the allocation size. The general path, for callers that
    /// do not have a class in hand (host-fallback allocations, realloc bookkeeping,
    /// bootstrap).
    #[inline]
    fn for_size(size: usize) -> Self {
        Self(stats_bin_for_size(size))
    }

    /// Reuse a size-class index the allocator has already computed.
    ///
    /// Callers must pass a real size-class index, i.e. one obtained from
    /// `small_bin_index` or read from a segment view's `class_index`. Clamped on
    /// the way in regardless, so a wrong value can only mis-bin a statistic and
    /// can never index out of the histogram.
    #[inline]
    fn from_size_class(class_index: usize) -> Self {
        Self(class_index.min(MALLOC_STATS_BIN_COUNT - 1))
    }

    #[inline]
    fn get(self) -> usize {
        self.0
    }
}

#[inline(always)]
fn record_stats_binned(slot: Option<&AllocatorReentrySlot>, op: usize, size: usize, bin: StatsBin) {
    if size == 0 {
        return;
    }
    let Some(global) = global_alloc_stats() else {
        return;
    };
    let bin = bin.get();
    if let Some(slot) = slot {
        if !MULTI_THREADED.load(Ordering::Relaxed) {
            // SAFETY: guard held (caller passed its guard slot) + single-threaded => exclusive.
            let pending = unsafe { &mut (*slot.segment_local.get()).stats };
            // A FREE is representable in the slot-local DELTA only if every
            // field it decrements can absorb the decrement without saturating.
            // The accumulator is reset to zeros whenever it is flushed (reader
            // snapshot, MULTI_THREADED latch), so a free whose alloc's pending
            // delta was already published would saturate at zero and the
            // decrement would never reach the global state: the histogram
            // counted up and never down (bd-7ilguh: 36 allocs -> reader flush
            // -> 36 frees -> per-class population unchanged). When the delta
            // cannot represent the free, publish the pending delta first and
            // record the free against the global state, whose lifetime totals
            // absorb the decrement exactly.
            let free_representable_locally = pending.active_allocations > 0
                && pending.live_bytes >= size
                && pending.per_size_class[bin] > 0;
            if op != FC_OP_FREE || free_representable_locally {
                if !slot.st_stats_dirty.load(Ordering::Relaxed) {
                    slot.st_stats_dirty.store(true, Ordering::Relaxed);
                }
                FlatCombiningStats::apply_locked(pending, op, size, bin);
                return;
            }
            // SAFETY: guard held => exclusive access to this slot's stats.
            unsafe { flush_slot_stats(slot, global) };
            // Fall through: this free records against the global state.
        } else {
            // Multi-threaded: publish this slot's single-threaded-era pending once, then
            // accumulate in the slot's signed multi-threaded delta.
            // SAFETY: guard held => exclusive access to this slot's stats.
            unsafe { flush_slot_stats(slot, global) };
            // Forced-HTM test mode exercises the global combiner's transaction path.
            if !crate::htm_fast_path::htm_forced_mode_active_for_tests() {
                record_slot_mt_stats(slot, global, op, size, bin);
                return;
            }
        }
    }
    record_stats_global_slow(global, op, size, bin);
}

#[cold]
#[inline(never)]
fn record_stats_global_slow(global: &FlatCombiningStats, op: usize, size: usize, bin: usize) {
    if op == FC_OP_ALLOC {
        global.record_alloc(size, bin);
    } else {
        global.record_free(size, bin);
    }
}

#[inline(always)]
unsafe fn record_strict_fast_alloc_stats_and_finish(
    slot: &'static AllocatorReentrySlot,
    hot_mode: u8,
    user_base: usize,
    req: usize,
    class_index: usize,
) -> *mut c_void {
    if hot_mode == STRICT_HOT_MODE_ST {
        // SAFETY: caller holds `slot.allocator_depth` 0->1 and `STRICT_HOT_MODE_ST`
        // implies `!MULTI_THREADED`; tail-called out-of-line so MT stays compact on fall-through.
        return unsafe { finish_alloc_st_fast(slot, user_base, req, class_index) };
    }
    if slot.st_stats_dirty.load(Ordering::Relaxed) {
        // SAFETY: caller holds `slot.allocator_depth` 0->1; helper adopts and drops guard.
        return unsafe { finish_alloc_mt_dirty_st(slot, user_base, req, class_index) };
    }
    let c = &slot.mt_counts;
    let next_events = c.allocation_events.load(Ordering::Relaxed).wrapping_add(1);
    c.allocation_events.store(next_events, Ordering::Relaxed);
    c.total_allocated.store(
        c.total_allocated.load(Ordering::Relaxed).wrapping_add(req),
        Ordering::Relaxed,
    );
    c.alloc_per_class[class_index].store(
        c.alloc_per_class[class_index]
            .load(Ordering::Relaxed)
            .wrapping_add(1),
        Ordering::Relaxed,
    );
    if (next_events & MT_STATS_MERGE_MASK) == 0 {
        // SAFETY: caller holds `slot.allocator_depth` 0->1; helper adopts and drops guard.
        return unsafe { finish_alloc_mt_fold(slot, user_base) };
    }
    slot.allocator_depth.store(0, Ordering::Release);
    user_base as *mut c_void
}

#[inline(never)]
unsafe extern "C" fn finish_alloc_st_fast(
    slot_ptr: *const AllocatorReentrySlot,
    user_base: usize,
    req: usize,
    class_index: usize,
) -> *mut c_void {
    // SAFETY: caller holds `slot.allocator_depth` 0->1 and `STRICT_HOT_MODE_ST` implies `!MULTI_THREADED`.
    let slot = unsafe { &*slot_ptr };
    let pending = unsafe { &mut (*slot.segment_local.get()).stats };
    if !slot.st_stats_dirty.load(Ordering::Relaxed) {
        slot.st_stats_dirty.store(true, Ordering::Relaxed);
    }
    pending.allocation_events = pending.allocation_events.saturating_add(1);
    pending.total_allocated = pending.total_allocated.saturating_add(req);
    pending.active_allocations = pending.active_allocations.saturating_add(1);
    pending.live_bytes = pending.live_bytes.saturating_add(req);
    pending.peak_usage = pending.peak_usage.max(pending.live_bytes);
    pending.per_size_class[class_index] = pending.per_size_class[class_index].saturating_add(1);
    slot.allocator_depth.store(0, Ordering::Release);
    user_base as *mut c_void
}

#[cold]
#[inline(never)]
unsafe extern "C" fn finish_alloc_mt_dirty_st(
    slot_ptr: *const AllocatorReentrySlot,
    user_base: usize,
    req: usize,
    class_index: usize,
) -> *mut c_void {
    // SAFETY: caller transferred ownership of `slot.allocator_depth == 1`.
    let guard = AllocatorReentryGuard {
        slot: unsafe { &*slot_ptr },
    };
    unsafe { flush_slot_stats_if_global(guard.slot) };
    record_alloc_stats_binned(Some(guard.slot), req, class_index);
    user_base as *mut c_void
}

#[cold]
#[inline(never)]
unsafe extern "C" fn finish_alloc_mt_fold(
    slot_ptr: *const AllocatorReentrySlot,
    user_base: usize,
) -> *mut c_void {
    // SAFETY: caller transferred ownership of `slot.allocator_depth == 1`.
    let guard = AllocatorReentryGuard {
        slot: unsafe { &*slot_ptr },
    };
    fold_slot_mt_stats_if_global(guard.slot);
    user_base as *mut c_void
}

#[inline(always)]
unsafe fn record_strict_fast_free_stats_and_finish(
    slot: &'static AllocatorReentrySlot,
    hot_mode: u8,
    size: usize,
    class_index: usize,
) {
    debug_assert!(class_index < MALLOC_STATS_BIN_COUNT);
    if hot_mode == STRICT_HOT_MODE_ST {
        // SAFETY: caller holds `slot.allocator_depth` 0->1 and `STRICT_HOT_MODE_ST`
        // implies `!MULTI_THREADED`; tail-called out-of-line so MT stays compact on fall-through.
        unsafe { finish_free_st_fast(slot, size, class_index) };
        return;
    }
    if slot.st_stats_dirty.load(Ordering::Relaxed) {
        // SAFETY: caller holds `slot.allocator_depth` 0->1; helper adopts and drops guard.
        unsafe { finish_free_mt_dirty_st(slot, size, class_index) };
        return;
    }
    let c = &slot.mt_counts;
    let next_events = c.free_events.load(Ordering::Relaxed).wrapping_add(1);
    c.free_events.store(next_events, Ordering::Relaxed);
    c.total_freed.store(
        c.total_freed.load(Ordering::Relaxed).wrapping_add(size),
        Ordering::Relaxed,
    );
    c.free_per_class[class_index].store(
        c.free_per_class[class_index]
            .load(Ordering::Relaxed)
            .wrapping_add(1),
        Ordering::Relaxed,
    );
    if (next_events & MT_STATS_MERGE_MASK) == 0 {
        // SAFETY: caller holds `slot.allocator_depth` 0->1; helper adopts and drops guard.
        unsafe { finish_free_mt_fold(slot) };
        return;
    }
    slot.allocator_depth.store(0, Ordering::Release);
}

#[inline(never)]
unsafe extern "C" fn finish_free_st_fast(
    slot_ptr: *const AllocatorReentrySlot,
    size: usize,
    class_index: usize,
) {
    // SAFETY: caller holds `slot.allocator_depth` 0->1 and `STRICT_HOT_MODE_ST` implies `!MULTI_THREADED`.
    let slot = unsafe { &*slot_ptr };
    let pending = unsafe { &mut (*slot.segment_local.get()).stats };
    if pending.active_allocations > 0
        && pending.live_bytes >= size
        && pending.per_size_class[class_index] > 0
    {
        if !slot.st_stats_dirty.load(Ordering::Relaxed) {
            slot.st_stats_dirty.store(true, Ordering::Relaxed);
        }
        pending.free_events = pending.free_events.saturating_add(1);
        pending.total_freed = pending.total_freed.saturating_add(size);
        pending.active_allocations -= 1;
        pending.live_bytes -= size;
        pending.per_size_class[class_index] -= 1;
        slot.allocator_depth.store(0, Ordering::Release);
        return;
    }
    // SAFETY: caller holds `slot.allocator_depth` 0->1; helper adopts and drops guard.
    unsafe { finish_free_st_overflow(slot, size, class_index) };
}

#[cold]
#[inline(never)]
unsafe extern "C" fn finish_free_st_overflow(
    slot_ptr: *const AllocatorReentrySlot,
    size: usize,
    bin: usize,
) {
    // SAFETY: caller transferred ownership of `slot.allocator_depth == 1`.
    let guard = AllocatorReentryGuard {
        slot: unsafe { &*slot_ptr },
    };
    unsafe { flush_slot_stats_and_free_global(guard.slot, size, bin) };
}

#[cold]
#[inline(never)]
unsafe extern "C" fn finish_free_mt_dirty_st(
    slot_ptr: *const AllocatorReentrySlot,
    size: usize,
    bin: usize,
) {
    // SAFETY: caller transferred ownership of `slot.allocator_depth == 1`.
    let guard = AllocatorReentryGuard {
        slot: unsafe { &*slot_ptr },
    };
    unsafe { flush_slot_stats_if_global(guard.slot) };
    record_free_stats_binned(Some(guard.slot), size, bin);
}

#[cold]
#[inline(never)]
unsafe extern "C" fn finish_free_mt_fold(slot_ptr: *const AllocatorReentrySlot) {
    // SAFETY: caller transferred ownership of `slot.allocator_depth == 1`.
    let guard = AllocatorReentryGuard {
        slot: unsafe { &*slot_ptr },
    };
    fold_slot_mt_stats_if_global(guard.slot);
}

#[cold]
#[inline(never)]
unsafe fn flush_slot_stats_if_global(slot: &AllocatorReentrySlot) {
    if let Some(global) = global_alloc_stats() {
        // SAFETY: caller holds `slot.allocator_depth` 0->1.
        unsafe { flush_slot_stats_slow(slot, global) };
    }
}

#[cold]
#[inline(never)]
unsafe fn flush_slot_stats_and_free_global(slot: &AllocatorReentrySlot, size: usize, bin: usize) {
    if let Some(global) = global_alloc_stats() {
        // SAFETY: caller holds `slot.allocator_depth` 0->1.
        unsafe { flush_slot_stats(slot, global) };
        global.record_free(size, bin);
    }
}

#[cold]
#[inline(never)]
fn fold_slot_mt_stats_if_global(slot: &AllocatorReentrySlot) {
    if let Some(global) = global_alloc_stats() {
        fold_slot_mt_stats_on_threshold(slot, global);
    }
}

#[inline]
fn record_alloc_stats(slot: Option<&AllocatorReentrySlot>, size: usize) {
    record_stats(slot, FC_OP_ALLOC, size);
}

#[inline]
fn record_free_stats(slot: Option<&AllocatorReentrySlot>, size: usize) {
    record_stats(slot, FC_OP_FREE, size);
}

/// `record_alloc_stats` for a caller that already knows the size class.
#[inline(always)]
fn record_alloc_stats_binned(slot: Option<&AllocatorReentrySlot>, size: usize, class_index: usize) {
    record_stats_binned(
        slot,
        FC_OP_ALLOC,
        size,
        StatsBin::from_size_class(class_index),
    );
}

/// `record_free_stats` for a caller that already knows the size class.
#[inline(always)]
fn record_free_stats_binned(slot: Option<&AllocatorReentrySlot>, size: usize, class_index: usize) {
    record_stats_binned(
        slot,
        FC_OP_FREE,
        size,
        StatsBin::from_size_class(class_index),
    );
}

#[inline]
/// The live per-size-class counts, or all zeros before the stats exist.
///
/// Flushes this thread's single-threaded-era pending first, exactly as
/// [`snapshot_alloc_stats`] does, so a caller that has been allocating on the
/// lean slot-local path still sees its own work.
fn per_size_class_counts() -> [usize; MALLOC_STATS_BIN_COUNT] {
    if let Some(global) = global_alloc_stats() {
        merge_all_slot_mt_stats(global);
    }
    // Publish the calling thread's single-threaded-era pending first — a reader
    // that races its own allocations must see them (same contract as
    // `snapshot_alloc_stats`).
    if let Some(global) = global_alloc_stats()
        && let Some(guard) = enter_allocator_reentry_guard()
    {
        unsafe { flush_slot_stats(guard.slot, global) };
    }
    global_alloc_stats()
        .map(|g| g.per_size_class_snapshot())
        .unwrap_or([0; MALLOC_STATS_BIN_COUNT])
}

fn snapshot_alloc_stats() -> MallocStatsSnapshot {
    if let Some(global) = global_alloc_stats() {
        merge_all_slot_mt_stats(global);
    }
    // Publish the calling thread's single-threaded-era pending so the snapshot reflects it. The
    // allocator guard grants exclusive access to this thread's slot; skip if unavailable (reentrant).
    if let Some(global) = global_alloc_stats()
        && let Some(guard) = enter_allocator_reentry_guard()
    {
        // SAFETY: the guard grants exclusive access to `guard.slot.segment_local`.
        unsafe { flush_slot_stats(guard.slot, global) };
    }
    global_alloc_stats()
        .map(|s| s.snapshot())
        .unwrap_or_default()
}

fn sanitize_trace_component(component: &str) -> String {
    let sanitized: String = component
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.is_empty() {
        String::from("unknown")
    } else {
        sanitized
    }
}

/// Test hook (bd-7s4j33): render the stats JSONL from an explicit snapshot.
///
/// Exists so the schema test can live in `tests/malloc_abi_test.rs`, where it
/// actually runs. It takes the seven counters positionally rather than exposing
/// `MallocStatsSnapshot`, so the internal record stays private.
///
/// Order: allocation_events, free_events, total_allocated, total_freed,
/// active_allocations, live_bytes, peak_usage.
#[doc(hidden)]
#[must_use]
pub fn malloc_stats_snapshot_jsonl_for_tests(
    counters: [usize; 7],
    bead_id: &str,
    run_id: &str,
    mode: &str,
) -> String {
    export_alloc_stats_snapshot_jsonl_from_snapshot(
        MallocStatsSnapshot {
            allocation_events: counters[0],
            free_events: counters[1],
            total_allocated: counters[2],
            total_freed: counters[3],
            active_allocations: counters[4],
            live_bytes: counters[5],
            peak_usage: counters[6],
        },
        bead_id,
        run_id,
        mode,
    )
}

fn export_alloc_stats_snapshot_jsonl_from_snapshot(
    snapshot: MallocStatsSnapshot,
    bead_id: &str,
    run_id: &str,
    mode: &str,
) -> String {
    let bead = sanitize_trace_component(bead_id);
    let run = sanitize_trace_component(run_id);
    let mode = sanitize_trace_component(mode);
    let timestamp = now_utc_iso_like();
    let trace_id = format!("allocator::metrics::{bead}::{run}");
    let mut out = String::with_capacity(768);
    let _ = writeln!(
        &mut out,
        "{{\"timestamp\":\"{timestamp}\",\"trace_id\":\"{trace_id}\",\"bead_id\":\"{bead}\",\"scenario_id\":\"{run}\",\"decision_id\":0,\"schema_version\":\"{}\",\"level\":\"info\",\"event\":\"allocator_metrics_snapshot\",\"controller_id\":\"malloc_stats.v1\",\"mode\":\"{mode}\",\"api_family\":\"allocator\",\"symbol\":\"malloc::stats\",\"decision_path\":\"allocator::stats::snapshot\",\"decision_action\":\"observe\",\"outcome\":\"snapshot\",\"healing_action\":null,\"errno\":0,\"latency_ns\":0,\"allocations_total\":{},\"frees_total\":{},\"active_allocations\":{},\"bytes_allocated\":{},\"total_allocated_bytes\":{},\"total_freed_bytes\":{},\"peak_usage_bytes\":{},\"artifact_refs\":[\"crates/frankenlibc-abi/src/malloc_abi.rs\"]}}",
        MEMBRANE_SCHEMA_VERSION,
        snapshot.allocation_events,
        snapshot.free_events,
        snapshot.active_allocations,
        snapshot.live_bytes,
        snapshot.total_allocated,
        snapshot.total_freed,
        snapshot.peak_usage,
    );
    out
}

#[must_use]
/// `(segment_path_allocs, fallback_path_allocs, arena_ready)` — which malloc path
/// served the traffic, and whether the segment arena was ever mapped.
///
/// `arena_ready` is free to read and answers the coarse question on its own: a
/// zero `SEGMENT_ARENA_BASE` means no allocation could EVER have been
/// segment-backed, so the fallback path with its arena insert and spinlock served
/// everything, and bd-e0y02p's premise holds. A non-zero base makes the two
/// counters the deciding evidence.
///
/// Read this BEFORE building anything on bd-e0y02p. The two outcomes want
/// opposite work:
/// * segments hit and the ~133 ns gap persists -> the design is refuted by
///   construction; the cost is in framing, the membrane's decide/observe, or the
///   reentry guard, and a second slab would change nothing.
/// * segments not hit -> the slab already exists and is not being used, which is
///   a far cheaper fix than building another one.
pub fn segment_path_split() -> (usize, usize, bool) {
    (
        SEGMENT_PATH_ALLOCS.load(Ordering::Relaxed),
        FALLBACK_PATH_ALLOCS.load(Ordering::Relaxed),
        SEGMENT_ARENA_BASE.load(Ordering::Acquire) != 0,
    )
}

#[must_use]
/// `(segment, fallback, nonstrict, arena_ready)` — the FULL path split.
///
/// `malloc` has three mutually exclusive paths and `segment_path_split` only ever
/// covered one of them:
///   1. strict + proof-carried fast path — segment or fallback;
///   2. strict without the PCC fast path — segment or fallback, previously
///      UNCOUNTED;
///   3. non-strict — signal guard, `allocator_stage_context`, `decide`, the
///      membrane pipeline, `record_allocator_stage_outcome`, `observe`.
///
/// With only (1) instrumented, a run that took (2) or (3) reported
/// `segment=0 fallback=0`, and both bd-e0y02p probes turned that into
/// "segments never hit, premise HOLDS" — a conclusion drawn from an
/// uninstrumented branch. `segment + fallback + nonstrict` should now equal the
/// number of successful `malloc` calls; if it does not, the split is still
/// incomplete and no verdict should be read from it.
pub fn malloc_path_counters() -> (usize, usize, usize, bool) {
    (
        SEGMENT_PATH_ALLOCS.load(Ordering::Relaxed),
        FALLBACK_PATH_ALLOCS.load(Ordering::Relaxed),
        NONSTRICT_PATH_ALLOCS.load(Ordering::Relaxed),
        SEGMENT_ARENA_BASE.load(Ordering::Acquire) != 0,
    )
}

#[must_use]
/// `(segment, fallback, nonstrict, bootstrap)` — an EXHAUSTIVE split of `malloc`.
///
/// Every successful `malloc` increments exactly one of these four, so the sum is
/// the call count and `sum != calls` means the split is still incomplete. That
/// property is the point: bd-e0y02p's probes previously read a verdict off two
/// counters that covered one of five branches, so a run in which none of them
/// fired printed `segment_allocs=0` and was reported as "segments never hit,
/// premise HOLDS".
///
/// `bootstrap` is the pair of early returns at the top of `malloc` — reentry
/// guard unavailable, or bootstrap passthrough active — which hand the request
/// straight to the host allocator and never touch the arena, the size index or
/// the membrane at all.
pub fn malloc_path_counters_full() -> (usize, usize, usize, usize) {
    (
        SEGMENT_PATH_ALLOCS.load(Ordering::Relaxed),
        FALLBACK_PATH_ALLOCS.load(Ordering::Relaxed),
        NONSTRICT_PATH_ALLOCS.load(Ordering::Relaxed),
        BOOTSTRAP_PATH_ALLOCS.load(Ordering::Relaxed),
    )
}

pub fn export_alloc_stats_snapshot_jsonl(bead_id: &str, run_id: &str, mode: &str) -> String {
    export_alloc_stats_snapshot_jsonl_from_snapshot(snapshot_alloc_stats(), bead_id, run_id, mode)
}

// Native-fallback allocation tracking.
//
// Some bootstrap/reentrant paths intentionally allocate via native libc
// instead of the membrane arena. These pointers must later use native
// realloc/free semantics to preserve C behavior. A freed entry retains its
// exact key with a zero size: glibc's tcache normally returns that same key on
// the next allocation, so reinsertion can reactivate it at the matching probe
// instead of walking a tombstone chain under the table lock.
const FALLBACK_ALLOC_TABLE_SLOTS: usize = 262144;
const FALLBACK_SLOT_EMPTY: usize = 0;
const FALLBACK_SLOT_TOMBSTONE: usize = 1;

#[repr(C)]
struct FallbackAllocSlot {
    ptr: AtomicUsize,
    size: AtomicUsize,
}

const FALLBACK_TABLE_BYTES: usize =
    FALLBACK_ALLOC_TABLE_SLOTS * std::mem::size_of::<FallbackAllocSlot>();
static FALLBACK_TABLE_SLAB: DemandSlab<1> = DemandSlab::new(FALLBACK_TABLE_BYTES);

#[inline]
fn fallback_slot_if_ready(idx: usize) -> Option<&'static FallbackAllocSlot> {
    if idx >= FALLBACK_ALLOC_TABLE_SLOTS {
        return None;
    }
    let start = idx * std::mem::size_of::<FallbackAllocSlot>();
    let end = start + std::mem::size_of::<FallbackAllocSlot>();
    let base = FALLBACK_TABLE_SLAB.writable_base_if_ready(start, end)?;
    // SAFETY: `start..end` is verified writable and demand-zeroed (`ptr = EMPTY, size = 0`).
    Some(unsafe { &*((base + start) as *const FallbackAllocSlot) })
}

#[inline]
fn ensure_fallback_slot(idx: usize) -> Option<&'static FallbackAllocSlot> {
    if idx >= FALLBACK_ALLOC_TABLE_SLOTS {
        return None;
    }
    let start = idx * std::mem::size_of::<FallbackAllocSlot>();
    let end = start + std::mem::size_of::<FallbackAllocSlot>();
    let base = FALLBACK_TABLE_SLAB.ensure_writable(start, end)?;
    // SAFETY: `start..end` is promoted RW in our immortal demand-zero slab.
    Some(unsafe { &*((base + start) as *const FallbackAllocSlot) })
}
/// Reader-writer spin lock over the fallback table: the low bits count
/// readers, `FALLBACK_TABLE_WRITER` marks the exclusive holder and
/// `FALLBACK_TABLE_WRITER_WAITING` stops new readers so a writer (malloc /
/// free / realloc bookkeeping) cannot starve. Lookups only read: with one
/// exclusive lock, hardened mode's per-string-call `fallback_remaining` spun
/// behind other threads' lookups (75% of its samples on the spin `pause` in a
/// threaded GNU sort, bd-rc0923-epic-eeuy4f.9).
static FALLBACK_ALLOC_TABLE_LOCK: AtomicUsize = AtomicUsize::new(0);
const FALLBACK_TABLE_WRITER: usize = 1 << (usize::BITS - 1);
const FALLBACK_TABLE_WRITER_WAITING: usize = 1 << (usize::BITS - 2);
static FALLBACK_ALLOC_MIN_ADDR: AtomicUsize = AtomicUsize::new(usize::MAX);
static FALLBACK_ALLOC_MAX_ADDR: AtomicUsize = AtomicUsize::new(0);
const FALLBACK_CHUNK_SHIFT: usize = 16;
const FALLBACK_CHUNK_FILTER_WORDS: usize = 64;
static FALLBACK_CHUNK_FILTER: [AtomicU64; FALLBACK_CHUNK_FILTER_WORDS] =
    [const { AtomicU64::new(0) }; FALLBACK_CHUNK_FILTER_WORDS];

/// Seqlock word for lock-free lookups: odd while an exclusive holder may be
/// changing the table, bumped to the next even value when it is done.
static FALLBACK_ALLOC_TABLE_SEQ: AtomicUsize = AtomicUsize::new(0);

struct FallbackAllocTableGuard {
    slot: Option<&'static AllocatorReentrySlot>,
    shared: bool,
}

impl Drop for FallbackAllocTableGuard {
    fn drop(&mut self) {
        if self.shared {
            FALLBACK_ALLOC_TABLE_LOCK.fetch_sub(1, Ordering::Release);
        } else {
            FALLBACK_ALLOC_TABLE_SEQ.fetch_add(1, Ordering::Release);
            FALLBACK_ALLOC_TABLE_LOCK.store(0, Ordering::Release);
        }
        if let Some(slot) = self.slot {
            core::sync::atomic::compiler_fence(Ordering::SeqCst);
            slot.in_fallback_table.store(false, Ordering::Relaxed);
        }
    }
}

/// Mark this thread BEFORE waiting, so a signal handler that interrupts
/// anywhere from here to the release sees it (no window between acquiring and
/// marking).
fn mark_fallback_table_entry() -> Option<&'static AllocatorReentrySlot> {
    let slot = current_allocator_reentry_slot();
    if let Some(slot) = slot {
        slot.in_fallback_table.store(true, Ordering::Relaxed);
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
    slot
}

/// Exclusive access, for anything that changes the table.
fn lock_fallback_alloc_table() -> FallbackAllocTableGuard {
    let slot = mark_fallback_table_entry();
    loop {
        let state = FALLBACK_ALLOC_TABLE_LOCK.load(Ordering::Relaxed);
        if state & !FALLBACK_TABLE_WRITER_WAITING == 0 {
            // No readers, no writer: take it (this clears the waiting bit; a
            // still-waiting writer sets it again below).
            if FALLBACK_ALLOC_TABLE_LOCK
                .compare_exchange_weak(
                    state,
                    FALLBACK_TABLE_WRITER,
                    Ordering::Acquire,
                    Ordering::Relaxed,
                )
                .is_ok()
            {
                // Odd: lock-free readers retry until the release.
                FALLBACK_ALLOC_TABLE_SEQ.fetch_add(1, Ordering::Relaxed);
                core::sync::atomic::fence(Ordering::Release);
                return FallbackAllocTableGuard {
                    slot,
                    shared: false,
                };
            }
        } else if state & FALLBACK_TABLE_WRITER_WAITING == 0 {
            FALLBACK_ALLOC_TABLE_LOCK.fetch_or(FALLBACK_TABLE_WRITER_WAITING, Ordering::Relaxed);
        }
        std::hint::spin_loop();
    }
}

/// Shared access, for lookups that only read the table.
fn lock_fallback_alloc_table_shared() -> FallbackAllocTableGuard {
    let slot = mark_fallback_table_entry();
    loop {
        let state = FALLBACK_ALLOC_TABLE_LOCK.load(Ordering::Relaxed);
        if state & (FALLBACK_TABLE_WRITER | FALLBACK_TABLE_WRITER_WAITING) == 0
            && FALLBACK_ALLOC_TABLE_LOCK
                .compare_exchange_weak(state, state + 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
        {
            return FallbackAllocTableGuard { slot, shared: true };
        }
        std::hint::spin_loop();
    }
}

/// True when this reentrant allocator entry must not touch the fallback table
/// or the host allocator: this thread is inside (or about to enter) the table
/// lock, or is running a signal handler whose interrupted frame may hold the
/// table lock or a host allocator lock. Waiting for either would never end --
/// the holder is the frame we interrupted (bd-na6ede: hardened arena blocks come
/// from host memory tracked in this table, so both are held often). Callers use
/// the lock-free bump heap instead.
fn fallback_table_entered_on_this_thread() -> bool {
    current_allocator_reentry_slot().is_some_and(|slot| {
        slot.in_fallback_table.load(Ordering::Relaxed) || in_signal_handler(slot)
    })
}

#[inline]
fn fallback_key(ptr: *mut c_void) -> Option<usize> {
    let key = ptr as usize;
    if key <= FALLBACK_SLOT_TOMBSTONE {
        None
    } else {
        Some(key)
    }
}

/// Locality-preserving: host allocations are 16-byte aligned and mostly
/// contiguous, so neighbouring allocations share table pages (distinct keys
/// within a 4 MiB window never collide) and a tcache-reused key lands on its old
/// slot. A scattering hash touched ~260 distinct pages of each 2 MiB array during
/// startup, and every one of them is copied by every fork (bd-rc0923-epic-eeuy4f.25).
#[inline]
fn fallback_start_index(key: usize) -> usize {
    (key >> 4) % FALLBACK_ALLOC_TABLE_SLOTS
}

#[inline(always)]
fn fallback_chunk_bit(chunk: usize) -> (usize, u64) {
    let h = chunk.wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_right(26);
    let word = (h >> 6) & (FALLBACK_CHUNK_FILTER_WORDS - 1);
    let bit = 1u64 << (h & 63);
    (word, bit)
}

#[inline(always)]
fn fallback_chunk_may_contain(addr: usize) -> bool {
    let (word, bit) = fallback_chunk_bit(addr >> FALLBACK_CHUNK_SHIFT);
    FALLBACK_CHUNK_FILTER[word].load(Ordering::Relaxed) & bit != 0
}

#[inline]
fn publish_fallback_range(key: usize, size: usize) {
    let end = key.saturating_add(size.max(1));
    if key < FALLBACK_ALLOC_MIN_ADDR.load(Ordering::Acquire) {
        FALLBACK_ALLOC_MIN_ADDR.fetch_min(key, Ordering::AcqRel);
    }
    if end > FALLBACK_ALLOC_MAX_ADDR.load(Ordering::Acquire) {
        FALLBACK_ALLOC_MAX_ADDR.fetch_max(end, Ordering::AcqRel);
    }
    let first_chunk = key >> FALLBACK_CHUNK_SHIFT;
    let last_chunk = end.saturating_sub(1) >> FALLBACK_CHUNK_SHIFT;
    for chunk in first_chunk..=last_chunk {
        let (word, bit) = fallback_chunk_bit(chunk);
        if FALLBACK_CHUNK_FILTER[word].load(Ordering::Relaxed) & bit == 0 {
            FALLBACK_CHUNK_FILTER[word].fetch_or(bit, Ordering::Release);
            frankenlibc_membrane::page_oracle::bump_arena_mapping_epoch();
        }
    }
}

fn fallback_contains(ptr: *mut c_void) -> bool {
    let Some(key) = fallback_key(ptr) else {
        return false;
    };
    let _guard = lock_fallback_alloc_table_shared();
    let start = fallback_start_index(key);
    for i in 0..1024 {
        let idx = (start + i) % FALLBACK_ALLOC_TABLE_SLOTS;
        let Some(entry) = fallback_slot_if_ready(idx) else {
            return false;
        };
        let slot = entry.ptr.load(Ordering::Relaxed);
        if slot == key {
            return entry.size.load(Ordering::Relaxed) != 0;
        }
        if slot == FALLBACK_SLOT_EMPTY {
            return false;
        }
    }
    false
}

fn fallback_insert_sized_index(ptr: *mut c_void, size: usize) -> Option<usize> {
    if ptr.is_null() {
        return None;
    }
    let key = fallback_key(ptr)?;
    let _guard = lock_fallback_alloc_table();
    // SAFETY-OF-EXCLUSION: the table lock is held for the whole probe below.
    unsafe { fallback_insert_sized_index_unlocked(key, size) }
}

/// The probe-and-claim body of [`fallback_insert_sized_index`], WITHOUT taking
/// the table lock.
///
/// # Safety
///
/// The caller must guarantee exclusive access to the fallback table for the
/// duration of the call. Two conditions together are sufficient and are what
/// the single-threaded caller relies on:
///
/// * `!MULTI_THREADED` — no other thread exists to mutate the table. This is a
///   one-way latch set the first time a second distinct tid reaches the reentry
///   slot, so it cannot go stale in the unsafe direction.
/// * a held allocator reentry guard — `enter_native_reentry_guard_for_slot` is
///   a per-slot `fetch_or` on a bitmask, so a signal handler re-entering malloc
///   on this thread finds the bit set and takes a different path instead of
///   racing this probe.
///
/// `record_stats` already makes exactly this argument for the stats accumulator
/// ("guard held + single-threaded => exclusive"), so this is the established
/// precondition in this file rather than a new one.
///
/// The lock this elides is not protecting the individual words — the table is
/// built from atomics — but the multi-slot probe-then-claim sequence, which is
/// precisely what exclusivity already guarantees.
unsafe fn fallback_insert_sized_index_unlocked(key: usize, size: usize) -> Option<usize> {
    let start = fallback_start_index(key);
    // A retired key preserves the probe chain just like a traditional
    // tombstone, but does not describe a live allocation. Reusing the first
    // such slot bounds occupancy under workloads whose host allocator returns
    // many distinct addresses instead of immediately recycling a tcache key.
    let mut first_reusable: Option<usize> = None;
    for i in 0..1024 {
        let idx = (start + i) % FALLBACK_ALLOC_TABLE_SLOTS;
        let Some(entry) = fallback_slot_if_ready(idx) else {
            if let Some(reusable_idx) = first_reusable
                && let Some(reusable) = fallback_slot_if_ready(reusable_idx)
            {
                publish_fallback_range(key, size);
                reusable
                    .ptr
                    .store(FALLBACK_SLOT_TOMBSTONE, Ordering::Release);
                core::sync::atomic::fence(Ordering::Release);
                reusable.size.store(size, Ordering::Relaxed);
                reusable.ptr.store(key, Ordering::Release);
                return Some(reusable_idx);
            }
            let new_entry = ensure_fallback_slot(idx)?;
            publish_fallback_range(key, size);
            new_entry.size.store(size, Ordering::Relaxed);
            new_entry.ptr.store(key, Ordering::Release);
            return Some(idx);
        };
        let slot = entry.ptr.load(Ordering::Relaxed);
        if slot == key {
            // A zero-sized entry is a retired key, not a live allocation.
            // Reactivating the exact key preserves the table's uniqueness
            // invariant while avoiding a tombstone-chain scan on tcache reuse.
            if size != 0 {
                publish_fallback_range(key, size);
                entry.size.store(size, Ordering::Relaxed);
            }
            return Some(idx);
        }
        if slot == FALLBACK_SLOT_TOMBSTONE
            || (slot != FALLBACK_SLOT_EMPTY && entry.size.load(Ordering::Relaxed) == 0)
        {
            if first_reusable.is_none() {
                first_reusable = Some(idx);
            }
            continue;
        }
        if slot == FALLBACK_SLOT_EMPTY {
            if let Some(reusable_idx) = first_reusable
                && let Some(reusable) = fallback_slot_if_ready(reusable_idx)
            {
                publish_fallback_range(key, size);
                reusable
                    .ptr
                    .store(FALLBACK_SLOT_TOMBSTONE, Ordering::Release);
                core::sync::atomic::fence(Ordering::Release);
                reusable.size.store(size, Ordering::Relaxed);
                reusable.ptr.store(key, Ordering::Release);
                return Some(reusable_idx);
            }
            publish_fallback_range(key, size);
            entry.size.store(size, Ordering::Relaxed);
            entry.ptr.store(key, Ordering::Release);
            return Some(idx);
        }
    }

    if let Some(reusable_idx) = first_reusable
        && let Some(reusable) = fallback_slot_if_ready(reusable_idx)
    {
        publish_fallback_range(key, size);
        reusable
            .ptr
            .store(FALLBACK_SLOT_TOMBSTONE, Ordering::Release);
        core::sync::atomic::fence(Ordering::Release);
        reusable.size.store(size, Ordering::Relaxed);
        reusable.ptr.store(key, Ordering::Release);
        return Some(reusable_idx);
    }
    None
}

fn fallback_insert_sized(ptr: *mut c_void, size: usize) {
    let _ = fallback_insert_sized_index(ptr, size);
}

#[inline]
fn remember_fallback_cache(slot: &'static AllocatorReentrySlot, ptr: *mut c_void, idx: usize) {
    if fallback_key(ptr).is_none() {
        return;
    }
    slot.fallback_cache_index
        .store(idx.saturating_add(1), Ordering::Release);
}

#[inline]
fn clear_fallback_cache(slot: &'static AllocatorReentrySlot) {
    slot.fallback_cache_index.store(0, Ordering::Release);
}

fn fallback_insert_sized_for_slot(
    slot: &'static AllocatorReentrySlot,
    ptr: *mut c_void,
    size: usize,
) -> bool {
    // Single-threaded fast path, mirroring what `fallback_remove_sized_for_slot`
    // has always done on the free side. malloc took a global spin-CAS on EVERY
    // call while free skipped its lock in ST — an asymmetry recorded on
    // 2026-07-02 and left unfixed since. This closes it.
    //
    // Callers of THIS function hold a reentry guard by construction (malloc
    // passes `reentry_guard.slot`), and `is_process_single_threaded()` checks
    // both our `MULTI_THREADED` latch and host glibc's `__libc_single_threaded`,
    // so the two preconditions of `fallback_insert_sized_index_unlocked` are met.
    // The unguarded `fallback_insert_sized` entry point is deliberately NOT
    // changed: its callers cannot be shown to hold a guard. bd-65p87u.
    let indexed = if crate::glibc_internal_abi::is_process_single_threaded() {
        match fallback_key(ptr) {
            // SAFETY: guard held by the caller + process single-threaded => exclusive.
            // Mark `in_fallback_table` and bump `FALLBACK_ALLOC_TABLE_SEQ` across
            // the unlocked probe/update so lock-free readers (`fallback_size_lockfree`)
            // never observe an in-progress slot transition.
            Some(key) if !ptr.is_null() => {
                slot.in_fallback_table.store(true, Ordering::Release);
                core::sync::atomic::compiler_fence(Ordering::SeqCst);
                FALLBACK_ALLOC_TABLE_SEQ.fetch_add(1, Ordering::Relaxed);
                core::sync::atomic::fence(Ordering::Release);
                let res = unsafe { fallback_insert_sized_index_unlocked(key, size) };
                FALLBACK_ALLOC_TABLE_SEQ.fetch_add(1, Ordering::Release);
                core::sync::atomic::compiler_fence(Ordering::SeqCst);
                slot.in_fallback_table.store(false, Ordering::Release);
                res
            }
            _ => None,
        }
    } else {
        fallback_insert_sized_index(ptr, size)
    };
    if let Some(idx) = indexed {
        remember_fallback_cache(slot, ptr, idx);
        true
    } else {
        clear_fallback_cache(slot);
        false
    }
}

/// Publish provenance before a fresh fallback allocation can escape. Host
/// allocation and metadata commitment can fail independently: a tcache hit can
/// succeed even when RLIMIT_DATA denies the table's first writable page.
/// Returning that untracked pointer would make hardened free ignore it and
/// hardened realloc discard its contents as a foreign-pointer repair.
///
/// # Safety
/// `ptr` is null or a fresh, unexposed allocation from the native/bump backend.
/// A supplied slot is protected by the caller's allocator reentry guard.
#[inline]
unsafe fn register_fallback_allocation(
    slot: Option<&'static AllocatorReentrySlot>,
    ptr: *mut c_void,
    size: usize,
) -> *mut c_void {
    if ptr.is_null() {
        return ptr;
    }
    let registered = match slot {
        Some(slot) => fallback_insert_sized_for_slot(slot, ptr, size),
        None => fallback_insert_sized_index(ptr, size).is_some(),
    };
    if registered || is_bump_ptr(ptr) {
        // Bump allocations carry authoritative provenance in their own header
        // or live mapping registry. Their table row is only a secondary index.
        return ptr;
    }
    // SAFETY: the failed metadata publication left this fresh host allocation
    // private to us. Release it before reporting ENOMEM; free may change errno.
    unsafe {
        native_libc_free(ptr);
        set_abi_errno(ENOMEM as c_int);
    }
    std::ptr::null_mut()
}

/// Resize a host fallback transactionally where provenance is required for
/// later hardened operations. Host realloc may retire the old block before we
/// discover that its replacement cannot be indexed. Allocate and register first
/// so either failure leaves the old pointer, contents and table row intact.
/// The ordinary strict host-realloc fast path keeps its existing behavior.
///
/// # Safety
/// `ptr` is a live exact host allocation, `size` is nonzero, and the caller has
/// excluded segment/arena/bump ownership and signal/table-lock reentry.
unsafe fn realloc_tracked_fallback(ptr: *mut c_void, size: usize) -> *mut c_void {
    let tracked_size = fallback_size(ptr);
    if let Some(old_size) = tracked_size
        && size <= old_size
    {
        let updated = fallback_update_size(ptr, size);
        debug_assert!(updated, "live fallback row disappeared during realloc");
        return ptr;
    }
    // A host API can supply a valid block that did not cross public malloc.
    // Only use the native allocator's capacity after callers have established
    // this ownership class; an unavailable resolver must preserve the old block.
    let Some(old_size) = tracked_size.or_else(|| unsafe { native_libc_malloc_usable_size(ptr) })
    else {
        unsafe { set_abi_errno(ENOMEM as c_int) };
        return std::ptr::null_mut();
    };
    let out = unsafe { native_libc_malloc(size) };
    // SAFETY: out has not escaped, and ptr is still live and independently owned.
    let out = unsafe { register_fallback_allocation(None, out, size) };
    if out.is_null() {
        return out;
    }
    // SAFETY: old_size is trusted metadata or native allocator capacity; the
    // fresh replacement is disjoint and valid for size bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(ptr.cast::<u8>(), out.cast::<u8>(), old_size.min(size));
    }
    let _ = fallback_remove(ptr);
    // SAFETY: the replacement now owns the preserved prefix and its provenance.
    unsafe { native_libc_free(ptr) };
    out
}

fn fallback_remove(ptr: *mut c_void) -> bool {
    fallback_remove_sized(ptr).is_some()
}

fn fallback_remove_sized_for_slot(
    slot: &'static AllocatorReentrySlot,
    ptr: *mut c_void,
) -> Option<usize> {
    let key = fallback_key(ptr)?;
    if crate::glibc_internal_abi::is_process_single_threaded() {
        let cached = slot.fallback_cache_index.load(Ordering::Acquire);
        if let Some(cached_idx) = cached.checked_sub(1) {
            if let Some(entry) = fallback_slot_if_ready(cached_idx) {
                let slot_key = entry.ptr.load(Ordering::Acquire);
                if slot_key == key {
                    slot.in_fallback_table.store(true, Ordering::Release);
                    core::sync::atomic::compiler_fence(Ordering::SeqCst);
                    let size = entry.size.load(Ordering::Relaxed);
                    clear_fallback_cache(slot);
                    if size != 0 {
                        // Keep the key as an inactive marker. The next host tcache
                        // reuse can reactivate it without probing past a tombstone.
                        FALLBACK_ALLOC_TABLE_SEQ.fetch_add(1, Ordering::Relaxed);
                        core::sync::atomic::fence(Ordering::Release);
                        entry.size.store(0, Ordering::Release);
                        FALLBACK_ALLOC_TABLE_SEQ.fetch_add(1, Ordering::Release);
                        core::sync::atomic::compiler_fence(Ordering::SeqCst);
                        slot.in_fallback_table.store(false, Ordering::Release);
                        return Some(size);
                    }
                    core::sync::atomic::compiler_fence(Ordering::SeqCst);
                    slot.in_fallback_table.store(false, Ordering::Release);
                    return None;
                }
            }
            clear_fallback_cache(slot);
        }
    }
    fallback_remove_sized(ptr)
}

fn fallback_remove_sized(ptr: *mut c_void) -> Option<usize> {
    let key = fallback_key(ptr)?;
    let _guard = lock_fallback_alloc_table();
    let start = fallback_start_index(key);
    for i in 0..1024 {
        let idx = (start + i) % FALLBACK_ALLOC_TABLE_SLOTS;
        let entry = fallback_slot_if_ready(idx)?;
        let slot = entry.ptr.load(Ordering::Relaxed);
        if slot == key {
            let size = entry.size.load(Ordering::Relaxed);
            if size == 0 {
                return None;
            }
            // Retired keys are non-owning: all public lookup paths require a
            // non-zero size before treating the entry as live. Keeping the key
            // turns the common same-address host tcache reuse into a first-probe
            // reactivation rather than accumulating another tombstone.
            entry.size.store(0, Ordering::Release);
            return Some(size);
        }
        if slot == FALLBACK_SLOT_EMPTY {
            return None;
        }
    }
    None
}

/// Overwrite the tracked size of an already-present pointer in place, without the
/// tombstone-and-reprobe churn of a `fallback_remove_sized` + `fallback_insert_sized`
/// pair. Returns `false` (no-op) if the pointer is not currently tracked. Used by the
/// realloc path when `native_libc_realloc` returns the same pointer (in-place shrink):
/// the entry stays at its slot, only the size changes.
fn fallback_update_size(ptr: *mut c_void, new_size: usize) -> bool {
    let Some(key) = fallback_key(ptr) else {
        return false;
    };
    let _guard = lock_fallback_alloc_table();
    let start = fallback_start_index(key);
    for i in 0..1024 {
        let idx = (start + i) % FALLBACK_ALLOC_TABLE_SLOTS;
        let Some(entry) = fallback_slot_if_ready(idx) else {
            return false;
        };
        let slot = entry.ptr.load(Ordering::Relaxed);
        if slot == key {
            if entry.size.load(Ordering::Relaxed) == 0 {
                return false;
            }
            if new_size != 0 {
                publish_fallback_range(key, new_size);
                entry.size.store(new_size, Ordering::Relaxed);
            }
            return true;
        }
        if slot == FALLBACK_SLOT_EMPTY {
            return false;
        }
    }
    false
}

/// Bench-only: the pre-lever realloc fallback bookkeeping (tombstone-and-reinsert) so an
/// A/B can price it against the in-place update in the SAME binary.
#[doc(hidden)]
pub unsafe fn bench_fallback_remove_insert(ptr: *mut c_void, size: usize) {
    let _ = fallback_remove_sized(ptr);
    fallback_insert_sized(ptr, size);
}

/// Bench-only: the deployed in-place update.
#[doc(hidden)]
pub unsafe fn bench_fallback_update_size(ptr: *mut c_void, size: usize) -> bool {
    fallback_update_size(ptr, size)
}

fn fallback_size(ptr: *mut c_void) -> Option<usize> {
    let key = fallback_key(ptr)?;
    let _guard = lock_fallback_alloc_table_shared();
    let start = fallback_start_index(key);
    for i in 0..1024 {
        let idx = (start + i) % FALLBACK_ALLOC_TABLE_SLOTS;
        let entry = fallback_slot_if_ready(idx)?;
        let slot = entry.ptr.load(Ordering::Relaxed);
        if slot == key {
            let size = entry.size.load(Ordering::Relaxed);
            return (size != 0).then_some(size);
        }
        if slot == FALLBACK_SLOT_EMPTY {
            return None;
        }
    }
    None
}

/// Async-signal-safe, lock-free seqlock size lookup in `FALLBACK_ALLOC_TABLE`
/// for reentrant / signal-handler `realloc` calls. Never acquires
/// `FALLBACK_ALLOC_TABLE_LOCK` and immediately returns `None` if the current
/// thread was interrupted while holding the table lock.
fn fallback_size_lockfree(ptr: *mut c_void) -> Option<usize> {
    let key = fallback_key(ptr)?;
    if current_allocator_reentry_slot()
        .is_some_and(|slot| slot.in_fallback_table.load(Ordering::Acquire))
    {
        return None;
    }
    for _ in 0..4 {
        let before = FALLBACK_ALLOC_TABLE_SEQ.load(Ordering::Acquire);
        if before & 1 == 0 {
            let start = fallback_start_index(key);
            let mut found = None;
            for i in 0..1024 {
                let idx = (start + i) % FALLBACK_ALLOC_TABLE_SLOTS;
                let Some(entry) = fallback_slot_if_ready(idx) else {
                    break;
                };
                let slot = entry.ptr.load(Ordering::Acquire);
                if slot == key {
                    let size = entry.size.load(Ordering::Acquire);
                    found = (size != 0).then_some(size);
                    break;
                }
                if slot == FALLBACK_SLOT_EMPTY {
                    break;
                }
            }
            core::sync::atomic::fence(Ordering::Acquire);
            if FALLBACK_ALLOC_TABLE_SEQ.load(Ordering::Relaxed) == before {
                return found;
            }
        }
        core::hint::spin_loop();
    }
    None
}

/// Bench hook (swing-2 de-risking): the real FALLBACK size-table insert. Lets a
/// per-crate bench isolate the size-tracking cost that an inline header would replace.
#[doc(hidden)]
pub fn fallback_insert_sized_for_bench(ptr: *mut c_void, size: usize) {
    fallback_insert_sized(ptr, size);
}

/// Bench hook: the real FALLBACK size-table lookup (what `known_remaining` reads).
#[doc(hidden)]
pub fn fallback_size_for_bench(ptr: *mut c_void) -> Option<usize> {
    fallback_size(ptr)
}

/// Bench hook: the real FALLBACK size-table remove (what `free` runs).
#[doc(hidden)]
pub fn fallback_remove_sized_for_bench(ptr: *mut c_void) -> Option<usize> {
    fallback_remove_sized(ptr)
}

/// Bench hook (swing-2 framing de-risking): the real per-alloc / per-free stats
/// recorders (`record_alloc_stats` + `record_free_stats`) — the flat-combining +
/// HTM path that builds and discards a snapshot on every call.
#[doc(hidden)]
pub fn record_alloc_free_stats_for_bench(size: usize) {
    record_alloc_stats(None, size);
    record_free_stats(None, size);
}

/// Opaque bench handle wrapping the calling thread's reentry slot (the slot type is private).
#[doc(hidden)]
pub struct BenchSlotHandle(Option<&'static AllocatorReentrySlot>);

/// Bench hook: the calling thread's reentry slot, fetched ONCE by the bench so the record A/B prices
/// the slot-local update, not the slot lookup (the deployed path reuses the guard's slot).
#[doc(hidden)]
pub fn bench_current_reentry_slot() -> BenchSlotHandle {
    BenchSlotHandle(current_allocator_reentry_slot())
}

/// Bench hook: one alloc+free stats record pair with a pre-fetched slot (`Some` = deployed
/// single-threaded slot-local path; `None` = global combiner path).
///
/// # Safety
/// Single-threaded bench context: exclusive access to the slot's `segment_local`.
#[doc(hidden)]
pub unsafe fn record_alloc_free_stats_for_slot_bench(handle: &BenchSlotHandle, size: usize) {
    record_alloc_stats(handle.0, size);
    record_free_stats(handle.0, size);
}

/// Bench hook: the per-alloc reentry guard enter+exit (fs:[0] read + slot cache +
/// depth CAS + drop-reset) that every malloc/free pays.
#[doc(hidden)]
pub fn reentry_guard_enter_exit_for_bench() {
    let g = enter_allocator_reentry_guard();
    std::hint::black_box(&g);
    drop(g);
}

/// Bench hook A (OLD framing): the outer allocator reentry guard PLUS the native
/// reentry guard resolving the slot a SECOND time via `current_allocator_reentry_slot`
/// — exactly what `malloc`/`free` pay today (outer guard, then `native_libc_*` re-resolves).
#[doc(hidden)]
pub fn bench_malloc_guards_reresolve() {
    let g = enter_allocator_reentry_guard();
    if let Some(og) = g.as_ref() {
        let ng = enter_native_reentry_guard(NATIVE_REENTRY_MALLOC);
        std::hint::black_box(&ng);
        drop(ng);
        std::hint::black_box(og);
    }
    drop(g);
}

/// Bench hook B (NEW framing): same two guards, but the native guard REUSES the slot
/// already resolved by the outer guard (`enter_native_reentry_guard_for_slot`), skipping
/// the redundant second `current_allocator_reentry_slot` resolve.
#[doc(hidden)]
pub fn bench_malloc_guards_forslot() {
    let g = enter_allocator_reentry_guard();
    if let Some(og) = g.as_ref() {
        let ng = enter_native_reentry_guard_for_slot(og.slot, NATIVE_REENTRY_MALLOC);
        std::hint::black_box(&ng);
        drop(ng);
        std::hint::black_box(og);
    }
    drop(g);
}

/// Bench hook: the pre-fast-path deployed strict `free(NULL)` frame. `free(NULL)`
/// is a POSIX no-op, so the new exported path may return before this work; this
/// hook keeps the old frame measurable in-process without changing production
/// behavior.
#[doc(hidden)]
pub fn bench_free_null_old_strict_path() {
    let ptr = std::ptr::null_mut();
    let Some(reentry_guard) = enter_allocator_reentry_guard() else {
        // SAFETY: mirrors the old reentrant `free(NULL)` fallback.
        unsafe { bootstrap_free_passthrough(ptr) };
        return;
    };

    if allocator_bootstrap_passthrough_active() {
        // SAFETY: mirrors the old bootstrap `free(NULL)` fallback.
        unsafe { bootstrap_free_passthrough(ptr) };
        return;
    }

    if strict_allocator_host_path_active() {
        if let Some(size) = fallback_remove_sized_for_slot(reentry_guard.slot, ptr) {
            // SAFETY: unreachable for null, but retained to keep the old frame exact.
            unsafe { native_libc_free_with_slot(reentry_guard.slot, ptr) };
            record_free_stats(Some(reentry_guard.slot), size);
            return;
        }
        if !check_ownership(ptr as usize) {
            // SAFETY: old strict path delegated unknown/null pointers to host free.
            unsafe { native_libc_free_with_slot(reentry_guard.slot, ptr) };
        }
    }
}

/// Bench-only ORIG arm for the aligned-allocator strict fast-path lever: the FULL pre-lever
/// `posix_memalign` body (reentry guard + `entrypoint_scope` + `decide` + hardened-membrane
/// arena `pipeline.allocate_aligned` — SipHash fingerprint + canary + generational arena — +
/// `observe`) that strict-mode posix_memalign/aligned_alloc/memalign fell through to. Replicates
/// the exact old call boundary so the returned pointer is freed by the exported `free` identically
/// to the pre-lever deployment. Falls back to `native_libc_memalign` when the pipeline is not yet
/// installed, mirroring the old `None` arm.
#[doc(hidden)]
pub fn bench_aligned_arena_alloc(alignment: usize, size: usize) -> *mut c_void {
    let Some(reentry_guard) = enter_allocator_reentry_guard() else {
        // SAFETY: reentrant fallback mirrors the old bootstrap path.
        let mut p: *mut c_void = std::ptr::null_mut();
        let rc = unsafe { native_libc_posix_memalign(&mut p, alignment, size) };
        return if rc == 0 { p } else { std::ptr::null_mut() };
    };
    if allocator_bootstrap_passthrough_active() {
        let mut p: *mut c_void = std::ptr::null_mut();
        let rc = unsafe { native_libc_posix_memalign(&mut p, alignment, size) };
        if rc == 0 && !p.is_null() {
            fallback_insert_sized(p, size.max(1));
            return p;
        }
        return std::ptr::null_mut();
    }
    let _trace_scope = runtime_policy::entrypoint_scope("posix_memalign");
    let req = size.max(1);
    let (_, decision) = runtime_policy::decide(ApiFamily::Allocator, req, req, true, false, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        return std::ptr::null_mut();
    }
    let out: *mut c_void = match crate::membrane_state::try_global_pipeline() {
        Some(pipeline) => match pipeline.allocate_aligned(req, alignment) {
            Some(ptr) => ptr.cast(),
            None => host_alloc_result(std::ptr::null_mut()),
        },
        None => {
            // SAFETY: reentrant bootstrap falls back to the host aligned allocator.
            let ptr = unsafe { native_libc_memalign(alignment, req) };
            if !ptr.is_null() {
                fallback_insert_sized(ptr, req);
            }
            ptr
        }
    };
    if !out.is_null() {
        record_alloc_stats(Some(reentry_guard.slot), req);
    }
    runtime_policy::observe(
        ApiFamily::Allocator,
        decision.profile,
        runtime_policy::scaled_cost(10, req),
        out.is_null(),
    );
    out
}

/// Bench-only CAND arm: the deployed strict-mode aligned allocation the lever routes to —
/// host aligned allocator + fallback-table size tracking. Freeable via the exported `free`.
#[doc(hidden)]
pub fn bench_aligned_strict_host_alloc(alignment: usize, size: usize) -> *mut c_void {
    let mut p: *mut c_void = std::ptr::null_mut();
    // Exercise the FULL deployed strict `posix_memalign` (guard + strict host branch +
    // `fallback_insert_sized_for_slot` cached tracking) so the CAND arm is the real lever path.
    // SAFETY: standard posix_memalign contract; freeable through the exported `free`.
    let rc = unsafe { posix_memalign(&mut p, alignment, size) };
    if rc == 0 { p } else { std::ptr::null_mut() }
}

/// Bench-only retained copy of the deployed strict malloc path immediately
/// before the segment heap lever.  It preserves the original call boundary,
/// runtime-policy framing, host allocation, fallback-table insertion, and
/// statistics update so `malloc_st_probe` can run an honest in-process ORIG arm.
#[doc(hidden)]
pub unsafe extern "C" fn bench_malloc_orig_strict_path(size: usize) -> *mut c_void {
    let Some(reentry_guard) = enter_allocator_reentry_guard() else {
        return unsafe { bootstrap_malloc_passthrough(size) };
    };
    if allocator_bootstrap_passthrough_active() {
        return unsafe { bootstrap_malloc_passthrough(size) };
    }

    let req = size.max(1);
    let _trace_scope = runtime_policy::entrypoint_scope("malloc");
    if strict_allocator_host_path_active() {
        if cfg!(not(test))
            && runtime_policy::is_runtime_ready()
            && runtime_policy::proof_carried_fast_path_active(
                ApiFamily::Allocator,
                req,
                true,
                false,
            )
        {
            let (_, decision) =
                runtime_policy::decide(ApiFamily::Allocator, req, req, true, false, 0);
            let out = unsafe { native_libc_malloc(req) };
            if !out.is_null() {
                fallback_insert_sized_for_slot(reentry_guard.slot, out, req);
                record_alloc_stats(Some(reentry_guard.slot), req);
            }
            runtime_policy::observe(
                ApiFamily::Allocator,
                decision.profile,
                runtime_policy::scaled_cost(8, req),
                out.is_null(),
            );
            return out;
        }
        let out = unsafe { native_libc_malloc(req) };
        if !out.is_null() {
            fallback_insert_sized_for_slot(reentry_guard.slot, out, req);
            record_alloc_stats(Some(reentry_guard.slot), req);
        }
        return out;
    }
    unsafe { malloc(size) }
}

/// Bench-only retained copy of the pre-segment strict free path paired with
/// [`bench_malloc_orig_strict_path`].
#[doc(hidden)]
pub unsafe extern "C" fn bench_free_orig_strict_path(ptr: *mut c_void) {
    if ptr.is_null() && runtime_policy::strict_passthrough_active() {
        return;
    }
    let Some(reentry_guard) = enter_allocator_reentry_guard() else {
        unsafe { bootstrap_free_passthrough(ptr) };
        return;
    };
    if allocator_bootstrap_passthrough_active() {
        unsafe { bootstrap_free_passthrough(ptr) };
        return;
    }
    if bump_mmap_record(ptr).is_some() {
        // Retire the size row while this mapping still owns its address. After
        // munmap, another thread may immediately publish a new allocation there.
        let _ = fallback_remove(ptr);
        // SAFETY: exact registry membership established ownership above. A
        // failed munmap retains the record and must never fall through to glibc.
        let _ = unsafe { bump_mmap_release(ptr) };
        return;
    }
    if try_recycle_static_bump_ptr(ptr) {
        let _ = fallback_remove(ptr);
        return;
    }
    if strict_allocator_host_path_active() {
        if let Some(size) = fallback_remove_sized_for_slot(reentry_guard.slot, ptr) {
            unsafe { native_libc_free_host_only(reentry_guard.slot, ptr) };
            record_free_stats(Some(reentry_guard.slot), size);
            return;
        }
        if !check_ownership(ptr as usize) {
            unsafe { native_libc_free_host_only(reentry_guard.slot, ptr) };
            return;
        }
    }
    unsafe { free(ptr) }
}

fn fallback_size_for_slot(slot: &'static AllocatorReentrySlot, ptr: *mut c_void) -> Option<usize> {
    let key = fallback_key(ptr)?;
    if !MULTI_THREADED.load(Ordering::Relaxed) {
        let cached = slot.fallback_cache_index.load(Ordering::Acquire);
        if let Some(cached_idx) = cached.checked_sub(1) {
            if let Some(entry) = fallback_slot_if_ready(cached_idx) {
                let slot_key = entry.ptr.load(Ordering::Acquire);
                if slot_key == key {
                    let size = entry.size.load(Ordering::Relaxed);
                    return (size != 0).then_some(size);
                }
            }
            clear_fallback_cache(slot);
        }
    }
    fallback_size(ptr)
}

#[inline(never)]
fn fallback_remaining(addr: usize) -> Option<usize> {
    if addr <= FALLBACK_SLOT_TOMBSTONE {
        return None;
    }
    let min_addr = FALLBACK_ALLOC_MIN_ADDR.load(Ordering::Acquire);
    let max_addr = FALLBACK_ALLOC_MAX_ADDR.load(Ordering::Acquire);
    if addr < min_addr || addr >= max_addr {
        return None;
    }
    // Fast path: use hash-based probing (up to 1024 slots) instead of full scan.
    // This is O(1) amortized instead of O(262144), at the cost of potentially
    // missing interior pointers that hash to a different slot. For exact-start
    // pointers (the common case), this finds the allocation immediately.
    //
    // Bounded at 64 probes. The index is locality-preserving, so around any
    // heap address the table is densely occupied and a miss (interior pointer:
    // its allocation's base sits BEHIND `start`, never reached by a forward
    // probe) rarely meets an empty slot; with 1024 probes under the table
    // lock this was 39% of hardened `sort` at 60k lines
    // (bd-rc0923-epic-eeuy4f.9). An exact start sits at or right after its home
    // slot; a lookup that misses reports no bound, as before.
    if fallback_table_entered_on_this_thread() {
        // A signal handler (or the table holder itself): never wait on the
        // table lock the interrupted frame may hold (bd-na6ede). No bound.
        return None;
    }
    // Lock-free first (seqlock): this runs on every hardened string call, and
    // any shared lock word bounces between threads that only read. A snapshot
    // taken while no writer was active, and still current after the probe, is
    // consistent; a writer in progress or in between means retry.
    for _ in 0..4 {
        let before = FALLBACK_ALLOC_TABLE_SEQ.load(Ordering::Acquire);
        if before & 1 == 0 {
            let found = fallback_remaining_probe(addr);
            core::sync::atomic::fence(Ordering::Acquire);
            if FALLBACK_ALLOC_TABLE_SEQ.load(Ordering::Relaxed) == before {
                return found;
            }
        }
        std::hint::spin_loop();
    }
    let _guard = lock_fallback_alloc_table_shared();
    fallback_remaining_probe(addr)
}

/// The bounded probe behind [`fallback_remaining`]; the caller provides
/// consistency (a seqlock snapshot or the shared lock).
fn fallback_remaining_probe(addr: usize) -> Option<usize> {
    let start = fallback_start_index(addr);
    for i in 0..64 {
        let idx = (start + i) % FALLBACK_ALLOC_TABLE_SLOTS;
        let entry = fallback_slot_if_ready(idx)?;
        let base = entry.ptr.load(Ordering::Relaxed);
        if base == FALLBACK_SLOT_EMPTY {
            // No more entries in this probe sequence
            return None;
        }
        if base <= FALLBACK_SLOT_TOMBSTONE {
            continue;
        }
        let size = entry.size.load(Ordering::Relaxed);
        if size == 0 {
            continue;
        }
        let Some(end) = base.checked_add(size) else {
            continue;
        };
        if base <= addr && addr < end {
            return Some(end - addr);
        }
    }
    None
}

#[must_use]
pub(crate) fn in_allocator_reentry_context() -> bool {
    current_allocator_reentry_slot()
        .map(|slot| slot.allocator_depth.load(Ordering::Acquire) > 0)
        .unwrap_or(true)
}

/// Borrow the current thread's validation-cache mirror without compiler TLS.
///
/// Hosted and `CLONE_SETTLS` threads own distinct hardware thread pointers, so
/// the existing allocator directory resolves their immortal mirror in constant
/// time with no `gettid` call. A raw clone sharing its creator's TCB must keep
/// the uncached fallback; no pointer-only lookup can distinguish those owners.
/// The mirror is unavailable in allocator reentry and signal handlers, where
/// cold cache initialization or an interrupted mutable borrow is inadmissible.
#[cfg(feature = "owned-tls-cache")]
#[inline]
pub(crate) fn validation_cache_slot() -> Option<&'static AtomicUsize> {
    if native_thread_backend_active()
        || frankenlibc_membrane::tls_cache::native_threads_may_share_compiler_tls()
    {
        return None;
    }
    let slot = current_allocator_reentry_slot()?;
    if slot.allocator_depth.load(Ordering::Acquire) != 0 || in_signal_handler(slot) {
        return None;
    }
    Some(&slot.owned_validation_cache_ptr)
}

/// Thread-owned state retained for the lifetime of a string membrane guard.
#[derive(Clone, Copy)]
pub(crate) struct StringMembraneSlot(&'static AllocatorReentrySlot);

impl StringMembraneSlot {
    #[inline(always)]
    pub(crate) fn active_flag(self) -> &'static AtomicBool {
        &self.0.string_membrane_active
    }

    #[inline(always)]
    pub(crate) fn tls_cache_ptr_slot(self) -> &'static AtomicUsize {
        #[cfg(feature = "owned-tls-cache")]
        {
            &self.0.owned_validation_cache_ptr
        }
        #[cfg(not(feature = "owned-tls-cache"))]
        {
            &self.0.tls_cache_ptr
        }
    }

    #[inline(always)]
    pub(crate) fn record_fast_pcc_decision(self, packed: u16) {
        let next = self
            .0
            .fast_pcc_decisions
            .load(Ordering::Relaxed)
            .wrapping_add(1);
        self.0.fast_pcc_decisions.store(next, Ordering::Relaxed);
        self.0.last_fast_pcc_packed.store(packed, Ordering::Relaxed);
    }
}

/// Resolves the current thread's reentry slot, verifies that this thread
/// is not in allocator reentry or a signal handler, and returns its per-slot
/// handle in a single slot lookup.
#[inline(always)]
pub(crate) fn try_string_membrane_slot() -> Option<StringMembraneSlot> {
    let slot = current_allocator_reentry_slot()?;
    if slot.allocator_depth.load(Ordering::Acquire) > 0 || in_signal_handler(slot) {
        return None;
    }
    Some(StringMembraneSlot(slot))
}

/// Returns true when the calling thread is inside a `StringMemory` membrane scope
/// or `ValidationPipeline` check, used by `runtime_policy` so internal heal-log
/// `malloc`/`free` calls do not overwrite the caller's recorded explainability.
#[inline]
#[must_use]
pub(crate) fn in_string_membrane_or_validation_now() -> bool {
    if frankenlibc_membrane::ptr_validator::in_validation_context() {
        return true;
    }
    if let Some(slot) = current_allocator_reentry_slot()
        && slot.string_membrane_active.load(Ordering::Relaxed)
    {
        return true;
    }
    false
}

/// Clear `signal_handler_sp` and per-thread fast-PCC explainability on thread exit
/// so a recycled TCB (`stack_cache`) never inherits stale stack-pointer state.
#[inline]
pub(crate) fn clear_current_thread_exit_slot_state() {
    frankenlibc_membrane::tls_cache::retire_owned_tls_cache_for_current_thread();
    if let Some(slot) = current_allocator_reentry_slot() {
        slot.signal_handler_sp.store(0, Ordering::Relaxed);
        slot.last_fast_pcc_packed.store(0, Ordering::Relaxed);
        slot.wide_io_depth.store(0, Ordering::Relaxed);
        slot.string_membrane_active.store(false, Ordering::Relaxed);
        slot.tls_cache_ptr.store(0, Ordering::Release);
        #[cfg(feature = "owned-tls-cache")]
        slot.owned_validation_cache_ptr.store(0, Ordering::Release);
        if let Some(key) = current_thread_key() {
            let _ = KEY_SLOT_DIR[key_slot_dir_index(key)].compare_exchange(
                slot as *const AllocatorReentrySlot as usize,
                0,
                Ordering::Release,
                Ordering::Relaxed,
            );
        }
    }
}

#[inline(always)]
pub(crate) fn set_current_thread_fast_pcc_packed(packed: u16) -> bool {
    let Some(slot) = current_allocator_reentry_slot() else {
        return false;
    };
    if slot.last_fast_pcc_packed.load(Ordering::Relaxed) != packed {
        slot.last_fast_pcc_packed.store(packed, Ordering::Relaxed);
    }
    true
}

#[inline(always)]
pub(crate) fn record_current_thread_fast_pcc_decision(packed: u16) -> bool {
    let Some(slot) = current_allocator_reentry_slot() else {
        return false;
    };
    let next = slot
        .fast_pcc_decisions
        .load(Ordering::Relaxed)
        .wrapping_add(1);
    slot.fast_pcc_decisions.store(next, Ordering::Relaxed);
    if slot.last_fast_pcc_packed.load(Ordering::Relaxed) != packed {
        slot.last_fast_pcc_packed.store(packed, Ordering::Relaxed);
    }
    true
}

pub(crate) fn sum_claimed_slot_fast_pcc_decisions() -> u64 {
    let mut total = 0u64;
    for_each_claimed_slot(|slot| {
        total = total.wrapping_add(slot.fast_pcc_decisions.load(Ordering::Relaxed));
    });
    total
}

#[inline]
#[must_use]
pub(crate) fn peek_current_thread_fast_pcc_packed() -> u16 {
    current_allocator_reentry_slot()
        .map_or(0, |slot| slot.last_fast_pcc_packed.load(Ordering::Relaxed))
}

#[inline]
pub(crate) fn take_current_thread_fast_pcc_packed() -> u16 {
    current_allocator_reentry_slot().map_or(0, |slot| {
        slot.last_fast_pcc_packed.swap(0, Ordering::Relaxed)
    })
}

struct AllocatorReentryGuard {
    slot: &'static AllocatorReentrySlot,
}

impl Drop for AllocatorReentryGuard {
    fn drop(&mut self) {
        // This guard is constructed only by the successful 0 -> 1 CAS in
        // `enter_allocator_reentry_guard`. Reentrant callers can observe the
        // occupied slot, but their failed CAS never mutates the depth, so the
        // owner always releases exactly depth 1. Avoid a second atomic load on
        // every malloc/free exit in the hot path.
        self.slot.allocator_depth.store(0, Ordering::Release);
    }
}

#[inline(always)]
fn enter_allocator_reentry_guard_with_state() -> (Option<AllocatorReentryGuard>, bool, bool) {
    let Some(slot) = current_allocator_reentry_slot() else {
        return (None, false, false);
    };
    if in_signal_handler(slot) {
        return (None, false, false);
    }
    let Ok(_) = slot
        .allocator_depth
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
    else {
        return (None, false, false);
    };
    let guard = AllocatorReentryGuard { slot };

    // Creating a fresh owned runtime-policy slot allocates while its mutex is
    // held. Both the policy-reentry query below and hardened trace setup would
    // lock that same cache again. Use the tracked internal allocation path,
    // but only for the owning thread; ordinary contenders retain their policy.
    if runtime_policy::runtime_policy_tls_reentry_active() {
        return (None, false, false);
    }

    let runtime_ready = runtime_policy::is_runtime_ready();
    if !runtime_ready {
        return (Some(guard), false, true);
    }

    if runtime_policy::in_policy_reentry_context() {
        return (None, true, false);
    }
    if !crate::pthread_abi::pthread_tls_access_active()
        && crate::pthread_abi::in_threading_policy_context()
    {
        return (None, true, false);
    }
    let strict_host_path = strict_allocator_host_path_active();
    // Hardened: an allocation made while this thread is inside membrane
    // pointer validation -- typically a signal handler that interrupted a
    // memcpy/strlen check -- must not enter the membrane allocator, whose
    // arena shard / page-oracle locks the interrupted frame may hold:
    // waiting on them never ends (bd-na6ede). Take the reentrant path.
    // (Only per-thread depth answers this; the owned-TLS lane's depth is
    // process-wide.)
    #[cfg(not(feature = "owned-tls-cache"))]
    if !strict_host_path && frankenlibc_membrane::ptr_validator::in_validation_context() {
        return (None, true, false);
    }
    (Some(guard), true, strict_host_path)
}

#[inline(always)]
fn enter_allocator_reentry_guard() -> Option<AllocatorReentryGuard> {
    enter_allocator_reentry_guard_with_state().0
}

/// Test hook: force allocator entrypoints down the reentrant fallback path and
/// return the previous depth so callers can restore it afterwards.
#[doc(hidden)]
pub fn malloc_swap_reentry_depth_for_tests(depth: u32) -> u32 {
    current_allocator_reentry_slot()
        .map(|slot| slot.allocator_depth.swap(depth, Ordering::AcqRel))
        .unwrap_or(0)
}

/// Test hook: restore allocator reentry depth after
/// [`malloc_swap_reentry_depth_for_tests`].
#[doc(hidden)]
pub fn malloc_restore_reentry_depth_for_tests(previous: u32) {
    if let Some(slot) = current_allocator_reentry_slot() {
        slot.allocator_depth.store(previous, Ordering::Release);
    }
}

/// Test hook (bd-35hjg.3.1): returns the allocator reentry-slot index bound to
/// the calling thread, exercising the full `current_allocator_reentry_slot`
/// fast/slow path. Two concurrently live threads must never observe the same
/// index, and the index is stable for the lifetime of a live thread.
#[doc(hidden)]
pub fn malloc_current_reentry_slot_index_for_tests() -> Option<usize> {
    current_allocator_reentry_slot().map(reentry_slot_index)
}

/// Test hook (bd-35hjg.3.1): reports whether a second distinct thread has been
/// observed, which latches off the syscall-free thread-key-only fast path in
/// `current_allocator_reentry_slot` so every lookup verifies the live tid.
#[doc(hidden)]
pub fn malloc_reentry_multithreaded_latched_for_tests() -> bool {
    MULTI_THREADED.load(Ordering::SeqCst)
}

#[doc(hidden)]
pub fn signal_runtime_ready_for_tests() {
    runtime_policy::signal_runtime_ready();
}

#[doc(hidden)]
pub fn take_last_decision_gate_for_tests() -> Option<&'static str> {
    runtime_policy::take_last_explainability().map(|explain| explain.decision_gate)
}

#[doc(hidden)]
pub fn malloc_known_remaining_for_tests(ptr: *const c_void) -> Option<usize> {
    known_remaining(ptr as usize)
}

#[doc(hidden)]
pub fn malloc_fallback_range_for_tests() -> (usize, usize) {
    (
        FALLBACK_ALLOC_MIN_ADDR.load(Ordering::Acquire),
        FALLBACK_ALLOC_MAX_ADDR.load(Ordering::Acquire),
    )
}

const MCHECK_OK: c_int = 0;
const MCHECK_FREE: c_int = 1;
const MCHECK_HEAD: c_int = 2;
const MCHECK_TAIL: c_int = 3;

#[inline]
unsafe fn read_fixed<const N: usize>(ptr: *const u8) -> [u8; N] {
    let mut out = [0u8; N];
    // SAFETY: callers only pass addresses from live/quarantined arena slots,
    // which remain allocated while the slot is visible to lookup.
    unsafe { std::ptr::copy_nonoverlapping(ptr, out.as_mut_ptr(), N) };
    out
}

#[must_use]
pub(crate) unsafe fn mprobe_status(ptr: *mut c_void) -> c_int {
    if ptr.is_null() {
        return MCHECK_HEAD;
    }

    if segment_owned_index(ptr as usize).is_some() {
        let Some(view) = segment_slot_view(ptr as usize) else {
            return MCHECK_HEAD;
        };
        let addr = ptr as usize;
        let is_hardened_addr = addr == view.user_base + HARDENED_SEGMENT_HEADER_BYTES;
        let is_strict_addr = addr == view.user_base;
        if !is_hardened_addr && !is_strict_addr {
            return MCHECK_HEAD;
        }
        let raw = view.meta.requested_size.load(Ordering::Acquire);
        return match decode_segment_slot_state(raw, view.class_size) {
            SegmentSlotState::Quarantined if is_hardened_addr => MCHECK_FREE,
            SegmentSlotState::Free => MCHECK_FREE,
            SegmentSlotState::LiveStrict(_) if is_strict_addr => MCHECK_OK,
            SegmentSlotState::LiveHardened(req) if is_hardened_addr => {
                let (hdr_ok, tail_ok) = verify_hardened_segment_guards(addr, req);
                if !hdr_ok {
                    MCHECK_HEAD
                } else if !tail_ok {
                    MCHECK_TAIL
                } else {
                    MCHECK_OK
                }
            }
            _ => MCHECK_HEAD,
        };
    }

    if is_bump_ptr(ptr) || fallback_contains(ptr) {
        return MCHECK_OK;
    }

    let Some(pipeline) = crate::membrane_state::ready_pipeline() else {
        return MCHECK_HEAD;
    };
    let Some(slot) = pipeline.arena.lookup(ptr as usize) else {
        return MCHECK_HEAD;
    };

    if slot.user_base != ptr as usize {
        return MCHECK_HEAD;
    }

    match slot.state {
        SafetyState::Quarantined | SafetyState::Freed => return MCHECK_FREE,
        SafetyState::Invalid | SafetyState::Unknown => return MCHECK_HEAD,
        state if !state.is_live() => return MCHECK_HEAD,
        _ => {}
    }

    let fingerprint_bytes =
        unsafe { read_fixed::<FINGERPRINT_SIZE>((slot.user_base - FINGERPRINT_SIZE) as *const u8) };
    let fingerprint = AllocationFingerprint::from_bytes(&fingerprint_bytes);
    if fingerprint.size != slot.user_size as u64
        || fingerprint.generation != slot.generation
        || !fingerprint.verify(slot.user_base)
    {
        return MCHECK_HEAD;
    }

    let canary_ptr = slot.user_base.saturating_add(slot.user_size) as *const u8;
    let canary_bytes = unsafe { read_fixed::<CANARY_SIZE>(canary_ptr) };
    if !fingerprint.canary_for(slot.user_base).verify(&canary_bytes) {
        return MCHECK_TAIL;
    }

    MCHECK_OK
}

#[inline]
fn strict_allocator_host_path_active() -> bool {
    // In standalone mode, always use native arena (no host glibc available)
    #[cfg(feature = "standalone")]
    {
        false
    }
    #[cfg(not(feature = "standalone"))]
    {
        !runtime_policy::resolved_mode().heals_enabled()
    }
}

#[inline]
fn allocator_bootstrap_passthrough_active() -> bool {
    !runtime_policy::is_runtime_ready()
}

#[inline]
unsafe fn strict_small_or_host_allocate(
    slot: &'static AllocatorReentrySlot,
    requested: usize,
    zeroed: bool,
) -> (*mut c_void, Option<usize>) {
    if let Some((ptr, class_index)) = segment_allocate(slot, requested, zeroed) {
        return (ptr, Some(class_index));
    }
    let ptr = if zeroed {
        // SAFETY: multiplication was checked by the public calloc entrypoint;
        // one element of the total size preserves host calloc semantics.
        unsafe { native_libc_calloc_with_slot(slot, 1, requested) }
    } else {
        // SAFETY: host fallback retains existing behavior for large requests or
        // bounded-segment-arena exhaustion.
        unsafe { native_libc_malloc(requested) }
    };
    // SAFETY: no caller has observed this host allocation yet. Publishing its
    // metadata here also protects segment-to-host realloc before the old slot
    // is retired; the segment path above needs no fallback-table entry.
    let ptr = unsafe { register_fallback_allocation(Some(slot), ptr, requested) };
    (ptr, None)
}

/// glibc's `malloc_printerr`: the diagnostic on stderr, then abort. STRICT
/// mode only -- the default mode must be at least as fail-safe as glibc for
/// allocator misuse it detects, where it used to return silently (a double
/// free just returned; bd-rc0923-epic-eeuy4f.8). Hardened mode heals the same
/// misuse instead (IgnoreDoubleFree / IgnoreForeignFree), so it returns.
#[cold]
#[inline(never)]
fn strict_malloc_printerr(message: &'static [u8]) {
    if runtime_policy::mode().heals_enabled() {
        return;
    }
    // SAFETY: a static buffer to fd 2, then the process aborts; neither
    // allocates, so this is safe under the allocator guard.
    unsafe {
        let _ = raw_syscall::sys_write(2, message.as_ptr(), message.len());
        crate::stdlib_abi::abort();
    }
}

/// [`strict_malloc_printerr`] with glibc's wording for each misuse. glibc
/// catches a double free of a tcache-sized chunk (user size <= 1032) in the
/// tcache; a larger freed chunk is caught by its neighbour's PREV_INUSE bit.
#[cold]
#[inline(never)]
fn strict_invalid_free(reason: InvalidFree) {
    strict_malloc_printerr(match reason {
        InvalidFree::DoubleFree { class_size } if class_size <= 1032 => {
            b"free(): double free detected in tcache 2\n"
        }
        InvalidFree::DoubleFree { .. } => b"double free or corruption (!prev)\n",
        InvalidFree::InvalidPointer => b"free(): invalid pointer\n",
        InvalidFree::InvalidSize => b"free(): invalid size\n",
    });
}

#[inline]
unsafe fn realloc_segment_owned(
    slot: Option<&'static AllocatorReentrySlot>,
    ptr: *mut c_void,
    requested: usize,
) -> *mut c_void {
    let Some((view, old_requested)) = segment_exact_live_view(ptr) else {
        strict_malloc_printerr(b"realloc(): invalid pointer\n");
        return std::ptr::null_mut();
    };
    if requested <= view.class_size {
        if requested != old_requested {
            let Some(previous) = segment_resize_in_place(ptr, requested) else {
                return std::ptr::null_mut();
            };
            // Both records are binned by the class the object LIVES in, not by
            // the two sizes -- an in-place resize does not move the block between
            // size classes, it only rewrites the requested-size field on a slot
            // that stays exactly where it was.
            //
            // This is a fix, not just a fold. The previous code binned the free
            // by `previous` and the alloc by `requested`, so shrinking a 1000-byte
            // block to 100 bytes in place moved its count out of the 1024 bin and
            // into the 112 bin -- while the block still occupied a 1024-byte slot.
            // The subsequent `free` then decremented whichever bin ITS size
            // mapped to, and the two no longer agreed: one bin kept a permanent
            // phantom count and another was floored at zero by `saturating_sub`.
            // Binning by class at every site makes alloc and free agree by
            // construction, which is what lets the hot paths carry the class
            // instead of recomputing it (see [`StatsBin`]).
            record_free_stats_binned(slot, previous, view.class_index);
            record_alloc_stats_binned(slot, requested, view.class_index);
        }
        return ptr;
    }

    let (mut out, segment_class) = match slot {
        Some(slot) => match segment_allocate(slot, requested, false) {
            Some((out, class_index)) => (out, Some(class_index)),
            None => {
                // SAFETY: fallback is used only when the request has no small
                // class or the bounded segment arena is exhausted.
                (unsafe { native_libc_malloc(requested) }, None)
            }
        },
        // A reentrant/bootstrap realloc must not borrow thread-local segment
        // state without the outer guard; move it to the retained host path --
        // or, inside a signal handler, to the lock-free bump heap: the host
        // allocator's locks may be held by the interrupted frame, and a host
        // block could not be resized again from the handler (a second
        // realloc there returned NULL).
        None if fallback_table_entered_on_this_thread() => {
            let out = unsafe { bump_alloc(requested) };
            if !out.is_null() {
                // SAFETY: both blocks are live; bounded by the smaller size.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        ptr.cast::<u8>(),
                        out.cast::<u8>(),
                        old_requested.min(requested),
                    );
                }
                // No stats or table updates here: both may take locks.
                let _ = segment_free(None, ptr);
            }
            return out;
        }
        None => (unsafe { native_libc_malloc(requested) }, None),
    };
    if segment_class.is_none() {
        // SAFETY: the replacement is still private and the old segment is live.
        out = unsafe { register_fallback_allocation(slot, out, requested) };
    }
    if out.is_null() {
        return out;
    }
    // SAFETY: both allocations are live and the copy is bounded by the exact
    // requested sizes stored in allocator-owned metadata.
    unsafe {
        std::ptr::copy_nonoverlapping(
            ptr.cast::<u8>(),
            out.cast::<u8>(),
            old_requested.min(requested),
        );
    }
    if let SegmentFreeResult::Freed { size, bin } = segment_free(slot, ptr) {
        record_free_stats_binned(slot, size as usize, bin as usize);
    }
    match segment_class {
        Some(class_index) => record_alloc_stats_binned(slot, requested, class_index),
        None => record_alloc_stats(slot, requested),
    }
    out
}

#[inline]
unsafe fn realloc_segment_owned_hardened(
    reentry_guard: AllocatorReentryGuard,
    ptr: *mut c_void,
    requested: usize,
) -> *mut c_void {
    let addr = ptr as usize;
    let Some((segment_index, base)) = segment_owned_location(addr) else {
        return std::ptr::null_mut();
    };
    let Some(view) = segment_slot_view_in_owned_segment(addr, segment_index, base) else {
        return std::ptr::null_mut();
    };
    let is_hardened_addr = addr == view.user_base + HARDENED_SEGMENT_HEADER_BYTES;
    let is_strict_addr = addr == view.user_base;
    if !is_hardened_addr && !is_strict_addr {
        // Interior pointer inside segment slot: invalid to realloc.
        return std::ptr::null_mut();
    }
    let raw = view.meta.requested_size.load(Ordering::Acquire);
    match decode_segment_slot_state(raw, view.class_size) {
        SegmentSlotState::Quarantined | SegmentSlotState::Free => {
            // Hardened healing: realloc of a freed/quarantined pointer allocates fresh memory.
            let out: *mut c_void = if requested <= MAX_HARDENED_SEGMENT_SIZE
                && let Some((p, class_index)) =
                    segment_allocate_hardened(reentry_guard.slot, requested, false)
            {
                record_alloc_stats_binned(Some(reentry_guard.slot), requested, class_index);
                p
            } else if let Some(pipeline) = crate::membrane_state::try_global_pipeline() {
                match pipeline.allocate(requested) {
                    Some(p) => {
                        record_alloc_stats(Some(reentry_guard.slot), requested);
                        p.cast()
                    }
                    None => {
                        unsafe { set_abi_errno(ENOMEM as c_int) };
                        std::ptr::null_mut()
                    }
                }
            } else {
                unsafe { set_abi_errno(ENOMEM as c_int) };
                std::ptr::null_mut()
            };
            drop(reentry_guard);
            let _errno_guard = runtime_policy::ErrnoTransparencyGuard::capture();
            let action = HealingAction::ReallocAsMalloc { size: requested };
            let policy = global_healing_policy();
            policy.record(
                "allocator",
                "realloc",
                &action,
                RepairLogContext::new(0, Some(addr)),
            );
            if policy.should_deny(&action) {
                unsafe { crate::stdlib_abi::abort() };
            }
            out
        }
        SegmentSlotState::LiveHardened(old_requested) if is_hardened_addr => {
            let guards_ok = verify_hardened_segment_integrity(addr, old_requested);
            if guards_ok
                && requested <= MAX_HARDENED_SEGMENT_SIZE
                && requested + HARDENED_SEGMENT_OVERHEAD_BYTES <= view.class_size
            {
                // In-place resize within same hardened segment class: preserve prefix,
                // stamp updated leading header + trailing canary, update sidecar.
                // SAFETY: `32 + requested + 8 <= view.class_size` inside this live slot.
                unsafe { write_hardened_segment_guards(addr, requested) };
                view.meta.requested_size.store(
                    SEGMENT_SLOT_HARDENED_BIT + requested as u16,
                    Ordering::Release,
                );
                if requested != old_requested {
                    record_free_stats_binned(
                        Some(reentry_guard.slot),
                        old_requested,
                        view.class_index,
                    );
                    record_alloc_stats_binned(
                        Some(reentry_guard.slot),
                        requested,
                        view.class_index,
                    );
                }
                return ptr;
            }

            let out: *mut c_void = if requested <= MAX_HARDENED_SEGMENT_SIZE
                && let Some((p, class_index)) =
                    segment_allocate_hardened(reentry_guard.slot, requested, false)
            {
                record_alloc_stats_binned(Some(reentry_guard.slot), requested, class_index);
                p
            } else if let Some(pipeline) = crate::membrane_state::try_global_pipeline() {
                match pipeline.allocate(requested) {
                    Some(p) => {
                        record_alloc_stats(Some(reentry_guard.slot), requested);
                        p.cast()
                    }
                    None => {
                        unsafe { set_abi_errno(ENOMEM as c_int) };
                        return std::ptr::null_mut();
                    }
                }
            } else {
                unsafe { set_abi_errno(ENOMEM as c_int) };
                return std::ptr::null_mut();
            };

            // SAFETY: both old and replacement blocks are live; copy bounded by min size.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    ptr.cast::<u8>(),
                    out.cast::<u8>(),
                    old_requested.min(requested),
                );
            }
            // Quarantine old slot (and record guard corruption if detected).
            unsafe { free_hardened_segment_and_record(reentry_guard, ptr, segment_index, base) };
            out
        }
        SegmentSlotState::LiveStrict(_) if is_strict_addr => unsafe {
            realloc_segment_owned(Some(reentry_guard.slot), ptr, requested)
        },
        _ => std::ptr::null_mut(),
    }
}

#[inline]
unsafe fn bootstrap_malloc_passthrough(size: usize) -> *mut c_void {
    let req = size.max(1);
    if fallback_table_entered_on_this_thread() {
        // Lock-free bump memory, recognised by free without the table.
        return unsafe { bump_alloc(req) };
    }
    // SAFETY: early loader/bootstrap allocations must bypass runtime policy
    // and use the same native/bump fallback path as reentrant allocator calls.
    let out = unsafe { native_libc_malloc(req) };
    // SAFETY: this fresh fallback has not escaped the bootstrap path.
    let out = unsafe { register_fallback_allocation(None, out, req) };
    if !out.is_null() {
        record_alloc_stats(None, req);
    }
    out
}

#[inline]
unsafe fn bootstrap_calloc_passthrough(nmemb: usize, size: usize) -> *mut c_void {
    if fallback_table_entered_on_this_thread() {
        let Some(total) = nmemb.checked_mul(size) else {
            return std::ptr::null_mut();
        };
        // Bump memory is never reused, so it is already zero.
        return unsafe { bump_alloc(total.max(1)) };
    }
    // SAFETY: early loader/bootstrap allocations must bypass runtime policy
    // and use the same native/bump fallback path as reentrant allocator calls.
    let out = unsafe { native_libc_calloc(nmemb, size) };
    let req = nmemb.saturating_mul(size).max(1);
    // SAFETY: this fresh fallback has not escaped the bootstrap path.
    let out = unsafe { register_fallback_allocation(None, out, req) };
    if !out.is_null() {
        record_alloc_stats(None, req);
    }
    out
}

#[inline]
unsafe fn bootstrap_realloc_passthrough(ptr: *mut c_void, size: usize) -> *mut c_void {
    if ptr.is_null() {
        return unsafe { bootstrap_malloc_passthrough(size) };
    }
    if size == 0 {
        unsafe { bootstrap_free_passthrough(ptr) };
        return std::ptr::null_mut();
    }
    if segment_owned_index(ptr as usize).is_some() {
        return unsafe { realloc_segment_owned(None, ptr, size.max(1)) };
    }
    if fallback_table_entered_on_this_thread() {
        // No table lock here (see `fallback_table_entered_on_this_thread`):
        // inspect bump header, lock-free hardened-arena fingerprint, or
        // lock-free fallback seqlock snapshot; any other block's size is
        // unknown, so fail with ENOMEM and leave it intact, as realloc may.
        let bump_size = unsafe { bump_allocation_size(ptr) };
        let Some(old_size) = bump_size
            .or_else(|| arena_block_size_lockfree(ptr))
            .or_else(|| fallback_size_lockfree(ptr))
        else {
            unsafe { set_abi_errno(ENOMEM as c_int) };
            return std::ptr::null_mut();
        };
        let out = unsafe { bump_alloc(size) };
        if !out.is_null() {
            // SAFETY: both blocks are live and at least min(old, new) long.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    ptr.cast::<u8>(),
                    out.cast::<u8>(),
                    old_size.min(size),
                )
            };
            if bump_size.is_some() {
                let _ = unsafe { bump_mmap_release(ptr) };
            }
            // An arena block stays allocated: retiring it takes arena locks
            // the interrupted frame may hold. A signal handler's realloc
            // leaks the old block rather than failing -- perl's POSIX
            // SigAction handlers grow arrays and die on a NULL.
        }
        return out;
    }
    // A bump block (made inside a signal handler, or while this thread held
    // the fallback table) is not host memory: host realloc on it aborted the
    // process with "double free or corruption (out)" (perl
    // run/runenv_hashseed.t, hardened). Move it through the selected raw
    // allocation backend instead.
    if let Some(old_size) = unsafe { bump_allocation_size(ptr) } {
        let out = unsafe { bootstrap_malloc_passthrough(size) };
        if !out.is_null() {
            // SAFETY: both blocks are live and at least min(old, new) long.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    ptr.cast::<u8>(),
                    out.cast::<u8>(),
                    old_size.min(size),
                );
            }
            let _ = fallback_remove(ptr);
            let _ = unsafe { bump_mmap_release(ptr) };
        }
        return out;
    }
    // Authoritative fallback provenance excludes arena ownership. Probing a
    // known host block would unnecessarily initialize integrity keys, which
    // can fail closed under the very mapping limit that realloc must report
    // as an ordinary allocation/metadata failure while preserving this block.
    let old_size = fallback_size(ptr);
    // A hardened-arena block (fl-internal state allocated outside the
    // allocator guard, e.g. a log ring, and grown inside it) is not a host
    // chunk either: its user pointer sits 32 bytes into one. Copy it out;
    // the old block stays allocated, since retiring it takes arena locks
    // this reentrant call may already be under.
    if old_size.is_none()
        && let Some(old_size) = arena_block_size_lockfree(ptr)
    {
        let out = unsafe { bootstrap_malloc_passthrough(size) };
        if !out.is_null() {
            // SAFETY: both blocks are live and at least min(old, new) long.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    ptr.cast::<u8>(),
                    out.cast::<u8>(),
                    old_size.min(size),
                );
            }
        }
        return out;
    }
    // SAFETY: native, arena and signal/table-held cases were handled above.
    // Registration must succeed before the old host block can be retired.
    let out = unsafe { realloc_tracked_fallback(ptr, size) };
    if !out.is_null() {
        let req = size.max(1);
        if let Some(old_size) = old_size {
            record_free_stats(None, old_size);
        }
        record_alloc_stats(None, req);
    }
    out
}

/// The user size of a hardened-arena block, read from its fingerprint header
/// without the arena's locks (a signal handler may not take them): `None`
/// unless the 24 bytes before `ptr` are on the same page (so reading them
/// cannot fault on a page-aligned host chunk) and verify as this address's
/// fingerprint.
fn arena_block_size_lockfree(ptr: *mut c_void) -> Option<usize> {
    use frankenlibc_membrane::fingerprint::{AllocationFingerprint, FINGERPRINT_SIZE};
    let addr = ptr as usize;
    if !addr.is_multiple_of(16) || addr & 0xfff < FINGERPRINT_SIZE {
        return None;
    }
    let mut header = [0u8; FINGERPRINT_SIZE];
    // SAFETY: the header lies in the same page as `ptr`, a pointer the caller
    // handed to realloc, so the page is mapped.
    unsafe {
        std::ptr::copy_nonoverlapping(
            (addr - FINGERPRINT_SIZE) as *const u8,
            header.as_mut_ptr(),
            FINGERPRINT_SIZE,
        );
    }
    let fingerprint = AllocationFingerprint::from_bytes(&header);
    fingerprint
        .verify(addr)
        .then_some(fingerprint.size as usize)
}

#[inline]
unsafe fn bootstrap_free_passthrough(ptr: *mut c_void) {
    match segment_free(None, ptr) {
        SegmentFreeResult::Freed { size, bin } => {
            record_free_stats_binned(None, size as usize, bin as usize);
            return;
        }
        SegmentFreeResult::OwnedInvalid(_) => return,
        SegmentFreeResult::NotOwned => {}
    }
    if fallback_table_entered_on_this_thread() {
        // Cannot consult the table. What the paths above hand out in this
        // state is bump memory: release an overflow mapping (static-heap bump
        // frees are no-ops), and leak anything else rather than wait.
        let _ = unsafe { bump_mmap_release(ptr) };
        return;
    }
    let tracked_size = fallback_remove_sized(ptr);
    if tracked_size.is_none() && arena_block_size_lockfree(ptr).is_some() {
        // A hardened-arena block freed under the allocator guard: host free
        // on it corrupts the host heap, and the arena's own free takes locks
        // this reentrant call may be under. Leave it allocated.
        return;
    }
    // SAFETY: early loader/bootstrap frees must bypass runtime policy and
    // return host-owned allocations through the native fallback path.
    unsafe { native_libc_free(ptr) };
    if let Some(size) = tracked_size {
        record_free_stats(None, size);
    }
}

#[inline]
fn stage_index(ordering: &[CheckStage; 7], stage: CheckStage) -> usize {
    ordering.iter().position(|s| *s == stage).unwrap_or(0)
}

#[inline]
fn allocator_stage_context(addr_hint: usize) -> (bool, bool, [CheckStage; 7]) {
    let aligned = (addr_hint & 0x7) == 0;
    // In deployed builds, `runtime_policy::check_ordering(ApiFamily::Allocator, ..)`
    // unconditionally returns `PASSTHROUGH_ORDERING` and `note_check_order_outcome`
    // is a no-op; avoid running a redundant Bloom + PageOracle `check_ownership`
    // probe on every hardened `free` solely to discard `recent_page`.
    let recent_page = cfg!(test) && addr_hint != 0 && check_ownership(addr_hint);
    let ordering = runtime_policy::check_ordering(ApiFamily::Allocator, aligned, recent_page);
    (aligned, recent_page, ordering)
}

#[inline]
fn record_allocator_stage_outcome(
    ordering: &[CheckStage; 7],
    aligned: bool,
    recent_page: bool,
    exit_stage: Option<usize>,
) {
    runtime_policy::note_check_order_outcome(
        ApiFamily::Allocator,
        aligned,
        recent_page,
        ordering,
        exit_stage,
    );
}

/// Returns the full safety abstraction for a pointer at `addr`.
///
/// Returns `None` if the pipeline is not yet initialized.
#[allow(dead_code)]
#[must_use]
pub(crate) fn validate_ptr(addr: usize) -> Option<PointerAbstraction> {
    validate_ptr_in_slot(addr, current_allocator_reentry_slot())
}

/// [`validate_ptr`] for a caller that already resolved this thread's reentry
/// slot: under multi-threading the lookup is a keyed table probe, and the
/// hardened string path paid it twice per call (bd-rc0923-epic-eeuy4f.9).
fn validate_ptr_in_slot(
    addr: usize,
    slot: Option<&'static AllocatorReentrySlot>,
) -> Option<PointerAbstraction> {
    if !runtime_policy::mode().heals_enabled()
        && runtime_policy::proof_carried_pointer_validation_active()
    {
        return Some(PointerAbstraction::unknown(addr));
    }
    // A signal handler must not re-enter the membrane: the frame it interrupted
    // on this thread may be mid-validation, holding arena locks or a pinned EBR
    // epoch that a nested pin/unpin would release early (use-after-free of
    // retired blocks -- glibc then aborted in its tcache at thread exit;
    // bd-na6ede). The handler's string calls proceed unbounded, as for any
    // pointer the membrane does not know.
    if slot.is_some_and(in_signal_handler) {
        return Some(PointerAbstraction::unknown(addr));
    }
    let pipeline = crate::membrane_state::ready_pipeline()?;
    pipeline.validate(addr).access_abstraction()
}

/// Cheaply check if an address is likely owned by the membrane.
///
/// Returns `false` if the pipeline is not yet initialized.
#[must_use]
pub(crate) fn check_ownership(addr: usize) -> bool {
    if !runtime_policy::mode().heals_enabled()
        && runtime_policy::proof_carried_pointer_validation_active()
    {
        return false;
    }
    if segment_owned_index(addr).is_some() {
        return true;
    }
    crate::membrane_state::ready_pipeline()
        .map(|p| p.check_ownership(addr))
        .unwrap_or(false)
}

/// Remaining bytes in a known live allocation at `addr`.
///
/// Returns `None` if the pipeline is not yet initialized (reentrant guard).
#[must_use]
#[inline(never)]
/// Test hook: what `known_remaining` reports for an address.
///
/// Exists to TEST A PRECONDITION rather than assume it. A hot-path lever wants to
/// skip this lookup for stack buffers on the grounds that the stack is never an
/// allocator-tracked region, which is only sound if this returns `None` there.
/// That is a fact about the membrane, not about the caller, so it is measured.
#[doc(hidden)]
pub fn known_remaining_for_tests(addr: usize) -> Option<usize> {
    known_remaining(addr)
}

/// Remaining bytes for an entrypoint whose verified PCC explicitly skips
/// pointer validation.
///
/// This is the exact branch [`known_remaining`] reaches after
/// `validate_ptr_in_slot` observes such a certificate: bump and segment
/// ownership are still authoritative, while the membrane abstraction is
/// `Unknown` and therefore falls through to fallback tracking. Callers must
/// establish `proof_carried_pointer_validation_active()` in the current
/// entrypoint scope before using this projection.
#[inline]
pub(crate) fn known_remaining_for_certified_read(addr: usize) -> Option<usize> {
    bump_mmap_remaining(addr)
        .or_else(|| segment_remaining(addr))
        .or_else(|| fallback_remaining(addr))
}

#[inline(always)]
fn non_arena_may_contain(addr: usize) -> bool {
    fallback_chunk_may_contain(addr)
        || BUMP_OVERFLOW_ACTIVE.load(Ordering::Relaxed)
        || segment_arena_base_if_ready()
            .is_some_and(|base| addr.wrapping_sub(base) < SEGMENT_ARENA_SIZE)
}

#[inline]
fn non_arena_remaining(addr: usize) -> Option<usize> {
    if let Some(arena_base) = segment_arena_base_if_ready()
        && addr.wrapping_sub(arena_base) < SEGMENT_ARENA_SIZE
        && let Some(rem) = segment_remaining(addr)
    {
        return Some(rem);
    }
    if BUMP_OVERFLOW_ACTIVE.load(Ordering::Acquire)
        && let Some(rem) = bump_mmap_remaining(addr)
    {
        return Some(rem);
    }
    if fallback_chunk_may_contain(addr)
        && addr > FALLBACK_SLOT_TOMBSTONE
        && addr >= FALLBACK_ALLOC_MIN_ADDR.load(Ordering::Acquire)
        && addr < FALLBACK_ALLOC_MAX_ADDR.load(Ordering::Acquire)
    {
        return fallback_remaining(addr);
    }
    None
}

#[inline]
fn non_arena_remaining_pair(lhs: usize, rhs: usize) -> (KnownRemaining, KnownRemaining) {
    let arena_base = segment_arena_base_if_ready();
    let bump_active = BUMP_OVERFLOW_ACTIVE.load(Ordering::Acquire);
    let min_addr = FALLBACK_ALLOC_MIN_ADDR.load(Ordering::Acquire);
    let max_addr = FALLBACK_ALLOC_MAX_ADDR.load(Ordering::Acquire);
    let resolve_one = |addr: usize| -> KnownRemaining {
        if let Some(base) = arena_base
            && addr.wrapping_sub(base) < SEGMENT_ARENA_SIZE
            && let Some(rem) = segment_remaining(addr)
        {
            return KnownRemaining(rem);
        }
        if bump_active && let Some(rem) = bump_mmap_remaining(addr) {
            return KnownRemaining(rem);
        }
        if fallback_chunk_may_contain(addr)
            && addr > FALLBACK_SLOT_TOMBSTONE
            && addr >= min_addr
            && addr < max_addr
        {
            return KnownRemaining::from_option(fallback_remaining(addr));
        }
        KnownRemaining::UNKNOWN
    };
    (resolve_one(lhs), resolve_one(rhs))
}

#[inline(always)]
fn slot_foreign_page_fast_hit(
    slot: StringMembraneSlot,
    addr: usize,
    pipeline: &frankenlibc_membrane::ptr_validator::ValidationPipeline,
) -> bool {
    let page = addr & !0xFFFusize;
    if page == 0 || pipeline.is_validation_logging_enabled() {
        return false;
    }
    let cur_epoch = frankenlibc_membrane::page_oracle::arena_mapping_epoch();
    slot.0.foreign_page_epoch.load(Ordering::Relaxed) == cur_epoch
        && (slot.0.foreign_page_0.load(Ordering::Relaxed) == page
            || slot.0.foreign_page_1.load(Ordering::Relaxed) == page)
}

#[inline]
fn try_record_slot_foreign_page(
    slot: StringMembraneSlot,
    addr: usize,
    pipeline: &frankenlibc_membrane::ptr_validator::ValidationPipeline,
) -> bool {
    let page = addr & !0xFFFusize;
    if page == 0 {
        return false;
    }
    let epoch_before = frankenlibc_membrane::page_oracle::arena_mapping_epoch();
    if !pipeline.is_foreign_page_lockfree(addr) || non_arena_may_contain(addr) {
        return false;
    }
    let epoch_after = frankenlibc_membrane::page_oracle::arena_mapping_epoch();
    if epoch_after == epoch_before {
        let prev_epoch = slot.0.foreign_page_epoch.load(Ordering::Relaxed);
        if prev_epoch == epoch_after {
            let p0 = slot.0.foreign_page_0.load(Ordering::Relaxed);
            if p0 != page {
                slot.0.foreign_page_1.store(p0, Ordering::Relaxed);
                slot.0.foreign_page_0.store(page, Ordering::Relaxed);
            }
        } else {
            slot.0.foreign_page_0.store(page, Ordering::Relaxed);
            slot.0.foreign_page_1.store(0, Ordering::Relaxed);
            slot.0
                .foreign_page_epoch
                .store(epoch_after, Ordering::Relaxed);
        }
    }
    true
}

/// Hardened-mode single-pointer read remaining lookup for callers that already
/// proved `FAST_STRING_PCC_READY == FAST_STRING_PCC_HARDENED`, skipping
/// redundant `strict_passthrough_active()` and `safety_level()` atomic checks.
#[inline(always)]
pub(crate) fn known_remaining_hardened_fast_for_slot(
    slot: StringMembraneSlot,
    addr: usize,
) -> KnownRemaining {
    if let Some(arena_base) = segment_arena_base_if_ready()
        && addr.wrapping_sub(arena_base) < SEGMENT_ARENA_SIZE
    {
        return segment_remaining_hardened_for_slot::<false>(slot, addr);
    }
    if let Some(pipeline) = crate::membrane_state::ready_pipeline() {
        if slot_foreign_page_fast_hit(slot, addr, pipeline) {
            return KnownRemaining::UNKNOWN;
        }
        #[cfg(all(feature = "owned-tls-cache", not(test)))]
        {
            let cache_slot = slot.tls_cache_ptr_slot();
            // SAFETY: `cache_slot` belongs exclusively to this thread's live reentry slot.
            let cached = unsafe {
                crate::owned_tls_cache::lookup_validation_cache_single_for_slot::<false>(
                    cache_slot,
                    pipeline,
                    addr,
                    0,
                    frankenlibc_membrane::SafetyLevel::Hardened,
                )
            };
            if cached.is_known_bound() {
                return KnownRemaining(cached.raw());
            }
            if cached.is_hit() && !non_arena_may_contain(addr) {
                let _ = try_record_slot_foreign_page(slot, addr, pipeline);
                return KnownRemaining::UNKNOWN;
            }
            if !cached.is_hit() && try_record_slot_foreign_page(slot, addr, pipeline) {
                return KnownRemaining::UNKNOWN;
            }
            return resolve_uncached_or_unknown_in_guarded_string(addr, cached, pipeline);
        }
        #[cfg(not(all(feature = "owned-tls-cache", not(test))))]
        {
            if try_record_slot_foreign_page(slot, addr, pipeline) {
                return KnownRemaining::UNKNOWN;
            }
        }
        return KnownRemaining::from_option(known_remaining_for_slot(slot, addr));
    }
    if !non_arena_may_contain(addr) {
        return KnownRemaining::UNKNOWN;
    }
    KnownRemaining::from_option(non_arena_remaining(addr))
}

/// Slot-accelerated single-pointer read remaining lookup for callers holding
/// `StringMembraneGuard`. Avoids indirect provider dispatch and redundant
/// `KEY_SLOT_DIR` hash lookups under `owned-tls-cache`.
#[inline(always)]
pub(crate) fn known_remaining_for_slot(slot: StringMembraneSlot, addr: usize) -> Option<usize> {
    if let Some(arena_base) = segment_arena_base_if_ready()
        && addr.wrapping_sub(arena_base) < SEGMENT_ARENA_SIZE
    {
        return segment_remaining_hardened_for_slot::<false>(slot, addr).into_option();
    }
    if !runtime_policy::strict_passthrough_active()
        && let Some(pipeline) = crate::membrane_state::ready_pipeline()
    {
        if slot_foreign_page_fast_hit(slot, addr, pipeline) {
            return None;
        }
        #[cfg(all(feature = "owned-tls-cache", not(test)))]
        {
            let cache_slot = slot.tls_cache_ptr_slot();
            // SAFETY: `cache_slot` belongs exclusively to this thread's live reentry slot.
            let cached = unsafe {
                crate::owned_tls_cache::lookup_validation_cache_single_for_slot::<false>(
                    cache_slot,
                    pipeline,
                    addr,
                    0,
                    frankenlibc_membrane::config::safety_level(),
                )
            };
            if cached.is_known_bound() {
                return Some(cached.raw());
            }
            if cached.is_hit() {
                return if non_arena_may_contain(addr) {
                    non_arena_remaining(addr)
                } else {
                    let _ = try_record_slot_foreign_page(slot, addr, pipeline);
                    None
                };
            }
            if try_record_slot_foreign_page(slot, addr, pipeline) {
                return None;
            }
            return known_remaining_uncached_in_guarded_string(addr, pipeline);
        }
        #[cfg(not(all(feature = "owned-tls-cache", not(test))))]
        {
            if try_record_slot_foreign_page(slot, addr, pipeline) {
                return None;
            }
        }
    }
    #[cfg(all(feature = "owned-tls-cache", not(test)))]
    {
        if !non_arena_may_contain(addr) {
            return None;
        }
        non_arena_remaining(addr)
    }
    #[cfg(not(all(feature = "owned-tls-cache", not(test))))]
    {
        let _ = slot;
        known_remaining_in_guarded_string(addr)
    }
}

/// Slot-accelerated single-pointer write remaining lookup for callers holding
/// `StringMembraneGuard`.
#[inline(always)]
pub(crate) fn known_remaining_write_for_slot(
    slot: StringMembraneSlot,
    addr: usize,
    write_len: usize,
) -> Option<usize> {
    if let Some(arena_base) = segment_arena_base_if_ready()
        && addr.wrapping_sub(arena_base) < SEGMENT_ARENA_SIZE
    {
        return segment_remaining_hardened_for_slot::<true>(slot, addr).into_option();
    }
    if !runtime_policy::strict_passthrough_active()
        && let Some(pipeline) = crate::membrane_state::ready_pipeline()
    {
        if slot_foreign_page_fast_hit(slot, addr, pipeline) {
            return None;
        }
        #[cfg(all(feature = "owned-tls-cache", not(test)))]
        {
            let cache_slot = slot.tls_cache_ptr_slot();
            // SAFETY: `cache_slot` belongs exclusively to this thread's live reentry slot.
            let cached = unsafe {
                crate::owned_tls_cache::lookup_validation_cache_single_for_slot::<true>(
                    cache_slot,
                    pipeline,
                    addr,
                    write_len,
                    frankenlibc_membrane::config::safety_level(),
                )
            };
            if cached.is_known_bound() {
                return Some(cached.raw());
            }
            if cached.is_hit() {
                return if non_arena_may_contain(addr) {
                    non_arena_remaining(addr)
                } else {
                    let _ = try_record_slot_foreign_page(slot, addr, pipeline);
                    None
                };
            }
            if try_record_slot_foreign_page(slot, addr, pipeline) {
                return None;
            }
            return known_remaining_uncached_in_guarded_string(addr, pipeline);
        }
        #[cfg(not(all(feature = "owned-tls-cache", not(test))))]
        {
            if try_record_slot_foreign_page(slot, addr, pipeline) {
                return None;
            }
        }
    }
    #[cfg(all(feature = "owned-tls-cache", not(test)))]
    {
        if !non_arena_may_contain(addr) {
            return None;
        }
        non_arena_remaining(addr)
    }
    #[cfg(not(all(feature = "owned-tls-cache", not(test))))]
    {
        let _ = slot;
        known_remaining_write_in_guarded_string(addr, write_len)
    }
}

/// Fast remaining-bytes lookup for a caller that has already entered
/// `enter_string_membrane_guard` (which guarantees no bootstrap/policy/allocator/
/// validation reentry and no signal handler).
#[allow(dead_code)]
#[inline(always)]
pub(crate) fn known_remaining_in_guarded_string(addr: usize) -> Option<usize> {
    if !runtime_policy::strict_passthrough_active()
        && !(cfg!(test) && runtime_policy::proof_carried_pointer_validation_active())
        && let Some(pipeline) = crate::membrane_state::ready_pipeline()
    {
        return match pipeline.try_validate_cached_remaining(addr) {
            Some(Some(rem)) => Some(rem),
            Some(None) => {
                if non_arena_may_contain(addr) {
                    non_arena_remaining(addr)
                } else {
                    None
                }
            }
            None => known_remaining_uncached_in_guarded_string(addr, pipeline),
        };
    }
    known_remaining(addr)
}

/// Fast remaining-bytes lookup for a guarded write destination of `write_len`
/// bytes, triggering immediate warm-`TLS_CACHE` header/canary verification on
/// near-tail (`remaining <= 64`) or full-buffer (`write_len >= remaining`) writes.
#[allow(dead_code)]
#[inline(always)]
pub(crate) fn known_remaining_write_in_guarded_string(
    addr: usize,
    write_len: usize,
) -> Option<usize> {
    if !runtime_policy::strict_passthrough_active()
        && !(cfg!(test) && runtime_policy::proof_carried_pointer_validation_active())
        && let Some(pipeline) = crate::membrane_state::ready_pipeline()
    {
        return match pipeline.try_validate_cached_write_remaining_unlogged(addr, write_len) {
            Some(Some(rem)) => Some(rem),
            Some(None) => {
                if non_arena_may_contain(addr) {
                    non_arena_remaining(addr)
                } else {
                    None
                }
            }
            None => known_remaining_uncached_in_guarded_string(addr, pipeline),
        };
    }
    known_remaining(addr)
}

/// Single-register representation of `Option<usize>` for known allocation bounds.
///
/// `usize::MAX` represents `None` (unknown/unbounded), while any value
/// `< usize::MAX` represents `Some(remaining)`. Because no allocation can have
/// size `usize::MAX`, this representation is lossless and allows two bounds to
/// be returned in `(rax, rdx)` and combined via `lhs.min(rhs)` without
/// `Option<usize>` stack spills.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KnownRemaining(usize);

impl KnownRemaining {
    pub(crate) const UNKNOWN: Self = Self(usize::MAX);

    #[inline(always)]
    pub(crate) const fn from_option(opt: Option<usize>) -> Self {
        match opt {
            Some(n) => Self(n),
            None => Self::UNKNOWN,
        }
    }

    #[inline(always)]
    pub(crate) const fn is_none(self) -> bool {
        self.0 == usize::MAX
    }

    #[inline(always)]
    pub(crate) const fn raw(self) -> usize {
        self.0
    }

    #[inline(always)]
    pub(crate) const fn into_option(self) -> Option<usize> {
        if self.0 == usize::MAX {
            None
        } else {
            Some(self.0)
        }
    }

    #[inline(always)]
    pub(crate) const fn min(self, other: Self) -> Self {
        if self.0 < other.0 { self } else { other }
    }
}

#[inline(always)]
fn resolve_cached_remaining_in_guarded_string(
    addr: usize,
    cached: frankenlibc_membrane::tls_cache::CachedRemaining,
    pipeline: &'static frankenlibc_membrane::ptr_validator::ValidationPipeline,
) -> KnownRemaining {
    if cached.is_known_bound() {
        return KnownRemaining(cached.raw());
    }
    resolve_uncached_or_unknown_in_guarded_string(addr, cached, pipeline)
}

#[inline(never)]
fn resolve_uncached_or_unknown_in_guarded_string(
    addr: usize,
    cached: frankenlibc_membrane::tls_cache::CachedRemaining,
    pipeline: &'static frankenlibc_membrane::ptr_validator::ValidationPipeline,
) -> KnownRemaining {
    let opt = if cached.is_hit() {
        non_arena_remaining(addr)
    } else {
        known_remaining_uncached_in_guarded_string(addr, pipeline)
    };
    KnownRemaining::from_option(opt)
}

#[inline(never)]
fn resolve_pair_uncached_or_unknown_in_guarded_string(
    lhs: usize,
    lhs_cached: frankenlibc_membrane::tls_cache::CachedRemaining,
    rhs: usize,
    rhs_cached: frankenlibc_membrane::tls_cache::CachedRemaining,
    pipeline: &'static frankenlibc_membrane::ptr_validator::ValidationPipeline,
) -> (KnownRemaining, KnownRemaining) {
    if !lhs_cached.is_known_bound()
        && lhs_cached.is_hit()
        && !rhs_cached.is_known_bound()
        && rhs_cached.is_hit()
    {
        return non_arena_remaining_pair(lhs, rhs);
    }
    (
        resolve_cached_remaining_in_guarded_string(lhs, lhs_cached, pipeline),
        resolve_cached_remaining_in_guarded_string(rhs, rhs_cached, pipeline),
    )
}

/// Slot-accelerated variant of [`known_remaining_pair_fast_in_guarded_string`]
/// that bypasses `_dl_tlsdesc_return` via the thread's already-resolved reentry slot.
#[inline(always)]
pub(crate) fn known_remaining_pair_fast_for_slot(
    slot: StringMembraneSlot,
    lhs: usize,
    rhs: usize,
) -> (KnownRemaining, KnownRemaining) {
    known_remaining_pair_fast_inner_for_slot(slot, lhs, rhs, false, 0)
}

/// Slot-accelerated variant of [`known_remaining_write_pair_fast_in_guarded_string`].
#[inline(always)]
pub(crate) fn known_remaining_write_pair_fast_for_slot(
    slot: StringMembraneSlot,
    dst: usize,
    src: usize,
    write_len: usize,
) -> (KnownRemaining, KnownRemaining) {
    known_remaining_pair_fast_inner_for_slot(slot, dst, src, true, write_len)
}

/// Hardened-mode slot-accelerated pair lookup for callers that already proved
/// `FAST_STRING_PCC_READY == FAST_STRING_PCC_HARDENED`, skipping redundant
/// `strict_passthrough_active()` and `safety_level()` atomic checks.
#[inline(always)]
pub(crate) fn known_remaining_pair_hardened_fast_for_slot(
    slot: StringMembraneSlot,
    lhs: usize,
    rhs: usize,
) -> (KnownRemaining, KnownRemaining) {
    known_remaining_pair_hardened_inner_for_slot::<false>(slot, lhs, rhs, 0)
}

/// Write variant of [`known_remaining_pair_hardened_fast_for_slot`].
#[inline(always)]
pub(crate) fn known_remaining_write_pair_hardened_fast_for_slot(
    slot: StringMembraneSlot,
    dst: usize,
    src: usize,
    write_len: usize,
) -> (KnownRemaining, KnownRemaining) {
    known_remaining_pair_hardened_inner_for_slot::<true>(slot, dst, src, write_len)
}

#[inline(always)]
fn known_remaining_pair_hardened_inner_for_slot<const LHS_IS_WRITE: bool>(
    slot: StringMembraneSlot,
    lhs: usize,
    rhs: usize,
    write_len: usize,
) -> (KnownRemaining, KnownRemaining) {
    if let Some(arena_base) = segment_arena_base_if_ready() {
        let lhs_in_seg = lhs.wrapping_sub(arena_base) < SEGMENT_ARENA_SIZE;
        let rhs_in_seg = rhs.wrapping_sub(arena_base) < SEGMENT_ARENA_SIZE;
        if lhs_in_seg && rhs_in_seg {
            return (
                segment_remaining_hardened_for_slot::<LHS_IS_WRITE>(slot, lhs),
                segment_remaining_hardened_for_slot::<false>(slot, rhs),
            );
        }
        if lhs_in_seg {
            return (
                segment_remaining_hardened_for_slot::<LHS_IS_WRITE>(slot, lhs),
                known_remaining_hardened_fast_for_slot(slot, rhs),
            );
        }
        if rhs_in_seg {
            let lhs_rem = if LHS_IS_WRITE {
                KnownRemaining::from_option(known_remaining_write_for_slot(slot, lhs, write_len))
            } else {
                known_remaining_hardened_fast_for_slot(slot, lhs)
            };
            return (
                lhs_rem,
                segment_remaining_hardened_for_slot::<false>(slot, rhs),
            );
        }
    }
    if let Some(pipeline) = crate::membrane_state::ready_pipeline() {
        let lhs_foreign = slot_foreign_page_fast_hit(slot, lhs, pipeline);
        let rhs_foreign = slot_foreign_page_fast_hit(slot, rhs, pipeline);
        if lhs_foreign && rhs_foreign {
            return (KnownRemaining::UNKNOWN, KnownRemaining::UNKNOWN);
        }
        if lhs_foreign {
            return (
                KnownRemaining::UNKNOWN,
                known_remaining_hardened_fast_for_slot(slot, rhs),
            );
        }
        if rhs_foreign {
            let lhs_rem = if LHS_IS_WRITE {
                KnownRemaining::from_option(known_remaining_write_for_slot(slot, lhs, write_len))
            } else {
                known_remaining_hardened_fast_for_slot(slot, lhs)
            };
            return (lhs_rem, KnownRemaining::UNKNOWN);
        }
        let cache_slot = slot.tls_cache_ptr_slot();
        #[cfg(all(feature = "owned-tls-cache", not(test)))]
        let (lhs_cached, rhs_cached) = unsafe {
            crate::owned_tls_cache::lookup_validation_cache_pair_for_slot::<LHS_IS_WRITE>(
                cache_slot,
                pipeline,
                lhs,
                rhs,
                write_len,
                frankenlibc_membrane::SafetyLevel::Hardened,
            )
        };
        #[cfg(not(all(feature = "owned-tls-cache", not(test))))]
        let (lhs_cached, rhs_cached) = if LHS_IS_WRITE {
            pipeline.try_validate_cached_write_remaining_pair_hardened_for_slot(
                cache_slot, lhs, rhs, write_len,
            )
        } else {
            pipeline.try_validate_cached_remaining_pair_hardened_for_slot(cache_slot, lhs, rhs)
        };
        if lhs_cached.is_known_bound() && rhs_cached.is_known_bound() {
            return (
                KnownRemaining(lhs_cached.raw()),
                KnownRemaining(rhs_cached.raw()),
            );
        }
        let lhs_ok =
            lhs_cached.is_known_bound() || (lhs_cached.is_hit() && !non_arena_may_contain(lhs));
        let rhs_ok = if !lhs_ok {
            false
        } else if rhs_cached.is_known_bound() {
            true
        } else if rhs_cached.is_hit() {
            (!lhs_cached.is_known_bound() && (lhs ^ rhs) < 4096) || !non_arena_may_contain(rhs)
        } else {
            false
        };
        if lhs_ok && rhs_ok {
            if !lhs_cached.is_known_bound() {
                let _ = try_record_slot_foreign_page(slot, lhs, pipeline);
            }
            if !rhs_cached.is_known_bound() {
                let _ = try_record_slot_foreign_page(slot, rhs, pipeline);
            }
            return (
                KnownRemaining(lhs_cached.raw()),
                KnownRemaining(rhs_cached.raw()),
            );
        }
        let lhs_rem = if lhs_cached.is_known_bound() {
            KnownRemaining(lhs_cached.raw())
        } else if try_record_slot_foreign_page(slot, lhs, pipeline) {
            KnownRemaining::UNKNOWN
        } else {
            resolve_cached_remaining_in_guarded_string(lhs, lhs_cached, pipeline)
        };
        let rhs_rem = if rhs_cached.is_known_bound() {
            KnownRemaining(rhs_cached.raw())
        } else if try_record_slot_foreign_page(slot, rhs, pipeline) {
            KnownRemaining::UNKNOWN
        } else {
            resolve_cached_remaining_in_guarded_string(rhs, rhs_cached, pipeline)
        };
        return (lhs_rem, rhs_rem);
    }
    if !non_arena_may_contain(lhs) && !non_arena_may_contain(rhs) {
        return (KnownRemaining::UNKNOWN, KnownRemaining::UNKNOWN);
    }
    non_arena_remaining_pair(lhs, rhs)
}

#[inline(always)]
fn known_remaining_pair_fast_inner_for_slot(
    slot: StringMembraneSlot,
    lhs: usize,
    rhs: usize,
    lhs_is_write: bool,
    write_len: usize,
) -> (KnownRemaining, KnownRemaining) {
    if !runtime_policy::strict_passthrough_active()
        && !(cfg!(test) && runtime_policy::proof_carried_pointer_validation_active())
        && let Some(pipeline) = crate::membrane_state::ready_pipeline()
    {
        let cache_slot = slot.tls_cache_ptr_slot();
        #[cfg(all(feature = "owned-tls-cache", not(test)))]
        let (lhs_cached, rhs_cached) = if lhs_is_write {
            unsafe {
                crate::owned_tls_cache::lookup_validation_cache_pair_for_slot::<true>(
                    cache_slot,
                    pipeline,
                    lhs,
                    rhs,
                    write_len,
                    frankenlibc_membrane::config::safety_level(),
                )
            }
        } else {
            unsafe {
                crate::owned_tls_cache::lookup_validation_cache_pair_for_slot::<false>(
                    cache_slot,
                    pipeline,
                    lhs,
                    rhs,
                    0,
                    frankenlibc_membrane::config::safety_level(),
                )
            }
        };
        #[cfg(not(all(feature = "owned-tls-cache", not(test))))]
        let (lhs_cached, rhs_cached) = if lhs_is_write {
            pipeline
                .try_validate_cached_write_remaining_pair_for_slot(cache_slot, lhs, rhs, write_len)
        } else {
            pipeline.try_validate_cached_remaining_pair_for_slot(cache_slot, lhs, rhs)
        };
        if lhs_cached.is_known_bound() && rhs_cached.is_known_bound() {
            return (
                KnownRemaining(lhs_cached.raw()),
                KnownRemaining(rhs_cached.raw()),
            );
        }
        let lhs_ok =
            lhs_cached.is_known_bound() || (lhs_cached.is_hit() && !non_arena_may_contain(lhs));
        let rhs_ok = if !lhs_ok {
            false
        } else if rhs_cached.is_known_bound() {
            true
        } else if rhs_cached.is_hit() {
            (!lhs_cached.is_known_bound() && (lhs ^ rhs) < 4096) || !non_arena_may_contain(rhs)
        } else {
            false
        };
        if lhs_ok && rhs_ok {
            return (
                KnownRemaining(lhs_cached.raw()),
                KnownRemaining(rhs_cached.raw()),
            );
        }
        return resolve_pair_uncached_or_unknown_in_guarded_string(
            lhs, lhs_cached, rhs, rhs_cached, pipeline,
        );
    }
    (
        KnownRemaining::from_option(known_remaining(lhs)),
        KnownRemaining::from_option(known_remaining(rhs)),
    )
}

/// Fast single-register remaining-bytes lookup for two pointers in a caller that
/// has already entered `enter_string_membrane_guard`.
#[allow(dead_code)]
#[inline(always)]
pub(crate) fn known_remaining_pair_fast_in_guarded_string(
    lhs: usize,
    rhs: usize,
) -> (KnownRemaining, KnownRemaining) {
    known_remaining_pair_fast_inner_in_guarded_string(lhs, rhs, false, 0)
}

/// Fast single-register remaining-bytes lookup for `(dst, src)` where `dst` is
/// a guarded write destination of `write_len` bytes.
#[allow(dead_code)]
#[inline(always)]
pub(crate) fn known_remaining_write_pair_fast_in_guarded_string(
    dst: usize,
    src: usize,
    write_len: usize,
) -> (KnownRemaining, KnownRemaining) {
    known_remaining_pair_fast_inner_in_guarded_string(dst, src, true, write_len)
}

#[allow(dead_code)]
#[inline(always)]
fn known_remaining_pair_fast_inner_in_guarded_string(
    lhs: usize,
    rhs: usize,
    lhs_is_write: bool,
    write_len: usize,
) -> (KnownRemaining, KnownRemaining) {
    if !runtime_policy::strict_passthrough_active()
        && !(cfg!(test) && runtime_policy::proof_carried_pointer_validation_active())
        && let Some(pipeline) = crate::membrane_state::ready_pipeline()
    {
        let (lhs_cached, rhs_cached) = if lhs_is_write {
            pipeline.try_validate_cached_write_remaining_pair(lhs, rhs, write_len)
        } else {
            pipeline.try_validate_cached_remaining_pair(lhs, rhs)
        };
        if lhs_cached.is_known_bound() && rhs_cached.is_known_bound() {
            return (
                KnownRemaining(lhs_cached.raw()),
                KnownRemaining(rhs_cached.raw()),
            );
        }
        let lhs_ok =
            lhs_cached.is_known_bound() || (lhs_cached.is_hit() && !non_arena_may_contain(lhs));
        let rhs_ok = if !lhs_ok {
            false
        } else if rhs_cached.is_known_bound() {
            true
        } else if rhs_cached.is_hit() {
            (!lhs_cached.is_known_bound() && (lhs ^ rhs) < 4096) || !non_arena_may_contain(rhs)
        } else {
            false
        };
        if lhs_ok && rhs_ok {
            return (
                KnownRemaining(lhs_cached.raw()),
                KnownRemaining(rhs_cached.raw()),
            );
        }
        return resolve_pair_uncached_or_unknown_in_guarded_string(
            lhs, lhs_cached, rhs, rhs_cached, pipeline,
        );
    }
    (
        KnownRemaining::from_option(known_remaining(lhs)),
        KnownRemaining::from_option(known_remaining(rhs)),
    )
}

/// Fast remaining-bytes lookup for two pointers in a caller that has already
/// entered `enter_string_membrane_guard`, resolving both pointers in a single
/// `TLS_CACHE` borrow.
#[inline(always)]
pub(crate) fn known_remaining_pair_in_guarded_string(
    lhs: usize,
    rhs: usize,
) -> (Option<usize>, Option<usize>) {
    let (l, r) = known_remaining_pair_fast_in_guarded_string(lhs, rhs);
    (l.into_option(), r.into_option())
}

/// Fast remaining-bytes lookup for `(dst, src)` where `dst` is a guarded write
/// destination of `write_len` bytes.
#[inline(always)]
pub(crate) fn known_remaining_write_pair_in_guarded_string(
    dst: usize,
    src: usize,
    write_len: usize,
) -> (Option<usize>, Option<usize>) {
    let (l, r) = known_remaining_write_pair_fast_in_guarded_string(dst, src, write_len);
    (l.into_option(), r.into_option())
}

#[inline(never)]
fn known_remaining_uncached_in_guarded_string(
    addr: usize,
    pipeline: &'static frankenlibc_membrane::ptr_validator::ValidationPipeline,
) -> Option<usize> {
    bump_mmap_remaining(addr)
        .or_else(|| segment_remaining(addr))
        .or_else(|| {
            pipeline
                .validate_after_tls_cache_miss(addr)
                .access_abstraction()
                .and_then(|abs| match abs.state {
                    SafetyState::Valid | SafetyState::Readable | SafetyState::Writable => {
                        abs.remaining
                    }
                    SafetyState::Quarantined | SafetyState::Invalid => Some(0),
                    _ => None,
                })
                .or_else(|| fallback_remaining(addr))
        })
}

/// Lock-free, allocation-free, syscall-free known-bounds lookup safe to invoke
/// inside an asynchronous signal handler in hardened mode even if the signal
/// interrupted an active `malloc`/`free` or `ValidationPipeline::validate`.
///
/// Never acquires a blocking mutex/rwlock, never allocates, never mutates
/// `TLS_CACHE`, and never consults `runtime_math`.
#[inline]
pub(crate) fn known_remaining_async_signal_safe(addr: usize) -> Option<usize> {
    if addr == 0 {
        return Some(0);
    }
    if let Some(rem) = segment_remaining(addr) {
        return Some(rem);
    }
    if let Some(rem) = bump_mmap_remaining(addr) {
        return Some(rem);
    }
    crate::membrane_state::ready_pipeline()
        .and_then(|pipeline| pipeline.remaining_async_signal_safe(addr))
}

pub(crate) fn known_remaining(addr: usize) -> Option<usize> {
    // Strict mode skips the full membrane validator, but allocator-owned
    // fallback bookkeeping is still cheap and required for bounded C-string
    // scans that must reject unterminated tracked buffers before host passthrough.
    if runtime_policy::strict_passthrough_active() {
        // Segment first. The three sources are mutually exclusive, so the ORDER is
        // free of semantics and pure cost: whichever answers, the result is the
        // same. Segment-backed allocations are the common case — bump-mmap only
        // holds overflow allocations and is usually inactive entirely — yet it was
        // probed first, so every ordinary heap pointer paid a failed
        // `BUMP_OVERFLOW_ACTIVE` load before reaching the source that answers.
        // Line-level profiling of `strlen` on a heap pointer (callgrind
        // --dump-line, two-point) put this dispatch at 10 of the probe's 82 Ir.
        return segment_remaining(addr)
            .or_else(|| bump_mmap_remaining(addr))
            .or_else(|| fallback_remaining(addr));
    }

    // One slot lookup serves both the reentry test here and the signal-handler
    // test in validate_ptr_in_slot.
    let slot = current_allocator_reentry_slot();
    if runtime_policy::in_policy_reentry_context()
        || slot.is_none_or(|slot| slot.allocator_depth.load(Ordering::Acquire) > 0)
        || crate::membrane_state::pipeline_initialization_active()
        || frankenlibc_membrane::ptr_validator::in_validation_context()
    {
        return bump_mmap_remaining(addr)
            .or_else(|| segment_remaining(addr))
            .or_else(|| fallback_remaining(addr));
    }

    if (runtime_policy::mode().heals_enabled()
        || !runtime_policy::proof_carried_pointer_validation_active())
        && !slot.is_some_and(in_signal_handler)
        && let Some(pipeline) = crate::membrane_state::ready_pipeline()
        && let Some(rem) = pipeline.try_validate_cached_remaining(addr)
    {
        return rem.or_else(|| non_arena_remaining(addr));
    }

    bump_mmap_remaining(addr)
        .or_else(|| segment_remaining(addr))
        .or_else(|| {
            validate_ptr_in_slot(addr, slot)
                // Only a LIVE allocation's extent is a bound. A freed or
                // quarantined record describes memory the host allocator may
                // already have handed out again (hardened arena blocks come
                // from host malloc, and bootstrap/passthrough allocations
                // share its heap); clamping to the dead block's size silently
                // dropped copies into the new owner — `env FOO=bar prog` lost
                // FOO and GNU sed printed garbage (bd-rc0923-epic-eeuy4f.20).
                .and_then(|abs| match abs.state {
                    SafetyState::Valid | SafetyState::Readable | SafetyState::Writable => {
                        abs.remaining
                    }
                    // Freed but still in the arena's quarantine: the arena
                    // still owns the block, so no new owner can be hurt by
                    // denying access. Zero remaining makes every string and
                    // memory entry heal (clamp/truncate) a use-after-free --
                    // the deterministic in-quarantine UAF detection the
                    // design promises; before, these fell through to the
                    // fallback table, which still described the host block,
                    // and the access went ahead.
                    // An explicit integrity/bounds/security rejection must
                    // not fall through to host-allocation fallback bounds.
                    SafetyState::Quarantined | SafetyState::Invalid => Some(0),
                    _ => None,
                })
                .or_else(|| fallback_remaining(addr))
        })
}

/// Decision-sensitive region-fit + integrity check for synchronously kernel-routed
/// hardened ABI entrypoints (`Socket`, `IoFd`).
///
/// - Short-circuits `ptr == NULL` (`len == 0` -> `true`, `len > 0` -> `false`)
///   without polluting `ValidationPipeline::validate(0)`.
/// - When `family` is escalated (`HOT_FAMILY_ESCALATED_MASK` from per-family
///   conformal risk `>= ESCALATED_RISK_THRESHOLD_PPM` or `Deny`) and this thread
///   is not in an async-signal or reentrant context, runs single-lock
///   `AllocationArena::verify_live_integrity_from(addr)` to attribute header vs
///   canary corruption accurately, evict warm `TLS_CACHE` shard entries, and
///   reject corrupted live buffers even when `len == 0`.
#[inline]
pub(crate) fn tracked_region_fits_for_decision(
    ptr: *const c_void,
    len: usize,
    family: frankenlibc_membrane::runtime_math::ApiFamily,
    decision: &frankenlibc_membrane::runtime_math::RuntimeDecision,
) -> bool {
    if ptr.is_null() {
        return len == 0;
    }
    let addr = ptr as usize;
    let escalated = !runtime_policy::strict_passthrough_active()
        && !runtime_policy::runtime_math_disabled()
        && (runtime_policy::is_family_escalated(family)
            || matches!(
                decision.action,
                frankenlibc_membrane::runtime_math::MembraneAction::Deny
            ));
    if escalated {
        let slot = current_allocator_reentry_slot();
        if !runtime_policy::in_policy_reentry_context()
            && !slot.is_none_or(|s| {
                s.allocator_depth.load(Ordering::Acquire) > 0 || in_signal_handler(s)
            })
            && !crate::membrane_state::pipeline_initialization_active()
            && !frankenlibc_membrane::ptr_validator::in_validation_context()
            && let Some(pipeline) = crate::membrane_state::ready_pipeline()
            && let Some((user_base, rem, verdict)) = pipeline.arena.verify_live_integrity_from(addr)
        {
            match verdict {
                CachedIntegrityVerdict::HeaderCorrupted => {
                    frankenlibc_membrane::metrics::MembraneMetrics::inc(
                        &frankenlibc_membrane::metrics::global_metrics().fingerprint_failures,
                    );
                    frankenlibc_membrane::tls_cache::bump_shard_epoch(
                        frankenlibc_membrane::tls_cache::tls_cache_shard_for(user_base),
                    );
                    return false;
                }
                CachedIntegrityVerdict::CanaryCorrupted => {
                    frankenlibc_membrane::metrics::MembraneMetrics::inc(
                        &frankenlibc_membrane::metrics::global_metrics().canary_failures,
                    );
                    frankenlibc_membrane::tls_cache::bump_shard_epoch(
                        frankenlibc_membrane::tls_cache::tls_cache_shard_for(user_base),
                    );
                    return false;
                }
                CachedIntegrityVerdict::EpochStale => {
                    return false;
                }
                CachedIntegrityVerdict::Intact => {
                    return len <= rem;
                }
            }
        }
    }
    known_remaining(addr).is_none_or(|remaining| len <= remaining)
}

// ---------------------------------------------------------------------------
// malloc
// ---------------------------------------------------------------------------

/// glibc fails every request above PTRDIFF_MAX with errno ENOMEM before touching
/// the heap; fl returned NULL with errno untouched (gnulib test-malloc-gnu,
/// -calloc-gnu, -realloc-gnu, -reallocarray). Returns true (errno set) to reject.
#[inline(always)]
fn reject_oversize_request(size: usize) -> bool {
    if size > isize::MAX as usize {
        unsafe { set_abi_errno(ENOMEM as c_int) };
        return true;
    }
    false
}

/// POSIX `malloc` -- allocates `size` bytes of uninitialized memory.
///
/// Returns a pointer to the allocated memory, or null on failure.
/// The memory is not initialized.
///
/// # Safety
///
/// Caller must eventually `free` the returned pointer exactly once.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn malloc(size: usize) -> *mut c_void {
    let hot_state = STRICT_HOT_MODE_STATE.load(Ordering::Relaxed);
    if hot_state.wrapping_sub(1) < 2
        && size <= MAX_SMALL_SIZE
        && let Some(key) = current_thread_key()
        && let Some(slot) = lookup_key_slot_dir(key)
        && (slot.signal_handler_sp.load(Ordering::Relaxed)
            | (slot.allocator_depth.load(Ordering::Relaxed) as usize))
            == 0
    {
        let hot_mode = hot_state as u8;
        // SAFETY: `slot` from `lookup_key_slot_dir(key)` is never `BOOTSTRAP_REENTRY_SLOT`
        // and is uniquely owned by this live thread (`tid == KEY_CLAIMED_TID`,
        // `thread_key == key`). Only same-thread signal/reentrant frames can observe
        // `allocator_depth`, so a plain store + `AcqRel` compiler fence prevents any
        // `segment_local` access from reordering before depth publication without
        // draining the core's store buffer via a locked RMW.
        slot.allocator_depth.store(1, Ordering::Relaxed);
        core::sync::atomic::compiler_fence(Ordering::AcqRel);
        let req = size.max(1);
        let class_index = local_small_bin_index_unchecked(size);
        // SAFETY: `slot.allocator_depth == 1` grants exclusive ownership of `slot.segment_local`.
        let mag = unsafe { &mut (*slot.segment_local.get()).magazines[class_index] };
        if let Some(arena_base) = segment_arena_base_if_ready()
            && let Some(entry) = mag.pop()
        {
            let (user_base, meta) = entry.decode(arena_base);
            debug_assert!(req <= bin_size(class_index));
            meta.requested_size.store(req as u16, Ordering::Release);
            bump_path_counter(&SEGMENT_PATH_ALLOCS);
            // SAFETY: transfers ownership of `slot.allocator_depth == 1`.
            return unsafe {
                record_strict_fast_alloc_stats_and_finish(
                    slot,
                    hot_mode,
                    user_base,
                    req,
                    class_index,
                )
            };
        }
        // SAFETY: transfers ownership of `slot.allocator_depth == 1` to nounwind cold helper.
        return unsafe { malloc_strict_refill_from_slot(slot, hot_mode, req, class_index) };
    }
    // SAFETY: delegates to full general/bootstrap/membrane path.
    unsafe { malloc_slow(size) }
}

#[cold]
#[inline(never)]
unsafe extern "C" fn malloc_strict_refill_from_slot(
    slot_ptr: *const AllocatorReentrySlot,
    _hot_mode: u8,
    req: usize,
    class_index: usize,
) -> *mut c_void {
    // SAFETY: caller transferred ownership of `slot.allocator_depth == 1`.
    let guard = AllocatorReentryGuard {
        slot: unsafe { &*slot_ptr },
    };
    let local_state = unsafe { &mut *guard.slot.segment_local.get() };
    if let Some((out, resolved_class)) = segment_allocate_slow(local_state, class_index, req, false)
    {
        bump_path_counter(&SEGMENT_PATH_ALLOCS);
        record_alloc_stats_binned(Some(guard.slot), req, resolved_class);
        return out;
    }
    // Segment arena full/unavailable: fall back to host malloc.
    let out = unsafe { native_libc_malloc(req) };
    if !out.is_null() {
        bump_path_counter(&FALLBACK_PATH_ALLOCS);
        fallback_insert_sized_for_slot(guard.slot, out, req);
        record_alloc_stats(Some(guard.slot), req);
    }
    out
}

#[inline(never)]
unsafe extern "C" fn malloc_slow(size: usize) -> *mut c_void {
    if reject_oversize_request(size) {
        return std::ptr::null_mut();
    }
    let (Some(reentry_guard), runtime_ready, strict_host_path) =
        enter_allocator_reentry_guard_with_state()
    else {
        bump_path_counter(&BOOTSTRAP_PATH_ALLOCS);
        // SAFETY: reentrant path bypasses membrane/runtime-policy to avoid allocator recursion.
        return unsafe { bootstrap_malloc_passthrough(size) };
    };

    if !runtime_ready {
        bump_path_counter(&BOOTSTRAP_PATH_ALLOCS);
        return unsafe { bootstrap_malloc_passthrough(size) };
    }

    let req = size.max(1);
    if strict_host_path {
        if cfg!(not(test))
            && !runtime_policy::strict_passthrough_active()
            && runtime_policy::proof_carried_fast_path_active(
                ApiFamily::Allocator,
                req,
                true,
                false,
            )
        {
            return unsafe { malloc_strict_pcc_path(reentry_guard.slot, req) };
        }
        // SAFETY: strict-mode preload delegates allocator semantics to host libc
        // to preserve process compatibility while hardened mode exercises the
        // membrane allocator and repair pipeline.
        let (out, segment_class) =
            unsafe { strict_small_or_host_allocate(reentry_guard.slot, req, false) };
        if !out.is_null() {
            match segment_class {
                Some(class_index) => {
                    // Counted here too: this is the strict path WITHOUT the
                    // proof-carried fast path, and it does the same
                    // segment-or-fallback work as the branch above. Leaving it
                    // uncounted is what made both counters read zero.
                    bump_path_counter(&SEGMENT_PATH_ALLOCS);
                    record_alloc_stats_binned(Some(reentry_guard.slot), req, class_index)
                }
                None => {
                    bump_path_counter(&FALLBACK_PATH_ALLOCS);
                    record_alloc_stats(Some(reentry_guard.slot), req);
                }
            }
            if !cfg!(test)
                && !NATIVE_THREAD_BACKEND.load(Ordering::Relaxed)
                && (STRICT_HOT_MODE_STATE.load(Ordering::Relaxed) & 3) == 0
                && GLOBAL_ALLOC_STATS.get().is_some()
                && runtime_policy::explicit_strict_passthrough_resolved()
            {
                refresh_strict_hot_mode();
            }
        }
        return out;
    }
    #[cfg(not(test))]
    if req <= MAX_HARDENED_SEGMENT_SIZE
        && runtime_policy::fast_allocator_pcc_hardened_ready()
        && let Some((out, class_index)) = segment_allocate_hardened(reentry_guard.slot, req, false)
    {
        StringMembraneSlot(reentry_guard.slot).record_fast_pcc_decision(
            runtime_policy::fast_allocator_pcc_packed_hardened(
                runtime_policy::FFI_PCC_MALLOC_INDEX,
            ),
        );
        bump_path_counter(&NONSTRICT_PATH_ALLOCS);
        record_alloc_stats_binned(Some(reentry_guard.slot), req, class_index);
        return out;
    }
    // SAFETY: `reentry_guard` is live and its slot is exclusively ours. Kept out
    // of line (matching `free_membrane_path`) so the hardened membrane frame is
    // not charged to strict `malloc`'s prologue/epilogue.
    unsafe { malloc_membrane_path(&reentry_guard, req) }
}

#[cold]
#[inline(never)]
unsafe fn malloc_strict_pcc_path(slot: &'static AllocatorReentrySlot, req: usize) -> *mut c_void {
    let _trace_scope = runtime_policy::entrypoint_scope("malloc");
    let (_, decision) = runtime_policy::decide(ApiFamily::Allocator, req, req, true, false, 0);
    // SAFETY: strict-mode preload delegates allocator semantics to host libc
    // to preserve compatibility while the PCC gate records explainability.
    let (out, segment_class) = unsafe { strict_small_or_host_allocate(slot, req, false) };
    if !out.is_null() {
        match segment_class {
            Some(class_index) => {
                bump_path_counter(&SEGMENT_PATH_ALLOCS);
                record_alloc_stats_binned(Some(slot), req, class_index);
            }
            None => {
                bump_path_counter(&FALLBACK_PATH_ALLOCS);
                fallback_insert_sized_for_slot(slot, out, req);
                record_alloc_stats(Some(slot), req);
            }
        }
    }
    runtime_policy::observe(
        ApiFamily::Allocator,
        decision.profile,
        runtime_policy::scaled_cost(8, req),
        out.is_null(),
    );
    out
}

#[inline(never)]
unsafe fn malloc_membrane_path(reentry_guard: &AllocatorReentryGuard, req: usize) -> *mut c_void {
    #[cfg(not(test))]
    if runtime_policy::fast_allocator_pcc_hardened_ready() {
        StringMembraneSlot(reentry_guard.slot).record_fast_pcc_decision(
            runtime_policy::fast_allocator_pcc_packed_hardened(
                runtime_policy::FFI_PCC_MALLOC_INDEX,
            ),
        );
        if req <= MAX_HARDENED_SEGMENT_SIZE
            && let Some((out, class_index)) =
                segment_allocate_hardened(reentry_guard.slot, req, false)
        {
            bump_path_counter(&NONSTRICT_PATH_ALLOCS);
            record_alloc_stats_binned(Some(reentry_guard.slot), req, class_index);
            return out;
        }
        let _signal_guard =
            enter_signal_critical_section(SignalCriticalSectionKind::MallocArenaLockAcquire);
        let out: *mut c_void = match crate::membrane_state::try_global_pipeline() {
            Some(pipeline) => match pipeline.allocate(req) {
                Some(ptr) => ptr.cast(),
                None => host_alloc_result(std::ptr::null_mut()),
            },
            None => {
                let out = unsafe { native_libc_malloc(req) };
                let out = unsafe { register_fallback_allocation(None, out, req) };
                bump_path_counter(&NONSTRICT_PATH_ALLOCS);
                out
            }
        };
        if !out.is_null() {
            bump_path_counter(&NONSTRICT_PATH_ALLOCS);
            record_alloc_stats(Some(reentry_guard.slot), req);
            if req <= MAX_SMALL_SIZE
                && (SIZE_CLASS_OBSERVE_TICKS.fetch_add(1, Ordering::Relaxed) & 63) == 0
                && let Some(class_index) = small_bin_index(req)
            {
                runtime_policy::observe_size_class_mapping(req, bin_size(class_index.get()), true);
            }
        } else {
            runtime_policy::observe(
                ApiFamily::Allocator,
                frankenlibc_membrane::ValidationProfile::Fast,
                runtime_policy::scaled_cost(8, req),
                true,
            );
        }
        return out;
    }

    let _trace_scope = runtime_policy::entrypoint_scope("malloc");
    let _signal_guard =
        enter_signal_critical_section(SignalCriticalSectionKind::MallocArenaLockAcquire);
    let (aligned, recent_page, ordering) = allocator_stage_context(0);
    let (_, decision) = runtime_policy::decide(ApiFamily::Allocator, req, req, true, false, 0);

    if matches!(decision.action, MembraneAction::Deny) {
        unsafe { set_abi_errno(ENOMEM as c_int) };
        record_allocator_stage_outcome(
            &ordering,
            aligned,
            recent_page,
            Some(stage_index(&ordering, CheckStage::Arena)),
        );
        runtime_policy::observe(
            ApiFamily::Allocator,
            decision.profile,
            runtime_policy::scaled_cost(8, req),
            false,
        );
        return std::ptr::null_mut();
    }

    if req <= MAX_HARDENED_SEGMENT_SIZE
        && let Some((out, class_index)) = segment_allocate_hardened(reentry_guard.slot, req, false)
    {
        bump_path_counter(&NONSTRICT_PATH_ALLOCS);
        record_alloc_stats_binned(Some(reentry_guard.slot), req, class_index);
        runtime_policy::observe(
            ApiFamily::Allocator,
            decision.profile,
            runtime_policy::scaled_cost(8, req),
            false,
        );
        record_allocator_stage_outcome(&ordering, aligned, recent_page, None);
        return out;
    }

    let out: *mut c_void = match crate::membrane_state::try_global_pipeline() {
        Some(pipeline) => match pipeline.allocate(req) {
            Some(ptr) => ptr.cast(),
            None => host_alloc_result(std::ptr::null_mut()),
        },
        None => {
            // SAFETY: reentrant allocator bootstrap falls back to libc allocator.
            let out = unsafe { native_libc_malloc(req) };
            // SAFETY: no caller has observed the fresh allocation yet.
            let out = unsafe { register_fallback_allocation(None, out, req) };
            // bd-mqgee7: this arm was UNCOUNTED — malloc_path_counters_full's
            // "exhaustive" four-way split read all-zero for any environment
            // without an initialized membrane pipeline (plain test binaries),
            // hiding the large-class path entirely.
            bump_path_counter(&NONSTRICT_PATH_ALLOCS);
            out
        }
    };
    if !out.is_null() {
        bump_path_counter(&NONSTRICT_PATH_ALLOCS);
        record_alloc_stats(Some(reentry_guard.slot), req);
        if req <= MAX_SMALL_SIZE
            && (SIZE_CLASS_OBSERVE_TICKS.fetch_add(1, Ordering::Relaxed) & 63) == 0
            && let Some(class_index) = small_bin_index(req)
        {
            runtime_policy::observe_size_class_mapping(req, bin_size(class_index.get()), true);
        }
    }
    runtime_policy::observe(
        ApiFamily::Allocator,
        decision.profile,
        runtime_policy::scaled_cost(8, req),
        out.is_null(),
    );
    record_allocator_stage_outcome(
        &ordering,
        aligned,
        recent_page,
        if out.is_null() {
            Some(stage_index(&ordering, CheckStage::Arena))
        } else {
            None
        },
    );
    out
}

// ---------------------------------------------------------------------------
// free
// ---------------------------------------------------------------------------

/// POSIX `free` -- deallocates memory previously allocated by `malloc`, `calloc`,
/// or `realloc`.
///
/// If `ptr` is null, no operation is performed (per POSIX).
///
/// # Safety
///
/// `ptr` must have been returned by a previous call to `malloc`, `calloc`, or
/// `realloc`, and must not have been freed already.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn free(ptr: *mut c_void) {
    let hot_state = STRICT_HOT_MODE_STATE.load(Ordering::Relaxed);
    if hot_state.wrapping_sub(1) < 2 {
        let hot_mode = hot_state as u8;
        if ptr.is_null() {
            return;
        }
        if let Some(key) = current_thread_key()
            && let Some(slot) = lookup_key_slot_dir(key)
            && (slot.signal_handler_sp.load(Ordering::Relaxed)
                | (slot.allocator_depth.load(Ordering::Relaxed) as usize))
                == 0
        {
            // SAFETY: see `malloc` — `lookup_key_slot_dir` slots are uniquely owned
            // by this live thread and never `BOOTSTRAP_REENTRY_SLOT`.
            slot.allocator_depth.store(1, Ordering::Relaxed);
            core::sync::atomic::compiler_fence(Ordering::AcqRel);
            let addr = ptr as usize;
            let arena_base = SEGMENT_ARENA_BASE.load(Ordering::Acquire);
            if arena_base != 0 {
                let rel = addr.wrapping_sub(arena_base);
                if rel < SEGMENT_ARENA_SIZE {
                    let segment_index = rel >> SEGMENT_SHIFT;
                    let owned = SEGMENT_OWNED_BITMAP.load(Ordering::Acquire);
                    if (owned & (1u64 << segment_index)) != 0 {
                        let cell = &SEGMENT_HEADERS[segment_index & (SEGMENT_COUNT - 1)];
                        let in_seg = rel & SEGMENT_MASK;
                        if in_seg < SEGMENT_HEADER_BYTES {
                            unsafe { finish_strict_invalid_pointer(slot) };
                            return;
                        }
                        let payload_rel = in_seg - SEGMENT_HEADER_BYTES;
                        let class_size = cell.class_size.load(Ordering::Relaxed) as usize;
                        let slot_count = cell.slot_count.load(Ordering::Relaxed) as usize;
                        let slot_reciprocal = cell.slot_reciprocal.load(Ordering::Relaxed);
                        let slot_index = slot_index_from_reciprocal(slot_reciprocal, payload_rel);
                        if slot_index >= slot_count || slot_index * class_size != payload_rel {
                            unsafe { finish_strict_invalid_pointer(slot) };
                            return;
                        }
                        let class_index = (cell.class_index.load(Ordering::Relaxed) as usize)
                            & (NUM_SIZE_CLASSES - 1);
                        const _: () = assert!(SEGMENT_SIDECAR_STRIDE == (1 << 19));
                        let meta_offset =
                            SEGMENT_ARENA_SIZE + (segment_index << 19) + (slot_index << 1);
                        let packed_entry = (rel as u64) | ((meta_offset as u64) << 32);
                        // SAFETY: `slot_index < slot_count` inside an owned published
                        // segment's immortal allocator-private sidecar.
                        let meta =
                            unsafe { &*((arena_base + meta_offset) as *const SegmentSlotMeta) };
                        let previous = meta
                            .requested_size
                            .swap(SEGMENT_SLOT_FREE, Ordering::AcqRel);
                        let requested = previous as usize;
                        if previous == 0 || previous == SEGMENT_SLOT_FREE || requested > class_size
                        {
                            unsafe {
                                finish_strict_invalid_slot_swap(
                                    slot,
                                    (packed_entry >> 32) as usize,
                                    previous,
                                    class_size,
                                );
                            }
                            return;
                        }
                        debug_assert!(
                            small_bin_index(requested).is_some_and(|c| c.get() <= class_index),
                            "segment slot class {} cannot hold its own requested size {}",
                            class_index,
                            requested,
                        );
                        // SAFETY: `slot.allocator_depth == 1` grants exclusive ownership of `slot.segment_local`.
                        let mag =
                            unsafe { &mut (*slot.segment_local.get()).magazines[class_index] };
                        if !mag.push(SegmentMagazineEntry(packed_entry)) {
                            unsafe {
                                finish_free_magazine_flush_and_stats(
                                    slot,
                                    hot_mode,
                                    packed_entry,
                                    requested,
                                    class_index,
                                );
                            }
                            return;
                        }
                        // SAFETY: transfers ownership of `slot.allocator_depth == 1`.
                        unsafe {
                            record_strict_fast_free_stats_and_finish(
                                slot,
                                hot_mode,
                                requested,
                                class_index,
                            );
                        }
                        return;
                    }
                }
            }
            // SAFETY: transfers ownership of `slot.allocator_depth == 1` in strict mode.
            unsafe { free_strict_not_segment_from_slot(slot, ptr) };
            return;
        }
    }
    // SAFETY: delegates to full general/bootstrap/membrane path.
    unsafe { free_slow(ptr) };
}

#[cold]
#[inline(never)]
unsafe extern "C" fn finish_strict_invalid_pointer(slot_ptr: *const AllocatorReentrySlot) {
    // SAFETY: caller transferred ownership of `slot.allocator_depth == 1`.
    let _guard = AllocatorReentryGuard {
        slot: unsafe { &*slot_ptr },
    };
    strict_invalid_free(InvalidFree::InvalidPointer);
}

#[cold]
#[inline(never)]
unsafe extern "C" fn finish_strict_invalid_slot_swap(
    slot_ptr: *const AllocatorReentrySlot,
    meta_offset: usize,
    previous: u16,
    class_size: usize,
) {
    // SAFETY: caller transferred ownership of `slot.allocator_depth == 1` and valid `meta_offset`.
    let _guard = AllocatorReentryGuard {
        slot: unsafe { &*slot_ptr },
    };
    let arena_base = SEGMENT_ARENA_BASE.load(Ordering::Acquire);
    if arena_base != 0 {
        let meta = unsafe { &*((arena_base + meta_offset) as *const SegmentSlotMeta) };
        let requested = previous as usize;
        if previous == 0 || (previous != SEGMENT_SLOT_FREE && requested > class_size) {
            let _ = meta.requested_size.compare_exchange(
                SEGMENT_SLOT_FREE,
                previous,
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
        }
    }
    strict_invalid_free(if previous == SEGMENT_SLOT_FREE {
        InvalidFree::DoubleFree {
            class_size: class_size as u16,
        }
    } else if previous == 0 {
        InvalidFree::InvalidPointer
    } else {
        InvalidFree::InvalidSize
    });
}

#[cold]
#[inline(never)]
unsafe extern "C" fn finish_free_magazine_flush_and_stats(
    slot_ptr: *const AllocatorReentrySlot,
    _hot_mode: u8,
    packed_entry: u64,
    requested: usize,
    class_index: usize,
) {
    // SAFETY: caller transferred ownership of `slot.allocator_depth == 1`.
    let guard = AllocatorReentryGuard {
        slot: unsafe { &*slot_ptr },
    };
    let magazine = unsafe { &mut (*guard.slot.segment_local.get()).magazines[class_index] };
    flush_half_magazine_and_push(magazine, SegmentMagazineEntry(packed_entry));
    record_free_stats_binned(Some(guard.slot), requested, class_index);
}

#[cold]
#[inline(never)]
unsafe extern "C" fn free_strict_not_segment_from_slot(
    slot_ptr: *const AllocatorReentrySlot,
    ptr: *mut c_void,
) {
    // SAFETY: caller transferred ownership of `slot.allocator_depth == 1`.
    let reentry_guard = AllocatorReentryGuard {
        slot: unsafe { &*slot_ptr },
    };
    // SAFETY: exact registry membership owns and retires overflow mappings.
    if unsafe { bump_mmap_release(ptr) }.is_some() {
        let _ = fallback_remove(ptr);
        return;
    }
    if try_recycle_static_bump_ptr(ptr) {
        let _ = fallback_remove(ptr);
        return;
    }
    if let Some(size) = fallback_remove_sized_for_slot(reentry_guard.slot, ptr) {
        // SAFETY: tracked native-fallback allocation returned to the host.
        unsafe { native_libc_free_host_only(reentry_guard.slot, ptr) };
        record_free_stats(Some(reentry_guard.slot), size);
        return;
    }
    if !check_ownership(ptr as usize) {
        // SAFETY: unknown pointers in strict mode are returned to the host allocator.
        unsafe { native_libc_free_host_only(reentry_guard.slot, ptr) };
        return;
    }
    // SAFETY: arena-owned pointer under live guard.
    unsafe { free_membrane_path_and_record(reentry_guard, ptr) };
}

#[inline(never)]
unsafe extern "C" fn free_slow(ptr: *mut c_void) {
    if ptr.is_null() && runtime_policy::strict_passthrough_active() {
        return;
    }

    let (Some(reentry_guard), runtime_ready, strict_host_path) =
        enter_allocator_reentry_guard_with_state()
    else {
        // SAFETY: reentrant path bypasses membrane/runtime-policy to avoid allocator recursion.
        unsafe { bootstrap_free_passthrough(ptr) };
        return;
    };

    if !runtime_ready {
        unsafe { bootstrap_free_passthrough(ptr) };
        return;
    }

    if !strict_host_path && let Some((segment_index, base)) = segment_owned_location(ptr as usize) {
        match segment_free_hardened(reentry_guard.slot, ptr, segment_index, base) {
            HardenedSegmentFreeOutcome::Freed {
                size,
                bin,
                canary_corrupted: false,
            } => {
                record_free_stats_binned(Some(reentry_guard.slot), size, bin);
                return;
            }
            outcome => {
                unsafe { record_hardened_segment_free_heal(reentry_guard, ptr, outcome) };
                return;
            }
        }
    }

    if strict_host_path
        && !cfg!(test)
        && !NATIVE_THREAD_BACKEND.load(Ordering::Relaxed)
        && (STRICT_HOT_MODE_STATE.load(Ordering::Relaxed) & 3) == 0
        && GLOBAL_ALLOC_STATS.get().is_some()
        && runtime_policy::explicit_strict_passthrough_resolved()
    {
        refresh_strict_hot_mode();
    }

    match segment_free(Some(reentry_guard.slot), ptr) {
        SegmentFreeResult::Freed { size, bin } => {
            record_free_stats_binned(Some(reentry_guard.slot), size as usize, bin as usize);
            return;
        }
        SegmentFreeResult::OwnedInvalid(reason) => {
            strict_invalid_free(reason);
            return;
        }
        SegmentFreeResult::NotOwned => {}
    }
    if bump_mmap_record(ptr).is_some() {
        // Retire the size row while this mapping still owns its address. After
        // munmap, another thread may immediately publish a new allocation there.
        let _ = fallback_remove(ptr);
        // SAFETY: exact registry membership established ownership above. A
        // failed munmap retains the record and must never fall through to glibc.
        let _ = unsafe { bump_mmap_release(ptr) };
        return;
    }
    if try_recycle_static_bump_ptr(ptr) {
        let _ = fallback_remove(ptr);
        return;
    }
    if strict_host_path {
        if let Some(size) = fallback_remove_sized_for_slot(reentry_guard.slot, ptr) {
            // SAFETY: tracked native-fallback allocation returned to the host.
            unsafe { native_libc_free_host_only(reentry_guard.slot, ptr) };
            record_free_stats(Some(reentry_guard.slot), size);
            return;
        }
        if !check_ownership(ptr as usize) {
            // SAFETY: strict-mode preserves host allocator semantics.
            unsafe { native_libc_free_host_only(reentry_guard.slot, ptr) };
            return;
        }
    }
    // SAFETY: `reentry_guard` is live and its slot is exclusively ours.
    unsafe { free_membrane_path_and_record(reentry_guard, ptr) };
}

#[inline(never)]
unsafe fn free_hardened_segment_and_record(
    reentry_guard: AllocatorReentryGuard,
    ptr: *mut c_void,
    segment_index: usize,
    base: usize,
) -> bool {
    let outcome = segment_free_hardened(reentry_guard.slot, ptr, segment_index, base);
    if let HardenedSegmentFreeOutcome::Freed {
        size,
        bin,
        canary_corrupted: false,
    } = outcome
    {
        record_free_stats_binned(Some(reentry_guard.slot), size, bin);
        return true;
    }
    // A corrupted allocation still leaves the live set on retirement.
    let retired = matches!(outcome, HardenedSegmentFreeOutcome::Freed { .. });
    // SAFETY: the outcome describes the slot retired under this guard.
    unsafe { record_hardened_segment_free_heal(reentry_guard, ptr, outcome) };
    retired
}

#[cold]
#[inline(never)]
unsafe fn record_hardened_segment_free_heal(
    reentry_guard: AllocatorReentryGuard,
    ptr: *mut c_void,
    outcome: HardenedSegmentFreeOutcome,
) {
    let heal: Option<(HealingAction, Option<&'static str>)> = match outcome {
        HardenedSegmentFreeOutcome::Freed {
            size,
            bin,
            canary_corrupted,
        } => {
            record_free_stats_binned(Some(reentry_guard.slot), size, bin);
            if canary_corrupted {
                Some((
                    HealingAction::ClampSize {
                        requested: size,
                        clamped: size,
                    },
                    Some("hardened segment header or trailing canary corrupted"),
                ))
            } else {
                return;
            }
        }
        HardenedSegmentFreeOutcome::DoubleFree => Some((HealingAction::IgnoreDoubleFree, None)),
        HardenedSegmentFreeOutcome::InvalidPointer => {
            Some((HealingAction::IgnoreForeignFree, None))
        }
        HardenedSegmentFreeOutcome::Corrupted => Some((
            HealingAction::ClampSize {
                requested: 0,
                clamped: 0,
            },
            Some("segment slot metadata corrupted"),
        )),
    };
    if let Some((action, corruption)) = heal {
        drop(reentry_guard);
        let _errno_guard = runtime_policy::ErrnoTransparencyGuard::capture();
        if let Some(reason) = corruption {
            record_retired_allocation_corruption(ptr as usize, &action, reason);
        }
        let policy = global_healing_policy();
        policy.record(
            "allocator",
            "free",
            &action,
            RepairLogContext::new(0, Some(ptr as usize)),
        );
        if policy.should_deny(&action) {
            // SAFETY: operator configured fail-closed Deny policy for this
            // allocator healing action (e.g. IgnoreDoubleFree=deny).
            unsafe { crate::stdlib_abi::abort() };
        }
    }
}

#[cold]
#[inline(never)]
unsafe fn free_membrane_path_and_record(reentry_guard: AllocatorReentryGuard, ptr: *mut c_void) {
    let heal = unsafe { free_membrane_path(&reentry_guard, ptr) };
    if let Some((action, corruption)) = heal {
        // Recorded outside the guard: the healing log allocates, and under the
        // guard those allocations take the bootstrap passthrough, which hands
        // ARENA blocks (the log ring's buffer, made by an earlier hardened
        // call) to host realloc/free -- "corrupted size vs. prev_size".
        drop(reentry_guard);
        let _errno_guard = runtime_policy::ErrnoTransparencyGuard::capture();
        if let Some(reason) = corruption {
            record_retired_allocation_corruption(ptr as usize, &action, reason);
        }
        let policy = global_healing_policy();
        policy.record(
            "allocator",
            "free",
            &action,
            RepairLogContext::new(0, Some(ptr as usize)),
        );
        if policy.should_deny(&action) {
            // SAFETY: operator configured fail-closed Deny policy for this
            // allocator healing action (e.g. IgnoreDoubleFree=deny).
            unsafe { crate::stdlib_abi::abort() };
        }
    }
}

/// Evidence for an allocation whose corrupted metadata was discovered during
/// retirement. ClampSize records withdrawal of its usable extent, not a claim
/// that free intercepted or reversed the earlier corrupting write.
fn record_retired_allocation_corruption(addr: usize, action: &HealingAction, reason: &str) {
    use frankenlibc_membrane::heal::{
        RuntimeLogBuffer, append_runtime_log_record, note_runtime_log_drop,
        runtime_log_is_configured,
    };
    if !runtime_log_is_configured() {
        return;
    }
    let requested = match action {
        HealingAction::ClampSize { requested, .. } => *requested,
        _ => 0,
    };
    let mut line = RuntimeLogBuffer::new();
    if write!(
        line,
        "{{\"schema_version\":\"{}\",\"event\":\"allocation_corruption_quarantined\",\"api_family\":\"allocator\",\"symbol\":\"free\",\"reason\":\"{}\",\"address\":{},\"action\":\"ClampSize\",\"requested\":{},\"clamped\":0}}",
        MEMBRANE_SCHEMA_VERSION, reason, addr, requested
    )
    .is_ok()
    {
        append_runtime_log_record(line.as_str());
    } else {
        note_runtime_log_drop();
    }
}

/// The arena/membrane half of [`free`], out of line so its frame is not charged
/// to the two paths that never execute it.
///
/// `#[inline(never)]` IS the change: inlined back, the frame returns to both hot
/// paths.
///
/// # Safety
///
/// `ptr` is arena-owned (every other ownership class returned in [`free`]) and
/// `reentry_guard` is the live allocator guard held by the caller.
///
/// Returns the repair to record once the caller has released the guard.
#[inline(never)]
unsafe fn free_membrane_path(
    reentry_guard: &AllocatorReentryGuard,
    ptr: *mut c_void,
) -> Option<(HealingAction, Option<&'static str>)> {
    #[cfg(not(test))]
    if runtime_policy::fast_allocator_pcc_hardened_ready() {
        let _signal_guard =
            enter_signal_critical_section(SignalCriticalSectionKind::MallocFastbinMutation);
        if ptr.is_null() {
            return None;
        }
        StringMembraneSlot(reentry_guard.slot).record_fast_pcc_decision(
            runtime_policy::fast_allocator_pcc_packed_hardened(runtime_policy::FFI_PCC_FREE_INDEX),
        );
        let Some(pipeline) = crate::membrane_state::try_global_pipeline() else {
            let _ = fallback_remove(ptr);
            unsafe { native_libc_free_host_only(reentry_guard.slot, ptr) };
            return None;
        };
        let (result, freed_size) = pipeline.free_with_size(ptr.cast());
        let known_size = (freed_size != 0).then_some(freed_size);
        let mut adverse = false;
        let mut heal = None;
        let mut corruption = None;
        match result {
            FreeResult::Freed => {
                if let Some(size) = known_size {
                    record_free_stats(Some(reentry_guard.slot), size);
                }
            }
            FreeResult::FreedWithCanaryCorruption | FreeResult::FreedWithFingerprintCorruption => {
                adverse = true;
                corruption = Some(if result == FreeResult::FreedWithFingerprintCorruption {
                    "header_fingerprint"
                } else {
                    "trailing_canary"
                });
                if let Some(size) = known_size {
                    record_free_stats(Some(reentry_guard.slot), size);
                }
                heal = Some(HealingAction::ClampSize {
                    requested: known_size.unwrap_or(1),
                    clamped: 0,
                });
            }
            FreeResult::DoubleFree => {
                adverse = true;
                heal = Some(HealingAction::IgnoreDoubleFree);
            }
            FreeResult::ForeignPointer => {
                if fallback_remove(ptr) {
                    unsafe { native_libc_free_host_only(reentry_guard.slot, ptr) };
                } else {
                    adverse = true;
                    heal = Some(HealingAction::IgnoreForeignFree);
                }
            }
            FreeResult::InvalidPointer => {
                adverse = true;
            }
        }
        if adverse {
            runtime_policy::observe(
                ApiFamily::Allocator,
                frankenlibc_membrane::ValidationProfile::Fast,
                20,
                true,
            );
        }
        return heal.map(|action| (action, corruption));
    }

    let _trace_scope = runtime_policy::entrypoint_scope("free");
    let _signal_guard =
        enter_signal_critical_section(SignalCriticalSectionKind::MallocFastbinMutation);
    let (aligned, recent_page, ordering) = allocator_stage_context(ptr as usize);
    if ptr.is_null() {
        record_allocator_stage_outcome(
            &ordering,
            aligned,
            recent_page,
            Some(stage_index(&ordering, CheckStage::Null)),
        );
        return None;
    }

    let (_, decision) =
        runtime_policy::decide(ApiFamily::Allocator, ptr as usize, 0, true, false, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        record_allocator_stage_outcome(
            &ordering,
            aligned,
            recent_page,
            Some(stage_index(&ordering, CheckStage::Arena)),
        );
        runtime_policy::observe(ApiFamily::Allocator, decision.profile, 6, false);
        return None;
    }

    let Some(pipeline) = crate::membrane_state::try_global_pipeline() else {
        // SAFETY: reentrant allocator bootstrap falls back to libc allocator.
        let _ = fallback_remove(ptr);
        unsafe { native_libc_free_host_only(reentry_guard.slot, ptr) };
        runtime_policy::observe(ApiFamily::Allocator, decision.profile, 6, false);
        record_allocator_stage_outcome(&ordering, aligned, recent_page, None);
        return None;
    };

    let mut adverse = false;
    let mut heal = None;
    let mut corruption = None;
    // The size for the stats comes from the slot the free itself locked; a
    // separate arena lookup beforehand cost a second locked index search on
    // every hardened free.
    let (result, freed_size) = pipeline.free_with_size(ptr.cast());
    let known_size = (freed_size != 0).then_some(freed_size);

    match result {
        FreeResult::Freed => {
            if let Some(size) = known_size {
                record_free_stats(Some(reentry_guard.slot), size);
            }
        }
        FreeResult::FreedWithCanaryCorruption | FreeResult::FreedWithFingerprintCorruption => {
            // Arena metadata owns the retirement even when user-adjacent tags
            // are corrupt. Both failures quarantine the allocation and are
            // auditable; neither implies that an earlier C write was stopped.
            adverse = true;
            if runtime_policy::mode().heals_enabled() {
                heal = Some(HealingAction::ClampSize {
                    requested: freed_size,
                    clamped: 0,
                });
                corruption = Some(if result == FreeResult::FreedWithFingerprintCorruption {
                    "header_fingerprint"
                } else {
                    "trailing_canary"
                });
            }
            if let Some(size) = known_size {
                record_free_stats(Some(reentry_guard.slot), size);
            }
            if runtime_policy::mode().heals_enabled() {
                heal = Some(HealingAction::ClampSize {
                    requested: known_size.unwrap_or(1),
                    clamped: 0,
                });
            }
        }
        FreeResult::DoubleFree => {
            adverse = true;
            if runtime_policy::mode().heals_enabled() {
                heal = Some(HealingAction::IgnoreDoubleFree);
            }
            // Strict mode: double free is silently ignored too (safer than UB).
            // A real glibc would abort, but our membrane prioritizes defined behavior.
        }
        FreeResult::ForeignPointer => {
            if fallback_remove(ptr) {
                // SAFETY: pointer is tracked as native-fallback allocation.
                unsafe { native_libc_free_host_only(reentry_guard.slot, ptr) };
            } else {
                adverse = true;
                if runtime_policy::mode().heals_enabled() {
                    heal = Some(HealingAction::IgnoreForeignFree);
                }
                // Strict mode: foreign pointer free is ignored.
            }
        }
        FreeResult::InvalidPointer => {
            // Pointer is in an invalid state. Ignore to avoid undefined behavior.
            adverse = true;
        }
    }

    runtime_policy::observe(ApiFamily::Allocator, decision.profile, 20, adverse);
    record_allocator_stage_outcome(
        &ordering,
        aligned,
        recent_page,
        if adverse {
            Some(stage_index(&ordering, CheckStage::Arena))
        } else {
            None
        },
    );
    heal.map(|action| (action, corruption))
}

// ---------------------------------------------------------------------------
// calloc
// ---------------------------------------------------------------------------

/// Zeroes a recycled 16-byte-aligned segment slot of `req` requested bytes
/// (`1 <= req <= MAX_SMALL_SIZE`, where the backing slot capacity is a multiple
/// of 16 `>= req`). Uses baseline SSE2 16-byte aligned stores for `req <= 256`
/// so small `calloc` calls never self-interpose through `memset@PLT`.
#[inline(always)]
unsafe fn zero_recycled_segment_slot(user_base: usize, req: usize) {
    debug_assert!((1..=MAX_SMALL_SIZE).contains(&req));
    debug_assert_eq!(user_base & 15, 0);
    #[cfg(target_arch = "x86_64")]
    {
        debug_assert!(req <= 256);
        use core::arch::x86_64::{__m128i, _mm_setzero_si128};
        let z = unsafe { _mm_setzero_si128() };
        let p = user_base as *mut __m128i;
        let vecs = (req + 15) >> 4;
        let mut i = 0usize;
        while i < vecs {
            // SAFETY: `user_base` is 16-byte aligned and `vecs * 16 <= bin_size(class_index)`.
            // Use `write_volatile` so LLVM emits plain baseline SSE2 `movaps`
            // stores and cannot fold the loop into `call *memset@GOT` (which
            // both self-interposes and forces 7 callee-saved pushes into
            // `calloc`'s entry prologue).
            unsafe { core::ptr::write_volatile(p.add(i), z) };
            i += 1;
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        // SAFETY: `user_base` owns at least `req` writable bytes.
        unsafe { std::ptr::write_bytes(user_base as *mut u8, 0, req) };
    }
}

/// Out-of-line tail for recycled `calloc` slots larger than 256 bytes (`req > 256`),
/// keeping the `std::ptr::write_bytes` call out of `calloc` so small `calloc` calls
/// stay 0-push frameless like `malloc` instead of spilling 6 callee-saved registers.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
unsafe extern "C" fn finish_calloc_large_zero(
    slot_ptr: *const AllocatorReentrySlot,
    hot_mode: u8,
    user_base: usize,
    meta: *const SegmentSlotMeta,
    req: usize,
    class_index: usize,
) -> *mut c_void {
    // SAFETY: `user_base` owns at least `req` writable bytes; `slot_ptr` is
    // `&'static AllocatorReentrySlot` holding `allocator_depth == 1`; `meta` is
    // an immortal `&'static SegmentSlotMeta`.
    unsafe {
        std::ptr::write_bytes(user_base as *mut u8, 0, req);
        (*meta).requested_size.store(req as u16, Ordering::Release);
        bump_path_counter(&SEGMENT_PATH_ALLOCS);
        record_strict_fast_alloc_stats_and_finish(&*slot_ptr, hot_mode, user_base, req, class_index)
    }
}

/// POSIX `calloc` -- allocates memory for an array of `nmemb` elements of `size`
/// bytes each, and initializes all bytes to zero.
///
/// Returns null if the multiplication overflows or allocation fails.
///
/// # Safety
///
/// Caller must eventually `free` the returned pointer exactly once.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn calloc(nmemb: usize, size: usize) -> *mut c_void {
    let hot_state = STRICT_HOT_MODE_STATE.load(Ordering::Relaxed);
    if hot_state.wrapping_sub(1) < 2 && (nmemb | size) < (1usize << 32) {
        let prod = nmemb.wrapping_mul(size);
        if prod <= MAX_SMALL_SIZE
            && let Some(key) = current_thread_key()
            && let Some(slot) = lookup_key_slot_dir(key)
            && (slot.signal_handler_sp.load(Ordering::Relaxed)
                | (slot.allocator_depth.load(Ordering::Relaxed) as usize))
                == 0
        {
            let hot_mode = hot_state as u8;
            // SAFETY: see `malloc` — `slot` is uniquely owned by this live thread.
            slot.allocator_depth.store(1, Ordering::Relaxed);
            core::sync::atomic::compiler_fence(Ordering::AcqRel);
            let req = prod.max(1);
            let class_index = local_small_bin_index_unchecked(prod);
            let mag = unsafe { &mut (*slot.segment_local.get()).magazines[class_index] };
            if let Some(arena_base) = segment_arena_base_if_ready()
                && let Some(entry) = mag.pop()
            {
                let (user_base, meta) = entry.decode(arena_base);
                debug_assert!(req <= bin_size(class_index));
                #[cfg(target_arch = "x86_64")]
                if req > 256 {
                    return unsafe {
                        finish_calloc_large_zero(slot, hot_mode, user_base, meta, req, class_index)
                    };
                }
                unsafe { zero_recycled_segment_slot(user_base, req) };
                meta.requested_size.store(req as u16, Ordering::Release);
                bump_path_counter(&SEGMENT_PATH_ALLOCS);
                return unsafe {
                    record_strict_fast_alloc_stats_and_finish(
                        slot,
                        hot_mode,
                        user_base,
                        req,
                        class_index,
                    )
                };
            }
            return unsafe { calloc_strict_refill_from_slot(slot, hot_mode, req, class_index) };
        }
    }
    unsafe { calloc_slow(nmemb, size) }
}

#[cold]
#[inline(never)]
unsafe extern "C" fn calloc_strict_refill_from_slot(
    slot_ptr: *const AllocatorReentrySlot,
    _hot_mode: u8,
    req: usize,
    class_index: usize,
) -> *mut c_void {
    // SAFETY: caller transferred ownership of `slot.allocator_depth == 1`.
    let guard = AllocatorReentryGuard {
        slot: unsafe { &*slot_ptr },
    };
    let local_state = unsafe { &mut *guard.slot.segment_local.get() };
    if let Some((out, resolved_class)) = segment_allocate_slow(local_state, class_index, req, true)
    {
        bump_path_counter(&SEGMENT_PATH_ALLOCS);
        record_alloc_stats_binned(Some(guard.slot), req, resolved_class);
        return out;
    }
    let out = unsafe { native_libc_calloc_with_slot(guard.slot, 1, req) };
    if !out.is_null() {
        bump_path_counter(&FALLBACK_PATH_ALLOCS);
        fallback_insert_sized_for_slot(guard.slot, out, req);
        record_alloc_stats(Some(guard.slot), req);
    }
    out
}

#[cold]
#[inline(never)]
unsafe extern "C" fn calloc_slow(nmemb: usize, size: usize) -> *mut c_void {
    let Some(total) = nmemb.checked_mul(size).map(|total| total.max(1)) else {
        unsafe { set_abi_errno(ENOMEM as c_int) };
        return std::ptr::null_mut();
    };
    if reject_oversize_request(total) {
        return std::ptr::null_mut();
    };

    let Some(reentry_guard) = enter_allocator_reentry_guard() else {
        // SAFETY: reentrant path bypasses membrane/runtime-policy to avoid allocator recursion.
        return unsafe { bootstrap_calloc_passthrough(nmemb, size) };
    };

    if allocator_bootstrap_passthrough_active() {
        return unsafe { bootstrap_calloc_passthrough(nmemb, size) };
    }

    if strict_allocator_host_path_active() {
        let (out, segment_class) =
            unsafe { strict_small_or_host_allocate(reentry_guard.slot, total, true) };
        if !out.is_null() {
            match segment_class {
                Some(class_index) => {
                    record_alloc_stats_binned(Some(reentry_guard.slot), total, class_index)
                }
                None => {
                    record_alloc_stats(Some(reentry_guard.slot), total);
                }
            }
            if !cfg!(test)
                && !NATIVE_THREAD_BACKEND.load(Ordering::Relaxed)
                && (STRICT_HOT_MODE_STATE.load(Ordering::Relaxed) & 3) == 0
                && GLOBAL_ALLOC_STATS.get().is_some()
                && runtime_policy::explicit_strict_passthrough_resolved()
            {
                refresh_strict_hot_mode();
            }
        }
        return out;
    }
    #[cfg(not(test))]
    if runtime_policy::fast_allocator_pcc_hardened_ready()
        && total <= MAX_HARDENED_SEGMENT_SIZE
        && let Some((out, class_index)) = segment_allocate_hardened(reentry_guard.slot, total, true)
    {
        StringMembraneSlot(reentry_guard.slot).record_fast_pcc_decision(
            runtime_policy::fast_allocator_pcc_packed_hardened(
                runtime_policy::FFI_PCC_CALLOC_INDEX,
            ),
        );
        bump_path_counter(&NONSTRICT_PATH_ALLOCS);
        record_alloc_stats_binned(Some(reentry_guard.slot), total, class_index);
        return out;
    }

    let _trace_scope = runtime_policy::entrypoint_scope("calloc");
    let _signal_guard =
        enter_signal_critical_section(SignalCriticalSectionKind::MallocArenaLockAcquire);
    let (aligned, recent_page, ordering) = allocator_stage_context(0);
    let (_, decision) = runtime_policy::decide(ApiFamily::Allocator, total, total, true, false, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        unsafe { set_abi_errno(ENOMEM as c_int) };
        record_allocator_stage_outcome(
            &ordering,
            aligned,
            recent_page,
            Some(stage_index(&ordering, CheckStage::Arena)),
        );
        runtime_policy::observe(
            ApiFamily::Allocator,
            decision.profile,
            runtime_policy::scaled_cost(8, total),
            true,
        );
        return std::ptr::null_mut();
    }

    if total <= MAX_HARDENED_SEGMENT_SIZE
        && let Some((out, class_index)) = segment_allocate_hardened(reentry_guard.slot, total, true)
    {
        bump_path_counter(&NONSTRICT_PATH_ALLOCS);
        record_alloc_stats_binned(Some(reentry_guard.slot), total, class_index);
        runtime_policy::observe(
            ApiFamily::Allocator,
            decision.profile,
            runtime_policy::scaled_cost(10, total),
            false,
        );
        record_allocator_stage_outcome(&ordering, aligned, recent_page, None);
        return out;
    }

    let out: *mut c_void = match crate::membrane_state::try_global_pipeline() {
        Some(pipeline) => match pipeline.allocate(total) {
            Some(ptr) => {
                // SAFETY: ptr is valid for `total` bytes from the arena allocate contract.
                unsafe { std::ptr::write_bytes(ptr, 0, total) };
                ptr.cast()
            }
            None => host_alloc_result(std::ptr::null_mut()),
        },
        None => {
            // SAFETY: reentrant allocator bootstrap falls back to libc allocator.
            let out = unsafe { native_libc_calloc_with_slot(reentry_guard.slot, nmemb, size) };
            // SAFETY: no caller has observed the fresh allocation yet.
            unsafe { register_fallback_allocation(Some(reentry_guard.slot), out, total) }
        }
    };
    if !out.is_null() {
        record_alloc_stats(Some(reentry_guard.slot), total);
    }
    runtime_policy::observe(
        ApiFamily::Allocator,
        decision.profile,
        runtime_policy::scaled_cost(10, total),
        out.is_null(),
    );
    record_allocator_stage_outcome(
        &ordering,
        aligned,
        recent_page,
        if out.is_null() {
            Some(stage_index(&ordering, CheckStage::Arena))
        } else {
            None
        },
    );
    out
}

// ---------------------------------------------------------------------------
// realloc
// ---------------------------------------------------------------------------

/// POSIX `realloc` -- changes the size of a previously allocated memory block.
///
/// - If `ptr` is null, behaves like `malloc(size)`.
/// - If `size` is 0 and `ptr` is non-null, behaves like `free(ptr)` and returns null.
/// - Otherwise, allocates new memory of `size`, copies the old data, frees the old.
///
/// # Safety
///
/// `ptr` must be null or a pointer previously returned by `malloc`/`calloc`/`realloc`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn realloc(ptr: *mut c_void, size: usize) -> *mut c_void {
    // The old block stays valid, as on any realloc failure.
    if reject_oversize_request(size) {
        return std::ptr::null_mut();
    }
    let Some(reentry_guard) = enter_allocator_reentry_guard() else {
        // SAFETY: reentrant path bypasses membrane/runtime-policy to avoid allocator recursion.
        return unsafe { bootstrap_realloc_passthrough(ptr, size) };
    };

    if allocator_bootstrap_passthrough_active() {
        return unsafe { bootstrap_realloc_passthrough(ptr, size) };
    }

    // realloc(NULL, size) == malloc(size)
    if ptr.is_null() {
        // Delegate without making malloc mistake this call for allocator
        // recursion and bypass the initialized native/policy path.
        drop(reentry_guard);
        return unsafe { malloc(size) };
    }

    // realloc(ptr, 0) == free(ptr), return NULL
    if size == 0 {
        // Free must classify the allocation through its normal ownership path,
        // not the bootstrap fallback selected by our still-held guard.
        drop(reentry_guard);
        unsafe { free(ptr) };
        return std::ptr::null_mut();
    }

    if segment_owned_index(ptr as usize).is_some() {
        if strict_allocator_host_path_active() {
            return unsafe { realloc_segment_owned(Some(reentry_guard.slot), ptr, size.max(1)) };
        }
        return unsafe { realloc_segment_owned_hardened(reentry_guard, ptr, size.max(1)) };
    }

    if let Some(old_size) = unsafe { bump_allocation_size(ptr) } {
        let out = unsafe { native_libc_malloc(size.max(1)) };
        // SAFETY: register before copying or releasing the old bump allocation.
        let out = unsafe { register_fallback_allocation(None, out, size.max(1)) };
        if out.is_null() {
            return out; // POSIX: failure leaves the old allocation live.
        }
        let copy_size = old_size.min(size);
        unsafe {
            std::ptr::copy_nonoverlapping(ptr.cast::<u8>(), out.cast::<u8>(), copy_size);
        }
        let _ = fallback_remove(ptr);
        // SAFETY: ownership transferred successfully to `out`; retire its old
        // table entry before the address can be reused by another allocation.
        let _ = unsafe { bump_mmap_release(ptr) };
        return out;
    }

    if strict_allocator_host_path_active() {
        if let Some(old_size) = fallback_size_for_slot(reentry_guard.slot, ptr) {
            let req = size.max(1);
            let same_class = same_small_malloc_size_class(req, old_size);
            let can_reuse = req == old_size
                || (req < old_size && same_class)
                || (req > old_size
                    && same_class
                    && unsafe { native_libc_malloc_usable_size(ptr) }
                        .is_some_and(|capacity| req <= capacity));
            if can_reuse {
                if req != old_size {
                    let updated = fallback_update_size(ptr, req);
                    debug_assert!(
                        updated,
                        "fallback lookup and update must agree for a live pointer"
                    );
                    record_free_stats(Some(reentry_guard.slot), old_size);
                    record_alloc_stats(Some(reentry_guard.slot), req);
                }
                return ptr;
            }

            // SAFETY: fallback-tracked pointers originate from the host allocator.
            let out = unsafe { native_libc_realloc(ptr, size) };
            if !out.is_null() {
                let removed_size = fallback_remove_sized(ptr).unwrap_or(old_size);
                fallback_insert_sized(out, req);
                record_free_stats(Some(reentry_guard.slot), removed_size);
                record_alloc_stats(Some(reentry_guard.slot), req);
            }
            return out;
        }

        if let Some(pipeline) = crate::membrane_state::ready_pipeline()
            && let Some(slot) = pipeline.arena.lookup(ptr as usize)
            && slot.user_base == ptr as usize
        {
            // SAFETY: host allocation succeeds or returns null; copy stays within
            // the old/new allocation bounds, then the legacy membrane allocation
            // is retired through the pipeline.
            let out = unsafe { native_libc_malloc(size.max(1)) };
            // SAFETY: metadata failure must leave the old arena block intact.
            let out = unsafe { register_fallback_allocation(None, out, size.max(1)) };
            if out.is_null() {
                return out;
            }
            let copy_size = slot.user_size.min(size);
            unsafe {
                std::ptr::copy_nonoverlapping(ptr.cast::<u8>(), out.cast::<u8>(), copy_size);
            }
            let _ = pipeline.free(ptr.cast());
            record_alloc_stats(Some(reentry_guard.slot), size.max(1));
            return out;
        }

        // Unknown pointer in strict mode: preserve host allocator semantics.
        // glibc internals can pass allocations that never crossed our public
        // malloc symbol, and strict mode must not rewrite those realloc calls.
        let out = unsafe { native_libc_realloc(ptr, size) };
        if !out.is_null() {
            fallback_insert_sized(out, size.max(1));
            record_alloc_stats(Some(reentry_guard.slot), size.max(1));
        }
        return out;
    }
    let _trace_scope = runtime_policy::entrypoint_scope("realloc");
    let _signal_guard =
        enter_signal_critical_section(SignalCriticalSectionKind::MallocLargebinLink);

    let (aligned, recent_page, ordering) = allocator_stage_context(ptr as usize);
    let (_, decision) =
        runtime_policy::decide(ApiFamily::Allocator, ptr as usize, size, true, false, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        unsafe { set_abi_errno(ENOMEM as c_int) };
        record_allocator_stage_outcome(
            &ordering,
            aligned,
            recent_page,
            Some(stage_index(&ordering, CheckStage::Arena)),
        );
        runtime_policy::observe(
            ApiFamily::Allocator,
            decision.profile,
            runtime_policy::scaled_cost(8, size),
            true,
        );
        return std::ptr::null_mut();
    }

    let Some(pipeline) = crate::membrane_state::try_global_pipeline() else {
        // SAFETY: segment/bump ownership was excluded above; the valid realloc
        // argument is host-backed while the membrane pipeline is unavailable.
        return unsafe { realloc_tracked_fallback(ptr, size) };
    };
    let arena: &AllocationArena = &pipeline.arena;

    // Look up old allocation to get its size
    let old_addr = ptr as usize;
    let old_size = match arena.lookup(old_addr) {
        Some(slot) if slot.user_base == old_addr && !slot.state.is_live() => {
            // Arena lookup deliberately includes quarantined blocks. They are
            // evidence of a retired allocation, not permission to read its bytes
            // or return it from the in-place shrink path.
            record_allocator_stage_outcome(
                &ordering,
                aligned,
                recent_page,
                Some(stage_index(&ordering, CheckStage::Arena)),
            );
            runtime_policy::observe(
                ApiFamily::Allocator,
                decision.profile,
                runtime_policy::scaled_cost(6, size),
                true,
            );
            // Allocate through the already-held pipeline, avoiding allocator
            // reentry and never copying from the retired pointer.
            let out: *mut c_void = pipeline
                .allocate(size)
                .map_or(std::ptr::null_mut(), |p| p.cast());
            if !out.is_null() {
                record_alloc_stats(Some(reentry_guard.slot), size);
            } else {
                // SAFETY: errno is local to the calling thread.
                unsafe { set_abi_errno(ENOMEM as c_int) };
            }
            // Outside the guard: the healing log allocates (see `free`).
            drop(reentry_guard);
            global_healing_policy().record(
                "allocator",
                "realloc",
                &HealingAction::ReallocAsMalloc { size },
                RepairLogContext::new(0, Some(ptr as usize)),
            );
            return out;
        }
        Some(slot) if slot.user_base == old_addr => slot.user_size,
        Some(_) => {
            // Inner pointer or metadata pointer. Invalid to realloc.
            record_allocator_stage_outcome(
                &ordering,
                aligned,
                recent_page,
                Some(stage_index(&ordering, CheckStage::Arena)),
            );
            runtime_policy::observe(
                ApiFamily::Allocator,
                decision.profile,
                runtime_policy::scaled_cost(6, size),
                true,
            );
            return std::ptr::null_mut();
        }
        None => {
            if fallback_contains(ptr) {
                // Pointer originated from native fallback allocation path.
                // Keep the old block live until replacement provenance commits.
                // SAFETY: the fallback table establishes exact host ownership.
                let out = unsafe { realloc_tracked_fallback(ptr, size) };
                record_allocator_stage_outcome(
                    &ordering,
                    aligned,
                    recent_page,
                    if out.is_null() {
                        Some(stage_index(&ordering, CheckStage::Arena))
                    } else {
                        None
                    },
                );
                runtime_policy::observe(
                    ApiFamily::Allocator,
                    decision.profile,
                    runtime_policy::scaled_cost(12, size),
                    out.is_null(),
                );
                return out;
            }

            // Foreign pointer -- in hardened mode, treat as malloc
            if runtime_policy::mode().heals_enabled() {
                record_allocator_stage_outcome(
                    &ordering,
                    aligned,
                    recent_page,
                    Some(stage_index(&ordering, CheckStage::Arena)),
                );
                runtime_policy::observe(
                    ApiFamily::Allocator,
                    decision.profile,
                    runtime_policy::scaled_cost(6, size),
                    true,
                );
                // This repair is a new allocation, not allocator recursion.
                // Let malloc retain its normal membrane ownership and policy.
                drop(reentry_guard);
                global_healing_policy().record(
                    "allocator",
                    "realloc",
                    &HealingAction::ReallocAsMalloc { size },
                    RepairLogContext::new(0, Some(ptr as usize)),
                );
                return unsafe { malloc(size) };
            }
            // Strict mode: cannot determine old size; treat as malloc
            record_allocator_stage_outcome(
                &ordering,
                aligned,
                recent_page,
                Some(stage_index(&ordering, CheckStage::Arena)),
            );
            runtime_policy::observe(
                ApiFamily::Allocator,
                decision.profile,
                runtime_policy::scaled_cost(6, size),
                true,
            );
            // Preserve normal allocation routing for this delegation too.
            drop(reentry_guard);
            return unsafe { malloc(size) };
        }
    };

    // In-place shrink / same-size fast path: the live block's capacity is at
    // least its previous logical size (`old_size`), which is >= the requested
    // `size`, so it already satisfies the request — return it unchanged with no
    // alloc/copy/free. The first `size` bytes are preserved (they are a prefix of
    // the existing contents), and keeping the tracked size at `old_size` is safe:
    // a later realloc copies at most `min(old_size, new)` bytes, never losing the
    // caller's data. This also matches glibc, which shrinks realloc in place.
    // (In-place GROWTH into the block's size-class slack is bd-tkcv3c: it must
    // update the tracked size, so it needs a test-capable turn.)
    if size <= old_size && arena.verify_live_canary(old_addr) {
        runtime_policy::observe(
            ApiFamily::Allocator,
            decision.profile,
            runtime_policy::scaled_cost(4, size),
            false,
        );
        record_allocator_stage_outcome(&ordering, aligned, recent_page, None);
        return ptr;
    }

    // Allocate new block
    let new_ptr = match pipeline.allocate(size) {
        Some(p) => p,
        None => {
            record_allocator_stage_outcome(
                &ordering,
                aligned,
                recent_page,
                Some(stage_index(&ordering, CheckStage::Arena)),
            );
            runtime_policy::observe(
                ApiFamily::Allocator,
                decision.profile,
                runtime_policy::scaled_cost(12, size),
                true,
            );
            return host_alloc_result(std::ptr::null_mut());
        }
    };

    // Copy old data (up to the smaller of old and new sizes)
    let copy_size = old_size.min(size);

    // SAFETY: old ptr is valid for old_size bytes, new ptr is valid for size bytes.
    // copy_size <= min(old_size, size), so both reads and writes are in bounds.
    unsafe {
        std::ptr::copy_nonoverlapping(ptr.cast::<u8>(), new_ptr, copy_size);
    }

    // Account new live allocation first so failed old-block release does not undercount.
    record_alloc_stats(Some(reentry_guard.slot), size);

    // Free old block and account deallocation only if arena confirms it was released.
    let old_free = pipeline.free(ptr.cast());
    let canary_corrupted = matches!(old_free, FreeResult::FreedWithCanaryCorruption);
    if matches!(
        old_free,
        FreeResult::Freed
            | FreeResult::FreedWithCanaryCorruption
            | FreeResult::FreedWithFingerprintCorruption
    ) {
        record_free_stats(Some(reentry_guard.slot), old_size);
    }
    runtime_policy::observe(
        ApiFamily::Allocator,
        decision.profile,
        runtime_policy::scaled_cost(18, size),
        canary_corrupted,
    );
    record_allocator_stage_outcome(
        &ordering,
        aligned,
        recent_page,
        if canary_corrupted {
            Some(stage_index(&ordering, CheckStage::Canary))
        } else {
            None
        },
    );
    let record_canary_heal = canary_corrupted && runtime_policy::mode().heals_enabled();
    drop(reentry_guard);
    if record_canary_heal {
        global_healing_policy().record(
            "allocator",
            "realloc",
            &HealingAction::ClampSize {
                requested: old_size.max(1),
                clamped: 0,
            },
            RepairLogContext::new(0, Some(ptr as usize)),
        );
    }
    new_ptr.cast()
}

// ---------------------------------------------------------------------------
// posix_memalign
// ---------------------------------------------------------------------------

/// POSIX `posix_memalign` -- allocates `size` bytes of memory with specified alignment.
///
/// Stores the address of the allocated memory in `*memptr`.
/// Returns 0 on success, or an error code (EINVAL, ENOMEM) on failure.
///
/// # Safety
///
/// `memptr` must be a valid pointer to a `*mut c_void`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn posix_memalign(
    memptr: *mut *mut c_void,
    alignment: usize,
    size: usize,
) -> c_int {
    if memptr.is_null()
        || !alignment.is_power_of_two()
        || !alignment.is_multiple_of(std::mem::size_of::<usize>())
    {
        return EINVAL as c_int;
    }
    if reject_oversize_request(size) {
        // glibc leaves errno == ENOMEM here as well as returning it.
        return ENOMEM as c_int;
    }

    let Some(_reentry_guard) = enter_allocator_reentry_guard() else {
        if fallback_table_entered_on_this_thread() {
            // Host allocator off-limits here (signal handler / table holder).
            if memptr.is_null()
                || !alignment.is_power_of_two()
                || !alignment.is_multiple_of(core::mem::size_of::<*mut c_void>())
            {
                return libc::EINVAL;
            }
            let out = unsafe { bump_alloc_aligned(size, alignment) };
            if out.is_null() {
                return libc::ENOMEM;
            }
            // SAFETY: memptr checked non-null above.
            unsafe { *memptr = out };
            return 0;
        }
        // SAFETY: forwards arguments to libc-compatible fallback implementation.
        return unsafe { native_libc_posix_memalign(memptr, alignment, size) };
    };

    if allocator_bootstrap_passthrough_active() {
        // SAFETY: early loader/bootstrap aligned allocations must avoid
        // runtime-policy trace state until the runtime-ready boundary.
        return unsafe { native_libc_posix_memalign(memptr, alignment, size) };
    }

    if strict_allocator_host_path_active() {
        // Strict mode host fast path — mirrors malloc/calloc. The aligned allocators were
        // the only hot alloc entrypoints that still fell through to the hardened membrane
        // arena (`pipeline.allocate_aligned`: SipHash fingerprint + canary + generational
        // arena) in strict mode. Strict mode never heals, so those are dead work here; the
        // host allocator gives the exact alignment and the fallback table already carries
        // the size for `known_remaining`/free/realloc/malloc_usable_size, identical to how
        // strict malloc's host allocations are tracked.
        // SAFETY: forwards to the libc-compatible aligned allocator; guard is held.
        let rc = unsafe { native_libc_posix_memalign(memptr, alignment, size) };
        if rc == 0 {
            // The native helper publishes provenance before writing *memptr.
            record_alloc_stats(Some(_reentry_guard.slot), size.max(1));
        }
        return rc;
    }

    let _trace_scope = runtime_policy::entrypoint_scope("posix_memalign");
    let req = size.max(1);
    let (aligned, recent_page, ordering) = allocator_stage_context(0);
    let (_, decision) = runtime_policy::decide(ApiFamily::Allocator, req, req, true, false, 0);

    if matches!(decision.action, MembraneAction::Deny) {
        record_allocator_stage_outcome(
            &ordering,
            aligned,
            recent_page,
            Some(stage_index(&ordering, CheckStage::Arena)),
        );
        runtime_policy::observe(
            ApiFamily::Allocator,
            decision.profile,
            runtime_policy::scaled_cost(8, req),
            false,
        );
        return ENOMEM as c_int;
    }

    let out: *mut c_void = match crate::membrane_state::try_global_pipeline() {
        Some(pipeline) => match pipeline.allocate_aligned(req, alignment) {
            Some(ptr) => ptr.cast(),
            None => host_alloc_result(std::ptr::null_mut()),
        },
        None => {
            // SAFETY: reentrant allocator bootstrap falls back to libc allocator.
            let ptr = unsafe { native_libc_memalign(alignment, req) };
            // SAFETY: registration retains ownership until publication succeeds.
            unsafe { register_fallback_allocation(Some(_reentry_guard.slot), ptr, req) }
        }
    };
    if !out.is_null() {
        record_alloc_stats(Some(_reentry_guard.slot), req);
    }

    runtime_policy::observe(
        ApiFamily::Allocator,
        decision.profile,
        runtime_policy::scaled_cost(10, req),
        out.is_null(),
    );
    record_allocator_stage_outcome(
        &ordering,
        aligned,
        recent_page,
        if out.is_null() {
            Some(stage_index(&ordering, CheckStage::Arena))
        } else {
            None
        },
    );

    if out.is_null() {
        ENOMEM as c_int
    } else {
        unsafe { *memptr = out };
        0
    }
}

// ---------------------------------------------------------------------------
// memalign
// ---------------------------------------------------------------------------

/// Legacy `memalign` -- allocates `size` bytes of memory with specified alignment.
///
/// Returns a pointer to the allocated memory, or null on failure.
///
/// # Safety
///
/// Caller must eventually `free` the returned pointer exactly once.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn memalign(alignment: usize, size: usize) -> *mut c_void {
    // POSIX requires alignment to be a power of two.
    if alignment == 0 || !alignment.is_power_of_two() {
        unsafe { set_abi_errno(EINVAL as c_int) };
        return std::ptr::null_mut();
    }
    if reject_oversize_request(size) {
        return std::ptr::null_mut();
    }

    let Some(reentry_guard) = enter_allocator_reentry_guard() else {
        if fallback_table_entered_on_this_thread() {
            // Host allocator off-limits here (signal handler / table holder).
            return unsafe { bump_alloc_aligned(size, alignment) };
        }
        // SAFETY: direct delegation avoids recursive aligned-allocation lock paths.
        let out = unsafe { native_libc_memalign(alignment, size) };
        // SAFETY: no caller has observed the fresh allocation yet.
        return unsafe { register_fallback_allocation(None, out, size.max(1)) };
    };

    if allocator_bootstrap_passthrough_active() {
        // SAFETY: early loader/bootstrap aligned allocations must avoid
        // runtime-policy trace state until the runtime-ready boundary.
        let out = unsafe { native_libc_memalign(alignment, size) };
        // SAFETY: no caller has observed the fresh allocation yet.
        return unsafe { register_fallback_allocation(None, out, size.max(1)) };
    }

    if strict_allocator_host_path_active() {
        // Strict-mode host fast path — mirrors malloc/calloc/posix_memalign (see the note
        // there): skip the hardened membrane arena, use the host aligned allocator + the
        // fallback table for size tracking.
        // SAFETY: forwards to the libc-compatible aligned allocator; guard is held.
        let out = unsafe { native_libc_memalign(alignment, size) };
        // SAFETY: publish before reporting success to the caller.
        let out =
            unsafe { register_fallback_allocation(Some(reentry_guard.slot), out, size.max(1)) };
        if !out.is_null() {
            record_alloc_stats(Some(reentry_guard.slot), size.max(1));
        }
        return out;
    }

    let _trace_scope = runtime_policy::entrypoint_scope("memalign");
    let req = size.max(1);
    let (aligned, recent_page, ordering) = allocator_stage_context(0);
    let (_, decision) = runtime_policy::decide(ApiFamily::Allocator, req, req, true, false, 0);

    if matches!(decision.action, MembraneAction::Deny) {
        unsafe { set_abi_errno(ENOMEM as c_int) };
        record_allocator_stage_outcome(
            &ordering,
            aligned,
            recent_page,
            Some(stage_index(&ordering, CheckStage::Arena)),
        );
        runtime_policy::observe(
            ApiFamily::Allocator,
            decision.profile,
            runtime_policy::scaled_cost(8, req),
            false,
        );
        return std::ptr::null_mut();
    }

    if alignment <= 16
        && req <= MAX_HARDENED_SEGMENT_SIZE
        && let Some((out, class_index)) = segment_allocate_hardened(reentry_guard.slot, req, false)
    {
        bump_path_counter(&NONSTRICT_PATH_ALLOCS);
        record_alloc_stats_binned(Some(reentry_guard.slot), req, class_index);
        runtime_policy::observe(
            ApiFamily::Allocator,
            decision.profile,
            runtime_policy::scaled_cost(8, req),
            false,
        );
        record_allocator_stage_outcome(&ordering, aligned, recent_page, None);
        return out;
    }

    let out: *mut c_void = match crate::membrane_state::try_global_pipeline() {
        Some(pipeline) => match pipeline.allocate_aligned(req, alignment) {
            Some(ptr) => ptr.cast(),
            None => host_alloc_result(std::ptr::null_mut()),
        },
        None => {
            let out = unsafe { native_libc_memalign(alignment, req) };
            // SAFETY: registration retains ownership until publication succeeds.
            unsafe { register_fallback_allocation(Some(reentry_guard.slot), out, req) }
        }
    };
    if !out.is_null() {
        record_alloc_stats(Some(reentry_guard.slot), req);
    }

    runtime_policy::observe(
        ApiFamily::Allocator,
        decision.profile,
        runtime_policy::scaled_cost(10, req),
        out.is_null(),
    );
    record_allocator_stage_outcome(
        &ordering,
        aligned,
        recent_page,
        if out.is_null() {
            Some(stage_index(&ordering, CheckStage::Arena))
        } else {
            None
        },
    );
    out
}

// ---------------------------------------------------------------------------
// aligned_alloc
// ---------------------------------------------------------------------------

/// C11 `aligned_alloc` -- allocates `size` bytes of memory with specified alignment.
///
/// `alignment` must be a power of two (EINVAL otherwise). Any `size` is
/// accepted: C17 (DR 460) dropped C11's size-multiple-of-alignment rule and
/// glibc returns a block for `aligned_alloc(64, 100)`.
/// Returns a pointer to the allocated memory, or null on failure.
///
/// # Safety
///
/// Caller must eventually `free` the returned pointer exactly once.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn aligned_alloc(alignment: usize, size: usize) -> *mut c_void {
    if alignment == 0 || !alignment.is_power_of_two() {
        unsafe { set_abi_errno(EINVAL as c_int) };
        return std::ptr::null_mut();
    }
    if reject_oversize_request(size) {
        return std::ptr::null_mut();
    }

    let Some(reentry_guard) = enter_allocator_reentry_guard() else {
        if fallback_table_entered_on_this_thread() {
            // Host allocator off-limits here (signal handler / table holder).
            return unsafe { bump_alloc_aligned(size, alignment) };
        }
        // SAFETY: direct delegation avoids recursive aligned-allocation lock paths.
        let out = unsafe { native_libc_aligned_alloc(alignment, size) };
        // SAFETY: no caller has observed the fresh allocation yet.
        return unsafe { register_fallback_allocation(None, out, size.max(1)) };
    };

    if allocator_bootstrap_passthrough_active() {
        // SAFETY: early loader/bootstrap aligned allocations must avoid
        // runtime-policy trace state until the runtime-ready boundary.
        let out = unsafe { native_libc_aligned_alloc(alignment, size) };
        // SAFETY: no caller has observed the fresh allocation yet.
        return unsafe { register_fallback_allocation(None, out, size.max(1)) };
    }

    if strict_allocator_host_path_active() {
        // Strict-mode host fast path — mirrors malloc/calloc/posix_memalign (see the note
        // there): skip the hardened membrane arena, use the host aligned allocator + the
        // fallback table for size tracking.
        // SAFETY: forwards to the libc-compatible aligned allocator; guard is held.
        let out = unsafe { native_libc_aligned_alloc(alignment, size) };
        // SAFETY: publish before reporting success to the caller.
        let out =
            unsafe { register_fallback_allocation(Some(reentry_guard.slot), out, size.max(1)) };
        if !out.is_null() {
            record_alloc_stats(Some(reentry_guard.slot), size.max(1));
        }
        return out;
    }

    let _trace_scope = runtime_policy::entrypoint_scope("aligned_alloc");
    let req = size.max(1);
    let (aligned, recent_page, ordering) = allocator_stage_context(0);
    let (_, decision) = runtime_policy::decide(ApiFamily::Allocator, req, req, true, false, 0);

    if matches!(decision.action, MembraneAction::Deny) {
        unsafe { set_abi_errno(ENOMEM as c_int) };
        record_allocator_stage_outcome(
            &ordering,
            aligned,
            recent_page,
            Some(stage_index(&ordering, CheckStage::Arena)),
        );
        runtime_policy::observe(
            ApiFamily::Allocator,
            decision.profile,
            runtime_policy::scaled_cost(8, req),
            false,
        );
        return std::ptr::null_mut();
    }

    if alignment <= 16
        && req <= MAX_HARDENED_SEGMENT_SIZE
        && let Some((out, class_index)) = segment_allocate_hardened(reentry_guard.slot, req, false)
    {
        bump_path_counter(&NONSTRICT_PATH_ALLOCS);
        record_alloc_stats_binned(Some(reentry_guard.slot), req, class_index);
        runtime_policy::observe(
            ApiFamily::Allocator,
            decision.profile,
            runtime_policy::scaled_cost(8, req),
            false,
        );
        record_allocator_stage_outcome(&ordering, aligned, recent_page, None);
        return out;
    }

    let out: *mut c_void = match crate::membrane_state::try_global_pipeline() {
        Some(pipeline) => match pipeline.allocate_aligned(req, alignment) {
            Some(ptr) => ptr.cast(),
            None => host_alloc_result(std::ptr::null_mut()),
        },
        None => {
            let out = unsafe { native_libc_aligned_alloc(alignment, req) };
            // SAFETY: registration retains ownership until publication succeeds.
            unsafe { register_fallback_allocation(Some(reentry_guard.slot), out, req) }
        }
    };
    if !out.is_null() {
        record_alloc_stats(Some(reentry_guard.slot), req);
    }

    runtime_policy::observe(
        ApiFamily::Allocator,
        decision.profile,
        runtime_policy::scaled_cost(10, req),
        out.is_null(),
    );
    record_allocator_stage_outcome(
        &ordering,
        aligned,
        recent_page,
        if out.is_null() {
            Some(stage_index(&ordering, CheckStage::Arena))
        } else {
            None
        },
    );
    out
}

// ---------------------------------------------------------------------------
// valloc
// ---------------------------------------------------------------------------

/// Legacy `valloc` -- allocates `size` bytes of page-aligned memory.
///
/// Returns a pointer to the allocated memory, or null on failure.
/// Equivalent to `memalign(page_size, size)`.
///
/// # Safety
///
/// Caller must eventually `free` the returned pointer exactly once.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn valloc(size: usize) -> *mut c_void {
    let page_sz = page_size();
    unsafe { memalign(page_sz, size) }
}

// ---------------------------------------------------------------------------
// pvalloc
// ---------------------------------------------------------------------------

/// GNU extension `pvalloc` -- allocates memory with page alignment and size
/// rounded up to the next page boundary.
///
/// Returns a pointer to the allocated memory, or null on failure.
///
/// # Safety
///
/// Caller must eventually `free` the returned pointer exactly once.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn pvalloc(size: usize) -> *mut c_void {
    let page_sz = page_size();
    // Round up to next page boundary
    let rounded = match size.checked_add(page_sz - 1) {
        Some(v) => v & !(page_sz - 1),
        None => {
            unsafe { set_abi_errno(ENOMEM as c_int) };
            return std::ptr::null_mut();
        }
    };
    unsafe { memalign(page_sz, rounded) }
}

// ---------------------------------------------------------------------------
// cfree
// ---------------------------------------------------------------------------

/// BSD legacy `cfree` -- identical to `free`. Provided for compatibility.
///
/// # Safety
///
/// Same as `free`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cfree(ptr: *mut c_void) {
    unsafe { free(ptr) }
}

/// C23 `free_sized(ptr, size)` — deallocate memory previously allocated with `size`.
///
/// # Safety
///
/// Same as `free`; `ptr` may be null.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn free_sized(ptr: *mut c_void, _size: usize) {
    unsafe { free(ptr) }
}

/// C23 `free_aligned_sized(ptr, alignment, size)` — deallocate aligned memory.
///
/// # Safety
///
/// Same as `free`; `ptr` may be null.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn free_aligned_sized(ptr: *mut c_void, _alignment: usize, _size: usize) {
    unsafe { free(ptr) }
}

// ---------------------------------------------------------------------------
// mallopt
// ---------------------------------------------------------------------------

/// GNU `mallopt` -- set allocator tuning parameters.
///
/// FrankenLibC uses its own allocator with a fixed policy, so the tuning itself
/// is a no-op — but glibc's RETURN contract is preserved: only M_MXFAST
/// (param 1) is range-validated (value must lie in [0, MAX_FAST_SIZE], glibc's
/// `80 * SIZE_SZ / 4` = 160 on LP64), otherwise mallopt returns 0 (failure).
/// Every other parameter is accepted (returns 1), matching glibc.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn mallopt(param: c_int, value: c_int) -> c_int {
    // glibc's modern malloc treats `mallopt` as a PERMISSIVE NO-OP, and the ABI
    // contract is the host's answer. Measured on host glibc 2.42: every input
    // probed returns 1 — all documented knob ids (-8..=8), unknown ids (99,
    // -99), INT_MIN/INT_MAX values, and the values M_CHECK_ACTION/M_PERTURB are
    // documented to validate against. fl used to invent a range rule for
    // M_MXFAST (accept 0..=160, reject outside) and answered 0 there, which was
    // seven rows of divergence in conformance_diff_mallopt (-100, -1, 161, 162,
    // 1024, 131072, INT_MAX) while every other arm matched.
    //
    // The parameters are accepted and ignored, exactly as the host ignores them.
    // If fl ever honours a knob, the RETURN CONTRACT must stay 1 for every
    // input the host accepts, or this gate is the thing that will say so.
    let _ = (param, value);
    1
}

// ---------------------------------------------------------------------------
// malloc_usable_size
// ---------------------------------------------------------------------------

/// GNU `malloc_usable_size` -- returns the number of usable bytes in the
/// allocation pointed to by `ptr`.
///
/// If `ptr` is null, returns 0.
///
/// # Safety
///
/// `ptr` must be null or a valid pointer returned by `malloc`/`calloc`/`realloc`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn malloc_usable_size(ptr: *mut c_void) -> usize {
    if ptr.is_null() {
        return 0;
    }

    // Static bump and reclaiming overflow mappings carry exact requested sizes.
    if let Some(size) = unsafe { bump_allocation_size(ptr) } {
        return size;
    }

    if let Some((_, requested)) = segment_exact_live_view(ptr) {
        return requested;
    }

    let addr = ptr as usize;

    // Look up in membrane arena first
    if let Some(pipeline) = crate::membrane_state::ready_pipeline()
        && let Some(slot) = pipeline.arena.lookup(addr)
        && slot.user_base == addr
    {
        return slot.user_size;
    }

    if let Some(size) = fallback_size(ptr) {
        return size;
    }

    // For all other pointers (fallback, host-allocated), return 0.
    // We cannot safely delegate to the host malloc_usable_size because
    // our unversioned export shadows the host's versioned symbol, causing
    // infinite recursion.  Returning 0 is safe — callers that need exact
    // sizes should use their own tracking.
    0
}

// ---------------------------------------------------------------------------
// malloc_trim
// ---------------------------------------------------------------------------

/// GNU `malloc_trim` -- release free memory from the allocator back to the OS.
///
/// Returns 1 if at least one idle mapping was unmapped, 0 otherwise. Failed
/// mappings stay cached for reuse or retry. The arena has no trimmable brk
/// top chunk, so pad does not affect it or the independent whole mappings.
/// Live blocks, quarantined blocks and small-block superblocks are untouched.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn malloc_trim(_pad: usize) -> c_int {
    // SAFETY: releases only idle cached large mmap blocks owned by our arena cache.
    c_int::from(unsafe { arena_large_cache_purge() } != 0)
}

// ---------------------------------------------------------------------------
// mallinfo / mallinfo2
// ---------------------------------------------------------------------------

/// The `mallinfo` struct returned by `mallinfo()`.
///
/// Fields use `c_int` (which truncates on 64-bit systems where total
/// allocations exceed 2 GiB). Use `mallinfo2` for accurate results.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct Mallinfo {
    pub arena: c_int,
    pub ordblks: c_int,
    pub smblks: c_int,
    pub hblks: c_int,
    pub hblkhd: c_int,
    pub usmblks: c_int,
    pub fsmblks: c_int,
    pub uordblks: c_int,
    pub fordblks: c_int,
    pub keepcost: c_int,
}

/// The `mallinfo2` struct returned by `mallinfo2()`.
///
/// Same as `mallinfo` but uses `usize` (size_t) fields.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct Mallinfo2 {
    pub arena: usize,
    pub ordblks: usize,
    pub smblks: usize,
    pub hblks: usize,
    pub hblkhd: usize,
    pub usmblks: usize,
    pub fsmblks: usize,
    pub uordblks: usize,
    pub fordblks: usize,
    pub keepcost: usize,
}

/// Collect raw allocation statistics from the flat-combining allocator stats state.
fn collect_alloc_stats() -> (usize, usize, usize) {
    let snapshot = snapshot_alloc_stats();
    (
        snapshot.live_bytes,
        snapshot.active_allocations,
        snapshot.peak_usage.max(snapshot.live_bytes),
    )
}

/// GNU `mallinfo` -- returns allocation statistics.
///
/// Note: `c_int` fields truncate values exceeding `i32::MAX`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn mallinfo() -> Mallinfo {
    let (allocated, count, capacity) = collect_alloc_stats();
    let free_space = capacity.saturating_sub(allocated);
    Mallinfo {
        arena: capacity.min(c_int::MAX as usize) as c_int,
        ordblks: count.min(c_int::MAX as usize) as c_int,
        smblks: 0,
        hblks: 0,
        hblkhd: 0,
        usmblks: 0,
        fsmblks: 0,
        uordblks: allocated.min(c_int::MAX as usize) as c_int,
        fordblks: free_space.min(c_int::MAX as usize) as c_int,
        keepcost: 0,
    }
}

/// GNU `mallinfo2` -- returns allocation statistics with `size_t` fields.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn mallinfo2() -> Mallinfo2 {
    let (allocated, count, capacity) = collect_alloc_stats();
    let free_space = capacity.saturating_sub(allocated);
    Mallinfo2 {
        arena: capacity,
        ordblks: count,
        smblks: 0,
        hblks: 0,
        hblkhd: 0,
        usmblks: 0,
        fsmblks: 0,
        uordblks: allocated,
        fordblks: free_space,
        keepcost: 0,
    }
}

// ---------------------------------------------------------------------------
// malloc_stats
// ---------------------------------------------------------------------------

/// GNU `malloc_stats` -- print allocation statistics to stderr.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn malloc_stats() {
    let info = unsafe { mallinfo2() };
    let msg = format!(
        "Arena 0:\nsystem bytes     = {}\nin use bytes     = {}\nTotal (incl. mmap):\nsystem bytes     = {}\nin use bytes     = {}\nmax mmap regions = {}\nmax mmap bytes   = {}\n",
        info.arena, info.uordblks, info.arena, info.uordblks, info.hblks, info.hblkhd,
    );
    // SAFETY: write(2, buf, len) - writing to stderr fd. Raw: a statistics
    // report is not a cancellation point here (`msg` would leak in the unwind).
    unsafe {
        crate::unistd_abi::sys_write_fd(2, msg.as_ptr().cast(), msg.len());
    }
}

// ---------------------------------------------------------------------------
// malloc_info
// ---------------------------------------------------------------------------

/// GNU `malloc_info` -- print allocation statistics as XML to `stream`.
///
/// `options` must be 0. Returns 0 on success, -1 on error.
///
/// # Safety
///
/// `stream` must be a valid `FILE*` pointer.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn malloc_info(options: c_int, stream: *mut c_void) -> c_int {
    if options != 0 || stream.is_null() {
        unsafe { set_abi_errno(EINVAL as c_int) };
        return -1;
    }

    let info = unsafe { mallinfo2() };

    // Populate the sizes block from the per-size-class histogram the allocator
    // already maintains on every alloc and free.
    //
    // It used to be emitted empty. Host glibc publishes one entry per occupied
    // bin there -- a live probe of this host's glibc 2.42 returned 24 of them --
    // so an empty block was a real divergence, and fl was already tracking
    // exactly the data needed to close it (see `per_size_class_snapshot`).
    //
    // fl's classes are EXACT sizes rather than glibc's ranges, so `from` and `to`
    // are equal, which is the same convention glibc itself uses for its
    // exact-size bins. The counts are live objects per class, so `total` is the
    // class size times the count. The final bin is the large-allocation
    // catch-all, which has no single size and is therefore skipped rather than
    // reported with a misleading one.
    let counts = per_size_class_counts();
    let mut sizes_xml = String::new();
    for (index, &count) in counts
        .iter()
        .enumerate()
        .take(frankenlibc_core::malloc::size_class::NUM_SIZE_CLASSES)
    {
        if count == 0 {
            continue;
        }
        let class_size = frankenlibc_core::malloc::size_class::bin_size(index);
        if class_size == 0 {
            continue;
        }
        sizes_xml.push_str(&format!(
            "<size from=\"{class_size}\" to=\"{class_size}\" total=\"{}\" count=\"{count}\"/>\n",
            class_size.saturating_mul(count),
        ));
    }

    let xml = format!(
        "<malloc version=\"1\">\n<heap nr=\"0\">\n<sizes>\n{sizes_xml}</sizes>\n<total type=\"fast\" count=\"0\" size=\"0\"/>\n<total type=\"rest\" count=\"{}\" size=\"{}\"/>\n<system type=\"current\" size=\"{}\"/>\n<system type=\"max\" size=\"{}\"/>\n<aspace type=\"total\" size=\"{}\"/>\n<aspace type=\"mprotect\" size=\"{}\"/>\n</heap>\n<total type=\"fast\" count=\"0\" size=\"0\"/>\n<total type=\"rest\" count=\"{}\" size=\"{}\"/>\n<system type=\"current\" size=\"{}\"/>\n<system type=\"max\" size=\"{}\"/>\n<aspace type=\"total\" size=\"{}\"/>\n<aspace type=\"mprotect\" size=\"{}\"/>\n</malloc>\n",
        info.ordblks,
        info.uordblks,
        info.arena,
        info.arena,
        info.arena,
        info.arena,
        info.ordblks,
        info.uordblks,
        info.arena,
        info.arena,
        info.arena,
        info.arena,
    );

    // Write through fl's OWN `fputs` rather than a link-time `extern "C" fputs`.
    //
    // WHY THIS CHANGED. The declaration that used to sit here bound to whichever
    // `fputs` the linker chose: fl's in a deployed preload, glibc's in a test
    // binary where fl's `#[no_mangle]` exports are disabled. So which stdio
    // received the caller's stream was decided by LINK ORDER rather than by the
    // caller, and the two are not interchangeable — a `FILE*` from one libc handed
    // to the other's `fputs` is a foreign pointer. That is not theoretical: the
    // first version of `conformance_diff_malloc_info_sizes` drove this function
    // with a `FILE*` from fl's own `fdopen` and SIGSEGV'd, because the link-time
    // `fputs` had resolved to glibc.
    //
    // Calling fl's implementation directly makes the binding deterministic and
    // makes the tested path the shipped path. The contract is unchanged and is the
    // ordinary C one: the stream must come from the same libc as the function
    // writing to it.
    let c_xml = std::ffi::CString::new(xml).unwrap_or_default();
    // SAFETY: `c_xml` is NUL-terminated and the caller guarantees `stream` is a
    // valid FILE* belonging to this libc.
    let rc = unsafe { crate::stdio_abi::fputs(c_xml.as_ptr(), stream) };
    if rc < 0 { -1 } else { 0 }
}

// ---------------------------------------------------------------------------
// Helper: page size
// ---------------------------------------------------------------------------

#[inline]
fn page_size() -> usize {
    // SAFETY: sysconf(_SC_PAGESIZE) is always safe and returns the page size.
    let ps = unsafe { crate::unistd_abi::sysconf(libc::_SC_PAGESIZE) };
    if ps > 0 { ps as usize } else { 4096 }
}

// ===========================================================================
// __libc_* internal aliases — glibc exports these for internal use
// ===========================================================================

/// `__libc_freeres` — release all libc internal resources (no-op).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_freeres() {}

// NO UNIT TESTS IN THIS FILE — they would never run (bd-7s4j33).
//
// `pub mod malloc_abi` is declared `#[cfg(not(test))]` in lib.rs, because this
// module exports #[no_mangle] malloc/free/memcpy/strlen that would shadow the system
// allocator inside a test binary and deadlock it. That gate excludes the WHOLE module
// from the `--lib` test target, so any `#[cfg(test)] mod tests` here is compiled out
// and silently never executes. Two tests sat here doing exactly that until 2026-07-26;
// `cargo test -p frankenlibc-abi --lib` reported success without running either.
//
// Put allocator tests in `tests/malloc_abi_test.rs` instead, where they link the real
// cdylib surface and actually run. `tests/malloc_abi_no_dead_unit_tests.rs` enforces
// this mechanically — it fails if a `#[cfg(test)]` block reappears in this file.
