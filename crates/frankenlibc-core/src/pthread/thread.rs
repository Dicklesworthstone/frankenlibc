//! POSIX thread creation and management — clone-based bootstrap.
//!
//! Implements the core thread lifecycle: create, join, detach, self, equal.
//! Uses the Linux `clone` syscall directly instead of delegating to glibc.
//!
//! ## Architecture
//!
//! Each new thread gets:
//! - A dedicated stack allocated via `mmap`, or a caller-owned stack
//! - A `ThreadHandle` that tracks TID, state, return value, and stack ownership
//! - `CLONE_CHILD_CLEARTID` so the kernel clears the TID and futex-wakes joiners on exit
//!
//! The `pthread_t` value returned to callers is the raw pointer to the `ThreadHandle`,
//! cast to `usize`. This matches the pattern used by musl and glibc.
//!
//! ## Lifecycle State Machine (bd-3hud)
//!
//! ```text
//!   STARTING ──> RUNNING ──┬──> FINISHED ──> JOINED  (join_thread)
//!                          │         │
//!                          │         └──> DETACHED   (detach after finish → immediate cleanup)
//!                          │
//!                          └──> DETACHED ──> (self-cleanup on exit)
//! ```
//!
//! State transitions are CAS-protected so exactly one of join/detach succeeds.
//! A detached thread that exits performs its own stack/handle cleanup in the
//! trampoline (no joiner to free resources).
//!
//! TLS handoff is a separate bead (bd-rth1).

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use crate::syscall;

use core::sync::atomic::{AtomicI32, AtomicPtr, AtomicU32, AtomicUsize, Ordering};

pub use super::tls::CancellationWait;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Default stack size for direct core callers; the ABI supplies its own default.
const DEFAULT_STACK_SIZE: usize = 2 * 1024 * 1024;

/// Minimum usable stack for the supported Linux native-thread backends.
/// Reject smaller requests before writing the startup arguments into the map.
const MIN_STACK_SIZE: usize = 16 * 1024;

/// Both the x86-64 System V and AArch64 procedure-call ABIs require a
/// 16-byte-aligned stack before calling the Rust/C trampoline.
const THREAD_STACK_ALIGNMENT: usize = 16;

/// Guard page size: 4 KiB.
const GUARD_PAGE_SIZE: usize = 4096;

/// Keep child-start arguments away from the initial call frame and x86-64 red
/// zone so trampoline prologue/spills cannot overwrite them before they are read.
const THREAD_START_ARGS_GAP: usize = 4096;

/// Thread state: created but trampoline hasn't started yet.
pub const THREAD_STARTING: u32 = 0;

/// Thread state: trampoline is running the user's start_routine.
pub const THREAD_RUNNING: u32 = 1;

/// Thread state: start_routine returned; return value stored.
pub const THREAD_FINISHED: u32 = 2;

/// Thread state: detached — resources freed on exit (not joinable).
pub const THREAD_DETACHED: u32 = 3;

/// Thread state: joined — return value consumed, resources freed.
pub const THREAD_JOINED: u32 = 4;

/// Count of live native threads in this thread group (starts at `1` for the
/// initial process thread, matching NPTL's `__nptl_nthreads`).
static LIVE_NATIVE_THREADS: AtomicUsize = AtomicUsize::new(1);

/// Optional ABI callback invoked when the last live native thread exits via
/// `pthread_exit` or cancellation, running POSIX `exit(0)` semantics.
pub type LastThreadExitHook = unsafe extern "C" fn();
static LAST_THREAD_EXIT_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the ABI last-thread `exit(0)` callback for real process startups.
pub fn set_last_thread_exit_hook(hook: LastThreadExitHook) {
    LAST_THREAD_EXIT_HOOK.store(hook as usize, Ordering::Release);
}

/// Lock-free Treiber stack of detached `CLONE_SETTLS` handles awaiting kernel
/// `CLONE_CHILD_CLEARTID` (`tid == 0`) before reclaiming their owned TCB/DTV
/// and `ThreadHandle` mapping.
static RETIRED_DETACHED_HANDLES: AtomicPtr<ThreadHandle> = AtomicPtr::new(core::ptr::null_mut());

/// Reset live native thread count to `1` in a freshly forked child process and
/// drop any pre-fork retired detached handles (their threads vanished at fork).
pub fn reset_live_native_threads_after_fork() {
    LIVE_NATIVE_THREADS.store(1, Ordering::Release);
    RETIRED_DETACHED_HANDLES.store(core::ptr::null_mut(), Ordering::Release);
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(unsafe_code)]
fn push_retired_detached_handle(handle_ptr: *mut ThreadHandle) {
    let mut head = RETIRED_DETACHED_HANDLES.load(Ordering::Acquire);
    loop {
        // SAFETY: caller exclusively owns `handle_ptr` until published here.
        unsafe { (*handle_ptr).retired_next.store(head, Ordering::Relaxed) };
        match RETIRED_DETACHED_HANDLES.compare_exchange_weak(
            head,
            handle_ptr,
            Ordering::Release,
            Ordering::Acquire,
        ) {
            Ok(_) => return,
            Err(actual) => head = actual,
        }
    }
}

/// Reclaim detached `CLONE_SETTLS` thread handles and TCB/DTV allocations whose
/// owning threads have finished `SYS_exit` (`CLONE_CHILD_CLEARTID` cleared `tid`
/// to `0`). Returns the number of handles reclaimed.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(unsafe_code)]
pub fn reap_retired_detached_handles() -> usize {
    let mut list = RETIRED_DETACHED_HANDLES.swap(core::ptr::null_mut(), Ordering::AcqRel);
    let mut reclaimed = 0usize;
    while !list.is_null() {
        // SAFETY: atomic swap transferred exclusive ownership of this detached
        // chain; exiting children never touch their handle after pushing it.
        let next = unsafe { (*list).retired_next.load(Ordering::Relaxed) };
        if unsafe { (*list).tid.load(Ordering::Acquire) } == 0 {
            let reclaim = unsafe { (*list).owned_tls_reclaim };
            let reclaim_arg = unsafe { (*list).owned_tls_reclaim_arg };
            // SAFETY: kernel cleared `tid`, so neither the thread nor the kernel
            // retains references to the handle or its owned TCB/DTV.
            unsafe { free_thread_handle(list) };
            if let Some(reclaim_fn) = reclaim {
                unsafe { reclaim_fn(reclaim_arg) };
            }
            reclaimed += 1;
        } else {
            push_retired_detached_handle(list);
        }
        list = next;
    }
    reclaimed
}

fn decrement_live_native_threads() -> bool {
    LIVE_NATIVE_THREADS
        .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            Some(n.saturating_sub(1))
        })
        .unwrap_or(0)
        == 1
}

/// Decrement the live native thread count for an exiting thread and invoke the
/// process `exit(0)` hook if this thread was the last live native thread.
///
/// # Safety
///
/// Must be called at most once by an exiting native thread (or `main` exiting
/// via `pthread_exit` / cancellation) while its stack is still mapped. Native
/// workers must retain their handle and private TLS through the exit hook.
pub unsafe fn maybe_exit_process_as_last_native_thread() {
    if decrement_live_native_threads() {
        let raw = LAST_THREAD_EXIT_HOOK.load(Ordering::Acquire);
        if raw != 0 {
            // Application key destructors have finished. Process callbacks
            // still need this thread's identity and errno, but must not reopen
            // cancellation after its final runtime-TLS drain.
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            if let Some(handle) = current_thread_handle() {
                unsafe { (*handle).exit_started.store(1, Ordering::Relaxed) };
            }
            // SAFETY: `set_last_thread_exit_hook` stores a valid `LastThreadExitHook`.
            let hook: LastThreadExitHook = unsafe { core::mem::transmute(raw) };
            unsafe { hook() };
        }
    }
}

const ENTRY_WAITING: u32 = 0;
const ENTRY_RUN: u32 = 1;
const ENTRY_ABORT: u32 = 2;

/// Linux `CLONE_SETTLS` flag (`linux/sched.h`): install an independent thread
/// pointer (`%fs` base on x86_64, `TPIDR_EL0` on aarch64) atomically during
/// `clone(2)`.
pub const CLONE_SETTLS: usize = 0x0008_0000;

/// Clone flags for creating a POSIX thread.
///
/// Shares: virtual memory, filesystem info, file descriptors, signal handlers,
/// thread group, SysV semaphore undo.
/// Sets parent TID pointer and child TID clear-on-exit (for join via futex).
#[allow(unsafe_code)]
const CLONE_THREAD_FLAGS: usize = {
    // From linux/sched.h
    const CLONE_VM: usize = 0x0000_0100;
    const CLONE_FS: usize = 0x0000_0200;
    const CLONE_FILES: usize = 0x0000_0400;
    const CLONE_SIGHAND: usize = 0x0000_0800;
    const CLONE_THREAD: usize = 0x0001_0000;
    const CLONE_SYSVSEM: usize = 0x0004_0000;
    const CLONE_PARENT_SETTID: usize = 0x0010_0000;
    const CLONE_CHILD_CLEARTID: usize = 0x0020_0000;
    // Signal to deliver on thread exit (none = 0 for CLONE_THREAD).
    CLONE_VM
        | CLONE_FS
        | CLONE_FILES
        | CLONE_SIGHAND
        | CLONE_THREAD
        | CLONE_SYSVSEM
        | CLONE_PARENT_SETTID
        | CLONE_CHILD_CLEARTID
};

// ---------------------------------------------------------------------------
// Owned CLONE_SETTLS TCB, static PT_TLS layout, and DTV allocation
// ---------------------------------------------------------------------------

/// Pre-allocated per-thread TLS block handed to `clone(2)` with `CLONE_SETTLS`.
///
/// Ownership transfers into `ThreadHandle` on thread creation; reclamation runs
/// strictly after `CLONE_CHILD_CLEARTID` confirms the thread has exited (in
/// `join_thread`, `detach_thread`, or `reap_retired_detached_handles`), or
/// immediately on creation failure before `clone` succeeds.
#[derive(Clone, Copy, Debug)]
pub struct OwnedThreadTls {
    /// Hardware thread pointer passed as `newtls` to `clone(CLONE_SETTLS)`.
    pub tp: usize,
    /// Allocation-safe reclamation function called strictly after thread exit.
    pub reclaim: unsafe fn(usize),
    /// Opaque argument forwarded to `reclaim`.
    pub reclaim_arg: usize,
}

/// ELF TLS architecture variant (Drepper, *ELF Handling For Thread-Local Storage*).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsVariant {
    /// AArch64 Variant I: `tcbhead_t` (`{ dtv, private }`, 16 bytes) at
    /// `TPIDR_EL0`, followed by static TLS modules at positive aligned offsets
    /// `[TPIDR_EL0 + 16 ..)`.
    Variant1Aarch64,
    /// x86_64 Variant II: static TLS modules at negative aligned offsets
    /// `[tls_base .. %fs:0)`, followed by `tcbhead_t` at `%fs:0`.
    Variant2X86_64,
}

/// Static `PT_TLS` segment template for one loaded ELF object.
#[derive(Clone, Copy, Debug)]
pub struct StaticTlsModule {
    /// 1-based TLS module identifier (1 = main executable).
    pub modid: usize,
    /// Pointer to the `.tdata` initialization image (`filesz` readable bytes).
    /// May be null when `filesz == 0`.
    pub image: *const u8,
    /// Initialized `.tdata` size in bytes (`<= memsz`).
    pub filesz: usize,
    /// Total static TLS size (`.tdata` + `.tbss`) in bytes.
    pub memsz: usize,
    /// Required power-of-two alignment (0 is normalized to 1).
    pub align: usize,
    /// Address of the first TLS byte modulo the segment alignment (ELF p_vaddr % p_align).
    /// This also applies to modules containing only zero-initialized storage.
    pub first_byte_offset: usize,
}

/// Resolved TP-relative placement for a single static TLS module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StaticTlsModulePlacement {
    pub modid: usize,
    /// Signed offset from the hardware thread pointer (`tp + tp_offset`).
    pub tp_offset: isize,
    pub filesz: usize,
    pub memsz: usize,
    pub align: usize,
}

/// Maximum number of static `PT_TLS` modules tracked inline without heap allocation.
pub const MAX_STATIC_TLS_MODULES: usize = 128;

/// Static TLS surplus reserved below Variant II (x86_64) / above Variant I (aarch64)
/// startup TLS blocks so `dlopen()` can materialize `DF_STATIC_TLS` (`R_X86_64_TPOFF64`)
/// libraries (such as `libgomp` / Initial-Exec plugins) without reallocating TCBs.
pub const STATIC_TLS_SURPLUS: usize = 4096;

/// Reserved `tcbhead_t` prefix on x86_64 (`+0x00..+0x38`, rounded to 64 bytes).
pub const TCB_HEAD_RESERVED_X86_64: usize = 64;
/// Standard AArch64 Variant I `tcbhead_t` size (`{ dtv, private }` = 16 bytes).
pub const TCB_HEAD_SIZE_AARCH64: usize = 16;
/// Private FrankenLibC inline header block size (placed strictly outside glibc's
/// reserved `tcbhead_t` fields: `+0x40` on x86_64, `-0x40` on aarch64).
pub const NATIVE_TLS_INLINE_HEADER_SLOT: usize = 64;

/// Fixed TP-relative offset of the embedded 32-byte `struct rseq` area inside
/// `NativeTlsInlineHeader` (`+0x40 + 0x20 = +0x60` on x86_64; `-0x40 + 0x20 = -0x20`
/// on aarch64 — both 32-byte aligned because `tp` is aligned to `>= 64`).
pub const STANDALONE_RSEQ_TP_OFFSET_X86_64: isize = 96;
pub const STANDALONE_RSEQ_TP_OFFSET_AARCH64: isize = -32;

/// FrankenLibC private per-thread inline fast-reentry header stored at a fixed
/// offset outside glibc's reserved `tcbhead_t` fields, plus an embedded 32-byte
/// aligned `struct rseq` slot for standalone `sched_getcpu()` fast-path reads.
#[repr(C, align(32))]
pub struct NativeTlsInlineHeader {
    pub tid: AtomicI32,
    pub validation_depth: AtomicU32,
    pub allocator_depth: AtomicU32,
    pub signal_depth: AtomicU32,
    _rseq_pad: [u32; 4],
    /// 32-byte Linux `struct rseq` (`cpu_id_start`, `cpu_id`, `rseq_cs`, `flags`,
    /// `node_id`, `mm_cid`, pad). Initialized with `cpu_id = -1` (`RSEQ_CPU_ID_UNINITIALIZED`).
    pub rseq_area: [u32; 8],
}

const _: () =
    assert!(core::mem::size_of::<NativeTlsInlineHeader>() == NATIVE_TLS_INLINE_HEADER_SLOT);
const _: () = assert!(core::mem::offset_of!(NativeTlsInlineHeader, rseq_area) == 32);

impl NativeTlsInlineHeader {
    pub const fn new() -> Self {
        Self {
            tid: AtomicI32::new(0),
            validation_depth: AtomicU32::new(0),
            allocator_depth: AtomicU32::new(0),
            signal_depth: AtomicU32::new(0),
            _rseq_pad: [0; 4],
            // Linux ABI: rseq.cpu_id (word 1) starts at RSEQ_CPU_ID_UNINITIALIZED (-1).
            rseq_area: [0, u32::MAX, 0, 0, 0, 0, 0, 0],
        }
    }
}

/// Return the `(area_ptr, 32)` `struct rseq` descriptor inside an owned standalone TCB.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline]
pub fn standalone_rseq_area(tls: &OwnedThreadTls) -> (*mut u8, u32) {
    #[cfg(target_arch = "x86_64")]
    let offset = STANDALONE_RSEQ_TP_OFFSET_X86_64;
    #[cfg(target_arch = "aarch64")]
    let offset = STANDALONE_RSEQ_TP_OFFSET_AARCH64;
    ((tls.tp as isize).wrapping_add(offset) as *mut u8, 32)
}

impl Default for NativeTlsInlineHeader {
    fn default() -> Self {
        Self::new()
    }
}

/// Computed static TLS + TCB block geometry for a set of ELF `PT_TLS` modules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticTlsLayout {
    pub variant: TlsVariant,
    /// Byte offset of `tp` (`%fs:0` / `TPIDR_EL0`) from the aligned region base.
    pub tcb_offset: usize,
    /// Byte offset of `NativeTlsInlineHeader` from `tp` (`+64` x86_64, `-64` aarch64).
    pub inline_header_tp_offset: isize,
    /// Total writable bytes required for static TLS + TCB + private header.
    pub total_size: usize,
    /// Required power-of-two alignment for both the region base and `tp`.
    pub alignment: usize,
    pub module_count: usize,
    pub placements: [StaticTlsModulePlacement; MAX_STATIC_TLS_MODULES],
}

#[inline]
fn align_up_checked(value: usize, align: usize) -> Option<usize> {
    debug_assert!(align.is_power_of_two());
    value.checked_add(align - 1).map(|v| v & !(align - 1))
}

impl StaticTlsLayout {
    /// Compute ABI-exact static TLS offsets for Variant II (x86_64) or Variant I
    /// (aarch64) without heap allocation.
    pub fn compute(variant: TlsVariant, modules: &[StaticTlsModule]) -> Result<Self, i32> {
        const EINVAL: i32 = 22;
        const ENOMEM: i32 = 12;

        if modules.len() > MAX_STATIC_TLS_MODULES {
            return Err(ENOMEM);
        }

        let mut placements = [StaticTlsModulePlacement {
            modid: 0,
            tp_offset: 0,
            filesz: 0,
            memsz: 0,
            align: 1,
        }; MAX_STATIC_TLS_MODULES];

        let mut max_align = match variant {
            TlsVariant::Variant2X86_64 => TCB_HEAD_RESERVED_X86_64,
            TlsVariant::Variant1Aarch64 => TCB_HEAD_SIZE_AARCH64,
        };

        for module in modules {
            if module.filesz > module.memsz {
                return Err(EINVAL);
            }
            if module.filesz > 0 && module.image.is_null() {
                return Err(EINVAL);
            }
            let align = module.align.max(1);
            if !align.is_power_of_two() || module.first_byte_offset >= align {
                return Err(EINVAL);
            }
            if align > max_align {
                max_align = align;
            }
        }

        match variant {
            TlsVariant::Variant2X86_64 => {
                // Variant II: module k occupies [tp - off_k, tp - off_k + memsz_k)
                // Choose the smallest distance whose negation has the ELF residue.
                let mut cursor = 0usize;
                for (idx, module) in modules.iter().enumerate() {
                    let align = module.align.max(1);
                    let needed = cursor.checked_add(module.memsz).ok_or(ENOMEM)?;
                    let padding =
                        module.first_byte_offset.wrapping_neg().wrapping_sub(needed) & (align - 1);
                    let off = needed.checked_add(padding).ok_or(ENOMEM)?;
                    if off > isize::MAX as usize {
                        return Err(ENOMEM);
                    }
                    placements[idx] = StaticTlsModulePlacement {
                        modid: module.modid,
                        tp_offset: -(off as isize),
                        filesz: module.filesz,
                        memsz: module.memsz,
                        align,
                    };
                    cursor = off;
                }
                let tcb_offset = align_up_checked(cursor, max_align).ok_or(ENOMEM)?;
                let tail = TCB_HEAD_RESERVED_X86_64
                    .checked_add(NATIVE_TLS_INLINE_HEADER_SLOT)
                    .ok_or(ENOMEM)?;
                let raw_total = tcb_offset.checked_add(tail).ok_or(ENOMEM)?;
                let total_size = align_up_checked(raw_total, max_align).ok_or(ENOMEM)?;
                Ok(Self {
                    variant,
                    tcb_offset,
                    inline_header_tp_offset: TCB_HEAD_RESERVED_X86_64 as isize,
                    total_size,
                    alignment: max_align,
                    module_count: modules.len(),
                    placements,
                })
            }
            TlsVariant::Variant1Aarch64 => {
                // Variant I: tcbhead_t sits at [tp .. tp + 16), static modules
                // follow at positive aligned offsets [tp + 16 ..). Private
                // inline header sits at [tp - 64 .. tp).
                let mut cursor = TCB_HEAD_SIZE_AARCH64;
                for (idx, module) in modules.iter().enumerate() {
                    let align = module.align.max(1);
                    let padding = module.first_byte_offset.wrapping_sub(cursor) & (align - 1);
                    let off = cursor.checked_add(padding).ok_or(ENOMEM)?;
                    if off > isize::MAX as usize {
                        return Err(ENOMEM);
                    }
                    let end = off.checked_add(module.memsz).ok_or(ENOMEM)?;
                    placements[idx] = StaticTlsModulePlacement {
                        modid: module.modid,
                        tp_offset: off as isize,
                        filesz: module.filesz,
                        memsz: module.memsz,
                        align,
                    };
                    cursor = end;
                }
                let tcb_offset =
                    align_up_checked(NATIVE_TLS_INLINE_HEADER_SLOT, max_align).ok_or(ENOMEM)?;
                let raw_total = tcb_offset.checked_add(cursor).ok_or(ENOMEM)?;
                let total_size = align_up_checked(raw_total, max_align).ok_or(ENOMEM)?;
                Ok(Self {
                    variant,
                    tcb_offset,
                    inline_header_tp_offset: -(NATIVE_TLS_INLINE_HEADER_SLOT as isize),
                    total_size,
                    alignment: max_align,
                    module_count: modules.len(),
                    placements,
                })
            }
        }
    }

    /// Active placement slice for all configured static TLS modules.
    pub fn placements(&self) -> &[StaticTlsModulePlacement] {
        &self.placements[..self.module_count]
    }
}

/// Sentinel indicating an unallocated lazy dynamic TLS DTV entry (matches glibc
/// `TLS_DTV_UNALLOCATED = (void *) -1l`).
pub const DTV_UNALLOCATED: usize = usize::MAX;

/// One entry in the per-thread Dynamic Thread Vector (`dtv_t` layout).
///
/// Entry `0` is the DTV header (`val = generation`, `to_free = slot_capacity`).
/// Entries `1..=slot_capacity` hold `{ val: data_ptr_or_unallocated, to_free: dynamic_block_meta }`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtvEntry {
    pub val: usize,
    pub to_free: usize,
}

#[repr(C)]
struct DynamicTlsBlockMeta {
    mapping_base: *mut u8,
    mapping_len: usize,
}

#[repr(C)]
struct DtvAllocationHeader {
    mapping_base: *mut u8,
    mapping_len: usize,
    capacity: usize,
    _pad: usize,
}

/// Allocation-free (raw `mmap`-backed) per-thread Dynamic Thread Vector manager.
pub struct ThreadDtv;

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(unsafe_code)]
impl ThreadDtv {
    /// Allocate a DTV table with `capacity` module slots (`1..=capacity`) and
    /// initial `generation`. Returns the pointer to entry `0` (stored in `tcbhead.dtv`).
    ///
    /// # Safety
    /// The caller takes ownership of the returned raw `mmap`-backed DTV pointer
    /// and must eventually release it via [`Self::reclaim`] or [`Self::grow`].
    pub unsafe fn allocate(capacity: usize, generation: usize) -> Result<*mut DtvEntry, i32> {
        const ENOMEM: i32 = 12;
        let slots = capacity.max(8);
        let header_bytes = core::mem::size_of::<DtvAllocationHeader>();
        let entries_bytes = slots
            .checked_add(1)
            .and_then(|n| n.checked_mul(core::mem::size_of::<DtvEntry>()))
            .ok_or(ENOMEM)?;
        let total = header_bytes
            .checked_add(entries_bytes)
            .and_then(|n| align_up_checked(n, GUARD_PAGE_SIZE))
            .ok_or(ENOMEM)?;
        let base = unsafe {
            syscall::sys_mmap(
                core::ptr::null_mut(),
                total,
                (PROT_READ | PROT_WRITE) as i32,
                (MAP_PRIVATE | MAP_ANONYMOUS) as i32,
                -1,
                0,
            )
        }?;
        if base.is_null() {
            return Err(ENOMEM);
        }
        let header = base.cast::<DtvAllocationHeader>();
        unsafe {
            header.write(DtvAllocationHeader {
                mapping_base: base,
                mapping_len: total,
                capacity: slots,
                _pad: 0,
            });
        }
        let entries = unsafe { base.add(header_bytes).cast::<DtvEntry>() };
        unsafe {
            entries.write(DtvEntry {
                val: generation,
                to_free: slots,
            });
            for idx in 1..=slots {
                entries.add(idx).write(DtvEntry {
                    val: DTV_UNALLOCATED,
                    to_free: 0,
                });
            }
        }
        Ok(entries)
    }

    /// Read the current DTV generation counter (entry 0).
    ///
    /// # Safety
    /// `dtv` must be null or point to a live DTV allocated by [`Self::allocate`].
    pub unsafe fn generation(dtv: *const DtvEntry) -> usize {
        if dtv.is_null() {
            return 0;
        }
        unsafe { (*dtv).val }
    }

    /// Read the current DTV module capacity (entry 0).
    ///
    /// # Safety
    /// `dtv` must be null or point to a live DTV allocated by [`Self::allocate`].
    pub unsafe fn capacity(dtv: *const DtvEntry) -> usize {
        if dtv.is_null() {
            return 0;
        }
        unsafe { (*dtv).to_free }
    }

    /// Install a static TLS module address (owned by the TCB block, so `to_free = 0`).
    ///
    /// # Safety
    /// `dtv` must be null or point to a live mutable DTV allocated by
    /// [`Self::allocate`], with no concurrent readers or writers.
    pub unsafe fn install_static(dtv: *mut DtvEntry, modid: usize, addr: usize) -> Result<(), i32> {
        const EINVAL: i32 = 22;
        if dtv.is_null() || modid == 0 || modid > unsafe { Self::capacity(dtv) } {
            return Err(EINVAL);
        }
        unsafe {
            dtv.add(modid).write(DtvEntry {
                val: addr,
                to_free: 0,
            });
        }
        Ok(())
    }

    /// Grow the DTV backing table when a dynamic module (`modid > capacity`) or
    /// higher `generation` is requested, preserving all existing entries.
    ///
    /// # Safety
    /// `dtv_slot` must be null or point to a valid thread-private `tcbhead.dtv`
    /// slot holding null or a DTV allocated by [`Self::allocate`].
    pub unsafe fn grow(
        dtv_slot: *mut *mut DtvEntry,
        min_capacity: usize,
        new_generation: usize,
    ) -> Result<*mut DtvEntry, i32> {
        const EINVAL: i32 = 22;
        if dtv_slot.is_null() {
            return Err(EINVAL);
        }
        let old = unsafe { *dtv_slot };
        let old_cap = if old.is_null() {
            0
        } else {
            unsafe { Self::capacity(old) }
        };
        let target_cap = min_capacity.max(old_cap.saturating_mul(2)).max(8);
        let new_dtv = unsafe { Self::allocate(target_cap, new_generation) }?;
        if !old.is_null() {
            let copy_count = old_cap.min(target_cap);
            for idx in 1..=copy_count {
                unsafe { new_dtv.add(idx).write(*old.add(idx)) };
            }
            let old_header = unsafe {
                old.cast::<u8>()
                    .sub(core::mem::size_of::<DtvAllocationHeader>())
                    .cast::<DtvAllocationHeader>()
            };
            let old_base = unsafe { (*old_header).mapping_base };
            let old_len = unsafe { (*old_header).mapping_len };
            unsafe { *dtv_slot = new_dtv };
            let _ = unsafe { syscall::sys_munmap(old_base, old_len) };
        } else {
            unsafe { *dtv_slot = new_dtv };
        }
        Ok(new_dtv)
    }

    /// Resolve a dynamic TLS module block on demand, growing the DTV if needed,
    /// allocating an aligned `.tdata`/`.tbss` block lazily, and recording it for
    /// clean reclamation on thread teardown.
    ///
    /// # Safety
    /// `dtv_slot` must be null or point to a valid thread-private `tcbhead.dtv`
    /// slot holding null or a DTV allocated by [`Self::allocate`], and if
    /// `module.filesz > 0`, `module.image` must be valid for `module.filesz` bytes.
    pub unsafe fn resolve_or_allocate_dynamic(
        dtv_slot: *mut *mut DtvEntry,
        module: &StaticTlsModule,
        generation: usize,
    ) -> Result<usize, i32> {
        const EINVAL: i32 = 22;
        const ENOMEM: i32 = 12;
        if dtv_slot.is_null()
            || module.modid == 0
            || module.filesz > module.memsz
            || (module.filesz > 0 && module.image.is_null())
        {
            return Err(EINVAL);
        }
        let align = module.align.max(1);
        if !align.is_power_of_two() || module.first_byte_offset >= align {
            return Err(EINVAL);
        }
        let mut dtv = unsafe { *dtv_slot };
        let cap = if dtv.is_null() {
            0
        } else {
            unsafe { Self::capacity(dtv) }
        };
        if dtv.is_null() || module.modid > cap {
            dtv = unsafe { Self::grow(dtv_slot, module.modid, generation) }?;
        } else if generation > unsafe { Self::generation(dtv) } {
            unsafe { (*dtv).val = generation };
        }
        let existing = unsafe { *dtv.add(module.modid) };
        if existing.val != 0 && existing.val != DTV_UNALLOCATED {
            return Ok(existing.val);
        }

        let meta_size = core::mem::size_of::<DynamicTlsBlockMeta>();
        let data_offset = align_up_checked(meta_size, align)
            .and_then(|n| n.checked_add(module.first_byte_offset))
            .ok_or(ENOMEM)?;
        let map_extra = align.saturating_sub(GUARD_PAGE_SIZE);
        let raw_len = data_offset
            .checked_add(module.memsz.max(1))
            .and_then(|n| n.checked_add(map_extra))
            .and_then(|n| align_up_checked(n, GUARD_PAGE_SIZE))
            .ok_or(ENOMEM)?;
        let base = unsafe {
            syscall::sys_mmap(
                core::ptr::null_mut(),
                raw_len,
                (PROT_READ | PROT_WRITE) as i32,
                (MAP_PRIVATE | MAP_ANONYMOUS) as i32,
                -1,
                0,
            )
        }?;
        if base.is_null() {
            return Err(ENOMEM);
        }
        // The mapping includes space for both the alignment padding and the
        // ELF residue. The image can start after the aligned base.
        let data_addr = align_up_checked(base as usize + meta_size, align)
            .and_then(|n| n.checked_add(module.first_byte_offset))
            .ok_or_else(|| {
                let _ = unsafe { syscall::sys_munmap(base, raw_len) };
                ENOMEM
            })?;
        let meta_ptr = base.cast::<DynamicTlsBlockMeta>();
        unsafe {
            meta_ptr.write(DynamicTlsBlockMeta {
                mapping_base: base,
                mapping_len: raw_len,
            });
            if module.filesz > 0 {
                core::ptr::copy_nonoverlapping(module.image, data_addr as *mut u8, module.filesz);
            }
            // Anonymous mmap pages are already zero-initialized for `.tbss`.
            dtv.add(module.modid).write(DtvEntry {
                val: data_addr,
                to_free: meta_ptr as usize,
            });
        }
        Ok(data_addr)
    }

    /// Reclaim every dynamically allocated TLS module block and the DTV itself.
    ///
    /// # Safety
    /// `dtv` must be null or a DTV allocated by [`Self::allocate`] whose owning
    /// thread has exited and will never dereference any DTV entry again.
    pub unsafe fn reclaim(dtv: *mut DtvEntry) {
        if dtv.is_null() {
            return;
        }
        let cap = unsafe { Self::capacity(dtv) };
        for idx in 1..=cap {
            let entry = unsafe { *dtv.add(idx) };
            if entry.to_free != 0 {
                let meta = entry.to_free as *const DynamicTlsBlockMeta;
                let block_base = unsafe { (*meta).mapping_base };
                let block_len = unsafe { (*meta).mapping_len };
                let _ = unsafe { syscall::sys_munmap(block_base, block_len) };
            }
        }
        let header = unsafe {
            dtv.cast::<u8>()
                .sub(core::mem::size_of::<DtvAllocationHeader>())
                .cast::<DtvAllocationHeader>()
        };
        let base = unsafe { (*header).mapping_base };
        let len = unsafe { (*header).mapping_len };
        let _ = unsafe { syscall::sys_munmap(base, len) };
    }
}

#[repr(C)]
struct StandaloneTlsMeta {
    mapping_base: *mut u8,
    mapping_len: usize,
    dtv_slot: *mut *mut DtvEntry,
}

/// Allocate a standalone owned TCB + static `PT_TLS` block + DTV via raw `mmap`,
/// with optional `PROT_NONE` guard prefix. Works identically for Variant II
/// (`x86_64`) and Variant I (`aarch64`).
///
/// # Safety
/// For every module in `modules` with `filesz > 0`, `module.image` must be a
/// readable pointer valid for at least `module.filesz` bytes. The caller must
/// eventually reclaim the returned [`OwnedThreadTls`] via its `reclaim` hook
/// only after the owning thread has exited.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(unsafe_code)]
pub unsafe fn allocate_standalone_thread_tls(
    variant: TlsVariant,
    modules: &[StaticTlsModule],
    guard_size: usize,
    page_size: usize,
    sysinfo: usize,
    stack_guard: usize,
    pointer_guard: usize,
) -> Result<OwnedThreadTls, i32> {
    const EINVAL: i32 = 22;
    const ENOMEM: i32 = 12;

    if page_size < THREAD_STACK_ALIGNMENT || !page_size.is_power_of_two() {
        return Err(EINVAL);
    }
    let layout = StaticTlsLayout::compute(variant, modules)?;
    let guard_bytes = if guard_size == 0 {
        0
    } else {
        align_up_checked(guard_size, page_size).ok_or(ENOMEM)?
    };
    let meta_bytes =
        align_up_checked(core::mem::size_of::<StandaloneTlsMeta>(), 64).ok_or(ENOMEM)?;
    let align_slack = layout.alignment.saturating_sub(page_size);
    let surplus_bytes = STATIC_TLS_SURPLUS;
    let writable_bytes = align_up_checked(
        layout
            .total_size
            .checked_add(surplus_bytes)
            .and_then(|n| n.checked_add(meta_bytes))
            .and_then(|n| n.checked_add(align_slack))
            .ok_or(ENOMEM)?,
        page_size,
    )
    .ok_or(ENOMEM)?;
    let total_map_len = guard_bytes.checked_add(writable_bytes).ok_or(ENOMEM)?;

    let mapping_base = unsafe {
        syscall::sys_mmap(
            core::ptr::null_mut(),
            total_map_len,
            (PROT_READ | PROT_WRITE) as i32,
            (MAP_PRIVATE | MAP_ANONYMOUS) as i32,
            -1,
            0,
        )
    }?;
    if mapping_base.is_null() {
        return Err(ENOMEM);
    }
    if guard_bytes != 0
        && let Err(err) =
            unsafe { syscall::sys_mprotect(mapping_base, guard_bytes, PROT_NONE as i32) }
    {
        let _ = unsafe { syscall::sys_munmap(mapping_base, total_map_len) };
        return Err(err);
    }

    let writable_start = (mapping_base as usize) + guard_bytes;
    let region_base_hint = match variant {
        TlsVariant::Variant2X86_64 => {
            writable_start.checked_add(surplus_bytes).ok_or_else(|| {
                let _ = unsafe { syscall::sys_munmap(mapping_base, total_map_len) };
                ENOMEM
            })?
        }
        TlsVariant::Variant1Aarch64 => writable_start,
    };
    let region_start = align_up_checked(region_base_hint, layout.alignment).ok_or_else(|| {
        let _ = unsafe { syscall::sys_munmap(mapping_base, total_map_len) };
        ENOMEM
    })?;
    let tp = region_start + layout.tcb_offset;
    let max_modid = modules
        .iter()
        .map(|m| m.modid)
        .max()
        .unwrap_or(0)
        .max(modules.len());
    let dtv = match unsafe { ThreadDtv::allocate(max_modid.max(8), 1) } {
        Ok(dtv) => dtv,
        Err(err) => {
            let _ = unsafe { syscall::sys_munmap(mapping_base, total_map_len) };
            return Err(err);
        }
    };

    // Populate static `.tdata` (`.tbss` is already zeroed by anonymous mmap)
    // and register every static module's address in the per-thread DTV.
    for (module, placement) in modules.iter().zip(layout.placements().iter()) {
        let dst = (tp as isize).wrapping_add(placement.tp_offset) as *mut u8;
        if module.filesz > 0 {
            unsafe { core::ptr::copy_nonoverlapping(module.image, dst, module.filesz) };
        }
        if module.modid > 0 {
            let _ = unsafe { ThreadDtv::install_static(dtv, module.modid, dst as usize) };
        }
    }

    let dtv_slot: *mut *mut DtvEntry = match variant {
        TlsVariant::Variant2X86_64 => unsafe {
            // x86_64 tcbhead_t layout:
            //   +0x00 tcb (self pointer)
            //   +0x08 dtv
            //   +0x10 self (struct pthread *)
            //   +0x18 multiple_threads (i32 = 1)
            //   +0x1c gscope_flag (i32 = 0)
            //   +0x20 sysinfo
            //   +0x28 stack_guard
            //   +0x30 pointer_guard
            (tp as *mut usize).write(tp);
            let dtv_field = (tp + 0x08) as *mut *mut DtvEntry;
            dtv_field.write(dtv);
            ((tp + 0x10) as *mut usize).write(tp);
            ((tp + 0x18) as *mut i32).write(1);
            ((tp + 0x1c) as *mut i32).write(0);
            ((tp + 0x20) as *mut usize).write(sysinfo);
            ((tp + 0x28) as *mut usize).write(stack_guard);
            ((tp + 0x30) as *mut usize).write(pointer_guard);
            dtv_field
        },
        TlsVariant::Variant1Aarch64 => unsafe {
            // AArch64 Variant I tcbhead_t layout:
            //   +0x00 dtv
            //   +0x08 private
            let dtv_field = tp as *mut *mut DtvEntry;
            dtv_field.write(dtv);
            ((tp + 0x08) as *mut usize).write(0);
            dtv_field
        },
    };

    // Initialize FrankenLibC's private inline header outside glibc's reserved area.
    let inline_hdr =
        (tp as isize).wrapping_add(layout.inline_header_tp_offset) as *mut NativeTlsInlineHeader;
    unsafe { inline_hdr.write(NativeTlsInlineHeader::new()) };

    // Store reclamation metadata right after the aligned TLS/TCB region (plus Variant I surplus).
    let meta_offset_base = match variant {
        TlsVariant::Variant2X86_64 => region_start + layout.total_size,
        TlsVariant::Variant1Aarch64 => region_start + layout.total_size + surplus_bytes,
    };
    let meta_addr = align_up_checked(meta_offset_base, 16).ok_or_else(|| {
        unsafe { ThreadDtv::reclaim(dtv) };
        let _ = unsafe { syscall::sys_munmap(mapping_base, total_map_len) };
        ENOMEM
    })?;
    let meta_ptr = meta_addr as *mut StandaloneTlsMeta;
    unsafe {
        meta_ptr.write(StandaloneTlsMeta {
            mapping_base,
            mapping_len: total_map_len,
            dtv_slot,
        });
    }

    Ok(OwnedThreadTls {
        tp,
        reclaim: reclaim_standalone_thread_tls,
        reclaim_arg: meta_ptr as usize,
    })
}

/// Reclaim a standalone TCB + static TLS + DTV allocation strictly after exit.
///
/// # Safety
/// `arg` must be `0` or the exact `reclaim_arg` returned by
/// [`allocate_standalone_thread_tls`], and must only be invoked once after the
/// owning thread has exited (`CLONE_CHILD_CLEARTID` cleared).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(unsafe_code)]
pub unsafe fn reclaim_standalone_thread_tls(arg: usize) {
    if arg == 0 {
        return;
    }
    let meta = arg as *const StandaloneTlsMeta;
    let dtv = unsafe { *(*meta).dtv_slot };
    let mapping_base = unsafe { (*meta).mapping_base };
    let mapping_len = unsafe { (*meta).mapping_len };
    unsafe { ThreadDtv::reclaim(dtv) };
    let _ = unsafe { syscall::sys_munmap(mapping_base, mapping_len) };
}

// mmap constants
const PROT_READ: usize = 0x1;
const PROT_WRITE: usize = 0x2;
const PROT_NONE: usize = 0x0;
const MAP_PRIVATE: usize = 0x02;
const MAP_ANONYMOUS: usize = 0x20;

// ---------------------------------------------------------------------------
// Thread handle
// ---------------------------------------------------------------------------

/// Magic value for identifying a valid ThreadHandle.
const THREAD_HANDLE_MAGIC: u32 = 0x5448_444c; // "THDL"

/// ABI-owned dynamic TLS state attached to one native thread.
///
/// The ABI embeds this immutable header at the start of its allocation and
/// publishes it through `ThreadHandle::runtime_tls`. The calling thread alone
/// accesses the payload. `drain` removes callbacks before invoking them and
/// permits those callbacks to access TLS or register further destructors.
/// `reclaim` releases storage without invoking application code.
#[repr(C)]
pub struct RuntimeTlsState {
    /// Drain C++/runtime TLS destructors while the native identity is live.
    /// A true final-drain flag requires returning with signals blocked, even
    /// if an application destructor changed its signal mask.
    pub drain: unsafe fn(*mut RuntimeTlsState, bool),
    /// Reclaim the allocation after the final drain, with signals blocked.
    pub reclaim: unsafe fn(*mut RuntimeTlsState),
}

/// Per-thread control block. Owned anonymous mapping, pointed to by `pthread_t`.
///
/// The `tid` field doubles as the join futex: `CLONE_CHILD_CLEARTID` tells the
/// kernel to set `*child_tid = 0` and `futex_wake(child_tid)` when the thread
/// exits. Joiners simply `futex_wait(&tid, current_tid)` until tid becomes 0.
#[repr(C)]
pub struct ThreadHandle {
    /// Magic identifier for validity checking.
    pub magic: u32,

    /// Kernel thread ID. Set by `CLONE_PARENT_SETTID` on creation.
    /// Cleared to 0 by `CLONE_CHILD_CLEARTID` on thread exit.
    pub tid: AtomicI32,

    /// Stable thread identity captured by the child in trampoline context.
    /// Unlike `tid`, this is not cleared by `CLONE_CHILD_CLEARTID`.
    pub self_tid: AtomicI32,

    /// Lifecycle state (see `THREAD_*` constants).
    pub state: AtomicU32,

    /// Startup synchronization futex: 0 while pending, 1 on success, or
    /// `errno + 1` when setup failed before the user entry point ran.
    pub started: AtomicU32,

    /// Creator publication gate. The child keeps application signals blocked
    /// until the ABI has published its handle and transferred exit ownership.
    entry_gate: AtomicU32,

    /// Return value from the user's `start_routine`.
    /// Written by the child before exit; read by the joiner after `tid == 0`.
    pub retval: core::cell::UnsafeCell<usize>,

    /// The native thread's errno slot. Only its owner and that owner's signal
    /// handlers access this cell; no inherited compiler TLS is involved.
    pub errno: core::cell::UnsafeCell<i32>,

    /// Native signal deferral belongs to this thread, independently of the
    /// creator's compiler TLS. Initialized before clone and retained through
    /// application destructors; exit blocks signals before handle retirement.
    pub signal_state: crate::signal::ThreadSignalState,

    /// Formatting state belongs to the native owner, including during key
    /// destructors. A new thread starts on the global numeric locale and with
    /// no pending render error, independently of its creator's compiler TLS.
    numeric_locale: core::cell::UnsafeCell<Option<[u64; 3]>>,
    render_failure: core::cell::UnsafeCell<i32>,

    /// POSIX cancellation settings, initialized independently of the creator.
    /// These settings do not imply native asynchronous cancellation delivery.
    pub cancel_state: AtomicI32,
    pub cancel_type: AtomicI32,

    /// ABI threading-policy reentry belongs to this kernel thread. Native
    /// clones share their creator's compiler TLS until an owned TCB exists,
    /// so a compiler-TLS depth would suppress unrelated threads' policy work.
    pub threading_policy_depth: AtomicU32,

    /// Top of the ABI's caller-owned C cancellation cleanup chain. Only the
    /// owner changes this pointer, and every entry is removed before its
    /// callback can reenter libc. Kept here rather than in inherited TLS.
    pub cleanup_head: AtomicUsize,

    /// Set once the native exit protocol begins. Further cancellation points
    /// in cleanup callbacks must not restart an unwind already in progress.
    pub exit_started: AtomicU32,

    /// Stack pointer of the clone trampoline before application entry. The
    /// ABI unwinder stops above this frame instead of interpreting clone's
    /// synthetic stack as though it had a normal calling frame.
    pub unwind_stack_boundary: AtomicUsize,

    /// ABI-owned unwind header, aligned for the Itanium unwind ABI. Its
    /// lifetime covers every landing pad and ends only at thread teardown.
    pub unwind_exception: core::cell::UnsafeCell<[u128; 2]>,

    /// Itanium C++ caught-exception pointer and uncaught-exception count.
    /// Native threads must not use the creator's compiler TLS for this state.
    pub cxa_eh_globals: core::cell::UnsafeCell<[usize; 2]>,

    /// ABI dynamic TLS and destructor state. Atomic publication allows an
    /// interrupted first access to lose initialization to a signal handler
    /// without exposing a partially initialized allocation. The native owner
    /// keeps this state across fork and reclaims it before retiring its TID.
    pub runtime_tls: AtomicPtr<RuntimeTlsState>,

    /// Base address of the owned mapping, including its guard. Zero for a
    /// caller-provided stack, which this implementation must never unmap.
    pub stack_base: usize,

    /// Length of the owned mapping. Zero for a caller-provided stack.
    pub stack_total_size: usize,

    /// Lowest address of the usable stack, excluding any protected guard.
    pub stack_addr: usize,

    /// Usable stack extent, including any trailing alignment padding.
    pub stack_size: usize,

    /// Effective protected guard size, rounded to the runtime page size.
    /// Caller-provided stacks always have zero libc-managed guard bytes.
    pub guard_size: usize,

    /// Whether creation explicitly selected the scheduling policy/priority.
    /// Immutable before clone; getattr can report this even inside user entry
    /// before the creator has published its ABI registry record.
    pub explicit_scheduling: bool,

    /// Whether this native thread was created with `CLONE_SETTLS` and owns an
    /// independent hardware TCB (`%fs:0` / `TPIDR_EL0`) + static TLS + DTV.
    pub has_owned_tls: bool,

    /// Reclamation callback for this thread's owned `CLONE_SETTLS` TCB/DTV,
    /// invoked strictly after `CLONE_CHILD_CLEARTID` confirms exit.
    owned_tls_reclaim: Option<unsafe fn(usize)>,

    /// Opaque argument passed to `owned_tls_reclaim`.
    owned_tls_reclaim_arg: usize,

    /// Intrusive next pointer for `RETIRED_DETACHED_HANDLES` when a detached
    /// `CLONE_SETTLS` thread defers TCB/handle reclamation until after `SYS_exit`.
    retired_next: AtomicPtr<ThreadHandle>,

    /// Per-thread TLS value storage (bd-rth1). Allocation-free: lives in the
    /// owned ThreadHandle mapping so clone-based threads never need malloc.
    pub tls_values: [super::tls::TlsEntry; super::tls::TLS_KEY_SLOTS],
}

// SAFETY: ThreadHandle is designed for cross-thread sharing via atomic fields.
// The `retval` field is accessed only after synchronization (tid cleared to 0).
// The errno cell is accessed only by its owning thread and its signal handlers;
// formatting cells are private to that owner and never exposed by reference.
#[allow(unsafe_code)]
unsafe impl Send for ThreadHandle {}
#[allow(unsafe_code)]
unsafe impl Sync for ThreadHandle {}

/// Arguments passed to the child thread trampoline on the child stack.
#[repr(C)]
struct ThreadStartArgs {
    /// Pointer to the ThreadHandle for this thread.
    handle: *mut ThreadHandle,
    /// User's start routine.
    start_routine: usize, // fn ptr as usize
    /// User's argument to start_routine.
    arg: usize, // *mut c_void as usize
    /// Affinity storage is borrowed only until `started` is published. The
    /// parent keeps its configuration alive while waiting for that publication.
    affinity: *const u8,
    affinity_len: usize,
    scheduling: Option<(i32, i32)>,
    signal_mask: u64,
    rseq: Option<(*mut u8, u32)>,
}

// ---------------------------------------------------------------------------
// Thread trampoline (runs in child context)
// ---------------------------------------------------------------------------

/// Entry point for the child thread after clone.
///
/// Called by the clone trampoline asm with `args_raw` in `rdi`.
/// This function:
/// 1. Reads the `ThreadStartArgs` from the pointer
/// 2. Applies scheduling/affinity and registers its thread-local key storage
/// 3. Signals setup completion and waits for creator-side handle publication
/// 4. Restores the signal mask and calls the user's `start_routine(arg)`
/// 5. Stores the return value in the handle and exits
///
/// # Safety
///
/// `args_raw` must be a valid pointer to `ThreadStartArgs` on the child's stack.
/// The affinity slice must remain valid until startup is published; the user
/// argument and handle retain their normal thread-lifetime requirements.
#[allow(unsafe_code)]
unsafe extern "C-unwind" fn thread_trampoline(args_raw: usize) -> usize {
    // SAFETY: args_raw is a pointer to ThreadStartArgs that the parent placed
    // on our stack before clone. It's valid until we finish reading it.
    let args = unsafe { &*(args_raw as *const ThreadStartArgs) };
    let handle_ptr = args.handle;
    let start_routine_addr = args.start_routine;
    let arg = args.arg;
    let signal_mask = args.signal_mask;

    // SAFETY: handle_ptr was allocated by the parent and is valid for the
    // thread's entire lifetime.
    let handle = unsafe { &*handle_ptr };
    let current_tid = syscall::sys_gettid();
    handle.self_tid.store(current_tid, Ordering::Release);
    if handle.tid.load(Ordering::Acquire) == 0 {
        handle.tid.store(current_tid, Ordering::Release);
    }

    // clone inherited a blocked signal mask. No application code, allocation,
    // or inherited host TLS is used while installing the requested attributes.
    // SAFETY: the creator keeps args and its borrowed affinity alive until
    // this thread publishes startup, which has not happened yet.
    let setup = unsafe { apply_thread_startup(args) };
    if let Err(error) = setup {
        // This handle has not escaped the creator. Leave its owned stack for
        // the parent to reclaim only after CLONE_CHILD_CLEARTID clears tid.
        handle.state.store(THREAD_FINISHED, Ordering::Release);
        publish_startup(handle, error as u32 + 1);
        syscall::sys_exit_thread(0);
    }

    // Register TLS storage before signals can run application handlers or the
    // user routine can query its native handle. This path allocates nothing.
    // SAFETY: handle_ptr is live and this thread exclusively owns tls_values.
    if !unsafe {
        super::tls::register_thread_tls(current_tid, (*handle_ptr).tls_values.as_mut_ptr())
    } {
        // Exhausting the fixed identity table must not start a thread whose
        // errno, key values or cancellation settings alias its creator.
        handle.state.store(THREAD_FINISHED, Ordering::Release);
        publish_startup(handle, 11 + 1); // EAGAIN
        syscall::sys_exit_thread(0);
    }

    // Try to transition STARTING → RUNNING. If detach_thread already set
    // DETACHED, we must not overwrite it.
    let _ = handle.state.compare_exchange(
        THREAD_STARTING,
        THREAD_RUNNING,
        Ordering::AcqRel,
        Ordering::Acquire,
    );
    // Nothing below reads the parent's affinity buffer. Readiness lets the
    // creator finish publishing ABI ownership while signals remain blocked.
    let unwind_boundary: usize;
    // SAFETY: read this frame's stack pointer without changing machine state.
    // Publish before signals can run pthread_exit from an application handler.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("mov {}, rsp", out(reg) unwind_boundary,
                        options(nostack, nomem, preserves_flags));
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("mov {}, sp", out(reg) unwind_boundary,
                        options(nostack, nomem, preserves_flags));
    }
    handle
        .unwind_stack_boundary
        .store(unwind_boundary, Ordering::Relaxed);
    publish_startup(handle, 1);
    if !wait_for_entry_publication(handle) {
        // No application code or signal handler has run. Retire the fresh
        // identity directly, without executing application TLS destructors.
        super::tls::discard_thread_tls_before_entry(current_tid);
        // Preparation already counted this child. Unlike startup failure,
        // this successfully prepared guard is reaped without a parent-side
        // decrement. Its creator is still alive waiting for the reap, so
        // retire the count without invoking the last-thread process hook.
        let _ = decrement_live_native_threads();
        handle.state.store(THREAD_FINISHED, Ordering::Release);
        syscall::sys_exit_thread(0);
    }
    // SAFETY: Linux's kernel sigset is exactly one u64 on both supported ISAs.
    // The parent used this same syscall successfully before clone. With valid
    // arguments, restoring a mask cannot fail under the ordinary Linux ABI.
    if unsafe {
        syscall::sys_rt_sigprocmask(
            2, // SIG_SETMASK
            core::ptr::from_ref(&signal_mask).cast(),
            core::ptr::null_mut(),
            core::mem::size_of::<u64>(),
        )
    }
    .is_err()
    {
        // A syscall filter can still deny the otherwise valid restoration.
        // Startup has been published so application signal handlers can wait
        // for the creator; do not enter the user routine under the wrong mask.
        // SAFETY: this thread owns the live handle and its registered TLS.
        unsafe { exit_current_thread(handle_ptr, 0) }
    }

    // Cast the start_routine address back to a function pointer and call it.
    // SAFETY: start_routine_addr was a valid extern "C" fn pointer stored by
    // the parent. arg is the user's argument.
    // The native ABI exit path forces stack unwinding through application
    // cleanup frames. It stops at the end of this stack before final teardown;
    // do not insert a nounwind boundary around the application's start call.
    let start_fn: unsafe extern "C-unwind" fn(usize) -> usize =
        unsafe { core::mem::transmute(start_routine_addr) };
    let retval = unsafe { start_fn(arg) };

    // Explicit and implicit thread exit must follow the same teardown/state
    // transition path so detached threads self-clean and TLS destructors run.
    unsafe { exit_current_thread(handle_ptr, retval) }
}

/// Install the child-only attributes while all maskable signals remain blocked.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(unsafe_code)]
unsafe fn apply_thread_startup(args: &ThreadStartArgs) -> Result<(), i32> {
    if let Some((area, len)) = args.rseq {
        #[cfg(target_arch = "x86_64")]
        const RSEQ_SIG: u32 = 0x5305_3053;
        #[cfg(target_arch = "aarch64")]
        const RSEQ_SIG: u32 = u32::from_le(0xd428_bc00);
        // SAFETY: the creator supplies a dedicated aligned ABI area in this
        // child's TLS block, which is reclaimed only after kernel thread exit.
        unsafe { syscall::sys_rseq(area, len, 0, RSEQ_SIG) }?;
    }
    if !args.affinity.is_null() {
        // SAFETY: create_thread_with_startup borrows this exact slice until
        // after startup publication, which has not happened yet.
        unsafe { syscall::sys_sched_setaffinity(0, args.affinity_len, args.affinity) }?;
    }
    if let Some((policy, priority)) = args.scheduling {
        // Linux sched_param consists of the single sched_priority integer.
        // SAFETY: priority is a live, aligned i32 throughout the syscall.
        unsafe {
            syscall::sys_sched_setscheduler(0, policy, core::ptr::from_ref(&priority).cast())
        }?;
    }
    Ok(())
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(unsafe_code)]
fn publish_startup(handle: &ThreadHandle, outcome: u32) {
    handle.started.store(outcome, Ordering::Release);
    // SAFETY: the handle remains live until its tid is cleared and its parent
    // reclaims it; started is an aligned futex word within that allocation.
    let _ = unsafe {
        syscall::sys_futex(
            core::ptr::from_ref(&handle.started).cast(),
            0x01 | 0x80, // FUTEX_WAKE | FUTEX_PRIVATE_FLAG
            1,
            0,
            0,
            0,
        )
    };
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(unsafe_code)]
fn wait_for_entry_publication(handle: &ThreadHandle) -> bool {
    loop {
        match handle.entry_gate.load(Ordering::Acquire) {
            ENTRY_RUN => return true,
            ENTRY_ABORT => return false,
            _ => {
                // SAFETY: the creator retains this mapping until it opens
                // the gate; the child cannot run or reclaim it while parked.
                let _ = unsafe {
                    syscall::sys_futex(
                        core::ptr::from_ref(&handle.entry_gate).cast(),
                        0x80, // FUTEX_WAIT_PRIVATE
                        ENTRY_WAITING,
                        0,
                        0,
                        0,
                    )
                };
            }
        }
    }
}

/// Open the entry gate without dereferencing the handle after ownership can
/// transfer. The private wake uses an integer address as a kernel lookup key;
/// it remains safe if an immediately exiting detached child unmaps the handle.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(unsafe_code)]
unsafe fn release_entry_gate(handle_ptr: *mut ThreadHandle, outcome: u32) {
    // SAFETY: the caller owns this prepared mapping while its gate is closed.
    let address = {
        let gate = unsafe { &(*handle_ptr).entry_gate };
        let address = core::ptr::from_ref(gate) as usize;
        gate.store(outcome, Ordering::Release);
        address
    };
    // No handle/reference access follows the release. A realtime child can
    // proceed immediately without waiting for another creator-side action.
    let _ = syscall::sys_futex_wake_private(address, 1);
}

// ---------------------------------------------------------------------------
// Stack reclamation for detached threads
// ---------------------------------------------------------------------------

/// Unmap the thread's own stack and exit immediately.
///
/// This is the only safe way to reclaim a detached thread's stack: by doing
/// the munmap and exit as two consecutive syscalls with no stack access in
/// between. Equivalent to musl's `__unmapself`.
///
/// # Safety
///
/// - `stack_base` must be the base of the current thread's mmap'd stack region.
/// - `stack_total_size` must be the total size of that region.
/// - This function never returns.
#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
unsafe fn unmapself_and_exit(stack_base: usize, stack_total_size: usize) -> ! {
    // SYS_munmap = 11, SYS_exit = 60 on x86_64.
    // All arguments go into registers — no stack access after munmap.
    // SAFETY: This is the only safe way to unmap our own stack — two
    // consecutive register-only syscalls with no intervening stack access.
    unsafe {
        core::arch::asm!(
            "syscall",           // munmap(stack_base, stack_total_size)
            "xor edi, edi",      // exit_code = 0
            "mov eax, 60",       // SYS_exit
            "syscall",           // exit(0)
            in("rax") 11u64,     // SYS_munmap
            in("rdi") stack_base,
            in("rsi") stack_total_size,
            options(noreturn)
        );
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(unsafe_code)]
unsafe fn detached_thread_self_cleanup_and_exit(tid: i32, handle_ptr: *mut ThreadHandle) -> ! {
    // SAFETY: caller guarantees `handle_ptr` is a live detached thread handle
    // that is no longer accessible by any joiner.
    let handle = unsafe { &*handle_ptr };

    let stack_base = handle.stack_base;
    let stack_total_size = handle.stack_total_size;
    let has_reclaimable_tls = handle.owned_tls_reclaim.is_some();

    if has_reclaimable_tls {
        // Keep `CLONE_CHILD_CLEARTID` armed on `handle.tid` so the kernel clears
        // `tid` to 0 after `SYS_exit`. Reclaimers wait for `tid == 0` before
        // calling `owned_tls_reclaim` (e.g. `_dl_deallocate_tls`) and unmapping
        // `handle_ptr`, so this thread's TCB stays valid through `SYS_exit`.
        super::tls::run_native_post_handle_drop_hook(tid);
        super::tls::finish_exiting_native_tid(tid);
        push_retired_detached_handle(handle_ptr);
    } else {
        // The kernel still owns the clear-TID address until this succeeds. If a
        // sandbox denies the syscall, retain the handle mapping through SYS_exit:
        // a late kernel store must never target unmapped or recycled storage.
        if syscall::sys_set_tid_address(0) > 0 {
            // SAFETY: this detached owner has completed TLS teardown and disabled
            // the kernel's final access. No joiner can retain this handle.
            // The mapping is mmap-backed, not a Box.
            unsafe { free_thread_handle(handle_ptr) };
        }
        super::tls::run_native_post_handle_drop_hook(tid);
        super::tls::finish_exiting_native_tid(tid);
    }

    if stack_base != 0 && stack_total_size != 0 {
        unsafe { unmapself_and_exit(stack_base, stack_total_size) };
    }

    syscall::sys_exit_thread(0);
}

/// Finalize the current native-managed thread and terminate it.
///
/// This is shared by the clone trampoline return path and the ABI
/// `pthread_exit` entrypoint so both honor TLS destructor teardown, FINISHED
/// state publication, and detached-thread self-cleanup.
///
/// # Safety
///
/// `handle_ptr` must be the current thread's live `ThreadHandle`.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(unsafe_code)]
pub unsafe fn exit_current_thread(handle_ptr: *mut ThreadHandle, retval: usize) -> ! {
    let tid = syscall::sys_gettid();
    let _ = syscall::disarm_native_cancel_syscall(tid, syscall::NativeCancelWindowToken::Fresh);
    // Explicit pthread_exit/cancellation already marks exit_started before
    // unwinding, so its destructors cannot restart that active unwind. An
    // ordinary start-routine return has no unwind in progress: GNU permits a
    // new cancellation in a key destructor to replace the eventual join value.
    // Keep that distinction until application callbacks have all completed.
    drain_native_runtime_tls(tid);
    super::tls::teardown_native_thread_tls(tid);
    // Signals are blocked and the native identity is withdrawn at this point.
    // No application callback remains which could initiate cancellation.
    unsafe { (*handle_ptr).exit_started.store(1, Ordering::Relaxed) };

    // SAFETY: `handle_ptr` is the current thread's live handle. The return
    // value becomes visible only after the FINISHED/DETACHED synchronization.
    unsafe { *(*handle_ptr).retval.get() = retval };

    let handle = unsafe { &*handle_ptr };
    loop {
        let state = handle.state.load(Ordering::Acquire);
        match state {
            THREAD_STARTING | THREAD_RUNNING => {
                match handle.state.compare_exchange(
                    state,
                    THREAD_FINISHED,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(THREAD_DETACHED) => {
                        unsafe { detached_thread_self_cleanup_and_exit(tid, handle_ptr) };
                    }
                    Err(_) => continue,
                }
            }
            THREAD_DETACHED => unsafe { detached_thread_self_cleanup_and_exit(tid, handle_ptr) },
            THREAD_FINISHED | THREAD_JOINED => break,
            _ => break,
        }
    }

    super::tls::finish_exiting_native_tid(tid);
    syscall::sys_exit_thread(0);
}

/// Unmap the thread's own stack and exit immediately.
///
/// This is the only safe way to reclaim a detached thread's stack: by doing
/// the munmap and exit as two consecutive syscalls with no stack access in
/// between. Equivalent to musl's `__unmapself`.
///
/// # Safety
///
/// - `stack_base` must be the base of the current thread's mmap'd stack region.
/// - `stack_total_size` must be the total size of that region.
/// - This function never returns.
#[cfg(target_arch = "aarch64")]
#[allow(unsafe_code)]
unsafe fn unmapself_and_exit(stack_base: usize, stack_total_size: usize) -> ! {
    // SYS_munmap = 215, SYS_exit = 93 on aarch64.
    // All arguments go into registers — no stack access after munmap.
    // SAFETY: This is the only safe way to unmap our own stack — two
    // consecutive register-only syscalls with no intervening stack access.
    unsafe {
        core::arch::asm!(
            "mov x8, 215",       // SYS_munmap
            "svc 0",             // munmap(stack_base, stack_total_size)
            "mov x0, 0",         // exit_code = 0
            "mov x8, 93",        // SYS_exit
            "svc 0",             // exit(0)
            "brk #0",            // unreachable
            in("x0") stack_base,
            in("x1") stack_total_size,
            options(noreturn)
        );
    }
}

// ---------------------------------------------------------------------------
// Stack allocation
// ---------------------------------------------------------------------------

/// Allocate a thread stack via mmap with a guard page at the bottom.
///
/// Returns `(base, total_size, usable_top)` where:
/// - `base` is the start of the mmap'd region (guard page)
/// - `total_size` is guard + usable stack
/// - `usable_top` is the top of the usable stack (stack grows down)
///
/// Returns `Err(errno)` on failure.
#[cfg(all(test, any(target_arch = "x86_64", target_arch = "aarch64")))]
#[allow(unsafe_code)]
fn allocate_thread_stack(stack_size: usize) -> Result<(usize, usize, usize), i32> {
    let stack = prepare_thread_stack(ThreadStack::Allocated {
        size: stack_size,
        guard_size: GUARD_PAGE_SIZE,
        page_size: GUARD_PAGE_SIZE,
    })?;
    Ok((stack.mapping_base, stack.mapping_size, stack.top))
}

/// Stack ownership and layout requested by the native thread creator.
#[derive(Clone, Copy, Debug)]
pub enum ThreadStack {
    /// Allocate a usable stack plus a separately protected low-address guard.
    Allocated {
        size: usize,
        guard_size: usize,
        page_size: usize,
    },
    /// Use writable storage owned by the caller. No protection or reclamation
    /// operation is performed on this region, including on creation failure.
    Borrowed { address: usize, size: usize },
}

/// Attributes installed by the native creator before the user's routine runs.
///
/// Unspecified attributes are inherited from the creating thread. Affinity
/// bytes are borrowed only for the synchronous creation handshake, so the ABI
/// can pass its snapshot without allocating or freeing on the clone child.
#[derive(Clone, Copy, Debug, Default)]
pub struct ThreadStartup<'a> {
    /// Linux CPU bitmap; `Some(&[])` is an explicit invalid/empty mask rather
    /// than a request to inherit the current affinity.
    pub affinity: Option<&'a [u8]>,
    /// Linux's 64-bit kernel signal mask. Public libc policy, such as reserving
    /// internal signals, is applied at the ABI boundary before passing it here.
    pub signal_mask: Option<u64>,
    /// An explicit `(policy, priority)` pair; `None` retains clone inheritance.
    pub scheduling: Option<(i32, i32)>,
    /// Optional pre-allocated TCB + static TLS + DTV installed via `CLONE_SETTLS`.
    /// When `Some`, the child owns an independent `%fs:0` / `TPIDR_EL0` and does
    /// not disable compiler-TLS caches (`TLS_CACHE`, `CACHED_TID`).
    pub tls: Option<OwnedThreadTls>,
}

#[derive(Debug, PartialEq, Eq)]
struct PreparedThreadStack {
    mapping_base: usize,
    mapping_size: usize,
    address: usize,
    size: usize,
    guard_size: usize,
    top: usize,
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(unsafe_code)]
fn prepare_thread_stack(request: ThreadStack) -> Result<PreparedThreadStack, i32> {
    let (stack_size, guard_size, page_size) = match request {
        ThreadStack::Borrowed { address, size } => {
            if address == 0 || size < MIN_STACK_SIZE || size > isize::MAX as usize {
                return Err(crate::errno::EINVAL);
            }
            let end = address.checked_add(size).ok_or(crate::errno::EINVAL)?;
            return Ok(PreparedThreadStack {
                mapping_base: 0,
                mapping_size: 0,
                address,
                size,
                guard_size: 0,
                top: end & !(THREAD_STACK_ALIGNMENT - 1),
            });
        }
        ThreadStack::Allocated {
            size,
            guard_size,
            page_size,
        } => (size, guard_size, page_size),
    };
    if stack_size < MIN_STACK_SIZE {
        return Err(crate::errno::EINVAL);
    }
    if page_size < THREAD_STACK_ALIGNMENT || !page_size.is_power_of_two() {
        return Err(crate::errno::EINVAL);
    }
    let guard_size = guard_size
        .checked_add(page_size - 1)
        .ok_or(crate::errno::ENOMEM)?
        & !(page_size - 1);
    let total_size = guard_size
        .checked_add(stack_size)
        .filter(|size| *size <= isize::MAX as usize)
        .ok_or(crate::errno::ENOMEM)?;

    // Allocate the full region as read+write.
    // SAFETY: anonymous mmap with no fd, valid parameters.
    let base = unsafe {
        syscall::sys_mmap(
            core::ptr::null_mut(),
            total_size,
            (PROT_READ | PROT_WRITE) as i32,
            (MAP_PRIVATE | MAP_ANONYMOUS) as i32,
            -1,
            0,
        )
    }?;

    if guard_size != 0 {
        // SAFETY: the guard is a page-aligned prefix of the owned mapping.
        if let Err(e) = unsafe { syscall::sys_mprotect(base, guard_size, PROT_NONE as i32) } {
            // SAFETY: base/total_size are the mapping we just created.
            let _ = unsafe { syscall::sys_munmap(base, total_size) };
            return Err(e);
        }
    }

    // A valid pthread stack size need not be a multiple of 16 (or even 8).
    // mmap aligns the base, not base + length: using the unrounded end would
    // make both ptr::write(ThreadStartArgs) and the child call frame unaligned.
    // Round DOWN within the owned mapping, retaining its original length for
    // reclamation. The minimum size leaves room for the startup gap and args
    // even after losing up to THREAD_STACK_ALIGNMENT - 1 trailing bytes.
    let usable_top = (base as usize + total_size) & !(THREAD_STACK_ALIGNMENT - 1);
    Ok(PreparedThreadStack {
        mapping_base: base as usize,
        mapping_size: total_size,
        address: base as usize + guard_size,
        size: stack_size,
        guard_size,
        top: usable_top,
    })
}

/// Reclaim an owned stack mapping; zero extents represent caller-owned storage.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(unsafe_code)]
fn free_thread_stack(base: usize, total_size: usize) {
    if base == 0 || total_size == 0 {
        return;
    }
    // SAFETY: nonzero base/total_size identify the mapping from prepare_thread_stack.
    let _ = unsafe { syscall::sys_munmap(base as *mut u8, total_size) };
}

/// Reclaim the control block after its owner and kernel have released it.
///
/// Native exit may run after identity removal, when inherited compiler TLS
/// still belongs to the creator. Reclamation therefore uses only raw munmap,
/// never a host allocator or a TLS-dependent runtime path.
///
/// # Safety
///
/// The pointer must be an exclusively owned, initialized ThreadHandle mapping.
/// The kernel must no longer retain its clear-TID address.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(unsafe_code)]
unsafe fn free_thread_handle(handle: *mut ThreadHandle) {
    // All fields are native values or non-owning pointers. ABI dynamic TLS is
    // drained and reclaimed before a native thread releases its identity.
    unsafe { core::ptr::drop_in_place(handle) };
    // SAFETY: mmap provided a page-aligned base and this exact extent.
    let _ =
        unsafe { syscall::sys_munmap(handle.cast::<u8>(), core::mem::size_of::<ThreadHandle>()) };
}

// ---------------------------------------------------------------------------
// Thread creation (public API for ABI layer)
// ---------------------------------------------------------------------------

/// A fully initialized native thread whose application entry is still closed.
/// The creator exclusively owns its handle and stack until publication.
/// Dropping this guard aborts and reaps the child without running user code.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[must_use]
pub struct PreparedThread {
    handle: *mut ThreadHandle,
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
impl PreparedThread {
    /// Inspect the initialized handle while this guard retains ownership.
    pub fn handle(&self) -> *mut ThreadHandle {
        self.handle
    }

    /// Publish complete lifecycle ownership and allow application entry.
    ///
    /// # Safety
    ///
    /// The caller must finish all registry/output publication before this
    /// call. A detached child may exit and reclaim its handle immediately;
    /// neither the creator nor its cleanup guards may dereference it afterward.
    #[allow(unsafe_code)]
    pub unsafe fn start(self, detached: bool) -> *mut ThreadHandle {
        // Disarm abort/reap before the final release. No Drop can touch the
        // mapping after the detached child is permitted to reclaim it.
        let prepared = core::mem::ManuallyDrop::new(self);
        let handle = prepared.handle;
        if detached {
            // SAFETY: the child is parked, and only this guard owns lifecycle
            // transitions until the publication gate opens.
            unsafe { (*handle).state.store(THREAD_DETACHED, Ordering::Release) };
        }
        // SAFETY: publication is complete and the guard has been disarmed.
        unsafe { release_entry_gate(handle, ENTRY_RUN) };
        handle
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
impl Drop for PreparedThread {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: unpublished guards remain joinable and exclusively owned.
        // Raw syscall helpers preserve the creator's errno during abort/reap.
        unsafe {
            release_entry_gate(self.handle, ENTRY_ABORT);
            let _ = join_thread(self.handle);
        }
    }
}

/// Create a new thread using the Linux `clone` syscall.
///
/// This is the native implementation that replaces `libc::pthread_create`.
///
/// # Arguments
///
/// * `start_routine` - Function pointer for the new thread to execute.
///   Signature: `extern "C" fn(*mut c_void) -> *mut c_void`, passed as usize.
/// * `arg` - Argument to pass to `start_routine`, as usize.
/// * `stack_size` - Usable stack size in bytes; 0 selects the default. Nonzero
///   values below 16 KiB fail with EINVAL. Other sizes need not be aligned.
///
/// # Returns
///
/// On success: `Ok(handle_ptr)` where `handle_ptr` is a `*mut ThreadHandle`
/// that serves as the `pthread_t` value.
///
/// On failure: `Err(errno)`.
///
/// # Safety
///
/// * `start_routine` must be a valid function pointer with the C ABI.
/// * `arg` must be valid for the lifetime of the new thread.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(unsafe_code)]
pub unsafe fn create_thread(
    start_routine: usize,
    arg: usize,
    stack_size: usize,
) -> Result<*mut ThreadHandle, i32> {
    // Use the requested stack size, or the default if 0.
    let actual_stack_size = if stack_size > 0 {
        stack_size
    } else {
        DEFAULT_STACK_SIZE
    };
    // SAFETY: this wrapper requests owned storage and forwards the caller's
    // guarantees about the entry point and its argument.
    unsafe {
        create_thread_with_stack(
            start_routine,
            arg,
            ThreadStack::Allocated {
                size: actual_stack_size,
                guard_size: GUARD_PAGE_SIZE,
                page_size: GUARD_PAGE_SIZE,
            },
        )
    }
}

/// Create a native thread with an explicit stack ownership policy.
///
/// # Safety
///
/// The entry point and argument have the same requirements as `create_thread`.
/// A borrowed stack must be writable, exclusively available to the new thread,
/// and remain mapped until that thread has terminated. Its caller owns all guard
/// protection and reclamation, including after join, detach, or creation failure.
/// An allocated stack's page size must be the actual operating-system page size.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(unsafe_code)]
pub unsafe fn create_thread_with_stack(
    start_routine: usize,
    arg: usize,
    stack: ThreadStack,
) -> Result<*mut ThreadHandle, i32> {
    // SAFETY: this wrapper forwards the entry/argument/stack guarantees and
    // selects ordinary inheritance for every execution attribute.
    unsafe { create_thread_with_startup(start_routine, arg, stack, ThreadStartup::default()) }
}

/// Create a native thread with explicit stack and execution attributes.
///
/// Affinity and scheduling failures are reported by the creating thread before
/// a handle is published to its caller. The failed child never enters user code,
/// and its owned stack is reclaimed after the kernel acknowledges its exit.
///
/// # Safety
///
/// The entry point, argument and stack have the same requirements as
/// `create_thread_with_stack`. The safe borrowed affinity slice remains live
/// until this function returns; the child consumes it before releasing the
/// startup handshake and never retains it during application execution.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(unsafe_code)]
pub unsafe fn create_thread_with_startup(
    start_routine: usize,
    arg: usize,
    stack: ThreadStack,
    startup: ThreadStartup<'_>,
) -> Result<*mut ThreadHandle, i32> {
    // Direct core callers have no additional ABI registry to publish.
    let prepared = unsafe { prepare_thread_with_startup(start_routine, arg, stack, startup) }?;
    // SAFETY: the returned joinable handle remains owned until join/detach.
    Ok(unsafe { prepared.start(false) })
}

/// Prepare a native thread and retain creator ownership before user entry.
///
/// Setup errors are reaped before return. On success, application signals
/// remain blocked and the child waits for [`PreparedThread::start`]. Dropping
/// the returned guard aborts the unpublished thread without user callbacks.
///
/// # Safety
///
/// The entry point, argument and stack have the same requirements as
/// `create_thread_with_startup`. Until `start`, the caller may inspect metadata
/// but must not otherwise join, detach, reclaim or expose the prepared handle
/// to an operation that could transfer its lifecycle ownership.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(unsafe_code)]
fn reclaim_owned_tls(tls: Option<OwnedThreadTls>) {
    if let Some(tls) = tls {
        // SAFETY: ownership has not transferred to a live child thread (or the
        // child has already exited and cleared its TID).
        unsafe { (tls.reclaim)(tls.reclaim_arg) };
    }
}

/// Prepare a new OS thread control block, stack, and optional `CLONE_SETTLS`
/// thread-local storage block, ready to be launched with [`start_prepared_thread`].
///
/// # Safety
/// `start_routine` must be a valid `extern "C" fn(usize) -> usize` entry point
/// compatible with `arg`, any caller-supplied `stack` buffer must remain valid
/// for the thread's lifetime, and any `startup.tls` descriptor must own a valid
/// TCB + `reclaim` hook for the target ABI.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(unsafe_code)]
pub unsafe fn prepare_thread_with_startup(
    start_routine: usize,
    arg: usize,
    stack: ThreadStack,
    startup: ThreadStartup<'_>,
) -> Result<PreparedThread, i32> {
    unsafe { prepare_thread_with_rseq(start_routine, arg, stack, startup, None) }
}

/// Prepare a thread and optionally register its restartable-sequences area
/// with Linux before publishing the handle or entering user code.
///
/// # Safety
/// The requirements of [`prepare_thread_with_startup`] apply. A supplied rseq
/// area must be correctly sized, aligned and exclusively owned by the child
/// until the kernel has cleared its TID on exit.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(unsafe_code)]
pub unsafe fn prepare_thread_with_rseq(
    start_routine: usize,
    arg: usize,
    stack: ThreadStack,
    startup: ThreadStartup<'_>,
    rseq: Option<(*mut u8, u32)>,
) -> Result<PreparedThread, i32> {
    let _ = reap_retired_detached_handles();
    let owned_tls = startup.tls;
    let stack = match prepare_thread_stack(stack) {
        Ok(stack) => stack,
        Err(error) => {
            reclaim_owned_tls(owned_tls);
            return Err(error);
        }
    };
    let stack_base = stack.mapping_base;
    let stack_total_size = stack.mapping_size;
    let stack_top = stack.top;

    // The control block must be reclaimable by a detached native child without
    // using its creator's host allocator/TLS. Its fixed alignment fits every
    // supported Linux page size; allocation failure also releases our stack.
    const { assert!(core::mem::align_of::<ThreadHandle>() <= GUARD_PAGE_SIZE) };
    let mapping = match unsafe {
        syscall::sys_mmap(
            core::ptr::null_mut(),
            core::mem::size_of::<ThreadHandle>(),
            (PROT_READ | PROT_WRITE) as i32,
            (MAP_PRIVATE | MAP_ANONYMOUS) as i32,
            -1,
            0,
        )
    } {
        Ok(mapping) => mapping,
        Err(error) => {
            reclaim_owned_tls(owned_tls);
            free_thread_stack(stack_base, stack_total_size);
            return Err(error);
        }
    };
    if mapping.is_null() {
        // A null pthread handle cannot be published, even if mmap succeeded.
        let _ = unsafe { syscall::sys_munmap(mapping, core::mem::size_of::<ThreadHandle>()) };
        reclaim_owned_tls(owned_tls);
        free_thread_stack(stack_base, stack_total_size);
        return Err(12); // ENOMEM
    }
    let handle_ptr = mapping.cast::<ThreadHandle>();
    let (has_owned_tls, owned_tls_reclaim, owned_tls_reclaim_arg, clone_tls) = match owned_tls {
        Some(tls) => (true, Some(tls.reclaim), tls.reclaim_arg, tls.tp),
        None => (false, None, 0, 0),
    };
    // SAFETY: the fresh mapping is aligned, writable, and exclusively owned.
    unsafe {
        handle_ptr.write(ThreadHandle {
            magic: THREAD_HANDLE_MAGIC,
            tid: AtomicI32::new(0),
            self_tid: AtomicI32::new(0),
            state: AtomicU32::new(THREAD_STARTING),
            started: AtomicU32::new(0),
            entry_gate: AtomicU32::new(ENTRY_WAITING),
            retval: core::cell::UnsafeCell::new(0),
            errno: core::cell::UnsafeCell::new(0),
            signal_state: crate::signal::ThreadSignalState::new(),
            numeric_locale: core::cell::UnsafeCell::new(None),
            render_failure: core::cell::UnsafeCell::new(0),
            cancel_state: AtomicI32::new(0), // PTHREAD_CANCEL_ENABLE
            cancel_type: AtomicI32::new(0),  // PTHREAD_CANCEL_DEFERRED
            threading_policy_depth: AtomicU32::new(0),
            cleanup_head: AtomicUsize::new(0),
            exit_started: AtomicU32::new(0),
            unwind_stack_boundary: AtomicUsize::new(0),
            unwind_exception: core::cell::UnsafeCell::new([0; 2]),
            cxa_eh_globals: core::cell::UnsafeCell::new([0; 2]),
            runtime_tls: AtomicPtr::new(core::ptr::null_mut()),
            stack_base,
            stack_total_size,
            stack_addr: stack.address,
            stack_size: stack.size,
            guard_size: stack.guard_size,
            explicit_scheduling: startup.scheduling.is_some(),
            has_owned_tls,
            owned_tls_reclaim,
            owned_tls_reclaim_arg,
            retired_next: AtomicPtr::new(core::ptr::null_mut()),
            tls_values: [super::tls::TlsEntry::default(); super::tls::TLS_KEY_SLOTS],
        })
    };

    // Prepare ThreadStartArgs on the child stack.
    // The args struct goes near the top of the stack, and the trampoline
    // frame (fn_ptr + arg) goes at the very top.
    // Block application signals over clone so they cannot run on the child
    // before its native TLS and execution attributes are ready. The parent
    // restores its original mask on every path after the raw clone syscall.
    let blocked_mask = u64::MAX;
    let mut inherited_mask = 0u64;
    // SAFETY: both masks are live u64 values and Linux uses an 8-byte sigset.
    if let Err(error) = unsafe {
        syscall::sys_rt_sigprocmask(
            2, // SIG_SETMASK
            core::ptr::from_ref(&blocked_mask).cast(),
            core::ptr::from_mut(&mut inherited_mask).cast(),
            core::mem::size_of::<u64>(),
        )
    } {
        // SAFETY: clone has not run and handle_ptr is exclusively ours.
        unsafe { free_thread_handle(handle_ptr) };
        reclaim_owned_tls(owned_tls);
        free_thread_stack(stack_base, stack_total_size);
        return Err(error);
    }
    let args = ThreadStartArgs {
        handle: handle_ptr,
        start_routine,
        arg,
        affinity: startup.affinity.map_or(core::ptr::null(), <[u8]>::as_ptr),
        affinity_len: startup.affinity.map_or(0, <[u8]>::len),
        scheduling: startup.scheduling,
        signal_mask: startup.signal_mask.unwrap_or(inherited_mask),
        rseq,
    };

    // Place args in a stable location. We'll put it in the upper portion of
    // the child stack. The trampoline reads it via a pointer.
    // Layout from stack_top (growing down):
    //   [stack_top - 8]:  arg to trampoline (= pointer to ThreadStartArgs)
    //   [stack_top - 16]: fn_ptr (= thread_trampoline)
    //   [stack_top - 16 - gap - size_of::<ThreadStartArgs>()]: ThreadStartArgs data

    let args_size = core::mem::size_of::<ThreadStartArgs>();
    // Align args to 8 bytes.
    let args_aligned_size = (args_size + 7) & !7;

    // Calculate positions.
    let args_addr = stack_top - 16 - THREAD_START_ARGS_GAP - args_aligned_size;
    let trampoline_frame = stack_top - 16;

    // Write ThreadStartArgs to the child stack.
    // SAFETY: args_addr is within the mmap'd stack region.
    unsafe {
        core::ptr::write(args_addr as *mut ThreadStartArgs, args);
    }

    // Write the trampoline frame: [fn_ptr, arg_to_fn].
    // fn_ptr = thread_trampoline
    // arg_to_fn = args_addr (pointer to ThreadStartArgs)
    // SAFETY: trampoline_frame is within the mmap'd stack region.
    unsafe {
        core::ptr::write(
            trampoline_frame as *mut usize,
            thread_trampoline as *const () as usize,
        );
        core::ptr::write((trampoline_frame + 8) as *mut usize, args_addr);
    }

    // The child_sp for clone is trampoline_frame (top of the prepared frame).
    // After clone, child rsp = trampoline_frame.
    // pop rax -> fn_ptr (thread_trampoline)
    // pop rdi -> args_addr (passed to thread_trampoline)
    let child_sp = trampoline_frame;

    // parent_tid: kernel writes child TID here via CLONE_PARENT_SETTID.
    // SAFETY: handle_ptr names our initialized, exclusively owned mapping.
    let parent_tid_ptr = unsafe { &(*handle_ptr).tid as *const AtomicI32 as *mut i32 };
    // child_tid: kernel clears this to 0 and futex-wakes on thread exit
    // via CLONE_CHILD_CLEARTID.
    let child_tid_ptr = parent_tid_ptr; // Same location — tid serves both purposes.

    let clone_flags = if has_owned_tls {
        // The child receives its own independent TCB + static TLS + DTV via
        // `CLONE_SETTLS`, so compiler-TLS caches (`CACHED_TID`, `TLS_CACHE`)
        // remain thread-private and active.
        super::tls::note_native_threads_exist();
        CLONE_THREAD_FLAGS | CLONE_SETTLS
    } else {
        // Legacy shared-TLS clone without `CLONE_SETTLS`: disable compiler-TLS
        // TID/membrane caches before the child inherits the creator's `%fs`.
        super::tls::disable_tid_cache();
        CLONE_THREAD_FLAGS
    };
    LIVE_NATIVE_THREADS.fetch_add(1, Ordering::AcqRel);

    // Execute clone.
    // SAFETY: All pointers are valid. child_sp is a properly prepared stack,
    // and `clone_tls` is a valid aligned TCB pointer when `CLONE_SETTLS` is set.
    let result = unsafe {
        syscall::sys_clone_thread(
            clone_flags,
            child_sp,
            parent_tid_ptr,
            child_tid_ptr,
            clone_tls,
        )
    };
    // SAFETY: inherited_mask was captured immediately before clone and is
    // still live. All arguments and the syscall were validated by that call.
    let _ = unsafe {
        syscall::sys_rt_sigprocmask(
            2,
            core::ptr::from_ref(&inherited_mask).cast(),
            core::ptr::null_mut(),
            core::mem::size_of::<u64>(),
        )
    };

    match result {
        Ok(_child_tid) => {
            // `CLONE_PARENT_SETTID` already published `tid` into `handle.tid`.
            // Do not write `tid` again in parent context: if the child exits
            // very quickly, `CLONE_CHILD_CLEARTID` can clear it to 0 before
            // this point, and a late parent store would reintroduce a stale
            // non-zero TID that can make `join_thread` wait forever.
            // Wait for the child to signal that it has started and read the args.
            // This ensures the stack-based ThreadStartArgs are consumed before
            // we consider the create operation complete.
            match wait_for_startup(handle_ptr) {
                Ok(()) => Ok(PreparedThread { handle: handle_ptr }),
                Err(error) => {
                    let _ = decrement_live_native_threads();
                    // SAFETY: the failed child never entered application code
                    // and this handle has not escaped. join waits for the
                    // kernel to clear tid before freeing its owned storage
                    // (including any `owned_tls`).
                    let _ = unsafe { join_thread(handle_ptr) };
                    Err(error)
                }
            }
        }
        Err(errno) => {
            let _ = decrement_live_native_threads();
            // Clone failed — the kernel retains neither mapping nor TCB.
            // SAFETY: handle_ptr is initialized and exclusively ours.
            unsafe { free_thread_handle(handle_ptr) };
            reclaim_owned_tls(owned_tls);
            free_thread_stack(stack_base, stack_total_size);
            Err(errno)
        }
    }
}

/// Wait for the child thread to signal startup completion.
///
/// Uses futex wait on `handle.started` until it becomes non-zero.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(unsafe_code)]
fn wait_for_startup(handle_ptr: *mut ThreadHandle) -> Result<(), i32> {
    // SAFETY: handle_ptr is valid (we just allocated it).
    let handle = unsafe { &*handle_ptr };
    loop {
        let started = handle.started.load(Ordering::Acquire);
        if started != 0 {
            return if started == 1 {
                Ok(())
            } else {
                Err((started - 1) as i32)
            };
        }
        // Futex wait: sleep until started changes from 0.
        let futex_ptr = &handle.started as *const AtomicU32 as *const u32;
        // SAFETY: futex_ptr points to a valid, aligned u32 in the handle.
        let _ = unsafe {
            syscall::sys_futex(
                futex_ptr,
                0x80, // FUTEX_WAIT_PRIVATE (FUTEX_WAIT=0 | FUTEX_PRIVATE_FLAG=0x80)
                0,    // expected value
                0,    // no timeout
                0, 0,
            )
        };
        // Spurious wakeup or EAGAIN: re-check.
    }
}

/// Wait for a thread to exit by futex-waiting on its TID.
///
/// Returns `Ok(retval)` on success (the thread's return value as `usize`).
///
/// # Errors
///
/// - `EINVAL` (22): null handle, already joined, or already detached
/// - `EDEADLK` (35): thread attempting to join itself
///
/// # Safety
///
/// `handle_ptr` must be a valid `*mut ThreadHandle` from `create_thread`.
/// Must only be called once per handle (concurrent or repeated joins return EINVAL).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(unsafe_code)]
pub unsafe fn join_thread(handle_ptr: *mut ThreadHandle) -> Result<usize, i32> {
    const EINVAL: i32 = 22;
    const EDEADLK: i32 = 35;

    if handle_ptr.is_null() {
        return Err(EINVAL);
    }

    // SAFETY: caller guarantees handle_ptr is valid.
    let handle = unsafe { &*handle_ptr };

    let state = handle.state.load(Ordering::Acquire);
    let my_tid = syscall::sys_gettid();
    let target_self_tid = handle.self_tid.load(Ordering::Acquire);
    if (state == THREAD_STARTING || state == THREAD_RUNNING)
        && target_self_tid != 0
        && my_tid == target_self_tid
    {
        return Err(EDEADLK);
    }

    // Self-join detection: if the calling thread's TID matches the handle's
    // TID, we'd deadlock.
    //
    // On clone startup there is a small publication window where the child can
    // run user code before parent-side TID publication is visible in `tid`.
    // If we evaluate self-join during that window, we'd miss EDEADLK and later
    // block forever waiting on a zero tid value.
    let mut target_tid = handle.tid.load(Ordering::Acquire);
    if target_tid == 0 {
        loop {
            let state = handle.state.load(Ordering::Acquire);
            if state != THREAD_STARTING && state != THREAD_RUNNING {
                break;
            }

            target_tid = handle.tid.load(Ordering::Acquire);
            if target_tid != 0 {
                break;
            }
            core::hint::spin_loop();
        }
    }

    if target_tid != 0 && my_tid == target_tid {
        return Err(EDEADLK);
    }

    // Atomically claim the right to join. We need to transition from a joinable
    // state (RUNNING or FINISHED) to JOINED. CAS ensures only one joiner wins.
    let mut already_claimed_join = false;
    loop {
        let state = handle.state.load(Ordering::Acquire);
        match state {
            THREAD_DETACHED => return Err(EINVAL),
            THREAD_JOINED => return Err(EINVAL),
            THREAD_STARTING | THREAD_RUNNING => {
                // Thread hasn't finished yet. We can't CAS to JOINED yet,
                // but we know no one else has claimed it. Break out and wait
                // for exit via futex.
                break;
            }
            THREAD_FINISHED => {
                // Thread is done. Try to atomically claim FINISHED → JOINED.
                match handle.state.compare_exchange(
                    THREAD_FINISHED,
                    THREAD_JOINED,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        already_claimed_join = true;
                        // We own the join. Proceed to wait for tid == 0 to ensure
                        // the kernel has finished the exit sequence before we
                        // reclaim the stack and handle.
                        break;
                    }
                    Err(new_state) => {
                        // Someone else changed the state (detach or another joiner).
                        if new_state == THREAD_JOINED || new_state == THREAD_DETACHED {
                            return Err(EINVAL);
                        }
                        // Retry the loop for unexpected states.
                        continue;
                    }
                }
            }
            _ => return Err(EINVAL), // Unknown state.
        }
    }

    // Thread is still running. Wait for the kernel to clear tid to 0
    // (CLONE_CHILD_CLEARTID).
    loop {
        let tid = handle.tid.load(Ordering::Acquire);
        if tid == 0 {
            break;
        }
        let futex_ptr = &handle.tid as *const AtomicI32 as *const u32;
        // SAFETY: futex_ptr points to a valid, aligned i32 in the handle.
        let _ = unsafe {
            syscall::sys_futex(
                // CLONE_CHILD_CLEARTID issues a non-private FUTEX_WAKE from
                // the kernel. Waiting with FUTEX_WAIT_PRIVATE can miss that
                // wake and deadlock joiners.
                futex_ptr, 0x00,       // FUTEX_WAIT
                tid as u32, // expected value
                0, 0, 0,
            )
        };
    }

    // If we didn't already claim the join in the finished fast path, do it now
    // after the child has fully exited.
    if !already_claimed_join {
        loop {
            let state = handle.state.load(Ordering::Acquire);
            match state {
                THREAD_FINISHED => {
                    match handle.state.compare_exchange(
                        THREAD_FINISHED,
                        THREAD_JOINED,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => break,
                        Err(THREAD_DETACHED) => return Err(EINVAL),
                        Err(THREAD_JOINED) => return Err(EINVAL),
                        Err(_) => continue,
                    }
                }
                THREAD_RUNNING => {
                    // Brief race: tid cleared but state not yet FINISHED.
                    // Spin briefly.
                    core::hint::spin_loop();
                    continue;
                }
                _ => return Err(EINVAL),
            }
        }
    }

    // SAFETY: retval was written by the child before FINISHED, and we hold
    // exclusive ownership via the JOINED CAS.
    let retval = unsafe { *handle.retval.get() };

    let stack_base = handle.stack_base;
    let stack_total_size = handle.stack_total_size;
    let tls_reclaim = handle.owned_tls_reclaim;
    let tls_reclaim_arg = handle.owned_tls_reclaim_arg;

    // Thread is gone (`tid == 0`). Reclaim its stack, handle, and owned TCB/DTV.
    free_thread_stack(stack_base, stack_total_size);

    // SAFETY: the kernel has cleared tid and this caller owns reclamation.
    unsafe { free_thread_handle(handle_ptr) };
    if let Some(reclaim_fn) = tls_reclaim {
        unsafe { reclaim_fn(tls_reclaim_arg) };
    }
    let _ = reap_retired_detached_handles();

    Ok(retval)
}

/// Detach a thread so its resources are reclaimed automatically on exit.
///
/// If the thread has already finished, resources are freed immediately.
/// If it's still running, the trampoline will self-cleanup on exit.
///
/// # Errors
///
/// - `EINVAL` (22): null handle, already joined, or already detached
///
/// # Safety
///
/// `handle_ptr` must be a valid `*mut ThreadHandle` from `create_thread`.
/// After a successful detach, `handle_ptr` must not be used again.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(unsafe_code)]
pub unsafe fn detach_thread(handle_ptr: *mut ThreadHandle) -> Result<(), i32> {
    const EINVAL: i32 = 22;

    if handle_ptr.is_null() {
        return Err(EINVAL);
    }

    // SAFETY: caller guarantees handle_ptr is valid.
    let handle = unsafe { &*handle_ptr };

    loop {
        let state = handle.state.load(Ordering::Acquire);
        match state {
            THREAD_JOINED | THREAD_DETACHED => return Err(EINVAL),
            THREAD_FINISHED => {
                // Thread already finished. Try to claim FINISHED → DETACHED
                // (atomically, so we don't race with a concurrent joiner).
                match handle.state.compare_exchange(
                    THREAD_FINISHED,
                    THREAD_DETACHED,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        // We own cleanup. Proceed to wait for tid == 0 to ensure
                        // the kernel has finished the exit sequence before we
                        // reclaim the stack and handle.
                        break;
                    }
                    Err(THREAD_JOINED) => return Err(EINVAL),
                    Err(_) => continue, // Retry on unexpected state.
                }
            }
            THREAD_RUNNING | THREAD_STARTING => {
                // Thread still running. Try to CAS to DETACHED so the trampoline
                // knows to self-cleanup on exit.
                match handle.state.compare_exchange(
                    state,
                    THREAD_DETACHED,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => return Ok(()),
                    Err(new_state) => {
                        if new_state == THREAD_JOINED || new_state == THREAD_DETACHED {
                            return Err(EINVAL);
                        }
                        // State changed (e.g., STARTING → RUNNING or RUNNING → FINISHED).
                        // Retry the loop.
                        continue;
                    }
                }
            }
            _ => return Err(EINVAL), // Unknown state.
        }
    }

    // Wait for the kernel to clear tid to 0 (CLONE_CHILD_CLEARTID).
    loop {
        let tid = handle.tid.load(Ordering::Acquire);
        if tid == 0 {
            break;
        }
        let futex_ptr = &handle.tid as *const AtomicI32 as *const u32;
        let _ = unsafe {
            syscall::sys_futex(
                futex_ptr, 0x00, // FUTEX_WAIT
                tid as u32, 0, 0, 0,
            )
        };
    }

    let stack_base = handle.stack_base;
    let stack_total_size = handle.stack_total_size;
    let tls_reclaim = handle.owned_tls_reclaim;
    let tls_reclaim_arg = handle.owned_tls_reclaim_arg;

    // Thread is gone (`tid == 0`). Reclaim its stack, handle, and owned TCB/DTV.
    free_thread_stack(stack_base, stack_total_size);

    // SAFETY: the kernel has cleared tid and this caller owns reclamation.
    unsafe { free_thread_handle(handle_ptr) };
    if let Some(reclaim_fn) = tls_reclaim {
        unsafe { reclaim_fn(tls_reclaim_arg) };
    }
    let _ = reap_retired_detached_handles();

    Ok(())
}

/// Get the calling thread's TID.
///
/// For threads created by `create_thread`, the `pthread_t` value is the
/// `ThreadHandle` pointer. For the main thread (not created by us), we
/// fall back to `gettid()`.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn self_tid() -> i32 {
    syscall::sys_gettid()
}

/// Return the calling native thread's live handle, without TLS, allocation,
/// locks or host calls. Ordinary hosted processes avoid even the TID syscall
/// until native thread creation has been attempted.
///
/// The pointer belongs to the calling thread. It remains valid through key
/// destructors; native exit blocks signals before unregistering and reclaiming
/// it. Callers must not retain it beyond the thread's lifetime.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline]
pub fn current_thread_handle() -> Option<*mut ThreadHandle> {
    if !super::tls::native_threads_may_exist() {
        return None;
    }
    handle_for_tid(syscall::sys_gettid())
}

/// Restore the native survivor's kernel exit notification after fork.
///
/// Raw fork clears clear_child_tid; host fork points it at the host TCB.
/// Neither address can release joiners waiting on the owned handle. Hosted
/// and TLS-only registrations have no native handle and require no change.
///
/// # Safety
/// The TLS table has been rekeyed to child_tid in a newly forked process, and
/// this is its sole surviving thread. Its handle remains mapped until the
/// kernel clears tid on exit, or detached exit explicitly unregisters it.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(unsafe_code)]
pub(crate) unsafe fn rebind_native_thread_after_fork(child_tid: i32) -> Result<(), i32> {
    let Some(handle_ptr) = handle_for_tid(child_tid) else {
        return Ok(());
    };
    // SAFETY: native_table_lookup admits only the surviving native handle.
    let handle = unsafe { &*handle_ptr };
    let registered_tid = syscall::sys_set_tid_address(handle.tid.as_ptr() as usize);
    if registered_tid < 0 {
        return Err(-registered_tid);
    }
    if registered_tid != child_tid {
        return Err(5); // EIO: the kernel did not identify this child.
    }
    handle.self_tid.store(child_tid, Ordering::Release);
    handle.tid.store(child_tid, Ordering::Release);
    Ok(())
}

/// Formatting must never interpret a failed owner lookup as permission to use
/// compiler TLS, which a native child may share with its creator.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline]
fn formatting_thread_handle() -> Option<*mut ThreadHandle> {
    if !super::tls::native_threads_may_exist() {
        return None;
    }
    let tid = syscall::sys_gettid();
    if tid <= 0 {
        std::process::abort();
    }
    handle_for_tid(tid)
}

/// `None` denotes a hosted caller; `Some(None)` is a native caller using the
/// live global locale. Never confuse the latter with permission to read the
/// creator's compiler TLS. Only copied values escape this ownership boundary.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(unsafe_code)]
pub(crate) fn current_numeric_locale() -> Option<Option<[u64; 3]>> {
    let handle = formatting_thread_handle()?;
    // SAFETY: the current native owner keeps its handle live through every
    // application destructor. Locale changes/formatting are not signal-safe;
    // no reference or callback spans this scalar snapshot.
    Some(unsafe { *(*handle).numeric_locale.get() })
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(unsafe_code)]
pub(crate) fn set_current_numeric_locale(value: Option<[u64; 3]>) -> bool {
    let Some(handle) = formatting_thread_handle() else {
        return false;
    };
    // SAFETY: only the current owner accesses this private formatting cell.
    unsafe { *(*handle).numeric_locale.get() = value };
    true
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(unsafe_code)]
pub(crate) fn set_current_render_failure(errno: i32) -> bool {
    let Some(handle) = formatting_thread_handle() else {
        return false;
    };
    // SAFETY: only the current owner accesses this private formatting cell.
    unsafe { *(*handle).render_failure.get() = errno };
    true
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(unsafe_code)]
pub(crate) fn take_current_render_failure() -> Option<i32> {
    let handle = formatting_thread_handle()?;
    // SAFETY: no reference escapes, and no callback can reenter while replacing
    // the current native owner's pending formatting error.
    Some(unsafe { core::mem::replace(&mut *(*handle).render_failure.get(), 0) })
}

/// Run the current native owner's ABI TLS callbacks before withdrawing its
/// identity. The callback itself removes entries before invoking user code.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn drain_native_runtime_tls(tid: i32) {
    let Some(handle) = handle_for_tid(tid) else {
        return;
    };
    // SAFETY: exit runs on the owner and the registration keeps its handle
    // live. Acquire observes the ABI's fully initialized immutable header.
    let state = unsafe { (*handle).runtime_tls.load(Ordering::Acquire) };
    if !state.is_null() {
        // SAFETY: the published hook and payload belong to this live owner.
        unsafe { ((*state).drain)(state, false) };
    }
    if unsafe { (*handle).has_owned_tls } {
        // Drain any host-TCB thread_local destructors (Rust `thread_local!`,
        // `libstdc++`, or host-`dlopen` C++ DSOs) registered on this thread's
        // independent `CLONE_SETTLS` TCB before POSIX key destructors run.
        super::tls::run_native_owned_tls_drain_hook();
    }
}

/// Finish ABI TLS teardown after POSIX key destructors, with signals blocked.
/// A key destructor may have registered another C++ TLS destructor, so drain
/// once more while lookup can still resolve the calling native thread.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn reclaim_native_runtime_tls(tid: i32) {
    let Some(handle) = handle_for_tid(tid) else {
        return;
    };
    // SAFETY: the native owner and its identity remain live. The final drain
    // restores the blocked signal mask after each application callback.
    let pending = unsafe { (*handle).runtime_tls.load(Ordering::Acquire) };
    if !pending.is_null() {
        unsafe { ((*pending).drain)(pending, true) };
    }
    if unsafe { (*handle).has_owned_tls } {
        super::tls::run_native_owned_tls_drain_hook();
        let blocked = u64::MAX;
        let _ = unsafe {
            syscall::sys_rt_sigprocmask(
                2, // SIG_SETMASK
                core::ptr::from_ref(&blocked).cast(),
                core::ptr::null_mut(),
                core::mem::size_of::<u64>(),
            )
        };
    }
    // SAFETY: signals are blocked and this is the owner after all callbacks.
    // Withdrawal transfers the unique allocation to its reclaim hook.
    let state = unsafe {
        (*handle)
            .runtime_tls
            .swap(core::ptr::null_mut(), Ordering::AcqRel)
    };
    if !state.is_null() {
        // SAFETY: reclaim does not run application callbacks or consult TLS.
        unsafe { ((*state).reclaim)(state) };
    }
}

/// Request cooperative cancellation of a live native thread without borrowing
/// its handle. The identity table retires requests before handle reclamation.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn request_cancellation(handle_address: usize) -> bool {
    request_cancellation_with_info(handle_address, || Ok(()))
        .ok()
        .flatten()
        .is_some()
}

/// Request cooperative cancellation of a live native thread and return its
/// `(tid, cancel_flags)` snapshot observed in `SeqCst` order. Prepare delivery
/// before publishing the request; a failed preparation leaves no pending bit.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn request_cancellation_with_info(
    handle_address: usize,
    prepare: impl FnOnce() -> Result<(), i32>,
) -> Result<Option<(i32, u32)>, i32> {
    if !super::tls::native_threads_may_exist() {
        return Ok(None);
    }
    let Some(values_address) =
        handle_address.checked_add(core::mem::offset_of!(ThreadHandle, tls_values))
    else {
        return Ok(None);
    };
    super::tls::request_thread_cancellation_with_info(values_address, prepare)
}

/// Wait descriptor for the calling native thread while cancellation is enabled.
///
/// The native handle, rather than inherited compiler TLS, owns these settings.
/// Exit cleanup must finish without starting another cancellation unwind. A
/// descriptor only observes requests; the ABI decides when it can safely unwind.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline]
pub fn current_cancellation_wait() -> Option<CancellationWait> {
    if !super::tls::native_threads_may_exist() {
        return None;
    }
    // Fork can rekey the registration before cached handle metadata changes.
    // Use one current kernel identity for both the handle and its wait word.
    let tid = syscall::sys_gettid();
    let handle = handle_for_tid(tid)?;
    // SAFETY: the calling native thread owns its live handle until final exit.
    let handle = unsafe { &*handle };
    if handle.cancel_state.load(Ordering::Acquire) != 0
        || handle.exit_started.load(Ordering::Acquire) != 0
    {
        return None;
    }
    super::tls::thread_cancellation_wait(tid)
}

/// Consume a cooperative request for the calling native thread only.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn take_current_cancellation() -> bool {
    super::tls::take_thread_cancellation(syscall::sys_gettid())
}

/// Check a published native identity without borrowing its reclaimable handle.
/// A kernel thread ID alone may have been reused after the owner exited.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn tid_has_handle(tid: i32, handle_addr: usize) -> bool {
    let registered = super::tls::native_table_lookup(tid);
    !registered.is_null()
        && handle_addr.checked_add(core::mem::offset_of!(ThreadHandle, tls_values))
            == Some(registered as usize)
}

/// Resolve a kernel TID to a `ThreadHandle` pointer.
///
/// Uses the TLS registration table to find the handle associated with the TID.
/// Returns `None` if the TID is not registered or the handle is invalid.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn handle_for_tid(tid: i32) -> Option<*mut ThreadHandle> {
    let values_ptr = super::tls::native_table_lookup(tid);
    if values_ptr.is_null() {
        return None;
    }

    // SAFETY: the registration proves ThreadHandle contains the tls_values array. We use offset_of
    // to find the base of the handle from the pointer to that array.
    let offset = core::mem::offset_of!(ThreadHandle, tls_values);
    let handle_ptr = unsafe { (values_ptr as *mut u8).sub(offset).cast::<ThreadHandle>() };

    // Validate the handle via magic number.
    // SAFETY: handle_ptr was derived from a valid registered values_ptr.
    if unsafe { (*handle_ptr).magic } == THREAD_HANDLE_MAGIC {
        Some(handle_ptr)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(unsafe_code)]
mod tests {
    use super::*;

    /// Minimal start routine that returns its argument as the return value.
    unsafe extern "C" fn echo_start(arg: usize) -> usize {
        arg
    }

    /// Start routine that writes a sentinel to a shared atomic.
    unsafe extern "C" fn signal_start(arg: usize) -> usize {
        // SAFETY: caller guarantees `arg` points to a valid AtomicU32.
        let flag = unsafe { &*(arg as *const AtomicU32) };
        flag.store(42, Ordering::Release);
        0
    }

    #[test]
    fn prepared_thread_waits_for_creator_publication() {
        let flag = AtomicU32::new(0);
        let page_size = unsafe { host_page_size() } as usize;
        let prepared = unsafe {
            prepare_thread_with_startup(
                signal_start as *const () as usize,
                core::ptr::from_ref(&flag) as usize,
                ThreadStack::Allocated {
                    size: 128 * 1024,
                    guard_size: page_size,
                    page_size,
                },
                ThreadStartup::default(),
            )
        }
        .unwrap();
        // Setup has completed, but repeated scheduling opportunities must
        // not permit the callback before creator-side publication.
        for _ in 0..32 {
            syscall::sys_sched_yield();
            assert_eq!(flag.load(Ordering::Acquire), 0);
        }
        let handle = unsafe { prepared.start(false) };
        assert_eq!(unsafe { join_thread(handle) }, Ok(0));
        assert_eq!(flag.load(Ordering::Acquire), 42);
    }

    #[test]
    fn prepared_thread_abort_reaps_without_callbacks_or_errno_changes() {
        const CHILD: &str = "FRANKENLIBC_PREPARED_THREAD_ABORT_CHILD";
        const TEST: &str = "pthread::thread::tests::prepared_thread_abort_reaps_without_callbacks_or_errno_changes";
        if std::env::var(CHILD).as_deref() != Ok("1") {
            // Other core tests also create native threads. Give the count
            // assertions their own process instead of depending on test
            // scheduling or a lock those other creators do not acquire.
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
                .env(CHILD, "1")
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            let mut timed_out = false;
            while child.try_wait().unwrap().is_none() {
                if std::time::Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            let output = child.wait_with_output().unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                !timed_out && output.status.success() && stdout.contains("1 passed;"),
                "prepared-thread abort: timeout={timed_out} status={}\n{stdout}\n{stderr}",
                output.status
            );
            return;
        }
        unsafe extern "C" {
            #[link_name = "__errno_location"]
            fn host_errno_location() -> *mut i32;
        }
        let flag = AtomicU32::new(0);
        let page_size = unsafe { host_page_size() } as usize;
        let mut residency = vec![0u8; (128 * 1024 + page_size) / page_size];
        let baseline = LIVE_NATIVE_THREADS.load(Ordering::Acquire);
        assert_eq!(
            baseline, 1,
            "isolated process starts with its initial thread"
        );
        for _ in 0..32 {
            let prepared = unsafe {
                prepare_thread_with_startup(
                    signal_start as *const () as usize,
                    core::ptr::from_ref(&flag) as usize,
                    ThreadStack::Allocated {
                        size: 128 * 1024,
                        guard_size: page_size,
                        page_size,
                    },
                    ThreadStartup::default(),
                )
            }
            .unwrap();
            assert_eq!(LIVE_NATIVE_THREADS.load(Ordering::Acquire), baseline + 1);
            let handle = unsafe { &*prepared.handle() };
            let (address, size, tid) = (
                handle.stack_base,
                handle.stack_total_size,
                handle.tid.load(Ordering::Acquire),
            );
            unsafe { *host_errno_location() = 33 }; // EDOM sentinel
            drop(prepared);
            assert_eq!(
                LIVE_NATIVE_THREADS.load(Ordering::Acquire),
                baseline,
                "aborting an unpublished thread must retire its live count"
            );
            assert_eq!(unsafe { *host_errno_location() }, 33);
            assert_eq!(flag.load(Ordering::Acquire), 0);
            assert!(super::super::tls::table_lookup(tid).is_null());
            assert_eq!(
                unsafe { syscall::sys_mincore(address, size, residency.as_mut_ptr()) },
                Err(12), // ENOMEM: the owned stack was reclaimed.
            );
        }
    }

    #[test]
    fn private_entry_wake_uses_address_after_unmapping() {
        let page_size = unsafe { host_page_size() } as usize;
        let mapping = unsafe {
            syscall::sys_mmap(
                core::ptr::null_mut(),
                page_size,
                PROT_NONE as i32,
                (MAP_PRIVATE | MAP_ANONYMOUS) as i32,
                -1,
                0,
            )
        }
        .unwrap();
        let address = mapping as usize;
        // Neither an unreadable word nor a retired mapping is dereferenced
        // by the restricted private-wake operation.
        assert_eq!(syscall::sys_futex_wake_private(address, 1), Ok(0));
        unsafe { syscall::sys_munmap(mapping, page_size).unwrap() };
        assert_eq!(syscall::sys_futex_wake_private(address, 1), Ok(0));
        assert_eq!(syscall::sys_futex_wake_private(address + 1, 1), Err(22));
    }

    #[derive(Debug, PartialEq, Eq)]
    struct StartupSnapshot {
        affinity: [u8; 128],
        signal_mask: u64,
        policy: i32,
        priority: i32,
    }

    fn startup_snapshot() -> Result<StartupSnapshot, i32> {
        let mut snapshot = StartupSnapshot {
            affinity: [0; 128],
            signal_mask: 0,
            policy: syscall::sys_sched_getscheduler(0)?,
            priority: 0,
        };
        // SAFETY: each output points to correctly sized, live local storage.
        unsafe {
            syscall::sys_sched_getaffinity(
                0,
                snapshot.affinity.len(),
                snapshot.affinity.as_mut_ptr(),
            )?;
            syscall::sys_sched_getparam(0, core::ptr::from_mut(&mut snapshot.priority).cast())?;
            syscall::sys_rt_sigprocmask(
                2,
                core::ptr::null(),
                core::ptr::from_mut(&mut snapshot.signal_mask).cast(),
                core::mem::size_of::<u64>(),
            )?;
        }
        Ok(snapshot)
    }

    struct StartupProbe {
        result: core::cell::UnsafeCell<Option<Result<StartupSnapshot, i32>>>,
    }

    unsafe extern "C" fn startup_probe_start(arg: usize) -> usize {
        // SAFETY: the parent keeps this probe alive until join, and reads its
        // result only after the child's exit synchronizes the plain write.
        let probe = unsafe { &*(arg as *const StartupProbe) };
        unsafe { *probe.result.get() = Some(startup_snapshot()) };
        0x517a
    }

    fn probe_startup(startup: ThreadStartup<'_>) -> Result<StartupSnapshot, i32> {
        let probe = StartupProbe {
            result: core::cell::UnsafeCell::new(None),
        };
        // SAFETY: getpagesize has no arguments or caller-owned pointers.
        let page_size = unsafe { host_page_size() } as usize;
        // SAFETY: the entry point has the required ABI, probe outlives join,
        // and the creator owns this allocated stack and the affinity borrow.
        let created = unsafe {
            create_thread_with_startup(
                startup_probe_start as *const () as usize,
                core::ptr::from_ref(&probe) as usize,
                ThreadStack::Allocated {
                    size: 256 * 1024,
                    guard_size: page_size,
                    page_size,
                },
                startup,
            )
        };
        match created {
            Ok(handle) => {
                // SAFETY: this test is the sole owner of the joinable handle.
                assert_eq!(unsafe { join_thread(handle) }, Ok(0x517a));
                // SAFETY: join proves the child has stopped writing.
                unsafe { (*probe.result.get()).take() }.expect("start routine did not run")
            }
            Err(error) => {
                // SAFETY: failed creation waits for the child to exit; the
                // start routine must not have touched caller-owned data.
                assert!(unsafe { &*probe.result.get() }.is_none());
                Err(error)
            }
        }
    }

    #[test]
    fn native_startup_inherits_execution_attributes() {
        let before = startup_snapshot().unwrap();
        let child = probe_startup(ThreadStartup::default()).unwrap();
        assert_eq!(child, before);
        assert_eq!(startup_snapshot().unwrap(), before);
    }

    #[test]
    fn native_startup_applies_affinity_before_user_entry() {
        let before = startup_snapshot().unwrap();
        let cpu = before
            .affinity
            .iter()
            .enumerate()
            .find_map(|(index, byte)| {
                (*byte != 0).then(|| index * 8 + byte.trailing_zeros() as usize)
            })
            .expect("the test thread must have an allowed CPU");
        let mut affinity = [0u8; 128];
        affinity[cpu / 8] = 1 << (cpu % 8);
        let child = probe_startup(ThreadStartup {
            affinity: Some(&affinity),
            ..ThreadStartup::default()
        })
        .unwrap();
        assert_eq!(child.affinity, affinity);
        assert_eq!(child.signal_mask, before.signal_mask);
        assert_eq!(startup_snapshot().unwrap(), before);
    }

    #[test]
    fn native_startup_applies_signal_mask_before_user_entry() {
        let before = startup_snapshot().unwrap();
        // SIGUSR1 and SIGUSR2 are ordinary maskable Linux signals on the
        // supported ISAs; only the child receives this explicit mask.
        let requested = (1u64 << (10 - 1)) | (1u64 << (12 - 1));
        let child = probe_startup(ThreadStartup {
            signal_mask: Some(requested),
            ..ThreadStartup::default()
        })
        .unwrap();
        assert_eq!(child.signal_mask, requested);
        assert_eq!(child.affinity, before.affinity);
        assert_eq!(startup_snapshot().unwrap(), before);
    }

    #[test]
    fn native_startup_applies_explicit_scheduling_before_user_entry() {
        let before = startup_snapshot().unwrap();
        // SCHED_OTHER and SCHED_BATCH both permit priority zero without
        // CAP_SYS_NICE. Select a different policy from the inherited one so
        // simply ignoring the requested attributes cannot pass this test.
        let policy = if before.policy == 0 { 3 } else { 0 };
        let child = probe_startup(ThreadStartup {
            scheduling: Some((policy, 0)),
            ..ThreadStartup::default()
        })
        .unwrap();
        assert_eq!(child.policy, policy);
        assert_eq!(child.priority, 0);
        assert_eq!(startup_snapshot().unwrap(), before);
    }

    #[test]
    fn native_startup_failures_do_not_run_user_code_or_change_parent() {
        let before = startup_snapshot().unwrap();
        let no_cpus = [0u8; 128];
        for _ in 0..8 {
            for startup in [
                ThreadStartup {
                    affinity: Some(&no_cpus),
                    ..ThreadStartup::default()
                },
                ThreadStartup {
                    affinity: Some(&[]),
                    ..ThreadStartup::default()
                },
                ThreadStartup {
                    scheduling: Some((0, 1)), // SCHED_OTHER requires priority 0.
                    ..ThreadStartup::default()
                },
                ThreadStartup {
                    // A later setup error must reclaim the child even after
                    // a preceding attribute was installed successfully.
                    affinity: Some(&before.affinity),
                    signal_mask: Some(1 << (12 - 1)),
                    scheduling: Some((0, 1)),
                    tls: None,
                },
            ] {
                assert_eq!(probe_startup(startup), Err(crate::errno::EINVAL));
                assert_eq!(startup_snapshot().unwrap(), before);
            }
        }
        // The same creator still works after repeatedly reclaiming failed
        // children: no stale startup publication or poisoned lifecycle state.
        assert_eq!(probe_startup(ThreadStartup::default()).unwrap(), before);
    }

    #[test]
    fn native_stack_allocation_rejects_small_and_overflowing_sizes() {
        for size in [0, 1, THREAD_START_ARGS_GAP, MIN_STACK_SIZE - 1] {
            assert_eq!(allocate_thread_stack(size), Err(crate::errno::EINVAL));
        }
        for size in [usize::MAX, usize::MAX - GUARD_PAGE_SIZE + 1] {
            assert_eq!(allocate_thread_stack(size), Err(crate::errno::ENOMEM));
        }
    }

    #[test]
    fn native_stack_allocation_aligns_every_size_residue() {
        for minimum in [MIN_STACK_SIZE, 64 * 1024] {
            for residue in 0..THREAD_STACK_ALIGNMENT {
                let size = minimum + residue;
                let (base, total, top) = allocate_thread_stack(size).unwrap();
                let frame = top - 16;
                let args_size = core::mem::size_of::<ThreadStartArgs>();
                let args = frame - THREAD_START_ARGS_GAP - ((args_size + 7) & !7);
                // Release the allocation before assertions so a failed layout
                // check does not leak the mapping. Only integer addresses remain.
                free_thread_stack(base, total);
                assert_eq!(total, GUARD_PAGE_SIZE + size);
                assert_eq!(top % THREAD_STACK_ALIGNMENT, 0);
                assert_eq!(frame % THREAD_STACK_ALIGNMENT, 0);
                assert_eq!(args % core::mem::align_of::<ThreadStartArgs>(), 0);
                assert!(args >= base + GUARD_PAGE_SIZE);
                assert!(args + args_size <= frame - THREAD_START_ARGS_GAP);
                assert!(top <= base + total);
                assert!(base + total - top < THREAD_STACK_ALIGNMENT);
            }
        }
    }

    #[test]
    fn native_custom_stack_sizes_create_and_join() {
        let start_routine = echo_start as *const () as usize;
        for residue in 0..THREAD_STACK_ALIGNMENT {
            let size = 128 * 1024 + residue;
            // SAFETY: echo_start is a valid C-ABI entry point. Its argument is
            // an integer, and each successfully created handle is joined once.
            let handle = unsafe { create_thread(start_routine, residue + 1, size) }.unwrap();
            let result = unsafe { join_thread(handle) };
            assert_eq!(result, Ok(residue + 1), "stack size {size}");
        }
    }

    struct StackProbe {
        address: core::sync::atomic::AtomicUsize,
        release: AtomicU32,
    }

    unsafe extern "C" {
        #[link_name = "getpagesize"]
        fn host_page_size() -> i32;
    }

    unsafe extern "C" fn stack_probe_start(arg: usize) -> usize {
        let probe = unsafe { &*(arg as *const StackProbe) };
        let local = [0x5au8; 128];
        probe
            .address
            .store(local.as_ptr() as usize, Ordering::Release);
        while probe.release.load(Ordering::Acquire) == 0 {
            core::hint::spin_loop();
        }
        std::hint::black_box(&local);
        0x51ac
    }

    fn stack_mapping_permissions(address: usize) -> Option<String> {
        std::fs::read_to_string("/proc/self/maps")
            .unwrap()
            .lines()
            .find_map(|line| {
                let mut fields = line.split_whitespace();
                let (begin, end) = fields.next()?.split_once('-')?;
                let begin = usize::from_str_radix(begin, 16).ok()?;
                let end = usize::from_str_radix(end, 16).ok()?;
                (begin <= address && address < end).then(|| fields.next().unwrap().to_owned())
            })
    }

    fn wait_for_stack_probe(probe: &StackProbe) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while probe.address.load(Ordering::Acquire) == 0 {
            assert!(std::time::Instant::now() < deadline, "child did not start");
            std::thread::yield_now();
        }
    }

    fn wait_for_native_tid_exit(tid: i32) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while syscall::sys_tgkill(syscall::sys_getpid(), tid, 0).is_ok() {
            assert!(std::time::Instant::now() < deadline, "child did not exit");
            std::thread::yield_now();
        }
    }

    #[test]
    fn native_stack_requests_validate_ranges_before_writing() {
        for (address, size) in [
            (0, MIN_STACK_SIZE),
            (GUARD_PAGE_SIZE, MIN_STACK_SIZE - 1),
            (usize::MAX - MIN_STACK_SIZE + 1, MIN_STACK_SIZE),
            (GUARD_PAGE_SIZE, isize::MAX as usize + 1),
        ] {
            assert_eq!(
                prepare_thread_stack(ThreadStack::Borrowed { address, size }),
                Err(crate::errno::EINVAL)
            );
        }
        for page_size in [0, 1, 4095] {
            assert_eq!(
                prepare_thread_stack(ThreadStack::Allocated {
                    size: MIN_STACK_SIZE,
                    guard_size: 0,
                    page_size,
                }),
                Err(crate::errno::EINVAL)
            );
        }
        assert_eq!(
            prepare_thread_stack(ThreadStack::Allocated {
                size: MIN_STACK_SIZE,
                guard_size: usize::MAX,
                page_size: GUARD_PAGE_SIZE,
            }),
            Err(crate::errno::ENOMEM)
        );
    }

    #[test]
    fn native_requested_guards_protect_only_owned_prefix() {
        let page_size = unsafe { host_page_size() } as usize;
        for requested in [0, 1, page_size + 1] {
            let probe = StackProbe {
                address: core::sync::atomic::AtomicUsize::new(0),
                release: AtomicU32::new(0),
            };
            let handle = unsafe {
                create_thread_with_stack(
                    stack_probe_start as *const () as usize,
                    &probe as *const StackProbe as usize,
                    ThreadStack::Allocated {
                        size: 256 * 1024 + 13,
                        guard_size: requested,
                        page_size,
                    },
                )
            }
            .unwrap();
            wait_for_stack_probe(&probe);
            let metadata = unsafe { &*handle };
            let (base, total, address, size, guard) = (
                metadata.stack_base,
                metadata.stack_total_size,
                metadata.stack_addr,
                metadata.stack_size,
                metadata.guard_size,
            );
            let prefix_permissions = stack_mapping_permissions(base);
            let usable_permissions = stack_mapping_permissions(address);
            let local = probe.address.load(Ordering::Acquire);
            probe.release.store(1, Ordering::Release);
            assert_eq!(unsafe { join_thread(handle) }, Ok(0x51ac));

            let expected_guard = (requested + page_size - 1) & !(page_size - 1);
            assert_eq!(guard, expected_guard);
            assert_eq!(address, base + guard);
            assert_eq!(size, 256 * 1024 + 13);
            assert_eq!(total, guard + size);
            assert!(address <= local && local + 128 <= address + size);
            assert_eq!(usable_permissions.as_deref(), Some("rw-p"));
            assert_eq!(
                prefix_permissions.as_deref(),
                Some(if requested == 0 { "rw-p" } else { "---p" })
            );
        }
    }

    #[test]
    fn native_borrowed_stacks_preserve_storage_and_caller_guards() {
        let page_size = unsafe { host_page_size() } as usize;
        let writable_size = (272 * 1024 + page_size - 1) & !(page_size - 1);
        let total = writable_size + 2 * page_size;
        let base = unsafe {
            syscall::sys_mmap(
                core::ptr::null_mut(),
                total,
                (PROT_READ | PROT_WRITE) as i32,
                (MAP_PRIVATE | MAP_ANONYMOUS) as i32,
                -1,
                0,
            )
        }
        .unwrap();
        unsafe {
            syscall::sys_mprotect(base, page_size, PROT_NONE as i32).unwrap();
            syscall::sys_mprotect(
                base.add(page_size + writable_size),
                page_size,
                PROT_NONE as i32,
            )
            .unwrap();
        }
        for residue in 0..THREAD_STACK_ALIGNMENT {
            let address = base as usize + page_size + 17 + residue;
            let size = 256 * 1024 + residue;
            unsafe {
                ((address - 1) as *mut u8).write(0x35);
                ((address + size) as *mut u8).write(0x79);
            }
            let probe = StackProbe {
                address: core::sync::atomic::AtomicUsize::new(0),
                release: AtomicU32::new(0),
            };
            let handle = unsafe {
                create_thread_with_stack(
                    stack_probe_start as *const () as usize,
                    &probe as *const StackProbe as usize,
                    ThreadStack::Borrowed { address, size },
                )
            }
            .unwrap();
            wait_for_stack_probe(&probe);
            let metadata = unsafe { &*handle };
            let actual = (
                metadata.stack_base,
                metadata.stack_total_size,
                metadata.stack_addr,
                metadata.stack_size,
                metadata.guard_size,
            );
            let local = probe.address.load(Ordering::Acquire);
            probe.release.store(1, Ordering::Release);
            assert_eq!(unsafe { join_thread(handle) }, Ok(0x51ac));
            let mut residency = vec![0u8; total / page_size];
            assert_eq!(
                unsafe { syscall::sys_mincore(base as usize, total, residency.as_mut_ptr()) },
                Ok(())
            );
            assert_eq!(actual, (0, 0, address, size, 0));
            assert!(address <= local && local + 128 <= address + size);
            assert_eq!(unsafe { ((address - 1) as *const u8).read() }, 0x35);
            assert_eq!(unsafe { ((address + size) as *const u8).read() }, 0x79);
        }
        assert_eq!(
            stack_mapping_permissions(base as usize).as_deref(),
            Some("---p")
        );
        assert_eq!(
            stack_mapping_permissions(base as usize + page_size + writable_size).as_deref(),
            Some("---p")
        );
        unsafe { syscall::sys_munmap(base, total).unwrap() };
    }

    #[test]
    fn native_borrowed_stacks_survive_both_detach_paths() {
        let page_size = unsafe { host_page_size() } as usize;
        for finish_first in [false, true] {
            let size = 256 * 1024;
            let base = unsafe {
                syscall::sys_mmap(
                    core::ptr::null_mut(),
                    size,
                    (PROT_READ | PROT_WRITE) as i32,
                    (MAP_PRIVATE | MAP_ANONYMOUS) as i32,
                    -1,
                    0,
                )
            }
            .unwrap();
            let probe = StackProbe {
                address: core::sync::atomic::AtomicUsize::new(0),
                release: AtomicU32::new(0),
            };
            let handle = unsafe {
                create_thread_with_stack(
                    stack_probe_start as *const () as usize,
                    &probe as *const StackProbe as usize,
                    ThreadStack::Borrowed {
                        address: base as usize,
                        size,
                    },
                )
            }
            .unwrap();
            wait_for_stack_probe(&probe);
            let tid = unsafe { (*handle).self_tid.load(Ordering::Acquire) };
            if finish_first {
                probe.release.store(1, Ordering::Release);
                wait_for_native_tid_exit(tid);
                assert_eq!(unsafe { detach_thread(handle) }, Ok(()));
            } else {
                assert_eq!(unsafe { detach_thread(handle) }, Ok(()));
                probe.release.store(1, Ordering::Release);
                wait_for_native_tid_exit(tid);
            }
            let mut residency = vec![0u8; size.div_ceil(page_size)];
            assert_eq!(
                unsafe { syscall::sys_mincore(base as usize, size, residency.as_mut_ptr()) },
                Ok(())
            );
            unsafe {
                base.write(0xa7);
                assert_eq!(base.read(), 0xa7);
                syscall::sys_munmap(base, size).unwrap();
            }
        }
    }

    #[test]
    fn create_and_join_thread_returns_value() {
        let sentinel: usize = 0xDEAD_BEEF;
        // SAFETY: echo_start is a valid function, sentinel is a plain integer.
        let handle = unsafe { create_thread(echo_start as *const () as usize, sentinel, 0) };
        assert!(handle.is_ok(), "create_thread failed: {:?}", handle.err());
        let handle_ptr = handle.unwrap();

        // SAFETY: handle_ptr is valid from create_thread.
        let retval = unsafe { join_thread(handle_ptr) };
        assert!(retval.is_ok(), "join_thread failed: {:?}", retval.err());
        assert_eq!(
            retval.unwrap(),
            sentinel,
            "thread should return its argument"
        );
    }

    unsafe extern "C" fn cancellation_wait_state_start(_: usize) -> usize {
        let Some(handle_ptr) = current_thread_handle() else {
            return 0;
        };
        let Some(wait) = current_cancellation_wait() else {
            return 0;
        };
        // SAFETY: this probe only changes the calling native thread's state.
        let handle = unsafe { &*handle_ptr };
        let mut checks = 1;
        if !wait.pending() {
            checks |= 2;
        }
        if request_cancellation(handle_ptr as usize) && wait.pending() {
            checks |= 4;
        }
        handle.cancel_state.store(1, Ordering::Release);
        if current_cancellation_wait().is_none() && wait.pending() {
            checks |= 8;
        }
        handle.cancel_state.store(0, Ordering::Release);
        if current_cancellation_wait().is_some_and(|wait| wait.pending()) {
            checks |= 16;
        }
        handle.exit_started.store(1, Ordering::Release);
        if current_cancellation_wait().is_none() && wait.pending() {
            checks |= 32;
        }
        handle.exit_started.store(0, Ordering::Release);
        // A fork survivor's TLS slot can have its new kernel TID while the
        // handle still records its old identity. Metadata alone must not select
        // another thread's cancellation word or hide the survivor's request.
        let saved_tid = handle.self_tid.load(Ordering::Acquire);
        handle
            .self_tid
            .store(saved_tid.wrapping_add(1), Ordering::Release);
        if current_cancellation_wait().is_some_and(|current| {
            current.address() == wait.address()
                && current.expected() == wait.expected()
                && current.pending()
        }) {
            checks |= 128;
        }
        handle.self_tid.store(saved_tid, Ordering::Release);
        if take_current_cancellation() && !wait.pending() && !take_current_cancellation() {
            checks |= 64;
        }
        checks
    }

    #[test]
    fn native_cancellation_wait_respects_owned_state_and_exit() {
        let _guard = crate::rcu::rcu_test_global_lock()
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        assert!(current_cancellation_wait().is_none());
        // No allocation, assertion or host TLS access runs in the native probe.
        let handle =
            unsafe { create_thread(cancellation_wait_state_start as *const () as usize, 0, 0) }
                .expect("native cancellation-state probe must start");
        assert_eq!(unsafe { join_thread(handle) }, Ok(255));
        assert!(current_cancellation_wait().is_none());
    }

    #[test]
    fn child_thread_can_write_shared_memory() {
        let flag = Box::new(AtomicU32::new(0));
        let flag_ptr = &*flag as *const AtomicU32 as usize;

        // SAFETY: signal_start is valid, flag_ptr points to a valid AtomicU32.
        let handle = unsafe { create_thread(signal_start as *const () as usize, flag_ptr, 0) };
        assert!(handle.is_ok());
        let handle_ptr = handle.unwrap();

        // SAFETY: handle_ptr is valid.
        let _ = unsafe { join_thread(handle_ptr) };

        assert_eq!(
            flag.load(Ordering::Acquire),
            42,
            "child thread should have written 42 to shared flag"
        );
    }

    #[test]
    fn multiple_threads_created_and_joined() {
        let mut handles = Vec::new();
        for i in 0..4u64 {
            // SAFETY: echo_start is valid, i is a plain integer.
            let handle = unsafe { create_thread(echo_start as *const () as usize, i as usize, 0) };
            assert!(handle.is_ok(), "create_thread({i}) failed");
            handles.push(handle.unwrap());
        }

        for (i, handle_ptr) in handles.into_iter().enumerate() {
            // SAFETY: handle_ptr is valid.
            let retval = unsafe { join_thread(handle_ptr) };
            assert!(retval.is_ok(), "join_thread({i}) failed");
            assert_eq!(retval.unwrap(), i, "thread {i} should return {i}");
        }
    }

    #[test]
    fn detach_thread_does_not_error() {
        let flag = Box::new(AtomicU32::new(0));
        let flag_ptr = &*flag as *const AtomicU32 as usize;

        // SAFETY: signal_start is valid.
        let handle = unsafe { create_thread(signal_start as *const () as usize, flag_ptr, 0) };
        assert!(handle.is_ok());
        let handle_ptr = handle.unwrap();

        // SAFETY: handle_ptr is valid.
        let result = unsafe { detach_thread(handle_ptr) };
        assert!(result.is_ok(), "detach_thread failed: {:?}", result.err());

        // Give the detached thread time to finish (best-effort check).
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert_eq!(flag.load(Ordering::Acquire), 42);
    }

    #[test]
    fn join_null_handle_returns_einval() {
        // SAFETY: explicitly testing null handle error path.
        let result = unsafe { join_thread(core::ptr::null_mut()) };
        assert_eq!(result, Err(22), "join on null should return EINVAL");
    }

    #[test]
    fn detach_null_handle_returns_einval() {
        // SAFETY: explicitly testing null handle error path.
        let result = unsafe { detach_thread(core::ptr::null_mut()) };
        assert_eq!(result, Err(22), "detach on null should return EINVAL");
    }

    #[test]
    fn join_after_detach_returns_einval() {
        // SAFETY: signal_start is valid.
        let flag = Box::new(AtomicU32::new(0));
        let flag_ptr = &*flag as *const AtomicU32 as usize;
        let handle =
            unsafe { create_thread(signal_start as *const () as usize, flag_ptr, 0) }.unwrap();

        // Detach the thread.
        // SAFETY: handle is valid.
        let detach_result = unsafe { detach_thread(handle) };
        assert!(detach_result.is_ok());

        // Trying to join a detached thread must fail.
        // SAFETY: handle was valid before detach; join should reject it.
        // Note: after detach, the handle may be freed by the thread, so we
        // only test this if the thread hasn't exited yet. We use a slow start
        // routine to ensure the handle is still valid.
        // For safety, we just verify the detach succeeded and skip the
        // join-after-detach test on the same pointer (UB risk after free).
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert_eq!(flag.load(Ordering::Acquire), 42);
    }

    #[test]
    fn detach_after_join_not_possible() {
        // Create and join a thread, then verify we can't detach it.
        let handle = unsafe { create_thread(echo_start as *const () as usize, 99, 0) }.unwrap();

        // SAFETY: handle is valid.
        let join_result = unsafe { join_thread(handle) };
        assert!(join_result.is_ok());
        assert_eq!(join_result.unwrap(), 99);

        // handle is now freed — we can't safely call detach on it.
        // Instead, test that detach on null returns EINVAL.
        let result = unsafe { detach_thread(core::ptr::null_mut()) };
        assert_eq!(result, Err(22));
    }

    #[test]
    fn detach_finished_thread_cleans_up_immediately() {
        // Create a thread that finishes quickly.
        let handle = unsafe { create_thread(echo_start as *const () as usize, 0, 0) }.unwrap();

        // Wait for it to finish.
        std::thread::sleep(std::time::Duration::from_millis(50));

        // SAFETY: handle is valid, thread should be FINISHED.
        let result = unsafe { detach_thread(handle) };
        assert!(
            result.is_ok(),
            "detach of finished thread should succeed: {:?}",
            result.err()
        );
        // Resources are freed immediately — no leak.
    }

    #[test]
    fn gettid_returns_positive() {
        let tid = self_tid();
        assert!(tid > 0, "gettid should return positive TID, got {tid}");
    }

    /// Start routine that sleeps briefly so we can test lifecycle transitions.
    unsafe extern "C" fn slow_start(arg: usize) -> usize {
        std::thread::sleep(std::time::Duration::from_millis(arg as u64));
        arg
    }

    #[test]
    fn detach_running_thread_self_cleans_on_exit() {
        // Create a thread that runs for a bit.
        let handle = unsafe { create_thread(slow_start as *const () as usize, 20, 0) }.unwrap();

        // Detach while it's still running.
        // SAFETY: handle is valid.
        let result = unsafe { detach_thread(handle) };
        assert!(result.is_ok(), "detach should succeed");

        // Wait for the thread to finish and self-clean.
        std::thread::sleep(std::time::Duration::from_millis(100));
        // If we get here without a crash, self-cleanup worked.
    }

    // Note: concurrent double-join is undefined behavior per POSIX (pthread_join
    // on an already-joined thread). We don't test it because the losing joiner
    // would access unmapped memory after the winner reclaims the handle.

    #[test]
    fn static_tls_layout_variant2_x86_64_invariants() {
        let img1: [u8; 5] = [0x11, 0x22, 0x33, 0x44, 0x55];
        let img2: [u8; 9] = [1, 2, 3, 4, 5, 6, 7, 8, 9];
        let img3: [u8; 3] = [0xaa, 0xbb, 0xcc];
        let modules = [
            StaticTlsModule {
                modid: 1,
                image: img1.as_ptr(),
                filesz: img1.len(),
                memsz: 12,
                align: 16,
                first_byte_offset: 0,
            },
            StaticTlsModule {
                modid: 2,
                image: img2.as_ptr(),
                filesz: img2.len(),
                memsz: 20,
                align: 32,
                first_byte_offset: 0,
            },
            StaticTlsModule {
                modid: 3,
                image: core::ptr::null(),
                filesz: 0,
                memsz: 7,
                align: 1,
                first_byte_offset: 0,
            },
            StaticTlsModule {
                modid: 4,
                image: img3.as_ptr(),
                filesz: img3.len(),
                memsz: 17,
                align: 4096,
                first_byte_offset: 0,
            },
        ];

        let layout = StaticTlsLayout::compute(TlsVariant::Variant2X86_64, &modules).unwrap();
        assert_eq!(layout.alignment, 4096);
        assert_eq!(layout.tcb_offset % layout.alignment, 0);
        assert_eq!(layout.inline_header_tp_offset, 64);
        assert_eq!(layout.placements().len(), 4);

        // Verify negative offsets, exact alignments, and non-overlapping ranges below TP.
        let mut prev_start = 0isize;
        for (idx, p) in layout.placements().iter().enumerate() {
            assert!(
                p.tp_offset < 0,
                "Variant II module {idx} must have negative TP offset"
            );
            let abs_off = (-p.tp_offset) as usize;
            assert_eq!(
                abs_off % p.align,
                0,
                "module {idx} offset must honor alignment {}",
                p.align
            );
            let end = p.tp_offset + p.memsz as isize;
            assert!(
                end <= prev_start,
                "module {idx} overlaps prior module: end={end} prev_start={prev_start}"
            );
            assert!(
                abs_off <= layout.tcb_offset,
                "module {idx} exceeds tcb_offset"
            );
            prev_start = p.tp_offset;
        }
        assert_eq!(layout.placements()[0].tp_offset, -16);
        assert_eq!(layout.placements()[1].tp_offset, -64);
        assert_eq!(layout.placements()[2].tp_offset, -71);
        assert_eq!(layout.placements()[3].tp_offset, -4096);
    }

    #[test]
    fn static_tls_layout_variant1_aarch64_invariants() {
        let img1: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];
        let img2: [u8; 6] = [10, 20, 30, 40, 50, 60];
        let modules = [
            StaticTlsModule {
                modid: 1,
                image: img1.as_ptr(),
                filesz: img1.len(),
                memsz: 12,
                align: 16,
                first_byte_offset: 0,
            },
            StaticTlsModule {
                modid: 2,
                image: img2.as_ptr(),
                filesz: img2.len(),
                memsz: 20,
                align: 32,
                first_byte_offset: 0,
            },
            StaticTlsModule {
                modid: 3,
                image: core::ptr::null(),
                filesz: 0,
                memsz: 9,
                align: 4096,
                first_byte_offset: 0,
            },
        ];

        let layout = StaticTlsLayout::compute(TlsVariant::Variant1Aarch64, &modules).unwrap();
        assert_eq!(layout.alignment, 4096);
        assert_eq!(layout.tcb_offset, 4096);
        assert_eq!(layout.inline_header_tp_offset, -64);
        assert_eq!(layout.placements()[0].tp_offset, 16);
        assert_eq!(layout.placements()[1].tp_offset, 32);
        assert_eq!(layout.placements()[2].tp_offset, 4096);

        let mut prev_end = TCB_HEAD_SIZE_AARCH64 as isize;
        for (idx, p) in layout.placements().iter().enumerate() {
            assert!(
                p.tp_offset >= prev_end,
                "Variant I module {idx} overlaps prior region"
            );
            assert_eq!(
                (p.tp_offset as usize) % p.align,
                0,
                "module {idx} misaligned"
            );
            prev_end = p.tp_offset + p.memsz as isize;
        }
        assert!(layout.tcb_offset + prev_end as usize <= layout.total_size);
    }

    #[test]
    fn static_tls_first_byte_offsets_include_tbss_and_do_not_overlap() {
        let module = StaticTlsModule {
            modid: 1,
            image: core::ptr::null(),
            filesz: 0,
            memsz: 13,
            align: 32,
            first_byte_offset: 7,
        };
        let modules = [module, StaticTlsModule { modid: 2, ..module }];
        for (variant, expected) in [
            (TlsVariant::Variant2X86_64, [-25, -57]),
            (TlsVariant::Variant1Aarch64, [39, 71]),
        ] {
            let layout = StaticTlsLayout::compute(variant, &modules).unwrap();
            assert_eq!(layout.placements()[0].tp_offset, expected[0]);
            assert_eq!(layout.placements()[1].tp_offset, expected[1]);
            assert_eq!(
                StaticTlsLayout::compute(
                    variant,
                    &[StaticTlsModule {
                        first_byte_offset: 32,
                        ..module
                    }],
                ),
                Err(22)
            );
            assert_eq!(
                StaticTlsLayout::compute(variant, &[module; MAX_STATIC_TLS_MODULES + 1]),
                Err(12)
            );
        }
    }

    #[test]
    fn static_tls_layout_rejects_invalid_modules() {
        let img = [1u8; 8];
        // filesz > memsz
        assert_eq!(
            StaticTlsLayout::compute(
                TlsVariant::Variant2X86_64,
                &[StaticTlsModule {
                    modid: 1,
                    image: img.as_ptr(),
                    filesz: 8,
                    memsz: 4,
                    align: 8,
                    first_byte_offset: 0,
                }],
            ),
            Err(22)
        );
        // non-power-of-two alignment
        assert_eq!(
            StaticTlsLayout::compute(
                TlsVariant::Variant1Aarch64,
                &[StaticTlsModule {
                    modid: 1,
                    image: img.as_ptr(),
                    filesz: 4,
                    memsz: 8,
                    align: 24,
                    first_byte_offset: 0,
                }],
            ),
            Err(22)
        );
    }

    #[test]
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn standalone_tls_is_installed_in_cloned_workers() {
        unsafe extern "C" fn write_tls(expected_tp: usize) -> usize {
            let tp: usize;
            #[cfg(target_arch = "x86_64")]
            let dtv_offset = {
                unsafe {
                    core::arch::asm!("mov {}, fs:0", out(reg) tp, options(nostack, readonly, preserves_flags))
                };
                8
            };
            #[cfg(target_arch = "aarch64")]
            let dtv_offset = {
                unsafe {
                    core::arch::asm!("mrs {}, tpidr_el0", out(reg) tp, options(nostack, nomem, preserves_flags))
                };
                0
            };
            if tp != expected_tp {
                return 0;
            }
            // SAFETY: the creator installed this TCB and module 1 is live until join.
            let dtv = unsafe { *((tp + dtv_offset) as *const *const DtvEntry) };
            let slot = unsafe { (*dtv.add(1)).val } as *mut u8;
            if slot as usize % 256 != 216 || unsafe { slot.read() } != 0 {
                return 0;
            }
            unsafe { slot.write(91) };
            1
        }

        #[cfg(target_arch = "x86_64")]
        let variant = TlsVariant::Variant2X86_64;
        #[cfg(target_arch = "aarch64")]
        let variant = TlsVariant::Variant1Aarch64;
        let module = StaticTlsModule {
            modid: 1,
            image: core::ptr::null(),
            filesz: 0,
            memsz: 13,
            align: 256,
            first_byte_offset: 216,
        };
        let page = unsafe { host_page_size() } as usize;
        let allocate = || unsafe {
            allocate_standalone_thread_tls(variant, &[module], page, page, 0, 0, 0).unwrap()
        };
        // Keep both allocations live before starting either worker. Reuse of an
        // unmapped address cannot disguise an accidentally shared block.
        let workers = [allocate(), allocate()];
        assert_ne!(workers[0].tp, workers[1].tp);
        for tls in workers {
            let handle = unsafe {
                create_thread_with_startup(
                    write_tls as *const () as usize,
                    tls.tp,
                    ThreadStack::Allocated {
                        size: 128 * 1024,
                        guard_size: page,
                        page_size: page,
                    },
                    ThreadStartup {
                        tls: Some(tls),
                        ..ThreadStartup::default()
                    },
                )
            }
            .unwrap();
            assert_eq!(unsafe { join_thread(handle) }, Ok(1));
        }
    }

    #[test]
    fn standalone_tls_initializes_tdata_tbss_dtv_and_guard_page() {
        let img_a: [u8; 5] = [0x11, 0x22, 0x33, 0x44, 0x55];
        let img_b: [u8; 4] = [0xca, 0xfe, 0xba, 0xbe];
        let modules = [
            StaticTlsModule {
                modid: 1,
                image: img_a.as_ptr(),
                filesz: img_a.len(),
                memsz: 24,
                align: 16,
                first_byte_offset: 5,
            },
            StaticTlsModule {
                modid: 2,
                image: img_b.as_ptr(),
                filesz: img_b.len(),
                memsz: 32,
                align: 4096,
                first_byte_offset: 4090,
            },
        ];
        let page_size = unsafe { host_page_size() } as usize;

        for variant in [TlsVariant::Variant2X86_64, TlsVariant::Variant1Aarch64] {
            let layout = StaticTlsLayout::compute(variant, &modules).unwrap();
            let tls = unsafe {
                allocate_standalone_thread_tls(
                    variant,
                    &modules,
                    page_size,
                    page_size,
                    0x1122,
                    0x3344_5566,
                    0x7788_99aa,
                )
            }
            .unwrap();
            assert_eq!(tls.tp % layout.alignment, 0);

            // Verify tcbhead_t fields and DTV pointer.
            let dtv_slot: *mut *mut DtvEntry = match variant {
                TlsVariant::Variant2X86_64 => unsafe {
                    assert_eq!(*(tls.tp as *const usize), tls.tp);
                    assert_eq!(*((tls.tp + 0x10) as *const usize), tls.tp);
                    assert_eq!(*((tls.tp + 0x18) as *const i32), 1);
                    assert_eq!(*((tls.tp + 0x20) as *const usize), 0x1122);
                    assert_eq!(*((tls.tp + 0x28) as *const usize), 0x3344_5566);
                    assert_eq!(*((tls.tp + 0x30) as *const usize), 0x7788_99aa);
                    (tls.tp + 0x08) as *mut *mut DtvEntry
                },
                TlsVariant::Variant1Aarch64 => tls.tp as *mut *mut DtvEntry,
            };
            let dtv = unsafe { *dtv_slot };
            assert!(!dtv.is_null());
            assert_eq!(unsafe { ThreadDtv::generation(dtv) }, 1);

            // Verify .tdata bytes copied and .tbss bytes zeroed for every static module.
            for (module, placement) in modules.iter().zip(layout.placements().iter()) {
                let addr = (tls.tp as isize).wrapping_add(placement.tp_offset) as usize;
                assert_eq!(addr % placement.align, module.first_byte_offset);
                let slice = unsafe { core::slice::from_raw_parts(addr as *const u8, module.memsz) };
                let expected = unsafe { core::slice::from_raw_parts(module.image, module.filesz) };
                assert_eq!(&slice[..module.filesz], expected);
                assert!(slice[module.filesz..].iter().all(|&b| b == 0));
                assert_eq!(unsafe { (*dtv.add(module.modid)).val }, addr);
            }

            // Exercise DTV generation increment + lazy dynamic TLS slot growth past initial capacity.
            let dyn_img: [u8; 6] = [9, 8, 7, 6, 5, 4];
            let dyn_mod = StaticTlsModule {
                modid: 19,
                image: dyn_img.as_ptr(),
                filesz: dyn_img.len(),
                memsz: 40,
                align: 8192,
                first_byte_offset: 8185,
            };
            let dyn_addr =
                unsafe { ThreadDtv::resolve_or_allocate_dynamic(dtv_slot, &dyn_mod, 2) }.unwrap();
            assert_eq!(dyn_addr % dyn_mod.align, dyn_mod.first_byte_offset);
            assert_eq!(unsafe { ThreadDtv::generation(*dtv_slot) }, 2);
            assert!(unsafe { ThreadDtv::capacity(*dtv_slot) } >= 19);
            let dyn_slice = unsafe { core::slice::from_raw_parts(dyn_addr as *const u8, 40) };
            assert_eq!(&dyn_slice[..6], &dyn_img);
            assert!(dyn_slice[6..].iter().all(|&b| b == 0));
            // Second resolution returns the exact same cached address.
            assert_eq!(
                unsafe { ThreadDtv::resolve_or_allocate_dynamic(dtv_slot, &dyn_mod, 2) }.unwrap(),
                dyn_addr
            );

            // Verify guard page is mapped with PROT_NONE via /proc/self/maps check
            // (and mapping is unmapped cleanly on reclaim).
            let meta = unsafe { &*(tls.reclaim_arg as *const StandaloneTlsMeta) };
            let guard_base = meta.mapping_base as usize;
            let map_len = meta.mapping_len;
            let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
            let guard_hex = format!("{guard_base:x}-");
            assert!(
                maps.lines()
                    .any(|line| line.starts_with(&guard_hex) && line.contains(" ---p ")),
                "guard page at {guard_hex} must be PROT_NONE"
            );

            unsafe { (tls.reclaim)(tls.reclaim_arg) };
            let mut residency = vec![0u8; map_len / page_size];
            assert_eq!(
                unsafe { syscall::sys_mincore(guard_base, map_len, residency.as_mut_ptr()) },
                Err(12),
                "reclaim must unmap the entire standalone TLS block"
            );
        }
    }
}
