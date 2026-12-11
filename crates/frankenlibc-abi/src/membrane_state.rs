//! Global state for the Transparent Safety Membrane.
//!
//! This module holds the singleton `ValidationPipeline` instance used by
//! all ABI entrypoints (`malloc`, `string`, etc.). This ensures that
//! allocations made by `malloc` are visible to the validation logic used
//! by `memcpy` and other functions.
//!
//! Uses manual atomic init instead of OnceLock to prevent deadlock under
//! LD_PRELOAD (OnceLock's futex waits on same-thread reentrant init).

use std::sync::atomic::{AtomicPtr, AtomicU8, Ordering};

use frankenlibc_membrane::ptr_validator::ValidationPipeline;

const STATE_UNINIT: u8 = 0;
const STATE_INITIALIZING: u8 = 1;
const STATE_READY: u8 = 2;

static PIPELINE_STATE: AtomicU8 = AtomicU8::new(STATE_UNINIT);
static PIPELINE_PTR: AtomicPtr<ValidationPipeline> = AtomicPtr::new(std::ptr::null_mut());

/// Global validation pipeline instance.
///
/// Returns `None` during initialization (reentrant guard) to allow
/// ABI functions to fall through to raw C behavior under LD_PRELOAD.
pub(crate) fn try_global_pipeline() -> Option<&'static ValidationPipeline> {
    // During early startup (before RuntimeMathKernel is ready), disable the
    // membrane entirely.  The dynamic linker's constructor phase (_dl_init)
    // calls our interposed functions (strstr, memmove, strlen, etc.) before
    // TLS and locks are fully initialized, causing deadlocks in the
    // ValidationPipeline's PageOracle RwLock and RuntimeMathKernel Mutex.
    if crate::runtime_policy::bootstrap_passthrough_active() {
        return None;
    }

    let state = PIPELINE_STATE.load(Ordering::Acquire);

    if state == STATE_READY {
        let ptr = PIPELINE_PTR.load(Ordering::Acquire);
        return Some(unsafe { &*ptr });
    }

    if state == STATE_INITIALIZING {
        return None;
    }

    initialize_global_pipeline()
}

/// Build and publish the pipeline.
///
/// Kept out of line: `ValidationPipeline` is ~79 KB and is constructed on the
/// stack before boxing. Inlined into `try_global_pipeline`, that frame (and its
/// stack probe) was paid on EVERY call — including the READY fast path — so
/// the first hardened malloc on any thread with a 32 KiB stack hit the guard
/// page (node, libuv; bd-rc0923-epic-eeuy4f.9).
#[cold]
#[inline(never)]
fn initialize_global_pipeline() -> Option<&'static ValidationPipeline> {
    let runtime_math_enabled = crate::runtime_policy::resolved_runtime_math_enabled()?;

    if PIPELINE_STATE
        .compare_exchange(
            STATE_UNINIT,
            STATE_INITIALIZING,
            Ordering::SeqCst,
            Ordering::Relaxed,
        )
        .is_err()
    {
        return if PIPELINE_STATE.load(Ordering::Acquire) == STATE_READY {
            let ptr = PIPELINE_PTR.load(Ordering::Acquire);
            Some(unsafe { &*ptr })
        } else {
            None
        };
    }

    // Register the lifecycle-owned cache before any pipeline lookup can use
    // it. Publication only stores a function pointer; per-thread mappings stay
    // lazy, and reentrant initialization continues to use an unbacked cache.
    #[cfg(all(feature = "owned-tls-cache", not(test)))]
    crate::owned_tls_cache::install_validation_cache_provider();

    // The lib's own unit-test build has no malloc_abi (see lib.rs): its arenas
    // keep the default block allocator.
    #[cfg(not(test))]
    crate::malloc_abi::install_arena_block_allocator();
    let pipeline = Box::new(ValidationPipeline::with_runtime_math(runtime_math_enabled));
    let ptr = Box::into_raw(pipeline);
    let pipeline_ref = unsafe { &*ptr };
    // Pre-populate the main thread's TLS validation cache and initial PageOracle
    // L2 bitmap for the heap's 16 MiB chunk before publishing `STATE_READY`.
    // Explicit `RLIMIT_AS` / `RLIMIT_DATA` headroom prewarming runs on demand in
    // `setrlimit`/`prlimit` (`malloc_abi::prewarm_host_heap_headroom`), keeping
    // ordinary process startup free of speculative heap reservations.
    frankenlibc_membrane::tls_cache::with_tls_cache(|_| {});
    if let Some(probe) = pipeline_ref.allocate(16) {
        let _ = pipeline_ref.free(probe);
    }
    PIPELINE_PTR.store(ptr, Ordering::Release);
    PIPELINE_STATE.store(STATE_READY, Ordering::Release);

    Some(pipeline_ref)
}

#[cfg_attr(test, allow(dead_code))]
#[inline]
pub(crate) fn pipeline_initialization_active() -> bool {
    PIPELINE_STATE.load(Ordering::Acquire) == STATE_INITIALIZING
}

#[inline]
#[cfg_attr(test, allow(dead_code))]
pub(crate) fn ready_pipeline() -> Option<&'static ValidationPipeline> {
    if PIPELINE_STATE.load(Ordering::Acquire) != STATE_READY {
        return None;
    }

    let ptr = PIPELINE_PTR.load(Ordering::Acquire);
    if ptr.is_null() {
        return None;
    }

    Some(unsafe { &*ptr })
}

/// Global validation pipeline — panics if called during init.
///
/// Use this from paths that cannot handle None (e.g., malloc where we
/// must return a pointer). These paths should only run after init completes.
#[allow(dead_code)]
pub(crate) fn global_pipeline() -> &'static ValidationPipeline {
    try_global_pipeline().expect("ValidationPipeline not initialized (reentrant LD_PRELOAD call)")
}
