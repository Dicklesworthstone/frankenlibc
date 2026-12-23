#![cfg(target_os = "linux")]

//! Integration tests for malloc introspection ABI entrypoints.

use frankenlibc_abi::htm_fast_path::{
    HtmTestMode, htm_restore_test_mode_for_tests, htm_swap_abort_code_for_tests,
    htm_swap_test_mode_for_tests,
};
use frankenlibc_abi::malloc_abi::{
    __libc_freeres, aligned_alloc, calloc, cfree, export_alloc_stats_snapshot_jsonl,
    fallback_insert_sized_for_bench, fallback_remove_sized_for_bench, fallback_size_for_bench,
    free, mallinfo, mallinfo2, malloc, malloc_bump_allocation_size_for_tests,
    malloc_bump_mmap_bucket_for_tests, malloc_bump_overflow_alloc_for_tests,
    malloc_bump_overflow_header_valid_for_tests, malloc_bump_overflow_stats,
    malloc_current_reentry_slot_index_for_tests, malloc_fallback_range_for_tests,
    malloc_htm_reset_for_tests, malloc_htm_snapshot_for_tests, malloc_info,
    malloc_is_bump_ptr_for_tests, malloc_known_remaining_for_tests, malloc_path_counters_full,
    malloc_reentry_multithreaded_latched_for_tests, malloc_restore_reentry_depth_for_tests,
    malloc_segment_owned_for_tests, malloc_segment_retire_for_tests, malloc_stats,
    malloc_stats_init_for_tests, malloc_stats_record_alloc_for_harness,
    malloc_stats_record_free_for_harness, malloc_stats_reset_for_harness,
    malloc_stats_snapshot_jsonl_for_tests, malloc_swap_reentry_depth_for_tests, malloc_usable_size,
    mallopt, memalign, posix_memalign, pvalloc, realloc, signal_runtime_ready_for_tests,
    take_last_decision_gate_for_tests, valloc,
};
use frankenlibc_abi::unistd_abi::mprobe;
use std::collections::HashMap;
use std::ffi::c_void;
use std::ptr;
use std::sync::{Arc, Barrier, Mutex, OnceLock};

fn test_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn native_allocator_fallbacks_keep_owned_mapping_provenance() {
    const NAME: &str = "native_allocator_fallbacks_keep_owned_mapping_provenance";
    const CHILD: &str = "FRANKENLIBC_NATIVE_ALLOCATION_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture"])
            .env(CHILD, "1")
            .env("FRANKENLIBC_THREAD_NATIVE", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "native allocator child failed: {:?}\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
        assert!(
            output.stderr.is_empty(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let _guard = test_lock().lock().unwrap();
    // Debug integration binaries use the host startup entrypoint, so the
    // environment switch alone does not select the native pthread backend.
    // Keep the worker's handle check below to reject accidental delegation.
    frankenlibc_abi::pthread_abi::pthread_threading_force_native_for_tests();
    // SAFETY: this isolated test process owns its watchdog disposition.
    unsafe { libc::alarm(15) };
    struct Probe {
        retained: usize,
    }
    unsafe extern "C" fn worker(argument: *mut c_void) -> *mut c_void {
        let Some(handle) = frankenlibc_core::pthread::thread::current_thread_handle() else {
            return std::ptr::dangling_mut::<c_void>();
        };
        if unsafe { (*handle).has_owned_tls } {
            return 12usize as *mut c_void;
        }
        // Exercise the same raw backends reached by nested allocator work and
        // arena block allocation on a shared-TLS native clone (`has_owned_tls == false`),
        // without any Rust allocation on this worker.
        let previous = malloc_swap_reentry_depth_for_tests(1);
        let allocation = unsafe { malloc(41) };
        if allocation.is_null()
            || !unsafe { malloc_bump_overflow_header_valid_for_tests(allocation) }
        {
            return 2usize as *mut c_void;
        }
        if fallback_size_for_bench(allocation) != Some(41) {
            return 10usize as *mut c_void;
        }
        unsafe { allocation.cast::<u8>().write_bytes(0xa7, 41) };
        let zeroed = unsafe { calloc(17, 7) };
        if zeroed.is_null() || !unsafe { malloc_bump_overflow_header_valid_for_tests(zeroed) } {
            return 3usize as *mut c_void;
        }
        for index in 0..119 {
            if unsafe { *zeroed.cast::<u8>().add(index) } != 0 {
                return 4usize as *mut c_void;
            }
        }
        let resized = unsafe { realloc(allocation, 9001) };
        if resized.is_null() || !unsafe { malloc_bump_overflow_header_valid_for_tests(resized) } {
            return 5usize as *mut c_void;
        }
        if fallback_size_for_bench(allocation).is_some() {
            return 9usize as *mut c_void;
        }
        if fallback_size_for_bench(resized) != Some(9001) {
            return 11usize as *mut c_void;
        }
        for index in 0..41 {
            if unsafe { *resized.cast::<u8>().add(index) } != 0xa7 {
                return 6usize as *mut c_void;
            }
        }
        let mut aligned = ptr::null_mut();
        if unsafe { posix_memalign(&mut aligned, 8192, 4097) } != 0
            || !(aligned as usize).is_multiple_of(8192)
            || !unsafe { malloc_bump_overflow_header_valid_for_tests(aligned) }
        {
            return 7usize as *mut c_void;
        }
        if !unsafe { calloc(usize::MAX, 2) }.is_null() {
            return 8usize as *mut c_void;
        }
        unsafe {
            free(zeroed);
            free(resized);
        }
        malloc_restore_reentry_depth_for_tests(previous);
        // SAFETY: the parent keeps this writable probe alive through join.
        unsafe { (*argument.cast::<Probe>()).retained = aligned as usize };
        ptr::null_mut()
    }
    let before = malloc_bump_overflow_stats();
    let mut probe = Probe { retained: 0 };
    // Spawn a legacy shared-TLS raw native clone (`has_owned_tls == false`) so
    // the owned-mapping fallback provenance contract remains covered directly.
    let handle = unsafe {
        frankenlibc_core::pthread::thread::create_thread(
            worker as *const () as usize,
            (&raw mut probe) as usize,
            0,
        )
    }
    .expect("create_thread shared-TLS worker should succeed");
    let result = unsafe { frankenlibc_core::pthread::thread::join_thread(handle) }
        .expect("join_thread shared-TLS worker should succeed") as *mut c_void;
    assert!(
        result.is_null(),
        "native allocation failure stage {}",
        result as usize
    );
    let retained = probe.retained as *mut c_void;
    assert!(!retained.is_null());
    assert!(unsafe { malloc_bump_overflow_header_valid_for_tests(retained) });
    assert_eq!(
        unsafe { malloc_bump_allocation_size_for_tests(retained) },
        Some(4097)
    );
    let live = malloc_bump_overflow_stats();
    assert_eq!(live.mappings_created - before.mappings_created, 4);
    assert_eq!(live.live_mappings, before.live_mappings + 1);
    // The creator must recognize and retire a mapping allocated by its worker.
    unsafe { free(retained) };
    let after = malloc_bump_overflow_stats();
    assert_eq!(after.live_mappings, before.live_mappings);
    assert_eq!(after.mappings_released - before.mappings_released, 4);
    assert_eq!(after.static_bytes_used, before.static_bytes_used);

    // Companion CLONE_SETTLS check: native `pthread_create` now gives workers
    // an owned TCB (`has_owned_tls == true`), so host-fallback allocations use
    // glibc's thread-safe arena/tcache rather than exhausting bump-overflow VMAs.
    unsafe extern "C" fn settls_worker(argument: *mut c_void) -> *mut c_void {
        let Some(handle) = frankenlibc_core::pthread::thread::current_thread_handle() else {
            return 20usize as *mut c_void;
        };
        if !unsafe { (*handle).has_owned_tls } {
            return 21usize as *mut c_void;
        }
        let previous = malloc_swap_reentry_depth_for_tests(1);
        let allocation = unsafe { malloc(41) };
        if allocation.is_null()
            || unsafe { malloc_bump_overflow_header_valid_for_tests(allocation) }
        {
            return 22usize as *mut c_void;
        }
        unsafe { allocation.cast::<u8>().write_bytes(0x5c, 41) };
        let resized = unsafe { realloc(allocation, 256) };
        if resized.is_null() {
            return 23usize as *mut c_void;
        }
        for index in 0..41 {
            if unsafe { *resized.cast::<u8>().add(index) } != 0x5c {
                return 24usize as *mut c_void;
            }
        }
        let mut aligned = ptr::null_mut();
        if unsafe { posix_memalign(&mut aligned, 4096, 2048) } != 0
            || !(aligned as usize).is_multiple_of(4096)
        {
            return 25usize as *mut c_void;
        }
        unsafe { free(resized) };
        malloc_restore_reentry_depth_for_tests(previous);
        unsafe { (*argument.cast::<Probe>()).retained = aligned as usize };
        ptr::null_mut()
    }
    let before_settls = malloc_bump_overflow_stats();
    let mut settls_probe = Probe { retained: 0 };
    let mut thread = 0;
    assert_eq!(
        unsafe {
            frankenlibc_abi::pthread_abi::pthread_create(
                &mut thread,
                ptr::null(),
                Some(settls_worker),
                (&raw mut settls_probe).cast(),
            )
        },
        0
    );
    let mut settls_res = ptr::null_mut();
    assert_eq!(
        unsafe { frankenlibc_abi::pthread_abi::pthread_join(thread, &mut settls_res) },
        0
    );
    assert!(
        settls_res.is_null(),
        "CLONE_SETTLS allocation failure stage {}",
        settls_res as usize
    );
    let settls_retained = settls_probe.retained as *mut c_void;
    assert!(!settls_retained.is_null());
    unsafe { free(settls_retained) };
    let after_settls = malloc_bump_overflow_stats();
    assert_eq!(
        after_settls.mappings_created, before_settls.mappings_created,
        "CLONE_SETTLS worker must not fall back to per-alloc bump_alloc_overflow mappings"
    );
    unsafe { libc::alarm(0) };
}

// ---------------------------------------------------------------------------
// malloc — basic allocation
// ---------------------------------------------------------------------------

#[test]
fn test_malloc_basic_alloc_and_free() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let p = unsafe { malloc(256) };
    assert!(!p.is_null(), "malloc(256) should succeed");
    // Write pattern and read back
    unsafe {
        let slice = std::slice::from_raw_parts_mut(p as *mut u8, 256);
        for (i, byte) in slice.iter_mut().enumerate() {
            *byte = (i & 0xFF) as u8;
        }
        for (i, byte) in slice.iter().enumerate() {
            assert_eq!(*byte, (i & 0xFF) as u8);
        }
    }
    unsafe { free(p) };
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn test_malloc_records_ffi_pcc_gate_when_runtime_ready() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    signal_runtime_ready_for_tests();
    let _ = take_last_decision_gate_for_tests();

    let p = unsafe { malloc(256) };

    assert!(!p.is_null(), "malloc(256) should succeed");
    assert_eq!(
        take_last_decision_gate_for_tests(),
        Some("runtime_policy.ffi_pcc.decide")
    );
    unsafe { free(p) };
}

#[test]
fn test_malloc_zero_size() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let p = unsafe { malloc(0) };
    // malloc(0) may return null or a unique freeable pointer
    if !p.is_null() {
        unsafe { free(p) };
    }
}

#[test]
fn test_free_null_is_noop() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    // free(NULL) must be a no-op per POSIX
    unsafe { free(ptr::null_mut()) };
}

// ---------------------------------------------------------------------------
// calloc — zero-initialized allocation
// ---------------------------------------------------------------------------

#[test]
fn test_calloc_zero_initialized() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let p = unsafe { calloc(10, 16) };
    assert!(!p.is_null(), "calloc(10, 16) should succeed");
    // All bytes must be zero
    let slice = unsafe { std::slice::from_raw_parts(p as *const u8, 160) };
    for &byte in slice {
        assert_eq!(byte, 0, "calloc memory must be zero-initialized");
    }
    unsafe { free(p) };
}

#[test]
fn test_calloc_zero_count() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let p = unsafe { calloc(0, 64) };
    if !p.is_null() {
        unsafe { free(p) };
    }
}

#[test]
fn test_calloc_zero_size() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let p = unsafe { calloc(10, 0) };
    if !p.is_null() {
        unsafe { free(p) };
    }
}

// ---------------------------------------------------------------------------
// realloc — resize allocation
// ---------------------------------------------------------------------------

#[test]
fn test_realloc_grow() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let p = unsafe { malloc(64) };
    assert!(!p.is_null());
    // Write a pattern to the first 64 bytes
    unsafe {
        let slice = std::slice::from_raw_parts_mut(p as *mut u8, 64);
        for (i, byte) in slice.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_add(0xA0);
        }
    }
    let p2 = unsafe { realloc(p, 256) };
    assert!(!p2.is_null(), "realloc should succeed growing to 256");
    // Original data should be preserved
    let slice = unsafe { std::slice::from_raw_parts(p2 as *const u8, 64) };
    for (i, &byte) in slice.iter().enumerate() {
        assert_eq!(
            byte,
            (i as u8).wrapping_add(0xA0),
            "data should be preserved after realloc"
        );
    }
    unsafe { free(p2) };
}

#[test]
fn test_realloc_shrink() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let p = unsafe { malloc(256) };
    assert!(!p.is_null());
    unsafe { *(p as *mut u8) = 0x42 };
    let p2 = unsafe { realloc(p, 32) };
    assert!(!p2.is_null(), "realloc should succeed shrinking to 32");
    assert_eq!(unsafe { *(p2 as *const u8) }, 0x42, "first byte preserved");
    unsafe { free(p2) };
}

#[test]
fn test_realloc_same_small_size_class_shrink_updates_bounds_in_place() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let p = unsafe { malloc(256) };
    assert!(!p.is_null());
    unsafe {
        let slice = std::slice::from_raw_parts_mut(p as *mut u8, 240);
        for (i, byte) in slice.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(3).wrapping_add(1);
        }
    }

    let p2 = unsafe { realloc(p, 240) };
    assert_eq!(
        p2, p,
        "same-size-class shrink should stay in place on the strict fallback path"
    );
    assert_eq!(
        malloc_known_remaining_for_tests(p2.cast_const()),
        Some(240),
        "same-size-class shrink must tighten fallback bounds metadata"
    );
    let slice = unsafe { std::slice::from_raw_parts(p2 as *const u8, 240) };
    for (i, &byte) in slice.iter().enumerate() {
        assert_eq!(byte, (i as u8).wrapping_mul(3).wrapping_add(1));
    }

    let p3 = unsafe { realloc(p2, 256) };
    assert!(
        !p3.is_null(),
        "realloc grow after in-place shrink should succeed"
    );
    let grown = unsafe { std::slice::from_raw_parts(p3 as *const u8, 240) };
    for (i, &byte) in grown.iter().enumerate() {
        assert_eq!(byte, (i as u8).wrapping_mul(3).wrapping_add(1));
    }
    unsafe { free(p3) };
}

#[test]
fn test_realloc_same_small_size_class_grow_reuses_host_capacity_in_place() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    // glibc rounds this request to 248 bytes. Both requests remain in the
    // FrankenLibC 256-byte class, so the fast path must retain the pointer
    // while tightening the tracked logical range to the larger request.
    let p = unsafe { malloc(241) };
    assert!(!p.is_null());
    unsafe {
        let slice = std::slice::from_raw_parts_mut(p as *mut u8, 241);
        for (i, byte) in slice.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(5).wrapping_add(3);
        }
    }

    let p2 = unsafe { realloc(p, 248) };
    assert_eq!(
        p2, p,
        "same-size-class growth within host capacity should stay in place"
    );
    assert_eq!(
        malloc_known_remaining_for_tests(p2.cast_const()),
        Some(248),
        "in-place growth must widen fallback bounds metadata"
    );
    let prefix = unsafe { std::slice::from_raw_parts(p2 as *const u8, 241) };
    for (i, &byte) in prefix.iter().enumerate() {
        assert_eq!(byte, (i as u8).wrapping_mul(5).wrapping_add(3));
    }
    unsafe {
        p2.cast::<u8>().add(247).write(0xD7);
        assert_eq!(p2.cast::<u8>().add(247).read(), 0xD7);
        free(p2);
    }
}

#[test]
fn test_segment_bounds_reject_rounded_class_slack() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    signal_runtime_ready_for_tests();
    let p = unsafe { malloc(17) };
    assert!(!p.is_null());
    assert_eq!(
        (p as usize) % 16,
        0,
        "segment payloads preserve max_align_t"
    );
    assert!(
        malloc_segment_owned_for_tests(p.cast_const()),
        "runtime-ready strict small malloc must use the address-derived segment heap"
    );
    assert_eq!(malloc_known_remaining_for_tests(p.cast_const()), Some(17));
    assert_eq!(
        malloc_known_remaining_for_tests(unsafe { p.cast::<u8>().add(1).cast_const().cast() }),
        Some(16)
    );
    assert_eq!(
        malloc_known_remaining_for_tests(unsafe { p.cast::<u8>().add(16).cast_const().cast() }),
        Some(1)
    );
    assert_eq!(
        malloc_known_remaining_for_tests(unsafe { p.cast::<u8>().add(17).cast_const().cast() }),
        None,
        "the 15 bytes of rounded 32-byte class slack are not caller-owned"
    );
    unsafe { free(p) };
    assert_eq!(malloc_known_remaining_for_tests(p.cast_const()), None);
}

#[test]
fn test_segment_free_reuse_and_calloc_lifecycle() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    signal_runtime_ready_for_tests();

    let p = unsafe { malloc(17) };
    assert!(!p.is_null());
    unsafe { std::ptr::write_bytes(p.cast::<u8>(), 0xa7, 17) };
    unsafe { free(p) };
    assert_eq!(unsafe { mprobe(p) }, MCHECK_FREE);
    // A second retire of the slot must fail. (Through the public `free` this
    // double free now aborts in strict mode, as glibc does -- see
    // tests/integration/fixture_malloc_misuse.c; bd-rc0923-epic-eeuy4f.8.)
    assert!(
        !malloc_segment_retire_for_tests(p),
        "a freed slot must not be retired twice"
    );

    let q = unsafe { calloc(1, 17) };
    assert_eq!(q, p, "same-class free-list head should be reused");
    assert!(
        unsafe { std::slice::from_raw_parts(q.cast::<u8>(), 17) }
            .iter()
            .all(|byte| *byte == 0)
    );
    assert_eq!(malloc_known_remaining_for_tests(q.cast_const()), Some(17));

    let interior = unsafe { q.cast::<u8>().add(1).cast::<c_void>() };
    assert!(!malloc_segment_retire_for_tests(interior));
    assert_eq!(
        malloc_known_remaining_for_tests(q.cast_const()),
        Some(17),
        "interior free must not retire the live slot"
    );
    unsafe { free(q) };

    let a = unsafe { malloc(31) };
    let b = unsafe { malloc(31) };
    assert_eq!(a, q, "reused class-32 slot must accept a new exact bound");
    assert_ne!(a, b, "double-free must not enqueue the same slot twice");
    assert_eq!(malloc_known_remaining_for_tests(a.cast_const()), Some(31));
    unsafe {
        free(a);
        free(b);
    }
}

#[test]
fn segment_slot_retirement_linearizes_concurrent_double_free() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    signal_runtime_ready_for_tests();
    const WORKERS: usize = 8;
    const ROUNDS: usize = 32;

    for round in 0..ROUNDS {
        let ptr = unsafe { malloc(17) };
        assert!(!ptr.is_null(), "round {round}: allocation must succeed");
        assert!(
            malloc_segment_owned_for_tests(ptr.cast_const()),
            "round {round}: small allocation must use the segment heap"
        );

        let start = Arc::new(Barrier::new(WORKERS + 1));
        let retirements = Arc::new(Mutex::new(Vec::with_capacity(WORKERS)));
        let address = ptr as usize;
        let mut joins = Vec::with_capacity(WORKERS);
        for _ in 0..WORKERS {
            let start = Arc::clone(&start);
            let retirements = Arc::clone(&retirements);
            joins.push(std::thread::spawn(move || {
                start.wait();
                let retired = malloc_segment_retire_for_tests(address as *mut c_void);
                retirements
                    .lock()
                    .expect("retirement results poisoned")
                    .push(retired);
            }));
        }

        start.wait();
        for join in joins {
            join.join().expect("concurrent retire worker panicked");
        }

        let retirements = retirements.lock().expect("retirement results poisoned");
        assert_eq!(
            retirements.iter().filter(|retired| **retired).count(),
            1,
            "round {round}: exactly one concurrent retirement may claim a live slot"
        );
        assert_eq!(
            malloc_known_remaining_for_tests(ptr.cast_const()),
            None,
            "round {round}: the single successful retirement must leave the slot dead"
        );
    }
}

#[test]
fn test_segment_free_rejects_header_and_class_slack_without_retiring_slot() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    signal_runtime_ready_for_tests();

    let ptr = unsafe { malloc(17) };
    assert!(!ptr.is_null());
    assert!(malloc_segment_owned_for_tests(ptr.cast_const()));

    let header_address = unsafe { ptr.cast::<u8>().sub(16).cast::<c_void>() };
    let class_slack = unsafe { ptr.cast::<u8>().add(17).cast::<c_void>() };
    // Retired directly: through the public `free` these now abort in strict
    // mode, as glibc's "free(): invalid pointer" (bd-rc0923-epic-eeuy4f.8).
    assert!(!malloc_segment_retire_for_tests(header_address));
    assert!(!malloc_segment_retire_for_tests(class_slack));
    assert_eq!(
        malloc_known_remaining_for_tests(ptr.cast_const()),
        Some(17),
        "invalid addresses inside an owned segment must not retire its live slot"
    );

    unsafe { free(ptr) };
    assert_eq!(malloc_known_remaining_for_tests(ptr.cast_const()), None);
}

#[test]
fn test_free_releases_allocator_reentry_depth() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    signal_runtime_ready_for_tests();

    let ptr = unsafe { malloc(17) };
    assert!(!ptr.is_null());
    unsafe { free(ptr) };

    // A completed free must release the outer allocator guard.  Holding depth
    // here would force the next allocation down the reentrant fallback path.
    let previous_depth = malloc_swap_reentry_depth_for_tests(1);
    malloc_restore_reentry_depth_for_tests(previous_depth);
    assert_eq!(
        previous_depth, 0,
        "free must leave no allocator reentry depth"
    );
}

#[test]
fn test_segment_realloc_matrix_preserves_exact_bounds() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    signal_runtime_ready_for_tests();

    let p = unsafe { malloc(17) };
    assert!(!p.is_null());
    unsafe {
        for i in 0..17 {
            p.cast::<u8>().add(i).write((i as u8).wrapping_mul(7));
        }
    }
    let same_class = unsafe { realloc(p, 31) };
    assert_eq!(same_class, p);
    assert_eq!(
        malloc_known_remaining_for_tests(same_class.cast_const()),
        Some(31)
    );

    let next_class = unsafe { realloc(same_class, 64) };
    assert!(!next_class.is_null());
    assert_ne!(next_class, same_class);
    assert_eq!(
        malloc_known_remaining_for_tests(same_class.cast_const()),
        None
    );
    for i in 0..17 {
        assert_eq!(
            unsafe { next_class.cast::<u8>().add(i).read() },
            (i as u8).wrapping_mul(7)
        );
    }

    let old_segment = next_class;
    let host = unsafe { realloc(old_segment, 32 * 1024 + 1) };
    assert!(!host.is_null());
    assert!(!malloc_segment_owned_for_tests(host.cast_const()));
    assert_eq!(
        malloc_known_remaining_for_tests(old_segment.cast_const()),
        None
    );
    for i in 0..17 {
        assert_eq!(
            unsafe { host.cast::<u8>().add(i).read() },
            (i as u8).wrapping_mul(7)
        );
    }
    unsafe { free(host) };

    let preserved = unsafe { malloc(64) };
    assert!(!preserved.is_null());
    unsafe { preserved.cast::<u8>().write(0x6d) };
    let failed = unsafe { realloc(preserved, usize::MAX) };
    assert!(failed.is_null());
    assert_eq!(
        malloc_known_remaining_for_tests(preserved.cast_const()),
        Some(64),
        "failed realloc must leave the original segment slot live"
    );
    assert_eq!(unsafe { preserved.cast::<u8>().read() }, 0x6d);
    unsafe { free(preserved) };
}

#[test]
fn test_segment_concurrent_live_slots_are_unique() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    signal_runtime_ready_for_tests();
    const THREADS: usize = 8;
    const LIVE_PER_THREAD: usize = 128;
    const SIZE: usize = 1536;
    let barrier = Arc::new(Barrier::new(THREADS));
    let live = Arc::new(Mutex::new(std::collections::HashSet::<usize>::new()));
    let mut joins = Vec::new();

    // Publish the class segment before releasing the worker swarm.  A
    // simultaneous first-use loser intentionally fails open to host malloc;
    // this test targets the lock-free live-slot/free-list invariants.
    let warm = unsafe { malloc(SIZE) };
    assert!(malloc_segment_owned_for_tests(warm.cast_const()));
    unsafe { free(warm) };

    for thread_id in 0..THREADS {
        let barrier = Arc::clone(&barrier);
        let live = Arc::clone(&live);
        joins.push(std::thread::spawn(move || {
            let mut pointers = Vec::with_capacity(LIVE_PER_THREAD);
            for _ in 0..LIVE_PER_THREAD {
                let ptr = unsafe { malloc(SIZE) };
                assert!(!ptr.is_null());
                assert!(malloc_segment_owned_for_tests(ptr.cast_const()));
                assert!(live.lock().expect("live set poisoned").insert(ptr as usize));
                unsafe {
                    ptr.cast::<u8>().write(thread_id as u8);
                    ptr.cast::<u8>()
                        .add(SIZE - 1)
                        .write((thread_id as u8) ^ 0xff);
                }
                pointers.push(ptr);
            }
            barrier.wait();
            for ptr in &pointers {
                assert_eq!(unsafe { ptr.cast::<u8>().read() }, thread_id as u8);
                assert_eq!(
                    unsafe { ptr.cast::<u8>().add(SIZE - 1).read() },
                    (thread_id as u8) ^ 0xff
                );
            }
            barrier.wait();
            for ptr in pointers {
                assert!(
                    live.lock()
                        .expect("live set poisoned")
                        .remove(&(ptr as usize))
                );
                unsafe { free(ptr) };
            }
        }));
    }
    for join in joins {
        join.join().expect("segment worker panicked");
    }
    assert!(live.lock().expect("live set poisoned").is_empty());
}

#[test]
fn test_realloc_null_ptr_acts_as_malloc() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let p = unsafe { realloc(ptr::null_mut(), 128) };
    assert!(!p.is_null(), "realloc(NULL, 128) should act as malloc(128)");
    unsafe { free(p) };
}

// ---------------------------------------------------------------------------
// posix_memalign — POSIX aligned allocation
// ---------------------------------------------------------------------------

#[test]
fn test_posix_memalign_basic() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let mut p: *mut c_void = ptr::null_mut();
    let rc = unsafe { posix_memalign(&mut p, 64, 256) };
    assert_eq!(rc, 0, "posix_memalign should succeed");
    assert!(!p.is_null());
    assert_eq!((p as usize) % 64, 0, "must be 64-byte aligned");
    unsafe { free(p) };
}

#[test]
fn test_posix_memalign_page_aligned() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let page_sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    let mut p: *mut c_void = ptr::null_mut();
    let rc = unsafe { posix_memalign(&mut p, page_sz, 1024) };
    assert_eq!(rc, 0);
    assert!(!p.is_null());
    assert_eq!((p as usize) % page_sz, 0, "must be page-aligned");
    unsafe { free(p) };
}

#[test]
fn test_posix_memalign_bad_alignment() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let mut p: *mut c_void = ptr::null_mut();
    // Alignment must be power of 2 and multiple of sizeof(void*)
    let rc = unsafe { posix_memalign(&mut p, 3, 64) }; // 3 is not power of 2
    assert_eq!(
        rc,
        libc::EINVAL,
        "non-power-of-2 alignment should return EINVAL"
    );
}

#[test]
fn test_posix_memalign_null_memptr() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let rc = unsafe { posix_memalign(ptr::null_mut(), 16, 64) };
    assert_eq!(rc, libc::EINVAL, "null memptr should return EINVAL");
}

// ---------------------------------------------------------------------------
// memalign — legacy aligned allocation
// ---------------------------------------------------------------------------

#[test]
fn test_memalign_basic() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let p = unsafe { memalign(128, 512) };
    assert!(!p.is_null(), "memalign(128, 512) should succeed");
    assert_eq!((p as usize) % 128, 0, "must be 128-byte aligned");
    unsafe { free(p) };
}

// ---------------------------------------------------------------------------
// aligned_alloc — C11 aligned allocation
// ---------------------------------------------------------------------------

#[test]
fn test_aligned_alloc_basic() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let p = unsafe { aligned_alloc(32, 256) };
    assert!(!p.is_null(), "aligned_alloc(32, 256) should succeed");
    assert_eq!((p as usize) % 32, 0, "must be 32-byte aligned");
    unsafe { free(p) };
}

#[test]
fn cold_aligned_allocator_resolves_host_without_startup_prewarm() {
    const CHILD: &str = "FRANKENLIBC_COLD_ALIGNED_ALLOCATOR_CHILD";
    const TEST: &str = "cold_aligned_allocator_resolves_host_without_startup_prewarm";
    let Some(entry) = std::env::var_os(CHILD) else {
        for entry in ["calloc", "memalign", "aligned_alloc", "posix_memalign"] {
            // A fresh process keeps another test's startup/prewarm calls from
            // hiding an unresolved aligned backing allocator. Inherit the
            // requested safety mode so the same regression runs in both modes.
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
                .env(CHILD, entry)
                .output()
                .expect("launch cold allocator regression");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success(),
                "cold {entry} failed:\nstdout={stdout}\nstderr={}",
                String::from_utf8_lossy(&output.stderr),
            );
            assert!(
                stdout.contains("1 passed"),
                "cold {entry} ran no test: {stdout}"
            );
        }
        return;
    };
    let entry = entry.to_str().unwrap();
    const COUNT: usize = 60_000;
    const ALIGNMENT: usize = 256;
    const BYTES: usize = 40;
    let mut allocations = Vec::with_capacity(COUNT);
    for index in 0..COUNT {
        // SAFETY: every request is small and valid. Retain every allocation
        // until the complete live set has been written and checked.
        let pointer = unsafe {
            match entry {
                "calloc" => calloc(1, BYTES),
                "memalign" => memalign(ALIGNMENT, BYTES),
                "aligned_alloc" => aligned_alloc(ALIGNMENT, ALIGNMENT),
                "posix_memalign" => {
                    let mut pointer = ptr::null_mut();
                    assert_eq!(posix_memalign(&mut pointer, ALIGNMENT, BYTES), 0);
                    pointer
                }
                _ => panic!("unknown allocator entry point: {entry}"),
            }
        };
        assert!(
            !pointer.is_null(),
            "cold {entry} exhausted at allocation {index}"
        );
        let alignment = if entry == "calloc" {
            std::mem::align_of::<u64>()
        } else {
            ALIGNMENT
        };
        assert_eq!(pointer as usize % alignment, 0, "cold {entry} alignment");
        // SAFETY: all four APIs provide at least BYTES writable bytes and
        // u64 alignment. Sentinels at both ends detect aliasing or corruption.
        unsafe {
            if entry == "calloc" {
                assert!(
                    std::slice::from_raw_parts(pointer.cast::<u8>(), BYTES)
                        .iter()
                        .all(|&byte| byte == 0)
                );
            }
            pointer.cast::<u64>().write(index as u64);
            pointer
                .cast::<u8>()
                .add(BYTES - 8)
                .cast::<u64>()
                .write(!(index as u64));
        }
        allocations.push(pointer);
    }
    for (index, pointer) in allocations.into_iter().enumerate() {
        // SAFETY: the live allocations are distinct and owned by this test.
        unsafe {
            assert_eq!(pointer.cast::<u64>().read(), index as u64);
            assert_eq!(
                pointer.cast::<u8>().add(BYTES - 8).cast::<u64>().read(),
                !(index as u64),
            );
            free(pointer);
        }
    }
    // Exhausting an internal bootstrap pool used to make even a tiny later
    // allocation fail. Retiring the live set must leave the allocator usable.
    let next = unsafe { calloc(1, BYTES) };
    assert!(!next.is_null(), "cold {entry} left the allocator exhausted");
    unsafe { free(next) };

    // PTRDIFF_MAX itself passes the public oversized-request check, but arena
    // metadata cannot fit its Layout. Both that failure and multiplication
    // overflow must report ENOMEM, without attempting a real giant allocation.
    for (count, size) in [(1, isize::MAX as usize), (usize::MAX, 2)] {
        unsafe {
            *frankenlibc_abi::errno_abi::__errno_location() = 73;
            assert!(calloc(count, size).is_null());
            assert_eq!(
                *frankenlibc_abi::errno_abi::__errno_location(),
                libc::ENOMEM
            );
        }
    }
}

// ---------------------------------------------------------------------------
// __libc_freeres — resource release stub
// ---------------------------------------------------------------------------

#[test]
fn test_libc_freeres_is_noop() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    // __libc_freeres is a no-op stub; just verify it doesn't crash
    unsafe { __libc_freeres() };
}

// ---------------------------------------------------------------------------
// valloc
// ---------------------------------------------------------------------------

#[test]
fn test_valloc_basic() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let p = unsafe { valloc(128) };
    assert!(!p.is_null(), "valloc(128) should succeed");
    // Page-aligned: address should be a multiple of page size
    let page_sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    assert_eq!(
        (p as usize) % page_sz,
        0,
        "valloc result must be page-aligned"
    );
    // Write and read back
    unsafe { *(p as *mut u8) = 0xAA };
    assert_eq!(unsafe { *(p as *const u8) }, 0xAA);
    unsafe { free(p) };
}

#[test]
fn test_valloc_zero() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let p = unsafe { valloc(0) };
    // valloc(0) may or may not return null, but if it returns non-null, it must be freeable
    if !p.is_null() {
        unsafe { free(p) };
    }
}

// ---------------------------------------------------------------------------
// pvalloc
// ---------------------------------------------------------------------------

#[test]
fn test_pvalloc_basic() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let page_sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    let p = unsafe { pvalloc(1) };
    assert!(!p.is_null(), "pvalloc(1) should succeed");
    // Should be page-aligned
    assert_eq!(
        (p as usize) % page_sz,
        0,
        "pvalloc result must be page-aligned"
    );
    unsafe { free(p) };
}

#[test]
fn test_pvalloc_rounds_up() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let page_sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    // Requesting page_sz + 1 should round up to 2 * page_sz
    let p = unsafe { pvalloc(page_sz + 1) };
    assert!(!p.is_null());
    assert_eq!((p as usize) % page_sz, 0);
    // The implementation may either report an actual usable size or `0` to
    // indicate that the underlying host-backed allocation is opaque.
    let usable = unsafe { malloc_usable_size(p) };
    assert!(
        usable == 0 || usable > page_sz,
        "pvalloc({}) usable {} should either be unknown (0) or exceed one page",
        page_sz + 1,
        usable
    );
    unsafe { free(p) };
}

// ---------------------------------------------------------------------------
// cfree
// ---------------------------------------------------------------------------

#[test]
fn test_cfree_basic() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let p = unsafe { malloc(64) };
    assert!(!p.is_null());
    // cfree should work the same as free
    unsafe { cfree(p) };
}

#[test]
fn test_cfree_null() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    // cfree(NULL) should be a no-op, just like free(NULL)
    unsafe { cfree(ptr::null_mut()) };
}

// ---------------------------------------------------------------------------
// mallopt
// ---------------------------------------------------------------------------

#[test]
fn test_mallopt_returns_success() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    // mallopt should always return 1 (success) for any parameter
    let rc = unsafe { mallopt(1, 64) }; // M_MXFAST = 1
    assert_eq!(rc, 1, "mallopt should return 1");
    let rc = unsafe { mallopt(-1, 0) }; // M_TRIM_THRESHOLD = -1
    assert_eq!(rc, 1, "mallopt should return 1 for any param");
    let rc = unsafe { mallopt(0, 0) };
    assert_eq!(rc, 1);
}

// ---------------------------------------------------------------------------
// malloc_usable_size
// ---------------------------------------------------------------------------

#[test]
fn test_malloc_usable_size_null() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let sz = unsafe { malloc_usable_size(ptr::null_mut()) };
    assert_eq!(sz, 0, "malloc_usable_size(NULL) should return 0");
}

#[test]
fn test_malloc_usable_size_basic() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let p = unsafe { malloc(100) };
    assert!(!p.is_null());
    let usable = unsafe { malloc_usable_size(p) };
    assert!(
        usable == 0 || usable >= 100,
        "malloc_usable_size should either report unknown (0) or a usable size >= requested, got {}",
        usable
    );
    unsafe { free(p) };
}

// ---------------------------------------------------------------------------
// malloc_trim
// ---------------------------------------------------------------------------

#[cfg(debug_assertions)]
#[test]
fn malloc_trim_tracks_released_mappings() {
    use frankenlibc_abi::malloc_abi::{
        malloc_cache_idle_mapping_for_tests as cache, malloc_fail_next_trim_unmap_for_tests,
        malloc_idle_cache_for_tests as idle, malloc_trim,
    };

    const CHILD: &str = "FRANKENLIBC_TRIM_CHILD";
    if std::env::var_os(CHILD).is_none() {
        for mode in ["strict", "hardened"] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "malloc_trim_tracks_released_mappings",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env("FRANKENLIBC_MODE", mode)
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed; 0 failed"),
                "{mode}: {stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        return;
    }

    fn mapped_bytes(address: usize, len: usize) -> usize {
        // SAFETY: sysconf has no pointer arguments.
        let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap();
        let mut mapped = 0;
        for offset in (0..len).step_by(page) {
            let mut state = 0;
            // SAFETY: mincore queries a page without dereferencing the supplied
            // address. One byte suffices for the single-page result.
            if unsafe { libc::mincore((address + offset) as *mut c_void, page, &mut state) } == 0 {
                mapped += page;
            } else {
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::ENOMEM)
                );
            }
        }
        mapped
    }

    const SMALL: usize = 64 * 1024;
    const LARGE: usize = 128 * 1024;
    // SAFETY: the ABI accepts every pad value and takes no pointers.
    let trim = |pad| unsafe { malloc_trim(pad) };
    assert_eq!(idle(), (0, 0));
    assert_eq!(trim(0), 0);
    let one = cache(SMALL).unwrap();
    assert_eq!(mapped_bytes(one, SMALL), SMALL);
    assert_eq!(trim(usize::MAX), 1);
    assert_eq!(trim(0), 0);
    assert_eq!(mapped_bytes(one, SMALL), 0);
    assert_eq!(idle(), (0, 0));

    let retained = cache(SMALL).unwrap();
    malloc_fail_next_trim_unmap_for_tests(retained);
    assert_eq!(trim(0), 0);
    assert_eq!(idle(), (1, SMALL));
    assert_eq!(mapped_bytes(retained, SMALL), SMALL);
    assert_eq!(
        cache(SMALL),
        Some(retained),
        "failed mapping must be reusable"
    );
    let other = cache(LARGE).unwrap();
    assert_eq!(idle(), (2, SMALL + LARGE));
    assert_eq!(mapped_bytes(other, LARGE), LARGE);
    malloc_fail_next_trim_unmap_for_tests(retained);
    assert_eq!(trim(4096), 1);
    assert_eq!(idle(), (1, SMALL));
    assert_eq!(mapped_bytes(retained, SMALL), SMALL);
    assert_eq!(mapped_bytes(other, LARGE), 0);
    assert_eq!(trim(0), 1);
    assert_eq!(mapped_bytes(retained, SMALL), 0);
    assert_eq!(idle(), (0, 0));
    assert_eq!(trim(0), 0);

    signal_runtime_ready_for_tests();
    // SAFETY: the live region stays on this thread until after both joins.
    let live = unsafe { malloc(256) }.cast::<u8>();
    assert!(!live.is_null());
    // SAFETY: the allocation above contains 256 writable bytes.
    let bytes = unsafe { std::slice::from_raw_parts_mut(live, 256) };
    bytes.fill(0xa5);
    trim(0);
    let start = Barrier::new(2);
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            start.wait();
            trim(0)
        });
        let idle_mapping = cache(LARGE);
        let before = idle();
        start.wait();
        let released = trim(0) + worker.join().unwrap();
        assert_eq!(before, (1, LARGE));
        assert_eq!(released, 1);
        assert_eq!(mapped_bytes(idle_mapping.unwrap(), LARGE), 0);
    });
    assert_eq!(idle(), (0, 0));
    assert_eq!(trim(0), 0);
    assert_eq!(bytes, &[0xa5; 256]);
    // SAFETY: the live allocation is no longer borrowed and is freed once.
    unsafe { free(live.cast()) };
}

// ---------------------------------------------------------------------------
// mprobe
// ---------------------------------------------------------------------------

const MCHECK_OK: i32 = 0;
const MCHECK_FREE: i32 = 1;
const MCHECK_HEAD: i32 = 2;
const MCHECK_TAIL: i32 = 3;

#[test]
fn hardened_segment_fingerprint_tracks_resize_and_guard_damage() {
    use frankenlibc_membrane::fingerprint::{AllocationFingerprint, CANARY_SIZE, FINGERPRINT_SIZE};

    const TEST: &str = "hardened_segment_fingerprint_tracks_resize_and_guard_damage";
    if std::env::var_os("FLC_SEGMENT_GUARD_CHILD").is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture"])
            .env("FLC_SEGMENT_GUARD_CHILD", "1")
            .env("FRANKENLIBC_MODE", "hardened")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed; 0 failed"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    signal_runtime_ready_for_tests();
    // SAFETY: this isolated process owns each slot. Segment allocations reserve
    // a 32-byte prefix and an 8-byte tail. Restore each guard byte before the
    // next operation and only pass retired addresses to mprobe.
    unsafe {
        let mut p = calloc(1, 33);
        let mut generation = 0;
        for size in [33usize, 31, 1025, 1] {
            if generation != 0 {
                p = realloc(p, size);
            }
            assert!(!p.is_null() && malloc_segment_owned_for_tests(p));
            assert_eq!(p as usize % 16, 0);
            assert_eq!(mprobe(p), MCHECK_OK);
            let bytes = p.cast::<u8>();
            assert_eq!(bytes.read(), if generation == 0 { 0 } else { 42 });
            bytes.write(42);
            let fp = bytes
                .sub(FINGERPRINT_SIZE)
                .cast::<AllocationFingerprint>()
                .read();
            assert_eq!(fp.size, size as u64);
            assert_ne!(fp.generation, 0);
            assert_ne!(fp.generation, generation);
            assert!(fp.verify(p as usize));
            generation = fp.generation;
            let tail = bytes.add(size).cast::<[u8; CANARY_SIZE]>().read();
            assert!(fp.canary_for(p as usize).verify(&tail));
            for offset in 1..=32 {
                let byte = bytes.sub(offset);
                let saved = byte.read_volatile();
                byte.write_volatile(saved ^ 0x80);
                assert_eq!(mprobe(p), MCHECK_HEAD, "prefix byte -{offset}");
                byte.write_volatile(saved);
            }
            for offset in 0..CANARY_SIZE {
                let byte = bytes.add(size + offset);
                let saved = byte.read_volatile();
                byte.write_volatile(saved ^ 1);
                assert_eq!(mprobe(p), MCHECK_TAIL, "tail byte {offset}");
                byte.write_volatile(saved);
            }
            assert_eq!(mprobe(p), MCHECK_OK);
        }
        free(p);
        assert_eq!(mprobe(p), MCHECK_FREE);
    }
}

#[test]
fn test_mprobe_reports_live_malloc_base_ok() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let p = unsafe { malloc(64) };
    assert!(!p.is_null());
    assert_eq!(unsafe { mprobe(p) }, MCHECK_OK);
    unsafe { free(p) };
}

#[test]
fn test_mprobe_rejects_stack_pointer() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let mut stack_byte = 0u8;
    let ptr = (&mut stack_byte as *mut u8).cast::<c_void>();
    assert_eq!(unsafe { mprobe(ptr) }, MCHECK_HEAD);
}

#[test]
fn test_mprobe_rejects_malloc_interior_pointer() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let p = unsafe { malloc(64) };
    assert!(!p.is_null());
    let interior = unsafe { (p.cast::<u8>()).add(1).cast::<c_void>() };
    assert_eq!(unsafe { mprobe(interior) }, MCHECK_HEAD);
    unsafe { free(p) };
}

// ---------------------------------------------------------------------------
// mallinfo / mallinfo2
// ---------------------------------------------------------------------------

#[test]
fn test_mallinfo_returns_valid_struct() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let info = unsafe { mallinfo() };
    // All fields should be non-negative
    assert!(info.arena >= 0, "arena should be non-negative");
    assert!(info.ordblks >= 0, "ordblks should be non-negative");
    assert!(info.uordblks >= 0, "uordblks should be non-negative");
    assert!(info.fordblks >= 0, "fordblks should be non-negative");
}

#[test]
fn test_mallinfo2_returns_valid_struct() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let info = unsafe { mallinfo2() };
    let request = 1024 * 1024;
    let p = unsafe { malloc(request) };
    assert!(!p.is_null(), "malloc should succeed in mallinfo2 test");
    let info_after = unsafe { mallinfo2() };
    assert!(
        info_after.arena >= info_after.uordblks,
        "mallinfo2 should return a structurally valid snapshot"
    );
    assert!(
        info_after.ordblks >= info.ordblks,
        "active block count should not go backwards across a live allocation"
    );
    unsafe { free(p) };
}

#[test]
fn test_mallinfo2_balanced_after_concurrent_alloc_free() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let before = unsafe { mallinfo2() };
    let workers = 2usize;
    let iters_per_worker = 8usize;

    std::thread::scope(|scope| {
        for worker_id in 0..workers {
            scope.spawn(move || {
                for iter in 0..iters_per_worker {
                    let size = ((worker_id * 131 + iter * 17) % 2048) + 1;
                    let ptr = unsafe { malloc(size) };
                    assert!(!ptr.is_null(), "malloc should succeed in stress path");
                    unsafe { free(ptr) };
                }
            });
        }
    });

    let after = unsafe { mallinfo2() };
    assert_eq!(
        after.ordblks, before.ordblks,
        "active allocation count should return to baseline after balanced ops"
    );
    assert_eq!(
        after.uordblks, before.uordblks,
        "live bytes should return to baseline after balanced ops"
    );
}

fn prepare_malloc_stats_htm_test() {
    malloc_stats_init_for_tests();
    // The single-threaded slot-local counters bypass the global HTM combiner.
    // Establish its real two-thread precondition without relying on other tests.
    let allocate_and_free = || {
        // SAFETY: malloc accepts a nonzero size and returns an owned allocation.
        let ptr = unsafe { malloc(1) };
        assert!(!ptr.is_null(), "HTM setup allocation should succeed");
        // SAFETY: ptr is the live allocation returned above, freed exactly once.
        unsafe { free(ptr) };
    };
    allocate_and_free();
    std::thread::spawn(allocate_and_free)
        .join()
        .expect("HTM setup thread should finish");
    assert!(
        malloc_reentry_multithreaded_latched_for_tests(),
        "two allocating threads must select the global statistics path"
    );
    malloc_htm_reset_for_tests();
}

#[test]
fn test_malloc_stats_htm_fast_path_commits_when_forced() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    prepare_malloc_stats_htm_test();

    let previous_mode = htm_swap_test_mode_for_tests(HtmTestMode::ForceCommit);
    let before = malloc_htm_snapshot_for_tests();

    let p = unsafe { malloc(4096) };
    assert!(!p.is_null(), "malloc should succeed with forced HTM commit");
    unsafe { free(p) };

    let after = malloc_htm_snapshot_for_tests();
    htm_restore_test_mode_for_tests(previous_mode);

    assert!(
        after.commits > before.commits,
        "malloc/free stats path should commit via HTM before={before:?} after={after:?}"
    );
    assert_eq!(
        after.fallbacks, before.fallbacks,
        "forced commit mode should not take the fallback path"
    );
}

#[test]
fn test_malloc_stats_htm_abort_falls_back_without_breaking_alloc_free() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    prepare_malloc_stats_htm_test();

    let previous_mode = htm_swap_test_mode_for_tests(HtmTestMode::ForceAbort);
    let previous_code = htm_swap_abort_code_for_tests(0xABCD);
    let before = malloc_htm_snapshot_for_tests();

    let p = unsafe { malloc(2048) };
    assert!(
        !p.is_null(),
        "malloc should still succeed after HTM fallback"
    );
    unsafe { free(p) };

    let after = malloc_htm_snapshot_for_tests();
    htm_restore_test_mode_for_tests(previous_mode);
    let _ = htm_swap_abort_code_for_tests(previous_code);

    assert!(
        after.aborts > before.aborts,
        "malloc/free stats path should record abort fallbacks before={before:?} after={after:?}"
    );
    assert!(
        after.fallbacks > before.fallbacks,
        "abort mode should route malloc/free bookkeeping through fallback before={before:?} after={after:?}"
    );
    assert_eq!(after.last_abort_code, 0xABCD);
}

// ---------------------------------------------------------------------------
// malloc_stats
// ---------------------------------------------------------------------------

#[test]
fn test_malloc_stats_does_not_crash() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    // malloc_stats writes to stderr; just verify it doesn't crash
    unsafe { malloc_stats() };
}

// ---------------------------------------------------------------------------
// malloc_info
// ---------------------------------------------------------------------------

#[test]
fn test_malloc_info_null_stream() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let rc = unsafe { malloc_info(0, ptr::null_mut()) };
    assert_eq!(rc, -1, "malloc_info with null stream should return -1");
}

#[test]
fn test_malloc_info_bad_options() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    // Create a dummy non-null pointer for stream
    let dummy: i32 = 0;
    let rc = unsafe { malloc_info(1, &dummy as *const i32 as *mut c_void) };
    assert_eq!(rc, -1, "malloc_info with options != 0 should return -1");
}

// ---------------------------------------------------------------------------
// realloc — edge cases
// ---------------------------------------------------------------------------

#[test]
fn test_realloc_null_zero_size() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let p = unsafe { realloc(ptr::null_mut(), 0) };
    // realloc(NULL, 0) is like malloc(0)
    if !p.is_null() {
        unsafe { free(p) };
    }
}

#[test]
fn test_realloc_zero_in_reentrant_path_untracks_fallback_allocation() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    struct ReentryDepthGuard(u32);

    impl Drop for ReentryDepthGuard {
        fn drop(&mut self) {
            malloc_restore_reentry_depth_for_tests(self.0);
        }
    }

    let reentry_depth = ReentryDepthGuard(malloc_swap_reentry_depth_for_tests(1));
    let p = unsafe { malloc(64) };
    assert!(
        !p.is_null(),
        "reentrant malloc should produce a fallback allocation"
    );
    assert_eq!(
        malloc_known_remaining_for_tests(p.cast_const()),
        Some(64),
        "fallback allocation should be tracked before realloc(ptr, 0)"
    );

    let out = unsafe { realloc(p, 0) };
    drop(reentry_depth);

    assert!(out.is_null(), "realloc(ptr, 0) should return NULL");
    assert_eq!(
        malloc_known_remaining_for_tests(p.cast_const()),
        None,
        "realloc(ptr, 0) must not leave stale fallback bounds for freed memory"
    );
}

#[test]
fn test_fallback_range_filter_preserves_tracked_bounds_and_skips_out_of_range() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    struct ReentryDepthGuard(u32);

    impl Drop for ReentryDepthGuard {
        fn drop(&mut self) {
            malloc_restore_reentry_depth_for_tests(self.0);
        }
    }

    let reentry_depth = ReentryDepthGuard(malloc_swap_reentry_depth_for_tests(1));
    let p = unsafe { malloc(128) };
    drop(reentry_depth);
    assert!(
        !p.is_null(),
        "reentrant malloc should produce a fallback allocation"
    );

    let addr = p as usize;
    let (min_addr, max_addr) = malloc_fallback_range_for_tests();
    assert!(
        min_addr <= addr && addr.saturating_add(128) <= max_addr,
        "fallback range must conservatively cover the tracked allocation: range={min_addr:#x}..{max_addr:#x}, ptr={addr:#x}"
    );
    assert_eq!(
        malloc_known_remaining_for_tests(p.cast_const()),
        Some(128),
        "range filter must not exclude an exact tracked allocation pointer"
    );

    let out_of_range = if min_addr > 16 {
        (min_addr - 1) as *const c_void
    } else {
        max_addr as *const c_void
    };
    assert_eq!(
        malloc_known_remaining_for_tests(out_of_range),
        None,
        "out-of-range addresses should skip fallback-table lookup and remain unknown"
    );

    let stack_byte = 0u8;
    assert_eq!(
        malloc_known_remaining_for_tests((&stack_byte as *const u8).cast()),
        None,
        "ordinary stack addresses must remain untracked"
    );

    unsafe { free(p) };
    assert_eq!(
        malloc_known_remaining_for_tests(p.cast_const()),
        None,
        "free must still remove the tracked allocation even though the range is monotone"
    );
}

#[test]
fn test_fallback_retired_key_is_not_live_and_reactivates_with_new_size() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    // The tracking table does not dereference keys. This stable synthetic key
    // isolates the metadata contract from host allocator address reuse.
    let key = 0x6a10_0000usize as *mut c_void;

    fallback_insert_sized_for_bench(key, 64);
    assert_eq!(fallback_size_for_bench(key), Some(64));
    assert_eq!(fallback_remove_sized_for_bench(key), Some(64));
    assert_eq!(
        fallback_size_for_bench(key),
        None,
        "a retired key must not remain observable as a live allocation"
    );
    assert_eq!(
        unsafe { malloc_usable_size(key) },
        0,
        "public size discovery must not treat a retired key as owned"
    );

    fallback_insert_sized_for_bench(key, 192);
    assert_eq!(
        fallback_size_for_bench(key),
        Some(192),
        "the same host address must reactivate with its new allocation size"
    );
    assert_eq!(fallback_remove_sized_for_bench(key), Some(192));
}

#[test]
fn test_fallback_reuses_retired_collision_slots_before_probe_limit() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    // The table size is 2^18 and the hash multiplier is odd, so adding 2^18
    // produces the same starting probe index. More than 1,024 distinct keys
    // exercise the full collision budget. Each retired key must become
    // reusable; otherwise this sequence fills the probe chain and tracking
    // silently stops for the final allocation.
    const COLLISION_STRIDE: usize = 1 << 18;
    const PROBE_LIMIT: usize = 1024;
    let base = 0x6b00_0000usize;

    for sequence in 0..=PROBE_LIMIT {
        let key =
            base.checked_add(sequence * COLLISION_STRIDE)
                .expect("synthetic fallback key remains representable") as *mut c_void;
        fallback_insert_sized_for_bench(key, 64);
        assert_eq!(
            fallback_size_for_bench(key),
            Some(64),
            "retired collision slot {sequence} must remain reusable"
        );
        assert_eq!(fallback_remove_sized_for_bench(key), Some(64));
    }
}

// ---------------------------------------------------------------------------
// malloc — alloc/free cycling
// ---------------------------------------------------------------------------

#[test]
fn test_malloc_free_cycles() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    for _ in 0..100 {
        let p = unsafe { malloc(128) };
        assert!(!p.is_null(), "malloc should succeed in cycle");
        unsafe { free(p) };
    }
}

#[test]
fn test_malloc_large_allocation() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    // Allocate 1MB
    let p = unsafe { malloc(1024 * 1024) };
    assert!(!p.is_null(), "malloc(1MB) should succeed");
    // Write first and last byte
    unsafe {
        *(p as *mut u8) = 0xAA;
        *((p as *mut u8).add(1024 * 1024 - 1)) = 0xBB;
    }
    assert_eq!(unsafe { *(p as *const u8) }, 0xAA);
    assert_eq!(unsafe { *((p as *const u8).add(1024 * 1024 - 1)) }, 0xBB);
    unsafe { free(p) };
}

// ---------------------------------------------------------------------------
// calloc — data integrity
// ---------------------------------------------------------------------------

#[test]
fn test_calloc_large_zero_initialized() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let p = unsafe { calloc(1, 4096) };
    assert!(!p.is_null());
    let slice = unsafe { std::slice::from_raw_parts(p as *const u8, 4096) };
    assert!(slice.iter().all(|&b| b == 0), "calloc 4096 must be zero");
    unsafe { free(p) };
}

// ---------------------------------------------------------------------------
// aligned_alloc — various alignments
// ---------------------------------------------------------------------------

#[test]
fn test_aligned_alloc_small_alignment() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let p = unsafe { aligned_alloc(8, 64) };
    assert!(!p.is_null());
    assert_eq!((p as usize) % 8, 0, "must be 8-byte aligned");
    unsafe { free(p) };
}

#[test]
fn test_aligned_alloc_large_alignment() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let p = unsafe { aligned_alloc(4096, 8192) };
    assert!(!p.is_null());
    assert_eq!((p as usize) % 4096, 0, "must be 4096-byte aligned");
    unsafe { free(p) };
}

// ---------------------------------------------------------------------------
// malloc_usable_size — after realloc
// ---------------------------------------------------------------------------

#[test]
fn test_malloc_usable_size_after_realloc() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let p = unsafe { malloc(64) };
    assert!(!p.is_null());
    let p2 = unsafe { realloc(p, 512) };
    assert!(!p2.is_null());
    let usable = unsafe { malloc_usable_size(p2) };
    assert!(
        usable == 0 || usable >= 512,
        "usable size after realloc should either report unknown (0) or a usable size >= requested"
    );
    unsafe { free(p2) };
}

// ---------------------------------------------------------------------------
// calloc — overflow detection
// ---------------------------------------------------------------------------

#[test]
fn test_calloc_overflow_returns_null() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let calloc = std::hint::black_box(calloc as unsafe extern "C" fn(usize, usize) -> *mut c_void);
    let p = unsafe {
        calloc(
            std::hint::black_box(usize::MAX / 2 + 1),
            std::hint::black_box(3),
        )
    };
    assert!(
        p.is_null(),
        "calloc overflow must return NULL on the normal allocation path"
    );
}

#[test]
fn test_calloc_size_max_returns_null() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let calloc = std::hint::black_box(calloc as unsafe extern "C" fn(usize, usize) -> *mut c_void);
    let p = unsafe { calloc(std::hint::black_box(usize::MAX), std::hint::black_box(2)) };
    assert!(
        p.is_null(),
        "calloc overflow at SIZE_MAX must return NULL on the normal allocation path"
    );
}

#[test]
fn test_calloc_overflow_returns_null_in_reentrant_path() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let previous_depth = malloc_swap_reentry_depth_for_tests(1);
    let calloc = std::hint::black_box(calloc as unsafe extern "C" fn(usize, usize) -> *mut c_void);
    let p = unsafe {
        calloc(
            std::hint::black_box(usize::MAX / 2 + 1),
            std::hint::black_box(3),
        )
    };
    malloc_restore_reentry_depth_for_tests(previous_depth);
    assert!(
        p.is_null(),
        "calloc overflow must return NULL when allocator reentry forces the fallback path"
    );
}

#[test]
fn test_allocator_reentry_depth_is_per_kernel_thread() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let previous_depth = malloc_swap_reentry_depth_for_tests(1);
    let child_previous = std::thread::spawn(|| {
        let previous = malloc_swap_reentry_depth_for_tests(0);
        malloc_restore_reentry_depth_for_tests(previous);
        previous
    })
    .join();
    malloc_restore_reentry_depth_for_tests(previous_depth);
    let child_previous = child_previous.expect("child thread should complete");
    assert_eq!(
        child_previous, 0,
        "allocator reentry depth must not leak across kernel threads"
    );
}

#[test]
fn test_calloc_zero_returns_non_null_or_null() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    // POSIX: calloc(0, 0) may return NULL or a unique pointer.
    let p = unsafe { calloc(0, 0) };
    if !p.is_null() {
        unsafe { free(p) };
    }
}

#[test]
fn test_calloc_zeroed_memory() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let p = unsafe { calloc(256, 1) };
    assert!(!p.is_null());
    let slice = unsafe { std::slice::from_raw_parts(p as *const u8, 256) };
    assert!(
        slice.iter().all(|&b| b == 0),
        "calloc memory must be zero-initialized"
    );
    unsafe { free(p) };
}

// ---------------------------------------------------------------------------
// Allocator reentry-slot soundness (bd-35hjg.3.1)
// ---------------------------------------------------------------------------

/// The reentry slot a live thread resolves must be stable across repeated
/// lookups: nested allocator calls re-derive the slot and must observe the same
/// per-thread reentry/depth accounting.
#[test]
fn reentry_slot_index_is_stable_for_a_live_thread() {
    let first = malloc_current_reentry_slot_index_for_tests()
        .expect("a live thread must resolve a reentry slot");
    for _ in 0..256 {
        let again = malloc_current_reentry_slot_index_for_tests()
            .expect("reentry slot must remain resolvable");
        assert_eq!(
            first, again,
            "a live thread must keep resolving the same reentry-slot index"
        );
    }
}

/// Regression guard for bd-35hjg.3.1: under heavy thread churn — which forces
/// the kernel to recycle tids and glibc to recycle TCB addresses across thread
/// lifecycles — no two concurrently-live threads may resolve the same allocator
/// reentry slot. A shared slot lets one thread mutate another's reentry/depth
/// accounting, which can pin a thread permanently in-reentry.
#[test]
fn reentry_slots_stay_single_owner_under_thread_churn() {
    const WAVE: usize = 8;
    // 20 independent runs retain the required repetition while keeping the
    // process-lifetime thread churn below the fixed reentry-slot bank's tested
    // 64-wave capacity (20 * 3 = 60 waves).
    const WAVES_PER_RUN: usize = 3;
    const SEGMENT_CYCLES_PER_WORKER: usize = 64;
    const RUNS: usize = 20;

    let _guard = test_lock().lock().expect("test lock poisoned");
    signal_runtime_ready_for_tests();
    // Publish the size-class segment before releasing the first worker wave:
    // concurrent first-use intentionally fails open to the host allocator.
    let warm = unsafe { malloc(64) };
    assert!(malloc_segment_owned_for_tests(warm.cast_const()));
    unsafe { free(warm) };

    for run in 0..RUNS {
        for _wave in 0..WAVES_PER_RUN {
            let barrier = Arc::new(Barrier::new(WAVE));
            let owners: Arc<Mutex<Vec<(usize, usize)>>> = Arc::new(Mutex::new(Vec::new()));
            let mut handles = Vec::with_capacity(WAVE);

            for worker in 0..WAVE {
                let barrier = Arc::clone(&barrier);
                let owners = Arc::clone(&owners);
                handles.push(std::thread::spawn(move || {
                // Rendezvous so every worker in this wave is concurrently live
                // while it resolves and re-resolves its reentry slot.
                barrier.wait();
                let idx = malloc_current_reentry_slot_index_for_tests()
                    .expect("worker must resolve a reentry slot");
                let idx_again = malloc_current_reentry_slot_index_for_tests()
                    .expect("worker must re-resolve its reentry slot");
                assert_eq!(
                    idx, idx_again,
                    "reentry slot must stay stable within one live worker thread"
                );
                for cycle in 0..SEGMENT_CYCLES_PER_WORKER {
                    let ptr = unsafe { malloc(64) };
                    assert!(
                        !ptr.is_null(),
                        "worker {worker} cycle {cycle}: segment allocation must succeed"
                    );
                    assert!(
                        malloc_segment_owned_for_tests(ptr.cast_const()),
                        "worker {worker} cycle {cycle}: fixed-path churn must reach segment allocator"
                    );
                    unsafe {
                        ptr.cast::<u8>().write(worker as u8);
                        free(ptr);
                    }
                    assert_eq!(
                        malloc_known_remaining_for_tests(ptr.cast_const()),
                        None,
                        "worker {worker} cycle {cycle}: segment_free must retire the slot"
                    );
                }
                    owners.lock().expect("owners lock").push((idx, worker));
                }));
            }
            for handle in handles {
                handle.join().expect("worker thread joined");
            }

            // All WAVE workers were concurrently live between the barrier and the
            // join, so each must own a distinct reentry slot.
            let owners = owners.lock().expect("owners lock");
            let mut seen: HashMap<usize, usize> = HashMap::new();
            for &(idx, worker) in owners.iter() {
                if let Some(&other) = seen.get(&idx) {
                    panic!(
                        "reentry slot {idx} shared by concurrently-live workers \
                         {other} and {worker} (bd-35hjg.3.1)"
                    );
                }
                seen.insert(idx, worker);
            }
            assert_eq!(
                owners.len(),
                WAVE,
                "run {run}: every worker must report a slot"
            );
        }
    }

    // Spawning worker threads must have latched the process into multi-threaded
    // mode, which disables the syscall-free thread-key-only fast path so every
    // lookup verifies the live kernel tid.
    assert!(
        malloc_reentry_multithreaded_latched_for_tests(),
        "thread churn must latch the allocator multi-threaded mode"
    );
}

// ---------------------------------------------------------------------------
// PCC certificate double-free detection (bd-06bxm.5)
// ---------------------------------------------------------------------------
// NOTE: PCC gate and double-free healing tests require LD_PRELOAD context for
// proper runtime arming and membrane allocator activation. The cargo test
// binary links against glibc, so malloc() calls here go to glibc's allocator,
// not our membrane arena. Use E2E tests (scripts/check_pcc_double_free_e2e.sh)
// to verify PCC behavior and double-free healing.

// ---------------------------------------------------------------------------
// bd-ummyux / bd-uj3sg7 — reclaiming bump-overflow mmap records
// ---------------------------------------------------------------------------
//
// These live here rather than in `malloc_abi.rs` because `pub mod malloc_abi` is
// `#[cfg(not(test))]` — the module is deliberately excluded from the lib test
// binary (its exported malloc/free symbols would shadow the system allocator).

/// An overflow allocation must carry the distinct mmap header, be classified as
/// allocator-owned, report its exact size, honor alignment, and be unmapped by
/// the ordinary public `free` path. This pins both sides of bd-uj3sg7: never hand
/// a raw mapping to glibc, and never retain mappings monotonically across churn.
#[test]
fn bump_overflow_lifecycle_is_owned_sized_aligned_and_reclaimed() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    let before = malloc_bump_overflow_stats();
    let cases = [(1usize, 16usize), (2048, 16), (48, 64), (4096, 256)];

    for (request, alignment) in cases {
        // SAFETY: direct test hook for one live overflow mapping.
        let p = unsafe { malloc_bump_overflow_alloc_for_tests(request, alignment) };
        assert!(
            !p.is_null(),
            "overflow allocation of {request} bytes returned NULL"
        );
        assert!(malloc_is_bump_ptr_for_tests(p));
        // SAFETY: `p` is a live overflow allocation returned immediately above.
        assert!(unsafe { malloc_bump_overflow_header_valid_for_tests(p) });
        // SAFETY: same live allocation.
        assert_eq!(
            unsafe { malloc_bump_allocation_size_for_tests(p) },
            Some(request)
        );
        // SAFETY: same live allocation.
        assert_eq!(unsafe { malloc_usable_size(p) }, request);
        assert_eq!(p as usize % alignment, 0);
        let interior = request / 2;
        // SAFETY: `interior < request`, so this stays within the allocation.
        let interior_ptr = unsafe { p.cast::<u8>().add(interior) };
        assert_eq!(
            malloc_known_remaining_for_tests(interior_ptr.cast()),
            Some(request - interior)
        );

        // SAFETY: this allocation owns [p, p+request).
        unsafe { ptr::write_bytes(p.cast::<u8>(), 0xA5, request) };
        // SAFETY: the public allocator owns this live pointer.
        unsafe { free(p) };
        assert!(
            !malloc_is_bump_ptr_for_tests(p),
            "free must retire the mmap ownership record"
        );
    }

    let after = malloc_bump_overflow_stats();
    assert_eq!(
        after.mappings_created - before.mappings_created,
        cases.len()
    );
    assert_eq!(
        after.mappings_released - before.mappings_released,
        cases.len()
    );
    assert_eq!(after.live_mappings, before.live_mappings);
    assert_eq!(after.failures, before.failures);
}

/// Registry capacity is a simultaneous-live-mapping bound, not a
/// one-overflow-allocation-per-thread assumption.
#[test]
fn bump_overflow_allows_multiple_live_mappings_from_one_thread() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    const LIVE: usize = 64;
    let before = malloc_bump_overflow_stats();
    let mut pointers = Vec::with_capacity(LIVE);

    for index in 0..LIVE {
        let request = 2048 + index;
        // SAFETY: direct test hook for a live overflow mapping retained below.
        let pointer = unsafe { malloc_bump_overflow_alloc_for_tests(request, 16) };
        assert!(
            !pointer.is_null(),
            "overflow allocation {index} returned NULL with {index} already live"
        );
        assert!(malloc_is_bump_ptr_for_tests(pointer));
        pointers.push(pointer);
    }

    let at_peak = malloc_bump_overflow_stats();
    assert_eq!(at_peak.live_mappings - before.live_mappings, LIVE);

    for pointer in pointers {
        // SAFETY: each pointer is a distinct live mapping retained above.
        unsafe { free(pointer) };
    }

    let after = malloc_bump_overflow_stats();
    assert_eq!(after.mappings_created - before.mappings_created, LIVE);
    assert_eq!(after.mappings_released - before.mappings_released, LIVE);
    assert_eq!(after.live_mappings, before.live_mappings);
    assert_eq!(after.failures, before.failures);
}

/// `realloc` must copy the old payload and retire the old mapping only after the
/// replacement allocation succeeds.
#[test]
fn bump_overflow_realloc_preserves_payload_and_releases_old_mapping() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    const OLD: usize = 2048;
    const NEW: usize = 4096;

    // SAFETY: direct test hook for one live overflow mapping.
    let old = unsafe { malloc_bump_overflow_alloc_for_tests(OLD, 64) };
    assert!(!old.is_null());
    for i in 0..OLD {
        // SAFETY: `old` owns OLD writable bytes.
        unsafe { old.cast::<u8>().add(i).write((i % 251) as u8) };
    }

    let before = malloc_bump_overflow_stats();
    // SAFETY: `old` is live and NEW is non-zero.
    let new = unsafe { realloc(old, NEW) };
    assert!(!new.is_null(), "realloc of overflow mapping failed");
    for i in 0..OLD {
        // SAFETY: successful realloc preserves the OLD-byte prefix.
        assert_eq!(unsafe { new.cast::<u8>().add(i).read() }, (i % 251) as u8);
    }
    assert!(
        !malloc_is_bump_ptr_for_tests(old),
        "successful realloc must retire the old mmap record"
    );
    let after = malloc_bump_overflow_stats();
    assert_eq!(
        after.mappings_released - before.mappings_released,
        1,
        "successful realloc must munmap the old overflow mapping"
    );

    // SAFETY: `new` is the live replacement allocation.
    unsafe { free(new) };
}

/// More cumulative allocations than the fixed record-table capacity must
/// succeed when the simultaneous live set is small. This is the regression
/// contract the immortal-chunk design could not provide: exhaustion depends on
/// live demand, never on historical churn. Tracked native fallbacks must also
/// retain their own size row when another thread frees a reused address.
#[test]
fn bump_overflow_multithreaded_churn_reuses_records_without_null() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    const THREADS: usize = 8;
    const ROUNDS: usize = 4096;
    signal_runtime_ready_for_tests();
    let before = malloc_bump_overflow_stats();
    let barrier = Arc::new(Barrier::new(THREADS));
    let mut handles = Vec::with_capacity(THREADS);

    for thread_index in 0..THREADS {
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            assert!(malloc_current_reentry_slot_index_for_tests().is_some());
            barrier.wait();
            for round in 0..ROUNDS {
                let request = 2048 + ((thread_index + round) & 63);
                // SAFETY: direct test hook for one live overflow mapping.
                let p = unsafe { malloc_bump_overflow_alloc_for_tests(request, 16) };
                assert!(
                    !p.is_null(),
                    "overflow churn returned NULL at thread={thread_index} round={round}"
                );
                // Native raw fallbacks publish this exact size row before the
                // allocation escapes. Reusing an unmapped address must never
                // let its previous owner's free retire this new row.
                fallback_insert_sized_for_bench(p, request);
                std::thread::yield_now();
                assert_eq!(
                    fallback_size_for_bench(p),
                    Some(request),
                    "live overflow allocation lost its fallback row at thread={thread_index} round={round}"
                );
                // Touch both ends so a publication or premature-unmap defect faults
                // at the point it is introduced.
                // SAFETY: `p` owns `request` writable bytes.
                unsafe {
                    let bytes = p.cast::<u8>();
                    bytes.write_volatile(0xC3);
                    bytes.add(request - 1).write_volatile(0x3C);
                    assert_eq!(bytes.read_volatile(), 0xC3);
                    assert_eq!(bytes.add(request - 1).read_volatile(), 0x3C);
                    free(p);
                }
            }
        }));
    }

    for handle in handles {
        handle.join().expect("overflow churn thread panicked");
    }

    let after = malloc_bump_overflow_stats();
    let expected = THREADS * ROUNDS;
    assert_eq!(after.mappings_created - before.mappings_created, expected);
    assert_eq!(after.mappings_released - before.mappings_released, expected);
    assert_eq!(after.live_mappings, before.live_mappings);
    assert_eq!(after.failures, before.failures);
}

/// Overflow user pointers are page-base + 32 for alignment <= 32. Hashing must
/// distribute live mappings across the 131,072-slot table (not collapse into
/// 512 buckets on low bits) and interior `known_remaining` lookups must stay
/// exact while mappings are live and return `None` once freed.
#[test]
fn bump_overflow_hash_distributes_across_buckets_and_interior_lookup() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    signal_runtime_ready_for_tests();
    const COUNT: usize = 1024;
    let mut ptrs = Vec::with_capacity(COUNT);
    let mut buckets = std::collections::HashSet::with_capacity(COUNT);
    for i in 0..COUNT {
        let req = 2048 + (i & 127);
        // SAFETY: direct test hook for one live overflow mapping.
        let p = unsafe { malloc_bump_overflow_alloc_for_tests(req, 16) };
        assert!(!p.is_null(), "overflow allocation {i} returned NULL");
        buckets.insert(malloc_bump_mmap_bucket_for_tests(p));
        let interior = (p as usize) + 512;
        assert_eq!(
            malloc_known_remaining_for_tests(interior as *const c_void),
            Some(req - 512),
            "interior overflow lookup mismatch at i={i}"
        );
        ptrs.push((p, req));
    }
    assert!(
        buckets.len() > 800,
        "expected > 800 distinct buckets for {COUNT} overflow mappings, got {}",
        buckets.len()
    );
    for (p, _) in ptrs {
        // SAFETY: `p` was allocated above.
        unsafe { free(p) };
        assert_eq!(malloc_known_remaining_for_tests(p.cast_const()), None);
    }
}

/// A pointer that is not allocator-owned must never be captured by the mmap
/// registry; otherwise a real host allocation could be munmapped.
#[test]
fn non_bump_pointers_are_not_misclassified() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    assert!(!malloc_is_bump_ptr_for_tests(ptr::null_mut()));

    let on_stack = 0u64;
    assert!(!malloc_is_bump_ptr_for_tests(
        (&raw const on_stack) as *mut c_void
    ));

    let boxed = Box::new(0u64);
    let heap = Box::into_raw(boxed);
    assert!(!malloc_is_bump_ptr_for_tests(heap.cast::<c_void>()));
    // SAFETY: reclaiming the Box allocation created immediately above.
    drop(unsafe { Box::from_raw(heap) });
}

// ---------------------------------------------------------------------------
// bd-7s4j33 — rehomed from malloc_abi.rs, where they never ran
// ---------------------------------------------------------------------------
//
// Both of these sat in a `#[cfg(test)] mod tests` inside `src/malloc_abi.rs`. That
// module is declared `#[cfg(not(test))]` in lib.rs, so it is compiled out of the
// `--lib` test target entirely and neither test had ever executed. Moved here, where
// they link the real surface and run. `malloc_abi_no_dead_unit_tests.rs` keeps them
// from drifting back.

#[test]
fn allocator_metrics_snapshot_jsonl_exports_dashboard_fields() {
    let row: serde_json::Value = serde_json::from_str(
        malloc_stats_snapshot_jsonl_for_tests(
            // allocation_events, free_events, total_allocated, total_freed,
            // active_allocations, live_bytes, peak_usage
            [9, 4, 16_384, 6_144, 5, 10_240, 12_288],
            "bd-282v",
            "smoke",
            "hardened",
        )
        .trim(),
    )
    .expect("allocator metrics snapshot should parse");

    assert_eq!(row["event"].as_str(), Some("allocator_metrics_snapshot"));
    assert_eq!(row["api_family"].as_str(), Some("allocator"));
    assert_eq!(row["symbol"].as_str(), Some("malloc::stats"));
    assert_eq!(row["allocations_total"].as_u64(), Some(9));
    assert_eq!(row["frees_total"].as_u64(), Some(4));
    assert_eq!(row["active_allocations"].as_u64(), Some(5));
    assert_eq!(row["bytes_allocated"].as_u64(), Some(10_240));
    assert_eq!(row["total_allocated_bytes"].as_u64(), Some(16_384));
    assert_eq!(row["total_freed_bytes"].as_u64(), Some(6_144));
    assert_eq!(row["peak_usage_bytes"].as_u64(), Some(12_288));
    assert_eq!(row["bead_id"].as_str(), Some("bd-282v"));
    assert_eq!(row["scenario_id"].as_str(), Some("smoke"));
}

#[test]
fn malloc_stats_reset_for_harness_clears_exported_snapshot() {
    let _guard = test_lock().lock().unwrap_or_else(|e| e.into_inner());

    malloc_stats_reset_for_harness();
    malloc_stats_record_alloc_for_harness(256);
    malloc_stats_record_alloc_for_harness(128);
    malloc_stats_record_free_for_harness(128);

    let seeded: serde_json::Value = serde_json::from_str(
        export_alloc_stats_snapshot_jsonl("bd-282v", "seeded", "hardened").trim(),
    )
    .expect("seeded allocator snapshot should parse");
    assert_eq!(seeded["allocations_total"].as_u64(), Some(2));
    assert_eq!(seeded["frees_total"].as_u64(), Some(1));
    assert_eq!(seeded["active_allocations"].as_u64(), Some(1));
    assert_eq!(seeded["bytes_allocated"].as_u64(), Some(256));

    malloc_stats_reset_for_harness();

    let cleared: serde_json::Value = serde_json::from_str(
        export_alloc_stats_snapshot_jsonl("bd-282v", "cleared", "hardened").trim(),
    )
    .expect("cleared allocator snapshot should parse");
    assert_eq!(cleared["allocations_total"].as_u64(), Some(0));
    assert_eq!(cleared["frees_total"].as_u64(), Some(0));
    assert_eq!(cleared["active_allocations"].as_u64(), Some(0));
    assert_eq!(cleared["bytes_allocated"].as_u64(), Some(0));
}

/// Multi-threaded stats accumulate per thread and merge in batches of 256
/// (bd-rc0923-epic-eeuy4f.26). A reader must still see every thread's unmerged
/// remainder, including after those threads exit, and frees made by a thread
/// other than the allocating one. 300 per thread leaves 44 unmerged in each, so
/// a reader that skipped the per-thread sweep would see at most 4 * 256.
#[test]
fn multithreaded_stats_readers_see_unmerged_per_thread_batches() {
    let _guard = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    frankenlibc_abi::malloc_abi::malloc_stats_init_for_tests();
    let snapshot = |run: &str| -> serde_json::Value {
        serde_json::from_str(export_alloc_stats_snapshot_jsonl("bd-26", run, "strict").trim())
            .expect("allocator snapshot should parse")
    };
    let count = |value: &serde_json::Value, field: &str| value[field].as_u64().unwrap_or(0);

    const THREADS: usize = 4;
    const PER_THREAD: usize = 300;
    let before = snapshot("before");
    let workers: Vec<_> = (0..THREADS)
        .map(|_| {
            std::thread::spawn(|| {
                let mut ptrs = [0usize; PER_THREAD];
                for p in &mut ptrs {
                    *p = unsafe { malloc(48) } as usize;
                    assert_ne!(*p, 0);
                }
                ptrs
            })
        })
        .collect();
    let ptrs: Vec<[usize; PER_THREAD]> = workers.into_iter().map(|w| w.join().unwrap()).collect();
    let allocated = snapshot("allocated");
    let total = (THREADS * PER_THREAD) as u64;
    assert!(
        count(&allocated, "allocations_total") >= count(&before, "allocations_total") + total,
        "before={before} after={allocated}"
    );

    for p in ptrs.iter().flatten() {
        unsafe { free(*p as *mut c_void) };
    }
    let freed = snapshot("freed");
    assert!(
        count(&freed, "frees_total") >= count(&allocated, "frees_total") + total,
        "allocated={allocated} freed={freed}"
    );
}

/// The size-class ceiling is the boundary `segment_allocate` splits on, so pin
/// BOTH sides of it (bd-dcrhgl).
///
/// ## What could break and would otherwise be silent
///
/// Nothing user-visible changes if this boundary moves: an allocation on the
/// wrong side still succeeds, still has the right size and still frees. It just
/// quietly stops being segment-served — and every ratio this campaign publishes
/// is measured against the segment path, so a silent move would change what
/// those numbers mean without failing anything. Both sides are asserted for
/// that reason, not just the large one.
///
/// ## The lever this was written for, and its measured refusal
///
/// `segment_allocate` opens with `small_bin_index(requested)?`, so above the
/// ceiling it is a call, a frame and a return to say "not mine" — 28
/// instructions per 64 KiB malloc/free pair, paid by every large allocation. It
/// is marked `#[inline]` and LLVM declines, the body being far too large.
/// Splitting the entry test from the body removed that: 998.41 -> 967.41
/// instructions per pair at 64 KiB, **-31.0**.
///
/// IT WAS REVERTED ANYWAY, because it cost the path that matters more. The
/// small path (16/64/256/1024) went 549.19 -> 559.20, **+10.01 per pair**, and
/// not for the reason the split suggests: pulling the body out of line changed
/// `malloc`'s inlining budget, which spilled `record_alloc_stats_binned` (0.0 ->
/// 46.0) out of the entry body it had been folded into. Removing
/// `#[inline(never)]` and leaving the heuristic alone reproduced both numbers to
/// the instruction, so the effect is the split itself, not the attribute.
/// Trading +1.8% on the campaign's rank-1 surface for -3.1% on a secondary one
/// is not a trade worth making.
///
/// The boundary assertions survive the revert because they pin a property of
/// the allocator, not of that lever — and they are what would have caught the
/// off-by-one the split invited (`<` where the lookup means `<=`, which would
/// push `malloc(MAX_SMALL_SIZE)` itself onto the host allocator).
///
/// ## Why it warms up first, and why that is not a weakened assertion
///
/// `initialize_segment_arena` deliberately never blocks: while one thread holds
/// `SEGMENT_ARENA_INITIALIZING` every other thread's `segment_arena_base_if_ready`
/// answers `None` and its allocation legitimately goes to the host fallback.
/// Asserting segment ownership from a cold, racing start therefore fails for a
/// reason that has nothing to do with the boundary (see bd-pmvzsm). This warms
/// the arena and ASSERTS THE WARM-UP TOOK, so the test either measures the
/// operating point it names or fails loudly saying the arena never came up. It
/// does not relax what is asserted afterwards.
#[test]
fn the_size_class_ceiling_is_the_segment_boundary() {
    // Serialized with the stats tests: an allocation here between their
    // reset and snapshot made them flaky (bd-v8751w).
    let _guard = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    use frankenlibc_core::malloc::size_class::MAX_SMALL_SIZE;

    signal_runtime_ready_for_tests();

    // Establish the precondition: an arena that has actually reached READY.
    let mut warmed = false;
    for _ in 0..64 {
        // SAFETY: a plain 16-byte allocation, freed immediately below.
        let p = unsafe { malloc(16) };
        assert!(!p.is_null(), "malloc(16) returned NULL during warm-up");
        warmed = malloc_segment_owned_for_tests(p.cast_const());
        // SAFETY: allocated just above, freed exactly once.
        unsafe { free(p) };
        if warmed {
            break;
        }
    }
    assert!(
        warmed,
        "the segment arena never reached READY across 64 warm-up allocations, so the \
         boundary below cannot be tested — this is an arena-initialisation failure, not \
         a size-class one"
    );

    // AT the ceiling: still segment-served. `<` instead of `<=` in the split
    // would fail exactly here and nowhere else.
    // SAFETY: allocation of MAX_SMALL_SIZE bytes, written to and freed below.
    let at = unsafe { malloc(MAX_SMALL_SIZE) };
    assert!(!at.is_null(), "malloc(MAX_SMALL_SIZE) returned NULL");
    assert!(
        malloc_segment_owned_for_tests(at.cast_const()),
        "malloc(MAX_SMALL_SIZE = {MAX_SMALL_SIZE}) is NOT segment-owned. The class \
         ceiling is inclusive — small_bin_index accepts it — so the segment entry test \
         has an off-by-one and the largest small class now goes to the host allocator."
    );
    // Touch both ends so a wrongly-sized block faults here rather than later.
    // SAFETY: the allocation is MAX_SMALL_SIZE bytes and both indices are inside it.
    unsafe {
        *at.cast::<u8>() = 0xA5;
        *at.cast::<u8>().add(MAX_SMALL_SIZE - 1) = 0x5A;
        assert_eq!(*at.cast::<u8>(), 0xA5);
        assert_eq!(*at.cast::<u8>().add(MAX_SMALL_SIZE - 1), 0x5A);
    }
    // SAFETY: allocated above, freed exactly once.
    unsafe { free(at) };

    // ONE BYTE ABOVE: the host allocator answers, and the segment entry test
    // must decline WITHOUT calling the body. This side holds regardless of arena
    // state, which is why it is the half that can never be flaky.
    let above = MAX_SMALL_SIZE + 1;
    // SAFETY: allocation of `above` bytes, written to and freed below.
    let over = unsafe { malloc(above) };
    assert!(!over.is_null(), "malloc({above}) returned NULL");
    assert!(
        !malloc_segment_owned_for_tests(over.cast_const()),
        "malloc({above}) reports segment ownership one byte ABOVE the ceiling — either \
         the ceiling moved or the ownership predicate answers true for a host pointer, \
         which would be a memory-safety defect rather than a performance one"
    );
    // SAFETY: the allocation is `above` bytes and both indices are inside it.
    unsafe {
        *over.cast::<u8>() = 0xC3;
        *over.cast::<u8>().add(above - 1) = 0x3C;
        assert_eq!(*over.cast::<u8>(), 0xC3);
        assert_eq!(*over.cast::<u8>().add(above - 1), 0x3C);
    }
    // SAFETY: allocated above, freed exactly once.
    unsafe { free(over) };
}

/// Pin the address-derived fast path over the exact sizes the allocator
/// campaign measures (bd-e0y02p).
///
/// ## Why this is a pin and not a coverage test
///
/// bd-e0y02p proposes an address-derived slab to delete three per-call costs
/// from malloc: the arena hash insert, the size index, and the malloc-side
/// global spinlock. Its own first instruction is to prototype the cheap,
/// foreign-pointer-safe ownership test before building anything, because if
/// that test is not cheap the design is dead.
///
/// That design is ALREADY IMPLEMENTED. `segment_owned_index` range-checks the
/// address against the segment arena and then tests one bit of an `AtomicU64`
/// bitmap — no hash, no lock, and no dereference of memory fl does not own,
/// which is exactly the safety property the bead says the design hinges on.
/// `strict_small_or_host_allocate` tries `segment_allocate` FIRST and only falls
/// back to the host allocator plus `fallback_insert_sized_for_slot` when the
/// segment path declines.
///
/// So the open question is not "can we build it" but "does the measured
/// operating point actually reach it". These are the four sizes the campaign
/// times (16/64/256/1024, measured flat at ~7.0x fl/glibc), plus both sides of
/// the `MAX_SMALL_SIZE` boundary. If a future change narrows segment coverage,
/// the campaign's headroom estimate silently changes meaning — the ratio would
/// then include a hash insert and a lock that the numbers were never taken
/// against. This test fails instead.
///
/// The boundary case is asserted in the NEGATIVE direction on purpose: a test
/// that only checks "small sizes are segment-owned" passes just as well if
/// everything is segment-owned, which would mean the host fallback had stopped
/// being reachable and `fallback_*` had become dead code.
#[test]
fn campaign_measured_sizes_take_the_address_derived_segment_path() {
    use frankenlibc_core::malloc::size_class::MAX_SMALL_SIZE;

    let _guard = test_lock().lock().expect("test lock poisoned");
    signal_runtime_ready_for_tests();

    // `segment_allocate` deliberately falls back to host malloc while another
    // thread is publishing the shared arena.  The campaign measures the
    // already-warmed allocator, so establish and prove that precondition
    // before pinning its exact size set.
    let warm = unsafe { malloc(16) };
    assert!(!warm.is_null(), "warm-up malloc(16) returned NULL");
    assert!(
        malloc_segment_owned_for_tests(warm.cast_const()),
        "warm-up malloc(16) did not publish the address-derived segment arena"
    );
    unsafe { free(warm) };

    for size in [16usize, 64, 256, 1024, MAX_SMALL_SIZE] {
        // SAFETY: plain allocation of `size` bytes through fl's public entry point.
        let p = unsafe { malloc(size) };
        assert!(!p.is_null(), "malloc({size}) returned NULL");
        assert!(
            malloc_segment_owned_for_tests(p.cast_const()),
            "malloc({size}) did NOT come from the address-derived segment heap, so this \
             allocation paid an arena hash insert, a size-index update and the malloc-side \
             lock. bd-e0y02p's headroom figures were measured against the segment path; if \
             this size no longer reaches it, re-measure before quoting them."
        );
        // SAFETY: `p` came from `malloc` above and is freed exactly once.
        unsafe { free(p) };
    }

    // Above the class ceiling the host fallback must still be the one that
    // answers, or the fallback bookkeeping this campaign is trying to delete
    // would already be unreachable and the whole comparison would be moot.
    let big = MAX_SMALL_SIZE + 1;
    // SAFETY: plain allocation of `big` bytes through fl's public entry point.
    let p = unsafe { malloc(big) };
    assert!(!p.is_null(), "malloc({big}) returned NULL");
    assert!(
        !malloc_segment_owned_for_tests(p.cast_const()),
        "malloc({big}) is above MAX_SMALL_SIZE ({MAX_SMALL_SIZE}) yet reports segment \
         ownership — either the ceiling moved or the ownership predicate is answering \
         true for a host pointer, which would be a memory-safety defect and not a perf one"
    );
    // SAFETY: `p` came from `malloc` above and is freed exactly once.
    unsafe { free(p) };
}

/// `calloc` must return zeroed memory whether the slot is fresh or recycled.
///
/// `activate_segment_slot` skips the zero-fill for a slot that has never been
/// handed out, because such a slot still holds the `MAP_ANONYMOUS` pages the
/// arena was mapped with. This is the test that keeps that elision honest: it
/// dirties a slot with 0xAA, frees it, and re-`calloc`s the same size, which is
/// exactly the path a naive "the arena is zeroed" argument gets wrong.
///
/// Both halves matter. The fresh half would pass even with the zero-fill
/// removed unconditionally, so on its own it proves nothing about the elision;
/// the recycled half is the one that fails if the skip ever widens.
#[test]
fn calloc_returns_zeroed_memory_fresh_and_recycled() {
    // Serialized with the stats tests: an allocation here between their
    // reset and snapshot made them flaky (bd-v8751w).
    let _guard = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    signal_runtime_ready_for_tests();

    for size in [16usize, 48, 256, 1024] {
        // Fresh: whatever slot this lands on, the result must be zero.
        // SAFETY: single-element calloc of `size` bytes.
        let fresh = unsafe { calloc(1, size) };
        assert!(!fresh.is_null(), "calloc(1, {size}) returned NULL");
        // SAFETY: `fresh` is a live allocation of at least `size` bytes.
        let fresh_bytes = unsafe { std::slice::from_raw_parts(fresh.cast::<u8>(), size) };
        assert!(
            fresh_bytes.iter().all(|&b| b == 0),
            "calloc(1, {size}) returned non-zero bytes on a fresh slot"
        );

        // Dirty it, hand it back, and take it again. The slot is now recycled,
        // so the zero-fill must run.
        // SAFETY: `fresh` is live and `size` bytes are writable.
        unsafe { std::ptr::write_bytes(fresh.cast::<u8>(), 0xAA, size) };
        // SAFETY: `fresh` came from this allocator and is freed once.
        unsafe { free(fresh) };

        // SAFETY: single-element calloc of the same size, which is what makes
        // the previously-dirtied slot the likely one to come back.
        let recycled = unsafe { calloc(1, size) };
        assert!(
            !recycled.is_null(),
            "recycled calloc(1, {size}) returned NULL"
        );
        // SAFETY: `recycled` is a live allocation of at least `size` bytes.
        let recycled_bytes = unsafe { std::slice::from_raw_parts(recycled.cast::<u8>(), size) };
        assert!(
            recycled_bytes.iter().all(|&b| b == 0),
            "calloc(1, {size}) returned 0xAA bytes from a recycled slot — the fresh-slot \
             zero-fill elision in activate_segment_slot has widened to slots that were \
             previously handed out"
        );
        // SAFETY: `recycled` came from this allocator and is freed once.
        unsafe { free(recycled) };
    }
}

/// Crossing a local magazine boundary must preserve `calloc` zeroing.
///
/// The allocator now carries slot origin from the producer: bump-chunk slots
/// are fresh and magazine/spill slots are recycled.  This exercises both sources
/// in one call sequence: dirty/free enough slots to populate the recycle paths,
/// then request more zeroed slots than a local magazine can retain.
#[test]
fn calloc_zeroes_recycled_and_growth_slots_across_magazine_boundary() {
    let _guard = test_lock().lock().expect("test lock poisoned");
    signal_runtime_ready_for_tests();

    const SIZE: usize = 1536;
    const COUNT: usize = 16;
    let mut dirty = Vec::with_capacity(COUNT);
    for _ in 0..COUNT {
        // SAFETY: allocate one slot, dirty it, and retain it for a single free below.
        let ptr = unsafe { malloc(SIZE) };
        assert!(!ptr.is_null(), "malloc({SIZE}) returned NULL");
        // SAFETY: `ptr` is live and spans SIZE bytes.
        unsafe { std::ptr::write_bytes(ptr.cast::<u8>(), 0xD3, SIZE) };
        dirty.push(ptr);
    }
    for ptr in dirty {
        // SAFETY: each pointer was allocated above and is freed exactly once.
        unsafe { free(ptr) };
    }

    let mut zeroed = Vec::with_capacity(COUNT);
    for _ in 0..COUNT {
        // SAFETY: single-element calloc of SIZE bytes.
        let ptr = unsafe { calloc(1, SIZE) };
        assert!(!ptr.is_null(), "calloc(1, {SIZE}) returned NULL");
        // SAFETY: `ptr` is live and spans SIZE bytes.
        let bytes = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), SIZE) };
        assert!(
            bytes.iter().all(|&byte| byte == 0),
            "calloc returned a non-zero byte across the recycle/growth boundary"
        );
        zeroed.push(ptr);
    }
    for ptr in zeroed {
        // SAFETY: each pointer was allocated above and is freed exactly once.
        unsafe { free(ptr) };
    }
}

/// The elision must not survive a `realloc` that shrinks and re-grows a slot.
///
/// `segment_resize_in_place` rewrites a slot's requested size without moving it,
/// so a slot can carry a caller's bytes while its metadata says something
/// smaller. If the freshness test ever keyed on the requested size rather than
/// on "was this slot ever handed out", this is where it would break.
#[test]
fn calloc_after_realloc_shrink_and_free_is_zeroed() {
    // Serialized with the stats tests: an allocation here between their
    // reset and snapshot made them flaky (bd-v8751w).
    let _guard = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    signal_runtime_ready_for_tests();

    // SAFETY: plain allocation, then dirty every byte.
    let p = unsafe { malloc(1024) };
    assert!(!p.is_null());
    // SAFETY: `p` is live and 1024 bytes are writable.
    unsafe { std::ptr::write_bytes(p.cast::<u8>(), 0xBB, 1024) };

    // SAFETY: shrink in place; the block stays in its original class.
    let shrunk = unsafe { realloc(p, 32) };
    assert!(!shrunk.is_null());
    // SAFETY: `shrunk` came from realloc above and is freed once.
    unsafe { free(shrunk) };

    // Re-request the ORIGINAL class size, not the shrunk one. A shrinking
    // realloc leaves the block in its original, larger class, so the freed slot
    // returns to the 1024 magazine -- asking for 32 here would draw from a
    // different class and never touch the dirtied slot at all. That is not a
    // hypothetical: the first version of this test did exactly that and passed
    // even with the zero-fill removed unconditionally, which is how the flaw was
    // found rather than shipped.
    // SAFETY: single-element calloc of the original class size.
    let z = unsafe { calloc(1, 1024) };
    assert!(!z.is_null());
    // SAFETY: `z` is a live allocation of at least 1024 bytes.
    let bytes = unsafe { std::slice::from_raw_parts(z.cast::<u8>(), 1024) };
    assert!(
        bytes.iter().all(|&b| b == 0),
        "calloc after a shrink/free cycle returned 0xBB — the slot was treated as never used"
    );
    // SAFETY: `z` came from calloc above and is freed once.
    unsafe { free(z) };
}

// Requires --features alloc-path-telemetry: bump_path_counter is a no-op
// without it, and this test's contract IS the counter split. Also runs 30
// 1MiB alloc/free cycles — run with the suite, not alongside timing tests.
#[test]
#[cfg_attr(
    not(feature = "alloc-path-telemetry"),
    ignore = "requires alloc-path-telemetry"
)]
fn swing2_large_alloc_path_attribution() {
    // bd-mqgee7: the large-allocation class (>32KiB MAX_SMALL) was never
    // measured — this pins WHICH malloc path serves it, so the certified
    // large-class loss (1.6-6.9x vs glibc probe) is attributed to a named
    // structure before any lever is designed.
    let _guard = test_lock().lock().expect("test lock poisoned");
    let (s0, f0, n0, b0) = malloc_path_counters_full();
    for size in [65_536usize, 262_144, 1_048_576] {
        for _ in 0..10 {
            let p = unsafe { malloc(size) };
            assert!(!p.is_null(), "malloc({size}) failed");
            unsafe { free(p) };
        }
    }
    let (s1, f1, n1, b1) = malloc_path_counters_full();
    let ds = s1 - s0;
    let df = f1 - f0;
    let dn = n1 - n0;
    let db = b1 - b0;
    println!(
        "swing2 large-class path split: segment=+{ds} fallback=+{df} nonstrict=+{dn} bootstrap=+{db}"
    );
    // The exhaustive split property: every successful malloc incremented
    // exactly one counter.
    assert_eq!(
        ds + df + dn + db,
        30,
        "path split must be exhaustive for 30 large mallocs"
    );
}

#[test]
fn segment_mapping_failed_sidecar_batch_keeps_unused_padding_inaccessible() {
    const CHILD: &str = "FRANKENLIBC_SIDECAR_LIMIT_CHILD";
    if std::env::var_os(CHILD).is_some() {
        // Allow three small sidecars but less than the speculative 16 MiB
        // batch. Keep process-wide limit changes in this dedicated child.
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let data_kib: libc::rlim_t = status
            .lines()
            .find_map(|line| line.strip_prefix("VmData:"))
            .and_then(|line| line.split_whitespace().next())
            .expect("VmData in /proc/self/status")
            .parse()
            .unwrap();
        let mut original = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: original is writable and has the native rlimit layout.
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_DATA, &mut original) },
            0
        );
        let allowance = data_kib.checked_mul(1024).unwrap() + 2 * 1024 * 1024;
        assert!(allowance <= original.rlim_max);
        let limited = libc::rlimit {
            rlim_cur: allowance,
            rlim_max: original.rlim_max,
        };
        // SAFETY: both limits are initialized. Only this child's soft limit changes.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_DATA, &limited) }, 0);
        let result = std::panic::catch_unwind(
            frankenlibc_abi::malloc_abi::segment_mapping_tests::failed_sidecar_batch_keeps_unused_padding_inaccessible,
        );
        // SAFETY: restore the same child's saved limits even if a check panicked.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_DATA, &original) }, 0);
        if let Err(payload) = result {
            std::panic::resume_unwind(payload);
        }
        return;
    }

    // A fresh exec isolates both allocator state and the process-wide limit.
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("segment_mapping_failed_sidecar_batch_keeps_unused_padding_inaccessible")
        .arg("--nocapture")
        .arg("--test-threads=1")
        .env(CHILD, "1")
        .output()
        .expect("run isolated sidecar regression");
    let stdout = String::from_utf8_lossy(&child.stdout);
    let stderr = String::from_utf8_lossy(&child.stderr);
    assert!(
        child.status.success(),
        "sidecar child failed: {}\n{stdout}\n{stderr}",
        child.status
    );
    assert!(
        stdout.contains("test result: ok. 1 passed; 0 failed;"),
        "sidecar regression did not execute: {stdout}\n{stderr}"
    );
}

#[test]
fn segment_mapping_range_rounding_and_last_bit_are_exact() {
    frankenlibc_abi::malloc_abi::segment_mapping_tests::range_rounding_and_last_bit_are_exact();
}

#[test]
fn segment_mapping_invalid_ranges_do_not_call_the_kernel() {
    frankenlibc_abi::malloc_abi::segment_mapping_tests::invalid_ranges_do_not_call_the_kernel();
}

#[test]
fn segment_mapping_repeated_refills_skip_already_writable_granules() {
    frankenlibc_abi::malloc_abi::segment_mapping_tests::repeated_refills_skip_already_writable_granules();
}

#[test]
fn segment_mapping_failed_upgrade_is_not_published_and_can_be_retried() {
    frankenlibc_abi::malloc_abi::segment_mapping_tests::failed_upgrade_is_not_published_and_can_be_retried();
}

#[test]
fn segment_mapping_permission_is_published_only_after_upgrade_finishes() {
    frankenlibc_abi::malloc_abi::segment_mapping_tests::permission_is_published_only_after_upgrade_finishes();
}

#[test]
fn segment_mapping_concurrent_refills_preserve_all_successful_upgrades() {
    frankenlibc_abi::malloc_abi::segment_mapping_tests::concurrent_refills_preserve_all_successful_upgrades();
}

#[test]
fn segment_mapping_actual_segment_reservation_stays_inaccessible_until_refill() {
    let _guard = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    frankenlibc_abi::malloc_abi::segment_mapping_tests::actual_segment_reservation_stays_inaccessible_until_refill();
}

#[test]
fn segment_mapping_growing_an_entire_segment_preserves_earlier_payload() {
    let _guard = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    frankenlibc_abi::malloc_abi::segment_mapping_tests::growing_an_entire_segment_preserves_earlier_payload();
}

#[test]
fn segment_mapping_concurrent_real_chunk_claims_are_disjoint_and_writable() {
    let _guard = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    frankenlibc_abi::malloc_abi::segment_mapping_tests::concurrent_real_chunk_claims_are_disjoint_and_writable();
}

#[test]
fn demand_storage_read_only_misses_reserve_nothing() {
    frankenlibc_abi::malloc_abi::demand_storage_tests::read_only_misses_reserve_nothing();
}

#[test]
fn demand_storage_only_requested_granules_are_writable() {
    frankenlibc_abi::malloc_abi::demand_storage_tests::only_requested_granules_are_writable();
}

#[test]
fn demand_storage_segment_refill_geometry_bounds_new_writable_pages() {
    frankenlibc_abi::malloc_abi::demand_storage_tests::segment_refill_geometry_bounds_new_writable_pages();
}

#[test]
fn demand_storage_large_segment_refills_leave_unused_payload_inaccessible() {
    let _guard = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    frankenlibc_abi::malloc_abi::demand_storage_tests::large_segment_refills_leave_unused_payload_inaccessible();
}

#[test]
fn demand_storage_concurrent_first_touch_preserves_published_values() {
    frankenlibc_abi::malloc_abi::demand_storage_tests::concurrent_first_touch_preserves_published_values();
}

#[test]
fn fallback_metadata_failure_does_not_publish_untracked_allocation() {
    const NAME: &str = "fallback_metadata_failure_does_not_publish_untracked_allocation";
    const CHILD: &str = "FRANKENLIBC_FALLBACK_METADATA_LIMIT_CHILD";
    if std::env::var_os(CHILD).is_none() {
        for operation in [
            "malloc",
            "calloc",
            "memalign",
            "aligned_alloc",
            "posix_memalign",
        ] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture"])
                .env(CHILD, operation)
                .env("FRANKENLIBC_MODE", "hardened")
                .output()
                .expect("run isolated fallback metadata regression");
            assert!(
                output.status.success(),
                "{operation} metadata child failed: {:?}\n{}\n{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
        }
        return;
    }

    let operation = std::env::var(CHILD).unwrap();
    frankenlibc_abi::malloc_abi::prewarm_host_allocator_symbols_for_test();
    let previous_depth = malloc_swap_reentry_depth_for_tests(1);
    // Debug integration binaries retain host malloc for ordinary Rust/C
    // allocation. Prime a host tcache entry before denying *new* writable
    // mappings: host malloc can still succeed while the provenance table's
    // first demand-zero permission upgrade must fail.
    let mut original = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let mut aligned_output = 0x1234usize as *mut c_void;
    let mut aligned_status = 0;
    // SAFETY: all pointers below name owned live allocations or rlimit cells.
    let (host_succeeded, candidate, candidate_errno, permission_result, permission_errno) = unsafe {
        assert_eq!(libc::getrlimit(libc::RLIMIT_DATA, &mut original), 0);
        const PROBE_LEN: usize = 64 * 1024;
        let permission_probe = libc::mmap(
            ptr::null_mut(),
            PROBE_LEN,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
            -1,
            0,
        );
        assert_ne!(permission_probe, libc::MAP_FAILED);
        let cached = libc::malloc(80);
        assert!(!cached.is_null());
        libc::free(cached);
        let limited = libc::rlimit {
            // Linux permits growth up to the hard limit when the soft limit is
            // zero. One byte avoids that exception and admits no data pages.
            rlim_cur: 1,
            rlim_max: original.rlim_max,
        };
        assert_eq!(libc::setrlimit(libc::RLIMIT_DATA, &limited), 0);
        *libc::__errno_location() = 0;
        let permission_result = libc::mprotect(
            permission_probe,
            PROBE_LEN,
            libc::PROT_READ | libc::PROT_WRITE,
        );
        let permission_errno = *libc::__errno_location();
        let host = match operation.as_str() {
            "calloc" => libc::calloc(1, 80),
            "memalign" | "aligned_alloc" | "posix_memalign" => libc::memalign(16, 80),
            _ => libc::malloc(80),
        };
        let host_succeeded = !host.is_null();
        libc::free(host);
        *libc::__errno_location() = libc::EINTR;
        let candidate = match operation.as_str() {
            "calloc" => calloc(1, 80),
            "memalign" => memalign(16, 80),
            "aligned_alloc" => aligned_alloc(16, 80),
            "posix_memalign" => {
                aligned_status = posix_memalign(&mut aligned_output, 16, 80);
                if aligned_status == 0 {
                    aligned_output
                } else {
                    ptr::null_mut()
                }
            }
            _ => malloc(80),
        };
        let candidate_errno = *libc::__errno_location();
        let restored = libc::setrlimit(libc::RLIMIT_DATA, &original);
        let unmapped = libc::munmap(permission_probe, PROBE_LEN);
        assert_eq!(restored, 0);
        assert_eq!(unmapped, 0);
        (
            host_succeeded,
            candidate,
            candidate_errno,
            permission_result,
            permission_errno,
        )
    };
    malloc_restore_reentry_depth_for_tests(previous_depth);
    let tracked = fallback_size_for_bench(candidate);
    if !candidate.is_null() {
        // The negative control returns an untracked host allocation. Reclaim
        // it directly instead of asking hardened free to accept foreign data.
        fallback_remove_sized_for_bench(candidate);
        unsafe { libc::free(candidate) };
    }
    assert_eq!(
        (permission_result, permission_errno),
        (-1, libc::ENOMEM),
        "kernel control must deny a new writable mapping before testing metadata failure"
    );
    assert!(
        host_succeeded,
        "host tcache control must allocate under the limit"
    );
    assert!(
        candidate.is_null(),
        "allocator returned a host pointer after provenance publication failed: tracked={tracked:?}"
    );
    if operation == "posix_memalign" {
        assert_eq!(aligned_status, libc::ENOMEM);
        assert_eq!(candidate_errno, libc::EINTR);
        assert_eq!(
            aligned_output, 0x1234usize as *mut c_void,
            "posix_memalign must not change the output pointer on failure"
        );
    } else {
        assert_eq!(candidate_errno, libc::ENOMEM);
    }
}

#[test]
fn fallback_realloc_metadata_failure_preserves_old_block() {
    const NAME: &str = "fallback_realloc_metadata_failure_preserves_old_block";
    const CHILD: &str = "FRANKENLIBC_REALLOC_METADATA_LIMIT_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture"])
            .env(CHILD, "1")
            .env("FRANKENLIBC_MODE", "hardened")
            .output()
            .expect("run isolated realloc metadata regression");
        assert!(
            output.status.success(),
            "realloc metadata child failed: {:?}\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
        return;
    }

    // Keep allocation-integrity keys cold: a tracked host fallback must not
    // attempt arena authentication when the mapping limit is in force. The
    // replacement's provenance publication is the failure under test.
    frankenlibc_abi::malloc_abi::prewarm_host_allocator_symbols_for_test();
    let previous_depth = malloc_swap_reentry_depth_for_tests(1);
    let mut original = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: this fresh subprocess owns these blocks and its resource limit.
    let (
        old,
        padding,
        fence,
        replacement,
        host_succeeded,
        saved_errno,
        permission_result,
        permission_errno,
    ) = unsafe {
        assert_eq!(libc::getrlimit(libc::RLIMIT_DATA, &mut original), 0);
        const PROBE_LEN: usize = 64 * 1024;
        let permission_probe = libc::mmap(
            ptr::null_mut(),
            PROBE_LEN,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
            -1,
            0,
        );
        assert_ne!(permission_probe, libc::MAP_FAILED);
        // Keep these allocations in the host arena, and retain a fence after
        // the replacement so freeing it cannot trim away its writable pages.
        assert_ne!(libc::mallopt(libc::M_MMAP_THRESHOLD, 4 * 1024 * 1024), 0);
        let old = malloc(80);
        assert!(!old.is_null());
        assert_eq!(fallback_size_for_bench(old), Some(80));
        old.cast::<u8>().write_bytes(0xa7, 80);
        let padding = libc::malloc(256 * 1024);
        assert!(!padding.is_null());
        let spare = libc::malloc(4096);
        let fence = libc::malloc(80);
        assert!(!spare.is_null() && !fence.is_null());
        // A table granule covers 128 KiB of address keys. The replacement must
        // need a different metadata granule from the already indexed old block.
        let granule = |p: *mut c_void| ((p as usize >> 4) % 262_144) / 8192;
        assert_ne!(
            granule(old),
            granule(spare),
            "host fixture did not separate metadata pages"
        );
        libc::free(spare);
        let limited = libc::rlimit {
            // Linux permits growth up to the hard limit when the soft limit is
            // zero. One byte avoids that exception and admits no data pages.
            rlim_cur: 1,
            rlim_max: original.rlim_max,
        };
        assert_eq!(libc::setrlimit(libc::RLIMIT_DATA, &limited), 0);
        *libc::__errno_location() = 0;
        let permission_result = libc::mprotect(
            permission_probe,
            PROBE_LEN,
            libc::PROT_READ | libc::PROT_WRITE,
        );
        let permission_errno = *libc::__errno_location();
        let host = libc::malloc(4096);
        let host_succeeded = !host.is_null() && granule(host) == granule(spare);
        libc::free(host);
        *libc::__errno_location() = 0;
        let replacement = realloc(old, 4096);
        let saved_errno = *libc::__errno_location();
        let restored = libc::setrlimit(libc::RLIMIT_DATA, &original);
        let unmapped = libc::munmap(permission_probe, PROBE_LEN);
        assert_eq!(restored, 0);
        assert_eq!(unmapped, 0);
        (
            old,
            padding,
            fence,
            replacement,
            host_succeeded,
            saved_errno,
            permission_result,
            permission_errno,
        )
    };
    let old_tracked = fallback_size_for_bench(old);
    let preserved = replacement.is_null() && old_tracked == Some(80)
        // SAFETY: failed realloc must leave the old allocation live.
        && unsafe { std::slice::from_raw_parts(old.cast::<u8>(), 80) }.iter().all(|b| *b == 0xa7);
    // SAFETY: after success only replacement is live; after failure old remains
    // live. Direct host cleanup makes the pre-fix negative control safe too.
    unsafe {
        let live = if replacement.is_null() {
            old
        } else {
            replacement
        };
        fallback_remove_sized_for_bench(live);
        libc::free(live);
        libc::free(padding);
        libc::free(fence);
    }
    malloc_restore_reentry_depth_for_tests(previous_depth);
    assert_eq!(
        (permission_result, permission_errno),
        (-1, libc::ENOMEM),
        "kernel control must deny a new writable mapping before testing metadata failure"
    );
    assert!(
        host_succeeded,
        "host control must reuse the retained replacement block"
    );
    assert!(
        replacement.is_null(),
        "metadata failure must not commit a moved realloc"
    );
    assert_eq!(saved_errno, libc::ENOMEM);
    assert!(
        preserved,
        "failed realloc must preserve both the old contents and provenance"
    );
}

#[test]
fn fallback_realloc_retains_contents_and_provenance_through_resize() {
    let _guard = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    frankenlibc_abi::malloc_abi::prewarm_host_allocator_symbols_for_test();
    struct ReentryDepthGuard(u32);
    impl Drop for ReentryDepthGuard {
        fn drop(&mut self) {
            malloc_restore_reentry_depth_for_tests(self.0);
        }
    }
    let _depth_guard = ReentryDepthGuard(malloc_swap_reentry_depth_for_tests(1));
    // SAFETY: forced allocator reentry selects the host fallback; each resize
    // retains ownership until the final zero-size realloc releases the block.
    unsafe {
        let initial = realloc(ptr::null_mut(), 80);
        assert!(!initial.is_null());
        assert_eq!(fallback_size_for_bench(initial), Some(80));
        initial.cast::<u8>().write_bytes(0x5b, 80);

        assert_eq!(realloc(initial, 80), initial);
        assert_eq!(realloc(initial, 16), initial);
        assert_eq!(fallback_size_for_bench(initial), Some(16));

        let grown = realloc(initial, 8192);
        assert!(!grown.is_null());
        assert!(
            std::slice::from_raw_parts(grown.cast::<u8>(), 16)
                .iter()
                .all(|byte| *byte == 0x5b)
        );
        assert_eq!(fallback_size_for_bench(grown), Some(8192));
        assert_eq!(fallback_size_for_bench(initial), None);

        assert!(realloc(grown, usize::MAX).is_null());
        assert_eq!(fallback_size_for_bench(grown), Some(8192));
        assert!(
            std::slice::from_raw_parts(grown.cast::<u8>(), 16)
                .iter()
                .all(|byte| *byte == 0x5b)
        );

        assert!(realloc(grown, 0).is_null());
        assert_eq!(fallback_size_for_bench(grown), None);
    }
}

#[test]
fn segment_class_feedback_reaches_the_runtime_without_initializing_from_malloc() {
    const CHILD: &str = "FRANKENLIBC_SEGMENT_CLASS_FEEDBACK_CHILD";
    const TEST: &str =
        "segment_class_feedback_reaches_the_runtime_without_initializing_from_malloc";
    if std::env::var_os(CHILD).is_none() {
        // Isolate the strict allocator from earlier tests that explicitly
        // initialize controllers, and prove this production target executes.
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .env("FRANKENLIBC_MODE", "strict")
            .env("FRANKENLIBC_RUNTIME_MATH", "on")
            .output()
            .expect("run isolated segment class feedback regression");
        let stdout = String::from_utf8_lossy(&child.stdout);
        let stderr = String::from_utf8_lossy(&child.stderr);
        assert!(
            child.status.success(),
            "{}\n{stdout}\n{stderr}",
            child.status
        );
        assert!(
            stdout.contains("1 passed"),
            "no regression executed: {stdout}"
        );
        return;
    }

    use frankenlibc_abi::malloc_abi::{
        malloc_runtime_kernel_ready_for_tests, malloc_size_class_telemetry_snapshot,
    };
    signal_runtime_ready_for_tests();
    assert!(!malloc_runtime_kernel_ready_for_tests());
    let before = malloc_size_class_telemetry_snapshot(false);
    assert_eq!(before.consumed_samples, 0, "strict startup built a kernel");
    for _ in 0..256 {
        let pointer = unsafe { malloc(17) };
        assert!(!pointer.is_null());
        assert!(malloc_segment_owned_for_tests(pointer));
        unsafe { free(pointer) };
    }
    let pending = malloc_size_class_telemetry_snapshot(false);
    assert!(!malloc_runtime_kernel_ready_for_tests());
    assert!(pending.selections >= before.selections + 256);
    assert!(pending.sampled_selections > before.sampled_selections);
    assert_eq!(pending.consumed_samples, 0, "malloc initialized the kernel");
    assert!(pending.pending_healthy.is_some());
    assert_eq!(pending.urgent_selections, before.urgent_selections);

    // This explicit diagnostic request, not malloc, pays for initialization.
    let initialized = malloc_size_class_telemetry_snapshot(true);
    assert!(malloc_runtime_kernel_ready_for_tests());
    assert!(initialized.consumed_samples > 0);
    assert!(initialized.pending_healthy.is_none());
    assert!(initialized.pending_urgent.is_none());
    for _ in 0..256 {
        let pointer = unsafe { calloc(1, 17) };
        assert!(!pointer.is_null());
        assert!(malloc_segment_owned_for_tests(pointer));
        assert_eq!(unsafe { pointer.cast::<u8>().read() }, 0);
        unsafe { free(pointer) };
    }
    let live = malloc_size_class_telemetry_snapshot(false);
    assert!(live.consumed_samples > initialized.consumed_samples);
    let mapping = live
        .last_consumed
        .expect("actual calloc mapping reached SOS");
    assert_eq!(mapping.requested_size, 17);
    assert_eq!(mapping.mapped_class_size, 32);
    assert!(mapping.class_membership_valid);

    // Shrinking an existing 8 KiB slot to one byte retains capacity. It is not
    // a new class selection and must not be misreported as extreme waste.
    let pointer = unsafe { malloc(8192) };
    assert!(!pointer.is_null());
    let before_shrink = malloc_size_class_telemetry_snapshot(false);
    let shrunk = unsafe { realloc(pointer, 1) };
    assert_eq!(shrunk, pointer);
    let after_shrink = malloc_size_class_telemetry_snapshot(false);
    assert_eq!(after_shrink.selections, before_shrink.selections);
    assert_eq!(
        after_shrink.urgent_selections,
        before_shrink.urgent_selections
    );
    unsafe { free(shrunk) };

    // The host-backed large path supplies no known slot class.
    let large = unsafe { malloc(128 * 1024) };
    assert!(!large.is_null());
    unsafe { free(large) };
    let before_large = malloc_size_class_telemetry_snapshot(false);
    let large = unsafe { malloc(128 * 1024) };
    assert!(!large.is_null());
    assert!(!malloc_segment_owned_for_tests(large));
    let after_large = malloc_size_class_telemetry_snapshot(false);
    assert_eq!(after_large.selections, before_large.selections);
    unsafe { free(large) };
}

#[test]
fn demand_storage_fork_child_extends_inherited_mapping_without_locks() {
    frankenlibc_abi::malloc_abi::demand_storage_tests::fork_child_extends_inherited_mapping_without_locks();
}

#[test]
fn bump_mmap_remaining_is_o1_with_10000_live_overflow_mappings() {
    const CHILD: &str = "FRANKENLIBC_BUMP_MMAP_O1_CHILD";
    const TEST: &str = "bump_mmap_remaining_is_o1_with_10000_live_overflow_mappings";
    if std::env::var_os(CHILD).is_none() {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .env("FRANKENLIBC_MODE", "strict")
            .output()
            .expect("run isolated O(1) bump_mmap_remaining child");
        let stdout = String::from_utf8_lossy(&child.stdout);
        let stderr = String::from_utf8_lossy(&child.stderr);
        assert!(
            child.status.success(),
            "child failed: {}\n{stdout}\n{stderr}",
            child.status
        );
        assert!(stdout.contains("1 passed"), "no test executed: {stdout}");
        return;
    }

    use frankenlibc_abi::malloc_abi::{
        malloc_bump_mmap_remaining_for_tests, malloc_bump_overflow_alloc_for_tests,
        malloc_bump_overflow_stats,
    };

    const LIVE_COUNT: usize = 10_000;
    const REQ_SIZE: usize = 256;
    let before = malloc_bump_overflow_stats();
    let mut ptrs = Vec::with_capacity(LIVE_COUNT);
    for _ in 0..LIVE_COUNT {
        // SAFETY: test hook allocates an overflow mapping freed below.
        let p = unsafe { malloc_bump_overflow_alloc_for_tests(REQ_SIZE, 32) };
        assert!(!p.is_null(), "overflow mapping allocation failed");
        ptrs.push(p);
    }
    let after_alloc = malloc_bump_overflow_stats();
    assert!(
        after_alloc.live_mappings >= before.live_mappings + LIVE_COUNT,
        "expected >= {LIVE_COUNT} live overflow mappings, got {after_alloc:?}"
    );

    // Warm one lookup and verify exact interior remaining bytes across sample indices.
    for &idx in &[0usize, 1, 137, 4999, LIVE_COUNT - 1] {
        let base = ptrs[idx] as usize;
        assert_eq!(malloc_bump_mmap_remaining_for_tests(base), Some(REQ_SIZE));
        assert_eq!(
            malloc_bump_mmap_remaining_for_tests(base + 123),
            Some(REQ_SIZE - 123)
        );
        assert_eq!(
            malloc_bump_mmap_remaining_for_tests(base + REQ_SIZE - 1),
            Some(1)
        );
        assert_eq!(malloc_bump_mmap_remaining_for_tests(base + REQ_SIZE), None);
    }

    // Measure 10,000 interior-pointer lookups across all 10,000 live mappings.
    let start = std::time::Instant::now();
    let mut checksum = 0usize;
    for (i, &p) in ptrs.iter().enumerate() {
        let off = i % REQ_SIZE;
        let rem = malloc_bump_mmap_remaining_for_tests((p as usize) + off)
            .expect("live overflow interior pointer must resolve");
        assert_eq!(rem, REQ_SIZE - off);
        checksum = checksum.wrapping_add(rem);
    }
    let elapsed_ns = start.elapsed().as_nanos();
    let ns_per_lookup = elapsed_ns as f64 / LIVE_COUNT as f64;
    eprintln!(
        "bump_mmap_remaining(10k live): {ns_per_lookup:.1} ns/lookup (total={}ms, checksum={checksum})",
        elapsed_ns / 1_000_000
    );
    // In debug builds with assertions and unoptimized code, O(1) lookup is ~500-2000 ns
    // vs >25,000,000 ns for the old O(131K) linear scan; release builds run < 200 ns.
    let budget_ns = if cfg!(debug_assertions) {
        20_000.0
    } else {
        200.0
    };
    assert!(
        ns_per_lookup < budget_ns,
        "bump_mmap_remaining regressed: {ns_per_lookup:.1} ns/lookup >= {budget_ns} ns"
    );

    for p in ptrs {
        // SAFETY: each pointer came from `malloc_bump_overflow_alloc_for_tests`.
        unsafe { free(p) };
    }
    let after_free = malloc_bump_overflow_stats();
    assert_eq!(
        after_free.live_mappings, before.live_mappings,
        "all 10,000 overflow mappings must be reclaimed: {after_free:?}"
    );
}

#[test]
fn hardened_arena_uses_zero_host_backing_superblocks_and_large_mmap() {
    const CHILD: &str = "FRANKENLIBC_UNIFIED_ALLOC_HARDENED_CHILD";
    const TEST: &str = "hardened_arena_uses_zero_host_backing_superblocks_and_large_mmap";
    if std::env::var_os(CHILD).is_none() {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .env("FRANKENLIBC_MODE", "hardened")
            .output()
            .expect("run isolated hardened unified-allocator child");
        let stdout = String::from_utf8_lossy(&child.stdout);
        let stderr = String::from_utf8_lossy(&child.stderr);
        assert!(
            child.status.success(),
            "child failed: {}\n{stdout}\n{stderr}",
            child.status
        );
        assert!(stdout.contains("1 passed"), "no test executed: {stdout}");
        return;
    }

    use frankenlibc_abi::malloc_abi::malloc_unified_allocator_telemetry;
    signal_runtime_ready_for_tests();

    // Exercise all small size classes, alignments (including > 4096), large blocks, calloc, realloc.
    let mut ptrs = Vec::new();
    for size in [
        1usize, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 4096, 8192,
        16384, 24576, 32000, 65536, 262144,
    ] {
        // SAFETY: standard malloc + write + calloc + realloc contract.
        let p = unsafe { malloc(size) };
        assert!(!p.is_null(), "hardened malloc({size}) failed");
        unsafe { std::ptr::write_bytes(p.cast::<u8>(), 0xA5, size) };
        ptrs.push((p, size));
    }

    // Aligned allocations across small superblock classes AND >4096 large mmap trim path.
    for &align in &[32usize, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 65536] {
        let mut out: *mut c_void = std::ptr::null_mut();
        let rc = unsafe { posix_memalign(&mut out, align, 128) };
        assert_eq!(rc, 0, "posix_memalign({align}, 128) failed");
        assert!(!out.is_null());
        assert_eq!((out as usize) % align, 0, "misaligned for {align}");
        unsafe { std::ptr::write_bytes(out.cast::<u8>(), 0x5A, 128) };
        unsafe { free(out) };
    }

    // Exercise realloc shrink, grow, and OOM-preserves-old-block.
    let p_r = unsafe { malloc(128) };
    assert!(!p_r.is_null());
    unsafe { std::ptr::write_bytes(p_r.cast::<u8>(), 0x3C, 128) };
    let p_oom = unsafe { realloc(p_r, usize::MAX / 2) };
    assert!(p_oom.is_null());
    assert!(
        unsafe { std::slice::from_raw_parts(p_r.cast::<u8>(), 128) }
            .iter()
            .all(|&b| b == 0x3C)
    );
    let p_grow = unsafe { realloc(p_r, 4096) };
    assert!(!p_grow.is_null());
    assert!(
        unsafe { std::slice::from_raw_parts(p_grow.cast::<u8>(), 128) }
            .iter()
            .all(|&b| b == 0x3C)
    );
    unsafe { free(p_grow) };

    // Free all allocations + churn past quarantine to trigger superblock & large deallocs.
    for (p, _) in ptrs {
        unsafe { free(p) };
    }
    for _ in 0..4096 {
        let p = unsafe { malloc(64) };
        assert!(!p.is_null());
        unsafe { free(p) };
    }

    // Fork child must allocate/free from inherited superblocks without deadlock.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        for _ in 0..64 {
            let p = unsafe { malloc(96) };
            if p.is_null() {
                unsafe { libc::_exit(2) };
            }
            unsafe { std::ptr::write_bytes(p.cast::<u8>(), 0x77, 96) };
            unsafe { free(p) };
        }
        unsafe { libc::_exit(0) };
    }
    let mut status: i32 = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);

    let stats = malloc_unified_allocator_telemetry();
    eprintln!("hardened unified allocator telemetry: {stats:?}");
    assert_eq!(
        stats.arena_host_backing_calls, 0,
        "hardened AllocationArena must make ZERO calls to host memalign/free"
    );
    assert!(
        stats.arena_superblock_allocs > 0,
        "hardened small allocations must execute native 2 MiB superblock path"
    );
    assert!(
        stats.arena_superblocks_mapped > 0,
        "at least one 2 MiB superblock must be mapped"
    );
    assert!(
        stats.arena_large_mmap_allocs > 0,
        "large/over-aligned allocations must execute native LargeAllocator mmap path"
    );
}

#[test]
fn hardened_copy_checks_both_fallback_bounds() -> Result<(), Box<dyn std::error::Error>> {
    use frankenlibc_abi::string_abi::memcpy;

    const TEST: &str = "hardened_copy_checks_both_fallback_bounds";
    if std::env::var_os("FLC_COPY_BOUNDS_CHILD").is_none() {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", TEST, "--nocapture"])
            .env("FLC_COPY_BOUNDS_CHILD", "1")
            .env("FRANKENLIBC_MODE", "hardened")
            .output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed; 0 failed"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return Ok(());
    }

    signal_runtime_ready_for_tests();
    const CHUNK: usize = 1 << 16;
    let mut storage = vec![0_u8; CHUNK * 3];
    let padding = storage.as_ptr().align_offset(CHUNK);
    let (_, aligned) = storage.split_at_mut(padding);
    // Exercise the right-only hit in the next chunk before publishing any
    // entry in the destination chunk. Published filter bits persist on free.
    for offset in [CHUNK, 64] {
        let (left, right) = aligned.split_at_mut(offset);
        let output = left.first_chunk_mut::<16>().ok_or("short destination")?;
        let input = right.first_chunk_mut::<16>().ok_or("short source")?;
        input.fill(0xaa);
        for (dst_bound, src_bound, expected) in [
            (None, None, 16),
            (None, Some(7), 7),
            (Some(9), None, 9),
            (Some(5), Some(11), 5),
            (Some(13), Some(3), 3),
        ] {
            output.fill(0x55);
            let dst = output.as_mut_ptr().cast::<c_void>();
            let src = input.as_mut_ptr().cast::<c_void>();
            for (p, bound) in [(dst, dst_bound), (src, src_bound)] {
                if let Some(size) = bound {
                    fallback_insert_sized_for_bench(p, size);
                }
                assert_eq!(malloc_known_remaining_for_tests(p), bound);
            }
            // SAFETY: both full regions remain valid and disjoint. Only the
            // registered logical extents are smaller than the copy request.
            let returned = unsafe { memcpy(dst, src, 16) };
            assert_eq!(returned, dst);
            for (p, bound) in [(dst, dst_bound), (src, src_bound)] {
                if bound.is_some() {
                    assert_eq!(fallback_remove_sized_for_bench(p), bound);
                }
            }
            let wanted: [u8; 16] = std::array::from_fn(|i| if i < expected { 0xaa } else { 0x55 });
            assert_eq!(
                *output, wanted,
                "offset={offset} dst={dst_bound:?} src={src_bound:?}"
            );
        }
    }
    Ok(())
}
