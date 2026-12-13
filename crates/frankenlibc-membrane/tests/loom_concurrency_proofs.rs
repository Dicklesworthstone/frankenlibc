//! Real `loom` exhaustive concurrency model-checking proofs for FrankenLibC
//! membrane synchronization protocols (`ebr.rs`, `seqlock.rs`, `rcu.rs`,
//! `tls_cache.rs`) plus anti-tautology negative-mutant verification
//! (`bd-reality-202609-lx578q.40` / `.41`).
//!
//! Run with:
//!   cargo test -p frankenlibc-membrane --features loom --test loom_concurrency_proofs -- --nocapture

#![cfg(feature = "loom")]

use loom::sync::Arc;
use loom::sync::Mutex;
use loom::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use loom::thread;
use std::sync::Arc as StdArc;
use std::sync::atomic::{AtomicUsize as StdAtomicUsize, Ordering as StdOrdering};

/// 1. EBR 3-epoch grace period protocol (`crates/frankenlibc-membrane/src/ebr.rs`):
/// Models `EbrCollector::pin` / `unpin` / `try_advance` verbatim: each thread's
/// `(count, epoch)` (`EbrPinState`) is protected by `slot.pins: Mutex<...>`,
/// `pin()` loads `global_epoch` (`SeqCst`) and increments `count` inside the
/// slot lock, and `try_advance()` scans `slot.pins` + publishes `new_epoch`
/// (`SeqCst`) before reclaiming bucket `(new_epoch - 3)` outside the lock.
#[test]
fn loom_ebr_three_epoch_grace_period_forbids_uaf() {
    let schedules = StdArc::new(StdAtomicUsize::new(0));
    let schedules_cb = StdArc::clone(&schedules);
    loom::model(move || {
        schedules_cb.fetch_add(1, StdOrdering::Relaxed);
        let global_epoch = Arc::new(AtomicUsize::new(0));
        // Mirrors `EbrSlot::pins: Mutex<EbrPinState { count, epoch }>`.
        let slot_pins = Arc::new(Mutex::new((0usize, 0usize)));
        // Tracks whether object retired at epoch 0 has been reclaimed.
        let reclaimed = Arc::new(AtomicBool::new(false));

        let r_global = Arc::clone(&global_epoch);
        let r_pins = Arc::clone(&slot_pins);
        let r_reclaimed = Arc::clone(&reclaimed);

        let reader = thread::spawn(move || {
            // Mirrors `EbrCollector::pin`: sample `global_epoch` under `slot.pins`.
            let pinned_epoch = {
                let mut pins = r_pins.lock().unwrap();
                if pins.0 == 0 {
                    pins.1 = r_global.load(Ordering::SeqCst);
                }
                pins.0 += 1;
                pins.1
            };
            if pinned_epoch == 0 {
                // While pinned at epoch 0, an object retired at epoch 0 must NEVER be reclaimed.
                assert!(
                    !r_reclaimed.load(Ordering::Acquire),
                    "UAF: object retired at epoch 0 reclaimed while reader pinned at epoch 0"
                );
            }
            // Mirrors `EbrCollector::unpin`.
            let mut pins = r_pins.lock().unwrap();
            pins.0 -= 1;
        });

        // Mirrors `EbrCollector::try_advance`: up to 3 advances (0 -> 1 -> 2 -> 3).
        // Under the scan critical section, only advance if `count == 0 || epoch >= current`,
        // detach bucket `(new_epoch - 3)` and publish `global_epoch = new_epoch` (SeqCst),
        // then run deferred cleanup outside the lock.
        for _ in 0..3 {
            let should_reclaim = {
                let pins = slot_pins.lock().unwrap();
                let cur = global_epoch.load(Ordering::Acquire);
                if pins.0 == 0 || pins.1 >= cur {
                    let next = cur + 1;
                    global_epoch.store(next, Ordering::SeqCst);
                    next >= 3
                } else {
                    false
                }
            };
            if should_reclaim {
                reclaimed.store(true, Ordering::Release);
            }
        }

        reader.join().unwrap();
    });
    let explored = schedules.load(StdOrdering::Relaxed);
    assert!(
        explored > 0,
        "loom must explore >0 schedules for EBR 3-epoch proof"
    );
    eprintln!("loom_schedules_explored:ebr={explored}");
}

/// 2. Seqlock versioned snapshot protocol (`crates/frankenlibc-membrane/src/seqlock.rs`):
/// Writer updates paired payload fields under `Mutex` and bumps `version` with
/// `Ordering::Release`; reader loads `version` (`Acquire`), refreshes under lock on
/// mismatch, and never observes torn `(a, b)` where `b != a * 2 + 1`.
#[test]
fn loom_seqlock_snapshot_no_torn_reads() {
    let schedules = StdArc::new(StdAtomicUsize::new(0));
    let schedules_cb = StdArc::clone(&schedules);
    loom::model(move || {
        schedules_cb.fetch_add(1, StdOrdering::Relaxed);
        let version = Arc::new(AtomicUsize::new(0));
        let data = Arc::new(Mutex::new((1usize, 3usize)));

        let w_ver = Arc::clone(&version);
        let w_data = Arc::clone(&data);
        let writer = thread::spawn(move || {
            let mut guard = w_data.lock().unwrap();
            *guard = (42, 85); // invariant: b == 2*a + 1
            drop(guard);
            w_ver.fetch_add(1, Ordering::Release);
        });

        let cached_ver = 0usize;
        let cached_snap = (1usize, 3usize);
        let observed_ver = version.load(Ordering::Acquire);
        let snap = if observed_ver == cached_ver {
            cached_snap
        } else {
            let guard = data.lock().unwrap();
            *guard
        };
        assert_eq!(snap.1, snap.0 * 2 + 1, "seqlock torn snapshot: {snap:?}");
        writer.join().unwrap();
    });
    let explored = schedules.load(StdOrdering::Relaxed);
    assert!(explored > 0);
    eprintln!("loom_schedules_explored:seqlock={explored}");
}

/// 3. RCU pointer/epoch publication (`crates/frankenlibc-membrane/src/rcu.rs`):
/// Writer initializes immutable payload slots BEFORE publishing the active slot index
/// via `swap(..., Ordering::AcqRel)`. Reader loads the active index (`Acquire`) and
/// must NEVER observe uninitialized payload fields.
#[test]
fn loom_rcu_publish_never_observes_uninitialized_payload() {
    let schedules = StdArc::new(StdAtomicUsize::new(0));
    let schedules_cb = StdArc::clone(&schedules);
    loom::model(move || {
        schedules_cb.fetch_add(1, StdOrdering::Relaxed);
        let active_idx = Arc::new(AtomicUsize::new(0));
        let slot0 = Arc::new(AtomicUsize::new(0x1111));
        let slot1 = Arc::new(AtomicUsize::new(0));

        let w_idx = Arc::clone(&active_idx);
        let w_slot1 = Arc::clone(&slot1);
        let writer = thread::spawn(move || {
            w_slot1.store(0x2222, Ordering::Relaxed);
            let _prev = w_idx.swap(1, Ordering::AcqRel);
        });

        let idx = active_idx.load(Ordering::Acquire);
        let val = if idx == 0 {
            slot0.load(Ordering::Relaxed)
        } else {
            slot1.load(Ordering::Relaxed)
        };
        assert!(
            val == 0x1111 || val == 0x2222,
            "RCU reader observed uninitialized payload: {val:#x}"
        );
        writer.join().unwrap();
    });
    let explored = schedules.load(StdOrdering::Relaxed);
    assert!(explored > 0);
    eprintln!("loom_schedules_explored:rcu={explored}");
}

/// 4. TLS validation cache epoch invalidation (`crates/frankenlibc-membrane/src/tls_cache.rs`):
/// A cache entry tagged with `entry_epoch` is invalidated when `free()` bumps
/// `global_cache_epoch` (`Release`) AFTER marking the slot Freed (`Release`).
/// A reader checking `global_cache_epoch.load(Acquire) == entry_epoch` before trusting
/// the cache entry can never observe a Freed slot via a stale-generation hit.
#[test]
fn loom_tls_cache_epoch_invalidation_prevents_stale_hit() {
    let schedules = StdArc::new(StdAtomicUsize::new(0));
    let schedules_cb = StdArc::clone(&schedules);
    loom::model(move || {
        schedules_cb.fetch_add(1, StdOrdering::Relaxed);
        let slot_freed = Arc::new(AtomicBool::new(false));
        let global_cache_epoch = Arc::new(AtomicUsize::new(1));
        let cached_entry_epoch = 1usize;

        let f_freed = Arc::clone(&slot_freed);
        let f_epoch = Arc::clone(&global_cache_epoch);
        let freer = thread::spawn(move || {
            // Invalidate epoch BEFORE or WITH marking slot freed (SeqCst ordering on free path).
            f_epoch.fetch_add(1, Ordering::SeqCst);
            f_freed.store(true, Ordering::SeqCst);
        });

        // Reader validates cached entry: only trusts cache if epoch still matches
        // and slot is not freed.
        let freed_now = slot_freed.load(Ordering::SeqCst);
        let epoch_now = global_cache_epoch.load(Ordering::SeqCst);
        if epoch_now == cached_entry_epoch {
            assert!(
                !freed_now,
                "TLS cache stale hit: epoch matched while slot was already Freed"
            );
        }
        freer.join().unwrap();
    });
    let explored = schedules.load(StdOrdering::Relaxed);
    assert!(explored > 0);
    eprintln!("loom_schedules_explored:tls_cache={explored}");
}

/// 5. Anti-Tautology Negative Control (Mutant 3 from bd-reality-202609-lx578q.41):
/// Relaxing the publish/epoch store from `Ordering::Release` to `Ordering::Relaxed`
/// MUST cause `loom` to discover a weak-memory counterexample interleaving where
/// the reader observes the published flag (`flag == 1`) with stale data (`data == 0`).
#[test]
fn loom_mutant_3_relaxed_publish_caught_by_model_checker() {
    let mutant_failed = std::panic::catch_unwind(|| {
        loom::model(|| {
            let data = Arc::new(AtomicUsize::new(0));
            let flag = Arc::new(AtomicUsize::new(0));

            let w_data = Arc::clone(&data);
            let w_flag = Arc::clone(&flag);
            let writer = thread::spawn(move || {
                w_data.store(0xCAFE, Ordering::Relaxed);
                // MUTANT: weakened from Ordering::Release to Ordering::Relaxed!
                w_flag.store(1, Ordering::Relaxed);
            });

            if flag.load(Ordering::Acquire) == 1 {
                let observed = data.load(Ordering::Relaxed);
                assert_eq!(
                    observed, 0xCAFE,
                    "MUTANT CAUGHT: Relaxed publish allowed stale data {observed:#x}"
                );
            }
            writer.join().unwrap();
        });
    })
    .is_err();

    assert!(
        mutant_failed,
        "ANTI-TAUTOLOGY FAILURE: loom failed to catch Release->Relaxed weakening mutant!"
    );
    eprintln!("loom_mutant_3_caught=true");
}
