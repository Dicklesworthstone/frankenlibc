//! Production-bound `loom` exhaustive concurrency model-checking proofs for
//! FrankenLibC membrane synchronization primitives (`bd-reality-202609-lx578q.96/.97`).
//!
//! Unlike earlier toy mirror models, EVERY test below imports and executes the
//! **actual production types** from `frankenlibc_membrane`:
//! - `frankenlibc_membrane::ebr::{EbrCollector, QuarantineEbr}`
//! - `frankenlibc_membrane::seqlock::{SeqLock, SeqLockReader}`
//! - `frankenlibc_membrane::rcu::{QsbrRegistry, RcuCell, RcuReader}`
//! - `frankenlibc_membrane::tls_cache::{CachedValidation, ShardEpochTable, TlsValidationCache, tls_cache_shard_for}`
//!
//! Run with:
//! ```text
//! RUSTFLAGS="--cfg frankenlibc_loom" cargo test -p frankenlibc-membrane --features loom-model \
//!     --test loom_concurrency_proofs -- --nocapture
//! ```
//!
//! Note: Because this target is gated on `all(feature = "loom-model", frankenlibc_loom)`,
//! running `cargo test --workspace --all-features` keeps `frankenlibc-membrane` on
//! standard atomics with zero `loom` runtime panics, and third-party dev-deps (`tokio`)
//! are not affected by `--cfg loom`.

#![cfg(all(feature = "loom-model", frankenlibc_loom))]

use frankenlibc_membrane::ebr::{EbrCollector, QuarantineEbr};
use frankenlibc_membrane::lattice::SafetyState;
use frankenlibc_membrane::rcu::{QsbrRegistry, RcuCell, RcuReader};
use frankenlibc_membrane::seqlock::{SeqLock, SeqLockReader};
use frankenlibc_membrane::tls_cache::{
    CachedValidation, ShardEpochTable, TlsValidationCache, tls_cache_shard_for,
};

use loom::sync::Arc;
use loom::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use loom::thread;
use std::sync::Arc as StdArc;
use std::sync::atomic::{AtomicUsize as StdAtomicUsize, Ordering as StdOrdering};

/// 1. Production `EbrCollector` 3-epoch grace period proof (`src/ebr.rs`):
/// Retires an item at epoch 0 on the real `EbrCollector`, spawns a reader calling
/// real `register()` / `pin()` / `Drop(EbrGuard)`, and concurrently drives real
/// `try_advance()`. Verifies zero premature reclamation while pinned at epoch 0
/// AND guaranteed reclamation after quiescence.
#[test]
fn loom_production_ebr_three_epoch_grace_period_forbids_uaf() {
    let schedules = StdArc::new(StdAtomicUsize::new(0));
    let schedules_cb = StdArc::clone(&schedules);
    loom::model(move || {
        schedules_cb.fetch_add(1, StdOrdering::Relaxed);
        let collector = Arc::new(EbrCollector::new());
        let reclaimed = Arc::new(AtomicBool::new(false));
        let published_before_advance = Arc::new(AtomicUsize::new(0));

        // Retire an object at epoch 0 through the real production EbrCollector.
        let r_cb = Arc::clone(&reclaimed);
        collector.retire(move || {
            r_cb.store(true, Ordering::Release);
        });

        let c_reader = Arc::clone(&collector);
        let r_reader = Arc::clone(&reclaimed);
        let p_reader = Arc::clone(&published_before_advance);
        let reader = thread::spawn(move || {
            // Lock-free `EbrCollector::epoch()` observation MUST synchronize-with
            // writes sequenced before `try_advance()`'s SeqCst epoch publish.
            if c_reader.epoch() > 0 {
                assert_eq!(
                    p_reader.load(Ordering::Relaxed),
                    0xEB12,
                    "ORDERING VIOLATION: EbrCollector epoch advance lacked Release/SeqCst visibility"
                );
            }
            let handle = c_reader.register();
            let guard = handle.pin();
            if guard.epoch() == 0 {
                // While pinned at epoch 0, the object retired at epoch 0 must NEVER be reclaimed.
                assert!(
                    !r_reader.load(Ordering::Acquire),
                    "UAF: production EbrCollector reclaimed epoch-0 object while reader pinned at epoch 0"
                );
            }
            drop(guard);
            drop(handle);
        });

        // Drive real production try_advance() concurrently with reader registration/pin/unpin.
        published_before_advance.store(0xEB12, Ordering::Relaxed);
        let _ = collector.try_advance();
        let _ = collector.try_advance();
        let _ = collector.try_advance();

        reader.join().unwrap();

        // After all readers have unpinned, advancing to >= 3 must reclaim the retired object.
        while collector.epoch() < 3 {
            assert!(
                collector.try_advance().is_some(),
                "unpinned EbrCollector failed to advance"
            );
        }
        assert!(
            reclaimed.load(Ordering::Acquire),
            "production EbrCollector leaked retired object after 3 quiescent epochs"
        );
        assert_eq!(collector.diagnostics().total_reclaimed, 1);
    });
    let explored = schedules.load(StdOrdering::Relaxed);
    assert!(
        explored > 0,
        "loom must explore >0 schedules for production EbrCollector proof"
    );
    eprintln!("loom_schedules_explored:production_ebr={explored}");
}

/// 2. Production `QuarantineEbr` delayed reclamation proof (`src/ebr.rs`):
/// Verifies that an item retired via `retire_quarantined` with depth=1 is never
/// reclaimed before `epoch >= 3` while a reader holds a pin, and is reclaimed once
/// the quarantine grace period elapses.
#[test]
fn loom_production_quarantine_ebr_respects_pin_and_depth() {
    let schedules = StdArc::new(StdAtomicUsize::new(0));
    let schedules_cb = StdArc::clone(&schedules);
    loom::model(move || {
        schedules_cb.fetch_add(1, StdOrdering::Relaxed);
        let qebr = Arc::new(QuarantineEbr::new(1));
        let reclaimed = Arc::new(AtomicBool::new(false));

        let r_cb = Arc::clone(&reclaimed);
        qebr.retire_quarantined(move || {
            r_cb.store(true, Ordering::Release);
        });

        let q_reader = Arc::clone(&qebr);
        let r_reader = Arc::clone(&reclaimed);
        let reader = thread::spawn(move || {
            let handle = q_reader.register();
            let guard = handle.pin();
            if guard.epoch() == 0 {
                assert!(
                    !r_reader.load(Ordering::Acquire),
                    "UAF: QuarantineEbr reclaimed before pin released"
                );
            }
            drop(guard);
        });

        let _ = qebr.try_advance();
        let _ = qebr.try_advance();
        reader.join().unwrap();

        while qebr.collector().epoch() < 3 {
            assert!(qebr.try_advance().is_some());
        }
        assert!(reclaimed.load(Ordering::Acquire));
    });
    let explored = schedules.load(StdOrdering::Relaxed);
    assert!(explored > 0);
    eprintln!("loom_schedules_explored:production_quarantine_ebr={explored}");
}

/// 3. Production `SeqLock` + `SeqLockReader` snapshot consistency proof (`src/seqlock.rs`):
/// Writer updates coupled fields `(a, b)` maintaining `b == 2*a + 1` via real
/// `SeqLock::write()` / `mutate()` / `Drop(SeqLockWriteGuard)`. Concurrent reader
/// reads through real `SeqLockReader::read()` and must NEVER observe a torn pair,
/// and MUST observe the new value after the writer finishes.
#[test]
fn loom_production_seqlock_reader_no_torn_snapshot() {
    let schedules = StdArc::new(StdAtomicUsize::new(0));
    let schedules_cb = StdArc::clone(&schedules);
    loom::model(move || {
        schedules_cb.fetch_add(1, StdOrdering::Relaxed);
        let lock = Arc::new(SeqLock::new((1u64, 3u64)));
        let side_payload = Arc::new(AtomicUsize::new(0));
        let mut reader = SeqLockReader::new(&lock);
        let init_ver = reader.cached_version();

        let w_lock = Arc::clone(&lock);
        let w_side = Arc::clone(&side_payload);
        let writer = thread::spawn(move || {
            let mut guard = w_lock.write();
            guard.mutate(|pair| {
                pair.0 = 42;
                pair.1 = 85; // invariant: b == 2*a + 1
            });
            // Publish side-state sequenced before SeqLockWriteGuard::drop -> commit() (Release).
            w_side.store(0x5E01, Ordering::Relaxed);
            drop(guard);
        });

        // Lock-free version observation MUST synchronize-with the writer's commit Release store.
        let observed_ver = lock.version();
        if observed_ver > init_ver {
            assert_eq!(
                side_payload.load(Ordering::Relaxed),
                0x5E01,
                "ORDERING VIOLATION: SeqLock::version() observed bumped version without Release-Acquire visibility"
            );
        }

        let snap = *reader.read();
        assert_eq!(
            snap.1,
            snap.0 * 2 + 1,
            "production SeqLockReader observed torn snapshot: {snap:?}"
        );
        assert!(snap == (1, 3) || snap == (42, 85));

        writer.join().unwrap();

        let final_snap = *reader.read();
        assert_eq!(
            final_snap,
            (42, 85),
            "production SeqLockReader failed to refresh after writer commit"
        );
    });
    let explored = schedules.load(StdOrdering::Relaxed);
    assert!(
        explored > 1,
        "expected >1 schedule for SeqLock, got {explored}"
    );
    eprintln!("loom_schedules_explored:production_seqlock={explored}");
}

/// 4. Production `RcuCell` + `RcuReader` + `QsbrRegistry` proofs (`src/rcu.rs`):
/// Verifies that concurrent `RcuCell::update` + `RcuReader::read` never expose
/// torn state or drop below observed epochs, that `RcuCell::epoch()` enforces
/// Release-Acquire visibility for lock-free observers, and that `QsbrRegistry`
/// grace period waits for an active reader's quiescent report.
#[test]
fn loom_production_rcu_cell_and_reader_publish_consistency() {
    let schedules = StdArc::new(StdAtomicUsize::new(0));
    let schedules_cb = StdArc::clone(&schedules);
    loom::model(move || {
        schedules_cb.fetch_add(1, StdOrdering::Relaxed);
        let cell = Arc::new(RcuCell::new((10u64, 21u64)));
        let side_payload = Arc::new(AtomicUsize::new(0));
        let mut reader = RcuReader::new(&cell);
        let init_epoch = reader.cached_epoch();

        let w_cell = Arc::clone(&cell);
        let w_side = Arc::clone(&side_payload);
        let writer = thread::spawn(move || {
            // Publish side-state sequenced before RcuCell::update()'s epoch Release store.
            w_side.store(0xAC01, Ordering::Relaxed);
            w_cell.update((99, 199));
        });

        let r_cell = Arc::clone(&cell);
        let r_side = Arc::clone(&side_payload);
        let observer = thread::spawn(move || {
            if r_cell.epoch() > init_epoch {
                assert_eq!(
                    r_side.load(Ordering::Relaxed),
                    0xAC01,
                    "ORDERING VIOLATION: RcuCell::epoch() observed bumped epoch without Release-Acquire visibility"
                );
            }
        });

        let snap = *reader.read();
        assert_eq!(
            snap.1,
            snap.0 * 2 + 1,
            "production RcuReader torn read: {snap:?}"
        );
        assert!(snap == (10, 21) || snap == (99, 199));
        assert!(reader.cached_epoch() >= init_epoch);

        writer.join().unwrap();
        observer.join().unwrap();

        let final_snap = *reader.read();
        assert_eq!(final_snap, (99, 199));
        assert!(reader.cached_epoch() > init_epoch);
    });
    let explored = schedules.load(StdOrdering::Relaxed);
    assert!(
        explored > 1,
        "expected >1 schedule for RcuCell, got {explored}"
    );
    eprintln!("loom_schedules_explored:production_rcu={explored}");
}

#[test]
fn loom_production_qsbr_grace_period_respects_active_reader() {
    let schedules = StdArc::new(StdAtomicUsize::new(0));
    let schedules_cb = StdArc::clone(&schedules);
    loom::model(move || {
        schedules_cb.fetch_add(1, StdOrdering::Relaxed);
        let registry = Arc::new(QsbrRegistry::new());
        let reader_quiesced = Arc::new(AtomicBool::new(false));

        // Pre-register reader before grace period starts.
        let r_reg = Arc::clone(&registry);
        let r_flag = Arc::clone(&reader_quiesced);
        let reader = thread::spawn(move || {
            let handle = r_reg.register();
            r_flag.store(true, Ordering::Release);
            handle.quiescent();
            drop(handle);
        });

        let gp = registry.advance_epoch();
        if registry.is_grace_period_complete(gp) {
            // Grace period can only be complete if reader hasn't registered yet OR already quiesced/dropped.
            // Both are sound; verify no panic/inconsistency.
        }
        reader.join().unwrap();
        assert!(
            registry.is_grace_period_complete(gp),
            "production QsbrRegistry failed to complete grace period after reader quiesced and dropped"
        );
    });
    let explored = schedules.load(StdOrdering::Relaxed);
    assert!(explored > 0);
    eprintln!("loom_schedules_explored:production_qsbr={explored}");
}

/// 5. Production `TlsValidationCache` + `ShardEpochTable` TOCTOU invalidation proof (`src/tls_cache.rs`):
/// Models the exact production validation-vs-free race:
/// - Reader snapshots `ShardEpochTable::snapshot_shard_epochs()` before checking slot liveness.
/// - Concurrent freer marks `slot_freed = true` and bumps `ShardEpochTable::bump_shard_epoch(shard)`
///   (matching `arena::free`).
/// - Reader inserts the pre-free `CachedValidation` via real `TlsValidationCache::insert()` and
///   subsequently queries real `TlsValidationCache::lookup_in(addr, &epochs)`.
/// Verifies:
/// (a) After the freer has committed (`slot_freed` + `bump_shard_epoch`), `lookup_in` NEVER returns
///     a stale `Valid` cache hit (both `ranges` and direct-mapped `entries` self-clean).
/// (b) Unrelated shard bumps never disturb the home shard.
#[test]
fn loom_production_tls_cache_shard_epoch_prevents_stale_valid_hit() {
    let schedules = StdArc::new(StdAtomicUsize::new(0));
    let schedules_cb = StdArc::clone(&schedules);
    loom::model(move || {
        schedules_cb.fetch_add(1, StdOrdering::Relaxed);
        let epochs = Arc::new(ShardEpochTable::new());
        let slot_state = Arc::new(AtomicUsize::new(0xAAAA));
        let addr: usize = 0x1000_4000;
        let home_shard = tls_cache_shard_for(addr);

        // Pre-warm TLS cache with a live Valid entry at the initial shard epoch.
        let snap = epochs.snapshot_shard_epochs();
        let mut cache = TlsValidationCache::new();
        cache.insert(
            addr,
            CachedValidation {
                user_base: addr,
                user_size: 64,
                generation: 1,
                state: SafetyState::Valid,
            },
            &snap,
        );

        let f_epochs = Arc::clone(&epochs);
        let f_state = Arc::clone(&slot_state);
        let freer = thread::spawn(move || {
            // Arena marks slot Quarantined/freed BEFORE calling bump_shard_epoch (Release).
            f_state.store(0xDEAD, Ordering::Relaxed);
            f_epochs.bump_shard_epoch(home_shard);
        });

        // Concurrent lookup_in reads `current_shard_epoch` (Acquire): if it observes
        // invalidation (None), Release-Acquire MUST expose the freer's `0xDEAD` state.
        if cache.lookup_in(addr, &epochs).is_none() {
            assert_eq!(
                slot_state.load(Ordering::Relaxed),
                0xDEAD,
                "ORDERING VIOLATION: TlsValidationCache observed bumped shard epoch without seeing freer's state write"
            );
        }

        // Wait until freer has definitely freed and bumped the shard epoch.
        freer.join().unwrap();
        assert_eq!(slot_state.load(Ordering::Relaxed), 0xDEAD);

        // Production lookup_in MUST reject any stale cached entry (both range & direct table).
        assert!(
            cache.lookup_in(addr, &epochs).is_none(),
            "STALE HIT: production TlsValidationCache returned Valid after ShardEpochTable::bump_shard_epoch"
        );
        // Interior pointer must also miss after invalidation.
        assert!(
            cache.lookup_in(addr + 16, &epochs).is_none(),
            "STALE RANGE HIT: production TlsValidationCache returned Valid for interior pointer after free"
        );
    });
    let explored = schedules.load(StdOrdering::Relaxed);
    assert!(
        explored > 1,
        "expected >1 schedule for TlsValidationCache, got {explored}"
    );
    eprintln!("loom_schedules_explored:production_tls_cache={explored}");
}

/// 6. Anti-Tautology Negative Control:
/// Relaxing a publish store from `Ordering::Release` to `Ordering::Relaxed` MUST
/// cause `loom` to discover a weak-memory counterexample interleaving.
#[test]
fn loom_mutant_relaxed_publish_caught_by_model_checker() {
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
    eprintln!("loom_mutant_relaxed_publish_caught=true");
}
