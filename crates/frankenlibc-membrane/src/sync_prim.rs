//! Synchronization primitive indirection for real production `loom` verification.
//!
//! In default, release, and `--all-features` builds (`not(all(feature = "loom-model", frankenlibc_loom))`),
//! every type here is a zero-cost re-export of `std::sync` / `crate::util::NoPoisonMutex`.
//!
//! When compiled explicitly with:
//! ```text
//! RUSTFLAGS="--cfg frankenlibc_loom" cargo test -p frankenlibc-membrane --features loom-model \
//!     --test loom_concurrency_proofs -- --nocapture
//! ```
//! these types resolve directly to `loom::sync::*`, allowing exhaustive concurrency
//! model checking of the **actual production** `EbrCollector`, `QuarantineEbr`,
//! `SeqLock`, `RcuCell`, `QsbrRegistry`, `ShardEpochTable`, and `TlsValidationCache`
//! implementations without risking `loom` runtime panics under `--all-features` or
//! breaking third-party `cfg(loom)` crates like `tokio`/`hyper-util`.

#[cfg(not(all(feature = "loom-model", frankenlibc_loom)))]
mod inner {
    pub(crate) use crate::util::{NoPoisonMutex as Mutex, NoPoisonMutexGuard as MutexGuard};
    pub(crate) use std::sync::Arc;
    pub(crate) use std::sync::atomic::{AtomicBool, AtomicU64, Ordering, fence};
}

#[cfg(all(feature = "loom-model", frankenlibc_loom))]
mod inner {
    pub(crate) use loom::sync::Arc;
    pub(crate) use loom::sync::atomic::{AtomicBool, AtomicU64, Ordering, fence};

    pub(crate) type MutexGuard<'a, T> = loom::sync::MutexGuard<'a, T>;

    /// Non-poisoning `loom::sync::Mutex` adapter matching `NoPoisonMutex`'s API.
    #[derive(Debug)]
    pub(crate) struct Mutex<T>(loom::sync::Mutex<T>);

    impl<T> Mutex<T> {
        #[inline]
        pub(crate) fn new(value: T) -> Self {
            Self(loom::sync::Mutex::new(value))
        }

        #[inline]
        pub(crate) fn lock(&self) -> MutexGuard<'_, T> {
            self.0.lock().unwrap_or_else(|e| e.into_inner())
        }

        #[inline]
        pub(crate) fn try_lock(&self) -> Option<MutexGuard<'_, T>> {
            self.0.try_lock().ok()
        }
    }
}

pub(crate) use inner::{Arc, AtomicBool, AtomicU64, Mutex, MutexGuard, Ordering, fence};
