#![cfg_attr(not(feature = "owned-tls-cache"), allow(dead_code))]
//! Process-keyed scratch storage for opt-in standalone TLS-removal experiments.
//! Lifecycle-owned runtime and scratch storage.
//!
//! This intentionally avoids Rust `thread_local!` so native clones never share
//! these values with the creator whose compiler TLS they inherit. Hosted fast
//! paths can retain compiler TLS; the `owned-tls-cache` experiment also uses
//! these slots to remove that dependency from additional ABI scratch buffers.
//!
//! The core private key table owns each slot's thread identity and destructor.
//! In particular, a recycled kernel TID must never inherit an exited thread's
//! locale, parser state, or policy state. No process-wide cache lock spans an
//! initializer or callback: two threads can use the same cache independently.
//! Each static cache retains one private key for its lifetime; per-thread
//! mappings are released after application thread destructors finish.

use std::cell::{Cell, UnsafeCell};
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
#[cfg(any(test, feature = "owned-tls-cache"))]
use std::sync::atomic::{AtomicPtr, AtomicUsize};

use frankenlibc_core::pthread::tls::{self, InternalTlsKey};
use frankenlibc_core::syscall;

/// Select storage by the caller's actual lifecycle, not its inherited compiler
/// thread pointer. Default hosted callers retain their original TLS values and
/// returned addresses after native-thread admission, including late host TLS
/// callbacks. Native clones must never read or mutate their creator's values,
/// including the final exit tail after their handle has been withdrawn.
#[cfg(not(feature = "owned-tls-cache"))]
#[inline]
pub(crate) fn uses_owned_tls() -> bool {
    if !frankenlibc_membrane::tls_cache::native_threads_may_share_compiler_tls() {
        return false;
    }
    let tid = syscall::sys_gettid();
    if tid <= 0 {
        // Without identity neither backend can establish unique ownership.
        std::process::abort();
    }
    frankenlibc_core::pthread::thread::handle_for_tid(tid).is_some()
        || tls::current_thread_is_exiting_native()
}

pub(crate) struct OwnedTlsCache<T> {
    key: AtomicU32,
    // PID/TID of the initial key publisher. The marker covers the core key
    // registry's copies before a per-thread slot exists. In a fork child a
    // vanished publisher cannot strand initialization behind its old PID.
    key_owner: AtomicU64,
    init: fn() -> T,
}

struct KeyOwnerGuard<'a>(&'a AtomicU64);

impl Drop for KeyOwnerGuard<'_> {
    fn drop(&mut self) {
        self.0.store(0, Ordering::Release);
    }
}

struct AccessOwnerGuard<'a>(&'a Cell<bool>);

impl Drop for AccessOwnerGuard<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

/// Zero-LOCK, async-signal-safe shared borrow depth guard for thread-owned slots.
///
/// Only the owning thread and signal handlers running on that same thread ever
/// touch `depth`. Saving `prev` on the frame stack ensures that an interrupting
/// signal handler (which strictly nests inside or outside this guard) always
/// leaves `depth` balanced and non-zero for the entire duration of the borrow.
struct SharedBorrowGuard<'a> {
    depth: &'a AtomicU32,
    prev: u32,
}

impl<'a> SharedBorrowGuard<'a> {
    #[inline(always)]
    fn enter(depth: &'a AtomicU32) -> Self {
        let prev = depth.load(Ordering::Relaxed);
        depth.store(prev.wrapping_add(1), Ordering::Relaxed);
        std::sync::atomic::compiler_fence(Ordering::Acquire);
        Self { depth, prev }
    }
}

impl Drop for SharedBorrowGuard<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        std::sync::atomic::compiler_fence(Ordering::Release);
        self.depth.store(self.prev, Ordering::Relaxed);
    }
}

struct OwnedTlsSlot<T> {
    mapping: *mut u8,
    mapping_len: usize,
    key: InternalTlsKey,
    accessed: Cell<bool>,
    shared_borrows: AtomicU32,
    initialized: AtomicBool,
    teardown_registered: AtomicBool,
    /// Optional fast lookup owned by this same thread. The mirror never owns
    /// the mapping: key teardown withdraws it before destroying the payload.
    #[cfg(any(test, feature = "owned-tls-cache"))]
    mirror: AtomicPtr<AtomicUsize>,
    value: UnsafeCell<MaybeUninit<T>>,
}

impl<T> OwnedTlsSlot<T> {
    fn allocate(key: InternalTlsKey) -> *mut Self {
        Self::try_allocate(key).unwrap_or_else(|| std::process::abort())
    }

    fn try_allocate(key: InternalTlsKey) -> Option<*mut Self> {
        let layout = std::alloc::Layout::new::<Self>();
        let len = layout.size().checked_add(layout.align() - 1)?;
        // SAFETY: anonymous storage has no allocator or compiler-TLS dependency.
        let mapping = unsafe { syscall::sys_mmap(std::ptr::null_mut(), len, 3, 0x22, -1, 0) }
            .ok()?;
        if mapping.is_null() {
            // SAFETY: a successful zero-address mapping is still ours, but
            // cannot represent a Rust slot or its non-null publication token.
            let _ = unsafe { syscall::sys_munmap(mapping, len) };
            return None;
        }
        let padding = mapping.align_offset(layout.align());
        // SAFETY: mmap is page-aligned; the checked extent includes enough
        // alignment padding for the complete slot, including over-aligned T.
        let slot = unsafe { mapping.add(padding).cast::<Self>() };
        // Initialize only the header before publication. Writing a large T-sized
        // temporary here could call an interposed memcpy before the reentry
        // marker exists. Zeroed, uninitialized payload bytes are MaybeUninit<T>.
        // SAFETY: slot is aligned writable storage; these writes initialize
        // every header field before any reference or key value is published.
        unsafe {
            std::ptr::addr_of_mut!((*slot).mapping).write(mapping);
            std::ptr::addr_of_mut!((*slot).mapping_len).write(len);
            std::ptr::addr_of_mut!((*slot).key).write(key);
            std::ptr::addr_of_mut!((*slot).accessed).write(Cell::new(false));
            std::ptr::addr_of_mut!((*slot).shared_borrows).write(AtomicU32::new(0));
            std::ptr::addr_of_mut!((*slot).initialized).write(AtomicBool::new(false));
            std::ptr::addr_of_mut!((*slot).teardown_registered)
                .write(AtomicBool::new(cfg!(any(test, feature = "standalone"))));
            #[cfg(any(test, feature = "owned-tls-cache"))]
            std::ptr::addr_of_mut!((*slot).mirror).write(AtomicPtr::new(std::ptr::null_mut()));
        }
        Some(slot)
    }

    /// Rebind a surviving thread after fork, or publish its first warm lookup.
    /// The caller holds a shared borrow pin, so no destructor can unmap us.
    #[cfg(any(test, feature = "owned-tls-cache"))]
    fn bind_mirror(&self, mirror: &'static AtomicUsize, raw: usize) {
        let next = std::ptr::from_ref(mirror).cast_mut();
        let previous = self.mirror.load(Ordering::Relaxed);
        if previous != next {
            if !previous.is_null() {
                // SAFETY: mirrors have static storage. Only clear this slot's
                // value; the old allocator slot may already have been reused.
                let _ = unsafe { &*previous }.compare_exchange(
                    raw,
                    0,
                    Ordering::Release,
                    Ordering::Relaxed,
                );
            }
            self.mirror.store(next, Ordering::Relaxed);
        }
        mirror.store(raw, Ordering::Release);
    }

    #[cfg(any(test, feature = "owned-tls-cache"))]
    fn clear_mirror(&self, raw: usize) {
        let mirror = self.mirror.swap(std::ptr::null_mut(), Ordering::AcqRel);
        if !mirror.is_null() {
            // SAFETY: bind_mirror accepts only static storage. Compare-and-clear
            // cannot erase a replacement published by a later cache generation.
            let _ =
                unsafe { &*mirror }.compare_exchange(raw, 0, Ordering::Release, Ordering::Relaxed);
        }
    }
}

struct SignalMaskGuard {
    saved_mask: u64,
    active: bool,
}

impl SignalMaskGuard {
    fn block_user_signals() -> Self {
        // Exclude NPTL-reserved internal signals 32/33 (`SIGCANCEL`/`SIGSETXID`,
        // bit indices 31 and 32), unmaskable signals (`SIGKILL`/`SIGSTOP`), and
        // synchronous hardware fault signals (`SIGILL`/`SIGTRAP`/`SIGBUS`/
        // `SIGFPE`/`SIGSEGV`/`SIGSYS`) while masking async user signals.
        const UNMASKED_BITS: u64 = (1u64 << 31)
            | (1u64 << 32)
            | (1u64 << (libc::SIGKILL - 1))
            | (1u64 << (libc::SIGSTOP - 1))
            | (1u64 << (libc::SIGILL - 1))
            | (1u64 << (libc::SIGTRAP - 1))
            | (1u64 << (libc::SIGBUS - 1))
            | (1u64 << (libc::SIGFPE - 1))
            | (1u64 << (libc::SIGSEGV - 1))
            | (1u64 << (libc::SIGSYS - 1));
        let mask = !UNMASKED_BITS;
        let mut saved_mask = 0u64;
        // SAFETY: Linux rt_sigprocmask reads/writes one 8-byte sigset word.
        let active = unsafe {
            syscall::sys_rt_sigprocmask(
                libc::SIG_BLOCK,
                (&raw const mask).cast(),
                (&raw mut saved_mask).cast(),
                std::mem::size_of::<u64>(),
            )
        }
        .is_ok();
        Self { saved_mask, active }
    }
}

impl Drop for SignalMaskGuard {
    fn drop(&mut self) {
        if self.active {
            // SAFETY: restores the exact pre-initialization signal mask even on unwind.
            let _ = unsafe {
                syscall::sys_rt_sigprocmask(
                    libc::SIG_SETMASK,
                    (&raw const self.saved_mask).cast(),
                    std::ptr::null_mut(),
                    std::mem::size_of::<u64>(),
                )
            };
            self.active = false;
        }
    }
}

struct OwnedTlsMapping {
    base: *mut u8,
    len: usize,
}

impl Drop for OwnedTlsMapping {
    fn drop(&mut self) {
        // SAFETY: this guard exclusively owns a detached slot's original mapping.
        // Payload destruction completes before the guard runs, including unwind.
        let _ = unsafe { syscall::sys_munmap(self.base, self.len) };
    }
}

unsafe extern "C" fn destroy_slot<T>(raw: *mut core::ffi::c_void) {
    // SAFETY: the core key registry clears the value before invoking its
    // matching destructor, transferring this thread's unique slot to us.
    unsafe { reclaim_slot::<T>(raw) };
}

unsafe fn reclaim_slot<T>(raw: *mut core::ffi::c_void) {
    // SAFETY: the caller withdrew this thread's slot from its private key.
    let slot = unsafe { &*raw.cast::<OwnedTlsSlot<T>>() };
    if slot.accessed.get() || slot.shared_borrows.load(Ordering::Acquire) != 0 {
        // Explicit key teardown may be called from inside a cache callback.
        // Retain the slot for another destructor round instead of invalidating
        // the live borrow. Ordinary exit unwinds all access guards first.
        // SAFETY: this is the same live slot owned by this private key.
        let _ = unsafe { tls::internal_tls_setspecific(slot.key, raw as u64) };
        return;
    }
    #[cfg(any(test, feature = "owned-tls-cache"))]
    slot.clear_mirror(raw as usize);
    let _mapping = OwnedTlsMapping {
        base: slot.mapping,
        len: slot.mapping_len,
    };
    if slot.initialized.swap(false, Ordering::AcqRel) {
        // SAFETY: initialization completed and the slot is no longer borrowed.
        // No cache lock spans Drop; a destructor may populate a fresh key value.
        // The old mapping stays live until Drop finishes or unwinds.
        unsafe { std::ptr::drop_in_place((*slot.value.get()).as_mut_ptr()) };
    }
}

pub(crate) struct OwnedTlsForkGuard<T: 'static> {
    cache: &'static OwnedTlsCache<T>,
    parent_tid: i32,
}

impl<T> OwnedTlsCache<T>
where
    T: Send + 'static,
{
    pub(crate) const fn new(init: fn() -> T) -> Self {
        Self {
            key: AtomicU32::new(0),
            key_owner: AtomicU64::new(0),
            init,
        }
    }

    /// Publish the private key before starting a native thread. The per-thread
    /// payload stays lazy and is allocated from anonymous pages on first use.
    pub(crate) fn prepare_key(&self) {
        let _ = self.key();
    }

    /// Detect allocation reentry without consulting or locking this cache.
    /// Other threads' initializers and callbacks never mark this caller active.
    #[inline(always)]
    pub(crate) fn is_accessed_by_current_thread(&self) -> bool {
        if self.key.load(Ordering::Acquire) == 0 && self.key_owner.load(Ordering::Acquire) == 0 {
            return false;
        }
        self.is_accessed_by_current_thread_slow()
    }

    #[cold]
    #[inline(never)]
    fn is_accessed_by_current_thread_slow(&self) -> bool {
        let owner = self.key_owner.load(Ordering::Acquire);
        if owner != 0
            && owner as u32 == syscall::sys_gettid() as u32
            && (owner >> 32) as u32 == syscall::sys_getpid() as u32
        {
            return true;
        }
        let key = self.key.load(Ordering::Acquire);
        if key == 0 {
            return false;
        }
        let slot =
            tls::internal_tls_getspecific(InternalTlsKey { id: key }) as *const OwnedTlsSlot<T>;
        // SAFETY: only this thread can access or destroy its key value.
        !slot.is_null()
            && unsafe {
                (*slot).accessed.get() || (*slot).shared_borrows.load(Ordering::Acquire) != 0
            }
    }

    /// Read-only, non-allocating, reentrancy-safe inspection of an already
    /// initialized per-thread slot. Never creates keys, allocates memory, or
    /// calls host pthread hooks, making it safe inside `fork()` child setup
    /// while allocator/loader/stdio fork guards are held.
    pub(crate) fn try_peek<R>(&self, f: impl FnOnce(&T) -> R) -> Option<R> {
        let key = self.key.load(Ordering::Acquire);
        if key == 0 {
            return None;
        }
        let raw =
            tls::internal_tls_getspecific(InternalTlsKey { id: key }) as *const OwnedTlsSlot<T>;
        if raw.is_null() {
            return None;
        }
        // SAFETY: only this thread can access or destroy its key value.
        let slot = unsafe { &*raw };
        if slot.accessed.get() || !slot.initialized.load(Ordering::Acquire) {
            return None;
        }
        // The callback can reenter this cache or request key teardown. Keep
        // its shared reference protected against mutable access and reclamation
        // while permitting nested shared/signal-handler reads.
        let _guard = SharedBorrowGuard::enter(&slot.shared_borrows);
        // SAFETY: initialized, and the guard excludes mutation and reclamation.
        Some(f(unsafe { (*slot.value.get()).assume_init_ref() }))
    }

    /// Inspect an initialized slot through its owning thread's pointer mirror.
    /// Warm access performs no key-table lookup, syscall, allocation, or atomic
    /// read-modify-write. The shared pin still covers the complete callback.
    ///
    /// # Safety
    /// `mirror` must belong exclusively to the calling thread and this cache.
    /// Its nonzero values must have been published by this method, and thread
    /// identity recycling must clear it before assigning it to another owner.
    #[cfg(any(test, feature = "owned-tls-cache"))]
    #[inline]
    pub(crate) unsafe fn try_peek_with_slot<R>(
        &self,
        mirror: &'static AtomicUsize,
        f: impl FnOnce(&T) -> R,
    ) -> Option<R> {
        let mut raw = mirror.load(Ordering::Acquire) as *const OwnedTlsSlot<T>;
        let needs_binding = raw.is_null();
        if needs_binding {
            let key = self.key.load(Ordering::Acquire);
            if key == 0 {
                return None;
            }
            raw =
                tls::internal_tls_getspecific(InternalTlsKey { id: key }) as *const OwnedTlsSlot<T>;
            if raw.is_null() {
                return None;
            }
        }
        // SAFETY: the caller owns the mirror, and private-key destruction
        // clears it before dropping/unmapping the same thread's live slot.
        let slot = unsafe { &*raw };
        if slot.accessed.get()
            || !slot.initialized.load(Ordering::Acquire)
            || !slot.teardown_registered.load(Ordering::Acquire)
        {
            return None;
        }
        let _guard = SharedBorrowGuard::enter(&slot.shared_borrows);
        if needs_binding {
            slot.bind_mirror(mirror, raw as usize);
        }
        // SAFETY: initialized payload; the shared pin prevents mutable access
        // and reclamation even if the callback asks to run key destructors.
        Some(f(unsafe { (*slot.value.get()).assume_init_ref() }))
    }

    /// Initialize optional per-thread state without making resource exhaustion
    /// or recursive initialization fatal. Validation caches may simply miss
    /// when a key, mapping, or uninterrupted publication cannot be obtained.
    #[cfg(any(test, feature = "owned-tls-cache"))]
    pub(crate) fn try_initialize(&'static self) -> bool {
        let signal_mask = SignalMaskGuard::block_user_signals();
        if !signal_mask.active {
            return false;
        }
        // Obtain the lifecycle owner before creating either a cache mapping or
        // a private-key fallback block. A failed host registration must not
        // strand per-thread storage with no destructor to reclaim it.
        #[cfg(all(not(test), not(feature = "standalone")))]
        if !crate::pthread_abi::try_ensure_host_thread_key_teardown() {
            return false;
        }
        let Some(key) = self.try_key() else {
            return false;
        };
        let mut raw = tls::internal_tls_getspecific(key) as *mut OwnedTlsSlot<T>;
        if raw.is_null() {
            let Some(allocated) = OwnedTlsSlot::try_allocate(key) else {
                return false;
            };
            raw = allocated;
            // SAFETY: the newly allocated mapping belongs to this private key
            // and has no initialized payload until publication succeeds.
            if unsafe { tls::internal_tls_setspecific(key, raw as u64) } != 0 {
                // SAFETY: publication failed; the uninitialized slot is ours.
                unsafe { destroy_slot::<T>(raw.cast()) };
                return false;
            }
            if tls::internal_tls_getspecific(key) != raw as u64 {
                // Successful publication transferred ownership to the key.
                // A failed identity/readback does not establish withdrawal;
                // retain the mapping for key teardown instead of freeing a
                // pointer that the registry may still hold.
                return false;
            }
        }
        // SAFETY: signals remain masked across publication and initialization;
        // the private key isolates this live slot to the calling thread.
        let slot = unsafe { &*raw };
        if slot.shared_borrows.load(Ordering::Acquire) != 0 || slot.accessed.replace(true) {
            return false;
        }
        let access = AccessOwnerGuard(&slot.accessed);
        if !slot.initialized.load(Ordering::Acquire) {
            let value = (self.init)();
            // SAFETY: the slot is exclusively borrowed and not yet initialized.
            unsafe { (*slot.value.get()).write(value) };
            slot.initialized.store(true, Ordering::Release);
        }
        drop(access);
        slot.teardown_registered.store(true, Ordering::Release);
        true
    }

    /// Optional-cache key publication never waits for another initializer.
    /// The caller masks asynchronous user signals before entering this path.
    #[cfg(any(test, feature = "owned-tls-cache"))]
    fn try_key(&self) -> Option<InternalTlsKey> {
        let published = self.key.load(Ordering::Acquire);
        if published != 0 {
            return Some(InternalTlsKey { id: published });
        }
        let pid = syscall::sys_getpid();
        let tid = syscall::sys_gettid();
        if pid <= 0 || tid <= 0 {
            return None;
        }
        let identity = ((pid as u32 as u64) << 32) | tid as u32 as u64;
        let owner = self.key_owner.load(Ordering::Acquire);
        if (owner != 0 && owner >> 32 == pid as u32 as u64)
            || self
                .key_owner
                .compare_exchange(owner, identity, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            let published = self.key.load(Ordering::Acquire);
            return (published != 0).then_some(InternalTlsKey { id: published });
        }
        let _owner = KeyOwnerGuard(&self.key_owner);
        let published = self.key.load(Ordering::Acquire);
        if published != 0 {
            return Some(InternalTlsKey { id: published });
        }
        let mut created = InternalTlsKey::default();
        if tls::internal_tls_key_create(&mut created, Some(destroy_slot::<T>)) != 0 {
            return None;
        }
        self.key.store(created.id, Ordering::Release);
        Some(created)
    }

    fn key(&self) -> InternalTlsKey {
        let mut key = self.key.load(Ordering::Acquire);
        if key != 0 {
            return InternalTlsKey { id: key };
        }
        // Mask async user signals around key-owner publication and key creation
        // so callers like `prepare_key()` cannot self-deadlock on `KEY_WRITE_OWNER`.
        let _sig_guard = SignalMaskGuard::block_user_signals();
        let pid = syscall::sys_getpid() as u32 as u64;
        let identity = (pid << 32) | syscall::sys_gettid() as u32 as u64;
        loop {
            let owner = self.key_owner.load(Ordering::Acquire);
            assert_ne!(owner, identity, "reentrant owned TLS key initialization");
            if (owner == 0 || owner >> 32 != pid)
                && self
                    .key_owner
                    .compare_exchange(owner, identity, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                break;
            }
            key = self.key.load(Ordering::Acquire);
            if key != 0 {
                return InternalTlsKey { id: key };
            }
            syscall::sys_sched_yield();
        }
        let _owner = KeyOwnerGuard(&self.key_owner);
        key = self.key.load(Ordering::Acquire);
        if key == 0 {
            let mut created = InternalTlsKey::default();
            if tls::internal_tls_key_create(&mut created, Some(destroy_slot::<T>)) != 0 {
                std::process::abort();
            }
            // Core keys include a nonzero generation, so zero remains a valid
            // uninitialized sentinel even when the key uses registry slot zero.
            key = created.id;
            self.key.store(key, Ordering::Release);
        }
        InternalTlsKey { id: key }
    }

    pub(crate) fn with<R>(&'static self, f: impl FnOnce(&mut T) -> R) -> R {
        let mut key_id = self.key.load(Ordering::Acquire);
        let mut raw = if key_id != 0 {
            tls::internal_tls_getspecific(InternalTlsKey { id: key_id }) as *mut OwnedTlsSlot<T>
        } else {
            std::ptr::null_mut()
        };
        if key_id == 0 || raw.is_null() {
            // Mask user-catchable signals around one-time key/slot publication so
            // an async signal handler cannot reenter `KEY_WRITE_OWNER` or
            // `internal_tls_setspecific` on this thread.
            let _sig_guard = SignalMaskGuard::block_user_signals();
            let key = self.key();
            key_id = key.id;
            raw = tls::internal_tls_getspecific(key) as *mut OwnedTlsSlot<T>;
            if raw.is_null() {
                raw = OwnedTlsSlot::allocate(key);
                // SAFETY: this cache owns the key and its freshly allocated slot;
                // destroy_slot is the matching destructor for this exact T.
                if unsafe { tls::internal_tls_setspecific(key, raw as u64) } != 0
                    || tls::internal_tls_getspecific(key) != raw as u64
                {
                    // SAFETY: publication failed, and no T has been initialized.
                    unsafe { destroy_slot::<T>(raw.cast()) };
                    std::process::abort();
                }
            }
        }
        let _ = key_id;
        // SAFETY: the key table isolates this live slot to its owning thread.
        // Reentry is checked before taking a mutable reference to the payload.
        let slot = unsafe { &*raw };
        assert!(
            slot.shared_borrows.load(Ordering::Acquire) == 0 && !slot.accessed.replace(true),
            "reentrant owned TLS cache access"
        );
        let access = AccessOwnerGuard(&slot.accessed);
        if !slot.initialized.load(Ordering::Acquire) {
            let value = (self.init)();
            // SAFETY: this slot has never held an initialized T and is borrowed.
            unsafe { (*slot.value.get()).write(value) };
            slot.initialized.store(true, Ordering::Release);
        }
        drop(access);

        // Register the existing host-key bridge outside the initialization
        // borrow: finding the current backend can itself access PTHREAD_TLS.
        // Native clones already run the core key destructor protocol directly.
        #[cfg(all(not(test), not(feature = "standalone")))]
        if !slot.teardown_registered.load(Ordering::Relaxed)
            && crate::malloc_abi::signal_handler_context_now() == Some(false)
        {
            crate::pthread_abi::ensure_host_thread_key_teardown();
            slot.teardown_registered.store(true, Ordering::Release);
        }

        assert!(
            slot.shared_borrows.load(Ordering::Acquire) == 0 && !slot.accessed.replace(true),
            "reentrant owned TLS cache access"
        );
        let _access = AccessOwnerGuard(&slot.accessed);
        // SAFETY: initialized above, with one owner and one active mutable borrow.
        f(unsafe { (*slot.value.get()).assume_init_mut() })
    }

    /// Signal-reentrant shared access (`&T`) for interior-mutable per-thread
    /// state (such as signal critical-section counters).
    ///
    /// Fast path performs zero syscalls and zero `LOCK` instructions while
    /// allowing an async signal handler interrupting `f(&T)` on the same thread
    /// to nest another `with_ref` call safely. First-time key/slot publication
    /// masks user-catchable signals on this thread via an unwind-safe guard so
    /// preemption cannot reenter mid-initialization.
    #[inline]
    pub(crate) fn with_ref<R>(&'static self, f: impl FnOnce(&T) -> R) -> R
    where
        T: Sync,
    {
        let key = self.key.load(Ordering::Acquire);
        if key != 0 {
            let raw =
                tls::internal_tls_getspecific(InternalTlsKey { id: key }) as *const OwnedTlsSlot<T>;
            if !raw.is_null() {
                // SAFETY: the key table isolates this live slot to its owning thread.
                let slot = unsafe { &*raw };
                if slot.initialized.load(Ordering::Acquire)
                    && !slot.accessed.get()
                    && slot.teardown_registered.load(Ordering::Relaxed)
                {
                    let _guard = SharedBorrowGuard::enter(&slot.shared_borrows);
                    // SAFETY: initialized above and `shared_borrows > 0` prevents
                    // reclamation or mutable borrows for the lifetime of `_guard`.
                    return f(unsafe { (*slot.value.get()).assume_init_ref() });
                }
            }
        }
        self.with_ref_cold(f)
    }

    #[cold]
    #[inline(never)]
    fn with_ref_cold<R>(&'static self, f: impl FnOnce(&T) -> R) -> R
    where
        T: Sync,
    {
        // Fast check if slot already exists & is initialized (e.g., first call
        // happened inside a signal handler and only host teardown registration
        // was deferred). Avoids unnecessary signal-mask syscalls in signal context.
        let mut key_id = self.key.load(Ordering::Acquire);
        let mut raw = if key_id != 0 {
            tls::internal_tls_getspecific(InternalTlsKey { id: key_id }) as *mut OwnedTlsSlot<T>
        } else {
            std::ptr::null_mut()
        };
        let needs_init = raw.is_null() || !unsafe { &*raw }.initialized.load(Ordering::Acquire);

        if needs_init {
            // Mask user-catchable signals via RAII guard around one-time key/slot
            // initialization so an async signal cannot reenter mid-init and unwind
            // always restores the caller's exact signal mask.
            let _sig_guard = SignalMaskGuard::block_user_signals();
            let key = self.key();
            key_id = key.id;
            raw = tls::internal_tls_getspecific(key) as *mut OwnedTlsSlot<T>;
            if raw.is_null() {
                raw = OwnedTlsSlot::allocate(key);
                // SAFETY: this cache owns the key and its freshly allocated slot;
                // destroy_slot is the matching destructor for this exact T.
                if unsafe { tls::internal_tls_setspecific(key, raw as u64) } != 0
                    || tls::internal_tls_getspecific(key) != raw as u64
                {
                    // SAFETY: publication failed, and no T has been initialized.
                    unsafe { destroy_slot::<T>(raw.cast()) };
                    std::process::abort();
                }
            }
            // SAFETY: the key table isolates this live slot to its owning thread.
            let slot = unsafe { &*raw };
            if !slot.initialized.load(Ordering::Acquire) {
                assert!(
                    slot.shared_borrows.load(Ordering::Acquire) == 0
                        && !slot.accessed.replace(true),
                    "reentrant owned TLS cache initialization"
                );
                let _init_access = AccessOwnerGuard(&slot.accessed);
                let value = (self.init)();
                // SAFETY: this slot has never held an initialized T and is uniquely borrowed.
                unsafe { (*slot.value.get()).write(value) };
                slot.initialized.store(true, Ordering::Release);
            }
        }
        let _ = key_id;
        // SAFETY: `raw` is non-null and initialized above.
        let slot = unsafe { &*raw };

        // Register host-key teardown ONLY when provably outside a signal handler
        // (`Some(false)`): host teardown acquires `HOST_TEARDOWN_KEY_OWNER` and
        // calls host pthread hooks, which are not async-signal-safe and would
        // self-deadlock if a signal interrupted `host_key_teardown_bridge`.
        #[cfg(all(not(test), not(feature = "standalone")))]
        if !slot.teardown_registered.load(Ordering::Relaxed)
            && crate::malloc_abi::signal_handler_context_now() == Some(false)
        {
            crate::pthread_abi::ensure_host_thread_key_teardown();
            slot.teardown_registered.store(true, Ordering::Release);
        }

        assert!(
            !slot.accessed.get(),
            "reentrant owned TLS shared access during mutable borrow"
        );
        let _guard = SharedBorrowGuard::enter(&slot.shared_borrows);
        // SAFETY: initialized above and `shared_borrows > 0` excludes mutation/reclamation.
        f(unsafe { (*slot.value.get()).assume_init_ref() })
    }

    /// Withdraw and destroy this thread's unborrowed key slot.
    ///
    /// The next `with` initializes a fresh slot, including reentry from the
    /// retiring payload's destructor. Such a replacement remains published.
    /// Another thread's slot is reclaimed by its own key destructor; this
    /// cannot reach it.
    #[cfg_attr(test, allow(dead_code))]
    pub(crate) fn release_tid(&'static self, tid: i32) {
        if tid <= 0 || tid != syscall::sys_gettid() {
            return;
        }
        let key = self.key.load(Ordering::Acquire);
        if key == 0 {
            return;
        }
        let key = InternalTlsKey { id: key };
        let raw = tls::internal_tls_getspecific(key) as *mut OwnedTlsSlot<T>;
        if raw.is_null() {
            return;
        }
        // SAFETY: the key table isolates this slot to the calling thread.
        let slot = unsafe { &*raw };
        if slot.accessed.get() || slot.shared_borrows.load(Ordering::Acquire) != 0 {
            return;
        }
        // Clear publication before Drop can reenter. Reinitializing inside the
        // retiring payload would alias its live Drop(&mut self) reference.
        // Mask async user signals across `internal_tls_setspecific` only.
        {
            let _sig_guard = SignalMaskGuard::block_user_signals();
            // SAFETY: this cache owns the private key and this thread's slot.
            if unsafe { tls::internal_tls_setspecific(key, 0) } != 0 {
                return;
            }
        }
        // SAFETY: successful withdrawal transfers this unborrowed slot to us.
        // Use the Rust helper so explicit release preserves destructor unwind.
        unsafe { reclaim_slot::<T>(raw.cast()) };
    }

    /// Fork keeps only the calling thread. There is no shared slot table to lock.
    #[cfg_attr(test, allow(dead_code))]
    pub(crate) fn lock_for_fork(&'static self) -> OwnedTlsForkGuard<T> {
        OwnedTlsForkGuard {
            cache: self,
            parent_tid: syscall::sys_gettid(),
        }
    }
}

impl<T: Send + 'static> OwnedTlsForkGuard<T> {
    /// The child already owns the forking thread's key slot. Other threads
    /// did not survive, so their slots are not retargeted.
    #[cfg_attr(test, allow(dead_code))]
    pub(crate) fn adopt_and_unlock_in_fork_child(&mut self) {
        let _ = (self.cache, self.parent_tid);
    }
}

#[cfg(all(feature = "owned-tls-cache", not(test)))]
#[repr(align(64))]
struct OwnedValidationCache(
    std::cell::RefCell<frankenlibc_membrane::tls_cache::TlsValidationCache>,
);

#[cfg(all(feature = "owned-tls-cache", not(test)))]
static VALIDATION_CACHE: OwnedTlsCache<OwnedValidationCache> = OwnedTlsCache::new(|| {
    OwnedValidationCache(std::cell::RefCell::new(
        frankenlibc_membrane::tls_cache::TlsValidationCache::const_new(),
    ))
});

/// Supply the membrane's optional cache without introducing a dependency from
/// the safety substrate back to the ABI/thread lifecycle layer.
#[cfg(all(feature = "owned-tls-cache", not(test)))]
pub(crate) fn install_validation_cache_provider() {
    frankenlibc_membrane::util::register_fast_tid_provider(
        frankenlibc_core::pthread::tls::current_tid,
    );
    frankenlibc_membrane::tls_cache::register_owned_tls_cache_provider(with_owned_validation_cache);
}

#[cfg(all(feature = "owned-tls-cache", not(test)))]
fn with_owned_validation_cache(
    initialize: bool,
    callback: &mut dyn FnMut(&mut frankenlibc_membrane::tls_cache::TlsValidationCache),
) -> bool {
    let Some(mirror) = crate::malloc_abi::validation_cache_slot() else {
        return false;
    };
    let mut access = |state: &OwnedValidationCache| {
        let Ok(mut cache) = state.0.try_borrow_mut() else {
            return false;
        };
        callback(&mut cache);
        true
    };
    // SAFETY: the allocator accessor supplies the calling thread's dedicated
    // validation-cache mirror; its retirement paths clear recycled identities.
    if let Some(accessed) = unsafe { VALIDATION_CACHE.try_peek_with_slot(mirror, &mut access) } {
        return accessed;
    }
    if !initialize
        || VALIDATION_CACHE.is_accessed_by_current_thread()
        || crate::malloc_abi::signal_handler_context_now() != Some(false)
    {
        return false;
    }
    let initialized = {
        // Optional cache/bootstrap work must not alter the API caller's errno.
        // End this guard before invoking the membrane's actual callback.
        let _errno = crate::runtime_policy::ErrnoTransparencyGuard::capture();
        VALIDATION_CACHE.try_initialize()
    };
    if !initialized {
        return false;
    }
    // SAFETY: same owned mirror, now after fallible lazy initialization. The
    // shared slot pin stays live until the membrane callback releases RefMut.
    unsafe { VALIDATION_CACHE.try_peek_with_slot(mirror, access) }.unwrap_or(false)
}

/// Direct, zero-indirect-dispatch single-pointer validation lookup using the
/// caller's already-resolved per-thread `owned_validation_cache_ptr` mirror.
///
/// # Safety
/// `mirror` must belong exclusively to the calling thread's live
/// `AllocatorReentrySlot` (cleared on thread retirement and fork).
#[cfg(all(feature = "owned-tls-cache", not(test)))]
#[inline(always)]
pub(crate) unsafe fn lookup_validation_cache_single_for_slot<const IS_WRITE: bool>(
    mirror: &'static AtomicUsize,
    pipeline: &frankenlibc_membrane::ptr_validator::ValidationPipeline,
    addr: usize,
    write_len: usize,
    mode: frankenlibc_membrane::SafetyLevel,
) -> frankenlibc_membrane::tls_cache::CachedRemaining {
    use frankenlibc_membrane::tls_cache::CachedRemaining;
    if crate::malloc_abi::native_thread_backend_active()
        || frankenlibc_membrane::tls_cache::native_threads_may_share_compiler_tls()
    {
        return CachedRemaining::MISS;
    }
    // SAFETY: caller owns `mirror`, which is cleared before slot retirement or TCB reuse.
    unsafe {
        VALIDATION_CACHE.try_peek_with_slot(mirror, |state| {
            let Ok(mut cache) = state.0.try_borrow_mut() else {
                return CachedRemaining::MISS;
            };
            pipeline.try_validate_cached_remaining_with_cache::<IS_WRITE>(
                &mut cache, addr, write_len, mode,
            )
        })
    }
    .unwrap_or(CachedRemaining::MISS)
}

/// Direct, zero-indirect-dispatch paired validation lookup using the caller's
/// already-resolved per-thread `owned_validation_cache_ptr` mirror.
///
/// # Safety
/// `mirror` must belong exclusively to the calling thread's live
/// `AllocatorReentrySlot` (cleared on thread retirement and fork).
#[cfg(all(feature = "owned-tls-cache", not(test)))]
#[inline(always)]
pub(crate) unsafe fn lookup_validation_cache_pair_for_slot<const LHS_IS_WRITE: bool>(
    mirror: &'static AtomicUsize,
    pipeline: &frankenlibc_membrane::ptr_validator::ValidationPipeline,
    lhs: usize,
    rhs: usize,
    write_len: usize,
    mode: frankenlibc_membrane::SafetyLevel,
) -> (
    frankenlibc_membrane::tls_cache::CachedRemaining,
    frankenlibc_membrane::tls_cache::CachedRemaining,
) {
    use frankenlibc_membrane::tls_cache::CachedRemaining;
    if crate::malloc_abi::native_thread_backend_active()
        || frankenlibc_membrane::tls_cache::native_threads_may_share_compiler_tls()
    {
        return (CachedRemaining::MISS, CachedRemaining::MISS);
    }
    // SAFETY: caller owns `mirror`, which is cleared before slot retirement or TCB reuse.
    unsafe {
        VALIDATION_CACHE.try_peek_with_slot(mirror, |state| {
            let Ok(mut cache) = state.0.try_borrow_mut() else {
                return (CachedRemaining::MISS, CachedRemaining::MISS);
            };
            pipeline.try_validate_cached_remaining_pair_with_cache::<LHS_IS_WRITE>(
                &mut cache, lhs, rhs, write_len, mode,
            )
        })
    }
    .unwrap_or((CachedRemaining::MISS, CachedRemaining::MISS))
}

#[cfg(test)]
mod tests {
    use super::OwnedTlsCache;
    use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
    use std::time::Duration;

    static PUBLIC_KEY_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct ThreadTlsCleanup;

    impl Drop for ThreadTlsCleanup {
        fn drop(&mut self) {
            // Unit tests do not link the exported ABI host-exit bridge.
            frankenlibc_core::pthread::run_exiting_thread_key_destructors(
                frankenlibc_core::syscall::sys_gettid(),
            );
        }
    }

    #[test]
    fn access_owner_covers_initialization_without_marking_other_threads() {
        let _cleanup = ThreadTlsCleanup;
        static CACHE: OwnedTlsCache<usize> = OwnedTlsCache::new(|| {
            assert!(CACHE.is_accessed_by_current_thread());
            41
        });
        assert!(!CACHE.is_accessed_by_current_thread());
        CACHE.with(|value| {
            assert_eq!(*value, 41);
            assert!(CACHE.is_accessed_by_current_thread());
            let other = std::thread::spawn(|| CACHE.is_accessed_by_current_thread());
            assert!(!other.join().unwrap());
            *value += 1;
        });
        assert!(!CACHE.is_accessed_by_current_thread());
        CACHE.with(|value| assert_eq!(*value, 42));
    }

    #[test]
    fn unwinding_releases_the_access_owner_before_reusing_the_cache() {
        let _cleanup = ThreadTlsCleanup;
        static CACHE: OwnedTlsCache<usize> = OwnedTlsCache::new(|| 0);
        let result = std::panic::catch_unwind(|| {
            CACHE.with(|value| {
                *value = 7;
                assert!(CACHE.is_accessed_by_current_thread());
                panic!("owned-cache callback unwind"); // test helper
            });
        });
        assert!(result.is_err());
        assert!(!CACHE.is_accessed_by_current_thread());
        CACHE.with(|value| {
            assert_eq!(*value, 7);
            assert!(CACHE.is_accessed_by_current_thread());
        });
        assert!(!CACHE.is_accessed_by_current_thread());
    }

    #[test]
    fn peek_holds_the_access_owner_until_its_callback_returns() {
        let _cleanup = ThreadTlsCleanup;
        static CACHE: OwnedTlsCache<usize> = OwnedTlsCache::new(|| 17);
        let tid = frankenlibc_core::syscall::sys_gettid();
        CACHE.with(|value| *value = 71);
        assert_eq!(
            CACHE.try_peek(|value| {
                assert!(CACHE.is_accessed_by_current_thread());
                // Shared borrows may nest (e.g., async signal preemption),
                // while mutable reentry and reclamation remain blocked.
                assert_eq!(CACHE.try_peek(|inner| *inner), Some(71));
                CACHE.release_tid(tid);
                let reentry = std::panic::catch_unwind(|| CACHE.with(|inner| *inner = 99));
                assert!(reentry.is_err());
                assert!(CACHE.is_accessed_by_current_thread());
                *value
            }),
            Some(71)
        );
        assert!(!CACHE.is_accessed_by_current_thread());
        CACHE.with(|value| assert_eq!(*value, 71));
    }

    #[test]
    fn with_ref_allows_nested_shared_borrows_and_blocks_mutable_reentry() {
        let _cleanup = ThreadTlsCleanup;
        static CACHE: OwnedTlsCache<AtomicU32> = OwnedTlsCache::new(|| AtomicU32::new(11));
        let tid = frankenlibc_core::syscall::sys_gettid();
        let sum = CACHE.with_ref(|outer| {
            assert!(CACHE.is_accessed_by_current_thread());
            let inner_val = CACHE.with_ref(|inner| inner.fetch_add(5, Ordering::Relaxed) + 5);
            CACHE.release_tid(tid);
            let mut_reentry =
                std::panic::catch_unwind(|| CACHE.with(|slot| slot.store(99, Ordering::Relaxed)));
            assert!(mut_reentry.is_err());
            assert!(CACHE.is_accessed_by_current_thread());
            outer.load(Ordering::Relaxed) + inner_val
        });
        assert_eq!(sum, 32);
        assert!(!CACHE.is_accessed_by_current_thread());
        assert_eq!(CACHE.with_ref(|v| v.load(Ordering::Relaxed)), 16);
    }

    #[test]
    fn peek_unwind_releases_the_access_owner() {
        let _cleanup = ThreadTlsCleanup;
        static CACHE: OwnedTlsCache<usize> = OwnedTlsCache::new(|| 17);
        CACHE.with(|value| *value = 71);
        let result = std::panic::catch_unwind(|| {
            CACHE.try_peek(|_| panic!("owned-cache observer unwind"));
        });
        assert!(result.is_err());
        assert!(!CACHE.is_accessed_by_current_thread());
        CACHE.with(|value| *value += 1);
        assert_eq!(CACHE.try_peek(|value| *value), Some(72));
    }

    #[test]
    fn peek_does_not_initialize_missing_or_released_state() {
        let _cleanup = ThreadTlsCleanup;
        static INITIALIZATIONS: AtomicUsize = AtomicUsize::new(0);
        static CACHE: OwnedTlsCache<usize> =
            OwnedTlsCache::new(|| INITIALIZATIONS.fetch_add(1, Ordering::SeqCst) + 1);
        let tid = frankenlibc_core::syscall::sys_gettid();
        assert_eq!(CACHE.try_peek(|value| *value), None);
        assert_eq!(INITIALIZATIONS.load(Ordering::SeqCst), 0);
        CACHE.with(|value| assert_eq!(*value, 1));
        assert_eq!(CACHE.try_peek(|value| *value), Some(1));
        CACHE.release_tid(tid);
        assert_eq!(CACHE.try_peek(|value| *value), None);
        assert_eq!(INITIALIZATIONS.load(Ordering::SeqCst), 1);
        CACHE.with(|value| assert_eq!(*value, 2));
    }

    #[test]
    fn mirrored_peek_pins_the_slot_and_rejects_mutable_reentry() {
        let _cleanup = ThreadTlsCleanup;
        static MIRROR: AtomicUsize = AtomicUsize::new(0);
        static CACHE: OwnedTlsCache<std::cell::RefCell<usize>> =
            OwnedTlsCache::new(|| std::cell::RefCell::new(17));
        let tid = frankenlibc_core::syscall::sys_gettid();
        // SAFETY: this test alone owns MIRROR, exclusively for CACHE.
        assert_eq!(unsafe { CACHE.try_peek_with_slot(&MIRROR, |_| ()) }, None);
        assert_eq!(MIRROR.load(Ordering::Acquire), 0);
        assert!(CACHE.try_initialize());
        // SAFETY: same dedicated mirror, with all access confined to callbacks.
        let value = unsafe {
            CACHE.try_peek_with_slot(&MIRROR, |cell| {
                let mut borrowed = cell.try_borrow_mut().unwrap();
                *borrowed = 71;
                assert!(!CACHE.try_initialize());
                let nested =
                    CACHE.try_peek_with_slot(&MIRROR, |inner| inner.try_borrow_mut().is_err());
                assert_eq!(nested, Some(true));
                let before = MIRROR.load(Ordering::Acquire);
                assert_ne!(before, 0);
                CACHE.release_tid(tid);
                assert_eq!(MIRROR.load(Ordering::Acquire), before);
                *borrowed
            })
        };
        assert_eq!(value, Some(71));
        CACHE.release_tid(tid);
        assert_eq!(MIRROR.load(Ordering::Acquire), 0);
        // SAFETY: retirement cleared the dedicated mirror before unmapping.
        assert_eq!(unsafe { CACHE.try_peek_with_slot(&MIRROR, |_| ()) }, None);
        assert!(CACHE.try_initialize());
        // SAFETY: this is the same thread's freshly initialized cache slot.
        assert_eq!(
            unsafe { CACHE.try_peek_with_slot(&MIRROR, |cell| *cell.borrow()) },
            Some(17)
        );
    }

    #[test]
    fn mirror_rebinding_clears_the_previous_fork_identity() {
        let _cleanup = ThreadTlsCleanup;
        static BEFORE_FORK: AtomicUsize = AtomicUsize::new(0);
        static AFTER_FORK: AtomicUsize = AtomicUsize::new(0);
        static CACHE: OwnedTlsCache<usize> = OwnedTlsCache::new(|| 23);
        assert!(CACHE.try_initialize());
        // SAFETY: both mirrors are confined to this thread and cache. Rebinding
        // models the surviving key slot moving to the child's allocator identity.
        unsafe {
            assert_eq!(
                CACHE.try_peek_with_slot(&BEFORE_FORK, |value| *value),
                Some(23)
            );
            let original = BEFORE_FORK.load(Ordering::Acquire);
            assert_ne!(original, 0);
            assert_eq!(
                CACHE.try_peek_with_slot(&AFTER_FORK, |value| *value),
                Some(23)
            );
            assert_eq!(BEFORE_FORK.load(Ordering::Acquire), 0);
            assert_eq!(AFTER_FORK.load(Ordering::Acquire), original);
        }
        CACHE.release_tid(frankenlibc_core::syscall::sys_gettid());
        assert_eq!(AFTER_FORK.load(Ordering::Acquire), 0);
    }

    #[test]
    fn retiring_old_cache_does_not_clear_a_reassigned_mirror() {
        let _cleanup = ThreadTlsCleanup;
        static MIRROR: AtomicUsize = AtomicUsize::new(0);
        static OLD: OwnedTlsCache<usize> = OwnedTlsCache::new(|| 11);
        static NEW: OwnedTlsCache<usize> = OwnedTlsCache::new(|| 29);
        assert!(OLD.try_initialize());
        assert!(NEW.try_initialize());
        // SAFETY: no callback retains a borrow. Clearing the mirror transfers
        // its dedicated ownership from OLD to NEW, as allocator-slot recycling does.
        unsafe {
            assert_eq!(OLD.try_peek_with_slot(&MIRROR, |value| *value), Some(11));
            MIRROR.store(0, Ordering::Release);
            assert_eq!(NEW.try_peek_with_slot(&MIRROR, |value| *value), Some(29));
        }
        let replacement = MIRROR.load(Ordering::Acquire);
        OLD.release_tid(frankenlibc_core::syscall::sys_gettid());
        assert_eq!(MIRROR.load(Ordering::Acquire), replacement);
        // SAFETY: NEW is still the exclusive owner of the mirror and live slot.
        assert_eq!(
            unsafe { NEW.try_peek_with_slot(&MIRROR, |value| *value) },
            Some(29)
        );
        NEW.release_tid(frankenlibc_core::syscall::sys_gettid());
        assert_eq!(MIRROR.load(Ordering::Acquire), 0);
    }

    #[test]
    fn mirror_is_withdrawn_before_payload_drop_repopulates_the_cache() {
        let _cleanup = ThreadTlsCleanup;
        static MIRROR: AtomicUsize = AtomicUsize::new(0);
        static INITIALIZATIONS: AtomicUsize = AtomicUsize::new(0);
        static DROPS: AtomicUsize = AtomicUsize::new(0);
        struct State(usize);
        impl Drop for State {
            fn drop(&mut self) {
                DROPS.fetch_add(1, Ordering::SeqCst);
                assert_eq!(MIRROR.load(Ordering::Acquire), 0);
                if self.0 == 1 {
                    assert!(CACHE.try_initialize());
                    // SAFETY: old publication is withdrawn; the same thread
                    // now owns the replacement slot for this dedicated mirror.
                    assert_eq!(
                        unsafe { CACHE.try_peek_with_slot(&MIRROR, |state| state.0) },
                        Some(2)
                    );
                }
            }
        }
        static CACHE: OwnedTlsCache<State> =
            OwnedTlsCache::new(|| State(INITIALIZATIONS.fetch_add(1, Ordering::SeqCst) + 1));
        let tid = frankenlibc_core::syscall::sys_gettid();
        assert!(CACHE.try_initialize());
        // SAFETY: this thread owns MIRROR exclusively for CACHE.
        assert_eq!(
            unsafe { CACHE.try_peek_with_slot(&MIRROR, |state| state.0) },
            Some(1)
        );
        CACHE.release_tid(tid);
        assert_eq!(DROPS.load(Ordering::SeqCst), 1);
        assert_ne!(MIRROR.load(Ordering::Acquire), 0);
        CACHE.release_tid(tid);
        assert_eq!(DROPS.load(Ordering::SeqCst), 2);
        assert_eq!(MIRROR.load(Ordering::Acquire), 0);
    }

    #[test]
    fn optional_initialization_reentry_returns_unavailable_and_can_retry() {
        let _cleanup = ThreadTlsCleanup;
        static CACHE: OwnedTlsCache<usize> = OwnedTlsCache::new(|| {
            assert!(!CACHE.try_initialize());
            31
        });
        assert!(CACHE.try_initialize());
        assert_eq!(CACHE.try_peek(|value| *value), Some(31));
        CACHE.release_tid(frankenlibc_core::syscall::sys_gettid());
        assert!(CACHE.try_initialize());
        assert_eq!(CACHE.try_peek(|value| *value), Some(31));
    }

    fn assert_optional_cache_child_succeeds(test: &'static str, probe: fn() -> bool) {
        use frankenlibc_core::syscall;
        const CHILD: &str = "FRANKENLIBC_OPTIONAL_CACHE_EXHAUSTION_CHILD";
        // A distinctive raw exit confirms that the requested exact test ran;
        // ordinary success with zero matched tests must not pass this probe.
        const PROBE_OK: i32 = 72;
        if std::env::var(CHILD).ok().as_deref() == Some(test) {
            syscall::sys_alarm(10);
            syscall::sys_exit_group(if probe() { PROBE_OK } else { 1 });
        }
        // Exec provides fresh key registries and fallback locks. A raw fork
        // from a parallel libtest worker could inherit another test's owner.
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--nocapture", "--test-threads=1"])
            .env(CHILD, test)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("start optional cache exhaustion child");
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let mut timed_out = false;
        while child.try_wait().unwrap().is_none() {
            if std::time::Instant::now() >= deadline {
                timed_out = true;
                let _ = child.kill();
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let output = child.wait_with_output().unwrap();
        assert!(
            !timed_out && output.status.code() == Some(PROBE_OK),
            "optional cache probe {test}: timeout={timed_out}, status={}\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    #[test]
    fn optional_cache_mapping_exhaustion_falls_back_without_abort() {
        assert_optional_cache_child_succeeds(
            "owned_tls_cache::tests::optional_cache_mapping_exhaustion_falls_back_without_abort",
            || {
                static CACHE: OwnedTlsCache<usize> = OwnedTlsCache::new(|| 37);
                let limit = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                // SAFETY: only this isolated child loses address-space allocation;
                // raw exit below needs neither malloc nor another mapping.
                let result = unsafe {
                    libc::syscall(
                        libc::SYS_prlimit64,
                        0,
                        libc::RLIMIT_AS,
                        &limit,
                        std::ptr::null::<libc::rlimit>(),
                    )
                };
                result == 0 && !CACHE.try_initialize() && CACHE.try_peek(|_| ()).is_none()
            },
        );
    }

    #[test]
    fn optional_cache_private_key_exhaustion_falls_back_without_abort() {
        assert_optional_cache_child_succeeds(
            "owned_tls_cache::tests::optional_cache_private_key_exhaustion_falls_back_without_abort",
            || {
                use frankenlibc_core::pthread::tls;
                static CACHE: OwnedTlsCache<usize> = OwnedTlsCache::new(|| 41);
                let mut exhausted = false;
                for _ in 0..=tls::PTHREAD_KEYS_MAX {
                    let mut key = tls::InternalTlsKey::default();
                    if tls::internal_tls_key_create(&mut key, None) != 0 {
                        exhausted = true;
                        break;
                    }
                }
                exhausted && !CACHE.try_initialize() && CACHE.try_peek(|_| ()).is_none()
            },
        );
    }

    #[test]
    fn release_tid_reinitializes_the_cache() {
        let _cleanup = ThreadTlsCleanup;
        static CACHE: OwnedTlsCache<usize> = OwnedTlsCache::new(|| 99);
        let tid = frankenlibc_core::syscall::sys_gettid();
        CACHE.with(|v| *v = 123);
        CACHE.release_tid(tid);
        CACHE.with(|v| assert_eq!(*v, 99));
        let mut fork_guard = CACHE.lock_for_fork();
        fork_guard.adopt_and_unlock_in_fork_child();
        CACHE.with(|v| assert_eq!(*v, 99));
    }

    #[test]
    fn release_detaches_the_slot_before_a_destructor_repopulates_the_cache() {
        let _cleanup = ThreadTlsCleanup;
        static INITIALIZATIONS: AtomicUsize = AtomicUsize::new(0);
        static DROPS: AtomicUsize = AtomicUsize::new(0);
        struct State {
            generation: usize,
            value: usize,
        }
        impl Drop for State {
            fn drop(&mut self) {
                DROPS.fetch_add(1, Ordering::SeqCst);
                if self.generation != 1 {
                    return;
                }
                let key = frankenlibc_core::pthread::tls::InternalTlsKey {
                    id: CACHE.key.load(Ordering::Acquire),
                };
                // Check the publication boundary before attempting reentry:
                // overwriting a still-published payload during Drop is invalid.
                assert_eq!(
                    frankenlibc_core::pthread::tls::internal_tls_getspecific(key),
                    0
                );
                let retiring_address = self as *mut Self as usize;
                CACHE.with(|replacement| {
                    assert_ne!(replacement as *mut State as usize, retiring_address);
                    assert_eq!(replacement.generation, 2);
                    replacement.value = 71;
                });
                assert_eq!(self.generation, 1);
                assert_eq!(self.value, 17);
            }
        }
        static CACHE: OwnedTlsCache<State> = OwnedTlsCache::new(|| State {
            generation: INITIALIZATIONS.fetch_add(1, Ordering::SeqCst) + 1,
            value: 17,
        });
        let tid = frankenlibc_core::syscall::sys_gettid();
        CACHE.with(|state| assert_eq!(state.generation, 1));
        CACHE.release_tid(tid);
        assert_eq!(DROPS.load(Ordering::SeqCst), 1);
        assert_eq!(INITIALIZATIONS.load(Ordering::SeqCst), 2);
        CACHE.with(|state| {
            assert_eq!(state.generation, 2);
            assert_eq!(state.value, 71);
        });
        CACHE.release_tid(tid);
        assert_eq!(DROPS.load(Ordering::SeqCst), 2);
        assert_eq!(CACHE.try_peek(|_| ()), None);
    }

    #[test]
    fn release_unwind_leaves_the_cache_ready_for_reinitialization() {
        let _cleanup = ThreadTlsCleanup;
        static DROPS: AtomicUsize = AtomicUsize::new(0);
        struct State(usize);
        impl Drop for State {
            fn drop(&mut self) {
                if DROPS.fetch_add(1, Ordering::SeqCst) == 0 {
                    panic!("owned-cache release unwind");
                }
            }
        }
        static CACHE: OwnedTlsCache<State> = OwnedTlsCache::new(|| State(17));
        let tid = frankenlibc_core::syscall::sys_gettid();
        CACHE.with(|state| state.0 = 71);
        assert!(std::panic::catch_unwind(|| CACHE.release_tid(tid)).is_err());
        assert_eq!(CACHE.try_peek(|_| ()), None);
        CACHE.with(|state| assert_eq!(state.0, 17));
        CACHE.release_tid(tid);
        assert_eq!(DROPS.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn callbacks_on_different_threads_can_run_at_the_same_time() {
        let _cleanup = ThreadTlsCleanup;
        static CACHE: OwnedTlsCache<usize> = OwnedTlsCache::new(|| 1);
        let (tx, rx) = std::sync::mpsc::channel();
        let (worker, received) = CACHE.with(|value| {
            *value = 7;
            let worker = std::thread::spawn(move || {
                let _cleanup = ThreadTlsCleanup;
                CACHE.with(|value| {
                    let initial = *value;
                    *value = 99;
                    tx.send(initial).unwrap();
                });
            });
            // The first callback remains borrowed while the second enters.
            // A process-wide callback lock makes this bounded receive time out.
            let received = rx.recv_timeout(Duration::from_secs(5));
            assert_eq!(*value, 7);
            (worker, received)
        });
        worker.join().unwrap();
        assert_eq!(received.unwrap(), 1);
        CACHE.with(|value| assert_eq!(*value, 7));
    }

    #[test]
    fn recursive_access_is_rejected_without_aliasing_or_poisoning() {
        let _cleanup = ThreadTlsCleanup;
        static CACHE: OwnedTlsCache<usize> = OwnedTlsCache::new(|| 0);
        CACHE.with(|outer| {
            *outer = 7;
            let result = std::panic::catch_unwind(|| CACHE.with(|inner| *inner = 99));
            assert!(result.is_err());
            assert!(CACHE.is_accessed_by_current_thread());
            assert_eq!(*outer, 7);
        });
        assert!(!CACHE.is_accessed_by_current_thread());
        CACHE.with(|value| assert_eq!(*value, 7));
    }

    #[test]
    fn teardown_drops_state_before_the_same_tid_gets_a_fresh_slot() {
        static DROPS: AtomicUsize = AtomicUsize::new(0);
        struct State(usize);
        impl Drop for State {
            fn drop(&mut self) {
                DROPS.fetch_add(1, Ordering::SeqCst);
            }
        }
        static CACHE: OwnedTlsCache<State> = OwnedTlsCache::new(|| State(5));
        CACHE.with(|state| state.0 = 91);
        drop(ThreadTlsCleanup);
        assert_eq!(DROPS.load(Ordering::SeqCst), 1);
        CACHE.with(|state| assert_eq!(state.0, 5));
        drop(ThreadTlsCleanup);
        assert_eq!(DROPS.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn application_key_destructors_still_observe_the_threads_cache_state() {
        use frankenlibc_core::pthread::tls;
        let _keys = PUBLIC_KEY_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        static OBSERVED: AtomicUsize = AtomicUsize::new(0);
        static DROPS: AtomicUsize = AtomicUsize::new(0);
        struct State(usize);
        impl Drop for State {
            fn drop(&mut self) {
                DROPS.fetch_add(1, Ordering::SeqCst);
            }
        }
        static CACHE: OwnedTlsCache<State> = OwnedTlsCache::new(|| State(5));
        unsafe extern "C" fn application_destructor(_: *mut core::ffi::c_void) {
            CACHE.with(|state| OBSERVED.store(state.0, Ordering::SeqCst));
        }
        CACHE.with(|state| state.0 = 91);
        let mut key = tls::PthreadKey::default();
        assert_eq!(
            tls::pthread_key_create(&mut key, Some(application_destructor)),
            0
        );
        assert_eq!(tls::pthread_setspecific(key, 1), 0);
        drop(ThreadTlsCleanup);
        assert_eq!(OBSERVED.load(Ordering::SeqCst), 91);
        assert_eq!(DROPS.load(Ordering::SeqCst), 1);
        assert_eq!(tls::pthread_key_delete(key), 0);
    }

    #[test]
    fn first_cache_access_still_works_after_all_public_keys_are_in_use() {
        use frankenlibc_core::pthread::tls;
        let _keys = PUBLIC_KEY_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _cleanup = ThreadTlsCleanup;
        struct PublicKeys(Vec<tls::PthreadKey>);
        impl Drop for PublicKeys {
            fn drop(&mut self) {
                for key in &self.0 {
                    assert_eq!(tls::pthread_key_delete(*key), 0);
                }
            }
        }
        let mut keys = PublicKeys(Vec::new());
        for _ in 0..tls::PTHREAD_KEYS_MAX {
            let mut key = tls::PthreadKey::default();
            assert_eq!(tls::pthread_key_create(&mut key, None), 0);
            keys.0.push(key);
        }
        assert_eq!(
            tls::pthread_key_create(&mut tls::PthreadKey::default(), None),
            11
        );
        static CACHE: OwnedTlsCache<usize> = OwnedTlsCache::new(|| 73);
        CACHE.with(|value| assert_eq!(*value, 73));
    }

    #[test]
    fn a_destructor_can_repopulate_its_cache_for_the_next_exit_round() {
        static DROPS: AtomicUsize = AtomicUsize::new(0);
        struct State;
        impl Drop for State {
            fn drop(&mut self) {
                if DROPS.fetch_add(1, Ordering::SeqCst) == 0 {
                    CACHE.with(|_| {});
                }
            }
        }
        static CACHE: OwnedTlsCache<State> = OwnedTlsCache::new(|| State);
        CACHE.with(|_| {});
        drop(ThreadTlsCleanup);
        assert_eq!(DROPS.load(Ordering::SeqCst), 2);
        assert!(!CACHE.is_accessed_by_current_thread());
    }

    #[test]
    fn failed_initialization_can_retry_without_dropping_uninitialized_state() {
        let _cleanup = ThreadTlsCleanup;
        static ATTEMPTS: AtomicUsize = AtomicUsize::new(0);
        static CACHE: OwnedTlsCache<usize> = OwnedTlsCache::new(|| {
            if ATTEMPTS.fetch_add(1, Ordering::SeqCst) == 0 {
                panic!("first initialization fails");
            }
            43
        });
        assert!(std::panic::catch_unwind(|| CACHE.with(|_| {})).is_err());
        assert!(!CACHE.is_accessed_by_current_thread());
        CACHE.with(|value| assert_eq!(*value, 43));
        assert_eq!(ATTEMPTS.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn slot_storage_respects_payload_alignment_larger_than_a_page() {
        let _cleanup = ThreadTlsCleanup;
        #[repr(align(8192))]
        struct Aligned(u8);
        static CACHE: OwnedTlsCache<Aligned> = OwnedTlsCache::new(|| Aligned(19));
        CACHE.with(|value| {
            assert_eq!((value as *mut Aligned as usize) % 8192, 0);
            assert_eq!(value.0, 19);
        });
    }

    #[test]
    fn native_thread_exit_runs_the_owned_cache_destructor() {
        let _cleanup = ThreadTlsCleanup;
        static DROPS: AtomicUsize = AtomicUsize::new(0);
        struct State(usize);
        impl Drop for State {
            fn drop(&mut self) {
                DROPS.fetch_add(1, Ordering::SeqCst);
            }
        }
        static CACHE: OwnedTlsCache<State> = OwnedTlsCache::new(|| State(3));
        unsafe extern "C" fn worker(_: *mut core::ffi::c_void) -> *mut core::ffi::c_void {
            // Native clones still inherit hardware TLS. This callback uses
            // only the owned slot, raw syscalls, and atomics, never host malloc.
            CACHE.with(|state| state.0 += 4);
            let value = CACHE
                .try_peek(|state| {
                    // A missing guard is reported before attempting release,
                    // so the regression never dereferences retired storage.
                    if !CACHE.is_accessed_by_current_thread() {
                        return 0;
                    }
                    CACHE.release_tid(frankenlibc_core::syscall::sys_gettid());
                    state.0
                })
                .unwrap_or(0);
            value as *mut core::ffi::c_void
        }
        CACHE.with(|state| state.0 = 55);
        let joined = CACHE.try_peek(|creator| {
            // SAFETY: valid C entry point, no borrowed argument, joined below.
            let handle = unsafe {
                frankenlibc_core::pthread::create_thread(worker as *const () as usize, 0, 0)
            }
            .expect("create native thread");
            // SAFETY: the successful create returned this live, joinable handle.
            let result = unsafe { frankenlibc_core::pthread::join_thread(handle) };
            assert_eq!(creator.0, 55);
            result
        });
        assert_eq!(joined, Some(Ok(7)));
        assert_eq!(DROPS.load(Ordering::SeqCst), 1);
        CACHE.with(|state| assert_eq!(state.0, 55));
    }
}
