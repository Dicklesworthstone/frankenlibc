//! Shared `dlsym` oracle resolution for the `conformance_diff_*` suite (bd-v0388t).
//!
//! ## Why this exists
//!
//! 416 of the differential gates reach glibc through a link-time declaration:
//!
//! ```ignore
//! unsafe extern "C" { fn memccpy(dst: *mut c_void, ..) -> *mut c_void; }
//! ```
//!
//! That is only an oracle if the reference binds to `libc.so.6`. It does not
//! always. Two confirmed cases, both in a plain `cargo test`:
//!
//! - `fma` — the link-time arm did not reach glibc, which is what started the
//!   audit;
//! - `catopen` — converting its arm to `dlsym` turned the gate RED immediately
//!   with `catopen("") errno: fl=22 (EINVAL) glibc=2 (ENOENT)`. glibc's errno
//!   for that call had not changed, so had the arm been reaching glibc the gate
//!   would have been red all along. It was green. **The hollow arm had been
//!   hiding a live divergence.**
//!
//! The audit's running rate is 2 real problems in 8 gates examined. Applied to
//! 416 gates that is not a bookkeeping exercise.
//!
//! ## Why `dlsym` and not a provenance registry
//!
//! An earlier attempt (`conformance_diff_oracle_arm_provenance`) probed symbol
//! provenance with `dladdr` from one test binary. That approach is structurally
//! limited: **resolution is per-binary**, so a registry can only ever certify
//! the binary it lives in, and nothing at runtime can enumerate which other test
//! binaries declare which symbols. Per-gate `dlsym` has no such limit — it is
//! correct in every binary and every build profile, and there is no list to keep
//! in step with the suite.
//!
//! Note also that `dladdr` cannot answer the question on its own: taking the
//! address of an imported function can yield a **PLT stub**, which lives in the
//! executable, so "same object as fl" does not mean "is fl". Only comparing the
//! resolved ADDRESS against fl's own definition settles it, which is what
//! [`host_fn`] does.
//!
//! ## Usage
//!
//! ```ignore
//! #[path = "common/dlsym_oracle.rs"]
//! mod dlsym_oracle;
//! use dlsym_oracle::host_fn;
//!
//! type Memccpy = unsafe extern "C" fn(*mut c_void, *const c_void, c_int, usize) -> *mut c_void;
//!
//! let glibc_memccpy: Memccpy = unsafe {
//!     host_fn(c"memccpy", frankenlibc_abi::string_abi::memccpy as *const ())
//! };
//! ```
//!
//! The second argument is fl's own definition of the same symbol. Passing it is
//! not optional bookkeeping: it is what makes a silently-collapsed oracle fail
//! loudly instead of comparing fl against itself.

#![allow(dead_code)] // each gate uses only the entry points it needs

use std::ffi::{CStr, c_void};

/// Open the objects that between them own glibc's entry points.
///
/// glibc 2.34+ folds libpthread/libdl/librt/libanl into `libc.so.6`, while
/// `libm.so.6` and `libresolv.so.2` remain separate shared objects (and a
/// handful of math entry points such as `copysign` exist in both `libc.so.6`
/// and `libm.so.6` at distinct addresses). Callers get whichever object
/// matches their lookup order.
fn handles() -> [*mut c_void; 3] {
    static HANDLES: std::sync::OnceLock<[usize; 3]> = std::sync::OnceLock::new();
    let cached = *HANDLES.get_or_init(|| {
        let mut out = [0usize; 3];
        // libresolv.so.2 is NOT optional. Proven on this host while converting
        // conformance_diff_loc_codec: libc.so.6 exports neither __loc_aton nor
        // __loc_ntoa, libresolv.so.2 exports both, and a libc-only resolver made all
        // 13 of that gate's tests panic on a null symbol.
        //
        // It also explains why the ORIGINAL link-time declaration worked: the test
        // binary pulls libresolv in transitively, so the linker found the symbol
        // while telling the reader nothing about which object answered. Searching
        // explicitly is what makes the oracle's provenance legible instead of
        // incidental.
        //
        // Order matters: libc first for everything ordinary, then libm, then
        // libresolv. A symbol present in more than one object resolves to the same
        // implementation glibc itself would use.
        for (slot, name) in out
            .iter_mut()
            .zip([c"libc.so.6", c"libm.so.6", c"libresolv.so.2"])
        {
            // SAFETY: name is a NUL-terminated constant; RTLD_LOCAL keeps the handle
            // out of the global namespace so it cannot perturb later resolution.
            *slot =
                unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) } as usize;
        }
        assert!(
            out[0] != 0,
            "dlopen(libc.so.6) failed — the host oracle is unavailable, so this gate \
             cannot run. Treat this as a broken probe, NOT as evidence about fl."
        );
        out
    });
    cached.map(|addr| addr as *mut c_void)
}

/// Resolve `name` in host glibc and return it as a raw code address.
///
/// Panics rather than returning `None` on failure: an unresolvable oracle is a
/// broken probe, and a gate that silently degraded to "no comparison" would be
/// the exact green-while-proving-nothing failure this module exists to prevent.
///
/// `fl_definition` is fl's own export of the same symbol. If the resolved
/// address equals it, the "glibc" arm IS fl and every comparison built on it
/// would pass unconditionally, so that case aborts with an explicit message.
///
/// # Safety
///
/// The caller must transmute the returned address to a function type matching
/// the C declaration of `name`; nothing here can check that.
pub unsafe fn host_addr(name: &CStr, fl_definition: *const ()) -> *mut c_void {
    let mut resolved = std::ptr::null_mut();
    for h in handles() {
        if h.is_null() {
            continue;
        }
        // SAFETY: `h` came from dlopen and `name` is NUL-terminated.
        let sym = unsafe { libc::dlsym(h, name.as_ptr()) };
        if !sym.is_null() {
            resolved = sym;
            break;
        }
    }
    assert!(
        !resolved.is_null(),
        "dlsym({name:?}) found nothing in libc.so.6, libm.so.6 or libresolv.so.2 — \
         the oracle is unavailable, so this gate cannot run. If the symbol lives \
         in another object (libcrypt, libnsl), add it to `handles` rather than \
         falling back to a link-time declaration"
    );
    assert_ne!(
        resolved as usize, fl_definition as usize,
        "the resolved oracle for {name:?} IS fl's own definition — this gate would \
         compare fl against itself and pass unconditionally (bd-v0388t)"
    );
    resolved
}

/// Resolve `name` in host glibc with `libm.so.6` searched before `libc.so.6`.
///
/// Use this for `RTLD_DEEPBIND` fixtures linked with `-lm` (`DT_NEEDED: [libm.so.6, libc.so.6]`),
/// where symbols exported by both libraries at distinct addresses (`copysign`, `frexp`,
/// `ldexp`, `modf`, `scalbn` and their `f` variants) bind to `libm.so.6`.
///
/// # Safety
///
/// Same contract as [`host_addr`].
pub unsafe fn host_math_addr(name: &CStr, fl_definition: *const ()) -> *mut c_void {
    let [libc_h, libm_h, libresolv_h] = handles();
    let mut resolved = std::ptr::null_mut();
    for h in [libm_h, libc_h, libresolv_h] {
        if h.is_null() {
            continue;
        }
        // SAFETY: `h` came from dlopen and `name` is NUL-terminated.
        let sym = unsafe { libc::dlsym(h, name.as_ptr()) };
        if !sym.is_null() {
            resolved = sym;
            break;
        }
    }
    assert!(
        !resolved.is_null(),
        "dlsym({name:?}) found nothing in libm.so.6, libc.so.6 or libresolv.so.2 — \
         the math oracle is unavailable, so this gate cannot run."
    );
    assert_ne!(
        resolved as usize, fl_definition as usize,
        "the resolved math oracle for {name:?} IS fl's own definition — this gate would \
         compare fl against itself and pass unconditionally (bd-v0388t)"
    );
    resolved
}

/// Resolve `name` if the host exports it, or `None` if it does not.
///
/// For symbols glibc reaches through a versioned alias -- `sscanf` is routed to
/// `__isoc23_sscanf` on this platform -- a gate wants to prefer the real entry
/// point and fall back to the plain name rather than panic on the first miss.
/// A resolved address is still checked against fl's own definition, because a
/// fallback that silently returned fl would be exactly the hollow arm this
/// module exists to prevent.
pub unsafe fn host_addr_optional(name: &CStr, fl_definition: *const ()) -> Option<*mut c_void> {
    let mut resolved = std::ptr::null_mut();
    for h in handles() {
        if h.is_null() {
            continue;
        }
        // SAFETY: `h` came from dlopen and `name` is NUL-terminated.
        let sym = unsafe { libc::dlsym(h, name.as_ptr()) };
        if !sym.is_null() {
            resolved = sym;
            break;
        }
    }
    if resolved.is_null() {
        return None;
    }
    assert_ne!(
        resolved as usize, fl_definition as usize,
        "the resolved oracle for {name:?} IS fl's own definition (bd-v0388t)"
    );
    Some(resolved)
}

/// Resolve `name` in host glibc as a callable function pointer of type `F`.
///
/// # Safety
///
/// `F` must be an `unsafe extern "C" fn` type matching the C declaration of
/// `name` exactly. A mismatch is undefined behaviour, and no check here can
/// catch it — this is the one thing the caller must get right by inspection.
pub unsafe fn host_fn<F: Copy>(name: &CStr, fl_definition: *const ()) -> F {
    assert_eq!(
        std::mem::size_of::<F>(),
        std::mem::size_of::<*mut c_void>(),
        "host_fn::<F> requires a plain function pointer, not a fat pointer or a closure"
    );
    // SAFETY: caller guarantees `F` matches the symbol's C signature, and the
    // size assertion above rejects anything that is not a thin pointer.
    unsafe {
        let addr = host_addr(name, fl_definition);
        *(&raw const addr).cast::<F>()
    }
}

/// Resolve `name` at a SPECIFIC symbol version, as a raw code address.
///
/// `dlsym` returns the DEFAULT (newest) version of a symbol. That is not always
/// the contract a gate pins: glibc 2.43 re-cut the whole fromfp family with a
/// CHANGED ABI — `fromfp@@GLIBC_2.43` and friends return their result in the
/// FLOATING argument's type (XMM0), while the compat symbols this suite's
/// golden froze (`fromfp@GLIBC_2.25`, `fromfpf128@GLIBC_2.26`) keep the
/// documented C23 `intmax_t`-in-RAX contract. A `dlsym`-resolved arm for those
/// symbols reads a stale integer register and "returns" garbage that depends on
/// the caller's register state (measured 2026-09-14, bd-7ilguh:
/// `fromfp(+0.0, 0, 8)` read `0xfffffc01` — the ABI did not move, the DEFAULT
/// VERSION did). Pinning the version is the only way to reach the contract the
/// golden records.
///
/// # Safety
///
/// Same contract as [`host_addr`]: the caller must transmute the result to a
/// function type matching the C declaration of `name` at `version`.
pub unsafe fn host_addr_versioned(
    name: &CStr,
    version: &CStr,
    fl_definition: *const (),
) -> *mut c_void {
    let mut resolved = std::ptr::null_mut();
    for h in handles() {
        if h.is_null() {
            continue;
        }
        // SAFETY: `h` came from dlopen; name and version are NUL-terminated.
        let sym = unsafe { libc::dlvsym(h, name.as_ptr(), version.as_ptr()) };
        if !sym.is_null() {
            resolved = sym;
            break;
        }
    }
    assert!(
        !resolved.is_null(),
        "dlvsym({name:?}, {version:?}) found nothing in libc.so.6, libm.so.6 or \
         libresolv.so.2 — the pinned oracle is unavailable, so this gate cannot \
         run. If the host dropped that version, the contract the gate pins moved \
         and the gate needs a decision, not a fallback"
    );
    assert_ne!(
        resolved as usize, fl_definition as usize,
        "the resolved oracle for {name:?}@{version:?} IS fl's own definition — \
         this gate would compare fl against itself and pass unconditionally \
         (bd-v0388t)"
    );
    resolved
}

/// Resolve `name` at a specific symbol version with `libm.so.6` searched before `libc.so.6`.
///
/// The versioned counterpart of [`host_math_addr`], matching `RTLD_DEFAULT` /
/// `RTLD_DEEPBIND` lookup order in binaries whose `DT_NEEDED` lists `libm.so.6`
/// before `libc.so.6`.
///
/// # Safety
///
/// Same contract as [`host_addr_versioned`].
pub unsafe fn host_math_addr_versioned(
    name: &CStr,
    version: &CStr,
    fl_definition: *const (),
) -> *mut c_void {
    let [libc_h, libm_h, libresolv_h] = handles();
    let mut resolved = std::ptr::null_mut();
    for h in [libm_h, libc_h, libresolv_h] {
        if h.is_null() {
            continue;
        }
        // SAFETY: `h` came from dlopen; name and version are NUL-terminated.
        let sym = unsafe { libc::dlvsym(h, name.as_ptr(), version.as_ptr()) };
        if !sym.is_null() {
            resolved = sym;
            break;
        }
    }
    assert!(
        !resolved.is_null(),
        "dlvsym({name:?}, {version:?}) found nothing in libm.so.6, libc.so.6 or \
         libresolv.so.2 — the pinned math oracle is unavailable, so this gate cannot run."
    );
    assert_ne!(
        resolved as usize, fl_definition as usize,
        "the resolved math oracle for {name:?}@{version:?} IS fl's own definition — \
         this gate would compare fl against itself and pass unconditionally \
         (bd-v0388t)"
    );
    resolved
}

/// Resolve `name` at a specific symbol version as a callable function pointer.
///
/// The versioned counterpart of [`host_fn`]; see
/// [`host_addr_versioned`] for why the pin exists.
///
/// # Safety
///
/// `F` must be an `unsafe extern "C" fn` type matching the C declaration of
/// `name` at `version` exactly — no check here can catch a mismatch.
pub unsafe fn host_fn_versioned<F: Copy>(
    name: &CStr,
    version: &CStr,
    fl_definition: *const (),
) -> F {
    assert_eq!(
        std::mem::size_of::<F>(),
        std::mem::size_of::<*mut c_void>(),
        "host_fn_versioned::<F> requires a plain function pointer"
    );
    // SAFETY: caller guarantees `F` matches the symbol's C signature at
    // `version`; the size assertion above rejects non-thin pointers.
    unsafe {
        let addr = host_addr_versioned(name, version, fl_definition);
        *(&raw const addr).cast::<F>()
    }
}
