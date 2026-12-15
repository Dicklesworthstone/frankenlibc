//! ABI layer for virtual memory management functions.
//!
//! Provides the POSIX virtual memory surface: mmap, munmap, mprotect,
//! msync, madvise. All functions route through the membrane RuntimeMathKernel
//! under `ApiFamily::VirtualMemory`.

use std::ffi::{c_int, c_void};

use frankenlibc_core::errno;
use frankenlibc_core::mmap;
use frankenlibc_core::syscall;
use frankenlibc_core::syscall as raw_syscall;
use frankenlibc_membrane::heal::{HealingAction, RepairLogContext, global_healing_policy};
use frankenlibc_membrane::runtime_math::{ApiFamily, MembraneAction};

use crate::errno_abi::set_abi_errno;
use crate::runtime_policy;

// ---------------------------------------------------------------------------
// mmap
// ---------------------------------------------------------------------------

/// POSIX `mmap` — map files or devices into memory.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn mmap(
    addr: *mut c_void,
    length: usize,
    prot: c_int,
    flags: c_int,
    fd: c_int,
    offset: i64,
) -> *mut c_void {
    let (mode, decision) = runtime_policy::decide(
        ApiFamily::VirtualMemory,
        addr as usize,
        length,
        true,
        false,
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::VirtualMemory, decision.profile, 40, true);
        unsafe { set_abi_errno(libc::EPERM) };
        return mmap::MAP_FAILED as *mut c_void;
    }

    if !mmap::valid_mmap_length(length) {
        unsafe { set_abi_errno(libc::EINVAL) };
        runtime_policy::observe(ApiFamily::VirtualMemory, decision.profile, 40, true);
        return mmap::MAP_FAILED as *mut c_void;
    }

    // The kernel judges prot and flags first: it knows MAP_SHARED_VALIDATE,
    // MAP_32BIT, MAP_HUGE_* sizes, MAP_DROPPABLE, PROT_SEM ... that fl's
    // lists do not. Hardened mode repairs only what the kernel REJECTED
    // (EINVAL); rewriting accepted values had turned MAP_SHARED_VALIDATE
    // mappings private and dropped MAP_32BIT.
    let mut result = unsafe { syscall::sys_mmap(addr as *mut u8, length, prot, flags, fd, offset) };
    if mode.heals_enabled()
        && result == Err(libc::EINVAL)
        && (!mmap::valid_prot(prot) || !mmap::valid_map_flags(flags))
    {
        let repair = |requested: c_int, valid: bool, sanitized: c_int| {
            if valid {
                return requested;
            }
            global_healing_policy().record(
                "mmap",
                "mmap",
                &HealingAction::ClampSize {
                    requested: requested as usize,
                    clamped: sanitized as usize,
                },
                RepairLogContext::new(0, Some(addr as usize)),
            );
            sanitized
        };
        let actual_prot = repair(prot, mmap::valid_prot(prot), mmap::PROT_READ);
        let actual_flags = repair(
            flags,
            mmap::valid_map_flags(flags),
            mmap::sanitize_map_flags(flags),
        );
        result = unsafe {
            syscall::sys_mmap(
                addr as *mut u8,
                length,
                actual_prot,
                actual_flags,
                fd,
                offset,
            )
        };
    }

    match result {
        Ok(ptr) => {
            frankenlibc_membrane::page_oracle::bump_arena_mapping_epoch();
            runtime_policy::observe(
                ApiFamily::VirtualMemory,
                decision.profile,
                runtime_policy::scaled_cost(40, length),
                false,
            );
            ptr as *mut c_void
        }
        Err(e) => {
            unsafe { set_abi_errno(e) };
            runtime_policy::observe(
                ApiFamily::VirtualMemory,
                decision.profile,
                runtime_policy::scaled_cost(40, length),
                true,
            );
            mmap::MAP_FAILED as *mut c_void
        }
    }
}

// ---------------------------------------------------------------------------
// munmap
// ---------------------------------------------------------------------------

/// POSIX `munmap` — unmap a region of memory.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn munmap(addr: *mut c_void, length: usize) -> c_int {
    let (_, decision) = runtime_policy::decide(
        ApiFamily::VirtualMemory,
        addr as usize,
        length,
        true,
        false,
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::VirtualMemory, decision.profile, 20, true);
        unsafe { set_abi_errno(libc::EPERM) };
        return -1;
    }

    let rc = match unsafe { syscall::sys_munmap(addr as *mut u8, length) } {
        Ok(()) => {
            frankenlibc_membrane::page_oracle::bump_arena_mapping_epoch();
            0
        }
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    };
    runtime_policy::observe(ApiFamily::VirtualMemory, decision.profile, 20, rc < 0);
    rc
}

// ---------------------------------------------------------------------------
// mprotect
// ---------------------------------------------------------------------------

/// POSIX `mprotect` — set protection on a region of memory.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn mprotect(addr: *mut c_void, length: usize, prot: c_int) -> c_int {
    let (mode, decision) = runtime_policy::decide(
        ApiFamily::VirtualMemory,
        addr as usize,
        length,
        true,
        false,
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::VirtualMemory, decision.profile, 20, true);
        unsafe { set_abi_errno(libc::EPERM) };
        return -1;
    }

    // Kernel first (PROT_GROWSDOWN/GROWSUP, PROT_SEM, PROT_BTI/MTE are valid
    // there); hardened repairs only a prot the kernel rejected.
    let mut result = unsafe { syscall::sys_mprotect(addr as *mut u8, length, prot) };
    if mode.heals_enabled() && result == Err(libc::EINVAL) && !mmap::valid_prot(prot) {
        let sanitized = mmap::PROT_NONE;
        global_healing_policy().record(
            "mmap",
            "mprotect",
            &HealingAction::ClampSize {
                requested: prot as usize,
                clamped: sanitized as usize,
            },
            RepairLogContext::new(0, Some(addr as usize)),
        );
        result = unsafe { syscall::sys_mprotect(addr as *mut u8, length, sanitized) };
    }

    let rc = match result {
        Ok(()) => {
            frankenlibc_membrane::page_oracle::bump_arena_mapping_epoch();
            0
        }
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    };
    runtime_policy::observe(ApiFamily::VirtualMemory, decision.profile, 20, rc < 0);
    rc
}

// ---------------------------------------------------------------------------
// msync
// ---------------------------------------------------------------------------

/// POSIX `msync` — synchronize a file with a memory map.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn msync(addr: *mut c_void, length: usize, flags: c_int) -> c_int {
    unsafe { msync_cp(addr, length, flags) }
}

/// Body of [`msync`] and its alias. Always inlined (rustc ignores inline hints
/// on exported functions): the cancellation point it reaches must see the
/// caller of whichever exported entry point was called
/// (`pthread_abi::at_cancellation_point`).
#[inline(always)]
pub(crate) unsafe fn msync_cp(addr: *mut c_void, length: usize, flags: c_int) -> c_int {
    let (mode, decision) = runtime_policy::decide(
        ApiFamily::VirtualMemory,
        addr as usize,
        length,
        true,
        false,
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::VirtualMemory, decision.profile, 25, true);
        unsafe { set_abi_errno(libc::EPERM) };
        return -1;
    }

    // Kernel first (MS_INVALIDATE alone and 0 are valid there); hardened
    // repairs only flags the kernel rejected.
    let sync = |flags: c_int| unsafe {
        crate::pthread_abi::at_cancellation_point(|| {
            syscall::sys_msync(addr as *mut u8, length, flags)
        })
    };
    let mut result = sync(flags);
    if mode.heals_enabled() && result == Err(libc::EINVAL) && !mmap::valid_msync_flags(flags) {
        let sanitized = mmap::sanitize_msync_flags(flags);
        global_healing_policy().record(
            "mmap",
            "msync",
            &HealingAction::ClampSize {
                requested: flags as usize,
                clamped: sanitized as usize,
            },
            RepairLogContext::new(0, Some(addr as usize)),
        );
        result = sync(sanitized);
    }

    let rc = match result {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    };
    runtime_policy::observe(ApiFamily::VirtualMemory, decision.profile, 25, rc < 0);
    rc
}

// ---------------------------------------------------------------------------
// madvise
// ---------------------------------------------------------------------------

/// POSIX `madvise` — advise the kernel about memory usage patterns.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn madvise(addr: *mut c_void, length: usize, advice: c_int) -> c_int {
    let (mode, decision) = runtime_policy::decide(
        ApiFamily::VirtualMemory,
        addr as usize,
        length,
        false,
        false,
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::VirtualMemory, decision.profile, 15, true);
        unsafe { set_abi_errno(libc::EPERM) };
        return -1;
    }

    // Kernel first. Rewriting advice fl does not list (MADV_FREE, DONTDUMP,
    // WIPEONFORK, DONTFORK, COLD, PAGEOUT, COLLAPSE, GUARD_INSTALL ...) to
    // MADV_NORMAL and reporting success made allocators keep freed memory,
    // put secrets in core dumps, and told TLS libraries that WIPEONFORK
    // protects their RNG state when it did not. Hardened repairs only advice
    // the kernel rejected.
    let mut result = unsafe { syscall::sys_madvise(addr as *mut u8, length, advice) };
    if mode.heals_enabled() && result == Err(libc::EINVAL) && !mmap::valid_madvise(advice) {
        let sanitized = mmap::sanitize_madvise(advice);
        global_healing_policy().record(
            "mmap",
            "madvise",
            &HealingAction::ClampSize {
                requested: advice as usize,
                clamped: sanitized as usize,
            },
            RepairLogContext::new(0, Some(addr as usize)),
        );
        result = unsafe { syscall::sys_madvise(addr as *mut u8, length, sanitized) };
    }

    let rc = match result {
        Ok(()) => {
            frankenlibc_membrane::page_oracle::bump_arena_mapping_epoch();
            0
        }
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    };
    runtime_policy::observe(ApiFamily::VirtualMemory, decision.profile, 15, rc < 0);
    rc
}

// ---------------------------------------------------------------------------
// mlock / munlock / mlockall / munlockall
// ---------------------------------------------------------------------------

/// POSIX `mlock` — lock a range of memory.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn mlock(addr: *const c_void, len: usize) -> c_int {
    match raw_syscall::sys_mlock(addr as usize, len) {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}

/// Linux `mlock2` — lock a range of memory with additional flags.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn mlock2(addr: *const c_void, len: usize, flags: c_int) -> c_int {
    match raw_syscall::sys_mlock2(addr as usize, len, flags) {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}

/// POSIX `munlock` — unlock a range of memory.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn munlock(addr: *const c_void, len: usize) -> c_int {
    match raw_syscall::sys_munlock(addr as usize, len) {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}

/// POSIX `mlockall` — lock all of the calling process's virtual memory.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn mlockall(flags: c_int) -> c_int {
    match raw_syscall::sys_mlockall(flags) {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}

/// POSIX `munlockall` — unlock all of the calling process's virtual memory.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn munlockall() -> c_int {
    let (_, decision) = runtime_policy::decide(ApiFamily::VirtualMemory, 0, 0, false, false, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::VirtualMemory, decision.profile, 15, true);
        unsafe { set_abi_errno(libc::EPERM) };
        return -1;
    }

    match raw_syscall::sys_munlockall() {
        Ok(()) => {
            runtime_policy::observe(ApiFamily::VirtualMemory, decision.profile, 15, false);
            0
        }
        Err(e) => {
            unsafe { set_abi_errno(e) };
            runtime_policy::observe(ApiFamily::VirtualMemory, decision.profile, 15, true);
            -1
        }
    }
}

// ---------------------------------------------------------------------------
// mremap — RawSyscall
// ---------------------------------------------------------------------------

/// Linux `mremap` — remap a virtual memory address.
///
/// The optional fifth argument supplies the target only with `MREMAP_FIXED`.
/// Other calls have four arguments and must not read an absent target.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn mremap(
    old_address: *mut c_void,
    old_size: usize,
    new_size: usize,
    flags: c_int,
    mut args: ...
) -> *mut c_void {
    let new_address = if flags & libc::MREMAP_FIXED != 0 {
        // SAFETY: MREMAP_FIXED requires one additional pointer argument.
        unsafe { args.next_arg::<*mut c_void>() }
    } else {
        std::ptr::null_mut()
    };
    let (_, decision) = runtime_policy::decide(
        ApiFamily::VirtualMemory,
        old_address as usize,
        new_size,
        true,
        true,
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::VirtualMemory, decision.profile, 15, true);
        unsafe { set_abi_errno(errno::ENOMEM) };
        return libc::MAP_FAILED;
    }

    match unsafe {
        raw_syscall::sys_mremap(
            old_address as usize,
            old_size,
            new_size,
            flags,
            new_address as usize,
        )
    } {
        Ok(addr) => {
            frankenlibc_membrane::page_oracle::bump_arena_mapping_epoch();
            runtime_policy::observe(ApiFamily::VirtualMemory, decision.profile, 15, false);
            addr as *mut c_void
        }
        Err(e) => {
            unsafe { set_abi_errno(e) };
            runtime_policy::observe(ApiFamily::VirtualMemory, decision.profile, 15, true);
            libc::MAP_FAILED
        }
    }
}

/// glibc reserved-namespace alias for [`msync`].
///
/// # Safety
///
/// Same as [`msync`].
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __msync(addr: *mut c_void, length: usize, flags: c_int) -> c_int {
    unsafe { msync_cp(addr, length, flags) }
}

/// glibc reserved-namespace alias for [`mremap`].
///
/// # Safety
///
/// Same as [`mremap`].
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __mremap(
    old_address: *mut c_void,
    old_size: usize,
    new_size: usize,
    flags: c_int,
    mut args: ...
) -> *mut c_void {
    let new_address = if flags & libc::MREMAP_FIXED != 0 {
        // SAFETY: the alias has the same optional-argument contract as mremap.
        unsafe { args.next_arg::<*mut c_void>() }
    } else {
        std::ptr::null_mut()
    };
    unsafe { mremap(old_address, old_size, new_size, flags, new_address) }
}
