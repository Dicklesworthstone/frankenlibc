//! ABI layer for process control functions.
//!
//! Provides the POSIX process-control surface: fork, _exit, execve, execvp,
//! waitpid, wait. Ordinary process operations route through the membrane
//! RuntimeMathKernel under `ApiFamily::Process`. Async-signal-safe termination
//! and direct exec entrypoints use only raw syscalls and the leaf errno setter.

#[path = "spawn_protocol.rs"]
mod spawn_protocol;

use std::ffi::{c_char, c_int, c_void};

use frankenlibc_core::process;
use frankenlibc_core::syscall as raw_syscall;
use frankenlibc_membrane::heal::{HealingAction, RepairLogContext, global_healing_policy};
use frankenlibc_membrane::runtime_math::{ApiFamily, MembraneAction};

use crate::errno_abi::set_abi_errno;
use crate::malloc_abi::known_remaining;
use crate::runtime_policy;
use crate::util::scan_c_string;

unsafe extern "C" {
    static mut environ: *mut *mut c_char;
}

/// Snapshot PATH under the same lock as setenv. A spawn child can scan this
/// immutable copy after applying file actions without allocating or taking locks.
fn process_search_path() -> Result<std::borrow::Cow<'static, [u8]>, c_int> {
    crate::stdlib_abi::with_environ_locked(|mut envp| {
        while !envp.is_null() {
            // SAFETY: the lock keeps the NULL-terminated environment vector stable.
            let entry = unsafe { *envp };
            if entry.is_null() {
                break;
            }
            let (len, terminated) =
                unsafe { scan_c_string(entry, known_remaining(entry as usize)) };
            if terminated {
                let bytes = unsafe { std::slice::from_raw_parts(entry.cast::<u8>(), len) };
                if let Some(value) = bytes.strip_prefix(b"PATH=") {
                    let mut path = Vec::new();
                    path.try_reserve_exact(value.len())
                        .map_err(|_| libc::ENOMEM)?;
                    path.extend_from_slice(value);
                    return Ok(std::borrow::Cow::Owned(path));
                }
            }
            envp = unsafe { envp.add(1) };
        }
        Ok(std::borrow::Cow::Borrowed(&b"/bin:/usr/bin"[..]))
    })
}

/// ENOEXEC fallback for the searching exec family, NOT execve or posix_spawnp.
/// Pass the script filename and argv[1..] as individual arguments. A command
/// string would reinterpret spaces, substitutions and shell metacharacters.
/// Returns errno only: successful exec never returns to this address space.
unsafe fn exec_through_shell(
    path: *const c_char,
    argv: *const *const c_char,
    envp: *const *const c_char,
) -> c_int {
    let slots =
        known_remaining(argv as usize).map(|bytes| bytes / std::mem::size_of::<*const c_char>());
    let mut argc = 0usize;
    loop {
        if slots.is_some_and(|slots| argc >= slots) {
            return libc::EFAULT;
        }
        if argc >= c_int::MAX as usize - 1 {
            return libc::E2BIG;
        }
        // SAFETY: caller supplies a NULL-terminated vector; tracked extents
        // are checked before each read, including the terminating slot.
        if unsafe { *argv.add(argc) }.is_null() {
            break;
        }
        argc += 1;
    }

    let mut shell_argv: Vec<*const c_char> = Vec::new();
    // Even argv == {NULL} needs shell, script, NULL. Do not read argv[1]
    // in that case (the terminator may be the last word of a readable page).
    if shell_argv.try_reserve_exact(argc.max(1) + 2).is_err() {
        return libc::ENOMEM;
    }
    shell_argv.push(c"/bin/sh".as_ptr());
    shell_argv.push(path);
    for index in 1..argc {
        // SAFETY: the first pass checked all of these vector slots.
        shell_argv.push(unsafe { *argv.add(index) });
    }
    shell_argv.push(std::ptr::null());
    // SAFETY: the pointer vector is terminated and lives until exec returns;
    // path, argument strings and envp retain their caller-owned lifetimes.
    unsafe {
        raw_syscall::sys_execve(
            c"/bin/sh".as_ptr().cast(),
            shell_argv.as_ptr().cast(),
            envp.cast(),
        )
    }
    .err()
    .unwrap_or(libc::EIO)
}

/// Shared native execvp/execvpe search. Return the final errno without host
/// delegation. PATH always belongs to the caller; envp belongs to the new
/// image, including the implicit shell. Shell-launch failures are terminal.
unsafe fn execvpe_error(
    file: *const c_char,
    argv: *const *const c_char,
    envp: *const *const c_char,
) -> c_int {
    if file.is_null() || argv.is_null() {
        return libc::EFAULT;
    }
    let (file_len, terminated) = unsafe { scan_c_string(file, known_remaining(file as usize)) };
    if !terminated {
        return libc::EFAULT;
    }
    if file_len == 0 {
        return libc::ENOENT;
    }
    // SAFETY: the bounded scan established this readable byte range.
    let file_bytes = unsafe { std::slice::from_raw_parts(file.cast::<u8>(), file_len) };
    if file_bytes.contains(&b'/') {
        let error = unsafe { execve_error(file, argv, envp) };
        return if error == libc::ENOEXEC {
            unsafe { exec_through_shell(file, argv, envp) }
        } else {
            error
        };
    }
    let path = match process_search_path() {
        Ok(path) => path,
        Err(error) => return error,
    };
    unsafe { search_exec_path::<true>(file_bytes, &path, argv, envp) }
}

#[inline]
unsafe fn execve_error(
    file: *const c_char,
    argv: *const *const c_char,
    envp: *const *const c_char,
) -> c_int {
    unsafe { raw_syscall::sys_execve(file.cast(), argv.cast(), envp.cast()) }
        .err()
        .unwrap_or(libc::EIO)
}

/// Build one candidate at a time. The spawn instantiation uses only stack
/// storage and raw execve, even when a candidate returns ENOEXEC.
#[inline(never)]
unsafe fn search_exec_path<const SHELL_FALLBACK: bool>(
    file: &[u8],
    path: &[u8],
    argv: *const *const c_char,
    envp: *const *const c_char,
) -> c_int {
    const CAPACITY: usize = libc::PATH_MAX as usize;
    // A shared-VM spawn child must not reenter an interposed memset/memcpy
    // (or an allocator it calls). Only initialize the bytes sent to execve.
    let mut candidate = std::mem::MaybeUninit::<[u8; CAPACITY]>::uninit();
    let candidate_ptr = candidate.as_mut_ptr().cast::<u8>();
    let mut saw_eacces = false;
    let mut last_error = libc::ENOENT;
    for directory in path.split(|byte| *byte == b':') {
        if directory.len() >= CAPACITY {
            continue;
        }
        let prefix = directory.len() + usize::from(!directory.is_empty());
        if file.len() >= CAPACITY - prefix {
            return libc::ENAMETOOLONG;
        }
        // SAFETY: the capacity checks cover the directory, separator, file
        // and NUL. Volatile byte stores keep the child path independent of
        // the process's potentially interposed bulk-memory routines.
        unsafe {
            for (offset, &byte) in directory.iter().enumerate() {
                candidate_ptr.add(offset).write_volatile(byte);
            }
            if !directory.is_empty() {
                candidate_ptr.add(directory.len()).write(b'/');
            }
            for (offset, &byte) in file.iter().enumerate() {
                candidate_ptr.add(prefix + offset).write_volatile(byte);
            }
            candidate_ptr.add(prefix + file.len()).write(0);
        }
        let candidate_ptr = candidate_ptr.cast::<c_char>();
        let error = unsafe { execve_error(candidate_ptr, argv, envp) };
        if SHELL_FALLBACK && error == libc::ENOEXEC {
            return unsafe { exec_through_shell(candidate_ptr, argv, envp) };
        }
        last_error = error;
        match error {
            libc::EACCES => saw_eacces = true,
            libc::ENOENT | libc::ENOTDIR | libc::ESTALE | libc::ENODEV | libc::ETIMEDOUT => {}
            _ => return error,
        }
    }
    if saw_eacces { libc::EACCES } else { last_error }
}

unsafe fn execvp_via_execve(file: *const c_char, argv: *const *const c_char) -> c_int {
    let error = unsafe { execvpe_error(file, argv, environ as *const *const c_char) };
    unsafe { set_abi_errno(error) };
    -1
}

// ---------------------------------------------------------------------------
// fork
// ---------------------------------------------------------------------------

/// Host glibc's `fork`, when a host libc sits underneath (preload builds).
pub(crate) type HostForkFn = unsafe extern "C" fn() -> libc::pid_t;

/// Resolve [`HostForkFn`]. Call it BEFORE taking any fork lock: the first
/// resolution may read and allocate.
pub(crate) fn host_fork_fn() -> Option<HostForkFn> {
    #[cfg(feature = "standalone")]
    {
        None
    }
    #[cfg(not(feature = "standalone"))]
    {
        static HOST_FORK: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        crate::host_resolve::resolve_host_symbol_cached(&HOST_FORK, "fork")
            // SAFETY: the address is host libc's `pid_t fork(void)`.
            .map(|addr| unsafe { std::mem::transmute::<usize, HostForkFn>(addr) })
    }
}

/// The clone step of `fork`/`daemon`/`forkpty`, run with every fl fork lock held.
///
/// With host glibc loaded this is host `fork`, not a raw clone: fl's hardened
/// and bootstrap paths still allocate from host malloc, whose arena locks only
/// glibc's own fork takes before cloning and resets in the child. A raw clone
/// let the child inherit an arena lock another parent thread held at that
/// instant, and the child's next host allocation blocked forever
/// (fixture_fork_mt, hardened: ~1 run in 10 hung; the child sat in
/// futex_wait on the arena mutex at a 64 MiB-aligned heap + 0x30, the same
/// word a parent thread was waiting on). Host fork also refreshes the TCB's
/// cached tid. Its own atfork list is not ours (fl implements
/// pthread_atfork), so no handler runs twice.
pub(crate) fn clone_for_fork(host_fork: Option<HostForkFn>) -> Result<libc::pid_t, c_int> {
    // Detect a parent created outside this fork boundary before its child
    // could mistakenly attribute the inherited prefix to a grandparent.
    let logging = frankenlibc_membrane::heal::runtime_log_is_configured();
    if logging {
        let _ = frankenlibc_membrane::heal::runtime_log_process_id();
    }
    // Native FrankenLibC threads (both CLONE_SETTLS and shared-TLS) are not
    // registered in glibc NPTL's `stack_used` linked list, so host glibc's
    // `fork()` crashes inside `reclaim_stacks()` dereferencing a null `list`
    // pointer in the child. Fork directly via `sys_clone_fork` when called
    // from a native thread; keep host `fork` for hosted glibc threads.
    let is_native_thread = frankenlibc_core::pthread::thread::current_thread_handle().is_some();
    let result = match host_fork {
        Some(host_fork) if !is_native_thread => {
            let parent_tid = raw_syscall::sys_gettid();
            // SAFETY: plain call of host fork; fl's locks are held by the caller.
            let pid = unsafe { host_fork() };
            if pid == 0 {
                // SAFETY: only the forking thread survives; inherited keyed
                // storage must follow its new TID before child callbacks.
                unsafe { frankenlibc_core::pthread::tls::note_fork_child(parent_tid) };
            }
            if pid < 0 {
                Err(crate::host_resolve::host_errno(libc::EAGAIN))
            } else {
                Ok(pid)
            }
        }
        // `sys_clone_fork` already calls `note_fork_child(parent_tid)` on `ret == 0`.
        _ => raw_syscall::sys_clone_fork(libc::SIGCHLD as usize),
    };
    if result == Ok(0) {
        if logging {
            crate::runtime_policy::snapshot_runtime_counters_in_fork_child();
        }
        // Orphaned once initializers belong to vanished parent threads.
        // Publish the child's generation before fork-guard cleanup or user
        // handlers can need one; _Fork intentionally bypasses this lifecycle.
        crate::pthread_abi::note_once_fork_child();
    }
    result
}

/// Blocks every blockable signal while a fork-like operation crosses from
/// clone into child-side runtime-log reopening.
///
/// The guard restores the calling thread's exact prior mask when dropped in
/// either process. Keeping this wrapper in the process module gives `fork`,
/// `daemon`, and `forkpty` one implementation without exposing the spawn
/// protocol module to unrelated ABI code.
pub(crate) struct ForkSignalMaskGuard {
    _inner: spawn_protocol::SignalMaskGuard,
}

impl ForkSignalMaskGuard {
    pub(crate) fn block_all() -> Result<Self, c_int> {
        spawn_protocol::SignalMaskGuard::block_all().map(|inner| Self { _inner: inner })
    }
}

/// POSIX `fork` — create a child process.
///
/// Calls registered `pthread_atfork` handlers and prepares the membrane
/// pipeline before the clone syscall, then runs child/parent cleanup
/// handlers afterward. This prevents mutex corruption and stale state
/// in the child process.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fork() -> libc::pid_t {
    let (_, decision) = runtime_policy::decide(ApiFamily::Process, 0, 0, true, false, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::Process, decision.profile, 50, true);
        unsafe { set_abi_errno(libc::EAGAIN) };
        return -1;
    }

    let host_fork = host_fork_fn();
    // Run atfork prepare handlers (acquire locks in parent before fork).
    let atfork = crate::pthread_abi::run_atfork_prepare();
    // Loader callbacks may acquire stdio, environment, and allocator locks.
    // Hold the outer loader operation across clone so a vanished thread
    // cannot leave a partially published DSO or an orphaned loader lock.
    let loader_guard = crate::dlfcn_abi::native_fork_prepare();
    // Account cursors are process state; stabilize their short publication
    // locks and files stores before taking environment and allocator locks.
    let account_guard = crate::nss_module::account_fork_prepare();
    // Stdio before the arena shards: normal code takes stdio locks and then
    // allocates, and in hardened mode the registry's first use allocates.
    let stdio_guard = crate::stdio_abi::stdio_fork_prepare();
    // Acquire ENVIRON_LOCK before fork so the child does not inherit a held
    // state from another parent thread mid-setenv. Without this, the child's
    // first getenv/setenv after fork would deadlock waiting for a lock that
    // no thread can ever release in the new address space. (REVIEW round 4:
    // fork-after-setenv deadlock.)
    //
    // It is taken BEFORE the membrane pipeline: setenv holds ENVIRON_LOCK
    // while it copies bytes, and in hardened mode that copy is fl's own
    // validating memcpy, which takes pipeline locks (arena shards, page
    // oracle). Taking the pipeline first deadlocked the parent: fork held the
    // pipeline and waited for ENVIRON_LOCK, a setenv thread held ENVIRON_LOCK
    // and waited for the pipeline (forkstress.c, hardened: hung within 20
    // forks; stacks captured 2026-09-28).
    // Guard carries the parent owner key across clone for adopt_in_fork_child.
    let mut _environ_guard = crate::stdlib_abi::ENVIRON_LOCK.lock();
    // Hold owned-unwind `FRAME_REGISTRY` and resolver `OWNED` after loader/env
    // and before the membrane pipeline / malloc guards (both allocate under
    // lock, and neither acquires loader, stdio, or environ locks).
    let _unwind_guard = crate::owned_unwind_abi::unwind_fork_prepare();
    let _resolv_guard = crate::resolv_state::lock_for_fork();
    // `ready_pipeline`, not `try_global_pipeline`: only a pipeline that exists
    // has locks to hold across the fork, and building one here gave every
    // strict process that forks the whole hardened pipeline (8 MB bloom
    // filter, 16 arena shards) to lock and COW-fault on every later fork.
    let mut _pipeline_guard = match crate::membrane_state::ready_pipeline() {
        Some(pipeline) => match pipeline.try_atfork_prepare() {
            Some(guard) => Some(guard),
            None => {
                drop(_resolv_guard);
                drop(_unwind_guard);
                drop(_environ_guard);
                stdio_guard.release_in_parent();
                account_guard.release_in_parent();
                loader_guard.release_in_parent();
                crate::pthread_abi::run_atfork_parent(&atfork);
                runtime_policy::observe(ApiFamily::Process, decision.profile, 50, true);
                unsafe { set_abi_errno(libc::EAGAIN) };
                return -1;
            }
        },
        None => None,
    };
    let mut _native_tls_heap_guard = crate::util::lock_native_tls_heap_for_fork();
    let mut policy_tls_guard = crate::runtime_policy::lock_policy_tls_for_fork();
    // Taken last and released first: nothing between here and the drop below
    // may allocate or free.
    let malloc_guard = crate::malloc_abi::malloc_fork_prepare();

    // No application handler may run in the child between clone and runtime-
    // log reopen: it would otherwise append through the parent's inherited
    // open-file description. The raw signal-mask guard allocates nothing and
    // restores the caller's exact mask independently in parent and child.
    let signal_guard = match ForkSignalMaskGuard::block_all() {
        Ok(guard) => guard,
        Err(error) => {
            drop(malloc_guard);
            drop(policy_tls_guard);
            drop(_native_tls_heap_guard);
            drop(_pipeline_guard);
            drop(_resolv_guard);
            drop(_unwind_guard);
            drop(_environ_guard);
            stdio_guard.release_in_parent();
            account_guard.release_in_parent();
            loader_guard.release_in_parent();
            crate::pthread_abi::run_atfork_parent(&atfork);
            unsafe { set_abi_errno(error) };
            runtime_policy::observe(ApiFamily::Process, decision.profile, 50, true);
            return -1;
        }
    };

    let pid = clone_for_fork(host_fork);
    if pid == Ok(0) {
        // Re-key ValidationExecutionGuard from parent_tid to child_tid FIRST
        // (raw gettid + atomics only) before any child adoption step can hit
        // a compiler-emitted memset/memcpy into validating string_abi while
        // _pipeline_guard still holds PageOracle/Arena write locks.
        if let Some(ref mut g) = _pipeline_guard {
            g.adopt_in_fork_child();
        }
        frankenlibc_membrane::page_oracle::bump_arena_mapping_epoch();
        policy_tls_guard.adopt_and_unlock_in_fork_child();
        // SAFETY: freshly forked single-threaded child before dropping malloc_guard.
        unsafe { malloc_guard.adopt_in_fork_child() };
        // SAFETY: only the forking thread survives, with signals blocked.
        // Retag before inner guard cleanup can reenter the loader.
        unsafe { loader_guard.adopt_in_child() };
    }
    drop(malloc_guard);
    drop(policy_tls_guard);
    if pid == Ok(0) {
        // Membrane locks held by other parent threads are orphaned now.
        frankenlibc_membrane::util::note_fork_child();
    }
    let pid = match pid {
        Ok(p) => p,
        Err(e) => {
            // Drop guards in failure path before returning so the parent
            // can resume normal env operations.
            drop(_native_tls_heap_guard);
            drop(_pipeline_guard);
            drop(_resolv_guard);
            drop(_unwind_guard);
            drop(_environ_guard);
            stdio_guard.release_in_parent();
            account_guard.release_in_parent();
            loader_guard.release_in_parent();
            drop(signal_guard);
            crate::pthread_abi::run_atfork_parent(&atfork);
            unsafe { set_abi_errno(e) };
            runtime_policy::observe(ApiFamily::Process, decision.profile, 50, true);
            return -1;
        }
    };

    // Both parent and child release their copies of these guards. The ABI lock
    // state lives inline in the static; the guard's Drop releases the lock
    // owned by the current thread on each side of fork. The child's thread has
    // a new TID, so ownership must be handed to it first or the drop is a
    // silent no-op and the lock stays held forever (bd-rc0923-epic-eeuy4f.5).
    if pid == 0 {
        // SAFETY: freshly forked single-threaded child with signals blocked.
        unsafe { _native_tls_heap_guard.adopt_in_fork_child() };
        // SAFETY: freshly forked child (single thread); updates both lock and
        // guard owner_tid so drop(_environ_guard) unlocks cleanly.
        unsafe { _environ_guard.adopt_in_fork_child() };
    }
    drop(_native_tls_heap_guard);
    drop(_pipeline_guard);
    drop(_resolv_guard);
    drop(_unwind_guard);
    drop(_environ_guard);
    // After the arena guard is gone: the child side allocates.
    if pid == 0 {
        stdio_guard.release_in_child();
        account_guard.release_in_child();
        loader_guard.release_in_child();
    } else {
        stdio_guard.release_in_parent();
        account_guard.release_in_parent();
        loader_guard.release_in_parent();
    }

    if pid == 0 {
        // SAFETY: all fork guards are released, this is the sole surviving
        // thread, and every blockable signal remains masked until the inherited
        // sink is replaced below.
        unsafe { frankenlibc_membrane::heal::reopen_runtime_log_in_fork_child() };
        // The forking thread is the child's main thread: pthread_cancel of
        // it must reach glibc with glibc's handle for it. Repair this state
        // before a queued handler can run after the mask is restored.
        crate::pthread_abi::remember_main_thread_host_handle();
        drop(signal_guard);
        // Child: run child handlers to reinitialize state.
        crate::pthread_abi::run_atfork_child(&atfork);
    } else {
        drop(signal_guard);
        // Parent: run parent handlers to release locks.
        crate::pthread_abi::run_atfork_parent(&atfork);
    }

    runtime_policy::observe(ApiFamily::Process, decision.profile, 50, false);
    pid
}

// ---------------------------------------------------------------------------
// _exit
// ---------------------------------------------------------------------------

/// POSIX `_exit` — terminate the calling process immediately.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _exit(status: c_int) -> ! {
    // This is also the escape hatch from a signal handler or a child of
    // _Fork: no mode resolution, telemetry, allocator, TLS initialization or
    // lock may precede exit_group. The kernel already exposes only status's
    // low eight bits to waiters, including for negative and large integers;
    // there is no invalid status for a hardened policy to repair.
    raw_syscall::sys_exit_group(status)
}

/// C99 `_Exit(status)` — capital-E spelling of POSIX `_exit`.
/// Identical contract: terminate the calling process immediately
/// without running atexit handlers, flushing stdio, or invoking
/// signal handlers. Forwards to `_exit`.
///
/// # Safety
///
/// Same as `_exit`: terminates the process; the caller does not
/// return.
#[allow(non_snake_case)]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _Exit(status: c_int) -> ! {
    unsafe { _exit(status) }
}

// ---------------------------------------------------------------------------
// execve
// ---------------------------------------------------------------------------

/// POSIX `execve` — execute a program.
///
/// Must remain async-signal-safe in both modes. The kernel checks the caller's
/// pathname and vectors; policy decisions and post-failure telemetry can take
/// locks inherited from vanished threads after _Fork, or interrupted by a
/// signal. execv/execl/execle share this boundary.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn execve(
    pathname: *const c_char,
    argv: *const *const c_char,
    envp: *const *const c_char,
) -> c_int {
    if pathname.is_null() || argv.is_null() {
        unsafe { crate::errno_abi::set_abi_errno_local(libc::EFAULT) };
        return -1;
    }

    // No userspace dereference or allocation is needed to submit execve.
    // On failure publish exactly its errno, without entering the controller.
    let error = unsafe { execve_error(pathname, argv, envp) };
    unsafe { crate::errno_abi::set_abi_errno_local(error) };
    -1
}

// ---------------------------------------------------------------------------
// execvp
// ---------------------------------------------------------------------------

/// POSIX `execvp` — execute a file, searching PATH.
///
/// Performs PATH search and dispatches via raw `execve` syscalls.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn execvp(file: *const c_char, argv: *const *const c_char) -> c_int {
    if file.is_null() || argv.is_null() {
        unsafe { set_abi_errno(libc::EFAULT) };
        return -1;
    }

    let (_, decision) =
        runtime_policy::decide(ApiFamily::Process, file as usize, 0, true, false, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::Process, decision.profile, 40, true);
        unsafe { set_abi_errno(libc::EPERM) };
        return -1;
    }

    let rc = unsafe { execvp_via_execve(file, argv) };

    // execvp only returns on failure.
    runtime_policy::observe(ApiFamily::Process, decision.profile, 40, true);
    rc
}

// ---------------------------------------------------------------------------
// waitpid
// ---------------------------------------------------------------------------

/// POSIX `waitpid` — wait for a child process to change state.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn waitpid(
    pid: libc::pid_t,
    wstatus: *mut c_int,
    options: c_int,
) -> libc::pid_t {
    unsafe { waitpid_cp(pid, wstatus, options) }
}

/// Body of [`waitpid`] and its aliases. Always inlined (rustc ignores inline
/// hints on exported functions): the cancellation point it reaches must see
/// the caller of whichever exported entry point was called
/// (`pthread_abi::at_cancellation_point`). The same holds for every `*_cp`.
#[inline(always)]
pub(crate) unsafe fn waitpid_cp(
    pid: libc::pid_t,
    wstatus: *mut c_int,
    options: c_int,
) -> libc::pid_t {
    let (mode, decision) =
        runtime_policy::decide(ApiFamily::Process, wstatus as usize, 0, true, false, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::Process, decision.profile, 30, true);
        unsafe { set_abi_errno(libc::EINVAL) };
        return -1;
    }

    // Kernel first: __WALL, __WCLONE and __WNOTHREAD are valid wait4
    // options (debuggers wait with __WALL); hardened repairs only options
    // the kernel rejected. The wait stays in this function's body (no
    // closure): the cancellation point is decided by waitpid's caller.
    let mut opts = options;
    let mut repaired = false;
    let rc = loop {
        let rc = unsafe {
            crate::pthread_abi::cancellation_point_wait4(pid, wstatus, opts, std::ptr::null_mut())
        };
        if !repaired
            && mode.heals_enabled()
            && rc == Err(libc::EINVAL)
            && !process::valid_wait_options(options)
        {
            let sanitized = process::sanitize_wait_options(options);
            global_healing_policy().record(
                "process",
                "waitpid",
                &HealingAction::ClampSize {
                    requested: options as usize,
                    clamped: sanitized as usize,
                },
                RepairLogContext::new(0, None),
            );
            opts = sanitized;
            repaired = true;
            continue;
        }
        break rc;
    };

    match rc {
        Ok(child_pid) => {
            runtime_policy::observe(ApiFamily::Process, decision.profile, 30, false);
            child_pid
        }
        Err(e) => {
            unsafe { set_abi_errno(e) };
            runtime_policy::observe(ApiFamily::Process, decision.profile, 30, true);
            -1
        }
    }
}

// ---------------------------------------------------------------------------
// wait
// ---------------------------------------------------------------------------

/// POSIX `wait` — equivalent to `waitpid(-1, wstatus, 0)`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn wait(wstatus: *mut c_int) -> libc::pid_t {
    unsafe { waitpid_cp(-1, wstatus, 0) }
}

// ---------------------------------------------------------------------------
// wait3
// ---------------------------------------------------------------------------

/// BSD `wait3` — wait for any child with resource usage.
///
/// Equivalent to `wait4(-1, wstatus, options, rusage)`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn wait3(
    wstatus: *mut c_int,
    options: c_int,
    rusage: *mut libc::rusage,
) -> libc::pid_t {
    unsafe { wait4_cp(-1, wstatus, options, rusage) }
}

// ---------------------------------------------------------------------------
// wait4
// ---------------------------------------------------------------------------

/// BSD `wait4` — wait for a specific child with resource usage.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn wait4(
    pid: libc::pid_t,
    wstatus: *mut c_int,
    options: c_int,
    rusage: *mut libc::rusage,
) -> libc::pid_t {
    unsafe { wait4_cp(pid, wstatus, options, rusage) }
}

/// Body of [`wait4`] and its aliases (see [`waitpid_cp`]).
#[inline(always)]
pub(crate) unsafe fn wait4_cp(
    pid: libc::pid_t,
    wstatus: *mut c_int,
    options: c_int,
    rusage: *mut libc::rusage,
) -> libc::pid_t {
    let (_, decision) =
        runtime_policy::decide(ApiFamily::Process, wstatus as usize, 0, true, false, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::Process, decision.profile, 30, true);
        unsafe { set_abi_errno(libc::EINVAL) };
        return -1;
    }

    let rc = unsafe {
        crate::pthread_abi::cancellation_point_wait4(pid, wstatus, options, rusage as *mut u8)
    };

    match rc {
        Ok(child_pid) => {
            runtime_policy::observe(ApiFamily::Process, decision.profile, 30, false);
            child_pid
        }
        Err(e) => {
            unsafe { set_abi_errno(e) };
            runtime_policy::observe(ApiFamily::Process, decision.profile, 30, true);
            -1
        }
    }
}

// ---------------------------------------------------------------------------
// waitid
// ---------------------------------------------------------------------------

/// POSIX `waitid` — wait for a child process to change state (extended).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn waitid(
    idtype: c_int,
    id: libc::id_t,
    infop: *mut libc::siginfo_t,
    options: c_int,
) -> c_int {
    unsafe { waitid_cp(idtype, id, infop, options) }
}

/// Body of [`waitid`] and its aliases (see [`waitpid_cp`]).
#[inline(always)]
pub(crate) unsafe fn waitid_cp(
    idtype: c_int,
    id: libc::id_t,
    infop: *mut libc::siginfo_t,
    options: c_int,
) -> c_int {
    let (_, decision) =
        runtime_policy::decide(ApiFamily::Process, infop as usize, 0, true, false, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::Process, decision.profile, 30, true);
        unsafe { set_abi_errno(libc::EINVAL) };
        return -1;
    }

    let rc = unsafe {
        crate::pthread_abi::cancellation_point_waitid(idtype, id, infop as *mut u8, options)
    };

    match rc {
        Ok(()) => {
            runtime_policy::observe(ApiFamily::Process, decision.profile, 30, false);
            0
        }
        Err(e) => {
            unsafe { set_abi_errno(e) };
            runtime_policy::observe(ApiFamily::Process, decision.profile, 30, true);
            -1
        }
    }
}

/// glibc reserved-namespace alias for [`wait3`].
///
/// # Safety
///
/// Same as [`wait3`].
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __wait3(
    wstatus: *mut c_int,
    options: c_int,
    rusage: *mut libc::rusage,
) -> libc::pid_t {
    unsafe { wait4_cp(-1, wstatus, options, rusage) }
}

/// glibc reserved-namespace alias for [`wait4`].
///
/// # Safety
///
/// Same as [`wait4`].
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __wait4(
    pid: libc::pid_t,
    wstatus: *mut c_int,
    options: c_int,
    rusage: *mut libc::rusage,
) -> libc::pid_t {
    unsafe { wait4_cp(pid, wstatus, options, rusage) }
}

/// glibc reserved-namespace alias for [`waitid`].
///
/// # Safety
///
/// Same as [`waitid`].
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __waitid(
    idtype: c_int,
    id: libc::id_t,
    infop: *mut libc::siginfo_t,
    options: c_int,
) -> c_int {
    unsafe { waitid_cp(idtype, id, infop, options) }
}

// ---------------------------------------------------------------------------
// vfork
// ---------------------------------------------------------------------------

/// Linux `vfork`: suspend the calling thread while the child shares its
/// address space, until exec or exit. Both return directly to the caller.
/// Neither process runs atfork callbacks or mutates libc's fork bookkeeping.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
#[unsafe(naked)]
pub unsafe extern "C" fn vfork() -> libc::pid_t {
    #[cfg(target_arch = "x86_64")]
    core::arch::naked_asm!("jmp {entry}", entry = sym vfork_entry);
    #[cfg(target_arch = "aarch64")]
    core::arch::naked_asm!("b {entry}", entry = sym vfork_entry);
}

// Both public names jump to this local entry. Calling an exported vfork
// through the PLT could bind __vfork to another DSO's implementation.
#[unsafe(naked)]
pub(super) unsafe extern "C" fn vfork_entry() -> libc::pid_t {
    // The child's next call can overwrite our return address on the shared
    // stack. Keep it in a syscall-preserved register, private to each task,
    // then restore it for a normal return (also balances the CET shadow stack).
    #[cfg(target_arch = "x86_64")]
    core::arch::naked_asm!(
        "pop rdi",
        "mov eax, {nr}",
        "syscall",
        "push rdi",
        "test eax, eax",
        "js 2f",
        "ret",
        "2: neg eax",
        "mov edi, eax",
        "jmp {error}",
        nr = const libc::SYS_vfork,
        error = sym vfork_error,
    );
    // AArch64 keeps the return address in x30 across svc. Its Linux syscall
    // table provides clone rather than a separate vfork entry.
    #[cfg(target_arch = "aarch64")]
    core::arch::naked_asm!(
        "mov x0, {flags}",
        "mov x1, xzr",
        "mov x2, xzr",
        "mov x3, xzr",
        "mov x4, xzr",
        "mov x8, {nr}",
        "svc #0",
        "tbnz x0, #63, 2f",
        "ret",
        "2: neg w0, w0",
        "b {error}",
        flags = const (libc::CLONE_VM | libc::CLONE_VFORK | libc::SIGCHLD),
        nr = const libc::SYS_clone,
        error = sym vfork_error,
    );
}

// Entered only on syscall failure, when there is no child sharing the stack.
unsafe extern "C" fn vfork_error(error: c_int) -> libc::pid_t {
    unsafe { crate::errno_abi::set_abi_errno_local(error) };
    -1
}

// ---------------------------------------------------------------------------
// execvpe — native implementation (PATH search + custom environment)
// ---------------------------------------------------------------------------

/// GNU `execvpe` — execute a file with PATH search and custom environment.
///
/// Like `execvp` but uses `envp` instead of the inherited environment.
/// PATH search still uses the caller's environment, not `envp`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn execvpe(
    file: *const c_char,
    argv: *const *const c_char,
    envp: *const *const c_char,
) -> c_int {
    let error = unsafe { execvpe_error(file, argv, envp) };
    unsafe { set_abi_errno(error) };
    -1
}

// ---------------------------------------------------------------------------
// posix_spawn family — Implemented (native fork+exec)
// ---------------------------------------------------------------------------
//
// Native POSIX posix_spawn implementation using fork()+execve()/execvp().
// File actions and spawn attributes use heap-allocated internal representations
// stored behind the opaque pointer the caller provides.
//
// The opaque posix_spawn_file_actions_t and posix_spawnattr_t must be at least
// pointer-sized. We store a `Box<T>` pointer in the first 8 bytes.

/// Internal file action kinds.
enum SpawnFileAction {
    Close(c_int),
    CloseFrom(c_int),
    Dup2 {
        oldfd: c_int,
        newfd: c_int,
    },
    Open {
        fd: c_int,
        path: Vec<u8>,
        oflag: c_int,
        mode: libc::mode_t,
    },
    Chdir {
        path: Vec<u8>,
    },
    Fchdir(c_int),
    TcSetPgrp(c_int),
}

/// Internal file actions list, heap-allocated.
struct SpawnFileActions {
    actions: Vec<SpawnFileAction>,
}

impl SpawnFileActions {
    /// Publish an action only after its storage is available. Dropping an
    /// uncommitted path-owning action also releases its copy on ENOMEM.
    fn append(&mut self, action: SpawnFileAction) -> c_int {
        if self.actions.try_reserve(1).is_err() {
            return libc::ENOMEM;
        }
        self.actions.push(action);
        0
    }
}

/// These C interfaces return ENOMEM; the ordinary Box constructor aborts on
/// allocation failure before the caller can recover. Use the same global
/// allocation layout as Box so the existing destroy paths retain ownership.
fn try_spawn_box<T>(value: T) -> Result<Box<T>, c_int> {
    let layout = std::alloc::Layout::new::<T>();
    let ptr = if layout.size() == 0 {
        std::ptr::NonNull::<T>::dangling().as_ptr()
    } else {
        // SAFETY: Layout::new supplies T's nonzero size and alignment.
        unsafe { std::alloc::alloc(layout).cast::<T>() }
    };
    if ptr.is_null() {
        return Err(libc::ENOMEM);
    }
    // SAFETY: ptr is aligned, uniquely owned storage for T (or the valid
    // dangling representation for a zero-sized T). Initialize it exactly
    // once, then transfer it to Box with the matching global allocator.
    unsafe {
        ptr.write(value);
        Ok(Box::from_raw(ptr))
    }
}

/// Snapshot the caller's pathname, including its terminator, without an
/// infallible Vec growth. Nothing is appended to the action list on failure.
unsafe fn copy_spawn_path(path: *const c_char) -> Result<Vec<u8>, c_int> {
    let (path_len, terminated) = unsafe {
        crate::util::scan_c_string(path, crate::malloc_abi::known_remaining(path as usize))
    };
    if !terminated {
        return Err(libc::EINVAL);
    }
    let capacity = path_len.checked_add(1).ok_or(libc::ENOMEM)?;
    let mut owned = Vec::new();
    owned
        .try_reserve_exact(capacity)
        .map_err(|_| libc::ENOMEM)?;
    // SAFETY: the scan established path_len readable bytes. The owned Vec
    // has room for all bytes and the terminator before either append.
    owned.extend_from_slice(unsafe { std::slice::from_raw_parts(path.cast::<u8>(), path_len) });
    owned.push(0);
    Ok(owned)
}

/// Internal spawn attributes (flags + signal masks, etc.)
#[derive(Default)]
struct SpawnAttrs {
    flags: libc::c_short,
    pgroup: libc::pid_t,
    sigdefault: u64, // signal set bitmask
    sigmask: u64,
    schedpolicy: c_int,
    schedparam_priority: c_int,
    cgroup_fd: c_int,
}

/// GNU cgroup placement is opt-in independently of the stored descriptor.
const POSIX_SPAWN_SETCGROUP: libc::c_short = 0x100;
/// Linux clone3 creates the child in this cgroup before it can execute.
const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;

/// Magic value to tag our internal pointers.
const SPAWN_FA_MAGIC: u64 = 0x4652_414e_4b46_4131; // "FRANKFA1"
const SPAWN_AT_MAGIC: u64 = 0x4652_414e_4b41_5431; // "FRANKAT1"

/// Layout of opaque posix_spawn_file_actions_t (we use first 16 bytes):
///   [0..8]  magic
///   [8..16] pointer to Box<SpawnFileActions>
const FA_MAGIC_OFF: usize = 0;
const FA_PTR_OFF: usize = 8;

/// Layout of opaque posix_spawnattr_t (same pattern):
const AT_MAGIC_OFF: usize = 0;
const AT_PTR_OFF: usize = 8;

/// POSIX `posix_spawn_file_actions_init` — initialize file actions object.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawn_file_actions_init(file_actions: *mut c_void) -> c_int {
    if file_actions.is_null() {
        return libc::EINVAL;
    }
    let fa = match try_spawn_box(SpawnFileActions {
        actions: Vec::new(),
    }) {
        Ok(fa) => fa,
        Err(error) => return error,
    };
    let raw = Box::into_raw(fa);
    let p = file_actions as *mut u8;
    unsafe {
        *(p.add(FA_MAGIC_OFF) as *mut u64) = SPAWN_FA_MAGIC;
        *(p.add(FA_PTR_OFF) as *mut *mut SpawnFileActions) = raw;
    }
    0
}

/// POSIX `posix_spawn_file_actions_destroy` — free file actions object.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawn_file_actions_destroy(file_actions: *mut c_void) -> c_int {
    if file_actions.is_null() {
        return libc::EINVAL;
    }
    let p = file_actions as *mut u8;
    let magic = unsafe { *(p.add(FA_MAGIC_OFF) as *const u64) };
    if magic != SPAWN_FA_MAGIC {
        return libc::EINVAL;
    }
    let raw = unsafe { *(p.add(FA_PTR_OFF) as *const *mut SpawnFileActions) };
    if !raw.is_null() {
        // SAFETY: we allocated this with Box::into_raw in init
        let _ = unsafe { Box::from_raw(raw) };
    }
    unsafe {
        *(p.add(FA_MAGIC_OFF) as *mut u64) = 0;
        *(p.add(FA_PTR_OFF) as *mut *mut SpawnFileActions) = std::ptr::null_mut();
    }
    0
}

/// POSIX `posix_spawnattr_init` — initialize spawn attributes.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_init(attrp: *mut c_void) -> c_int {
    if attrp.is_null() {
        return libc::EINVAL;
    }
    let attr = match try_spawn_box(SpawnAttrs::default()) {
        Ok(attr) => attr,
        Err(error) => return error,
    };
    let raw = Box::into_raw(attr);
    let p = attrp as *mut u8;
    unsafe {
        *(p.add(AT_MAGIC_OFF) as *mut u64) = SPAWN_AT_MAGIC;
        *(p.add(AT_PTR_OFF) as *mut *mut SpawnAttrs) = raw;
    }
    0
}

/// POSIX `posix_spawnattr_destroy` — free spawn attributes.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_destroy(attrp: *mut c_void) -> c_int {
    if attrp.is_null() {
        return libc::EINVAL;
    }
    let p = attrp as *mut u8;
    let magic = unsafe { *(p.add(AT_MAGIC_OFF) as *const u64) };
    if magic != SPAWN_AT_MAGIC {
        return libc::EINVAL;
    }
    let raw = unsafe { *(p.add(AT_PTR_OFF) as *const *mut SpawnAttrs) };
    if !raw.is_null() {
        // SAFETY: we allocated this with Box::into_raw in init
        let _ = unsafe { Box::from_raw(raw) };
    }
    unsafe {
        *(p.add(AT_MAGIC_OFF) as *mut u64) = 0;
        *(p.add(AT_PTR_OFF) as *mut *mut SpawnAttrs) = std::ptr::null_mut();
    }
    0
}

/// Read spawn attrs from opaque pointer. Returns None if null or not initialized.
unsafe fn read_spawn_attrs(attrp: *const c_void) -> Option<&'static SpawnAttrs> {
    if attrp.is_null() {
        return None;
    }
    let p = attrp as *const u8;
    let magic = unsafe { *(p.add(AT_MAGIC_OFF) as *const u64) };
    if magic != SPAWN_AT_MAGIC {
        return None;
    }
    let raw = unsafe { *(p.add(AT_PTR_OFF) as *const *const SpawnAttrs) };
    if raw.is_null() {
        return None;
    }
    Some(unsafe { &*raw })
}

/// Get mutable spawn attrs from opaque pointer.
unsafe fn read_spawn_attrs_mut(attrp: *mut c_void) -> Option<&'static mut SpawnAttrs> {
    if attrp.is_null() {
        return None;
    }
    let p = attrp as *mut u8;
    let magic = unsafe { *(p.add(AT_MAGIC_OFF) as *const u64) };
    if magic != SPAWN_AT_MAGIC {
        return None;
    }
    let raw = unsafe { *(p.add(AT_PTR_OFF) as *const *mut SpawnAttrs) };
    if raw.is_null() {
        return None;
    }
    Some(unsafe { &mut *raw })
}

// ===========================================================================
// posix_spawnattr accessors
// ===========================================================================

/// `posix_spawnattr_getflags` — get spawn attribute flags.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_getflags(
    attrp: *const c_void,
    flags: *mut libc::c_short,
) -> c_int {
    let Some(attr) = (unsafe { read_spawn_attrs(attrp) }) else {
        return libc::EINVAL;
    };
    if flags.is_null() {
        return libc::EINVAL;
    }
    unsafe { *flags = attr.flags };
    0
}

/// `posix_spawnattr_setflags` — set spawn attribute flags.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_setflags(
    attrp: *mut c_void,
    flags: libc::c_short,
) -> c_int {
    // glibc rejects any bits outside the known flag set with EINVAL. ALL_FLAGS
    // (0x1FF) = RESETIDS|SETPGROUP|SETSIGDEF|SETSIGMASK|SETSCHEDPARAM|
    // SETSCHEDULER|USEVFORK|SETSID|SETCGROUP. fl previously stored any value.
    // bd-lkvixl.
    const ALL_FLAGS: libc::c_short = 0x1FF;
    if flags & !ALL_FLAGS != 0 {
        return libc::EINVAL;
    }
    let Some(attr) = (unsafe { read_spawn_attrs_mut(attrp) }) else {
        return libc::EINVAL;
    };
    attr.flags = flags;
    0
}

/// `posix_spawnattr_getsigdefault` — get default signal set.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_getsigdefault(
    attrp: *const c_void,
    sigdefault: *mut libc::sigset_t,
) -> c_int {
    let Some(attr) = (unsafe { read_spawn_attrs(attrp) }) else {
        return libc::EINVAL;
    };
    if sigdefault.is_null() {
        return libc::EINVAL;
    }
    // Store the kernel bit layout: signal N occupies bit N-1, including 64.
    unsafe {
        std::ptr::write_bytes(sigdefault, 0, 1);
        std::ptr::write_unaligned(sigdefault.cast::<u64>(), attr.sigdefault);
    }
    0
}

/// `posix_spawnattr_setsigdefault` — set default signal set.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_setsigdefault(
    attrp: *mut c_void,
    sigdefault: *const libc::sigset_t,
) -> c_int {
    let Some(attr) = (unsafe { read_spawn_attrs_mut(attrp) }) else {
        return libc::EINVAL;
    };
    if sigdefault.is_null() {
        return libc::EINVAL;
    }
    // Linux consumes the first 64 signal bits; do not drop SIGRTMAX.
    attr.sigdefault = unsafe { std::ptr::read_unaligned(sigdefault.cast::<u64>()) };
    0
}

/// `posix_spawnattr_getsigmask` — get signal mask.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_getsigmask(
    attrp: *const c_void,
    sigmask: *mut libc::sigset_t,
) -> c_int {
    let Some(attr) = (unsafe { read_spawn_attrs(attrp) }) else {
        return libc::EINVAL;
    };
    if sigmask.is_null() {
        return libc::EINVAL;
    }
    // Store the kernel bit layout: signal N occupies bit N-1, including 64.
    unsafe {
        std::ptr::write_bytes(sigmask, 0, 1);
        std::ptr::write_unaligned(sigmask.cast::<u64>(), attr.sigmask);
    }
    0
}

/// `posix_spawnattr_setsigmask` — set signal mask.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_setsigmask(
    attrp: *mut c_void,
    sigmask: *const libc::sigset_t,
) -> c_int {
    let Some(attr) = (unsafe { read_spawn_attrs_mut(attrp) }) else {
        return libc::EINVAL;
    };
    if sigmask.is_null() {
        return libc::EINVAL;
    }
    // Linux consumes the first 64 signal bits; do not drop SIGRTMAX.
    attr.sigmask = unsafe { std::ptr::read_unaligned(sigmask.cast::<u64>()) };
    0
}

/// `posix_spawnattr_getpgroup` — get process group.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_getpgroup(
    attrp: *const c_void,
    pgroup: *mut libc::pid_t,
) -> c_int {
    let Some(attr) = (unsafe { read_spawn_attrs(attrp) }) else {
        return libc::EINVAL;
    };
    if pgroup.is_null() {
        return libc::EINVAL;
    }
    unsafe { *pgroup = attr.pgroup };
    0
}

/// `posix_spawnattr_setpgroup` — set process group.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_setpgroup(
    attrp: *mut c_void,
    pgroup: libc::pid_t,
) -> c_int {
    let Some(attr) = (unsafe { read_spawn_attrs_mut(attrp) }) else {
        return libc::EINVAL;
    };
    attr.pgroup = pgroup;
    0
}

/// `posix_spawnattr_getschedparam` — get scheduling parameters.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_getschedparam(
    attrp: *const c_void,
    schedparam: *mut libc::sched_param,
) -> c_int {
    let Some(attr) = (unsafe { read_spawn_attrs(attrp) }) else {
        return libc::EINVAL;
    };
    if schedparam.is_null() {
        return libc::EINVAL;
    }
    unsafe {
        (*schedparam).sched_priority = attr.schedparam_priority;
    }
    0
}

/// `posix_spawnattr_setschedparam` — set scheduling parameters.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_setschedparam(
    attrp: *mut c_void,
    schedparam: *const libc::sched_param,
) -> c_int {
    let Some(attr) = (unsafe { read_spawn_attrs_mut(attrp) }) else {
        return libc::EINVAL;
    };
    if schedparam.is_null() {
        return libc::EINVAL;
    }
    attr.schedparam_priority = unsafe { (*schedparam).sched_priority };
    0
}

/// `posix_spawnattr_getschedpolicy` — get scheduling policy.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_getschedpolicy(
    attrp: *const c_void,
    schedpolicy: *mut c_int,
) -> c_int {
    let Some(attr) = (unsafe { read_spawn_attrs(attrp) }) else {
        return libc::EINVAL;
    };
    if schedpolicy.is_null() {
        return libc::EINVAL;
    }
    unsafe { *schedpolicy = attr.schedpolicy };
    0
}

/// `posix_spawnattr_setschedpolicy` — set scheduling policy.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_setschedpolicy(
    attrp: *mut c_void,
    schedpolicy: c_int,
) -> c_int {
    let Some(attr) = (unsafe { read_spawn_attrs_mut(attrp) }) else {
        return libc::EINVAL;
    };
    attr.schedpolicy = schedpolicy;
    0
}

/// Read file actions from opaque pointer. Returns None if null or not initialized.
unsafe fn read_file_actions(fa_ptr: *const c_void) -> Option<&'static SpawnFileActions> {
    if fa_ptr.is_null() {
        return None;
    }
    let p = fa_ptr as *const u8;
    let magic = unsafe { *(p.add(FA_MAGIC_OFF) as *const u64) };
    if magic != SPAWN_FA_MAGIC {
        return None;
    }
    let raw = unsafe { *(p.add(FA_PTR_OFF) as *const *const SpawnFileActions) };
    if raw.is_null() {
        return None;
    }
    // SAFETY: pointer is valid and was allocated by init
    Some(unsafe { &*raw })
}

unsafe fn read_file_actions_mut(fa_ptr: *mut c_void) -> Option<&'static mut SpawnFileActions> {
    if fa_ptr.is_null() {
        return None;
    }
    let p = fa_ptr as *mut u8;
    let magic = unsafe { *(p.add(FA_MAGIC_OFF) as *const u64) };
    if magic != SPAWN_FA_MAGIC {
        return None;
    }
    let raw = unsafe { *(p.add(FA_PTR_OFF) as *const *mut SpawnFileActions) };
    if raw.is_null() {
        return None;
    }
    Some(unsafe { &mut *raw })
}

/// Apply spawn attributes in the child process.
/// Returns 0 on success, errno on failure.
unsafe fn apply_spawn_attrs(attr: &SpawnAttrs) -> c_int {
    let flags = attr.flags as c_int;

    // The child trampoline has reset dispositions with every signal blocked.
    // Keep SETSID before SETPGROUP and scheduling before the effective-ID drop.
    // The requested/inherited signal mask is installed only after file actions,
    // immediately before exec; no inherited application handler can run here.

    // POSIX_SPAWN_SETSID (glibc >= 2.26, value 0x80; not exposed by the libc
    // crate): the child starts a new session. glibc applies it FIRST, before
    // SETPGROUP (setsid makes the child a session+group leader, and a later
    // SETPGROUP can still move it). fl ignored the flag entirely, so the child
    // stayed in the parent's session. bd-h0ht3b.
    const POSIX_SPAWN_SETSID: c_int = 0x80;
    if flags & POSIX_SPAWN_SETSID != 0
        && let Err(e) = raw_syscall::sys_setsid()
    {
        return e;
    }

    if flags & libc::POSIX_SPAWN_SETPGROUP != 0
        && let Err(e) = raw_syscall::sys_setpgid(0, attr.pgroup)
    {
        return e;
    }

    // Signal dispositions were reset by the raw child trampoline. All
    // blockable signals remain blocked until file actions have completed.

    // Process setscheduler / setparam if requested
    if flags & libc::POSIX_SPAWN_SETSCHEDULER != 0 {
        let param = libc::sched_param {
            sched_priority: attr.schedparam_priority,
        };
        if let Err(e) = unsafe {
            raw_syscall::sys_sched_setscheduler(
                0,
                attr.schedpolicy,
                &param as *const _ as *const u8,
            )
        } {
            return e;
        }
    } else if flags & libc::POSIX_SPAWN_SETSCHEDPARAM != 0 {
        let param = libc::sched_param {
            sched_priority: attr.schedparam_priority,
        };
        if let Err(e) =
            unsafe { raw_syscall::sys_sched_setparam(0, &param as *const _ as *const u8) }
        {
            return e;
        }
    }

    if flags & libc::POSIX_SPAWN_RESETIDS != 0
        && let Err(error) = spawn_protocol::reset_effective_ids()
    {
        return error;
    }

    0
}

/// Apply file actions in the child process (between fork and exec).
/// Returns 0 on success, errno on failure.
unsafe fn apply_file_actions(fa: &SpawnFileActions, error_fd: c_int) -> c_int {
    for action in &fa.actions {
        match action {
            SpawnFileAction::Close(fd) => {
                if let Err(e) = spawn_protocol::close_for_spawn(*fd) {
                    return e;
                }
            }
            SpawnFileAction::Dup2 { oldfd, newfd } => {
                if let Err(e) = spawn_protocol::duplicate_for_spawn(*oldfd, *newfd) {
                    return e;
                }
            }
            SpawnFileAction::Open {
                fd,
                path,
                oflag,
                mode,
            } => {
                // An open action closes its destination before opening. This
                // also makes that descriptor slot available under fd pressure.
                let _ = raw_syscall::sys_close(*fd);
                let opened_fd = match unsafe {
                    raw_syscall::sys_openat(libc::AT_FDCWD, path.as_ptr(), *oflag, *mode)
                } {
                    Ok(f) => f,
                    Err(e) => return e,
                };
                if opened_fd != *fd {
                    if let Err(e) = raw_syscall::sys_dup2(opened_fd, *fd) {
                        let _ = raw_syscall::sys_close(opened_fd);
                        return e;
                    }
                    let _ = raw_syscall::sys_close(opened_fd);
                }
            }
            SpawnFileAction::CloseFrom(from) => {
                if let Err(e) = spawn_protocol::close_from(*from, error_fd) {
                    return e;
                }
            }
            SpawnFileAction::Chdir { path } => {
                if let Err(e) = unsafe { raw_syscall::sys_chdir(path.as_ptr()) } {
                    return e;
                }
            }
            SpawnFileAction::Fchdir(fd) => {
                if let Err(e) = raw_syscall::sys_fchdir(*fd) {
                    return e;
                }
            }
            SpawnFileAction::TcSetPgrp(fd) => {
                const TIOCSPGRP: usize = 0x5410;
                let pgrp = raw_syscall::sys_getpgrp();
                if let Err(e) =
                    unsafe { raw_syscall::sys_ioctl(*fd, TIOCSPGRP, &pgrp as *const i32 as usize) }
                {
                    return e;
                }
            }
        }
    }
    0
}

#[inline]
unsafe fn child_spawn_fail(
    err_fd: c_int,
    err_slot: Option<&std::sync::atomic::AtomicI32>,
    err: c_int,
) -> ! {
    if let Some(slot) = err_slot {
        // CLONE_VM child: the parent reads this once the vfork-style clone
        // returns, i.e. after this exit.
        slot.store(err, std::sync::atomic::Ordering::SeqCst);
        raw_syscall::sys_exit_group(127)
    }
    spawn_protocol::child_fail(err_fd, err)
}

/// Everything the spawn child reads. It lives in the parent's frame, which a
/// `CLONE_VM | CLONE_VFORK` child shares (read-only, by convention) until it
/// execs or exits; the parent is suspended until then.
struct SpawnProgram<'a> {
    spawn_attrs: Option<&'a SpawnAttrs>,
    spawn_actions: Option<&'a SpawnFileActions>,
    file: &'a std::ffi::CStr,
    search_path: Option<&'a [u8]>,
    argv: *const *mut c_char,
    envp: *const *mut c_char,
}

struct SpawnChildContext<'a> {
    program: SpawnProgram<'a>,
    original_mask: u64,
    /// Write end of the error pipe, or -1 when `err_slot` is used.
    err_fd: c_int,
    /// Shared-memory error report for a `CLONE_VM` child (x86_64).
    err_slot: Option<&'a std::sync::atomic::AtomicI32>,
}

/// The spawn child: apply attributes and file actions, then exec. Raw
/// syscalls only (see `spawn_protocol`); never returns.
unsafe extern "C" fn spawn_child_main(ctx: *const SpawnChildContext<'_>) -> ! {
    // SAFETY: the parent keeps the context alive and unmodified until this
    // child execs or exits.
    let ctx = unsafe { &*ctx };
    let program = &ctx.program;
    let err_fd = ctx.err_fd;
    let err_slot = ctx.err_slot;

    let defaults = program
        .spawn_attrs
        .filter(|attr| c_int::from(attr.flags) & libc::POSIX_SPAWN_SETSIGDEF != 0)
        .map_or(0, |attr| attr.sigdefault);
    if let Err(error) = spawn_protocol::reset_child_signals(defaults) {
        unsafe { child_spawn_fail(err_fd, err_slot, error) };
    }

    // Apply spawn attributes if provided
    if let Some(attr) = program.spawn_attrs {
        let err = unsafe { apply_spawn_attrs(attr) };
        if err != 0 {
            unsafe { child_spawn_fail(err_fd, err_slot, err) };
        }
    }

    // Apply file actions if provided
    if let Some(fa) = program.spawn_actions {
        let err = unsafe { apply_file_actions(fa, err_fd) };
        if err != 0 {
            unsafe { child_spawn_fail(err_fd, err_slot, err) };
        }
    }

    let final_mask = program
        .spawn_attrs
        .filter(|attr| c_int::from(attr.flags) & libc::POSIX_SPAWN_SETSIGMASK != 0)
        .map_or(ctx.original_mask, |attr| attr.sigmask);
    if let Err(error) = spawn_protocol::install_signal_mask(final_mask) {
        unsafe { child_spawn_fail(err_fd, err_slot, error) };
    }

    let argv = program.argv.cast::<*const c_char>();
    let envp = program.envp.cast::<*const c_char>();
    // Linux treats a NULL envp as an empty environment. The inherited PATH
    // is only a search input and must never replace the child's envp.
    let error = match program.search_path {
        Some(path) => unsafe {
            search_exec_path::<false>(program.file.to_bytes(), path, argv, envp)
        },
        None => unsafe { execve_error(program.file.as_ptr(), argv, envp) },
    };
    unsafe { child_spawn_fail(err_fd, err_slot, error) };
}

/// Stack for a `CLONE_VM` spawn child.
const SPAWN_CHILD_STACK_SIZE: usize = 64 * 1024;

/// Adapt the spawn entry point to the legacy clone stack trampoline.
#[cfg(target_arch = "x86_64")]
unsafe extern "C" fn legacy_spawn_child(ctx: usize) -> usize {
    // SAFETY: clone_spawn_child keeps the borrowed context alive until the
    // CLONE_VFORK child has exec'd or exited. The child entry never returns.
    unsafe { spawn_child_main(ctx as *const SpawnChildContext<'_>) }
}

/// Create the spawn child with `CLONE_VM | CLONE_VFORK | extra_flags` on its
/// own stack, running `spawn_child_main(ctx)`; returns the child pid in the
/// parent once the child has exec'd or exited. Prefer clone3, falling back to
/// legacy clone only when the kernel or a syscall filter reports ENOSYS and
/// no cgroup placement was requested. Placement must be atomic with creation;
/// moving an already running child through cgroup.procs is not equivalent.
///
/// A full fork copied the parent's page tables for every spawn, although
/// the child only execs: posix_spawn of /bin/true ran ~4.6 ms vs glibc's
/// ~1.3 ms, which uses this same vfork-style clone
/// (bd-rc0923-epic-eeuy4f.25). The child must run on a separate stack: in
/// the parent's frame it would overwrite stack slots the compiler assumes
/// only the parent path uses.
#[cfg(target_arch = "x86_64")]
unsafe fn clone_spawn_child(
    ctx: &SpawnChildContext<'_>,
    extra_flags: u64,
    pidfd: *mut c_int,
    cgroup: Option<c_int>,
) -> Result<c_int, c_int> {
    const CLONE_VM: u64 = 0x0000_0100;
    const CLONE_VFORK: u64 = 0x0000_4000;
    // SAFETY: fresh anonymous mapping, unmapped below once the child is gone.
    let stack = unsafe {
        raw_syscall::sys_mmap(
            std::ptr::null_mut(),
            SPAWN_CHILD_STACK_SIZE,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_STACK,
            -1,
            0,
        )
    }?;
    let args = raw_syscall::CloneArgs {
        flags: CLONE_VM | CLONE_VFORK | extra_flags,
        pidfd: pidfd as u64,
        exit_signal: libc::SIGCHLD as u64,
        stack: stack as u64,
        stack_size: SPAWN_CHILD_STACK_SIZE as u64,
        cgroup: cgroup.map_or(0, |fd| fd as u64),
        ..raw_syscall::CloneArgs::default()
    };
    let ret: isize;
    // SAFETY: clone3 with a new stack: the child resumes after `syscall` with
    // rsp at the (16-byte aligned) top of `stack`, and calls
    // `spawn_child_main(ctx)`, which never returns. The parent sees the pid
    // (or -errno) in rax once the child has exec'd or exited (CLONE_VFORK).
    unsafe {
        core::arch::asm!(
            "syscall",
            "test rax, rax",
            "jnz 2f",
            "xor ebp, ebp",
            "mov rdi, r12",
            "call r13",
            "ud2",
            "2:",
            inlateout("rax") libc::SYS_clone3 as isize => ret,
            in("rdi") &args as *const raw_syscall::CloneArgs,
            in("rsi") std::mem::size_of::<raw_syscall::CloneArgs>(),
            in("r12") ctx as *const SpawnChildContext<'_>,
            in("r13") spawn_child_main as *const () as usize,
            lateout("rcx") _,
            lateout("r11") _,
        );
    }
    let result = if ret == -(libc::ENOSYS as isize) && cgroup.is_some() {
        // GNU's SETCGROUP contract has no legacy-clone fallback. Preserve
        // other kernel errors, including invalid descriptors and E2BIG on
        // older clone3 argument layouts, without creating an unplaced child.
        Err(libc::EOPNOTSUPP)
    } else if ret == -(libc::ENOSYS as isize) {
        // clone3 did not create a child. Reuse its dedicated stack for the
        // legacy clone trampoline, which pops the entry point and argument.
        // CLONE_PIDFD writes atomically through clone's parent_tid argument;
        // do not replace it with a racy pidfd_open after child creation.
        // SAFETY: reserve two aligned words at the end of the fresh mapping.
        let child_sp =
            unsafe { stack.add(SPAWN_CHILD_STACK_SIZE - 2 * std::mem::size_of::<usize>()) }
                .cast::<usize>();
        // SAFETY: both words lie in our writable mapping. CLONE_VFORK keeps
        // this stack and the context alive until the child execs or exits.
        unsafe {
            child_sp.write(legacy_spawn_child as *const () as usize);
            child_sp
                .add(1)
                .write(ctx as *const SpawnChildContext<'_> as usize);
            raw_syscall::sys_clone_thread(
                (CLONE_VM | CLONE_VFORK | extra_flags | libc::SIGCHLD as u64) as usize,
                child_sp as usize,
                pidfd,
                std::ptr::null_mut(),
                0,
            )
        }
    } else if (-4095..0).contains(&ret) {
        Err((-ret) as c_int)
    } else {
        Ok(ret as c_int)
    };
    // SAFETY: either clone failed, or its child has exec'd or exited.
    let _ = unsafe { raw_syscall::sys_munmap(stack, SPAWN_CHILD_STACK_SIZE) };
    result
}

/// Core posix_spawn implementation shared between posix_spawn and posix_spawnp.
/// `search_path` controls whether PATH search is done (posix_spawnp).
struct SpawnRequest {
    pid: *mut libc::pid_t,
    path: *const c_char,
    file_actions: *const c_void,
    attrp: *const c_void,
    argv: *const *mut c_char,
    envp: *const *mut c_char,
    search_path: bool,
    pidfd_out: *mut c_int,
}

unsafe fn posix_spawn_impl(request: SpawnRequest) -> c_int {
    let SpawnRequest {
        pid,
        path,
        file_actions,
        attrp,
        argv,
        envp,
        search_path,
        pidfd_out,
    } = request;

    if path.is_null() || argv.is_null() {
        return libc::EINVAL;
    }

    // Validate optional handles in the parent. A non-null invalid object must
    // not silently turn into an empty action list/default attributes.
    let spawn_attrs = if attrp.is_null() {
        None
    } else {
        match unsafe { read_spawn_attrs(attrp) } {
            Some(value) => Some(value),
            None => return libc::EINVAL,
        }
    };
    let spawn_actions = if file_actions.is_null() {
        None
    } else {
        match unsafe { read_file_actions(file_actions) } {
            Some(value) => Some(value),
            None => return libc::EINVAL,
        }
    };
    let (path_len, terminated) = unsafe {
        crate::util::scan_c_string(path, crate::malloc_abi::known_remaining(path as usize))
    };
    if !terminated {
        return libc::EFAULT;
    }
    let path_slice = unsafe { std::slice::from_raw_parts(path as *const u8, path_len) };
    if path_slice.is_empty() {
        return libc::ENOENT;
    }
    let is_path_search = search_path && !path_slice.contains(&b'/');
    let file_cstr = unsafe {
        std::ffi::CStr::from_bytes_with_nul_unchecked(std::slice::from_raw_parts(
            path as *const u8,
            path_len + 1,
        ))
    };

    let search_dirs = if is_path_search {
        match process_search_path() {
            Ok(path) => Some(path),
            Err(error) => return error,
        }
    } else {
        None
    };

    let program = SpawnProgram {
        spawn_attrs,
        spawn_actions,
        file: file_cstr,
        search_path: search_dirs.as_deref(),
        argv,
        envp,
    };
    // SAFETY: the validated action lists and argument storage outlive launch.
    unsafe { spawn_program(program, pid, pidfd_out) }
}

unsafe fn spawn_program(
    program: SpawnProgram<'_>,
    pid: *mut libc::pid_t,
    pidfd_out: *mut c_int,
) -> c_int {
    let cgroup = program
        .spawn_attrs
        .filter(|attr| attr.flags & POSIX_SPAWN_SETCGROUP != 0)
        .map(|attr| attr.cgroup_fd);

    // CLONE_VFORK makes both parent paths resume after exec or exit. The
    // x86_64 child publishes its errno in shared memory. The separate-VM
    // child writes to a nonblocking pipe; an unrelated fork may inherit
    // that writer, so success cannot depend on observing pipe EOF.
    let child_error = std::sync::atomic::AtomicI32::new(0);
    let use_pipe = cfg!(not(target_arch = "x86_64"));
    let mut err_pipe = [-1_i32; 2];
    if use_pipe
        && let Err(e) = unsafe {
            raw_syscall::sys_pipe2(err_pipe.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK)
        }
    {
        return e;
    }

    // The pipe must not become an implicit source/destination in user actions.
    // closefrom is handled separately by excluding this private descriptor.
    if use_pipe
        && let Err(error) = spawn_protocol::reserve_error_fd(&mut err_pipe[1], |fd| {
            cgroup == Some(fd)
                || program.spawn_actions.is_some_and(|fa| {
                    fa.actions.iter().any(|action| match action {
                        SpawnFileAction::Close(value)
                        | SpawnFileAction::Fchdir(value)
                        | SpawnFileAction::TcSetPgrp(value) => *value == fd,
                        SpawnFileAction::Dup2 { oldfd, newfd } => *oldfd == fd || *newfd == fd,
                        SpawnFileAction::Open {
                            fd: destination, ..
                        } => *destination == fd,
                        SpawnFileAction::CloseFrom(_) | SpawnFileAction::Chdir { .. } => false,
                    })
                })
        })
    {
        let _ = raw_syscall::sys_close(err_pipe[0]);
        let _ = raw_syscall::sys_close(err_pipe[1]);
        return error;
    }

    let signal_guard = match spawn_protocol::SignalMaskGuard::block_all() {
        Ok(guard) => guard,
        Err(error) => {
            let _ = raw_syscall::sys_close(err_pipe[0]);
            let _ = raw_syscall::sys_close(err_pipe[1]);
            return error;
        }
    };
    let mut child_pidfd = -1_i32;
    let want_pidfd = !pidfd_out.is_null();

    let child_context = SpawnChildContext {
        program,
        original_mask: signal_guard.original,
        err_fd: err_pipe[1],
        err_slot: (!use_pipe).then_some(&child_error),
    };
    // Use CLONE_PIDFD when a pidfd is wanted, so the parent receives
    // it in the same kernel operation that creates the child: pidfd_open
    // after the fact has a PID-reuse race for very short-lived children.
    let mut extra_flags = if want_pidfd {
        raw_syscall::CLONE_PIDFD
    } else {
        0
    };
    if cgroup.is_some() {
        extra_flags |= CLONE_INTO_CGROUP;
    }

    #[cfg(target_arch = "x86_64")]
    let spawned =
        unsafe { clone_spawn_child(&child_context, extra_flags, &mut child_pidfd, cgroup) };
    #[cfg(not(target_arch = "x86_64"))]
    let spawned = {
        // Keep the forked address space and stack private. CLONE_VFORK alone
        // supplies the completion barrier for the child's status write.
        let result = if want_pidfd || cgroup.is_some() {
            let args = raw_syscall::CloneArgs {
                flags: extra_flags | libc::CLONE_VFORK as u64,
                pidfd: (&mut child_pidfd as *mut i32).cast::<()>() as u64,
                exit_signal: libc::SIGCHLD as u64,
                cgroup: cgroup.map_or(0, |fd| fd as u64),
                ..raw_syscall::CloneArgs::default()
            };
            unsafe { raw_syscall::sys_clone3(&args, std::mem::size_of::<raw_syscall::CloneArgs>()) }
        } else {
            unsafe { spawn_protocol::clone_for_spawn() }
        };
        if result == Ok(0) {
            // --- Child process (full fork) ---
            let _ = raw_syscall::sys_close(err_pipe[0]);
            unsafe { spawn_child_main(&child_context) };
        }
        if result == Err(libc::ENOSYS) && cgroup.is_some() {
            Err(libc::EOPNOTSUPP)
        } else {
            result
        }
    };
    let child_pid = match spawned {
        Ok(pid) => pid,
        Err(e) => {
            let _ = raw_syscall::sys_close(err_pipe[0]);
            let _ = raw_syscall::sys_close(err_pipe[1]);
            return e;
        }
    };

    // --- Parent process ---
    // The child has exec'd or exited. Restore the calling thread's mask
    // before collecting the launch result.
    drop(signal_guard);
    let child_status = if use_pipe {
        let _ = raw_syscall::sys_close(err_pipe[1]);
        let status = spawn_protocol::read_completed_child_error(err_pipe[0]);
        let _ = raw_syscall::sys_close(err_pipe[0]);
        status
    } else {
        match child_error.load(std::sync::atomic::Ordering::SeqCst) {
            0 => Ok(None),
            error => Ok(Some(error)),
        }
    };

    match child_status {
        Ok(None) => {
            if !pid.is_null() {
                unsafe { *pid = child_pid };
            }
            if want_pidfd {
                unsafe { *pidfd_out = child_pidfd };
            }
            0
        }
        Ok(Some(error)) | Err(error) => {
            if child_pidfd >= 0 {
                let _ = raw_syscall::sys_close(child_pidfd);
            }
            spawn_protocol::reap_failed_child(child_pid);
            if want_pidfd {
                unsafe { *pidfd_out = -1 };
            }
            error
        }
    }
}

/// Launch the shell with the same pre-exec error and signal protocol as
/// posix_spawn. The environment remains stable until the kernel consumes it.
unsafe fn spawn_shell(
    command: *const c_char,
    attrs: Option<&SpawnAttrs>,
    actions: Option<&SpawnFileActions>,
) -> Result<libc::pid_t, c_int> {
    let argv = [
        c"sh".as_ptr().cast_mut(),
        c"-c".as_ptr().cast_mut(),
        c"--".as_ptr().cast_mut(),
        command.cast_mut(),
        std::ptr::null_mut(),
    ];
    crate::stdlib_abi::with_environ_locked(|envp| {
        let program = SpawnProgram {
            spawn_attrs: attrs,
            spawn_actions: actions,
            file: c"/bin/sh",
            search_path: None,
            argv: argv.as_ptr(),
            envp,
        };
        let mut pid = 0;
        // SAFETY: command and the borrowed vectors stay live through exec.
        let error = unsafe { spawn_program(program, &mut pid, std::ptr::null_mut()) };
        if error == 0 { Ok(pid) } else { Err(error) }
    })
}

/// Install the new pipe and close all previous process streams in the shell.
pub(crate) unsafe fn spawn_pipe_shell(
    command: *const c_char,
    child_fd: c_int,
    target: c_int,
    close_fds: impl Iterator<Item = c_int>,
) -> Result<libc::pid_t, c_int> {
    let mut actions = SpawnFileActions {
        actions: Vec::new(),
    };
    for fd in close_fds {
        let error = actions.append(SpawnFileAction::Close(fd));
        if error != 0 {
            return Err(error);
        }
    }
    // Old pipe ends may occupy target. Install the child end last; the
    // same-fd spawn action clears CLOEXEC in the child only. The original
    // child_fd is already CLOEXEC when it is distinct from target.
    let error = actions.append(SpawnFileAction::Dup2 {
        oldfd: child_fd,
        newfd: target,
    });
    if error != 0 {
        return Err(error);
    }
    unsafe { spawn_shell(command, None, Some(&actions)) }
}

pub(crate) unsafe fn spawn_system_shell(
    command: *const c_char,
    sigmask: u64,
    sigdefault: u64,
) -> Result<libc::pid_t, c_int> {
    let attrs = SpawnAttrs {
        flags: (libc::POSIX_SPAWN_SETSIGMASK | libc::POSIX_SPAWN_SETSIGDEF) as libc::c_short,
        sigmask,
        sigdefault,
        ..SpawnAttrs::default()
    };
    unsafe { spawn_shell(command, Some(&attrs), None) }
}

/// GNU `pidfd_spawn`/`pidfd_spawnp` implementation shared by the ABI aliases.
///
/// Unlike `posix_spawn` followed by `pidfd_open`, this uses
/// `CLONE_PIDFD` so the process handle is allocated atomically with child
/// creation, including the x86_64 legacy clone fallback.
pub(crate) unsafe fn pidfd_spawn_impl(
    pidfd: *mut c_int,
    path: *const c_char,
    file_actions: *const c_void,
    attrp: *const c_void,
    argv: *const *mut c_char,
    envp: *const *mut c_char,
    search_path: bool,
) -> c_int {
    if pidfd.is_null() {
        return libc::EINVAL;
    }
    unsafe { *pidfd = -1 };
    unsafe {
        posix_spawn_impl(SpawnRequest {
            pid: std::ptr::null_mut(),
            path,
            file_actions,
            attrp,
            argv,
            envp,
            search_path,
            pidfd_out: pidfd,
        })
    }
}

/// POSIX `posix_spawn` — spawn a new process from a file path.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawn(
    pid: *mut libc::pid_t,
    path: *const c_char,
    file_actions: *const c_void,
    attrp: *const c_void,
    argv: *const *mut c_char,
    envp: *const *mut c_char,
) -> c_int {
    unsafe {
        posix_spawn_impl(SpawnRequest {
            pid,
            path,
            file_actions,
            attrp,
            argv,
            envp,
            search_path: false,
            pidfd_out: std::ptr::null_mut(),
        })
    }
}

/// POSIX `posix_spawnp` — spawn a new process, searching PATH.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnp(
    pid: *mut libc::pid_t,
    file: *const c_char,
    file_actions: *const c_void,
    attrp: *const c_void,
    argv: *const *mut c_char,
    envp: *const *mut c_char,
) -> c_int {
    unsafe {
        posix_spawn_impl(SpawnRequest {
            pid,
            path: file,
            file_actions,
            attrp,
            argv,
            envp,
            search_path: true,
            pidfd_out: std::ptr::null_mut(),
        })
    }
}

/// glibc's file-descriptor validity test for the file-action adders.
///
/// Every adder that takes an fd opens with, in effect,
/// `if (fd < 0 || fd >= __sysconf (_SC_OPEN_MAX)) return EBADF;`. Both halves
/// matter and fl only had the first: measured against live glibc 2.42 on a host
/// whose `_SC_OPEN_MAX` is 1048576,
///
/// ```text
///   addclose(-1)        -> EBADF      addclose(1000000)   -> 0
///   addclose(1048575)   -> 0          addclose(1048576)   -> EBADF
///   addclose(INT_MAX)   -> EBADF
/// ```
///
/// so the bound is the RLIMIT, not `INT_MAX` and not a constant — which is why
/// the gate derives its probe values from `sysconf` at runtime instead of
/// hardcoding one. `addfchdir_np` is the deliberate exception: glibc does not
/// validate there at all (see its own comment). bd-r1cvsg.
fn spawn_valid_fd(fd: c_int) -> bool {
    if fd < 0 {
        return false;
    }
    // SAFETY: sysconf takes an int and has no pointer arguments.
    let open_max = unsafe { crate::unistd_abi::sysconf(libc::_SC_OPEN_MAX) };
    // A negative sysconf means "no determinate limit"; glibc's comparison then
    // cannot reject, so neither do we.
    open_max < 0 || (fd as i64) < open_max as i64
}

/// POSIX `posix_spawn_file_actions_addclose` — add a close action.
/// Returns EBADF if the descriptor number lies outside the process limit.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawn_file_actions_addclose(
    file_actions: *mut c_void,
    fd: c_int,
) -> c_int {
    if file_actions.is_null() {
        return libc::EINVAL;
    }
    if !spawn_valid_fd(fd) {
        return libc::EBADF;
    }
    let Some(fa) = (unsafe { read_file_actions_mut(file_actions) }) else {
        return libc::EINVAL;
    };
    fa.append(SpawnFileAction::Close(fd))
}

/// POSIX `posix_spawn_file_actions_adddup2` — add a dup2 action.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawn_file_actions_adddup2(
    file_actions: *mut c_void,
    oldfd: c_int,
    newfd: c_int,
) -> c_int {
    if file_actions.is_null() {
        return libc::EINVAL;
    }
    if !spawn_valid_fd(oldfd) || !spawn_valid_fd(newfd) {
        return libc::EBADF; // glibc: fd < 0 || fd >= _SC_OPEN_MAX. bd-r1cvsg.
    }
    let Some(fa) = (unsafe { read_file_actions_mut(file_actions) }) else {
        return libc::EINVAL;
    };
    fa.append(SpawnFileAction::Dup2 { oldfd, newfd })
}

/// POSIX `posix_spawn_file_actions_addopen` — add an open action.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawn_file_actions_addopen(
    file_actions: *mut c_void,
    fd: c_int,
    path: *const c_char,
    oflag: c_int,
    mode: libc::mode_t,
) -> c_int {
    if file_actions.is_null() || path.is_null() {
        return libc::EINVAL;
    }
    if !spawn_valid_fd(fd) {
        return libc::EBADF; // glibc: fd < 0 || fd >= _SC_OPEN_MAX. bd-r1cvsg.
    }
    let Some(fa) = (unsafe { read_file_actions_mut(file_actions) }) else {
        return libc::EINVAL;
    };
    let owned_path = match unsafe { copy_spawn_path(path) } {
        Ok(path) => path,
        Err(error) => return error,
    };
    fa.append(SpawnFileAction::Open {
        fd,
        path: owned_path,
        oflag,
        mode,
    })
}

// ---------------------------------------------------------------------------
// posix_spawn_file_actions_addchdir_np — Implemented (glibc 2.29+)
// ---------------------------------------------------------------------------

/// GNU extension `posix_spawn_file_actions_addchdir_np` — add a chdir action.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawn_file_actions_addchdir_np(
    file_actions: *mut c_void,
    path: *const c_char,
) -> c_int {
    if file_actions.is_null() || path.is_null() {
        return libc::EINVAL;
    }
    let Some(fa) = (unsafe { read_file_actions_mut(file_actions) }) else {
        return libc::EINVAL;
    };
    let owned_path = match unsafe { copy_spawn_path(path) } {
        Ok(path) => path,
        Err(error) => return error,
    };
    fa.append(SpawnFileAction::Chdir { path: owned_path })
}

// Hidden POSIX.1-2024 link-time alias for `posix_spawn_file_actions_addchdir`.
//
// Rust `std::process::Command` emits a `WEAK UND posix_spawn_file_actions_addchdir`
// probe even though glibc 2.42 only exports `posix_spawn_file_actions_addchdir_np`.
// Resolving it as a hidden internal alias eliminates the stray `WEAK UND` dynamic
// symbol in standalone `libfrankenlibc_replace.so` without altering the public
// glibc-matched export surface in `libc.map` / `support_matrix.json`.
#[cfg(not(debug_assertions))]
core::arch::global_asm!(
    ".globl posix_spawn_file_actions_addchdir",
    ".hidden posix_spawn_file_actions_addchdir",
    ".set posix_spawn_file_actions_addchdir, posix_spawn_file_actions_addchdir_np",
);

// ---------------------------------------------------------------------------
// posix_spawn_file_actions_addfchdir_np — Implemented (glibc 2.29+)
// ---------------------------------------------------------------------------

/// GNU extension `posix_spawn_file_actions_addfchdir_np` — add an fchdir action.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawn_file_actions_addfchdir_np(
    file_actions: *mut c_void,
    fd: c_int,
) -> c_int {
    if file_actions.is_null() {
        return libc::EINVAL;
    }
    // NO fd validation here, deliberately. Unlike every other adder, glibc's
    // addfchdir_np never calls the validity test, so it accepts -1, INT_MIN and
    // INT_MAX alike and returns 0; a bad fd surfaces at spawn time instead. fl
    // used to reject fd < 0 with EBADF here, which the bd-r1cvsg fix introduced
    // by applying the rule uniformly. Measured against live glibc 2.42:
    //   addfchdir_np(-1) -> 0   addfchdir_np(INT_MIN) -> 0   addfchdir_np(INT_MAX) -> 0
    let Some(fa) = (unsafe { read_file_actions_mut(file_actions) }) else {
        return libc::EINVAL;
    };
    fa.append(SpawnFileAction::Fchdir(fd))
}

pub unsafe fn posix_spawn_file_actions_addclosefrom_np_impl(
    file_actions: *mut c_void,
    from: c_int,
) -> c_int {
    if file_actions.is_null() {
        return libc::EINVAL;
    }
    if !spawn_valid_fd(from) {
        return libc::EBADF; // glibc addclosefrom_np: same validity test. bd-r1cvsg.
    }
    let Some(fa) = (unsafe { read_file_actions_mut(file_actions) }) else {
        return libc::EINVAL;
    };
    fa.append(SpawnFileAction::CloseFrom(from))
}

pub unsafe fn posix_spawn_file_actions_addtcsetpgrp_np_impl(
    file_actions: *mut c_void,
    fd: c_int,
) -> c_int {
    if file_actions.is_null() {
        return libc::EINVAL;
    }
    if !spawn_valid_fd(fd) {
        return libc::EBADF; // glibc: fd < 0 || fd >= _SC_OPEN_MAX. bd-r1cvsg.
    }
    let Some(fa) = (unsafe { read_file_actions_mut(file_actions) }) else {
        return libc::EINVAL;
    };
    fa.append(SpawnFileAction::TcSetPgrp(fd))
}

pub unsafe fn posix_spawnattr_getcgroup_np_impl(attrp: *const c_void, cgroup: *mut c_int) -> c_int {
    let Some(attr) = (unsafe { read_spawn_attrs(attrp) }) else {
        return libc::EINVAL;
    };
    if cgroup.is_null() {
        return libc::EINVAL;
    }
    unsafe {
        *cgroup = attr.cgroup_fd;
    }
    0
}

pub unsafe fn posix_spawnattr_setcgroup_np_impl(attrp: *mut c_void, cgroup: c_int) -> c_int {
    let Some(attr) = (unsafe { read_spawn_attrs_mut(attrp) }) else {
        return libc::EINVAL;
    };
    // Like GNU's other spawn attributes, this stores a value; clone3 validates
    // it only when SETCGROUP is active. Even negative descriptors are inert
    // when the flag is clear, and must remain observable through the getter.
    attr.cgroup_fd = cgroup;
    0
}
