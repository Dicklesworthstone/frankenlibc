//! ABI layer for `<signal.h>` functions.
//!
//! Validates via `frankenlibc_core::signal` helpers, then calls `libc` for
//! actual signal delivery.

use std::ffi::{c_int, c_void};
use std::sync::atomic::{AtomicI32, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use frankenlibc_core::errno;
use frankenlibc_core::signal as signal_core;
use frankenlibc_core::signal::{DEFERRED_SIGINFO_SLOTS, DeferredSignalTable};
use frankenlibc_core::syscall;
use frankenlibc_core::syscall as raw_syscall;
use frankenlibc_membrane::hji_reachability::{HjiReachabilityController, ReachState};
use frankenlibc_membrane::runtime_math::{ApiFamily, MembraneAction, ValidationProfile};

use crate::errno_abi::set_abi_errno;
use crate::runtime_policy;

// SI_QUEUE uses the naturally aligned siginfo union, not the byte immediately
// following its three int fields. On both supported LP64 Linux targets the
// payload starts at byte 16: pid at 16, uid at 20, and sigval at 24.
#[repr(C)]
struct QueuedSignalPayload {
    pid: libc::pid_t,
    uid: libc::uid_t,
    value: libc::sigval,
}

#[repr(C)]
struct QueuedSignalInfoPrefix {
    _signo: c_int,
    _errno: c_int,
    _code: c_int,
    payload: QueuedSignalPayload,
}

const _: () = {
    assert!(
        std::mem::size_of::<QueuedSignalInfoPrefix>() <= std::mem::size_of::<libc::siginfo_t>()
    );
    assert!(
        std::mem::align_of::<QueuedSignalInfoPrefix>() <= std::mem::align_of::<libc::siginfo_t>()
    );
};

/// Construct Linux SI_QUEUE metadata shared by process and thread delivery.
#[inline]
pub(crate) fn queued_signal_info(
    signal: c_int,
    pid: libc::pid_t,
    uid: libc::uid_t,
    value: libc::sigval,
) -> libc::siginfo_t {
    // SAFETY: siginfo_t contains plain integer/pointer storage; zeroing also
    // initializes every unused union byte before the kernel copies the record.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    info.si_signo = signal;
    info.si_code = libc::SI_QUEUE;
    let prefix = (&raw mut info).cast::<QueuedSignalInfoPrefix>();
    // SAFETY: repr(C) supplies the Linux queue payload alignment, and the
    // compile-time checks establish that the prefix fits the live, aligned
    // siginfo_t. Write each field individually, leaving the zeroed header and
    // union padding intact instead of copying uninitialized struct padding.
    unsafe {
        std::ptr::addr_of_mut!((*prefix).payload.pid).write(pid);
        std::ptr::addr_of_mut!((*prefix).payload.uid).write(uid);
        std::ptr::addr_of_mut!((*prefix).payload.value).write(value);
    }
    info
}

/// Highest signal number this ABI tracks per thread.
///
/// 64 = `SIGRTMAX` on Linux. It was 128, and the upper half was unreachable: the kernel
/// cannot deliver a signal above `SIGRTMAX`, and `sigaction` on one already fails — a
/// differential against live glibc confirms both reject 65, 100, 128 and 129 identically.
///
/// The cost of tracking them was not small. `DEFERRED_SIGNALS` is
/// `[DeferredSignalSlot; MAX_TRACKED_SIGNAL + 1]` and each slot embeds a whole
/// `libc::ucontext_t` (with its 512-byte fpregs area) plus a `siginfo_t`, so the array was
/// **142,416 bytes of per-thread TLS — 72% of this library's entire 197,688-byte `PT_TLS`
/// block**, against glibc's 136 bytes total. Halving the bound removes ~70 KB per thread.
///
/// That block is what stands between fl and initial-exec TLS: attribution of hardened
/// `strlen` puts `__tls_get_addr` at 336 Ir, 18.4% of the entry, and initial-exec would
/// remove it — but a dlopen'd object using initial-exec must fit the loader's surplus
/// static TLS, which 197 KB cannot. (Note `dlopen` itself works today precisely BECAUSE fl
/// uses global-dynamic TLS; the blocker is the model switch, not `dlopen` as such.)
///
/// `take_deferred_signals` also scans `1..=MAX_TRACKED_SIGNAL` on every flush, so this
/// halves that loop as well.
const MAX_TRACKED_SIGNAL: usize = 64;
const HJI_WARMUP_OBSERVATIONS: usize = 64;
const SIGNAL_ABBREVS: [&[u8]; 32] = [
    b"\0",       // 0 (not returned by sigabbrev_np)
    b"HUP\0",    // 1
    b"INT\0",    // 2
    b"QUIT\0",   // 3
    b"ILL\0",    // 4
    b"TRAP\0",   // 5
    b"ABRT\0",   // 6
    b"BUS\0",    // 7
    b"FPE\0",    // 8
    b"KILL\0",   // 9
    b"USR1\0",   // 10
    b"SEGV\0",   // 11
    b"USR2\0",   // 12
    b"PIPE\0",   // 13
    b"ALRM\0",   // 14
    b"TERM\0",   // 15
    b"STKFLT\0", // 16
    b"CHLD\0",   // 17
    b"CONT\0",   // 18
    b"STOP\0",   // 19
    b"TSTP\0",   // 20
    b"TTIN\0",   // 21
    b"TTOU\0",   // 22
    b"URG\0",    // 23
    b"XCPU\0",   // 24
    b"XFSZ\0",   // 25
    b"VTALRM\0", // 26
    b"PROF\0",   // 27
    b"WINCH\0",  // 28
    b"POLL\0",   // 29
    b"PWR\0",    // 30
    b"SYS\0",    // 31
];
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const SA_RESTORER_FLAG: c_int = 0x04000000;

fn sigabbrev_bytes(sig: c_int) -> Option<&'static [u8]> {
    if sig <= 0 {
        return None;
    }
    SIGNAL_ABBREVS.get(sig as usize).copied()
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[repr(C)]
#[derive(Clone, Copy)]
struct KernelSigaction {
    sa_handler: usize,
    sa_flags: usize,
    sa_restorer: usize,
    sa_mask: libc::c_ulong,
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
impl KernelSigaction {
    const fn zeroed() -> Self {
        Self {
            sa_handler: 0,
            sa_flags: 0,
            sa_restorer: 0,
            sa_mask: 0,
        }
    }
}

// The x86_64 Linux signal restorer: the kernel returns here when a handler
// returns, and it must issue a bare rt_sigreturn. Unwinders (libgcc, used by
// glibc's backtrace) look up a return address's FDE at `ra - 1`; with the
// restorer at a function boundary that lands in the PREVIOUS function's FDE,
// and backtrace() from a signal handler stopped there -- or crashed, inside
// a SIGSEGV handler (CPython's faulthandler). glibc's __restore_rt is
// preceded by a nop for this reason. Here the nop has no FDE either, so the
// unwinder falls back to recognizing the exact bytes at `ra`
// (48 c7 c0 0f 00 00 00 0f 05: mov $15,%rax; syscall) and reads the
// interrupted registers from the ucontext the kernel pushed.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
std::arch::global_asm!(
    ".pushsection .text.frankenlibc_signal_restorer,\"ax\",@progbits",
    ".p2align 4",
    "nop",
    ".globl frankenlibc_signal_restorer",
    ".hidden frankenlibc_signal_restorer",
    ".type frankenlibc_signal_restorer,@function",
    "frankenlibc_signal_restorer:",
    "mov rax, 15",
    "syscall",
    "ud2",
    ".size frankenlibc_signal_restorer, . - frankenlibc_signal_restorer",
    ".popsection",
);

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
unsafe extern "C" {
    fn frankenlibc_signal_restorer();
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn signal_restorer_trampoline_addr() -> usize {
    frankenlibc_signal_restorer as *const () as usize
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn sigset_first_word(set: &libc::sigset_t) -> libc::c_ulong {
    // SAFETY: rt_sigaction consumes only the first kernel-sized word.
    unsafe { *(set as *const libc::sigset_t).cast::<libc::c_ulong>() }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn write_sigset_first_word(set: &mut libc::sigset_t, value: libc::c_ulong) {
    // SAFETY: the caller zero-initializes the rest of the sigset_t storage.
    unsafe {
        *(set as *mut libc::sigset_t).cast::<libc::c_ulong>() = value;
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn user_to_kernel_sigaction(act: &libc::sigaction) -> KernelSigaction {
    KernelSigaction {
        sa_handler: act.sa_sigaction,
        // Zero-extend flags: `SA_RESETHAND` is `0x8000_0000` (negative as `c_int`)
        // and would otherwise sign-extend upper 32 bits to `0xffff_ffff_8000_0000`.
        sa_flags: (act.sa_flags as u32) as usize,
        sa_restorer: act.sa_restorer.map_or(0usize, |restorer| restorer as usize),
        sa_mask: sigset_first_word(&act.sa_mask)
            & !(signal_core::GLIBC_RESERVED_SIGNAL_MASK as libc::c_ulong),
    }
}

/// Filter NPTL/FrankenLibC reserved internal signals (32/33) out of a user
/// `sigset_t` via a kernel-validated fault-safe copy (`copy_user_bytes_raw`),
/// preserving exact kernel `-EFAULT` behavior on null, `PROT_NONE`, unmapped,
/// page-crossing, or non-canonical pointers.
#[inline]
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) unsafe fn filter_reserved_sigset_for_wait(
    set: *const u8,
    scratch: &mut libc::c_ulong,
) -> *const u8 {
    if set.is_null() {
        return set;
    }
    let mut word0: libc::c_ulong = 0;
    let copied = unsafe {
        crate::io_abi::iov_snapshot::copy_user_bytes_raw(
            set,
            (&raw mut word0).cast::<u8>(),
            core::mem::size_of::<libc::c_ulong>(),
        )
    };
    let got_word = match copied {
        Ok(()) => true,
        Err(libc::EFAULT) => false,
        Err(_) => {
            // Seccomp (`ENOSYS`/`EPERM`/`EACCES`) or fd exhaustion (`EMFILE`/`ENFILE`)
            // prevented `process_vm_readv`/`pipe2` probing; if `set` is a canonical
            // user-space address, read it directly (the kernel syscall will read it
            // immediately anyway) so reserved signal 32 (`NATIVE_SIGCANCEL`) is still stripped.
            let addr = set as usize;
            let user_canonical = (4096..(1usize << 56)).contains(&addr);
            if user_canonical {
                // SAFETY: non-null canonical user address that the kernel will read next.
                word0 = unsafe { core::ptr::read_unaligned(set.cast::<libc::c_ulong>()) };
                true
            } else {
                false
            }
        }
    };
    if got_word {
        let reserved = signal_core::GLIBC_RESERVED_SIGNAL_MASK as libc::c_ulong;
        if word0 & reserved != 0 {
            *scratch = word0 & !reserved;
            return std::ptr::from_ref(scratch).cast::<u8>();
        }
    }
    set
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn kernel_to_user_sigaction(act: &KernelSigaction) -> libc::sigaction {
    let mut user = unsafe { std::mem::zeroed::<libc::sigaction>() };
    user.sa_sigaction = act.sa_handler;
    user.sa_flags = act.sa_flags as c_int;
    if act.sa_restorer != 0 {
        // SAFETY: kernel-provided restorer address is surfaced verbatim.
        user.sa_restorer =
            unsafe { std::mem::transmute::<usize, Option<extern "C" fn()>>(act.sa_restorer) };
    }
    write_sigset_first_word(&mut user.sa_mask, act.sa_mask);
    user
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SignalSafetyClassification {
    Safe = 0,
    DeferSignal = 1,
    MaskRequired = 2,
}

impl SignalSafetyClassification {
    const fn as_u8(self) -> u8 {
        self as u8
    }

    const fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::Safe,
            1 => Self::DeferSignal,
            _ => Self::MaskRequired,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum SignalCriticalSectionKind {
    MallocArenaLockAcquire = 0,
    MallocFastbinMutation = 1,
    MallocLargebinLink = 2,
    PtrValidatorTlsCache = 3,
    PtrValidatorArenaLookup = 4,
    PtrValidatorFingerprint = 5,
    PtrValidatorCanaryCheck = 6,
    RuntimePolicyDecision = 7,
    SetjmpContextTransfer = 8,
    StdioRegistryFlush = 9,
}

impl SignalCriticalSectionKind {
    const COUNT: usize = Self::StdioRegistryFlush as usize + 1;
    const ALL: [Self; Self::COUNT] = [
        Self::MallocArenaLockAcquire,
        Self::MallocFastbinMutation,
        Self::MallocLargebinLink,
        Self::PtrValidatorTlsCache,
        Self::PtrValidatorArenaLookup,
        Self::PtrValidatorFingerprint,
        Self::PtrValidatorCanaryCheck,
        Self::RuntimePolicyDecision,
        Self::SetjmpContextTransfer,
        Self::StdioRegistryFlush,
    ];

    const fn risk_ppm(self) -> u32 {
        match self {
            Self::MallocArenaLockAcquire => 820_000,
            Self::MallocFastbinMutation => 780_000,
            Self::MallocLargebinLink => 860_000,
            Self::PtrValidatorTlsCache => 180_000,
            Self::PtrValidatorArenaLookup => 420_000,
            Self::PtrValidatorFingerprint => 510_000,
            Self::PtrValidatorCanaryCheck => 560_000,
            Self::RuntimePolicyDecision => 320_000,
            Self::SetjmpContextTransfer => 900_000,
            Self::StdioRegistryFlush => 470_000,
        }
    }

    const fn latency_ns(self) -> u64 {
        match self {
            Self::MallocArenaLockAcquire => 90_000,
            Self::MallocFastbinMutation => 70_000,
            Self::MallocLargebinLink => 120_000,
            Self::PtrValidatorTlsCache => 400,
            Self::PtrValidatorArenaLookup => 5_000,
            Self::PtrValidatorFingerprint => 12_000,
            Self::PtrValidatorCanaryCheck => 18_000,
            Self::RuntimePolicyDecision => 2_000,
            Self::SetjmpContextTransfer => 140_000,
            Self::StdioRegistryFlush => 35_000,
        }
    }

    const fn symbol(self) -> &'static str {
        match self {
            Self::MallocArenaLockAcquire => "malloc",
            Self::MallocFastbinMutation => "free",
            Self::MallocLargebinLink => "realloc",
            Self::PtrValidatorTlsCache => "ptr_validator_tls",
            Self::PtrValidatorArenaLookup => "ptr_validator_arena",
            Self::PtrValidatorFingerprint => "ptr_validator_fingerprint",
            Self::PtrValidatorCanaryCheck => "ptr_validator_canary",
            Self::RuntimePolicyDecision => "runtime_policy",
            Self::SetjmpContextTransfer => "siglongjmp",
            Self::StdioRegistryFlush => "fflush",
        }
    }

    const fn range_label(self) -> &'static str {
        match self {
            Self::MallocArenaLockAcquire => "malloc.arena_lock_acquire",
            Self::MallocFastbinMutation => "malloc.fastbin_mutation",
            Self::MallocLargebinLink => "malloc.largebin_link",
            Self::PtrValidatorTlsCache => "membrane.tls_cache",
            Self::PtrValidatorArenaLookup => "membrane.arena_lookup",
            Self::PtrValidatorFingerprint => "membrane.fingerprint",
            Self::PtrValidatorCanaryCheck => "membrane.canary_check",
            Self::RuntimePolicyDecision => "runtime_policy.decide",
            Self::SetjmpContextTransfer => "setjmp.context_transfer",
            Self::StdioRegistryFlush => "stdio.registry_flush",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignalSafetyRange {
    pub symbol: &'static str,
    pub range_label: &'static str,
    pub classification: SignalSafetyClassification,
}

pub const SIGNAL_SAFETY_MAP: [SignalSafetyRange; 10] = [
    SignalSafetyRange {
        symbol: SignalCriticalSectionKind::MallocArenaLockAcquire.symbol(),
        range_label: SignalCriticalSectionKind::MallocArenaLockAcquire.range_label(),
        classification: SignalSafetyClassification::MaskRequired,
    },
    SignalSafetyRange {
        symbol: SignalCriticalSectionKind::MallocFastbinMutation.symbol(),
        range_label: SignalCriticalSectionKind::MallocFastbinMutation.range_label(),
        classification: SignalSafetyClassification::DeferSignal,
    },
    SignalSafetyRange {
        symbol: SignalCriticalSectionKind::MallocLargebinLink.symbol(),
        range_label: SignalCriticalSectionKind::MallocLargebinLink.range_label(),
        classification: SignalSafetyClassification::MaskRequired,
    },
    SignalSafetyRange {
        symbol: SignalCriticalSectionKind::PtrValidatorTlsCache.symbol(),
        range_label: SignalCriticalSectionKind::PtrValidatorTlsCache.range_label(),
        classification: SignalSafetyClassification::Safe,
    },
    SignalSafetyRange {
        symbol: SignalCriticalSectionKind::PtrValidatorArenaLookup.symbol(),
        range_label: SignalCriticalSectionKind::PtrValidatorArenaLookup.range_label(),
        classification: SignalSafetyClassification::DeferSignal,
    },
    SignalSafetyRange {
        symbol: SignalCriticalSectionKind::PtrValidatorFingerprint.symbol(),
        range_label: SignalCriticalSectionKind::PtrValidatorFingerprint.range_label(),
        classification: SignalSafetyClassification::DeferSignal,
    },
    SignalSafetyRange {
        symbol: SignalCriticalSectionKind::PtrValidatorCanaryCheck.symbol(),
        range_label: SignalCriticalSectionKind::PtrValidatorCanaryCheck.range_label(),
        classification: SignalSafetyClassification::DeferSignal,
    },
    SignalSafetyRange {
        symbol: SignalCriticalSectionKind::RuntimePolicyDecision.symbol(),
        range_label: SignalCriticalSectionKind::RuntimePolicyDecision.range_label(),
        classification: SignalSafetyClassification::Safe,
    },
    SignalSafetyRange {
        symbol: SignalCriticalSectionKind::SetjmpContextTransfer.symbol(),
        range_label: SignalCriticalSectionKind::SetjmpContextTransfer.range_label(),
        classification: SignalSafetyClassification::MaskRequired,
    },
    SignalSafetyRange {
        symbol: SignalCriticalSectionKind::StdioRegistryFlush.symbol(),
        range_label: SignalCriticalSectionKind::StdioRegistryFlush.range_label(),
        classification: SignalSafetyClassification::DeferSignal,
    },
];

const UNMASKABLE_OR_SYNC_FAULT_MASK: u64 = (signal_core::GLIBC_RESERVED_SIGNAL_MASK as u64)
    | (1u64 << ((libc::SIGKILL - 1) as u32))
    | (1u64 << ((libc::SIGSTOP - 1) as u32))
    | (1u64 << ((libc::SIGILL - 1) as u32))
    | (1u64 << ((libc::SIGTRAP - 1) as u32))
    | (1u64 << ((libc::SIGBUS - 1) as u32))
    | (1u64 << ((libc::SIGFPE - 1) as u32))
    | (1u64 << ((libc::SIGSEGV - 1) as u32))
    | (1u64 << ((libc::SIGSYS - 1) as u32));

const RESERVED_OR_UNCATCHABLE_MASK: u64 = (signal_core::GLIBC_RESERVED_SIGNAL_MASK as u64)
    | (1u64 << ((libc::SIGKILL - 1) as u32))
    | (1u64 << ((libc::SIGSTOP - 1) as u32));

/// Seqlock-protected per-signal registration slot so signal handlers and
/// deferred replay always read a consistent `(handler, flags, mask)` triple
/// with full ARMv8 Acquire/Release visibility, while concurrent `sigaction`
/// writers serialize under `writer_owner_tid` (0 = unlocked, tid = owner)
/// with async signals masked and reentrant detection for synchronous faults.
struct SignalHandlerSlot {
    writer_owner_tid: AtomicI32,
    seq: AtomicU64,
    handler: AtomicUsize,
    flags: AtomicUsize,
    mask: AtomicU64,
}

impl SignalHandlerSlot {
    const fn new() -> Self {
        Self {
            writer_owner_tid: AtomicI32::new(0),
            seq: AtomicU64::new(0),
            handler: AtomicUsize::new(0),
            flags: AtomicUsize::new(0),
            mask: AtomicU64::new(0),
        }
    }

    #[inline]
    fn read_snapshot(&self) -> (usize, usize, u64) {
        let mut my_tid = 0i32;
        loop {
            let s1 = self.seq.load(Ordering::Acquire);
            if (s1 & 1) != 0 {
                if my_tid == 0 {
                    my_tid = raw_syscall::sys_gettid();
                }
                if my_tid > 0 && self.writer_owner_tid.load(Ordering::Acquire) == my_tid {
                    // Synchronous fault reentered on the writing thread mid-update:
                    // break out instead of self-deadlocking on our own odd `seq`.
                    return (
                        self.handler.load(Ordering::Relaxed),
                        self.flags.load(Ordering::Relaxed),
                        self.mask.load(Ordering::Relaxed),
                    );
                }
                std::hint::spin_loop();
                continue;
            }
            let handler = self.handler.load(Ordering::Relaxed);
            let flags = self.flags.load(Ordering::Relaxed);
            let mask = self.mask.load(Ordering::Relaxed);
            std::sync::atomic::fence(Ordering::Acquire);
            let s2 = self.seq.load(Ordering::Relaxed);
            if s1 == s2 {
                return (handler, flags, mask);
            }
            std::hint::spin_loop();
        }
    }

    /// Publish a consistent `(handler, flags, mask)` snapshot.
    /// Caller MUST hold `SignalSlotWriterGuard` (with async signals blocked).
    /// Preserves the seqlock odd/even invariant even if a synchronous fault
    /// reenters on the same thread while an outer write is in progress.
    #[inline]
    fn write_snapshot_locked(&self, handler: usize, flags: usize, mask: u64) {
        let s = self.seq.load(Ordering::Relaxed);
        let was_odd = (s & 1) != 0;
        let odd = if was_odd {
            s.wrapping_add(2)
        } else {
            s.wrapping_add(1)
        };
        self.seq.store(odd, Ordering::Release);
        std::sync::atomic::fence(Ordering::Release);
        self.handler.store(handler, Ordering::Relaxed);
        self.flags.store(flags, Ordering::Relaxed);
        self.mask.store(mask, Ordering::Relaxed);
        if !was_odd {
            let cur = self.seq.load(Ordering::Relaxed);
            self.seq.store(cur.wrapping_add(1), Ordering::Release);
        }
    }

    #[inline]
    fn lock_writer(&'static self) -> SignalSlotWriterGuard {
        let mask_guard = DeferredSnapshotMask::block();
        let my_tid = raw_syscall::sys_gettid();
        let lock_tid = if my_tid > 0 { my_tid } else { -1 };
        let mut reentered = false;
        loop {
            match self.writer_owner_tid.compare_exchange_weak(
                0,
                lock_tid,
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(cur) if my_tid > 0 && cur == my_tid => {
                    // Synchronous fault handler reentered on the owning thread:
                    // do not self-deadlock or release the outer frame's lock.
                    reentered = true;
                    break;
                }
                Err(_) => std::hint::spin_loop(),
            }
        }
        SignalSlotWriterGuard {
            slot: self,
            reentered,
            _mask_guard: mask_guard,
        }
    }

    /// Atomically reset both the slot and kernel disposition to `SIG_DFL` under
    /// `writer_owner_tid` so a concurrent `sigaction` cannot interleave between them.
    /// Distinguishes consuming the one-shot registration from losing a race to
    /// `SIG_DFL` (so a racing delivery executes default action instead of dropping)
    /// vs `SIG_IGN` / replacement.
    #[inline]
    fn reset_to_dfl_oneshot(
        &'static self,
        signum: c_int,
        expected_handler: usize,
    ) -> OneshotResetOutcome {
        let _writer_guard = self.lock_writer();
        let (cur_handler, cur_flags, _) = self.read_snapshot();
        if cur_handler == expected_handler
            && (cur_flags & ((libc::SA_RESETHAND as u32) as usize)) != 0
        {
            #[cfg(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            reset_kernel_signal_to_dfl(signum);
            self.write_snapshot_locked(libc::SIG_DFL, 0, 0);
            OneshotResetOutcome::Consumed
        } else if cur_handler == libc::SIG_DFL {
            OneshotResetOutcome::NowDefault
        } else {
            OneshotResetOutcome::IgnoredOrReplaced
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OneshotResetOutcome {
    Consumed,
    NowDefault,
    IgnoredOrReplaced,
}

struct SignalSlotWriterGuard {
    slot: &'static SignalHandlerSlot,
    reentered: bool,
    _mask_guard: Option<DeferredSnapshotMask>,
}

impl Drop for SignalSlotWriterGuard {
    fn drop(&mut self) {
        if !self.reentered {
            self.slot.writer_owner_tid.store(0, Ordering::Release);
        }
    }
}

// Core owns the native thread's storage without depending on libc's types.
// These checks bind the opaque snapshot to the Linux ABI on both supported ISAs.
const _: () = {
    assert!(std::mem::size_of::<libc::siginfo_t>() == std::mem::size_of::<[u64; 16]>());
    assert!(std::mem::align_of::<libc::siginfo_t>() <= std::mem::align_of::<[u64; 16]>());
    assert!(SignalSafetyClassification::Safe as u8 == 0);
};

struct DeferredSignalReplay {
    signum: c_int,
    count: u32,
    siginfo: Option<libc::siginfo_t>,
}

// Only four signals can retain metadata, so keep the counts separate from
// those snapshots. A full [DeferredSignalReplay; 64] would consume roughly
// nine KiB of a small native stack; a Vec would reenter hardened malloc while
// the owned signal cache is borrowed.
struct DeferredSignalBatch {
    pending: u64,
    counts: [u16; MAX_TRACKED_SIGNAL + 1],
    siginfos: [Option<(c_int, libc::siginfo_t)>; DEFERRED_SIGINFO_SLOTS],
}

impl DeferredSignalBatch {
    const fn empty() -> Self {
        Self {
            pending: 0,
            counts: [0; MAX_TRACKED_SIGNAL + 1],
            siginfos: [const { None }; DEFERRED_SIGINFO_SLOTS],
        }
    }
}

const _: () = assert!(std::mem::size_of::<DeferredSignalBatch>() <= 1024);

impl Iterator for DeferredSignalBatch {
    type Item = DeferredSignalReplay;

    fn next(&mut self) -> Option<Self::Item> {
        if self.pending == 0 {
            return None;
        }
        let signum = self.pending.trailing_zeros() as c_int + 1;
        self.pending &= self.pending - 1;
        let siginfo = self.siginfos.iter_mut().find_map(|slot| {
            if slot.as_ref().is_some_and(|(signal, _)| *signal == signum) {
                slot.take().map(|(_, info)| info)
            } else {
                None
            }
        });
        Some(DeferredSignalReplay {
            signum,
            count: u32::from(self.counts[signum as usize]),
            siginfo,
        })
    }
}

struct DeferredSnapshotMask(u64);

impl DeferredSnapshotMask {
    fn block() -> Option<Self> {
        // Never mask glibc/NPTL reserved signals (32/33), uncatchable signals,
        // or synchronous hardware fault signals (SIGSEGV/SIGBUS/SIGILL/SIGFPE/SIGTRAP/SIGSYS).
        let block_word = !UNMASKABLE_OR_SYNC_FAULT_MASK;
        let mut previous = 0u64;
        // SAFETY: Linux consumes one kernel sigset word and writes the old
        // word into live stack storage.
        unsafe {
            raw_syscall::sys_rt_sigprocmask(
                libc::SIG_BLOCK,
                (&raw const block_word).cast(),
                (&raw mut previous).cast(),
                std::mem::size_of::<u64>(),
            )
        }
        .ok()?;
        Some(Self(previous))
    }
}

impl Drop for DeferredSnapshotMask {
    fn drop(&mut self) {
        // SAFETY: restore the exact caller mask after all cache borrows have
        // ended. A signal delivered by this syscall can safely start a new
        // batch without modifying the detached snapshots on our stack.
        let _ = unsafe {
            raw_syscall::sys_rt_sigprocmask(
                libc::SIG_SETMASK,
                (&raw const self.0).cast(),
                std::ptr::null_mut(),
                std::mem::size_of::<u64>(),
            )
        };
    }
}

static SIGNAL_HANDLER_SLOTS: [SignalHandlerSlot; MAX_TRACKED_SIGNAL + 1] =
    [const { SignalHandlerSlot::new() }; MAX_TRACKED_SIGNAL + 1];

#[cfg(feature = "owned-tls-cache")]
struct SignalTls {
    critical_depth: AtomicU32,
    critical_classes: [AtomicU32; 3],
    classification: AtomicU8,
    deferred_signals: DeferredSignalTable,
    deferred_pending: AtomicU64,
}

#[cfg(feature = "owned-tls-cache")]
// SAFETY: `OwnedTlsCache::with_ref` returns only this thread's lifecycle-owned
// slot; every field of `SignalTls` is interior-mutable with atomic / signal-masked
// synchronization, making nested same-thread signal-handler `&SignalTls` borrows safe.
unsafe impl Send for SignalTls {}

#[cfg(feature = "owned-tls-cache")]
// SAFETY: see above; `SignalTls` is never shared across OS threads, only
// reentrantly borrowed via `&SignalTls` by signal handlers on the owning thread.
unsafe impl Sync for SignalTls {}

#[cfg(feature = "owned-tls-cache")]
fn new_signal_tls() -> SignalTls {
    SignalTls {
        critical_depth: AtomicU32::new(0),
        critical_classes: [const { AtomicU32::new(0) }; 3],
        classification: AtomicU8::new(SignalSafetyClassification::Safe as u8),
        deferred_signals: DeferredSignalTable::new(),
        deferred_pending: AtomicU64::new(0),
    }
}

#[cfg(feature = "owned-tls-cache")]
static SIGNAL_OWNED_TLS: crate::owned_tls_cache::OwnedTlsCache<SignalTls> =
    crate::owned_tls_cache::OwnedTlsCache::new(new_signal_tls);

#[cfg(not(feature = "owned-tls-cache"))]
struct SignalFastState {
    critical_depth: AtomicU32,
    critical_classes: [AtomicU32; 3],
    classification: AtomicU8,
    deferred_pending: AtomicU64,
}

#[cfg(not(feature = "owned-tls-cache"))]
impl SignalFastState {
    const fn new() -> Self {
        Self {
            critical_depth: AtomicU32::new(0),
            critical_classes: [const { AtomicU32::new(0) }; 3],
            classification: AtomicU8::new(SignalSafetyClassification::Safe as u8),
            deferred_pending: AtomicU64::new(0),
        }
    }
}

#[cfg(not(feature = "owned-tls-cache"))]
thread_local! {
    static SIGNAL_FAST_STATE: SignalFastState = const { SignalFastState::new() };
    static DEFERRED_SIGNALS: DeferredSignalTable = const { DeferredSignalTable::new() };
}

#[inline(always)]
fn with_signal_fast_state_fields<R>(
    f: impl FnOnce(&AtomicU32, &[AtomicU32; 3], &AtomicU8, &AtomicU64) -> R,
) -> R {
    if let Some(handle) = frankenlibc_core::pthread::thread::current_thread_handle() {
        // SAFETY: the native owner and its handlers retain the initialized
        // handle through teardown; no allocation or cache borrow is involved.
        let state = unsafe { &(*handle).signal_state };
        return f(
            &state.critical_depth,
            &state.critical_classes,
            &state.classification,
            &state.deferred_pending,
        );
    }
    #[cfg(feature = "owned-tls-cache")]
    {
        SIGNAL_OWNED_TLS.with_ref(|tls| {
            f(
                &tls.critical_depth,
                &tls.critical_classes,
                &tls.classification,
                &tls.deferred_pending,
            )
        })
    }
    #[cfg(not(feature = "owned-tls-cache"))]
    {
        SIGNAL_FAST_STATE.with(|state| {
            f(
                &state.critical_depth,
                &state.critical_classes,
                &state.classification,
                &state.deferred_pending,
            )
        })
    }
}

fn with_signal_critical_depth<R>(f: impl FnOnce(&AtomicU32) -> R) -> R {
    if let Some(handle) = frankenlibc_core::pthread::thread::current_thread_handle() {
        // SAFETY: the native owner and its handlers retain the initialized
        // handle through teardown; no allocation or cache borrow is involved.
        return f(unsafe { &(*handle).signal_state.critical_depth });
    }
    #[cfg(feature = "owned-tls-cache")]
    {
        SIGNAL_OWNED_TLS.with_ref(|tls| f(&tls.critical_depth))
    }
    #[cfg(not(feature = "owned-tls-cache"))]
    {
        SIGNAL_FAST_STATE.with(|state| f(&state.critical_depth))
    }
}

/// Async-signal-safe, strictly non-allocating read of `(critical_depth, classification)`
/// for signal trampolines. If this thread has never initialized `SIGNAL_OWNED_TLS`,
/// `critical_depth` is guaranteed to be `0` because `enter_signal_critical_section`
/// initializes the slot (with user signals masked) before incrementing `critical_depth`.
#[inline]
fn peek_signal_trampoline_state() -> (u32, SignalSafetyClassification) {
    if let Some(handle) = frankenlibc_core::pthread::thread::current_thread_handle() {
        // SAFETY: the native owner and its handlers retain the initialized
        // handle through teardown; no allocation or cache borrow is involved.
        let state = unsafe { &(*handle).signal_state };
        return (
            state.critical_depth.load(Ordering::Relaxed),
            SignalSafetyClassification::from_u8(state.classification.load(Ordering::Relaxed)),
        );
    }
    #[cfg(feature = "owned-tls-cache")]
    {
        SIGNAL_OWNED_TLS
            .try_peek(|tls| {
                (
                    tls.critical_depth.load(Ordering::Relaxed),
                    SignalSafetyClassification::from_u8(tls.classification.load(Ordering::Relaxed)),
                )
            })
            .unwrap_or((0, SignalSafetyClassification::Safe))
    }
    #[cfg(not(feature = "owned-tls-cache"))]
    {
        SIGNAL_FAST_STATE
            .try_with(|state| {
                (
                    state.critical_depth.load(Ordering::Relaxed),
                    SignalSafetyClassification::from_u8(
                        state.classification.load(Ordering::Relaxed),
                    ),
                )
            })
            .unwrap_or((0, SignalSafetyClassification::Safe))
    }
}

fn with_signal_classification<R>(f: impl FnOnce(&AtomicU8) -> R) -> R {
    if let Some(handle) = frankenlibc_core::pthread::thread::current_thread_handle() {
        // SAFETY: only the native owner and its signal handlers use this state.
        return f(unsafe { &(*handle).signal_state.classification });
    }
    #[cfg(feature = "owned-tls-cache")]
    {
        SIGNAL_OWNED_TLS.with_ref(|tls| f(&tls.classification))
    }
    #[cfg(not(feature = "owned-tls-cache"))]
    {
        SIGNAL_FAST_STATE.with(|state| f(&state.classification))
    }
}

fn with_deferred_signals<R>(f: impl FnOnce(&DeferredSignalTable) -> R) -> R {
    if let Some(handle) = frankenlibc_core::pthread::thread::current_thread_handle() {
        // SAFETY: the handle stays registered while callbacks can run, and
        // signals are blocked before the owning thread retires the mapping.
        return f(unsafe { &(*handle).signal_state.deferred_signals });
    }
    #[cfg(feature = "owned-tls-cache")]
    {
        SIGNAL_OWNED_TLS.with_ref(|tls| f(&tls.deferred_signals))
    }
    #[cfg(not(feature = "owned-tls-cache"))]
    {
        DEFERRED_SIGNALS.with(f)
    }
}

/// Per-thread summary of `DEFERRED_SIGNALS`: bit `signum - 1` is set after a
/// deferral bumps that signal's count, and cleared (all at once) before the
/// counts are read. Every critical-section exit -- every hardened malloc and
/// free -- flushes, and nearly always nothing is pending; scanning all 64
/// slots to learn that was ~460 instructions, 18% of a hardened malloc+free
/// (bd-rc0923-epic-eeuy4f.9).
fn with_deferred_pending<R>(f: impl FnOnce(&AtomicU64) -> R) -> R {
    if let Some(handle) = frankenlibc_core::pthread::thread::current_thread_handle() {
        // SAFETY: this is the calling native owner's initialized signal state.
        return f(unsafe { &(*handle).signal_state.deferred_pending });
    }
    #[cfg(feature = "owned-tls-cache")]
    {
        SIGNAL_OWNED_TLS.with_ref(|tls| f(&tls.deferred_pending))
    }
    #[cfg(not(feature = "owned-tls-cache"))]
    {
        SIGNAL_FAST_STATE.with(|state| f(&state.deferred_pending))
    }
}

static SIGNAL_DEFERRED_DELIVERIES: AtomicU64 = AtomicU64::new(0);
static SIGNAL_FLUSHED_DELIVERIES: AtomicU64 = AtomicU64::new(0);
static SIGNAL_IMMEDIATE_DELIVERIES: AtomicU64 = AtomicU64::new(0);

// `siginterrupt` also selects the restart policy for subsequent `signal`
// installations. Keep that process-wide preference separate from the current
// sigaction flags: callers can replace an action without changing this choice.
// A clear bit gives the default BSD behavior of restarting interrupted I/O.
static SIGNAL_INTERRUPT_PREFERENCES: AtomicU64 = AtomicU64::new(0);

fn signal_slot(signum: c_int) -> Option<&'static SignalHandlerSlot> {
    if (1..=MAX_TRACKED_SIGNAL as c_int).contains(&signum) {
        Some(&SIGNAL_HANDLER_SLOTS[signum as usize])
    } else {
        None
    }
}

fn is_default_or_ignore_handler(handler: usize) -> bool {
    handler == libc::SIG_DFL || handler == libc::SIG_IGN
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn signal_handler_trampoline_addr() -> usize {
    signal_handler_trampoline as *const () as usize
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn signal_siginfo_trampoline_addr() -> usize {
    signal_siginfo_trampoline as *const () as usize
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn is_signal_trampoline(handler: usize) -> bool {
    handler == signal_handler_trampoline_addr() || handler == signal_siginfo_trampoline_addr()
}

pub(crate) const NATIVE_SIGCANCEL: c_int = 32;
static NATIVE_SIGCANCEL_STATE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
static PREV_SIGCANCEL_HANDLER: AtomicUsize = AtomicUsize::new(0);
static PREV_SIGCANCEL_FLAGS: AtomicUsize = AtomicUsize::new(0);

struct CancelWindowSignalDepthGuard;

impl CancelWindowSignalDepthGuard {
    #[inline]
    fn enter() -> Self {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        frankenlibc_core::syscall::note_signal_handler_for_cancel_window(true);
        Self
    }
}

impl Drop for CancelWindowSignalDepthGuard {
    #[inline]
    fn drop(&mut self) {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        frankenlibc_core::syscall::note_signal_handler_for_cancel_window(false);
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[inline]
unsafe fn restore_sigmask_before_unwind(context: *mut c_void) {
    let uc = unsafe { &*context.cast::<libc::ucontext_t>() };
    let restored = sigset_first_word(&uc.uc_sigmask)
        & !(signal_core::GLIBC_RESERVED_SIGNAL_MASK as libc::c_ulong);
    let _ = unsafe {
        raw_syscall::sys_rt_sigprocmask(
            libc::SIG_SETMASK,
            (&raw const restored).cast(),
            std::ptr::null_mut(),
            std::mem::size_of::<u64>(),
        )
    };
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
unsafe extern "C-unwind" fn native_sigcancel_trampoline(
    signum: c_int,
    info: *mut libc::siginfo_t,
    context: *mut c_void,
) {
    if !context.is_null() {
        let (begin, insn, abort) = frankenlibc_core::syscall::native_cancel_syscall_pc_range();
        #[cfg(target_arch = "x86_64")]
        let pc = unsafe {
            (*context.cast::<libc::ucontext_t>()).uc_mcontext.gregs[libc::REG_RIP as usize] as usize
        };
        #[cfg(target_arch = "aarch64")]
        let pc = unsafe { (*context.cast::<libc::ucontext_t>()).uc_mcontext.pc as usize };

        if (begin..=insn).contains(&pc) {
            #[cfg(target_arch = "x86_64")]
            unsafe {
                (*context.cast::<libc::ucontext_t>()).uc_mcontext.gregs[libc::REG_RIP as usize] =
                    abort as i64;
            }
            #[cfg(target_arch = "aarch64")]
            unsafe {
                (*context.cast::<libc::ucontext_t>()).uc_mcontext.pc = abort as u64;
            }
            return;
        }

        if let Some(handle) = frankenlibc_core::pthread::thread::current_thread_handle() {
            // SAFETY: calling thread owns its live ThreadHandle; touch zero compiler TLS.
            let enabled = unsafe { (*handle).cancel_state.load(Ordering::Relaxed) } == 0;
            let async_type = unsafe { (*handle).cancel_type.load(Ordering::Relaxed) } == 1;
            let exiting = unsafe { (*handle).exit_started.load(Ordering::Relaxed) } != 0;
            if enabled
                && async_type
                && !exiting
                && !crate::pthread_abi::address_is_inside_this_object(pc)
            {
                let tid = raw_syscall::raw_gettid_nocancel();
                frankenlibc_core::pthread::tls::set_native_cancel_disabled(tid, true);
                unsafe { restore_sigmask_before_unwind(context) };
                unsafe { crate::pthread_abi::pthread_testcancel() };
                frankenlibc_core::pthread::tls::set_native_cancel_disabled(tid, false);
            }
            return;
        }

        if !crate::pthread_abi::host_cancellation_thread() {
            let tid = raw_syscall::raw_gettid_nocancel();
            if frankenlibc_core::pthread::tls::unregistered_native_async_cancel_ready_for_tid(tid)
                && !crate::pthread_abi::pthread_tls_access_active()
                && !crate::pthread_abi::address_is_inside_this_object(pc)
            {
                frankenlibc_core::pthread::tls::set_native_cancel_disabled(tid, true);
                unsafe { restore_sigmask_before_unwind(context) };
                unsafe { crate::pthread_abi::pthread_testcancel() };
                frankenlibc_core::pthread::tls::set_native_cancel_disabled(tid, false);
            }
            return;
        }
    } else if !crate::pthread_abi::host_cancellation_thread() {
        return;
    }

    let prev = PREV_SIGCANCEL_HANDLER.load(Ordering::Acquire);
    if prev != 0 && !is_default_or_ignore_handler(prev) {
        let prev_flags = PREV_SIGCANCEL_FLAGS.load(Ordering::Relaxed);
        if prev_flags & (libc::SA_SIGINFO as usize) != 0 {
            let f: unsafe extern "C-unwind" fn(c_int, *mut libc::siginfo_t, *mut c_void) =
                unsafe { std::mem::transmute(prev) };
            unsafe { f(signum, info, context) };
        } else {
            let f: unsafe extern "C-unwind" fn(c_int) = unsafe { std::mem::transmute(prev) };
            unsafe { f(signum) };
        }
    }
}

/// Reset an orphaned in-progress `NATIVE_SIGCANCEL_STATE == 1` install lock in a
/// freshly forked child so the child never spins on a vanished parent installer.
pub(crate) fn reset_native_sigcancel_state_in_fork_child() {
    let _ = NATIVE_SIGCANCEL_STATE.compare_exchange(1, 0, Ordering::AcqRel, Ordering::Relaxed);
}

/// Reset any `SignalHandlerSlot` writer locks or odd seqlock epochs orphaned by a
/// parent thread that was mid-`sigaction` / `reset_to_dfl_oneshot` when another
/// thread called `fork()`.
pub(crate) fn reset_signal_slots_in_fork_child() {
    for slot in &SIGNAL_HANDLER_SLOTS {
        slot.writer_owner_tid.store(0, Ordering::Release);
        let s = slot.seq.load(Ordering::Relaxed);
        if (s & 1) != 0 {
            slot.seq.store(s.wrapping_add(1), Ordering::Release);
        }
    }
}

/// Lazily install the `!SA_RESTART | SA_SIGINFO` kernel handler on signal 32
/// (`NATIVE_SIGCANCEL`) when native cancellation is active. Never called on
/// pure hosted paths; chains to any preexisting host handler if mixed in tests.
/// A failed query or installation must reach the caller before it publishes a
/// cancellation request or sends a reserved signal with its default disposition.
pub(crate) fn ensure_native_sigcancel_installed() -> Result<(), c_int> {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        loop {
            if NATIVE_SIGCANCEL_STATE.load(Ordering::Acquire) == 2 {
                return Ok(());
            }
            if NATIVE_SIGCANCEL_STATE
                .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break;
            }
            while NATIVE_SIGCANCEL_STATE.load(Ordering::Acquire) == 1 {
                core::hint::spin_loop();
            }
            // A failed installer restores zero. Retry instead of treating its
            // failure as permission to queue or deliver a native cancellation.
        }
        let our_handler = native_sigcancel_trampoline as *const () as usize;
        let mut current = KernelSigaction::zeroed();
        if let Err(error) = unsafe {
            raw_syscall::sys_rt_sigaction(
                NATIVE_SIGCANCEL,
                std::ptr::null(),
                std::ptr::from_mut(&mut current).cast(),
                std::mem::size_of::<u64>(),
            )
        } {
            // Replacing an unknown disposition could lose a host handler.
            NATIVE_SIGCANCEL_STATE.store(0, Ordering::Release);
            return Err(error);
        }
        if current.sa_handler != our_handler {
            PREV_SIGCANCEL_FLAGS.store(current.sa_flags, Ordering::Relaxed);
            PREV_SIGCANCEL_HANDLER.store(current.sa_handler, Ordering::Release);
        }

        #[cfg_attr(not(target_arch = "x86_64"), allow(unused_mut))]
        let mut act = KernelSigaction {
            sa_handler: our_handler,
            sa_flags: libc::SA_SIGINFO as usize,
            sa_restorer: 0,
            sa_mask: 0,
        };
        #[cfg(target_arch = "x86_64")]
        {
            act.sa_flags |= SA_RESTORER_FLAG as usize;
            act.sa_restorer = signal_restorer_trampoline_addr();
        }
        let result = unsafe {
            raw_syscall::sys_rt_sigaction(
                NATIVE_SIGCANCEL,
                std::ptr::from_ref(&act).cast(),
                std::ptr::null_mut(),
                std::mem::size_of::<u64>(),
            )
        };
        NATIVE_SIGCANCEL_STATE.store(if result.is_ok() { 2 } else { 0 }, Ordering::Release);
        result
    }
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    Err(libc::ENOSYS)
}

/// Child waits can use bounded native cancellation only without deliverable
/// caught signals. The kernel must retain control of wait's SA_RESTART rules
/// when any unblocked handler is installed, including preinstalled handlers.
/// Called with signals blocked; `original_mask` is the wait's entry mask.
pub(crate) fn supports_native_child_wait(original_mask: u64) -> bool {
    for signum in 1..=64 {
        if signal_core::glibc_reserved_signal(signum) {
            continue;
        }
        if original_mask & (1u64 << (signum - 1)) != 0 {
            continue;
        }
        let mut action = KernelSigaction::zeroed();
        // SAFETY: query only, into owned kernel-layout storage. This does not
        // resolve host symbols, allocate, or change any signal disposition.
        if unsafe {
            raw_syscall::sys_rt_sigaction(
                signum,
                std::ptr::null(),
                std::ptr::from_mut(&mut action).cast(),
                std::mem::size_of::<u64>(),
            )
        }
        .is_err()
            || !is_default_or_ignore_handler(action.sa_handler)
        {
            return false;
        }
    }
    true
}

/// The HJI reachability verdict for entering a `kind` critical section, not
/// nested and nested (`depth > 1`): the state a freshly built
/// `HjiReachabilityController` settles on after `HJI_WARMUP_OBSERVATIONS`
/// observations of the kind's constant (risk, latency, adverse) inputs.
///
/// Those inputs are compile-time constants, so the verdicts are too; this
/// table is pinned against the live controller by the signal_abi_test gate
/// `hji_classification_table_matches_the_controller`, which fails if the
/// controller or a kind's inputs change. Computing them at run time had two
/// costs: every malloc and free ran 128 controller updates (~64% of hardened
/// malloc+free's 4.3 us, bd-rc0923-epic-eeuy4f.9), and once cached per
/// process, the first computation of a kind could come after the program
/// capped RLIMIT_AS, where the controller's allocation aborted the process
/// (gnulib test-printf-posix2, inside realloc); building all 20 before main
/// instead cost every hardened process ~1.7M instructions.
const HJI_CLASSIFICATION_TABLE: [[SignalSafetyClassification; 2];
    SignalCriticalSectionKind::COUNT] = {
    use SignalSafetyClassification::{MaskRequired as M, Safe as S};
    // [not nested, nested], in SignalCriticalSectionKind order.
    [
        [M, M], // MallocArenaLockAcquire
        [M, M], // MallocFastbinMutation
        [M, M], // MallocLargebinLink
        [S, S], // PtrValidatorTlsCache
        [S, S], // PtrValidatorArenaLookup
        [S, S], // PtrValidatorFingerprint
        [S, S], // PtrValidatorCanaryCheck
        [S, S], // RuntimePolicyDecision
        [M, M], // SetjmpContextTransfer
        [S, S], // StdioRegistryFlush
    ]
};

fn handler_dispatch_classification(kind: SignalCriticalSectionKind) -> SignalSafetyClassification {
    let depth = with_signal_critical_depth(|value| value.load(Ordering::Relaxed));
    HJI_CLASSIFICATION_TABLE[kind as usize][usize::from(depth > 1)]
}

/// What the table pins: the live controller's verdict.
fn compute_hji_classification(
    kind: SignalCriticalSectionKind,
    adverse: bool,
) -> SignalSafetyClassification {
    let mut controller = HjiReachabilityController::new();
    for _ in 0..HJI_WARMUP_OBSERVATIONS {
        controller.observe(kind.risk_ppm(), kind.latency_ns(), adverse);
    }
    match controller.state() {
        ReachState::Safe => SignalSafetyClassification::Safe,
        ReachState::Approaching | ReachState::Calibrating => {
            SignalSafetyClassification::DeferSignal
        }
        ReachState::Breached => SignalSafetyClassification::MaskRequired,
    }
}

/// Every (kind, nested) entry where [`HJI_CLASSIFICATION_TABLE`] disagrees
/// with the live controller, as `kind:nested table=.. live=..` (empty when
/// the table is current). For the signal_abi_test gate.
#[doc(hidden)]
pub fn hji_classification_table_mismatches_for_tests() -> Vec<String> {
    let mut mismatches = Vec::new();
    for kind in SignalCriticalSectionKind::ALL {
        for adverse in [false, true] {
            let table = HJI_CLASSIFICATION_TABLE[kind as usize][usize::from(adverse)];
            let live = compute_hji_classification(kind, adverse);
            if table != live {
                mismatches.push(format!("{kind:?}:{adverse} table={table:?} live={live:?}"));
            }
        }
    }
    mismatches
}

fn queue_deferred_signal(signum: c_int, info: *mut libc::siginfo_t, context: *mut c_void) {
    if !(1..=MAX_TRACKED_SIGNAL as c_int).contains(&signum) {
        return;
    }
    // Block async signals while mutating the per-thread deferred siginfo table
    // so another signal cannot preempt us mid-copy and tear `siginfo_t` (or
    // reenter `OwnedTlsCache::with`).
    let _snapshot_mask = DeferredSnapshotMask::block();
    let sig_u8 = signum as u8;
    with_deferred_signals(|pending| {
        if !info.is_null() {
            let slot_idx = pending
                .siginfos
                .iter()
                .position(|s| s.signum.load(Ordering::Relaxed) == sig_u8)
                .or_else(|| {
                    pending
                        .siginfos
                        .iter()
                        .position(|s| s.signum.load(Ordering::Relaxed) == 0)
                })
                .unwrap_or((signum as usize) % DEFERRED_SIGINFO_SLOTS);
            let slot = &pending.siginfos[slot_idx];
            slot.signum.store(0, Ordering::Relaxed);
            // SAFETY: the kernel owns `info` for the duration of the signal
            // trampoline. We snapshot it into thread-local storage before
            // returning so deferred replay can hand the user handler the
            // original metadata instead of `NULL`.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    info,
                    slot.siginfo.get().cast::<libc::siginfo_t>(),
                    1,
                );
            }
            slot.signum.store(sig_u8, Ordering::Release);
        } else {
            for slot in &pending.siginfos {
                if slot.signum.load(Ordering::Relaxed) == sig_u8 {
                    slot.signum.store(0, Ordering::Relaxed);
                }
            }
        }
        // The interrupted frame's `ucontext_t` is deliberately NOT stored: a
        // deferred replay runs later, outside that frame, so a handler that
        // reads or edits `uc_mcontext` could not affect the frame it would
        // "return to" anyway. Storing one per signal per thread cost ~70 KB of
        // static TLS on every thread, which made host `pthread_create` reject
        // ordinary small stacks with EINVAL (glibc carves static TLS out of the
        // thread stack; node/libuv 32-64 KiB stacks failed under preload —
        // bd-rc0923-epic-eeuy4f.9). Replay passes a fresh context instead.
        let _ = context;
        let _ = pending.counts[signum as usize].try_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |cur| Some(cur.saturating_add(1)),
        );
    });
    // After the count: a flush that sees this bit is guaranteed to see the
    // count; one that cleared the mask earlier leaves the bit for the next.
    with_deferred_pending(|mask| mask.fetch_or(1u64 << (signum - 1), Ordering::Release));
    SIGNAL_DEFERRED_DELIVERIES.fetch_add(1, Ordering::Relaxed);
}

fn take_deferred_signals() -> DeferredSignalBatch {
    // Initialize the result before borrowing the cache: large compiler-emitted
    // copies must not execute under OwnedTlsCache's exclusive access marker.
    let mut batch = DeferredSignalBatch::empty();
    // Drain counts and metadata as one bounded operation. Blocking delivery
    // also prevents a nested handler from reusing a cleared siginfo slot while
    // its 128-byte snapshot is being copied. Never invoke user code masked.
    let Some(_mask) = DeferredSnapshotMask::block() else {
        // Leave the complete queue intact if the kernel rejects the mask.
        return batch;
    };
    let mut bits = with_deferred_pending(|mask| {
        if mask.load(Ordering::Relaxed) == 0 {
            0
        } else {
            mask.swap(0, Ordering::Acquire)
        }
    });
    if bits == 0 {
        return batch;
    }
    with_deferred_signals(|pending| {
        while bits != 0 {
            let signum = bits.trailing_zeros() as usize + 1;
            bits &= bits - 1;
            let count = pending.counts[signum].swap(0, Ordering::Relaxed);
            if count != 0 {
                batch.counts[signum] = count;
                batch.pending |= 1u64 << (signum - 1);
            }
        }
        for (snapshot, slot) in batch.siginfos.iter_mut().zip(&pending.siginfos) {
            let signum = slot.signum.load(Ordering::Acquire);
            if !(1..=MAX_TRACKED_SIGNAL as u8).contains(&signum)
                || batch.counts[signum as usize] == 0
            {
                continue;
            }
            // SAFETY: publication initialized this slot; the calling thread
            // owns it and delivery stays blocked until the entire batch is
            // detached. No handler can overwrite the snapshot during copying.
            let info = unsafe { slot.siginfo.get().cast::<libc::siginfo_t>().read() };
            slot.signum.store(0, Ordering::Relaxed);
            *snapshot = Some((c_int::from(signum), info));
        }
    });
    batch
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn reset_kernel_signal_to_dfl(signum: c_int) {
    let mut dfl = KernelSigaction::zeroed();
    dfl.sa_handler = libc::SIG_DFL;
    let _ = unsafe {
        raw_syscall::sys_rt_sigaction(
            signum,
            (&raw const dfl).cast::<u8>(),
            std::ptr::null_mut(),
            std::mem::size_of::<libc::c_ulong>(),
        )
    };
}

#[inline]
fn reraise_to_self(signum: c_int, info: Option<&libc::siginfo_t>) {
    let pid = raw_syscall::sys_getpid();
    let tid = raw_syscall::sys_gettid();
    let mut queued = false;
    if let Some(siginfo) = info
        && siginfo.si_code < 0
    {
        queued = unsafe {
            raw_syscall::sys_rt_tgsigqueueinfo(
                pid,
                tid,
                signum,
                (siginfo as *const libc::siginfo_t).cast::<u8>(),
            )
        }
        .is_ok();
    }
    if !queued {
        let _ = raw_syscall::sys_tgkill(pid, tid, signum);
    }
}

unsafe fn dispatch_registered_handler_snapshot(
    signum: c_int,
    handler: usize,
    flags: usize,
    info: *mut libc::siginfo_t,
    context: *mut c_void,
) {
    if handler == 0 || is_default_or_ignore_handler(handler) {
        return;
    }
    if (flags & ((libc::SA_RESETHAND as u32) as usize)) != 0
        && let Some(slot) = signal_slot(signum)
    {
        match slot.reset_to_dfl_oneshot(signum, handler) {
            OneshotResetOutcome::Consumed => {}
            OneshotResetOutcome::NowDefault => {
                // Another concurrent thread consumed the one-shot registration
                // and reset the kernel disposition to SIG_DFL; re-raise so the
                // kernel executes default action instead of silently dropping.
                let info_ref = if info.is_null() {
                    None
                } else {
                    Some(unsafe { &*info })
                };
                reraise_to_self(signum, info_ref);
                return;
            }
            OneshotResetOutcome::IgnoredOrReplaced => return,
        }
    }
    if (flags & ((libc::SA_SIGINFO as u32) as usize)) != 0 {
        // SAFETY: the handler pointer was installed by the caller via sigaction with SA_SIGINFO.
        let handler: unsafe extern "C-unwind" fn(c_int, *mut libc::siginfo_t, *mut c_void) =
            unsafe { std::mem::transmute(handler) };
        unsafe { handler(signum, info, context) };
    } else {
        // SAFETY: the handler pointer was installed by the caller via signal/sigaction.
        let handler: unsafe extern "C-unwind" fn(c_int) = unsafe { std::mem::transmute(handler) };
        unsafe { handler(signum) };
    }
}

unsafe fn dispatch_registered_handler(
    signum: c_int,
    info: *mut libc::siginfo_t,
    context: *mut c_void,
) {
    let Some(slot) = signal_slot(signum) else {
        return;
    };
    let (handler, flags, _) = slot.read_snapshot();
    if handler == libc::SIG_IGN {
        return;
    }
    if handler == 0 || handler == libc::SIG_DFL {
        // Another thread concurrently reset the disposition to SIG_DFL (e.g.
        // via SA_RESETHAND or sigaction(SIG_DFL)) while this thread was entering
        // the trampoline; re-raise so the kernel executes default action instead
        // of silently swallowing a fatal signal.
        let info_ref = if info.is_null() {
            None
        } else {
            Some(unsafe { &*info })
        };
        reraise_to_self(signum, info_ref);
        return;
    }
    unsafe { dispatch_registered_handler_snapshot(signum, handler, flags, info, context) };
}

unsafe extern "C-unwind" fn signal_handler_trampoline(signum: c_int) {
    // Mark signal context before touching any TLS/allocator state.
    let _alloc_scope = crate::malloc_abi::enter_signal_handler_alloc_scope();
    let (critical_depth, classification) = peek_signal_trampoline_state();
    if critical_depth > 0 && !matches!(classification, SignalSafetyClassification::Safe) {
        queue_deferred_signal(signum, std::ptr::null_mut(), std::ptr::null_mut());
        return;
    }
    SIGNAL_IMMEDIATE_DELIVERIES.fetch_add(1, Ordering::Relaxed);
    let _cancel_depth = CancelWindowSignalDepthGuard::enter();
    // SAFETY: dispatch uses the stored user handler for this signal number.
    unsafe { dispatch_registered_handler(signum, std::ptr::null_mut(), std::ptr::null_mut()) };
}

unsafe extern "C-unwind" fn signal_siginfo_trampoline(
    signum: c_int,
    info: *mut libc::siginfo_t,
    context: *mut c_void,
) {
    // Keep marker installation ahead of every TLS access, matching the simple
    // trampoline above.
    let _alloc_scope = crate::malloc_abi::enter_signal_handler_alloc_scope();
    let (critical_depth, classification) = peek_signal_trampoline_state();
    if critical_depth > 0 && !matches!(classification, SignalSafetyClassification::Safe) {
        queue_deferred_signal(signum, info, context);
        return;
    }
    SIGNAL_IMMEDIATE_DELIVERIES.fetch_add(1, Ordering::Relaxed);
    let _cancel_depth = CancelWindowSignalDepthGuard::enter();
    // SAFETY: dispatch uses the stored user handler for this signal number.
    unsafe { dispatch_registered_handler(signum, info, context) };
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn rewrite_old_sigaction(oldact_ref: &mut libc::sigaction, prev_handler: usize, prev_flags: usize) {
    if is_signal_trampoline(oldact_ref.sa_sigaction) && prev_handler != 0 {
        oldact_ref.sa_sigaction = prev_handler;
        #[cfg(target_arch = "x86_64")]
        {
            let kernel_flags = oldact_ref.sa_flags;
            oldact_ref.sa_flags = (prev_flags as c_int) | (kernel_flags & SA_RESTORER_FLAG);
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            oldact_ref.sa_flags = prev_flags as c_int;
        }
    }
}

pub struct SignalCriticalSectionGuard {
    active: bool,
    classification: u8,
    // A guard must restore the same thread's signal state on which it entered.
    _thread_affinity: std::marker::PhantomData<*mut ()>,
}

impl Drop for SignalCriticalSectionGuard {
    fn drop(&mut self) {
        if self.active {
            exit_signal_critical_section(self.classification);
            self.active = false;
        }
    }
}

#[must_use]
pub fn enter_signal_critical_section(
    kind: SignalCriticalSectionKind,
) -> SignalCriticalSectionGuard {
    let classification = handler_dispatch_classification(kind).as_u8();
    // Single TLS lookup + owner-only non-LOCK stores (with compiler barriers for
    // same-thread signal handlers). Nested operations may strengthen the current
    // restriction; classes and classification are published before bumping depth
    // so an interrupting signal observing depth > 0 always sees the restriction.
    with_signal_fast_state_fields(|depth, classes, current_cls, _| {
        let slot = &classes[classification as usize];
        slot.store(
            slot.load(Ordering::Relaxed).wrapping_add(1),
            Ordering::Relaxed,
        );
        if classification > current_cls.load(Ordering::Relaxed) {
            current_cls.store(classification, Ordering::Relaxed);
        }
        std::sync::atomic::compiler_fence(Ordering::Release);
        depth.store(
            depth.load(Ordering::Relaxed).wrapping_add(1),
            Ordering::Relaxed,
        );
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
    });
    SignalCriticalSectionGuard {
        active: true,
        classification,
        _thread_affinity: std::marker::PhantomData,
    }
}

fn exit_signal_critical_section(classification: u8) {
    // Prevent the compiler from hoisting Relaxed depth/classification clearing
    // above any preceding critical-section lock release.
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
    // Explicitly dropped guards need not follow lexical nesting order. Keep
    // the strongest restriction of every guard that is still alive.
    let should_flush = with_signal_fast_state_fields(|depth, classes, current_cls, pending| {
        let slot = &classes[classification as usize];
        slot.store(
            slot.load(Ordering::Relaxed).saturating_sub(1),
            Ordering::Relaxed,
        );
        let remaining_classification = classes
            .iter()
            .rposition(|count| count.load(Ordering::Relaxed) != 0)
            .unwrap_or(0) as u8;
        let current = depth.load(Ordering::Relaxed);
        let at_zero = if current == 0 {
            false
        } else {
            let next = current - 1;
            depth.store(next, Ordering::Relaxed);
            next == 0
        };
        current_cls.store(remaining_classification, Ordering::Relaxed);
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
        let safe_to_flush =
            at_zero || remaining_classification == SignalSafetyClassification::Safe.as_u8();
        safe_to_flush && pending.load(Ordering::Relaxed) != 0
    });
    if should_flush {
        flush_deferred_signals_slow();
    }
}

struct DeferredReplayMaskGuard {
    previous_mask: u64,
    active: bool,
}

impl DeferredReplayMaskGuard {
    #[inline]
    fn enter_with_snapshot(signum: c_int, flags: usize, sa_mask: u64) -> Self {
        let self_bit =
            if (flags & ((libc::SA_NODEFER as u32) as usize)) == 0 && (1..=64).contains(&signum) {
                1u64 << ((signum - 1) as u32)
            } else {
                0
            };
        let block_mask = (sa_mask | self_bit) & !RESERVED_OR_UNCATCHABLE_MASK;
        let mut previous_mask = 0u64;
        // SAFETY: Linux rt_sigprocmask reads/writes one 8-byte kernel sigset word.
        let ok = unsafe {
            raw_syscall::sys_rt_sigprocmask(
                libc::SIG_BLOCK,
                (&raw const block_mask).cast(),
                (&raw mut previous_mask).cast(),
                std::mem::size_of::<u64>(),
            )
        }
        .is_ok();
        Self {
            previous_mask,
            // Restore unconditionally on return/drop (even when `block_mask == 0`
            // under SA_NODEFER) so handler `sigprocmask` / `ucontext.uc_sigmask`
            // semantics match kernel `rt_sigreturn`.
            active: ok,
        }
    }

    #[inline]
    fn restore_from_ucontext(&mut self, uc_sigmask: &libc::sigset_t) -> Option<u64> {
        if self.active {
            self.active = false;
            #[cfg(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            let target_mask = ((sigset_first_word(uc_sigmask) as u64)
                & !RESERVED_OR_UNCATCHABLE_MASK)
                | (self.previous_mask & RESERVED_OR_UNCATCHABLE_MASK);
            #[cfg(not(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )))]
            let target_mask = {
                let _ = uc_sigmask;
                self.previous_mask
            };
            // SAFETY: restores the effective `ucontext.uc_sigmask` word while
            // preserving any glibc/NPTL reserved signal bits that were blocked
            // prior to deferred replay.
            let _ = unsafe {
                raw_syscall::sys_rt_sigprocmask(
                    libc::SIG_SETMASK,
                    (&raw const target_mask).cast(),
                    std::ptr::null_mut(),
                    std::mem::size_of::<u64>(),
                )
            };
            if target_mask != self.previous_mask {
                return Some(target_mask);
            }
        }
        None
    }
}

impl Drop for DeferredReplayMaskGuard {
    #[inline]
    fn drop(&mut self) {
        if self.active {
            // SAFETY: restores the exact pre-replay kernel signal mask on unwind.
            let _ = unsafe {
                raw_syscall::sys_rt_sigprocmask(
                    libc::SIG_SETMASK,
                    (&raw const self.previous_mask).cast(),
                    std::ptr::null_mut(),
                    std::mem::size_of::<u64>(),
                )
            };
        }
    }
}

/// Replay signals deferred while this thread was inside a signal-critical
/// section.
///
/// Kept `#[cold]` and `#[inline(never)]`: `replay_context` (`ucontext_t`,
/// 968 bytes) + `siginfo_t` (128 bytes) live on this frame. When inlined into
/// [`exit_signal_critical_section`], LLVM hoisted a 2,280-byte (`0x8e8`) stack
/// allocation into `exit_signal_critical_section`'s prologue — paid on every
/// hardened `malloc`/`calloc`/`free`, and enough to push a 32 KiB-stack thread
/// (node/libuv) across its guard page during TLS setup.
#[cold]
#[inline(never)]
fn flush_deferred_signals_slow() {
    // Cover collection as well as callbacks: compiler/runtime helpers used
    // while taking a snapshot must obey the signal-safe allocation path too.
    let _alloc_scope = crate::malloc_abi::enter_signal_handler_alloc_scope();
    // Snapshot the deferred batch BEFORE reading the current signal mask so
    // any signal that arrived right before `take_deferred_signals` masked
    // delivery cannot change the thread mask after `initial_mask` was read.
    let deferred_batch = take_deferred_signals();
    let mut initial_mask = 0u64;
    let mut active_blocked_mask: Option<u64> = if unsafe {
        raw_syscall::sys_rt_sigprocmask(
            libc::SIG_BLOCK,
            std::ptr::null(),
            (&raw mut initial_mask).cast(),
            std::mem::size_of::<u64>(),
        )
    }
    .is_ok()
    {
        Some(initial_mask)
    } else {
        None
    };
    for deferred in deferred_batch {
        for copy_idx in 0..deferred.count {
            if let Some(mask) = active_blocked_mask
                && (1..=64).contains(&deferred.signum)
                && (mask & (1u64 << ((deferred.signum - 1) as u32))) != 0
            {
                // This signal is currently blocked (either before flush began or
                // via a previous handler's `uc_sigmask`). Re-raise it to this thread
                // so the kernel keeps it pending until unblocked; preserve all
                // remaining queued copies for real-time signals (>= 34) and preserve
                // queued `siginfo_t` payloads (si_code < 0, e.g. SI_QUEUE/SI_TIMER).
                let pid = raw_syscall::sys_getpid();
                let tid = raw_syscall::sys_gettid();
                let remaining = if deferred.signum >= 34 {
                    deferred.count - copy_idx
                } else {
                    1
                };
                for idx in 0..remaining {
                    let mut queued = false;
                    if idx == 0
                        && let Some(ref info) = deferred.siginfo
                        && info.si_code < 0
                    {
                        queued = unsafe {
                            raw_syscall::sys_rt_tgsigqueueinfo(
                                pid,
                                tid,
                                deferred.signum,
                                (info as *const libc::siginfo_t).cast::<u8>(),
                            )
                        }
                        .is_ok();
                    }
                    if !queued {
                        let _ = raw_syscall::sys_tgkill(pid, tid, deferred.signum);
                    }
                }
                break;
            }
            let Some((handler, flags, sa_mask)) =
                signal_slot(deferred.signum).map(SignalHandlerSlot::read_snapshot)
            else {
                break;
            };
            if handler == libc::SIG_IGN {
                // Explicitly ignored before replay: drop pending copies.
                break;
            }
            if handler == 0 || handler == libc::SIG_DFL {
                // Disposition is SIG_DFL. For standard signals (< 34), copies
                // beyond the first coalesce after a SA_RESETHAND delivery; for
                // an unconsumed first copy or any queued real-time copy (>= 34),
                // re-raise to the kernel so SIG_DFL executes rather than dropping.
                if copy_idx == 0 || deferred.signum >= 34 {
                    reraise_to_self(deferred.signum, deferred.siginfo.as_ref());
                }
                break;
            }
            SIGNAL_FLUSHED_DELIVERIES.fetch_add(1, Ordering::Relaxed);
            let mut siginfo = deferred.siginfo.as_ref().map(|snapshot| {
                // SAFETY: `siginfo_t` is plain kernel data; copying the
                // snapshot preserves the original deferred-delivery view for
                // each replayed handler invocation.
                unsafe { std::ptr::read(snapshot) }
            });
            // Enforce POSIX sigaction sa_mask + self-masking (unless SA_NODEFER)
            // using the exact same snapshot passed to handler dispatch (zero TOCTOU).
            let mut mask_guard =
                DeferredReplayMaskGuard::enter_with_snapshot(deferred.signum, flags, sa_mask);
            // SA_SIGINFO handlers may rely on a non-null context; give them a
            // replay-time one carrying the pre-handler signal mask.
            // SAFETY: `ucontext_t` is plain data; all-zero is a valid value.
            let mut replay_context: libc::ucontext_t = unsafe { std::mem::zeroed() };
            write_sigset_first_word(
                &mut replay_context.uc_sigmask,
                mask_guard.previous_mask as libc::c_ulong,
            );
            {
                let _cancel_depth = CancelWindowSignalDepthGuard::enter();
                // SAFETY: deferred delivery replays the previously registered handler on the same thread.
                unsafe {
                    dispatch_registered_handler_snapshot(
                        deferred.signum,
                        handler,
                        flags,
                        siginfo
                            .as_mut()
                            .map_or(std::ptr::null_mut(), |info| info as *mut libc::siginfo_t),
                        (&raw mut replay_context).cast::<c_void>(),
                    )
                };
            }
            // Restore effective `uc_sigmask` after `_cancel_depth` has dropped.
            if let Some(new_mask) = mask_guard.restore_from_ucontext(&replay_context.uc_sigmask) {
                active_blocked_mask = Some(new_mask);
            }
        }
    }
}

#[doc(hidden)]
pub fn current_signal_classification_for_test() -> SignalSafetyClassification {
    with_signal_classification(|value| {
        SignalSafetyClassification::from_u8(value.load(Ordering::Relaxed))
    })
}

#[doc(hidden)]
pub unsafe fn invoke_signal_handler_for_test(signum: c_int) {
    let flags = signal_slot(signum)
        .map(|slot| slot.read_snapshot().1)
        .unwrap_or(0);
    if (flags & ((libc::SA_SIGINFO as u32) as usize)) != 0 {
        // SAFETY: this test hook exercises the same trampoline path used by the kernel.
        unsafe { signal_siginfo_trampoline(signum, std::ptr::null_mut(), std::ptr::null_mut()) };
    } else {
        // SAFETY: this test hook exercises the same trampoline path used by the kernel.
        unsafe { signal_handler_trampoline(signum) };
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignalDeliveryMetrics {
    pub deferred: u64,
    pub flushed: u64,
    pub immediate: u64,
}

#[doc(hidden)]
pub fn reset_signal_delivery_metrics_for_test() {
    SIGNAL_DEFERRED_DELIVERIES.store(0, Ordering::Relaxed);
    SIGNAL_FLUSHED_DELIVERIES.store(0, Ordering::Relaxed);
    SIGNAL_IMMEDIATE_DELIVERIES.store(0, Ordering::Relaxed);
}

#[doc(hidden)]
pub fn signal_delivery_metrics_for_test() -> SignalDeliveryMetrics {
    SignalDeliveryMetrics {
        deferred: SIGNAL_DEFERRED_DELIVERIES.load(Ordering::Relaxed),
        flushed: SIGNAL_FLUSHED_DELIVERIES.load(Ordering::Relaxed),
        immediate: SIGNAL_IMMEDIATE_DELIVERIES.load(Ordering::Relaxed),
    }
}

// ---------------------------------------------------------------------------
// signal
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn signal(signum: c_int, handler: libc::sighandler_t) -> libc::sighandler_t {
    let sig_err = libc::SIG_ERR;

    let (_mode, decision) =
        runtime_policy::decide(ApiFamily::Signal, signum as usize, 0, false, true, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        unsafe { set_abi_errno(errno::EINVAL) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return sig_err;
    }

    if !signal_core::catchable_signal(signum) || signal_core::glibc_reserved_signal(signum) {
        unsafe { set_abi_errno(errno::EINVAL) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return sig_err;
    }

    let mut act = unsafe { std::mem::zeroed::<libc::sigaction>() };
    act.sa_sigaction = handler as libc::sighandler_t;
    // SAFETY: act owns an initialized mask; the checks above establish a
    // catchable signal in 1..=64 and exclude glibc's reserved signals.
    unsafe { sigaddset_valid(&mut act.sa_mask, signum) };
    let signal_bit = 1u64 << (signum - 1);
    if SIGNAL_INTERRUPT_PREFERENCES.load(Ordering::Relaxed) & signal_bit == 0 {
        act.sa_flags = libc::SA_RESTART;
    }
    let mut oldact = unsafe { std::mem::zeroed::<libc::sigaction>() };
    let rc = unsafe { sigaction(signum, &act as *const libc::sigaction, &mut oldact) };
    let adverse = rc != 0;
    runtime_policy::observe(ApiFamily::Signal, decision.profile, 10, adverse);
    if adverse {
        sig_err
    } else {
        oldact.sa_sigaction
    }
}

// ---------------------------------------------------------------------------
// raise
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn raise(signum: c_int) -> c_int {
    let (_, decision) =
        runtime_policy::decide(ApiFamily::Signal, signum as usize, 0, false, true, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        unsafe { set_abi_errno(errno::EINVAL) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return -1;
    }

    // POSIX: sig 0 is the null signal — tgkill performs only the permission
    // and thread-existence checks, matching glibc's pthread_kill semantics.
    if !signal_core::valid_signal(signum) && signum != 0 {
        unsafe { set_abi_errno(errno::EINVAL) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return -1;
    }

    // Linux/glibc `raise(3)` targets the calling thread, not an arbitrary
    // process thread. Using tgkill keeps delivery synchronous enough for
    // same-thread handler expectations and matches host behavior under the
    // multithreaded test harness.
    let pid = syscall::sys_getpid();
    let tid = raw_syscall::sys_gettid();
    let rc = match raw_syscall::sys_tgkill(pid, tid, signum) {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    };
    let adverse = rc != 0;
    runtime_policy::observe(ApiFamily::Signal, decision.profile, 10, adverse);
    rc
}

// ---------------------------------------------------------------------------
// kill
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn kill(pid: libc::pid_t, signum: c_int) -> c_int {
    if !signal_core::valid_signal(signum) && signum != 0 {
        unsafe { set_abi_errno(errno::EINVAL) };
        runtime_policy::record_semantic_deny(
            "kill",
            ApiFamily::Signal,
            0,
            0,
            false,
            errno::EINVAL,
            "invalid_signal_number",
        );
        if !frankenlibc_membrane::heal::runtime_log_signal_context().requires_signal_safe_path() {
            runtime_policy::observe(ApiFamily::Signal, ValidationProfile::Fast, 5, true);
        }
        return -1;
    }

    let (_, decision) =
        runtime_policy::decide(ApiFamily::Signal, signum as usize, 0, false, true, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        unsafe { set_abi_errno(errno::EPERM) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return -1;
    }

    let rc = match raw_syscall::sys_kill(pid, signum) {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    };
    let adverse = rc != 0;
    runtime_policy::observe(ApiFamily::Signal, decision.profile, 10, adverse);
    rc
}

// ---------------------------------------------------------------------------
// killpg
// ---------------------------------------------------------------------------

/// Send a signal to a process group.
///
/// Equivalent to `kill(-pgrp, sig)`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn killpg(pgrp: libc::pid_t, signum: c_int) -> c_int {
    let (_, decision) =
        runtime_policy::decide(ApiFamily::Signal, signum as usize, 0, false, true, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        unsafe { set_abi_errno(errno::EPERM) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return -1;
    }

    if pgrp < 0 {
        unsafe { set_abi_errno(errno::EINVAL) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return -1;
    }

    if !signal_core::valid_signal(signum) && signum != 0 {
        unsafe { set_abi_errno(errno::EINVAL) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return -1;
    }

    // killpg(pgrp, sig) == kill(-pgrp, sig); for pgrp==0 means own process group.
    let target = if pgrp == 0 { 0 } else { -pgrp };
    let rc = match raw_syscall::sys_kill(target, signum) {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    };
    let adverse = rc != 0;
    runtime_policy::observe(ApiFamily::Signal, decision.profile, 10, adverse);
    rc
}

// ---------------------------------------------------------------------------
// sigprocmask
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sigprocmask(
    how: c_int,
    set: *const libc::sigset_t,
    oldset: *mut libc::sigset_t,
) -> c_int {
    let _ = crate::malloc_abi::signal_handler_context_now();
    let (_, decision) = runtime_policy::decide(ApiFamily::Signal, how as usize, 0, false, true, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        unsafe { set_abi_errno(errno::EINVAL) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return -1;
    }

    let kernel_sigset_size = std::mem::size_of::<libc::c_ulong>();

    // glibc deletes SIGCANCEL (32) and SIGSETXID (33) from every set handed to
    // sigprocmask, so a caller can never block the signals its own thread
    // cancellation and setxid broadcast ride on. Substitute a filtered copy only
    // when one of those bits is actually set, matching glibc's own shape: the
    // common call passes the caller's pointer straight through untouched.
    //
    // Only word 0 matters — `kernel_sigset_size` is 8, so that is all the kernel
    // reads, and both reserved bits (31 and 32) live in it.
    let reserved = signal_core::GLIBC_RESERVED_SIGNAL_MASK as libc::c_ulong;
    let filtered: libc::c_ulong;
    let mut effective_set = set as *const u8;
    if !set.is_null() {
        // SAFETY: a non-null `sigset_t` is at least one `c_ulong` wide, and
        // glibc's `__sigprocmask` reads the caller's set here for the same
        // membership test, so this dereferences no more than the incumbent.
        let word0 = unsafe { *(set as *const libc::c_ulong) };
        if word0 & reserved != 0 {
            filtered = word0 & !reserved;
            effective_set = (&raw const filtered).cast::<u8>();
        }
    }

    let rc = match unsafe {
        raw_syscall::sys_rt_sigprocmask(how, effective_set, oldset as *mut u8, kernel_sigset_size)
    } {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    };
    let adverse = rc != 0;
    runtime_policy::observe(ApiFamily::Signal, decision.profile, 8, adverse);
    rc
}

// ---------------------------------------------------------------------------
// pthread_sigmask (identical to sigprocmask on Linux)
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_sigmask(
    how: c_int,
    set: *const libc::sigset_t,
    oldset: *mut libc::sigset_t,
) -> c_int {
    // pthread_sigmask operates on the same per-thread mask as sigprocmask, BUT
    // uses the pthread return convention: 0 on success, a POSITIVE error number
    // on failure, with the global errno left UNCHANGED (glibc returns the raw
    // syscall errno, never -1). sigprocmask uses the -1/errno convention, so
    // translate: capture the error number and restore the caller's errno.
    let saved = unsafe { *crate::errno_abi::__errno_location() };
    let rc = unsafe { sigprocmask(how, set, oldset) };
    if rc == 0 {
        0
    } else {
        let err = unsafe { *crate::errno_abi::__errno_location() };
        unsafe { set_abi_errno(saved) };
        err
    }
}

// ---------------------------------------------------------------------------
// sigemptyset
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sigemptyset(set: *mut libc::sigset_t) -> c_int {
    if set.is_null() {
        unsafe { set_abi_errno(errno::EINVAL) };
        return -1;
    }
    // Zero the entire sigset_t structure.
    unsafe {
        std::ptr::write_bytes(set as *mut u8, 0, std::mem::size_of::<libc::sigset_t>());
    }
    0
}

// ---------------------------------------------------------------------------
// sigfillset
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sigfillset(set: *mut libc::sigset_t) -> c_int {
    let (_, decision) = runtime_policy::decide(
        ApiFamily::Signal,
        set as usize,
        std::mem::size_of::<libc::sigset_t>(),
        true,
        set.is_null(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        unsafe { set_abi_errno(errno::EPERM) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return -1;
    }

    if set.is_null() {
        unsafe { set_abi_errno(errno::EINVAL) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return -1;
    }
    // Set all bits in the sigset_t structure, then clear the two signals glibc
    // reserves internally (32 = SIGCANCEL -> bit 31, 33 = SIGSETXID -> bit 32 of
    // word 0), matching glibc's sigfillset (word[0] == 0xfffffffe7fffffff).
    unsafe {
        std::ptr::write_bytes(set as *mut u8, 0xFF, std::mem::size_of::<libc::sigset_t>());
        let words = set as *mut libc::c_ulong;
        *words &= !((1u64 << 31) | (1u64 << 32)) as libc::c_ulong;
    }
    runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, false);
    0
}

// ---------------------------------------------------------------------------
// sigaddset
// ---------------------------------------------------------------------------

#[inline(always)]
unsafe fn sigaddset_valid(set: *mut libc::sigset_t, signum: c_int) {
    // sigset_t is an array of unsigned longs. Signal N maps to:
    //   word = (N-1) / bits_per_word, bit = (N-1) % bits_per_word
    let idx = (signum - 1) as usize;
    let bits_per_word = std::mem::size_of::<libc::c_ulong>() * 8;
    let word = idx / bits_per_word;
    let bit = idx % bits_per_word;
    let words = set as *mut libc::c_ulong;
    // SAFETY: the caller established a non-null `sigset_t`, a signal in
    // 1..=64, and excluded glibc's reserved signals 32 and 33.
    unsafe { *words.add(word) |= 1usize.wrapping_shl(bit as u32) as libc::c_ulong };
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sigaddset(set: *mut libc::sigset_t, signum: c_int) -> c_int {
    // Strict mode forces Signal decisions to Allow. Preserve every ABI input
    // check and the exact bit update, but skip the runtime-kernel evidence
    // round trip. Hardened mode retains the full policy path below.
    if runtime_policy::strict_passthrough_active() {
        if set.is_null()
            || !signal_core::valid_signal(signum)
            || signal_core::glibc_reserved_signal(signum)
        {
            unsafe { set_abi_errno(errno::EINVAL) };
            return -1;
        }
        // SAFETY: null, range, and reserved-signal checks are complete above.
        unsafe { sigaddset_valid(set, signum) };
        return 0;
    }

    let (_, decision) = runtime_policy::decide(
        ApiFamily::Signal,
        set as usize,
        std::mem::size_of::<libc::sigset_t>(),
        true,
        set.is_null(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        unsafe { set_abi_errno(errno::EPERM) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return -1;
    }

    // glibc rejects out-of-range signals AND the two reserved internal signals
    // 32/33 (SIGCANCEL/SIGSETXID) with EINVAL.
    if set.is_null()
        || !signal_core::valid_signal(signum)
        || signal_core::glibc_reserved_signal(signum)
    {
        unsafe { set_abi_errno(errno::EINVAL) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return -1;
    }
    // SAFETY: null, range, and reserved-signal checks are complete above.
    unsafe { sigaddset_valid(set, signum) };
    runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, false);
    0
}

// ---------------------------------------------------------------------------
// sigdelset
// ---------------------------------------------------------------------------

#[inline(always)]
unsafe fn sigdelset_valid(set: *mut libc::sigset_t, signum: c_int) {
    let idx = (signum - 1) as usize;
    let bits_per_word = std::mem::size_of::<libc::c_ulong>() * 8;
    let word = idx / bits_per_word;
    let bit = idx % bits_per_word;
    let words = set as *mut libc::c_ulong;
    // SAFETY: the caller established a non-null `sigset_t`, a signal in
    // 1..=64, and excluded glibc's reserved signals 32 and 33.
    unsafe { *words.add(word) &= !(1usize.wrapping_shl(bit as u32) as libc::c_ulong) };
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sigdelset(set: *mut libc::sigset_t, signum: c_int) -> c_int {
    // Strict mode forces Signal decisions to Allow. Preserve every ABI input
    // check and the exact bit update, but skip the runtime-kernel evidence
    // round trip. Hardened mode retains the full policy path below.
    if runtime_policy::strict_passthrough_active() {
        if set.is_null()
            || !signal_core::valid_signal(signum)
            || signal_core::glibc_reserved_signal(signum)
        {
            unsafe { set_abi_errno(errno::EINVAL) };
            return -1;
        }
        // SAFETY: null, range, and reserved-signal checks are complete above.
        unsafe { sigdelset_valid(set, signum) };
        return 0;
    }

    let (_, decision) = runtime_policy::decide(
        ApiFamily::Signal,
        set as usize,
        std::mem::size_of::<libc::sigset_t>(),
        true,
        set.is_null(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        unsafe { set_abi_errno(errno::EPERM) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return -1;
    }

    // glibc rejects out-of-range signals AND the two reserved internal signals
    // 32/33 (SIGCANCEL/SIGSETXID) with EINVAL.
    if set.is_null()
        || !signal_core::valid_signal(signum)
        || signal_core::glibc_reserved_signal(signum)
    {
        unsafe { set_abi_errno(errno::EINVAL) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return -1;
    }
    // SAFETY: null, range, and reserved-signal checks are complete above.
    unsafe { sigdelset_valid(set, signum) };
    runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, false);
    0
}

// ---------------------------------------------------------------------------
// sigismember
// ---------------------------------------------------------------------------

#[inline(always)]
unsafe fn sigismember_valid(set: *const libc::sigset_t, signum: c_int) -> c_int {
    let idx = (signum - 1) as usize;
    let bits_per_word = std::mem::size_of::<libc::c_ulong>() * 8;
    let word = idx / bits_per_word;
    let bit = idx % bits_per_word;
    let words = set as *const libc::c_ulong;
    // SAFETY: the caller established a non-null `sigset_t` and a signal in
    // 1..=64, so `word` selects storage within that object.
    let val = unsafe { *words.add(word) };
    i32::from((val & (1usize.wrapping_shl(bit as u32) as libc::c_ulong)) != 0)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sigismember(set: *const libc::sigset_t, signum: c_int) -> c_int {
    // In strict mode `decide()` always overrides Signal decisions to Allow and
    // `observe()` cannot change this pure lookup. Keep the explicit ABI input
    // checks, but avoid the runtime-kernel evidence round trip. Hardened mode
    // retains the full pointer-validation and observation path below.
    if runtime_policy::strict_passthrough_active() {
        if set.is_null() || !signal_core::valid_signal(signum) {
            unsafe { set_abi_errno(errno::EINVAL) };
            return -1;
        }
        // SAFETY: null and signal-range checks are complete above.
        return unsafe { sigismember_valid(set, signum) };
    }

    let (_, decision) = runtime_policy::decide(
        ApiFamily::Signal,
        set as usize,
        std::mem::size_of::<libc::sigset_t>(),
        false,
        set.is_null(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        unsafe { set_abi_errno(errno::EPERM) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return -1;
    }

    if set.is_null() || !signal_core::valid_signal(signum) {
        unsafe { set_abi_errno(errno::EINVAL) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return -1;
    }
    // SAFETY: null and signal-range checks are complete above.
    let result = unsafe { sigismember_valid(set, signum) };
    runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, false);
    result
}

// ---------------------------------------------------------------------------
// pause
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn pause() -> c_int {
    unsafe { pause_cp() }
}

/// Body of [`pause`] and its aliases. Always inlined (rustc ignores inline
/// hints on exported functions): the cancellation point it reaches must see
/// the caller of whichever exported entry point was called
/// (`pthread_abi::at_cancellation_point`). The same holds for every `*_cp`.
#[inline(always)]
pub(crate) unsafe fn pause_cp() -> c_int {
    let (_, decision) = runtime_policy::decide(ApiFamily::Signal, 0, 0, false, true, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        unsafe { set_abi_errno(errno::EPERM) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return -1;
    }

    // A handled signal produces EINTR even with SA_RESTART. Preserve other
    // kernel errors instead of reporting a signal that never arrived.
    let result = unsafe { crate::pthread_abi::cancellation_point_pause() };
    unsafe { set_abi_errno(result.err().unwrap_or(errno::EINTR)) };
    runtime_policy::observe(ApiFamily::Signal, decision.profile, 10, true);
    -1
}

// ---------------------------------------------------------------------------
// sigsuspend
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn sigsuspend(mask: *const libc::sigset_t) -> c_int {
    unsafe { sigsuspend_cp(mask) }
}

/// Body of [`sigsuspend`] and its aliases (see [`pause_cp`]).
#[inline(always)]
pub(crate) unsafe fn sigsuspend_cp(mask: *const libc::sigset_t) -> c_int {
    let (_, decision) = runtime_policy::decide(ApiFamily::Signal, mask as usize, 0, false, true, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        unsafe { set_abi_errno(errno::EPERM) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return -1;
    }

    if mask.is_null() {
        unsafe { set_abi_errno(errno::EFAULT) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return -1;
    }

    let kernel_sigset_size = std::mem::size_of::<libc::c_ulong>();
    // A handled signal produces EINTR; unreadable non-null mask storage must
    // preserve the kernel's EFAULT and leave the caller's original mask intact.
    let result = unsafe {
        crate::pthread_abi::cancellation_point_sigsuspend(mask.cast(), kernel_sigset_size)
    };
    unsafe { set_abi_errno(result.err().unwrap_or(errno::EINTR)) };
    runtime_policy::observe(ApiFamily::Signal, decision.profile, 10, true);
    -1
}

// ---------------------------------------------------------------------------
// sigaltstack
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sigaltstack(
    ss: *const libc::stack_t,
    old_ss: *mut libc::stack_t,
) -> c_int {
    // Fast path for SS_DISABLE during cleanup: skip all TLS-touching policy code
    // to avoid potential corruption during thread/process exit. This is critical
    // for avoiding crashes when Rust's runtime disables the signal stack.
    let is_disable = !ss.is_null() && unsafe { (*ss).ss_flags } & libc::SS_DISABLE != 0;
    if is_disable {
        return match unsafe { raw_syscall::sys_sigaltstack(ss as *const u8, old_ss as *mut u8) } {
            Ok(()) => 0,
            Err(e) => {
                unsafe { set_abi_errno(e) };
                -1
            }
        };
    }

    let (_, decision) = runtime_policy::decide(ApiFamily::Signal, ss as usize, 0, false, true, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        unsafe { set_abi_errno(errno::EPERM) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return -1;
    }

    let rc = match unsafe { raw_syscall::sys_sigaltstack(ss as *const u8, old_ss as *mut u8) } {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    };
    let adverse = rc != 0;
    runtime_policy::observe(ApiFamily::Signal, decision.profile, 10, adverse);
    rc
}

/// glibc reserved-namespace alias for [`sigaltstack`].
///
/// # Safety
///
/// Same as [`sigaltstack`].
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __sigaltstack(
    ss: *const libc::stack_t,
    old_ss: *mut libc::stack_t,
) -> c_int {
    unsafe { sigaltstack(ss, old_ss) }
}

// ---------------------------------------------------------------------------
// sigaction
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sigaction(
    signum: c_int,
    act: *const libc::sigaction,
    oldact: *mut libc::sigaction,
) -> c_int {
    let (_mode, decision) =
        runtime_policy::decide(ApiFamily::Signal, signum as usize, 0, false, true, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        unsafe { set_abi_errno(errno::EINVAL) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return -1;
    }

    // glibc: out-of-range signals and its internal SIGCANCEL/SIGSETXID
    // (32, 33 -- which the host's threads really use in interpose mode) are
    // EINVAL; SIGKILL/SIGSTOP only when a new action is given, so querying
    // every handler from 1 to NSIG succeeds.
    let uncatchable = signum == libc::SIGKILL || signum == libc::SIGSTOP;
    if !signal_core::valid_signal(signum)
        || signal_core::glibc_reserved_signal(signum)
        || (uncatchable && !act.is_null())
    {
        unsafe { set_abi_errno(errno::EINVAL) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return -1;
    }

    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        let _ = (act, oldact);
        unsafe { set_abi_errno(errno::ENOSYS) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 10, true);
        -1
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        // Linux `rt_sigaction` expects the kernel sigset size (`sizeof(unsigned long)`),
        // not libc's userspace `sigset_t` size.
        let kernel_sigset_size = std::mem::size_of::<libc::c_ulong>();
        let mut kernel_act_storage: Option<KernelSigaction> = None;
        let mut kernel_oldact = KernelSigaction::zeroed();
        let mut installing_caught_handler = false;
        // Snapshot caller `act` completely BEFORE taking `writer_lock`, so a
        // synchronous page fault (e.g. COW/guard-page SIGSEGV) on caller memory
        // can never re-enter `sigaction` or `SA_RESETHAND` while `writer_lock` is held.
        let mut user_new_snapshot: Option<(usize, usize, u64)> = None;
        let kernel_act_ptr = if act.is_null() {
            std::ptr::null()
        } else {
            // SAFETY: act was supplied by the caller for this syscall wrapper.
            let user_act = unsafe { &*act };
            let mut kernel_act = user_to_kernel_sigaction(user_act);
            let mask_word = (kernel_act.sa_mask as u64) & !RESERVED_OR_UNCATCHABLE_MASK;
            let user_handler = kernel_act.sa_handler;
            if !is_default_or_ignore_handler(user_handler) {
                installing_caught_handler = true;
                user_new_snapshot = Some((
                    user_act.sa_sigaction,
                    (user_act.sa_flags as u32) as usize,
                    mask_word,
                ));
                // Always install the 3-arg SA_SIGINFO trampoline in the kernel
                // so transitioning between 1-arg and SA_SIGINFO handlers can
                // never invoke a 3-arg handler with NULL info/ucontext.
                // Strip SA_RESETHAND from the kernel trampoline and execute
                // one-shot reset atomically on actual user-handler entry so a
                // deferred signal cannot prematurely reset to SIG_DFL before
                // running. `rewrite_old_sigaction` restores the exact caller flags.
                kernel_act.sa_handler = signal_siginfo_trampoline_addr();
                kernel_act.sa_flags = (kernel_act.sa_flags | ((libc::SA_SIGINFO as u32) as usize))
                    & !((libc::SA_RESETHAND as u32) as usize);
                #[cfg(target_arch = "x86_64")]
                if kernel_act.sa_flags & SA_RESTORER_FLAG as usize == 0
                    || kernel_act.sa_restorer == 0
                {
                    kernel_act.sa_flags |= SA_RESTORER_FLAG as usize;
                    kernel_act.sa_restorer = signal_restorer_trampoline_addr();
                }
            } else {
                user_new_snapshot = Some((kernel_act.sa_handler, kernel_act.sa_flags, mask_word));
            }
            kernel_act_storage.insert(kernel_act) as *const KernelSigaction
        };
        let kernel_oldact_ptr = if oldact.is_null() {
            std::ptr::null_mut()
        } else {
            &mut kernel_oldact as *mut KernelSigaction
        };

        // Serialize per-signal transitions with signals blocked on this thread so
        // concurrent `sigaction` callers never race or corrupt `oldact`/rollback.
        let _writer_guard = signal_slot(signum).map(SignalHandlerSlot::lock_writer);
        let (prev_handler, prev_flags, prev_mask) = signal_slot(signum)
            .map(SignalHandlerSlot::read_snapshot)
            .unwrap_or((0, 0, 0));

        let (new_handler, new_flags, new_mask) =
            user_new_snapshot.unwrap_or((prev_handler, prev_flags, prev_mask));
        // When installing a caught handler, publish the slot snapshot BEFORE
        // `sys_rt_sigaction` so an immediately arriving signal sees it.
        // When resetting to SIG_DFL/SIG_IGN, keep the old slot intact until
        // `sys_rt_sigaction` succeeds so a racing fatal signal is not swallowed.
        if !act.is_null()
            && installing_caught_handler
            && let Some(slot) = signal_slot(signum)
        {
            // Pre-publish the owned TLS key outside signal context as defense in depth.
            #[cfg(feature = "owned-tls-cache")]
            SIGNAL_OWNED_TLS.prepare_key();
            slot.write_snapshot_locked(new_handler, new_flags, new_mask);
        }

        let rc = match unsafe {
            raw_syscall::sys_rt_sigaction(
                signum,
                kernel_act_ptr as *const u8,
                kernel_oldact_ptr as *mut u8,
                kernel_sigset_size,
            )
        } {
            Ok(()) => 0,
            Err(e) => {
                unsafe { set_abi_errno(e) };
                -1
            }
        };
        let adverse = rc != 0;
        let mut user_oldact_out: Option<libc::sigaction> = None;
        if adverse {
            if !act.is_null()
                && installing_caught_handler
                && let Some(slot) = signal_slot(signum)
            {
                slot.write_snapshot_locked(prev_handler, prev_flags, prev_mask);
            }
        } else {
            if !act.is_null()
                && !installing_caught_handler
                && let Some(slot) = signal_slot(signum)
            {
                slot.write_snapshot_locked(new_handler, new_flags, new_mask);
            }
            if !oldact.is_null() {
                let mut user_oldact = kernel_to_user_sigaction(&kernel_oldact);
                rewrite_old_sigaction(&mut user_oldact, prev_handler, prev_flags);
                user_oldact_out = Some(user_oldact);
            }
        }
        // Release `writer_lock` BEFORE writing caller `oldact` memory so a
        // synchronous fault handler on `*oldact` cannot self-deadlock on the slot.
        drop(_writer_guard);
        if let Some(user_oldact) = user_oldact_out {
            // SAFETY: oldact is non-null caller-provided writable storage.
            unsafe { *oldact = user_oldact };
        }
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 10, adverse);
        rc
    }
}

// ---------------------------------------------------------------------------
// Additional signal functions — native raw-syscall implementation
// ---------------------------------------------------------------------------

/// `sigpending` — get pending signals via `rt_sigpending` syscall.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sigpending(set: *mut libc::sigset_t) -> c_int {
    if set.is_null() {
        unsafe { set_abi_errno(libc::EFAULT as c_int) };
        return -1;
    }
    let kernel_sigset_size = std::mem::size_of::<libc::c_ulong>();
    // SAFETY: rt_sigpending writes to the provided set pointer.
    match unsafe { raw_syscall::sys_rt_sigpending(set as *mut u8, kernel_sigset_size) } {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}

/// `sigwait` — wait for a signal from `set` via `rt_sigtimedwait` syscall.
/// Returns 0 on success with the signal number stored in `*sig`. A POSIX
/// cancellation point.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn sigwait(set: *const libc::sigset_t, sig: *mut c_int) -> c_int {
    unsafe { sigwait_cp(set, sig) }
}

/// Body of [`sigwait`] and its aliases (see [`pause_cp`]).
#[inline(always)]
pub(crate) unsafe fn sigwait_cp(set: *const libc::sigset_t, sig: *mut c_int) -> c_int {
    if set.is_null() || sig.is_null() {
        return libc::EINVAL;
    }
    let kernel_sigset_size = std::mem::size_of::<libc::c_ulong>();
    // SAFETY: the cancellation adapter keeps waiting until a signal from `set`
    // is pending. Native enabled waits use bounded kernel slices so a request
    // arriving after entry can act; other paths retain an indefinite syscall.
    //
    // POSIX/glibc sigwait does NOT report EINTR to the caller: if the wait is
    // interrupted by a signal not in `set` (a handler ran), the kernel returns
    // EINTR but glibc restarts the wait. We mirror that by looping — sigwait's
    // only defined error is EINVAL. (rt_sigtimedwait can return EINTR even when
    // SA_RESTART is set, so this loop is required for parity.)
    loop {
        match unsafe {
            crate::pthread_abi::cancellation_point_sigwait(set.cast(), kernel_sigset_size)
        } {
            Ok(signo) if signo > 0 => {
                // SAFETY: sig is non-null; we checked above.
                unsafe { *sig = signo };
                return 0;
            }
            Ok(_) => continue,
            Err(e) if e == libc::EINTR => continue,
            Err(e) => return e,
        }
    }
}

// ---------------------------------------------------------------------------
// Legacy/obsolete signal functions — implemented natively
// ---------------------------------------------------------------------------

/// `siginterrupt` — allow signals to interrupt system calls (obsolete).
/// Implemented natively via our `sigaction` wrapper so KernelSigaction layout,
/// `SA_RESTORER`, reserved signal rejection, and `SIGNAL_HANDLER_SLOTS` stay exact.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn siginterrupt(sig: c_int, flag: c_int) -> c_int {
    let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
    // SAFETY: sa is writable. Use the shared frontend to validate the signal,
    // translate the kernel's different sigaction layout and recover any user
    // handler behind our delivery trampoline.
    if unsafe { sigaction(sig, std::ptr::null(), &mut sa) } != 0 {
        return -1;
    }
    if flag != 0 {
        sa.sa_flags &= !libc::SA_RESTART;
    } else {
        sa.sa_flags |= libc::SA_RESTART;
    }
    // SAFETY: sa came from sigaction and only its SA_RESTART bit changed. The
    // frontend preserves the handler, mask and restorer while updating its
    // trampoline metadata together with the kernel action.
    if unsafe { sigaction(sig, &sa, std::ptr::null_mut()) } != 0 {
        return -1;
    }
    // Successful installation established a valid catchable signal. Publish
    // the persistent choice only after the kernel accepted the changed action.
    let signal_bit = 1u64 << (sig - 1);
    if flag != 0 {
        SIGNAL_INTERRUPT_PREFERENCES.fetch_or(signal_bit, Ordering::Relaxed);
    } else {
        SIGNAL_INTERRUPT_PREFERENCES.fetch_and(!signal_bit, Ordering::Relaxed);
    }
    0
}

/// `sighold` — add signal to process signal mask (XSI obsolete).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sighold(sig: c_int) -> c_int {
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe { sigemptyset(&mut set) };
    if unsafe { sigaddset(&mut set, sig) } != 0 {
        return -1;
    }
    let kernel_sigset_size = std::mem::size_of::<libc::c_ulong>();
    match unsafe {
        raw_syscall::sys_rt_sigprocmask(
            libc::SIG_BLOCK,
            &set as *const libc::sigset_t as *const u8,
            std::ptr::null_mut(),
            kernel_sigset_size,
        )
    } {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}

/// `sigrelse` — remove signal from process signal mask (XSI obsolete).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sigrelse(sig: c_int) -> c_int {
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe { sigemptyset(&mut set) };
    if unsafe { sigaddset(&mut set, sig) } != 0 {
        return -1;
    }
    let kernel_sigset_size = std::mem::size_of::<libc::c_ulong>();
    match unsafe {
        raw_syscall::sys_rt_sigprocmask(
            libc::SIG_UNBLOCK,
            &set as *const libc::sigset_t as *const u8,
            std::ptr::null_mut(),
            kernel_sigset_size,
        )
    } {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}

/// `sigignore` — set signal disposition to SIG_IGN (XSI obsolete).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sigignore(sig: c_int) -> c_int {
    // The KERNEL accepts signals 32 and 33 in rt_sigaction — they are ordinary
    // real-time signals as far as it is concerned. It is glibc that reserves
    // them for SIGCANCEL/SIGSETXID, and its sigignore rejects them with EINVAL.
    // Going straight to the syscall therefore SUCCEEDS where glibc fails, so
    // the libc-level rule has to be applied here.
    //
    // sighold and sigrelse get this for free by routing through sigaddset,
    // which already refuses reserved signals; sigignore builds a sigaction
    // directly and so bypassed it. Measured on live glibc 2.42: all three
    // return -1/EINVAL for 0, -1, 32, 33, 65 and 9999, and 0 for 64. bd-5zrf92.
    if !signal_core::valid_signal(sig) || signal_core::glibc_reserved_signal(sig) {
        unsafe { set_abi_errno(errno::EINVAL) };
        return -1;
    }

    let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
    sa.sa_sigaction = libc::SIG_IGN;
    sa.sa_flags = 0;
    unsafe { sigemptyset(&mut sa.sa_mask) };
    // Route through our `sigaction` wrapper so KernelSigaction layout and
    // `SIGNAL_HANDLER_SLOTS` stay synchronized (preventing stale deferred replay).
    unsafe { sigaction(sig, &sa, std::ptr::null_mut()) }
}

/// `psiginfo` — print signal info to stderr.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn psiginfo(info: *const libc::siginfo_t, msg: *const std::ffi::c_char) {
    let (_, decision) = runtime_policy::decide(
        ApiFamily::Signal,
        info as usize,
        std::mem::size_of::<libc::siginfo_t>(),
        false,
        info.is_null(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return;
    }

    if info.is_null() {
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return;
    }
    // Optional "<msg>: " prefix (omitted when msg is NULL or empty). Validate
    // the caller pointer per fl's safety model; bail without printing if it is
    // not NUL-terminated within the known bounds.
    let mut out = String::new();
    if !msg.is_null() {
        let (msg_len, terminated) = unsafe {
            crate::util::scan_c_string(msg, crate::malloc_abi::known_remaining(msg as usize))
        };
        if !terminated {
            runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
            return;
        }
        if msg_len > 0 {
            let msg_bytes = unsafe { std::slice::from_raw_parts(msg as *const u8, msg_len) };
            if let Ok(s) = std::str::from_utf8(msg_bytes) {
                out.push_str(s);
                out.push_str(": ");
            }
        }
    }

    out.push_str(&format_psiginfo_body(info));
    unsafe { crate::unistd_abi::sys_write_fd(libc::STDERR_FILENO, out.as_ptr().cast(), out.len()) };
    runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, false);
}

/// Format the signal-description portion of `psiginfo` output (everything after
/// the optional "<msg>: " prefix, including the trailing newline), byte-exact
/// vs glibc's `psiginfo` (stdio-common/psiginfo.c, C locale). bd-765exy.
fn format_psiginfo_body(info: *const libc::siginfo_t) -> String {
    // si_signo / si_code are public struct fields; the union payload
    // (si_pid/si_uid/si_status/si_addr/si_band) lives at fixed offsets in the
    // kernel `siginfo_t` layout, identical across the LP64 targets fl supports.
    let signo = unsafe { (*info).si_signo };
    let code = unsafe { (*info).si_code };
    let base = info as *const u8;
    let read_i32 = |off: usize| unsafe { (base.add(off) as *const i32).read_unaligned() };
    let read_u32 = |off: usize| unsafe { (base.add(off) as *const u32).read_unaligned() };
    let read_usize = |off: usize| unsafe { (base.add(off) as *const usize).read_unaligned() };
    let read_i64 = |off: usize| unsafe { (base.add(off) as *const i64).read_unaligned() };

    // Description from fl's __sys_siglist-equivalent table (signals 1..=31).
    let desc: Option<&str> = {
        let p = unsafe { sigdescr_np(signo) };
        if p.is_null() {
            None
        } else {
            unsafe { std::ffi::CStr::from_ptr(p) }.to_str().ok()
        }
    };
    let rtmin = libc::SIGRTMIN();
    let rtmax = libc::SIGRTMAX();
    // glibc's RT range is half-open: [SIGRTMIN, SIGRTMAX). SIGRTMAX itself
    // prints as "Unknown signal N".
    let is_rt = signo >= rtmin && signo < rtmax;

    if desc.is_none() && !is_rt {
        return format!("Unknown signal {signo}\n");
    }

    let mut out = String::new();
    match desc {
        Some(d) => out.push_str(&format!("{d} (")),
        None => {
            // Real-time signal: glibc names it relative to the nearer end.
            let name = if signo - rtmin < rtmax - signo {
                if signo == rtmin {
                    "SIGRTMIN".to_string()
                } else {
                    format!("SIGRTMIN+{}", signo - rtmin)
                }
            } else if signo == rtmax {
                "SIGRTMAX".to_string()
            } else {
                format!("SIGRTMAX-{}", rtmax - signo)
            };
            out.push_str(&name);
            out.push_str(" (");
        }
    }

    // si_code -> description: per-signal code tables (1-based) take priority,
    // else the SI_* sender classes; otherwise the raw numeric code.
    match psiginfo_code_string(signo, code) {
        Some(s) => {
            out.push_str(s);
            out.push(' ');
        }
        None => out.push_str(&format!("{code} ")),
    }

    // Trailing payload + closing paren, by signal class.
    if signo == libc::SIGILL
        || signo == libc::SIGFPE
        || signo == libc::SIGSEGV
        || signo == libc::SIGBUS
    {
        // glibc prints the fault address with %p: "(nil)" for NULL.
        let addr = read_usize(16);
        let p = if addr == 0 {
            "(nil)".to_string()
        } else {
            format!("0x{addr:x}")
        };
        out.push_str(&format!("[{p}])\n"));
    } else if signo == libc::SIGCHLD {
        let pid = read_i32(16) as i64;
        let uid = read_u32(20) as i64;
        let status = read_i32(24);
        out.push_str(&format!("{pid} {status} {uid})\n"));
    } else if signo == libc::SIGPOLL {
        let band = read_i64(16);
        out.push_str(&format!("{band})\n"));
    } else {
        let pid = read_i32(16) as i64;
        let uid = read_u32(20) as i64;
        out.push_str(&format!("{pid} {uid})\n"));
    }
    out
}

/// glibc's `si_code`-to-string mapping (stdio-common/psiginfo-data.h, C locale).
/// The per-signal tables are 1-based on `si_code`; values outside them fall back
/// to the SI_* sender classes. (The "Floating-poing" spelling is glibc's own.)
fn psiginfo_code_string(signo: c_int, code: c_int) -> Option<&'static str> {
    const ILL: &[&str] = &[
        "Illegal opcode",
        "Illegal operand",
        "Illegal addressing mode",
        "Illegal trap",
        "Privileged opcode",
        "Privileged register",
        "Coprocessor error",
        "Internal stack error",
    ];
    const FPE: &[&str] = &[
        "Integer divide by zero",
        "Integer overflow",
        "Floating-point divide by zero",
        "Floating-point overflow",
        "Floating-point underflow",
        "Floating-poing inexact result",
        "Invalid floating-point operation",
        "Subscript out of range",
    ];
    const SEGV: &[&str] = &[
        "Address not mapped to object",
        "Invalid permissions for mapped object",
    ];
    const BUS: &[&str] = &[
        "Invalid address alignment",
        "Nonexisting physical address",
        "Object-specific hardware error",
    ];
    const TRAP: &[&str] = &["Process breakpoint", "Process trace trap"];
    const CHLD: &[&str] = &[
        "Child has exited",
        "Child has terminated abnormally and did not create a core file",
        "Child has terminated abnormally and created a core file",
        "Traced child has trapped",
        "Child has stopped",
        "Stopped child has continued",
    ];
    const POLL: &[&str] = &[
        "Data input available",
        "Output buffers available",
        "Input message available",
        "I/O error",
        "High priority input available",
        "Device disconnected",
    ];
    let table: &[&str] = match signo {
        libc::SIGILL => ILL,
        libc::SIGFPE => FPE,
        libc::SIGSEGV => SEGV,
        libc::SIGBUS => BUS,
        libc::SIGTRAP => TRAP,
        libc::SIGCHLD => CHLD,
        libc::SIGPOLL => POLL,
        _ => &[],
    };
    if !table.is_empty() && code >= 1 && (code as usize) <= table.len() {
        return Some(table[(code - 1) as usize]);
    }
    // SI_* sender classes (Linux values).
    Some(match code {
        0 => "Signal sent by kill()",                          // SI_USER
        -1 => "Signal sent by sigqueue()",                     // SI_QUEUE
        -2 => "Signal generated by the expiration of a timer", // SI_TIMER
        -4 => "Signal generated by the completion of an asynchronous I/O request", // SI_ASYNCIO
        -3 => "Signal generated by the arrival of a message on an empty message queue", // SI_MESGQ
        -6 => "Signal sent by tkill()",                        // SI_TKILL
        -60 => "Signal generated by the completion of an asynchronous name lookup request", // SI_ASYNCNL
        -5 => "Signal generated by the completion of an I/O request", // SI_SIGIO
        0x80 => "Signal sent by the kernel",                          // SI_KERNEL
        _ => return None,
    })
}

/// `sigabbrev_np` — return abbreviated signal name (GNU extension).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sigabbrev_np(sig: c_int) -> *const std::ffi::c_char {
    sigabbrev_bytes(sig).map_or(std::ptr::null(), |bytes| bytes.as_ptr().cast())
}

/// `sigdescr_np` — return signal description string (GNU extension).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sigdescr_np(sig: c_int) -> *const std::ffi::c_char {
    static DESCS: &[&[u8]] = &[
        b"Unknown signal 0\0",         // 0
        b"Hangup\0",                   // 1
        b"Interrupt\0",                // 2
        b"Quit\0",                     // 3
        b"Illegal instruction\0",      // 4
        b"Trace/breakpoint trap\0",    // 5
        b"Aborted\0",                  // 6
        b"Bus error\0",                // 7
        b"Floating point exception\0", // 8
        b"Killed\0",                   // 9
        b"User defined signal 1\0",    // 10
        b"Segmentation fault\0",       // 11
        b"User defined signal 2\0",    // 12
        b"Broken pipe\0",              // 13
        b"Alarm clock\0",              // 14
        b"Terminated\0",               // 15
        b"Stack fault\0",              // 16
        b"Child exited\0",             // 17
        b"Continued\0",                // 18
        b"Stopped (signal)\0",         // 19
        b"Stopped\0",                  // 20
        b"Stopped (tty input)\0",      // 21
        b"Stopped (tty output)\0",     // 22
        b"Urgent I/O condition\0",     // 23
        b"CPU time limit exceeded\0",  // 24
        b"File size limit exceeded\0", // 25
        b"Virtual timer expired\0",    // 26
        b"Profiling timer expired\0",  // 27
        b"Window changed\0",           // 28
        b"I/O possible\0",             // 29
        b"Power failure\0",            // 30
        b"Bad system call\0",          // 31
    ];
    if sig <= 0 || sig as usize >= DESCS.len() {
        return std::ptr::null();
    }
    DESCS[sig as usize].as_ptr().cast()
}

/// `sigandset` — compute intersection of two signal sets (GNU).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sigandset(
    dest: *mut libc::sigset_t,
    left: *const libc::sigset_t,
    right: *const libc::sigset_t,
) -> c_int {
    let (_, decision) = runtime_policy::decide(
        ApiFamily::Signal,
        dest as usize,
        std::mem::size_of::<libc::sigset_t>(),
        true,
        dest.is_null() || left.is_null() || right.is_null(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        unsafe { set_abi_errno(errno::EPERM) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return -1;
    }

    if dest.is_null() || left.is_null() || right.is_null() {
        unsafe { set_abi_errno(errno::EINVAL) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return -1;
    }
    // SAFETY: sigset_t on Linux is an array of unsigned longs.
    unsafe {
        let d = dest as *mut u64;
        let l = left as *const u64;
        let r = right as *const u64;
        let n = std::mem::size_of::<libc::sigset_t>() / 8;
        for i in 0..n {
            *d.add(i) = *l.add(i) & *r.add(i);
        }
    }
    runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, false);
    0
}

/// `sigorset` — compute union of two signal sets (GNU).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sigorset(
    dest: *mut libc::sigset_t,
    left: *const libc::sigset_t,
    right: *const libc::sigset_t,
) -> c_int {
    let (_, decision) = runtime_policy::decide(
        ApiFamily::Signal,
        dest as usize,
        std::mem::size_of::<libc::sigset_t>(),
        true,
        dest.is_null() || left.is_null() || right.is_null(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        unsafe { set_abi_errno(errno::EPERM) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return -1;
    }

    if dest.is_null() || left.is_null() || right.is_null() {
        unsafe { set_abi_errno(errno::EINVAL) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return -1;
    }
    // SAFETY: sigset_t on Linux is an array of unsigned longs.
    unsafe {
        let d = dest as *mut u64;
        let l = left as *const u64;
        let r = right as *const u64;
        let n = std::mem::size_of::<libc::sigset_t>() / 8;
        for i in 0..n {
            *d.add(i) = *l.add(i) | *r.add(i);
        }
    }
    runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, false);
    0
}

/// `sigisemptyset` — test if signal set is empty (GNU).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sigisemptyset(set: *const libc::sigset_t) -> c_int {
    let (_, decision) = runtime_policy::decide(
        ApiFamily::Signal,
        set as usize,
        std::mem::size_of::<libc::sigset_t>(),
        false,
        set.is_null(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        unsafe { set_abi_errno(errno::EPERM) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return -1;
    }

    if set.is_null() {
        unsafe { set_abi_errno(errno::EINVAL) };
        runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, true);
        return -1;
    }
    // SAFETY: sigset_t on Linux is an array of unsigned longs.
    unsafe {
        let s = set as *const u64;
        let n = std::mem::size_of::<libc::sigset_t>() / 8;
        for i in 0..n {
            if *s.add(i) != 0 {
                runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, false);
                return 0; // Not empty
            }
        }
    }
    runtime_policy::observe(ApiFamily::Signal, decision.profile, 5, false);
    1 // Empty
}

/// `__libc_current_sigrtmin` — return minimum real-time signal number.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_current_sigrtmin() -> c_int {
    // glibc on Linux/x86_64 exposes SIGRTMIN as 34 after reserving 32 and 33.
    34
}

/// `__libc_current_sigrtmax` — return maximum real-time signal number.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_current_sigrtmax() -> c_int {
    // SIGRTMAX on Linux x86_64 = 64.
    64
}

// ---------------------------------------------------------------------------
// raise_default_signal (NetBSD libutil graceful-shutdown helper)
// ---------------------------------------------------------------------------

/// NetBSD `raise_default_signal(sig)` — atomically replace the
/// current handler for `sig` with `SIG_DFL`, raise the signal,
/// then restore the prior handler. Used by graceful-shutdown code
/// so that, e.g., a child process catching `SIGTERM` for cleanup
/// can re-raise it under the default action and have the parent
/// shell see the correct WTERMSIG exit status.
///
/// Algorithm (matching NetBSD libutil's reference impl):
/// 1. Block `sig` to make the swap-and-raise atomic.
/// 2. Install `SIG_DFL` and remember the previous `sigaction`.
/// 3. Raise `sig` (kernel queues it because we hold it blocked).
/// 4. Restore the prior signal mask (delivers the queued signal
///    under `SIG_DFL`; if the default is term/core the process
///    exits and the rest of this function never runs).
/// 5. If we got control back (default action was ignore, e.g.
///    `SIGCHLD`), restore the saved handler.
///
/// Returns 0 on success, -1 with errno set on failure.
///
/// # Safety
///
/// `sig` must be a valid signal number. No additional caller
/// obligations beyond those of `sigaction`/`sigprocmask`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn raise_default_signal(sig: c_int) -> c_int {
    if !signal_core::valid_signal(sig) {
        unsafe { set_abi_errno(errno::EINVAL) };
        return -1;
    }

    // Build a mask that contains just `sig`.
    let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
    let mut omask: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        sigemptyset(&mut mask);
        sigaddset(&mut mask, sig);
    }

    // 1. Block sig.
    if unsafe { sigprocmask(libc::SIG_BLOCK, &mask, &mut omask) } == -1 {
        return -1;
    }

    // 2. Install SIG_DFL, remembering the old handler.
    let mut act: libc::sigaction = unsafe { std::mem::zeroed() };
    let mut oact: libc::sigaction = unsafe { std::mem::zeroed() };
    unsafe { sigemptyset(&mut act.sa_mask) };
    act.sa_flags = 0;
    act.sa_sigaction = libc::SIG_DFL;

    let mut error: c_int = 0;
    if unsafe { sigaction(sig, &act, &mut oact) } == -1 {
        error = -1;
        // Fall through to restore the mask before returning.
    } else {
        // 3. Raise the signal (still blocked, so kernel queues it).
        if unsafe { raise(sig) } != 0 {
            error = -1;
        }
    }

    // 4. Restore mask. If unblocking the queued sig terminates the
    //    process under SIG_DFL we never reach the next line.
    if unsafe { sigprocmask(libc::SIG_SETMASK, &omask, std::ptr::null_mut()) } == -1 && error == 0 {
        error = -1;
    }

    // 5. Restore the saved handler. (Reached only if SIG_DFL was
    //    "ignore" for this sig.)
    if unsafe { sigaction(sig, &oact, std::ptr::null_mut()) } == -1 && error == 0 {
        error = -1;
    }

    error
}

// ---------------------------------------------------------------------------
// glibc reserved-namespace aliases:
// __sigprocmask / __sigwait / __pause / __raise / __kill / __killpg /
// __sigignore / __sighold / __sigrelse
// ---------------------------------------------------------------------------

/// glibc reserved-namespace alias for [`sigprocmask`].
///
/// # Safety
///
/// Same as [`sigprocmask`].
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __sigprocmask(
    how: c_int,
    set: *const libc::sigset_t,
    oldset: *mut libc::sigset_t,
) -> c_int {
    unsafe { sigprocmask(how, set, oldset) }
}

/// glibc reserved-namespace alias for [`sigwait`].
///
/// # Safety
///
/// Same as [`sigwait`].
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __sigwait(set: *const libc::sigset_t, sig: *mut c_int) -> c_int {
    unsafe { sigwait_cp(set, sig) }
}

/// glibc reserved-namespace alias for [`pause`].
///
/// # Safety
///
/// Same as [`pause`].
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __pause() -> c_int {
    unsafe { pause_cp() }
}

/// glibc reserved-namespace alias for [`raise`].
///
/// # Safety
///
/// Same as [`raise`].
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __raise(signum: c_int) -> c_int {
    unsafe { raise(signum) }
}

/// glibc reserved-namespace alias for [`kill`].
///
/// # Safety
///
/// Same as [`kill`].
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __kill(pid: libc::pid_t, signum: c_int) -> c_int {
    unsafe { kill(pid, signum) }
}

/// glibc reserved-namespace alias for [`killpg`].
///
/// # Safety
///
/// Same as [`killpg`].
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __killpg(pgrp: libc::pid_t, signum: c_int) -> c_int {
    unsafe { killpg(pgrp, signum) }
}

/// glibc reserved-namespace alias for [`sigignore`].
///
/// # Safety
///
/// Same as [`sigignore`].
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __sigignore(sig: c_int) -> c_int {
    unsafe { sigignore(sig) }
}

/// glibc reserved-namespace alias for [`sighold`].
///
/// # Safety
///
/// Same as [`sighold`].
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __sighold(sig: c_int) -> c_int {
    unsafe { sighold(sig) }
}

/// glibc reserved-namespace alias for [`sigrelse`].
///
/// # Safety
///
/// Same as [`sigrelse`].
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __sigrelse(sig: c_int) -> c_int {
    unsafe { sigrelse(sig) }
}
