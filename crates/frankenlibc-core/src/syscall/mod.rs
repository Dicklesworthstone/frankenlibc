//! Raw Linux syscall veneer for supported architectures.
//!
//! Provides zero-dependency raw syscall primitives using inline assembly,
//! plus typed wrappers for the syscalls needed by frankenlibc ABI entrypoints.
//!
//! This module eliminates the dependency on `libc::syscall()` for the critical
//! path, which is essential since frankenlibc IS the libc replacement.
//!
//! # Architecture
//!
//! x86_64 Linux syscall ABI:
//! - Syscall number: `rax`
//! - Arguments: `rdi`, `rsi`, `rdx`, `r10`, `r8`, `r9`
//! - Return: `rax` (negative values in `[-4095, -1]` indicate `-errno`)
//! - Clobbered: `rcx`, `r11`
//!
//! aarch64 Linux syscall ABI:
//! - Syscall number: `x8`
//! - Arguments: `x0`, `x1`, `x2`, `x3`, `x4`, `x5`
//! - Return: `x0` (negative values in `[-4095, -1]` indicate `-errno`)
//!
//! # Safety
//!
//! Each raw `syscallN` function is `unsafe` because the kernel trusts the
//! caller to supply valid arguments. The typed wrappers encode argument
//! types but cannot verify pointer validity — that remains the caller's
//! (or membrane's) responsibility.

#[allow(unsafe_code)]
mod raw;

pub use raw::*;

/// Linux `clone3` argument block (`struct clone_args`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CloneArgs {
    pub flags: u64,
    pub pidfd: u64,
    pub child_tid: u64,
    pub parent_tid: u64,
    pub exit_signal: u64,
    pub stack: u64,
    pub stack_size: u64,
    pub tls: u64,
    pub set_tid: u64,
    pub set_tid_size: u64,
    pub cgroup: u64,
}

/// Linux `io_sqring_offsets` block nested inside `struct io_uring_params`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IoUringSqringOffsets {
    pub head: u32,
    pub tail: u32,
    pub ring_mask: u32,
    pub ring_entries: u32,
    pub flags: u32,
    pub dropped: u32,
    pub array: u32,
    pub resv1: u32,
    pub resv2: u64,
}

/// Linux `io_cqring_offsets` block nested inside `struct io_uring_params`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IoUringCqringOffsets {
    pub head: u32,
    pub tail: u32,
    pub ring_mask: u32,
    pub ring_entries: u32,
    pub overflow: u32,
    pub cqes: u32,
    pub flags: u32,
    pub resv1: u32,
    pub resv2: u64,
}

/// Linux `io_uring_params` block used by `io_uring_setup(2)`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IoUringParams {
    pub sq_entries: u32,
    pub cq_entries: u32,
    pub flags: u32,
    pub sq_thread_cpu: u32,
    pub sq_thread_idle: u32,
    pub features: u32,
    pub wq_fd: u32,
    pub resv: [u32; 3],
    pub sq_off: IoUringSqringOffsets,
    pub cq_off: IoUringCqringOffsets,
}

/// Linux `futex_waitv` waiter entry (`struct futex_waitv`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FutexWaitV {
    pub val: u64,
    pub uaddr: u64,
    pub flags: u32,
    pub reserved: u32,
}

/// Linux `cpu_set_t` layout used by `sched_getaffinity(2)` on supported 64-bit targets.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuSet {
    pub bits: [u64; 16],
}

impl CpuSet {
    /// Report whether the given CPU index is present in this affinity mask.
    #[must_use]
    pub fn contains_cpu(&self, cpu: u32) -> bool {
        let cpu = cpu as usize;
        let word = cpu / u64::BITS as usize;
        let bit = cpu % u64::BITS as usize;
        self.bits
            .get(word)
            .is_some_and(|mask| (mask & (1_u64 << bit)) != 0)
    }
}

/// Linux `sched_attr` block used by `sched_setattr(2)` / `sched_getattr(2)`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SchedAttr {
    pub size: u32,
    pub sched_policy: u32,
    pub sched_flags: u64,
    pub sched_nice: i32,
    pub sched_priority: u32,
    pub sched_runtime: u64,
    pub sched_deadline: u64,
    pub sched_period: u64,
    pub sched_util_min: u32,
    pub sched_util_max: u32,
}

/// Linux `timespec` block used by timer and clock syscalls on supported 64-bit targets.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

/// Linux `itimerspec` block used by `timerfd_settime(2)` / `timerfd_gettime(2)`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ItimerSpec {
    pub it_interval: Timespec,
    pub it_value: Timespec,
}

/// Linux `sigevent` layout for `SIGEV_THREAD_ID` timer delivery on supported 64-bit targets.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigEventThreadId {
    pub value: u64,
    pub signo: i32,
    pub notify: i32,
    pub tid: i32,
    pub pad: [i32; 11],
}

impl SigEventThreadId {
    /// Construct a zero-value `SIGEV_THREAD_ID` notification targeting `tid`.
    #[must_use]
    pub fn new(signo: i32, tid: i32) -> Self {
        Self {
            value: 0,
            signo,
            notify: SIGEV_THREAD_ID,
            tid,
            pad: [0; 11],
        }
    }
}

/// Linux capability syscall header (`struct __user_cap_header_struct`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapUserHeader {
    pub version: u32,
    pub pid: i32,
}

/// Linux capability syscall word triplet (`struct __user_cap_data_struct`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapUserData {
    pub effective: u32,
    pub permitted: u32,
    pub inheritable: u32,
}

/// Linux `uffdio_api` handshake block used by `userfaultfd(2)` setup.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UffdApi {
    pub api: u64,
    pub features: u64,
    pub ioctls: u64,
}

/// Linux `signalfd_siginfo` record read from a signalfd descriptor.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SignalfdSiginfo {
    pub ssi_signo: u32,
    pub ssi_errno: i32,
    pub ssi_code: i32,
    pub ssi_pid: u32,
    pub ssi_uid: u32,
    pub ssi_fd: i32,
    pub ssi_tid: u32,
    pub ssi_band: u32,
    pub ssi_overrun: u32,
    pub ssi_trapno: u32,
    pub ssi_status: i32,
    pub ssi_int: i32,
    pub ssi_ptr: u64,
    pub ssi_utime: u64,
    pub ssi_stime: u64,
    pub ssi_addr: u64,
    pub ssi_addr_lsb: u16,
    pub __pad2: u16,
    pub ssi_syscall: i32,
    pub ssi_call_addr: u64,
    pub ssi_arch: u32,
    pub __pad: [u8; 28],
}

/// Linux `sysinfo` payload returned by `sysinfo(2)` on supported 64-bit targets.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sysinfo {
    pub uptime: i64,
    pub loads: [u64; 3],
    pub totalram: u64,
    pub freeram: u64,
    pub sharedram: u64,
    pub bufferram: u64,
    pub totalswap: u64,
    pub freeswap: u64,
    pub procs: u16,
    pub pad: u16,
    pub totalhigh: u64,
    pub freehigh: u64,
    pub mem_unit: u32,
    pub _f: [u8; 0],
}

/// Linux `fsid_t` payload embedded in `statfs(2)` results on supported 64-bit targets.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatFsId {
    pub val: [i32; 2],
}

/// Linux `statfs` payload returned by `statfs(2)` / `fstatfs(2)` on supported 64-bit targets.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatFs {
    pub f_type: i64,
    pub f_bsize: i64,
    pub f_blocks: u64,
    pub f_bfree: u64,
    pub f_bavail: u64,
    pub f_files: u64,
    pub f_ffree: u64,
    pub f_fsid: StatFsId,
    pub f_namelen: i64,
    pub f_frsize: i64,
    pub f_flags: i64,
    pub f_spare: [i64; 4],
}

/// Linux `siginfo_t` header layout returned by `waitid(2)` on 64-bit targets.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WaitSigInfo {
    pub si_signo: i32,
    pub si_errno: i32,
    pub si_code: i32,
    pub _pad0: i32,
    pub _pad: [i32; 28],
}

impl WaitSigInfo {
    /// Return the child PID reported by a `SIGCHLD`-family `waitid(2)` event.
    #[must_use]
    pub const fn child_pid(&self) -> i32 {
        self._pad[0]
    }

    /// Return the child UID reported by a `SIGCHLD`-family `waitid(2)` event.
    #[must_use]
    pub const fn child_uid(&self) -> u32 {
        self._pad[1] as u32
    }

    /// Return the child status value reported by a `SIGCHLD`-family `waitid(2)` event.
    #[must_use]
    pub const fn child_status(&self) -> i32 {
        self._pad[2]
    }
}

const IOC_NRBITS: usize = 8;
const IOC_TYPEBITS: usize = 8;
const IOC_SIZEBITS: usize = 14;

const IOC_NRSHIFT: usize = 0;
const IOC_TYPESHIFT: usize = IOC_NRSHIFT + IOC_NRBITS;
const IOC_SIZESHIFT: usize = IOC_TYPESHIFT + IOC_TYPEBITS;
const IOC_DIRSHIFT: usize = IOC_SIZESHIFT + IOC_SIZEBITS;

const IOC_WRITE: usize = 1;
const IOC_READ: usize = 2;

const fn ioc(dir: usize, ty: usize, nr: usize, size: usize) -> usize {
    (dir << IOC_DIRSHIFT) | (ty << IOC_TYPESHIFT) | (nr << IOC_NRSHIFT) | (size << IOC_SIZESHIFT)
}

/// `UFFDIO_API` request code used with `ioctl(2)` on a `userfaultfd` descriptor.
pub const UFFDIO_API: usize = ioc(
    IOC_READ | IOC_WRITE,
    0xAA,
    0x3F,
    core::mem::size_of::<UffdApi>(),
);

/// `UFFD_API` version tag required by the kernel's userfaultfd API handshake.
pub const UFFD_API: u64 = 0xAA;
/// `UFFD_FEATURE_SIGBUS` requests SIGBUS delivery instead of page-fault events.
pub const UFFD_FEATURE_SIGBUS: u64 = 1 << 7;
/// `UFFD_USER_MODE_ONLY` restricts registration to user-originated faults.
pub const UFFD_USER_MODE_ONLY: i32 = 1;
/// `_LINUX_CAPABILITY_VERSION_3` requests the modern 64-bit capability layout.
pub const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
/// `_LINUX_CAPABILITY_U32S_3` reports two `u32` words per capability set.
pub const LINUX_CAPABILITY_U32S_3: usize = 2;
/// `SFD_NONBLOCK` requests nonblocking signalfd file descriptor semantics.
pub const SFD_NONBLOCK: i32 = 0o4000;
/// `SFD_CLOEXEC` requests close-on-exec on the new signalfd descriptor.
pub const SFD_CLOEXEC: i32 = 0o2000000;
/// `IN_NONBLOCK` requests nonblocking inotify file descriptor semantics.
pub const IN_NONBLOCK: i32 = 0o4000;
/// `IN_CLOEXEC` requests close-on-exec on the new inotify descriptor.
pub const IN_CLOEXEC: i32 = 0o2000000;
/// `AF_UNIX` selects local Unix-domain sockets.
pub const AF_UNIX: i32 = 1;
/// `SOCK_NONBLOCK` requests nonblocking socket descriptor semantics.
pub const SOCK_NONBLOCK: i32 = 0o4000;
/// `SOCK_CLOEXEC` requests close-on-exec on newly created or accepted sockets.
pub const SOCK_CLOEXEC: i32 = 0o2000000;
/// `SOCK_SEQPACKET` selects sequenced, packet-preserving socket semantics.
pub const SOCK_SEQPACKET: i32 = 5;
/// `CLOCK_BOOTTIME` advances across suspend and is valid for `clock_gettime`/`clock_nanosleep`.
pub const CLOCK_BOOTTIME: i32 = 7;
/// `AT_FDCWD` uses the current working directory for `*at` syscalls.
pub const AT_FDCWD: i32 = -100;
/// `SEEK_DATA` advances `lseek(2)` to the next data extent in a sparse file.
pub const SEEK_DATA: i32 = 3;
/// `SEEK_HOLE` advances `lseek(2)` to the next hole extent in a sparse file.
pub const SEEK_HOLE: i32 = 4;
/// `RENAME_EXCHANGE` atomically swaps the two pathnames supplied to `renameat2(2)`.
pub const RENAME_EXCHANGE: u32 = 1 << 1;
/// `CLONE_PIDFD` requests a pidfd written to `clone3`'s `pidfd` output pointer.
pub const CLONE_PIDFD: u64 = 1 << 12;
/// `P_PID` tells `waitid(2)` to target an exact process ID.
pub const P_PID: i32 = 1;
/// `P_PIDFD` tells `waitid(2)` to target a process through a pidfd selector.
pub const P_PIDFD: i32 = 3;
/// `SIGEV_THREAD_ID` requests timer signal delivery to a specific thread ID.
pub const SIGEV_THREAD_ID: i32 = 4;
/// `WSTOPPED` asks `waitid(2)` to report children that entered a stopped state.
pub const WSTOPPED: i32 = 1 << 1;
/// `WEXITED` asks `waitid(2)` to report children that exited or were terminated.
pub const WEXITED: i32 = 1 << 2;
/// `FUTEX_WAIT_BITSET` waits only when the futex word matches and a waiter mask overlaps.
pub const FUTEX_WAIT_BITSET: i32 = 9;
/// `FUTEX_BITSET_MATCH_ANY` wakes any `FUTEX_WAIT_BITSET` waiter regardless of bit selection.
pub const FUTEX_BITSET_MATCH_ANY: u32 = u32::MAX;
/// `TFD_NONBLOCK` requests nonblocking timerfd file descriptor semantics.
pub const TFD_NONBLOCK: i32 = 0o4000;
/// `TFD_CLOEXEC` requests close-on-exec on the new timerfd descriptor.
pub const TFD_CLOEXEC: i32 = 0o2000000;
/// `TIMER_ABSTIME` interprets `clock_nanosleep` requests against an absolute deadline.
pub const TIMER_ABSTIME: i32 = 1 << 0;
/// `TFD_TIMER_ABSTIME` interprets `it_value` against the timer's absolute clock.
pub const TFD_TIMER_ABSTIME: i32 = 1 << 0;
/// `TFD_TIMER_CANCEL_ON_SET` cancels absolute realtime timers on discontinuous clock jumps.
pub const TFD_TIMER_CANCEL_ON_SET: i32 = 1 << 1;
/// `IORING_ENTER_GETEVENTS` asks `io_uring_enter(2)` to wait for completions.
pub const IORING_ENTER_GETEVENTS: u32 = 1 << 0;
/// `IORING_ENTER_SQ_WAKEUP` wakes the SQPOLL thread for an `io_uring` instance.
pub const IORING_ENTER_SQ_WAKEUP: u32 = 1 << 1;
/// `IORING_SETUP_SQPOLL` requests an SQPOLL submission thread for an `io_uring` instance.
pub const IORING_SETUP_SQPOLL: u32 = 1 << 1;

// -------------------------------------------------------------------------
// Syscall number constants (Linux)
// -------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
pub const SYS_READ: usize = 0;
#[cfg(target_arch = "x86_64")]
pub const SYS_WRITE: usize = 1;
#[cfg(target_arch = "x86_64")]
pub const SYS_OPEN: usize = 2;
#[cfg(target_arch = "x86_64")]
pub const SYS_CLOSE: usize = 3;
#[cfg(target_arch = "x86_64")]
pub const SYS_FSTAT: usize = 5;
#[cfg(target_arch = "x86_64")]
pub const SYS_LSEEK: usize = 8;
#[cfg(target_arch = "x86_64")]
pub const SYS_MMAP: usize = 9;
#[cfg(target_arch = "x86_64")]
pub const SYS_MPROTECT: usize = 10;
#[cfg(target_arch = "x86_64")]
pub const SYS_MUNMAP: usize = 11;
#[cfg(target_arch = "x86_64")]
pub const SYS_BRK: usize = 12;
#[cfg(target_arch = "x86_64")]
pub const SYS_IOCTL: usize = 16;
#[cfg(target_arch = "x86_64")]
pub const SYS_PIPE: usize = 22;
#[cfg(target_arch = "x86_64")]
pub const SYS_DUP: usize = 32;
#[cfg(target_arch = "x86_64")]
pub const SYS_DUP2: usize = 33;
#[cfg(target_arch = "x86_64")]
pub const SYS_GETPID: usize = 39;
#[cfg(target_arch = "x86_64")]
pub const SYS_SOCKET: usize = 41;
#[cfg(target_arch = "x86_64")]
pub const SYS_GETEUID: usize = 107;
#[cfg(target_arch = "x86_64")]
pub const SYS_CLONE: usize = 56;
#[cfg(target_arch = "x86_64")]
pub const SYS_FORK: usize = 57;
#[cfg(target_arch = "x86_64")]
pub const SYS_EXECVE: usize = 59;
#[cfg(target_arch = "x86_64")]
pub const SYS_EXIT: usize = 60;
#[cfg(target_arch = "x86_64")]
pub const SYS_WAIT4: usize = 61;
#[cfg(target_arch = "x86_64")]
pub const SYS_FCNTL: usize = 72;
#[cfg(target_arch = "x86_64")]
pub const SYS_FSYNC: usize = 74;
#[cfg(target_arch = "x86_64")]
pub const SYS_PREAD64: usize = 17;
#[cfg(target_arch = "x86_64")]
pub const SYS_PWRITE64: usize = 18;
#[cfg(target_arch = "x86_64")]
pub const SYS_MSYNC: usize = 26;
#[cfg(target_arch = "x86_64")]
pub const SYS_MREMAP: usize = 25;
#[cfg(target_arch = "x86_64")]
pub const SYS_MLOCK: usize = 149;
#[cfg(target_arch = "x86_64")]
pub const SYS_MLOCK2: usize = 325;
#[cfg(target_arch = "x86_64")]
pub const SYS_MUNLOCK: usize = 150;
#[cfg(target_arch = "x86_64")]
pub const SYS_MLOCKALL: usize = 151;
#[cfg(target_arch = "x86_64")]
pub const SYS_MUNLOCKALL: usize = 152;
#[cfg(target_arch = "x86_64")]
pub const SYS_MADVISE: usize = 28;
#[cfg(target_arch = "x86_64")]
pub const SYS_FDATASYNC: usize = 75;
#[cfg(target_arch = "x86_64")]
pub const SYS_FALLOCATE: usize = 285;
#[cfg(target_arch = "x86_64")]
pub const SYS_GETDENTS64: usize = 217;
#[cfg(target_arch = "x86_64")]
pub const SYS_EXIT_GROUP: usize = 231;
#[cfg(target_arch = "x86_64")]
pub const SYS_OPENAT: usize = 257;
#[cfg(target_arch = "x86_64")]
pub const SYS_OPENAT2: usize = 437;
#[cfg(target_arch = "x86_64")]
pub const SYS_UTIMENSAT: usize = 280;
#[cfg(target_arch = "x86_64")]
pub const SYS_PIPE2: usize = 293;
#[cfg(target_arch = "x86_64")]
pub const SYS_PRLIMIT64: usize = 302;
#[cfg(target_arch = "x86_64")]
pub const SYS_SCHED_YIELD: usize = 24;
#[cfg(target_arch = "x86_64")]
pub const SYS_NANOSLEEP: usize = 35;
#[cfg(target_arch = "x86_64")]
pub const SYS_CLOCK_SETTIME: usize = 227;
#[cfg(target_arch = "x86_64")]
pub const SYS_SETTIMEOFDAY: usize = 164;
#[cfg(target_arch = "x86_64")]
pub const SYS_CLOCK_GETTIME: usize = 228;
#[cfg(target_arch = "x86_64")]
pub const SYS_CLOCK_GETRES: usize = 229;
#[cfg(target_arch = "x86_64")]
pub const SYS_CLOCK_NANOSLEEP: usize = 230;
#[cfg(target_arch = "x86_64")]
pub const SYS_SENDTO: usize = 44;
#[cfg(target_arch = "x86_64")]
pub const SYS_RECVFROM: usize = 45;
#[cfg(target_arch = "x86_64")]
pub const SYS_SETSOCKOPT: usize = 54;
#[cfg(target_arch = "x86_64")]
pub const SYS_READV: usize = 19;
#[cfg(target_arch = "x86_64")]
pub const SYS_WRITEV: usize = 20;
#[cfg(target_arch = "x86_64")]
pub const SYS_SENDFILE: usize = 40;
#[cfg(target_arch = "x86_64")]
pub const SYS_SPLICE: usize = 275;
#[cfg(target_arch = "x86_64")]
pub const SYS_TEE: usize = 276;
#[cfg(target_arch = "x86_64")]
pub const SYS_VMSPLICE: usize = 278;
#[cfg(target_arch = "x86_64")]
pub const SYS_DUP3: usize = 292;
#[cfg(target_arch = "x86_64")]
pub const SYS_PREADV: usize = 295;
#[cfg(target_arch = "x86_64")]
pub const SYS_PWRITEV: usize = 296;
#[cfg(target_arch = "x86_64")]
pub const SYS_MEMFD_CREATE: usize = 319;
#[cfg(target_arch = "x86_64")]
pub const SYS_MEMFD_SECRET: usize = 447;
#[cfg(target_arch = "x86_64")]
pub const SYS_COPY_FILE_RANGE: usize = 326;
#[cfg(target_arch = "x86_64")]
pub const SYS_PREADV2: usize = 327;
#[cfg(target_arch = "x86_64")]
pub const SYS_PWRITEV2: usize = 328;
#[cfg(target_arch = "x86_64")]
pub const SYS_READLINKAT: usize = 267;
#[cfg(target_arch = "x86_64")]
pub const SYS_FUTEX: usize = 202;
#[cfg(target_arch = "x86_64")]
pub const SYS_SET_TID_ADDRESS: usize = 218;
#[cfg(target_arch = "x86_64")]
pub const SYS_GETTID: usize = 186;
#[cfg(target_arch = "x86_64")]
pub const SYS_SCHED_GET_PRIORITY_MAX: usize = 146;
#[cfg(target_arch = "x86_64")]
pub const SYS_SCHED_GET_PRIORITY_MIN: usize = 147;
#[cfg(target_arch = "x86_64")]
pub const SYS_SCHED_RR_GET_INTERVAL: usize = 148;
#[cfg(target_arch = "x86_64")]
pub const SYS_SCHED_SETAFFINITY: usize = 203;
#[cfg(target_arch = "x86_64")]
pub const SYS_SCHED_GETAFFINITY: usize = 204;
#[cfg(target_arch = "x86_64")]
pub const SYS_SET_MEMPOLICY: usize = 238;
#[cfg(target_arch = "x86_64")]
pub const SYS_GET_MEMPOLICY: usize = 239;
#[cfg(target_arch = "x86_64")]
pub const SYS_MSEAL: usize = 462;
#[cfg(target_arch = "x86_64")]
pub const SYS_RSEQ: usize = 334;
#[cfg(target_arch = "x86_64")]
pub const SYS_CACHESTAT: usize = 451;
#[cfg(target_arch = "x86_64")]
pub const SYS_MBIND: usize = 237;
#[cfg(target_arch = "x86_64")]
pub const SYS_MIGRATE_PAGES: usize = 256;
#[cfg(target_arch = "x86_64")]
pub const SYS_MOVE_PAGES: usize = 279;
#[cfg(target_arch = "x86_64")]
pub const SYS_SET_MEMPOLICY_HOME_NODE: usize = 450;
#[cfg(target_arch = "x86_64")]
pub const SYS_STATMOUNT: usize = 457;
#[cfg(target_arch = "x86_64")]
pub const SYS_LISTMOUNT: usize = 458;
#[cfg(target_arch = "x86_64")]
pub const SYS_SETXATTRAT: usize = 463;
#[cfg(target_arch = "x86_64")]
pub const SYS_GETXATTRAT: usize = 464;
#[cfg(target_arch = "x86_64")]
pub const SYS_LISTXATTRAT: usize = 465;
#[cfg(target_arch = "x86_64")]
pub const SYS_REMOVEXATTRAT: usize = 466;
#[cfg(target_arch = "x86_64")]
pub const SYS_FINIT_MODULE: usize = 313;
#[cfg(target_arch = "x86_64")]
pub const SYS_QUOTACTL_FD: usize = 443;
#[cfg(target_arch = "x86_64")]
pub const SYS_BPF: usize = 321;
#[cfg(target_arch = "x86_64")]
pub const SYS_KEXEC_LOAD: usize = 246;
#[cfg(target_arch = "x86_64")]
pub const SYS_KEXEC_FILE_LOAD: usize = 320;
#[cfg(target_arch = "x86_64")]
pub const SYS_SET_ROBUST_LIST: usize = 273;
#[cfg(target_arch = "x86_64")]
pub const SYS_GET_ROBUST_LIST: usize = 274;
#[cfg(target_arch = "x86_64")]
pub const SYS_LSM_GET_SELF_ATTR: usize = 459;
#[cfg(target_arch = "x86_64")]
pub const SYS_LSM_SET_SELF_ATTR: usize = 460;
#[cfg(target_arch = "x86_64")]
pub const SYS_LSM_LIST_MODULES: usize = 461;
#[cfg(target_arch = "x86_64")]
pub const SYS_IO_PGETEVENTS: usize = 333;
#[cfg(target_arch = "x86_64")]
pub const SYS_FUTEX_WAKE: usize = 454;
#[cfg(target_arch = "x86_64")]
pub const SYS_FUTEX_WAIT: usize = 455;
#[cfg(target_arch = "x86_64")]
pub const SYS_FUTEX_REQUEUE: usize = 456;
#[cfg(target_arch = "x86_64")]
pub const SYS_MAP_SHADOW_STACK: usize = 453;
#[cfg(target_arch = "x86_64")]
pub const SYS_OPEN_TREE_ATTR: usize = 467;
#[cfg(target_arch = "x86_64")]
pub const SYS_FILE_GETATTR: usize = 468;
#[cfg(target_arch = "x86_64")]
pub const SYS_FILE_SETATTR: usize = 469;

#[cfg(target_arch = "aarch64")]
pub const SYS_READ: usize = 63;
#[cfg(target_arch = "aarch64")]
pub const SYS_WRITE: usize = 64;
// Legacy `open` is not a separate syscall on aarch64; use openat semantics.
#[cfg(target_arch = "aarch64")]
pub const SYS_OPEN: usize = 56;
#[cfg(target_arch = "aarch64")]
pub const SYS_CLOSE: usize = 57;
#[cfg(target_arch = "aarch64")]
pub const SYS_FSTAT: usize = 80;
#[cfg(target_arch = "aarch64")]
pub const SYS_LSEEK: usize = 62;
#[cfg(target_arch = "aarch64")]
pub const SYS_MMAP: usize = 222;
#[cfg(target_arch = "aarch64")]
pub const SYS_MPROTECT: usize = 226;
#[cfg(target_arch = "aarch64")]
pub const SYS_MUNMAP: usize = 215;
#[cfg(target_arch = "aarch64")]
pub const SYS_BRK: usize = 214;
#[cfg(target_arch = "aarch64")]
pub const SYS_IOCTL: usize = 29;
#[cfg(target_arch = "aarch64")]
pub const SYS_PIPE: usize = 59;
#[cfg(target_arch = "aarch64")]
pub const SYS_DUP: usize = 23;
#[cfg(target_arch = "aarch64")]
pub const SYS_DUP2: usize = 24;
#[cfg(target_arch = "aarch64")]
pub const SYS_GETPID: usize = 172;
#[cfg(target_arch = "aarch64")]
pub const SYS_GETEUID: usize = 175;
#[cfg(target_arch = "aarch64")]
pub const SYS_SOCKET: usize = 198;
#[cfg(target_arch = "aarch64")]
pub const SYS_CLONE: usize = 220;
#[cfg(target_arch = "aarch64")]
pub const SYS_FORK: usize = SYS_CLONE;
#[cfg(target_arch = "aarch64")]
pub const SYS_EXECVE: usize = 221;
#[cfg(target_arch = "aarch64")]
pub const SYS_EXIT: usize = 93;
#[cfg(target_arch = "aarch64")]
pub const SYS_WAIT4: usize = 260;
#[cfg(target_arch = "aarch64")]
pub const SYS_FCNTL: usize = 25;
#[cfg(target_arch = "aarch64")]
pub const SYS_FSYNC: usize = 82;
#[cfg(target_arch = "aarch64")]
pub const SYS_PREAD64: usize = 67;
#[cfg(target_arch = "aarch64")]
pub const SYS_PWRITE64: usize = 68;
#[cfg(target_arch = "aarch64")]
pub const SYS_MSYNC: usize = 227;
#[cfg(target_arch = "aarch64")]
pub const SYS_MREMAP: usize = 216;
#[cfg(target_arch = "aarch64")]
pub const SYS_MLOCK: usize = 228;
#[cfg(target_arch = "aarch64")]
pub const SYS_MLOCK2: usize = 284;
#[cfg(target_arch = "aarch64")]
pub const SYS_MUNLOCK: usize = 229;
#[cfg(target_arch = "aarch64")]
pub const SYS_MLOCKALL: usize = 230;
#[cfg(target_arch = "aarch64")]
pub const SYS_MUNLOCKALL: usize = 231;
#[cfg(target_arch = "aarch64")]
pub const SYS_MADVISE: usize = 233;
#[cfg(target_arch = "aarch64")]
pub const SYS_FDATASYNC: usize = 83;
#[cfg(target_arch = "aarch64")]
pub const SYS_FALLOCATE: usize = 47;
#[cfg(target_arch = "aarch64")]
pub const SYS_GETDENTS64: usize = 61;
#[cfg(target_arch = "aarch64")]
pub const SYS_EXIT_GROUP: usize = 94;
#[cfg(target_arch = "aarch64")]
pub const SYS_OPENAT: usize = 56;
#[cfg(target_arch = "aarch64")]
pub const SYS_OPENAT2: usize = 437;
#[cfg(target_arch = "aarch64")]
pub const SYS_UTIMENSAT: usize = 88;
#[cfg(target_arch = "aarch64")]
pub const SYS_PIPE2: usize = 59;
#[cfg(target_arch = "aarch64")]
pub const SYS_PRLIMIT64: usize = 261;
#[cfg(target_arch = "aarch64")]
pub const SYS_SCHED_YIELD: usize = 124;
#[cfg(target_arch = "aarch64")]
pub const SYS_NANOSLEEP: usize = 101;
#[cfg(target_arch = "aarch64")]
pub const SYS_CLOCK_SETTIME: usize = 112;
#[cfg(target_arch = "aarch64")]
pub const SYS_SETTIMEOFDAY: usize = 170;
#[cfg(target_arch = "aarch64")]
pub const SYS_CLOCK_GETTIME: usize = 113;
#[cfg(target_arch = "aarch64")]
pub const SYS_CLOCK_GETRES: usize = 114;
#[cfg(target_arch = "aarch64")]
pub const SYS_CLOCK_NANOSLEEP: usize = 115;
#[cfg(target_arch = "aarch64")]
pub const SYS_SENDTO: usize = 206;
#[cfg(target_arch = "aarch64")]
pub const SYS_RECVFROM: usize = 207;
#[cfg(target_arch = "aarch64")]
pub const SYS_SETSOCKOPT: usize = 208;
#[cfg(target_arch = "aarch64")]
pub const SYS_READV: usize = 65;
#[cfg(target_arch = "aarch64")]
pub const SYS_WRITEV: usize = 66;
#[cfg(target_arch = "aarch64")]
pub const SYS_PREADV: usize = 69;
#[cfg(target_arch = "aarch64")]
pub const SYS_PWRITEV: usize = 70;
#[cfg(target_arch = "aarch64")]
pub const SYS_SENDFILE: usize = 71;
#[cfg(target_arch = "aarch64")]
pub const SYS_VMSPLICE: usize = 75;
#[cfg(target_arch = "aarch64")]
pub const SYS_SPLICE: usize = 76;
#[cfg(target_arch = "aarch64")]
pub const SYS_TEE: usize = 77;
#[cfg(target_arch = "aarch64")]
pub const SYS_DUP3: usize = 24;
#[cfg(target_arch = "aarch64")]
pub const SYS_MEMFD_CREATE: usize = 279;
#[cfg(target_arch = "aarch64")]
pub const SYS_MEMFD_SECRET: usize = 447;
#[cfg(target_arch = "aarch64")]
pub const SYS_COPY_FILE_RANGE: usize = 285;
#[cfg(target_arch = "aarch64")]
pub const SYS_PREADV2: usize = 286;
#[cfg(target_arch = "aarch64")]
pub const SYS_PWRITEV2: usize = 287;
#[cfg(target_arch = "aarch64")]
pub const SYS_READLINKAT: usize = 78;
#[cfg(target_arch = "aarch64")]
pub const SYS_FUTEX: usize = 98;
#[cfg(target_arch = "aarch64")]
pub const SYS_SET_TID_ADDRESS: usize = 96;
#[cfg(target_arch = "aarch64")]
pub const SYS_GETTID: usize = 178;
#[cfg(target_arch = "aarch64")]
pub const SYS_SCHED_GET_PRIORITY_MAX: usize = 125;
#[cfg(target_arch = "aarch64")]
pub const SYS_SCHED_GET_PRIORITY_MIN: usize = 126;
#[cfg(target_arch = "aarch64")]
pub const SYS_SCHED_RR_GET_INTERVAL: usize = 127;
#[cfg(target_arch = "aarch64")]
pub const SYS_SCHED_SETAFFINITY: usize = 122;
#[cfg(target_arch = "aarch64")]
pub const SYS_SCHED_GETAFFINITY: usize = 123;
#[cfg(target_arch = "aarch64")]
pub const SYS_SET_MEMPOLICY: usize = 237;
#[cfg(target_arch = "aarch64")]
pub const SYS_GET_MEMPOLICY: usize = 236;
#[cfg(target_arch = "aarch64")]
pub const SYS_MSEAL: usize = 462;
#[cfg(target_arch = "aarch64")]
pub const SYS_RSEQ: usize = 293;
#[cfg(target_arch = "aarch64")]
pub const SYS_CACHESTAT: usize = 451;
#[cfg(target_arch = "aarch64")]
pub const SYS_MBIND: usize = 235;
#[cfg(target_arch = "aarch64")]
pub const SYS_MIGRATE_PAGES: usize = 238;
#[cfg(target_arch = "aarch64")]
pub const SYS_MOVE_PAGES: usize = 239;
#[cfg(target_arch = "aarch64")]
pub const SYS_SET_MEMPOLICY_HOME_NODE: usize = 450;
#[cfg(target_arch = "aarch64")]
pub const SYS_STATMOUNT: usize = 457;
#[cfg(target_arch = "aarch64")]
pub const SYS_LISTMOUNT: usize = 458;
#[cfg(target_arch = "aarch64")]
pub const SYS_SETXATTRAT: usize = 463;
#[cfg(target_arch = "aarch64")]
pub const SYS_GETXATTRAT: usize = 464;
#[cfg(target_arch = "aarch64")]
pub const SYS_LISTXATTRAT: usize = 465;
#[cfg(target_arch = "aarch64")]
pub const SYS_REMOVEXATTRAT: usize = 466;
#[cfg(target_arch = "aarch64")]
pub const SYS_FINIT_MODULE: usize = 273;
#[cfg(target_arch = "aarch64")]
pub const SYS_QUOTACTL_FD: usize = 443;
#[cfg(target_arch = "aarch64")]
pub const SYS_BPF: usize = 280;
#[cfg(target_arch = "aarch64")]
pub const SYS_KEXEC_LOAD: usize = 104;
#[cfg(target_arch = "aarch64")]
pub const SYS_KEXEC_FILE_LOAD: usize = 294;
#[cfg(target_arch = "aarch64")]
pub const SYS_SET_ROBUST_LIST: usize = 99;
#[cfg(target_arch = "aarch64")]
pub const SYS_GET_ROBUST_LIST: usize = 100;
#[cfg(target_arch = "aarch64")]
pub const SYS_LSM_GET_SELF_ATTR: usize = 459;
#[cfg(target_arch = "aarch64")]
pub const SYS_LSM_SET_SELF_ATTR: usize = 460;
#[cfg(target_arch = "aarch64")]
pub const SYS_LSM_LIST_MODULES: usize = 461;
#[cfg(target_arch = "aarch64")]
pub const SYS_IO_PGETEVENTS: usize = 292;
#[cfg(target_arch = "aarch64")]
pub const SYS_FUTEX_WAKE: usize = 454;
#[cfg(target_arch = "aarch64")]
pub const SYS_FUTEX_WAIT: usize = 455;
#[cfg(target_arch = "aarch64")]
pub const SYS_FUTEX_REQUEUE: usize = 456;
#[cfg(target_arch = "aarch64")]
pub const SYS_MAP_SHADOW_STACK: usize = 453;
#[cfg(target_arch = "aarch64")]
pub const SYS_OPEN_TREE_ATTR: usize = 467;
#[cfg(target_arch = "aarch64")]
pub const SYS_FILE_GETATTR: usize = 468;
#[cfg(target_arch = "aarch64")]
pub const SYS_FILE_SETATTR: usize = 469;

// Signal syscalls - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_KILL: usize = 62;
#[cfg(target_arch = "x86_64")]
pub const SYS_RT_SIGACTION: usize = 13;
#[cfg(target_arch = "x86_64")]
pub const SYS_RT_SIGPROCMASK: usize = 14;
#[cfg(target_arch = "x86_64")]
pub const SYS_RT_SIGPENDING: usize = 127;
#[cfg(target_arch = "x86_64")]
pub const SYS_RT_SIGTIMEDWAIT: usize = 128;
#[cfg(target_arch = "x86_64")]
pub const SYS_RT_SIGSUSPEND: usize = 130;
#[cfg(target_arch = "x86_64")]
pub const SYS_SIGALTSTACK: usize = 131;
#[cfg(target_arch = "x86_64")]
pub const SYS_PAUSE: usize = 34;
#[cfg(target_arch = "x86_64")]
pub const SYS_PPOLL: usize = 271;

// Signal syscalls - aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_KILL: usize = 129;
#[cfg(target_arch = "aarch64")]
pub const SYS_RT_SIGACTION: usize = 134;
#[cfg(target_arch = "aarch64")]
pub const SYS_RT_SIGPROCMASK: usize = 135;
#[cfg(target_arch = "aarch64")]
pub const SYS_RT_SIGPENDING: usize = 136;
#[cfg(target_arch = "aarch64")]
pub const SYS_RT_SIGTIMEDWAIT: usize = 137;
#[cfg(target_arch = "aarch64")]
pub const SYS_RT_SIGSUSPEND: usize = 133;
#[cfg(target_arch = "aarch64")]
pub const SYS_SIGALTSTACK: usize = 132;
// aarch64 does not have SYS_PAUSE; use ppoll with null mask
#[cfg(target_arch = "aarch64")]
pub const SYS_PPOLL: usize = 73;

// Poll/select syscalls - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_POLL: usize = 7;
#[cfg(target_arch = "x86_64")]
pub const SYS_SELECT: usize = 23;
#[cfg(target_arch = "x86_64")]
pub const SYS_PSELECT6: usize = 270;
#[cfg(target_arch = "x86_64")]
pub const SYS_EPOLL_CREATE1: usize = 291;
#[cfg(target_arch = "x86_64")]
pub const SYS_EPOLL_CTL: usize = 233;
#[cfg(target_arch = "x86_64")]
pub const SYS_EPOLL_PWAIT: usize = 281;
#[cfg(target_arch = "x86_64")]
pub const SYS_EVENTFD2: usize = 290;
#[cfg(target_arch = "x86_64")]
pub const SYS_TIMERFD_CREATE: usize = 283;
#[cfg(target_arch = "x86_64")]
pub const SYS_TIMERFD_SETTIME: usize = 286;
#[cfg(target_arch = "x86_64")]
pub const SYS_TIMERFD_GETTIME: usize = 287;
#[cfg(target_arch = "x86_64")]
pub const SYS_PRCTL: usize = 157;

// Poll/select syscalls - aarch64
// aarch64 does not have SYS_POLL or SYS_SELECT; use ppoll/pselect6
#[cfg(target_arch = "aarch64")]
pub const SYS_PSELECT6: usize = 72;
#[cfg(target_arch = "aarch64")]
pub const SYS_EPOLL_CREATE1: usize = 20;
#[cfg(target_arch = "aarch64")]
pub const SYS_EPOLL_CTL: usize = 21;
#[cfg(target_arch = "aarch64")]
pub const SYS_EPOLL_PWAIT: usize = 22;
#[cfg(target_arch = "aarch64")]
pub const SYS_EVENTFD2: usize = 19;
#[cfg(target_arch = "aarch64")]
pub const SYS_TIMERFD_CREATE: usize = 85;
#[cfg(target_arch = "aarch64")]
pub const SYS_TIMERFD_SETTIME: usize = 86;
#[cfg(target_arch = "aarch64")]
pub const SYS_TIMERFD_GETTIME: usize = 87;
#[cfg(target_arch = "aarch64")]
pub const SYS_PRCTL: usize = 167;

// Process management syscalls - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_SETPGID: usize = 109;
#[cfg(target_arch = "x86_64")]
pub const SYS_GETPGRP: usize = 111;
#[cfg(target_arch = "x86_64")]
pub const SYS_SETUID: usize = 105;
#[cfg(target_arch = "x86_64")]
pub const SYS_SETGID: usize = 106;
#[cfg(target_arch = "x86_64")]
pub const SYS_GETEGID: usize = 108;
#[cfg(target_arch = "x86_64")]
pub const SYS_CHDIR: usize = 80;
#[cfg(target_arch = "x86_64")]
pub const SYS_FCHDIR: usize = 81;
#[cfg(target_arch = "x86_64")]
pub const SYS_CLOSE_RANGE: usize = 436;
#[cfg(target_arch = "x86_64")]
pub const SYS_SCHED_SETPARAM: usize = 142;
#[cfg(target_arch = "x86_64")]
pub const SYS_SCHED_GETPARAM: usize = 143;
#[cfg(target_arch = "x86_64")]
pub const SYS_UNLINKAT: usize = 263;
#[cfg(target_arch = "x86_64")]
pub const SYS_WAITID: usize = 247;
#[cfg(target_arch = "x86_64")]
pub const SYS_SCHED_SETSCHEDULER: usize = 144;
#[cfg(target_arch = "x86_64")]
pub const SYS_SCHED_GETSCHEDULER: usize = 145;
#[cfg(target_arch = "x86_64")]
pub const SYS_SYMLINKAT: usize = 266;
#[cfg(target_arch = "x86_64")]
pub const SYS_FACCESSAT: usize = 269;
#[cfg(target_arch = "x86_64")]
pub const SYS_FACCESSAT2: usize = 439;
#[cfg(target_arch = "x86_64")]
pub const SYS_MKDIRAT: usize = 258;
#[cfg(target_arch = "x86_64")]
pub const SYS_FCHMODAT: usize = 268;
#[cfg(target_arch = "x86_64")]
pub const SYS_FCHMODAT2: usize = 452;
#[cfg(target_arch = "x86_64")]
pub const SYS_FCHOWNAT: usize = 260;
#[cfg(target_arch = "x86_64")]
pub const SYS_FCHMOD: usize = 91;
#[cfg(target_arch = "x86_64")]
pub const SYS_FCHOWN: usize = 93;
#[cfg(target_arch = "x86_64")]
pub const SYS_UMASK: usize = 95;
#[cfg(target_arch = "x86_64")]
pub const SYS_TRUNCATE: usize = 76;
#[cfg(target_arch = "x86_64")]
pub const SYS_FTRUNCATE: usize = 77;
#[cfg(target_arch = "x86_64")]
pub const SYS_FLOCK: usize = 73;
#[cfg(target_arch = "x86_64")]
pub const SYS_LINKAT: usize = 265;
#[cfg(target_arch = "x86_64")]
pub const SYS_GETCWD: usize = 79;
#[cfg(target_arch = "x86_64")]
pub const SYS_GETPPID: usize = 110;
#[cfg(target_arch = "x86_64")]
pub const SYS_GETUID: usize = 102;
#[cfg(target_arch = "x86_64")]
pub const SYS_GETGID: usize = 104;
#[cfg(target_arch = "x86_64")]
pub const SYS_GETPGID: usize = 121;
#[cfg(target_arch = "x86_64")]
pub const SYS_GETSID: usize = 124;
#[cfg(target_arch = "x86_64")]
pub const SYS_SETSID: usize = 112;
#[cfg(target_arch = "x86_64")]
pub const SYS_SETREUID: usize = 113;
#[cfg(target_arch = "x86_64")]
pub const SYS_SETREGID: usize = 114;
#[cfg(target_arch = "x86_64")]
pub const SYS_GETGROUPS: usize = 115;
#[cfg(target_arch = "x86_64")]
pub const SYS_SETGROUPS: usize = 116;

// Process management syscalls - aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_SETPGID: usize = 154;
#[cfg(target_arch = "aarch64")]
pub const SYS_GETPGRP: usize = 155;
#[cfg(target_arch = "aarch64")]
pub const SYS_SETUID: usize = 146;
#[cfg(target_arch = "aarch64")]
pub const SYS_SETGID: usize = 144;
#[cfg(target_arch = "aarch64")]
pub const SYS_GETEGID: usize = 177;
#[cfg(target_arch = "aarch64")]
pub const SYS_CHDIR: usize = 49;
#[cfg(target_arch = "aarch64")]
pub const SYS_FCHDIR: usize = 50;
#[cfg(target_arch = "aarch64")]
pub const SYS_CLOSE_RANGE: usize = 436;
#[cfg(target_arch = "aarch64")]
pub const SYS_SCHED_SETPARAM: usize = 118;
#[cfg(target_arch = "aarch64")]
pub const SYS_SCHED_GETPARAM: usize = 121;
#[cfg(target_arch = "aarch64")]
pub const SYS_UNLINKAT: usize = 35;
#[cfg(target_arch = "aarch64")]
pub const SYS_WAITID: usize = 95;
#[cfg(target_arch = "aarch64")]
pub const SYS_SCHED_SETSCHEDULER: usize = 119;
#[cfg(target_arch = "aarch64")]
pub const SYS_SCHED_GETSCHEDULER: usize = 120;
#[cfg(target_arch = "aarch64")]
pub const SYS_SYMLINKAT: usize = 36;
#[cfg(target_arch = "aarch64")]
pub const SYS_FACCESSAT: usize = 48;
#[cfg(target_arch = "aarch64")]
pub const SYS_FACCESSAT2: usize = 439;
#[cfg(target_arch = "aarch64")]
pub const SYS_MKDIRAT: usize = 34;
#[cfg(target_arch = "aarch64")]
pub const SYS_FCHMODAT: usize = 53;
#[cfg(target_arch = "aarch64")]
pub const SYS_FCHMODAT2: usize = 452;
#[cfg(target_arch = "aarch64")]
pub const SYS_FCHOWNAT: usize = 54;
#[cfg(target_arch = "aarch64")]
pub const SYS_FCHMOD: usize = 52;
#[cfg(target_arch = "aarch64")]
pub const SYS_FCHOWN: usize = 55;
#[cfg(target_arch = "aarch64")]
pub const SYS_UMASK: usize = 166;
#[cfg(target_arch = "aarch64")]
pub const SYS_TRUNCATE: usize = 45;
#[cfg(target_arch = "aarch64")]
pub const SYS_FTRUNCATE: usize = 46;
#[cfg(target_arch = "aarch64")]
pub const SYS_FLOCK: usize = 32;
#[cfg(target_arch = "aarch64")]
pub const SYS_LINKAT: usize = 37;
#[cfg(target_arch = "aarch64")]
pub const SYS_GETCWD: usize = 17;
#[cfg(target_arch = "aarch64")]
pub const SYS_GETPPID: usize = 173;
#[cfg(target_arch = "aarch64")]
pub const SYS_GETUID: usize = 174;
#[cfg(target_arch = "aarch64")]
pub const SYS_GETGID: usize = 176;
#[cfg(target_arch = "aarch64")]
pub const SYS_GETPGID: usize = 155;
#[cfg(target_arch = "aarch64")]
pub const SYS_GETSID: usize = 156;
#[cfg(target_arch = "aarch64")]
pub const SYS_SETSID: usize = 157;
#[cfg(target_arch = "aarch64")]
pub const SYS_SETREUID: usize = 145;
#[cfg(target_arch = "aarch64")]
pub const SYS_SETREGID: usize = 143;
#[cfg(target_arch = "aarch64")]
pub const SYS_GETGROUPS: usize = 158;
#[cfg(target_arch = "aarch64")]
pub const SYS_SETGROUPS: usize = 159;

// Additional syscalls - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_GETRANDOM: usize = 318;
#[cfg(target_arch = "x86_64")]
pub const SYS_ALARM: usize = 37;
#[cfg(target_arch = "x86_64")]
pub const SYS_UNAME: usize = 63;
#[cfg(target_arch = "x86_64")]
pub const SYS_GETRUSAGE: usize = 98;
#[cfg(target_arch = "x86_64")]
pub const SYS_RENAMEAT2: usize = 316;
#[cfg(target_arch = "x86_64")]
pub const SYS_GETPRIORITY: usize = 140;
#[cfg(target_arch = "x86_64")]
pub const SYS_SETPRIORITY: usize = 141;

// Additional syscalls - aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_GETRANDOM: usize = 278;
#[cfg(target_arch = "aarch64")]
pub const SYS_ALARM: usize = 0; // Not available on aarch64 - use setitimer instead
#[cfg(target_arch = "aarch64")]
pub const SYS_UNAME: usize = 160;
#[cfg(target_arch = "aarch64")]
pub const SYS_GETRUSAGE: usize = 165;
#[cfg(target_arch = "aarch64")]
pub const SYS_RENAMEAT2: usize = 276;
#[cfg(target_arch = "aarch64")]
pub const SYS_GETPRIORITY: usize = 141;
#[cfg(target_arch = "aarch64")]
pub const SYS_SETPRIORITY: usize = 140;

// Misc syscalls - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_SYNC: usize = 162;
#[cfg(target_arch = "x86_64")]
pub const SYS_SYNCFS: usize = 306;

// Misc syscalls - aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_SYNC: usize = 81;
#[cfg(target_arch = "aarch64")]
pub const SYS_SYNCFS: usize = 267;

// Extended attributes syscalls - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_SETXATTR: usize = 188;
#[cfg(target_arch = "x86_64")]
pub const SYS_LSETXATTR: usize = 189;
#[cfg(target_arch = "x86_64")]
pub const SYS_FSETXATTR: usize = 190;
#[cfg(target_arch = "x86_64")]
pub const SYS_GETXATTR: usize = 191;
#[cfg(target_arch = "x86_64")]
pub const SYS_LGETXATTR: usize = 192;
#[cfg(target_arch = "x86_64")]
pub const SYS_FGETXATTR: usize = 193;
#[cfg(target_arch = "x86_64")]
pub const SYS_LISTXATTR: usize = 194;
#[cfg(target_arch = "x86_64")]
pub const SYS_LLISTXATTR: usize = 195;
#[cfg(target_arch = "x86_64")]
pub const SYS_FLISTXATTR: usize = 196;
#[cfg(target_arch = "x86_64")]
pub const SYS_REMOVEXATTR: usize = 197;
#[cfg(target_arch = "x86_64")]
pub const SYS_LREMOVEXATTR: usize = 198;
#[cfg(target_arch = "x86_64")]
pub const SYS_FREMOVEXATTR: usize = 199;

// Extended attributes syscalls - aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_SETXATTR: usize = 5;
#[cfg(target_arch = "aarch64")]
pub const SYS_LSETXATTR: usize = 6;
#[cfg(target_arch = "aarch64")]
pub const SYS_FSETXATTR: usize = 7;
#[cfg(target_arch = "aarch64")]
pub const SYS_GETXATTR: usize = 8;
#[cfg(target_arch = "aarch64")]
pub const SYS_LGETXATTR: usize = 9;
#[cfg(target_arch = "aarch64")]
pub const SYS_FGETXATTR: usize = 10;
#[cfg(target_arch = "aarch64")]
pub const SYS_LISTXATTR: usize = 11;
#[cfg(target_arch = "aarch64")]
pub const SYS_LLISTXATTR: usize = 12;
#[cfg(target_arch = "aarch64")]
pub const SYS_FLISTXATTR: usize = 13;
#[cfg(target_arch = "aarch64")]
pub const SYS_REMOVEXATTR: usize = 14;
#[cfg(target_arch = "aarch64")]
pub const SYS_LREMOVEXATTR: usize = 15;
#[cfg(target_arch = "aarch64")]
pub const SYS_FREMOVEXATTR: usize = 16;

// Inotify syscalls - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_INOTIFY_INIT1: usize = 294;
#[cfg(target_arch = "x86_64")]
pub const SYS_INOTIFY_ADD_WATCH: usize = 254;
#[cfg(target_arch = "x86_64")]
pub const SYS_INOTIFY_RM_WATCH: usize = 255;

// Inotify syscalls - aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_INOTIFY_INIT1: usize = 26;
#[cfg(target_arch = "aarch64")]
pub const SYS_INOTIFY_ADD_WATCH: usize = 27;
#[cfg(target_arch = "aarch64")]
pub const SYS_INOTIFY_RM_WATCH: usize = 28;

// Socket syscalls - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_BIND: usize = 49;
#[cfg(target_arch = "x86_64")]
pub const SYS_LISTEN: usize = 50;
#[cfg(target_arch = "x86_64")]
pub const SYS_ACCEPT: usize = 43;
#[cfg(target_arch = "x86_64")]
pub const SYS_CONNECT: usize = 42;
#[cfg(target_arch = "x86_64")]
pub const SYS_SHUTDOWN: usize = 48;
#[cfg(target_arch = "x86_64")]
pub const SYS_GETSOCKOPT: usize = 55;
#[cfg(target_arch = "x86_64")]
pub const SYS_GETPEERNAME: usize = 52;
#[cfg(target_arch = "x86_64")]
pub const SYS_GETSOCKNAME: usize = 51;
#[cfg(target_arch = "x86_64")]
pub const SYS_SOCKETPAIR: usize = 53;
#[cfg(target_arch = "x86_64")]
pub const SYS_SENDMSG: usize = 46;
#[cfg(target_arch = "x86_64")]
pub const SYS_RECVMSG: usize = 47;
#[cfg(target_arch = "x86_64")]
pub const SYS_ACCEPT4: usize = 288;

// Socket syscalls - aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_BIND: usize = 200;
#[cfg(target_arch = "aarch64")]
pub const SYS_LISTEN: usize = 201;
#[cfg(target_arch = "aarch64")]
pub const SYS_ACCEPT: usize = 202;
#[cfg(target_arch = "aarch64")]
pub const SYS_CONNECT: usize = 203;
#[cfg(target_arch = "aarch64")]
pub const SYS_SHUTDOWN: usize = 210;
#[cfg(target_arch = "aarch64")]
pub const SYS_GETSOCKOPT: usize = 209;
#[cfg(target_arch = "aarch64")]
pub const SYS_GETPEERNAME: usize = 205;
#[cfg(target_arch = "aarch64")]
pub const SYS_GETSOCKNAME: usize = 204;
#[cfg(target_arch = "aarch64")]
pub const SYS_SOCKETPAIR: usize = 199;
#[cfg(target_arch = "aarch64")]
pub const SYS_SENDMSG: usize = 211;
#[cfg(target_arch = "aarch64")]
pub const SYS_RECVMSG: usize = 212;
#[cfg(target_arch = "aarch64")]
pub const SYS_ACCEPT4: usize = 242;

// Message queue syscalls - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_MQ_OPEN: usize = 240;
#[cfg(target_arch = "x86_64")]
pub const SYS_MQ_UNLINK: usize = 241;
#[cfg(target_arch = "x86_64")]
pub const SYS_MQ_TIMEDSEND: usize = 242;
#[cfg(target_arch = "x86_64")]
pub const SYS_MQ_TIMEDRECEIVE: usize = 243;
#[cfg(target_arch = "x86_64")]
pub const SYS_MQ_NOTIFY: usize = 244;
#[cfg(target_arch = "x86_64")]
pub const SYS_MQ_GETSETATTR: usize = 245;

// Message queue syscalls - aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_MQ_OPEN: usize = 180;
#[cfg(target_arch = "aarch64")]
pub const SYS_MQ_UNLINK: usize = 181;
#[cfg(target_arch = "aarch64")]
pub const SYS_MQ_TIMEDSEND: usize = 182;
#[cfg(target_arch = "aarch64")]
pub const SYS_MQ_TIMEDRECEIVE: usize = 183;
#[cfg(target_arch = "aarch64")]
pub const SYS_MQ_NOTIFY: usize = 184;
#[cfg(target_arch = "aarch64")]
pub const SYS_MQ_GETSETATTR: usize = 185;

// Signal/pidfd syscalls - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_SIGNALFD4: usize = 289;
#[cfg(target_arch = "x86_64")]
pub const SYS_PIDFD_OPEN: usize = 434;
#[cfg(target_arch = "x86_64")]
pub const SYS_PIDFD_SEND_SIGNAL: usize = 424;

// Signal/pidfd syscalls - aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_SIGNALFD4: usize = 74;
#[cfg(target_arch = "aarch64")]
pub const SYS_PIDFD_OPEN: usize = 434;
#[cfg(target_arch = "aarch64")]
pub const SYS_PIDFD_SEND_SIGNAL: usize = 424;

// Timer syscalls - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_TIMER_CREATE: usize = 222;
#[cfg(target_arch = "x86_64")]
pub const SYS_TIMER_SETTIME: usize = 223;
#[cfg(target_arch = "x86_64")]
pub const SYS_TIMER_GETTIME: usize = 224;
#[cfg(target_arch = "x86_64")]
pub const SYS_TIMER_GETOVERRUN: usize = 225;
#[cfg(target_arch = "x86_64")]
pub const SYS_TIMER_DELETE: usize = 226;

// Timer syscalls - aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_TIMER_CREATE: usize = 107;
#[cfg(target_arch = "aarch64")]
pub const SYS_TIMER_SETTIME: usize = 110;
#[cfg(target_arch = "aarch64")]
pub const SYS_TIMER_GETTIME: usize = 108;
#[cfg(target_arch = "aarch64")]
pub const SYS_TIMER_GETOVERRUN: usize = 109;
#[cfg(target_arch = "aarch64")]
pub const SYS_TIMER_DELETE: usize = 111;

// SysV IPC syscalls - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_SHMGET: usize = 29;
#[cfg(target_arch = "x86_64")]
pub const SYS_SHMCTL: usize = 31;
#[cfg(target_arch = "x86_64")]
pub const SYS_SHMAT: usize = 30;
#[cfg(target_arch = "x86_64")]
pub const SYS_SHMDT: usize = 67;
#[cfg(target_arch = "x86_64")]
pub const SYS_SEMGET: usize = 64;
#[cfg(target_arch = "x86_64")]
pub const SYS_SEMCTL: usize = 66;
#[cfg(target_arch = "x86_64")]
pub const SYS_SEMOP: usize = 65;
#[cfg(target_arch = "x86_64")]
pub const SYS_MSGGET: usize = 68;
#[cfg(target_arch = "x86_64")]
pub const SYS_MSGCTL: usize = 71;
#[cfg(target_arch = "x86_64")]
pub const SYS_MSGSND: usize = 69;
#[cfg(target_arch = "x86_64")]
pub const SYS_MSGRCV: usize = 70;

// SysV IPC syscalls - aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_SHMGET: usize = 194;
#[cfg(target_arch = "aarch64")]
pub const SYS_SHMCTL: usize = 195;
#[cfg(target_arch = "aarch64")]
pub const SYS_SHMAT: usize = 196;
#[cfg(target_arch = "aarch64")]
pub const SYS_SHMDT: usize = 197;
#[cfg(target_arch = "aarch64")]
pub const SYS_SEMGET: usize = 190;
#[cfg(target_arch = "aarch64")]
pub const SYS_SEMCTL: usize = 191;
#[cfg(target_arch = "aarch64")]
pub const SYS_SEMOP: usize = 193;
#[cfg(target_arch = "aarch64")]
pub const SYS_MSGGET: usize = 186;
#[cfg(target_arch = "aarch64")]
pub const SYS_MSGCTL: usize = 187;
#[cfg(target_arch = "aarch64")]
pub const SYS_MSGSND: usize = 189;
#[cfg(target_arch = "aarch64")]
pub const SYS_MSGRCV: usize = 188;

// Timer/interval syscalls - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_SETITIMER: usize = 38;
#[cfg(target_arch = "x86_64")]
pub const SYS_GETITIMER: usize = 36;

// Timer/interval syscalls - aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_SETITIMER: usize = 103;
#[cfg(target_arch = "aarch64")]
pub const SYS_GETITIMER: usize = 102;

// Memory advisory syscalls - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_MINCORE: usize = 27;
#[cfg(target_arch = "x86_64")]
pub const SYS_FADVISE64: usize = 221;
#[cfg(target_arch = "x86_64")]
pub const SYS_READAHEAD: usize = 187;

// Memory advisory syscalls - aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_MINCORE: usize = 232;
#[cfg(target_arch = "aarch64")]
pub const SYS_FADVISE64: usize = 223;
#[cfg(target_arch = "aarch64")]
pub const SYS_READAHEAD: usize = 213;

// Multi-message socket syscalls - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_SENDMMSG: usize = 307;
#[cfg(target_arch = "x86_64")]
pub const SYS_RECVMMSG: usize = 299;

// Multi-message socket syscalls - aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_SENDMMSG: usize = 269;
#[cfg(target_arch = "aarch64")]
pub const SYS_RECVMMSG: usize = 243;

// Namespace/container syscalls - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_SETNS: usize = 308;
#[cfg(target_arch = "x86_64")]
pub const SYS_UNSHARE: usize = 272;
#[cfg(target_arch = "x86_64")]
pub const SYS_CHROOT: usize = 161;
#[cfg(target_arch = "x86_64")]
pub const SYS_PIVOT_ROOT: usize = 155;
#[cfg(target_arch = "x86_64")]
pub const SYS_UMOUNT2: usize = 166;
#[cfg(target_arch = "x86_64")]
pub const SYS_SETHOSTNAME: usize = 170;
#[cfg(target_arch = "x86_64")]
pub const SYS_SETDOMAINNAME: usize = 171;

// Namespace/container syscalls - aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_SETNS: usize = 268;
#[cfg(target_arch = "aarch64")]
pub const SYS_UNSHARE: usize = 97;
#[cfg(target_arch = "aarch64")]
pub const SYS_CHROOT: usize = 51;
#[cfg(target_arch = "aarch64")]
pub const SYS_PIVOT_ROOT: usize = 41;
#[cfg(target_arch = "aarch64")]
pub const SYS_UMOUNT2: usize = 39;
#[cfg(target_arch = "aarch64")]
pub const SYS_SETHOSTNAME: usize = 161;
#[cfg(target_arch = "aarch64")]
pub const SYS_SETDOMAINNAME: usize = 162;

// Credentials syscalls - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_GETRESUID: usize = 118;
#[cfg(target_arch = "x86_64")]
pub const SYS_GETRESGID: usize = 120;
#[cfg(target_arch = "x86_64")]
pub const SYS_SETRESUID: usize = 117;
#[cfg(target_arch = "x86_64")]
pub const SYS_SETRESGID: usize = 119;

// Credentials syscalls - aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_GETRESUID: usize = 148;
#[cfg(target_arch = "aarch64")]
pub const SYS_GETRESGID: usize = 150;
#[cfg(target_arch = "aarch64")]
pub const SYS_SETRESUID: usize = 147;
#[cfg(target_arch = "aarch64")]
pub const SYS_SETRESGID: usize = 149;

// System admin syscalls - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_ACCT: usize = 163;
#[cfg(target_arch = "x86_64")]
pub const SYS_REBOOT: usize = 169;
#[cfg(target_arch = "x86_64")]
pub const SYS_SWAPON: usize = 167;
#[cfg(target_arch = "x86_64")]
pub const SYS_SWAPOFF: usize = 168;
#[cfg(target_arch = "x86_64")]
pub const SYS_SYSINFO: usize = 99;

// System admin syscalls - aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_ACCT: usize = 89;
#[cfg(target_arch = "aarch64")]
pub const SYS_REBOOT: usize = 142;
#[cfg(target_arch = "aarch64")]
pub const SYS_SWAPON: usize = 224;
#[cfg(target_arch = "aarch64")]
pub const SYS_SWAPOFF: usize = 225;
#[cfg(target_arch = "aarch64")]
pub const SYS_SYSINFO: usize = 179;

// Memory/process management syscalls - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_GETRLIMIT: usize = 97;
#[cfg(target_arch = "x86_64")]
pub const SYS_TGKILL: usize = 234;
#[cfg(target_arch = "x86_64")]
pub const SYS_RT_SIGQUEUEINFO: usize = 129;
#[cfg(target_arch = "x86_64")]
pub const SYS_RT_TGSIGQUEUEINFO: usize = 297;
#[cfg(target_arch = "x86_64")]
pub const SYS_NEWFSTATAT: usize = 262;
#[cfg(target_arch = "x86_64")]
pub const SYS_STATX: usize = 332;
#[cfg(target_arch = "x86_64")]
pub const SYS_MKNODAT: usize = 259;
#[cfg(target_arch = "x86_64")]
pub const SYS_EXECVEAT: usize = 322;
#[cfg(target_arch = "x86_64")]
pub const SYS_PIDFD_GETFD: usize = 438;

// Memory/process management syscalls - aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_GETRLIMIT: usize = 163; // prlimit64 preferred on aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_TGKILL: usize = 131;
#[cfg(target_arch = "aarch64")]
pub const SYS_RT_SIGQUEUEINFO: usize = 138;
#[cfg(target_arch = "aarch64")]
pub const SYS_RT_TGSIGQUEUEINFO: usize = 240;
#[cfg(target_arch = "aarch64")]
pub const SYS_NEWFSTATAT: usize = 79;
#[cfg(target_arch = "aarch64")]
pub const SYS_STATX: usize = 291;
#[cfg(target_arch = "aarch64")]
pub const SYS_MKNODAT: usize = 33;
#[cfg(target_arch = "aarch64")]
pub const SYS_EXECVEAT: usize = 281;
#[cfg(target_arch = "aarch64")]
pub const SYS_PIDFD_GETFD: usize = 438;

#[cfg(target_arch = "x86_64")]
pub const SYS_TKILL: usize = 200;
#[cfg(target_arch = "aarch64")]
pub const SYS_TKILL: usize = 130;

// Specialized syscalls - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_NAME_TO_HANDLE_AT: usize = 303;
#[cfg(target_arch = "x86_64")]
pub const SYS_OPEN_BY_HANDLE_AT: usize = 304;
#[cfg(target_arch = "x86_64")]
pub const SYS_FANOTIFY_INIT: usize = 300;
#[cfg(target_arch = "x86_64")]
pub const SYS_FANOTIFY_MARK: usize = 301;
#[cfg(target_arch = "x86_64")]
pub const SYS_SECCOMP: usize = 317;
#[cfg(target_arch = "x86_64")]
pub const SYS_CAPGET: usize = 125;
#[cfg(target_arch = "x86_64")]
pub const SYS_CAPSET: usize = 126;
#[cfg(target_arch = "x86_64")]
pub const SYS_MEMBARRIER: usize = 324;
#[cfg(target_arch = "x86_64")]
pub const SYS_IO_SETUP: usize = 206;
#[cfg(target_arch = "x86_64")]
pub const SYS_IO_DESTROY: usize = 207;
#[cfg(target_arch = "x86_64")]
pub const SYS_IO_SUBMIT: usize = 209;
#[cfg(target_arch = "x86_64")]
pub const SYS_IO_CANCEL: usize = 210;
#[cfg(target_arch = "x86_64")]
pub const SYS_IO_GETEVENTS: usize = 208;
#[cfg(target_arch = "x86_64")]
pub const SYS_PKEY_ALLOC: usize = 330;
#[cfg(target_arch = "x86_64")]
pub const SYS_PKEY_FREE: usize = 331;
#[cfg(target_arch = "x86_64")]
pub const SYS_PKEY_MPROTECT: usize = 329;

// Specialized syscalls - aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_NAME_TO_HANDLE_AT: usize = 264;
#[cfg(target_arch = "aarch64")]
pub const SYS_OPEN_BY_HANDLE_AT: usize = 265;
#[cfg(target_arch = "aarch64")]
pub const SYS_FANOTIFY_INIT: usize = 262;
#[cfg(target_arch = "aarch64")]
pub const SYS_FANOTIFY_MARK: usize = 263;
#[cfg(target_arch = "aarch64")]
pub const SYS_SECCOMP: usize = 277;
#[cfg(target_arch = "aarch64")]
pub const SYS_CAPGET: usize = 90;
#[cfg(target_arch = "aarch64")]
pub const SYS_CAPSET: usize = 91;
#[cfg(target_arch = "aarch64")]
pub const SYS_MEMBARRIER: usize = 283;
#[cfg(target_arch = "aarch64")]
pub const SYS_IO_SETUP: usize = 0;
#[cfg(target_arch = "aarch64")]
pub const SYS_IO_DESTROY: usize = 1;
#[cfg(target_arch = "aarch64")]
pub const SYS_IO_SUBMIT: usize = 2;
#[cfg(target_arch = "aarch64")]
pub const SYS_IO_CANCEL: usize = 3;
#[cfg(target_arch = "aarch64")]
pub const SYS_IO_GETEVENTS: usize = 4;
#[cfg(target_arch = "aarch64")]
pub const SYS_PKEY_ALLOC: usize = 289;
#[cfg(target_arch = "aarch64")]
pub const SYS_PKEY_FREE: usize = 290;
#[cfg(target_arch = "aarch64")]
pub const SYS_PKEY_MPROTECT: usize = 288;

// io_uring syscalls - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_IO_URING_SETUP: usize = 425;
#[cfg(target_arch = "x86_64")]
pub const SYS_IO_URING_ENTER: usize = 426;
#[cfg(target_arch = "x86_64")]
pub const SYS_IO_URING_REGISTER: usize = 427;

// io_uring syscalls - aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_IO_URING_SETUP: usize = 425;
#[cfg(target_arch = "aarch64")]
pub const SYS_IO_URING_ENTER: usize = 426;
#[cfg(target_arch = "aarch64")]
pub const SYS_IO_URING_REGISTER: usize = 427;

// Priority and misc syscalls - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_KCMP: usize = 312;
#[cfg(target_arch = "x86_64")]
pub const SYS_IOPRIO_SET: usize = 251;
#[cfg(target_arch = "x86_64")]
pub const SYS_IOPRIO_GET: usize = 252;
#[cfg(target_arch = "x86_64")]
pub const SYS_USERFAULTFD: usize = 323;
#[cfg(target_arch = "x86_64")]
pub const SYS_SYNC_FILE_RANGE: usize = 277;
#[cfg(target_arch = "x86_64")]
pub const SYS_REMAP_FILE_PAGES: usize = 216;
#[cfg(target_arch = "x86_64")]
pub const SYS_SCHED_SETATTR: usize = 314;
#[cfg(target_arch = "x86_64")]
pub const SYS_SCHED_GETATTR: usize = 315;
#[cfg(target_arch = "x86_64")]
pub const SYS_QUOTACTL: usize = 179;
#[cfg(target_arch = "x86_64")]
pub const SYS_LOOKUP_DCOOKIE: usize = 212;
#[cfg(target_arch = "x86_64")]
pub const SYS_PERF_EVENT_OPEN: usize = 298;
#[cfg(target_arch = "x86_64")]
pub const SYS_ADD_KEY: usize = 248;
#[cfg(target_arch = "x86_64")]
pub const SYS_REQUEST_KEY: usize = 249;
#[cfg(target_arch = "x86_64")]
pub const SYS_KEYCTL: usize = 250;
#[cfg(target_arch = "x86_64")]
pub const SYS_STATFS: usize = 137;
#[cfg(target_arch = "x86_64")]
pub const SYS_FSTATFS: usize = 138;
#[cfg(target_arch = "x86_64")]
pub const SYS_LANDLOCK_CREATE_RULESET: usize = 444;
#[cfg(target_arch = "x86_64")]
pub const SYS_LANDLOCK_ADD_RULE: usize = 445;
#[cfg(target_arch = "x86_64")]
pub const SYS_LANDLOCK_RESTRICT_SELF: usize = 446;

// Priority and misc syscalls - aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_KCMP: usize = 272;
#[cfg(target_arch = "aarch64")]
pub const SYS_IOPRIO_SET: usize = 30;
#[cfg(target_arch = "aarch64")]
pub const SYS_IOPRIO_GET: usize = 31;
#[cfg(target_arch = "aarch64")]
pub const SYS_USERFAULTFD: usize = 282;
#[cfg(target_arch = "aarch64")]
pub const SYS_SYNC_FILE_RANGE: usize = 84;
#[cfg(target_arch = "aarch64")]
pub const SYS_REMAP_FILE_PAGES: usize = 234;
#[cfg(target_arch = "aarch64")]
pub const SYS_SCHED_SETATTR: usize = 274;
#[cfg(target_arch = "aarch64")]
pub const SYS_SCHED_GETATTR: usize = 275;
#[cfg(target_arch = "aarch64")]
pub const SYS_QUOTACTL: usize = 60;
#[cfg(target_arch = "aarch64")]
pub const SYS_LOOKUP_DCOOKIE: usize = 18;
#[cfg(target_arch = "aarch64")]
pub const SYS_PERF_EVENT_OPEN: usize = 241;
#[cfg(target_arch = "aarch64")]
pub const SYS_ADD_KEY: usize = 217;
#[cfg(target_arch = "aarch64")]
pub const SYS_REQUEST_KEY: usize = 218;
#[cfg(target_arch = "aarch64")]
pub const SYS_KEYCTL: usize = 219;
#[cfg(target_arch = "aarch64")]
pub const SYS_STATFS: usize = 43;
#[cfg(target_arch = "aarch64")]
pub const SYS_FSTATFS: usize = 44;
#[cfg(target_arch = "aarch64")]
pub const SYS_LANDLOCK_CREATE_RULESET: usize = 444;
#[cfg(target_arch = "aarch64")]
pub const SYS_LANDLOCK_ADD_RULE: usize = 445;
#[cfg(target_arch = "aarch64")]
pub const SYS_LANDLOCK_RESTRICT_SELF: usize = 446;

// Additional syscalls - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_PERSONALITY: usize = 135;
#[cfg(target_arch = "x86_64")]
pub const SYS_PROCESS_MADVISE: usize = 440;
#[cfg(target_arch = "x86_64")]
pub const SYS_PROCESS_MRELEASE: usize = 448;
#[cfg(target_arch = "x86_64")]
pub const SYS_STAT: usize = 4;
#[cfg(target_arch = "x86_64")]
pub const SYS_SEMTIMEDOP: usize = 220;
#[cfg(target_arch = "x86_64")]
pub const SYS_GETCPU: usize = 309;
#[cfg(target_arch = "x86_64")]
pub const SYS_CLOCK_ADJTIME: usize = 305;
#[cfg(target_arch = "x86_64")]
pub const SYS_ADJTIMEX: usize = 159;

// Additional syscalls - aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_PERSONALITY: usize = 92;
#[cfg(target_arch = "aarch64")]
pub const SYS_PROCESS_MADVISE: usize = 440;
#[cfg(target_arch = "aarch64")]
pub const SYS_PROCESS_MRELEASE: usize = 448;
#[cfg(target_arch = "aarch64")]
pub const SYS_STAT: usize = 0; // Not available on aarch64 - use newfstatat instead
#[cfg(target_arch = "aarch64")]
pub const SYS_SEMTIMEDOP: usize = 192;
#[cfg(target_arch = "aarch64")]
pub const SYS_GETCPU: usize = 168;
#[cfg(target_arch = "aarch64")]
pub const SYS_CLOCK_ADJTIME: usize = 266;
#[cfg(target_arch = "aarch64")]
pub const SYS_ADJTIMEX: usize = 171;

// Mount/filesystem syscalls - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_MOUNT: usize = 165;
#[cfg(target_arch = "x86_64")]
pub const SYS_CLONE3: usize = 435;

// Mount/filesystem syscalls - aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_MOUNT: usize = 40;
#[cfg(target_arch = "aarch64")]
pub const SYS_CLONE3: usize = 435;

// Process VM syscalls - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_PROCESS_VM_READV: usize = 310;
#[cfg(target_arch = "x86_64")]
pub const SYS_PROCESS_VM_WRITEV: usize = 311;

// Process VM syscalls - aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_PROCESS_VM_READV: usize = 270;
#[cfg(target_arch = "aarch64")]
pub const SYS_PROCESS_VM_WRITEV: usize = 271;

// Additional syscalls - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_EPOLL_PWAIT2: usize = 441;
#[cfg(target_arch = "x86_64")]
pub const SYS_PTRACE: usize = 101;

// Additional syscalls - aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_EPOLL_PWAIT2: usize = 441;
#[cfg(target_arch = "aarch64")]
pub const SYS_PTRACE: usize = 117;

// New mount API (kernel 5.2+) - same numbers on both architectures
#[cfg(target_arch = "x86_64")]
pub const SYS_OPEN_TREE: usize = 428;
#[cfg(target_arch = "x86_64")]
pub const SYS_MOVE_MOUNT: usize = 429;
#[cfg(target_arch = "x86_64")]
pub const SYS_FSOPEN: usize = 430;
#[cfg(target_arch = "x86_64")]
pub const SYS_FSCONFIG: usize = 431;
#[cfg(target_arch = "x86_64")]
pub const SYS_FSMOUNT: usize = 432;
#[cfg(target_arch = "x86_64")]
pub const SYS_FSPICK: usize = 433;
#[cfg(target_arch = "x86_64")]
pub const SYS_MOUNT_SETATTR: usize = 442;
#[cfg(target_arch = "x86_64")]
pub const SYS_RT_SIGRETURN: usize = 15;

#[cfg(target_arch = "aarch64")]
pub const SYS_OPEN_TREE: usize = 428;
#[cfg(target_arch = "aarch64")]
pub const SYS_MOVE_MOUNT: usize = 429;
#[cfg(target_arch = "aarch64")]
pub const SYS_FSOPEN: usize = 430;
#[cfg(target_arch = "aarch64")]
pub const SYS_FSCONFIG: usize = 431;
#[cfg(target_arch = "aarch64")]
pub const SYS_FSMOUNT: usize = 432;
#[cfg(target_arch = "aarch64")]
pub const SYS_FSPICK: usize = 433;
#[cfg(target_arch = "aarch64")]
pub const SYS_MOUNT_SETATTR: usize = 442;
#[cfg(target_arch = "aarch64")]
pub const SYS_RT_SIGRETURN: usize = 139;

// Misc legacy/privileged syscalls - x86_64 only
#[cfg(target_arch = "x86_64")]
pub const SYS_GETTIMEOFDAY: usize = 96;
#[cfg(target_arch = "x86_64")]
pub const SYS_ARCH_PRCTL: usize = 158;
#[cfg(target_arch = "x86_64")]
pub const SYS_IOPL: usize = 172;
#[cfg(target_arch = "x86_64")]
pub const SYS_MODIFY_LDT: usize = 154;
#[cfg(target_arch = "x86_64")]
pub const SYS_USELIB: usize = 134;
// Still live in the kernel (fs/statfs.c); only glibc's header exposure was
// dropped in 2.28. Absent from the aarch64 generic syscall ABI.
#[cfg(target_arch = "x86_64")]
pub const SYS_USTAT: usize = 136;
#[cfg(target_arch = "x86_64")]
pub const SYS_FUTIMESAT: usize = 261;

// Kernel module syscalls - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_INIT_MODULE: usize = 175;
#[cfg(target_arch = "x86_64")]
pub const SYS_DELETE_MODULE: usize = 176;
#[cfg(target_arch = "x86_64")]
pub const SYS_FUTEX_WAITV: usize = 449;

// Kernel module syscalls - aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_INIT_MODULE: usize = 105;
#[cfg(target_arch = "aarch64")]
pub const SYS_DELETE_MODULE: usize = 106;
#[cfg(target_arch = "aarch64")]
pub const SYS_FUTEX_WAITV: usize = 449;

// Process credentials - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_SETFSUID: usize = 122;
#[cfg(target_arch = "x86_64")]
pub const SYS_SETFSGID: usize = 123;

// Process credentials - aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_SETFSUID: usize = 151;
#[cfg(target_arch = "aarch64")]
pub const SYS_SETFSGID: usize = 152;

// I/O permissions - x86_64 only
#[cfg(target_arch = "x86_64")]
pub const SYS_IOPERM: usize = 173;

// Kernel syslog - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_SYSLOG: usize = 103;

// Kernel syslog - aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_SYSLOG: usize = 116;

// Process times - x86_64
#[cfg(target_arch = "x86_64")]
pub const SYS_TIMES: usize = 100;
#[cfg(target_arch = "x86_64")]
pub const SYS_VHANGUP: usize = 153;

// Process times - aarch64
#[cfg(target_arch = "aarch64")]
pub const SYS_TIMES: usize = 153;
#[cfg(target_arch = "aarch64")]
pub const SYS_VHANGUP: usize = 58;

// Note: Linux has no `pidfd_getpid` syscall (nr 438 is `SYS_PIDFD_GETFD`,
// declared above). `sys_pidfd_getpid` reads `/proc/self/fdinfo/<pidfd>` via
// raw openat/read/close syscalls, matching glibc 2.39+.

// -------------------------------------------------------------------------
// Error handling
// -------------------------------------------------------------------------

/// Maximum errno value returned by Linux syscalls.
const MAX_ERRNO: usize = 4095;

/// Convert a raw syscall return value to `Result<usize, i32>`.
///
/// On x86_64 Linux, error returns are in the range `[-(MAX_ERRNO), -1]`
/// which in unsigned representation is `[usize::MAX - MAX_ERRNO + 1, usize::MAX]`.
#[inline]
pub fn syscall_result(ret: usize) -> Result<usize, i32> {
    if ret > usize::MAX - MAX_ERRNO {
        Err(-(ret as isize) as i32)
    } else {
        Ok(ret)
    }
}

// -------------------------------------------------------------------------
// Typed syscall wrappers
// -------------------------------------------------------------------------

/// `read(fd, buf, count)` — read from a file descriptor.
///
/// # Safety
///
/// `buf` must point to a writable region of at least `count` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_read(fd: i32, buf: *mut u8, count: usize) -> Result<usize, i32> {
    // SAFETY: caller guarantees buf validity and count bounds.
    let ret = unsafe { raw::syscall3(SYS_READ, fd as usize, buf as usize, count) };
    syscall_result(ret)
}

/// `write(fd, buf, count)` — write to a file descriptor.
///
/// # Safety
///
/// `buf` must point to a readable region of at least `count` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_write(fd: i32, buf: *const u8, count: usize) -> Result<usize, i32> {
    // SAFETY: caller guarantees buf validity and count bounds.
    let ret = unsafe { raw::syscall3(SYS_WRITE, fd as usize, buf as usize, count) };
    syscall_result(ret)
}

/// `open(pathname, flags, mode)` — open a file.
///
/// # Safety
///
/// `pathname` must be a valid null-terminated C string.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_open(pathname: *const u8, flags: i32, mode: u32) -> Result<i32, i32> {
    // SAFETY: caller guarantees pathname is a valid C string.
    let ret = unsafe { raw::syscall3(SYS_OPEN, pathname as usize, flags as usize, mode as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `openat(dirfd, pathname, flags, mode)` — open a file relative to a directory fd.
///
/// # Safety
///
/// `pathname` must be a valid null-terminated C string.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_openat(
    dirfd: i32,
    pathname: *const u8,
    flags: i32,
    mode: u32,
) -> Result<i32, i32> {
    // SAFETY: caller guarantees pathname is a valid C string.
    let ret = unsafe {
        raw::syscall4(
            SYS_OPENAT,
            dirfd as usize,
            pathname as usize,
            flags as usize,
            mode as usize,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

/// `openat2(dirfd, pathname, how, size)` — extended openat with a versioned `open_how`.
///
/// # Safety
///
/// `pathname` must be a valid null-terminated C string. `how` must point to at
/// least `size` readable bytes containing a kernel-compatible `open_how` block.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_openat2(
    dirfd: i32,
    pathname: *const u8,
    how: *const u8,
    size: usize,
) -> Result<i32, i32> {
    // SAFETY: caller guarantees pathname/how pointer validity and size bounds.
    let ret = unsafe {
        raw::syscall4(
            SYS_OPENAT2,
            dirfd as usize,
            pathname as usize,
            how as usize,
            size,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

/// `close(fd)` — close a file descriptor.
#[inline]
#[allow(unsafe_code)]
pub fn sys_close(fd: i32) -> Result<(), i32> {
    // SAFETY: close is safe to call on any fd value (bad fd just returns EBADF).
    let ret = unsafe { raw::syscall1(SYS_CLOSE, fd as usize) };
    syscall_result(ret).map(|_| ())
}

/// `fstat(fd, statbuf)` — get file status by file descriptor.
///
/// # Safety
///
/// `statbuf` must be a valid pointer to a `stat` structure.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_fstat(fd: i32, statbuf: *mut u8) -> Result<(), i32> {
    // SAFETY: caller guarantees statbuf validity.
    let ret = unsafe { raw::syscall2(SYS_FSTAT, fd as usize, statbuf as usize) };
    syscall_result(ret).map(|_| ())
}

/// `mmap(addr, length, prot, flags, fd, offset)` — map memory.
///
/// # Safety
///
/// The caller must ensure the mapping parameters are valid and that the
/// resulting memory region is used according to the requested protection.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_mmap(
    addr: *mut u8,
    length: usize,
    prot: i32,
    flags: i32,
    fd: i32,
    offset: i64,
) -> Result<*mut u8, i32> {
    // SAFETY: caller is responsible for mapping validity.
    let ret = unsafe {
        raw::syscall6(
            SYS_MMAP,
            addr as usize,
            length,
            prot as usize,
            flags as usize,
            fd as usize,
            offset as usize,
        )
    };
    syscall_result(ret).map(|v| v as *mut u8)
}

/// `munmap(addr, length)` — unmap memory.
///
/// # Safety
///
/// `addr` must be page-aligned and the range `[addr, addr+length)` must
/// be a valid mapped region.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_munmap(addr: *mut u8, length: usize) -> Result<(), i32> {
    // SAFETY: caller guarantees addr/length validity.
    let ret = unsafe { raw::syscall2(SYS_MUNMAP, addr as usize, length) };
    syscall_result(ret).map(|_| ())
}

/// `mprotect(addr, length, prot)` — set protection on a memory region.
///
/// # Safety
///
/// `addr` must be page-aligned and the range must be mapped.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_mprotect(addr: *mut u8, length: usize, prot: i32) -> Result<(), i32> {
    // SAFETY: caller guarantees addr/length validity.
    let ret = unsafe { raw::syscall3(SYS_MPROTECT, addr as usize, length, prot as usize) };
    syscall_result(ret).map(|_| ())
}

/// `mseal(addr, length, flags)` — seal a memory region against further
/// permission/munmap changes (Linux 6.10+, x86_64 syscall 462).
///
/// # Safety
///
/// `addr` must be page-aligned and the range must be mapped.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_mseal(addr: *mut u8, length: usize, flags: u32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall3(SYS_MSEAL, addr as usize, length, flags as usize) };
    syscall_result(ret).map(|_| ())
}

/// `rseq(*rseq, rseq_len, flags, sig)` — register or unregister a
/// per-thread restartable-sequence struct (Linux 4.18+, x86_64
/// syscall 334).
///
/// # Safety
///
/// `rseq_ptr` must point to writable storage of at least `rseq_len`
/// bytes describing a valid `struct rseq`.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_rseq(rseq_ptr: *mut u8, rseq_len: u32, flags: i32, sig: u32) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_RSEQ,
            rseq_ptr as usize,
            rseq_len as usize,
            flags as usize,
            sig as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `cachestat(fd, *cstat_range, *cstat, flags)` — query page cache
/// statistics for a file range (Linux 6.5+, syscall 451).
///
/// # Safety
///
/// `cstat_range` must point to a valid `struct cachestat_range`;
/// `cstat` must point to writable `struct cachestat` storage.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_cachestat(
    fd: u32,
    cstat_range: *const u8,
    cstat: *mut u8,
    flags: u32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_CACHESTAT,
            fd as usize,
            cstat_range as usize,
            cstat as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `mbind(addr, len, mode, nodemask, maxnode, flags)` — set NUMA
/// memory policy for a virtual memory range (Linux 2.6.7+, x86_64
/// syscall 237).
///
/// # Safety
///
/// `addr` must point to a memory region of at least `len` bytes.
/// `nodemask`, when non-NULL, must point to a node bitmap covering
/// at least `maxnode` bits.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_mbind(
    addr: *mut u8,
    len: usize,
    mode: i32,
    nodemask: *const usize,
    maxnode: usize,
    flags: u32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall6(
            SYS_MBIND,
            addr as usize,
            len,
            mode as usize,
            nodemask as usize,
            maxnode,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `migrate_pages(pid, maxnode, old_nodes, new_nodes)` — migrate all
/// pages of `pid` from `old_nodes` to `new_nodes` (Linux 2.6.16+,
/// x86_64 syscall 256). Returns the number of pages that could not
/// be migrated, or an errno on failure.
///
/// # Safety
///
/// `old_nodes` and `new_nodes`, when non-NULL, must each point to a
/// node bitmap covering at least `maxnode` bits.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_migrate_pages(
    pid: i32,
    maxnode: usize,
    old_nodes: *const usize,
    new_nodes: *const usize,
) -> Result<usize, i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_MIGRATE_PAGES,
            pid as usize,
            maxnode,
            old_nodes as usize,
            new_nodes as usize,
        )
    };
    syscall_result(ret)
}

/// `move_pages(pid, count, pages, nodes, status, flags)` — move
/// individual pages of `pid` to specific NUMA nodes (Linux 2.6.18+,
/// x86_64 syscall 279).
///
/// # Safety
///
/// `pages`, `nodes`, and `status`, when non-NULL, must each point to
/// arrays of `count` elements with the kernel's expected element
/// types.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_move_pages(
    pid: i32,
    count: usize,
    pages: *const *mut u8,
    nodes: *const i32,
    status: *mut i32,
    flags: i32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall6(
            SYS_MOVE_PAGES,
            pid as usize,
            count,
            pages as usize,
            nodes as usize,
            status as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `set_mempolicy_home_node(start, len, home_node, flags)` —
/// configure the preferred NUMA node for a virtual address range
/// (Linux 6.1+, x86_64 syscall 450).
///
/// # Safety
///
/// `start..start + len` must describe a valid mapped virtual address
/// range for the calling process.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_set_mempolicy_home_node(
    start: usize,
    len: usize,
    home_node: usize,
    flags: u32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_SET_MEMPOLICY_HOME_NODE,
            start,
            len,
            home_node,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `statmount(req, out, bufsize, flags)` — query a single mount by ID
/// (Linux 6.8+, syscall 457).
///
/// # Safety
///
/// `req` must point to a valid `struct mnt_id_req`; `out` must point
/// to writable storage of at least `bufsize` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_statmount(
    req: *const u8,
    out: *mut u8,
    bufsize: usize,
    flags: u32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_STATMOUNT,
            req as usize,
            out as usize,
            bufsize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `listmount(req, mnt_ids, count, flags)` — list child mount IDs of
/// a mount (Linux 6.8+, syscall 458). On success returns the number
/// of entries written to `mnt_ids`.
///
/// # Safety
///
/// `req` must point to a valid `struct mnt_id_req`; `mnt_ids` must
/// point to writable storage for at least `count` `u64` entries.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_listmount(
    req: *const u8,
    mnt_ids: *mut u64,
    count: usize,
    flags: u32,
) -> Result<usize, i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_LISTMOUNT,
            req as usize,
            mnt_ids as usize,
            count,
            flags as usize,
        )
    };
    syscall_result(ret)
}

/// `setxattrat(dirfd, path, at_flags, name, uargs, usize)` —
/// AT-relative extended-attribute setter (Linux 6.13+, syscall 463).
///
/// # Safety
///
/// `path` and `name` must be NUL-terminated C strings; `uargs` must
/// describe a valid `struct xattr_args`.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_setxattrat(
    dirfd: i32,
    path: *const u8,
    at_flags: u32,
    name: *const u8,
    uargs: *const u8,
    args_size: usize,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall6(
            SYS_SETXATTRAT,
            dirfd as usize,
            path as usize,
            at_flags as usize,
            name as usize,
            uargs as usize,
            args_size,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `getxattrat(dirfd, path, at_flags, name, uargs, usize)` —
/// AT-relative extended-attribute getter (Linux 6.13+, syscall 464).
///
/// # Safety
///
/// Same as [`sys_setxattrat`].
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_getxattrat(
    dirfd: i32,
    path: *const u8,
    at_flags: u32,
    name: *const u8,
    uargs: *mut u8,
    args_size: usize,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall6(
            SYS_GETXATTRAT,
            dirfd as usize,
            path as usize,
            at_flags as usize,
            name as usize,
            uargs as usize,
            args_size,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `listxattrat(dirfd, path, at_flags, list, size)` — AT-relative
/// extended-attribute name listing (Linux 6.13+, syscall 465).
/// Returns the byte length of the (possibly truncated) listing.
///
/// # Safety
///
/// `path` must be a NUL-terminated C string; `list`/`size` must
/// describe a writable buffer (NULL/0 is allowed for size-query
/// mode).
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_listxattrat(
    dirfd: i32,
    path: *const u8,
    at_flags: u32,
    list: *mut u8,
    size: usize,
) -> Result<usize, i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_LISTXATTRAT,
            dirfd as usize,
            path as usize,
            at_flags as usize,
            list as usize,
            size,
        )
    };
    syscall_result(ret)
}

/// `removexattrat(dirfd, path, at_flags, name)` — AT-relative
/// extended-attribute removal (Linux 6.13+, syscall 466).
///
/// # Safety
///
/// `path` and `name` must be NUL-terminated C strings.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_removexattrat(
    dirfd: i32,
    path: *const u8,
    at_flags: u32,
    name: *const u8,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_REMOVEXATTRAT,
            dirfd as usize,
            path as usize,
            at_flags as usize,
            name as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `finit_module(fd, param_values, flags)` — load a kernel module
/// from an open fd (Linux 3.8+, x86_64 syscall 313).
///
/// # Safety
///
/// `param_values`, when non-NULL, must be a NUL-terminated C string.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_finit_module(fd: i32, param_values: *const u8, flags: i32) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall3(
            SYS_FINIT_MODULE,
            fd as usize,
            param_values as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `quotactl_fd(fd, cmd, id, addr)` — quota control by open fd
/// (Linux 5.14+, x86_64 syscall 443).
///
/// # Safety
///
/// `addr` is interpreted per `cmd`; when non-NULL it must point to
/// storage matching the cmd's expected struct.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_quotactl_fd(fd: u32, cmd: i32, id: u32, addr: *mut u8) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_QUOTACTL_FD,
            fd as usize,
            cmd as usize,
            id as usize,
            addr as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `bpf(cmd, attr, size)` — BPF subsystem control (Linux 3.18+).
///
/// # Safety
///
/// `attr`, when `size > 0`, must point to a `union bpf_attr` of the
/// shape required by `cmd`.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_bpf(cmd: i32, attr: *mut u8, size: u32) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall3(SYS_BPF, cmd as usize, attr as usize, size as usize) };
    syscall_result(ret).map(|n| n as i32)
}

/// `kexec_load(entry, nr_segments, segments, flags)` — load a kernel
/// image for a future `reboot(LINUX_REBOOT_CMD_KEXEC)` (Linux 2.6.13+).
///
/// # Safety
///
/// `segments`, when `nr_segments > 0`, must point to an array of
/// `nr_segments` `struct kexec_segment` entries.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_kexec_load(
    entry: usize,
    nr_segments: usize,
    segments: *const u8,
    flags: usize,
) -> Result<(), i32> {
    let ret =
        unsafe { raw::syscall4(SYS_KEXEC_LOAD, entry, nr_segments, segments as usize, flags) };
    syscall_result(ret).map(|_| ())
}

/// `kexec_file_load(kernel_fd, initrd_fd, cmdline_len, cmdline, flags)`
/// — load a kernel image from open fds (Linux 3.17+).
///
/// # Safety
///
/// `cmdline`, when `cmdline_len > 0`, must point to at least
/// `cmdline_len` readable bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_kexec_file_load(
    kernel_fd: i32,
    initrd_fd: i32,
    cmdline_len: usize,
    cmdline: *const u8,
    flags: usize,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_KEXEC_FILE_LOAD,
            kernel_fd as usize,
            initrd_fd as usize,
            cmdline_len,
            cmdline as usize,
            flags,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `set_robust_list(head, len)` — register a per-thread robust futex
/// list head (Linux 2.6.17+).
///
/// # Safety
///
/// `head`, when non-NULL, must point to a valid
/// `struct robust_list_head` of `len` bytes that lives until the
/// thread exits.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_set_robust_list(head: *mut u8, len: usize) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_SET_ROBUST_LIST, head as usize, len) };
    syscall_result(ret).map(|_| ())
}

/// `get_robust_list(pid, head_ptr, len_ptr)` — read the robust-futex
/// list head + length previously registered for `pid`.
///
/// # Safety
///
/// `head_ptr` and `len_ptr` must point to writable storage.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_get_robust_list(
    pid: i32,
    head_ptr: *mut *mut u8,
    len_ptr: *mut usize,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall3(
            SYS_GET_ROBUST_LIST,
            pid as usize,
            head_ptr as usize,
            len_ptr as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `lsm_get_self_attr(attr_id, ctx, size, flags)` — read an LSM
/// attribute for the calling thread (Linux 6.8+, syscall 459).
///
/// # Safety
///
/// `size` must point to writable `u32` storage; `ctx`, when
/// non-NULL, must point to at least `*size` writable bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_lsm_get_self_attr(
    attr_id: u32,
    ctx: *mut u8,
    size: *mut u32,
    flags: u32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_LSM_GET_SELF_ATTR,
            attr_id as usize,
            ctx as usize,
            size as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `lsm_set_self_attr(attr_id, ctx, size, flags)` — write an LSM
/// attribute for the calling thread (Linux 6.8+, syscall 460).
///
/// # Safety
///
/// `ctx` must point to at least `size` readable bytes describing the
/// LSM-specific attribute payload.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_lsm_set_self_attr(
    attr_id: u32,
    ctx: *const u8,
    size: u32,
    flags: u32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_LSM_SET_SELF_ATTR,
            attr_id as usize,
            ctx as usize,
            size as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `lsm_list_modules(ids, size, flags)` — enumerate LSM module IDs
/// (Linux 6.8+, syscall 461).
///
/// # Safety
///
/// `size` must point to writable `u32` storage; `ids`, when
/// non-NULL, must point to at least `*size` writable bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_lsm_list_modules(ids: *mut u64, size: *mut u32, flags: u32) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall3(
            SYS_LSM_LIST_MODULES,
            ids as usize,
            size as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `io_pgetevents(ctx_id, min_nr, nr, events, timeout, sig)` —
/// `io_getevents` with a sigmask (Linux 4.18+, x86_64 syscall 333).
///
/// # Safety
///
/// `events`, when `nr > 0`, must point to writable storage for `nr`
/// `struct io_event` entries.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_io_pgetevents(
    ctx_id: usize,
    min_nr: isize,
    nr: isize,
    events: *mut u8,
    timeout: *const u8,
    sig: *const u8,
) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall6(
            SYS_IO_PGETEVENTS,
            ctx_id,
            min_nr as usize,
            nr as usize,
            events as usize,
            timeout as usize,
            sig as usize,
        )
    };
    syscall_result(ret).map(|n| n as i32)
}

/// `futex_wake(uaddr, mask, nr, flags)` — Linux 6.7+ futex2 wake
/// (syscall 454). Returns the number of waiters woken.
///
/// # Safety
///
/// `uaddr` must point to a valid aligned futex word.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_futex_wake(uaddr: *mut u8, mask: usize, nr: i32, flags: u32) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_FUTEX_WAKE,
            uaddr as usize,
            mask,
            nr as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|n| n as i32)
}

/// `futex_wait(uaddr, val, mask, flags, timeout, clockid)` — Linux
/// 6.7+ futex2 wait (syscall 455).
///
/// # Safety
///
/// `uaddr` must point to a valid aligned futex word; `timeout`,
/// when non-NULL, must point to a `struct __kernel_timespec`.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_futex_wait(
    uaddr: *mut u8,
    val: usize,
    mask: usize,
    flags: u32,
    timeout: *const u8,
    clockid: i32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall6(
            SYS_FUTEX_WAIT,
            uaddr as usize,
            val,
            mask,
            flags as usize,
            timeout as usize,
            clockid as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `futex_requeue(waiters, flags, nr_wake, nr_requeue)` — Linux 6.7+
/// futex2 requeue (syscall 456).
///
/// # Safety
///
/// `waiters` must point to a 2-element array of `struct futex_waitv`.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_futex_requeue(
    waiters: *const u8,
    flags: u32,
    nr_wake: i32,
    nr_requeue: i32,
) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_FUTEX_REQUEUE,
            waiters as usize,
            flags as usize,
            nr_wake as usize,
            nr_requeue as usize,
        )
    };
    syscall_result(ret).map(|n| n as i32)
}

/// `map_shadow_stack(addr, size, flags)` — allocate a CET shadow
/// stack (Linux 6.6+, x86_64 syscall 453).
///
/// # Safety
///
/// `addr` may be NULL or page-aligned; the kernel chooses an address
/// otherwise.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_map_shadow_stack(addr: usize, size: usize, flags: u32) -> Result<usize, i32> {
    let ret = unsafe { raw::syscall3(SYS_MAP_SHADOW_STACK, addr, size, flags as usize) };
    syscall_result(ret)
}

/// `open_tree_attr(dirfd, path, flags, attr, size)` — `open_tree`
/// variant that sets a `struct mount_attr` in one syscall (Linux
/// 6.15+, syscall 467).
///
/// # Safety
///
/// `path` must be a NUL-terminated C string; `attr` must point to a
/// valid `struct mount_attr` of `size` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_open_tree_attr(
    dirfd: i32,
    path: *const u8,
    flags: u32,
    attr: *mut u8,
    size: usize,
) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_OPEN_TREE_ATTR,
            dirfd as usize,
            path as usize,
            flags as usize,
            attr as usize,
            size,
        )
    };
    syscall_result(ret).map(|n| n as i32)
}

/// `file_getattr(dirfd, path, uattr, size, at_flags)` — uniform get
/// for file attributes (Linux 6.16+, syscall 468).
///
/// # Safety
///
/// `path` must be a NUL-terminated C string; `uattr` must point to
/// writable storage of at least `size` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_file_getattr(
    dirfd: i32,
    path: *const u8,
    uattr: *mut u8,
    size: usize,
    at_flags: u32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_FILE_GETATTR,
            dirfd as usize,
            path as usize,
            uattr as usize,
            size,
            at_flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `file_setattr(dirfd, path, uattr, size, at_flags)` — uniform set
/// for file attributes (Linux 6.16+, syscall 469).
///
/// # Safety
///
/// Same as [`sys_file_getattr`].
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_file_setattr(
    dirfd: i32,
    path: *const u8,
    uattr: *const u8,
    size: usize,
    at_flags: u32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_FILE_SETATTR,
            dirfd as usize,
            path as usize,
            uattr as usize,
            size,
            at_flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `futex(uaddr, futex_op, val, timeout, uaddr2, val3)` — fast userspace mutex.
///
/// # Safety
///
/// `uaddr` must point to a valid aligned `u32`. Other pointer arguments
/// depend on the specific futex operation.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_futex(
    uaddr: *const u32,
    futex_op: i32,
    val: u32,
    timeout: usize,
    uaddr2: usize,
    val3: u32,
) -> Result<isize, i32> {
    // SAFETY: caller guarantees uaddr validity and op-specific invariants.
    let ret = unsafe {
        raw::syscall6(
            SYS_FUTEX,
            uaddr as usize,
            futex_op as usize,
            val as usize,
            timeout,
            uaddr2,
            val3 as usize,
        )
    };
    syscall_result(ret).map(|v| v as isize)
}

/// Wake private futex waiters using an integer address as a lookup key.
///
/// This restricted operation neither reads nor writes the userspace word.
/// Linux's private-key path uses the address and the current address space,
/// without requiring the mapping to remain present. It is therefore suitable
/// after releasing ownership to a waiter that may immediately unmap its word.
/// The kernel validates address range/alignment and reports errors normally.
/// Reuse of the address may cause a spurious wake; waiters must recheck their
/// predicate, as with any futex wake.
///
/// Kernel contract: `get_futex_key`'s private branch in
/// <https://github.com/torvalds/linux/blob/v6.12/kernel/futex/core.c> and
/// `futex_wake` in <https://github.com/torvalds/linux/blob/v6.12/kernel/futex/waitwake.c>.
#[inline]
#[allow(unsafe_code)]
pub fn sys_futex_wake_private(address: usize, count: u32) -> Result<isize, i32> {
    // SAFETY: FUTEX_WAKE_PRIVATE uses only an address key, never a userspace
    // load/store. Do not generalize this wrapper to any other futex operation.
    let ret = unsafe { raw::syscall6(SYS_FUTEX, address, 0x81, count as usize, 0, 0, 0) };
    syscall_result(ret).map(|value| value as isize)
}

/// `futex(FUTEX_WAIT_BITSET)` — wait while `*uaddr == expected` and the wait bitset matches.
///
/// # Safety
///
/// `uaddr` must point to a valid aligned `u32`. `timeout` may be null or must
/// point to a valid `timespec`.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_futex_wait_bitset(
    uaddr: *const u32,
    expected: u32,
    timeout: *const Timespec,
    bitset: u32,
) -> Result<(), i32> {
    unsafe {
        sys_futex(
            uaddr,
            FUTEX_WAIT_BITSET,
            expected,
            timeout as usize,
            0,
            bitset,
        )
    }
    .map(|_| ())
}

/// `futex_waitv(waiters, nr_futexes, flags, timeout, clockid)` — wait on multiple futexes.
///
/// # Safety
///
/// `waiters` must be null or point to an array of `nr_futexes` valid `FutexWaitV`
/// entries. `timeout` may be null or a valid timespec pointer.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_futex_waitv(
    waiters: *const FutexWaitV,
    nr_futexes: u32,
    flags: u32,
    timeout: *const u8,
    clockid: i32,
) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_FUTEX_WAITV,
            waiters as usize,
            nr_futexes as usize,
            flags as usize,
            timeout as usize,
            clockid as usize,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

/// `exit_group(status)` — terminate all threads in the process.
#[inline]
#[allow(unsafe_code)]
pub fn sys_exit_group(status: i32) -> ! {
    // SAFETY: exit_group never returns.
    unsafe { raw::syscall1(SYS_EXIT_GROUP, status as usize) };
    // Unreachable, but satisfy the type system.
    loop {
        core::hint::spin_loop();
    }
}

/// `getpid()` — get process ID.
#[inline]
#[allow(unsafe_code)]
pub fn sys_getpid() -> i32 {
    // SAFETY: getpid has no preconditions.
    let ret = unsafe { raw::syscall0(SYS_GETPID) };
    ret as i32
}

/// `geteuid()` — get effective user ID.
#[inline]
#[allow(unsafe_code)]
pub fn sys_geteuid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    let ret = unsafe { raw::syscall0(SYS_GETEUID) };
    ret as u32
}

/// `pipe2(pipefd, flags)` — create a pipe with flags.
///
/// # Safety
///
/// `pipefd` must point to a writable `[i32; 2]`.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_pipe2(pipefd: *mut i32, flags: i32) -> Result<(), i32> {
    // SAFETY: caller guarantees pipefd points to valid [i32; 2].
    let ret = unsafe { raw::syscall2(SYS_PIPE2, pipefd as usize, flags as usize) };
    syscall_result(ret).map(|_| ())
}

/// `dup(oldfd)` — duplicate a file descriptor.
#[inline]
#[allow(unsafe_code)]
pub fn sys_dup(oldfd: i32) -> Result<i32, i32> {
    // SAFETY: dup is safe on any fd (bad fd returns EBADF).
    let ret = unsafe { raw::syscall1(SYS_DUP, oldfd as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `ioctl(fd, request, arg)` — device control.
///
/// # Safety
///
/// The `arg` interpretation depends on the specific `request`.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_ioctl(fd: i32, request: usize, arg: usize) -> Result<i32, i32> {
    // SAFETY: caller guarantees request/arg validity.
    let ret = unsafe { raw::syscall3(SYS_IOCTL, fd as usize, request, arg) };
    syscall_result(ret).map(|v| v as i32)
}

/// `lseek(fd, offset, whence)` — reposition read/write file offset.
#[inline]
#[allow(unsafe_code)]
pub fn sys_lseek(fd: i32, offset: i64, whence: i32) -> Result<i64, i32> {
    // SAFETY: lseek is safe on any fd (bad fd returns EBADF).
    let ret = unsafe { raw::syscall3(SYS_LSEEK, fd as usize, offset as usize, whence as usize) };
    syscall_result(ret).map(|v| v as i64)
}

/// `fsync(fd)` — synchronize a file's in-core state with storage device.
#[inline]
#[allow(unsafe_code)]
pub fn sys_fsync(fd: i32) -> Result<(), i32> {
    // SAFETY: fsync is safe on any fd.
    let ret = unsafe { raw::syscall1(SYS_FSYNC, fd as usize) };
    syscall_result(ret).map(|_| ())
}

/// `getdents64(fd, dirp, count)` — get directory entries.
///
/// # Safety
///
/// `dirp` must point to a writable buffer of at least `count` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_getdents64(fd: i32, dirp: *mut u8, count: usize) -> Result<usize, i32> {
    // SAFETY: caller guarantees dirp/count validity.
    let ret = unsafe { raw::syscall3(SYS_GETDENTS64, fd as usize, dirp as usize, count) };
    syscall_result(ret)
}

/// `fcntl(fd, cmd, arg)` — file control.
///
/// # Safety
///
/// The `arg` interpretation depends on the specific `cmd`.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_fcntl(fd: i32, cmd: i32, arg: usize) -> Result<i32, i32> {
    // SAFETY: caller guarantees cmd/arg validity.
    let ret = unsafe { raw::syscall3(SYS_FCNTL, fd as usize, cmd as usize, arg) };
    syscall_result(ret).map(|v| v as i32)
}

/// `fdatasync(fd)` — synchronize a file's data (not metadata) with storage.
#[inline]
#[allow(unsafe_code)]
pub fn sys_fdatasync(fd: i32) -> Result<(), i32> {
    // SAFETY: fdatasync is safe on any fd.
    let ret = unsafe { raw::syscall1(SYS_FDATASYNC, fd as usize) };
    syscall_result(ret).map(|_| ())
}

/// `fallocate(fd, mode, offset, len)` — manipulate file space.
#[inline]
#[allow(unsafe_code)]
pub fn sys_fallocate(fd: i32, mode: i32, offset: i64, len: i64) -> Result<(), i32> {
    // SAFETY: kernel validates fd/mode/ranges; invalid inputs return errno.
    let ret = unsafe {
        raw::syscall4(
            SYS_FALLOCATE,
            fd as usize,
            mode as usize,
            offset as usize,
            len as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `dup2(oldfd, newfd)` — duplicate a file descriptor to a specific fd.
#[inline]
#[allow(unsafe_code)]
pub fn sys_dup2(oldfd: i32, newfd: i32) -> Result<i32, i32> {
    // SAFETY: dup2/dup3 are safe on any fd values (bad fd returns EBADF).
    #[cfg(target_arch = "x86_64")]
    let ret = unsafe { raw::syscall2(SYS_DUP2, oldfd as usize, newfd as usize) };
    #[cfg(target_arch = "aarch64")]
    let ret = unsafe { raw::syscall3(SYS_DUP3, oldfd as usize, newfd as usize, 0) };
    syscall_result(ret).map(|v| v as i32)
}

/// `msync(addr, length, flags)` — synchronize a file with a memory map.
///
/// # Safety
///
/// `addr` must be page-aligned and the range must be mapped.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_msync(addr: *mut u8, length: usize, flags: i32) -> Result<(), i32> {
    // SAFETY: caller guarantees addr/length validity.
    let ret = unsafe { raw::syscall3(SYS_MSYNC, addr as usize, length, flags as usize) };
    syscall_result(ret).map(|_| ())
}

/// `madvise(addr, length, advice)` — advise kernel about memory usage.
///
/// # Safety
///
/// `addr` must be page-aligned and the range must be mapped.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_madvise(addr: *mut u8, length: usize, advice: i32) -> Result<(), i32> {
    // SAFETY: caller guarantees addr/length validity.
    let ret = unsafe { raw::syscall3(SYS_MADVISE, addr as usize, length, advice as usize) };
    syscall_result(ret).map(|_| ())
}

/// `gettid()` — get the caller's thread ID (kernel TID).
#[inline]
#[allow(unsafe_code)]
pub fn sys_gettid() -> i32 {
    // SAFETY: gettid has no preconditions.
    let ret = unsafe { raw::syscall0(SYS_GETTID) };
    ret as i32
}

/// `set_tid_address(tidptr)` — set the clear_child_tid address for the calling thread.
///
/// Passing NULL (0) disables the kernel's CLONE_CHILD_CLEARTID behavior, preventing
/// the kernel from writing to the TID address on thread exit.
#[inline]
#[allow(unsafe_code)]
pub fn sys_set_tid_address(tidptr: usize) -> i32 {
    // SAFETY: set_tid_address accepts any address (including NULL).
    let ret = unsafe { raw::syscall1(SYS_SET_TID_ADDRESS, tidptr) };
    ret as i32
}

/// `exit(status)` — terminate the calling thread (not the entire process).
///
/// Unlike `exit_group`, this only terminates the calling thread.
#[inline]
#[allow(unsafe_code)]
pub fn sys_exit_thread(status: i32) -> ! {
    // SAFETY: SYS_EXIT terminates only the calling thread.
    unsafe { raw::syscall1(SYS_EXIT, status as usize) };
    loop {
        core::hint::spin_loop();
    }
}

/// Create a child via `clone` syscall with a callback trampoline.
///
/// The child stack must be pre-populated:
/// - `[child_sp + 0]`: function pointer (`unsafe extern "C" fn(usize) -> usize`)
/// - `[child_sp + 8]`: argument to pass as first parameter to the function
///
/// After clone, the child will:
/// 1. Pop the function pointer from the stack
/// 2. Pop the argument and pass it in the first C ABI argument register
/// 3. Call the function
/// 4. Use the return value as the thread exit status
///
/// The parent receives the child's TID (or a negative errno).
///
/// # Safety
///
/// - `child_sp` must point to a properly prepared child stack as described above.
/// - The stack region must be valid and have sufficient space.
/// - `parent_tid` and `child_tid` must be valid pointers if the corresponding
///   `CLONE_PARENT_SETTID` / `CLONE_CHILD_CLEARTID` flags are set.
/// - The function pointer at `[child_sp]` must use the C ABI, accept one
///   pointer-sized argument, and return an integer. Both the native thread's
///   `usize` callback and GNU clone's `int (*)(void *)` callback are supported:
///   the raw exit syscall consumes only the low 32 bits of the result.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_clone_thread(
    flags: usize,
    child_sp: usize,
    parent_tid: *mut i32,
    child_tid: *mut i32,
    tls: usize,
) -> Result<i32, i32> {
    // SAFETY: caller guarantees child_sp, parent_tid, child_tid validity
    // and proper stack setup. The inline asm handles parent vs child paths.
    let ret = unsafe {
        raw::clone_thread_asm(
            flags,
            child_sp,
            parent_tid as usize,
            child_tid as usize,
            tls,
        )
    };
    // Negative returns (in unsigned two's complement) indicate -errno.
    let signed = ret as isize;
    if signed < 0 {
        Err((-signed) as i32)
    } else {
        Ok(signed as i32)
    }
}

/// `pread64(fd, buf, count, offset)` — read from a file descriptor at a given offset.
///
/// # Safety
///
/// `buf` must point to a writable region of at least `count` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_pread64(fd: i32, buf: *mut u8, count: usize, offset: i64) -> Result<usize, i32> {
    // SAFETY: caller guarantees buf validity and count bounds.
    let ret = unsafe {
        raw::syscall4(
            SYS_PREAD64,
            fd as usize,
            buf as usize,
            count,
            offset as usize,
        )
    };
    syscall_result(ret)
}

/// `pwrite64(fd, buf, count, offset)` — write to a file descriptor at a given offset.
///
/// # Safety
///
/// `buf` must point to a readable region of at least `count` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_pwrite64(
    fd: i32,
    buf: *const u8,
    count: usize,
    offset: i64,
) -> Result<usize, i32> {
    // SAFETY: caller guarantees buf validity and count bounds.
    let ret = unsafe {
        raw::syscall4(
            SYS_PWRITE64,
            fd as usize,
            buf as usize,
            count,
            offset as usize,
        )
    };
    syscall_result(ret)
}

/// `socket(domain, type, protocol)` — create an endpoint for communication.
///
/// Returns the file descriptor on success, or negative errno on failure.
#[inline]
#[allow(unsafe_code)]
pub fn sys_socket(domain: i32, socket_type: i32, protocol: i32) -> Result<i32, i32> {
    // SAFETY: socket syscall is safe to call with any arguments.
    let ret = unsafe {
        raw::syscall3(
            SYS_SOCKET,
            domain as usize,
            socket_type as usize,
            protocol as usize,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

/// `bind(sockfd, addr, addrlen)` — bind a name to a socket.
///
/// # Safety
///
/// `addr` must be a valid pointer to a sockaddr structure of size `addrlen`.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_bind(sockfd: i32, addr: *const u8, addrlen: u32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall3(SYS_BIND, sockfd as usize, addr as usize, addrlen as usize) };
    syscall_result(ret).map(|_| ())
}

/// `listen(sockfd, backlog)` — listen for connections on a socket.
#[inline]
#[allow(unsafe_code)]
pub fn sys_listen(sockfd: i32, backlog: i32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_LISTEN, sockfd as usize, backlog as usize) };
    syscall_result(ret).map(|_| ())
}

/// `accept(sockfd, addr, addrlen)` — accept a connection on a socket.
///
/// # Safety
///
/// `addr` and `addrlen` must be valid pointers or null.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_accept(sockfd: i32, addr: *mut u8, addrlen: *mut u32) -> Result<i32, i32> {
    let ret =
        unsafe { raw::syscall3(SYS_ACCEPT, sockfd as usize, addr as usize, addrlen as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `accept4(sockfd, addr, addrlen, flags)` — accept a connection with flags.
///
/// # Safety
///
/// `addr` and `addrlen` must be valid pointers or null.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_accept4(
    sockfd: i32,
    addr: *mut u8,
    addrlen: *mut u32,
    flags: i32,
) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_ACCEPT4,
            sockfd as usize,
            addr as usize,
            addrlen as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

/// `connect(sockfd, addr, addrlen)` — initiate a connection on a socket.
///
/// # Safety
///
/// `addr` must be a valid pointer to a sockaddr structure of size `addrlen`.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_connect(sockfd: i32, addr: *const u8, addrlen: u32) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall3(
            SYS_CONNECT,
            sockfd as usize,
            addr as usize,
            addrlen as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `shutdown(sockfd, how)` — shut down part of a full-duplex connection.
#[inline]
#[allow(unsafe_code)]
pub fn sys_shutdown(sockfd: i32, how: i32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_SHUTDOWN, sockfd as usize, how as usize) };
    syscall_result(ret).map(|_| ())
}

/// `getsockopt(sockfd, level, optname, optval, optlen)` — get socket options.
///
/// # Safety
///
/// `optval` and `optlen` must be valid pointers.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_getsockopt(
    sockfd: i32,
    level: i32,
    optname: i32,
    optval: *mut u8,
    optlen: *mut u32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_GETSOCKOPT,
            sockfd as usize,
            level as usize,
            optname as usize,
            optval as usize,
            optlen as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `getpeername(sockfd, addr, addrlen)` — get name of connected peer socket.
///
/// # Safety
///
/// `addr` and `addrlen` must be valid pointers.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_getpeername(sockfd: i32, addr: *mut u8, addrlen: *mut u32) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall3(
            SYS_GETPEERNAME,
            sockfd as usize,
            addr as usize,
            addrlen as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `getsockname(sockfd, addr, addrlen)` — get socket name.
///
/// # Safety
///
/// `addr` and `addrlen` must be valid pointers.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_getsockname(sockfd: i32, addr: *mut u8, addrlen: *mut u32) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall3(
            SYS_GETSOCKNAME,
            sockfd as usize,
            addr as usize,
            addrlen as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `socketpair(domain, type, protocol, sv)` — create a pair of connected sockets.
///
/// # Safety
///
/// `sv` must be a valid pointer to an array of two i32.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_socketpair(
    domain: i32,
    socket_type: i32,
    protocol: i32,
    sv: *mut i32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_SOCKETPAIR,
            domain as usize,
            socket_type as usize,
            protocol as usize,
            sv as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `sendmsg(sockfd, msg, flags)` — send a message on a socket.
///
/// # Safety
///
/// `msg` must be a valid pointer to a msghdr structure.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_sendmsg(sockfd: i32, msg: *const u8, flags: i32) -> Result<isize, i32> {
    let ret = unsafe { raw::syscall3(SYS_SENDMSG, sockfd as usize, msg as usize, flags as usize) };
    syscall_result(ret).map(|v| v as isize)
}

/// `recvmsg(sockfd, msg, flags)` — receive a message from a socket.
///
/// # Safety
///
/// `msg` must be a valid pointer to a msghdr structure.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_recvmsg(sockfd: i32, msg: *mut u8, flags: i32) -> Result<isize, i32> {
    let ret = unsafe { raw::syscall3(SYS_RECVMSG, sockfd as usize, msg as usize, flags as usize) };
    syscall_result(ret).map(|v| v as isize)
}

/// `prlimit64(pid, resource, new_limit, old_limit)` — get/set resource limits.
///
/// # Safety
///
/// `new_limit` and `old_limit` must be valid pointers if non-null.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_prlimit64(
    pid: i32,
    resource: u32,
    new_limit: *const u8,
    old_limit: *mut u8,
) -> Result<(), i32> {
    // SAFETY: caller guarantees pointer validity.
    let ret = unsafe {
        raw::syscall4(
            SYS_PRLIMIT64,
            pid as usize,
            resource as usize,
            new_limit as usize,
            old_limit as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `sched_yield()` — yield the processor.
#[inline]
#[allow(unsafe_code)]
pub fn sys_sched_yield() {
    // SAFETY: sched_yield is always safe to call.
    unsafe { raw::syscall0(SYS_SCHED_YIELD) };
}

/// `nanosleep(req, rem)` — high-resolution sleep.
///
/// # Safety
///
/// `req` must be a valid pointer to a timespec. `rem` may be null or valid.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_nanosleep(req: *const u8, rem: *mut u8) -> Result<(), i32> {
    // SAFETY: caller guarantees pointer validity.
    let ret = unsafe { raw::syscall2(SYS_NANOSLEEP, req as usize, rem as usize) };
    syscall_result(ret).map(|_| ())
}

/// `clock_gettime(clock_id, tp)` — get time of specified clock.
///
/// # Safety
///
/// `tp` must be a valid pointer to a timespec.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_clock_gettime(clock_id: i32, tp: *mut u8) -> Result<(), i32> {
    // SAFETY: caller guarantees tp pointer validity.
    let ret = unsafe { raw::syscall2(SYS_CLOCK_GETTIME, clock_id as usize, tp as usize) };
    syscall_result(ret).map(|_| ())
}

/// `clock_settime(clock_id, tp)` — set time of specified clock.
///
/// # Safety
///
/// `tp` must be a valid pointer to a timespec.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_clock_settime(clock_id: i32, tp: *const u8) -> Result<(), i32> {
    // SAFETY: caller guarantees tp pointer validity.
    let ret = unsafe { raw::syscall2(SYS_CLOCK_SETTIME, clock_id as usize, tp as usize) };
    syscall_result(ret).map(|_| ())
}

/// `settimeofday(tv, tz)` — set wall-clock time and timezone parameters.
///
/// # Safety
///
/// `tv` and `tz` may be null, or valid pointers to the corresponding structs.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_settimeofday(tv: *const u8, tz: *const u8) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_SETTIMEOFDAY, tv as usize, tz as usize) };
    syscall_result(ret).map(|_| ())
}

/// `clock_getres(clock_id, res)` — get resolution of specified clock.
///
/// # Safety
///
/// `res` may be null, or a valid pointer to a timespec.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_clock_getres(clock_id: i32, res: *mut u8) -> Result<(), i32> {
    // SAFETY: caller guarantees res pointer validity if non-null.
    let ret = unsafe { raw::syscall2(SYS_CLOCK_GETRES, clock_id as usize, res as usize) };
    syscall_result(ret).map(|_| ())
}

/// `clock_nanosleep(clock_id, flags, req, rem)` — high-resolution sleep on specified clock.
///
/// # Safety
///
/// `req` must be a valid pointer to a timespec. `rem` may be null or valid.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_clock_nanosleep(
    clock_id: i32,
    flags: i32,
    req: *const u8,
    rem: *mut u8,
) -> Result<(), i32> {
    // SAFETY: caller guarantees pointer validity.
    let ret = unsafe {
        raw::syscall4(
            SYS_CLOCK_NANOSLEEP,
            clock_id as usize,
            flags as usize,
            req as usize,
            rem as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// Typed `clock_nanosleep` helper over Linux `timespec`.
///
/// # Safety
///
/// `rem` may be null or must point to writable `Timespec` storage.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_clock_nanosleep_spec(
    clock_id: i32,
    flags: i32,
    req: &Timespec,
    rem: *mut Timespec,
) -> Result<(), i32> {
    unsafe {
        sys_clock_nanosleep(
            clock_id,
            flags,
            (req as *const Timespec).cast::<u8>(),
            rem.cast::<u8>(),
        )
    }
}

/// `sendto(fd, buf, len, flags, dest_addr, addrlen)` — send a message on a socket.
///
/// # Safety
///
/// `buf` must be a valid readable buffer of at least `len` bytes.
/// `dest_addr` must be a valid pointer if `addrlen > 0`.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_sendto(
    fd: i32,
    buf: *const u8,
    len: usize,
    flags: i32,
    dest_addr: *const u8,
    addrlen: usize,
) -> Result<isize, i32> {
    // SAFETY: caller guarantees buffer and address validity.
    let ret = unsafe {
        raw::syscall6(
            SYS_SENDTO,
            fd as usize,
            buf as usize,
            len,
            flags as usize,
            dest_addr as usize,
            addrlen,
        )
    };
    syscall_result(ret).map(|v| v as isize)
}

/// `recvfrom(fd, buf, len, flags, src_addr, addrlen)` — receive a message from a socket.
///
/// # Safety
///
/// `buf` must be a valid writable buffer of at least `len` bytes.
/// `src_addr` and `addrlen` may be null, or must be valid pointers.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_recvfrom(
    fd: i32,
    buf: *mut u8,
    len: usize,
    flags: i32,
    src_addr: *mut u8,
    addrlen: *mut u32,
) -> Result<isize, i32> {
    // SAFETY: caller guarantees buffer validity.
    let ret = unsafe {
        raw::syscall6(
            SYS_RECVFROM,
            fd as usize,
            buf as usize,
            len,
            flags as usize,
            src_addr as usize,
            addrlen as usize,
        )
    };
    syscall_result(ret).map(|v| v as isize)
}

/// `setsockopt(fd, level, optname, optval, optlen)` — set socket options.
///
/// # Safety
///
/// `optval` must be a valid readable pointer of at least `optlen` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_setsockopt(
    fd: i32,
    level: i32,
    optname: i32,
    optval: *const u8,
    optlen: usize,
) -> Result<(), i32> {
    // SAFETY: caller guarantees optval validity.
    let ret = unsafe {
        raw::syscall5(
            SYS_SETSOCKOPT,
            fd as usize,
            level as usize,
            optname as usize,
            optval as usize,
            optlen,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `dup3(oldfd, newfd, flags)` — duplicate a file descriptor with flags.
#[inline]
#[allow(unsafe_code)]
pub fn sys_dup3(oldfd: i32, newfd: i32, flags: i32) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall3(SYS_DUP3, oldfd as usize, newfd as usize, flags as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `readv(fd, iov, iovcnt)` — read data into multiple buffers.
///
/// # Safety
/// `iov` must point to a valid array of `iovcnt` iovec structures.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_readv(fd: i32, iov: *const u8, iovcnt: i32) -> Result<isize, i32> {
    let ret = unsafe { raw::syscall3(SYS_READV, fd as usize, iov as usize, iovcnt as usize) };
    syscall_result(ret).map(|v| v as isize)
}

/// `writev(fd, iov, iovcnt)` — write data from multiple buffers.
///
/// # Safety
/// `iov` must point to a valid array of `iovcnt` iovec structures.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_writev(fd: i32, iov: *const u8, iovcnt: i32) -> Result<isize, i32> {
    let ret = unsafe { raw::syscall3(SYS_WRITEV, fd as usize, iov as usize, iovcnt as usize) };
    syscall_result(ret).map(|v| v as isize)
}

/// `sendfile(out_fd, in_fd, offset, count)` — transfer data between file descriptors.
///
/// # Safety
/// `offset` may be null or a valid pointer.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_sendfile(
    out_fd: i32,
    in_fd: i32,
    offset: *mut i64,
    count: usize,
) -> Result<isize, i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_SENDFILE,
            out_fd as usize,
            in_fd as usize,
            offset as usize,
            count,
        )
    };
    syscall_result(ret).map(|v| v as isize)
}

/// `copy_file_range(fd_in, off_in, fd_out, off_out, len, flags)` — copy a range of data.
///
/// # Safety
/// Offset pointers may be null or valid pointers.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_copy_file_range(
    fd_in: i32,
    off_in: *mut i64,
    fd_out: i32,
    off_out: *mut i64,
    len: usize,
    flags: u32,
) -> Result<isize, i32> {
    let ret = unsafe {
        raw::syscall6(
            SYS_COPY_FILE_RANGE,
            fd_in as usize,
            off_in as usize,
            fd_out as usize,
            off_out as usize,
            len,
            flags as usize,
        )
    };
    syscall_result(ret).map(|v| v as isize)
}

/// `preadv(fd, iov, iovcnt, offset)` — read data into multiple buffers at offset.
///
/// # Safety
/// `iov` must point to a valid array of `iovcnt` iovec structures.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_preadv(fd: i32, iov: *const u8, iovcnt: i32, offset: i64) -> Result<isize, i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_PREADV,
            fd as usize,
            iov as usize,
            iovcnt as usize,
            offset as usize,
        )
    };
    syscall_result(ret).map(|v| v as isize)
}

/// `pwritev(fd, iov, iovcnt, offset)` — write data from multiple buffers at offset.
///
/// # Safety
/// `iov` must point to a valid array of `iovcnt` iovec structures.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_pwritev(fd: i32, iov: *const u8, iovcnt: i32, offset: i64) -> Result<isize, i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_PWRITEV,
            fd as usize,
            iov as usize,
            iovcnt as usize,
            offset as usize,
        )
    };
    syscall_result(ret).map(|v| v as isize)
}

/// `preadv2(fd, iov, iovcnt, offset, flags)` — read data with extended flags.
///
/// # Safety
/// `iov` must point to a valid array of `iovcnt` iovec structures.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_preadv2(
    fd: i32,
    iov: *const u8,
    iovcnt: i32,
    offset: i64,
    flags: i32,
) -> Result<isize, i32> {
    // The kernel preadv2 is a 6-arg syscall: (fd, iov, iovcnt, pos_l, pos_h,
    // flags). The offset is split into a low/high pair; on LP64 the kernel uses
    // pos_l as the full offset and ignores pos_h (offset == -1 selects the
    // current file offset, which round-trips through pos_l). `flags` is the
    // distinct 6th argument — passing it as the 5th (the old syscall5 form) put
    // it in the pos_h slot and left the real flags register uninitialized,
    // dropping the caller's flags and risking a spurious EOPNOTSUPP.
    let ret = unsafe {
        raw::syscall6(
            SYS_PREADV2,
            fd as usize,
            iov as usize,
            iovcnt as usize,
            offset as usize,
            0,
            flags as usize,
        )
    };
    syscall_result(ret).map(|v| v as isize)
}

/// `pwritev2(fd, iov, iovcnt, offset, flags)` — write data with extended flags.
///
/// # Safety
/// `iov` must point to a valid array of `iovcnt` iovec structures.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_pwritev2(
    fd: i32,
    iov: *const u8,
    iovcnt: i32,
    offset: i64,
    flags: i32,
) -> Result<isize, i32> {
    // 6-arg kernel syscall (fd, iov, iovcnt, pos_l, pos_h, flags) — see
    // sys_preadv2: flags is the 6th argument, not the 5th.
    let ret = unsafe {
        raw::syscall6(
            SYS_PWRITEV2,
            fd as usize,
            iov as usize,
            iovcnt as usize,
            offset as usize,
            0,
            flags as usize,
        )
    };
    syscall_result(ret).map(|v| v as isize)
}

/// `splice(fd_in, off_in, fd_out, off_out, len, flags)` — splice data between pipes.
///
/// # Safety
/// Offset pointers may be null or valid pointers.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_splice(
    fd_in: i32,
    off_in: *mut i64,
    fd_out: i32,
    off_out: *mut i64,
    len: usize,
    flags: u32,
) -> Result<isize, i32> {
    let ret = unsafe {
        raw::syscall6(
            SYS_SPLICE,
            fd_in as usize,
            off_in as usize,
            fd_out as usize,
            off_out as usize,
            len,
            flags as usize,
        )
    };
    syscall_result(ret).map(|v| v as isize)
}

/// `tee(fd_in, fd_out, len, flags)` — duplicate pipe content.
#[inline]
#[allow(unsafe_code)]
pub fn sys_tee(fd_in: i32, fd_out: i32, len: usize, flags: u32) -> Result<isize, i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_TEE,
            fd_in as usize,
            fd_out as usize,
            len,
            flags as usize,
        )
    };
    syscall_result(ret).map(|v| v as isize)
}

/// `vmsplice(fd, iov, nr_segs, flags)` — splice user pages to pipe.
///
/// # Safety
/// `iov` must point to a valid array of `nr_segs` iovec structures.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_vmsplice(
    fd: i32,
    iov: *const u8,
    nr_segs: usize,
    flags: u32,
) -> Result<isize, i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_VMSPLICE,
            fd as usize,
            iov as usize,
            nr_segs,
            flags as usize,
        )
    };
    syscall_result(ret).map(|v| v as isize)
}

/// `memfd_create(name, flags)` — create anonymous file.
///
/// # Safety
/// `name` must be a valid null-terminated C string.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_memfd_create(name: *const u8, flags: u32) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall2(SYS_MEMFD_CREATE, name as usize, flags as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `memfd_secret(flags)` — create an anonymous secret-memory file descriptor.
#[inline]
#[allow(unsafe_code)]
pub fn sys_memfd_secret(flags: u32) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall1(SYS_MEMFD_SECRET, flags as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `wait4(pid, wstatus, options, rusage)` — wait for process to change state.
///
/// # Safety
/// `wstatus` and `rusage` must be valid pointers or null.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_wait4(
    pid: i32,
    wstatus: *mut i32,
    options: i32,
    rusage: *mut u8,
) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_WAIT4,
            pid as usize,
            wstatus as usize,
            options as usize,
            rusage as usize,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

/// `execve(pathname, argv, envp)` — execute program.
///
/// # Safety
/// All pointers must be valid null-terminated arrays.
/// This function does not return on success.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_execve(
    pathname: *const u8,
    argv: *const *const u8,
    envp: *const *const u8,
) -> Result<(), i32> {
    let ret = unsafe { raw::syscall3(SYS_EXECVE, pathname as usize, argv as usize, envp as usize) };
    syscall_result(ret).map(|_| ())
}

/// `readlinkat(dirfd, pathname, buf, bufsiz)` — read value of a symbolic link.
///
/// # Safety
/// `pathname` must be a valid C string, `buf` must be a valid buffer.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_readlinkat(
    dirfd: i32,
    pathname: *const u8,
    buf: *mut u8,
    bufsiz: usize,
) -> Result<isize, i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_READLINKAT,
            dirfd as usize,
            pathname as usize,
            buf as usize,
            bufsiz,
        )
    };
    syscall_result(ret).map(|v| v as isize)
}

/// `readlink(pathname, buf, bufsiz)` — read value of a symbolic link from the cwd namespace.
///
/// # Safety
/// `pathname` must be a valid C string, `buf` must be a valid writable buffer.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_readlink(pathname: *const u8, buf: *mut u8, bufsiz: usize) -> Result<isize, i32> {
    unsafe { sys_readlinkat(AT_FDCWD, pathname, buf, bufsiz) }
}

/// `utimensat(dirfd, pathname, times, flags)` — update file timestamps.
///
/// # Safety
///
/// `pathname` and `times` may be null, or valid pointers for the syscall contract.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_utimensat(
    dirfd: i32,
    pathname: *const u8,
    times: *const u8,
    flags: i32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_UTIMENSAT,
            dirfd as usize,
            pathname as usize,
            times as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `clone(flags, stack, ...)` — create a child process (simple fork variant).
///
/// For fork(), use flags=SIGCHLD and stack=0.
#[inline]
#[allow(unsafe_code)]
pub fn sys_clone_fork(flags: usize) -> Result<i32, i32> {
    const CLONE_VM: usize = 0x100;
    let parent_tid = sys_gettid();
    // Simple clone for fork: flags=SIGCHLD, stack=0, no other args
    let ret = unsafe { raw::syscall2(SYS_CLONE, flags, 0) };
    if ret == 0 && flags & CLONE_VM == 0 {
        // SAFETY: only the forking thread survives in this copied address
        // space (CLONE_VM is absent). Preserve its values under the new TID
        // before any key access; never rebuild a parent's shared tables.
        unsafe { crate::pthread::tls::note_fork_child(parent_tid) };
    }
    syscall_result(ret).map(|v| v as i32)
}

/// `clone3(args, size)` — create a child process or thread using Linux clone3.
///
/// # Safety
///
/// `args` must be null or point to a valid `CloneArgs` block of at least `size`
/// bytes. A successful call returns in both the parent and child, so callers
/// must be prepared to handle both control-flow paths.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_clone3<T>(args: *const T, size: usize) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall2(SYS_CLONE3, args as usize, size) };
    syscall_result(ret).map(|v| v as i32)
}

/// `mlock(addr, len)` — lock a range of memory.
#[inline]
#[allow(unsafe_code)]
pub fn sys_mlock(addr: usize, len: usize) -> Result<(), i32> {
    // SAFETY: mlock is safe to call with any arguments.
    let ret = unsafe { raw::syscall2(SYS_MLOCK, addr, len) };
    syscall_result(ret).map(|_| ())
}

/// `mlock2(addr, len, flags)` — lock a range of memory with flags.
#[inline]
#[allow(unsafe_code)]
pub fn sys_mlock2(addr: usize, len: usize, flags: i32) -> Result<(), i32> {
    // SAFETY: mlock2 is safe to call with any arguments.
    let ret = unsafe { raw::syscall3(SYS_MLOCK2, addr, len, flags as usize) };
    syscall_result(ret).map(|_| ())
}

/// `munlock(addr, len)` — unlock a range of memory.
#[inline]
#[allow(unsafe_code)]
pub fn sys_munlock(addr: usize, len: usize) -> Result<(), i32> {
    // SAFETY: munlock is safe to call with any arguments.
    let ret = unsafe { raw::syscall2(SYS_MUNLOCK, addr, len) };
    syscall_result(ret).map(|_| ())
}

/// `mlockall(flags)` — lock all of the calling process's virtual memory.
#[inline]
#[allow(unsafe_code)]
pub fn sys_mlockall(flags: i32) -> Result<(), i32> {
    // SAFETY: mlockall is safe to call with any flags.
    let ret = unsafe { raw::syscall1(SYS_MLOCKALL, flags as usize) };
    syscall_result(ret).map(|_| ())
}

/// `munlockall()` — unlock all of the calling process's virtual memory.
#[inline]
#[allow(unsafe_code)]
pub fn sys_munlockall() -> Result<(), i32> {
    // SAFETY: munlockall is always safe to call.
    let ret = unsafe { raw::syscall0(SYS_MUNLOCKALL) };
    syscall_result(ret).map(|_| ())
}

/// `mremap(old_address, old_size, new_size, flags, new_address)` — remap a virtual memory address.
///
/// # Safety
///
/// The caller must ensure the memory regions are valid.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_mremap(
    old_address: usize,
    old_size: usize,
    new_size: usize,
    flags: i32,
    new_address: usize,
) -> Result<usize, i32> {
    // SAFETY: caller guarantees memory region validity.
    let ret = unsafe {
        raw::syscall5(
            SYS_MREMAP,
            old_address,
            old_size,
            new_size,
            flags as usize,
            new_address,
        )
    };
    syscall_result(ret)
}

// -------------------------------------------------------------------------
// Signal syscalls
// -------------------------------------------------------------------------

/// `kill(pid, sig)` — send a signal to a process.
#[inline]
#[allow(unsafe_code)]
pub fn sys_kill(pid: i32, sig: i32) -> Result<(), i32> {
    // SAFETY: kill is safe to call with any arguments.
    let ret = unsafe { raw::syscall2(SYS_KILL, pid as usize, sig as usize) };
    syscall_result(ret).map(|_| ())
}

/// `rt_sigaction(signum, act, oldact, sigsetsize)` — examine and change a signal action.
///
/// # Safety
///
/// `act` and `oldact` must be valid pointers to sigaction structs or null.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_rt_sigaction(
    signum: i32,
    act: *const u8,
    oldact: *mut u8,
    sigsetsize: usize,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_RT_SIGACTION,
            signum as usize,
            act as usize,
            oldact as usize,
            sigsetsize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `rt_sigprocmask(how, set, oldset, sigsetsize)` — examine and change blocked signals.
///
/// # Safety
///
/// `set` and `oldset` must be valid pointers to sigset_t or null.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_rt_sigprocmask(
    how: i32,
    set: *const u8,
    oldset: *mut u8,
    sigsetsize: usize,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_RT_SIGPROCMASK,
            how as usize,
            set as usize,
            oldset as usize,
            sigsetsize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `rt_sigpending(set, sigsetsize)` — examine pending signals.
///
/// # Safety
///
/// `set` must be a valid pointer to sigset_t.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_rt_sigpending(set: *mut u8, sigsetsize: usize) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_RT_SIGPENDING, set as usize, sigsetsize) };
    syscall_result(ret).map(|_| ())
}

/// `rt_sigtimedwait(set, info, timeout, sigsetsize)` — synchronously wait for queued signals.
///
/// # Safety
///
/// All pointers must be valid or null as appropriate.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_rt_sigtimedwait(
    set: *const u8,
    info: *mut u8,
    timeout: *const u8,
    sigsetsize: usize,
) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_RT_SIGTIMEDWAIT,
            set as usize,
            info as usize,
            timeout as usize,
            sigsetsize,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

/// `rt_sigsuspend(mask, sigsetsize)` — wait for a signal.
///
/// # Safety
///
/// `mask` must be a valid pointer to sigset_t.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_rt_sigsuspend(mask: *const u8, sigsetsize: usize) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_RT_SIGSUSPEND, mask as usize, sigsetsize) };
    syscall_result(ret).map(|_| ())
}

/// `sigaltstack(ss, old_ss)` — get and/or set signal stack context.
///
/// # Safety
///
/// `ss` and `old_ss` must be valid pointers to stack_t or null.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_sigaltstack(ss: *const u8, old_ss: *mut u8) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_SIGALTSTACK, ss as usize, old_ss as usize) };
    syscall_result(ret).map(|_| ())
}

/// `pause()` — wait for a signal.
///
/// Note: On aarch64, this is emulated via ppoll.
#[inline]
#[allow(unsafe_code)]
pub fn sys_pause() -> Result<(), i32> {
    #[cfg(target_arch = "x86_64")]
    {
        let ret = unsafe { raw::syscall0(SYS_PAUSE) };
        syscall_result(ret).map(|_| ())
    }
    #[cfg(target_arch = "aarch64")]
    {
        // aarch64 doesn't have pause, emulate with ppoll(NULL, 0, NULL, NULL)
        let ret = unsafe { raw::syscall4(SYS_PPOLL, 0, 0, 0, 0) };
        syscall_result(ret).map(|_| ())
    }
}

// -------------------------------------------------------------------------
// Poll/epoll/timerfd syscalls
// -------------------------------------------------------------------------

/// `poll(fds, nfds, timeout)` — wait for events on file descriptors.
/// AArch64 has no `poll` syscall; use `ppoll` with a private millisecond timeout.
///
/// # Safety
///
/// `fds` must be a valid pointer to `nfds` pollfd structures.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_poll(fds: *mut u8, nfds: usize, timeout: i32) -> Result<i32, i32> {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: the caller supplies writable storage for all nfds entries.
        let ret = unsafe { raw::syscall3(SYS_POLL, fds as usize, nfds, timeout as usize) };
        syscall_result(ret).map(|v| v as i32)
    }
    #[cfg(target_arch = "aarch64")]
    {
        let mut duration = Timespec {
            tv_sec: i64::from(timeout / 1000),
            tv_nsec: i64::from(timeout % 1000) * 1_000_000,
        };
        let timeout_ptr = if timeout < 0 {
            core::ptr::null()
        } else {
            (&mut duration as *mut Timespec).cast::<u8>().cast_const()
        };
        // SAFETY: the caller owns the pollfd array. The kernel may update our
        // private, writable timespec; no signal mask is installed. A null
        // timeout preserves poll's infinite wait for every negative timeout.
        unsafe { sys_ppoll(fds, nfds, timeout_ptr, core::ptr::null(), 8) }
    }
}

/// `ppoll(fds, nfds, timeout, sigmask, sigsetsize)` — wait for events with signal mask.
///
/// # Safety
///
/// All pointers must be valid or null as appropriate.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_ppoll(
    fds: *mut u8,
    nfds: usize,
    timeout: *const u8,
    sigmask: *const u8,
    sigsetsize: usize,
) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_PPOLL,
            fds as usize,
            nfds,
            timeout as usize,
            sigmask as usize,
            sigsetsize,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

/// `select(nfds, readfds, writefds, exceptfds, timeout)` — synchronous I/O multiplexing.
///
/// # Safety
///
/// All pointers must be valid or null as appropriate.
#[cfg(target_arch = "x86_64")]
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_select(
    nfds: i32,
    readfds: *mut u8,
    writefds: *mut u8,
    exceptfds: *mut u8,
    timeout: *mut u8,
) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_SELECT,
            nfds as usize,
            readfds as usize,
            writefds as usize,
            exceptfds as usize,
            timeout as usize,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

/// `pselect6(nfds, readfds, writefds, exceptfds, timeout, sigmask_data)` — synchronous I/O multiplexing with signal mask.
///
/// # Safety
///
/// All pointers must be valid or null as appropriate.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_pselect6(
    nfds: i32,
    readfds: *mut u8,
    writefds: *mut u8,
    exceptfds: *mut u8,
    timeout: *const u8,
    sigmask_data: *const u8,
) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall6(
            SYS_PSELECT6,
            nfds as usize,
            readfds as usize,
            writefds as usize,
            exceptfds as usize,
            timeout as usize,
            sigmask_data as usize,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

/// `epoll_create1(flags)` — open an epoll file descriptor.
#[inline]
#[allow(unsafe_code)]
pub fn sys_epoll_create1(flags: i32) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall1(SYS_EPOLL_CREATE1, flags as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `epoll_ctl(epfd, op, fd, event)` — control interface for an epoll file descriptor.
///
/// # Safety
///
/// `event` must be a valid pointer to an epoll_event or null (for EPOLL_CTL_DEL).
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_epoll_ctl(epfd: i32, op: i32, fd: i32, event: *mut u8) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_EPOLL_CTL,
            epfd as usize,
            op as usize,
            fd as usize,
            event as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `epoll_pwait(epfd, events, maxevents, timeout, sigmask, sigsetsize)` — wait for I/O events with signal mask.
///
/// # Safety
///
/// `events` must be a valid pointer to `maxevents` epoll_event structures.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_epoll_pwait(
    epfd: i32,
    events: *mut u8,
    maxevents: i32,
    timeout: i32,
    sigmask: *const u8,
    sigsetsize: usize,
) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall6(
            SYS_EPOLL_PWAIT,
            epfd as usize,
            events as usize,
            maxevents as usize,
            timeout as usize,
            sigmask as usize,
            sigsetsize,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

/// `eventfd2(initval, flags)` — create a file descriptor for event notification.
#[inline]
#[allow(unsafe_code)]
pub fn sys_eventfd2(initval: u32, flags: i32) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall2(SYS_EVENTFD2, initval as usize, flags as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `timerfd_create(clockid, flags)` — create a timer file descriptor.
#[inline]
#[allow(unsafe_code)]
pub fn sys_timerfd_create(clockid: i32, flags: i32) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall2(SYS_TIMERFD_CREATE, clockid as usize, flags as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `timerfd_settime(fd, flags, new_value, old_value)` — arm/disarm and fetch state of timer.
///
/// # Safety
///
/// `new_value` and `old_value` must be valid pointers to itimerspec or null.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_timerfd_settime(
    fd: i32,
    flags: i32,
    new_value: *const u8,
    old_value: *mut u8,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_TIMERFD_SETTIME,
            fd as usize,
            flags as usize,
            new_value as usize,
            old_value as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `timerfd_settime(fd, flags, new_value, old_value)` — typed `itimerspec` timer arm/disarm helper.
///
/// # Safety
///
/// `new_value` and `old_value` must be null or valid `itimerspec` pointers.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_timerfd_settime_spec(
    fd: i32,
    flags: i32,
    new_value: *const ItimerSpec,
    old_value: *mut ItimerSpec,
) -> Result<(), i32> {
    unsafe { sys_timerfd_settime(fd, flags, new_value.cast::<u8>(), old_value.cast::<u8>()) }
}

/// `timerfd_gettime(fd, curr_value)` — fetch state of timer.
///
/// # Safety
///
/// `curr_value` must be a valid pointer to itimerspec.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_timerfd_gettime(fd: i32, curr_value: *mut u8) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_TIMERFD_GETTIME, fd as usize, curr_value as usize) };
    syscall_result(ret).map(|_| ())
}

/// `timerfd_gettime(fd, curr_value)` — typed `itimerspec` timer state helper.
///
/// # Safety
///
/// `curr_value` must be a valid writable `itimerspec` pointer.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_timerfd_gettime_spec(fd: i32, curr_value: *mut ItimerSpec) -> Result<(), i32> {
    unsafe { sys_timerfd_gettime(fd, curr_value.cast::<u8>()) }
}

/// `read(timerfd, &mut expirations, 8)` — typed timerfd expiration-count helper.
///
/// Returns the number of expirations coalesced since the last read.
#[inline]
#[allow(unsafe_code)]
pub fn sys_timerfd_read_expirations(fd: i32) -> Result<u64, i32> {
    let mut expirations = 0u64;
    let read = unsafe {
        sys_read(
            fd,
            (&mut expirations as *mut u64).cast::<u8>(),
            core::mem::size_of::<u64>(),
        )
    }?;
    debug_assert_eq!(read, core::mem::size_of::<u64>());
    Ok(expirations)
}

/// `prctl(option, arg2, arg3, arg4, arg5)` — operations on a process.
#[inline]
#[allow(unsafe_code)]
pub fn sys_prctl(
    option: i32,
    arg2: usize,
    arg3: usize,
    arg4: usize,
    arg5: usize,
) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall5(SYS_PRCTL, option as usize, arg2, arg3, arg4, arg5) };
    syscall_result(ret).map(|v| v as i32)
}

// -------------------------------------------------------------------------
// Process management syscalls
// -------------------------------------------------------------------------

/// `setpgid(pid, pgid)` — set process group ID.
#[inline]
#[allow(unsafe_code)]
pub fn sys_setpgid(pid: i32, pgid: i32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_SETPGID, pid as usize, pgid as usize) };
    syscall_result(ret).map(|_| ())
}

/// `getpgrp()` — get process group ID.
#[inline]
#[allow(unsafe_code)]
pub fn sys_getpgrp() -> i32 {
    let ret = unsafe { raw::syscall0(SYS_GETPGRP) };
    ret as i32
}

/// `setuid(uid)` — set user identity.
#[inline]
#[allow(unsafe_code)]
pub fn sys_setuid(uid: u32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall1(SYS_SETUID, uid as usize) };
    syscall_result(ret).map(|_| ())
}

/// `setgid(gid)` — set group identity.
#[inline]
#[allow(unsafe_code)]
pub fn sys_setgid(gid: u32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall1(SYS_SETGID, gid as usize) };
    syscall_result(ret).map(|_| ())
}

/// `getegid()` — get effective group ID.
#[inline]
#[allow(unsafe_code)]
pub fn sys_getegid() -> u32 {
    let ret = unsafe { raw::syscall0(SYS_GETEGID) };
    ret as u32
}

/// `chdir(path)` — change working directory.
///
/// # Safety
///
/// `path` must be a valid null-terminated pathname.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_chdir(path: *const u8) -> Result<(), i32> {
    let ret = unsafe { raw::syscall1(SYS_CHDIR, path as usize) };
    syscall_result(ret).map(|_| ())
}

/// `fchdir(fd)` — change working directory via file descriptor.
#[inline]
#[allow(unsafe_code)]
pub fn sys_fchdir(fd: i32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall1(SYS_FCHDIR, fd as usize) };
    syscall_result(ret).map(|_| ())
}

/// `close_range(first, last, flags)` — close a range of file descriptors.
#[inline]
#[allow(unsafe_code)]
pub fn sys_close_range(first: u32, last: u32, flags: u32) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall3(
            SYS_CLOSE_RANGE,
            first as usize,
            last as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `sched_setparam(pid, param)` — set scheduling parameters.
///
/// # Safety
///
/// `param` must be a valid pointer to a sched_param structure.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_sched_setparam(pid: i32, param: *const u8) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_SCHED_SETPARAM, pid as usize, param as usize) };
    syscall_result(ret).map(|_| ())
}

/// `sched_getparam(pid, param)` — get scheduling parameters.
///
/// # Safety
///
/// `param` must be a valid pointer to a sched_param structure.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_sched_getparam(pid: i32, param: *mut u8) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_SCHED_GETPARAM, pid as usize, param as usize) };
    syscall_result(ret).map(|_| ())
}

/// `unlinkat(dirfd, pathname, flags)` — remove a directory entry.
///
/// # Safety
///
/// `pathname` must be a valid null-terminated pathname.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_unlinkat(dirfd: i32, pathname: *const u8, flags: i32) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall3(
            SYS_UNLINKAT,
            dirfd as usize,
            pathname as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `waitid(idtype, id, infop, options, rusage)` — wait for a child process to change state (extended).
///
/// # Safety
///
/// `infop` and `rusage` must be valid pointers or null.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_waitid(
    idtype: i32,
    id: u32,
    infop: *mut u8,
    options: i32,
    rusage: *mut u8,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_WAITID,
            idtype as usize,
            id as usize,
            infop as usize,
            options as usize,
            rusage as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `waitid(idtype, id, infop, options)` — wait for a child state change without requesting rusage.
///
/// # Safety
///
/// `infop` must point to writable storage for the kernel's 128-byte `siginfo_t`
/// payload, or the caller must otherwise uphold the raw `waitid(2)` contract.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_waitid_info(
    idtype: i32,
    id: u32,
    infop: &mut WaitSigInfo,
    options: i32,
) -> Result<(), i32> {
    unsafe {
        sys_waitid(
            idtype,
            id,
            (infop as *mut WaitSigInfo).cast::<u8>(),
            options,
            core::ptr::null_mut(),
        )
    }
}

/// `sched_setscheduler(pid, policy, param)` — set scheduling policy and parameters.
///
/// # Safety
///
/// `param` must be a valid pointer to a sched_param structure.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_sched_setscheduler(pid: i32, policy: i32, param: *const u8) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall3(
            SYS_SCHED_SETSCHEDULER,
            pid as usize,
            policy as usize,
            param as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `sched_getscheduler(pid)` — get current scheduling policy.
#[inline]
#[allow(unsafe_code)]
pub fn sys_sched_getscheduler(pid: i32) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall1(SYS_SCHED_GETSCHEDULER, pid as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `sched_get_priority_max(policy)` — get maximum priority for scheduling policy.
#[inline]
#[allow(unsafe_code)]
pub fn sys_sched_get_priority_max(policy: i32) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall1(SYS_SCHED_GET_PRIORITY_MAX, policy as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `sched_get_priority_min(policy)` — get minimum priority for scheduling policy.
#[inline]
#[allow(unsafe_code)]
pub fn sys_sched_get_priority_min(policy: i32) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall1(SYS_SCHED_GET_PRIORITY_MIN, policy as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `sched_rr_get_interval(pid, tp)` — get SCHED_RR time quantum.
///
/// # Safety
///
/// `tp` must point to a valid timespec structure.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_sched_rr_get_interval(pid: i32, tp: *mut u8) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_SCHED_RR_GET_INTERVAL, pid as usize, tp as usize) };
    syscall_result(ret).map(|_| ())
}

/// `sched_setaffinity(pid, cpusetsize, mask)` — set CPU affinity mask.
///
/// # Safety
///
/// `mask` must point to a valid cpu_set_t of at least `cpusetsize` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_sched_setaffinity(
    pid: i32,
    cpusetsize: usize,
    mask: *const u8,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall3(
            SYS_SCHED_SETAFFINITY,
            pid as usize,
            cpusetsize,
            mask as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `sched_getaffinity(pid, cpusetsize, mask)` — get CPU affinity mask.
///
/// # Safety
///
/// `mask` must point to a writable buffer of at least `cpusetsize` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_sched_getaffinity(
    pid: i32,
    cpusetsize: usize,
    mask: *mut u8,
) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall3(
            SYS_SCHED_GETAFFINITY,
            pid as usize,
            cpusetsize,
            mask as usize,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

/// `sched_getaffinity(pid, sizeof(cpu_set_t), mask)` using the typed Linux `cpu_set_t` layout.
///
/// # Safety
///
/// `mask` must be a valid writable `CpuSet`.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_sched_getaffinity_cpuset(pid: i32, mask: &mut CpuSet) -> Result<usize, i32> {
    unsafe {
        sys_sched_getaffinity(
            pid,
            core::mem::size_of::<CpuSet>(),
            (mask as *mut CpuSet).cast(),
        )
    }
    .map(|bytes| bytes as usize)
}

/// `symlinkat(target, newdirfd, linkpath)` — create a symbolic link relative to directory fd.
///
/// # Safety
///
/// Both pointers must be valid NUL-terminated strings.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_symlinkat(
    target: *const u8,
    newdirfd: i32,
    linkpath: *const u8,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall3(
            SYS_SYMLINKAT,
            target as usize,
            newdirfd as usize,
            linkpath as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `faccessat(dirfd, pathname, mode)` — legacy file accessibility check.
///
/// # Safety
///
/// `pathname` must be a valid NUL-terminated string.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_faccessat(dirfd: i32, pathname: *const u8, mode: i32) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall3(
            SYS_FACCESSAT,
            dirfd as usize,
            pathname as usize,
            mode as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `faccessat2(dirfd, pathname, mode, flags)` — check file accessibility with Linux flags.
///
/// # Safety
///
/// `pathname` must be a valid NUL-terminated string.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_faccessat2(
    dirfd: i32,
    pathname: *const u8,
    mode: i32,
    flags: i32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_FACCESSAT2,
            dirfd as usize,
            pathname as usize,
            mode as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `mkdirat(dirfd, pathname, mode)` — create a directory relative to directory fd.
///
/// # Safety
///
/// `pathname` must be a valid NUL-terminated string.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_mkdirat(dirfd: i32, pathname: *const u8, mode: u32) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall3(
            SYS_MKDIRAT,
            dirfd as usize,
            pathname as usize,
            mode as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `fchmodat(dirfd, pathname, mode, flags)` — change file mode relative to directory fd.
///
/// # Safety
///
/// `pathname` must be a valid NUL-terminated string.
#[inline]
#[allow(unsafe_code)]
/// NOTE: `fchmodat(2)` takes THREE arguments — there is no flags register. This
/// wrapper used to accept a `flags: i32` and pass it as a fourth argument, which
/// the kernel silently ignores; callers reasonably assumed `AT_SYMLINK_NOFOLLOW`
/// was being honoured when it was being dropped, so `lchmod` chmod'd the symlink
/// TARGET. The parameter is removed so the signature cannot lie again. Callers
/// needing flags must use [`sys_fchmodat2`]. bd-f29d1s.
pub unsafe fn sys_fchmodat(dirfd: i32, pathname: *const u8, mode: u32) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall3(
            SYS_FCHMODAT,
            dirfd as usize,
            pathname as usize,
            mode as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `fchmodat2(dirfd, pathname, mode, flags)` — change file mode relative to directory fd.
///
/// # Safety
///
/// `pathname` must be a valid NUL-terminated string.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_fchmodat2(
    dirfd: i32,
    pathname: *const u8,
    mode: u32,
    flags: i32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_FCHMODAT2,
            dirfd as usize,
            pathname as usize,
            mode as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `fchownat(dirfd, pathname, owner, group, flags)` — change file ownership relative to directory fd.
///
/// # Safety
///
/// `pathname` must be a valid NUL-terminated string.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_fchownat(
    dirfd: i32,
    pathname: *const u8,
    owner: u32,
    group: u32,
    flags: i32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_FCHOWNAT,
            dirfd as usize,
            pathname as usize,
            owner as usize,
            group as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `fchmod(fd, mode)` — change file mode by file descriptor.
///
/// # Safety
///
/// No memory safety requirements. The fd validity is a runtime concern.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_fchmod(fd: i32, mode: u32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_FCHMOD, fd as usize, mode as usize) };
    syscall_result(ret).map(|_| ())
}

/// `fchown(fd, owner, group)` — change file ownership by file descriptor.
///
/// # Safety
///
/// No memory safety requirements. The fd validity is a runtime concern.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_fchown(fd: i32, owner: u32, group: u32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall3(SYS_FCHOWN, fd as usize, owner as usize, group as usize) };
    syscall_result(ret).map(|_| ())
}

/// `umask(mask)` — set file mode creation mask.
#[inline]
#[allow(unsafe_code)]
pub fn sys_umask(mask: u32) -> u32 {
    let ret = unsafe { raw::syscall1(SYS_UMASK, mask as usize) };
    ret as u32
}

/// `truncate(path, length)` — truncate a file to a specified length.
///
/// # Safety
///
/// `path` must be a valid NUL-terminated string.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_truncate(path: *const u8, length: i64) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_TRUNCATE, path as usize, length as usize) };
    syscall_result(ret).map(|_| ())
}

/// `ftruncate(fd, length)` — truncate a file to a specified length by fd.
///
/// # Safety
///
/// No memory safety requirements. The fd validity is a runtime concern.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_ftruncate(fd: i32, length: i64) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_FTRUNCATE, fd as usize, length as usize) };
    syscall_result(ret).map(|_| ())
}

/// `flock(fd, operation)` — apply or remove an advisory lock on a file.
///
/// # Safety
///
/// No memory safety requirements. The fd validity is a runtime concern.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_flock(fd: i32, operation: i32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_FLOCK, fd as usize, operation as usize) };
    syscall_result(ret).map(|_| ())
}

/// `linkat(olddirfd, oldpath, newdirfd, newpath, flags)` — create a hard link.
///
/// # Safety
///
/// `oldpath` and `newpath` must be valid NUL-terminated strings.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_linkat(
    olddirfd: i32,
    oldpath: *const u8,
    newdirfd: i32,
    newpath: *const u8,
    flags: i32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_LINKAT,
            olddirfd as usize,
            oldpath as usize,
            newdirfd as usize,
            newpath as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `getcwd(buf, size)` — get current working directory.
///
/// # Safety
///
/// `buf` must point to a buffer of at least `size` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_getcwd(buf: *mut u8, size: usize) -> Result<usize, i32> {
    let ret = unsafe { raw::syscall2(SYS_GETCWD, buf as usize, size) };
    syscall_result(ret)
}

/// `getppid()` — get parent process ID.
#[inline]
#[allow(unsafe_code)]
pub fn sys_getppid() -> i32 {
    let ret = unsafe { raw::syscall0(SYS_GETPPID) };
    ret as i32
}

/// `getuid()` — get real user ID.
#[inline]
#[allow(unsafe_code)]
pub fn sys_getuid() -> u32 {
    let ret = unsafe { raw::syscall0(SYS_GETUID) };
    ret as u32
}

/// `getgid()` — get real group ID.
#[inline]
#[allow(unsafe_code)]
pub fn sys_getgid() -> u32 {
    let ret = unsafe { raw::syscall0(SYS_GETGID) };
    ret as u32
}

/// `getpgid(pid)` — get process group ID.
#[inline]
#[allow(unsafe_code)]
pub fn sys_getpgid(pid: i32) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall1(SYS_GETPGID, pid as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `getsid(pid)` — get session ID.
#[inline]
#[allow(unsafe_code)]
pub fn sys_getsid(pid: i32) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall1(SYS_GETSID, pid as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `setsid()` — create session and set process group ID.
#[inline]
#[allow(unsafe_code)]
pub fn sys_setsid() -> Result<i32, i32> {
    let ret = unsafe { raw::syscall0(SYS_SETSID) };
    syscall_result(ret).map(|v| v as i32)
}

/// `setreuid(ruid, euid)` — set real and effective user IDs.
#[inline]
#[allow(unsafe_code)]
pub fn sys_setreuid(ruid: u32, euid: u32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_SETREUID, ruid as usize, euid as usize) };
    syscall_result(ret).map(|_| ())
}

/// `setregid(rgid, egid)` — set real and effective group IDs.
#[inline]
#[allow(unsafe_code)]
pub fn sys_setregid(rgid: u32, egid: u32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_SETREGID, rgid as usize, egid as usize) };
    syscall_result(ret).map(|_| ())
}

/// `getgroups(size, list)` — get list of supplementary group IDs.
///
/// # Safety
///
/// `list` must point to a buffer that can hold at least `size` group IDs.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_getgroups(size: i32, list: *mut u32) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall2(SYS_GETGROUPS, size as usize, list as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `setgroups(size, list)` — set list of supplementary group IDs.
///
/// # Safety
///
/// `list` must point to a buffer containing at least `size` group IDs.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_setgroups(size: usize, list: *const u32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_SETGROUPS, size, list as usize) };
    syscall_result(ret).map(|_| ())
}

/// `getrandom(buf, buflen, flags)` — get random bytes.
///
/// # Safety
///
/// `buf` must point to a buffer of at least `buflen` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_getrandom(buf: *mut u8, buflen: usize, flags: u32) -> Result<isize, i32> {
    let ret = unsafe { raw::syscall3(SYS_GETRANDOM, buf as usize, buflen, flags as usize) };
    syscall_result(ret).map(|v| v as isize)
}

/// `set_mempolicy(mode, nodemask, maxnode)` — set the calling thread's NUMA memory policy.
///
/// # Safety
///
/// `nodemask` must be null or point to a nodemask buffer covering at least `maxnode`
/// bits rounded up to the kernel's unsigned-long granularity.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_set_mempolicy(
    mode: i32,
    nodemask: *const usize,
    maxnode: usize,
) -> Result<(), i32> {
    let ret =
        unsafe { raw::syscall3(SYS_SET_MEMPOLICY, mode as usize, nodemask as usize, maxnode) };
    syscall_result(ret).map(|_| ())
}

/// `get_mempolicy(mode, nodemask, maxnode, addr, flags)` — query NUMA memory policy.
///
/// # Safety
///
/// `mode` and `nodemask` must be null or valid writable pointers for the requested query shape.
/// When `flags` includes `MPOL_F_ADDR`, `addr` must point into the caller's address space.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_get_mempolicy(
    mode: *mut i32,
    nodemask: *mut usize,
    maxnode: usize,
    addr: *const u8,
    flags: u32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_GET_MEMPOLICY,
            mode as usize,
            nodemask as usize,
            maxnode,
            addr as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `alarm(seconds)` — set an alarm clock for delivery of SIGALRM.
#[inline]
#[allow(unsafe_code)]
#[cfg(target_arch = "x86_64")]
pub fn sys_alarm(seconds: u32) -> u32 {
    let ret = unsafe { raw::syscall1(SYS_ALARM, seconds as usize) };
    ret as u32
}

/// `uname(buf)` — get name and information about current kernel.
///
/// # Safety
///
/// `buf` must point to a valid utsname structure.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_uname(buf: *mut u8) -> Result<(), i32> {
    let ret = unsafe { raw::syscall1(SYS_UNAME, buf as usize) };
    syscall_result(ret).map(|_| ())
}

/// `getrusage(who, usage)` — get resource usage.
///
/// # Safety
///
/// `usage` must point to a valid rusage structure.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_getrusage(who: i32, usage: *mut u8) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_GETRUSAGE, who as usize, usage as usize) };
    syscall_result(ret).map(|_| ())
}

/// `renameat2(olddirfd, oldpath, newdirfd, newpath, flags)` — rename a file.
///
/// # Safety
///
/// `oldpath` and `newpath` must be valid NUL-terminated strings.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_renameat2(
    olddirfd: i32,
    oldpath: *const u8,
    newdirfd: i32,
    newpath: *const u8,
    flags: u32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_RENAMEAT2,
            olddirfd as usize,
            oldpath as usize,
            newdirfd as usize,
            newpath as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `getpriority(which, who)` — get program scheduling priority.
#[inline]
#[allow(unsafe_code)]
pub fn sys_getpriority(which: i32, who: i32) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall2(SYS_GETPRIORITY, which as usize, who as usize) };
    // getpriority returns 20 - nice value (so 1-40), -1 on error
    // We need to handle this specially as 20 needs to be subtracted
    if (ret as isize) < 0 {
        Err(-(ret as i32))
    } else {
        Ok(20 - ret as i32)
    }
}

/// `setpriority(which, who, prio)` — set program scheduling priority.
#[inline]
#[allow(unsafe_code)]
pub fn sys_setpriority(which: i32, who: i32, prio: i32) -> Result<(), i32> {
    let ret =
        unsafe { raw::syscall3(SYS_SETPRIORITY, which as usize, who as usize, prio as usize) };
    syscall_result(ret).map(|_| ())
}

/// `sync()` — commit filesystem caches to disk.
#[inline]
#[allow(unsafe_code)]
pub fn sys_sync() {
    unsafe { raw::syscall0(SYS_SYNC) };
}

/// `syncfs(fd)` — commit filesystem caches for the filesystem containing fd.
#[inline]
#[allow(unsafe_code)]
pub fn sys_syncfs(fd: i32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall1(SYS_SYNCFS, fd as usize) };
    syscall_result(ret).map(|_| ())
}

// -------------------------------------------------------------------------
// Extended attributes syscall wrappers
// -------------------------------------------------------------------------

/// `getxattr(path, name, value, size)` — retrieve an extended attribute value.
///
/// # Safety
///
/// `path` and `name` must be valid NUL-terminated strings.
/// `value` must point to a buffer of at least `size` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_getxattr(
    path: *const u8,
    name: *const u8,
    value: *mut u8,
    size: usize,
) -> Result<isize, i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_GETXATTR,
            path as usize,
            name as usize,
            value as usize,
            size,
        )
    };
    syscall_result(ret).map(|v| v as isize)
}

/// `lgetxattr(path, name, value, size)` — retrieve extended attribute (no follow symlinks).
///
/// # Safety
///
/// `path` and `name` must be valid NUL-terminated strings.
/// `value` must point to a buffer of at least `size` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_lgetxattr(
    path: *const u8,
    name: *const u8,
    value: *mut u8,
    size: usize,
) -> Result<isize, i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_LGETXATTR,
            path as usize,
            name as usize,
            value as usize,
            size,
        )
    };
    syscall_result(ret).map(|v| v as isize)
}

/// `fgetxattr(fd, name, value, size)` — retrieve extended attribute by fd.
///
/// # Safety
///
/// `name` must be a valid NUL-terminated string.
/// `value` must point to a buffer of at least `size` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_fgetxattr(
    fd: i32,
    name: *const u8,
    value: *mut u8,
    size: usize,
) -> Result<isize, i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_FGETXATTR,
            fd as usize,
            name as usize,
            value as usize,
            size,
        )
    };
    syscall_result(ret).map(|v| v as isize)
}

/// `setxattr(path, name, value, size, flags)` — set extended attribute value.
///
/// # Safety
///
/// `path` and `name` must be valid NUL-terminated strings.
/// `value` must point to a readable buffer of at least `size` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_setxattr(
    path: *const u8,
    name: *const u8,
    value: *const u8,
    size: usize,
    flags: i32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_SETXATTR,
            path as usize,
            name as usize,
            value as usize,
            size,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `lsetxattr(path, name, value, size, flags)` — set extended attribute (no follow symlinks).
///
/// # Safety
///
/// `path` and `name` must be valid NUL-terminated strings.
/// `value` must point to a readable buffer of at least `size` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_lsetxattr(
    path: *const u8,
    name: *const u8,
    value: *const u8,
    size: usize,
    flags: i32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_LSETXATTR,
            path as usize,
            name as usize,
            value as usize,
            size,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `fsetxattr(fd, name, value, size, flags)` — set extended attribute by fd.
///
/// # Safety
///
/// `name` must be a valid NUL-terminated string.
/// `value` must point to a readable buffer of at least `size` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_fsetxattr(
    fd: i32,
    name: *const u8,
    value: *const u8,
    size: usize,
    flags: i32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_FSETXATTR,
            fd as usize,
            name as usize,
            value as usize,
            size,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `listxattr(path, list, size)` — list extended attribute names.
///
/// # Safety
///
/// `path` must be a valid NUL-terminated string.
/// `list` must point to a buffer of at least `size` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_listxattr(path: *const u8, list: *mut u8, size: usize) -> Result<isize, i32> {
    let ret = unsafe { raw::syscall3(SYS_LISTXATTR, path as usize, list as usize, size) };
    syscall_result(ret).map(|v| v as isize)
}

/// `llistxattr(path, list, size)` — list extended attributes (no follow symlinks).
///
/// # Safety
///
/// `path` must be a valid NUL-terminated string.
/// `list` must point to a buffer of at least `size` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_llistxattr(path: *const u8, list: *mut u8, size: usize) -> Result<isize, i32> {
    let ret = unsafe { raw::syscall3(SYS_LLISTXATTR, path as usize, list as usize, size) };
    syscall_result(ret).map(|v| v as isize)
}

/// `flistxattr(fd, list, size)` — list extended attributes by fd.
///
/// # Safety
///
/// `list` must point to a buffer of at least `size` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_flistxattr(fd: i32, list: *mut u8, size: usize) -> Result<isize, i32> {
    let ret = unsafe { raw::syscall3(SYS_FLISTXATTR, fd as usize, list as usize, size) };
    syscall_result(ret).map(|v| v as isize)
}

/// `removexattr(path, name)` — remove an extended attribute.
///
/// # Safety
///
/// `path` and `name` must be valid NUL-terminated strings.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_removexattr(path: *const u8, name: *const u8) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_REMOVEXATTR, path as usize, name as usize) };
    syscall_result(ret).map(|_| ())
}

/// `lremovexattr(path, name)` — remove extended attribute (no follow symlinks).
///
/// # Safety
///
/// `path` and `name` must be valid NUL-terminated strings.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_lremovexattr(path: *const u8, name: *const u8) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_LREMOVEXATTR, path as usize, name as usize) };
    syscall_result(ret).map(|_| ())
}

/// `fremovexattr(fd, name)` — remove extended attribute by fd.
///
/// # Safety
///
/// `name` must be a valid NUL-terminated string.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_fremovexattr(fd: i32, name: *const u8) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_FREMOVEXATTR, fd as usize, name as usize) };
    syscall_result(ret).map(|_| ())
}

// -------------------------------------------------------------------------
// Inotify syscall wrappers
// -------------------------------------------------------------------------

/// `inotify_init1(flags)` — initialize an inotify instance.
#[inline]
#[allow(unsafe_code)]
pub fn sys_inotify_init1(flags: i32) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall1(SYS_INOTIFY_INIT1, flags as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `inotify_add_watch(fd, pathname, mask)` — add a watch to an inotify instance.
///
/// # Safety
///
/// `pathname` must be a valid NUL-terminated string.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_inotify_add_watch(fd: i32, pathname: *const u8, mask: u32) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall3(
            SYS_INOTIFY_ADD_WATCH,
            fd as usize,
            pathname as usize,
            mask as usize,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

/// `inotify_rm_watch(fd, wd)` — remove a watch from an inotify instance.
#[inline]
#[allow(unsafe_code)]
pub fn sys_inotify_rm_watch(fd: i32, wd: i32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_INOTIFY_RM_WATCH, fd as usize, wd as usize) };
    syscall_result(ret).map(|_| ())
}

// -------------------------------------------------------------------------
// Message queue syscall wrappers
// -------------------------------------------------------------------------

/// `mq_open(name, oflag, mode, attr)` — open a message queue.
///
/// # Safety
///
/// `name` must be a valid NUL-terminated string.
/// `attr` may be null or must point to a valid mq_attr structure.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_mq_open(name: *const u8, oflag: i32, mode: u32, attr: usize) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_MQ_OPEN,
            name as usize,
            oflag as usize,
            mode as usize,
            attr,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

/// `mq_unlink(name)` — remove a message queue.
///
/// # Safety
///
/// `name` must be a valid NUL-terminated string.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_mq_unlink(name: *const u8) -> Result<(), i32> {
    let ret = unsafe { raw::syscall1(SYS_MQ_UNLINK, name as usize) };
    syscall_result(ret).map(|_| ())
}

/// `mq_timedsend(mqdes, msg_ptr, msg_len, msg_prio, abs_timeout)` — send a message.
///
/// # Safety
///
/// `msg_ptr` must point to a readable buffer of at least `msg_len` bytes.
/// `abs_timeout` may be null or must point to a valid timespec.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_mq_timedsend(
    mqdes: i32,
    msg_ptr: *const u8,
    msg_len: usize,
    msg_prio: u32,
    abs_timeout: usize,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_MQ_TIMEDSEND,
            mqdes as usize,
            msg_ptr as usize,
            msg_len,
            msg_prio as usize,
            abs_timeout,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `mq_timedreceive(mqdes, msg_ptr, msg_len, msg_prio, abs_timeout)` — receive a message.
///
/// # Safety
///
/// `msg_ptr` must point to a writable buffer of at least `msg_len` bytes.
/// `msg_prio` may be null or must point to a valid u32.
/// `abs_timeout` may be null or must point to a valid timespec.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_mq_timedreceive(
    mqdes: i32,
    msg_ptr: *mut u8,
    msg_len: usize,
    msg_prio: usize,
    abs_timeout: usize,
) -> Result<isize, i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_MQ_TIMEDRECEIVE,
            mqdes as usize,
            msg_ptr as usize,
            msg_len,
            msg_prio,
            abs_timeout,
        )
    };
    syscall_result(ret).map(|v| v as isize)
}

/// `mq_notify(mqdes, sevp)` — register for message arrival notification.
///
/// # Safety
///
/// `sevp` may be null or must point to a valid sigevent structure.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_mq_notify(mqdes: i32, sevp: usize) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_MQ_NOTIFY, mqdes as usize, sevp) };
    syscall_result(ret).map(|_| ())
}

/// `mq_getsetattr(mqdes, newattr, oldattr)` — get/set message queue attributes.
///
/// # Safety
///
/// `newattr` may be null or must point to a valid mq_attr structure.
/// `oldattr` may be null or must point to a valid mq_attr structure.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_mq_getsetattr(mqdes: i32, newattr: usize, oldattr: usize) -> Result<(), i32> {
    let ret = unsafe { raw::syscall3(SYS_MQ_GETSETATTR, mqdes as usize, newattr, oldattr) };
    syscall_result(ret).map(|_| ())
}

// -------------------------------------------------------------------------
// Signal/pidfd syscall wrappers
// -------------------------------------------------------------------------

/// `signalfd4(fd, mask, sizemask, flags)` — create/update a signal file descriptor.
///
/// # Safety
///
/// `mask` must point to a valid sigset_t of `sizemask` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_signalfd4(
    fd: i32,
    mask: *const u8,
    sizemask: usize,
    flags: i32,
) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_SIGNALFD4,
            fd as usize,
            mask as usize,
            sizemask,
            flags as usize,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

/// `pidfd_open(pid, flags)` — obtain a file descriptor for a process.
#[inline]
#[allow(unsafe_code)]
pub fn sys_pidfd_open(pid: i32, flags: u32) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall2(SYS_PIDFD_OPEN, pid as usize, flags as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `pidfd_send_signal(pidfd, sig, info, flags)` — send a signal to a process via pidfd.
///
/// # Safety
///
/// `info` may be null or must point to a valid siginfo_t.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_pidfd_send_signal(
    pidfd: i32,
    sig: i32,
    info: usize,
    flags: u32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_PIDFD_SEND_SIGNAL,
            pidfd as usize,
            sig as usize,
            info,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

// -------------------------------------------------------------------------
// Timer syscall wrappers
// -------------------------------------------------------------------------

/// `timer_create(clockid, sevp, timerid)` — create a POSIX per-process timer.
///
/// # Safety
///
/// `sevp` may be null or must point to a valid sigevent.
/// `timerid` must point to a valid timer_t.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_timer_create(clockid: i32, sevp: usize, timerid: *mut i32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall3(SYS_TIMER_CREATE, clockid as usize, sevp, timerid as usize) };
    syscall_result(ret).map(|_| ())
}

/// `timer_create(clockid, sevp, timerid)` using the typed Linux `SIGEV_THREAD_ID` sigevent layout.
///
/// # Safety
///
/// `timerid` must point to a valid timer ID output location.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_timer_create_sigevent(
    clockid: i32,
    sevp: &SigEventThreadId,
    timerid: *mut i32,
) -> Result<(), i32> {
    unsafe { sys_timer_create(clockid, (sevp as *const SigEventThreadId) as usize, timerid) }
}

/// `timer_settime(timerid, flags, new_value, old_value)` — arm/disarm a POSIX timer.
///
/// # Safety
///
/// `new_value` must point to a valid itimerspec.
/// `old_value` may be null or must point to a valid itimerspec.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_timer_settime(
    timerid: i32,
    flags: i32,
    new_value: *const u8,
    old_value: *mut u8,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_TIMER_SETTIME,
            timerid as usize,
            flags as usize,
            new_value as usize,
            old_value as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `timer_gettime(timerid, curr_value)` — get remaining time of a POSIX timer.
///
/// # Safety
///
/// `curr_value` must point to a valid itimerspec.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_timer_gettime(timerid: i32, curr_value: *mut u8) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_TIMER_GETTIME, timerid as usize, curr_value as usize) };
    syscall_result(ret).map(|_| ())
}

/// `timer_getoverrun(timerid)` — get overrun count for a POSIX timer.
#[inline]
#[allow(unsafe_code)]
pub fn sys_timer_getoverrun(timerid: i32) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall1(SYS_TIMER_GETOVERRUN, timerid as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `timer_delete(timerid)` — delete a POSIX timer.
#[inline]
#[allow(unsafe_code)]
pub fn sys_timer_delete(timerid: i32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall1(SYS_TIMER_DELETE, timerid as usize) };
    syscall_result(ret).map(|_| ())
}

// -------------------------------------------------------------------------
// SysV IPC syscall wrappers
// -------------------------------------------------------------------------

/// `shmget(key, size, shmflg)` — get a System V shared memory segment.
#[inline]
#[allow(unsafe_code)]
pub fn sys_shmget(key: i32, size: usize, shmflg: i32) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall3(SYS_SHMGET, key as usize, size, shmflg as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `shmctl(shmid, cmd, buf)` — System V shared memory control.
///
/// # Safety
///
/// `buf` may be null or must point to a valid shmid_ds structure.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_shmctl(shmid: i32, cmd: i32, buf: *mut u8) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall3(SYS_SHMCTL, shmid as usize, cmd as usize, buf as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `shmat(shmid, shmaddr, shmflg)` — attach a shared memory segment.
///
/// # Safety
///
/// `shmaddr` may be null or must be a valid address hint.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_shmat(shmid: i32, shmaddr: usize, shmflg: i32) -> Result<usize, i32> {
    let ret = unsafe { raw::syscall3(SYS_SHMAT, shmid as usize, shmaddr, shmflg as usize) };
    syscall_result(ret)
}

/// `shmdt(shmaddr)` — detach a shared memory segment.
///
/// # Safety
///
/// `shmaddr` must be a valid address of an attached shared memory segment.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_shmdt(shmaddr: usize) -> Result<(), i32> {
    let ret = unsafe { raw::syscall1(SYS_SHMDT, shmaddr) };
    syscall_result(ret).map(|_| ())
}

/// `semget(key, nsems, semflg)` — get a System V semaphore set.
#[inline]
#[allow(unsafe_code)]
pub fn sys_semget(key: i32, nsems: i32, semflg: i32) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall3(SYS_SEMGET, key as usize, nsems as usize, semflg as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `semctl(semid, semnum, cmd, arg)` — System V semaphore control.
#[inline]
#[allow(unsafe_code)]
pub fn sys_semctl(semid: i32, semnum: i32, cmd: i32, arg: usize) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_SEMCTL,
            semid as usize,
            semnum as usize,
            cmd as usize,
            arg,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

/// `semop(semid, sops, nsops)` — System V semaphore operations.
///
/// # Safety
///
/// `sops` must point to a valid array of at least `nsops` sembuf structures.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_semop(semid: i32, sops: *const u8, nsops: usize) -> Result<(), i32> {
    let ret = unsafe { raw::syscall3(SYS_SEMOP, semid as usize, sops as usize, nsops) };
    syscall_result(ret).map(|_| ())
}

/// `msgget(key, msgflg)` — get a System V message queue.
#[inline]
#[allow(unsafe_code)]
pub fn sys_msgget(key: i32, msgflg: i32) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall2(SYS_MSGGET, key as usize, msgflg as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `msgctl(msqid, cmd, buf)` — System V message queue control.
///
/// # Safety
///
/// `buf` may be null or must point to a valid msqid_ds structure.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_msgctl(msqid: i32, cmd: i32, buf: *mut u8) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall3(SYS_MSGCTL, msqid as usize, cmd as usize, buf as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `msgsnd(msqid, msgp, msgsz, msgflg)` — send a message to a queue.
///
/// # Safety
///
/// `msgp` must point to a valid msgbuf structure with at least `msgsz` bytes of data.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_msgsnd(
    msqid: i32,
    msgp: *const u8,
    msgsz: usize,
    msgflg: i32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_MSGSND,
            msqid as usize,
            msgp as usize,
            msgsz,
            msgflg as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `msgrcv(msqid, msgp, msgsz, msgtyp, msgflg)` — receive a message from a queue.
///
/// # Safety
///
/// `msgp` must point to a writable msgbuf with space for at least `msgsz` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_msgrcv(
    msqid: i32,
    msgp: *mut u8,
    msgsz: usize,
    msgtyp: isize,
    msgflg: i32,
) -> Result<isize, i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_MSGRCV,
            msqid as usize,
            msgp as usize,
            msgsz,
            msgtyp as usize,
            msgflg as usize,
        )
    };
    syscall_result(ret).map(|v| v as isize)
}

// -------------------------------------------------------------------------
// Timer/interval syscall wrappers
// -------------------------------------------------------------------------

/// `setitimer(which, new_value, old_value)` — set interval timer.
///
/// # Safety
///
/// `new_value` must point to a valid itimerval.
/// `old_value` may be null or must point to a valid itimerval.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_setitimer(
    which: i32,
    new_value: *const u8,
    old_value: *mut u8,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall3(
            SYS_SETITIMER,
            which as usize,
            new_value as usize,
            old_value as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `getitimer(which, curr_value)` — get interval timer.
///
/// # Safety
///
/// `curr_value` must point to a valid itimerval.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_getitimer(which: i32, curr_value: *mut u8) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_GETITIMER, which as usize, curr_value as usize) };
    syscall_result(ret).map(|_| ())
}

// -------------------------------------------------------------------------
// Memory advisory syscall wrappers
// -------------------------------------------------------------------------

/// `mincore(addr, length, vec)` — determine whether pages are resident.
///
/// # Safety
///
/// `addr` must be page-aligned.
/// `vec` must point to a buffer with at least ceil(length/PAGE_SIZE) bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_mincore(addr: usize, length: usize, vec: *mut u8) -> Result<(), i32> {
    let ret = unsafe { raw::syscall3(SYS_MINCORE, addr, length, vec as usize) };
    syscall_result(ret).map(|_| ())
}

/// `fadvise64(fd, offset, len, advice)` — predeclare access pattern for file data.
#[inline]
#[allow(unsafe_code)]
pub fn sys_fadvise64(fd: i32, offset: i64, len: i64, advice: i32) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_FADVISE64,
            fd as usize,
            offset as usize,
            len as usize,
            advice as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `readahead(fd, offset, count)` — initiate file readahead.
#[inline]
#[allow(unsafe_code)]
pub fn sys_readahead(fd: i32, offset: i64, count: usize) -> Result<isize, i32> {
    let ret = unsafe { raw::syscall3(SYS_READAHEAD, fd as usize, offset as usize, count) };
    syscall_result(ret).map(|v| v as isize)
}

// -------------------------------------------------------------------------
// Multi-message socket syscall wrappers
// -------------------------------------------------------------------------

/// `sendmmsg(sockfd, msgvec, vlen, flags)` — send multiple messages.
///
/// # Safety
///
/// `msgvec` must point to a valid array of at least `vlen` mmsghdr structures.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_sendmmsg(
    sockfd: i32,
    msgvec: *mut u8,
    vlen: u32,
    flags: i32,
) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_SENDMMSG,
            sockfd as usize,
            msgvec as usize,
            vlen as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

/// `recvmmsg(sockfd, msgvec, vlen, flags, timeout)` — receive multiple messages.
///
/// # Safety
///
/// `msgvec` must point to a valid array of at least `vlen` mmsghdr structures.
/// `timeout` may be null or must point to a valid timespec.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_recvmmsg(
    sockfd: i32,
    msgvec: *mut u8,
    vlen: u32,
    flags: i32,
    timeout: usize,
) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_RECVMMSG,
            sockfd as usize,
            msgvec as usize,
            vlen as usize,
            flags as usize,
            timeout,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

// -------------------------------------------------------------------------
// Namespace/container syscall wrappers
// -------------------------------------------------------------------------

/// `setns(fd, nstype)` — reassociate with a namespace.
#[inline]
#[allow(unsafe_code)]
pub fn sys_setns(fd: i32, nstype: i32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_SETNS, fd as usize, nstype as usize) };
    syscall_result(ret).map(|_| ())
}

/// `unshare(flags)` — disassociate parts of the process execution context.
#[inline]
#[allow(unsafe_code)]
pub fn sys_unshare(flags: i32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall1(SYS_UNSHARE, flags as usize) };
    syscall_result(ret).map(|_| ())
}

/// `chroot(path)` — change root directory.
///
/// # Safety
///
/// `path` must be a valid NUL-terminated string.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_chroot(path: *const u8) -> Result<(), i32> {
    let ret = unsafe { raw::syscall1(SYS_CHROOT, path as usize) };
    syscall_result(ret).map(|_| ())
}

/// `pivot_root(new_root, put_old)` — change root filesystem.
///
/// # Safety
///
/// Both pointers must be valid NUL-terminated strings.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_pivot_root(new_root: *const u8, put_old: *const u8) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_PIVOT_ROOT, new_root as usize, put_old as usize) };
    syscall_result(ret).map(|_| ())
}

/// `umount2(target, flags)` — unmount filesystem.
///
/// # Safety
///
/// `target` must be a valid NUL-terminated string.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_umount2(target: *const u8, flags: i32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_UMOUNT2, target as usize, flags as usize) };
    syscall_result(ret).map(|_| ())
}

/// `sethostname(name, len)` — set hostname.
///
/// # Safety
///
/// `name` must point to at least `len` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_sethostname(name: *const u8, len: usize) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_SETHOSTNAME, name as usize, len) };
    syscall_result(ret).map(|_| ())
}

/// `setdomainname(name, len)` — set NIS domain name.
///
/// # Safety
///
/// `name` must point to at least `len` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_setdomainname(name: *const u8, len: usize) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_SETDOMAINNAME, name as usize, len) };
    syscall_result(ret).map(|_| ())
}

// -------------------------------------------------------------------------
// Credentials syscall wrappers
// -------------------------------------------------------------------------

/// `getresuid(ruid, euid, suid)` — get real, effective, and saved user IDs.
///
/// # Safety
///
/// All pointers must be valid writable locations for uid_t.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_getresuid(ruid: *mut u32, euid: *mut u32, suid: *mut u32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall3(SYS_GETRESUID, ruid as usize, euid as usize, suid as usize) };
    syscall_result(ret).map(|_| ())
}

/// `getresgid(rgid, egid, sgid)` — get real, effective, and saved group IDs.
///
/// # Safety
///
/// All pointers must be valid writable locations for gid_t.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_getresgid(rgid: *mut u32, egid: *mut u32, sgid: *mut u32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall3(SYS_GETRESGID, rgid as usize, egid as usize, sgid as usize) };
    syscall_result(ret).map(|_| ())
}

/// `setresuid(ruid, euid, suid)` — set real, effective, and saved user IDs.
#[inline]
#[allow(unsafe_code)]
pub fn sys_setresuid(ruid: u32, euid: u32, suid: u32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall3(SYS_SETRESUID, ruid as usize, euid as usize, suid as usize) };
    syscall_result(ret).map(|_| ())
}

/// `setresgid(rgid, egid, sgid)` — set real, effective, and saved group IDs.
#[inline]
#[allow(unsafe_code)]
pub fn sys_setresgid(rgid: u32, egid: u32, sgid: u32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall3(SYS_SETRESGID, rgid as usize, egid as usize, sgid as usize) };
    syscall_result(ret).map(|_| ())
}

// -------------------------------------------------------------------------
// System admin syscall wrappers
// -------------------------------------------------------------------------

/// `acct(filename)` — switch process accounting on or off.
///
/// # Safety
///
/// `filename` may be null or must be a valid NUL-terminated string.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_acct(filename: *const u8) -> Result<(), i32> {
    let ret = unsafe { raw::syscall1(SYS_ACCT, filename as usize) };
    syscall_result(ret).map(|_| ())
}

/// `reboot(magic, magic2, cmd)` — reboot or enable/disable Ctrl-Alt-Del.
#[inline]
#[allow(unsafe_code)]
pub fn sys_reboot(magic: u32, magic2: u32, cmd: i32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall3(SYS_REBOOT, magic as usize, magic2 as usize, cmd as usize) };
    syscall_result(ret).map(|_| ())
}

/// `swapon(path, swapflags)` — enable swap area.
///
/// # Safety
///
/// `path` must be a valid NUL-terminated string.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_swapon(path: *const u8, swapflags: i32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_SWAPON, path as usize, swapflags as usize) };
    syscall_result(ret).map(|_| ())
}

/// `swapoff(path)` — disable swap area.
///
/// # Safety
///
/// `path` must be a valid NUL-terminated string.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_swapoff(path: *const u8) -> Result<(), i32> {
    let ret = unsafe { raw::syscall1(SYS_SWAPOFF, path as usize) };
    syscall_result(ret).map(|_| ())
}

/// `sysinfo(info)` — return system information.
///
/// # Safety
///
/// `info` must point to a valid sysinfo structure.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_sysinfo(info: *mut Sysinfo) -> Result<(), i32> {
    let ret = unsafe { raw::syscall1(SYS_SYSINFO, info as usize) };
    syscall_result(ret).map(|_| ())
}

// -------------------------------------------------------------------------
// Resource limit syscall wrappers
// -------------------------------------------------------------------------

/// `getrlimit(resource, rlim)` — get resource limits.
///
/// # Safety
///
/// `rlim` must point to a valid rlimit structure.
#[inline]
#[allow(unsafe_code)]
#[cfg(target_arch = "x86_64")]
pub unsafe fn sys_getrlimit(resource: i32, rlim: *mut u8) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_GETRLIMIT, resource as usize, rlim as usize) };
    syscall_result(ret).map(|_| ())
}

// On aarch64, use prlimit64 for getrlimit functionality
#[inline]
#[allow(unsafe_code)]
#[cfg(target_arch = "aarch64")]
pub unsafe fn sys_getrlimit(resource: i32, rlim: *mut u8) -> Result<(), i32> {
    // Use prlimit64 with pid=0, new_limit=null to get current limits
    let ret = unsafe { raw::syscall4(SYS_PRLIMIT64, 0, resource as usize, 0, rlim as usize) };
    syscall_result(ret).map(|_| ())
}

// -------------------------------------------------------------------------
// Signal/thread syscall wrappers
// -------------------------------------------------------------------------

/// `tgkill(tgid, tid, sig)` — send signal to specific thread.
#[inline]
#[allow(unsafe_code)]
pub fn sys_tgkill(tgid: i32, tid: i32, sig: i32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall3(SYS_TGKILL, tgid as usize, tid as usize, sig as usize) };
    syscall_result(ret).map(|_| ())
}

/// `tkill(tid, sig)` — send signal to thread (deprecated, use tgkill).
#[inline]
#[allow(unsafe_code)]
pub fn sys_tkill(tid: i32, sig: i32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_TKILL, tid as usize, sig as usize) };
    syscall_result(ret).map(|_| ())
}

/// `rt_sigqueueinfo(tgid, sig, uinfo)` — queue a signal and data.
///
/// # Safety
///
/// `uinfo` must point to a valid siginfo_t structure.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_rt_sigqueueinfo(tgid: i32, sig: i32, uinfo: *const u8) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall3(
            SYS_RT_SIGQUEUEINFO,
            tgid as usize,
            sig as usize,
            uinfo as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `rt_tgsigqueueinfo(tgid, tid, sig, uinfo)` — queue a signal to a specific thread.
///
/// # Safety
///
/// `uinfo` must point to a valid siginfo_t structure.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_rt_tgsigqueueinfo(
    tgid: i32,
    tid: i32,
    sig: i32,
    uinfo: *const u8,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_RT_TGSIGQUEUEINFO,
            tgid as usize,
            tid as usize,
            sig as usize,
            uinfo as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

// -------------------------------------------------------------------------
// File stat syscall wrappers
// -------------------------------------------------------------------------

/// `newfstatat(dirfd, pathname, statbuf, flags)` — get file status.
///
/// # Safety
///
/// `pathname` must be a valid NUL-terminated string.
/// `statbuf` must point to a valid stat structure.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_newfstatat(
    dirfd: i32,
    pathname: *const u8,
    statbuf: *mut u8,
    flags: i32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_NEWFSTATAT,
            dirfd as usize,
            pathname as usize,
            statbuf as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `statx(dirfd, pathname, flags, mask, statxbuf)` — get extended file status.
///
/// # Safety
///
/// `pathname` must be a valid NUL-terminated string (or empty with AT_EMPTY_PATH).
/// `statxbuf` must point to a valid statx structure.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_statx(
    dirfd: i32,
    pathname: *const u8,
    flags: i32,
    mask: u32,
    statxbuf: *mut u8,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_STATX,
            dirfd as usize,
            pathname as usize,
            flags as usize,
            mask as usize,
            statxbuf as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

// -------------------------------------------------------------------------
// File creation syscall wrappers
// -------------------------------------------------------------------------

/// `mknodat(dirfd, pathname, mode, dev)` — create a special or ordinary file.
///
/// # Safety
///
/// `pathname` must be a valid NUL-terminated string.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_mknodat(dirfd: i32, pathname: *const u8, mode: u32, dev: u64) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_MKNODAT,
            dirfd as usize,
            pathname as usize,
            mode as usize,
            dev as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

// -------------------------------------------------------------------------
// Process execution syscall wrappers
// -------------------------------------------------------------------------

/// `execveat(dirfd, pathname, argv, envp, flags)` — execute program relative to dirfd.
///
/// # Safety
///
/// `pathname` must be a valid NUL-terminated string (or empty with AT_EMPTY_PATH).
/// `argv` and `envp` must be null-terminated arrays of pointers to NUL-terminated strings.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_execveat(
    dirfd: i32,
    pathname: *const u8,
    argv: *const *const u8,
    envp: *const *const u8,
    flags: i32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_EXECVEAT,
            dirfd as usize,
            pathname as usize,
            argv as usize,
            envp as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

// -------------------------------------------------------------------------
// Pidfd syscall wrappers
// -------------------------------------------------------------------------

/// `pidfd_getfd(pidfd, targetfd, flags)` — obtain a duplicate of another process's fd.
#[inline]
#[allow(unsafe_code)]
pub fn sys_pidfd_getfd(pidfd: i32, targetfd: i32, flags: u32) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall3(
            SYS_PIDFD_GETFD,
            pidfd as usize,
            targetfd as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

// -------------------------------------------------------------------------
// Memory management syscall wrappers
// -------------------------------------------------------------------------

/// `brk(addr)` — change data segment size.
///
/// Returns the new program break on success, or the current break on failure.
/// Unlike the libc wrapper, this returns the raw syscall result.
#[inline]
#[allow(unsafe_code)]
pub fn sys_brk(addr: usize) -> usize {
    unsafe { raw::syscall1(SYS_BRK, addr) }
}

// -------------------------------------------------------------------------
// Specialized syscall wrappers
// -------------------------------------------------------------------------

/// `name_to_handle_at(dirfd, path, handle, mount_id, flags)` — obtain handle for a pathname.
///
/// # Safety
///
/// `pathname` must be a valid null-terminated C string. `handle` and `mount_id`
/// must point to valid writable memory.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_name_to_handle_at(
    dirfd: i32,
    pathname: *const u8,
    handle: *mut u8,
    mount_id: *mut i32,
    flags: i32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_NAME_TO_HANDLE_AT,
            dirfd as usize,
            pathname as usize,
            handle as usize,
            mount_id as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `open_by_handle_at(mount_fd, handle, flags)` — open by handle returned from name_to_handle_at.
///
/// # Safety
///
/// `handle` must point to a valid file_handle structure.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_open_by_handle_at(
    mount_fd: i32,
    handle: *const u8,
    flags: i32,
) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall3(
            SYS_OPEN_BY_HANDLE_AT,
            mount_fd as usize,
            handle as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

/// `fanotify_init(flags, event_f_flags)` — create and initialize fanotify group.
#[inline]
#[allow(unsafe_code)]
pub fn sys_fanotify_init(flags: u32, event_f_flags: u32) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall2(SYS_FANOTIFY_INIT, flags as usize, event_f_flags as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `fanotify_mark(fanotify_fd, flags, mask, dirfd, pathname)` — add, remove, or modify an fanotify mark.
///
/// # Safety
///
/// `pathname` must be a valid null-terminated C string or null.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_fanotify_mark(
    fanotify_fd: i32,
    flags: u32,
    mask: u64,
    dirfd: i32,
    pathname: *const u8,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_FANOTIFY_MARK,
            fanotify_fd as usize,
            flags as usize,
            mask as usize,
            dirfd as usize,
            pathname as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `seccomp(operation, flags, args)` — operate on Secure Computing state.
///
/// # Safety
///
/// `args` must point to a valid seccomp filter structure when required by the operation.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_seccomp(operation: u32, flags: u32, args: *const u8) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall3(
            SYS_SECCOMP,
            operation as usize,
            flags as usize,
            args as usize,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

/// `capget(hdrp, datap)` — get capabilities of a process.
///
/// # Safety
///
/// `hdrp` and `datap` must point to valid capability structures.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_capget(hdrp: *mut u8, datap: *mut u8) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_CAPGET, hdrp as usize, datap as usize) };
    syscall_result(ret).map(|_| ())
}

/// `capget(hdrp, datap)` — typed Linux capability fetch helper.
///
/// # Safety
///
/// `hdrp` must be valid. `datap` may be null for version probing or point to writable capability words.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_capget_data(
    hdrp: *mut CapUserHeader,
    datap: *mut CapUserData,
) -> Result<(), i32> {
    unsafe { sys_capget(hdrp.cast::<u8>(), datap.cast::<u8>()) }
}

/// `capset(hdrp, datap)` — set capabilities of a process.
///
/// # Safety
///
/// `hdrp` and `datap` must point to valid capability structures.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_capset(hdrp: *const u8, datap: *const u8) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_CAPSET, hdrp as usize, datap as usize) };
    syscall_result(ret).map(|_| ())
}

/// `capset(hdrp, datap)` — typed Linux capability update helper.
///
/// # Safety
///
/// `hdrp` and `datap` must point to readable capability structures.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_capset_data(
    hdrp: *const CapUserHeader,
    datap: *const CapUserData,
) -> Result<(), i32> {
    unsafe { sys_capset(hdrp.cast::<u8>(), datap.cast::<u8>()) }
}

/// `membarrier(cmd, flags, cpu_id)` — issue memory barriers.
#[inline]
#[allow(unsafe_code)]
pub fn sys_membarrier(cmd: i32, flags: u32, cpu_id: i32) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall3(
            SYS_MEMBARRIER,
            cmd as usize,
            flags as usize,
            cpu_id as usize,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

/// `io_setup(nr_events, ctxp)` — create an asynchronous I/O context.
///
/// # Safety
///
/// `ctxp` must point to a valid writable location for the context id.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_io_setup(nr_events: u32, ctxp: *mut usize) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_IO_SETUP, nr_events as usize, ctxp as usize) };
    syscall_result(ret).map(|_| ())
}

/// `io_destroy(ctx_id)` — destroy an asynchronous I/O context.
#[inline]
#[allow(unsafe_code)]
pub fn sys_io_destroy(ctx_id: usize) -> Result<(), i32> {
    let ret = unsafe { raw::syscall1(SYS_IO_DESTROY, ctx_id) };
    syscall_result(ret).map(|_| ())
}

/// `io_submit(ctx_id, nr, iocbpp)` — submit asynchronous I/O blocks.
///
/// # Safety
///
/// `iocbpp` must point to an array of `nr` valid iocb pointers.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_io_submit(ctx_id: usize, nr: i64, iocbpp: *mut *mut u8) -> Result<i64, i32> {
    let ret = unsafe { raw::syscall3(SYS_IO_SUBMIT, ctx_id, nr as usize, iocbpp as usize) };
    syscall_result(ret).map(|v| v as i64)
}

/// `io_cancel(ctx_id, iocb, result)` — cancel an outstanding asynchronous I/O operation.
///
/// # Safety
///
/// `iocb` and `result` must point to valid structures.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_io_cancel(ctx_id: usize, iocb: *mut u8, result: *mut u8) -> Result<(), i32> {
    let ret = unsafe { raw::syscall3(SYS_IO_CANCEL, ctx_id, iocb as usize, result as usize) };
    syscall_result(ret).map(|_| ())
}

/// `io_getevents(ctx_id, min_nr, nr, events, timeout)` — read asynchronous I/O events.
///
/// # Safety
///
/// `events` must point to an array of at least `nr` io_event structures.
/// `timeout` must be a valid timespec pointer or null.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_io_getevents(
    ctx_id: usize,
    min_nr: i64,
    nr: i64,
    events: *mut u8,
    timeout: *mut u8,
) -> Result<i64, i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_IO_GETEVENTS,
            ctx_id,
            min_nr as usize,
            nr as usize,
            events as usize,
            timeout as usize,
        )
    };
    syscall_result(ret).map(|v| v as i64)
}

/// `pkey_alloc(flags, access_rights)` — allocate a protection key.
#[inline]
#[allow(unsafe_code)]
pub fn sys_pkey_alloc(flags: u32, access_rights: u32) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall2(SYS_PKEY_ALLOC, flags as usize, access_rights as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `pkey_free(pkey)` — free a protection key.
#[inline]
#[allow(unsafe_code)]
pub fn sys_pkey_free(pkey: i32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall1(SYS_PKEY_FREE, pkey as usize) };
    syscall_result(ret).map(|_| ())
}

/// `pkey_mprotect(addr, len, prot, pkey)` — set protection on a region of memory with pkey.
///
/// # Safety
///
/// `addr` must be page-aligned and the range must be valid mapped memory.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_pkey_mprotect(
    addr: *mut u8,
    len: usize,
    prot: i32,
    pkey: i32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_PKEY_MPROTECT,
            addr as usize,
            len,
            prot as usize,
            pkey as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

// -------------------------------------------------------------------------
// io_uring syscall wrappers
// -------------------------------------------------------------------------

/// `io_uring_setup(entries, params)` — setup an io_uring instance.
///
/// # Safety
///
/// `params` must point to a valid io_uring_params structure.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_io_uring_setup(entries: u32, params: *mut u8) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall2(SYS_IO_URING_SETUP, entries as usize, params as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// Typed `io_uring_setup(entries, params)` helper over `struct io_uring_params`.
///
/// # Safety
///
/// `params` must point to writable `IoUringParams` storage.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_io_uring_setup_params(
    entries: u32,
    params: *mut IoUringParams,
) -> Result<i32, i32> {
    unsafe { sys_io_uring_setup(entries, params.cast::<u8>()) }
}

/// `io_uring_enter(fd, to_submit, min_complete, flags, sig)` — enter an io_uring instance.
///
/// # Safety
///
/// `sig` must be a valid sigset pointer or null.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_io_uring_enter(
    fd: i32,
    to_submit: u32,
    min_complete: u32,
    flags: u32,
    sig: *const u8,
    sigsetsize: usize,
) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall6(
            SYS_IO_URING_ENTER,
            fd as usize,
            to_submit as usize,
            min_complete as usize,
            flags as usize,
            sig as usize,
            sigsetsize,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

/// Convenience helper for `io_uring_enter(..., IORING_ENTER_SQ_WAKEUP, ...)`.
#[inline]
pub fn sys_io_uring_enter_sqpoll_wakeup(fd: i32) -> Result<i32, i32> {
    // SAFETY: passes a null signal-mask pointer with a zero size, matching the
    // kernel contract for the no-signal-mask form of io_uring_enter.
    unsafe { sys_io_uring_enter(fd, 0, 0, IORING_ENTER_SQ_WAKEUP, core::ptr::null(), 0) }
}

/// `io_uring_register(fd, opcode, arg, nr_args)` — register files or user buffers for io_uring.
///
/// # Safety
///
/// `arg` must point to valid data appropriate for the opcode.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_io_uring_register(
    fd: i32,
    opcode: u32,
    arg: *const u8,
    nr_args: u32,
) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_IO_URING_REGISTER,
            fd as usize,
            opcode as usize,
            arg as usize,
            nr_args as usize,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

// -------------------------------------------------------------------------
// Misc process/kernel syscall wrappers
// -------------------------------------------------------------------------

/// `kcmp(pid1, pid2, type, idx1, idx2)` — compare two processes to determine if they share a kernel resource.
#[inline]
#[allow(unsafe_code)]
pub fn sys_kcmp(pid1: i32, pid2: i32, type_: i32, idx1: u64, idx2: u64) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_KCMP,
            pid1 as usize,
            pid2 as usize,
            type_ as usize,
            idx1 as usize,
            idx2 as usize,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

/// `ioprio_set(which, who, ioprio)` — set I/O scheduling class and priority.
#[inline]
#[allow(unsafe_code)]
pub fn sys_ioprio_set(which: i32, who: i32, ioprio: i32) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall3(
            SYS_IOPRIO_SET,
            which as usize,
            who as usize,
            ioprio as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `ioprio_get(which, who)` — get I/O scheduling class and priority.
#[inline]
#[allow(unsafe_code)]
pub fn sys_ioprio_get(which: i32, who: i32) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall2(SYS_IOPRIO_GET, which as usize, who as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `userfaultfd(flags)` — create a userfaultfd object.
#[inline]
#[allow(unsafe_code)]
pub fn sys_userfaultfd(flags: i32) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall1(SYS_USERFAULTFD, flags as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `ioctl(fd, UFFDIO_API, api)` — negotiate the userfaultfd API and feature set.
///
/// # Safety
///
/// `api` must point to a valid writable `uffdio_api` structure.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_userfaultfd_api(fd: i32, api: *mut UffdApi) -> Result<(), i32> {
    unsafe { sys_ioctl(fd, UFFDIO_API, api as usize) }.map(|_| ())
}

/// `sync_file_range(fd, offset, nbytes, flags)` — sync a file segment with disk.
#[inline]
#[allow(unsafe_code)]
pub fn sys_sync_file_range(fd: i32, offset: i64, nbytes: i64, flags: u32) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_SYNC_FILE_RANGE,
            fd as usize,
            offset as usize,
            nbytes as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `remap_file_pages(addr, size, prot, pgoff, flags)` — create a nonlinear file mapping.
///
/// # Safety
///
/// `addr` must be page-aligned and point to a valid mapped region.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_remap_file_pages(
    addr: *mut u8,
    size: usize,
    prot: i32,
    pgoff: usize,
    flags: i32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_REMAP_FILE_PAGES,
            addr as usize,
            size,
            prot as usize,
            pgoff,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `sched_setattr(pid, attr, flags)` — set scheduling policy and attributes.
///
/// # Safety
///
/// `attr` must point to a valid sched_attr structure.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_sched_setattr(pid: i32, attr: *const SchedAttr, flags: u32) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall3(
            SYS_SCHED_SETATTR,
            pid as usize,
            attr as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `sched_getattr(pid, attr, size, flags)` — fetch scheduling policy and attributes.
///
/// # Safety
///
/// `attr` must point to a writable sched_attr structure of at least `size` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_sched_getattr(pid: i32, attr: *mut u8, size: u32, flags: u32) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_SCHED_GETATTR,
            pid as usize,
            attr as usize,
            size as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `quotactl(cmd, special, id, addr)` — manipulate disk quotas.
///
/// # Safety
///
/// `special` must be a valid null-terminated path. `addr` must point to valid quota data.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_quotactl(
    cmd: i32,
    special: *const u8,
    id: i32,
    addr: *mut u8,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_QUOTACTL,
            cmd as usize,
            special as usize,
            id as usize,
            addr as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `lookup_dcookie(cookie, buffer, len)` — return a directory entry's path.
///
/// # Safety
///
/// `buffer` must point to a writable region of at least `len` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_lookup_dcookie(cookie: u64, buffer: *mut u8, len: usize) -> Result<usize, i32> {
    let ret = unsafe { raw::syscall3(SYS_LOOKUP_DCOOKIE, cookie as usize, buffer as usize, len) };
    syscall_result(ret)
}

/// `perf_event_open(attr, pid, cpu, group_fd, flags)` — set up performance monitoring.
///
/// # Safety
///
/// `attr` must point to a valid perf_event_attr structure.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_perf_event_open(
    attr: *const u8,
    pid: i32,
    cpu: i32,
    group_fd: i32,
    flags: u32,
) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_PERF_EVENT_OPEN,
            attr as usize,
            pid as usize,
            cpu as usize,
            group_fd as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

/// `add_key(type, description, payload, plen, ringid)` — add a key to the kernel's key management facility.
///
/// # Safety
///
/// `type_`, `description` must be valid null-terminated strings. `payload` must be valid for `plen` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_add_key(
    type_: *const u8,
    description: *const u8,
    payload: *const u8,
    plen: usize,
    ringid: i32,
) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_ADD_KEY,
            type_ as usize,
            description as usize,
            payload as usize,
            plen,
            ringid as usize,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

/// `request_key(type, description, callout_info, dest_keyring)` — request a key from the kernel's key management facility.
///
/// # Safety
///
/// `type_`, `description`, and `callout_info` must be valid null-terminated strings or null.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_request_key(
    type_: *const u8,
    description: *const u8,
    callout_info: *const u8,
    dest_keyring: i32,
) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_REQUEST_KEY,
            type_ as usize,
            description as usize,
            callout_info as usize,
            dest_keyring as usize,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

/// `keyctl(operation, arg2, arg3, arg4, arg5)` — manipulate the kernel's key management facility.
#[inline]
#[allow(unsafe_code)]
pub fn sys_keyctl(operation: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> Result<i64, i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_KEYCTL,
            operation as usize,
            arg2 as usize,
            arg3 as usize,
            arg4 as usize,
            arg5 as usize,
        )
    };
    syscall_result(ret).map(|v| v as i64)
}

/// `statfs(path, buf)` — get filesystem statistics.
///
/// # Safety
///
/// `path` must be a valid null-terminated string. `buf` must point to a valid `StatFs`.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_statfs(path: *const u8, buf: *mut StatFs) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_STATFS, path as usize, buf as usize) };
    syscall_result(ret).map(|_| ())
}

/// `fstatfs(fd, buf)` — get filesystem statistics.
///
/// # Safety
///
/// `buf` must point to a valid writable `StatFs`.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_fstatfs(fd: i32, buf: *mut StatFs) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_FSTATFS, fd as usize, buf as usize) };
    syscall_result(ret).map(|_| ())
}

/// `landlock_create_ruleset(attr, size, flags)` — create a new Landlock ruleset.
///
/// # Safety
///
/// `attr` must point to a valid landlock_ruleset_attr structure or be null.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_landlock_create_ruleset(
    attr: *const u8,
    size: usize,
    flags: u32,
) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall3(
            SYS_LANDLOCK_CREATE_RULESET,
            attr as usize,
            size,
            flags as usize,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

/// `landlock_add_rule(ruleset_fd, rule_type, rule_attr, flags)` — add a new Landlock rule to a ruleset.
///
/// # Safety
///
/// `rule_attr` must point to a valid rule attribute structure appropriate for `rule_type`.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_landlock_add_rule(
    ruleset_fd: i32,
    rule_type: i32,
    rule_attr: *const u8,
    flags: u32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_LANDLOCK_ADD_RULE,
            ruleset_fd as usize,
            rule_type as usize,
            rule_attr as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `landlock_restrict_self(ruleset_fd, flags)` — enforce a Landlock ruleset on the calling thread.
#[inline]
#[allow(unsafe_code)]
pub fn sys_landlock_restrict_self(ruleset_fd: i32, flags: u32) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall2(
            SYS_LANDLOCK_RESTRICT_SELF,
            ruleset_fd as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

// -------------------------------------------------------------------------
// Additional syscall wrappers
// -------------------------------------------------------------------------

/// `personality(persona)` — set the process execution domain.
#[inline]
#[allow(unsafe_code)]
pub fn sys_personality(persona: u32) -> Result<u32, i32> {
    let ret = unsafe { raw::syscall1(SYS_PERSONALITY, persona as usize) };
    syscall_result(ret).map(|v| v as u32)
}

/// `process_madvise(pidfd, iovec, vlen, advice, flags)` — give advice about memory usage for another process.
///
/// # Safety
///
/// `iovec` must point to a valid array of `vlen` iovec structures.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_process_madvise(
    pidfd: i32,
    iovec: *const u8,
    vlen: usize,
    advice: i32,
    flags: u32,
) -> Result<isize, i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_PROCESS_MADVISE,
            pidfd as usize,
            iovec as usize,
            vlen,
            advice as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|v| v as isize)
}

/// `process_mrelease(pidfd, flags)` — release a dying process's memory.
#[inline]
#[allow(unsafe_code)]
pub fn sys_process_mrelease(pidfd: i32, flags: u32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_PROCESS_MRELEASE, pidfd as usize, flags as usize) };
    syscall_result(ret).map(|_| ())
}

/// `semtimedop(semid, sops, nsops, timeout)` — semaphore operations with timeout.
///
/// # Safety
///
/// `sops` must point to a valid array of `nsops` sembuf structures. `timeout` must be null or point to a valid timespec.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_semtimedop(
    semid: i32,
    sops: *const u8,
    nsops: usize,
    timeout: *const u8,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall4(
            SYS_SEMTIMEDOP,
            semid as usize,
            sops as usize,
            nsops,
            timeout as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `getcpu(cpu, node, unused)` — determine CPU and NUMA node on which the calling thread is running.
///
/// # Safety
///
/// `cpu` and `node` must be null or point to valid u32 locations.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_getcpu(cpu: *mut u32, node: *mut u32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall3(SYS_GETCPU, cpu as usize, node as usize, 0) };
    syscall_result(ret).map(|_| ())
}

/// `clock_adjtime(clk_id, buf)` — adjust the time of a specified clock.
///
/// # Safety
///
/// `buf` must point to a valid timex structure.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_clock_adjtime(clk_id: i32, buf: *mut u8) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall2(SYS_CLOCK_ADJTIME, clk_id as usize, buf as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `adjtimex(buf)` — tune kernel clock.
///
/// # Safety
///
/// `buf` must point to a valid timex structure.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_adjtimex(buf: *mut u8) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall1(SYS_ADJTIMEX, buf as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `mount(source, target, filesystemtype, mountflags, data)` — mount filesystem.
///
/// # Safety
///
/// `source`, `target`, and `filesystemtype` must be null or valid null-terminated strings. `data` must be null or a valid pointer for the filesystem type.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_mount(
    source: *const u8,
    target: *const u8,
    filesystemtype: *const u8,
    mountflags: usize,
    data: *const u8,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_MOUNT,
            source as usize,
            target as usize,
            filesystemtype as usize,
            mountflags,
            data as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `process_vm_readv(pid, local_iov, liovcnt, remote_iov, riovcnt, flags)` — read data from another process.
///
/// # Safety
///
/// `local_iov` and `remote_iov` must point to valid arrays of their respective counts of iovec structures.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_process_vm_readv(
    pid: i32,
    local_iov: *const u8,
    liovcnt: usize,
    remote_iov: *const u8,
    riovcnt: usize,
    flags: usize,
) -> Result<isize, i32> {
    let ret = unsafe {
        raw::syscall6(
            SYS_PROCESS_VM_READV,
            pid as usize,
            local_iov as usize,
            liovcnt,
            remote_iov as usize,
            riovcnt,
            flags,
        )
    };
    syscall_result(ret).map(|v| v as isize)
}

/// `process_vm_writev(pid, local_iov, liovcnt, remote_iov, riovcnt, flags)` — write data to another process.
///
/// # Safety
///
/// `local_iov` and `remote_iov` must point to valid arrays of their respective counts of iovec structures.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_process_vm_writev(
    pid: i32,
    local_iov: *const u8,
    liovcnt: usize,
    remote_iov: *const u8,
    riovcnt: usize,
    flags: usize,
) -> Result<isize, i32> {
    let ret = unsafe {
        raw::syscall6(
            SYS_PROCESS_VM_WRITEV,
            pid as usize,
            local_iov as usize,
            liovcnt,
            remote_iov as usize,
            riovcnt,
            flags,
        )
    };
    syscall_result(ret).map(|v| v as isize)
}

/// `epoll_pwait2(epfd, events, maxevents, timeout, sigmask)` — wait for epoll events with nanosecond timeout.
///
/// # Safety
///
/// `events` must point to a buffer for `maxevents` epoll_event structures. `timeout` must be null or a valid timespec. `sigmask` must be null or a valid sigset_t.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_epoll_pwait2(
    epfd: i32,
    events: *mut u8,
    maxevents: i32,
    timeout: *const u8,
    sigmask: *const u8,
    sigsetsize: usize,
) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall6(
            SYS_EPOLL_PWAIT2,
            epfd as usize,
            events as usize,
            maxevents as usize,
            timeout as usize,
            sigmask as usize,
            sigsetsize,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

/// `ptrace(request, pid, addr, data)` — process trace.
///
/// # Safety
///
/// `addr` and `data` semantics depend on `request`. Caller must ensure valid pointers when the request type requires them.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_ptrace(request: i32, pid: i32, addr: usize, data: usize) -> Result<isize, i32> {
    let ret = unsafe { raw::syscall4(SYS_PTRACE, request as usize, pid as usize, addr, data) };
    syscall_result(ret).map(|v| v as isize)
}

/// `open_tree(dirfd, path, flags)` — open/clone a mount tree.
///
/// # Safety
///
/// `path` must be a valid null-terminated string.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_open_tree(dirfd: i32, path: *const u8, flags: u32) -> Result<i32, i32> {
    let ret =
        unsafe { raw::syscall3(SYS_OPEN_TREE, dirfd as usize, path as usize, flags as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `move_mount(from_dirfd, from_path, to_dirfd, to_path, flags)` — move a mount.
///
/// # Safety
///
/// `from_path` and `to_path` must be valid null-terminated strings.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_move_mount(
    from_dirfd: i32,
    from_path: *const u8,
    to_dirfd: i32,
    to_path: *const u8,
    flags: u32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_MOVE_MOUNT,
            from_dirfd as usize,
            from_path as usize,
            to_dirfd as usize,
            to_path as usize,
            flags as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `fsopen(fsname, flags)` — open a filesystem by name.
///
/// # Safety
///
/// `fsname` must be a valid null-terminated filesystem type string.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_fsopen(fsname: *const u8, flags: u32) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall2(SYS_FSOPEN, fsname as usize, flags as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `fsconfig(fd, cmd, key, value, aux)` — configure a filesystem context.
///
/// # Safety
///
/// `key` and `value` must be null or valid null-terminated strings depending on `cmd`.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_fsconfig(
    fd: i32,
    cmd: u32,
    key: *const u8,
    value: *const u8,
    aux: i32,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_FSCONFIG,
            fd as usize,
            cmd as usize,
            key as usize,
            value as usize,
            aux as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `fsmount(fs_fd, flags, attr_flags)` — create a mount from a filesystem context.
///
/// # Safety
///
/// `fs_fd` must be a valid filesystem context file descriptor obtained from fsopen/fspick.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_fsmount(fs_fd: i32, flags: u32, attr_flags: u32) -> Result<i32, i32> {
    let ret = unsafe {
        raw::syscall3(
            SYS_FSMOUNT,
            fs_fd as usize,
            flags as usize,
            attr_flags as usize,
        )
    };
    syscall_result(ret).map(|v| v as i32)
}

/// `fspick(dirfd, path, flags)` — pick a mount for configuration.
///
/// # Safety
///
/// `path` must be a valid null-terminated string.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_fspick(dirfd: i32, path: *const u8, flags: u32) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall3(SYS_FSPICK, dirfd as usize, path as usize, flags as usize) };
    syscall_result(ret).map(|v| v as i32)
}

/// `mount_setattr(dirfd, pathname, flags, uattr, usize)` — set mount attributes.
///
/// # Safety
///
/// `pathname` must be a valid null-terminated string. `uattr` must point to a valid mount_attr structure of size `usize_`.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_mount_setattr(
    dirfd: i32,
    pathname: *const u8,
    flags: u32,
    uattr: *mut u8,
    usize_: usize,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall5(
            SYS_MOUNT_SETATTR,
            dirfd as usize,
            pathname as usize,
            flags as usize,
            uattr as usize,
            usize_,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `rt_sigreturn(scp)` — return from signal handler (kernel internal).
///
/// # Safety
///
/// Must only be called from a signal handler context. `scp` must point to a valid signal context.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_rt_sigreturn(scp: *mut u8) -> Result<(), i32> {
    let ret = unsafe { raw::syscall1(SYS_RT_SIGRETURN, scp as usize) };
    syscall_result(ret).map(|_| ())
}

/// `gettimeofday(tv, tz)` — get time of day. x86_64 only (aarch64 uses clock_gettime).
///
/// # Safety
///
/// `tv` must be null or point to a valid timeval structure. `tz` must be null or point to a valid timezone structure.
#[cfg(target_arch = "x86_64")]
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_gettimeofday(tv: *mut u8, tz: *mut u8) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_GETTIMEOFDAY, tv as usize, tz as usize) };
    syscall_result(ret).map(|_| ())
}

/// `arch_prctl(code, addr)` — set/get architecture-specific thread state. x86_64 only.
///
/// # Safety
///
/// `addr` semantics depend on `code`. For get operations, `addr` must point to valid memory. For set operations, `addr` is the value to set.
#[cfg(target_arch = "x86_64")]
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_arch_prctl(code: i32, addr: usize) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_ARCH_PRCTL, code as usize, addr) };
    syscall_result(ret).map(|_| ())
}

/// `init_module(module_image, len, param_values)` — load a kernel module.
///
/// # Safety
///
/// `module_image` must point to a valid module binary of `len` bytes. `param_values` must be a valid null-terminated string.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_init_module(
    module_image: *const u8,
    len: usize,
    param_values: *const u8,
) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall3(
            SYS_INIT_MODULE,
            module_image as usize,
            len,
            param_values as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `delete_module(name, flags)` — unload a kernel module.
///
/// # Safety
///
/// `name` must be a valid null-terminated module name string.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_delete_module(name: *const u8, flags: u32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_DELETE_MODULE, name as usize, flags as usize) };
    syscall_result(ret).map(|_| ())
}

/// `setfsuid(fsuid)` — set filesystem UID.
#[inline]
#[allow(unsafe_code)]
pub fn sys_setfsuid(fsuid: u32) -> i32 {
    let ret = unsafe { raw::syscall1(SYS_SETFSUID, fsuid as usize) };
    ret as i32
}

/// `setfsgid(fsgid)` — set filesystem GID.
#[inline]
#[allow(unsafe_code)]
pub fn sys_setfsgid(fsgid: u32) -> i32 {
    let ret = unsafe { raw::syscall1(SYS_SETFSGID, fsgid as usize) };
    ret as i32
}

/// `times(buf)` — get process times.
///
/// # Safety
///
/// `buf` must point to a valid tms structure.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_times(buf: *mut u8) -> Result<isize, i32> {
    let ret = unsafe { raw::syscall1(SYS_TIMES, buf as usize) };
    syscall_result(ret).map(|v| v as isize)
}

/// `vhangup()` — virtually hang up the current terminal.
#[inline]
#[allow(unsafe_code)]
pub fn sys_vhangup() -> Result<(), i32> {
    let ret = unsafe { raw::syscall0(SYS_VHANGUP) };
    syscall_result(ret).map(|_| ())
}

/// `iopl(level)` — change I/O privilege level. x86_64 only.
#[cfg(target_arch = "x86_64")]
#[inline]
#[allow(unsafe_code)]
pub fn sys_iopl(level: i32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall1(SYS_IOPL, level as usize) };
    syscall_result(ret).map(|_| ())
}

/// `modify_ldt(func, ptr, bytecount)` — read or write LDT entries. x86_64 only.
///
/// # Safety
///
/// `ptr` must point to a valid buffer of `bytecount` bytes appropriate for the operation type.
#[cfg(target_arch = "x86_64")]
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_modify_ldt(func: i32, ptr: *mut u8, bytecount: usize) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall3(SYS_MODIFY_LDT, func as usize, ptr as usize, bytecount) };
    syscall_result(ret).map(|v| v as i32)
}

/// `uselib(library)` — load a shared library. x86_64 only (deprecated).
///
/// # Safety
///
/// `library` must be a valid null-terminated C string.
#[cfg(target_arch = "x86_64")]
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_uselib(library: *const u8) -> Result<(), i32> {
    let ret = unsafe { raw::syscall1(SYS_USELIB, library as usize) };
    syscall_result(ret).map(|_| ())
}

/// `ustat(dev, ubuf)` — legacy filesystem statistics by device number. x86_64 only.
///
/// The kernel resolves `dev` to a mounted superblock and rejects an unknown
/// device with `EINVAL` before it ever touches `ubuf`; a NULL `ubuf` on a
/// *known* device is what yields `EFAULT`.
///
/// # Safety
///
/// `ubuf` must be null or point to a writable `struct ustat` (32 bytes).
#[cfg(target_arch = "x86_64")]
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_ustat(dev: usize, ubuf: *mut u8) -> Result<(), i32> {
    let ret = unsafe { raw::syscall2(SYS_USTAT, dev, ubuf as usize) };
    syscall_result(ret).map(|_| ())
}

/// `futimesat(dirfd, pathname, tv)` — change file timestamps relative to directory. x86_64 only.
///
/// # Safety
///
/// `pathname` must be a valid null-terminated C string. `tv` must point to a valid
/// array of two `timeval` structures or be null.
#[cfg(target_arch = "x86_64")]
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_futimesat(dirfd: i32, pathname: *const u8, tv: *const u8) -> Result<(), i32> {
    let ret = unsafe {
        raw::syscall3(
            SYS_FUTIMESAT,
            dirfd as usize,
            pathname as usize,
            tv as usize,
        )
    };
    syscall_result(ret).map(|_| ())
}

/// `pidfd_getpid(pidfd)` — resolve the PID associated with a pidfd by reading
/// `/proc/self/fdinfo/<pidfd>` via raw syscalls (matching glibc 2.39+ contract:
/// returns `Err(EBADF)` for invalid or non-pidfd descriptors and `Err(ESRCH)`
/// for reaped processes or PIDs outside the current PID namespace).
#[inline]
#[allow(unsafe_code)]
pub fn sys_pidfd_getpid(pidfd: i32) -> Result<i32, i32> {
    const O_RDONLY_CLOEXEC: i32 = 0x80000; // O_RDONLY (0) | O_CLOEXEC (0o2000000) on x86_64 & aarch64
    const EBADF: i32 = 9;
    const EINTR: i32 = 4;
    const ENOENT: i32 = 2;
    const ESRCH: i32 = 3;

    if pidfd < 0 {
        return Err(EBADF);
    }

    // Format "/proc/self/fdinfo/<pidfd>\0" on stack (max length: 18 + 10 + 1 = 29).
    let mut path = [0u8; 40];
    let prefix = b"/proc/self/fdinfo/";
    path[..prefix.len()].copy_from_slice(prefix);
    let mut pos = prefix.len();
    let mut digits = [0u8; 12];
    let mut dlen = 0usize;
    let mut v = pidfd as u32;
    if v == 0 {
        digits[0] = b'0';
        dlen = 1;
    } else {
        while v > 0 {
            digits[dlen] = b'0' + (v % 10) as u8;
            v /= 10;
            dlen += 1;
        }
    }
    while dlen > 0 {
        dlen -= 1;
        path[pos] = digits[dlen];
        pos += 1;
    }
    path[pos] = 0;

    let info_fd = loop {
        // SAFETY: `path` is NUL-terminated stack storage.
        match unsafe { sys_openat(AT_FDCWD, path.as_ptr(), O_RDONLY_CLOEXEC, 0) } {
            Ok(fd) => break fd,
            Err(EINTR) => continue,
            Err(ENOENT) => return Err(EBADF),
            Err(e) => return Err(e),
        }
    };

    let mut buf = [0u8; 4096];
    let mut total = 0usize;
    let mut read_err: Option<i32> = None;
    while total < buf.len() {
        // SAFETY: `buf[total..]` is valid writable stack storage.
        match unsafe { sys_read(info_fd, buf.as_mut_ptr().add(total), buf.len() - total) } {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(EINTR) => continue,
            Err(e) => {
                read_err = Some(e);
                break;
            }
        }
    }
    let _ = sys_close(info_fd);
    if let Some(e) = read_err {
        return Err(e);
    }

    for line in buf[..total].split(|&b| b == b'\n') {
        if let Some(rest) = line.strip_prefix(b"Pid:") {
            let mut idx = 0usize;
            while idx < rest.len() && (rest[idx] == b' ' || rest[idx] == b'\t') {
                idx += 1;
            }
            let num = &rest[idx..];
            if num.is_empty() {
                return Err(EBADF);
            }
            let (neg, digits_slice) = if let Some(after) = num.strip_prefix(b"-") {
                (true, after)
            } else {
                (false, num)
            };
            if digits_slice.is_empty() {
                return Err(EBADF);
            }
            let mut acc: i64 = 0;
            for &b in digits_slice {
                if !b.is_ascii_digit() {
                    break;
                }
                acc = acc.saturating_mul(10).saturating_add(i64::from(b - b'0'));
            }
            let pid = if neg { -acc } else { acc };
            if pid <= 0 || pid > i64::from(i32::MAX) {
                return Err(ESRCH);
            }
            return Ok(pid as i32);
        }
    }

    // Open fd with no `Pid:` field in fdinfo is not a pidfd.
    Err(EBADF)
}

/// `ioperm(from, num, turn_on)` — set I/O port permissions. x86_64 only.
#[cfg(target_arch = "x86_64")]
#[inline]
#[allow(unsafe_code)]
pub fn sys_ioperm(from: usize, num: usize, turn_on: i32) -> Result<(), i32> {
    let ret = unsafe { raw::syscall3(SYS_IOPERM, from, num, turn_on as usize) };
    syscall_result(ret).map(|_| ())
}

/// `syslog(type, bufp, len)` — read/clear kernel log buffer.
///
/// # Safety
///
/// `bufp` must point to a writable region of at least `len` bytes when reading.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn sys_syslog(typ: i32, bufp: *mut u8, len: i32) -> Result<i32, i32> {
    let ret = unsafe { raw::syscall3(SYS_SYSLOG, typ as usize, bufp as usize, len as usize) };
    syscall_result(ret).map(|v| v as i32)
}

// -------------------------------------------------------------------------
// Unit tests
// -------------------------------------------------------------------------

#[cfg(test)]
#[allow(unsafe_code)]
mod tests {
    use super::*;

    #[test]
    fn getpid_returns_positive() {
        let pid = sys_getpid();
        assert!(pid > 0, "getpid should return a positive PID, got {pid}");
    }

    #[test]
    fn getpid_is_consistent() {
        let a = sys_getpid();
        let b = sys_getpid();
        assert_eq!(
            a, b,
            "getpid should return the same value on repeated calls"
        );
    }

    #[test]
    fn write_to_stdout() {
        let msg = b"";
        // SAFETY: msg is a valid byte slice.
        let result = unsafe { sys_write(1, msg.as_ptr(), msg.len()) };
        assert_eq!(result, Ok(0), "write of 0 bytes to stdout should succeed");
    }

    #[test]
    fn pipe_read_write_roundtrip() {
        let mut fds = [0i32; 2];
        // SAFETY: fds is a valid [i32; 2].
        let pipe_res = unsafe { sys_pipe2(fds.as_mut_ptr(), 0) };
        assert!(pipe_res.is_ok(), "pipe2 should succeed");

        let msg = b"hello veneer";
        // SAFETY: msg is valid, fds[1] is the write end.
        let written = unsafe { sys_write(fds[1], msg.as_ptr(), msg.len()) };
        assert_eq!(written, Ok(msg.len()), "write should write all bytes");

        let mut buf = [0u8; 32];
        // SAFETY: buf is valid, fds[0] is the read end.
        let read = unsafe { sys_read(fds[0], buf.as_mut_ptr(), buf.len()) };
        assert_eq!(read, Ok(msg.len()), "read should return same byte count");
        assert_eq!(
            &buf[..msg.len()],
            msg,
            "read data should match written data"
        );

        assert!(sys_close(fds[0]).is_ok());
        assert!(sys_close(fds[1]).is_ok());
    }

    #[test]
    fn poll_pipe_readiness_and_negative_timeouts() {
        #[repr(C)]
        struct PollFd {
            fd: i32,
            events: i16,
            revents: i16,
        }

        let mut fds = [0i32; 2];
        // SAFETY: fds provides writable storage for both returned descriptors.
        assert_eq!(unsafe { sys_pipe2(fds.as_mut_ptr(), 0) }, Ok(()));
        let mut entry = PollFd {
            fd: fds[0],
            events: 1, // POLLIN
            revents: -1,
        };
        let pointer = core::ptr::addr_of_mut!(entry).cast();
        // SAFETY: pointer names one live writable pollfd; the pipe is empty.
        assert_eq!(unsafe { sys_poll(pointer, 1, 0) }, Ok(0));
        assert_eq!(entry.revents, 0);
        // SAFETY: the byte and the owned pipe write descriptor are live.
        assert_eq!(unsafe { sys_write(fds[1], b"P".as_ptr(), 1) }, Ok(1));
        for timeout in [-1, -2, i32::MIN] {
            // SAFETY: the same writable entry is live, and unread pipe data
            // makes every infinite-wait spelling return immediately.
            assert_eq!(unsafe { sys_poll(pointer, 1, timeout) }, Ok(1));
            assert_eq!(entry.revents, 1);
        }
        entry.fd = i32::MAX;
        // SAFETY: the entry remains live; an invalid fd is reported in revents.
        assert_eq!(unsafe { sys_poll(pointer, 1, 0) }, Ok(1));
        assert_eq!(entry.revents, 0x20); // POLLNVAL
        assert_eq!(sys_close(fds[0]), Ok(()));
        assert_eq!(sys_close(fds[1]), Ok(()));
    }

    #[test]
    fn poll_finite_timeout_and_bad_pointer() {
        let start = std::time::Instant::now();
        // SAFETY: zero entries require no array. This checks a real finite
        // wait, rather than only a zero timeout that cannot detect unit errors.
        assert_eq!(unsafe { sys_poll(core::ptr::null_mut(), 0, 20) }, Ok(0));
        assert!(start.elapsed() >= std::time::Duration::from_millis(10));
        // SAFETY: the raw veneer passes the invalid pointer to the kernel,
        // which must report EFAULT rather than dereferencing it in Rust.
        assert_eq!(unsafe { sys_poll(core::ptr::null_mut(), 1, 0) }, Err(14));
    }

    #[test]
    fn close_bad_fd_returns_ebadf() {
        let result = sys_close(-1);
        assert_eq!(result, Err(9), "close(-1) should return EBADF (9)");
    }

    #[test]
    fn mmap_anonymous_roundtrip() {
        let page_size = 4096usize;
        // MAP_PRIVATE=0x02, MAP_ANONYMOUS=0x20, PROT_READ=0x1, PROT_WRITE=0x2
        // SAFETY: anonymous mmap with no fd.
        let ptr = unsafe {
            sys_mmap(
                core::ptr::null_mut(),
                page_size,
                0x1 | 0x2,   // PROT_READ | PROT_WRITE
                0x02 | 0x20, // MAP_PRIVATE | MAP_ANONYMOUS
                -1,
                0,
            )
        };
        assert!(ptr.is_ok(), "mmap should succeed, got {ptr:?}");
        let ptr = ptr.unwrap();
        assert!(!ptr.is_null(), "mmap should return non-null");

        // Write and read back.
        // SAFETY: we just mapped this region as RW.
        unsafe {
            *ptr = 42;
            assert_eq!(*ptr, 42, "should be able to write/read mapped memory");
        }

        // SAFETY: valid mapping.
        let unmap = unsafe { sys_munmap(ptr, page_size) };
        assert!(unmap.is_ok(), "munmap should succeed");
    }

    #[test]
    fn mprotect_removes_write_access() {
        let page_size = 4096usize;
        // SAFETY: anonymous mmap.
        let ptr = unsafe {
            sys_mmap(
                core::ptr::null_mut(),
                page_size,
                0x1 | 0x2,   // PROT_READ | PROT_WRITE
                0x02 | 0x20, // MAP_PRIVATE | MAP_ANONYMOUS
                -1,
                0,
            )
        }
        .expect("mmap should succeed");

        // SAFETY: valid mapping, changing to read-only.
        let protect = unsafe { sys_mprotect(ptr, page_size, 0x1) }; // PROT_READ only
        assert!(protect.is_ok(), "mprotect should succeed");

        // We don't test the SIGSEGV here — just that the syscall itself works.
        // SAFETY: valid mapping.
        let unmap = unsafe { sys_munmap(ptr, page_size) };
        assert!(unmap.is_ok());
    }

    #[test]
    fn syscall_result_success() {
        assert_eq!(syscall_result(0), Ok(0));
        assert_eq!(syscall_result(42), Ok(42));
        assert_eq!(syscall_result(usize::MAX - 4096), Ok(usize::MAX - 4096));
    }

    #[test]
    fn syscall_result_error() {
        // -1 as usize = usize::MAX → errno 1 (EPERM)
        assert_eq!(syscall_result(usize::MAX), Err(1));
        // -9 as usize → errno 9 (EBADF)
        assert_eq!(syscall_result((-9isize) as usize), Err(9));
        // -4095 as usize → errno 4095 (max)
        assert_eq!(syscall_result((-4095isize) as usize), Err(4095));
    }

    #[test]
    fn lseek_bad_fd() {
        let result = sys_lseek(-1, 0, 0);
        assert_eq!(result, Err(9), "lseek(-1) should return EBADF");
    }

    #[test]
    fn dup_bad_fd() {
        let result = sys_dup(-1);
        assert_eq!(result, Err(9), "dup(-1) should return EBADF");
    }

    #[test]
    fn fsync_bad_fd() {
        let result = sys_fsync(-1);
        assert_eq!(result, Err(9), "fsync(-1) should return EBADF");
    }

    #[test]
    fn openat_and_close_dev_null() {
        // O_RDONLY=0, AT_FDCWD=-100
        let path = b"/dev/null\0";
        // SAFETY: path is a valid C string.
        let fd = unsafe { sys_openat(-100, path.as_ptr(), 0, 0) };
        assert!(fd.is_ok(), "openat /dev/null should succeed, got {fd:?}");
        let fd = fd.unwrap();
        assert!(fd >= 0, "fd should be non-negative");
        assert!(sys_close(fd).is_ok(), "close should succeed");
    }

    // ===== glibc parity tests =====
    // Verified against Linux x86_64 syscall numbers (glibc <sys/syscall.h>)

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn glibc_x86_64_syscall_numbers() {
        // Core I/O syscalls
        assert_eq!(SYS_READ, 0);
        assert_eq!(SYS_WRITE, 1);
        assert_eq!(SYS_OPEN, 2);
        assert_eq!(SYS_CLOSE, 3);
        assert_eq!(SYS_FSTAT, 5);
        assert_eq!(SYS_LSEEK, 8);

        // Memory management
        assert_eq!(SYS_MMAP, 9);
        assert_eq!(SYS_MPROTECT, 10);
        assert_eq!(SYS_MUNMAP, 11);
        assert_eq!(SYS_BRK, 12);

        // File descriptors
        assert_eq!(SYS_IOCTL, 16);
        assert_eq!(SYS_PIPE, 22);
        assert_eq!(SYS_DUP, 32);
        assert_eq!(SYS_DUP2, 33);
        assert_eq!(SYS_FCNTL, 72);

        // Process
        assert_eq!(SYS_GETPID, 39);
        assert_eq!(SYS_CLONE, 56);
        assert_eq!(SYS_FORK, 57);
        assert_eq!(SYS_EXECVE, 59);
        assert_eq!(SYS_EXIT, 60);
        assert_eq!(SYS_WAIT4, 61);
        assert_eq!(SYS_GETEUID, 107);

        // Network
        assert_eq!(SYS_SOCKET, 41);
    }
}
