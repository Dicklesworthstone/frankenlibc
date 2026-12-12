//! Descriptor, pathname, process and errno frontends for native plugins.
//!
//! Reuse the existing ABI implementations, including their cancellation,
//! membrane, descriptor-offset tracking and errno behavior. In particular,
//! never bind native IO to one errno provider and __errno_location to another.
//! This table is consumed by both relocation and caller-relative lookup.

use crate::{
    dirent_abi as dirs, err_abi as err, errno_abi as errno, glibc_internal_abi as internal,
    io_abi as io, poll_abi as poll, process_abi as process, resource_abi as resource,
    rpc_abi as rpc, search_abi as search, stdlib_abi as stdlib, termios_abi as termios,
    unistd_abi as unistd,
};

#[path = "dlfcn_socket.rs"]
mod socket;

#[path = "dlfcn_event.rs"]
mod event;

#[path = "dlfcn_resolv.rs"]
mod resolv;

pub(super) fn address(name: &str, version: Option<&str>) -> Option<u64> {
    if let Some(address) = socket::address(name, version) {
        return Some(address);
    }
    if let Some(address) = event::address(name, version) {
        return Some(address);
    }
    if let Some(address) = resolv::address(name, version) {
        return Some(address);
    }
    // Dual-versioned symbols that moved into libc (GLIBC_2.34), gained glibc 2.42
    // termios baud-rate versions, or carry libxcrypt's XCRYPT_2.0 version.
    if let Some(address) = extended_dual_version_address(name, version) {
        return Some(address);
    }
    // The newer *at and pipe2/dup3 interfaces predate AArch64's baseline,
    // but have their own compatibility versions on x86-64.
    let introduced = match name {
        "__nanosleep" => "GLIBC_2.2.6",
        "sendfile64" | "futimes" | "lutimes" | "getxattr" | "lgetxattr" | "fgetxattr"
        | "setxattr" | "lsetxattr" | "fsetxattr" | "listxattr" | "llistxattr" | "flistxattr"
        | "removexattr" | "lremovexattr" | "fremovexattr" | "readahead" => "GLIBC_2.3",
        "lchmod" => "GLIBC_2.3.2",
        "nftw" | "nftw64" | "semtimedop" | "gnu_dev_major" | "gnu_dev_minor"
        | "gnu_dev_makedev" | "remap_file_pages" => "GLIBC_2.3.3",
        "sched_getaffinity" | "sched_setaffinity" => "GLIBC_2.3.4",
        "openat" | "openat64" | "faccessat" | "readlinkat" | "fdopendir" | "fchmodat"
        | "fchownat" | "mkdirat" | "unlinkat" | "renameat" | "linkat" | "symlinkat"
        | "mkfifoat" | "futimesat" | "inotify_init" | "inotify_add_watch" | "inotify_rm_watch"
        | "unshare" | "eaccess" | "__fxstatat" | "__fxstatat64" | "__xmknodat" => "GLIBC_2.4",
        "splice" | "tee" | "vmsplice" => "GLIBC_2.5",
        "utimensat" | "futimens" | "sched_getcpu" | "__sched_cpucount" | "sync_file_range" => {
            "GLIBC_2.6"
        }
        "__sched_cpualloc" | "__sched_cpufree" | "eventfd_read" | "eventfd_write" => "GLIBC_2.7",
        "pipe2" | "dup3" | "inotify_init1" => "GLIBC_2.9",
        "preadv" | "preadv64" | "pwritev" | "pwritev64" | "fallocate" | "fallocate64"
        | "__posix_getopt" => "GLIBC_2.10",
        "execvpe" => "GLIBC_2.11",
        "ntp_gettimex" => "GLIBC_2.12",
        "prlimit" | "prlimit64" | "fanotify_init" | "fanotify_mark" => "GLIBC_2.13",
        "syncfs" | "setns" | "name_to_handle_at" | "open_by_handle_at" | "clock_adjtime" => {
            "GLIBC_2.14"
        }
        // Only the modern default spawn ABI is provided. Do not advertise
        // the separate x86-64 GLIBC_2.2.5 compatibility implementations.
        "scandirat" | "scandirat64" | "posix_spawn" | "posix_spawnp" | "process_vm_readv"
        | "process_vm_writev" => "GLIBC_2.15",
        _ => "GLIBC_2.2.5",
    };
    let supported = if matches!(
        name,
        "fts64_open" | "fts64_read" | "fts64_children" | "fts64_set" | "fts64_close"
    ) {
        "GLIBC_2.23"
    } else if matches!(name, "getentropy" | "getrandom") {
        "GLIBC_2.25"
    } else if matches!(name, "preadv2" | "preadv64v2" | "pwritev2" | "pwritev64v2") {
        "GLIBC_2.26"
    } else if matches!(
        name,
        "copy_file_range"
            | "memfd_create"
            | "pkey_alloc"
            | "pkey_free"
            | "pkey_get"
            | "pkey_set"
            | "pkey_mprotect"
    ) {
        "GLIBC_2.27"
    } else if matches!(name, "fcntl64" | "statx" | "renameat2") {
        // These public interfaces postdate both architecture baselines.
        "GLIBC_2.28"
    } else if matches!(
        name,
        "posix_spawn_file_actions_addchdir_np"
            | "posix_spawn_file_actions_addfchdir_np"
            | "posix_spawn_file_actions_addchdir"
            | "posix_spawn_file_actions_addfchdir"
            | "getcpu"
    ) {
        "GLIBC_2.29"
    } else if matches!(name, "gettid" | "getdents64" | "twalk_r") {
        // The public thread-ID wrapper arrived after both architecture
        // baselines. Native clones need the kernel TID, never a cached PID or
        // a host TLS identity inherited from their creator.
        "GLIBC_2.30"
    } else if matches!(
        name,
        "stat"
            | "fstat"
            | "lstat"
            | "fstatat"
            | "stat64"
            | "fstat64"
            | "lstat64"
            | "fstatat64"
            | "mknod"
            | "mknodat"
    ) {
        // Modern public stat/mknod entrypoints replaced the older __*xstat/__*xmknod
        // ABI on both x86-64 and AArch64 in glibc 2.33.
        "GLIBC_2.33"
    } else if matches!(
        name,
        "execveat"
            | "_Fork"
            | "posix_spawn_file_actions_addclosefrom_np"
            | "close_range"
            | "closefrom"
    ) {
        // Added after both architecture baselines.
        "GLIBC_2.34"
    } else if name == "posix_spawn_file_actions_addtcsetpgrp_np" {
        "GLIBC_2.35"
    } else if matches!(
        name,
        "arc4random"
            | "arc4random_buf"
            | "arc4random_uniform"
            | "pidfd_open"
            | "pidfd_send_signal"
            | "pidfd_getfd"
            | "open_tree"
            | "mount_setattr"
            | "move_mount"
            | "fsopen"
            | "fsmount"
            | "fsconfig"
            | "fspick"
            | "process_madvise"
            | "process_mrelease"
    ) {
        // Entropy, pidfd, mount, and process_madvise interfaces postdate both
        // architecture baselines; do not lower them to AArch64's GLIBC_2.17.
        "GLIBC_2.36"
    } else if matches!(
        name,
        "pidfd_spawn"
            | "pidfd_spawnp"
            | "pidfd_getpid"
            | "posix_spawnattr_getcgroup_np"
            | "posix_spawnattr_setcgroup_np"
    ) {
        "GLIBC_2.39"
    } else if matches!(name, "sched_setattr" | "sched_getattr") {
        "GLIBC_2.41"
    } else if matches!(
        name,
        "cfgetibaud" | "cfgetobaud" | "cfsetbaud" | "cfsetibaud" | "cfsetobaud"
    ) {
        "GLIBC_2.42"
    } else if matches!(name, "openat2" | "mseal") {
        "GLIBC_2.43"
    } else if cfg!(target_arch = "aarch64") {
        "GLIBC_2.17"
    } else {
        introduced
    };
    if version.is_some_and(|version| version != supported) {
        return None;
    }
    // Taking a function address preserves its actual ABI: open/openat remain
    // C-variadic and cancellation points remain extern "C-unwind". There is
    // no fixed-arity shim that could read a nonexistent mode argument.
    let address = match name {
        "__errno_location" => errno::__errno_location as *const (),
        "getentropy" => unistd::getentropy as *const (),
        "arc4random" => unistd::arc4random as *const (),
        "arc4random_buf" => unistd::arc4random_buf as *const (),
        "arc4random_uniform" => unistd::arc4random_uniform as *const (),
        "open" => unistd::open as *const (),
        "open64" => unistd::open64 as *const (),
        "openat" => unistd::openat as *const (),
        "openat64" => unistd::openat64 as *const (),
        "creat" => unistd::creat as *const (),
        "creat64" => unistd::creat64 as *const (),
        "access" => unistd::access as *const (),
        "faccessat" => unistd::faccessat as *const (),
        "getcwd" => unistd::getcwd as *const (),
        "chdir" => unistd::chdir as *const (),
        "fchdir" => unistd::fchdir as *const (),
        "readlink" => unistd::readlink as *const (),
        "readlinkat" => unistd::readlinkat as *const (),
        "opendir" => dirs::opendir as *const (),
        "fdopendir" => dirs::fdopendir as *const (),
        "readdir" => dirs::readdir as *const (),
        "readdir64" => dirs::readdir64 as *const (),
        "readdir_r" => dirs::readdir_r as *const (),
        "readdir64_r" => unistd::readdir64_r as *const (),
        "closedir" => dirs::closedir as *const (),
        "dirfd" => dirs::dirfd as *const (),
        "rewinddir" => dirs::rewinddir as *const (),
        "telldir" => dirs::telldir as *const (),
        "seekdir" => dirs::seekdir as *const (),
        "scandir" => dirs::scandir as *const (),
        "scandir64" => dirs::scandir64 as *const (),
        "scandirat" => internal::scandirat as *const (),
        "scandirat64" => internal::scandirat64 as *const (),
        "alphasort" => dirs::alphasort as *const (),
        "alphasort64" => unistd::alphasort64 as *const (),
        "versionsort" => dirs::versionsort as *const (),
        "versionsort64" => unistd::versionsort64 as *const (),
        "ftw" => unistd::ftw as *const (),
        "ftw64" => unistd::ftw64 as *const (),
        "nftw" => unistd::nftw as *const (),
        "nftw64" => unistd::nftw64 as *const (),
        "read" => unistd::read as *const (),
        "write" => unistd::write as *const (),
        "close" => unistd::close as *const (),
        "lseek" => unistd::lseek as *const (),
        "lseek64" => unistd::lseek64 as *const (),
        "pread" => io::pread as *const (),
        "pread64" => unistd::pread64 as *const (),
        "pwrite" => io::pwrite as *const (),
        "pwrite64" => unistd::pwrite64 as *const (),
        "readv" => io::readv as *const (),
        "writev" => io::writev as *const (),
        "ftruncate" => unistd::ftruncate as *const (),
        "ftruncate64" => unistd::ftruncate64 as *const (),
        "fsync" => unistd::fsync as *const (),
        "fdatasync" => unistd::fdatasync as *const (),
        "dup" => io::dup as *const (),
        "dup2" => io::dup2 as *const (),
        "dup3" => io::dup3 as *const (),
        "pipe" => io::pipe as *const (),
        "pipe2" => io::pipe2 as *const (),
        // On ELF64 both names have the same layout. Preserve the existing
        // variadic C-unwind entry rather than turning optional integer or
        // flock-pointer arguments into a fixed-arity function-pointer call.
        // Both routes retain the shared descriptor ledger and cancellation
        // handling used by the rest of native plugin IO.
        "fcntl" | "fcntl64" => unistd::fcntl64 as *const (),
        "flock" => unistd::flock as *const (),
        "lockf" => unistd::lockf as *const (),
        "lockf64" => unistd::lockf64 as *const (),
        "posix_fadvise" => unistd::posix_fadvise as *const (),
        "posix_fadvise64" => unistd::posix_fadvise64 as *const (),
        "posix_fallocate" => unistd::posix_fallocate as *const (),
        "posix_fallocate64" => unistd::posix_fallocate64 as *const (),
        "fexecve" => unistd::fexecve as *const (),
        "execveat" => unistd::execveat as *const (),
        // Spawn attributes and actions carry native-owned allocation state.
        // Keep every initializer, accessor, mutator and consumer together;
        // mixing even one host entry would reinterpret an incompatible object.
        "posix_spawn" => process::posix_spawn as *const (),
        "posix_spawnp" => process::posix_spawnp as *const (),
        "pidfd_spawn" => internal::pidfd_spawn as *const (),
        "pidfd_spawnp" => internal::pidfd_spawnp as *const (),
        "posix_spawnattr_init" => process::posix_spawnattr_init as *const (),
        "posix_spawnattr_destroy" => process::posix_spawnattr_destroy as *const (),
        "posix_spawnattr_getflags" => process::posix_spawnattr_getflags as *const (),
        "posix_spawnattr_setflags" => process::posix_spawnattr_setflags as *const (),
        "posix_spawnattr_getsigdefault" => process::posix_spawnattr_getsigdefault as *const (),
        "posix_spawnattr_setsigdefault" => process::posix_spawnattr_setsigdefault as *const (),
        "posix_spawnattr_getsigmask" => process::posix_spawnattr_getsigmask as *const (),
        "posix_spawnattr_setsigmask" => process::posix_spawnattr_setsigmask as *const (),
        "posix_spawnattr_getpgroup" => process::posix_spawnattr_getpgroup as *const (),
        "posix_spawnattr_setpgroup" => process::posix_spawnattr_setpgroup as *const (),
        "posix_spawnattr_getschedparam" => process::posix_spawnattr_getschedparam as *const (),
        "posix_spawnattr_setschedparam" => process::posix_spawnattr_setschedparam as *const (),
        "posix_spawnattr_getschedpolicy" => process::posix_spawnattr_getschedpolicy as *const (),
        "posix_spawnattr_setschedpolicy" => process::posix_spawnattr_setschedpolicy as *const (),
        "posix_spawnattr_getcgroup_np" => unistd::posix_spawnattr_getcgroup_np as *const (),
        "posix_spawnattr_setcgroup_np" => unistd::posix_spawnattr_setcgroup_np as *const (),
        "posix_spawn_file_actions_init" => process::posix_spawn_file_actions_init as *const (),
        "posix_spawn_file_actions_destroy" => {
            process::posix_spawn_file_actions_destroy as *const ()
        }
        "posix_spawn_file_actions_addclose" => {
            process::posix_spawn_file_actions_addclose as *const ()
        }
        "posix_spawn_file_actions_adddup2" => {
            process::posix_spawn_file_actions_adddup2 as *const ()
        }
        "posix_spawn_file_actions_addopen" => {
            process::posix_spawn_file_actions_addopen as *const ()
        }
        "posix_spawn_file_actions_addchdir_np" | "posix_spawn_file_actions_addchdir" => {
            process::posix_spawn_file_actions_addchdir_np as *const ()
        }
        "posix_spawn_file_actions_addfchdir_np" | "posix_spawn_file_actions_addfchdir" => {
            process::posix_spawn_file_actions_addfchdir_np as *const ()
        }
        "posix_spawn_file_actions_addclosefrom_np" => {
            unistd::posix_spawn_file_actions_addclosefrom_np as *const ()
        }
        "posix_spawn_file_actions_addtcsetpgrp_np" => {
            unistd::posix_spawn_file_actions_addtcsetpgrp_np as *const ()
        }
        "wait" => process::wait as *const (),
        "waitpid" => process::waitpid as *const (),
        "wait3" => process::wait3 as *const (),
        "wait4" => process::wait4 as *const (),
        "waitid" => process::waitid as *const (),
        "getpid" => unistd::getpid as *const (),
        "getppid" => unistd::getppid as *const (),
        "gettid" => internal::gettid as *const (),
        "getpgrp" => unistd::getpgrp as *const (),
        "getpgid" => unistd::getpgid as *const (),
        "getsid" => unistd::getsid as *const (),
        "fork" => process::fork as *const (),
        "_Fork" => unistd::_Fork as *const (),
        "execve" => process::execve as *const (),
        "execv" => unistd::execv as *const (),
        "execvp" => process::execvp as *const (),
        "execvpe" => process::execvpe as *const (),
        "execl" => unistd::execl as *const (),
        "execlp" => unistd::execlp as *const (),
        "execle" => unistd::execle as *const (),
        "system" => stdlib::system as *const (),
        "setpgid" => unistd::setpgid as *const (),
        "setpgrp" => unistd::setpgrp as *const (),
        "setsid" => unistd::setsid as *const (),
        "stat" => unistd::stat as *const (),
        "fstat" => unistd::fstat as *const (),
        "lstat" => unistd::lstat as *const (),
        "fstatat" => unistd::fstatat as *const (),
        "stat64" => unistd::stat64 as *const (),
        "fstat64" => unistd::fstat64 as *const (),
        "lstat64" => unistd::lstat64 as *const (),
        "fstatat64" => unistd::fstatat64 as *const (),
        "statx" => unistd::statx as *const (),
        // Core POSIX/Linux filesystem, IO, xattr, inotify, resource, sched,
        // terminal/PTY, SysV IPC, search/tree/hash, err/warn, syslog, fts,
        // mntent, wordexp, argp, ucontext, and backtrace entrypoints.
        "ioctl" => io::ioctl as *const (),
        "sendfile" => io::sendfile as *const (),
        "sendfile64" => unistd::sendfile64 as *const (),
        "splice" => io::splice as *const (),
        "tee" => io::tee as *const (),
        "vmsplice" => io::vmsplice as *const (),
        "copy_file_range" => io::copy_file_range as *const (),
        "memfd_create" => io::memfd_create as *const (),
        "preadv" => io::preadv as *const (),
        "preadv64" => unistd::preadv64 as *const (),
        "preadv2" => io::preadv2 as *const (),
        "preadv64v2" => internal::preadv64v2 as *const (),
        "pwritev" => io::pwritev as *const (),
        "pwritev64" => unistd::pwritev64 as *const (),
        "pwritev2" => io::pwritev2 as *const (),
        "pwritev64v2" => internal::pwritev64v2 as *const (),
        "chmod" => unistd::chmod as *const (),
        "fchmod" => unistd::fchmod as *const (),
        "fchmodat" => unistd::fchmodat as *const (),
        "chown" => unistd::chown as *const (),
        "fchown" => unistd::fchown as *const (),
        "lchown" => unistd::lchown as *const (),
        "fchownat" => unistd::fchownat as *const (),
        "mkdir" => unistd::mkdir as *const (),
        "mkdirat" => unistd::mkdirat as *const (),
        "rmdir" => unistd::rmdir as *const (),
        "unlink" => unistd::unlink as *const (),
        "unlinkat" => unistd::unlinkat as *const (),
        "rename" => unistd::rename as *const (),
        "renameat" => unistd::renameat as *const (),
        "renameat2" => unistd::renameat2 as *const (),
        "link" => unistd::link as *const (),
        "linkat" => unistd::linkat as *const (),
        "symlink" => unistd::symlink as *const (),
        "symlinkat" => unistd::symlinkat as *const (),
        "truncate" => unistd::truncate as *const (),
        "truncate64" => unistd::truncate64 as *const (),
        "umask" => unistd::umask as *const (),
        "mkfifo" => unistd::mkfifo as *const (),
        "mkfifoat" => unistd::mkfifoat as *const (),
        "mknod" => unistd::mknod as *const (),
        "mknodat" => unistd::mknodat as *const (),
        "utime" => internal::utime as *const (),
        "utimes" => internal::utimes as *const (),
        "futimes" => internal::futimes as *const (),
        "lutimes" => internal::lutimes as *const (),
        "futimesat" => internal::futimesat as *const (),
        "utimensat" => unistd::utimensat as *const (),
        "futimens" => unistd::futimens as *const (),
        "statfs" => unistd::statfs as *const (),
        "statfs64" => unistd::statfs64 as *const (),
        "fstatfs" => unistd::fstatfs as *const (),
        "fstatfs64" => unistd::fstatfs64 as *const (),
        "statvfs" => unistd::statvfs as *const (),
        "statvfs64" => unistd::statvfs64 as *const (),
        "fstatvfs" => unistd::fstatvfs as *const (),
        "fstatvfs64" => unistd::fstatvfs64 as *const (),
        "pathconf" => unistd::pathconf as *const (),
        "fpathconf" => unistd::fpathconf as *const (),
        "getdents64" => unistd::getdents64 as *const (),
        "fallocate" => unistd::fallocate as *const (),
        "fallocate64" => unistd::fallocate64 as *const (),
        "chroot" => unistd::chroot as *const (),
        "sync" => unistd::sync as *const (),
        "syncfs" => unistd::syncfs as *const (),
        "getxattr" => unistd::getxattr as *const (),
        "lgetxattr" => unistd::lgetxattr as *const (),
        "fgetxattr" => unistd::fgetxattr as *const (),
        "setxattr" => unistd::setxattr as *const (),
        "lsetxattr" => unistd::lsetxattr as *const (),
        "fsetxattr" => unistd::fsetxattr as *const (),
        "listxattr" => unistd::listxattr as *const (),
        "llistxattr" => unistd::llistxattr as *const (),
        "flistxattr" => unistd::flistxattr as *const (),
        "removexattr" => unistd::removexattr as *const (),
        "lremovexattr" => unistd::lremovexattr as *const (),
        "fremovexattr" => unistd::fremovexattr as *const (),
        "inotify_init" => unistd::inotify_init as *const (),
        "inotify_init1" => unistd::inotify_init1 as *const (),
        "inotify_add_watch" => unistd::inotify_add_watch as *const (),
        "inotify_rm_watch" => unistd::inotify_rm_watch as *const (),
        "getrlimit" => resource::getrlimit as *const (),
        "getrlimit64" => unistd::getrlimit64 as *const (),
        "setrlimit" => resource::setrlimit as *const (),
        "setrlimit64" => unistd::setrlimit64 as *const (),
        "prlimit" => unistd::prlimit as *const (),
        "prlimit64" => unistd::prlimit64 as *const (),
        "getrusage" => unistd::getrusage as *const (),
        "getpriority" => unistd::getpriority as *const (),
        "setpriority" => unistd::setpriority as *const (),
        "nice" => unistd::nice as *const (),
        "uname" => unistd::uname as *const (),
        "sysinfo" => unistd::sysinfo as *const (),
        "prctl" => poll::prctl as *const (),
        "syscall" => unistd::syscall as *const (),
        "brk" => unistd::brk as *const (),
        "sbrk" => unistd::sbrk as *const (),
        "vfork" => process::vfork as *const (),
        "sched_yield" => poll::sched_yield as *const (),
        "sched_getcpu" => unistd::sched_getcpu as *const (),
        "sched_getaffinity" => unistd::sched_getaffinity as *const (),
        "sched_setaffinity" => unistd::sched_setaffinity as *const (),
        "sched_getscheduler" => unistd::sched_getscheduler as *const (),
        "sched_setscheduler" => unistd::sched_setscheduler as *const (),
        "sched_getparam" => unistd::sched_getparam as *const (),
        "sched_setparam" => unistd::sched_setparam as *const (),
        "sched_get_priority_min" => unistd::sched_get_priority_min as *const (),
        "sched_get_priority_max" => unistd::sched_get_priority_max as *const (),
        "sched_rr_get_interval" => unistd::sched_rr_get_interval as *const (),
        "getrandom" => unistd::getrandom as *const (),
        "gethostname" => unistd::gethostname as *const (),
        "sethostname" => unistd::sethostname as *const (),
        "getdomainname" => unistd::getdomainname as *const (),
        "setdomainname" => unistd::setdomainname as *const (),
        "isatty" => unistd::isatty as *const (),
        "ttyname" => unistd::ttyname as *const (),
        "ttyname_r" => unistd::ttyname_r as *const (),
        "close_range" => unistd::close_range as *const (),
        "closefrom" => unistd::closefrom as *const (),
        "pidfd_open" => unistd::pidfd_open as *const (),
        "pidfd_send_signal" => unistd::pidfd_send_signal as *const (),
        "pidfd_getfd" => unistd::pidfd_getfd as *const (),
        "daemon" => unistd::daemon as *const (),
        "tcgetattr" => termios::tcgetattr as *const (),
        "tcsetattr" => termios::tcsetattr as *const (),
        "cfmakeraw" => stdlib::cfmakeraw as *const (),
        "tcsendbreak" => termios::tcsendbreak as *const (),
        "tcdrain" => termios::tcdrain as *const (),
        "tcflush" => termios::tcflush as *const (),
        "tcflow" => termios::tcflow as *const (),
        "tcgetsid" => unistd::tcgetsid as *const (),
        "tcgetpgrp" => unistd::tcgetpgrp as *const (),
        "tcsetpgrp" => unistd::tcsetpgrp as *const (),
        "posix_openpt" => unistd::posix_openpt as *const (),
        "grantpt" => unistd::grantpt as *const (),
        "unlockpt" => unistd::unlockpt as *const (),
        "ptsname" => unistd::ptsname as *const (),
        "ptsname_r" => unistd::ptsname_r as *const (),
        "tsearch" => search::tsearch as *const (),
        "tfind" => search::tfind as *const (),
        "tdelete" => search::tdelete as *const (),
        "twalk" => search::twalk as *const (),
        "twalk_r" => search::twalk_r as *const (),
        "tdestroy" => search::tdestroy as *const (),
        "hcreate" => search::hcreate as *const (),
        "hdestroy" => search::hdestroy as *const (),
        "hsearch" => search::hsearch as *const (),
        "hcreate_r" => search::hcreate_r as *const (),
        "hdestroy_r" => search::hdestroy_r as *const (),
        "hsearch_r" => search::hsearch_r as *const (),
        "insque" => search::insque as *const (),
        "remque" => search::remque as *const (),
        "lfind" => search::lfind as *const (),
        "lsearch" => search::lsearch as *const (),
        "err" => err::err as *const (),
        "errx" => err::errx as *const (),
        "verr" => err::verr as *const (),
        "verrx" => err::verrx as *const (),
        "warn" => err::warn as *const (),
        "warnx" => err::warnx as *const (),
        "vwarn" => err::vwarn as *const (),
        "vwarnx" => err::vwarnx as *const (),
        "openlog" => unistd::openlog as *const (),
        "syslog" => unistd::syslog as *const (),
        "vsyslog" => unistd::vsyslog as *const (),
        "closelog" => unistd::closelog as *const (),
        "setlogmask" => unistd::setlogmask as *const (),
        "ftok" => unistd::ftok as *const (),
        "shmget" => unistd::shmget as *const (),
        "shmat" => unistd::shmat as *const (),
        "shmdt" => unistd::shmdt as *const (),
        "shmctl" => unistd::shmctl as *const (),
        "semget" => unistd::semget as *const (),
        "semop" => unistd::semop as *const (),
        "semtimedop" => unistd::semtimedop as *const (),
        "semctl" => unistd::semctl as *const (),
        "msgget" => unistd::msgget as *const (),
        "msgsnd" => unistd::msgsnd as *const (),
        "msgrcv" => unistd::msgrcv as *const (),
        "msgctl" => unistd::msgctl as *const (),
        "backtrace" => unistd::backtrace as *const (),
        "backtrace_symbols" => unistd::backtrace_symbols as *const (),
        "backtrace_symbols_fd" => unistd::backtrace_symbols_fd as *const (),
        "fts_open" => unistd::fts_open as *const (),
        "fts_read" => unistd::fts_read as *const (),
        "fts_children" => unistd::fts_children as *const (),
        "fts_set" => unistd::fts_set as *const (),
        "fts_close" => unistd::fts_close as *const (),
        "setmntent" => unistd::setmntent as *const (),
        "getmntent" => unistd::getmntent as *const (),
        "getmntent_r" => unistd::getmntent_r as *const (),
        "addmntent" => unistd::addmntent as *const (),
        "endmntent" => unistd::endmntent as *const (),
        "hasmntopt" => unistd::hasmntopt as *const (),
        "wordexp" => unistd::wordexp as *const (),
        "wordfree" => unistd::wordfree as *const (),
        "argp_parse" => unistd::argp_parse as *const (),
        "argp_error" => unistd::argp_error as *const (),
        "argp_failure" => unistd::argp_failure as *const (),
        "argp_help" => unistd::argp_help as *const (),
        "argp_state_help" => unistd::argp_state_help as *const (),
        "argp_usage" => unistd::argp_usage as *const (),
        "getcontext" => unistd::getcontext as *const (),
        "setcontext" => unistd::setcontext as *const (),
        "makecontext" => unistd::makecontext as *const (),
        "swapcontext" => unistd::swapcontext as *const (),
        "gnu_get_libc_version" => stdlib::gnu_get_libc_version as *const (),
        "gnu_get_libc_release" => stdlib::gnu_get_libc_release as *const (),
        // Linux sched, mount, container, pidfd, pkey, process_vm, cap, and util.
        "__sched_cpucount" => unistd::__sched_cpucount as *const (),
        "__sched_cpualloc" => unistd::__sched_cpualloc as *const (),
        "__sched_cpufree" => unistd::__sched_cpufree as *const (),
        "mount" => unistd::mount as *const (),
        "umount" => unistd::umount as *const (),
        "umount2" => unistd::umount2 as *const (),
        "open_tree" => unistd::open_tree as *const (),
        "mount_setattr" => unistd::mount_setattr as *const (),
        "move_mount" => unistd::move_mount as *const (),
        "fsopen" => unistd::fsopen as *const (),
        "fsmount" => unistd::fsmount as *const (),
        "fsconfig" => unistd::fsconfig as *const (),
        "fspick" => unistd::fspick as *const (),
        "pivot_root" => unistd::pivot_root as *const (),
        "setns" => unistd::setns as *const (),
        "unshare" => unistd::unshare as *const (),
        "clone" => unistd::clone as *const (),
        "capget" => unistd::capget as *const (),
        "capset" => unistd::capset as *const (),
        "personality" => unistd::personality as *const (),
        "ptrace" => unistd::ptrace as *const (),
        "name_to_handle_at" => unistd::name_to_handle_at as *const (),
        "open_by_handle_at" => unistd::open_by_handle_at as *const (),
        "process_vm_readv" => unistd::process_vm_readv as *const (),
        "process_vm_writev" => unistd::process_vm_writev as *const (),
        "process_madvise" => unistd::process_madvise as *const (),
        "process_mrelease" => unistd::process_mrelease as *const (),
        "pidfd_getpid" => internal::pidfd_getpid as *const (),
        "openat2" => unistd::openat2 as *const (),
        "mseal" => unistd::mseal as *const (),
        "pkey_alloc" => unistd::pkey_alloc as *const (),
        "pkey_free" => unistd::pkey_free as *const (),
        "pkey_get" => unistd::pkey_get as *const (),
        "pkey_set" => unistd::pkey_set as *const (),
        "pkey_mprotect" => unistd::pkey_mprotect as *const (),
        "getcpu" => unistd::getcpu as *const (),
        "clock_adjtime" => unistd::clock_adjtime as *const (),
        "fanotify_init" => unistd::fanotify_init as *const (),
        "fanotify_mark" => unistd::fanotify_mark as *const (),
        "adjtimex" => unistd::adjtimex as *const (),
        "ntp_adjtime" => unistd::ntp_adjtime as *const (),
        "ntp_gettime" => unistd::ntp_gettime as *const (),
        "ntp_gettimex" => unistd::ntp_gettimex as *const (),
        "acct" => unistd::acct as *const (),
        "quotactl" => unistd::quotactl as *const (),
        "swapon" => unistd::swapon as *const (),
        "swapoff" => unistd::swapoff as *const (),
        #[cfg(target_arch = "x86_64")]
        "ioperm" => internal::ioperm as *const (),
        #[cfg(target_arch = "x86_64")]
        "iopl" => internal::iopl as *const (),
        #[cfg(target_arch = "x86_64")]
        "modify_ldt" => internal::modify_ldt as *const (),
        "__xpg_basename" => unistd::__xpg_basename as *const (),
        "eaccess" => unistd::eaccess as *const (),
        "euidaccess" => unistd::euidaccess as *const (),
        "ctermid" => unistd::ctermid as *const (),
        "get_current_dir_name" => unistd::get_current_dir_name as *const (),
        "eventfd_read" => unistd::eventfd_read as *const (),
        "eventfd_write" => unistd::eventfd_write as *const (),
        "getdtablesize" => unistd::getdtablesize as *const (),
        "getpass" => unistd::getpass as *const (),
        "group_member" => internal::group_member as *const (),
        "isfdtype" => internal::isfdtype as *const (),
        "rpmatch" => internal::rpmatch as *const (),
        "setfsuid" => internal::setfsuid as *const (),
        "setfsgid" => internal::setfsgid as *const (),
        "gethostid" => unistd::gethostid as *const (),
        "sethostid" => internal::sethostid as *const (),
        "settimeofday" => internal::settimeofday as *const (),
        "adjtime" => internal::adjtime as *const (),
        "dysize" => internal::dysize as *const (),
        "getdirentries" => internal::getdirentries as *const (),
        "getdirentries64" => internal::getdirentries64 as *const (),
        "lchmod" => internal::lchmod as *const (),
        "gnu_dev_major" => unistd::gnu_dev_major as *const (),
        "gnu_dev_minor" => unistd::gnu_dev_minor as *const (),
        "gnu_dev_makedev" => unistd::gnu_dev_makedev as *const (),
        "fts64_open" => unistd::fts64_open as *const (),
        "fts64_read" => unistd::fts64_read as *const (),
        "fts64_children" => unistd::fts64_children as *const (),
        "fts64_set" => unistd::fts64_set as *const (),
        "fts64_close" => unistd::fts64_close as *const (),
        // Pre-glibc-2.33 stat/mknod compatibility entrypoints still imported by
        // binaries linked against older glibc headers.
        "__xstat" => unistd::__xstat as *const (),
        "__fxstat" => unistd::__fxstat as *const (),
        "__lxstat" => unistd::__lxstat as *const (),
        "__xstat64" => unistd::__xstat64 as *const (),
        "__fxstat64" => unistd::__fxstat64 as *const (),
        "__lxstat64" => unistd::__lxstat64 as *const (),
        "__xmknod" => internal::__xmknod as *const (),
        "__fxstatat" => unistd::__fxstatat as *const (),
        "__fxstatat64" => unistd::__fxstatat64 as *const (),
        "__xmknodat" => internal::__xmknodat as *const (),
        // glibc 2.41/2.42 sched & numeric-baud termios, Linux I/O, and core `__`
        // syscall/cancellation aliases sharing the same descriptor & errno state.
        "sched_setattr" => unistd::sched_setattr as *const (),
        "sched_getattr" => unistd::sched_getattr as *const (),
        "cfgetibaud" => internal::cfgetibaud as *const (),
        "cfgetobaud" => internal::cfgetobaud as *const (),
        "cfsetbaud" => internal::cfsetbaud as *const (),
        "cfsetibaud" => internal::cfsetibaud as *const (),
        "cfsetobaud" => internal::cfsetobaud as *const (),
        "readahead" => unistd::readahead as *const (),
        "sync_file_range" => unistd::sync_file_range as *const (),
        "remap_file_pages" => unistd::remap_file_pages as *const (),
        "__open" => internal::__open as *const (),
        "__open64" => internal::__open64 as *const (),
        "__read" => internal::__read as *const (),
        "__write" => internal::__write as *const (),
        "__lseek" => internal::__lseek as *const (),
        "__pread64" => internal::__pread64 as *const (),
        "__pwrite64" => internal::__pwrite64 as *const (),
        "__poll" => internal::__poll as *const (),
        "__select" => internal::__select as *const (),
        "__send" => internal::__send as *const (),
        "__nanosleep" => internal::__nanosleep as *const (),
        "__sigaction" => internal::__sigaction as *const (),
        "__sigsuspend" => internal::__sigsuspend as *const (),
        "__wait" => internal::__wait as *const (),
        "__waitpid" => internal::__waitpid as *const (),
        "__vfork" => internal::__vfork as *const (),
        "__sbrk" => internal::__sbrk as *const (),
        "__statfs" => internal::__statfs as *const (),
        "__posix_getopt" => internal::__posix_getopt as *const (),
        "tempnam" => unistd::tempnam as *const (),
        "getpt" => unistd::getpt as *const (),
        "getdate" => unistd::getdate as *const (),
        "getdate_r" => unistd::getdate_r as *const (),
        "fmtmsg" => unistd::fmtmsg as *const (),
        "bindresvport" => rpc::bindresvport as *const (),
        "ether_aton" => unistd::ether_aton as *const (),
        "ether_aton_r" => unistd::ether_aton_r as *const (),
        "ether_ntoa" => unistd::ether_ntoa as *const (),
        "ether_ntoa_r" => unistd::ether_ntoa_r as *const (),
        "ether_hostton" => unistd::ether_hostton as *const (),
        "ether_ntohost" => unistd::ether_ntohost as *const (),
        "ether_line" => unistd::ether_line as *const (),
        "init_module" => internal::init_module as *const (),
        "delete_module" => internal::delete_module as *const (),
        _ => return None,
    };
    Some(address as usize as u64)
}

fn extended_dual_version_address(name: &str, version: Option<&str>) -> Option<u64> {
    let baseline = if cfg!(target_arch = "aarch64") {
        "GLIBC_2.17"
    } else {
        "GLIBC_2.2.5"
    };
    // glibc 2.42 switched `cf*speed` from `B*` bitmasks in `c_cflag` to plain
    // numeric baud rates in `c_ispeed`/`c_ospeed`; route baseline-versioned
    // callers to the compat `B*` shims and default/`GLIBC_2.42` callers to the
    // 2.42 numeric ABI.
    match name {
        "cfgetispeed" => {
            return match version {
                None | Some("GLIBC_2.42") => {
                    Some(termios::cfgetispeed as *const () as usize as u64)
                }
                Some(v) if v == baseline => {
                    Some(termios::old_cfgetispeed_compat as *const () as usize as u64)
                }
                _ => None,
            };
        }
        "cfgetospeed" => {
            return match version {
                None | Some("GLIBC_2.42") => {
                    Some(termios::cfgetospeed as *const () as usize as u64)
                }
                Some(v) if v == baseline => {
                    Some(termios::old_cfgetospeed_compat as *const () as usize as u64)
                }
                _ => None,
            };
        }
        "cfsetispeed" => {
            return match version {
                None | Some("GLIBC_2.42") => {
                    Some(termios::cfsetispeed as *const () as usize as u64)
                }
                Some(v) if v == baseline => {
                    Some(termios::old_cfsetispeed_compat as *const () as usize as u64)
                }
                _ => None,
            };
        }
        "cfsetospeed" => {
            return match version {
                None | Some("GLIBC_2.42") => {
                    Some(termios::cfsetospeed as *const () as usize as u64)
                }
                Some(v) if v == baseline => {
                    Some(termios::old_cfsetospeed_compat as *const () as usize as u64)
                }
                _ => None,
            };
        }
        "cfsetspeed" => {
            return match version {
                None | Some("GLIBC_2.42") => Some(stdlib::cfsetspeed as *const () as usize as u64),
                Some(v) if v == baseline => {
                    Some(termios::old_cfsetspeed_compat as *const () as usize as u64)
                }
                _ => None,
            };
        }
        _ => {}
    }
    // libxcrypt extended symbols (no GLIBC_2.2.5 alias; XCRYPT_* only).
    let xcrypt = match name {
        "crypt_rn" => Some((unistd::crypt_rn as *const (), "XCRYPT_2.0")),
        "crypt_ra" => Some((unistd::crypt_ra as *const (), "XCRYPT_2.0")),
        "crypt_gensalt" => Some((unistd::crypt_gensalt as *const (), "XCRYPT_2.0")),
        "crypt_gensalt_rn" => Some((unistd::crypt_gensalt_rn as *const (), "XCRYPT_2.0")),
        "crypt_gensalt_ra" => Some((unistd::crypt_gensalt_ra as *const (), "XCRYPT_2.0")),
        "crypt_checksalt" => Some((unistd::crypt_checksalt as *const (), "XCRYPT_4.3")),
        "crypt_preferred_method" => {
            Some((unistd::crypt_preferred_method as *const (), "XCRYPT_4.4"))
        }
        _ => None,
    };
    if let Some((function, ver)) = xcrypt {
        return version
            .is_none_or(|v| v == ver)
            .then_some(function as usize as u64);
    }
    let (function, second_version) = match name {
        "openpty" => (unistd::openpty as *const (), "GLIBC_2.34"),
        "forkpty" => (unistd::forkpty as *const (), "GLIBC_2.34"),
        "login_tty" => (unistd::login_tty as *const (), "GLIBC_2.34"),
        "shm_open" => (unistd::shm_open as *const (), "GLIBC_2.34"),
        "shm_unlink" => (unistd::shm_unlink as *const (), "GLIBC_2.34"),
        "crypt" => (unistd::crypt as *const (), "XCRYPT_2.0"),
        "crypt_r" => (unistd::crypt_r as *const (), "XCRYPT_2.0"),
        _ => return None,
    };
    version
        .is_none_or(|v| v == baseline || v == second_version)
        .then_some(function as usize as u64)
}
