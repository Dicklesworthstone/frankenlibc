//! Clean-room freestanding ELF64 `PT_INTERP` dynamic linker (`ld-frankenlibc`)
//! for standalone FrankenLibC processes on Linux `x86_64` and `aarch64`.
//!
//! Zero host libc, zero `libgcc_s`, zero `ld-linux`: maps `DT_NEEDED` shared
//! libraries (e.g. `libfrankenlibc_replace.so`), initializes Variant II (`x86_64`)
//! or Variant I (`aarch64`) static TLS + TCB + GNU2 `TLSDESC` descriptors,
//! applies `RELATIVE` / `GLOB_DAT` / `JUMP_SLOT` / `64` / `COPY` / `TPOFF64` /
//! `TLSDESC` relocations, enforces `PT_GNU_RELRO`, invokes DSO `DT_INIT` /
//! `DT_INIT_ARRAY` constructors, and transfers control to `AT_ENTRY`.
//!
//! Direct invocation accepts `ld-frankenlibc.so [--library-path PATH] [--list]
//! PROGRAM [ARGS]...`, maps PIE or fixed-address ELF64 programs, and preserves
//! the initial stack ABI. Dependency discovery includes RPATH/RUNPATH, admitted
//! environment paths, the system ldconfig cache, and distro default directories.
//! Private ELF notes connect the standalone libc to owned startup TLS/object
//! records and publish logical auxv before application relocation callbacks run.
//! Startup object/graph storage grows with the dependency set. Static TLS is
//! separately limited to the 128 modules supported by the owned pthread runtime.

#![no_std]
#![no_main]
#![allow(unsafe_op_in_unsafe_fn)]

mod cache;
mod debug_map;
// Use exactly the same CPU and OS-state checks at startup and in dlopen.
#[path = "../../../crates/frankenlibc-abi/src/dlfcn_hwcaps.rs"]
#[allow(
    dead_code,
    reason = "shared CPU policy also contains dlopen-only helpers"
)]
mod hwcaps;
mod main_image;
#[path = "../../../crates/frankenlibc-abi/src/dlfcn_requirements.rs"]
mod requirements;
mod tls_handoff;
mod versions;

use core::arch::naked_asm;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    sys_exit_group(127)
}

#[unsafe(no_mangle)]
#[allow(suspicious_runtime_symbol_definitions)]
pub unsafe extern "C" fn memcpy(
    dst: *mut core::ffi::c_void,
    src: *const core::ffi::c_void,
    n: usize,
) -> *mut core::ffi::c_void {
    let d = dst.cast::<u8>();
    let s = src.cast::<u8>();
    let mut i = 0;
    while i < n {
        core::ptr::write_volatile(d.add(i), core::ptr::read_volatile(s.add(i)));
        i += 1;
    }
    dst
}

#[unsafe(no_mangle)]
#[allow(suspicious_runtime_symbol_definitions)]
pub unsafe extern "C" fn memmove(
    dst: *mut core::ffi::c_void,
    src: *const core::ffi::c_void,
    n: usize,
) -> *mut core::ffi::c_void {
    let d = dst.cast::<u8>();
    let s = src.cast::<u8>();
    if (d as usize) < (s as usize) {
        let mut i = 0;
        while i < n {
            core::ptr::write_volatile(d.add(i), core::ptr::read_volatile(s.add(i)));
            i += 1;
        }
    } else {
        let mut i = n;
        while i > 0 {
            i -= 1;
            core::ptr::write_volatile(d.add(i), core::ptr::read_volatile(s.add(i)));
        }
    }
    dst
}

#[unsafe(no_mangle)]
#[allow(suspicious_runtime_symbol_definitions)]
pub unsafe extern "C" fn memset(
    dst: *mut core::ffi::c_void,
    c: i32,
    n: usize,
) -> *mut core::ffi::c_void {
    let d = dst.cast::<u8>();
    let b = c as u8;
    let mut i = 0;
    while i < n {
        core::ptr::write_volatile(d.add(i), b);
        i += 1;
    }
    dst
}

#[unsafe(no_mangle)]
#[allow(suspicious_runtime_symbol_definitions)]
pub unsafe extern "C" fn strlen(s: *const core::ffi::c_char) -> usize {
    let p = s.cast::<u8>();
    let mut i = 0;
    while core::ptr::read_volatile(p.add(i)) != 0 {
        i += 1;
    }
    i
}

#[unsafe(no_mangle)]
#[allow(suspicious_runtime_symbol_definitions)]
pub unsafe extern "C" fn memcmp(
    a: *const core::ffi::c_void,
    b: *const core::ffi::c_void,
    n: usize,
) -> i32 {
    let pa = a.cast::<u8>();
    let pb = b.cast::<u8>();
    let mut i = 0;
    while i < n {
        let x = core::ptr::read_volatile(pa.add(i));
        let y = core::ptr::read_volatile(pb.add(i));
        if x != y {
            return (x as i32) - (y as i32);
        }
        i += 1;
    }
    0
}

#[unsafe(no_mangle)]
#[allow(suspicious_runtime_symbol_definitions)]
pub unsafe extern "C" fn bcmp(
    a: *const core::ffi::c_void,
    b: *const core::ffi::c_void,
    n: usize,
) -> i32 {
    memcmp(a, b, n)
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_eh_personality() {}

// ---------------------------------------------------------------------------
// ELF64 constants & structures
// ---------------------------------------------------------------------------

const EI_MAG0: u8 = 0x7f;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_PHDR: u32 = 6;
const PT_TLS: u32 = 7;
const PT_GNU_RELRO: u32 = 0x6474_e552;

const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_PLTRELSZ: i64 = 2;
const DT_HASH: i64 = 4;
const DT_STRTAB: i64 = 5;
const DT_SYMTAB: i64 = 6;
const DT_RELA: i64 = 7;
const DT_RELASZ: i64 = 8;
const DT_INIT: i64 = 12;
const DT_FINI: i64 = 13;
const DT_SONAME: i64 = 14;
const DT_RPATH: i64 = 15;
const DT_SYMBOLIC: i64 = 16;
const DT_DEBUG: i64 = 21;
const DT_TEXTREL: i64 = 22;
const DT_JMPREL: i64 = 23;
const DT_INIT_ARRAY: i64 = 25;
const DT_FINI_ARRAY: i64 = 26;
const DT_INIT_ARRAYSZ: i64 = 27;
const DT_FINI_ARRAYSZ: i64 = 28;
const DT_RUNPATH: i64 = 29;
const DT_FLAGS: i64 = 30;
const DT_PREINIT_ARRAY: i64 = 32;
const DT_PREINIT_ARRAYSZ: i64 = 33;
const DT_RELRSZ: i64 = 35;
const DT_RELR: i64 = 36;
const DT_RELRENT: i64 = 37;
const DT_GNU_HASH: i64 = 0x6fff_fef5;
use requirements::DT_FLAGS_1;
const DF_SYMBOLIC: usize = 0x2;
const DF_TEXTREL: usize = 0x4;
const DF_1_INITFIRST: usize = 0x20;
const DF_1_NODEFLIB: usize = 0x800;

const AT_NULL: usize = 0;
const AT_PHDR: usize = 3;
const AT_PHENT: usize = 4;
const AT_PHNUM: usize = 5;
const AT_PAGESZ: usize = 6;
const AT_BASE: usize = 7;
const AT_ENTRY: usize = 9;
const AT_PLATFORM: usize = 15;
const AT_RANDOM: usize = 25;
const AT_SECURE: usize = 23;
const AT_SYSINFO_EHDR: usize = 33;

const AT_FDCWD: isize = -100;
const O_RDONLY: usize = 0;
#[cfg(target_arch = "x86_64")]
const O_DIRECTORY: usize = 0x10000;
#[cfg(target_arch = "aarch64")]
const O_DIRECTORY: usize = 0x4000;
const O_CLOEXEC: usize = 0x80000;

const PROT_NONE: usize = 0;
const PROT_READ: usize = 1;
const PROT_WRITE: usize = 2;
const PROT_EXEC: usize = 4;

const MAP_PRIVATE: usize = 0x02;
const MAP_FIXED: usize = 0x10;
const MAP_ANONYMOUS: usize = 0x20;
const MAP_FIXED_NOREPLACE: usize = 0x100000;

const STB_LOCAL: u8 = 0;
const STB_WEAK: u8 = 2;
const STB_GNU_UNIQUE: u8 = 10;
const STV_INTERNAL: u8 = 1;
const STV_HIDDEN: u8 = 2;
const STV_PROTECTED: u8 = 3;
const STT_TLS: u8 = 6;
const STT_GNU_IFUNC: u8 = 10;
const SHN_UNDEF: u16 = 0;
const SHN_ABS: u16 = 0xfff1;

#[cfg(target_arch = "x86_64")]
mod arch_reloc {
    pub const R_NONE: u32 = 0;
    pub const R_ABS64: u32 = 1;
    pub const R_COPY: u32 = 5;
    pub const R_GLOB_DAT: u32 = 6;
    pub const R_JUMP_SLOT: u32 = 7;
    pub const R_RELATIVE: u32 = 8;
    pub const R_DTPMOD64: u32 = 16;
    pub const R_DTPOFF64: u32 = 17;
    pub const R_TPOFF64: u32 = 18;
    pub const R_SIZE32: u32 = 32;
    pub const R_SIZE64: u32 = 33;
    pub const R_TLSDESC: u32 = 36;
    pub const R_IRELATIVE: u32 = 37;
    pub const ARCH_SET_FS: usize = 0x1002;
}

#[cfg(target_arch = "aarch64")]
mod arch_reloc {
    pub const R_NONE: u32 = 0;
    pub const R_ABS64: u32 = 257;
    pub const R_COPY: u32 = 1024;
    pub const R_GLOB_DAT: u32 = 1025;
    pub const R_JUMP_SLOT: u32 = 1026;
    pub const R_RELATIVE: u32 = 1027;
    pub const R_DTPMOD64: u32 = 1028;
    pub const R_DTPOFF64: u32 = 1029;
    pub const R_TPOFF64: u32 = 1030;
    pub const R_TLSDESC: u32 = 1031;
    pub const R_IRELATIVE: u32 = 1032;
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Elf64Ehdr {
    e_ident: [u8; 16],
    e_type: u16,
    e_machine: u16,
    e_version: u32,
    e_entry: u64,
    e_phoff: u64,
    e_shoff: u64,
    e_flags: u32,
    e_ehsize: u16,
    e_phentsize: u16,
    e_phnum: u16,
    e_shentsize: u16,
    e_shnum: u16,
    e_shstrndx: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Elf64Phdr {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Elf64Dyn {
    d_tag: i64,
    d_val: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Elf64Sym {
    st_name: u32,
    st_info: u8,
    st_other: u8,
    st_shndx: u16,
    st_value: u64,
    st_size: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Elf64Rela {
    r_offset: u64,
    r_info: u64,
    r_addend: i64,
}

// ---------------------------------------------------------------------------
// Raw Linux syscalls
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn syscall1(nr: usize, a1: usize) -> isize {
    let ret: isize;
    core::arch::asm!(
        "syscall",
        inlateout("rax") nr => ret,
        in("rdi") a1,
        out("rcx") _,
        out("r11") _,
        options(nostack),
    );
    ret
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn syscall2(nr: usize, a1: usize, a2: usize) -> isize {
    let ret: isize;
    core::arch::asm!(
        "syscall",
        inlateout("rax") nr => ret,
        in("rdi") a1,
        in("rsi") a2,
        out("rcx") _,
        out("r11") _,
        options(nostack),
    );
    ret
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn syscall3(nr: usize, a1: usize, a2: usize, a3: usize) -> isize {
    let ret: isize;
    core::arch::asm!(
        "syscall",
        inlateout("rax") nr => ret,
        in("rdi") a1,
        in("rsi") a2,
        in("rdx") a3,
        out("rcx") _,
        out("r11") _,
        options(nostack),
    );
    ret
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn syscall4(nr: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> isize {
    let ret: isize;
    core::arch::asm!(
        "syscall",
        inlateout("rax") nr => ret,
        in("rdi") a1,
        in("rsi") a2,
        in("rdx") a3,
        in("r10") a4,
        out("rcx") _,
        out("r11") _,
        options(nostack),
    );
    ret
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn syscall6(
    nr: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
    a6: usize,
) -> isize {
    let ret: isize;
    core::arch::asm!(
        "syscall",
        inlateout("rax") nr => ret,
        in("rdi") a1,
        in("rsi") a2,
        in("rdx") a3,
        in("r10") a4,
        in("r8") a5,
        in("r9") a6,
        out("rcx") _,
        out("r11") _,
        options(nostack),
    );
    ret
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn syscall1(nr: usize, a1: usize) -> isize {
    let ret: isize;
    core::arch::asm!(
        "svc #0",
        in("x8") nr,
        inlateout("x0") a1 => ret,
        options(nostack),
    );
    ret
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn syscall3(nr: usize, a1: usize, a2: usize, a3: usize) -> isize {
    let ret: isize;
    core::arch::asm!(
        "svc #0",
        in("x8") nr,
        inlateout("x0") a1 => ret,
        in("x1") a2,
        in("x2") a3,
        options(nostack),
    );
    ret
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn syscall4(nr: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> isize {
    let ret: isize;
    core::arch::asm!(
        "svc #0",
        in("x8") nr,
        inlateout("x0") a1 => ret,
        in("x1") a2,
        in("x2") a3,
        in("x3") a4,
        options(nostack),
    );
    ret
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn syscall6(
    nr: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
    a6: usize,
) -> isize {
    let ret: isize;
    core::arch::asm!(
        "svc #0",
        in("x8") nr,
        inlateout("x0") a1 => ret,
        in("x1") a2,
        in("x2") a3,
        in("x3") a4,
        in("x4") a5,
        in("x5") a6,
        options(nostack),
    );
    ret
}

#[cfg(target_arch = "x86_64")]
mod sysnr {
    pub const READ: usize = 0;
    pub const WRITE: usize = 1;
    pub const CLOSE: usize = 3;
    pub const FSTAT: usize = 5;
    pub const LSEEK: usize = 8;
    pub const MMAP: usize = 9;
    pub const MPROTECT: usize = 10;
    pub const MUNMAP: usize = 11;
    pub const EXECVE: usize = 59;
    pub const ARCH_PRCTL: usize = 158;
    pub const EXIT_GROUP: usize = 231;
    pub const OPENAT: usize = 257;
    pub const READLINKAT: usize = 267;
}

#[cfg(target_arch = "aarch64")]
mod sysnr {
    pub const OPENAT: usize = 56;
    pub const CLOSE: usize = 57;
    pub const FSTAT: usize = 80;
    pub const LSEEK: usize = 62;
    pub const READ: usize = 63;
    pub const WRITE: usize = 64;
    pub const READLINKAT: usize = 78;
    pub const EXIT_GROUP: usize = 94;
    pub const EXECVE: usize = 221;
    pub const MMAP: usize = 222;
    pub const MPROTECT: usize = 226;
    pub const MUNMAP: usize = 215;
}

fn sys_exit_group(code: usize) -> ! {
    unsafe {
        let _ = syscall1(sysnr::EXIT_GROUP, code);
    }
    loop {
        core::hint::spin_loop();
    }
}

fn sys_write_stderr(msg: &[u8]) {
    unsafe {
        let _ = syscall3(sysnr::WRITE, 2, msg.as_ptr() as usize, msg.len());
    }
}

fn fail(msg: &[u8]) -> ! {
    sys_write_stderr(b"ld-frankenlibc: ");
    sys_write_stderr(msg);
    sys_write_stderr(b"\n");
    sys_exit_group(127)
}

unsafe fn sys_openat(path: *const u8) -> isize {
    syscall4(
        sysnr::OPENAT,
        AT_FDCWD as usize,
        path as usize,
        O_RDONLY | O_CLOEXEC,
        0,
    )
}

unsafe fn sys_close(fd: isize) {
    let _ = syscall1(sysnr::CLOSE, fd as usize);
}

unsafe fn sys_read_all(fd: isize, mut dst: *mut u8, mut len: usize) -> bool {
    while len > 0 {
        let n = syscall3(sysnr::READ, fd as usize, dst as usize, len);
        if n <= 0 {
            return false;
        }
        let got = n as usize;
        dst = dst.add(got);
        len -= got;
    }
    true
}

unsafe fn sys_mmap(
    addr: usize,
    len: usize,
    prot: usize,
    flags: usize,
    fd: isize,
    off: usize,
) -> isize {
    syscall6(sysnr::MMAP, addr, len, prot, flags, fd as usize, off)
}

unsafe fn sys_mprotect(addr: usize, len: usize, prot: usize) -> isize {
    syscall3(sysnr::MPROTECT, addr, len, prot)
}

unsafe fn sys_readlink_exe(buf: &mut [u8]) -> usize {
    static PROC_SELF_EXE: &[u8] = b"/proc/self/exe\0";
    let n = syscall4(
        sysnr::READLINKAT,
        AT_FDCWD as usize,
        PROC_SELF_EXE.as_ptr() as usize,
        buf.as_mut_ptr() as usize,
        buf.len(),
    );
    if n > 0 { n as usize } else { 0 }
}

unsafe fn install_thread_pointer(tp: usize) {
    #[cfg(target_arch = "x86_64")]
    {
        if syscall2(sysnr::ARCH_PRCTL, arch_reloc::ARCH_SET_FS, tp) != 0 {
            fail(b"arch_prctl(ARCH_SET_FS) failed");
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        core::arch::asm!("msr tpidr_el0, {}", in(reg) tp, options(nostack, preserves_flags));
    }
}

// ---------------------------------------------------------------------------
// Entrypoint & static-TLS GNU2 TLSDESC resolver
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start() -> ! {
    naked_asm!(
        "mov rdi, rsp",
        "mov rbp, rsp",
        "and rsp, -16",
        "call {entry}",
        "mov rsp, rbp",
        "lea rdx, [rip + {fini}]",
        "xor ebp, ebp",
        "jmp rax",
        entry = sym ld_bootstrap,
        fini = sym run_finalizers,
    );
}

#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start() -> ! {
    naked_asm!(
        "mov x0, sp",
        "mov x19, sp",
        "bl {entry}",
        "mov x16, x0",
        "mov sp, x19",
        "adrp x0, {fini}",
        "add x0, x0, :lo12:{fini}",
        "mov x29, #0",
        "br x16",
        entry = sym ld_bootstrap,
        fini = sym run_finalizers,
    );
}

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C" fn tlsdesc_static_resolver() {
    naked_asm!("mov rax, [rax + 8]", "ret");
}

#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
unsafe extern "C" fn tlsdesc_static_resolver() {
    naked_asm!("ldr x0, [x0, #8]", "ret");
}

// An unresolved weak TLSDESC denotes the relocation addend itself. The caller
// adds its thread pointer to the returned offset, so compute the inverse for
// EACH calling thread instead of capturing the initial thread's address.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C" fn tlsdesc_undefined_weak_resolver() {
    naked_asm!("mov rax, [rax + 8]", "sub rax, fs:[0]", "ret");
}

#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
unsafe extern "C" fn tlsdesc_undefined_weak_resolver() {
    naked_asm!(
        "str x1, [sp, #-16]!",
        "mrs x1, tpidr_el0",
        "ldr x0, [x0, #8]",
        "sub x0, x0, x1",
        "ldr x1, [sp], #16",
        "ret",
    );
}

/// Resolve a traditional general/local-dynamic TLS index against the calling
/// thread's DTV. Native dlopen binds its own resolver for lazily allocated TLS.
///
/// # Safety
/// A non-null index must point to an ELF TLS module/offset pair, and the calling
/// thread must have an installed FrankenLibC TCB.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __tls_get_addr(index: *const [usize; 2]) -> *mut u8 {
    if index.is_null() {
        return core::ptr::null_mut();
    }
    let [module, offset] = core::ptr::read_unaligned(index);
    let dtv: *const usize;
    #[cfg(target_arch = "x86_64")]
    core::arch::asm!("mov {}, fs:[8]", out(reg) dtv, options(nostack, readonly, preserves_flags));
    #[cfg(target_arch = "aarch64")]
    core::arch::asm!("mrs {0}, tpidr_el0", "ldr {0}, [{0}]", out(reg) dtv,
                     options(nostack, readonly, preserves_flags));
    if dtv.is_null() {
        return core::ptr::null_mut();
    }
    // An absent weak GD reference leaves its module word at zero. GNU's
    // traditional resolver treats that as DTV slot zero, whose value is the
    // calling thread's generation counter, rather than TLSDESC's null address.
    if module == 0 {
        return (*dtv).wrapping_add(offset) as *mut u8;
    }
    if module > *dtv.add(1) {
        return core::ptr::null_mut();
    }
    let block = *dtv.add(2 * module);
    if block == 0 || block == usize::MAX {
        return core::ptr::null_mut();
    }
    block.wrapping_add(offset) as *mut u8
}

// ---------------------------------------------------------------------------
// Freestanding byte/string helpers (avoid relying on compiler memset/memcpy)
// ---------------------------------------------------------------------------

#[inline(always)]
unsafe fn mem_zero(dst: *mut u8, len: usize) {
    let mut i = 0;
    while i < len {
        core::ptr::write_volatile(dst.add(i), 0);
        i += 1;
    }
}

#[inline(always)]
unsafe fn mem_copy(dst: *mut u8, src: *const u8, len: usize) {
    let mut i = 0;
    while i < len {
        core::ptr::write_volatile(dst.add(i), core::ptr::read_volatile(src.add(i)));
        i += 1;
    }
}

#[inline(always)]
unsafe fn cstr_len(s: *const u8) -> usize {
    let mut n = 0;
    while *s.add(n) != 0 {
        n += 1;
    }
    n
}

#[inline(always)]
unsafe fn cstr_eq_bytes(cstr: *const u8, bytes: &[u8]) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        if *cstr.add(i) != bytes[i] {
            return false;
        }
        i += 1;
    }
    *cstr.add(bytes.len()) == 0
}

#[inline(always)]
fn align_down(v: usize, a: usize) -> usize {
    v & !(a - 1)
}

#[inline(always)]
fn align_up(v: usize, a: usize) -> usize {
    (v + (a - 1)) & !(a - 1)
}

#[inline(always)]
fn pf_to_prot(flags: u32) -> usize {
    let mut prot = PROT_NONE;
    if flags & PF_R != 0 {
        prot |= PROT_READ;
    }
    if flags & PF_W != 0 {
        prot |= PROT_WRITE;
    }
    if flags & PF_X != 0 {
        prot |= PROT_EXEC;
    }
    prot
}

// ---------------------------------------------------------------------------
// Loaded object descriptor
// ---------------------------------------------------------------------------

// Standalone pthread reproduces each initial TLS module in its own DTV.
const MAX_STATIC_TLS_MODULES: usize = 128;
// Static TLS surplus reserved for `dlopen()` of `DF_STATIC_TLS` DSOs (matches core).
const STATIC_TLS_SURPLUS: usize = 4096;
const MAX_PATH_BUF: usize = 4096;

// One entry per DT_NEEDED. Multiple names may select the same inode, but
// each requester's VERNEED table still uses its original dependency names.
#[derive(Clone, Copy)]
struct StartupDependency {
    name: &'static [u8],
    object: usize,
}

#[derive(Clone, Copy)]
struct LoadedObj {
    active: bool,
    is_main: bool,
    base: usize,
    phdr: *const Elf64Phdr,
    phnum: usize,
    debug_name: *const u8,
    dyn_ptr: *const Elf64Dyn,
    symtab: *const Elf64Sym,
    strtab: *const u8,
    versions: versions::Versions,
    gnu_hash: *const u32,
    sysv_hash: *const u32,
    rela: *const Elf64Rela,
    rela_count: usize,
    jmprel: *const Elf64Rela,
    jmprel_count: usize,
    preinit_array: *const usize,
    preinit_array_count: usize,
    finalizers: ObjectFinalizers,
    init_fn: usize,
    init_array: *const usize,
    init_array_count: usize,
    initialize_first: bool,
    symbolic: bool,
    textrel_page_size: usize,
    no_default_lib: bool,
    rpath_off: usize,
    runpath_off: usize,
    needed_count: usize,
    dependencies: *mut StartupDependency,
    parent: usize,
    identity: Option<(u64, u64)>,
    relro_start: usize,
    relro_len: usize,
    tls_vaddr: usize,
    tls_p_vaddr: usize,
    tls_filesz: usize,
    tls_memsz: usize,
    tls_align: usize,
    tls_modid: usize,
    tls_tp_offset: isize,
    needed_name: *const u8,
    soname_off: usize,
    name_len: usize,
}

impl LoadedObj {
    const fn empty() -> Self {
        Self {
            active: false,
            is_main: false,
            base: 0,
            phdr: core::ptr::null(),
            phnum: 0,
            debug_name: c"".as_ptr().cast(),
            dyn_ptr: core::ptr::null(),
            symtab: core::ptr::null(),
            strtab: core::ptr::null(),
            versions: versions::Versions::EMPTY,
            gnu_hash: core::ptr::null(),
            sysv_hash: core::ptr::null(),
            rela: core::ptr::null(),
            rela_count: 0,
            jmprel: core::ptr::null(),
            jmprel_count: 0,
            preinit_array: core::ptr::null(),
            preinit_array_count: 0,
            finalizers: ObjectFinalizers::EMPTY,
            init_fn: 0,
            init_array: core::ptr::null(),
            init_array_count: 0,
            initialize_first: false,
            symbolic: false,
            textrel_page_size: 0,
            no_default_lib: false,
            rpath_off: usize::MAX,
            runpath_off: usize::MAX,
            needed_count: 0,
            dependencies: core::ptr::null_mut(),
            parent: 0,
            identity: None,
            relro_start: 0,
            relro_len: 0,
            tls_vaddr: 0,
            tls_p_vaddr: 0,
            tls_filesz: 0,
            tls_memsz: 0,
            tls_align: 1,
            tls_modid: 0,
            tls_tp_offset: 0,
            needed_name: core::ptr::null(),
            soname_off: usize::MAX,
            name_len: 0,
        }
    }

    unsafe fn parse_dynamic(&mut self, phdrs: &[Elf64Phdr], page_size: usize) {
        tls_handoff::install_resolver(self.base, phdrs);
        if self.dyn_ptr.is_null() {
            return;
        }
        let mut relr = RelrTable::default();
        let mut version_tags = versions::Tags::default();
        let mut p = self.dyn_ptr;
        loop {
            let d = *p;
            if d.d_tag == DT_NULL {
                break;
            }
            if let Some(reason) = requirements::unsupported(d.d_tag, d.d_val) {
                fail(reason.to_bytes());
            }
            let val = d.d_val as usize;
            version_tags.read(d.d_tag, val);
            match d.d_tag {
                DT_NEEDED => self.needed_count += 1,
                DT_SYMTAB => self.symtab = (self.base.wrapping_add(val)) as *const Elf64Sym,
                DT_STRTAB => self.strtab = (self.base.wrapping_add(val)) as *const u8,
                DT_GNU_HASH => self.gnu_hash = (self.base.wrapping_add(val)) as *const u32,
                DT_HASH => self.sysv_hash = (self.base.wrapping_add(val)) as *const u32,
                DT_RELA => self.rela = (self.base.wrapping_add(val)) as *const Elf64Rela,
                DT_RELASZ => self.rela_count = val / core::mem::size_of::<Elf64Rela>(),
                DT_JMPREL => self.jmprel = (self.base.wrapping_add(val)) as *const Elf64Rela,
                DT_PLTRELSZ => self.jmprel_count = val / core::mem::size_of::<Elf64Rela>(),
                DT_PREINIT_ARRAY if self.is_main && val != 0 => {
                    self.preinit_array = self.base.wrapping_add(val) as *const usize;
                }
                DT_PREINIT_ARRAYSZ if self.is_main => {
                    self.preinit_array_count = val / core::mem::size_of::<usize>();
                }
                DT_FINI if val != 0 => self.finalizers.function = self.base.wrapping_add(val),
                DT_FINI_ARRAY if val != 0 => {
                    self.finalizers.array = self.base.wrapping_add(val) as *const usize;
                }
                DT_FINI_ARRAYSZ => self.finalizers.count = val / core::mem::size_of::<usize>(),
                DT_INIT => {
                    if val != 0 {
                        self.init_fn = self.base.wrapping_add(val);
                    }
                }
                DT_INIT_ARRAY => {
                    if val != 0 {
                        self.init_array = (self.base.wrapping_add(val)) as *const usize;
                    }
                }
                DT_INIT_ARRAYSZ => self.init_array_count = val / core::mem::size_of::<usize>(),
                DT_RELR => relr.offset = Some(val),
                DT_RELRSZ => relr.size = val,
                DT_RELRENT => relr.entry_size = val,
                DT_SONAME => self.soname_off = val,
                DT_RPATH => self.rpath_off = val,
                DT_RUNPATH => self.runpath_off = val,
                DT_SYMBOLIC => self.symbolic = true,
                DT_TEXTREL => self.textrel_page_size = page_size,
                DT_FLAGS => {
                    self.symbolic |= val & DF_SYMBOLIC != 0;
                    if val & DF_TEXTREL != 0 {
                        self.textrel_page_size = page_size;
                    }
                }
                DT_FLAGS_1 => {
                    self.initialize_first |= val & DF_1_INITFIRST != 0;
                    self.no_default_lib |= val & DF_1_NODEFLIB != 0;
                }
                _ => {}
            }
            p = p.add(1);
        }
        self.versions = versions::Versions::load(self.base, phdrs, self.strtab, version_tags);
        relr.apply(self.base, phdrs, self.textrel_page_size);
    }

    unsafe fn write_relocation<T: Copy>(&self, addr: usize, value: T) {
        self.with_relocation_target(addr, size_of::<T>(), || {
            (addr as *mut T).write_unaligned(value);
        });
    }

    unsafe fn with_relocation_target(&self, addr: usize, size: usize, write: impl FnOnce()) {
        if self.textrel_page_size == 0 || size == 0 {
            return write();
        }
        let phdrs = core::slice::from_raw_parts(self.phdr, self.phnum);
        let offset = addr.wrapping_sub(self.base);
        let segment = phdrs
            .iter()
            .find(|ph| {
                ph.p_type == PT_LOAD
                    && offset
                        .checked_sub(ph.p_vaddr as usize)
                        .and_then(|start| start.checked_add(size))
                        .is_some_and(|end| end <= ph.p_memsz as usize)
            })
            .unwrap_or_else(|| fail(b"text relocation outside load segment"));
        if segment.p_flags & PF_W != 0 {
            write();
        } else {
            with_text_write(self.base, phdrs, addr, size, self.textrel_page_size, write);
        }
    }

    fn rela_tables(&self) -> [(*const Elf64Rela, usize); 2] {
        // Deduplicate DT_JMPREL when it is a subrange of DT_RELA (e.g. merged
        // .rela.dyn/.rela.plt) so JUMP_SLOT / IRELATIVE entries never run twice.
        let mut jmprel = (self.jmprel, self.jmprel_count);
        if self.rela_count != 0
            && self.jmprel_count != 0
            && !self.rela.is_null()
            && !self.jmprel.is_null()
        {
            let entry_size = core::mem::size_of::<Elf64Rela>();
            let rela_start = self.rela as usize;
            let jmp_start = self.jmprel as usize;
            if let (Some(rela_bytes), Some(jmp_bytes)) = (
                self.rela_count.checked_mul(entry_size),
                self.jmprel_count.checked_mul(entry_size),
            ) && let (Some(rela_end), Some(jmp_end)) = (
                rela_start.checked_add(rela_bytes),
                jmp_start.checked_add(jmp_bytes),
            ) && jmp_start >= rela_start
                && jmp_end <= rela_end
                && (jmp_start - rela_start).is_multiple_of(entry_size)
            {
                jmprel = (core::ptr::null(), 0);
            }
        }
        [(self.rela, self.rela_count), jmprel]
    }

    // ELF names and the initial LD_PRELOAD tokens outlive startup discovery.
    unsafe fn set_name(&mut self, name: &[u8]) {
        self.needed_name = name.as_ptr();
        self.name_len = name.len();
    }

    // The string bytes live in the mapped ELF image, independent of the
    // movable descriptor in the startup vector.
    fn dynamic_string(&self, off: usize) -> Option<&'static [u8]> {
        if off == usize::MAX {
            return None;
        }
        Some(
            self.versions
                .dynamic_string(off)
                .unwrap_or_else(|| fail(b"invalid ELF dynamic string")),
        )
    }

    fn matches_name(&self, name: &[u8]) -> bool {
        // Startup discovery retains ELF strings or the initial environment.
        unsafe {
            (!self.needed_name.is_null()
                && core::slice::from_raw_parts(self.needed_name, self.name_len) == name)
                || self.dynamic_string(self.soname_off) == Some(name)
                || (self.dynamic_string(self.soname_off) == Some(b"ld-frankenlibc.so")
                    && is_platform_interpreter_alias(name))
        }
    }
}

fn is_platform_interpreter_alias(name: &[u8]) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        matches!(
            name,
            b"ld-linux-x86-64.so.2"
                | b"/lib64/ld-linux-x86-64.so.2"
                | b"/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
        )
    }
    #[cfg(target_arch = "aarch64")]
    {
        matches!(
            name,
            b"ld-linux-aarch64.so.1"
                | b"/lib/ld-linux-aarch64.so.1"
                | b"/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1"
        )
    }
}

/// Temporarily enable writing on just the pages spanned by a text relocation.
/// Restore effective page permissions across all overlapping `PT_LOAD` segments
/// before calling any more IFUNCs or constructors so shared-page `PT_LOAD`
/// segments never lose `PROT_WRITE` or `PROT_EXEC`.
unsafe fn with_text_write(
    base: usize,
    phdrs: &[Elf64Phdr],
    addr: usize,
    size: usize,
    page: usize,
    write: impl FnOnce(),
) {
    let lo = align_down(addr, page);
    let end = addr
        .checked_add(size)
        .unwrap_or_else(|| fail(b"text relocation overflow"));
    let hi = align_up(end, page);
    let length = hi - lo;
    if sys_mprotect(lo, length, PROT_READ | PROT_WRITE) != 0 {
        fail(b"cannot make text relocation writable");
    }
    write();
    #[cfg(target_arch = "aarch64")]
    {
        let mut any_exec = false;
        let mut p = lo;
        while p < hi {
            let mut combined_flags = 0u32;
            for ph in phdrs {
                if ph.p_type == PT_LOAD && ph.p_memsz > 0 {
                    let seg_lo = align_down(base.wrapping_add(ph.p_vaddr as usize), page);
                    let seg_hi = align_up(
                        base.wrapping_add(ph.p_vaddr as usize)
                            .wrapping_add(ph.p_memsz as usize),
                        page,
                    );
                    if seg_lo <= p && p < seg_hi {
                        combined_flags |= ph.p_flags;
                    }
                }
            }
            if combined_flags & PF_X != 0 {
                any_exec = true;
                break;
            }
            p += page;
        }
        if any_exec {
            // Publish changes to instruction bytes across the separate D/I caches.
            // CTR_EL0 gives line sizes as log2(words).
            let ctr: usize;
            core::arch::asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack));
            let dline = 4 << ((ctr >> 16) & 15);
            let iline = 4 << (ctr & 15);
            for line in (align_down(addr, dline)..end).step_by(dline) {
                core::arch::asm!("dc cvau, {}", in(reg) line, options(nostack));
            }
            core::arch::asm!("dsb ish", options(nostack));
            for line in (align_down(addr, iline)..end).step_by(iline) {
                core::arch::asm!("ic ivau, {}", in(reg) line, options(nostack));
            }
            core::arch::asm!("dsb ish", "isb", options(nostack));
        }
    }
    let mut p = lo;
    while p < hi {
        let mut combined_flags = 0u32;
        for ph in phdrs {
            if ph.p_type == PT_LOAD && ph.p_memsz > 0 {
                let seg_lo = align_down(base.wrapping_add(ph.p_vaddr as usize), page);
                let seg_hi = align_up(
                    base.wrapping_add(ph.p_vaddr as usize)
                        .wrapping_add(ph.p_memsz as usize),
                    page,
                );
                if seg_lo <= p && p < seg_hi {
                    combined_flags |= ph.p_flags;
                }
            }
        }
        if sys_mprotect(p, page, pf_to_prot(combined_flags)) != 0 {
            fail(b"cannot restore text relocation permissions");
        }
        p += page;
    }
}

/// ELF64 RELR words encode either a virtual address or a bitmap of the next
/// 63 pointer slots. The addend lives in the slot itself, unlike ELF64 RELA.
#[derive(Default)]
struct RelrTable {
    offset: Option<usize>,
    size: usize,
    entry_size: usize,
}

impl RelrTable {
    unsafe fn apply(&self, base: usize, phdrs: &[Elf64Phdr], textrel_page_size: usize) {
        if self.size == 0 {
            return;
        }
        let word = core::mem::size_of::<usize>();
        let Some(table_offset) = self.offset else {
            fail(b"missing DT_RELR");
        };
        if self.entry_size != word || !self.size.is_multiple_of(word) {
            fail(b"invalid DT_RELR entry size");
        }
        // The table must be file-backed, and writable targets must fit
        // completely in a PT_LOAD (RELRO has not yet been sealed).
        let contains_table = phdrs.iter().any(|ph| {
            ph.p_type == PT_LOAD
                && ph.p_flags & PF_R != 0
                && table_offset
                    .checked_sub(ph.p_vaddr as usize)
                    .and_then(|delta| delta.checked_add(self.size))
                    .is_some_and(|end| end <= ph.p_filesz as usize)
        });
        if !contains_table {
            fail(b"DT_RELR outside load segment");
        }
        let table = base.wrapping_add(table_offset) as *const usize;
        let mut segment = 0..0;
        let mut flags = 0;
        let mut relocate = |offset: usize| {
            let Some(end) = offset.checked_add(word) else {
                fail(b"invalid RELR target");
            };
            if offset < segment.start || end > segment.end {
                (segment, flags) = phdrs
                    .iter()
                    .find_map(|ph| {
                        let start = ph.p_vaddr as usize;
                        let limit = start.checked_add(ph.p_memsz as usize)?;
                        (ph.p_type == PT_LOAD
                            && (ph.p_flags & PF_W != 0 || textrel_page_size != 0)
                            && start <= offset
                            && end <= limit)
                            .then_some((start..limit, ph.p_flags))
                    })
                    .unwrap_or_else(|| fail(b"RELR target outside writable load segment"));
            }
            let slot = base.wrapping_add(offset) as *mut usize;
            let write = || slot.write_unaligned(slot.read_unaligned().wrapping_add(base));
            if flags & PF_W != 0 {
                write();
            } else {
                with_text_write(base, phdrs, slot as usize, word, textrel_page_size, write);
            }
        };
        let mut next = None;
        for index in 0..self.size / word {
            let entry = table.add(index).read_unaligned();
            if entry & 1 == 0 {
                relocate(entry);
                next = entry.checked_add(word);
            } else {
                let Some(start) = next else {
                    fail(b"RELR bitmap without valid base");
                };
                let Some(end) = start.checked_add(63 * word) else {
                    fail(b"invalid RELR bitmap");
                };
                let mut bits = entry >> 1;
                while bits != 0 {
                    relocate(start + bits.trailing_zeros() as usize * word);
                    bits &= bits - 1;
                }
                next = Some(end);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Stage 0: Self-relocation of ld-frankenlibc itself
// ---------------------------------------------------------------------------

unsafe fn self_relocate(at_base: usize) -> *const Elf64Dyn {
    if at_base == 0 {
        return core::ptr::null();
    }
    let ehdr = &*(at_base as *const Elf64Ehdr);
    if ehdr.e_ident[0] != EI_MAG0
        || ehdr.e_ident[1] != b'E'
        || ehdr.e_ident[2] != b'L'
        || ehdr.e_ident[3] != b'F'
    {
        return core::ptr::null();
    }
    let phdrs = (at_base + ehdr.e_phoff as usize) as *const Elf64Phdr;
    let mut dyn_ptr: *const Elf64Dyn = core::ptr::null();
    let mut i = 0usize;
    while i < ehdr.e_phnum as usize {
        let ph = *phdrs.add(i);
        if ph.p_type == PT_DYNAMIC {
            dyn_ptr = (at_base + ph.p_vaddr as usize) as *const Elf64Dyn;
            break;
        }
        i += 1;
    }
    if dyn_ptr.is_null() {
        return core::ptr::null();
    }
    let mut rela: *const Elf64Rela = core::ptr::null();
    let mut relasz = 0usize;
    let mut relr = RelrTable::default();
    let mut p = dyn_ptr;
    loop {
        let d = *p;
        if d.d_tag == DT_NULL {
            break;
        }
        let val = d.d_val as usize;
        match d.d_tag {
            DT_RELA => rela = (at_base + val) as *const Elf64Rela,
            DT_RELASZ => relasz = val,
            DT_RELR => relr.offset = Some(val),
            DT_RELRSZ => relr.size = val,
            DT_RELRENT => relr.entry_size = val,
            _ => {}
        }
        p = p.add(1);
    }
    relr.apply(
        at_base,
        core::slice::from_raw_parts(phdrs, ehdr.e_phnum as usize),
        0,
    );
    if rela.is_null() {
        return dyn_ptr;
    }
    let count = relasz / core::mem::size_of::<Elf64Rela>();
    let mut r = 0usize;
    while r < count {
        let ent = *rela.add(r);
        let rtype = (ent.r_info & 0xffff_ffff) as u32;
        if rtype == arch_reloc::R_RELATIVE {
            let target = (at_base + ent.r_offset as usize) as *mut usize;
            *target = (at_base as isize).wrapping_add(ent.r_addend as isize) as usize;
        }
        r += 1;
    }
    dyn_ptr
}

// ---------------------------------------------------------------------------
// ELF symbol lookup (O(1) DT_GNU_HASH + DT_HASH)
// ---------------------------------------------------------------------------

fn gnu_hash(name: &[u8]) -> u32 {
    let mut h: u32 = 5381;
    let mut i = 0;
    while i < name.len() {
        h = h.wrapping_mul(33).wrapping_add(name[i] as u32);
        i += 1;
    }
    h
}

fn sysv_hash(name: &[u8]) -> u32 {
    let mut h: u32 = 0;
    let mut i = 0;
    while i < name.len() {
        h = (h << 4).wrapping_add(name[i] as u32);
        let g = h & 0xf000_0000;
        if g != 0 {
            h ^= g >> 24;
        }
        h &= !g;
        i += 1;
    }
    h
}

unsafe fn lookup_in_obj_raw(
    obj: &LoadedObj,
    name: &[u8],
    request: Option<versions::Request>,
) -> Option<Elf64Sym> {
    if obj.symtab.is_null() || obj.strtab.is_null() {
        return None;
    }
    let mut fallback = None;
    let mut ambiguous = false;
    let mut candidate = |idx: usize| -> Option<Elf64Sym> {
        let sym = *obj.symtab.add(idx);
        if sym.st_shndx == SHN_UNDEF
            || sym.st_info >> 4 == STB_LOCAL
            || matches!(sym.st_other & 0x3, STV_INTERNAL | STV_HIDDEN)
            || !cstr_eq_bytes(obj.strtab.add(sym.st_name as usize), name)
        {
            return None;
        }
        match obj.versions.match_symbol(idx, request) {
            versions::VersionMatch::Exact => Some(sym),
            versions::VersionMatch::Fallback => {
                ambiguous |= fallback.is_some();
                fallback = Some(sym);
                None
            }
            versions::VersionMatch::Reject => None,
        }
    };
    if !obj.gnu_hash.is_null() {
        let nbuckets = *obj.gnu_hash as usize;
        let symoffset = *obj.gnu_hash.add(1) as usize;
        let bloom_size = *obj.gnu_hash.add(2) as usize;
        let bloom_shift = *obj.gnu_hash.add(3);
        if nbuckets != 0 {
            let h = gnu_hash(name);
            if bloom_size != 0 {
                let bloom = (obj.gnu_hash as *const u8).add(16) as *const u64;
                let h64 = h as u64;
                let word = bloom.add(((h as usize) / 64) % bloom_size).read_unaligned();
                let mask = (1u64 << (h64 & 63)) | (1u64 << ((h64 >> (bloom_shift & 63)) & 63));
                if word & mask != mask {
                    return None;
                }
            }
            let buckets = (obj.gnu_hash as *const u8).add(16 + bloom_size * 8) as *const u32;
            let chains = buckets.add(nbuckets);
            let mut idx = *buckets.add((h as usize) % nbuckets) as usize;
            if idx == 0 || idx < symoffset {
                return None;
            }
            loop {
                let chain = *chains.add(idx - symoffset);
                if (chain | 1) == (h | 1)
                    && let Some(sym) = candidate(idx)
                {
                    return Some(sym);
                }
                if chain & 1 != 0 {
                    break;
                }
                idx += 1;
            }
        }
    } else if !obj.sysv_hash.is_null() {
        let nbucket = *obj.sysv_hash as usize;
        let nchain = *obj.sysv_hash.add(1) as usize;
        if nbucket != 0 && nchain != 0 {
            let buckets = obj.sysv_hash.add(2);
            let chains = buckets.add(nbucket);
            let mut idx = *buckets.add((sysv_hash(name) as usize) % nbucket) as usize;
            for _ in 0..nchain {
                if idx == 0 || idx >= nchain {
                    break;
                }
                if let Some(sym) = candidate(idx) {
                    return Some(sym);
                }
                idx = *chains.add(idx) as usize;
            }
        }
    }
    if ambiguous { None } else { fallback }
}

unsafe fn lookup_global_with_obj(
    objs: &[LoadedObj],
    count: usize,
    name: &[u8],
    skip_main: bool,
    request: Option<versions::Request>,
) -> Option<(usize, Elf64Sym)> {
    let mut i = 0;
    while i < count {
        if objs[i].active && !(skip_main && objs[i].is_main) {
            if let Some(sym) = lookup_in_obj_raw(&objs[i], name, request) {
                // Runtime scope order decides between matching definitions,
                // including weak ones. Searching past a weak match for a strong
                // definition is the legacy LD_DYNAMIC_WEAK policy, not the
                // default GNU/Linux binding behavior.
                return Some((i, sym));
            }
        }
        i += 1;
    }
    None
}

impl Elf64Sym {
    fn binds_locally(&self) -> bool {
        // Protected definitions remain exported, but references made by their
        // defining object must use that object's own storage or function.
        self.st_shndx != SHN_UNDEF
            && (self.st_info >> 4 == STB_LOCAL
                || matches!(
                    self.st_other & 0x3,
                    STV_INTERNAL | STV_HIDDEN | STV_PROTECTED
                ))
    }

    fn address(&self, base: usize) -> usize {
        if self.st_shndx == SHN_ABS {
            self.st_value as usize
        } else {
            base.wrapping_add(self.st_value as usize)
        }
    }
}

// ---------------------------------------------------------------------------
// Path resolution & DSO mapping
// ---------------------------------------------------------------------------

/// Storage for one accepted pathname. Keep the paths used to open DSOs (including
/// symlinks) so each object's dynamic strings expand against its own directory.
#[derive(Clone, Copy)]
struct SearchPath {
    bytes: [u8; MAX_PATH_BUF],
    len: usize,
}

/// One bounded snapshot of ldconfig's cache for the complete startup operation.
/// Read into private anonymous memory instead of mapping the file: an in-place
/// truncation cannot SIGBUS the loader, and rename-based updates stay coherent.
struct SystemCache {
    address: *mut u8,
    len: usize,
}

impl SystemCache {
    unsafe fn load() -> Option<Self> {
        // SAFETY: this is a static, terminated administrator-owned pathname.
        let fd = unsafe { sys_openat(c"/etc/ld.so.cache".as_ptr().cast()) };
        if fd < 0 {
            return None;
        }
        // SAFETY: the descriptor remains exclusively owned until the read is
        // complete. Always close it, including malformed/unreadable snapshots.
        let result = unsafe { Self::read(fd) };
        unsafe { sys_close(fd) };
        result
    }

    unsafe fn read(fd: isize) -> Option<Self> {
        // Both supported Linux ABIs use SEEK_END=2 and SEEK_SET=0. A cache must
        // be seekable; never allocate from an unbounded or negative file size.
        let length = unsafe { syscall3(sysnr::LSEEK, fd as usize, 0, 2) };
        if length <= 0 || length as usize > cache::MAX_BYTES {
            return None;
        }
        if unsafe { syscall3(sysnr::LSEEK, fd as usize, 0, 0) } != 0 {
            return None;
        }
        let len = length as usize;
        // SAFETY: the anonymous mapping is owned by the returned guard, whose
        // Drop releases it on every read/parse failure and after startup ends.
        let mapping = unsafe {
            sys_mmap(
                0,
                len,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if mapping < 0 {
            return None;
        }
        let snapshot = Self {
            address: mapping as *mut u8,
            len,
        };
        let mut read = 0usize;
        while read < len {
            // SAFETY: only the still-uninitialized tail of our owned mapping
            // is writable. EINTR does not advance the descriptor or destination.
            let count = unsafe {
                syscall3(
                    sysnr::READ,
                    fd as usize,
                    snapshot.address.add(read) as usize,
                    len - read,
                )
            };
            if count == -4 {
                // EINTR
                continue;
            }
            if count <= 0 || count as usize > len - read {
                return None;
            }
            read += count as usize;
        }
        if cache::Cache::parse(snapshot.bytes()).is_none() {
            return None;
        }
        // SAFETY: no mutable alias escapes construction. Keeping this snapshot
        // read-only also prevents later loader work from accidentally editing it.
        if unsafe { sys_mprotect(snapshot.address as usize, len, PROT_READ) } != 0 {
            return None;
        }
        Some(snapshot)
    }

    fn bytes(&self) -> &[u8] {
        // SAFETY: construction fully initialized this owned mapping, and the
        // borrowed slice cannot outlive the guard which unmaps it.
        unsafe { core::slice::from_raw_parts(self.address, self.len) }
    }
}

impl Drop for SystemCache {
    fn drop(&mut self) {
        // SAFETY: this mapping is exclusive and all borrowed cache paths have
        // been copied into SearchPath before the startup search state is dropped.
        unsafe { syscall3(sysnr::MUNMAP, self.address as usize, self.len, 0) };
    }
}

unsafe fn dir_exists(path_nul: &[u8]) -> bool {
    let fd = syscall4(
        sysnr::OPENAT,
        AT_FDCWD as usize,
        path_nul.as_ptr() as usize,
        O_RDONLY | O_CLOEXEC | O_DIRECTORY,
        0,
    );
    if fd >= 0 {
        sys_close(fd);
        true
    } else {
        false
    }
}

unsafe fn library_token() -> &'static [u8] {
    #[cfg(target_arch = "x86_64")]
    {
        if dir_exists(b"/lib/x86_64-linux-gnu\0") || dir_exists(b"/usr/lib/x86_64-linux-gnu\0") {
            b"lib/x86_64-linux-gnu"
        } else {
            b"lib64"
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if dir_exists(b"/lib/aarch64-linux-gnu\0") || dir_exists(b"/usr/lib/aarch64-linux-gnu\0") {
            b"lib/aarch64-linux-gnu"
        } else {
            b"lib"
        }
    }
}

fn strip_token<'a>(input: &'a [u8], braced: &[u8], bare: &[u8]) -> Option<&'a [u8]> {
    input.strip_prefix(braced).or_else(|| {
        let rest = input.strip_prefix(bare)?;
        (!rest
            .first()
            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_'))
        .then_some(rest)
    })
}

impl SearchPath {
    fn origin(&self) -> Option<&[u8]> {
        let path = &self.bytes[..self.len];
        if path.is_empty() {
            return None;
        }
        Some(match path.iter().rposition(|&b| b == b'/') {
            Some(0) => b"/",
            Some(index) => &path[..index],
            None => b".",
        })
    }

    fn append(&mut self, part: &[u8]) -> Option<()> {
        let end = self.len.checked_add(part.len())?;
        if end >= self.bytes.len() {
            return None;
        }
        self.bytes[self.len..end].copy_from_slice(part);
        self.len = end;
        Some(())
    }

    fn expand(
        &mut self,
        mut input: &[u8],
        origin: Option<&[u8]>,
        lib_token: &[u8],
        platform: Option<&[u8]>,
    ) -> Option<()> {
        self.len = 0;
        while let Some(pos) = input.iter().position(|&c| c == b'$') {
            self.append(&input[..pos])?;
            input = &input[pos + 1..];
            if let Some(rest) = strip_token(input, b"{ORIGIN}", b"ORIGIN") {
                self.append(origin?)?;
                input = rest;
            } else if let Some(rest) = strip_token(input, b"{LIB}", b"LIB") {
                self.append(lib_token)?;
                input = rest;
            } else if let Some(rest) = strip_token(input, b"{PLATFORM}", b"PLATFORM") {
                self.append(platform?)?;
                input = rest;
            } else {
                self.append(b"$")?;
            }
        }
        self.append(input)
    }

    unsafe fn open(&mut self) -> Option<isize> {
        if self.len == 0 {
            return None;
        }
        self.bytes[self.len] = 0;
        let fd = sys_openat(self.bytes.as_ptr());
        (fd >= 0).then_some(fd)
    }

    unsafe fn search(
        &mut self,
        list: &[u8],
        soname: &[u8],
        origin: Option<&[u8]>,
        environment: bool,
        search: &StartupSearch<'_>,
    ) -> Option<isize> {
        if list.is_empty() {
            return None;
        }
        for dir in list.split(|&c| c == b':' || (environment && c == b';')) {
            if self
                .expand(dir, origin, search.lib_token, search.platform)
                .is_none()
                || (search.secure && !self.bytes[..self.len].starts_with(b"/"))
            {
                continue;
            }
            if self.len != 0 && self.bytes[self.len - 1] != b'/' && self.append(b"/").is_none() {
                continue;
            }
            // Try the best usable variant and then this directory's baseline
            // before advancing to the next RPATH, environment or RUNPATH entry.
            let prefix = self.len;
            for level in search.capabilities.names() {
                if self.append(b"glibc-hwcaps/").is_some()
                    && self.append(level.as_bytes()).is_some()
                    && self.append(b"/").is_some()
                    && self.append(soname).is_some()
                    && let Some(fd) = self.open()
                {
                    return Some(fd);
                }
                self.len = prefix;
            }
            if self.append(soname).is_some()
                && let Some(fd) = self.open()
            {
                return Some(fd);
            }
        }
        None
    }
}

// st_dev and st_ino are the first two 64-bit fields in both supported Linux
// kernel fstat ABIs. Reserve space for the entire kernel stat structure.
unsafe fn file_identity(fd: isize) -> Option<(u64, u64)> {
    let mut stat = [0u64; 32];
    (syscall3(sysnr::FSTAT, fd as usize, stat.as_mut_ptr() as usize, 0) == 0)
        .then(|| (stat[0], stat[1]))
}

unsafe fn open_needed(
    soname: &[u8],
    objs: &[LoadedObj],
    paths: &[SearchPath],
    requester: usize,
    search: &StartupSearch<'_>,
    path: &mut SearchPath,
) -> Option<isize> {
    let origin = |index: usize| {
        if search.secure {
            None
        } else {
            paths[index].origin()
        }
    };
    // Expand the dependency itself before deciding whether it needs a search.
    // With a slash the expanded path is authoritative, even when open fails.
    let mut name = SearchPath {
        bytes: [0; MAX_PATH_BUF],
        len: 0,
    };
    name.expand(soname, origin(requester), search.lib_token, search.platform)?;
    let name = &name.bytes[..name.len];
    if name.contains(&b'/') {
        if search.secure && !name.starts_with(b"/") {
            return None;
        }
        path.len = 0;
        path.append(name)?;
        return path.open();
    }
    if name.is_empty() {
        return None;
    }
    let runpath = objs[requester].dynamic_string(objs[requester].runpath_off);
    if runpath.is_none() {
        let mut owner = requester;
        loop {
            let obj = &objs[owner];
            if obj.runpath_off == usize::MAX
                && let Some(list) = obj.dynamic_string(obj.rpath_off)
                && let Some(fd) = path.search(list, name, origin(owner), false, search)
            {
                return Some(fd);
            }
            if owner == 0 {
                break;
            }
            owner = objs[owner].parent;
        }
    }
    if !search.secure
        && let Some(fd) = path.search(search.library_path, name, origin(0), true, search)
    {
        return Some(fd);
    }
    if let Some(list) = runpath
        && let Some(fd) = path.search(list, name, origin(requester), false, search)
    {
        return Some(fd);
    }
    if let Some(snapshot) = &search.cache
        && let Some(cache) = cache::Cache::parse(snapshot.bytes())
        && let Some(fd) = cache.find(
            name,
            search.capabilities,
            objs[requester].no_default_lib,
            |entry| {
                // Cache entries are complete absolute filenames, not directories.
                // A stale entry must not prevent trying another eligible candidate.
                path.len = 0;
                path.append(entry)?;
                // SAFETY: SearchPath appends a terminator before opening; the
                // selected entry passed bounded string and native-ABI validation.
                unsafe { path.open() }
            },
        )
    {
        return Some(fd);
    }
    if objs[requester].no_default_lib {
        return None;
    }
    for directory in cache::DEFAULT_DIRECTORIES {
        if let Some(fd) = path.search(directory, name, None, false, search) {
            return Some(fd);
        }
    }
    None
}

struct StartupSearch<'a> {
    interpreter: &'a LoadedObj,
    interpreter_path: &'a [u8],
    library_path: &'a [u8],
    lib_token: &'static [u8],
    platform: Option<&'a [u8]>,
    page_size: usize,
    secure: bool,
    capabilities: hwcaps::Capabilities,
    cache: Option<SystemCache>,
}

/// Reject ordinary invalid preload inputs before the fatal DSO mapper, then
/// rewind the same descriptor. Malformed load segments remain mapper errors.
unsafe fn check_preload_header(fd: isize) -> Result<(), &'static [u8]> {
    let mut storage = [0u64; 512];
    let bytes = core::slice::from_raw_parts_mut(
        storage.as_mut_ptr().cast::<u8>(),
        core::mem::size_of_val(&storage),
    );
    let header_size = core::mem::size_of::<Elf64Ehdr>();
    if !sys_read_all(fd, bytes.as_mut_ptr(), header_size) {
        return Err(b"short ELF header");
    }
    let header = *(bytes.as_ptr().cast::<Elf64Ehdr>());
    let machine = if cfg!(target_arch = "x86_64") {
        62
    } else {
        183
    };
    if &header.e_ident[..4] != b"\x7fELF"
        || header.e_ident[4] != 2 // ELFCLASS64
        || header.e_ident[5] != 1 // ELFDATA2LSB
        || header.e_ident[6] != 1
        || header.e_version != 1
        || header.e_machine != machine
        || header.e_type != 3 // ET_DYN
        || header.e_ehsize as usize != header_size
    {
        return Err(b"incompatible ELF header");
    }
    let phoff = header.e_phoff as usize;
    let ph_end = phoff
        .checked_add(usize::from(header.e_phnum) * usize::from(header.e_phentsize))
        .filter(|&end| {
            phoff >= header_size
                && phoff.is_multiple_of(core::mem::align_of::<Elf64Phdr>())
                && end <= bytes.len()
        });
    let Some(ph_end) = ph_end else {
        return Err(b"invalid ELF program headers");
    };
    if header.e_phnum == 0
        || header.e_phentsize as usize != core::mem::size_of::<Elf64Phdr>()
        || !sys_read_all(
            fd,
            bytes.as_mut_ptr().add(header_size),
            ph_end - header_size,
        )
    {
        return Err(b"invalid ELF program headers");
    }
    if syscall3(sysnr::LSEEK, fd as usize, 0, 0) != 0 {
        return Err(b"cannot rewind shared object");
    }
    Ok(())
}

/// Insert one startup object using the same search and identity rules for
/// preload roots and DT_NEEDED edges. Only preload admission errors recover.
unsafe fn load_startup_object(
    name: &[u8],
    objects: &mut StartupVec<LoadedObj>,
    paths: &mut StartupVec<SearchPath>,
    requester: usize,
    search: &StartupSearch<'_>,
    preload: bool,
) -> Result<usize, &'static [u8]> {
    let interpreter = search.interpreter;
    let basename = search
        .interpreter_path
        .rsplit(|&b| b == b'/')
        .next()
        .unwrap_or_default();
    let needs_interpreter = interpreter.active
        && !name.is_empty()
        && (name == search.interpreter_path
            || name == basename
            || is_platform_interpreter_alias(name)
            || (!name.contains(&b'/') && interpreter.matches_name(name)));
    if let Some(index) = (1..objects.len()).find(|&index| {
        (needs_interpreter && objects[index].base == interpreter.base)
            || (!name.contains(&b'/') && !name.contains(&b'$') && objects[index].matches_name(name))
    }) {
        return Ok(index);
    }
    if needs_interpreter {
        let index = objects.len();
        let mut object = *interpreter;
        object.set_name(name);
        objects.push(object);
        paths.push(SearchPath {
            bytes: [0; MAX_PATH_BUF],
            len: 0,
        });
        return Ok(index);
    }
    let mut path = SearchPath {
        bytes: [0; MAX_PATH_BUF],
        len: 0,
    };
    let Some(fd) = open_needed(name, objects, paths, requester, search, &mut path) else {
        return Err(b"cannot open shared object");
    };
    let identity = file_identity(fd);
    if let Some(index) = objects
        .iter()
        .position(|obj| identity.is_some() && obj.identity == identity)
    {
        sys_close(fd);
        return Ok(index);
    }
    if preload && let Err(error) = check_preload_header(fd) {
        sys_close(fd);
        return Err(error);
    }
    let (mut mapped, _) = map_object_from_fd(fd, search.page_size, name, false);
    sys_close(fd);
    mapped.parent = requester;
    mapped.identity = identity;
    let index = objects.len();
    objects.push(mapped);
    paths.push(path);
    Ok(index)
}

// The kernel has already mapped and bootstrapped PT_INTERP. When a DSO links
// against its exports, add those symbols at the ordinary DT_NEEDED position
// without mapping a second interpreter or replaying its relocations.
unsafe fn interpreter_scope(base: usize, mut dynamic: *const Elf64Dyn) -> LoadedObj {
    let mut obj = LoadedObj::empty();
    if dynamic.is_null() {
        return obj;
    }
    obj.active = true;
    obj.base = base;
    let mut version_tags = versions::Tags::default();
    while (*dynamic).d_tag != DT_NULL {
        let entry = *dynamic;
        let value = entry.d_val as usize;
        version_tags.read(entry.d_tag, value);
        match entry.d_tag {
            DT_SYMTAB => obj.symtab = base.wrapping_add(value) as *const Elf64Sym,
            DT_STRTAB => obj.strtab = base.wrapping_add(value) as *const u8,
            DT_GNU_HASH => obj.gnu_hash = base.wrapping_add(value) as *const u32,
            DT_HASH => obj.sysv_hash = base.wrapping_add(value) as *const u32,
            DT_SONAME => obj.soname_off = value,
            _ => {}
        }
        dynamic = dynamic.add(1);
    }
    if base != 0 {
        let ehdr = *(base as *const Elf64Ehdr);
        let phoff = ehdr.e_phoff as usize;
        if ehdr.e_ident[0] == EI_MAG0
            && ehdr.e_ident[1] == b'E'
            && ehdr.e_ident[2] == b'L'
            && ehdr.e_ident[3] == b'F'
            && ehdr.e_phentsize as usize == core::mem::size_of::<Elf64Phdr>()
            && ehdr.e_phnum != 0
            && phoff >= core::mem::size_of::<Elf64Ehdr>()
            && phoff.is_multiple_of(core::mem::align_of::<Elf64Phdr>())
        {
            let phdr_ptr = base.wrapping_add(phoff) as *const Elf64Phdr;
            let phnum = ehdr.e_phnum as usize;
            obj.phdr = phdr_ptr;
            obj.phnum = phnum;
            let phdrs = core::slice::from_raw_parts(phdr_ptr, phnum);
            obj.versions = versions::Versions::load(base, phdrs, obj.strtab, version_tags);
        }
    }
    obj
}

unsafe fn map_object_from_fd(
    fd: isize,
    page_size: usize,
    name: &[u8],
    is_main: bool,
) -> (LoadedObj, usize) {
    let file_size = syscall3(sysnr::LSEEK, fd as usize, 0, 2);
    if file_size < 0 || syscall3(sysnr::LSEEK, fd as usize, 0, 0) != 0 {
        fail(b"cannot determine ELF file size");
    }
    // The program header slice must remain aligned even in unoptimized builds.
    let mut storage = [0u64; 512];
    let hdr_buf = core::slice::from_raw_parts_mut(
        storage.as_mut_ptr().cast::<u8>(),
        core::mem::size_of_val(&storage),
    );
    if !sys_read_all(fd, hdr_buf.as_mut_ptr(), core::mem::size_of::<Elf64Ehdr>()) {
        fail(b"short ELF header read");
    }
    let ehdr = *(hdr_buf.as_ptr() as *const Elf64Ehdr);
    #[cfg(target_arch = "x86_64")]
    const MACHINE: u16 = 62;
    #[cfg(target_arch = "aarch64")]
    const MACHINE: u16 = 183;
    if ehdr.e_ident[..7] != *b"\x7fELF\x02\x01\x01"
        || ehdr.e_machine != MACHINE
        || ehdr.e_version != 1
        || ehdr.e_ehsize as usize != core::mem::size_of::<Elf64Ehdr>()
        || !(ehdr.e_type == 3 || (is_main && ehdr.e_type == 2))
    {
        fail(b"unsupported ELF image");
    }
    let phoff = ehdr.e_phoff as usize;
    let ph_end = phoff
        .checked_add(usize::from(ehdr.e_phnum) * usize::from(ehdr.e_phentsize))
        .filter(|_| phoff.is_multiple_of(core::mem::align_of::<Elf64Phdr>()))
        .unwrap_or_else(|| fail(b"invalid phdr offset"));
    if ehdr.e_phnum == 0
        || phoff < core::mem::size_of::<Elf64Ehdr>()
        || ph_end > hdr_buf.len()
        || ph_end > file_size as usize
        || ehdr.e_phentsize as usize != core::mem::size_of::<Elf64Phdr>()
    {
        fail(b"unsupported phdr table size");
    }
    let already = core::mem::size_of::<Elf64Ehdr>();
    if ph_end > already && !sys_read_all(fd, hdr_buf.as_mut_ptr().add(already), ph_end - already) {
        fail(b"short ELF phdr read");
    }

    let phdrs = hdr_buf.as_ptr().add(ehdr.e_phoff as usize) as *const Elf64Phdr;
    let phnum = ehdr.e_phnum as usize;

    let mut min_vaddr = usize::MAX;
    let mut max_vaddr = 0usize;
    let mut load_align = page_size;
    let mut i = 0;
    while i < phnum {
        let ph = *phdrs.add(i);
        if ph.p_type == PT_LOAD && ph.p_memsz > 0 {
            let alignment = (ph.p_align as usize).max(1);
            if !alignment.is_power_of_two()
                || ph.p_vaddr % alignment as u64 != ph.p_offset % alignment as u64
                || ph.p_vaddr % page_size as u64 != ph.p_offset % page_size as u64
                || ph.p_filesz > ph.p_memsz
                || ph
                    .p_offset
                    .checked_add(ph.p_filesz)
                    .is_none_or(|end| end > file_size as u64)
            {
                fail(b"invalid PT_LOAD geometry");
            }
            load_align = load_align.max(alignment);
            let lo = align_down(ph.p_vaddr as usize, page_size);
            let hi = (ph.p_vaddr as usize)
                .checked_add(ph.p_memsz as usize)
                .and_then(|end| end.checked_add(page_size - 1))
                .map(|end| align_down(end, page_size))
                .unwrap_or_else(|| fail(b"PT_LOAD range overflow"));
            if lo < min_vaddr {
                min_vaddr = lo;
            }
            if hi > max_vaddr {
                max_vaddr = hi;
            }
        }
        i += 1;
    }
    if min_vaddr >= max_vaddr {
        fail(b"DSO has no PT_LOAD segments");
    }
    if is_main
        && (ehdr.e_entry == 0
            || !(0..phnum).any(|index| {
                let ph = unsafe { *phdrs.add(index) };
                ph.p_type == PT_LOAD
                    && ph.p_flags & PF_X != 0
                    && ehdr
                        .e_entry
                        .checked_sub(ph.p_vaddr)
                        .is_some_and(|offset| offset < ph.p_memsz)
            }))
    {
        fail(b"program entry is outside executable load segments");
    }

    let span = max_vaddr - min_vaddr;
    // p_align constrains the load bias, even when only one segment contains
    // over-aligned data. Reserve slack, then trim to the selected image span.
    let fixed = ehdr.e_type == 2;
    let reserve_len = if fixed {
        span
    } else {
        span.checked_add(load_align - page_size)
            .unwrap_or_else(|| fail(b"DSO reservation overflow"))
    };
    let res = sys_mmap(
        if fixed { min_vaddr } else { 0 },
        reserve_len,
        PROT_NONE,
        MAP_PRIVATE | MAP_ANONYMOUS | if fixed { MAP_FIXED_NOREPLACE } else { 0 },
        -1,
        0,
    );
    if res < 0 {
        fail(b"mmap reservation failed");
    }
    let reservation = res as usize;
    // Older kernels may ignore MAP_FIXED_NOREPLACE. Never overwrite an
    // existing mapping if they returned a different address for ET_EXEC.
    if fixed && reservation != min_vaddr {
        syscall3(sysnr::MUNMAP, reservation, reserve_len, 0);
        fail(b"cannot reserve fixed executable address");
    }
    let prefix = if fixed {
        0
    } else {
        min_vaddr.wrapping_sub(reservation) & (load_align - 1)
    };
    let start = reservation + prefix;
    let suffix = reserve_len - prefix - span;
    if prefix > 0 {
        syscall3(sysnr::MUNMAP, reservation, prefix, 0);
    }
    if suffix > 0 {
        syscall3(sysnr::MUNMAP, start + span, suffix, 0);
    }
    let base = start.wrapping_sub(min_vaddr);

    let mut obj = LoadedObj::empty();
    obj.active = true;
    obj.is_main = is_main;
    obj.base = base;
    if !is_main {
        obj.set_name(name);
    }

    let mut idx = 0;
    while idx < phnum {
        let ph = *phdrs.add(idx);
        match ph.p_type {
            PT_LOAD if ph.p_memsz > 0 => {
                let seg_page = align_down(ph.p_vaddr as usize, page_size);
                let off_page = align_down(ph.p_offset as usize, page_size);
                let delta = (ph.p_vaddr as usize) - seg_page;
                let file_map_len = if ph.p_filesz == 0 {
                    0
                } else {
                    align_up((ph.p_filesz as usize) + delta, page_size)
                };
                let mem_map_len = align_up((ph.p_memsz as usize) + delta, page_size);
                let prot = pf_to_prot(ph.p_flags);
                if file_map_len > 0 {
                    let mapped = sys_mmap(
                        base + seg_page,
                        file_map_len,
                        prot,
                        MAP_PRIVATE | MAP_FIXED,
                        fd,
                        off_page,
                    );
                    if mapped < 0 {
                        fail(b"mmap PT_LOAD failed");
                    }
                }
                if ph.p_memsz > ph.p_filesz {
                    let bss_start = base + (ph.p_vaddr as usize) + (ph.p_filesz as usize);
                    let file_end = base + seg_page + file_map_len;
                    let mem_end = base + (ph.p_vaddr as usize) + (ph.p_memsz as usize);
                    let tail_end = if mem_end < file_end {
                        mem_end
                    } else {
                        file_end
                    };
                    if tail_end > bss_start {
                        // Only the final file-backed page needs explicit zeroing.
                        // Honor the segment's final permissions before any code runs.
                        let tail_page = align_down(bss_start, page_size);
                        if prot & PROT_WRITE == 0
                            && sys_mprotect(tail_page, page_size, PROT_READ | PROT_WRITE) != 0
                        {
                            fail(b"cannot initialize read-only BSS");
                        }
                        mem_zero(bss_start as *mut u8, tail_end - bss_start);
                        if prot & PROT_WRITE == 0 && sys_mprotect(tail_page, page_size, prot) != 0 {
                            fail(b"cannot restore BSS permissions");
                        }
                    }
                    if mem_map_len > file_map_len {
                        let extra = sys_mmap(
                            base + seg_page + file_map_len,
                            mem_map_len - file_map_len,
                            prot,
                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                            -1,
                            0,
                        );
                        if extra < 0 {
                            fail(b"mmap BSS pages failed");
                        }
                    }
                }
            }
            PT_DYNAMIC => {
                obj.dyn_ptr = (base + ph.p_vaddr as usize) as *const Elf64Dyn;
            }
            PT_GNU_RELRO => {
                obj.relro_start = base + ph.p_vaddr as usize;
                obj.relro_len = ph.p_memsz as usize;
            }
            PT_TLS => {
                obj.tls_vaddr = base + ph.p_vaddr as usize;
                obj.tls_p_vaddr = ph.p_vaddr as usize;
                obj.tls_filesz = ph.p_filesz as usize;
                obj.tls_memsz = ph.p_memsz as usize;
                obj.tls_align = if ph.p_align > 1 {
                    ph.p_align as usize
                } else {
                    1
                };
            }
            _ => {}
        }
        idx += 1;
    }

    let headers = core::slice::from_raw_parts(phdrs, phnum);
    obj.phdr = debug_map::retained_phdrs(fd, base, phoff, ph_end, headers);
    obj.phnum = phnum;
    obj.parse_dynamic(headers, page_size);
    (obj, base.wrapping_add(ehdr.e_entry as usize))
}

// ---------------------------------------------------------------------------
// Static TLS + TCB setup
// ---------------------------------------------------------------------------

unsafe fn setup_initial_tls(
    objs: &mut [LoadedObj],
    count: usize,
    at_random: usize,
    page_size: usize,
) -> usize {
    #[cfg(target_arch = "x86_64")]
    {
        // Variant II (x86_64): static TLS modules sit BELOW the TCB (%fs:0).
        // Module 0 (main executable) sits closest to %fs:0, followed downward
        // by loaded DSOs in load order (matching glibc ld.so and pthread_abi.rs).
        let mut cursor = 0usize;
        let mut max_align = 64usize;
        let mut next_modid = 1usize;
        let mut i = 0;
        while i < count {
            if objs[i].active && objs[i].tls_memsz > 0 {
                let a = if objs[i].tls_align > 1 {
                    objs[i].tls_align
                } else {
                    1
                };
                if a > max_align {
                    max_align = a;
                }
                let p_mod = objs[i].tls_p_vaddr & (a - 1);
                cursor = align_up(cursor + objs[i].tls_memsz + p_mod, a) - p_mod;
                objs[i].tls_modid = next_modid;
                objs[i].tls_tp_offset = -(cursor as isize);
                next_modid += 1;
            }
            i += 1;
        }
        let tls_total = align_up(cursor + STATIC_TLS_SURPLUS, max_align);
        let tcb_bytes = 256usize; // self(0), dtv(8), stack_guard(0x28), pointer_guard(0x30)
        let dtv_entries = next_modid + 2; // slot 0 = generation, 1..next_modid = static modules
        let dtv_bytes = dtv_entries * 2 * core::mem::size_of::<usize>();
        let alloc_size = align_up(tls_total + tcb_bytes + dtv_bytes + max_align, page_size);
        let mem = sys_mmap(
            0,
            alloc_size,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        );
        if mem < 0 {
            fail(b"mmap TLS/TCB failed");
        }
        let tcb = align_up((mem as usize) + tls_total, max_align);
        let dtv = (tcb + tcb_bytes) as *mut usize;
        *dtv = 1; // generation = 1
        *dtv.add(1) = next_modid - 1; // static module capacity (ThreadDtv header)
        // Publish the module addresses. Their initialization images still await relocation.
        let mut j = 0;
        while j < count {
            if objs[j].active && objs[j].tls_memsz > 0 {
                let block_addr = (tcb as isize + objs[j].tls_tp_offset) as usize;
                let mid = objs[j].tls_modid;
                if mid > 0 && mid < dtv_entries {
                    *dtv.add(mid * 2) = block_addr;
                    *dtv.add(mid * 2 + 1) = 0;
                }
            }
            j += 1;
        }
        // Populate TCB header: self(0), dtv(+8), stack guard(+0x28), pointer guard(+0x30)
        *(tcb as *mut usize) = tcb;
        *((tcb + 8) as *mut usize) = dtv as usize;
        if at_random != 0 {
            let r = at_random as *const u64;
            *((tcb + 0x28) as *mut u64) = core::ptr::read_unaligned(r) & !0xffu64;
            *((tcb + 0x30) as *mut u64) = core::ptr::read_unaligned(r.add(1));
        } else {
            *((tcb + 0x28) as *mut u64) = 0x595a_4b3c_2d1e_0f00u64;
            *((tcb + 0x30) as *mut u64) = 0x6a7b_8c9d_ae1f_2345u64;
        }
        install_thread_pointer(tcb);
        tcb
    }

    #[cfg(target_arch = "aarch64")]
    {
        // Variant I (aarch64): 16-byte TCB at tpidr_el0 (dtv at +0), static TLS modules grow UPWARD.
        let mut cursor = 16usize;
        let mut max_align = 64usize;
        let mut next_modid = 1usize;
        let mut i = 0;
        while i < count {
            if objs[i].active && objs[i].tls_memsz > 0 {
                let a = if objs[i].tls_align > 1 {
                    objs[i].tls_align
                } else {
                    1
                };
                if a > max_align {
                    max_align = a;
                }
                let p_mod = objs[i].tls_p_vaddr & (a - 1);
                let off = cursor + (p_mod.wrapping_sub(cursor) & (a - 1));
                objs[i].tls_modid = next_modid;
                objs[i].tls_tp_offset = off as isize;
                cursor = off + objs[i].tls_memsz;
                next_modid += 1;
            }
            i += 1;
        }
        let dtv_off = align_up(cursor + STATIC_TLS_SURPLUS, 16);
        let dtv_entries = next_modid + 2;
        let dtv_bytes = dtv_entries * 2 * core::mem::size_of::<usize>();
        let alloc_size = align_up(dtv_off + dtv_bytes + max_align + 64, page_size);
        let mem = sys_mmap(
            0,
            alloc_size,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        );
        if mem < 0 {
            fail(b"mmap TLS/TCB failed");
        }
        let tcb = align_up(mem as usize, max_align);
        let dtv = (tcb + dtv_off) as *mut usize;
        *dtv = 1; // generation = 1
        *dtv.add(1) = next_modid - 1; // static module capacity (ThreadDtv header)
        *(tcb as *mut usize) = dtv as usize;
        let mut j = 0;
        while j < count {
            if objs[j].active && objs[j].tls_memsz > 0 {
                let block_addr = (tcb as isize + objs[j].tls_tp_offset) as usize;
                let mid = objs[j].tls_modid;
                if mid > 0 && mid < dtv_entries {
                    *dtv.add(mid * 2) = block_addr;
                    *dtv.add(mid * 2 + 1) = 0;
                }
            }
            j += 1;
        }
        let _ = at_random;
        install_thread_pointer(tcb);
        tcb
    }
}

// ---------------------------------------------------------------------------
// ELF relocations and indirect function selection
// ---------------------------------------------------------------------------

/// Linux/AArch64 passes the kernel hardware capabilities to both forms of
/// indirect resolver. x86-64 resolvers have no parameters.
#[derive(Default)]
struct IfuncArgs {
    #[cfg(target_arch = "aarch64")]
    hwcaps: [u64; 4],
}

impl IfuncArgs {
    unsafe fn invoke(&self, address: usize) -> usize {
        #[cfg(target_arch = "aarch64")]
        {
            let [h1, h2, h3, h4] = self.hwcaps;
            let info = [40u64, h1, h2, h3, h4];
            let resolver: unsafe extern "C" fn(u64, *const u64) -> usize =
                core::mem::transmute(address);
            resolver(h1 | (1 << 62), info.as_ptr())
        }
        #[cfg(target_arch = "x86_64")]
        {
            let resolver: unsafe extern "C" fn() -> usize = core::mem::transmute(address);
            resolver()
        }
    }
}

#[derive(Clone, Copy)]
enum RelocationPhase<'a> {
    RelativeAndTls,
    Symbols,
    Copy,
    Indirect { named: bool, args: &'a IfuncArgs },
}

// The reference in the requesting object may simply be STT_FUNC. It is the
// selected definition (including interposition) that determines whether to call a resolver.
unsafe fn symbolic_definition(
    objs: &[LoadedObj],
    count: usize,
    obj: &LoadedObj,
    sym_idx: usize,
) -> Option<(usize, Elf64Sym)> {
    if sym_idx == 0 {
        return None;
    }
    let reference = *obj.symtab.add(sym_idx);
    let bind = reference.st_info >> 4;
    let (base, definition) = if reference.binds_locally() {
        (obj.base, reference)
    } else {
        let name_ptr = obj.strtab.add(reference.st_name as usize);
        let name = core::slice::from_raw_parts(name_ptr, cstr_len(name_ptr));
        let request = obj.versions.request(sym_idx);
        let symbolic_hit = if obj.symbolic {
            lookup_in_obj_raw(obj, name, request).filter(|def| def.st_info >> 4 != STB_GNU_UNIQUE)
        } else {
            None
        };
        if let Some(definition) = symbolic_hit {
            (obj.base, definition)
        } else if let Some((index, definition)) =
            lookup_global_with_obj(objs, count, name, false, request)
        {
            (objs[index].base, definition)
        } else if bind == STB_WEAK {
            return None;
        } else {
            sys_write_stderr(b"ld-frankenlibc: unresolved symbol: ");
            sys_write_stderr(name);
            sys_write_stderr(b"\n");
            sys_exit_group(127)
        }
    };
    Some((base, definition))
}

/// Resolve a TLS relocation using the same visibility, version and scope
/// rules as ordinary references. None means an absent WEAK definition, never
/// a lookup error or a same-named non-TLS definition.
unsafe fn tls_definition(
    objs: &[LoadedObj],
    count: usize,
    obj_idx: usize,
    sym_idx: usize,
) -> Option<(usize, isize)> {
    if sym_idx == 0 {
        return Some((obj_idx, 0));
    }
    let obj = &objs[obj_idx];
    if obj.symtab.is_null() || obj.strtab.is_null() {
        fail(b"TLS relocation has no symbol table");
    }
    let reference = *obj.symtab.add(sym_idx);
    if reference.st_info & 0xf != STT_TLS {
        fail(b"TLS relocation has a non-TLS reference");
    }
    let (index, definition) = if reference.binds_locally() {
        (obj_idx, reference)
    } else {
        let name_ptr = obj.strtab.add(reference.st_name as usize);
        let name = core::slice::from_raw_parts(name_ptr, cstr_len(name_ptr));
        let request = obj.versions.request(sym_idx);
        let symbolic_hit = if obj.symbolic {
            lookup_in_obj_raw(obj, name, request).filter(|def| def.st_info >> 4 != STB_GNU_UNIQUE)
        } else {
            None
        };
        if let Some(definition) = symbolic_hit {
            (obj_idx, definition)
        } else if let Some(found) = lookup_global_with_obj(objs, count, name, false, request) {
            found
        } else if reference.st_shndx != SHN_UNDEF {
            (obj_idx, reference)
        } else if reference.st_info >> 4 == STB_WEAK {
            return None;
        } else {
            fail(b"unresolved TLS symbol");
        }
    };
    if definition.st_info & 0xf != STT_TLS {
        fail(b"TLS relocation resolved to a non-TLS symbol");
    }
    if objs[index].tls_modid == 0 {
        fail(b"TLS definition has no static TLS module");
    }
    Some((index, definition.st_value as isize))
}

unsafe fn apply_rela_table(
    objs: &[LoadedObj],
    count: usize,
    obj_idx: usize,
    table: *const Elf64Rela,
    rel_count: usize,
    phase: RelocationPhase<'_>,
) -> bool {
    if table.is_null() || rel_count == 0 {
        return false;
    }
    let obj = &objs[obj_idx];
    let tlsdesc_fn = tlsdesc_static_resolver as *const () as usize;

    let mut deferred = false;
    let mut i = 0;
    while i < rel_count {
        let rel = *table.add(i);
        let rtype = (rel.r_info & 0xffff_ffff) as u32;
        let sym_idx = (rel.r_info >> 32) as usize;
        let target = obj.base.wrapping_add(rel.r_offset as usize);

        // SIZE relocations use metadata from the selected definition, even
        // for IFUNCs. No address calculation or resolver invocation is needed.
        #[cfg(target_arch = "x86_64")]
        if matches!(rtype, arch_reloc::R_SIZE32 | arch_reloc::R_SIZE64) {
            if matches!(phase, RelocationPhase::Symbols) {
                let size = symbolic_definition(objs, count, obj, sym_idx)
                    .map_or(0, |(_, definition)| definition.st_size);
                let value = size.wrapping_add_signed(rel.r_addend);
                if rtype == arch_reloc::R_SIZE32 {
                    obj.write_relocation(target, value as u32);
                } else {
                    obj.write_relocation(target, value);
                }
            }
            i += 1;
            continue;
        }

        if matches!(phase, RelocationPhase::RelativeAndTls) {
            // Phase 0: RELATIVE and the static/dynamic TLS relocation forms.
            if rtype == arch_reloc::R_RELATIVE {
                obj.write_relocation(target, obj.base.wrapping_add_signed(rel.r_addend as isize));
            } else if rtype == arch_reloc::R_DTPMOD64 || rtype == arch_reloc::R_DTPOFF64 {
                let Some((def_idx, sym_val)) = tls_definition(objs, count, obj_idx, sym_idx) else {
                    // GNU leaves both original GOT words untouched for an
                    // absent weak definition, including nonzero stored words.
                    i += 1;
                    continue;
                };
                if rtype == arch_reloc::R_DTPMOD64 {
                    obj.write_relocation(target, objs[def_idx].tls_modid);
                } else {
                    obj.write_relocation(target, sym_val.wrapping_add(rel.r_addend as isize));
                }
            } else if rtype == arch_reloc::R_TPOFF64 || rtype == arch_reloc::R_TLSDESC {
                let definition = tls_definition(objs, count, obj_idx, sym_idx);
                if definition.is_none() && rtype == arch_reloc::R_TLSDESC {
                    obj.write_relocation(
                        target,
                        [
                            tlsdesc_undefined_weak_resolver as *const () as usize,
                            rel.r_addend as usize,
                        ],
                    );
                    i += 1;
                    continue;
                }
                let Some((def_idx, sym_val)) = definition else {
                    // Weak initial-exec references preserve their stored TP
                    // offset. Unlike TLSDESC, no null-address fixup applies.
                    i += 1;
                    continue;
                };
                let tpoff = objs[def_idx]
                    .tls_tp_offset
                    .wrapping_add(sym_val)
                    .wrapping_add(rel.r_addend as isize);
                if rtype == arch_reloc::R_TPOFF64 {
                    obj.write_relocation(target, tpoff);
                } else {
                    obj.write_relocation(target, [tlsdesc_fn, tpoff as usize]);
                }
            }
        } else if matches!(
            phase,
            RelocationPhase::Symbols | RelocationPhase::Indirect { named: true, .. }
        ) && (rtype == arch_reloc::R_GLOB_DAT
            || rtype == arch_reloc::R_JUMP_SLOT
            || rtype == arch_reloc::R_ABS64)
        {
            let (address, ifunc) = match symbolic_definition(objs, count, obj, sym_idx) {
                Some((base, definition)) => (
                    definition.address(base),
                    definition.st_info & 0xf == STT_GNU_IFUNC,
                ),
                None => (0, false),
            };
            let value = match (phase, ifunc) {
                (RelocationPhase::Symbols, true) => {
                    deferred = true;
                    None
                }
                (RelocationPhase::Symbols, false) => Some(address),
                (RelocationPhase::Indirect { args, .. }, true) => Some(args.invoke(address)),
                _ => None,
            };
            if let Some(value) = value {
                let addend = if cfg!(target_arch = "aarch64") || rtype == arch_reloc::R_ABS64 {
                    rel.r_addend as usize
                } else {
                    0
                };
                obj.write_relocation(target, value.wrapping_add(addend));
            }
        } else if matches!(phase, RelocationPhase::Symbols) {
            if rtype != arch_reloc::R_NONE
                && rtype != arch_reloc::R_RELATIVE
                && rtype != arch_reloc::R_DTPMOD64
                && rtype != arch_reloc::R_DTPOFF64
                && rtype != arch_reloc::R_TPOFF64
                && rtype != arch_reloc::R_TLSDESC
                && rtype != arch_reloc::R_COPY
                && rtype != arch_reloc::R_IRELATIVE
            {
                fail(b"unsupported relocation type");
            }
        } else if matches!(phase, RelocationPhase::Copy) && rtype == arch_reloc::R_COPY {
            let sym = *obj.symtab.add(sym_idx);
            let name_ptr = obj.strtab.add(sym.st_name as usize);
            let name = core::slice::from_raw_parts(name_ptr, cstr_len(name_ptr));
            if let Some((idx, definition)) =
                lookup_global_with_obj(objs, count, name, true, obj.versions.request(sym_idx))
            {
                let src_addr = definition.address(objs[idx].base);
                let size = sym.st_size.min(definition.st_size) as usize;
                obj.with_relocation_target(target, size, || {
                    mem_copy(target as *mut u8, src_addr as *const u8, size);
                });
            } else {
                sys_write_stderr(b"ld-frankenlibc: unresolved COPY symbol: ");
                sys_write_stderr(name);
                sys_write_stderr(b"\n");
                sys_exit_group(127)
            }
        } else if let RelocationPhase::Indirect { args, .. } = phase
            && rtype == arch_reloc::R_IRELATIVE
        {
            let resolver_addr = obj.base.wrapping_add(rel.r_addend as usize);
            obj.write_relocation(target, args.invoke(resolver_addr));
        }

        i += 1;
    }
    deferred
}

#[derive(Clone, Copy)]
struct ObjectFinalizers {
    function: usize,
    array: *const usize,
    count: usize,
}

impl ObjectFinalizers {
    const EMPTY: Self = Self {
        function: 0,
        array: core::ptr::null(),
        count: 0,
    };
}

// The loader's stack frame goes away before libc registers the rtld_fini hook.
// Publish the startup objects once, keeping only pointers into their live ELF mappings.
static FINALIZERS: AtomicPtr<ObjectFinalizers> = AtomicPtr::new(core::ptr::null_mut());
static FINALIZER_COUNT: AtomicUsize = AtomicUsize::new(0);

unsafe fn publish_finalizers(objs: &[LoadedObj], order: &[usize]) {
    let slots = startup_array::<ObjectFinalizers>(order.len());
    for (i, &index) in order.iter().enumerate() {
        slots.add(i).write(objs[index].finalizers);
    }
    FINALIZERS.store(slots, Ordering::Relaxed);
    FINALIZER_COUNT.store(order.len(), Ordering::Release);
}

unsafe fn call_finalizer(addr: usize) {
    if addr != 0 && addr != usize::MAX {
        let callback: unsafe extern "C" fn() = core::mem::transmute(addr);
        callback();
    }
}

unsafe extern "C" fn run_finalizers() {
    // Claim the immutable table before calling user code, which can re-enter exit.
    let count = FINALIZER_COUNT.swap(0, Ordering::AcqRel);
    if count == 0 {
        return;
    }
    let slots = FINALIZERS.swap(core::ptr::null_mut(), Ordering::Relaxed);
    for i in (0..count).rev() {
        let obj = *slots.add(i);
        if !obj.array.is_null() {
            for k in (0..obj.count).rev() {
                call_finalizer(*obj.array.add(k));
            }
        }
        call_finalizer(obj.function);
    }
    // No callback or repeated rtld_fini invocation can reclaim this table twice:
    // only the caller that claimed the nonzero count reaches this unmap.
    syscall3(
        sysnr::MUNMAP,
        slots as usize,
        count * core::mem::size_of::<ObjectFinalizers>(),
        0,
    );
}

/// Visit dependencies before their users, keeping unrelated objects in reverse
/// mapping order. Every mapped object is a root, including standalone preloads.
unsafe fn initialization_order(objs: &[LoadedObj], order: &mut [usize]) -> usize {
    // Mark on entry to break cycles. A frame's cursor follows its original
    // DT_NEEDED order, including when its dependencies were earlier roots.
    let mut visited = StartupVec::filled(objs.len(), false);
    let mut stack = StartupVec::filled(objs.len(), (0usize, 0usize));
    // Executable constructors belong to the CRT. Keep its relocation/finalizer
    // slot last even when a dependency edge refers back to the main object.
    visited[0] = true;
    let mut count = 0;
    for root in (1..objs.len()).rev() {
        if visited[root] {
            continue;
        }
        visited[root] = true;
        stack[0] = (root, 0);
        let mut depth = 1;
        while depth != 0 {
            let (index, next) = stack[depth - 1];
            if next == objs[index].needed_count {
                order[count] = index;
                count += 1;
                depth -= 1;
            } else {
                stack[depth - 1].1 = next + 1;
                let child = (*objs[index].dependencies.add(next)).object;
                if !visited[child] {
                    visited[child] = true;
                    stack[depth] = (child, 0);
                    depth += 1;
                }
            }
        }
    }
    order[count] = 0;
    count + 1
}

unsafe fn startup_storage(bytes: usize) -> *mut u8 {
    let addr = sys_mmap(
        0,
        bytes,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0,
    );
    if addr < 0 {
        fail(b"cannot allocate startup dependency graph");
    }
    addr as *mut u8
}

/// Allocate an uninitialized array without entering the libc allocator. All
/// callers use ordinary scalar/descriptor alignment, supported by Linux's
/// minimum page size on the two loader architectures.
unsafe fn startup_array<T>(count: usize) -> *mut T {
    let bytes = count
        .checked_mul(core::mem::size_of::<T>())
        .filter(|&bytes| bytes != 0 && bytes <= isize::MAX as usize)
        .unwrap_or_else(|| fail(b"startup dependency graph is too large"));
    if core::mem::align_of::<T>() > 4096 {
        fail(b"unsupported startup storage alignment");
    }
    startup_storage(bytes).cast()
}

/// Bootstrap-only growable storage. Its elements cannot require drop, and
/// references into the mapping borrow the vector so no live view can survive
/// growth. Object descriptors only point into ELF images or independent edge
/// mappings; dependency relationships use indices rather than descriptor addresses.
struct StartupVec<T: Copy> {
    pointer: *mut T,
    len: usize,
    capacity: usize,
}

impl<T: Copy> StartupVec<T> {
    fn new() -> Self {
        Self {
            pointer: core::ptr::NonNull::<T>::dangling().as_ptr(),
            len: 0,
            capacity: 0,
        }
    }

    fn filled(len: usize, value: T) -> Self {
        let mut result = Self::new();
        result.reserve(len);
        for index in 0..len {
            // SAFETY: reserve established capacity for every element, and
            // the initialized prefix is not exposed until these writes finish.
            unsafe { result.pointer.add(index).write(value) };
        }
        result.len = len;
        result
    }

    fn reserve(&mut self, needed: usize) {
        if needed <= self.capacity {
            return;
        }
        let capacity = needed.max(self.capacity.saturating_mul(2)).max(8);
        // SAFETY: startup_array checks size/alignment and fails before returning
        // if mmap cannot supply a disjoint writable region of this capacity.
        let pointer = unsafe { startup_array::<T>(capacity) };
        if self.len != 0 {
            // SAFETY: only the initialized prefix is copied. The new mapping
            // is disjoint and &mut self excludes outstanding borrowed slices.
            unsafe { core::ptr::copy_nonoverlapping(self.pointer, pointer, self.len) };
        }
        self.release();
        self.pointer = pointer;
        self.capacity = capacity;
    }

    fn push(&mut self, value: T) {
        let len = self
            .len
            .checked_add(1)
            .unwrap_or_else(|| fail(b"startup dependency graph is too large"));
        self.reserve(len);
        // SAFETY: this slot lies within the reserved mapping and is outside
        // the initialized prefix until the length is increased below.
        unsafe { self.pointer.add(self.len).write(value) };
        self.len = len;
    }

    fn release(&mut self) {
        if self.capacity != 0 {
            // SAFETY: capacity came from a successful checked array allocation.
            // Only this vector owns the mapping and T has no destructor.
            unsafe {
                syscall3(
                    sysnr::MUNMAP,
                    self.pointer as usize,
                    self.capacity * core::mem::size_of::<T>(),
                    0,
                );
            }
        }
    }
}

impl<T: Copy> core::ops::Deref for StartupVec<T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        // SAFETY: len is the initialized prefix, or the pointer is the aligned
        // dangling sentinel for an empty vector. The borrow prevents growth.
        unsafe { core::slice::from_raw_parts(self.pointer, self.len) }
    }
}

impl<T: Copy> core::ops::DerefMut for StartupVec<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        // SAFETY: the vector exclusively owns its initialized prefix, and
        // callers cannot grow it while this exclusive slice remains borrowed.
        unsafe { core::slice::from_raw_parts_mut(self.pointer, self.len) }
    }
}

impl<T: Copy> Drop for StartupVec<T> {
    fn drop(&mut self) {
        self.release();
    }
}

unsafe fn call_initializer(addr: usize, argc: i32, argv: *const *const u8, envp: *const *const u8) {
    if addr != 0 && addr != usize::MAX {
        let callback: unsafe extern "C" fn(i32, *const *const u8, *const *const u8) =
            core::mem::transmute(addr);
        callback(argc, argv, envp);
    }
}

unsafe fn call_init_array(
    array: *const usize,
    count: usize,
    argc: i32,
    argv: *const *const u8,
    envp: *const *const u8,
) {
    if !array.is_null() {
        for i in 0..count {
            call_initializer(*array.add(i), argc, argv, envp);
        }
    }
}

// ---------------------------------------------------------------------------
// Main bootstrap routine
// ---------------------------------------------------------------------------

unsafe extern "C" fn ld_bootstrap(sp: *const usize) -> usize {
    let mut argc = *sp;
    let mut argv = sp.add(1) as *const *const u8;
    let mut envp = sp.add(1 + argc + 1) as *const *const u8;

    // Walk envp to locate auxv & LD_LIBRARY_PATH
    let mut e = envp;
    let mut ld_library_path: &[u8] = &[];
    while !(*e).is_null() {
        let s = *e;
        let len = cstr_len(s);
        let bytes = core::slice::from_raw_parts(s, len);
        if bytes.len() > 16
            && bytes[0] == b'L'
            && bytes[1] == b'D'
            && bytes[2] == b'_'
            && bytes[3] == b'L'
            && bytes[4] == b'I'
            && bytes[5] == b'B'
            && bytes[6] == b'R'
            && bytes[7] == b'A'
            && bytes[8] == b'R'
            && bytes[9] == b'Y'
            && bytes[10] == b'_'
            && bytes[11] == b'P'
            && bytes[12] == b'A'
            && bytes[13] == b'T'
            && bytes[14] == b'H'
            && bytes[15] == b'='
        {
            ld_library_path = &bytes[16..];
        }
        e = e.add(1);
    }

    let mut aux = e.add(1) as *const usize;
    let mut at_phdr = 0usize;
    let mut at_phent = 0usize;
    let mut at_phnum = 0usize;
    let mut at_pagesz = 4096usize;
    let mut at_base = 0usize;
    let mut at_vdso = 0usize;
    let mut at_entry = 0usize;
    let mut at_platform = 0usize;
    let mut at_random = 0usize;
    let mut secure = true;
    #[cfg_attr(target_arch = "x86_64", allow(unused_mut))]
    let mut ifunc_args = IfuncArgs::default();

    loop {
        let tag = *aux;
        let val = *aux.add(1);
        if tag == AT_NULL {
            break;
        }
        match tag {
            AT_PHDR => at_phdr = val,
            AT_PHENT => at_phent = val,
            AT_PHNUM => at_phnum = val,
            AT_PAGESZ => {
                if val != 0 {
                    at_pagesz = val;
                }
            }
            AT_BASE => at_base = val,
            AT_SYSINFO_EHDR => at_vdso = val,
            AT_ENTRY => at_entry = val,
            AT_PLATFORM => at_platform = val,
            AT_RANDOM => at_random = val,
            AT_SECURE => secure = val != 0,
            #[cfg(target_arch = "aarch64")]
            16 => ifunc_args.hwcaps[0] = val as u64, // AT_HWCAP
            #[cfg(target_arch = "aarch64")]
            26 => ifunc_args.hwcaps[1] = val as u64, // AT_HWCAP2
            #[cfg(target_arch = "aarch64")]
            29 | 30 => ifunc_args.hwcaps[tag - 27] = val as u64, // AT_HWCAP3/4
            _ => {}
        }
        aux = aux.add(2);
    }

    // Stage 0: directly executed ET_DYN images have no interpreter AT_BASE.
    // Materialize our hidden header with PC-relative instructions before any
    // operation that could consult an unrelocated GOT or a constant slice.
    let direct = at_base == 0;
    if direct {
        at_base = main_image::interpreter_base();
    }
    let interp_dynamic = self_relocate(at_base);
    let aux_end = aux.add(2);
    let invocation = if direct {
        // Invoking an interpreter cannot safely confer the executable's
        // set-id privileges. Normal kernel PT_INTERP secure startup remains
        // supported, including its existing environment filtering below.
        if secure {
            fail(b"direct invocation is unavailable in secure execution");
        }
        Some(main_image::Invocation::parse(argc, argv))
    } else {
        None
    };
    if let Some(path) = invocation.as_ref().and_then(|args| args.library_path) {
        ld_library_path = path;
    }

    // This prefix can use a string literal only after self-relocation. Secure
    // execution never admits an environment-selected preload object.
    let mut ld_preload: &[u8] = &[];
    if !secure {
        let mut entry = envp;
        while !(*entry).is_null() {
            let bytes = core::slice::from_raw_parts(*entry, cstr_len(*entry));
            if let Some(list) = bytes.strip_prefix(b"LD_PRELOAD=") {
                ld_preload = list;
            }
            if let Some(list) = bytes.strip_prefix(b"LD_AUDIT=")
                && list.iter().any(|&byte| byte != b':')
            {
                fail(b"unsupported loader request LD_AUDIT");
            }
            entry = entry.add(1);
        }
    }

    if at_phdr == 0
        || at_phnum == 0
        || at_phent != core::mem::size_of::<Elf64Phdr>()
        || at_entry == 0
    {
        fail(b"missing required auxv entries");
    }

    // Inspect the main executable, then grow the mapping as dependencies are
    // discovered. Nothing published externally points into this working vector.
    let mut objects = StartupVec::new();
    objects.push(LoadedObj::empty());
    let mut program_path = SearchPath {
        bytes: [0; MAX_PATH_BUF],
        len: 0,
    };
    let mut interp_path: &[u8] = &[];
    if let Some(args) = invocation.as_ref() {
        let fd = sys_openat(args.program);
        if fd < 0 {
            fail(b"cannot open program");
        }
        program_path = main_image::opened_path(fd, args.name);
        let identity = file_identity(fd);
        let (mut object, entry) = map_object_from_fd(fd, at_pagesz, args.name, true);
        sys_close(fd);
        object.identity = identity;
        objects[0] = object;
        at_entry = entry;

        // Retain the ACTUAL interpreter pathname for debugger records. The
        // target's PT_INTERP may name a different loader, and /proc/self/exe
        // still names us throughout direct execution. This string must outlive
        // the bootstrap stack, just like the retained dependency names.
        let mut path = SearchPath {
            bytes: [0; MAX_PATH_BUF],
            len: 0,
        };
        let len = sys_readlink_exe(&mut path.bytes);
        if len != 0 && len < MAX_PATH_BUF {
            path.len = len;
        } else {
            let name = *argv;
            path.append(core::slice::from_raw_parts(name, cstr_len(name)))
                .unwrap_or_else(|| fail(b"interpreter pathname is too long"));
        }
        let retained = startup_storage(path.len + 1);
        mem_copy(retained, path.bytes.as_ptr(), path.len);
        retained.add(path.len).write(0);
        interp_path = core::slice::from_raw_parts(retained, path.len);
        (argc, argv, envp) = args.prepare_stack(sp, aux_end, &objects[0], entry);
    } else {
        let main_phdrs = at_phdr as *const Elf64Phdr;
        let main_base = main_image::load_bias(
            core::slice::from_raw_parts(main_phdrs, at_phnum),
            at_entry,
            at_pagesz,
        );
        objects[0].active = true;
        objects[0].is_main = true;
        objects[0].base = main_base;
        objects[0].phdr = main_phdrs;
        objects[0].phnum = at_phnum;
        let mut p_idx = 0;
        while p_idx < at_phnum {
            let ph = *main_phdrs.add(p_idx);
            match ph.p_type {
                PT_INTERP if ph.p_filesz > 0 => {
                    let bytes = core::slice::from_raw_parts(
                        main_base.wrapping_add(ph.p_vaddr as usize) as *const u8,
                        ph.p_filesz as usize,
                    );
                    if let Some(path) = bytes.strip_suffix(&[0]) {
                        interp_path = path;
                    }
                }
                PT_DYNAMIC => {
                    objects[0].dyn_ptr =
                        (main_base.wrapping_add(ph.p_vaddr as usize)) as *const Elf64Dyn;
                }
                PT_GNU_RELRO => {
                    objects[0].relro_start = main_base.wrapping_add(ph.p_vaddr as usize);
                    objects[0].relro_len = ph.p_memsz as usize;
                }
                PT_TLS => {
                    objects[0].tls_vaddr = main_base.wrapping_add(ph.p_vaddr as usize);
                    objects[0].tls_p_vaddr = ph.p_vaddr as usize;
                    objects[0].tls_filesz = ph.p_filesz as usize;
                    objects[0].tls_memsz = ph.p_memsz as usize;
                    objects[0].tls_align = if ph.p_align > 1 {
                        ph.p_align as usize
                    } else {
                        1
                    };
                }
                _ => {}
            }
            p_idx += 1;
        }
        objects[0].parse_dynamic(core::slice::from_raw_parts(main_phdrs, at_phnum), at_pagesz);
    }
    // The logical auxv may have moved when direct invocation removed loader
    // arguments. Publish it before IFUNCs or preinit can initialize libc's
    // auxiliary-vector cache from the kernel's stale /proc/self/auxv image.
    let mut auxv_environment = envp;
    while !(*auxv_environment).is_null() {
        auxv_environment = auxv_environment.add(1);
    }
    tls_handoff::publish_auxv(auxv_environment.add(1).cast::<usize>());
    debug_map::begin(&objects[0], at_base);

    let platform = if at_platform != 0 {
        let p = at_platform as *const u8;
        let len = cstr_len(p);
        (len != 0).then(|| core::slice::from_raw_parts(p, len))
    } else {
        None
    };
    let lib_token = library_token();
    let mut interpreter = interpreter_scope(at_base, interp_dynamic);
    let search = StartupSearch {
        interpreter: &interpreter,
        interpreter_path: interp_path,
        library_path: ld_library_path,
        lib_token,
        platform,
        page_size: at_pagesz,
        secure,
        capabilities: hwcaps::Capabilities::detect(),
        cache: SystemCache::load(),
    };
    if objects[0].needed_count != 0 || !ld_preload.is_empty() {
        // Keep discovery paths off the initial stack. Both vectors are indexed
        // together and grow without retaining pointers into one another.
        let mut paths = StartupVec::new();
        paths.push(SearchPath {
            bytes: [0; MAX_PATH_BUF],
            len: 0,
        });
        if direct {
            paths[0] = program_path;
        } else {
            let exe_len = sys_readlink_exe(&mut paths[0].bytes);
            if exe_len < MAX_PATH_BUF {
                paths[0].len = exe_len;
            }
        }
        // Scope is main, preload roots in list order, then ordinary breadth-
        // first dependencies. Repeated tokens and inode aliases share a root.
        for name in ld_preload
            .split(|&byte| byte == b' ' || byte == b':')
            .filter(|name| !name.is_empty())
        {
            if let Err(error) =
                load_startup_object(name, &mut objects, &mut paths, 0, &search, true)
            {
                sys_write_stderr(b"ld-frankenlibc: cannot preload shared object: ");
                sys_write_stderr(name);
                sys_write_stderr(b" (");
                sys_write_stderr(error);
                sys_write_stderr(b"); ignored\n");
            }
        }
        let mut scan = 0usize;
        while scan < objects.len() {
            let n_needed = objects[scan].needed_count;
            if n_needed == 0 {
                scan += 1;
                continue;
            }
            objects[scan].dependencies = startup_array::<StartupDependency>(n_needed);
            let mut tag = objects[scan].dyn_ptr;
            let mut n = 0;
            while n < n_needed {
                let entry = *tag;
                tag = tag.add(1);
                if entry.d_tag == DT_NULL {
                    fail(b"inconsistent DT_NEEDED count");
                }
                if entry.d_tag != DT_NEEDED {
                    continue;
                }
                let soname = objects[scan]
                    .dynamic_string(entry.d_val as usize)
                    .filter(|name| !name.is_empty())
                    .unwrap_or_else(|| fail(b"invalid DT_NEEDED name"));
                let index =
                    load_startup_object(soname, &mut objects, &mut paths, scan, &search, false)
                        .unwrap_or_else(|error| {
                            sys_write_stderr(b"ld-frankenlibc: ");
                            sys_write_stderr(error);
                            sys_write_stderr(b": ");
                            sys_write_stderr(soname);
                            sys_write_stderr(b"\n");
                            sys_exit_group(127)
                        });
                objects[scan].dependencies.add(n).write(StartupDependency {
                    name: soname,
                    object: index,
                });
                n += 1;
            }
            scan += 1;
        }

        debug_map::retain_names(&mut objects, &paths);
    }
    // Every accepted pathname is now owned by its loaded object. Release the
    // cache snapshot and its interpreter borrow before relocation callbacks.
    drop(search);
    // Discovery is finished: slices now remain stable until bootstrap returns.
    let obj_count = objects.len();
    let objs = &mut *objects;

    for obj in &objs[..obj_count] {
        obj.versions.check_requirements(|library| {
            // Prefer the actual provider of this dependency. Its retained
            // load name and SONAME can both differ from the requested alias.
            for index in 0..obj.needed_count {
                // SAFETY: discovery filled every edge before this pass and
                // the edge mappings live through initialization_order.
                let edge = unsafe { &*obj.dependencies.add(index) };
                if edge.name == library {
                    return Some(objs[edge.object].versions);
                }
            }
            objs[..obj_count]
                .iter()
                .find(|obj| obj.matches_name(library))
                .map(|obj| obj.versions)
        });
    }
    // UCR-33 (bd-fos-ucr-33-xb3): Qualify the startup DSO closure and detect
    // exported allocator symbols STRICTLY BEFORE any TLS setup, relocation,
    // IFUNC resolver, or DT_INIT/DT_INIT_ARRAY initializer executes.
    qualify_startup_closure(&objs[..obj_count], argv, envp, secure);
    if invocation.as_ref().is_some_and(|args| args.list) {
        main_image::list(&objs[..obj_count]);
    }

    // Allocate initial static TLS + TCB and set thread pointer (%fs / tpidr_el0)
    if objs.iter().filter(|obj| obj.tls_memsz != 0).count() > MAX_STATIC_TLS_MODULES {
        fail(b"too many startup static TLS modules");
    }
    let thread_pointer = setup_initial_tls(objs, obj_count, at_random, at_pagesz);

    // Resolve ordinary references everywhere before invoking indirect resolvers.
    // Only tables containing named IFUNC definitions need a second symbol lookup.
    let mut deferred = StartupVec::filled(obj_count, [false; 2]);
    for phase in [RelocationPhase::RelativeAndTls, RelocationPhase::Symbols] {
        for idx in (0..obj_count).rev() {
            for (slot, (table, len)) in objs[idx].rela_tables().into_iter().enumerate() {
                deferred[idx][slot] |= apply_rela_table(objs, obj_count, idx, table, len, phase);
            }
        }
    }
    // Complete the providers before the executable's COPY relocations: a
    // copied data object may itself contain an IFUNC-selected function pointer.
    let mut order = StartupVec::filled(obj_count, 0usize);
    let count = initialization_order(&objs[..obj_count], &mut order);
    for obj in &objs[..obj_count] {
        if obj.needed_count != 0 {
            syscall3(
                sysnr::MUNMAP,
                obj.dependencies as usize,
                obj.needed_count * core::mem::size_of::<StartupDependency>(),
                0,
            );
        }
    }
    for &index in &order[..count] {
        let idx = index;
        let obj = &objs[idx];
        if obj.is_main {
            for (table, len) in obj.rela_tables() {
                apply_rela_table(objs, obj_count, idx, table, len, RelocationPhase::Copy);
            }
        }
        for (slot, (table, len)) in obj.rela_tables().into_iter().enumerate() {
            let phase = RelocationPhase::Indirect {
                named: deferred[idx][slot],
                args: &ifunc_args,
            };
            apply_rela_table(objs, obj_count, idx, table, len, phase);
        }
    }

    // PT_TLS is a template in the mapped object. It can contain RELATIVE,
    // symbolic and IRELATIVE relocations for C thread-local pointers. Copy
    // the final image into the initial thread before any DSO constructor.
    // The mmap-backed .tbss tail already has its required zero fill.
    for obj in &objs[..obj_count] {
        if obj.tls_filesz > obj.tls_memsz {
            fail(b"TLS initialization image exceeds its memory size");
        }
        if obj.tls_filesz != 0 {
            mem_copy(
                thread_pointer.wrapping_add_signed(obj.tls_tp_offset) as *mut u8,
                obj.tls_vaddr as *const u8,
                obj.tls_filesz,
            );
        }
    }

    debug_map::finish(&objs[..obj_count], at_base, at_vdso, interp_path);
    tls_handoff::publish(&objs[..obj_count]);

    let mut interpreter_in_objs = false;
    for obj in &mut objs[..obj_count] {
        if interpreter.active && obj.base == interpreter.base {
            interpreter_in_objs = true;
        }
        obj.versions.release_index();
    }
    if interpreter.active && !interpreter_in_objs {
        interpreter.versions.release_index();
    }

    // Phase 3: Enforce PT_GNU_RELRO
    let mut i = 0;
    while i < obj_count {
        if objs[i].relro_len > 0 {
            let lo = align_down(objs[i].relro_start, at_pagesz);
            let hi = align_down(objs[i].relro_start + objs[i].relro_len, at_pagesz);
            if hi > lo {
                let _ = sys_mprotect(lo, hi - lo, PROT_READ);
            }
        }
        i += 1;
    }

    // GNU gives the last mapped INITFIRST DSO priority over main preinit.
    // Preserve the ordinary dependency order for finalization, and skip this
    // object's constructors when traversing that order below.
    let initialize_first = objs[..obj_count]
        .iter()
        .rposition(|obj| !obj.is_main && obj.initialize_first);
    let argc = argc as i32;
    if let Some(index) = initialize_first {
        let obj = &objs[index];
        call_initializer(obj.init_fn, argc, argv, envp);
        call_init_array(obj.init_array, obj.init_array_count, argc, argv, envp);
    }
    // An interpreted executable leaves preinit to the loader. Its ordinary
    // constructors belong to the CRT and run after all DSO constructors.
    call_init_array(
        objs[0].preinit_array,
        objs[0].preinit_array_count,
        argc,
        argv,
        envp,
    );
    publish_finalizers(&objs[..obj_count], &order[..count]);
    for &index in &order[..count] {
        let obj = &objs[index];
        if !obj.is_main && initialize_first != Some(index) {
            call_initializer(obj.init_fn, argc, argv, envp);
            call_init_array(obj.init_array, obj.init_array_count, argc, argv, envp);
        }
    }

    at_entry
}

// ---------------------------------------------------------------------------
// Loader-Side Closure Qualification & Allocator Detection (bd-fos-ucr-33-xb3)
// ---------------------------------------------------------------------------

const O_WRONLY_CREAT_APPEND_CLOEXEC: usize = 1 | 0o100 | 0o2000 | 0o2000000;
const EXIT_REEXEC_REQUEST: usize = 86;

const ALLOCATOR_INTERPOSE_SYMBOLS: &[&[u8]] = &[
    b"malloc",
    b"free",
    b"calloc",
    b"realloc",
    b"posix_memalign",
    b"aligned_alloc",
    b"memalign",
    b"valloc",
    b"pvalloc",
    b"malloc_usable_size",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum ClosureMode {
    Off,
    Strict,
    Reachable,
}

impl ClosureMode {
    const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::Off => b"off",
            Self::Strict => b"strict",
            Self::Reachable => b"reachable",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AllocatorInterposePolicy {
    Observe,
    Deny,
    Reexec,
}

impl AllocatorInterposePolicy {
    const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::Observe => b"observe",
            Self::Deny => b"deny",
            Self::Reexec => b"reexec",
        }
    }
}

fn trim_ascii_bytes(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if first == b' ' || first == b'\t' || first == b'\r' || first == b'\n' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if last == b' ' || last == b'\t' || last == b'\r' || last == b'\n' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn path_basename(path: &[u8]) -> &[u8] {
    let mut idx = path.len();
    while idx > 0 {
        idx -= 1;
        if path[idx] == b'/' {
            return &path[idx + 1..];
        }
    }
    path
}

fn is_implicit_libc_basename(base: &[u8]) -> bool {
    matches!(
        base,
        b"libfrankenlibc_replace.so" | b"libfrankenlibc_abi.so" | b"libc.so.6"
    )
}

fn is_implicit_interp_basename(base: &[u8]) -> bool {
    matches!(
        base,
        b"ld-frankenlibc.so" | b"ld-linux-x86-64.so.2" | b"ld-linux-aarch64.so.1"
    )
}

fn is_implicit_vdso_basename(base: &[u8]) -> bool {
    base == b"linux-vdso.so.1"
}

unsafe fn obj_loaded_path_basename(obj: &LoadedObj) -> Option<&[u8]> {
    if !obj.debug_name.is_null() {
        let full = core::slice::from_raw_parts(obj.debug_name, cstr_len(obj.debug_name));
        if !full.is_empty() {
            return Some(path_basename(full));
        }
    }
    if !obj.needed_name.is_null() && obj.name_len != 0 {
        let needed = core::slice::from_raw_parts(obj.needed_name, obj.name_len);
        if !needed.is_empty() {
            return Some(path_basename(needed));
        }
    }
    None
}

unsafe fn env_value(envp: *const *const u8, prefix: &[u8]) -> Option<&'static [u8]> {
    let mut cur = envp;
    while !(*cur).is_null() {
        let entry = core::slice::from_raw_parts(*cur, cstr_len(*cur));
        if let Some(val) = entry.strip_prefix(prefix) {
            return Some(val);
        }
        cur = cur.add(1);
    }
    None
}

unsafe fn obj_primary_name(obj: &LoadedObj) -> &[u8] {
    if let Some(soname) = obj.dynamic_string(obj.soname_off)
        && !soname.is_empty()
    {
        return soname;
    }
    if !obj.needed_name.is_null() && obj.name_len != 0 {
        return core::slice::from_raw_parts(obj.needed_name, obj.name_len);
    }
    if !obj.debug_name.is_null() {
        let full = core::slice::from_raw_parts(obj.debug_name, cstr_len(obj.debug_name));
        if !full.is_empty() {
            return full;
        }
    }
    b"<unnamed>"
}

unsafe fn obj_matches_token(obj: &LoadedObj, token: &[u8]) -> bool {
    if token.is_empty() {
        return false;
    }
    if obj.matches_name(token) {
        return true;
    }
    let primary = obj_primary_name(obj);
    if primary == token || path_basename(primary) == token {
        return true;
    }
    if !obj.debug_name.is_null() {
        let full = core::slice::from_raw_parts(obj.debug_name, cstr_len(obj.debug_name));
        if full == token || path_basename(full) == token {
            return true;
        }
    }
    false
}

enum AllowlistLoad {
    NotConfigured,
    Unreadable,
    TooLarge,
    Loaded(*mut u8, usize, usize),
}

unsafe fn read_allowlist_bytes(path_bytes: &[u8]) -> AllowlistLoad {
    if path_bytes.is_empty() || path_bytes.len() >= MAX_PATH_BUF {
        return AllowlistLoad::Unreadable;
    }
    let mut nul_path = [0u8; MAX_PATH_BUF];
    mem_copy(nul_path.as_mut_ptr(), path_bytes.as_ptr(), path_bytes.len());
    nul_path[path_bytes.len()] = 0;
    let fd = sys_openat(nul_path.as_ptr());
    if fd < 0 {
        return AllowlistLoad::Unreadable;
    }
    let cap: usize = 65536;
    let buf = sys_mmap(
        0,
        cap,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0,
    );
    if buf < 0 {
        sys_close(fd);
        return AllowlistLoad::Unreadable;
    }
    let ptr = buf as *mut u8;
    let mut total = 0usize;
    while total < cap {
        let n = syscall3(
            sysnr::READ,
            fd as usize,
            ptr.add(total) as usize,
            cap - total,
        );
        if n <= 0 {
            break;
        }
        total += n as usize;
    }
    let mut overflow = false;
    if total == cap {
        let mut probe = [0u8; 1];
        let extra = syscall3(sysnr::READ, fd as usize, probe.as_mut_ptr() as usize, 1);
        if extra > 0 {
            overflow = true;
        }
    }
    sys_close(fd);
    if overflow {
        let _ = syscall3(sysnr::MUNMAP, ptr as usize, cap, 0);
        return AllowlistLoad::TooLarge;
    }
    AllowlistLoad::Loaded(ptr, total, cap)
}

unsafe fn append_bytes_to_path(path_bytes: &[u8], payload: &[u8]) {
    if path_bytes.is_empty() || path_bytes.len() >= MAX_PATH_BUF || payload.is_empty() {
        return;
    }
    let mut nul_path = [0u8; MAX_PATH_BUF];
    mem_copy(nul_path.as_mut_ptr(), path_bytes.as_ptr(), path_bytes.len());
    nul_path[path_bytes.len()] = 0;
    let fd = syscall4(
        sysnr::OPENAT,
        AT_FDCWD as usize,
        nul_path.as_ptr() as usize,
        O_WRONLY_CREAT_APPEND_CLOEXEC,
        0o644,
    );
    if fd >= 0 {
        let _ = syscall3(
            sysnr::WRITE,
            fd as usize,
            payload.as_ptr() as usize,
            payload.len(),
        );
        sys_close(fd);
    }
}

struct JsonLineBuf {
    buf: [u8; 1024],
    len: usize,
}

impl JsonLineBuf {
    const fn new() -> Self {
        Self {
            buf: [0u8; 1024],
            len: 0,
        }
    }

    fn push_raw(&mut self, bytes: &[u8]) {
        let avail = self.buf.len().saturating_sub(self.len);
        let n = bytes.len().min(avail);
        if n > 0 {
            unsafe {
                mem_copy(self.buf.as_mut_ptr().add(self.len), bytes.as_ptr(), n);
            }
            self.len += n;
        }
    }

    fn push_json_escaped_bounded(&mut self, bytes: &[u8], max_out: usize) {
        let start = self.len;
        let limit = start.saturating_add(max_out).min(self.buf.len());
        for &b in bytes {
            let need = match b {
                b'"' | b'\\' | b'\n' | b'\r' | b'\t' => 2,
                _ => 1,
            };
            if self.len.saturating_add(need) > limit {
                break;
            }
            match b {
                b'"' => self.push_raw(b"\\\""),
                b'\\' => self.push_raw(b"\\\\"),
                b'\n' => self.push_raw(b"\\n"),
                b'\r' => self.push_raw(b"\\r"),
                b'\t' => self.push_raw(b"\\t"),
                0x20..=0x7e => self.push_raw(&[b]),
                _ => self.push_raw(b"?"),
            }
        }
    }

    fn push_json_str_array(&mut self, items: &[&[u8]]) {
        self.push_raw(b"[");
        for (idx, item) in items.iter().enumerate() {
            if idx > 0 {
                self.push_raw(b",");
            }
            self.push_raw(b"\"");
            self.push_json_escaped_bounded(item, 48);
            self.push_raw(b"\"");
        }
        self.push_raw(b"]");
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

unsafe fn allowlist_permits(
    allowlist: &[u8],
    obj: &LoadedObj,
    mode: ClosureMode,
    check_allocator_exemption: bool,
) -> bool {
    for raw_line in allowlist.split(|&b| b == b'\n') {
        let line = trim_ascii_bytes(raw_line);
        if line.is_empty() || line[0] == b'#' {
            continue;
        }
        if check_allocator_exemption {
            if let Some(target) = line.strip_prefix(b"allow_allocator_interpose:")
                && obj_matches_token(obj, trim_ascii_bytes(target))
            {
                return true;
            }
            continue;
        }
        if line.starts_with(b"allow_allocator_interpose:") || line.starts_with(b"adapter:") {
            continue;
        }
        if let Some(target) = line.strip_prefix(b"reachable:") {
            if mode == ClosureMode::Reachable && obj_matches_token(obj, trim_ascii_bytes(target)) {
                return true;
            }
            continue;
        }
        if let Some(target) = line.strip_prefix(b"strict:") {
            if obj_matches_token(obj, trim_ascii_bytes(target)) {
                return true;
            }
            continue;
        }
        if obj_matches_token(obj, line) {
            return true;
        }
    }
    false
}

const STB_GLOBAL: u8 = 1;

unsafe fn detect_exported_allocator_symbols(
    obj: &LoadedObj,
    out: &mut [&'static [u8]; ALLOCATOR_INTERPOSE_SYMBOLS.len()],
) -> usize {
    let mut count = 0usize;
    for &sym_name in ALLOCATOR_INTERPOSE_SYMBOLS {
        if let Some(sym) = lookup_in_obj_raw(obj, sym_name, None) {
            let bind = sym.st_info >> 4;
            if sym.st_shndx != SHN_UNDEF && (bind == STB_GLOBAL || bind == STB_WEAK) {
                out[count] = sym_name;
                count += 1;
            }
        }
    }
    count
}

const REEXEC_ACTIVE_ENV: &[u8] = b"FRANKENLIBC_CLOSURE_REEXEC_ACTIVE=1\0";

#[allow(clippy::too_many_arguments)]
unsafe fn refuse_or_reexec_startup(
    mode: ClosureMode,
    dso_name: &[u8],
    reason: &[u8],
    allocator_syms: &[&[u8]],
    deny_log_path: Option<&[u8]>,
    reexec_req_path: Option<&[u8]>,
    reexec_exec_path: Option<&[u8]>,
    argv: *const *const u8,
    envp: *const *const u8,
    secure: bool,
) -> ! {
    let reexec_requested = reexec_req_path.is_some() || reexec_exec_path.is_some();
    if let Some(log_path) = deny_log_path {
        let mut line = JsonLineBuf::new();
        line.push_raw(b"{\"event\":\"loader_closure_refused\",\"mode\":\"");
        line.push_raw(mode.as_bytes());
        line.push_raw(b"\",\"dso\":\"");
        line.push_json_escaped_bounded(dso_name, 256);
        line.push_raw(b"\",\"reason\":\"");
        line.push_json_escaped_bounded(reason, 128);
        line.push_raw(b"\"");
        if let Some(&first_sym) = allocator_syms.first() {
            line.push_raw(b",\"allocator_symbol\":\"");
            line.push_json_escaped_bounded(first_sym, 48);
            line.push_raw(b"\",\"exported_allocator_symbols\":");
            line.push_json_str_array(allocator_syms);
        }
        line.push_raw(b",\"reexec_requested\":");
        line.push_raw(if reexec_requested { b"true" } else { b"false" });
        line.push_raw(b",\"resolvers_run\":0,\"initializers_run\":0}\n");
        append_bytes_to_path(log_path, line.as_slice());
    }

    if let Some(req_path) = reexec_req_path {
        let mut line = JsonLineBuf::new();
        line.push_raw(b"{\"event\":\"loader_reexec_request\",\"mode\":\"");
        line.push_raw(mode.as_bytes());
        line.push_raw(b"\",\"dso\":\"");
        line.push_json_escaped_bounded(dso_name, 256);
        line.push_raw(b"\",\"reason\":\"");
        line.push_json_escaped_bounded(reason, 128);
        line.push_raw(b"\"");
        if let Some(&first_sym) = allocator_syms.first() {
            line.push_raw(b",\"allocator_symbol\":\"");
            line.push_json_escaped_bounded(first_sym, 48);
            line.push_raw(b"\",\"exported_allocator_symbols\":");
            line.push_json_str_array(allocator_syms);
        }
        line.push_raw(b",\"resolvers_run\":0,\"initializers_run\":0}\n");
        append_bytes_to_path(req_path, line.as_slice());
    }

    sys_write_stderr(b"ld-frankenlibc: closure qualification refused ");
    sys_write_stderr(dso_name);
    sys_write_stderr(b" (mode=");
    sys_write_stderr(mode.as_bytes());
    sys_write_stderr(b", reason=");
    sys_write_stderr(reason);
    if let Some(&first_sym) = allocator_syms.first() {
        sys_write_stderr(b", allocator_symbol=");
        sys_write_stderr(first_sym);
    }
    sys_write_stderr(b", resolvers_run=0, initializers_run=0)\n");

    let already_reexecing = env_value(envp, b"FRANKENLIBC_CLOSURE_REEXEC_ACTIVE=").is_some();
    if !secure
        && !already_reexecing
        && let Some(exec_path) = reexec_exec_path
        && !exec_path.is_empty()
        && exec_path.len() < MAX_PATH_BUF
    {
        let mut nul_exec = [0u8; MAX_PATH_BUF];
        mem_copy(nul_exec.as_mut_ptr(), exec_path.as_ptr(), exec_path.len());
        nul_exec[exec_path.len()] = 0;

        // Build bounded exec_argv = [exec_path, orig_argv[0], ...] and strip
        // FRANKENLIBC_CLOSURE_REEXEC_EXEC from exec_envp while marking
        // FRANKENLIBC_CLOSURE_REEXEC_ACTIVE=1 to prevent re-exec loops.
        let mut exec_argv = [core::ptr::null::<u8>(); 64];
        exec_argv[0] = nul_exec.as_ptr();
        let mut arg_out = 1usize;
        let mut arg_in = argv;
        while !arg_in.is_null() && !(*arg_in).is_null() && arg_out + 1 < exec_argv.len() {
            exec_argv[arg_out] = *arg_in;
            arg_out += 1;
            arg_in = arg_in.add(1);
        }
        exec_argv[arg_out] = core::ptr::null();

        let mut exec_envp = [core::ptr::null::<u8>(); 256];
        let mut env_out = 0usize;
        let mut env_in = envp;
        while !env_in.is_null() && !(*env_in).is_null() && env_out + 2 < exec_envp.len() {
            let entry = core::slice::from_raw_parts(*env_in, cstr_len(*env_in));
            if !entry.starts_with(b"FRANKENLIBC_CLOSURE_REEXEC_EXEC=") {
                exec_envp[env_out] = *env_in;
                env_out += 1;
            }
            env_in = env_in.add(1);
        }
        exec_envp[env_out] = REEXEC_ACTIVE_ENV.as_ptr();
        exec_envp[env_out + 1] = core::ptr::null();

        let _ = syscall3(
            sysnr::EXECVE,
            nul_exec.as_ptr() as usize,
            exec_argv.as_ptr() as usize,
            exec_envp.as_ptr() as usize,
        );
    }

    sys_exit_group(if reexec_requested && !already_reexecing {
        EXIT_REEXEC_REQUEST
    } else {
        127
    })
}

unsafe fn qualify_startup_closure(
    objs: &[LoadedObj],
    argv: *const *const u8,
    envp: *const *const u8,
    secure: bool,
) {
    let mode = match env_value(envp, b"FRANKENLIBC_CLOSURE_MODE=") {
        Some(b"strict") => ClosureMode::Strict,
        Some(b"reachable") => ClosureMode::Reachable,
        _ => ClosureMode::Off,
    };
    let alloc_policy = match env_value(envp, b"FRANKENLIBC_ALLOCATOR_INTERPOSE_POLICY=") {
        Some(b"deny") => Some(AllocatorInterposePolicy::Deny),
        Some(b"reexec") => Some(AllocatorInterposePolicy::Reexec),
        Some(b"observe") | Some(b"warn") => Some(AllocatorInterposePolicy::Observe),
        _ => None,
    };
    if mode == ClosureMode::Off && alloc_policy.is_none() {
        return;
    }

    let deny_log_path = if secure {
        None
    } else {
        env_value(envp, b"FRANKENLIBC_CLOSURE_DENY_LEARN_LOG=").filter(|p| !p.is_empty())
    };
    let reexec_req_path = if secure {
        None
    } else {
        env_value(envp, b"FRANKENLIBC_CLOSURE_REEXEC_REQUEST=").filter(|p| !p.is_empty())
    };
    let reexec_exec_path = if secure {
        None
    } else {
        env_value(envp, b"FRANKENLIBC_CLOSURE_REEXEC_EXEC=").filter(|p| !p.is_empty())
    };
    let allowlist_load = if secure {
        AllowlistLoad::NotConfigured
    } else {
        match env_value(envp, b"FRANKENLIBC_CLOSURE_ALLOWLIST=").filter(|p| !p.is_empty()) {
            Some(p) => read_allowlist_bytes(p),
            None => AllowlistLoad::NotConfigured,
        }
    };
    match allowlist_load {
        AllowlistLoad::Unreadable => {
            refuse_or_reexec_startup(
                mode,
                b"<allowlist>",
                b"allowlist_missing_or_unreadable",
                &[],
                deny_log_path,
                reexec_req_path,
                reexec_exec_path,
                argv,
                envp,
                secure,
            );
        }
        AllowlistLoad::TooLarge => {
            refuse_or_reexec_startup(
                mode,
                b"<allowlist>",
                b"allowlist_exceeds_max_size",
                &[],
                deny_log_path,
                reexec_req_path,
                reexec_exec_path,
                argv,
                envp,
                secure,
            );
        }
        AllowlistLoad::NotConfigured | AllowlistLoad::Loaded(_, _, _) => {}
    }
    let allowlist_bytes: &[u8] = match allowlist_load {
        AllowlistLoad::Loaded(ptr, len, _) => core::slice::from_raw_parts(ptr, len),
        _ => &[],
    };

    let effective_alloc_policy = alloc_policy.unwrap_or(match mode {
        ClosureMode::Strict => AllocatorInterposePolicy::Deny,
        ClosureMode::Reachable | ClosureMode::Off => AllocatorInterposePolicy::Observe,
    });

    let mut seen_libc_runtime = false;
    let mut seen_interp_runtime = false;
    let mut seen_vdso_runtime = false;

    for (idx, obj) in objs.iter().enumerate() {
        let is_main = idx == 0;
        let name = if is_main {
            b"<main>"
        } else {
            obj_primary_name(obj)
        };
        if !is_main {
            let primary_base = path_basename(name);
            let loaded_base = obj_loaded_path_basename(obj);
            if is_implicit_libc_basename(primary_base) {
                // Only exempt the single genuine runtime libc whose loaded file
                // basename is also a runtime libc basename; reject a second or
                // path-spoofed DSO claiming DT_SONAME=libc.so.6 / libfrankenlibc_replace.so!
                let path_is_genuine = loaded_base.is_some_and(is_implicit_libc_basename);
                if path_is_genuine && !seen_libc_runtime {
                    seen_libc_runtime = true;
                    continue;
                }
                refuse_or_reexec_startup(
                    mode,
                    name,
                    b"duplicate_or_spoofed_runtime_dso",
                    &[],
                    deny_log_path,
                    reexec_req_path,
                    reexec_exec_path,
                    argv,
                    envp,
                    secure,
                );
            }
            if is_implicit_interp_basename(primary_base) {
                let path_is_genuine = loaded_base.is_none_or(is_implicit_interp_basename);
                if path_is_genuine && !seen_interp_runtime {
                    seen_interp_runtime = true;
                    continue;
                }
                refuse_or_reexec_startup(
                    mode,
                    name,
                    b"duplicate_or_spoofed_runtime_dso",
                    &[],
                    deny_log_path,
                    reexec_req_path,
                    reexec_exec_path,
                    argv,
                    envp,
                    secure,
                );
            }
            if is_implicit_vdso_basename(primary_base) {
                let path_is_genuine = loaded_base.is_none_or(is_implicit_vdso_basename);
                if path_is_genuine && !seen_vdso_runtime {
                    seen_vdso_runtime = true;
                    continue;
                }
                refuse_or_reexec_startup(
                    mode,
                    name,
                    b"duplicate_or_spoofed_runtime_dso",
                    &[],
                    deny_log_path,
                    reexec_req_path,
                    reexec_exec_path,
                    argv,
                    envp,
                    secure,
                );
            }
        }

        // 1. Detect exported allocator symbols on main executable AND any non-libc DSO before binding/init.
        let mut found_syms = [b"".as_slice(); ALLOCATOR_INTERPOSE_SYMBOLS.len()];
        let found_count = detect_exported_allocator_symbols(obj, &mut found_syms);
        if found_count > 0 {
            let alloc_syms = &found_syms[..found_count];
            if let Some(log_path) = deny_log_path {
                let mut line = JsonLineBuf::new();
                line.push_raw(b"{\"event\":\"loader_allocator_interposition\",\"mode\":\"");
                line.push_raw(mode.as_bytes());
                line.push_raw(b"\",\"dso\":\"");
                line.push_json_escaped_bounded(name, 256);
                line.push_raw(b"\",\"symbol\":\"");
                line.push_json_escaped_bounded(alloc_syms[0], 48);
                line.push_raw(b"\",\"exported_allocator_symbols\":");
                line.push_json_str_array(alloc_syms);
                line.push_raw(b",\"policy\":\"");
                line.push_raw(effective_alloc_policy.as_bytes());
                line.push_raw(b"\",\"resolvers_run\":0,\"initializers_run\":0}\n");
                append_bytes_to_path(log_path, line.as_slice());
            }
            let exempted = allowlist_permits(allowlist_bytes, obj, mode, true);
            if !exempted {
                match effective_alloc_policy {
                    AllocatorInterposePolicy::Deny => {
                        refuse_or_reexec_startup(
                            mode,
                            name,
                            b"exported_allocator_symbol_denied",
                            alloc_syms,
                            deny_log_path,
                            reexec_req_path,
                            reexec_exec_path,
                            argv,
                            envp,
                            secure,
                        );
                    }
                    AllocatorInterposePolicy::Reexec => {
                        refuse_or_reexec_startup(
                            mode,
                            name,
                            b"exported_allocator_symbol_reexec",
                            alloc_syms,
                            deny_log_path,
                            reexec_req_path.or(deny_log_path),
                            reexec_exec_path,
                            argv,
                            envp,
                            secure,
                        );
                    }
                    AllocatorInterposePolicy::Observe => {
                        sys_write_stderr(b"ld-frankenlibc: allocator_interposition detected in ");
                        sys_write_stderr(name);
                        sys_write_stderr(b": ");
                        sys_write_stderr(alloc_syms[0]);
                        sys_write_stderr(b"\n");
                    }
                }
            }
        }

        // 2. Enforce strict whole-image vs profiled reachable closure allowlist on non-main DSOs.
        if !is_main
            && mode != ClosureMode::Off
            && !allowlist_permits(allowlist_bytes, obj, mode, false)
        {
            let reason: &[u8] = match mode {
                ClosureMode::Strict => b"unqualified_dso_in_strict_whole_image",
                ClosureMode::Reachable => b"unqualified_dso_outside_reachable_closure",
                ClosureMode::Off => b"off",
            };
            refuse_or_reexec_startup(
                mode,
                name,
                reason,
                &[],
                deny_log_path,
                reexec_req_path,
                reexec_exec_path,
                argv,
                envp,
                secure,
            );
        }
    }

    if let AllowlistLoad::Loaded(ptr, _, cap) = allowlist_load {
        let _ = syscall3(sysnr::MUNMAP, ptr as usize, cap, 0);
    }
}
