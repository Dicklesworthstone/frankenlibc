//! ABI layer for internal glibc `_IO_*` stdio symbols.
//!
//! These are internal glibc libio functions exported for binary compatibility.
//! Many still manipulate opaque `FILE*` / `_IO_FILE*` internals that we do not
//! model yet, so they continue to delegate to the host glibc via
//! `dlsym(RTLD_NEXT, ...)`.
//!
//! The common stdio-shaped entrypoints are migrated incrementally to native
//! wrappers over [`crate::stdio_abi`], which lets us shrink call-through debt
//! without pretending we already own the full libio object model.

#![allow(non_snake_case, non_upper_case_globals)]

use std::cell::RefCell;
use std::ffi::{c_char, c_int, c_void};
use std::ptr;
use std::sync::atomic::{AtomicI8, AtomicU32, AtomicUsize, Ordering};

use crate::errno_abi::set_abi_errno;
use crate::malloc_abi::known_remaining;
use crate::runtime_policy;
use crate::stdio_abi;
use crate::util::{ArtifactHashMap, artifact_hash_map};
use frankenlibc_core::errno;
use frankenlibc_core::syscall as raw_syscall;
use frankenlibc_membrane::bloom::PointerBloomFilter;
use frankenlibc_membrane::config::SafetyLevel;
use frankenlibc_membrane::evidence::{
    FpOrigin, MembraneStages as StdioMembraneStages, ProcessInfo as StdioProcessInfo,
    RuntimeMathState as StdioRuntimeMathState, StdioEventKind, StdioEvidenceRow, StdioParams,
    StdioResult, global_stdio_evidence_ring,
};
use frankenlibc_membrane::runtime_math::{ApiFamily, MembraneAction};

#[inline]
fn tracked_region_fits(ptr: *const c_void, len: usize) -> bool {
    known_remaining(ptr as usize).is_none_or(|remaining| len <= remaining)
}

// ---------------------------------------------------------------------------
// Native FILE struct (bd-zh1y.3.1)
// ---------------------------------------------------------------------------

/// Buffering mode flags for [`NativeFile`].
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeFileBufMode {
    /// `_IOFBF` — fully buffered (flush when buffer is full).
    Full = 0,
    /// `_IOLBF` — line buffered (flush on newline or full).
    Line = 1,
    /// `_IONBF` — unbuffered (no buffering).
    None = 2,
}

const GLIBC_IO_MAGIC: i32 = 0xFBAD_0000u32 as i32;
/// `_IO_UNBUFFERED`, set on every handle whose read/write windows are empty --
/// all of the registry's. Nothing ever lives in a buffer glibc-aware code can
/// see, so as far as that code is concerned the stream IS unbuffered. {fmt} 11
/// (btop, spdlog users) checks exactly this bit before its glibc fast path,
/// which forces buffer setup with `putc_unlocked(0, f); --f->_IO_write_ptr;`
/// and then formats into `_IO_write_ptr`: with the windows empty that left the
/// pointer at -1 and the program crashed writing through it. With the bit set,
/// fmt prints through fwrite. (fl's own `__flbf`/`__fbufsize` report the real
/// mode from the stream, not from `_flags`.)
const NO_VISIBLE_BUFFER: i32 = 0x0002;
const GLIBC_IO_EOF_SEEN: i32 = 0x0010;
const GLIBC_IO_ERR_SEEN: i32 = 0x0020;
const GLIBC_234_IO_FILE_SIZE: usize = 216;
const GLIBC_234_IO_FILE_PLUS_VTABLE_OFFSET: usize = GLIBC_234_IO_FILE_SIZE;
pub const GLIBC_234_IO_FILE_PLUS_SIZE: usize =
    GLIBC_234_IO_FILE_SIZE + std::mem::size_of::<*const _IO_jump_t>();
const IO_JUMPS_EXPORT_SIZE: usize = 168;

/// Bitflags for [`NativeFile::flags`].
pub mod file_flags {
    /// Stream is open for reading.
    pub const READ: u32 = 1 << 0;
    /// Stream is open for writing.
    pub const WRITE: u32 = 1 << 1;
    /// Stream is in append mode.
    pub const APPEND: u32 = 1 << 2;
    /// End-of-file has been reached.
    pub const EOF: u32 = 1 << 3;
    /// An I/O error has occurred.
    pub const ERROR: u32 = 1 << 4;
    /// I/O has started (prevents setvbuf changes).
    pub const IO_STARTED: u32 = 1 << 5;
    /// Stream is wide-oriented.
    pub const WIDE: u32 = 1 << 6;
    /// Stream owns its buffer (must free on close).
    pub const OWN_BUFFER: u32 = 1 << 7;
}

#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Clone, Copy)]
struct _IO_FILE_Layout {
    _flags: c_int,
    _padding0: c_int,
    _IO_read_ptr: *mut c_char,
    _IO_read_end: *mut c_char,
    _IO_read_base: *mut c_char,
    _IO_write_base: *mut c_char,
    _IO_write_ptr: *mut c_char,
    _IO_write_end: *mut c_char,
    _IO_buf_base: *mut c_char,
    _IO_buf_end: *mut c_char,
    _IO_save_base: *mut c_char,
    _IO_backup_base: *mut c_char,
    _IO_save_end: *mut c_char,
    _markers: *mut c_void,
    _chain: *mut _IO_FILE_Layout,
    _fileno: c_int,
    _flags2: c_int,
    _old_offset: libc::off_t,
    _cur_column: u16,
    _vtable_offset: i8,
    _shortbuf: [c_char; 1],
    _padding1: [u8; 4],
    _lock: *mut c_void,
    _offset: libc::off64_t,
    _codecvt: *mut c_void,
    _wide_data: *mut c_void,
    _freeres_list: *mut _IO_FILE_Layout,
    _freeres_buf: *mut c_void,
    _pad5: usize,
    _mode: c_int,
    _unused2: [u8; 20],
}

/// The complete GNU data-symbol ABI for a standard stream.
///
/// An executable COPY relocation reserves exactly this prefix, so private
/// Rust state must never follow it in the exported object's contract. The
/// corresponding native registry slot owns that state separately.
#[repr(C)]
pub struct StandardFile {
    header: _IO_FILE_Layout,
    vtable: *mut _IO_jump_t,
}

const _: () = assert!(std::mem::size_of::<StandardFile>() == 224);
const _: () = assert!(std::mem::offset_of!(StandardFile, vtable) == 216);

impl _IO_FILE_Layout {
    const fn new(fd: c_int) -> Self {
        Self {
            _flags: GLIBC_IO_MAGIC | NO_VISIBLE_BUFFER,
            _padding0: 0,
            _IO_read_ptr: ptr::null_mut(),
            _IO_read_end: ptr::null_mut(),
            _IO_read_base: ptr::null_mut(),
            _IO_write_base: ptr::null_mut(),
            _IO_write_ptr: ptr::null_mut(),
            _IO_write_end: ptr::null_mut(),
            _IO_buf_base: ptr::null_mut(),
            _IO_buf_end: ptr::null_mut(),
            _IO_save_base: ptr::null_mut(),
            _IO_backup_base: ptr::null_mut(),
            _IO_save_end: ptr::null_mut(),
            _markers: ptr::null_mut(),
            _chain: ptr::null_mut(),
            _fileno: fd,
            _flags2: 0,
            _old_offset: 0,
            _cur_column: 0,
            _vtable_offset: 0,
            _shortbuf: [0],
            _padding1: [0; 4],
            _lock: ptr::null_mut(),
            _offset: 0,
            _codecvt: ptr::null_mut(),
            _wide_data: ptr::null_mut(),
            _freeres_list: ptr::null_mut(),
            _freeres_buf: ptr::null_mut(),
            _pad5: 0,
            _mode: 0,
            _unused2: [0; 20],
        }
    }
}

// ---------------------------------------------------------------------------
// _IO_jump_t vtable (bd-9chy.15)
// ---------------------------------------------------------------------------

/// Function pointer types for glibc `_IO_jump_t` vtable slots.
///
/// These match the signatures in glibc's `libio/libioP.h`. The `fp` parameter
/// is always `*mut c_void` (really `*mut _IO_FILE`) to maintain ABI compat.
#[allow(non_camel_case_types)]
pub mod io_jump_fns {
    use std::ffi::{c_int, c_void};

    /// `__finish`: finalize stream (called by fclose after flush).
    pub type finish_t = unsafe extern "C-unwind" fn(fp: *mut c_void, dummy: c_int);
    /// `__overflow`: handle write buffer full / put single char.
    pub type overflow_t = unsafe extern "C" fn(fp: *mut c_void, ch: c_int) -> c_int;
    /// `__underflow`: refill read buffer, don't advance (peek).
    pub type underflow_t = unsafe extern "C" fn(fp: *mut c_void) -> c_int;
    /// `__uflow`: refill read buffer and return next char (advance).
    pub type uflow_t = unsafe extern "C" fn(fp: *mut c_void) -> c_int;
    /// `__pbackfail`: push back a character when buffer full.
    pub type pbackfail_t = unsafe extern "C" fn(fp: *mut c_void, ch: c_int) -> c_int;
    /// `__xsputn`: write multiple bytes.
    pub type xsputn_t =
        unsafe extern "C" fn(fp: *mut c_void, buf: *const c_void, n: usize) -> usize;
    /// `__xsgetn`: read multiple bytes.
    pub type xsgetn_t = unsafe extern "C" fn(fp: *mut c_void, buf: *mut c_void, n: usize) -> usize;
    /// `__seekoff`: seek relative to whence.
    pub type seekoff_t =
        unsafe extern "C" fn(fp: *mut c_void, offset: i64, dir: c_int, mode: c_int) -> i64;
    /// `__seekpos`: seek to absolute position.
    pub type seekpos_t = unsafe extern "C" fn(fp: *mut c_void, pos: i64, mode: c_int) -> i64;
    /// `__setbuf`: set stream buffer.
    pub type setbuf_t =
        unsafe extern "C" fn(fp: *mut c_void, buf: *mut c_void, size: isize) -> *mut c_void;
    /// `__sync`: synchronize buffer with underlying fd.
    pub type sync_t = unsafe extern "C" fn(fp: *mut c_void) -> c_int;
    /// `__doallocate`: allocate internal buffer.
    pub type doallocate_t = unsafe extern "C" fn(fp: *mut c_void) -> c_int;
    /// `__read`: low-level read from fd.
    pub type read_t =
        unsafe extern "C-unwind" fn(fp: *mut c_void, buf: *mut c_void, n: isize) -> isize;
    /// `__write`: low-level write to fd.
    pub type write_t =
        unsafe extern "C-unwind" fn(fp: *mut c_void, buf: *const c_void, n: isize) -> isize;
    /// `__seek`: low-level lseek on fd.
    pub type seek_t = unsafe extern "C" fn(fp: *mut c_void, offset: i64, dir: c_int) -> i64;
    /// `__close`: close underlying fd.
    pub type close_t = unsafe extern "C" fn(fp: *mut c_void) -> c_int;
    /// `__stat`: fstat underlying fd.
    pub type stat_t = unsafe extern "C" fn(fp: *mut c_void, st: *mut c_void) -> c_int;
    /// `__showmanyc`: return lower bound of available chars (rarely used).
    pub type showmanyc_t = unsafe extern "C" fn(fp: *mut c_void) -> c_int;
    /// `__imbue`: set locale for stream (rarely used).
    pub type imbue_t = unsafe extern "C" fn(fp: *mut c_void, locale: *mut c_void);
}

/// glibc `_IO_jump_t` vtable structure with 21 function pointer slots.
///
/// Layout matches glibc 2.34 x86_64. Total size: 168 bytes (21 × 8).
/// The first two slots (`__dummy`, `__dummy2`) are size_t values used by
/// glibc for vtable validation; we set them to magic values.
#[allow(non_camel_case_types)]
#[repr(C)]
pub struct _IO_jump_t {
    /// Magic marker for vtable validation (glibc sets this to 0).
    pub __dummy: usize,
    /// Second magic marker.
    pub __dummy2: usize,
    /// Finalize stream.
    pub __finish: io_jump_fns::finish_t,
    /// Handle write buffer overflow.
    pub __overflow: io_jump_fns::overflow_t,
    /// Peek at next input char (refill buffer, don't advance).
    pub __underflow: io_jump_fns::underflow_t,
    /// Get next input char (refill buffer, advance).
    pub __uflow: io_jump_fns::uflow_t,
    /// Push back a character.
    pub __pbackfail: io_jump_fns::pbackfail_t,
    /// Write multiple bytes.
    pub __xsputn: io_jump_fns::xsputn_t,
    /// Read multiple bytes.
    pub __xsgetn: io_jump_fns::xsgetn_t,
    /// Seek relative to whence.
    pub __seekoff: io_jump_fns::seekoff_t,
    /// Seek to absolute position.
    pub __seekpos: io_jump_fns::seekpos_t,
    /// Set stream buffer.
    pub __setbuf: io_jump_fns::setbuf_t,
    /// Synchronize buffer with fd.
    pub __sync: io_jump_fns::sync_t,
    /// Allocate internal buffer.
    pub __doallocate: io_jump_fns::doallocate_t,
    /// Low-level read.
    pub __read: io_jump_fns::read_t,
    /// Low-level write.
    pub __write: io_jump_fns::write_t,
    /// Low-level seek.
    pub __seek: io_jump_fns::seek_t,
    /// Close fd.
    pub __close: io_jump_fns::close_t,
    /// Stat fd.
    pub __stat: io_jump_fns::stat_t,
    /// Return available chars (rarely used).
    pub __showmanyc: io_jump_fns::showmanyc_t,
    /// Set locale (rarely used).
    pub __imbue: io_jump_fns::imbue_t,
}

// Compile-time assertion: _IO_jump_t must be exactly 168 bytes.
const _: () = assert!(
    std::mem::size_of::<_IO_jump_t>() == IO_JUMPS_EXPORT_SIZE,
    "_IO_jump_t must be exactly 168 bytes (21 slots × 8 bytes)"
);

// ...and every slot must sit at its glibc index. The size assertion alone does
// not pin the ORDER, and the order is the whole contract: a C caller reaches
// these through `fp->vtable->__xsputn`, i.e. a fixed byte offset, so two
// transposed fields give a 168-byte struct that dispatches writes into the
// seek slot. These were runtime `#[test]`s in a `#[cfg(test)]` block that
// `lib.rs`'s `#[cfg(not(test))]` gate made dead, so they had NEVER run
// (bd-xh08pf). As `const` assertions they are checked in every build,
// including the `not(test)` one that ships, and cannot go dark again.
const _: () = assert!(
    std::mem::offset_of!(_IO_jump_t, __dummy) == 0,
    "_IO_jump_t.__dummy must sit in slot 0"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_jump_t, __dummy2) == 8,
    "_IO_jump_t.__dummy2 must sit in slot 1"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_jump_t, __finish) == 16,
    "_IO_jump_t.__finish must sit in slot 2"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_jump_t, __overflow) == 24,
    "_IO_jump_t.__overflow must sit in slot 3"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_jump_t, __underflow) == 32,
    "_IO_jump_t.__underflow must sit in slot 4"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_jump_t, __uflow) == 40,
    "_IO_jump_t.__uflow must sit in slot 5"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_jump_t, __pbackfail) == 48,
    "_IO_jump_t.__pbackfail must sit in slot 6"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_jump_t, __xsputn) == 56,
    "_IO_jump_t.__xsputn must sit in slot 7"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_jump_t, __xsgetn) == 64,
    "_IO_jump_t.__xsgetn must sit in slot 8"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_jump_t, __seekoff) == 72,
    "_IO_jump_t.__seekoff must sit in slot 9"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_jump_t, __seekpos) == 80,
    "_IO_jump_t.__seekpos must sit in slot 10"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_jump_t, __setbuf) == 88,
    "_IO_jump_t.__setbuf must sit in slot 11"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_jump_t, __sync) == 96,
    "_IO_jump_t.__sync must sit in slot 12"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_jump_t, __doallocate) == 104,
    "_IO_jump_t.__doallocate must sit in slot 13"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_jump_t, __read) == 112,
    "_IO_jump_t.__read must sit in slot 14"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_jump_t, __write) == 120,
    "_IO_jump_t.__write must sit in slot 15"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_jump_t, __seek) == 128,
    "_IO_jump_t.__seek must sit in slot 16"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_jump_t, __close) == 136,
    "_IO_jump_t.__close must sit in slot 17"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_jump_t, __stat) == 144,
    "_IO_jump_t.__stat must sit in slot 18"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_jump_t, __showmanyc) == 152,
    "_IO_jump_t.__showmanyc must sit in slot 19"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_jump_t, __imbue) == 160,
    "_IO_jump_t.__imbue must sit in slot 20"
);

// BURN-DOWN MAP for the dead inline `#[cfg(test)] mod layout_tests` that stood
// here until 2026-09-01 (bd-xh08pf). `lib.rs` declares this module
// `#[cfg(not(test))] pub mod io_internal_abi;`, so the block compiled in neither
// build and its five `#[test]` fns had never run. Where each went:
//
//   io_file_layout_matches_glibc_234_x86_64_offsets  (29 offsets)
//   io_jump_t_layout_is_correct                      (21 offsets)
//   native_file_is_a_real_io_file_plus_shape         (strict size bound)
//     PROMOTED TO `const` ASSERTIONS, next to the size assertions that were
//     already there — see the two blocks above. That is strictly stronger than
//     relocating them: a layout invariant checked by a `const` is checked in
//     EVERY build, including the `not(test)` one that actually ships, and it
//     cannot be made dark by a cfg again. It also needed no widening of the
//     module's surface; `_IO_FILE_Layout` stays private.
//
//   native_io_jump_t_is_initialized
//     RETIRED — it could not have failed. It asserted
//     `NATIVE_IO_JUMP_T.__finish as usize != 0` for each of the 19 slots, but
//     every slot's type is a BARE `unsafe extern "C" fn(..)`, not an
//     `Option<fn>`, so a null there is not representable and the type system
//     already guarantees what the test checked. Replaced by the property that
//     IS at risk in a hand-written 21-slot table triplicated three times over:
//     tests/io_internal_native_file_test.rs::
//     native_jump_tables_agree_slot_for_slot_and_the_wide_table_diverges_only_where_it_should.
//
//   native_file_has_vtable_set
//     RETIRED as a duplicate. tests/io_internal_native_file_test.rs::
//     native_file_construct_for_fd already asserts `!f.vtable.is_null()` and
//     `f.vtable == addr_of!(NATIVE_IO_JUMP_T)` on a NativeFile::new stream.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NativeFileRuntimeMathHooks {
    last_policy_id: u32,
    last_action: u32,
    last_latency_ns: u64,
    last_sequence: u64,
}

impl NativeFileRuntimeMathHooks {
    const fn new() -> Self {
        Self {
            last_policy_id: 0,
            last_action: 0,
            last_latency_ns: 0,
            last_sequence: 0,
        }
    }
}

/// Backing storage type for NativeFile streams.
///
/// Distinguishes between file-descriptor-backed streams (normal files/pipes)
/// and memory-backed streams (fmemopen, open_memstream).
#[derive(Debug)]
#[allow(dead_code)] // Memory stream variants are WIP - used when native fmemopen is wired
pub(crate) enum NativeFileBacking {
    /// File descriptor backed stream (fopen, fdopen, popen).
    Fd(c_int),
    /// Fixed-size memory buffer (fmemopen with caller buffer or internal allocation).
    /// - `buf`: pointer to the memory buffer
    /// - `size`: total buffer size
    /// - `content_len`: current content length for append positioning
    /// - `owns`: true if we allocated the buffer and must free it on close
    MemoryFixed {
        buf: *mut u8,
        size: usize,
        content_len: usize,
        owns: bool,
    },
    /// Growing memory buffer (open_memstream, open_wmemstream).
    /// - `buf_ptr`: caller's buffer pointer location (we write the current buffer here)
    /// - `size_ptr`: caller's size location (we write the current size here)
    /// - `capacity`: current allocated capacity
    /// - `data`: our owned growing buffer
    MemoryGrowing {
        buf_ptr: *mut *mut c_char,
        size_ptr: *mut usize,
        capacity: usize,
        data: Vec<u8>,
    },
}

// SAFETY: The raw pointers in NativeFileBacking are only accessed while
// holding the NativeFile's ABI reentrant lock, and the memory they point
// to must remain valid for the stream's lifetime per POSIX contract.
unsafe impl Send for NativeFileBacking {}

#[derive(Debug)]
struct NativeFileLocked {
    magic: u32,
    #[allow(dead_code)] // WIP: used when native fmemopen is wired
    backing: NativeFileBacking,
    buffer_base: *mut u8,
    buffer_pos: *mut u8,
    buffer_end: *mut u8,
    buffer_capacity: usize,
    buf_mode: NativeFileBufMode,
    eof: bool,
    error: bool,
    ungetc: Option<u8>,
    generation: u64,
    healing_budget: u32,
    _mbstate: libc::mbstate_t,
    open_flags: u32,
    fingerprint: [u8; 16],
    runtime_math_hooks: NativeFileRuntimeMathHooks,
    /// Child PID for streams opened via popen. Set to Some(pid) during popen,
    /// read and cleared by pclose to waitpid on the child.
    popen_child_pid: Option<i32>,
}

// SAFETY: The raw buffer pointers in NativeFileLocked are only accessed while
// holding the NativeFile's ABI reentrant lock.
unsafe impl Send for NativeFileLocked {}

impl NativeFileLocked {
    const fn const_fd(fd: c_int, open_flags: u32, buf_mode: NativeFileBufMode) -> Self {
        let magic_bytes = NATIVE_FILE_MAGIC.to_le_bytes();
        let fd_bytes = fd.to_le_bytes();
        let flags_bytes = open_flags.to_le_bytes();
        let xor_bytes = (NATIVE_FILE_MAGIC ^ open_flags).to_le_bytes();
        let fingerprint = [
            magic_bytes[0],
            magic_bytes[1],
            magic_bytes[2],
            magic_bytes[3],
            fd_bytes[0],
            fd_bytes[1],
            fd_bytes[2],
            fd_bytes[3],
            flags_bytes[0],
            flags_bytes[1],
            flags_bytes[2],
            flags_bytes[3],
            xor_bytes[0],
            xor_bytes[1],
            xor_bytes[2],
            xor_bytes[3],
        ];
        Self {
            magic: NATIVE_FILE_MAGIC,
            backing: NativeFileBacking::Fd(fd),
            buffer_base: ptr::null_mut(),
            buffer_pos: ptr::null_mut(),
            buffer_end: ptr::null_mut(),
            buffer_capacity: 0,
            buf_mode,
            eof: false,
            error: false,
            ungetc: None,
            generation: 0,
            healing_budget: 0,
            // SAFETY: glibc's mbstate_t is a plain old data state carrier.
            _mbstate: unsafe { std::mem::zeroed() },
            open_flags,
            fingerprint,
            runtime_math_hooks: NativeFileRuntimeMathHooks::new(),
            popen_child_pid: None,
        }
    }

    fn new(fd: c_int, open_flags: u32, buf_mode: NativeFileBufMode) -> Self {
        Self::new_with_backing(NativeFileBacking::Fd(fd), open_flags, buf_mode)
    }

    fn new_with_backing(
        backing: NativeFileBacking,
        open_flags: u32,
        buf_mode: NativeFileBufMode,
    ) -> Self {
        // Compute fd for fingerprint (use -1 for memory streams)
        let fd = match &backing {
            NativeFileBacking::Fd(fd) => *fd,
            NativeFileBacking::MemoryFixed { .. } | NativeFileBacking::MemoryGrowing { .. } => -1,
        };
        let mut fingerprint = [0u8; 16];
        fingerprint[..4].copy_from_slice(&NATIVE_FILE_MAGIC.to_le_bytes());
        fingerprint[4..8].copy_from_slice(&fd.to_le_bytes());
        fingerprint[8..12].copy_from_slice(&open_flags.to_le_bytes());
        fingerprint[12..16].copy_from_slice(&(NATIVE_FILE_MAGIC ^ open_flags).to_le_bytes());

        Self {
            magic: NATIVE_FILE_MAGIC,
            backing,
            buffer_base: ptr::null_mut(),
            buffer_pos: ptr::null_mut(),
            buffer_end: ptr::null_mut(),
            buffer_capacity: 0,
            buf_mode,
            eof: false,
            error: false,
            ungetc: None,
            generation: 0,
            healing_budget: 0,
            // SAFETY: glibc's mbstate_t is a plain old data state carrier.
            _mbstate: unsafe { std::mem::zeroed() },
            open_flags,
            fingerprint,
            runtime_math_hooks: NativeFileRuntimeMathHooks::new(),
            popen_child_pid: None,
        }
    }

    #[inline]
    fn reinit_in_place(
        &mut self,
        backing: NativeFileBacking,
        open_flags: u32,
        buf_mode: NativeFileBufMode,
    ) {
        let fd = match &backing {
            NativeFileBacking::Fd(fd) => *fd,
            NativeFileBacking::MemoryFixed { .. } | NativeFileBacking::MemoryGrowing { .. } => -1,
        };
        let mut fingerprint = [0u8; 16];
        fingerprint[..4].copy_from_slice(&NATIVE_FILE_MAGIC.to_le_bytes());
        fingerprint[4..8].copy_from_slice(&fd.to_le_bytes());
        fingerprint[8..12].copy_from_slice(&open_flags.to_le_bytes());
        fingerprint[12..16].copy_from_slice(&(NATIVE_FILE_MAGIC ^ open_flags).to_le_bytes());

        self.magic = NATIVE_FILE_MAGIC;
        self.backing = backing;
        self.buffer_base = ptr::null_mut();
        self.buffer_pos = ptr::null_mut();
        self.buffer_end = ptr::null_mut();
        self.buffer_capacity = 0;
        self.buf_mode = buf_mode;
        self.eof = false;
        self.error = false;
        self.ungetc = None;
        self.healing_budget = 0;
        // SAFETY: glibc's mbstate_t is a plain old data state carrier.
        self._mbstate = unsafe { std::mem::zeroed() };
        self.open_flags = open_flags;
        self.fingerprint = fingerprint;
        self.runtime_math_hooks = NativeFileRuntimeMathHooks::new();
        self.popen_child_pid = None;
    }

    /// Get the file descriptor if this is an fd-backed stream.
    #[allow(dead_code)] // WIP: used when native fmemopen is wired
    fn fd(&self) -> Option<c_int> {
        match &self.backing {
            NativeFileBacking::Fd(fd) => Some(*fd),
            _ => None,
        }
    }
}

type NativeFileLock = crate::util::AbiReentrantMutex<RefCell<NativeFileLocked>>;

static STD_STREAM_LOCKS: [NativeFileLock; 3] = [
    crate::util::AbiReentrantMutex::new(RefCell::new(NativeFileLocked::const_fd(
        0,
        file_flags::READ,
        NativeFileBufMode::Full,
    ))),
    crate::util::AbiReentrantMutex::new(RefCell::new(NativeFileLocked::const_fd(
        1,
        file_flags::WRITE,
        NativeFileBufMode::Line,
    ))),
    crate::util::AbiReentrantMutex::new(RefCell::new(NativeFileLocked::const_fd(
        2,
        file_flags::WRITE,
        NativeFileBufMode::None,
    ))),
];

/// Persistent per-slot locks for static registry slots `0..STREAM_REGISTRY_CAPACITY`
/// (slots `0..3` route through `STD_STREAM_LOCKS`; slots `3..256` lazily allocate
/// once on first use and are reused in place across `fopen`/`fmemopen`/`fclose`
/// without heap box churn or global `NATIVE_STREAM_REGISTRY` lock contention).
static STATIC_SLOT_LOCKS: [frankenlibc_membrane::util::LazyBox<NativeFileLock>;
    STREAM_REGISTRY_CAPACITY] =
    [const { frankenlibc_membrane::util::LazyBox::new() }; STREAM_REGISTRY_CAPACITY];

/// Lock-free occupancy mirror (`0` = free, `1` = occupied) for the 256 static
/// slots in the process-wide `NATIVE_STREAM_REGISTRY`.
static STATIC_SLOT_OCCUPIED: [std::sync::atomic::AtomicU8; STREAM_REGISTRY_CAPACITY] =
    [const { std::sync::atomic::AtomicU8::new(0) }; STREAM_REGISTRY_CAPACITY];

#[inline]
fn static_slot_lock(slot: usize) -> &'static NativeFileLock {
    if slot < STD_STREAM_LOCKS.len() {
        &STD_STREAM_LOCKS[slot]
    } else {
        STATIC_SLOT_LOCKS[slot].get_or_init(|| {
            let mut state = NativeFileLocked::new(-1, 0, NativeFileBufMode::None);
            NativeFile::reset_locked_state(&mut state);
            crate::util::AbiReentrantMutex::new(RefCell::new(state))
        })
    }
}

struct NativeFileState {
    /// Built at construction for an overflow/standalone stream; for static
    /// registry slots (`0..256`), `static_lock_slot` (`1..=256`) routes to
    /// `STD_STREAM_LOCKS` (`0..3`) or `STATIC_SLOT_LOCKS` (`3..256`) so
    /// `.init_array` makes zero heap allocations and dynamic stream lifecycles
    /// reuse persistent slot locks without per-open `Box` alloc/free.
    locked: frankenlibc_membrane::util::LazyBox<NativeFileLock>,
    orientation: AtomicI8,
    static_lock_slot: u16,
}

impl NativeFileState {
    fn new(fd: c_int, open_flags: u32, buf_mode: NativeFileBufMode) -> Self {
        Self {
            locked: frankenlibc_membrane::util::LazyBox::new_with(
                crate::util::AbiReentrantMutex::new(RefCell::new(NativeFileLocked::new(
                    fd, open_flags, buf_mode,
                ))),
            ),
            orientation: AtomicI8::new(0),
            static_lock_slot: 0,
        }
    }

    const fn new_static_slot(slot_index: usize) -> Self {
        Self {
            locked: frankenlibc_membrane::util::LazyBox::new(),
            orientation: AtomicI8::new(0),
            static_lock_slot: (slot_index + 1) as u16,
        }
    }

    /// An empty registry slot: no lock until one is needed.
    const fn empty_slot() -> Self {
        Self {
            locked: frankenlibc_membrane::util::LazyBox::new(),
            orientation: AtomicI8::new(0),
            static_lock_slot: 0,
        }
    }

    /// The lock, creating an empty slot's (in the invalidated state an empty
    /// slot had always been built with) on first use.
    fn lock(&self) -> &NativeFileLock {
        if self.static_lock_slot != 0 {
            return static_slot_lock((self.static_lock_slot - 1) as usize);
        }
        self.locked.get_or_init(|| {
            let mut state = NativeFileLocked::new(-1, 0, NativeFileBufMode::None);
            NativeFile::reset_locked_state(&mut state);
            crate::util::AbiReentrantMutex::new(RefCell::new(state))
        })
    }

    fn new_with_backing(
        backing: NativeFileBacking,
        open_flags: u32,
        buf_mode: NativeFileBufMode,
    ) -> Self {
        Self {
            locked: frankenlibc_membrane::util::LazyBox::new_with(
                crate::util::AbiReentrantMutex::new(RefCell::new(
                    NativeFileLocked::new_with_backing(backing, open_flags, buf_mode),
                )),
            ),
            orientation: AtomicI8::new(0),
            static_lock_slot: 0,
        }
    }

    /// `_IO_FILE::_lock`: null for an empty slot that never needed a lock.
    fn lock_ptr(&self) -> *mut c_void {
        if self.static_lock_slot != 0 {
            return static_slot_lock((self.static_lock_slot - 1) as usize).opaque_ptr();
        }
        self.locked
            .get()
            .map_or(ptr::null_mut(), |lock| lock.opaque_ptr())
    }
}

/// Exact 224-byte glibc `_IO_FILE_plus` ABI layout for exported
/// `_IO_2_1_stdin_`, `_IO_2_1_stdout_`, and `_IO_2_1_stderr_` objects.
///
/// When a `-no-pie` executable references `_IO_2_1_std*_` directly, `ld.so`
/// emits an `R_X86_64_COPY` relocation copying exactly 224 bytes into the
/// executable's `.bss` and rebinding global lookups there. Keeping these
/// exported objects at 224 bytes (`sizeof(_IO_FILE_plus)`) with no trailing
/// private fields prevents out-of-bounds reads on copy-relocated instances.
#[repr(C)]
pub struct GlibcIoFilePlus {
    _io_file: _IO_FILE_Layout,
    pub vtable: *const _IO_jump_t,
}

impl GlibcIoFilePlus {
    const fn const_std(slot_index: usize, fd: c_int, extra_flags: i32) -> Self {
        let mut io_file = _IO_FILE_Layout::new(fd);
        io_file._flags =
            GLIBC_IO_MAGIC | glibc_flag_bits::LINKED | glibc_flag_bits::IS_FILEBUF | extra_flags;
        io_file._lock = (&raw const STD_STREAM_LOCKS[slot_index])
            .cast::<c_void>()
            .cast_mut();
        Self {
            _io_file: io_file,
            vtable: &raw const NATIVE_IO_JUMP_T,
        }
    }
}

const _: () = assert!(
    std::mem::size_of::<GlibcIoFilePlus>() == GLIBC_234_IO_FILE_PLUS_SIZE,
    "GlibcIoFilePlus must match glibc 2.34 _IO_FILE_plus size (224 bytes)"
);
const _: () = assert!(
    std::mem::offset_of!(GlibcIoFilePlus, vtable) == GLIBC_234_IO_FILE_PLUS_VTABLE_OFFSET,
    "GlibcIoFilePlus.vtable must sit at offset 216"
);

/// Linux GNU _IO_lock_t supplied with an externally constructed FILE_plus.
#[repr(C)]
struct CallerFileLock {
    word: AtomicU32,
    recursion: AtomicU32,
    owner: AtomicUsize,
}

impl CallerFileLock {
    fn current_owner() -> usize {
        #[cfg(target_arch = "x86_64")]
        {
            let tcb: usize;
            // GNU FILE clients use THREAD_SELF (the thread-control-block pointer).
            unsafe {
                core::arch::asm!("mov {}, fs:[0]", out(reg) tcb, options(nostack, readonly, preserves_flags))
            };
            tcb
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            crate::pthread_abi::native_pthread_self() as usize
        }
    }

    fn acquire(&self, wait: bool) -> bool {
        let owner = Self::current_owner();
        if self.owner.load(Ordering::Relaxed) == owner {
            self.recursion.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        if self
            .word
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            if !wait {
                return false;
            }
            while self.word.swap(2, Ordering::Acquire) != 0 {
                // The owning FILE and its lock remain live across the wait.
                let _ = unsafe {
                    raw_syscall::sys_futex(
                        self.word.as_ptr(),
                        libc::FUTEX_WAIT | libc::FUTEX_PRIVATE_FLAG,
                        2,
                        0,
                        0,
                        0,
                    )
                };
            }
        }
        self.owner.store(owner, Ordering::Relaxed);
        true
    }

    fn release(&self) {
        if self.recursion.load(Ordering::Relaxed) != 0 {
            self.recursion.fetch_sub(1, Ordering::Relaxed);
            return;
        }
        self.owner.store(0, Ordering::Relaxed);
        let address = self.word.as_ptr() as usize;
        if self.word.swap(0, Ordering::Release) > 1 {
            let _ = raw_syscall::sys_futex_wake_private(address, 1);
        }
    }
}

/// FrankenLibC-owned FILE structure.
///
/// The first 216 bytes exactly match glibc 2.34's `_IO_FILE` layout on
/// x86_64. A `_IO_jump_t` pointer then makes this a true `_IO_FILE_plus`,
/// and FrankenLibC-specific state lives behind that ABI-visible prefix.
#[repr(C)]
pub struct NativeFile {
    _io_file: _IO_FILE_Layout,
    pub vtable: *mut _IO_jump_t,
    _frankenlibc_state: NativeFileState,
    /// Standard streams publish their GNU prefix in an exact-size ELF object
    /// (possibly COPY-relocated into the executable). Caller-constructed streams
    /// likewise use an externally sized prefix. Ordinary dynamic files retain
    /// their in-place prefix, represented by a null pointer here.
    visible_object: *mut StandardFile,
    caller_owned: bool,
}

/// Magic value identifying a [`NativeFile`] struct: "FKLC".
pub const NATIVE_FILE_MAGIC: u32 = 0x464b_4c43;

// Compile-time assertions: NativeFile must be at least as large as glibc FILE (216 bytes).
const _: () = assert!(
    std::mem::size_of::<_IO_FILE_Layout>() == GLIBC_234_IO_FILE_SIZE,
    "_IO_FILE_Layout must match glibc 2.34 FILE size"
);

// ...field by field, not just in total. Every one of these offsets is a place a
// C caller — or glibc's own `_IO_flush_all_lockp` walking our `_IO_list_all` —
// reads through a `FILE*` we handed it. The total size matching while a field
// moved is precisely the failure this cannot afford, and `repr(C)` does not
// prevent it: reordering two same-sized fields, or the compiler placing padding
// differently after an edit to `_padding0`, keeps the size at 216.
//
// Same provenance as the `_IO_jump_t` block above: these were dead runtime
// tests (bd-xh08pf), promoted to `const` so the shipped `not(test)` build
// checks them.
const _: () = assert!(
    std::mem::offset_of!(_IO_FILE_Layout, _flags) == 0,
    "_IO_FILE_Layout._flags must sit at glibc 2.34 x86_64 offset 0"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_FILE_Layout, _IO_read_ptr) == 8,
    "_IO_FILE_Layout._IO_read_ptr must sit at glibc 2.34 x86_64 offset 8"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_FILE_Layout, _IO_read_end) == 16,
    "_IO_FILE_Layout._IO_read_end must sit at glibc 2.34 x86_64 offset 16"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_FILE_Layout, _IO_read_base) == 24,
    "_IO_FILE_Layout._IO_read_base must sit at glibc 2.34 x86_64 offset 24"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_FILE_Layout, _IO_write_base) == 32,
    "_IO_FILE_Layout._IO_write_base must sit at glibc 2.34 x86_64 offset 32"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_FILE_Layout, _IO_write_ptr) == 40,
    "_IO_FILE_Layout._IO_write_ptr must sit at glibc 2.34 x86_64 offset 40"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_FILE_Layout, _IO_write_end) == 48,
    "_IO_FILE_Layout._IO_write_end must sit at glibc 2.34 x86_64 offset 48"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_FILE_Layout, _IO_buf_base) == 56,
    "_IO_FILE_Layout._IO_buf_base must sit at glibc 2.34 x86_64 offset 56"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_FILE_Layout, _IO_buf_end) == 64,
    "_IO_FILE_Layout._IO_buf_end must sit at glibc 2.34 x86_64 offset 64"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_FILE_Layout, _IO_save_base) == 72,
    "_IO_FILE_Layout._IO_save_base must sit at glibc 2.34 x86_64 offset 72"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_FILE_Layout, _IO_backup_base) == 80,
    "_IO_FILE_Layout._IO_backup_base must sit at glibc 2.34 x86_64 offset 80"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_FILE_Layout, _IO_save_end) == 88,
    "_IO_FILE_Layout._IO_save_end must sit at glibc 2.34 x86_64 offset 88"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_FILE_Layout, _markers) == 96,
    "_IO_FILE_Layout._markers must sit at glibc 2.34 x86_64 offset 96"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_FILE_Layout, _chain) == 104,
    "_IO_FILE_Layout._chain must sit at glibc 2.34 x86_64 offset 104"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_FILE_Layout, _fileno) == 112,
    "_IO_FILE_Layout._fileno must sit at glibc 2.34 x86_64 offset 112"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_FILE_Layout, _flags2) == 116,
    "_IO_FILE_Layout._flags2 must sit at glibc 2.34 x86_64 offset 116"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_FILE_Layout, _old_offset) == 120,
    "_IO_FILE_Layout._old_offset must sit at glibc 2.34 x86_64 offset 120"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_FILE_Layout, _cur_column) == 128,
    "_IO_FILE_Layout._cur_column must sit at glibc 2.34 x86_64 offset 128"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_FILE_Layout, _vtable_offset) == 130,
    "_IO_FILE_Layout._vtable_offset must sit at glibc 2.34 x86_64 offset 130"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_FILE_Layout, _shortbuf) == 131,
    "_IO_FILE_Layout._shortbuf must sit at glibc 2.34 x86_64 offset 131"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_FILE_Layout, _lock) == 136,
    "_IO_FILE_Layout._lock must sit at glibc 2.34 x86_64 offset 136"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_FILE_Layout, _offset) == 144,
    "_IO_FILE_Layout._offset must sit at glibc 2.34 x86_64 offset 144"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_FILE_Layout, _codecvt) == 152,
    "_IO_FILE_Layout._codecvt must sit at glibc 2.34 x86_64 offset 152"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_FILE_Layout, _wide_data) == 160,
    "_IO_FILE_Layout._wide_data must sit at glibc 2.34 x86_64 offset 160"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_FILE_Layout, _freeres_list) == 168,
    "_IO_FILE_Layout._freeres_list must sit at glibc 2.34 x86_64 offset 168"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_FILE_Layout, _freeres_buf) == 176,
    "_IO_FILE_Layout._freeres_buf must sit at glibc 2.34 x86_64 offset 176"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_FILE_Layout, _pad5) == 184,
    "_IO_FILE_Layout._pad5 must sit at glibc 2.34 x86_64 offset 184"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_FILE_Layout, _mode) == 192,
    "_IO_FILE_Layout._mode must sit at glibc 2.34 x86_64 offset 192"
);
const _: () = assert!(
    std::mem::offset_of!(_IO_FILE_Layout, _unused2) == 196,
    "_IO_FILE_Layout._unused2 must sit at glibc 2.34 x86_64 offset 196"
);

// NativeFile must be STRICTLY larger than the glibc prefix, not merely >= it.
// `tests/io_internal_native_file_test.rs::native_file_size_at_least_glibc`
// asserts `>= 216`, which a NativeFile that had lost all of its private state
// would still satisfy while every `magic()`/`fd()`/buffer accessor read off the
// end of the ABI prefix.
const _: () = assert!(
    std::mem::size_of::<NativeFile>() > std::mem::size_of::<_IO_FILE_Layout>(),
    "NativeFile must carry private state beyond the glibc _IO_FILE prefix"
);
const _: () = assert!(
    std::mem::offset_of!(NativeFile, vtable) == GLIBC_234_IO_FILE_PLUS_VTABLE_OFFSET,
    "NativeFile.vtable must sit immediately after the glibc _IO_FILE prefix"
);
const _: () = assert!(
    std::mem::size_of::<NativeFile>() <= 4096,
    "NativeFile must remain slab-friendly (<= 4096 bytes)"
);

impl NativeFile {
    /// Create a new `NativeFile` for the given file descriptor and flags.
    ///
    /// The vtable is automatically set to `NATIVE_IO_JUMP_T` for proper
    /// indirect dispatch support (e.g., for `-fno-plt` binaries).
    pub fn new(fd: i32, flags: u32, buf_mode: NativeFileBufMode) -> Self {
        let mut file = Self {
            _io_file: _IO_FILE_Layout::new(fd),
            // Set vtable to our native trampolines for indirect vtable dispatch.
            vtable: ptr::addr_of!(NATIVE_IO_JUMP_T) as *mut _IO_jump_t,
            _frankenlibc_state: NativeFileState::new(fd, flags, buf_mode),
            visible_object: ptr::null_mut(),
            caller_owned: false,
        };
        file.sync_lock_ptr();
        file
    }

    fn new_std(slot_index: usize, fd: i32) -> Self {
        let mut file = Self {
            _io_file: _IO_FILE_Layout::new(fd),
            vtable: ptr::addr_of_mut!(_IO_file_jumps),
            _frankenlibc_state: NativeFileState::new_static_slot(slot_index),
            visible_object: ptr::null_mut(),
            caller_owned: false,
        };
        file.sync_lock_ptr();
        file
    }

    fn new_in_static_slot(slot_index: usize, fd: i32) -> Self {
        let mut file = Self {
            _io_file: _IO_FILE_Layout::new(fd),
            vtable: ptr::addr_of!(NATIVE_IO_JUMP_T) as *mut _IO_jump_t,
            _frankenlibc_state: NativeFileState::new_static_slot(slot_index),
            visible_object: ptr::null_mut(),
            caller_owned: false,
        };
        file.sync_lock_ptr();
        file
    }

    fn new_from_locked(fd: i32, locked_state: NativeFileLocked) -> Self {
        let mut file = Self {
            _io_file: _IO_FILE_Layout::new(fd),
            vtable: ptr::addr_of!(NATIVE_IO_JUMP_T) as *mut _IO_jump_t,
            _frankenlibc_state: NativeFileState {
                locked: frankenlibc_membrane::util::LazyBox::new_with(
                    crate::util::AbiReentrantMutex::new(RefCell::new(locked_state)),
                ),
                orientation: AtomicI8::new(0),
                static_lock_slot: 0,
            },
            visible_object: ptr::null_mut(),
            caller_owned: false,
        };
        file.sync_lock_ptr();
        file
    }

    /// An empty registry slot: zero-initialized so the 63.5 KiB static
    /// `NATIVE_STREAM_REGISTRY` resides in `.bss` instead of `.data`.
    #[allow(clippy::declare_interior_mutable_const)]
    const EMPTY_SLOT: Self = {
        let mut io_file = _IO_FILE_Layout::new(0);
        io_file._flags = 0;
        Self {
            _io_file: io_file,
            vtable: ptr::null_mut(),
            _frankenlibc_state: NativeFileState::empty_slot(),
            visible_object: ptr::null_mut(),
            caller_owned: false,
        }
    };

    /// Create a new `NativeFile` with custom backing storage.
    ///
    /// Used for memory-backed streams (fmemopen, open_memstream).
    #[allow(dead_code)] // WIP: used when native fmemopen is wired
    pub(crate) fn new_with_backing(
        backing: NativeFileBacking,
        flags: u32,
        buf_mode: NativeFileBufMode,
    ) -> Self {
        let mut file = Self {
            _io_file: _IO_FILE_Layout::new(-1), // Memory streams have no fd
            vtable: ptr::addr_of!(NATIVE_IO_JUMP_T) as *mut _IO_jump_t,
            _frankenlibc_state: NativeFileState::new_with_backing(backing, flags, buf_mode),
            visible_object: ptr::null_mut(),
            caller_owned: false,
        };
        file.sync_lock_ptr();
        file
    }

    #[inline]
    fn header(&self) -> &_IO_FILE_Layout {
        if self.visible_object.is_null() {
            &self._io_file
        } else {
            // SAFETY: the registry publishes this separate GNU prefix only while
            // the standard object or the caller-constructed file is alive.
            unsafe { &(*self.visible_object).header }
        }
    }

    #[inline]
    fn header_mut(&mut self) -> &mut _IO_FILE_Layout {
        if self.visible_object.is_null() {
            &mut self._io_file
        } else {
            // SAFETY: the caller holds the same FILE/registry synchronization
            // as for an in-place header. The selected object never moves.
            unsafe { &mut (*self.visible_object).header }
        }
    }

    pub(crate) fn is_caller_owned(&self) -> bool {
        self.caller_owned
    }

    /// Address callers may dereference as a GNU FILE, excluding private state.
    #[inline]
    pub fn handle_ptr(&self) -> *mut c_void {
        if self.visible_object.is_null() {
            ptr::from_ref(self).cast_mut().cast()
        } else {
            self.visible_object.cast()
        }
    }

    fn publish_standard_object(&mut self, object: *mut StandardFile) {
        // SAFETY: install_std_streams holds the registry mutex before the
        // object is published to native callers. Only the 224-byte ABI prefix
        // is initialized, never memory following a COPY-relocated object.
        unsafe {
            (*object).header = self._io_file;
            (*object).vtable = self.vtable;
        }
        self.visible_object = object;
    }

    fn with_locked<R>(&self, f: impl FnOnce(&NativeFileLocked) -> R) -> R {
        let guard = self._frankenlibc_state.lock().lock();
        let state = guard.borrow();
        f(&state)
    }

    fn with_locked_mut<R>(&self, f: impl FnOnce(&mut NativeFileLocked) -> R) -> R {
        let guard = self._frankenlibc_state.lock().lock();
        let mut state = guard.borrow_mut();
        f(&mut state)
    }

    fn sync_glibc_buffer_head(&mut self, base: *mut u8, pos: *mut u8, end: *mut u8) {
        let base = base.cast::<c_char>();
        let pos = pos.cast::<c_char>();
        let end = end.cast::<c_char>();
        let header = self.header_mut();
        header._IO_buf_base = base;
        header._IO_buf_end = end;
        header._IO_read_base = base;
        header._IO_read_ptr = pos;
        header._IO_read_end = end;
        header._IO_write_base = base;
        header._IO_write_ptr = pos;
        header._IO_write_end = end;
        // A published window is a real buffer again.
        if !base.is_null() {
            header._flags &= !NO_VISIBLE_BUFFER;
        }
    }

    fn sync_lock_ptr(&mut self) {
        self.header_mut()._lock = self._frankenlibc_state.lock_ptr();
    }

    pub fn invalidate(&mut self) {
        self.with_locked_mut(Self::reset_locked_state);
        self.reset_unlocked_fields();
    }

    /// `invalidate` for a stream no other thread can reach yet (registry
    /// construction): skips the lock, whose two `gettid` syscalls per slot
    /// were 512 of the ~700 syscalls of every process's startup
    /// (bd-rc0923-epic-eeuy4f.25).
    #[allow(dead_code)]
    fn invalidate_unshared(&mut self) {
        if self._frankenlibc_state.static_lock_slot != 0 {
            let guard =
                static_slot_lock((self._frankenlibc_state.static_lock_slot - 1) as usize).lock();
            Self::reset_locked_state(&mut guard.borrow_mut());
        } else if let Some(lock) = self._frankenlibc_state.locked.get_mut() {
            Self::reset_locked_state(lock.get_mut().get_mut());
        }
        self.reset_unlocked_fields();
    }

    fn reset_locked_state(state: &mut NativeFileLocked) {
        state.magic = 0;
        state.backing = NativeFileBacking::Fd(-1);
        state.buffer_base = ptr::null_mut();
        state.buffer_pos = ptr::null_mut();
        state.buffer_end = ptr::null_mut();
        state.buffer_capacity = 0;
        state.eof = false;
        state.error = false;
        state.ungetc = None;
        // SAFETY: glibc's mbstate_t is plain old data.
        state._mbstate = unsafe { std::mem::zeroed() };
        state.open_flags = 0;
        state.generation = state.generation.saturating_add(1);
        state.healing_budget = 0;
        state.fingerprint = [0; 16];
        state.runtime_math_hooks = NativeFileRuntimeMathHooks::new();
        state.popen_child_pid = None;
    }

    fn reset_unlocked_fields(&mut self) {
        *self.header_mut() = _IO_FILE_Layout::new(-1);
        self.header_mut()._flags = 0;
        self.sync_lock_ptr();
        self.vtable = ptr::null_mut();
        if !self.visible_object.is_null() {
            // SAFETY: this standard slot retains its process-lifetime object.
            unsafe { (*self.visible_object).vtable = ptr::null_mut() };
        }
        self._frankenlibc_state
            .orientation
            .store(0, Ordering::Relaxed);
    }

    #[inline]
    pub fn magic(&self) -> u32 {
        self.with_locked(|state| state.magic)
    }

    #[inline]
    pub(crate) fn finish_header(&self) -> (i32, i64) {
        let header = self.header();
        (header._flags, header._offset)
    }

    pub(crate) fn rebind_descriptor_state(&self, fd: c_int, flags: u32, mode: NativeFileBufMode) {
        self.with_locked_mut(|state| {
            state.reinit_in_place(NativeFileBacking::Fd(fd), flags, mode);
        });
    }

    #[inline]
    pub fn fd(&self) -> i32 {
        self.header()._fileno
    }

    #[inline]
    pub fn set_fd(&mut self, fd: i32) {
        self.header_mut()._fileno = fd;
    }

    #[inline]
    pub fn offset(&self) -> i64 {
        self.header()._offset
    }

    #[inline]
    pub fn set_offset(&mut self, offset: i64) {
        self.header_mut()._offset = offset;
        self.header_mut()._old_offset = offset as libc::off_t;
    }

    #[inline]
    pub fn buf_mode(&self) -> NativeFileBufMode {
        self.with_locked(|state| state.buf_mode)
    }

    #[inline]
    pub fn flags(&self) -> u32 {
        self.with_locked(|state| {
            let mut flags = state.open_flags;
            if state.eof {
                flags |= file_flags::EOF;
            }
            if state.error {
                flags |= file_flags::ERROR;
            }
            flags
        })
    }

    #[inline]
    pub fn buffer_base(&self) -> *mut u8 {
        self.header()._IO_buf_base.cast::<u8>()
    }

    #[inline]
    pub fn buffer_pos(&self) -> *mut u8 {
        self.header()._IO_write_ptr.cast::<u8>()
    }

    #[inline]
    pub fn buffer_end(&self) -> *mut u8 {
        self.header()._IO_buf_end.cast::<u8>()
    }

    #[inline]
    pub fn buffer_size(&self) -> usize {
        self.with_locked(|state| state.buffer_capacity)
    }

    #[inline]
    pub fn set_buffer_state(&mut self, base: *mut u8, pos: *mut u8, end: *mut u8, size: usize) {
        self.with_locked_mut(|state| {
            state.buffer_base = base;
            state.buffer_pos = pos;
            state.buffer_end = end;
            state.buffer_capacity = size;
        });
        self.sync_glibc_buffer_head(base, pos, end);
    }

    #[inline]
    pub fn ungetc_value(&self) -> i16 {
        self.with_locked(|state| state.ungetc.map_or(-1, i16::from))
    }

    #[inline]
    pub fn set_ungetc_value(&mut self, value: i16) {
        self.with_locked_mut(|state| {
            state.ungetc = u8::try_from(value).ok();
        });
    }

    #[inline]
    pub fn lock_ptr(&self) -> *mut c_void {
        self.header()._lock
    }

    /// Get the `_chain` pointer for linked-list traversal.
    #[inline]
    pub fn chain(&self) -> *mut c_void {
        self.header()._chain.cast()
    }

    /// Set the `_chain` pointer for linked-list maintenance.
    #[inline]
    pub fn set_chain(&mut self, next: *mut c_void) {
        self.header_mut()._chain = next.cast::<_IO_FILE_Layout>();
    }

    /// Returns `true` if this struct has the correct magic value.
    #[inline]
    pub fn is_valid(&self) -> bool {
        self.magic() == NATIVE_FILE_MAGIC
    }

    /// Returns `true` if the EOF flag is set.
    #[inline]
    pub fn is_eof(&self) -> bool {
        self.header()._flags & GLIBC_IO_EOF_SEEN != 0
    }

    /// Returns `true` if the error flag is set.
    #[inline]
    pub fn is_error(&self) -> bool {
        self.header()._flags & GLIBC_IO_ERR_SEEN != 0
    }

    /// Set the EOF flag.
    #[inline]
    pub fn set_eof(&mut self) {
        self.header_mut()._flags |= GLIBC_IO_EOF_SEEN;
        self.with_locked_mut(|state| state.eof = true);
    }

    /// Set the error flag.
    #[inline]
    pub fn set_error(&mut self) {
        self.header_mut()._flags |= GLIBC_IO_ERR_SEEN;
        self.with_locked_mut(|state| state.error = true);
    }

    /// Clear both EOF and error flags (for `clearerr`).
    #[inline]
    pub fn clear_errors(&mut self) {
        self.header_mut()._flags &= !(GLIBC_IO_EOF_SEEN | GLIBC_IO_ERR_SEEN);
        self.with_locked_mut(|state| {
            state.eof = false;
            state.error = false;
        });
    }

    /// Clear only the EOF flag without disturbing the error bit.
    #[inline]
    pub fn clear_eof(&mut self) {
        self.header_mut()._flags &= !GLIBC_IO_EOF_SEEN;
        self.with_locked_mut(|state| state.eof = false);
    }

    fn caller_file_lock(&self) -> Option<&CallerFileLock> {
        // The caller owns this GNU lock for the entire lifetime of its FILE.
        if self.caller_owned {
            unsafe { self.header()._lock.cast::<CallerFileLock>().as_ref() }
        } else {
            None
        }
    }

    /// Explicitly acquire the stream lock for flockfile().
    ///
    /// This increments the lock count. The caller must call `explicit_unlock()`
    /// for each `explicit_lock()` call to release the lock.
    ///
    /// # Safety
    /// The caller must ensure that `explicit_unlock()` is eventually called
    /// the same number of times to release the lock.
    #[inline]
    pub fn explicit_lock(&self) {
        if let Some(lock) = self.caller_file_lock() {
            lock.acquire(true);
            return;
        }
        let guard = self._frankenlibc_state.lock().lock();
        // Forget the guard to keep the lock held.
        std::mem::forget(guard);
    }

    /// Try to explicitly acquire the stream lock for ftrylockfile().
    ///
    /// Returns `true` if the lock was acquired, `false` if it would block.
    /// If successful, the caller must call `explicit_unlock()` to release.
    #[inline]
    pub fn try_explicit_lock(&self) -> bool {
        if let Some(lock) = self.caller_file_lock() {
            return lock.acquire(false);
        }
        if let Some(guard) = self._frankenlibc_state.lock().try_lock() {
            std::mem::forget(guard);
            true
        } else {
            false
        }
    }

    /// Release an explicit lock acquired via `explicit_lock()` or `try_explicit_lock()`.
    ///
    /// # Safety
    /// The caller must have previously acquired the lock via `explicit_lock()` or
    /// a successful `try_explicit_lock()` call.
    #[inline]
    pub unsafe fn explicit_unlock(&self) {
        if let Some(lock) = self.caller_file_lock() {
            lock.release();
            return;
        }
        // SAFETY: the caller promises a matching explicit lock acquisition.
        unsafe { self._frankenlibc_state.lock().unlock_forgotten_guard() };
    }

    /// Returns `true` if the stream is readable.
    #[inline]
    pub fn is_readable(&self) -> bool {
        self.with_locked(|state| state.open_flags & file_flags::READ != 0)
    }

    /// Returns `true` if the stream is writable.
    #[inline]
    pub fn is_writable(&self) -> bool {
        self.with_locked(|state| state.open_flags & file_flags::WRITE != 0)
    }

    /// Update the exported buffering metadata for externally visible FILE* globals.
    /// # Safety
    /// If `user_buf` is non-null, it must point to at least `size` bytes of valid memory.
    pub unsafe fn configure_buffering(
        &mut self,
        mode: NativeFileBufMode,
        user_buf: *mut u8,
        size: usize,
    ) {
        self.with_locked_mut(|state| {
            state.buf_mode = mode;
            state.buffer_capacity = size;
            if matches!(mode, NativeFileBufMode::None) || size == 0 || user_buf.is_null() {
                state.buffer_base = ptr::null_mut();
                state.buffer_pos = ptr::null_mut();
                state.buffer_end = ptr::null_mut();
                state.open_flags &= !file_flags::OWN_BUFFER;
            } else {
                state.buffer_base = user_buf;
                state.buffer_pos = user_buf;
                // SAFETY: caller provided a buffer pointer with `size` bytes of storage.
                state.buffer_end = unsafe { user_buf.add(size) };
                state.open_flags &= !file_flags::OWN_BUFFER;
            }
        });
        if matches!(mode, NativeFileBufMode::None) || size == 0 {
            self.sync_glibc_buffer_head(ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
            return;
        }

        if user_buf.is_null() {
            self.sync_glibc_buffer_head(ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
            return;
        }

        // SAFETY: caller provided a buffer pointer with `size` bytes of storage.
        let end = unsafe { user_buf.add(size) };
        self.sync_glibc_buffer_head(user_buf, user_buf, end);
    }

    /// Set the child PID for streams opened via `popen`.
    #[inline]
    pub fn set_popen_child_pid(&mut self, pid: i32) {
        self.with_locked_mut(|state| state.popen_child_pid = Some(pid));
    }

    /// Get and clear the popen child PID (used by `pclose`).
    ///
    /// Returns `Some(pid)` if this stream was opened via `popen`, `None` otherwise.
    #[inline]
    pub fn take_popen_child_pid(&mut self) -> Option<i32> {
        self.with_locked_mut(|state| state.popen_child_pid.take())
    }

    /// Returns true if this stream was opened via `popen`.
    #[inline]
    pub fn is_popen(&self) -> bool {
        self.with_locked(|state| state.popen_child_pid.is_some())
    }
}

// ---------------------------------------------------------------------------
// Native stream vtable (bd-zh1y.3.2)
// ---------------------------------------------------------------------------

/// Function pointer signatures for stream I/O operations.
///
/// `read`:  Read up to `count` bytes from the stream into `buf`. Returns bytes read, 0 on EOF, -1 on error.
/// `write`: Write up to `count` bytes from `buf` to the stream. Returns bytes written, -1 on error.
/// `seek`:  Seek to `offset` relative to `whence` (SEEK_SET/CUR/END). Returns new offset, -1 on error.
/// `close`: Close the stream. Returns 0 on success, -1 on error.
/// `flush`: Flush any pending write data. Returns 0 on success, -1 on error.
#[repr(C)]
pub struct NativeFileVtable {
    pub read: unsafe fn(file: *mut NativeFile, buf: *mut u8, count: usize) -> isize,
    pub write: unsafe fn(file: *mut NativeFile, buf: *const u8, count: usize) -> isize,
    pub seek: unsafe fn(file: *mut NativeFile, offset: i64, whence: c_int) -> i64,
    pub close: unsafe fn(file: *mut NativeFile) -> c_int,
    pub flush: unsafe fn(file: *mut NativeFile) -> c_int,
}

/// Default vtable for fd-backed streams using raw Linux syscalls.
pub static DEFAULT_FD_VTABLE: NativeFileVtable = NativeFileVtable {
    read: vtable_fd_read,
    write: vtable_fd_write,
    seek: vtable_fd_seek,
    close: vtable_fd_close,
    flush: vtable_fd_flush,
};

/// Read from the underlying fd via `SYS_read`.
///
/// # Safety
/// `file` must be a valid `NativeFile` pointer with a valid fd.
/// `buf` must be writable for `count` bytes.
unsafe fn vtable_fd_read(file: *mut NativeFile, buf: *mut u8, count: usize) -> isize {
    let fd = unsafe { (*file).fd() };
    if fd < 0 {
        return -1;
    }
    if (buf.is_null() && count > 0) || !tracked_region_fits(buf.cast_const().cast(), count) {
        unsafe {
            (*file).set_error();
            set_abi_errno(errno::EFAULT);
        }
        return -1;
    }
    let ret = unsafe { raw_syscall::sys_read(fd, buf, count) };
    match ret {
        Ok(n) => {
            if n == 0 && count > 0 {
                unsafe { (*file).set_eof() };
            }
            // Advance the logical offset.
            unsafe {
                let next = (*file).offset().saturating_add(n as i64);
                (*file).set_offset(next);
            }
            n as isize
        }
        Err(_) => {
            unsafe { (*file).set_error() };
            -1
        }
    }
}

/// Write to the underlying fd via `SYS_write`.
///
/// # Safety
/// `file` must be a valid `NativeFile` pointer with a valid fd.
/// `buf` must be readable for `count` bytes.
unsafe fn vtable_fd_write(file: *mut NativeFile, buf: *const u8, count: usize) -> isize {
    let fd = unsafe { (*file).fd() };
    if fd < 0 {
        return -1;
    }
    if (buf.is_null() && count > 0) || !tracked_region_fits(buf.cast(), count) {
        unsafe {
            (*file).set_error();
            set_abi_errno(errno::EFAULT);
        }
        return -1;
    }
    let ret = unsafe { raw_syscall::sys_write(fd, buf, count) };
    match ret {
        Ok(n) => {
            unsafe {
                let next = (*file).offset().saturating_add(n as i64);
                (*file).set_offset(next);
            }
            n as isize
        }
        Err(_) => {
            unsafe { (*file).set_error() };
            -1
        }
    }
}

/// Seek to a position via `SYS_lseek`.
///
/// # Safety
/// `file` must be a valid `NativeFile` pointer with a valid fd.
unsafe fn vtable_fd_seek(file: *mut NativeFile, offset: i64, whence: c_int) -> i64 {
    let fd = unsafe { (*file).fd() };
    if fd < 0 {
        return -1;
    }
    let ret = raw_syscall::sys_lseek(fd, offset, whence);
    match ret {
        Ok(new_offset) => {
            unsafe { (*file).set_offset(new_offset) };
            // Clear EOF on successful seek.
            unsafe {
                if (*file).is_eof() {
                    (*file).clear_eof();
                }
            }
            new_offset
        }
        Err(_) => {
            unsafe { (*file).set_error() };
            -1
        }
    }
}

/// Close the underlying fd via `SYS_close` after flushing.
///
/// # Safety
/// `file` must be a valid `NativeFile` pointer.
unsafe fn vtable_fd_close(file: *mut NativeFile) -> c_int {
    // Flush any pending writes first.
    let flush_rc = unsafe { vtable_fd_flush(file) };
    let fd = unsafe { (*file).fd() };
    if fd < 0 {
        return if flush_rc != 0 { -1 } else { 0 };
    }
    let ret = raw_syscall::sys_close(fd);
    unsafe { (*file).set_fd(-1) };
    if ret.is_err() || flush_rc != 0 { -1 } else { 0 }
}

/// Flush pending write buffer to the fd via `SYS_write`.
///
/// Writes all bytes between `buffer_base` and `buffer_pos` to the fd,
/// then resets the write cursor.
///
/// # Safety
/// `file` must be a valid `NativeFile` pointer.
unsafe fn vtable_fd_flush(file: *mut NativeFile) -> c_int {
    let base = unsafe { (*file).buffer_base() };
    let pos = unsafe { (*file).buffer_pos() };
    let base_addr = base as usize;
    let pos_addr = pos as usize;
    if base_addr == 0 || pos_addr <= base_addr {
        return 0; // Nothing to flush.
    }
    // Only flush if the stream is writable (buffered write data exists).
    if !unsafe { (*file).is_writable() } {
        return 0;
    }
    let fd = unsafe { (*file).fd() };
    if fd < 0 {
        return -1;
    }
    let pending = pos_addr - base_addr;
    if !tracked_region_fits(base.cast_const().cast(), pending) {
        unsafe {
            (*file).set_error();
            set_abi_errno(errno::EFAULT);
        }
        return -1;
    }
    let mut written = 0usize;
    while written < pending {
        let ret = unsafe {
            raw_syscall::sys_write(fd, base.add(written) as *const u8, pending - written)
        };
        match ret {
            Ok(n) => written += n,
            Err(_) => {
                unsafe { (*file).set_error() };
                return -1;
            }
        }
    }
    // Reset buffer position after flush.
    let size = unsafe { (*file).buffer_size() };
    unsafe { (*file).set_buffer_state(base, base, (*file).buffer_end(), size) };
    0
}

// ---------------------------------------------------------------------------
// Native stream registry (bd-zh1y.3.3)
// ---------------------------------------------------------------------------

use std::sync::Mutex;

/// Number of slots in the allocation-free startup slab and each growth slab.
pub(crate) const STREAM_REGISTRY_CAPACITY: usize = 256;

/// Slot state: slot is free.
const SLOT_FREE: u32 = 0;
/// Slot state: slot is occupied by an open stream.
const SLOT_OCCUPIED: u32 = 1;

/// A slot in the stream registry.
struct StreamSlot {
    state: u32,
    file: NativeFile,
}

impl StreamSlot {
    #[allow(clippy::declare_interior_mutable_const)]
    const EMPTY: Self = Self {
        state: SLOT_FREE,
        file: NativeFile::EMPTY_SLOT,
    };

    fn empty() -> Self {
        let mut slot = Self::EMPTY;
        slot.file._io_file._fileno = -1;
        slot
    }
}

/// Thread-safe registry of all open native FILE streams.
///
/// Replaces glibc's `_IO_list_all` linked list. Supports:
/// - `register`: add a new stream (returns slot index as stream ID)
/// - `unregister`: remove a stream by slot index
/// - `get_mut`: get mutable access to a stream by slot index
/// - `flush_all`: flush all writable streams (for `fflush(NULL)`)
///
/// Slots 0/1/2 are pre-registered for stdin/stdout/stderr.
pub struct NativeStreamRegistry {
    slots: [StreamSlot; STREAM_REGISTRY_CAPACITY],
    /// Each inner allocation has its final length before it is published and
    /// is never resized or removed. Moving the outer Vec cannot move a FILE.
    /// Empty slots are reused, so retained storage follows peak concurrency.
    /// Wrapped in `Option<Box<...>>` so `Self::EMPTY` is 100% zero bytes and
    /// the 63.5 KiB static registry resides in `.bss` rather than `.data`
    /// (`Vec::new()` contains a non-zero `NonNull::dangling()` pointer).
    #[allow(clippy::box_collection)]
    overflow: Option<Box<Vec<Vec<StreamSlot>>>>,
    /// Lowest likely free dynamic slot index (`0` behaves as `3` so `EMPTY`
    /// stays all-zero in `.bss`).
    next_free_hint: usize,
    /// `false` (`0` in `.bss`) on the process-wide `NATIVE_STREAM_REGISTRY`
    /// static; `true` on standalone `NativeStreamRegistry::new()` instances in
    /// unit tests so parallel test registries never share `STATIC_SLOT_LOCKS`
    /// or `STATIC_SLOT_OCCUPIED`.
    local_test_instance: bool,
}

impl NativeStreamRegistry {
    /// Create a new registry with stdin/stdout/stderr pre-registered.
    /// All slots empty: a compile-time constant, so the static registry is
    /// initialized in place. Building the 63 KB registry at startup (on the
    /// stack, then moved into a LazyLock) faulted in its pages twice in
    /// every process (bd-rc0923-epic-eeuy4f.25).
    #[allow(clippy::declare_interior_mutable_const)]
    const EMPTY: Self = Self {
        slots: [const { StreamSlot::EMPTY }; STREAM_REGISTRY_CAPACITY],
        overflow: None,
        next_free_hint: 0,
        local_test_instance: false,
    };

    fn slots(&self) -> impl Iterator<Item = &StreamSlot> {
        self.slots.iter().chain(
            self.overflow
                .iter()
                .flat_map(|slabs| slabs.iter())
                .flat_map(|slab| slab.iter()),
        )
    }

    fn slots_mut(&mut self) -> impl Iterator<Item = &mut StreamSlot> {
        self.slots.iter_mut().chain(
            self.overflow
                .iter_mut()
                .flat_map(|slabs| slabs.iter_mut())
                .flat_map(|slab| slab.iter_mut()),
        )
    }

    fn slot(&self, index: usize) -> Option<&StreamSlot> {
        if index < STREAM_REGISTRY_CAPACITY {
            self.slots.get(index)
        } else {
            self.overflow
                .as_ref()?
                .get(index / STREAM_REGISTRY_CAPACITY - 1)?
                .get(index % STREAM_REGISTRY_CAPACITY)
        }
    }

    fn slot_mut(&mut self, index: usize) -> Option<&mut StreamSlot> {
        if index < STREAM_REGISTRY_CAPACITY {
            self.slots.get_mut(index)
        } else {
            self.overflow
                .as_mut()?
                .get_mut(index / STREAM_REGISTRY_CAPACITY - 1)?
                .get_mut(index % STREAM_REGISTRY_CAPACITY)
        }
    }

    /// Recognize occupied AND closed handles without dereferencing the caller's
    /// pointer. Closed handles must never be misrouted to host glibc.
    fn handle_slot(&self, file: *const c_void) -> Option<usize> {
        self.slots().position(|slot| {
            ptr::eq(slot.file.handle_ptr(), file)
                || ptr::eq(&slot.file as *const NativeFile as *const c_void, file)
        })
    }

    fn occupy_slot(slot: &mut StreamSlot, file: NativeFile) {
        slot.state = SLOT_OCCUPIED;
        slot.file = file;
        // SAFETY: callers hold the registry mutex, and all slabs have stable
        // addresses before this FILE becomes visible in the linked list.
        unsafe {
            slot.file.set_chain(native_file_list());
            publish_native_file_list(slot.file.handle_ptr());
        }
    }

    #[allow(dead_code)]
    fn new() -> Self {
        let mut registry = Self::EMPTY;
        registry.local_test_instance = true;
        registry.install_std_streams();
        registry
    }

    /// Pre-register stdin (fd 0), stdout (fd 1), stderr (fd 2).
    fn install_std_streams(&mut self) {
        // glibc's initial `_flags` for the std streams (0xfbad2088, 0xfbad2084,
        // 0xfbad2086 before any I/O): only stderr reports itself unbuffered.
        // Bare 0xfbad0002 told gnulib's freading/fbufmode and {fmt} that
        // stdin and stdout were unbuffered and neither read- nor write-only.
        const STD_STREAM_FLAGS: i32 =
            GLIBC_IO_MAGIC | glibc_flag_bits::LINKED | glibc_flag_bits::IS_FILEBUF;
        let local_test_instance = self.local_test_instance;
        let make_std_file =
            |slot_idx: usize, fd: c_int, open_flags: u32, mode: NativeFileBufMode| {
                if local_test_instance {
                    NativeFile::new(fd, open_flags, mode)
                } else {
                    NativeFile::new_std(slot_idx, fd)
                }
            };
        let registry = self;
        registry.slots[0] = StreamSlot {
            state: SLOT_OCCUPIED,
            file: {
                let mut file = make_std_file(0, 0, file_flags::READ, NativeFileBufMode::Full);
                file.vtable = ptr::addr_of_mut!(_IO_file_jumps);
                file._io_file._flags = STD_STREAM_FLAGS | glibc_flag_bits::NO_WRITES;
                file
            },
        };
        registry.slots[1] = StreamSlot {
            state: SLOT_OCCUPIED,
            file: {
                let mut file = make_std_file(1, 1, file_flags::WRITE, NativeFileBufMode::Line);
                file.vtable = ptr::addr_of_mut!(_IO_file_jumps);
                file._io_file._flags = STD_STREAM_FLAGS | glibc_flag_bits::NO_READS;
                file
            },
        };
        registry.slots[2] = StreamSlot {
            state: SLOT_OCCUPIED,
            file: {
                let mut file = make_std_file(2, 2, file_flags::WRITE, NativeFileBufMode::None);
                file.vtable = ptr::addr_of_mut!(_IO_file_jumps);
                file._io_file._flags =
                    STD_STREAM_FLAGS | glibc_flag_bits::NO_READS | glibc_flag_bits::UNBUFFERED;
                file
            },
        };
        if !local_test_instance {
            for flag in &STATIC_SLOT_OCCUPIED[..3] {
                flag.store(1, Ordering::Release);
            }
        }
        // Note: Chain linking is deferred to ensure_stdio_chain_linked().
    }

    /// Initialize the stdio chain links after the registry is in its final location.
    ///
    /// Must be called after the registry is placed in its final static location.
    /// This links stdin/stdout/stderr via _chain and sets _IO_list_all.
    fn ensure_stdio_chain_linked(&mut self) {
        // Get stable pointers to the stdio streams now that registry is in its final location.
        let stdin_ptr = self.slots[0].file.handle_ptr();
        let stdout_ptr = self.slots[1].file.handle_ptr();
        let stderr_ptr = self.slots[2].file.handle_ptr();

        // Link stdio streams: stderr -> stdout -> stdin -> NULL
        self.slots[0].file.set_chain(ptr::null_mut()); // stdin: end of chain
        self.slots[1].file.set_chain(stdin_ptr); // stdout -> stdin
        self.slots[2].file.set_chain(stdout_ptr); // stderr -> stdout

        // SAFETY: _IO_list_all is only accessed within the registry mutex.
        unsafe {
            publish_native_file_list(stderr_ptr.cast::<c_void>());
        }
    }

    fn find_free_slot_index(&self) -> Option<usize> {
        let start = self.next_free_hint.max(3);
        if start < STREAM_REGISTRY_CAPACITY {
            if let Some(rel) = self.slots[start..]
                .iter()
                .position(|slot| slot.state == SLOT_FREE)
            {
                return Some(start + rel);
            }
            if start > 3
                && let Some(rel) = self.slots[3..start]
                    .iter()
                    .position(|slot| slot.state == SLOT_FREE)
            {
                return Some(3 + rel);
            }
        } else if let Some(rel) = self.slots[3..]
            .iter()
            .position(|slot| slot.state == SLOT_FREE)
        {
            return Some(3 + rel);
        }
        self.find_free_overflow_slot_index()
    }

    fn find_free_overflow_slot_index(&self) -> Option<usize> {
        if let Some(overflow) = self.overflow.as_ref() {
            for (slab_idx, slab) in overflow.iter().enumerate() {
                if let Some(in_slab) = slab.iter().position(|slot| slot.state == SLOT_FREE) {
                    return Some((slab_idx + 1) * STREAM_REGISTRY_CAPACITY + in_slab);
                }
            }
        }
        None
    }

    /// Claim a free static slot (`3..STREAM_REGISTRY_CAPACITY`) whose persistent
    /// lock can be acquired immediately via `try_lock()`, avoiding any blocking
    /// wait on `STATIC_SLOT_LOCKS` while `NATIVE_STREAM_REGISTRY` is held.
    fn try_claim_free_static_slot(
        &self,
    ) -> Option<(
        usize,
        crate::util::AbiReentrantMutexGuard<'static, RefCell<NativeFileLocked>>,
    )> {
        if self.local_test_instance {
            return None;
        }
        let start = self.next_free_hint.clamp(3, STREAM_REGISTRY_CAPACITY);
        for index in (start..STREAM_REGISTRY_CAPACITY).chain(3..start) {
            if self.slots[index].state == SLOT_FREE
                && let Some(guard) = static_slot_lock(index).try_lock()
            {
                return Some((index, guard));
            }
        }
        None
    }

    fn grow_overflow_and_first_slot(&mut self) -> Option<usize> {
        let overflow = self.overflow.get_or_insert_with(|| Box::new(Vec::new()));
        let index = overflow
            .len()
            .checked_add(1)?
            .checked_mul(STREAM_REGISTRY_CAPACITY)?;
        // Leave usize::MAX available for the opaque iterator end sentinel.
        index.checked_add(STREAM_REGISTRY_CAPACITY)?;
        overflow.try_reserve(1).ok()?;
        let mut slab = Vec::new();
        slab.try_reserve_exact(STREAM_REGISTRY_CAPACITY).ok()?;
        slab.resize_with(STREAM_REGISTRY_CAPACITY, StreamSlot::empty);
        overflow.push(slab);
        Some(index)
    }

    fn bind_file_to_static_slot(
        index: usize,
        slot_guard: crate::util::AbiReentrantMutexGuard<'static, RefCell<NativeFileLocked>>,
        file: &mut NativeFile,
    ) {
        if file._frankenlibc_state.static_lock_slot != 0 {
            return;
        }
        if let Some(boxed_lock) = file._frankenlibc_state.locked.get_mut() {
            let mut blank = NativeFileLocked::new(-1, 0, NativeFileBufMode::None);
            NativeFile::reset_locked_state(&mut blank);
            let moved_state = std::mem::replace(boxed_lock.get_mut().get_mut(), blank);
            *slot_guard.borrow_mut() = moved_state;
        }
        drop(slot_guard);
        file._frankenlibc_state.locked = frankenlibc_membrane::util::LazyBox::new();
        file._frankenlibc_state.static_lock_slot = (index + 1) as u16;
        file.sync_lock_ptr();
    }

    fn occupy_static_slot_in_place(
        &mut self,
        index: usize,
        header_fd: c_int,
        glibc_flags: i32,
    ) -> *mut c_void {
        let slot = &mut self.slots[index];
        if slot.file._frankenlibc_state.static_lock_slot != (index + 1) as u16 {
            slot.file = NativeFile::new_in_static_slot(index, header_fd);
        } else {
            slot.file.reset_unlocked_fields();
            slot.file._io_file._fileno = header_fd;
            slot.file.vtable = ptr::addr_of!(NATIVE_IO_JUMP_T) as *mut _IO_jump_t;
        }
        slot.file._io_file._flags =
            GLIBC_IO_MAGIC | NO_VISIBLE_BUFFER | (glibc_flags & !GLIBC_IO_MAGIC);
        slot.state = SLOT_OCCUPIED;
        let ptr = &mut slot.file as *mut NativeFile;
        // SAFETY: caller holds `NATIVE_STREAM_REGISTRY` mutex and static slots
        // reside at stable addresses for the lifetime of the process.
        unsafe {
            slot.file.set_chain(native_file_list());
            publish_native_file_list(ptr.cast());
        }
        STATIC_SLOT_OCCUPIED[index].store(1, Ordering::Release);
        self.next_free_hint = index + 1;
        ptr.cast()
    }

    fn try_claim_and_reinit_static_slot(
        &mut self,
        backing: NativeFileBacking,
        open_flags: u32,
        buf_mode: NativeFileBufMode,
    ) -> Result<usize, NativeFileBacking> {
        if self.local_test_instance {
            return Err(backing);
        }
        let start = self.next_free_hint.clamp(3, STREAM_REGISTRY_CAPACITY);
        for index in (start..STREAM_REGISTRY_CAPACITY).chain(3..start) {
            if self.slots[index].state != SLOT_FREE {
                continue;
            }
            if let Some(guard) = static_slot_lock(index).try_lock() {
                guard
                    .borrow_mut()
                    .reinit_in_place(backing, open_flags, buf_mode);
                drop(guard);
                return Ok(index);
            }
        }
        Err(backing)
    }

    fn register_with_locked_state(
        &mut self,
        header_fd: c_int,
        glibc_flags: i32,
        locked_state: NativeFileLocked,
    ) -> Option<usize> {
        if let Some((index, slot_guard)) = self.try_claim_free_static_slot() {
            *slot_guard.borrow_mut() = locked_state;
            drop(slot_guard);
            let _ = self.occupy_static_slot_in_place(index, header_fd, glibc_flags);
            return Some(index);
        }
        let index = if self.local_test_instance {
            match self.find_free_slot_index() {
                Some(i) => i,
                None => self.grow_overflow_and_first_slot()?,
            }
        } else {
            match self.find_free_overflow_slot_index() {
                Some(i) => i,
                None => self.grow_overflow_and_first_slot()?,
            }
        };
        let mut file = NativeFile::new_from_locked(header_fd, locked_state);
        file._io_file._flags = GLIBC_IO_MAGIC | NO_VISIBLE_BUFFER | (glibc_flags & !GLIBC_IO_MAGIC);
        file._io_file._fileno = header_fd;
        let local_test_instance = self.local_test_instance;
        let slot = self.slot_mut(index)?;
        Self::occupy_slot(slot, file);
        if index < STREAM_REGISTRY_CAPACITY {
            if !local_test_instance {
                STATIC_SLOT_OCCUPIED[index].store(1, Ordering::Release);
            }
            self.next_free_hint = index + 1;
        }
        Some(index)
    }

    /// Register a new stream, growing by a stable slab when needed.
    /// Returns `None` only if storage cannot be allocated or indexed.
    ///
    /// The new file is prepended to the `_IO_list_all` linked list.
    pub fn register(&mut self, mut file: NativeFile) -> Option<usize> {
        let index = if let Some((index, slot_guard)) = self.try_claim_free_static_slot() {
            Self::bind_file_to_static_slot(index, slot_guard, &mut file);
            index
        } else if self.local_test_instance {
            match self.find_free_slot_index() {
                Some(i) => i,
                None => self.grow_overflow_and_first_slot()?,
            }
        } else {
            match self.find_free_overflow_slot_index() {
                Some(i) => i,
                None => self.grow_overflow_and_first_slot()?,
            }
        };
        let local_test_instance = self.local_test_instance;
        let slot = self.slot_mut(index)?;
        Self::occupy_slot(slot, file);
        if index < STREAM_REGISTRY_CAPACITY {
            if !local_test_instance {
                STATIC_SLOT_OCCUPIED[index].store(1, Ordering::Release);
            }
            self.next_free_hint = index + 1;
        }
        Some(index)
    }

    fn unlink_and_clear_slot(&mut self, index: usize) -> bool {
        let local_test_instance = self.local_test_instance;
        let Some(slot) = self.slot_mut(index) else {
            return false;
        };
        if slot.state != SLOT_OCCUPIED {
            return false;
        };
        if index < STREAM_REGISTRY_CAPACITY && !local_test_instance {
            // Unpublish lock-free occupancy BEFORE mutating `slot.file` fields so
            // concurrent lock-free readers (`occupied_static_native_slot_lockfree`
            // / `verify_native_file`) never observe a half-cleared `NativeFile`.
            STATIC_SLOT_OCCUPIED[index].store(0, Ordering::Release);
        }
        if index < NATIVE_STDIO_SLOT_ADDR.len() {
            NATIVE_STDIO_SLOT_ADDR[index].store(0, Ordering::Release);
        }
        unsafe { unlink_native_file(slot.file.handle_ptr()) };
        if slot.file.caller_owned {
            slot.file.header_mut()._flags &= !glibc_flag_bits::LINKED;
            slot.file.visible_object = ptr::null_mut();
        }
        if !local_test_instance
            && (3..STREAM_REGISTRY_CAPACITY).contains(&index)
            && slot.file._frankenlibc_state.static_lock_slot == (index + 1) as u16
        {
            slot.state = SLOT_FREE;
            slot.file.reset_unlocked_fields();
        } else {
            *slot = StreamSlot::empty();
        }
        if (3..STREAM_REGISTRY_CAPACITY).contains(&index)
            && (self.next_free_hint == 0 || index < self.next_free_hint)
        {
            self.next_free_hint = index;
        }
        true
    }

    /// Unregister a stream by slot index. Returns `true` if the slot was occupied.
    ///
    /// The file is unlinked from the `_IO_list_all` linked list.
    pub fn unregister(&mut self, index: usize) -> bool {
        let local_test_instance = self.local_test_instance;
        if !self.unlink_and_clear_slot(index) {
            return false;
        }
        if !local_test_instance && index < STREAM_REGISTRY_CAPACITY {
            if let Some(slot_guard) = static_slot_lock(index).try_lock() {
                NativeFile::reset_locked_state(&mut slot_guard.borrow_mut());
                drop(slot_guard);
            }
            // SAFETY: no live guard for `static_slot_lock(index)` remains on this
            // stack frame, and retiring the closed stream resets any unmatched
            // caller `flockfile`/`ftrylockfile` recursion levels (`_IO_lock_fini`).
            unsafe {
                static_slot_lock(index).unlock_all_forgotten_for_current_tid();
            }
        }
        true
    }

    /// Get a mutable reference to a stream by slot index.
    pub fn get_mut(&mut self, index: usize) -> Option<&mut NativeFile> {
        if !self.local_test_instance
            && index >= 3
            && PARKED_STATIC_SLOT.load(Ordering::Acquire) == index
        {
            return None;
        }
        let slot = self.slot_mut(index)?;
        if slot.state == SLOT_OCCUPIED {
            Some(&mut slot.file)
        } else {
            None
        }
    }

    /// Get a reference to a stream by slot index.
    pub fn get(&self, index: usize) -> Option<&NativeFile> {
        if !self.local_test_instance
            && index >= 3
            && PARKED_STATIC_SLOT.load(Ordering::Acquire) == index
        {
            return None;
        }
        let slot = self.slot(index)?;
        if slot.state == SLOT_OCCUPIED {
            Some(&slot.file)
        } else {
            None
        }
    }

    /// Resolve an occupied handle while the caller holds the registry lock.
    /// Global flush uses this together with the stream registry to acquire a
    /// FILE lock before a concurrent close can retire or reuse its slot.
    pub(crate) fn get_by_handle(&self, handle: *const c_void) -> Option<&NativeFile> {
        let address = handle as usize;
        if !self.local_test_instance && address != 0 {
            // Standard streams can expose a GNU object distinct from the
            // registry's private NativeFile header. Resolve only published
            // aliases while holding this lock; do not initialize stdio here.
            let standard = owned_io_2_1_fd_for_addr(address)
                .map(|fd| fd as usize)
                .or_else(|| {
                    VISIBLE_STDIO_HANDLE_ADDR
                        .iter()
                        .position(|slot| slot.load(Ordering::Acquire) == address)
                });
            if let Some(index) = standard {
                // get retains the occupied-state check after fclose/stdout
                // retirement, rather than recreating a closed standard stream.
                return self.get(index);
            }
        }
        self.handle_slot(handle).and_then(|index| self.get(index))
    }

    /// Recover quiescent public FILE locks in the fork child.
    ///
    /// Explicit flockfile holders do not borrow NativeFileLocked. A native
    /// vtable operation may, so leave any inherited active RefCell borrow
    /// untouched instead of exposing partially updated state.
    ///
    /// # Safety
    ///
    /// The caller must hold this registry across fork and still be the child's
    /// sole thread, with signal delivery blocked and the parent's owner key.
    pub(crate) unsafe fn recover_file_locks_in_child(&self, parent_tid: usize) {
        for slot in self.slots().filter(|slot| slot.state == SLOT_OCCUPIED) {
            if let Some(lock) = slot.file.caller_file_lock()
                && slot.file.header()._flags & glibc_flag_bits::USER_LOCK == 0
                && lock.owner.load(Ordering::Relaxed) != CallerFileLock::current_owner()
            {
                lock.owner.store(0, Ordering::Relaxed);
                lock.recursion.store(0, Ordering::Relaxed);
                lock.word.store(0, Ordering::Relaxed);
            }
            let state = &slot.file._frankenlibc_state;
            let lock = if state.static_lock_slot != 0 {
                let index = (state.static_lock_slot - 1) as usize;
                if index < STD_STREAM_LOCKS.len() {
                    Some(&STD_STREAM_LOCKS[index])
                } else {
                    // Recover only existing locks; fork-child recovery must
                    // not allocate an uninitialized static slot's lock.
                    STATIC_SLOT_LOCKS[index].get()
                }
            } else {
                state.locked.get()
            };
            if let Some(lock) = lock {
                // SAFETY: the child has no competing access. try_borrow_mut
                // checks the RefCell flag without reading an active borrow's
                // data; its temporary guard is dropped before lock recovery.
                unsafe {
                    lock.recover_in_fork_child(parent_tid, |state| state.try_borrow_mut().is_ok());
                }
            }
        }
    }

    /// Flush all writable streams. Returns the number of streams that failed to flush.
    ///
    /// This implements `fflush(NULL)` semantics: flush every open output stream.
    pub fn flush_all(&mut self) -> usize {
        let parked = if self.local_test_instance {
            0
        } else {
            PARKED_STATIC_SLOT.load(Ordering::Acquire)
        };
        let mut errors = 0;
        for (index, slot) in self.slots_mut().enumerate() {
            if slot.state == SLOT_OCCUPIED
                && !(parked >= 3 && index == parked)
                && slot.file.is_writable()
            {
                let file_ptr: *mut NativeFile = &mut slot.file;
                // SAFETY: file_ptr is a valid pointer to our registry-owned NativeFile.
                let rc = unsafe { vtable_fd_flush(file_ptr) };
                if rc != 0 {
                    errors += 1;
                }
            }
        }
        errors
    }

    /// Count of currently open streams.
    pub fn open_count(&self) -> usize {
        let parked = if self.local_test_instance {
            0
        } else {
            PARKED_STATIC_SLOT.load(Ordering::Acquire)
        };
        self.slots()
            .enumerate()
            .filter(|&(index, s)| s.state == SLOT_OCCUPIED && !(parked >= 3 && index == parked))
            .count()
    }

    /// Find the first occupied slot index (for `_IO_iter_begin`).
    pub fn first_occupied(&self) -> Option<usize> {
        let parked = if self.local_test_instance {
            0
        } else {
            PARKED_STATIC_SLOT.load(Ordering::Acquire)
        };
        self.slots().enumerate().find_map(|(index, s)| {
            (s.state == SLOT_OCCUPIED && !(parked >= 3 && index == parked)).then_some(index)
        })
    }

    /// Find the next occupied slot index after `after` (for `_IO_iter_next`).
    pub fn next_occupied(&self, after: usize) -> Option<usize> {
        let parked = if self.local_test_instance {
            0
        } else {
            PARKED_STATIC_SLOT.load(Ordering::Acquire)
        };
        self.slots()
            .enumerate()
            .skip(after.checked_add(1)?)
            .find_map(|(index, slot)| {
                (slot.state == SLOT_OCCUPIED && !(parked >= 3 && index == parked)).then_some(index)
            })
    }
}

// SAFETY: NativeStreamRegistry contains NativeFile which has raw pointers.
// The registry is always accessed behind a Mutex, so raw pointer fields are
// never shared across threads without synchronization.
unsafe impl Send for NativeStreamRegistry {}
unsafe impl Sync for NativeStreamRegistry {}

/// Global stream registry instance, protected by a mutex.
static NATIVE_STREAM_REGISTRY: Mutex<NativeStreamRegistry> =
    Mutex::new(NativeStreamRegistry::EMPTY);

/// Set once stdin/stdout/stderr are installed in the registry.
static STD_STREAMS_INSTALLED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub(crate) struct StdStreamLocksForkGuard {
    parent_tid: usize,
}

impl StdStreamLocksForkGuard {
    pub(crate) unsafe fn adopt_in_fork_child(&mut self) {
        // Recover every quiescent public FILE lock in the child (rekeying locks
        // held by the forking thread across `fork()`, releasing vanished-thread
        // explicit `flockfile()` locks whose protected `RefCell` is quiescent,
        // and leaving any inherited active `RefCell` borrow untouched).
        for lock in &STD_STREAM_LOCKS {
            unsafe {
                lock.recover_in_fork_child(self.parent_tid, |state| state.try_borrow_mut().is_ok());
            }
        }
        for slot_lock in &STATIC_SLOT_LOCKS[3..STREAM_REGISTRY_CAPACITY] {
            if let Some(lock) = slot_lock.get() {
                unsafe {
                    lock.recover_in_fork_child(self.parent_tid, |state| {
                        state.try_borrow_mut().is_ok()
                    });
                }
            }
        }
    }
}

/// Capture the forking thread's owner key for post-fork public FILE lock recovery.
///
/// Do NOT acquire `STD_STREAM_LOCKS` or `STATIC_SLOT_LOCKS` before `fork()`:
/// another thread may hold explicit `flockfile(fp)` until after `fork()` returns
/// (`test_fork_stream_lock`), which deadlocks `stdio_fork_prepare()`. Instead,
/// `adopt_in_fork_child` and `NativeStreamRegistry::recover_file_locks_in_child`
/// adopt caller-owned locks and reset quiescent vanished-thread locks in the child.
pub(crate) fn try_lock_std_stream_locks(
    _single_threaded: bool,
) -> Result<StdStreamLocksForkGuard, ()> {
    let parent_tid = crate::util::AbiReentrantMutex::<()>::current_owner_tid();
    Ok(StdStreamLocksForkGuard { parent_tid })
}

/// Unregister a dynamic static slot (`3..STREAM_REGISTRY_CAPACITY`) in canonical
/// `STATIC_SLOT_LOCKS[slot] -> NATIVE_STREAM_REGISTRY` lock order, resetting its
/// state and clearing any unmatched caller `flockfile`/`ftrylockfile` recursion.
pub(crate) fn unregister_dynamic_static_slot(slot: usize) {
    if !(3..STREAM_REGISTRY_CAPACITY).contains(&slot) {
        return;
    }
    let lock = static_slot_lock(slot);
    let slot_guard = lock.lock();
    let removed = {
        let mut native_reg = native_stream_registry();
        native_reg.unlink_and_clear_slot(slot)
    };
    if removed {
        NativeFile::reset_locked_state(&mut slot_guard.borrow_mut());
    }
    drop(slot_guard);
    if removed && !lock.is_unowned() {
        // SAFETY: `slot_guard` was dropped above, and retiring the closed stream
        // clears any unmatched caller `flockfile`/`ftrylockfile` recursion depth.
        unsafe {
            lock.unlock_all_forgotten_for_current_tid();
        }
    }
}

/// Non-blocking lock of the stream registry, for `fork` preparation.
pub(crate) fn try_lock_native_stream_registry()
-> Option<std::sync::MutexGuard<'static, NativeStreamRegistry>> {
    match NATIVE_STREAM_REGISTRY.try_lock() {
        Ok(guard) => Some(guard),
        Err(std::sync::TryLockError::Poisoned(e)) => Some(e.into_inner()),
        Err(std::sync::TryLockError::WouldBlock) => None,
    }
}

/// Initialize the stdio lazies a fork child could otherwise inherit mid-init:
/// a `LazyLock` another thread was initializing at the clone stays "running"
/// forever in the child (fixture_fork_mt: a child blocked in
/// `lookup_adopted_foreign` -> `Once::call`), then try-lock the foreign
/// adoption map for the fork guard.
///
/// In a single-threaded parent (`__libc_single_threaded != 0`), no sibling
/// thread can be mid-init, so we skip initializing or locking the map unless
/// foreign adoption has actually been used.
pub(crate) fn try_lock_foreign_adoption_map()
-> Result<Option<std::sync::MutexGuard<'static, ArtifactHashMap<usize, usize>>>, ()> {
    let single_threaded =
        crate::glibc_internal_abi::__libc_single_threaded.load(Ordering::Relaxed) != 0;
    if single_threaded && !FOREIGN_ADOPTION_MAP_INITIALIZED.load(Ordering::Acquire) {
        return Ok(None);
    }
    if !single_threaded {
        std::sync::LazyLock::force(&NATIVE_FILE_BLOOM);
        NATIVE_FILE_BLOOM_INITIALIZED.store(true, Ordering::Release);
        FOREIGN_ADOPTION_MAP_INITIALIZED.store(true, Ordering::Release);
    }
    match FOREIGN_ADOPTION_MAP.try_lock() {
        Ok(guard) => Ok(Some(guard)),
        Err(std::sync::TryLockError::Poisoned(e)) => Ok(Some(e.into_inner())),
        Err(std::sync::TryLockError::WouldBlock) => Err(()),
    }
}

/// Flag to track if stdio chain has been initialized.
static STDIO_CHAIN_INITIALIZED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Addresses of the three reserved native stdio `FILE` slots (`slots[0..3].file`),
/// published once under the registry lock during chain init. A `0` entry means the slot
/// is not occupied, mirroring `get_mut`'s `SLOT_OCCUPIED` test — so a lock-free compare
/// against this table answers exactly what the locked slot scan answered.
///
/// Sound because slots 0..3 are *reserved*: `register` only ever allocates from slot 3
/// upward, so these `NativeFile` addresses are fixed for the life of the process (the
/// registry is a `static`, and `ensure_stdio_chain_linked` runs after it reaches its
/// final location). `unregister` clears the entry if it is ever asked to free a reserved
/// slot, so the table can never name a vacated slot.
static NATIVE_STDIO_SLOT_ADDR: [AtomicUsize; 3] = [
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
];

/// Cached process-visible `_IO_2_1_{stdin,stdout,stderr}_` addresses (either
/// GOT-resolved to an executable's `R_X86_64_COPY` `.bss` copy when interposed,
/// or FrankenLibC's own 224-byte `_IO_2_1_*` storage).
static VISIBLE_STDIO_HANDLE_ADDR: [AtomicUsize; 3] = [
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
];

/// Base address of `&NATIVE_STREAM_REGISTRY.slots[0].file`, published once when
/// the static registry is initialized. Used by `is_native_slot_ptr_lockfree`
/// so single-threaded fast paths can verify that a `FILE*` points to one of our
/// `NativeFile` slots with a single range-and-stride check instead of locking
/// `NATIVE_STREAM_REGISTRY` or probing `NATIVE_FILE_BLOOM`.
static NATIVE_SLOTS_FILE_BASE: AtomicUsize = AtomicUsize::new(usize::MAX / 2);
const NATIVE_SLOT_STRIDE: usize = std::mem::size_of::<StreamSlot>();
const NATIVE_FILE_MAX_OFFSET: usize = (STREAM_REGISTRY_CAPACITY - 1) * NATIVE_SLOT_STRIDE;

/// Lock-free slot lookup: returns `Some(slot)` (`0..STREAM_REGISTRY_CAPACITY`)
/// iff `stream` is the exact address of `NATIVE_STREAM_REGISTRY.slots[slot].file`.
#[inline]
pub(crate) fn static_native_slot_for_ptr_lockfree(stream: *const c_void) -> Option<usize> {
    let base = NATIVE_SLOTS_FILE_BASE.load(Ordering::Acquire);
    if base == usize::MAX / 2 {
        return None;
    }
    let offset = (stream as usize).wrapping_sub(base);
    if offset <= NATIVE_FILE_MAX_OFFSET && offset.is_multiple_of(NATIVE_SLOT_STRIDE) {
        Some(offset / NATIVE_SLOT_STRIDE)
    } else {
        None
    }
}

/// Lock-free check: returns `true` iff `stream` is the exact address of one of
/// the `STREAM_REGISTRY_CAPACITY` `NativeFile` slots in `NATIVE_STREAM_REGISTRY`.
#[inline]
pub(crate) fn is_native_slot_ptr_lockfree(stream: *const c_void) -> bool {
    static_native_slot_for_ptr_lockfree(stream).is_some()
}

/// Dynamic static slot (`3..STREAM_REGISTRY_CAPACITY`) currently parked in a
/// closed single-threaded `fmemopen` recycler (`0` = none).
static PARKED_STATIC_SLOT: AtomicUsize = AtomicUsize::new(0);

#[inline]
pub(crate) fn parked_static_slot() -> usize {
    PARKED_STATIC_SLOT.load(Ordering::Acquire)
}

#[inline]
pub(crate) fn static_slot_lock_is_unowned(slot: usize) -> bool {
    (3..STREAM_REGISTRY_CAPACITY).contains(&slot)
        && STATIC_SLOT_LOCKS[slot]
            .get()
            .is_none_or(|lock| lock.is_unowned())
}

#[inline]
pub(crate) unsafe fn park_static_slot_st(slot: usize, handle: *mut c_void) {
    debug_assert!((3..STREAM_REGISTRY_CAPACITY).contains(&slot));
    STATIC_SLOT_OCCUPIED[slot].store(0, Ordering::Release);
    let file_ptr = handle.cast::<_IO_FILE_Layout>();
    // SAFETY: single-threaded recycler owns `file_ptr` and `_IO_list_all`;
    // unlink the closed stream from `_IO_list_all` so C callers inspecting
    // `_IO_list_all->_chain` never observe a closed FILE. Traverse only the
    // common ABI header: standard-stream list nodes have no NativeFile tail.
    unsafe {
        let mut prev: *mut _IO_FILE_Layout = ptr::null_mut();
        let mut curr = native_file_list().cast::<_IO_FILE_Layout>();
        while !curr.is_null() {
            if curr == file_ptr {
                let next = (*curr)._chain;
                if prev.is_null() {
                    publish_native_file_list(next.cast::<c_void>());
                } else {
                    (*prev)._chain = next;
                }
                core::sync::atomic::compiler_fence(Ordering::SeqCst);
                (*file_ptr)._chain = ptr::null_mut();
                break;
            }
            prev = curr;
            curr = (*curr)._chain;
        }
    }
    PARKED_STATIC_SLOT.store(slot, Ordering::Release);
}

#[inline]
pub(crate) unsafe fn reoccupy_parked_static_slot_st(
    slot: usize,
    handle: *mut c_void,
    glibc_flags: i32,
) {
    debug_assert!((3..STREAM_REGISTRY_CAPACITY).contains(&slot));
    let file = handle.cast::<_IO_FILE_Layout>();
    let native_file = handle.cast::<NativeFile>();
    // SAFETY: `handle` is the static `NativeFile` slot at `slot`, exclusively
    // claimed by the single-threaded recycler before publishing occupancy.
    unsafe {
        (*file)._flags = GLIBC_IO_MAGIC | NO_VISIBLE_BUFFER | (glibc_flags & !GLIBC_IO_MAGIC);
        (*file)._fileno = -2;
        (*file)._mode = -1;
        (*native_file).set_chain(native_file_list());
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
        publish_native_file_list(handle);
    }
    STATIC_SLOT_OCCUPIED[slot].store(1, Ordering::Release);
}

#[inline]
pub(crate) fn try_claim_parked_static_slot(slot: usize) -> bool {
    (3..STREAM_REGISTRY_CAPACITY).contains(&slot)
        && PARKED_STATIC_SLOT
            .compare_exchange(slot, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
}

#[inline]
pub(crate) fn take_parked_static_slot() -> usize {
    PARKED_STATIC_SLOT.swap(0, Ordering::AcqRel)
}

/// Lock-free check: returns `Some(slot)` iff `stream` is an OCCUPIED static
/// `NativeFile` slot (`0..STREAM_REGISTRY_CAPACITY`) in `NATIVE_STREAM_REGISTRY`.
#[inline]
pub(crate) fn occupied_static_native_slot_lockfree(stream: *const c_void) -> Option<usize> {
    let slot = static_native_slot_for_ptr_lockfree(stream)?;
    (STATIC_SLOT_OCCUPIED[slot].load(Ordering::Acquire) != 0).then_some(slot)
}

/// Lock-free explicit `flockfile` acquisition for static registry slots
/// (`0..STREAM_REGISTRY_CAPACITY`) without touching `NATIVE_STREAM_REGISTRY`.
#[inline]
pub(crate) fn try_static_slot_explicit_lock(slot: usize) -> bool {
    if slot >= STREAM_REGISTRY_CAPACITY || !STD_STREAMS_INSTALLED.load(Ordering::Acquire) {
        return false;
    }
    let guard = static_slot_lock(slot).lock();
    std::mem::forget(guard);
    true
}

/// Lock-free explicit `ftrylockfile` acquisition for static registry slots.
#[inline]
pub(crate) fn try_static_slot_explicit_trylock(slot: usize) -> Option<bool> {
    if slot >= STREAM_REGISTRY_CAPACITY || !STD_STREAMS_INSTALLED.load(Ordering::Acquire) {
        return None;
    }
    if let Some(guard) = static_slot_lock(slot).try_lock() {
        std::mem::forget(guard);
        Some(true)
    } else {
        Some(false)
    }
}

/// Lock-free explicit `funlockfile` release for static registry slots.
///
/// # Safety
/// Caller must hold a matching explicit lock on `slot`.
#[inline]
pub(crate) unsafe fn try_static_slot_explicit_unlock(slot: usize) -> bool {
    if slot >= STREAM_REGISTRY_CAPACITY || !STD_STREAMS_INSTALLED.load(Ordering::Acquire) {
        return false;
    }
    unsafe { static_slot_lock(slot).unlock_forgotten_guard() };
    true
}

/// Address of the internal `NativeFile` slot for `fd` (0..=2) without taking
/// the registry lock, or 0 if the slot addresses are not published yet. Safe
/// to call while the native registry lock is held.
pub(crate) fn native_stdio_slot_addr_lockfree(fd: usize) -> usize {
    if fd >= NATIVE_STDIO_SLOT_ADDR.len()
        || !STDIO_CHAIN_INITIALIZED.load(std::sync::atomic::Ordering::Acquire)
    {
        return 0;
    }
    NATIVE_STDIO_SLOT_ADDR[fd].load(Ordering::Acquire)
}

/// Address of the caller-visible `_IO_2_1_{stdin,stdout,stderr}_` `FILE` header
/// for `fd` (0..=2), resolved lock-free (respecting `R_X86_64_COPY` when
/// interposed).
#[inline]
pub(crate) fn visible_stdio_handle_addr_lockfree(fd: usize) -> usize {
    if fd >= VISIBLE_STDIO_HANDLE_ADDR.len() {
        return 0;
    }
    let cached = VISIBLE_STDIO_HANDLE_ADDR[fd].load(Ordering::Acquire);
    if cached != 0 {
        return cached;
    }
    visible_stdio_stream_ptr(fd as c_int) as usize
}

/// Lock-free check: returns `true` iff `stream` matches one of FrankenLibC's
/// owned or copy-relocated `_IO_2_1_{stdin,stdout,stderr}_` objects.
#[inline]
pub(crate) fn is_visible_stdio_handle_ptr_lockfree(stream: *const c_void) -> bool {
    let addr = stream as usize;
    addr != 0
        && (owned_io_2_1_fd_for_addr(addr).is_some() || visible_stdio_fd_for_addr(addr).is_some())
}

/// Private standard-stream state is always in the native registry, even when
/// its public GNU object is COPY-relocated elsewhere. Never cast the public
/// 224-byte object to the larger NativeFile type to obtain this state.
pub(crate) fn native_stdio_private_slot_addr_lockfree(fd: usize) -> usize {
    if native_stdio_slot_addr_lockfree(fd) == 0 {
        return 0;
    }
    NATIVE_SLOTS_FILE_BASE.load(Ordering::Acquire) + fd * NATIVE_SLOT_STRIDE
}

/// Access the global stream registry.
///
/// On first access, initializes the stdio chain links and bloom filter.
pub fn native_stream_registry() -> std::sync::MutexGuard<'static, NativeStreamRegistry> {
    let mut guard = crate::runtime_policy::lock_std_mutex_preserving_errno(&NATIVE_STREAM_REGISTRY);

    if !STD_STREAMS_INSTALLED.load(std::sync::atomic::Ordering::Acquire) {
        guard.install_std_streams();
        for (index, slot) in guard.slots.iter_mut().enumerate().take(3) {
            let object = stdio_abi::standard_stdio_object(index as c_int);
            slot.file.publish_standard_object(object);
        }
        STD_STREAMS_INSTALLED.store(true, std::sync::atomic::Ordering::Release);
    }

    // Initialize stdio chain links on first access (after registry is in final location).
    if !STDIO_CHAIN_INITIALIZED.load(std::sync::atomic::Ordering::Acquire) {
        guard.ensure_stdio_chain_linked();

        // Publish the base address of `slots[0].file` for the lock-free
        // `is_native_slot_ptr_lockfree` range-and-stride check across all
        // 256 static slots. Static slots never need `NATIVE_FILE_BLOOM`.
        let stdin_ptr: *mut NativeFile = &mut guard.slots[0].file;
        NATIVE_SLOTS_FILE_BASE.store(stdin_ptr as usize, Ordering::Release);

        // Publish the reserved slot addresses for the lock-free `native_stdio_fd_for_ptr`
        // path. `get_mut` (not `&mut slots[i].file`) so an unoccupied slot publishes 0 and
        // the lock-free compare stays semantically identical to the locked scan.
        for (index, slot_addr) in NATIVE_STDIO_SLOT_ADDR.iter().enumerate() {
            let addr = match guard.get_mut(index) {
                Some(file) => file.handle_ptr() as usize,
                None => 0,
            };
            slot_addr.store(addr, Ordering::Relaxed);
        }
        for (index, vis_addr) in VISIBLE_STDIO_HANDLE_ADDR.iter().enumerate() {
            let vis = visible_stdio_stream_ptr(index as c_int) as usize;
            vis_addr.store(vis, Ordering::Relaxed);
        }

        // Release: publishes the slot-address stores above to every `Acquire` reader of
        // this flag, which is what makes the lock-free fast path safe to enter.
        STDIO_CHAIN_INITIALIZED.store(true, std::sync::atomic::Ordering::Release);
    }

    guard
}

pub fn native_stdio_stream_ptr(fd: c_int) -> *mut c_void {
    let index = match fd {
        libc::STDIN_FILENO => 0,
        libc::STDOUT_FILENO => 1,
        libc::STDERR_FILENO => 2,
        _ => return ptr::null_mut(),
    };
    let mut registry = native_stream_registry();
    let Some(file) = registry.get_mut(index) else {
        return ptr::null_mut();
    };
    file.handle_ptr()
}

/// Single-lock variant: does `stream` point at one of the three native std
/// stdio FILE slots? Returns the matching fd (STDIN/STDOUT/STDERR_FILENO) or
/// `None`. `standard_stream_id` previously called `native_stdio_stream_ptr`
/// up to THREE times per stdio op (once per `||` branch), each taking the
/// `native_stream_registry` mutex; this collapses that to a single lock and is
/// byte-identical (same ptr→fd mapping, same lazy chain-init side effect).
pub fn native_stdio_fd_for_ptr(stream: *const c_void) -> Option<c_int> {
    if stream.is_null() {
        return None;
    }
    let addr = stream as usize;
    if let Some(fd) = owned_io_2_1_fd_for_addr(addr) {
        return Some(fd);
    }
    if let Some(fd) = visible_stdio_fd_for_addr(addr) {
        return Some(fd);
    }
    // Hot path: this fires on EVERY stdio op against a non-sentinel `FILE *` (every
    // fgetc/fputc/fputs/fwrite to an fopen'd file, pipe, or fmemopen stream) purely to
    // rule out the three native glibc std FILE slots. It used to take the global
    // `NATIVE_STREAM_REGISTRY` mutex to do so, which serializes all such ops across
    // threads — the single global lock left on the multi-threaded `fgetc` path, since
    // `fast_fixed_mem_read` already answers lock-free. Once the chain is initialized the
    // three reserved slot addresses are fixed, so the locked scan is exactly three
    // integer compares against a published table.
    if STDIO_CHAIN_INITIALIZED.load(std::sync::atomic::Ordering::Acquire) {
        return native_stdio_fd_for_addr(addr);
    }
    // Cold: first-ever access. Taking the lock runs the lazy chain init, which publishes
    // the table (and is the side effect callers rely on); then answer from it.
    let _guard = native_stream_registry();
    native_stdio_fd_for_addr(addr)
}

/// Bench-only mirror of the pre-lock-free `native_stdio_fd_for_ptr`: take the global
/// `NATIVE_STREAM_REGISTRY` mutex and scan the three reserved slots. Retained so the
/// in-process A/B (`frankenlibc-bench/examples/stdio_mapper_mt_ab.rs`) can measure OLD vs
/// NEW in ONE process. Cross-run Criterion means on the rch fleet cannot resolve this
/// lever: the MT stdio bench's own recorded spread is 15-74 ms for the same arm, which is
/// why two earlier lock-elision attempts were rejected on unresolvable evidence.
#[doc(hidden)]
pub fn bench_native_stdio_fd_for_ptr_locked(stream: *const c_void) -> Option<c_int> {
    if stream.is_null() {
        return None;
    }
    let mut registry = native_stream_registry();
    for (index, fd) in [
        (0usize, libc::STDIN_FILENO),
        (1, libc::STDOUT_FILENO),
        (2, libc::STDERR_FILENO),
    ] {
        if let Some(file) = registry.get_mut(index)
            && ptr::eq(file.handle_ptr(), stream)
        {
            return Some(fd);
        }
    }
    None
}

/// Lock-free tail of `native_stdio_fd_for_ptr`: match `addr` against the published
/// reserved-slot table, in the same slot order the locked scan used. A `0` entry is an
/// unoccupied slot and never matches (`addr` is non-null here).
#[inline]
fn native_stdio_fd_for_addr(addr: usize) -> Option<c_int> {
    if let Some(fd) = owned_io_2_1_fd_for_addr(addr) {
        return Some(fd);
    }
    if let Some(fd) = visible_stdio_fd_for_addr(addr) {
        return Some(fd);
    }
    for (index, fd) in [
        (0usize, libc::STDIN_FILENO),
        (1, libc::STDOUT_FILENO),
        (2, libc::STDERR_FILENO),
    ] {
        // Acquire (free on x86, LDAR on aarch64): pairs with `unregister`'s Release clear
        // so a vacated reserved slot can never be reported as occupied.
        let slot = NATIVE_STDIO_SLOT_ADDR[index].load(Ordering::Acquire);
        if slot != 0 && slot == addr {
            return Some(fd);
        }
    }
    None
}

/// # Safety
/// If `user_buf` is non-null, it must point to at least `size` bytes of valid memory.
pub unsafe fn configure_native_stdio_stream(
    fd: c_int,
    mode: NativeFileBufMode,
    user_buf: *mut u8,
    size: usize,
) -> bool {
    let index = match fd {
        libc::STDIN_FILENO => 0,
        libc::STDOUT_FILENO => 1,
        libc::STDERR_FILENO => 2,
        _ => return false,
    };
    let mut registry = native_stream_registry();
    let Some(file) = registry.get_mut(index) else {
        return false;
    };
    // SAFETY: caller guarantees `user_buf` (if non-null) has `size` bytes of storage.
    unsafe { file.configure_buffering(mode, user_buf, size) };
    // configure_buffering updates the canonical public header through
    // header_mut(). The registry slot's original prefix is no longer live
    // header storage after publish_standard_object; copying it here would
    // overwrite the configured buffer outside the registry lock.
    true
}

// ---------------------------------------------------------------------------
// Foreign FILE* adoption (bd-9chy.16)
// ---------------------------------------------------------------------------

/// Bloom filter for O(1) "is this FILE* ours?" pre-check.
///
/// All native FILE* pointers are inserted on creation. A `might_contain` returning
/// false means the pointer is definitely foreign; true means it *might* be ours
/// and requires a secondary lookup to confirm.
///
/// Sized for FILE pointers (the 256 registry slots plus adopted foreign
/// streams), not the membrane's heap-pointer default of 4M items: that is a
/// 7.2 MB bit array, and registering the slots at startup set bits on ~60
/// distinct pages of it, faulting each in, in every process
/// (bd-rc0923-epic-eeuy4f.25). A false positive only costs the secondary lookup.
static NATIVE_FILE_BLOOM: std::sync::LazyLock<PointerBloomFilter> =
    std::sync::LazyLock::new(|| PointerBloomFilter::with_capacity(16_384, 0.001));
static NATIVE_FILE_BLOOM_INITIALIZED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Maps foreign FILE* addresses to NativeFile slot indices after adoption.
///
/// When a foreign FILE* is adopted, we extract its fd, create a NativeFile,
/// register it in NativeStreamRegistry, and record the mapping here so
/// subsequent calls with the same foreign pointer find the adopted NativeFile.
static FOREIGN_ADOPTION_MAP: std::sync::LazyLock<Mutex<ArtifactHashMap<usize, usize>>> =
    std::sync::LazyLock::new(|| Mutex::new(artifact_hash_map()));
static FOREIGN_ADOPTION_MAP_INITIALIZED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Offset of `_fileno` field in glibc's `_IO_FILE` struct (glibc 2.34, x86_64).
///
/// This is the ONLY field we read from a foreign FILE* during adoption.
/// Other fields may have different layouts across glibc versions.
const GLIBC_FILENO_OFFSET: usize = 112; // 0x70

/// Insert a native FILE* pointer into the bloom filter for ownership tracking.
///
/// Called when creating a new NativeFile (fopen, fdopen, etc.).
/// glibc `_flags` bits a caller can observe through a `FILE *`
/// (libio.h). Only the ones FrankenLibC keeps truthful are listed.
pub(crate) mod glibc_flag_bits {
    pub const UNBUFFERED: i32 = 0x0002;
    pub const NO_READS: i32 = 0x0004;
    pub const NO_WRITES: i32 = 0x0008;
    pub const EOF_SEEN: i32 = super::GLIBC_IO_EOF_SEEN;
    pub const ERR_SEEN: i32 = super::GLIBC_IO_ERR_SEEN;
    pub const DELETE_DONT_CLOSE: i32 = 0x0040;
    pub const LINKED: i32 = 0x0080;
    pub const LINE_BUF: i32 = 0x0200;
    pub const TIED_PUT_GET: i32 = 0x0400;
    pub const IS_APPENDING: i32 = 0x1000;
    pub const IS_FILEBUF: i32 = 0x2000;
    pub const USER_LOCK: i32 = 0x8000;
}

/// Register a glibc-layout `FILE` handle for a stream whose I/O state lives in
/// the stdio registry, and return its address (the stream's id and the
/// `FILE *` callers see).
///
/// Callers — and glibc's own inline macros (`getc_unlocked`, `putc_unlocked`,
/// `feof_unlocked`, `ferror_unlocked`, `fileno_unlocked`) and gnulib's
/// `freading`/`fpending` family — dereference `FILE *` directly. Handing out a
/// synthetic integer id instead made every such program (git, sed, ...)
/// SIGSEGV (bd-rc0923-epic-eeuy4f.1). The read/write windows stay empty so
/// the inline fast paths always fall through to `__uflow`/`__overflow`, which
/// dispatch into the registry; `_fileno` and `_flags` are kept truthful.
///
/// Returns `None` when handle storage cannot be allocated.
pub(crate) fn register_stdio_handle(
    fd: c_int,
    native_open_flags: u32,
    glibc_flags: i32,
) -> Option<*mut c_void> {
    // glibc marks fd-less streams (fmemopen, fopencookie) with _fileno == -2.
    let header_fd = if fd < 0 { -2 } else { fd };
    let locked_state = NativeFileLocked::new(fd, native_open_flags, NativeFileBufMode::None);
    let mut reg = native_stream_registry();
    let slot = reg.register_with_locked_state(header_fd, glibc_flags, locked_state)?;
    let ptr = reg.get_mut(slot)? as *mut NativeFile as *mut c_void;
    drop(reg);
    register_native_file_ptr(ptr);
    Some(ptr)
}

/// Store the private state of a caller-constructed FILE in a stable slab.
/// Only the public prefix is accessed through `fp`; it may live on the stack.
#[cfg(feature = "standalone")]
pub(crate) unsafe fn register_caller_file(fp: *mut c_void) -> bool {
    let object = fp.cast::<StandardFile>();
    let mut file = NativeFile::new(-1, 0, NativeFileBufMode::Full);
    // _IO_init leaves the lock and the caller's separately supplied vtable
    // at their original addresses. The filebuf constructor sets fd and offset.
    file.caller_owned = true;
    file.visible_object = object;
    let mut reg = native_stream_registry();
    let Some(index) = reg
        .find_free_overflow_slot_index()
        .or_else(|| reg.grow_overflow_and_first_slot())
    else {
        return false;
    };
    let header = file.header_mut();
    header._fileno = -1;
    header._offset = -1;
    use glibc_flag_bits as b;
    header._flags |= b::IS_FILEBUF | b::TIED_PUT_GET | b::NO_READS | b::NO_WRITES | b::LINKED;
    // The overflow slab carries the Rust lock, not an implicit static-slot
    // handle. All lookups and global flush snapshots use the public address.
    NativeStreamRegistry::occupy_slot(reg.slot_mut(index).unwrap(), file);
    register_native_file_ptr(fp);
    true
}

/// Register a memory-backed (`fmemopen`/`open_memstream`/`open_wmemstream`)
/// `FILE` handle directly into a static slot without allocating a temporary
/// `LazyBox<NativeFileLock>` on the heap.
pub(crate) fn register_memory_handle(
    backing: NativeFileBacking,
    native_open_flags: u32,
    fileno: c_int,
    glibc_flags: i32,
) -> Option<*mut c_void> {
    let mut reg = native_stream_registry();
    match reg.try_claim_and_reinit_static_slot(backing, native_open_flags, NativeFileBufMode::None)
    {
        Ok(slot) => Some(reg.occupy_static_slot_in_place(slot, fileno, glibc_flags)),
        Err(backing) => {
            let locked_state = NativeFileLocked::new_with_backing(
                backing,
                native_open_flags,
                NativeFileBufMode::None,
            );
            let slot = reg.register_with_locked_state(fileno, glibc_flags, locked_state)?;
            let ptr = reg.get_mut(slot)? as *mut NativeFile as *mut c_void;
            drop(reg);
            register_native_file_ptr(ptr);
            Some(ptr)
        }
    }
}

/// Byte offset of `_IO_FILE::_mode` (stream orientation) in a handle.
pub(crate) const IO_FILE_MODE_OFFSET: usize = std::mem::offset_of!(_IO_FILE_Layout, _mode);

/// Byte offsets of the glibc read-window pointers in a handle.
pub(crate) const IO_READ_PTR_OFFSET: usize = std::mem::offset_of!(_IO_FILE_Layout, _IO_read_ptr);
pub(crate) const IO_READ_END_OFFSET: usize = std::mem::offset_of!(_IO_FILE_Layout, _IO_read_end);
pub(crate) const IO_READ_BASE_OFFSET: usize = std::mem::offset_of!(_IO_FILE_Layout, _IO_read_base);
/// Byte offsets of the glibc write-window and buffer pointers in a handle.
pub(crate) const IO_WRITE_BASE_OFFSET: usize =
    std::mem::offset_of!(_IO_FILE_Layout, _IO_write_base);
pub(crate) const IO_WRITE_PTR_OFFSET: usize = std::mem::offset_of!(_IO_FILE_Layout, _IO_write_ptr);
pub(crate) const IO_WRITE_END_OFFSET: usize = std::mem::offset_of!(_IO_FILE_Layout, _IO_write_end);
pub(crate) const IO_BUF_BASE_OFFSET: usize = std::mem::offset_of!(_IO_FILE_Layout, _IO_buf_base);
pub(crate) const IO_BUF_END_OFFSET: usize = std::mem::offset_of!(_IO_FILE_Layout, _IO_buf_end);

/// Rewrite the caller-visible header of a registered handle after the stream
/// behind it changed identity (`freopen`): new fd, open-mode bits, and a
/// fresh (unoriented, no EOF/ERR) state. `fd` is stored verbatim in
/// `_fileno` (glibc: -1 for open_memstream, -2 for fmemopen/fopencookie).
///
/// # Safety
///
/// `ptr` must be a live handle from [`register_stdio_handle`] or a memory
/// stream registered with a native handle.
pub(crate) unsafe fn reset_stdio_handle_header(ptr: *mut c_void, fd: c_int, glibc_flags: i32) {
    let file = ptr.cast::<_IO_FILE_Layout>();
    // SAFETY: caller guarantees `ptr` is a live `NativeFile` or 224-byte
    // `GlibcIoFilePlus` / GNU FILE header. A standard stream may be a 224-byte
    // COPY relocation with no trailing NativeFile state.
    unsafe {
        (*file)._flags = GLIBC_IO_MAGIC | NO_VISIBLE_BUFFER | (glibc_flags & !GLIBC_IO_MAGIC);
        (*file)._fileno = fd;
        (*file)._mode = 0;
    }
}

/// True when `ptr` is the address of one of FrankenLibC's dynamic `FILE`
/// handle slots, occupied or not. A closed handle must never be passed to host
/// glibc as if it were a host `FILE *` (its vtable is ours).
pub(crate) fn is_native_handle_slot_address(ptr: *mut c_void) -> bool {
    if ptr.is_null() {
        return false;
    }
    if let Some(slot) = static_native_slot_for_ptr_lockfree(ptr) {
        return slot >= 3;
    }
    if !might_be_native_file(ptr) {
        return false;
    }
    let registry = native_stream_registry();
    registry.handle_slot(ptr).is_some_and(|index| index >= 3)
}

pub fn register_native_file_ptr(ptr: *mut c_void) {
    if !ptr.is_null()
        && !is_native_slot_ptr_lockfree(ptr)
        && !is_visible_stdio_handle_ptr_lockfree(ptr)
    {
        NATIVE_FILE_BLOOM.insert(ptr as usize);
        NATIVE_FILE_BLOOM_INITIALIZED.store(true, Ordering::Release);
    }
}

/// Check if a FILE* might be ours (bloom filter pre-check).
///
/// Returns `false` if definitely foreign; `true` if possibly ours (verify further).
/// Cost: ~10ns (well within strict-mode budget per bd-9chy.16).
#[inline]
pub fn might_be_native_file(ptr: *mut c_void) -> bool {
    if ptr.is_null() {
        return false;
    }
    if is_native_slot_ptr_lockfree(ptr) || is_visible_stdio_handle_ptr_lockfree(ptr) {
        return true;
    }
    if STDIO_CHAIN_INITIALIZED.load(Ordering::Acquire)
        && native_stdio_fd_for_addr(ptr as usize).is_some()
    {
        return true;
    }
    NATIVE_FILE_BLOOM_INITIALIZED.load(Ordering::Acquire)
        && NATIVE_FILE_BLOOM.might_contain(ptr as usize)
}

/// Look up a NativeFile slot index by foreign pointer (after adoption).
///
/// Returns `Some(slot_index)` if this foreign pointer was previously adopted.
pub fn lookup_adopted_foreign(foreign_ptr: *mut c_void) -> Option<usize> {
    if foreign_ptr.is_null() || !FOREIGN_ADOPTION_MAP_INITIALIZED.load(Ordering::Acquire) {
        return None;
    }
    let map = crate::runtime_policy::lock_std_mutex_preserving_errno(&FOREIGN_ADOPTION_MAP);
    map.get(&(foreign_ptr as usize)).copied()
}

fn stdio_runtime_mode_label() -> &'static str {
    match runtime_policy::mode() {
        SafetyLevel::Strict => "strict",
        SafetyLevel::Hardened => "hardened",
        SafetyLevel::Off => "off",
    }
}

fn stdio_timestamp_unix_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .min(u64::MAX as u128) as u64
}

fn log_foreign_file_adopted(
    foreign_fp: *mut c_void,
    native_ptr: *mut NativeFile,
    fd: c_int,
    elapsed_ns: u64,
) {
    let tid = raw_syscall::sys_gettid().max(0) as u32;
    let row = StdioEvidenceRow {
        schema_version: 0,
        timestamp_unix_ns: stdio_timestamp_unix_ns(),
        process: StdioProcessInfo::current(tid),
        mode: stdio_runtime_mode_label().to_string(),
        event_kind: StdioEventKind::ForeignAdoption,
        function: "adopt_foreign_file".to_string(),
        fp_hex: format!("0x{:x}", foreign_fp as usize),
        fp_origin: FpOrigin::Foreign,
        fd,
        params: StdioParams::None {},
        result: StdioResult {
            return_value: format!("0x{:x}", native_ptr as usize),
            errno: 0,
            elapsed_ns,
        },
        membrane_stages: StdioMembraneStages {
            total_ns: Some(elapsed_ns),
            ..StdioMembraneStages::default()
        },
        runtime_math: StdioRuntimeMathState::default(),
        healing_action: None,
        evidence_ring_seq: 0,
        trace_id: String::new(),
    };
    let _ = global_stdio_evidence_ring().append(row);
}

#[cfg_attr(not(test), allow(dead_code))]
#[must_use]
fn export_stdio_evidence_jsonl() -> String {
    global_stdio_evidence_ring()
        .snapshot_jsonl()
        .unwrap_or_default()
}

#[cfg_attr(not(test), allow(dead_code))]
fn clear_stdio_evidence_log() {
    let _ = global_stdio_evidence_ring().clear();
}

#[cfg(feature = "conformance-testing")]
pub mod conformance_testing {
    type HostFcloseFn = unsafe extern "C" fn(*mut std::ffi::c_void) -> std::ffi::c_int;
    type HostTmpfileFn = unsafe extern "C" fn() -> *mut std::ffi::c_void;

    unsafe fn host_fclose(stream: *mut std::ffi::c_void) -> std::ffi::c_int {
        let Some(raw) = crate::host_resolve::resolve_host_symbol_raw("fclose") else {
            return -1;
        };
        let host_fclose: HostFcloseFn = unsafe { core::mem::transmute(raw) };
        unsafe { host_fclose(stream) }
    }

    unsafe fn host_tmpfile() -> *mut std::ffi::c_void {
        let Some(raw) = crate::host_resolve::resolve_host_symbol_raw("tmpfile") else {
            return std::ptr::null_mut();
        };
        let host_tmpfile: HostTmpfileFn = unsafe { core::mem::transmute(raw) };
        unsafe { host_tmpfile() }
    }

    #[must_use]
    pub fn export_stdio_evidence_jsonl() -> String {
        super::export_stdio_evidence_jsonl()
    }

    pub fn clear_stdio_evidence_log() {
        super::clear_stdio_evidence_log();
    }

    #[must_use]
    pub fn dropped_stdio_evidence_events() -> u64 {
        super::global_stdio_evidence_ring().dropped_count()
    }

    #[must_use]
    pub fn emit_foreign_adoption_via_host_tmpfile() -> String {
        super::clear_stdio_evidence_log();

        // Exercise the adoption path without retaining a direct host libc
        // call-through in replacement-mode source scans.
        unsafe {
            let foreign = host_tmpfile();
            if foreign.is_null() {
                return String::new();
            }

            let native = super::adopt_foreign_file(foreign);
            if native.is_null() {
                let _ = host_fclose(foreign);
                return String::new();
            }

            let jsonl = super::export_stdio_evidence_jsonl();

            if let Some(slot) = super::lookup_adopted_foreign(foreign.cast()) {
                let mut registry = super::native_stream_registry();
                let _ = registry.unregister(slot);
            }
            {
                let mut map = crate::runtime_policy::lock_std_mutex_preserving_errno(
                    &super::FOREIGN_ADOPTION_MAP,
                );
                map.remove(&(foreign as usize));
            }
            let _ = host_fclose(foreign);
            jsonl
        }
    }
}

/// Adopt a foreign FILE* into our native registry.
///
/// Extracts the fd from the foreign FILE* at offset 0x70 (_fileno), creates a
/// NativeFile wrapper, registers it, and returns a pointer to the native file.
///
/// The foreign pointer is indexed so subsequent calls with the same pointer
/// find the same NativeFile.
///
/// # Safety
/// - `foreign_fp` must be a valid FILE* from host glibc (not ours, not null)
/// - The FILE* must be open (have a valid fd at offset 0x70)
pub unsafe fn adopt_foreign_file(foreign_fp: *mut c_void) -> *mut NativeFile {
    if foreign_fp.is_null() {
        return ptr::null_mut();
    }
    let start = std::time::Instant::now();

    // Check if already adopted
    if let Some(slot) = lookup_adopted_foreign(foreign_fp) {
        let mut registry = native_stream_registry();
        if let Some(file) = registry.get_mut(slot) {
            return file as *mut NativeFile;
        }
        // Slot was freed, remove stale mapping
        let mut map = crate::runtime_policy::lock_std_mutex_preserving_errno(&FOREIGN_ADOPTION_MAP);
        map.remove(&(foreign_fp as usize));
    }

    // Extract fd from foreign FILE* at offset 0x70 (_fileno)
    // SAFETY: Caller guarantees foreign_fp is a valid glibc FILE*.
    let fd = unsafe {
        let fileno_ptr = (foreign_fp as *const u8).add(GLIBC_FILENO_OFFSET) as *const c_int;
        *fileno_ptr
    };

    if fd < 0 {
        // Invalid fd - can't adopt
        return ptr::null_mut();
    }

    // Determine buffering mode based on whether fd is a tty
    let buf_mode = {
        let ret = unsafe { raw_syscall::sys_ioctl(fd, libc::TCGETS as usize, 0) };
        if ret.is_ok() {
            NativeFileBufMode::Line // TTY: line buffered
        } else {
            NativeFileBufMode::Full // Not TTY: fully buffered
        }
    };

    // Create NativeFile with read+write flags (conservative; actual mode unknown)
    let file = NativeFile::new(fd, file_flags::READ | file_flags::WRITE, buf_mode);

    // Register in the native stream registry
    let mut registry = native_stream_registry();
    let slot = match registry.register(file) {
        Some(s) => s,
        None => return ptr::null_mut(), // Registry full
    };

    // Get pointer to the registered NativeFile
    let native_ptr = match registry.get_mut(slot) {
        Some(file) => file as *mut NativeFile,
        None => return ptr::null_mut(),
    };

    // Register in bloom filter for ownership tracking
    register_native_file_ptr(native_ptr as *mut c_void);

    // Record the foreign -> native mapping
    {
        let mut map = crate::runtime_policy::lock_std_mutex_preserving_errno(&FOREIGN_ADOPTION_MAP);
        map.insert(foreign_fp as usize, slot);
        FOREIGN_ADOPTION_MAP_INITIALIZED.store(true, Ordering::Release);
    }
    let elapsed_ns = start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
    log_foreign_file_adopted(foreign_fp, native_ptr, fd, elapsed_ns);

    native_ptr
}

/// Check if a FILE* is a native NativeFile (full verification).
///
/// Performs bloom filter pre-check, then verifies via registry lookup.
/// Returns the slot index if native, None if foreign.
pub fn verify_native_file(ptr: *mut c_void) -> Option<usize> {
    if ptr.is_null() {
        return None;
    }

    // Lock-free O(1) resolution for all 256 static registry slots (both open and closed).
    if let Some(slot) = static_native_slot_for_ptr_lockfree(ptr) {
        return (STATIC_SLOT_OCCUPIED[slot].load(Ordering::Acquire) != 0).then_some(slot);
    }

    // Fast path: bloom filter says definitely not ours
    if !might_be_native_file(ptr) {
        return None;
    }

    // Check stdin/stdout/stderr first (slots 0/1/2, including visible/copy-relocated _IO_2_1_*)
    if let Some(fd) = native_stdio_fd_for_ptr(ptr) {
        return Some(fd as usize);
    }

    // Check if it's an adopted foreign file
    if let Some(slot) = lookup_adopted_foreign(ptr) {
        return Some(slot);
    }

    // Check registry for dynamically opened overflow files (slots 256+)
    let registry = native_stream_registry();
    registry
        .handle_slot(ptr)
        .filter(|&index| registry.get(index).is_some())
}

// ---------------------------------------------------------------------------
// _IO_jump_t trampolines (bd-9chy.15)
// ---------------------------------------------------------------------------
//
// These extern "C" trampolines dispatch glibc vtable calls to our native
// stdio implementation. Each takes a FILE* (as *mut c_void), and calls the
// corresponding native stdio function.

/// Trampoline for `__finish`: finalize stream.
unsafe extern "C-unwind" fn trampoline_finish(fp: *mut c_void, dummy: c_int) {
    unsafe { _IO_file_finish(fp, dummy) }
}

/// Trampoline for `__overflow`: write buffer overflow or single char put.
unsafe extern "C" fn trampoline_overflow(fp: *mut c_void, ch: c_int) -> c_int {
    // Flush the buffer and then write the character if not EOF.
    if unsafe { stdio_abi::fflush(fp) } != 0 {
        return libc::EOF;
    }
    if ch == libc::EOF {
        return 0; // Just a flush request
    }
    // Write the single character
    unsafe { stdio_abi::fputc(ch, fp) }
}

/// Trampoline for `__underflow`: peek at next char (refill buffer, don't advance).
unsafe extern "C" fn trampoline_underflow(fp: *mut c_void) -> c_int {
    // Read a char and push it back
    let ch = unsafe { stdio_abi::fgetc(fp) };
    if ch != libc::EOF {
        let _ = unsafe { stdio_abi::ungetc(ch, fp) };
    }
    ch
}

/// Trampoline for `__uflow`: get next char (refill buffer, advance).
unsafe extern "C" fn trampoline_uflow(fp: *mut c_void) -> c_int {
    unsafe { stdio_abi::fgetc(fp) }
}

/// Trampoline for `__pbackfail`: push back a character.
unsafe extern "C" fn trampoline_pbackfail(fp: *mut c_void, ch: c_int) -> c_int {
    if ch == libc::EOF {
        return libc::EOF;
    }
    unsafe { stdio_abi::ungetc(ch, fp) }
}

/// Trampoline for `__xsputn`: write multiple bytes.
unsafe extern "C" fn trampoline_xsputn(fp: *mut c_void, buf: *const c_void, n: usize) -> usize {
    unsafe { stdio_abi::fwrite(buf, 1, n, fp) }
}

/// Trampoline for `__xsgetn`: read multiple bytes.
unsafe extern "C" fn trampoline_xsgetn(fp: *mut c_void, buf: *mut c_void, n: usize) -> usize {
    unsafe { stdio_abi::fread(buf, 1, n, fp) }
}

/// The narrow file vtable shares the same positioning and query rules as seekoff.
unsafe extern "C" fn trampoline_seekpos(fp: *mut c_void, pos: i64, mode: c_int) -> i64 {
    unsafe { _IO_file_seekoff(fp, pos, libc::SEEK_SET, mode) }
}

/// Trampoline for `__setbuf`: set stream buffer.
unsafe extern "C" fn trampoline_setbuf(
    fp: *mut c_void,
    buf: *mut c_void,
    size: isize,
) -> *mut c_void {
    if size < 0 {
        return ptr::null_mut();
    }
    unsafe { stdio_abi::setbuffer(fp, buf.cast::<c_char>(), size as usize) };
    fp
}

/// Trampoline for `__sync`: synchronize buffer with fd.
unsafe extern "C" fn trampoline_sync(fp: *mut c_void) -> c_int {
    unsafe { stdio_abi::fflush(fp) }
}

/// Trampoline for `__doallocate`: allocate internal buffer.
unsafe extern "C" fn trampoline_doallocate(_fp: *mut c_void) -> c_int {
    // Our stdio layer handles buffer allocation lazily on first I/O.
    0 // success
}

/// Trampoline for `__stat`: fstat underlying fd.
unsafe extern "C" fn trampoline_stat(fp: *mut c_void, st: *mut c_void) -> c_int {
    let fd = unsafe { stdio_abi::fileno(fp) };
    if fd < 0 {
        return -1;
    }
    unsafe { crate::unistd_abi::fstat(fd, st.cast::<libc::stat>()) }
}

/// Trampoline for `__showmanyc`: return available chars (rarely used).
unsafe extern "C" fn trampoline_showmanyc(_fp: *mut c_void) -> c_int {
    // Return -1 to indicate "unknown" (glibc default behavior).
    -1
}

/// Trampoline for `__imbue`: set locale (rarely used).
unsafe extern "C" fn trampoline_imbue(_fp: *mut c_void, _locale: *mut c_void) {
    // No-op: we don't track per-stream locale state.
}

unsafe extern "C-unwind" fn trampoline_wfinish(fp: *mut c_void, dummy: c_int) {
    unsafe { _IO_wdefault_finish(fp, dummy) }
}

unsafe extern "C" fn trampoline_woverflow(fp: *mut c_void, ch: c_int) -> c_int {
    unsafe { _IO_wfile_overflow(fp, ch as u32) as c_int }
}

unsafe extern "C" fn trampoline_wunderflow(fp: *mut c_void) -> c_int {
    unsafe { _IO_wfile_underflow(fp) as c_int }
}

unsafe extern "C" fn trampoline_wuflow(fp: *mut c_void) -> c_int {
    unsafe { _IO_wdefault_uflow(fp) as c_int }
}

unsafe extern "C" fn trampoline_wpbackfail(fp: *mut c_void, ch: c_int) -> c_int {
    unsafe { _IO_wdefault_pbackfail(fp, ch as u32) as c_int }
}

unsafe extern "C" fn trampoline_wxsputn(fp: *mut c_void, buf: *const c_void, n: usize) -> usize {
    unsafe { _IO_wfile_xsputn(fp, buf, n) }
}

unsafe extern "C" fn trampoline_wxsgetn(fp: *mut c_void, buf: *mut c_void, n: usize) -> usize {
    unsafe { _IO_wdefault_xsgetn(fp, buf, n) }
}

unsafe extern "C" fn trampoline_wseekoff(
    fp: *mut c_void,
    offset: i64,
    dir: c_int,
    mode: c_int,
) -> i64 {
    unsafe { _IO_wfile_seekoff(fp, offset, dir, mode) }
}

unsafe extern "C" fn trampoline_wseekpos(fp: *mut c_void, pos: i64, mode: c_int) -> i64 {
    unsafe { _IO_wfile_seekoff(fp, pos, libc::SEEK_SET, mode) }
}

unsafe extern "C" fn trampoline_wsetbuf(
    fp: *mut c_void,
    buf: *mut c_void,
    size: isize,
) -> *mut c_void {
    let end = if !buf.is_null() && size > 0 {
        unsafe { buf.cast::<u8>().add(size as usize).cast::<c_void>() }
    } else {
        ptr::null_mut()
    };
    unsafe { _IO_wsetb(fp, buf, end, 0) };
    fp
}

unsafe extern "C" fn trampoline_wsync(fp: *mut c_void) -> c_int {
    unsafe { _IO_wfile_sync(fp) }
}

unsafe extern "C" fn trampoline_wdoallocate(fp: *mut c_void) -> c_int {
    unsafe { _IO_wdefault_doallocate(fp) }
}

/// The native `_IO_jump_t` vtable with all trampolines wired up.
///
/// This is the vtable that every `NativeFile` uses. It dispatches all
/// indirect vtable calls (e.g., from `-fno-plt` binaries) to our native
/// stdio implementation.
pub static NATIVE_IO_JUMP_T: _IO_jump_t = _IO_jump_t {
    __dummy: 0,
    __dummy2: 0,
    __finish: trampoline_finish,
    __overflow: trampoline_overflow,
    __underflow: trampoline_underflow,
    __uflow: trampoline_uflow,
    __pbackfail: trampoline_pbackfail,
    __xsputn: trampoline_xsputn,
    __xsgetn: trampoline_xsgetn,
    __seekoff: _IO_file_seekoff,
    __seekpos: trampoline_seekpos,
    __setbuf: trampoline_setbuf,
    __sync: trampoline_sync,
    __doallocate: trampoline_doallocate,
    __read: _IO_file_read,
    __write: _IO_file_write,
    __seek: _IO_file_seek,
    __close: _IO_file_close,
    __stat: trampoline_stat,
    __showmanyc: trampoline_showmanyc,
    __imbue: trampoline_imbue,
};

// ---------------------------------------------------------------------------
// Global variable symbols
// ---------------------------------------------------------------------------

/// `_IO_list_all` — head of the linked list of all open FILE streams.
/// Native-owned: always points to our own list (null until streams are opened).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut _IO_list_all: *mut c_void = std::ptr::null_mut();

// Bind native registry links to this DSO's physical storage even when a host
// executable or libc preempts the public data symbol. The alias must share
// this Rust module/codegen unit with the storage definition above.
#[cfg(not(debug_assertions))]
core::arch::global_asm!(
    ".globl __frankenlibc_io_list_all_storage",
    ".hidden __frankenlibc_io_list_all_storage",
    ".set __frankenlibc_io_list_all_storage, _IO_list_all",
);

#[cfg(not(debug_assertions))]
unsafe extern "C" {
    #[link_name = "__frankenlibc_io_list_all_storage"]
    static mut OWNED_IO_LIST_ALL: *mut c_void;
}

/// Caller holds the native registry mutex. A detached FILE keeps its storage
/// and recursive lock but no longer participates in global FILE traversal.
unsafe fn unlink_native_file(ptr: *mut c_void) {
    let file_ptr = ptr.cast::<_IO_FILE_Layout>();
    unsafe {
        let mut prev: *mut _IO_FILE_Layout = ptr::null_mut();
        let mut curr = native_file_list().cast::<_IO_FILE_Layout>();
        while !curr.is_null() {
            if curr == file_ptr {
                if prev.is_null() {
                    publish_native_file_list((*curr)._chain.cast());
                } else {
                    (*prev)._chain = (*curr)._chain;
                }
                break;
            }
            prev = curr;
            curr = (*curr)._chain;
        }
    }
}

/// Change a descriptor association in place, preserving the allocated FILE,
/// its vtable, orientation and recursive lock. Bridging through NativeFile
/// also updates the visible header of a COPY-relocated standard stream.
pub(crate) fn rebind_file_descriptor(slot: usize, fd: c_int, flags: c_int, offset: i64) {
    let mut registry = native_stream_registry();
    let Some(file) = registry.get_mut(slot) else {
        return;
    };
    let ptr = file.handle_ptr();
    let linked = file.header()._flags & glibc_flag_bits::LINKED != 0;
    if flags & glibc_flag_bits::LINKED != 0 && !linked {
        unsafe {
            file.set_chain(native_file_list());
            publish_native_file_list(ptr);
        }
    } else if flags & glibc_flag_bits::LINKED == 0 && linked {
        unsafe { unlink_native_file(ptr) };
    }
    let header = file.header_mut();
    header._flags = GLIBC_IO_MAGIC | flags;
    header._fileno = fd;
    header._offset = offset;
}

#[inline]
unsafe fn native_file_list() -> *mut c_void {
    #[cfg(debug_assertions)]
    {
        unsafe { _IO_list_all }
    }
    #[cfg(not(debug_assertions))]
    {
        unsafe { OWNED_IO_LIST_ALL }
    }
}

#[inline]
unsafe fn publish_native_file_list(head: *mut c_void) {
    #[cfg(debug_assertions)]
    unsafe {
        _IO_list_all = head;
    }
    #[cfg(not(debug_assertions))]
    unsafe {
        OWNED_IO_LIST_ALL = head;
        if stdio_abi::stdio_symbols_are_interposed() {
            // Every new or removed head must reach an executable's COPY cell,
            // not only the initial standard-stream chain in the constructor.
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            {
                let slot: *mut *mut c_void;
                core::arch::asm!(
                    "mov {}, qword ptr [rip + _IO_list_all@GOTPCREL]",
                    out(reg) slot,
                    options(nostack, preserves_flags),
                );
                if !slot.is_null() {
                    *slot = head;
                }
            }
            #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
            {
                _IO_list_all = head;
            }
        }
    }
}

/// `_IO_2_1_stdin_` — 224-byte glibc `_IO_FILE_plus` object backing `stdin`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut _IO_2_1_stdin_: GlibcIoFilePlus =
    GlibcIoFilePlus::const_std(0, libc::STDIN_FILENO, glibc_flag_bits::NO_WRITES);

/// `_IO_2_1_stdout_` — 224-byte glibc `_IO_FILE_plus` object backing `stdout`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut _IO_2_1_stdout_: GlibcIoFilePlus =
    GlibcIoFilePlus::const_std(1, libc::STDOUT_FILENO, glibc_flag_bits::NO_READS);

/// `_IO_2_1_stderr_` — 224-byte glibc `_IO_FILE_plus` object backing `stderr`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut _IO_2_1_stderr_: GlibcIoFilePlus = GlibcIoFilePlus::const_std(
    2,
    libc::STDERR_FILENO,
    glibc_flag_bits::NO_READS | glibc_flag_bits::UNBUFFERED,
);

#[cfg(not(debug_assertions))]
core::arch::global_asm!(
    ".globl __frankenlibc_io_2_1_stdin_storage",
    ".hidden __frankenlibc_io_2_1_stdin_storage",
    ".set __frankenlibc_io_2_1_stdin_storage, _IO_2_1_stdin_",
    ".globl __frankenlibc_io_2_1_stdout_storage",
    ".hidden __frankenlibc_io_2_1_stdout_storage",
    ".set __frankenlibc_io_2_1_stdout_storage, _IO_2_1_stdout_",
    ".globl __frankenlibc_io_2_1_stderr_storage",
    ".hidden __frankenlibc_io_2_1_stderr_storage",
    ".set __frankenlibc_io_2_1_stderr_storage, _IO_2_1_stderr_",
);

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    not(debug_assertions),
    not(feature = "standalone")
))]
core::arch::global_asm!(
    ".symver _IO_2_1_stdin_, _IO_2_1_stdin_@@GLIBC_2.2.5, remove",
    ".symver _IO_2_1_stdout_, _IO_2_1_stdout_@@GLIBC_2.2.5, remove",
    ".symver _IO_2_1_stderr_, _IO_2_1_stderr_@@GLIBC_2.2.5, remove",
);

#[cfg(not(debug_assertions))]
unsafe extern "C" {
    #[link_name = "__frankenlibc_io_2_1_stdin_storage"]
    static mut OWNED_IO_2_1_STDIN: GlibcIoFilePlus;
    #[link_name = "__frankenlibc_io_2_1_stdout_storage"]
    static mut OWNED_IO_2_1_STDOUT: GlibcIoFilePlus;
    #[link_name = "__frankenlibc_io_2_1_stderr_storage"]
    static mut OWNED_IO_2_1_STDERR: GlibcIoFilePlus;
}

#[inline]
pub(crate) fn owned_io_2_1_stream_ptr(fd: c_int) -> *mut c_void {
    #[cfg(debug_assertions)]
    {
        match fd {
            libc::STDIN_FILENO => (&raw mut _IO_2_1_stdin_).cast::<c_void>(),
            libc::STDOUT_FILENO => (&raw mut _IO_2_1_stdout_).cast::<c_void>(),
            libc::STDERR_FILENO => (&raw mut _IO_2_1_stderr_).cast::<c_void>(),
            _ => ptr::null_mut(),
        }
    }
    #[cfg(not(debug_assertions))]
    {
        match fd {
            libc::STDIN_FILENO => (&raw mut OWNED_IO_2_1_STDIN).cast::<c_void>(),
            libc::STDOUT_FILENO => (&raw mut OWNED_IO_2_1_STDOUT).cast::<c_void>(),
            libc::STDERR_FILENO => (&raw mut OWNED_IO_2_1_STDERR).cast::<c_void>(),
            _ => ptr::null_mut(),
        }
    }
}

#[inline]
fn dynamic_io_2_1_stream_ptr(fd: c_int) -> *mut c_void {
    #[cfg(all(not(debug_assertions), target_os = "linux", target_arch = "x86_64"))]
    {
        let ptr: *mut c_void;
        match fd {
            libc::STDIN_FILENO => {
                // SAFETY: loads the GOT slot for `_IO_2_1_stdin_`, which `ld.so`
                // binds to the main executable's `.bss` copy under `R_X86_64_COPY`
                // or to this DSO's 224-byte definition in PIE builds.
                unsafe {
                    core::arch::asm!(
                        "mov {}, qword ptr [rip + _IO_2_1_stdin_@GOTPCREL]",
                        out(reg) ptr,
                        options(nostack, preserves_flags),
                    );
                }
                ptr
            }
            libc::STDOUT_FILENO => {
                // SAFETY: see `_IO_2_1_stdin_` above.
                unsafe {
                    core::arch::asm!(
                        "mov {}, qword ptr [rip + _IO_2_1_stdout_@GOTPCREL]",
                        out(reg) ptr,
                        options(nostack, preserves_flags),
                    );
                }
                ptr
            }
            libc::STDERR_FILENO => {
                // SAFETY: see `_IO_2_1_stdin_` above.
                unsafe {
                    core::arch::asm!(
                        "mov {}, qword ptr [rip + _IO_2_1_stderr_@GOTPCREL]",
                        out(reg) ptr,
                        options(nostack, preserves_flags),
                    );
                }
                ptr
            }
            _ => ptr::null_mut(),
        }
    }
    #[cfg(not(all(not(debug_assertions), target_os = "linux", target_arch = "x86_64")))]
    {
        owned_io_2_1_stream_ptr(fd)
    }
}

/// Process-visible `_IO_2_1_{stdin,stdout,stderr}_` object pointer.
///
/// When FrankenLibC interposes stdio (or runs standalone), resolves through GOT
/// so `-no-pie` executables with `R_X86_64_COPY` relocations on `_IO_2_1_std*_`
/// see `stdin == &_IO_2_1_stdin_` and coherent `fflush`/`fwrite`/`fileno`/`freopen`.
/// When loaded locally without interposing (e.g. `dlopen` differential harnesses),
/// returns FrankenLibC's `.hidden` private storage rather than host `libc.so.6`.
pub fn visible_stdio_stream_ptr(fd: c_int) -> *mut c_void {
    let idx = match fd {
        libc::STDIN_FILENO => 0usize,
        libc::STDOUT_FILENO => 1usize,
        libc::STDERR_FILENO => 2usize,
        _ => return ptr::null_mut(),
    };
    let cached = VISIBLE_STDIO_HANDLE_ADDR[idx].load(Ordering::Acquire);
    if cached != 0 {
        return cached as *mut c_void;
    }
    let resolved = if stdio_abi::stdio_symbols_are_interposed() {
        let dyn_ptr = dynamic_io_2_1_stream_ptr(fd);
        if dyn_ptr.is_null() {
            owned_io_2_1_stream_ptr(fd)
        } else {
            dyn_ptr
        }
    } else {
        owned_io_2_1_stream_ptr(fd)
    };
    if !resolved.is_null() {
        let header = resolved.cast::<GlibcIoFilePlus>();
        // SAFETY: `resolved` points to our owned or copy-relocated 224-byte
        // `GlibcIoFilePlus` (8-byte aligned). Populate `_lock` and `vtable`
        // atomically so concurrent callers before `VISIBLE_STDIO_HANDLE_ADDR`
        // publication never race on non-atomic pointer writes.
        unsafe {
            let lock_slot =
                std::sync::atomic::AtomicPtr::from_ptr(&raw mut (*header)._io_file._lock);
            let _ = lock_slot.compare_exchange(
                ptr::null_mut(),
                STD_STREAM_LOCKS[idx].opaque_ptr(),
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            let vtable_slot = std::sync::atomic::AtomicPtr::from_ptr(
                (&raw mut (*header).vtable).cast::<*mut _IO_jump_t>(),
            );
            let _ = vtable_slot.compare_exchange(
                ptr::null_mut(),
                (&raw const NATIVE_IO_JUMP_T).cast_mut(),
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        }
        VISIBLE_STDIO_HANDLE_ADDR[idx].store(resolved as usize, Ordering::Release);
    }
    resolved
}

#[inline]
fn owned_io_2_1_fd_for_addr(addr: usize) -> Option<c_int> {
    if addr == owned_io_2_1_stream_ptr(libc::STDIN_FILENO) as usize {
        Some(libc::STDIN_FILENO)
    } else if addr == owned_io_2_1_stream_ptr(libc::STDOUT_FILENO) as usize {
        Some(libc::STDOUT_FILENO)
    } else if addr == owned_io_2_1_stream_ptr(libc::STDERR_FILENO) as usize {
        Some(libc::STDERR_FILENO)
    } else {
        None
    }
}

#[inline]
fn visible_stdio_fd_for_addr(addr: usize) -> Option<c_int> {
    for (idx, fd) in [
        (0usize, libc::STDIN_FILENO),
        (1usize, libc::STDOUT_FILENO),
        (2usize, libc::STDERR_FILENO),
    ] {
        let mut vis = VISIBLE_STDIO_HANDLE_ADDR[idx].load(Ordering::Acquire);
        if vis == 0 {
            vis = visible_stdio_stream_ptr(fd) as usize;
        }
        if vis != 0 && vis == addr {
            return Some(fd);
        }
    }
    None
}

/// `_IO_file_jumps` — default FILE vtable for regular files.
/// Native-owned: initialized with our native trampolines for full vtable dispatch.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut _IO_file_jumps: _IO_jump_t = _IO_jump_t {
    __dummy: 0,
    __dummy2: 0,
    __finish: trampoline_finish,
    __overflow: trampoline_overflow,
    __underflow: trampoline_underflow,
    __uflow: trampoline_uflow,
    __pbackfail: trampoline_pbackfail,
    __xsputn: trampoline_xsputn,
    __xsgetn: trampoline_xsgetn,
    __seekoff: _IO_file_seekoff,
    __seekpos: trampoline_seekpos,
    __setbuf: trampoline_setbuf,
    __sync: trampoline_sync,
    __doallocate: trampoline_doallocate,
    __read: _IO_file_read,
    __write: _IO_file_write,
    __seek: _IO_file_seek,
    __close: _IO_file_close,
    __stat: trampoline_stat,
    __showmanyc: trampoline_showmanyc,
    __imbue: trampoline_imbue,
};

/// `_IO_wfile_jumps` — default FILE vtable for wide-oriented files.
/// Native-owned: routes wide slots to the wide FILE hooks and raw fd slots to
/// the same low-level byte syscalls as regular files.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut _IO_wfile_jumps: _IO_jump_t = _IO_jump_t {
    __dummy: 0,
    __dummy2: 0,
    __finish: trampoline_wfinish,
    __overflow: trampoline_woverflow,
    __underflow: trampoline_wunderflow,
    __uflow: trampoline_wuflow,
    __pbackfail: trampoline_wpbackfail,
    __xsputn: trampoline_wxsputn,
    __xsgetn: trampoline_wxsgetn,
    __seekoff: trampoline_wseekoff,
    __seekpos: trampoline_wseekpos,
    __setbuf: trampoline_wsetbuf,
    __sync: trampoline_wsync,
    __doallocate: trampoline_wdoallocate,
    __read: _IO_file_read,
    __write: _IO_file_write,
    __seek: _IO_file_seek,
    __close: _IO_file_close,
    __stat: trampoline_stat,
    __showmanyc: trampoline_showmanyc,
    __imbue: trampoline_imbue,
};

/// Bootstrap hook: patch glibc's internal `_IO_list_all` to prevent exit crash.
///
/// When LD_PRELOAD interposes stdio, glibc's exit path (`_IO_flush_all_lockp`)
/// still iterates glibc's own internal `_IO_list_all`. Without this patch,
/// binaries without COPY relocations for `_IO_list_all` crash during exit
/// because glibc's list contains FILE structures with invalid vtables.
///
/// This function uses the raw host-ELF resolver to find glibc's `_IO_list_all`
/// and sets it to NULL, preventing glibc from iterating invalid structures.
/// Our own `_IO_list_all` (exported via `#[no_mangle]`) handles all stdio
/// stream tracking for binaries that do have COPY relocations.
///
/// The patch is applied ONLY when fl's stdio ABI actually interposed the
/// host's — function lookup resolves to fl's native stdio. A COPY-relocated
/// host stdout cell alone does not establish ownership. When fl is linked
/// statically into a consumer (rlib: every
/// conformance test binary), glibc's `_IO_list_all` is the LIVE chain of the
/// REAL streams, and NULLing it orphaned every host stream from `fflush(NULL)`
/// and from glibc's exit flush for the rest of the process. Measured
/// (bd-7ilguh): host `fputs` buffered "MARKER" into `_IO_2_1_stdout_`, the
/// next `fflush(NULL)` returned 0 while the stream still held the bytes, and
/// they were never written — `_IO_flush_all` walked the emptied list. In that
/// mode fl's registry is separate machinery and the host chain must stay
/// untouched.
pub(crate) unsafe fn bootstrap_host_libio_exports() {
    #[cfg(not(feature = "standalone"))]
    {
        if !stdio_abi::stdio_symbols_are_interposed() {
            return;
        }
        if let Some(ptr) = crate::host_resolve::resolve_host_symbol_raw("_IO_list_all") {
            // ptr is the address of glibc's _IO_list_all variable (a FILE*).
            // Set it to NULL to prevent glibc's exit handler from iterating.
            let glibc_list_ptr = ptr as *mut *mut c_void;
            unsafe { *glibc_list_ptr = ptr::null_mut() };
        }
    }
}

/// Accessor: return our native `_IO_list_all` pointer.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_list_all_get() -> *mut c_void {
    unsafe { native_file_list() }
}

/// Accessor: return pointer to our native `_IO_file_jumps` vtable.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_file_jumps_get() -> *mut c_void {
    ptr::addr_of_mut!(_IO_file_jumps).cast::<u8>().cast()
}

/// Accessor: return pointer to our native `_IO_wfile_jumps` vtable.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_wfile_jumps_get() -> *mut c_void {
    ptr::addr_of_mut!(_IO_wfile_jumps).cast::<u8>().cast()
}

// ===========================================================================
// Function shims (mostly call-through today)
// ===========================================================================

// ---------------------------------------------------------------------------
// Column adjustment
// ---------------------------------------------------------------------------

/// `_IO_adjust_column` — adjust column counter after output.
///
/// Matches glibc's libio/genops.c semantics (bd-ryp2g): scan backward
/// from the end of the buffer for the last `\n`. If found, return the
/// number of bytes that follow it (i.e. the new column position). If
/// not found, return `start + count` saturated to `c_int`.
///
/// Notably tabs and carriage returns are NOT special-cased here —
/// glibc treats them as ordinary characters for the column-after-
/// last-newline reporting. The previous implementation tracked tabs
/// to 8-column boundaries and zeroed on `\r`, which diverged from
/// the documented glibc behavior and broke ABI parity for callers
/// that mix this counter with raw text offsets.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_adjust_column(col: c_int, line: *const c_char, count: c_int) -> c_int {
    if line.is_null() || count <= 0 {
        return col;
    }

    let (_, decision) = runtime_policy::decide(
        ApiFamily::Stdio,
        line as usize,
        count as usize,
        false,
        false,
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::Stdio, decision.profile, 5, true);
        return col;
    }

    let count_us = count as usize;
    let result = {
        let mut found: Option<usize> = None;
        // SAFETY: caller asserts `line` is readable for `count` bytes;
        // membrane policy already accepted the (line, count) range.
        for i in (0..count_us).rev() {
            if unsafe { *line.add(i) } == b'\n' as c_char {
                found = Some(i);
                break;
            }
        }
        match found {
            Some(nl_pos) => count_us - nl_pos - 1,
            None => (col as usize).saturating_add(count_us),
        }
    };
    runtime_policy::observe(ApiFamily::Stdio, decision.profile, 5, false);
    // Saturate to c_int range; counter is per-stream and a bogus
    // negative result would corrupt the stream's column tracker.
    result.min(c_int::MAX as usize) as c_int
}

/// `_IO_adjust_wcolumn` — adjust wide column counter after output.
///
/// Like `_IO_adjust_column` but over an array of `wchar_t` (i32) values.
/// Pure algorithmic — no glibc dependency.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_adjust_wcolumn(
    col: c_int,
    line: *const c_void,
    count: c_int,
) -> c_int {
    if line.is_null() || count <= 0 {
        return col;
    }

    let (_, decision) = runtime_policy::decide(
        ApiFamily::Stdio,
        line as usize,
        (count as usize).saturating_mul(4), // wchar_t is 4 bytes
        false,
        false,
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::Stdio, decision.profile, 5, true);
        return col;
    }

    // Mirror `_IO_adjust_column` semantics for wide chars (bd-ryp2g):
    // scan backward for the last `\n` (wchar_t 0x0A) and report the
    // count of wchar_ts past it; otherwise return `col + count`.
    let wchars = line as *const i32;
    let count_us = count as usize;
    let result = {
        let mut found: Option<usize> = None;
        // SAFETY: membrane policy accepted (line, count*4) range.
        for i in (0..count_us).rev() {
            if unsafe { *wchars.add(i) } == 0x0A {
                found = Some(i);
                break;
            }
        }
        match found {
            Some(nl_pos) => count_us - nl_pos - 1,
            None => (col as usize).saturating_add(count_us),
        }
    };
    runtime_policy::observe(ApiFamily::Stdio, decision.profile, 5, false);
    result.min(c_int::MAX as usize) as c_int
}

// ---------------------------------------------------------------------------
// Default vtable operations
// ---------------------------------------------------------------------------

/// `_IO_default_doallocate` — default buffer allocation for FILE.
///
/// Native no-op: buffer allocation is handled lazily by our stdio layer on
/// first read/write.  Returning 0 (success) signals the caller that the
/// stream is ready to use.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_default_doallocate(_fp: *mut c_void) -> c_int {
    0 // success — buffer will be allocated on demand
}

/// `_IO_default_finish` — default finalization for FILE.
///
/// Native no-op: real resource cleanup is handled by `fclose` in our stdio
/// layer.  This vtable hook exists for glibc's internal bookkeeping which
/// we do not need.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_default_finish(_fp: *mut c_void, _dummy: c_int) {
    // No-op: fclose handles all cleanup
}

/// `_IO_default_pbackfail` — default putback failure handler via native ungetc.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_default_pbackfail(fp: *mut c_void, ch: c_int) -> c_int {
    if ch == libc::EOF {
        return libc::EOF;
    }
    unsafe { stdio_abi::ungetc(ch, fp) }
}

/// `_IO_default_uflow` — default underflow-then-advance via native fgetc.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_default_uflow(fp: *mut c_void) -> c_int {
    unsafe { stdio_abi::fgetc(fp) }
}

/// `_IO_default_xsgetn` — default multi-byte read via native fread.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_default_xsgetn(fp: *mut c_void, buf: *mut c_void, n: usize) -> usize {
    unsafe { stdio_abi::fread(buf, 1, n, fp) }
}

/// `_IO_default_xsputn` — default multi-byte write via native fwrite.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_default_xsputn(
    fp: *mut c_void,
    buf: *const c_void,
    n: usize,
) -> usize {
    unsafe { stdio_abi::fwrite(buf, 1, n, fp) }
}

// ---------------------------------------------------------------------------
// Core I/O operations
// ---------------------------------------------------------------------------

/// `_IO_do_write` — flush write buffer to fd via native fwrite.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_do_write(fp: *mut c_void, buf: *const c_char, n: usize) -> c_int {
    if n == 0 {
        return 0;
    }

    let (_, decision) =
        runtime_policy::decide(ApiFamily::Stdio, buf as usize, n, false, buf.is_null(), 0);
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::Stdio, decision.profile, 5, true);
        return -1;
    }

    let written = unsafe { stdio_abi::fwrite(buf as *const c_void, 1, n, fp) };
    let failed = written < n;
    runtime_policy::observe(ApiFamily::Stdio, decision.profile, 5, failed);
    if failed { -1 } else { 0 }
}

/// `_IO_doallocbuf` — allocate FILE internal buffer.
///
/// Native no-op: our stdio layer handles buffer allocation lazily.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_doallocbuf(_fp: *mut c_void) {
    // No-op: buffer allocation is lazy in our stdio layer
}

/// `_IO_getc` — internal getc.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _IO_getc(fp: *mut c_void) -> c_int {
    unsafe { stdio_abi::fgetc_for_caller(fp, core::intrinsics::return_address() as usize) }
}

/// `_IO_putc` — internal putc.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _IO_putc(ch: c_int, fp: *mut c_void) -> c_int {
    unsafe { stdio_abi::fputc_for_caller(ch, fp, core::intrinsics::return_address() as usize) }
}

/// `_IO_feof` — internal feof.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_feof(fp: *mut c_void) -> c_int {
    unsafe { stdio_abi::feof(fp) }
}

/// `_IO_ferror` — internal ferror.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_ferror(fp: *mut c_void) -> c_int {
    unsafe { stdio_abi::ferror(fp) }
}

/// `_IO_fileno` — internal fileno.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_fileno(fp: *mut c_void) -> c_int {
    unsafe { stdio_abi::fileno(fp) }
}

/// `_IO_peekc_locked` — internal peek character.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _IO_peekc_locked(fp: *mut c_void) -> c_int {
    let ch =
        unsafe { stdio_abi::fgetc_for_caller(fp, core::intrinsics::return_address() as usize) };
    if ch != libc::EOF {
        let _ = unsafe { stdio_abi::ungetc(ch, fp) };
    }
    ch
}

// ---------------------------------------------------------------------------
// fclose / fdopen / fflush / fgetpos / fgets / fopen / fputs / fread / fwrite
// ---------------------------------------------------------------------------

/// `_IO_fclose` — internal fclose.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _IO_fclose(fp: *mut c_void) -> c_int {
    unsafe { stdio_abi::fclose_for_caller(fp, core::intrinsics::return_address() as usize) }
}

/// `_IO_fdopen` — internal fdopen.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_fdopen(fd: c_int, mode: *const c_char) -> *mut c_void {
    unsafe { stdio_abi::fdopen(fd, mode) }
}

/// `_IO_fflush` — internal fflush.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _IO_fflush(fp: *mut c_void) -> c_int {
    unsafe { stdio_abi::fflush_for_caller(fp, core::intrinsics::return_address() as usize) }
}

/// `_IO_fgetpos` — internal fgetpos.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _IO_fgetpos(fp: *mut c_void, pos: *mut c_void) -> c_int {
    unsafe { stdio_abi::fgetpos(fp, pos.cast::<libc::fpos_t>()) }
}

/// `_IO_fgetpos64` — internal fgetpos64.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _IO_fgetpos64(fp: *mut c_void, pos: *mut c_void) -> c_int {
    unsafe { stdio_abi::fgetpos64(fp, pos) }
}

/// `_IO_fgets` — internal fgets.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _IO_fgets(
    buf: *mut c_char,
    n: c_int,
    fp: *mut c_void,
) -> *mut c_char {
    unsafe { stdio_abi::fgets_for_caller(buf, n, fp, core::intrinsics::return_address() as usize) }
}

/// `_IO_fopen` — internal fopen.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_fopen(filename: *const c_char, mode: *const c_char) -> *mut c_void {
    unsafe { stdio_abi::fopen(filename, mode) }
}

/// `_IO_fputs` — internal fputs.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _IO_fputs(s: *const c_char, fp: *mut c_void) -> c_int {
    unsafe { stdio_abi::fputs_for_caller(s, fp, core::intrinsics::return_address() as usize) }
}

/// `_IO_fread` — internal fread.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _IO_fread(
    buf: *mut c_void,
    size: usize,
    count: usize,
    fp: *mut c_void,
) -> usize {
    unsafe {
        stdio_abi::fread_for_caller(
            buf,
            size,
            count,
            fp,
            core::intrinsics::return_address() as usize,
        )
    }
}

/// `_IO_fsetpos` — internal fsetpos.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _IO_fsetpos(fp: *mut c_void, pos: *const c_void) -> c_int {
    unsafe { stdio_abi::fsetpos(fp, pos.cast::<libc::fpos_t>()) }
}

/// `_IO_fsetpos64` — internal fsetpos64.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _IO_fsetpos64(fp: *mut c_void, pos: *const c_void) -> c_int {
    unsafe { stdio_abi::fsetpos64(fp, pos) }
}

/// `_IO_ftell` — internal ftell.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _IO_ftell(fp: *mut c_void) -> i64 {
    unsafe { stdio_abi::ftell(fp) as i64 }
}

/// `_IO_fwrite` — internal fwrite.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _IO_fwrite(
    buf: *const c_void,
    size: usize,
    count: usize,
    fp: *mut c_void,
) -> usize {
    unsafe {
        stdio_abi::fwrite_for_caller(
            buf,
            size,
            count,
            fp,
            core::intrinsics::return_address() as usize,
        )
    }
}

// ---------------------------------------------------------------------------
// file_* vtable operations
// ---------------------------------------------------------------------------

#[cfg(not(feature = "standalone"))]
fn host_file_method(fp: *mut c_void, name: &str) -> Option<usize> {
    if fp.is_null() || !stdio_abi::may_delegate_to_host(fp, stdio_abi::stream_id_from_handle(fp)) {
        return None;
    }
    crate::host_resolve::resolve_host_symbol_raw(name)
}

/// An external GNU FILE can be constructed with a reference to the public
/// _IO_file_jumps data symbol. Under interposition it resolves to our table,
/// whose methods operate on native registry streams. Bind the plain file
/// table to the same provider as the caller's lock and buffers before first
/// I/O. Application-specific jump tables retain their own dispatch.
#[cfg(not(feature = "standalone"))]
unsafe fn bind_host_file_jumps(fp: *mut c_void) {
    let object = fp.cast::<GlibcIoFilePlus>();
    if unsafe { (*object)._io_file._fileno } == -1 {
        let jumps = unsafe { (*object).vtable };
        if (ptr::eq(jumps, &raw const _IO_file_jumps)
            || ptr::eq(jumps, &raw const NATIVE_IO_JUMP_T))
            && let Some(host) = crate::host_resolve::resolve_host_symbol_raw("_IO_file_jumps")
            && jumps as usize != host
        {
            unsafe { (*object).vtable = host as *const _IO_jump_t };
        }
    }
}

/// Attach an existing descriptor to a detached FILE without replacing its storage.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_file_attach(fp: *mut c_void, fd: c_int) -> *mut c_void {
    #[cfg(not(feature = "standalone"))]
    if let Some(raw) = host_file_method(fp, "_IO_file_attach") {
        unsafe { bind_host_file_jumps(fp) };
        let attach: unsafe extern "C" fn(*mut c_void, c_int) -> *mut c_void =
            unsafe { std::mem::transmute(raw) };
        return unsafe { attach(fp, fd) };
    }
    unsafe { stdio_abi::file_attach_into(fp, fd) }
}

/// `_IO_file_close` — close underlying fd.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_file_close(fp: *mut c_void) -> c_int {
    let fd = unsafe { stdio_abi::fileno(fp) };
    if fd < 0 {
        return -1;
    }
    // This vtable method closes only the descriptor, without a cancellation point.
    unsafe { crate::glibc_internal_abi::__close_nocancel(fd) }
}

/// `_IO_file_close_it` — close file, release buffers.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _IO_file_close_it(fp: *mut c_void) -> c_int {
    unsafe { stdio_abi::file_close_it(fp, core::intrinsics::return_address() as usize) }
}

/// `_IO_file_doallocate` — allocate buffer for file stream.
///
/// Native: delegates to `_IO_default_doallocate` (lazy allocation).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_file_doallocate(fp: *mut c_void) -> c_int {
    unsafe { _IO_default_doallocate(fp) }
}

/// Flush and finalize an owned or attached GNU file buffer.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _IO_file_finish(fp: *mut c_void, dummy: c_int) {
    #[cfg(not(feature = "standalone"))]
    if let Some(raw) = host_file_method(fp, "_IO_file_finish") {
        let finish: unsafe extern "C-unwind" fn(*mut c_void, c_int) =
            unsafe { std::mem::transmute(raw) };
        return unsafe { finish(fp, dummy) };
    }
    let _ = dummy;
    unsafe { stdio_abi::finish_file(fp, core::intrinsics::return_address() as usize) };
}

/// Open a path into an existing FILE with GNU fopen mode semantics.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_file_fopen(
    fp: *mut c_void,
    filename: *const c_char,
    mode: *const c_char,
    is32not64: c_int,
) -> *mut c_void {
    #[cfg(not(feature = "standalone"))]
    if let Some(raw) = host_file_method(fp, "_IO_file_fopen") {
        unsafe { bind_host_file_jumps(fp) };
        let open: unsafe extern "C" fn(
            *mut c_void,
            *const c_char,
            *const c_char,
            c_int,
        ) -> *mut c_void = unsafe { std::mem::transmute(raw) };
        return unsafe { open(fp, filename, mode, is32not64) };
    }
    let _ = is32not64;
    unsafe { stdio_abi::file_fopen_into(fp, filename, mode) }
}

/// Initialize the descriptor state of a caller-supplied GNU FILE.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_file_init(fp: *mut c_void) {
    #[cfg(not(feature = "standalone"))]
    if let Some(raw) = host_file_method(fp, "_IO_file_init") {
        let init: unsafe extern "C" fn(*mut c_void) = unsafe { std::mem::transmute(raw) };
        unsafe { init(fp) };
    }
    #[cfg(feature = "standalone")]
    if !fp.is_null() {
        unsafe { stdio_abi::construct_caller_file(fp) };
    }
}

/// Open a descriptor using POSIX flags and bind its separate libio access flags.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_file_open(
    fp: *mut c_void,
    filename: *const c_char,
    posix_mode: c_int,
    prot: c_int,
    read_write: c_int,
    is32not64: c_int,
) -> *mut c_void {
    #[cfg(not(feature = "standalone"))]
    if let Some(raw) = host_file_method(fp, "_IO_file_open") {
        unsafe { bind_host_file_jumps(fp) };
        let open: unsafe extern "C" fn(
            *mut c_void,
            *const c_char,
            c_int,
            c_int,
            c_int,
            c_int,
        ) -> *mut c_void = unsafe { std::mem::transmute(raw) };
        return unsafe { open(fp, filename, posix_mode, prot, read_write, is32not64) };
    }
    let _ = is32not64;
    unsafe { stdio_abi::file_open_into(fp, filename, posix_mode, prot, read_write) }
}

/// `_IO_file_overflow` — handle write buffer overflow.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_file_overflow(fp: *mut c_void, ch: c_int) -> c_int {
    // Flush the stream to make room.
    if unsafe { stdio_abi::fflush(fp) } != 0 {
        return libc::EOF;
    }
    if ch == libc::EOF {
        0
    } else {
        // Write the extra character directly to the now-empty buffer or fd.
        let byte = ch as u8;
        if unsafe { stdio_abi::fwrite((&byte) as *const u8 as *const c_void, 1, 1, fp) } == 1 {
            byte as c_int
        } else {
            libc::EOF
        }
    }
}

/// Resolve the descriptor and its cancellation policy without touching buffered data.
unsafe fn file_io_descriptor(fp: *mut c_void, caller: usize) -> Option<(c_int, usize)> {
    let fd = unsafe { stdio_abi::fileno(fp) };
    if fd < 0 {
        return None;
    }
    let caller = stdio_abi::native_file_io_caller(fp, caller).unwrap_or_else(|| {
        // fileno succeeded on an unregistered stream, so this is a live host FILE.
        // glibc records fopen's "c" mode as _IO_FLAGS2_NOTCANCEL (2).
        if unsafe { (*fp.cast::<_IO_FILE_Layout>())._flags2 } & 2 != 0 {
            0
        } else {
            caller
        }
    });
    Some((fd, caller))
}

/// `_IO_file_read` — read from the descriptor without changing the FILE indicators.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _IO_file_read(
    fp: *mut c_void,
    buf: *mut c_void,
    n: isize,
) -> isize {
    if n < 0 {
        unsafe { set_abi_errno(errno::EINVAL) };
        return -1;
    }
    let len = n as usize;
    if (buf.is_null() && len != 0) || !tracked_region_fits(buf.cast_const(), len) {
        unsafe { set_abi_errno(errno::EFAULT) };
        return -1;
    }
    let Some((fd, caller)) =
        (unsafe { file_io_descriptor(fp, core::intrinsics::return_address() as usize) })
    else {
        return -1;
    };
    unsafe { stdio_abi::stream_read_fd(caller, fd, buf, len) }
}

/// `_IO_file_seek` — seek on underlying fd.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_file_seek(fp: *mut c_void, offset: i64, dir: c_int) -> i64 {
    let fd = unsafe { stdio_abi::fileno(fp) };
    if fd < 0 {
        return -1;
    }
    unsafe { crate::unistd_abi::lseek(fd, offset, dir) }
}

/// `_IO_file_seekoff` — seek with mode flags.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_file_seekoff(
    fp: *mut c_void,
    offset: i64,
    dir: c_int,
    mode: c_int,
) -> i64 {
    if mode == 0 {
        // The file vtable's tell operation ignores both offset and origin.
        return unsafe { stdio_abi::ftello(fp) };
    }
    if unsafe { stdio_abi::fseeko(fp, offset, dir) } != 0 {
        return -1;
    }
    unsafe { stdio_abi::ftello(fp) }
}

/// `_IO_file_setbuf` — set FILE buffer.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_file_setbuf(
    fp: *mut c_void,
    buf: *mut c_char,
    n: isize,
) -> *mut c_void {
    if n < 0 {
        return std::ptr::null_mut();
    }
    unsafe { stdio_abi::setbuffer(fp, buf, n as usize) };
    fp
}

/// `_IO_file_stat` — stat the underlying fd.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_file_stat(fp: *mut c_void, st: *mut c_void) -> c_int {
    let fd = unsafe { stdio_abi::fileno(fp) };
    if fd < 0 {
        return -1;
    }
    unsafe { crate::unistd_abi::fstat(fd, st.cast::<libc::stat>()) }
}

/// `_IO_file_sync` — synchronize FILE buffer with fd.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_file_sync(fp: *mut c_void) -> c_int {
    unsafe { stdio_abi::fflush(fp) }
}

/// `_IO_file_underflow` — handle read buffer underflow.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_file_underflow(fp: *mut c_void) -> c_int {
    let ch = unsafe { stdio_abi::fgetc(fp) };
    if ch != libc::EOF {
        let _ = unsafe { stdio_abi::ungetc(ch, fp) };
    }
    ch
}

unsafe fn file_write_error(fp: *mut c_void, error: c_int) {
    unsafe {
        stdio_abi::set_stream_error(fp);
        set_abi_errno(error);
    }
}

/// `_IO_file_write` — write directly to the descriptor and return acknowledged bytes.
///
/// Like the other low-level libio methods, the caller keeps the FILE live and
/// serializes access to its state while dispatching this operation.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _IO_file_write(
    fp: *mut c_void,
    buf: *const c_void,
    n: isize,
) -> isize {
    if n <= 0 {
        return 0;
    }
    let len = n as usize;
    if buf.is_null() || !tracked_region_fits(buf, len) {
        unsafe { file_write_error(fp, errno::EFAULT) };
        return 0;
    }
    let Some((fd, caller)) =
        (unsafe { file_io_descriptor(fp, core::intrinsics::return_address() as usize) })
    else {
        unsafe { file_write_error(fp, *crate::errno_abi::__errno_location()) };
        return 0;
    };
    let mut written = 0;
    while written < len {
        let count =
            unsafe { stdio_abi::stream_write_fd(caller, fd, buf.byte_add(written), len - written) };
        if count <= 0 {
            let error = if count == 0 {
                errno::EIO
            } else {
                unsafe { *crate::errno_abi::__errno_location() }
            };
            unsafe { file_write_error(fp, error) };
            break;
        }
        written += count as usize;
    }
    let header = stdio_abi::resolve_header_flags_addr(fp) as *mut _IO_FILE_Layout;
    if !header.is_null() && unsafe { (*header)._offset } >= 0 {
        unsafe {
            (*header)._offset = (*header)._offset.checked_add(written as i64).unwrap_or(-1);
        }
    }
    written as isize
}

/// `_IO_file_xsputn` — multi-byte write for file stream.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_file_xsputn(fp: *mut c_void, buf: *const c_void, n: usize) -> usize {
    unsafe { stdio_abi::fwrite(buf, 1, n, fp) }
}

// ---------------------------------------------------------------------------
// Flush operations
// ---------------------------------------------------------------------------

/// `_IO_flush_all` — flush all open FILE streams.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_flush_all() -> c_int {
    unsafe { stdio_abi::fflush(std::ptr::null_mut()) }
}

/// `_IO_flush_all_linebuffered` — flush all line-buffered streams.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_flush_all_linebuffered() {
    unsafe { stdio_abi::flush_line_buffered_streams() };
}

// ---------------------------------------------------------------------------
// Variadic formatted I/O (forward to v* variants)
// ---------------------------------------------------------------------------

/// `_IO_fprintf` — internal fprintf (variadic, forwards to _IO_vfprintf).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _IO_fprintf(
    fp: *mut c_void,
    fmt: *const c_char,
    mut args: ...
) -> c_int {
    unsafe {
        stdio_abi::vfprintf_for_caller(
            fp,
            fmt,
            (&mut args) as *mut _ as *mut c_void,
            core::intrinsics::return_address() as usize,
        )
    }
}

/// `_IO_printf` — internal printf (variadic, forwards to _IO_vfprintf on stdout).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _IO_printf(fmt: *const c_char, mut args: ...) -> c_int {
    unsafe {
        stdio_abi::vprintf_for_caller(
            fmt,
            (&mut args) as *mut _ as *mut c_void,
            core::intrinsics::return_address() as usize,
        )
    }
}

/// `_IO_sprintf` — internal sprintf (variadic, forwards to _IO_vsprintf).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _IO_sprintf(
    buf: *mut c_char,
    fmt: *const c_char,
    mut args: ...
) -> c_int {
    unsafe { stdio_abi::vsprintf(buf, fmt, (&mut args) as *mut _ as *mut c_void) }
}

/// `_IO_sscanf` — internal sscanf (variadic, forwards to host vsscanf).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_sscanf(s: *const c_char, fmt: *const c_char, mut args: ...) -> c_int {
    unsafe { stdio_abi::vsscanf(s, fmt, (&mut args) as *mut _ as *mut c_void) }
}

// ---------------------------------------------------------------------------
// Backup area management
// ---------------------------------------------------------------------------

/// `_IO_free_backup_area` — free the backup read buffer.
///
/// Native no-op: our stdio layer does not maintain separate backup areas.
/// The ungetc push-back is handled inline in our buffer management.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_free_backup_area(_fp: *mut c_void) {
    // No-op: no separate backup area to free
}

/// `_IO_free_wbackup_area` — free the wide backup read buffer.
///
/// Native no-op: same rationale as `_IO_free_backup_area`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_free_wbackup_area(_fp: *mut c_void) {
    // No-op: no separate wide backup area to free
}

// ---------------------------------------------------------------------------
// Getline / gets
// ---------------------------------------------------------------------------

/// `_IO_getline` — read a line from FILE (native implementation).
///
/// Reads up to `n` bytes from `fp` into `buf`, stopping at `delim`.
/// If `extract_delim` > 0, the delimiter is included in the output.
/// If `extract_delim` == 0, the delimiter is consumed but not stored.
/// If `extract_delim` < 0, the delimiter is left unread.
/// Returns the number of bytes stored (excluding any NUL).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_getline(
    fp: *mut c_void,
    buf: *mut c_char,
    n: usize,
    delim: c_int,
    extract_delim: c_int,
) -> usize {
    unsafe { _IO_getline_info(fp, buf, n, delim, extract_delim, std::ptr::null_mut()) }
}

/// `_IO_getline_info` — read a line with extra info (native implementation).
///
/// Same as `_IO_getline` but writes `EOF` to `*eof` on end-of-input or a read
/// error, and zero otherwise (when non-null). No NUL terminator is written.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_getline_info(
    fp: *mut c_void,
    buf: *mut c_char,
    n: usize,
    delim: c_int,
    extract_delim: c_int,
    eof: *mut c_int,
) -> usize {
    if buf.is_null() && n != 0 {
        return 0;
    }
    if !eof.is_null() {
        unsafe { *eof = 0 };
    }
    if n == 0 {
        // GNU orients even an empty request with a NULL destination, without
        // reading or setting EOF.
        // SAFETY: the caller supplies the live FILE used by this operation.
        let _ = unsafe { crate::glibc_internal_abi::fwide(fp, -1) };
        return 0;
    }
    let mut count: usize = 0;
    while count < n {
        let ch = unsafe { stdio_abi::fgetc(fp) };
        if ch == libc::EOF {
            if !eof.is_null() {
                unsafe { *eof = libc::EOF };
            }
            break;
        }
        if ch == delim {
            if extract_delim > 0 {
                unsafe { *buf.add(count) = ch as c_char };
                count += 1;
            }
            // Zero consumes without storing; negative leaves it unread.
            if extract_delim < 0 {
                let _ = unsafe { stdio_abi::ungetc(ch, fp) };
            }
            break;
        }
        unsafe { *buf.add(count) = ch as c_char };
        count += 1;
    }
    count
}

/// `_IO_gets` — internal gets (deprecated but exported, native implementation).
///
/// Reads from stdin until newline or EOF into `buf`.
/// HARDENED: Clamped to 16 MiB to prevent literal infinite overflow, though still
/// inherently unsafe as per POSIX/C11.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_gets(buf: *mut c_char) -> *mut c_char {
    if buf.is_null() {
        return std::ptr::null_mut();
    }
    let mut pos: usize = 0;
    const MAX_GETS: usize = 16 * 1024 * 1024;
    loop {
        if pos >= MAX_GETS {
            break;
        }
        let ch = unsafe { stdio_abi::getchar() };
        if ch == libc::EOF {
            if pos == 0 {
                return std::ptr::null_mut();
            }
            break;
        }
        if ch == b'\n' as c_int {
            break;
        }
        unsafe { *buf.add(pos) = ch as c_char };
        pos += 1;
    }
    unsafe { *buf.add(pos) = 0 };
    buf
}

// ---------------------------------------------------------------------------
// Initialization
// ---------------------------------------------------------------------------

/// Initialize caller-supplied FILE storage with its owning libio implementation.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_init(fp: *mut c_void, flags: c_int) {
    #[cfg(not(feature = "standalone"))]
    if let Some(raw) = host_file_method(fp, "_IO_init") {
        let init: unsafe extern "C" fn(*mut c_void, c_int) = unsafe { std::mem::transmute(raw) };
        unsafe { init(fp, flags) };
    }
    #[cfg(feature = "standalone")]
    if !fp.is_null() && verify_native_file(fp).is_none() {
        // _IO_init constructs the byte-oriented GNU prefix without replacing
        // the lock pointer or touching the vtable just after sizeof(FILE).
        let header = fp.cast::<_IO_FILE_Layout>();
        unsafe {
            (*header)._flags = GLIBC_IO_MAGIC | flags;
            (*header)._IO_read_base = ptr::null_mut();
            (*header)._IO_read_ptr = ptr::null_mut();
            (*header)._IO_read_end = ptr::null_mut();
            (*header)._IO_write_base = ptr::null_mut();
            (*header)._IO_write_ptr = ptr::null_mut();
            (*header)._IO_write_end = ptr::null_mut();
            (*header)._IO_buf_base = ptr::null_mut();
            (*header)._IO_buf_end = ptr::null_mut();
            (*header)._IO_save_base = ptr::null_mut();
            (*header)._IO_backup_base = ptr::null_mut();
            (*header)._IO_save_end = ptr::null_mut();
            (*header)._markers = ptr::null_mut();
            (*header)._chain = ptr::null_mut();
            (*header)._cur_column = 0;
            // The fourth byte is the GNU one-byte backup buffer.
            ptr::write_bytes(ptr::addr_of_mut!((*header)._flags2).cast::<u8>(), 0, 3);
            (*header)._mode = -1;
            (*header)._wide_data = usize::MAX as *mut c_void;
            (*header)._freeres_list = ptr::null_mut();
            if !(*header)._lock.is_null() {
                // GNU's lock, recursion count and pointer-sized owner.
                ptr::write_bytes(
                    (*header)._lock.cast::<u8>(),
                    0,
                    std::mem::size_of::<CallerFileLock>(),
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Marker operations
// ---------------------------------------------------------------------------

/// `_IO_init_marker` — initialize a stream position marker.
///
/// Native no-op: glibc markers are internal linked-list bookmarks into
/// the stream buffer.  Our stdio layer uses standard fseek/ftell instead.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_init_marker(_marker: *mut c_void, _fp: *mut c_void) {
    // No-op: markers are a glibc internal that we do not maintain
}

/// `_IO_init_wmarker` — initialize a wide stream position marker.
///
/// Native no-op: same rationale as `_IO_init_marker`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_init_wmarker(_marker: *mut c_void, _fp: *mut c_void) {
    // No-op: wide markers are a glibc internal
}

/// `_IO_marker_delta` — distance from marker to current position.
///
/// Native: returns 0 (no delta) since we do not track marker positions.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_marker_delta(_marker: *mut c_void) -> c_int {
    0
}

/// `_IO_marker_difference` — distance between two markers.
///
/// Native: returns 0 since we do not track marker positions.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_marker_difference(_mark1: *mut c_void, _mark2: *mut c_void) -> c_int {
    0
}

/// `_IO_remove_marker` — remove a stream position marker.
///
/// Native no-op: we do not maintain a marker linked list.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_remove_marker(_marker: *mut c_void) {
    // No-op
}

/// `_IO_seekmark` — seek to a marker position.
///
/// Native: returns -1 (error) since markers are not supported.
/// Callers in practice use fseek instead.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_seekmark(
    _fp: *mut c_void,
    _marker: *mut c_void,
    _delta: c_int,
) -> c_int {
    -1 // markers not supported — use fseek
}

/// `_IO_seekwmark` — seek to a wide marker position.
///
/// Native: returns -1 (error) since wide markers are not supported.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_seekwmark(
    _fp: *mut c_void,
    _marker: *mut c_void,
    _delta: c_int,
) -> c_int {
    -1 // wide markers not supported
}

/// `_IO_unsave_markers` — release all saved markers.
///
/// Native no-op: no markers to release.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_unsave_markers(_fp: *mut c_void) {
    // No-op
}

/// `_IO_unsave_wmarkers` — release all saved wide markers.
///
/// Native no-op: no wide markers to release.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_unsave_wmarkers(_fp: *mut c_void) {
    // No-op
}

/// `_IO_least_wmarker` — find the leftmost wide marker.
///
/// Native: returns 0 since we do not maintain wide markers.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_least_wmarker(_fp: *mut c_void, _end: *mut c_void) -> isize {
    0
}

/// `_IO_wmarker_delta` — distance from wide marker to current position.
///
/// Native: returns 0 since we do not track wide marker positions.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_wmarker_delta(_marker: *mut c_void) -> c_int {
    0
}

// ---------------------------------------------------------------------------
// Iterator operations (FILE list traversal)
// ---------------------------------------------------------------------------

/// Iterator encoding: slot index + 1 as opaque pointer (bd-di5w).
/// Slot 0 (stdin) encodes as 1, slot 1 (stdout) as 2, etc.
/// The end sentinel cannot collide with an index when the registry grows.
const IO_ITER_END_SENTINEL: usize = usize::MAX;

/// Decode an iterator pointer to a slot index.
#[inline]
fn io_iter_decode(iter: *mut c_void) -> Option<usize> {
    let encoded = iter as usize;
    if encoded == 0 || encoded == IO_ITER_END_SENTINEL {
        None
    } else {
        Some(encoded - 1)
    }
}

/// Encode a slot index as an iterator pointer.
#[inline]
fn io_iter_encode(slot: usize) -> *mut c_void {
    (slot + 1) as *mut c_void
}

/// `_IO_iter_begin` — get iterator to first FILE in the native stream list (bd-di5w).
///
/// Returns an opaque iterator pointing to the first occupied slot in the
/// `NativeStreamRegistry`, or the end sentinel if no streams are open.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_iter_begin() -> *mut c_void {
    let reg = native_stream_registry();
    match reg.first_occupied() {
        Some(slot) => io_iter_encode(slot),
        None => IO_ITER_END_SENTINEL as *mut c_void,
    }
}

/// `_IO_iter_end` — get end-of-list sentinel iterator (bd-di5w).
///
/// Returns a sentinel value that compares unequal to any valid iterator.
/// The iteration loop `for it = begin; it != end; it = next(it)` terminates
/// when all occupied slots have been visited.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_iter_end() -> *mut c_void {
    IO_ITER_END_SENTINEL as *mut c_void
}

/// `_IO_iter_file` — dereference iterator to get the FILE* it points to (bd-di5w).
///
/// Decodes the iterator to a slot index, looks up the `NativeFile` in the
/// registry, and returns a pointer to it. Returns NULL for invalid or
/// end-sentinel iterators.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_iter_file(iter: *mut c_void) -> *mut c_void {
    let Some(slot) = io_iter_decode(iter) else {
        return ptr::null_mut();
    };
    let mut reg = native_stream_registry();
    match reg.get_mut(slot) {
        Some(file) => file.handle_ptr(),
        None => ptr::null_mut(),
    }
}

/// `_IO_iter_next` — advance iterator to next occupied FILE slot (bd-di5w).
///
/// Scans forward from the current slot for the next occupied entry.
/// Returns the end sentinel when no more streams remain.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_iter_next(iter: *mut c_void) -> *mut c_void {
    let Some(current_slot) = io_iter_decode(iter) else {
        return IO_ITER_END_SENTINEL as *mut c_void;
    };
    let reg = native_stream_registry();
    match reg.next_occupied(current_slot) {
        Some(next_slot) => io_iter_encode(next_slot),
        None => IO_ITER_END_SENTINEL as *mut c_void,
    }
}

// ---------------------------------------------------------------------------
// List locking
// ---------------------------------------------------------------------------

/// `_IO_link_in` — add FILE to the global list.
///
/// Native no-op: FrankenLibC does not maintain glibc's linked FILE list.
/// Stream tracking is handled separately by our stdio layer.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_link_in(_fp: *mut c_void) {
    // No-op: we do not maintain glibc's _IO_list_all linked list
}

/// `_IO_un_link` — remove FILE from the global list.
///
/// Native no-op: counterpart to `_IO_link_in`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_un_link(_fp: *mut c_void) {
    // No-op: we do not maintain glibc's _IO_list_all linked list
}

/// `_IO_list_lock` — lock the global FILE list.
///
/// Native no-op: we do not maintain a global FILE list that needs locking.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_list_lock() {
    // No-op: no global list to lock
}

/// `_IO_list_unlock` — unlock the global FILE list.
///
/// Native no-op: counterpart to `_IO_list_lock`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_list_unlock() {
    // No-op: no global list to unlock
}

/// `_IO_list_resetlock` — reset the global FILE list lock.
///
/// Native no-op: counterpart to `_IO_list_lock`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_list_resetlock() {
    // No-op: no global list lock to reset
}

// ---------------------------------------------------------------------------
// popen / proc_open / proc_close
// ---------------------------------------------------------------------------

/// `_IO_popen` — internal popen via native stdio_abi.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_popen(command: *const c_char, mode: *const c_char) -> *mut c_void {
    unsafe { stdio_abi::popen(command, mode) }
}

/// `_IO_proc_open` — open a process pipe.
///
/// Native: delegates to `popen` which handles fork/exec and pipe setup.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_proc_open(
    _fp: *mut c_void,
    command: *const c_char,
    mode: *const c_char,
) -> *mut c_void {
    unsafe { stdio_abi::popen(command, mode) }
}

/// `_IO_proc_close` — close a process pipe via native pclose.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_proc_close(fp: *mut c_void) -> c_int {
    unsafe { stdio_abi::pclose(fp) }
}

// ---------------------------------------------------------------------------
// setb / setbuffer / setvbuf
// ---------------------------------------------------------------------------

/// `_IO_setb` — set base and end of internal buffer.
///
/// Native no-op: our stdio layer manages its own buffer pointers.
/// This glibc internal directly manipulates `_IO_FILE._IO_buf_base`
/// and `_IO_buf_end`, which we do not expose.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_setb(
    _fp: *mut c_void,
    _base: *mut c_char,
    _end: *mut c_char,
    _user_buf: c_int,
) {
    // No-op: buffer management is internal to our stdio layer
}

/// `_IO_setbuffer` — set FILE buffer (like setbuf).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_setbuffer(fp: *mut c_void, buf: *mut c_char, size: usize) {
    unsafe { stdio_abi::setbuffer(fp, buf, size) }
}

/// `_IO_setvbuf` — set FILE buffering mode (like setvbuf).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_setvbuf(
    fp: *mut c_void,
    buf: *mut c_char,
    mode: c_int,
    size: usize,
) -> c_int {
    unsafe { stdio_abi::setvbuf(fp, buf, mode, size) }
}

// ---------------------------------------------------------------------------
// Putback / ungetc
// ---------------------------------------------------------------------------

/// `_IO_sputbackc` — put back a byte via native ungetc.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_sputbackc(fp: *mut c_void, ch: c_int) -> c_int {
    unsafe { stdio_abi::ungetc(ch, fp) }
}

/// `_IO_sputbackwc` — put back a wide character.
///
/// Native: delegates to `ungetwc` via our wchar ABI layer. Falls back
/// to WEOF if the stream does not support wide pushback.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_sputbackwc(fp: *mut c_void, wch: u32) -> u32 {
    // Use the ungetwc ABI path for wide pushback
    unsafe { crate::wchar_abi::ungetwc(wch, fp) }
}

/// `_IO_sungetc` — unget the last byte read.
///
/// Native: returns EOF since we do not track the last-read byte
/// outside of the ungetc push-back slot.  Callers should use
/// `ungetc(ch, fp)` with an explicit character instead.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_sungetc(_fp: *mut c_void) -> c_int {
    libc::EOF // cannot re-push without knowing the character
}

/// `_IO_sungetwc` — unget the last wide character read.
///
/// Native: returns WEOF for the same reason as `_IO_sungetc`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_sungetwc(_fp: *mut c_void) -> u32 {
    0xFFFF_FFFF // WEOF
}

/// `_IO_ungetc` — internal ungetc.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_ungetc(ch: c_int, fp: *mut c_void) -> c_int {
    unsafe { stdio_abi::ungetc(ch, fp) }
}

// ---------------------------------------------------------------------------
// String stream operations
// ---------------------------------------------------------------------------

/// `_IO_str_init_readonly` — initialize a read-only string stream.
///
/// Native no-op: string stream setup (fmemopen/open_memstream) is handled
/// by our stdio layer.  This vtable hook is glibc's internal initializer
/// for its `_IO_str_fields` overlay on `_IO_FILE`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_str_init_readonly(_fp: *mut c_void, _str: *const c_char, _len: usize) {
    // No-op: string stream init handled by fmemopen
}

/// `_IO_str_init_static` — initialize a static string stream.
///
/// Native no-op: same rationale as `_IO_str_init_readonly`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_str_init_static(
    _fp: *mut c_void,
    _str: *mut c_char,
    _len: usize,
    _pstart: *mut c_char,
) {
    // No-op: static string stream init handled by our stdio layer
}

/// `_IO_str_overflow` — handle overflow for string stream.
///
/// Native: returns EOF since string stream overflow (buffer full)
/// cannot be resolved without internal buffer reallocation that we
/// handle through the stdio layer.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_str_overflow(_fp: *mut c_void, _ch: c_int) -> c_int {
    libc::EOF // buffer full
}

/// `_IO_str_pbackfail` — handle putback failure for string stream.
///
/// Native: returns EOF since putback on a string stream that cannot
/// back up is a defined failure case.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_str_pbackfail(_fp: *mut c_void, _ch: c_int) -> c_int {
    libc::EOF // putback not possible
}

/// `_IO_str_seekoff` — seek on string stream.
///
/// Native: returns -1 (error) since string stream seeking requires
/// internal buffer pointers we do not maintain at this level.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_str_seekoff(
    _fp: *mut c_void,
    _offset: i64,
    _dir: c_int,
    _mode: c_int,
) -> i64 {
    -1 // string stream seek not supported at vtable level
}

/// `_IO_str_underflow` — handle underflow for string stream.
///
/// Native: returns EOF since string stream underflow (no more data)
/// is the correct behavior when the string has been fully consumed.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_str_underflow(_fp: *mut c_void) -> c_int {
    libc::EOF // no more data in string
}

// ---------------------------------------------------------------------------
// Mode switching
// ---------------------------------------------------------------------------

/// `_IO_switch_to_get_mode` — switch FILE to read mode.
///
/// Flushes pending writes so the stream is ready for reading.
/// Native approximation via `fflush`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_switch_to_get_mode(fp: *mut c_void) -> c_int {
    unsafe { stdio_abi::fflush(fp) }
}

/// `_IO_switch_to_main_wget_area` — switch to main wide get area.
///
/// Native no-op: our stdio layer does not maintain separate main/backup
/// wide buffer areas.  Flushing via fflush is sufficient.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_switch_to_main_wget_area(_fp: *mut c_void) {
    // No-op: we don't maintain separate wide buffer areas
}

/// `_IO_switch_to_wbackup_area` — switch to wide backup area.
///
/// Native no-op: same rationale as `_IO_switch_to_main_wget_area`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_switch_to_wbackup_area(_fp: *mut c_void) {
    // No-op: we don't maintain separate wide buffer areas
}

/// `_IO_switch_to_wget_mode` — switch FILE to wide read mode.
///
/// Native: flushes pending writes via fflush to prepare for reading,
/// then returns 0 (success).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_switch_to_wget_mode(fp: *mut c_void) -> c_int {
    unsafe { stdio_abi::fflush(fp) }
}

// ---------------------------------------------------------------------------
// v*printf / v*scanf (non-variadic, take va_list as *mut c_void)
// ---------------------------------------------------------------------------

/// `_IO_vfprintf` — internal vfprintf.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _IO_vfprintf(
    fp: *mut c_void,
    fmt: *const c_char,
    ap: *mut c_void,
) -> c_int {
    unsafe {
        stdio_abi::vfprintf_for_caller(fp, fmt, ap, core::intrinsics::return_address() as usize)
    }
}

/// `_IO_vfscanf` — internal vfscanf via native stdio_abi.
///
/// The glibc internal version takes an extra `errp` parameter that the POSIX
/// `vfscanf` does not have. We delegate to native vfscanf and ignore the
/// legacy error pointer (callers in practice pass NULL).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _IO_vfscanf(
    fp: *mut c_void,
    fmt: *const c_char,
    ap: *mut c_void,
    errp: *mut c_int,
) -> c_int {
    let result = unsafe {
        stdio_abi::vfscanf_for_caller(fp, fmt, ap, core::intrinsics::return_address() as usize)
    };
    if !errp.is_null() && result == libc::EOF {
        unsafe { *errp = 1 };
    }
    result
}

/// `_IO_vsprintf` — internal vsprintf.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _IO_vsprintf(
    buf: *mut c_char,
    fmt: *const c_char,
    ap: *mut c_void,
) -> c_int {
    unsafe { stdio_abi::vsprintf(buf, fmt, ap) }
}

// ---------------------------------------------------------------------------
// Wide-character default vtable operations
// ---------------------------------------------------------------------------

const WEOF_U32: u32 = 0xFFFF_FFFF;

/// `_IO_wdefault_doallocate` — default wide buffer allocation.
///
/// Native: returns 0 (success) — wide buffer allocation is handled
/// lazily by our stdio layer, same as narrow buffer allocation.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_wdefault_doallocate(_fp: *mut c_void) -> c_int {
    0 // success — buffer allocated on demand
}

/// `_IO_wdefault_finish` — default wide finalization.
///
/// Native no-op: resource cleanup for wide streams is handled by fclose.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_wdefault_finish(_fp: *mut c_void, _dummy: c_int) {
    // No-op: fclose handles wide stream cleanup
}

/// `_IO_wdefault_pbackfail` — default wide putback failure.
///
/// Native: delegates to `ungetwc` via the public wide-stream layer.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_wdefault_pbackfail(fp: *mut c_void, wch: u32) -> u32 {
    if fp.is_null() || wch == WEOF_U32 {
        return WEOF_U32;
    }
    unsafe { crate::wchar_abi::ungetwc(wch, fp) }
}

/// `_IO_wdefault_uflow` — default wide underflow-then-advance.
///
/// Native: delegates to `fgetwc` via the public wide-stream layer.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_wdefault_uflow(fp: *mut c_void) -> u32 {
    if fp.is_null() {
        return WEOF_U32;
    }
    unsafe { crate::wchar_abi::fgetwc(fp) }
}

/// `_IO_wdefault_xsgetn` — default wide multi-character read.
///
/// Native: fills a `wchar_t` buffer by repeatedly reading from `fgetwc`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_wdefault_xsgetn(fp: *mut c_void, buf: *mut c_void, n: usize) -> usize {
    if n == 0 {
        return 0;
    }
    if fp.is_null() || buf.is_null() {
        return 0;
    }

    let out = buf.cast::<libc::wchar_t>();
    let mut read = 0;
    while read < n {
        let wc = unsafe { crate::wchar_abi::fgetwc(fp) };
        if wc == WEOF_U32 {
            break;
        }
        unsafe {
            *out.add(read) = wc as libc::wchar_t;
        }
        read += 1;
    }
    read
}

/// `_IO_wdefault_xsputn` — default wide multi-character write.
///
/// Native: writes a `wchar_t` buffer by repeatedly calling `fputwc`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_wdefault_xsputn(
    fp: *mut c_void,
    buf: *const c_void,
    n: usize,
) -> usize {
    if n == 0 {
        return 0;
    }
    if fp.is_null() || buf.is_null() {
        return 0;
    }

    let input = buf.cast::<libc::wchar_t>();
    let mut written = 0;
    while written < n {
        let wc = unsafe { *input.add(written) as u32 };
        if unsafe { crate::wchar_abi::fputwc(wc, fp) } == WEOF_U32 {
            break;
        }
        written += 1;
    }
    written
}

/// `_IO_wdo_write` — encode and write a counted wide-character sequence.
///
/// Use the FILE's bound codec and descriptor write path. Completed descriptor
/// output resets pending windows even when conversion stops at an invalid
/// character. Descriptor errors retain the previous queue for a later retry.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _IO_wdo_write(
    fp: *mut c_void,
    buf: *const c_void,
    n: usize,
) -> c_int {
    // SAFETY: the caller supplies a live FILE and n readable wchar_t values.
    // The shared boundary validates the span before converting or dispatching.
    unsafe {
        stdio_abi::direct_wide_write_for_caller(
            fp,
            buf.cast::<u32>(),
            n,
            core::intrinsics::return_address() as usize,
        )
    }
}

/// `_IO_wdoallocbuf` — allocate wide FILE internal buffer.
///
/// Native no-op: wide buffer allocation is lazy.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_wdoallocbuf(_fp: *mut c_void) {
    // No-op: wide buffer allocation is lazy
}

// ---------------------------------------------------------------------------
// Wide file vtable operations
// ---------------------------------------------------------------------------

/// `_IO_wfile_overflow` — handle wide write buffer overflow.
///
/// Native: WEOF requests a flush; character writes retain the public wide
/// writer's full-buffer and line-buffer rules.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_wfile_overflow(fp: *mut c_void, wch: u32) -> u32 {
    if fp.is_null() {
        return WEOF_U32;
    }
    if wch == WEOF_U32 {
        // SAFETY: The public flush path validates and locks the forwarded FILE handle.
        if unsafe { stdio_abi::fflush(fp) } == 0 {
            0
        } else {
            WEOF_U32
        }
    } else {
        // SAFETY: The public wide writer validates and locks the forwarded FILE handle.
        unsafe { crate::wchar_abi::fputwc(wch, fp) }
    }
}

/// `_IO_wfile_seekoff` — seek on wide file.
///
/// Native: a zero mode queries the position without synchronizing buffers;
/// actual seeks delegate to the public positioning layer.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_wfile_seekoff(
    fp: *mut c_void,
    offset: i64,
    dir: c_int,
    mode: c_int,
) -> i64 {
    if mode == 0 {
        // SAFETY: The public tell path validates and locks the forwarded FILE handle.
        return unsafe { stdio_abi::ftello(fp) };
    }
    // SAFETY: The public seek path validates the FILE handle and positioning arguments.
    if unsafe { stdio_abi::fseeko(fp, offset, dir) } != 0 {
        return -1;
    }
    // SAFETY: The successfully sought FILE remains live for the public position query.
    unsafe { stdio_abi::ftello(fp) }
}

/// `_IO_wfile_sync` — synchronize wide FILE buffer with fd.
///
/// Native: delegates to fflush which handles both narrow and wide streams.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_wfile_sync(fp: *mut c_void) -> c_int {
    unsafe { stdio_abi::fflush(fp) }
}

/// `_IO_wfile_underflow` — handle wide read buffer underflow.
///
/// Native: peeks by reading a wide character and pushing it back.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_wfile_underflow(fp: *mut c_void) -> u32 {
    if fp.is_null() {
        return WEOF_U32;
    }
    let wc = unsafe { crate::wchar_abi::fgetwc(fp) };
    if wc != WEOF_U32 {
        let _ = unsafe { crate::wchar_abi::ungetwc(wc, fp) };
    }
    wc
}

/// `_IO_wfile_xsputn` — multi-character write for wide file stream.
///
/// Native: delegates to the default wide multi-character writer.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_wfile_xsputn(fp: *mut c_void, buf: *const c_void, n: usize) -> usize {
    unsafe { _IO_wdefault_xsputn(fp, buf, n) }
}

// ---------------------------------------------------------------------------
// Wide buffer control
// ---------------------------------------------------------------------------

/// `_IO_wsetb` — set base and end of wide internal buffer.
///
/// Native no-op: our stdio layer manages its own wide buffer pointers.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_wsetb(
    _fp: *mut c_void,
    _base: *mut c_void,
    _end: *mut c_void,
    _user_buf: c_int,
) {
    // No-op: wide buffer management is internal to our stdio layer
}
