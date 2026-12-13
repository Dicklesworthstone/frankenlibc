//! Fortified `_chk` variants for `_FORTIFY_SOURCE` support.
//!
//! GCC/Clang with `-D_FORTIFY_SOURCE=2` emit calls to these `__*_chk` wrappers
//! instead of the bare libc functions. Each wrapper checks that `destlen` is
//! large enough, aborting via `__chk_fail` if not.

use std::ffi::{c_char, c_int, c_void};
use std::os::raw::c_long;

use frankenlibc_core::syscall as raw_syscall;

use crate::malloc_abi::known_remaining;

// `wchar_t` has the same width on the Linux targets we support, but not the
// same signedness: x86_64 uses `c_int`, whereas aarch64 uses `c_uint`.
// Fortify entrypoints must use the target ABI type so their calls into the
// wide-character implementation remain type-correct on both architectures.
type WcharT = libc::wchar_t;
type NfdsT = u64; // nfds_t on x86_64
const WCHAR_SIZE: usize = core::mem::size_of::<WcharT>();
const FORTIFY_PATH_MAX: usize = 4096;
// MB_LEN_MAX (16) intentionally has no constant here. It is what the FORTIFY
// header macro compares the object size against when deciding whether to route
// a call to __wctomb_chk at all; the runtime check inside that function uses
// MB_CUR_MAX instead. Having both spelled out invited exactly the confusion
// that made __wctomb_chk reject buffers glibc accepts. bd-ddr8kv.

#[inline]
fn wide_units_from_bytes(bytes: usize) -> usize {
    bytes / WCHAR_SIZE
}

#[inline]
fn checked_wide_bytes(units: usize) -> usize {
    let Some(bytes) = units.checked_mul(WCHAR_SIZE) else {
        unsafe { __chk_fail() }
    };
    bytes
}

#[inline]
fn checked_wide_add(lhs: usize, rhs: usize) -> usize {
    let Some(sum) = lhs.checked_add(rhs) else {
        unsafe { __chk_fail() }
    };
    sum
}

unsafe fn scan_wide_len(ptr: *const WcharT, max_units: Option<usize>) -> (usize, bool) {
    let alloc_units = known_remaining(ptr as usize).map(wide_units_from_bytes);
    let limit = match (max_units, alloc_units) {
        (Some(max), Some(alloc)) => Some(max.min(alloc)),
        (Some(max), None) => Some(max),
        (None, Some(alloc)) => Some(alloc),
        (None, None) => None,
    };
    match limit {
        Some(limit) => {
            for i in 0..limit {
                if unsafe { *ptr.add(i) } == 0 {
                    return (i, true);
                }
            }
            (limit, false)
        }
        None => {
            let mut len = 0usize;
            while unsafe { *ptr.add(len) } != 0 {
                len += 1;
            }
            (len, true)
        }
    }
}

unsafe fn checked_wide_len(ptr: *const WcharT, max_units: Option<usize>) -> usize {
    let (len, terminated) = unsafe { scan_wide_len(ptr, max_units) };
    if !terminated {
        unsafe { __chk_fail() }
    }
    len
}

unsafe fn checked_wide_nlen(ptr: *const WcharT, n: usize) -> usize {
    let alloc_units = known_remaining(ptr as usize).map(wide_units_from_bytes);
    let limit = alloc_units.map(|units| units.min(n)).unwrap_or(n);
    for i in 0..limit {
        if unsafe { *ptr.add(i) } == 0 {
            return i;
        }
    }
    if limit < n {
        unsafe { __chk_fail() }
    }
    n
}

// THE NARROW `v*printf` FAMILY IS FL'S OWN, NOT A LINK-TIME EXTERN (bd-8std0q).
//
// These used to be declared in the block below, under a comment saying they were
// "available in glibc". fl EXPORTS every one of them, so the declaration bound to
// whichever the linker chose: glibc's in a test binary, where fl's `#[no_mangle]`
// is disabled by cfg, and fl's in a deployed preload where it is not.
//
// That meant THE TESTED PATH WAS NOT THE SHIPPED PATH. Every `__*_chk` arm that
// checks formatted output was validating glibc's formatter in CI and fl's in
// production, so a divergence in fl's own printf behind `_FORTIFY_SOURCE` was
// invisible to this suite by construction — the same hollow-arm hazard the
// differential gates were audited for, here in production code.
//
// Importing fl's implementations directly makes the binding a property of the code
// rather than of link order. The signatures are identical, so every call site is
// unchanged.
use crate::stdio_abi::{
    vasprintf, vdprintf_for_caller, vfprintf_for_caller, vprintf_for_caller, vsnprintf,
};

// Functions not in the Rust `libc` crate but available in glibc.
//
// WHAT REMAINS HERE IS NOT AUDITED. fl also exports several of the symbols still
// declared below — `fgets`, `fread`, `mbstowcs`, `wcstombs`, the wide `v*wprintf`
// family — so they carry the same link-order ambiguity and should be moved the
// same way once each is checked. They are left for a follow-up rather than
// rewired blind; see bd-8std0q.
// THE REST OF THE BLOCK IS NOW FL'S OWN TOO (bd-8std0q).
//
// Every symbol below was declared as a link-time extern, and fl exports all of
// them, so each bound to whichever the linker chose -- glibc's in a test binary,
// fl's in a deployed preload. The `__*_chk` wrappers built on them therefore
// validated one implementation in CI and shipped another.
//
// The narrow `v*printf` family was moved first and the fortify suite did not
// move: 162 passed before and after. These thirteen complete the block. The
// compiler is the signature check -- an `extern` declaration that disagreed with
// fl's definition fails at the call site rather than silently binding to
// something else, which is the whole point of importing rather than declaring.
use crate::unistd_abi::vsyslog;
use crate::wchar_abi::{
    fgetws_unlocked_for_caller, mbsnrtowcs, mbsrtowcs, mbstowcs, vfwprintf_for_caller, vswprintf,
    vwprintf_for_caller, wcsnrtombs, wcsrtombs, wcstombs,
};

// AND THE LAST FOUR (bd-8std0q). `longjmp` is the one that mattered most: fl's
// `setjmp` produces the jmp_buf, so resolving `longjmp` to glibc would hand one
// implementation's environment to the other's unwinder — undefined, and silently
// dependent on link order. The rest follow the same rule as the block above.
// (Release x86_64/aarch64 name `crate::setjmp_abi::longjmp` directly.)
#[cfg(all(
    not(debug_assertions),
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
))]
use crate::setjmp_abi::longjmp;
use crate::stdio_abi::active_stdin_stream;
use crate::unistd_abi::getlogin_r;
use crate::wchar_abi::wctomb;

// ── Core failure functions ─────────────────────────────────────────────────

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __chk_fail() -> ! {
    let msg = b"*** buffer overflow detected ***: terminated\n";
    unsafe {
        let _ = frankenlibc_core::syscall::sys_write(2, msg.as_ptr().cast(), msg.len());
    }
    unsafe { crate::stdlib_abi::abort() }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __stack_chk_fail() -> ! {
    let msg = b"*** stack smashing detected ***: terminated\n";
    unsafe {
        let _ = frankenlibc_core::syscall::sys_write(2, msg.as_ptr().cast(), msg.len());
        crate::stdlib_abi::abort()
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __fortify_fail(msg: *const c_char) -> ! {
    let prefix = b"*** ";
    let suffix = b" ***: terminated\n";
    unsafe {
        let _ = frankenlibc_core::syscall::sys_write(2, prefix.as_ptr().cast(), prefix.len());
        if !msg.is_null() {
            let len = crate::string_abi::strlen(msg);
            let _ = frankenlibc_core::syscall::sys_write(2, msg.cast(), len);
        }
        let _ = frankenlibc_core::syscall::sys_write(2, suffix.as_ptr().cast(), suffix.len());
        crate::stdlib_abi::abort()
    }
}

// ── Memory operations ──────────────────────────────────────────────────────

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __memcpy_chk(
    dest: *mut c_void,
    src: *const c_void,
    len: usize,
    destlen: usize,
) -> *mut c_void {
    if destlen != usize::MAX && len > destlen {
        unsafe { __chk_fail() }
    }
    unsafe { crate::string_abi::memcpy(dest, src, len) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __memmove_chk(
    dest: *mut c_void,
    src: *const c_void,
    len: usize,
    destlen: usize,
) -> *mut c_void {
    if destlen != usize::MAX && len > destlen {
        unsafe { __chk_fail() }
    }
    unsafe { crate::string_abi::memmove(dest, src, len) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __memset_chk(
    dest: *mut c_void,
    c: c_int,
    len: usize,
    destlen: usize,
) -> *mut c_void {
    if destlen != usize::MAX && len > destlen {
        unsafe { __chk_fail() }
    }
    unsafe { crate::string_abi::memset(dest, c, len) }
}

/// C23 fortified `memset_explicit` (`_FORTIFY_SOURCE=3` on glibc 2.43+).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __memset_explicit_chk(
    dest: *mut c_void,
    c: c_int,
    len: usize,
    destlen: usize,
) -> *mut c_void {
    if destlen != usize::MAX && len > destlen {
        unsafe { __chk_fail() }
    }
    unsafe { crate::string_abi::memset_explicit(dest, c, len) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __explicit_bzero_chk(dest: *mut c_void, len: usize, destlen: usize) {
    if destlen != usize::MAX && len > destlen {
        unsafe { __chk_fail() }
    }
    // Route to explicit_bzero (→ bzero → raw_memset_bytes) instead of a byte-by-byte
    // write_volatile loop. raw_memset_bytes zeroes with 32B-unrolled write_volatile::<u64>
    // stores, which the loop-idiom recognizer also refuses to coalesce into an elidable
    // @llvm.memset — so the security guarantee (the zeroing cannot be dead-store-eliminated)
    // is preserved while moving 8 bytes per store instead of 1. Byte-identical: both zero
    // exactly `len` bytes; explicit_bzero's null / zero-length guards are a harmless superset.
    unsafe { crate::string_abi::explicit_bzero(dest, len) };
}

// ── String operations ──────────────────────────────────────────────────────

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __strcpy_chk(
    dest: *mut c_char,
    src: *const c_char,
    destlen: usize,
) -> *mut c_char {
    let len = if destlen == usize::MAX {
        let Some(len) = unsafe { crate::string_abi::strlen(src) }.checked_add(1) else {
            unsafe { __chk_fail() }
        };
        len
    } else {
        let slen = unsafe { crate::string_abi::strnlen(src, destlen) };
        if slen >= destlen {
            unsafe { __chk_fail() }
        }
        slen + 1
    };
    unsafe { crate::string_abi::memcpy(dest.cast(), src.cast(), len) };
    dest
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __strncpy_chk(
    dest: *mut c_char,
    src: *const c_char,
    n: usize,
    destlen: usize,
) -> *mut c_char {
    if destlen != usize::MAX && n > destlen {
        unsafe { __chk_fail() }
    }
    unsafe { crate::string_abi::strncpy(dest, src, n) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __strcat_chk(
    dest: *mut c_char,
    src: *const c_char,
    destlen: usize,
) -> *mut c_char {
    if destlen != usize::MAX {
        let dlen = unsafe { crate::string_abi::strnlen(dest, destlen) };
        if dlen >= destlen {
            unsafe { __chk_fail() }
        }
        let avail = destlen - dlen;
        let slen = unsafe { crate::string_abi::strnlen(src, avail) };
        if slen >= avail {
            unsafe { __chk_fail() }
        }
    }
    unsafe { crate::string_abi::strcat(dest, src) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __strncat_chk(
    dest: *mut c_char,
    src: *const c_char,
    n: usize,
    destlen: usize,
) -> *mut c_char {
    if destlen != usize::MAX {
        let dlen = unsafe { crate::string_abi::strnlen(dest, destlen) };
        if dlen >= destlen {
            unsafe { __chk_fail() }
        }
        let avail = destlen - dlen;
        // `strncat` reads at most `n` bytes of `src`, and never needs more than
        // `avail` bytes to prove an overflow; bounding by `n.min(avail)` avoids
        // over-reading either `src` or `dest`.
        let slen = unsafe { crate::string_abi::strnlen(src, n.min(avail)) };
        if slen >= avail {
            unsafe { __chk_fail() }
        }
    }
    unsafe { crate::string_abi::strncat(dest, src, n) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __stpcpy_chk(
    dest: *mut c_char,
    src: *const c_char,
    destlen: usize,
) -> *mut c_char {
    if destlen != usize::MAX {
        let slen = unsafe { crate::string_abi::strnlen(src, destlen) };
        if slen >= destlen {
            unsafe { __chk_fail() }
        }
    }
    unsafe { crate::string_abi::stpcpy(dest, src) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __stpncpy_chk(
    dest: *mut c_char,
    src: *const c_char,
    n: usize,
    destlen: usize,
) -> *mut c_char {
    if destlen != usize::MAX && n > destlen {
        unsafe { __chk_fail() }
    }
    unsafe { crate::string_abi::stpncpy(dest, src, n) }
}

// ── Format-string fortification (`_FORTIFY_SOURCE=2`, flag > 0) ────────────
//
// When `flag > 0`, glibc enforces two format-string hardening invariants:
// 1. `%n` (with any flags/width/precision/length modifier) is forbidden when
//    the format string resides in writable memory.
// 2. Positional `%N$` arguments must form a contiguous `1..=max` range with no
//    unused gaps (including `*M$` width and `.*P$` precision references).

fn parse_pos_dollar(read_unit: &impl Fn(usize) -> u32, start: usize) -> Option<(usize, usize)> {
    let mut pos = start;
    let mut any_digit = false;
    let mut idx = 0usize;
    loop {
        let ch = read_unit(pos);
        if (b'0' as u32..=b'9' as u32).contains(&ch) {
            any_digit = true;
            idx = idx
                .saturating_mul(10)
                .saturating_add((ch - b'0' as u32) as usize);
            pos += 1;
        } else if ch == b'$' as u32 && any_digit && idx > 0 {
            return Some((idx, pos + 1));
        } else {
            return None;
        }
    }
}

fn check_maps_line_readonly(line: &[u8], cursor: &mut usize, end: usize) -> Option<bool> {
    let text = match core::str::from_utf8(line) {
        Ok(s) => s,
        Err(err) => {
            // The first 5 fields (`start-end perms offset dev inode`) are ASCII;
            // non-UTF-8 bytes can only appear in the trailing mapped pathname.
            core::str::from_utf8(&line[..err.valid_up_to()]).ok()?
        }
    };
    let entry = frankenlibc_core::proc_maps::parse_maps_line(text)?;
    if entry.start > *cursor {
        return Some(false);
    }
    if entry.start <= *cursor && *cursor < entry.end {
        if !entry.perms.contains('r') || entry.perms.contains('w') {
            return Some(false);
        }
        *cursor = entry.end.min(end);
        if *cursor >= end {
            return Some(true);
        }
    }
    None
}

/// Verify via `/proc/self/maps` (using raw syscalls with zero heap allocation
/// and zero `errno` mutation) that every byte in `[start, end)` lies in
/// readable, non-writable mappings. Fails closed on read/parse error.
fn range_is_readonly_mapped(start: usize, end: usize) -> bool {
    if start >= end {
        return true;
    }
    let path = b"/proc/self/maps\0";
    // SAFETY: `path` is a NUL-terminated static byte slice.
    let fd = loop {
        match unsafe {
            raw_syscall::sys_openat(
                libc::AT_FDCWD,
                path.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC,
                0,
            )
        } {
            Ok(fd) => break fd,
            Err(err) if err == libc::EINTR => continue,
            Err(_) => return false,
        }
    };

    let mut cursor = start;
    let mut buf = [0u8; 4096];
    let mut carry = 0usize;
    let mut discard_to_nl = false;
    let mut verdict: Option<bool> = None;

    loop {
        // SAFETY: `buf[carry..]` is a valid writable slice.
        let read_res =
            unsafe { raw_syscall::sys_read(fd, buf.as_mut_ptr().add(carry), buf.len() - carry) };
        let n = match read_res {
            Ok(0) => {
                if !discard_to_nl && carry > 0 {
                    verdict = check_maps_line_readonly(&buf[..carry], &mut cursor, end);
                }
                break;
            }
            Ok(n) => n,
            Err(err) if err == libc::EINTR => continue,
            Err(_) => {
                verdict = Some(false);
                break;
            }
        };

        let total = carry + n;
        let mut line_start = 0usize;
        for pos in 0..total {
            if buf[pos] == b'\n' {
                if discard_to_nl {
                    discard_to_nl = false;
                } else if let Some(done) =
                    check_maps_line_readonly(&buf[line_start..pos], &mut cursor, end)
                {
                    verdict = Some(done);
                    break;
                }
                line_start = pos + 1;
            }
        }
        if verdict.is_some() {
            break;
        }
        let rem = total - line_start;
        if rem == buf.len() {
            // Line exceeds 4 KiB (very long mapped filename): parse its ASCII
            // header prefix now and discard bytes until the terminating newline.
            if !discard_to_nl
                && let Some(done) = check_maps_line_readonly(&buf[..rem], &mut cursor, end)
            {
                verdict = Some(done);
                break;
            }
            discard_to_nl = true;
            carry = 0;
        } else {
            if rem > 0 && line_start > 0 {
                buf.copy_within(line_start..total, 0);
            }
            carry = rem;
        }
    }

    let _ = raw_syscall::sys_close(fd);
    verdict.unwrap_or(cursor >= end)
}

fn scan_fortify_format(read_unit: impl Fn(usize) -> u32, start_addr: usize, unit_bytes: usize) {
    let mut seen_low = [0u64; 4]; // 1-based slots 1..=256
    let mut seen_high: Option<Vec<usize>> = None;
    let mut has_positional = false;
    let mut max_pos = 0usize;
    let mut next_arg = 1usize;
    let mut total_seen_refs = 0usize;
    let mut saw_percent_n = false;

    let mut record_seen = |idx: usize| {
        total_seen_refs = total_seen_refs.saturating_add(1);
        if (1..=256).contains(&idx) {
            let bit = idx - 1;
            seen_low[bit / 64] |= 1u64 << (bit % 64);
        } else if idx > 256 && idx < usize::MAX {
            seen_high.get_or_insert_with(Vec::new).push(idx);
        }
    };

    let mut i = 0usize;
    loop {
        let ch = read_unit(i);
        if ch == 0 {
            break;
        }
        if ch != b'%' as u32 {
            i += 1;
            continue;
        }
        i += 1;
        let next = read_unit(i);
        if next == 0 {
            break;
        }
        if next == b'%' as u32 {
            i += 1;
            continue;
        }

        // Optional leading positional argument `N$`. Update `max_pos`
        // immediately so incomplete or no-arg positional directives (`%1$`,
        // `%1$%`, `%1$m`, `%1$Z`) still fail if their slot is never filled.
        let mut conv_pos = None;
        if let Some((n, after)) = parse_pos_dollar(&read_unit, i) {
            conv_pos = Some(n);
            has_positional = true;
            max_pos = max_pos.max(n);
            i = after;
        }

        // Flags: '-', '+', ' ', '#', '0', '\'', 'I'. Track the exact
        // `printf_info` bitfield and pad character so custom `arginfo`
        // callbacks see the same flags as `extension_plan`.
        let mut spec_flags = 0u16;
        let mut zero_pad = false;
        loop {
            match read_unit(i) {
                0x23 => spec_flags |= 1 << 3,  // '#' alt_form
                0x20 => spec_flags |= 1 << 4,  // ' ' space_sign
                0x2d => spec_flags |= 1 << 5,  // '-' left_justify
                0x2b => spec_flags |= 1 << 6,  // '+' force_sign
                0x27 => spec_flags |= 1 << 7,  // '\'' group
                0x49 => spec_flags |= 1 << 11, // 'I' i18n
                0x30 => zero_pad = true,       // '0' pad
                _ => break,
            }
            i += 1;
        }
        // Matching `extension_plan`, left-justification (`-`) overrides `0` padding.
        let pad_byte = if zero_pad && (spec_flags & (1 << 5) == 0) {
            b'0'
        } else {
            b' '
        };

        // Width: `*`, `*M$`, or decimal digits. `*`/`*M$` always consume an
        // argument regardless of the trailing specifier.
        let mut width: c_int = 0;
        if read_unit(i) == b'*' as u32 {
            i += 1;
            if let Some((n, after)) = parse_pos_dollar(&read_unit, i) {
                has_positional = true;
                max_pos = max_pos.max(n);
                record_seen(n);
                i = after;
            } else {
                record_seen(next_arg);
                next_arg = next_arg.saturating_add(1);
            }
        } else {
            while (b'0' as u32..=b'9' as u32).contains(&read_unit(i)) {
                width = width
                    .saturating_mul(10)
                    .saturating_add((read_unit(i) - b'0' as u32) as c_int);
                i += 1;
            }
        }

        // Precision: `.`, `.*`, `.*P$`, or `.digits`. `.*`/`.*P$` always
        // consume an argument regardless of the trailing specifier.
        let mut precision: c_int = -1;
        if read_unit(i) == b'.' as u32 {
            i += 1;
            if read_unit(i) == b'*' as u32 {
                i += 1;
                if let Some((n, after)) = parse_pos_dollar(&read_unit, i) {
                    has_positional = true;
                    max_pos = max_pos.max(n);
                    record_seen(n);
                    i = after;
                } else {
                    record_seen(next_arg);
                    next_arg = next_arg.saturating_add(1);
                }
            } else {
                precision = 0;
                while (b'0' as u32..=b'9' as u32).contains(&read_unit(i)) {
                    precision = precision
                        .saturating_mul(10)
                        .saturating_add((read_unit(i) - b'0' as u32) as c_int);
                    i += 1;
                }
            }
        }

        // Length modifiers: check registered GNU `register_printf_modifier`
        // spellings first (matching `extension_plan`), then POSIX + GNU + C23
        // `wN`/`wfN` (with optional leading zeros, matching glibc 2.42).
        let mut user_modifier = 0u16;
        let mut length_flags = 0u16;
        if let Some((mod_len, user_bit)) =
            crate::stdio_abi::printf_extension_match_modifier(&read_unit, i)
        {
            i += mod_len;
            user_modifier = user_bit;
        } else {
            match read_unit(i) {
                0x68 => {
                    // 'h' or 'hh'
                    i += 1;
                    if read_unit(i) == b'h' as u32 {
                        i += 1;
                        length_flags = 1 << 9;
                    } else {
                        length_flags = 1 << 1;
                    }
                }
                0x6c => {
                    // 'l' or 'll'
                    i += 1;
                    length_flags = 1 << 2;
                    if read_unit(i) == b'l' as u32 {
                        i += 1;
                        length_flags |= 1;
                    }
                }
                0x4c | 0x71 => {
                    // 'L', 'q'
                    i += 1;
                    length_flags = 1;
                }
                0x6a | 0x7a | 0x74 => {
                    // 'j', 'z', 't'
                    i += 1;
                    length_flags = 1 << 2;
                }
                0x5a if !crate::stdio_abi::printf_extension_specifier_registered(b'Z') => {
                    // GNU legacy 'Z' length modifier (unless overridden by a registered `%Z` specifier)
                    i += 1;
                    length_flags = 1 << 2;
                }
                0x77 => {
                    // C23 'w8'/'w16'/'w32'/'w64' or 'wf8'/'wf16'/'wf32'/'wf64'
                    // (accepting leading zeros like `%w08n`, matching glibc 2.42
                    // and `extension_plan`).
                    let mut probe = i + 1;
                    let fast = read_unit(probe) == b'f' as u32;
                    if fast {
                        probe += 1;
                    }
                    let mut any_digit = false;
                    let mut width_bits = 0u32;
                    while (b'0' as u32..=b'9' as u32).contains(&read_unit(probe)) {
                        any_digit = true;
                        width_bits = width_bits
                            .saturating_mul(10)
                            .saturating_add(read_unit(probe) - b'0' as u32);
                        probe += 1;
                    }
                    if any_digit {
                        match (fast, width_bits) {
                            (_, 8) => {
                                i = probe;
                                length_flags = 1 << 9;
                            }
                            (false, 16) => {
                                i = probe;
                                length_flags = 1 << 1;
                            }
                            (false, 32) => {
                                i = probe;
                                length_flags = 0;
                            }
                            (_, 64) | (true, 16 | 32) => {
                                i = probe;
                                length_flags = 1 << 2;
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }

        let spec = read_unit(i);
        if spec == 0 {
            break;
        }
        i += 1;

        if spec == b'n' as u32 {
            saw_percent_n = true;
        }

        let wide = unit_bytes > 1;
        let arg_arity = if spec <= 255
            && let Some(ext_arity) = crate::stdio_abi::printf_extension_specifier_arity(
                spec as u8,
                spec_flags | length_flags,
                width,
                precision,
                pad_byte,
                user_modifier,
                wide,
            ) {
            ext_arity
        } else if matches!(
            spec,
            0x64 | 0x69 // d, i
                | 0x6f | 0x75 | 0x78 | 0x58 | 0x62 | 0x42 // o, u, x, X, b, B
                | 0x65 | 0x45 | 0x66 | 0x46 | 0x67 | 0x47 | 0x61 | 0x41 // e, E, f, F, g, G, a, A
                | 0x63 | 0x43 | 0x73 | 0x53 | 0x70 | 0x6e // c, C, s, S, p, n
        ) {
            1
        } else {
            0
        };

        if arg_arity > 0 {
            let base = if let Some(c) = conv_pos {
                c
            } else {
                let start = next_arg;
                next_arg = next_arg.saturating_add(arg_arity);
                start
            };
            if conv_pos.is_some() {
                max_pos = max_pos.max(base.saturating_add(arg_arity - 1));
            }
            for offset in 0..arg_arity.min(65536) {
                record_seen(base.saturating_add(offset));
            }
        }
    }

    if has_positional && max_pos > 0 {
        let mut has_gap = max_pos == usize::MAX || max_pos > total_seen_refs;
        if !has_gap {
            let low_limit = max_pos.min(256);
            for slot in 1..=low_limit {
                let bit = slot - 1;
                if (seen_low[bit / 64] & (1u64 << (bit % 64))) == 0 {
                    has_gap = true;
                    break;
                }
            }
        }
        if !has_gap && max_pos > 256 {
            if let Some(mut high) = seen_high {
                high.sort_unstable();
                high.dedup();
                if high.len() != max_pos - 256
                    || high.first().copied() != Some(257)
                    || high.last().copied() != Some(max_pos)
                {
                    has_gap = true;
                }
            } else {
                has_gap = true;
            }
        }
        if has_gap {
            unsafe { __fortify_fail(c"invalid %N$ use detected".as_ptr()) }
        }
    }

    if saw_percent_n {
        let byte_len = i.saturating_add(1).saturating_mul(unit_bytes);
        let end_addr = start_addr.saturating_add(byte_len);
        if !range_is_readonly_mapped(start_addr, end_addr) {
            unsafe { __fortify_fail(c"%n in writable segments detected".as_ptr()) }
        }
    }
}

/// Enforce `_FORTIFY_SOURCE=2` format-string hardening for narrow `*_chk` APIs.
///
/// # Safety
/// When `fmt` is non-null, it must point to a NUL-terminated C string.
pub(crate) unsafe fn fortify_check_format_narrow(flag: c_int, fmt: *const c_char) {
    if flag <= 0 || fmt.is_null() {
        return;
    }
    scan_fortify_format(|idx| unsafe { *fmt.add(idx) as u8 as u32 }, fmt as usize, 1);
}

/// Enforce `_FORTIFY_SOURCE=2` format-string hardening for wide `*wprintf_chk` APIs.
///
/// # Safety
/// When `fmt` is non-null, it must point to a NUL-terminated wide string.
pub(crate) unsafe fn fortify_check_format_wide(flag: c_int, fmt: *const WcharT) {
    if flag <= 0 || fmt.is_null() {
        return;
    }
    scan_fortify_format(
        |idx| unsafe { *fmt.add(idx) as u32 },
        fmt as usize,
        WCHAR_SIZE,
    );
}

// ── printf family (variadic → va_list forwarding) ──────────────────────────
// Registered render/arginfo/type callbacks may unwind. Each forwarding frame
// must preserve that ABI so the formatting engine's stream/buffer guards run.

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __sprintf_chk(
    buf: *mut c_char,
    flag: c_int,
    buflen: usize,
    fmt: *const c_char,
    mut args: ...
) -> c_int {
    if buflen == 0 {
        unsafe { __chk_fail() }
    }
    unsafe { fortify_check_format_narrow(flag, fmt) };
    let ap = &mut args as *mut _ as *mut c_void;
    let ret = unsafe { vsnprintf(buf, buflen, fmt, ap) };
    if ret >= 0 && ret as usize >= buflen {
        unsafe { __chk_fail() }
    }
    ret
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __snprintf_chk(
    buf: *mut c_char,
    maxlen: usize,
    flag: c_int,
    buflen: usize,
    fmt: *const c_char,
    mut args: ...
) -> c_int {
    if buflen != usize::MAX && maxlen > buflen {
        unsafe { __chk_fail() }
    }
    unsafe { fortify_check_format_narrow(flag, fmt) };
    let ap = &mut args as *mut _ as *mut c_void;
    unsafe { vsnprintf(buf, maxlen, fmt, ap) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __vsprintf_chk(
    buf: *mut c_char,
    flag: c_int,
    buflen: usize,
    fmt: *const c_char,
    ap: *mut c_void,
) -> c_int {
    if buflen == 0 {
        unsafe { __chk_fail() }
    }
    unsafe { fortify_check_format_narrow(flag, fmt) };
    let ret = unsafe { vsnprintf(buf, buflen, fmt, ap) };
    if ret >= 0 && ret as usize >= buflen {
        unsafe { __chk_fail() }
    }
    ret
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __vsnprintf_chk(
    buf: *mut c_char,
    maxlen: usize,
    flag: c_int,
    buflen: usize,
    fmt: *const c_char,
    ap: *mut c_void,
) -> c_int {
    if buflen != usize::MAX && maxlen > buflen {
        unsafe { __chk_fail() }
    }
    unsafe { fortify_check_format_narrow(flag, fmt) };
    unsafe { vsnprintf(buf, maxlen, fmt, ap) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __fprintf_chk(
    stream: *mut c_void,
    flag: c_int,
    fmt: *const c_char,
    mut args: ...
) -> c_int {
    unsafe { fortify_check_format_narrow(flag, fmt) };
    let ap = &mut args as *mut _ as *mut c_void;
    unsafe { vfprintf_for_caller(stream, fmt, ap, core::intrinsics::return_address() as usize) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __vfprintf_chk(
    stream: *mut c_void,
    flag: c_int,
    fmt: *const c_char,
    ap: *mut c_void,
) -> c_int {
    unsafe { fortify_check_format_narrow(flag, fmt) };
    unsafe { vfprintf_for_caller(stream, fmt, ap, core::intrinsics::return_address() as usize) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __printf_chk(
    flag: c_int,
    fmt: *const c_char,
    mut args: ...
) -> c_int {
    unsafe { fortify_check_format_narrow(flag, fmt) };
    let ap = &mut args as *mut _ as *mut c_void;
    unsafe { vprintf_for_caller(fmt, ap, core::intrinsics::return_address() as usize) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __vprintf_chk(
    flag: c_int,
    fmt: *const c_char,
    ap: *mut c_void,
) -> c_int {
    unsafe { fortify_check_format_narrow(flag, fmt) };
    unsafe { vprintf_for_caller(fmt, ap, core::intrinsics::return_address() as usize) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __dprintf_chk(
    fd: c_int,
    flag: c_int,
    fmt: *const c_char,
    mut args: ...
) -> c_int {
    unsafe { fortify_check_format_narrow(flag, fmt) };
    let ap = &mut args as *mut _ as *mut c_void;
    unsafe { vdprintf_for_caller(fd, fmt, ap, core::intrinsics::return_address() as usize) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __vdprintf_chk(
    fd: c_int,
    flag: c_int,
    fmt: *const c_char,
    ap: *mut c_void,
) -> c_int {
    unsafe { fortify_check_format_narrow(flag, fmt) };
    unsafe { vdprintf_for_caller(fd, fmt, ap, core::intrinsics::return_address() as usize) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __asprintf_chk(
    strp: *mut *mut c_char,
    flag: c_int,
    fmt: *const c_char,
    mut args: ...
) -> c_int {
    unsafe { fortify_check_format_narrow(flag, fmt) };
    let ap = &mut args as *mut _ as *mut c_void;
    unsafe { vasprintf(strp, fmt, ap) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __vasprintf_chk(
    strp: *mut *mut c_char,
    flag: c_int,
    fmt: *const c_char,
    ap: *mut c_void,
) -> c_int {
    unsafe { fortify_check_format_narrow(flag, fmt) };
    unsafe { vasprintf(strp, fmt, ap) }
}

// ── stdio read operations ──────────────────────────────────────────────────

struct SentinelRestore<T: Copy> {
    slot: *mut T,
    saved: core::mem::MaybeUninit<T>,
    armed: bool,
}

impl<T: Copy> Drop for SentinelRestore<T> {
    fn drop(&mut self) {
        if self.armed {
            // SAFETY: `self.slot` was read from a valid caller buffer slot before installing the sentinel.
            unsafe {
                self.slot
                    .cast::<core::mem::MaybeUninit<T>>()
                    .write(self.saved);
            }
        }
    }
}

/// The measured `__fgets*_chk` rule, shared by the locked and unlocked forms.
///
/// THE SAME DIVERGENCE AS THE WIDE PAIR, found by running the wide probe against
/// the narrow entry point instead of assuming this one was right (bd-917hzv).
/// fl aborted whenever `n > buflen`, statically. glibc does not.
///
/// Host glibc 2.42, fork-isolated, `size` in bytes:
///
/// ```text
///   content     n    size   glibc      old fl
///   short(12)  257    256   ok         ABORT   <-- diverged
///   short(12)  300    256   ok         ABORT   <-- diverged
///   short(12) 1024    256   ok         ABORT   <-- diverged
///   long(300)  257    256   ABORT      ABORT
///   short(12)   64      8   ABORT      ABORT
///   both       256    256   ok         ok
///   both      2000   4096   ok         ok
///   both        -1 /  0     NULL       NULL
/// ```
///
/// So a caller doing `fgets(buf, 1024, fp)` into a 256-byte buffer is killed by
/// the old rule and runs fine under glibc whenever the line is short. The rule
/// that fits every row is two conditions: `n > buflen` AND the content did not
/// actually fit — glibc only reaches its overflow check once the read fills the
/// clamped buffer.
///
/// # Safety
/// `buf` must be writable for `buflen` bytes and `stream` a valid `FILE*`.
unsafe fn fgets_chk_common(
    buf: *mut c_char,
    buflen: usize,
    n: c_int,
    stream: *mut c_void,
    caller: usize,
) -> *mut c_char {
    // A non-positive `n` returns NULL rather than aborting — `n as usize` would
    // otherwise turn a negative count into a huge one — and an unknown size
    // cannot bound anything.
    if n <= 0 || buflen == usize::MAX {
        // SAFETY: caller's contract.
        return unsafe { crate::stdio_abi::fgets_unlocked_for_caller(buf, n, stream, caller) };
    }

    // Match glibc 2.42: `buflen == 0` returns NULL without reading or aborting.
    if buflen == 0 || buf.is_null() {
        return core::ptr::null_mut();
    }

    // Inside glibc's bound: pass through untouched, which is what it does.
    if (n as usize) <= buflen {
        // SAFETY: caller's contract.
        return unsafe { crate::stdio_abi::fgets_unlocked_for_caller(buf, n, stream, caller) };
    }

    // `buflen == 1` has room only for a NUL terminator while `n >= 2` wants at
    // least one byte: empty stream returns NULL (setting EOF), any available
    // byte would overflow `buf` and aborts — matching glibc 2.42.
    if buflen == 1 {
        let next = unsafe { crate::stdio_abi::fgetc_unlocked_for_caller(stream, caller) };
        if next == -1 {
            return core::ptr::null_mut();
        }
        unsafe { __chk_fail() }
    }

    // `n` exceeds the buffer, so bound the read to what it holds. `fgets` writes
    // at most `k - 1` bytes plus a terminator for a limit of `k`, so passing
    // `buflen` can never write past the buffer whatever the content is.
    let clamped = buflen.min(n as usize) as c_int;
    let clamped_usize = clamped as usize;
    // Detect exact capacity fill in O(1) via a non-NUL sentinel in the final
    // slot rather than scanning for NUL, so embedded NUL bytes in the input
    // cannot mask an overflow. Skip the sentinel only if hardened mode will
    // clamp a tracked heap allocation below `clamped_usize`.
    let can_use_sentinel = crate::runtime_policy::strict_passthrough_active()
        || !crate::runtime_policy::mode().heals_enabled()
        || crate::string_abi::known_remaining_for_write(buf as usize, clamped_usize)
            .is_none_or(|rem| rem >= clamped_usize);
    if !can_use_sentinel {
        // SAFETY: hardened `fgets_unlocked_for_caller` clamps to the tracked allocation.
        return unsafe {
            crate::stdio_abi::fgets_unlocked_for_caller(buf, clamped, stream, caller)
        };
    }
    let last_slot = unsafe { buf.add(clamped_usize - 1) };
    let mut sentinel = SentinelRestore {
        slot: last_slot,
        saved: unsafe { last_slot.cast::<core::mem::MaybeUninit<c_char>>().read() },
        armed: true,
    };
    unsafe { *last_slot = 1 };
    // SAFETY: `clamped` is at most the buffer's byte capacity.
    let result =
        unsafe { crate::stdio_abi::fgets_unlocked_for_caller(buf, clamped, stream, caller) };
    if result.is_null() {
        return result;
    }

    // Truncation means `fgets` wrote the NUL terminator into `last_slot`
    // (reading `clamped - 1` bytes). A run ending in a newline, shorter than
    // the clamp, or ending cleanly at EOF fitted without overflowing.
    let filled_to_capacity = unsafe { *last_slot } == 0;
    if !filled_to_capacity {
        return result;
    }
    sentinel.armed = false;
    // SAFETY: `clamped_usize >= 2` (since `buflen == 0` and `buflen == 1` returned above).
    let ended_with_newline = unsafe { *buf.add(clamped_usize - 2) } == b'\n' as c_char;
    if !ended_with_newline {
        let next = unsafe { crate::stdio_abi::fgetc_unlocked_for_caller(stream, caller) };
        if next != -1 {
            unsafe { __chk_fail() }
        }
        if unsafe { crate::stdio_abi::ferror_unlocked(stream) } != 0
            && unsafe { crate::stdio_abi::feof_unlocked(stream) } == 0
        {
            return core::ptr::null_mut();
        }
    }
    result
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __fgets_chk(
    buf: *mut c_char,
    buflen: usize,
    n: c_int,
    stream: *mut c_void,
) -> *mut c_char {
    let _lock = unsafe { crate::stdio_abi::StdioLockGuard::acquire(stream) };
    // `n` is SIGNED, and `n as usize` turns a negative count into a huge one, so
    // this used to abort the process for `fgets(buf, -1, fp)` where glibc simply
    // returns NULL. Probed on host glibc 2.42 with fork isolation:
    //
    //   n=8,  buflen=64 -> non-NULL      (reads)
    //   n=64, buflen=8  -> SIGABRT       ("buffer overflow detected")
    //   n=-1, buflen=64 -> NULL, NO abort
    //   n=0,  buflen=64 -> NULL, NO abort
    //
    // Only a POSITIVE count can overflow the destination; a non-positive one is
    // the stream call's business and it answers NULL. The wide siblings
    // `__fgetws_chk`/`__fgetws_unlocked_chk` already got this right, which is
    // what made the narrow pair's version look deliberate rather than a slip.
    // SAFETY: delegates to the shared rule; `fgets` is fl's own narrow reader.
    unsafe {
        fgets_chk_common(
            buf,
            buflen,
            n,
            stream,
            core::intrinsics::return_address() as usize,
        )
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __fgets_unlocked_chk(
    buf: *mut c_char,
    buflen: usize,
    n: c_int,
    stream: *mut c_void,
) -> *mut c_char {
    // `n` is SIGNED, and `n as usize` turns a negative count into a huge one, so
    // this used to abort the process for `fgets(buf, -1, fp)` where glibc simply
    // returns NULL. Probed on host glibc 2.42 with fork isolation:
    //
    //   n=8,  buflen=64 -> non-NULL      (reads)
    //   n=64, buflen=8  -> SIGABRT       ("buffer overflow detected")
    //   n=-1, buflen=64 -> NULL, NO abort
    //   n=0,  buflen=64 -> NULL, NO abort
    //
    // Only a POSITIVE count can overflow the destination; a non-positive one is
    // the stream call's business and it answers NULL. The wide siblings
    // `__fgetws_chk`/`__fgetws_unlocked_chk` already got this right, which is
    // what made the narrow pair's version look deliberate rather than a slip.
    // SAFETY: delegates to the shared rule; `fgets` is fl's own narrow reader.
    unsafe {
        fgets_chk_common(
            buf,
            buflen,
            n,
            stream,
            core::intrinsics::return_address() as usize,
        )
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __fread_chk(
    buf: *mut c_void,
    buflen: usize,
    size: usize,
    nmemb: usize,
    stream: *mut c_void,
) -> usize {
    // Match glibc `debug/fread_chk.c`: abort if `size * nmemb` overflows
    // `usize` or exceeds a known `buflen` (`buflen != usize::MAX`).
    if size != 0
        && nmemb != 0
        && size
            .checked_mul(nmemb)
            .is_none_or(|total| buflen != usize::MAX && total > buflen)
    {
        unsafe { __chk_fail() }
    }
    unsafe {
        crate::stdio_abi::fread_for_caller(
            buf,
            size,
            nmemb,
            stream,
            core::intrinsics::return_address() as usize,
        )
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __fread_unlocked_chk(
    buf: *mut c_void,
    buflen: usize,
    size: usize,
    nmemb: usize,
    stream: *mut c_void,
) -> usize {
    // Match glibc `debug/fread_u_chk.c`: abort if `size * nmemb` overflows
    // `usize` or exceeds a known `buflen` (`buflen != usize::MAX`).
    if size != 0
        && nmemb != 0
        && size
            .checked_mul(nmemb)
            .is_none_or(|total| buflen != usize::MAX && total > buflen)
    {
        unsafe { __chk_fail() }
    }
    unsafe {
        crate::stdio_abi::fread_unlocked_for_caller(
            buf,
            size,
            nmemb,
            stream,
            core::intrinsics::return_address() as usize,
        )
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __gets_chk(buf: *mut c_char, buflen: usize) -> *mut c_char {
    if buf.is_null() {
        unsafe { __chk_fail() }
    }
    let effective_buflen = if buflen == usize::MAX {
        crate::string_abi::known_remaining_for_write(buf as usize, usize::MAX).unwrap_or(buflen)
    } else if crate::runtime_policy::mode().heals_enabled() {
        crate::string_abi::known_remaining_for_write(buf as usize, buflen)
            .map_or(buflen, |rem| buflen.min(rem))
    } else {
        buflen
    };
    if effective_buflen == 0 {
        unsafe { __chk_fail() }
    }
    let caller = core::intrinsics::return_address() as usize;
    let stdin_stream = active_stdin_stream();
    let _lock = unsafe { crate::stdio_abi::StdioLockGuard::acquire(stdin_stream) };
    let mut i = 0usize;
    loop {
        let c = unsafe { crate::stdio_abi::fgetc_unlocked_for_caller(stdin_stream, caller) };
        if c == -1 {
            // EOF or read error: C99/POSIX gets() returns NULL on a new read
            // error even after partial bytes have been stored, while clean EOF
            // after a sticky historical error still returns the partial line.
            let at_eof = unsafe { crate::stdio_abi::feof_unlocked(stdin_stream) } != 0;
            let failed = unsafe { crate::stdio_abi::ferror_unlocked(stdin_stream) } != 0;
            let err = unsafe { *crate::errno_abi::__errno_location() };
            if i == 0 || (failed && !at_eof && err != libc::EAGAIN) {
                return std::ptr::null_mut();
            }
            break;
        }
        if c == b'\n' as c_int {
            break;
        }
        if i + 1 >= effective_buflen {
            unsafe { __chk_fail() }
        }
        unsafe { *buf.add(i) = c as c_char };
        i += 1;
    }
    unsafe { *buf.add(i) = 0 };
    buf
}

// ── read/pread/recv operations ─────────────────────────────────────────────

// The fortified reads are the cancellation points their plain versions are
// (a program built with _FORTIFY_SOURCE calls these instead of read/recv/...):
// after the size check each delegates to the plain fl entry point.

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __read_chk(
    fd: c_int,
    buf: *mut c_void,
    nbytes: usize,
    buflen: usize,
) -> isize {
    if buflen != usize::MAX && nbytes > buflen {
        unsafe { __chk_fail() }
    }
    unsafe { crate::unistd_abi::read_cp(fd, buf, nbytes) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __pread_chk(
    fd: c_int,
    buf: *mut c_void,
    nbytes: usize,
    offset: i64,
    buflen: usize,
) -> isize {
    if buflen != usize::MAX && nbytes > buflen {
        unsafe { __chk_fail() }
    }
    unsafe { crate::io_abi::pread_cp(fd, buf, nbytes, offset) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __pread64_chk(
    fd: c_int,
    buf: *mut c_void,
    nbytes: usize,
    offset: i64,
    buflen: usize,
) -> isize {
    if buflen != usize::MAX && nbytes > buflen {
        unsafe { __chk_fail() }
    }
    unsafe { crate::io_abi::pread_cp(fd, buf, nbytes, offset) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __recv_chk(
    fd: c_int,
    buf: *mut c_void,
    len: usize,
    buflen: usize,
    flags: c_int,
) -> isize {
    if buflen != usize::MAX && len > buflen {
        unsafe { __chk_fail() }
    }
    unsafe { crate::socket_abi::recv_cp(fd, buf, len, flags) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __recvfrom_chk(
    fd: c_int,
    buf: *mut c_void,
    len: usize,
    buflen: usize,
    flags: c_int,
    addr: *mut c_void,
    addrlen: *mut u32,
) -> isize {
    if buflen != usize::MAX && len > buflen {
        unsafe { __chk_fail() }
    }
    unsafe { crate::socket_abi::recvfrom_cp(fd, buf, len, flags, addr.cast(), addrlen) }
}

// ── Path/name operations ───────────────────────────────────────────────────

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __realpath_chk(
    path: *const c_char,
    resolved: *mut c_char,
    resolvedlen: usize,
) -> *mut c_char {
    // Match glibc `stdlib/realpath_chk.c`: abort unconditionally whenever a
    // known `resolvedlen` is smaller than `PATH_MAX` (even if `resolved` is NULL).
    if resolvedlen != usize::MAX && resolvedlen < FORTIFY_PATH_MAX {
        unsafe { __chk_fail() }
    }
    unsafe { crate::stdlib_abi::realpath(path, resolved) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __getcwd_chk(buf: *mut c_char, len: usize, buflen: usize) -> *mut c_char {
    if buflen != usize::MAX && len > buflen {
        unsafe { __chk_fail() }
    }
    unsafe { crate::unistd_abi::getcwd(buf, len) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __getwd_chk(buf: *mut c_char, buflen: usize) -> *mut c_char {
    // THE CHECK IS DYNAMIC, NOT STATIC (bd-917hzv, third instance of the class).
    //
    // fl aborted whenever `buflen < PATH_MAX`, so `getwd(buf)` with an ordinary
    // 256-byte buffer was killed. Host glibc 2.42, fork-isolated, with a cwd of 26
    // characters:
    //
    //     buflen=4096 -> ok        buflen=64 -> ok        buflen=8 -> ABORT
    //
    // It does not abort at 64, so the requirement is not `>= PATH_MAX`; it aborts
    // at 8, so it is not absent either. The rule is the ACTUAL path length against
    // `buflen` — the same static-versus-dynamic distinction that `__fgets_chk` and
    // `__fgetws_chk` had wrong.
    //
    // `getwd` itself takes no bound, which is why it is deprecated and why the
    // check cannot simply call it and inspect the result: that would already have
    // overflowed. So resolve into a PATH_MAX scratch buffer first, compare, and
    // only then copy — which is what makes the dynamic rule safe to implement, and
    // is the same shape glibc uses.
    //
    // NOTE this deliberately does NOT test `read_chk`-style requests. Probed in the
    // same sweep, `__read_chk` IS static — it aborts for nbytes=4096 into a claimed
    // 64-byte buffer even when only 12 bytes are available — because `read` can
    // genuinely fill the request, so fl's static rule there is correct and was left
    // alone.
    // NULL destination keeps `getwd`'s own error contract — EINVAL and NULL —
    // rather than reaching the copy below. Caught by
    // `getwd_chk_null_buffer_follows_getwd_error_contract`, which this change
    // broke on its first version: `copy_nonoverlapping` into a null pointer is UB
    // and the debug assertion fired, which is exactly what that arm is for.
    if buf.is_null() {
        // SAFETY: delegating the null case to the implementation that owns the
        // contract, unchanged from before this fix.
        return unsafe { crate::glibc_internal_abi::getwd(buf) };
    }

    // `c_char` is target-dependent (`i8` on x86_64 and `u8` on aarch64), just
    // like the `getcwd` ABI that fills this scratch buffer.
    let mut scratch = [0 as c_char; FORTIFY_PATH_MAX];
    // SAFETY: `scratch` is exactly FORTIFY_PATH_MAX bytes.
    let got = unsafe { crate::unistd_abi::getcwd(scratch.as_mut_ptr(), FORTIFY_PATH_MAX) };
    if got.is_null() {
        return core::ptr::null_mut();
    }
    let mut len = 0usize;
    while len < FORTIFY_PATH_MAX && scratch[len] != 0 {
        len += 1;
    }
    let needed = len + 1; // including the terminator
    if buflen != usize::MAX && needed > buflen {
        unsafe { __chk_fail() }
    }
    if !crate::runtime_policy::strict_passthrough_active()
        && crate::runtime_policy::mode().heals_enabled()
        && let Some(rem) = crate::string_abi::known_remaining_for_write(buf as usize, needed)
        && rem < needed
    {
        frankenlibc_membrane::heal::global_healing_policy().record(
            "fortify",
            "__getwd_chk",
            &frankenlibc_membrane::heal::HealingAction::ClampSize {
                requested: needed,
                clamped: rem,
            },
            frankenlibc_membrane::heal::RepairLogContext::new(0, Some(buf as usize)),
        );
        if rem == 0 {
            unsafe { crate::errno_abi::set_abi_errno(libc::ERANGE) };
            return core::ptr::null_mut();
        }
        let copy = rem - 1;
        unsafe {
            core::ptr::copy_nonoverlapping(scratch.as_ptr(), buf, copy);
            *buf.add(copy) = 0;
        }
        return buf;
    }
    // SAFETY: `needed` bytes fit in the caller's buffer by the check above, and in
    // `scratch` by construction.
    unsafe { core::ptr::copy_nonoverlapping(scratch.as_ptr(), buf, needed) };
    buf
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __readlink_chk(
    path: *const c_char,
    buf: *mut c_char,
    len: usize,
    buflen: usize,
) -> isize {
    if buflen != usize::MAX && len > buflen {
        unsafe { __chk_fail() }
    }
    unsafe { crate::unistd_abi::readlink(path, buf, len) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __readlinkat_chk(
    dirfd: c_int,
    path: *const c_char,
    buf: *mut c_char,
    len: usize,
    buflen: usize,
) -> isize {
    if buflen != usize::MAX && len > buflen {
        unsafe { __chk_fail() }
    }
    unsafe { crate::unistd_abi::readlinkat(dirfd, path, buf, len) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __gethostname_chk(buf: *mut c_char, len: usize, buflen: usize) -> c_int {
    if buflen != usize::MAX && len > buflen {
        unsafe { __chk_fail() }
    }
    unsafe { crate::unistd_abi::gethostname(buf, len) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __getdomainname_chk(buf: *mut c_char, len: usize, buflen: usize) -> c_int {
    if buflen != usize::MAX && len > buflen {
        unsafe { __chk_fail() }
    }
    unsafe { crate::unistd_abi::getdomainname(buf, len) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __getlogin_r_chk(buf: *mut c_char, buflen: usize, nreal: usize) -> c_int {
    if nreal != usize::MAX && buflen > nreal {
        unsafe { __chk_fail() }
    }
    unsafe { getlogin_r(buf, buflen) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __ttyname_r_chk(
    fd: c_int,
    buf: *mut c_char,
    buflen: usize,
    nreal: usize,
) -> c_int {
    if nreal != usize::MAX && buflen > nreal {
        unsafe { __chk_fail() }
    }
    unsafe { crate::unistd_abi::ttyname_r(fd, buf, buflen) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __confstr_chk(
    name: c_int,
    buf: *mut c_char,
    len: usize,
    buflen: usize,
) -> usize {
    if buflen != usize::MAX && len > buflen {
        unsafe { __chk_fail() }
    }
    unsafe { crate::stdlib_abi::confstr(name, buf, len) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __getgroups_chk(size: c_int, list: *mut u32, listlen: usize) -> c_int {
    if size > 0
        && listlen != usize::MAX
        && (size as usize)
            .checked_mul(core::mem::size_of::<libc::gid_t>())
            .is_none_or(|bytes| bytes > listlen)
    {
        unsafe { __chk_fail() }
    }
    unsafe { crate::unistd_abi::getgroups(size, list.cast::<libc::gid_t>()) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __ptsname_r_chk(
    fd: c_int,
    buf: *mut c_char,
    buflen: usize,
    nreal: usize,
) -> c_int {
    if nreal != usize::MAX && buflen > nreal {
        unsafe { __chk_fail() }
    }
    unsafe { crate::unistd_abi::ptsname_r(fd, buf, buflen) }
}

// ── Wide string operations ─────────────────────────────────────────────────

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcscpy_chk(
    dest: *mut WcharT,
    src: *const WcharT,
    destlen: usize,
) -> *mut WcharT {
    // `destlen` counts WIDE CHARACTERS, not bytes: glibc's fortify headers pass
    // `__glibc_objsize (dst) / sizeof (wchar_t)`, so the size arrives already
    // divided. Scaling the request to bytes and comparing against it aborted at a
    // QUARTER of the real capacity. Probed fork-isolated on host glibc 2.42:
    // `n=100 destlen=256` runs, `n=300 destlen=256` aborts (bd-917hzv sibling).
    let max_units = (destlen != usize::MAX).then_some(destlen);
    let len = unsafe { checked_wide_len(src, max_units) };
    let copy_units = checked_wide_add(len, 1);
    if destlen != usize::MAX && copy_units > destlen {
        unsafe { __chk_fail() }
    }
    // The CHECK is in wide characters; the COPY is in bytes. Both are needed and
    // conflating them is what made this wrong.
    let copy_bytes = checked_wide_bytes(copy_units);
    unsafe { crate::string_abi::memcpy(dest.cast(), src.cast(), copy_bytes) };
    dest
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcsncpy_chk(
    dest: *mut WcharT,
    src: *const WcharT,
    n: usize,
    destlen: usize,
) -> *mut WcharT {
    // `destlen` counts WIDE CHARACTERS, not bytes: glibc's fortify headers pass
    // `__glibc_objsize (dst) / sizeof (wchar_t)`, so the size arrives already
    // divided. Scaling the request to bytes and comparing against it aborted at a
    // QUARTER of the real capacity. Probed fork-isolated on host glibc 2.42:
    // `n=100 destlen=256` runs, `n=300 destlen=256` aborts (bd-917hzv sibling).
    if destlen != usize::MAX && n > destlen {
        unsafe { __chk_fail() }
    }
    let mut write_n = n;
    if !crate::runtime_policy::strict_passthrough_active()
        && crate::runtime_policy::mode().heals_enabled()
        && let Some(rem_bytes) = crate::string_abi::known_remaining_for_write(
            dest as usize,
            n.saturating_mul(WCHAR_SIZE),
        )
    {
        let rem_units = wide_units_from_bytes(rem_bytes);
        if rem_units < write_n {
            frankenlibc_membrane::heal::global_healing_policy().record(
                "fortify",
                "__wcsncpy_chk",
                &frankenlibc_membrane::heal::HealingAction::ClampSize {
                    requested: write_n,
                    clamped: rem_units,
                },
                frankenlibc_membrane::heal::RepairLogContext::new(0, Some(dest as usize)),
            );
            write_n = rem_units;
        }
    }
    let mut i = 0;
    let src_units = known_remaining(src as usize).map(wide_units_from_bytes);
    while i < write_n {
        if src_units.is_some_and(|units| i >= units) {
            unsafe { __chk_fail() }
        }
        let ch = unsafe { *src.add(i) };
        if ch == 0 {
            break;
        }
        unsafe { *dest.add(i) = ch };
        i += 1;
    }
    while i < write_n {
        unsafe { *dest.add(i) = 0 };
        i += 1;
    }
    dest
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcscat_chk(
    dest: *mut WcharT,
    src: *const WcharT,
    destlen: usize,
) -> *mut WcharT {
    // `destlen` counts WIDE CHARACTERS (`__glibc_objsize (dst) / sizeof
    // (wchar_t)`), as for `__wcscpy_chk`. Converting it from bytes again
    // aborted at a quarter of the real capacity: `wcscat` of 30 characters
    // onto "ab" in a `wchar_t[100]` aborted where glibc runs.
    let dest_units = (destlen != usize::MAX).then_some(destlen);
    let dlen = unsafe { checked_wide_len(dest.cast_const(), dest_units) };
    let src_limit = dest_units.map(|units| units.saturating_sub(dlen));
    let slen = unsafe { checked_wide_len(src, src_limit) };
    let total_units = checked_wide_add(checked_wide_add(dlen, slen), 1);
    if destlen != usize::MAX && total_units > destlen {
        unsafe { __chk_fail() }
    }
    let copy_bytes = checked_wide_bytes(checked_wide_add(slen, 1));
    unsafe { crate::string_abi::memcpy(dest.add(dlen).cast(), src.cast(), copy_bytes) };
    dest
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcsncat_chk(
    dest: *mut WcharT,
    src: *const WcharT,
    n: usize,
    destlen: usize,
) -> *mut WcharT {
    // `destlen` counts wide characters; see `__wcscat_chk`.
    let dest_units = (destlen != usize::MAX).then_some(destlen);
    let dlen = unsafe { checked_wide_len(dest.cast_const(), dest_units) };
    let src_scan_units = if let Some(units) = dest_units {
        let used_units = checked_wide_add(dlen, 1);
        let Some(remaining_units) = units.checked_sub(used_units) else {
            unsafe { __chk_fail() }
        };
        n.min(checked_wide_add(remaining_units, 1))
    } else {
        n
    };
    let slen = unsafe { checked_wide_nlen(src, src_scan_units) };
    let total_units = checked_wide_add(checked_wide_add(dlen, slen), 1);
    if destlen != usize::MAX && total_units > destlen {
        unsafe { __chk_fail() }
    }
    let mut write_slen = slen;
    if !crate::runtime_policy::strict_passthrough_active()
        && crate::runtime_policy::mode().heals_enabled()
        && let Some(rem_bytes) = crate::string_abi::known_remaining_for_write(
            dest as usize,
            total_units.saturating_mul(WCHAR_SIZE),
        )
    {
        let rem_units = wide_units_from_bytes(rem_bytes);
        if rem_units < total_units {
            frankenlibc_membrane::heal::global_healing_policy().record(
                "fortify",
                "__wcsncat_chk",
                &frankenlibc_membrane::heal::HealingAction::ClampSize {
                    requested: total_units,
                    clamped: rem_units,
                },
                frankenlibc_membrane::heal::RepairLogContext::new(0, Some(dest as usize)),
            );
            if rem_units <= dlen {
                return dest;
            }
            write_slen = rem_units - dlen - 1;
        }
    }
    for i in 0..write_slen {
        unsafe { *dest.add(dlen + i) = *src.add(i) };
    }
    unsafe { *dest.add(dlen + write_slen) = 0 };
    dest
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wmemcpy_chk(
    dest: *mut WcharT,
    src: *const WcharT,
    n: usize,
    destlen: usize,
) -> *mut WcharT {
    // `destlen` counts WIDE CHARACTERS, not bytes: glibc's fortify headers pass
    // `__glibc_objsize (dst) / sizeof (wchar_t)`, so the size arrives already
    // divided. Scaling the request to bytes and comparing against it aborted at a
    // QUARTER of the real capacity. Probed fork-isolated on host glibc 2.42:
    // `n=100 destlen=256` runs, `n=300 destlen=256` aborts (bd-917hzv sibling).
    if destlen != usize::MAX && n > destlen {
        unsafe { __chk_fail() }
    }
    // The CHECK is in wide characters; the COPY below is in bytes.
    let bytes = checked_wide_bytes(n);
    unsafe { crate::string_abi::memcpy(dest.cast(), src.cast(), bytes) };
    dest
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wmemmove_chk(
    dest: *mut WcharT,
    src: *const WcharT,
    n: usize,
    destlen: usize,
) -> *mut WcharT {
    // `destlen` counts WIDE CHARACTERS, not bytes: glibc's fortify headers pass
    // `__glibc_objsize (dst) / sizeof (wchar_t)`, so the size arrives already
    // divided. Scaling the request to bytes and comparing against it aborted at a
    // QUARTER of the real capacity. Probed fork-isolated on host glibc 2.42:
    // `n=100 destlen=256` runs, `n=300 destlen=256` aborts (bd-917hzv sibling).
    if destlen != usize::MAX && n > destlen {
        unsafe { __chk_fail() }
    }
    // The CHECK is in wide characters; the COPY below is in bytes.
    let bytes = checked_wide_bytes(n);
    unsafe { crate::string_abi::memmove(dest.cast(), src.cast(), bytes) };
    dest
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wmemset_chk(
    dest: *mut WcharT,
    c: WcharT,
    n: usize,
    destlen: usize,
) -> *mut WcharT {
    // `destlen` counts WIDE CHARACTERS, not bytes: glibc's fortify headers pass
    // `__glibc_objsize (dst) / sizeof (wchar_t)`, so the size arrives already
    // divided. Scaling the request to bytes and comparing against it aborted at a
    // QUARTER of the real capacity. Probed fork-isolated on host glibc 2.42:
    // `n=100 destlen=256` runs, `n=300 destlen=256` aborts (bd-917hzv sibling).
    if destlen != usize::MAX && n > destlen {
        unsafe { __chk_fail() }
    }
    unsafe { crate::wchar_abi::wmemset(dest.cast::<u32>(), c as u32, n).cast::<WcharT>() }
}

// ── Wide printf ────────────────────────────────────────────────────────────

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __swprintf_chk(
    buf: *mut WcharT,
    maxlen: usize,
    flag: c_int,
    buflen: usize,
    fmt: *const WcharT,
    mut args: ...
) -> c_int {
    // `buflen` counts wide characters (`__glibc_objsize (s) / sizeof
    // (wchar_t)`); glibc aborts exactly when `maxlen > buflen`. Dividing by 4
    // again aborted every fortified `swprintf (buf, sizeof buf / sizeof *buf,
    // ...)` with a known-size buffer.
    if maxlen > buflen {
        unsafe { __chk_fail() }
    }
    unsafe { fortify_check_format_wide(flag, fmt) };
    let ap = &mut args as *mut _ as *mut c_void;
    unsafe { vswprintf(buf, maxlen, fmt, ap) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __vswprintf_chk(
    buf: *mut WcharT,
    maxlen: usize,
    flag: c_int,
    buflen: usize,
    fmt: *const WcharT,
    ap: *mut c_void,
) -> c_int {
    // `buflen` counts wide characters; see `__swprintf_chk`.
    if maxlen > buflen {
        unsafe { __chk_fail() }
    }
    unsafe { fortify_check_format_wide(flag, fmt) };
    unsafe { vswprintf(buf, maxlen, fmt, ap) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __wprintf_chk(
    flag: c_int,
    fmt: *const WcharT,
    mut args: ...
) -> c_int {
    unsafe { fortify_check_format_wide(flag, fmt) };
    let ap = &mut args as *mut _ as *mut c_void;
    unsafe { vwprintf_for_caller(fmt, ap, core::intrinsics::return_address() as usize) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __vwprintf_chk(
    flag: c_int,
    fmt: *const WcharT,
    ap: *mut c_void,
) -> c_int {
    unsafe { fortify_check_format_wide(flag, fmt) };
    unsafe { vwprintf_for_caller(fmt, ap, core::intrinsics::return_address() as usize) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __fwprintf_chk(
    stream: *mut c_void,
    flag: c_int,
    fmt: *const WcharT,
    mut args: ...
) -> c_int {
    unsafe { fortify_check_format_wide(flag, fmt) };
    let ap = &mut args as *mut _ as *mut c_void;
    unsafe { vfwprintf_for_caller(stream, fmt, ap, core::intrinsics::return_address() as usize) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __vfwprintf_chk(
    stream: *mut c_void,
    flag: c_int,
    fmt: *const WcharT,
    ap: *mut c_void,
) -> c_int {
    unsafe { fortify_check_format_wide(flag, fmt) };
    unsafe { vfwprintf_for_caller(stream, fmt, ap, core::intrinsics::return_address() as usize) }
}

// ── Wide fgets ─────────────────────────────────────────────────────────────

/// The measured `__fgetws*_chk` rule, shared by the locked and unlocked forms.
///
/// SEE THE PROBE MATRIX BEFORE CHANGING THIS. The previous rule was a STATIC
/// `n * 4 > buflen -> __chk_fail`, which aborts processes glibc runs happily:
/// `fgetws(buf, 1024, fp)` into a 4096-byte buffer is the ordinary idiom, and fl
/// killed it whenever `n * 4` crossed the size, regardless of what the file
/// actually contained (bd-917hzv).
///
/// Host glibc 2.42, fork-isolated, one row per (n, size, content):
///
/// ```text
///   content    n     size   glibc          content    n     size   glibc
///   short(12)  64      8    ABORT          long(300)  64      8    ABORT
///   short(12) 256    256    ok             long(300) 256    256    ok
///   short(12) 257    256    ok             long(300) 257    256    ABORT
///   short(12)  65    256    ok             long(300)  65    256    ok
///   short(12) 2000  4096    ok             long(300) 2000  4096    ok
///   short(12)  -1    256    NULL           short(12)   0    256    NULL
/// ```
///
/// NO STATIC RULE FITS. `257/256` aborts for long content and not for short, so
/// the comparison cannot be on `n` alone — which is exactly why the existing
/// `fortify_abi_test` case never discriminated. The rule that fits every row has
/// TWO conditions: `n > buflen` AND the content did not actually fit. glibc only
/// reaches its overflow check once the read fills the clamped buffer, so a short
/// line survives a large `n` and a long line does not.
///
/// Both `n` and `buflen` count WIDE CHARACTERS: the header passes
/// `__glibc_objsize (s) / sizeof (wchar_t)`, and glibc compares them directly.
///
/// # Safety
/// `buf` must be writable for `buflen` wide characters and `stream` a valid
/// `FILE*`.
unsafe fn fgetws_chk_common(
    buf: *mut WcharT,
    buflen: usize,
    n: c_int,
    stream: *mut c_void,
    caller: usize,
) -> *mut WcharT {
    // Negative or zero `n` returns NULL rather than aborting, and an unknown size
    // cannot bound anything.
    if n <= 0 || buflen == usize::MAX {
        // SAFETY: caller's contract.
        return unsafe { fgetws_unlocked_for_caller(buf, n, stream, caller) };
    }

    // Match glibc 2.42: `buflen == 0` returns NULL without reading or aborting.
    if buflen == 0 || buf.is_null() {
        return core::ptr::null_mut();
    }

    // Inside glibc's static bound: pass through untouched.
    if (n as usize) <= buflen {
        // SAFETY: caller's contract.
        return unsafe { fgetws_unlocked_for_caller(buf, n, stream, caller) };
    }

    // `buflen == 1` has room only for the wide NUL terminator while `n >= 2`
    // wants at least one character: empty stream returns NULL (setting EOF),
    // any available wide character would overflow `buf` and aborts.
    if buflen == 1 {
        let next = unsafe { crate::wchar_abi::fgetwc_unlocked_for_caller(stream, caller) };
        if next == u32::MAX {
            return core::ptr::null_mut();
        }
        unsafe { __chk_fail() }
    }

    // `n` exceeds the buffer, so bound the read to what the buffer holds,
    // INCLUDING the terminator `fgetws` always writes. No overflow is possible
    // past this point whatever the content is. `buflen` counts wide characters
    // (`__glibc_objsize (s) / sizeof (wchar_t)`): dividing it again bounded
    // the read at a quarter of the buffer, so `fgetws (buf[64], 100, fp)`
    // aborted on a 30-character line glibc reads (it aborts from 63).
    let clamped = buflen.min(n as usize) as c_int;
    let clamped_usize = clamped as usize;
    let clamped_bytes = clamped_usize.saturating_mul(WCHAR_SIZE);
    let can_use_sentinel = crate::runtime_policy::strict_passthrough_active()
        || !crate::runtime_policy::mode().heals_enabled()
        || crate::string_abi::known_remaining_for_write(buf as usize, clamped_bytes)
            .is_none_or(|rem| rem >= clamped_bytes);
    if !can_use_sentinel {
        // SAFETY: hardened `fgetws_unlocked_for_caller` clamps to the tracked allocation.
        return unsafe { fgetws_unlocked_for_caller(buf, clamped, stream, caller) };
    }
    let last_slot = unsafe { buf.add(clamped_usize - 1) };
    let mut sentinel = SentinelRestore {
        slot: last_slot,
        saved: unsafe { last_slot.cast::<core::mem::MaybeUninit<WcharT>>().read() },
        armed: true,
    };
    unsafe { *last_slot = 1 };
    // SAFETY: `clamped` is at most the buffer's wide-character capacity.
    let result = unsafe { fgetws_unlocked_for_caller(buf, clamped, stream, caller) };
    if result.is_null() {
        return result;
    }

    // Truncation means `fgetws` wrote the wide NUL terminator into `last_slot`
    // (reading `clamped - 1` wide characters), even if embedded NULs appeared
    // earlier in the line.
    let filled_to_capacity = unsafe { *last_slot } == 0;
    if !filled_to_capacity {
        return result;
    }
    sentinel.armed = false;
    // SAFETY: `clamped_usize >= 2` (since `buflen == 0` and `buflen == 1` returned above).
    let ended_with_newline = unsafe { *buf.add(clamped_usize - 2) } == b'\n' as WcharT;
    if !ended_with_newline {
        let next = unsafe { crate::wchar_abi::fgetwc_unlocked_for_caller(stream, caller) };
        if next != u32::MAX {
            unsafe { __chk_fail() }
        }
        if unsafe { crate::stdio_abi::ferror_unlocked(stream) } != 0
            && unsafe { crate::stdio_abi::feof_unlocked(stream) } == 0
        {
            return core::ptr::null_mut();
        }
    }
    result
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __fgetws_chk(
    buf: *mut WcharT,
    buflen: usize,
    n: c_int,
    stream: *mut c_void,
) -> *mut WcharT {
    let _lock = unsafe { crate::stdio_abi::StdioLockGuard::acquire(stream) };
    // SAFETY: delegates to the shared rule; `fgetws` is fl's own wide reader.
    unsafe {
        fgetws_chk_common(
            buf,
            buflen,
            n,
            stream,
            core::intrinsics::return_address() as usize,
        )
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __fgetws_unlocked_chk(
    buf: *mut WcharT,
    buflen: usize,
    n: c_int,
    stream: *mut c_void,
) -> *mut WcharT {
    // SAFETY: delegates to the shared rule; `fgetws` is fl's own wide reader.
    unsafe {
        fgetws_chk_common(
            buf,
            buflen,
            n,
            stream,
            core::intrinsics::return_address() as usize,
        )
    }
}

// ── Multibyte conversion ───────────────────────────────────────────────────

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __mbstowcs_chk(
    dest: *mut WcharT,
    src: *const c_char,
    n: usize,
    destlen: usize,
) -> usize {
    // `destlen` counts WIDE CHARACTERS, not bytes: glibc's fortify headers pass
    // `__glibc_objsize (dst) / sizeof (wchar_t)`, so the size arrives already
    // divided. Scaling the request to bytes and comparing against it aborted at a
    // QUARTER of the real capacity. Probed fork-isolated on host glibc 2.42:
    // `n=100 destlen=256` runs, `n=300 destlen=256` aborts (bd-917hzv sibling).
    if destlen != usize::MAX && n > destlen {
        unsafe { __chk_fail() }
    }
    // fl declares `mbstowcs` as `(*mut u32, *const u8)` while this wrapper uses
    // `(*mut WcharT, *const c_char)`. Layout-identical on every target fl builds
    // for — wchar_t is 32-bit and c_char 8-bit — but the SIGNEDNESS differs, so
    // the cast is explicit. The link-time extern hid this mismatch entirely;
    // importing surfaced it as a compile error, which is the behaviour wanted.
    unsafe { mbstowcs(dest.cast::<u32>(), src.cast::<u8>(), n) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcstombs_chk(
    dest: *mut c_char,
    src: *const WcharT,
    n: usize,
    destlen: usize,
) -> usize {
    if destlen != usize::MAX && n > destlen {
        unsafe { __chk_fail() }
    }
    // Same signedness-only mismatch as `__mbstowcs_chk` above.
    unsafe { wcstombs(dest.cast::<u8>(), src.cast::<u32>(), n) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __mbsrtowcs_chk(
    dest: *mut WcharT,
    src: *mut *const c_char,
    n: usize,
    ps: *mut c_void,
    destlen: usize,
) -> usize {
    // `destlen` counts WIDE CHARACTERS, not bytes: glibc's fortify headers pass
    // `__glibc_objsize (dst) / sizeof (wchar_t)`, so the size arrives already
    // divided. Scaling the request to bytes and comparing against it aborted at a
    // QUARTER of the real capacity. Probed fork-isolated on host glibc 2.42:
    // `n=100 destlen=256` runs, `n=300 destlen=256` aborts (bd-917hzv sibling).
    if destlen != usize::MAX && n > destlen {
        unsafe { __chk_fail() }
    }
    unsafe { mbsrtowcs(dest, src, n, ps) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcsrtombs_chk(
    dest: *mut c_char,
    src: *mut *const WcharT,
    n: usize,
    ps: *mut c_void,
    destlen: usize,
) -> usize {
    if destlen != usize::MAX && n > destlen {
        unsafe { __chk_fail() }
    }
    unsafe { wcsrtombs(dest, src, n, ps) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __mbsnrtowcs_chk(
    dest: *mut WcharT,
    src: *mut *const c_char,
    nms: usize,
    n: usize,
    ps: *mut c_void,
    destlen: usize,
) -> usize {
    // `destlen` counts WIDE CHARACTERS, not bytes: glibc's fortify headers pass
    // `__glibc_objsize (dst) / sizeof (wchar_t)`, so the size arrives already
    // divided. Scaling the request to bytes and comparing against it aborted at a
    // QUARTER of the real capacity. Probed fork-isolated on host glibc 2.42:
    // `n=100 destlen=256` runs, `n=300 destlen=256` aborts (bd-917hzv sibling).
    if destlen != usize::MAX && n > destlen {
        unsafe { __chk_fail() }
    }
    unsafe { mbsnrtowcs(dest, src, nms, n, ps) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcsnrtombs_chk(
    dest: *mut c_char,
    src: *mut *const WcharT,
    nwc: usize,
    n: usize,
    ps: *mut c_void,
    destlen: usize,
) -> usize {
    if destlen != usize::MAX && n > destlen {
        unsafe { __chk_fail() }
    }
    unsafe { wcsnrtombs(dest, src, nwc, n, ps) }
}

/// glibc compares `buflen` against **MB_CUR_MAX**, not MB_LEN_MAX.
///
/// The two are easy to confuse because the FORTIFY header macro decides whether
/// to route the call here at all by comparing the object size against
/// MB_LEN_MAX (16). The RUNTIME check inside `__wctomb_chk` is the other
/// constant — the locale's current maximum — and using 16 there rejects buffers
/// glibc accepts. Probed against the live host, calling its `__wctomb_chk`
/// directly:
///
/// ```text
///   C locale       (MB_CUR_MAX=1): buflen 1, 5, 6, 15, 16 -> all return, none abort
///   C.UTF-8        (MB_CUR_MAX=6): buflen 1, 5 abort; 6, 15, 16 return
///   en_US.UTF-8    (MB_CUR_MAX=6): same as C.UTF-8
/// ```
///
/// fl used `buflen < 16` and so aborted for every buflen in 1..=15 regardless
/// of locale — killing correct programs, which is the damaging direction for a
/// fortify check. bd-ddr8kv.
///
/// The bootstrap locale and conversion family are UTF-8, so the runtime
/// maximum is the codec's six-byte bound.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wctomb_chk(s: *mut c_char, wchar: WcharT, buflen: usize) -> c_int {
    let mb_cur_max = unsafe { crate::glibc_internal_abi::__ctype_get_mb_cur_max() } as usize;
    if !s.is_null() && buflen != usize::MAX && buflen < mb_cur_max {
        unsafe { __chk_fail() }
    }
    // fl's `wctomb` takes the wide character as `u32` while this wrapper carries
    // it as `WcharT` (i32) — the same signedness-only mismatch as `mbstowcs`, and
    // again surfaced by importing rather than hidden by a link-time declaration.
    unsafe { wctomb(s.cast::<u8>(), wchar as u32) }
}

// ── longjmp ────────────────────────────────────────────────────────────────

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __longjmp_chk(env: *mut c_void, val: c_int) -> ! {
    if env.is_null() {
        unsafe {
            let mut unblock_set = core::mem::zeroed::<libc::sigset_t>();
            let _ = crate::signal_abi::sigemptyset(&mut unblock_set);
            let _ = crate::signal_abi::sigaddset(&mut unblock_set, libc::SIGSEGV);
            let _ = raw_syscall::sys_rt_sigprocmask(
                libc::SIG_UNBLOCK,
                &unblock_set as *const libc::sigset_t as *const u8,
                std::ptr::null_mut(),
                core::mem::size_of::<libc::c_ulong>(),
            );

            let mut act = core::mem::zeroed::<libc::sigaction>();
            act.sa_sigaction = libc::SIG_DFL as libc::sighandler_t;
            let _ = raw_syscall::sys_rt_sigaction(
                libc::SIGSEGV,
                &act as *const libc::sigaction as *const u8,
                std::ptr::null_mut(),
                core::mem::size_of::<libc::c_ulong>(),
            );

            let pid = raw_syscall::sys_getpid();
            let tid = raw_syscall::sys_gettid();
            let _ = raw_syscall::sys_tgkill(pid, tid, libc::SIGSEGV);
            raw_syscall::sys_exit_group(128 + libc::SIGSEGV)
        }
    }
    #[cfg(all(
        not(debug_assertions),
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    if unsafe { longjmp_target_is_uninitialized_frame(env) } {
        unsafe { __fortify_fail(c"longjmp causes uninitialized stack frame".as_ptr()) }
    }
    #[cfg(any(debug_assertions, target_arch = "x86_64", target_arch = "aarch64"))]
    {
        unsafe { crate::setjmp_abi::longjmp(env, val) }
    }
    #[cfg(all(
        not(debug_assertions),
        not(any(target_arch = "x86_64", target_arch = "aarch64"))
    ))]
    {
        unsafe { longjmp(env, val) }
    }
}

/// glibc's `__longjmp_chk` stack-direction rule: a jump may only unwind toward
/// older frames (a higher stack address). Jumping below the current stack
/// pointer is allowed only when running on the alternate signal stack and the
/// target lies outside it (leaving a signal handler for the interrupted stack).
/// If `sigaltstack` cannot be queried the check is skipped, as glibc does.
#[cfg(all(not(debug_assertions), target_arch = "x86_64"))]
unsafe fn longjmp_target_is_uninitialized_frame(env: *mut c_void) -> bool {
    // SAFETY: the caller passes a jmp_buf filled by our `__sigsetjmp`; word 6
    // holds the saved rsp mangled with the TCB pointer guard at %fs:0x30
    // (`rol(value ^ guard, 17)`), so demangle with the inverse.
    let target_sp = unsafe {
        let mangled = *env.cast::<u64>().add(6);
        let guard: u64;
        core::arch::asm!("mov {}, qword ptr fs:[0x30]", out(reg) guard, options(nostack, readonly));
        mangled.rotate_right(0x11) ^ guard
    };
    let current_sp: u64;
    // SAFETY: reading rsp has no side effects.
    unsafe { core::arch::asm!("mov {}, rsp", out(reg) current_sp, options(nomem, nostack)) };
    // SAFETY: the stack-direction rule only reads the alternate-stack state.
    unsafe { stack_direction_is_uninitialized_frame(target_sp, current_sp) }
}

#[cfg(all(not(debug_assertions), target_arch = "aarch64"))]
unsafe fn longjmp_target_is_uninitialized_frame(env: *mut c_void) -> bool {
    // FrankenLibC's own AT_RANDOM-seeded pointer guard; our aarch64 `__sigsetjmp`
    // mangles sp with `eor` against this same word.
    let guard = crate::unistd_abi::__frankenlibc_pointer_guard
        .load(std::sync::atomic::Ordering::Relaxed) as u64;
    // SAFETY: the caller passes a jmp_buf filled by our `__sigsetjmp`; word 13
    // (byte 104, glibc AArch64 `__jmpbuf[13]`) holds the saved sp mangled with
    // `eor __frankenlibc_pointer_guard`.
    let target_sp = unsafe {
        let mangled = *env.cast::<u64>().add(13);
        mangled ^ guard
    };
    let current_sp: u64;
    // SAFETY: reading sp has no side effects.
    unsafe { core::arch::asm!("mov {}, sp", out(reg) current_sp, options(nomem, nostack)) };
    // SAFETY: the stack-direction rule only reads the alternate-stack state.
    unsafe { stack_direction_is_uninitialized_frame(target_sp, current_sp) }
}

/// Shared tail of glibc's `__longjmp_chk` stack-direction rule, parameterized by
/// the demangled target stack pointer and the caller's current stack pointer.
/// A jump toward a higher address is always allowed; a jump toward a lower
/// address is rejected unless the caller is on the alternate signal stack and
/// the target lies outside it. If `sigaltstack` cannot be queried the check is
/// skipped, exactly as glibc does.
#[cfg(all(
    not(debug_assertions),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
unsafe fn stack_direction_is_uninitialized_frame(target_sp: u64, current_sp: u64) -> bool {
    if target_sp >= current_sp {
        return false;
    }
    let mut ss = core::mem::MaybeUninit::<libc::stack_t>::zeroed();
    // SAFETY: querying the current alternate stack into a local stack_t.
    if unsafe { raw_syscall::sys_sigaltstack(std::ptr::null(), ss.as_mut_ptr().cast()) }.is_err() {
        return false;
    }
    // SAFETY: the kernel filled `ss` on success.
    let ss = unsafe { ss.assume_init() };
    if ss.ss_flags & libc::SS_ONSTACK == 0 {
        return true;
    }
    let top = (ss.ss_sp as u64).wrapping_add(ss.ss_size as u64);
    top.wrapping_sub(target_sp) < ss.ss_size as u64
}

// ── poll ───────────────────────────────────────────────────────────────────

fn checked_pollfd_bytes(nfds: NfdsT) -> usize {
    let Some(bytes) = (nfds as usize).checked_mul(core::mem::size_of::<libc::pollfd>()) else {
        unsafe { __chk_fail() }
    };
    bytes
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __poll_chk(
    fds: *mut c_void,
    nfds: NfdsT,
    timeout: c_int,
    fdslen: usize,
) -> c_int {
    if checked_pollfd_bytes(nfds) > fdslen {
        unsafe { __chk_fail() }
    }
    unsafe { crate::poll_abi::poll_cp(fds.cast(), nfds, timeout) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __ppoll_chk(
    fds: *mut c_void,
    nfds: NfdsT,
    timeout: *const libc::timespec,
    sigmask: *const c_void,
    fdslen: usize,
) -> c_int {
    if checked_pollfd_bytes(nfds) > fdslen {
        unsafe { __chk_fail() }
    }
    unsafe { crate::poll_abi::ppoll_cp(fds.cast(), nfds, timeout, sigmask.cast()) }
}

// ── FD_SET check ───────────────────────────────────────────────────────────

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __fdelt_chk(d: c_long) -> c_long {
    if !(0..libc::FD_SETSIZE as c_long).contains(&d) {
        unsafe { __chk_fail() }
    }
    d / (8 * std::mem::size_of::<c_long>() as c_long)
}

// ── syslog ─────────────────────────────────────────────────────────────────

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __syslog_chk(
    priority: c_int,
    flag: c_int,
    fmt: *const c_char,
    mut args: ...
) {
    unsafe { fortify_check_format_narrow(flag, fmt) };
    let ap = &mut args as *mut _ as *mut c_void;
    unsafe { vsyslog(priority, fmt, ap) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __vsyslog_chk(
    priority: c_int,
    flag: c_int,
    fmt: *const c_char,
    ap: *mut c_void,
) {
    unsafe { fortify_check_format_narrow(flag, fmt) };
    unsafe { vsyslog(priority, fmt, ap) }
}

// ── open _2 variants ───────────────────────────────────────────────────────
// After the mode check these are open/openat, cancellation points included
// (opening a FIFO blocks until the other end opens it).

fn open_flags_need_mode(oflag: c_int) -> bool {
    (oflag & libc::O_CREAT) != 0 || (oflag & libc::O_TMPFILE) == libc::O_TMPFILE
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __open_2(path: *const c_char, oflag: c_int) -> c_int {
    // _2 variants: O_CREAT not set, so mode=0 is ignored
    if open_flags_need_mode(oflag) {
        unsafe { __chk_fail() }
    }
    unsafe { crate::unistd_abi::open_cp(path, oflag, 0) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __open64_2(path: *const c_char, oflag: c_int) -> c_int {
    if open_flags_need_mode(oflag) {
        unsafe { __chk_fail() }
    }
    unsafe { crate::unistd_abi::open_cp(path, oflag | libc::O_LARGEFILE, 0) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __openat_2(
    dirfd: c_int,
    path: *const c_char,
    oflag: c_int,
) -> c_int {
    if open_flags_need_mode(oflag) {
        unsafe { __chk_fail() }
    }
    unsafe { crate::unistd_abi::openat_cp(dirfd, path, oflag, 0) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __openat64_2(
    dirfd: c_int,
    path: *const c_char,
    oflag: c_int,
) -> c_int {
    if open_flags_need_mode(oflag) {
        unsafe { __chk_fail() }
    }
    unsafe { crate::unistd_abi::openat_cp(dirfd, path, oflag | libc::O_LARGEFILE, 0) }
}
