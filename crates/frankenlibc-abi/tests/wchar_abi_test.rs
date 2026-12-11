#![cfg(target_os = "linux")]

//! Integration tests for `<wchar.h>` ABI entrypoints.

use std::ffi::{CStr, c_char, c_int, c_void};
use std::sync::{Mutex, MutexGuard};

use frankenlibc_abi::glibc_internal_abi::fwide;
use frankenlibc_abi::io_internal_abi::verify_native_file;
use frankenlibc_abi::malloc_abi::{free, malloc};
use frankenlibc_abi::stdlib_abi::{basename, dirname, realpath};
use frankenlibc_abi::wchar_abi::*;

/// Acquire poison-tolerantly, so a failing assertion reports as one failure instead of
/// poisoning this guard and taking every later test with it (bd-9ri7g1).
static STDIO_GLOBAL_STREAM_LOCK: Mutex<()> = Mutex::new(());

fn run_native_wchar_test_in_child(name: &str) -> bool {
    const CHILD: &str = "FRANKENLIBC_NATIVE_WCHAR_CHILD";
    if std::env::var_os(CHILD).is_some() {
        return false;
    }
    // Native admission permanently disables shared compiler-TLS caches. Keep
    // every regression's first-clone transition out of other test processes.
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture", "--test-threads=1"])
        .env(CHILD, "1")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("start native wchar child");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut timed_out = false;
    while child.try_wait().unwrap().is_none() {
        if std::time::Instant::now() >= deadline {
            timed_out = true;
            let _ = child.kill();
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !timed_out && output.status.success() && stdout.contains("1 passed;"),
        "native wchar child timeout={timed_out} status={}\n{stdout}\n{stderr}",
        output.status
    );
    true
}

fn run_native_wchar_worker(
    worker: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    argument: *mut c_void,
) -> usize {
    struct RestoreBackend(bool);
    impl Drop for RestoreBackend {
        fn drop(&mut self) {
            frankenlibc_abi::pthread_abi::pthread_threading_restore_for_tests(self.0);
        }
    }
    let _restore = RestoreBackend(
        frankenlibc_abi::pthread_abi::pthread_threading_swap_force_native_for_tests(),
    );
    let mut thread = 0;
    // SAFETY: the caller keeps all callback arguments alive through join.
    assert_eq!(
        unsafe {
            frankenlibc_abi::pthread_abi::pthread_create(
                &mut thread,
                std::ptr::null(),
                Some(worker),
                argument,
            )
        },
        0
    );
    let mut result = std::ptr::null_mut();
    // SAFETY: this is the live joinable native thread returned above.
    assert_eq!(
        unsafe { frankenlibc_abi::pthread_abi::pthread_join(thread, &mut result) },
        0
    );
    result as usize
}

#[test]
#[cfg(debug_assertions)]
fn wchar_native_tls_formatting_avoids_the_creators_borrowed_pool() {
    if run_native_wchar_test_in_child(
        "wchar_native_tls_formatting_avoids_the_creators_borrowed_pool",
    ) {
        return;
    }
    unsafe extern "C" fn format(_: *mut c_void) -> *mut c_void {
        let long = [b'[' as i32, b'%' as i32, b'd' as i32, b']' as i32, 0];
        let short = [b'%' as i32, b'd' as i32, 0];
        let mut out = [0_i32; 16];
        // SAFETY: terminated wide formats, matching promoted arguments, and a
        // writable output buffer. Report scalar failures without unwinding.
        unsafe {
            if swprintf(out.as_mut_ptr(), out.len(), long.as_ptr(), 42 as c_int) != 4
                || out[..5] != [b'[' as i32, b'4' as i32, b'2' as i32, b']' as i32, 0]
            {
                return std::ptr::dangling_mut::<c_void>();
            }
            if swprintf(out.as_mut_ptr(), out.len(), short.as_ptr(), 7 as c_int) != 1
                || out[..2] != [b'7' as i32, 0]
            {
                return 2usize as *mut c_void;
            }
        }
        std::ptr::null_mut()
    }
    let result = with_wchar_format_pool_borrow_for_tests(|| {
        run_native_wchar_worker(format, std::ptr::null_mut())
    });
    assert_eq!(result, 0);
}

#[test]
fn wchar_native_tls_preserves_the_creators_returned_wide_line() {
    if run_native_wchar_test_in_child("wchar_native_tls_preserves_the_creators_returned_wide_line")
    {
        return;
    }
    unsafe extern "C" fn read_line(stream: *mut c_void) -> *mut c_void {
        let mut length = 0;
        // SAFETY: the creator keeps this independent FILE alive until join.
        let line = unsafe { fgetwln(stream, &mut length) };
        if line.is_null() || length != 6 {
            return std::ptr::dangling_mut::<c_void>();
        }
        let expected = [
            b'c' as i32,
            b'h' as i32,
            b'i' as i32,
            b'l' as i32,
            b'd' as i32,
            10,
        ];
        // SAFETY: the returned buffer has exactly length readable wide chars.
        if unsafe { std::slice::from_raw_parts(line, length) } != expected.as_slice() {
            return 2usize as *mut c_void;
        }
        std::ptr::null_mut()
    }
    let creator_line = wstr(b"creator-wide\n");
    let child_line = wstr(b"child\n");
    // SAFETY: both FILEs and terminated wide strings outlive native execution.
    unsafe {
        let creator = frankenlibc_abi::stdio_abi::tmpfile();
        let child = frankenlibc_abi::stdio_abi::tmpfile();
        assert!(!creator.is_null() && !child.is_null());
        assert!(verify_native_file(creator).is_some());
        assert!(verify_native_file(child).is_some());
        assert_eq!(fputws(creator_line.as_ptr().cast(), creator), 0);
        assert_eq!(fputws(child_line.as_ptr().cast(), child), 0);
        assert_eq!(
            frankenlibc_abi::stdio_abi::fseek(creator, 0, libc::SEEK_SET),
            0
        );
        assert_eq!(
            frankenlibc_abi::stdio_abi::fseek(child, 0, libc::SEEK_SET),
            0
        );
        let mut length = 0;
        let retained = fgetwln(creator, &mut length);
        assert!(!retained.is_null());
        assert_eq!(length, creator_line.len() - 1);

        assert_eq!(run_native_wchar_worker(read_line, child), 0);
        assert_eq!(
            std::slice::from_raw_parts(retained.cast::<u32>(), length),
            &creator_line[..creator_line.len() - 1]
        );
        assert_eq!(
            frankenlibc_abi::stdio_abi::fseek(creator, 0, libc::SEEK_SET),
            0
        );
        let next = fgetwln(creator, &mut length);
        assert!(!next.is_null());
        assert_eq!(
            std::slice::from_raw_parts(next.cast::<u32>(), length),
            &creator_line[..creator_line.len() - 1]
        );
        assert_eq!(frankenlibc_abi::stdio_abi::fclose(creator), 0);
        assert_eq!(frankenlibc_abi::stdio_abi::fclose(child), 0);
    }
}

#[test]
fn wchar_native_tls_keeps_pending_utf8_and_utf16_state_per_thread() {
    if run_native_wchar_test_in_child(
        "wchar_native_tls_keeps_pending_utf8_and_utf16_state_per_thread",
    ) {
        return;
    }
    unsafe extern "C" fn convert(_: *mut c_void) -> *mut c_void {
        let mut wide: libc::wchar_t = 0;
        let mut unit = 0_u16;
        let mut bytes = [0_u8; 4];
        let mut failures = 0usize;
        // SAFETY: all input/output arrays are live; null ps deliberately tests
        // the three separate implicit conversion states, without assertions.
        unsafe {
            if mbrtowc(&mut wide, c"A".as_ptr(), 1, std::ptr::null_mut()) != 1
                || wide != b'A' as i32
            {
                failures |= 1;
            }
            if mbrtoc16(&mut unit, c"B".as_ptr(), 1, std::ptr::null_mut()) != 1
                || unit != b'B' as u16
            {
                failures |= 2;
            }
            if c16rtomb(bytes.as_mut_ptr().cast(), b'C' as u16, std::ptr::null_mut()) != 1
                || bytes[0] != b'C'
            {
                failures |= 4;
            }
            if mbrtowc(
                &mut wide,
                [0xe2_u8].as_ptr().cast(),
                1,
                std::ptr::null_mut(),
            ) != usize::MAX - 1
                || mbrtowc(
                    &mut wide,
                    [0x82_u8, 0xac].as_ptr().cast(),
                    2,
                    std::ptr::null_mut(),
                ) != 2
                || wide != 0x20ac
            {
                failures |= 8;
            }
        }
        failures as *mut c_void
    }
    // Use a global UTF-8 locale in this isolated process. This regression does
    // not rely on the separately unfinished native uselocale implementation.
    // SAFETY: all input arrays are live for their calls and the local output
    // objects have the complete wchar/char16/four-byte extents required below.
    unsafe {
        assert!(
            !frankenlibc_abi::locale_abi::setlocale(libc::LC_CTYPE, c"C.UTF-8".as_ptr()).is_null()
        );
        let mut wide: libc::wchar_t = 0;
        let mut unit = 0_u16;
        let mut bytes = [0_u8; 4];
        assert_eq!(
            mbrtowc(
                &mut wide,
                [0xe2_u8].as_ptr().cast(),
                1,
                std::ptr::null_mut()
            ),
            usize::MAX - 1
        );
        assert_eq!(
            mbrtoc16(
                &mut unit,
                [0xf0_u8, 0x9f, 0x98, 0x80].as_ptr().cast(),
                4,
                std::ptr::null_mut(),
            ),
            4
        );
        assert_eq!(unit, 0xd83d);
        assert_eq!(
            c16rtomb(bytes.as_mut_ptr().cast(), 0xd83d, std::ptr::null_mut()),
            0
        );

        assert_eq!(run_native_wchar_worker(convert, std::ptr::null_mut()), 0);
        assert_eq!(
            mbrtowc(
                &mut wide,
                [0x82_u8, 0xac].as_ptr().cast(),
                2,
                std::ptr::null_mut(),
            ),
            2
        );
        assert_eq!(wide, 0x20ac);
        assert_eq!(
            mbrtoc16(&mut unit, c"".as_ptr(), 0, std::ptr::null_mut()),
            usize::MAX - 2
        );
        assert_eq!(unit, 0xde00);
        assert_eq!(
            c16rtomb(bytes.as_mut_ptr().cast(), 0xde00, std::ptr::null_mut()),
            4
        );
        assert_eq!(bytes, [0xf0, 0x9f, 0x98, 0x80]);
    }
}

#[test]
fn swprintf_unknown_conversions_keep_following_arguments_and_count() {
    let fmt: Vec<libc::wchar_t> = "%*.*lQ:%d:%s:%.1f%n\0".chars().map(|c| c as i32).collect();
    let mut buf = [0x5a_i32; 64];
    let mut count = -77_i32;
    // SAFETY: format and string are terminated, operand types match, and
    // both the wchar buffer and count pointer are live writable objects.
    let written = unsafe {
        swprintf(
            buf.as_mut_ptr(),
            buf.len(),
            fmt.as_ptr(),
            7_i32,
            3_i32,
            701_i32,
            c"tail".as_ptr(),
            1.5_f64,
            &mut count,
        )
    };
    assert_eq!(written, 18);
    assert_eq!(count, 18);
    let expected: Vec<i32> = "%7.3Q:701:tail:1.5\0".chars().map(|c| c as i32).collect();
    assert_eq!(&buf[..expected.len()], expected);
    assert!(buf[expected.len()..].iter().all(|&v| v == 0x5a));
}

#[test]
fn swprintf_unknown_conversions_truncation_reports_e2big() {
    let fmt: Vec<libc::wchar_t> = "%*qQ:%d\0".chars().map(|c| c as i32).collect();
    let mut buf = [0x5a_i32; 8];
    // SAFETY: format and promoted arguments agree, capacities fit the live
    // buffer, and errno points to this thread's writable slot.
    unsafe {
        *frankenlibc_abi::errno_abi::__errno_location() = 0;
        assert_eq!(
            swprintf(buf.as_mut_ptr(), 2, fmt.as_ptr(), 7_i32, 701_i32),
            -1
        );
        assert_eq!(*frankenlibc_abi::errno_abi::__errno_location(), libc::E2BIG);
        assert_eq!(buf, [b'%' as i32, 0, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a]);
        *frankenlibc_abi::errno_abi::__errno_location() = 91;
        assert_eq!(
            swprintf(buf.as_mut_ptr(), 0, fmt.as_ptr(), 7_i32, 701_i32),
            -1
        );
        assert_eq!(*frankenlibc_abi::errno_abi::__errno_location(), 91);
    }
}

#[test]
fn swprintf_unknown_conversions_and_errno_message_consume_no_value() {
    let fmt: Vec<libc::wchar_t> = "%m:%d:%s\0".chars().map(|c| c as i32).collect();
    let mut buf = [0_i32; 64];
    // SAFETY: errno is this thread's slot; the terminated format/string and
    // promoted integer agree with the caller's writable wchar buffer.
    let written = unsafe {
        *frankenlibc_abi::errno_abi::__errno_location() = libc::EINVAL;
        swprintf(
            buf.as_mut_ptr(),
            buf.len(),
            fmt.as_ptr(),
            701_i32,
            c"tail".as_ptr(),
        )
    };
    let expected: Vec<i32> = "Invalid argument:701:tail\0"
        .chars()
        .map(|c| c as i32)
        .collect();
    assert_eq!(written as usize, expected.len() - 1);
    assert_eq!(&buf[..expected.len()], expected);
}

struct StdioGlobalStreamGuard {
    _guard: MutexGuard<'static, ()>,
    old_stdin: *mut c_void,
    old_stdout: *mut c_void,
}

impl StdioGlobalStreamGuard {
    unsafe fn install(new_stdin: *mut c_void, new_stdout: *mut c_void) -> Self {
        let guard = STDIO_GLOBAL_STREAM_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let old_stdin = unsafe { frankenlibc_abi::stdio_abi::stdin };
        let old_stdout = unsafe { frankenlibc_abi::stdio_abi::stdout };
        unsafe {
            frankenlibc_abi::stdio_abi::stdin = new_stdin;
            frankenlibc_abi::stdio_abi::stdout = new_stdout;
        }
        Self {
            _guard: guard,
            old_stdin,
            old_stdout,
        }
    }
}

impl Drop for StdioGlobalStreamGuard {
    fn drop(&mut self) {
        unsafe {
            frankenlibc_abi::stdio_abi::stdin = self.old_stdin;
            frankenlibc_abi::stdio_abi::stdout = self.old_stdout;
        }
    }
}

fn errno_value() -> i32 {
    unsafe { *frankenlibc_abi::errno_abi::__errno_location() }
}

fn set_errno(value: i32) {
    unsafe {
        *frankenlibc_abi::errno_abi::__errno_location() = value;
    }
}

/// Helper: build a NUL-terminated wide string from ASCII bytes.
fn wstr(s: &[u8]) -> Vec<u32> {
    let mut v: Vec<u32> = s.iter().map(|&b| b as u32).collect();
    v.push(0);
    v
}

unsafe fn malloc_unterminated_wide(wchars: &[u32]) -> *mut u32 {
    let ptr = unsafe { malloc(std::mem::size_of_val(wchars)) }.cast::<u32>();
    assert!(!ptr.is_null());
    unsafe { std::ptr::copy_nonoverlapping(wchars.as_ptr(), ptr, wchars.len()) };
    ptr
}

// ── wcslen ──────────────────────────────────────────────────────────────────

#[test]
fn wcslen_counts_to_nul() {
    let s = wstr(b"hello");
    assert_eq!(unsafe { wcslen(s.as_ptr()) }, 5);
}

#[test]
fn wcslen_empty_string() {
    let s = wstr(b"");
    assert_eq!(unsafe { wcslen(s.as_ptr()) }, 0);
}

#[test]
fn wcslen_bounds_tracked_unterminated_input() {
    unsafe {
        let src = malloc_unterminated_wide(&[b'A' as u32, b'B' as u32, b'C' as u32]);

        assert_eq!(wcslen(src), 3);

        free(src.cast());
    }
}

// ── wcscpy / wcsncpy ───────────────────────────────────────────────────────

#[test]
fn wcscpy_copies_full_string() {
    let src = wstr(b"abc");
    let mut dst = [0u32; 8];
    let ret = unsafe { wcscpy(dst.as_mut_ptr(), src.as_ptr()) };
    assert_eq!(ret, dst.as_mut_ptr());
    assert_eq!(dst[0], b'a' as u32);
    assert_eq!(dst[1], b'b' as u32);
    assert_eq!(dst[2], b'c' as u32);
    assert_eq!(dst[3], 0);
}

#[test]
fn wcscpy_bounds_tracked_unterminated_source() {
    unsafe {
        let src = malloc_unterminated_wide(&[b'A' as u32, b'B' as u32, b'C' as u32]);
        let mut dst = [0xFFFFu32; 5];

        let ret = wcscpy(dst.as_mut_ptr(), src);

        assert_eq!(ret, dst.as_mut_ptr());
        assert_eq!(dst[0], b'A' as u32);
        assert_eq!(dst[1], b'B' as u32);
        assert_eq!(dst[2], b'C' as u32);
        assert_eq!(dst[3], 0);
        assert_eq!(dst[4], 0xFFFF);

        free(src.cast());
    }
}

#[test]
fn wcsncpy_pads_with_nul() {
    let src = wstr(b"hi");
    let mut dst = [0xFFu32; 6];
    let ret = unsafe { wcsncpy(dst.as_mut_ptr(), src.as_ptr(), 5) };
    assert_eq!(ret, dst.as_mut_ptr());
    assert_eq!(dst[0], b'h' as u32);
    assert_eq!(dst[1], b'i' as u32);
    // Positions 2..5 should be NUL-padded.
    assert_eq!(dst[2], 0);
    assert_eq!(dst[3], 0);
    assert_eq!(dst[4], 0);
    // Position 5 untouched.
    assert_eq!(dst[5], 0xFF);
}

#[test]
fn wcsncpy_truncates_when_n_smaller() {
    let src = wstr(b"hello");
    let mut dst = [0u32; 4];
    unsafe { wcsncpy(dst.as_mut_ptr(), src.as_ptr(), 3) };
    assert_eq!(dst[0], b'h' as u32);
    assert_eq!(dst[1], b'e' as u32);
    assert_eq!(dst[2], b'l' as u32);
}

// ── wcscat / wcsncat ────────────────────────────────────────────────────────

#[test]
fn wcscat_appends_source() {
    let suffix = wstr(b"world");
    let mut buf = [0u32; 16];
    buf[0] = b'h' as u32;
    buf[1] = b'i' as u32;
    buf[2] = 0;
    let ret = unsafe { wcscat(buf.as_mut_ptr(), suffix.as_ptr()) };
    assert_eq!(ret, buf.as_mut_ptr());
    assert_eq!(unsafe { wcslen(buf.as_ptr()) }, 7);
}

#[test]
fn wcsncat_limits_appended_chars() {
    let suffix = wstr(b"world");
    let mut buf = [0u32; 16];
    buf[0] = b'h' as u32;
    buf[1] = b'i' as u32;
    buf[2] = 0;
    unsafe { wcsncat(buf.as_mut_ptr(), suffix.as_ptr(), 3) };
    // "hi" + "wor" = 5
    assert_eq!(unsafe { wcslen(buf.as_ptr()) }, 5);
    assert_eq!(buf[4], b'r' as u32);
    assert_eq!(buf[5], 0); // NUL-terminated
}

// ── wcscmp / wcsncmp ────────────────────────────────────────────────────────

#[test]
fn wcscmp_compares_strings() {
    let a = wstr(b"abc");
    let b = wstr(b"abd");
    assert!(unsafe { wcscmp(a.as_ptr(), b.as_ptr()) } < 0);
    assert!(unsafe { wcscmp(b.as_ptr(), a.as_ptr()) } > 0);
    assert_eq!(unsafe { wcscmp(a.as_ptr(), a.as_ptr()) }, 0);
}

#[test]
fn wcsncmp_compares_up_to_n() {
    let a = wstr(b"abcX");
    let b = wstr(b"abcY");
    assert_eq!(unsafe { wcsncmp(a.as_ptr(), b.as_ptr(), 3) }, 0);
    assert_ne!(unsafe { wcsncmp(a.as_ptr(), b.as_ptr(), 4) }, 0);
    assert_eq!(unsafe { wcsncmp(a.as_ptr(), b.as_ptr(), 0) }, 0);
}

// ── wcschr / wcsrchr / wcschrnul ────────────────────────────────────────────

#[test]
fn wcschr_finds_first_occurrence() {
    let s = wstr(b"abcbc");
    let ptr = unsafe { wcschr(s.as_ptr(), b'b' as u32) };
    assert!(!ptr.is_null());
    assert_eq!(unsafe { ptr.offset_from(s.as_ptr()) }, 1);
}

#[test]
fn wcschr_returns_null_for_missing() {
    let s = wstr(b"abc");
    assert!(unsafe { wcschr(s.as_ptr(), b'z' as u32) }.is_null());
}

#[test]
fn wcschr_finds_nul_terminator() {
    let s = wstr(b"abc");
    let ptr = unsafe { wcschr(s.as_ptr(), 0) };
    assert!(!ptr.is_null());
    assert_eq!(unsafe { ptr.offset_from(s.as_ptr()) }, 3);
}

#[test]
fn wcsrchr_finds_last_occurrence() {
    let s = wstr(b"abcbc");
    let ptr = unsafe { wcsrchr(s.as_ptr(), b'b' as u32) };
    assert!(!ptr.is_null());
    assert_eq!(unsafe { ptr.offset_from(s.as_ptr()) }, 3);
}

#[test]
fn wcsrchr_returns_null_for_missing() {
    let s = wstr(b"abc");
    assert!(unsafe { wcsrchr(s.as_ptr(), b'z' as u32) }.is_null());
}

#[test]
fn wcschrnul_returns_nul_position_for_missing() {
    let s = wstr(b"abc");
    let ptr = unsafe { wcschrnul(s.as_ptr() as *const libc::wchar_t, b'z' as libc::wchar_t) };
    assert!(!ptr.is_null());
    assert_eq!(
        unsafe { ptr.offset_from(s.as_ptr() as *const libc::wchar_t) },
        3
    );
    assert_eq!(unsafe { *ptr }, 0);
}

// ── wcsstr ──────────────────────────────────────────────────────────────────

#[test]
fn wcsstr_finds_substring() {
    let hay = wstr(b"hello world");
    let needle = wstr(b"world");
    let ptr = unsafe { wcsstr(hay.as_ptr(), needle.as_ptr()) };
    assert!(!ptr.is_null());
    assert_eq!(unsafe { ptr.offset_from(hay.as_ptr()) }, 6);
}

#[test]
fn wcsstr_returns_null_for_missing() {
    let hay = wstr(b"hello");
    let needle = wstr(b"xyz");
    assert!(unsafe { wcsstr(hay.as_ptr(), needle.as_ptr()) }.is_null());
}

#[test]
fn wcsstr_empty_needle_returns_haystack() {
    let hay = wstr(b"hello");
    let needle = wstr(b"");
    let ptr = unsafe { wcsstr(hay.as_ptr(), needle.as_ptr()) };
    assert_eq!(ptr, hay.as_ptr() as *mut u32);
}

// ── wcsspn / wcscspn / wcspbrk ──────────────────────────────────────────────

#[test]
fn wcsspn_counts_accepted_prefix() {
    let s = wstr(b"abcdef");
    let accept = wstr(b"cba");
    assert_eq!(unsafe { wcsspn(s.as_ptr(), accept.as_ptr()) }, 3);
}

#[test]
fn wcscspn_counts_rejected_prefix() {
    let s = wstr(b"abcdef");
    let reject = wstr(b"dc");
    assert_eq!(unsafe { wcscspn(s.as_ptr(), reject.as_ptr()) }, 2);
}

#[test]
fn wcspbrk_finds_first_matching_char() {
    let s = wstr(b"hello world");
    let accept = wstr(b"ow");
    let ptr = unsafe { wcspbrk(s.as_ptr(), accept.as_ptr()) };
    assert!(!ptr.is_null());
    assert_eq!(unsafe { *ptr }, b'o' as u32);
}

#[test]
fn wcspbrk_returns_null_when_no_match() {
    let s = wstr(b"hello");
    let accept = wstr(b"xyz");
    assert!(unsafe { wcspbrk(s.as_ptr(), accept.as_ptr()) }.is_null());
}

// ── wcstok ──────────────────────────────────────────────────────────────────

#[test]
fn wcstok_splits_on_delimiters() {
    let mut s = wstr(b"one,two,,three");
    let delim = wstr(b",");
    let mut save: *mut u32 = std::ptr::null_mut();

    let tok1 = unsafe { wcstok(s.as_mut_ptr(), delim.as_ptr(), &mut save) };
    assert!(!tok1.is_null());
    assert_eq!(unsafe { wcslen(tok1) }, 3); // "one"

    let tok2 = unsafe { wcstok(std::ptr::null_mut(), delim.as_ptr(), &mut save) };
    assert!(!tok2.is_null());
    assert_eq!(unsafe { wcslen(tok2) }, 3); // "two"

    let tok3 = unsafe { wcstok(std::ptr::null_mut(), delim.as_ptr(), &mut save) };
    assert!(!tok3.is_null());
    assert_eq!(unsafe { wcslen(tok3) }, 5); // "three"

    let tok4 = unsafe { wcstok(std::ptr::null_mut(), delim.as_ptr(), &mut save) };
    assert!(tok4.is_null());
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn wcstok_rejects_tracked_unterminated_delimiter() {
    unsafe {
        let mut s = wstr(b"one,two");
        let delim = malloc_unterminated_wide(&[b',' as u32]);
        let mut save: *mut u32 = std::ptr::null_mut();

        let tok = wcstok(s.as_mut_ptr(), delim, &mut save);

        assert!(tok.is_null());
        assert!(save.is_null());
        assert_eq!(s, wstr(b"one,two"));
        free(delim.cast());
    }
}

// ── wmemcpy / wmemmove / wmemset / wmemcmp / wmemchr / wmemrchr ─────────────

#[test]
fn wmemcpy_copies_elements() {
    let src = wstr(b"abcde");
    let mut dst = [0u32; 5];
    let ret = unsafe { wmemcpy(dst.as_mut_ptr(), src.as_ptr(), 5) };
    assert_eq!(ret, dst.as_mut_ptr());
    assert_eq!(dst[0], b'a' as u32);
    assert_eq!(dst[4], b'e' as u32);
}

#[test]
fn wmemmove_handles_overlap() {
    let mut buf = [1u32, 2, 3, 4, 5, 0, 0, 0];
    // Move [1,2,3,4,5] two positions right.
    unsafe { wmemmove(buf.as_mut_ptr().add(2), buf.as_ptr(), 5) };
    assert_eq!(buf[2], 1);
    assert_eq!(buf[6], 5);
}

#[test]
fn wmemset_fills_elements() {
    let mut buf = [0u32; 5];
    let ret = unsafe { wmemset(buf.as_mut_ptr(), 42, 3) };
    assert_eq!(ret, buf.as_mut_ptr());
    assert_eq!(buf[0], 42);
    assert_eq!(buf[2], 42);
    assert_eq!(buf[3], 0); // Untouched
}

#[test]
fn wmemcmp_compares_elements() {
    let a = [1u32, 2, 3];
    let b = [1u32, 2, 4];
    assert_eq!(unsafe { wmemcmp(a.as_ptr(), b.as_ptr(), 2) }, 0);
    assert!(unsafe { wmemcmp(a.as_ptr(), b.as_ptr(), 3) } < 0);
    assert!(unsafe { wmemcmp(b.as_ptr(), a.as_ptr(), 3) } > 0);
    assert_eq!(unsafe { wmemcmp(a.as_ptr(), b.as_ptr(), 0) }, 0);
}

#[test]
fn wmemchr_finds_element() {
    let buf = [10u32, 20, 30, 40];
    let ptr = unsafe { wmemchr(buf.as_ptr(), 30, 4) };
    assert!(!ptr.is_null());
    assert_eq!(unsafe { ptr.offset_from(buf.as_ptr()) }, 2);
}

#[test]
fn wmemchr_returns_null_when_not_found() {
    let buf = [10u32, 20, 30];
    assert!(unsafe { wmemchr(buf.as_ptr(), 99, 3) }.is_null());
}

#[test]
fn wmemrchr_finds_last_element() {
    let buf = [10u32, 20, 30, 20, 40];
    let ptr = unsafe { wmemrchr(buf.as_ptr(), 20, 5) };
    assert!(!ptr.is_null());
    assert_eq!(unsafe { ptr.offset_from(buf.as_ptr()) }, 3);
}

// ── wcsdup ──────────────────────────────────────────────────────────────────

#[test]
fn wcsdup_duplicates_string() {
    let s = wstr(b"test");
    let dup = unsafe { wcsdup(s.as_ptr()) };
    assert!(!dup.is_null());
    assert_eq!(unsafe { wcslen(dup) }, 4);
    assert_eq!(unsafe { *dup }, b't' as u32);
    assert_eq!(unsafe { *dup.add(3) }, b't' as u32);
    assert_eq!(unsafe { *dup.add(4) }, 0);
    unsafe { frankenlibc_abi::malloc_abi::free(dup.cast()) };
}

// ── wcpcpy / wcpncpy ───────────────────────────────────────────────────────

#[test]
fn wcpcpy_returns_pointer_to_nul() {
    let src = wstr(b"abc");
    let mut dst = [0u32; 8];
    let end = unsafe { wcpcpy(dst.as_mut_ptr(), src.as_ptr()) };
    // wcpcpy returns pointer to the NUL terminator.
    assert_eq!(unsafe { end.offset_from(dst.as_ptr()) }, 3);
    assert_eq!(unsafe { *end }, 0);
    assert_eq!(dst[0], b'a' as u32);
}

#[test]
fn wcpncpy_returns_pointer_past_last_written() {
    let src = wstr(b"hi");
    let mut dst = [0xFFu32; 6];
    let end = unsafe { wcpncpy(dst.as_mut_ptr(), src.as_ptr(), 5) };
    // wcpncpy returns dst + min(wcslen(src), n), padded with NULs.
    assert_eq!(unsafe { end.offset_from(dst.as_ptr()) }, 2);
    assert_eq!(dst[2], 0);
    assert_eq!(dst[4], 0);
}

// ── wcscasecmp / wcsncasecmp ────────────────────────────────────────────────

#[test]
fn wcscasecmp_ignores_case() {
    let a = wstr(b"Hello");
    let b = wstr(b"hELLO");
    assert_eq!(unsafe { wcscasecmp(a.as_ptr(), b.as_ptr()) }, 0);

    let c = wstr(b"abc");
    let d = wstr(b"abd");
    assert!(unsafe { wcscasecmp(c.as_ptr(), d.as_ptr()) } < 0);
}

#[test]
fn wcsncasecmp_compares_up_to_n() {
    let a = wstr(b"Hello World");
    let b = wstr(b"hELLO EARTH");
    assert_eq!(unsafe { wcsncasecmp(a.as_ptr(), b.as_ptr(), 5) }, 0);
    assert_eq!(unsafe { wcsncasecmp(a.as_ptr(), b.as_ptr(), 6) }, 0); // space == space
    assert_ne!(unsafe { wcsncasecmp(a.as_ptr(), b.as_ptr(), 7) }, 0); // W != E
}

// ── wcslcpy / wcslcat ───────────────────────────────────────────────────────

#[test]
fn wcslcpy_copies_and_returns_src_len() {
    let src = wstr(b"hello");
    let mut dst = [0u32; 4];
    let n = unsafe {
        wcslcpy(
            dst.as_mut_ptr() as *mut libc::wchar_t,
            src.as_ptr() as *const libc::wchar_t,
            4,
        )
    };
    assert_eq!(n, 5); // Length of src
    // Should truncate to "hel\0"
    assert_eq!(dst[0], b'h' as u32);
    assert_eq!(dst[2], b'l' as u32);
    assert_eq!(dst[3], 0);
}

#[test]
fn wcslcpy_bounds_tracked_unterminated_source() {
    unsafe {
        let src = malloc_unterminated_wide(&[b'A' as u32, b'B' as u32, b'C' as u32]);
        let mut dst = [0u32; 2];

        let n = wcslcpy(
            dst.as_mut_ptr().cast::<libc::wchar_t>(),
            src.cast::<libc::wchar_t>(),
            dst.len(),
        );
        assert_eq!(n, 3);
        assert_eq!(dst[0], b'A' as u32);
        assert_eq!(dst[1], 0);

        free(src.cast());
    }
}

#[test]
fn wcslcat_appends_and_returns_total_len() {
    let suffix = wstr(b"world");
    let mut buf = [0u32; 10];
    buf[0] = b'h' as u32;
    buf[1] = b'i' as u32;
    buf[2] = 0;
    let n = unsafe {
        wcslcat(
            buf.as_mut_ptr() as *mut libc::wchar_t,
            suffix.as_ptr() as *const libc::wchar_t,
            10,
        )
    };
    assert_eq!(n, 7); // 2 + 5
    assert_eq!(unsafe { wcslen(buf.as_ptr()) }, 7);
}

#[test]
fn wcslcat_bounds_tracked_unterminated_source() {
    unsafe {
        let src = malloc_unterminated_wide(&[b'A' as u32, b'B' as u32, b'C' as u32]);
        let mut dst = [0u32; 3];
        dst[0] = b'X' as u32;
        dst[1] = 0;

        let n = wcslcat(
            dst.as_mut_ptr().cast::<libc::wchar_t>(),
            src.cast::<libc::wchar_t>(),
            dst.len(),
        );
        assert_eq!(n, 4);
        assert_eq!(dst[0], b'X' as u32);
        assert_eq!(dst[1], b'A' as u32);
        assert_eq!(dst[2], 0);

        free(src.cast());
    }
}

// ── wcstoimax / wcstoumax ───────────────────────────────────────────────────

#[test]
fn wcstoimax_parses_signed() {
    let s = wstr(b"-42");
    let mut end: *mut u32 = std::ptr::null_mut();
    let v = unsafe { wcstoimax(s.as_ptr(), &mut end, 10) };
    assert_eq!(v, -42);
    assert_eq!(unsafe { end.offset_from(s.as_ptr()) }, 3);
}

#[test]
fn wcstoumax_parses_unsigned() {
    let s = wstr(b"99");
    let mut end: *mut u32 = std::ptr::null_mut();
    let v = unsafe { wcstoumax(s.as_ptr(), &mut end, 10) };
    assert_eq!(v, 99);
}

// ── towupper / towlower ─────────────────────────────────────────────────────

#[test]
fn towupper_converts_lowercase() {
    assert_eq!(unsafe { towupper(b'a' as u32) }, b'A' as u32);
    assert_eq!(unsafe { towupper(b'Z' as u32) }, b'Z' as u32);
    assert_eq!(unsafe { towupper(b'5' as u32) }, b'5' as u32);
}

#[test]
fn towlower_converts_uppercase() {
    assert_eq!(unsafe { towlower(b'A' as u32) }, b'a' as u32);
    assert_eq!(unsafe { towlower(b'z' as u32) }, b'z' as u32);
    assert_eq!(unsafe { towlower(b'5' as u32) }, b'5' as u32);
}

// ── isw* classification ─────────────────────────────────────────────────────

#[test]
fn iswalnum_identifies_alphanumerics() {
    assert_ne!(unsafe { iswalnum(b'a' as u32) }, 0);
    assert_ne!(unsafe { iswalnum(b'Z' as u32) }, 0);
    assert_ne!(unsafe { iswalnum(b'5' as u32) }, 0);
    assert_eq!(unsafe { iswalnum(b' ' as u32) }, 0);
    assert_eq!(unsafe { iswalnum(b'!' as u32) }, 0);
}

#[test]
fn iswalpha_identifies_letters() {
    assert_ne!(unsafe { iswalpha(b'a' as u32) }, 0);
    assert_ne!(unsafe { iswalpha(b'Z' as u32) }, 0);
    assert_eq!(unsafe { iswalpha(b'5' as u32) }, 0);
}

#[test]
fn iswdigit_identifies_digits() {
    assert_ne!(unsafe { iswdigit(b'0' as u32) }, 0);
    assert_ne!(unsafe { iswdigit(b'9' as u32) }, 0);
    assert_eq!(unsafe { iswdigit(b'a' as u32) }, 0);
}

#[test]
fn iswlower_and_iswupper() {
    assert_ne!(unsafe { iswlower(b'a' as u32) }, 0);
    assert_eq!(unsafe { iswlower(b'A' as u32) }, 0);
    assert_ne!(unsafe { iswupper(b'A' as u32) }, 0);
    assert_eq!(unsafe { iswupper(b'a' as u32) }, 0);
}

#[test]
fn iswspace_identifies_whitespace() {
    assert_ne!(unsafe { iswspace(b' ' as u32) }, 0);
    assert_ne!(unsafe { iswspace(b'\t' as u32) }, 0);
    assert_ne!(unsafe { iswspace(b'\n' as u32) }, 0);
    assert_eq!(unsafe { iswspace(b'a' as u32) }, 0);
}

#[test]
fn iswprint_identifies_printable() {
    assert_ne!(unsafe { iswprint(b'a' as u32) }, 0);
    assert_ne!(unsafe { iswprint(b' ' as u32) }, 0);
    assert_eq!(unsafe { iswprint(0x01) }, 0); // SOH control char
}

#[test]
fn iswblank_identifies_horizontal_whitespace() {
    assert_ne!(unsafe { iswblank(b' ' as u32) }, 0);
    assert_ne!(unsafe { iswblank(b'\t' as u32) }, 0);
    assert_eq!(unsafe { iswblank(b'\n' as u32) }, 0);
    assert_eq!(unsafe { iswblank(b'a' as u32) }, 0);
}

#[test]
fn iswcntrl_identifies_control_chars() {
    assert_ne!(unsafe { iswcntrl(0x00) }, 0); // NUL
    assert_ne!(unsafe { iswcntrl(0x1F) }, 0); // US
    assert_ne!(unsafe { iswcntrl(0x7F) }, 0); // DEL
    assert_eq!(unsafe { iswcntrl(b'a' as u32) }, 0);
}

#[test]
fn iswgraph_identifies_visible_chars() {
    assert_ne!(unsafe { iswgraph(b'a' as u32) }, 0);
    assert_ne!(unsafe { iswgraph(b'!' as u32) }, 0);
    assert_eq!(unsafe { iswgraph(b' ' as u32) }, 0);
    assert_eq!(unsafe { iswgraph(0x01) }, 0);
}

#[test]
fn iswpunct_identifies_punctuation() {
    assert_ne!(unsafe { iswpunct(b'!' as u32) }, 0);
    assert_ne!(unsafe { iswpunct(b'.' as u32) }, 0);
    assert_eq!(unsafe { iswpunct(b'a' as u32) }, 0);
    assert_eq!(unsafe { iswpunct(b' ' as u32) }, 0);
}

#[test]
fn iswxdigit_identifies_hex_digits() {
    assert_ne!(unsafe { iswxdigit(b'0' as u32) }, 0);
    assert_ne!(unsafe { iswxdigit(b'a' as u32) }, 0);
    assert_ne!(unsafe { iswxdigit(b'F' as u32) }, 0);
    assert_eq!(unsafe { iswxdigit(b'g' as u32) }, 0);
}

// ── wcwidth ─────────────────────────────────────────────────────────────────

#[test]
fn wcwidth_reports_display_width() {
    let _utf8 = utf8_locale();
    assert_eq!(unsafe { wcwidth(b'A' as u32) }, 1);
    assert_eq!(unsafe { wcwidth(0x754c) }, 2); // CJK char '界'
    assert_eq!(unsafe { wcwidth(0) }, 0); // NUL
    assert_eq!(unsafe { wcwidth(0x1AB0) }, 0); // Combining Diacritical Marks Extended
    assert_eq!(unsafe { wcwidth(0x1DC0) }, 0); // Combining Diacritical Marks Supplement
    assert_eq!(unsafe { wcwidth(0x20D0) }, 0); // Combining Diacritical Marks for Symbols
    assert_eq!(unsafe { wcwidth(0x3099) }, 0); // COMBINING KATAKANA-HIRAGANA VOICED SOUND MARK
    assert_eq!(unsafe { wcwidth(0xFE20) }, 0); // Combining Half Marks
}

/// glibc's built-in C locale classifies, maps and measures ASCII only
/// (measured on glibc 2.43: iswalpha(0xE9)=0, towupper(0xE9)=0xE9,
/// wcwidth(0x754C)=-1, wcwidth(0x7F)=-1).
#[test]
fn wide_ctype_in_c_locale_is_ascii_only() {
    let _lock = utf8_locale();
    let c = std::ffi::CString::new("C").unwrap();
    unsafe { frankenlibc_abi::locale_abi::setlocale(libc::LC_ALL, c.as_ptr()) };
    assert_eq!(unsafe { iswalpha(0xE9) }, 0);
    assert_ne!(unsafe { iswalpha(b'z' as u32) }, 0);
    assert_eq!(unsafe { towupper(0xE9) }, 0xE9);
    assert_eq!(unsafe { towupper(b'q' as u32) }, b'Q' as u32);
    assert_eq!(unsafe { wcwidth(0x754C) }, -1);
    assert_eq!(unsafe { wcwidth(0x7F) }, -1);
    assert_eq!(unsafe { wcwidth(b'A' as u32) }, 1);
    assert_eq!(unsafe { wcwidth(0) }, 0);
}

// ── wctype / iswctype ───────────────────────────────────────────────────────

#[test]
fn wctype_and_iswctype_classify_by_name() {
    let alpha = unsafe { wctype(c"alpha".as_ptr().cast()) };
    assert_ne!(alpha, 0);
    assert_ne!(unsafe { iswctype(b'A' as u32, alpha) }, 0);
    assert_eq!(unsafe { iswctype(b'5' as u32, alpha) }, 0);

    let digit = unsafe { wctype(c"digit".as_ptr().cast()) };
    assert_ne!(digit, 0);
    assert_ne!(unsafe { iswctype(b'9' as u32, digit) }, 0);
    assert_eq!(unsafe { iswctype(b'A' as u32, digit) }, 0);
}

#[test]
fn wctype_returns_zero_for_unknown() {
    assert_eq!(unsafe { wctype(c"bogus".as_ptr().cast()) }, 0);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn wctype_and_wctrans_reject_unterminated_names() {
    unsafe {
        let unterminated_class = malloc(5).cast::<u8>();
        assert!(!unterminated_class.is_null());
        std::ptr::copy_nonoverlapping(b"alpha".as_ptr(), unterminated_class, 5);
        let class_desc = wctype(unterminated_class);
        free(unterminated_class.cast());
        assert_eq!(class_desc, 0);

        let unterminated_transform = malloc(7).cast::<u8>();
        assert!(!unterminated_transform.is_null());
        std::ptr::copy_nonoverlapping(b"toupper".as_ptr(), unterminated_transform, 7);
        let transform_desc = wctrans_l(unterminated_transform, std::ptr::null_mut());
        free(unterminated_transform.cast());
        assert_eq!(transform_desc, 0);
    }
}

#[test]
fn wctrans_l_returns_transform_descriptors() {
    let upper = unsafe { wctrans_l(c"toupper".as_ptr().cast(), std::ptr::null_mut()) };
    let lower = unsafe { wctrans_l(c"tolower".as_ptr().cast(), std::ptr::null_mut()) };
    assert_ne!(upper, 0);
    assert_ne!(lower, 0);
    assert_eq!(
        unsafe { towctrans_l(b'a' as u32, upper, std::ptr::null_mut()) },
        b'A' as u32
    );
    assert_eq!(
        unsafe { towctrans_l(b'Z' as u32, lower, std::ptr::null_mut()) },
        b'z' as u32
    );
}

// ── towupper_l / towlower_l (null locale = C locale) ────────────────────────

#[test]
fn towupper_l_null_locale_matches_base() {
    let loc = std::ptr::null_mut();
    for c in 0u32..=127 {
        assert_eq!(
            unsafe { towupper_l(c, loc) },
            unsafe { towupper(c) },
            "mismatch at {c}"
        );
    }
}

#[test]
fn towlower_l_null_locale_matches_base() {
    let loc = std::ptr::null_mut();
    for c in 0u32..=127 {
        assert_eq!(
            unsafe { towlower_l(c, loc) },
            unsafe { towlower(c) },
            "mismatch at {c}"
        );
    }
}

// ── isw*_l locale variants sweep ────────────────────────────────────────────

#[test]
fn iswalnum_l_matches_base_for_ascii() {
    let loc = std::ptr::null_mut();
    for c in 0u32..=127 {
        assert_eq!(
            unsafe { iswalnum_l(c, loc) },
            unsafe { iswalnum(c) },
            "iswalnum mismatch at {c}"
        );
    }
}

#[test]
fn iswalpha_l_matches_base_for_ascii() {
    let loc = std::ptr::null_mut();
    for c in 0u32..=127 {
        assert_eq!(
            unsafe { iswalpha_l(c, loc) },
            unsafe { iswalpha(c) },
            "iswalpha mismatch at {c}"
        );
    }
}

#[test]
fn iswdigit_l_matches_base_for_ascii() {
    let loc = std::ptr::null_mut();
    for c in 0u32..=127 {
        assert_eq!(
            unsafe { iswdigit_l(c, loc) },
            unsafe { iswdigit(c) },
            "iswdigit mismatch at {c}"
        );
    }
}

#[test]
fn iswspace_l_matches_base_for_ascii() {
    let loc = std::ptr::null_mut();
    for c in 0u32..=127 {
        assert_eq!(
            unsafe { iswspace_l(c, loc) },
            unsafe { iswspace(c) },
            "iswspace mismatch at {c}"
        );
    }
}

struct WideLocaleObject(*mut c_void);

impl WideLocaleObject {
    fn new(name: &CStr) -> Self {
        // SAFETY: a terminated name and null base create an independent native
        // locale object; no host libc locale handle crosses this ABI boundary.
        let handle = unsafe {
            frankenlibc_abi::locale_abi::newlocale(
                libc::LC_CTYPE_MASK,
                name.as_ptr(),
                std::ptr::null_mut(),
            )
        };
        assert!(!handle.is_null(), "required locale {name:?}");
        Self(handle)
    }

    fn select(&self) -> SelectedWideLocale<'_> {
        // SAFETY: this object remains alive for the guard's complete lifetime.
        let previous = unsafe { frankenlibc_abi::locale_abi::uselocale(self.0) };
        assert!(!previous.is_null());
        SelectedWideLocale {
            previous,
            _selected: self,
        }
    }
}

impl Drop for WideLocaleObject {
    fn drop(&mut self) {
        // SAFETY: all selection guards borrow this owner and are already gone.
        unsafe { frankenlibc_abi::locale_abi::freelocale(self.0) };
    }
}

struct SelectedWideLocale<'a> {
    previous: *mut c_void,
    _selected: &'a WideLocaleObject,
}

impl Drop for SelectedWideLocale<'_> {
    fn drop(&mut self) {
        // SAFETY: previous is the native selector returned by uselocale, and
        // the test does not retire its original selection while this is live.
        unsafe { frankenlibc_abi::locale_abi::uselocale(self.previous) };
    }
}

#[test]
fn wide_locale_objects_control_classification_mapping_and_comparison() {
    use frankenlibc_abi::glibc_internal_abi as internal;

    type Classifier = unsafe extern "C" fn(u32, *mut c_void) -> c_int;
    let classes: [(&CStr, Classifier, Classifier); 12] = [
        (c"alnum", iswalnum_l, __iswalnum_l),
        (c"alpha", iswalpha_l, __iswalpha_l),
        (c"blank", iswblank_l, __iswblank_l),
        (c"cntrl", iswcntrl_l, __iswcntrl_l),
        (c"digit", iswdigit_l, __iswdigit_l),
        (c"graph", iswgraph_l, __iswgraph_l),
        (c"lower", iswlower_l, __iswlower_l),
        (c"print", iswprint_l, __iswprint_l),
        (c"punct", iswpunct_l, __iswpunct_l),
        (c"space", iswspace_l, __iswspace_l),
        (c"upper", iswupper_l, __iswupper_l),
        (c"xdigit", iswxdigit_l, __iswxdigit_l),
    ];
    // Named semantic classes keep expectations independent of descriptor IDs
    // and of the implementation's Unicode table representation.
    let samples = [
        (0x41, "alnum alpha graph print upper xdigit"),
        (0x61, "alnum alpha graph lower print xdigit"),
        (0x39, "alnum digit graph print xdigit"),
        (0x20, "blank print space"),
        (0x09, "blank cntrl space"),
        (0x0a, "cntrl space"),
        (0x21, "graph print punct"),
        (0xc4, "alnum alpha graph print upper"),
        (0xe4, "alnum alpha graph lower print"),
        (0x2003, "blank print space"),
        (0x2014, "graph print punct"),
        (u32::MAX, ""),
    ];
    let c = WideLocaleObject::new(c"C");
    let utf8 = WideLocaleObject::new(c"C.UTF-8");
    for (requested, ambient, unicode) in [(&c, &utf8, false), (&utf8, &c, true)] {
        let _selection = ambient.select();
        let locale = requested.0;
        // SAFETY: native locale handles stay live, all property names and
        // wide strings are terminated, and zero-count calls read no elements.
        unsafe {
            for (name, classify, alias) in classes {
                let descriptor = wctype_l(name.as_ptr().cast(), locale);
                let alias_descriptor = internal::__wctype_l(name.as_ptr(), locale) as usize;
                assert_ne!(descriptor, 0);
                assert_ne!(alias_descriptor, 0);
                for (wc, names) in samples {
                    let expected = (unicode || wc < 128)
                        && names
                            .split_ascii_whitespace()
                            .any(|value| value == name.to_str().unwrap());
                    let results = [
                        classify(wc, locale),
                        alias(wc, locale),
                        iswctype_l(wc, descriptor, locale),
                        __iswctype_l(wc, alias_descriptor, locale),
                    ];
                    for result in results {
                        assert_eq!(result != 0, expected, "{name:?} U+{wc:04X}, utf8={unicode}");
                    }
                }
            }
            let upper = wctrans_l(c"toupper".as_ptr().cast(), locale);
            let lower = wctrans_l(c"tolower".as_ptr().cast(), locale);
            let alias_upper = internal::__wctrans_l(c"toupper".as_ptr(), locale);
            let alias_lower = internal::__wctrans_l(c"tolower".as_ptr(), locale);
            assert!(upper != 0 && lower != 0 && alias_upper != 0 && alias_lower != 0);
            for (small, capital) in [(0xe4, 0xc4), (0x3c3, 0x3a3), (0x10428, 0x10400)] {
                let expected_upper = if unicode { capital } else { small };
                let expected_lower = if unicode { small } else { capital };
                assert_eq!(towupper_l(small, locale), expected_upper);
                assert_eq!(__towupper_l(small, locale), expected_upper);
                assert_eq!(towctrans_l(small, upper, locale), expected_upper);
                assert_eq!(__towctrans_l(small, alias_upper, locale), expected_upper);
                assert_eq!(towlower_l(capital, locale), expected_lower);
                assert_eq!(__towlower_l(capital, locale), expected_lower);
                assert_eq!(towctrans_l(capital, lower, locale), expected_lower);
                assert_eq!(__towctrans_l(capital, alias_lower, locale), expected_lower);
            }
            assert_eq!(towupper_l(u32::MAX, locale), u32::MAX);
            assert_eq!(__towlower_l(u32::MAX, locale), u32::MAX);

            let capitals = [0xc4_u32, 0x10400, 0];
            let smalls = [0xe4_u32, 0x10428, 0];
            let expected = if unicode { 0 } else { -1 };
            assert_eq!(
                internal::wcscasecmp_l(capitals.as_ptr().cast(), smalls.as_ptr().cast(), locale)
                    .signum(),
                expected
            );
            assert_eq!(
                __wcscasecmp_l(capitals.as_ptr().cast(), smalls.as_ptr().cast(), locale).signum(),
                expected
            );
            assert_eq!(
                wcscasecmp(capitals.as_ptr(), smalls.as_ptr()) == 0,
                !unicode
            );
            assert_eq!(
                wcsncasecmp(capitals.as_ptr(), smalls.as_ptr(), 2) == 0,
                !unicode
            );
            assert_eq!(
                internal::wcsncasecmp_l(
                    capitals.as_ptr().cast(),
                    smalls.as_ptr().cast(),
                    8,
                    locale
                )
                .signum(),
                expected
            );
            let left = [0xc4_u32, b'A' as u32, 0];
            let right = [0xe4_u32, b'B' as u32, 0];
            for (count, expected) in [(0, 0), (1, expected), (2, -1), (8, -1)] {
                assert_eq!(
                    internal::wcsncasecmp_l(
                        left.as_ptr().cast(),
                        right.as_ptr().cast(),
                        count,
                        locale
                    )
                    .signum(),
                    expected
                );
                assert_eq!(
                    __wcsncasecmp_l(left.as_ptr().cast(), right.as_ptr().cast(), count, locale)
                        .signum(),
                    expected
                );
            }
            // With a zero bound, no character may be read from either pointer.
            let unreadable = std::ptr::NonNull::<libc::wchar_t>::dangling().as_ptr();
            let other_unreadable = unreadable.wrapping_add(1);
            assert_eq!(
                internal::wcsncasecmp_l(unreadable, other_unreadable, 0, locale),
                0
            );
            assert_eq!(__wcsncasecmp_l(unreadable, other_unreadable, 0, locale), 0);
            assert_eq!(
                wcsncasecmp(unreadable.cast(), other_unreadable.cast(), 0),
                0
            );
            assert_eq!(
                frankenlibc_abi::locale_abi::uselocale(std::ptr::null_mut()),
                ambient.0
            );
            assert_eq!(iswalpha(0xe4) != 0, !unicode);
        }
    }
}

#[test]
fn wide_locale_explicit_calls_preserve_concurrent_thread_selections() {
    let parent = WideLocaleObject::new(c"C");
    let _parent_selection = parent.select();
    let start = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let workers = [false, true].map(|unicode| {
            let start = &start;
            scope.spawn(move || {
                // Synchronize before fallible setup; a failed assertion in one
                // worker cannot leave its peer waiting at a later barrier.
                start.wait();
                let c = WideLocaleObject::new(c"C");
                let utf8 = WideLocaleObject::new(c"C.UTF-8");
                let (selected, explicit) = if unicode { (&utf8, &c) } else { (&c, &utf8) };
                let _selection = selected.select();
                let capital = [0xc4_u32, 0];
                let small = [0xe4_u32, 0];
                for _ in 0..100 {
                    // SAFETY: both handles belong to this worker and remain
                    // alive; the wide input arrays include their terminators.
                    unsafe {
                        assert_eq!(iswalpha_l(0xe4, explicit.0) != 0, !unicode);
                        assert_eq!(__iswalpha_l(0xe4, explicit.0) != 0, !unicode);
                        assert_eq!(
                            towlower_l(0xc4, explicit.0),
                            if unicode { 0xc4 } else { 0xe4 }
                        );
                        assert_eq!(
                            __wcscasecmp_l(
                                capital.as_ptr().cast(),
                                small.as_ptr().cast(),
                                explicit.0
                            ) == 0,
                            !unicode
                        );
                        assert_eq!(iswalpha(0xe4) != 0, unicode);
                        assert_eq!(towlower(0xc4), if unicode { 0xe4 } else { 0xc4 });
                        assert_eq!(wcscasecmp(capital.as_ptr(), small.as_ptr()) == 0, unicode);
                        assert_eq!(
                            frankenlibc_abi::locale_abi::uselocale(std::ptr::null_mut()),
                            selected.0
                        );
                    }
                    std::thread::yield_now();
                }
            })
        });
        for worker in workers {
            worker.join().unwrap();
        }
    });
    // SAFETY: joining the workers cannot retire or alter this thread's object.
    unsafe {
        assert_eq!(
            frankenlibc_abi::locale_abi::uselocale(std::ptr::null_mut()),
            parent.0
        );
        assert_eq!(iswalpha(0xe4), 0);
        assert_eq!(towlower(0xc4), 0xc4);
    }
}

// ── mblen / mbtowc / wctomb ────────────────────────────────────────────────

/// Switch to a UTF-8 locale for the duration of a multibyte test, and put the
/// previous one back.
///
/// fl starts in the POSIX C locale, where the charset is ASCII and any byte
/// `>= 0x80` is EILSEQ. That is not a quirk — it is what glibc does. Measured on
/// this host with a C program that never calls setlocale:
///
/// ```text
///   MB_CUR_MAX = 1
///   mblen("\xc3\xa9") = -1, errno = EILSEQ
/// ```
///
/// and both `setlocale(LC_ALL, "")` (with LANG=en_US.UTF-8) and
/// `setlocale(LC_ALL, "C.UTF-8")` then give MB_CUR_MAX 6 and mblen 2. So a test
/// that wants to convert UTF-8 has to ask for it, like any real program.
///
/// The lock matters: `setlocale` is process-global and libtest runs these on
/// parallel threads, so without serialising, one test's locale leaks into
/// another's assertions.
fn utf8_locale() -> Utf8LocaleGuard {
    static LOCALE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let guard = LOCALE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // SAFETY: NUL-terminated locale name; the returned pointer is fl's static
    // buffer, read before any further setlocale call.
    let previous = unsafe {
        let current = frankenlibc_abi::locale_abi::setlocale(libc::LC_ALL, std::ptr::null());
        let saved = if current.is_null() {
            String::from("C")
        } else {
            std::ffi::CStr::from_ptr(current)
                .to_string_lossy()
                .into_owned()
        };
        let utf8 = std::ffi::CString::new("C.UTF-8").expect("no NUL");
        frankenlibc_abi::locale_abi::setlocale(libc::LC_ALL, utf8.as_ptr());
        saved
    };
    Utf8LocaleGuard {
        previous,
        _guard: guard,
    }
}

struct Utf8LocaleGuard {
    previous: String,
    _guard: std::sync::MutexGuard<'static, ()>,
}

impl Drop for Utf8LocaleGuard {
    fn drop(&mut self) {
        if let Ok(name) = std::ffi::CString::new(self.previous.as_str()) {
            // SAFETY: NUL-terminated name captured from setlocale itself.
            unsafe { frankenlibc_abi::locale_abi::setlocale(libc::LC_ALL, name.as_ptr()) };
        }
    }
}

#[test]
fn mblen_measures_ascii_and_multibyte() {
    let _utf8 = utf8_locale();
    let ascii = *b"A";
    assert_eq!(unsafe { mblen(ascii.as_ptr(), 1) }, 1);

    let utf8 = [0xC3u8, 0xA9]; // é
    assert_eq!(unsafe { mblen(utf8.as_ptr(), 2) }, 2);

    // NUL byte returns 0
    let nul = [0u8];
    assert_eq!(unsafe { mblen(nul.as_ptr(), 1) }, 0);
}

#[test]
fn mbtowc_converts_ascii() {
    let mut wc: u32 = 0;
    let ascii = *b"X";
    let n = unsafe { mbtowc(&mut wc, ascii.as_ptr(), 1) };
    assert_eq!(n, 1);
    assert_eq!(wc, b'X' as u32);
}

#[test]
fn mbtowc_converts_multibyte() {
    let _utf8 = utf8_locale();
    let mut wc: u32 = 0;
    let utf8 = [0xC3u8, 0xA9]; // é
    let n = unsafe { mbtowc(&mut wc, utf8.as_ptr(), 2) };
    assert_eq!(n, 2);
    assert_eq!(wc, 'é' as u32);
}

#[test]
fn wctomb_encodes_ascii() {
    let mut buf = [0u8; 4];
    let n = unsafe { wctomb(buf.as_mut_ptr(), b'A' as u32) };
    assert_eq!(n, 1);
    assert_eq!(buf[0], b'A');
}

#[test]
fn wctomb_encodes_multibyte() {
    let _utf8 = utf8_locale();
    let mut buf = [0u8; 4];
    let n = unsafe { wctomb(buf.as_mut_ptr(), 'é' as u32) };
    assert_eq!(n, 2);
    assert_eq!(buf[0], 0xC3);
    assert_eq!(buf[1], 0xA9);
}

// ── mbstowcs / wcstombs ────────────────────────────────────────────────────

#[test]
fn mbstowcs_converts_utf8_to_wide() {
    let _utf8 = utf8_locale();
    let src = b"A\xC3\xA9\0"; // "Aé"
    let mut dst = [0u32; 4];
    let n = unsafe { mbstowcs(dst.as_mut_ptr(), src.as_ptr(), 4) };
    assert_eq!(n, 2);
    assert_eq!(dst[0], b'A' as u32);
    assert_eq!(dst[1], 'é' as u32);
    assert_eq!(dst[2], 0);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn mbstowcs_rejects_unterminated_known_input() {
    unsafe {
        let src = malloc(3).cast::<u8>();
        assert!(!src.is_null());
        std::ptr::copy_nonoverlapping(b"ABC".as_ptr(), src, 3);

        let mut dst = [0u32; 4];
        set_errno(0);
        let n = mbstowcs(dst.as_mut_ptr(), src, dst.len());
        assert_eq!(n, usize::MAX);
        assert_eq!(errno_value(), libc::EILSEQ);

        free(src.cast());
    }
}

#[test]
fn wcstombs_converts_wide_to_utf8() {
    let _utf8 = utf8_locale();
    let src = [b'A' as u32, 'é' as u32, 0];
    let mut dst = [0u8; 8];
    let n = unsafe { wcstombs(dst.as_mut_ptr(), src.as_ptr(), 8) };
    assert_eq!(n, 3);
    assert_eq!(dst[0], b'A');
    assert_eq!(dst[1], 0xC3);
    assert_eq!(dst[2], 0xA9);
    assert_eq!(dst[3], 0);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn wcstombs_rejects_tracked_unterminated_wide_input() {
    unsafe {
        let src = malloc_unterminated_wide(&[b'A' as u32, b'B' as u32]);
        let mut dst = [0u8; 8];

        set_errno(0);
        let n = wcstombs(dst.as_mut_ptr(), src, dst.len());
        assert_eq!(n, usize::MAX);
        assert_eq!(errno_value(), libc::EILSEQ);

        free(src.cast());
    }
}

// ── mbsinit / mbrlen ────────────────────────────────────────────────────────

#[test]
fn mbsinit_returns_nonzero_for_null() {
    assert_ne!(unsafe { mbsinit(std::ptr::null()) }, 0);
}

#[test]
fn mbsinit_returns_nonzero_for_initial_state() {
    let state = [0u8; 64]; // Zero-initialized mbstate_t
    assert_ne!(unsafe { mbsinit(state.as_ptr().cast()) }, 0);
}

#[test]
fn mbrlen_measures_multibyte() {
    let _utf8 = utf8_locale();
    let ascii = *b"X";
    let n = unsafe { mbrlen(ascii.as_ptr() as *const c_char, 1, std::ptr::null_mut()) };
    assert_eq!(n, 1);

    let utf8 = [0xC3u8, 0xA9]; // é
    let n = unsafe { mbrlen(utf8.as_ptr() as *const c_char, 2, std::ptr::null_mut()) };
    assert_eq!(n, 2);
}

// ── mbsnrtowcs / wcsnrtombs ────────────────────────────────────────────────

#[test]
fn mbsnrtowcs_converts_bounded() {
    let src_bytes = b"AB\0";
    let mut src_ptr: *const c_char = src_bytes.as_ptr() as *const c_char;
    let mut dst = [0i32; 8];
    let written = unsafe {
        mbsnrtowcs(
            dst.as_mut_ptr(),
            &mut src_ptr as *mut *const c_char,
            3, // nms: max bytes to examine
            dst.len(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(written, 2);
    assert!(src_ptr.is_null()); // Consumed entire string
    assert_eq!(dst[0], b'A' as i32);
    assert_eq!(dst[1], b'B' as i32);
}

#[test]
fn wcsnrtombs_converts_bounded() {
    let src_wcs: [libc::wchar_t; 3] = [b'A' as libc::wchar_t, b'B' as libc::wchar_t, 0];
    let mut src_ptr: *const libc::wchar_t = src_wcs.as_ptr();
    let mut dst = [0i8; 8];
    // nwc=3 allows processing through the NUL terminator
    let written = unsafe {
        wcsnrtombs(
            dst.as_mut_ptr(),
            &mut src_ptr,
            3,
            dst.len(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(written, 2);
    assert!(src_ptr.is_null()); // NUL was reached → src set to null
    assert_eq!(dst[0] as u8, b'A');
    assert_eq!(dst[1] as u8, b'B');
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn wcsnrtombs_rejects_tracked_source_shorter_than_nwc() {
    unsafe {
        let src = malloc_unterminated_wide(&[b'A' as u32, b'B' as u32]);
        let mut src_ptr = src.cast::<libc::wchar_t>() as *const libc::wchar_t;
        let mut dst = [0_i8; 8];

        set_errno(0);
        let written = wcsnrtombs(
            dst.as_mut_ptr(),
            &mut src_ptr,
            3,
            dst.len(),
            std::ptr::null_mut(),
        );
        assert_eq!(written, usize::MAX);
        assert_eq!(errno_value(), libc::EILSEQ);

        free(src.cast());
    }
}

// ── basename / dirname ──────────────────────────────────────────────────────

#[test]
fn basename_extracts_filename() {
    let mut path = b"/usr/lib/libm.so\0".to_vec();
    let result = unsafe { basename(path.as_mut_ptr() as *mut c_char) };
    assert!(!result.is_null());
    let name = unsafe { CStr::from_ptr(result) }.to_bytes();
    assert_eq!(name, b"libm.so");
}

#[test]
fn basename_handles_trailing_slash() {
    let mut path = b"/usr/lib/\0".to_vec();
    let result = unsafe { basename(path.as_mut_ptr() as *mut c_char) };
    assert!(!result.is_null());
    let name = unsafe { CStr::from_ptr(result) }.to_bytes();
    // The bare `basename` symbol is the GNU variant (POSIX is __xpg_basename):
    // it returns the component after the LAST '/', so a trailing-slash path
    // yields "" — it does NOT strip trailing slashes.
    assert_eq!(name, b"");
}

#[test]
fn dirname_extracts_directory() {
    let mut path = b"/usr/lib/libm.so\0".to_vec();
    let result = unsafe { dirname(path.as_mut_ptr() as *mut c_char) };
    assert!(!result.is_null());
    let dir = unsafe { CStr::from_ptr(result) }.to_bytes();
    assert_eq!(dir, b"/usr/lib");
}

#[test]
fn dirname_root_path() {
    let mut path = b"/foo\0".to_vec();
    let result = unsafe { dirname(path.as_mut_ptr() as *mut c_char) };
    assert!(!result.is_null());
    let dir = unsafe { CStr::from_ptr(result) }.to_bytes();
    assert_eq!(dir, b"/");
}

#[test]
fn dirname_no_slash() {
    let mut path = b"file.txt\0".to_vec();
    let result = unsafe { dirname(path.as_mut_ptr() as *mut c_char) };
    assert!(!result.is_null());
    let dir = unsafe { CStr::from_ptr(result) }.to_bytes();
    assert_eq!(dir, b".");
}

// ── swprintf / swscanf ─────────────────────────────────────────────────────

#[test]
fn swprintf_formats_integer() {
    let mut buf = [0u32; 32];
    // Format: "%d"
    let fmt = [b'%' as u32, b'd' as u32, 0];
    let n = unsafe {
        swprintf(
            buf.as_mut_ptr() as *mut libc::wchar_t,
            32,
            fmt.as_ptr() as *const libc::wchar_t,
            42i32,
        )
    };
    assert!(n > 0);
    let rendered: Vec<u8> = buf[..n as usize].iter().map(|&c| c as u8).collect();
    assert_eq!(rendered, b"42");
}

#[test]
fn swprintf_formats_string() {
    let mut buf = [0u32; 32];
    // Format: "%s" (narrow string)
    let fmt = [b'%' as u32, b's' as u32, 0];
    let n = unsafe {
        swprintf(
            buf.as_mut_ptr() as *mut libc::wchar_t,
            32,
            fmt.as_ptr() as *const libc::wchar_t,
            c"hi".as_ptr(),
        )
    };
    assert!(n > 0);
    let rendered: Vec<u8> = buf[..n as usize].iter().map(|&c| c as u8).collect();
    assert_eq!(rendered, b"hi");
}

#[test]
fn swscanf_parses_integer() {
    let input = wstr(b"42 hello");
    let mut val: c_int = 0;
    let n = unsafe {
        swscanf(
            input.as_ptr() as *const libc::wchar_t,
            wstr(b"%d").as_ptr() as *const libc::wchar_t,
            &mut val as *mut c_int,
        )
    };
    assert_eq!(n, 1);
    assert_eq!(val, 42);
}

#[test]
fn wide_vscanf_null_va_list_fails_closed() {
    let input = wstr(b"42");
    let fmt = wstr(b"%d");

    let rc = unsafe {
        vswscanf(
            input.as_ptr() as *const libc::wchar_t,
            fmt.as_ptr() as *const libc::wchar_t,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, libc::EOF);

    let rc = unsafe { vwscanf(fmt.as_ptr() as *const libc::wchar_t, std::ptr::null_mut()) };
    assert_eq!(rc, libc::EOF);

    let rc = unsafe {
        vfwscanf(
            std::ptr::null_mut(),
            fmt.as_ptr() as *const libc::wchar_t,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, libc::EOF);
}

// ── c32rtomb / mbrtoc32 ────────────────────────────────────────────────────

#[test]
fn c32rtomb_encodes_ascii() {
    let mut buf = [0i8; 4];
    let n = unsafe { c32rtomb(buf.as_mut_ptr(), b'A' as u32, std::ptr::null_mut()) };
    assert_eq!(n, 1);
    assert_eq!(buf[0] as u8, b'A');
}

#[test]
fn c32rtomb_encodes_multibyte() {
    let _utf8 = utf8_locale();
    let mut buf = [0i8; 4];
    let n = unsafe { c32rtomb(buf.as_mut_ptr(), 'é' as u32, std::ptr::null_mut()) };
    assert_eq!(n, 2);
    assert_eq!(buf[0] as u8, 0xC3);
    assert_eq!(buf[1] as u8, 0xA9);
}

#[test]
fn mbrtoc32_decodes_ascii() {
    let mut c32: u32 = 0;
    let input = [b'X' as i8];
    let n = unsafe { mbrtoc32(&mut c32, input.as_ptr(), 1, std::ptr::null_mut()) };
    assert_eq!(n, 1);
    assert_eq!(c32, b'X' as u32);
}

#[test]
fn mbrtoc32_decodes_multibyte() {
    let _utf8 = utf8_locale();
    let mut c32: u32 = 0;
    let input = [0xC3u8 as i8, 0xA9u8 as i8]; // é
    let n = unsafe { mbrtoc32(&mut c32, input.as_ptr(), 2, std::ptr::null_mut()) };
    assert_eq!(n, 2);
    assert_eq!(c32, 'é' as u32);
}

// ── c16rtomb / mbrtoc16 ────────────────────────────────────────────────────

#[test]
fn c16rtomb_encodes_bmp_char() {
    let mut buf = [0i8; 4];
    let n = unsafe { c16rtomb(buf.as_mut_ptr(), b'A' as u16, std::ptr::null_mut()) };
    assert_eq!(n, 1);
    assert_eq!(buf[0] as u8, b'A');
}

#[test]
fn mbrtoc16_decodes_ascii() {
    let mut c16: u16 = 0;
    let input = [b'X' as i8];
    let n = unsafe { mbrtoc16(&mut c16, input.as_ptr(), 1, std::ptr::null_mut()) };
    assert_eq!(n, 1);
    assert_eq!(c16, b'X' as u16);
}

// ── Locale _l conversion variants ───────────────────────────────────────────

#[test]
fn wcsto_l_c_locale_variants_match_base() {
    let signed = wstr(b"-123x");
    let unsigned = wstr(b"255z");
    let mut end: *mut libc::wchar_t = std::ptr::null_mut();
    // SAFETY: *_l conversions require a live locale_t, not a null placeholder.
    let loc = unsafe {
        frankenlibc_abi::locale_abi::newlocale(
            libc::LC_ALL_MASK,
            c"C".as_ptr(),
            std::ptr::null_mut(),
        )
    };
    assert!(!loc.is_null());

    let long = unsafe { wcstol_l(signed.as_ptr() as *const libc::wchar_t, &mut end, 10, loc) };
    assert_eq!(long, -123);
    assert_eq!(
        unsafe { end.offset_from(signed.as_ptr() as *mut libc::wchar_t) },
        4
    );

    end = std::ptr::null_mut();
    let long_long =
        unsafe { wcstoll_l(signed.as_ptr() as *const libc::wchar_t, &mut end, 10, loc) };
    assert_eq!(long_long, -123);
    assert_eq!(
        unsafe { end.offset_from(signed.as_ptr() as *mut libc::wchar_t) },
        4
    );

    end = std::ptr::null_mut();
    let ulong = unsafe { wcstoul_l(unsigned.as_ptr() as *const libc::wchar_t, &mut end, 10, loc) };
    assert_eq!(ulong, 255);
    assert_eq!(
        unsafe { end.offset_from(unsigned.as_ptr() as *mut libc::wchar_t) },
        3
    );

    end = std::ptr::null_mut();
    let ulong_long =
        unsafe { wcstoull_l(unsigned.as_ptr() as *const libc::wchar_t, &mut end, 10, loc) };
    assert_eq!(ulong_long, 255);
    assert_eq!(
        unsafe { end.offset_from(unsigned.as_ptr() as *mut libc::wchar_t) },
        3
    );
    // SAFETY: all conversions have completed and this test owns the handle.
    unsafe { frankenlibc_abi::locale_abi::freelocale(loc) };
}

#[test]
fn wcstod_l_c_locale_matches_base() {
    let input = wstr(b"2.5");
    let mut end: *mut libc::wchar_t = std::ptr::null_mut();
    // SAFETY: use the same valid GNU locale contract as the integer family.
    let loc = unsafe {
        frankenlibc_abi::locale_abi::newlocale(
            libc::LC_ALL_MASK,
            c"C".as_ptr(),
            std::ptr::null_mut(),
        )
    };
    assert!(!loc.is_null());
    let v = unsafe { wcstod_l(input.as_ptr() as *const libc::wchar_t, &mut end, loc) };
    assert!((v - 2.5).abs() < 1e-10);
    // SAFETY: the conversion has completed and this test owns the handle.
    unsafe { frankenlibc_abi::locale_abi::freelocale(loc) };
}

// ── Existing tests (preserved) ──────────────────────────────────────────────

#[test]
fn mkstemp_creates_unique_file_and_rewrites_template() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock should be after unix epoch")
        .as_nanos();
    let mut template = format!("/tmp/frankenlibc-wchar-mkstemp-{stamp}-XXXXXX\0").into_bytes();

    let fd = unsafe { mkstemp(template.as_mut_ptr().cast()) };
    assert!(fd >= 0);

    let path = unsafe { CStr::from_ptr(template.as_ptr().cast()) }
        .to_string_lossy()
        .into_owned();
    assert!(!path.ends_with("XXXXXX"));

    assert_eq!(unsafe { libc::close(fd) }, 0);
    let _ = std::fs::remove_file(path);
}

#[test]
fn realpath_resolves_existing_path_into_caller_buffer() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock should be after unix epoch")
        .as_nanos();
    let base = std::env::temp_dir().join(format!("frankenlibc-realpath-{stamp}"));
    let nested = base.join("sub");
    std::fs::create_dir_all(&nested).expect("create temp test dir");
    let file = nested.join("x.txt");
    std::fs::write(&file, b"ok").expect("write temp test file");

    let input = std::ffi::CString::new(format!("{}/sub/../sub/x.txt", base.to_string_lossy()))
        .expect("path should not contain NUL");
    let expected = std::fs::canonicalize(&file).expect("canonicalize expected file");

    let mut out = vec![0_i8; 4096];
    let result = unsafe { realpath(input.as_ptr(), out.as_mut_ptr()) };
    assert_eq!(result, out.as_mut_ptr());
    assert!(!result.is_null());

    let resolved = unsafe { CStr::from_ptr(result) }
        .to_string_lossy()
        .into_owned();
    assert_eq!(resolved, expected.to_string_lossy());

    let _ = std::fs::remove_file(file);
    let _ = std::fs::remove_dir(nested);
    let _ = std::fs::remove_dir(base);
}

#[test]
fn wcsnlen_stops_at_nul_and_bound() {
    let value: [libc::wchar_t; 4] = [
        b'a' as libc::wchar_t,
        b'b' as libc::wchar_t,
        0,
        b'c' as libc::wchar_t,
    ];

    assert_eq!(unsafe { wcsnlen(value.as_ptr(), 8) }, 2);
    assert_eq!(unsafe { wcsnlen(value.as_ptr(), 1) }, 1);
}

#[test]
fn wcswidth_reports_width_and_nonprintable() {
    let _utf8 = utf8_locale();
    let printable: [libc::wchar_t; 3] = [b'A' as libc::wchar_t, 0x754c_i32, 0];
    let non_printable: [libc::wchar_t; 2] = [0x07, 0];

    assert_eq!(unsafe { wcswidth(printable.as_ptr(), 8) }, 3);
    assert_eq!(unsafe { wcswidth(printable.as_ptr(), 1) }, 1);
    assert_eq!(unsafe { wcswidth(non_printable.as_ptr(), 8) }, -1);
}

#[test]
fn wctob_and_btowc_roundtrip_ascii_only() {
    assert_eq!(unsafe { wctob(b'Z' as u32) }, b'Z' as i32);
    assert_eq!(unsafe { wctob(0x80) }, libc::EOF);
    assert_eq!(unsafe { btowc(libc::EOF) }, u32::MAX);
    assert_eq!(unsafe { btowc(b'Z' as i32) }, b'Z' as u32);
    assert_eq!(unsafe { btowc(0x80) }, u32::MAX);
}

#[test]
fn wcrtomb_encodes_ascii_and_reports_invalid() {
    let mut out = [0_i8; 4];

    let n = unsafe {
        wcrtomb(
            out.as_mut_ptr(),
            b'A' as libc::wchar_t,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(n, 1);
    assert_eq!(out[0] as u8, b'A');

    // Reject a genuinely invalid wide char. NOTE: U+110000 is NOT a valid
    // rejection target here — this host's glibc UTF-8 encoder is RFC 2279
    // (MB_CUR_MAX 6) and encodes code points up to U+7FFFFFFF, so it returns a
    // 4-byte sequence for U+110000 (matched by wchar_core::wctomb and verified
    // in conformance_diff_mbtowc_wctomb.rs). A UTF-16 surrogate, however, is
    // invalid under both RFC 2279 and RFC 3629 and is rejected by both.
    set_errno(0);
    let invalid = unsafe { wcrtomb(out.as_mut_ptr(), 0xD800_i32, std::ptr::null_mut()) };
    assert_eq!(invalid, usize::MAX);
    assert_eq!(errno_value(), libc::EILSEQ);
}

#[test]
fn mbrtowc_handles_success_incomplete_and_invalid() {
    let _utf8 = utf8_locale();
    let mut wc: libc::wchar_t = 0;
    let ascii = [b'Z' as i8];

    let ok = unsafe {
        mbrtowc(
            &mut wc as *mut libc::wchar_t,
            ascii.as_ptr(),
            ascii.len(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(ok, 1);
    assert_eq!(wc as u32, b'Z' as u32);

    let incomplete = [0xC3_u8 as i8];
    let short = unsafe {
        mbrtowc(
            &mut wc as *mut libc::wchar_t,
            incomplete.as_ptr(),
            incomplete.len(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(short, usize::MAX - 1);

    let invalid = [0xFF_u8 as i8];
    set_errno(0);
    let bad = unsafe {
        mbrtowc(
            &mut wc as *mut libc::wchar_t,
            invalid.as_ptr(),
            invalid.len(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(bad, usize::MAX);
    assert_eq!(errno_value(), libc::EILSEQ);
}

#[test]
fn mbsrtowcs_converts_and_updates_source_pointer() {
    let _utf8 = utf8_locale();
    let src = [0xC3_u8 as i8, 0xA9_u8 as i8, b'A' as i8, 0];
    let mut src_ptr = src.as_ptr();
    let mut dst = [0_i32; 8];

    let written = unsafe {
        mbsrtowcs(
            dst.as_mut_ptr(),
            &mut src_ptr as *mut *const i8,
            dst.len(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(written, 2);
    assert!(src_ptr.is_null());
    assert_eq!(dst[0] as u32, 'é' as u32);
    assert_eq!(dst[1] as u32, 'A' as u32);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn mbsrtowcs_rejects_unterminated_known_input() {
    unsafe {
        let src = malloc(2).cast::<i8>();
        assert!(!src.is_null());
        std::ptr::copy_nonoverlapping(b"AZ".as_ptr().cast::<i8>(), src, 2);

        let mut src_ptr = src as *const i8;
        let mut dst = [0_i32; 4];
        set_errno(0);
        let written = mbsrtowcs(
            dst.as_mut_ptr(),
            &mut src_ptr as *mut *const i8,
            dst.len(),
            std::ptr::null_mut(),
        );
        assert_eq!(written, usize::MAX);
        assert_eq!(errno_value(), libc::EILSEQ);
        assert_eq!(src_ptr, src as *const i8);

        free(src.cast());
    }
}

#[test]
fn wcsrtombs_converts_and_updates_source_pointer() {
    let _utf8 = utf8_locale();
    let src = [b'A' as i32, 0x754c_i32, 0];
    let mut src_ptr = src.as_ptr();
    let mut dst = [0_i8; 16];

    let written = unsafe {
        wcsrtombs(
            dst.as_mut_ptr(),
            &mut src_ptr as *mut *const i32,
            dst.len(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(written, 4);
    assert!(src_ptr.is_null());
    assert_eq!(dst[0] as u8, b'A');
    assert_eq!(dst[1] as u8, 0xE7);
    assert_eq!(dst[2] as u8, 0x95);
    assert_eq!(dst[3] as u8, 0x8C);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn wcsrtombs_rejects_tracked_unterminated_wide_input() {
    unsafe {
        let src = malloc_unterminated_wide(&[b'A' as u32, b'B' as u32]);
        let mut src_ptr = src.cast::<libc::wchar_t>() as *const libc::wchar_t;
        let original = src_ptr;
        let mut dst = [0_i8; 8];

        set_errno(0);
        let written = wcsrtombs(
            dst.as_mut_ptr(),
            &mut src_ptr,
            dst.len(),
            std::ptr::null_mut(),
        );
        assert_eq!(written, usize::MAX);
        assert_eq!(errno_value(), libc::EILSEQ);
        assert_eq!(src_ptr, original);

        free(src.cast());
    }
}

#[test]
fn wcstol_parses_and_updates_endptr() {
    let input: [libc::wchar_t; 6] = [
        b' ' as libc::wchar_t,
        b'-' as libc::wchar_t,
        b'1' as libc::wchar_t,
        b'2' as libc::wchar_t,
        b'x' as libc::wchar_t,
        0,
    ];
    let mut end: *mut libc::wchar_t = std::ptr::null_mut();

    let value = unsafe { wcstol(input.as_ptr(), &mut end as *mut *mut libc::wchar_t, 10) };
    assert_eq!(value, -12);
    assert_eq!(
        unsafe { end.offset_from(input.as_ptr() as *mut libc::wchar_t) },
        4
    );

    set_errno(0);
    // glibc validates the base before any parsing and leaves *endptr UNTOUCHED
    // on an invalid base (it never writes it) — it does NOT set it to nptr.
    let sentinel = 0xdead_beef_usize as *mut libc::wchar_t;
    end = sentinel;
    let invalid_base = unsafe { wcstol(input.as_ptr(), &mut end as *mut *mut libc::wchar_t, 1) };
    assert_eq!(invalid_base, 0);
    assert_eq!(errno_value(), libc::EINVAL);
    assert_eq!(
        end, sentinel,
        "endptr must be left untouched on invalid base"
    );
}

#[test]
fn wcstoul_reports_overflow_and_aliases_follow() {
    let digits = "18446744073709551616";
    let mut wide: Vec<libc::wchar_t> = digits.bytes().map(|b| b as libc::wchar_t).collect();
    wide.push(0);

    let mut end: *mut libc::wchar_t = std::ptr::null_mut();
    set_errno(0);
    let value = unsafe { wcstoul(wide.as_ptr(), &mut end as *mut *mut libc::wchar_t, 10) };
    assert_eq!(value as u64, u64::MAX);
    assert_eq!(errno_value(), libc::ERANGE);
    assert_eq!(
        unsafe { end.offset_from(wide.as_ptr() as *mut libc::wchar_t) },
        digits.len() as isize
    );

    end = std::ptr::null_mut();
    set_errno(0);
    let alias = unsafe { wcstoull(wide.as_ptr(), &mut end as *mut *mut libc::wchar_t, 10) };
    assert_eq!(alias, u64::MAX);
    assert_eq!(errno_value(), libc::ERANGE);
}

#[test]
fn wcstod_family_parses_ascii_and_updates_endptr() {
    let input: [libc::wchar_t; 6] = [
        b'1' as libc::wchar_t,
        b'2' as libc::wchar_t,
        b'.' as libc::wchar_t,
        b'5' as libc::wchar_t,
        b'Z' as libc::wchar_t,
        0,
    ];
    let mut end: *mut libc::wchar_t = std::ptr::null_mut();

    let d = unsafe { wcstod(input.as_ptr(), &mut end as *mut *mut libc::wchar_t) };
    assert!((d - 12.5).abs() < 1e-10);
    assert_eq!(
        unsafe { end.offset_from(input.as_ptr() as *mut libc::wchar_t) },
        4
    );

    end = std::ptr::null_mut();
    let f = unsafe { wcstof(input.as_ptr(), &mut end as *mut *mut libc::wchar_t) };
    assert!((f - 12.5_f32).abs() < 1e-5);
    assert_eq!(
        unsafe { end.offset_from(input.as_ptr() as *mut libc::wchar_t) },
        4
    );

    // `wcstold` is now a naked shim returning in ST(0), which Rust has no type
    // for, so the value is checked through `wcstold_into` — the same path minus
    // the one `fld` that hands the result to a C caller. 12.5 is exponent field
    // 0x4002 with significand 0xc800000000000000, as glibc's own wcstold
    // produces.
    end = std::ptr::null_mut();
    let mut ld_bytes = [0u8; 10];
    unsafe {
        wcstold_into(
            input.as_ptr(),
            &mut end as *mut *mut libc::wchar_t,
            ld_bytes.as_mut_ptr(),
        )
    };
    assert_eq!(
        u64::from_le_bytes(ld_bytes[..8].try_into().unwrap()),
        0xc800_0000_0000_0000
    );
    assert_eq!(u16::from_le_bytes([ld_bytes[8], ld_bytes[9]]), 0x4002);

    let halfway = wstr(b"1.0000000596046447753906251");
    end = std::ptr::null_mut();
    let rounded = unsafe {
        wcstof(
            halfway.as_ptr() as *const libc::wchar_t,
            &mut end as *mut *mut libc::wchar_t,
        )
    };
    assert_eq!(rounded.to_bits(), 0x3f80_0001);
    assert_eq!(
        unsafe { end.offset_from(halfway.as_ptr() as *mut libc::wchar_t) },
        27
    );

    let signed: [libc::wchar_t; 4] = [
        b'-' as libc::wchar_t,
        b'7' as libc::wchar_t,
        b'9' as libc::wchar_t,
        0,
    ];
    end = std::ptr::null_mut();
    let ll = unsafe { wcstoll(signed.as_ptr(), &mut end as *mut *mut libc::wchar_t, 10) };
    assert_eq!(ll, -79);
}

#[test]
fn wcscoll_and_wcsxfrm_follow_c_locale_contract() {
    let a: [libc::wchar_t; 3] = [b'a' as libc::wchar_t, b'b' as libc::wchar_t, 0];
    let b: [libc::wchar_t; 3] = [b'a' as libc::wchar_t, b'c' as libc::wchar_t, 0];

    assert!(unsafe { wcscoll(a.as_ptr(), b.as_ptr()) } < 0);
    assert!(unsafe { wcscoll(b.as_ptr(), a.as_ptr()) } > 0);
    assert_eq!(unsafe { wcscoll(a.as_ptr(), a.as_ptr()) }, 0);

    let src: [libc::wchar_t; 4] = [
        b'a' as libc::wchar_t,
        b'b' as libc::wchar_t,
        b'c' as libc::wchar_t,
        0,
    ];
    let mut dst = [0_i32; 2];
    let needed = unsafe { wcsxfrm(dst.as_mut_ptr(), src.as_ptr(), dst.len()) };
    // glibc fills min(n, src_len+1) chars and only NUL-terminates if it fits;
    // here n(2) <= src_len(3), so both transform chars are written and the
    // prefix is left UNTERMINATED (no room for a NUL).
    assert_eq!(needed, 3);
    assert_eq!(dst[0] as u8, b'a');
    assert_eq!(dst[1] as u8, b'b');
}

#[test]
fn wcsftime_formats_via_native_bridge() {
    let mut out = [0_i32; 32];
    let fmt: [libc::wchar_t; 9] = [
        b'%' as libc::wchar_t,
        b'Y' as libc::wchar_t,
        b'-' as libc::wchar_t,
        b'%' as libc::wchar_t,
        b'm' as libc::wchar_t,
        b'-' as libc::wchar_t,
        b'%' as libc::wchar_t,
        b'd' as libc::wchar_t,
        0,
    ];

    let tm = libc::tm {
        tm_sec: 5,
        tm_min: 4,
        tm_hour: 3,
        tm_mday: 2,
        tm_mon: 0,
        tm_year: 126,
        tm_wday: 5,
        tm_yday: 1,
        tm_isdst: 0,
        tm_gmtoff: 0,
        tm_zone: std::ptr::null(),
    };

    let written = unsafe {
        wcsftime(
            out.as_mut_ptr(),
            out.len(),
            fmt.as_ptr(),
            &tm as *const libc::tm as *const c_void,
        )
    };
    assert_eq!(written, 10);
    let rendered: Vec<u32> = out[..written].iter().map(|&ch| ch as u32).collect();
    assert_eq!(
        rendered,
        "2026-01-02".bytes().map(u32::from).collect::<Vec<_>>()
    );
}

#[test]
fn wcsftime_exact_iso_alias_uses_fixed_width_contract() {
    let fmt: [libc::wchar_t; 6] = [
        b'%' as libc::wchar_t,
        b'F' as libc::wchar_t,
        b'T' as libc::wchar_t,
        b'%' as libc::wchar_t,
        b'T' as libc::wchar_t,
        0,
    ];
    let tm = libc::tm {
        tm_sec: 5,
        tm_min: 4,
        tm_hour: 3,
        tm_mday: 2,
        tm_mon: 0,
        tm_year: 126,
        tm_wday: 5,
        tm_yday: 1,
        tm_isdst: 0,
        tm_gmtoff: 0,
        tm_zone: std::ptr::null(),
    };

    let mut exact_fit = [b'?' as libc::wchar_t; 19];
    assert_eq!(
        unsafe {
            wcsftime(
                exact_fit.as_mut_ptr(),
                exact_fit.len(),
                fmt.as_ptr(),
                &tm as *const libc::tm as *const c_void,
            )
        },
        0
    );

    let mut out = [0_i32; 20];
    let written = unsafe {
        wcsftime(
            out.as_mut_ptr(),
            out.len(),
            fmt.as_ptr(),
            &tm as *const libc::tm as *const c_void,
        )
    };
    assert_eq!(written, 19);
    let rendered: Vec<u32> = out[..written].iter().map(|&ch| ch as u32).collect();
    assert_eq!(
        rendered,
        "2026-01-02T03:04:05"
            .bytes()
            .map(u32::from)
            .collect::<Vec<_>>()
    );
    assert_eq!(out[written], 0);
}

#[test]
fn wcsftime_l_null_locale_matches_base() {
    let mut out = [0_i32; 32];
    let fmt: [libc::wchar_t; 9] = [
        b'%' as libc::wchar_t,
        b'Y' as libc::wchar_t,
        b'-' as libc::wchar_t,
        b'%' as libc::wchar_t,
        b'm' as libc::wchar_t,
        b'-' as libc::wchar_t,
        b'%' as libc::wchar_t,
        b'd' as libc::wchar_t,
        0,
    ];

    let tm = libc::tm {
        tm_sec: 5,
        tm_min: 4,
        tm_hour: 3,
        tm_mday: 2,
        tm_mon: 0,
        tm_year: 126,
        tm_wday: 5,
        tm_yday: 1,
        tm_isdst: 0,
        tm_gmtoff: 0,
        tm_zone: std::ptr::null(),
    };

    let written = unsafe {
        wcsftime_l(
            out.as_mut_ptr(),
            out.len(),
            fmt.as_ptr(),
            &tm as *const libc::tm as *const c_void,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(written, 10);
    let rendered: Vec<u32> = out[..written].iter().map(|&ch| ch as u32).collect();
    assert_eq!(
        rendered,
        "2026-01-02".bytes().map(u32::from).collect::<Vec<_>>()
    );
}

#[test]
fn wide_stream_char_roundtrip_and_pushback() {
    let _utf8 = utf8_locale();
    let stream = unsafe { frankenlibc_abi::stdio_abi::tmpfile() };
    assert!(!stream.is_null());

    assert_eq!(unsafe { fputwc('é' as u32, stream) }, 'é' as u32);
    assert_eq!(unsafe { fputwc('A' as u32, stream) }, 'A' as u32);
    assert_eq!(
        unsafe { frankenlibc_abi::stdio_abi::fseek(stream, 0, libc::SEEK_SET) },
        0
    );

    assert_eq!(unsafe { fgetwc(stream) }, 'é' as u32);
    assert_eq!(unsafe { fgetwc(stream) }, 'A' as u32);
    assert_eq!(unsafe { fgetwc(stream) }, u32::MAX); // WEOF

    assert_eq!(
        unsafe { frankenlibc_abi::stdio_abi::fseek(stream, 0, libc::SEEK_SET) },
        0
    );
    assert_eq!(unsafe { ungetwc('Z' as u32, stream) }, 'Z' as u32);
    assert_eq!(unsafe { fgetwc(stream) }, 'Z' as u32);
    assert_eq!(unsafe { fgetwc(stream) }, 'é' as u32);

    assert_eq!(unsafe { frankenlibc_abi::stdio_abi::fclose(stream) }, 0);
}

#[test]
fn wide_stream_getwc_putwc_aliases_roundtrip() {
    let stream = unsafe { frankenlibc_abi::stdio_abi::tmpfile() };
    assert!(!stream.is_null());

    assert_eq!(
        unsafe { putwc('R' as libc::wchar_t, stream.cast::<libc::FILE>()) },
        'R' as u32
    );
    assert_eq!(unsafe { putwc_unlocked('S' as u32, stream) }, 'S' as u32);
    assert_eq!(
        unsafe { frankenlibc_abi::stdio_abi::fseek(stream, 0, libc::SEEK_SET) },
        0
    );

    assert_eq!(unsafe { getwc(stream.cast::<libc::FILE>()) }, 'R' as u32);
    assert_eq!(
        unsafe { getwc_unlocked(stream.cast::<libc::FILE>()) },
        'S' as u32
    );
    assert_eq!(
        unsafe { getwc_unlocked(stream.cast::<libc::FILE>()) },
        u32::MAX
    );

    assert_eq!(unsafe { frankenlibc_abi::stdio_abi::fclose(stream) }, 0);
}

#[test]
fn wide_stdio_unlocked_aliases_use_redirected_globals() {
    let in_stream = unsafe { frankenlibc_abi::stdio_abi::tmpfile() };
    let out_stream = unsafe { frankenlibc_abi::stdio_abi::tmpfile() };
    assert!(!in_stream.is_null());
    assert!(!out_stream.is_null());

    assert_eq!(unsafe { fputwc('Q' as u32, in_stream) }, 'Q' as u32);
    assert_eq!(
        unsafe { frankenlibc_abi::stdio_abi::fseek(in_stream, 0, libc::SEEK_SET) },
        0
    );

    {
        let _stdio = unsafe { StdioGlobalStreamGuard::install(in_stream, out_stream) };
        assert_eq!(unsafe { getwchar_unlocked() }, 'Q' as u32);
        assert_eq!(unsafe { putwchar_unlocked('Z' as u32) }, 'Z' as u32);
    }

    assert_eq!(
        unsafe { frankenlibc_abi::stdio_abi::fseek(out_stream, 0, libc::SEEK_SET) },
        0
    );
    assert_eq!(unsafe { fgetwc(out_stream) }, 'Z' as u32);

    assert_eq!(unsafe { frankenlibc_abi::stdio_abi::fclose(in_stream) }, 0);
    assert_eq!(unsafe { frankenlibc_abi::stdio_abi::fclose(out_stream) }, 0);
}

#[test]
fn wide_stream_string_io_handles_newline_splitting() {
    let stream = unsafe { frankenlibc_abi::stdio_abi::tmpfile() };
    assert!(!stream.is_null());

    let src: [libc::wchar_t; 9] = [
        b'h' as libc::wchar_t,
        b'i' as libc::wchar_t,
        b'\n' as libc::wchar_t,
        b't' as libc::wchar_t,
        b'h' as libc::wchar_t,
        b'e' as libc::wchar_t,
        b'r' as libc::wchar_t,
        b'e' as libc::wchar_t,
        0,
    ];

    assert_eq!(unsafe { fputws(src.as_ptr(), stream) }, 0);
    assert_eq!(
        unsafe { frankenlibc_abi::stdio_abi::fseek(stream, 0, libc::SEEK_SET) },
        0
    );

    let mut buf = [0_i32; 16];
    let first = unsafe { fgetws(buf.as_mut_ptr(), buf.len() as i32, stream) };
    assert!(!first.is_null());
    let first_len = buf.iter().position(|&ch| ch == 0).unwrap_or(buf.len());
    let first_text: Vec<u8> = buf[..first_len].iter().map(|&ch| ch as u8).collect();
    assert_eq!(first_text, b"hi\n");

    buf.fill(0);
    let second = unsafe { fgetws(buf.as_mut_ptr(), buf.len() as i32, stream) };
    assert!(!second.is_null());
    let second_len = buf.iter().position(|&ch| ch == 0).unwrap_or(buf.len());
    let second_text: Vec<u8> = buf[..second_len].iter().map(|&ch| ch as u8).collect();
    assert_eq!(second_text, b"there");

    assert!(unsafe { fgetws(buf.as_mut_ptr(), buf.len() as i32, stream) }.is_null());

    assert_eq!(unsafe { frankenlibc_abi::stdio_abi::fclose(stream) }, 0);
}

#[test]
fn open_wmemstream_flushes_wide_buffer_and_reports_orientation() {
    let _utf8 = utf8_locale();
    let mut buf: *mut u32 = std::ptr::null_mut();
    let mut size = 0usize;
    let stream = unsafe { open_wmemstream(&mut buf, &mut size) };
    assert!(!stream.is_null());
    assert!(!buf.is_null());
    assert_eq!(size, 0);
    assert!(verify_native_file(stream).is_some());
    assert_eq!(unsafe { frankenlibc_abi::stdio_abi::fileno(stream) }, -1);

    assert!(unsafe { fwide(stream, 0) } > 0);
    assert!(unsafe { fwide(stream, -1) } > 0);

    assert_eq!(unsafe { fputwc('é' as u32, stream) }, 'é' as u32);
    assert_eq!(unsafe { fputwc('A' as u32, stream) }, 'A' as u32);
    assert_eq!(unsafe { frankenlibc_abi::stdio_abi::fflush(stream) }, 0);

    assert_eq!(size, 2);
    let written = unsafe { std::slice::from_raw_parts(buf, size + 1) };
    assert_eq!(written[0], 'é' as u32);
    assert_eq!(written[1], 'A' as u32);
    assert_eq!(written[2], 0);

    assert_eq!(unsafe { frankenlibc_abi::stdio_abi::fclose(stream) }, 0);
    assert!(verify_native_file(stream).is_none());
    assert_eq!(size, 2);
    let written = unsafe { std::slice::from_raw_parts(buf, size + 1) };
    assert_eq!(written[0], 'é' as u32);
    assert_eq!(written[1], 'A' as u32);
    assert_eq!(written[2], 0);

    unsafe { frankenlibc_abi::malloc_abi::free(buf.cast::<c_void>()) };
}

// ---------------------------------------------------------------------------
// fgetwln (NetBSD libutil wide-char line reader)
// ---------------------------------------------------------------------------

#[test]
fn fgetwln_reads_two_lines_then_eof() {
    let stream = unsafe { frankenlibc_abi::stdio_abi::tmpfile() };
    assert!(!stream.is_null());

    let src: [libc::wchar_t; 14] = [
        b'h' as libc::wchar_t,
        b'i' as libc::wchar_t,
        b'\n' as libc::wchar_t,
        b'b' as libc::wchar_t,
        b'y' as libc::wchar_t,
        b'e' as libc::wchar_t,
        b'\n' as libc::wchar_t,
        b'l' as libc::wchar_t,
        b'a' as libc::wchar_t,
        b's' as libc::wchar_t,
        b't' as libc::wchar_t,
        0,
        0,
        0,
    ];
    assert_eq!(unsafe { fputws(src.as_ptr(), stream) }, 0);
    assert_eq!(
        unsafe { frankenlibc_abi::stdio_abi::fseek(stream, 0, libc::SEEK_SET) },
        0
    );

    // Line 1: "hi\n"
    let mut len: usize = 0;
    let p = unsafe { fgetwln(stream, &mut len) };
    assert!(!p.is_null());
    assert_eq!(len, 3);
    let l1 = unsafe { std::slice::from_raw_parts(p, len) };
    assert_eq!(l1[0], b'h' as libc::wchar_t);
    assert_eq!(l1[1], b'i' as libc::wchar_t);
    assert_eq!(l1[2], b'\n' as libc::wchar_t);

    // Line 2: "bye\n"
    let p2 = unsafe { fgetwln(stream, &mut len) };
    assert!(!p2.is_null());
    assert_eq!(len, 4);
    let l2 = unsafe { std::slice::from_raw_parts(p2, len) };
    assert_eq!(l2[0], b'b' as libc::wchar_t);
    assert_eq!(l2[3], b'\n' as libc::wchar_t);

    // Line 3: "last" (no trailing newline)
    let p3 = unsafe { fgetwln(stream, &mut len) };
    assert!(!p3.is_null());
    assert_eq!(len, 4);
    let l3 = unsafe { std::slice::from_raw_parts(p3, len) };
    assert_eq!(l3[0], b'l' as libc::wchar_t);
    assert_eq!(l3[3], b't' as libc::wchar_t);

    // EOF: NULL + len cleared.
    len = 999;
    let p4 = unsafe { fgetwln(stream, &mut len) };
    assert!(p4.is_null());
    assert_eq!(len, 0);

    assert_eq!(unsafe { frankenlibc_abi::stdio_abi::fclose(stream) }, 0);
}

#[test]
fn fgetwln_handles_null_stream() {
    let mut len: usize = 999;
    let p = unsafe { fgetwln(std::ptr::null_mut(), &mut len) };
    assert!(p.is_null());
    assert_eq!(len, 0);
}

#[test]
fn fgetwln_accepts_null_lenp() {
    let stream = unsafe { frankenlibc_abi::stdio_abi::tmpfile() };
    assert!(!stream.is_null());

    let src: [libc::wchar_t; 5] = [
        b'h' as libc::wchar_t,
        b'i' as libc::wchar_t,
        b'\n' as libc::wchar_t,
        0,
        0,
    ];
    assert_eq!(unsafe { fputws(src.as_ptr(), stream) }, 0);
    assert_eq!(
        unsafe { frankenlibc_abi::stdio_abi::fseek(stream, 0, libc::SEEK_SET) },
        0
    );

    let p = unsafe { fgetwln(stream, std::ptr::null_mut()) };
    assert!(!p.is_null());
    // We can still read the bytes; we just need to know the line ends with \n
    // at index 2 (length = 3, but we can't observe length without lenp).
    let s = unsafe { std::slice::from_raw_parts(p, 3) };
    assert_eq!(s[0], b'h' as libc::wchar_t);
    assert_eq!(s[2], b'\n' as libc::wchar_t);

    assert_eq!(unsafe { frankenlibc_abi::stdio_abi::fclose(stream) }, 0);
}

// ---------------------------------------------------------------------------
// bd-xh08pf burn-down: wchar_abi's two inline `#[cfg(test)]` tests never
// compiled — lib.rs declares the module `#[cfg(not(test))]`, so the two cfgs are
// mutually exclusive and they built in neither configuration.
//
// They exercised `wide_to_narrow` / `wide_to_narrow_pooled` / `WPRINTF_FORMAT_BUF`
// directly, all module-private. Reconstructed here through `swprintf`, which is
// the caller that drives that conversion: the wide FORMAT string is what gets
// converted to narrow, so a format carrying an invalid codepoint, and a second
// call reusing the pooled buffer, reach the same code the originals did.
//
// The capacity assertion is dropped: buffer retention has no caller-visible
// consequence beyond producing correct output on the next call, which is exactly
// what the reuse test below asserts.
// ---------------------------------------------------------------------------

/// An invalid codepoint in the wide FORMAT renders as U+FFFD.
///
/// Was `pooled_wide_format_preserves_invalid_codepoint_replacement`, which
/// compared the pooled converter against the fresh one on `<U+110000>`.
#[test]
fn swprintf_wide_format_replaces_invalid_codepoint() {
    let _utf8 = utf8_locale();
    // 0x110000 is one past the Unicode maximum, so it is not a scalar value and
    // cannot be written as a Rust char literal — hence the raw array, as the
    // stranded test also built it.
    let fmt = [b'<' as u32, 0x11_0000u32, b'>' as u32, 0];
    let mut buf = [0u32; 32];
    // SAFETY: `fmt` is NUL-terminated and `buf` has room for the rendering.
    let n = unsafe {
        swprintf(
            buf.as_mut_ptr() as *mut libc::wchar_t,
            32,
            fmt.as_ptr() as *const libc::wchar_t,
        )
    };
    assert!(n > 0, "swprintf should render the literal format");
    let rendered: Vec<u32> = buf[..n as usize].to_vec();
    assert_eq!(
        rendered,
        vec![b'<' as u32, 0xFFFD, b'>' as u32],
        "an invalid codepoint in the wide format must become U+FFFD, not be dropped \
         or emitted raw"
    );
}

/// The pooled format buffer must not leak content between calls.
///
/// Was `pooled_wide_format_matches_fresh_converter_and_reuses_capacity`, whose
/// caller-visible half is that a second, SHORTER format renders correctly after
/// a longer one has grown the pool — a stale tail would show up here.
#[test]
fn swprintf_reused_format_buffer_does_not_leak_between_calls() {
    let long_fmt = [
        b'[' as u32,
        b'%' as u32,
        b'd' as u32,
        b'-' as u32,
        b'-' as u32,
        b'-' as u32,
        b'-' as u32,
        b'-' as u32,
        b'-' as u32,
        b'-' as u32,
        b']' as u32,
        0,
    ];
    let mut buf = [0u32; 64];
    // SAFETY: NUL-terminated format, buffer large enough.
    let n = unsafe {
        swprintf(
            buf.as_mut_ptr() as *mut libc::wchar_t,
            64,
            long_fmt.as_ptr() as *const libc::wchar_t,
            7i32,
        )
    };
    assert!(n > 0);
    let first: Vec<u8> = buf[..n as usize].iter().map(|&c| c as u8).collect();
    assert_eq!(first, b"[7-------]");

    // A shorter format immediately after: if the pooled buffer were reused
    // without being truncated, the tail of the previous format would survive.
    let short_fmt = [b'%' as u32, b'd' as u32, 0];
    let mut buf2 = [0u32; 64];
    // SAFETY: as above.
    let n2 = unsafe {
        swprintf(
            buf2.as_mut_ptr() as *mut libc::wchar_t,
            64,
            short_fmt.as_ptr() as *const libc::wchar_t,
            9i32,
        )
    };
    assert!(n2 > 0);
    let second: Vec<u8> = buf2[..n2 as usize].iter().map(|&c| c as u8).collect();
    assert_eq!(
        second, b"9",
        "the reused format buffer must not carry a tail from the previous call"
    );
}

struct GuardedPages {
    base: *mut u8,
    total_len: usize,
    page_size: usize,
}

impl GuardedPages {
    fn new(readable_pages: usize) -> Self {
        // SAFETY: sysconf(_SC_PAGESIZE) is always safe to call.
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        assert!(page_size >= 4096 && page_size.is_power_of_two());
        let total_len = (readable_pages + 1) * page_size;
        // SAFETY: anonymous private mapping with no fixed address.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                total_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(base, libc::MAP_FAILED, "mmap failed");
        // SAFETY: last page is inside the freshly mapped region.
        let rc = unsafe {
            libc::mprotect(
                base.cast::<u8>().add(readable_pages * page_size).cast(),
                page_size,
                libc::PROT_NONE,
            )
        };
        assert_eq!(rc, 0, "mprotect(PROT_NONE) failed");
        Self {
            base: base.cast::<u8>(),
            total_len,
            page_size,
        }
    }

    fn guard_edge(&self) -> *mut u8 {
        // SAFETY: points to the start of the final PROT_NONE guard page.
        unsafe { self.base.add(self.total_len - self.page_size) }
    }
}

impl Drop for GuardedPages {
    fn drop(&mut self) {
        // SAFETY: `base` and `total_len` came directly from `mmap`.
        unsafe {
            libc::munmap(self.base.cast(), self.total_len);
        }
    }
}

#[test]
fn mbsnrtowcs_stops_before_prot_none_guard_page() {
    let _utf8 = utf8_locale();
    let pages = GuardedPages::new(1);
    let edge = pages.guard_edge();

    // "hi\0" sitting immediately before the PROT_NONE page with nms >> 3.
    unsafe {
        let src_start = edge.sub(3);
        std::ptr::copy_nonoverlapping(c"hi".to_bytes_with_nul().as_ptr(), src_start, 3);

        let mut src_ptr = src_start.cast::<c_char>().cast_const();
        let mut dst = [0 as libc::wchar_t; 16];
        let n = mbsnrtowcs(
            dst.as_mut_ptr(),
            &mut src_ptr,
            100,
            dst.len(),
            std::ptr::null_mut(),
        );
        assert_eq!(n, 2);
        assert!(src_ptr.is_null());
        assert_eq!(dst[0], b'h' as libc::wchar_t);
        assert_eq!(dst[1], b'i' as libc::wchar_t);
        assert_eq!(dst[2], 0);

        let mut count_src = src_start.cast::<c_char>().cast_const();
        let counted = mbsnrtowcs(
            std::ptr::null_mut(),
            &mut count_src,
            100,
            0,
            std::ptr::null_mut(),
        );
        assert_eq!(counted, 2);
        assert_eq!(count_src, src_start.cast::<c_char>().cast_const());

        // Oversized `len = usize::MAX` must not trigger `from_raw_parts_mut` UB.
        let mut big_src = src_start.cast::<c_char>().cast_const();
        let mut big_dst = [0 as libc::wchar_t; 16];
        let big_n = mbsnrtowcs(
            big_dst.as_mut_ptr(),
            &mut big_src,
            100,
            usize::MAX,
            std::ptr::null_mut(),
        );
        assert_eq!(big_n, 2);
        assert!(big_src.is_null());
        assert_eq!(big_dst[0], b'h' as libc::wchar_t);
        assert_eq!(big_dst[1], b'i' as libc::wchar_t);
        assert_eq!(big_dst[2], 0);

        // Exact-fit write without NUL ("hi" at edge - 2, len = 2, nms = 100).
        let exact_start = edge.sub(2);
        std::ptr::copy_nonoverlapping(b"hi".as_ptr(), exact_start, 2);
        let mut exact_src = exact_start.cast::<c_char>().cast_const();
        let mut exact_dst = [0 as libc::wchar_t; 2];
        let exact_n = mbsnrtowcs(
            exact_dst.as_mut_ptr(),
            &mut exact_src,
            100,
            exact_dst.len(),
            std::ptr::null_mut(),
        );
        assert_eq!(exact_n, 2);
        assert_eq!(exact_src, edge.cast::<c_char>().cast_const());
        assert_eq!(exact_dst, [b'h' as libc::wchar_t, b'i' as libc::wchar_t]);
    }

    // Two readable pages + guard page: 2-byte UTF-8 sequence ("é") straddling
    // the boundary between page 0 and page 1, ending right before page 2 guard.
    let two_pages = GuardedPages::new(2);
    unsafe {
        let mid = two_pages.base.add(two_pages.page_size);
        let straddle_start = mid.sub(2); // 'A', 0xC3 | 0xA9, 'Z', 0
        std::ptr::copy_nonoverlapping([b'A', 0xC3, 0xA9, b'Z', 0].as_ptr(), straddle_start, 5);

        let mut src_ptr = straddle_start.cast::<c_char>().cast_const();
        let mut dst = [0 as libc::wchar_t; 8];
        let n = mbsnrtowcs(
            dst.as_mut_ptr(),
            &mut src_ptr,
            100,
            dst.len(),
            std::ptr::null_mut(),
        );
        assert_eq!(n, 3);
        assert!(src_ptr.is_null());
        assert_eq!(dst[0], b'A' as libc::wchar_t);
        assert_eq!(dst[1], 'é' as libc::wchar_t);
        assert_eq!(dst[2], b'Z' as libc::wchar_t);
        assert_eq!(dst[3], 0);

        let mut count_src = straddle_start.cast::<c_char>().cast_const();
        let counted = mbsnrtowcs(
            std::ptr::null_mut(),
            &mut count_src,
            100,
            0,
            std::ptr::null_mut(),
        );
        assert_eq!(counted, 3);
        assert_eq!(count_src, straddle_start.cast::<c_char>().cast_const());
    }
}

#[test]
fn wcsnrtombs_stops_before_prot_none_guard_page() {
    let _utf8 = utf8_locale();
    let pages = GuardedPages::new(1);
    let edge = pages.guard_edge();

    // L"hi\0" (12 bytes) sitting immediately before the PROT_NONE page with nwc >> 3.
    unsafe {
        let src_start = edge
            .sub(3 * std::mem::size_of::<libc::wchar_t>())
            .cast::<libc::wchar_t>();
        std::ptr::copy_nonoverlapping(
            [b'h' as libc::wchar_t, b'i' as libc::wchar_t, 0].as_ptr(),
            src_start,
            3,
        );

        let mut src_ptr = src_start.cast_const();
        let mut dst = [0 as c_char; 32];
        let n = wcsnrtombs(
            dst.as_mut_ptr(),
            &mut src_ptr,
            100,
            dst.len(),
            std::ptr::null_mut(),
        );
        assert_eq!(n, 2);
        assert!(src_ptr.is_null());
        assert_eq!(dst[0] as u8, b'h');
        assert_eq!(dst[1] as u8, b'i');
        assert_eq!(dst[2] as u8, 0);

        let mut count_src = src_start.cast_const();
        let counted = wcsnrtombs(
            std::ptr::null_mut(),
            &mut count_src,
            100,
            0,
            std::ptr::null_mut(),
        );
        assert_eq!(counted, 2);
        assert_eq!(count_src, src_start.cast_const());

        // Oversized `len = usize::MAX` must not trigger `from_raw_parts_mut` UB.
        let mut big_src = src_start.cast_const();
        let mut big_dst = [0 as c_char; 32];
        let big_n = wcsnrtombs(
            big_dst.as_mut_ptr(),
            &mut big_src,
            100,
            usize::MAX,
            std::ptr::null_mut(),
        );
        assert_eq!(big_n, 2);
        assert!(big_src.is_null());
        assert_eq!(big_dst[0] as u8, b'h');
        assert_eq!(big_dst[1] as u8, b'i');
        assert_eq!(big_dst[2] as u8, 0);

        // Exact-fit write without NUL (L"hi" at edge - 8, len = 2, nwc = 100).
        let exact_start = edge
            .sub(2 * std::mem::size_of::<libc::wchar_t>())
            .cast::<libc::wchar_t>();
        std::ptr::copy_nonoverlapping(
            [b'h' as libc::wchar_t, b'i' as libc::wchar_t].as_ptr(),
            exact_start,
            2,
        );
        let mut exact_src = exact_start.cast_const();
        let mut exact_dst = [0 as c_char; 2];
        let exact_n = wcsnrtombs(
            exact_dst.as_mut_ptr(),
            &mut exact_src,
            100,
            exact_dst.len(),
            std::ptr::null_mut(),
        );
        assert_eq!(exact_n, 2);
        assert_eq!(exact_src, edge.cast::<libc::wchar_t>().cast_const());
        assert_eq!(exact_dst[0] as u8, b'h');
        assert_eq!(exact_dst[1] as u8, b'i');

        // Count-only mode stops at an unrepresentable surrogate before the guard page.
        let bad_start = edge
            .sub(2 * std::mem::size_of::<libc::wchar_t>())
            .cast::<libc::wchar_t>();
        std::ptr::copy_nonoverlapping(
            [b'A' as libc::wchar_t, 0xD800 as libc::wchar_t].as_ptr(),
            bad_start,
            2,
        );
        let mut bad_src = bad_start.cast_const();
        set_errno(0);
        let bad_n = wcsnrtombs(
            std::ptr::null_mut(),
            &mut bad_src,
            100,
            0,
            std::ptr::null_mut(),
        );
        assert_eq!(bad_n, usize::MAX);
        assert_eq!(errno_value(), libc::EILSEQ);
        assert_eq!(bad_src, bad_start.cast_const());
    }

    // Multi-page wide string ending right before a PROT_NONE guard page.
    let two_pages = GuardedPages::new(2);
    unsafe {
        let elem_count = (two_pages.page_size / std::mem::size_of::<libc::wchar_t>()) + 16;
        let src_start = two_pages
            .guard_edge()
            .sub((elem_count + 1) * std::mem::size_of::<libc::wchar_t>())
            .cast::<libc::wchar_t>();
        for i in 0..elem_count {
            *src_start.add(i) = if i == elem_count - 1 {
                'é' as libc::wchar_t
            } else {
                b'x' as libc::wchar_t
            };
        }
        *src_start.add(elem_count) = 0;

        let expected_bytes = (elem_count - 1) + 2;
        let mut count_src = src_start.cast_const();
        let counted = wcsnrtombs(
            std::ptr::null_mut(),
            &mut count_src,
            elem_count + 500,
            0,
            std::ptr::null_mut(),
        );
        assert_eq!(counted, expected_bytes);
        assert_eq!(count_src, src_start.cast_const());

        let mut dst = vec![0 as c_char; expected_bytes + 8];
        let mut write_src = src_start.cast_const();
        let written = wcsnrtombs(
            dst.as_mut_ptr(),
            &mut write_src,
            elem_count + 500,
            dst.len(),
            std::ptr::null_mut(),
        );
        assert_eq!(written, expected_bytes);
        assert!(write_src.is_null());
        assert_eq!(dst[expected_bytes - 2] as u8, 0xC3);
        assert_eq!(dst[expected_bytes - 1] as u8, 0xA9);
        assert_eq!(dst[expected_bytes] as u8, 0);
    }
}

#[test]
fn wcstod_wcstof_wcstold_stop_before_prot_none_guard_page() {
    let pages = GuardedPages::new(1);
    let edge = pages.guard_edge();

    let run_cases = |label: &str| unsafe {
        // Non-NUL-terminated float followed immediately by a stopping char ('x')
        // right before the PROT_NONE guard page.
        let dec = [
            b'3' as libc::wchar_t,
            b'.' as libc::wchar_t,
            b'5' as libc::wchar_t,
            b'x' as libc::wchar_t,
        ];
        let dec_ptr = edge
            .sub(dec.len() * std::mem::size_of::<libc::wchar_t>())
            .cast::<libc::wchar_t>();
        std::ptr::copy_nonoverlapping(dec.as_ptr(), dec_ptr, dec.len());

        let mut end: *mut libc::wchar_t = std::ptr::null_mut();
        let d = wcstod(dec_ptr, &mut end);
        assert_eq!(d, 3.5, "{label}: wcstod(L\"3.5x\")");
        assert_eq!(end, dec_ptr.add(3), "{label}: wcstod endptr");

        let mut end_f: *mut libc::wchar_t = std::ptr::null_mut();
        let f = wcstof(dec_ptr, &mut end_f);
        assert_eq!(f, 3.5f32, "{label}: wcstof(L\"3.5x\")");
        assert_eq!(end_f, dec_ptr.add(3), "{label}: wcstof endptr");

        #[cfg(target_arch = "x86_64")]
        {
            let mut end_ld: *mut libc::wchar_t = std::ptr::null_mut();
            let mut ld_bytes = [0u8; 10];
            wcstold_into(dec_ptr, &mut end_ld, ld_bytes.as_mut_ptr());
            // 3.5L in x87 80-bit extended: exp=0x4000, sig=0xe000_0000_0000_0000.
            assert_eq!(
                ld_bytes,
                [0, 0, 0, 0, 0, 0, 0, 0xe0, 0x00, 0x40],
                "{label}: wcstold(L\"3.5x\")"
            );
            assert_eq!(end_ld, dec_ptr.add(3), "{label}: wcstold endptr");
        }

        // Hex float stopping at 'z' before guard page.
        let hex = [
            b'0' as libc::wchar_t,
            b'x' as libc::wchar_t,
            b'1' as libc::wchar_t,
            b'.' as libc::wchar_t,
            b'8' as libc::wchar_t,
            b'p' as libc::wchar_t,
            b'2' as libc::wchar_t,
            b'z' as libc::wchar_t,
        ];
        let hex_ptr = edge
            .sub(hex.len() * std::mem::size_of::<libc::wchar_t>())
            .cast::<libc::wchar_t>();
        std::ptr::copy_nonoverlapping(hex.as_ptr(), hex_ptr, hex.len());
        let mut hex_end: *mut libc::wchar_t = std::ptr::null_mut();
        assert_eq!(wcstod(hex_ptr, &mut hex_end), 6.0, "{label}: hex wcstod");
        assert_eq!(hex_end, hex_ptr.add(7), "{label}: hex endptr");

        // infx and nan(1) right before guard page (no trailing NUL).
        let inf = [
            b'i' as libc::wchar_t,
            b'n' as libc::wchar_t,
            b'f' as libc::wchar_t,
            b'x' as libc::wchar_t,
        ];
        let inf_ptr = edge
            .sub(inf.len() * std::mem::size_of::<libc::wchar_t>())
            .cast::<libc::wchar_t>();
        std::ptr::copy_nonoverlapping(inf.as_ptr(), inf_ptr, inf.len());
        let mut inf_end: *mut libc::wchar_t = std::ptr::null_mut();
        assert!(wcstod(inf_ptr, &mut inf_end).is_infinite(), "{label}: infx");
        assert_eq!(inf_end, inf_ptr.add(3), "{label}: infx endptr");

        let nan = [
            b'n' as libc::wchar_t,
            b'a' as libc::wchar_t,
            b'n' as libc::wchar_t,
            b'(' as libc::wchar_t,
            b'1' as libc::wchar_t,
            b')' as libc::wchar_t,
        ];
        let nan_ptr = edge
            .sub(nan.len() * std::mem::size_of::<libc::wchar_t>())
            .cast::<libc::wchar_t>();
        std::ptr::copy_nonoverlapping(nan.as_ptr(), nan_ptr, nan.len());
        let mut nan_end: *mut libc::wchar_t = std::ptr::null_mut();
        assert!(wcstod(nan_ptr, &mut nan_end).is_nan(), "{label}: nan(1)");
        assert_eq!(nan_end, nan_ptr.add(6), "{label}: nan(1) endptr");

        // Leading vertical tab (0x0b) must be skipped as C whitespace.
        let vtab = [
            0x0b as libc::wchar_t,
            b'2' as libc::wchar_t,
            b'.' as libc::wchar_t,
            b'5' as libc::wchar_t,
            0,
        ];
        let vtab_ptr = edge
            .sub(vtab.len() * std::mem::size_of::<libc::wchar_t>())
            .cast::<libc::wchar_t>();
        std::ptr::copy_nonoverlapping(vtab.as_ptr(), vtab_ptr, vtab.len());
        let mut vtab_end: *mut libc::wchar_t = std::ptr::null_mut();
        assert_eq!(wcstod(vtab_ptr, &mut vtab_end), 2.5, "{label}: vtab");
        assert_eq!(vtab_end, vtab_ptr.add(4), "{label}: vtab endptr");
    };

    // Exercise both C locale and C.UTF-8 (non-C wide_is_c() branch).
    {
        let _lock = utf8_locale();
        run_cases("C.UTF-8");
        let c = std::ffi::CString::new("C").unwrap();
        unsafe { frankenlibc_abi::locale_abi::setlocale(libc::LC_ALL, c.as_ptr()) };
        run_cases("C");
    }
}

#[test]
fn mbsnrtowcs_tracked_source_bounds_preserve_streaming_state() {
    const CHILD: &str = "FRANKENLIBC_MBSNRTOWCS_BOUNDS_CHILD";
    const NAME: &str = "mbsnrtowcs_tracked_source_bounds_preserve_streaming_state";
    if std::env::var(CHILD).as_deref() != Ok(NAME) {
        // The runtime mode is process-immutable. Exercise both modes without
        // changing the environment or locale of concurrently running tests.
        for mode in ["strict", "hardened"] {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
                .env(CHILD, NAME)
                .env("FRANKENLIBC_MODE", mode)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("start bounded conversion child");
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            let mut timed_out = false;
            while child.try_wait().unwrap().is_none() {
                if std::time::Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            let output = child.wait_with_output().unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                !timed_out && output.status.success() && stdout.contains("1 passed;"),
                "{NAME}/{mode}: timeout={timed_out} status={}\n{stdout}\n{stderr}",
                output.status
            );
        }
        return;
    }
    let mode = std::env::var("FRANKENLIBC_MODE").unwrap();
    assert!(matches!(mode.as_str(), "strict" | "hardened"));
    let hardened = mode == "hardened";
    let _utf8 = utf8_locale();
    const CANARY: libc::wchar_t = 0x5a5a_5a5a;

    // SAFETY: only the two requested malloc bytes are initialized. Oversized
    // source windows are deliberate hardened-mode probes; strict cases stop at
    // their exact byte limit, destination limit, or a real NUL. All outputs
    // include canaries outside the four writable elements.
    unsafe {
        let input = malloc(2).cast::<u8>();
        assert!(!input.is_null());
        std::ptr::copy_nonoverlapping([b'A', 0xc3].as_ptr(), input, 2);
        assert_eq!(
            frankenlibc_abi::malloc_abi::known_remaining_for_tests(input as usize),
            Some(2),
            "the regression requires an exact allocator-tracked source extent"
        );
        let start = input.cast::<c_char>().cast_const();
        for nms in [2, 3, usize::MAX] {
            if nms > 2 && !hardened {
                continue;
            }
            let mut source = start;
            let mut state = [0u64; 1];
            let mut output = [CANARY; 6];
            set_errno(0);
            let rc = mbsnrtowcs(
                output.as_mut_ptr().add(1),
                &mut source,
                nms,
                4,
                state.as_mut_ptr().cast(),
            );
            assert_eq!(rc, if nms == 2 { 1 } else { usize::MAX }, "nms={nms}");
            assert_eq!(errno_value(), if nms == 2 { 0 } else { libc::EILSEQ });
            assert_eq!(source, start.add(2));
            assert_eq!(mbsinit(state.as_ptr().cast()), 0);
            assert_eq!(
                output,
                [CANARY, b'A' as i32, CANARY, CANARY, CANARY, CANARY]
            );

            // Both an ordinary byte limit and a healed allocation boundary
            // retain the partial character. Sizing must not consume that state.
            let pending = state;
            let continuation = [0xa9u8, 0];
            let next = continuation.as_ptr().cast::<c_char>();
            let mut rest = next;
            set_errno(0);
            assert_eq!(
                mbsnrtowcs(
                    std::ptr::null_mut(),
                    &mut rest,
                    continuation.len(),
                    0,
                    state.as_mut_ptr().cast(),
                ),
                1
            );
            assert_eq!(errno_value(), 0);
            assert_eq!(rest, next);
            assert_eq!(state, pending);

            output.fill(CANARY);
            assert_eq!(
                mbsnrtowcs(
                    output.as_mut_ptr().add(1),
                    &mut rest,
                    continuation.len(),
                    4,
                    state.as_mut_ptr().cast(),
                ),
                1
            );
            assert!(rest.is_null());
            assert_ne!(mbsinit(state.as_ptr().cast()), 0);
            assert_eq!(output, [CANARY, 0xe9, 0, CANARY, CANARY, CANARY]);
        }

        if hardened {
            // An interior source has one byte left, not the allocation's full
            // size. Count-only errors must preserve both caller-owned cursors.
            for count_only in [false, true] {
                let initial_source = start.add(1);
                let mut source = initial_source;
                let mut state = [0u64; 1];
                let mut output = [CANARY; 6];
                let dst = if count_only {
                    std::ptr::null_mut()
                } else {
                    output.as_mut_ptr().add(1)
                };
                set_errno(0);
                assert_eq!(
                    mbsnrtowcs(dst, &mut source, usize::MAX, 4, state.as_mut_ptr().cast()),
                    usize::MAX
                );
                assert_eq!(errno_value(), libc::EILSEQ);
                assert_eq!(output, [CANARY; 6]);
                if count_only {
                    assert_eq!(source, initial_source);
                    assert_eq!(state, [0]);
                } else {
                    assert_eq!(source, start.add(2));
                    assert_eq!(mbsinit(state.as_ptr().cast()), 0);
                }
            }
        }

        // Zero input or output capacity must preserve an already-pending prefix.
        let mut state = [0u64; 1];
        assert_eq!(
            mbrtowc(
                std::ptr::null_mut(),
                start.add(1),
                1,
                state.as_mut_ptr().cast()
            ),
            usize::MAX - 1
        );
        let pending = state;
        for (nms, len) in [(0, 4), (usize::MAX, 0)] {
            let mut source = start;
            let mut output = [CANARY; 6];
            set_errno(0);
            assert_eq!(
                mbsnrtowcs(
                    output.as_mut_ptr().add(1),
                    &mut source,
                    nms,
                    len,
                    state.as_mut_ptr().cast(),
                ),
                0
            );
            assert_eq!(source, start);
            assert_eq!(state, pending);
            assert_eq!(output, [CANARY; 6]);
            assert_eq!(errno_value(), 0);
        }

        // Filling the destination is a successful stop even if the requested
        // input window extends past the tracked allocation.
        let mut source = start;
        let mut state = [0u64; 1];
        let mut output = [CANARY; 6];
        set_errno(0);
        assert_eq!(
            mbsnrtowcs(
                output.as_mut_ptr().add(1),
                &mut source,
                usize::MAX,
                1,
                state.as_mut_ptr().cast(),
            ),
            1
        );
        assert_eq!(source, start.add(1));
        assert_ne!(mbsinit(state.as_ptr().cast()), 0);
        assert_eq!(errno_value(), 0);
        assert_eq!(
            output,
            [CANARY, b'A' as i32, CANARY, CANARY, CANARY, CANARY]
        );

        if hardened {
            // Entirely ASCII input reaches the post-loop exhaustion check,
            // independently of the scalar incomplete-character return path.
            std::ptr::copy_nonoverlapping(b"AB".as_ptr(), input, 2);
            for nms in [2, 3, usize::MAX] {
                for count_only in [false, true] {
                    let mut source = start;
                    let mut state = [0u64; 1];
                    let mut output = [CANARY; 6];
                    let dst = if count_only {
                        std::ptr::null_mut()
                    } else {
                        output.as_mut_ptr().add(1)
                    };
                    set_errno(0);
                    assert_eq!(
                        mbsnrtowcs(dst, &mut source, nms, 4, state.as_mut_ptr().cast()),
                        if nms == 2 { 2 } else { usize::MAX },
                        "ASCII nms={nms} count_only={count_only}"
                    );
                    assert_eq!(errno_value(), if nms == 2 { 0 } else { libc::EILSEQ });
                    assert_eq!(state, [0]);
                    if count_only {
                        assert_eq!(source, start);
                        assert_eq!(output, [CANARY; 6]);
                    } else {
                        assert_eq!(source, start.add(2));
                        assert_eq!(
                            output,
                            [CANARY, b'A' as i32, b'B' as i32, CANARY, CANARY, CANARY]
                        );
                    }
                }
            }
        }

        if hardened {
            let mut source = start;
            let mut state = [0u64; 1];
            let mut output = [CANARY; 6];
            set_errno(0);
            assert_eq!(
                mbsnrtowcs(
                    output.as_mut_ptr().add(1),
                    &mut source,
                    usize::MAX,
                    2,
                    state.as_mut_ptr().cast(),
                ),
                2
            );
            assert_eq!(source, start.add(2));
            assert_eq!(errno_value(), 0);
            assert_eq!(state, [0]);
            assert_eq!(
                output,
                [CANARY, b'A' as i32, b'B' as i32, CANARY, CANARY, CANARY]
            );
        }

        // A NUL before the allocation boundary still terminates normally.
        *input.add(1) = 0;
        source = start;
        output.fill(CANARY);
        set_errno(0);
        assert_eq!(
            mbsnrtowcs(
                output.as_mut_ptr().add(1),
                &mut source,
                usize::MAX,
                4,
                state.as_mut_ptr().cast(),
            ),
            1
        );
        assert!(source.is_null());
        assert_eq!(errno_value(), 0);
        assert_eq!(output, [CANARY, b'A' as i32, 0, CANARY, CANARY, CANARY]);
        free(input.cast());

        // SIZE_MAX and SIZE_MAX-1 must never turn mbrtowc's error sentinel
        // into a successful byte count, output write, or pointer advance.
        let invalid = [0x80u8, 0];
        for nms in [usize::MAX - 1, usize::MAX] {
            let mut source = invalid.as_ptr().cast::<c_char>();
            let mut state = [0u64; 1];
            let mut output = [CANARY; 6];
            set_errno(0);
            assert_eq!(
                mbsnrtowcs(
                    output.as_mut_ptr().add(1),
                    &mut source,
                    nms,
                    4,
                    state.as_mut_ptr().cast(),
                ),
                usize::MAX
            );
            assert_eq!(errno_value(), libc::EILSEQ);
            assert_eq!(source, invalid.as_ptr().cast::<c_char>());
            assert_eq!(output, [CANARY; 6]);
        }
    }

    // A valid incomplete window at a real guard page must neither read the
    // guard nor lose its resumable prefix in either runtime mode.
    let pages = GuardedPages::new(1);
    let edge = pages.guard_edge();
    // SAFETY: exactly two readable bytes precede the PROT_NONE page; the
    // conversion receives that exact input bound and a live state/output.
    unsafe {
        let start = edge.sub(2);
        std::ptr::copy_nonoverlapping([b'A', 0xc3].as_ptr(), start, 2);
        let mut source = start.cast::<c_char>().cast_const();
        let mut state = [0u64; 1];
        let mut output = [CANARY; 6];
        set_errno(0);
        assert_eq!(
            mbsnrtowcs(
                output.as_mut_ptr().add(1),
                &mut source,
                2,
                4,
                state.as_mut_ptr().cast(),
            ),
            1
        );
        assert_eq!(errno_value(), 0);
        assert_eq!(source, edge.cast::<c_char>().cast_const());
        assert_eq!(mbsinit(state.as_ptr().cast()), 0);
        assert_eq!(
            output,
            [CANARY, b'A' as i32, CANARY, CANARY, CANARY, CANARY]
        );
    }
}
