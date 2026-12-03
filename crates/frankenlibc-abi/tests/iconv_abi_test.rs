#![cfg(target_os = "linux")]

//! Integration tests for `<iconv.h>` ABI entrypoints.
//!
//! Tests cover the full iconv lifecycle: open descriptors, perform character
//! encoding conversions, handle error conditions, and close descriptors.

use std::ffi::{c_char, c_void};
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::thread;

use frankenlibc_abi::errno_abi::__errno_location;
use frankenlibc_abi::iconv_abi::{iconv, iconv_close, iconv_open};
use frankenlibc_core::iconv as core_iconv;

const ICONV_ERROR: usize = usize::MAX;

fn c_str(bytes: &[u8]) -> *const c_char {
    bytes.as_ptr().cast::<c_char>()
}

fn iconv_error_handle() -> *mut c_void {
    usize::MAX as *mut c_void
}

fn convert_via_abi(
    tocode: &[u8],
    fromcode: &[u8],
    input: &[u8],
    out_len: usize,
) -> (usize, Vec<u8>, usize, usize, i32) {
    unsafe {
        let cd = iconv_open(c_str(tocode), c_str(fromcode));
        assert_ne!(cd, iconv_error_handle());

        let mut input = input.to_vec();
        let mut in_ptr = input.as_mut_ptr().cast::<c_char>();
        let mut in_left = input.len();

        let mut output = vec![0_u8; out_len];
        let mut out_ptr = output.as_mut_ptr().cast::<c_char>();
        let mut out_left = output.len();

        *__errno_location() = 0;
        let rc = iconv(cd, &mut in_ptr, &mut in_left, &mut out_ptr, &mut out_left);
        let errno = *__errno_location();
        let written = out_len.saturating_sub(out_left);
        output.truncate(written);

        assert_eq!(iconv_close(cd), 0);
        (rc, output, in_left, out_left, errno)
    }
}

// ---------------------------------------------------------------------------
// iconv_open — supported encodings
// ---------------------------------------------------------------------------

#[test]
fn iconv_open_utf8_to_utf16le() {
    let cd = unsafe { iconv_open(c_str(b"UTF-16LE\0"), c_str(b"UTF-8\0")) };
    assert!(!cd.is_null());
    assert_ne!(cd, iconv_error_handle());
    assert_eq!(unsafe { iconv_close(cd) }, 0);
}

#[test]
fn iconv_open_utf8_to_latin1() {
    let cd = unsafe { iconv_open(c_str(b"ISO-8859-1\0"), c_str(b"UTF-8\0")) };
    assert!(!cd.is_null());
    assert_ne!(cd, iconv_error_handle());
    assert_eq!(unsafe { iconv_close(cd) }, 0);
}

#[test]
fn iconv_open_latin1_alias() {
    let cd = unsafe { iconv_open(c_str(b"LATIN1\0"), c_str(b"UTF-8\0")) };
    assert!(!cd.is_null());
    assert_ne!(cd, iconv_error_handle());
    assert_eq!(unsafe { iconv_close(cd) }, 0);
}

#[test]
fn iconv_open_utf8_to_utf32() {
    let cd = unsafe { iconv_open(c_str(b"UTF-32\0"), c_str(b"UTF-8\0")) };
    assert!(!cd.is_null());
    assert_ne!(cd, iconv_error_handle());
    assert_eq!(unsafe { iconv_close(cd) }, 0);
}

#[test]
fn iconv_open_reverse_direction() {
    let cd = unsafe { iconv_open(c_str(b"UTF-8\0"), c_str(b"UTF-16LE\0")) };
    assert!(!cd.is_null());
    assert_ne!(cd, iconv_error_handle());
    assert_eq!(unsafe { iconv_close(cd) }, 0);
}

#[test]
fn iconv_open_ws6_breadth_codecs_and_aliases() {
    for (tocode, fromcode) in [
        (b"UTF-8\0".as_slice(), b"KOI8-R\0".as_slice()),
        (b"UTF-8\0".as_slice(), b"KOI8-U\0".as_slice()),
        (b"UTF-8\0".as_slice(), b"KOI8-RU\0".as_slice()),
        (b"UTF-8\0".as_slice(), b"KOI8-T\0".as_slice()),
        (b"UTF-8\0".as_slice(), b"EUC-JP\0".as_slice()),
        (b"UTF-8\0".as_slice(), b"UJIS\0".as_slice()),
        (b"UTF-8\0".as_slice(), b"SHIFT_JIS\0".as_slice()),
        (b"UTF-8\0".as_slice(), b"CP932\0".as_slice()),
        (b"UTF-8\0".as_slice(), b"BIG5\0".as_slice()),
        (b"UTF-8\0".as_slice(), b"BIGFIVE\0".as_slice()),
    ] {
        let cd = unsafe { iconv_open(c_str(tocode), c_str(fromcode)) };
        assert_ne!(
            cd,
            iconv_error_handle(),
            "{} <- {} should open",
            String::from_utf8_lossy(tocode),
            String::from_utf8_lossy(fromcode)
        );
        assert_eq!(unsafe { iconv_close(cd) }, 0);
    }
}

// ---------------------------------------------------------------------------
// iconv_open — error cases
// ---------------------------------------------------------------------------

#[test]
fn iconv_open_unsupported_encoding_returns_error() {
    let cd = unsafe { iconv_open(c_str(b"EBCDIC\0"), c_str(b"UTF-8\0")) };
    assert_eq!(cd, iconv_error_handle());
}

#[test]
fn iconv_open_null_tocode_returns_error() {
    let cd = unsafe { iconv_open(ptr::null(), c_str(b"UTF-8\0")) };
    assert_eq!(cd, iconv_error_handle());
}

#[test]
fn iconv_open_null_fromcode_returns_error() {
    let cd = unsafe { iconv_open(c_str(b"UTF-8\0"), ptr::null()) };
    assert_eq!(cd, iconv_error_handle());
}

#[test]
fn iconv_open_both_null_returns_error() {
    let cd = unsafe { iconv_open(ptr::null(), ptr::null()) };
    assert_eq!(cd, iconv_error_handle());
}

// ---------------------------------------------------------------------------
// iconv — UTF-8 → UTF-16LE conversion
// ---------------------------------------------------------------------------

#[test]
fn iconv_ascii_to_utf16le() {
    unsafe {
        let cd = iconv_open(c_str(b"UTF-16LE\0"), c_str(b"UTF-8\0"));
        assert_ne!(cd, iconv_error_handle());

        let mut input = b"Hello".to_vec();
        let mut in_ptr = input.as_mut_ptr().cast::<c_char>();
        let mut in_left = input.len();

        let mut output = [0u8; 20];
        let mut out_ptr = output.as_mut_ptr().cast::<c_char>();
        let mut out_left = output.len();

        let rc = iconv(cd, &mut in_ptr, &mut in_left, &mut out_ptr, &mut out_left);
        assert_eq!(rc, 0);
        assert_eq!(in_left, 0, "all input should be consumed");
        assert_eq!(
            out_left, 10,
            "5 chars * 2 bytes = 10 bytes written, 10 remaining"
        );
        // H=0x48, e=0x65, l=0x6C, l=0x6C, o=0x6F in UTF-16LE
        assert_eq!(
            &output[..10],
            &[0x48, 0x00, 0x65, 0x00, 0x6C, 0x00, 0x6C, 0x00, 0x6F, 0x00]
        );

        assert_eq!(iconv_close(cd), 0);
    }
}

#[test]
fn iconv_single_char() {
    unsafe {
        let cd = iconv_open(c_str(b"UTF-16LE\0"), c_str(b"UTF-8\0"));
        assert_ne!(cd, iconv_error_handle());

        let mut input = b"X".to_vec();
        let mut in_ptr = input.as_mut_ptr().cast::<c_char>();
        let mut in_left = input.len();

        let mut output = [0u8; 4];
        let mut out_ptr = output.as_mut_ptr().cast::<c_char>();
        let mut out_left = output.len();

        let rc = iconv(cd, &mut in_ptr, &mut in_left, &mut out_ptr, &mut out_left);
        assert_eq!(rc, 0);
        assert_eq!(in_left, 0);
        assert_eq!(out_left, 2);
        assert_eq!(&output[..2], &[0x58, 0x00]); // 'X' = 0x0058

        assert_eq!(iconv_close(cd), 0);
    }
}

// ---------------------------------------------------------------------------
// iconv — UTF-8 → ISO-8859-1 (Latin-1)
// ---------------------------------------------------------------------------

#[test]
fn iconv_utf8_to_latin1() {
    unsafe {
        let cd = iconv_open(c_str(b"ISO-8859-1\0"), c_str(b"UTF-8\0"));
        assert_ne!(cd, iconv_error_handle());

        // "café" in UTF-8: c=63 a=61 f=66 é=C3 A9
        let mut input = b"caf\xc3\xa9".to_vec();
        let mut in_ptr = input.as_mut_ptr().cast::<c_char>();
        let mut in_left = input.len();

        let mut output = [0u8; 16];
        let mut out_ptr = output.as_mut_ptr().cast::<c_char>();
        let mut out_left = output.len();

        let rc = iconv(cd, &mut in_ptr, &mut in_left, &mut out_ptr, &mut out_left);
        assert_eq!(rc, 0);
        assert_eq!(in_left, 0);
        // "café" in Latin-1: c=63 a=61 f=66 é=E9
        assert_eq!(&output[..4], &[0x63, 0x61, 0x66, 0xE9]);

        assert_eq!(iconv_close(cd), 0);
    }
}

// ---------------------------------------------------------------------------
// iconv — UTF-8 → UTF-32
// ---------------------------------------------------------------------------

#[test]
fn iconv_utf8_to_utf32() {
    unsafe {
        let cd = iconv_open(c_str(b"UTF-32\0"), c_str(b"UTF-8\0"));
        assert_ne!(cd, iconv_error_handle());

        let mut input = b"AB".to_vec();
        let mut in_ptr = input.as_mut_ptr().cast::<c_char>();
        let mut in_left = input.len();

        let mut output = [0u8; 16];
        let mut out_ptr = output.as_mut_ptr().cast::<c_char>();
        let mut out_left = output.len();

        let rc = iconv(cd, &mut in_ptr, &mut in_left, &mut out_ptr, &mut out_left);
        assert_eq!(rc, 0);
        assert_eq!(in_left, 0);
        // UTF-32 includes a 4-byte BOM + 4 bytes per char = 4 + 2*4 = 12
        let written = 16 - out_left;
        assert!(
            written >= 8,
            "should write at least 8 bytes for 2 chars (got {written})"
        );

        assert_eq!(iconv_close(cd), 0);
    }
}

// ---------------------------------------------------------------------------
// iconv — E2BIG (output buffer too small)
// ---------------------------------------------------------------------------

#[test]
fn iconv_e2big_partial_progress() {
    unsafe {
        let cd = iconv_open(c_str(b"UTF-16LE\0"), c_str(b"UTF-8\0"));
        assert_ne!(cd, iconv_error_handle());

        let mut input = b"ABC".to_vec();
        let mut in_ptr = input.as_mut_ptr().cast::<c_char>();
        let mut in_left = input.len();

        // Only 4 bytes output — room for 2 UTF-16LE chars, not 3
        let mut output = [0u8; 4];
        let mut out_ptr = output.as_mut_ptr().cast::<c_char>();
        let mut out_left = output.len();

        *__errno_location() = 0;
        let rc = iconv(cd, &mut in_ptr, &mut in_left, &mut out_ptr, &mut out_left);
        assert_eq!(rc, ICONV_ERROR, "should return error for E2BIG");
        // The errno half arrived with bd-xh08pf: the dead inline copy of this
        // test in iconv_abi.rs asserted it and this one did not, so a build that
        // returned (size_t)-1 with the wrong errno passed here for months.
        assert_eq!(
            *__errno_location(),
            core_iconv::ICONV_E2BIG,
            "a short output buffer must report E2BIG, not merely fail"
        );
        assert_eq!(in_left, 1, "one input byte should remain");
        assert_eq!(out_left, 0, "output buffer should be fully consumed");
        // First two chars converted
        assert_eq!(&output, &[0x41, 0x00, 0x42, 0x00]);

        assert_eq!(iconv_close(cd), 0);
    }
}

// ---------------------------------------------------------------------------
// iconv — reset (null inbuf)
// ---------------------------------------------------------------------------

#[test]
fn iconv_null_inbuf_resets_shift_state() {
    unsafe {
        let cd = iconv_open(c_str(b"UTF-16LE\0"), c_str(b"UTF-8\0"));
        assert_ne!(cd, iconv_error_handle());

        // Reset: pass null inbuf
        let rc = iconv(
            cd,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        );
        assert_eq!(rc, 0, "reset should succeed with 0");

        assert_eq!(iconv_close(cd), 0);
    }
}

// ---------------------------------------------------------------------------
// iconv — invalid handle
// ---------------------------------------------------------------------------

#[test]
fn iconv_invalid_handle_returns_error() {
    unsafe {
        let fake_cd = 0x12345678usize as *mut c_void;
        let mut input = b"A".to_vec();
        let mut in_ptr = input.as_mut_ptr().cast::<c_char>();
        let mut in_left = input.len();
        let mut output = [0u8; 8];
        let mut out_ptr = output.as_mut_ptr().cast::<c_char>();
        let mut out_left = output.len();

        *__errno_location() = 0;
        let rc = iconv(
            fake_cd,
            &mut in_ptr,
            &mut in_left,
            &mut out_ptr,
            &mut out_left,
        );
        assert_eq!(rc, ICONV_ERROR);
        // Also from bd-xh08pf's dead inline block. Deliberately NOT differential:
        // glibc dereferences an unregistered `iconv_t` and segfaults, so there is
        // no host arm to compare against — EBADF is fl's own hardening contract,
        // and the registry lookup that produces it is the thing under test.
        assert_eq!(
            *__errno_location(),
            libc::EBADF,
            "an unregistered descriptor must be rejected with EBADF"
        );
    }
}

#[test]
fn iconv_null_handle_returns_error() {
    unsafe {
        let mut input = b"A".to_vec();
        let mut in_ptr = input.as_mut_ptr().cast::<c_char>();
        let mut in_left = input.len();
        let mut output = [0u8; 8];
        let mut out_ptr = output.as_mut_ptr().cast::<c_char>();
        let mut out_left = output.len();

        let rc = iconv(
            ptr::null_mut(),
            &mut in_ptr,
            &mut in_left,
            &mut out_ptr,
            &mut out_left,
        );
        assert_eq!(rc, ICONV_ERROR);
    }
}

#[test]
fn iconv_input_pointer_without_length_fails() {
    unsafe {
        let cd = iconv_open(c_str(b"UTF-16LE\0"), c_str(b"UTF-8\0"));
        assert_ne!(cd, iconv_error_handle());

        let mut input = b"A".to_vec();
        let mut in_ptr = input.as_mut_ptr().cast::<c_char>();
        let mut output = [0u8; 8];
        let mut out_ptr = output.as_mut_ptr().cast::<c_char>();
        let mut out_left = output.len();

        let rc = iconv(
            cd,
            &mut in_ptr,
            ptr::null_mut(),
            &mut out_ptr,
            &mut out_left,
        );
        assert_eq!(rc, ICONV_ERROR);

        assert_eq!(iconv_close(cd), 0);
    }
}

#[test]
fn iconv_reset_with_output_pointer_but_no_length_fails() {
    unsafe {
        let cd = iconv_open(c_str(b"UTF-32\0"), c_str(b"UTF-8\0"));
        assert_ne!(cd, iconv_error_handle());

        let mut output = [0u8; 8];
        let mut out_ptr = output.as_mut_ptr().cast::<c_char>();

        let rc = iconv(
            cd,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut out_ptr,
            ptr::null_mut(),
        );
        assert_eq!(rc, ICONV_ERROR);

        assert_eq!(iconv_close(cd), 0);
    }
}

#[test]
fn iconv_reset_with_null_output_discards_shift_sequence() {
    unsafe {
        let cd = iconv_open(c_str(b"UTF-32\0"), c_str(b"UTF-8\0"));
        assert_ne!(cd, iconv_error_handle());

        let mut out_ptr: *mut c_char = ptr::null_mut();
        let mut out_left = 8usize;

        let rc = iconv(
            cd,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut out_ptr,
            &mut out_left,
        );
        assert_eq!(rc, 0);
        assert_eq!(out_left, 8);

        assert_eq!(iconv_close(cd), 0);
    }
}

// ---------------------------------------------------------------------------
// iconv_close — error cases
// ---------------------------------------------------------------------------

#[test]
fn iconv_close_null_returns_error() {
    let rc = unsafe { iconv_close(ptr::null_mut()) };
    assert_eq!(rc, -1);
}

#[test]
fn iconv_close_error_handle_returns_error() {
    let rc = unsafe { iconv_close(iconv_error_handle()) };
    assert_eq!(rc, -1);
}

#[test]
fn iconv_close_double_close_returns_error() {
    unsafe {
        let cd = iconv_open(c_str(b"UTF-16LE\0"), c_str(b"UTF-8\0"));
        assert_ne!(cd, iconv_error_handle());
        assert_eq!(iconv_close(cd), 0);
        // Second close should fail
        let rc = iconv_close(cd);
        assert_eq!(rc, -1, "double close should return -1");
    }
}

#[test]
fn iconv_close_waits_out_concurrent_conversion() {
    let cd = unsafe { iconv_open(c_str(b"UTF-16LE\0"), c_str(b"UTF-8\0")) };
    assert_ne!(cd, iconv_error_handle());

    let cd_addr = cd as usize;
    let attempts = Arc::new(AtomicUsize::new(0));
    let successful_conversions = Arc::new(AtomicUsize::new(0));
    let saw_ebadf = Arc::new(AtomicBool::new(false));
    let unexpected_errno = Arc::new(AtomicI32::new(0));

    let worker_attempts = Arc::clone(&attempts);
    let worker_successful_conversions = Arc::clone(&successful_conversions);
    let worker_saw_ebadf = Arc::clone(&saw_ebadf);
    let worker_unexpected_errno = Arc::clone(&unexpected_errno);
    let worker = thread::spawn(move || {
        for _ in 0..10_000 {
            worker_attempts.fetch_add(1, Ordering::SeqCst);

            let mut input = b"race".to_vec();
            let mut in_ptr = input.as_mut_ptr().cast::<c_char>();
            let mut in_left = input.len();
            let mut output = [0_u8; 16];
            let mut out_ptr = output.as_mut_ptr().cast::<c_char>();
            let mut out_left = output.len();

            let rc = unsafe {
                iconv(
                    cd_addr as *mut c_void,
                    &mut in_ptr,
                    &mut in_left,
                    &mut out_ptr,
                    &mut out_left,
                )
            };
            if rc == ICONV_ERROR {
                let err = unsafe { *__errno_location() };
                if err == libc::EBADF {
                    worker_saw_ebadf.store(true, Ordering::SeqCst);
                    break;
                }
                worker_unexpected_errno.store(err, Ordering::SeqCst);
                break;
            }

            worker_successful_conversions.fetch_add(1, Ordering::SeqCst);
            thread::yield_now();
        }
    });

    while successful_conversions.load(Ordering::SeqCst) == 0
        && attempts.load(Ordering::SeqCst) < 10_000
    {
        thread::yield_now();
    }
    assert!(
        successful_conversions.load(Ordering::SeqCst) > 0,
        "worker should complete at least one conversion before close"
    );

    assert_eq!(unsafe { iconv_close(cd) }, 0);
    assert!(
        worker.join().is_ok(),
        "concurrent iconv worker should not panic"
    );
    assert_eq!(
        unexpected_errno.load(Ordering::SeqCst),
        0,
        "worker should not observe an unexpected iconv errno"
    );

    assert!(
        saw_ebadf.load(Ordering::SeqCst),
        "worker should observe EBADF instead of dereferencing a closed descriptor"
    );
}

// ---------------------------------------------------------------------------
// Round-trip: UTF-8 → UTF-16LE → UTF-8
// ---------------------------------------------------------------------------

#[test]
fn iconv_roundtrip_utf8_utf16le_utf8() {
    unsafe {
        // Forward: UTF-8 → UTF-16LE
        let cd_fwd = iconv_open(c_str(b"UTF-16LE\0"), c_str(b"UTF-8\0"));
        assert_ne!(cd_fwd, iconv_error_handle());

        let original = b"test123";
        let mut input = original.to_vec();
        let mut in_ptr = input.as_mut_ptr().cast::<c_char>();
        let mut in_left = input.len();

        let mut mid = [0u8; 32];
        let mut out_ptr = mid.as_mut_ptr().cast::<c_char>();
        let mut out_left = mid.len();

        let rc = iconv(
            cd_fwd,
            &mut in_ptr,
            &mut in_left,
            &mut out_ptr,
            &mut out_left,
        );
        assert_eq!(rc, 0);
        let mid_len = 32 - out_left;
        assert_eq!(iconv_close(cd_fwd), 0);

        // Reverse: UTF-16LE → UTF-8
        let cd_rev = iconv_open(c_str(b"UTF-8\0"), c_str(b"UTF-16LE\0"));
        assert_ne!(cd_rev, iconv_error_handle());

        let mut rev_in_ptr = mid.as_mut_ptr().cast::<c_char>();
        let mut rev_in_left = mid_len;
        let mut result = [0u8; 32];
        let mut rev_out_ptr = result.as_mut_ptr().cast::<c_char>();
        let mut rev_out_left = result.len();

        let rc = iconv(
            cd_rev,
            &mut rev_in_ptr,
            &mut rev_in_left,
            &mut rev_out_ptr,
            &mut rev_out_left,
        );
        assert_eq!(rc, 0);
        let result_len = 32 - rev_out_left;
        assert_eq!(&result[..result_len], original);
        assert_eq!(iconv_close(cd_rev), 0);
    }
}

// ---------------------------------------------------------------------------
// Empty input
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// iconv — Latin-1 → UTF-8
// ---------------------------------------------------------------------------

#[test]
fn iconv_latin1_to_utf8() {
    unsafe {
        let cd = iconv_open(c_str(b"UTF-8\0"), c_str(b"ISO-8859-1\0"));
        assert_ne!(cd, iconv_error_handle());

        // "café" in Latin-1: c=63 a=61 f=66 é=E9
        let mut input = vec![0x63u8, 0x61, 0x66, 0xE9];
        let mut in_ptr = input.as_mut_ptr().cast::<c_char>();
        let mut in_left = input.len();

        let mut output = [0u8; 16];
        let mut out_ptr = output.as_mut_ptr().cast::<c_char>();
        let mut out_left = output.len();

        let rc = iconv(cd, &mut in_ptr, &mut in_left, &mut out_ptr, &mut out_left);
        assert_eq!(rc, 0);
        assert_eq!(in_left, 0);
        // "café" in UTF-8: c=63 a=61 f=66 é=C3 A9
        let written = 16 - out_left;
        assert_eq!(written, 5);
        assert_eq!(&output[..5], b"caf\xc3\xa9");

        assert_eq!(iconv_close(cd), 0);
    }
}

// ---------------------------------------------------------------------------
// iconv — same encoding (passthrough)
// ---------------------------------------------------------------------------

#[test]
fn iconv_open_same_encoding() {
    let cd = unsafe { iconv_open(c_str(b"UTF-8\0"), c_str(b"UTF-8\0")) };
    assert_ne!(cd, iconv_error_handle());
    assert_eq!(unsafe { iconv_close(cd) }, 0);
}

#[test]
fn iconv_utf8_to_utf8_passthrough() {
    unsafe {
        let cd = iconv_open(c_str(b"UTF-8\0"), c_str(b"UTF-8\0"));
        assert_ne!(cd, iconv_error_handle());

        let mut input = b"Hello, world!".to_vec();
        let mut in_ptr = input.as_mut_ptr().cast::<c_char>();
        let mut in_left = input.len();

        let mut output = [0u8; 32];
        let mut out_ptr = output.as_mut_ptr().cast::<c_char>();
        let mut out_left = output.len();

        let rc = iconv(cd, &mut in_ptr, &mut in_left, &mut out_ptr, &mut out_left);
        assert_eq!(rc, 0);
        assert_eq!(in_left, 0);
        let written = 32 - out_left;
        assert_eq!(&output[..written], b"Hello, world!");

        assert_eq!(iconv_close(cd), 0);
    }
}

// ---------------------------------------------------------------------------
// iconv — ASCII subset encoding aliases
// ---------------------------------------------------------------------------

#[test]
fn iconv_open_ascii_alias() {
    let cd = unsafe { iconv_open(c_str(b"ASCII\0"), c_str(b"UTF-8\0")) };
    assert_ne!(cd, iconv_error_handle());
    assert_eq!(unsafe { iconv_close(cd) }, 0);
}

#[test]
fn iconv_utf8_to_ascii_rejects_non_ascii_and_preserves_progress() {
    unsafe {
        let cd = iconv_open(c_str(b"ASCII\0"), c_str(b"UTF-8\0"));
        assert_ne!(cd, iconv_error_handle());

        let mut input = "é".as_bytes().to_vec();
        let mut in_ptr = input.as_mut_ptr().cast::<c_char>();
        let in_start = in_ptr;
        let mut in_left = input.len();

        let mut output = [0u8; 8];
        let mut out_ptr = output.as_mut_ptr().cast::<c_char>();
        let out_start = out_ptr;
        let mut out_left = output.len();

        *__errno_location() = 0;
        let rc = iconv(cd, &mut in_ptr, &mut in_left, &mut out_ptr, &mut out_left);
        assert_eq!(rc, ICONV_ERROR);
        assert_eq!(*__errno_location(), core_iconv::ICONV_EILSEQ);
        assert_eq!(in_ptr, in_start, "unrepresentable input must not advance");
        assert_eq!(in_left, input.len());
        assert_eq!(out_ptr, out_start, "unrepresentable input must not write");
        assert_eq!(out_left, output.len());

        assert_eq!(iconv_close(cd), 0);
    }
}

#[test]
fn iconv_ascii_to_utf8_rejects_high_bit_input_and_preserves_progress() {
    unsafe {
        let cd = iconv_open(c_str(b"UTF-8\0"), c_str(b"ASCII\0"));
        assert_ne!(cd, iconv_error_handle());

        let mut input = vec![0x80u8];
        let mut in_ptr = input.as_mut_ptr().cast::<c_char>();
        let in_start = in_ptr;
        let mut in_left = input.len();

        let mut output = [0u8; 8];
        let mut out_ptr = output.as_mut_ptr().cast::<c_char>();
        let out_start = out_ptr;
        let mut out_left = output.len();

        *__errno_location() = 0;
        let rc = iconv(cd, &mut in_ptr, &mut in_left, &mut out_ptr, &mut out_left);
        assert_eq!(rc, ICONV_ERROR);
        assert_eq!(*__errno_location(), core_iconv::ICONV_EILSEQ);
        assert_eq!(in_ptr, in_start, "invalid ASCII byte must not advance");
        assert_eq!(in_left, input.len());
        assert_eq!(out_ptr, out_start, "invalid ASCII byte must not write");
        assert_eq!(out_left, output.len());

        assert_eq!(iconv_close(cd), 0);
    }
}

// ---------------------------------------------------------------------------
// iconv — multi-byte sequence
// ---------------------------------------------------------------------------

#[test]
fn iconv_utf8_multibyte_to_utf16le() {
    unsafe {
        let cd = iconv_open(c_str(b"UTF-16LE\0"), c_str(b"UTF-8\0"));
        assert_ne!(cd, iconv_error_handle());

        // Euro sign: U+20AC = UTF-8: E2 82 AC, UTF-16LE: AC 20
        let mut input = vec![0xE2u8, 0x82, 0xAC];
        let mut in_ptr = input.as_mut_ptr().cast::<c_char>();
        let mut in_left = input.len();

        let mut output = [0u8; 8];
        let mut out_ptr = output.as_mut_ptr().cast::<c_char>();
        let mut out_left = output.len();

        let rc = iconv(cd, &mut in_ptr, &mut in_left, &mut out_ptr, &mut out_left);
        assert_eq!(rc, 0);
        assert_eq!(in_left, 0);
        assert_eq!(out_left, 6); // 2 bytes written
        assert_eq!(&output[..2], &[0xAC, 0x20]);

        assert_eq!(iconv_close(cd), 0);
    }
}

#[test]
fn iconv_cp932_alias_halfwidth_katakana_to_utf8() {
    let (rc, output, in_left, out_left, errno) =
        convert_via_abi(b"UTF-8\0", b"CP932\0", &[0xB1], 8);
    assert_eq!(rc, 0);
    assert_eq!(in_left, 0);
    assert_eq!(out_left, 5);
    assert_eq!(errno, 0);
    assert_eq!(output, "ｱ".as_bytes());
}

#[test]
fn iconv_eucjp_halfwidth_katakana_to_utf8() {
    let (rc, output, in_left, out_left, errno) =
        convert_via_abi(b"UTF-8\0", b"EUC-JP\0", &[0x8E, 0xB1], 8);
    assert_eq!(rc, 0);
    assert_eq!(in_left, 0);
    assert_eq!(out_left, 5);
    assert_eq!(errno, 0);
    assert_eq!(output, "ｱ".as_bytes());
}

#[test]
fn iconv_big5_ascii_subset_to_utf8() {
    let (rc, output, in_left, out_left, errno) = convert_via_abi(b"UTF-8\0", b"BIG5\0", b"HK", 4);
    assert_eq!(rc, 0);
    assert_eq!(in_left, 0);
    assert_eq!(out_left, 2);
    assert_eq!(errno, 0);
    assert_eq!(output, b"HK");
}

#[test]
fn iconv_koi8r_cyrillic_to_utf8() {
    let (rc, output, in_left, out_left, errno) =
        convert_via_abi(b"UTF-8\0", b"KOI8-R\0", &[0xC1], 4);
    assert_eq!(rc, 0);
    assert_eq!(in_left, 0);
    assert_eq!(out_left, 2);
    assert_eq!(errno, 0);
    assert_eq!(output, "а".as_bytes());
}

#[test]
fn iconv_iso2022jp_converts_jis_to_utf8() {
    // ISO-2022-JP is natively implemented in frankenlibc-core: ESC $ B enters
    // JIS X 0208, 0x24 0x22 is hiragana 'あ' (U+3042), ESC ( B returns to ASCII.
    let input = b"A\x1b$B$\"\x1b(BZ";
    let (rc, output, in_left, out_left, errno) =
        convert_via_abi(b"UTF-8\0", b"ISO-2022-JP\0", input, 16);
    assert_eq!(rc, 0);
    assert_eq!(in_left, 0);
    assert_eq!(out_left, 16 - "AあZ".len());
    assert_eq!(errno, 0);
    assert_eq!(output, "AあZ".as_bytes());
}

#[test]
fn iconv_unknown_charset_remains_explicitly_unsupported() {
    unsafe {
        *__errno_location() = 0;
        let cd = iconv_open(
            c_str(b"UTF-8\0"),
            c_str(b"X-FRANKENLIBC-UNSUPPORTED-CODEC\0"),
        );
        assert_eq!(cd, iconv_error_handle());
        assert_eq!(*__errno_location(), core_iconv::ICONV_EINVAL);
    }
}

// ---------------------------------------------------------------------------
// Empty input
// ---------------------------------------------------------------------------

#[test]
fn iconv_empty_input() {
    unsafe {
        let cd = iconv_open(c_str(b"UTF-16LE\0"), c_str(b"UTF-8\0"));
        assert_ne!(cd, iconv_error_handle());

        let mut input = Vec::<u8>::new();
        let mut in_ptr = input.as_mut_ptr().cast::<c_char>();
        let mut in_left: usize = 0;

        let mut output = [0u8; 8];
        let mut out_ptr = output.as_mut_ptr().cast::<c_char>();
        let mut out_left = output.len();

        let rc = iconv(cd, &mut in_ptr, &mut in_left, &mut out_ptr, &mut out_left);
        assert_eq!(rc, 0);
        assert_eq!(out_left, 8, "no bytes should be written");

        assert_eq!(iconv_close(cd), 0);
    }
}

#[test]
fn iconv_invalid_utf8_reports_eilseq_and_preserves_progress() {
    unsafe {
        let cd = iconv_open(c_str(b"UTF-16LE\0"), c_str(b"UTF-8\0"));
        assert_ne!(cd, iconv_error_handle());

        let mut input = vec![0xC3u8, 0x28];
        let mut in_ptr = input.as_mut_ptr().cast::<c_char>();
        let in_start = in_ptr;
        let mut in_left = input.len();

        let mut output = [0u8; 8];
        let mut out_ptr = output.as_mut_ptr().cast::<c_char>();
        let out_start = out_ptr;
        let mut out_left = output.len();

        *__errno_location() = 0;
        let rc = iconv(cd, &mut in_ptr, &mut in_left, &mut out_ptr, &mut out_left);
        assert_eq!(rc, ICONV_ERROR);
        assert_eq!(*__errno_location(), core_iconv::ICONV_EILSEQ);
        assert_eq!(in_ptr, in_start, "invalid sequence must not advance input");
        assert_eq!(
            in_left,
            input.len(),
            "invalid sequence must preserve input length"
        );
        assert_eq!(out_ptr, out_start, "invalid sequence must not write output");
        assert_eq!(
            out_left,
            output.len(),
            "invalid sequence must preserve output length"
        );

        assert_eq!(iconv_close(cd), 0);
    }
}

#[test]
fn iconv_incomplete_utf8_reports_einval_and_preserves_progress() {
    unsafe {
        let cd = iconv_open(c_str(b"UTF-16LE\0"), c_str(b"UTF-8\0"));
        assert_ne!(cd, iconv_error_handle());

        let mut input = vec![0xE2u8, 0x82];
        let mut in_ptr = input.as_mut_ptr().cast::<c_char>();
        let in_start = in_ptr;
        let mut in_left = input.len();

        let mut output = [0u8; 8];
        let mut out_ptr = output.as_mut_ptr().cast::<c_char>();
        let out_start = out_ptr;
        let mut out_left = output.len();

        *__errno_location() = 0;
        let rc = iconv(cd, &mut in_ptr, &mut in_left, &mut out_ptr, &mut out_left);
        assert_eq!(rc, ICONV_ERROR);
        assert_eq!(*__errno_location(), core_iconv::ICONV_EINVAL);
        assert_eq!(
            in_ptr, in_start,
            "truncated multibyte sequence must not advance input"
        );
        assert_eq!(
            in_left,
            input.len(),
            "truncated multibyte sequence must preserve input length"
        );
        assert_eq!(out_ptr, out_start, "truncated input must not write output");
        assert_eq!(
            out_left,
            output.len(),
            "truncated input must preserve output length"
        );

        assert_eq!(iconv_close(cd), 0);
    }
}

// ---------------------------------------------------------------------------
// Strict/Hardened Mode Tests (bd-z7gt)
// ---------------------------------------------------------------------------

use std::sync::Mutex;

/// Mutex for mode env var manipulation (process-global).
static MODE_ENV_LOCK: Mutex<()> = Mutex::new(());

fn with_mode(mode: &str, f: impl FnOnce()) {
    let _guard = MODE_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // SAFETY: Serialized by MODE_ENV_LOCK.
    unsafe { std::env::set_var("FRANKENLIBC_MODE", mode) };
    f();
    // SAFETY: Same as above.
    unsafe { std::env::remove_var("FRANKENLIBC_MODE") };
}

#[test]
fn strict_mode_iconv_open_unsupported_returns_error() {
    with_mode("strict", || {
        let cd = unsafe { iconv_open(c_str(b"EBCDIC\0"), c_str(b"UTF-8\0")) };
        assert_eq!(
            cd,
            iconv_error_handle(),
            "strict mode: unsupported encoding should return error"
        );
    });
}

#[test]
fn strict_mode_iconv_open_null_returns_error() {
    with_mode("strict", || {
        let cd = unsafe { iconv_open(ptr::null(), c_str(b"UTF-8\0")) };
        assert_eq!(
            cd,
            iconv_error_handle(),
            "strict mode: null tocode should return error"
        );
    });
}

#[test]
fn strict_mode_iconv_utf8_to_utf16le_succeeds() {
    with_mode("strict", || unsafe {
        let cd = iconv_open(c_str(b"UTF-16LE\0"), c_str(b"UTF-8\0"));
        assert_ne!(cd, iconv_error_handle());

        let mut input = b"Test".to_vec();
        let mut in_ptr = input.as_mut_ptr().cast::<c_char>();
        let mut in_left = input.len();

        let mut output = [0u8; 16];
        let mut out_ptr = output.as_mut_ptr().cast::<c_char>();
        let mut out_left = output.len();

        let rc = iconv(cd, &mut in_ptr, &mut in_left, &mut out_ptr, &mut out_left);
        assert_eq!(rc, 0, "strict mode: valid conversion should succeed");
        assert_eq!(in_left, 0, "strict mode: all input should be consumed");

        assert_eq!(iconv_close(cd), 0);
    });
}

#[test]
fn hardened_mode_iconv_open_unsupported_returns_error() {
    with_mode("hardened", || {
        let cd = unsafe { iconv_open(c_str(b"EBCDIC\0"), c_str(b"UTF-8\0")) };
        // In hardened mode, unsupported encodings still fail (no healing for invalid codecs).
        assert_eq!(
            cd,
            iconv_error_handle(),
            "hardened mode: unsupported encoding should return error"
        );
    });
}

#[test]
fn hardened_mode_iconv_open_null_returns_error() {
    with_mode("hardened", || {
        let cd = unsafe { iconv_open(ptr::null(), c_str(b"UTF-8\0")) };
        // In hardened mode, null inputs still fail.
        assert_eq!(
            cd,
            iconv_error_handle(),
            "hardened mode: null tocode should return error"
        );
    });
}

#[test]
fn hardened_mode_iconv_utf8_to_utf16le_succeeds() {
    with_mode("hardened", || unsafe {
        let cd = iconv_open(c_str(b"UTF-16LE\0"), c_str(b"UTF-8\0"));
        assert_ne!(cd, iconv_error_handle());

        let mut input = b"Hardened".to_vec();
        let mut in_ptr = input.as_mut_ptr().cast::<c_char>();
        let mut in_left = input.len();

        let mut output = [0u8; 32];
        let mut out_ptr = output.as_mut_ptr().cast::<c_char>();
        let mut out_left = output.len();

        let rc = iconv(cd, &mut in_ptr, &mut in_left, &mut out_ptr, &mut out_left);
        assert_eq!(rc, 0, "hardened mode: valid conversion should succeed");
        assert_eq!(in_left, 0, "hardened mode: all input should be consumed");

        assert_eq!(iconv_close(cd), 0);
    });
}

#[test]
fn strict_mode_iconv_invalid_utf8_reports_eilseq() {
    with_mode("strict", || unsafe {
        let cd = iconv_open(c_str(b"UTF-16LE\0"), c_str(b"UTF-8\0"));
        assert_ne!(cd, iconv_error_handle());

        // Invalid UTF-8 sequence
        let mut input = vec![0xC3u8, 0x28];
        let mut in_ptr = input.as_mut_ptr().cast::<c_char>();
        let mut in_left = input.len();

        let mut output = [0u8; 8];
        let mut out_ptr = output.as_mut_ptr().cast::<c_char>();
        let mut out_left = output.len();

        *__errno_location() = 0;
        let rc = iconv(cd, &mut in_ptr, &mut in_left, &mut out_ptr, &mut out_left);
        assert_eq!(rc, ICONV_ERROR, "strict mode: invalid UTF-8 should fail");
        assert_eq!(*__errno_location(), core_iconv::ICONV_EILSEQ);

        assert_eq!(iconv_close(cd), 0);
    });
}

#[test]
fn hardened_mode_iconv_invalid_utf8_reports_eilseq() {
    with_mode("hardened", || unsafe {
        let cd = iconv_open(c_str(b"UTF-16LE\0"), c_str(b"UTF-8\0"));
        assert_ne!(cd, iconv_error_handle());

        // Invalid UTF-8 sequence
        let mut input = vec![0xC3u8, 0x28];
        let mut in_ptr = input.as_mut_ptr().cast::<c_char>();
        let mut in_left = input.len();

        let mut output = [0u8; 8];
        let mut out_ptr = output.as_mut_ptr().cast::<c_char>();
        let mut out_left = output.len();

        *__errno_location() = 0;
        let rc = iconv(cd, &mut in_ptr, &mut in_left, &mut out_ptr, &mut out_left);
        // Hardened mode: invalid sequences still fail (conversion errors aren't healed)
        assert_eq!(rc, ICONV_ERROR, "hardened mode: invalid UTF-8 should fail");
        assert_eq!(*__errno_location(), core_iconv::ICONV_EILSEQ);

        assert_eq!(iconv_close(cd), 0);
    });
}

// ---------------------------------------------------------------------------
// Hardened-mode deferred-codec policy (bd-xh08pf)
//
// `hardened_iconv_open_denied` normalizes an encoding name — dropping `-`, `_`,
// space and tab, then upper-casing — before matching ISO-2022-JP and UTF-7, so
// punctuation and case variants cannot walk past the hardened phase-1 contract.
// Both tests below replace one dead inline `#[cfg(test)]` fn that had never
// compiled; the second is the half the original was missing.
// ---------------------------------------------------------------------------

use frankenlibc_abi::iconv_abi::hardened_iconv_open_denied;
use std::process::Command;

#[test]
fn hardened_iconv_policy_normalizes_deferred_codec_aliases() {
    for encoding in [
        b"ISO-2022-JP".as_slice(),
        b"iso_2022_jp".as_slice(),
        b"UTF-7".as_slice(),
        b"utf 7".as_slice(),
    ] {
        let shown = String::from_utf8_lossy(encoding).into_owned();
        assert!(
            hardened_iconv_open_denied(b"UTF-8", encoding),
            "{shown} must be denied as a SOURCE encoding"
        );
        assert!(
            hardened_iconv_open_denied(encoding, b"UTF-8"),
            "{shown} must be denied as a DESTINATION encoding"
        );
    }
    // The predicate must stay narrow. UTF-16LE is an ordinary phase-1 codec, and
    // ISO-2022-JP-2 is a DIFFERENT codec whose name merely has ISO-2022-JP as a
    // prefix — normalizing it yields "ISO2022JP2", which must not match.
    assert!(!hardened_iconv_open_denied(b"UTF-8", b"UTF-16LE"));
    assert!(!hardened_iconv_open_denied(b"ISO-2022-JP-2", b"UTF-8"));
}

/// Env var naming the alias the child should hand to `iconv_open`.
const HARDENED_ALIAS_ENV: &str = "FRANKENLIBC_ICONV_HARDENED_ALIAS";

/// Marker the child prints its verdict behind.
const MARKER: &str = "ICONV_OPEN";

/// Ask a CHILD process to open `alias` under `mode` and report what happened.
///
/// A child is not ceremony here. `frankenlibc_membrane::config::safety_level()`
/// resolves `FRANKENLIBC_MODE` **once** and caches it in a process-global atomic,
/// so an in-process `set_var` only takes effect if nothing in the binary has
/// asked for the level yet — which under libtest's default parallelism is a race,
/// not a setting. Every mode assertion made in-process is therefore reporting
/// whichever test happened to run first. Spawning the case is what makes the mode
/// real.
fn open_alias_in_mode(mode: &str, alias: &str) -> (bool, i32) {
    let current_exe = std::env::current_exe().expect("current_exe");
    let output = Command::new(&current_exe)
        .args([
            "--exact",
            "iconv_hardened_alias_child",
            "--nocapture",
            "--test-threads",
            "1",
        ])
        .env("FRANKENLIBC_MODE", mode)
        .env(HARDENED_ALIAS_ENV, alias)
        .output()
        .unwrap_or_else(|e| panic!("spawning {current_exe:?} for {mode}/{alias}: {e}"));
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    // Scan for the marker as a SUBSTRING, not as a line prefix. Under
    // `--nocapture` libtest writes `test <name> ... ` with NO trailing newline
    // and the test's own output continues that same line, so the marker never
    // starts one. A line-prefix match here failed while the child ran perfectly
    // and exited 0 — exactly the shape a silent "the mode could not be tested"
    // skip would have swallowed.
    //
    // A child that says nothing at all is worth naming loudly: it means the
    // helper never ran (renamed test, filter matched nothing, crash before the
    // print), which is a broken gate rather than evidence about fl.
    let Some(after) = stdout.find(MARKER).map(|i| &stdout[i + MARKER.len()..]) else {
        panic!(
            "the {mode} child for {alias:?} printed no {MARKER} line. status: {:?}\nstdout:\n{stdout}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    };
    let line = after.split('\n').next().unwrap_or_default();
    let mut parts = line.split_whitespace();
    let opened = parts.next() == Some("ok");
    let errno = parts
        .next()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| panic!("malformed {MARKER} payload {line:?}"));
    (opened, errno)
}

#[test]
fn iconv_hardened_alias_child() {
    let Ok(alias) = std::env::var(HARDENED_ALIAS_ENV) else {
        return; // not the child invocation
    };
    let name = std::ffi::CString::new(alias).expect("alias has no interior NUL");
    // SAFETY: `name` outlives the call; UTF-8 is a static NUL-terminated literal.
    unsafe {
        *__errno_location() = 0;
        let cd = iconv_open(name.as_ptr(), c_str(b"UTF-8\0"));
        let errno = *__errno_location();
        let opened = cd != iconv_error_handle() && !cd.is_null();
        if opened {
            assert_eq!(iconv_close(cd), 0);
        }
        println!("{MARKER} {} {}", if opened { "ok" } else { "err" }, errno);
        // Flush explicitly: this stdout is a pipe, so it is block buffered and
        // the parent only reads it after wait().
        use std::io::Write;
        let _ = std::io::stdout().flush();
    }
}

#[test]
fn hardened_mode_rejects_deferred_codec_alias_through_iconv_open() {
    const ALIASES: &[&str] = &["ISO-2022-JP", "iso_2022_jp", "UTF-7", "utf 7"];

    let mut accepted_in_strict = Vec::new();
    for alias in ALIASES {
        let (hardened_opened, hardened_errno) = open_alias_in_mode("hardened", alias);
        assert!(
            !hardened_opened,
            "hardened mode accepted the deferred codec {alias}; \
             hardened_iconv_open_denied is not wired into iconv_open"
        );
        assert_eq!(
            hardened_errno,
            core_iconv::ICONV_EINVAL,
            "hardened refusal of {alias} must report EINVAL"
        );

        let (strict_opened, _) = open_alias_in_mode("strict", alias);
        if strict_opened {
            accepted_in_strict.push(*alias);
        }
    }

    // Without this the test is hollow: if strict rejected every spelling too, the
    // hardened refusals above would be the ordinary unsupported-codec path and
    // would still pass with the policy check deleted. At least one spelling has
    // to be a codec fl really implements, so that the ONLY thing turning it away
    // in hardened mode is the policy.
    assert!(
        !accepted_in_strict.is_empty(),
        "strict mode rejected all of {ALIASES:?}, so the hardened refusals prove \
         nothing about the deferred-codec policy — pick spellings fl actually \
         supports, or this gate is measuring the unsupported-codec path"
    );
}
