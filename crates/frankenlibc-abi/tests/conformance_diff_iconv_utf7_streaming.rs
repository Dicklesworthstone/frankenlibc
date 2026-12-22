#![cfg(target_os = "linux")]
#![allow(unsafe_code)] // live host-glibc iconv oracle
//! UTF-7 SOURCE decode with the input split across multiple iconv() calls
//! (bd-s41n4a). Presents each UTF-7 byte string to a single descriptor one byte
//! at a time (growing prefix, carrying any incomplete tail forward — the real
//! iconv chunked contract), then flushes, and asserts the accumulated UTF-8
//! output + overall success matches glibc fed the SAME way, and fl's own
//! whole-buffer result. For UTF-7 and IMAP targets compare each conversion
//! and flush separately, including the state after a failed write.
use std::ffi::{CString, c_char, c_void};
unsafe extern "C" {
    fn iconv_open(to: *const c_char, from: *const c_char) -> *mut c_void;
    fn iconv(
        cd: *mut c_void,
        i: *mut *mut c_char,
        il: *mut usize,
        o: *mut *mut c_char,
        ol: *mut usize,
    ) -> usize;
    fn iconv_close(cd: *mut c_void) -> i32;
}
use frankenlibc_abi::iconv_abi as fl;

#[derive(Debug, PartialEq, Eq)]
struct Step {
    result: usize,
    errno: i32,
    consumed: usize,
    written: usize,
    bytes: [u8; 16],
}

fn target_trace(host: bool, to: &str, prefix: &str, next: &str, capacity: usize) -> Vec<Step> {
    let to = CString::new(to).unwrap();
    // SAFETY: Both codec names are live C strings. Keep the descriptor and
    // the calling thread's errno slot with their respective provider.
    let (cd, errno) = unsafe {
        if host {
            (
                iconv_open(to.as_ptr(), c"UTF-8".as_ptr()),
                libc::__errno_location(),
            )
        } else {
            (
                fl::iconv_open(to.as_ptr(), c"UTF-8".as_ptr()),
                frankenlibc_abi::errno_abi::__errno_location(),
            )
        }
    };
    assert!(!cd.is_null() && cd as usize != usize::MAX);
    let call = |input: Option<&[u8]>, limit: usize| {
        let mut src = input.unwrap_or_default().to_vec();
        let mut left = src.len();
        let len = left;
        src.push(0); // Keep a live address even for an empty prefix.
        let mut ip = src.as_mut_ptr().cast::<c_char>();
        let mut bytes = [0xa5u8; 16];
        let mut op = bytes.as_mut_ptr().cast::<c_char>();
        let mut room = limit;
        let (i, il) = if input.is_some() {
            (&raw mut ip, &raw mut left)
        } else {
            (std::ptr::null_mut(), std::ptr::null_mut())
        };
        assert!(limit <= bytes.len());
        // SAFETY: The pointers describe the owned live buffers above, or a
        // null input for a reset. Capture errno before making other calls.
        let (result, error) = unsafe {
            *errno = 7777;
            let result = if host {
                iconv(cd, i, il, &mut op, &mut room)
            } else {
                fl::iconv(cd, i, il, &mut op, &mut room)
            };
            (result, *errno)
        };
        assert!(left <= len && room <= limit);
        let consumed = len - left;
        let written = limit - room;
        assert_eq!(ip.cast::<u8>(), src.as_mut_ptr().wrapping_add(consumed));
        assert_eq!(op.cast::<u8>(), bytes.as_mut_ptr().wrapping_add(written));
        Step {
            result,
            errno: error,
            consumed,
            written,
            bytes,
        }
    };
    let mut trace = vec![
        call(Some(prefix.as_bytes()), 16),
        call(Some(next.as_bytes()), capacity),
    ];
    let remaining = &next.as_bytes()[trace[1].consumed..];
    if !remaining.is_empty() {
        trace.push(call(Some(remaining), 16));
    }
    trace.push(call(None, 1));
    trace.push(call(None, 2));
    // SAFETY: Close exactly once with the provider that created cd.
    let result = unsafe {
        if host {
            iconv_close(cd)
        } else {
            fl::iconv_close(cd)
        }
    };
    assert_eq!(result, 0);
    trace
}

#[test]
fn utf7_target_matches_glibc_at_each_character_and_flush_boundary() {
    for to in ["UTF-7", "UTF-7-IMAP"] {
        for prefix in ["", "£", "££", "£££"] {
            for next in ["£", "😀", "+", "&", "Z", "?", "-", ",", "/", "£?"] {
                for cap in 0..=7 {
                    assert_eq!(
                        target_trace(false, to, prefix, next, cap),
                        target_trace(true, to, prefix, next, cap),
                        "{to} prefix={prefix:?} next={next:?} capacity={cap}"
                    );
                }
            }
        }
    }
}

fn run(host: bool, src: &[u8], byte_at_a_time: bool) -> (bool, Vec<u8>) {
    let to = CString::new("UTF-8").unwrap();
    let from = CString::new("UTF-7").unwrap();
    let cd = if host {
        unsafe { iconv_open(to.as_ptr(), from.as_ptr()) }
    } else {
        unsafe { fl::iconv_open(to.as_ptr(), from.as_ptr()) }
    };
    if cd as isize == -1 {
        return (false, vec![]);
    }
    let mut out = vec![0u8; 256];
    let mut op = out.as_mut_ptr() as *mut c_char;
    let mut ol = out.len();
    let mut ok = true;
    let call = |cd: *mut c_void,
                ip: &mut *mut c_char,
                il: &mut usize,
                op: &mut *mut c_char,
                ol: &mut usize|
     -> usize {
        if host {
            unsafe { iconv(cd, ip, il, op, ol) }
        } else {
            unsafe { fl::iconv(cd, ip, il, op, ol) }
        }
    };
    if byte_at_a_time {
        let mut consumed = 0usize;
        for end in 1..=src.len() {
            let mut chunk = src[consumed..end].to_vec();
            let mut ip = chunk.as_mut_ptr() as *mut c_char;
            let mut il = chunk.len();
            let r = call(cd, &mut ip, &mut il, &mut op, &mut ol);
            consumed += chunk.len() - il;
            if r == usize::MAX
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::EILSEQ)
            {
                ok = false;
                break;
            }
        }
    } else {
        let mut buf = src.to_vec();
        let mut ip = buf.as_mut_ptr() as *mut c_char;
        let mut il = buf.len();
        let r = call(cd, &mut ip, &mut il, &mut op, &mut ol);
        if r == usize::MAX && std::io::Error::last_os_error().raw_os_error() == Some(libc::EILSEQ) {
            ok = false;
        }
    }
    if ok {
        let r = call(cd, &mut std::ptr::null_mut(), &mut 0usize, &mut op, &mut ol);
        if r == usize::MAX {
            ok = false;
        }
    }
    if host {
        unsafe { iconv_close(cd) };
    } else {
        unsafe { fl::iconv_close(cd) };
    }
    let n = out.len() - ol;
    out.truncate(n);
    (ok, out)
}

#[test]
fn utf7_decode_byte_at_a_time_matches_glibc() {
    let cases: &[&[u8]] = &[
        b"+AOk-",
        b"+AOk",
        b"Hi+AOk-!",
        b"a+AOk-b",
        b"+-",
        b"a+-b",
        b"+2D3YgA-",
        b"+T2BZ8A-",
        b"hello world",
        b"'(),-./:?",
        b"+AOkA6QDp-",
        b"+",
        b"A+ImIDkQ-.",
        b"+AOk-+AOk-",
        b"caf+AOk-",
        b"+ImIDkQ-",
    ];
    let mut fails = Vec::new();
    for &s in cases {
        let g = run(true, s, true); // glibc, byte-at-a-time
        let f = run(false, s, true); // fl, byte-at-a-time
        if g != f {
            fails.push(format!(
                "chunked {s:?}: glibc=({},{:02x?}) fl=({},{:02x?})",
                g.0, g.1, f.0, f.1
            ));
        }
        let fw = run(false, s, false); // fl, whole-buffer
        if f != fw {
            fails.push(format!(
                "chunked!=whole {s:?}: chunked=({},{:02x?}) whole=({},{:02x?})",
                f.0, f.1, fw.0, fw.1
            ));
        }
    }
    assert!(
        fails.is_empty(),
        "UTF-7 streaming divergences:\n{}",
        fails.join("\n")
    );
}

/// One whole-buffer call plus a NULL-input flush, reported exactly: the call's
/// return value and errno, bytes consumed and produced, then the flush's return
/// value and errno.
fn exact(host: bool, src: &[u8]) -> String {
    let to = CString::new("UTF-8").unwrap();
    let from = CString::new("UTF-7").unwrap();
    let cd = if host {
        unsafe { iconv_open(to.as_ptr(), from.as_ptr()) }
    } else {
        unsafe { fl::iconv_open(to.as_ptr(), from.as_ptr()) }
    };
    assert!(cd as isize != -1, "iconv_open UTF-7 (host={host})");
    let call = |ip: *mut *mut c_char, il: *mut usize, op: *mut *mut c_char, ol: *mut usize| {
        let r = if host {
            unsafe { iconv(cd, ip, il, op, ol) }
        } else {
            unsafe { fl::iconv(cd, ip, il, op, ol) }
        };
        let e = if r == usize::MAX {
            std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
        } else {
            0
        };
        (r as isize, e)
    };
    let mut buf = src.to_vec();
    let mut out = [0u8; 64];
    let mut ip = buf.as_mut_ptr() as *mut c_char;
    let mut il = buf.len();
    let mut op = out.as_mut_ptr() as *mut c_char;
    let mut ol = out.len();
    let (r, e) = call(&mut ip, &mut il, &mut op, &mut ol);
    let consumed = buf.len() - il;
    let produced = out.len() - ol;
    let (fr, fe) = call(&mut std::ptr::null_mut(), &mut 0usize, &mut op, &mut ol);
    if host {
        unsafe { iconv_close(cd) };
    } else {
        unsafe { fl::iconv_close(cd) };
    }
    format!(
        "r={r} errno={e} consumed={consumed} out={:02x?} | flush r={fr} errno={fe}",
        &out[..produced]
    )
}

/// Every prefix of inputs that end mid-shift: a lone trailing `+` (glibc:
/// EINVAL, not consumed), a run ending with leftover bits or a pending high
/// surrogate (glibc's flush still succeeds), and a high surrogate followed by
/// bits that cannot start a low surrogate (glibc rejects the byte that shows
/// it, not the one that completes the unit). libunistring's test-striconveh
/// failed on "+VDLYP9" under strict.
#[test]
fn utf7_truncated_inputs_match_glibc_exactly() {
    let mut fails = Vec::new();
    for full in [&b"+VDLYP9hA"[..], b"a+2D3YgA-b", b"+AOk-+", b"x+", b"+AOkA"] {
        for n in 0..=full.len() {
            let s = &full[..n];
            let (g, f) = (exact(true, s), exact(false, s));
            if g != f {
                fails.push(format!(
                    "{:?}: glibc {g}\n{:>w$}  fl    {f}",
                    String::from_utf8_lossy(s),
                    "",
                    w = n + 2
                ));
            }
        }
    }
    assert!(
        fails.is_empty(),
        "UTF-7 truncation divergences:\n{}",
        fails.join("\n")
    );
}
