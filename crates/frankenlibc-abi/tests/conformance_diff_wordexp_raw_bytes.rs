#![cfg(all(target_os = "linux", target_env = "gnu"))]

//! Byte-preserving environment expansion against an explicit GNU libc oracle.
//! Environment values are supplied at child-process creation, so this fixture
//! never mutates the test harness's environment concurrently with another test.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::os::unix::ffi::OsStrExt;

use frankenlibc_abi::{locale_abi as fl_locale, unistd_abi as fl};

const WRDE_NOCMD: c_int = 4;
const WRDE_UNDEF: c_int = 32;
const CHILD: &str = "FRANKENLIBC_WORDEXP_RAW_CHILD";

#[repr(C)]
#[derive(Default)]
struct WordexpT {
    we_wordc: usize,
    we_wordv: *mut *mut c_char,
    we_offs: usize,
}

type Expand = unsafe extern "C" fn(*const c_char, *mut c_void, c_int) -> c_int;
type FreeWords = unsafe extern "C" fn(*mut c_void);
type NewLocale = unsafe extern "C" fn(c_int, *const c_char, *mut c_void) -> *mut c_void;
type UseLocale = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
type FreeLocale = unsafe extern "C" fn(*mut c_void);

struct Oracle {
    handle: *mut c_void,
    expand: Expand,
    free_words: FreeWords,
    newlocale: NewLocale,
    uselocale: UseLocale,
    freelocale: FreeLocale,
}

impl Oracle {
    fn open() -> Self {
        // SAFETY: the resident GNU libc owns these symbols for the handle's
        // lifetime. Resolve from this explicit object, never RTLD_DEFAULT.
        unsafe {
            let handle = libc::dlopen(c"libc.so.6".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
            assert!(!handle.is_null(), "GNU libc oracle must be available");
            let symbol = |name: &CStr| {
                let address = libc::dlsym(handle, name.as_ptr());
                assert!(!address.is_null(), "missing GNU symbol {name:?}");
                address
            };
            let expand = symbol(c"wordexp");
            assert_ne!(expand, fl::wordexp as *const () as *mut c_void);
            Self {
                handle,
                expand: std::mem::transmute::<*mut c_void, Expand>(expand),
                free_words: std::mem::transmute::<*mut c_void, FreeWords>(symbol(c"wordfree")),
                newlocale: std::mem::transmute::<*mut c_void, NewLocale>(symbol(c"newlocale")),
                uselocale: std::mem::transmute::<*mut c_void, UseLocale>(symbol(c"uselocale")),
                freelocale: std::mem::transmute::<*mut c_void, FreeLocale>(symbol(c"freelocale")),
            }
        }
    }
}

impl Drop for Oracle {
    fn drop(&mut self) {
        // SAFETY: all oracle calls and locale guards have finished.
        unsafe { libc::dlclose(self.handle) };
    }
}

struct LocalePair<'a> {
    oracle: &'a Oracle,
    host: *mut c_void,
    old_host: *mut c_void,
    native: *mut c_void,
    old_native: *mut c_void,
}

impl<'a> LocalePair<'a> {
    fn enter(oracle: &'a Oracle, name: &CStr) -> Self {
        // SAFETY: each library receives only its own locale handles; this
        // changes the test thread's locale without changing global state.
        unsafe {
            let host = (oracle.newlocale)(libc::LC_CTYPE_MASK, name.as_ptr(), std::ptr::null_mut());
            assert!(!host.is_null(), "GNU locale {name:?} must exist");
            let native =
                fl_locale::newlocale(libc::LC_CTYPE_MASK, name.as_ptr(), std::ptr::null_mut());
            assert!(!native.is_null(), "native locale {name:?} must exist");
            let old_host = (oracle.uselocale)(host);
            let old_native = fl_locale::uselocale(native);
            assert!(!old_host.is_null() && !old_native.is_null());
            Self {
                oracle,
                host,
                old_host,
                native,
                old_native,
            }
        }
    }
}

impl Drop for LocalePair<'_> {
    fn drop(&mut self) {
        // SAFETY: restore both previous handles before freeing owned locales.
        unsafe {
            fl_locale::uselocale(self.old_native);
            (self.oracle.uselocale)(self.old_host);
            fl_locale::freelocale(self.native);
            (self.oracle.freelocale)(self.host);
        }
    }
}

fn expand(expand: Expand, free: FreeWords, source: &[u8], flags: c_int) -> (c_int, Vec<Vec<u8>>) {
    let input = CString::new(source).unwrap();
    let mut result = WordexpT::default();
    // SAFETY: both providers implement wordexp_t with this layout. Every
    // allocation is read only on success and freed through its own provider.
    unsafe {
        let code = expand(input.as_ptr(), (&mut result as *mut WordexpT).cast(), flags);
        let words = if code == 0 {
            (0..result.we_wordc)
                .map(|index| {
                    let word = *result.we_wordv.add(index);
                    assert!(!word.is_null(), "word vector ended before we_wordc");
                    CStr::from_ptr(word).to_bytes().to_vec()
                })
                .collect()
        } else {
            Vec::new()
        };
        if !result.we_wordv.is_null() {
            free((&mut result as *mut WordexpT).cast());
        }
        (code, words)
    }
}

#[test]
fn raw_environment_matches_glibc() {
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "raw_environment_matches_glibc", "--nocapture"])
            .env(CHILD, "1")
            .env("LC_ALL", "C")
            .env("IFS", " \t\n")
            .env("RAW", std::ffi::OsStr::from_bytes(b"\xffalpha\xfe"))
            .env("SPLIT", std::ffi::OsStr::from_bytes(b"\xffalpha beta\xfe"))
            .env("PREFIX", std::ffi::OsStr::from_bytes(b"\xff"))
            .env("SUFFIX", std::ffi::OsStr::from_bytes(b"\xfe"))
            .env("HOME", std::ffi::OsStr::from_bytes(b"/tmp/\xffhome"))
            .env("UTF8", "é")
            .env("EMPTY", "")
            .env_remove("MISSING")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "raw-byte fixture failed: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("1 passed") && stdout.contains("raw-wordexp comparisons=180"),
            "empty child execution: {stdout}"
        );
        eprintln!("{stdout}");
        return;
    }

    let cases: &[(&[u8], &[&[u8]])] = &[
        (b"$RAW", &[b"\xffalpha\xfe"]),
        (b"\"$RAW\"", &[b"\xffalpha\xfe"]),
        (b"${RAW}", &[b"\xffalpha\xfe"]),
        (b"x${RAW}y", &[b"x\xffalpha\xfey"]),
        (b"${RAW:-fallback}", &[b"\xffalpha\xfe"]),
        (b"${RAW:?missing}", &[b"\xffalpha\xfe"]),
        (b"${RAW:+present}", &[b"present"]),
        (b"${RAW:+${PREFIX}}", &[b"\xff"]),
        (b"${RAW#?}", &[b"alpha\xfe"]),
        (b"${RAW%?}", &[b"\xffalpha"]),
        (b"${RAW#*a}", &[b"lpha\xfe"]),
        (b"${RAW##*a}", &[b"\xfe"]),
        (b"${RAW%a*}", &[b"\xffalph"]),
        (b"${RAW%%a*}", &[b"\xff"]),
        (b"${RAW#\xff}", &[b"alpha\xfe"]),
        (b"${RAW%\xfe}", &[b"\xffalpha"]),
        (b"${RAW#${PREFIX}}", &[b"alpha\xfe"]),
        (b"${RAW%${SUFFIX}}", &[b"\xffalpha"]),
        (b"${RAW##*}", &[]),
        (b"$SPLIT", &[b"\xffalpha", b"beta\xfe"]),
        (b"\"$SPLIT\"", &[b"\xffalpha beta\xfe"]),
        (b"~", &[b"/tmp/\xffhome"]),
        (b"~/child", &[b"/tmp/\xffhome/child"]),
        (b"${#RAW}", &[b"7"]),
        (b"${#UTF8}", &[b"2"]),
        (b"\"${UTF8#?}\"", &[b"\xa9"]),
        (b"\"${UTF8%?}\"", &[b"\xc3"]),
        (b"$EMPTY", &[]),
        (b"${EMPTY-fallback}", &[]),
        (b"${EMPTY:-fallback}", &[b"fallback"]),
        (b"${EMPTY+alternate}", &[b"alternate"]),
        (b"${EMPTY:+alternate}", &[]),
        (b"${EMPTY?message}", &[]),
        (b"${EMPTY#?}", &[]),
        (b"${EMPTY%?}", &[]),
        (b"${#EMPTY}", &[b"0"]),
    ];
    let oracle = Oracle::open();
    let mut comparisons = 0;
    for locale in [c"C", c"C.UTF-8"] {
        let _locales = LocalePair::enter(&oracle, locale);
        for flags in [WRDE_NOCMD, WRDE_NOCMD | WRDE_UNDEF] {
            for &(input, expected) in cases {
                let host = expand(oracle.expand, oracle.free_words, input, flags);
                let expected = (0, expected.iter().map(|word| word.to_vec()).collect());
                assert_eq!(
                    host, expected,
                    "GNU contract: {locale:?} {input:?} flags={flags}"
                );
                let native = expand(fl::wordexp, fl::wordfree, input, flags);
                assert_eq!(native, host, "native: {locale:?} {input:?} flags={flags}");
                comparisons += 1;
            }
        }
        // Undefined rejection precedes operator/operand evaluation, including
        // defaults and lengths. The assignment forms therefore mutate neither
        // provider's environment and cannot contaminate later cases.
        for input in [
            b"$MISSING".as_slice(),
            b"${MISSING}",
            b"${MISSING-fallback}",
            b"${MISSING:-fallback}",
            b"${MISSING+alternate}",
            b"${MISSING:+alternate}",
            b"${MISSING=fallback}",
            b"${MISSING:=fallback}",
            b"${MISSING?message}",
            b"${MISSING:?message}",
            b"${MISSING#?}",
            b"${MISSING##*}",
            b"${MISSING%?}",
            b"${MISSING%%*}",
            b"${#MISSING}",
            b"${999:-fallback}",
            b"${#999}",
            b"${999#?}",
        ] {
            let flags = WRDE_NOCMD | WRDE_UNDEF;
            let host = expand(oracle.expand, oracle.free_words, input, flags);
            assert_eq!(host, (3, Vec::new()), "GNU unset {locale:?} {input:?}");
            assert_eq!(
                expand(fl::wordexp, fl::wordfree, input, flags),
                host,
                "native unset {locale:?} {input:?}"
            );
            comparisons += 1;
        }
    }
    assert_eq!(comparisons, 180);
    println!("raw-wordexp comparisons={comparisons}");
}

#[test]
fn raw_diagnostics_match_glibc() {
    const PROVIDER: &str = "FRANKENLIBC_WORDEXP_DIAGNOSTIC_PROVIDER";
    if let Ok(provider) = std::env::var(PROVIDER) {
        let oracle = Oracle::open();
        let (run, free): (Expand, FreeWords) = match provider.as_str() {
            "gnu" => (oracle.expand, oracle.free_words),
            "native" => (fl::wordexp, fl::wordfree),
            _ => panic!("unknown diagnostic provider"),
        };
        let mut cases = 0;
        for name in [c"C", c"C.UTF-8"] {
            let _locales = LocalePair::enter(&oracle, name);
            for flags in [WRDE_NOCMD, WRDE_NOCMD | WRDE_UNDEF] {
                for input in [
                    b"${MISSING:?$RAW}".as_slice(),
                    b"${MISSING:?\xffmissing}",
                    b"${MISSING:?}",
                ] {
                    let expected_code = if flags & WRDE_UNDEF == 0 { 0 } else { 3 };
                    assert_eq!(
                        expand(run, free, input, flags),
                        (expected_code, Vec::new()),
                        "{provider} {name:?} {input:?} flags={flags}"
                    );
                    cases += 1;
                }
            }
        }
        assert_eq!(cases, 12);
        println!("raw-wordexp diagnostic cases={cases}");
        return;
    }

    // Each provider gets its own process so stderr bytes, return values and
    // locale selections are independently observable through the actual ABI.
    let expected =
        b"MISSING: \xffalpha\xfe\nMISSING: \xffmissing\nMISSING: parameter null or not set\n"
            .repeat(2);
    let mut outputs = Vec::new();
    for provider in ["gnu", "native"] {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "raw_diagnostics_match_glibc",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(PROVIDER, provider)
            .env("LC_ALL", "C")
            .env("RAW", std::ffi::OsStr::from_bytes(b"\xffalpha\xfe"))
            .env_remove("MISSING")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{provider}: {stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            stdout.contains("1 passed") && stdout.contains("raw-wordexp diagnostic cases=12"),
            "empty child execution: {stdout}"
        );
        assert_eq!(output.stderr, expected, "{provider} diagnostic bytes");
        outputs.push(output.stderr);
    }
    assert_eq!(outputs[0], outputs[1]);
}
