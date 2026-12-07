#![cfg(target_os = "linux")]
#![allow(unsafe_code)] // independent GNU ABI calls and owned locale handles

//! Byte locale classes, case folding and collation must reach both fnmatch
//! and glob. Each provider owns its locale handles; the oracle is resolved
//! from libc.so.6 and must differ from the implementation under test.

use frankenlibc_abi::{locale_abi as locale, string_abi as strings};
use std::ffi::{CStr, CString, OsString, c_char, c_int, c_void};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Barrier};
use std::time::{SystemTime, UNIX_EPOCH};

type Match = unsafe extern "C" fn(*const c_char, *const c_char, c_int) -> c_int;
type Glob = unsafe extern "C" fn(
    *const c_char,
    c_int,
    Option<unsafe extern "C" fn(*const c_char, c_int) -> c_int>,
    *mut c_void,
) -> c_int;
type GlobFree = unsafe extern "C" fn(*mut c_void);
type NewLocale = unsafe extern "C" fn(c_int, *const c_char, *mut c_void) -> *mut c_void;
type FreeLocale = unsafe extern "C" fn(*mut c_void);
type UseLocale = unsafe extern "C" fn(*mut c_void) -> *mut c_void;

const CASEFOLD: c_int = 16;
const EXTMATCH: c_int = 32;
const CATEGORIES: c_int = libc::LC_CTYPE_MASK | libc::LC_COLLATE_MASK;
const CHILD: &str = "FRANKENLIBC_FNMATCH_BYTE_LOCALES_CHILD";
const WORKER: &str = "fnmatch_and_glob_use_active_byte_locales";
const LOCALES: [&CStr; 5] = [
    c"C",
    c"C.UTF-8",
    c"fl_fnmatch_latin1",
    c"fl_fnmatch_turkish_latin5",
    c"fl_fnmatch_turkish_utf8",
];

#[derive(Clone, Copy)]
struct Api {
    matches: Match,
    glob: Glob,
    glob_free: GlobFree,
    new: NewLocale,
    free: FreeLocale,
    select: UseLocale,
}

impl Api {
    fn native() -> Self {
        Self {
            matches: strings::fnmatch,
            glob: strings::glob,
            glob_free: strings::globfree,
            new: locale::newlocale,
            free: locale::freelocale,
            select: locale::uselocale,
        }
    }

    fn loaded(path: &CStr) -> Self {
        // SAFETY: terminated filename; keep the handle live for this process.
        // DEEPBIND keeps a supplied release artifact's internal calls local.
        let handle = unsafe {
            libc::dlopen(
                path.as_ptr(),
                libc::RTLD_NOW | libc::RTLD_LOCAL | libc::RTLD_DEEPBIND,
            )
        };
        assert!(!handle.is_null(), "dlopen {path:?}");
        macro_rules! symbol {
            ($name:expr, $ty:ty) => {{
                // SAFETY: each fixed symbol has the declared public C ABI.
                let pointer = unsafe { libc::dlsym(handle, $name.as_ptr()) };
                assert!(!pointer.is_null(), "missing {:?} in {path:?}", $name);
                unsafe { std::mem::transmute::<*mut c_void, $ty>(pointer) }
            }};
        }
        Self {
            matches: symbol!(c"fnmatch", Match),
            glob: symbol!(c"glob", Glob),
            glob_free: symbol!(c"globfree", GlobFree),
            new: symbol!(c"newlocale", NewLocale),
            free: symbol!(c"freelocale", FreeLocale),
            select: symbol!(c"uselocale", UseLocale),
        }
    }
}

fn providers() -> (Api, Api) {
    let candidate = std::env::var_os("FRANKENLIBC_TEST_LIBRARY").map_or_else(Api::native, |p| {
        Api::loaded(&CString::new(p.as_bytes()).unwrap())
    });
    let host = Api::loaded(c"libc.so.6");
    for (ours, reference) in [
        (candidate.matches as usize, host.matches as usize),
        (candidate.glob as usize, host.glob as usize),
        (candidate.new as usize, host.new as usize),
        (candidate.select as usize, host.select as usize),
    ] {
        assert_ne!(ours, reference, "candidate and oracle must be independent");
    }
    (candidate, host)
}

struct Selection {
    api: Api,
    object: *mut c_void,
    previous: *mut c_void,
}

impl Selection {
    fn new(api: Api, name: &CStr, mask: c_int) -> Self {
        // SAFETY: each provider creates, selects and frees its own locale_t.
        let object = unsafe { (api.new)(mask, name.as_ptr(), std::ptr::null_mut()) };
        assert!(!object.is_null(), "newlocale({name:?}, {mask})");
        let previous = unsafe { (api.select)(object) };
        assert!(!previous.is_null(), "uselocale({name:?})");
        Self {
            api,
            object,
            previous,
        }
    }
}

impl Drop for Selection {
    fn drop(&mut self) {
        // SAFETY: restore the live previous selection before freeing our object.
        unsafe {
            (self.api.select)(self.previous);
            (self.api.free)(self.object);
        }
    }
}

fn check(candidate: Api, host: Api, pattern: &[u8], text: &[u8], flags: c_int) {
    let p = CString::new(pattern).unwrap();
    let s = CString::new(text).unwrap();
    // SAFETY: both strings are terminated and remain live during both calls.
    let ours = unsafe { (candidate.matches)(p.as_ptr(), s.as_ptr(), flags) };
    let reference = unsafe { (host.matches)(p.as_ptr(), s.as_ptr(), flags) };
    assert_eq!(
        ours, reference,
        "fnmatch({pattern:?}, {text:?}, {flags:#x})"
    );
}

fn literal(byte: u8) -> Vec<u8> {
    if matches!(byte, b'*' | b'?' | b'[' | b'\\') {
        vec![b'\\', byte]
    } else {
        vec![byte]
    }
}

fn targeted(candidate: Api, host: Api) -> usize {
    let cases: &[(&[u8], &[u8], c_int)] = &[
        (b"I", b"i", CASEFOLD),
        (b"I", b"\xfd", CASEFOLD),
        (b"\xdd", b"i", CASEFOLD),
        (b"\xc9", b"\xe9", CASEFOLD),
        (b"I", "ı".as_bytes(), CASEFOLD),
        ("İ".as_bytes(), b"i", CASEFOLD),
        (b"[H-I]", b"I", CASEFOLD),
        (b"[I-Z]", b"i", CASEFOLD),
        (b"[a-z]", b"\xe9", 0),
        (b"[a-z]", "é".as_bytes(), 0),
        (b"[\xc0-\xff]", b"\xe9", CASEFOLD),
        (b"[[=e=]]", b"\xe9", 0),
        (b"[[=e=]]", "é".as_bytes(), 0),
        (b"[[=e=]]?", "é".as_bytes(), 0),
        (b"[![:upper:]]", b"\xc9", CASEFOLD),
        (b"[[:unknown:]]", b"\xc9", 0),
        (b"@(I|X)", b"i", EXTMATCH | CASEFOLD),
        (b"@(I|X)", b"\xfd", EXTMATCH | CASEFOLD),
        (b"+([[:upper:]])", b"\xc9\xdd", EXTMATCH),
        (b"@([a-z]|[[:upper:]])", b"\xe9", EXTMATCH),
        (b"!(I)", b"i", EXTMATCH | CASEFOLD),
        (b"\\\xc9", b"\xe9", CASEFOLD),
        (b"?", b"\xff", 0),
        (b"\xff*", b"\xffx", 0),
        (b"*", b".\xe9", libc::FNM_PERIOD),
        (b"*", b"\xe9/x", libc::FNM_PATHNAME),
    ];
    for &(pattern, text, flags) in cases {
        check(candidate, host, pattern, text, flags);
    }
    cases.len()
}

fn glob_paths(api: Api, pattern: &[u8]) -> (c_int, Vec<Vec<u8>>) {
    let pattern = CString::new(pattern).unwrap();
    // SAFETY: a zeroed glob_t is valid for a first call without GLOB_APPEND.
    let mut result: libc::glob_t = unsafe { std::mem::zeroed() };
    let pointer = (&mut result as *mut libc::glob_t).cast::<c_void>();
    let status = unsafe { (api.glob)(pattern.as_ptr(), libc::GLOB_NOSORT, None, pointer) };
    let mut paths = Vec::new();
    if status == 0 {
        for index in 0..result.gl_pathc {
            // SAFETY: a successful glob owns gl_pathc terminated path strings.
            paths.push(unsafe {
                CStr::from_ptr(*result.gl_pathv.add(index))
                    .to_bytes()
                    .to_vec()
            });
        }
    }
    // SAFETY: return storage to the same provider which allocated it.
    unsafe { (api.glob_free)(pointer) };
    paths.sort();
    (status, paths)
}

fn glob_cases(candidate: Api, host: Api, directory: &Path) -> usize {
    let patterns: &[&[u8]] = &[
        b"[[:upper:]]*.log",
        b"[[:lower:]]*.log",
        b"[a-z]*.log",
        b"[[=e=]]*.log",
        b"[I-i]*.log",
        b"[![:alpha:]]*.log",
    ];
    for pattern in patterns {
        let mut absolute = directory.as_os_str().as_bytes().to_vec();
        absolute.push(b'/');
        absolute.extend_from_slice(pattern);
        assert_eq!(
            glob_paths(candidate, &absolute),
            glob_paths(host, &absolute),
            "glob({pattern:?})"
        );
    }
    patterns.len()
}

fn run_matrix(candidate: Api, host: Api, directory: &Path) {
    let mut comparisons = 0;
    for name in LOCALES {
        let _ours = Selection::new(candidate, name, CATEGORIES);
        let _reference = Selection::new(host, name, CATEGORIES);
        for class in [
            "alnum", "alpha", "blank", "cntrl", "digit", "graph", "lower", "print", "punct",
            "space", "upper", "xdigit",
        ] {
            let pattern = format!("[[:{class}:]]");
            for byte in 1u8..=255 {
                for flags in [0, CASEFOLD] {
                    check(candidate, host, pattern.as_bytes(), &[byte], flags);
                    comparisons += 1;
                }
            }
        }
        for left in 1u8..=255 {
            let pattern = literal(left);
            for right in 1u8..=255 {
                check(candidate, host, &pattern, &[right], CASEFOLD);
                comparisons += 1;
            }
        }
        comparisons += targeted(candidate, host);
        comparisons += glob_cases(candidate, host, directory);
        println!("completed locale {name:?}");
    }
    // LC_CTYPE and LC_COLLATE are independent selections. Turkish byte
    // folding and multibyte fallback must also work with C collation.
    for (name, mask) in [
        (c"fl_fnmatch_turkish_utf8", libc::LC_CTYPE_MASK),
        (c"fl_fnmatch_latin1", libc::LC_CTYPE_MASK),
        (c"fl_fnmatch_latin1", libc::LC_COLLATE_MASK),
    ] {
        let _ours = Selection::new(candidate, name, mask);
        let _reference = Selection::new(host, name, mask);
        comparisons += targeted(candidate, host);
        comparisons += glob_cases(candidate, host, directory);
    }
    assert_eq!(comparisons, 355_981);
    println!("fnmatch/glob locale comparisons={comparisons}");
}

fn concurrent_selection(candidate: Api, host: Api) {
    let start = Arc::new(Barrier::new(2));
    let workers: Vec<_> = [c"C", c"fl_fnmatch_turkish_latin5"]
        .into_iter()
        .map(|name| {
            let start = Arc::clone(&start);
            std::thread::spawn(move || {
                let _ours = Selection::new(candidate, name, CATEGORIES);
                let _reference = Selection::new(host, name, CATEGORIES);
                start.wait();
                for _ in 0..256 {
                    check(candidate, host, b"I", b"i", CASEFOLD);
                    check(candidate, host, b"I", b"\xfd", CASEFOLD);
                    check(candidate, host, b"[[:upper:]]", b"\xdd", 0);
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
}

fn fixtures() -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("fl-fnmatch-{}-{stamp}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let installed = std::env::var_os("FRANKENLIBC_TEST_LOCALE_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/usr/lib/locale"));
    for (name, source, language, codeset) in [
        ("fl_fnmatch_latin1", "fr_FR", "fr_FR", "ISO-8859-1"),
        ("fl_fnmatch_turkish_latin5", "tr_TR", "tr_TR", "ISO-8859-9"),
        ("fl_fnmatch_turkish_utf8", "tr_TR.utf8", "tr_TR", "UTF-8"),
    ] {
        let destination = root.join(name);
        let source = installed.join(source);
        if ["LC_CTYPE", "LC_COLLATE"]
            .iter()
            .all(|category| source.join(category).is_file())
        {
            std::fs::create_dir(&destination).unwrap();
            for category in ["LC_CTYPE", "LC_COLLATE"] {
                std::fs::copy(source.join(category), destination.join(category)).unwrap();
            }
        } else {
            let output = Command::new("localedef")
                .args(["--no-archive", "-i", language, "-f", codeset])
                .arg(&destination)
                .output()
                .expect(
                    "fnmatch locale gate requires compiled locales or localedef and locale data",
                );
            assert!(
                output.status.success(),
                "localedef {name}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
    let files = root.join("files");
    std::fs::create_dir(&files).unwrap();
    for name in [
        &b"\xc9.log"[..],
        &b"\xe9.log"[..],
        &b"\xdd.log"[..],
        &b"\xfd.log"[..],
        b"I.log",
        b"i.log",
        b"Z.log",
        b"\xff.log",
        "é.log".as_bytes(),
        "ı.log".as_bytes(),
        "İ.log".as_bytes(),
    ] {
        std::fs::write(files.join(OsString::from_vec(name.to_vec())), b"fixture").unwrap();
    }
    root
}

#[test]
fn fnmatch_and_glob_use_active_byte_locales() {
    if std::env::var_os(CHILD).is_some() {
        let (candidate, host) = providers();
        let directory = PathBuf::from(std::env::var_os("LOCPATH").unwrap()).join("files");
        run_matrix(candidate, host, &directory);
        concurrent_selection(candidate, host);
        return;
    }
    let directory = fixtures();
    for mode in ["strict", "hardened"] {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", WORKER, "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .env("FRANKENLIBC_MODE", mode)
            .env("LOCPATH", &directory)
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{mode}: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("1 passed")
                && stdout.contains("fnmatch/glob locale comparisons=355981"),
            "empty child execution: {stdout}"
        );
        eprintln!("{mode}: {stdout}");
    }
}
