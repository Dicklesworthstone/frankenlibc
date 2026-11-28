#![cfg(target_os = "linux")]
#![allow(unsafe_code)] // live host-glibc strcasecmp_l oracle

//! Independent GNU comparisons for byte case folding, explicit locale objects,
//! thread selections, substring search, and bounded/page-edge reads. Named
//! LC_CTYPE data is isolated from the installed locale tree; each provider owns
//! its own locale handles. This deliberately tests byte tables, not Unicode
//! folding: Turkish UTF-8 leaves ASCII I unchanged, whereas ISO-8859-9 maps it
//! to the single-byte dotless i.

use std::ffi::{CString, c_char, c_int, c_void};

// Host arms are resolved with `dlsym`, not declared at link time: fl exports
// all four of these into this binary, so link-time references can bind to fl
// and leave both arms as fl — green while proving nothing (bd-v0388t).
//
// The locale is part of the same problem. This gate built ONE locale_t from the
// link-time `newlocale` and passed it to BOTH implementations, so whichever did
// not create it received a foreign handle. Each arm now gets its own.
type CasecmpLFn = unsafe extern "C" fn(*const c_char, *const c_char, *mut c_void) -> c_int;
type NcasecmpLFn = unsafe extern "C" fn(*const c_char, *const c_char, usize, *mut c_void) -> c_int;
type NewlocaleFn = unsafe extern "C" fn(c_int, *const c_char, *mut c_void) -> *mut c_void;
type FreelocaleFn = unsafe extern "C" fn(*mut c_void);

fn host_symbol(name: &std::ffi::CStr, fl_addr: usize) -> *mut c_void {
    // SAFETY: libc.so.6 is the process host libc; flags request a local handle.
    let handle = unsafe { libc::dlopen(c"libc.so.6".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    assert!(!handle.is_null(), "dlopen libc.so.6");
    // SAFETY: the handle came from dlopen; name is NUL-terminated.
    let raw = unsafe { libc::dlsym(handle, name.as_ptr()) };
    assert!(!raw.is_null(), "dlsym {name:?}");
    assert_ne!(
        raw as usize, fl_addr,
        "the resolved oracle IS fl's {name:?} — this gate would compare fl to itself"
    );
    raw
}

fn host_strcasecmp_l() -> CasecmpLFn {
    // SAFETY: resolved symbol has POSIX's documented strcasecmp_l signature.
    unsafe {
        std::mem::transmute::<_, CasecmpLFn>(host_symbol(
            c"strcasecmp_l",
            frankenlibc_abi::string_abi::strcasecmp_l as *const () as usize,
        ))
    }
}
fn host_strncasecmp_l() -> NcasecmpLFn {
    // SAFETY: resolved symbol has POSIX's documented strncasecmp_l signature.
    unsafe {
        std::mem::transmute::<_, NcasecmpLFn>(host_symbol(
            c"strncasecmp_l",
            frankenlibc_abi::string_abi::strncasecmp_l as *const () as usize,
        ))
    }
}
fn host_newlocale() -> NewlocaleFn {
    // SAFETY: resolved symbol has POSIX's documented newlocale signature.
    unsafe {
        std::mem::transmute::<_, NewlocaleFn>(host_symbol(
            c"newlocale",
            frankenlibc_abi::locale_abi::newlocale as *const () as usize,
        ))
    }
}
fn host_freelocale() -> FreelocaleFn {
    // SAFETY: paired with host_newlocale — freeing a glibc locale_t through fl's
    // freelocale would be a cross-implementation free, not a test.
    unsafe {
        std::mem::transmute::<_, FreelocaleFn>(host_symbol(
            c"freelocale",
            frankenlibc_abi::locale_abi::freelocale as *const () as usize,
        ))
    }
}

const PAIRS: &[(&str, &str)] = &[
    ("Hello", "hello"),
    ("HELLO", "hello"),
    ("abc", "abd"),
    ("abc", "ABD"),
    ("a", "B"),
    ("", ""),
    ("x", ""),
    ("Foo", "FooBar"),
    ("z", "a"),
];

#[test]
fn strcasecmp_l_matches_glibc() {
    let strcasecmp_l = host_strcasecmp_l();
    let strncasecmp_l = host_strncasecmp_l();
    let newlocale = host_newlocale();
    let freelocale = host_freelocale();
    let cloc_name = CString::new("C").unwrap();
    let loc = unsafe { newlocale(libc::LC_ALL_MASK, cloc_name.as_ptr(), std::ptr::null_mut()) };
    assert!(!loc.is_null(), "host newlocale(C) failed");
    // One locale per implementation; a single shared handle would hand one of
    // them a locale_t it did not create.
    let fl_loc = unsafe {
        frankenlibc_abi::locale_abi::newlocale(
            libc::LC_ALL_MASK,
            cloc_name.as_ptr(),
            std::ptr::null_mut(),
        )
    };
    assert!(!fl_loc.is_null(), "fl newlocale(C) failed");

    for &(sa, sb) in PAIRS {
        let a = CString::new(sa).unwrap();
        let b = CString::new(sb).unwrap();
        let g = unsafe { strcasecmp_l(a.as_ptr(), b.as_ptr(), loc) };
        let f =
            unsafe { frankenlibc_abi::string_abi::strcasecmp_l(a.as_ptr(), b.as_ptr(), fl_loc) };
        assert_eq!(
            f.signum(),
            g.signum(),
            "strcasecmp_l({sa:?},{sb:?}): fl={f} glibc={g}"
        );

        for n in [0usize, 1, 3, 10] {
            let gn = unsafe { strncasecmp_l(a.as_ptr(), b.as_ptr(), n, loc) };
            let fnr = unsafe {
                frankenlibc_abi::string_abi::strncasecmp_l(a.as_ptr(), b.as_ptr(), n, fl_loc)
            };
            assert_eq!(
                fnr.signum(),
                gn.signum(),
                "strncasecmp_l({sa:?},{sb:?},{n}): fl={fnr} glibc={gn}"
            );
        }
    }

    unsafe { freelocale(loc) };
    unsafe { frankenlibc_abi::locale_abi::freelocale(fl_loc) };
}

mod selected_locales {
    use super::*;
    use frankenlibc_abi::{locale_abi as locale, string_abi as strings};
    use std::ffi::CStr;
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::{Arc, Barrier};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    type Casecmp = unsafe extern "C" fn(*const c_char, *const c_char) -> c_int;
    type Ncasecmp = unsafe extern "C" fn(*const c_char, *const c_char, usize) -> c_int;
    type Search = unsafe extern "C" fn(*const c_char, *const c_char) -> *mut c_char;
    type Setlocale = unsafe extern "C" fn(c_int, *const c_char) -> *const c_char;
    type Uselocale = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
    type Langinfo = unsafe extern "C" fn(c_int, *mut c_void) -> *const c_char;
    type Lower = unsafe extern "C" fn(c_int, *mut c_void) -> c_int;
    type Allocate = unsafe extern "C" fn(usize) -> *mut c_void;
    type Release = unsafe extern "C" fn(*mut c_void);
    type Usable = unsafe extern "C" fn(*mut c_void) -> usize;

    const WORKER: &str = "selected_locales::byte_casefold_matches_live_glibc";
    const CHILD: &str = "FRANKENLIBC_CASEFOLD_CHILD";
    const GLOBAL: *mut c_void = usize::MAX as *mut c_void;
    const LOCALES: [(&CStr, &[u8], i32); 5] = [
        (c"C", b"ANSI_X3.4-1968", 105),
        (c"C.UTF-8", b"UTF-8", 105),
        (c"fl_case_latin1", b"ISO-8859-1", 105),
        (c"fl_case_turkish_utf8", b"UTF-8", 73),
        (c"fl_case_turkish_latin5", b"ISO-8859-9", 253),
    ];

    #[derive(Clone, Copy)]
    struct Api {
        compare: Casecmp,
        bounded: Ncasecmp,
        explicit: [CasecmpLFn; 2],
        bounded_explicit: [NcasecmpLFn; 2],
        search: [Search; 2],
        new: NewlocaleFn,
        free: FreelocaleFn,
        set: Setlocale,
        select: Uselocale,
        info: Langinfo,
        lower: Lower,
        allocate: Allocate,
        release: Release,
        usable: Usable,
    }

    impl Api {
        fn native() -> Self {
            Self {
                compare: strings::strcasecmp,
                bounded: strings::strncasecmp,
                explicit: [strings::strcasecmp_l, strings::__strcasecmp_l],
                bounded_explicit: [strings::strncasecmp_l, strings::__strncasecmp_l],
                search: [strings::strcasestr, strings::__strcasestr],
                new: locale::newlocale,
                free: locale::freelocale,
                set: locale::setlocale,
                select: locale::uselocale,
                info: locale::nl_langinfo_l,
                lower: frankenlibc_abi::ctype_abi::tolower_l,
                allocate: frankenlibc_abi::malloc_abi::malloc,
                release: frankenlibc_abi::malloc_abi::free,
                usable: frankenlibc_abi::malloc_abi::malloc_usable_size,
            }
        }

        fn loaded(path: &CStr, aliases: bool) -> Self {
            // SAFETY: the filename is terminated. The handle stays live for
            // the process; DEEPBIND keeps a supplied release artifact's own
            // internal calls independent from this Rust test executable.
            let handle = unsafe {
                libc::dlopen(
                    path.as_ptr(),
                    libc::RTLD_NOW | libc::RTLD_LOCAL | libc::RTLD_DEEPBIND,
                )
            };
            assert!(!handle.is_null(), "dlopen {path:?}");
            macro_rules! symbol {
                ($name:expr, $ty:ty) => {{
                    // SAFETY: each constant symbol below has the stated C ABI.
                    let pointer = unsafe { libc::dlsym(handle, $name.as_ptr()) };
                    assert!(!pointer.is_null(), "missing {:?} in {path:?}", $name);
                    unsafe { std::mem::transmute::<*mut c_void, $ty>(pointer) }
                }};
            }
            Self {
                compare: symbol!(c"strcasecmp", Casecmp),
                bounded: symbol!(c"strncasecmp", Ncasecmp),
                explicit: [
                    symbol!(c"strcasecmp_l", CasecmpLFn),
                    symbol!(
                        if aliases {
                            c"__strcasecmp_l"
                        } else {
                            c"strcasecmp_l"
                        },
                        CasecmpLFn
                    ),
                ],
                bounded_explicit: [
                    symbol!(c"strncasecmp_l", NcasecmpLFn),
                    symbol!(
                        if aliases {
                            c"__strncasecmp_l"
                        } else {
                            c"strncasecmp_l"
                        },
                        NcasecmpLFn
                    ),
                ],
                search: [
                    symbol!(c"strcasestr", Search),
                    symbol!(
                        if aliases {
                            c"__strcasestr"
                        } else {
                            c"strcasestr"
                        },
                        Search
                    ),
                ],
                new: symbol!(c"newlocale", NewlocaleFn),
                free: symbol!(c"freelocale", FreelocaleFn),
                set: symbol!(c"setlocale", Setlocale),
                select: symbol!(c"uselocale", Uselocale),
                info: symbol!(c"nl_langinfo_l", Langinfo),
                lower: symbol!(c"tolower_l", Lower),
                allocate: symbol!(c"malloc", Allocate),
                release: symbol!(c"free", Release),
                usable: symbol!(c"malloc_usable_size", Usable),
            }
        }

        fn create(self, name: &CStr) -> *mut c_void {
            // SAFETY: each implementation creates and later frees its own
            // complete LC_CTYPE object. Other categories remain C.
            let object =
                unsafe { (self.new)(libc::LC_CTYPE_MASK, name.as_ptr(), std::ptr::null_mut()) };
            assert!(!object.is_null(), "newlocale {name:?}");
            object
        }
    }

    fn providers() -> (Api, Api) {
        let candidate = match std::env::var_os("FRANKENLIBC_TEST_LIBRARY") {
            Some(path) => Api::loaded(&CString::new(path.as_bytes()).unwrap(), true),
            None => Api::native(),
        };
        let host = Api::loaded(c"libc.so.6", false);
        for (candidate, host) in [
            (candidate.compare as usize, host.compare as usize),
            (candidate.bounded as usize, host.bounded as usize),
            (candidate.explicit[0] as usize, host.explicit[0] as usize),
            (
                candidate.bounded_explicit[0] as usize,
                host.bounded_explicit[0] as usize,
            ),
            (candidate.search[0] as usize, host.search[0] as usize),
            (candidate.new as usize, host.new as usize),
            (candidate.select as usize, host.select as usize),
        ] {
            assert_ne!(
                candidate, host,
                "oracle and candidate must be different providers"
            );
        }
        (candidate, host)
    }

    fn locale_directory() -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("fl-casefold-{}-{stamp}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let installed = std::env::var_os("FRANKENLIBC_TEST_LOCALE_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/usr/lib/locale"));
        for (name, source, language, codeset) in [
            ("fl_case_latin1", "fr_FR", "fr_FR", "ISO-8859-1"),
            ("fl_case_turkish_utf8", "tr_TR.utf8", "tr_TR", "UTF-8"),
            ("fl_case_turkish_latin5", "tr_TR", "tr_TR", "ISO-8859-9"),
        ] {
            let source = installed.join(source).join("LC_CTYPE");
            let destination = directory.join(name);
            if source.is_file() {
                std::fs::create_dir(&destination).unwrap();
                std::fs::copy(&source, destination.join("LC_CTYPE")).unwrap();
            } else {
                let output = Command::new("localedef")
                    .args(["--no-archive", "-i", language, "-f", codeset])
                    .arg(destination)
                    .output()
                    .expect("casefold gate requires compiled locales or localedef and locale data");
                assert!(
                    output.status.success(),
                    "localedef {name}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
        directory
    }

    fn offset(pointer: *mut c_char, source: &[u8]) -> Option<usize> {
        if pointer.is_null() {
            None
        } else {
            Some(
                (pointer as usize)
                    .checked_sub(source.as_ptr() as usize)
                    .filter(|&offset| offset < source.len())
                    .expect("search result outside input"),
            )
        }
    }

    fn search_cases(candidate: Api, host: Api, name: &CStr) {
        let cases: &[(&[u8], &[u8])] = &[
            (b"before-I-after-i\0", b"i\0"),
            (b"before-I-after-\xfd\0", b"\xfd\0"),
            (b"a\xc9bc-\xe9BC\0", b"\xe9b\0"),
            (b"\xc9\0\xe9\0", b"\xe9\0"),
            (b"one\0", b"\0"),
            (b"\0", b"longer\0"),
            (b"\xff\xdf\xff\0", b"\xff\0"),
        ];
        let mut periodic_hay = vec![0xc9; 65_536];
        periodic_hay.extend_from_slice(b"X\0");
        let mut periodic_needle = vec![0xe9; 4096];
        periodic_needle.extend_from_slice(b"X\0");
        for (hay, needle) in cases.iter().copied().chain(std::iter::once((
            periodic_hay.as_slice(),
            periodic_needle.as_slice(),
        ))) {
            // SAFETY: each byte slice has a terminating NUL; returned offsets
            // are checked using integers rather than subtracting foreign pointers.
            let expected = offset(
                unsafe { (host.search[0])(hay.as_ptr().cast(), needle.as_ptr().cast()) },
                hay,
            );
            for search in candidate.search {
                let actual = offset(
                    unsafe { search(hay.as_ptr().cast(), needle.as_ptr().cast()) },
                    hay,
                );
                assert_eq!(
                    actual,
                    expected,
                    "strcasestr locale={name:?} hay_len={} needle_len={}",
                    hay.len(),
                    needle.len()
                );
            }
        }
    }

    struct Guarded {
        mapping: *mut c_void,
        size: usize,
        start: *mut u8,
    }

    impl Guarded {
        fn new(bytes: &[u8]) -> Self {
            // SAFETY: fresh anonymous pages belong exclusively to this test.
            let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
            assert!(page >= bytes.len());
            let mapping = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    page * 2,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            assert_ne!(mapping, libc::MAP_FAILED);
            let start = unsafe { mapping.cast::<u8>().add(page - bytes.len()) };
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), start, bytes.len()) };
            assert_eq!(
                unsafe {
                    libc::mprotect(mapping.cast::<u8>().add(page).cast(), page, libc::PROT_NONE)
                },
                0
            );
            Self {
                mapping,
                size: page * 2,
                start,
            }
        }
    }

    impl Drop for Guarded {
        fn drop(&mut self) {
            // SAFETY: this test exclusively owns the complete live mapping.
            assert_eq!(unsafe { libc::munmap(self.mapping, self.size) }, 0);
        }
    }

    fn guarded(
        candidate: Api,
        host: Api,
        name: &CStr,
        native_locale: *mut c_void,
        host_locale: *mut c_void,
    ) {
        let left = Guarded::new(b"\xc9I\0");
        let right = Guarded::new(b"\xe9i\0");
        // SAFETY: both strings terminate in the final readable byte; the next
        // page is inaccessible and must not be inspected by either provider.
        let expected =
            unsafe { (host.explicit[0])(left.start.cast(), right.start.cast(), host_locale) }
                .signum();
        assert_eq!(
            unsafe { (candidate.compare)(left.start.cast(), right.start.cast()) }.signum(),
            expected,
            "guarded unbounded ambient {name:?}"
        );
        for compare in candidate.explicit {
            assert_eq!(
                unsafe { compare(left.start.cast(), right.start.cast(), native_locale) }.signum(),
                expected,
                "guarded unbounded explicit {name:?}"
            );
        }
        for n in [0, 1, 2, 3, usize::MAX] {
            let expected = unsafe {
                (host.bounded_explicit[0])(left.start.cast(), right.start.cast(), n, host_locale)
            }
            .signum();
            for bounded in candidate.bounded_explicit {
                assert_eq!(
                    unsafe { bounded(left.start.cast(), right.start.cast(), n, native_locale) }
                        .signum(),
                    expected,
                    "guarded {name:?} n={n}"
                );
            }
            assert_eq!(
                unsafe { (candidate.bounded)(left.start.cast(), right.start.cast(), n) }.signum(),
                expected,
                "guarded ambient {name:?} n={n}"
            );
        }
        let one = Guarded::new(b"I");
        let other = Guarded::new(b"i");
        for bounded in candidate.bounded_explicit {
            let expected = unsafe {
                (host.bounded_explicit[0])(one.start.cast(), other.start.cast(), 1, host_locale)
            }
            .signum();
            assert_eq!(
                unsafe { bounded(one.start.cast(), other.start.cast(), 1, native_locale) }.signum(),
                expected,
                "one-byte unterminated {name:?}"
            );
            assert_eq!(
                unsafe {
                    bounded(
                        one.start.add(1).cast(),
                        other.start.add(1).cast(),
                        0,
                        native_locale,
                    )
                },
                0,
                "zero bound must not read guarded pages"
            );
        }
        assert_eq!(
            unsafe { (candidate.bounded)(one.start.add(1).cast(), other.start.add(1).cast(), 0) },
            0
        );
        let needle = Guarded::new(b"i\0");
        let hay = unsafe { std::slice::from_raw_parts(left.start, 3) };
        let expected = offset(
            unsafe { (host.search[0])(left.start.cast(), needle.start.cast()) },
            hay,
        );
        for search in candidate.search {
            assert_eq!(
                offset(
                    unsafe { search(left.start.cast(), needle.start.cast()) },
                    hay
                ),
                expected,
                "guarded search {name:?}"
            );
        }
    }

    struct Allocation {
        pointer: *mut u8,
        capacity: usize,
        release: Release,
    }

    impl Allocation {
        fn filled(api: Api, requested: usize, byte: u8) -> Self {
            // SAFETY: allocate/query/free are all from the same candidate.
            // Every advertised usable byte is writable; filling the entire
            // extent prevents incidental allocator padding from acting as NUL.
            let pointer = unsafe { (api.allocate)(requested) };
            assert!(!pointer.is_null(), "tracked test allocation");
            let allocation = Self {
                pointer: pointer.cast(),
                capacity: unsafe { (api.usable)(pointer) },
                release: api.release,
            };
            assert!(allocation.capacity >= requested);
            assert!(allocation.capacity <= isize::MAX as usize);
            unsafe {
                std::ptr::write_bytes(allocation.pointer, byte, allocation.capacity);
            }
            allocation
        }
    }

    impl Drop for Allocation {
        fn drop(&mut self) {
            // SAFETY: this test still owns the original live allocation base.
            unsafe { (self.release)(self.pointer.cast()) };
        }
    }

    fn hardened_tracked_strings(candidate: Api, native_locale: *mut c_void) {
        let upper = Allocation::filled(candidate, 65, 0xc9);
        let lower = Allocation::filled(candidate, 65, 0xe9);
        // malloc may advertise different capacities. Equal remaining extents
        // make the comparison contract independent of allocator size classes.
        let length = upper.capacity.min(lower.capacity);
        // SAFETY: each interior pointer retains exactly length readable bytes.
        let left = unsafe { upper.pointer.add(upper.capacity - length) }.cast();
        let right = unsafe { lower.pointer.add(lower.capacity - length) }.cast();

        // These deliberately unterminated inputs are only passed to hardened
        // FrankenLibC. GNU behavior is undefined here and is not an oracle.
        assert_eq!(unsafe { (candidate.compare)(left, right) }, 0);
        assert_eq!(unsafe { (candidate.bounded)(left, right, usize::MAX) }, 0);
        for compare in candidate.explicit {
            assert_eq!(unsafe { compare(left, right, native_locale) }, 0);
            assert!(
                unsafe { compare(left, right.add(1), native_locale) } > 0,
                "the shorter tracked operand has an implicit terminating NUL"
            );
        }
        assert!(unsafe { (candidate.compare)(left, right.add(1)) } > 0);
        for compare in candidate.bounded_explicit {
            assert_eq!(
                unsafe { compare(left, right, usize::MAX, native_locale) },
                0
            );
            assert_eq!(
                unsafe { compare(left, right.add(1), usize::MAX, native_locale) },
                0,
                "bounded comparison clamps to the shorter tracked extent"
            );
        }

        // An unequal final admitted byte prevents a blanket denial returning
        // zero from masquerading as successful bounded comparison.
        unsafe { *lower.pointer.add(lower.capacity - 1) = 0xea };
        assert!(unsafe { (candidate.compare)(left, right) } < 0);
        assert!(unsafe { (candidate.bounded)(left, right, usize::MAX) } < 0);
        for compare in candidate.explicit {
            assert!(unsafe { compare(left, right, native_locale) } < 0);
        }
        for compare in candidate.bounded_explicit {
            assert!(unsafe { compare(left, right, usize::MAX, native_locale) } < 0);
        }
        unsafe {
            *lower.pointer.add(lower.capacity - 1) = 0xe9;
            std::ptr::write_bytes(upper.pointer, b'!', 3);
        }
        // The two-byte needle and the haystack have no terminator, so search
        // must use their tracked bounds and return the first folded match.
        let needle = unsafe { lower.pointer.add(lower.capacity - 2) }.cast();
        let hay = unsafe { std::slice::from_raw_parts(upper.pointer, upper.capacity) };
        for search in candidate.search {
            assert_eq!(
                offset(unsafe { search(upper.pointer.cast(), needle) }, hay),
                Some(3)
            );
            assert!(
                unsafe { search(upper.pointer.add(upper.capacity - 1).cast(), needle) }.is_null(),
                "a two-byte needle does not fit a one-byte tracked haystack"
            );
        }
    }

    fn run_matrix(candidate: Api, host: Api) {
        let mut comparisons = 0usize;
        for (name, codeset, lower_i) in LOCALES {
            let native_locale = candidate.create(name);
            let host_locale = host.create(name);
            for (api, handle) in [(candidate, native_locale), (host, host_locale)] {
                // These checks prove a copied/compiled fixture is the intended
                // locale, including its distinguishing byte-folding behavior.
                assert_eq!(
                    unsafe { CStr::from_ptr((api.info)(libc::CODESET, handle)) }.to_bytes(),
                    codeset
                );
                assert_eq!(unsafe { (api.lower)(i32::from(b'I'), handle) }, lower_i);
                assert!(!unsafe { (api.select)(GLOBAL) }.is_null());
                // An explicit named locale must work against a C ambient
                // locale, and an explicit C object against a Turkish ambient.
                let ambient = if name == c"C" || name == c"C.UTF-8" {
                    c"fl_case_turkish_latin5"
                } else {
                    c"C"
                };
                assert!(!unsafe { (api.set)(libc::LC_CTYPE, ambient.as_ptr()) }.is_null());
            }
            for a in 0..=255u8 {
                for b in 0..=255u8 {
                    let (left, right) = ([a, 0], [b, 0]);
                    // SAFETY: both fixed arrays are NUL-terminated; high bytes
                    // are passed unsigned through the actual ABI entrypoints.
                    let expected = unsafe {
                        (host.explicit[0])(left.as_ptr().cast(), right.as_ptr().cast(), host_locale)
                    }
                    .signum();
                    assert_eq!(
                        unsafe {
                            (candidate.explicit[0])(
                                left.as_ptr().cast(),
                                right.as_ptr().cast(),
                                native_locale,
                            )
                        }
                        .signum(),
                        expected,
                        "explicit {name:?}: {a:#x}/{b:#x}"
                    );
                    assert_eq!(
                        unsafe {
                            (candidate.bounded_explicit[0])(
                                left.as_ptr().cast(),
                                right.as_ptr().cast(),
                                1,
                                native_locale,
                            )
                        }
                        .signum(),
                        expected,
                        "explicit bounded {name:?}: {a:#x}/{b:#x}"
                    );
                    comparisons += 2;
                }
            }
            for (api, handle) in [(candidate, native_locale), (host, host_locale)] {
                assert!(!unsafe { (api.select)(handle) }.is_null());
            }
            for a in 0..=255u8 {
                let (left, right) = ([a, b'I', 0], [a ^ 0x20, b'i', 0]);
                let expected =
                    unsafe { (host.compare)(left.as_ptr().cast(), right.as_ptr().cast()) }.signum();
                assert_eq!(
                    unsafe { (candidate.compare)(left.as_ptr().cast(), right.as_ptr().cast()) }
                        .signum(),
                    expected,
                    "ambient {name:?}: {a:#x}"
                );
                for compare in candidate.explicit {
                    assert_eq!(
                        unsafe {
                            compare(left.as_ptr().cast(), right.as_ptr().cast(), native_locale)
                        }
                        .signum(),
                        expected,
                        "alias {name:?}: {a:#x}"
                    );
                }
                for n in [0, 1, 2, 3, usize::MAX] {
                    let expected =
                        unsafe { (host.bounded)(left.as_ptr().cast(), right.as_ptr().cast(), n) }
                            .signum();
                    assert_eq!(
                        unsafe {
                            (candidate.bounded)(left.as_ptr().cast(), right.as_ptr().cast(), n)
                        }
                        .signum(),
                        expected,
                        "ambient bounded {name:?}: {a:#x}, n={n}"
                    );
                    for compare in candidate.bounded_explicit {
                        assert_eq!(
                            unsafe {
                                compare(
                                    left.as_ptr().cast(),
                                    right.as_ptr().cast(),
                                    n,
                                    native_locale,
                                )
                            }
                            .signum(),
                            expected,
                            "bounded alias {name:?}: {a:#x}, n={n}"
                        );
                    }
                }
            }
            search_cases(candidate, host, name);
            guarded(candidate, host, name, native_locale, host_locale);
            if name == c"fl_case_latin1"
                && std::env::var("FRANKENLIBC_MODE").as_deref() == Ok("hardened")
            {
                hardened_tracked_strings(candidate, native_locale);
            }
            for (api, handle) in [(candidate, native_locale), (host, host_locale)] {
                assert_eq!(
                    unsafe { (api.select)(std::ptr::null_mut()) },
                    handle,
                    "explicit calls must preserve selection"
                );
                assert!(!unsafe { (api.select)(GLOBAL) }.is_null());
                unsafe { (api.free)(handle) };
            }
        }
        assert_eq!(comparisons, 5 * 256 * 256 * 2);
        println!("byte-casefold exhaustive comparisons={comparisons}");
    }

    fn concurrent_selection(candidate: Api, host: Api) {
        let barrier = Arc::new(Barrier::new(2));
        let threads: Vec<_> = [c"C", c"fl_case_turkish_latin5"]
            .into_iter()
            .map(|name| {
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    let native = candidate.create(name);
                    let reference = host.create(name);
                    assert!(!unsafe { (candidate.select)(native) }.is_null());
                    assert!(!unsafe { (host.select)(reference) }.is_null());
                    barrier.wait();
                    // Defer assertions until both workers leave the final barrier,
                    // so a bad mapping cannot strand its peer during cleanup.
                    let mut failures = 0;
                    for _ in 0..512 {
                        let expected =
                            unsafe { (host.compare)(c"I".as_ptr(), c"i".as_ptr()) }.signum();
                        failures += usize::from(
                            unsafe { (candidate.compare)(c"I".as_ptr(), c"i".as_ptr()) }.signum()
                                != expected,
                        );
                        failures += usize::from(
                            unsafe { (candidate.bounded)(c"I".as_ptr(), c"i".as_ptr(), 1) }
                                .signum()
                                != expected,
                        );
                        let hay = b"I_i\0";
                        let expected = offset(
                            unsafe { (host.search[0])(hay.as_ptr().cast(), c"i".as_ptr()) },
                            hay,
                        );
                        failures += usize::from(
                            offset(
                                unsafe {
                                    (candidate.search[0])(hay.as_ptr().cast(), c"i".as_ptr())
                                },
                                hay,
                            ) != expected,
                        );
                    }
                    barrier.wait();
                    assert_eq!(unsafe { (candidate.select)(std::ptr::null_mut()) }, native);
                    unsafe {
                        (candidate.select)(GLOBAL);
                        (host.select)(GLOBAL);
                        (candidate.free)(native);
                        (host.free)(reference);
                    }
                    assert_eq!(failures, 0, "concurrent {name:?} selection");
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
    }

    #[test]
    fn byte_casefold_matches_live_glibc() {
        if std::env::var_os(CHILD).is_some() {
            let (candidate, host) = providers();
            run_matrix(candidate, host);
            concurrent_selection(candidate, host);
            return;
        }
        let directory = locale_directory();
        for mode in ["strict", "hardened"] {
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", WORKER, "--nocapture", "--test-threads=1"])
                .env(CHILD, "1")
                .env("FRANKENLIBC_MODE", mode)
                .env("LOCPATH", &directory)
                .env("LC_ALL", "C")
                .env("LANG", "C")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(120);
            while child.try_wait().unwrap().is_none() {
                if Instant::now() >= deadline {
                    child.kill().unwrap();
                    let output = child.wait_with_output().unwrap();
                    panic!(
                        "{mode} timed out: {}\n{}",
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr)
                    );
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "{mode}: {}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                stdout.contains("1 passed") && stdout.contains("exhaustive comparisons=655360"),
                "empty child execution: {stdout}"
            );
            eprintln!("{mode}: {stdout}");
        }
    }
}
