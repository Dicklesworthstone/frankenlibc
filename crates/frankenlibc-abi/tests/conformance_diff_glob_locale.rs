#![cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]

#[path = "common/dlsym_oracle.rs"]
mod dlsym_oracle;

use frankenlibc_abi::{locale_abi, string_abi, unistd_abi};
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::os::unix::ffi::OsStrExt;

type Glob = unsafe extern "C" fn(
    *const c_char,
    c_int,
    Option<unsafe extern "C" fn(*const c_char, c_int) -> c_int>,
    *mut c_void,
) -> c_int;
type GlobFree = unsafe extern "C" fn(*mut c_void);

fn expand(glob: Glob, free: GlobFree, pattern: &CStr, flags: i32) -> (i32, Vec<Vec<u8>>) {
    let mut g: libc::glob_t = unsafe { std::mem::zeroed() };
    let ptr = (&raw mut g).cast();
    let rc = unsafe { glob(pattern.as_ptr(), flags, None, ptr) };
    let paths = (0..g.gl_pathc)
        .map(|i| unsafe { CStr::from_ptr(*g.gl_pathv.add(i)).to_bytes().to_vec() })
        .collect();
    unsafe { free(ptr) };
    (rc, paths)
}

#[test]
fn glob_matches_and_orders_paths_in_the_selected_locale() {
    // This integration binary owns its process locale. Neither provider's
    // result may be re-sorted before comparison.
    let providers = [
        (
            c"glob",
            c"globfree",
            string_abi::glob as Glob,
            string_abi::globfree as GlobFree,
        ),
        (
            c"glob64",
            c"globfree64",
            unistd_abi::glob64 as Glob,
            unistd_abi::globfree64 as GlobFree,
        ),
    ]
    .map(|(name, free_name, candidate, free)| {
        let host: Glob = unsafe { dlsym_oracle::host_fn(name, candidate as *const ()) };
        let host_free: GlobFree = unsafe { dlsym_oracle::host_fn(free_name, free as *const ()) };
        (name, candidate, free, host, host_free)
    });
    let host_setlocale: unsafe extern "C" fn(c_int, *const c_char) -> *mut c_char =
        unsafe { dlsym_oracle::host_fn(c"setlocale", locale_abi::setlocale as *const ()) };
    let dir = std::env::temp_dir().join(format!("fl-glob-locale-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    for name in ["é", "a", "Z", "Å", "b", "ü", "z"] {
        std::fs::create_dir(dir.join(name)).unwrap();
        std::fs::write(dir.join(name).join("é"), b"").unwrap();
    }
    for name in [
        "star*dir",
        "starXdir",
        "question?dir",
        "questionXdir",
        "bracket[dir",
        "space dir",
        r"back\slash",
        r"back\\slash",
        "backslash",
        ".hidden",
        r"\.hidden",
    ] {
        std::fs::create_dir(dir.join(name)).unwrap();
        std::fs::write(dir.join(name).join("leaf.txt"), b"").unwrap();
    }
    for name in ["star*dir", r"back\slash"] {
        let nested = dir.join(name).join("nest?dir");
        std::fs::create_dir(&nested).unwrap();
        std::fs::write(nested.join("leaf.txt"), b"").unwrap();
    }
    let dot_context = dir.join("dot-context");
    std::fs::create_dir(&dot_context).unwrap();
    std::fs::create_dir(dot_context.join("child")).unwrap();
    std::fs::write(dot_context.join("leaf.txt"), b"").unwrap();

    // Positive oracle results must contain the known pathname. Matching empty
    // results from both providers cannot satisfy these regression cases.
    let escaped_cases: &[(&str, i32, Option<&str>)] = &[
        (r"star\*dir/*.txt", 0, Some("star*dir/leaf.txt")),
        (r"question\?dir/*.txt", 0, Some("question?dir/leaf.txt")),
        (r"bracket\[dir/*.txt", 0, Some("bracket[dir/leaf.txt")),
        (r"space\ dir/*.txt", 0, Some("space dir/leaf.txt")),
        (r"back\\slash/*.txt", 0, Some(r"back\slash/leaf.txt")),
        (
            r"back\\slash/*.txt",
            libc::GLOB_NOESCAPE,
            Some(r"back\\slash/leaf.txt"),
        ),
        (r"space\ dir/*.txt", libc::GLOB_NOESCAPE, None),
        (
            r"star\*dir/nest\?dir/*.txt",
            0,
            Some("star*dir/nest?dir/leaf.txt"),
        ),
        (
            r"sta*/nest\?dir/*.txt",
            0,
            Some("star*dir/nest?dir/leaf.txt"),
        ),
        (
            r"back*/nest\?dir/*.txt",
            0,
            Some(r"back\slash/nest?dir/leaf.txt"),
        ),
        (r"star\*dir\/leaf.txt", 0, Some("star*dir/leaf.txt")),
        (r"star\*dir", libc::GLOB_MARK, Some("star*dir/")),
        (r"star\*dir/", 0, Some("star*dir/")),
        (r"\.h*", 0, Some(".hidden")),
        (r"\.h*", libc::GLOB_MARK, Some(".hidden/")),
        (r"\.h*/leaf.txt", 0, Some(".hidden/leaf.txt")),
        (r"\.h*", libc::GLOB_NOESCAPE, Some(r"\.hidden")),
        (
            r"\.h*/leaf.txt",
            libc::GLOB_NOESCAPE,
            Some(r"\.hidden/leaf.txt"),
        ),
        ("[.]hidden", 0, None),
        ("[.]hidden", libc::GLOB_PERIOD, Some(".hidden")),
        (
            r"dot-context/child/\.?/leaf.txt",
            0,
            Some("dot-context/child/../leaf.txt"),
        ),
        ("dot-context/child/?./leaf.txt", libc::GLOB_PERIOD, None),
        (r"missing\ name/*.txt", 0, None),
        (
            r"missing\ name/*.txt",
            libc::GLOB_NOCHECK,
            Some(r"missing\ name/*.txt"),
        ),
    ];

    for locale in [c"C", c"C.UTF-8", c"en_US.UTF-8"] {
        if unsafe { host_setlocale(libc::LC_ALL, locale.as_ptr()) }.is_null() {
            assert_eq!(locale, c"en_US.UTF-8", "required locale missing");
            continue;
        }
        assert!(!unsafe { locale_abi::setlocale(libc::LC_ALL, locale.as_ptr()) }.is_null());
        for (pattern, flags) in [
            ("?", 0),
            ("[[:alpha:]]", 0),
            ("[[=a=]]", 0),
            ("[a-z]", 0),
            ("?/?", 0),
            ("*", 0),
            ("?", libc::GLOB_NOSORT),
            ("{z*,*}", libc::GLOB_BRACE),
        ] {
            let pattern = CString::new(dir.join(pattern).as_os_str().as_bytes()).unwrap();
            for (name, candidate, free, host, host_free) in providers {
                let expected = expand(host, host_free, &pattern, flags);
                let actual = expand(candidate, free, &pattern, flags);
                assert_eq!(
                    actual, expected,
                    "{name:?} {locale:?} {pattern:?} {flags:#x}"
                );
            }
        }
        for &(pattern, flags, path) in escaped_cases {
            let pattern = CString::new(dir.join(pattern).as_os_str().as_bytes()).unwrap();
            let expected_paths = path
                .map(|path| vec![dir.join(path).as_os_str().as_bytes().to_vec()])
                .unwrap_or_default();
            let fixture_expected = (
                if path.is_some() {
                    0
                } else {
                    libc::GLOB_NOMATCH
                },
                expected_paths,
            );
            for (name, candidate, free, host, host_free) in providers {
                let expected = expand(host, host_free, &pattern, flags);
                assert_eq!(
                    expected, fixture_expected,
                    "oracle {name:?} {locale:?} {pattern:?} {flags:#x}"
                );
                let actual = expand(candidate, free, &pattern, flags);
                assert_eq!(
                    actual, expected,
                    "{name:?} {locale:?} {pattern:?} {flags:#x}"
                );
            }
        }
    }

    // The trailing 0x5c byte of this Shift-JIS character is literal pathname
    // data. Removing it as a backslash escape would corrupt the directory.
    let sjis_dir = dir.join(std::ffi::OsStr::from_bytes(&[0x95, 0x5c]));
    std::fs::create_dir(&sjis_dir).unwrap();
    std::fs::write(sjis_dir.join("leaf.txt"), b"").unwrap();
    assert!(!unsafe { host_setlocale(libc::LC_ALL, c"C".as_ptr()) }.is_null());
    assert!(!unsafe { locale_abi::setlocale(libc::LC_ALL, c"C".as_ptr()) }.is_null());
    if !unsafe { host_setlocale(libc::LC_CTYPE, c"ja_JP.SJIS".as_ptr()) }.is_null() {
        assert!(
            !unsafe { locale_abi::setlocale(libc::LC_CTYPE, c"ja_JP.SJIS".as_ptr()) }.is_null()
        );
        let pattern = CString::new(sjis_dir.join("*.txt").as_os_str().as_bytes()).unwrap();
        let fixture_expected = (
            0,
            vec![sjis_dir.join("leaf.txt").as_os_str().as_bytes().to_vec()],
        );
        for flags in [0, libc::GLOB_NOESCAPE] {
            for (name, candidate, free, host, host_free) in providers {
                let expected = expand(host, host_free, &pattern, flags);
                assert_eq!(
                    expected, fixture_expected,
                    "oracle {name:?} ja_JP.SJIS {pattern:?} {flags:#x}"
                );
                let actual = expand(candidate, free, &pattern, flags);
                assert_eq!(
                    actual, expected,
                    "{name:?} ja_JP.SJIS {pattern:?} {flags:#x}"
                );
            }
        }
    } else {
        assert!(
            std::env::var_os("FRANKENLIBC_GLOB_REQUIRE_SJIS").is_none(),
            "required ja_JP.SJIS locale missing"
        );
        eprintln!("SKIP: ja_JP.SJIS literal-prefix preservation (locale unavailable)");
    }
    std::fs::remove_dir_all(dir).unwrap();
}
