#![cfg(target_os = "linux")]
#![allow(unsafe_code)] // GLOB_ALTDIRFUNC callbacks + live host-glibc oracle

//! Differential test for `glob` GLOB_ALTDIRFUNC (bd-2g7oyh.92): the caller's
//! gl_opendir/gl_readdir/gl_closedir/gl_stat/gl_lstat callbacks must drive the
//! whole walk. The `cb_readdir` callback here wraps the real `readdir` but SKIPS
//! any entry whose name starts with `x`. So an engine that honours
//! GLOB_ALTDIRFUNC never sees `xhidden.txt`, whereas one that bypassed the
//! callbacks and used `std::fs` directly WOULD — proving fl actually routes
//! through the callbacks, and that it matches host glibc step for step.

use std::ffi::{CString, c_char, c_int, c_void};

use frankenlibc_abi::string_abi as fl;

// glibc's `glob_t` with the GNU GLOB_ALTDIRFUNC callbacks (x86_64 layout). The
// `libc` crate's `glob_t` doesn't expose these fields, so mirror it here.
#[repr(C)]
struct GlobT {
    gl_pathc: usize,
    gl_pathv: *mut *mut c_char,
    gl_offs: usize,
    gl_flags: c_int,
    gl_closedir: Option<unsafe extern "C" fn(*mut c_void)>,
    gl_readdir: Option<unsafe extern "C" fn(*mut c_void) -> *mut c_void>,
    gl_opendir: Option<unsafe extern "C" fn(*const c_char) -> *mut c_void>,
    gl_lstat: Option<unsafe extern "C" fn(*const c_char, *mut c_void) -> c_int>,
    gl_stat: Option<unsafe extern "C" fn(*const c_char, *mut c_void) -> c_int>,
}

unsafe extern "C" {
    fn glob(
        p: *const c_char,
        f: c_int,
        ef: Option<unsafe extern "C" fn(*const c_char, c_int) -> c_int>,
        g: *mut c_void,
    ) -> c_int;
    fn globfree(g: *mut c_void);
}

const GLOB_ALTDIRFUNC: c_int = 0x200;
const GLOB_MARK: c_int = libc::GLOB_MARK;

unsafe extern "C" fn cb_opendir(p: *const c_char) -> *mut c_void {
    unsafe { libc::opendir(p) as *mut c_void }
}
unsafe extern "C" fn cb_readdir(d: *mut c_void) -> *mut c_void {
    loop {
        let e = unsafe { libc::readdir(d as *mut libc::DIR) };
        if e.is_null() {
            return std::ptr::null_mut();
        }
        // Skip entries whose name begins with 'x' — the marker that proves the
        // glob engine is going through THIS callback, not std::fs.
        let first = unsafe { (*e).d_name[0] } as u8;
        if first != b'x' {
            return e as *mut c_void;
        }
    }
}
unsafe extern "C" fn cb_closedir(d: *mut c_void) {
    unsafe { libc::closedir(d as *mut libc::DIR) };
}
unsafe extern "C" fn cb_stat(p: *const c_char, b: *mut c_void) -> c_int {
    unsafe { libc::stat(p, b as *mut libc::stat) }
}
unsafe extern "C" fn cb_lstat(p: *const c_char, b: *mut c_void) -> c_int {
    unsafe { libc::lstat(p, b as *mut libc::stat) }
}

fn install_callbacks(g: &mut GlobT) {
    g.gl_opendir = Some(cb_opendir);
    g.gl_readdir = Some(cb_readdir);
    g.gl_closedir = Some(cb_closedir);
    g.gl_stat = Some(cb_stat);
    g.gl_lstat = Some(cb_lstat);
}

fn collect(g: &GlobT, ret: c_int, dir: &str) -> Vec<String> {
    if ret != 0 || g.gl_pathv.is_null() {
        return vec![format!("<ret={ret}>")];
    }
    let mut out = vec![];
    for i in 0..g.gl_pathc {
        let p = unsafe { *g.gl_pathv.add(i) };
        if p.is_null() {
            break;
        }
        let mut b = vec![];
        let mut j = 0isize;
        loop {
            let c = unsafe { *p.offset(j) } as u8;
            if c == 0 {
                break;
            }
            b.push(c);
            j += 1;
        }
        // Strip the temp-dir prefix so results are comparable + path-independent.
        let s = String::from_utf8_lossy(&b).into_owned();
        out.push(s.strip_prefix(dir).map(|r| r.to_string()).unwrap_or(s));
    }
    out.sort();
    out
}

fn run_fl(pat: &str, flags: c_int, dir: &str) -> (c_int, Vec<String>) {
    let cp = CString::new(pat).unwrap();
    let mut g: GlobT = unsafe { std::mem::zeroed() };
    install_callbacks(&mut g);
    let r = unsafe {
        fl::glob(
            cp.as_ptr(),
            flags,
            None,
            (&mut g) as *mut GlobT as *mut c_void,
        )
    };
    let out = collect(&g, r, dir);
    if r == 0 {
        unsafe { fl::globfree((&mut g) as *mut GlobT as *mut c_void) };
    }
    (r, out)
}

fn run_host(pat: &str, flags: c_int, dir: &str) -> (c_int, Vec<String>) {
    let cp = CString::new(pat).unwrap();
    let mut g: GlobT = unsafe { std::mem::zeroed() };
    install_callbacks(&mut g);
    let r = unsafe {
        glob(
            cp.as_ptr(),
            flags,
            None,
            (&mut g) as *mut GlobT as *mut c_void,
        )
    };
    let out = collect(&g, r, dir);
    if r == 0 {
        unsafe { globfree((&mut g) as *mut GlobT as *mut c_void) };
    }
    (r, out)
}

#[test]
fn glob_altdirfunc_matches_glibc() {
    let dir = std::env::temp_dir().join(format!("fl_glob_altdir_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for f in ["a.txt", "b.txt", "c.log", "xhidden.txt", "xskip.log"] {
        std::fs::write(dir.join(f), b"x").unwrap();
    }
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::write(dir.join("sub").join("deep.txt"), b"x").unwrap();
    std::fs::create_dir_all(dir.join("xsubdir")).unwrap();
    let dprefix = format!("{}/", dir.display());

    for (pat, flags) in [
        ("*", GLOB_ALTDIRFUNC),
        ("*.txt", GLOB_ALTDIRFUNC),
        ("*", GLOB_ALTDIRFUNC | GLOB_MARK),
        ("*/deep.txt", GLOB_ALTDIRFUNC),
        ("?.txt", GLOB_ALTDIRFUNC),
        ("[ab].txt", GLOB_ALTDIRFUNC),
        ("x*", GLOB_ALTDIRFUNC), // pattern targets the skipped names -> NOMATCH both
        ("sub/*", GLOB_ALTDIRFUNC),
    ] {
        let full = format!("{dprefix}{pat}");
        let f = run_fl(&full, flags, &dprefix);
        let h = run_host(&full, flags, &dprefix);
        assert_eq!(
            f, h,
            "glob({pat:?}, {flags:#x}) ALTDIRFUNC diverged: fl={f:?} glibc={h:?}"
        );
    }

    // Sanity: the marker file must actually be filtered (proves callbacks ran).
    let (_, paths) = run_fl(&format!("{dprefix}*"), GLOB_ALTDIRFUNC, &dprefix);
    assert!(
        !paths.iter().any(|p| p.starts_with('x')),
        "GLOB_ALTDIRFUNC readdir filter not honoured (std::fs bypass?): {paths:?}"
    );
    assert!(
        paths.contains(&"a.txt".to_string()),
        "expected a.txt in {paths:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(all(target_arch = "x86_64", target_env = "gnu"))]
#[path = "common/dlsym_oracle.rs"]
mod virtual_glob_oracle;

#[cfg(all(target_arch = "x86_64", target_env = "gnu"))]
mod virtual_filesystem {
    use super::{GlobT, fl, virtual_glob_oracle};
    use std::cell::Cell;
    use std::ffi::{CStr, CString, c_char, c_int, c_void};

    type Glob = unsafe extern "C" fn(
        *const c_char,
        c_int,
        Option<unsafe extern "C" fn(*const c_char, c_int) -> c_int>,
        *mut c_void,
    ) -> c_int;
    type GlobFree = unsafe extern "C" fn(*mut c_void);

    const ROOT: &str = "/__frankenlibc_virtual_glob_lstat_fixture__";
    const ROOT_ENTRIES: &[(&[u8], u8)] = &[
        (b"broken", libc::DT_LNK),
        (b"cycle", libc::DT_LNK),
        (b"dir", libc::DT_DIR),
        (b"linkdir", libc::DT_LNK),
        (b"plain", libc::DT_REG),
    ];
    const CHILD_ENTRIES: &[(&[u8], u8)] = &[(b"broken", libc::DT_LNK), (b"leaf", libc::DT_REG)];

    #[derive(Clone, Copy, Debug, Default)]
    struct Calls {
        opens: usize,
        closes: usize,
        reads: usize,
        stats: usize,
        lstats: usize,
    }

    thread_local! {
        static CALLS: Cell<Calls> = const {
            Cell::new(Calls {
                opens: 0,
                closes: 0,
                reads: 0,
                stats: 0,
                lstats: 0,
            })
        };
    }

    fn count(update: impl FnOnce(&mut Calls)) {
        CALLS.with(|cell| {
            let mut calls = cell.get();
            update(&mut calls);
            cell.set(calls);
        });
    }

    struct Directory {
        entries: &'static [(&'static [u8], u8)],
        next: usize,
        // Reused by every readdir call. The walker must copy each name.
        entry: libc::dirent,
    }

    fn relative(path: &[u8]) -> Option<&[u8]> {
        let suffix = path.strip_prefix(ROOT.as_bytes())?;
        if suffix.is_empty() {
            return Some(b"");
        }
        let mut suffix = suffix.strip_prefix(b"/")?;
        while let Some(shorter) = suffix.strip_suffix(b"/") {
            suffix = shorter;
        }
        Some(suffix)
    }

    fn file_type(path: &[u8], follow: bool) -> Result<libc::mode_t, c_int> {
        match path {
            b"" | b"dir" => Ok(libc::S_IFDIR),
            b"linkdir" => Ok(if follow { libc::S_IFDIR } else { libc::S_IFLNK }),
            b"plain" | b"dir/leaf" | b"linkdir/leaf" => Ok(libc::S_IFREG),
            b"broken" | b"dir/broken" | b"linkdir/broken" => {
                if follow {
                    Err(libc::ENOENT)
                } else {
                    Ok(libc::S_IFLNK)
                }
            }
            b"cycle" => {
                if follow {
                    Err(libc::ELOOP)
                } else {
                    Ok(libc::S_IFLNK)
                }
            }
            _ => Err(libc::ENOENT),
        }
    }

    fn set_errno(value: c_int) {
        // SAFETY: __errno_location returns this thread's writable errno cell.
        unsafe { *libc::__errno_location() = value };
    }

    unsafe extern "C" fn open_directory(path: *const c_char) -> *mut c_void {
        // SAFETY: glob passes a live, NUL-terminated pathname to its callback.
        let bytes = unsafe { CStr::from_ptr(path) }.to_bytes();
        let entries = match relative(bytes) {
            Some(b"") => ROOT_ENTRIES,
            Some(b"dir" | b"linkdir") => CHILD_ENTRIES,
            _ => {
                set_errno(libc::ENOENT);
                return std::ptr::null_mut();
            }
        };
        count(|calls| calls.opens += 1);
        let directory = Box::new(Directory {
            entries,
            next: 0,
            // SAFETY: dirent consists of integer fields and a character array.
            entry: unsafe { std::mem::zeroed() },
        });
        Box::into_raw(directory).cast()
    }

    unsafe extern "C" fn read_directory(handle: *mut c_void) -> *mut c_void {
        count(|calls| calls.reads += 1);
        // SAFETY: the handle came from open_directory and is live until close.
        let directory = unsafe { &mut *handle.cast::<Directory>() };
        let Some(&(name, kind)) = directory.entries.get(directory.next) else {
            set_errno(0);
            return std::ptr::null_mut();
        };
        directory.next += 1;
        // SAFETY: zeroing initializes all fields and the terminating NUL.
        // Every fixture name fits comfortably within d_name.
        directory.entry = unsafe { std::mem::zeroed() };
        directory.entry.d_ino = directory.next as _;
        directory.entry.d_type = kind;
        directory.entry.d_reclen = std::mem::size_of::<libc::dirent>() as _;
        for (slot, &byte) in directory.entry.d_name.iter_mut().zip(name) {
            *slot = byte as c_char;
        }
        (&raw mut directory.entry).cast()
    }

    unsafe extern "C" fn close_directory(handle: *mut c_void) {
        count(|calls| calls.closes += 1);
        // SAFETY: each successful open transfers one Box into its handle;
        // glob must return it exactly once to this callback.
        drop(unsafe { Box::from_raw(handle.cast::<Directory>()) });
    }

    unsafe fn metadata(path: *const c_char, output: *mut c_void, follow: bool) -> c_int {
        // SAFETY: glob supplies a live, NUL-terminated pathname.
        let bytes = unsafe { CStr::from_ptr(path) }.to_bytes();
        let Some(path) = relative(bytes) else {
            set_errno(libc::ENOENT);
            return -1;
        };
        // A trailing separator requires a directory and follows the final
        // symlink even for lstat, as filesystem pathname resolution does.
        let trailing_slash = bytes.ends_with(b"/");
        let kind = match file_type(path, follow || trailing_slash) {
            Ok(kind) if !trailing_slash || kind == libc::S_IFDIR => kind,
            Ok(_) => {
                set_errno(libc::ENOTDIR);
                return -1;
            }
            Err(error) => {
                set_errno(error);
                return -1;
            }
        };
        // SAFETY: glob provides an aligned stat output buffer. Initialize the
        // complete object before assigning the file type.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        st.st_mode = kind | 0o755;
        st.st_ino = 1;
        st.st_nlink = 1;
        unsafe { output.cast::<libc::stat>().write(st) };
        0
    }

    unsafe extern "C" fn stat_path(path: *const c_char, output: *mut c_void) -> c_int {
        count(|calls| calls.stats += 1);
        // SAFETY: forwarded arguments retain the glob stat callback contract.
        unsafe { metadata(path, output, true) }
    }

    unsafe extern "C" fn lstat_path(path: *const c_char, output: *mut c_void) -> c_int {
        count(|calls| calls.lstats += 1);
        // SAFETY: forwarded arguments retain the glob lstat callback contract.
        unsafe { metadata(path, output, false) }
    }

    fn expand(
        glob: Glob,
        free: GlobFree,
        pattern: &CStr,
        flags: c_int,
    ) -> (c_int, Vec<Vec<u8>>, Calls) {
        CALLS.with(|cell| cell.set(Calls::default()));
        // SAFETY: zeroed glob_t has no owned results; install every callback
        // before glob can access the filesystem.
        let mut g: GlobT = unsafe { std::mem::zeroed() };
        g.gl_opendir = Some(open_directory);
        g.gl_readdir = Some(read_directory);
        g.gl_closedir = Some(close_directory);
        g.gl_stat = Some(stat_path);
        g.gl_lstat = Some(lstat_path);
        let ptr = (&raw mut g).cast();
        // SAFETY: all pointers and callback signatures match the GNU ABI.
        let rc = unsafe { glob(pattern.as_ptr(), flags | libc::GLOB_ALTDIRFUNC, None, ptr) };
        let paths: Vec<Vec<u8>> = if g.gl_pathv.is_null() {
            assert_eq!(g.gl_pathc, 0);
            Vec::new()
        } else {
            assert_eq!(g.gl_offs, 0);
            // SAFETY: successful or partial results have gl_pathc strings
            // followed by a null pointer.
            assert!(unsafe { *g.gl_pathv.add(g.gl_pathc) }.is_null());
            (0..g.gl_pathc)
                .map(|index| {
                    // SAFETY: index is within the reported result vector.
                    let path = unsafe { *g.gl_pathv.add(index) };
                    assert!(!path.is_null());
                    // SAFETY: glob owns a NUL-terminated string at this slot.
                    unsafe { CStr::from_ptr(path) }.to_bytes().to_vec()
                })
                .collect()
        };
        // SAFETY: globfree accepts initialized success and failure results.
        unsafe { free(ptr) };
        let calls = CALLS.with(Cell::get);
        assert_eq!(
            calls.opens, calls.closes,
            "unclosed GLOB_ALTDIRFUNC handles for {pattern:?}: {calls:?}"
        );
        (rc, paths, calls)
    }

    #[test]
    fn terminal_symlinks_use_virtual_lstat_and_directory_operations_use_stat() {
        // This fixture creates no real files. Falling back to std::fs cannot
        // accidentally produce the expected results.
        let error = std::fs::symlink_metadata(ROOT).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
        let providers = [
            (
                c"glob",
                c"globfree",
                fl::glob as Glob,
                fl::globfree as GlobFree,
            ),
            (
                c"glob64",
                c"globfree64",
                frankenlibc_abi::unistd_abi::glob64 as Glob,
                frankenlibc_abi::unistd_abi::globfree64 as GlobFree,
            ),
        ]
        .map(|(name, free_name, candidate, free)| {
            // SAFETY: the function pointer types match the named C symbols.
            let host: Glob = unsafe { virtual_glob_oracle::host_fn(name, candidate as *const ()) };
            let host_free: GlobFree =
                unsafe { virtual_glob_oracle::host_fn(free_name, free as *const ()) };
            (name, candidate, free, host, host_free)
        });
        let cases: &[(&str, c_int, &[&str])] = &[
            ("broken", 0, &["broken"]),
            ("cycle", 0, &["cycle"]),
            ("broken", libc::GLOB_MARK, &["broken"]),
            ("cycle", libc::GLOB_MARK, &["cycle"]),
            ("dir", libc::GLOB_MARK, &["dir/"]),
            ("linkdir", libc::GLOB_MARK, &["linkdir/"]),
            ("d*/broken", 0, &["dir/broken"]),
            ("link*/broken", 0, &["linkdir/broken"]),
            ("*/broken", 0, &["dir/broken", "linkdir/broken"]),
            ("*/leaf", 0, &["dir/leaf", "linkdir/leaf"]),
            ("link*/", 0, &["linkdir/"]),
            ("*", 0, &["broken", "cycle", "dir", "linkdir", "plain"]),
            ("missing", 0, &[]),
        ];
        for (name, candidate, free, host, host_free) in providers {
            for &(suffix, flags, expected_names) in cases {
                let pattern = CString::new(format!("{ROOT}/{suffix}")).unwrap();
                let expected_paths: Vec<Vec<u8>> = expected_names
                    .iter()
                    .map(|name| format!("{ROOT}/{name}").into_bytes())
                    .collect();
                let expected_rc = if expected_names.is_empty() {
                    libc::GLOB_NOMATCH
                } else {
                    0
                };
                let reference = expand(host, host_free, &pattern, flags);
                assert_eq!(
                    (reference.0, &reference.1),
                    (expected_rc, &expected_paths),
                    "host {name:?} {suffix:?} {flags:#x}, callbacks={:?}",
                    reference.2
                );
                let actual = expand(candidate, free, &pattern, flags);
                assert_eq!(
                    (actual.0, &actual.1),
                    (reference.0, &reference.1),
                    "{name:?} {suffix:?} {flags:#x}, candidate={:?}, host={:?}",
                    actual.2,
                    reference.2
                );
                // Callback order and exact counts are not ABI guarantees.
                if matches!(suffix, "broken" | "cycle") {
                    assert!(actual.2.lstats > 0, "gl_lstat bypassed: {actual:?}");
                }
                if suffix == "linkdir" && flags & libc::GLOB_MARK != 0 {
                    assert!(actual.2.stats > 0, "gl_stat bypassed: {actual:?}");
                }
                if suffix.contains('*') {
                    assert!(
                        actual.2.opens > 0 && actual.2.reads > 0,
                        "directory callbacks bypassed: {actual:?}"
                    );
                }
            }
        }
    }

    fn expand_real(
        glob: Glob,
        free: GlobFree,
        pattern: &CStr,
        flags: c_int,
    ) -> (c_int, Vec<Vec<u8>>) {
        // SAFETY: a zero-initialized glob_t has no owned results. This call
        // does not set GLOB_ALTDIRFUNC, so null callback fields are valid.
        let mut g: GlobT = unsafe { std::mem::zeroed() };
        let ptr = (&raw mut g).cast();
        // SAFETY: the pattern and result remain live for the entire call.
        let rc = unsafe { glob(pattern.as_ptr(), flags, None, ptr) };
        let paths = if g.gl_pathv.is_null() {
            assert_eq!(g.gl_pathc, 0);
            Vec::new()
        } else {
            // SAFETY: glob returns gl_pathc strings and a null terminator.
            assert!(unsafe { *g.gl_pathv.add(g.gl_pathc) }.is_null());
            (0..g.gl_pathc)
                .map(|index| {
                    // SAFETY: index is within the reported result vector.
                    let path = unsafe { *g.gl_pathv.add(index) };
                    assert!(!path.is_null());
                    // SAFETY: each result is a live NUL-terminated pathname.
                    unsafe { CStr::from_ptr(path) }.to_bytes().to_vec()
                })
                .collect()
        };
        // SAFETY: globfree owns cleanup of this initialized result, including
        // the empty result left after GLOB_NOMATCH.
        unsafe { free(ptr) };
        (rc, paths)
    }

    #[test]
    fn terminal_symlinks_on_disk_match_glibc_without_altdirfunc() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "fl-glob-terminal-symlinks-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&dir).unwrap();
        std::fs::create_dir(dir.join("dir")).unwrap();
        std::fs::write(dir.join("dir/leaf"), b"leaf").unwrap();
        symlink("absent", dir.join("broken")).unwrap();
        symlink("cycle", dir.join("cycle")).unwrap();
        symlink("absent", dir.join("dir/broken")).unwrap();
        symlink("dir", dir.join("linkdir")).unwrap();

        let providers = [
            (
                c"glob",
                c"globfree",
                fl::glob as Glob,
                fl::globfree as GlobFree,
            ),
            (
                c"glob64",
                c"globfree64",
                frankenlibc_abi::unistd_abi::glob64 as Glob,
                frankenlibc_abi::unistd_abi::globfree64 as GlobFree,
            ),
        ]
        .map(|(name, free_name, candidate, free)| {
            // SAFETY: the function types match these named GNU symbols.
            let host: Glob = unsafe { virtual_glob_oracle::host_fn(name, candidate as *const ()) };
            let host_free: GlobFree =
                unsafe { virtual_glob_oracle::host_fn(free_name, free as *const ()) };
            (name, candidate, free, host, host_free)
        });

        let mut prefix = dir.as_os_str().as_bytes().to_vec();
        prefix.push(b'/');
        let full_path = |suffix: &str| {
            let mut path = prefix.clone();
            path.extend_from_slice(suffix.as_bytes());
            path
        };
        let cases: &[(&str, c_int, &[&str])] = &[
            ("broken", 0, &["broken"]),
            ("cycle", 0, &["cycle"]),
            ("broke?", 0, &["broken"]),
            ("cycl?", 0, &["cycle"]),
            ("broken", libc::GLOB_MARK, &["broken"]),
            ("cycle", libc::GLOB_MARK, &["cycle"]),
            ("dir/broken", 0, &["dir/broken"]),
            ("d*/broken", 0, &["dir/broken"]),
            ("link*/broken", 0, &["linkdir/broken"]),
            ("*/broken", 0, &["dir/broken", "linkdir/broken"]),
            ("linkdir", libc::GLOB_MARK, &["linkdir/"]),
            ("link*/leaf", 0, &["linkdir/leaf"]),
            ("link*/", 0, &["linkdir/"]),
        ];

        for (name, candidate, free, host, host_free) in providers {
            for &(suffix, flags, expected_names) in cases {
                let pattern = CString::new(full_path(suffix)).unwrap();
                let expected_paths: Vec<Vec<u8>> =
                    expected_names.iter().map(|name| full_path(name)).collect();
                let reference = expand_real(host, host_free, &pattern, flags);
                assert_eq!(
                    reference,
                    (0, expected_paths),
                    "host {name:?} {suffix:?} {flags:#x}"
                );
                let actual = expand_real(candidate, free, &pattern, flags);
                assert_eq!(actual, reference, "{name:?} {suffix:?} {flags:#x}");
            }
            // GNU's literal trailing-slash behavior is not the same as its
            // wildcard-final-component directory constraint. Compare the
            // independent host directly instead of encoding an assumption
            // about whether a dangling final symlink survives slash stripping.
            for suffix in [
                "broken/",
                "broken//",
                "cycle/",
                "cycle//",
                "dir/broken/",
                "dir/leaf/",
                "linkdir/",
            ] {
                let pattern = CString::new(full_path(suffix)).unwrap();
                for flags in [0, libc::GLOB_MARK, libc::GLOB_ONLYDIR, libc::GLOB_NOCHECK] {
                    let reference = expand_real(host, host_free, &pattern, flags);
                    let actual = expand_real(candidate, free, &pattern, flags);
                    assert_eq!(
                        actual, reference,
                        "literal trailing slash: {name:?} {suffix:?} {flags:#x}"
                    );
                }
            }
        }

        // Remove only the directory successfully created by this test.
        std::fs::remove_dir_all(dir).unwrap();
    }
}
