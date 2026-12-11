#![cfg(target_os = "linux")]
#![allow(unsafe_code)] // live host-glibc glob() oracle

//! Differential test for `glob` GLOB_TILDE / GLOB_TILDE_CHECK expansion vs host
//! glibc (bd-2g7oyh.92). Covers the cases fl previously did not implement:
//!   - `~user` / `~user/...` → that user's /etc/passwd home directory.
//!   - GLOB_TILDE_CHECK → GLOB_NOMATCH when the `~`/`~user` cannot be resolved
//!     (vs plain GLOB_TILDE, which leaves the tilde literal).
//!
//! `~` / `~/...` (the $HOME case) was already handled and is re-pinned here.

use std::{
    ffi::{CString, c_char, c_int},
    os::unix::ffi::OsStrExt,
    sync::Mutex,
};

use frankenlibc_abi::string_abi as fl;

#[path = "common/dlsym_oracle.rs"]
mod dlsym_oracle;

type Glob = unsafe extern "C" fn(
    *const c_char,
    c_int,
    Option<unsafe extern "C" fn(*const c_char, c_int) -> c_int>,
    *mut libc::glob_t,
) -> c_int;
type GlobFree = unsafe extern "C" fn(*mut libc::glob_t);

static HOST_GLOB: std::sync::LazyLock<Glob> = std::sync::LazyLock::new(|| {
    // SAFETY: this type matches GNU glob; the resolver rejects the candidate.
    unsafe { dlsym_oracle::host_fn(c"glob", fl::glob as *const ()) }
});
static HOST_GLOBFREE: std::sync::LazyLock<GlobFree> = std::sync::LazyLock::new(|| {
    // SAFETY: this type matches GNU globfree and pairs with HOST_GLOB.
    unsafe { dlsym_oracle::host_fn(c"globfree", fl::globfree as *const ()) }
});

const GLOB_TILDE: c_int = 0x1000;
const GLOB_TILDE_CHECK: c_int = 0x4000;

/// Acquire poison-tolerantly, so a failing assertion reports as one failure instead of
/// poisoning this guard and taking every later test with it (bd-9ri7g1).
static HOME_ENV_LOCK: Mutex<()> = Mutex::new(());

struct HomeVarGuard(Option<std::ffi::OsString>);

impl HomeVarGuard {
    fn unset() -> Self {
        let previous = std::env::var_os("HOME");
        // SAFETY: HOME_ENV_LOCK serializes this test's process-global mutation.
        unsafe { std::env::remove_var("HOME") };
        Self(previous)
    }
}

impl Drop for HomeVarGuard {
    fn drop(&mut self) {
        match self.0.take() {
            // SAFETY: HOME_ENV_LOCK remains held for the guard's lifetime.
            Some(value) => unsafe { std::env::set_var("HOME", value) },
            // SAFETY: HOME_ENV_LOCK remains held for the guard's lifetime.
            None => unsafe { std::env::remove_var("HOME") },
        }
    }
}

fn collect(g: &libc::glob_t, ret: c_int) -> Vec<Vec<u8>> {
    if ret != 0 || g.gl_pathv.is_null() {
        return vec![format!("<ret={ret}>").into_bytes()];
    }
    let mut o = vec![];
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
        o.push(b);
    }
    o
}

fn run_fl(pat: &str, flags: c_int) -> (c_int, Vec<Vec<u8>>) {
    let cp = CString::new(pat).unwrap();
    let mut g: libc::glob_t = unsafe { std::mem::zeroed() };
    let r = unsafe {
        fl::glob(
            cp.as_ptr(),
            flags,
            None,
            (&mut g) as *mut libc::glob_t as *mut _,
        )
    };
    let out = collect(&g, r);
    if r == 0 {
        unsafe { fl::globfree((&mut g) as *mut libc::glob_t as *mut _) };
    }
    (r, out)
}

fn run_host(pat: &str, flags: c_int) -> (c_int, Vec<Vec<u8>>) {
    let cp = CString::new(pat).unwrap();
    let mut g: libc::glob_t = unsafe { std::mem::zeroed() };
    let r = unsafe { (*HOST_GLOB)(cp.as_ptr(), flags, None, &mut g) };
    let out = collect(&g, r);
    if r == 0 {
        unsafe { (*HOST_GLOBFREE)(&mut g) };
    }
    (r, out)
}

fn check(pat: &str, flags: c_int) {
    let f = run_fl(pat, flags);
    let h = run_host(pat, flags);
    assert_eq!(
        f, h,
        "glob({pat:?}, {flags:#x}) diverged: fl={f:?} glibc={h:?}"
    );
}

#[test]
fn glob_tilde_matches_glibc() {
    // A `~user` for a definitely-absent user: GLOB_TILDE_CHECK turns the failed
    // expansion into GLOB_NOMATCH, and a failed `~user/...` (the directory does
    // not exist) is NOMATCH under either flag.
    check("~no_such_user_zq7x", GLOB_TILDE_CHECK);
    check("~no_such_user_zq7x/sub", GLOB_TILDE);
    check("~no_such_user_zq7x/sub", GLOB_TILDE_CHECK);
    // NOTE (out of scope): bare `~baduser` + plain GLOB_TILDE — glibc returns
    // the unexpanded pattern as a successful match (ret=0), a glibc oddity
    // unrelated to whether the user exists; fl reports NOMATCH (unchanged from
    // before this fix). Not mirrored.

    // `~user` for an EXISTING user (root always has a passwd entry) expands to
    // its home directory; fl and glibc must then agree on the filesystem verdict.
    check("~root", GLOB_TILDE);
    check("~root", GLOB_TILDE_CHECK);
    check("~root/no_such_entry_zq7x", GLOB_TILDE);
    check("~root/no_such_entry_zq7x", GLOB_TILDE_CHECK);
}

#[test]
fn glob_tilde_home_matches_glibc() {
    let _home_lock = HOME_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // Drive `~`/`~/...` against a controlled $HOME so both engines resolve the
    // same directory (both read the process `HOME`).
    let dir = std::env::temp_dir().join(format!("fl_glob_tilde_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    std::fs::write(dir.join("marker_zq7x"), b"x").unwrap();
    let restore_home = HomeVarGuard(std::env::var_os("HOME"));
    // SAFETY: HOME_ENV_LOCK serializes this process-global mutation.
    unsafe { std::env::set_var("HOME", &dir) };

    check("~/marker_zq7x", GLOB_TILDE);
    check("~/marker_zq7x", GLOB_TILDE_CHECK);
    check("~/no_such_entry_zq7x", GLOB_TILDE);
    check("~", GLOB_TILDE);
    check("~/", GLOB_TILDE);

    // Each real home has neighbours that would be selected if its bytes
    // were decoded as quoting or reinterpreted as a wildcard pattern.
    for name in [
        b"home\\plain".as_slice(),
        b"homeplain",
        b"home*",
        b"home?",
        b"home[x]",
        b"home{a,b}",
        b"homeX",
        b"homex",
        b"homea",
        b"homeb",
        b"home_\xff",
        b"home_\xfe",
    ] {
        let home = dir.join(std::ffi::OsStr::from_bytes(name));
        std::fs::create_dir(&home).unwrap();
        std::fs::write(home.join("marker_zq7x"), b"x").unwrap();
    }
    for name in [
        b"home\\plain".as_slice(),
        b"home*",
        b"home?",
        b"home[x]",
        b"home{a,b}",
        b"home_\xff",
    ] {
        let home = dir.join(std::ffi::OsStr::from_bytes(name));
        // SAFETY: HOME_ENV_LOCK is held, and restore_home restores the
        // original environment on scope exit, including unwinding.
        unsafe { std::env::set_var("HOME", &home) };
        let marker = home.join("marker_zq7x");
        let expected = (0, vec![marker.as_os_str().as_bytes().to_vec()]);
        for flags in [
            GLOB_TILDE,
            GLOB_TILDE_CHECK,
            GLOB_TILDE | libc::GLOB_NOESCAPE,
        ] {
            for pattern in ["~/marker_zq7x", "~/marker*", "~/*"] {
                let host = run_host(pattern, flags);
                assert_eq!(host, expected, "host {home:?} {pattern:?} {flags:#x}");
                assert_eq!(
                    run_fl(pattern, flags),
                    host,
                    "{home:?} {pattern:?} {flags:#x}"
                );
            }
        }
        let mut marked_home = home.as_os_str().as_bytes().to_vec();
        marked_home.push(b'/');
        for (pattern, path) in [
            ("~", home.as_os_str().as_bytes().to_vec()),
            ("~/", marked_home),
        ] {
            let expected = (0, vec![path]);
            let host = run_host(pattern, GLOB_TILDE);
            assert_eq!(host, expected, "host {home:?} {pattern:?}");
            assert_eq!(run_fl(pattern, GLOB_TILDE), host, "{home:?} {pattern:?}");
        }
        let flags = GLOB_TILDE | libc::GLOB_BRACE;
        let pattern = "~/{marker_zq7x,missing_zq7x}";
        let host = run_host(pattern, flags);
        assert_eq!(host, expected, "host brace expansion under {home:?}");
        assert_eq!(
            run_fl(pattern, flags),
            host,
            "brace expansion under {home:?}"
        );

        let flags = GLOB_TILDE | libc::GLOB_NOCHECK;
        let pattern = "~/missing_zq7x";
        let expected = (
            0,
            vec![home.join("missing_zq7x").as_os_str().as_bytes().to_vec()],
        );
        let host = run_host(pattern, flags);
        assert_eq!(host, expected, "host no-match expansion under {home:?}");
        assert_eq!(
            run_fl(pattern, flags),
            host,
            "no-match expansion under {home:?}"
        );
    }
    // SAFETY: HOME_ENV_LOCK and restore_home still protect this mutation.
    unsafe { std::env::set_var("HOME", "/") };
    check("~/t?p", GLOB_TILDE);

    drop(restore_home);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn glob_tilde_without_home_falls_back_to_passwd_entry() {
    let _home_lock = HOME_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _restore_home = HomeVarGuard::unset();

    let host = run_host("~", GLOB_TILDE_CHECK);
    assert_eq!(
        host.0, 0,
        "host glob must resolve bare tilde via passwd: {host:?}"
    );
    assert_eq!(
        host.1.len(),
        1,
        "host glob must return one passwd home: {host:?}"
    );

    let ours = run_fl("~", GLOB_TILDE_CHECK);
    assert_eq!(
        ours, host,
        "glob bare tilde with HOME unset diverged: fl={ours:?} glibc={host:?}"
    );
}
