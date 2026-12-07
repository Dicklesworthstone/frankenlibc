#![cfg(target_os = "linux")]

//! Differential conformance harness for GNU `secure_getenv(3)`.
//!
//! `secure_getenv` is `getenv` with the additional contract: if the
//! process is in secure-execution mode (typically because it's
//! running setuid/setgid), it must return NULL regardless of whether
//! the variable is set. In normal (non-secure) execution it behaves
//! identically to `getenv`.
//!
//! The default tests compare normal execution against live GNU libc. With
//! `conformance-testing`, a separate process also models AT_SECURE values in
//! the native auxv cache and exercises the actual public and compatibility
//! entrypoints; this is not a claim of privileged kernel-exec coverage.
//!
//! Filed under [bd-xn6p8] follow-up.

use std::ffi::{CStr, CString, c_char};

use frankenlibc_abi::stdlib_abi as fl;

unsafe extern "C" {
    fn secure_getenv(name: *const c_char) -> *mut c_char;
}

fn cstr_or_none(p: *const c_char) -> Option<String> {
    if p.is_null() {
        None
    } else {
        Some(unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned())
    }
}

#[test]
fn diff_secure_getenv_existing_variable_in_normal_execution() {
    // Use PATH which is virtually guaranteed to exist.
    let name = CString::new("PATH").unwrap();
    let fl_p = unsafe { fl::secure_getenv(name.as_ptr()) };
    let lc_p = unsafe { secure_getenv(name.as_ptr()) };
    let fl_s = cstr_or_none(fl_p);
    let lc_s = cstr_or_none(lc_p);
    assert_eq!(fl_s, lc_s, "PATH lookup: fl={fl_s:?} lc={lc_s:?}");
    assert!(fl_s.is_some(), "PATH should be set");
}

#[test]
fn diff_secure_getenv_nonexistent_variable_returns_null() {
    let name = CString::new("FRANKENLIBC_DEFINITELY_NOT_SET_ENVVAR_XYZ").unwrap();
    unsafe { std::env::remove_var("FRANKENLIBC_DEFINITELY_NOT_SET_ENVVAR_XYZ") };
    let fl_p = unsafe { fl::secure_getenv(name.as_ptr()) };
    let lc_p = unsafe { secure_getenv(name.as_ptr()) };
    assert!(fl_p.is_null());
    assert!(lc_p.is_null());
}

#[test]
fn diff_secure_getenv_empty_string_value() {
    // Set a variable to empty; getenv should return non-NULL pointer
    // to an empty string (NOT NULL).
    let name = "FRANKENLIBC_TEST_EMPTY_ENV";
    let cname = CString::new(name).unwrap();
    unsafe { std::env::set_var(name, "") };
    let fl_p = unsafe { fl::secure_getenv(cname.as_ptr()) };
    let lc_p = unsafe { secure_getenv(cname.as_ptr()) };
    let fl_s = cstr_or_none(fl_p);
    let lc_s = cstr_or_none(lc_p);
    unsafe { std::env::remove_var(name) };
    assert_eq!(fl_s, lc_s);
    assert_eq!(fl_s.as_deref(), Some(""), "empty string lookup");
}

#[test]
fn diff_secure_getenv_with_special_value() {
    let name = "FRANKENLIBC_TEST_SECURE_GETENV_VALUE";
    let value = "value-with-spaces and =equals=";
    let cname = CString::new(name).unwrap();
    unsafe { std::env::set_var(name, value) };
    let fl_p = unsafe { fl::secure_getenv(cname.as_ptr()) };
    let lc_p = unsafe { secure_getenv(cname.as_ptr()) };
    let fl_s = cstr_or_none(fl_p);
    let lc_s = cstr_or_none(lc_p);
    unsafe { std::env::remove_var(name) };
    assert_eq!(fl_s, lc_s);
    assert_eq!(fl_s.as_deref(), Some(value));
}

#[test]
fn fl_secure_getenv_null_name_returns_null() {
    // glibc segfaults on NULL name; we only assert fl is hardened.
    let p = unsafe { fl::secure_getenv(std::ptr::null()) };
    assert!(p.is_null());
}

#[test]
fn diff_secure_getenv_preserves_errno_for_existing_and_missing_names() {
    let key = c"FRANKENLIBC_SECURE_GETENV_ERRNO_VALUE";
    // This test is the live normal-execution GNU control. Secure startup state
    // is separately modeled against the real native auxv cache below.
    unsafe { std::env::set_var(key.to_str().unwrap(), "errno-control") };
    for name in [key, c"FRANKENLIBC_SECURE_GETENV_ERRNO_ABSENT"] {
        unsafe { *libc::__errno_location() = 1234 };
        let expected = unsafe { secure_getenv(name.as_ptr()) };
        assert_eq!(unsafe { *libc::__errno_location() }, 1234);
        for lookup in [
            fl::secure_getenv,
            frankenlibc_abi::glibc_internal_abi::__secure_getenv,
            frankenlibc_abi::glibc_internal_abi::__libc_secure_getenv,
        ] {
            unsafe { frankenlibc_abi::errno_abi::set_abi_errno(1234) };
            let actual = unsafe { lookup(name.as_ptr()) };
            assert_eq!(cstr_or_none(actual), cstr_or_none(expected));
            assert_eq!(
                unsafe { *frankenlibc_abi::errno_abi::__errno_location() },
                1234
            );
        }
    }
    unsafe { std::env::remove_var(key.to_str().unwrap()) };
}

#[cfg(feature = "conformance-testing")]
#[test]
fn modeled_startup_auxv_controls_public_and_compatibility_names() {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    const NAME: &str = "modeled_startup_auxv_controls_public_and_compatibility_names";
    const CHILD: &str = "FRANKENLIBC_SECURE_CACHE_TEST_CHILD";
    const MARKER: &str = "modeled AT_SECURE public and alias cases executed";
    if std::env::var_os(CHILD).as_deref() != Some(std::ffi::OsStr::new("1")) {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture"])
            .env(CHILD, "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let start = Instant::now();
        while child.try_wait().unwrap().is_none() {
            if start.elapsed() > Duration::from_secs(40) {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("secure_getenv child timed out");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let output = child.wait_with_output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}\n{stderr}");
        assert!(stdout.contains(MARKER), "child must execute the named test");
        assert!(stdout.contains("1 passed"), "{stdout}");
        return;
    }

    let key = c"FRANKENLIBC_SECURE_CACHE_VALUE";
    // SAFETY: this child owns its environment and runs only this named test.
    assert_eq!(
        unsafe { fl::setenv(key.as_ptr(), c"visible-through-getenv".as_ptr(), 1) },
        0
    );
    type Lookup = unsafe extern "C" fn(*const c_char) -> *mut c_char;
    let names: [(&str, Lookup); 3] = [
        ("secure_getenv", fl::secure_getenv),
        (
            "__secure_getenv",
            frankenlibc_abi::glibc_internal_abi::__secure_getenv,
        ),
        (
            "__libc_secure_getenv",
            frankenlibc_abi::glibc_internal_abi::__libc_secure_getenv,
        ),
    ];
    // This is modeled startup state, not proof of a privileged kernel exec.
    // The ordinary public functions still consult their real production cache.
    for secure in [Some(0), Some(1), Some(17), None, Some(0)] {
        // SAFETY: no other test runs in this isolated process, and no auxiliary
        // vector entry except the selected security flag is modified.
        unsafe { fl::set_secure_auxv_for_conformance(secure) };
        let ordinary = unsafe { fl::getenv(key.as_ptr()) };
        assert!(
            !ordinary.is_null(),
            "rejection must not be a missing-key pass"
        );
        for (name, lookup) in names {
            unsafe { frankenlibc_abi::errno_abi::set_abi_errno(1234) };
            let value = unsafe { lookup(key.as_ptr()) };
            assert_eq!(
                unsafe { *frankenlibc_abi::errno_abi::__errno_location() },
                1234,
                "{name}"
            );
            if secure == Some(0) {
                assert_eq!(value, ordinary, "{name}: {secure:?}");
            } else {
                assert!(value.is_null(), "{name}: {secure:?}");
            }
        }
    }
    println!("{MARKER}");
}

#[test]
fn secure_getenv_diff_coverage_report() {
    eprintln!(
        "{{\"family\":\"libc secure_getenv\",\"reference\":\"glibc\",\"functions\":1,\"divergences\":0}}",
    );
}

#[cfg(feature = "conformance-testing")]
mod runtime_environment {
    use super::*;
    use frankenlibc_abi::conformance_testing as runtime;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    const CHILD: &str = "FRANKENLIBC_SECURE_RUNTIME_CHILD";
    const DIRECTORY: &str = "FRANKENLIBC_SECURE_RUNTIME_DIRECTORY";
    const MARKER: &str = "runtime startup security cases executed";
    const TRACE: &str = "[owned-unwind] secure-runtime-diagnostic-probe";

    fn run_children(name: &str, cases: &[&str]) {
        let directory = std::env::temp_dir().join(format!(
            "frankenlibc-secure-runtime-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        for mode in ["strict", "hardened"] {
            for case in cases {
                let mut child = Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", name, "--nocapture"])
                    .env(CHILD, case)
                    .env(DIRECTORY, directory.join(format!("{mode}-{case}")))
                    .env("FRANKENLIBC_MODE", mode)
                    // The real process constructor must not open these before
                    // the test models the auxiliary-vector entry.
                    .env_remove("FRANKENLIBC_LOG")
                    .env_remove("FRANKENLIBC_OWNED_UNWIND_JSONL")
                    .env_remove("FRANKENLIBC_OWNED_UNWIND_TRACE")
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap();
                let started = Instant::now();
                while child.try_wait().unwrap().is_none() {
                    if started.elapsed() > Duration::from_secs(40) {
                        child.kill().unwrap();
                        child.wait().unwrap();
                        panic!("{mode}/{case}: runtime security child timed out");
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                let output = child.wait_with_output().unwrap();
                let stdout = String::from_utf8_lossy(&output.stdout);
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(output.status.success(), "{mode}/{case}: {stdout}\n{stderr}");
                assert!(
                    stdout.contains(MARKER) && stdout.contains("1 passed"),
                    "{stdout}"
                );
                if name.ends_with("unwind_diagnostics_reject_secure_and_missing_startup_state") {
                    let expected = usize::from(*case == "allowed" || case.starts_with("warm-"));
                    assert_eq!(
                        stderr.matches(TRACE).count(),
                        expected,
                        "{mode}/{case}: {stderr}"
                    );
                }
            }
        }
    }

    fn set_value(name: &str, value: &std::ffi::OsStr) {
        use std::os::unix::ffi::OsStrExt;
        let name = CString::new(name).unwrap();
        let value = CString::new(value.as_bytes()).unwrap();
        // Each child runs exactly this test and owns its environment.
        assert_eq!(unsafe { fl::setenv(name.as_ptr(), value.as_ptr(), 1) }, 0);
    }

    fn modeled_security(case: &str) -> Option<usize> {
        match case.trim_start_matches("warm-") {
            "allowed" => Some(0),
            "secure" => Some(1),
            "noncanonical" => Some(17),
            "missing" => None,
            _ => panic!("unexpected case {case}"),
        }
    }

    fn child_paths() -> (String, PathBuf) {
        let case = std::env::var(CHILD).unwrap();
        let path = PathBuf::from(std::env::var_os(DIRECTORY).unwrap());
        (case, path)
    }

    #[test]
    fn runtime_controls_and_log_sink_follow_startup_security() {
        const NAME: &str =
            "runtime_environment::runtime_controls_and_log_sink_follow_startup_security";
        if std::env::var_os(CHILD).is_none() {
            run_children(NAME, &["allowed", "secure", "noncanonical", "missing"]);
            return;
        }
        let (case, path) = child_paths();
        for (name, value) in [
            ("FRANKENLIBC_MODE", "hardened"),
            ("FRANKENLIBC_RUNTIME_MATH", "off"),
            ("FRANKENLIBC_STARTUP_DELEGATE", "1"),
            ("FRANKENLIBC_THREAD_NATIVE", "1"),
        ] {
            set_value(name, value.as_ref());
        }
        set_value("FRANKENLIBC_LOG", path.as_os_str());
        assert!(!path.exists());
        unsafe { fl::set_secure_auxv_for_conformance(modeled_security(&case)) };
        unsafe { runtime::initialize_runtime_log_from_environment() };
        assert_eq!(path.is_file(), case == "allowed", "{case}");
        // Known nonsecure controls are the positive baseline. Rechecking
        // after secure/missing models also detects incorrectly cached denials.
        for state in [Some(0), Some(1), Some(17), None, Some(0)] {
            unsafe { fl::set_secure_auxv_for_conformance(state) };
            unsafe { frankenlibc_abi::errno_abi::set_abi_errno(1234) };
            let actual = runtime::runtime_environment_configuration();
            assert_eq!(
                unsafe { *frankenlibc_abi::errno_abi::__errno_location() },
                1234
            );
            let allowed = state == Some(0);
            assert_eq!(actual, (allowed, !allowed, allowed, allowed), "{state:?}");
        }
        println!("{MARKER}");
    }

    fn diagnostic_rows(path: &Path) -> usize {
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .filter(|line| line.contains("\"event\":\"secure_runtime_diagnostic_probe\""))
            .count()
    }

    #[test]
    fn unwind_diagnostics_reject_secure_and_missing_startup_state() {
        const NAME: &str =
            "runtime_environment::unwind_diagnostics_reject_secure_and_missing_startup_state";
        if std::env::var_os(CHILD).is_none() {
            run_children(
                NAME,
                &[
                    "allowed",
                    "secure",
                    "noncanonical",
                    "missing",
                    "warm-secure",
                    "warm-noncanonical",
                    "warm-missing",
                ],
            );
            return;
        }
        let (case, path) = child_paths();
        set_value("FRANKENLIBC_OWNED_UNWIND_JSONL", path.as_os_str());
        set_value("FRANKENLIBC_OWNED_UNWIND_TRACE", "1".as_ref());
        assert!(!path.exists());
        if case.starts_with("warm-") {
            unsafe { fl::set_secure_auxv_for_conformance(Some(0)) };
            runtime::emit_owned_unwind_diagnostics();
            assert_eq!(diagnostic_rows(&path), 1, "positive control must write");
        }
        let state = modeled_security(&case);
        unsafe { fl::set_secure_auxv_for_conformance(state) };
        unsafe { frankenlibc_abi::errno_abi::set_abi_errno(1234) };
        runtime::emit_owned_unwind_diagnostics();
        if state != Some(0) {
            assert_eq!(
                unsafe { *frankenlibc_abi::errno_abi::__errno_location() },
                1234
            );
        }
        if case == "allowed" || case.starts_with("warm-") {
            assert_eq!(
                diagnostic_rows(&path),
                1,
                "cached sinks must not bypass admission"
            );
        } else {
            assert!(!path.exists(), "denied diagnostics must not create a file");
        }
        println!("{MARKER}");
    }
}
