//! Integration tests for phase-0 startup ABI behavior (bd-1ff3).

use std::ffi::{CString, c_char, c_int, c_void};
use std::fs::{OpenOptions, create_dir_all};
use std::io::Write;
use std::path::PathBuf;
use std::ptr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

use frankenlibc_abi::errno_abi::__errno_location;
#[cfg(debug_assertions)]
use frankenlibc_abi::startup_abi::{
    __frankenlibc_set_startup_host_delegate_for_tests,
    __frankenlibc_startup_env_key_matches_for_tests,
    __frankenlibc_startup_phase0_value_enabled_for_tests,
};
use frankenlibc_abi::startup_abi::{
    __frankenlibc_startup_phase0, __frankenlibc_startup_snapshot, __libc_start_main,
    StartupFailureReason, StartupInvariantSnapshot, StartupInvariantStatus, StartupPolicyDecision,
    StartupPolicySnapshot, startup_policy_snapshot_for_tests,
};
use frankenlibc_abi::startup_helpers::{
    AT_NULL, AT_SECURE, InitCapability, MAX_STARTUP_SCAN, SecureModeState, StartupCheckpoint,
    allowed_startup_checkpoints, missing_startup_capabilities, startup_init_order_certificate_json,
    verify_startup_path_capabilities,
};
use frankenlibc_abi::stdio_abi::{fflush, fwrite, stdout};
use serde_json::Value;

type MainFn = unsafe extern "C" fn(c_int, *mut *mut c_char, *mut *mut c_char) -> c_int;
type InitFn = unsafe extern "C" fn(c_int, *mut *mut c_char, *mut *mut c_char);
type FiniFn = unsafe extern "C" fn();

static INIT_CALLS: AtomicUsize = AtomicUsize::new(0);
static INIT_ARGC: AtomicUsize = AtomicUsize::new(usize::MAX);
static INIT_ARGV: AtomicUsize = AtomicUsize::new(0);
static INIT_ENVP: AtomicUsize = AtomicUsize::new(0);
static FINI_CALLS: AtomicUsize = AtomicUsize::new(0);
static RTLD_FINI_CALLS: AtomicUsize = AtomicUsize::new(0);
static MAIN_ARGC: AtomicUsize = AtomicUsize::new(usize::MAX);
static MAIN_ARGV: AtomicUsize = AtomicUsize::new(0);
static MAIN_ENVP: AtomicUsize = AtomicUsize::new(0);
static MAIN_ENVP_NONNULL: AtomicU8 = AtomicU8::new(0);
static HOST_DELEGATE_CALLS: AtomicUsize = AtomicUsize::new(0);
static HOST_DELEGATE_LAST_ARGC: AtomicUsize = AtomicUsize::new(usize::MAX);
static LOG_SEQ: AtomicUsize = AtomicUsize::new(0);
static TEST_LOCK: Mutex<()> = Mutex::new(());
const STARTUP_TEST_SEED: u64 = 0x5A17_11AB_1EC7_2026;

unsafe fn abi_errno() -> c_int {
    // SAFETY: ABI helper returns thread-local errno storage.
    let p = unsafe { __errno_location() };
    // SAFETY: pointer from __errno_location is valid for this thread.
    unsafe { *p }
}

unsafe extern "C" fn test_init(argc: c_int, argv: *mut *mut c_char, envp: *mut *mut c_char) {
    INIT_ARGC.store(argc as usize, Ordering::Relaxed);
    INIT_ARGV.store(argv as usize, Ordering::Relaxed);
    INIT_ENVP.store(envp as usize, Ordering::Relaxed);
    INIT_CALLS.fetch_add(1, Ordering::Relaxed);
}

unsafe extern "C" fn test_fini() {
    FINI_CALLS.fetch_add(1, Ordering::Relaxed);
}

unsafe extern "C" fn test_rtld_fini() {
    RTLD_FINI_CALLS.fetch_add(1, Ordering::Relaxed);
}

unsafe extern "C" fn test_host_start_main(
    _main: Option<MainFn>,
    argc: c_int,
    ubp_av: *mut *mut c_char,
    init: Option<InitFn>,
    _fini: Option<FiniFn>,
    _rtld_fini: Option<FiniFn>,
    _stack_end: *mut c_void,
) -> c_int {
    HOST_DELEGATE_CALLS.fetch_add(1, Ordering::Relaxed);
    HOST_DELEGATE_LAST_ARGC.store(if argc < 0 { 0 } else { argc as usize }, Ordering::Relaxed);
    if let Some(init) = init {
        // SAFETY: tests supplying an initializer provide contiguous, live
        // argv/envp vectors, matching the host CRT's init callback contract.
        unsafe { init(argc, ubp_av, ubp_av.add(argc as usize + 1)) };
    }
    211
}

unsafe extern "C" fn test_main(
    argc: c_int,
    argv: *mut *mut c_char,
    envp: *mut *mut c_char,
) -> c_int {
    MAIN_ARGC.store(if argc < 0 { 0 } else { argc as usize }, Ordering::Relaxed);
    MAIN_ARGV.store(argv as usize, Ordering::Relaxed);
    MAIN_ENVP.store(envp as usize, Ordering::Relaxed);
    MAIN_ENVP_NONNULL.store(u8::from(!envp.is_null()), Ordering::Relaxed);
    7
}

unsafe extern "C" fn test_main_writes_stdout(
    argc: c_int,
    _argv: *mut *mut c_char,
    envp: *mut *mut c_char,
) -> c_int {
    MAIN_ARGC.store(if argc < 0 { 0 } else { argc as usize }, Ordering::Relaxed);
    MAIN_ENVP_NONNULL.store(u8::from(!envp.is_null()), Ordering::Relaxed);

    let msg = b"startup-stdio-regression\n";
    // SAFETY: `stdout` is initialized by phase-0 before invoking the callback,
    // and `msg` is valid for the duration of the call.
    let written = unsafe { fwrite(msg.as_ptr().cast(), 1, msg.len(), stdout) };
    if written != msg.len() {
        return 109;
    }
    // SAFETY: flushing the initialized stdout stream is valid here.
    let _ = unsafe { fflush(stdout) };
    9
}

fn reset_test_counters() {
    INIT_CALLS.store(0, Ordering::Relaxed);
    INIT_ARGC.store(usize::MAX, Ordering::Relaxed);
    INIT_ARGV.store(0, Ordering::Relaxed);
    INIT_ENVP.store(0, Ordering::Relaxed);
    FINI_CALLS.store(0, Ordering::Relaxed);
    RTLD_FINI_CALLS.store(0, Ordering::Relaxed);
    MAIN_ARGC.store(usize::MAX, Ordering::Relaxed);
    MAIN_ARGV.store(0, Ordering::Relaxed);
    MAIN_ENVP.store(0, Ordering::Relaxed);
    MAIN_ENVP_NONNULL.store(0, Ordering::Relaxed);
    HOST_DELEGATE_CALLS.store(0, Ordering::Relaxed);
    HOST_DELEGATE_LAST_ARGC.store(usize::MAX, Ordering::Relaxed);
}

fn reset_host_delegate_override() {
    #[cfg(debug_assertions)]
    unsafe {
        // SAFETY: test-only hook is used under TEST_LOCK to keep env/delegate mutation serialized.
        __frankenlibc_set_startup_host_delegate_for_tests(None);
    }
}

fn install_host_delegate_override() {
    #[cfg(debug_assertions)]
    unsafe {
        // SAFETY: test-only hook is used under TEST_LOCK to keep env/delegate mutation serialized.
        __frankenlibc_set_startup_host_delegate_for_tests(Some(test_host_start_main));
    }
}

fn with_host_delegate_override<R>(f: impl FnOnce() -> R) -> R {
    install_host_delegate_override();
    let result = with_startup_return_for_tests_env(f);
    reset_host_delegate_override();
    result
}

fn with_startup_return_for_tests_env<R>(f: impl FnOnce() -> R) -> R {
    let key = "FRANKENLIBC_STARTUP_RETURN_FOR_TESTS";
    let previous = std::env::var_os(key);

    // SAFETY: tests serialize env mutation with TEST_LOCK, avoiding concurrent env access.
    unsafe {
        std::env::set_var(key, "1");
    }

    let result = f();
    let ret_env = unsafe {
        frankenlibc_abi::stdlib_abi::getenv(c"FRANKENLIBC_STARTUP_RETURN_FOR_TESTS".as_ptr())
    };
    assert!(
        !ret_env.is_null(),
        "fixture __libc_start_main must preserve caller environ instead of publishing temporary stack envp"
    );

    // SAFETY: same serialization argument as above.
    unsafe {
        if let Some(value) = previous {
            std::env::set_var(key, value);
        } else {
            std::env::remove_var(key);
        }
    }

    result
}

fn with_startup_phase0_env<R>(enabled: bool, f: impl FnOnce() -> R) -> R {
    let key = "FRANKENLIBC_STARTUP_PHASE0";
    let previous = std::env::var_os(key);

    // SAFETY: tests serialize env mutation with TEST_LOCK, avoiding concurrent env access.
    unsafe {
        if enabled {
            std::env::set_var(key, "1");
        } else {
            std::env::remove_var(key);
        }
    }

    let result = f();

    // SAFETY: same serialization argument as above.
    unsafe {
        if let Some(value) = previous {
            std::env::set_var(key, value);
        } else {
            std::env::remove_var(key);
        }
    }

    result
}

fn with_startup_delegate_env<R>(enabled: bool, f: impl FnOnce() -> R) -> R {
    let key = "FRANKENLIBC_STARTUP_DELEGATE";
    let previous = std::env::var_os(key);

    // SAFETY: tests serialize env mutation with TEST_LOCK, avoiding concurrent env access.
    unsafe {
        if enabled {
            std::env::set_var(key, "1");
        } else {
            std::env::remove_var(key);
        }
    }

    let result = f();

    // SAFETY: same serialization argument as above.
    unsafe {
        if let Some(value) = previous {
            std::env::set_var(key, value);
        } else {
            std::env::remove_var(key);
        }
    }

    result
}

#[cfg(debug_assertions)]
#[test]
fn startup_env_key_matcher_rejects_short_prefixes_without_reading_past_nul() {
    let empty = CString::new("").expect("empty env row");
    let partial = CString::new("FRANKENLIBC").expect("partial env row");
    let short_key = CString::new("FRANKENLIBC_STARTUP_PHASE0").expect("short env row");
    let exact_key = CString::new("FRANKENLIBC_STARTUP_PHASE0=").expect("exact key row");

    // SAFETY: each CString is NUL-terminated and lives for the call.
    unsafe {
        assert!(!__frankenlibc_startup_env_key_matches_for_tests(
            empty.as_ptr()
        ));
        assert!(!__frankenlibc_startup_env_key_matches_for_tests(
            partial.as_ptr()
        ));
        assert!(!__frankenlibc_startup_env_key_matches_for_tests(
            short_key.as_ptr()
        ));
        assert!(__frankenlibc_startup_env_key_matches_for_tests(
            exact_key.as_ptr()
        ));
    }
}

#[cfg(debug_assertions)]
#[test]
fn startup_env_value_matcher_accepts_only_exact_one_without_empty_value_overread() {
    let empty = CString::new("").expect("empty env value");
    let zero = CString::new("0").expect("zero env value");
    let one = CString::new("1").expect("one env value");
    let one_extra = CString::new("10").expect("non-exact env value");

    // SAFETY: each CString is NUL-terminated and lives for the call.
    unsafe {
        assert!(!__frankenlibc_startup_phase0_value_enabled_for_tests(
            empty.as_ptr()
        ));
        assert!(!__frankenlibc_startup_phase0_value_enabled_for_tests(
            zero.as_ptr()
        ));
        assert!(__frankenlibc_startup_phase0_value_enabled_for_tests(
            one.as_ptr()
        ));
        assert!(!__frankenlibc_startup_phase0_value_enabled_for_tests(
            one_extra.as_ptr()
        ));
    }
}

fn startup_trace_log_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("target/conformance/bd-11nb_startup_phase0.log.jsonl")
}

fn startup_certificate_artifact_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("target/conformance/bd-2gjs.4_startup_init_order_certificate.json")
}

fn append_startup_trace(scenario: &str, rc: c_int, errno: c_int, policy: StartupPolicySnapshot) {
    let path = startup_trace_log_path();
    if let Some(parent) = path.parent() {
        create_dir_all(parent).expect("startup trace log parent directory should exist");
    }
    let seq = LOG_SEQ.fetch_add(1, Ordering::Relaxed) + 1;
    let outcome = if rc >= 0 { "pass" } else { "fail" };
    let line = format!(
        "{{\"timestamp\":\"2026-02-15T00:00:00Z\",\"trace_id\":\"bd-11nb::startup::{seq:03}\",\"level\":\"info\",\"event\":\"startup_decision\",\"bead_id\":\"bd-11nb\",\"mode\":\"strict\",\"api_family\":\"process\",\"symbol\":\"__libc_start_main\",\"decision\":\"{:?}\",\"decision_path\":\"{:?}\",\"outcome\":\"{}\",\"errno\":{},\"latency_ns\":{},\"artifact_refs\":[\"crates/frankenlibc-abi/tests/startup_abi_contract_test.rs\"],\"scenario\":\"{}\"}}\n",
        policy.decision, policy.last_phase, outcome, errno, policy.latency_ns, scenario,
    );
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .expect("startup trace log should be writable");
    file.write_all(line.as_bytes())
        .expect("startup trace log append should succeed");
}

struct StartupContractCase {
    subsystem: &'static str,
    clause: &'static str,
    evidence_path: &'static str,
    rc: c_int,
    errno: c_int,
    expected_errno: c_int,
}

fn assert_startup_errno_contract(case: StartupContractCase) {
    assert_eq!(
        case.rc, -1,
        "[{}] {} expected rc=-1 ({})",
        case.subsystem, case.clause, case.evidence_path
    );
    assert_eq!(
        case.errno, case.expected_errno,
        "[{}] {} expected errno={} ({})",
        case.subsystem, case.clause, case.expected_errno, case.evidence_path
    );
}

fn seeded_cstring(label: &str, index: usize) -> CString {
    CString::new(format!("{label}-{STARTUP_TEST_SEED:016x}-{index:04x}"))
        .expect("seeded test cstring should not contain interior nul")
}

fn acquire_test_lock() -> std::sync::MutexGuard<'static, ()> {
    TEST_LOCK
        .lock()
        .expect("startup ABI contract test mutex should not be poisoned")
}

#[test]
fn startup_phase0_executes_main_and_captures_invariants() {
    let _guard = acquire_test_lock();
    reset_test_counters();
    let arg0 = CString::new("prog").unwrap();
    let arg1 = CString::new("arg1").unwrap();
    let env0 = CString::new("K=V").unwrap();

    let mut argv_env = vec![
        arg0.as_ptr().cast_mut(),
        arg1.as_ptr().cast_mut(),
        ptr::null_mut(),
        env0.as_ptr().cast_mut(),
        ptr::null_mut(),
    ];
    let mut auxv = vec![AT_SECURE, 1usize, AT_NULL, 0usize];

    // SAFETY: all pointers are valid for the duration of this call; arrays are
    // explicitly null-terminated according to startup ABI expectations.
    let rc = unsafe {
        __frankenlibc_startup_phase0(
            Some(test_main as MainFn),
            2,
            argv_env.as_mut_ptr(),
            Some(test_init as InitFn),
            Some(test_fini as FiniFn),
            Some(test_rtld_fini as FiniFn),
            auxv.as_mut_ptr().cast::<c_void>(),
        )
    };
    assert_eq!(rc, 7);
    assert_eq!(INIT_CALLS.load(Ordering::Relaxed), 1);
    assert_eq!(INIT_ARGC.load(Ordering::Relaxed), 2);
    assert_eq!(
        INIT_ARGV.load(Ordering::Relaxed),
        argv_env.as_ptr() as usize
    );
    assert_eq!(
        INIT_ENVP.load(Ordering::Relaxed),
        argv_env[3..].as_ptr() as usize
    );
    assert_eq!(FINI_CALLS.load(Ordering::Relaxed), 1);
    assert_eq!(RTLD_FINI_CALLS.load(Ordering::Relaxed), 1);
    assert_eq!(MAIN_ARGC.load(Ordering::Relaxed), 2);
    assert_eq!(
        MAIN_ARGV.load(Ordering::Relaxed),
        INIT_ARGV.load(Ordering::Relaxed)
    );
    assert_eq!(
        MAIN_ENVP.load(Ordering::Relaxed),
        INIT_ENVP.load(Ordering::Relaxed)
    );
    assert_eq!(MAIN_ENVP_NONNULL.load(Ordering::Relaxed), 1);

    let mut snapshot = StartupInvariantSnapshot {
        argc: 0,
        argv_count: 0,
        env_count: 0,
        auxv_count: 0,
        secure_mode: 0,
    };
    // SAFETY: snapshot pointer is valid and writable.
    let snap_rc = unsafe { __frankenlibc_startup_snapshot(&mut snapshot) };
    assert_eq!(snap_rc, 0);
    assert_eq!(snapshot.argc, 2);
    assert_eq!(snapshot.argv_count, 2);
    assert_eq!(snapshot.env_count, 1);
    assert_eq!(snapshot.auxv_count, 1);
    assert_eq!(snapshot.secure_mode, 1);

    let policy = startup_policy_snapshot_for_tests();
    assert_eq!(policy.decision, StartupPolicyDecision::Allow);
    assert_eq!(policy.invariant_status, StartupInvariantStatus::Valid);
    assert_eq!(policy.failure_reason, StartupFailureReason::None);
    assert_eq!(policy.secure_mode_state, SecureModeState::Secure);
    assert_eq!(policy.last_phase, StartupCheckpoint::Complete);
    assert!(policy.dag_valid);
    assert!(policy.latency_ns > 0);
}

#[test]
fn startup_phase0_legacy_init_preserves_empty_vectors() {
    let _guard = acquire_test_lock();
    reset_test_counters();
    // argc == 0 still has two distinct live vector addresses: argv points at
    // its terminator and envp points at the following environment terminator.
    let mut argv_env = [ptr::null_mut(), ptr::null_mut()];
    let mut auxv = [AT_NULL, 0];
    // SAFETY: both empty vectors and the auxv terminator remain live through
    // the initializer, main and finalizers; every callback has its real ABI.
    let status = unsafe {
        __frankenlibc_startup_phase0(
            Some(test_main),
            0,
            argv_env.as_mut_ptr(),
            Some(test_init),
            Some(test_fini),
            Some(test_rtld_fini),
            auxv.as_mut_ptr().cast(),
        )
    };
    assert_eq!(status, 7);
    assert_eq!(INIT_CALLS.load(Ordering::Relaxed), 1);
    assert_eq!(INIT_ARGC.load(Ordering::Relaxed), 0);
    assert_eq!(
        INIT_ARGV.load(Ordering::Relaxed),
        argv_env.as_ptr() as usize
    );
    assert_eq!(
        INIT_ENVP.load(Ordering::Relaxed),
        argv_env[1..].as_ptr() as usize
    );
    assert_eq!(MAIN_ARGC.load(Ordering::Relaxed), 0);
    assert_eq!(
        MAIN_ARGV.load(Ordering::Relaxed),
        INIT_ARGV.load(Ordering::Relaxed)
    );
    assert_eq!(
        MAIN_ENVP.load(Ordering::Relaxed),
        INIT_ENVP.load(Ordering::Relaxed)
    );
    assert_eq!(FINI_CALLS.load(Ordering::Relaxed), 1);
    assert_eq!(RTLD_FINI_CALLS.load(Ordering::Relaxed), 1);
}

#[test]
fn startup_phase0_rejects_missing_main() {
    let _guard = acquire_test_lock();
    let arg0 = CString::new("prog").unwrap();
    let mut argv_env = vec![arg0.as_ptr().cast_mut(), ptr::null_mut(), ptr::null_mut()];
    let mut auxv = vec![AT_NULL, 0usize];

    // SAFETY: input buffers are valid and null-terminated.
    let rc = unsafe {
        __frankenlibc_startup_phase0(
            None,
            1,
            argv_env.as_mut_ptr(),
            None,
            None,
            None,
            auxv.as_mut_ptr().cast::<c_void>(),
        )
    };
    assert_eq!(rc, -1);
    // SAFETY: reading thread-local errno after ABI failure.
    assert_eq!(unsafe { abi_errno() }, libc::EINVAL);

    let policy = startup_policy_snapshot_for_tests();
    assert_eq!(policy.decision, StartupPolicyDecision::Deny);
    assert_eq!(policy.invariant_status, StartupInvariantStatus::Invalid);
    assert_eq!(policy.failure_reason, StartupFailureReason::MissingMain);
    assert_eq!(policy.secure_mode_state, SecureModeState::Unknown);
    assert_eq!(policy.last_phase, StartupCheckpoint::Deny);
    assert!(policy.dag_valid);
}

#[test]
fn startup_phase0_rejects_argc_argv_mismatch() {
    let _guard = acquire_test_lock();
    let arg0 = CString::new("prog").unwrap();
    let mut argv_env = vec![arg0.as_ptr().cast_mut(), ptr::null_mut(), ptr::null_mut()];
    let mut auxv = vec![AT_NULL, 0usize];

    // SAFETY: input buffers are valid and null-terminated.
    let rc = unsafe {
        __frankenlibc_startup_phase0(
            Some(test_main as MainFn),
            2,
            argv_env.as_mut_ptr(),
            None,
            None,
            None,
            auxv.as_mut_ptr().cast::<c_void>(),
        )
    };
    assert_eq!(rc, -1);
    // SAFETY: reading thread-local errno after ABI failure.
    assert_eq!(unsafe { abi_errno() }, libc::EINVAL);

    let policy = startup_policy_snapshot_for_tests();
    assert_eq!(policy.decision, StartupPolicyDecision::Deny);
    assert_eq!(policy.invariant_status, StartupInvariantStatus::Invalid);
    assert_eq!(policy.failure_reason, StartupFailureReason::ArgcOutOfBounds);
    assert_eq!(policy.last_phase, StartupCheckpoint::Deny);
    assert!(policy.dag_valid);
}

#[test]
fn startup_snapshot_rejects_null_output() {
    let _guard = acquire_test_lock();
    // SAFETY: explicit null pointer validates EFAULT error path.
    let rc = unsafe { __frankenlibc_startup_snapshot(ptr::null_mut()) };
    // SAFETY: reading thread-local errno after ABI failure.
    let errno = unsafe { abi_errno() };
    assert_eq!(rc, -1);
    // SAFETY: reading thread-local errno after ABI failure.
    assert_eq!(errno, libc::EFAULT);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn startup_phase0_rejects_unterminated_argv_scan_window() {
    let _guard = acquire_test_lock();
    let arg0 = seeded_cstring("arg", 0);
    let mut argv_env = vec![arg0.as_ptr().cast_mut(); MAX_STARTUP_SCAN];
    let mut auxv = vec![AT_NULL, 0usize];

    // SAFETY: argv slots are valid pointers; this case intentionally omits a null terminator.
    let rc = unsafe {
        __frankenlibc_startup_phase0(
            Some(test_main as MainFn),
            1,
            argv_env.as_mut_ptr(),
            None,
            None,
            None,
            auxv.as_mut_ptr().cast::<c_void>(),
        )
    };
    // SAFETY: reading thread-local errno after ABI failure.
    let errno = unsafe { abi_errno() };
    assert_startup_errno_contract(StartupContractCase {
        subsystem: "startup",
        clause: "argv-vector-must-be-null-terminated",
        evidence_path: "crates/frankenlibc-abi/tests/startup_abi_contract_test.rs",
        rc,
        errno,
        expected_errno: libc::E2BIG,
    });

    let policy = startup_policy_snapshot_for_tests();
    assert_eq!(policy.decision, StartupPolicyDecision::Deny);
    assert_eq!(policy.invariant_status, StartupInvariantStatus::Invalid);
    assert_eq!(
        policy.failure_reason,
        StartupFailureReason::UnterminatedArgv
    );
    assert_eq!(policy.last_phase, StartupCheckpoint::Deny);
    assert!(policy.dag_valid);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn startup_phase0_rejects_unterminated_envp_scan_window() {
    let _guard = acquire_test_lock();
    let arg0 = seeded_cstring("arg", 1);
    let env0 = seeded_cstring("env", 1);
    let mut argv_env = Vec::with_capacity(2 + MAX_STARTUP_SCAN);
    argv_env.push(arg0.as_ptr().cast_mut());
    argv_env.push(ptr::null_mut());
    for _ in 0..MAX_STARTUP_SCAN {
        argv_env.push(env0.as_ptr().cast_mut());
    }
    let mut auxv = vec![AT_NULL, 0usize];

    // SAFETY: argv is null-terminated; envp region intentionally omits a null terminator.
    let rc = unsafe {
        __frankenlibc_startup_phase0(
            Some(test_main as MainFn),
            1,
            argv_env.as_mut_ptr(),
            None,
            None,
            None,
            auxv.as_mut_ptr().cast::<c_void>(),
        )
    };
    // SAFETY: reading thread-local errno after ABI failure.
    let errno = unsafe { abi_errno() };
    assert_startup_errno_contract(StartupContractCase {
        subsystem: "startup",
        clause: "envp-vector-must-be-null-terminated",
        evidence_path: "crates/frankenlibc-abi/tests/startup_abi_contract_test.rs",
        rc,
        errno,
        expected_errno: libc::E2BIG,
    });

    let policy = startup_policy_snapshot_for_tests();
    assert_eq!(policy.decision, StartupPolicyDecision::Deny);
    assert_eq!(policy.invariant_status, StartupInvariantStatus::Invalid);
    assert_eq!(
        policy.failure_reason,
        StartupFailureReason::UnterminatedEnvp
    );
    assert_eq!(policy.last_phase, StartupCheckpoint::Deny);
    assert!(policy.dag_valid);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn startup_phase0_rejects_unterminated_auxv_scan_window() {
    let _guard = acquire_test_lock();
    let arg0 = seeded_cstring("arg", 9);
    let env0 = seeded_cstring("env", 9);
    let mut argv_env = vec![
        arg0.as_ptr().cast_mut(),
        ptr::null_mut(),
        env0.as_ptr().cast_mut(),
        ptr::null_mut(),
    ];
    let mut auxv = Vec::with_capacity(MAX_STARTUP_SCAN.saturating_mul(2));
    for _ in 0..MAX_STARTUP_SCAN {
        auxv.push(1usize);
        auxv.push(0usize);
    }

    // SAFETY: argv/envp are null-terminated; auxv intentionally omits AT_NULL terminator.
    let rc = unsafe {
        __frankenlibc_startup_phase0(
            Some(test_main as MainFn),
            1,
            argv_env.as_mut_ptr(),
            None,
            None,
            None,
            auxv.as_mut_ptr().cast::<c_void>(),
        )
    };
    // SAFETY: reading thread-local errno after ABI failure.
    let errno = unsafe { abi_errno() };
    assert_startup_errno_contract(StartupContractCase {
        subsystem: "startup",
        clause: "auxv-vector-must-be-null-terminated",
        evidence_path: "crates/frankenlibc-abi/tests/startup_abi_contract_test.rs",
        rc,
        errno,
        expected_errno: libc::E2BIG,
    });

    let policy = startup_policy_snapshot_for_tests();
    assert_eq!(policy.decision, StartupPolicyDecision::Deny);
    assert_eq!(policy.invariant_status, StartupInvariantStatus::Invalid);
    assert_eq!(
        policy.failure_reason,
        StartupFailureReason::UnterminatedAuxv
    );
    assert_eq!(policy.secure_mode_state, SecureModeState::NonSecure);
    assert_eq!(policy.last_phase, StartupCheckpoint::Deny);
    assert!(policy.dag_valid);
}

#[test]
fn startup_phase0_negative_argc_normalizes_to_zero() {
    let _guard = acquire_test_lock();
    reset_test_counters();
    let env0 = seeded_cstring("env", 2);
    let mut argv_env = vec![ptr::null_mut(), env0.as_ptr().cast_mut(), ptr::null_mut()];
    let mut auxv = vec![AT_NULL, 0usize];

    // SAFETY: vectors are valid and null-terminated for the phase-0 contract.
    let rc = unsafe {
        __frankenlibc_startup_phase0(
            Some(test_main as MainFn),
            -7,
            argv_env.as_mut_ptr(),
            Some(test_init as InitFn),
            None,
            None,
            auxv.as_mut_ptr().cast::<c_void>(),
        )
    };
    assert_eq!(rc, 7);
    assert_eq!(INIT_CALLS.load(Ordering::Relaxed), 1);
    assert_eq!(INIT_ARGC.load(Ordering::Relaxed), 0);
    assert_eq!(
        INIT_ARGV.load(Ordering::Relaxed),
        argv_env.as_ptr() as usize
    );
    assert_eq!(
        INIT_ENVP.load(Ordering::Relaxed),
        argv_env[1..].as_ptr() as usize
    );
    assert_eq!(MAIN_ARGC.load(Ordering::Relaxed), 0);
    assert_eq!(MAIN_ENVP_NONNULL.load(Ordering::Relaxed), 1);

    let mut snapshot = StartupInvariantSnapshot {
        argc: usize::MAX,
        argv_count: usize::MAX,
        env_count: usize::MAX,
        auxv_count: usize::MAX,
        secure_mode: -1,
    };
    // SAFETY: snapshot pointer is valid and writable.
    let snap_rc = unsafe { __frankenlibc_startup_snapshot(&mut snapshot) };
    assert_eq!(snap_rc, 0);
    assert_eq!(snapshot.argc, 0);
    assert_eq!(snapshot.argv_count, 0);
    assert_eq!(snapshot.env_count, 1);
    assert_eq!(snapshot.auxv_count, 0);
    assert_eq!(snapshot.secure_mode, 0);

    let policy = startup_policy_snapshot_for_tests();
    assert_eq!(policy.decision, StartupPolicyDecision::Allow);
    assert_eq!(policy.invariant_status, StartupInvariantStatus::Valid);
    assert_eq!(policy.failure_reason, StartupFailureReason::None);
    assert_eq!(policy.secure_mode_state, SecureModeState::NonSecure);
    assert_eq!(policy.last_phase, StartupCheckpoint::Complete);
    assert!(policy.dag_valid);
}

#[test]
fn startup_phase0_main_can_use_stdio_without_bootstrap_crash() {
    let _guard = acquire_test_lock();
    reset_test_counters();
    let arg0 = seeded_cstring("arg", 30);
    let env0 = seeded_cstring("env", 30);
    let mut argv_env = vec![
        arg0.as_ptr().cast_mut(),
        ptr::null_mut(),
        env0.as_ptr().cast_mut(),
        ptr::null_mut(),
    ];
    let mut auxv = vec![AT_NULL, 0usize];

    // SAFETY: pointers remain valid for the duration of the startup callback.
    let rc = unsafe {
        __frankenlibc_startup_phase0(
            Some(test_main_writes_stdout as MainFn),
            1,
            argv_env.as_mut_ptr(),
            None,
            None,
            None,
            auxv.as_mut_ptr().cast::<c_void>(),
        )
    };

    assert_eq!(rc, 9);
    assert_eq!(MAIN_ARGC.load(Ordering::Relaxed), 1);
    assert_eq!(MAIN_ENVP_NONNULL.load(Ordering::Relaxed), 1);

    let policy = startup_policy_snapshot_for_tests();
    assert_eq!(policy.decision, StartupPolicyDecision::Allow);
    assert_eq!(policy.invariant_status, StartupInvariantStatus::Valid);
    assert_eq!(policy.failure_reason, StartupFailureReason::None);
    assert_eq!(policy.last_phase, StartupCheckpoint::Complete);
    assert!(policy.dag_valid);
}

#[test]
fn libc_start_main_default_owned_startup_does_not_delegate_to_host() {
    let _guard = acquire_test_lock();
    reset_test_counters();
    let arg0 = seeded_cstring("arg", 20);
    let env0 = seeded_cstring("env", 20);
    // Unlike the exported phase-0 helper, __libc_start_main consumes the kernel
    // layout: auxv immediately follows the environment terminator. Describe a
    // synthetic image without PT_DYNAMIC so this test never dispatches the
    // test runner's constructors. Real DT_INIT/array dispatch is covered by the
    // paired host/release PIE and non-PIE C executable gate.
    let headers = [libc::Elf64_Phdr {
        p_type: libc::PT_NULL,
        p_flags: 0,
        p_offset: 0,
        p_vaddr: 0,
        p_paddr: 0,
        p_filesz: 0,
        p_memsz: 0,
        p_align: 0,
    }];
    let mut argv_env_auxv = vec![
        arg0.as_ptr() as usize,
        0,
        env0.as_ptr() as usize,
        0,
        libc::AT_PHDR as usize,
        headers.as_ptr() as usize,
        libc::AT_PHNUM as usize,
        headers.len(),
        libc::AT_PHENT as usize,
        std::mem::size_of::<libc::Elf64_Phdr>(),
        AT_NULL,
        0,
    ];
    let mut auxv = vec![AT_NULL, 0usize];

    let rc = with_host_delegate_override(|| {
        with_startup_delegate_env(false, || {
            with_startup_phase0_env(false, || {
                // SAFETY: vectors remain valid for the duration of the startup callback.
                unsafe {
                    __libc_start_main(
                        Some(test_main as MainFn),
                        1,
                        argv_env_auxv.as_mut_ptr().cast(),
                        None,
                        None,
                        None,
                        auxv.as_mut_ptr().cast::<c_void>(),
                    )
                }
            })
        })
    });

    assert_eq!(rc, 7);
    assert_eq!(MAIN_ARGC.load(Ordering::Relaxed), 1);
    assert_eq!(MAIN_ENVP_NONNULL.load(Ordering::Relaxed), 1);
    assert_eq!(HOST_DELEGATE_CALLS.load(Ordering::Relaxed), 0);
    assert_eq!(HOST_DELEGATE_LAST_ARGC.load(Ordering::Relaxed), usize::MAX);
    let policy = startup_policy_snapshot_for_tests();
    assert_eq!(policy.decision, StartupPolicyDecision::Allow);
    assert_eq!(policy.failure_reason, StartupFailureReason::None);
    assert_eq!(policy.last_phase, StartupCheckpoint::Complete);
    append_startup_trace(
        "default-owned-startup-no-host-delegate",
        rc,
        unsafe { abi_errno() },
        policy,
    );
}

#[test]
fn libc_start_main_explicit_delegate_env_delegates_to_host() {
    let _guard = acquire_test_lock();
    reset_test_counters();
    let arg0 = seeded_cstring("arg", 30);
    let env0 = seeded_cstring("env", 30);
    let mut argv_env = vec![
        arg0.as_ptr().cast_mut(),
        ptr::null_mut(),
        env0.as_ptr().cast_mut(),
        ptr::null_mut(),
    ];
    let mut auxv = vec![AT_NULL, 0usize];

    let rc = with_host_delegate_override(|| {
        with_startup_delegate_env(true, || {
            with_startup_phase0_env(false, || {
                // SAFETY: host delegation is replaced by deterministic test hook.
                unsafe {
                    __libc_start_main(
                        Some(test_main as MainFn),
                        1,
                        argv_env.as_mut_ptr(),
                        Some(test_init),
                        None,
                        None,
                        auxv.as_mut_ptr().cast::<c_void>(),
                    )
                }
            })
        })
    });

    assert_eq!(rc, 211);
    assert_eq!(HOST_DELEGATE_CALLS.load(Ordering::Relaxed), 1);
    assert_eq!(HOST_DELEGATE_LAST_ARGC.load(Ordering::Relaxed), 1);
    assert_eq!(INIT_CALLS.load(Ordering::Relaxed), 1);
    assert_eq!(INIT_ARGC.load(Ordering::Relaxed), 1);
    assert_eq!(
        INIT_ARGV.load(Ordering::Relaxed),
        argv_env.as_ptr() as usize
    );
    assert_eq!(
        INIT_ENVP.load(Ordering::Relaxed),
        argv_env[2..].as_ptr() as usize
    );
    let policy = startup_policy_snapshot_for_tests();
    assert_eq!(policy.decision, StartupPolicyDecision::FallbackHost);
    assert_eq!(policy.failure_reason, StartupFailureReason::None);
    assert_eq!(policy.last_phase, StartupCheckpoint::FallbackHost);
    append_startup_trace(
        "explicit-delegate-env-host-delegate",
        rc,
        unsafe { abi_errno() },
        policy,
    );
}

#[test]
fn libc_start_main_phase0_unsafe_path_falls_back_to_host() {
    let _guard = acquire_test_lock();
    reset_test_counters();
    let arg0 = seeded_cstring("arg", 21);
    let env0 = seeded_cstring("env", 21);
    let mut argv_env = Vec::with_capacity(2 + MAX_STARTUP_SCAN);
    argv_env.push(arg0.as_ptr().cast_mut());
    argv_env.push(ptr::null_mut());
    for _ in 0..MAX_STARTUP_SCAN {
        argv_env.push(env0.as_ptr().cast_mut());
    }
    let mut auxv = vec![AT_NULL, 0usize];

    let rc = with_host_delegate_override(|| {
        with_startup_delegate_env(false, || {
            with_startup_phase0_env(true, || {
                // SAFETY: pointers remain valid for call duration; envp is intentionally
                // unterminated in phase-0 scan window to trigger deterministic fallback.
                unsafe {
                    __libc_start_main(
                        Some(test_main as MainFn),
                        1,
                        argv_env.as_mut_ptr(),
                        None,
                        None,
                        None,
                        auxv.as_mut_ptr().cast::<c_void>(),
                    )
                }
            })
        })
    });

    assert_eq!(rc, 211);
    assert_eq!(HOST_DELEGATE_CALLS.load(Ordering::Relaxed), 1);
    let policy = startup_policy_snapshot_for_tests();
    assert_eq!(policy.decision, StartupPolicyDecision::FallbackHost);
    assert_eq!(
        policy.failure_reason,
        StartupFailureReason::UnterminatedEnvp
    );
    assert_eq!(policy.last_phase, StartupCheckpoint::FallbackHost);
    append_startup_trace(
        "phase0-unsafe-envp-fallback-host",
        rc,
        unsafe { abi_errno() },
        policy,
    );
}

#[test]
fn libc_start_main_phase0_missing_main_does_not_fallback() {
    let _guard = acquire_test_lock();
    reset_test_counters();
    let arg0 = seeded_cstring("arg", 22);
    let mut argv_env = vec![arg0.as_ptr().cast_mut(), ptr::null_mut(), ptr::null_mut()];
    let mut auxv = vec![AT_NULL, 0usize];

    let rc = with_host_delegate_override(|| {
        with_startup_delegate_env(false, || {
            with_startup_phase0_env(true, || {
                // SAFETY: vectors are valid/null-terminated; missing main validates deny path.
                unsafe {
                    __libc_start_main(
                        None,
                        1,
                        argv_env.as_mut_ptr(),
                        None,
                        None,
                        None,
                        auxv.as_mut_ptr().cast::<c_void>(),
                    )
                }
            })
        })
    });

    // SAFETY: reading thread-local errno after ABI failure.
    let errno = unsafe { abi_errno() };
    assert_eq!(rc, -1);
    assert_eq!(errno, libc::EINVAL);
    assert_eq!(HOST_DELEGATE_CALLS.load(Ordering::Relaxed), 0);

    let policy = startup_policy_snapshot_for_tests();
    assert_eq!(policy.decision, StartupPolicyDecision::Deny);
    assert_eq!(policy.failure_reason, StartupFailureReason::MissingMain);
    assert_eq!(policy.last_phase, StartupCheckpoint::Deny);
    append_startup_trace("phase0-missing-main-no-fallback", rc, errno, policy);
}

#[test]
fn libc_start_main_rejects_missing_main_even_when_delegation_is_requested() {
    let _guard = acquire_test_lock();
    reset_test_counters();
    // argv[0], argv terminator, envp terminator and AT_NULL pair.
    let mut stack = [ptr::null_mut(); 5];
    stack[0] = c"test".as_ptr().cast_mut();
    let (rc, errno) = with_host_delegate_override(|| {
        with_startup_delegate_env(true, || {
            with_startup_phase0_env(false, || {
                // SAFETY: the terminated stack remains live, the delegate is
                // intercepted and the null main must be rejected before use.
                unsafe {
                    *__errno_location() = 0;
                    let rc = __libc_start_main(
                        None,
                        1,
                        stack.as_mut_ptr(),
                        None,
                        None,
                        None,
                        ptr::null_mut(),
                    );
                    (rc, abi_errno())
                }
            })
        })
    });
    assert_eq!((rc, errno), (-1, libc::EINVAL));
    assert_eq!(HOST_DELEGATE_CALLS.load(Ordering::Relaxed), 0);
    let policy = startup_policy_snapshot_for_tests();
    assert_eq!(policy.decision, StartupPolicyDecision::Deny);
    assert_eq!(policy.failure_reason, StartupFailureReason::MissingMain);
}

#[test]
fn startup_capability_lattice_detects_use_before_env_resolution() {
    let _guard = acquire_test_lock();
    let prefix = [
        StartupCheckpoint::Entry,
        StartupCheckpoint::MembraneGate,
        StartupCheckpoint::ValidateMainPointer,
        StartupCheckpoint::ValidateArgvPointer,
        StartupCheckpoint::ScanArgvVector,
        StartupCheckpoint::ValidateArgcBound,
        StartupCheckpoint::ScanEnvpVector,
        StartupCheckpoint::ScanAuxvVector,
        StartupCheckpoint::ClassifySecureMode,
        StartupCheckpoint::CaptureInvariants,
    ];
    let available = verify_startup_path_capabilities(&prefix)
        .expect("prefix through invariant capture should be valid");
    let missing = missing_startup_capabilities(StartupCheckpoint::BindProcessGlobals, available);

    assert!(missing.contains(InitCapability::EnvpResolved));

    let allowed = allowed_startup_checkpoints(available);
    assert!(!allowed.contains(&StartupCheckpoint::BindProcessGlobals));
    assert!(allowed.contains(&StartupCheckpoint::ResolveEnvp));
}

#[test]
fn startup_init_order_certificate_is_embedded_and_persisted() {
    let _guard = acquire_test_lock();
    let certificate_json = startup_init_order_certificate_json();
    let artifact_path = startup_certificate_artifact_path();
    if let Some(parent) = artifact_path.parent() {
        create_dir_all(parent).expect("startup certificate artifact parent should exist");
    }
    std::fs::write(&artifact_path, certificate_json)
        .expect("startup certificate artifact should be writable");

    let certificate: Value =
        serde_json::from_str(certificate_json).expect("startup certificate should parse");
    let checkpoint_graph = certificate
        .pointer("/checkpoint_graph")
        .and_then(Value::as_object)
        .expect("checkpoint graph should exist");
    let symbol_graph = certificate
        .pointer("/self_hosting_symbol_graph")
        .and_then(Value::as_object)
        .expect("self-hosting symbol graph should exist");
    let witness = certificate
        .pointer("/witness_sha256")
        .and_then(Value::as_str)
        .expect("witness hash should exist");

    assert_eq!(
        checkpoint_graph.get("acyclic").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        symbol_graph.get("acyclic").and_then(Value::as_bool),
        Some(true)
    );
    assert!(
        checkpoint_graph
            .get("node_count")
            .and_then(Value::as_u64)
            .expect("checkpoint node count should exist")
            >= 15
    );
    assert!(
        symbol_graph
            .get("node_count")
            .and_then(Value::as_u64)
            .expect("symbol node count should exist")
            >= 15
    );
    assert_eq!(witness.len(), 64);
}
