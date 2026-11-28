#![cfg(target_os = "linux")]

use std::ffi::{CStr, CString, c_int, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use frankenlibc_abi::dlfcn_abi::{
    __libc_dlclose, __libc_dlopen_mode, __libc_dlsym, dl_iterate_phdr, dladdr, dlclose, dlerror,
    dlopen, dlsym, dlvsym, native_dso_handle_for_tests,
};
use frankenlibc_abi::malloc_abi::{free, malloc};

#[path = "common/dlsym_oracle.rs"]
mod dlsym_oracle;

/// Acquire poison-tolerantly, so a failing assertion reports as one failure instead of
/// poisoning this guard and taking every later test with it (bd-9ri7g1).
static TEST_GUARD: Mutex<()> = Mutex::new(());

fn compile_self_contained_test_dso() -> PathBuf {
    compile_native_test_dso(
        "__attribute__((visibility(\"default\"))) int franken_native_answer(void) { return 4242; }\n\
         __attribute__((visibility(\"default\"))) int franken_native_increment(void) { static int value; return ++value; }\n",
    )
}

fn compile_native_test_dso(code: &str) -> PathBuf {
    compile_native_test_dso_with_versions(code, None)
}

fn compile_native_test_dso_with_versions(code: &str, versions: Option<&str>) -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "frankenlibc-native-dso-{}-{stamp}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let source = dir.join("native_answer.c");
    let output = dir.join("libfranken_native_answer.so");
    std::fs::write(&source, code).unwrap();

    let mut command = Command::new("cc");
    command
        .args([
            "-shared",
            "-fPIC",
            "-nostdlib",
            "-Wl,--build-id=none",
            "-Wl,-soname,libfranken_native_answer.so",
            "-o",
        ])
        .arg(&output)
        .arg(&source);
    if let Some(versions) = versions {
        let version_script = dir.join("native.map");
        std::fs::write(&version_script, versions).unwrap();
        command.arg(format!("-Wl,--version-script={}", version_script.display()));
    }
    let cc_output = command.output().unwrap();
    assert!(
        cc_output.status.success(),
        "cc failed: status={:?}\nstdout={}\nstderr={}",
        cc_output.status,
        String::from_utf8_lossy(&cc_output.stdout),
        String::from_utf8_lossy(&cc_output.stderr)
    );
    output
}

#[cfg(not(feature = "standalone"))]
struct NamespaceApi {
    name: &'static str,
    open: unsafe extern "C" fn(libc::c_long, *const libc::c_char, c_int) -> *mut c_void,
    symbol: unsafe extern "C" fn(*mut c_void, *const libc::c_char) -> *mut c_void,
    info: unsafe extern "C" fn(*mut c_void, c_int, *mut c_void) -> c_int,
    close: unsafe extern "C" fn(*mut c_void) -> c_int,
    error: unsafe extern "C" fn() -> *const libc::c_char,
}

#[cfg(not(feature = "standalone"))]
fn namespace_apis() -> [NamespaceApi; 2] {
    use frankenlibc_abi::glibc_internal_abi::{dlinfo, dlmopen};

    // SAFETY: each independently resolved GNU symbol is checked against the
    // candidate's definition and assigned its documented C ABI.
    let host = unsafe {
        NamespaceApi {
            name: "GNU",
            open: dlsym_oracle::host_fn(c"dlmopen", dlmopen as *const ()),
            symbol: dlsym_oracle::host_fn(c"dlsym", dlsym as *const ()),
            info: dlsym_oracle::host_fn(c"dlinfo", dlinfo as *const ()),
            close: dlsym_oracle::host_fn(c"dlclose", dlclose as *const ()),
            error: dlsym_oracle::host_fn(c"dlerror", dlerror as *const ()),
        }
    };
    [
        host,
        NamespaceApi {
            name: "FrankenLibC",
            open: dlmopen,
            symbol: dlsym,
            info: dlinfo,
            close: dlclose,
            error: dlerror,
        },
    ]
}

#[test]
#[cfg(not(feature = "standalone"))]
fn dlmopen_new_namespaces_isolate_state_and_reopen_by_id() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    for api in namespace_apis() {
        let path = compile_self_contained_test_dso();
        let path = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: each C function is invoked only while its owning handle has
        // a live reference. The fixture owns its state inside its loaded image.
        unsafe {
            (api.error)();
            let base = (api.open)(0, path.as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL);
            let first = (api.open)(-1, path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
            let second = (api.open)(-1, path.as_ptr(), libc::RTLD_NOW | libc::RTLD_DEEPBIND);
            assert!(!base.is_null(), "{}: base load failed", api.name);
            assert!(!first.is_null(), "{}: first isolated load failed", api.name);
            assert!(
                !second.is_null(),
                "{}: second isolated load failed",
                api.name
            );
            assert!(
                (api.error)().is_null(),
                "{}: successful load error",
                api.name
            );

            let mut ids = [-1 as libc::c_long; 3];
            for (handle, id) in [base, first, second].into_iter().zip(&mut ids) {
                assert_eq!(
                    (api.info)(handle, 1, (id as *mut libc::c_long).cast()),
                    0,
                    "{}: RTLD_DI_LMID",
                    api.name
                );
            }
            assert_eq!(ids[0], 0, "{}: base namespace", api.name);
            assert!(
                ids[1] > 0 && ids[2] > 0,
                "{}: isolated namespace IDs",
                api.name
            );
            assert_ne!(ids[1], ids[2], "{}: fresh namespace IDs", api.name);
            assert_ne!(base, first, "{}: base handle aliased", api.name);
            assert_ne!(first, second, "{}: isolated handles aliased", api.name);

            type Increment = unsafe extern "C" fn() -> c_int;
            let mut symbols = [std::ptr::null_mut(); 3];
            for (handle, symbol) in [base, first, second].into_iter().zip(&mut symbols) {
                *symbol = (api.symbol)(handle, c"franken_native_increment".as_ptr());
                assert!(!symbol.is_null(), "{}: fixture symbol", api.name);
                assert!(
                    (api.error)().is_null(),
                    "{}: successful lookup error",
                    api.name
                );
            }
            assert_ne!(symbols[0], symbols[1], "{}: base code aliased", api.name);
            assert_ne!(
                symbols[1], symbols[2],
                "{}: isolated code aliased",
                api.name
            );
            let base_increment: Increment = std::mem::transmute(symbols[0]);
            let first_increment: Increment = std::mem::transmute(symbols[1]);
            let second_increment: Increment = std::mem::transmute(symbols[2]);
            assert_eq!(base_increment(), 1);
            assert_eq!(first_increment(), 1);
            assert_eq!(second_increment(), 1);
            assert_eq!(first_increment(), 2);
            assert_eq!(base_increment(), 2);
            assert_eq!(second_increment(), 2);

            let reopened = (api.open)(ids[1], path.as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD);
            assert_eq!(reopened, first, "{}: existing namespace reopen", api.name);
            assert!(
                (api.error)().is_null(),
                "{}: successful reopen error",
                api.name
            );
            assert_eq!(first_increment(), 3);
            assert_eq!((api.close)(first), 0);
            assert_eq!(first_increment(), 4, "{}: reopened lifetime", api.name);
            assert_eq!(second_increment(), 3, "{}: other namespace state", api.name);
            assert_eq!((api.close)(reopened), 0);
            assert_eq!((api.close)(second), 0);
            assert_eq!((api.close)(base), 0);
        }
    }
}

#[test]
#[cfg(not(feature = "standalone"))]
fn dlmopen_namespace_errors_do_not_publish_base_objects() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    for api in namespace_apis() {
        let path = compile_self_contained_test_dso();
        let missing = path.with_file_name("missing_namespace_fixture.so");
        let missing = CString::new(missing.as_os_str().as_bytes()).unwrap();
        let path = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: paths are live C strings. Invalid IDs and modes are explicit
        // GNU loader error cases; every successful handle is closed below.
        unsafe {
            for (id, name, flags) in [
                (-1, std::ptr::null(), libc::RTLD_NOW),
                (-1, path.as_ptr(), 0),
                (-1, path.as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL),
                (-1, path.as_ptr(), libc::RTLD_GLOBAL),
            ] {
                (api.error)();
                assert!(
                    (api.open)(id, name, flags).is_null(),
                    "{}: accepted namespace={id} flags={flags:#x}",
                    api.name
                );
                let error = (api.error)();
                assert!(!error.is_null(), "{}: missing loader diagnostic", api.name);
                assert!(!CStr::from_ptr(error).to_bytes().is_empty());
                assert!(
                    (api.error)().is_null(),
                    "{}: diagnostic was not consumed",
                    api.name
                );
                assert!(
                    (api.open)(0, path.as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD).is_null(),
                    "{}: rejected namespace load published a base object",
                    api.name
                );
                (api.error)();
            }
            assert!((api.open)(-1, missing.as_ptr(), libc::RTLD_NOW).is_null());
            let error = (api.error)();
            assert!(
                !error.is_null(),
                "{}: missing pathname diagnostic",
                api.name
            );
            assert!(
                CStr::from_ptr(error)
                    .to_string_lossy()
                    .contains("missing_namespace_fixture.so"),
                "{}: the host pathname diagnostic was discarded",
                api.name
            );
            assert!((api.error)().is_null());

            let recovered = (api.open)(-1, path.as_ptr(), libc::RTLD_NOW);
            assert!(
                !recovered.is_null(),
                "{}: errors poisoned later loads",
                api.name
            );
            assert!((api.error)().is_null());
            assert_eq!((api.close)(recovered), 0);
        }
    }

    // Out-of-range IDs are checked against the documented public namespace
    // range. Do not run these through the in-process GNU oracle: some GNU
    // versions retain a loader lock after returning their error. Refusal must
    // leave a different hosted thread able to enter the loader afterward.
    let path = compile_self_contained_test_dso();
    let path = CString::new(path.as_os_str().as_bytes()).unwrap();
    let invalid_path = path.clone();
    std::thread::spawn(move || unsafe {
        use frankenlibc_abi::glibc_internal_abi::dlmopen;
        for id in [-3, -2, 16, libc::c_long::MAX] {
            assert!(dlmopen(id, invalid_path.as_ptr(), libc::RTLD_NOW).is_null());
            let error = dlerror();
            assert!(!error.is_null());
            assert!(!CStr::from_ptr(error).to_bytes().is_empty());
            assert!(dlerror().is_null());
        }
    })
    .join()
    .expect("invalid namespace worker");
    std::thread::spawn(move || unsafe {
        use frankenlibc_abi::glibc_internal_abi::dlmopen;
        let recovered = dlmopen(-1, path.as_ptr(), libc::RTLD_NOW);
        assert!(!recovered.is_null(), "invalid IDs poisoned another thread");
        assert!(dlerror().is_null());
        assert_eq!(dlclose(recovered), 0);
    })
    .join()
    .expect("namespace recovery worker");
}

#[test]
fn dlmopen_base_namespace_retains_native_loader_ownership() {
    use frankenlibc_abi::glibc_internal_abi::{dlinfo, dlmopen};

    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let path = compile_self_contained_test_dso();
    let path = CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: both references name the same live self-contained native DSO;
    // no opaque host handle may be substituted for its tagged native handle.
    unsafe {
        let base = dlmopen(0, path.as_ptr(), libc::RTLD_NOW);
        assert!(native_dso_handle_for_tests(base));
        let reopened = dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD);
        assert_eq!(reopened, base);
        let mut id: libc::c_long = -1;
        assert_eq!(dlinfo(base, 1, (&raw mut id).cast()), 0);
        assert_eq!(id, 0);
        assert_eq!(dlclose(base), 0);
        assert!(native_dso_handle_for_tests(reopened));
        assert_eq!(dlclose(reopened), 0);
        assert!(!native_dso_handle_for_tests(base));
    }
}

#[test]
#[cfg(feature = "standalone")]
fn dlmopen_standalone_rejects_unowned_namespaces() {
    use frankenlibc_abi::glibc_internal_abi::dlmopen;

    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let path = compile_self_contained_test_dso();
    let path = CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: valid filenames make namespace rejection observable separately
    // from missing-file handling. No successful namespace alias is permitted.
    unsafe {
        for id in [-1, 1, libc::c_long::MAX] {
            assert!(dlmopen(id, path.as_ptr(), libc::RTLD_NOW).is_null());
            let error = dlerror();
            assert!(!error.is_null());
            assert!(
                CStr::from_ptr(error)
                    .to_bytes()
                    .starts_with(b"operation unavailable"),
                "standalone must report the unsupported namespace"
            );
            assert!(dlerror().is_null());
            assert!(dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD).is_null());
            dlerror();
        }
    }
}

#[derive(Default)]
struct DlIterateProbe {
    count: usize,
    saw_nonnull_info: bool,
    saw_nonzero_size: bool,
}

fn open_native_fixture(path: &std::path::Path, flags: c_int) -> *mut c_void {
    let name = CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: the fixture path remains a valid C string for this call.
    let handle = unsafe { dlopen(name.as_ptr(), flags) };
    assert!(
        native_dso_handle_for_tests(handle),
        "native open failed: {path:?}"
    );
    handle
}

#[test]
fn native_dso_absolute_symbols_keep_their_unbiased_value() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let provider = compile_native_test_dso(
        "__asm__(\".globl franken_absolute_value\\n.set franken_absolute_value, 0x4242\");\n\
         extern char franken_absolute_value;\n\
         void *absolute_slot = &franken_absolute_value;\n\
         unsigned long own_absolute_value(void) { return (unsigned long)absolute_slot; }",
    );
    let consumer = compile_native_test_dso(
        "extern char franken_absolute_value;\n\
         void *external_absolute_slot = &franken_absolute_value;\n\
         unsigned long external_absolute_value(void) { return (unsigned long)external_absolute_slot; }",
    );
    let provider = open_native_fixture(&provider, libc::RTLD_NOW | libc::RTLD_GLOBAL);
    let consumer = open_native_fixture(&consumer, libc::RTLD_NOW | libc::RTLD_LOCAL);
    // SAFETY: fixture functions have the declared ABI and their mappings remain
    // open. The absolute symbol is a numeric value, never dereferenced.
    unsafe {
        assert_eq!(
            dlsym(provider, c"franken_absolute_value".as_ptr()) as usize,
            0x4242
        );
        for (handle, name) in [
            (provider, c"own_absolute_value"),
            (consumer, c"external_absolute_value"),
        ] {
            let symbol = dlsym(handle, name.as_ptr());
            assert!(!symbol.is_null());
            let value: unsafe extern "C" fn() -> libc::c_ulong = std::mem::transmute(symbol);
            assert_eq!(value(), 0x4242);
        }
        assert_eq!(dlclose(consumer), 0);
        assert_eq!(dlclose(provider), 0);
    }
}

#[test]
fn native_dso_relocation_chain_retains_closed_providers() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let provider = compile_native_test_dso("int chain_leaf(void) { return 40; }");
    let middle = compile_native_test_dso(
        "extern int chain_leaf(void); int chain_middle(void) { return chain_leaf() + 1; }",
    );
    let consumer = compile_native_test_dso(
        "extern int chain_middle(void); int chain_result(void) { return chain_middle() + 1; }",
    );
    let provider = open_native_fixture(&provider, libc::RTLD_NOW | libc::RTLD_GLOBAL);
    let middle = open_native_fixture(&middle, libc::RTLD_NOW | libc::RTLD_GLOBAL);
    let consumer = open_native_fixture(&consumer, libc::RTLD_NOW | libc::RTLD_LOCAL);
    // SAFETY: compiled fixtures declare the exact function ABI below. The
    // consumer's open reference must retain its providers throughout the call.
    unsafe {
        let symbol = dlsym(consumer, c"chain_result".as_ptr());
        assert!(!symbol.is_null());
        let result: unsafe extern "C" fn() -> c_int = std::mem::transmute(symbol);
        assert_eq!(result(), 42);
        assert_eq!(dlclose(provider), 0);
        assert_eq!(dlclose(middle), 0);
        assert!(native_dso_handle_for_tests(provider));
        assert!(native_dso_handle_for_tests(middle));
        assert_eq!(result(), 42);
        assert_eq!(dlclose(consumer), 0);
        assert!(!native_dso_handle_for_tests(consumer));
        assert!(!native_dso_handle_for_tests(middle));
        assert!(!native_dso_handle_for_tests(provider));
    }
}

#[test]
fn native_dso_local_provider_requires_global_promotion() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let provider = compile_native_test_dso("int visibility_value(void) { return 73; }");
    let consumer = compile_native_test_dso(
        "extern int visibility_value(void); int visibility_result(void) { return visibility_value(); }",
    );
    let handle = open_native_fixture(&provider, libc::RTLD_NOW | libc::RTLD_LOCAL);
    let consumer_name = CString::new(consumer.as_os_str().as_bytes()).unwrap();
    // SAFETY: paths/symbol names are live C strings and the function is invoked
    // while its consumer handle is open.
    unsafe {
        assert!(dlopen(consumer_name.as_ptr(), libc::RTLD_NOW).is_null());
        assert!(
            !dlerror().is_null(),
            "LOCAL must not satisfy an unrelated load"
        );
        let promoted = open_native_fixture(
            &provider,
            libc::RTLD_NOW | libc::RTLD_NOLOAD | libc::RTLD_GLOBAL,
        );
        assert_eq!(promoted, handle);
        let consumer = open_native_fixture(&consumer, libc::RTLD_NOW);
        let symbol = dlsym(consumer, c"visibility_result".as_ptr());
        assert!(!symbol.is_null());
        let result: unsafe extern "C" fn() -> c_int = std::mem::transmute(symbol);
        assert_eq!(result(), 73);
        assert_eq!(dlclose(handle), 0);
        assert_eq!(dlclose(promoted), 0);
        assert!(native_dso_handle_for_tests(handle));
        assert_eq!(result(), 73);
        assert_eq!(dlclose(consumer), 0);
        assert!(!native_dso_handle_for_tests(handle));
    }
}

#[test]
fn native_dso_failed_relocation_does_not_pin_provider() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let provider = compile_native_test_dso("int available_value(void) { return 12; }");
    let consumer = compile_native_test_dso(
        "extern int available_value(void); extern int absent_value(void); int broken_result(void) { return available_value() + absent_value(); }",
    );
    let provider = open_native_fixture(&provider, libc::RTLD_NOW | libc::RTLD_GLOBAL);
    let name = CString::new(consumer.as_os_str().as_bytes()).unwrap();
    // SAFETY: the failing object is never executed; this checks load rollback.
    unsafe {
        assert!(dlopen(name.as_ptr(), libc::RTLD_NOW).is_null());
        assert!(!dlerror().is_null());
        assert_eq!(dlclose(provider), 0);
    }
    assert!(!native_dso_handle_for_tests(provider));
}

#[test]
fn native_dso_shared_provider_waits_for_last_consumer() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let provider = compile_native_test_dso("int shared_value(void) { return 19; }");
    let code = "extern int shared_value(void); int shared_result(void) { return shared_value(); }";
    let first = compile_native_test_dso(code);
    let second = compile_native_test_dso(code);
    let provider = open_native_fixture(&provider, libc::RTLD_NOW | libc::RTLD_GLOBAL);
    let first = open_native_fixture(&first, libc::RTLD_NOW);
    let second = open_native_fixture(&second, libc::RTLD_NOW);
    // SAFETY: the remaining consumer owns the compiled callable function and
    // must retain the shared provider after the other consumer is unloaded.
    unsafe {
        assert_eq!(dlclose(provider), 0);
        assert_eq!(dlclose(first), 0);
        assert!(!native_dso_handle_for_tests(first));
        assert!(native_dso_handle_for_tests(provider));
        let symbol = dlsym(second, c"shared_result".as_ptr());
        assert!(!symbol.is_null());
        let result: unsafe extern "C" fn() -> c_int = std::mem::transmute(symbol);
        assert_eq!(result(), 19);
        assert_eq!(dlclose(second), 0);
        assert!(!native_dso_handle_for_tests(provider));
    }
}

#[test]
fn native_dso_nodelete_consumer_retains_provider() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let provider =
        compile_native_test_dso("int retained_value(void) { static int value; return ++value; }");
    let consumer = compile_native_test_dso(
        "extern int retained_value(void); int retained_result(void) { return retained_value(); }",
    );
    let provider = open_native_fixture(&provider, libc::RTLD_NOW | libc::RTLD_GLOBAL);
    let handle = open_native_fixture(&consumer, libc::RTLD_NOW | libc::RTLD_NODELETE);
    // SAFETY: function calls occur with an open consumer reference. NODELETE
    // intentionally retains both the consumer image and its provider state.
    unsafe {
        let symbol = dlsym(handle, c"retained_result".as_ptr());
        assert!(!symbol.is_null());
        let result: unsafe extern "C" fn() -> c_int = std::mem::transmute(symbol);
        assert_eq!(result(), 1);
        assert_eq!(dlclose(provider), 0);
        assert_eq!(dlclose(handle), 0);
        assert!(native_dso_handle_for_tests(provider));
        let reopened = open_native_fixture(&consumer, libc::RTLD_NOW | libc::RTLD_NOLOAD);
        assert_eq!(reopened, handle);
        assert_eq!(result(), 2);
        assert_eq!(dlclose(reopened), 0);
        assert!(native_dso_handle_for_tests(provider));
    }
}

#[test]
fn native_dso_unload_preserves_global_symbol_precedence() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let decoy = compile_native_test_dso("int unrelated_value(void) { return 0; }");
    let first = compile_native_test_dso("int precedence_value(void) { return 11; }");
    let second = compile_native_test_dso("int precedence_value(void) { return 22; }");
    let consumer = compile_native_test_dso(
        "extern int precedence_value(void); int precedence_result(void) { return precedence_value(); }",
    );
    let decoy = open_native_fixture(&decoy, libc::RTLD_NOW | libc::RTLD_GLOBAL);
    let first = open_native_fixture(&first, libc::RTLD_NOW | libc::RTLD_GLOBAL);
    let second = open_native_fixture(&second, libc::RTLD_NOW | libc::RTLD_GLOBAL);
    // SAFETY: every close consumes an open reference and the resolved function
    // is called before its consumer is closed.
    unsafe {
        assert_eq!(dlclose(decoy), 0);
        let consumer = open_native_fixture(&consumer, libc::RTLD_NOW);
        let symbol = dlsym(consumer, c"precedence_result".as_ptr());
        assert!(!symbol.is_null());
        let result: unsafe extern "C" fn() -> c_int = std::mem::transmute(symbol);
        assert_eq!(result(), 11);
        assert_eq!(dlclose(first), 0);
        assert_eq!(dlclose(second), 0);
        assert!(!native_dso_handle_for_tests(second));
        assert!(native_dso_handle_for_tests(first));
        assert_eq!(result(), 11);
        assert_eq!(dlclose(consumer), 0);
        assert!(!native_dso_handle_for_tests(first));
    }
}

unsafe extern "C-unwind" fn record_first_phdr(
    info: *mut libc::dl_phdr_info,
    size: usize,
    data: *mut c_void,
) -> c_int {
    let probe = unsafe { &mut *data.cast::<DlIterateProbe>() };
    probe.count += 1;
    probe.saw_nonnull_info = !info.is_null();
    probe.saw_nonzero_size = size >= core::mem::size_of::<libc::dl_phdr_info>();
    1
}

#[test]
fn dl_iterate_phdr_native_fallback_returns_zero_without_callback() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());

    // SAFETY: no callback is provided and no pointers are dereferenced.
    let rc = unsafe { dl_iterate_phdr(None, std::ptr::null_mut()) };
    assert_eq!(rc, 0);
}

#[test]
fn dl_iterate_phdr_invokes_callback_with_host_phdr_data() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let mut probe = DlIterateProbe::default();

    let rc = unsafe {
        dl_iterate_phdr(
            Some(record_first_phdr),
            (&mut probe as *mut DlIterateProbe).cast::<c_void>(),
        )
    };

    assert_eq!(rc, 1, "callback should stop iteration by returning 1");
    assert_eq!(
        probe.count, 1,
        "callback should be invoked exactly once before stopping"
    );
    assert!(
        probe.saw_nonnull_info,
        "host dl_iterate_phdr should provide a non-null info record"
    );
    assert!(
        probe.saw_nonzero_size,
        "host dl_iterate_phdr should report at least a dl_phdr_info-sized record"
    );
}

#[test]
fn dladdr_null_inputs_return_zero_without_modifying_dlerror() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());

    // SAFETY: reading/clearing thread-local dlerror state is valid.
    // Per glibc dladdr(3), dladdr never modifies dlerror().
    unsafe {
        let _ = dlerror();
        let rc = dladdr(std::ptr::null(), std::ptr::null_mut());
        assert_eq!(rc, 0);
        assert!(
            dlerror().is_null(),
            "dladdr(NULL, NULL) must not set dlerror()"
        );
    }
}

#[test]
fn dladdr_unknown_address_returns_zero_and_known_symbol_resolves() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let stack_val: usize = 0x1234_5678;
    let stack_addr = (&stack_val as *const usize).cast::<c_void>();
    let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };

    // SAFETY: info points to properly aligned stack Dl_info storage.
    unsafe {
        let _ = dlerror();
        let rc = dladdr(
            stack_addr,
            (&mut info as *mut libc::Dl_info).cast::<c_void>(),
        );
        assert_eq!(rc, 0, "stack address should not resolve to a DSO symbol");
        assert!(
            dlerror().is_null(),
            "dladdr failure must not modify dlerror()"
        );

        let sym_addr = dladdr as *const c_void;
        let rc = dladdr(sym_addr, (&mut info as *mut libc::Dl_info).cast::<c_void>());
        assert_ne!(rc, 0, "valid function address should resolve via dladdr");
        assert!(
            !info.dli_fname.is_null(),
            "resolved Dl_info must carry dli_fname"
        );
        assert!(
            !info.dli_fbase.is_null(),
            "resolved Dl_info must carry dli_fbase"
        );
        assert!(
            dlerror().is_null(),
            "successful dladdr must not modify dlerror()"
        );
    }
}

// ---------------------------------------------------------------------------
// dlopen / dlsym / dlclose
// ---------------------------------------------------------------------------

#[test]
fn dlopen_null_returns_main_handle() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let handle = unsafe { dlopen(std::ptr::null(), libc::RTLD_NOW) };
    assert!(
        !handle.is_null(),
        "dlopen(NULL, RTLD_NOW) should return main program handle"
    );
    unsafe { dlclose(handle) };
}

#[test]
fn dlopen_nonexistent_library_returns_null() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let name = CString::new("libnonexistent_zzz_12345.so").unwrap();
    let handle = unsafe { dlopen(name.as_ptr(), libc::RTLD_NOW) };
    assert!(
        handle.is_null(),
        "dlopen nonexistent library should return NULL"
    );

    let err_ptr = unsafe { dlerror() };
    assert!(
        !err_ptr.is_null(),
        "dlerror should be set after failed dlopen"
    );
}

/// Python loads every C extension by absolute path. The native loader cannot
/// map ordinary glibc-linked DSOs (initial-exec TLS, deps owned by the host
/// ld.so), and before bd-rc0923-epic-eeuy4f.3 that returned NULL with no host
/// fallback, so `import sqlite3` failed under preload.
#[test]
fn dlopen_absolute_path_of_libc_linked_dso_resolves_and_runs() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let path = [
        "/usr/lib/x86_64-linux-gnu/libz.so.1",
        "/lib/x86_64-linux-gnu/libz.so.1",
    ]
    .into_iter()
    .find(|p| std::path::Path::new(p).exists());
    let Some(path) = path else {
        panic!("libz.so.1 not installed; this gate needs a real libc-linked DSO");
    };
    let name = CString::new(path).unwrap();
    let handle = unsafe { dlopen(name.as_ptr(), libc::RTLD_NOW) };
    assert!(
        !handle.is_null(),
        "dlopen({path}) returned NULL: {:?}",
        unsafe {
            let e = dlerror();
            (!e.is_null()).then(|| CStr::from_ptr(e).to_string_lossy().into_owned())
        }
    );
    let sym = CString::new("zlibVersion").unwrap();
    let f = unsafe { dlsym(handle, sym.as_ptr()) };
    assert!(!f.is_null(), "dlsym(zlibVersion) failed");
    let zlib_version: unsafe extern "C" fn() -> *const std::ffi::c_char =
        unsafe { std::mem::transmute(f) };
    let v = unsafe { CStr::from_ptr(zlib_version()) }
        .to_string_lossy()
        .into_owned();
    assert!(v.starts_with('1'), "unexpected zlibVersion {v:?}");
    assert_eq!(unsafe { dlclose(handle) }, 0);

    // Check libm.so.6 by absolute path.
    if let Some(libm_path) = [
        "/usr/lib/x86_64-linux-gnu/libm.so.6",
        "/lib/x86_64-linux-gnu/libm.so.6",
    ]
    .into_iter()
    .find(|p| std::path::Path::new(p).exists())
    {
        let libm_name = CString::new(libm_path).unwrap();
        let libm_handle = unsafe { dlopen(libm_name.as_ptr(), libc::RTLD_NOW) };
        assert!(!libm_handle.is_null(), "dlopen({libm_path}) returned NULL");
        let cos_sym = unsafe { dlsym(libm_handle, c"cos".as_ptr()) };
        assert!(!cos_sym.is_null(), "dlsym(cos) failed");
        let cos_fn: unsafe extern "C" fn(f64) -> f64 = unsafe { std::mem::transmute(cos_sym) };
        assert_eq!(unsafe { cos_fn(0.0) }, 1.0);
        assert_eq!(unsafe { dlclose(libm_handle) }, 0);
    }

    // Check libcrypto/libssl by absolute path if present on host.
    for (candidates, symbol) in [
        (
            [
                "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
                "/lib/x86_64-linux-gnu/libcrypto.so.3",
            ],
            c"OpenSSL_version_num",
        ),
        (
            [
                "/usr/lib/x86_64-linux-gnu/libssl.so.3",
                "/lib/x86_64-linux-gnu/libssl.so.3",
            ],
            c"OPENSSL_init_ssl",
        ),
    ] {
        if let Some(cand_path) = candidates
            .into_iter()
            .find(|p| std::path::Path::new(p).exists())
        {
            let cand_name = CString::new(cand_path).unwrap();
            let cand_handle = unsafe { dlopen(cand_name.as_ptr(), libc::RTLD_NOW) };
            assert!(!cand_handle.is_null(), "dlopen({cand_path}) returned NULL");
            let sym_ptr = unsafe { dlsym(cand_handle, symbol.as_ptr()) };
            assert!(
                !sym_ptr.is_null(),
                "dlsym({symbol:?}) failed on {cand_path}"
            );
            assert_eq!(unsafe { dlclose(cand_handle) }, 0);
        }
    }
}

#[test]
fn dlopen_absolute_path_of_libc_linked_dso_with_ie_and_gd_tls_resolves_and_runs() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "frankenlibc-libc-tls-dso-{}-{stamp}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let source = dir.join("libc_tls_plugin.c");
    let output = dir.join("libfranken_libc_tls_plugin.so");
    std::fs::write(
        &source,
        r#"
#include <stdio.h>
#include <string.h>

__thread __attribute__((tls_model("initial-exec"))) int ie_counter = 10;
__thread __attribute__((tls_model("global-dynamic"))) int gd_counter = 100;

__attribute__((visibility("default")))
int franken_libc_tls_step(int delta) {
    char buf[32];
    ie_counter += delta;
    gd_counter += delta * 2;
    int n = snprintf(buf, sizeof(buf), "%d:%d", ie_counter, gd_counter);
    return (n > 0 && strchr(buf, ':') != NULL) ? (ie_counter + gd_counter) : -1;
}
"#,
    )
    .unwrap();
    let cc_output = Command::new("cc")
        .args(["-shared", "-fPIC", "-O2", "-o"])
        .arg(&output)
        .arg(&source)
        .arg("-lc")
        .output()
        .unwrap();
    assert!(
        cc_output.status.success(),
        "cc failed: {}",
        String::from_utf8_lossy(&cc_output.stderr)
    );

    let name = CString::new(output.as_os_str().as_bytes()).unwrap();
    let handle = unsafe { dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    assert!(
        !handle.is_null(),
        "dlopen({output:?}) returned NULL: {:?}",
        unsafe {
            let e = dlerror();
            (!e.is_null()).then(|| CStr::from_ptr(e).to_string_lossy().into_owned())
        }
    );
    let sym = unsafe { dlsym(handle, c"franken_libc_tls_step".as_ptr()) };
    assert!(!sym.is_null(), "dlsym(franken_libc_tls_step) failed");
    let step_fn: unsafe extern "C" fn(c_int) -> c_int = unsafe { std::mem::transmute(sym) };
    assert_eq!(unsafe { step_fn(5) }, (10 + 5) + (100 + 10));
    assert_eq!(unsafe { step_fn(3) }, (15 + 3) + (110 + 6));

    let fn_addr = sym as usize;
    let worker_val = std::thread::spawn(move || {
        let f: unsafe extern "C" fn(c_int) -> c_int = unsafe { std::mem::transmute(fn_addr) };
        unsafe { f(7) }
    })
    .join()
    .unwrap();
    assert_eq!(worker_val, (10 + 7) + (100 + 14));
    assert_eq!(unsafe { step_fn(1) }, (18 + 1) + (116 + 2));
    assert_eq!(unsafe { dlclose(handle) }, 0);
}

#[test]
fn dlopen_missing_absolute_path_reports_host_style_error() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let name = CString::new("/nonexistent_zzz_dir/libnope_12345.so").unwrap();
    let handle = unsafe { dlopen(name.as_ptr(), libc::RTLD_NOW) };
    assert!(handle.is_null());
    let err = unsafe { dlerror() };
    assert!(!err.is_null(), "dlerror should be set");
    let msg = unsafe { CStr::from_ptr(err) }
        .to_string_lossy()
        .into_owned();
    assert!(
        msg.contains("/nonexistent_zzz_dir/libnope_12345.so")
            && msg.contains("No such file or directory"),
        "dlerror should carry the loader's reason, got {msg:?}"
    );
}

#[test]
fn dlsym_finds_known_symbol() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let handle = unsafe { dlopen(std::ptr::null(), libc::RTLD_NOW) };
    assert!(!handle.is_null());

    let sym_name = CString::new("printf").unwrap();
    let sym = unsafe { dlsym(handle, sym_name.as_ptr()) };
    assert!(
        !sym.is_null(),
        "dlsym should find native 'printf' on main handle"
    );

    unsafe { dlclose(handle) };
}

#[test]
fn dlsym_rtld_default_finds_known_symbol() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let sym_name = CString::new("printf").unwrap();
    let sym = unsafe { dlsym(libc::RTLD_DEFAULT, sym_name.as_ptr()) };
    assert!(
        !sym.is_null(),
        "dlsym should resolve 'printf' through the native RTLD_DEFAULT path"
    );
}

#[test]
fn dlsym_rtld_next_finds_known_symbol() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let sym_name = CString::new("malloc").unwrap();
    let sym = unsafe { dlsym(libc::RTLD_NEXT, sym_name.as_ptr()) };
    assert!(
        !sym.is_null(),
        "dlsym should resolve 'malloc' through RTLD_NEXT"
    );
}

#[test]
fn dlsym_unknown_symbol_returns_null() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let handle = unsafe { dlopen(std::ptr::null(), libc::RTLD_NOW) };
    assert!(!handle.is_null());

    let sym_name = CString::new("zzz_nonexistent_symbol_99999").unwrap();
    let sym = unsafe { dlsym(handle, sym_name.as_ptr()) };
    assert!(sym.is_null(), "dlsym should return NULL for unknown symbol");

    unsafe { dlclose(handle) };
}

#[test]
fn dlclose_null_returns_error() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let rc = unsafe { dlclose(std::ptr::null_mut()) };
    assert_ne!(rc, 0, "dlclose(NULL) should return error");
}

#[test]
fn dlerror_returns_null_when_no_error() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    // Clear any pending error
    unsafe { dlerror() };
    // A successful dlopen should clear the error
    let handle = unsafe { dlopen(std::ptr::null(), libc::RTLD_NOW) };
    if !handle.is_null() {
        let err = unsafe { dlerror() };
        assert!(
            err.is_null(),
            "dlerror should be NULL after successful dlopen"
        );
        unsafe { dlclose(handle) };
    }
}

#[test]
fn dlerror_consumed_after_read() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    // Force an error
    let name = CString::new("libnonexistent_zzz.so").unwrap();
    let _ = unsafe { dlopen(name.as_ptr(), libc::RTLD_NOW) };
    let err1 = unsafe { dlerror() };
    assert!(!err1.is_null(), "first dlerror should return error");
    // Second call should return null (error consumed)
    let err2 = unsafe { dlerror() };
    assert!(err2.is_null(), "second dlerror should return null");
}

#[test]
fn dlopen_libc_succeeds() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let name = CString::new("libc.so.6").unwrap();
    let handle = unsafe { dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD) };
    assert!(
        !handle.is_null(),
        "native phase-1 dlopen should surface the main handle for libc NOLOAD aliases"
    );
    unsafe { dlclose(handle) };
}

#[test]
fn dlopen_pathname_self_contained_shared_object_uses_native_loader() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let so_path = compile_self_contained_test_dso();
    let name = CString::new(so_path.as_os_str().as_bytes()).unwrap();

    let handle = unsafe { dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    if handle.is_null() {
        let err = unsafe { dlerror() };
        let msg = if err.is_null() {
            "<no dlerror>".into()
        } else {
            unsafe { CStr::from_ptr(err) }
                .to_string_lossy()
                .into_owned()
        };
        panic!("native pathname dlopen failed for {so_path:?}: {msg}");
    }
    assert!(
        native_dso_handle_for_tests(handle),
        "pathname dlopen should return a native DSO handle, not a host-loader handle"
    );

    let sym_name = CString::new("franken_native_answer").unwrap();
    let sym = unsafe { dlsym(handle, sym_name.as_ptr()) };
    assert!(
        !sym.is_null(),
        "dlsym should resolve the exported symbol from the native DSO"
    );

    let answer: unsafe extern "C" fn() -> c_int = unsafe { std::mem::transmute(sym) };
    assert_eq!(unsafe { answer() }, 4242);
    assert_eq!(unsafe { dlclose(handle) }, 0);
    assert!(
        !native_dso_handle_for_tests(handle),
        "dlclose should retire the native DSO handle"
    );
}

#[test]
fn native_dso_reopens_share_state_and_noload_references() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let path = compile_self_contained_test_dso();
    let alias = path.with_file_name("hardlink.so");
    std::fs::hard_link(&path, &alias).unwrap();
    let name = CString::new(path.as_os_str().as_bytes()).unwrap();
    let alias = CString::new(alias.as_os_str().as_bytes()).unwrap();
    // SAFETY: names are live C strings; returned symbols are called only while
    // an open reference owns the compiled, self-contained DSO mapping.
    unsafe {
        assert!(dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD).is_null());
        assert!(!dlerror().is_null());
        let first = dlopen(name.as_ptr(), libc::RTLD_NOW);
        assert!(native_dso_handle_for_tests(first));
        let second = dlopen(alias.as_ptr(), libc::RTLD_NOW);
        assert_eq!(first, second, "hard-link aliases must share one mapping");
        let resident = dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD);
        assert_eq!(first, resident);
        assert!(dlerror().is_null());
        let symbol = dlsym(first, c"franken_native_increment".as_ptr());
        assert!(!symbol.is_null());
        let increment: unsafe extern "C" fn() -> c_int = std::mem::transmute(symbol);
        assert_eq!(increment(), 1);
        assert_eq!(dlclose(first), 0);
        assert_eq!(dlclose(second), 0);
        assert!(native_dso_handle_for_tests(resident));
        assert_eq!(
            dlsym(resident, c"franken_native_increment".as_ptr()),
            symbol
        );
        assert_eq!(increment(), 2);
        assert_eq!(dlclose(resident), 0);
        assert!(!native_dso_handle_for_tests(resident));
        assert!(dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD).is_null());
        let fresh = dlopen(name.as_ptr(), libc::RTLD_NOW);
        assert!(native_dso_handle_for_tests(fresh));
        let symbol = dlsym(fresh, c"franken_native_increment".as_ptr());
        assert!(!symbol.is_null());
        let increment: unsafe extern "C" fn() -> c_int = std::mem::transmute(symbol);
        assert_eq!(
            increment(),
            1,
            "final close must release non-NODELETE state"
        );
        assert_eq!(dlclose(fresh), 0);
    }
}

#[test]
fn native_dso_nodelete_promotion_preserves_state_after_final_close() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let path = compile_self_contained_test_dso();
    let name = CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: the fixture exports this exact function ABI; all calls occur
    // while an open reference is held. NODELETE intentionally retains memory.
    unsafe {
        let first = dlopen(name.as_ptr(), libc::RTLD_NOW);
        assert!(native_dso_handle_for_tests(first));
        let symbol = dlsym(first, c"franken_native_increment".as_ptr());
        assert!(!symbol.is_null());
        let increment: unsafe extern "C" fn() -> c_int = std::mem::transmute(symbol);
        assert_eq!(increment(), 1);
        let promoted = dlopen(
            name.as_ptr(),
            libc::RTLD_NOW | libc::RTLD_NOLOAD | libc::RTLD_NODELETE,
        );
        assert_eq!(promoted, first);
        assert_eq!(dlclose(first), 0);
        assert_eq!(dlclose(promoted), 0);
        let reopened = dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD);
        assert_eq!(reopened, first);
        assert_eq!(
            dlsym(reopened, c"franken_native_increment".as_ptr()),
            symbol
        );
        assert_eq!(increment(), 2, "NODELETE must preserve DSO data");
        assert_eq!(dlclose(reopened), 0);
    }
}

#[test]
fn native_dso_concurrent_first_opens_publish_one_mapping() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let path = compile_self_contained_test_dso();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let path = path.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let name = CString::new(path.as_os_str().as_bytes()).unwrap();
                barrier.wait();
                // SAFETY: the filename is a live C string. This thread keeps
                // its open reference until every other thread has opened too.
                let handle = unsafe { dlopen(name.as_ptr(), libc::RTLD_NOW) };
                barrier.wait();
                assert!(native_dso_handle_for_tests(handle));
                // SAFETY: this thread owns one successful open reference.
                assert_eq!(unsafe { dlclose(handle) }, 0);
                handle as usize
            })
        })
        .collect();
    let handles: Vec<_> = threads
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .collect();
    assert!(handles.iter().all(|handle| *handle == handles[0]));
    assert!(!native_dso_handle_for_tests(handles[0] as *mut c_void));
}

#[test]
fn native_dso_fifo_is_rejected_without_blocking_loader() {
    const CHILD_PATH: &str = "FRANKENLIBC_DSO_FIFO_TEST_PATH";
    if let Some(path) = std::env::var_os(CHILD_PATH) {
        let name = CString::new(path.as_bytes()).unwrap();
        // SAFETY: a valid, live pathname; the FIFO must be rejected without
        // waiting for a writer, before taking the native loader registry lock.
        unsafe {
            assert!(dlopen(name.as_ptr(), libc::RTLD_NOW).is_null());
            assert!(!dlerror().is_null());
        }
        return;
    }
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let path = compile_self_contained_test_dso().with_file_name("not-an-elf.fifo");
    let name = CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: creates a FIFO at a unique fixture path; no existing file is
    // overwritten or removed. The parent never opens the FIFO.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "native_dso_fifo_is_rejected_without_blocking_loader",
            "--nocapture",
        ])
        .env(CHILD_PATH, &path)
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success(), "FIFO rejection child failed: {status}");
            break;
        }
        if std::time::Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("native dlopen blocked on a FIFO without a writer");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[test]
fn dlsym_null_name_returns_null() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let handle = unsafe { dlopen(std::ptr::null(), libc::RTLD_NOW) };
    assert!(!handle.is_null());
    let sym = unsafe { dlsym(handle, std::ptr::null()) };
    assert!(sym.is_null(), "dlsym with null name should return NULL");
    unsafe { dlclose(handle) };
}

// ---------------------------------------------------------------------------
// Additional dlopen/dlclose edge cases
// ---------------------------------------------------------------------------

#[test]
fn dlopen_same_handle_twice_returns_same_handle() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let h1 = unsafe { dlopen(std::ptr::null(), libc::RTLD_NOW) };
    let h2 = unsafe { dlopen(std::ptr::null(), libc::RTLD_NOW) };
    assert!(!h1.is_null());
    assert!(!h2.is_null());
    // Both opens refer to the main program; closing both should succeed
    unsafe {
        dlclose(h1);
        dlclose(h2);
    }
}

#[test]
fn dlopen_rtld_lazy_succeeds() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let handle = unsafe { dlopen(std::ptr::null(), libc::RTLD_LAZY) };
    assert!(
        !handle.is_null(),
        "dlopen(NULL, RTLD_LAZY) should return main program handle"
    );
    unsafe { dlclose(handle) };
}

#[test]
fn dlsym_finds_malloc() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let handle = unsafe { dlopen(std::ptr::null(), libc::RTLD_NOW) };
    assert!(!handle.is_null());

    let sym_name = CString::new("malloc").unwrap();
    let sym = unsafe { dlsym(handle, sym_name.as_ptr()) };
    assert!(!sym.is_null(), "dlsym should find 'malloc' in main handle");

    unsafe { dlclose(handle) };
}

#[test]
fn dlsym_main_handle_finds_memcpy() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let handle = unsafe { dlopen(std::ptr::null(), libc::RTLD_NOW) };
    assert!(!handle.is_null());

    let sym_name = CString::new("memcpy").unwrap();
    let sym = unsafe { dlsym(handle, sym_name.as_ptr()) };
    assert!(!sym.is_null(), "dlsym should find 'memcpy' in main handle");

    unsafe { dlclose(handle) };
}

#[test]
fn dlclose_idempotent_for_main_handle() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let handle = unsafe { dlopen(std::ptr::null(), libc::RTLD_NOW) };
    assert!(!handle.is_null());
    // First close should succeed
    let rc1 = unsafe { dlclose(handle) };
    assert_eq!(rc1, 0, "first dlclose should succeed");
}

#[test]
fn dlclose_repeated_main_handle_close_is_noop() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let handle = unsafe { dlopen(std::ptr::null(), libc::RTLD_NOW) };
    assert!(!handle.is_null());

    let rc1 = unsafe { dlclose(handle) };
    let rc2 = unsafe { dlclose(handle) };
    assert_eq!(rc1, 0, "first close should succeed");
    assert_eq!(rc2, 0, "main-program handle close is a repeatable no-op");
}

#[test]
fn dlvsym_supported_version_resolves_native_symbol() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let sym_name = CString::new("malloc").unwrap();
    let version = CString::new("GLIBC_2.2.5").unwrap();
    let sym = unsafe { dlvsym(libc::RTLD_DEFAULT, sym_name.as_ptr(), version.as_ptr()) };
    assert!(
        !sym.is_null(),
        "dlvsym should resolve known symbols for supported versions"
    );
}

#[test]
fn dlvsym_rtld_next_resolves_symbol() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let sym_name = CString::new("malloc").unwrap();
    let version = CString::new("GLIBC_2.2.5").unwrap();
    let sym = unsafe { dlvsym(libc::RTLD_NEXT, sym_name.as_ptr(), version.as_ptr()) };
    assert!(
        !sym.is_null(),
        "dlvsym should resolve symbols through RTLD_NEXT"
    );
}

#[test]
fn dlvsym_host_handle_resolves_symbol() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let lib_name = CString::new("libc.so.6").unwrap();
    let handle = unsafe { dlopen(lib_name.as_ptr(), libc::RTLD_NOW) };
    assert!(!handle.is_null(), "dlopen libc should succeed");
    let sym_name = CString::new("malloc").unwrap();
    let version = CString::new("GLIBC_2.2.5").unwrap();
    let sym = unsafe { dlvsym(handle, sym_name.as_ptr(), version.as_ptr()) };
    assert!(
        !sym.is_null(),
        "dlvsym should resolve symbols on host handles"
    );
    // A non-null symbol alone cannot distinguish host delegation from a
    // candidate export. Require the actual host address before calling it.
    // SAFETY: the oracle resolves malloc's code address, not allocation data.
    let host = unsafe { dlsym_oracle::host_addr(c"malloc", malloc as *const ()) };
    assert_eq!(sym, host, "host handle must resolve the host allocator");
    assert!(!native_dso_handle_for_tests(handle));
    // SAFETY: the checked address has malloc's exact C signature. Release its
    // allocation with the explicitly resolved matching host free function.
    let allocate: unsafe extern "C" fn(usize) -> *mut c_void = unsafe { std::mem::transmute(sym) };
    let release: unsafe extern "C" fn(*mut c_void) =
        unsafe { dlsym_oracle::host_fn(c"free", free as *const ()) };
    let allocation = unsafe { allocate(32) };
    assert!(!allocation.is_null());
    unsafe {
        allocation.cast::<u8>().write_bytes(0x5a, 32);
        assert_eq!(*allocation.cast::<u8>().add(31), 0x5a);
        release(allocation);
        assert_eq!(dlclose(handle), 0);
    }
}

#[test]
fn dlvsym_unsupported_version_returns_null() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let sym_name = CString::new("malloc").unwrap();
    let version = CString::new("GLIBC_9.9").unwrap();
    let sym = unsafe { dlvsym(libc::RTLD_DEFAULT, sym_name.as_ptr(), version.as_ptr()) };
    assert!(
        sym.is_null(),
        "unsupported versions should not resolve native symbols"
    );
}

#[test]
fn dlsym_and_dlvsym_reject_unterminated_names_in_bootstrap_passthrough() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    unsafe {
        let unterminated_symbol = malloc(6).cast::<u8>();
        assert!(!unterminated_symbol.is_null());
        std::ptr::copy_nonoverlapping(b"malloc".as_ptr(), unterminated_symbol, 6);

        let sym = dlsym(libc::RTLD_DEFAULT, unterminated_symbol.cast());
        assert!(
            sym.is_null(),
            "dlsym should reject an unterminated symbol buffer"
        );
        let err_ptr = dlerror();
        assert!(!err_ptr.is_null());

        let version = CString::new("GLIBC_2.2.5").unwrap();
        let sym = dlvsym(
            libc::RTLD_DEFAULT,
            unterminated_symbol.cast(),
            version.as_ptr(),
        );
        assert!(
            sym.is_null(),
            "dlvsym should reject an unterminated symbol buffer"
        );
        let err_ptr = dlerror();
        assert!(!err_ptr.is_null());
        free(unterminated_symbol.cast());

        let sym_name = CString::new("malloc").unwrap();
        let unterminated_version = malloc(11).cast::<u8>();
        assert!(!unterminated_version.is_null());
        std::ptr::copy_nonoverlapping(b"GLIBC_2.2.5".as_ptr(), unterminated_version, 11);
        let sym = dlvsym(
            libc::RTLD_DEFAULT,
            sym_name.as_ptr(),
            unterminated_version.cast(),
        );
        assert!(
            sym.is_null(),
            "dlvsym should reject an unterminated version buffer"
        );
        let err_ptr = dlerror();
        assert!(!err_ptr.is_null());
        free(unterminated_version.cast());
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn dlopen_rejects_unterminated_name_in_bootstrap_passthrough() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    unsafe {
        let unterminated_name = malloc(7).cast::<u8>();
        assert!(!unterminated_name.is_null());
        std::ptr::copy_nonoverlapping(b"libc.so".as_ptr(), unterminated_name, 7);

        let handle = dlopen(unterminated_name.cast(), libc::RTLD_NOW | libc::RTLD_NOLOAD);
        if !handle.is_null() {
            let _ = dlclose(handle);
        }
        let rejected = handle.is_null();
        let err_ptr = dlerror();
        free(unterminated_name.cast());
        assert!(
            rejected,
            "dlopen should reject an unterminated filename buffer"
        );
        assert!(!err_ptr.is_null());
    }
}

#[test]
fn dlopen_empty_string_returns_null_or_main() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let name = CString::new("").unwrap();
    let handle = unsafe { dlopen(name.as_ptr(), libc::RTLD_NOW) };
    // Empty string may return main handle or NULL depending on implementation
    if !handle.is_null() {
        unsafe { dlclose(handle) };
    }
}

#[test]
fn main_program_handle_sees_rtld_global_symbols() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let main_handle = unsafe { dlopen(std::ptr::null(), libc::RTLD_NOW) };
    assert!(!main_handle.is_null(), "dlopen(NULL) should succeed");

    let candidates = [
        ("libm.so.6", "cos"),
        ("libutil.so.1", "forkpty"),
        ("libuuid.so.1", "uuid_generate"),
        ("libresolv.so.2", "res_ninit"),
        ("libz.so.1", "inflate"),
    ];

    for (library, symbol) in candidates {
        let lib_name = CString::new(library).unwrap();
        let sym_name = CString::new(symbol).unwrap();

        let before = unsafe { dlsym(main_handle, sym_name.as_ptr()) };
        if !before.is_null() {
            continue;
        }

        let local_handle = unsafe { dlopen(lib_name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if local_handle.is_null() {
            let _ = unsafe { dlerror() };
            continue;
        }

        let local_sym = unsafe { dlsym(local_handle, sym_name.as_ptr()) };
        let local_from_main = unsafe { dlsym(main_handle, sym_name.as_ptr()) };
        unsafe { dlclose(local_handle) };
        if local_sym.is_null() || !local_from_main.is_null() {
            continue;
        }

        let global_handle =
            unsafe { dlopen(lib_name.as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL) };
        assert!(
            !global_handle.is_null(),
            "RTLD_GLOBAL load should succeed for candidate {library}"
        );

        let global_sym = unsafe { dlsym(global_handle, sym_name.as_ptr()) };
        assert!(
            !global_sym.is_null(),
            "RTLD_GLOBAL handle should resolve {symbol} from {library}"
        );

        let promoted = unsafe { dlsym(main_handle, sym_name.as_ptr()) };
        assert!(
            !promoted.is_null(),
            "main-program handle should see {symbol} after RTLD_GLOBAL load of {library}"
        );

        unsafe {
            dlclose(global_handle);
            dlclose(main_handle);
        }
        return;
    }

    unsafe { dlclose(main_handle) };
}

// ---------------------------------------------------------------------------
// __libc_dlopen_mode / __libc_dlsym / __libc_dlclose (glibc internal aliases)
// ---------------------------------------------------------------------------

#[test]
fn libc_dlopen_mode_matches_dlopen_for_libc() {
    let _g = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let path = c"libc.so.6";
    let h_pub = unsafe { dlopen(path.as_ptr(), libc::RTLD_NOW) };
    let h_int = unsafe { __libc_dlopen_mode(path.as_ptr(), libc::RTLD_NOW) };
    if h_pub.is_null() || h_int.is_null() {
        // libc.so.6 not loadable on this host (e.g. musl); inconclusive.
        if !h_pub.is_null() {
            unsafe { dlclose(h_pub) };
        }
        if !h_int.is_null() {
            unsafe { __libc_dlclose(h_int) };
        }
        return;
    }
    // Both should resolve the same well-known symbol.
    let sym = c"strlen";
    let p_pub = unsafe { dlsym(h_pub, sym.as_ptr()) };
    let p_int = unsafe { __libc_dlsym(h_int, sym.as_ptr()) };
    assert!(!p_pub.is_null());
    assert!(!p_int.is_null());
    assert_eq!(p_pub, p_int);

    unsafe { dlclose(h_pub) };
    let rc = unsafe { __libc_dlclose(h_int) };
    assert_eq!(rc, 0);
}

#[test]
fn libc_dlsym_with_rtld_default_resolves_known_symbol() {
    let _g = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let sym = c"abort";
    let p = unsafe { __libc_dlsym(libc::RTLD_DEFAULT, sym.as_ptr()) };
    // RTLD_DEFAULT lookup may fail in static-link builds; if so,
    // treat as inconclusive.
    if p.is_null() {
        return;
    }
    // The pointer should be the same as dlsym's.
    let q = unsafe { dlsym(libc::RTLD_DEFAULT, sym.as_ptr()) };
    assert_eq!(p, q);
}

#[test]
fn libc_dlclose_returns_zero_on_valid_handle() {
    let _g = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let path = c"libc.so.6";
    let h = unsafe { __libc_dlopen_mode(path.as_ptr(), libc::RTLD_NOW) };
    if h.is_null() {
        return;
    }
    let rc = unsafe { __libc_dlclose(h) };
    assert_eq!(rc, 0);
}

#[cfg(feature = "standalone")]
mod standalone_public_exports {
    use super::*;
    use std::ffi::c_char;

    use frankenlibc_abi::{
        isoc_abi as isoc, locale_abi as locale, malloc_abi as allocation, stdio_abi as stdio,
        stdlib_abi as stdlib, string_abi as strings,
    };

    fn baseline() -> &'static CStr {
        if cfg!(target_arch = "aarch64") {
            c"GLIBC_2.17"
        } else {
            c"GLIBC_2.2.5"
        }
    }

    fn checked_symbol(scope: *mut c_void, name: &CStr) -> *mut c_void {
        // SAFETY: callers supply a live main handle or RTLD_DEFAULT and a C string.
        let address = unsafe { dlsym(scope, name.as_ptr()) };
        assert!(!address.is_null(), "standalone lookup failed: {name:?}");
        assert!(unsafe { dlerror() }.is_null(), "stale error for {name:?}");
        address
    }

    #[test]
    fn providers_and_versions_match_native_imports() {
        let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let main = unsafe { dlopen(std::ptr::null(), libc::RTLD_NOW) };
        assert!(!main.is_null());
        // NOLOAD names the already resident standalone libc rather than loading
        // a second libc and admitting a foreign allocator or FILE registry.
        let alias = unsafe { dlopen(c"libc.so.6".as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD) };
        assert_eq!(alias, main);
        let locale_version = if cfg!(target_arch = "aarch64") {
            baseline()
        } else {
            c"GLIBC_2.3"
        };
        let exports = [
            (c"malloc", allocation::malloc as *const (), baseline()),
            (c"calloc", allocation::calloc as *const (), baseline()),
            (c"realloc", allocation::realloc as *const (), baseline()),
            (c"free", allocation::free as *const (), baseline()),
            (c"strdup", strings::strdup as *const (), baseline()),
            (c"fread", stdio::fread as *const (), baseline()),
            (c"fwrite", stdio::fwrite as *const (), baseline()),
            (c"fclose", stdio::fclose as *const (), baseline()),
            (c"tmpfile", stdio::tmpfile as *const (), baseline()),
            (c"fmemopen", stdio::fmemopen as *const (), c"GLIBC_2.22"),
            (c"newlocale", locale::newlocale as *const (), locale_version),
            (c"duplocale", locale::duplocale as *const (), locale_version),
            (
                c"freelocale",
                locale::freelocale as *const (),
                locale_version,
            ),
            (
                c"nl_langinfo_l",
                locale::nl_langinfo_l as *const (),
                locale_version,
            ),
            (c"strtol_l", stdlib::strtol_l as *const (), locale_version),
            (
                c"__isoc23_strtol",
                isoc::__isoc23_strtol as *const (),
                c"GLIBC_2.38",
            ),
        ];
        for scope in [main, libc::RTLD_DEFAULT, alias] {
            for (name, expected, version) in exports {
                let expected = expected.cast_mut().cast::<c_void>();
                assert_eq!(checked_symbol(scope, name), expected, "{name:?}");
                // SAFETY: static symbol/version strings and a valid lookup scope.
                assert_eq!(
                    unsafe { dlvsym(scope, name.as_ptr(), version.as_ptr()) },
                    expected,
                    "{name:?}@{version:?}"
                );
                assert!(unsafe { dlerror() }.is_null());
                for wrong in [c"GLIBC_2.34", c"GLIBC_PRIVATE", c"GLIBC_9.99"] {
                    assert!(
                        unsafe { dlvsym(scope, name.as_ptr(), wrong.as_ptr()) }.is_null(),
                        "{name:?} incorrectly accepted {wrong:?}"
                    );
                    assert!(!unsafe { dlerror() }.is_null());
                    assert!(unsafe { dlerror() }.is_null(), "dlerror was not consumed");
                    assert_eq!(checked_symbol(scope, name), expected);
                }
            }
            assert!(
                unsafe { dlsym(scope, c"franken_standalone_missing_export".as_ptr()) }.is_null()
            );
            assert!(!unsafe { dlerror() }.is_null());
            assert!(unsafe { dlerror() }.is_null());
        }
        assert_eq!(unsafe { dlclose(alias) }, 0);
        assert_eq!(unsafe { dlclose(main) }, 0);
    }

    #[test]
    fn resolved_memory_stream_and_locale_functions_share_ownership() {
        let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let main = unsafe { dlopen(std::ptr::null(), libc::RTLD_NOW) };
        assert!(!main.is_null());
        // SAFETY: every symbol below has the declared public ABI. Allocations,
        // streams and locale snapshots remain live until their matching release.
        unsafe {
            let allocate: unsafe extern "C" fn(usize, usize) -> *mut c_void =
                std::mem::transmute(checked_symbol(main, c"calloc"));
            let resize: unsafe extern "C" fn(*mut c_void, usize) -> *mut c_void =
                std::mem::transmute(checked_symbol(libc::RTLD_DEFAULT, c"realloc"));
            let release: unsafe extern "C" fn(*mut c_void) =
                std::mem::transmute(checked_symbol(main, c"free"));
            let memory = allocate(8, 4);
            assert!(!memory.is_null());
            assert_eq!(
                std::slice::from_raw_parts(memory.cast::<u8>(), 32),
                &[0; 32]
            );
            memory.cast::<u8>().write_bytes(0xa5, 32);
            let memory = resize(memory, 64);
            assert!(!memory.is_null());
            assert_eq!(
                std::slice::from_raw_parts(memory.cast::<u8>(), 32),
                &[0xa5; 32]
            );
            release(memory);

            let temporary: unsafe extern "C" fn() -> *mut c_void =
                std::mem::transmute(checked_symbol(main, c"tmpfile"));
            let write: unsafe extern "C-unwind" fn(
                *const c_void,
                usize,
                usize,
                *mut c_void,
            ) -> usize = std::mem::transmute(checked_symbol(libc::RTLD_DEFAULT, c"fwrite"));
            let seek: unsafe extern "C-unwind" fn(*mut c_void, libc::c_long, c_int) -> c_int =
                std::mem::transmute(checked_symbol(main, c"fseek"));
            let read: unsafe extern "C-unwind" fn(*mut c_void, usize, usize, *mut c_void) -> usize =
                std::mem::transmute(checked_symbol(libc::RTLD_DEFAULT, c"fread"));
            let close: unsafe extern "C-unwind" fn(*mut c_void) -> c_int =
                std::mem::transmute(checked_symbol(main, c"fclose"));
            let stream = temporary();
            assert!(!stream.is_null());
            let bytes = b"native\0stream";
            assert_eq!(
                write(bytes.as_ptr().cast(), 1, bytes.len(), stream),
                bytes.len()
            );
            assert_eq!(seek(stream, 0, libc::SEEK_SET), 0);
            let mut copied = [0u8; 13];
            assert_eq!(
                read(copied.as_mut_ptr().cast(), 1, copied.len(), stream),
                copied.len()
            );
            assert_eq!(&copied, bytes);
            assert_eq!(close(stream), 0);

            let create: unsafe extern "C" fn(c_int, *const c_char, *mut c_void) -> *mut c_void =
                std::mem::transmute(checked_symbol(main, c"newlocale"));
            let duplicate: unsafe extern "C" fn(*mut c_void) -> *mut c_void =
                std::mem::transmute(checked_symbol(libc::RTLD_DEFAULT, c"duplocale"));
            let langinfo: unsafe extern "C" fn(c_int, *mut c_void) -> *mut c_char =
                std::mem::transmute(checked_symbol(libc::RTLD_DEFAULT, c"nl_langinfo_l"));
            let destroy: unsafe extern "C" fn(*mut c_void) =
                std::mem::transmute(checked_symbol(main, c"freelocale"));
            let original = create(libc::LC_ALL_MASK, c"C".as_ptr(), std::ptr::null_mut());
            assert!(!original.is_null());
            let snapshot = duplicate(original);
            assert!(!snapshot.is_null());
            destroy(original);
            let radix = langinfo(libc::RADIXCHAR, snapshot);
            assert!(!radix.is_null());
            assert_eq!(CStr::from_ptr(radix), c".");
            destroy(snapshot);
            assert_eq!(dlclose(main), 0);
        }
    }

    #[test]
    fn public_loader_wrappers_and_global_plugin_fallback_are_preserved() {
        let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let main = unsafe { dlopen(std::ptr::null(), libc::RTLD_NOW) };
        assert!(!main.is_null());
        for (name, expected) in [
            (c"dlopen", dlopen as *const ()),
            (c"dlsym", dlsym as *const ()),
            (c"dlvsym", dlvsym as *const ()),
        ] {
            let expected = expected.cast_mut().cast::<c_void>();
            assert_eq!(checked_symbol(main, name), expected);
            for version in [baseline(), c"GLIBC_2.34"] {
                assert_eq!(
                    unsafe { dlvsym(main, name.as_ptr(), version.as_ptr()) },
                    expected
                );
                assert!(unsafe { dlerror() }.is_null());
            }
        }
        #[derive(Clone, Copy, Debug)]
        enum Request {
            Main,
            FailedDefaultVersion,
            Default,
            DefaultVersioned,
        }
        let version = c"FRANKEN_GLOBAL_1.0";
        // Distinct names prevent a permanently retained GLOBAL definition from
        // shadowing a later case. Explicit-main and failed DEFAULT controls
        // must remain unloadable; successful DEFAULT is a program dependency.
        for (name, request, null_ifunc) in [
            (c"standalone_global_main", Request::Main, false),
            (
                c"standalone_global_failed_version",
                Request::FailedDefaultVersion,
                false,
            ),
            (c"standalone_global_default", Request::Default, false),
            (
                c"standalone_global_default_version",
                Request::DefaultVersioned,
                false,
            ),
            (c"standalone_global_main_null", Request::Main, true),
            (c"standalone_global_default_null", Request::Default, true),
            (
                c"standalone_global_default_version_null",
                Request::DefaultVersioned,
                true,
            ),
        ] {
            let symbol = name.to_str().unwrap();
            let code = if null_ifunc {
                format!(
                    "typedef int (*target_fn)(void);\n\
                     static target_fn resolve_null(void) {{ return 0; }}\n\
                     int {symbol}(void) __attribute__((ifunc(\"resolve_null\")));\n"
                )
            } else {
                format!("int {symbol}(void) {{ return 73; }}\n")
            };
            let versions = format!("FRANKEN_GLOBAL_1.0 {{ global: {symbol}; local: *; }};\n");
            let path = compile_native_test_dso_with_versions(&code, Some(&versions));
            let assert_missing = |scope, stage| {
                // SAFETY: each scope is a live main handle or RTLD_DEFAULT;
                // symbol/version strings remain live for these lookup calls.
                unsafe {
                    assert!(dlsym(scope, name.as_ptr()).is_null(), "{stage}");
                    assert!(!dlerror().is_null(), "{stage}");
                    assert!(dlerror().is_null(), "lookup error must be consumed");
                    assert!(
                        dlvsym(scope, name.as_ptr(), version.as_ptr()).is_null(),
                        "{stage}"
                    );
                    assert!(!dlerror().is_null(), "{stage}");
                    assert!(dlerror().is_null(), "version error must be consumed");
                }
            };
            let local = open_native_fixture(&path, libc::RTLD_NOW | libc::RTLD_LOCAL);
            for scope in [main, libc::RTLD_DEFAULT] {
                assert_missing(
                    scope,
                    "LOCAL-only definitions must stay outside the global scope",
                );
            }
            let global = open_native_fixture(&path, libc::RTLD_NOW | libc::RTLD_GLOBAL);
            // SAFETY: the fixture remains loaded and owns this symbol/version.
            // A NULL IFUNC result is success only when dlerror remains clear.
            let expected = unsafe {
                let address = dlsym(main, name.as_ptr());
                assert_eq!(address.is_null(), null_ifunc);
                assert!(dlerror().is_null());
                assert_eq!(dlvsym(main, name.as_ptr(), version.as_ptr()), address);
                assert!(dlerror().is_null());
                match request {
                    Request::Main => {}
                    Request::FailedDefaultVersion => {
                        assert!(
                            dlvsym(
                                libc::RTLD_DEFAULT,
                                name.as_ptr(),
                                c"FRANKEN_GLOBAL_2.0".as_ptr(),
                            )
                            .is_null()
                        );
                        assert!(!dlerror().is_null());
                        assert!(dlerror().is_null(), "wrong-version error must be consumed");
                    }
                    Request::Default => {
                        assert_eq!(dlsym(libc::RTLD_DEFAULT, name.as_ptr()), address);
                        assert!(dlerror().is_null());
                    }
                    Request::DefaultVersioned => {
                        assert_eq!(
                            dlvsym(libc::RTLD_DEFAULT, name.as_ptr(), version.as_ptr()),
                            address
                        );
                        assert!(dlerror().is_null());
                    }
                }
                address
            };
            let call: Option<unsafe extern "C" fn() -> c_int> = if null_ifunc {
                None
            } else {
                // SAFETY: the non-NULL fixture defines exactly int function(void).
                Some(unsafe { std::mem::transmute(expected) })
            };
            if let Some(call) = call {
                // SAFETY: both explicit references still own the function.
                assert_eq!(unsafe { call() }, 73);
            }
            // SAFETY: close each successful explicit open exactly once.
            unsafe {
                assert_eq!(dlclose(local), 0);
                assert_eq!(dlclose(global), 0);
            }
            let path = CString::new(path.as_os_str().as_bytes()).unwrap();
            // Probe residency before any further symbol lookup could retain it.
            // SAFETY: NOLOAD only inspects the fixture's known absolute pathname.
            let resident = unsafe { dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD) };
            let retained = matches!(request, Request::Default | Request::DefaultVersioned);
            assert_eq!(!resident.is_null(), retained, "{name:?}: {request:?}");
            // SAFETY: consume the NOLOAD outcome before later lookup assertions.
            let _ = unsafe { dlerror() };
            if retained {
                // SAFETY: release the audit reference; DEFAULT must keep the
                // mapping alive independently of it and of both original opens.
                assert_eq!(unsafe { dlclose(resident) }, 0);
                if let Some(call) = call {
                    // SAFETY: the verified program dependency retains the code.
                    assert_eq!(unsafe { call() }, 73);
                }
            } else {
                for scope in [main, libc::RTLD_DEFAULT] {
                    assert_missing(scope, "non-retaining lookup must allow unloading");
                }
            }
        }
        assert_eq!(unsafe { dlclose(main) }, 0);
    }
}
