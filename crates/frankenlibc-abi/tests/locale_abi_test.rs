#![cfg(target_os = "linux")]

//! Integration tests for `<locale.h>` ABI entrypoints.
//!
//! Covers: setlocale, localeconv, nl_langinfo, gettext/dgettext/ngettext,
//! textdomain, bindtextdomain, newlocale, uselocale, freelocale, duplocale,
//! nl_langinfo_l, catopen/catgets/catclose.

use std::ffi::{CStr, CString, c_char, c_void};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use frankenlibc_abi::glibc_internal_abi::__ctype_get_mb_cur_max;
use frankenlibc_abi::locale_abi::{
    bindtextdomain, catclose, catgets, catopen, dgettext, duplocale, freelocale, gettext,
    locale_reset_catalog_state_for_tests, locale_reset_gettext_state_for_tests, localeconv,
    newlocale, ngettext, nl_langinfo, nl_langinfo_l, setlocale, textdomain, uselocale,
};
use frankenlibc_abi::wchar_abi::wctomb;

/// Acquire both poison-tolerantly, so a failing assertion reports as one failure instead of
/// poisoning the guard and taking every later test with it (bd-9ri7g1).
static GETTEXT_STATE_GUARD: Mutex<()> = Mutex::new(());
static CATALOG_STATE_GUARD: Mutex<()> = Mutex::new(());
static LOCALE_STATE_GUARD: Mutex<()> = Mutex::new(());

/// Serialises the arms that MUTATE the process locale and puts the startup
/// locale back afterwards, on the panic path too.
///
/// Without this the file is order-dependent in a way that is easy to miss:
/// `setlocale` is process-global, libtest runs these arms in one process, and
/// the two arms that read the STARTUP locale (`setlocale_query_returns_c`,
/// `nl_langinfo_codeset`) see whatever the last mutating arm left behind. That
/// is not hypothetical — adding a single `setlocale(LC_ALL,"C.UTF-8")` to the
/// UTF-8 codec-output arm turned both of them red, under `--test-threads=1`,
/// purely through ordering.
struct LocaleStateGuard(#[allow(dead_code)] std::sync::MutexGuard<'static, ()>);

impl LocaleStateGuard {
    fn acquire() -> Self {
        Self(
            LOCALE_STATE_GUARD
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        )
    }
}

impl Drop for LocaleStateGuard {
    fn drop(&mut self) {
        frankenlibc_abi::locale_abi::locale_reset_active_charset_for_tests();
    }
}

fn run_native_locale_test_in_child(name: &str) -> bool {
    const CHILD: &str = "FRANKENLIBC_NATIVE_LOCALE_CHILD";
    if std::env::var_os(CHILD).is_some() {
        return false;
    }
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture", "--test-threads=1"])
        .env(CHILD, "1")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("start isolated native locale test");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut timed_out = false;
    while child.try_wait().unwrap().is_none() {
        if std::time::Instant::now() >= deadline {
            timed_out = true;
            let _ = child.kill();
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        !timed_out
            && output.status.success()
            && String::from_utf8_lossy(&output.stdout).contains("1 passed;"),
        "native locale timeout={timed_out} status={}\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    true
}

struct RestoreThreadBackend(bool);

impl RestoreThreadBackend {
    fn native() -> Self {
        Self(frankenlibc_abi::pthread_abi::pthread_threading_swap_force_native_for_tests())
    }
}

impl Drop for RestoreThreadBackend {
    fn drop(&mut self) {
        frankenlibc_abi::pthread_abi::pthread_threading_restore_for_tests(self.0);
    }
}

unsafe fn start_native_locale_worker(
    worker: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    argument: *mut c_void,
) -> libc::pthread_t {
    let mut thread = 0;
    // SAFETY: each test retains its argument storage until it joins the worker.
    assert_eq!(
        unsafe {
            frankenlibc_abi::pthread_abi::pthread_create(
                &mut thread,
                ptr::null(),
                Some(worker),
                argument,
            )
        },
        0
    );
    thread
}

fn join_native_locale_worker(thread: libc::pthread_t) -> usize {
    let mut result = ptr::null_mut();
    // SAFETY: the caller supplies its still-joinable native thread.
    assert_eq!(
        unsafe { frankenlibc_abi::pthread_abi::pthread_join(thread, &mut result) },
        0
    );
    result as usize
}

#[test]
fn locale_native_tls_separates_selection_and_stable_ctype_slots() {
    if run_native_locale_test_in_child(
        "locale_native_tls_separates_selection_and_stable_ctype_slots",
    ) {
        return;
    }
    use frankenlibc_abi::ctype_abi::{__ctype_b_loc, __ctype_tolower_loc, __ctype_toupper_loc};

    struct Worker {
        locale: usize,
        width: usize,
        creator_slots: [usize; 3],
        slots: [AtomicUsize; 3],
        ready: AtomicBool,
        release: AtomicBool,
    }
    unsafe extern "C" fn select(raw: *mut c_void) -> *mut c_void {
        // SAFETY: this immutable context and its atomic cells outlive join.
        let context = unsafe { &*raw.cast::<Worker>() };
        let mut failures = 0usize;
        // SAFETY: locale handles and all returned ctype slots stay live through
        // this worker. Check scalar errors without unwinding across its C ABI.
        unsafe {
            if uselocale(ptr::null_mut()) as usize != usize::MAX || __ctype_get_mb_cur_max() != 1 {
                failures |= 1;
            }
            let slots = [
                __ctype_b_loc() as usize,
                __ctype_toupper_loc() as usize,
                __ctype_tolower_loc() as usize,
            ];
            for (i, slot) in slots.into_iter().enumerate() {
                context.slots[i].store(slot, Ordering::Release);
                if slot == 0 || slot == context.creator_slots[i] {
                    failures |= 2;
                }
            }
            if uselocale(context.locale as *mut c_void) as usize != usize::MAX {
                failures |= 4;
            }
            // Revisit a heap-backed mixed-category handle through the MRU,
            // after restoring the live global selection in between.
            if uselocale(usize::MAX as *mut c_void) as usize != context.locale
                || uselocale(context.locale as *mut c_void) as usize != usize::MAX
            {
                failures |= 16;
            }
            context.ready.store(true, Ordering::Release);
            while !context.release.load(Ordering::Acquire) {
                frankenlibc_core::syscall::sys_sched_yield();
            }
            if uselocale(ptr::null_mut()) as usize != context.locale
                || __ctype_get_mb_cur_max() != context.width
                || [
                    __ctype_b_loc() as usize,
                    __ctype_toupper_loc() as usize,
                    __ctype_tolower_loc() as usize,
                ] != slots
            {
                failures |= 8;
            }
            // Leave the selection installed: teardown must not alter the
            // creator's selection or make a later native child inherit it.
        }
        failures as *mut c_void
    }

    let _locale = LocaleStateGuard::acquire();
    let _backend = RestoreThreadBackend::native();
    unsafe {
        assert!(!setlocale(libc::LC_ALL, c"C".as_ptr()).is_null());
        let c = newlocale(libc::LC_TIME_MASK, c"C.UTF-8".as_ptr(), ptr::null_mut());
        let ctype_utf8 = newlocale(libc::LC_CTYPE_MASK, c"C.UTF-8".as_ptr(), ptr::null_mut());
        let utf8 = newlocale(libc::LC_ALL_MASK, c"C.UTF-8".as_ptr(), ptr::null_mut());
        assert!(!c.is_null() && !ctype_utf8.is_null() && !utf8.is_null());
        assert_ne!(c, utf8);
        assert_ne!(ctype_utf8, utf8);
        assert_ne!(c, ctype_utf8);
        assert_eq!(uselocale(utf8) as usize, usize::MAX);
        let creator_slots = [
            __ctype_b_loc() as usize,
            __ctype_toupper_loc() as usize,
            __ctype_tolower_loc() as usize,
        ];
        let creator_tables = [
            *__ctype_b_loc() as usize,
            *__ctype_toupper_loc() as usize,
            *__ctype_tolower_loc() as usize,
        ];
        let workers = [(c, 1), (ctype_utf8, 6)].map(|(locale, width)| Worker {
            locale: locale as usize,
            width,
            creator_slots,
            slots: std::array::from_fn(|_| AtomicUsize::new(0)),
            ready: AtomicBool::new(false),
            release: AtomicBool::new(false),
        });
        let threads = workers.each_ref().map(|worker| {
            start_native_locale_worker(select, ptr::from_ref(worker).cast_mut().cast())
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while workers
            .iter()
            .any(|worker| !worker.ready.load(Ordering::Acquire))
            && std::time::Instant::now() < deadline
        {
            std::thread::yield_now();
        }
        let ready = workers
            .iter()
            .all(|worker| worker.ready.load(Ordering::Acquire));
        let retained_locale = uselocale(ptr::null_mut());
        let retained_width = __ctype_get_mb_cur_max();
        for worker in &workers {
            worker.release.store(true, Ordering::Release);
        }
        let results = threads.map(join_native_locale_worker);
        assert!(ready, "both native locale workers must execute");
        assert_eq!(results, [0, 0]);
        assert_eq!(retained_locale, utf8);
        assert_eq!(retained_width, 6);
        for i in 0..3 {
            assert_ne!(
                workers[0].slots[i].load(Ordering::Acquire),
                workers[1].slots[i].load(Ordering::Acquire)
            );
        }
        assert_eq!(
            [
                __ctype_b_loc() as usize,
                __ctype_toupper_loc() as usize,
                __ctype_tolower_loc() as usize
            ],
            creator_slots
        );
        assert_eq!(
            [
                *__ctype_b_loc() as usize,
                *__ctype_toupper_loc() as usize,
                *__ctype_tolower_loc() as usize
            ],
            creator_tables
        );
        assert_eq!(uselocale(usize::MAX as *mut c_void), utf8);
        freelocale(c);
        freelocale(ctype_utf8);
        freelocale(utf8);
    }
}

#[test]
fn locale_native_tls_separates_numeric_formatting_and_render_errors() {
    if run_native_locale_test_in_child(
        "locale_native_tls_separates_numeric_formatting_and_render_errors",
    ) {
        return;
    }
    use frankenlibc_core::stdio::printf::{
        clear_thread_numeric, note_render_failure, numeric_radix_byte, set_thread_numeric,
        take_render_failure,
    };
    unsafe extern "C" fn format(_: *mut c_void) -> *mut c_void {
        let mut failures = 0usize;
        if numeric_radix_byte().is_some() || take_render_failure() != 0 {
            failures |= 1;
        }
        set_thread_numeric(b";", b"_", &[3]);
        let mut output = [0 as c_char; 64];
        // SAFETY: writable output and arguments match the terminated format.
        let count = unsafe {
            frankenlibc_abi::stdio_abi::snprintf(
                output.as_mut_ptr(),
                output.len(),
                c"%'d %.1f".as_ptr(),
                12345_i32,
                1.5_f64,
            )
        };
        if count != 10 || unsafe { CStr::from_ptr(output.as_ptr()) }.to_bytes() != b"12_345 1;5" {
            failures |= 2;
        }
        clear_thread_numeric();
        if numeric_radix_byte().is_some() {
            failures |= 4;
        }
        note_render_failure(libc::EINVAL);
        if take_render_failure() != libc::EINVAL || take_render_failure() != 0 {
            failures |= 8;
        }
        failures as *mut c_void
    }
    let _locale = LocaleStateGuard::acquire();
    let _backend = RestoreThreadBackend::native();
    unsafe { setlocale(libc::LC_ALL, c"C".as_ptr()) };
    set_thread_numeric(b",", b".", &[3]);
    note_render_failure(libc::ENOMEM);
    // Repeat creation after teardown: a recycled native handle must start with
    // fresh formatting state, while the hosted creator retains both settings.
    for _ in 0..3 {
        let thread = unsafe { start_native_locale_worker(format, ptr::null_mut()) };
        assert_eq!(join_native_locale_worker(thread), 0);
        assert_eq!(numeric_radix_byte(), Some(b','));
    }
    assert_eq!(take_render_failure(), libc::ENOMEM);
    assert_eq!(take_render_failure(), 0);
    let mut output = [0 as c_char; 64];
    assert_eq!(
        unsafe {
            frankenlibc_abi::stdio_abi::snprintf(
                output.as_mut_ptr(),
                output.len(),
                c"%'d %.1f".as_ptr(),
                12345_i32,
                1.5_f64,
            )
        },
        10
    );
    assert_eq!(
        unsafe { CStr::from_ptr(output.as_ptr()) }.to_bytes(),
        b"12.345 1,5"
    );
    clear_thread_numeric();
}

#[test]
fn locale_native_tls_does_not_replay_a_superseded_render_error() {
    if run_native_locale_test_in_child(
        "locale_native_tls_does_not_replay_a_superseded_render_error",
    ) {
        return;
    }
    use frankenlibc_core::stdio::printf::{note_render_failure, take_render_failure};

    unsafe extern "C" fn check_empty(_: *mut c_void) -> *mut c_void {
        // Native workers must not consume their creator's pending error.
        take_render_failure() as usize as *mut c_void
    }

    let _locale = LocaleStateGuard::acquire();
    let _backend = RestoreThreadBackend::native();
    note_render_failure(libc::ENOMEM);
    let thread = unsafe { start_native_locale_worker(check_empty, ptr::null_mut()) };
    assert_eq!(join_native_locale_worker(thread), 0);

    // Replacing the error after the compiler-TLS-to-native transition must
    // also retire the old TLS value. Otherwise a second take replays ENOMEM.
    note_render_failure(libc::EINVAL);
    assert_eq!(take_render_failure(), libc::EINVAL);
    assert_eq!(take_render_failure(), 0);

    // A subsequent worker must likewise start with an empty latch while the
    // creator keeps a newly recorded TID-table error until it consumes it.
    note_render_failure(libc::EOVERFLOW);
    let thread = unsafe { start_native_locale_worker(check_empty, ptr::null_mut()) };
    assert_eq!(join_native_locale_worker(thread), 0);
    assert_eq!(take_render_failure(), libc::EOVERFLOW);
    assert_eq!(take_render_failure(), 0);
}

fn reset_gettext_state() {
    locale_reset_gettext_state_for_tests();
}

unsafe fn load_host_symbol(name: &str) -> Option<*mut libc::c_void> {
    let libc_name = CString::new("libc.so.6").unwrap();
    let handle = unsafe { libc::dlopen(libc_name.as_ptr(), libc::RTLD_NOW) };
    if handle.is_null() {
        return None;
    }
    let sym = CString::new(name).unwrap();
    let ptr = unsafe { libc::dlsym(handle, sym.as_ptr()) };
    if ptr.is_null() { None } else { Some(ptr) }
}

type HostCatopenFn = unsafe extern "C" fn(*const c_char, libc::c_int) -> *mut libc::c_void;
type HostCatgetsFn =
    unsafe extern "C" fn(*mut libc::c_void, libc::c_int, libc::c_int, *const c_char) -> *mut c_char;
type HostCatcloseFn = unsafe extern "C" fn(*mut libc::c_void) -> libc::c_int;

fn temp_catalog_path(tag: &str) -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("frankenlibc_{tag}_{unique}.cat"))
}

fn build_test_catalog(entries: &[(u32, u32, &str)]) -> Vec<u8> {
    const MAGIC: u32 = 0x9604_08de;

    let mut string_blob = Vec::new();
    let mut stored = Vec::with_capacity(entries.len());
    for &(set_id, msg_id, text) in entries {
        let offset = string_blob.len() as u32;
        string_blob.extend_from_slice(text.as_bytes());
        string_blob.push(0);
        stored.push((set_id + 1, msg_id, offset));
    }

    let mut plane_size = entries.len().max(1);
    loop {
        let mut seen = std::collections::HashSet::new();
        if stored.iter().all(|&(set_id, msg_id, _)| {
            seen.insert((set_id as usize * msg_id as usize) % plane_size)
        }) {
            break;
        }
        plane_size += 1;
    }

    let mut table = vec![0u32; plane_size * 3];
    for &(set_id, msg_id, offset) in &stored {
        let idx = ((set_id as usize * msg_id as usize) % plane_size) * 3;
        table[idx] = set_id;
        table[idx + 1] = msg_id;
        table[idx + 2] = offset;
    }

    let mut bytes = Vec::new();
    bytes.extend_from_slice(&MAGIC.to_le_bytes());
    bytes.extend_from_slice(&(plane_size as u32).to_le_bytes());
    bytes.extend_from_slice(&1u32.to_le_bytes());
    for word in &table {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    for word in &table {
        bytes.extend_from_slice(&word.to_be_bytes());
    }
    bytes.extend_from_slice(&string_blob);
    bytes
}

fn host_invalid_catalog() -> *mut libc::c_void {
    usize::MAX as *mut libc::c_void
}

// ---------------------------------------------------------------------------
// setlocale
// ---------------------------------------------------------------------------

#[test]
fn setlocale_query_returns_c() {
    let _guard = LocaleStateGuard::acquire();
    let result = unsafe { setlocale(libc::LC_ALL, ptr::null()) };
    assert!(!result.is_null());
    let name = unsafe { CStr::from_ptr(result) };
    assert_eq!(name.to_bytes(), b"C");
}

#[test]
fn setlocale_set_c_locale() {
    let _guard = LocaleStateGuard::acquire();
    let c_name = CString::new("C").unwrap();
    let result = unsafe { setlocale(libc::LC_ALL, c_name.as_ptr()) };
    assert!(!result.is_null());
    let name = unsafe { CStr::from_ptr(result) };
    assert_eq!(name.to_bytes(), b"C");
}

#[test]
fn setlocale_set_posix_locale() {
    let _guard = LocaleStateGuard::acquire();
    let posix = CString::new("POSIX").unwrap();
    let result = unsafe { setlocale(libc::LC_ALL, posix.as_ptr()) };
    assert!(!result.is_null());
    let name = unsafe { CStr::from_ptr(result) };
    assert_eq!(name.to_bytes(), b"C");
}

/// `MB_CUR_MAX` must cover what the UTF-8 codec actually emits.
///
/// Selects `C.UTF-8` explicitly: fl now starts in the C locale like glibc, where
/// `wctomb` of a non-ASCII character correctly fails and this arm would be
/// asking the wrong locale a UTF-8 question.
#[test]
fn ctype_mb_cur_max_covers_utf8_codec_output() {
    let _guard = LocaleStateGuard::acquire();
    unsafe { setlocale(libc::LC_ALL, c"C.UTF-8".as_ptr()) };
    let mut bytes = [0_u8; 6];
    let encoded = unsafe { wctomb(bytes.as_mut_ptr(), '🦀' as u32) };

    assert_eq!(encoded, 4);
    assert!((encoded as usize) <= unsafe { __ctype_get_mb_cur_max() });
}

#[test]
fn setlocale_set_empty_string() {
    let _guard = LocaleStateGuard::acquire();
    let empty = CString::new("").unwrap();
    let result = unsafe { setlocale(libc::LC_ALL, empty.as_ptr()) };
    assert!(!result.is_null());
}

#[test]
fn setlocale_lc_ctype_query() {
    let result = unsafe { setlocale(libc::LC_CTYPE, ptr::null()) };
    assert!(!result.is_null());
}

#[test]
fn setlocale_lc_numeric_query() {
    let result = unsafe { setlocale(libc::LC_NUMERIC, ptr::null()) };
    assert!(!result.is_null());
}

// ---------------------------------------------------------------------------
// localeconv
// ---------------------------------------------------------------------------

#[test]
fn localeconv_returns_nonnull() {
    let conv = unsafe { localeconv() };
    assert!(!conv.is_null(), "localeconv should return non-null pointer");
}

#[test]
fn localeconv_stable_pointer() {
    let conv1 = unsafe { localeconv() };
    let conv2 = unsafe { localeconv() };
    assert_eq!(
        conv1, conv2,
        "localeconv should return the same static pointer"
    );
}

// ---------------------------------------------------------------------------
// nl_langinfo
// ---------------------------------------------------------------------------

#[test]
fn nl_langinfo_codeset() {
    let _guard = LocaleStateGuard::acquire();
    let result = unsafe { nl_langinfo(libc::CODESET) };
    assert!(!result.is_null());
    let val = unsafe { CStr::from_ptr(result) };
    assert_eq!(val.to_bytes(), b"ANSI_X3.4-1968");
}

#[test]
fn nl_langinfo_radixchar() {
    let result = unsafe { nl_langinfo(libc::RADIXCHAR) };
    assert!(!result.is_null());
    let val = unsafe { CStr::from_ptr(result) };
    assert_eq!(val.to_bytes(), b".");
}

#[test]
fn nl_langinfo_thousep() {
    let result = unsafe { nl_langinfo(libc::THOUSEP) };
    assert!(!result.is_null());
    let val = unsafe { CStr::from_ptr(result) };
    assert_eq!(val.to_bytes(), b"");
}

#[test]
fn nl_langinfo_unknown_item() {
    let result = unsafe { nl_langinfo(99999) };
    assert!(!result.is_null());
    let val = unsafe { CStr::from_ptr(result) };
    assert_eq!(
        val.to_bytes(),
        b"",
        "unknown items should return empty string"
    );
}

// ---------------------------------------------------------------------------
// gettext / dgettext / ngettext
// ---------------------------------------------------------------------------

#[test]
fn gettext_identity() {
    let msg = CString::new("Hello, world!").unwrap();
    let result = unsafe { gettext(msg.as_ptr()) };
    assert_eq!(result as *const c_char, msg.as_ptr());
}

#[test]
fn dgettext_identity() {
    let domain = CString::new("myapp").unwrap();
    let msg = CString::new("test message").unwrap();
    let result = unsafe { dgettext(domain.as_ptr(), msg.as_ptr()) };
    assert_eq!(result as *const c_char, msg.as_ptr());
}

#[test]
fn ngettext_singular() {
    let singular = CString::new("item").unwrap();
    let plural = CString::new("items").unwrap();
    let result = unsafe { ngettext(singular.as_ptr(), plural.as_ptr(), 1) };
    assert_eq!(result as *const c_char, singular.as_ptr());
}

#[test]
fn ngettext_plural() {
    let singular = CString::new("item").unwrap();
    let plural = CString::new("items").unwrap();
    let result = unsafe { ngettext(singular.as_ptr(), plural.as_ptr(), 2) };
    assert_eq!(result as *const c_char, plural.as_ptr());
}

#[test]
fn ngettext_zero_is_plural() {
    let singular = CString::new("item").unwrap();
    let plural = CString::new("items").unwrap();
    let result = unsafe { ngettext(singular.as_ptr(), plural.as_ptr(), 0) };
    assert_eq!(result as *const c_char, plural.as_ptr());
}

// ---------------------------------------------------------------------------
// textdomain / bindtextdomain
// ---------------------------------------------------------------------------

#[test]
fn textdomain_null_returns_default() {
    let _guard = GETTEXT_STATE_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    reset_gettext_state();
    let result = unsafe { textdomain(ptr::null()) };
    assert!(!result.is_null());
    let domain = unsafe { CStr::from_ptr(result) };
    assert_eq!(domain.to_bytes(), b"messages");
}

#[test]
fn textdomain_set_returns_name() {
    let _guard = GETTEXT_STATE_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    reset_gettext_state();
    let name = CString::new("myapp").unwrap();
    let result = unsafe { textdomain(name.as_ptr()) };
    let domain = unsafe { CStr::from_ptr(result) };
    assert_eq!(domain.to_bytes(), b"myapp");
}

#[test]
fn textdomain_query_reflects_previous_set() {
    let _guard = GETTEXT_STATE_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    reset_gettext_state();
    let name = CString::new("frankenlibc-test-domain").unwrap();
    let set_result = unsafe { textdomain(name.as_ptr()) };
    let set_name = unsafe { CStr::from_ptr(set_result) };
    assert_eq!(set_name.to_bytes(), b"frankenlibc-test-domain");

    let query = unsafe { textdomain(ptr::null()) };
    let queried = unsafe { CStr::from_ptr(query) };
    assert_eq!(queried.to_bytes(), b"frankenlibc-test-domain");
}

#[test]
fn textdomain_empty_resets_to_default() {
    let _guard = GETTEXT_STATE_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    reset_gettext_state();
    let empty = CString::new("").unwrap();
    let result = unsafe { textdomain(empty.as_ptr()) };
    let domain = unsafe { CStr::from_ptr(result) };
    assert_eq!(domain.to_bytes(), b"messages");
}

#[test]
fn textdomain_queries_observe_live_published_storage() {
    let _guard = GETTEXT_STATE_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    reset_gettext_state();

    const READERS: usize = 4;
    const ITERATIONS: usize = 10_000;
    const ALLOWED: [&[u8]; 4] = [b"messages", b"alpha", b"beta", b"gamma"];

    let start = Arc::new(Barrier::new(READERS + 1));
    let writer_start = Arc::clone(&start);
    let writer = std::thread::spawn(move || {
        let domains = ["alpha", "beta", "gamma"];
        writer_start.wait();
        for index in 0..ITERATIONS {
            let domain = CString::new(domains[index % domains.len()]).unwrap();
            let published = unsafe { textdomain(domain.as_ptr()) };
            assert!(!published.is_null());
        }
    });

    let readers = (0..READERS)
        .map(|_| {
            let reader_start = Arc::clone(&start);
            std::thread::spawn(move || {
                reader_start.wait();
                for _ in 0..ITERATIONS {
                    let published = unsafe { textdomain(ptr::null()) };
                    assert!(!published.is_null());
                    let value = unsafe { CStr::from_ptr(published) }.to_bytes();
                    assert!(
                        ALLOWED.contains(&value),
                        "query observed an invalid published domain: {value:?}"
                    );
                }
            })
        })
        .collect::<Vec<_>>();

    writer.join().unwrap();
    for reader in readers {
        reader.join().unwrap();
    }
}

#[test]
fn bindtextdomain_null_dirname_returns_default() {
    let _guard = GETTEXT_STATE_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    reset_gettext_state();
    let domain = CString::new("myapp-default-query").unwrap();
    let result = unsafe { bindtextdomain(domain.as_ptr(), ptr::null()) };
    assert!(!result.is_null());
    let dir = unsafe { CStr::from_ptr(result) };
    assert_eq!(dir.to_bytes(), b"/usr/share/locale");
}

#[test]
fn bindtextdomain_null_domain_returns_null() {
    let _guard = GETTEXT_STATE_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    reset_gettext_state();
    let dirname = CString::new("/tmp/frankenlibc-locale").unwrap();
    let result = unsafe { bindtextdomain(ptr::null(), dirname.as_ptr()) };
    assert!(
        result.is_null(),
        "bindtextdomain(NULL, ...) should reject a missing domain name"
    );
}

#[test]
fn bindtextdomain_empty_domain_returns_null() {
    let _guard = GETTEXT_STATE_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    reset_gettext_state();
    let domain = CString::new("").unwrap();
    let dirname = CString::new("/tmp/frankenlibc-locale").unwrap();
    let result = unsafe { bindtextdomain(domain.as_ptr(), dirname.as_ptr()) };
    assert!(
        result.is_null(),
        "bindtextdomain(\"\", ...) should reject an empty domain name"
    );
}

#[test]
fn bindtextdomain_set_dirname() {
    let _guard = GETTEXT_STATE_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    reset_gettext_state();
    let domain = CString::new("myapp").unwrap();
    let dirname = CString::new("/opt/locale").unwrap();
    let result = unsafe { bindtextdomain(domain.as_ptr(), dirname.as_ptr()) };
    let dir = unsafe { CStr::from_ptr(result) };
    assert_eq!(dir.to_bytes(), b"/opt/locale");
}

#[test]
fn bindtextdomain_query_reflects_previous_set() {
    let _guard = GETTEXT_STATE_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    reset_gettext_state();
    let domain = CString::new("myapp").unwrap();
    let dirname = CString::new("/tmp/frankenlibc-locale").unwrap();
    let set_result = unsafe { bindtextdomain(domain.as_ptr(), dirname.as_ptr()) };
    let set_dir = unsafe { CStr::from_ptr(set_result) };
    assert_eq!(set_dir.to_bytes(), b"/tmp/frankenlibc-locale");

    let query = unsafe { bindtextdomain(domain.as_ptr(), ptr::null()) };
    let queried = unsafe { CStr::from_ptr(query) };
    assert_eq!(queried.to_bytes(), b"/tmp/frankenlibc-locale");
}

#[test]
fn bindtextdomain_keeps_domains_separate() {
    let _guard = GETTEXT_STATE_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    reset_gettext_state();
    let domain_a = CString::new("app-a").unwrap();
    let domain_b = CString::new("app-b").unwrap();
    let dir_a = CString::new("/tmp/frankenlibc-locale-a").unwrap();
    let dir_b = CString::new("/tmp/frankenlibc-locale-b").unwrap();

    let result_a = unsafe { bindtextdomain(domain_a.as_ptr(), dir_a.as_ptr()) };
    let result_b = unsafe { bindtextdomain(domain_b.as_ptr(), dir_b.as_ptr()) };

    let bound_a = unsafe { CStr::from_ptr(result_a) };
    let bound_b = unsafe { CStr::from_ptr(result_b) };
    assert_eq!(bound_a.to_bytes(), b"/tmp/frankenlibc-locale-a");
    assert_eq!(bound_b.to_bytes(), b"/tmp/frankenlibc-locale-b");

    let query_a = unsafe { bindtextdomain(domain_a.as_ptr(), ptr::null()) };
    let query_b = unsafe { bindtextdomain(domain_b.as_ptr(), ptr::null()) };
    let queried_a = unsafe { CStr::from_ptr(query_a) };
    let queried_b = unsafe { CStr::from_ptr(query_b) };
    assert_eq!(queried_a.to_bytes(), b"/tmp/frankenlibc-locale-a");
    assert_eq!(queried_b.to_bytes(), b"/tmp/frankenlibc-locale-b");
}

// ---------------------------------------------------------------------------
// setlocale — per-category queries
// ---------------------------------------------------------------------------

#[test]
fn setlocale_lc_time_query() {
    let result = unsafe { setlocale(libc::LC_TIME, ptr::null()) };
    assert!(!result.is_null());
}

#[test]
fn setlocale_lc_collate_query() {
    let result = unsafe { setlocale(libc::LC_COLLATE, ptr::null()) };
    assert!(!result.is_null());
}

#[test]
fn setlocale_lc_monetary_query() {
    let result = unsafe { setlocale(libc::LC_MONETARY, ptr::null()) };
    assert!(!result.is_null());
}

#[test]
fn setlocale_lc_messages_query() {
    let result = unsafe { setlocale(libc::LC_MESSAGES, ptr::null()) };
    assert!(!result.is_null());
}

// ---------------------------------------------------------------------------
// nl_langinfo — day/month names
// ---------------------------------------------------------------------------

#[test]
fn nl_langinfo_day_1_returns_non_null() {
    let result = unsafe { nl_langinfo(libc::DAY_1) };
    assert!(!result.is_null());
    // Implementation may return "Sunday" or empty string
}

#[test]
fn nl_langinfo_mon_1_returns_non_null() {
    let result = unsafe { nl_langinfo(libc::MON_1) };
    assert!(!result.is_null());
}

#[test]
fn nl_langinfo_yesexpr_returns_non_null() {
    let result = unsafe { nl_langinfo(libc::YESEXPR) };
    assert!(!result.is_null());
}

// ---------------------------------------------------------------------------
// ngettext — edge cases
// ---------------------------------------------------------------------------

#[test]
fn ngettext_large_count_is_plural() {
    let singular = CString::new("file").unwrap();
    let plural = CString::new("files").unwrap();
    let result = unsafe { ngettext(singular.as_ptr(), plural.as_ptr(), 1_000_000) };
    assert_eq!(result as *const c_char, plural.as_ptr());
}

// ---------------------------------------------------------------------------
// gettext — null safety
// ---------------------------------------------------------------------------

#[test]
fn gettext_null_returns_null() {
    let result = unsafe { gettext(ptr::null()) };
    assert!(result.is_null(), "gettext(NULL) should return NULL");
}

#[test]
fn dgettext_null_msg_returns_null() {
    let domain = CString::new("test").unwrap();
    let result = unsafe { dgettext(domain.as_ptr(), ptr::null()) };
    assert!(result.is_null(), "dgettext(_, NULL) should return NULL");
}

// ---------------------------------------------------------------------------
// POSIX 2008 thread-local locale
// ---------------------------------------------------------------------------

#[test]
fn newlocale_c_locale_succeeds() {
    let c_name = CString::new("C").unwrap();
    let loc = unsafe { newlocale(libc::LC_ALL_MASK, c_name.as_ptr(), ptr::null_mut()) };
    assert!(!loc.is_null());
}

#[test]
fn newlocale_posix_locale_succeeds() {
    let posix = CString::new("POSIX").unwrap();
    let loc = unsafe { newlocale(libc::LC_ALL_MASK, posix.as_ptr(), ptr::null_mut()) };
    assert!(!loc.is_null());
}

#[test]
fn newlocale_empty_string_succeeds() {
    let empty = CString::new("").unwrap();
    let loc = unsafe { newlocale(libc::LC_ALL_MASK, empty.as_ptr(), ptr::null_mut()) };
    assert!(!loc.is_null());
}

#[test]
fn newlocale_null_locale_fails_like_glibc() {
    // glibc's newlocale rejects a NULL locale name: `if (locale == NULL)
    // ERROR_RETURN` sets EINVAL and returns NULL — newlocale cannot be used to
    // query the current locale name. fl matches this (bd-id0azv); the old test
    // asserted fl's pre-fix non-glibc behaviour (returning non-null).
    let loc = unsafe { newlocale(libc::LC_ALL_MASK, ptr::null(), ptr::null_mut()) };
    assert!(loc.is_null(), "newlocale(NULL name) must fail like glibc");
}

#[test]
fn newlocale_invalid_name_with_base_still_fails() {
    let c_name = CString::new("C").unwrap();
    let base = unsafe { newlocale(libc::LC_ALL_MASK, c_name.as_ptr(), ptr::null_mut()) };
    assert!(!base.is_null());

    // A name no system installs (en_US.UTF-8 is a real, loadable locale now
    // that fl reads compiled locale data).
    let invalid = CString::new("xx_NONEXISTENT.UTF-8").unwrap();
    let loc = unsafe { newlocale(libc::LC_ALL_MASK, invalid.as_ptr(), base) };
    assert!(
        loc.is_null(),
        "unsupported locale names must not succeed merely because base is non-null"
    );
}

#[test]
fn uselocale_returns_handle() {
    let loc = unsafe { uselocale(ptr::null_mut()) };
    assert!(!loc.is_null());
}

#[test]
fn duplocale_returns_same_handle() {
    let c_name = CString::new("C").unwrap();
    let loc = unsafe { newlocale(libc::LC_ALL_MASK, c_name.as_ptr(), ptr::null_mut()) };
    let dup = unsafe { duplocale(loc) };
    assert!(!dup.is_null());
    assert_eq!(dup, loc);
}

#[test]
fn freelocale_is_noop() {
    let c_name = CString::new("C").unwrap();
    let loc = unsafe { newlocale(libc::LC_ALL_MASK, c_name.as_ptr(), ptr::null_mut()) };
    // Should not crash
    unsafe { freelocale(loc) };
}

// ---------------------------------------------------------------------------
// nl_langinfo_l
// ---------------------------------------------------------------------------

#[test]
fn nl_langinfo_l_codeset() {
    let c_name = CString::new("C").unwrap();
    let loc = unsafe { newlocale(libc::LC_ALL_MASK, c_name.as_ptr(), ptr::null_mut()) };
    let result = unsafe { nl_langinfo_l(libc::CODESET, loc) };
    assert!(!result.is_null());
    let val = unsafe { CStr::from_ptr(result) };
    assert_eq!(val.to_bytes(), b"ANSI_X3.4-1968");
}

// ---------------------------------------------------------------------------
// catopen / catgets / catclose
// ---------------------------------------------------------------------------

#[test]
fn catopen_missing_catalog_matches_host_errno() {
    let _guard = CATALOG_STATE_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    locale_reset_catalog_state_for_tests();

    let Some(host_catopen_ptr) = (unsafe { load_host_symbol("catopen") }) else {
        return;
    };
    let host_catopen: HostCatopenFn = unsafe { std::mem::transmute(host_catopen_ptr) };

    let path = temp_catalog_path("missing_catalog");
    let path_c = CString::new(path.as_os_str().as_bytes()).unwrap();

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_catd = unsafe { host_catopen(path_c.as_ptr(), 0) };
    let host_errno = unsafe { *libc::__errno_location() };

    let abi_catd = unsafe { catopen(path_c.as_ptr(), 0) };
    let abi_errno = unsafe { *frankenlibc_abi::errno_abi::__errno_location() };

    assert_eq!(host_catd, host_invalid_catalog());
    assert_eq!(abi_catd, -1);
    assert_eq!(abi_errno, host_errno);
    assert_eq!(abi_errno, libc::ENOENT);
}

#[test]
fn catgets_failed_open_descriptor_returns_default_like_host() {
    let _guard = CATALOG_STATE_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    locale_reset_catalog_state_for_tests();

    let Some(host_catgets_ptr) = (unsafe { load_host_symbol("catgets") }) else {
        return;
    };
    let host_catgets: HostCatgetsFn = unsafe { std::mem::transmute(host_catgets_ptr) };

    let default_str = CString::new("default").unwrap();

    unsafe {
        *libc::__errno_location() = 777;
    }
    let host_result = unsafe { host_catgets(host_invalid_catalog(), 1, 1, default_str.as_ptr()) };
    let host_errno = unsafe { *libc::__errno_location() };

    unsafe {
        *frankenlibc_abi::errno_abi::__errno_location() = 777;
    }
    let abi_result = unsafe { catgets(-1, 1, 1, default_str.as_ptr()) };
    let abi_errno = unsafe { *frankenlibc_abi::errno_abi::__errno_location() };

    assert_eq!(host_result, default_str.as_ptr() as *mut c_char);
    assert_eq!(abi_result, default_str.as_ptr());
    assert_eq!(abi_errno, host_errno);
    assert_eq!(abi_errno, 777);
}

#[test]
fn generated_catalog_hit_miss_and_close_match_host() {
    let _guard = CATALOG_STATE_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    locale_reset_catalog_state_for_tests();

    let Some(host_catopen_ptr) = (unsafe { load_host_symbol("catopen") }) else {
        return;
    };
    let Some(host_catgets_ptr) = (unsafe { load_host_symbol("catgets") }) else {
        return;
    };
    let Some(host_catclose_ptr) = (unsafe { load_host_symbol("catclose") }) else {
        return;
    };
    let host_catopen: HostCatopenFn = unsafe { std::mem::transmute(host_catopen_ptr) };
    let host_catgets: HostCatgetsFn = unsafe { std::mem::transmute(host_catgets_ptr) };
    let host_catclose: HostCatcloseFn = unsafe { std::mem::transmute(host_catclose_ptr) };

    let path = temp_catalog_path("message_catalog");
    let bytes = build_test_catalog(&[(1, 1, "translated"), (1, 3, "fallback-hit")]);
    fs::write(&path, bytes).unwrap();
    let path_c = CString::new(path.as_os_str().as_bytes()).unwrap();
    let default_str = CString::new("default").unwrap();

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_catd = unsafe { host_catopen(path_c.as_ptr(), 0) };
    let host_open_errno = unsafe { *libc::__errno_location() };
    assert_ne!(
        host_catd,
        host_invalid_catalog(),
        "host catopen should succeed"
    );
    assert_eq!(host_open_errno, 0);

    let abi_catd = unsafe { catopen(path_c.as_ptr(), 0) };
    let abi_open_errno = unsafe { *frankenlibc_abi::errno_abi::__errno_location() };
    assert_ne!(abi_catd, -1, "ABI catopen should succeed");
    assert_eq!(abi_open_errno, 0);

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_hit = unsafe { host_catgets(host_catd, 1, 1, default_str.as_ptr()) };
    let host_hit_errno = unsafe { *libc::__errno_location() };

    unsafe {
        *frankenlibc_abi::errno_abi::__errno_location() = 0;
    }
    let abi_hit = unsafe { catgets(abi_catd, 1, 1, default_str.as_ptr()) };
    let abi_hit_errno = unsafe { *frankenlibc_abi::errno_abi::__errno_location() };

    assert_eq!(
        unsafe { CStr::from_ptr(host_hit) }.to_bytes(),
        b"translated"
    );
    assert_eq!(unsafe { CStr::from_ptr(abi_hit) }.to_bytes(), b"translated");
    assert_eq!(abi_hit_errno, host_hit_errno);

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_miss = unsafe { host_catgets(host_catd, 1, 2, default_str.as_ptr()) };
    let host_miss_errno = unsafe { *libc::__errno_location() };

    unsafe {
        *frankenlibc_abi::errno_abi::__errno_location() = 0;
    }
    let abi_miss = unsafe { catgets(abi_catd, 1, 2, default_str.as_ptr()) };
    let abi_miss_errno = unsafe { *frankenlibc_abi::errno_abi::__errno_location() };

    assert_eq!(host_miss, default_str.as_ptr() as *mut c_char);
    assert_eq!(abi_miss, default_str.as_ptr());
    assert_eq!(abi_miss_errno, host_miss_errno);
    assert_eq!(abi_miss_errno, libc::ENOMSG);

    let host_close = unsafe { host_catclose(host_catd) };
    let host_close_errno = unsafe { *libc::__errno_location() };
    let abi_close = unsafe { catclose(abi_catd) };
    let abi_close_errno = unsafe { *frankenlibc_abi::errno_abi::__errno_location() };

    assert_eq!(abi_close, host_close);
    assert_eq!(abi_close_errno, host_close_errno);
    assert_eq!(abi_close, 0);
}

#[test]
fn catclose_invalid_descriptor_matches_host_ebadf() {
    let _guard = CATALOG_STATE_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    locale_reset_catalog_state_for_tests();

    let Some(host_catclose_ptr) = (unsafe { load_host_symbol("catclose") }) else {
        return;
    };
    let host_catclose: HostCatcloseFn = unsafe { std::mem::transmute(host_catclose_ptr) };

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { host_catclose(host_invalid_catalog()) };
    let host_errno = unsafe { *libc::__errno_location() };

    let abi_rc = unsafe { catclose(-1) };
    let abi_errno = unsafe { *frankenlibc_abi::errno_abi::__errno_location() };

    assert_eq!(abi_rc, host_rc);
    assert_eq!(abi_errno, host_errno);
    assert_eq!(abi_errno, libc::EBADF);
}

#[cfg(feature = "conformance-testing")]
fn write_messages_locale(root: &std::path::Path, name: &str) {
    write_messages_locale_with_patterns(root, name, [c"^[yY]", c"^[nN]"]);
}

fn write_messages_locale_with_patterns(root: &std::path::Path, name: &str, patterns: [&CStr; 2]) {
    // The public compiled-locale format is a native-endian header and offset
    // table followed by the five LC_MESSAGES strings. The host control below
    // also loads this fixture, so rejection cannot pass on malformed input.
    let items: [&[u8]; 5] = [
        patterns[0].to_bytes_with_nul(),
        patterns[1].to_bytes_with_nul(),
        b"yes\0",
        b"no\0",
        b"UTF-8\0",
    ];
    let mut image = Vec::new();
    image.extend_from_slice(&(0x2003_1115u32 ^ libc::LC_MESSAGES as u32).to_ne_bytes());
    image.extend_from_slice(&(items.len() as u32).to_ne_bytes());
    let mut offset = 8 + items.len() * 4;
    for item in items {
        image.extend_from_slice(&(offset as u32).to_ne_bytes());
        offset += item.len();
    }
    for item in items {
        image.extend_from_slice(item);
    }
    let directory = root.join(name).join("LC_MESSAGES");
    fs::create_dir_all(&directory).unwrap();
    fs::write(directory.join("SYS_LC_MESSAGES"), image).unwrap();
}

#[test]
fn rpmatch_regex_errors_do_not_become_negative_answers() {
    if run_native_locale_test_in_child("rpmatch_regex_errors_do_not_become_negative_answers") {
        return;
    }
    use frankenlibc_abi::glibc_internal_abi::rpmatch;
    use frankenlibc_core::string::regex::{
        REG_ESPACE, REG_EXTENDED, REG_NOSUB, regex_compile_bytes, regex_is_match_bytes_checked,
    };

    type HostNewlocale =
        unsafe extern "C" fn(libc::c_int, *const c_char, *mut c_void) -> *mut c_void;
    type HostUselocale = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
    type HostFreelocale = unsafe extern "C" fn(*mut c_void);
    type HostLanginfo = unsafe extern "C" fn(libc::c_int, *mut c_void) -> *mut c_char;
    type HostRpmatch = unsafe extern "C" fn(*const c_char) -> libc::c_int;
    let host_new_ptr = unsafe { load_host_symbol("newlocale") }.expect("live GNU newlocale");
    let host_use_ptr = unsafe { load_host_symbol("uselocale") }.expect("live GNU uselocale");
    let host_free_ptr = unsafe { load_host_symbol("freelocale") }.expect("live GNU freelocale");
    let host_info_ptr = unsafe { load_host_symbol("nl_langinfo_l") }.expect("live GNU langinfo");
    let host_match_ptr = unsafe { load_host_symbol("rpmatch") }.expect("live GNU rpmatch");
    assert_ne!(host_new_ptr as usize, newlocale as *const () as usize);
    assert_ne!(host_use_ptr as usize, uselocale as *const () as usize);
    assert_ne!(host_free_ptr as usize, freelocale as *const () as usize);
    assert_ne!(host_info_ptr as usize, nl_langinfo_l as *const () as usize);
    assert_ne!(host_match_ptr as usize, rpmatch as *const () as usize);
    let host_new: HostNewlocale = unsafe { std::mem::transmute(host_new_ptr) };
    let host_use: HostUselocale = unsafe { std::mem::transmute(host_use_ptr) };
    let host_free: HostFreelocale = unsafe { std::mem::transmute(host_free_ptr) };
    let host_info: HostLanginfo = unsafe { std::mem::transmute(host_info_ptr) };
    let host_match: HostRpmatch = unsafe { std::mem::transmute(host_match_ptr) };

    let root = temp_catalog_path("rpmatch_regex_errors");
    // SAFETY: this isolated child owns its environment and locale selection.
    unsafe { std::env::set_var("LOCPATH", &root) };
    let fixtures = [
        ("controls", [c"^accept$", c"^reject$"]),
        ("invalid", [c"[", c"^a"]),
        ("exhaustion", [c"^(a|aa)*\\1$", c"^a"]),
    ];
    let mut native_locales = Vec::new();
    let mut host_locales = Vec::new();
    for (tag, patterns) in fixtures {
        let name = CString::new(format!("fl_rpmatch_{tag}_{}", std::process::id())).unwrap();
        write_messages_locale_with_patterns(&root, name.to_str().unwrap(), patterns);
        let native_locale =
            unsafe { newlocale(libc::LC_MESSAGES_MASK, name.as_ptr(), ptr::null_mut()) };
        let host_locale =
            unsafe { host_new(libc::LC_MESSAGES_MASK, name.as_ptr(), ptr::null_mut()) };
        assert!(!native_locale.is_null(), "native fixture selection: {tag}");
        assert!(
            !host_locale.is_null(),
            "GNU must load the same fixture: {tag}"
        );
        for (item, expected) in [libc::YESEXPR, libc::NOEXPR].into_iter().zip(patterns) {
            assert_eq!(
                unsafe { CStr::from_ptr(nl_langinfo_l(item, native_locale)) },
                expected,
                "native expression: {tag}"
            );
            let host_expression = unsafe { host_info(item, host_locale) };
            assert!(!host_expression.is_null());
            assert_eq!(
                unsafe { CStr::from_ptr(host_expression) },
                expected,
                "GNU expression: {tag}"
            );
        }
        // Keep every locale and its returned strings live throughout the
        // independent oracle calls, including between fixture selections.
        native_locales.push(native_locale);
        host_locales.push(host_locale);
    }

    let native_previous = unsafe { uselocale(native_locales[0]) };
    let host_previous = unsafe { host_use(host_locales[0]) };
    assert!(!native_previous.is_null());
    assert!(!host_previous.is_null());
    for (response, expected) in [(c"accept", 1), (c"reject", 0), (c"other", -1)] {
        assert_eq!(unsafe { host_match(response.as_ptr()) }, expected);
        assert_eq!(unsafe { rpmatch(response.as_ptr()) }, expected);
    }

    unsafe {
        uselocale(native_locales[1]);
        host_use(host_locales[1]);
    }
    // A malformed affirmative expression is an error even though the valid
    // negative expression would recognize "a". Check this against live GNU.
    assert_eq!(unsafe { host_match(c"a".as_ptr()) }, -1);
    assert_eq!(unsafe { rpmatch(c"a".as_ptr()) }, -1);

    unsafe {
        uselocale(native_locales[2]);
        host_use(host_locales[2]);
    }
    for (response, expected) in [(c"aa", 1), (c"a", 0), (c"z", -1)] {
        assert_eq!(unsafe { host_match(response.as_ptr()) }, expected);
        assert_eq!(unsafe { rpmatch(response.as_ptr()) }, expected);
    }
    let mut response = vec![b'a'; 40];
    response.push(b'b');
    let flags = REG_EXTENDED | REG_NOSUB;
    let affirmative = regex_compile_bytes(c"^(a|aa)*\\1$".to_bytes(), flags).unwrap();
    let negative = regex_compile_bytes(c"^a".to_bytes(), flags).unwrap();
    assert_eq!(
        regex_is_match_bytes_checked(&affirmative, &response, 0),
        Err(REG_ESPACE),
        "the affirmative expression must actually exhaust execution resources"
    );
    assert_eq!(
        regex_is_match_bytes_checked(&negative, &response, 0),
        Ok(true)
    );
    let response = CString::new(response).unwrap();
    assert_eq!(
        unsafe { rpmatch(response.as_ptr()) },
        -1,
        "an affirmative execution error must not become a negative answer"
    );

    // SAFETY: restore both providers' selections before releasing their own
    // live handles. The private fixture files belong to this isolated test.
    unsafe {
        uselocale(native_previous);
        host_use(host_previous);
        for locale in native_locales {
            freelocale(locale);
        }
        for locale in host_locales {
            host_free(locale);
        }
    }
}

#[cfg(feature = "conformance-testing")]
#[test]
fn secure_startup_locale_paths_are_gated_and_cache_isolated() {
    if run_native_locale_test_in_child("secure_startup_locale_paths_are_gated_and_cache_isolated") {
        return;
    }
    use frankenlibc_abi::stdlib_abi::set_secure_auxv_for_conformance;

    let root = temp_catalog_path("secure_locale_paths");
    let warm_name = CString::new(format!("fl_secure_warm_{}", std::process::id())).unwrap();
    write_messages_locale(&root, warm_name.to_str().unwrap());
    // SAFETY: this isolated child runs only this test and owns its environment.
    unsafe { std::env::set_var("LOCPATH", &root) };

    type HostNewlocale =
        unsafe extern "C" fn(libc::c_int, *const c_char, *mut c_void) -> *mut c_void;
    type HostFreelocale = unsafe extern "C" fn(*mut c_void);
    let host_new_ptr = unsafe { load_host_symbol("newlocale") }.expect("live GNU newlocale");
    let host_free_ptr = unsafe { load_host_symbol("freelocale") }.expect("live GNU freelocale");
    assert_ne!(host_new_ptr as usize, newlocale as *const () as usize);
    assert_ne!(host_free_ptr as usize, freelocale as *const () as usize);
    let host_new: HostNewlocale = unsafe { std::mem::transmute(host_new_ptr) };
    let host_free: HostFreelocale = unsafe { std::mem::transmute(host_free_ptr) };
    let host_locale =
        unsafe { host_new(libc::LC_MESSAGES_MASK, warm_name.as_ptr(), ptr::null_mut()) };
    assert!(
        !host_locale.is_null(),
        "GNU must load the private locale fixture"
    );
    unsafe { host_free(host_locale) };

    // Changing only the modeled startup flag exercises the actual loader and
    // its warm cache. This does not claim a privileged kernel-exec test.
    for (index, secure) in [Some(0), Some(1), Some(17), None, Some(0)]
        .into_iter()
        .enumerate()
    {
        let cold_name =
            CString::new(format!("fl_secure_cold_{}_{index}", std::process::id())).unwrap();
        write_messages_locale(&root, cold_name.to_str().unwrap());
        unsafe { set_secure_auxv_for_conformance(secure) };
        assert!(!unsafe { setlocale(libc::LC_MESSAGES, c"C".as_ptr()) }.is_null());

        for name in [&warm_name, &cold_name] {
            let selected = unsafe { setlocale(libc::LC_MESSAGES, name.as_ptr()) };
            if secure == Some(0) {
                assert!(!selected.is_null(), "normal LOCPATH selection: {name:?}");
                assert_eq!(unsafe { CStr::from_ptr(selected) }, name.as_c_str());
                assert_eq!(
                    unsafe { CStr::from_ptr(nl_langinfo(libc::YESEXPR)) }.to_bytes(),
                    b"^[yY]"
                );
            } else {
                assert!(
                    selected.is_null(),
                    "AT_SECURE={secure:?} used LOCPATH for {name:?}"
                );
                assert_eq!(
                    unsafe { *frankenlibc_abi::errno_abi::__errno_location() },
                    libc::ENOENT
                );
                assert_eq!(
                    unsafe { CStr::from_ptr(setlocale(libc::LC_MESSAGES, ptr::null())) },
                    c"C"
                );
            }

            let locale =
                unsafe { newlocale(libc::LC_MESSAGES_MASK, name.as_ptr(), ptr::null_mut()) };
            if secure == Some(0) {
                assert!(!locale.is_null(), "normal newlocale must honor LOCPATH");
                assert_eq!(
                    unsafe { CStr::from_ptr(nl_langinfo_l(libc::YESEXPR, locale)) }.to_bytes(),
                    b"^[yY]"
                );
                unsafe { freelocale(locale) };
            } else {
                assert!(
                    locale.is_null(),
                    "AT_SECURE={secure:?} reused untrusted locale data"
                );
            }
        }

        // Built-in locales remain usable even when no environment path is trusted.
        assert!(!unsafe { setlocale(libc::LC_MESSAGES, c"C.UTF-8".as_ptr()) }.is_null());
    }
}

#[cfg(feature = "conformance-testing")]
#[test]
fn secure_startup_catopen_paths_are_gated() {
    if run_native_locale_test_in_child("secure_startup_catopen_paths_are_gated") {
        return;
    }
    use frankenlibc_abi::stdlib_abi::set_secure_auxv_for_conformance;

    let root = temp_catalog_path("secure_catopen_paths");
    fs::create_dir_all(&root).unwrap();
    let name = CString::new(format!("fl_secure_catalog_{}", std::process::id())).unwrap();
    let path = root.join(name.to_str().unwrap());
    fs::write(&path, build_test_catalog(&[(1, 1, "private catalog")])).unwrap();
    let path_c = CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: this isolated child runs only this test and owns its environment.
    unsafe {
        std::env::set_var("NLSPATH", root.join("%N"));
        std::env::set_var("LANG", "C");
    }

    let host_open_ptr = unsafe { load_host_symbol("catopen") }.expect("live GNU catopen");
    let host_close_ptr = unsafe { load_host_symbol("catclose") }.expect("live GNU catclose");
    assert_ne!(host_open_ptr as usize, catopen as *const () as usize);
    let host_open: HostCatopenFn = unsafe { std::mem::transmute(host_open_ptr) };
    let host_close: HostCatcloseFn = unsafe { std::mem::transmute(host_close_ptr) };
    let host_catalog = unsafe { host_open(name.as_ptr(), 0) };
    assert_ne!(
        host_catalog,
        host_invalid_catalog(),
        "GNU must honor normal NLSPATH"
    );
    assert_eq!(unsafe { host_close(host_catalog) }, 0);

    // Model both ordinary secure values and missing security metadata, then
    // restore ordinary execution to exercise cached and repeated path lookups.
    for secure in [Some(0), Some(1), Some(17), None, Some(0)] {
        unsafe { set_secure_auxv_for_conformance(secure) };
        for flags in [0, 1] {
            let catalog = unsafe { catopen(name.as_ptr(), flags) };
            if secure == Some(0) {
                assert_ne!(catalog, -1, "normal NLSPATH lookup must work");
                assert_eq!(
                    unsafe { CStr::from_ptr(catgets(catalog, 1, 1, c"missing".as_ptr())) }
                        .to_bytes(),
                    b"private catalog"
                );
                assert_eq!(unsafe { catclose(catalog) }, 0);
            } else {
                assert_eq!(catalog, -1, "AT_SECURE={secure:?} honored NLSPATH");
                assert_eq!(
                    unsafe { *frankenlibc_abi::errno_abi::__errno_location() },
                    libc::ENOENT
                );
            }
        }

        // An explicit caller pathname is independent of the environment and
        // remains supported by catopen in every security state.
        let catalog = unsafe { catopen(path_c.as_ptr(), 0) };
        assert_ne!(catalog, -1, "explicit catalog path: AT_SECURE={secure:?}");
        assert_eq!(
            unsafe { CStr::from_ptr(catgets(catalog, 1, 1, c"missing".as_ptr())) }.to_bytes(),
            b"private catalog"
        );
        assert_eq!(unsafe { catclose(catalog) }, 0);
    }
}
