//! Integration gate test for `bd-rc0923-epic-eeuy4f.26` and `bd-f874go`:
//! verifies multi-threaded `malloc`/`free` + `calloc` strict fast-path wiring,
//! `fixture_fork_mt` byte-exact parity in `{strict, hardened}` modes, recycled-slot
//! `calloc` zero-initialization across all small size classes, overflow `ENOMEM`
//! handling, and 4-worker concurrent `malloc`/`calloc`/`free` churn under `LD_PRELOAD`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn workspace_root() -> PathBuf {
    if let Some(manifest_dir) = option_env!("CARGO_MANIFEST_DIR") {
        Path::new(manifest_dir)
            .parent()
            .and_then(Path::parent)
            .expect("workspace root must exist")
            .to_path_buf()
    } else {
        std::env::current_dir().expect("cwd must exist")
    }
}

fn allocator_library(root: &Path) -> Option<PathBuf> {
    let explicit = std::env::var_os("FRANKENLIBC_MALLOC_TEST_LIB");
    if explicit.is_none()
        && std::env::var_os("FRANKENLIBC_E2E_LIB_PATH").is_none()
        && std::env::var_os("FRANKENLIBC_TEST_LIBRARY").is_none()
        && std::env::var_os("FRANKENLIBC_LIB").is_none()
        && std::env::var_os("FRANKENLIBC_SMOKE_LIB_PATH").is_none()
        && std::env::var_os("E2E_EXPECTED_LIBRARY_SHA256").is_none()
    {
        return None;
    }
    let mut command = Command::new(root.join("scripts/rch_build_preflight.sh"));
    if let Some(path) = explicit {
        if let Some(pin) = std::env::var_os("FRANKENLIBC_SMOKE_LIB_PATH") {
            assert_eq!(
                fs::canonicalize(pin).unwrap(),
                fs::canonicalize(&path).unwrap()
            );
        }
        command.env("FRANKENLIBC_SMOKE_LIB_PATH", path);
    }
    let output = command
        .args(["--smoke-library", "--reuse-fixtures"])
        .output()
        .expect("validate pinned allocator library");
    assert!(output.status.success(), "{output:?}");
    let path = String::from_utf8(output.stdout).unwrap();
    Some(PathBuf::from(path.trim()))
}

#[test]
fn malloc_mt_and_calloc_hot_path_contracts_are_wired() {
    let root = workspace_root();
    let src = fs::read_to_string(root.join("crates/frankenlibc-abi/src/malloc_abi.rs"))
        .expect("malloc_abi.rs readable");

    assert!(src.contains("const KEY_SLOT_DIR_LEN: usize = 512;"));
    assert!(src.contains("unsafe extern \"C\" fn finish_alloc_st_fast("));
    assert!(src.contains("unsafe extern \"C\" fn finish_free_st_fast("));
    assert!(src.contains("unsafe fn zero_recycled_segment_slot("));
    assert!(src.contains("unsafe extern \"C\" fn calloc_strict_refill_from_slot("));
}

#[test]
fn malloc_stress_checks_relocated_prefix_before_defining_growth() {
    let root = workspace_root();
    let scratch = std::env::temp_dir().join(format!(
        "fl_stress_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&scratch).unwrap();
    let driver = scratch.join("stress.c");
    let exe = scratch.join("stress");
    // Exercise the real signature routine. Only its allocations are intercepted,
    // so the concurrent and fragmentation cases also run unmodified.
    fs::write(
        &driver,
        r#"#define main stress_main
#include "fixture_malloc_stress.c"
#undef main

void *__real_calloc(size_t, size_t);
void *__real_realloc(void *, size_t);
void __real_free(void *);
static int treatment;
static size_t old;
static unsigned moved, same, single, plus_one, plus_max, checked;
static unsigned char *pending;
static size_t pending_size;

/* A tail-only checksum could miss an omitted write inside the extension.
 * Check every moved byte before the fixture releases the allocation. */
void __wrap_free(void *p) {
    if (p && p == pending) {
        for (size_t j = 0; j < pending_size; j++) {
            if (pending[j] != (unsigned char)(3 * checked + j)) {
                fprintf(stderr, "moved bytes differ i=%u j=%zu\n", 3 * checked, j);
                exit(73);
            }
        }
        checked++;
        pending = NULL;
    }
    __real_free(p);
}

void *__wrap_calloc(size_t n, size_t size) {
    void *p = __real_calloc(n, size);
    if (treatment && p) {
        old = n * size;
        if (treatment == 5) ((unsigned char *)p)[0] = 1;
    }
    return p;
}

void *__wrap_realloc(void *p, size_t n) {
    if (!treatment) return __real_realloc(p, n);
    if (treatment == 4) { errno = ENOMEM; return NULL; }
    if (!p || !old || n < old) abort();
    unsigned char *q = malloc(n);
    if (!q) return NULL;
    // Allocate before freeing to guarantee movement. Define every new byte
    // even if the fixture regresses to hashing its uninitialized extension.
    memcpy(q, p, old);
    memset(q + old, treatment == 1 ? 0x55 : 0xaa, n - old);
    free(p);
    moved++;
    same += n == old;
    single += old == 1;
    plus_one += n - old == 1;
    plus_max += n - old == 255;
    if (treatment == 3 && old > 2) q[old / 2] ^= 1;
    if (treatment == 1 || treatment == 2 || treatment == 6) {
        pending = q;
        pending_size = n;
    }
    return q;
}

int main(int argc, char **argv) {
    if (argc == 1) return stress_main();
    treatment = atoi(argv[1]);
    if (treatment == 6) {
        /* Deliberately omit the extension assignment on a 1 -> 2 move.
         * The wrapper has already filled the second byte with 0xaa. */
        void *p = calloc(1, 1);
        if (!p) return 2;
        void *q = realloc(p, 2);
        if (!q) return 2;
        free(q);
        return 0;
    }
    if (treatment == 7) {
        uint64_t fragmentation = 0;
        treatment = 0;
        if (test_fragmentation_wave(&fragmentation)) return 1;
        printf("%llu\n", (unsigned long long)fragmentation);
        return 0;
    }
    uint64_t signature = 0;
    if (test_conformance_signature(&signature)) return 1;
    if (pending || checked != 1000) return 3;
    printf("%llu %u %u %u %u %u\n", (unsigned long long)signature,
           moved, same, single, plus_one, plus_max);
    return 0;
}
"#,
    )
    .unwrap();
    let build = Command::new("cc")
        .args([
            "-O2",
            "-fno-builtin",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-pthread",
            "-I",
        ])
        .arg(root.join("tests/integration"))
        .args(["-Wl,--wrap=calloc", "-Wl,--wrap=realloc", "-Wl,--wrap=free"])
        .arg(driver)
        .arg("-ldl")
        .arg("-o")
        .arg(&exe)
        .output()
        .unwrap();
    assert!(build.status.success(), "{build:?}");
    // Expected values follow the independent replay in check_allocator_e2e.sh.
    for (arg, code, stdout, stderr) in [
        (
            None,
            0,
            "fixture_malloc_stress: PASS (3 tests) checksum=7534576072275484270\n",
            "",
        ),
        (Some("1"), 0, "7159155149163931987 1000 2 1 3 1\n", ""),
        (Some("2"), 0, "7159155149163931987 1000 2 1 3 1\n", ""),
        (
            Some("3"),
            1,
            "",
            "FAIL: conformance realloc prefix i=0 j=104 old=209 new=341\n",
        ),
        (
            Some("4"),
            1,
            "",
            "FAIL: conformance realloc i=0 new_size=341\n",
        ),
        (
            Some("5"),
            1,
            "",
            "FAIL: conformance calloc not zeroed i=0 j=0\n",
        ),
        (Some("6"), 73, "", "moved bytes differ i=0 j=1\n"),
        (Some("7"), 0, "8620323416484677949\n", ""),
    ] {
        let out = Command::new("timeout")
            .arg("30")
            .arg(&exe)
            .args(arg)
            .env_remove("LD_PRELOAD")
            .env_remove("FRANKENLIBC_ALLOCATOR_PROVIDER")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(code), "{arg:?}: {out:?}");
        assert_eq!(out.stdout, stdout.as_bytes(), "{arg:?}: {out:?}");
        assert_eq!(out.stderr, stderr.as_bytes(), "{arg:?}: {out:?}");
    }
}

#[test]
fn malloc_stress_rejects_host_fallback_in_both_candidate_modes() {
    let root = workspace_root();
    let scratch = std::env::temp_dir().join(format!(
        "fl_stress_provider_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&scratch).unwrap();
    let empty = scratch.join("empty.so");
    let build = Command::new("cc")
        .args(["-shared", "-fPIC", "-x", "c", "/dev/null", "-o"])
        .arg(&empty)
        .output()
        .unwrap();
    assert!(build.status.success(), "{build:?}");
    let output = Command::new("bash")
        .arg(root.join("scripts/check_allocator_e2e.sh"))
        .env("FRANKENLIBC_LIB", &empty)
        // This negative control deliberately supplies a different DSO.
        .env_remove("FRANKENLIBC_SMOKE_LIB_PATH")
        .env_remove("FRANKENLIBC_TEST_LIBRARY")
        .env_remove("FRANKENLIBC_E2E_LIB_PATH")
        .env_remove("E2E_EXPECTED_LIBRARY_SHA256")
        .env_remove("LD_PRELOAD")
        .env_remove("LD_AUDIT")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let log = String::from_utf8(output.stdout).unwrap();
    let failures: Vec<_> = log.lines().filter(|s| s.starts_with("[FAIL] ")).collect();
    for mode in ["strict", "hardened"] {
        for (fixture, count) in [("fixture_malloc", 1), ("fixture_malloc_stress", 9)] {
            let prefix = format!("/{fixture}/{mode}/");
            let failed = failures
                .iter()
                .filter(|s| s.contains(&prefix) && s.contains("provider or mode mismatch"));
            assert_eq!(failed.count(), count, "{log}");
        }
    }
    assert!(!log.contains("/host/"), "{log}");
    assert!(!log.contains("allocator_e2e: PASS"), "{log}");
}

#[test]
fn malloc_signal_provider_mismatch_invalidates_every_ratio() {
    let root = workspace_root();
    let scratch = std::env::temp_dir().join(format!(
        "fl_malloc_signal_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&scratch).unwrap();
    // Load a real DSO with no allocator. All host controls must still run,
    // and no failing candidate may reach a host allocation signal handler.
    let empty = scratch.join("empty.so");
    let build = Command::new("cc")
        .args(["-shared", "-fPIC", "-x", "c", "/dev/null", "-o"])
        .arg(&empty)
        .output()
        .unwrap();
    assert!(build.status.success(), "{build:?}");
    let check = |lib: &Path, run: &str, expected: i32| {
        let mut command = Command::new("bash");
        if run == "wrong-provider" {
            command
                .env_remove("FRANKENLIBC_LIB")
                .env_remove("FRANKENLIBC_TEST_LIBRARY")
                .env_remove("FRANKENLIBC_E2E_LIB_PATH")
                .env_remove("E2E_EXPECTED_LIBRARY_SHA256");
        }
        let output = command
            .arg(root.join("scripts/ld_preload_smoke.sh"))
            .arg("--allocator-work-only")
            .env("FRANKENLIBC_SMOKE_LIB_PATH", lib)
            .env("FRANKENLIBC_SMOKE_OUT_ROOT", &scratch)
            .env("FRANKENLIBC_SMOKE_RUN_ID", run)
            .env_remove("LD_PRELOAD")
            .env_remove("LD_AUDIT")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(expected), "{run}: {output:?}");
        let report = scratch.join(run).join("malloc-signal.json");
        let audit = Command::new("python3")
            .arg("-I")
            .arg("-c")
            .arg(
                r#"import json, sys
with open(sys.argv[1]) as f:
    report = json.load(f)
live = sys.argv[2] == "live"
common, stress, observed = (report[k] for k in ("common_work", "candidate_stress", "call_observations"))
assert [len(common), len(stress), len(observed)] == [18, 6, 8]
assert report["passed"] is live
assert len(report["errors"]) == (0 if live else 24), report["errors"]
assert {r["arm"] for r in common} == {"no-timer", "count"}
assert {(r["arm"], r["mode"]) for r in stress} == {("reentry", "strict"), ("reentry", "hardened")}
rows = common + stress + observed
host = [r for r in rows if r["mode"] == "host"]
assert len(host) == 8 and all(r["exit_code"] == 0 and r["worker_count"] == 8 for r in host)
assert all(r["arm"] != "reentry" and all(w["handler_allocations"] == 0 for w in r["workers"]) for r in host)
assert not any(r["ratio_eligible"] for r in stress + observed)
ratios = report["candidate_over_host_wall_time"]
if live:
    assert all(r["ratio_eligible"] for r in common)
    assert set(ratios) == {"no-timer", "count"}
    for r in observed:
        n = sum(w["handler_allocations"] for w in r["workers"])
        assert (n > 0) == (r["arm"] == "reentry")
        assert r["observed_calls"]["small_regular_bytes_frees"] == [9+n, 1000124, 200022662, 1000133+n]
else:
    assert not ratios and not any(r["ratio_eligible"] for r in rows)
    for r in rows:
        if r["mode"] != "host":
            assert r["exit_code"] == 2 and "allocation provider or arm mismatch" in r["stderr"]
print(sys.argv[2], "rows", len(rows), "errors", len(report["errors"]), "scored", sum(r["ratio_eligible"] for r in rows))
"#,
            )
            .arg(report)
            .arg(run)
            .output()
            .unwrap();
        assert!(audit.status.success(), "{run}: {audit:?}");
        print!("{}", String::from_utf8_lossy(&audit.stdout));
    };
    check(&empty, "wrong-provider", 1);
    // As in the fork/calloc test below, an explicitly supplied release ABI
    // requires the live run. A host-only run proves rejection only.
    if let Some(lib) = allocator_library(&root) {
        check(&lib, "live", 0);
    }
}

#[test]
fn malloc_mt_fork_and_calloc_live_preload_gate_passes() {
    let root = workspace_root();
    let lib = allocator_library(&root).or_else(|| {
        let release = root.join("target/release/libfrankenlibc_abi.so");
        release.is_file().then_some(release)
    });

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = std::env::temp_dir().join(format!(
        "fl_malloc_mt_calloc_gate_{}_{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&tmp).expect("temp dir creatable");

    let probe_c = tmp.join("probe_mt_calloc.c");
    let probe_bin = tmp.join("probe_mt_calloc");
    fs::write(
        &probe_c,
        r#"#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "allocator_provider.h"

#define WORKERS 4
#define OPS 200000L
#define RING 32

static pthread_barrier_t bar;
static unsigned char * volatile g_sig_ptr = NULL;
static unsigned char * volatile g_sig_small = NULL;
static volatile int g_sig_ok = 0;

static void *noop_native_thread(void *arg) { return arg; }

static void sigusr1_realloc_handler(int sig) {
    (void)sig;
    unsigned char *p = g_sig_ptr;
    unsigned char *q = (unsigned char *)realloc(p, 98304);
    unsigned char *s = g_sig_small;
    unsigned char *t = (unsigned char *)realloc(s, 1024);
    if (q != NULL && t != NULL) {
        int ok = 1;
        for (size_t i = 0; i < 65536; i += 257) {
            if (q[i] != (unsigned char)((i * 31u + 7u) & 0xffu)) {
                ok = 0;
                break;
            }
        }
        for (size_t i = 0; i < 256; i++) {
            if (t[i] != (unsigned char)((i * 17u + 3u) & 0xffu)) {
                ok = 0;
                break;
            }
        }
        g_sig_ptr = q;
        g_sig_small = t;
        g_sig_ok = ok;
    }
}

static void *worker(void *arg) {
    uint32_t st = (uint32_t)(uintptr_t)arg;
    void *ring[RING] = {0};
    pthread_barrier_wait(&bar);
    for (long i = 0; i < OPS; i++) {
        st ^= st << 13; st ^= st >> 17; st ^= st << 5;
        int slot = (int)(st & (RING - 1));
        size_t sz = 1 + ((st >> 5) % 4096);
        if (ring[slot]) free(ring[slot]);
        if ((i & 3) == 0) {
            unsigned char *p = (unsigned char *)calloc(1, sz);
            if (!p) abort();
            for (size_t k = 0; k < sz; k += (sz > 64 ? 17 : 1)) {
                if (p[k] != 0) {
                    fprintf(stderr, "non-zero calloc byte at sz=%zu off=%zu: 0x%02x\n", sz, k, p[k]);
                    abort();
                }
            }
            if (p[sz - 1] != 0) abort();
            memset(p, 0xA5, sz);
            ring[slot] = p;
        } else {
            unsigned char *p = (unsigned char *)malloc(sz);
            if (!p) abort();
            memset(p, 0x5A, sz < 64 ? sz : 64);
            p[sz - 1] = 0x5A;
            ring[slot] = p;
        }
    }
    for (int i = 0; i < RING; i++) free(ring[i]);
    return NULL;
}

int main(int argc, char **argv) {
    if (!allocator_provider_ok()) return 2;
    if (argc == 2 && strcmp(argv[1], "sig-realloc") == 0) {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = sigusr1_realloc_handler;
        if (sigaction(SIGUSR1, &sa, NULL) != 0) return 2;

        /* Phase 1: Pure single-threaded (!MULTI_THREADED) unlocked fallback-table path */
        for (int iter = 0; iter < 8; iter++) {
            unsigned char *old_free = (unsigned char *)malloc(65536);
            if (!old_free) return 3;
            free(old_free);
            unsigned char *buf = (unsigned char *)malloc(65536);
            unsigned char *sbuf = (unsigned char *)malloc(256);
            if (!buf || !sbuf) return 3;
            for (size_t i = 0; i < 65536; i++) buf[i] = (unsigned char)((i * 31u + 7u) & 0xffu);
            for (size_t i = 0; i < 256; i++) sbuf[i] = (unsigned char)((i * 17u + 3u) & 0xffu);
            g_sig_ok = 0;
            g_sig_ptr = buf;
            g_sig_small = sbuf;
            raise(SIGUSR1);
            if (!g_sig_ok) {
                fprintf(stderr, "ST signal handler realloc failed or lost payload bytes\n");
                return 4;
            }
        }

        /* Phase 2: Multi-threaded / native-thread path */
        pthread_t warm_th;
        if (pthread_create(&warm_th, NULL, noop_native_thread, NULL) != 0) return 2;
        if (pthread_join(warm_th, NULL) != 0) return 2;
        unsigned char *buf = (unsigned char *)malloc(65536);
        unsigned char *sbuf = (unsigned char *)malloc(256);
        if (!buf || !sbuf) return 3;
        for (size_t i = 0; i < 65536; i++) buf[i] = (unsigned char)((i * 31u + 7u) & 0xffu);
        for (size_t i = 0; i < 256; i++) sbuf[i] = (unsigned char)((i * 17u + 3u) & 0xffu);
        g_sig_ok = 0;
        g_sig_ptr = buf;
        g_sig_small = sbuf;
        raise(SIGUSR1);
        if (!g_sig_ok) {
            fprintf(stderr, "MT signal handler realloc failed or lost payload bytes\n");
            return 4;
        }
        printf("PASS: sig-realloc preserved payload\n");
        return 0;
    }

    /* Recycled dirty-slot calloc check across all small bins 1..32768 + >MAX_SMALL_SIZE up to 65536 */
    for (size_t sz = 1; sz <= 65536; sz = (sz < 64 ? sz + 1 : (sz < 4096 ? sz + 137 : sz + 2039))) {
        unsigned char *m = (unsigned char *)malloc(sz);
        if (!m) return 1;
        memset(m, 0xAA, sz);
        free(m);
        errno = EAGAIN;
        unsigned char *c = (unsigned char *)calloc(1, sz);
        if (!c || errno != EAGAIN) {
            fprintf(stderr, "calloc failed or clobbered errno at sz=%zu errno=%d\n", sz, errno);
            return 1;
        }
        for (size_t i = 0; i < sz; i++) {
            if (c[i] != 0) {
                fprintf(stderr, "dirty recycled calloc at sz=%zu i=%zu val=0x%02x\n", sz, i, c[i]);
                return 1;
            }
        }
        free(c);
    }

    /* Zero-size and 2^32 boundary checks */
    volatile size_t z0 = 0;
    volatile size_t huge_z = (size_t)-1;
    volatile size_t b32 = (size_t)1ULL << 32;
    void *z_a = calloc(z0, 64);
    void *z_b = calloc(64, z0);
    void *z_c = calloc(z0, huge_z);
    void *z_d = calloc(b32, z0);
    if (!z_a || !z_b || !z_c || !z_d) {
        fprintf(stderr, "zero-count calloc unexpectedly returned NULL\n");
        return 1;
    }
    free(z_a); free(z_b); free(z_c); free(z_d);

    /* Overflow check */
    errno = 0;
    volatile size_t huge = (size_t)-1;
    void *ov = calloc(huge, 2);
    if (ov != NULL || errno != ENOMEM) {
        fprintf(stderr, "overflow calloc failed: ov=%p errno=%d\n", ov, errno);
        return 1;
    }

    pthread_barrier_init(&bar, NULL, WORKERS);
    pthread_t th[WORKERS];
    for (int i = 0; i < WORKERS; i++) {
        if (pthread_create(&th[i], NULL, worker, (void *)(uintptr_t)(0x9e3779b9u * (unsigned)(i + 1))) != 0)
            return 1;
    }
    for (int i = 0; i < WORKERS; i++) {
        if (pthread_join(th[i], NULL) != 0) return 1;
    }
    pthread_barrier_destroy(&bar);
    printf("PASS: malloc_mt_and_calloc_gate verified\n");
    return 0;
}
"#,
    )
    .expect("probe_mt_calloc.c written");

    let st = Command::new("cc")
        .args([
            "-O2",
            "-fno-builtin",
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-pthread",
        ])
        .arg("-I")
        .arg(root.join("tests/integration"))
        .arg(&probe_c)
        .arg("-ldl")
        .arg("-o")
        .arg(&probe_bin)
        .status()
        .expect("cc probe_mt_calloc");
    assert!(st.success(), "failed compiling probe_mt_calloc.c");

    // 1. fixture_fork_mt byte-identical output vs host glibc in strict + hardened:
    let fork_bin = tmp.join("fixture_fork_mt");
    let st = Command::new("cc")
        .args(["-O2", "-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread"])
        .args(["-fno-builtin-malloc", "-fno-builtin-free"])
        .arg(root.join("tests/integration/fixture_fork_mt.c"))
        .arg("-ldl")
        .arg("-o")
        .arg(&fork_bin)
        .status()
        .expect("cc fixture_fork_mt");
    assert!(st.success(), "failed compiling fixture_fork_mt.c");

    // Keep timeout itself on the host. A loader that ignores LD_PRELOAD
    // must fail the in-process provider check before any stress work.
    let run = |program: &Path, candidate: Option<(&Path, &str)>| {
        let mut cmd = Command::new("timeout");
        cmd.args(["-k", "5", "90", "env"])
            .env_remove("LD_PRELOAD")
            .env_remove("LD_AUDIT")
            .env_remove("FRANKENLIBC_MODE")
            .env_remove("FRANKENLIBC_ALLOCATOR_RECORD");
        if let Some((library, mode)) = candidate {
            cmd.arg(format!("LD_PRELOAD={}", library.display()))
                .env("FRANKENLIBC_MODE", mode)
                .env("FRANKENLIBC_ALLOCATOR_PROVIDER", library);
        } else {
            cmd.env("FRANKENLIBC_ALLOCATOR_PROVIDER", "host");
        }
        cmd.arg(program);
        cmd
    };
    for program in [&fork_bin, &probe_bin] {
        let rejected = run(program, None)
            .env("FRANKENLIBC_ALLOCATOR_PROVIDER", program)
            .output()
            .expect("reject host fallback");
        assert_eq!(rejected.status.code(), Some(2), "{rejected:?}");
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("provider or mode mismatch"));
    }
    let host_fork = run(&fork_bin, None).output().expect("host fixture_fork_mt");
    assert!(
        host_fork.status.success(),
        "host fixture_fork_mt failed: {host_fork:?}"
    );
    let Some(lib) = lib else {
        return;
    };

    for mode in ["strict", "hardened"] {
        let cand = run(&fork_bin, Some((&lib, mode)))
            .output()
            .expect("candidate fixture_fork_mt");
        assert!(
            cand.status.success(),
            "fixture_fork_mt ({mode}) failed: {}",
            String::from_utf8_lossy(&cand.stderr)
        );
        assert_eq!(
            cand.stdout, host_fork.stdout,
            "fixture_fork_mt ({mode}) diverged from host glibc"
        );
    }

    for mode in ["strict", "hardened"] {
        for native_threads in ["0", "1"] {
            let out = run(&probe_bin, Some((&lib, mode)))
                .env("FRANKENLIBC_THREAD_NATIVE", native_threads)
                .output()
                .expect("probe_mt_calloc run");
            assert!(
                out.status.success(),
                "probe_mt_calloc ({mode}, native={native_threads}) failed:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                String::from_utf8_lossy(&out.stdout)
                    .contains("PASS: malloc_mt_and_calloc_gate verified"),
                "missing PASS banner in {mode} (native={native_threads})"
            );

            let sig_out = run(&probe_bin, Some((&lib, mode)))
                .arg("sig-realloc")
                .env("FRANKENLIBC_THREAD_NATIVE", native_threads)
                .output()
                .expect("probe_mt_calloc sig-realloc run");
            assert!(
                sig_out.status.success(),
                "probe_mt_calloc sig-realloc ({mode}, native={native_threads}) failed:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&sig_out.stdout),
                String::from_utf8_lossy(&sig_out.stderr)
            );
            assert!(
                String::from_utf8_lossy(&sig_out.stdout)
                    .contains("PASS: sig-realloc preserved payload"),
                "missing sig-realloc PASS banner in {mode} (native={native_threads})"
            );
        }
    }
}
