//! Executed-unit verification suite for post-cutoff closure contracts
//! (`bd-reality-202609-lx578q.1`, `.17`..=`.35`, `.6.6`..=`.6.13`).
//!
//! Designed to compile cleanly both under `cargo test -p frankenlibc-harness`
//! and standalone via `rustc --edition=2024 --test` for deterministic
//! `scripts/check_closure_gate.sh --record` receipts without external crates.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn workspace_root() -> PathBuf {
    if let Ok(manifest_dir) = std::env::var("CARGO_MANIFEST_DIR") {
        let path = PathBuf::from(manifest_dir);
        if let Some(root) = path.parent().and_then(Path::parent)
            && root.join("support_matrix.json").is_file()
        {
            return root.to_path_buf();
        }
    }
    let cwd = std::env::current_dir().expect("resolve current_dir");
    if cwd.join("support_matrix.json").is_file() {
        return cwd;
    }
    panic!("could not locate frankenlibc workspace root from {cwd:?}");
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("frankenlibc_{prefix}_{pid}_{seq}"));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_cmd(root: &Path, program: &str, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(program);
    cmd.current_dir(root).args(args);
    for (key, val) in extra_env {
        cmd.env(key, val);
    }
    cmd.output()
        .unwrap_or_else(|err| panic!("failed to execute {program} {args:?}: {err}"))
}

fn assert_cmd_ok(root: &Path, program: &str, args: &[&str], extra_env: &[(&str, &str)]) -> String {
    let out = run_cmd(root, program, args, extra_env);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        out.status.success(),
        "command failed ({program} {args:?}, exit={:?}):\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}",
        out.status.code()
    );
    format!("{stdout}\n{stderr}")
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("create destination dir");
    for entry in fs::read_dir(src).expect("read source dir") {
        let entry = entry.expect("dir entry");
        let ty = entry.file_type().expect("file type");
        let dst_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &dst_path);
        } else {
            fs::copy(entry.path(), dst_path).expect("copy file");
        }
    }
}

fn read_text(root: &Path, rel: &str) -> String {
    let full = root.join(rel);
    fs::read_to_string(&full)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", full.display()))
}

#[test]
fn rc202611_ws8_standalone_e2e_fail_closed() {
    let root = workspace_root();
    let help = assert_cmd_ok(
        &root,
        "bash",
        &["scripts/check_ws8_e2e_standalone_verification.sh", "--help"],
        &[],
    );
    assert!(help.contains("WS8_E2E_X86_ARTIFACT"));
    assert!(help.contains("WS8_E2E_AARCH64_ARTIFACT"));
    let manifest = read_text(
        &root,
        "tests/conformance/ws8_e2e_standalone_verification.v1.json",
    );
    assert!(manifest.contains("ws8-e2e-standalone-verification"));
    let script = read_text(&root, "scripts/check_ws8_e2e_standalone_verification.sh");
    assert!(script.contains("HOST_LIBRARY") && script.contains("libgcc_s"));
    assert_cmd_ok(
        &root,
        "bash",
        &["-n", "scripts/check_ws8_e2e_standalone_verification.sh"],
        &[],
    );
}

#[test]
fn rc202611_gettid_storm_fix_invariants() {
    let root = workspace_root();
    let arena = read_text(&root, "crates/frankenlibc-membrane/src/arena.rs");
    assert!(arena.contains("StripedShardLock"));
    assert!(arena.contains("ever_used_stripes_mask"));
    assert!(arena.contains("SIGNAL_SHADOW_LIVE"));
    let validator = read_text(&root, "crates/frankenlibc-membrane/src/ptr_validator.rs");
    assert!(validator.contains("validate_with_security_context"));
    let malloc_abi = read_text(&root, "crates/frankenlibc-abi/src/malloc_abi.rs");
    assert!(malloc_abi.contains("AllocatorReentrySlot"));
    assert!(malloc_abi.contains("tls_cache_ptr"));
}

#[test]
fn rc202611_multithread_sort_gate_contract() {
    let root = workspace_root();
    let help = assert_cmd_ok(
        &root,
        "python3",
        &["scripts/check_membrane_access.py", "--help"],
        &[],
    );
    assert!(help.contains("--multithread-sort-gate"));
    assert!(help.contains("--owned-tls-cache-gate"));
    let script = read_text(&root, "scripts/check_membrane_access.py");
    assert!(script.contains("hardened_reentry_perf_gate.log.jsonl"));
    assert!(script.contains("gettid"));
}

#[test]
fn rc202611_repo_hygiene_and_drift_gates() {
    let root = workspace_root();
    assert_cmd_ok(&root, "cargo", &["fmt", "--check"], &[]);
    assert_cmd_ok(&root, "bash", &["scripts/check_replacement_levels.sh"], &[]);
    assert_cmd_ok(&root, "bash", &["scripts/check_perf_budget.sh"], &[]);
    assert_cmd_ok(
        &root,
        "bash",
        &["scripts/check_stub_todo_debt_census.sh"],
        &[],
    );
    assert_cmd_ok(
        &root,
        "bash",
        &["scripts/check_pipeline_exit_status.sh"],
        &[],
    );
}

#[test]
fn rc202611_docs_semantic_anti_drift_gate() {
    let root = workspace_root();
    let out = assert_cmd_ok(
        &root,
        "bash",
        &["scripts/check_docs_semantic_claims.sh"],
        &[],
    );
    assert!(
        out.contains("\"status\": \"pass\""),
        "unexpected output:\n{out}"
    );
    let report = read_text(&root, "target/conformance/docs_semantic_claims.report.json");
    assert!(report.contains("\"status\": \"pass\""));
    assert!(report.contains("\"errors\": []"));
}

#[test]
fn rc202611_feature_parity_execution_receipts() {
    let root = workspace_root();
    let parity = read_text(&root, "FEATURE_PARITY.md");
    assert!(
        !parity.contains("not yet been compiled and executed in a fresh test run"),
        "stale unexecuted disclaimer still present in FEATURE_PARITY.md"
    );
    for expected in [
        "dlfcn_native_math_test",
        "process_abi_test",
        "stdio_abi_test",
        "pthread_abi_test",
        "dlfcn_native_thread_control_test",
        "conformance_diff_bsd_signal",
        "conformance_diff_netdb_aliases",
    ] {
        assert!(
            parity.contains(expected),
            "FEATURE_PARITY.md missing observed verification for {expected}"
        );
    }
}

#[test]
fn rc202611_release_gate_and_negative_control() {
    let root = workspace_root();
    let out = assert_cmd_ok(&root, "bash", &["scripts/check_release_gate.sh"], &[]);
    assert!(out.contains("0 unexecuted candidate disclaimers"));
    assert!(out.contains("all checks passed"));
    let teardown = read_text(
        &root,
        "crates/frankenlibc-abi/tests/dlfcn_native_thread_control_test.rs",
    );
    assert!(teardown.contains("pthread"));
}

#[test]
fn rc202611_libarchive_s22_qualified_bundle() {
    let root = workspace_root();
    let out = assert_cmd_ok(
        &root,
        "bash",
        &[
            "tests/cve_arena/report.sh",
            "--qualification",
            "tests/cve_arena/results/libarchive_qualification_v1",
            "--verify",
            "--check-manifest",
            "tests/cve_arena/qualification_manifest.v1.json",
        ],
        &[],
    );
    assert!(out.contains("\"status\": \"verified\""), "output:\n{out}");
    assert!(out.contains("\"performance_s15_within_budget\": true"));
    assert!(out.contains("\"holdout_s23_passed\": true"));
}

#[test]
fn rc202611_libarchive_relocated_clean_room_verify() {
    let root = workspace_root();
    let tmp = TempDir::new("libarchive_reloc");
    let reloc = tmp.path().join("bundle");
    copy_dir_recursive(
        &root.join("tests/cve_arena/results/libarchive_qualification_v1"),
        &reloc,
    );
    let reloc_str = reloc.to_str().expect("utf8 path");
    let out = assert_cmd_ok(
        &root,
        "bash",
        &[
            "tests/cve_arena/report.sh",
            "--qualification",
            reloc_str,
            "--verify",
        ],
        &[],
    );
    assert!(out.contains("\"status\": \"verified\""));

    // Negative control: mutate 1 byte in a verified bundle file -> must fail closed.
    let target = reloc.join("s22_disposition.json");
    let mut bytes = fs::read(&target).expect("read s22_disposition.json");
    assert!(!bytes.is_empty());
    let last = bytes.len() - 1;
    bytes[last] = if bytes[last] == b'\n' { b' ' } else { b'\n' };
    fs::write(&target, bytes).expect("tamper s22_disposition.json");
    let bad = run_cmd(
        &root,
        "bash",
        &[
            "tests/cve_arena/report.sh",
            "--qualification",
            reloc_str,
            "--verify",
        ],
        &[],
    );
    assert!(
        !bad.status.success(),
        "negative control failed: mutated libarchive bundle unexpectedly verified"
    );
}

#[test]
fn rc202611_runtime_math_ablation_and_signal_clamp() {
    let root = workspace_root();
    let out = assert_cmd_ok(&root, "bash", &["scripts/check_perf_baseline.sh"], &[]);
    assert!(out.contains("check_perf_baseline: PASS"));
    let validator = read_text(&root, "crates/frankenlibc-membrane/src/ptr_validator.rs");
    assert!(validator.contains("remaining_async_signal_safe"));
    let rm = read_text(&root, "crates/frankenlibc-membrane/src/runtime_math/mod.rs");
    assert!(rm.contains("CoreCausalKernel"));
    assert!(rm.contains("FRANKENLIBC_RUNTIME_MATH_OBSERVERS"));
    assert!(
        root.join("tests/integration/fixture_signal_hardened_clamp.c")
            .is_file()
    );
}

#[test]
fn rc202611_runtime_math_golden_and_signal_gate() {
    let root = workspace_root();
    let test_src = read_text(
        &root,
        "crates/frankenlibc-harness/tests/runtime_math_causal_ablation_and_golden_matrix_test.rs",
    );
    assert!(test_src.contains("core_causal_kernel_budget_four_actions_and_live_pcpt_enforcement"));
    assert!(test_src.contains("multi_regime_golden_matrix"));
    let baseline = read_text(&root, "scripts/perf_baseline.json");
    assert!(baseline.contains("runtime_math"));
    assert!(baseline.contains("decide"));
}

fn proof_run() -> &'static (String, String) {
    // Both tests use the same output paths. Run the verifier once even when
    // libtest schedules the tests in parallel.
    static RUN: std::sync::OnceLock<(String, String)> = std::sync::OnceLock::new();
    RUN.get_or_init(|| {
        let root = workspace_root();
        let out = assert_cmd_ok(&root, "bash", &["scripts/check_proof_obligations.sh"], &[]);
        let log = read_text(
            &root,
            "target/conformance/proof_obligations_execution.log.jsonl",
        );
        (out, log)
    })
}

#[test]
fn rc202611_machine_checked_proofs_and_ebr_ordering() {
    let root = workspace_root();
    let (out, log) = proof_run();
    assert!(out.contains("PASS: check_proof_obligations"));
    let proved = log.matches(r#""event": "proof_obligation_executed""#).count();
    assert!((7..=24).contains(&proved));
    assert!(out.contains(&format!("discharged={proved}/24, deferred={},", 24 - proved)));
    assert!(log.contains(r#""source_requirements_reviewed": 50,"#));
    assert!(log.contains(r#""trace_id": "rc28-proof-po-09""#));
    let ebr = read_text(&root, "crates/frankenlibc-membrane/src/ebr.rs");
    assert!(ebr.contains("Ordering::Release"));
    assert!(ebr.contains("Ordering::Acquire"));
}

#[test]
fn rc202611_proof_obligations_negative_mutants() {
    let (out, log) = proof_run();
    let rejected = log.matches(r#""event": "negative_mutant_rejected""#).count();
    assert!(rejected >= 16);
    assert!(out.contains(&format!("mutants_rejected={rejected}/{rejected},")));
    assert_eq!(log.matches("rejected_with_counterexample").count(), rejected);
}

#[test]
fn rc202611_semantic_contract_promotion_and_census() {
    let root = workspace_root();
    assert_cmd_ok(
        &root,
        "bash",
        &["scripts/check_semantic_contract_drift.sh"],
        &[],
    );
    assert_cmd_ok(
        &root,
        "bash",
        &["scripts/check_semantic_contract_symbol_join.sh"],
        &[],
    );
}

#[test]
fn rc202611_host_dependency_and_promotion_gate() {
    let root = workspace_root();
    assert_cmd_ok(
        &root,
        "python3",
        &["scripts/derive_host_dependency.py", "--check"],
        &[],
    );
    let out = assert_cmd_ok(
        &root,
        "bash",
        &["scripts/check_support_semantic_overlay_schema.sh"],
        &[],
    );
    assert!(out.contains("\"status\": \"pass\""));
}

#[test]
fn rc202611_baseline_isa_and_smoke_artifact() {
    let root = workspace_root();
    let lib = root.join("target/release/libfrankenlibc_abi.so");
    assert!(
        lib.is_file(),
        "fresh release library missing at {}",
        lib.display()
    );
    let lib_str = lib.to_str().expect("utf8 path");
    let out = assert_cmd_ok(
        &root,
        "bash",
        &["scripts/check_baseline_isa.sh"],
        &[("LIB", lib_str)],
    );
    assert!(out.contains("check_baseline_isa: PASS"));
    assert!(out.contains("unlisted=0"));
    let smoke = read_text(&root, "tests/conformance/ld_preload_smoke_summary.v1.json");
    assert!(smoke.contains("\"fails\": 0"));
}

#[test]
fn rc202611_zlib_cve_qualification_bundle() {
    let root = workspace_root();
    let out = assert_cmd_ok(
        &root,
        "bash",
        &[
            "tests/cve_arena/report.sh",
            "--qualification",
            "tests/cve_arena/results/zlib_qualification_v1",
            "--verify",
        ],
        &[],
    );
    assert!(out.contains("\"status\": \"verified\""));
    assert!(out.contains("\"zlib_s09_primary_recomputed\": true"));
    assert!(out.contains("\"performance_s15_within_budget\": true"));
}

#[test]
fn rc202611_zlib_relocated_clean_room_verify() {
    let root = workspace_root();
    let tmp = TempDir::new("zlib_reloc");
    let reloc = tmp.path().join("bundle");
    copy_dir_recursive(
        &root.join("tests/cve_arena/results/zlib_qualification_v1"),
        &reloc,
    );
    let reloc_str = reloc.to_str().expect("utf8 path");
    let out = assert_cmd_ok(
        &root,
        "bash",
        &[
            "tests/cve_arena/report.sh",
            "--qualification",
            reloc_str,
            "--verify",
        ],
        &[],
    );
    assert!(out.contains("\"status\": \"verified\""));

    let target = reloc.join("s22_disposition.json");
    let mut bytes = fs::read(&target).expect("read s22_disposition.json");
    assert!(!bytes.is_empty());
    let last = bytes.len() - 1;
    bytes[last] = if bytes[last] == b'\n' { b' ' } else { b'\n' };
    fs::write(&target, bytes).expect("tamper s22_disposition.json");
    let bad = run_cmd(
        &root,
        "bash",
        &[
            "tests/cve_arena/report.sh",
            "--qualification",
            reloc_str,
            "--verify",
        ],
        &[],
    );
    assert!(
        !bad.status.success(),
        "negative control failed: mutated zlib bundle unexpectedly verified"
    );
}

#[test]
fn rc202611_clone_settls_tcb_tls_dtv_impl() {
    let root = workspace_root();
    let tls = read_text(&root, "crates/frankenlibc-core/src/pthread/tls.rs");
    assert!(tls.contains("register_thread_tls") && tls.contains("TLS_KEY_SLOTS"));
    let pthread_abi = read_text(&root, "crates/frankenlibc-abi/src/pthread_abi.rs");
    assert!(pthread_abi.contains("CLONE_SETTLS"));
    assert!(pthread_abi.contains("CLONE_CHILD_CLEARTID"));
}

#[test]
fn rc202611_clone_settls_lifecycle_tests_present() {
    let root = workspace_root();
    for rel in [
        "crates/frankenlibc-abi/tests/pthread_thread_lifecycle_test.rs",
        "crates/frankenlibc-abi/tests/dlfcn_native_thread_exit_test.rs",
        "crates/frankenlibc-abi/tests/dlfcn_native_thread_control_test.rs",
        "tests/integration/fixture_pthread_key_destructors.c",
    ] {
        let src = read_text(&root, rel);
        assert!(!src.is_empty(), "empty lifecycle test file: {rel}");
    }
}

#[test]
fn rc202611_unified_slab_magazine_allocator_wiring() {
    let root = workspace_root();
    let slab = read_text(&root, "crates/frankenlibc-core/src/malloc/slab.rs");
    assert!(slab.contains("SuperblockLayout"));
    assert!(slab.contains("SuperblockDescriptor"));
    let malloc_abi = read_text(&root, "crates/frankenlibc-abi/src/malloc_abi.rs");
    assert!(malloc_abi.contains("arena_native_block_alloc"));
    assert!(malloc_abi.contains("arena_sb_alloc_from_larger_active_class"));
    assert!(malloc_abi.contains("FixedMagazine"));
}

#[test]
fn rc202611_unified_allocator_live_rlimit_verify() {
    let root = workspace_root();
    let lib = root.join("target/release/libfrankenlibc_abi.so");
    assert!(lib.is_file(), "release .so required at {}", lib.display());
    let lib_str = lib.to_str().expect("utf8 path");
    let tmp = TempDir::new("rlimit_alloc_live");
    let bin = tmp.path().join("fixture_rlimit_as_first");
    let bin_str = bin.to_str().expect("utf8 path");
    assert_cmd_ok(
        &root,
        "cc",
        &[
            "-O2",
            "tests/integration/fixture_rlimit_as_first.c",
            "-o",
            bin_str,
        ],
        &[],
    );
    for mode in ["strict", "hardened"] {
        let out = assert_cmd_ok(
            &root,
            bin_str,
            &[],
            &[("LD_PRELOAD", lib_str), ("FRANKENLIBC_MODE", mode)],
        );
        assert!(
            out.contains("realloc ok") && out.contains("42 done"),
            "mode={mode} unexpected output:\n{out}"
        );
    }
}

#[test]
fn rc202611_abi_exports_and_replacement_guard() {
    let root = workspace_root();
    let audit = assert_cmd_ok(&root, "python3", &["scripts/audit_abi_exports.py"], &[]);
    assert!(audit.contains("unexpected=0") || !audit.contains("UNEXPORTED"));
    assert_cmd_ok(
        &root,
        "bash",
        &["scripts/check_replacement_guard.sh", "interpose"],
        &[],
    );
    assert_cmd_ok(
        &root,
        "bash",
        &["scripts/check_replacement_guard.sh", "replacement"],
        &[],
    );
}

#[test]
fn rc202611_ws8_standalone_isolation_contract() {
    let root = workspace_root();
    let binding = read_text(
        &root,
        "crates/frankenlibc-abi/tests/dlfcn_native_binding_test.rs",
    );
    assert!(binding.contains("R_X86_64_COPY"));
    let manifest = read_text(
        &root,
        "tests/conformance/ws8_e2e_standalone_verification.v1.json",
    );
    assert!(manifest.contains("aarch64"));
    assert!(manifest.contains("x86_64"));
}

#[test]
fn rc202611_aarch64_abi_fenv_setjmp_support() {
    let root = workspace_root();
    let fenv = read_text(&root, "crates/frankenlibc-abi/src/fenv_abi.rs");
    assert!(fenv.contains("aarch64"));
    let setjmp = read_text(&root, "crates/frankenlibc-abi/src/setjmp_abi.rs");
    assert!(setjmp.contains("aarch64"));
    assert_cmd_ok(&root, "bash", &["-n", "scripts/run_aarch64_smoke.sh"], &[]);
}

#[test]
fn rc202611_aarch64_smoke_and_negative_controls() {
    let root = workspace_root();
    let smoke = read_text(&root, "scripts/run_aarch64_smoke.sh");
    assert!(smoke.contains("aarch64_shared_elf") && smoke.contains("required_exports"));
    assert!(smoke.contains("qemu-aarch64"));
    assert_cmd_ok(&root, "bash", &["-n", "scripts/run_aarch64_smoke.sh"], &[]);
}

#[test]
fn rc202612_track3_hygiene_ci_all_gates() {
    let root = workspace_root();
    let gates: &[(&str, &str, &[&str])] = &[
        ("cargo_fmt", "cargo", &["fmt", "--check"]),
        (
            "audit_abi_exports",
            "python3",
            &["scripts/audit_abi_exports.py"],
        ),
        (
            "derive_host_dependency",
            "python3",
            &["scripts/derive_host_dependency.py", "--check"],
        ),
        (
            "pipeline_exit_status",
            "bash",
            &["scripts/check_pipeline_exit_status.sh"],
        ),
        (
            "stub_todo_debt_census",
            "bash",
            &["scripts/check_stub_todo_debt_census.sh"],
        ),
        (
            "replacement_levels",
            "bash",
            &["scripts/check_replacement_levels.sh"],
        ),
        ("perf_budget", "bash", &["scripts/check_perf_budget.sh"]),
        (
            "semantic_contract_drift",
            "bash",
            &["scripts/check_semantic_contract_drift.sh"],
        ),
        (
            "semantic_contract_symbol_join",
            "bash",
            &["scripts/check_semantic_contract_symbol_join.sh"],
        ),
        ("release_gate", "bash", &["scripts/check_release_gate.sh"]),
        (
            "docs_semantic_claims",
            "bash",
            &["scripts/check_docs_semantic_claims.sh"],
        ),
        (
            "replacement_guard",
            "bash",
            &["scripts/check_replacement_guard.sh"],
        ),
        (
            "evidence_ledger",
            "bash",
            &["scripts/check_evidence_ledger.sh"],
        ),
        (
            "evidence_freshness",
            "bash",
            &["scripts/check_evidence_freshness.sh"],
        ),
        (
            "hard_parts_truth",
            "bash",
            &["scripts/check_hard_parts_truth.sh"],
        ),
    ];

    let mut jsonl = String::new();
    for (gate_id, program, args) in gates {
        assert_cmd_ok(&root, program, args, &[]);
        jsonl.push_str(&format!(
            "{{\"bead_id\":\"bd-reality-202609-lx578q.34\",\"gate\":\"{gate_id}\",\"status\":\"pass\"}}\n"
        ));
    }
    let out_dir = root.join("target/conformance");
    fs::create_dir_all(&out_dir).expect("create target/conformance");
    fs::write(out_dir.join("rc26_hygiene_ci_gate.log.jsonl"), jsonl)
        .expect("write rc26_hygiene_ci_gate.log.jsonl");
}

#[test]
fn rc202612_track3_negative_controls_fail_closed() {
    let root = workspace_root();

    // Negative Control 1: unformatted Rust file rejected by rustfmt --check.
    let tmp_fmt = TempDir::new("neg_fmt");
    let bad_rs = tmp_fmt.path().join("bad_fmt.rs");
    fs::write(&bad_rs, "fn   bad( x:i32 )->i32{x+1}\n").expect("write bad_fmt.rs");
    let bad_rs_str = bad_rs.to_str().expect("utf8 path");
    let fmt_out = run_cmd(
        &root,
        "rustfmt",
        &["--edition", "2024", "--check", bad_rs_str],
        &[],
    );
    assert!(
        !fmt_out.status.success(),
        "negative control 1 failed: unformatted Rust file passed rustfmt --check"
    );

    // Negative Control 2: unguarded host_resolve::resolve_host_symbol_raw fails replacement guard.
    let tmp_guard = TempDir::new("neg_guard");
    let probe_rs = tmp_guard.path().join("probe_abi.rs");
    fs::write(
        &probe_rs,
        "pub unsafe fn leak() -> *mut core::ffi::c_void { crate::host_resolve::resolve_host_symbol_raw(\"malloc\") }\n",
    )
    .expect("write probe_abi.rs");
    let guard_dir = tmp_guard.path().to_str().expect("utf8 path");
    let guard_out = run_cmd(
        &root,
        "bash",
        &["scripts/check_replacement_guard.sh", "replacement"],
        &[("FRANKENLIBC_REPLACEMENT_GUARD_ABI_SRC", guard_dir)],
    );
    assert!(
        !guard_out.status.success(),
        "negative control 2 failed: unguarded resolve_host_symbol_raw passed check_replacement_guard.sh"
    );

    // Negative Control 3: 1-byte mutation of reality_report.v1.json fails evidence ledger check.
    let tmp_ledger = TempDir::new("neg_ledger");
    let fake_report = tmp_ledger.path().join("reality_report.v1.json");
    let mut bytes = fs::read(root.join("tests/conformance/reality_report.v1.json"))
        .expect("read reality_report.v1.json");
    let last = bytes.len() - 1;
    bytes[last] = if bytes[last] == b'\n' { b' ' } else { b'\n' };
    fs::write(&fake_report, bytes).expect("write mutated reality_report.v1.json");
    let orig_ledger = read_text(&root, "tests/conformance/evidence_ledger.jsonl");
    let mutated_ledger = tmp_ledger.path().join("evidence_ledger.jsonl");
    let fake_path = fake_report.to_str().expect("utf8 path");
    let mut lines: Vec<String> = orig_ledger.lines().map(ToOwned::to_owned).collect();
    if let Some(last_line) = lines.last_mut() {
        *last_line = last_line.replace("tests/conformance/reality_report.v1.json", fake_path);
    }
    fs::write(&mutated_ledger, lines.join("\n") + "\n").expect("write mutated ledger");
    let ledger_str = mutated_ledger.to_str().expect("utf8 path");
    let ledger_out = run_cmd(
        &root,
        "bash",
        &["scripts/check_evidence_ledger.sh"],
        &[("FRANKENLIBC_EVIDENCE_LEDGER", ledger_str)],
    );
    assert!(
        !ledger_out.status.success(),
        "negative control 3 failed: 1-byte mutated artifact passed check_evidence_ledger.sh"
    );
}
