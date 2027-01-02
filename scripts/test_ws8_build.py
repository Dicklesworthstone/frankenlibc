"""Receipt and installed-provider controls. No synthetic input qualifies a release."""

import ctypes
import hashlib
import io
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import tomllib
import unittest
from collections import Counter
from contextlib import closing, redirect_stderr
from pathlib import Path

import runtime_math_admission_gate as admission
import startup_workload
import ws8_build
import check_membrane_access as bench
from check_membrane_access import paired_latency
from link_standalone import INTERPRETER_ALIASES, PACKAGED_SONAMES, installed_runtime, link_providers
from ws8_build import (
    ARM_INTERPOSE_COMMAND,
    ARM_LIBRARY_COMMAND,
    ARM_LOADER_COMMAND,
    CODEGEN_INPUTS,
    CODEGEN_MANIFEST,
    COMPILER_DRIVER,
    FEATURES,
    INTERPOSE_LIB,
    LIBRARY_COMMAND,
    LOADER_COMMAND,
    MAX_RELEASE_RSS_KIB,
    REQUIRED_PROVIDERS,
    ROOT,
    RUSTC_WRAPPER,
    arm_cross_fields,
    arm_cross_request,
    audit_staged_library,
    build_interpose,
    build_outputs,
    build_standalone_probe,
    build_workload_probe,
    caller_receipt,
    check_build_outputs,
    check_compiler_codegen,
    check_dpkg_ownership,
    check_workload_maps,
    cli_pipeline_workload,
    compiler_codegen,
    compiler_measurements,
    coreutils_program,
    corpus_summary,
    dependency_issues,
    digest,
    evaluate_probe,
    failed_standalone_sample,
    fixture_commands,
    fixture_inputs,
    fixture_test_binary,
    installed_pair,
    interpose_args,
    mapping_issues,
    measure_standalone,
    median_sample,
    package_inputs,
    pipeline_programs,
    prepare_fixture,
    probe_build_matches,
    probe_link,
    receive_build,
    release_measurement_ok,
    release_workers,
    run_abi_compiler,
    run_arm_cross_link,
    run_cmd,
    run_program,
    select_release_worker,
    source_identity,
    sqlite_step,
    sqlite_wal_workload,
    stage_app_libraries,
    stage_runtime,
    standalone_build_metrics,
    standalone_commands,
    valid_probe_elf,
    verify_arm_cross_links,
    verify_codegen_pair,
    verify_installed_runtime,
    verify_interpose_build,
    verify_interpose_output,
    verify_pair,
    verify_standalone_build,
    worker_record,
    workload_link_inputs,
    workload_maps,
    workload_process,
    wrong_libm_rejected,
)


def release_elf():
    return dict(tls_bytes=128, tls_relocation="R_X86_64_TLSDESC", descriptor_count=2,
                relro_bytes=1024, nx_stack=True, bind_now=True, needed=[],
                dynamic_imports={"required": [], "weak": []},
                allocator_symbols=["malloc", "calloc", "free", "realloc", "malloc_abi", "frankenlibc_membrane"],
                allocator_tls_get_addr=[])


def receipt_libm():
    # A real, versioned ELF for the x86-64 receipt parser. Never execute it as libc.
    candidates = [Path("/usr/x86_64-linux-gnu/lib/libm.so.6"), Path("/usr/lib/x86_64-linux-gnu/libm.so.6")]
    candidates.extend(Path(line.split(maxsplit=5)[5]) for line in Path("/proc/self/maps").read_text().splitlines()
                      if line.endswith("/libm.so.6"))
    for path in candidates:
        if path.is_file():
            with path.open("rb") as stream:
                if stream.read(20)[16:20] == b"\x03\x00\x3e\x00":
                    return path
    raise FileNotFoundError("receipt tests require x86-64 libm.so.6")


def receipt_inventory(library, profile):
    """Use actual definitions in the unit fixtures for worker metadata."""
    sha, table = ws8_build.read_library(library)
    arch, symbols, versions = ws8_build.parse_elf(table)
    return dict(
        schema_version="abi_audit.v1", profile=f"{profile}-release-linux-{arch}", arch=arch, library_sha256=sha,
        exports=[dict(key._asdict(), size=size, matched=True) for key, size in symbols.items()],
        version_definitions=sorted(versions), name_drift=dict(missing=[], unexpected=[], changed=[]),
        errors=[], missing=[], inventory_errors=[], release_elf=release_elf(),
        summary=dict(entries=len(symbols), expected_entries=len(symbols), errors=0,
                     by_kind=dict(Counter(key.kind for key in symbols)), base_names=len({key.name for key in symbols})),
    )


class PrintfRoutes(unittest.TestCase):
    """Parser controls only. The live comparison is check_stdio_native.sh --printf-routes."""

    def setUp(self):
        self.rows = []
        samples = [
            ("HELLO", "none", b"HELLO"), ("L%%L", "none", b"L%L"),
            ("%.2f", "double", b"1.25"), ("%.18Lf", "long-double", b"1.000000000000000001"),
            ("A%cB", "int", b"A\0B"), ("HELLO%n", "int*", b"HELLO"),
        ]
        for symbol in ("sprintf", "snprintf"):
            cases = samples if symbol == "sprintf" else samples + [("%d", "int", b"12345")] * 4
            for i, (fmt, arg, value) in enumerate(cases):
                cap = [64] * 6 + [0, 0, 6, 3]
                dst = "null" if i == 6 else "live"
                output = value[:cap[i] - 1] + b"\0" if cap[i] else b""
                data = (b"Z" + output).ljust(66, b"Z")
                self.rows.append([symbol, i, fmt, arg, cap[i], dst, len(value),
                                  0, 5 if i == 5 else -1, data.hex()])

    def parse(self, rows):
        return ws8_build.printf_route_rows(
            b"".join(("\t".join(map(str, row)) + "\n").encode() for row in rows))

    def test_require_complete_distinct_calls(self):
        self.assertEqual(len(self.parse(self.rows)), 16)
        for rows in ([], self.rows[:-1], self.rows + self.rows[:1]):
            with self.assertRaises(ValueError):
                self.parse(rows)

    def test_reject_substitutions_even_if_counts_and_writes_match(self):
        for index, field, value in [(0, 0, "snprintf"), (0, 2, "HEO"), (3, 3, "double"),
                                    (12, 5, "live"), (13, 5, "null"), (12, 4, 1),
                                    (13, 6, 0), (1, 7, 1), (5, 8, -1), (14, 4, 5)]:
            with self.subTest(index=index, field=field), self.assertRaises(ValueError):
                rows = [r.copy() for r in self.rows]
                rows[index][field] = value
                self.parse(rows)

    def test_reject_changed_bytes_and_sentinels(self):
        for index, offset in [(0, 0), (0, 2), (4, 2), (4, 4), (5, 65), (13, 1), (15, 4)]:
            with self.subTest(index=index, offset=offset), self.assertRaises(ValueError):
                rows = [r.copy() for r in self.rows]
                data = bytearray.fromhex(rows[index][-1])
                data[offset] ^= 1
                rows[index][-1] = data.hex()
                self.parse(rows)


class ReleasePreflight(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("CREATE TABLE telemetry_snapshots "
                        "(id INTEGER PRIMARY KEY, worker_id TEXT, timestamp INTEGER, memory_available_mb INTEGER)")
        self.worker = {"id": "builder", "status": "healthy", "circuit_state": "closed",
                       "used_slots": 1, "total_slots": 2, "pressure_state": "healthy",
                       "pressure_telemetry_fresh": True, "pressure_build_disk_free_gb": 20,
                       "pressure_disk_free_ratio": 0.20}
        self.daemon = {"admission": {"admission_closed": False}, "workers": [self.worker]}
        self.reports = [{"id": "builder", "capabilities": {}}]

    def sample(self, stamp, ram):
        self.db.execute("INSERT INTO telemetry_snapshots VALUES (NULL, 'builder', ?, ?)", (stamp, ram))

    def reason(self, now=200):
        return release_workers(self.daemon, self.db, now, set(), self.reports)[0]["reason"]

    def test_standalone_loader_needs_target_on_the_pinned_nightly(self):
        channel = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
        source = f"{channel}-x86_64-unknown-linux-gnu:rust-src"
        target = f"{channel}-x86_64-unknown-linux-gnu:rust-std-aarch64-unknown-linux-gnu"
        arm = ws8_build.standalone_rust_components("aarch64")
        native = ws8_build.standalone_rust_components("x86_64")
        self.assertEqual(arm, [source, target])
        self.assertEqual(native, [source])
        self.sample(200, 32768)
        self.reports[0]["capabilities"]["rustup_components"] = [
            source, target.replace(channel, "nightly-other"), target.removesuffix("gnu") + "musl",
        ]
        self.daemon["workers"].append(dict(self.worker, id="idle", pressure_disk_free_ratio=0.15))
        self.db.execute("INSERT INTO telemetry_snapshots VALUES (NULL, 'idle', 200, 16384)")
        self.reports.append({"id": "idle", "capabilities": {"rustup_components": [source, target]}})
        rows = release_workers(self.daemon, self.db, 200, set(), self.reports, required_components=arm)
        self.assertEqual(rows[0]["reason"], "missing_standalone_rust_components")
        self.assertEqual(rows[0]["missing_rust_components"], [target])
        self.assertEqual(select_release_worker(rows)["worker_id"], "idle")
        pinned = release_workers(self.daemon, self.db, 200, {"builder"}, self.reports, required_components=arm)
        self.assertIsNone(select_release_worker(pinned))
        rows = release_workers(self.daemon, self.db, 200, set(), self.reports, required_components=native)
        self.assertEqual(select_release_worker(rows)["worker_id"], "builder")

    def test_standalone_requires_positive_component_evidence(self):
        self.sample(200, 32768)
        required = ws8_build.standalone_rust_components("x86_64")
        for value in (None, [], required[0], {required[0]: True}, [None, {}]):
            with self.subTest(value=value):
                self.reports[0]["capabilities"]["rustup_components"] = value
                rows = release_workers(self.daemon, self.db, 200, set(), self.reports, required_components=required)
                self.assertIsNone(select_release_worker(rows))
                self.assertEqual(rows[0]["missing_rust_components"], required)
                self.assertEqual(self.reason(), "eligible")

    def test_worker_cpu_reservations_include_other_dispatchers(self):
        self.sample(200, 32768)
        cpu = {"capacity_slots": 10, "reserved_slots": 9}
        self.reports[0]["capabilities"]["build_cpu_reservation_v1"] = cpu
        # The daemon's used slot is already included in the worker's nine.
        rows = release_workers(self.daemon, self.db, 200, set(), self.reports)
        self.assertEqual(select_release_worker(rows)["worker_id"], "builder")
        self.assertEqual(rows[0]["build_cpu_available_slots"], 1)
        self.worker.update(used_slots=0)
        for reserved in (10, 11):
            cpu["reserved_slots"] = reserved
            self.assertEqual(self.reason(), "worker_cpu_reserved")
        # A smaller, idle alternative can accept work. A pin cannot migrate.
        self.daemon["workers"].append(dict(self.worker, id="idle", pressure_disk_free_ratio=0.15))
        self.db.execute("INSERT INTO telemetry_snapshots VALUES (NULL, 'idle', 200, 16384)")
        self.reports.append({"id": "idle", "capabilities": {}})
        rows = release_workers(self.daemon, self.db, 200, set(), self.reports)
        self.assertEqual(select_release_worker(rows)["worker_id"], "idle")
        pinned = release_workers(self.daemon, self.db, 200, {"builder"}, self.reports)
        self.assertIsNone(select_release_worker(pinned))

    def test_invalid_cpu_reservations_do_not_imply_capacity(self):
        self.sample(200, 32768)
        for value in (None, [], {}, {"capacity_slots": 1}, {"capacity_slots": 1, "reserved_slots": -1},
                      {"capacity_slots": 0, "reserved_slots": 0}, {"capacity_slots": True, "reserved_slots": 0},
                      {"capacity_slots": 4, "reserved_slots": "1"}):
            with self.subTest(value=value):
                self.reports[0]["capabilities"]["build_cpu_reservation_v1"] = value
                self.assertEqual(self.reason(), "invalid_build_cpu_reservation")

    def test_eligible_worker_still_requires_dispatcher_space(self):
        self.sample(200, 32768)
        rows = release_workers(self.daemon, self.db, 200, set(), self.reports)
        passed = dict(executed=True, exit_code=0)
        self.assertEqual(ws8_build.release_admission(rows, passed),
                         dict(status="pass", reason="eligible", worker_id="builder"))
        for space in (dict(passed, exit_code=1), dict(passed, timed_out=True),
                      dict(executed=False, exit_code=None)):
            with self.subTest(space=space):
                result = ws8_build.release_admission(rows, space)
                self.assertEqual(result, dict(status="blocked", reason="dispatcher_disk_check_failed",
                                              worker_id=None))
        self.assertEqual(ws8_build.release_admission([], passed),
                         dict(status="blocked", reason="no_eligible_worker", worker_id=None))

    def test_tightest_reserved_filesystem_must_cover_growth_after_its_own_floor(self):
        self.sample(200, 32768)
        gib = 2**30
        self.worker.update(pressure_build_disk_free_gb=134, pressure_disk_free_ratio=0.15)
        ledger = []
        self.reports[0]["capabilities"]["build_disk_reservations_v1"] = ledger
        self.assertEqual(self.reason(), "eligible")
        ledger.append(dict(free_bytes=134 * gib, reserved_bytes=114 * gib, floor_bytes=10 * gib))
        rows = release_workers(self.daemon, self.db, 200, set(), self.reports)
        self.assertEqual(rows[0]["build_disk_headroom_bytes"], 10 * gib)
        self.assertEqual(rows[0]["disk_free_gib"], 134)
        self.assertEqual(rows[0]["reason"], "insufficient_unreserved_build_disk")
        self.assertIsNone(select_release_worker(rows))
        ledger[0]["reserved_bytes"] = 104 * gib
        ledger.append(dict(free_bytes=42 * gib, reserved_bytes=12 * gib, floor_bytes=10 * gib))
        self.assertEqual(self.reason(), "eligible")
        ledger[1]["free_bytes"] -= 1
        self.assertEqual(self.reason(), "insufficient_unreserved_build_disk")
        ledger[1]["reserved_bytes"] = 100*gib
        self.assertEqual(self.reason(), "insufficient_unreserved_build_disk")

    def test_reservations_follow_worker_identity_and_allow_an_idle_alternative(self):
        self.sample(200, 32768)
        self.worker.update(pressure_build_disk_free_gb=128, pressure_disk_free_ratio=0.5)
        self.daemon["workers"].append(dict(self.worker, id="idle", pressure_disk_free_ratio=0.25))
        self.db.execute("INSERT INTO telemetry_snapshots VALUES (NULL, 'idle', 200, 32768)")
        self.reports.insert(0, {"id": "idle", "capabilities": {}})
        self.reports[1]["capabilities"]["build_disk_reservations_v1"] = [
            dict(free_bytes=128 << 30, reserved_bytes=103 << 30, floor_bytes=10 << 30)]
        rows = release_workers(self.daemon, self.db, 200, set(), self.reports)
        self.assertEqual(select_release_worker(rows)["worker_id"], "idle")
        pinned = release_workers(self.daemon, self.db, 200, {"builder"}, self.reports)
        self.assertIsNone(select_release_worker(pinned))

    def test_missing_ambiguous_or_malformed_capacity_cannot_qualify(self):
        self.sample(200, 32768)
        report = self.reports.pop()
        self.assertEqual(self.reason(), "missing_build_disk_capabilities")
        self.reports.extend([report, report])
        with self.assertRaisesRegex(ValueError, "duplicate_worker_capabilities"):
            self.reason()
        self.reports.pop()
        valid = dict(free_bytes=128 << 30, reserved_bytes=0, floor_bytes=0)
        for ledger in (None, {}, [None], [{}], [dict(valid, free_bytes="128")],
                       [dict(valid, reserved_bytes=False)], [dict(valid, floor_bytes=-1)]):
            with self.subTest(ledger=ledger):
                report["capabilities"]["build_disk_reservations_v1"] = ledger
                self.assertEqual(self.reason(), "invalid_build_disk_reservations")

    def test_worker_identifier_must_be_one_rch_name(self):
        for value in (None, "", "--job", "two workers", "dir/name", "x\ny"):
            with self.subTest(value=value):
                self.worker["id"] = value
                with self.assertRaisesRegex(ValueError, "invalid_worker_id"):
                    self.reason()

    def test_conflicting_reports_cannot_qualify_the_same_worker(self):
        self.sample(200, 16384)
        self.daemon["workers"].append(dict(self.worker, status="unreachable"))
        with self.assertRaisesRegex(ValueError, "duplicate_worker_id"):
            release_workers(self.daemon, self.db, 200, {"builder"}, self.reports)

    def test_slot_telemetry_must_be_nonnegative_integers(self):
        self.sample(200, 16384)
        for used, total in ((-1, 2), (False, 1), (None, 1), ("10", "2"), (0.5, 1), (0, -1), (0, True)):
            with self.subTest(used=used, total=total):
                self.worker.update(used_slots=used, total_slots=total)
                self.assertEqual(self.reason(), "invalid_slots")
        # A worker under pressure can advertise zero slots.
        self.worker.update(used_slots=0, total_slots=0)
        self.assertEqual(self.reason(), "busy")
        self.worker.update(used_slots=0, total_slots=1)
        self.assertEqual(self.reason(), "eligible")

    def test_preflight_rejects_trailing_or_empty_arguments(self):
        for args in (["x86_64", "--build-interpose"], [""], ["--self-test", "x86_64"],
                     ["--standalone"], ["--standalone", ""], ["--standalone", "aarch64", "extra"]):
            with self.subTest(args=args):
                result = subprocess.run(["bash", str(ROOT / RUSTC_WRAPPER), *args],
                                        text=True, capture_output=True, timeout=20)
                self.assertEqual(result.returncode, 2)
                self.assertIn("usage:", result.stderr)
                self.assertFalse(result.stdout)

    def test_dispatch_preserves_arguments_and_exit_status(self):
        arguments = ["-c", "import sys; print(sys.argv[1:]); sys.exit(17)", "a b", "--job"]
        command = [sys.executable, *arguments]
        for result in (run_program(sys.executable, arguments), run_cmd(command)):
            self.assertTrue(result["executed"])
            self.assertEqual(result["command"], command)
            self.assertEqual(result["exit_code"], 17)
            self.assertEqual(result["stdout"], "['a b', '--job']\n")
        failed = run_program("/nonexistent/ws8-compiler", [])
        self.assertFalse(failed["executed"])
        self.assertIsNone(failed["exit_code"])
        self.assertTrue(failed["stderr"])

    def test_exact_capacity_and_newer_memory_sample(self):
        self.assertEqual(self.reason(), "stale_or_missing_telemetry")
        self.sample(200, 12288)
        self.assertEqual(self.reason(), "eligible")
        self.worker["pressure_build_disk_free_gb"] = 19.99
        self.assertEqual(self.reason(), "insufficient_build_disk")
        self.worker["pressure_build_disk_free_gb"] = 50
        self.sample(200, 12287)
        self.assertEqual(self.reason(), "insufficient_ram")
        self.sample(201, None)
        self.assertEqual(self.reason(201), "insufficient_ram")

    def test_old_future_or_unhealthy_worker_is_never_selected(self):
        self.sample(200, 32768)
        self.assertEqual(self.reason(321), "stale_or_missing_telemetry")
        self.assertEqual(self.reason(199), "stale_or_missing_telemetry")
        for field, value, reason in (("pressure_telemetry_fresh", False, "stale_or_missing_telemetry"),
                                     ("status", "unreachable", "unhealthy"), ("circuit_state", "open", "unhealthy"),
                                     ("pressure_state", "critical", "worker_pressure"), ("used_slots", 2, "busy")):
            with self.subTest(field=field):
                original = self.worker[field]
                self.worker[field] = value
                self.assertEqual(self.reason(), reason)
                self.worker[field] = original
        self.assertEqual(release_workers(self.daemon, self.db, 200, {"different-worker"}, self.reports), [])
        self.daemon["admission"]["admission_closed"] = True
        with self.assertRaisesRegex(ValueError, "rch_admission_closed"):
            self.reason()

    def test_selects_more_free_space_proportionally_after_absolute_minimum(self):
        self.worker.update(pressure_build_disk_free_gb=105, pressure_disk_free_ratio=0.136)
        self.sample(200, 40960)
        for name, disk, ratio in (("roomier", 63, 0.163), ("too-small", 19, 0.95)):
            self.reports.append({"id": name, "capabilities": {}})
            self.daemon["workers"].append(dict(self.worker, id=name, pressure_build_disk_free_gb=disk,
                                                pressure_disk_free_ratio=ratio))
            self.db.execute("INSERT INTO telemetry_snapshots VALUES (NULL, ?, 200, 20480)", (name,))
        rows = release_workers(self.daemon, self.db, 200, set(), self.reports)
        self.assertEqual(rows[0]["reason"], "build_disk_pressure")
        self.assertEqual(select_release_worker(rows)["worker_id"], "roomier")
        self.assertIsNone(select_release_worker(rows[2:]))

    def test_build_volume_wins_over_root_and_respects_sbh_boundary(self):
        self.sample(200, 32768)
        self.worker.update(pressure_disk_free_ratio=0.8, pressure_build_disk_total_gb=800,
                           pressure_build_disk_free_gb=107)
        self.assertEqual(self.reason(), "build_disk_pressure")
        self.worker.update(pressure_disk_free_ratio=0.03, pressure_build_disk_free_gb=112)
        self.assertEqual(self.reason(), "eligible")
        for total in (False, 0, "800", 100, float("inf"), float("nan")):
            with self.subTest(total=total):
                self.worker["pressure_build_disk_total_gb"] = total
                self.assertEqual(self.reason(), "missing_build_disk_ratio")
        del self.worker["pressure_build_disk_total_gb"], self.worker["pressure_disk_free_ratio"]
        self.assertEqual(self.reason(), "missing_build_disk_ratio")


class SmokeLibrary(unittest.TestCase):
    def setUp(self):
        # Exercise the actual shell entrypoints without touching the latest
        # reports or any retained release in the checkout.
        (ROOT / "target").mkdir(exist_ok=True)
        self.root = Path(tempfile.mkdtemp(dir=ROOT / "target", prefix="smoke-selector-"))
        self.scripts = self.root / "scripts"
        self.scripts.mkdir()
        for name in ("rch_build_preflight.sh", "ws8_build.py", "link_standalone.py", "audit_abi_exports.py",
                     "startup_workload.py"):
            shutil.copy2(ROOT / "scripts" / name, self.scripts / name)
        self.env = dict(os.environ, RCH_WORKER="missing-" + secrets.token_hex(16),
                        CARGO_TARGET_DIR=str(self.root / "cargo-target"))
        for key in ("FRANKENLIBC_SMOKE_LIB_PATH", "FRANKENLIBC_TEST_LIBRARY", "FRANKENLIBC_E2E_LIB_PATH",
                    "FRANKENLIBC_SMOKE_OUT_ROOT", "FRANKENLIBC_LIB", "E2E_EXPECTED_LIBRARY_SHA256",
                    "FLC_FIXTURE_REUSE_DIR", "LD_PRELOAD", "LD_AUDIT"):
            self.env.pop(key, None)

    def invoke(self, script, *args, **env):
        return subprocess.run(["bash", self.scripts / script, *args], cwd=self.root, env={**self.env, **env},
                              check=False, capture_output=True, text=True, timeout=30)

    def test_differential_checks_pins_before_caller_compilation(self):
        script = "check_differential_glibc.sh"
        shutil.copy2(ROOT / "scripts" / script, self.scripts)
        host = str(startup_workload.host_libc())
        for pins, reason in (
            ({"FRANKENLIBC_TEST_LIBRARY": host}, "missing runtime exports"),
            ({"FRANKENLIBC_LIB": host, "E2E_EXPECTED_LIBRARY_SHA256": "0" * 64}, "SHA-256 mismatch"),
            ({"FRANKENLIBC_E2E_LIB_PATH": host, "FRANKENLIBC_TEST_LIBRARY": sys.executable}, "conflicting"),
        ):
            with self.subTest(pins=pins):
                result = self.invoke(script, **pins)
                self.assertEqual(result.returncode, 2, result)
                self.assertIn(reason, result.stderr)
                self.assertFalse((self.root / "target").exists())

    @unittest.skipUnless((ROOT / ".git").exists(), "measured smoke build requires a Git checkout")
    def test_differential_refuses_ambient_release(self):
        self.assert_blocked_build("check_differential_glibc.sh")

    def test_python_profilers_reject_wrong_providers_before_capture(self):
        host = str(startup_workload.host_libc())
        for script in ("profile_python3_preload.sh", "python3_preload_profile.sh"):
            shutil.copy2(ROOT / "scripts" / script, self.scripts)
            for pins, reason in (
                ({"FRANKENLIBC_LIB": host}, "missing runtime exports"),
                ({"FRANKENLIBC_LIB": host, "FRANKENLIBC_TEST_LIBRARY": sys.executable}, "conflicting"),
                ({"FRANKENLIBC_LIB": str(self.root / "missing.so")}, "missing.so"),
                ({"FRANKENLIBC_LIB": host, "E2E_EXPECTED_LIBRARY_SHA256": "0" * 64}, "SHA-256 mismatch"),
            ):
                with self.subTest(script=script, reason=reason):
                    result = self.invoke(script, **pins)
                    self.assertEqual(result.returncode, 2, result)
                    self.assertIn(reason, result.stderr)
                    self.assertFalse((self.root / "target").exists())

    @unittest.skipUnless((ROOT / ".git").exists(), "measured profile build requires a Git checkout")
    def test_python_profiler_refuses_ambient_release(self):
        self.assert_blocked_build("profile_python3_preload.sh")

    @unittest.skipUnless((ROOT / ".git").exists(), "measured profile build requires a Git checkout")
    def test_python_syscall_profiler_refuses_ambient_release(self):
        self.assert_blocked_build("python3_preload_profile.sh")

    @unittest.skipUnless((ROOT / ".git").exists(), "measured recovery requires a Git checkout")
    def test_disk_recovery_stops_before_tests_and_benchmarks(self):
        self.assert_blocked_build("cc-blackthrush-resume-verify.sh", run_glob="stdio-recovery-*")

    def test_primary_suites_reject_wrong_providers_before_workloads(self):
        # A loader can ignore a missing preload and run a successful host command.
        # Place a cached artifact beside the runners so fallback is observable.
        for name in ("e2e_suite.sh", "ld_preload_smoke.sh", "e2e_flake_policy.py"):
            shutil.copy2(ROOT / "scripts" / name, self.scripts / name)
        cached = self.root / "target/release" / INTERPOSE_LIB
        cached.parent.mkdir(parents=True)
        cached.symlink_to(sys.executable)
        host = next(line.split(maxsplit=5)[5] for line in Path("/proc/self/maps").read_text().splitlines()
                    if line.endswith("/libc.so.6"))
        for script, args, pin in (("ld_preload_smoke.sh", ["--performance-only"], "FRANKENLIBC_SMOKE_LIB_PATH"),
                                  ("e2e_suite.sh", ["fault"], "FRANKENLIBC_E2E_LIB_PATH")):
            for settings, reason in (
                ({pin: str(self.root / "missing-pin.so")}, "missing-pin.so"),
                ({"FRANKENLIBC_TEST_LIBRARY": host}, "missing runtime exports"),
                ({pin: host, "FRANKENLIBC_TEST_LIBRARY": str(cached)}, "conflicting"),
            ):
                with self.subTest(script=script, reason=reason):
                    result = self.invoke(script, *args, **settings)
                    self.assertEqual(result.returncode, 2, result)
                    self.assertIn(reason, result.stderr)
                    self.assertNotIn("run_id=", result.stdout)
                    self.assertEqual(list((self.root / "target").iterdir()), [cached.parent])

    def copy_fixture_specs(self):
        destination = self.root / "tests/conformance"
        destination.mkdir(parents=True)
        for spec in ("c_fixture_spec.json", "pthread_thread_stress_scenarios.v1.json"):
            shutil.copy2(ROOT / "tests/conformance" / spec, destination)

    def test_fixture_pins_fail_before_staging_or_running_workloads(self):
        self.copy_fixture_specs()
        cached = self.root / "target/release" / INTERPOSE_LIB
        cached.parent.mkdir(parents=True)
        cached.symlink_to(sys.executable)
        for script in ("bd1qy_mutex_fixture_run.sh", "bd1f35_thread_stress_run.sh", "check_allocator_e2e.sh",
                       "bd15n2_fixture_gap_fill_run.sh", "c_fixture_suite.sh", "check_setjmp_native.sh",
                       "check_stdio_native.sh", "check_runtime_math_live_e2e.sh", "check_runtime_ready_arm_e2e.sh",
                       "check_observe_feedback_e2e.sh", "check_strict_observation_e2e.sh", "check_pcc_double_free_e2e.sh",
                       "check_runtime_math_liveness_e2e.sh", "check_runtime_math_routing_influence_e2e.sh",
                       "check_runtime_math_killswitch_e2e.sh"):
            shutil.copy2(ROOT / "scripts" / script, self.scripts)
            for settings, reason in (
                ({"FRANKENLIBC_LIB": str(self.root / "missing.so")}, "missing.so"),
                ({"FRANKENLIBC_E2E_LIB_PATH": str(cached), "FRANKENLIBC_TEST_LIBRARY": __file__}, "conflicting"),
                ({"E2E_EXPECTED_LIBRARY_SHA256": "0" * 64}, "explicit library pin"),
                ({"FRANKENLIBC_TEST_LIBRARY": str(cached), "E2E_EXPECTED_LIBRARY_SHA256": "0" * 64},
                 "SHA-256 mismatch"),
            ):
                with self.subTest(script=script, reason=reason):
                    result = self.invoke(script, **settings)
                    self.assertEqual(result.returncode, 2, result)
                    self.assertIn(reason, result.stderr)
                    self.assertFalse((self.root / "tests/cve_arena").exists())
                    self.assertEqual(list((self.root / "target").iterdir()), [cached.parent])
        result = self.invoke("check_stdio_native.sh", "--all", FLC_FIXTURE_REUSE_DIR=str(self.root))
        self.assertEqual(result.returncode, 2, result)
        self.assertIn("explicit library pin", result.stderr)
        self.assertEqual(list((self.root / "target").iterdir()), [cached.parent])
        result = self.invoke("c_fixture_suite.sh", "--reuse-dir", str(self.root))
        self.assertEqual(result.returncode, 2, result)
        self.assertIn("explicit library pin", result.stderr)
        for key in ("FLC_BD1F35_FANOUT_ITERS", "FLC_BD1F35_DETACH_JOIN_ITERS", "TIMEOUT_SECONDS"):
            with self.subTest(key=key):
                result = self.invoke("bd1f35_thread_stress_run.sh", **{key: "0"})
                self.assertEqual(result.returncode, 2, result)
                self.assertIn("positive integer", result.stderr)
        # A value that wraps to zero in Bash arithmetic must never skip the loop and pass.
        for count in ("0", "00", "-1", str(2**63), str(2**64)):
            with self.subTest(count=count):
                result = self.invoke("rch_build_preflight.sh", "--fixture-test", "strict",
                                     "pthread_mutex_core_test", "futex_mutex_roundtrip_and_trylock_busy", count)
                self.assertEqual(result.returncode, 2, result)
                self.assertEqual(result.stdout, "")

    def test_contract_fixture_rejects_bad_pins_before_building_or_staging(self):
        cached = self.root / "target/release" / INTERPOSE_LIB
        cached.parent.mkdir(parents=True)
        cached.symlink_to(sys.executable)
        pin = "FRANKENLIBC_E2E_LIB_PATH"
        for settings, reason in (
            ({pin: str(self.root / "missing-ci.so")}, "missing-ci.so"),
            ({pin: str(cached), "FRANKENLIBC_TEST_LIBRARY": __file__}, "conflicting"),
            ({pin: str(cached), "E2E_EXPECTED_LIBRARY_SHA256": "0" * 64}, "SHA-256 mismatch"),
            ({"E2E_EXPECTED_LIBRARY_SHA256": digest(cached)}, "explicit library pin"),
            ({"FLC_FIXTURE_REUSE_DIR": str(self.root)}, "explicit library pin"),
        ):
            with self.subTest(settings=settings):
                result = self.invoke("rch_build_preflight.sh", "--contract-fixture", "fixture_nss",
                                     "hardened", **settings)
                self.assertEqual(result.returncode, 2, result)
                self.assertIn(reason, result.stderr)
                self.assertEqual(list((self.root / "target").iterdir()), [cached.parent])
        for args in (("fixture_malloc", "host"), ("fixture_unlisted", "strict"),
                     ("fixture_io",), ("fixture_string", "strict", "extra")):
            result = self.invoke("rch_build_preflight.sh", "--contract-fixture", *args)
            self.assertEqual(result.returncode, 2, result)
            self.assertFalse(result.stdout)

    def test_healing_preparation_requires_a_verified_release_before_dispatch(self):
        script = "check_healing_oracle.sh"
        shutil.copy2(ROOT / "scripts" / script, self.scripts)
        for settings, reason in (
            ({}, "explicit library pin"),
            ({"FRANKENLIBC_E2E_LIB_PATH": sys.executable,
              "E2E_EXPECTED_LIBRARY_SHA256": "0" * 64}, "SHA-256 mismatch"),
            ({"FRANKENLIBC_E2E_LIB_PATH": sys.executable,
              "FRANKENLIBC_TEST_LIBRARY": __file__}, "conflicting library pins"),
        ):
            with self.subTest(reason=reason):
                result = self.invoke(script, "--prepare", FLC_FIXTURE_REUSE_DIR=str(self.root), **settings)
                self.assertEqual(result.returncode, 2, result)
                self.assertIn(reason, result.stderr)
                self.assertFalse(result.stdout)
                self.assertFalse((self.root / "ci-artifacts").exists())
        # A worker without both digests must not fall through to a Cargo build.
        for args in (("--worker",), ("--worker", "0" * 64, "invalid")):
            result = self.invoke(script, *args)
            self.assertEqual(result.returncode, 2, result)
            self.assertIn("usage:", result.stderr)

    def test_healing_gate_checks_both_pins_before_running_any_input(self):
        script = "check_healing_oracle.sh"
        shutil.copy2(ROOT / "scripts" / script, self.scripts)
        out = self.root / "healing"
        settings = dict(FRANKENLIBC_HEALING_OUT_DIR=str(out), FRANKENLIBC_HEALING_LIBRARY=sys.executable,
                        FRANKENLIBC_HEALING_PROBE=__file__, E2E_EXPECTED_LIBRARY_SHA256=digest(Path(sys.executable)),
                        E2E_EXPECTED_HEALING_PROBE_SHA256=digest(Path(__file__)))
        for key, value, reason in (
            ("FRANKENLIBC_E2E_LIB_PATH", __file__, "conflicting healing and E2E library pins"),
            ("E2E_EXPECTED_LIBRARY_SHA256", "0" * 64, f"SHA-256 mismatch: {sys.executable}"),
            ("E2E_EXPECTED_HEALING_PROBE_SHA256", "0" * 64, f"SHA-256 mismatch: {__file__}"),
        ):
            with self.subTest(key=key):
                result = self.invoke(script, "--verify-only", **{**settings, key: value})
                self.assertEqual(result.returncode, 2, result)
                self.assertIn(reason, result.stderr)
                self.assertFalse(out.exists())

    def test_contract_checkers_propagate_mismatched_ci_digest(self):
        # A nonzero exit alone previously left passing reports on disk.
        for gate, prefix, fixture in (
            ("math_kernel_rebuild", "MATH_KERNEL_REBUILD", "fixture_math"),
            ("runtime_mode_startup_selection", "RUNTIME_MODE_STARTUP_SELECTION_COMPLETION", "fixture_startup"),
            ("cxa_thread_atexit_init_array", "CXA_THREAD_ATEXIT_INIT_ARRAY_COMPLETION", "fixture_startup"),
            ("io_raw_veneer_migration", "IO_RAW_VENEER_MIGRATION_COMPLETION", "fixture_io"),
            ("stdio_phase1", "STDIO_PHASE1", "fixture_stdio"),
            ("stdio_printf_overflow_integration", "STDIO_PRINTF_OVERFLOW_COMPLETION", "fixture_stdio_printf"),
        ):
            with self.subTest(gate=gate):
                report_path = self.root / f"{gate}.json"
                log_path = self.root / f"{gate}.jsonl"
                outputs = {f"FRANKENLIBC_{prefix}_REPORT": str(report_path),
                           f"FRANKENLIBC_{prefix}_LOG": str(log_path)}
                result = self.invoke(ROOT / "scripts" / f"check_{gate}_completion_contract.sh",
                                     FRANKENLIBC_E2E_LIB_PATH=sys.executable,
                                     E2E_EXPECTED_LIBRARY_SHA256="0" * 64, **outputs)
                self.assertEqual(result.returncode, 2, result)
                self.assertIn("fixture library SHA-256 mismatch", result.stderr)
                self.assertNotIn("passed with", result.stdout)
                report = worker_record(report_path.read_bytes(), "contract_report")
                terminal = worker_record(log_path.read_bytes().splitlines()[-1], "contract_event")
                for item in (report, terminal):
                    self.assertEqual(item.get("status", item.get("outcome")), "fail", item)
                execution = report["execution"]
                self.assertEqual(execution["status"], "fail")
                self.assertEqual(execution["exit_code"], result.returncode)
                self.assertEqual((execution["fixture"], execution["mode"]), (fixture, "strict"))
                self.assertIn("fixture library SHA-256 mismatch", execution["error"])
                self.assertNotIn("executable_sha256", execution)
                self.assertFalse(report.get("missing_items_closed"))
                self.assertNotIn("missing required telemetry events", str(report.get("errors")))

    def test_invalid_contract_skips_fixture_and_preserves_metadata_error(self):
        report_path = self.root / "report.json"
        result = self.invoke(ROOT / "scripts/check_math_kernel_rebuild_completion_contract.sh",
                             FRANKENLIBC_MATH_KERNEL_REBUILD_CONTRACT=str(self.root / "absent.json"),
                             FRANKENLIBC_MATH_KERNEL_REBUILD_OUT_DIR=str(self.root),
                             FRANKENLIBC_MATH_KERNEL_REBUILD_REPORT=str(report_path),
                             FRANKENLIBC_E2E_LIB_PATH=sys.executable, E2E_EXPECTED_LIBRARY_SHA256="0" * 64)
        self.assertEqual(result.returncode, 1, result)
        self.assertNotIn("SHA-256 mismatch", result.stderr)
        report = worker_record(report_path.read_bytes(), "contract_report")
        self.assertEqual(report["status"], "fail")
        self.assertIn("absent.json", str(report["errors"]))
        self.assertEqual(report["execution"]["status"], "skipped")
        self.assertIsNone(report["execution"]["exit_code"])

    def test_fixture_libtest_requires_exact_cargo_output_and_retrieval(self):
        package, name, suffix = "frankenlibc-abi", "pthread_mutex_core_test", "0123456789abcdef"
        finished = '{"reason":"build-finished","success":true}'
        for folder in (Path("debug/deps"), Path("debug/build", package, suffix, "out")):
            relative = folder / f"{name}-{suffix}"
            remote = str(Path("/worker/target") / relative)
            artifact = json.dumps({
                "reason": "compiler-artifact", "target": {"name": name, "kind": ["test"], "test": True},
                "profile": {"test": True}, "executable": remote, "filenames": [remote],
            }, separators=(",", ":"))
            output = f"RCH diagnostic\n{artifact}\n{finished}"
            binary = self.root / relative
            binary.parent.mkdir(parents=True)
            with self.assertRaises(FileNotFoundError):
                fixture_test_binary(output, package, name, self.root)
            # Only exercise path selection. Do not execute a stand-in as a fixture.
            shutil.copy2(self.scripts / "rch_build_preflight.sh", binary)
            self.assertEqual(fixture_test_binary(output, package, name, self.root), binary)
            for bad in (finished, artifact, artifact + "\n" + output,
                        output.replace('"success":true', '"success":false'),
                        output.replace('["test"]', '["bin"]'),
                        output.replace('"test":true', '"test":false'),
                        output.replace('/debug/', '/release/'),
                        output.replace(remote, remote + ".d"),
                        output.replace(name, "pthread_thread_lifecycle_test")):
                with self.subTest(folder=folder, bad=bad), self.assertRaises(ValueError):
                    fixture_test_binary(bad, package, name, self.root)

    def test_failed_libtest_preparation_cannot_redispatch_or_pass(self):
        for binary in ("", str(self.scripts / "rch_build_preflight.sh")):
            result = self.invoke("rch_build_preflight.sh", "--fixture-test", "strict",
                                 "pthread_mutex_core_test", "futex_mutex_roundtrip_and_trylock_busy", "1", binary)
            self.assertEqual(result.returncode, 2, result)
            self.assertIn("Missing libtest executable", result.stderr)

    def test_pthread_contracts_include_probe_failure_in_final_status(self):
        for gate in ("bootstrap", "lifecycle_unit", "family"):
            with self.subTest(gate=gate):
                name = f"pthread_{gate}_completion_contract"
                result = self.invoke(ROOT / "scripts" / f"check_{name}.sh", "", str(self.root),
                                     FRANKENLIBC_TEST_LIBRARY=str(self.root / "missing-pin.so"))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("missing-pin.so", result.stderr)
                report = json.loads((self.root / f"{name}.report.json").read_text())
                self.assertEqual(report["status"], "fail")
                self.assertEqual(report["errors"], ["fixture_pthread failed with exit 2"])

    def test_bad_explicit_library_never_falls_through_to_cached_release_or_build(self):
        cached = self.root / "target/release" / INTERPOSE_LIB
        cached.parent.mkdir(parents=True)
        cached.symlink_to(sys.executable)
        missing = self.root / "missing-explicit.so"
        for name in ("runtime_math_live_e2e", "observe_feedback_e2e", "strict_observation_e2e",
                     "pcc_double_free_e2e", "runtime_math_liveness_e2e", "heavyweight_runtime_perf",
                     "runtime_math_killswitch_e2e", "preload_e2e_battery", "owned_startup_default_e2e",
                     "native_threading_default_e2e"):
            script = f"check_{name}.sh"
            shutil.copy2(ROOT / "scripts" / script, self.scripts / script)
            with self.subTest(script=script):
                result = self.invoke(script, FRANKENLIBC_SMOKE_LIB_PATH=str(missing))
                self.assertEqual(result.returncode, 2, result)
                self.assertIn(missing.name, result.stderr)
                self.assertEqual(list((self.root / "target").iterdir()), [cached.parent])

    def test_existing_only_and_invalid_inputs_never_dispatch(self):
        host = next(line.split(maxsplit=5)[5] for line in Path("/proc/self/maps").read_text().splitlines()
                    if line.endswith("/libc.so.6"))
        ambiguous = self.root / 'not"one.so'
        ambiguous.write_bytes(b"not an ELF")
        for args, env, reason in (
            (["--existing-only"], {}, "no existing"),
            ([], {"FRANKENLIBC_TEST_LIBRARY": host}, "missing runtime exports"),
            ([], {"FRANKENLIBC_TEST_LIBRARY": host, "E2E_EXPECTED_LIBRARY_SHA256": "0" * 64}, "SHA-256 mismatch"),
            ([], {"E2E_EXPECTED_LIBRARY_SHA256": digest(Path(host))}, "explicit library pin"),
            ([], {"FRANKENLIBC_SMOKE_LIB_PATH": str(ambiguous)}, "invalid smoke library path"),
            ([], {"FRANKENLIBC_TEST_LIBRARY": host, "FRANKENLIBC_SMOKE_LIB_PATH": sys.executable}, "conflicting"),
            (["--unknown"], {}, "usage:"),
        ):
            with self.subTest(args=args, env=env):
                result = self.invoke("rch_build_preflight.sh", "--smoke-library", *args, **env)
                self.assertEqual(result.returncode, 2, result)
                self.assertEqual(result.stdout, "")
                self.assertIn(reason, result.stderr)
                self.assertFalse((self.root / "target").exists())

    def test_arming_rejects_conflicting_option_before_build(self):
        script = "check_runtime_ready_arm_e2e.sh"
        shutil.copy2(ROOT / "scripts" / script, self.scripts)
        result = self.invoke(script, "--library", sys.executable, FRANKENLIBC_TEST_LIBRARY=__file__)
        self.assertEqual(result.returncode, 2, result)
        self.assertIn("conflicting library pins", result.stderr)
        self.assertFalse((self.root / "target").exists())

    def test_runtime_probes_require_their_own_build_receipts(self):
        builds = self.root / "receipts"
        builds.mkdir()
        variants = ws8_build.runtime_fixtures(self.root)
        self.assertEqual(set(variants), {
            "fixture_rlimit_as_first", "fixture_membrane_access",
            "fixture_runtime_ready_arm", "fixture_cxx_ctors", "fixture_observe_feedback",
            "fixture_pcc_double_free", "fixture_liveness", "fixture_routing_influence",
            "fixture_killswitch", "fixture_killswitch_nonpie",
        })
        for name, (source, command) in variants.items():
            with self.subTest(name=name):
                if source.parent == self.root and not source.exists():
                    source.write_text("/* No worker build is permitted during replay. */\n")
                self.assertEqual(command[0], "g++" if source.suffix == ".cpp" else "gcc")
                self.assertEqual(command[command.index("-o") - 1:command.index("-o") + 2], [source.name, "-o", "probe"])
                if name.startswith("fixture_killswitch"):
                    self.assertIn("-Wl,-init,probe_elf_init", command)
                    self.assertIn("-no-pie" if name.endswith("_nonpie") else "-pie", command)
                if name in ("fixture_runtime_ready_arm", "fixture_pcc_double_free", "fixture_liveness",
                            "fixture_rlimit_as_first", "fixture_membrane_access"):
                    self.assertIn("-fno-builtin", command)
                if name in ("fixture_runtime_ready_arm", "fixture_rlimit_as_first", "fixture_membrane_access"):
                    dest = self.root / "tests/integration"
                    dest.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(source, dest)
                stale = self.root / name
                stale.write_bytes(b"stale probe")
                stale.chmod(0o755)
                result = self.invoke("rch_build_preflight.sh", "--fixture-binary", name, self.root,
                                     FLC_FIXTURE_REUSE_DIR=str(builds))
                self.assertEqual(result.returncode, 1, result)
                self.assertIn("missing or indirect fixture build", result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertEqual(stale.read_bytes(), b"stale probe")
        self.assertEqual(list(builds.iterdir()), [])

    def test_scheduler_requires_every_real_design_test_once(self):
        source = (ROOT / "crates/frankenlibc-membrane/src/runtime_math/design.rs").read_text()
        names = re.findall(r"#\[test\]\s+fn (\w+)\(\)", source)
        self.assertGreaterEqual(len(names), 11)

        def transcript(cases):
            return "\n".join([
                f"running {len(cases)} tests",
                *(f"test runtime_math::design::tests::{name} ... ok" for name in cases),
                f"test result: ok. {len(cases)} passed; 0 failed; 0 ignored; 0 measured; 80 filtered out",
            ])

        complete = transcript(names)
        self.assertEqual(ws8_build.scheduler_test_count(complete), len(names))
        for invalid in (transcript([]), transcript(names[:9]), transcript(names + names[:1]),
                        transcript([*names[:-1], "different_test"]), complete + "\n" + complete,
                        complete.replace("0 ignored", "1 ignored"), complete.replace("0 failed", "1 failed"),
                        complete.replace("design::", "other::", 1), "[RCH] local\n" + complete):
            with self.assertRaises(ValueError):
                ws8_build.scheduler_test_count(invalid)

    def test_routing_replay_cannot_dispatch_or_fall_back_to_an_ambient_build(self):
        script = "check_runtime_math_routing_influence_e2e.sh"
        shutil.copy2(ROOT / "scripts" / script, self.scripts)
        path = self.root / "private"
        pins = dict(FLC_FIXTURE_REUSE_DIR=str(self.root), FRANKENLIBC_TEST_LIBRARY=sys.executable,
                    E2E_EXPECTED_LIBRARY_SHA256=digest(Path(sys.executable)))
        for key in pins:
            with self.subTest(missing=key):
                result = self.invoke(script, "--replay", path, **{k: v for k, v in pins.items() if k != key})
                self.assertEqual(result.returncode, 2, result)
                self.assertIn("requires caller", result.stderr)
        for args in (("--replay",), ("--replay", "relative"), ("--replay", path, "extra"), ("--unknown", path)):
            with self.subTest(args=args):
                result = self.invoke(script, *args, **pins)
                self.assertEqual(result.returncode, 2, result)
                self.assertIn("usage:", result.stderr)
        self.assertFalse(path.exists())
        self.assertFalse((self.root / "target").exists())

    def test_routing_wire_fields_are_complete_and_typed(self):
        bench = ("probe=bench mode=strict math_enabled=1 strlen_fl_ns=1.250 strlen_glibc_ns=2.500 "
                 "sendrecv_fl_ns=3.750 sendrecv_glibc_ns=4.000 abi_decisions_delta=0 "
                 "pipeline_decisions_delta=0 bounds_delta=0 tls_hits_delta=0 ffi_pcc_delta=0 "
                 "hot_cached_delta=0 math_off_delta=0\n")
        self.assertEqual(admission.routing_row(bench, "bench")["strlen_fl_ns"], 1.25)
        for bad in ("", bench * 2, "unknown=0 " + bench, "mode=strict " + bench,
                    bench.replace("bounds_delta=0 ", ""), bench.replace("math_enabled=1", "math_enabled=1.0"),
                    bench.replace("hits_delta=0", "hits_delta=18446744073709551616"),
                    *(bench.replace("1.250", value) for value in ("nan", "inf", "1e9", "-1.0", "0x1", "1"))):
            with self.subTest(row=bad), self.assertRaises(ValueError):
                admission.routing_row(bad, "bench")
        with self.assertRaises(ValueError):
            admission.routing_row(bench, "hot")

    def test_routing_controls_at_boundaries_and_one_field_outside(self):
        # Parser inputs only. No library, live caller or release report is produced.
        hot, socket, iofd = "hot_string_memory", "synchronous_socket_send", "synchronous_iofd_pread"
        adverse, benign, disabled = "hardened_math_on_adverse", "hardened_math_on_benign", "hardened_math_off_adverse"
        groups = {}
        for label, probe, family, minimum in ((hot, "hot", 2, 64), (socket, "socket", 13, 130), (iofd, "iofd", 12, 130)):
            groups[label] = {
                adverse: dict(probe=probe, adverse=1, math_enabled=1, escalated_mask=1 << family,
                              snap_ok=1, snap_family=family, caught_immediate=3, caught_within_16=3,
                              abi_decisions_delta=minimum, canary_failures_delta=3),
                benign: dict(probe=probe, adverse=0, math_enabled=1, escalated_mask=0,
                             caught_immediate=1, caught_within_16=3),
                disabled: dict(probe=probe, adverse=1, math_enabled=0, abi_decisions_delta=0,
                               math_off_delta=minimum, caught_immediate=1, caught_within_16=3),
            }
        groups[hot][adverse].update(heals_delta=64, pipeline_decisions_delta=1, hot_cached_delta=3, cadence_mask=0,
                                    warm_ok=1, warm_family=2, tls_hits_delta=3)
        groups[hot][benign].update(heals_delta=0, pipeline_decisions_delta=1, cadence_mask=15, warm_ok=1, warm_family=2)
        groups[hot][disabled].update(heals_delta=64, pipeline_decisions_delta=0, cadence_mask=15)
        for cases in groups.values():
            cases[benign]["tls_hits_delta"] = cases[disabled]["tls_hits_delta"] = 3
            for row in cases.values():
                row["heal_log"] = 1
            cases[adverse + "_log_off"] = dict(cases[adverse], heal_log=0)
        times = dict(probe="bench", strlen_fl_ns=1.0, strlen_glibc_ns=1.0, sendrecv_fl_ns=2.0, sendrecv_glibc_ns=2.0)
        pairs = {
            "strict_math_on": dict(times, mode="strict", math_enabled=1),
            "hardened_math_on": dict(times, mode="hardened", math_enabled=1,
                                     abi_decisions_delta=73728, ffi_pcc_delta=589824),
            "hardened_math_off": dict(times, mode="hardened", math_enabled=0, abi_decisions_delta=0,
                                      pipeline_decisions_delta=0, ffi_pcc_delta=0, math_off_delta=663552),
        }

        def allocations(size, aligned):
            return {key: {case: dict(row, bytes=size, aligned=aligned) for case, row in cases.items()}
                    for key, cases in groups.items()}

        large, aligned, segments = allocations(32768, 0), allocations(256, 1), allocations(256, 0)
        for family, cases in segments.items():
            for case, row in cases.items():
                row.update(caught_immediate=3, canary_failures_delta=3)
                if family == hot:
                    row.update(pipeline_decisions_delta=0, tls_hits_delta=0)
                elif case in (benign, disabled):
                    del row["tls_hits_delta"]
        results = dict(interventions=segments, aligned_interventions=aligned,
                       large_interventions=large, same_invocation_benchmarks=pairs)
        self.assertEqual(admission.routing_failures(results), [])
        rows = {f"{size}.{family}.{case}": row
                for size, data in ((256, segments), ("aligned.256", aligned), (32768, large))
                for family, cases in data.items() for case, row in cases.items()}
        for label, row in {**rows, **pairs}.items():
            for key, value in list(row.items()):
                with self.subTest(label=label, key=key):
                    if isinstance(value, str):
                        wrong = "other"
                    elif key.endswith("_ns"):
                        wrong = float("nan")
                    elif key == "escalated_mask":
                        wrong = 0 if value else 0xffff
                    elif key == "caught_immediate" and value == 1:
                        wrong = 2
                    else:
                        wrong = value - 1 if value else 1
                    row[key] = wrong
                    errors = admission.routing_failures(results)
                    row[key] = value
                    self.assertEqual(len(errors), 1, errors)
                    self.assertIn(label, errors[0])
        # A cached result cannot qualify an always-checked segment, or vice versa.
        self.assertTrue(admission.routing_failures(dict(results, interventions=aligned)))
        self.assertTrue(admission.routing_failures(dict(results, aligned_interventions=segments)))
        segments[hot][adverse]["snap_family"] = 1
        aligned[socket][benign]["caught_immediate"] = 3
        del large[iofd][disabled]["math_off_delta"]
        self.assertEqual(len(admission.routing_failures(results)), 3)
        self.assertEqual(len(admission.routing_failures(dict(results, interventions={}))), 14)

    @unittest.skipUnless((ROOT / ".git").exists(), "measured smoke build requires a Git checkout")
    def test_runtime_suite_stops_on_single_blocked_build_before_components(self):
        self.assert_blocked_build("check_runtime_math_live_e2e.sh")

    @unittest.skipUnless((ROOT / ".git").exists(), "measured smoke build requires a Git checkout")
    def test_preload_runner_refuses_ambient_release(self):
        self.assert_blocked_build("ld_preload_smoke.sh", "--performance-only")

    @unittest.skipUnless((ROOT / ".git").exists(), "measured smoke build requires a Git checkout")
    def test_setjmp_sweep_refuses_ambient_release(self):
        self.assert_blocked_build("check_setjmp_native.sh", "--jsonl")

    @unittest.skipUnless((ROOT / ".git").exists(), "measured smoke build requires a Git checkout")
    def test_thread_stress_refuses_ambient_release(self):
        self.copy_fixture_specs()
        self.assert_blocked_build("bd1f35_thread_stress_run.sh")

    @unittest.skipUnless((ROOT / ".git").exists(), "measured smoke build requires a Git checkout")
    def test_mutex_fixture_refuses_ambient_release(self):
        self.assert_blocked_build("bd1qy_mutex_fixture_run.sh")

    @unittest.skipUnless((ROOT / ".git").exists(), "measured smoke build requires a Git checkout")
    def test_allocator_refuses_ambient_release(self):
        self.assert_blocked_build("check_allocator_e2e.sh")

    def test_allocator_completion_fails_on_invalid_ci_pin_before_workloads(self):
        gate = ROOT / "scripts/check_allocator_e2e_completion_contract.sh"
        result = self.invoke(gate, FRANKENLIBC_E2E_LIB_PATH=str(self.root / "missing-ci.so"),
                             FRANKENLIBC_ALLOCATOR_E2E_COMPLETION_OUT_DIR=str(self.root),
                             FLC_FIXTURE_RESULTS_ROOT=str(self.root / "fixtures"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing-ci.so", result.stderr)
        report = json.loads((self.root / "allocator_e2e_completion_contract.report.json").read_text())
        self.assertEqual(report["status"], "fail")
        self.assertEqual(report["execution"], {"exit_code": 2, "runs": []})
        self.assertFalse((self.root / "fixtures").exists())

    @unittest.skipUnless((ROOT / ".git").exists(), "measured smoke build requires a Git checkout")
    def test_gap_fill_refuses_ambient_release(self):
        self.copy_fixture_specs()
        self.assert_blocked_build("bd15n2_fixture_gap_fill_run.sh")

    @unittest.skipUnless((ROOT / ".git").exists(), "measured smoke build requires a Git checkout")
    def test_e2e_runner_refuses_ambient_release(self):
        shutil.copy2(ROOT / "scripts/e2e_flake_policy.py", self.scripts)
        self.assert_blocked_build("e2e_suite.sh", "fault")

    @unittest.skipUnless((ROOT / ".git").exists(), "measured smoke build requires a Git checkout")
    def test_adversarial_lane_requires_fresh_measured_build(self):
        shutil.copy2(ROOT / "scripts/ld_preload_smoke.sh", self.scripts)
        summary = Path("tests/conformance/ld_preload_smoke_summary.v1.json")
        (self.root / summary.parent).mkdir(parents=True)
        shutil.copy2(ROOT / summary, self.root / summary)
        self.assert_blocked_build("check_adversarial_smoke_lane.sh", run_glob="adversarial_smoke/*/build")
        run, = (self.root / "target/adversarial_smoke").iterdir()
        events = [json.loads(row) for row in (run / "trace.jsonl").read_text().splitlines()]
        self.assertEqual([row["event"] for row in events], ["start", "build_start", "build_failed"])
        self.assertEqual(Path(events[1]["target_dir"]), run / "build/cargo-target")
        self.assertFalse((self.root / "target/ld_preload_smoke").exists())

    def assert_blocked_build(self, script, *args, run_glob="smoke-interpose-*"):
        cached = self.root / "target/release" / INTERPOSE_LIB
        cached.parent.mkdir(parents=True)
        cached.symlink_to(sys.executable)
        shutil.copy2(ROOT / "scripts" / script, self.scripts / script)
        result = self.invoke(script, *args)
        self.assertEqual(result.returncode, 2, result)
        self.assertNotIn("Phase 1", result.stdout)
        self.assertNotIn("run_id=", result.stdout)
        target = self.root / "target"
        events = (target / "conformance/rch_build_preflight.log.jsonl").read_bytes().splitlines()
        self.assertEqual(len(events), 1)
        preflight = worker_record(events[0], "smoke_preflight")
        self.assertEqual(preflight["status"], "blocked")
        self.assertIsNone(preflight["worker_id"])
        self.assertIn(preflight["reason"], result.stderr)
        if preflight["reason"] == "no_eligible_worker":
            # A missing worker must not hide a simultaneous dispatcher failure.
            self.assertEqual(preflight["dispatcher_disk"]["command"], ["sbh", "check", "--need", "20G"])
        runs = list(target.glob(f"{run_glob}/library_build.jsonl"))
        self.assertEqual(len(runs), 1)
        build = worker_record(runs[0].read_bytes(), "smoke_build")
        isolated = runs[0].parent / "cargo-target"
        self.assertEqual(Path(build["target_dir"]), isolated)
        self.assertEqual(list(isolated.iterdir()), [])
        for key in ("trace_id", "worker_id", "source_commit", "status", "reason"):
            self.assertEqual(build[key], preflight[key])
        self.assertIsNone(build["exit_code"])
        self.assertFalse((runs[0].parent / "binary_build_manifest.json").exists())


class StartupWorkload(unittest.TestCase):
    def test_differential_requires_complete_ordered_output(self):
        labels = [b"strlen_hello", b"pow_2_10"]
        first, second = b"strlen_hello: 5\n", b"pow_2_10: 1024\n"
        host = first + second
        compare = startup_workload.differential_outputs
        self.assertEqual(compare(host, host, labels), dict(total_test_lines=2, matching_lines=2,
                                                           divergent_lines=0, parity_pct=100))
        for invalid in (b"", first, second + first, first * 2, host[:-1], host + second):
            with self.subTest(output=invalid):
                with self.assertRaisesRegex(ValueError, "incomplete or misordered"):
                    compare(invalid, invalid, labels)
                result = compare(host, invalid, labels)
                self.assertGreater(result["divergent_lines"], 0)
                self.assertLess(result["parity_pct"], 100)
        changed = compare(host, host.replace(b"1024", b"1025"), labels)
        self.assertEqual((changed["matching_lines"], changed["divergent_lines"]), (1, 1))

    def test_differential_refuses_wrong_or_incomplete_caller_bindings(self):
        executable = Path(sys.executable)
        libc = startup_workload.host_libc()
        libm = next(Path(line.split()[-1]) for line in Path("/proc/self/maps").read_text().splitlines()
                    if line.endswith("/libm.so.6"))
        providers = {"strlen": libc, "sqrt": libm}

        def binding(owner, symbol, provider):
            return f"binding file {owner} [0] to {provider} [0]: normal symbol `{symbol}'\n".encode()

        string = binding(executable, "strlen", libc)
        math = binding(executable, "sqrt", libm)
        check = startup_workload.program_bindings
        self.assertEqual(check(string + math, executable, providers), {k: str(v.resolve()) for k, v in providers.items()})
        for invalid in (b"", string, math, math + binding(libm, "strlen", libc),
                        string + binding(executable, "sqrt", libc), math + binding(executable, "strlen", libm)):
            with self.subTest(trace=invalid), self.assertRaises(ValueError):
                check(invalid, executable, providers)

    def test_profile_requires_library_mapping_in_each_interpreter_image(self):
        executable = "/usr/bin/python3.14"
        library = "/build/libfrankenlibc_abi.so"
        launch = "python3 492 PERF_RECORD_COMM exec: python3:492/492\n"
        mapping = "python3 492 PERF_RECORD_MMAP2 492/492: [0x422000(0x386000) @ 0x22000]: r-xp "
        host = launch + mapping + executable + "\n"
        candidate = mapping + library + "\n"
        check = startup_workload.profile_mappings
        self.assertEqual(check(host, executable, library, False), [492])
        self.assertEqual(check(host + candidate, executable, library, True), [492])
        with self.assertRaisesRegex(ValueError, "wrong preload"):
            check(host + candidate, executable, library, False)
        for invalid in ("", host, launch + candidate, host + launch + candidate,
                        host + candidate.replace("492", "115"), host + candidate + host,
                        host + candidate.replace("r-xp", "r--p"), host + candidate.replace(".so", ".so.old")):
            with self.subTest(events=invalid), self.assertRaisesRegex(ValueError, "wrong preload"):
                check(invalid, executable, library, True)

    def test_limit_probe_requires_each_imported_stdio_variant(self):
        names = ("fprintf", "dprintf")
        for imports in (set(names), {"__fprintf_chk", "__dprintf_chk"},
                        {"fprintf", "__fprintf_chk", "dprintf"}):
            self.assertEqual(startup_workload.rlimit_symbols(imports, names),
                             imports | {"malloc", "free", "mmap", "setrlimit"})
        with self.assertRaisesRegex(ValueError, "missing dprintf"):
            startup_workload.rlimit_symbols({"fprintf", "printf", "__dprintf_chk_extra"}, names)

    def test_listing_ignores_only_live_proc_links(self):
        proc = b"dr-xr-xr-x   901 root root 0 Aug 29 21:34 proc\n"
        listing = proc + proc.replace(b"proc", b"private")
        normalized = startup_workload.listing_bytes(listing)
        self.assertEqual(normalized, startup_workload.listing_bytes(listing.replace(b"901", b"902", 1)))
        for change in (listing.replace(b"901", b"902"), listing.replace(b"dr-x", b"drw-"),
                       listing.replace(b"root", b"nobody"), listing.replace(b"proc", b"other")):
            self.assertNotEqual(normalized, startup_workload.listing_bytes(change))

    def test_runtime_requires_external_bindings_from_the_workload(self):
        program = sys.executable
        host = next(line.split(maxsplit=5)[5] for line in Path("/proc/self/maps").read_text().splitlines()
                    if line.endswith("/libc.so.6"))

        def trace(owner, provider, symbol):
            return f"binding file {owner} [0] to {provider} [0]: normal symbol `{symbol}'\n".encode()

        self_plt = trace(program, program, "free")
        alloc = trace(program, host, "malloc")
        free = trace(program, host, "free")
        check = startup_workload.allocation_bindings
        for runtime in ("node", "python3", "perl"):
            self.assertEqual(check(self_plt + alloc + free, program, runtime, host), {"malloc": host, "free": host})
            for missing in (self_plt + alloc, free, alloc + trace("/bin/bash", host, "free")):
                with self.assertRaisesRegex(ValueError, "not observed"):
                    check(missing, program, runtime, host)
            with self.assertRaisesRegex(ValueError, "provider mismatch"):
                check(alloc + free + trace(program, "/bin/ls", "malloc"), program, runtime, host)
        shared = trace("/usr/lib/libnode.so.115", host, "free")
        self.assertEqual(check(alloc + shared, program, "node", host)["free"], host)
        with self.assertRaisesRegex(ValueError, "not observed"):
            check(alloc + trace("/usr/lib/libnode.so.unrelated", host, "free"), program, "node", host)

    def test_exact_argv_and_env_target_are_bound(self):
        argv = ["/usr/bin/env", "LC_ALL=C", "/bin/echo", "a b", "", "a\tb\nc"]
        command = startup_workload.capture(argv)
        self.assertEqual(command["executables"], [
            {"index": i, "sha256": hashlib.sha256(Path(argv[i]).read_bytes()).hexdigest()}
            for i in (0, 2)
        ])
        digest = startup_workload.workload_digest(command)
        self.assertNotEqual(digest, startup_workload.workload_digest(
            startup_workload.capture(argv[:3] + ["a", "b", "", "a\tb\nc"])))
        self.assertEqual(len(startup_workload.capture(["/usr/bin/env"])["executables"]), 1)
        with self.assertRaisesRegex(ValueError, "incomplete startup executable list"):
            startup_workload.workload_digest(dict(command, executables=command["executables"][:1]))
        command["executables"][0]["index"] = False
        with self.assertRaisesRegex(ValueError, "invalid startup executable"):
            startup_workload.workload_digest(command)

    def test_changed_env_target_fails_after_capture(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "startup.json"
            script = ROOT / "scripts/startup_workload.py"

            def invoke(binary, action, *args):
                directory = Path(tmp) / action
                directory.mkdir()
                (directory / "workload").symlink_to(binary)
                return subprocess.run(
                    [sys.executable, "-B", script, action, path, *args],
                    env={**os.environ, "PATH": str(directory) + os.pathsep + os.defpath},
                    text=True, capture_output=True, timeout=10)

            first = invoke("/bin/echo", "record", "/usr/bin/env", "LC_ALL=C", "workload")
            self.assertEqual(first.returncode, 0, first.stderr)
            digest = first.stdout.strip()
            self.assertEqual(digest, startup_workload.workload_digest(startup_workload.load_command(path)))
            # Coreutils applets can share one executable even with distinct names.
            second = invoke(sys.executable, "verify", digest)
            self.assertNotEqual(second.returncode, 0)
            self.assertIn("executable changed during timing", second.stderr)

    def test_incomplete_or_ambiguous_commands_do_not_qualify(self):
        for argv, reason in [
                ([], "invalid startup argv"), ([""], "empty startup executable"),
                (["/bin/echo", "a\0b"], "invalid startup argv"),
                (["env", "-i", "echo"], "unsupported startup env option"),
                (["env", "LD_PRELOAD=", "echo"], "cannot override"),
                (["env", "TZ=UTC", "FRANKENLIBC_MODE=strict", "echo"], "cannot override"),
                (["env", "PATH=/bin", "echo"], "search path")]:
            with self.subTest(argv=argv), self.assertRaisesRegex(ValueError, reason):
                startup_workload.workload_digest(dict(argv=argv, executables=[], helpers={}))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "startup.json"
            path.write_text("{")
            with self.assertRaisesRegex(ValueError, "startup.json: invalid startup command JSON"):
                startup_workload.verify(path, "0" * 64)

    def test_samples_retain_failures_and_reject_mixed_workloads(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            row = dict(perf_required="0", status="skip", mode="strict", label="echo")
            lib = "a" * 64
            self.assertEqual(startup_workload.read_samples(directory, row, "run", lib), (None, []))
            row.update(perf_required="1", status="fail")
            path = directory / "startup.json"
            digest = startup_workload.record(path, ["/bin/echo", "a b"])
            startup_workload.verify(path, digest)
            source = directory / "timing.tsv"
            line = f"1\t100\t210\t2100000\t0\t23\t0\t1\trun\tstrict\techo\t{lib}\t{digest}\n"
            source.write_text(line)
            for name in ("baseline.stderr", "stderr", "stdout"):
                (directory / f"{name}.txt").write_bytes(b"")
            (directory / "baseline.stdout.txt").write_bytes(b"a b\n")
            row["selected_sample"] = "1"
            command, pairs = startup_workload.read_samples(directory, row, "run", lib)
            self.assertEqual(command["argv"], ["/bin/echo", "a b"])
            self.assertEqual(pairs[0]["workload_sha256"], digest)
            self.assertEqual(pairs[0]["preload_rc"], 23)
            self.assertFalse(pairs[0]["stdout_match"])
            self.assertEqual(pairs[0]["baseline_stdout_sha256"], hashlib.sha256(b"a b\n").hexdigest())
            self.assertEqual(pairs[0]["preload_stdout_sha256"], hashlib.sha256(b"").hexdigest())
            row["status"] = "pass"
            with self.assertRaisesRegex(ValueError, "incomplete startup measurements"):
                startup_workload.read_samples(directory, row, "run", lib)
            with source.open("a") as out:
                out.write("2" + line[1:].replace(digest, "0" * 64))
            with self.assertRaisesRegex(ValueError, "sample 2 workload SHA-256 mismatch"):
                startup_workload.read_samples(directory, row, "run", lib)


class MeasuredInterpose(unittest.TestCase):
    def setUp(self):
        self.row = dict(status="pass", trace_id="a" * 32, worker_id="builder", source_commit="b" * 40,
                        codegen_units=1,
                        target="x86_64-unknown-linux-gnu", git_tree_sha="c" * 40, cargo_lock_sha256="d" * 64,
                        wrapper_sha256="e" * 64, compiler_driver_sha256="1" * 64, compiler_exit_code=0, exit_code=0)
        self.overlay = dict(base_commit=self.row["source_commit"], tree_object=self.row["git_tree_sha"],
                            overlay_paths=[])
        self.root = dict(is_primary=True, content_root="f" * 64, filter_policy=dict(clean_overlay=self.overlay),
                         files=[dict(path="Cargo.lock", sha256=self.row["cargo_lock_sha256"]),
                                dict(path=RUSTC_WRAPPER, sha256=self.row["wrapper_sha256"]),
                                dict(path=COMPILER_DRIVER, sha256=self.row["compiler_driver_sha256"])])
        self.proof = dict(schema="rch.source_content_receipt.v1", worker_id="builder", build_id=123,
                          command_exit_code=0, root_count=1, roots=[self.root])
        self.output = dict(reason="compiler-artifact", target=dict(name="frankenlibc_abi", crate_types=["cdylib"]),
                           fresh=False, profile=dict(opt_level="3", test=False), features=["default"],
                           filenames=[f"/worker/target/release/{INTERPOSE_LIB}"])
        self.library = Path(tempfile.mkdtemp(prefix="interpose-")) / INTERPOSE_LIB
        self.library.write_bytes(b"\x7fELF\x02\x01" + bytes(10) + b"\x03\x00\x3e\x00" + bytes(44))

    def log(self, units=1):
        options = [f"codegen-units={units}", "crate-type=cdylib", "llvm-args=-enable-tlsdesc",
                   "opt-level=3", "threads=4"]
        if units == 1:
            options.extend(["crate-type=rlib", "crate-type=staticlib"])
        else:
            options.append("lto=thin")
        settings = json.dumps(sorted(options))
        return (f"FLC_CODEGEN:{self.row['trace_id']}:{settings}\n"
                + f"FLC_ELF:{self.row['trace_id']}:{digest(self.library)}\n" + json.dumps(self.output, sort_keys=True)
                + "\n[RCH] source content receipt: " + json.dumps(self.proof) + "\n")

    def test_used_run_is_refused_before_dispatch(self):
        before = digest(self.library)
        with self.assertRaisesRegex(ValueError, "interpose_run_directory_not_empty"):
            build_interpose(self.library.parent)
        self.assertEqual(list(self.library.parent.iterdir()), [self.library])
        self.assertEqual(digest(self.library), before)

    def retained_interpose(self):
        # A private Git fixture lets us change inputs without touching the
        # checkout. The sample ELF is only read by the verifier, never loaded.
        self.library = self.library.parent / "versioned.so"
        shutil.copyfile(receipt_libm(), self.library)
        source = self.library.parent / "source"
        source.mkdir()

        def git(*args):
            return subprocess.check_output(["git", "-C", str(source), *args], text=True, timeout=10).strip()

        git("init", "--quiet", "-b", "main")
        (source / "scripts").mkdir()
        for path, key in (("Cargo.lock", "cargo_lock_sha256"), (RUSTC_WRAPPER, "wrapper_sha256"),
                          (COMPILER_DRIVER, "compiler_driver_sha256")):
            (source / path).write_text(f"fixture {path}\n")
            self.row[key] = digest(source / path)
        for path in CODEGEN_INPUTS:
            (source / path).parent.mkdir(parents=True, exist_ok=True)
            (source / path).write_text(f"fixture {path}\n")
            self.root["files"].append(dict(path=path, sha256=digest(source / path)))
        git("add", "--", "Cargo.lock", "scripts", "tools")
        git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-qm", "isolated release inputs")
        commit, tree = git("log", "-1", "--format=%H%n%T").splitlines()
        self.overlay.update(base_commit=commit, tree_object=tree)
        for entry in self.root["files"]:
            entry["sha256"] = digest(source / entry["path"])
        return self.write_run(source, "run", 1)

    def write_run(self, source, name, units):
        commit, tree = self.overlay["base_commit"], self.overlay["tree_object"]
        if units != 1:
            self.row.update({field: digest(source / path) for path, field in CODEGEN_INPUTS.items()})
        run = self.library.parent / name
        target = run / "cargo-target"
        (target / "release").mkdir(parents=True)
        library = target / "release" / INTERPOSE_LIB
        shutil.copy2(self.library, library)
        log = run / "rch_build.log"
        log.write_text(self.log(units) + f"FLC_RELEASE:{self.row['trace_id']}:123456:7.03:0\n")
        self.row.update(event="interpose_build", reason="measured_interpose_build",
                        source_commit=commit, git_head_sha=commit, git_tree_sha=tree,
                        features=[], standalone=False, profile="release", cargo_profile="release", codegen_units=units,
                        target_triple=self.row["target"], target_dir=str(target), log_sha256=digest(log),
                        peak_rss_kib=123456, wall_ms=7030, rch_build_id=self.proof["build_id"],
                        source_content_root=self.root["content_root"], artifact_bytes=library.stat().st_size,
                        artifact_sha256=digest(library), elf_sha256=digest(library))
        self.row["command"] = ["rch", *interpose_args(self.row, units)]
        inventory = run / "abi_audit.json"
        inventory.write_text(json.dumps(receipt_inventory(library, "interpose")))
        self.row["abi_audit_sha256"] = digest(inventory)
        return source, run, library

    def test_measured_release_requires_emitted_tls_and_allocator_evidence(self):
        source, run, _ = self.retained_interpose()
        inventory = run / "abi_audit.json"
        report = worker_record(inventory.read_bytes(), "abi_audit")
        original = report.pop("release_elf")
        for change in (None, dict(descriptor_count=True), dict(tls_relocation="R_AARCH64_TLSDESC"),
                       dict(tls_bytes=0), dict(nx_stack=False), dict(relro_bytes=0), dict(bind_now=1),
                       dict(allocator_symbols=["free"]), dict(allocator_tls_get_addr=["malloc"])):
            with self.subTest(change=change):
                if change is not None:
                    report["release_elf"] = dict(original, **change)
                inventory.write_text(json.dumps(report))
                # Even a recomputed inventory digest cannot rescue invalid ELF evidence.
                self.row["abi_audit_sha256"] = digest(inventory)
                for name in ("library_build.jsonl", "binary_build_manifest.json"):
                    (run / name).write_text(json.dumps(self.row))
                with self.assertRaisesRegex(ValueError, "invalid_interpose_audit|interpose_elf_audit_failed"):
                    verify_interpose_build(run, root=source)

    def test_codegen_pair_requires_distinct_measured_inputs_and_does_not_authorize_release(self):
        def retain(run):
            for name in ("binary_build_manifest.json", "library_build.jsonl"):
                (run / name).write_text(json.dumps(self.row))

        source, baseline, _ = self.retained_interpose()
        retain(baseline)
        one = dict(self.row)
        self.row["trace_id"] = "f" * 32
        self.proof["build_id"] += 1
        _, same, _ = self.write_run(source, "same", 4)
        retain(same)
        with self.assertRaisesRegex(ValueError, "distinct libraries"):
            verify_codegen_pair(same, baseline, 4, root=source)
        with self.library.open("ab") as stream:
            stream.write(b"candidate")
        for units in (4, 8, 16):
            _, run, _ = self.write_run(source, f"thin{units}", units)
            retain(run)
            pair = verify_codegen_pair(run, baseline, units, root=source)
            self.assertEqual(pair, {"baseline": one, "candidate": self.row})
            with self.assertRaisesRegex(ValueError, "codegen_units"):
                verify_interpose_build(run, root=source)
            with self.assertRaisesRegex(ValueError, "codegen_units"):
                verify_codegen_pair(run, baseline, 4 if units != 4 else 8, root=source)
            log = run / "rch_build.log"
            log.write_text(log.read_text().replace("lto=thin", "lto=fat"))
            self.row["log_sha256"] = digest(log)
            retain(run)
            with self.assertRaisesRegex(ValueError, "worker_codegen_mismatch"):
                verify_codegen_pair(run, baseline, units, root=source)
        with self.assertRaisesRegex(ValueError, "ThinLTO candidate"):
            verify_codegen_pair(baseline, baseline, 1, root=source)

    def test_caller_requires_one_remote_receipt_for_the_compiled_source(self):
        sha = digest(self.library)
        marker = "[RCH] source content receipt: "
        self.root["files"] = [dict(path="caller.c", sha256=sha)]
        log = marker + json.dumps(self.proof) + "\n"
        expected = {"caller.c": sha}
        self.assertEqual(caller_receipt(log, expected), self.proof)
        for bad in ("", log + log, "[RCH] local\n" + log, log.replace(sha, "0" * 64),
                    log.replace("caller.c", "other.c"),
                    marker + json.dumps(dict(self.proof, command_exit_code=False)),
                    marker + json.dumps(dict(self.proof, command_exit_code=1)),
                    marker + json.dumps(dict(self.proof, worker_id=None))):
            with self.assertRaises(ValueError):
                caller_receipt(bad, expected)

    def test_remote_link_requires_each_input_exactly_once(self):
        names = ("caller.c", "allocator_provider.h", "start.S", "libfrankenlibc_replace.so")
        expected = {name: hashlib.sha256(name.encode()).hexdigest() for name in names}
        files = [dict(path=name, sha256=value) for name, value in expected.items()]

        def verify(rows):
            self.root["files"] = [dict(path=".rchignore"), *rows]
            return caller_receipt("[RCH] source content receipt: " + json.dumps(self.proof), expected)

        self.assertEqual(verify(files), self.proof)
        for item in files:
            rest = [row for row in files if row is not item]
            for bad in (rest, [*files, item], [*rest, dict(item, sha256="0" * 64)],
                        [*files, dict(item, path="foreign.h")]):
                with self.subTest(item=item["path"], files=bad), self.assertRaises(ValueError):
                    verify(bad)

    def test_fixture_commands_preserve_spec_flags_and_auxiliary_inputs(self):
        spec = worker_record((ROOT / "tests/conformance/c_fixture_spec.json").read_bytes(), "fixture_spec")
        sources = {}
        for row in spec["fixtures"]:
            source = ROOT / row["source"]
            sources[row["id"]] = fixture_inputs(source)
            compiler = "g++" if source.suffix == ".cpp" else "gcc"
            command = [compiler, *row["compile_flags"], source.name, "-o", "probe", *row["link_flags"]]
            self.assertEqual(next(fixture_commands(source, row)), (row["id"], command))
        self.assertIn("allocator_provider.h", sources["fixture_malloc_stress"])
        for name in ("fixture_pthread", "fixture_pthread_mutex_adversarial", "fixture_ctype", "fixture_socket",
                     "fixture_io", "fixture_string", "fixture_nss", "fixture_startup"):
            self.assertIn("fixture_provider.h", sources[name])
        self.assertIn("fixture_provider.h", fixture_inputs(ROOT / "tests/integration/fixture_iconv_flags.c"))
        self.assertIn("ws8_maps.hpp", sources["fixture_cxx_runtime"])
        first = ROOT / "tests/integration/fixture_hardened_first_heal.c"
        main, injector = fixture_commands(first, None)
        self.assertIn("-fno-builtin-strlen", main[1])
        self.assertIn("-Wl,-z,now", main[1])
        self.assertEqual(injector[0], "fixture_hardened_first_heal_fork_signal_injector.so")
        self.assertIn("-shared", injector[1])
        self.assertIn("-DFRANKENLIBC_FORK_SIGNAL_INJECTOR", injector[1])

    def test_native_stdio_variants_keep_distinct_linkage_and_provider_checks(self):
        variants = ws8_build.stdio_fixtures()
        self.assertEqual(len(variants), 8)
        self.assertEqual(len({tuple(cmd) for _, cmd in variants.values()}), len(variants))
        for name, (source, command) in variants.items():
            with self.subTest(name=name):
                self.assertTrue(source.is_file())
                self.assertIn("-ldl", command)
                self.assertEqual(command[command.index("-o") - 1:command.index("-o") + 2],
                                 [source.name, "-o", "probe"])
                if name == "fixture_callback_unwind.bin":
                    self.assertEqual(command[0], "g++")
                    self.assertIn("-std=c++17", command)
                    self.assertIn("-pthread", command)
                else:
                    self.assertEqual(command[0], "gcc")
                    self.assertIn("-std=c11", command)
                if name == "fixture_stdio_printf.bin":
                    self.assertEqual(command[-3:], ["-ldl", "-lm", "-pthread"])
                elif source.suffix == ".c":
                    self.assertIn("-fno-builtin", command)
                    self.assertIn("-Werror", command)
        self.assertEqual(variants["fixture_stdio_errors.bin"][1][-2:], ["-pthread", "-ldl"])
        for style, flags in (("copy", ["-fno-pic", "-no-pie"]), ("pie-copy", ["-fPIE", "-pie"]),
                             ("got", ["-fPIC", "-pie"])):
            source, command = variants[f"fixture_stdio_globals.{style}.bin"]
            self.assertEqual(source.name, "fixture_stdio_globals.c")
            self.assertEqual(command[command.index(source.name) - 2:command.index(source.name)], flags)

    def test_compiler_identity_ignores_linker_and_foreign_startup_objects(self):
        gcc = "GCC: (Ubuntu) 15.2.0"
        rust = "rustc version 1.100.0-nightly (908501772 2026-08-30)"
        clang = "Ubuntu clang version 20.1.0"
        for rows in ((gcc, rust, clang), (clang, rust, gcc), (rust, gcc, clang)):
            dump = "\n".join(f"  [{i:6x}]  {s}" for i, s in enumerate(("Linker: LLD 23", *rows)))
            for driver, expected in (("rustc", rust), ("gcc", gcc), ("g++", gcc),
                                     ("/usr/bin/clang", clang), ("clang++", clang)):
                with self.subTest(driver=driver, rows=rows):
                    self.assertEqual(ws8_build.compiler_identity(dump, driver), expected)
        # A stripped probe or ambiguous versions can support only the driver name.
        for dump in ("", "[1]  " + gcc, "[1]  " + rust + "\n[44]  rustc version 1.99.0"):
            self.assertEqual(ws8_build.compiler_identity(dump, "rustc"), "rustc")

    def test_fixture_replay_binds_transitive_inputs_command_job_and_executable(self):
        directory = self.library.parent
        source = directory / "fixture.c"
        source.write_text('#include "first.h"\n')
        (directory / "first.h").write_text('#include "second.h"\n')
        header = directory / "second.h"
        header.write_text('#include "first.h"\n')
        name, command = next(fixture_commands(source, None))

        def replay(argv=command):
            return prepare_fixture(directory, source, name, argv, reuse_only=True)

        entry = directory / name
        with self.assertRaisesRegex(ValueError, "missing or indirect"):
            replay()
        self.assertFalse(entry.exists())
        probe = entry / "caller/probe"
        probe.parent.mkdir(parents=True)
        shutil.copyfile("/bin/true", probe)
        probe.chmod(0o755)
        inputs = {path.name: digest(path) for path in (source, directory / "first.h", header)}
        self.root["files"] = [dict(path=key, sha256=value) for key, value in inputs.items()]
        self.proof["command_sha256"] = hashlib.sha256(" ".join(command).encode()).hexdigest()
        log = entry / "rch.log"
        log.write_text("[RCH] source content receipt: " + json.dumps(self.proof))
        stamp = entry / "build.json"
        record = dict(command=command, compiler=ws8_build.fixture_compiler(probe, command[0]),
                      input_sha256=inputs, source_sha256=digest(source),
                      worker_id="builder", build_id=123, log_sha256=digest(log), executable_sha256=digest(probe))
        stamp.write_text(json.dumps(record))
        self.assertEqual(replay(), (probe, log, record))
        c11 = [command[0], "-std=c11", *command[1:]]
        stamp.write_text(json.dumps(dict(record, command=c11)))
        with self.assertRaisesRegex(ValueError, "build mismatch"):
            replay(c11)
        # RCH quotes the flag containing '=' even though Python's shlex
        # would emit a bare word. A stale receipt must still fail above.
        quoted = "gcc '-std=c11' -O2 -Wall -Wextra fixture.c -o probe"
        proof = dict(self.proof, command_sha256=hashlib.sha256(quoted.encode()).hexdigest())
        original_log = log.read_bytes()
        log.write_text("[RCH] source content receipt: " + json.dumps(proof))
        stamp.write_text(json.dumps(dict(record, command=c11, log_sha256=digest(log))))
        self.assertEqual(replay(c11)[0], probe)
        with self.assertRaisesRegex(ValueError, "unsupported fixture command"):
            replay([*command, "-std=c11;echo"])
        log.write_bytes(original_log)
        changed = [*command, "-lm"]
        for field in (dict(command=changed), dict(build_id=124), dict(worker_id="other"),
                      dict(compiler=None), dict(compiler="clang version 1.0"),
                      dict(log_sha256="0" * 64), dict(source_sha256="0" * 64)):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "build mismatch"):
                stamp.write_text(json.dumps(dict(record, **field)))
                replay(field.get("command", command))
        stamp.write_text(json.dumps(record))
        header.write_text("#define CHANGED 1\n")
        with self.assertRaisesRegex(ValueError, "changed worker input"):
            replay()
        header.write_text('#include "first.h"\n')
        probe.write_bytes(b"replacement")
        with self.assertRaisesRegex(ValueError, "build mismatch"):
            replay()
        (entry / "alias").hardlink_to(probe)
        with self.assertRaisesRegex(ValueError, "missing or indirect"):
            replay()
        source.write_text('#include "../second.h"\n')
        with self.assertRaisesRegex(ValueError, "sibling"):
            replay()

    def test_latency_budget_is_paired_per_round_mode_and_workload(self):
        cases = [("memcmp-heap", 63), ("sort100k-numeric", 100000), ("python3-json-regex", 6000),
                 ("node-eval", 3)]
        arms = ("strict", "hardened", "incumbent-strict", "incumbent-hardened", "glibc")
        samples = {(name, length, arm): [100, 200, 300] for name, length in cases for arm in arms}
        # A ratio of medians would report 200/200 and miss two slow pairs.
        samples["memcmp-heap", 63, "strict"] = [103, 200, 309]
        samples["sort100k-numeric", 100000, "hardened"] = [102, 204, 306]
        samples["python3-json-regex", 6000, "hardened"] = [90, 206, 310]
        samples["node-eval", 3, "strict"] = [103, 210, 305]
        samples["memcmp-heap", 63, "glibc"] = [50, 100, 150]
        results = paired_latency(samples, cases, 3)
        self.assertEqual(len(results), 8)
        self.assertEqual([(r["operation"], r["mode"]) for r in results if not r["passed"]],
                         [("memcmp-heap", "strict"), ("python3-json-regex", "hardened"), ("node-eval", "strict")])
        self.assertEqual(results[0]["candidate_over_baseline"], 1.03)
        self.assertEqual(results[0]["candidate_over_glibc"], 2.06)
        self.assertEqual(results[0]["baseline_over_glibc"], 2)
        for bad in ([], [1, 2], [1, 0, 3], [1, True, 3], [1, 2, 3, 4]):
            samples["memcmp-heap", 63, "glibc"] = bad
            with self.assertRaisesRegex(ValueError, "incomplete paired"):
                paired_latency(samples, cases, 3)

    def test_interpose_replay_rejects_replaced_audits_and_rehashed_drift(self):
        source, run, _ = self.retained_interpose()
        inventory = run / "abi_audit.json"
        original = worker_record(inventory.read_bytes(), "test_inventory")
        first, *rest = original["exports"]
        for change, error in (
            ({"exports": list(reversed(original["exports"]))}, "abi_audit_sha256"),
            ({"exports": [dict(first, name="other", matched=False), *rest]}, "version_audit_failed"),
            ({"missing": [{"name": "fromfp"}]}, "version_audit_failed"),
            ({"inventory_errors": ["mismatched version script"]}, "version_audit_failed"),
            ({"summary": dict(original["summary"], expected_entries=True)}, "invalid_interpose_audit"),
            ({"profile": "standalone-replace-release-linux-x86_64"}, "audit_identity_mismatch"),
            ({"library_sha256": "0" * 64}, "audit_identity_mismatch"),
            ({"errors": ["hidden failure"]}, "invalid_interpose_audit"),
            ({"exports": []}, "invalid_interpose_audit"),
            ({"errors": ["version loss"], "summary": dict(original["summary"], errors=1)}, "version_audit_failed"),
        ):
            with self.subTest(change=change):
                inventory.write_text(json.dumps(dict(original, **change)))
                row = self.row.copy()
                if error != "abi_audit_sha256":
                    row["abi_audit_sha256"] = digest(inventory)
                for name in ("binary_build_manifest.json", "library_build.jsonl"):
                    (run / name).write_text(json.dumps(row))
                with self.assertRaisesRegex(ValueError, error):
                    verify_interpose_build(run, root=source)

    def test_interpose_binds_rehashed_inventory_to_actual_definitions(self):
        source, run, _ = self.retained_interpose()
        inventory = run / "abi_audit.json"
        original = worker_record(inventory.read_bytes(), "test_inventory")
        first, *rest = original["exports"]
        self.assertTrue(original["version_definitions"])
        summary = original["summary"]
        reduced = dict(summary, entries=len(rest), expected_entries=len(rest),
                       base_names=len({item["name"] for item in rest}),
                       by_kind=dict(Counter(item["kind"] for item in rest)))
        for change, reason in (
            (dict(exports=[rest[0], *rest]), "duplicate export"),
            (dict(exports=rest, summary=reduced), "unexpected " + first["name"]),
            (dict(exports=[dict(first, name="unlisted_symbol"), *rest]), "export differs from ELF"),
            (dict(exports=[dict(first, version="GLIBC_0.0"), *rest]), "export differs from ELF"),
            (dict(exports=[dict(first, default=not first["default"]), *rest]), "export differs from ELF"),
            (dict(exports=[dict(first, default=int(first["default"])), *rest]), "malformed dynamic export"),
            (dict(exports=[dict(first, size=first["size"] + 1), *rest]), "export differs from ELF"),
            (dict(exports=[dict(first, variant_pcs=not first["variant_pcs"]), *rest]), "export differs from ELF"),
            (dict(version_definitions=original["version_definitions"][:-1]), "version definitions"),
            (dict(name_drift=dict(missing=[first["name"]], unexpected=[], changed=[])), "contradictory symbol drift"),
            (dict(summary=dict(summary, base_names=summary["base_names"] + 1)), "dynamic symbol totals"),
            (dict(summary=dict(summary, by_kind={"FUNC": len(rest) + 1})), "dynamic symbol totals"),
        ):
            inventory.write_text(json.dumps(dict(original, **change)))
            row = dict(self.row, abi_audit_sha256=digest(inventory))
            for name in ("binary_build_manifest.json", "library_build.jsonl"):
                (run / name).write_text(json.dumps(row))
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, "invalid_interpose_audit: " + reason):
                verify_interpose_build(run, root=source)

    def test_self_consistent_host_exports_do_not_qualify_as_release_libc(self):
        from claim_reconciliation import release_abi

        source, run, library = self.retained_interpose()
        for name in ("binary_build_manifest.json", "library_build.jsonl"):
            (run / name).write_text(json.dumps(self.row))
        row = verify_interpose_build(run, root=source)
        with self.assertRaisesRegex(ValueError, "release ABI errors"):
            release_abi(library, "x86_64", "interpose", row["artifact_sha256"], row["abi_audit_sha256"])

    @unittest.skipUnless(os.uname().machine == "x86_64", "x86-64 interposer audit")
    def test_real_host_library_fails_measured_interpose_audit_and_retains_inventory(self):
        host = next(Path(line.split(maxsplit=5)[5]) for line in Path("/proc/self/maps").read_text().splitlines()
                    if line.endswith("/libc.so.6"))
        directory = self.library.parent
        result = audit_staged_library(host, digest(host), "x86_64", directory, run_cmd, profile="interpose")
        self.assertEqual(result["status"], "fail")
        self.assertEqual(result["reason"], "interpose_version_audit_failed")
        inventory = worker_record((directory / "abi_audit.json").read_bytes(), "host_inventory")
        self.assertEqual(inventory["library_sha256"], digest(host))
        self.assertGreater(result["summary"]["errors"], 0)
        self.assertIn("__frankenlibc_healing_action_count", inventory["name_drift"]["missing"])

    def test_interpose_replay_rechecks_worker_evidence_even_if_both_reports_change(self):
        source, run, library = self.retained_interpose()
        manifest = run / "binary_build_manifest.json"
        telemetry = run / "library_build.jsonl"

        def retain(**changes):
            data = dict(self.row, **changes)
            manifest.write_text(json.dumps(data, indent=2))
            telemetry.write_text(json.dumps(data, sort_keys=True) + "\n")

        retain()
        self.assertEqual(verify_interpose_build(run, root=source), self.row)
        for change in (dict(status="blocked"), dict(exit_code=False), dict(codegen_units=4),
                       dict(target_dir=str(run)), dict(command=["cargo", "build"]), dict(wall_ms=7031),
                       dict(peak_rss_kib=MAX_RELEASE_RSS_KIB + 1), dict(peak_rss_kib=123),
                       dict(compiler_driver_sha256="0" * 64), dict(source_commit="0" * 40),
                       dict(rch_build_id=124), dict(elf_sha256="0" * 64), dict(log_sha256="0" * 64)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                retain(**change)
                verify_interpose_build(run, root=source)
        retain()
        telemetry.write_text(json.dumps(dict(self.row, compiler_exit_code=False)))
        with self.assertRaisesRegex(ValueError, "manifest_telemetry"):
            verify_interpose_build(run, root=source)
        retain()
        with library.open("ab") as stream:
            stream.write(b"changed")
        retain(artifact_bytes=library.stat().st_size, artifact_sha256=digest(library), elf_sha256=digest(library))
        with self.assertRaisesRegex(ValueError, "worker_elf_mismatch"):
            verify_interpose_build(run, root=source)

    def test_interpose_replay_rejects_uncommitted_inputs_and_replaced_logs(self):
        source, run, _ = self.retained_interpose()
        for name in ("binary_build_manifest.json", "library_build.jsonl"):
            (run / name).write_text(json.dumps(self.row))
        (source / "unrelated-notes").write_text("unrelated")
        self.assertEqual(verify_interpose_build(run, root=source), self.row)
        with (run / "rch_build.log").open("a") as stream:
            stream.write("changed\n")
        with self.assertRaisesRegex(ValueError, "log_changed"):
            verify_interpose_build(run, root=source)
        (source / "crates").mkdir()
        (source / "crates/new.rs").write_text("untracked input")
        with self.assertRaisesRegex(ValueError, "uncommitted interpose inputs: .*crates/"):
            verify_interpose_build(run, root=source)
        (source / "Cargo.lock").write_text("local change")
        with self.assertRaisesRegex(ValueError, "uncommitted interpose inputs: .*Cargo.lock"):
            verify_interpose_build(run, root=source)

    def test_interpose_replay_rejects_local_changes_to_capability_checks(self):
        source, run, _ = self.retained_interpose()
        for name in ("binary_build_manifest.json", "library_build.jsonl"):
            (run / name).write_text(json.dumps(self.row))
        self.assertEqual(verify_interpose_build(run, root=source), self.row)
        (source / "scripts/link_standalone.py").write_text("RESTRICTED_NIS = {}\n")
        with self.assertRaisesRegex(ValueError, r"uncommitted interpose inputs: .*link_standalone\.py"):
            verify_interpose_build(run, root=source)

    def test_interpose_replay_rejects_local_dns_peer_changes(self):
        source, run, _ = self.retained_interpose()
        for name in ("binary_build_manifest.json", "library_build.jsonl"):
            (run / name).write_text(json.dumps(self.row))
        self.assertEqual(verify_interpose_build(run, root=source), self.row)
        peer = source / "tests/integration/native_dns_fixture.py"
        peer.parent.mkdir(parents=True)
        peer.write_text("changed DNS responses\n")
        with self.assertRaisesRegex(ValueError, r"uncommitted interpose inputs: .*native_dns_fixture\.py"):
            verify_interpose_build(run, root=source)

    def assert_caller_change_rejected(self, script):
        source, run, _ = self.retained_interpose()
        for name in ("binary_build_manifest.json", "library_build.jsonl"):
            (run / name).write_text(json.dumps(self.row))
        self.assertEqual(verify_interpose_build(run, root=source), self.row)
        (source / "scripts" / script).write_text("changed workload\n")
        with self.assertRaisesRegex(ValueError, r"uncommitted interpose inputs: .*" + re.escape(script)):
            verify_interpose_build(run, root=source)

    def test_measured_comparisons_include_the_benchmark_caller(self):
        source, run, _ = self.retained_interpose()
        for name in ("binary_build_manifest.json", "library_build.jsonl"):
            (run / name).write_text(json.dumps(self.row))
        self.assertEqual(verify_interpose_build(run, root=source), self.row)
        caller = "tests/integration/fixture_membrane_access.c"
        (source / caller).parent.mkdir(parents=True, exist_ok=True)
        (source / caller).write_text("changed timed loop\n")
        with self.assertRaisesRegex(ValueError, "uncommitted interpose inputs: .*fixture_membrane_access"):
            verify_interpose_build(run, root=source)
        self.assertIn(caller, ws8_build.source_paths(source))

    def test_interpose_replay_rejects_local_startup_workload_changes(self):
        self.assert_caller_change_rejected("startup_workload.py")

    def test_interpose_replay_rejects_local_differential_changes(self):
        self.assert_caller_change_rejected("check_differential_glibc.sh")

    def test_caller_cli_refuses_unmeasured_library_without_running_pytest(self):
        run = self.library.parent
        for script, args in ((RUSTC_WRAPPER, ["--verify-interpose", run]),
                             ("scripts/ci.sh", ["--test-interpose", run]),
                             ("scripts/check_baseline_isa.sh", ["--measured", run, "4"])):
            with self.subTest(script=script):
                proc = subprocess.run(["bash", ROOT / script, *args], text=True, capture_output=True,
                                      cwd=run, timeout=15, check=False)
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertIn("missing or indirect interpose input", proc.stdout + proc.stderr)
                self.assertNotIn("release caller and promotion checks", proc.stdout)
                self.assertNotIn("Baseline x86-64 ISA gate", proc.stdout)

    def test_comparison_refuses_unmeasured_runs_and_self_comparisons_before_dispatch(self):
        run = self.library.parent
        out = run / "output"
        script = ROOT / "scripts/check_membrane_access.py"
        for args, reason in (
            ([run, "--compare-codegen", "4", "--incumbent", run], "missing or indirect interpose input"),
            ([run, "--compare-codegen", "8"], "requires --incumbent"),
            ([self.library, "--benchmark", "--incumbent", self.library], "requires distinct libraries"),
            ([self.library, "--incumbent", self.library], "requires a benchmark"),
        ):
            with self.subTest(args=args):
                result = subprocess.run([sys.executable, "-B", script, *args, "--output", out],
                                        cwd=run, capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn(reason, result.stderr)
                self.assertFalse(out.exists())

    def test_worker_command_keeps_cargo_visible_and_limits_experiments(self):
        for units in (1, 4, 8, 16):
            cmd = interpose_args(self.row, units)
            self.assertEqual(cmd[:4], ["exec", "--require-remote", "--worker", "builder"])
            self.assertEqual(cmd[cmd.index("--") + 1], "cargo")
            self.assertIn("--locked", cmd)
            self.assertIn("--source-content-receipt", cmd)
            self.assertIn("--no-overlay", cmd)
            self.assertNotIn("--overlay-path", cmd)
            cargo = cmd[cmd.index("--") + 1:]
            if units == 1:
                self.assertEqual(cargo[:2], ["cargo", "build"])
            else:
                self.assertEqual(cargo[:7], ["cargo", "run", "--release", "--manifest-path",
                                              CODEGEN_MANIFEST, "--frozen", "--"])
                self.assertIn("--locked", cargo[7:])
                self.assertIn("-p", cargo[7:])
                self.assertNotIn("--job", cmd)
            self.assertIn(f"profile.release.package.frankenlibc-abi.codegen-units={units}", cmd)
            self.assertIn(f'env.FLC_RELEASE_UNITS="{units}"', cmd)
            self.assertEqual('profile.release.lto="thin"' in cmd, units != 1)
        for units in (True, 0, 3, 32):
            with self.assertRaises(ValueError):
                interpose_args(self.row, units)
        for cmd in (LIBRARY_COMMAND, ARM_LIBRARY_COMMAND):
            self.assertIn("--locked", cmd)
            self.assertEqual(cmd[cmd.index("-j") + 1], "1")
        for change in (dict(status="blocked"), dict(target="aarch64-unknown-linux-gnu"),
                       dict(worker_id="--local"), dict(trace_id="invalid"), dict(source_commit="main")):
            with self.assertRaises(ValueError):
                interpose_args({**self.row, **change}, 1)

    def test_worker_time_is_per_run_and_counts_hundredths(self):
        trace = self.row["trace_id"]
        sample = f"FLC_RELEASE:{trace}:123456:7.03:0\n"
        self.assertEqual(compiler_measurements("other output\n" + sample, trace),
                         dict(peak_rss_kib=123456, wall_ms=7030, compiler_exit_code=0))
        for invalid in ("", sample + sample, sample.replace(trace, "other"), sample.replace("7.03", "nan"),
                        sample + sample.replace(trace, "other"), sample + "FLC_RELEASE:truncated"):
            with self.assertRaisesRegex(ValueError, "worker_measurement"):
                compiler_measurements(invalid, trace)
        self.assertTrue(release_measurement_ok(MAX_RELEASE_RSS_KIB, 1))
        for rss, wall in ((MAX_RELEASE_RSS_KIB + 1, 1), (0, 1), (True, 1), (1, False), (1, 0), (1, None)):
            self.assertFalse(release_measurement_ok(rss, wall))

    def test_worker_records_actual_child_exit_and_only_hashes_on_success(self):
        trace = self.row["trace_id"]
        for action, expected in (("pass", 0), ("raise SystemExit(17)", 17),
                                 ("import signal; signal.raise_signal(signal.SIGTERM)", 143)):
            with self.subTest(expected=expected):
                command = [sys.executable, "-B", "-c", f"import time; time.sleep(0.02); {action}",
                           "--crate-type=cdylib,rlib,staticlib", "-Copt-level=3", "-Zthreads=4",
                           "-Cllvm-args=-enable-tlsdesc", "-Ccodegen-units=1"]
                with redirect_stderr(io.StringIO()) as output:
                    self.assertEqual(run_abi_compiler(command, trace, self.library, 1), expected)
                log = output.getvalue()
                sample = compiler_measurements(log, trace)
                self.assertEqual(sample["compiler_exit_code"], expected)
                self.assertGreater(sample["peak_rss_kib"], 0)
                self.assertGreaterEqual(sample["wall_ms"], 20)
                if expected == 0:
                    self.assertIn(f"FLC_ELF:{trace}:{digest(self.library)}\n", log)
                else:
                    self.assertNotIn("FLC_ELF:", log)

    @unittest.skipUnless(sys.platform == "linux", "the release workers use Linux procfs and wait4")
    def test_worker_stops_over_budget_compiler_and_accounts_for_short_peaks(self):
        # Exercise the actual child monitor with a small process-local budget.
        # A separate worker process would still see the fixed production limit.
        self.addCleanup(setattr, ws8_build, "MAX_RELEASE_RSS_KIB", MAX_RELEASE_RSS_KIB)
        limit = ws8_build.MAX_RELEASE_RSS_KIB = 32 * 1024
        trace = self.row["trace_id"]
        child = self.library.parent / "consume_memory.py"
        child.write_text("""import os, sys, time
if sys.argv[1] == "sustained":
    data = bytearray(40 * 1024 * 1024)
    time.sleep(2)
    sys.exit(17)
# A linker child can peak without raising the compiler's own VmHWM.
# Linux wait4 includes the largest reaped child in its final sample.
pid = os.fork()
if not pid:
    data = bytearray(40 * 1024 * 1024)
    os._exit(0)
assert os.waitpid(pid, 0) == (pid, 0)
""")
        for case, action, compiler_code, wrapper_code in (
            ("sustained", "stop_requested", 137, 137),
            ("linker", "over_limit_at_exit", 0, 2),
        ):
            command = [sys.executable, "-I", "-S", str(child), case,
                       "--crate-type=cdylib,rlib,staticlib", "-Copt-level=3", "-Zthreads=4",
                       "-Cllvm-args=-enable-tlsdesc", "-Ccodegen-units=1"]
            with self.subTest(case=case), redirect_stderr(io.StringIO()) as output:
                status = run_abi_compiler(command, trace, self.library, 1)
                log = output.getvalue()
                self.assertEqual(status, wrapper_code, log)
                self.assertNotIn("FLC_ELF:", log)
                sample = compiler_measurements(log, trace)
                self.assertEqual(sample["compiler_exit_code"], compiler_code)
                self.assertGreater(sample["peak_rss_kib"], limit)
                self.assertEqual(sample["rss_limit_kib"], limit)
                self.assertEqual(sample["rss_limit_action"], action)
                build = dict(stderr=log, elapsed_seconds=3, exit_code=101)
                metrics = standalone_build_metrics(build, self.library, trace, sample["peak_rss_kib"])
                self.assertEqual(metrics["status"], "failed")
                self.assertEqual(metrics["reason"], "compiler_rss_limit_exceeded")
                self.assertIsNone(metrics["artifact_sha256"])

    @unittest.skipUnless(sys.platform == "linux" and hasattr(os, "pidfd_open")
                         and Path("/proc/thread-self/children").is_file(), "Linux worker pidfds and procfs")
    def test_worker_stops_only_the_oversized_nested_linker(self):
        self.addCleanup(setattr, ws8_build, "MAX_RELEASE_RSS_KIB", MAX_RELEASE_RSS_KIB)
        limit = ws8_build.MAX_RELEASE_RSS_KIB = 32 * 1024
        trace = self.row["trace_id"]
        child = self.library.parent / "link.py"
        # A compiler thread launches a driver which waits for the real linker.
        # The driver reports a distinct error only if its other child survives.
        child.write_text("""import signal, subprocess, sys, threading, time
cmd = [sys.executable, "-I", "-S", __file__]
if sys.argv[1] == "linker":
    data = bytearray(40 * 1024 * 1024)
    time.sleep(2)
    sys.exit(17)
if sys.argv[1] == "sibling":
    sys.exit(0 if sys.stdin.read() == "done" else 18)
if sys.argv[1] == "driver":
    with subprocess.Popen(cmd + ["sibling"], stdin=subprocess.PIPE, text=True) as sibling:
        rc = subprocess.run(cmd + ["linker"]).returncode
        sibling.communicate("done")
        sys.exit(19 if rc == -signal.SIGKILL and sibling.returncode == 0 else 20)
codes = []
thread = threading.Thread(target=lambda: codes.append(subprocess.run(cmd + ["driver"]).returncode))
thread.start()
thread.join()
time.sleep(0.25)  # The helper's peak must not kill the compiler on the next poll.
sys.exit(codes[0])
""")
        command = [sys.executable, "-I", "-S", str(child), "compiler",
                   "--crate-type=cdylib,rlib,staticlib", "-Copt-level=3", "-Zthreads=4",
                   "-Cllvm-args=-enable-tlsdesc", "-Ccodegen-units=1"]
        with redirect_stderr(io.StringIO()) as output:
            status = run_abi_compiler(command, trace, self.library, 1)
        log = output.getvalue()
        self.assertEqual(status, 19, log)
        self.assertNotIn("FLC_ELF:", log)
        sample = compiler_measurements(log, trace)
        self.assertEqual(sample["compiler_exit_code"], 19)
        self.assertGreater(sample["peak_rss_kib"], limit)
        self.assertEqual(sample["rss_limit_action"], "stop_requested")

    def test_external_signal_is_not_an_rss_stop(self):
        trace = self.row["trace_id"]
        peak = MAX_RELEASE_RSS_KIB + 1
        timing = f"FLC_RELEASE:{trace}:{peak}:12.51:137\n"
        marker = f"FLC_RSS_LIMIT:{trace}:{MAX_RELEASE_RSS_KIB}:stop_requested\n"
        self.assertNotIn("rss_limit_action", compiler_measurements(timing, trace))
        for log in (timing + marker * 2, timing + marker.replace(trace, "b" * 32),
                    timing + marker.replace("stop_requested", "unknown"),
                    timing + marker.replace(str(MAX_RELEASE_RSS_KIB), str(peak)),
                    timing.replace(str(peak), str(MAX_RELEASE_RSS_KIB)) + marker):
            with self.subTest(log=log), self.assertRaisesRegex(ValueError, "invalid_worker_rss_limit"):
                compiler_measurements(log, trace)

    def test_worker_observes_actual_codegen_arguments_including_overrides(self):
        trace = self.row["trace_id"]
        args = ["--crate-type", "cdylib", "-C", "opt-level=3", "-Cllvm-args=-enable-tlsdesc", "--codegen=codegen-units=4",
                "--codegen", "lto=thin", "-Zthreads=4", "-C", "metadata=unrelated"]
        # Exercise argv capture through the real wrapper with a lightweight child.
        with redirect_stderr(io.StringIO()) as output:
            self.assertEqual(run_abi_compiler([sys.executable, "-B", "-c", "pass", *args],
                                              trace, self.library, 4), 0)
        log = output.getvalue()
        check_compiler_codegen(log, trace, 4)
        for invalid in ("", log + log, log.replace(trace, "b" * 32), log.replace("opt-level=3", "opt-level=1"),
                        log.replace("lto=thin", "lto=fat"), log.replace("llvm-args=-enable-tlsdesc", ""),
                        log.replace("codegen-units=4", 'codegen-units=4", "codegen-units=8')):
            with self.assertRaisesRegex(ValueError, "worker_codegen_mismatch"):
                check_compiler_codegen(invalid, trace, 4)
        with self.assertRaisesRegex(ValueError, "worker_codegen_mismatch"):
            check_compiler_codegen(log, trace, 8)

    def test_mixed_outputs_cannot_masquerade_as_thin_lto(self):
        trace = self.row["trace_id"]
        args = ["rustc", "-Copt-level=3", "-Cllvm-args=-enable-tlsdesc", "-Zthreads=4"]

        def verify(units, *flags):
            observed = compiler_codegen([*args, f"-Ccodegen-units={units}", *flags])
            check_compiler_codegen(f"FLC_CODEGEN:{trace}:{json.dumps(observed)}", trace, units)

        verify(1, "--crate-type=cdylib", "--crate-type", "rlib", "--crate-type=staticlib")
        verify(1, "--crate-type=cdylib,staticlib,rlib")
        for units in (4, 8, 16):
            verify(units, "--crate-type=cdylib", "-Clto=thin")
            for flags in (["--crate-type=cdylib,staticlib,rlib"], ["--crate-type=cdylib"],
                          ["--crate-type=cdylib,rlib", "-Clto=thin"], ["-Clto=thin"],
                          ["--crate-type=cdylib", "--crate-type=staticlib", "-Clto=thin"]):
                with self.subTest(units=units, flags=flags), self.assertRaisesRegex(ValueError, "worker_codegen"):
                    verify(units, *flags)

    def test_release_measurements_reject_nonbaseline_codegen_overrides(self):
        trace = self.row["trace_id"]
        common = ["rustc", "-Copt-level=3", "-Cllvm-args=-enable-tlsdesc", "-Z", "threads=4"]
        for units, output in ((1, ["--crate-type=cdylib,rlib,staticlib"]),
                              (4, ["--crate-type", "cdylib", "-Clto=thin"])):
            args = [*common, f"-Ccodegen-units={units}", *output]

            def verify(command, count=units):
                settings = json.dumps(compiler_codegen(command))
                check_compiler_codegen(f"FLC_CODEGEN:{trace}:{settings}", trace, count)

            verify(args)
            for override in (["-Ctarget-cpu=native"], ["-C", "target-feature=+avx2,+fma"],
                             ["--codegen=target-cpu=x86-64-v3"], ["--codegen", "target_feature=+sse4.2"],
                             ["-Ccodegen_units=32"], ["-C", "opt_level=1"], ["-Cllvm_args=-other"],
                             ["-Zthreads=8"], ["-Z", "no-parallel-llvm"], ["@overrides.rsp"]):
                with self.subTest(units=units, override=override), self.assertRaisesRegex(
                    ValueError, "worker_codegen_mismatch"
                ):
                    verify([*args, *override])
            with self.assertRaisesRegex(ValueError, "worker_codegen_mismatch"):
                verify([*common[:-2], *args[len(common):]])

    def test_worker_refuses_wrong_profile_before_starting_the_compiler(self):
        sentinel = self.library.parent / "started"
        args = [sys.executable, "-B", "-c", "import pathlib,sys; pathlib.Path(sys.argv[1]).touch()",
                str(sentinel), "--crate-type=cdylib", "-Zthreads=4", "-Copt-level=3",
                "-Cllvm-args=-enable-tlsdesc", "-Ccodegen-units=4", "-Clto=thin"]
        for requested, extra in ((8, []), (4, ["-Ctarget-cpu=native"]), (4, ["-Zthreads=8"])):
            with self.subTest(units=requested, extra=extra), redirect_stderr(io.StringIO()) as output:
                status = run_abi_compiler([*args, *extra], self.row["trace_id"], self.library, requested)
                self.assertEqual(status, 2)
                self.assertFalse(sentinel.exists())
                self.assertIn("worker_codegen_mismatch", output.getvalue())
                self.assertNotIn("FLC_RELEASE:", output.getvalue())
                self.assertNotIn("FLC_ELF:", output.getvalue())

    def test_thin_lto_requires_the_worker_driver_sources_and_only_the_shared_library(self):
        source, _, _ = self.retained_interpose()
        self.write_run(source, "thin", 4)
        self.assertEqual(verify_interpose_output(self.log(4), self.row, self.library)["artifact_bytes"],
                         self.library.stat().st_size)
        for path, field in CODEGEN_INPUTS.items():
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "wrong_build_inputs"):
                verify_interpose_output(self.log(4), dict(self.row, **{field: "1" * 64}), self.library)
        self.output["target"]["crate_types"].append("rlib")
        with self.assertRaisesRegex(ValueError, "cached_or_wrong_abi_build"):
            verify_interpose_output(self.log(4), self.row, self.library)

    def test_measured_elf_requires_matching_worker_and_inputs(self):
        log = self.log()
        result = verify_interpose_output(log, self.row, self.library)
        self.assertEqual(result["artifact_sha256"], digest(self.library))
        self.assertEqual(result["artifact_bytes"], 64)
        for field in ("worker_id", "source_commit", "git_tree_sha", "cargo_lock_sha256", "wrapper_sha256",
                      "compiler_driver_sha256", "exit_code", "compiler_exit_code", "codegen_units"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                verify_interpose_output(log, {**self.row, field: "different"}, self.library)
        for invalid in ("", log + log, "[RCH] local\n" + log, json.dumps(self.output)):
            with self.assertRaises(ValueError):
                verify_interpose_output(invalid, self.row, self.library)
        for line, kind in (("[RCH] source content receipt: []", "source_receipt"),
                           ('{"reason":"a","reason":"b"}', "cargo_event")):
            with self.assertRaisesRegex(ValueError, "invalid_" + kind):
                verify_interpose_output(log + line, self.row, self.library)
        with self.assertRaisesRegex(ValueError, "worker_elf_mismatch"):
            verify_interpose_output(log.replace(digest(self.library), "a" * 64), self.row, self.library)
        with self.assertRaisesRegex(ValueError, "worker_elf_mismatch"):
            verify_interpose_output(log + f"FLC_ELF:other:{digest(self.library)}\n", self.row, self.library)
        self.overlay["overlay_paths"].append("Cargo.toml")
        with self.assertRaisesRegex(ValueError, "wrong_build_inputs"):
            verify_interpose_output(self.log(), self.row, self.library)

    def test_rejects_cached_or_wrong_profile_and_non_elf(self):
        for change in (dict(fresh=True), dict(profile=dict(opt_level="1", test=False)),
                       dict(features=["standalone"]), dict(filenames=["debug/" + INTERPOSE_LIB])):
            old = self.output
            self.output = {**old, **change}
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "wrong_abi_build"):
                verify_interpose_output(self.log(), self.row, self.library)
            self.output = old
        bad = self.library.with_suffix(".bad")
        bad.write_bytes(b"not an ELF")
        with self.assertRaisesRegex(ValueError, "invalid_x86_64"):
            verify_interpose_output(self.log(), self.row, bad)


class StandalonePair(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="ws8-pair-")).resolve()
        self.library = self.root / "libfrankenlibc_replace.so"
        self.loader = self.root / "ld-frankenlibc.so"
        self.library.write_bytes(b"synthetic-library")
        self.loader.write_bytes(b"synthetic-interpreter")
        self.identity = {"source_commit": "a" * 40, "source_hash": "b" * 64}
        self.data = {
            **self.identity, "architecture": "x86_64", "features": FEATURES, "profile": "release",
            "codegen_units": 1,
            "exit_code": 0, "loader_exit_code": 0, "artifact_sha256": digest(self.library),
            "worker_id": "builder", "trace_id": "run", "peak_rss_kib": MAX_RELEASE_RSS_KIB,
            "wall_ms": 1240, "compiler_exit_code": 0, "cargo_peak_rss_kib": MAX_RELEASE_RSS_KIB,
            "cargo_wall_ms": 4567, "artifact_bytes": self.library.stat().st_size,
            "ld_so_sha256": digest(self.loader), "command": LIBRARY_COMMAND, "loader_command": LOADER_COMMAND,
            "artifact_state": {"path": str(self.library), "status": "current", "sha256": digest(self.library)},
            "build_provenance": {"cargo_profile": "release", "build_command": LIBRARY_COMMAND,
                                 "panic_strategy": "immediate-abort"},
        }
        self.add_execution(self.data)
        self.receipt = Path(str(self.library) + ".ws8-build.json")

    def add_execution(self, receipt):
        trace = receipt["trace_id"]
        units = receipt["codegen_units"]
        options = [f"codegen-units={units}", "crate-type=cdylib", "llvm-args=-enable-tlsdesc",
                   "opt-level=3", "threads=4"]
        options += ["crate-type=rlib", "crate-type=staticlib"] if units == 1 else ["lto=thin"]
        log = (f"FLC_CODEGEN:{trace}:{json.dumps(sorted(options))}\n"
               f"FLC_RELEASE:{trace}:{MAX_RELEASE_RSS_KIB}:1.24:0\n"
               f"FLC_ELF:{trace}:{receipt['artifact_sha256']}\n")
        execution = dict(command=receipt["command"], exit_code=0, executed=True, timed_out=False,
                         elapsed_seconds=4.5671, stderr=log, cargo_peak_rss_kib=MAX_RELEASE_RSS_KIB,
                         worker_id="builder", target_dir="/worker/target")
        receipt.update(library_execution=execution,
                       library_execution_sha256=hashlib.sha256(json.dumps(execution, sort_keys=True).encode()).hexdigest())

    def verify(self, path):
        return verify_pair(self.library, self.loader, path, self.identity)

    def test_standalone_variants_change_only_the_library_profile(self):
        for arch, base, loader in (("x86_64", LIBRARY_COMMAND, LOADER_COMMAND),
                                   ("aarch64", ARM_LIBRARY_COMMAND, ARM_LOADER_COMMAND)):
            self.assertEqual(standalone_commands(arch, 1), (base, loader))
            for units in (4, 8, 16):
                with self.subTest(arch=arch, units=units):
                    command, ld = standalone_commands(arch, units)
                    self.assertEqual(ld, loader)
                    self.assertEqual(command, ["cargo", "rustc", "--crate-type", "cdylib", *base[2:], "--config",
                                               f"profile.release.package.frankenlibc-abi.codegen-units={units}",
                                               "--config", 'profile.release.lto="thin"'])
            self.assertNotIn('profile.release.lto="thin"', base)
        for arch, count in (("arm", 4), ("x86_64", True), ("aarch64", 2), ("aarch64", "8")):
            with self.assertRaises(ValueError):
                measure_standalone(self.root, arch, count)

    def test_experiment_cannot_authorize_default_ws8_or_debian_release(self):
        library, loader, receipt, _, _, inventory = build_outputs(self.root)
        library.parent.mkdir()
        shutil.copyfile(receipt_libm(), library)
        shutil.copy2(self.loader, loader)
        loader.chmod(0o755)
        command, _ = standalone_commands("x86_64", 4)
        experiment = dict(self.data, command=command, codegen_units=4,
                          artifact_bytes=library.stat().st_size, artifact_sha256=digest(library),
                          artifact_state=dict(self.data["artifact_state"], path=str(library), sha256=digest(library)),
                          build_provenance=dict(self.data["build_provenance"], build_command=command))
        self.add_execution(experiment)
        receipt.write_text(json.dumps(experiment))
        self.assertEqual(verify_pair(library, loader, receipt, self.identity, units=4), (True, "ok"))
        measurement = self.root / "library_build.jsonl"
        row = dict(experiment, event="standalone_build", status="pass", reason="measured_standalone_build",
                   bead_id="bd-reality-202609-lx578q.88", target="x86_64-unknown-linux-gnu", target_dir="/worker/target")
        audit = receipt_inventory(library, "standalone-replace")
        measurement.write_text(json.dumps(row))
        inventory.write_text(json.dumps(audit))
        verified = verify_standalone_build(self.root, self.identity, "x86_64", 4)
        self.assertEqual(verified["measurement"], row)
        self.assertEqual(verified["abi_audit_sha256"], digest(inventory))
        inventory.write_text(json.dumps(dict(audit, exports=audit["exports"][1:] + audit["exports"][-1:])))
        with self.assertRaisesRegex(ValueError, "invalid_standalone_audit: duplicate export"):
            verify_standalone_build(self.root, self.identity, "x86_64", 4)
        inventory.write_text(json.dumps(dict(audit, release_elf=dict(release_elf(), needed=["libc.so.6"]))))
        with self.assertRaisesRegex(ValueError, "standalone_elf_audit_failed"):
            verify_standalone_build(self.root, self.identity, "x86_64", 4)
        for imports in (None, {}, {"required": False, "weak": []},
                        {"required": ["fopen"], "weak": []}, {"required": [], "weak": [None]},
                        {"required": [], "weak": [" "]}, {"required": [], "weak": ["__tls_get_addr"]},
                        {"required": [], "weak": ["z", "a"]}):
            facts = release_elf()
            if imports is None:
                del facts["dynamic_imports"]
            else:
                facts["dynamic_imports"] = imports
            inventory.write_text(json.dumps(dict(audit, release_elf=facts)))
            with self.subTest(imports=imports), self.assertRaisesRegex(ValueError, "standalone_elf_audit_failed"):
                verify_standalone_build(self.root, self.identity, "x86_64", 4)
        inventory.write_text(json.dumps(audit))
        for change in (dict(worker_id="other"), dict(peak_rss_kib=1), dict(codegen_units=1),
                       dict(target="aarch64-unknown-linux-gnu"), dict(status="blocked"), dict(exit_code=False),
                       dict(trace_id="other"), dict(artifact_sha256="0" * 64)):
            measurement.write_text(json.dumps(dict(row, **change)))
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "worker_measurement_mismatch"):
                verify_standalone_build(self.root, self.identity, "x86_64", 4)
        measurement.write_text(json.dumps(row))
        inventory.write_text(json.dumps(dict(audit, library_sha256="0" * 64)))
        with self.assertRaisesRegex(ValueError, "standalone_audit_identity_mismatch"):
            verify_standalone_build(self.root, self.identity, "x86_64", 4)
        for units in (1, 8):
            self.assertEqual(verify_pair(library, loader, receipt, self.identity, units=units),
                             (False, "codegen_units_mismatch"))
            with self.assertRaisesRegex(ValueError, "codegen_units_mismatch"):
                verify_standalone_build(self.root, self.identity, "x86_64", units)
        for units, reason in ((4, "codegen_units"), (True, "codegen_units"), (1, "command")):
            receipt.write_text(json.dumps(dict(experiment, codegen_units=units)))
            with self.assertRaisesRegex(ValueError, reason + "_mismatch"):
                package_inputs(self.root, self.identity)

    def test_standalone_comparison_binds_both_libraries_and_one_loader(self):
        from ws8_build import verify_standalone_codegen_pair

        def retain(units, payload, loader_bytes=b"same-ld", trace="candidate"):
            directory = Path(tempfile.mkdtemp(dir=self.root))
            library, loader, receipt, _, _, inventory = build_outputs(directory)
            library.parent.mkdir()
            library.write_bytes(receipt_libm().read_bytes() + payload)
            loader.write_bytes(loader_bytes)
            loader.chmod(0o755)
            command, _ = standalone_commands("x86_64", units)
            build = dict(self.data, command=command, codegen_units=units, trace_id=trace,
                         artifact_sha256=digest(library), artifact_bytes=library.stat().st_size, ld_so_sha256=digest(loader),
                         artifact_state=dict(status="current", sha256=digest(library), path=str(library)),
                         build_provenance=dict(self.data["build_provenance"], build_command=command))
            self.add_execution(build)
            receipt.write_text(json.dumps(build))
            row = dict(build, event="standalone_build", status="pass", reason="measured_standalone_build",
                       bead_id="bd-reality-202609-lx578q.88", target="x86_64-unknown-linux-gnu", target_dir="/worker/target")
            (directory / "library_build.jsonl").write_text(json.dumps(row))
            inventory.write_text(json.dumps(receipt_inventory(library, "standalone-replace")))
            return directory

        baseline = retain(1, b"one", trace="one")
        for units in (4, 8, 16):
            candidate = retain(units, b"multi")
            pair = verify_standalone_codegen_pair(candidate, baseline, units, self.identity, "x86_64")
            self.assertEqual(pair["candidate"]["measurement"]["codegen_units"], units)
            self.assertEqual(pair["baseline"]["measurement"]["codegen_units"], 1)
            build_outputs(candidate)[1].write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "ld_so_sha256_mismatch"):
                verify_standalone_codegen_pair(candidate, baseline, units, self.identity, "x86_64")
        for candidate, reason in (
            (retain(4, b"one"), "independent"),
            (retain(4, b"multi", trace="one"), "independent"),
            (retain(4, b"multi", b"other-ld"), "same loader"),
            (retain(8, b"multi"), "codegen_units_mismatch"),
        ):
            with self.assertRaisesRegex(ValueError, reason):
                verify_standalone_codegen_pair(candidate, baseline, 4, self.identity, "x86_64")

    def test_standalone_benchmark_rejects_bad_inputs_before_dispatch(self):
        script = ROOT / "scripts/check_membrane_access.py"
        out = self.root / "latency"
        for arguments, reason in (
            ([], "requires --benchmark or --compare-codegen"),
            (["--compare-codegen", "4"], "requires --incumbent"),
            (["--benchmark"], "standalone loader"),
        ):
            result = run_cmd([sys.executable, "-B", script, str(self.library), "--standalone",
                              "--output", str(out), *arguments])
            self.assertEqual(result["exit_code"], 2, result)
            self.assertIn(reason, result["stderr"])
            self.assertFalse(out.exists())

    def test_measured_probe_rejects_incomplete_input_and_preserves_release_outputs(self):
        run = self.root / "measured"
        run.mkdir()
        sentinel = run / "library_build.jsonl"
        sentinel.write_bytes(b"previous run")
        gate = ["bash", "scripts/check_ws8_e2e_standalone_verification.sh", "--probe-measured"]
        env = {"WS8_E2E_REPORT": str(sentinel), "WS8_E2E_LOG": str(sentinel)}
        for args in ([], ["x86_64", str(run), "2"], ["other", str(run), "4"]):
            self.assertEqual(run_cmd([*gate, *args], env=env)["exit_code"], 2)
        result = run_cmd([*gate, "aarch64", str(run), "4"], env=env, timeout=90)
        self.assertEqual(result["exit_code"], 1, result)
        report = Path(result["stdout"].splitlines()[0].removeprefix("Measured standalone probe report: "))
        self.assertNotEqual(report.parent, run)
        row = worker_record(report.read_bytes(), "probe_report")
        self.assertEqual(row["status"], "fail")
        expected = "missing or indirect measured standalone input" if (ROOT / ".git").exists() else "source_identity_unavailable"
        self.assertIn(expected, row["scenarios"]["input_validation"]["reason"])
        self.assertEqual(sentinel.read_bytes(), b"previous run")
        self.assertEqual(list(run.iterdir()), [sentinel])

    def test_failed_comparison_recovers_only_matching_worker_timings(self):
        request = dict(self.identity, worker_id="builder", trace_id="run", codegen_units=8,
                       target="aarch64-unknown-linux-gnu", command=standalone_commands("aarch64", 8)[0])
        self.assertEqual(failed_standalone_sample(self.root, request), {})
        path = self.root / "library_build.jsonl"
        timings = dict(peak_rss_kib=MAX_RELEASE_RSS_KIB + 1, compiler_exit_code=137, wall_ms=900)
        sample = dict(request, **timings, status="built", artifact_sha256=digest(self.library))
        path.write_text(json.dumps(sample))
        self.assertEqual(failed_standalone_sample(self.root, request), timings)
        for key in request:
            with self.subTest(field=key), self.assertRaisesRegex(ValueError, "worker_measurement_mismatch"):
                failed_standalone_sample(self.root, dict(request, **{key: "wrong"}))
        stopped = dict(timings, rss_limit_kib=MAX_RELEASE_RSS_KIB, rss_limit_action="stop_requested")
        failure = dict(request, **stopped, status="failed")
        path.write_text(json.dumps(failure))
        self.assertEqual(failed_standalone_sample(self.root, request), stopped)
        for bad in (dict(status="built"), dict(rss_limit_kib=0), dict(peak_rss_kib=MAX_RELEASE_RSS_KIB),
                    dict(rss_limit_action="unknown")):
            path.write_text(json.dumps({**failure, **bad}))
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "invalid_worker_rss_limit"):
                failed_standalone_sample(self.root, request)
        with path.open("a") as stream:
            stream.write("\n" + json.dumps(sample))
        with self.assertRaisesRegex(ValueError, "invalid_worker_measurement"):
            failed_standalone_sample(self.root, request)

    def test_standalone_cli_rejects_bad_requests_and_reused_output_before_dispatch(self):
        base = ROOT / "target/conformance"
        base.mkdir(parents=True, exist_ok=True)
        directory = Path(tempfile.mkdtemp(dir=base))
        sentinel = directory / "library_build.jsonl"
        sentinel.write_bytes(b"previous run")
        for args in (["x86_64", str(directory), "8"], ["aarch64", str(directory), "3"],
                     ["other", str(directory), "4"], ["x86_64"]):
            run = run_cmd(["bash", RUSTC_WRAPPER, "--build-standalone", *args])
            self.assertEqual(run["exit_code"], 2, run)
            self.assertEqual(sentinel.read_bytes(), b"previous run")
            self.assertEqual(list(directory.iterdir()), [sentinel])

    def test_standalone_separates_abi_compiler_from_cargo_and_checks_both(self):
        trace = "f" * 32
        timing = (f'FLC_CODEGEN:{trace}:["codegen-units=1", "crate-type=cdylib", "crate-type=rlib", '
                  '"crate-type=staticlib", "llvm-args=-enable-tlsdesc", "opt-level=3", "threads=4"]\n'
                  f"FLC_RELEASE:{trace}:123456:7.03:0\n")
        hashed = f"FLC_ELF:{trace}:{digest(self.library)}\n"
        build = dict(stderr=timing + hashed, elapsed_seconds=25.65, exit_code=0)
        metrics = standalone_build_metrics(build, self.library, trace, MAX_RELEASE_RSS_KIB)
        self.assertEqual(metrics, dict(status="built", exit_code=0, compiler_exit_code=0,
                                       peak_rss_kib=123456, wall_ms=7030, cargo_wall_ms=25650,
                                       cargo_peak_rss_kib=MAX_RELEASE_RSS_KIB,
                                       artifact_sha256=digest(self.library), artifact_bytes=self.library.stat().st_size))
        wrong_profile = standalone_build_metrics(build, self.library, trace, MAX_RELEASE_RSS_KIB, units=8)
        self.assertEqual(wrong_profile["status"], "blocked")
        self.assertTrue(wrong_profile["reason"].startswith("worker_codegen_mismatch:"))
        for log, peak, error in (
            (hashed, 234567, "missing_or_ambiguous_worker_measurement"),
            (timing, 234567, "worker_elf_mismatch"),
            (timing + hashed.replace(trace, "a" * 32), 234567, "worker_elf_mismatch"),
            (timing + hashed.replace(digest(self.library), digest(self.loader)), 234567, "worker_elf_mismatch"),
            (timing.replace(":0\n", ":1\n") + hashed, 234567, "invalid_or_over_budget_release_measurement"),
            (timing + hashed, 123455, "invalid_or_over_budget_release_measurement"),
            (timing + hashed, MAX_RELEASE_RSS_KIB + 1, "invalid_or_over_budget_release_measurement"),
        ):
            with self.subTest(log=log, peak=peak):
                result = standalone_build_metrics(dict(build, stderr=log), self.library, trace, peak)
                self.assertEqual((result["status"], result["reason"]), ("blocked", error))

    def test_standalone_raw_execution_rejects_rehashed_changes(self):
        original = self.data["library_execution"]
        log = original["stderr"]
        saved = ws8_build.standalone_execution(
            dict(original, stderr="Compiling dependencies\n" + log + "Finished\n"),
            original["cargo_peak_rss_kib"], original["worker_id"], original["target_dir"])
        self.assertEqual(saved, original)
        self.assertEqual(ws8_build.execution_digest(saved), self.data["library_execution_sha256"])
        ws8_build.replay_standalone_execution(self.data)
        for change, reason in (
            (dict(executed=False), "invalid_standalone_execution"),
            (dict(timed_out=True), "invalid_standalone_execution"),
            (dict(exit_code=False), "invalid_standalone_execution"),
            (dict(command=ARM_LIBRARY_COMMAND), "invalid_standalone_execution"),
            (dict(worker_id="other"), "invalid_standalone_execution"),
            (dict(target_dir="../build"), "invalid_standalone_execution"),
            (dict(elapsed_seconds=True), "invalid_standalone_execution"),
            (dict(elapsed_seconds=3.0), "mismatch: cargo_wall_ms"),
            (dict(cargo_peak_rss_kib=True), "mismatch: cargo_peak_rss_kib"),
            (dict(stderr=log.replace("1.24:0", "1.25:0")), "mismatch: wall_ms"),
            (dict(stderr=log.replace("1.24:0", "1.24:137")), "mismatch: compiler_exit_code"),
            (dict(stderr=log.replace("opt-level=3", "opt-level=1")), "worker_codegen_mismatch"),
            (dict(stderr=log.replace("FLC_ELF:run:", "FLC_ELF:other:")), "worker_elf_mismatch"),
            (dict(stderr=log + "FLC_RELEASE:truncated\n"), "missing_or_ambiguous_worker_measurement"),
            (dict(stderr=log + "FLC_RSS_LIMIT:run:1:stop_requested\n"), "invalid_worker_rss_limit"),
        ):
            updated = dict(original, **change)
            receipt = dict(self.data, library_execution=updated,
                           library_execution_sha256=ws8_build.execution_digest(updated))
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, reason):
                ws8_build.replay_standalone_execution(receipt)

    def test_standalone_identical_summary_edits_do_not_replace_worker_evidence(self):
        library, loader, receipt, _, _, inventory = build_outputs(self.root)
        library.parent.mkdir()
        shutil.copyfile(receipt_libm(), library)
        shutil.copyfile(self.loader, loader)
        inventory.write_text(json.dumps(receipt_inventory(library, "standalone-replace")))
        original = dict(self.data, artifact_bytes=library.stat().st_size, artifact_sha256=digest(library),
                        artifact_state=dict(status="current", sha256=digest(library), path=str(library)))
        self.add_execution(original)

        def verify(*, target_dir="/worker/target", **changes):
            build = dict(original, **changes)
            receipt.write_text(json.dumps(build))
            row = dict(build, event="standalone_build", status="pass", reason="measured_standalone_build",
                       bead_id="bd-reality-202609-lx578q.88", target="x86_64-unknown-linux-gnu",
                       target_dir=target_dir)
            row.pop("library_execution")
            (self.root / "library_build.jsonl").write_text(json.dumps(row))
            return verify_standalone_build(self.root, self.identity, "x86_64", 1)

        self.assertEqual(verify()["build"], original)
        for change, reason in (
            (dict(peak_rss_kib=1), "mismatch: peak_rss_kib"),
            (dict(wall_ms=1), "mismatch: wall_ms"),
            (dict(peak_rss_kib=1, wall_ms=1, cargo_peak_rss_kib=1, cargo_wall_ms=1), "mismatch: peak_rss_kib"),
            (dict(cargo_wall_ms=5000), "mismatch: cargo_wall_ms"),
            (dict(worker_id="other"), "invalid_standalone_execution"),
            (dict(trace_id="other"), "worker_codegen_mismatch"),
            (dict(library_execution=None), "missing_standalone_execution"),
            (dict(library_execution_sha256="b" * 64), "invalid_standalone_execution"),
        ):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, reason):
                verify(**change)
        with self.assertRaisesRegex(ValueError, "worker_measurement_mismatch"):
            verify(target_dir="/worker/other")

    def test_failed_build_retains_compiler_sample_without_promoting_leftover_elf(self):
        trace = "d" * 32
        log = f"FLC_RELEASE:{trace}:{MAX_RELEASE_RSS_KIB + 1}:9.02:137\n"
        for failure in (dict(exit_code=101), dict(exit_code=0, timed_out=True)):
            build = dict(stderr=log, elapsed_seconds=15, **failure)
            result = standalone_build_metrics(build, self.library, trace, MAX_RELEASE_RSS_KIB + 1)
            self.assertEqual(result["status"], "failed")
            self.assertEqual(result["compiler_exit_code"], 137)
            self.assertEqual(result["peak_rss_kib"], MAX_RELEASE_RSS_KIB + 1)
            self.assertIsNone(result["artifact_sha256"])
            self.assertIsNone(result["artifact_bytes"])

    def test_pair_requires_release_budget_and_observed_size(self):
        for field, value in (("trace_id", ""), ("worker_id", None), ("wall_ms", 0), ("artifact_bytes", 10),
                             ("rss_limit_action", "stop_requested"), ("rss_limit_kib", MAX_RELEASE_RSS_KIB),
                             ("compiler_exit_code", 1), ("compiler_exit_code", False), ("cargo_wall_ms", 0),
                             ("cargo_wall_ms", 1233), ("wall_ms", 4568),
                             ("cargo_peak_rss_kib", MAX_RELEASE_RSS_KIB + 1), ("cargo_peak_rss_kib", None),
                             ("peak_rss_kib", MAX_RELEASE_RSS_KIB + 1), ("peak_rss_kib", True)):
            with self.subTest(field=field):
                path = self.root / f"{field}-{value}.json"
                path.write_text(json.dumps({**self.data, field: value}))
                self.assertEqual(self.verify(path), (False, "invalid_release_measurement"))

    def test_receipt_requires_both_successful_commands_and_exact_bytes(self):
        self.receipt.write_text(json.dumps(self.data))
        self.assertEqual(self.verify(self.receipt), (True, "ok"))
        changes = {
            "source_commit": "c" * 40, "source_hash": "d" * 64, "architecture": "aarch64",
            "features": ["standalone"], "profile": "debug", "command": ["cargo", "check"],
            "loader_command": LIBRARY_COMMAND, "exit_code": False, "loader_exit_code": 1,
            "artifact_sha256": digest(self.loader), "ld_so_sha256": digest(self.library),
            "artifact_state": {**self.data["artifact_state"], "status": "blocked"},
            "build_provenance": {**self.data["build_provenance"], "cargo_profile": "dev"},
        }
        for field, value in changes.items():
            with self.subTest(field=field):
                path = self.root / f"{field}.json"
                path.write_text(json.dumps({**self.data, field: value}))
                accepted, reason = self.verify(path)
                self.assertFalse(accepted)
                self.assertIn(field, reason)
        other = self.root / "other.so"
        other.write_bytes(b"other loader")
        self.assertEqual(verify_pair(self.library, other, self.receipt, self.identity),
                         (False, "ld_so_sha256_mismatch"))
        arm = self.root / "arm.json"
        arm.write_text(json.dumps({**self.data, "architecture": "aarch64"}))
        self.assertEqual(verify_pair(self.library, self.loader, arm, self.identity, "aarch64"),
                         (False, "command_mismatch"))
        self.assertEqual(self.verify(arm), (False, "architecture_mismatch"))

    def test_arm_requires_target_driver_and_cross_loader(self):
        data = dict(self.data, architecture="aarch64", command=ARM_LIBRARY_COMMAND, loader_command=ARM_LOADER_COMMAND,
                    build_provenance=dict(self.data["build_provenance"], build_command=ARM_LIBRARY_COMMAND))
        self.add_execution(data)
        for cmd in (ARM_LIBRARY_COMMAND, ARM_LOADER_COMMAND):
            self.assertEqual(cmd[cmd.index("--target") + 1], "aarch64-unknown-linux-gnu")
        self.assertIn('target.aarch64-unknown-linux-gnu.linker="scripts/link_replacement.py"', ARM_LIBRARY_COMMAND)
        self.assertIn("-Clink-arg=--frankenlibc-aarch64", " ".join(ARM_LIBRARY_COMMAND))
        self.assertIn('"-Ctarget-feature=-outline-atomics"', " ".join(ARM_LOADER_COMMAND))
        for field in (None, "command", "loader_command", "build_provenance"):
            path = self.root / f"arm-{field}.json"
            path.write_text(json.dumps({**data, **({field: self.data[field]} if field else {})}))
            self.assertEqual(verify_pair(self.library, self.loader, path, self.identity, "aarch64"),
                             (False, f"{field}_mismatch") if field else (True, "ok"))

    def test_bad_receipts_cannot_fall_back_to_file_timestamps(self):
        self.assertEqual(self.verify(self.receipt), (False, "receipt_missing"))
        for index, content in enumerate(("[", "[]", '{"exit_code":1,' + json.dumps(self.data)[1:])):
            path = self.root / f"bad-{index}.json"
            path.write_text(content)
            self.assertEqual(self.verify(path), (False, "receipt_invalid"))

    def test_worker_verifies_source_without_a_git_checkout(self):
        source = self.root / "source"
        (source / "crates/sample/src").mkdir(parents=True)
        (source / "Cargo.toml").write_bytes(b"[workspace]\n")
        rust = source / "crates/sample/src/lib.rs"
        expected = hashlib.sha256(b"Cargo.toml\0" + hashlib.sha256(b"[workspace]\n").digest()
                                  + b"crates/sample/src/lib.rs\0" + hashlib.sha256(b"pub mod api;").digest())
        request = dict(self.identity, source_hash=expected.hexdigest())
        with self.assertRaisesRegex(ValueError, "worker_source_mismatch"):
            source_identity(request, root=source)
        rust.write_bytes(b"pub mod api;")
        self.assertEqual(source_identity(request, root=source), request)
        (source / "Cargo.lock").write_bytes(b"generated")
        with self.assertRaisesRegex(ValueError, "worker_source_mismatch"):
            source_identity(request, root=source)
        pinned = hashlib.sha256(b"Cargo.lock\0" + hashlib.sha256(b"generated").digest()
                                + b"Cargo.toml\0" + hashlib.sha256(b"[workspace]\n").digest()
                                + b"crates/sample/src/lib.rs\0" + hashlib.sha256(b"pub mod api;").digest())
        request = dict(self.identity, source_hash=pinned.hexdigest())
        self.assertEqual(source_identity(request, root=source), request)
        (source / "tools/ld_frankenlibc").mkdir(parents=True)
        (source / "tools/ld_frankenlibc/Cargo.lock").write_bytes(b"local only")
        self.assertEqual(source_identity(request, root=source), request)
        (source / "tools/abi_codegen").mkdir()
        (source / "tools/abi_codegen/Cargo.lock").write_bytes(b"tracked")
        with self.assertRaisesRegex(ValueError, "worker_source_mismatch"):
            source_identity(request, root=source)
        pinned.update(b"tools/abi_codegen/Cargo.lock\0" + hashlib.sha256(b"tracked").digest())
        request = dict(self.identity, source_hash=pinned.hexdigest())
        self.assertEqual(source_identity(request, root=source), request)
        rust.write_bytes(b"pub mod abi;")
        with self.assertRaisesRegex(ValueError, "worker_source_mismatch"):
            source_identity(request, root=source)
        with self.assertRaisesRegex(ValueError, "invalid requested source identity"):
            source_identity({}, root=source)

    def test_remote_pie_uses_staged_library_and_installed_runtime_paths(self):
        for arch, cc in (("x86_64", ["gcc"]), ("aarch64", ["clang", "--target=aarch64-linux-gnu"])):
            for termios in (True, False):
                with self.subTest(arch=arch, termios=termios):
                    command, inputs = probe_link(arch, self.library, self.loader, termios=termios)
                    self.assertEqual(command[:len(cc)], cc)
                    self.assertEqual(command[command.index("-L") + 1], ".")
                    self.assertEqual(command[command.index("-rpath") + 2], str(self.library.parent))
                    self.assertEqual(command[command.index("--dynamic-linker") + 2], str(self.loader))
                    self.assertIn("-l:libfrankenlibc_replace.so", command)
                    self.assertIn("-nostdlib", command)
                    self.assertIn("-fno-builtin", command)
                    self.assertEqual(inputs[self.library.name], self.library)
                    self.assertEqual(inputs["start.S"], ROOT / "tools/crt/start.S")
                    self.assertEqual(inputs["caller.c"].name, "fixture_termios_versions.c" if termios else "fixture_malloc.c")
                    self.assertEqual("allocator_provider.h" in inputs, not termios)
        with self.assertRaisesRegex(ValueError, "absolute"):
            probe_link("x86_64", self.library, Path("ld-frankenlibc.so"))
        with self.assertRaisesRegex(ValueError, "unsafe"):
            build_standalone_probe(self.library, "x86_64", self.library, self.loader)

    def test_provider_evidence_binds_worker_command_and_link_inputs(self):
        probe = self.root / "probe"
        shutil.copyfile("/bin/true", probe)
        command, inputs = probe_link("x86_64", self.library, self.loader)
        hashes = {name: digest(path) for name, path in inputs.items()}
        row = dict(self.data, command=command, compiler=ws8_build.fixture_compiler(probe, command[0]),
                   input_sha256=hashes, build_id=7, executable_sha256=digest(probe))

        def matches(**changes):
            return probe_build_matches(dict(row, **changes), probe, "x86_64", self.library, self.loader)

        self.assertTrue(matches())
        self.assertFalse(matches(compiler="clang version 1.0"))
        self.assertFalse(matches(compiler=None))
        self.assertFalse(matches(command=[*command, "-lc"]))
        self.assertFalse(matches(build_id=None))
        self.assertFalse(matches(build_id=True))
        self.assertFalse(matches(worker_id=""))
        self.assertFalse(matches(worker_id=["other"]))
        self.assertFalse(matches(input_sha256=None))
        for name in hashes:
            with self.subTest(name=name):
                self.assertFalse(matches(input_sha256={**hashes, name: "0" * 64}))
        probe.write_bytes(b"other executable")
        self.assertFalse(matches())

    def test_allocator_header_is_part_of_workspace_identity(self):
        header = self.root / "tests/integration/allocator_provider.h"
        header.parent.mkdir(parents=True)
        header.write_bytes(b"original")
        expected = hashlib.sha256(b"tests/integration/allocator_provider.h\0" + hashlib.sha256(b"original").digest())
        request = dict(self.identity, source_hash=expected.hexdigest())
        self.assertEqual(source_identity(request, root=self.root), request)
        header.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "worker_source_mismatch"):
            source_identity(request, root=self.root)

    def test_bad_transfers_leave_the_installed_pair_and_probe_untouched(self):
        destination = self.root / "installed"
        outputs = build_outputs(destination)
        outputs[0].parent.mkdir(parents=True)
        for path in outputs:
            path.write_bytes(path.name.encode())
        before = [(digest(p), p.stat().st_mtime_ns) for p in outputs]
        for error in ("stale_source_commit", "source_hash_mismatch", "artifact_sha256_mismatch",
                      "ld_so_sha256_mismatch", "artifact_state_mismatch", "loader_command_mismatch",
                      "missing or indirect worker output", "wrong_worker_or_trace",
                      "missing_worker_measurement", "invalid_worker_measurement", "worker_measurement_mismatch"):
            with self.subTest(error=error):
                transfer = self.root / error
                library, loader, receipt, *_ = build_outputs(transfer)
                library.parent.mkdir(parents=True)
                library.write_bytes(self.library.read_bytes())
                data = {**self.data, "artifact_state": {**self.data["artifact_state"], "path": str(library)}}
                if error == "missing or indirect worker output":
                    loader.symlink_to(self.loader)
                else:
                    loader.write_bytes(self.loader.read_bytes())
                if error == "stale_source_commit":
                    data["source_commit"] = "0" * 40
                elif error == "source_hash_mismatch":
                    data["source_hash"] = "0" * 64
                elif error == "artifact_sha256_mismatch":
                    library.write_bytes(b"other library")
                elif error == "ld_so_sha256_mismatch":
                    loader.write_bytes(b"other loader")
                elif error == "artifact_state_mismatch":
                    data["artifact_state"]["path"] = str(outputs[0])
                elif error == "loader_command_mismatch":
                    data["loader_command"] = ARM_LOADER_COMMAND
                elif error == "wrong_worker_or_trace":
                    data["trace_id"] = "previous-run"
                elif error == "invalid_worker_measurement":
                    (transfer / "library_build.jsonl").write_text('{"wall_ms":1,"wall_ms":2}\n')
                receipt.write_text(json.dumps(data))
                changes = [None]
                if error == "worker_measurement_mismatch":
                    changes = [dict(peak_rss_kib=MAX_RELEASE_RSS_KIB + 1), dict(wall_ms=1235), dict(target_dir=""),
                               dict(codegen_units=True), dict(codegen_units=4), dict(command=ARM_LIBRARY_COMMAND),
                               dict(compiler_exit_code=False), dict(cargo_peak_rss_kib=None), dict(cargo_wall_ms=4568),
                               dict(rss_limit_action="over_limit_at_exit"), dict(library_execution_sha256="b" * 64)]
                for change in changes:
                    with self.subTest(change=change):
                        if change:
                            metrics = dict(data, status="built", event="library_build",
                                           target="x86_64-unknown-linux-gnu", target_dir="/worker/target")
                            metrics.update(change)
                            (transfer / "library_build.jsonl").write_text(json.dumps(metrics) + "\n")
                        with self.assertRaisesRegex(ValueError, error):
                            receive_build(destination, transfer, self.identity, "x86_64", None,
                                          worker_id="builder", trace_id="run")
                        self.assertEqual(before, [(digest(p), p.stat().st_mtime_ns) for p in outputs])

    def test_build_rejects_indirect_output_files_and_directories(self):
        (self.root / "release").symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "symlinked release"):
            check_build_outputs(self.root)
        for index in range(len(build_outputs(self.root))):
            with self.subTest(index=index):
                destination = self.root / str(index)
                path = check_build_outputs(destination)[index]
                path.parent.mkdir(parents=True)
                path.hardlink_to(self.library)
                with self.assertRaisesRegex(ValueError, "unsafe build output"):
                    check_build_outputs(destination)

    def test_workers_reject_existing_run_directories_before_building(self):
        base = ROOT / "target/conformance"
        ws8 = "ws8-transfer-" + secrets.token_hex(16)
        cross = f"aarch64-crosscompile-20260101T000000Z-{secrets.randbits(64)}"
        for name, script, args in (
            (ws8, "check_ws8_e2e_standalone_verification.sh", ["{}", "aarch64"]),
            (cross, "check_aarch64_crosscompile.sh", [cross, "--check-only"]),
        ):
            with self.subTest(script=script):
                directory = base / name
                directory.mkdir(parents=True)
                env = dict(os.environ, LC_ALL="C", WS8_E2E_OUT_DIR=str(directory.relative_to(ROOT)))
                run = subprocess.run(["bash", str(ROOT / "scripts" / script), "--worker", *args],
                                     env=env, text=True, capture_output=True, timeout=10, check=False)
                self.assertNotEqual(run.returncode, 0)
                self.assertIn("File exists", run.stderr)
                self.assertEqual(list(directory.iterdir()), [])

    @unittest.skipUnless((ROOT / ".git").exists(), "cross-compile dispatcher requires a Git checkout")
    def test_arm_cross_dispatch_denied_before_transfer(self):
        # Restrict the real admission check to a nonexistent worker. Keep the
        # blocked run away from the latest cross-compile report and products.
        (ROOT / "target").mkdir(exist_ok=True)
        root = Path(tempfile.mkdtemp(dir=ROOT / "target", prefix="arm-denied-"))
        scripts = root / "scripts"
        scripts.mkdir()
        for name in ("check_aarch64_crosscompile.sh", "ws8_build.py", "link_standalone.py", "audit_abi_exports.py"):
            shutil.copyfile(ROOT / "scripts" / name, scripts / name)
        out = root / "target/conformance"
        for mode in ("interpose-only", "link"):
            with self.subTest(mode=mode):
                env = dict(os.environ, RCH_WORKER="missing-" + secrets.token_hex(16),
                           AARCH64_CROSSCOMPILE_TARGET_DIR=str(root / "products"))
                result = subprocess.run(["bash", scripts / "check_aarch64_crosscompile.sh", "--" + mode],
                                        env=env, text=True, capture_output=True, timeout=30)
                self.assertEqual(result.returncode, 2, result.stderr)
                lines = (out / "rch_build_preflight.log.jsonl").read_bytes().splitlines()
                self.assertTrue(lines, "no AArch64 preflight event recorded")
                preflight = worker_record(lines[-1], "arm_preflight")
                self.assertEqual(preflight, worker_record(result.stderr, "arm_dispatch_error"))
                self.assertEqual(preflight["status"], "blocked")
                self.assertIsNone(preflight["worker_id"])
                self.assertEqual(preflight["target"], "aarch64-unknown-linux-gnu")
                self.assertNotIn("required_rust_components", preflight)
                report = worker_record((out / "aarch64_crosscompile.report.json").read_bytes(), "arm_report")
                self.assertEqual((report["status"], report["link_mode"]), ("blocked", mode))
                self.assertFalse((out / report["run_id"]).exists())
                self.assertFalse((root / "products").exists())

        latest = (out / "aarch64_crosscompile.report.json").read_bytes()
        gate = ["bash", scripts / "check_aarch64_crosscompile.sh"]
        for units in (1, 4, 8, 16):
            with self.subTest(units=units):
                result = subprocess.run([*gate, "--codegen-units", str(units)], env=env, text=True,
                                        capture_output=True, timeout=30)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(worker_record(result.stderr, "arm_dispatch_error")["status"], "blocked")
                reports = list(out.glob(f"*-cgu{units}/aarch64_crosscompile.report.json"))
                self.assertEqual(len(reports), 1)
                report = worker_record(reports[0].read_bytes(), "arm_experiment")
                self.assertEqual((report["status"], report["codegen_units"]), ("blocked", units))
                self.assertFalse((out / report["run_id"]).exists())
        before = (out / "rch_build_preflight.log.jsonl").read_bytes()
        for args in ([], ["0"], ["04"], ["2"], ["8", "--check-only"], ["8", "--codegen-units", "4"]):
            with self.subTest(args=args):
                result = subprocess.run([*gate, "--codegen-units", *args], env=env, text=True,
                                        capture_output=True, timeout=30)
                self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual((out / "rch_build_preflight.log.jsonl").read_bytes(), before)
        self.assertEqual((out / "aarch64_crosscompile.report.json").read_bytes(), latest)
        self.assertFalse((root / "products").exists())

    def test_arm_cross_commands_bind_both_variants_to_requested_units(self):
        request = dict(identity=self.identity, worker_id="builder", trace_id="a" * 32)
        for units in (1, 4, 8, 16):
            for variant, base in (("interpose", ARM_INTERPOSE_COMMAND), ("standalone-replace", ARM_LIBRARY_COMMAND)):
                with self.subTest(units=units, variant=variant):
                    fields = arm_cross_fields(dict(request, codegen_units=units), variant)
                    expected = base if units == 1 else [
                        "cargo", "rustc", "--crate-type", "cdylib", *base[2:], "--config",
                        f"profile.release.package.frankenlibc-abi.codegen-units={units}",
                        "--config", 'profile.release.lto="thin"',
                    ]
                    self.assertEqual(fields["codegen_units"], units)
                    self.assertEqual(fields["command"], expected)
                    if variant == "standalone-replace":
                        self.assertEqual(expected, standalone_commands("aarch64", units)[0])
        for units in (None, True, 2, "4", 8.0):
            with self.subTest(units=units):
                with self.assertRaisesRegex(ValueError, "unsupported_codegen_units"):
                    arm_cross_request(False, units)
                with self.assertRaisesRegex(ValueError, "unsupported_codegen_units"):
                    arm_cross_fields(dict(request, codegen_units=units), "interpose")

    def test_arm_cross_link_never_reuses_a_previous_target(self):
        request = dict(identity=self.identity, worker_id="builder", trace_id="a" * 32, codegen_units=1)
        with self.assertRaises(FileExistsError):
            run_arm_cross_link(request, "interpose", self.root, self.root)
        self.assertFalse((self.root / "library_build.jsonl").exists())

    def test_arm_cross_transfer_replays_each_link_before_publish(self):
        trace = "f" * 32
        request = dict(identity=self.identity, worker_id="builder", trace_id=trace, codegen_units=1)
        interpose = self.root / "interpose_libfrankenlibc_abi.so"
        interpose.write_bytes(b"synthetic-interposer")
        telemetry = self.root / "library_build.jsonl"
        rows = []
        for variant, artifact, command, features in (
            ("interpose", interpose, ARM_INTERPOSE_COMMAND, []),
            ("standalone-replace", self.library, ARM_LIBRARY_COMMAND, FEATURES),
        ):
            log = (f'FLC_CODEGEN:{trace}:["codegen-units=1", "crate-type=cdylib", "crate-type=rlib", '
                   '"crate-type=staticlib", "llvm-args=-enable-tlsdesc", "opt-level=3", "threads=4"]\n'
                   f"FLC_RELEASE:{trace}:123456:7.03:0\nFLC_ELF:{trace}:{digest(artifact)}\n")
            path = self.root / f"{variant}.compiler.log"
            path.write_text(log)
            rows.append(dict(self.identity, event="library_build", bead_id="bd-reality-202609-lx578q.88",
                             worker_id="builder", trace_id=trace, target="aarch64-unknown-linux-gnu",
                             standalone=variant == "standalone-replace", features=features, command=command,
                             codegen_units=1, profile="release", target_dir=f"/worker/run/{variant}",
                             exit_code=0, status="built", compiler_exit_code=0, peak_rss_kib=123456,
                             wall_ms=7030, cargo_peak_rss_kib=234567, cargo_wall_ms=8123,
                             artifact_sha256=digest(artifact), artifact_bytes=artifact.stat().st_size))

        def verify(samples, mode="link"):
            telemetry.write_text("".join(json.dumps(row) + "\n" for row in samples))
            verify_arm_cross_links(request, mode, self.root, self.root)

        verify(rows)
        verify(rows[:1], "interpose-only")
        for samples in ([], rows[:1], rows[::-1], rows + rows[:1]):
            with self.assertRaises(ValueError):
                verify(samples)
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            verify(rows, "interpose-only")
        for change in (dict(worker_id="other"), dict(source_hash="0" * 64), dict(trace_id="a" * 32),
                       dict(target_dir=rows[0]["target_dir"]), dict(standalone=1), dict(features=[]),
                       dict(command=ARM_INTERPOSE_COMMAND), dict(codegen_units=True), dict(compiler_exit_code=137),
                       dict(peak_rss_kib=123455), dict(cargo_peak_rss_kib=MAX_RELEASE_RSS_KIB + 1)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify([rows[0], dict(rows[1], **change)])
        for stale in ("", log + log, log.replace(trace, "b" * 32), log.replace("units=1", "units=4"),
                      log.replace("7.03", "6.03"), log.replace(digest(self.library), digest(interpose))):
            path.write_text(stale)
            with self.subTest(stale=stale), self.assertRaises(ValueError):
                verify(rows)
        request["codegen_units"] = 4
        thin = []
        for row, variant in zip(rows, ("interpose", "standalone-replace"), strict=True):
            thin.append(dict(row, **arm_cross_fields(request, variant)))
            marker = (f'FLC_CODEGEN:{trace}:["codegen-units=4", "crate-type=cdylib", '
                      '"llvm-args=-enable-tlsdesc", "lto=thin", "opt-level=3", "threads=4"]\n')
            (self.root / f"{variant}.compiler.log").write_text(
                marker + f"FLC_RELEASE:{trace}:123456:7.03:0\nFLC_ELF:{trace}:{row['artifact_sha256']}\n")
        verify(thin)
        verify(thin[:1], "interpose-only")
        with self.assertRaisesRegex(ValueError, "wrong AArch64"):
            verify([thin[0], rows[1]])
        path.write_text(log)
        with self.assertRaisesRegex(ValueError, "worker_codegen_mismatch"):
            verify(thin)
        request["codegen_units"] = 1
        with self.assertRaisesRegex(ValueError, "worker_codegen_mismatch"):
            verify(rows)
        (self.root / "interpose.compiler.log").write_text(log.replace(digest(self.library), digest(interpose)))
        path.write_text(log)
        self.library.write_bytes(b"stale")
        with self.assertRaisesRegex(ValueError, "worker_elf_mismatch"):
            verify(rows)
        self.library.write_bytes(interpose.read_bytes())
        with self.assertRaisesRegex(ValueError, "products are identical"):
            verify(rows)

    @unittest.skipUnless(shutil.which("gcc") and os.uname().machine in ("x86_64", "aarch64"),
                         "requires a native Linux ELF compiler")
    def test_moving_a_probe_requires_relinking_its_interpreter(self):
        # Inspect actual program headers. These minimal ELFs are never executed.
        original, moved = self.root / "worker", self.root / "caller"
        original.mkdir()
        moved.mkdir()
        old = original / self.loader.name
        new = moved / self.loader.name
        probe = moved / "probe"

        def link(output, *flags):
            subprocess.run(["gcc", "-nostdlib", "-fPIC", "-Wl,-e,entry", "-o", str(output),
                            "-x", "c", "-", *flags], input="void entry(void) {}\n",
                           text=True, timeout=20, check=True)

        link(old, "-shared", "-Wl,-soname,ld-frankenlibc.so")
        shutil.copy2(old, new)
        arch = os.uname().machine
        for interpreter in (old, new):
            link(probe, "-pie", f"-Wl,--dynamic-linker,{interpreter}", "-Xlinker", "-rpath",
                 "-Xlinker", str(interpreter.parent), "-Wl,--no-as-needed", "-l:libm.so.6")
            for candidate in (old, new):
                self.assertEqual(valid_probe_elf(probe, arch, candidate, dependencies=("libm.so.6",)),
                                 candidate == interpreter)

        # A rebuilt PT_INTERP can still hide a stale RUNPATH behind LD_LIBRARY_PATH.
        for search in (None, str(original), f"{moved}:", f"{original}:{moved}", f"{moved}:{original}"):
            flags = [] if search is None else ["-Xlinker", "-rpath", "-Xlinker", search]
            link(probe, "-pie", f"-Wl,--dynamic-linker,{new}", *flags, "-Wl,--no-as-needed", "-l:libm.so.6")
            self.assertFalse(valid_probe_elf(probe, arch, new, dependencies=("libm.so.6",)))
            self.assertEqual(valid_probe_elf(probe, arch, new, dependencies=("libm.so.6",),
                                             library_dirs=(moved, original)), search == f"{moved}:{original}")

    def test_installed_runtime_requires_every_alias_to_resolve_to_the_same_file(self):
        names = {"libc.so.6", "libm.so.6", "libpthread.so.0", "libdl.so.2", "librt.so.1",
                 "libutil.so.1", "libanl.so.1", "libresolv.so.2",
                 "libgcc_s.so.1", "libcrypt.so.1", "libmvec.so.1"}
        self.assertEqual(set(PACKAGED_SONAMES), names)
        for missing in [None, *sorted(names)]:
            with self.subTest(missing=missing):
                directory = self.root / (missing or "complete")
                directory.mkdir()
                library = directory / self.library.name
                loader = directory / self.loader.name
                shutil.copy2(self.library, library)
                shutil.copy2(self.loader, loader)
                for alias in names - {missing}:
                    (directory / alias).symlink_to(library.name)
                if missing is None:
                    self.assertEqual(installed_runtime(directory), (library, loader))
                    continue
                with self.assertRaisesRegex(ValueError, "incorrect packaged SONAME"):
                    installed_runtime(directory)
                # Identical bytes outside the selected installation are still the wrong provider.
                (directory / missing).symlink_to(self.library)
                with self.assertRaisesRegex(ValueError, "incorrect packaged SONAME"):
                    installed_runtime(directory)

    def test_debian_staging_uses_the_measured_pair_without_reusing_old_files(self):
        library, loader, receipt, *_ = build_outputs(self.root)
        library.parent.mkdir()
        shutil.copy2(self.library, library)
        shutil.copy2(self.loader, loader)
        data = dict(self.data, artifact_state=dict(self.data["artifact_state"], path=str(library)))
        with self.assertRaisesRegex(ValueError, "receipt_missing"):
            package_inputs(self.root, self.identity)
        receipt.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "stale_source_commit"):
            package_inputs(self.root, dict(self.identity, source_commit="d" * 40))
        with self.assertRaisesRegex(ValueError, "not executable"):
            package_inputs(self.root, self.identity)
        loader.chmod(0o755)
        self.assertEqual(package_inputs(self.root, self.identity), (library, loader, data))
        prefix = self.root / "installed"
        directory = prefix / "usr/lib/frankenlibc"
        stage_runtime(directory, library, loader)
        installed = installed_pair(prefix, data["artifact_sha256"], data["ld_so_sha256"])
        self.assertEqual(installed, (directory / library.name, directory / loader.name))
        self.assertTrue(os.access(installed[1], os.X_OK))
        for alias in PACKAGED_SONAMES:
            self.assertEqual(os.readlink(directory / alias), library.name)
        with self.assertRaises(FileExistsError):
            stage_runtime(directory, self.loader, self.library)
        self.assertEqual(installed_pair(prefix, data["artifact_sha256"], data["ld_so_sha256"]), installed)
        with self.assertRaisesRegex(ValueError, "source_hash_mismatch"):
            package_inputs(self.root, dict(self.identity, source_hash="c" * 64))
        loader.write_bytes(b"another build")
        with self.assertRaisesRegex(ValueError, "ld_so_sha256_mismatch"):
            package_inputs(self.root, self.identity)

    @unittest.skipUnless(os.uname().machine == "x86_64", "requires the AMD64 package entrypoint")
    def test_public_debian_builder_refuses_stale_or_missing_proof_and_preserves_output(self):
        script = ROOT / "packaging/build-deb.sh"
        output = self.root / "package.deb"
        command = [str(script), "--from-build", str(self.root), "--output", str(output)]
        library, loader, receipt, *_ = build_outputs(self.root)
        library.parent.mkdir()
        shutil.copy2(self.library, library)
        shutil.copy2(self.loader, loader)
        for reason in ("receipt_missing", "stale_source_commit"):
            if reason == "stale_source_commit":
                receipt.write_text(json.dumps(self.data))
            run = subprocess.run(command, capture_output=True, text=True, timeout=60)
            self.assertNotEqual(run.returncode, 0)
            # RCH's Git-free transfer cannot assert a caller's revision.
            expected = reason if (ROOT / ".git").exists() else "source_identity_unavailable"
            self.assertIn(expected, run.stderr)
            self.assertFalse(output.exists())
        output.write_bytes(b"previous package")
        run = subprocess.run(command, capture_output=True, text=True, timeout=15)
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("already exists", run.stderr)
        self.assertEqual(output.read_bytes(), b"previous package")

    def test_workload_rejects_mixed_link_inputs_before_dispatch(self):
        source = self.root / "example.c"
        source.write_text("int main(void) { return 0; }")
        dest = self.root / "program"
        with self.assertRaisesRegex(ValueError, "require a runtime"):
            build_workload_probe(dest, source, libraries=[self.library])
        for options in ({"object_only": True}, {"libs": ("-lm",)}):
            with self.assertRaisesRegex(ValueError, "explicit provider set"):
                build_workload_probe(dest, source, runtime=self.root, **options)
        with self.assertRaisesRegex(ValueError, "already exists"):
            build_workload_probe(self.library, source)
        self.assertFalse(dest.exists())

    @unittest.skipUnless(shutil.which("gcc") and os.uname().machine in ("x86_64", "aarch64"),
                         "requires a native Linux ELF compiler")
    def test_packaged_link_checks_named_companion_before_publication(self):
        runtime = self.root / "installed"
        app = self.root / "application"
        runtime.mkdir()
        app.mkdir()

        def shared(path, code, *flags):
            subprocess.run(["gcc", "-nostdlib", "-shared", "-fPIC", "-o", str(path),
                            "-x", "c", "-", *flags], input=code, text=True, timeout=30, check=True)

        def version(directory, node):
            script = directory / "exports.map"
            script.write_text(f"{node} {{ global: sample; other; }};\n")
            return f"-Wl,--version-script={script}"

        # These are link inputs only. The runtime has no SONAME and is reached
        # through libc.so.6 directly and through libm.so.6 from the application.
        shared(runtime / self.loader.name, "void entry(void) {}", "-Wl,-e,entry,-soname,ld-frankenlibc.so")
        shared(runtime / self.library.name, "void __libc_start_main(void) {} int sample(void) { return 7; }",
               version(runtime, "MATH_1"))
        for alias in PACKAGED_SONAMES:
            (runtime / alias).symlink_to(self.library.name)
        # A separate provider exports the missing symbol with the right version.
        # Its presence must not satisfy a requirement on libm.so.6.
        unrelated = app / "libother.so"
        shared(unrelated, "int other(void) { return 9; }", version(app, "MATH_1"), "-Wl,-soname,libother.so")
        source = self.root / "main.c"
        source.write_text("extern int query(void), other(void); int main(void) { return query() + other(); }\n")
        output = self.root / "probe"

        for node, symbol, error in (("MATH_1", "sample", None),
                                    ("MATH_2", "sample", "libm.so.6: missing version MATH_2"),
                                    ("MATH_1", "other", "libm.so.6: missing or incompatible other@MATH_1")):
            with self.subTest(node=node, symbol=symbol):
                reference = self.root / f"{node}-{symbol}"
                reference.mkdir()
                shared(reference / "libm.so.6", f"int {symbol}(void) {{ return 1; }}",
                       "-Wl,-soname,libm.so.6", version(reference, node))
                caller = app / f"lib{node}-{symbol}.so"
                shared(caller, f"extern int {symbol}(void); int query(void) {{ return {symbol}(); }}",
                       f"-L{reference}", "-l:libm.so.6")
                command = [sys.executable, "-B", str(ROOT / "scripts/link_standalone.py"),
                           "--runtime-dir", str(runtime), "--library", str(caller),
                           "--library", str(unrelated), "-o", str(output), "--", str(source)]
                run = subprocess.run(command, env={**os.environ, "CC": "gcc"},
                                     text=True, capture_output=True, timeout=60)
                if error is None:
                    self.assertEqual(run.returncode, 0, run.stderr)
                    before = digest(output)
                    _, _, loader, plan = workload_link_inputs("gcc", [source.name], runtime, [caller, unrelated])
                    self.assertTrue(valid_probe_elf(output, os.uname().machine, loader, packaged=plan))
                    # Preserve every header, path and dependency. Only libother's
                    # definition of the PIE's direct other@MATH_1 import changes.
                    wrong = {**plan.abis, unrelated.name: plan.abis["libm.so.6"]}
                    self.assertFalse(valid_probe_elf(output, os.uname().machine, loader,
                                                     packaged=plan._replace(abis=wrong)))
                    # The offline image audit must also inspect application
                    # dependencies outside the standard libc companion list.
                    audit = [sys.executable, "-B", ROOT / "scripts/audit_abi_exports.py",
                             "--frankenos-runtime", runtime / self.library.name,
                             "--consumer", output, "--consumer", caller]
                    absent = subprocess.run(audit, text=True, capture_output=True, timeout=30)
                    self.assertEqual(absent.returncode, 3, absent.stderr)
                    self.assertIn("missing image provider libother.so", absent.stdout)
                    subprocess.run([*audit, "--consumer", unrelated], capture_output=True, check=True, timeout=30)
                    changed = self.root / unrelated.name
                    shared(changed, "int other(void) { return 9; }", version(self.root, "MATH_2"),
                           "-Wl,-soname,libother.so")
                    stale = subprocess.run([*audit, "--consumer", changed], text=True, capture_output=True, timeout=30)
                    self.assertEqual(stale.returncode, 3, stale.stderr)
                    self.assertIn("libother.so: missing version MATH_1", stale.stdout)
                else:
                    with self.assertRaises(ValueError) as rejected:
                        workload_link_inputs("gcc", [source.name], runtime, [caller, unrelated])
                    self.assertIn(error, str(rejected.exception))
                    self.assertNotEqual(run.returncode, 0)
                    self.assertIn(error, run.stderr)
                    self.assertEqual(digest(output), before)

    @unittest.skipUnless(shutil.which("gcc") and os.uname().machine in ("x86_64", "aarch64"),
                         "requires a native Linux ELF compiler")
    def test_runtime_directory_links_transitive_dsos_with_inherited_search_path(self):
        # A small link-only test. Real SQLite and C++ execution lives in the WS8 workload suite.
        runtime = self.root / "installed"
        app = self.root / "application"
        runtime.mkdir()
        app.mkdir()
        loader = runtime / self.loader.name
        library = runtime / self.library.name
        binary = self.root / "probe"

        def shared(path, code, *flags):
            subprocess.run(["gcc", "-nostdlib", "-shared", "-fPIC", "-o", str(path),
                            "-x", "c", "-", "-Wl,--no-as-needed", *flags],
                           input=code, text=True, timeout=30, check=True)

        shared(loader, "void entry(void) {}", "-Wl,-e,entry,-soname,ld-frankenlibc.so")
        shared(library, "void __libc_start_main(void) {} int yp_bind(const char *s) { return 3; }")
        for alias in PACKAGED_SONAMES:
            (runtime / alias).symlink_to(library.name)
        arch = os.uname().machine
        native = "ld-linux-x86-64.so.2" if arch == "x86_64" else "ld-linux-aarch64.so.1"
        consumer = app / "libconsumer.so"
        companions = ("libm.so.6", "libgcc_s.so.1", "libutil.so.1", "libanl.so.1", "libresolv.so.2", native)
        shared(consumer, "int query(void) { return 7; }", *("-l:" + alias for alias in companions))
        needed = subprocess.check_output(["readelf", "-dW", consumer], text=True, timeout=10)
        for name in companions:
            self.assertIn(f"[{name}]", needed)
        source = self.root / "application.c"
        source.write_text("extern int query(void); int main(void) { return query(); }\n")
        inputs, link, interpreter, plan = workload_link_inputs("gcc", [source.name], runtime, [consumer])
        self.assertEqual(inputs[native], loader)
        self.assertEqual(interpreter, loader)
        self.assertEqual(tuple(plan.providers), ("libconsumer.so", "libc.so.6"))
        self.assertEqual(plan.dirs, [runtime, app])
        for alias in ("libc.so.6", *companions[:-1]):
            self.assertEqual(inputs[alias].resolve(), library)
        self.assertEqual(link.count("-Wl,-rpath-link,."), 1)
        self.assertEqual([link[i + 2] for i, flag in enumerate(link) if flag == "-rpath"], list(map(str, plan.dirs)))
        command = [sys.executable, "-B", str(ROOT / "scripts/link_standalone.py"), "--runtime-dir", str(runtime),
                   "--library", str(consumer), "-o", str(binary), "--", str(source)]
        subprocess.run(command, env={**os.environ, "CC": "gcc"}, check=True, timeout=60)
        self.assertTrue(valid_probe_elf(binary, arch, loader, packaged=plan))
        table = subprocess.check_output(["readelf", "-dW", binary], text=True, timeout=10)
        self.assertIn("(RPATH)", table)
        self.assertNotIn("(RUNPATH)", table)
        before = digest(binary)
        # A successful link against a fixed-result provider is insufficient.
        # Reject the direct dynamic import before replacing the previous PIE.
        nis_source = self.root / "yp.c"
        nis_source.write_text('extern int yp_bind(const char *); int main(void) { return yp_bind("local"); }\n')
        rejected = subprocess.run([*command[:-1], str(nis_source)], text=True, capture_output=True,
                                  env={**os.environ, "CC": "gcc"}, timeout=60)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("unavailable NIS requirements: yp_bind", rejected.stderr)
        self.assertEqual(digest(binary), before)
        # A filter can export the requested symbol with no extra NEEDED entry.
        filtered = app / "libfiltered.so"
        shared(filtered, "int query(void) { return 7; }", "-Wl,--filter,libreal.so")
        with self.assertRaisesRegex(ValueError, "libfiltered.so: unsupported ELF requirements: DT_FILTER"):
            workload_link_inputs("gcc", [source.name], runtime, [filtered])
        # Also refuse a dependency hidden behind an ordinary library export.
        nis_dso = app / "libmaps.so"
        shared(nis_dso, 'extern int yp_bind(const char *); int query(void) { return yp_bind("local"); }')
        with self.assertRaisesRegex(ValueError, "unavailable NIS requirements: yp_bind"):
            workload_link_inputs("gcc", [source.name], runtime, [nis_dso])
        lookup = app / "liblookup.so"
        shared(lookup, """
            #include <netdb.h>
            #include <pwd.h>
            int lookup(struct addrinfo **out) {
                return getpwnam("local") ? getaddrinfo("localhost", 0, 0, out) : -1;
            }
        """)
        workload_link_inputs("gcc", [source.name], runtime, [lookup])
        codec = app / "libcodec.so"
        shared(codec, """
            extern int xdr_domainname(void *, void *);
            extern void *readColdStartFile(void);
            int decode(void *x) { return xdr_domainname(x, readColdStartFile()); }
        """)
        audit = [sys.executable, "-B", str(ROOT / "scripts/audit_abi_exports.py"), "--consumer", str(lookup)]
        accepted = subprocess.run(audit, text=True, capture_output=True, check=True, timeout=30)
        clean, = json.loads(accepted.stdout)["consumers"]
        self.assertFalse(clean["blocked"])
        self.assertEqual(clean["sha256"], digest(lookup))
        assessment = subprocess.run([*audit, "--consumer", str(nis_dso), "--consumer", str(codec),
                                     "--consumer", str(filtered)],
                                    text=True, capture_output=True, timeout=30)
        self.assertEqual(assessment.returncode, 3, assessment.stderr)
        ordinary, yp, xdr, refusal = json.loads(assessment.stdout)["consumers"]
        self.assertEqual(ordinary, clean)
        self.assertTrue(refusal["blocked"])
        self.assertEqual(refusal["imports"], [])
        self.assertEqual(refusal["unsupported_loader_requirements"], ["DT_FILTER"])
        self.assertTrue(yp["blocked"] and xdr["blocked"])
        self.assertEqual(yp["imports"], [{"capability": "yp_service", "required": True,
                                         "operational_status": "unavailable", "symbol": "yp_bind"}])
        self.assertEqual({row["symbol"]: row["operational_status"] for row in xdr["imports"]},
                         {"xdr_domainname": "unverified", "readColdStartFile": "unavailable"})
        with self.assertRaisesRegex(ValueError, "unverified NIS requirements: xdr_domainname"):
            workload_link_inputs("gcc", [source.name], runtime, [codec])
        with self.assertRaisesRegex(ValueError, "undeclared DSOs"):
            link_providers(["readelf"], loader, runtime / "libc.so.6", [consumer])
        other = next(alias for alias in INTERPRETER_ALIASES.values() if alias != native)
        shared(app / other, "int unused(void) { return 0; }")
        wrong = app / "wrong.so"
        shared(wrong, "int query(void) { return 1; }", f"-L{app}", "-l:" + other)
        with self.assertRaisesRegex(ValueError, "undeclared DSOs"):
            link_providers(["readelf"], loader, runtime / "libc.so.6", [wrong], packaged=True)
        redirect = app / "redirect.so"
        shared(redirect, "int query(void) { return 2; }", f"-Wl,-rpath,{app}", "-l:libm.so.6")
        with self.assertRaisesRegex(ValueError, "search path overrides"):
            link_providers(["readelf"], loader, runtime / "libc.so.6", [redirect], packaged=True)
        shared(runtime / consumer.name, "int query(void) { return 3; }")
        refused = subprocess.run(command, text=True, capture_output=True, timeout=60)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("shadows", refused.stderr)
        self.assertEqual(digest(binary), before)

    def test_installed_pair_rejects_substitution_and_links_outside_prefix(self):
        for case in ("valid", "other-loader", "other-library", "external", "wrong-link", "missing"):
            with self.subTest(case=case):
                prefix = self.root / case
                directory = prefix / "usr/lib/frankenlibc"
                directory.mkdir(parents=True)
                library = directory / self.library.name
                loader = directory / self.loader.name
                if case == "external":
                    library.symlink_to(self.library)
                else:
                    library.write_bytes(b"wrong" if case == "other-library" else self.library.read_bytes())
                loader.write_bytes(b"wrong" if case == "other-loader" else self.loader.read_bytes())
                if case != "missing":
                    (directory / "libc.so.6").symlink_to(loader.name if case == "wrong-link" else library.name)
                args = (prefix, digest(self.library), digest(self.loader), ["libc.so.6"])
                if case == "valid":
                    self.assertEqual(installed_pair(*args), (library, loader))
                else:
                    with self.assertRaises(ValueError):
                        installed_pair(*args)

    @unittest.skipUnless(shutil.which("dpkg-query"), "requires dpkg-query")
    def test_isolated_dpkg_query_requires_configured_version_and_every_runtime_file(self):
        name, version = "frankenlibc-replace", "0.0.0+ws8.3.fixture"
        leaves = ["libfrankenlibc_replace.so", "ld-frankenlibc.so", *PACKAGED_SONAMES]
        with self.assertRaisesRegex(ValueError, "missing isolated dpkg"):
            check_dpkg_ownership(self.root, name, version)
        cases = [("unpacked", None), ("installed", None)] + [("installed", p) for p in leaves]
        for state, missing in cases:
            with self.subTest(state=state, missing=missing):
                prefix = self.root / "installations" / (missing or state)
                admin = prefix / "var/lib/dpkg"
                (admin / "info").mkdir(parents=True)
                (admin / "status").write_text(
                    f"Package: {name}\nStatus: install ok {state}\nArchitecture: amd64\nVersion: {version}\n"
                    "Maintainer: Test <test@example.invalid>\nDescription: isolated ownership test\n\n"
                )
                files = [f"/usr/lib/frankenlibc/{p}\n" for p in leaves if p != missing]
                (admin / "info" / f"{name}.list").write_text("".join(files))
                if missing:
                    with self.assertRaisesRegex(ValueError, "not owned"):
                        check_dpkg_ownership(prefix, name, version)
                elif state == "unpacked":
                    with self.assertRaisesRegex(ValueError, "not installed"):
                        check_dpkg_ownership(prefix, name, version)
                else:
                    check_dpkg_ownership(prefix, name, version)
                    with self.assertRaisesRegex(ValueError, "not installed"):
                        check_dpkg_ownership(prefix, name, "1.0")

    def test_installed_workloads_reject_changed_bytes_before_starting_any_program(self):
        prefix = self.root / "install-root"
        stage_runtime(prefix / "usr/lib/frankenlibc", self.library, self.loader)
        work = self.root / "work"
        for hashes in ((digest(self.library), "0" * 64), ("1" * 64, digest(self.loader))):
            with self.subTest(hashes=hashes), self.assertRaisesRegex(ValueError, "differs from its build receipt"):
                verify_installed_runtime(prefix, work, *hashes)
            self.assertFalse(work.exists())

    @staticmethod
    def mapping(bounds, path):
        info = path.stat()
        device = f"{os.major(info.st_dev):02x}:{os.minor(info.st_dev):02x}"
        return f"{bounds} r-xp 00000000 {device} {info.st_ino} {path}\n"

    def test_mapping_issues_checks_every_required_file(self):
        library = self.mapping("1000-2000", self.library)
        loader = self.mapping("3000-4000", self.loader)
        self.assertEqual(mapping_issues(library + loader, self.root), [])
        # A package upgrade can reuse both paths while an old inode is still mapped.
        for path in (self.library, self.loader):
            stale = (library + loader).replace(f" {path.stat().st_ino} {path}", f" 0 {path}")
            self.assertEqual(mapping_issues(stale, self.root), ["malformed_maps"])
        cxx = self.root / "libstdc++.so.6"
        cxx.touch()
        cxx_map = self.mapping("5000-6000", cxx)
        for extra in ("", cxx_map.replace("r-xp", "r--p")):
            with self.subTest(extra=extra):
                self.assertEqual(mapping_issues(library + loader + extra, self.root, additional=(cxx,)),
                                 ["missing_mapping:libstdc++.so.6"])
        self.assertEqual(mapping_issues(library + loader + cxx_map, self.root, additional=(cxx,)), [])
        for name in ("/lib/libstdc++.so.6", "/lib/libstdc++.so.6.0.35"):
            foreign = f"7000-8000 r-xp 00000000 00:00 0 {name}\n"
            self.assertEqual(mapping_issues(library + loader + foreign, self.root, additional=(cxx,)),
                             [name, "missing_mapping:libstdc++.so.6"])
            self.assertEqual(mapping_issues(library + loader + cxx_map + foreign, self.root, additional=(cxx,)),
                             [name])
        stale = cxx_map.replace(f" {cxx.stat().st_ino} ", " 0 ")
        self.assertTrue(mapping_issues(library + loader + stale, self.root, additional=(cxx,)))
        for invalid in ("", "no maps", library, loader, library.replace("r-xp", "r--p") + loader,
                        library + loader + loader, library + loader.replace("3000-", "1800-")):
            with self.subTest(maps=invalid):
                self.assertTrue(mapping_issues(invalid, self.root))
        for name in PACKAGED_SONAMES:
            host = f"5000-6000 r-xp 00000000 00:00 0 /lib/{name}\n"
            self.assertEqual(mapping_issues(library + loader + host, self.root), [f"/lib/{name}"])

    def test_installed_probe_requires_both_mappings_and_each_requested_observation(self):
        # A real ELF and the system loader provide independent addresses. These
        # test markers are never called or submitted as runtime evidence.
        path = self.root / "markers.so"
        versions = self.root / "markers.map"
        versions.write_text("OLD {}; NEW {} OLD;\n")
        source = "".join(f"void {s}(void) {{}}\n" for s in sorted(REQUIRED_PROVIDERS - {"malloc"}))
        source += """
            void compat(void) {}
            void current(void) {}
            __asm__(".symver compat,malloc@OLD");
            __asm__(".symver current,malloc@@NEW");
        """
        subprocess.run(["cc", "-nostdlib", "-fPIC", "-fno-builtin", "-shared", "-x", "c", "-",
                        f"-Wl,--version-script={versions}", "-o", str(path)], input=source, text=True,
                       check=True, timeout=30)
        # The selector must accept the same DSO via both caller conventions,
        # resolve relative paths before a child changes directory and accept
        # the default version even when a non-default definition comes first.
        alias = self.root / "alias.so"
        alias.symlink_to(path)
        selection = subprocess.run(
            ["bash", ROOT / RUSTC_WRAPPER, "--smoke-library"], cwd=self.root, timeout=30,
            env=dict(os.environ, FRANKENLIBC_SMOKE_LIB_PATH=alias.name, FRANKENLIBC_TEST_LIBRARY=str(path)),
            capture_output=True, check=True, text=True,
        )
        self.assertEqual(selection.stdout, f"{path}\n")
        handle = ctypes.CDLL(str(path))

        def address(symbol):
            return hex(ctypes.cast(getattr(handle, symbol), ctypes.c_void_p).value)

        names = ["runtime_ready", "child_maps_complete", "format_exact", "format_truncation"]
        checks = [{"name": name, "passed": True} for name in names]
        providers = [{"symbol": s, "address": address(s)} for s in sorted(REQUIRED_PROVIDERS)]
        library = "".join(row + "\n" for row in Path("/proc/self/maps").read_text().splitlines()
                          if row.endswith(str(path)))
        loader = self.mapping("3000-4000", self.loader)
        observation = dict(case_id="format_stdio", mode="strict", status="pass", executed=len(checks),
                           checks=checks, providers=providers, maps=loader + library)

        def evaluate(**fields):
            run = dict(executed=True, exit_code=0, stdout=json.dumps({**observation, **fields}))
            return evaluate_probe(run, "format_stdio", "strict", path, self.loader)

        self.assertEqual(evaluate()["status"], "pass")
        self.assertEqual(evaluate(maps=library)["reason"], "installed_loader_not_mapped")
        host = "5000-6000 r-xp 00000000 00:00 0 /lib/libc.so.6\n"
        self.assertEqual(evaluate(maps=host + library)["reason"], "installed_loader_not_mapped")
        self.assertEqual(evaluate(maps=loader + host + library)["status"], "blocked")
        for wrong in (address("free"), address("compat"), hex(int(address("malloc"), 16) + 1)):
            changed = [dict(p, address=wrong) if p["symbol"] == "malloc" else p for p in providers]
            row = evaluate(providers=changed)
            self.assertEqual(row["reason"], "wrong_runtime_provider")
            self.assertIn("malloc", row["detail"])
        code = next(line for line in library.splitlines() if "r-xp" in line)
        for field in (2, 3, 4):
            words = code.split(maxsplit=5)
            words[field] = "00:00" if field == 3 else "1"
            self.assertEqual(evaluate(maps=loader + library.replace(code, " ".join(words)))["status"], "fail")
        for mutation in (
            dict(mode="hardened"), dict(case_id="edge_boundary"), dict(executed=0, checks=[]),
            dict(executed=len(checks) - 1, checks=checks[:-1]), dict(checks=checks + checks[:1], executed=5),
            dict(providers=providers + providers[:1]), dict(providers=providers[:-1]),
            dict(providers=[dict(providers[0], address="0x2000"), *providers[1:]]),
            dict(maps=loader + library.replace("r-xp", "r--p")),
            dict(maps=loader.replace("r-xp", "r--p") + library),
        ):
            with self.subTest(mutation=mutation):
                self.assertEqual(evaluate(**mutation)["status"], "fail")

    def test_dependency_listing_requires_success_and_exact_installed_providers(self):
        app = self.root / "app"
        app.mkdir()
        plugin = app / "libexample.so"
        plugin.write_bytes(b"synthetic")
        alias = self.root / "libc.so.6"
        alias.symlink_to(self.library.name)
        libc_line = f"libc.so.6 => {alias}\n"
        native = "ld-linux-aarch64.so.1" if os.uname().machine == "aarch64" else "ld-linux-x86-64.so.2"
        valid = f"{libc_line}libexample.so => {plugin}\n{native} => ld-frankenlibc.so\n"

        def issues(stdout, code=0):
            return dependency_issues(dict(stdout=stdout, exit_code=code), self.root, app)

        self.assertEqual(issues(valid), [])
        for companion in ("libanl.so.1", "libresolv.so.2", "libutil.so.1"):
            (self.root / companion).symlink_to(self.library.name)
            (app / companion).write_bytes(b"foreign")
            self.assertEqual(issues(valid + f"{companion} => {self.root / companion}\n"), [])
            self.assertTrue(issues(valid + f"{companion} => {app / companion}\n"))
        for wrong in (set(INTERPRETER_ALIASES.values()) - {native}) | {"ld-linux-unrecognized.so.1"}:
            self.assertTrue(issues(valid.replace(native, wrong)))
        self.assertTrue(issues(valid, 1))
        for bad in ("", valid + libc_line, f"libexample.so => {plugin}", f"libc.so.6 => {plugin}",
                    libc_line + "missing", libc_line + "libm.so.6 => not found",
                    libc_line + f"libexample.so => {self.library}"):
            with self.subTest(listing=bad):
                self.assertTrue(issues(bad))

    def test_wrong_libm_requires_exact_providers_and_successful_recovery(self):
        host = self.root / "host-libm"
        host.write_bytes(b"host")
        libc_line = f"libc.so.6 => {self.library}\n"
        math_line = f"libm.so.6 => {host}\n"
        listing = dict(exit_code=0, stdout=libc_line + math_line)
        failure = dict(exit_code=127, stdout="", stderr="ld-frankenlibc: unresolved TLS symbol\n")
        recovery = dict(exit_code=0, stdout="4.0\n")

        def accepted(paths=listing, bad=failure, good=recovery):
            return wrong_libm_rejected(paths, self.root, self.root, host, bad, good)

        self.assertTrue(accepted())
        self.assertTrue(accepted(bad=dict(failure, stderr="ld-frankenlibc: unresolved symbol: _rtld_global_ro\n")))
        for paths in (math_line, libc_line, math_line * 2, libc_line + math_line * 2,
                      libc_line + f"libm.so.6 => {self.loader}\n", f"libc.so.6 => {host}\n" + math_line):
            self.assertFalse(accepted(paths=dict(listing, stdout=paths)))
        self.assertFalse(accepted(paths=dict(listing, exit_code=1)))
        self.assertFalse(accepted(bad=dict(failure, stderr="unrelated failure")))
        self.assertFalse(accepted(bad=dict(failure, exit_code=0)))
        self.assertFalse(accepted(good=dict(recovery, stdout="")))
        self.assertFalse(accepted(good=dict(recovery, exit_code=127)))

    @unittest.skipUnless(Path("/usr/bin/sqlite3").is_file(), "requires the SQLite CLI")
    def test_live_sqlite_wal_snapshot_rollback_and_reopen(self):
        work = self.root / "host database"
        result = sqlite_wal_workload(work, "host")
        self.assertGreater(result["wal_bytes"], 32)
        self.assertGreater(result["shm_bytes"], 0)
        self.assertEqual(result["observations"]["refresh"].splitlines(), ["1,2,3", "1,2,3,4"])
        self.assertEqual(result["observations"]["reopened"].splitlines(), ["wal", "1,2,3,4", "ok"])
        self.assertEqual(set(result["maps"]), {"reader", "writer", "reopened"})
        for path in result["maps"].values():
            snapshot = Path(path).read_text()
            self.assertIn(str(Path("/usr/bin/sqlite3").resolve()), snapshot)
            self.assertIn("missing_mapping:libfrankenlibc_replace.so", mapping_issues(snapshot, self.root))
        # Independently inspect the committed bytes and reject reuse of the previous run.
        with closing(sqlite3.connect((work / "items.db").as_uri() + "?mode=ro", uri=True)) as db:
            self.assertEqual(db.execute("SELECT x FROM items ORDER BY x").fetchall(), [(1,), (2,), (3,), (4,)])
        with self.assertRaises(FileExistsError):
            sqlite_wal_workload(work, "host")

    @unittest.skipUnless(Path("/usr/bin/sqlite3").is_file(), "requires the SQLite CLI")
    def test_retained_wal_maps_require_each_role_and_the_staged_sqlite_library(self):
        paths = {role: self.root / f"{role}.maps" for role in ("reader", "writer", "reopened")}
        sqlite = self.root / "libsqlite3.so.0"
        sqlite.touch()
        common = (self.mapping("1000-2000", self.library) + self.mapping("3000-4000", self.loader)
                  + self.mapping("5000-6000", Path("/usr/bin/sqlite3").resolve()))
        for path in paths.values():
            path.write_text(common + self.mapping("7000-8000", sqlite))
        args = self.root, self.root, self.root
        check_workload_maps("wal", paths, *args)
        for role in paths:
            with self.subTest(role=role), self.assertRaisesRegex(ValueError, "incomplete wal"):
                check_workload_maps("wal", {r: p for r, p in paths.items() if r != role}, *args)
        with self.assertRaisesRegex(ValueError, "unexpected wal writer"):
            check_workload_maps("wal", dict(paths, writer=paths["reader"]), *args)
        paths["reopened"].write_text(common)
        with self.assertRaisesRegex(ValueError, "missing_mapping:libsqlite3"):
            check_workload_maps("wal", paths, *args)

    @unittest.skipUnless(Path("/usr/bin/sqlite3").is_file(), "requires the SQLite CLI")
    def test_sqlite_rejects_memory_journal_wrong_rows_and_silent_queries(self):
        with subprocess.Popen(["/usr/bin/sqlite3", "-batch", "-bail", "-init", "/dev/null", ":memory:"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
            with self.assertRaisesRegex(ValueError, "memory"):
                sqlite_step(process, "journal", "PRAGMA journal_mode=WAL;", "wal\n")
            with self.assertRaisesRegex(ValueError, "snapshot"):
                sqlite_step(process, "snapshot", "SELECT 99;", "3\n")
            with self.assertRaisesRegex(ValueError, "timed out"):
                sqlite_step(process, "missing", "BEGIN;", "ok\n", timeout=0.1)
            self.assertEqual(process.communicate(timeout=5), (b"", b""))
            self.assertEqual(process.returncode, 0)

    def test_sqlite_wal_requires_separate_providers_and_fresh_app_directory(self):
        for mode, directory, app in (("strict", None, None), ("hardened", self.root, None),
                                     ("host", self.root, self.root), ("unknown", None, None)):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                sqlite_wal_workload(self.root / mode, mode, directory=directory, app_lib=app)
            self.assertFalse((self.root / mode).exists())
        with self.assertRaises(FileExistsError):
            stage_app_libraries(self.root, ("/usr/bin/sqlite3",))
        with self.assertRaisesRegex(ValueError, "cannot resolve"):
            stage_app_libraries(self.root / "app", (self.root / "missing-program",))

    @unittest.skipUnless(all(p.is_file() for p in pipeline_programs()), "requires grep, sort and wc")
    def test_real_cli_pipeline_and_isolated_application_libraries(self):
        programs = pipeline_programs()
        apps = self.root / "applications"
        stage_app_libraries(apps, programs)
        self.assertFalse(any((apps / name).exists() for name in PACKAGED_SONAMES))
        work = self.root / "pipeline"
        result = cli_pipeline_workload(work, "host")
        self.assertEqual(result["input_bytes"], 232000)
        self.assertEqual(result["exit_codes"], [0, 0, 0])
        self.assertEqual(result["observations"]["wc"].split(), ["2000", "4000", "36000"])
        for program in programs:
            snapshot = Path(result["maps"][program.name]).read_text()
            self.assertIn(str(program.resolve()), snapshot)
        with self.assertRaisesRegex(ValueError, "missing_mapping:libfrankenlibc_replace.so"):
            check_workload_maps("pipeline", result["maps"], work, self.root, apps)
        with self.assertRaisesRegex(ValueError, "incomplete pipeline"):
            check_workload_maps("pipeline", dict(result["maps"], unknown="unexpected"), work, self.root, apps)
        with self.assertRaises(FileExistsError):
            cli_pipeline_workload(work, "host")

    def test_gnu_wc_uses_both_distribution_layouts_and_rejects_another_program(self):
        program = coreutils_program("wc")
        if not program.is_file() or not run_cmd([str(program), "--version"])["stdout"].startswith("wc (GNU coreutils) "):
            self.skipTest("requires GNU wc")
        plain = self.root / "wc"
        plain.symlink_to(program)
        self.assertEqual(coreutils_program("wc", require_gnu=True, bindir=self.root), plain)
        mixed = self.root / "mixed"
        mixed.mkdir()
        (mixed / "wc").symlink_to("/usr/bin/true")
        with self.assertRaisesRegex(ValueError, "expected GNU coreutils wc"):
            coreutils_program("wc", require_gnu=True, bindir=mixed)
        (mixed / "gnuwc").symlink_to(program)
        self.assertEqual(coreutils_program("wc", require_gnu=True, bindir=mixed), mixed / "gnuwc")

    def test_live_maps_reject_early_exit_and_host_provider(self):
        path = self.root / "child.maps"
        with workload_process(["/bin/dash", "-c", "exit 17"], self.root, {}) as child:
            self.assertEqual(child.wait(timeout=5), 17)
            with self.assertRaisesRegex(ValueError, "exited before mapping inspection: 17"):
                workload_maps(child, path, self.root, ())
        with self.assertRaisesRegex(ValueError, "child mappings"):
            with workload_process(["/bin/dash", "-c", "read line"], self.root, {}) as child:
                workload_maps(child, path, self.root, (Path("/bin/dash"),))
        self.assertIsNotNone(child.poll())
        self.assertFalse(path.exists())

    def test_live_maps_require_a_reader_before_capturing_the_process(self):
        path = self.root / "not-ready.maps"
        with workload_process([sys.executable, "-B", "-c", "import time; time.sleep(10)"], self.root, {}) as child:
            with self.assertRaisesRegex(ValueError, "did not reach a read on stdin"):
                workload_maps(child, path, None, (), timeout=0.1)
        self.assertIsNotNone(child.poll())
        self.assertFalse(path.exists())

    def test_corpus_summary_sorts_across_repetitions_and_hashes_newlines(self):
        chunk = "z MATCH_TARGET\nnoise\na MATCH_TARGET\n"
        self.assertEqual(corpus_summary(chunk, 2),
                         "total_lines=6 total_words=10 total_bytes=72 matched=4 fnv=86b323be7d047a7b\n")
        self.assertEqual(corpus_summary("no matches\n", 1),
                         "total_lines=1 total_words=2 total_bytes=11 matched=0 fnv=cbf29ce484222325\n")
        with self.assertRaises(ValueError):
            corpus_summary(chunk.rstrip(), 2)

    def test_failed_or_divergent_measurement_cannot_hide_behind_median(self):
        runs = [dict(exit_code=0, elapsed_ms=t, stdout="42\n") for t in (3, 1, 2)]
        self.assertEqual(median_sample(runs), (runs[2], 2))
        for change in (dict(exit_code=1), dict(stdout="wrong"), dict(elapsed_ms=0)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                median_sample([dict(runs[0], **change), *runs[1:]])
        for failed in ([], runs[:1], [dict(r, stdout="") for r in runs]):
            with self.assertRaises(ValueError):
                median_sample(failed)

    def test_missing_preflight_inputs_report_both_architectures_without_git(self):
        script = ROOT / "scripts/check_ws8_e2e_standalone_verification.sh"
        report = self.root / "report"
        report.write_text('{"status":"pass"}')
        env = dict(os.environ, GIT_DIR=str(self.root / "absent-git"), WS8_E2E_OUT_DIR=str(self.root),
                   WS8_E2E_REPORT=str(report), WS8_E2E_LOG=str(self.root / "log"),
                   WS8_E2E_X86_ARTIFACT=str(self.root / "absent-x86"),
                   WS8_E2E_AARCH64_ARTIFACT=str(self.root / "absent-arm"),
                   WS8_E2E_PACKAGE=str(self.root / "absent.deb"))

        def preflight():
            run = subprocess.run(["bash", str(script), "--preflight"], text=True, capture_output=True,
                                 env=env, timeout=15, check=False)
            self.assertEqual(run.returncode, 2, run.stderr)
            try:
                data = json.loads(report.read_text())
                self.assertEqual(data, json.loads(run.stdout))
                return data
            except ValueError as exc:
                self.fail(f"invalid preflight report in {self.root}: {exc}")

        data = preflight()
        self.assertEqual(data["status"], "blocked")
        for arch in ("x86_64", "aarch64"):
            self.assertEqual(data["architectures"][arch]["inspection"]["reason"], "artifact_missing_or_empty")
        self.assertEqual(data["summary"]["workload_processes_executed"], 0)
        self.assertEqual(data["summary"]["scenarios_passed"], 0)
        self.assertEqual(data["distro_package"]["reason"], "package_missing")
        # A supplied .deb must not trigger dpkg, extraction or runtime execution in preflight.
        Path(env["WS8_E2E_PACKAGE"]).write_bytes(b"not a Debian archive")
        self.assertEqual(preflight()["distro_package"],
                         {"status": "blocked", "reason": "preflight_does_not_execute"})
        self.assertFalse(list(self.root.glob("package-*")))

    def test_preflight_guards_manifest_implicit_loader_and_probe_receipts(self):
        script = str(ROOT / "scripts/check_ws8_e2e_standalone_verification.sh")
        probe = self.root / "probe"
        manifest = self.root / "manifest"
        log = self.root / "log"
        probe_receipt = Path(str(probe) + ".ws8-build.json")
        for path in (manifest, self.receipt, probe_receipt, probe):
            path.write_text("{}")
        env = dict(os.environ, WS8_E2E_X86_ARTIFACT=str(self.library), WS8_E2E_X86_PROBE=str(probe),
                   WS8_E2E_MANIFEST=str(manifest), WS8_E2E_OUT_DIR=str(self.root), WS8_E2E_LOG=str(log))
        env.pop("WS8_E2E_INTERPRETER", None)
        env.pop("WS8_E2E_X86_INTERPRETER", None)
        for target in (manifest, self.library, self.loader, self.receipt, probe, probe_receipt, log):
            with self.subTest(target=target):
                alias = self.root / (target.name + ".alias")
                if target == log:
                    log.write_text("prior log")
                alias.hardlink_to(target)
                before = target.read_bytes()
                run = subprocess.run(["bash", script, "--preflight"], text=True, capture_output=True,
                                     env={**env, "WS8_E2E_REPORT": str(alias)}, timeout=15, check=False)
                self.assertEqual(run.returncode, 1)
                self.assertIn("must be distinct" if target == log else "output aliases a build input", run.stderr)
                self.assertEqual(target.read_bytes(), before)
        self.assertFalse(valid_probe_elf(Path("/usr/bin/true"), "x86_64", self.loader))

    @unittest.skipUnless(shutil.which("aarch64-linux-gnu-gcc") or os.uname().machine == "aarch64",
                         "requires an AArch64 compiler")
    def test_arm_vector_pcs_and_image_crypt_ownership(self):
        # Inspect actual AArch64 symbols without executing the fixture DSOs.
        cc = shutil.which("aarch64-linux-gnu-gcc") or "gcc"
        script = self.root / "versions.map"
        script.write_text("GLIBC_2.17 { global: crypt; };\nGLIBC_2.38 { global: _ZGVnN2v_cos; };\n")
        versions = f"-Wl,--version-script={script}"

        def shared(path, code, *flags):
            subprocess.run([cc, "-nostdlib", "-shared", "-fPIC", "-o", path, "-x", "c", "-", *flags],
                           input=code, text=True, timeout=30, check=True)

        vector = "typedef double pair __attribute__((vector_size(16))); "
        pcs = "__attribute__((aarch64_vector_pcs)) "
        cosine = "pair _ZGVnN2v_cos(pair x)"
        crypt = "char *crypt(const char *key, const char *salt)"
        legacy = self.root / "libcrypt.so.1"
        shared(legacy, crypt + " { return (char *)key; }", versions, f"-Wl,-soname,{legacy.name}")
        shared(self.root / "libmvec.so.1", vector + pcs + cosine + " { return x; }",
               versions, "-Wl,-soname,libmvec.so.1")
        consumer = self.root / "libconsumer.so"
        shared(consumer, f"""
            {vector}
            {pcs}{cosine};
            {crypt};
            pair compute(pair x) {{ return _ZGVnN2v_cos(x); }}
            char *lookup(void) {{ return crypt("key", "salt"); }}
        """, f"-L{self.root}", "-l:libmvec.so.1", "-l:libcrypt.so.1")

        for variant in (True, False):
            runtime = self.root / ("variant" if variant else "ordinary")
            runtime.mkdir()
            library = runtime / self.library.name
            shared(runtime / self.loader.name, "void entry(void) {}", "-Wl,-e,entry,-soname,ld-frankenlibc.so")
            shared(library, vector + (pcs if variant else "") + cosine + " { return x; } "
                   + crypt + " { return (char *)key; }", versions)
            for name in PACKAGED_SONAMES:
                (runtime / name).symlink_to(library.name)
            mismatch = "libmvec.so.1: missing or incompatible _ZGVnN2v_cos@GLIBC_2.38"
            if variant:
                workload_link_inputs(cc, [], runtime, [consumer])
            else:
                with self.assertRaises(ValueError) as rejected:
                    workload_link_inputs(cc, [], runtime, [consumer])
                self.assertIn(mismatch, str(rejected.exception))

            # The packaged alias can supply crypt. FrankenOS must name its
            # own provider even when the replacement exports the same version.
            command = [sys.executable, "-B", ROOT / "scripts/audit_abi_exports.py",
                       "--frankenos-runtime", library, "--consumer", consumer]
            for image in ([], ["--consumer", legacy]):
                errors = [] if variant else [mismatch]
                if not image:
                    errors.append("missing image provider libcrypt.so.1")
                run = subprocess.run([*command, *image], text=True, capture_output=True, timeout=30)
                self.assertEqual(run.returncode, 3 if errors else 0, run.stderr)
                try:
                    reports = json.loads(run.stdout)["consumers"]
                except json.JSONDecodeError as exc:
                    self.fail(f"invalid companion audit JSON: {exc}, stderr={run.stderr!r}")
                self.assertEqual(reports[0]["companion_errors"], errors)

    def test_workload_cli_preserves_stale_inputs_and_invalidates_old_pass(self):
        report = self.root / "report.json"
        log = self.root / "log.jsonl"
        self.receipt.write_text(json.dumps({**self.data, "source_commit": "obsolete"}))
        report.write_text('{"status":"pass"}')
        log.write_text('{"status":"pass"}\n')
        env = dict(os.environ, WS8_REPLACE_SO=str(self.library), WS8_LD_SO=str(self.loader),
                   WS8_REAL_WORKLOADS_OUT_DIR=str(self.root), WS8_REAL_WORKLOADS_REPORT=str(report),
                   WS8_REAL_WORKLOADS_LOG=str(log))
        command = ["bash", str(ROOT / "scripts/check_ws8_e2e_standalone_verification.sh"), "--real-workloads"]
        paths = (self.library, self.loader, self.receipt)
        before = [(digest(p), p.stat().st_mtime_ns) for p in paths]
        result = subprocess.run(command, env=env, text=True, capture_output=True, timeout=90, check=False)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("stale_source_commit", result.stderr)
        try:
            blocked = json.loads(report.read_text())
            logged = json.loads(log.read_text())
        except ValueError as exc:
            self.fail(f"invalid preflight output in {self.root}: {exc}")
        self.assertEqual(blocked["status"], "blocked")
        self.assertIn("stale_source_commit", blocked["reason"])
        self.assertEqual(blocked["total_workloads"], 0)
        self.assertEqual(logged, blocked)
        alias = self.root / "receipt-alias"
        alias.hardlink_to(self.receipt)
        env["WS8_REAL_WORKLOADS_LOG"] = str(alias)
        result = subprocess.run(command, env=env, text=True, capture_output=True, timeout=15, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("output aliases a build input", result.stderr)
        self.assertEqual(before, [(digest(p), p.stat().st_mtime_ns) for p in paths])


class DeployedSamples(unittest.TestCase):
    def setUp(self):
        from gentoo.log_parser import COUNTER_FIELDS

        self.root = Path(tempfile.mkdtemp(prefix="deployed-sample-"))
        self.log = self.root / "trial.jsonl"
        self.provider = self.root / "provider"
        self.provider.write_bytes(b"fixture")
        self.fields = dict(trial="trial", pid=42, cpu=1, operation="memcmp-heap", length=1, iterations=3)
        self.row = dict(self.fields, checksum=1, elapsed_ns=100, provider=str(self.provider), math=1)
        zeros = dict.fromkeys(COUNTER_FIELDS, 0)
        self.summary = dict(zeros, schema_version="1.0", event="exit_summary", pid=42, runtime_mode="hardened",
                            seq=1, counter_scope="image", counter_parent_pid=0, counter_baseline=zeros)

    def sample(self, row, mode="hardened"):
        return bench.short_sample(json.dumps(row), self.fields, provider=self.provider, mode=mode, log=self.log)

    def test_short_checksums_follow_each_c_loop_including_empty_inputs(self):
        # Three iterations compare left/right, right/left, then left/right.
        # Only memcmp counts positive results. strcmp counts correct signs.
        for length, compared, scanned in ((0, 0, 0), (7, 1, 21), (63, 1, 189)):
            answers = dict(strlen=scanned, strnlen=scanned, memcmp=compared,
                           strcmp=3, memcpy=3, memmove=3, memset=3)
            for name, result in answers.items():
                for kind in ("heap", "stack"):
                    op = f"{name}-{kind}"
                    self.fields.update(operation=op, length=length)
                    host = dict(self.row, **self.fields, math=0, checksum=result)
                    with self.subTest(op=op, length=length):
                        self.assertEqual(self.sample(host, mode=None)["checksum"], result)
                        with self.assertRaises(ValueError):
                            self.sample(dict(host, checksum=result + 1), mode=None)
        for unknown in ("memcmp", "memcpy-dst", "strlen-junk", "strncpy-heap"):
            self.fields.update(operation=unknown, length=0)
            with self.subTest(op=unknown), self.assertRaises(ValueError):
                self.sample(dict(self.row, **self.fields, math=0, checksum=0), mode=None)

    def test_codegen_pairs_cover_the_short_memory_and_string_cases(self):
        names = ("strlen", "strnlen", "strcmp", "memcmp", "memcpy", "memmove", "memset")
        expected = {f"{name}-{kind}" for name in names for kind in ("stack", "heap")}
        self.assertCountEqual(bench.SHORT_OPERATIONS, expected)
        cases = [(op, n) for op in bench.SHORT_OPERATIONS for n in bench.SHORT_LENGTHS]
        arms = ("strict", "hardened", "incumbent-strict", "incumbent-hardened", "glibc")
        samples = {(op, n, arm): [100, 100, 100] for op, n in cases for arm in arms}
        samples["memmove-heap", 63, "hardened"] = [103, 99, 103]
        samples["strnlen-stack", 0, "strict"] = [102, 102, 102]
        pairs = paired_latency(samples, cases, 3)
        self.assertEqual(len(pairs), 168)
        self.assertEqual([(p["operation"], p["mode"]) for p in pairs if not p["passed"]],
                         [("memmove-heap", "hardened")])
        samples.pop(("memcpy-stack", 31, "incumbent-strict"))
        with self.assertRaisesRegex(ValueError, "memcpy-stack/31/incumbent-strict"):
            paired_latency(samples, cases, 3)

    def test_codegen_buffers_reject_wrong_answers_even_when_all_calls_agree(self):
        # A broken implementation can return the same wrong answer during
        # warmup and timing, giving the expected checksum for all iterations.
        arms = ("strict", "incumbent-strict", "hardened", "incumbent-hardened", "glibc")
        for operation in ("wmemmove-heap", "stpcpy-stack"):
            self.fields.update(operation=operation)
            host = dict(self.row, **self.fields, math=0, checksum=3, values=list(range(130)))
            values = self.sample(host, mode=None)["values"]
            for bad in (None, values[:-1], [False, *values[1:]], [*values[:-1], 129.0]):
                with self.subTest(operation=operation, bad=bad), self.assertRaisesRegex(ValueError, "observations"):
                    self.sample(dict(host, values=bad), mode=None)
            with self.assertRaisesRegex(ValueError, "invalid measured result"):
                self.sample(dict(host, checksum=2), mode=None)
            observed = {arm: values.copy() for arm in arms}
            bench.compare_values(operation, 1, observed)
            for arm in arms:
                with self.assertRaisesRegex(ValueError, "incomplete"):
                    bench.compare_values(operation, 1, {k: v for k, v in observed.items() if k != arm})
            for index, section in ((0, "return"), (1, "return"), (2, "source"), (65, "source"),
                                   (66, "destination"), (129, "destination")):
                for arm in arms[:-1]:
                    damaged = values.copy()
                    damaged[index] ^= 0x100
                    with self.subTest(arm=arm, index=index), self.assertRaisesRegex(
                            ValueError, f"{arm}/{operation}/1 {section}"):
                        bench.compare_values(operation, 1, {**observed, arm: damaged})

    def test_codegen_scalars_check_entire_domain_and_partial_cycle(self):
        arms = ("strict", "incumbent-strict", "hardened", "incumbent-hardened", "glibc")
        # Two complete byte cycles and byte zero again, without the EOF slot.
        for operation, values, checksum, start in (
            ("__errno_location", [117, 239], 513, 0),
            ("__ctype_tolower_loc", [*range(128, 255), -1, *range(256)], 513, -128),
            ("btowc", [-1, *range(128), *([-1] * 128)], 2 * (8128 + 128 * 0xffffffff), -1),
            ("toupper", [-1, *range(1, 257)], 2 * 32896 + 1, -1),
        ):
            self.fields.update(operation=operation, iterations=513, length=0)
            host = dict(self.row, **self.fields, math=0, checksum=checksum, values=values)
            self.assertEqual(self.sample(host, mode=None)["values"], values)
            for change in (dict(values=values[1:]), dict(values=[False, *values[1:]]), dict(checksum=checksum + 1)):
                with self.subTest(operation=operation), self.assertRaises(ValueError):
                    self.sample(dict(host, **change), mode=None)
            observed = {arm: values.copy() for arm in arms}
            bench.compare_values(operation, 0, observed)
            observed["incumbent-strict"][0] ^= 1
            with self.assertRaisesRegex(ValueError, rf"incumbent-strict/{operation}/0 value\[{start}\]"):
                bench.compare_values(operation, 0, observed)
            self.fields["length"] = 1
            with self.assertRaisesRegex(ValueError, "scalar length"):
                self.sample(dict(host, length=1), mode=None)

    def test_explicit_reuse_requires_the_matching_remote_build(self):
        output = self.root / "output"
        result = subprocess.run(
            [sys.executable, "-B", ROOT / "scripts/check_membrane_access.py", self.provider,
             "--benchmark", "--output", output],
            env=dict(os.environ, FLC_FIXTURE_REUSE_DIR=str(self.root)), timeout=10,
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("missing or indirect fixture build", result.stderr)
        self.assertFalse((output / "caller").exists())

    def test_child_identity_and_runtime_must_agree(self):
        self.log.write_text(json.dumps(self.summary) + "\n")
        row = self.sample(self.row)
        self.assertEqual(row["runtime"]["pid"], 42)
        self.assertEqual(row["runtime"]["mode"], "hardened")
        self.assertEqual(row["runtime"]["log_sha256"], digest(self.log))
        for field in (dict(pid=44), dict(cpu=2), dict(cpu=True), dict(math=0), dict(math=True),
                      dict(trial="different"), dict(iterations=2), dict(length=True), dict(checksum=True),
                      dict(checksum=0), dict(operation="strlen-heap"), dict(provider=str(self.log)),
                      dict(elapsed_ns=0)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.sample(dict(self.row, **field))
        for key in ("pid", "math", "trial", "cpu"):
            with self.subTest(missing=key), self.assertRaises(ValueError):
                self.sample({k: v for k, v in self.row.items() if k != key})
        for change in (dict(pid=41), dict(runtime_mode="strict"), dict(denials=1)):
            self.log.write_text(json.dumps(dict(self.summary, **change)) + "\n")
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.sample(self.row)

    def test_host_has_no_candidate_log_and_zero_length_has_zero_checksum(self):
        self.fields["length"] = 0
        host = dict(self.row, length=0, math=0, checksum=0)
        self.assertNotIn("runtime", self.sample(host, mode=None))
        for change in (dict(math=1), dict(checksum=1)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.sample(dict(host, **change), mode=None)
        with self.assertRaises((ValueError, FileNotFoundError)):
            self.sample(dict(host, math=1))
        self.log.write_text(json.dumps(self.summary) + "\n")
        with self.assertRaises(ValueError):
            self.sample(host, mode=None)


class WorkerCaller(unittest.TestCase):
    @unittest.skipUnless(ws8_build.on_rch_worker(), "requires an enclosing RCH job")
    def test_smoke_benchmark_compiles_and_runs_in_enclosing_job(self):
        source = ROOT / "tests/integration/fixture_membrane_access.c"
        out = Path(tempfile.mkdtemp()).resolve()
        record = ws8_build.build_c_caller(source, out, "-std=c11", "-fno-builtin", log_name="compile.log")
        probe = out / "caller/probe"
        self.assertEqual(record["execution"], "enclosing_rch_job")
        self.assertNotIn("build_id", record)
        self.assertEqual(record["source_sha256"], digest(source))
        self.assertEqual(record["input_sha256"], {"caller.c": digest(out / "caller/caller.c")})
        self.assertEqual(record["executable_sha256"], digest(probe))
        self.assertEqual(record["log_sha256"], digest(out / "compile.log"))
        row = json.loads(subprocess.check_output(
            [probe, "host", "benchmark", "strlen-heap", "32", "1000"],
            env=ws8_build.probe_environment(), timeout=10))
        self.assertEqual(row["checksum"], 32000)
        self.assertGreater(row["elapsed_ns"], 0)
        self.assertEqual(Path(row["provider"]).name, "libc.so.6")


class StartupCommandCoverage(unittest.TestCase):
    def test_runner_plan_covers_all_required_cases_without_running_them(self):
        run_dir = "/remote build/@HOSTNAME@/isolated-run"
        plan = startup_workload.startup_plan(run_dir, "remote-worker")
        path = ROOT / "tests/conformance/replacement_levels.json"
        try:
            levels = json.loads(path.read_text())
        except json.JSONDecodeError as exc:
            self.fail(f"invalid replacement levels in {path}: {exc}")
        obligations = levels["levels"][1]["objective_gate"]["obligations"]
        scope = next(o["required_startup_cases"] for o in obligations
                     if o["id"] == "hardened_smoke_battery")
        for mode, other in [("strict", "hardened"), ("hardened", "strict")]:
            expected = set(scope["both"] + scope[mode])
            self.assertEqual(expected - plan[mode].keys(), set())
            self.assertFalse(plan[mode].keys() & set(scope[other]))
            self.assertNotIn("canary_case_intact", plan[mode])
            self.assertEqual(plan[mode]["getent_ahostsv4_hostname"]["argv"][-1], "remote-worker")
            self.assertIn("\nimport sys,", plan[mode]["python_thread_refcounts"]["argv"][2])
            self.assertEqual(plan[mode]["stress_link_5"], plan[mode]["integration_link_test"])
            self.assertEqual(plan[mode]["stress_sort_1"], {
                "argv": ["/usr/bin/env", "LC_ALL=C", "/bin/sort", run_dir + "/fixture.input.txt"],
                "executables": [{"index": 0}, {"index": 2}],
                "helpers": {"timeout": "", "env": ""},
            })
        for name in scope["both"]:
            self.assertEqual(plan["strict"][name], plan["hardened"][name], name)

    def test_plan_rejects_consistently_substituted_workloads_and_mixed_programs(self):
        plan = startup_workload.startup_plan("/remote/isolated-run", "other-host")
        commands = {
            "coreutils_echo": startup_workload.capture(["/bin/echo", "frankenlibc_smoke"]),
            "coreutils_cat_hosts": startup_workload.capture(["/bin/cat", "/etc/hosts"]),
            "stress_echo_4": startup_workload.capture(["/bin/echo", "iteration_4"]),
        }
        required = {mode: set(commands) for mode in plan}

        def conflicts():
            return list(startup_workload.startup_plan_conflicts(plan, commands, required))

        self.assertEqual(conflicts(), [])
        commands["stress_echo_4"]["executables"][0]["sha256"] = "0" * 64
        self.assertEqual(conflicts(), [
            f"smoke {mode}/stress_echo_4: startup executable '/bin/echo' differs from coreutils_echo"
            for mode in plan
        ])
        commands["stress_echo_4"] = startup_workload.capture(["/bin/echo", "iteration_40"])
        commands["coreutils_echo"], commands["coreutils_cat_hosts"] = (
            commands["coreutils_cat_hosts"], commands["coreutils_echo"])
        commands["hardened_uaf_heal"] = startup_workload.capture(["/bin/true"])
        required["hardened"].add("hardened_uaf_heal")
        self.assertEqual(conflicts(), [
            f"smoke {mode}/{name}: startup command differs from workload plan"
            for mode in plan for name in sorted(required[mode])
        ])

    def test_plan_rejects_missing_or_invalid_campaign_inputs(self):
        for run_dir, host in [(None, "node"), ("", "node"), ("run", None), ("run", ""),
                              ("run", "-v"), ("run", "bad host"), ("run", "a/b")]:
            with self.subTest(run_dir=run_dir, host=host), self.assertRaises(ValueError):
                startup_workload.startup_plan(run_dir, host)

    def test_equal_counts_and_distinct_labels_can_still_duplicate_a_command(self):
        cat = startup_workload.capture(["/bin/cat", "/etc/hosts"])
        commands = {"coreutils_cat_hosts": cat, "coreutils_echo": cat,
                    "hardened_uaf_heal": cat, "optional": cat}
        shared = {"coreutils_cat_hosts", "coreutils_echo"}
        self.assertEqual(list(startup_workload.startup_command_conflicts(commands, shared)), [
            "coreutils_cat_hosts and coreutils_echo use the same command",
        ])
        commands["coreutils_echo"] = startup_workload.capture(["/bin/echo", "frankenlibc_smoke"])
        self.assertEqual(list(startup_workload.startup_command_conflicts(commands, shared)), [])
        hardened = shared | {"hardened_uaf_heal"}
        self.assertEqual(list(startup_workload.startup_command_conflicts(commands, hardened)), [
            "coreutils_cat_hosts and hardened_uaf_heal use the same command",
        ])

    def test_only_declared_stress_repeats_may_share_commands(self):
        link = startup_workload.capture(["/bin/true"])
        sort = startup_workload.capture(["/usr/bin/env", "LC_ALL=C", "/bin/sort", "fixture"])
        python = startup_workload.capture([sys.executable, "-c", "print(sum(range(100)))"])
        commands = {"integration_link_test": link, "coreutils_sort_fixture": sort}
        for i in range(1, 6):
            commands[f"stress_link_{i}"] = link
            commands[f"stress_sort_{i}"] = sort
            commands[f"stress_python_{i}"] = python
            commands[f"stress_echo_{i}"] = startup_workload.capture(["/bin/echo", f"iteration_{i}"])
        self.assertEqual(list(startup_workload.startup_command_conflicts(commands, commands)), [])
        commands["stress_echo_2"] = commands["stress_echo_1"]
        commands["stress_link_5"] = sort
        commands["stress_python_4"] = dict(python, executables=[dict(index=0, sha256="0" * 64)])
        commands["stress_sort_3"] = dict(sort, helpers=dict(sort["helpers"], timeout="0" * 64))
        self.assertEqual(list(startup_workload.startup_command_conflicts(commands, commands)), [
            "stress_echo_1 and stress_echo_2 use the same command",
            "coreutils_sort_fixture and stress_link_5 use the same command",
            "stress_python_1 and stress_python_4 repeat a command with different executables",
            "coreutils_sort_fixture and stress_sort_3 repeat a command with different executables",
        ])


class StartupReplay(unittest.TestCase):
    def test_required_replay_covers_the_exact_per_mode_obligation_once(self):
        contract = ROOT / "tests/conformance/replacement_levels.json"
        try:
            levels = json.loads(contract.read_text())
        except json.JSONDecodeError as exc:
            self.fail(f"invalid replacement levels in {contract}: {exc}")
        scope, = (item["required_startup_cases"] for item in levels["levels"][1]["objective_gate"]["obligations"]
                  if item["id"] == "hardened_smoke_battery")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bin").mkdir()
            commands = startup_workload.replay_commands(root, "builder", ["--required"])
            self.assertCountEqual([(mode, label) for mode, label, _ in commands],
                                  [(mode, name) for mode in ("strict", "hardened")
                                   for name in scope["both"] + scope[mode]])
            for mode, label, argv in commands:
                self.assertNotIn("@RUN_DIR@", "".join(argv), (mode, label))
                self.assertNotIn("@HOSTNAME@", "".join(argv), (mode, label))
            invalid = root / "broken.json"
            for content in ("{", '{"levels":[]}', '{"levels":[{},{}]}'):
                invalid.write_text(content)
                with self.assertRaisesRegex(ValueError, "broken.json: invalid paired startup obligations"):
                    startup_workload.required_workloads(invalid, {"strict": {}, "hardened": {}})

    def test_select_only_named_paired_commands_from_current_suite(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bin").mkdir()
            (root / "command.shline").write_text("exit 123")
            names = ["coreutils_echo", "hardened_uaf_heal", "memchr_page_boundary"]
            rows = startup_workload.replay_commands(root, "builder", names)
            self.assertEqual([(m, n) for m, n, _ in rows],
                             [(m, n) for m in ("strict", "hardened") for n in names
                              if m == "hardened" or n != "hardened_uaf_heal"])
            self.assertEqual(rows[0][2], ["/bin/echo", "frankenlibc_smoke"])
            self.assertEqual(rows[-1][2], [str(root.resolve() / "bin/fixture_memchr_page_boundary")])
            for bad in ([], names * 2, ["unknown"], ["canary_case_intact"]):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    startup_workload.replay_commands(root, "builder", bad)
            quoted = root / "can't"
            (quoted / "bin").mkdir(parents=True)
            with self.assertRaisesRegex(ValueError, "fixture directory"):
                startup_workload.replay_commands(quoted, "builder", ["tar_xz_roundtrip"])

    def test_replay_never_builds_or_falls_back_to_an_ambient_library(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(PATH=os.defpath, FRANKENLIBC_SMOKE_OUT_ROOT=tmp)
            result = subprocess.run(
                ["bash", ROOT / "scripts/ld_preload_smoke.sh", "--replay-startup", tmp, "coreutils_echo"],
                env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 2)
            self.assertIn("requires an explicit library pin", result.stderr)
            result = subprocess.run(
                ["bash", ROOT / "scripts/ld_preload_smoke.sh", "--replay-startup", tmp, "--required"],
                env=dict(env, PERF_RATIO_MAX_PPM="2000001"), capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 2)
            self.assertIn("PERF_RATIO_MAX_PPM <= 2000000", result.stderr)
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_three_pairs_select_the_measured_median_or_the_failed_attempt(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            command = startup_workload.record(root / "startup.json", ["/bin/echo"])
            lib = "b" * 64
            row = dict(perf_required="1", status="fail", mode="strict", label="echo")
            lines = []
            for number, latency in enumerate((220, 100, 440), 1):
                prefix = "" if number == 1 else f"confirm-{number}."
                for name in ("stdout", "stderr", "baseline.stdout", "baseline.stderr"):
                    (root / f"{prefix}{name}.txt").write_bytes(b"binary\x00output")
                lines.append(f"{number}\t100\t{latency}\t{latency * 10000}\t0\t0\t1\t1\t"
                             f"run\tstrict\techo\t{lib}\t{command}\n")

            def read(index):
                return startup_workload.read_samples(root, dict(row, selected_sample=str(index)), "run", lib)[1]

            timing = root / "timing.tsv"
            timing.write_text("".join(lines))
            self.assertEqual(read(1)[0]["latency_ratio_ppm"], 2200000)
            report = dict(run_id="run", lib_sha256=lib)
            case = dict(mode="strict", case="echo", startup_samples=read(1), selected_sample=1,
                        startup_command=startup_workload.load_command(root / "startup.json"),
                        baseline_latency_ns=100, preload_latency_ns=220, latency_ratio_ppm=2200000,
                        latency_ratio_range_ppm=[1000000, 4400000])
            self.assertIsNone(startup_workload.startup_pair_error(case, report))
            for selection in (True, 2, None):
                with self.subTest(selection=selection):
                    self.assertIn("selected startup", startup_workload.startup_pair_error(
                        dict(case, selected_sample=selection), report))
            for channel in ("stdout", "stderr"):
                for arm in ("baseline", "preload"):
                    field = f"{arm}_{channel}_sha256"
                    for replacement in (None, "0" * 64):
                        samples = read(1)
                        if replacement is None:
                            del samples[1][field]
                        else:
                            samples[1][field] = replacement
                        with self.subTest(field=field, replacement=replacement):
                            self.assertEqual(startup_workload.startup_pair_error(
                                dict(case, startup_samples=samples), report), f"sample 2 {channel} digest mismatch")
            row["preload_latency_ns"] = "100"
            with self.assertRaisesRegex(ValueError, "selected sample contradicts preload_latency_ns"):
                read(1)
            del row["preload_latency_ns"]
            with self.assertRaisesRegex(ValueError, "selected sample"):
                read(2)
            timing.write_text("".join(lines).replace("2200000", "1200000"))
            with self.assertRaisesRegex(ValueError, "sample 1 latency ratio mismatch"):
                read(1)
            lines[2] = lines[2].replace("\t0\t0\t", "\t0\t23\t")
            timing.write_text("".join(lines))
            with self.assertRaisesRegex(ValueError, "selected sample"):
                read(1)
            self.assertEqual(read(3)[2]["preload_rc"], 23)
            lines[2] = "2" + lines[2][1:]
            timing.write_text("".join(lines))
            with self.assertRaisesRegex(ValueError, "invalid sample number"):
                read(3)

    def test_confirmation_streams_and_host_exit_are_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            command = startup_workload.record(root / "startup.json", ["/usr/bin/env"])
            lib = "a" * 64
            row = dict(perf_required="1", status="fail", mode="hardened", label="coreutils_env",
                       selected_sample="2")
            suffix = f"run\thardened\tcoreutils_env\t{lib}\t{command}\n"
            (root / "timing.tsv").write_text("1\t100\t100\t1000000\t0\t0\t1\t1\t" + suffix
                                             + "2\t500\t100\t200000\t124\t0\t0\t1\t" + suffix)
            for prefix in ("", "confirm-2."):
                for name in ("baseline.stderr", "stderr"):
                    (root / f"{prefix}{name}.txt").write_bytes(b"diagnostic\x00\xff\n")
                (root / f"{prefix}baseline.stdout.txt").write_bytes(b"A=1\n")
                (root / f"{prefix}stdout.txt").write_bytes(
                    (b"A=1\n" if not prefix else b"A=2\n") + b"FRANKENLIBC_MODE=hardened\nLD_PRELOAD=lib\n")

            def read():
                return startup_workload.read_samples(root, row, "run", lib, "lib")[1]

            first, last = read()
            self.assertEqual(first["baseline_stdout_sha256"], first["preload_stdout_sha256"])
            self.assertNotEqual(last["baseline_stdout_sha256"], last["preload_stdout_sha256"])
            self.assertEqual(last["baseline_rc"], 124)
            for injected in (b"", b"FRANKENLIBC_MODE=strict\nLD_PRELOAD=lib\n",
                             b"FRANKENLIBC_MODE=hardened\nLD_PRELOAD=other\n",
                             b"FRANKENLIBC_MODE=hardened\nLD_PRELOAD=lib\nLD_PRELOAD=lib\n"):
                (root / "stdout.txt").write_bytes(b"A=1\n" + injected)
                with self.subTest(injected=injected), self.assertRaisesRegex(ValueError, "library environment"):
                    read()
            (root / "stdout.txt").write_bytes(b"A=1\nFRANKENLIBC_MODE=hardened\nLD_PRELOAD=lib\n")
            (root / "baseline.stdout.txt").write_bytes(b"A=1\nLD_PRELOAD=lib\n")
            with self.assertRaisesRegex(ValueError, "library environment"):
                read()
            (root / "baseline.stdout.txt").write_bytes(b"A=1\n")
            row["selected_sample"] = "1"
            with self.assertRaisesRegex(ValueError, "selected sample"):
                read()
            row["selected_sample"] = "2"
            (root / "confirm-2.stderr.txt").write_bytes(b"diagnostic\x00\xfe\n")
            with self.assertRaisesRegex(ValueError, "sample 2 stderr"):
                read()
            (root / "confirm-2.stdout.txt").write_bytes(b"A=1\nFRANKENLIBC_MODE=hardened\nLD_PRELOAD=lib\n")
            with self.assertRaisesRegex(ValueError, "sample 2 stdout"):
                read()

    def test_compressor_replacement_behind_env_bash_and_tar_is_detected(self):
        label = "tar_xz_roundtrip"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            directory = root / label
            directory.mkdir()
            path = directory / "startup.json"
            plan = startup_workload.startup_plan(tmp, "host")
            argv = plan["strict"][label]["argv"]
            cli = [sys.executable, "-B", ROOT / "scripts/startup_workload.py"]
            for parent, target in ((root, "/bin/echo"), (directory, sys.executable)):
                (parent / "xz").symlink_to(target)
                (parent / "tar").symlink_to("/bin/echo")
            original = dict(PATH=f"{root}:{os.defpath}")
            changed = dict(PATH=f"{directory}:{os.defpath}")
            digest = subprocess.check_output(
                [*cli, "record", path, *argv], env=original, text=True, timeout=10).strip()
            verify = [*cli, "verify", path, digest]
            subprocess.run(verify, env=original, check=True, timeout=10)
            result = subprocess.run(verify, env=changed, capture_output=True, text=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("executable changed", result.stderr)
            command = startup_workload.load_command(path)
            self.assertEqual(set(command["helpers"]), {"timeout", "env", "tar", "xz"})
            self.assertEqual(startup_workload.workload_digest(command, label), digest)
            gzip = "tar_gzip_roundtrip"
            other = dict(command, argv=plan["strict"][gzip]["argv"], helpers={
                "tar": "0" * 64, "gzip": "1" * 64,
                "env": command["helpers"]["env"], "timeout": command["helpers"]["timeout"],
            })
            commands = {label: command, gzip: other}
            self.assertEqual(list(startup_workload.startup_plan_conflicts(plan, commands, {"strict": commands})), [
                f"smoke strict/{label}: startup executable 'tar' differs from {gzip}"])
            command["helpers"].pop("xz")
            with self.assertRaisesRegex(ValueError, "helper identity"):
                startup_workload.workload_digest(command, label)
            command["helpers"]["unknown"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "helper identity"):
                startup_workload.workload_digest(command, label)
            with self.assertRaisesRegex(ValueError, "helper inventory"):
                startup_workload.command_spec(argv, "unlisted_shell")

    def test_non_executable_plugin_bytes_are_part_of_the_workload(self):
        with tempfile.TemporaryDirectory() as tmp:
            plugin = Path(tmp) / "fixture.so"
            argv = ["/bin/echo", str(plugin)]
            with self.assertRaisesRegex(ValueError, "missing startup plugin"):
                startup_workload.capture(argv, "dlopen_ctor_threads")
            plugin.write_bytes(b"fixture")
            for label in ("dlopen_ctor_threads", "dlclose_tls_slot_free"):
                path = Path(tmp) / label / "startup.json"
                path.parent.mkdir()
                digest = startup_workload.record(path, argv)
                startup_workload.verify(path, digest)
                with plugin.open("ab") as stream:
                    stream.write(b"changed")
                with self.subTest(label=label), self.assertRaisesRegex(ValueError, "executable changed"):
                    startup_workload.verify(path, digest)


@unittest.skipUnless(shutil.which("qemu-x86_64") and os.uname().machine == "x86_64",
                     "requires qemu-x86_64 and native x86-64 programs")
class BaselineIsaPrograms(unittest.TestCase):
    qemu = shutil.which("qemu-x86_64")
    echo = ["/bin/echo", "baseline-isa"]

    def pair(self, library, expected=b"baseline-isa\n", trace=False):
        case = startup_workload.IsaCase("Nehalem", self.echo, expected, "strict")
        return startup_workload.isa_program_pair(self.qemu, case, library, 10, trace)

    def test_guest_output_and_provider(self):
        # A host/host control exercises the probe without qualifying a candidate.
        host = startup_workload.host_libc()
        for trace in (False, True):
            arms = self.pair(host, trace=trace)
            for arm in ("host", "preload"):
                self.assertEqual(arms[arm]["stdout_sha256"], hashlib.sha256(b"baseline-isa\n").hexdigest())
                if trace:
                    for symbol in ("malloc", "free"):
                        self.assertTrue(host.samefile(arms[arm]["bindings"][symbol]))

    def test_ignored_preload_and_wrong_provider(self):
        with self.assertRaisesRegex(ValueError, "preload exit=0 stderr=.*cannot be preloaded"):
            self.pair("/dev/null/missing.so")
        libm = next(line.split(maxsplit=5)[5] for line in Path("/proc/self/maps").read_text().splitlines()
                    if line.endswith("/libm.so.6"))
        with self.assertRaisesRegex(ValueError, "provider mismatch"):
            self.pair(libm, trace=True)

    def test_wrong_bytes_and_missing_executable(self):
        host = startup_workload.host_libc()
        with self.assertRaisesRegex(ValueError, "stdout"):
            self.pair(host, expected=b"wrong\n")
        # Both invocations succeed but only the guest candidate sees the mode.
        with self.assertRaisesRegex(ValueError, "stdout mismatch in guest comparison"):
            case = startup_workload.IsaCase("Nehalem", ["/usr/bin/env"], None, "strict")
            startup_workload.isa_program_pair(self.qemu, case, host, 10, False)
        with self.assertRaisesRegex(ValueError, "host exit="):
            case = startup_workload.IsaCase("Nehalem", ["/dev/null/missing"], None, "strict")
            startup_workload.isa_program_pair(self.qemu, case, host, 10, False)

    def test_reject_host_or_changed_library_and_bad_parameters(self):
        host = startup_workload.host_libc()
        for library, timeout, cpus, reason in (
            (host, 10, ["Nehalem"], "interposer"),
            (sys.executable, 10, ["Nehalem"], "interposer"),
            (host, 10, ["qemu64", "qemu64"], "CPU list"),
            (host, "nan", ["Nehalem"], "timeout"),
        ):
            with self.subTest(library=library, cpus=cpus, timeout=timeout), self.assertRaisesRegex(ValueError, reason):
                startup_workload.baseline_isa_programs(
                    ROOT, self.qemu, library, "0" * 64, timeout, *cpus)


if __name__ == "__main__":
    unittest.main()
