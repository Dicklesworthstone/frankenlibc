#!/usr/bin/env bash
# check_ws8_real_workloads_e2e.sh -- Real-world L2 standalone workload E2E gate
# (bd-reality-202609-lx578q.6.16 / .6.17)
#
# Packages fresh HEAD libfrankenlibc_replace.so + ld-frankenlibc.so into a .deb
# via scripts/check_distribution_packaging_contract.sh, extracts it into an
# isolated prefix, and executes real standalone workloads directly from that
# installed prefix in BOTH strict and hardened modes with ZERO host glibc,
# libgcc_s.so.1, or ld-linux mappings in /proc/self/maps:
#   1. fixture_malloc --ws8-case (4 cases in both modes, error handling in hardened)
#   2. Real SQLite3 (libsqlite3.so.0 -nostdlib -pie + unmodified /usr/bin/sqlite3,
#      byte-exact parity vs host /usr/bin/sqlite3)
#   3. Real POSIX CLI pipeline (unmodified /usr/bin/grep + -nostdlib -pie sort/wc
#      corpus, same-invocation incumbent timing, hardened ratio <= 2.5x)
#   4. Real C++20/dlopen runtime stress (unmodified libstdc++.so.6 fixture_cxx_runtime
#      + -nostdlib -pie DF_STATIC_TLS dlopen, dlmopen(LM_ID_NEWLM), AVX2 libmvec,
#      yescrypt, rseq sched_getcpu, pthread_cancel, fork()/waitpid(), 10k RSS bound)
#   5. Historical libm imports, binary128 arithmetic and comparisons, 128-bit divmod
#   6. Negative controls for host injection, stale builds, wrong libm and executable identity
#
# Emits structured JSONL to target/conformance/ws8_real_workloads_e2e.log.jsonl
# and summary JSON to target/conformance/ws8_real_workloads_e2e.report.json.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
# The worker stages the two binaries and their receipt together on --build.
REPLACE_SO="${WS8_REPLACE_SO:-${WS8_E2E_OUT_DIR:-${ROOT}/target/conformance/ws8_e2e}/release/libfrankenlibc_replace.so}"
LD_SO="${WS8_LD_SO:-$(dirname "${REPLACE_SO}")/ld-frankenlibc.so}"
OUT_DIR="${WS8_REAL_WORKLOADS_OUT_DIR:-${ROOT}/target/conformance/ws8_real_workloads}"
LOG_PATH="${WS8_REAL_WORKLOADS_LOG:-${ROOT}/target/conformance/ws8_real_workloads_e2e.log.jsonl}"
REPORT_PATH="${WS8_REAL_WORKLOADS_REPORT:-${ROOT}/target/conformance/ws8_real_workloads_e2e.report.json}"

mkdir -p "${OUT_DIR}" "$(dirname "${LOG_PATH}")" "$(dirname "${REPORT_PATH}")"

python3 -B - "${ROOT}" "${REPLACE_SO}" "${LD_SO}" "${OUT_DIR}" "${LOG_PATH}" "${REPORT_PATH}" <<'PY'
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import time
from typing import Any

ROOT = pathlib.Path(sys.argv[1]).resolve()
sys.path.insert(0, str(ROOT / "scripts"))
from ws8_build import (
    PACKAGED_SONAMES, corpus_summary, dependency_issues, evaluate_probe, installed_pair, mapping_issues, median_sample,
    probe_command, runtime_mappings, source_identity, valid_probe_elf, validate_outputs, verify_pair, wrong_libm_rejected,
)
REPLACE_SO = pathlib.Path(sys.argv[2]).resolve()
LD_SO = pathlib.Path(sys.argv[3]).resolve()
OUT_DIR = pathlib.Path(sys.argv[4]).resolve()
LOG_PATH = pathlib.Path(sys.argv[5]).resolve()
REPORT_PATH = pathlib.Path(sys.argv[6]).resolve()

BEAD_ID = "bd-reality-202609-lx578q.6.17"
TRACE_ID = f"ws8-real-{int(time.time())}-{os.getpid()}"


def sha256_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    env.pop("LD_PRELOAD", None)
    env.pop("LD_AUDIT", None)
    env.pop("LD_LIBRARY_PATH", None)
    env["TMPDIR"] = str(OUT_DIR)
    if extra:
        env.update(extra)
    return env


def run_cmd(
    argv: list[str],
    *,
    cwd: pathlib.Path | None = None,
    env: dict[str, str] | None = None,
    input_text: str | None = None,
    timeout: int = 60,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        argv,
        cwd=str(cwd or ROOT),
        env=env if env is not None else clean_env(),
        input=input_text,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "exit_code": proc.returncode,
        "executed": True,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "elapsed_ms": elapsed_ms,
    }


RECEIPT = pathlib.Path(str(REPLACE_SO) + ".ws8-build.json")


def incomplete_report(reason: str) -> None:
    row = {"schema_version": "ws8_real_workloads_e2e.v1", "trace_id": TRACE_ID,
           "bead_id": BEAD_ID, "status": "blocked", "reason": reason,
           "total_workloads": 0, "records": [], "receipt": str(RECEIPT)}
    REPORT_PATH.write_text(json.dumps(row) + "\n", encoding="utf-8")
    LOG_PATH.write_text(json.dumps(row) + "\n", encoding="utf-8")


def main() -> int:
    # Invalidate old results even if this invocation stops before the first case.
    incomplete_report("workloads_incomplete")
    if not REPLACE_SO.is_file() or not LD_SO.is_file():
        raise ValueError(f"missing standalone artifacts: replace={REPLACE_SO} ld={LD_SO}")

    identity = source_identity()
    source_commit = identity["source_commit"]
    replace_sha = sha256_file(REPLACE_SO)
    ld_sha = sha256_file(LD_SO)
    if not RECEIPT.is_file():
        raise ValueError("standalone build receipt: receipt_missing")
    receipt_sha = sha256_file(RECEIPT)
    fresh_ok, fresh_reason = verify_pair(REPLACE_SO, LD_SO, RECEIPT, identity)
    if not fresh_ok:
        raise ValueError(f"standalone build receipt: {fresh_reason}")

    # The workload runner has no build authority. Never touch the input files,
    # write build receipts, or refresh a standalone/soak report on their behalf.
    for label, path in (("replace_so", REPLACE_SO), ("ld_so", LD_SO)):
        dyn = run_cmd(["readelf", "-h", "-d", "--wide", str(path)], env=clean_env({"LC_ALL": "C"}))
        if (dyn["exit_code"] != 0 or "ELF Header:" not in dyn["stdout"]
                or not re.search(r"Machine:\s+Advanced Micro Devices X86-64\s*$", dyn["stdout"], re.M)
                or not re.search(r"Type:\s+DYN\b", dyn["stdout"])
                or "Dynamic section at offset" not in dyn["stdout"]):
            raise ValueError(f"{label} failed x86-64 ELF inspection")
        if "(NEEDED)" in dyn["stdout"]:
            raise ValueError(f"{label} has DT_NEEDED")
        und = run_cmd(["nm", "-D", "--undefined-only", str(path)])
        if und["exit_code"] != 0:
            raise ValueError(f"{label} failed undefined symbol inspection")
        if "GLIBC" in und["stdout"] or "posix_spawn_file_actions_addchdir" in und["stdout"]:
            raise ValueError(f"{label} has forbidden UND:\n{und['stdout']}")

    # Do not let test-only Git and timestamp overrides qualify a real package.
    freshness_env = clean_env()
    for key in list(freshness_env):
        if key.startswith("WS8_SOAK_FRESHNESS_") or key == "SOAK_FRESHNESS_GIT_HEAD":
            freshness_env.pop(key)
    fresh_preflight = run_cmd(
        ["bash", str(ROOT / "scripts/check_soak_artifact_freshness.sh")],
        env={**freshness_env, "WS8_SOAK_FRESHNESS_ARTIFACT": str(REPLACE_SO),
             "WS8_SOAK_FRESHNESS_REPORT": str(RECEIPT)},
    )
    if fresh_preflight["exit_code"] != 0:
        raise ValueError(f"soak artifact freshness preflight failed:\n{fresh_preflight['stdout']}\n{fresh_preflight['stderr']}")

    preflight = json.loads(fresh_preflight["stdout"])
    if (preflight["status"] != "pass" or preflight["source_commit"] != source_commit
            or preflight["artifact"]["sha256"] != replace_sha or preflight["soak_ready"] is not True
            or sha256_file(RECEIPT) != receipt_sha):
        raise ValueError("inconsistent standalone freshness result")

    run_dir = OUT_DIR / f"run-{source_commit[:12]}-{os.getpid()}-{int(time.time())}"
    run_dir.mkdir(parents=True, exist_ok=False)
    os.environ["TMPDIR"] = str(run_dir)

    # 1. Package libfrankenlibc_replace.so + ld-frankenlibc.so into a .deb and extract
    pkg_dir = run_dir / "pkg_gate"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    pkg_report_path = pkg_dir / "distribution_packaging_contract.report.json"
    pkg_log_path = pkg_dir / "distribution_packaging_contract.log.jsonl"
    pkg_run = run_cmd(
        ["bash", str(ROOT / "scripts/check_distribution_packaging_contract.sh")],
        env=clean_env(
            {
                "FRANKENLIBC_DISTRIBUTION_SOURCE_LIB": str(REPLACE_SO),
                "FRANKENLIBC_DISTRIBUTION_LOADER": str(LD_SO),
                "FRANKENLIBC_DISTRIBUTION_PACKAGE_OUT_DIR": str(pkg_dir),
                "FRANKENLIBC_DISTRIBUTION_PACKAGE_REPORT": str(pkg_report_path),
                "FRANKENLIBC_DISTRIBUTION_PACKAGE_LOG": str(pkg_log_path),
            }
        ),
        timeout=120,
    )
    if pkg_run["exit_code"] != 0:
        print(f"FAIL: .deb packaging contract failed:\n{pkg_run['stdout']}\n{pkg_run['stderr']}", file=sys.stderr)
        return 1
    pkg_report = json.loads(pkg_report_path.read_text(encoding="utf-8"))
    deb_path = (ROOT / pkg_report["package"]["path"]).resolve()
    deb_sha = sha256_file(deb_path)

    extracted = run_dir / "extracted_deb"
    extracted.mkdir(parents=True, exist_ok=True)
    ext_run = run_cmd(["dpkg-deb", "--extract", str(deb_path), str(extracted)])
    if ext_run["exit_code"] != 0:
        print(f"FAIL: dpkg-deb --extract failed: {ext_run['stderr']}", file=sys.stderr)
        return 1

    inst_dir = extracted / "usr/lib/frankenlibc"
    # Verify packaged SONAME symlinks live directly in the extracted .deb prefix
    inst_libc, inst_ld = installed_pair(extracted, replace_sha, ld_sha)

    # Third-party non-libc app libraries (libsqlite3, libpcre2, libstdc++, libz, libreadline, libtinfo)
    app_lib = run_dir / "app_lib"
    app_lib.mkdir(parents=True, exist_ok=True)
    skip_libc = set(PACKAGED_SONAMES)
    for probe_bin in ("/usr/bin/sqlite3", "/usr/bin/grep"):
        if os.path.exists(probe_bin):
            ldd_out = run_cmd(["ldd", probe_bin])["stdout"]
            for line in ldd_out.splitlines():
                if "=> /" in line:
                    p = pathlib.Path(line.split("=>", 1)[1].strip().split()[0])
                    if p.name not in skip_libc and not p.name.startswith("ld-linux"):
                        shutil.copy2(p, app_lib / p.name)
    for extra_lib in (
        "/usr/lib/x86_64-linux-gnu/libstdc++.so.6",
        "/usr/lib/x86_64-linux-gnu/libsqlite3.so.0",
        "/usr/lib/x86_64-linux-gnu/libpcre2-8.so.0",
    ):
        ep = pathlib.Path(extra_lib)
        if ep.is_file() and not (app_lib / ep.name).exists():
            shutil.copy2(ep, app_lib / ep.name)
    # Library search path resolves libc/libm/libpthread/libgcc_s directly from the extracted .deb prefix first
    iso_lib_path = f"{inst_dir}:{app_lib}"
    iso_lib = app_lib

    crt_obj = run_dir / "crt1.o"
    crt_build = run_cmd(["cc", "-fPIE", "-c", str(ROOT / "tools/crt/start.S"), "-o", str(crt_obj)])
    if crt_build["exit_code"] != 0:
        print(f"FAIL: start.S compile failed: {crt_build['stderr']}", file=sys.stderr)
        return 1

    records: list[dict[str, Any]] = []
    failures: list[str] = []

    def record(
        workload: str,
        mode: str,
        *,
        host_mappings_count: int,
        glibc_ms: float | None,
        standalone_ms: float | None,
        status: str,
        detail: dict[str, Any] | None = None,
    ) -> None:
        ratio = None
        if glibc_ms is not None and standalone_ms is not None and glibc_ms > 0:
            ratio = round(standalone_ms / glibc_ms, 3)
        row: dict[str, Any] = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "trace_id": TRACE_ID,
            "bead_id": BEAD_ID,
            "source_commit": source_commit,
            "replace_so_sha256": replace_sha,
            "ld_so_sha256": ld_sha,
            "deb_sha256": deb_sha,
            "workload": workload,
            "mode": mode,
            "host_mappings_count": host_mappings_count,
            "glibc_ms": round(glibc_ms, 3) if glibc_ms is not None else None,
            "standalone_ms": round(standalone_ms, 3) if standalone_ms is not None else None,
            "ratio": ratio,
            "status": status,
        }
        if detail:
            row["detail"] = detail
        records.append(row)
        if status != "pass":
            failures.append(f"{workload}:{mode}")

    # =========================================================================
    # Workload 1: fixture_malloc --ws8-case from installed .deb prefix
    # =========================================================================
    ws8_probe = run_dir / "ws8_fixture_malloc_probe"
    link_probe = run_cmd(probe_command(ws8_probe, inst_libc, inst_ld), timeout=120)
    if link_probe["exit_code"] != 0 or not valid_probe_elf(ws8_probe, "x86_64", inst_ld):
        raise ValueError(f"failed to link or verify installed malloc probe: {link_probe['stderr']}")
    for case in ("string_pipeline", "memory_lifecycle", "format_stdio", "edge_boundary", "error_handling"):
        modes = ("hardened",) if case == "error_handling" else ("strict", "hardened")
        for fl_mode in modes:
            res = run_cmd(
                [str(ws8_probe), "--ws8-case", case, str(inst_libc)],
                env=clean_env({"FRANKENLIBC_MODE": fl_mode}),
            )
            checked = evaluate_probe(res, case, fl_mode, inst_libc, inst_ld)
            ok = checked["status"] == "pass"
            host_cnt = len(checked.get("host_mappings", [])) if checked.get("supported_abi_execution") else -1
            record(
                f"fixture_malloc_ws8:{case}",
                fl_mode,
                host_mappings_count=host_cnt,
                glibc_ms=None,
                standalone_ms=res["elapsed_ms"],
                status="pass" if ok else "fail",
                detail={"exit_code": res["exit_code"], "stderr": res["stderr"][:300],
                        "reason": checked.get("reason"), "detail": checked.get("detail"), "observed": checked.get("observed")},
            )

    # =========================================================================
    # Workload 1b: Real /bin/dash arithmetic (42) + executable maps + GNU utilities
    # (kept strictly separate from system uutils multicall binaries)
    # =========================================================================
    if os.path.exists("/bin/dash"):
        for fl_mode in ("strict", "hardened"):
            dash_self_maps = run_dir / f"dash_self_{fl_mode}.maps"
            dash_self = run_cmd(
                [
                    str(inst_ld),
                    "--library-path",
                    iso_lib_path,
                    "/bin/dash",
                    "-c",
                    "while IFS= read -r l; do printf '%s\\n' \"$l\"; done < /proc/self/maps > \"$1\" && echo $((6 * 7))",
                    "dash", str(dash_self_maps),
                ],
                env=clean_env({"FRANKENLIBC_MODE": fl_mode, "LC_ALL": "C"}),
            )
            host_hits = (
                mapping_issues(dash_self_maps.read_text(encoding="utf-8"), inst_dir)
                if dash_self_maps.is_file()
                else ["maps_missing"]
            )
            dash_ok = (
                dash_self["exit_code"] == 0
                and dash_self["stdout"].strip() == "42"
                and not host_hits
            )
            record(
                "dash_arithmetic_42_and_maps",
                fl_mode,
                host_mappings_count=len(host_hits),
                glibc_ms=None,
                standalone_ms=dash_self["elapsed_ms"],
                status="pass" if dash_ok else "fail",
                detail={"stdout": dash_self["stdout"].strip(), "host_hits": host_hits},
            )

    gnu_utils = [
        ("gnuecho", ["/usr/bin/gnuecho", "franken-gnu-ok"], "franken-gnu-ok\n"),
        ("gnucat", ["/usr/bin/gnucat", "/dev/null"], ""),
        ("gnuhead", ["/usr/bin/gnuhead", "-n", "1", "/etc/hostname"], None),
        ("gnuwc", ["/usr/bin/gnuwc", "-l", "/etc/hostname"], None),
        ("gnusort", ["/usr/bin/gnusort"], "a\nb\nc\n"),
    ]
    for util_name, argv, expected in gnu_utils:
        if not os.path.exists(argv[0]):
            continue
        stdin_val = "c\na\nb\n" if util_name == "gnusort" else None
        host_ref = run_cmd(argv, input_text=stdin_val, env=clean_env({"LC_ALL": "C"}))
        want = expected if expected is not None else host_ref["stdout"]
        for fl_mode in ("strict", "hardened"):
            st_u = run_cmd(
                [str(inst_ld), "--library-path", iso_lib_path, *argv],
                input_text=stdin_val,
                env=clean_env({"FRANKENLIBC_MODE": fl_mode, "LC_ALL": "C"}),
            )
            u_list = run_cmd([str(inst_ld), "--library-path", iso_lib_path, "--list", argv[0]])
            u_host_hits = dependency_issues(u_list, inst_dir, app_lib)
            u_ok = (host_ref["exit_code"] == st_u["exit_code"] == 0
                    and host_ref["stdout"] == st_u["stdout"] == want and not u_host_hits)
            record(
                f"gnu_coreutils_{util_name}",
                fl_mode,
                host_mappings_count=len(u_host_hits),
                glibc_ms=host_ref["elapsed_ms"],
                standalone_ms=st_u["elapsed_ms"],
                status="pass" if u_ok else "fail",
                detail={"parity": st_u["stdout"] == want, "host_hits": u_host_hits},
            )

    # =========================================================================
    # Workload 2: Real SQLite3 (-nostdlib -pie libsqlite3.so.0 + /usr/bin/sqlite3)
    # Includes: t(x) 3,2,1 + sqrt(16) + integrity_check, 500-row GROUP BY, AND persisted DB reload!
    # =========================================================================
    sql_math_script = (
        "CREATE TABLE t(x INTEGER);"
        "BEGIN;"
        "INSERT INTO t VALUES (3),(2),(1);"
        "COMMIT;"
        "SELECT count(x), sum(x), min(x), max(x), sqrt(16) FROM t;"
        "PRAGMA integrity_check;"
    )
    expected_math_out = "3|6|1|3|4.0\nok\n"
    sql_script = (
        "CREATE TABLE items(id INTEGER PRIMARY KEY, cat TEXT, val INTEGER);"
        "BEGIN;"
        + "".join(
            f"INSERT INTO items(cat, val) VALUES ('cat_{i % 7}', {(i * 37) % 1000});"
            for i in range(1, 501)
        )
        + "COMMIT;"
        "CREATE INDEX idx_cat ON items(cat);"
        "SELECT cat, COUNT(*), SUM(val), MIN(val), MAX(val) FROM items GROUP BY cat ORDER BY cat;"
    )
    host_sqlite = run_cmd(["/usr/bin/sqlite3", ":memory:", sql_script])
    expected_sql_out = host_sqlite["stdout"]
    if host_sqlite["exit_code"] != 0 or len(expected_sql_out.splitlines()) != 7:
        raise ValueError(f"invalid SQLite reference run: {host_sqlite['stderr']}")

    sqlite_c = run_dir / "standalone_sqlite.c"
    sqlite_c.write_text(
        r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct sqlite3 sqlite3;
typedef int (*sqlite3_callback)(void*, int, char**, char**);
extern int sqlite3_open(const char *filename, sqlite3 **ppDb);
extern int sqlite3_exec(sqlite3*, const char *sql, sqlite3_callback, void*, char **errmsg);
extern void sqlite3_free(void*);
extern int sqlite3_close(sqlite3*);
static int cb(void *ud, int argc, char **argv, char **cols) {
    (void)ud; (void)cols;
    for (int i = 0; i < argc; i++) printf("%s%s", i ? "|" : "", argv[i] ? argv[i] : "");
    printf("\n");
    return 0;
}
int main(int argc, char **argv) {
    if (argc < 3) return 2;
    sqlite3 *db = NULL;
    char *err = NULL;
    if (sqlite3_open(":memory:", &db) != 0) return 10;
    if (sqlite3_exec(db, argv[1], cb, NULL, &err) != 0) {
        fprintf(stderr, "sqlite err: %s\n", err ? err : "?");
        sqlite3_free(err);
        return 11;
    }
    if (sqlite3_close(db) != 0) return 12;
    FILE *m = fopen("/proc/self/maps", "r");
    FILE *out = fopen(argv[2], "w");
    if (!m || !out) return 12;
    char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), m)) > 0) {
        if (fwrite(buf, 1, n, out) != n) return 13;
    }
    if (ferror(m) || !feof(m) || fclose(m) || fclose(out)) return 14;
    return 0;
}
""",
        encoding="utf-8",
    )
    sqlite_bin = run_dir / "standalone_sqlite"
    cc_sql = run_cmd(
        [
            "cc",
            "-fPIE",
            str(crt_obj),
            str(sqlite_c),
            "-O2",
            "-nostdlib",
            "-pie",
            "-Wl,-e,_start,-z,now,--no-as-needed,--no-allow-shlib-undefined,--disable-new-dtags",
            f"-Wl,--dynamic-linker={inst_ld}",
            f"-L{inst_dir}",
            f"-L{app_lib}",
            f"-Wl,-rpath,{iso_lib_path}",
            "-l:libsqlite3.so.0",
            "-l:libc.so.6",
            "-o",
            str(sqlite_bin),
        ]
    )
    if cc_sql["exit_code"] != 0 or not valid_probe_elf(
            sqlite_bin, "x86_64", inst_ld, dependencies=("libsqlite3.so.0", "libc.so.6"), library_dirs=(inst_dir, app_lib)):
        raise ValueError(f"failed to link or verify standalone SQLite PIE: {cc_sql['stderr']}")
    for fl_mode in ("strict", "hardened"):
        maps_file = run_dir / f"sqlite_{fl_mode}.maps"
        res = run_cmd(
            [str(sqlite_bin), sql_script, str(maps_file)],
            env=clean_env({"FRANKENLIBC_MODE": fl_mode}),
        )
        host_hits = mapping_issues(maps_file.read_text(encoding="utf-8") if maps_file.is_file() else "",
                                   inst_dir, additional=(app_lib / "libsqlite3.so.0",))
        parity = res["exit_code"] == 0 and res["stdout"] == expected_sql_out and len(expected_sql_out.splitlines()) == 7
        record(
            "sqlite3_nostdlib_libsqlite3",
            fl_mode,
            host_mappings_count=len(host_hits),
            glibc_ms=host_sqlite["elapsed_ms"],
            standalone_ms=res["elapsed_ms"],
            status="pass" if (parity and not host_hits) else "fail",
            detail={"rows": len(res["stdout"].splitlines()), "parity": parity, "host_hits": host_hits},
        )
        cli_res = run_cmd(
            [str(inst_ld), "--library-path", iso_lib_path, "/usr/bin/sqlite3", ":memory:", sql_script],
            env=clean_env({"FRANKENLIBC_MODE": fl_mode}),
        )
        cli_list = run_cmd([str(inst_ld), "--library-path", iso_lib_path, "--list", "/usr/bin/sqlite3"])
        cli_host_hits = dependency_issues(cli_list, inst_dir, app_lib)
        cli_ok = cli_res["exit_code"] == 0 and cli_res["stdout"] == expected_sql_out and not cli_host_hits
        record(
            "sqlite3_unmodified_cli",
            fl_mode,
            host_mappings_count=len(cli_host_hits),
            glibc_ms=host_sqlite["elapsed_ms"],
            standalone_ms=cli_res["elapsed_ms"],
            status="pass" if cli_ok else "fail",
            detail={"parity": cli_res["stdout"] == expected_sql_out, "cli_host_hits": cli_host_hits},
        )
        # In-memory t(x) 3,2,1 + sqrt(16) + integrity_check AND persisted DB reload in separate process
        cli_math = run_cmd(
            [str(inst_ld), "--library-path", iso_lib_path, "/usr/bin/sqlite3", ":memory:", sql_math_script],
            env=clean_env({"FRANKENLIBC_MODE": fl_mode, "LC_ALL": "C"}),
        )
        persist_db = run_dir / f"persist_{fl_mode}.db"
        cli_persist_w = run_cmd(
            [str(inst_ld), "--library-path", iso_lib_path, "/usr/bin/sqlite3", str(persist_db), sql_math_script],
            env=clean_env({"FRANKENLIBC_MODE": fl_mode, "LC_ALL": "C"}),
        )
        cli_persist_r = run_cmd(
            [
                str(inst_ld),
                "--library-path",
                iso_lib_path,
                "/usr/bin/sqlite3",
                str(persist_db),
                "SELECT count(x), sum(x), min(x), max(x), sqrt(16) FROM t; PRAGMA integrity_check;",
            ],
            env=clean_env({"FRANKENLIBC_MODE": fl_mode, "LC_ALL": "C"}),
        )
        math_persist_ok = (
            cli_math["exit_code"] == 0
            and cli_math["stdout"] == expected_math_out
            and cli_persist_w["exit_code"] == 0
            and cli_persist_w["stdout"] == expected_math_out
            and cli_persist_r["exit_code"] == 0
            and cli_persist_r["stdout"] == expected_math_out
            and not cli_host_hits
        )
        record(
            "sqlite3_sqrt_integrity_and_persisted_reload",
            fl_mode,
            host_mappings_count=len(cli_host_hits),
            glibc_ms=None,
            standalone_ms=cli_math["elapsed_ms"] + cli_persist_w["elapsed_ms"] + cli_persist_r["elapsed_ms"],
            status="pass" if math_persist_ok else "fail",
            detail={
                "mem_out": cli_math["stdout"],
                "persist_write_out": cli_persist_w["stdout"],
                "persist_reload_out": cli_persist_r["stdout"],
                "expected": expected_math_out,
            },
        )

    # =========================================================================
    # Workload 3: Real POSIX CLI pipeline (same-invocation incumbent vs standalone)
    # =========================================================================
    corpus_file = run_dir / "cli_corpus.txt"
    corpus_chunk = "".join(
        f"rec_{i:06d} cat_{(i * 13) % 97:02d} {'MATCH_TARGET' if (i % 100 == 0) else 'noise_value'} payload_{(i * 29) % 997}\n"
        for i in range(10000)
    )
    repetitions = 50
    corpus_file.write_text(corpus_chunk * repetitions, encoding="utf-8")
    expected_cli = corpus_summary(corpus_chunk, repetitions)

    # 3a. -nostdlib -pie streaming POSIX wc+grep+sort pipeline binary (compiled both for host glibc and standalone)
    cli_c = run_dir / "posix_cli_pipeline.c"
    cli_c.write_text(
        r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static const char *g_slab = NULL;
typedef struct { size_t off; size_t len; } LineRef;
static int cmp_ref(const void *a, const void *b) {
    const LineRef *la = (const LineRef *)a;
    const LineRef *lb = (const LineRef *)b;
    size_t m = la->len < lb->len ? la->len : lb->len;
    int c = memcmp(g_slab + la->off, g_slab + lb->off, m);
    if (c != 0) return c;
    return (la->len > lb->len) - (la->len < lb->len);
}
int main(int argc, char **argv) {
    if (argc < 3) return 2;
    FILE *f = fopen(argv[1], "r");
    if (!f) return 3;
    char iobuf[65536];
    setvbuf(f, iobuf, _IOFBF, sizeof(iobuf));
    size_t slab_cap = 512 * 1024, slab_len = 0;
    char *slab = (char *)malloc(slab_cap);
    size_t cap = 8192, n = 0, total_lines = 0, total_words = 0, total_bytes = 0;
    LineRef *lines = (LineRef *)malloc(cap * sizeof(LineRef));
    if (!slab || !lines) return 4;
    char chunk[65536];
    char linebuf[512];
    size_t lpos = 0;
    size_t got;
    int in_w = 0;
    while ((got = fread(chunk, 1, sizeof(chunk), f)) > 0) {
        total_bytes += got;
        for (size_t i = 0; i < got; i++) {
            char ch = chunk[i];
            if (ch == ' ' || ch == '\n' || ch == '\t') in_w = 0;
            else if (!in_w) { in_w = 1; total_words++; }
            if (lpos + 1 >= sizeof(linebuf)) return 7;
            linebuf[lpos++] = ch;
            if (ch == '\n') {
                total_lines++;
                linebuf[lpos] = '\0';
                if (lpos >= 12 && strstr(linebuf, "MATCH_TARGET") != NULL) {
                    if (slab_len + lpos > slab_cap) {
                        slab_cap *= 2;
                        slab = (char *)realloc(slab, slab_cap);
                        if (!slab) return 5;
                    }
                    if (n == cap) {
                        cap *= 2;
                        lines = (LineRef *)realloc(lines, cap * sizeof(LineRef));
                        if (!lines) return 6;
                    }
                    memcpy(slab + slab_len, linebuf, lpos);
                    lines[n].off = slab_len;
                    lines[n].len = lpos;
                    slab_len += lpos;
                    n++;
                }
                lpos = 0;
            }
        }
    }
    if (ferror(f) || lpos != 0) return 8;
    fclose(f);
    g_slab = slab;
    qsort(lines, n, sizeof(LineRef), cmp_ref);
    unsigned long h = 14695981039346656037ULL;
    for (size_t i = 0; i < n; i++) {
        const unsigned char *s = (const unsigned char *)(slab + lines[i].off);
        for (size_t j = 0; j < lines[i].len; j++) {
            h ^= s[j];
            h *= 1099511628211ULL;
        }
    }
    free(lines);
    free(slab);
    printf("total_lines=%zu total_words=%zu total_bytes=%zu matched=%zu fnv=%016lx\n",
           total_lines, total_words, total_bytes, n, h);
    if (strcmp(argv[2], "-") != 0) {
        FILE *m = fopen("/proc/self/maps", "r");
        FILE *out = fopen(argv[2], "w");
        if (!m || !out) return 9;
        char mb[4096];
        size_t k;
        while ((k = fread(mb, 1, sizeof(mb), m)) > 0) {
            if (fwrite(mb, 1, k, out) != k) return 10;
        }
        if (ferror(m) || fclose(m) || fclose(out)) return 11;
    }
    return 0;
}
""",
        encoding="utf-8",
    )
    cli_glibc = run_dir / "posix_cli_glibc"
    cli_standalone = run_dir / "posix_cli_standalone"
    cli_reference = run_cmd(["cc", "-O2", str(cli_c), "-o", str(cli_glibc)])
    if cli_reference["exit_code"] != 0:
        raise ValueError(f"failed to build CLI reference: {cli_reference['stderr']}")
    cli_build = run_cmd(
        [
            "python3",
            str(ROOT / "scripts/link_standalone.py"),
            "--interpreter",
            str(inst_ld),
            "--libc",
            str(inst_libc),
            "-o",
            str(cli_standalone),
            "--",
            str(cli_c),
            "-O2",
        ]
    )
    if cli_build["exit_code"] != 0 or not valid_probe_elf(cli_standalone, "x86_64", inst_ld):
        raise ValueError(f"failed to link or verify standalone CLI PIE: {cli_build['stderr']}")

    # Warmup + median of 3 runs for stable same-invocation ratio
    def bench_median(cmd: list[str], env: dict[str, str]) -> tuple[dict[str, Any], float]:
        warmup = run_cmd(cmd, env=env)
        samples = [run_cmd(cmd, env=env) for _ in range(3)]
        if warmup["exit_code"] != 0 or warmup["stdout"] != samples[0]["stdout"]:
            raise ValueError(f"failed or divergent benchmark warmup for {cmd[0]}")
        return median_sample(samples)

    glibc_cli_res, glibc_cli_ms = bench_median([str(cli_glibc), str(corpus_file), "-"], clean_env())
    if glibc_cli_res["stdout"] != expected_cli:
        raise ValueError(f"POSIX CLI reference mismatch: expected {expected_cli!r}, got {glibc_cli_res['stdout']!r}")
    for fl_mode in ("strict", "hardened"):
        maps_file = run_dir / f"cli_{fl_mode}.maps"
        st_res, st_ms = bench_median(
            [str(cli_standalone), str(corpus_file), "-"],
            clean_env({"FRANKENLIBC_MODE": fl_mode}),
        )
        mapped = run_cmd(
            [str(cli_standalone), str(corpus_file), str(maps_file)],
            env=clean_env({"FRANKENLIBC_MODE": fl_mode}),
        )
        host_hits = mapping_issues(maps_file.read_text(encoding="utf-8"), inst_dir) if maps_file.is_file() else ["maps_missing"]
        parity = mapped["exit_code"] == 0 and mapped["stdout"] == st_res["stdout"] == glibc_cli_res["stdout"]
        ratio = st_ms / max(glibc_cli_ms, 0.001)
        bound_ok = (ratio <= 2.5) if fl_mode == "hardened" else True
        record(
            "posix_cli_pipeline_nostdlib",
            fl_mode,
            host_mappings_count=len(host_hits),
            glibc_ms=glibc_cli_ms,
            standalone_ms=st_ms,
            status="pass" if (parity and not host_hits and bound_ok) else "fail",
            detail={"parity": parity, "stdout": st_res["stdout"].strip(), "ratio_bound_2_5x": bound_ok, "host_hits": host_hits},
        )

    # 3b. Unmodified /usr/bin/gnuwc + /usr/bin/grep on the 21 MB corpus under installed ld-frankenlibc.so
    glibc_wc_res, glibc_wc_ms = bench_median(["/usr/bin/gnuwc", "-lwc", str(corpus_file)], clean_env({"LC_ALL": "C"}))
    for fl_mode in ("strict", "hardened"):
        st_wc, st_wc_ms = bench_median(
            [str(inst_ld), "--library-path", iso_lib_path, "/usr/bin/gnuwc", "-lwc", str(corpus_file)],
            clean_env({"FRANKENLIBC_MODE": fl_mode, "LC_ALL": "C"}),
        )
        wc_list = run_cmd([str(inst_ld), "--library-path", iso_lib_path, "--list", "/usr/bin/gnuwc"])
        wc_host_hits = dependency_issues(wc_list, inst_dir, app_lib)
        parity = st_wc["exit_code"] == 0 and st_wc["stdout"] == glibc_wc_res["stdout"]
        ratio = st_wc_ms / max(glibc_wc_ms, 0.001)
        bound_ok = (ratio <= 2.5) if fl_mode == "hardened" else True
        record(
            "posix_cli_unmodified_gnuwc_21mb",
            fl_mode,
            host_mappings_count=len(wc_host_hits),
            glibc_ms=glibc_wc_ms,
            standalone_ms=st_wc_ms,
            status="pass" if (parity and not wc_host_hits and bound_ok) else "fail",
            detail={"parity": parity, "stdout": st_wc["stdout"].strip(), "ratio_bound_2_5x": bound_ok},
        )

    grep_corpus_file = run_dir / "grep_corpus.txt"
    grep_corpus_file.write_text(corpus_chunk * 3, encoding="utf-8")
    glibc_grep_res, glibc_grep_ms = bench_median(["/usr/bin/grep", "-c", "MATCH_TARGET", str(grep_corpus_file)], clean_env({"LC_ALL": "C"}))
    for fl_mode in ("strict", "hardened"):
        st_grep, st_grep_ms = bench_median(
            [str(inst_ld), "--library-path", iso_lib_path, "/usr/bin/grep", "-c", "MATCH_TARGET", str(grep_corpus_file)],
            clean_env({"FRANKENLIBC_MODE": fl_mode, "LC_ALL": "C"}),
        )
        grep_list = run_cmd([str(inst_ld), "--library-path", iso_lib_path, "--list", "/usr/bin/grep"])
        grep_host_hits = dependency_issues(grep_list, inst_dir, app_lib)
        parity = st_grep["exit_code"] == 0 and st_grep["stdout"] == glibc_grep_res["stdout"]
        record(
            "posix_cli_unmodified_grep",
            fl_mode,
            host_mappings_count=len(grep_host_hits),
            glibc_ms=glibc_grep_ms,
            standalone_ms=st_grep_ms,
            status="pass" if (parity and not grep_host_hits) else "fail",
            detail={"parity": parity, "matches": st_grep["stdout"].strip()},
        )

    # =========================================================================
    # Workload 4: C++20 runtime (libstdc++.so.6) + dlopen(DF_STATIC_TLS)/dlmopen/AVX2/yescrypt/rseq/cancel/fork/RSS
    # =========================================================================
    loader_args = [str(inst_ld), "--library-path", iso_lib_path]

    def run_cxx(workload, binary, command, glibc_cxx):
        listing = run_cmd([*loader_args, "--list", str(binary)])
        dependencies = dependency_issues(listing, inst_dir, app_lib)
        for fl_mode in ("strict", "hardened"):
            maps = run_dir / f"{workload}_{fl_mode}.maps"
            st_cxx = run_cmd([*command, "--maps", str(maps)], env=clean_env({"FRANKENLIBC_MODE": fl_mode}))
            issues = mapping_issues(maps.read_text() if maps.is_file() else "", inst_dir,
                                    additional=(app_lib / "libstdc++.so.6",))
            ok = (st_cxx["exit_code"] == 0 and st_cxx["stdout"] == glibc_cxx["stdout"]
                  and not issues and not dependencies)
            record(
                workload, fl_mode,
                host_mappings_count=len(issues),
                glibc_ms=glibc_cxx["elapsed_ms"],
                standalone_ms=st_cxx["elapsed_ms"],
                status="pass" if ok else "fail",
                detail={"exit_code": st_cxx["exit_code"], "cxx_host_hits": issues,
                        "dependency_issues": dependencies, "maps": str(maps), "stderr": st_cxx["stderr"][:300]},
            )

    cxx = ["g++", "-O2", "-std=c++20", "-pthread"]
    for fixture, check in (("fixture_cxx_runtime", "exceptions_threads"),
                           ("fixture_cancel_forced_unwind", "cancel_unwind")):
        source = str(ROOT / "tests/integration" / f"{fixture}.cpp")
        cxx_bin = run_dir / f"{fixture}_bin"
        cxx_pie = run_dir / f"{fixture}_pie"
        host_build = run_cmd([*cxx, source, "-o", str(cxx_bin)])
        if host_build["exit_code"] != 0:
            raise ValueError(f"{fixture} host build failed: {host_build['stderr']}")
        glibc_cxx = run_cmd([str(cxx_bin), "--maps", str(run_dir / f"{fixture}_host.maps")])
        output = glibc_cxx["stdout"]
        if check == "cancel_unwind":
            frames = re.findall(r"^  ~Noisy\((.+)\)$", output, re.M)
            valid = (frames == ["inner frame", "outer frame", "catch-all frame", "comparator frame", "qsort caller frame"]
                     and output.count("joined: PTHREAD_CANCELED\n") == 3
                     and output.count("rethrowing\n") == 2)
        else:
            valid = "fixture_cxx_runtime: PASS" in output and output.count("ok: ") == 9
        if glibc_cxx["exit_code"] != 0 or not valid:
            raise ValueError(f"{fixture} host reference failed: {output} {glibc_cxx['stderr']}")
        run_cxx(f"cxx20_libstdcxx_{check}", cxx_bin, [*loader_args, str(cxx_bin)], glibc_cxx)
        # Require the installed providers to satisfy the DSO's versioned
        # imports at link time as well as running the resulting executable.
        pie_build = run_cmd([
            *cxx, "-fPIE", str(crt_obj), source, "-nostdlib", "-pie",
            "-Wl,-e,_start,-z,now,--no-as-needed,--no-allow-shlib-undefined,--disable-new-dtags",
            "-Xlinker", "--dynamic-linker", "-Xlinker", str(inst_ld),
            f"-L{inst_dir}", f"-L{app_lib}", "-Xlinker", "-rpath", "-Xlinker", iso_lib_path,
            "-l:libstdc++.so.6", "-l:libc.so.6", "-o", str(cxx_pie),
        ])
        if pie_build["exit_code"] != 0 or not valid_probe_elf(
                cxx_pie, "x86_64", inst_ld, dependencies=("libstdc++.so.6", "libc.so.6"), library_dirs=(inst_dir, app_lib)):
            raise ValueError(f"failed to link or verify {fixture} standalone PIE: {pie_build['stderr']}")
        run_cxx(f"cxx20_nostdlib_{check}", cxx_pie, [str(cxx_pie)], glibc_cxx)

    # 4b. -nostdlib -pie DF_STATIC_TLS + dlmopen + AVX2 libmvec + yescrypt + rseq + cancel + fork + 10k RSS
    ie_c = run_dir / "ie_tls_dso.c"
    ie_c.write_text(
        '__thread long ie_counter __attribute__((tls_model("initial-exec"))) = 0x1122334455667788L;\n'
        "long ie_get(void) { return ie_counter; }\n"
        "void ie_set(long v) { ie_counter = v; }\n",
        encoding="utf-8",
    )
    ie_so = run_dir / "libie_tls.so"
    ie_build = run_cmd(["cc", "-shared", "-fPIC", "-ftls-model=initial-exec", "-nostdlib", "-o", str(ie_so), str(ie_c)])
    if ie_build["exit_code"] != 0:
        raise ValueError(f"failed to build initial-exec TLS DSO: {ie_build['stderr']}")

    ns_c = run_dir / "ns_dso.c"
    ns_c.write_text(
        "static int ns_val = 100;\nint ns_get(void) { return ns_val; }\nvoid ns_set(int v) { ns_val = v; }\n",
        encoding="utf-8",
    )
    ns_so = run_dir / "libns_dso.so"
    ns_build = run_cmd(["cc", "-shared", "-fPIC", "-nostdlib", "-o", str(ns_so), str(ns_c)])
    if ns_build["exit_code"] != 0:
        raise ValueError(f"failed to build namespace DSO: {ns_build['stderr']}")

    stress_c = run_dir / "standalone_runtime_stress.c"
    stress_c.write_text(
        r"""
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <math.h>
#include <dlfcn.h>
#include <link.h>
#include <pthread.h>
#include <sched.h>
#include <unistd.h>
#include <sys/wait.h>
#include <crypt.h>
#include <immintrin.h>
#include <errno.h>

static long (*g_ie_get)(void);
static void (*g_ie_set)(long);
static void *ie_worker(void *arg) {
    long tid_val = (long)(intptr_t)arg;
    if (g_ie_get() != 0x1122334455667788L) return (void *)1;
    g_ie_set(tid_val);
    if (g_ie_get() != tid_val) return (void *)2;
    return NULL;
}
static volatile int g_cancel_cleaned = 0;
static void cancel_cleanup(void *arg) { (void)arg; g_cancel_cleaned = 1; }
static void *cancel_worker(void *arg) {
    (void)arg;
    pthread_cleanup_push(cancel_cleanup, NULL);
    for (int i = 0; i < 100000; i++) { pthread_testcancel(); usleep(100); }
    pthread_cleanup_pop(0);
    return NULL;
}
static long read_rss_kb(void) {
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return -1;
    char line[256];
    long rss = -1;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "VmRSS:", 6) == 0) {
            char *end;
            errno = 0;
            long value = strtol(line + 6, &end, 10);
            if (!errno && value > 0 && strcmp(end, " kB\n") == 0) rss = value;
            break;
        }
    }
    return fclose(f) == 0 ? rss : -1;
}
static const char *g_maps_out_path;
static void append_maps_phase(const char *phase) {
    /* A failed final snapshot must also fail the process during atexit. */
    FILE *out = fopen(g_maps_out_path, "a");
    FILE *m = fopen("/proc/self/maps", "r");
    if (!out || !m || fprintf(out, "=== PHASE %s ===\n", phase) < 0) _exit(71);
    char buf[4096];
    size_t k;
    while ((k = fread(buf, 1, sizeof(buf), m)) > 0) {
        if (fwrite(buf, 1, k, out) != k) _exit(71);
    }
    if (ferror(m) || !feof(m) || fclose(m) || fclose(out)) _exit(71);
}
static void shutdown_maps_trace(void) {
    append_maps_phase("atexit_shutdown");
}
int main(int argc, char **argv) {
    if (argc < 4) return 2;
    const char *ie_path = argv[1], *ns_path = argv[2];
    g_maps_out_path = argv[3];
    FILE *trunc = fopen(g_maps_out_path, "w");
    if (!trunc || fclose(trunc) || atexit(shutdown_maps_trace)) return 70;
    append_maps_phase("startup");

    void *h_ie = dlopen(ie_path, RTLD_NOW | RTLD_LOCAL);
    if (!h_ie) return 11;
    append_maps_phase("post_dlopen_ie");
    g_ie_get = dlsym(h_ie, "ie_get");
    g_ie_set = dlsym(h_ie, "ie_set");
    if (!g_ie_get || !g_ie_set || g_ie_get() != 0x1122334455667788L) return 12;
    g_ie_set(0xAABBCCDD11223344L);
    pthread_t th[4];
    for (int i = 0; i < 4; i++) if (pthread_create(&th[i], NULL, ie_worker, (void *)(intptr_t)(0x7000 + i)) != 0) return 13;
    for (int i = 0; i < 4; i++) {
        void *r = NULL;
        if (pthread_join(th[i], &r) != 0 || r) return 14;
    }
    if ((unsigned long)g_ie_get() != 0xAABBCCDD11223344UL) return 15;

    void *h_ns1 = dlmopen(LM_ID_NEWLM, ns_path, RTLD_NOW | RTLD_LOCAL);
    void *h_ns2 = dlmopen(LM_ID_NEWLM, ns_path, RTLD_NOW | RTLD_LOCAL);
    if (!h_ns1 || !h_ns2) return 20;
    append_maps_phase("post_dlmopen");
    Lmid_t id1 = -1, id2 = -1;
    if (dlinfo(h_ns1, RTLD_DI_LMID, &id1) != 0 || dlinfo(h_ns2, RTLD_DI_LMID, &id2) != 0) return 21;
    if (id1 <= 0 || id2 <= 0 || id1 == id2) return 22;
    int (*g1)(void) = dlsym(h_ns1, "ns_get"); void (*s1)(int) = dlsym(h_ns1, "ns_set");
    int (*g2)(void) = dlsym(h_ns2, "ns_get"); void (*s2)(int) = dlsym(h_ns2, "ns_set");
    if (!g1 || !s1 || !g2 || !s2) return 23;
    s1(777); s2(888);
    if (g1() != 777 || g2() != 888) return 23;
    if (dlclose(h_ns1) || dlclose(h_ns2)) return 24;
    append_maps_phase("post_dlclose");

    __m256d (*vcos)(__m256d) = dlsym(RTLD_DEFAULT, "_ZGVdN4v_cos");
    __m256d (*vsin)(__m256d) = dlsym(RTLD_DEFAULT, "_ZGVcN4v_sin");
    __m256  (*vsinf)(__m256) = dlsym(RTLD_DEFAULT, "_ZGVdN8v_sinf");
    if (!vcos || !vsin || !vsinf) return 29;
    double in_d[4] = {0.0, 0.5, 1.25, -2.5}, rc[4], rs[4];
    _mm256_storeu_pd(rc, vcos(_mm256_loadu_pd(in_d)));
    _mm256_storeu_pd(rs, vsin(_mm256_loadu_pd(in_d)));
    for (int i = 0; i < 4; i++) {
        if (!(fabs(rc[i] - cos(in_d[i])) <= 1e-12 && fabs(rs[i] - sin(in_d[i])) <= 1e-12)) return 30;
    }
    float in_f[8] = {-3.0f, -1.5f, -0.5f, 0.0f, 0.25f, 0.75f, 1.5f, 3.0f}, rsf[8];
    _mm256_storeu_ps(rsf, vsinf(_mm256_loadu_ps(in_f)));
    for (int i = 0; i < 8; i++) if (!(fabsf(rsf[i] - sinf(in_f[i])) <= 1e-6f)) return 31;

    char *hashed = crypt("correct-horse-battery", "$y$j9T$saltsalt");
    if (!hashed || strncmp(hashed, "$y$j9T$saltsalt$", 16) != 0) return 40;
    if (sched_getcpu() < 0) return 41;

    pthread_t cth;
    if (pthread_create(&cth, NULL, cancel_worker, NULL) != 0) return 50;
    usleep(5000);
    if (pthread_cancel(cth) != 0) return 51;
    void *cres = NULL;
    if (pthread_join(cth, &cres) != 0 || cres != PTHREAD_CANCELED || !g_cancel_cleaned) return 52;

    pid_t pid = fork();
    if (pid < 0) return 53;
    if (pid == 0) _exit(sched_getcpu() >= 0 ? 42 : 99);
    int st = 0;
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 42) return 54;

    long rss_before = read_rss_kb();
    if (rss_before < 0) return 62;
    for (int i = 0; i < 10000; i++) {
        size_t sz = 64 + (size_t)(i % 4096);
        volatile unsigned char *p = malloc(sz);
        if (!p) return 60;
        p[0] = (unsigned char)i;
        p[sz - 1] = (unsigned char)(i ^ 0x5A);
        free((void *)p);
    }
    long rss_after = read_rss_kb();
    if (rss_after < 0) return 62;
    long delta_kb = rss_after - rss_before;
    if (delta_kb > 32768) return 61;

    append_maps_phase("steady_state");
    printf("standalone_stress_ok delta_kb=%ld\n", delta_kb);
    return 0;
}
""",
        encoding="utf-8",
    )
    stress_bin = run_dir / "standalone_runtime_stress"
    stress_build = run_cmd(
        [
            "cc",
            "-fPIE",
            "-mavx2",
            str(crt_obj),
            str(stress_c),
            "-O2",
            "-nostdlib",
            "-pie",
            "-Wl,-e,_start,-z,now,--no-as-needed,--disable-new-dtags",
            f"-Wl,--dynamic-linker={inst_ld}",
            f"-L{inst_dir}",
            f"-L{app_lib}",
            f"-Wl,-rpath,{iso_lib_path}",
            "-l:libc.so.6",
            "-o",
            str(stress_bin),
        ]
    )
    if stress_build["exit_code"] != 0 or not valid_probe_elf(
            stress_bin, "x86_64", inst_ld, dependencies=("libc.so.6",), library_dirs=(inst_dir, app_lib)):
        raise ValueError(f"failed to link or verify standalone stress PIE: {stress_build['stderr']}")
    for fl_mode in ("strict", "hardened"):
        maps_file = run_dir / f"stress_{fl_mode}.maps"
        res = run_cmd(
            [str(stress_bin), str(ie_so), str(ns_so), str(maps_file)],
            env=clean_env({"FRANKENLIBC_MODE": fl_mode}),
            timeout=30,
        )
        maps_text = maps_file.read_text(encoding="utf-8") if maps_file.is_file() else ""
        phases = re.split(r"^=== PHASE (\w+) ===\n", maps_text, flags=re.M)
        phases_seen = phases[1::2]
        required = ["startup", "post_dlopen_ie", "post_dlmopen", "post_dlclose", "steady_state", "atexit_shutdown"]
        host_hits = [f"{phase}: {hit}" for phase, maps in zip(phases_seen, phases[2::2], strict=True)
                     for hit in mapping_issues(maps, inst_dir)]
        ok = (
            res["exit_code"] == 0
            and re.fullmatch(r"standalone_stress_ok delta_kb=-?\d+\n", res["stdout"])
            and not host_hits
            and not phases[0] and phases_seen == required
        )
        record(
            "runtime_dlopen_static_tls_dlmopen_avx2_fork_rss",
            fl_mode,
            host_mappings_count=len(host_hits),
            glibc_ms=None,
            standalone_ms=res["elapsed_ms"],
            status="pass" if ok else "fail",
            detail={
                "exit_code": res["exit_code"],
                "stdout": res["stdout"].strip(),
                "stderr": res["stderr"][:300],
                "host_hits": host_hits,
                "phases_traced": phases_seen,
            },
        )

    # =========================================================================
    # Workload 5: GCC reads signed comparison results from the full RAX register.
    # Compile one object and bind it separately to the host and installed providers.
    # =========================================================================
    quad_src = ROOT / "tests/conformance/fixtures/unwind/gcc_runtime.c"
    quad_obj, quad_host, quad_pie = (run_dir / name for name in ("quad.o", "quad_host", "quad_pie"))
    for command in (
        ["gcc", "-O2", "-fPIE", "-fno-builtin", "-c", str(quad_src), "-o", str(quad_obj)],
        ["gcc", str(quad_obj), "-lm", "-lgcc_s", "-o", str(quad_host)],
        ["python3", str(ROOT / "scripts/link_standalone.py"), "--interpreter", str(inst_ld),
         "--libc", str(inst_libc), "-o", str(quad_pie), "--", str(quad_obj)],
    ):
        compiled = run_cmd(command, timeout=120)
        if compiled["exit_code"] != 0:
            raise ValueError(f"binary128 compilation or link failed: {compiled['stderr']}")
    if not valid_probe_elf(quad_pie, "x86_64", inst_ld):
        raise ValueError("binary128 probe has incorrect ELF providers")
    required = {"__log_finite@GLIBC_2.15", "__pow_finite@GLIBC_2.15", "__sqrtf128_finite@GLIBC_2.26"}
    required.update(f"__{op}tf2@GCC_{version}" for op in ("lt", "gt", "ne") for version in ("3.0", "4.3.0"))
    required.update(f"__{op}@GCC_4.3.0" for op in (
        "letf2", "getf2", "eqtf2", "unordtf2", "addtf3", "subtf3",
        "multf3", "divtf3", "floatunditf", "fixunstfdi",
    ))
    required.update(f"__{op}@GCC_3.0" for op in ("udivti3", "umodti3", "udivmodti4"))
    for binary in (quad_host, quad_pie):
        imports = run_cmd(["nm", "-D", "--undefined-only", str(binary)])
        missing = required.difference(imports["stdout"].split())
        if imports["exit_code"] != 0 or missing:
            raise ValueError(f"binary128 versioned import check failed for {binary}: {sorted(missing)}")
    baseline = run_cmd([str(quad_host)], env=clean_env({"LC_ALL": "C"}))
    if baseline["exit_code"] or not baseline["stdout"].strip():
        raise ValueError(f"host binary128 comparison failed: {baseline}")
    for fl_mode in ("strict", "hardened"):
        maps_file = run_dir / f"binary128_{fl_mode}.maps"
        result = run_cmd([str(quad_pie), str(maps_file)],
                         env=clean_env({"FRANKENLIBC_MODE": fl_mode, "LC_ALL": "C"}))
        issues = mapping_issues(maps_file.read_text(), inst_dir) if maps_file.is_file() else ["maps_missing"]
        success = result["exit_code"] == 0 and result["stdout"] == baseline["stdout"] and not issues
        record("binary128_versioned_comparisons", fl_mode, host_mappings_count=len(issues),
               glibc_ms=None, standalone_ms=result["elapsed_ms"], status="pass" if success else "fail",
               detail={"exit_code": result["exit_code"], "stdout": result["stdout"], "stderr": result["stderr"],
                       "host_hits": issues, "required_imports": sorted(required)})

    # =========================================================================
    # Workload 6: Anti-Tautology Negative Controls (MUST FAIL CLOSED)
    # =========================================================================
    # Control A: Host glibc mapping injection (host-linked binary or LD_PRELOAD=/lib/x86_64-linux-gnu/libc.so.6)
    neg_maps_c = run_dir / "neg_host_maps.c"
    neg_maps_c.write_text(
        '#include <stdio.h>\nint main(void){FILE*f=fopen("/proc/self/maps","r");char b[4096];size_t n;while(f&&(n=fread(b,1,sizeof(b),f))>0)fwrite(b,1,n,stdout);if(f)fclose(f);return 0;}\n',
        encoding="utf-8",
    )
    neg_host_bin = run_dir / "neg_host_bin"
    neg_build = run_cmd(["cc", "-O2", str(neg_maps_c), "-o", str(neg_host_bin)])
    if neg_build["exit_code"] != 0:
        raise ValueError(f"failed to build host mapping control: {neg_build['stderr']}")
    neg_host_run = run_cmd([str(neg_host_bin)])
    _, neg_host_hits = runtime_mappings(neg_host_run["stdout"], inst_libc, inst_ld)
    # Also test LD_PRELOAD=/lib/x86_64-linux-gnu/libc.so.6 against our standalone probe
    neg_preload_run = run_cmd(
        [str(ws8_probe), "--ws8-case", "string_pipeline", str(inst_libc)],
        env=clean_env({"FRANKENLIBC_MODE": "strict", "LD_PRELOAD": "/lib/x86_64-linux-gnu/libc.so.6"}),
    )
    preload_rejected = (
        neg_preload_run["exit_code"] == 127
        and "ld-frankenlibc: unresolved symbol: _dl_argv" in neg_preload_run["stderr"]
    )
    if neg_preload_run["exit_code"] == 0:
        observed = evaluate_probe(neg_preload_run, "string_pipeline", "strict", inst_libc, inst_ld)
        preload_rejected = observed.get("reason") == "host_runtime_mapped"
    neg_a_ok = neg_host_run["exit_code"] == 0 and bool(neg_host_hits) and preload_rejected
    record(
        "negative_control_host_glibc_injection_rejected",
        "negative_control",
        host_mappings_count=len(neg_host_hits),
        glibc_ms=None,
        standalone_ms=neg_host_run["elapsed_ms"],
        status="pass" if neg_a_ok else "fail",
        detail={"host_bin_hits": neg_host_hits, "ld_preload_rejected": preload_rejected,
                "ld_preload_rc": neg_preload_run["exit_code"], "stderr": neg_preload_run["stderr"][:300]},
    )

    # Control B: Stale source_commit receipt MUST fail closed
    stale_receipt = run_dir / "stale.ws8-build.json"
    stale = json.loads(RECEIPT.read_text(encoding="utf-8"))
    stale["source_commit"] = "0" * len(source_commit)
    stale_receipt.write_text(json.dumps(stale) + "\n", encoding="utf-8")
    stale_ok, stale_reason = verify_pair(REPLACE_SO, LD_SO, stale_receipt, identity)
    stale_fresh_res = run_cmd(
        ["bash", str(ROOT / "scripts/check_soak_artifact_freshness.sh")],
        env={**freshness_env, "WS8_SOAK_FRESHNESS_ARTIFACT": str(REPLACE_SO),
             "WS8_SOAK_FRESHNESS_REPORT": str(stale_receipt)},
    )
    neg_b_ok = (not stale_ok and stale_reason == "stale_source_commit" and stale_fresh_res["exit_code"] == 1
                and json.loads(stale_fresh_res["stdout"])["failure_signatures"] == ["stale_source_commit"])
    record(
        "negative_control_stale_source_commit_rejected",
        "negative_control",
        host_mappings_count=0,
        glibc_ms=None,
        standalone_ms=0.0,
        status="pass" if neg_b_ok else "fail",
        detail={"stale_reason": stale_reason, "soak_freshness_rc": stale_fresh_res["exit_code"]},
    )

    # Control C: Verify the fallback and vary only the libm symlink between runs.
    wrong_libm_dir = run_dir / "wrong_libm_only_libc"
    wrong_libm_dir.mkdir(parents=True, exist_ok=True)
    os.symlink(inst_libc, wrong_libm_dir / "libc.so.6")
    for p in iso_lib.iterdir():
        if p.name not in ("libc.so.6", "libm.so.6") and not (wrong_libm_dir / p.name).exists():
            os.symlink(p.resolve(), wrong_libm_dir / p.name)
    control_loader = [str(inst_ld), "--library-path", str(wrong_libm_dir)]
    control_sql = [*control_loader, "/usr/bin/sqlite3", ":memory:", "SELECT sqrt(16);"]
    control_env = clean_env({"FRANKENLIBC_MODE": "strict", "LC_ALL": "C"})
    control_list = run_cmd([*control_loader, "--list", "/usr/bin/sqlite3"], env=control_env)
    wrong_libm_res = run_cmd(control_sql, env=control_env)
    (wrong_libm_dir / "libm.so.6").symlink_to(inst_libc)
    restored = run_cmd(control_sql, env=control_env)
    neg_c_ok = wrong_libm_rejected(control_list, inst_dir, app_lib, pathlib.Path("/lib/x86_64-linux-gnu/libm.so.6"),
                                   wrong_libm_res, restored)
    record(
        "negative_control_wrong_libm_rejected",
        "negative_control",
        host_mappings_count=0,
        glibc_ms=None,
        standalone_ms=wrong_libm_res["elapsed_ms"],
        status="pass" if neg_c_ok else "fail",
        detail={"exit_code": wrong_libm_res["exit_code"], "stderr": wrong_libm_res["stderr"][:300],
                "dependencies": control_list["stdout"], "restored_exit_code": restored["exit_code"],
                "restored_stdout": restored["stdout"][:100]},
    )

    # Control D: Executable identity negative control (system uutils multicall /usr/bin/echo under explicit loader)
    if os.path.islink("/usr/bin/echo") and "coreutils" in os.readlink("/usr/bin/echo"):
        ident_res = run_cmd(
            [str(inst_ld), "--library-path", iso_lib_path, "/usr/bin/echo", "identity-check"],
            env=clean_env({"FRANKENLIBC_MODE": "strict", "LC_ALL": "C"}),
        )
        neg_d_ok = (ident_res["exit_code"] == 1
                    and "Requested utility `echo` does not match executable name" in ident_res["stderr"]
                    and str(inst_ld) in ident_res["stderr"])
        record(
            "negative_control_multicall_executable_identity_preserved",
            "negative_control",
            host_mappings_count=0,
            glibc_ms=None,
            standalone_ms=ident_res["elapsed_ms"],
            status="pass" if neg_d_ok else "fail",
            detail={"exit_code": ident_res["exit_code"], "stderr": ident_res["stderr"][:300]},
        )

    if (source_identity() != identity or sha256_file(RECEIPT) != receipt_sha or sha256_file(deb_path) != deb_sha
            or sha256_file(REPLACE_SO) != replace_sha or sha256_file(LD_SO) != ld_sha
            or installed_pair(extracted, replace_sha, ld_sha) != (inst_libc, inst_ld)):
        raise ValueError("source, receipt or binaries changed during the workload run")
    LOG_PATH.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    summary = {
        "schema_version": "ws8_real_workloads_e2e.v1",
        "trace_id": TRACE_ID,
        "bead_id": BEAD_ID,
        "source_commit": source_commit,
        "source_hash": identity["source_hash"],
        "build_receipt_sha256": receipt_sha,
        "replace_so_sha256": replace_sha,
        "ld_so_sha256": ld_sha,
        "deb_path": os.path.relpath(deb_path, ROOT),
        "deb_sha256": deb_sha,
        "total_workloads": len(records),
        "passed": sum(1 for r in records if r["status"] == "pass"),
        "failed": len(failures),
        "failures": failures,
        "status": "pass" if not failures else "fail",
        "log_path": os.path.relpath(LOG_PATH, ROOT),
        "records": records,
    }
    REPORT_PATH.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    for r in records:
        ratio_s = f" ratio={r['ratio']}x" if r["ratio"] is not None else ""
        print(
            f"[{r['status'].upper()}] {r['workload']} ({r['mode']}): "
            f"host_maps={r['host_mappings_count']}{ratio_s}"
        )
    print(
        f"WS-8 real workloads E2E: {summary['status'].upper()} "
        f"({summary['passed']}/{summary['total_workloads']} passed; log={LOG_PATH})"
    )
    return 0 if not failures else 1


if __name__ == "__main__":
    try:
        validate_outputs((LOG_PATH, REPORT_PATH), (
            REPLACE_SO, LD_SO, RECEIPT, ROOT / "target/conformance/standalone_replacement_artifact.report.json",
        ))
        try:
            raise SystemExit(main())
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
            incomplete_report(str(exc))
            raise
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        raise SystemExit(1)
PY
