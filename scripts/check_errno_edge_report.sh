#!/usr/bin/env bash
# check_errno_edge_report.sh — Guard canonical errno + edge-case conformance artifact.
#
# Validates:
# 1. Canonical `tests/conformance/errno_edge_report.v1.json` exactly matches
#    harness-generated output from support_matrix + fixture packs + conformance matrix.
# 2. Structured JSONL logs are emitted with per-scenario errno triage fields.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SUPPORT_MATRIX="${ROOT}/support_matrix.json"
FIXTURE_DIR="${ROOT}/tests/conformance/fixtures"
CONFORMANCE_MATRIX="${ROOT}/tests/conformance/conformance_matrix.v1.json"
CANONICAL_REPORT="${ROOT}/tests/conformance/errno_edge_report.v1.json"
CURRENT_REPORT="${ROOT}/target/conformance/errno_edge_report.current.v1.json"
LOG_FILE="${ROOT}/target/conformance/errno_edge_report.log.jsonl"
TRACE_ID="bd-2tq.5-$(date -u +%Y%m%dT%H%M%SZ)-$$"

# The Rust fixture executor maps long double to f64. Only a C consumer of
# the shipped x86-64 library exercises these x87 exports. Pin the glibc
# compatibility versions: public math functions are different reference calls.
if [[ ${1:-} == --probe-finite ]]; then
    [[ $# == 2 ]] || { echo "usage: $0 --probe-finite PRELOAD_SO" >&2; exit 2; }
    candidate=$(realpath "$2")
    [[ -r "$candidate" && $(uname -m) == x86_64 ]] || exit 2
    mkdir -p "$ROOT/target/conformance"
    run=$(mktemp -d "$ROOT/target/conformance/errno-finite.XXXXXXXX")
    echo "Evidence in $run"
    cat > "$run/probe.c" <<'C'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fenv.h>
#include <float.h>
#include <math.h>
#include <stdio.h>
#include <sys/stat.h>

_Static_assert(LDBL_MANT_DIG == 64, "x87 long double required");
_Static_assert(FE_INVALID == 1 && FE_DIVBYZERO == 4, "x86 exception layout required");

/* libc interposition can also redirect the fenv functions. Read both x86
   status registers directly and keep precision, rounding and masks intact. */
static void clear_flags(void) {
    unsigned mxcsr;
    __asm__ volatile ("fnclex\n\tstmxcsr %0" : "=m"(mxcsr) : : "memory");
    mxcsr &= ~0x3fu;
    __asm__ volatile ("ldmxcsr %0" : : "m"(mxcsr) : "memory");
}

static int read_flags(void) {
    unsigned short x87;
    unsigned mxcsr;
    __asm__ volatile ("fnstsw %0\n\tstmxcsr %1" : "=m"(x87), "=m"(mxcsr) : : "memory");
    return (x87 | mxcsr) & (FE_INVALID | FE_DIVBYZERO);
}

static int supplied_by(void *fn, const struct stat *wanted) {
    Dl_info info;
    struct stat got;
    return fn && dladdr(fn, &info) && info.dli_fname && !stat(info.dli_fname, &got)
           && got.st_dev == wanted->st_dev && got.st_ino == wanted->st_ino;
}

int main(int argc, char **argv) {
    if (argc != 2 && argc != 3) return 2;
    int host = argc == 2;
    void *lib = host ? dlopen(argv[1], RTLD_NOW | RTLD_LOCAL) : RTLD_DEFAULT;
    struct stat wanted;
    if ((host && !lib) || stat(argv[argc - 1], &wanted)) return 3;
    const char *names[] = {"__acosh_finite", "__atanh_finite",
                           "__acos_finite", "__asin_finite",
                           "__acoshl_finite", "__atanhl_finite",
                           "__acosl_finite", "__asinl_finite"};
    const double values[] = {-2, -1, 0, 0.5, 1, 2};
    for (size_t i = 0; i < sizeof(names)/sizeof(*names); ++i) {
        void *fn = host ? dlvsym(lib, names[i], "GLIBC_2.15") : dlsym(lib, names[i]);
        if (!supplied_by(fn, &wanted)) return 4;
        for (size_t j = 0; j < sizeof(values)/sizeof(*values); ++j) {
            double x = values[j];
            for (int initial = 0; initial <= 123; initial += 123) {
                clear_flags();
                errno = initial;
                long double value = i < 4 ? ((double (*)(double))fn)(x)
                                          : ((long double (*)(long double))fn)(x);
                int observed = errno;
                int raised = read_flags();
                const char *kind = isnan(value) ? "nan" : isinf(value)
                                   ? (signbit(value) ? "-inf" : "+inf") : "finite";
                printf("%s %a %d %d %s %d\n", names[i], x, initial, observed, kind, raised);
            }
        }
    }
    return 0;
}
C
    cc -std=c11 -O2 -Wall -Wextra -Werror "$run/probe.c" -ldl -o "$run/probe"
    host=$(realpath "$(cc -print-file-name=libm.so.6)")
    sha256sum "$host" "$candidate" "$run/probe.c" "$run/probe" > "$run/inputs.sha256"
    env -u LD_PRELOAD -u FRANKENLIBC_MODE "$run/probe" "$host" > "$run/host"
    [[ $(wc -l < "$run/host") == 96 ]] || exit 1
    failed=0
    for mode in strict hardened; do
        env LD_PRELOAD="$candidate" FRANKENLIBC_MODE="$mode" \
            "$run/probe" "$host" "$candidate" > "$run/$mode"
        diff -u "$run/host" "$run/$mode" || failed=1
    done
    if (( failed )); then exit 1; fi
    echo "PASS 96 finite alias result classes, errno values and domain/pole flags per mode"
    exit 0
fi

# Check the GNU C-locale strerror profile independently of the fixture
# executor. Only the candidate gets the native NULL/NULL dlinfo request.
if [[ ${1:-} == --probe-errors ]]; then
    [[ $# == 2 ]] || { echo "usage: $0 --probe-errors PRELOAD_SO" >&2; exit 2; }
    candidate=$(realpath "$2")
    [[ -r "$candidate" ]] || exit 2
    mkdir -p "$ROOT/target/conformance"
    run=$(mktemp -d "$ROOT/target/conformance/errno-errors.XXXXXXXX")
    echo "Evidence in $run"
    cat > "$run/probe.c" <<'C'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <sys/stat.h>

static void *resolve(const char *name, const struct stat *wanted) {
    void *fn = dlsym(RTLD_DEFAULT, name);
    Dl_info info;
    struct stat got;
    if (!fn || !dladdr(fn, &info) || !info.dli_fname || stat(info.dli_fname, &got)
        || got.st_dev != wanted->st_dev || got.st_ino != wanted->st_ino) return NULL;
    return fn;
}

int main(int argc, char **argv) {
    struct stat wanted, host;
    if ((argc != 2 && argc != 3) || stat(argv[1], &host)
        || stat(argv[argc - 1], &wanted)) return 2;
    char *(*message)(int) = resolve("strerror", &wanted);
    if (!message) return 3;
    const int codes[] = {22, 2, 13, 17, 38, 110, 0, 9999, -1};
    for (size_t i = 0; i < sizeof(codes) / sizeof(*codes); ++i) {
        for (int initial = 0; initial <= 123; initial += 123) {
            errno = initial;
            const char *text = message(codes[i]);
            int after = errno;
            if (!text || after != initial) return 4;
            printf("%d %d %d %s\n", codes[i], initial, after, text);
        }
    }
    if (argc == 3) {
        if (host.st_dev == wanted.st_dev && host.st_ino == wanted.st_ino) return 5;
        int (*query)(void *, int, void *) = resolve("dlinfo", &wanted);
        if (!query || !resolve("__frankenlibc_is_runtime_ready", &wanted)) return 6;
        errno = 123;
        int rc = query(NULL, 0, NULL);
        int after = errno;
        fprintf(stderr, "native dlinfo rc=%d errno=%d\n", rc, after);
        if (rc != -1 || after != EINVAL) return 7;
    }
    return 0;
}
C
    cc -std=c11 -O2 -Wall -Wextra -Werror "$run/probe.c" -ldl -o "$run/probe"
    host=$(realpath "$(cc -print-file-name=libc.so.6)")
    sha256sum "$host" "$candidate" "$run/probe.c" "$run/probe" > "$run/inputs.sha256"
    env -u LD_PRELOAD -u FRANKENLIBC_MODE LC_ALL=C "$run/probe" "$host" > "$run/host"
    [[ $(wc -l < "$run/host") == 18 ]] || exit 1
    for mode in strict hardened; do
        env LD_PRELOAD="$candidate" FRANKENLIBC_MODE="$mode" LC_ALL=C \
            "$run/probe" "$host" "$candidate" > "$run/$mode" 2> "$run/$mode.native"
        diff -u "$run/host" "$run/$mode"
    done
    echo "PASS 18 strerror messages and errno values plus native dlinfo per mode"
    exit 0
fi

# Compare the same defined EBADF case across an independent C consumer,
# the fixture executor and the edge report. Keep each run's raw outputs.
if [[ ${1:-} == --probe-isatty ]]; then
    [[ $# == 3 ]] || { echo "usage: $0 --probe-isatty HARNESS PRELOAD_SO" >&2; exit 2; }
    harness=$(realpath "$2")
    candidate=$(realpath "$3")
    [[ -x "$harness" && -r "$candidate" ]]
    cd "$ROOT" || exit 1
    mkdir -p target/conformance
    run=$(mktemp -d "$ROOT/target/conformance/errno-isatty.XXXXXXXX")
    echo "Evidence in $run"
    cat > "$run/probe.c" <<'C'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

int main(int argc, char **argv) {
    Dl_info info;
    struct stat expected, actual;
    int (*call)(int) = dlsym(RTLD_DEFAULT, "isatty");
    if (argc != 2 || !call || !dladdr(call, &info) || !info.dli_fname ||
        stat(argv[1], &expected) || stat(info.dli_fname, &actual) ||
        actual.st_dev != expected.st_dev || actual.st_ino != expected.st_ino)
        return 2;
    errno = -1;
    int rc = call(-1);
    int observed = errno;
    printf("%d %d\n", rc, observed);
    return rc == 0 && observed == EBADF ? 0 : 1;
}
C
    cc -std=c11 -O2 -Wall -Wextra -Werror "$run/probe.c" -ldl -o "$run/probe"
    host=$(realpath "$(cc -print-file-name=libc.so.6)")
    python3 - "$run" "$harness" "$candidate" "$host" <<'PY'
import hashlib, json, os, pathlib, subprocess, sys, time

run, harness, candidate, host = map(pathlib.Path, sys.argv[1:])
probe = run / "probe"
fixture = run / "fixture"
fixture.mkdir()
source = pathlib.Path("tests/conformance/fixtures/unistd_ops.json")
data = json.loads(source.read_bytes())
data["cases"] = [c for c in data["cases"] if c["name"] == "isatty_invalid_fd"]
case, = data["cases"]
if (case["function"], case["inputs"], case["expected_output"], case["expected_errno"], case["mode"]) != (
        "isatty", {"fd": -1}, "0", 9, "both"):
    raise SystemExit("invalid isatty control")
(fixture / source.name).write_text(json.dumps(data))
identity = {str(p): hashlib.file_digest(p.open("rb"), "sha256").hexdigest()
            for p in (source, fixture / source.name, run / "probe.c", probe, harness, host, candidate)}
events = []

def execute(name, command, **env):
    base = dict(os.environ)
    for key in ("LD_PRELOAD", "FRANKENLIBC_MODE"):
        base.pop(key, None)
    started = time.monotonic_ns()
    result = subprocess.run(command, env={**base, **env}, capture_output=True, timeout=60)
    duration = time.monotonic_ns() - started
    (run / (name + ".stdout")).write_bytes(result.stdout)
    (run / (name + ".stderr")).write_bytes(result.stderr)
    events.append(dict(name=name, command=list(map(str, command)), environment=env,
                       duration_ns=duration, exit=result.returncode))
    (run / "commands.json").write_text(json.dumps(events, indent=2))
    result.check_returncode()
    return result.stdout

control = execute("host", [probe, host])
matrix = run / "matrix.json"
edge = run / "edge.json"
execute("matrix", [harness, "conformance-matrix", "--fixture", fixture, "--isolate",
                   "--fail-on-mismatch", "--output", matrix, "--log", run / "matrix.jsonl"])
execute("edge", [harness, "errno-edge-report", "--fixture", fixture,
                 "--conformance-matrix", matrix, "--output", edge])
rows = json.loads(matrix.read_bytes())["cases"]
edges = json.loads(edge.read_bytes())["rows"]
if len(rows) != 2 or len(edges) != 2:
    raise SystemExit("expected exactly two isatty rows per report")
with (run / "evidence.jsonl").open("x") as log:
    for mode in ("strict", "hardened"):
        raw = execute(mode, [probe, candidate], LD_PRELOAD=str(candidate), FRANKENLIBC_MODE=mode)
        row, = (r for r in rows if r["mode"] == mode)
        report, = (r for r in edges if r["runtime_mode"] == mode)
        check = row["errno_check"]
        obs = check["observation"]
        checks = {
            "provider": obs["provider"] == "frankenlibc_abi" and obs["channel"] == "errno",
            "thread": obs["thread_id"] > 0,
            "output": raw == control == b"0 9\n" and obs["return_value"] == 0 and row["actual_output"] == "0",
            "errno": obs["errno_before"] == -1 and obs["errno_after"] == check["expected"] == 9,
            "matrix": row["passed"] and check["verdict"] == "matched",
            "report": report["trace_id"] == row["trace_id"] and report["errno_check"] == check
                      and report["actual_errno"] == 9 and report["failure_kind"] == "covered",
        }
        failure = next((k for k, ok in checks.items() if not ok), None)
        print(json.dumps(dict(bead_id="bd-reality-202609-lx578q.75", trace_id=row["trace_id"],
                              mode=mode, case=case, observed=obs, first_failing_field=failure,
                              commands=events, sha256=identity, outcome="fail" if failure else "pass")), file=log)
        if failure:
            raise SystemExit(f"{mode} isatty mismatch in {failure}")
print("PASS isatty(-1) returned 0 and EBADF across host, strict, hardened, matrix and report")
PY
    exit 0
fi

mkdir -p "${ROOT}/target/conformance"

for path in \
    "$SUPPORT_MATRIX" \
    "$CONFORMANCE_MATRIX" \
    "$CANONICAL_REPORT"
do
    if [[ ! -f "$path" ]]; then
        echo "ERROR: required file missing: $path" >&2
        exit 1
    fi
done

if [[ ! -d "$FIXTURE_DIR" ]]; then
    echo "ERROR: required fixture directory missing: $FIXTURE_DIR" >&2
    exit 1
fi

echo "=== Errno Edge Report Gate (bd-2tq.5) ==="
echo ""
echo "--- Step 1: generate current errno-edge report ---"
cargo run --quiet -p frankenlibc-harness --bin harness -- \
    errno-edge-report \
    --support-matrix "$SUPPORT_MATRIX" \
    --fixture "$FIXTURE_DIR" \
    --conformance-matrix "$CONFORMANCE_MATRIX" \
    --output "$CURRENT_REPORT"
echo "PASS: generated current errno-edge report at $CURRENT_REPORT"
echo ""

echo "--- Step 2: compare canonical artifact and emit errno triage log ---"
python3 - "$CANONICAL_REPORT" "$CURRENT_REPORT" "$LOG_FILE" "$TRACE_ID" <<'PY'
import json
import sys
from datetime import datetime, timezone

canonical_path, current_path, log_path, trace_id = sys.argv[1:5]

with open(canonical_path, "r", encoding="utf-8") as fh:
    canonical = json.load(fh)
with open(current_path, "r", encoding="utf-8") as fh:
    current = json.load(fh)

if canonical != current:
    print("ERROR: canonical errno edge report drift detected")
    canon_summary = canonical.get("summary", {})
    current_summary = current.get("summary", {})
    for key in sorted(set(canon_summary) | set(current_summary)):
        if canon_summary.get(key) != current_summary.get(key):
            print(
                f"  summary.{key}: canonical={canon_summary.get(key)!r} current={current_summary.get(key)!r}"
            )
    if len(canonical.get("rows", [])) != len(current.get("rows", [])):
        print(
            f"  rows length: canonical={len(canonical.get('rows', []))} current={len(current.get('rows', []))}"
        )
    canonical_rows = canonical.get("rows", [])
    current_rows = current.get("rows", [])
    for idx, (canon_row, current_row) in enumerate(zip(canonical_rows, current_rows)):
        if canon_row != current_row:
            print(
                f"  first differing row[{idx}]:"
                f" canonical={canon_row.get('symbol')}::{canon_row.get('case_id')}::{canon_row.get('runtime_mode')}"
                f" current={current_row.get('symbol')}::{current_row.get('case_id')}::{current_row.get('runtime_mode')}"
            )
            break
    raise SystemExit(1)

events = []
timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
for row in current.get("rows", []):
    events.append(
        {
            "timestamp": timestamp,
            "trace_id": trace_id,
            "bead_id": "bd-2tq.5",
            "event": "errno_edge_case",
            "scenario_id": row["case_id"],
            "runtime_mode": row["runtime_mode"],
            "symbol": row["symbol"],
            "symbol_family": row["symbol_family"],
            "expected_errno": row["expected_errno"],
            "actual_errno": row.get("actual_errno"),
            "diff_ref": row["diff_ref"],
            "failure_kind": row["failure_kind"],
            "status": row["status"],
        }
    )

with open(log_path, "w", encoding="utf-8") as fh:
    for event in events:
        fh.write(json.dumps(event, separators=(",", ":")) + "\n")

summary = current.get("summary", {})
print("PASS: canonical errno edge artifact matches harness output")
print(
    "Summary:"
    f" tracked_symbols={summary.get('tracked_symbols')}"
    f" total_edge_cases={summary.get('total_edge_cases')}"
    f" errno_cases={summary.get('errno_cases')}"
    f" failing_edge_cases={summary.get('failing_edge_cases')}"
    f" execution_error_cases={summary.get('execution_error_cases')}"
)
print(f"Structured log written to: {log_path}")
PY

echo ""
echo "check_errno_edge_report: PASS"
