#!/usr/bin/env bash
# check_allocator_e2e.sh — allocator-focused E2E + glibc differential check (bd-2x5.5)
#
# Validates:
# 1) Concurrent alloc/free workload fixture passes under strict+hardened.
# 2) Fragmentation wave fixture passes under strict+hardened.
# 3) Strict+hardened outcomes/stdout match host glibc baseline for the same fixtures.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_ROOT="${ROOT}/target/allocator_e2e"
RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-$$"
RUN_DIR="${OUT_ROOT}/${RUN_ID}"
BIN_DIR="${RUN_DIR}/bin"
TIMEOUT_SECONDS="${TIMEOUT_SECONDS:-20}"

LIB_CANDIDATES=()
if [[ -n "${FRANKENLIBC_LIB:-}" ]]; then
  if [[ ! -f "${FRANKENLIBC_LIB}" ]]; then
    echo "check_allocator_e2e: missing requested library ${FRANKENLIBC_LIB}" >&2
    exit 2
  fi
  LIB_CANDIDATES+=("${FRANKENLIBC_LIB}")
fi
if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
  LIB_CANDIDATES+=("${CARGO_TARGET_DIR}/release/libfrankenlibc_abi.so")
fi
LIB_CANDIDATES+=(
  "${ROOT}/target/release/libfrankenlibc_abi.so"
  "/data/tmp/cargo-target/release/libfrankenlibc_abi.so"
)

LIB_PATH=""
for candidate in "${LIB_CANDIDATES[@]}"; do
  if [[ -f "${candidate}" ]]; then
    LIB_PATH="${candidate}"
    break
  fi
done

mkdir -p "${OUT_ROOT}"
mkdir "${RUN_DIR}" "${BIN_DIR}"

if [[ -z "${LIB_PATH}" ]]; then
  echo "check_allocator_e2e: building frankenlibc-abi release artifact..."
  rch exec --require-remote -- cargo build -p frankenlibc-abi --release --keep-going
  for candidate in "${LIB_CANDIDATES[@]}"; do
    if [[ -f "${candidate}" ]]; then
      LIB_PATH="${candidate}"
      break
    fi
  done
fi

if [[ -z "${LIB_PATH}" ]]; then
  echo "check_allocator_e2e: could not locate libfrankenlibc_abi.so" >&2
  exit 2
fi

if ! command -v cc >/dev/null 2>&1; then
  echo "check_allocator_e2e: required compiler 'cc' not found" >&2
  exit 2
fi

fixtures=(
  "fixture_malloc"
  "fixture_malloc_stress"
)

compile_fixture() {
  local name="$1"
  local src="${ROOT}/tests/integration/${name}.c"
  local bin="${BIN_DIR}/${name}"
  local cflags="-O2 -Wall -Wextra"
  local ldflags="-ldl"
  if [[ "${name}" == *"stress" ]]; then
    ldflags="-pthread -ldl"
  fi
  if [[ ! -f "${src}" ]]; then
    echo "check_allocator_e2e: missing fixture source ${src}" >&2
    return 1
  fi
  cc ${cflags} "${src}" -o "${bin}" ${ldflags}
}

echo "=== allocator_e2e (bd-2x5.5) ==="
echo "run_dir=${RUN_DIR}"
echo "lib=${LIB_PATH}"
echo "timeout=${TIMEOUT_SECONDS}s"
echo ""

for fixture in "${fixtures[@]}"; do
  compile_fixture "${fixture}"
done

echo "--- Running baseline + strict/hardened ---"
REPORT_PATH="${RUN_DIR}/report.json"
python3 - "${ROOT}" "${RUN_DIR}" "${LIB_PATH}" "${TIMEOUT_SECONDS}" "${fixtures[@]}" <<'PY'
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import time
from pathlib import Path

root, run_dir, library = map(Path, sys.argv[1:4])
library = library.resolve(strict=True)
timeout = int(sys.argv[4])
fixtures = sys.argv[5:]
report_path = run_dir / "report.json"
source = root / "tests/integration"
compiler = subprocess.check_output(["cc", "--version"], text=True).splitlines()[0]
clean = {k: v for k, v in os.environ.items()
         if k not in ("LD_PRELOAD", "LD_AUDIT", "MALLOC_PERTURB_", "FRANKENLIBC_MODE",
                      "FRANKENLIBC_LOG", "FRANKENLIBC_ALLOCATOR_PROVIDER",
                      "FRANKENLIBC_ALLOCATOR_RECORD")}

def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

library_sha = digest(library)

def stress_signature():
    # Compute the expected byte stream without consulting any allocator.
    # The xorshift state excludes the output multiplier.
    mask = (1 << 64) - 1
    state = 0xC0FFEE1234567890

    def draw():
        nonlocal state
        state ^= state >> 12
        state ^= (state << 25) & mask
        state ^= state >> 27
        return (state * 0x2545F4914F6CDD1D) & mask

    def mix(acc, value):
        return acc ^ ((value + 0x9E3779B97F4A7C15 + (acc << 6) + (acc >> 2)) & mask)

    fragmentation = 0
    for i in range(2048):
        first = i if i % 2 else i ^ 0xA5
        last = 3 * i if i % 2 else first
        fragmentation = mix(mix(fragmentation, first & 255), last & 255)
    signature = growths = equal = 0
    sizes = hashlib.sha256()
    for i in range(3000):
        size = draw() % 512 + 1
        extra = draw() % 256 if i % 3 == 0 else 0
        growths += extra > 0
        equal += i % 3 == 0 and extra == 0
        sizes.update(f"{i} {size} {size+extra}\n".encode())
        signature = mix(mix(signature, i & 255), (i + size + extra - 1) & 255)
    combined = mix(mix(0, fragmentation), signature)
    if (growths, equal, fragmentation, signature, combined) != (
            998, 2, 8620323416484677949, 7159155149163931987, 7534576072275484270):
        raise SystemExit("allocator stress input sequence or reference signature changed")
    return dict(seed="0xC0FFEE1234567890", iterations=3000, sizes_sha256=sizes.hexdigest(),
                growths=growths, equal=equal, fragmentation=fragmentation,
                signature=signature, combined=combined)

prediction = stress_signature()
expected = {
    "fixture_malloc": b"fixture_malloc: PASS (6 tests)\n",
    "fixture_malloc_stress": f"fixture_malloc_stress: PASS (3 tests) checksum={prediction['combined']}\n".encode(),
}

def run_case(fixture, mode, perturb, trial):
    binary = run_dir / "bin" / fixture
    label = f"{perturb or 'unset'}-{trial}"
    case_dir = run_dir / fixture / mode
    if perturb or trial:
        case_dir /= label
    case_dir.mkdir(parents=True)
    record = case_dir / "provider.tsv"
    provider = "host" if mode == "host" else str(library)
    env = dict(FRANKENLIBC_ALLOCATOR_PROVIDER=provider, FRANKENLIBC_ALLOCATOR_RECORD=str(record))
    if mode != "host":
        env.update(FRANKENLIBC_MODE=mode, LD_PRELOAD=provider)
    if perturb:
        env["MALLOC_PERTURB_"] = perturb
    start = time.monotonic_ns()
    try:
        result = subprocess.run([binary], env={**clean, **env}, capture_output=True, timeout=timeout)
        rc, stdout, stderr = result.returncode, result.stdout, result.stderr
    except subprocess.TimeoutExpired as exc:
        rc, stdout, stderr = 124, exc.stdout or b"", exc.stderr or b""
    elapsed = time.monotonic_ns() - start
    (case_dir / "exit_code").write_text(f"{rc}\n")
    (case_dir / "stdout.txt").write_bytes(stdout)
    (case_dir / "stderr.txt").write_bytes(stderr)
    provider_mode, _, path = (record.read_text().rstrip("\n") if record.exists() else "").partition("\t")
    observed = Path(path)
    bound = (provider_mode == mode and observed.is_file() and
             (observed.name == "libc.so.6" if mode == "host" else observed.samefile(library)))
    fault = next((name for name, ok in (
        ("provider", bound), ("exit_code", rc == 0), ("stdout", stdout == expected[fixture]),
        ("stderr", not stderr)) if not ok), None)
    index = re.search(rb"\bi=(\d+)(?: j=(\d+))?", stderr)
    row = dict(trace_id=f"{run_dir.name}/{fixture}/{mode}/{label}", bead_id="bd-reality-202609-lx578q.87",
               fixture=fixture, source_sha256=digest(source / (fixture + ".c")),
               header_sha256=digest(source / "allocator_provider.h"), compiler=compiler,
               architecture=platform.machine(), cpu="native", mode=mode, perturb=perturb,
               trial=trial, argv=[str(binary)], env=env, timeout=timeout,
               binary_sha256=digest(binary), expected_provider=provider, provider=path,
               provider_sha256=digest(observed) if bound else None, candidate_sha256=library_sha,
               expected=expected[fixture].decode(), actual=stdout.decode(errors="replace"),
               stderr=stderr.decode(errors="replace"), exit_code=rc, elapsed_ns=elapsed,
               first_failure=fault, failure_index=index[1].decode() if index else None,
               failure_byte=index[2].decode() if index and index[2] else None,
               prediction=prediction if fixture == "fixture_malloc_stress" else None)
    with (run_dir / "cases.jsonl").open("a") as out:
        print(json.dumps(row), file=out)
    if fault:
        print(f"[FAIL] {row['trace_id']} {fault}: {stdout!r} {stderr!r}")
    return rc, stdout, fault

overall_ok = True
rows = []
for fixture in fixtures:
    stress = fixture == "fixture_malloc_stress"
    modes = ("host", "strict", "hardened")
    results = {mode: [] for mode in modes}
    for perturb in ((None, "85", "170") if stress else (None,)):
        for trial in range(3 if stress else 1):
            for mode in modes:
                results[mode].append(run_case(fixture, mode, perturb, trial))
    host, strict, hardened = (results[mode] for mode in modes)
    strict_match = all(a[:2] == b[:2] for a, b in zip(strict, host, strict=True))
    hardened_match = all(a[:2] == b[:2] for a, b in zip(hardened, host, strict=True))
    fixture_ok = strict_match and hardened_match and all(
        fault is None for batch in results.values() for _, _, fault in batch)
    overall_ok = overall_ok and fixture_ok

    rows.append(
        {
            "fixture": fixture,
            "runs_per_mode": len(host),
            "host": {"exit_code": next((rc for rc, _, _ in host if rc), 0)},
            "strict": {
                "exit_code": next((rc for rc, _, _ in strict if rc), 0),
                "matches_host": strict_match,
            },
            "hardened": {
                "exit_code": next((rc for rc, _, _ in hardened if rc), 0),
                "matches_host": hardened_match,
            },
            "fixture_ok": fixture_ok,
        }
    )

overall_ok = overall_ok and digest(library) == library_sha
payload = {
    "schema_version": "v1",
    "bead": "bd-2x5.5",
    "run_dir": str(run_dir),
    "fixtures": rows,
    "cases": str(run_dir / "cases.jsonl"),
    "prediction": prediction,
    "library_sha256": library_sha,
    "overall_ok": overall_ok,
}
report_path.write_text(json.dumps(payload, indent=2) + "\n")

for row in rows:
    print(
        f"[{'PASS' if row['fixture_ok'] else 'FAIL'}] {row['fixture']} "
        f"host={row['host']['exit_code']} strict={row['strict']['exit_code']} "
        f"hardened={row['hardened']['exit_code']} "
        f"strict_match={row['strict']['matches_host']} "
        f"hardened_match={row['hardened']['matches_host']}"
    )

if not overall_ok:
    raise SystemExit(1)
PY

echo ""
echo "report=${REPORT_PATH}"
echo "allocator_e2e: PASS"
