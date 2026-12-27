#!/usr/bin/env bash
# check_baseline_isa.sh — the shipped libfrankenlibc_abi.so runs on baseline
# x86-64 (bd-rc0923-epic-eeuy4f.13).
#
# The release artifact is built for baseline x86-64 and reaches SSE4.x/AVX/AVX2/
# FMA/AVX-512 code only through run-time CPU dispatch. Two ways that breaks, two
# checks:
#
#   1. STATIC: every function in the .so that contains an instruction beyond
#      baseline x86-64 must be one of the dispatch-guarded kernels named in
#      ALLOWED below (a `#[target_feature]` function, an AVX2+FMA math twin, or
#      CPU detection itself). A new one fails here until it is reviewed and
#      listed -- an unguarded `vzeroupper` in memcpy is how this started.
#   2. DYNAMIC: the C fixture suite (scripts/c_fixture_suite.sh, strict and
#      hardened) and a few real programs run under qemu-user on CPU models
#      without those extensions, where any such instruction is SIGILL. The
#      real programs must also match an unpreloaded guest on the same CPU
#      and resolve allocation calls to the selected library. This
#      catches a guarded kernel whose CALLER forgot the guard, which (1) cannot.
#
# With V3_LIB pointing at a `--profile release-x86-64-v3` build, also checks
# that such a build refuses to start on a pre-AVX2 CPU with its message and
# exit 127, and runs on an AVX2 one.
#
# Env: LIB (default target/release/libfrankenlibc_abi.so), QEMU (default
# qemu-x86_64; must be statically linked), QEMU_CPUS (default "Nehalem qemu64",
# x86-64-v2 without AVX, and plain x86-64), V3_LIB (optional), TIMEOUT_SECONDS.
# Set KEEP_ISA_ARTIFACTS=1 to retain the disassembly and fixture logs.
# --build-dir DIR builds missing fixtures once on RCH. --reuse-dir DIR
# requires every build to exist already. All CPUs use the same binaries.
# --measured RUN_DIR UNITS validates an interposer measurement before and
# after execution, including experimental builds ineligible for promotion.
#
# Exit codes: 0 pass, 1 check failed, 2 setup error.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
QEMU="${QEMU:-qemu-x86_64}"
QEMU_CPUS="${QEMU_CPUS-Nehalem qemu64}"
V3_LIB="${V3_LIB:-}"
TIMEOUT_SECONDS="${TIMEOUT_SECONDS:-300}"
usage() {
  echo "usage: $0 [--measured RUN_DIR 1|4|8|16] [--build-dir DIR | --reuse-dir DIR]" >&2
  exit 2
}
measured=""
if [[ "${1:-}" == --measured ]]; then
  [[ $# -ge 3 && -d "$2" && "$3" =~ ^(1|4|8|16)$ ]] || usage
  measured="$(cd "$2" && pwd -P)"
  units="$3"
  LIB="$measured/cargo-target/release/libfrankenlibc_abi.so"
  QEMU_CPUS="Nehalem qemu64"
  shift 3
else
  LIB="${LIB:-${CARGO_TARGET_DIR:-${ROOT}/target}/release/libfrankenlibc_abi.so}"
fi
fixture_args=()
if (( $# )); then
  if [[ $# != 2 || ( "$1" != --build-dir && "$1" != --reuse-dir ) || -z "$2" ]]; then
    usage
  fi
  fixture_args=("$1" "$2")
fi
read -r -a cpu_models <<< "${QEMU_CPUS}"
if (( ! ${#cpu_models[@]} )); then
  echo "check_baseline_isa: no CPU models selected" >&2
  exit 2
fi

verify_measurement() {
  python3 -B - "$ROOT/scripts" "$measured" "$units" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, sys.argv[1])
from ws8_build import verify_interpose_build

try:
    row = verify_interpose_build(Path(sys.argv[2]), units=int(sys.argv[3]))
except (KeyError, OSError, TypeError, ValueError) as exc:
    raise SystemExit(f"check_baseline_isa: {exc}")
print(row["elf_sha256"], hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest())
PY
}
if [[ -n "$measured" ]]; then
  before="$(verify_measurement)" || exit 2
  echo "measured_build=$measured codegen_units=$units"
fi

for tool in objdump readelf python3 "${QEMU}"; do
  if ! command -v "${tool}" >/dev/null 2>&1; then
    echo "check_baseline_isa: required tool '${tool}' not found" >&2
    exit 2
  fi
done
if [[ ! -f "${LIB}" ]]; then
  echo "check_baseline_isa: ${LIB} not found (cargo build -p frankenlibc-abi --release)" >&2
  exit 2
fi
# LD_PRELOAD is set on the emulator's command line and must reach only the
# guest: a dynamically linked emulator would preload the library into itself,
# natively, and the check would prove nothing.
if ! qemu_headers="$(readelf -lW "$(command -v "${QEMU}")")" || [[ "$qemu_headers" != *LOAD* ]]; then
  echo "check_baseline_isa: cannot inspect emulator ${QEMU}" >&2
  exit 2
fi
if [[ "$qemu_headers" == *INTERP* ]]; then
  echo "check_baseline_isa: ${QEMU} is dynamically linked; use a static build (qemu-user-static)" >&2
  exit 2
fi

failures=0
echo "=== Baseline x86-64 ISA gate (bd-rc0923-epic-eeuy4f.13) ==="
echo "lib=${LIB}"
lib_sha="$(sha256sum "${LIB}" | cut -d' ' -f1)"
if [[ -n "$measured" && "${before%% *}" != "$lib_sha" ]]; then
  echo "check_baseline_isa: measured interposer changed before execution" >&2
  exit 2
fi
echo "sha256=${lib_sha}"
echo ""

work="$(mktemp -d)"
if [[ "${KEEP_ISA_ARTIFACTS:-0}" == 1 ]]; then
  echo "artifacts=${work}"
else
  trap 'rm -rf "${work}"' EXIT
fi

echo "--- Check 1: non-baseline instructions only in dispatch-guarded functions ---"
objdump -d -C -M intel --no-show-raw-insn "${LIB}" > "${work}/lib.dis"
if ! python3 - "${work}/lib.dis" <<'PY'
import re
import sys

# Mnemonics beyond baseline x86-64 (SSE2), by extension. Anything VEX/EVEX
# encoded (AVX, AVX2, FMA, F16C, AVX-512) starts with "v" or is an opmask "k"
# instruction. `tzcnt` is deliberately absent: LLVM emits its encoding
# (`rep bsf`) in baseline code only where the operand is non-zero, and older
# CPUs execute it as `bsf` with the same result.
EXT = {
    "sse3": "addsubpd addsubps haddpd haddps hsubpd hsubps lddqu movddup movshdup movsldup fisttp",
    "ssse3": "pabsb pabsw pabsd palignr phaddw phaddd phaddsw phsubw phsubd phsubsw pmaddubsw pmulhrsw pshufb psignb psignw psignd",
    "sse4.1": "blendpd blendps blendvpd blendvps dppd dpps extractps insertps movntdqa mpsadbw packusdw pblendvb pblendw pcmpeqq pextrb pextrd pextrq phminposuw pinsrb pinsrd pinsrq pmaxsb pmaxsd pmaxud pmaxuw pminsb pminsd pminud pminuw pmovsxbw pmovsxbd pmovsxbq pmovsxwd pmovsxwq pmovsxdq pmovzxbw pmovzxbd pmovzxbq pmovzxwd pmovzxwq pmovzxdq pmuldq pmulld ptest roundpd roundps roundsd roundss",
    "sse4.2": "crc32 pcmpestri pcmpestrm pcmpistri pcmpistrm pcmpgtq",
    "popcnt": "popcnt",
    "lzcnt": "lzcnt",
    "bmi": "andn bextr blsi blsmsk blsr bzhi mulx pdep pext rorx sarx shlx shrx",
    "movbe": "movbe",
    "cx16": "cmpxchg16b",
    "rtm": "xbegin xend xabort xtest",
    "xsave": "xgetbv xsave xsave64 xsavec xsavec64 xsaveopt xsaveopt64 xsaves xsaves64 xrstor xrstor64 xrstors xrstors64",
    "adx": "adcx adox",
    "aes": "aesenc aesenclast aesdec aesdeclast aesimc aeskeygenassist pclmulqdq",
    "sha": "sha1rnds4 sha1nexte sha1msg1 sha1msg2 sha256rnds2 sha256msg1 sha256msg2",
    "rdrand": "rdrand rdseed",
    "pku": "rdpkru wrpkru",
}
MNEMONIC = {m: ext for ext, ms in EXT.items() for m in ms.split()}

# Functions allowed to contain them: each is reached only after a run-time
# CPUID check. Patterns match the demangled name without its hash.
ALLOWED = [
    # string_abi #[target_feature] kernels; callers check the CPU first.
    r"frankenlibc_abi::string_abi::(copy_unaligned_64|raw_avx512_copy|raw_avx512_copy_backward"
    r"|raw_avx_copy|raw_avx_copy_backward|raw_avx_copy_backward_disjoint|raw_avx_copy_forward"
    r"|raw_avx_memset|memcmp_avx2|scan_c_string_for_byte_avx2|scan_c_string_pshufb"
    r"|span_probe_cmpistri|span_probe_wide|span_probe_scan_bank)\b",
    # Kernels compiled a second time with AVX2(+FMA): avx2_fma_dispatch! (core
    # math) and avx2_dispatch! / scan_strcmp (string_abi).
    r"::avx2(_fma)?_twin(::<[^>]*>)?$",
    # fma/fmaf: the instruction behind is_x86_feature_detected!("fma").
    r"math_abi::hardware_fmaf?::fused$",
    # HTM fast path: RTM behind is_x86_feature_detected!("rtm").
    r"frankenlibc_abi::htm_fast_path::",
    # AVX/AVX2 libmvec wrappers: behind is_x86_feature_detected!("avx"/"avx2").
    r"libmvec_avx::",
    # CPU detection itself (std_detect, the hwcaps classifier, cpu guard).
    r"std_detect::detect::",
    r"hwcaps::detect\b",
    r"^__frankenlibc_cpu_guard_resolve$",
    # TLS descriptor trampoline (asm): xgetbv/xsave only after CPUID reports
    # XSAVE+OSXSAVE, fxsave otherwise.
    r"^frankenlibc_native_tlsdesc$",
    # Out-of-line core::arch intrinsics, called only from the kernels above.
    r"^core::core_arch::x86(_64)?::",
    # Dependencies with their own CPUID dispatch: libm's fma, sha2 & pure-Rust blake3 (cpufeatures).
    r"^libm::math::arch::x86::fma::",
    r"^sha2::sha(256|512)::x86_",
    r"^blake3::(avx2|sse41)::",
    # pkey_get/pkey_set: RDPKRU/WRPKRU only after the arguments validate, the
    # order glibc uses; a valid-key call faults without OSPKE under glibc too
    # (unistd_abi.rs, `pkey_arg_is_valid`). Not a dispatch: the caller asked.
    r"^pkey_(get|set)$",
]
allowed = [re.compile(p) for p in ALLOWED]

func = None
hits = {}
instructions = 0
header = re.compile(r"^[0-9a-f]+ <(.+)>:$")
insn = re.compile(r"^\s+[0-9a-f]+:\s+(?:(?:lock|rep|repe|repne|notrack|bnd|data16|cs|ds|ss|es|fs|gs)\s+)*([a-z0-9]+)\b")
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    m = header.match(line)
    if m:
        func = re.sub(r"::h[0-9a-f]{16}$", "", m.group(1))
        func = re.sub(r"\.(?:cold|llvm\.\d+)(?:\.\d+)?$", "", func)
        continue
    m = insn.match(line)
    if not m or func is None:
        continue
    instructions += 1
    mn = m.group(1)
    ext = MNEMONIC.get(mn)
    if ext is None and (mn.startswith("v") and mn not in ("verr", "verw")):
        ext = "avx"
    if ext is None and re.match(r"^k(mov|and|or|xor|not|shift|test|unpck|add)", mn):
        ext = "avx512"
    if ext:
        hits.setdefault(func, {}).setdefault(ext, 0)
        hits[func][ext] += 1

if not instructions:
    sys.exit("no instructions decoded for baseline ISA check")
print(f"decoded_instructions={instructions}")
bad = 0
for func in sorted(hits):
    ok = any(p.search(func) for p in allowed)
    exts = ",".join(f"{e}x{n}" for e, n in sorted(hits[func].items()))
    tag = "ok  " if ok else "FAIL"
    print(f"{tag} {func} [{exts}]")
    bad += 0 if ok else 1
print(f"functions_with_extensions={len(hits)} unlisted={bad}")
sys.exit(1 if bad else 0)
PY
then
  echo "FAIL: a function outside the dispatch allow-list uses non-baseline instructions"
  failures=$((failures + 1))
else
echo "PASS: every non-baseline instruction is inside a dispatch-guarded function"
fi
echo ""

echo "--- Check 1b: zero non-math_abi internal calls or GOT jumps to exported math symbols ---"
if ! python3 - "${work}/lib.dis" "${ROOT}/support_matrix.json" <<'PY'
import json
import re
import sys

with open(sys.argv[2], encoding="utf-8") as fh:
    sm = json.load(fh)
math_syms = {row["symbol"] for row in sm["symbols"] if row.get("module") == "math_abi"}
if not math_syms:
    sys.exit("empty math ABI inventory")

func = None
hdr = re.compile(r"^[0-9a-f]+ <(.+)>:$")
call_re = re.compile(
    r"\b(?:call|jmp)\s+(?:QWORD PTR \[rip\+0x[0-9a-f]+\]\s*#\s*[0-9a-f]+\s*<([^+>]+)|[0-9a-f]+\s+<([^+>]+))"
)
hits = []
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    m = hdr.match(line)
    if m:
        func = m.group(1)
        continue
    m = call_re.search(line)
    if m and func:
        tgt = (m.group(1) or m.group(2) or "").split("@")[0]
        if tgt in math_syms and func not in math_syms and not func.startswith("frankenlibc_abi::math_abi::"):
            hits.append((func, tgt, line.strip()))

for caller, tgt, raw in hits[:20]:
    print(f"FAIL {caller} -> {tgt}: {raw}")
print(f"math_abi_exports={len(math_syms)} non_math_abi_math_calls={len(hits)}")
sys.exit(1 if hits else 0)
PY
then
  echo "FAIL: non-math_abi code calls exported C math symbols"
  failures=$((failures + 1))
else
  echo "PASS: zero non-math_abi calls or GOT jumps to exported C math symbols"
fi
echo ""

echo "--- Check 2: runs on CPUs without the extensions (qemu-user) ---"
corpus_dir="${work}"
printf 'pear\napple\nfig\n' > "${corpus_dir}/sort.in"

# A failed fixture must not hide a separate guest program failure. In
# particular ld.so can ignore a preload and still return success from echo.
if ! python3 -B "${ROOT}/scripts/startup_workload.py" baseline-isa "${corpus_dir}" \
    "${QEMU}" "${LIB}" "${lib_sha}" "${TIMEOUT_SECONDS}" "${cpu_models[@]}"; then
  echo "FAIL: guest program output or interposition check failed"
  failures=$((failures + 1))
fi

# Collect all CPU results even when a completed suite reports failed cases.
# A setup error or absent report still stops the run immediately.
run_fixture_suite() {
  local label="$1" runner="$2" log="${corpus_dir}/fixtures-$1.log" rc=0
  FRANKENLIBC_LIB="${LIB}" FIXTURE_FILTER='fixture_*.c' FIXTURE_RUNNER="${runner}" TIMEOUT_SECONDS="${TIMEOUT_SECONDS}" \
      bash "${ROOT}/scripts/c_fixture_suite.sh" "${fixture_args[@]}" > "${log}" 2>&1 || rc=$?
  if (( rc )); then
    echo "check_baseline_isa: c_fixture_suite.sh (${label}) failed" >&2
    tail -n 20 "${log}" >&2
    if (( rc != 1 )); then exit 2; fi
    failures=$((failures + 1))
  fi
  local run_dir
  run_dir="$(sed -n 's/^run_dir=//p' "${log}")"
  if [[ -z "${run_dir}" || ! -f "${run_dir}/results.json" ]]; then
    echo "check_baseline_isa: c_fixture_suite.sh (${label}) produced no results" >&2
    tail -n 20 "${log}" >&2
    exit 2
  fi
  suite_results="${run_dir}/results.json"
  suite_status="${rc}"
  echo "fixture_results[${label}]=${suite_results}"
}

# An emulated CPU must change no fixture outcome. Each fixture/mode exit code,
# stdout, and stderr are compared with a successful native run of the same
# suite against the same library. Both runs must cover the entire spec.
run_fixture_suite native ""
native_results="${suite_results}"
native_status="${suite_status}"
fixture_args=(--reuse-dir "${fixture_args[1]:-$(dirname "${native_results}")/builds}")
echo "fixture_builds=${fixture_args[1]}"
for cpu in "${cpu_models[@]}"; do
  echo "[cpu=${cpu}] C fixture suite vs native"
  run_fixture_suite "${cpu}" "${QEMU} -cpu ${cpu}"
  cpu_results="${suite_results}"
  if (( native_status || suite_status )); then
    # Each failing suite is already counted. Never claim parity for failures.
    echo "cpu=${cpu} parity unavailable (native rc=${native_status}, guest rc=${suite_status})"
    continue
  fi
  if python3 - "${native_results}" "${cpu_results}" "${cpu}" "${ROOT}/tests/conformance/c_fixture_spec.json" \
      "${LIB}" "${lib_sha}" "${QEMU} -cpu ${cpu}" "${ROOT}/scripts/c_fixture_suite.sh" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(sys.argv[8]).parent))
from ws8_build import fixture_observation

spec = json.loads(Path(sys.argv[4]).read_text())
fixtures = {f["id"]: f for f in spec["fixtures"]}
expected = {(name, mode) for name in fixtures for mode in ("strict", "hardened")}
stress = "fixture_malloc_stress"

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def outcomes(path, runner):
    p = Path(path)
    run_dir = p.parent
    report = json.loads(p.read_text(encoding="utf-8"))
    if (report["lib_path"] != sys.argv[5] or report["lib_sha256"] != sys.argv[6] or report["runner"] != runner
            or report["spec_sha256"] != digest(Path(sys.argv[4])) or report["runner_sha256"] != digest(Path(sys.argv[8]))
            or report["fails"] or report["passes"] != len(expected)):
        raise SystemExit(f"{path}: wrong library or incomplete passing suite")
    builds = run_dir / "builds.json"
    if report["fixture_builds_sha256"] != digest(builds):
        raise SystemExit(f"{path}: fixture build record changed")
    records = json.loads(builds.read_bytes())
    out = {}
    for f in report["fixtures"]:
        name, mode = f["name"], f["mode"]
        if (name, mode) not in expected or (name, mode) in out or f["exit_code"] != 0 or f["pass"] is not True:
            raise SystemExit(f"{path}: duplicate or failed fixture {name} {mode}")
        if (f["binary_sha256"] != records[name]["executable_sha256"]
                or f["binary_sha256"] != digest(run_dir / "bin" / name)
                or f["source_sha256"] != records[name]["source_sha256"]):
            raise SystemExit(f"{path}: wrong fixture build for {name} {mode}")
        case_dir = run_dir / mode / name
        stdout = (case_dir / "stdout.txt").read_bytes()
        stderr = (case_dir / "stderr.txt").read_bytes()
        if hashlib.sha256(stdout).hexdigest() != f["stdout_sha256"]:
            raise SystemExit(f"{path}: stdout changed for {name} {mode}")
        if hashlib.sha256(stderr).hexdigest() != f["stderr_sha256"]:
            raise SystemExit(f"{path}: stderr changed for {name} {mode}")
        if (digest(case_dir / "runtime.jsonl") != f["runtime_sha256"]
                or digest(case_dir / "pid.txt") != f["pid_sha256"]):
            raise SystemExit(f"{path}: runtime evidence changed for {name} {mode}")
        try:
            fixture_observation(case_dir, fixtures[name], mode, sys.argv[5])
        except (OSError, ValueError) as exc:
            raise SystemExit(f"{path}: {name} {mode}: {exc}") from exc
        out[(name, mode)] = (f["exit_code"], stdout, stderr)
    if out.keys() != expected or report["total"] != len(expected):
        raise SystemExit(f"{path}: fixture set differs from spec: {sorted(out.keys() ^ expected)}")
    # Equal native and emulated failures do not establish realloc integrity.
    for mode in ("strict", "hardened"):
        want = b"fixture_malloc_stress: PASS (3 tests) checksum=7534576072275484270\n"
        if out.get((stress, mode)) != (0, want, b""):
            raise SystemExit(f"{path}: missing or failed {stress} {mode}: {out.get((stress, mode))!r}")
    return out, report["fixture_builds_sha256"]

native, native_build = outcomes(sys.argv[1], "")
emulated, guest_build = outcomes(sys.argv[2], sys.argv[7])
cpu = sys.argv[3]
if native_build != guest_build:
    raise SystemExit(f"cpu={cpu}: fixture builds differ from native")
changed = 0
for key in sorted(native.keys() | emulated.keys()):
    want, got = native.get(key), emulated.get(key)
    if want != got:
        changed += 1
        want_rc = want[0] if want else None
        got_rc = got[0] if got else None
        if want_rc != got_rc:
            print(f"  CHANGED {key[0]} mode={key[1]}: native rc={want_rc} cpu={cpu} rc={got_rc}")
        else:
            stream_diff = []
            if want[1] != got[1]:
                stream_diff.append("stdout")
            if want[2] != got[2]:
                stream_diff.append("stderr")
            print(f"  CHANGED {key[0]} mode={key[1]}: rc={got_rc} {', '.join(stream_diff)} differs on cpu={cpu}")
print(f"  runs={len(emulated)} unchanged={len(emulated) - changed} changed={changed}")
sys.exit(1 if changed else 0)
PY
  then
    echo "PASS: cpu=${cpu} every fixture exit code, stdout, and stderr match native"
  else
    echo "FAIL: cpu=${cpu} fixture outcomes or outputs differ from native"
    failures=$((failures + 1))
  fi
done
echo ""

if [[ -n "${V3_LIB}" ]]; then
  echo "--- Check 3: an x86-64-v3 build refuses pre-AVX2 CPUs instead of SIGILL ---"
  set +e
  env LD_PRELOAD="${V3_LIB}" "${QEMU}" -cpu Nehalem /bin/true 2> "${corpus_dir}/v3.stderr"
  rc=$?
  env LD_PRELOAD="${V3_LIB}" "${QEMU}" -cpu Haswell /bin/echo ok > /dev/null 2>&1
  rc_v3=$?
  set -e
  if [[ "${rc}" -eq 127 ]] && grep -q 'frankenlibc: this libfrankenlibc_abi.so was compiled for x86-64 extensions' "${corpus_dir}/v3.stderr"; then
    echo "PASS: Nehalem rc=127: $(head -c 200 "${corpus_dir}/v3.stderr")"
  else
    echo "FAIL: Nehalem rc=${rc} (want 127 and the refusal message): $(head -c 200 "${corpus_dir}/v3.stderr")"
    failures=$((failures + 1))
  fi
  if [[ "${rc_v3}" -eq 0 ]]; then
    echo "PASS: Haswell rc=0"
  else
    echo "FAIL: Haswell rc=${rc_v3}"
    failures=$((failures + 1))
  fi
  echo ""
fi

if [[ "$(sha256sum "${LIB}" | cut -d' ' -f1)" != "${lib_sha}" ]]; then
  echo "FAIL: library changed during baseline ISA checks"
  failures=$((failures + 1))
fi
if [[ -n "$measured" ]]; then
  if ! after="$(verify_measurement)" || [[ "$before" != "$after" ]]; then
    echo "FAIL: interposer measurement changed during baseline ISA checks"
    failures=$((failures + 1))
  fi
fi
if [[ "${failures}" -gt 0 ]]; then
  echo "check_baseline_isa: FAILED (${failures})"
  exit 1
fi
echo "check_baseline_isa: PASS"
