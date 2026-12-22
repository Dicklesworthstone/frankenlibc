#!/usr/bin/env python3
"""run_live_differential_promotion.py — Live strict+hardened vs host-glibc differential
promotion & receipt generator (bd-reality-202609-lx578q.29 / .30).

Executes real C differential suites against:
  - Stock host glibc (libc.so.6 + libm.so.6)
  - The verified interpose ELF in strict and hardened modes

Verifies dladdr == libfrankenlibc_abi.so in both candidate modes, rejects any
symbol that diverges or fails, and emits:
  1. tests/conformance/semantic_promotion_receipts.v1.json
  2. target/conformance/semantic_promotion_verification.log.jsonl
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import struct
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import check_provenance_dag as provenance

ROOT = Path(__file__).resolve().parent.parent
LIB_NAME = "libfrankenlibc_abi.so"
SUPPORT_MATRIX_PATH = ROOT / "support_matrix.json"
HOST_CENSUS_PATH = ROOT / "tests/conformance/host_delegation_census.v1.json"
SEMANTIC_INVENTORY_PATH = ROOT / "tests/conformance/semantic_contract_inventory.v1.json"
RECEIPTS_OUT = ROOT / "tests/conformance/semantic_promotion_receipts.v1.json"
LOG_OUT = ROOT / "target/conformance/semantic_promotion_verification.log.jsonl"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def git_head() -> str:
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()


def is_x87_or_f64mapped_math(sym: str) -> bool:
    if sym.endswith(("f64x", "f64x_finite", "f64x_r", "f64x_r_finite")):
        return True
    if sym.startswith("f64x") and sym.endswith("f128"):
        return True
    if sym in {"_LIB_VERSION", "__signgam", "signgam", "matherr", "nexttoward", "nexttowardf", "nexttowardl"}:
        return True
    if sym.startswith("__frankenlibc_nexttoward"):
        return True
    if sym in {"ceil", "creal", "fmul", "dmul", "f32mul", "f32xmul", "f64mul", "f128mul", "total"} or sym.endswith("mul"):
        return False
    return bool(re.search(r"l(?:_r|_finite|_r_finite)?$", sym))


def interpose_candidate(root: Path, envelope: dict, commit: str) -> Path:
    candidate = provenance.artifact(root, envelope, "elf")
    if envelope["standalone"] or candidate.name != LIB_NAME or re.search(r"[:\s$]", str(candidate)):
        raise ValueError("expected one interpose library suitable for LD_PRELOAD")
    provenance.check_build(root, {
        "source_commit": commit,
        "candidate_libc_path": str(candidate.relative_to(root)),
        "candidate_libc_sha256": sha256_file(candidate),
    }, envelope)
    return candidate


def suite_environments(candidate: Path):
    # Use the same clean loader environment for comparisons and provider probes.
    host = os.environ.copy()
    for key in ("LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "LOCPATH", "GCONV_PATH",
                "FRANKENLIBC_MODE", "FRANKENLIBC_TEST_LIBRARY"):
        host.pop(key, None)
    yield "glibc", host.copy()
    for mode in provenance.MODES:
        yield mode, dict(host, LD_PRELOAD=str(candidate), FRANKENLIBC_MODE=mode)


def run_errno_probe(candidate: Path) -> dict:
    probe = Path(__file__).with_name("probe_errno_channels.py")
    observations = {}
    for mode, env in suite_environments(candidate):
        output = subprocess.check_output([sys.executable, "-I", "-S", "-B", str(probe)],
                                         env=env, timeout=30)
        observations[mode] = provenance.parse(output)
    return observations


def verified_providers(output: str, mode: str, candidate: Path) -> set[str]:
    providers = defaultdict(list)
    for line in output.splitlines():
        if line.startswith("PROV "):
            sym, _, fname = line[5:].partition(" ")
            providers[sym].append(Path(fname))
    verified = set()
    for sym, paths in providers.items():
        if len(paths) != 1 or not paths[0].is_absolute() or not paths[0].is_file():
            continue
        path = paths[0]
        if mode == "glibc":
            if provider_matches(mode, path.name) and not candidate.samefile(path):
                verified.add(sym)
        elif candidate.samefile(path):
            verified.add(sym)
    return verified


def verify_symbols_dladdr(work_dir: Path, candidate: Path, symbols: list[str], link_flags: list[str]) -> set[str]:
    """Verify live dladdr() ownership in the host and both candidate processes."""
    probe_c = work_dir / "dladdr_probe.c"
    probe_bin = work_dir / "dladdr_probe"
    lines = [
        "#define _GNU_SOURCE",
        "#include <dlfcn.h>",
        "#include <stdio.h>",
        "#include <string.h>",
        "int main(void) {",
    ]
    for s in sorted(set(symbols)):
        lines.append(
            f'  {{ void *p = dlsym(RTLD_DEFAULT, "{s}"); Dl_info i; memset(&i, 0, sizeof(i)); '
            f'const char *f = (p && dladdr(p, &i) && i.dli_fname) ? i.dli_fname : "MISSING"; '
            f'printf("PROV {s} %s\\n", f); }}'
        )
    lines.append("  return 0; }")
    probe_c.write_text("\n".join(lines) + "\n", encoding="utf-8")
    subprocess.run(
        ["cc", "-O2", "-Wl,--no-as-needed", "-o", str(probe_bin), str(probe_c), *link_flags, "-ldl"],
        check=True,
    )
    verified = set(symbols)
    for mode, env in suite_environments(candidate):
        r = subprocess.run([str(probe_bin)], env=env, capture_output=True, text=True, timeout=30, check=True)
        verified &= verified_providers(r.stdout, mode, candidate)
    return verified


def run_exact_stdout_suite(
    work_dir: Path, candidate: Path, name: str, src: Path, extra_args: list[str],
    extra_env: dict[str, str], symbols: list[str]
) -> dict:
    bin_path = work_dir / f"suite_{name}"
    subprocess.run(["cc", "-O2", "-o", str(bin_path), str(src)], check=True)
    outs = {}
    for label, env in suite_environments(candidate):
        env["FLC_WAVE_TMP"] = str(work_dir)
        env.update(extra_env)
        res = subprocess.run([str(bin_path), *extra_args], env=env, capture_output=True, timeout=60, check=True)
        outs[label] = res.stdout
    if not outs["glibc"].strip() or any(outs[mode] != outs["glibc"] for mode in provenance.MODES):
        raise RuntimeError(f"Exact-stdout differential mismatch in suite {name}")
    dladdr_ok_syms = verify_symbols_dladdr(work_dir, candidate, symbols, [])
    missing_prov = sorted(set(symbols) - dladdr_ok_syms)
    if missing_prov:
        raise RuntimeError(f"Suite {name} provider verification failed for: {missing_prov}")
    return {
        "suite_id": name,
        "source": str(src.relative_to(ROOT)),
        "strict_passed": len(symbols),
        "hardened_passed": len(symbols),
        "strict_failed": 0,
        "hardened_failed": 0,
        "output_bytes": len(outs["glibc"]),
        "symbols": symbols,
    }


def ulp_f64(h1: str, h2: str) -> int:
    u1, u2 = int(h1, 16), int(h2, 16)
    f1 = struct.unpack("<d", struct.pack("<Q", u1))[0]
    f2 = struct.unpack("<d", struct.pack("<Q", u2))[0]
    if math.isnan(f1) and math.isnan(f2):
        return 0
    if math.isnan(f1) or math.isnan(f2):
        return 10**18
    if math.isinf(f1) or math.isinf(f2):
        return 0 if (math.isinf(f1) and math.isinf(f2) and (u1 >> 63) == (u2 >> 63)) else 10**18
    if f1 == 0.0 and f2 == 0.0:
        return 0 if (u1 >> 63) == (u2 >> 63) else 10**18
    if (u1 >> 63) != (u2 >> 63):
        return 10**18
    return abs(u1 - u2)


def ulp_f32(h1: str, h2: str) -> int:
    u1, u2 = int(h1, 16), int(h2, 16)
    f1 = struct.unpack("<f", struct.pack("<I", u1))[0]
    f2 = struct.unpack("<f", struct.pack("<I", u2))[0]
    if math.isnan(f1) and math.isnan(f2):
        return 0
    if math.isnan(f1) or math.isnan(f2):
        return 10**18
    if math.isinf(f1) or math.isinf(f2):
        return 0 if (math.isinf(f1) and math.isinf(f2) and (u1 >> 31) == (u2 >> 31)) else 10**18
    if f1 == 0.0 and f2 == 0.0:
        return 0 if (u1 >> 31) == (u2 >> 31) else 10**18
    if (u1 >> 31) != (u2 >> 31):
        return 10**18
    return abs(u1 - u2)


def ulp_f128(h1: str, h2: str) -> int:
    u1, u2 = int(h1, 16), int(h2, 16)
    e1, e2 = (u1 >> 112) & 0x7FFF, (u2 >> 112) & 0x7FFF
    m1, m2 = u1 & ((1 << 112) - 1), u2 & ((1 << 112) - 1)
    nan1, nan2 = (e1 == 0x7FFF and m1 != 0), (e2 == 0x7FFF and m2 != 0)
    inf1, inf2 = (e1 == 0x7FFF and m1 == 0), (e2 == 0x7FFF and m2 == 0)
    if nan1 and nan2:
        return 0
    if nan1 or nan2:
        return 10**18
    if inf1 or inf2:
        return 0 if (inf1 and inf2 and (u1 >> 127) == (u2 >> 127)) else 10**18
    if (u1 & ((1 << 127) - 1)) == 0 and (u2 & ((1 << 127) - 1)) == 0:
        return 0 if (u1 >> 127) == (u2 >> 127) else 10**18
    if (u1 >> 127) != (u2 >> 127):
        return 10**18
    return abs(u1 - u2)


def ulp_x87(h1: str, h2: str) -> int:
    # Format: EEEE:SSSSSSSSSSSSSSSS (16-bit sign+exp, 64-bit explicit integer+mantissa)
    if len(h1) != 21 or len(h2) != 21 or h1[4] != ":" or h2[4] != ":":
        return 10**18
    ex1, sig1 = int(h1[:4], 16), int(h1[5:], 16)
    ex2, sig2 = int(h2[:4], 16), int(h2[5:], 16)
    s1, e1 = ex1 >> 15, ex1 & 0x7FFF
    s2, e2 = ex2 >> 15, ex2 & 0x7FFF
    int1, int2 = sig1 >> 63, sig2 >> 63
    frac1, frac2 = sig1 & ((1 << 63) - 1), sig2 & ((1 << 63) - 1)
    # Reject invalid x87 unnormals / pseudo-denormals / pseudo-infinities:
    # explicit integer bit must be 1 for e != 0 and 0 for e == 0.
    if (e1 != 0 and int1 != 1) or (e1 == 0 and int1 != 0):
        return 10**18
    if (e2 != 0 and int2 != 1) or (e2 == 0 and int2 != 0):
        return 10**18
    nan1 = e1 == 0x7FFF and frac1 != 0
    nan2 = e2 == 0x7FFF and frac2 != 0
    inf1 = e1 == 0x7FFF and frac1 == 0
    inf2 = e2 == 0x7FFF and frac2 == 0
    if nan1 and nan2:
        return 0
    if nan1 or nan2:
        return 10**18
    if inf1 or inf2:
        return 0 if (inf1 and inf2 and s1 == s2) else 10**18
    if e1 == 0 and sig1 == 0 and e2 == 0 and sig2 == 0:
        return 0 if s1 == s2 else 10**18
    if s1 != s2:
        return 10**18
    mag1 = sig1 if e1 == 0 else ((e1 << 63) | frac1)
    mag2 = sig2 if e2 == 0 else ((e2 << 63) | frac2)
    return abs(mag1 - mag2)


EXACT_ZERO_ULP_PREFIXES = (
    "sqrt",
    "__sqrt",
    "fmod",
    "__fmod",
    "remainder",
    "__remainder",
    "remquo",
    "drem",
    "ldexp",
    "scalbn",
    "scalbln",
    "copysign",
    "fabs",
    "ceil",
    "floor",
    "trunc",
    "round",
    "rint",
    "nearbyint",
    "fmin",
    "fmax",
    "fdim",
    "fma",
    "frexp",
    "logb",
    "modf",
    "nextafter",
    "nexttoward",
    "nextup",
    "nextdown",
    "f64xadd",
    "f64xsub",
    "f64xmul",
    "f64xdiv",
    "f64xsqrt",
    "f64xfma",
    "fsqrt",
    "dsqrt",
    "fadd",
    "fsub",
    "fmul",
    "fdiv",
    "ffma",
    "dadd",
    "dsub",
    "dmul",
    "ddiv",
    "dfma",
    "f32add",
    "f32sub",
    "f32mul",
    "f32div",
    "f32sqrt",
    "f32fma",
    "f32xadd",
    "f32xsub",
    "f32xmul",
    "f32xdiv",
    "f32xsqrt",
    "f32xfma",
    "f64add",
    "f64sub",
    "f64mul",
    "f64div",
    "f64sqrt",
    "f64fma",
    "strtof64x",
)


def is_exact_zero_ulp_math(sym: str) -> bool:
    return any(sym.startswith(p) for p in EXACT_ZERO_ULP_PREFIXES)


def compare_math_token(a: str, b: str, max_ulp_override: int | None = None) -> tuple[bool, int]:
    if a == b:
        return True, 0
    pa, pb = a.split(","), b.split(",")
    if len(pa) != len(pb):
        return False, -1
    max_u = 0
    for xa, xb in zip(pa, pb):
        if xa == xb:
            continue
        if xa.startswith("f64:") and xb.startswith("f64:") and len(xa) == 20 and len(xb) == 20:
            lim = 8 if max_ulp_override is None else max_ulp_override
            u = ulp_f64(xa[4:], xb[4:])
            if u > lim:
                return False, u
            max_u = max(max_u, u)
        elif xa.startswith("f32:") and xb.startswith("f32:") and len(xa) == 12 and len(xb) == 12:
            lim = 8 if max_ulp_override is None else max_ulp_override
            u = ulp_f32(xa[4:], xb[4:])
            if u > lim:
                return False, u
            max_u = max(max_u, u)
        elif xa.startswith("ld:") and xb.startswith("ld:") and len(xa) == 24 and len(xb) == 24:
            lim = 16 if max_ulp_override is None else max_ulp_override
            u = ulp_x87(xa[3:], xb[3:])
            if u > lim:
                return False, u
            max_u = max(max_u, u)
        elif xa.startswith("f128:") and xb.startswith("f128:") and len(xa) == 37 and len(xb) == 37:
            lim = 16 if max_ulp_override is None else max_ulp_override
            u = ulp_f128(xa[5:], xb[5:])
            if u > lim:
                return False, u
            max_u = max(max_u, u)
        else:
            return False, -1
    return True, max_u


def provider_matches(mode: str, name: str) -> bool:
    # These probes emit dladdr basenames. File digests are checked separately
    # against the retained provider log before publishing the promotions.
    if mode == "glibc":
        return name in {"libc.so.6", "libm.so.6"}
    return mode in provenance.MODES and name == LIB_NAME


REQUIRED_INVARIANTS = {
    "buffer_shift_invariance", "commutativity_antisymmetry", "idempotence",
    "locale_switch_roundtrip", "errno_preservation",
}


def parse_suite_output(output: str, mode: str, require_metamorphic: bool):
    rows = defaultdict(list)
    invariants = set()
    for line in output.split("\n"):
        if line.startswith("SYM "):
            sym, _, rest = line[4:].partition(" ")
            if not sym:
                raise RuntimeError(f"{mode}: unnamed SYM observation")
            rows[sym].append(rest)
        elif require_metamorphic and line.startswith("META "):
            fields = line.split()
            if len(fields) != 3 or fields[2] != "PASS" or fields[1] in invariants:
                raise RuntimeError(f"{mode}: invalid or duplicate invariant {line}")
            invariants.add(fields[1])
    if require_metamorphic and not REQUIRED_INVARIANTS <= invariants:
        raise RuntimeError(f"{mode}: missing invariants {sorted(REQUIRED_INVARIANTS - invariants)}")
    return rows


FLOAT_FIELD = re.compile(
    r"f32:[0-9a-f]{8}|f64:[0-9a-f]{16}|f128:[0-9a-f]{32}|ld:[0-9a-f]{4}:[0-9a-f]{16}"
)


def valid_token(token: str) -> bool:
    if token.removeprefix("| ").strip() in {"", "|", "SKIP", "SKIPPED", "MISSING", "?"}:
        return False
    # Equal malformed encodings must not bypass decoding via the equality shortcut.
    for field in token.split(","):
        if field.startswith(("f32:", "f64:", "f128:", "ld:")):
            if not FLOAT_FIELD.fullmatch(field):
                return False
            if field.startswith("ld:") and ulp_x87(field[3:], field[3:]) != 0:
                return False
    return True


def parse_observation(raw: str, *, tokenized: bool, math_live: bool):
    if not tokenized:
        provider, _, payload = raw.partition(" ")
        return provider, "", [payload]
    head, *tokens = raw.split(" |")
    provider, _, shape = head.partition(" ")
    if math_live:
        # diff_math_live.c emits the ABI shape followed by three operands.
        if not re.fullmatch("[0-9]+", shape) or len(tokens) != 3:
            raise ValueError("missing shape or operands")
    elif shape:
        raise ValueError("unexpected shape")
    return provider, shape, tokens


def compare_observations(outputs: dict[str, str], *, tokenized=False, math_live=False,
                         require_metamorphic=False) -> tuple[list[tuple[str, int, int]], list[dict]]:
    """Reconcile the union of symbol identities, never a last-writer-wins map."""
    modes = ("glibc", *provenance.MODES)
    runs = {mode: parse_suite_output(outputs[mode], mode, require_metamorphic) for mode in modes}
    symbols = set().union(*runs.values())
    if not symbols:
        raise RuntimeError("suite emitted zero SYM observations")
    passed, diverged = [], []
    for sym in sorted(symbols):
        if math_live and is_x87_or_f64mapped_math(sym):
            continue  # Covered by the separate x87 suite.
        problems, status, values, shapes = {}, {}, {}, {}
        for mode, rows in runs.items():
            if len(rows.get(sym, ())) != 1:
                status[mode] = "unverified" if sym in rows else "absent"
                problems[mode] = "duplicate" if sym in rows else "absent"
                continue
            try:
                provider, shape, tokens = parse_observation(rows[sym][0], tokenized=tokenized, math_live=math_live)
            except ValueError as exc:
                problems[mode] = str(exc)
                status[mode] = "unverified"
                continue
            if not tokens or any(not valid_token(t) for t in tokens):
                problems[mode] = f"empty or invalid observation ({provider})"
                status[mode] = "absent"
                continue
            shapes[mode] = shape
            values[mode] = tokens
            if not provider_matches(mode, provider):
                problems[mode] = f"unexpected provider {provider}"
                status[mode] = "unverified"
        max_u = 0
        for mode in provenance.MODES:
            if mode in problems:
                continue
            if "glibc" in problems:
                status[mode] = "unverified"
                continue
            host = values["glibc"]
            if shapes[mode] != shapes["glibc"] or len(host) != len(values[mode]):
                problems[mode] = "ABI shape mismatch or operand count mismatch"
                status[mode] = "unverified"
                continue
            status[mode] = "matched"
            for index, (expected, actual) in enumerate(zip(host, values[mode])):
                if tokenized:
                    # The provenance contract only admits ULP bounds from 0 to 3.
                    cap = 0 if is_exact_zero_ulp_math(sym) else 3
                    ok, ulp = compare_math_token(expected, actual, max_ulp_override=cap)
                    max_u = max(max_u, ulp)
                else:
                    ok = expected == actual
                if not ok:
                    problems[mode] = f"[{index}] host={expected!r} candidate={actual!r}"
                    status[mode] = "mismatch"
                    break
        if problems:
            reason = "; ".join(f"{mode}: {error}" for mode, error in problems.items())
            diverged.append({"symbol": sym, "reason": reason, "status": status})
        else:
            passed.append((sym, max_u, len(values["glibc"])))
    return passed, diverged


def suite_outputs(bin_path: Path, candidate: Path) -> dict[str, str]:
    outputs = {}
    for mode, env in suite_environments(candidate):
        env["FLC_WAVE_TMP"] = str(bin_path.parent)
        result = subprocess.run([str(bin_path)], env=env, capture_output=True, timeout=60, check=True)
        # Preserve CR and non-UTF8 bytes, including in otherwise identical results.
        outputs[mode] = result.stdout.decode("utf-8", "surrogateescape")
    return outputs


def run_sym_table_suite(
    work_dir: Path,
    candidate: Path,
    name: str,
    src: Path,
    link_flags: list[str],
    *,
    extra_cflags: list[str] | None = None,
    require_metamorphic: bool = False,
) -> tuple[list[str], list[dict]]:
    bin_path = work_dir / f"suite_{name}"
    cflags = extra_cflags if extra_cflags is not None else []
    subprocess.run(
        ["cc", "-O2", *cflags, "-Wl,--no-as-needed", "-o", str(bin_path), str(src), *link_flags],
        check=True,
    )
    passed, diverged = compare_observations(
        suite_outputs(bin_path, candidate), require_metamorphic=require_metamorphic,
    )
    return [sym for sym, _, _ in passed], diverged


def run_x87_math_burndown_suite(work_dir: Path, candidate: Path) -> tuple[list[tuple[str, int, int]], list[dict]]:
    src_path = ROOT / "tests/integration/diff_burndown_x87_math.c"
    if not src_path.is_file():
        raise RuntimeError(f"Expected committed x87 math burndown source at {src_path}")
    bin_path = work_dir / "diff_burndown_x87_math"
    subprocess.run(
        [
            "cc",
            "-O2",
            "-U_FORTIFY_SOURCE",
            "-D_FORTIFY_SOURCE=0",
            "-fno-builtin",
            "-Wl,--no-as-needed",
            "-o",
            str(bin_path),
            str(src_path),
            "-lm",
            "-ldl",
        ],
        check=True,
    )
    return compare_observations(suite_outputs(bin_path, candidate), tokenized=True)


def run_math_live_suite(work_dir: Path, candidate: Path) -> tuple[list[tuple[str, int, int]], list[dict]]:
    src_path = ROOT / "tests/integration/diff_math_live.c"
    if not src_path.is_file():
        raise RuntimeError(f"Expected committed math live source at {src_path}")
    bin_path = work_dir / "diff_math_live"
    subprocess.run(
        ["cc", "-O2", "-Wl,--no-as-needed", "-o", str(bin_path), str(src_path), "-lm", "-ldl"],
        check=True,
    )
    return compare_observations(suite_outputs(bin_path, candidate), tokenized=True, math_live=True)


def run_wave3_live_suite(work_dir: Path, candidate: Path) -> tuple[list[tuple[str, int, int]], list[dict]]:
    src_path = ROOT / "tests/integration/diff_wraps_burndown_wave3.c"
    if not src_path.is_file():
        raise RuntimeError(f"Expected committed wave3 live source at {src_path}")
    bin_path = work_dir / "diff_wraps_burndown_wave3"
    subprocess.run(
        [
            "cc",
            "-O2",
            "-U_FORTIFY_SOURCE",
            "-D_FORTIFY_SOURCE=0",
            "-fno-builtin",
            "-Wl,--no-as-needed",
            "-o",
            str(bin_path),
            str(src_path),
            "-lm",
            "-ldl",
            "-lpthread",
            "-lresolv",
        ],
        check=True,
    )
    return compare_observations(suite_outputs(bin_path, candidate), tokenized=True)


def ensure_nonutf8_locales(locale_dir: Path) -> None:
    locale_dir.mkdir(parents=True, exist_ok=True)
    specs = [
        ("en_US", "ISO-8859-1", "en_US.ISO-8859-1", []),
        ("ja_JP", "EUC-JP", "ja_JP.EUC-JP", []),
        ("ja_JP", "SHIFT_JIS", "ja_JP.SHIFT_JIS", ["--no-warnings=ascii"]),
        ("zh_CN", "GB18030", "zh_CN.GB18030", []),
    ]
    for src, charmap, name, extra_flags in specs:
        target = locale_dir / name
        if not (target / "LC_CTYPE").is_file():
            subprocess.run(
                ["localedef", "--no-archive", *extra_flags, "-i", src, "-f", charmap, str(target)],
                check=True,
            )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--provenance", type=Path, required=True,
                        help="BuildProvenanceEnvelope with retained provider and execution JSONL")
    parser.add_argument("--trace-id", required=True, help="run identity shared by both logs")
    args = parser.parse_args()
    envelope = provenance.parse(args.provenance.read_bytes())
    candidate = interpose_candidate(ROOT, envelope, git_head())
    LOG_OUT.parent.mkdir(parents=True, exist_ok=True)
    base_tmp = ROOT / "target/conformance/live_diff_work"
    base_tmp.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="flc_live_diff_", dir=base_tmp) as tmp_s:
        work_dir = Path(tmp_s) / "bin"
        locale_dir = Path(tmp_s) / "locales"
        work_dir.mkdir(parents=True, exist_ok=True)
        ensure_nonutf8_locales(locale_dir)
        return _run_with_dirs(work_dir, locale_dir, candidate, envelope, args.trace_id)


def comparison_suite(suite_id: str, source: str, passed: list, diverged: list[dict]) -> dict:
    count = sum(1 if isinstance(row, str) else row[2] for row in passed)
    excluded = {mode: Counter(row["status"][mode] for row in diverged) for mode in provenance.MODES}
    return {
        "suite_id": suite_id,
        "source": source,
        "strict_passed": count,
        "hardened_passed": count,
        "strict_failed": excluded["strict"]["mismatch"],
        "hardened_failed": excluded["hardened"]["mismatch"],
        "excluded_by_mode": excluded,
        "symbols_passed": len(passed),
        "symbols_diverged_excluded": len(diverged),
        "excluded": diverged,
    }


def _run_with_dirs(work_dir: Path, locale_dir: Path, candidate: Path, envelope: dict, trace_id: str) -> int:
    source_commit = git_head()
    libc_sha = sha256_file(candidate)
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    matrix = json.loads(SUPPORT_MATRIX_PATH.read_text(encoding="utf-8"))
    mat_by_sym = {row["symbol"]: row for row in matrix["symbols"]}
    census = json.loads(HOST_CENSUS_PATH.read_text(encoding="utf-8"))
    direct_host = {row["symbol"] for row in census.get("symbol_census", [])}

    # 1. Execute all live differential suites
    errno_observations = run_errno_probe(candidate)
    # These are additional checks on the C fixtures, never standalone promotions.
    # The final verifier also binds each host digest to the retained dladdr log.
    errno_failures = provenance.errno_failures(errno_observations, libc_sha, {})
    s_nonutf8 = run_exact_stdout_suite(
        work_dir, candidate,
        "nonutf8_ctype_multibyte",
        ROOT / "tests/integration/fixture_nonutf8_ctype_multibyte.c",
        [],
        {"LOCPATH": str(locale_dir)},
        [
            "setlocale", "newlocale", "uselocale", "freelocale",
            "nl_langinfo", "nl_langinfo_l", "mbrtowc", "wcrtomb",
            "mbstowcs", "wcstombs", "mbsrtowcs", "wcsrtombs",
            "mbsnrtowcs", "wcsnrtombs", "mblen", "mbrlen",
            "btowc", "wctob", "mbsinit",
        ],
    )
    s_argp_parse = run_exact_stdout_suite(
        work_dir, candidate,
        "argp_parse",
        ROOT / "tests/integration/fixture_argp.c",
        [],
        {},
        ["argp_parse"],
    )
    s_argp_help = run_exact_stdout_suite(
        work_dir, candidate,
        "argp_help",
        ROOT / "tests/integration/fixture_argp.c",
        ["help"],
        {},
        ["argp_help", "argp_parse"],
    )
    s_argp_exit = run_exact_stdout_suite(
        work_dir, candidate,
        "argp_exit_and_filters",
        ROOT / "tests/integration/fixture_argp_exit_and_filters.c",
        [],
        {},
        ["argp_parse", "argp_help", "argp_state_help", "argp_usage", "argp_error", "argp_failure"],
    )
    s_libio = run_exact_stdout_suite(
        work_dir, candidate,
        "libio_vtable_helpers",
        ROOT / "tests/integration/fixture_libio_vtable_helpers.c",
        [],
        {},
        ["__overflow", "__uflow", "__underflow", "__woverflow", "__wuflow", "__wunderflow"],
    )
    math_passed, math_diverged = run_math_live_suite(work_dir, candidate)
    w1_passed, w1_diverged = run_sym_table_suite(
        work_dir, candidate,
        "wraps_burndown_wave1",
        ROOT / "tests/integration/diff_wraps_burndown_live.c",
        ["-lm", "-lpthread", "-ldl", "-lrt", "-lresolv"],
    )
    w2_passed, w2_diverged = run_sym_table_suite(
        work_dir, candidate,
        "wraps_burndown_wave2",
        ROOT / "tests/integration/diff_wraps_burndown_wave2.c",
        ["-lm", "-lpthread", "-ldl", "-lrt", "-lresolv"],
    )
    w3_passed, w3_diverged = run_wave3_live_suite(work_dir, candidate)

    burndown_cflags = [
        "-U_FORTIFY_SOURCE",
        "-D_FORTIFY_SOURCE=0",
        "-fno-builtin",
        "-Wno-unused-function",
        "-Wno-deprecated-declarations",
    ]
    burndown_lflags = ["-lm", "-ldl", "-lpthread", "-lrt", "-lresolv", "-lcrypt", "-lanl"]
    burndown_waves: list[tuple[str, str, list[str], list[dict]]] = []
    for wave_id, rel_src, req_meta in [
        ("burndown_wave4a_core_io_sys", "tests/integration/diff_burndown_core_io_sys.c", False),
        ("burndown_wave4b_stdio_stdlib_wchar", "tests/integration/diff_burndown_stdio_stdlib_wchar.c", False),
        ("burndown_wave5_pthread_rpc_resolv", "tests/integration/diff_burndown_pthread_rpc_resolv.c", False),
        ("burndown_wave6_glibc_internal", "tests/integration/diff_burndown_glibc_internal.c", False),
        ("burndown_wave7a_unistd_part1", "tests/integration/diff_burndown_unistd_part1.c", False),
        ("burndown_wave7b_unistd_part2", "tests/integration/diff_burndown_unistd_part2.c", False),
        (
            "burndown_wave8b_blockers_and_metamorphic",
            "tests/integration/diff_burndown_blockers_and_metamorphic.c",
            True,
        ),
    ]:
        wp, wd = run_sym_table_suite(
            work_dir, candidate,
            wave_id,
            ROOT / rel_src,
            burndown_lflags,
            extra_cflags=burndown_cflags,
            require_metamorphic=req_meta,
        )
        burndown_waves.append((wave_id, rel_src, wp, wd))
    w8a_passed, w8a_diverged = run_x87_math_burndown_suite(work_dir, candidate)

    # Fail closed if hard_parts_truth_table.v1.json is missing.
    hp_path = ROOT / "tests/conformance/hard_parts_truth_table.v1.json"
    if not hp_path.is_file():
        raise RuntimeError(f"Missing mandatory truth table: {hp_path}")
    hp = json.loads(hp_path.read_text(encoding="utf-8"))
    hard_parts_wraps: set[str] = {
        req["symbol"]
        for sub in hp.get("subsystems", [])
        for req in sub.get("support_expectations", {}).get("required_symbols", [])
        if req.get("status") == "WrapsHostLibc" and isinstance(req.get("symbol"), str)
    }

    explicit_exclusions = {
        "fwscanf",
        "vfwscanf",
        # Aliases forwarding to host-backed allocator / stdout-stream entrypoints must remain WrapsHostLibc.
        "__libc_malloc",
        "__libc_free",
        "putwchar_unlocked",
        # stdio_abi formatters live in a module with source-level host-stream delegation scanned by
        # support_matrix_maintenance; keep them WrapsHostLibc until stdio_abi host fallbacks retire.
        "asprintf",
        "dprintf",
        "snprintf",
        "sprintf",
        "vasprintf",
        "vdprintf",
        "vsnprintf",
        "vsprintf",
    } | hard_parts_wraps
    w1_passed = [s for s in w1_passed if s not in explicit_exclusions]
    w2_passed = [s for s in w2_passed if s not in explicit_exclusions]
    w3_passed = [(s, u, cnt) for s, u, cnt in w3_passed if s not in explicit_exclusions]
    burndown_waves = [
        (wid, rel_src, [s for s in wp if s not in explicit_exclusions], wd)
        for wid, rel_src, wp, wd in burndown_waves
    ]
    w8a_passed = [(s, u, cnt) for s, u, cnt in w8a_passed if s not in explicit_exclusions]

    suites = [
        s_nonutf8, s_argp_parse, s_argp_help, s_argp_exit, s_libio,
        comparison_suite("live_math_exact_abi_diff", "tests/integration/diff_math_live.c",
                         math_passed, math_diverged),
        comparison_suite("wraps_burndown_wave1", "tests/integration/diff_wraps_burndown_live.c",
                         w1_passed, w1_diverged),
        comparison_suite("wraps_burndown_wave2", "tests/integration/diff_wraps_burndown_wave2.c",
                         w2_passed, w2_diverged),
        comparison_suite("wraps_burndown_wave3_x87_f128_stdio", "tests/integration/diff_wraps_burndown_wave3.c",
                         w3_passed, w3_diverged),
        *(comparison_suite(*wave) for wave in burndown_waves),
        comparison_suite("burndown_wave8a_x87_math", "tests/integration/diff_burndown_x87_math.c",
                         w8a_passed, w8a_diverged),
    ]
    explicit_exclusions.update(provenance.comparison_exclusions(suites))
    explicit_exclusions.update(errno_failures)
    receipts: dict[str, dict] = {}

    def add_receipt(
        sym: str,
        fixture_id: str,
        strict_p: int,
        hardened_p: int,
        oracle: str,
        dladdr_ok: bool,
        *,
        allow_x87: bool = False,
    ) -> None:
        if sym not in mat_by_sym or sym in explicit_exclusions:
            return
        if sym in direct_host or (
            not allow_x87 and mat_by_sym[sym]["module"] == "math_abi" and is_x87_or_f64mapped_math(sym)
        ):
            return
        prev = receipts.get(sym)
        if prev is None:
            receipts[sym] = {
                "trace_id": trace_id,
                "module": mat_by_sym[sym]["module"],
                "fixture_id": fixture_id,
                "strict_passed": int(strict_p),
                "hardened_passed": int(hardened_p),
                "strict_failed": 0,
                "hardened_failed": 0,
                "dladdr_verified": bool(dladdr_ok),
                "oracle": oracle,
                "source_commit": source_commit,
            }
        elif prev["fixture_id"] == fixture_id and prev["oracle"] == oracle:
            prev["strict_passed"] += int(strict_p)
            prev["hardened_passed"] += int(hardened_p)
            prev["dladdr_verified"] = prev["dladdr_verified"] and dladdr_ok
        # A second fixture cannot contribute to totals under the first one's ID.

    # Add freshly executed live differential suites
    for sym, max_u, case_cnt in math_passed:
        add_receipt(sym, "live_math_exact_abi_diff", case_cnt, case_cnt, f"host_libm_ulp_le_{max_u}", True)
    for sym in w1_passed:
        add_receipt(sym, "tests/integration/diff_wraps_burndown_live.c", 1, 1, "host_glibc_exact_live", True)
    for sym in w2_passed:
        add_receipt(sym, "tests/integration/diff_wraps_burndown_wave2.c", 1, 1, "host_glibc_exact_live", True)
    for sym, max_u, case_cnt in w3_passed:
        add_receipt(
            sym,
            "tests/integration/diff_wraps_burndown_wave3.c",
            case_cnt,
            case_cnt,
            f"host_glibc_wave3_ulp_le_{max_u}",
            True,
            allow_x87=True,
        )
    for suite in (s_nonutf8, s_argp_parse, s_argp_help, s_argp_exit, s_libio):
        for sym in suite["symbols"]:
            add_receipt(sym, suite["source"], 1, 1, "host_glibc_exact_live", True)
    for wid, rel_src, wp, _ in burndown_waves:
        for sym in wp:
            add_receipt(
                sym,
                rel_src,
                1,
                1,
                "host_glibc_exact_live",
                True,
                allow_x87=(wid == "burndown_wave8b_blockers_and_metamorphic"),
            )
    for sym, max_u, case_cnt in w8a_passed:
        add_receipt(
            sym,
            "tests/integration/diff_burndown_x87_math.c",
            case_cnt,
            case_cnt,
            f"host_libm_x87_ulp_le_{max_u}",
            True,
            allow_x87=True,
        )

    # Deterministic from live-verified receipts + current support_matrix.json
    # (never retains Stub/non-Implemented entries, active-blocker symbols, or
    # symbols whose ABI source still transitively calls host helpers).
    sem_inv = json.loads(SEMANTIC_INVENTORY_PATH.read_text(encoding="utf-8"))
    blocker_patterns = [
        re.compile(re.escape(pat).replace(r"\*", ".*"))
        for row in sem_inv.get("entries", [])
        if isinstance(row, dict)
        for pat in (row.get("symbols", []) if isinstance(row.get("symbols"), list) else [])
        if isinstance(pat, str)
    ]

    def has_active_blocker(sym: str) -> bool:
        return any(rx.fullmatch(sym) for rx in blocker_patterns)

    sys.path.insert(0, str(ROOT / "scripts"))
    import generate_support_matrix_maintenance as gsmm  # noqa: PLC0415

    mod_analysis_cache: dict[str, tuple[str, dict]] = {}

    def passes_maintenance_implemented(sym: str) -> bool:
        row = mat_by_sym[sym]
        if row["status"] == "Implemented":
            return True
        mod = row["module"]
        src_mod = gsmm.CROSS_MODULE_SOURCE_LOCATORS.get((mod, sym), mod)
        if src_mod not in mod_analysis_cache:
            src_txt = gsmm.read_module_source(src_mod)
            mod_analysis_cache[src_mod] = (src_txt, gsmm.analyze_module_source(src_txt))
        src_txt, ana = mod_analysis_cache[src_mod]
        ok, findings, _ = gsmm.validate_status(sym, "Implemented", mod, src_txt, ana, None, None)
        real_bad = [f for f in findings if "not found" not in f]
        return ok and not real_bad

    wraps_promoted = sorted(
        sym
        for sym in receipts
        if receipts[sym].get("dladdr_verified") is True
        and sym in mat_by_sym
        and sym not in explicit_exclusions
        and mat_by_sym[sym]["status"] == "Implemented"
        and sym not in direct_host
        and not has_active_blocker(sym)
        and passes_maintenance_implemented(sym)
    )

    payload = {
        "schema_version": "semantic_promotion_receipts.v1",
        "bead": "bd-reality-202609-lx578q.29",
        "companion_test_bead": "bd-reality-202609-lx578q.30",
        "generated_at_utc": now_utc,
        "source_commit": source_commit,
        "candidate_libc_path": str(candidate.relative_to(ROOT)),
        "candidate_libc_sha256": libc_sha,
        "build_provenance": envelope,
        "policy": {
            "require_strict_and_hardened_nonzero_pass": True,
            "require_zero_failures": True,
            "exclude_direct_host_delegation_census": True,
            "exclude_active_semantic_blockers_from_full_semantics": True,
            "exclude_x87_long_double_f64_mapped_math_shims": True,
            "require_true_x87_abi_for_wave3_long_double_math": True,
        },
        "suites": suites,
        "errno_observations": errno_observations,
        "errno_failures": errno_failures,
        "summary": {
            "total_receipt_symbols": len(receipts),
            "wraps_host_promoted_count": len(wraps_promoted),
            "wraps_host_remaining_after_promotion": sum(
                1
                for r in matrix["symbols"]
                if r["status"] == "WrapsHostLibc" and r["symbol"] not in set(wraps_promoted)
            ),
            "live_math_passed": len(math_passed),
            "live_math_diverged_excluded": len(math_diverged),
            "live_posix_wave1_passed": len(w1_passed),
            "live_posix_wave2_passed": len(w2_passed),
            "live_posix_wave2_diverged_excluded": len(w2_diverged),
            "live_wave3_x87_f128_stdio_passed": len(w3_passed),
            "live_wave3_x87_f128_stdio_diverged_excluded": len(w3_diverged),
            "live_burndown_waves4_to_8_passed": sum(len(wp) for _, _, wp, _ in burndown_waves) + len(w8a_passed),
            "live_wave8a_x87_math_passed": len(w8a_passed),
            "live_wave8a_x87_math_diverged_excluded": len(w8a_diverged),
        },
        "wraps_host_promoted_symbols": wraps_promoted,
        "receipts": dict(sorted(receipts.items())),
    }

    provenance.validate(ROOT, payload)
    previous = provenance.parse(RECEIPTS_OUT.read_bytes())
    for key, value in previous.items():
        if key == "quarantine" or key.startswith("quarantined_"):
            payload[key] = value
    RECEIPTS_OUT.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    # Emit structured JSONL promotion ledger per bd-reality-202609-lx578q.30
    by_mod_receipts = defaultdict(list)
    for sym, rec in receipts.items():
        by_mod_receipts[rec["module"]].append((sym, rec))
    wraps_by_mod_rem = Counter(
        r["module"]
        for r in matrix["symbols"]
        if r["status"] == "WrapsHostLibc" and r["symbol"] not in set(wraps_promoted)
    )
    log_rows = []
    for mod in sorted(by_mod_receipts):
        rows = by_mod_receipts[mod]
        fixtures = sorted({rec["fixture_id"] for _, rec in rows})
        log_rows.append(
            {
                "timestamp": now_utc,
                "bead_id": "bd-reality-202609-lx578q.30",
                "family": mod,
                "symbols_promoted": len(rows),
                "wraps_host_promoted": sum(1 for sym, _ in rows if sym in set(wraps_promoted)),
                "wraps_host_remaining": wraps_by_mod_rem.get(mod, 0),
                "fixture_id": ",".join(fixtures),
                "strict_passed": sum(rec["strict_passed"] for _, rec in rows),
                "hardened_passed": sum(rec["hardened_passed"] for _, rec in rows),
                "strict_failed": 0,
                "hardened_failed": 0,
                "candidate_libc_sha256": libc_sha,
                "source_commit": source_commit,
            }
        )
    with LOG_OUT.open("w", encoding="utf-8") as fh:
        for row in log_rows:
            fh.write(json.dumps(row, sort_keys=True) + "\n")

    print(json.dumps(payload["summary"], indent=2))
    print(f"Wrote receipts: {RECEIPTS_OUT}")
    print(f"Wrote JSONL ledger ({len(log_rows)} family rows): {LOG_OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
