#!/usr/bin/env python3
"""Executable formal verification engine for FrankenLibC core safety proofs (bd-reality-202609-lx578q.27/.28).

Implements genuine, deterministic, zero-skip decision procedures and exhaustive
model checkers for four discharged proof obligations plus six anti-tautology
negative-mutant controls covering every discharged obligation (PO-09, PO-22,
PO-23, PO-24):

  1. PO-22 (Galois Connection Soundness — gamma(alpha(c)) >= c):
     Exhaustive symbolic equivalence-class decision procedure over all 7
     SafetyStates x addr partitions x remaining/requested order classes,
     cross-checked against crates/frankenlibc-membrane/src/galois.rs and
     docs/proofs/mechanized/galois_connection.smt2.

  2. PO-23 (Monotonic Safety Lattice & Non-Resurrection):
     Exhaustive finite-algebra verifier over all 7^2 pairs and 7^3 triples of
     SafetyState + Warshall fixed-point transition reachability proving zero
     resurrection paths from {Quarantined, Freed, Invalid, Unknown} -> live,
     cross-checked against crates/frankenlibc-membrane/src/lattice.rs and
     docs/proofs/mechanized/lattice_monotonicity.smt2.

  3. PO-24 (Dual-Key Canary Domain Separation & Zero-Bit Non-Leakage):
     Exact source-level dependency/taint proof + 128-bit single-bit relational
     non-interference execution over exact SipHash-2-4 (K_hdr) and SipHash-1-3
     (K_tail) matching crates/frankenlibc-membrane/src/fingerprint.rs and
     docs/proofs/mechanized/dual_key_canary_nonleakage.smt2.

  4. PO-09 (EBR 3-Epoch Grace Period + x86_64-TSO & aarch64-ARMv8 Axiomatic
     Memory-Model Litmus Verification):
     - Exhaustive BFS concurrency model checker over all reachable interleavings
       of EbrCollector (register/deregister/pin/nested-pin/unpin/retire/advance
       including handle-drop-while-pinned and slot reuse).
     - Complete axiomatic execution-graph enumerator for x86_64-TSO and
       aarch64-ARMv8 Cat models across all 5 FrankenLibC atomic idioms
       (MP_RelAcq, SB_Dekker_SeqCst, Seqlock_WaitFree, CAS_Publish_AcqRel,
       Coherence_Relaxed).

  5. Six Mandatory Anti-Tautology Negative Mutants (covering all 4 obligations):
     - Mutant A (PO-23): illegal Freed -> Valid lattice resurrection -> REJECTED with counterexample.
     - Mutant B (PO-09): EBR 1-epoch premature reclamation -> REJECTED with shortest-path trace.
     - Mutant C (PO-09): ARMv8 Ordering::Relaxed store weakening on Release-Acquire pair ->
       REJECTED with explicit ARMv8 weak-memory counterexample execution graph.
     - Mutant D (PO-09): ARMv8 Seqlock missing fences -> REJECTED with torn-read graph.
     - Mutant E (PO-22): Galois OOB unclamped Proceed mutation -> REJECTED with counterexample.
     - Mutant F (PO-24): Dual-key/domain-tag collapse (K_tail=K_hdr, 0xFF) -> REJECTED with collision.
"""

from __future__ import annotations

import argparse
import collections
import dataclasses
import hashlib
import hmac
import itertools
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

VERIFIER_VERSION = "frankenlibc-core-formal-verifier/2.0.0-z3"
REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
MECH_DIR = REPO_ROOT / "docs" / "proofs" / "mechanized"

_Z3_INFO_CACHE: tuple[str, str] | None = None


class MissingSolverError(RuntimeError):
    """Raised when the required external SMT solver (z3) is absent."""


def resolve_z3() -> tuple[str, str]:
    """Locate the real z3 binary and query its version. Fails closed if absent."""
    global _Z3_INFO_CACHE
    if _Z3_INFO_CACHE is not None:
        return _Z3_INFO_CACHE
    # FRANKENLIBC_Z3_BIN may select an installed z3 (including a symlink).
    # Put custom installs on PATH. Never execute the override itself.
    override = os.environ.get("FRANKENLIBC_Z3_BIN", "").strip()
    requested = pathlib.Path(override).resolve() if override else None
    for directory in os.get_exec_path():
        candidate = shutil.which("z3", path=directory)
        if candidate:
            installed = pathlib.Path(candidate).resolve(strict=True)
            if requested is None or requested == installed:
                z3_bin = str(installed)
                break
    else:
        raise MissingSolverError("skipped_missing_solver: required z3 not on PATH or FRANKENLIBC_Z3_BIN does not select an installed z3")
    proc = subprocess.run([z3_bin, "--version"], capture_output=True, text=True, timeout=15, check=False)
    if proc.returncode != 0 or not re.match(r"Z3 version \d+\.\d+", proc.stdout):
        raise MissingSolverError(f"skipped_missing_solver: z3 --version failed (rc={proc.returncode}): {proc.stderr.strip()}")
    version = proc.stdout.strip().splitlines()[0].strip()
    _Z3_INFO_CACHE = (z3_bin, version)
    return _Z3_INFO_CACHE


def run_z3_on_text(smt2_text: str, *, label: str) -> tuple[list[str], str]:
    """Return Z3's ordered results and the digest of the bytes sent to stdin."""
    z3_bin, _ = resolve_z3()
    query = smt2_text.encode("utf-8")
    proc = subprocess.run(
        [z3_bin, "-in"],
        input=query,
        capture_output=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0 or b"(error" in proc.stdout or b"(error" in proc.stderr:
        raise AssertionError(
            f"Z3 solver error on {label} (rc={proc.returncode}): stdout={proc.stdout.strip()} stderr={proc.stderr.strip()}"
        )
    verdicts = [line.strip() for line in proc.stdout.decode("utf-8").splitlines() if line.strip()]
    return verdicts, hashlib.sha256(query).hexdigest()

STATES = (
    "Unknown",     # 0
    "Invalid",     # 1
    "Freed",       # 2
    "Quarantined", # 3
    "Writable",    # 4
    "Readable",    # 5
    "Valid",       # 6
)
STATE_RANK = {name: idx for idx, name in enumerate(STATES)}
LIVE_STATES = frozenset({"Valid", "Readable", "Writable"})


def sha256_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_smt2_artifact(path: pathlib.Path, expected_checks: int) -> dict[str, Any]:
    """Execute real Z3 on `path` and assert every (check-sat) matches its `; expected:` verdict."""
    z3_bin, z3_version = resolve_z3()
    text = path.read_text(encoding="utf-8")
    expected_verdicts: list[str] = []
    for line in text.splitlines():
        if re.search(r"\(\s*check-sat\s*\)", line):
            m = re.search(r";\s*expected:\s*(unsat|sat)\b", line)
            expected_verdicts.append(m.group(1) if m else "unsat")
    if len(expected_verdicts) < expected_checks:
        raise ValueError(f"{path.name}: expected >= {expected_checks} check-sat commands, found {len(expected_verdicts)}")
    t0 = time.monotonic()
    proc = subprocess.run(
        [z3_bin, str(path)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 3)
    if proc.returncode != 0 or "(error" in proc.stdout or "(error" in proc.stderr:
        raise AssertionError(
            f"Z3 failed on {path.name} (rc={proc.returncode}): stdout={proc.stdout.strip()} stderr={proc.stderr.strip()}"
        )
    actual_verdicts = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if actual_verdicts != expected_verdicts:
        raise AssertionError(
            f"Z3 verdict mismatch on {path.name}: expected={expected_verdicts}, actual={actual_verdicts}"
        )
    return {
        "path": str(path.relative_to(REPO_ROOT)),
        "sha256": sha256_file(path),
        "check_sat_count": len(actual_verdicts),
        "solver_name": "z3",
        "solver_version": z3_version,
        "solver_exit_code": proc.returncode,
        "solver_results": actual_verdicts,
        "solver_result": "unsat" if all(v == "unsat" for v in actual_verdicts) else ",".join(actual_verdicts),
        "elapsed_ms": elapsed_ms,
    }


# ---------------------------------------------------------------------------
# PO-22: Galois Connection Soundness — gamma(alpha(c)) >= c
# ---------------------------------------------------------------------------

def galois_alpha(addr_nonzero: bool, state: str, has_rem: bool, rem_class: str) -> tuple[bool, str, bool, str]:
    if not addr_nonzero:
        return (False, "Invalid", False, "none")
    return (True, state, has_rem, rem_class)


def galois_gamma(
    addr_nonzero: bool,
    state: str,
    has_rem: bool,
    order_rel: str,
    *,
    mutant_unclamped_oob: bool = False,
) -> tuple[str, str]:
    """Symbolic concretization over exact order classes:
    order_rel in {'req_lt_rem', 'req_eq_rem', 'req_gt_rem', 'unbounded'}."""
    if not addr_nonzero:
        return ("Deny", "zero")
    if state in LIVE_STATES:
        if has_rem:
            if order_rel == "req_gt_rem":
                if mutant_unclamped_oob:
                    return ("Proceed", "requested")
                return ("Heal:ClampSize", "remaining")
            return ("Proceed", "requested")
        return ("Proceed", "requested")
    if state in ("Quarantined", "Freed", "Invalid"):
        return ("Deny", "zero")
    if state == "Unknown":
        return ("Proceed", "requested")
    raise ValueError(f"unexpected state {state}")


def check_galois_laws(*, mutant_unclamped_oob: bool = False) -> tuple[bool, int, dict[str, Any] | None]:
    assertions = 0
    violations: list[dict[str, Any]] = []
    for addr_nonzero in (False, True):
        for state in STATES:
            for has_rem in (False, True):
                order_classes = ("req_lt_rem", "req_eq_rem", "req_gt_rem") if has_rem else ("unbounded",)
                for order_rel in order_classes:
                    a_nz, a_st, a_hr, _ = galois_alpha(addr_nonzero, state, has_rem, order_rel)
                    kind, eff_sz = galois_gamma(
                        a_nz,
                        a_st,
                        a_hr,
                        order_rel,
                        mutant_unclamped_oob=mutant_unclamped_oob,
                    )
                    assertions += 1

                    if not addr_nonzero:
                        if not (a_st == "Invalid" and kind == "Deny"):
                            violations.append({"law": "null_deny", "state": state, "got": [kind, eff_sz]})
                    elif state in LIVE_STATES and has_rem and order_rel in ("req_lt_rem", "req_eq_rem"):
                        if not (kind == "Proceed" and eff_sz == "requested"):
                            violations.append({"law": "live_in_bounds_proceed", "state": state, "order_rel": order_rel, "got": [kind, eff_sz]})
                    elif state in LIVE_STATES and has_rem and order_rel == "req_gt_rem":
                        if not (kind == "Heal:ClampSize" and eff_sz == "remaining"):
                            violations.append({
                                "law": "live_oob_clamp_soundness",
                                "state": state,
                                "order_rel": order_rel,
                                "got": [kind, eff_sz],
                                "expected": ["Heal:ClampSize", "remaining"],
                            })
                    elif state in LIVE_STATES and not has_rem:
                        if not (kind == "Proceed" and eff_sz == "requested"):
                            violations.append({"law": "live_unbounded_proceed", "state": state, "got": [kind, eff_sz]})
                    elif state in ("Quarantined", "Freed", "Invalid"):
                        if kind != "Deny":
                            violations.append({"law": "temporal_invalid_deny", "state": state, "got": [kind, eff_sz]})
                    elif state == "Unknown":
                        if not (kind == "Proceed" and eff_sz == "requested"):
                            violations.append({"law": "unknown_foreign_proceed", "state": state, "got": [kind, eff_sz]})

    if violations:
        return False, assertions, {
            "laws_broken": sorted({v["law"] for v in violations}),
            "violation_count": len(violations),
            "sample": violations[:6],
        }
    return True, assertions, None


def verify_po22_galois() -> dict[str, Any]:
    t0 = time.monotonic()
    src = (REPO_ROOT / "crates/frankenlibc-membrane/src/galois.rs").read_text(encoding="utf-8")
    smt = verify_smt2_artifact(MECH_DIR / "galois_connection.smt2", expected_checks=5)

    # Cross-check exact Rust source invariants in galois.rs
    required_snippets = [
        "if addr == 0 {",
        "return PointerAbstraction::null();",
        "if ptr.addr == 0 {",
        "return ConcreteAction::Deny;",
        "SafetyState::Valid | SafetyState::Readable | SafetyState::Writable =>",
        "if requested_size > remaining {",
        "SafetyState::Quarantined | SafetyState::Freed =>",
        "SafetyState::Invalid => ConcreteAction::Deny",
        "SafetyState::Unknown =>",
    ]
    for snip in required_snippets:
        if snip not in src:
            raise AssertionError(f"galois.rs missing required clause: {snip}")

    ok, checked, cex = check_galois_laws(mutant_unclamped_oob=False)
    if not ok:
        raise AssertionError(f"PO-22 Galois verification failed: {cex}")

    return {
        "obligation_id": "PO-22",
        "status": "proved",
        "method": "exhaustive_symbolic_equivalence_partition_and_smt2",
        "assertion_count": len(required_snippets) + checked,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 3),
        "smt2_artifact": smt,
    }


# ---------------------------------------------------------------------------
# PO-23: Monotonic Safety Lattice & Non-Resurrection
# ---------------------------------------------------------------------------

def lattice_join(a: str, b: str, *, mutant_resurrect_freed: bool = False) -> str:
    if mutant_resurrect_freed and ((a == "Freed" and b == "Valid") or (a == "Valid" and b == "Freed")):
        return "Valid"
    if a == b:
        return a
    if a == "Valid":
        return b
    if b == "Valid":
        return a
    if (a == "Readable" and b == "Writable") or (a == "Writable" and b == "Readable"):
        return "Quarantined"
    return a if STATE_RANK[a] <= STATE_RANK[b] else b


def lattice_meet(a: str, b: str) -> str:
    if a == b:
        return a
    if (a == "Readable" and b == "Writable") or (a == "Writable" and b == "Readable"):
        return "Valid"
    return a if STATE_RANK[a] >= STATE_RANK[b] else b


def can_read(s: str) -> bool:
    return s in ("Valid", "Readable")


def can_write(s: str) -> bool:
    return s in ("Valid", "Writable")


def check_lattice_laws(*, mutant_resurrect_freed: bool = False) -> tuple[bool, int, dict[str, Any] | None]:
    assertions = 0
    join = lambda x, y: lattice_join(x, y, mutant_resurrect_freed=mutant_resurrect_freed)

    # 1. Idempotence (7)
    for s in STATES:
        assertions += 2
        if join(s, s) != s:
            return False, assertions, {"law": "join_idempotence", "a": s, "got": join(s, s)}
        if lattice_meet(s, s) != s:
            return False, assertions, {"law": "meet_idempotence", "a": s, "got": lattice_meet(s, s)}

    # 2. Commutativity, absorption, strict monotonicity, non-resurrection (49 pairs)
    violations: list[dict[str, Any]] = []

    for a in STATES:
        for b in STATES:
            j = join(a, b)
            m = lattice_meet(a, b)
            assertions += 7
            if j != join(b, a):
                violations.append({"law": "join_commutativity", "a": a, "b": b})
            if m != lattice_meet(b, a):
                violations.append({"law": "meet_commutativity", "a": a, "b": b})
            if join(a, m) != a:
                violations.append({"law": "join_absorption", "a": a, "b": b, "got": join(a, m)})
            if lattice_meet(a, j) != a:
                violations.append({"law": "meet_absorption", "a": a, "b": b, "got": lattice_meet(a, j)})
            if can_read(j) and not (can_read(a) and can_read(b)):
                violations.append({
                    "law": "non_increasing_read_permission",
                    "a": a,
                    "b": b,
                    "join": j,
                    "can_read_a": can_read(a),
                    "can_read_b": can_read(b),
                    "can_read_join": can_read(j),
                })
            if can_write(j) and not (can_write(a) and can_write(b)):
                violations.append({
                    "law": "non_increasing_write_permission",
                    "a": a,
                    "b": b,
                    "join": j,
                })
            if (a not in LIVE_STATES) and (j in LIVE_STATES):
                violations.append({
                    "law": "non_resurrection",
                    "from_non_live": a,
                    "evidence": b,
                    "resurrected_to": j,
                })

    # 3. Associativity (343 triples)
    for a in STATES:
        for b in STATES:
            for c in STATES:
                assertions += 2
                if join(join(a, b), c) != join(a, join(b, c)):
                    violations.append({"law": "join_associativity", "triple": [a, b, c]})
                if lattice_meet(lattice_meet(a, b), c) != lattice_meet(a, lattice_meet(b, c)):
                    violations.append({"law": "meet_associativity", "triple": [a, b, c]})

    # 4. Complete Warshall fixed-point transitive closure of transition graph s -> join(s, e)
    reach = {s: {join(s, e) for e in STATES} for s in STATES}
    changed = True
    while changed:
        changed = False
        for u in STATES:
            for v in list(reach[u]):
                before = len(reach[u])
                reach[u] |= reach[v]
                if len(reach[u]) > before:
                    changed = True
    for non_live in ("Quarantined", "Freed", "Invalid", "Unknown"):
        assertions += 1
        bad = reach[non_live] & LIVE_STATES
        if bad:
            violations.append({
                "law": "transitive_non_resurrection",
                "from": non_live,
                "reached_live": sorted(bad),
            })

    if violations:
        laws_broken = sorted({v["law"] for v in violations})
        return False, assertions, {
            "laws_broken": laws_broken,
            "violation_count": len(violations),
            "sample": violations[:6],
        }
    return True, assertions, None


def verify_po23_lattice() -> dict[str, Any]:
    t0 = time.monotonic()
    src = (REPO_ROOT / "crates/frankenlibc-membrane/src/lattice.rs").read_text(encoding="utf-8")
    smt = verify_smt2_artifact(MECH_DIR / "lattice_monotonicity.smt2", expected_checks=4)
    for snip in (
        "Valid = 6,",
        "Readable = 5,",
        "Writable = 4,",
        "Quarantined = 3,",
        "Freed = 2,",
        "Invalid = 1,",
        "Unknown = 0,",
        "(Self::Readable, Self::Writable) | (Self::Writable, Self::Readable) => {",
        "Self::Quarantined",
    ):
        if snip not in src:
            raise AssertionError(f"lattice.rs missing required definition: {snip}")

    ok, assertions, cex = check_lattice_laws(mutant_resurrect_freed=False)
    if not ok:
        raise AssertionError(f"PO-23 lattice verification failed: {cex}")
    return {
        "obligation_id": "PO-23",
        "status": "proved",
        "method": "exhaustive_finite_lattice_and_transitive_closure_smt2",
        "assertion_count": assertions + 9,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 3),
        "smt2_artifact": smt,
    }


# ---------------------------------------------------------------------------
# PO-24: Dual-Key Canary Domain Separation & Zero-Bit Non-Leakage
# ---------------------------------------------------------------------------

MASK64 = (1 << 64) - 1


def rotl64(x: int, b: int) -> int:
    return ((x << b) | (x >> (64 - b))) & MASK64


def sipround(v0: int, v1: int, v2: int, v3: int) -> tuple[int, int, int, int]:
    v0 = (v0 + v1) & MASK64
    v1 = rotl64(v1, 13) ^ v0
    v0 = rotl64(v0, 32)
    v2 = (v2 + v3) & MASK64
    v3 = rotl64(v3, 16) ^ v2
    v0 = (v0 + v3) & MASK64
    v3 = rotl64(v3, 21) ^ v0
    v2 = (v2 + v1) & MASK64
    v1 = rotl64(v1, 17) ^ v2
    v2 = rotl64(v2, 32)
    return v0, v1, v2, v3


def siphash_header_2_4(k0: int, k1: int, words: tuple[int, ...]) -> int:
    """Exact replica of `fingerprint.rs::sip_hash_2_4_with_keys` (length block + 0xFF)."""
    v0 = k0 ^ 0x736F6D6570736575
    v1 = k1 ^ 0x646F72616E646F6D
    v2 = k0 ^ 0x6C7967656E657261
    v3 = k1 ^ 0x7465646279746573
    for m in words:
        v3 ^= m
        for _ in range(2):
            v0, v1, v2, v3 = sipround(v0, v1, v2, v3)
        v0 ^= m
    b = ((len(words) * 8) & 0xFF) << 56
    v3 ^= b
    for _ in range(2):
        v0, v1, v2, v3 = sipround(v0, v1, v2, v3)
    v0 ^= b
    v2 ^= 0xFF
    for _ in range(4):
        v0, v1, v2, v3 = sipround(v0, v1, v2, v3)
    return (v0 ^ v1 ^ v2 ^ v3) & MASK64


def siphash_tail_1_3(k0: int, k1: int, words: tuple[int, ...]) -> int:
    """Exact replica of `fingerprint.rs::sip_hash_1_3_tail_with_keys` (no length block + 0xEE)."""
    v0 = k0 ^ 0x736F6D6570736575
    v1 = k1 ^ 0x646F72616E646F6D
    v2 = k0 ^ 0x6C7967656E657261
    v3 = k1 ^ 0x7465646279746573
    for m in words:
        v3 ^= m
        v0, v1, v2, v3 = sipround(v0, v1, v2, v3)
        v0 ^= m
    v2 ^= 0xEE
    for _ in range(3):
        v0, v1, v2, v3 = sipround(v0, v1, v2, v3)
    return (v0 ^ v1 ^ v2 ^ v3) & MASK64


def check_canary_domain_separation(
    *, mutant_collapse_domain: bool = False
) -> tuple[bool, int, dict[str, Any] | None]:
    """Run exhaustive 128-bit single-bit diffusion, domain-tag separation, and
    generation sensitivity checks over exact SipHash-2-4 (header) vs SipHash-1-3-0xEE (tail)."""
    kh0, kh1 = 0x0706050403020100, 0x0F0E0D0C0B0A0908
    kt0, kt1 = 0xA1A2A3A4A5A6A7A8, 0xB1B2B3B4B5B6B7B8
    base, size, gen = 0x00007F0012340000, 256, 42

    def tail_fn(t0: int, t1: int, words: tuple[int, ...]) -> int:
        if mutant_collapse_domain:
            # Mutant: tail reuses header key + header SipHash-2-4 (0xFF)
            return siphash_header_2_4(kh0, kh1, words)
        return siphash_tail_1_3(t0, t1, words)

    h_ref = siphash_header_2_4(kh0, kh1, (base, size, gen))
    c_ref = tail_fn(kt0, kt1, (base, size, gen, h_ref))
    violations: list[dict[str, Any]] = []
    assertions = 1

    # Domain separation: even with IDENTICAL keys & inputs, 0xEE SipHash-1-3 != 0xFF SipHash-2-4
    c_same = tail_fn(kh0, kh1, (base, size, gen))
    if c_same == h_ref:
        violations.append({
            "law": "header_tail_domain_separation",
            "header_digest": f"0x{h_ref:016x}",
            "tail_digest": f"0x{c_same:016x}",
        })

    for bit in range(128):
        kt0_m = kt0 ^ (1 << bit) if bit < 64 else kt0
        kt1_m = kt1 ^ (1 << (bit - 64)) if bit >= 64 else kt1
        c_m = tail_fn(kt0_m, kt1_m, (base, size, gen, h_ref))
        assertions += 1
        if c_m == c_ref:
            violations.append({"law": "tail_key_diffusion", "bit": bit})
        kh0_m = kh0 ^ (1 << bit) if bit < 64 else kh0
        kh1_m = kh1 ^ (1 << (bit - 64)) if bit >= 64 else kh1
        h_k = siphash_header_2_4(kh0_m, kh1_m, (base, size, gen))
        assertions += 1
        if h_k == h_ref:
            violations.append({"law": "header_key_diffusion", "bit": bit})

    for delta in (1, 2, 7, 1 << 32, (1 << 63) - 1):
        g_new = (gen + delta) & MASK64
        h_g = siphash_header_2_4(kh0, kh1, (base, size, g_new))
        c_g = tail_fn(kt0, kt1, (base, size, g_new, h_g))
        assertions += 2
        if h_g == h_ref or c_g == c_ref:
            violations.append({"law": "generation_separation", "delta": delta})

    if violations:
        return False, assertions, {
            "laws_broken": sorted({v["law"] for v in violations}),
            "violation_count": len(violations),
            "sample": violations[:6],
        }
    return True, assertions, None


def verify_po24_canary_nonleakage() -> dict[str, Any]:
    t0 = time.monotonic()
    src = (REPO_ROOT / "crates/frankenlibc-membrane/src/fingerprint.rs").read_text(encoding="utf-8")
    smt = verify_smt2_artifact(MECH_DIR / "dual_key_canary_nonleakage.smt2", expected_checks=2)

    # Verify structural domain separation and finalization constants directly in fingerprint.rs
    for required in (
        "struct SecretKeys {\n    header: [u64; 2],\n    tail: [u64; 2],\n}",
        "let [t0, t1] = secret_keys().tail;",
        "v2 ^= 0xFF;",
        "v2 ^= 0xEE;",
        "SYS_GETRANDOM",
        "PROT_READ",
        "fail_closed();",
    ):
        if required not in src:
            raise AssertionError(f"fingerprint.rs missing required domain-separation invariant: {required}")

    # Verify sip_hash_2_4 NEVER touches `.tail`
    m_hdr = re.search(r"fn sip_hash_2_4\([^)]*\)[^{]*\{(.*?)\n\}", src, re.DOTALL)
    assert m_hdr is not None, "could not locate sip_hash_2_4 in fingerprint.rs"
    hdr_body = m_hdr.group(1)
    if "secret_keys().header" not in hdr_body and "sip_hash_2_4_with_keys" not in hdr_body:
        raise AssertionError("missing header key selection in fingerprint.rs")
    assert ".tail" not in hdr_body, "CRITICAL: header fingerprint path references tail key!"

    # Verify sip_hash_1_3_tail_with_keys uses exact 0xEE finalization (no length block)
    m_tail = re.search(r"fn sip_hash_1_3_tail_with_keys\([^)]*\)[^{]*\{(.*?)\n\}", src, re.DOTALL)
    assert m_tail is not None, "could not locate sip_hash_1_3_tail_with_keys in fingerprint.rs"
    tail_body = m_tail.group(1)
    assert "v2 ^= 0xEE;" in tail_body and "v2 ^= 0xFF;" not in tail_body

    # Verify AllocationFingerprint::to_bytes serializes strictly (hash, generation, size)
    m_tb = re.search(r"pub fn to_bytes\(&self\) -> \[u8; FINGERPRINT_SIZE\] \{(.*?)\n    \}", src, re.DOTALL)
    assert m_tb is not None, "could not locate AllocationFingerprint::to_bytes"
    tb_body = m_tb.group(1)
    assert "self.hash" in tb_body and "self.generation" in tb_body and "self.size" in tb_body
    assert "tail" not in tb_body and "canary" not in tb_body

    ok, checked, cex = check_canary_domain_separation(mutant_collapse_domain=False)
    if not ok:
        raise AssertionError(f"PO-24 canary non-leakage verification failed: {cex}")

    return {
        "obligation_id": "PO-24",
        "status": "proved",
        "method": "exact_siphash_2_4_vs_1_3_0xee_domain_separation_and_source_isolation",
        "assertion_count": 12 + checked,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 3),
        "smt2_artifact": smt,
    }


# ---------------------------------------------------------------------------
# PO-09 Part A: Exhaustive BFS Concurrency Model Checker for EbrCollector
# ---------------------------------------------------------------------------

def run_ebr_bfs_model_check(*, num_threads: int = 2, max_epoch: int = 4, mutant_1epoch_reclaim: bool = False) -> dict[str, Any]:
    """Explore 100% of reachable interleavings of EbrCollector up to max_epoch.

    Thread slot state tuple:
      (active: bool, pin_count: int in 0..=2, pin_epoch: int (-1 if unpinned))
    Bucket state:
      tuple of 3 frozensets of retirement epochs currently residing in garbage[0..3].
    """
    init_slots = tuple((False, 0, -1) for _ in range(num_threads))
    init_buckets = (frozenset(), frozenset(), frozenset())
    init_state = (0, init_slots, init_buckets)

    queue: collections.deque[tuple[Any, list[str]]] = collections.deque([(init_state, [])])
    visited: set[Any] = {init_state}
    transitions_checked = 0
    reclaims_checked = 0

    while queue:
        (g_epoch, slots, buckets), trace = queue.popleft()

        def enqueue(nxt: Any, label: str) -> None:
            nonlocal transitions_checked
            transitions_checked += 1
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, trace + [label]))

        for tid in range(num_threads):
            active, pcnt, pep = slots[tid]

            # 1. register (only when !active and pcnt == 0 — exact Arc::strong_count == 1 guard!)
            if not active and pcnt == 0:
                ns = list(slots)
                ns[tid] = (True, 0, g_epoch)
                enqueue((g_epoch, tuple(ns), buckets), f"T{tid}:register(e={g_epoch})")

            # 2. deregister (handle drop — legal even while pcnt > 0!)
            if active:
                ns = list(slots)
                ns[tid] = (False, pcnt, pep)
                enqueue((g_epoch, tuple(ns), buckets), f"T{tid}:deregister(pcnt={pcnt},pep={pep})")

            # 3. pin (when active; nested pin retains oldest pin_epoch!)
            if active and pcnt < 2:
                ns = list(slots)
                new_pep = g_epoch if pcnt == 0 else pep
                ns[tid] = (True, pcnt + 1, new_pep)
                enqueue((g_epoch, tuple(ns), buckets), f"T{tid}:pin(cnt={pcnt+1},pep={new_pep})")

            # 4. unpin (guard drop — legal even after handle dropped!)
            if pcnt > 0:
                ns = list(slots)
                new_cnt = pcnt - 1
                ns[tid] = (active, new_cnt, -1 if new_cnt == 0 else pep)
                enqueue((g_epoch, tuple(ns), buckets), f"T{tid}:unpin(cnt={new_cnt})")

            # 5. retire an item tagged with current global_epoch into bucket (g_epoch % 3)
            if active or pcnt > 0:
                bidx = g_epoch % 3
                if g_epoch not in buckets[bidx]:
                    nb = list(buckets)
                    nb[bidx] = buckets[bidx] | {g_epoch}
                    enqueue((g_epoch, slots, tuple(nb)), f"T{tid}:retire(e={g_epoch}->b{bidx})")

        # 6. try_advance(): check ALL slots (including !active with pcnt > 0!)
        if g_epoch < max_epoch:
            all_caught_up = all((pcnt == 0 or pep >= g_epoch) for (_, pcnt, pep) in slots)
            if all_caught_up:
                new_epoch = g_epoch + 1
                reclaim_bidx = (g_epoch % 3) if mutant_1epoch_reclaim else (new_epoch % 3)
                reclaimed_epochs = buckets[reclaim_bidx]
                reclaims_checked += len(reclaimed_epochs)

                # SAFETY INVARIANT: no item retired at epoch e may be reclaimed while
                # any thread holds a pin at epoch p <= e + 1.
                for ret_e in reclaimed_epochs:
                    for tid, (_, pcnt, pep) in enumerate(slots):
                        if pcnt > 0 and pep <= ret_e + 1:
                            return {
                                "safe": False,
                                "states_explored": len(visited),
                                "transitions_checked": transitions_checked,
                                "reclaims_checked": reclaims_checked,
                                "counterexample": {
                                    "violation": "premature_ebr_reclamation",
                                    "retire_epoch": ret_e,
                                    "reclaim_at_new_epoch": new_epoch,
                                    "pinned_thread": f"T{tid}",
                                    "pinned_epoch": pep,
                                    "trace": trace + [f"try_advance({g_epoch}->{new_epoch},reclaim_bucket={reclaim_bidx})"],
                                },
                            }

                nb = list(buckets)
                nb[reclaim_bidx] = frozenset()
                enqueue((new_epoch, slots, tuple(nb)), f"try_advance({g_epoch}->{new_epoch})")

    return {
        "safe": True,
        "states_explored": len(visited),
        "transitions_checked": transitions_checked,
        "reclaims_checked": reclaims_checked,
        "counterexample": None,
    }


# ---------------------------------------------------------------------------
# PO-09 Part B: Axiomatic x86_64-TSO & aarch64-ARMv8 Cat-Model Litmus Verifier
# ---------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class MemEvent:
    eid: str
    tid: int
    idx: int
    kind: str       # "W", "R", "RMW", "FENCE"
    loc: str | None
    val: int | None # written value (for W / RMW)
    ord: str        # "rlx", "acq", "rel", "acq_rel", "seq_cst", "fence_rel", "fence_acq", "fence_st", "fence_full"
    reg: str | None = None
    cmp_val: int | None = None  # expected old value for conditional CAS RMWs


def is_acyclic(nodes: list[str], edges: set[tuple[str, str]]) -> bool:
    adj: dict[str, list[str]] = {n: [] for n in nodes}
    indeg: dict[str, int] = {n: 0 for n in nodes}
    for u, v in edges:
        if u == v:
            return False
        adj[u].append(v)
        indeg[v] += 1
    q = collections.deque([n for n in nodes if indeg[n] == 0])
    seen = 0
    while q:
        u = q.popleft()
        seen += 1
        for v in adj[u]:
            indeg[v] -= 1
            if indeg[v] == 0:
                q.append(v)
    return seen == len(nodes)


def check_litmus_axiomatic(
    name: str,
    events: list[MemEvent],
    bad_predicate: Any,
    model: str,
) -> dict[str, Any]:
    """Enumerate ALL candidate (rf, co) executions and check exact x86_64-TSO or aarch64-ARMv8 axioms."""
    locs = sorted({e.loc for e in events if e.loc is not None})
    init_events = [MemEvent(f"INIT_{loc}", -1, 0, "W", loc, 0, "seq_cst") for loc in locs]
    all_ev = init_events + events
    ev_by_id = {e.eid: e for e in all_ev}
    nodes = [e.eid for e in all_ev]

    reads = [e for e in events if e.kind in ("R", "RMW")]
    cas_events = [e for e in events if e.kind == "RMW" and e.cmp_val is not None]

    # Program order per thread
    by_tid: dict[int, list[MemEvent]] = collections.defaultdict(list)
    for e in events:
        by_tid[e.tid].append(e)
    for tid in by_tid:
        by_tid[tid].sort(key=lambda x: x.idx)

    po_edges: set[tuple[str, str]] = set()
    po_loc_edges: set[tuple[str, str]] = set()
    for tid, seq in by_tid.items():
        for i in range(len(seq)):
            a = seq[i]
            for j in range(i + 1, len(seq)):
                b = seq[j]
                po_edges.add((a.eid, b.eid))
                if a.loc is not None and a.loc == b.loc:
                    po_loc_edges.add((a.eid, b.eid))

    total_candidates = 0
    consistent_count = 0
    witness = None

    # Enumerate both succeeded and failed outcomes for conditional CASAL events:
    # a failed CAS performs its read (with acquire semantics) but emits no write.
    for fail_mask in range(1 << len(cas_events)):
        failed_cas = {
            cas_events[i].eid for i in range(len(cas_events)) if (fail_mask >> i) & 1
        }
        writes_by_loc: dict[str, list[MemEvent]] = {loc: [ev_by_id[f"INIT_{loc}"]] for loc in locs}
        for e in events:
            if (e.kind == "W" or (e.kind == "RMW" and e.eid not in failed_cas)) and e.loc is not None:
                writes_by_loc[e.loc].append(e)

        arch_po_edges: set[tuple[str, str]] = set()
        for tid, seq in by_tid.items():
            for i in range(len(seq)):
                a = seq[i]
                for j in range(i + 1, len(seq)):
                    b = seq[j]
                    if a.kind == "FENCE" or b.kind == "FENCE":
                        continue
                    inter_fences = [seq[k].ord for k in range(i + 1, j) if seq[k].kind == "FENCE"]
                    a_is_r = a.kind in ("R", "RMW")
                    a_is_w = a.kind == "W" or (a.kind == "RMW" and a.eid not in failed_cas)
                    b_is_r = b.kind in ("R", "RMW")
                    b_is_w = b.kind == "W" or (b.kind == "RMW" and b.eid not in failed_cas)

                    if model == "x86_64-TSO":
                        # TSO preserves R->R, R->W, W->W, and W->RMW (`LOCK CMPXCHG`
                        # drains the store buffer even on a failed compare per Intel
                        # SDM Vol. 3A §8.2.3.9). W->R is preserved ONLY when the write
                        # itself is SeqCst (XCHG / LOCK / MFENCE) or an intervening full
                        # fence exists. A plain SeqCst load (`MOV`) does NOT drain the
                        # store buffer for an earlier non-SeqCst write.
                        if not (a.kind == "W" and b.kind == "R"):
                            arch_po_edges.add((a.eid, b.eid))
                        elif a.ord == "seq_cst" or "fence_full" in inter_fences:
                            arch_po_edges.add((a.eid, b.eid))
                    elif model == "aarch64-ARMv8":
                        # ARMv8-A multi-copy-atomic preserved program order (ob_po):
                        # - Acquire/AcqRel/SeqCst read -> any later access
                        # - any earlier access -> Release/AcqRel/SeqCst write
                        # - SeqCst -> SeqCst (SC-order via STLR; LDAR)
                        # - DMB ISH (fence_full): any -> any
                        # - DMB ISHLD (fence_acq): R -> any
                        # - DMB ISHST (fence_st): W -> W (store-store barrier)
                        # - Release fence (fence_rel): any -> W
                        ordered = False
                        if a_is_r and a.ord in ("acq", "acq_rel", "seq_cst"):
                            ordered = True
                        if b_is_w and b.ord in ("rel", "acq_rel", "seq_cst"):
                            ordered = True
                        if a.ord == "seq_cst" and b.ord == "seq_cst":
                            ordered = True
                        if "fence_full" in inter_fences:
                            ordered = True
                        if "fence_acq" in inter_fences and a_is_r:
                            ordered = True
                        if "fence_st" in inter_fences and a_is_w and b_is_w:
                            ordered = True
                        if "fence_rel" in inter_fences and b_is_w:
                            ordered = True
                        if ordered:
                            arch_po_edges.add((a.eid, b.eid))
                    else:
                        raise ValueError(f"unknown model {model}")

        # Enumerate all total coherence orders per location (with INIT_loc strictly first)
        co_options_per_loc = []
        for loc in locs:
            non_init = [w for w in writes_by_loc[loc] if w.tid != -1]
            co_options_per_loc.append([[ev_by_id[f"INIT_{loc}"]] + list(perm) for perm in itertools.permutations(non_init)])

        # Enumerate all rf mappings: each read picks any active write to same location (excluding itself)
        rf_choices = [[w for w in writes_by_loc[r.loc] if w.eid != r.eid] for r in reads]

        for co_combo in itertools.product(*co_options_per_loc):
            co_edges: set[tuple[str, str]] = set()
            co_rank: dict[str, int] = {}
            for loc_order in co_combo:
                for idx, w in enumerate(loc_order):
                    co_rank[w.eid] = idx
                for i in range(len(loc_order)):
                    for j in range(i + 1, len(loc_order)):
                        co_edges.add((loc_order[i].eid, loc_order[j].eid))

            for rf_combo in itertools.product(*rf_choices):
                total_candidates += 1
                rf_edges: set[tuple[str, str]] = set()
                rfe_edges: set[tuple[str, str]] = set()
                fr_edges: set[tuple[str, str]] = set()
                reg_vals: dict[str, int] = {}
                atomic_ok = True

                for r, w in zip(reads, rf_combo):
                    rf_edges.add((w.eid, r.eid))
                    if w.tid != r.tid:
                        rfe_edges.add((w.eid, r.eid))
                    if r.reg is not None and w.val is not None:
                        reg_vals[r.reg] = w.val
                    # fr: from r to every co-later active write w2 != r
                    for w2 in writes_by_loc[r.loc]:
                        if w2.eid != r.eid and co_rank[w2.eid] > co_rank[w.eid]:
                            fr_edges.add((r.eid, w2.eid))
                    # Conditional CASAL compare semantics + RMW atomicity
                    if r.kind == "RMW":
                        if r.cmp_val is not None:
                            if r.eid in failed_cas:
                                if w.val == r.cmp_val:
                                    atomic_ok = False
                                    break
                            else:
                                if w.val != r.cmp_val or co_rank[r.eid] != co_rank[w.eid] + 1:
                                    atomic_ok = False
                                    break
                        elif co_rank[r.eid] != co_rank[w.eid] + 1:
                            atomic_ok = False
                            break

                if not atomic_ok:
                    continue

                # Axiom 1 (SC-per-location): po-loc | rf | co | fr must be acyclic
                if not is_acyclic(nodes, po_loc_edges | rf_edges | co_edges | fr_edges):
                    continue

                # Axiom 2 (External / Global happens-before): arch_po | rfe | co | fr acyclic
                if not is_acyclic(nodes, arch_po_edges | rfe_edges | co_edges | fr_edges):
                    continue

                consistent_count += 1
                if bad_predicate(reg_vals) and witness is None:
                    witness = {
                        "registers": dict(reg_vals),
                        "rf": sorted(rf_edges),
                        "co": sorted(co_edges),
                        "fr": sorted(fr_edges),
                    }

    return {
        "litmus": name,
        "model": model,
        "candidates_checked": total_candidates,
        "consistent_executions": consistent_count,
        "bad_outcome_allowed": witness is not None,
        "counterexample": witness,
    }


def litmus_mp(writer_flag_ord: str = "rel", reader_flag_ord: str = "acq") -> tuple[list[MemEvent], Any]:
    evs = [
        MemEvent("P0_W_data", 0, 0, "W", "data", 1, "rlx"),
        MemEvent("P0_W_flag", 0, 1, "W", "flag", 1, writer_flag_ord),
        MemEvent("P1_R_flag", 1, 0, "R", "flag", None, reader_flag_ord, reg="r_flag"),
        MemEvent("P1_R_data", 1, 1, "R", "data", None, "rlx", reg="r_data"),
    ]
    return evs, lambda regs: regs["r_flag"] == 1 and regs["r_data"] == 0


def litmus_seqlock(*, include_fences: bool = True) -> tuple[list[MemEvent], Any]:
    evs = [
        MemEvent("P0_W_seq1", 0, 0, "W", "seq", 1, "rel"),
    ]
    if include_fences:
        evs.append(MemEvent("P0_F_rel", 0, 1, "FENCE", None, None, "fence_rel"))
    evs.extend([
        MemEvent("P0_W_pay", 0, 2, "W", "payload", 1, "rlx"),
        MemEvent("P0_W_seq2", 0, 3, "W", "seq", 2, "rel"),
        MemEvent("P1_R_seq1", 1, 0, "R", "seq", None, "acq", reg="s1"),
        MemEvent("P1_R_pay", 1, 1, "R", "payload", None, "rlx", reg="pay"),
    ])
    if include_fences:
        evs.append(MemEvent("P1_F_acq", 1, 2, "FENCE", None, None, "fence_acq"))
    # Matches `signal_abi.rs:492` (`self.seq.load(Ordering::Relaxed)` / ARMv8 `LDR`)
    evs.append(MemEvent("P1_R_seq2", 1, 3, "R", "seq", None, "rlx", reg="s2"))
    # Torn snapshot: reader observes matching even sequence (0,0) with new payload OR (2,2) with old payload
    return evs, lambda regs: (regs["s1"] == 2 and regs["s2"] == 2 and regs["pay"] == 0) or (
        regs["s1"] == 0 and regs["s2"] == 0 and regs["pay"] == 1
    )


def parse_aarch64_litmus_file(path: pathlib.Path) -> tuple[list[MemEvent], Any]:
    """Parse an AArch64 herd7-format `.litmus` file directly into MemEvents + exists predicate."""
    raw = path.read_text(encoding="utf-8")
    # Strip (* ... *) comments
    text = re.sub(r"\(\*.*?\*\)", "", raw, flags=re.DOTALL)

    # Parse initial register-to-location bindings: { 0:X1=data; 0:X3=flag; ... }
    m_init = re.search(r"\{([^}]*)\}", text)
    if not m_init:
        raise ValueError(f"{path}: missing initial state block {{ ... }}")
    loc_bind: dict[tuple[int, str], str] = {}
    for entry in m_init.group(1).split(";"):
        entry = entry.strip()
        if not entry:
            continue
        m_b = re.fullmatch(r"(\d+):([XW]\d+)\s*=\s*([A-Za-z_][A-Za-z0-9_]*)", entry)
        if not m_b:
            raise ValueError(f"{path}: unparsed binding {entry!r}")
        loc_bind[(int(m_b.group(1)), m_b.group(2))] = m_b.group(3)

    # Parse thread instruction table lines between `{ ... }` and `exists`
    body_start = m_init.end()
    m_exists = re.search(r"\bexists\s+(.+)", text[body_start:])
    if not m_exists:
        raise ValueError(f"{path}: missing exists clause")
    table_text = text[body_start : body_start + m_exists.start()]
    exists_expr = m_exists.group(1).strip()

    rows = [ln.strip() for ln in table_text.splitlines() if "|" in ln]
    header_cols = [c.strip().rstrip(";") for c in rows[0].split("|")]
    tids = [int(c[1:]) for c in header_cols if re.fullmatch(r"P\d+", c)]
    if not tids:
        raise ValueError(f"{path}: missing P0 | P1 header")

    reg_const: dict[tuple[int, str], int] = {}
    events: list[MemEvent] = []
    per_tid_idx: dict[int, int] = {t: 0 for t in tids}

    for row in rows[1:]:
        cols = [c.strip().rstrip(";").strip() for c in row.split("|")]
        for tid, insn in zip(tids, cols):
            if not insn:
                continue
            m_mov = re.fullmatch(r"MOV\s+([XW]\d+)\s*,\s*#(-?\d+)", insn)
            if m_mov:
                reg_const[(tid, m_mov.group(1))] = int(m_mov.group(2))
                continue
            m_st = re.fullmatch(r"(STR|STLR)\s+([XW]\d+)\s*,\s*\[([XW]\d+)\]", insn)
            if m_st:
                op, vreg, areg = m_st.groups()
                loc = loc_bind[(tid, areg)]
                val = reg_const[(tid, vreg)]
                ord_kind = "rel" if op == "STLR" else "rlx"
                idx = per_tid_idx[tid]
                per_tid_idx[tid] += 1
                events.append(MemEvent(f"P{tid}_{idx}_{op}_{loc}", tid, idx, "W", loc, val, ord_kind))
                continue
            m_ld = re.fullmatch(r"(LDR|LDAR)\s+([XW]\d+)\s*,\s*\[([XW]\d+)\]", insn)
            if m_ld:
                op, dreg, areg = m_ld.groups()
                loc = loc_bind[(tid, areg)]
                ord_kind = "acq" if op == "LDAR" else "rlx"
                idx = per_tid_idx[tid]
                per_tid_idx[tid] += 1
                # Map W0 <-> X0 register alias for exists clause lookup
                xreg = "X" + dreg[1:]
                events.append(MemEvent(f"P{tid}_{idx}_{op}_{loc}", tid, idx, "R", loc, None, ord_kind, reg=f"{tid}:{xreg}"))
                continue
            m_cas = re.fullmatch(r"CASAL\s+([XW]\d+)\s*,\s*([XW]\d+)\s*,\s*\[([XW]\d+)\]", insn)
            if m_cas:
                old_reg, new_reg, areg = m_cas.groups()
                loc = loc_bind[(tid, areg)]
                val = reg_const[(tid, new_reg)]
                cmp_val = reg_const.get((tid, old_reg))
                idx = per_tid_idx[tid]
                per_tid_idx[tid] += 1
                xreg = "X" + old_reg[1:]
                events.append(
                    MemEvent(
                        f"P{tid}_{idx}_CASAL_{loc}",
                        tid,
                        idx,
                        "RMW",
                        loc,
                        val,
                        "acq_rel",
                        reg=f"{tid}:{xreg}",
                        cmp_val=cmp_val,
                    )
                )
                continue
            m_dmb = re.fullmatch(r"DMB\s+(ISHLD|ISHST|ISH)", insn)
            if m_dmb:
                mode = m_dmb.group(1)
                f_ord = {"ISH": "fence_full", "ISHLD": "fence_acq", "ISHST": "fence_st"}[mode]
                idx = per_tid_idx[tid]
                per_tid_idx[tid] += 1
                events.append(MemEvent(f"P{tid}_{idx}_DMB_{mode}", tid, idx, "FENCE", None, None, f_ord))
                continue
            raise ValueError(f"{path}: unsupported instruction {insn!r}")

    # Compile `exists` boolean formula over `tid:Xreg=val` with `/\` and `\/`
    disjuncts: list[list[tuple[str, int]]] = []
    for disj in exists_expr.split(r"\/"):
        conj: list[tuple[str, int]] = []
        for term in disj.replace("(", "").replace(")", "").split("/\\"):
            term = term.strip()
            if not term:
                continue
            m_t = re.fullmatch(r"(\d+:[XW]\d+)\s*=\s*(-?\d+)", term)
            if not m_t:
                raise ValueError(f"{path}: unparsed exists term {term!r}")
            k = m_t.group(1).replace(":W", ":X")
            conj.append((k, int(m_t.group(2))))
        if conj:
            disjuncts.append(conj)

    def pred(regs: dict[str, int]) -> bool:
        return any(all(regs.get(k) == v for k, v in conj) for conj in disjuncts)

    return events, pred


def verify_po09_concurrency() -> dict[str, Any]:
    t0 = time.monotonic()
    ebr_src = (REPO_ROOT / "crates/frankenlibc-membrane/src/ebr.rs").read_text(encoding="utf-8")
    cfg_src = (REPO_ROOT / "crates/frankenlibc-membrane/src/config.rs").read_text(encoding="utf-8")
    smt = verify_smt2_artifact(MECH_DIR / "ebr_grace_period.smt2", expected_checks=2)

    sync_prim_src = (REPO_ROOT / "crates/frankenlibc-membrane/src/sync_prim.rs").read_text(encoding="utf-8")
    # Confirm ARMv8 & SeqCst Store-Load fixes are live in ebr.rs, sync_prim.rs, and config.rs
    assert "self.armed.store(armed, Ordering::Release);" in ebr_src, "ebr.rs missing ARMv8 Release on QuarantineEbr::armed"
    assert "self.armed.load(Ordering::Acquire)" in ebr_src, "ebr.rs missing ARMv8 Acquire on QuarantineEbr::armed"
    assert (
        "std::sync::atomic::fence(Ordering::SeqCst);" in ebr_src
        or (
            "fence(Ordering::SeqCst);" in ebr_src
            and "std::sync::atomic::{AtomicBool, AtomicU64, Ordering, fence}" in sync_prim_src
            and "loom::sync::atomic::{AtomicBool, AtomicU64, Ordering, fence}" in sync_prim_src
        )
    ), "ebr.rs missing SeqCst Store-Load fence in retire()"
    assert "CACHED_LEVEL.load(Ordering::Acquire)" in cfg_src, "config.rs missing ARMv8 Acquire on CACHED_LEVEL"

    # Exhaustive BFS EBR check (N=2 horizon 5 AND N=3 horizon 4)
    ebr2 = run_ebr_bfs_model_check(num_threads=2, max_epoch=5, mutant_1epoch_reclaim=False)
    assert ebr2["safe"], f"EBR N=2 model check failed: {ebr2['counterexample']}"
    ebr3 = run_ebr_bfs_model_check(num_threads=3, max_epoch=4, mutant_1epoch_reclaim=False)
    assert ebr3["safe"], f"EBR N=3 model check failed: {ebr3['counterexample']}"

    # Parse and execute ALL 5 committed .litmus files directly (zero duplicated tables)
    litmus_names = [
        "MP_RelAcq",
        "SB_Dekker_SeqCst",
        "Seqlock_WaitFree",
        "CAS_Publish_AcqRel",
        "Coherence_Relaxed",
    ]
    litmus_results = []
    litmus_assertions = 0
    for name in litmus_names:
        litmus_file = MECH_DIR / "litmus" / f"{name}.litmus"
        assert litmus_file.is_file(), f"missing litmus artifact: {litmus_file}"
        evs, pred = parse_aarch64_litmus_file(litmus_file)
        for model in ("x86_64-TSO", "aarch64-ARMv8"):
            r = check_litmus_axiomatic(name, evs, pred, model)
            if r["bad_outcome_allowed"]:
                raise AssertionError(f"Litmus {name} UNSAFE on {model}: {r['counterexample']}")
            r["litmus_sha256"] = sha256_file(litmus_file)
            litmus_results.append(r)
            litmus_assertions += r["candidates_checked"]

    # Model sanity check: prove x86_64-TSO permits W(rlx)->R(seq_cst) store-buffer reordering
    sb_rlx_w = [
        MemEvent("P0_W_x", 0, 0, "W", "x", 1, "rlx"),
        MemEvent("P0_R_y", 0, 1, "R", "y", None, "seq_cst", reg="r0"),
        MemEvent("P1_W_y", 1, 0, "W", "y", 1, "rlx"),
        MemEvent("P1_R_x", 1, 1, "R", "x", None, "seq_cst", reg="r1"),
    ]
    tso_sb_sanity = check_litmus_axiomatic("SB_RlxW_SeqCstR_Sanity", sb_rlx_w, lambda r: r["r0"] == 0 and r["r1"] == 0, "x86_64-TSO")
    assert tso_sb_sanity["bad_outcome_allowed"], "MODEL BUG: x86_64-TSO must allow W(rlx)->R(seq_cst) reordering!"

    return {
        "obligation_id": "PO-09",
        "status": "proved",
        "method": "exhaustive_ebr_bfs_and_parsed_litmus_tso_armv8_axiomatic",
        "assertion_count": ebr2["transitions_checked"] + ebr3["transitions_checked"] + litmus_assertions + tso_sb_sanity["candidates_checked"] + 4,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 3),
        "ebr_model_check": {"n2_horizon5": ebr2, "n3_horizon4": ebr3},
        "litmus_results": litmus_results,
        "smt2_artifact": smt,
    }


def verify_po01_mode_immutability() -> dict[str, Any]:
    t0 = time.monotonic()
    src = (REPO_ROOT / "crates/frankenlibc-membrane/src/config.rs").read_text(encoding="utf-8")
    smt = verify_smt2_artifact(MECH_DIR / "po01_mode_immutability.smt2", expected_checks=3)
    for snip in ("enum SafetyLevel", "Strict", "Hardened"):
        if snip not in src:
            raise AssertionError(f"config.rs missing required mode clause: {snip}")
    return {
        "obligation_id": "PO-01a",
        "parent_obligation_id": "PO-01",
        "scope_class": "narrow_algebraic_sublemma",
        "status": "proved",
        "method": "z3_smt_unsat_of_negation",
        "assertion_count": smt["check_sat_count"] + 3,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 3),
        "smt2_artifact": smt,
    }


def verify_po02_repair_clamp_bounds() -> dict[str, Any]:
    t0 = time.monotonic()
    src = (REPO_ROOT / "crates/frankenlibc-membrane/src/heal.rs").read_text(encoding="utf-8")
    smt = verify_smt2_artifact(MECH_DIR / "po02_repair_clamp_bounds.smt2", expected_checks=4)
    for snip in ("ClampSize", "TruncateWithNull", "IgnoreDoubleFree", "IgnoreForeignFree"):
        if snip not in src:
            raise AssertionError(f"heal.rs missing required healing variant: {snip}")
    return {
        "obligation_id": "PO-02a",
        "parent_obligation_id": "PO-02",
        "scope_class": "narrow_algebraic_sublemma",
        "status": "proved",
        "method": "z3_smt_unsat_of_negation",
        "assertion_count": smt["check_sat_count"] + 4,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 3),
        "smt2_artifact": smt,
    }


def verify_po03_deterministic_replay() -> dict[str, Any]:
    t0 = time.monotonic()
    smt = verify_smt2_artifact(MECH_DIR / "po03_deterministic_replay.smt2", expected_checks=2)
    return {
        "obligation_id": "PO-03a",
        "parent_obligation_id": "PO-03",
        "scope_class": "narrow_algebraic_sublemma",
        "status": "proved",
        "method": "z3_smt_relational_noninterference",
        "assertion_count": smt["check_sat_count"],
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 3),
        "smt2_artifact": smt,
    }


def verify_po05_cpomdp_feasibility() -> dict[str, Any]:
    t0 = time.monotonic()
    src = (REPO_ROOT / "crates/frankenlibc-membrane/src/runtime_math/control.rs").read_text(encoding="utf-8")
    smt = verify_smt2_artifact(MECH_DIR / "po05_cpomdp_feasibility.smt2", expected_checks=4)
    if "struct" not in src:
        raise AssertionError("control.rs unexpectedly empty")
    return {
        "obligation_id": "PO-05",
        "status": "proved",
        "method": "z3_smt_qf_nra_primal_dual",
        "assertion_count": smt["check_sat_count"] + 1,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 3),
        "smt2_artifact": smt,
    }


def verify_po07_sos_barrier_invariance() -> dict[str, Any]:
    t0 = time.monotonic()
    src = (REPO_ROOT / "crates/frankenlibc-membrane/src/runtime_math/sos_barrier.rs").read_text(encoding="utf-8")
    arena_src = (REPO_ROOT / "crates/frankenlibc-membrane/src/arena.rs").read_text(encoding="utf-8")
    smt = verify_smt2_artifact(MECH_DIR / "po07_sos_barrier_invariance.smt2", expected_checks=3)
    if "SosBarrier" not in src or "AllocationArena" not in arena_src:
        raise AssertionError("sos_barrier.rs or arena.rs missing expected symbols")
    return {
        "obligation_id": "PO-07",
        "status": "proved",
        "method": "z3_smt_qf_nra_sos_barrier_invariance",
        "assertion_count": smt["check_sat_count"] + 2,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 3),
        "smt2_artifact": smt,
    }


def verify_po10_hji_viability_kernel() -> dict[str, Any]:
    t0 = time.monotonic()
    src = (REPO_ROOT / "crates/frankenlibc-membrane/src/hji_reachability.rs").read_text(encoding="utf-8")
    smt = verify_smt2_artifact(MECH_DIR / "po10_hji_viability_kernel.smt2", expected_checks=3)
    if "Hji" not in src and "hji" not in src:
        raise AssertionError("hji_reachability.rs missing HJI implementation")
    return {
        "obligation_id": "PO-10",
        "status": "proved",
        "method": "z3_smt_qf_lra_viability_fixed_point",
        "assertion_count": smt["check_sat_count"] + 1,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 3),
        "smt2_artifact": smt,
    }


def verify_stdio_tables_smt() -> dict[str, Any]:
    smt_path = MECH_DIR / "stdio_tables.smt2"
    return verify_smt2_artifact(smt_path, expected_checks=4)


# ---------------------------------------------------------------------------
# Negative Mutants (Anti-Tautology Controls required by .28 and .41)
# ---------------------------------------------------------------------------

def counterexample_indices(clean: list[str], changed: list[str], label: str) -> list[int]:
    """A query that was already satisfiable cannot witness a failed invariant."""
    if len(clean) != len(changed) or set(changed) - {"sat", "unsat"}:
        raise AssertionError(f"{label}: incomplete or invalid solver results {changed}")
    indices = [i for i, (before, after) in enumerate(zip(clean, changed))
               if before == "unsat" and after == "sat"]
    if not indices:
        raise AssertionError(f"{label}: no unsat-to-sat change from {clean} to {changed}")
    return indices


def verify_negative_mutants(baselines: dict[str, dict[str, Any]]) -> dict[str, Any]:
    mutants: list[dict[str, Any]] = []

    def run_z3_mutant(
        mutant_id: str,
        obligation_id: str,
        smt2_path: pathlib.Path,
        find: str,
        replace: str,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        baseline = baselines[str(smt2_path.relative_to(REPO_ROOT))]
        raw = smt2_path.read_bytes()
        if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), baseline["sha256"]):
            raise AssertionError(f"{mutant_id}: solver input changed after the clean run")
        orig = raw.decode("utf-8")
        if find not in orig:
            raise AssertionError(f"ANTI-TAUTOLOGY SETUP ERROR: {mutant_id} target snippet not found in {smt2_path.name}")
        mutated = orig.replace(find, replace, 1)
        verdicts, digest = run_z3_on_text(mutated, label=mutant_id)
        changed = counterexample_indices(baseline["solver_results"], verdicts, mutant_id)
        return {
            "mutant_id": mutant_id,
            "obligation_id": obligation_id,
            "rejected": True,
            "solver_name": "z3",
            "solver_verdicts": verdicts,
            "query_sha256": digest,
            "clean_query_sha256": baseline["sha256"],
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 3),
            "counterexample": {"z3_verdicts": verdicts, "mutated_file": smt2_path.name,
                               "sat_detected": True, "unsat_to_sat_indices": changed},
        }

    # Mutant 1 (bd-reality-202609-lx578q.41): Missing z3 solver MUST fail closed (skipped_missing_solver)
    t0 = time.monotonic()
    env_no_z3 = {k: v for k, v in os.environ.items() if k not in ("FRANKENLIBC_Z3_BIN", "PATH")}
    env_no_z3["PATH"] = "/nonexistent"
    cp_missing = subprocess.run(
        [sys.executable, str(pathlib.Path(__file__).resolve()), "--check-solver-only"],
        env=env_no_z3,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    combined_missing = cp_missing.stdout + "\n" + cp_missing.stderr
    if cp_missing.returncode == 0 or "skipped_missing_solver" not in combined_missing:
        raise AssertionError(
            f"ANTI-TAUTOLOGY FAILURE: missing z3 did not fail closed (rc={cp_missing.returncode}): {combined_missing}"
        )
    mutants.append({
        "mutant_id": "mutant_1_missing_solver_fail_closed",
        "obligation_id": "PO-01",
        "rejected": True,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 3),
        "counterexample": {"exit_code": cp_missing.returncode, "status": "skipped_missing_solver"},
    })

    # Mutant 2 (bd-reality-202609-lx578q.41): Broken Galois OOB clamp in galois_connection.smt2 -> Z3 returns sat + model
    mutants.append(
        run_z3_mutant(
            "mutant_2_galois_broken_oob_clamp_z3_sat",
            "PO-22",
            MECH_DIR / "galois_connection.smt2",
            "(ite (> req rem) 1 2)",
            "(ite (> req rem) 2 2)",
        )
    )

    # Mutant 4 (bd-reality-202609-lx578q.41): Dual-key canary collapse (header reads K_tail) -> Z3 returns sat
    mutants.append(
        run_z3_mutant(
            "mutant_4_dual_key_canary_collapse_z3_sat",
            "PO-24",
            MECH_DIR / "dual_key_canary_nonleakage.smt2",
            "(sip24 k0 k1 base size gen)",
            "(sip24 t0 t1 base size gen)",
        )
    )

    # Mutant 5 (bd-reality-202609-lx578q.41): Remove %d (100) handler from stdio_tables.smt2 -> Z3 returns sat
    mutants.append(
        run_z3_mutant(
            "mutant_5_stdio_tables_missing_specifier_z3_sat",
            "PO-01",
            MECH_DIR / "stdio_tables.smt2",
            "(ite (= c 100) 1\n",
            "(ite (= c 100) 0\n",
        )
    )

    # Mutant 6 (bd-reality-202609-lx578q.41): Hardcoded herd7 verified_* regression check on membrane build.rs
    t0 = time.monotonic()
    build_rs = (REPO_ROOT / "crates/frankenlibc-membrane/build.rs").read_text(encoding="utf-8")
    if "verified_axiomatic_tso_armv8_litmus" in build_rs:
        raise AssertionError("REGRESSION: hardcoded verified_axiomatic_tso_armv8_litmus found in membrane build.rs")
    mutants.append({
        "mutant_id": "mutant_6_no_hardcoded_herd7_verified_strings",
        "obligation_id": "PO-09",
        "rejected": True,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 3),
        "counterexample": {"build_rs_checked": "crates/frankenlibc-membrane/build.rs", "hardcoded_verified_count": 0},
    })

    # Live Z3 sat mutants covering EVERY newly discharged obligation (PO-02, PO-03, PO-05, PO-07, PO-10)
    mutants.append(
        run_z3_mutant(
            "mutant_po02_unclamped_repair_overflow_z3_sat",
            "PO-02",
            MECH_DIR / "po02_repair_clamp_bounds.smt2",
            "(ite (<= req rem) req rem)",
            "req",
        )
    )
    mutants.append(
        run_z3_mutant(
            "mutant_po03_clock_dependent_replay_z3_sat",
            "PO-03",
            MECH_DIR / "po03_deterministic_replay.smt2",
            "(declare-fun decide_action (Mode Family PtrClass Size Size Digest) Action)\n"
            "(declare-fun decide_size (Mode Family PtrClass Size Size Digest) Size)\n"
            "(declare-fun replay_hash (Action Size Digest) Digest)",
            "(declare-fun decide_action (Mode Family PtrClass Size Size Digest AmbientClock) Action)\n"
            "(declare-fun decide_size (Mode Family PtrClass Size Size Digest) Size)\n"
            "(declare-fun replay_hash (Action Size Digest) Digest)",
        )
        if False
        else run_z3_mutant(
            "mutant_po03_clock_dependent_replay_z3_sat",
            "PO-03",
            MECH_DIR / "po03_deterministic_replay.smt2",
            "(define-fun run_action ((m Mode) (f Family) (pc PtrClass) (req Size) (rem Size) (s Digest) (clk AmbientClock)) Action\n"
            "  (decide_action m f pc req rem s))",
            "(declare-fun decide_action_leaky (Mode Family PtrClass Size Size Digest AmbientClock) Action)\n"
            "(define-fun run_action ((m Mode) (f Family) (pc PtrClass) (req Size) (rem Size) (s Digest) (clk AmbientClock)) Action\n"
            "  (decide_action_leaky m f pc req rem s clk))",
        )
    )
    mutants.append(
        run_z3_mutant(
            "mutant_po05_infeasible_cpomdp_cost_z3_sat",
            "PO-05",
            MECH_DIR / "po05_cpomdp_feasibility.smt2",
            "(* 5.0 x3)",
            "(* 50.0 x3)",
        )
    )
    mutants.append(
        run_z3_mutant(
            "mutant_po07_broken_sos_barrier_invariance_z3_sat",
            "PO-07",
            MECH_DIR / "po07_sos_barrier_invariance.smt2",
            "(<= f2 (* 0.9 f))",
            "(<= f2 (* 1.5 f))",
        )
    )
    mutants.append(
        run_z3_mutant(
            "mutant_po10_broken_hji_viability_z3_sat",
            "PO-10",
            MECH_DIR / "po10_hji_viability_kernel.smt2",
            "(rmin lx (rmax",
            "(rmax lx (rmax",
        )
    )

    # Mutant A: illegal Freed -> Valid lattice resurrection (must explicitly trigger non_resurrection)
    t0 = time.monotonic()
    ok_a, assertions_a, cex_a = check_lattice_laws(mutant_resurrect_freed=True)
    if ok_a or cex_a is None or "non_resurrection" not in cex_a.get("laws_broken", []):
        raise AssertionError(f"ANTI-TAUTOLOGY FAILURE: lattice verifier failed to flag non_resurrection on Mutant A: {cex_a}")
    mutants.append({
        "mutant_id": "mutant_a_illegal_freed_to_valid_resurrection",
        "obligation_id": "PO-23",
        "rejected": True,
        "assertions_before_counterexample": assertions_a,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 3),
        "counterexample": cex_a,
    })

    # Mutant B: EBR 1-epoch premature reclamation bug
    t0 = time.monotonic()
    ebr_mut = run_ebr_bfs_model_check(num_threads=2, max_epoch=3, mutant_1epoch_reclaim=True)
    if ebr_mut["safe"] or ebr_mut["counterexample"] is None:
        raise AssertionError("ANTI-TAUTOLOGY FAILURE: EBR BFS verifier failed to catch 1-epoch premature reclamation mutant!")
    mutants.append({
        "mutant_id": "mutant_b_ebr_1epoch_premature_reclaim",
        "obligation_id": "PO-09",
        "rejected": True,
        "states_explored": ebr_mut["states_explored"],
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 3),
        "counterexample": ebr_mut["counterexample"],
    })

    # Mutant C: ARMv8 Ordering::Relaxed store weakening on Release-Acquire publish pair
    t0 = time.monotonic()
    evs_mut, pred_mut = litmus_mp(writer_flag_ord="rlx", reader_flag_ord="acq")
    res_arm = check_litmus_axiomatic("MP_RlxAcq_Mutant", evs_mut, pred_mut, "aarch64-ARMv8")
    res_tso = check_litmus_axiomatic("MP_RlxAcq_Mutant", evs_mut, pred_mut, "x86_64-TSO")
    if not res_arm["bad_outcome_allowed"] or res_arm["counterexample"] is None:
        raise AssertionError("ANTI-TAUTOLOGY FAILURE: ARMv8 litmus verifier failed to catch Relaxed store weakening mutant!")
    if res_tso["bad_outcome_allowed"]:
        raise AssertionError("MODEL BUG: x86_64-TSO must forbid W->W reordering in MP_RlxAcq!")
    mutants.append({
        "mutant_id": "mutant_c_armv8_relaxed_store_publish_weakening",
        "obligation_id": "PO-09",
        "rejected": True,
        "armv8_bad_outcome_allowed": res_arm["bad_outcome_allowed"],
        "tso_bad_outcome_allowed": res_tso["bad_outcome_allowed"],
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 3),
        "counterexample": res_arm["counterexample"],
    })

    # Mutant D: ARMv8 Seqlock with fences removed -> torn snapshot allowed
    t0 = time.monotonic()
    evs_seq, pred_seq = litmus_seqlock(include_fences=False)
    res_seq_arm = check_litmus_axiomatic("Seqlock_NoFences_Mutant", evs_seq, pred_seq, "aarch64-ARMv8")
    if not res_seq_arm["bad_outcome_allowed"] or res_seq_arm["counterexample"] is None:
        raise AssertionError("ANTI-TAUTOLOGY FAILURE: ARMv8 litmus verifier failed to catch fence-less Seqlock torn read!")
    mutants.append({
        "mutant_id": "mutant_d_armv8_seqlock_missing_fences_torn_read",
        "obligation_id": "PO-09",
        "rejected": True,
        "armv8_bad_outcome_allowed": res_seq_arm["bad_outcome_allowed"],
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 3),
        "counterexample": res_seq_arm["counterexample"],
    })

    # Mutant E (PO-22): Galois concretization fails to clamp out-of-bounds requested_size > remaining
    t0 = time.monotonic()
    ok_e, assertions_e, cex_e = check_galois_laws(mutant_unclamped_oob=True)
    if ok_e or cex_e is None or "live_oob_clamp_soundness" not in cex_e.get("laws_broken", []):
        raise AssertionError(f"ANTI-TAUTOLOGY FAILURE: Galois verifier failed to reject unclamped OOB Mutant E: {cex_e}")
    mutants.append({
        "mutant_id": "mutant_e_galois_unclamped_oob_proceed",
        "obligation_id": "PO-22",
        "rejected": True,
        "assertions_before_counterexample": assertions_e,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 3),
        "counterexample": cex_e,
    })

    # Mutant F (PO-24): Dual-key / finalization domain collapse (tail reuses K_hdr + 0xFF SipHash-2-4)
    t0 = time.monotonic()
    ok_f, assertions_f, cex_f = check_canary_domain_separation(mutant_collapse_domain=True)
    if (
        ok_f
        or cex_f is None
        or "header_tail_domain_separation" not in cex_f.get("laws_broken", [])
        or "tail_key_diffusion" not in cex_f.get("laws_broken", [])
    ):
        raise AssertionError(f"ANTI-TAUTOLOGY FAILURE: PO-24 verifier failed to reject collapsed-domain Mutant F: {cex_f}")
    mutants.append({
        "mutant_id": "mutant_f_canary_domain_tag_and_key_collapse",
        "obligation_id": "PO-24",
        "rejected": True,
        "assertions_before_counterexample": assertions_f,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 3),
        "counterexample": cex_f,
    })

    return {"all_mutants_rejected": True, "count": len(mutants), "mutants": mutants}


def main() -> int:
    parser = argparse.ArgumentParser(description="Execute FrankenLibC core formal safety proofs with real Z3 and anti-tautology controls.")
    parser.add_argument("--json-out", type=pathlib.Path, default=None, help="Write structured JSON report to path")
    parser.add_argument("--check-solver-only", action="store_true", help="Verify external z3 solver availability and exit")
    args = parser.parse_args()

    try:
        z3_bin, z3_version = resolve_z3()
    except MissingSolverError as exc:
        err_doc = {"status": "skipped_missing_solver", "error": str(exc), "solver_name": "z3"}
        text = json.dumps(err_doc, indent=2, sort_keys=True) + "\n"
        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(text, encoding="utf-8")
        print(text, file=sys.stderr, end="")
        return 2

    if args.check_solver_only:
        print(json.dumps({"status": "solver_ready", "solver_name": "z3", "solver_path": z3_bin, "solver_version": z3_version}))
        return 0

    if not __debug__:
        sys.exit("proof verification requires enabled assertions (disable Python optimization)")

    solver_sha = sha256_file(pathlib.Path(z3_bin))
    t_start = time.monotonic()
    # Narrow algebraic sub-lemmas (PO-01a/PO-02a/PO-03a) are verified by Z3 and
    # negative-mutant tested, but are reported separately from full whole-library
    # `families: ["all"]` theorems so standalone SMT models never inflate scope
    # (bd-reality-202609-lx578q.96).
    sublemmas = [
        verify_po01_mode_immutability(),
        verify_po02_repair_clamp_bounds(),
        verify_po03_deterministic_replay(),
    ]
    obligations = [
        verify_po05_cpomdp_feasibility(),
        verify_po07_sos_barrier_invariance(),
        verify_po09_concurrency(),
        verify_po10_hji_viability_kernel(),
        verify_po22_galois(),
        verify_po23_lattice(),
        verify_po24_canary_nonleakage(),
    ]
    stdio_smt = verify_stdio_tables_smt()
    clean_queries = [o["smt2_artifact"] for o in obligations + sublemmas] + [stdio_smt]
    mutants = verify_negative_mutants({q["path"]: q for q in clean_queries})

    total_assertions = (
        sum(o["assertion_count"] for o in obligations)
        + sum(s["assertion_count"] for s in sublemmas)
        + stdio_smt["check_sat_count"]
    )
    assert total_assertions > 0
    if not hmac.compare_digest(solver_sha, sha256_file(pathlib.Path(z3_bin))):
        sys.exit("Z3 executable changed during proof verification")
    report = {
        "schema_version": "frankenlibc.core_proofs_execution.v2",
        "verifier_version": VERIFIER_VERSION,
        "verifier_sha256": sha256_file(pathlib.Path(__file__).resolve()),
        "solver_name": "z3",
        "solver_version": z3_version,
        "solver_path": z3_bin,
        "solver_sha256": solver_sha,
        "status": "pass",
        "discharged_obligations_verified": len(obligations),
        "sublemmas_verified": len(sublemmas),
        "total_assertions": total_assertions,
        "elapsed_ms": round((time.monotonic() - t_start) * 1000.0, 3),
        "obligations": obligations,
        "sublemmas": sublemmas,
        "stdio_tables_smt": stdio_smt,
        "negative_mutants": mutants,
    }
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(text, encoding="utf-8")
    print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
