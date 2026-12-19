#!/usr/bin/env python3
"""Generate unified exported stub/TODO debt census artifact (bd-1pbw).

This artifact reconciles:
1) Exported taxonomy truth from support_matrix.json.
2) Critical source-level TODO/unimplemented debt in ABI/core paths.
3) Deterministic risk-ranked debt priorities.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter
from json import JSONDecodeError
from pathlib import Path
from typing import Any

BEAD_ID = "bd-1pbw"
UPLIFT_BEAD_ID = "bd-1x3.1"
SCHEMA_VERSION = "v1"

TODO_RE = re.compile(r"\btodo!\s*\(")
UNIMPLEMENTED_RE = re.compile(r"\bunimplemented!\s*\(")
PENDING_PANIC_RE = re.compile(r"\bpanic!\s*\(")
FN_RE = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
EXPORT_FN_RE = re.compile(
    r'\bpub\s+unsafe\s+extern\s+"C"\s+fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\('
)
ANY_EXPORT_FN_RE = re.compile(
    r'\bpub\s+(?:unsafe\s+)?extern\s+"C(?:-unwind)?"\s+fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\('
)
MACRO_STUB_RE = re.compile(
    r'^\s*([A-Za-z_][A-Za-z0-9_]*_stub)!\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)'
)
MSG_RE = re.compile(r"(?:todo|unimplemented|panic)!\s*\(\s*\"([^\"]*)\"")
COMMENT_DECLARED_STUB_RE = re.compile(r"\bStub(?:bed)?\b")

# Audited constant/no-op exports whose trivial body IS the exact upstream/POSIX/RFC specification.
SPEC_EXACT_CONSTANT_EXPORTS: dict[str, str] = {
    "xdr_void": "RFC 4506 / glibc xdr_void(void) unconditionally returns TRUE (1).",
    "__libc_current_sigrtmin": "Linux/glibc NPTL reserves signals 32..33, so SIGRTMIN is exact constant 34.",
    "__libc_current_sigrtmax": "Linux/glibc SIGRTMAX is exact constant 64.",
    "arc4random_addrandom": "OpenBSD/glibc deprecated no-op; CSPRNG self-seeds from kernel getrandom.",
    "arc4random_stir": "OpenBSD/glibc deprecated no-op; CSPRNG self-seeds from kernel getrandom.",
    "__libc_alloc_buffer_create_failure": "glibc alloc_buffer failure sentinel constructor returning {null, null}.",
}

STATUS_ORDER = [
    "Implemented",
    "RawSyscall",
    "WrapsHostLibc",
    "GlibcCallThrough",
    "Stub",
    "DefaultStub",
]

SUMMARY_STATUS_ALIASES = {
    "Implemented": "implemented",
    "RawSyscall": "raw_syscall",
    "WrapsHostLibc": "wraps_host_libc",
    "GlibcCallThrough": "glibc_call_through",
    "Stub": "stub",
    "DefaultStub": "default_stub",
}

FAMILY_WEIGHTS = {
    "threading": 42,
    "setjmp": 40,
    "terminal": 34,
    "resolver": 32,
    "iconv": 30,
    "locale": 28,
    "stdlib": 20,
}

STATUS_WEIGHTS = {
    "Stub": 38,
    "WrapsHostLibc": 32,
    "GlibcCallThrough": 32,
    "RawSyscall": 26,
    "Implemented": 20,
    None: 24,
}

MACRO_WEIGHTS = {
    "unimplemented!": 22,
    "todo!": 18,
    "panic_pending!": 14,
}

CRITICAL_FAMILY_BY_SYMBOL = {
    "setjmp": "setjmp",
    "longjmp": "setjmp",
    "tcgetattr": "terminal",
    "tcsetattr": "terminal",
    "getaddrinfo": "resolver",
    "freeaddrinfo": "resolver",
    "getnameinfo": "resolver",
    "gai_strerror": "resolver",
    "setlocale": "locale",
    "localeconv": "locale",
    "iconv_open": "iconv",
    "iconv": "iconv",
    "iconv_close": "iconv",
    "rand": "stdlib",
    "srand": "stdlib",
    "getenv": "stdlib",
    "setenv": "stdlib",
}


def check_nis_xdr_dispatch(source: str, expected: frozenset[str], stubs: set[str]) -> None:
    """Keep the former NIS macro stubs visible even after the wire implementation landed."""
    for symbol in sorted(expected):
        control = MACRO_STUB_RE.match(f"xdr_stub!({symbol});")
        if not control or control.group(2) != symbol:
            raise ValueError(f"XDR macro stub detector lost its positive control for {symbol}")
    regressed = expected.intersection(stubs)
    if regressed:
        raise ValueError("NIS XDR dispatch regressed to stubs: " + ", ".join(sorted(regressed)))
    codecs = re.findall(r"^nis_codec!\((\w+), \w+\);", source, re.M)
    codecs += re.findall(r'^pub unsafe extern "C" fn (xdr_ypall)\(', source, re.M)
    if len(codecs) != 31 or set(codecs) != expected:
        raise ValueError("expected the complete reviewed set of 31 NIS XDR declarations")


def _load_json(path: Path) -> Any:
    try:
        decoder = json.JSONDecoder()
        return decoder.decode(path.read_text(encoding="utf-8"))
    except JSONDecodeError as err:
        raise SystemExit(f"failed to parse JSON file {path}: {err}") from err


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _json_canonical(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"))


def classify_family(symbol: str) -> str:
    if symbol in CRITICAL_FAMILY_BY_SYMBOL:
        return CRITICAL_FAMILY_BY_SYMBOL[symbol]
    if symbol.startswith("pthread_"):
        return "threading"
    if symbol.startswith("iconv"):
        return "iconv"
    if symbol.startswith("locale") or symbol.startswith("nl_langinfo"):
        return "locale"
    if symbol.startswith("tc"):
        return "terminal"
    return "other"


def parse_debt_macro(line: str) -> str | None:
    if TODO_RE.search(line):
        return "todo!"
    if UNIMPLEMENTED_RE.search(line):
        return "unimplemented!"
    if PENDING_PANIC_RE.search(line):
        lowered = line.lower()
        if "pending" in lowered or "todo" in lowered or "unimplemented" in lowered:
            return "panic_pending!"
    return None


def extract_message(line: str) -> str:
    match = MSG_RE.search(line)
    if not match:
        return ""
    return match.group(1).strip()


def scan_source_debt(
    workspace_root: Path,
    scan_roots: list[Path],
    support_symbols: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for scan_root in sorted(scan_roots, key=lambda p: p.as_posix()):
        for path in sorted(scan_root.rglob("*.rs")):
            path_str = path.as_posix()
            if "/tests/" in path_str:
                continue

            lines = path.read_text(encoding="utf-8").splitlines()
            # Keep scan focused on production code; test modules are usually at file tail.
            for idx, line in enumerate(lines):
                if line.strip().startswith("#[cfg(test)]"):
                    lines = lines[:idx]
                    break

            current_fn: str | None = None
            for line_no, line in enumerate(lines, start=1):
                fn_match = FN_RE.search(line)
                if fn_match:
                    current_fn = fn_match.group(1)

                macro = parse_debt_macro(line)
                if not macro or not current_fn:
                    continue

                family = classify_family(current_fn)
                if family == "other":
                    continue

                support = support_symbols.get(current_fn)
                support_status = support.get("status") if support else None
                in_support = support is not None
                support_module = support.get("module") if support else None
                perf_class = support.get("perf_class") if support else None

                family_weight = FAMILY_WEIGHTS.get(family, 20)
                macro_weight = MACRO_WEIGHTS.get(macro, 10)
                status_weight = STATUS_WEIGHTS.get(support_status, STATUS_WEIGHTS[None])
                visibility_weight = 20 if in_support else 28
                shadow_penalty = 10 if in_support and support_status in {"Implemented", "RawSyscall"} else 0
                occurrence_risk = (
                    family_weight
                    + macro_weight
                    + status_weight
                    + visibility_weight
                    + shadow_penalty
                )

                rows.append(
                    {
                        "symbol": current_fn,
                        "family": family,
                        "macro": macro,
                        "message": extract_message(line),
                        "path": path.relative_to(workspace_root).as_posix(),
                        "line": line_no,
                        "in_support_matrix": in_support,
                        "support_status": support_status,
                        "support_module": support_module,
                        "perf_class": perf_class,
                        "debt_scope": "exported_shadow_debt" if in_support else "critical_non_exported_debt",
                        "occurrence_risk_score": occurrence_risk,
                    }
                )

    rows.sort(
        key=lambda row: (
            row["debt_scope"],
            row["family"],
            row["symbol"],
            row["path"],
            row["line"],
            row["macro"],
        )
    )
    return rows


def classify_comment_stub_family(symbol: str) -> str:
    if symbol.startswith("yp_"):
        return "nis"
    if symbol.startswith("nis_") or symbol.startswith("__nis"):
        return "nis_plus"
    if (
        symbol.startswith("_nss_")
        or symbol.startswith("__nss")
        or symbol.startswith("__internal_")
    ):
        return "nss"
    if (
        symbol.startswith("__libc_")
        or symbol.startswith("__open_catalog")
        or symbol.startswith("__rpc")
        or symbol.startswith("__pmap")
        or symbol.startswith("_dl_")
    ):
        return "glibc_private"
    if symbol.startswith("__fp_") or symbol.startswith("__res_"):
        return "resolver"
    return classify_family(symbol)


def compact_comment_excerpt(lines: list[str]) -> str:
    cleaned: list[str] = []
    for line in lines:
        stripped = line.strip()
        stripped = stripped.removeprefix("///").removeprefix("//!").removeprefix("//").strip()
        if stripped:
            cleaned.append(stripped)
    return " ".join(cleaned)[:260]


def infer_stub_return_contract(comment_excerpt: str) -> str:
    lowered = comment_excerpt.lower()
    if "no-op" in lowered or "no op" in lowered:
        return "no_op"
    if "nss_status_notfound" in lowered or "notfound" in lowered:
        return "nss_status_notfound"
    if "yperr_" in lowered:
        return "yperr_failure"
    if "nis_" in lowered and "unreachable" in lowered:
        return "nis_nameunreachable"
    if "returns null" in lowered or "return null" in lowered:
        return "returns_null"
    if "empty string" in lowered:
        return "returns_empty_string"
    if "returns -1" in lowered or "return -1" in lowered:
        return "returns_minus_one"
    if "returns 0" in lowered or "return 0" in lowered:
        return "returns_zero"
    if "returns 1" in lowered or "return 1" in lowered:
        return "returns_one"
    return "deterministic_failure_or_noop"


def scan_exported_comment_stubs(
    workspace_root: Path,
    scan_roots: list[Path],
    support_symbols: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for scan_root in sorted(scan_roots, key=lambda p: p.as_posix()):
        for path in sorted(scan_root.rglob("*.rs")):
            path_str = path.as_posix()
            if "/tests/" in path_str:
                continue
            lines = path.read_text(encoding="utf-8").splitlines()
            for idx, line in enumerate(lines):
                match = EXPORT_FN_RE.search(line)
                if not match:
                    continue
                symbol = match.group(1)
                comment_lines: list[str] = []
                cursor = idx - 1
                while cursor >= 0:
                    stripped = lines[cursor].strip()
                    if not stripped or stripped.startswith("#["):
                        cursor -= 1
                        continue
                    break
                while cursor >= 0 and lines[cursor].strip().startswith(("///", "//! ", "//")):
                    comment_lines.append(lines[cursor])
                    cursor -= 1
                comment_lines.reverse()
                excerpt = compact_comment_excerpt(comment_lines)
                if not COMMENT_DECLARED_STUB_RE.search(excerpt):
                    continue
                support = support_symbols.get(symbol)
                family = classify_comment_stub_family(symbol)
                rows.append(
                    {
                        "symbol": symbol,
                        "family": family,
                        "path": path.relative_to(workspace_root).as_posix(),
                        "line": idx + 1,
                        "in_support_matrix": support is not None,
                        "support_status": support.get("status") if support else None,
                        "support_module": support.get("module") if support else None,
                        "return_contract_hint": infer_stub_return_contract(excerpt),
                        "comment_excerpt": excerpt,
                        "evidence_scope": "exported_comment_declared_stub",
                        "claim_impact": "visibility_only_not_semantic_parity_proof",
                    }
                )

    rows.sort(key=lambda row: (row["family"], row["path"], row["line"], row["symbol"]))
    return rows


def _strip_rust_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"//[^\n]*", "", text)
    return text


def _classify_trivial_export_body(raw_body: str) -> tuple[str | None, str]:
    """Classify an extern \"C\" function body if it is a trivial stub/no-op/constant."""
    body = _strip_rust_comments(raw_body).strip()
    norm = re.sub(r"\s+", " ", body).strip()
    # Strip purely-discarding `let _ = ident;` / `let _ = (a, b);` prefixes (never function calls)
    stripped = norm
    while True:
        nxt = re.sub(
            r"^(?:let\s+_\s*=\s*(?:[A-Za-z_][A-Za-z0-9_]*|\(\s*[A-Za-z_][A-Za-z0-9_]*(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*)*\s*,?\s*\))\s*;\s*)",
            "",
            stripped,
        ).strip()
        if nxt == stripped:
            break
        stripped = nxt

    if stripped in ("", "()", ";"):
        return "void_noop", norm[:120]

    const_expr = (
        r"(?:return\s+)?(?:"
        r"-?\d+|true|false|0\.0|1\.0|"
        r"(?:core::|std::)?ptr::null(?:_mut)?\(\)|"
        r'b"\\0"\.as_ptr\(\)\s*(?:as\s+\*const\s+c_char|\.cast\(\))|'
        r"[A-Z][A-Z0-9_]+"
        r")\s*;?"
    )
    if re.fullmatch(const_expr, stripped):
        return "constant_return", norm[:120]

    errno_const = (
        r"(?:unsafe\s*\{\s*)?"
        r"(?:(?:crate::)?errno_abi::)?set_abi_errno\(\s*libc::(?:ENOSYS|ENOTSUP|EOPNOTSUPP|EPERM|EAFNOSUPPORT|EINVAL)\s*\)\s*;?\s*"
        r"(?:\}\s*;?\s*)?"
        + const_expr
    )
    if re.fullmatch(errno_const, stripped):
        return "errno_constant_stub", norm[:120]

    return None, norm[:120]


def _extract_attr_block(text: str, fn_start: int) -> str:
    """Collect contiguous attribute/comment lines immediately preceding fn_start."""
    prefix = text[:fn_start]
    lines = prefix.splitlines()
    attrs: list[str] = []
    for line in reversed(lines):
        s = line.strip()
        if not s or s.startswith("//"):
            continue
        if s.startswith("#[") or s.endswith("]") or s.endswith(","):
            attrs.append(s)
            continue
        break
    attrs.reverse()
    return " ".join(attrs)


def _attr_is_debug_or_test_only(attrs: str) -> bool:
    compact = re.sub(r"\s+", "", attrs)
    return (
        "#[cfg(test)]" in compact
        or "#[cfg(debug_assertions)]" in compact
        or "#[cfg(all(debug_assertions," in compact
        or ",debug_assertions))]" in compact
    )


def _load_semantic_contract_patterns(
    semantic_inventory_path: Path | None,
) -> list[tuple[re.Pattern[str], str, str]]:
    if semantic_inventory_path is None or not semantic_inventory_path.is_file():
        return []
    doc = _load_json(semantic_inventory_path)
    patterns: list[tuple[re.Pattern[str], str, str]] = []
    for entry in doc.get("entries", []):
        if not isinstance(entry, dict):
            continue
        cid = str(entry.get("id", ""))
        sclass = str(entry.get("semantic_class", ""))
        for pat in entry.get("symbols", []):
            if isinstance(pat, str) and pat:
                rx = re.compile("^" + re.escape(pat).replace(r"\*", ".*") + "$")
                patterns.append((rx, cid, sclass))
    return patterns


def scan_hidden_ast_macro_stubs(
    workspace_root: Path,
    scan_roots: list[Path],
    support_symbols: dict[str, dict[str, Any]],
    semantic_inventory_path: Path | None = None,
) -> dict[str, Any]:
    """Detect macro-generated stubs and trivial constant/no-op/ENOSYS ABI exports."""
    contract_patterns = _load_semantic_contract_patterns(semantic_inventory_path)

    def match_contract(sym: str) -> tuple[str | None, str | None]:
        for rx, cid, sclass in contract_patterns:
            if rx.match(sym):
                return cid, sclass
        return None, None

    non_trivial_active_syms: set[str] = set()
    raw_candidates: list[dict[str, Any]] = []

    for scan_root in sorted(scan_roots, key=lambda p: p.as_posix()):
        for path in sorted(scan_root.rglob("*.rs")):
            path_str = path.as_posix()
            if "/tests/" in path_str or "crates/frankenlibc-abi/src/" not in path_str:
                continue
            full_text = path.read_text(encoding="utf-8")
            test_idx = full_text.find("\n#[cfg(test)]")
            text = full_text[:test_idx] if test_idx != -1 else full_text
            rel_path = path.relative_to(workspace_root).as_posix()

            # 1. Macro-generated stubs (e.g. xdr_stub!, nss_files_*_stub!)
            for line_no, line in enumerate(text.splitlines(), start=1):
                mm = MACRO_STUB_RE.match(line)
                if not mm:
                    continue
                macro_name, sym = mm.group(1), mm.group(2)
                raw_candidates.append(
                    {
                        "symbol": sym,
                        "kind": "macro_stub",
                        "macro_name": macro_name,
                        "body_excerpt": line.strip()[:120],
                        "path": rel_path,
                        "line": line_no,
                    }
                )

            # 2. Exported extern "C" / "C-unwind" functions with trivial bodies
            for m in ANY_EXPORT_FN_RE.finditer(text):
                sym = m.group(1)
                attrs = _extract_attr_block(text, m.start())
                if _attr_is_debug_or_test_only(attrs):
                    continue
                brace = text.find("{", m.end())
                if brace == -1 or ";" in text[m.start() : brace]:
                    continue
                depth = 0
                end = brace
                for i in range(brace, len(text)):
                    ch = text[i]
                    if ch == "{":
                        depth += 1
                    elif ch == "}":
                        depth -= 1
                        if depth == 0:
                            end = i
                            break
                if depth != 0:
                    continue
                kind, excerpt = _classify_trivial_export_body(text[brace + 1 : end])
                if kind is None:
                    non_trivial_active_syms.add(sym)
                else:
                    line_no = text[: m.start()].count("\n") + 1
                    raw_candidates.append(
                        {
                            "symbol": sym,
                            "kind": kind,
                            "macro_name": None,
                            "body_excerpt": excerpt,
                            "path": rel_path,
                            "line": line_no,
                        }
                    )

    entries: list[dict[str, Any]] = []
    spec_exact_excluded: list[dict[str, Any]] = []
    for cand in raw_candidates:
        sym = cand["symbol"]
        # Ignore architecture-fallback stubs when an active non-trivial implementation exists.
        if sym in non_trivial_active_syms:
            continue
        if sym in SPEC_EXACT_CONSTANT_EXPORTS:
            spec_exact_excluded.append(
                {
                    "symbol": sym,
                    "kind": cand["kind"],
                    "path": cand["path"],
                    "line": cand["line"],
                    "spec_rationale": SPEC_EXACT_CONSTANT_EXPORTS[sym],
                }
            )
            continue
        support = support_symbols.get(sym)
        support_status = support.get("status") if support else None
        contract_id, semantic_class = match_contract(sym)
        has_contract = contract_id is not None
        undocumented_impl = support_status == "Implemented" and not has_contract
        entries.append(
            {
                "symbol": sym,
                "kind": cand["kind"],
                "macro_name": cand["macro_name"],
                "family": classify_comment_stub_family(sym),
                "path": cand["path"],
                "line": cand["line"],
                "body_excerpt": cand["body_excerpt"],
                "in_support_matrix": support is not None,
                "support_status": support_status,
                "support_module": support.get("module") if support else None,
                "has_semantic_contract": has_contract,
                "semantic_contract_id": contract_id,
                "semantic_class": semantic_class,
                "undocumented_implemented": undocumented_impl,
            }
        )

    entries.sort(key=lambda r: (r["kind"], r["path"], r["line"], r["symbol"]))
    spec_exact_excluded.sort(key=lambda r: (r["symbol"], r["path"], r["line"]))
    by_kind = Counter(r["kind"] for r in entries)
    by_family = Counter(r["family"] for r in entries)
    undoc_syms = sorted({r["symbol"] for r in entries if r["undocumented_implemented"]})
    return {
        "purpose": (
            "AST/brace + macro-invocation scan surfacing every macro-generated stub "
            "(*_stub!) and trivial void-no-op / constant-return / ENOSYS-constant ABI export "
            "so no stub can hide behind support_matrix Implemented with Stub=0."
        ),
        "occurrence_count": len(entries),
        "unique_symbol_count": len({r["symbol"] for r in entries}),
        "by_kind": dict(sorted(by_kind.items())),
        "by_family": dict(sorted(by_family.items())),
        "documented_contract_count": sum(1 for r in entries if r["has_semantic_contract"]),
        "undocumented_implemented_count": len(undoc_syms),
        "undocumented_implemented_symbols": undoc_syms,
        "spec_exact_constant_exclusions": spec_exact_excluded,
        "entries": entries,
    }


def risk_tier(score: int) -> str:
    if score >= 120:
        return "critical"
    if score >= 95:
        return "high"
    if score >= 70:
        return "medium"
    return "low"


def build_risk_ranking(
    source_rows: list[dict[str, Any]],
    replacement_view: dict[str, Any],
) -> list[dict[str, Any]]:
    aggregates: dict[str, dict[str, Any]] = {}

    def get_or_create(symbol: str) -> dict[str, Any]:
        if symbol not in aggregates:
            aggregates[symbol] = {
                "symbol": symbol,
                "family": classify_family(symbol),
                "in_support_matrix": False,
                "support_status": None,
                "support_module": None,
                "scopes": set(),
                "occurrences": 0,
                "max_occurrence_risk": 0,
                "hidden_debt": False,
                "shadow_debt": False,
                "replacement_blocker": False,
                "interpose_allowlisted": None,
                "interpose_policy_violation": False,
                "policy_risk": 0,
                "locations": set(),
            }
        return aggregates[symbol]

    for row in source_rows:
        symbol = str(row["symbol"])
        agg = get_or_create(symbol)
        agg["family"] = str(row["family"])
        agg["in_support_matrix"] = bool(row["in_support_matrix"])
        agg["support_status"] = row.get("support_status")
        agg["support_module"] = row.get("support_module")
        agg["scopes"].add(str(row["debt_scope"]))
        agg["occurrences"] += 1
        agg["max_occurrence_risk"] = max(
            int(agg["max_occurrence_risk"]),
            int(row["occurrence_risk_score"]),
        )
        if not agg["in_support_matrix"]:
            agg["hidden_debt"] = True
        if agg["support_status"] in {"Implemented", "RawSyscall"}:
            agg["shadow_debt"] = True
        agg["locations"].add(f"{row['path']}:{row['line']}")

    for blocker in replacement_view.get("exported_replacement_blockers", []):
        symbol = str(blocker["symbol"])
        agg = get_or_create(symbol)
        status = str(blocker["status"])
        module = str(blocker["module"])
        agg["family"] = classify_family(symbol)
        agg["in_support_matrix"] = True
        agg["support_status"] = status
        agg["support_module"] = module
        agg["replacement_blocker"] = True
        agg["interpose_allowlisted"] = bool(blocker["interpose_allowlisted"])
        agg["interpose_policy_violation"] = not bool(blocker["interpose_allowlisted"])
        policy_base = STATUS_WEIGHTS.get(status, STATUS_WEIGHTS[None])
        replacement_blocking_bonus = (
            24 if status in {"GlibcCallThrough", "WrapsHostLibc"} else 32
        )
        interpose_violation_bonus = 18 if agg["interpose_policy_violation"] else 0
        agg["policy_risk"] = max(
            int(agg["policy_risk"]),
            int(policy_base + replacement_blocking_bonus + interpose_violation_bonus),
        )
        agg["locations"].add(f"support_matrix::{module}::{symbol}")

    ranking: list[dict[str, Any]] = []
    for symbol, agg in aggregates.items():
        occurrences = int(agg["occurrences"])
        max_occurrence_risk = int(agg["max_occurrence_risk"])
        occurrence_bonus = min(occurrences * 4, 16)
        hidden_debt_bonus = 8 if bool(agg["hidden_debt"]) else 0
        policy_risk = int(agg["policy_risk"])
        score = max_occurrence_risk + occurrence_bonus + hidden_debt_bonus + policy_risk

        if bool(agg["replacement_blocker"]):
            scope = "replacement_policy_gap"
        elif agg["scopes"]:
            scope = ",".join(sorted(str(s) for s in agg["scopes"]))
        else:
            scope = "critical_non_exported_debt"

        support_status = agg["support_status"]
        rationale = [
            f"family={agg['family']}",
            f"scope={scope}",
            f"support_status={support_status if support_status is not None else 'non_exported'}",
            f"occurrences={occurrences}",
        ]
        if bool(agg["hidden_debt"]):
            rationale.append("hidden_from_exported_taxonomy=true")
        if bool(agg["shadow_debt"]):
            rationale.append("shadow_debt_against_reported_status=true")
        if bool(agg["replacement_blocker"]):
            rationale.append("replacement_profile_blocker=true")
        if bool(agg["interpose_policy_violation"]):
            rationale.append("interpose_allowlist_violation=true")

        ranking.append(
            {
                "symbol": symbol,
                "family": str(agg["family"]),
                "debt_scope": scope,
                "in_support_matrix": bool(agg["in_support_matrix"]),
                "support_status": support_status,
                "support_module": agg["support_module"],
                "occurrences": occurrences,
                "replacement_blocker": bool(agg["replacement_blocker"]),
                "interpose_allowlisted": agg["interpose_allowlisted"],
                "interpose_policy_violation": bool(agg["interpose_policy_violation"]),
                "risk_score": score,
                "risk_tier": risk_tier(score),
                "rationale": rationale,
                "locations": sorted(str(loc) for loc in agg["locations"]),
            }
        )

    ranking.sort(
        key=lambda row: (
            -int(row["risk_score"]),
            str(row["family"]),
            str(row["symbol"]),
        )
    )
    for idx, row in enumerate(ranking, start=1):
        row["rank"] = idx
    return ranking


def build_exported_view(matrix: dict[str, Any]) -> dict[str, Any]:
    symbols = matrix.get("symbols", [])
    declared_summary = dict(matrix.get("summary", {}))

    derived_counter: Counter[str] = Counter()
    for row in symbols:
        derived_counter[str(row.get("status", ""))] += 1

    derived_summary = {status: int(derived_counter.get(status, 0)) for status in STATUS_ORDER}
    delta_rows = []
    for status in STATUS_ORDER:
        summary_alias = SUMMARY_STATUS_ALIASES[status]
        declared = int(
            declared_summary.get(status, declared_summary.get(summary_alias, 0))
        )
        derived = int(derived_summary.get(status, 0))
        delta_rows.append(
            {
                "status": status,
                "declared": declared,
                "derived": derived,
                "delta_derived_minus_declared": derived - declared,
            }
        )

    stub_rows = [
        {
            "symbol": str(row.get("symbol", "")),
            "module": str(row.get("module", "")),
            "perf_class": str(row.get("perf_class", "")),
            "priority": int(row.get("priority", 0)),
        }
        for row in symbols
        if row.get("status") == "Stub"
    ]
    stub_rows.sort(key=lambda row: (row["module"], row["symbol"]))

    non_implemented_rows = [
        {
            "symbol": str(row.get("symbol", "")),
            "status": str(row.get("status", "")),
            "module": str(row.get("module", "")),
            "perf_class": str(row.get("perf_class", "")),
            "priority": int(row.get("priority", 0)),
        }
        for row in symbols
        if row.get("status") in {"Stub", "GlibcCallThrough", "WrapsHostLibc"}
    ]
    non_implemented_rows.sort(
        key=lambda row: (row["status"], row["module"], row["symbol"])
    )

    return {
        "declared_summary": declared_summary,
        "derived_summary": derived_summary,
        "summary_delta": delta_rows,
        "total_exported_declared": int(matrix.get("total_exported", 0)),
        "total_exported_derived": len(symbols),
        "stub_symbols": stub_rows,
        "non_implemented_exported_symbols": non_implemented_rows,
    }


def build_replacement_view(
    matrix: dict[str, Any],
    replacement_profile: dict[str, Any],
) -> dict[str, Any]:
    symbols = [row for row in matrix.get("symbols", []) if isinstance(row, dict)]
    interpose_allowlist = set(
        str(module)
        for module in replacement_profile.get("interpose_allowlist", {}).get("modules", [])
    )
    declared_callthrough_modules = set(
        str(module)
        for module in replacement_profile.get("callthrough_families", {}).get("modules", [])
    )

    actual_callthrough_modules = set(
        str(row.get("module", ""))
        for row in symbols
        if row.get("status") in {"GlibcCallThrough", "WrapsHostLibc"}
    )

    replacement_blockers = []
    interpose_unapproved_callthroughs = []
    for row in symbols:
        status = str(row.get("status", ""))
        if status not in {"Stub", "GlibcCallThrough", "WrapsHostLibc"}:
            continue
        symbol = str(row.get("symbol", ""))
        module = str(row.get("module", ""))
        blocker = {
            "symbol": symbol,
            "status": status,
            "module": module,
            "perf_class": str(row.get("perf_class", "")),
            "priority": int(row.get("priority", 0)),
            "interpose_allowlisted": module in interpose_allowlist,
        }
        replacement_blockers.append(blocker)
        if status in {"GlibcCallThrough", "WrapsHostLibc"} and module not in interpose_allowlist:
            interpose_unapproved_callthroughs.append(blocker)

    replacement_blockers.sort(key=lambda row: (row["status"], row["module"], row["symbol"]))
    interpose_unapproved_callthroughs.sort(
        key=lambda row: (row["module"], row["symbol"])
    )

    replacement_profile_data = replacement_profile.get("profiles", {})
    interpose_profile = replacement_profile_data.get("interpose", {})
    replacement_profile_row = replacement_profile_data.get("replacement", {})

    return {
        "profiles": {
            "interpose_call_through_allowed": bool(
                interpose_profile.get("call_through_allowed", False)
            ),
            "replacement_call_through_allowed": bool(
                replacement_profile_row.get("call_through_allowed", True)
            ),
        },
        "interpose_allowlist_modules": sorted(interpose_allowlist),
        "declared_callthrough_family_modules": sorted(declared_callthrough_modules),
        "actual_callthrough_modules": sorted(actual_callthrough_modules),
        "declared_but_not_actual_callthrough_modules": sorted(
            declared_callthrough_modules - actual_callthrough_modules
        ),
        "actual_but_not_declared_callthrough_modules": sorted(
            actual_callthrough_modules - declared_callthrough_modules
        ),
        "exported_replacement_blockers": replacement_blockers,
        "exported_interpose_unapproved_callthroughs": interpose_unapproved_callthroughs,
        "summary": {
            "replacement_blocker_count": len(replacement_blockers),
            "interpose_unapproved_callthrough_count": len(
                interpose_unapproved_callthroughs
            ),
            "claim_alignment_ok": not (
                (declared_callthrough_modules - actual_callthrough_modules)
                or (actual_callthrough_modules - declared_callthrough_modules)
            ),
        },
    }


def build_payload(
    support_matrix_path: Path,
    replacement_profile_path: Path,
    scan_roots: list[Path],
    semantic_inventory_path: Path | None = None,
) -> dict[str, Any]:
    workspace_root = support_matrix_path.resolve().parent
    matrix = _load_json(support_matrix_path)
    replacement_profile = _load_json(replacement_profile_path)
    support_symbols = {
        str(row.get("symbol", "")): row
        for row in matrix.get("symbols", [])
        if isinstance(row, dict) and row.get("symbol")
    }

    exported_view = build_exported_view(matrix)
    replacement_view = build_replacement_view(matrix, replacement_profile)
    source_rows = scan_source_debt(workspace_root, scan_roots, support_symbols)
    comment_stub_rows = scan_exported_comment_stubs(
        workspace_root, scan_roots, support_symbols
    )
    hidden_ast_macro_surface = scan_hidden_ast_macro_stubs(
        workspace_root, scan_roots, support_symbols, semantic_inventory_path
    )
    risk_rows = build_risk_ranking(source_rows, replacement_view)

    unique_symbols = sorted({row["symbol"] for row in source_rows})
    by_scope = Counter(row["debt_scope"] for row in source_rows)
    by_family = Counter(row["family"] for row in source_rows)
    comment_stub_by_family = Counter(row["family"] for row in comment_stub_rows)

    matrix_deltas = [
        row
        for row in exported_view["summary_delta"]
        if int(row["delta_derived_minus_declared"]) != 0
    ]

    critical_non_exported_symbols = sorted(
        {
            row["symbol"]
            for row in source_rows
            if not bool(row["in_support_matrix"])
        }
    )
    critical_exported_shadow_symbols = sorted(
        {
            row["symbol"]
            for row in source_rows
            if bool(row["in_support_matrix"])
        }
    )

    top_item = risk_rows[0] if risk_rows else None

    payload = {
        "schema_version": SCHEMA_VERSION,
        "bead": BEAD_ID,
        "uplift_bead": UPLIFT_BEAD_ID,
        "description": (
            "Unified stub/TODO debt census combining exported taxonomy status with "
            "critical non-exported source debt and deterministic risk ranking."
        ),
        "source": {
            "support_matrix_path": support_matrix_path.relative_to(workspace_root).as_posix(),
            "support_matrix_sha256": _sha256(support_matrix_path),
            "replacement_profile_path": replacement_profile_path.relative_to(
                workspace_root
            ).as_posix(),
            "replacement_profile_sha256": _sha256(replacement_profile_path),
            "scan_roots": [root.relative_to(workspace_root).as_posix() for root in scan_roots],
            "detection_macros": ["todo!", "unimplemented!", "panic!(pending-only)"],
            "comment_stub_detection": [
                "exported unsafe extern C functions whose attached comments contain Stub/Stubbed"
            ],
        },
        "exported_taxonomy_view": exported_view,
        "replacement_claim_view": replacement_view,
        "critical_source_debt": {
            "occurrence_count": len(source_rows),
            "unique_symbol_count": len(unique_symbols),
            "by_scope": dict(sorted(by_scope.items())),
            "by_family": dict(sorted(by_family.items())),
            "entries": source_rows,
        },
        "exported_comment_stub_surface": {
            "purpose": (
                "Visibility ledger for exported deterministic stubs declared in active "
                "ABI comments. These rows do not by themselves prove semantic parity or "
                "count as macro TODO debt."
            ),
            "claim_policy": {
                "claim_allowed": False,
                "claim_impact": "visibility_only_not_semantic_parity_proof",
                "replacement_or_parity_claim_requires": [
                    "explicit support-matrix classification",
                    "conformance evidence or documented deterministic failure contract",
                    "RCH-only validation for any Rust behavior change",
                ],
            },
            "occurrence_count": len(comment_stub_rows),
            "unique_symbol_count": len({row["symbol"] for row in comment_stub_rows}),
            "by_family": dict(sorted(comment_stub_by_family.items())),
            "entries": comment_stub_rows,
        },
        "exported_hidden_ast_macro_stub_surface": hidden_ast_macro_surface,
        "risk_policy": {
            "family_weights": FAMILY_WEIGHTS,
            "status_weights": {
                status if status is not None else "non_exported": weight
                for status, weight in STATUS_WEIGHTS.items()
            },
            "macro_weights": MACRO_WEIGHTS,
            "score_formula": (
                "risk_score = max(occurrence_risk_score) + min(occurrences*4,16) + "
                "hidden_debt_bonus(non_exported=8)"
            ),
        },
        "risk_ranked_debt": risk_rows,
        "reconciliation": {
            "exported_stub_count": len(exported_view["stub_symbols"]),
            "exported_non_implemented_count": len(
                exported_view["non_implemented_exported_symbols"]
            ),
            "replacement_blocker_count": int(
                replacement_view["summary"]["replacement_blocker_count"]
            ),
            "interpose_unapproved_callthrough_count": int(
                replacement_view["summary"]["interpose_unapproved_callthrough_count"]
            ),
            "critical_non_exported_todo_count": len(critical_non_exported_symbols),
            "critical_exported_shadow_todo_count": len(critical_exported_shadow_symbols),
            "critical_non_exported_symbols": critical_non_exported_symbols,
            "critical_exported_shadow_symbols": critical_exported_shadow_symbols,
            "replacement_blocker_symbols": [
                row["symbol"] for row in replacement_view["exported_replacement_blockers"]
            ],
            "interpose_unapproved_callthrough_symbols": [
                row["symbol"]
                for row in replacement_view["exported_interpose_unapproved_callthroughs"]
            ],
            "matrix_summary_deltas": matrix_deltas,
            "exported_comment_declared_stub_count": len(comment_stub_rows),
            "exported_comment_declared_stub_symbols": [
                row["symbol"] for row in comment_stub_rows
            ],
            "exported_hidden_ast_macro_stub_count": hidden_ast_macro_surface[
                "unique_symbol_count"
            ],
            "undocumented_implemented_hidden_stub_count": hidden_ast_macro_surface[
                "undocumented_implemented_count"
            ],
            "undocumented_implemented_hidden_stub_symbols": hidden_ast_macro_surface[
                "undocumented_implemented_symbols"
            ],
            "ambiguity_resolved": True,
            "notes": [
                "Exported status and source debt are reported in separate sections to avoid blind spots.",
                "Non-exported critical TODO debt is explicitly ranked so hidden backlog cannot be mistaken for zero debt.",
                "Replacement/interpose claim alignment is included so policy drift is visible in the same ledger.",
                "Comment-declared exported stubs are tracked separately from macro TODO debt so fail-safe ABI placeholders remain visible without being treated as live semantic parity proof.",
            ],
        },
        "summary": {
            "priority_item_count": len(risk_rows),
            "top_priority_symbol": top_item["symbol"] if top_item else None,
            "top_priority_risk_score": top_item["risk_score"] if top_item else 0,
            "replacement_blocker_count": int(
                replacement_view["summary"]["replacement_blocker_count"]
            ),
            "interpose_unapproved_callthrough_count": int(
                replacement_view["summary"]["interpose_unapproved_callthrough_count"]
            ),
            "critical_non_exported_share_pct": (
                round(
                    (len(critical_non_exported_symbols) / len(unique_symbols)) * 100.0,
                    2,
                )
                if unique_symbols
                else 0.0
            ),
            "nonzero_matrix_delta_count": len(matrix_deltas),
            "exported_comment_declared_stub_count": len(comment_stub_rows),
            "exported_hidden_ast_macro_stub_count": hidden_ast_macro_surface[
                "unique_symbol_count"
            ],
            "undocumented_implemented_hidden_stub_count": hidden_ast_macro_surface[
                "undocumented_implemented_count"
            ],
        },
    }
    return payload


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--support-matrix",
        type=Path,
        default=Path("support_matrix.json"),
        help="Path to support_matrix.json",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("tests/conformance/stub_todo_debt_census.v1.json"),
        help="Output artifact path",
    )
    parser.add_argument(
        "--replacement-profile",
        type=Path,
        default=Path("tests/conformance/replacement_profile.json"),
        help="Path to replacement_profile.json",
    )
    parser.add_argument(
        "--scan-root",
        action="append",
        dest="scan_roots",
        default=[],
        help="Additional scan root(s). Defaults to core and abi source roots.",
    )
    parser.add_argument(
        "--semantic-inventory",
        type=Path,
        default=Path("tests/conformance/semantic_contract_inventory.v1.json"),
        help="Path to semantic_contract_inventory.v1.json",
    )
    parser.add_argument(
        "--fail-on-undocumented-stubs",
        action="store_true",
        help="Exit non-zero if any macro/constant/no-op stub labeled Implemented lacks a semantic contract entry",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Check mode: fail if output differs from generated payload",
    )
    args = parser.parse_args()

    support_matrix_path = args.support_matrix.resolve()
    workspace_root = support_matrix_path.parent
    replacement_profile_path = (workspace_root / args.replacement_profile).resolve()
    semantic_inventory_path = (
        args.semantic_inventory.resolve()
        if args.semantic_inventory.is_absolute()
        else (workspace_root / args.semantic_inventory).resolve()
    )

    if args.scan_roots:
        scan_roots = [(workspace_root / Path(root)).resolve() for root in args.scan_roots]
    else:
        scan_roots = [
            (workspace_root / "crates/frankenlibc-core/src").resolve(),
            (workspace_root / "crates/frankenlibc-abi/src").resolve(),
        ]

    for scan_root in scan_roots:
        if not scan_root.exists():
            print(f"FAIL: missing scan root {scan_root}")
            return 1
    if not replacement_profile_path.exists():
        print(f"FAIL: missing replacement profile {replacement_profile_path}")
        return 1

    payload = build_payload(
        support_matrix_path,
        replacement_profile_path,
        scan_roots,
        semantic_inventory_path if semantic_inventory_path.exists() else None,
    )

    undoc_count = payload["reconciliation"]["undocumented_implemented_hidden_stub_count"]
    if args.fail_on_undocumented_stubs and undoc_count > 0:
        undoc_syms = payload["reconciliation"]["undocumented_implemented_hidden_stub_symbols"]
        print(
            f"FAIL: {undoc_count} macro/constant/no-op stub(s) labeled Implemented without semantic contract entries: "
            + ", ".join(undoc_syms[:25])
        )
        return 1

    if args.check:
        if not args.output.exists():
            print(f"FAIL: missing artifact {args.output}")
            return 1
        existing = _load_json(args.output)
        if _json_canonical(existing) != _json_canonical(payload):
            print(f"FAIL: {args.output} is stale. Regenerate with:")
            print(
                f"  {Path(__file__).as_posix()} "
                f"--support-matrix {args.support_matrix.as_posix()} "
                f"--output {args.output.as_posix()}"
            )
            return 1
        print(
            "PASS: unified stub/TODO debt census artifact is current "
            f"(priority_items={payload['summary']['priority_item_count']}, "
            f"non_exported={payload['reconciliation']['critical_non_exported_todo_count']})"
        )
        return 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(
        f"Wrote {args.output} "
        f"(priority_items={payload['summary']['priority_item_count']}, "
        f"non_exported={payload['reconciliation']['critical_non_exported_todo_count']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
