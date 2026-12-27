#!/usr/bin/env python3
"""Generate deterministic inventory for documented FRANKENLIBC_* environment keys."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

KEY_RE = re.compile(r"\b(FRANKENLIBC_[A-Z0-9_]+)\b")

LOADER_SRC = "tools/ld_frankenlibc/src"
ABI_ENV_ROOTS = ("crates/frankenlibc-abi/src", LOADER_SRC)
SCAN_ROOTS = ("crates", "scripts", "tests", LOADER_SRC)
SCAN_EXTS = {".rs", ".sh", ".py"}
SKIP_PATH_SUBSTRINGS = (
    "runtime_env_inventory.v1.json",
    "runtime_env_inventory_test.rs",
    "docs_env_mismatch_test.rs",
    "generate_runtime_env_inventory.py",
    "check_runtime_env_inventory.sh",
    "generate_docs_env_mismatch_report.py",
    "check_docs_env_mismatch.sh",
)


SEMANTICS: dict[str, dict[str, Any]] = {
    "FRANKENLIBC_BENCH_PIN": {
        "default_value": "0",
        "allowed_values": ["0", "1"],
        "parse_rule": "enabled only when value == \"1\"",
        "mutability": "read_per_process_start",
        "mode_impact": "benchmark-only CPU pinning control; no semantic libc behavior change",
        "owner": "bench",
        "safety_impact": "low",
    },
    "FRANKENLIBC_CLOSURE_CONTRACT_PATH": {
        "default_value": "tests/conformance/closure_contract.v1.json",
        "allowed_values": ["filesystem path"],
        "parse_rule": "shell parameter expansion path override",
        "mutability": "per-invocation",
        "mode_impact": "tooling-only gate input path",
        "owner": "harness/scripts",
        "safety_impact": "low",
    },
    "FRANKENLIBC_CLOSURE_LEVEL": {
        "default_value": "empty (auto-select from contract)",
        "allowed_values": ["L0", "L1", "L2", "L3", "empty"],
        "parse_rule": "shell string passthrough to closure gate evaluator",
        "mutability": "per-invocation",
        "mode_impact": "tooling-only release target-level override",
        "owner": "harness/scripts",
        "safety_impact": "low",
    },
    "FRANKENLIBC_CLOSURE_LOG": {
        "default_value": "/tmp/frankenlibc_closure_contract.log.jsonl",
        "allowed_values": ["filesystem path"],
        "parse_rule": "shell parameter expansion path override",
        "mutability": "per-invocation",
        "mode_impact": "tooling-only evidence log destination",
        "owner": "harness/scripts",
        "safety_impact": "low",
    },
    "FRANKENLIBC_E2E_SEED": {
        "default_value": "42",
        "allowed_values": ["integer >= 0"],
        "parse_rule": "shell numeric string consumed as deterministic seed",
        "mutability": "per-e2e-run",
        "mode_impact": "deterministic scenario replay only",
        "owner": "harness/scripts",
        "safety_impact": "low",
    },
    "FRANKENLIBC_E2E_STRESS_ITERS": {
        "default_value": "5",
        "allowed_values": ["integer >= 1"],
        "parse_rule": "shell numeric string consumed as stress loop count",
        "mutability": "per-e2e-run",
        "mode_impact": "stress workload duration only",
        "owner": "harness/scripts",
        "safety_impact": "low",
    },
    "FRANKENLIBC_EXTENDED_GATES": {
        "default_value": "0",
        "allowed_values": ["0", "1"],
        "parse_rule": "enabled only when value == \"1\"",
        "mutability": "per-ci-run",
        "mode_impact": "enables extended policy/perf/snapshot gates",
        "owner": "scripts/ci",
        "safety_impact": "medium",
    },
    "FRANKENLIBC_HOOKS_LOADED": {
        "default_value": "0",
        "allowed_values": ["0", "1"],
        "parse_rule": "set to \"1\" after first hook source to enforce idempotent shell loading",
        "mutability": "per-shell-session",
        "mode_impact": "Portage hook bootstrap guard only",
        "owner": "scripts/gentoo",
        "safety_impact": "low",
    },
    "FRANKENLIBC_LIB": {
        "default_value": "auto-detected target/release/libfrankenlibc_abi.so",
        "allowed_values": ["filesystem path"],
        "parse_rule": "shell path lookup with existence check",
        "mutability": "per-runner-invocation",
        "mode_impact": "tooling library path override for CVE arena and Gentoo LD_PRELOAD hooks",
        "owner": "tests/cve_arena,scripts/gentoo",
        "safety_impact": "medium",
    },
    "FRANKENLIBC_LOG": {
        "default_value": "unset",
        "allowed_values": ["filesystem path"],
        "parse_rule": "shell export consumed by runtime evidence/metrics logging",
        "mutability": "per-process-start",
        "mode_impact": "runtime evidence log destination",
        "owner": "membrane/metrics,scripts/gentoo",
        "safety_impact": "medium",
    },
    "FRANKENLIBC_LOG_FILE": {
        "default_value": "unset (aliases FRANKENLIBC_LOG when provided by Gentoo tooling)",
        "allowed_values": ["filesystem path"],
        "parse_rule": "shell path alias; exported into FRANKENLIBC_LOG for runtime consumption",
        "mutability": "per-build-or-test-invocation",
        "mode_impact": "tooling-friendly log path variable for Gentoo runners and hooks",
        "owner": "scripts/gentoo,tests/gentoo",
        "safety_impact": "low",
    },
    "FRANKENLIBC_LOG_DIR": {
        "default_value": "/var/log/frankenlibc/portage",
        "allowed_values": ["filesystem path"],
        "parse_rule": "shell path prefix for per-atom/phase log placement",
        "mutability": "per-ebuild-run",
        "mode_impact": "Portage hook directory root for FRANKENLIBC_LOG files",
        "owner": "scripts/gentoo",
        "safety_impact": "low",
    },
    "FRANKENLIBC_MODE": {
        "default_value": "strict",
        "allowed_values": [
            "strict",
            "hardened",
            "default",
            "abi",
            "repair",
            "tsm",
            "full",
        ],
        "parse_rule": "case-insensitive parser in membrane config; unknown values resolve to strict",
        "mutability": "process-immutable after first resolution",
        "mode_impact": "selects strict ABI mode vs hardened repair mode",
        "owner": "membrane/config",
        "safety_impact": "high",
    },
    "FRANKENLIBC_PACKAGE_BLOCKLIST": {
        "default_value": "sys-libs/glibc sys-apps/shadow",
        "allowed_values": ["whitespace-delimited package atom list"],
        "parse_rule": "shell word-membership check against CATEGORY/PF atom",
        "mutability": "per-ebuild-run",
        "mode_impact": "blocks LD_PRELOAD injection for sensitive packages",
        "owner": "scripts/gentoo",
        "safety_impact": "medium",
    },
    "FRANKENLIBC_PACKAGE": {
        "default_value": "unset",
        "allowed_values": ["Gentoo atom string (<category>/<package-version>)"],
        "parse_rule": "set by hook from CATEGORY/PF for per-phase context annotation",
        "mutability": "per-phase",
        "mode_impact": "observability context only for hook/session logs",
        "owner": "scripts/gentoo",
        "safety_impact": "low",
    },
    "FRANKENLIBC_PERF_ALLOW_TARGET_VIOLATION": {
        "default_value": "1",
        "allowed_values": ["0", "1"],
        "parse_rule": "shell numeric flag",
        "mutability": "per-perf-gate-run",
        "mode_impact": "policy for perf target budget enforcement strictness",
        "owner": "scripts/perf_gate",
        "safety_impact": "medium",
    },
    "FRANKENLIBC_PERF_ENABLE_KERNEL_SUITE": {
        "default_value": "0",
        "allowed_values": ["0", "1"],
        "parse_rule": "shell numeric flag",
        "mutability": "per-perf-gate-run",
        "mode_impact": "enables additional kernel perf suite branch",
        "owner": "scripts/perf_gate",
        "safety_impact": "low",
    },
    "FRANKENLIBC_PHASE_ACTIVE": {
        "default_value": "unset/0",
        "allowed_values": ["0", "1"],
        "parse_rule": "internal shell phase-activation flag set/unset by hook enter/exit",
        "mutability": "per-hook-invocation",
        "mode_impact": "ensures balanced teardown for temporary preload/log environment",
        "owner": "scripts/gentoo",
        "safety_impact": "low",
    },
    "FRANKENLIBC_PHASE": {
        "default_value": "unset",
        "allowed_values": ["Portage phase identifier (e.g. src_test, pkg_test)"],
        "parse_rule": "set by hook from EBUILD_PHASE when instrumentation is active",
        "mutability": "per-phase",
        "mode_impact": "observability context only for hook/session logs",
        "owner": "scripts/gentoo",
        "safety_impact": "low",
    },
    "FRANKENLIBC_PHASE_ALLOWLIST": {
        "default_value": "src_test pkg_test",
        "allowed_values": ["whitespace-delimited phase names"],
        "parse_rule": "shell word-membership check with src_/pkg_ alias normalization",
        "mutability": "per-ebuild-run",
        "mode_impact": "limits which Portage phases activate FrankenLibC",
        "owner": "scripts/gentoo",
        "safety_impact": "medium",
    },
    "FRANKENLIBC_PORTAGE_ENABLE": {
        "default_value": "1",
        "allowed_values": ["0", "1"],
        "parse_rule": "enabled only when value == \"1\"",
        "mutability": "per-ebuild-run",
        "mode_impact": "global kill-switch for Gentoo Portage hooks",
        "owner": "scripts/gentoo",
        "safety_impact": "medium",
    },
    "FRANKENLIBC_PORTAGE_LOG": {
        "default_value": "/tmp/frankenlibc-portage-hooks.log",
        "allowed_values": ["filesystem path"],
        "parse_rule": "shell path override for hook decision log append",
        "mutability": "per-ebuild-run",
        "mode_impact": "records hook enable/skip decisions for troubleshooting",
        "owner": "scripts/gentoo",
        "safety_impact": "low",
    },
    "FRANKENLIBC_PERF_MAX_LOAD_FACTOR": {
        "default_value": "0.85",
        "allowed_values": ["float > 0"],
        "parse_rule": "shell numeric string parsed by gate",
        "mutability": "per-perf-gate-run",
        "mode_impact": "host load cutoff for overloaded-run skipping",
        "owner": "scripts/perf_gate",
        "safety_impact": "low",
    },
    "FRANKENLIBC_PERF_MAX_REGRESSION_PCT": {
        "default_value": "15",
        "allowed_values": ["integer/float >= 0"],
        "parse_rule": "shell numeric string parsed as percentage threshold",
        "mutability": "per-perf-gate-run",
        "mode_impact": "perf regression fail threshold",
        "owner": "scripts/perf_gate",
        "safety_impact": "medium",
    },
    "FRANKENLIBC_PERF_SKIP_OVERLOADED": {
        "default_value": "1",
        "allowed_values": ["0", "1"],
        "parse_rule": "shell numeric flag",
        "mutability": "per-perf-gate-run",
        "mode_impact": "whether perf gate skips on overloaded hosts",
        "owner": "scripts/perf_gate",
        "safety_impact": "low",
    },
    "FRANKENLIBC_RELEASE_SIMULATE_FAIL_GATE": {
        "default_value": "empty",
        "allowed_values": ["gate name string", "empty"],
        "parse_rule": "python os.environ.get(...).strip(); empty means disabled",
        "mutability": "per-release-dry-run",
        "mode_impact": "injects deterministic release-gate failure for test paths",
        "owner": "scripts/release_dry_run",
        "safety_impact": "low",
    },
    "FRANKENLIBC_RUNTIME_MATH": {
        "default_value": "on",
        "allowed_values": ["on", "off", "1", "true", "unset", "other"],
        "parse_rule": "case-insensitive parser; only off disables, on/1/true/absent/invalid resolve to enabled",
        "mutability": "process-immutable after first runtime-policy resolution",
        "mode_impact": "enables or skips runtime-math kernel consultation before ABI decisions",
        "owner": "abi/runtime_policy",
        "safety_impact": "high",
    },
    "FRANKENLIBC_SKIP_STATIC": {
        "default_value": "1",
        "allowed_values": ["0", "1"],
        "parse_rule": "enabled only when value == \"1\" and USE contains static-libs",
        "mutability": "per-ebuild-run",
        "mode_impact": "skips preload for static-libs builds that cannot use dynamic interposition",
        "owner": "scripts/gentoo",
        "safety_impact": "medium",
    },
    "FRANKENLIBC_STARTUP_DELEGATE": {
        "default_value": "0",
        "allowed_values": ["0", "1", "unset", "other"],
        "parse_rule": "owned startup is default; exact value \"1\" delegates __libc_start_main to host glibc",
        "mutability": "process-startup-time",
        "mode_impact": "opts out of owned startup path for compatibility debugging",
        "owner": "abi/startup_abi",
        "safety_impact": "high",
    },
    "FRANKENLIBC_STARTUP_PHASE0": {
        "default_value": "0",
        "allowed_values": ["0", "1"],
        "parse_rule": "enabled only when value == \"1\"",
        "mutability": "process-startup-time",
        "mode_impact": "gates phase-0 startup path in __libc_start_main",
        "owner": "abi/startup_abi",
        "safety_impact": "high",
    },
    "FRANKENLIBC_THREAD_DELEGATE": {
        "default_value": "0",
        "allowed_values": ["0", "1", "unset", "other"],
        "parse_rule": "exact value 1 overrides THREAD_NATIVE during preload startup. Standalone always selects native threads.",
        "mutability": "process-startup-time prewarm policy",
        "mode_impact": "selects the default host pthread lifecycle in preload mode",
        "owner": "abi/pthread_abi",
        "safety_impact": "high",
    },
    "FRANKENLIBC_TMPDIR": {
        "default_value": "unset (fallback to TMPDIR then /tmp)",
        "allowed_values": ["filesystem path"],
        "parse_rule": "python os.environ lookup chain",
        "mutability": "per-release-dry-run",
        "mode_impact": "tooling artifact temp-root location",
        "owner": "scripts/release_dry_run",
        "safety_impact": "low",
    },
}


# Documented verification controls are distinct from process startup inputs.
for key, owner, default, kind, effect in (
    ("FRANKENLIBC_AARCH64_ARTIFACT", "scripts/run_aarch64_smoke.sh",
     "target/aarch64-unknown-linux-gnu/release/libfrankenlibc_abi.so",
     "library path", "selects the AArch64 library for linked smoke checks"),
    ("FRANKENLIBC_DISTRIBUTION_LOADER", "scripts/check_distribution_packaging_contract.sh", "unset",
     "loader path", "stages the specified loader with the replacement library for package validation"),
    ("FRANKENLIBC_NATIVE_TEARDOWN_STRESS_ITERS", "abi/tests/dlfcn_native_thread_exit_test",
     "2", "positive integer", "sets the native thread teardown loop count"),
    ("FRANKENLIBC_OVERHEAD_HARNESS_OUT_DIR", "bench/strict_hardened_overhead_harness",
     "target/conformance/bd-wpr1n/<lane>", "directory", "sets the overhead report directory"),
    ("FRANKENLIBC_E2E_LIB_PATH", "scripts/e2e_suite.sh", "unset",
     "library path", "pins the E2E library and must agree with any shared library pin"),
    ("FRANKENLIBC_SMOKE_LIB_PATH", "scripts/ws8_build.py", "measured RCH release when unpinned",
     "library path", "selects the interposer for preload smoke and E2E runs"),
    ("FRANKENLIBC_TEST_LIBRARY", "scripts/c_fixture_suite.sh", "unset",
     "library path", "pins the symbol provider for C fixtures, preload smoke and E2E runs"),
    ("FRANKENLIBC_TEST_LOCALE_PATH", "abi/tests", "test-specific locale search",
     "absolute directory", "selects locale data for differential tests"),
):
    SEMANTICS[key] = {
        "default_value": default,
        "allowed_values": [kind],
        "parse_rule": f"read a {kind} for the verification run",
        "mutability": "per test invocation",
        "mode_impact": effect,
        "owner": owner,
        "safety_impact": "low",
    }

# These paths feed the files and resolver backends through secure_var_os.
BACKEND_PATHS = {
    "FRANKENLIBC_ALIASES_PATH": ("aliases_abi", "/etc/aliases"),
    "FRANKENLIBC_GROUP_PATH": ("grp_abi", "/etc/group"),
    "FRANKENLIBC_GSHADOW_PATH": ("pwd_abi", "/etc/gshadow"),
    "FRANKENLIBC_HOSTS_PATH": ("resolv_abi", "/etc/hosts"),
    "FRANKENLIBC_NETWORKS_PATH": ("unistd_abi", "/etc/networks"),
    "FRANKENLIBC_NSSWITCH_CONF": ("nss_module", "/etc/nsswitch.conf"),
    "FRANKENLIBC_PASSWD_PATH": ("pwd_abi", "/etc/passwd"),
    "FRANKENLIBC_PROC_NET_IF_INET6_PATH": ("resolv_abi", "/proc/net/if_inet6"),
    "FRANKENLIBC_PROC_NET_ROUTE_PATH": ("resolv_abi", "/proc/net/route"),
    "FRANKENLIBC_PROTOCOLS_PATH": ("resolv_abi", "/etc/protocols"),
    "FRANKENLIBC_RESOLV_CONF": ("resolv_abi", "/etc/resolv.conf"),
    "FRANKENLIBC_SERVICES_PATH": ("resolv_abi", "/etc/services"),
    "FRANKENLIBC_SHADOW_PATH": ("pwd_abi", "/etc/shadow"),
}
for key, (module, default) in BACKEND_PATHS.items():
    SEMANTICS[key] = {
        "default_value": default,
        "allowed_values": ["nonempty filesystem path"],
        "parse_rule": "use the override only when startup permits environment access",
        "mutability": "backend path selection, subject to provider caching",
        "mode_impact": f"selects the input file used in place of {default}",
        "owner": f"abi/{module}",
        "safety_impact": "high",
    }

SEMANTICS.update({
    "FRANKENLIBC_DNS_PORT": {
        "default_value": "configured server port",
        "allowed_values": ["1..65535"],
        "parse_rule": "use a nonzero u16 when secure_var_os permits the override",
        "mutability": "per hostent query",
        "mode_impact": "overrides the destination port for hostent DNS transport",
        "owner": "abi/resolv_abi",
        "safety_impact": "high",
    },
    "FRANKENLIBC_HEAL_LOG": {
        "default_value": "enabled",
        "allowed_values": ["0", "false", "off", "no", "other"],
        "parse_rule": "disable for the four false values, ignoring ASCII case",
        "mutability": "cached during log initialization",
        "mode_impact": "controls healing event logging",
        "owner": "abi/runtime_policy",
        "safety_impact": "medium",
    },
    "FRANKENLIBC_POLICY_TABLE": {
        "default_value": "unset",
        "allowed_values": ["nonempty filesystem path"],
        "parse_rule": "load a validated policy table when environment access is allowed",
        "mutability": "runtime kernel initialization",
        "mode_impact": "supplies decision policy overrides",
        "owner": "abi/runtime_policy",
        "safety_impact": "high",
    },
    "FRANKENLIBC_OWNED_UNWIND_TRACE": {
        "default_value": "unset",
        "allowed_values": ["any value"],
        "parse_rule": "presence enables tracing when environment access is allowed",
        "mutability": "cached on first eligible use",
        "mode_impact": "writes owned unwinder diagnostics to stderr",
        "owner": "abi/owned_unwind_abi",
        "safety_impact": "medium",
    },
    "FRANKENLIBC_OWNED_UNWIND_JSONL": {
        "default_value": "unset",
        "allowed_values": ["nonempty filesystem path"],
        "parse_rule": "require environment access and a nonempty output path",
        "mutability": "cached on first eligible use",
        "mode_impact": "writes owned unwinder events to the selected file",
        "owner": "abi/owned_unwind_abi",
        "safety_impact": "high",
    },
    "FRANKENLIBC_THREAD_NATIVE": {
        "default_value": "0",
        "allowed_values": ["0", "1", "unset", "other"],
        "parse_rule": "exact value 1 selects native threads unless THREAD_DELEGATE is also 1",
        "mutability": "process-startup-time prewarm policy",
        "mode_impact": "opts into native pthread lifecycle in preload mode. Standalone uses native threads.",
        "owner": "abi/pthread_abi",
        "safety_impact": "high",
    },
    "FRANKENLIBC_THREAD_STACK_SIZE": {
        "default_value": "derived from RLIMIT_STACK or the built-in default",
        "allowed_values": ["integer bytes >= 16384"],
        "parse_rule": "parse as usize and fall back for undersized or invalid values",
        "mutability": "cached on first eligible lookup",
        "mode_impact": "sets the default pthread attribute stack size",
        "owner": "abi/pthread_abi",
        "safety_impact": "high",
    },
    "FRANKENLIBC_HEALING_ACTION_POLICY": {
        "default_value": "unset (all actions default to heal)",
        "allowed_values": ["comma/semicolon-separated <ActionKind|default>=<heal|deny|log_only|escalate>"],
        "parse_rule": "reject the entire specification on an unknown key or disposition, preserving existing policies",
        "mutability": "cached on first eligible lookup or explicit initialize_runtime_log()",
        "mode_impact": "sets per-action healing disposition independently across ClampSize, TruncateWithNull, IgnoreDoubleFree, IgnoreForeignFree, ReallocAsMalloc, ReturnSafeDefault, UpgradeToSafeVariant",
        "owner": "membrane/heal",
        "safety_impact": "high",
    },
    "FRANKENLIBC_CLOSURE_MODE": {
        "default_value": "off",
        "allowed_values": ["off", "strict", "reachable"],
        "parse_rule": "exact lowercase match at startup, trimmed match for native dlopen, otherwise off",
        "mutability": "read at startup qualification and per dlopen closure check",
        "mode_impact": "enables pre-binding loader and dlopen closure qualification (strict whole-image vs profiled reachable closure)",
        "owner": "abi/dlfcn_open,tools/ld_frankenlibc",
        "safety_impact": "high",
    },
    "FRANKENLIBC_CLOSURE_ALLOWLIST": {
        "default_value": "unset (empty allowlist when qualification is enabled)",
        "allowed_values": ["nonempty filesystem path"],
        "parse_rule": "read one entry per line and reject unreadable files. Startup also limits file size and ignores this path under AT_SECURE",
        "mutability": "read at startup qualification and per dlopen closure check",
        "mode_impact": "supplies authorized DSO closure profile and opt-in Rung 1.5 adapter list",
        "owner": "abi/dlfcn_open,tools/ld_frankenlibc",
        "safety_impact": "high",
    },
    "FRANKENLIBC_CLOSURE_DENY_LEARN_LOG": {
        "default_value": "unset",
        "allowed_values": ["nonempty filesystem path"],
        "parse_rule": "append JSONL for nonempty paths. The startup loader ignores this path under AT_SECURE",
        "mutability": "read at startup qualification and per dlopen closure check",
        "mode_impact": "records pre-binding refusal, allocator interposition, and Rung 1.5 isolation telemetry",
        "owner": "abi/dlfcn_open,tools/ld_frankenlibc",
        "safety_impact": "medium",
    },
    "FRANKENLIBC_CLOSURE_ADAPTER": {
        "default_value": "unset",
        "allowed_values": ["rung15"],
        "parse_rule": "enable the adapter for an ASCII case-insensitive match of rung15",
        "mutability": "per dlopen closure check",
        "mode_impact": "alternative opt-in switch for Rung 1.5 isolated adapter loading of allowlisted adapters",
        "owner": "abi/dlfcn_open",
        "safety_impact": "high",
    },
    "FRANKENLIBC_ALLOCATOR_INTERPOSE_POLICY": {
        "default_value": "deny in strict closure mode, observe in reachable, inactive in off",
        "allowed_values": ["observe", "warn", "deny", "reexec", "isolate", "rung15", "adapt"],
        "parse_rule": "startup accepts observe, warn, deny or reexec. Native dlopen trims the value and accepts observe, warn, deny, isolate, rung15 or adapt",
        "mutability": "read at startup qualification and per dlopen closure check",
        "mode_impact": "governs detected exported allocator symbols before binding or initialization",
        "owner": "abi/dlfcn_open,tools/ld_frankenlibc",
        "safety_impact": "high",
    },
    "FRANKENLIBC_RUNG15_ADAPTER": {
        "default_value": "0",
        "allowed_values": ["0", "1", "true", "false"],
        "parse_rule": "enabled when value is \"1\" or ASCII case-insensitive \"true\"",
        "mutability": "per dlopen closure check",
        "mode_impact": "requests RTLD_LOCAL for eligible dlopen groups and a separate namespace in standalone builds",
        "owner": "abi/dlfcn_open",
        "safety_impact": "high",
    },
    "FRANKENLIBC_RUNG15_ADAPTER_ALLOW_UNPROFILED": {
        "default_value": "0",
        "allowed_values": ["0", "1", "true", "false"],
        "parse_rule": "requires either adapter opt-in and a value of 1 or ASCII case-insensitive true",
        "mutability": "per dlopen closure check",
        "mode_impact": "allows reachable mode to adapt unlisted objects",
        "owner": "abi/dlfcn_open",
        "safety_impact": "high",
    },
    "FRANKENLIBC_CLOSURE_REEXEC_REQUEST": {
        "default_value": "unset",
        "allowed_values": ["nonempty filesystem path"],
        "parse_rule": "ignored under AT_SECURE. On refusal append loader_reexec_request JSONL and request handoff unless already active",
        "mutability": "startup qualification",
        "mode_impact": "requests supervisor re-execution under an alternate runtime closure",
        "owner": "tools/ld_frankenlibc",
        "safety_impact": "high",
    },
    "FRANKENLIBC_CLOSURE_REEXEC_EXEC": {
        "default_value": "unset",
        "allowed_values": ["executable filesystem path"],
        "parse_rule": "attempt execve on refusal unless AT_SECURE or the loop guard prevents handoff",
        "mutability": "startup qualification",
        "mode_impact": "direct pre-binding re-execution handoff to an alternate supervisor/runtime binary",
        "owner": "tools/ld_frankenlibc",
        "safety_impact": "high",
    },
    "FRANKENLIBC_CLOSURE_REEXEC_ACTIVE": {
        "default_value": "unset",
        "allowed_values": ["any value"],
        "parse_rule": "the loader sets 1 before handoff and checks for presence to prevent recursion",
        "mutability": "startup qualification",
        "mode_impact": "re-execution loop guard in ld-frankenlibc",
        "owner": "tools/ld_frankenlibc",
        "safety_impact": "medium",
    },
})

# Quoted keys in the ABI source require review even when the metadata table
# has never seen them. These exact test probes have no release entrypoint.
TEST_PROBES = {
    ("owned_tls_cache.rs", "FRANKENLIBC_OPTIONAL_CACHE_EXHAUSTION_CHILD"),
    ("runtime_policy.rs", "FRANKENLIBC_MOD"),  # deliberately truncated prefix
    ("runtime_policy.rs", "FRANKENLIBC_NATIVE_POLICY_TLS_CHILD"),
    ("startup_abi.rs", "FRANKENLIBC_STARTUP_RETURN_FOR_TESTS"),
    ("startup_helpers.rs", "FRANKENLIBC_STATIC_PIE_PROBE"),
}


def classify_scope(path: str) -> str:
    if path.startswith(LOADER_SRC + "/"):
        return "loader"
    if path.startswith("crates/frankenlibc-membrane/"):
        return "membrane"
    if path.startswith("crates/frankenlibc-abi/"):
        return "abi"
    if path.startswith("crates/frankenlibc-core/"):
        return "core"
    if path.startswith("crates/frankenlibc-harness/"):
        return "harness"
    if path.startswith("crates/frankenlibc-bench/"):
        return "bench"
    if path.startswith("scripts/"):
        return "scripts"
    if path.startswith("tests/"):
        return "tests"
    return "other"


def strip_comments(line: str, suffix: str) -> str:
    stripped = line.strip()
    if suffix == ".rs":
        if stripped.startswith("//"):
            return ""
        if "//" in line:
            line = line[: line.index("//")]
        return line.rstrip()
    if suffix in {".sh", ".py"}:
        if stripped.startswith("#"):
            return ""
        return line.rstrip()
    return line.rstrip()


def classify_operation(snippet: str, key: str) -> str:
    # The allocation-free startup parser matches an environment prefix.
    # The '=' in that literal is part of the lookup, not an assignment.
    if f'b"{key}="' in snippet and any(marker in snippet for marker in (
        "const ", "startup_env_var_equals_one(", "cstr_has_byte_prefix(", "env_value(envp, ",
    )):
        return "read"
    read_markers = (
        f'secure_var_os("{key}"',
        f'native_getenv(b"{key}"',
        "std::env::var(",
        "env::var(",
        "std::env::var_os(",
        "env::var_os(",
        "os.environ.get(",
        "os.getenv(",
        "os.environ[",
        "${" + key,
    )
    write_markers = (
        f'env::set_var("{key}"',
        f'env::remove_var("{key}"',
        f'export {key}=',
        f'env.{key}.value=',  # Cargo --config passes this to benchmark processes.
        f'{key}=',
        f'.env("{key}"',
        f"-e \"{key}=",
        f"-e '{key}=",
    )

    has_read = any(marker in snippet for marker in read_markers) or (
        "configured_backend_path(" in snippet and f'"{key}"' in snippet
    )

    has_write = any(marker in snippet for marker in write_markers)

    if has_read and has_write:
        return "read_write"
    if has_read:
        return "read"
    if has_write:
        return "write"
    return "reference"


def scan_sources(root: Path, roots: tuple[str, ...] = SCAN_ROOTS) -> dict[str, list[dict[str, Any]]]:
    findings: dict[str, list[dict[str, Any]]] = {}
    for scan_root in roots:
        base = root / scan_root
        if not base.exists():
            continue
        for path in base.rglob("*"):
            if not path.is_file():
                continue
            if path.suffix not in SCAN_EXTS:
                continue
            rel = path.relative_to(root).as_posix()
            # Closure evidence embeds historical copies of source code.
            # Keep live tests, including the closure gate itself, in scope.
            if re.match(r"tests/conformance/closure_receipts/[^/]+/source/", rel):
                continue
            if rel.startswith("target/") or rel.startswith(".git/"):
                continue
            if any(skip in rel for skip in SKIP_PATH_SUBSTRINGS):
                continue

            try:
                lines = path.read_text(encoding="utf-8").splitlines()
            except UnicodeDecodeError:
                continue

            for idx, original in enumerate(lines, start=1):
                snippet = strip_comments(original, path.suffix)
                if not snippet:
                    continue
                keys = sorted(set(KEY_RE.findall(snippet)))
                if not keys:
                    continue
                for key in keys:
                    findings.setdefault(key, []).append(
                        {
                            "path": rel,
                            "line": idx,
                            "scope": classify_scope(rel),
                            "operation": classify_operation(snippet, key),
                            "snippet": snippet.strip(),
                        }
                    )
    return findings


def build_inventory(findings: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    inventory: list[dict[str, Any]] = []
    unknown_or_ambiguous: list[dict[str, Any]] = []

    # Include documented tooling controls and literal keys from ABI and loader sources.
    # Exclude gate-local overrides, build symbols and debug-only test probes.
    for key in sorted(findings):
        if key not in SEMANTICS and not any(
            row["path"].startswith(tuple(root + "/" for root in ABI_ENV_ROOTS))
            and (Path(row["path"]).name, key) not in TEST_PROBES
            and re.search(rf'"{key}=?"', row["snippet"])
            for row in findings[key]
        ):
            continue
        accesses = sorted(findings[key], key=lambda row: (row["path"], row["line"]))
        counts = {"read": 0, "write": 0, "read_write": 0, "reference": 0}
        for access in accesses:
            counts[access["operation"]] += 1

        metadata = SEMANTICS.get(key)
        if metadata is None:
            unknown_or_ambiguous.append(
                {
                    "env_key": key,
                    "reason": "missing_semantic_metadata",
                    "locations": [
                        {"path": row["path"], "line": row["line"]} for row in accesses[:10]
                    ],
                }
            )
            metadata = {
                "default_value": "unknown",
                "allowed_values": ["unknown"],
                "parse_rule": "unknown",
                "mutability": "unknown",
                "mode_impact": "unknown",
                "owner": "unknown",
                "safety_impact": "unknown",
            }

        inventory.append(
            {
                "env_key": key,
                "metadata": metadata,
                "access_count": len(accesses),
                "read_count": counts["read"] + counts["read_write"],
                "write_count": counts["write"] + counts["read_write"],
                "reference_count": counts["reference"],
                "accesses": accesses,
            }
        )

    summary = {
        "total_keys": len(inventory),
        "keys_with_reads": sum(1 for row in inventory if row["read_count"] > 0),
        "keys_with_writes": sum(1 for row in inventory if row["write_count"] > 0),
        "unknown_or_ambiguous_count": len(unknown_or_ambiguous),
        "scanned_roots": list(SCAN_ROOTS),
        "scanned_extensions": sorted(SCAN_EXTS),
    }

    return {
        "schema_version": "v1",
        "generator": "scripts/generate_runtime_env_inventory.py",
        "inventory": inventory,
        "unknown_or_ambiguous": unknown_or_ambiguous,
        "summary": summary,
    }


def canonical_json(value: dict[str, Any]) -> str:
    return json.dumps(value, indent=2, sort_keys=True) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate deterministic FRANKENLIBC runtime env inventory."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Workspace root (default: repo root)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("tests/conformance/runtime_env_inventory.v1.json"),
        help="Output JSON path relative to --root",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Fail when output differs from generated content",
    )
    parser.add_argument(
        "--stdout",
        action="store_true",
        help="Print generated JSON to stdout",
    )
    args = parser.parse_args()

    root = args.root.resolve()
    output_path = (root / args.output).resolve()
    findings = scan_sources(root)
    payload = build_inventory(findings)
    rendered = canonical_json(payload)

    if args.stdout:
        sys.stdout.write(rendered)
        if not args.check:
            return 0

    if args.check:
        if not output_path.exists():
            print(f"FAIL: missing inventory file: {output_path}", file=sys.stderr)
            return 1
        current = output_path.read_text(encoding="utf-8")
        if current != rendered:
            print(
                "FAIL: runtime env inventory drift detected. "
                "Regenerate with scripts/generate_runtime_env_inventory.py",
                file=sys.stderr,
            )
            return 1
        print(
            f"PASS: runtime env inventory is up-to-date ({payload['summary']['total_keys']} keys)",
            file=sys.stderr if args.stdout else sys.stdout,
        )
        return 0

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(rendered, encoding="utf-8")
    print(f"Wrote {output_path.relative_to(root)} ({payload['summary']['total_keys']} keys)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
