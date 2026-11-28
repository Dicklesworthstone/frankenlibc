# Deployment Guide

FrankenLibC currently ships as an interposition-first artifact, not as a full standalone replacement for glibc.

Current deployment status:

- Shipping artifact: `target/release/libfrankenlibc_abi.so`
- Current declared level: `L1` (hardened interposition over host glibc; host glibc remains required, and `L2`/`L3` standalone replacement remains planned).
- Hardened repairs apply to explicitly wired paths; strict compatibility paths frequently bypass full membrane validation.
- Planned standalone artifact: `libfrankenlibc_replace.so` is not shipped yet (L2/L3)

Canonical source artifacts for deployment claims:

- [`tests/conformance/packaging_spec.json`](tests/conformance/packaging_spec.json)
- [`tests/conformance/replacement_levels.json`](tests/conformance/replacement_levels.json)
- [`tests/conformance/runtime_env_inventory.v1.json`](tests/conformance/runtime_env_inventory.v1.json)
- [`tests/conformance/ld_preload_smoke_summary.v1.json`](tests/conformance/ld_preload_smoke_summary.v1.json)

The committed smoke summary (`tests/conformance/ld_preload_smoke_summary.v1.json`) is run `20261126T060600Z-a981c3c1` at source commit `a981c3c1…` (`360 pass / 0 fail / 4 optional skips / 0 xfail`: `178` strict passes and `182` hardened passes), not an automatic qualification of arbitrary later commits. Read each report's source, artifact identity and blocked obligations before using it to justify deployment. A passing declaration/schema checker does not itself promote the replacement level.

## Supported Deployment Model

What works today:

- Per-process interposition through `LD_PRELOAD`
- Strict mode interposition (`FRANKENLIBC_MODE` unset or `strict`)
- Hardened mode interposition (`FRANKENLIBC_MODE=hardened`)
- Gentoo validation lanes and Portage-hook-based preload workflows
- Experimental Debian package generation for the standalone replace artifact,
  gated by `scripts/check_distribution_packaging_contract.sh` and installed
  into an isolated root before any prefix-smoke claim

What does not exist yet:

- No standalone `libc.so.6` replacement flow
- No curl installer
- No published distribution repository or system package manager integration
- No setuid/setgid preload support, because the loader ignores `LD_PRELOAD` there

## Prerequisites

- Linux host
- Nightly Rust toolchain
- `cc` available for integration fixtures and smoke checks
- `python3` for repo automation and E2E tooling
- Optional: `rch` if you want to offload the build

Toolchain bootstrap:

```bash
rustup toolchain install nightly
rustup override set nightly
```

## Build The Artifact

Local build:

```bash
cargo build -p frankenlibc-abi --release
```

Remote-offloaded build:

```bash
rch exec -- cargo build -p frankenlibc-abi --release
```

Expected output:

```bash
target/release/libfrankenlibc_abi.so
```

## Install Options

### Ephemeral repo-local run

```bash
LD_PRELOAD="$PWD/target/release/libfrankenlibc_abi.so" /bin/echo hello
```

### Local user prefix

```bash
install -d "$HOME/.local/lib/frankenlibc"
install -m 755 target/release/libfrankenlibc_abi.so "$HOME/.local/lib/frankenlibc/"
LD_PRELOAD="$HOME/.local/lib/frankenlibc/libfrankenlibc_abi.so" /bin/echo hello
```

### System-style experimental prefix

```bash
sudo install -d /usr/lib/frankenlibc
sudo install -m 755 target/release/libfrankenlibc_abi.so /usr/lib/frankenlibc/
LD_PRELOAD=/usr/lib/frankenlibc/libfrankenlibc_abi.so /bin/echo hello
```

This is still interposition, not libc replacement. Do not repoint `/lib/.../libc.so.6` at FrankenLibC.

## Runtime Modes

`FRANKENLIBC_MODE` is process-wide and resolves once at startup.

| Env value | Resolved mode | Meaning |
|---|---|---|
| unset, `strict`, or anything unrecognized | `strict` | compatibility-first behavior, no repair rewrites |
| `hardened`, `repair`, `tsm`, `full` | `hardened` | repair/deny-capable membrane behavior |

Example strict run:

```bash
LD_PRELOAD="$PWD/target/release/libfrankenlibc_abi.so" /bin/ls
```

Example hardened run:

```bash
FRANKENLIBC_MODE=hardened \
LD_PRELOAD="$PWD/target/release/libfrankenlibc_abi.so" /bin/ls
```

## Runtime-Math Kill-Switch (bd-06bxm.9)

`FRANKENLIBC_RUNTIME_MATH` provides an escape hatch for processes hit by unexpected regressions from the runtime-math kernel. When set to `off`, the runtime-math kernel consultation is skipped but basic membrane validation (null/bloom/arena/fingerprint/canary) still runs.

| Env value | Meaning |
|---|---|
| unset, `on`, `1`, `true` | Full runtime-math kernel consultation (default) |
| `off` | Skip runtime-math kernel, basic membrane validation only |
| anything else | Log warning, fall back to `on` |

The value is resolved once at init and immutable after. This is process-level, not per-call.

Example disabling runtime-math:

```bash
FRANKENLIBC_RUNTIME_MATH=off FRANKENLIBC_MODE=hardened \
LD_PRELOAD="$PWD/target/release/libfrankenlibc_abi.so" /bin/ls
```

Use this knob when you need to quickly rule out the runtime-math layer as a regression source without disabling the entire membrane or reverting to an old build.

## Operator Configuration

Primary deployment-facing variables:

| Variable | Default | Purpose |
|---|---|---|
| `FRANKENLIBC_MODE` | `strict` | Selects strict vs hardened mode |
| `FRANKENLIBC_RUNTIME_MATH` | `on` | Enable/disable runtime-math kernel consultation (bd-06bxm.9) |
| `FRANKENLIBC_LOG` | unset | Structured runtime evidence log destination |
| `FRANKENLIBC_LIB` | auto-detected `target/release/libfrankenlibc_abi.so` | Tooling override for preload library path |
| `FRANKENLIBC_STARTUP_DELEGATE` | `0` | Opt-out: delegates `__libc_start_main` to host glibc (bd-73h55.1) |
| `FRANKENLIBC_STARTUP_PHASE0` | unset | Legacy: `1` forces owned startup, including when startup delegation was requested |
| `FRANKENLIBC_THREAD_NATIVE` | unset | `1` opts into the native thread lifecycle; host NPTL is the preload-compatible default |
| `FRANKENLIBC_THREAD_DELEGATE` | unset | `1` selects host threading, overriding a native-thread request |
| `FRANKENLIBC_E2E_SEED` | `42` | Deterministic replay seed for E2E tooling |
| `FRANKENLIBC_E2E_STRESS_ITERS` | `5` | Stress-iteration control for E2E tooling |
| `FRANKENLIBC_EXTENDED_GATES` | `0` | Enables heavier CI and verification gates |
| `FRANKENLIBC_BENCH_PIN` | `0` | Benchmark-only CPU pinning control |

Gentoo / Portage-specific variables:

| Variable | Default | Purpose |
|---|---|---|
| `FRANKENLIBC_PORTAGE_ENABLE` | `1` | Global kill-switch for Gentoo hooks |
| `FRANKENLIBC_PHASE_ALLOWLIST` | `src_test pkg_test` | Limits which Portage phases activate preload |
| `FRANKENLIBC_PACKAGE_BLOCKLIST` | `sys-libs/glibc sys-apps/shadow` | Prevents preload injection for sensitive packages |
| `FRANKENLIBC_LOG_DIR` | `/var/log/frankenlibc/portage` | Root directory for hook-generated logs |
| `FRANKENLIBC_PORTAGE_LOG` | `/tmp/frankenlibc-portage-hooks.log` | Hook decision log path |
| `FRANKENLIBC_SKIP_STATIC` | `1` | Skips preload during static-only build phases |

For the machine-generated inventory, use [`tests/conformance/runtime_env_inventory.v1.json`](tests/conformance/runtime_env_inventory.v1.json), checking its source freshness against the current implementation.

Example shell setup:

```bash
export FRANKENLIBC_MODE=hardened
export FRANKENLIBC_LOG=/tmp/frankenlibc.jsonl
export FRANKENLIBC_LIB="$PWD/target/release/libfrankenlibc_abi.so"

LD_PRELOAD="$FRANKENLIBC_LIB" /bin/echo configured
```

## Verification Before You Trust A Deployment

Recommended gate order:

```bash
cargo check --workspace --all-targets --keep-going
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
bash scripts/check_packaging.sh
bash scripts/check_replacement_levels.sh
TIMEOUT_SECONDS=10 bash scripts/ld_preload_smoke.sh
```

Useful supporting checks:

```bash
bash scripts/check_support_matrix_maintenance.sh
bash scripts/check_c_fixture_suite.sh
bash scripts/e2e_suite.sh smoke
bash scripts/check_distribution_packaging_contract.sh
```

Interpretation:

- `check_packaging.sh` validates the declared interpose/replace artifact contracts
- `check_distribution_packaging_contract.sh` builds a Debian `.deb` from the
  current `libfrankenlibc_replace.so`, installs it into an isolated dpkg root,
  and validates the installed `/usr/lib/frankenlibc` prefix artifact
- `check_replacement_levels.sh` validates the current maturity-level claim state
- `ld_preload_smoke.sh` runs real dynamic programs in strict and hardened modes
- `e2e_suite.sh` exercises broader replayable scenario packs

## Monitoring And Evidence

Runtime and deployment evidence lives in structured artifacts, not in prose alone.

Useful outputs:

- `FRANKENLIBC_LOG=/path/file.jsonl` for per-run structured runtime logs
- `target/ld_preload_smoke/<run_id>/` for smoke transcripts, traces, and ABI-compat reports
- `target/e2e_suite/<run_id>/` for E2E traces, pair reports, and flake-quarantine reports
- [`tests/conformance/reality_report.v1.json`](tests/conformance/reality_report.v1.json) for its recorded symbol-state snapshot
- [`tests/conformance/claim_reconciliation_report.v1.json`](tests/conformance/claim_reconciliation_report.v1.json) for its recorded docs-vs-artifact claim checks

## Gentoo Deployment And Operations

Gentoo validation is documented separately because it adds Portage hooks, runner configuration, and report generation beyond normal `LD_PRELOAD` use.

Start here:

- [`docs/gentoo/USER-GUIDE.md`](docs/gentoo/USER-GUIDE.md)
- [`docs/gentoo/OPERATIONS.md`](docs/gentoo/OPERATIONS.md)
- [`docs/gentoo/REFERENCE.md`](docs/gentoo/REFERENCE.md)

## Troubleshooting

### `LD_PRELOAD` appears to do nothing

Verify the artifact exists and that the target process is dynamically linked:

```bash
test -f target/release/libfrankenlibc_abi.so
ldd /bin/echo
```

`LD_PRELOAD` will not affect static binaries or setuid/setgid binaries.

### Hardened mode is not emitting logs

Set the log path explicitly:

```bash
FRANKENLIBC_LOG=/tmp/franken.jsonl \
FRANKENLIBC_MODE=hardened \
LD_PRELOAD="$PWD/target/release/libfrankenlibc_abi.so" /bin/echo test
```

### The toolchain is wrong

This repo requires nightly:

```bash
rustup toolchain install nightly
rustup override set nightly
```

### The startup path breaks very early

Owned startup is the default. To isolate a startup regression, set `FRANKENLIBC_STARTUP_DELEGATE=1` and leave `FRANKENLIBC_STARTUP_PHASE0` unset: the legacy value `1` forces owned startup even when delegation is requested. Changing startup selection does not change the default host-thread backend.

### A deployment claim and a report disagree

Check the report's source/artifact identity and the gate's actual predicate, then rerun the relevant gate. Generated files may be stale or internally inconsistent:

```bash
bash scripts/check_packaging.sh
bash scripts/check_replacement_levels.sh
bash scripts/check_claim_reconciliation.sh
```

## Security And Scope Boundaries

- The shipping deployment model still depends on host glibc
- FrankenLibC is not yet a blanket production-readiness claim for arbitrary workloads
- Hardened mode adds repair/deny behavior, but it does not turn unsafe applications into proven-safe programs
- **Confined `libarchive` qualification profile (`libarchive-confined-archive-worker-v1`, [`tests/cve_arena/results/libarchive_qualification_v1/`](tests/cve_arena/results/libarchive_qualification_v1/)):**
  - Exercises real upstream `libarchive` `CVE-2026-45308` (ZIP heap overwrite) and `CVE-2025-5915` (RAR heap over-read) under `bwrap` read-only root confinement (`--unshare-net --unshare-ipc --unshare-uts --die-with-parent`), isolated per-job staging, and out-of-process stock-glibc `v3.8.8` output validation (`bash tests/cve_arena/report.sh --qualification tests/cve_arena/results/libarchive_qualification_v1 --verify`).
  - Both primary CVE cases achieved `safe_rejection_in_tested_case` (`profile_accepted`) under `FRANKENLIBC_MODE=hardened`, all `16/16` acceptance vector keys passed (`conjunction_satisfied=true`), and the 30-block paired `F/H` wall-time 95% CI upper bound (`1.3023x` point, 95% CI `[1.1434, 1.4922]`) satisfied the unchanged `<= 2.0x` operator budget (`S15=true`), yielding integrated `S22` profile disposition **`profile_accepted_bounded`** for `target/release/libfrankenlibc_abi.so` (`sha256=d3af63cd84b36cac73e9175d491ac64f7498e94b382c65138e4f51d15b17de03`).
  - Mandatory deployment exclusions: never rely on `FRANKENLIBC_MODE=strict` for memory-corruption containment (`observed_harm` in `S09`/`S14`); never publish `hardened` clamped outputs directly without independent staging validation (`S11`); compiler-inlined direct pointer stores bypassing libc symbols remain `unsupported` (`S23`); and changing `libfrankenlibc_abi.so`, `libarchive`, or profile flags invalidates prior bundle hashes (`revoked` / `superseded`, `S24`).
- The committed smoke battery is historical evidence for its named artifact and curated cases; fresh source needs its own execution evidence
- Full standalone replacement remains planned work, not a completed deployment path
