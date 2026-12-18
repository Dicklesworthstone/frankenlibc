# Gentoo Test Analysis

This workflow compares package test suites in two modes:

1. Baseline (`FRANKENLIBC_PORTAGE_ENABLE=0`)
2. Instrumented (`FRANKENLIBC_PORTAGE_ENABLE=1`, `FRANKENLIBC_MODE=hardened|strict`)

## Artifacts

- `scripts/gentoo/test-runner.py`
- `scripts/gentoo/compare-results.py`
- `scripts/gentoo/analyze-healing.py`
- `data/gentoo/test-baselines/`

## Dry-Run Validation

```bash
python3 scripts/gentoo/test-runner.py \
  --dry-run \
  --package sys-apps/coreutils \
  --output artifacts/gentoo-tests-simulated
```

An explicit preview exits zero when it writes the plan. It reports
`SIMULATED`, zero observed tests and no measured overhead. The preview
cannot write a baseline or share a results directory with a real run.

## Baseline + Instrumented Comparison

Use an installed integration image containing the current Portage hooks
and the package's build and test dependencies. Pass the library to mount
read-only into each container. The runner resolves the local image ID once,
sets [Portage's test feature](https://devmanual.gentoo.org/eclass-reference/make.conf/index.html)
and runs one source package per container without merging dependencies.

```bash
python3 scripts/gentoo/test-runner.py --package sys-apps/coreutils \
  --library target/release/libfrankenlibc_abi.so --output artifacts/gentoo-tests
```

Each package has a `result.json` and a directory named by its `run_id` holding
the two raw logs, lane JSON files and hook output. The aggregate
`summary.json` retains unresolved test identities. A fresh child of the
test hook reports the library that provides `memcpy` and whether it mapped
the candidate. This evidence covers the probe process. Individual tests
can still change their environment or resolve symbols differently.

Comparison output includes:

- `new_failures`
- `new_passes`
- `overhead_percent`
- `changes` and `unresolved` with test names and occurrence numbers
- `verdict` (`NEUTRAL`, `IMPROVEMENT`, `REGRESSION`, `INCOMPLETE` or `SIMULATED`)

Only explicit `PASS:`, `FAIL:` and `SKIP:` records inside the witnessed
phase are counted for comparisons. A matched failure becoming a pass is
an improvement. Missing or newly skipped observations, incomplete phases,
unsupported test results, invalid timing and nonzero process exits block
the comparison. Earlier observations survive interruption. Durations
include container startup and the package build.

## Standalone Comparison

From the repository root, select the run from the package result.

```bash
run_dir=artifacts/gentoo-tests/sys-apps__coreutils
run_dir="$run_dir/$(jq -r .run_id "$run_dir/result.json")"
python3 scripts/gentoo/compare-results.py \
  "$run_dir/baseline.json" "$run_dir/instrumented.json" \
  --output comparison.json
```

The comparator checks original log digests and parses them again. Both
commands exit 1 for a regression and 2 for incomplete or invalid evidence.
Standalone comparison also exits 2 on simulated input. A neutral verdict
can include failures common to both runs.

## Healing Action Breakdown

```bash
python3 scripts/gentoo/analyze-healing.py \
  /path/to/frankenlibc.jsonl \
  --output healing-summary.json
```

## Telemetry Contract

`test-runner.py` writes two telemetry schemas:

- `gentoo_test_execution_telemetry.v1` in each per-package `result.json`
- `gentoo_test_execution_summary_telemetry.v1` in aggregate `summary.json`

Per-package telemetry binds the baseline log, instrumented log,
`frankenlibc_log`, `healing_actions`, `healing_breakdown`, comparison
verdict, and new failure/pass lists. Summary telemetry repeats the
package-level verdict, total test counts, healing count, and FrankenLibC
log path for every package so audit tooling can cite telemetry without
replaying the full Docker run.
