# Gentoo Validation Operations Guide

This runbook is for maintainers operating Gentoo validation lanes day-to-day.

## Running Validation

## Preflight

For a disabled run set `FRANKENLIBC_PORTAGE_ENABLE=0` before the phase
begins. Inspect the hook JSONL for the phase, requested setting, effective
decision and reason. A zero decision means the hook added nothing. A parent
can still supply its own preload. Compare the candidate device and inode
with the mappings of a fresh child during and after the phase.

On Linux with bubblewrap, run the shell controls against a trusted build
without installing it on the host.

```bash
FRANKENLIBC_TEST_LIBRARY="$PWD/target/release/libfrankenlibc_abi.so" \
  tests/gentoo/test-integration.sh --hooks-only
```

Repeated entry restores the previous baseline before re-evaluating the
switch. Exit restores the inherited logging and preload settings. The shell
controls cover both templates. A package qualification also requires the
installed Portage configuration and a real eligible ebuild.

```bash
# Repo root
python3 scripts/gentoo/validate-docs.py --strict
python3 scripts/gentoo/validate_cache.py --cache-dir /var/cache/binpkgs --strict
```

## Fast lane

```bash
scripts/gentoo/fast-validate.sh --hardened
```

## Full lane

```bash
python3 scripts/gentoo/build-runner.py --config configs/gentoo/build-config.toml
python3 scripts/gentoo/test-runner.py --package-file data/gentoo/build-order.txt
```

## Qualify a Gentoo campaign

Use the prepared image described in [test analysis](test-analysis.md).
Select the complete package set before running the tests. The default
release check requires all three levels. The six configured exclusions
remain visible in the report and receive no credit for executed tests.

```bash
export FLC_GENTOO_RELEASE_DATA="$(mktemp -d)"
export FLC_GENTOO_RELEASE_LIBRARY="$PWD/target/release/libfrankenlibc_abi.so"
python3 scripts/gentoo/test-runner.py --release \
  --library "$FLC_GENTOO_RELEASE_LIBRARY" --output "$FLC_GENTOO_RELEASE_DATA" \
  --package-file <(jq -r --slurpfile omit configs/gentoo/exclusions.json \
    '([.tiers[].packages[]] - [$omit[0].exclusions[].package])[]' configs/gentoo/package-tiers.json)
python3 scripts/gentoo/release_gate.py --level all \
  --data-dir "$FLC_GENTOO_RELEASE_DATA" --library "$FLC_GENTOO_RELEASE_LIBRARY" \
  --output "$FLC_GENTOO_RELEASE_DATA/qualification.json"
```

Keep the directory intact. The gate checks the running checkout's commit,
library hash, campaign ID, image, mode, test logs, paired timings and
regression identities together. The full local `scripts/check_release_gate.sh`
uses the same two environment variables and runs the repository checks.
Missing or inconsistent records block release. Simulations only exercise
the reporting path. The technical gate has no override switch.

## Publish report

```bash
python3 scripts/gentoo/generate-report.py \
  --franken-version 0.1.0 \
  --gentoo-stage3 2026-02-01 \
  --output docs/gentoo/VALIDATION-REPORT.md
```

## Monitoring

Generate dashboard snapshots:

```bash
python3 scripts/gentoo/validation_dashboard.py --format both --output artifacts/gentoo-dashboard.json
```

Primary monitoring artifacts:

- `artifacts/gentoo-builds/fast-validate/<timestamp>/summary.json`
- `data/gentoo/perf-results/perf_benchmark_results.v1.json`
- `data/gentoo/healing-analysis/summary.json`
- `data/gentoo/quarantine.json`

## Incident Response

## Build failures spike

1. Identify first failing package atom and phase.
2. Compare baseline vs instrumented output.
3. Check hook JSONL for unexpected skip/enable transitions.
4. Re-run package in `strict` mode to isolate hardened-repair side effects.

## Performance regression

1. Inspect `avg_build_overhead_percent` and per-package overhead.
2. Compare p95/p99 latency metrics.
3. Check healing action inflation by package/call-site.
4. Raise regression report with exact artifact links.

## Logging gap

1. Confirm `FRANKENLIBC_LOG_DIR` and `FRANKENLIBC_PORTAGE_LOG`.
2. Verify writable directories in Docker/host context.
3. Re-run with minimal package and confirm JSONL emission.

## Maintenance

## Weekly

- review exclusion policy drift in `configs/gentoo/exclusions.json`,
- run cache validation and prune stale metadata,
- regenerate dashboard and report snapshots.

## Monthly

- refresh package prioritization (`top100`, tiering),
- evaluate stale open regressions and quarantine entries.

## Upgrades

When updating FrankenLibC version:

1. update reported version in generated report command,
2. run fast lane and full lane with new build,
3. regenerate validation report,
4. archive previous report and compare deltas.

## Related Docs

- [User Guide](./USER-GUIDE.md)
- [Technical Reference](./REFERENCE.md)
- [FAQ](./FAQ.md)
