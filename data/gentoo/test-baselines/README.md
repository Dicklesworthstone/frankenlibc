# Gentoo Test Baselines

This directory stores baseline (non-instrumented) test result JSON files
produced by:

```bash
python3 scripts/gentoo/test-runner.py --write-baseline --package sys-apps/coreutils
```

The former preview command `python3 scripts/gentoo/test-runner.py --write-baseline --dry-run`
is rejected. Only completed, paired executions can update the baseline.

File naming convention:

- `<category>__<package>.json`

Example:

- `sys-apps__coreutils.json`
