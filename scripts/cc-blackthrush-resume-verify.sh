#!/usr/bin/env bash
# cc/BlackThrush — disk-recovery resume verification for the stdio membrane/lock campaign.
#
# Operationalizes tests/artifacts/perf/cc-blackthrush-disk-recovery-resume-checklist.md:
# one command does the disk gate -> build-verify the 9 unverified byte-identical levers
# -> run every authored head-to-head bench in order. Run ONLY after the DISK-LOW /
# no-cargo directive has lifted.
#
# Usage:  bash scripts/cc-blackthrush-resume-verify.sh
set -euo pipefail
unset LD_PRELOAD LD_AUDIT FRANKENLIBC_MODE
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$root" || exit 2
driver="$root/scripts/rch_build_preflight.sh"
mkdir -p "$root/target"
run_dir="$(mktemp -d "$root/target/stdio-recovery-XXXXXXXX")"
echo "== Step 1: disk and worker admission, measured ABI build ($run_dir) =="
if ! "$driver" --build-interpose "$run_dir" >&2; then
    echo "Recovery stopped before tests and benchmarks. See $run_dir/library_build.jsonl" >&2
    exit 2
fi
before="$("$driver" --verify-interpose "$run_dir")"
revision="$(python3 -B -c 'import json, sys; print(json.load(sys.stdin)["source_commit"])' <<< "$before")"

run_remote() {
    local label="$1"
    shift
    # A long campaign can outlive the initial disk and worker reservations.
    # Each invocation uses the same revision, with no local Cargo fallback.
    local admission worker
    if ! admission="$("$driver" x86_64)"; then
        echo "$admission" >&2
        return 2
    fi
    worker="$(python3 -B -c 'import json, sys
row = json.load(sys.stdin)
if row["source_commit"] != sys.argv[1]:
    sys.exit("release revision changed during recovery")
print(row["worker_id"])' "$revision" <<< "$admission")"
    CARGO_TARGET_DIR="$run_dir/$label-target" RCH_REQUIRE_REMOTE=1 \
        RCH_ENV_ALLOWLIST="${RCH_ENV_ALLOWLIST:+$RCH_ENV_ALLOWLIST,}CARGO_TARGET_DIR" \
        rch exec --require-remote --worker "$worker" \
        --base "$revision" --clean-overlay --no-overlay --source-content-receipt -- \
        cargo "$@" --locked 2>&1 | tee "$run_dir/$label.log"
}
echo "== Step 1b: ABI library tests =="
run_remote unit test -p frankenlibc-abi --lib
grep -Eq '^test result: ok\. [1-9][0-9]* passed; 0 failed;' "$run_dir/unit.log"
echo

echo "== Step 2: head-to-head benches (record fl-vs-glibc in docs/NEGATIVE_EVIDENCE.md) =="
# snprintf %s in-process A/B links NO fl symbols -> NO abi-bench feature.
run_remote snprintf_s_strict_ab_bench bench -p frankenlibc-bench --bench snprintf_s_strict_ab_bench
# Share one build of the ABI across all seven linked benchmarks.
run_remote abi-benches bench -p frankenlibc-bench --features abi-bench --no-fail-fast \
    --bench stdio_glibc_baseline_bench --bench fputs_glibc_bench \
    --bench strftime_glibc_bench --bench inet_pton_glibc_bench \
    --bench readdir_glibc_bench --bench sscanf_glibc_bench --bench stdio_mt_contention_bench
after="$("$driver" --verify-interpose "$run_dir")"
if [[ "$before" != "$after" ]]; then
    echo "Measured release changed during recovery" >&2
    exit 1
fi
echo

cat <<'NEXT'
== Step 3: after benches, update docs/NEGATIVE_EVIDENCE.md PENDING -> WIN/NEUTRAL/LOSS ==
Then implement the deferred levers (need cargo + conformance), in priority order:
  1. fallback_remaining range-filter (BYTE-IDENTICAL source fix; Miri/loom/conformance)
  2. registry()-lock refactor (bd-hqo6b6/bd-baifnq; the MT contention bench quantifies payoff)
  3. strict-gated c_str_bytes / scanf format+input scans (printf/scanf conformance)
KEEP/REVERT rule: pure lock-skips stay even if single-thread ~0-gain (MT-contention value);
do NOT re-apply the reverted fputs/printf scan_c_str_len->scan_c_string swaps (semantic change).
NEXT
