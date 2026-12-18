#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BASE_IMAGE="${BASE_IMAGE:-frankenlibc/gentoo-builder:latest}"
INTEGRATION_IMAGE="${INTEGRATION_IMAGE:-frankenlibc/gentoo-frankenlibc:latest}"
LIBRARY="${FRANKENLIBC_TEST_LIBRARY:-${ROOT}/target/release/libfrankenlibc_abi.so}"
INSTALLED_LIB=/opt/frankenlibc/lib/libfrankenlibc_abi.so

# Exercise the real hooks with clean process environments. Keep captured maps
# outside the tested shell so a failed loader cannot report its own success.
if [[ "${1:-}" == --hooks-only ]]; then
    [[ -s "$LIBRARY" ]] || { echo "Missing test library: $LIBRARY" >&2; exit 1; }
    results="$(mktemp -d "${TMPDIR:-/tmp}/frankenlibc-hooks-XXXXXXXX")"
    echo "Hook evidence: $results"
    bwrap --ro-bind / / --dev /dev --proc /proc --tmpfs /opt \
        --ro-bind "$(realpath "$LIBRARY")" "$INSTALLED_LIB" --tmpfs /tmp --bind "$results" /tmp/hooks \
        --clearenv --setenv PATH /usr/bin:/bin -- bash "$0" --hook-cases
    exit 0
fi

if [[ "${1:-}" == --hook-cases ]]; then
    [[ -d /tmp/hooks && -s "$INSTALLED_LIB" ]] || exit 1
    export FLC_HOOK_SCRIPT="${ROOT}/scripts/gentoo/frankenlibc-ebuild-hooks.sh"
    export CATEGORY=sys-apps PN=coreutils PF=coreutils-9.9 EBUILD_PHASE=test USE=""
    export FRANKENLIBC_LOG_DIR=/tmp/runtime
    exclusion="${ROOT}/configs/gentoo/no-frankenlibc.conf"
    for source_file in "$FLC_HOOK_SCRIPT" "$ROOT/configs/gentoo/portage-bashrc" "$ROOT/configs/gentoo/frankenlibc.bashrc"; do
        for scenario in unset zero one empty bad before after compile binary static blocked pn pf missing inherited excluded transition; do
            (
                set -euo pipefail
                label="${source_file##*/}-$scenario"
                echo "Running $label"
                export FRANKENLIBC_PORTAGE_LOG="/tmp/hooks/$label.jsonl"
                export LD_PRELOAD=libm.so.6 FRANKENLIBC_LOG_FILE=/tmp/caller.log
                FRANKENLIBC_LOG=''
                expected=0
                case "$scenario" in
                    unset) expected=1 ;;
                    zero) export FRANKENLIBC_PORTAGE_ENABLE=0 ;;
                    one) export FRANKENLIBC_PORTAGE_ENABLE=1 EBUILD_PHASE=src_test; expected=1 ;;
                    empty) export FRANKENLIBC_PORTAGE_ENABLE='' ;;
                    bad) export FRANKENLIBC_PORTAGE_ENABLE=no ;;
                    before)
                        # shellcheck source=configs/gentoo/no-frankenlibc.conf
                        source "$exclusion" ;;
                    compile) export EBUILD_PHASE=compile ;;
                    binary) export MERGE_TYPE=binary ;;
                    static) export USE="abc static-libs xyz" ;;
                    blocked) export CATEGORY=sys-libs PN=glibc PF=glibc-2.39 ;;
                    pn) export FRANKENLIBC_PACKAGE_BLOCKLIST=sys-apps/coreutils ;;
                    pf) export FRANKENLIBC_PACKAGE_BLOCKLIST=sys-apps/coreutils-9.9 ;;
                    missing) export FRANKENLIBC_LIB=/tmp/missing.so ;;
                    inherited|excluded)
                        export LD_PRELOAD="libm.so.6 $INSTALLED_LIB"
                        if [[ "$scenario" == inherited ]]; then
                            expected=1
                            export EBUILD_PHASE=pkg_test
                        else
                            export FRANKENLIBC_PORTAGE_ENABLE=0
                        fi ;;
                    transition) expected=1 ;;
                esac
                saved_ld="$LD_PRELOAD"
                # shellcheck source=scripts/gentoo/frankenlibc-ebuild-hooks.sh
                source "$source_file"
                if [[ "$scenario" == after ]]; then
                    # shellcheck source=configs/gentoo/no-frankenlibc.conf
                    source "$exclusion"
                fi
                # shellcheck source=scripts/gentoo/frankenlibc-ebuild-hooks.sh
                source "$source_file"
                if [[ "$scenario" == before || "$scenario" == after || "$scenario" == zero ]]; then
                    [[ "$FRANKENLIBC_PORTAGE_ENABLE" == 0 ]]
                fi
                [[ "$LD_PRELOAD" == "$saved_ld" && "$FRANKENLIBC_LOG_FILE" == /tmp/caller.log ]]
                saved_mode="${FRANKENLIBC_MODE-unset}"
                for _ in 1 2; do
                    case "$EBUILD_PHASE" in
                        pkg_test) pre_pkg_test ;;
                        compile) pre_src_compile ;;
                        *) pre_src_test ;;
                    esac
                    [[ "${FRANKENLIBC_PHASE_ACTIVE:-0}" == "$expected" ]]
                    if [[ "$expected" == 1 ]]; then
                        [[ "$FRANKENLIBC_LOG_FILE" == */"$EBUILD_PHASE".jsonl ]]
                        [[ "$LD_PRELOAD" == "$INSTALLED_LIB:$saved_ld" || "$scenario" == inherited ]]
                    else
                        [[ "$LD_PRELOAD" == "$saved_ld" && "$FRANKENLIBC_LOG_FILE" == /tmp/caller.log ]]
                    fi
                    if [[ "$scenario" == inherited ]]; then [[ "$LD_PRELOAD" == "$saved_ld" ]]; fi
                done
                /bin/cat /proc/self/maps > "/tmp/hooks/$label.in"
                if [[ "$scenario" == transition ]]; then
                    export FRANKENLIBC_PORTAGE_ENABLE=0
                    pre_src_test
                    [[ -z "${FRANKENLIBC_PHASE_ACTIVE+x}" && "$LD_PRELOAD" == "$saved_ld" ]]
                fi
                case "$EBUILD_PHASE" in
                    pkg_test) post_pkg_test ;;
                    compile) post_src_compile ;;
                    *) post_src_test ;;
                esac
                frankenlibc::phase_exit
                [[ "$LD_PRELOAD" == "$saved_ld" && "$FRANKENLIBC_LOG_FILE" == /tmp/caller.log ]]
                [[ "${FRANKENLIBC_MODE-unset}" == "$saved_mode" && "${FRANKENLIBC_LOG-unset}" == '' ]]
                [[ "${FRANKENLIBC_LOG@a}" != *x* && -z "${FRANKENLIBC_PHASE_ACTIVE+x}" ]]
                [[ -z "${FRANKENLIBC_PHASE+x}" && -z "${FRANKENLIBC_PACKAGE+x}" ]]
                /bin/cat /proc/self/maps > "/tmp/hooks/$label.out"
            )
        done
    done
    python3 -I - "$INSTALLED_LIB" <<'PY'
import json, os, sys
from pathlib import Path

stat = os.stat(sys.argv[1])
identity = (os.major(stat.st_dev), os.minor(stat.st_dev), stat.st_ino)
def mapped(path):
    maps = path.read_text().splitlines()
    assert maps, path
    for line in maps:
        _, _, _, dev, ino, *_ = line.split()
        major, minor = dev.split(":")
        if (int(major, 16), int(minor, 16), int(ino)) == identity:
            return True
    return False

cases = sorted(Path("/tmp/hooks").glob("*.in"))
assert len(cases) == 51, len(cases)
for path in cases:
    scenario = path.stem.rsplit("-", 1)[1]
    enabled = scenario in {"unset", "one", "inherited", "transition"}
    inherited = scenario in {"inherited", "excluded"}
    assert mapped(path) == (enabled or inherited), path
    assert mapped(path.with_suffix(".out")) == inherited, path
    events = [json.loads(line) for line in path.with_suffix(".jsonl").read_text().splitlines()]
    assert events and all(e["phase"] and e["message"] and "requested" in e for e in events), path
    assert any(e["effective"] == 1 for e in events) == enabled, path
    for event in events:
        if event["effective"]:
            assert event["ld_preload"].replace(":", " ").split().count(sys.argv[1]) == 1, path
        if scenario in {"zero", "before", "after", "excluded"}:
            assert event["requested"] == "0", path
    assert events[-1]["effective"] == 0, path
print(f"PASS {len(cases)} hook cases, candidate device and inode {identity}")
PY
    exit 0
fi

write_sample_logs() {
    local log_root="$1"
    mkdir -p "${log_root}/portage"
    printf "%s\n" "{\"timestamp\":\"2026-02-13T00:00:00Z\",\"event\":\"enable\",\"atom\":\"sys-apps/coreutils-9.9-r1\",\"phase\":\"src_test\",\"pid\":123,\"message\":\"sample\"}" > "${log_root}/portage/hooks.jsonl"
    printf "%s\n" "{\"timestamp\":\"2026-02-13T00:00:01Z\",\"package\":\"sys-apps/coreutils-9.9-r1\",\"phase\":\"src_test\",\"pid\":124,\"call\":\"malloc\",\"args\":{\"size\":4096},\"action\":\"ClampSize\",\"original_size\":4096,\"clamped_size\":4096,\"latency_ns\":180}" > "${log_root}/portage/runtime.jsonl"
}

assert_summary_contract() {
    local summary_path="$1"
    python3 - "${summary_path}" <<'PY'
import json
import sys
from pathlib import Path

summary = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
assert summary["records_total"] == 2, summary
assert summary["parse_errors"] == 0, summary
assert summary["events"]["enable"] == 1, summary
assert any(call == "malloc" and count == 1 for call, count in summary["top_calls"]), summary
assert any(action == "ClampSize" and count == 1 for action, count in summary["top_actions"]), summary
assert summary["latency_ns"] == {"count": 1, "min": 180, "max": 180, "avg": 180}, summary
PY
}

if [[ "${FRANKENLIBC_INTEGRATION_TELEMETRY_ONLY:-0}" == "1" ]]; then
    RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-$$"
    LOG_ROOT="${ROOT}/target/gentoo-integration-telemetry/${RUN_ID}/logs"
    OUTPUT_ROOT="${ROOT}/target/gentoo-integration-telemetry/${RUN_ID}/collected"
    SUMMARY_PATH="${OUTPUT_ROOT}/summary.json"
    write_sample_logs "${LOG_ROOT}"
    "${ROOT}/scripts/gentoo/collect-logs.sh" --log-root "${LOG_ROOT}" --output "${OUTPUT_ROOT}" --no-tar
    test -s "${SUMMARY_PATH}"
    assert_summary_contract "${SUMMARY_PATH}"
    echo "PASS: gentoo frankenlibc telemetry integration validation completed"
    exit 0
fi

if ! command -v docker >/dev/null 2>&1; then
    echo "SKIP: docker not installed"
    exit 0
fi

echo "=== Gentoo FrankenLibC Integration Validation ==="
echo "ROOT=${ROOT}"
echo "BASE_IMAGE=${BASE_IMAGE}"
echo "INTEGRATION_IMAGE=${INTEGRATION_IMAGE}"

if ! docker image inspect "${BASE_IMAGE}" >/dev/null 2>&1; then
    echo "INFO: base image missing, building base images first"
    "${ROOT}/scripts/gentoo/build-base-image.sh"
fi

docker build \
  --build-arg "BASE_IMAGE=${BASE_IMAGE}" \
  -f "${ROOT}/docker/gentoo/Dockerfile.frankenlibc" \
  -t "${INTEGRATION_IMAGE}" \
  "${ROOT}" >/tmp/frankenlibc-integration-build.log

echo "--- check: integration artifacts exist ---"
docker run --rm "${INTEGRATION_IMAGE}" bash -lc \
  "test -f /etc/portage/bashrc && \
   test -f /opt/frankenlibc/etc/frankenlibc.toml && \
   test -x /opt/frankenlibc/scripts/gentoo/frankenlibc-ebuild-hooks.sh && \
   test -x /opt/frankenlibc/scripts/gentoo/build-package.sh && \
   test -x /opt/frankenlibc/scripts/gentoo/collect-artifacts.sh && \
   test -x /opt/frankenlibc/scripts/gentoo/collect-logs.sh && \
   test -x /opt/frankenlibc/scripts/gentoo/analyze-logs.py && \
   test -f /etc/portage/env/no-frankenlibc.conf"

echo "--- check: preload activates for allowed phase ---"
docker run --rm --mount "type=bind,src=$(realpath "$LIBRARY"),dst=$INSTALLED_LIB,readonly" "${INTEGRATION_IMAGE}" bash -lc '
  set -euo pipefail
  test -s /opt/frankenlibc/lib/libfrankenlibc_abi.so
  export CATEGORY=sys-apps PN=coreutils PF=coreutils-9.9-r1 EBUILD_PHASE=src_test USE=""
  source /etc/portage/bashrc
  pre_src_test
  [[ "${LD_PRELOAD:-}" == *"/opt/frankenlibc/lib/libfrankenlibc_abi.so"* ]]
  [[ -n "${FRANKENLIBC_LOG_FILE:-}" ]]
  [[ "${FRANKENLIBC_LOG_FILE}" == */src_test.jsonl ]]
  post_src_test
  [[ -z "${LD_PRELOAD:-}" ]]
'

echo "--- check: blocklisted package disables preload ---"
docker run --rm --mount "type=bind,src=$(realpath "$LIBRARY"),dst=$INSTALLED_LIB,readonly" "${INTEGRATION_IMAGE}" bash -lc '
  set -euo pipefail
  test -s /opt/frankenlibc/lib/libfrankenlibc_abi.so
  export CATEGORY=sys-libs PN=glibc PF=glibc-2.39 EBUILD_PHASE=src_test USE=""
  source /etc/portage/bashrc
  pre_src_test
  [[ -z "${LD_PRELOAD:-}" ]]
'

echo "--- check: log collection + analysis tooling ---"
docker run --rm "${INTEGRATION_IMAGE}" bash -lc '
  set -euo pipefail
  mkdir -p /var/log/frankenlibc/portage
  printf "%s\n" "{\"timestamp\":\"2026-02-13T00:00:00Z\",\"event\":\"enable\",\"atom\":\"sys-apps/coreutils-9.9-r1\",\"phase\":\"src_test\",\"pid\":123,\"message\":\"sample\"}" > /var/log/frankenlibc/portage/hooks.jsonl
  printf "%s\n" "{\"timestamp\":\"2026-02-13T00:00:01Z\",\"package\":\"sys-apps/coreutils-9.9-r1\",\"phase\":\"src_test\",\"pid\":124,\"call\":\"malloc\",\"args\":{\"size\":4096},\"action\":\"ClampSize\",\"original_size\":4096,\"clamped_size\":4096,\"latency_ns\":180}" > /var/log/frankenlibc/portage/runtime.jsonl
  /opt/frankenlibc/scripts/gentoo/collect-logs.sh --log-root /var/log/frankenlibc --output /tmp/frankenlibc-collected --no-tar
  python3 /opt/frankenlibc/scripts/gentoo/analyze-logs.py /tmp/frankenlibc-collected --output /tmp/summary.json --json-only >/dev/null
  test -s /tmp/summary.json
  python3 - /tmp/summary.json <<PY
import json
import sys
from pathlib import Path

summary = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
assert summary["records_total"] == 2, summary
assert summary["parse_errors"] == 0, summary
assert summary["events"]["enable"] == 1, summary
assert any(call == "malloc" and count == 1 for call, count in summary["top_calls"]), summary
assert any(action == "ClampSize" and count == 1 for action, count in summary["top_actions"]), summary
assert summary["latency_ns"] == {"count": 1, "min": 180, "max": 180, "avg": 180}, summary
PY
'

echo "PASS: gentoo frankenlibc integration validation completed"
