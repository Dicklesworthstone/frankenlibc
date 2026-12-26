#!/usr/bin/env bash
# Check all runtime-math probes on one pinned library (bd-06bxm.8).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
LIB_PATH="$("${SCRIPT_DIR}/rch_build_preflight.sh" --smoke-library --fixtures)" || exit 2
export FRANKENLIBC_TEST_LIBRARY="$LIB_PATH" FRANKENLIBC_SMOKE_LIB_PATH="$LIB_PATH"
mkdir -p "$REPO_ROOT/target/runtime_math_live_e2e"
OUT_DIR="$(mktemp -d "$REPO_ROOT/target/runtime_math_live_e2e/run.XXXXXXXX")"

# Create a simple C++ fixture with static constructors
CXX_FIXTURE_SRC="${OUT_DIR}/fixture_cxx_ctors.cpp"

cat > "${CXX_FIXTURE_SRC}" <<'ENDCXX'
#include <iostream>
#include <vector>
#include <string>

// Static constructors that exercise allocator
static std::vector<int> global_vec(100, 42);
static std::string global_str("Constructor-initialized string");

class StaticInit {
public:
    StaticInit() { data.resize(50, 'x'); }
    std::vector<char> data;
};
static StaticInit static_init_obj;

int main() {
    std::cout << "global_vec[0]=" << global_vec[0] << std::endl;
    std::cout << "global_str=" << global_str << std::endl;
    std::cout << "static_init_obj.data.size()=" << static_init_obj.data.size() << std::endl;
    return 0;
}
ENDCXX

exec python3 -B - "$REPO_ROOT" "$OUT_DIR" "$LIB_PATH" <<'PY'
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys

root, run, lib = map(Path, sys.argv[1:])
sys.path.insert(0, str(root / "scripts"))
from ws8_build import digest, on_rch_worker, probe_environment, stage_fixture

env = probe_environment()
sha = env.get("E2E_EXPECTED_LIBRARY_SHA256") or digest(lib)
env["E2E_EXPECTED_LIBRARY_SHA256"] = sha
components = {
    "runtime_ready_arming": ("bd-06bxm.1", "runtime_ready_arm_e2e"),
    "observe_feedback_enabled": ("bd-06bxm.2", "observe_feedback_e2e"),
    "strict_mode_observation": ("bd-06bxm.3", "strict_observation_e2e"),
    "submodular_scheduler": ("bd-06bxm.4", "submodular_scheduler_e2e"),
    "pcc_double_free": ("bd-06bxm.5", "pcc_double_free_e2e"),
    "liveness_gates": ("bd-06bxm.6", "runtime_math_liveness_e2e"),
    "heavyweight_perf": ("bd-06bxm.7", "heavyweight_runtime_perf"),
    "killswitch": ("bd-06bxm.9", "runtime_math_killswitch_e2e"),
    "routing_influence": ("bd-reality-202609-lx578q.4", "runtime_math_routing_influence_e2e"),
    "cxx_constructors": ("bd-06bxm.8", None),
}


def execute(name, script, log):
    child_env = env.copy()
    if script is not None:
        command = [root / "scripts" / f"check_{script}.sh"]
        if name == "observe_feedback_enabled":
            command.extend(["--out-dir", run / "feedback"])
        elif name == "strict_mode_observation" and not on_rch_worker():
            # Never fall back to a second dispatch or a previous run if preparation failed.
            child_env.setdefault("FLC_FIXTURE_REUSE_DIR", str(run / "feedback/build"))
        elif name == "runtime_ready_arming":
            command.extend(["--out-dir", run / "arming"])
        elif name == "heavyweight_perf":
            command.extend(["--out-dir", run / "heavyweight"])
        return subprocess.run(command, cwd=root, env=child_env, stdout=log, stderr=subprocess.STDOUT).returncode

    binary = stage_fixture("fixture_cxx_ctors", run)
    child_env.update(FRANKENLIBC_MODE="hardened", LD_PRELOAD=str(lib))
    expected = (b"global_vec[0]=42\nglobal_str=Constructor-initialized string\n"
                b"static_init_obj.data.size()=50\n")
    result = subprocess.run([binary], env=child_env, timeout=10, capture_output=True)
    log.write(result.stdout + result.stderr)
    return result.returncode or int(result.stdout != expected or bool(result.stderr))


print(f"Library {lib} ({sha})\nLogs {run}", flush=True)
results = {}
for name, (_, script) in components.items():
    path = run / f"{name}.log"
    with path.open("xb") as log:
        try:
            if digest(lib) != sha:
                raise ValueError("library changed before probe")
            code = execute(name, script, log)
            if digest(lib) != sha:
                raise ValueError("library changed during probe")
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            log.write(f"{exc}\n".encode())
            code = 2
    results[name] = {"exit_code": code, "log": str(path)}
    print(f"{name}: {'PASS' if code == 0 else f'FAIL ({code}) see {path}'}", flush=True)

passed = sum(row["exit_code"] == 0 for row in results.values())
report = {
    "schema_version": "runtime_math_live_e2e.v1",
    "bead_id": "bd-06bxm.8",
    "lib_path": str(lib), "lib_sha256": sha,
    "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "tests_run": len(results), "tests_passed": passed,
    "component_tests": {name: bead for name, (bead, _) in components.items()},
    "verification": results,
    "overall_status": "pass" if passed == len(components) else "fail",
}
text = json.dumps(report, indent=2) + "\n"
(run / "summary.json").write_text(text)
(root / "tests/conformance/runtime_math_live_e2e.v1.json").write_text(text)
print(f"{passed}/{len(components)} passed, see {run / 'summary.json'}")
sys.exit(int(passed != len(components)))
PY
