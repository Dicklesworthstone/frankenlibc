"""Phase 4 release decisions, independent of symbol classification and receipt collection.

The execution JSONL already covered by the build envelope can carry per-version
cases and paired benchmarks. Historical aggregate counts cannot populate these
fields. The report exposes the exact workload IDs and revisions a runner needs.
"""

from collections import defaultdict
from fnmatch import fnmatchcase
import hashlib
import hmac
import json
from statistics import median
import subprocess

import audit_abi_exports as abi_audit
import check_provenance_dag as dag
import generate_host_delegation_census as census
from ws8_build import release_measurement_ok


INPUT_ERRORS = (OSError, ValueError, TypeError, KeyError, AttributeError,
                ArithmeticError, subprocess.SubprocessError)


MODULES = {
    "stdlib": "stdlib", "stdio": "stdio", "io_internal": "stdio", "unistd": "unistd",
    "io": "unistd", "dirent": "dirent", "time": "time", "ctype": "ctype",
    "signal": "signal", "pthread": "pthread", "socket": "sockets", "inet": "sockets",
    "locale": "locale", "math": "math", "fenv": "math", "malloc": "allocator",
    "string": "string", "wchar": "string", "process": "process", "mmap": "virtual memory",
    "poll": "poll",
}
LABELS = {
    "math ops": "math", "stdio file ops": "stdio", "process ops": "process",
    "virtual memory ops": "virtual memory", "pthread sync ops": "pthread",
    "poll ops": "poll", "allocator boundary": "allocator", "memory ops": "memory",
    "string ops": "string",
}
# The obligation inventory also contains contracts that aren't ELF names.
SHARED = {"errno_constants": "__errno_location", "errno_preservation": "__errno_location",
          "teardown_thread_tls": "pthread_key_create"}
FCNTL = {"fcntl", "fcntl64", "__fcntl", "open", "open64", "openat", "openat64",
         "openat2", "creat", "creat64", "__open", "__open64", "__open_2", "__open64_2",
         "__openat_2", "__openat64_2", "__open_nocancel", "__open64_nocancel",
         "posix_fadvise", "posix_fadvise64", "posix_fallocate", "posix_fallocate64"}


def family(symbol, module):
    if symbol in FCNTL:
        return "fcntl"
    if module == "string_abi" and (symbol.lstrip("_").startswith(("mem", "rawmem"))
            or symbol in {"bzero", "bcmp", "bcopy", "explicit_bzero", "explicit_memset",
                          "consttime_bcmp", "consttime_memequal"}):
        return "memory"
    return MODULES.get(module.removesuffix("_abi"), "long tail")


def revision(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, allow_nan=False).encode()).hexdigest()


def declarations(root, matrix):
    """Include version-only aliases, C23 ABIs, data and assembly-only exports."""
    abi = root / "crates/frankenlibc-abi"
    scan = census.scan_export_declarations(root, abi / "src")
    inputs = {"support_rows": revision(matrix["symbols"]),
              "abi_source": census.source_tree_sha256(scan.files, root)}
    profiles, issues = {}, {}
    for profile in census.CFG_PROFILES:
        mode, arch = profile.name.split("-release-linux-")
        expected, metadata = abi_audit.expected_exports(arch, mode)
        inputs.update(metadata["input_sha256"])
        dag.require(metadata["abi_source_tree_sha256"] == inputs["abi_source"],
                    "ABI source changed during scan")
        active = {s for s, profiles_for_symbol in scan.profiles.items() if profile.name in profiles_for_symbol}
        names = {e.name for e in expected}
        dag.require(active <= names, f"undeclared exports in {profile.name}: {sorted(active - names)}")
        profiles[profile.name] = expected
        issues[profile.name] = metadata["inventory_errors"]
    return profiles, inputs, issues


def binding_id(export):
    return export.label().split()[0]


def required_work(root, matrix, profiles, inputs):
    """Derive work from declarations and contracts. Never read pass counts here."""
    symbols = {row["symbol"]: row for row in matrix["symbols"]}
    dag.require(symbols and len(symbols) == len(matrix["symbols"]), "missing/duplicate support symbols")
    bindings = defaultdict(lambda: defaultdict(dict))
    for profile, exports in profiles.items():
        for export, meta in exports.items():
            binding = bindings[export.name][binding_id(export)]
            dag.require(profile not in binding, f"ambiguous binding {export.label()}")
            binding[profile] = dict(kind=export.kind, alias_of=meta.get("alias_of"),
                                    distinct_from=meta.get("distinct_from"))

    def load(name):
        raw = (root / "tests/conformance" / name).read_bytes()
        inputs[name] = hashlib.sha256(raw).hexdigest()
        return dag.parse(raw)

    cases = defaultdict(lambda: {mode: set() for mode in dag.MODES})
    specs = defaultdict(list)
    sources = defaultdict(dict)
    for row in load("posix_obligation_matrix.v1.json")["obligations"]:
        symbol = SHARED.get(row["symbol"], row["symbol"])
        specs[symbol].append([row["obligation_id"], row["posix_ref"], row["obligation_kinds"]])
        for ref in row["test_refs"]:
            mode = ref.rsplit("::", 1)[-1]
            dag.require(mode in dag.MODES, f"unknown case mode {ref}")
            cases[symbol][mode].add(ref)
        for path in row["artifact_refs"]:
            # Legacy matrix rows name cases only. Their recorded results carry no credit.
            if path not in inputs and not path.endswith("/conformance_matrix.v1.json"):
                inputs[path] = dag.digest(root / path)
            if path in inputs:
                sources[symbol][path] = inputs[path]

    controls, shared_cases = defaultdict(dict), defaultdict(dict)
    for row in load("hardened_repair_deny_matrix.v1.json")["entries"]:
        symbol = row["symbol"]
        for ref in row["fixture_case_refs"]:
            path, _, name = ref.partition("#/cases/")
            data = (root / path).read_bytes()
            inputs[path] = hashlib.sha256(data).hexdigest()
            sources[symbol][path] = inputs[path]
            case, = [c for c in dag.parse(data)["cases"] if c["name"] == name]
            dag.require(case["mode"] == "hardened" and ref not in controls[symbol]
                        and case["function"] == {"iconv_open": "iconv"}.get(symbol, symbol),
                        f"ambiguous hardened control {ref}")
            controls[symbol][ref] = dict(policy_id=row["policy_id"], decision_path=row["decision_path"],
                                         healing_action=row["healing_action"], output=case["expected_output"],
                                         errno=case["expected_errno"])
            # A repair fixture can also appear in the POSIX index. Judge it
            # against the independent policy, never against host UB.
            for case_id in cases[symbol]["hardened"].copy():
                if case_id.endswith(f"::{name}::hardened"):
                    shared_cases[symbol][case_id] = ref
                    cases[symbol]["hardened"].remove(case_id)

    baseline = load("perf_baseline_spec.json")
    policy = load("perf_budget_policy.json")
    limit = min(baseline["regression_detection"]["max_regression_pct"],
                policy["regression_policy"]["max_regression_pct"])
    bench_specs = {}
    for suite in baseline["benchmark_suites"]["suites"]:
        plan = suite["criterion_config"]
        dag.require(type(plan["sample_size"]) is int and plan["sample_size"] > 0,
                    f"invalid sample size for {suite['id']}")
        for benchmark in suite["benchmarks"]:
            key = suite["id"] + "/" + benchmark["name"]
            dag.require(key not in bench_specs, f"ambiguous benchmark {key}")
            bench_specs[key] = plan
    benches = defaultdict(lambda: {mode: {} for mode in dag.MODES})
    for row in load("benchmark_coverage_inventory.v1.json")["inventory_rows"]:
        b = row["current_benchmark"]
        if row["missing_benchmark_reason"] != "none" or not b["mode_aware"]:
            continue
        key = b["benchmark_id"]
        dag.require(key in bench_specs, f"unknown benchmark {key}")
        # A representative inventory row must not erase the other reviewed sizes.
        symbol, mode = row["symbol"], row["runtime_mode"]
        suite = key.split("/")[0]
        source = dag.digest(root / b["bench_file"])
        for workload in sorted(bench_specs):
            if workload == key or workload.startswith(f"{suite}/{symbol}_"):
                # Bind sample count, warm-up and measurement settings to the
                # workload revision before looking at either arm's timings.
                benches[symbol][mode][workload] = dict(source_sha256=source,
                                                       criterion_config=bench_specs[workload])

    blockers = load("semantic_contract_inventory.v1.json")["entries"]
    blockers += load("support_semantic_overlay.v1.json")["audited_entries"]
    patterns = {p for row in blockers for p in row["symbols"]}
    hosted = {r["symbol"] for r in load("host_delegation_census.v1.json")["symbol_census"]}
    hosted.update(r["symbol"] for sub in load("hard_parts_truth_table.v1.json")["subsystems"]
                  for r in sub.get("support_expectations", {}).get("required_symbols", [])
                  if r.get("status") == "WrapsHostLibc")
    required = {}
    for name in sorted(set(symbols) | set(bindings) | set(specs) | set(controls)):
        support = symbols.get(name, {})
        reasons = []
        if not bindings[name]:
            reasons.append("unqualified declaration")
        if name in hosted or support.get("status") not in ("Implemented", "RawSyscall"):
            reasons.append("hosted or unsupported")
        if name in abi_audit.NIS_REQUIREMENT:
            reasons.append(f"unavailable capability: {abi_audit.NIS_REQUIREMENT[name]}")
        if any(fnmatchcase(name, pattern) for pattern in patterns):
            reasons.append("open semantic contract")
        if not specs[name]:
            reasons.append("missing spec obligation")
        for mode in dag.MODES:
            if not cases[name][mode] and not (mode == "hardened" and controls[name]):
                reasons.append(f"missing {mode} workload")
            if not benches[name][mode]:
                reasons.append(f"no reviewed {mode} comparator")
        for key, membership in sorted((bindings[name] or {name: {}}).items()):
            work = dict(family=family(name, support.get("module", "")), symbol=name,
                        profiles=membership,
                        obligations=specs[name], cases={m: sorted(cases[name][m]) for m in dag.MODES},
                        controls=controls[name], shared_cases=shared_cases[name],
                        benchmarks=benches[name], missing=reasons,
                        budget=policy["budgets"].get(support.get("perf_class"), {}))
            work["workload_sha256"] = revision([key, work, sources[name], support.get("hardened_semantics")])
            required[key] = work
    return required, limit


def measured_run(root, doc, candidate, exports):
    """Keep the original promotion path usable without Phase 4 detail."""
    receipts = dag.validate(root, doc, require_live=False)
    if not receipts:
        return None, {}, {}
    env = doc["build_provenance"]
    manifest = dag.parse(dag.artifact(root, env, "binary_build_manifest").read_bytes())
    dag.require(manifest.get("event") == ("standalone_build" if env["standalone"] else "interpose_build")
                and manifest.get("status") == "pass" and type(manifest.get("codegen_units")) is int
                and manifest["codegen_units"] == 1 and manifest["artifact_sha256"] == env["elf_sha256"]
                and manifest["artifact_bytes"] == dag.artifact(root, env, "elf").stat().st_size
                and release_measurement_ok(manifest.get("peak_rss_kib"), manifest.get("wall_ms")),
                "missing measured release build")
    profiles = [p.name for p in census.CFG_PROFILES
                if sorted(p.features) == manifest.get("features")
                and dict(p.values)["target_arch"] == env["target_triple"].split("-")[0]
                and ("standalone" in p.features) == env["standalone"]]
    dag.require(len(profiles) == 1, "unknown or ambiguous measured profile")
    if candidate is not None:
        dag.require(hmac.compare_digest(dag.digest(candidate), env["elf_sha256"]),
                    "release candidate digest mismatch")
    digest, table = abi_audit.read_library(dag.artifact(root, env, "elf"))
    dag.require(hmac.compare_digest(digest, env["elf_sha256"]), "library changed before inspection")
    addresses = {}
    arch, actual, nodes = abi_audit.parse_elf(table, addresses=addresses)
    dag.require(env["target_triple"].startswith(arch + "-"), "wrong candidate architecture")
    errors = abi_audit.compare(actual, nodes, exports[profiles[0]], addresses=addresses)
    dag.require(not errors, f"candidate ABI mismatch: {errors}")
    logs = {}
    for key in ("oracle_provider_dladdr", "execution_log_jsonl"):
        with dag.artifact(root, env, key).open("rb") as stream:
            logs[key] = {(r["symbol"], r["mode"]): r for r in map(dag.parse, stream)}
    return profiles[0], logs["oracle_provider_dladdr"], logs["execution_log_jsonl"]


def passed(row):
    return (row.get("status") == "PASS" and row.get("executed") is True
            and row.get("waived", False) is False)


def check_effects(case, control):
    effect = case["candidate"]
    dag.require(passed(case) and isinstance(effect, dict)
                and type(effect.get("errno")) is int and "output" in effect
                and effect["output"] not in (None, "UB", "undefined"), "missing defined effects")
    if control:
        dag.require(revision(effect) == revision(control), "repair or denial differs from fixture")
    else:
        dag.require(case.get("defined") is True and revision(effect) == revision(case["host"]),
                    "defined outcome differs from live host")


def check_pair(pair, work, mode, provider, limit):
    """Compute verdicts from both arms. Equal medians are a tie, never a speedup."""
    dag.require(passed(pair) and pair["family"] == work["family"], "benchmark owner or status")
    dag.require(isinstance(pair["cpu"], str) and pair["cpu"].strip(), "missing CPU")
    expected = work["benchmarks"][mode][pair["id"]]["criterion_config"]["sample_size"]
    for arm, source in (("candidate", "candidate_provider_sha256"), ("incumbent", "host_provider_sha256")):
        row = pair[arm]
        dag.require(passed(row) and row["mode"] == mode and row["provider_sha256"] == provider[source]
                    and row["trace_id"] == provider["trace_id"] and row["cpu"] == pair["cpu"]
                    and row["workload_sha256"] == work["workload_sha256"]
                    and row["benchmark_id"] == pair["id"] and row["binding"] == pair["binding"],
                    f"{arm} binding mismatch")
        dag.require(type(row["iterations"]) is int and row["iterations"] > 0
                    and isinstance(row["ns"], list)
                    and all(type(t) is int and t > 0 for t in row["ns"]), f"invalid {arm} samples")
        dag.require(len(row["ns"]) == expected,
                    f"{arm} sample count {len(row['ns'])}, expected {expected}")
    candidate, incumbent = pair["candidate"], pair["incumbent"]
    dag.require(candidate["iterations"] == incumbent["iterations"], "unequal benchmark work")
    current, baseline = median(candidate["ns"]), median(incumbent["ns"])
    dag.require(current * 100 <= baseline * (100 + limit), "benchmark regression")
    budget = work["budget"].get(mode + "_mode_ns")
    dag.require(budget is None or current <= budget * candidate["iterations"], "mode budget exceeded")


def observe(key, work, mode, provider, result, profile, limit, bindings):
    """One result can contain several versions. An alias still needs its own binding."""
    expected_cases = set(work["cases"][mode])
    controls = work["controls"] if mode == "hardened" else {}
    expected_cases.update(controls)
    observed = dict(cases=[], benchmarks=[], failures=[], trace_id=provider["trace_id"],
                    incumbent_sha256=provider["host_provider_sha256"])
    errors = observed["failures"]
    if (result.get("profile") != profile or result.get("waived", False) is not False
            or result.get("passed") != len(result.get("cases", []))):
        errors.append("profile, waiver or executed count mismatch")
    for field, expected in (("cases", expected_cases), ("benchmarks", set(work["benchmarks"][mode]))):
        seen = set()
        for row in result.get(field, []):
            if row.get("binding") not in bindings:
                errors.append(f"unknown {field} binding {row.get('binding')}")
                continue
            if row.get("binding") != key:
                continue
            name = row["id"]
            observed[field].append(name if field == "cases" else row)
            try:
                dag.require(name in expected and name not in seen, "unexpected or duplicate ID")
                seen.add(name)
                if field == "cases":
                    dag.require(row.get("mode") == mode
                                and row.get("workload_sha256") == work["workload_sha256"],
                                "stale case inputs")
                    check_effects(row, controls.get(name))
                else:
                    check_pair(row, work, mode, provider, limit)
            except (KeyError, ValueError, TypeError, ArithmeticError) as exc:
                errors.append(f"{name}: {exc}")
        errors.extend(f"missing {field}: {name}" for name in sorted(expected - seen))
    return observed


def decisions(root, matrix, candidate=None):
    exports, inputs, issues = declarations(root, matrix)
    work, limit = required_work(root, matrix, exports, inputs)
    path = root / dag.RECEIPTS
    error, doc = None, {}
    try:
        raw = path.read_bytes()
        inputs[str(dag.RECEIPTS)] = hashlib.sha256(raw).hexdigest()
        doc = dag.parse(raw)
        active, providers, results = measured_run(root, doc, candidate, exports)
    except INPUT_ERRORS as exc:
        # Keep the denominator and every missed obligation even for stale builds.
        error = str(exc)
        active, providers, results = None, {}, {}
    records = []
    for profile in census.CFG_PROFILES:
        groups, bindings = defaultdict(list), defaultdict(set)
        for key, item in work.items():
            if not item["profiles"] or profile.name in item["profiles"]:
                groups[item["family"]].append(key)
                bindings[item["symbol"]].add(key)
        for owner, expected in sorted(groups.items()):
            observed, failures = {}, {}
            for key in expected:
                item = work[key]
                reasons = list(item["missing"])
                if item["profiles"].get(profile.name, {}).get("kind") != "FUNC":
                    reasons.append("no callable binding for profile")
                for mode in dag.MODES:
                    identity = (item["symbol"], mode)
                    if profile.name != active or identity not in results:
                        reasons.append(f"missing {mode} execution and benchmark")
                        continue
                    try:
                        detail = observe(key, item, mode, providers[identity], results[identity],
                                         profile.name, limit, bindings[item["symbol"]])
                    except INPUT_ERRORS as exc:
                        reasons.append(f"{mode}: invalid evidence: {exc}")
                        continue
                    observed.setdefault(key, {})[mode] = detail
                    reasons.extend(f"{mode}: {failure}" for failure in detail["failures"])
                if reasons:
                    failures[key] = reasons
            records.append(dict(family=owner, profile=profile.name, denominator=len(expected),
                                expected=expected, observed=observed, failures=failures,
                                inventory_errors=issues[profile.name], evidence_error=error,
                                status="blocked" if failures or issues[profile.name] else "eligible",
                                build=doc.get("build_provenance") if profile.name == active else None))
    return dict(inputs=inputs, max_regression_pct=limit, required=work, records=records,
                evidence_error=error, quarantined=len(doc.get("quarantined_receipts") or {}))


def retain_qualified(root, report):
    """Keep immutable results for audit. Decisions never read historical snapshots."""
    for row in report["records"]:
        if row["status"] != "eligible":
            continue
        build = row["build"]
        record = dict(row, inputs=report["inputs"], max_regression_pct=report["max_regression_pct"],
                      required={key: report["required"][key] for key in row["expected"]})
        directory = root / "target/conformance/qualified" / build["elf_sha256"]
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / (revision(record) + ".json")
        try:
            with path.open("x") as stream:
                json.dump(record, stream, sort_keys=True)
        except FileExistsError:
            dag.require(hmac.compare_digest(dag.digest(path), revision(record)),
                        "changed qualification snapshot")
