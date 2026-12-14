"""Receipt and installed-provider controls. No synthetic input qualifies a release."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from ws8_build import (
    FEATURES,
    LIBRARY_COMMAND,
    LOADER_COMMAND,
    REQUIRED_PROVIDERS,
    ROOT,
    digest,
    evaluate_probe,
    installed_pair,
    verify_pair,
)


class StandalonePair(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="ws8-pair-")).resolve()
        self.library = self.root / "libfrankenlibc_replace.so"
        self.loader = self.root / "ld-frankenlibc.so"
        self.library.write_bytes(b"synthetic-library")
        self.loader.write_bytes(b"synthetic-interpreter")
        self.identity = {"source_commit": "a" * 40, "source_hash": "b" * 64}
        self.data = {
            **self.identity, "architecture": "x86_64", "features": FEATURES, "profile": "release",
            "exit_code": 0, "loader_exit_code": 0, "artifact_sha256": digest(self.library),
            "ld_so_sha256": digest(self.loader), "command": LIBRARY_COMMAND, "loader_command": LOADER_COMMAND,
            "artifact_state": {"path": str(self.library), "status": "current", "sha256": digest(self.library)},
            "build_provenance": {"cargo_profile": "release", "build_command": LIBRARY_COMMAND,
                                 "panic_strategy": "immediate-abort"},
        }
        self.receipt = Path(str(self.library) + ".ws8-build.json")

    def verify(self, path):
        return verify_pair(self.library, self.loader, path, self.identity)

    def test_receipt_requires_both_successful_commands_and_exact_bytes(self):
        self.receipt.write_text(json.dumps(self.data))
        self.assertEqual(self.verify(self.receipt), (True, "ok"))
        changes = {
            "source_commit": "c" * 40, "source_hash": "d" * 64, "architecture": "aarch64",
            "features": ["standalone"], "profile": "debug", "command": ["cargo", "check"],
            "loader_command": LIBRARY_COMMAND, "exit_code": False, "loader_exit_code": 1,
            "artifact_sha256": digest(self.loader), "ld_so_sha256": digest(self.library),
            "artifact_state": {**self.data["artifact_state"], "status": "blocked"},
            "build_provenance": {**self.data["build_provenance"], "cargo_profile": "dev"},
        }
        for field, value in changes.items():
            with self.subTest(field=field):
                path = self.root / f"{field}.json"
                path.write_text(json.dumps({**self.data, field: value}))
                accepted, reason = self.verify(path)
                self.assertFalse(accepted)
                self.assertIn(field, reason)
        other = self.root / "other.so"
        other.write_bytes(b"other loader")
        self.assertEqual(verify_pair(self.library, other, self.receipt, self.identity),
                         (False, "ld_so_sha256_mismatch"))

    def test_bad_receipts_cannot_fall_back_to_file_timestamps(self):
        self.assertEqual(self.verify(self.receipt), (False, "receipt_missing"))
        for index, content in enumerate(("[", "[]", '{"exit_code":1,' + json.dumps(self.data)[1:])):
            path = self.root / f"bad-{index}.json"
            path.write_text(content)
            self.assertEqual(self.verify(path), (False, "receipt_invalid"))

    def test_installed_pair_rejects_substitution_and_links_outside_prefix(self):
        for case in ("valid", "other-loader", "other-library", "external", "wrong-link", "missing"):
            with self.subTest(case=case):
                prefix = self.root / case
                directory = prefix / "usr/lib/frankenlibc"
                directory.mkdir(parents=True)
                library = directory / self.library.name
                loader = directory / self.loader.name
                if case == "external":
                    library.symlink_to(self.library)
                else:
                    library.write_bytes(b"wrong" if case == "other-library" else self.library.read_bytes())
                loader.write_bytes(b"wrong" if case == "other-loader" else self.loader.read_bytes())
                if case != "missing":
                    (directory / "libc.so.6").symlink_to(loader.name if case == "wrong-link" else library.name)
                args = (prefix, digest(self.library), digest(self.loader), ["libc.so.6"])
                if case == "valid":
                    self.assertEqual(installed_pair(*args), (library, loader))
                else:
                    with self.assertRaises(ValueError):
                        installed_pair(*args)

    def test_installed_probe_requires_both_mappings_and_each_requested_observation(self):
        names = ["runtime_ready", "child_maps_complete", "format_exact", "format_truncation"]
        checks = [{"name": name, "passed": True} for name in names]
        providers = [{"symbol": symbol, "address": "0x1100"} for symbol in sorted(REQUIRED_PROVIDERS)]
        library = f"1000-2000 r-xp 00000000 00:00 0 {self.library}\n"
        loader = f"3000-4000 r-xp 00000000 00:00 0 {self.loader}\n"
        observation = dict(case_id="format_stdio", mode="strict", status="pass", executed=len(checks),
                           checks=checks, providers=providers, maps=library + loader)

        def evaluate(**fields):
            run = dict(executed=True, exit_code=0, stdout=json.dumps({**observation, **fields}))
            return evaluate_probe(run, "format_stdio", "strict", self.library, self.loader)

        self.assertEqual(evaluate()["status"], "pass")
        self.assertEqual(evaluate(maps=library)["reason"], "installed_loader_not_mapped")
        host = "5000-6000 r-xp 00000000 00:00 0 /lib/libc.so.6\n"
        self.assertEqual(evaluate(maps=library + loader + host)["status"], "blocked")
        for mutation in (
            dict(mode="hardened"), dict(case_id="edge_boundary"), dict(executed=0, checks=[]),
            dict(executed=len(checks) - 1, checks=checks[:-1]), dict(checks=checks + checks[:1], executed=5),
            dict(providers=providers + providers[:1]), dict(providers=providers[:-1]),
            dict(providers=[dict(providers[0], address="0x2000"), *providers[1:]]),
            dict(maps=library.replace("r-xp", "r--p") + loader),
            dict(maps=library + loader.replace("r-xp", "r--p")),
        ):
            with self.subTest(mutation=mutation):
                self.assertEqual(evaluate(**mutation)["status"], "fail")

    def test_workload_cli_preserves_stale_inputs_and_invalidates_old_pass(self):
        report = self.root / "report.json"
        log = self.root / "log.jsonl"
        self.receipt.write_text(json.dumps({**self.data, "source_commit": "obsolete"}))
        report.write_text('{"status":"pass"}')
        log.write_text('{"status":"pass"}\n')
        env = dict(os.environ, WS8_REPLACE_SO=str(self.library), WS8_LD_SO=str(self.loader),
                   WS8_REAL_WORKLOADS_OUT_DIR=str(self.root), WS8_REAL_WORKLOADS_REPORT=str(report),
                   WS8_REAL_WORKLOADS_LOG=str(log))
        command = ["bash", str(ROOT / "scripts/check_ws8_e2e_standalone_verification.sh"), "--real-workloads"]
        paths = (self.library, self.loader, self.receipt)
        before = [(digest(p), p.stat().st_mtime_ns) for p in paths]
        result = subprocess.run(command, env=env, text=True, capture_output=True, timeout=90, check=False)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("stale_source_commit", result.stderr)
        try:
            blocked = json.loads(report.read_text())
            logged = json.loads(log.read_text())
        except ValueError as exc:
            self.fail(f"invalid preflight output in {self.root}: {exc}")
        self.assertEqual(blocked["status"], "blocked")
        self.assertIn("stale_source_commit", blocked["reason"])
        self.assertEqual(blocked["total_workloads"], 0)
        self.assertEqual(logged, blocked)
        alias = self.root / "receipt-alias"
        alias.hardlink_to(self.receipt)
        env["WS8_REAL_WORKLOADS_LOG"] = str(alias)
        result = subprocess.run(command, env=env, text=True, capture_output=True, timeout=15, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("output aliases a build input", result.stderr)
        self.assertEqual(before, [(digest(p), p.stat().st_mtime_ns) for p in paths])


if __name__ == "__main__":
    unittest.main()
