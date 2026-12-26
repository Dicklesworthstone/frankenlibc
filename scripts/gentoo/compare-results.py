#!/usr/bin/env python3
"""Compare baseline and instrumented Gentoo test results."""

from __future__ import annotations

import argparse
import json
import runpy
from pathlib import Path
from typing import Any, Dict


runner = runpy.run_path(str(Path(__file__).with_name("test-runner.py")))


def compare_results(baseline: Dict[str, Any], instrumented: Dict[str, Any]) -> Dict[str, Any]:
    return runner["compare_mode_results"](runner["read_lane"](baseline), runner["read_lane"](instrumented))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Compare Gentoo baseline vs instrumented test result JSON files.")
    parser.add_argument("baseline", help="Baseline result JSON file")
    parser.add_argument("instrumented", help="Instrumented result JSON file")
    parser.add_argument("--output", help="Write comparison JSON to this path")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        baseline = json.loads(Path(args.baseline).read_text(encoding="utf-8"), object_pairs_hook=runner["unique_fields"])
        instrumented = json.loads(Path(args.instrumented).read_text(encoding="utf-8"),
                                  object_pairs_hook=runner["unique_fields"])
        comparison = compare_results(baseline, instrumented)
    except (OSError, ValueError, TypeError, OverflowError) as exc:
        comparison = {"verdict": "INVALID", "reasons": [str(exc)]}

    rendered = json.dumps(comparison, indent=2, sort_keys=True)
    if args.output:
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered + "\n", encoding="utf-8")

    print(rendered)
    return runner["comparison_exit"](comparison["verdict"])


if __name__ == "__main__":
    raise SystemExit(main())
