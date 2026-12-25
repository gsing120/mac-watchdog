"""CLI entrypoint for `mac-watchdog` with pre-audit baseline validation,
offline forensic capture replay, and verified-kernel exit-code verdicts.

Exit codes (disjoint from argparse usage error code 2):
- 0: Clean, complete audit with zero high findings and zero baseline drift.
- 1: At least one HIGH finding detected.
- 2: CLI usage error, missing/invalid `--baseline` file, or invalid `--replay` bundle.
- 3: Incomplete coverage (one or more probes failed/unreadable/unsupported, or part of
     the `--baseline` could not be compared).
- 4: Baseline drift detected on an otherwise clean, complete audit.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import scoring
from .core import (
    _read_regular_file_bounded,
    audit,
    audit_from_capture,
    diff_baseline,
    markdown,
)

MAX_BASELINE_BYTES = 10 * 1024 * 1024  # 10 MiB safety cap for baseline JSON


def _load_baseline(path_str: str) -> tuple[dict[str, Any] | None, str]:
    path = Path(path_str)
    raw, state = _read_regular_file_bounded(path, max_bytes=MAX_BASELINE_BYTES)
    if state != "ok" or raw is None:
        return None, f"cannot read baseline `{path_str}`: {state}"
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return None, f"baseline `{path_str}` is not valid UTF-8: {exc}"
    try:
        data = json.loads(text)
    except (ValueError, RecursionError) as exc:  # also over-long integers and deep nesting
        return None, f"invalid JSON in baseline `{path_str}`: {exc}"
    if not isinstance(data, dict):
        return None, f"baseline `{path_str}` must be a JSON object"
    for list_field in ("launch_items", "tcc_grants", "cron"):
        if list_field in data and not isinstance(data[list_field], list):
            return None, f"baseline field `{list_field}` must be a JSON array"
    if "coverage" in data and not isinstance(data["coverage"], dict):
        return None, "baseline field `coverage` must be a JSON object"
    return data, ""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mac-watchdog",
        description="Read-only macOS persistence, privacy, and network auditor",
    )
    parser.add_argument("--json", action="store_true", help="output full JSON report")
    parser.add_argument("--baseline", help="previous JSON report to diff against")
    parser.add_argument(
        "--replay",
        help="analyze an offline macOS capture bundle directory instead of running live probes",
    )
    args = parser.parse_args(argv)

    baseline_obj: dict[str, Any] | None = None
    if args.baseline:
        baseline_obj, err = _load_baseline(args.baseline)
        if baseline_obj is None:
            print(f"mac-watchdog: error: {err}", file=sys.stderr)
            return scoring.EXIT_USAGE_OR_INPUT_ERROR

    if args.replay:
        try:
            report = audit_from_capture(args.replay)
        except ValueError as exc:
            print(f"mac-watchdog: error: invalid capture bundle `{args.replay}`: {exc}", file=sys.stderr)
            return scoring.EXIT_USAGE_OR_INPUT_ERROR
    else:
        report = audit()

    drift_count = 0
    if baseline_obj is not None:
        diff = diff_baseline(baseline_obj, report)
        report["diff"] = diff
        drift_count = int(diff.get("drift_count", 0))
        # "No drift" is only known for what was compared. A location that either
        # report could not read is a coverage gap, even if this run read it fine.
        skipped = diff.get("skipped_comparisons", [])
        report["incomplete_gaps"] = list(report.get("incomplete_gaps", [])) + [
            f"baseline comparison not possible: {name}" for name in skipped
        ]
        report["incomplete_count"] = len(report["incomplete_gaps"])

    high_count = sum(1 for f in report.get("findings", []) if f.get("severity") == "high")
    incomplete_count = int(report.get("incomplete_count", 0))
    existing_verdict = report.get("verdict")
    if (
        baseline_obj is None
        and isinstance(existing_verdict, dict)
        and existing_verdict.get("high") == high_count
        and existing_verdict.get("drift") == 0
        and existing_verdict.get("incomplete") == incomplete_count
        and isinstance(existing_verdict.get("exit_code"), int)
    ):
        verdict = existing_verdict
    else:
        verdict = scoring.eval_verdict_with_kernel(
            high_count=high_count,
            drift_count=drift_count,
            incomplete_count=incomplete_count,
        )
        report["verdict"] = verdict

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(markdown(report), end="")
    return int(verdict["exit_code"])


if __name__ == "__main__":
    sys.exit(main())
