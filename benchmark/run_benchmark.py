#!/usr/bin/env python3
"""Offline benchmark: agent claims with known expected verdicts.

Usage: python benchmark/run_benchmark.py [--json]
Exit code 0 when agreement is 100%, 1 otherwise.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

from app.benchmark import run_benchmark  # noqa: E402


def main() -> int:
    result = run_benchmark()
    if "--json" in sys.argv:
        print(json.dumps(result, indent=2, default=str))
    else:
        rows = result.get("results") or result.get("fixtures") or []
        for row in rows:
            mark = "PASS" if row.get("agree", row.get("passed", row.get("match"))) else "FAIL"
            print(f"[{mark}] {row.get('id') or row.get('name')}: "
                  f"expected={row.get('expected_verdict') or row.get('expected')} "
                  f"actual={row.get('actual_verdict') or row.get('actual')}")
        agreement = result.get("agreement_percent", result.get("agreement", result.get("accuracy")))
        print(f"\nFixtures: {len(rows)}  Agreement: {agreement}")
    agreement = result.get("agreement_percent", result.get("agreement", result.get("accuracy", 0)))
    if isinstance(agreement, (int, float)) and agreement > 1:
        agreement = agreement / 100.0
    return 0 if agreement == 1.0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
