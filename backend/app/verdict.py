"""The verdict rule -- the single place that turns checks into a verdict.

Exact rule:
  1. Checks whose ``details.inconclusive`` is true could not run (missing
     network module, SSRF-blocked target, no test command, unknown kind).
     They are excluded from the score. If *no* check could run, or a
     required check is inconclusive while nothing required failed, the
     verdict is ``inconclusive`` -- we cannot confirm or deny the claim.
  2. Score = weighted pass fraction over runnable checks
     (required weight 2, optional weight 1).
  3. Every required check passes -> ``verified`` (optional failures only
     lower the score; with no required checks, all must pass).
  4. A required check flagged ``contradiction`` fails -> ``refuted``.
     This is the explicit "the evidence contradicts the claim" marker.
  5. A required check fails and score < 0.5 -> ``refuted``. This is the
     lying-claim case: success was asserted, most evidence says no.
  6. At least one check passes -> ``partially_verified``.
  7. Everything runnable fails -> ``refuted``.
"""
from __future__ import annotations

from typing import Any

REQUIRED_WEIGHT = 2.0
OPTIONAL_WEIGHT = 1.0


def _details(check: Any) -> dict[str, Any]:
    """Details dict of a check, or {} when missing/not a dict (stored or
    imported checks are untrusted; a non-dict details must not crash
    the verdict)."""
    if isinstance(check, dict) and isinstance(check.get("details"), dict):
        return check["details"]
    return {}


def _normalise_checks(checks: Any) -> list[dict[str, Any]]:
    """Coerce untrusted input to a list of check dicts. A non-dict entry
    becomes a required inconclusive check (fail closed), never a crash
    and never silently dropped."""
    if not isinstance(checks, (list, tuple)):
        return []
    return [c if isinstance(c, dict) else
            {"passed": False, "required": True,
             "details": {"inconclusive": True}} for c in checks]


def is_inconclusive(check: dict[str, Any]) -> bool:
    return bool(_details(check).get("inconclusive"))


def compute_score(checks: list[dict[str, Any]]) -> float:
    checks = _normalise_checks(checks)
    runnable = [c for c in checks if not is_inconclusive(c)]
    if not runnable:
        return 0.0
    total = sum(REQUIRED_WEIGHT if c.get("required", True) else OPTIONAL_WEIGHT for c in runnable)
    earned = sum(
        (REQUIRED_WEIGHT if c.get("required", True) else OPTIONAL_WEIGHT)
        for c in runnable
        if c.get("passed")
    )
    return round(earned / total, 4) if total else 0.0


def decide_verdict(checks: list[dict[str, Any]]) -> tuple[str, float, str]:
    """Return (verdict, score, human-readable reason)."""
    checks = _normalise_checks(checks)
    if not checks:
        return "inconclusive", 0.0, "claim has no criteria to check"
    runnable = [c for c in checks if not is_inconclusive(c)]
    score = compute_score(checks)
    if not runnable:
        return "inconclusive", 0.0, "no check could run"

    required = [c for c in runnable if c.get("required", True)]
    required_failed = [c for c in required if not c.get("passed")]
    required_inconclusive = [
        c for c in checks if c.get("required", True) and is_inconclusive(c)
    ]
    any_pass = any(c.get("passed") for c in runnable)

    if required_inconclusive and not required_failed:
        return (
            "inconclusive",
            score,
            "a required check could not run, so the claim cannot be confirmed",
        )
    if not required_failed and required:
        if required_inconclusive:
            return (
                "inconclusive",
                score,
                "a required check could not run, so the claim cannot be confirmed",
            )
        return "verified", score, "all required checks passed"
    if not required:
        if all(c.get("passed") for c in runnable):
            if any(is_inconclusive(c) for c in checks):
                return ("inconclusive", score,
                        "some checks could not run, so the claim cannot be confirmed")
            return "verified", score, "all checks passed"
        if score < 0.5:
            return "refuted", score, "most checks failed"
        if any_pass:
            return "partially_verified", score, "some checks passed, some failed"
        return "refuted", score, "all checks failed"

    contradiction_failed = [
        c
        for c in required_failed
        if c.get("contradiction") or _details(c).get("contradiction")
    ]
    if contradiction_failed:
        kinds = ", ".join(sorted({str(c.get("kind")) for c in contradiction_failed}))
        return "refuted", score, f"evidence contradicts the claim ({kinds})"
    if score < 0.5:
        return (
            "refuted",
            score,
            "required checks failed and score < 0.5: claimed success is not supported",
        )
    if any_pass:
        return (
            "partially_verified",
            score,
            "some required checks failed but at least one check passed",
        )
    return "refuted", score, "all runnable checks failed"
