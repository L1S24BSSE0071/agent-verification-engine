"""Reliability statistics: pass@k, pass^k and leaderboard aggregation.

Definitions (n trials, c successes, k <= n):
  * pass@k  -- probability that at least one of k trials drawn without
    replacement succeeds. Unbiased estimator (Chen et al., HumanEval):
    ``1 - C(n-c, k) / C(n, k)``. When n == k this reduces to "any pass".
  * pass^k  -- probability that all k drawn trials succeed:
    ``C(c, k) / C(n, k)``. When n == k this reduces to "all pass".
Both return 0.0 when there are no trials. ``k`` is clamped to ``n``.
"""
from __future__ import annotations

from math import comb
from typing import Any, Iterable


def _clamp_k(n: int, k: int) -> int:
    return max(1, min(int(k), n)) if n > 0 else 0


def pass_at_k(n: int, c: int, k: int) -> float:
    if n <= 0 or c <= 0:
        return 0.0
    k = _clamp_k(n, k)
    if n - c < k:
        return 1.0
    return 1.0 - comb(n - c, k) / comb(n, k)


def pass_pow_k(n: int, c: int, k: int) -> float:
    if n <= 0 or c <= 0:
        return 0.0
    k = _clamp_k(n, k)
    if c < k:
        return 0.0
    return comb(c, k) / comb(n, k)


def trial_stats(results: Iterable[bool], k: int | None = None) -> dict[str, Any]:
    """Stats for one set of boolean trial outcomes."""
    trials = [bool(r) for r in results]
    n = len(trials)
    c = sum(trials)
    kk = _clamp_k(n, k if k is not None else min(3, n)) if n else 0
    return {
        "trials": n,
        "successes": c,
        "k": kk,
        "reliability": round(c / n, 4) if n else 0.0,
        "pass_at_k": round(pass_at_k(n, c, kk), 4) if n else 0.0,
        "pass_pow_k": round(pass_pow_k(n, c, kk), 4) if n else 0.0,
    }


def agent_stats(
    *,
    total_claims: int,
    verifications: list[dict[str, Any]],
    k: int = 3,
) -> dict[str, Any]:
    """Aggregate stats for one agent from its verification summaries.

    Each verification summary: {verdict, status, score, repeat_results}.
    Trials come from repeat_results when present, else one trial per
    completed verification (success == verdict ``verified``).
    """
    completed = [v for v in verifications if v.get("status") == "completed"]
    verified = sum(1 for v in completed if v.get("verdict") == "verified")
    failed = sum(
        1 for v in completed if v.get("verdict") in ("refuted", "partially_verified")
    )
    inconclusive = sum(1 for v in completed if v.get("verdict") == "inconclusive")

    trials: list[bool] = []
    for v in completed:
        rr = v.get("repeat_results") or []
        if rr:
            trials.extend(bool(x) for x in rr)
        elif v.get("verdict") in ("verified", "refuted", "partially_verified"):
            trials.append(v.get("verdict") == "verified")

    ts = trial_stats(trials, k=k)
    scores = [v["score"] for v in completed if isinstance(v.get("score"), (int, float))]
    return {
        "total": total_claims,
        "total_claims": total_claims,
        "total_verifications": len(verifications),
        "completed_verifications": len(completed),
        "verified": verified,
        "failed": failed,
        "inconclusive": inconclusive,
        "trials": ts["trials"],
        "successes": ts["successes"],
        "k": ts["k"],
        "reliability": ts["reliability"],
        "pass_at_k": ts["pass_at_k"],
        "pass_pow_k": ts["pass_pow_k"],
        "average_score": round(sum(scores) / len(scores), 4) if scores else 0.0,
    }


def leaderboard(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Rank agent stat entries: reliability, then pass^k, then volume."""
    ranked = sorted(
        entries,
        key=lambda e: (
            -(e.get("reliability") or 0.0),
            -(e.get("pass_pow_k") or 0.0),
            -(e.get("pass_at_k") or 0.0),
            -(e.get("verified") or 0),
            str(e.get("name") or ""),
        ),
    )
    for i, entry in enumerate(ranked, start=1):
        entry["rank"] = i
    return ranked
