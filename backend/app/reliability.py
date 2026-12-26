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

import math
from math import comb
from typing import Any, Iterable


def _clean_count(value: Any) -> int:
    """Non-negative int count; bools/floats/NaN/garbage become 0 rather
    than crashing aggregation over stored data."""
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return max(0, value)
    if isinstance(value, float) and math.isfinite(value) and value.is_integer():
        return max(0, int(value))
    return 0


def _clamp_k(n: int, k: Any) -> int:
    k = _clean_count(k)
    return max(1, min(k, n)) if n > 0 else 0


def _clamp_nc(n: Any, c: Any) -> tuple[int, int]:
    n = _clean_count(n)
    c = min(_clean_count(c), n)  # successes can never exceed trials
    return n, c


def pass_at_k(n: int, c: int, k: int) -> float:
    n, c = _clamp_nc(n, c)
    if n <= 0 or c <= 0:
        return 0.0
    k = _clamp_k(n, k)
    if n - c < k:
        return 1.0
    return 1.0 - comb(n - c, k) / comb(n, k)


def pass_pow_k(n: int, c: int, k: int) -> float:
    n, c = _clamp_nc(n, c)
    if n <= 0 or c <= 0:
        return 0.0
    k = _clamp_k(n, k)
    if c < k:
        return 0.0
    return comb(c, k) / comb(n, k)


def trial_stats(results: Iterable[bool], k: int | None = None) -> dict[str, Any]:
    """Stats for one set of boolean trial outcomes."""
    # Strict booleans only: 1/"true" in stored data are not successes
    # (and not trials -- they are corrupt entries, ignored).
    trials = [r for r in results if isinstance(r, bool)]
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
        if isinstance(rr, list) and rr:
            trials.extend(x for x in rr if isinstance(x, bool))
        elif v.get("verdict") in ("verified", "refuted", "partially_verified"):
            trials.append(v.get("verdict") == "verified")

    ts = trial_stats(trials, k=k)
    scores = [v["score"] for v in completed
              if isinstance(v.get("score"), (int, float))
              and not isinstance(v.get("score"), bool)
              and math.isfinite(v["score"])]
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


def _finite(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    return float(value) if math.isfinite(value) else 0.0


def leaderboard(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Rank agent stat entries: reliability, then pass^k, then volume.
    Does not mutate the caller's dicts; NaN/garbage stats rank as 0;
    ties break deterministically by name then agent id."""
    ranked = sorted(
        (dict(e) for e in entries),
        key=lambda e: (
            -_finite(e.get("reliability")),
            -_finite(e.get("pass_pow_k")),
            -_finite(e.get("pass_at_k")),
            -_clean_count(e.get("verified")),
            str(e.get("name") or ""),
            str(e.get("agent_id") or e.get("id") or ""),
        ),
    )
    for i, entry in enumerate(ranked, start=1):
        entry["rank"] = i
    return ranked


def trial_stats_from_counts(trials: int, successes: int,
                            k: int | None = None) -> dict[str, Any]:
    """trial_stats() from pre-aggregated counts (no trial list needed)."""
    n, c = _clamp_nc(trials, successes)
    kk = _clamp_k(n, k if k is not None else min(3, n)) if n else 0
    return {
        "trials": n,
        "successes": c,
        "k": kk,
        "reliability": round(c / n, 4) if n else 0.0,
        "pass_at_k": round(pass_at_k(n, c, kk), 4) if n else 0.0,
        "pass_pow_k": round(pass_pow_k(n, c, kk), 4) if n else 0.0,
    }


def agent_stats_aggregated(
    *,
    total_claims: int,
    total_verifications: int,
    completed_verifications: int,
    verified: int,
    failed: int,
    inconclusive: int,
    trials: int,
    successes: int,
    score_sum: float,
    score_count: int,
    k: int = 3,
) -> dict[str, Any]:
    """agent_stats() shape from SQL-aggregated counts/sums, so callers
    never need to load every verification row to rank agents."""
    ts = trial_stats_from_counts(trials, successes, k=k)
    average = (round(score_sum / score_count, 4)
               if score_count and math.isfinite(score_sum) else 0.0)
    return {
        "total": total_claims,
        "total_claims": total_claims,
        "total_verifications": total_verifications,
        "completed_verifications": completed_verifications,
        "verified": verified,
        "failed": failed,
        "inconclusive": inconclusive,
        "trials": ts["trials"],
        "successes": ts["successes"],
        "k": ts["k"],
        "reliability": ts["reliability"],
        "pass_at_k": ts["pass_at_k"],
        "pass_pow_k": ts["pass_pow_k"],
        "average_score": average,
    }
