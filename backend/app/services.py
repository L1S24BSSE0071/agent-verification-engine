"""Serialization, agent stats and the asynchronous verification runner.

Verification runs in an in-process thread pool. The stage timeline
(queued -> preparing -> running_checks -> scoring -> completed/failed)
is persisted after every transition so polling clients see progress.

Repeat runs: the whole check suite runs ``repeat`` times. A repeat
"succeeds" when its verdict is ``verified``. ``repeat_results`` holds the
per-repeat booleans; pass@k / pass^k use k = repeat (any-pass / all-pass
for a single verification; the unbiased estimators in ``app.reliability``
generalise this across an agent's history). The reported verdict/checks
come from the final repeat.
"""
from __future__ import annotations

import copy
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .models import Agent, Claim, Verification
from .reliability import agent_stats, pass_at_k, pass_pow_k
from .utils import iso, scrub_secrets, utcnow
from .verdict import decide_verdict
from .verifiers import VerifyOptions, run_checks

STAGE_NAMES = ["queued", "preparing", "running_checks", "scoring", "completed"]


# ---------------------------------------------------------------------------
# Serialization
# ---------------------------------------------------------------------------

def agent_to_dict(agent: Agent, stats: dict[str, Any] | None = None) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": agent.id,
        "name": agent.name,
        "model": agent.model,
        "provider": agent.provider,
        "description": agent.description,
        "created_at": iso(agent.created_at),
    }
    if stats is not None:
        data["stats"] = stats
        # flattened copies for clients that read top-level fields
        for key in ("total", "verified", "failed", "reliability",
                    "pass_at_k", "pass_pow_k", "average_score"):
            data[key] = stats.get(key)
    return data


def compute_agent_stats(session: Session, agent_id: str) -> dict[str, Any]:
    total_claims = session.scalar(
        select(func.count(Claim.id)).where(Claim.agent_id == agent_id)) or 0
    rows = session.scalars(
        select(Verification).where(Verification.agent_id == agent_id)).all()
    summaries = [
        {"status": v.status, "verdict": v.verdict, "score": v.score,
         "repeat_results": v.repeat_results or []}
        for v in rows
    ]
    return agent_stats(total_claims=total_claims, verifications=summaries)


def claim_status(session: Session, claim: Claim) -> tuple[str, Verification | None]:
    latest = session.scalars(
        select(Verification)
        .where(Verification.claim_id == claim.id)
        .order_by(Verification.created_at.desc())
        .limit(1)
    ).first()
    if latest is None:
        return "pending", None
    if latest.status in ("queued", "running"):
        return latest.status, latest
    if latest.status == "failed":
        return "failed", latest
    return latest.verdict or "pending", latest


def claim_to_dict(session: Session, claim: Claim) -> dict[str, Any]:
    status, latest = claim_status(session, claim)
    count = session.scalar(
        select(func.count(Verification.id)).where(
            Verification.claim_id == claim.id)) or 0
    return {
        "id": claim.id,
        "agent_id": claim.agent_id,
        "agent_name": claim.agent.name if claim.agent else None,
        "title": claim.title,
        "task_description": claim.task_description,
        "claimed_outcome": claim.claimed_outcome,
        "claim_type": claim.claim_type,
        "criteria": claim.criteria or [],
        "artifacts": claim.artifacts or {},
        "confirmed": bool(claim.confirmed),
        "status": status,
        "latest_verdict": latest.verdict if latest else None,
        "latest_verification_id": latest.id if latest else None,
        "verification_count": count,
        "created_at": iso(claim.created_at),
        "updated_at": iso(claim.updated_at),
    }


def verification_to_dict(v: Verification) -> dict[str, Any]:
    return {
        "id": v.id,
        "claim_id": v.claim_id,
        "agent_id": v.agent_id,
        "status": v.status,
        "verdict": v.verdict,
        "verdict_reason": v.verdict_reason,
        "score": v.score,
        "checks": v.checks or [],
        "stages": v.stages or [],
        "repeat": v.repeat,
        "repeat_results": v.repeat_results or [],
        "pass_at_k": v.pass_at_k,
        "pass_pow_k": v.pass_pow_k,
        "blast_radius": v.blast_radius,
        "error": v.error,
        "created_at": iso(v.created_at),
        "finished_at": iso(v.finished_at),
    }


def initial_stages() -> list[dict[str, Any]]:
    now = iso(utcnow())
    return [
        {"name": "queued", "status": "completed",
         "started_at": now, "finished_at": now, "detail": "verification queued"},
        {"name": "preparing", "status": "pending",
         "started_at": None, "finished_at": None, "detail": None},
        {"name": "running_checks", "status": "pending",
         "started_at": None, "finished_at": None, "detail": None},
        {"name": "scoring", "status": "pending",
         "started_at": None, "finished_at": None, "detail": None},
        {"name": "completed", "status": "pending",
         "started_at": None, "finished_at": None, "detail": None},
    ]


# ---------------------------------------------------------------------------
# Verification execution (runs in the thread pool)
# ---------------------------------------------------------------------------

def _set_stage(session: Session, v: Verification, name: str, status: str,
               detail: str | None = None) -> None:
    stages = copy.deepcopy(v.stages or initial_stages())
    now = iso(utcnow())
    for stage in stages:
        if stage["name"] == name:
            stage["status"] = status
            if status == "running" and not stage.get("started_at"):
                stage["started_at"] = now
            if status in ("completed", "failed"):
                if not stage.get("started_at"):
                    stage["started_at"] = now
                stage["finished_at"] = now
            if detail is not None:
                stage["detail"] = detail
    v.stages = stages
    session.commit()


def execute_verification(session_factory, verification_id: str,
                         options: VerifyOptions) -> None:
    session: Session = session_factory()
    try:
        v = session.get(Verification, verification_id)
        if v is None:
            return
        claim = session.get(Claim, v.claim_id)
        if claim is None:
            v.status = "failed"
            v.error = "claim no longer exists"
            v.finished_at = utcnow()
            session.commit()
            return
        criteria = copy.deepcopy(claim.criteria or [])
        artifacts = copy.deepcopy(claim.artifacts or {})
        repeat = max(1, min(int(options.repeat or 1), 10))

        v.status = "running"
        session.commit()
        _set_stage(session, v, "preparing", "running",
                   f"{len(criteria)} criteria, repeat={repeat}")
        _set_stage(session, v, "preparing", "completed")
        _set_stage(session, v, "running_checks", "running")

        repeat_results: list[bool] = []
        final_checks: list[dict[str, Any]] = []
        blast_radius: dict[str, Any] | None = None
        verdict, score, reason = "inconclusive", 0.0, ""
        for i in range(repeat):
            checks, blast = run_checks(criteria, artifacts, options)
            verdict, score, reason = decide_verdict(checks)
            repeat_results.append(verdict == "verified")
            final_checks = checks
            if blast is not None:
                blast_radius = blast
            # persist progress so pollers see partial repeat results
            v.checks = checks
            v.repeat_results = list(repeat_results)
            if blast_radius is not None:
                v.blast_radius = blast_radius
            session.commit()
            _set_stage(session, v, "running_checks", "running",
                       f"repeat {i + 1}/{repeat}: {verdict}")

        _set_stage(session, v, "running_checks", "completed",
                   f"{sum(repeat_results)}/{repeat} repeats verified")
        _set_stage(session, v, "scoring", "running")
        successes = sum(repeat_results)
        v.verdict = verdict
        v.score = score
        v.verdict_reason = reason + (
            f" (repeat {successes}/{repeat} verified)" if repeat > 1 else "")
        v.checks = final_checks
        v.repeat_results = repeat_results
        v.pass_at_k = round(pass_at_k(repeat, successes, repeat), 4)
        v.pass_pow_k = round(pass_pow_k(repeat, successes, repeat), 4)
        v.blast_radius = blast_radius
        v.status = "completed"
        v.finished_at = utcnow()
        session.commit()
        _set_stage(session, v, "scoring", "completed", f"score={score}")
        _set_stage(session, v, "completed", "completed", f"verdict={verdict}")
    except Exception as exc:  # never leave a verification stuck "running"
        session.rollback()
        try:
            v = session.get(Verification, verification_id)
            if v is not None:
                v.status = "failed"
                v.error = scrub_secrets(f"{type(exc).__name__}: {exc}")[:2000]
                v.finished_at = utcnow()
                session.commit()
                _set_stage(session, v, "completed", "failed", v.error)
        except Exception:
            session.rollback()
    finally:
        session.close()
