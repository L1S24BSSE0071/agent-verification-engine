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

Aggregate deadline: ``AVE_VERIFY_BUDGET_SECONDS`` (default 3600)
bounds the whole verification across repeats; exceeding it ends the
run failed with no verdict (partial results kept for diagnosis).
"""
from __future__ import annotations

import copy
import math
import os
import re
import threading
import time
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from .models import Agent, Claim, Verification
from .reliability import agent_stats_aggregated, pass_at_k, pass_pow_k
from .utils import iso, scrub_secrets, utcnow
from .verdict import decide_verdict
from .verifiers import VerificationCancelled, VerifyOptions, run_checks

STAGE_NAMES = ["queued", "preparing", "running_checks", "scoring", "completed"]

# Bidi/format controls that can visually reorder or spoof rendered
# text (Trojan-Source style). Stripped from one-liners and reports.
# ZWNJ/ZWJ (U+200C/U+200D) are deliberately kept: Persian/Urdu text
# and emoji sequences need them.
BIDI_CONTROLS_RE = re.compile(
    "[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069"
    "\u206a-\u206f\ufeff]")


def strip_bidi(value: Any) -> str:
    return BIDI_CONTROLS_RE.sub("", str(value if value is not None else ""))


DEFAULT_VERIFY_BUDGET_SECONDS = 3600.0


def verify_budget_seconds() -> float:
    """Aggregate wall-clock budget for one verification (all repeats),
    env AVE_VERIFY_BUDGET_SECONDS, default 3600. An explicit value
    <= 0 means the budget is already exhausted (fail fast); an
    unparsable value falls back to the default."""
    raw = os.environ.get("AVE_VERIFY_BUDGET_SECONDS")
    if raw is None or not raw.strip():
        return DEFAULT_VERIFY_BUDGET_SECONDS
    try:
        value = float(raw)
    except ValueError:
        return DEFAULT_VERIFY_BUDGET_SECONDS
    return value if math.isfinite(value) else DEFAULT_VERIFY_BUDGET_SECONDS

_cancel_events: dict[str, threading.Event] = {}
_cancel_lock = threading.Lock()


def request_cancel(verification_id: str) -> None:
    with _cancel_lock:
        _cancel_events.setdefault(verification_id, threading.Event()).set()


def cancel_event_for(verification_id: str) -> threading.Event:
    with _cancel_lock:
        return _cancel_events.setdefault(verification_id, threading.Event())


def _cancel_requested(verification_id: str) -> bool:
    with _cancel_lock:
        ev = _cancel_events.get(verification_id)
        return bool(ev and ev.is_set())


def _clear_cancel(verification_id: str) -> None:
    with _cancel_lock:
        _cancel_events.pop(verification_id, None)


def recover_interrupted(session_factory) -> int:
    """On startup, queued/running verifications from a previous process can
    never finish (options lived in memory): mark them failed with retry
    guidance instead of leaving them stuck. Returns rows recovered."""
    session = session_factory()
    try:
        rows = session.scalars(select(Verification).where(
            Verification.status.in_(("queued", "running")))).all()
        for v in rows:
            v.status = "failed"
            v.verdict = None
            v.error = ("interrupted by server restart before completion; "
                       "re-run the verification (retry) to get a verdict")
            v.finished_at = utcnow()
        session.commit()
        return len(rows)
    finally:
        session.close()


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
        "updated_at": iso(getattr(agent, "updated_at", None)
                          or agent.created_at),
    }
    if stats is not None:
        data["stats"] = stats
        # flattened copies for clients that read top-level fields
        for key in ("total", "verified", "failed", "reliability",
                    "pass_at_k", "pass_pow_k", "average_score"):
            data[key] = stats.get(key)
    return data


def compute_agents_stats(session: Session,
                         agent_ids: list[str]) -> dict[str, dict[str, Any]]:
    """Stats for many agents in a constant number of queries.

    Counts and score sums are aggregated in SQL grouped by
    agent/status/verdict. The only per-row data read is the small
    ``repeat_results`` column (<=10 booleans) of completed runs, which
    has no portable JSON aggregation across SQLite/PostgreSQL; checks
    and stages JSON are never loaded for stats.
    """
    result: dict[str, dict[str, Any]] = {}
    if not agent_ids:
        return result
    ids = list(dict.fromkeys(agent_ids))
    claim_counts = dict(session.execute(
        select(Claim.agent_id, func.count(Claim.id))
        .where(Claim.agent_id.in_(ids))
        .group_by(Claim.agent_id)).all())
    # Per-agent aggregates in one pass over the grouped rows:
    # [total, completed, verified, failed, inconclusive,
    #  score_sum, score_count]
    aggregates: dict[str, list] = {i: [0, 0, 0, 0, 0, 0.0, 0] for i in ids}
    for agent_id, status, verdict, count, score_sum, score_count in \
            session.execute(
                select(Verification.agent_id, Verification.status,
                       Verification.verdict,
                       func.count(Verification.id),
                       func.coalesce(func.sum(Verification.score), 0.0),
                       func.count(Verification.score))
                .where(Verification.agent_id.in_(ids))
                .group_by(Verification.agent_id, Verification.status,
                          Verification.verdict)).all():
        agg = aggregates.setdefault(agent_id, [0, 0, 0, 0, 0, 0.0, 0])
        count = int(count or 0)
        agg[0] += count
        if status != "completed":
            continue
        agg[1] += count
        agg[5] += float(score_sum or 0.0)
        agg[6] += int(score_count or 0)
        if verdict == "verified":
            agg[2] += count
        elif verdict in ("refuted", "partially_verified"):
            agg[3] += count
        elif verdict == "inconclusive":
            agg[4] += count
    trials: dict[str, list[int]] = {i: [0, 0] for i in ids}  # [n, c]
    for agent_id, verdict, repeat_results in session.execute(
            select(Verification.agent_id, Verification.verdict,
                   Verification.repeat_results)
            .where(Verification.agent_id.in_(ids),
                   Verification.status == "completed")).all():
        entry = trials.setdefault(agent_id, [0, 0])
        rr = repeat_results if isinstance(repeat_results, list) else []
        bools = [x for x in rr if isinstance(x, bool)]
        if bools:
            entry[0] += len(bools)
            entry[1] += sum(bools)
        elif verdict in ("verified", "refuted", "partially_verified"):
            entry[0] += 1
            entry[1] += 1 if verdict == "verified" else 0
    for agent_id in ids:
        (total_v, completed, verified, failed, inconclusive,
         score_sum, score_count) = aggregates.get(
            agent_id, [0, 0, 0, 0, 0, 0.0, 0])
        n, c = trials.get(agent_id, [0, 0])
        result[agent_id] = agent_stats_aggregated(
            total_claims=int(claim_counts.get(agent_id, 0)),
            total_verifications=total_v,
            completed_verifications=completed,
            verified=verified, failed=failed, inconclusive=inconclusive,
            trials=n, successes=c,
            score_sum=score_sum, score_count=score_count)
    return result


def compute_agent_stats(session: Session, agent_id: str) -> dict[str, Any]:
    return compute_agents_stats(session, [agent_id])[agent_id]


def claim_status(session: Session, claim: Claim) -> tuple[str, Verification | None]:
    latest = session.scalars(
        select(Verification)
        .where(Verification.claim_id == claim.id)
        .order_by(Verification.created_at.desc(), Verification.id.desc())
        .limit(1)
    ).first()
    if latest is None:
        return "pending", None
    if latest.status in ("queued", "running"):
        return latest.status, latest
    if latest.status in ("failed", "cancelled"):
        return latest.status, latest
    return latest.verdict or "pending", latest


def _status_of(latest_status, latest_verdict) -> str:
    if latest_status is None:
        return "pending"
    if latest_status in ("queued", "running", "failed", "cancelled"):
        return latest_status
    return latest_verdict or "pending"


def latest_verifications(session: Session, claim_ids: list[str]) -> dict:
    """Latest verification (id/status/verdict) + count per claim.

    One window-function query (row_number over each claim ordered by
    created_at desc, id desc) plus one grouped count query; no
    checks/stages JSON is loaded and no claim's whole history is
    scanned in Python.
    """
    out: dict[str, dict[str, Any]] = {}
    if not claim_ids:
        return out
    ids = list(dict.fromkeys(claim_ids))
    counts = dict(session.execute(
        select(Verification.claim_id, func.count(Verification.id))
        .where(Verification.claim_id.in_(ids))
        .group_by(Verification.claim_id)).all())
    ranked = (
        select(Verification.claim_id.label("claim_id"),
               Verification.id.label("id"),
               Verification.status.label("status"),
               Verification.verdict.label("verdict"),
               func.row_number().over(
                   partition_by=Verification.claim_id,
                   order_by=(Verification.created_at.desc(),
                             Verification.id.desc())).label("rn"))
        .where(Verification.claim_id.in_(ids))
        .subquery())
    for claim_id, vid, status, verdict in session.execute(
            select(ranked.c.claim_id, ranked.c.id, ranked.c.status,
                   ranked.c.verdict).where(ranked.c.rn == 1)).all():
        out[claim_id] = {"latest_id": vid, "latest_status": status,
                         "latest_verdict": verdict,
                         "count": int(counts.get(claim_id, 0))}
    for claim_id in ids:
        out.setdefault(claim_id, {"latest_id": None, "latest_status": None,
                                  "latest_verdict": None,
                                  "count": int(counts.get(claim_id, 0))})
    return out


def _field(row: Any, name: str, default=None):
    if isinstance(row, dict):
        return row.get(name, default)
    return getattr(row, name, default)


def claim_summary_dict(claim: Any, status: str,
                       latest: Any, count: int) -> dict[str, Any]:
    """Lightweight list payload: no artifacts/criteria bodies (the
    detail endpoint serves those). ``claim`` may be a Claim or a
    column row/mapping carrying criteria_count/agent_name, so list
    queries never load the criteria/artifacts JSON. ``latest`` may be
    a Verification or a latest_verifications() entry."""
    criteria_count = _field(claim, "criteria_count")
    if criteria_count is None:
        criteria = _field(claim, "criteria") or []
        criteria_count = len(criteria) if isinstance(criteria, list) else 0
    agent_name = _field(claim, "agent_name")
    if agent_name is None:
        agent = _field(claim, "agent")
        agent_name = agent.name if agent is not None else None
    if isinstance(latest, dict):
        latest_verdict = latest.get("latest_verdict")
        latest_id = latest.get("latest_id")
    elif latest is not None:
        latest_verdict = latest.verdict
        latest_id = latest.id
    else:
        latest_verdict = latest_id = None
    return {
        "id": _field(claim, "id"),
        "agent_id": _field(claim, "agent_id"),
        "agent_name": agent_name,
        "title": _field(claim, "title"),
        "task_description": _field(claim, "task_description"),
        "claimed_outcome": _field(claim, "claimed_outcome"),
        "claim_type": _field(claim, "claim_type"),
        "criteria_count": int(criteria_count or 0),
        "artifacts_omitted": True,
        "confirmed": bool(_field(claim, "confirmed")),
        "status": status,
        "latest_verdict": latest_verdict,
        "latest_verification_id": latest_id,
        "verification_count": count,
        "created_at": iso(_field(claim, "created_at")),
        "updated_at": iso(_field(claim, "updated_at")),
    }


def claim_summaries(session: Session, claims: list) -> list[dict[str, Any]]:
    """Batch status/count lookup for a page of claims (2 queries)."""
    if not claims:
        return []
    latest_by_claim = latest_verifications(
        session, [_field(c, "id") for c in claims])
    out = []
    for claim in claims:
        latest = latest_by_claim.get(_field(claim, "id"), {})
        status = _status_of(latest.get("latest_status"),
                            latest.get("latest_verdict"))
        out.append(claim_summary_dict(claim, status, latest,
                                      latest.get("count", 0)))
    return out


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


def _safe_checks(v: Verification) -> list[dict[str, Any]]:
    checks = v.checks if isinstance(v.checks, list) else []
    return [c for c in checks if isinstance(c, dict)]


def _one_liner(v: Verification, checks: list | None,
               checks_count: int | None = None) -> str:
    score = v.score if isinstance(v.score, (int, float)) \
        and not isinstance(v.score, bool) and math.isfinite(v.score) else 0.0
    label = strip_bidi((v.verdict or v.status or "pending")
                       .replace("_", " ").title())
    parts = [f"{label}: score {score:.2f}"]
    if checks is not None:
        passed = sum(1 for c in checks if c.get("passed") is True)
        parts.append(f"{passed}/{len(checks)} checks passed")
    elif checks_count is not None:
        parts.append(f"{checks_count} checks")
    repeat_results = v.repeat_results if isinstance(
        v.repeat_results, list) else []
    if (v.repeat or 1) > 1:
        parts.append(
            f"repeats {sum(1 for x in repeat_results if x is True)}/"
            f"{v.repeat}")
    return strip_bidi(", ".join(parts))


def verification_to_dict(v: Verification,
                         include: set[str] | None = None) -> dict[str, Any]:
    """Full verification payload. With ``include`` given, the heavy
    fields (checks/stages/blast_radius) are present only when named
    in it and are otherwise omitted with ``<field>_omitted`` flags --
    list endpoints use this so a page of runs does not ship every
    check's evidence. ``include=None`` (detail/export) is full."""
    checks = _safe_checks(v)
    data: dict[str, Any] = {
        "id": v.id,
        "claim_id": v.claim_id,
        "agent_id": v.agent_id,
        "status": v.status,
        "verdict": v.verdict,
        "verdict_reason": v.verdict_reason,
        "score": v.score,
        "repeat": v.repeat,
        "options": v.options if isinstance(v.options, dict) else {},
        "repeat_results": v.repeat_results
        if isinstance(v.repeat_results, list) else [],
        "pass_at_k": v.pass_at_k,
        "pass_pow_k": v.pass_pow_k,
        "error": v.error,
        "one_liner": _one_liner(v, checks),
        "created_at": iso(v.created_at),
        "finished_at": iso(v.finished_at),
    }
    heavy = {
        "checks": checks,
        "stages": [st for st in v.stages if isinstance(st, dict)]
        if isinstance(v.stages, list) else [],
        "blast_radius": v.blast_radius
        if isinstance(v.blast_radius, dict) else None,
    }
    for key, value in heavy.items():
        if include is None or key in include:
            data[key] = value
        else:
            data[f"{key}_omitted"] = True
    if include is not None and "checks" not in include:
        data["checks_count"] = len(checks)
    return data


def verification_summary_dict(row: Any) -> dict[str, Any]:
    """Summary payload from a column row (no checks/stages/blast JSON
    was loaded). ``row`` carries the light columns plus checks_count."""
    class _Shim:
        pass
    shim = _Shim()
    for name in ("id", "claim_id", "agent_id", "status", "verdict",
                 "verdict_reason", "score", "repeat", "options",
                 "repeat_results", "pass_at_k", "pass_pow_k", "error",
                 "created_at", "finished_at"):
        setattr(shim, name, _field(row, name))
    checks_count = _field(row, "checks_count")
    return {
        "id": shim.id,
        "claim_id": shim.claim_id,
        "agent_id": shim.agent_id,
        "status": shim.status,
        "verdict": shim.verdict,
        "verdict_reason": shim.verdict_reason,
        "score": shim.score,
        "checks_omitted": True,
        "checks_count": int(checks_count or 0),
        "stages_omitted": True,
        "blast_radius_omitted": True,
        "repeat": shim.repeat,
        "options": shim.options if isinstance(shim.options, dict) else {},
        "repeat_results": shim.repeat_results
        if isinstance(shim.repeat_results, list) else [],
        "pass_at_k": shim.pass_at_k,
        "pass_pow_k": shim.pass_pow_k,
        "error": shim.error,
        "one_liner": _one_liner(shim, None,
                                checks_count=int(checks_count or 0)),
        "created_at": iso(shim.created_at),
        "finished_at": iso(shim.finished_at),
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
    raw = v.stages if isinstance(v.stages, list) else []
    stages = copy.deepcopy([st for st in raw if isinstance(st, dict)]
                           or initial_stages())
    now = iso(utcnow())
    for stage in stages:
        if stage.get("name") == name:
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
    budget = verify_budget_seconds()
    budget_event = threading.Event()
    budget_timer: threading.Timer | None = None
    started = time.monotonic()

    def _budget_exceeded() -> bool:
        return budget_event.is_set() or (time.monotonic() - started) > budget

    try:
        # Atomic claim: only one worker may move queued -> running.
        claimed = session.execute(
            update(Verification)
            .where(Verification.id == verification_id,
                   Verification.status == "queued")
            .values(status="running"))
        session.commit()
        if claimed.rowcount == 0:
            return
        v = session.get(Verification, verification_id)
        if v is None:
            return
        if _cancel_requested(verification_id):
            v.status = "cancelled"
            v.verdict = None
            v.error = "cancelled before checks ran"
            v.finished_at = utcnow()
            session.commit()
            _set_stage(session, v, "completed", "failed", "cancelled")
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

        _set_stage(session, v, "preparing", "running",
                   f"{len(criteria)} criteria, repeat={repeat}")
        _set_stage(session, v, "preparing", "completed")
        _set_stage(session, v, "running_checks", "running")

        repeat_results: list[bool] = []
        final_checks: list[dict[str, Any]] = []
        blast_radius: dict[str, Any] | None = None
        verdict, score, reason = "inconclusive", 0.0, ""
        cancelled = False
        options.cancel_event = cancel_event_for(verification_id)
        # Aggregate deadline across all repeats/criteria: when the
        # budget fires it also sets the cancel event, so run_checks
        # stops between criteria (and kills a running command)
        # instead of only being noticed between repeats. The outcome
        # is reported as failed/budget-exceeded, never as a verdict
        # and never confused with a user cancellation.
        def _fire_budget() -> None:
            budget_event.set()
            cancel_event_for(verification_id).set()
        if budget <= 0:
            _fire_budget()
        else:
            budget_timer = threading.Timer(budget, _fire_budget)
            budget_timer.daemon = True
            budget_timer.start()
        for i in range(repeat):
            if _budget_exceeded():
                break
            if _cancel_requested(verification_id):
                cancelled = True
                break
            try:
                checks, blast = run_checks(criteria, artifacts, options)
            except VerificationCancelled:
                cancelled = True
                break
            if _cancel_requested(verification_id):
                # Cancel landed during the final criterion: the run is
                # cancelled, never scored into a verdict.
                cancelled = True
                final_checks = checks
                break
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

        def _fail_budget() -> None:
            v.status = "failed"
            v.verdict = None
            v.score = 0.0
            v.error = (
                f"verification budget exceeded "
                f"(AVE_VERIFY_BUDGET_SECONDS={budget:g}) after "
                f"{len(repeat_results)}/{repeat} repeats; partial "
                "results are not a verdict -- raise the budget or "
                "reduce repeat/criteria and retry")
            v.checks = final_checks
            v.repeat_results = repeat_results
            if blast_radius is not None:
                v.blast_radius = blast_radius
            v.finished_at = utcnow()
            session.commit()
            _set_stage(session, v, "completed", "failed", v.error)

        if _budget_exceeded():
            _fail_budget()
            return
        if cancelled:
            v.status = "cancelled"
            v.verdict = None
            v.score = 0.0
            v.error = (f"cancelled after {len(repeat_results)}/{repeat} repeats; "
                       "partial results are not a verdict")
            v.checks = final_checks
            v.repeat_results = repeat_results
            v.finished_at = utcnow()
            session.commit()
            _set_stage(session, v, "completed", "failed", v.error)
            return
        _set_stage(session, v, "running_checks", "completed",
                   f"{sum(repeat_results)}/{repeat} repeats verified")
        _set_stage(session, v, "scoring", "running")
        if _budget_exceeded():
            _fail_budget()
            return
        successes = sum(repeat_results)
        v.verdict = verdict
        v.score = score
        v.verdict_reason = reason + (
            f" (repeat {successes}/{repeat} verified)" if repeat > 1 else "")
        if len(repeat_results) < repeat:
            v.verdict_reason += (
                f" PARTIAL: based on {len(repeat_results)} of {repeat} repeats.")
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
        if budget_timer is not None:
            budget_timer.cancel()
        _clear_cancel(verification_id)
        session.close()
