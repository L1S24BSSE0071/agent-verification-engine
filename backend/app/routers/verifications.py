"""Verification endpoints + markdown report."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..deps import get_executor, get_session, get_session_factory
from ..models import Claim, Verification
from ..reports import verification_markdown
from ..schemas import BulkCancelRequest, RetryRequest, VerifyRequest
from ..services import (request_cancel, verification_summary_dict,
                        verification_to_dict)

router = APIRouter(tags=["verifications"])


def _get_verification(session: Session, verification_id: str) -> Verification:
    v = session.get(Verification, verification_id)
    if v is None:
        raise HTTPException(status_code=404, detail="verification not found")
    return v


_INCLUDE_FIELDS = {"checks", "stages", "blast_radius"}


@router.get("/verifications")
def list_verifications(
    claim_id: str | None = Query(default=None),
    agent_id: str | None = Query(default=None),
    status: str | None = Query(default=None),
    verdict: str | None = Query(default=None),
    sort: str = Query(default="-created_at"),
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0, le=100000),
    include: str | None = Query(default=None),
    session: Session = Depends(get_session),
):
    """List verifications as summaries by default: checks/stages/
    blast_radius are omitted (with ``*_omitted`` flags and
    ``checks_count``) so a page does not ship every check's
    evidence. Pass ``?include=checks`` (comma-separated, also
    ``stages``/``blast_radius``) for the heavy fields; the detail
    endpoint always returns everything."""
    include_set: set[str] = set()
    if include:
        include_set = {part.strip() for part in include.split(",")
                       if part.strip()}
        unknown = include_set - _INCLUDE_FIELDS
        if unknown:
            raise HTTPException(
                status_code=422,
                detail=f"unknown include fields: {sorted(unknown)}; "
                       f"expected subset of {sorted(_INCLUDE_FIELDS)}")
    # Deterministic ordering: primary sort, then created_at desc /
    # id desc tiebreaks so equal keys never shuffle between pages.
    orders = {
        "created_at": (Verification.created_at, Verification.id),
        "-created_at": (Verification.created_at.desc(),
                        Verification.id.desc()),
        "-score": (Verification.score.desc(),
                   Verification.created_at.desc(), Verification.id.desc()),
        "score": (Verification.score, Verification.created_at.desc(),
                  Verification.id.desc()),
    }
    order = orders.get(sort, orders["-created_at"])

    def _filters(stmt):
        if claim_id:
            stmt = stmt.where(Verification.claim_id == claim_id)
        if agent_id:
            stmt = stmt.where(Verification.agent_id == agent_id)
        if status:
            stmt = stmt.where(Verification.status == status)
        if verdict:
            stmt = stmt.where(Verification.verdict == verdict)
        return stmt

    if include_set:
        stmt = _filters(select(Verification).order_by(*order))
        rows = session.scalars(stmt.limit(limit).offset(offset)).all()
        return [verification_to_dict(v, include=include_set) for v in rows]
    # Column-only summary query: checks/stages/blast JSON not loaded.
    stmt = _filters(select(
        Verification.id, Verification.claim_id, Verification.agent_id,
        Verification.status, Verification.verdict,
        Verification.verdict_reason, Verification.score,
        Verification.repeat, Verification.options,
        Verification.repeat_results, Verification.pass_at_k,
        Verification.pass_pow_k, Verification.error,
        Verification.created_at, Verification.finished_at,
        func.coalesce(func.json_array_length(Verification.checks), 0)
        .label("checks_count")).order_by(*order))
    rows = session.execute(stmt.limit(limit).offset(offset)).all()
    return [verification_summary_dict(row) for row in rows]


@router.get("/verifications/{verification_id}")
def get_verification(verification_id: str,
                     session: Session = Depends(get_session)):
    return verification_to_dict(_get_verification(session, verification_id))


@router.get("/verifications/{verification_id}/report.md")
def verification_report_md(verification_id: str,
                           session: Session = Depends(get_session)):
    v = _get_verification(session, verification_id)
    return Response(
        content=verification_markdown(session, v),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition":
                 f'attachment; filename="verification-{verification_id[:8]}-report.md"'},
    )


def _cancel_one(session: Session, v: Verification) -> str:
    if v.status == "queued":
        request_cancel(v.id)
        v.status = "cancelled"
        v.verdict = None
        v.error = "cancelled while queued"
        from ..utils import utcnow
        v.finished_at = utcnow()
        session.commit()
        return "cancelled"
    if v.status == "running":
        request_cancel(v.id)
        return "cancelling"
    return "not_active"


@router.post("/verifications/{verification_id}/cancel")
def cancel_verification(verification_id: str,
                        session: Session = Depends(get_session)):
    v = _get_verification(session, verification_id)
    result = _cancel_one(session, v)
    session.refresh(v)
    return {"id": v.id, "result": result, "status": v.status}


@router.post("/verifications/bulk-cancel")
def bulk_cancel(payload: BulkCancelRequest,
                session: Session = Depends(get_session)):
    results = {}
    for vid in dict.fromkeys(payload.ids):
        v = session.get(Verification, vid)
        results[vid] = "missing" if v is None else _cancel_one(session, v)
    return {"results": results}


@router.post("/verifications/{verification_id}/retry", status_code=202)
def retry_verification(verification_id: str, payload: RetryRequest,
                       request: Request,
                       session: Session = Depends(get_session),
                       executor: ThreadPoolExecutor = Depends(get_executor)):
    old = _get_verification(session, verification_id)
    if old.status in ("queued", "running"):
        raise HTTPException(
            status_code=409,
            detail=f"verification is {old.status}; wait for it to "
                   "finish or cancel it before retrying")
    claim = session.get(Claim, old.claim_id)
    if claim is None:
        raise HTTPException(status_code=404, detail="claim no longer exists")
    from .claims import _require_confirmed, _start_verification
    old_options = old.options or {}
    allow_unconfirmed = payload.allow_unconfirmed
    if allow_unconfirmed is None:
        allow_unconfirmed = bool(old_options.get("allow_unconfirmed"))
    _require_confirmed(claim, allow_unconfirmed)
    # Unset fields inherit the original run's options (a retry must not
    # silently drop Docker isolation or private-target permission).
    req = VerifyRequest(
        repeat=payload.repeat if payload.repeat is not None else (old.repeat or 1),
        use_docker=payload.use_docker if payload.use_docker is not None
        else bool(old_options.get("use_docker")),
        allow_private_targets=payload.allow_private_targets
        if payload.allow_private_targets is not None
        else bool(old_options.get("allow_private_targets")),
        allow_unconfirmed=allow_unconfirmed)
    v = _start_verification(session, get_session_factory(request),
                            executor, claim, req)
    return verification_to_dict(v)
