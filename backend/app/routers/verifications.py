"""Verification endpoints + markdown report."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..deps import get_session
from ..models import Verification
from ..reports import verification_markdown
from ..services import verification_to_dict

router = APIRouter(tags=["verifications"])


def _get_verification(session: Session, verification_id: str) -> Verification:
    v = session.get(Verification, verification_id)
    if v is None:
        raise HTTPException(status_code=404, detail="verification not found")
    return v


@router.get("/verifications")
def list_verifications(
    claim_id: str | None = Query(default=None),
    agent_id: str | None = Query(default=None),
    status: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    session: Session = Depends(get_session),
):
    stmt = select(Verification).order_by(Verification.created_at.desc())
    if claim_id:
        stmt = stmt.where(Verification.claim_id == claim_id)
    if agent_id:
        stmt = stmt.where(Verification.agent_id == agent_id)
    if status:
        stmt = stmt.where(Verification.status == status)
    rows = session.scalars(stmt.limit(limit).offset(offset)).all()
    return [verification_to_dict(v) for v in rows]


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
