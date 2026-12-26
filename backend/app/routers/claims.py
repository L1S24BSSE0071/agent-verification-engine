"""Claim endpoints: CRUD, confirm, bulk delete, verify, verify-all."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from ..deps import get_executor, get_session, get_session_factory
from ..models import Agent, Claim, Verification
from ..schemas import BulkDeleteRequest, ClaimCreate, VerifyAllRequest, VerifyRequest
from ..services import claim_to_dict, execute_verification, initial_stages, verification_to_dict
from ..verifiers import VerifyOptions

router = APIRouter(tags=["claims"])

MAX_VERIFY_ALL = 100


def _get_claim(session: Session, claim_id: str) -> Claim:
    claim = session.get(Claim, claim_id)
    if claim is None:
        raise HTTPException(status_code=404, detail="claim not found")
    return claim


def _start_verification(session: Session, session_factory,
                        executor: ThreadPoolExecutor, claim: Claim,
                        req: VerifyRequest | VerifyAllRequest) -> Verification:
    verification = Verification(
        claim_id=claim.id,
        agent_id=claim.agent_id,
        status="queued",
        stages=initial_stages(),
        repeat=req.repeat,
    )
    session.add(verification)
    session.commit()
    session.refresh(verification)
    options = VerifyOptions(
        use_docker=req.use_docker,
        allow_private_targets=req.allow_private_targets,
        repeat=req.repeat,
    )
    executor.submit(execute_verification, session_factory, verification.id, options)
    return verification


@router.post("/claims", status_code=201)
def create_claim(payload: ClaimCreate, session: Session = Depends(get_session)):
    if session.get(Agent, payload.agent_id) is None:
        raise HTTPException(status_code=404, detail="agent not found")
    claim = Claim(
        agent_id=payload.agent_id,
        title=payload.title,
        task_description=payload.task_description,
        claimed_outcome=payload.claimed_outcome,
        claim_type=payload.claim_type,
        criteria=[c.model_dump() for c in payload.criteria],
        artifacts=payload.artifacts.model_dump(),
        confirmed=payload.confirmed,
    )
    session.add(claim)
    session.commit()
    session.refresh(claim)
    return claim_to_dict(session, claim)


@router.get("/claims")
def list_claims(
    agent_id: str | None = Query(default=None),
    status: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    session: Session = Depends(get_session),
):
    stmt = select(Claim).order_by(Claim.created_at.desc())
    if agent_id:
        stmt = stmt.where(Claim.agent_id == agent_id)
    if search:
        like = f"%{search}%"
        stmt = stmt.where(or_(
            Claim.title.ilike(like),
            Claim.task_description.ilike(like),
            Claim.claimed_outcome.ilike(like),
        ))
    claims = session.scalars(stmt).all()
    result = [claim_to_dict(session, c) for c in claims]
    if status:
        result = [c for c in result if c["status"] == status]
    return result[offset:offset + limit]


@router.get("/claims/{claim_id}")
def get_claim(claim_id: str, session: Session = Depends(get_session)):
    return claim_to_dict(session, _get_claim(session, claim_id))


@router.delete("/claims/{claim_id}")
def delete_claim(claim_id: str, session: Session = Depends(get_session)):
    claim = _get_claim(session, claim_id)
    session.delete(claim)
    session.commit()
    return {"deleted": True, "id": claim_id}


@router.post("/claims/{claim_id}/confirm")
def confirm_claim(claim_id: str, session: Session = Depends(get_session)):
    claim = _get_claim(session, claim_id)
    claim.confirmed = True
    session.commit()
    session.refresh(claim)
    return claim_to_dict(session, claim)


@router.post("/claims/bulk-delete")
def bulk_delete_claims(payload: BulkDeleteRequest,
                       session: Session = Depends(get_session)):
    if not payload.confirm:
        raise HTTPException(
            status_code=400,
            detail="bulk delete requires confirm=true")
    deleted: list[str] = []
    missing: list[str] = []
    for claim_id in payload.ids:
        claim = session.get(Claim, claim_id)
        if claim is None:
            missing.append(claim_id)
        else:
            session.delete(claim)
            deleted.append(claim_id)
    session.commit()
    return {"deleted": deleted, "deleted_count": len(deleted), "missing": missing}


@router.post("/claims/{claim_id}/verify", status_code=202)
def verify_claim(claim_id: str, payload: VerifyRequest, request: Request,
                 session: Session = Depends(get_session),
                 executor: ThreadPoolExecutor = Depends(get_executor)):
    claim = _get_claim(session, claim_id)
    verification = _start_verification(
        session, get_session_factory(request), executor, claim, payload)
    return verification_to_dict(verification)


@router.post("/claims/verify-all", status_code=202)
def verify_all(payload: VerifyAllRequest, request: Request,
               session: Session = Depends(get_session),
               executor: ThreadPoolExecutor = Depends(get_executor)):
    stmt = select(Claim).order_by(Claim.created_at)
    if payload.agent_id:
        if session.get(Agent, payload.agent_id) is None:
            raise HTTPException(status_code=404, detail="agent not found")
        stmt = stmt.where(Claim.agent_id == payload.agent_id)
    claims = session.scalars(stmt.limit(MAX_VERIFY_ALL)).all()
    verifications = [
        _start_verification(session, get_session_factory(request), executor,
                            claim, payload)
        for claim in claims
    ]
    return {
        "count": len(verifications),
        "verification_ids": [v.id for v in verifications],
        "verifications": [verification_to_dict(v) for v in verifications],
    }
