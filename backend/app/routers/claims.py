"""Claim endpoints: CRUD, confirm, bulk delete, verify, verify-all,
export/import.

Concurrency notes: the verification queue bound and agent
match-or-create on import are guarded by in-process locks (single
server process; see README limitations). Verify-all is all-or-nothing
against the queue bound and reports truncation explicitly.
"""
from __future__ import annotations

import copy
import json
import math
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import ValidationError
from sqlalchemy import exists, func, not_, or_, select
from sqlalchemy.orm import Session

from ..db import casefold_contains, like_escape  # noqa: F401  (re-exported)
from ..deps import get_executor, get_session, get_session_factory
from ..models import Agent, Claim, Verification
from ..schemas import (BulkDeleteRequest, ClaimCreate, ClaimImport, ClaimPatch,
                       VerifyAllRequest, VerifyRequest, _check_finite)
from ..services import (claim_summaries, claim_to_dict, execute_verification,
                        initial_stages, verification_to_dict)
from ..utils import iso, utcnow
from ..verifiers import VerifyOptions

router = APIRouter(tags=["claims"])

MAX_VERIFY_ALL = 100
MAX_QUEUED = 200  # bound on queued+running verifications (429 beyond)
MAX_OFFSET = 100000

_queue_lock = threading.Lock()
import_lock = threading.Lock()


def _get_claim(session: Session, claim_id: str) -> Claim:
    claim = session.get(Claim, claim_id)
    if claim is None:
        raise HTTPException(status_code=404, detail="claim not found")
    return claim


def _start_verifications(session: Session, session_factory,
                         executor: ThreadPoolExecutor, claims: list[Claim],
                         req) -> list[Verification]:
    """Create+queue verifications atomically against the queue bound:
    either all are created or (429) none are."""
    with _queue_lock:
        active = session.scalar(select(func.count(Verification.id)).where(
            Verification.status.in_(("queued", "running")))) or 0
        if active + len(claims) > MAX_QUEUED:
            raise HTTPException(
                status_code=429,
                detail=f"verification queue full ({active}/{MAX_QUEUED} "
                       f"active, {len(claims)} requested); none queued")
        verifications = []
        for claim in claims:
            verification = Verification(
                claim_id=claim.id, agent_id=claim.agent_id,
                status="queued", stages=initial_stages(),
                repeat=req.repeat,
                options={"use_docker": bool(req.use_docker),
                         "allow_private_targets": bool(req.allow_private_targets),
                         "allow_unconfirmed": bool(
                             getattr(req, "allow_unconfirmed", False))},
            )
            session.add(verification)
            verifications.append(verification)
        session.commit()
        for v in verifications:
            session.refresh(v)
    options = VerifyOptions(
        use_docker=req.use_docker,
        allow_private_targets=req.allow_private_targets,
        repeat=req.repeat)
    for v in verifications:
        executor.submit(execute_verification, session_factory, v.id, options)
    return verifications


def _start_verification(session, session_factory, executor, claim, req):
    return _start_verifications(session, session_factory, executor,
                                [claim], req)[0]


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
    duplicate = session.scalars(select(Claim).where(
        Claim.agent_id == payload.agent_id,
        Claim.title == payload.title,
        Claim.claimed_outcome == payload.claimed_outcome)).first()
    session.add(claim)
    session.commit()
    session.refresh(claim)
    result = claim_to_dict(session, claim)
    if duplicate is not None:
        result["duplicate_of"] = duplicate.id
        result["warning"] = "a claim with the same agent, title and claimed outcome already exists"
    return result


def _status_filter(status: str):
    """SQL condition for the derived claim status (latest verification)."""
    latest_id = (
        select(Verification.id)
        .where(Verification.claim_id == Claim.id)
        .order_by(Verification.created_at.desc(), Verification.id.desc())
        .limit(1)
        .correlate(Claim)
        .scalar_subquery())
    is_latest = Verification.id == latest_id
    if status == "pending":
        return or_(
            not_(exists(select(Verification.id).where(
                Verification.claim_id == Claim.id))),
            exists(select(Verification.id).where(
                is_latest, Verification.status == "completed",
                Verification.verdict.is_(None))))
    if status in ("queued", "running", "failed", "cancelled"):
        return exists(select(Verification.id).where(
            is_latest, Verification.status == status))
    # verdict values
    return exists(select(Verification.id).where(
        is_latest, Verification.status == "completed",
        Verification.verdict == status))


@router.get("/claims")
def list_claims(
    agent_id: str | None = Query(default=None),
    status: str | None = Query(default=None),
    search: str | None = Query(default=None),
    sort: str = Query(default="-created_at"),
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0, le=MAX_OFFSET),
    session: Session = Depends(get_session),
):
    # Deterministic ordering: every sort ends in a created_at/id
    # tiebreak so equal keys never shuffle between pages.
    orders = {
        "title": (Claim.title, Claim.created_at.desc(), Claim.id.desc()),
        "created_at": (Claim.created_at, Claim.id),
        "-created_at": (Claim.created_at.desc(), Claim.id.desc()),
        "-updated_at": (Claim.updated_at.desc(), Claim.created_at.desc(),
                        Claim.id.desc()),
    }
    order = orders.get(sort, orders["-created_at"])
    # Column-only query: criteria/artifacts JSON bodies are never
    # loaded for a list page (criteria_count comes from SQL).
    stmt = (
        select(Claim.id, Claim.agent_id,
               Agent.name.label("agent_name"), Claim.title,
               Claim.task_description, Claim.claimed_outcome,
               Claim.claim_type,
               func.coalesce(func.json_array_length(Claim.criteria), 0)
               .label("criteria_count"),
               Claim.confirmed, Claim.created_at, Claim.updated_at)
        .outerjoin(Agent, Agent.id == Claim.agent_id)
        .order_by(*order))
    if agent_id:
        stmt = stmt.where(Claim.agent_id == agent_id)
    if search:
        stmt = stmt.where(or_(
            casefold_contains(session, Claim.title, search),
            casefold_contains(session, Claim.task_description, search),
            casefold_contains(session, Claim.claimed_outcome, search),
        ))
    if status:
        stmt = stmt.where(_status_filter(status))
    claims = session.execute(stmt.limit(limit).offset(offset)).all()
    return claim_summaries(session, list(claims))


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
    for claim_id in dict.fromkeys(payload.ids):  # dedupe, keep order
        claim = session.get(Claim, claim_id)
        if claim is None:
            missing.append(claim_id)
        else:
            session.delete(claim)
            deleted.append(claim_id)
    session.commit()
    return {"deleted": deleted, "deleted_count": len(deleted), "missing": missing}


def _require_confirmed(claim: Claim, allow_unconfirmed: bool) -> None:
    if not claim.confirmed and not allow_unconfirmed:
        raise HTTPException(
            status_code=409,
            detail="claim criteria are not confirmed; confirm the claim "
                   "first or pass allow_unconfirmed=true to override")


@router.post("/claims/{claim_id}/verify", status_code=202)
def verify_claim(claim_id: str, payload: VerifyRequest, request: Request,
                 session: Session = Depends(get_session),
                 executor: ThreadPoolExecutor = Depends(get_executor)):
    claim = _get_claim(session, claim_id)
    _require_confirmed(claim, payload.allow_unconfirmed)
    verification = _start_verification(
        session, get_session_factory(request), executor, claim, payload)
    return verification_to_dict(verification)


@router.post("/claims/verify-all", status_code=202)
def verify_all(payload: VerifyAllRequest, request: Request,
               session: Session = Depends(get_session),
               executor: ThreadPoolExecutor = Depends(get_executor)):
    """Queue up to MAX_VERIFY_ALL claims. Unconfirmed claims are
    filtered in SQL *before* the limit (unless allow_unconfirmed),
    so a page full of unconfirmed claims can never starve confirmed
    ones behind them; skipped/truncated counts are exact totals,
    not counts within the first page."""
    base = select(Claim)
    count_stmt = select(func.count(Claim.id))
    if payload.agent_id:
        if session.get(Agent, payload.agent_id) is None:
            raise HTTPException(status_code=404, detail="agent not found")
        base = base.where(Claim.agent_id == payload.agent_id)
        count_stmt = count_stmt.where(Claim.agent_id == payload.agent_id)
    total_matching = session.scalar(count_stmt) or 0
    if payload.allow_unconfirmed:
        eligible_stmt = base
        eligible = total_matching
        skipped_count = 0
        skipped_unconfirmed: list[str] = []
    else:
        eligible_stmt = base.where(Claim.confirmed.is_(True))
        eligible = session.scalar(
            count_stmt.where(Claim.confirmed.is_(True))) or 0
        skipped_count = total_matching - eligible
        # IDs are a bounded sample; skipped_unconfirmed_count is exact.
        skipped_stmt = select(Claim.id).where(
            Claim.confirmed.is_(False))
        if payload.agent_id:
            skipped_stmt = skipped_stmt.where(
                Claim.agent_id == payload.agent_id)
        skipped_unconfirmed = list(session.scalars(
            skipped_stmt.order_by(Claim.created_at, Claim.id)
            .limit(MAX_VERIFY_ALL)).all()) if skipped_count else []
    claims = list(session.scalars(
        eligible_stmt.order_by(Claim.created_at, Claim.id)
        .limit(MAX_VERIFY_ALL)).all())
    verifications = _start_verifications(
        session, get_session_factory(request), executor, claims, payload)
    return {
        "count": len(verifications),
        "verification_ids": [v.id for v in verifications],
        "verifications": [verification_to_dict(v) for v in verifications],
        "total_matching": total_matching,
        "eligible": eligible,
        "truncated": eligible > MAX_VERIFY_ALL,
        "skipped_unconfirmed": skipped_unconfirmed,
        "skipped_unconfirmed_count": skipped_count,
    }


@router.patch("/claims/{claim_id}")
def patch_claim(claim_id: str, payload: ClaimPatch,
                session: Session = Depends(get_session)):
    claim = _get_claim(session, claim_id)
    data = payload.model_dump(exclude_unset=True)
    for key, value in data.items():
        setattr(claim, key, value)
    session.commit()
    session.refresh(claim)
    return claim_to_dict(session, claim)


@router.post("/claims/{claim_id}/unconfirm")
def unconfirm_claim(claim_id: str, session: Session = Depends(get_session)):
    claim = _get_claim(session, claim_id)
    claim.confirmed = False
    session.commit()
    session.refresh(claim)
    return claim_to_dict(session, claim)


@router.post("/claims/{claim_id}/duplicate", status_code=201)
def duplicate_claim(claim_id: str, session: Session = Depends(get_session)):
    src = _get_claim(session, claim_id)
    claim = Claim(agent_id=src.agent_id, title=src.title + " (copy)",
                  task_description=src.task_description,
                  claimed_outcome=src.claimed_outcome,
                  claim_type=src.claim_type,
                  criteria=copy.deepcopy(src.criteria or []),
                  artifacts=copy.deepcopy(src.artifacts or {}),
                  confirmed=False)
    session.add(claim)
    session.commit()
    session.refresh(claim)
    return claim_to_dict(session, claim)


def agent_export_dict(agent: Agent) -> dict:
    return {"name": agent.name, "model": agent.model,
            "provider": agent.provider, "description": agent.description,
            "created_at": iso(agent.created_at),
            "updated_at": iso(getattr(agent, "updated_at", None)
                              or agent.created_at)}


def bundle_dict(agent_data: dict, claim: Claim,
                verifications: list[Verification]) -> dict:
    """One claim bundle (ave-claim-bundle/2): agent + claim with
    timestamps and full verification history. Import accepts /1
    (no timestamps) and /2."""
    return {
        "format": "ave-claim-bundle/2",
        "agent": agent_data,
        "claim": {"title": claim.title,
                  "task_description": claim.task_description,
                  "claimed_outcome": claim.claimed_outcome,
                  "claim_type": claim.claim_type,
                  "criteria": claim.criteria or [],
                  "artifacts": claim.artifacts or {},
                  "confirmed": bool(claim.confirmed),
                  "created_at": iso(claim.created_at),
                  "updated_at": iso(claim.updated_at)},
        # Full verdict history travels with the bundle and is restored
        # on import (deep-validated; queued/running become failed).
        "verifications": [verification_to_dict(v) for v in verifications],
    }


@router.get("/claims/{claim_id}/export")
def export_claim(claim_id: str, session: Session = Depends(get_session)):
    claim = _get_claim(session, claim_id)
    agent = claim.agent
    verifications = session.scalars(
        select(Verification).where(Verification.claim_id == claim.id)
        .order_by(Verification.created_at, Verification.id)).all()
    agent_data = agent_export_dict(agent) if agent else {
        "name": "Imported agent", "model": None, "provider": None,
        "description": None, "created_at": None, "updated_at": None}
    return bundle_dict(agent_data, claim, list(verifications))


# ---------------------------------------------------------------------------
# Import: validate everything before committing anything (no orphan
# agents, no 500s on hostile bundles, atomic bulk import). Verification
# history is deep-validated: inner check/stage/blast-radius shapes,
# types, caps, status/verdict consistency and timestamp ordering.
# ---------------------------------------------------------------------------

_VERDICTS = {"verified", "partially_verified", "refuted", "inconclusive"}
_STAGE_STATUSES = {"pending", "running", "completed", "failed", "cancelled"}
_MAX_EVIDENCE_CHARS = 8000       # verifier truncates evidence to this
_MAX_DETAILS_BYTES = 1024 * 1024
_MAX_CHECKS_PER_VERIFICATION = 200
_MAX_STAGES = 20
_MAX_FLOWS = 5000                # 60-node topology => at most 3540 flows
_OPTION_KEYS = {"use_docker", "allow_private_targets", "allow_unconfirmed"}


def _bad(detail: str):
    raise HTTPException(status_code=422, detail=detail)


def _parse_timestamp(value, label: str):
    """Parse an ISO-8601 timestamp (Z or offset; naive = UTC).
    Returns an aware UTC datetime or None for null/missing."""
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > 64:
        _bad(f"{label} must be an ISO-8601 timestamp string or null")
    text = value.strip()
    try:
        parsed = datetime.fromisoformat(
            text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text)
    except ValueError:
        _bad(f"{label} is not a valid ISO-8601 timestamp: {value!r}")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    parsed = parsed.astimezone(timezone.utc)
    if not (1970 <= parsed.year <= 2100):
        _bad(f"{label} year {parsed.year} is out of range (1970-2100)")
    return parsed


def _timestamp_pair(data: dict, label: str):
    """(created_at, updated_at) from an export dict, order-checked."""
    created = _parse_timestamp(data.get("created_at"),
                               f"{label}.created_at")
    updated = _parse_timestamp(data.get("updated_at"),
                               f"{label}.updated_at")
    if created is not None and updated is not None and updated < created:
        _bad(f"{label}.updated_at is before {label}.created_at")
    if created is None:
        created = updated
    if updated is None:
        updated = created
    return created, updated


def _check_str(value, label: str, cap: int, *, allow_none=False,
               default=None):
    if value is None:
        if allow_none:
            return None
        if default is not None:
            return default
        _bad(f"{label} must be a string (max {cap} chars)")
    if not isinstance(value, str) or len(value) > cap:
        _bad(f"{label} must be a string (max {cap} chars)")
    try:
        value.encode("utf-8")  # lone surrogates cannot be stored
    except UnicodeEncodeError:
        _bad(f"{label} contains invalid Unicode (lone surrogates)")
    return value


def _validate_agent_data(agent_data, label: str = "agent",
                         require_name: bool = False) -> dict:
    """Validate an exported agent object. Returns
    {fields, created_at, updated_at} ready for _insert_agent."""
    if agent_data is None:
        agent_data = {}
    if not isinstance(agent_data, dict):
        _bad(f"{label} must be an object")
    unknown = set(agent_data) - {"name", "model", "provider",
                                 "description", "created_at", "updated_at"}
    if unknown:
        _bad(f"{label} has unknown fields: {sorted(unknown)}")
    name = agent_data.get("name")
    if name is None and not require_name:
        name = "Imported agent"
    if not isinstance(name, str) or not name.strip() or len(name) > 200:
        _bad(f"{label}.name must be a non-empty string (max 200 chars)")
    _check_str(name, f"{label}.name", 200)
    fields = {"name": name.strip()}
    for key, cap in (("model", 200), ("provider", 200),
                     ("description", 5000)):
        fields[key] = _check_str(agent_data.get(key), f"{label}.{key}",
                                 cap, allow_none=True)
    created, updated = _timestamp_pair(agent_data, label)
    return {"fields": fields, "created_at": created, "updated_at": updated}


def _insert_agent(session: Session, prepared_agent: dict):
    """Match-or-create an agent on (name, model, provider): a
    same-name agent with a different model is a different agent,
    never silently merged. A description mismatch on a matched
    agent is reported as a warning and the existing description is
    kept (importing one bundle must not rewrite a shared agent).
    Timestamps are preserved on creation. No commit."""
    fields = prepared_agent["fields"]
    agent = session.scalars(select(Agent).where(
        Agent.name == fields["name"],
        Agent.model.is_(fields["model"]) if fields["model"] is None
        else Agent.model == fields["model"],
        Agent.provider.is_(fields["provider"]) if fields["provider"] is None
        else Agent.provider == fields["provider"],
    ).order_by(Agent.created_at, Agent.id)).first()
    warnings: list[str] = []
    if agent is not None:
        if fields["description"] is not None \
                and fields["description"] != agent.description:
            warnings.append(
                f"agent {fields['name']!r} already exists with a "
                "different description; kept the existing description")
        return agent, False, warnings
    agent = Agent(**fields)
    if prepared_agent.get("created_at") is not None:
        agent.created_at = prepared_agent["created_at"]
    if prepared_agent.get("updated_at") is not None:
        agent.updated_at = prepared_agent["updated_at"]
    session.add(agent)
    session.flush()
    return agent, True, warnings


def _validate_bundle(payload: ClaimImport) -> dict:
    """Validate one bundle fully; raises HTTPException 422. Returns a
    prepared dict ready to insert."""
    if payload.format is not None and payload.format not in (
            "ave-claim-bundle/1", "ave-claim-bundle/2"):
        _bad(f"unsupported bundle format {payload.format!r}")
    prepared_agent = _validate_agent_data(payload.agent or {})
    claim_data = dict(payload.claim or {})
    claim_created, claim_updated = _timestamp_pair(claim_data, "claim")
    claim_data.pop("created_at", None)
    claim_data.pop("updated_at", None)
    claim_data.pop("agent_id", None)
    claim_data["agent_id"] = "import-placeholder"
    try:
        validated = ClaimCreate(**claim_data)
    except ValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail=f"invalid claim in bundle: {exc.errors()[0]['msg']} "
                   f"at {'.'.join(map(str, exc.errors()[0]['loc']))}") from exc
    for key, cap in (("title", 500), ("task_description", 20000),
                     ("claimed_outcome", 20000)):
        _check_str(getattr(validated, key), f"claim.{key}", cap)
    warnings: list[str] = []
    verifications = []
    for i, raw in enumerate(payload.verifications or []):
        verifications.append(_validate_verification(raw, i, warnings))
    return {"agent": prepared_agent, "claim": validated,
            "claim_created_at": claim_created,
            "claim_updated_at": claim_updated,
            "verifications": verifications, "warnings": warnings}


def _validate_check(raw, label: str) -> dict:
    if not isinstance(raw, dict):
        _bad(f"{label} must be an object")
    unknown = set(raw) - {"criterion_id", "kind", "description", "passed",
                          "required", "contradiction", "evidence",
                          "details"}
    if unknown:
        _bad(f"{label} has unknown fields: {sorted(unknown)}")
    kind = _check_str(raw.get("kind"), f"{label}.kind", 64)
    if not kind:
        _bad(f"{label}.kind must be a non-empty string")
    passed = raw.get("passed")
    if not isinstance(passed, bool):
        _bad(f"{label}.passed must be a boolean")
    required = raw.get("required", True)
    contradiction = raw.get("contradiction", False)
    if not isinstance(required, bool) or not isinstance(contradiction, bool):
        _bad(f"{label}.required/contradiction must be booleans")
    details = raw.get("details", {})
    if not isinstance(details, dict):
        _bad(f"{label}.details must be an object")
    try:
        _check_finite(details)
    except ValueError as exc:
        _bad(f"{label}.details: {exc}")
    if len(json.dumps(details, default=str).encode()) > _MAX_DETAILS_BYTES:
        _bad(f"{label}.details exceeds {_MAX_DETAILS_BYTES} byte cap")
    return {
        "criterion_id": _check_str(raw.get("criterion_id"),
                                   f"{label}.criterion_id", 100,
                                   allow_none=True),
        "kind": kind,
        "description": _check_str(raw.get("description", kind),
                                  f"{label}.description", 2000),
        "passed": passed,
        "required": required,
        "contradiction": contradiction,
        "evidence": _check_str(raw.get("evidence", ""),
                               f"{label}.evidence", _MAX_EVIDENCE_CHARS),
        "details": details,
    }


def _validate_stages(raw, label: str) -> list[dict]:
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > _MAX_STAGES:
        _bad(f"{label} must be a list of at most {_MAX_STAGES} stages")
    stages = []
    seen_names = set()
    previous_started = None
    for j, stage in enumerate(raw):
        slabel = f"{label}[{j}]"
        if not isinstance(stage, dict):
            _bad(f"{slabel} must be an object")
        unknown = set(stage) - {"name", "status", "started_at",
                                "finished_at", "detail"}
        if unknown:
            _bad(f"{slabel} has unknown fields: {sorted(unknown)}")
        name = _check_str(stage.get("name"), f"{slabel}.name", 64)
        if not name or name in seen_names:
            _bad(f"{slabel}.name must be non-empty and unique")
        seen_names.add(name)
        status = stage.get("status")
        if status not in _STAGE_STATUSES:
            _bad(f"{slabel}.status must be one of {sorted(_STAGE_STATUSES)}")
        started = _parse_timestamp(stage.get("started_at"),
                                   f"{slabel}.started_at")
        finished = _parse_timestamp(stage.get("finished_at"),
                                    f"{slabel}.finished_at")
        if started is not None and finished is not None \
                and finished < started:
            _bad(f"{slabel}.finished_at is before started_at")
        if started is not None and previous_started is not None \
                and started < previous_started:
            _bad(f"{slabel}.started_at is before the previous stage")
        if started is not None:
            previous_started = started
        stages.append({
            "name": name, "status": status,
            "started_at": iso(started), "finished_at": iso(finished),
            "detail": _check_str(stage.get("detail"), f"{slabel}.detail",
                                 10000, allow_none=True),
        })
    return stages


def _validate_blast_radius(raw, label: str):
    if raw is None:
        return None
    if not isinstance(raw, dict):
        _bad(f"{label} must be an object or null")
    unknown = set(raw) - {"gained", "lost", "affected_nodes",
                          "risk_score", "summary"}
    if unknown:
        _bad(f"{label} has unknown fields: {sorted(unknown)}")
    flows = {}
    for key in ("gained", "lost"):
        value = raw.get(key, [])
        if not isinstance(value, list) or len(value) > _MAX_FLOWS:
            _bad(f"{label}.{key} must be a list of at most "
                 f"{_MAX_FLOWS} flows")
        cleaned = []
        for j, flow in enumerate(value):
            flabel = f"{label}.{key}[{j}]"
            if not isinstance(flow, dict) \
                    or set(flow) - {"src", "dst"}:
                _bad(f"{flabel} must be an object with src/dst")
            cleaned.append({
                "src": _check_str(flow.get("src"), f"{flabel}.src", 2000),
                "dst": _check_str(flow.get("dst"), f"{flabel}.dst", 2000),
            })
        flows[key] = cleaned
    affected = raw.get("affected_nodes", [])
    if not isinstance(affected, list) or len(affected) > 1000:
        _bad(f"{label}.affected_nodes must be a list of at most 1000 names")
    affected = [_check_str(node, f"{label}.affected_nodes[]", 2000)
                for node in affected]
    risk = raw.get("risk_score", 0.0)
    if isinstance(risk, bool) or not isinstance(risk, (int, float)) \
            or not math.isfinite(risk) or not (0.0 <= risk <= 100.0):
        _bad(f"{label}.risk_score must be a finite number in [0, 100]")
    return {**flows, "affected_nodes": affected,
            "risk_score": float(risk),
            "summary": _check_str(raw.get("summary", ""),
                                  f"{label}.summary", 100000)}


def _validate_verification(raw: dict, index: int,
                           warnings: list[str] | None = None) -> dict:
    label = f"verifications[{index}]"

    def bad(msg):
        _bad(f"{label}: {msg}")

    if not isinstance(raw, dict):
        bad("must be an object")
    unknown = set(raw) - {
        "id", "claim_id", "agent_id", "one_liner",  # export-only, ignored
        "status", "verdict", "verdict_reason", "score", "checks",
        "stages", "repeat", "options", "repeat_results", "pass_at_k",
        "pass_pow_k", "blast_radius", "error", "created_at",
        "finished_at"}
    if unknown:
        bad(f"unknown fields: {sorted(unknown)}")
    status = raw.get("status", "completed")
    if status not in ("completed", "failed", "cancelled",
                      "queued", "running"):
        bad(f"unknown status {status!r}")
    verdict = raw.get("verdict")
    if verdict is not None and verdict not in _VERDICTS:
        bad(f"unknown verdict {verdict!r}")
    if status == "completed" and verdict is None:
        bad("completed verification needs a verdict")
    if status != "completed" and verdict is not None:
        bad(f"{status} verification must have verdict null, "
            f"not {verdict!r}")
    score = raw.get("score", 0.0)
    if isinstance(score, bool) or not isinstance(score, (int, float)) \
            or not math.isfinite(score) or not (0.0 <= score <= 1.0):
        bad("score must be a finite number in [0, 1]")
    checks_raw = raw.get("checks", [])
    if not isinstance(checks_raw, list) \
            or len(checks_raw) > _MAX_CHECKS_PER_VERIFICATION:
        bad(f"checks must be a list of at most "
            f"{_MAX_CHECKS_PER_VERIFICATION} objects")
    checks = [_validate_check(c, f"{label}.checks[{j}]")
              for j, c in enumerate(checks_raw)]
    stages = _validate_stages(raw.get("stages", []), f"{label}.stages")
    repeat = raw.get("repeat", 1)
    if isinstance(repeat, bool) or not isinstance(repeat, int) \
            or not (1 <= repeat <= 10):
        bad("repeat must be an integer in [1, 10]")
    repeat_results = raw.get("repeat_results", [])
    if not isinstance(repeat_results, list) \
            or not all(isinstance(x, bool) for x in repeat_results):
        bad("repeat_results must be a list of booleans")
    if len(repeat_results) > repeat:
        bad(f"repeat_results has {len(repeat_results)} entries but "
            f"repeat is {repeat}")
    for key in ("pass_at_k", "pass_pow_k"):
        value = raw.get(key, 0.0)
        if isinstance(value, bool) or not isinstance(value, (int, float)) \
                or not math.isfinite(value) or not (0.0 <= value <= 1.0):
            bad(f"{key} must be a finite number in [0, 1]")
    options = raw.get("options", {})
    if not isinstance(options, dict):
        bad("options must be an object")
    if set(options) - _OPTION_KEYS:
        bad(f"options has unknown fields: "
            f"{sorted(set(options) - _OPTION_KEYS)}")
    if not all(isinstance(v, bool) for v in options.values()):
        bad("options values must be booleans")
    blast_radius = _validate_blast_radius(raw.get("blast_radius"),
                                          f"{label}.blast_radius")
    verdict_reason = _check_str(raw.get("verdict_reason"),
                                f"{label}.verdict_reason", 20000,
                                allow_none=True)
    error = _check_str(raw.get("error"), f"{label}.error", 20000,
                       allow_none=True)
    created = _parse_timestamp(raw.get("created_at"),
                               f"{label}.created_at")
    finished = _parse_timestamp(raw.get("finished_at"),
                                f"{label}.finished_at")
    if created is not None and finished is not None and finished < created:
        bad("finished_at is before created_at")
    now = utcnow()
    if status in ("queued", "running"):
        # An imported in-flight run can never finish here.
        if warnings is not None:
            warnings.append(
                f"{label} was {status} at export; imported as failed")
        status, verdict = "failed", None
        if not error:
            error = ("imported while queued/running at export time; "
                     "marked failed -- retry to run it here")
        if created is None:
            created = finished or now
        if finished is None:
            finished = max(now, created)
    else:
        if created is None:
            created = finished or now
        if finished is None:
            finished = created
    return {
        "status": status, "verdict": verdict, "score": float(score),
        "checks": checks, "stages": stages,
        "repeat_results": repeat_results, "repeat": repeat,
        "pass_at_k": float(raw.get("pass_at_k", 0.0)),
        "pass_pow_k": float(raw.get("pass_pow_k", 0.0)),
        "blast_radius": blast_radius,
        "verdict_reason": verdict_reason,
        "error": error,
        "options": dict(options),
        "created_at": created,
        "finished_at": finished,
    }


def _insert_bundle(session: Session, prepared: dict):
    """Insert one validated bundle (no commit). Returns
    (agent, claim, agent_created, warnings)."""
    agent, created, warnings = _insert_agent(session, prepared["agent"])
    warnings = list(prepared.get("warnings") or []) + warnings
    validated: ClaimCreate = prepared["claim"]
    claim = Claim(agent_id=agent.id, title=validated.title,
                  task_description=validated.task_description,
                  claimed_outcome=validated.claimed_outcome,
                  claim_type=validated.claim_type,
                  criteria=[c.model_dump() for c in validated.criteria],
                  artifacts=validated.artifacts.model_dump(),
                  confirmed=validated.confirmed)
    if prepared.get("claim_created_at") is not None:
        claim.created_at = prepared["claim_created_at"]
    if prepared.get("claim_updated_at") is not None:
        claim.updated_at = prepared["claim_updated_at"]
    session.add(claim)
    session.flush()
    for vdata in prepared["verifications"]:
        session.add(Verification(claim_id=claim.id, agent_id=agent.id,
                                 **vdata))
    session.flush()
    return agent, claim, created, warnings


@router.post("/claims/import", status_code=201)
def import_claim(payload: ClaimImport, session: Session = Depends(get_session)):
    prepared = _validate_bundle(payload)  # before any DB write
    with import_lock:
        agent, claim, agent_created, warnings = _insert_bundle(
            session, prepared)
        session.commit()
        session.refresh(claim)
    result = claim_to_dict(session, claim)
    result["agent_created"] = agent_created
    result["imported_verifications"] = len(prepared["verifications"])
    result["warnings"] = warnings
    return result
