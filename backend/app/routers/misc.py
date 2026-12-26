"""Health, root, benchmark, samples, settings, export/import, clear-all.

Export format ``ave-export/2``: ``{format, exported_at, agents[],
bundles[], benchmark_runs[], counts, chunk}`` -- every agent
(including claim-less ones), every claim bundle with verification
history, and benchmark history. Export is streamed in batches and
chunked so each chunk is re-importable: at most 5000 bundles, at
most 20000 verifications, and roughly at most 60MiB of JSON per
chunk (import cap is 64MiB); ``chunk.next_offset`` points at the
next chunk (agents/benchmark history ride in the first chunk only).
Import accepts v2 and the old v1 (``{bundles: [...]}``), validates
everything before writing anything, and is atomic.
"""
from __future__ import annotations

import json
import math
import os
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import ValidationError
from sqlalchemy import delete, func, select, text
from sqlalchemy.orm import Session

from .. import __version__, network_adapter
from ..benchmark import fixtures, run_benchmark
from ..deps import get_session, get_session_factory
from ..models import Agent, BenchmarkRun, Claim, Verification
from ..samples import seed_samples
from ..sandbox import docker_available
from ..schemas import (MAX_IMPORT_AGENTS, MAX_IMPORT_BENCHMARK_RUNS,
                       MAX_IMPORT_BUNDLES,
                       MAX_IMPORT_TOTAL_VERIFICATIONS, ClaimImport,
                       _check_finite)
from ..services import verify_budget_seconds
from ..utils import iso, utcnow
from ..verifiers import KINDS

router = APIRouter(tags=["meta"])

BENCHMARK_RUNS_KEPT = 50        # prune history to the last 50 runs
EXPORT_CHUNK_MAX_BYTES = 60 * 1024 * 1024
_EXPORT_BATCH = 100
_MAX_WARNINGS = 100


@router.get("/")
def root():
    return {"name": "Agent Verification Engine", "version": __version__}


@router.get("/health")
def health(request: Request, session: Session = Depends(get_session)):
    # Touch the database: a process that is up but cannot reach its DB
    # is not healthy (Docker healthcheck / depends_on rely on this).
    try:
        session.execute(text("SELECT 1"))
    except Exception:
        return JSONResponse(
            status_code=503,
            content={"status": "error", "detail": "database unreachable"})
    executor = request.app.state.executor
    return {
        "status": "ok",
        "database": "ok",
        "version": __version__,
        "capabilities": {
            "docker": docker_available(),
            "queue": "in_process",
            "queue_workers": executor._max_workers,
            "network": network_adapter.network_available(),
            "verifiers": KINDS,
            "benchmark_fixtures": len(fixtures()),
        },
    }


def _prune_benchmark_runs(session: Session,
                          keep: int = BENCHMARK_RUNS_KEPT) -> int:
    """Delete all but the newest ``keep`` benchmark runs (bulk)."""
    stale_ids = select(BenchmarkRun.id).order_by(
        BenchmarkRun.created_at.desc(), BenchmarkRun.id.desc()
    ).offset(keep)
    result = session.execute(
        delete(BenchmarkRun).where(BenchmarkRun.id.in_(stale_ids)))
    return result.rowcount or 0


@router.post("/benchmark/run")
def benchmark_run(session: Session = Depends(get_session)):
    result = run_benchmark()
    run = BenchmarkRun(
        agreement_percent=result["agreement_percent"],
        total=result["total"],
        matched=result["matched"],
        results=result["results"],
    )
    session.add(run)
    session.flush()
    _prune_benchmark_runs(session)
    session.commit()
    session.refresh(run)
    return {"id": run.id, **result}


@router.get("/benchmark/results")
def benchmark_results(session: Session = Depends(get_session)):
    run = session.scalars(
        select(BenchmarkRun)
        .order_by(BenchmarkRun.created_at.desc(), BenchmarkRun.id.desc())
        .limit(1)
    ).first()
    if run is None:
        return {
            "status": "not_run",
            "total": 0,
            "matched": 0,
            "agreement_percent": 0.0,
            "results": [],
            "fixtures_available": len(fixtures()),
        }
    return {
        "status": "completed",
        "id": run.id,
        "total": run.total,
        "matched": run.matched,
        "agreement_percent": run.agreement_percent,
        "results": run.results or [],
        "ran_at": iso(run.created_at),
        "network_module_available": network_adapter.network_available(),
    }


@router.post("/samples/seed")
def samples_seed(session: Session = Depends(get_session)):
    return seed_samples(session)


# Bare "pass" (and pass_phrase/pass-word style keys) count too, but
# only as a whole key segment so benign keys like "compass" or
# "passage" stay visible.
_SENSITIVE_PARAM_RE = re.compile(
    r"(?i)(password|passwd|passphrase|pwd|secret|token|api[_-]?key"
    r"|auth|credential|(^|[_-])pass([_-]|$))")
_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*$")


def redact_database_url(db_url: str) -> str:
    """Mask every credential in a database URL: userinfo (user and
    password) and sensitive query parameters (``?password=...``).
    Scheme/host/port/path and benign parameters stay visible for
    diagnosis. Anything unparsable is fully redacted."""
    try:
        parts = urlsplit(db_url)
    except ValueError:
        return "***REDACTED***"
    # A database URL without "scheme://" is malformed; echoing any
    # part of it (scheme field included) could leak a bare secret
    # pasted into DATABASE_URL, so redact the whole thing.
    if not parts.scheme or "://" not in db_url \
            or not _SCHEME_RE.match(parts.scheme):
        return "***REDACTED***"
    netloc = parts.netloc
    if "@" in netloc:
        host_part = netloc.rsplit("@", 1)[1]
        netloc = f"***@{host_part}"
    query_pairs = []
    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        if _SENSITIVE_PARAM_RE.search(key):
            value = "***REDACTED***"
        query_pairs.append((key, value))
    # Fragments have no business in a DB URL; drop rather than echo.
    return urlunsplit((parts.scheme, netloc, parts.path,
                       urlencode(query_pairs), ""))


def _database_scheme(db_url: str) -> str:
    """Scheme of a well-formed ``scheme://`` URL, else "unknown".

    Splitting on the first colon leaked the whole value as the
    "scheme" when DATABASE_URL had no colon at all (e.g. a bare
    secret), so only a validated scheme followed by "://" is
    reported."""
    scheme, sep, _ = db_url.partition("://")
    if sep and _SCHEME_RE.match(scheme):
        return scheme
    return "unknown"


@router.get("/settings")
def settings(request: Request):
    """Masked runtime status for the dashboard settings card."""
    from ..main import MAX_BODY_BYTES, MAX_IMPORT_BODY_BYTES
    db_url = os.environ.get("DATABASE_URL") or "sqlite:///./ave.db"
    scheme = _database_scheme(db_url)
    return {
        "version": __version__,
        "database": {"scheme": scheme, "url": redact_database_url(db_url)},
        "api_key_set": bool(os.environ.get("AVE_API_KEY")),
        "allowed_hosts": [h.strip() for h in
                          os.environ.get("AVE_ALLOWED_HOSTS", "").split(",")
                          if h.strip()],
        "workers": request.app.state.executor._max_workers,
        "docker_available": docker_available(),
        "docker_image": os.environ.get("AVE_DOCKER_IMAGE", "python:3.12-slim"),
        "network_module": network_adapter.network_available(),
        "verifiers": KINDS,
        "benchmark_fixtures": len(fixtures()),
        "limits": {
            "max_body_bytes": MAX_BODY_BYTES,
            "max_import_body_bytes": MAX_IMPORT_BODY_BYTES,
            "max_import_bundles": MAX_IMPORT_BUNDLES,
            "max_import_agents": MAX_IMPORT_AGENTS,
            "max_import_benchmark_runs": MAX_IMPORT_BENCHMARK_RUNS,
            "max_import_total_verifications":
                MAX_IMPORT_TOTAL_VERIFICATIONS,
            "export_chunk_max_bytes": EXPORT_CHUNK_MAX_BYTES,
            "benchmark_runs_kept": BENCHMARK_RUNS_KEPT,
            "verify_budget_seconds": verify_budget_seconds(),
        },
    }


# ---------------------------------------------------------------------------
# Export (streaming, batched, chunked) / import (v1 + v2, atomic)
# ---------------------------------------------------------------------------

def _benchmark_export_dict(run: BenchmarkRun) -> dict:
    return {"agreement_percent": run.agreement_percent,
            "total": run.total, "matched": run.matched,
            "results": run.results or [],
            "created_at": iso(run.created_at)}


@router.get("/export")
def export_all(request: Request,
               offset: int = Query(default=0, ge=0, le=10_000_000),
               limit: int = Query(default=MAX_IMPORT_BUNDLES, ge=1,
                                  le=MAX_IMPORT_BUNDLES)):
    """Stream one export chunk (see module docstring). Agents and
    benchmark history are included in the first chunk (offset=0)
    only, so importing every chunk does not duplicate them."""
    from .claims import agent_export_dict, bundle_dict
    session_factory = get_session_factory(request)

    def generate():
        session = session_factory()
        try:
            counts = {
                "agents": session.scalar(
                    select(func.count(Agent.id))) or 0,
                "bundles": session.scalar(
                    select(func.count(Claim.id))) or 0,
                "benchmark_runs": session.scalar(
                    select(func.count(BenchmarkRun.id))) or 0,
            }
            size = 0

            def emit(text_value: str) -> str:
                nonlocal size
                size += len(text_value.encode("utf-8"))
                return text_value

            yield emit('{"format": "ave-export/2", "exported_at": '
                       + json.dumps(iso(utcnow())) + ', "agents": [')
            agent_data_by_id: dict[str, dict] = {}
            first = True
            agent_offset = 0
            while True:
                agents = session.scalars(
                    select(Agent)
                    .order_by(Agent.created_at, Agent.id)
                    .limit(_EXPORT_BATCH).offset(agent_offset)).all()
                if not agents:
                    break
                agent_offset += len(agents)
                for agent in agents:
                    data = agent_export_dict(agent)
                    agent_data_by_id[agent.id] = data
                    if offset == 0:
                        yield emit(("" if first else ", ")
                                   + json.dumps(data))
                        first = False
                session.expunge_all()
            yield emit('], "benchmark_runs": [')
            benchmark_included = 0
            if offset == 0:
                # Newest MAX_IMPORT_BENCHMARK_RUNS, chronological.
                runs = session.scalars(
                    select(BenchmarkRun)
                    .order_by(BenchmarkRun.created_at.desc(),
                              BenchmarkRun.id.desc())
                    .limit(MAX_IMPORT_BENCHMARK_RUNS)).all()
                first = True
                for run in reversed(list(runs)):
                    yield emit(("" if first else ", ")
                               + json.dumps(_benchmark_export_dict(run)))
                    first = False
                    benchmark_included += 1
                session.expunge_all()
            yield emit('], "bundles": [')
            included = 0
            verifications_included = 0
            oversized_single = False
            first = True
            claim_offset = offset
            while included < limit:
                batch_size = min(_EXPORT_BATCH, limit - included)
                claims = session.scalars(
                    select(Claim)
                    .order_by(Claim.created_at, Claim.id)
                    .limit(batch_size).offset(claim_offset)).all()
                if not claims:
                    break
                claim_ids = [c.id for c in claims]
                verifications_by_claim: dict[str, list] = {
                    cid: [] for cid in claim_ids}
                for v in session.scalars(
                        select(Verification)
                        .where(Verification.claim_id.in_(claim_ids))
                        .order_by(Verification.created_at,
                                  Verification.id)).all():
                    verifications_by_claim[v.claim_id].append(v)
                stop = False
                for claim in claims:
                    verifications = verifications_by_claim[claim.id]
                    bundle = bundle_dict(
                        agent_data_by_id.get(claim.agent_id) or {
                            "name": "Imported agent", "model": None,
                            "provider": None, "description": None,
                            "created_at": None, "updated_at": None},
                        claim, verifications)
                    encoded = json.dumps(bundle)
                    encoded_len = len(encoded.encode("utf-8")) + 2
                    # Chunk bounds: bundle count (limit), total
                    # verifications, and approximate byte size -- a
                    # chunk that respects all three is importable.
                    if included > 0 and (
                            size + encoded_len > EXPORT_CHUNK_MAX_BYTES
                            or verifications_included + len(verifications)
                            > MAX_IMPORT_TOTAL_VERIFICATIONS):
                        stop = True
                        break
                    if included == 0 and \
                            size + encoded_len > EXPORT_CHUNK_MAX_BYTES:
                        oversized_single = True
                    yield emit(("" if first else ", ") + encoded)
                    first = False
                    included += 1
                    verifications_included += len(verifications)
                    claim_offset += 1
                session.expunge_all()
                if stop:
                    break
            next_offset = offset + included
            chunk = {
                "offset": offset,
                "limit": limit,
                "bundles_included": included,
                "verifications_included": verifications_included,
                "agents_included": counts["agents"] if offset == 0 else 0,
                "benchmark_runs_included": benchmark_included,
                "benchmark_runs_truncated":
                    offset == 0
                    and counts["benchmark_runs"] > benchmark_included,
                "oversized_single_bundle": oversized_single,
                "next_offset": (next_offset
                                if next_offset < counts["bundles"]
                                else None),
            }
            yield ('], "counts": ' + json.dumps(counts)
                   + ', "chunk": ' + json.dumps(chunk) + '}')
        finally:
            session.close()

    return StreamingResponse(
        generate(), media_type="application/json",
        headers={"Content-Disposition":
                 'attachment; filename="agent-verification-engine-export.json"'})


def _validate_benchmark_run(raw, index: int) -> dict:
    from .claims import _bad, _check_str, _parse_timestamp, \
        _validate_blast_radius
    label = f"benchmark_runs[{index}]"
    if not isinstance(raw, dict):
        _bad(f"{label} must be an object")
    unknown = set(raw) - {"agreement_percent", "total", "matched",
                          "results", "created_at", "ran_at", "id"}
    if unknown:
        _bad(f"{label} has unknown fields: {sorted(unknown)}")
    agreement = raw.get("agreement_percent", 0.0)
    if isinstance(agreement, bool) \
            or not isinstance(agreement, (int, float)) \
            or not math.isfinite(agreement) \
            or not (0.0 <= agreement <= 100.0):
        _bad(f"{label}.agreement_percent must be a finite number "
             "in [0, 100]")
    total = raw.get("total", 0)
    matched = raw.get("matched", 0)
    for key, value in (("total", total), ("matched", matched)):
        if isinstance(value, bool) or not isinstance(value, int) \
                or not (0 <= value <= 100000):
            _bad(f"{label}.{key} must be an integer in [0, 100000]")
    if matched > total:
        _bad(f"{label}.matched exceeds total")
    results = raw.get("results", [])
    if not isinstance(results, list) or len(results) > 1000:
        _bad(f"{label}.results must be a list of at most 1000 objects")
    for j, entry in enumerate(results):
        elabel = f"{label}.results[{j}]"
        if not isinstance(entry, dict):
            _bad(f"{elabel} must be an object")
        try:
            _check_finite(entry)
        except ValueError as exc:
            _bad(f"{elabel}: {exc}")
        if len(json.dumps(entry, default=str).encode()) > 1024 * 1024:
            _bad(f"{elabel} exceeds 1MiB cap")
        for key in ("id", "name", "expected_verdict", "actual_verdict",
                    "reason"):
            if key in entry and entry[key] is not None:
                _check_str(entry[key], f"{elabel}.{key}", 5000)
        checks = entry.get("checks")
        if checks is not None:
            if not isinstance(checks, list) or len(checks) > 200 \
                    or not all(isinstance(c, dict) for c in checks):
                _bad(f"{elabel}.checks must be a list of at most "
                     "200 objects")
            for c in checks:
                if "evidence" in c and c["evidence"] is not None:
                    _check_str(c["evidence"], f"{elabel}.checks.evidence",
                               8000)
        if entry.get("blast_radius") is not None:
            _validate_blast_radius(entry["blast_radius"],
                                   f"{elabel}.blast_radius")
    created = _parse_timestamp(
        raw.get("created_at", raw.get("ran_at")), f"{label}.created_at")
    return {"agreement_percent": float(agreement), "total": total,
            "matched": matched, "results": results,
            "created_at": created}


@router.post("/import", status_code=201)
def import_all(payload: dict, session: Session = Depends(get_session)):
    """Atomic bulk import (ave-export/1 and /2): agents, bundles and
    benchmark runs are all validated before anything is inserted;
    one bad entry imports nothing (422 names its index)."""
    from .claims import (_insert_agent, _insert_bundle, _validate_agent_data,
                         _validate_bundle, import_lock)
    if not isinstance(payload, dict):
        raise HTTPException(status_code=422, detail="expected an object")
    unknown = set(payload) - {"format", "exported_at", "agents",
                              "bundles", "benchmark_runs", "counts",
                              "chunk"}
    if unknown:
        raise HTTPException(
            status_code=422,
            detail=f"unknown top-level fields: {sorted(unknown)}")
    fmt = payload.get("format")
    if fmt is not None and fmt not in ("ave-export/1", "ave-export/2"):
        raise HTTPException(status_code=422,
                            detail=f"unsupported export format {fmt!r}")
    bundles = payload.get("bundles", [])
    agents_raw = payload.get("agents", [])
    benchmark_raw = payload.get("benchmark_runs", [])
    for key, value, cap in (
            ("bundles", bundles, MAX_IMPORT_BUNDLES),
            ("agents", agents_raw, MAX_IMPORT_AGENTS),
            ("benchmark_runs", benchmark_raw, MAX_IMPORT_BENCHMARK_RUNS)):
        if not isinstance(value, list) or len(value) > cap:
            raise HTTPException(
                status_code=422,
                detail=f"expected {{ {key}: [...] }} with at most "
                       f"{cap} entries")
    if not bundles and not agents_raw and not benchmark_raw:
        raise HTTPException(
            status_code=422,
            detail="nothing to import: expected agents, bundles, "
                   "and/or benchmark_runs")
    prepared_agents = []
    for index, raw_agent in enumerate(agents_raw):
        try:
            prepared_agents.append(
                _validate_agent_data(raw_agent, f"agents[{index}]",
                                     require_name=True))
        except HTTPException as exc:
            raise HTTPException(status_code=422,
                                detail=str(exc.detail)) from exc
    prepared = []
    total_verifications = 0
    for index, bundle in enumerate(bundles):
        try:
            parsed = ClaimImport(**bundle) if isinstance(bundle, dict) \
                else None
        except ValidationError as exc:
            raise HTTPException(
                status_code=422,
                detail=f"bundles[{index}]: {exc.errors()[0]['msg']}") from exc
        if parsed is None:
            raise HTTPException(status_code=422,
                                detail=f"bundles[{index}] must be an object")
        try:
            item = _validate_bundle(parsed)
        except HTTPException as exc:
            raise HTTPException(
                status_code=422,
                detail=f"bundles[{index}]: {exc.detail}") from exc
        total_verifications += len(item["verifications"])
        if total_verifications > MAX_IMPORT_TOTAL_VERIFICATIONS:
            raise HTTPException(
                status_code=422,
                detail=f"too many verifications in import "
                       f"(cap {MAX_IMPORT_TOTAL_VERIFICATIONS} total); "
                       "split the export into smaller chunks")
        prepared.append(item)
    prepared_benchmark = [
        _validate_benchmark_run(raw, index)
        for index, raw in enumerate(benchmark_raw)]

    warnings: list[str] = []
    warning_total = 0

    def add_warnings(new_warnings):
        nonlocal warning_total
        for warning in new_warnings:
            warning_total += 1
            if len(warnings) < _MAX_WARNINGS:
                warnings.append(warning)

    results = []
    agents_created = 0
    with import_lock:
        for prepared_agent in prepared_agents:
            _agent, created, agent_warnings = _insert_agent(
                session, prepared_agent)
            agents_created += 1 if created else 0
            add_warnings(agent_warnings)
        for index, item in enumerate(prepared):
            agent, claim, agent_created, bundle_warnings = _insert_bundle(
                session, item)
            add_warnings(bundle_warnings)
            results.append({"index": index, "claim_id": claim.id,
                            "agent_id": agent.id,
                            "agent_created": agent_created,
                            "imported_verifications":
                                len(item["verifications"])})
        for run_data in prepared_benchmark:
            run = BenchmarkRun(
                agreement_percent=run_data["agreement_percent"],
                total=run_data["total"], matched=run_data["matched"],
                results=run_data["results"])
            if run_data["created_at"] is not None:
                run.created_at = run_data["created_at"]
            session.add(run)
        session.commit()
    return {"imported": len(results),
            "claim_ids": [r["claim_id"] for r in results],
            "results": results,
            "agents_imported": len(prepared_agents),
            "agents_created": agents_created,
            "benchmark_runs_imported": len(prepared_benchmark),
            "imported_verifications": total_verifications,
            "warnings": warnings,
            "warnings_truncated": warning_total > len(warnings)}


@router.delete("/data")
def clear_all_data(confirm: str = Query(default=""),
                   session: Session = Depends(get_session)):
    if confirm != "DELETE":
        raise HTTPException(status_code=400,
                            detail="clear-all requires ?confirm=DELETE")
    from ..services import request_cancel
    active_ids = session.scalars(select(Verification.id).where(
        Verification.status.in_(("queued", "running")))).all()
    for verification_id in active_ids:
        request_cancel(verification_id)
    counts = {}
    # Bulk DELETEs in FK-safe order; no row-by-row ORM deletes.
    for model, key in ((Verification, "verifications"), (Claim, "claims"),
                       (Agent, "agents"), (BenchmarkRun, "benchmark_runs")):
        counts[key] = session.scalar(
            select(func.count()).select_from(model)) or 0
        session.execute(delete(model))
    session.commit()
    return {"cleared": True, "deleted": counts}
