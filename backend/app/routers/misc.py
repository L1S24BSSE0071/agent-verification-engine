"""Health, root, benchmark and samples endpoints."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import __version__, network_adapter
from ..benchmark import fixtures, run_benchmark
from ..deps import get_session
from ..models import BenchmarkRun
from ..samples import seed_samples
from ..sandbox import docker_available
from ..utils import iso
from ..verifiers import KINDS

router = APIRouter(tags=["meta"])


@router.get("/")
def root():
    return {"name": "Agent Verification Engine", "version": __version__}


@router.get("/health")
def health(request: Request):
    executor = request.app.state.executor
    return {
        "status": "ok",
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
    session.commit()
    session.refresh(run)
    return {"id": run.id, **result}


@router.get("/benchmark/results")
def benchmark_results(session: Session = Depends(get_session)):
    run = session.scalars(
        select(BenchmarkRun).order_by(BenchmarkRun.created_at.desc()).limit(1)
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
