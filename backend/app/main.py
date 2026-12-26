"""FastAPI application factory.

Run: ``uvicorn app.main:app --host 0.0.0.0 --port 8000`` from backend/.
Database: SQLite ``ave.db`` by default, ``DATABASE_URL`` overrides.
Verification runs in an in-process thread pool (``AVE_WORKERS``, default 4).
"""
from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from . import __version__
from .db import make_session_factory
from .routers import agents, claims, misc, verifications

# Hard cap on request bodies (artifact caps total 2MB + overhead).
MAX_BODY_BYTES = 4 * 1024 * 1024


def create_app(database_url: str | None = None,
               workers: int | None = None) -> FastAPI:
    app = FastAPI(
        title="Agent Verification Engine",
        version=__version__,
        description=(
            "Deterministic verification of AI-agent claims: tests, files, "
            "HTTP, state and network policy checks decide the verdict, "
            "never the agent's own assertion."),
    )
    engine, session_factory = make_session_factory(database_url)
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.executor = ThreadPoolExecutor(
        max_workers=workers or int(os.environ.get("AVE_WORKERS", "4")),
        thread_name_prefix="ave-verify",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origin_regex=r"https?://(localhost|127\.0\.0\.1)(:\d+)?",
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def cap_body_size(request: Request, call_next):
        length = request.headers.get("content-length")
        if length and length.isdigit() and int(length) > MAX_BODY_BYTES:
            return JSONResponse(
                status_code=413,
                content={"detail": f"request body exceeds {MAX_BODY_BYTES} bytes"})
        return await call_next(request)

    app.include_router(misc.router)
    app.include_router(agents.router)
    app.include_router(claims.router)
    app.include_router(verifications.router)
    return app


_app: FastAPI | None = None


def __getattr__(name: str):  # lazy module-level app for uvicorn app.main:app
    global _app
    if name == "app":
        if _app is None:
            _app = create_app()
        return _app
    raise AttributeError(name)
