"""Database setup: SQLite by default (ave.db), DATABASE_URL override."""
from __future__ import annotations

import os

from sqlalchemy import create_engine, event, func, inspect, text
from sqlalchemy.orm import sessionmaker

from .models import Base

DEFAULT_DATABASE_URL = "sqlite:///./ave.db"


def _casefold(value):
    """SQLite scalar function: Unicode casefold (SQLite lower()/LIKE
    only fold ASCII, so searching for "émile" missed "Émile")."""
    return value.casefold() if isinstance(value, str) else value


def like_escape(text_value: str) -> str:
    return (text_value.replace("\\", "\\\\")
            .replace("%", "\\%").replace("_", "\\_"))


def casefold_contains(session, column, term: str):
    """Case-insensitive substring condition that folds non-ASCII too.

    SQLite: registered ave_casefold() on both sides + LIKE (pattern
    metacharacters escaped). PostgreSQL ILIKE already folds Unicode.
    Other dialects fall back to lower() on both sides.
    """
    dialect = ""
    try:
        bind = session.get_bind()
        dialect = bind.dialect.name if bind is not None else ""
    except Exception:
        dialect = ""
    if dialect == "sqlite":
        pattern = f"%{like_escape(term.casefold())}%"
        return func.ave_casefold(column).like(pattern, escape="\\")
    pattern = f"%{like_escape(term)}%"
    if dialect == "postgresql":
        return column.ilike(pattern, escape="\\")
    return func.lower(column).like(
        f"%{like_escape(term.lower())}%", escape="\\")


# Composite indexes matching the hot orderings (latest verification per
# claim, list pages, benchmark history). Declared in models for fresh
# databases; created here for databases that predate them.
_INDEXES = {
    "ix_verifications_claim_created":
        "verifications (claim_id, created_at, id)",
    "ix_verifications_agent_created":
        "verifications (agent_id, created_at, id)",
    "ix_claims_agent_created": "claims (agent_id, created_at, id)",
    "ix_agents_created": "agents (created_at, id)",
    "ix_benchmark_runs_created": "benchmark_runs (created_at, id)",
}


def make_session_factory(database_url: str | None = None):
    url = database_url or os.environ.get("DATABASE_URL") or DEFAULT_DATABASE_URL
    connect_args = {}
    if url.startswith("sqlite"):
        connect_args = {"check_same_thread": False, "timeout": 30}
    engine = create_engine(url, connect_args=connect_args, future=True)
    if url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _sqlite_pragmas(dbapi_conn, _record):  # pragma: no cover - wiring
            dbapi_conn.create_function(
                "ave_casefold", 1, _casefold, deterministic=True)
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA busy_timeout=30000")
            cur.execute("PRAGMA synchronous=NORMAL")
            cur.close()

    Base.metadata.create_all(engine)
    # Lightweight migrations: create_all never adds columns/indexes to
    # existing tables.
    inspector = inspect(engine)
    columns = {c["name"] for c in inspector.get_columns("verifications")}
    if "options" not in columns:
        with engine.begin() as conn:
            conn.execute(text(
                "ALTER TABLE verifications ADD COLUMN options JSON"))
    agent_columns = {c["name"] for c in inspector.get_columns("agents")}
    if "updated_at" not in agent_columns:
        with engine.begin() as conn:
            conn.execute(text(
                "ALTER TABLE agents ADD COLUMN updated_at TIMESTAMP"))
            conn.execute(text(
                "UPDATE agents SET updated_at = created_at "
                "WHERE updated_at IS NULL"))
    with engine.begin() as conn:
        for name, target in _INDEXES.items():
            conn.execute(text(
                f"CREATE INDEX IF NOT EXISTS {name} ON {target}"))
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    return engine, factory
