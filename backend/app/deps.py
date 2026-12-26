"""FastAPI dependencies bound to the app instance (session factory,
thread pool) so tests can build isolated apps with temp databases."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Iterator

from fastapi import Request
from sqlalchemy.orm import Session


def get_session(request: Request) -> Iterator[Session]:
    session = request.app.state.session_factory()
    try:
        yield session
    finally:
        session.close()


def get_executor(request: Request) -> ThreadPoolExecutor:
    return request.app.state.executor


def get_session_factory(request: Request):
    return request.app.state.session_factory
