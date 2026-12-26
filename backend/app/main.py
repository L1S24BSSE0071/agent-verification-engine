"""FastAPI application factory.

Run: ``uvicorn app.main:app --host 0.0.0.0 --port 8000`` from backend/.
Database: SQLite ``ave.db`` by default, ``DATABASE_URL`` overrides.
Verification runs in an in-process thread pool (``AVE_WORKERS``, default 4).

Request guard (pure ASGI middleware, outermost):
  * Host allowlist (DNS-rebinding defence): localhost / *.localhost /
    loopback IPs (incl. [::1] and IPv4-mapped [::ffff:127.0.0.1]) /
    testserver, plus AVE_ALLOWED_HOSTS. Missing/empty/malformed Host
    is rejected, not waved through.
  * Optional AVE_API_KEY (constant-time byte compare; non-ASCII keys
    cannot 500) for everything except GET / and /health. Genuine CORS
    preflights (OPTIONS + Origin + Access-Control-Request-Method)
    are exempt from the key/CSRF checks -- browsers never attach the
    API key to a preflight, so guarding it would break every
    cross-origin call when a key is set; the CORS middleware inside
    decides whether the origin/method are acceptable. A plain
    OPTIONS without those headers is still guarded.
  * CSRF: mutations need X-Requested-With or a valid API key.
  * Streaming body cap: bodies are read chunk by chunk and aborted
    as soon as they exceed the cap (4MiB generally, 64MiB for the
    import endpoints) instead of being buffered whole first.
  * Security headers on every response (guard rejections included):
    X-Content-Type-Options: nosniff, plus
    Content-Security-Policy: default-src 'none'; sandbox on
    download/report/export responses (attachment disposition or a
    report/export path) so a downloaded file opened in a browser
    cannot run script in this origin. /docs keeps its own CSP-free
    response (Swagger UI needs scripts).
"""
from __future__ import annotations

import hmac
import ipaddress
import os
import re
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from . import __version__
from .db import make_session_factory
from .routers import agents, claims, misc, verifications
from .services import recover_interrupted

# Hard cap on request bodies (artifact caps total 2MB + overhead).
MAX_BODY_BYTES = 4 * 1024 * 1024
# Import endpoints accept whole-database exports: 64MiB, still
# streaming-enforced. Count caps live in app.schemas (5000 bundles).
MAX_IMPORT_BODY_BYTES = 64 * 1024 * 1024
_IMPORT_PATHS = {"/import", "/claims/import"}

# Responses that hand the caller a file (or file-shaped JSON) get a
# sandboxing CSP; see module docstring. Attachment disposition is
# also honoured at response time, so a future download route is
# covered even if it is not listed here.
_DOWNLOAD_PATH_RE = re.compile(
    r"^(/export|/claims/[^/]+/export"
    r"|/agents/[^/]+/report(\.md)?"
    r"|/verifications/[^/]+/report\.md)$")
_DOWNLOAD_CSP = "default-src 'none'; sandbox"


def _content_length_exceeds(length: str, cap: int) -> bool:
    """True when a Content-Length header value exceeds ``cap``.

    Length-check before int(): a header with more digits than
    Python's int-string conversion limit (4300 by default) makes
    int() raise ValueError, which used to turn this guard into a
    500. Leading zeros are stripped first so a padded small value
    is still judged by its numeric value."""
    if not length or not length.isascii() or not length.isdigit():
        return False
    digits = length.lstrip("0") or "0"
    if len(digits) > len(str(cap)):
        return True
    return int(digits) > cap


_HOSTNAME_RE = re.compile(
    r"^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?"
    r"(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$")


def _normalize_host(raw: str | None) -> str | None:
    """Normalise a Host header / allowlist entry to a comparable
    hostname or IP string, or None if malformed.

    Handles ports, bracketed IPv6, trailing-dot FQDNs, case, IDNA,
    and IPv4-mapped IPv6 (``[::ffff:127.0.0.1]`` -> ``127.0.0.1``).
    Rejects userinfo, paths, whitespace, unbracketed IPv6, and bad
    ports instead of guessing.
    """
    if raw is None:
        return None
    value = raw.strip()
    if not value or len(value) > 300:
        return None
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7f
           for ch in value):
        return None
    if any(ch in value for ch in "/?#@\\"):
        return None
    if not value.startswith("[") and value.count(":") > 1:
        return None  # unbracketed IPv6 is not a valid Host header
    try:
        parts = urlsplit(f"//{value}")
        hostname = parts.hostname
        _port = parts.port  # raises on a malformed/out-of-range port
    except ValueError:
        return None
    if not hostname or parts.username or parts.password \
            or parts.path or parts.query or parts.fragment:
        return None
    host = hostname.rstrip(".").lower()
    if not host:
        return None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        return str(ip)
    if value.startswith("["):
        return None  # bracketed form is only valid for IP literals
    try:
        host = host.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return None
    if len(host) > 253 or not _HOSTNAME_RE.match(host):
        return None
    return host


def _host_allowed(raw_host: str | None) -> bool:
    host = _normalize_host(raw_host)
    if host is None:
        return False
    allowed = {"localhost", "testserver"}
    for entry in os.environ.get("AVE_ALLOWED_HOSTS", "").split(","):
        normalized = _normalize_host(entry)
        if normalized:
            allowed.add(normalized)
    if host in allowed or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    # Any loopback literal (127.0.0.0/8, ::1, mapped forms already
    # normalised) is the local machine, not a rebinding target.
    return ip.is_loopback


def _api_key_matches(supplied: str, configured: str) -> bool:
    """Constant-time compare on bytes. Header values arrive decoded
    as latin-1 (raw bytes preserved); the configured key is text, so
    compare the supplied raw bytes against its UTF-8 encoding. A
    non-ASCII supplied/configured key must never raise (the old
    str compare_digest raised TypeError -> 500)."""
    if not configured:
        return False
    try:
        supplied_bytes = supplied.encode("latin-1")
    except UnicodeEncodeError:
        supplied_bytes = supplied.encode("utf-8", "replace")
    return hmac.compare_digest(supplied_bytes,
                               configured.encode("utf-8"))


class GuardMiddleware:
    """Host/API-key/CSRF guard + streaming body cap (see module
    docstring). Pure ASGI so chunked bodies are aborted mid-stream
    and streaming responses (export) are not buffered."""

    def __init__(self, app):
        self.app = app

    async def _reject(self, scope, receive, send, status, detail):
        response = JSONResponse(status_code=status,
                                content={"detail": detail})
        await response(scope, receive, send)

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        headers = {}
        for name, value in scope.get("headers", []):
            headers.setdefault(name.decode("latin-1").lower(),
                               value.decode("latin-1"))
        method = scope.get("method", "GET")
        path = scope.get("path", "")

        async def send_with_headers(message):
            if message.get("type") == "http.response.start":
                resp_headers = list(message.get("headers", []))
                names = {name.lower() for name, _ in resp_headers}
                if b"x-content-type-options" not in names:
                    resp_headers.append(
                        (b"x-content-type-options", b"nosniff"))
                is_download = bool(_DOWNLOAD_PATH_RE.match(path)) or any(
                    name.lower() == b"content-disposition"
                    and b"attachment" in value.lower()
                    for name, value in resp_headers)
                if is_download and \
                        b"content-security-policy" not in names:
                    resp_headers.append(
                        (b"content-security-policy",
                         _DOWNLOAD_CSP.encode("ascii")))
                message = {**message, "headers": resp_headers}
            await send(message)

        if not _host_allowed(headers.get("host")):
            await self._reject(scope, receive, send_with_headers, 403,
                               "host not allowed")
            return
        # Genuine CORS preflight: exempt from key/CSRF (see module
        # docstring). Host check above still applies, and a plain
        # OPTIONS without Origin/Access-Control-Request-Method is
        # guarded like any other request.
        is_preflight = (
            method == "OPTIONS"
            and bool(headers.get("origin"))
            and bool(headers.get("access-control-request-method")))
        api_key = os.environ.get("AVE_API_KEY") or ""
        key_ok = _api_key_matches(headers.get("x-api-key", ""), api_key)
        if api_key and path not in ("/", "/health") and not key_ok \
                and not is_preflight:
            await self._reject(scope, receive, send_with_headers, 401,
                               "invalid or missing API key")
            return
        if method not in ("GET", "HEAD", "OPTIONS") and not is_preflight:
            if not headers.get("x-requested-with") and not key_ok:
                await self._reject(
                    scope, receive, send_with_headers, 403,
                    "mutations require X-Requested-With header")
                return
        cap = MAX_IMPORT_BODY_BYTES if (
            method == "POST" and path in _IMPORT_PATHS) else MAX_BODY_BYTES
        length = headers.get("content-length", "")
        if _content_length_exceeds(length, cap):
            await self._reject(scope, receive, send_with_headers, 413,
                               f"request body exceeds {cap} bytes")
            return
        # Stream the body in, aborting the moment the cap is exceeded
        # (chunked bodies have no Content-Length to pre-check). The
        # buffered body (<= cap) is then replayed to the app.
        chunks: list[bytes] = []
        total = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                continue
            chunk = message.get("body", b"")
            total += len(chunk)
            if total > cap:
                await self._reject(scope, receive, send_with_headers, 413,
                                   f"request body exceeds {cap} bytes")
                return
            if chunk:
                chunks.append(chunk)
            if not message.get("more_body"):
                break
        body = b"".join(chunks)
        replayed = False

        async def replay_receive():
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": body,
                        "more_body": False}
            return await receive()

        await self.app(scope, replay_receive, send_with_headers)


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
    recover_interrupted(session_factory)
    app.state.engine = engine
    app.state.session_factory = session_factory
    if workers is None:
        try:
            workers = int(os.environ.get("AVE_WORKERS", "4"))
        except ValueError:
            workers = 4
    app.state.executor = ThreadPoolExecutor(
        max_workers=max(1, min(workers, 32)),
        thread_name_prefix="ave-verify",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origin_regex=r"https?://(localhost|127\.0\.0\.1)(:\d+)?",
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    # Added last => outermost: guard runs before CORS/routing.
    app.add_middleware(GuardMiddleware)

    @app.exception_handler(RequestValidationError)
    async def validation_handler(request: Request, exc: RequestValidationError):
        # exc.errors() may echo NaN/Infinity inputs, which JSON cannot
        # serialise; strip input values so rejection is a clean 422.
        errors = [{k: v for k, v in e.items() if k not in ("input", "ctx")}
                  for e in exc.errors()]
        return JSONResponse(status_code=422, content={"detail": errors})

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
