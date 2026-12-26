"""Shared helpers: ids, timestamps, secret scrubbing, path confinement."""
from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from pathlib import PurePosixPath
from typing import Any

MASK = "***REDACTED***"

_SECRET_PATTERNS: list[re.Pattern[str]] = [
    # key=value / key: value style secrets
    re.compile(
        r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|"
        r"client[_-]?secret|password|passwd|secret|token|authorization)\b"
        r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;}\]]+)"
    ),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-+/=]{8,}"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"),                # OpenAI-style
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),            # GitHub tokens
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),                      # AWS access key id
    re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),         # Slack
    re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}\b"),               # Google API key
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    # credentials embedded in URLs: scheme://user:pass@host
    re.compile(r"(://[^/\s:@]+:)([^/\s@]+)(@)"),
]


def new_id() -> str:
    return uuid.uuid4().hex


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def scrub_secrets(text: str) -> str:
    """Mask anything that looks like a credential in evidence/output."""
    if not text:
        return text
    out = text
    for pat in _SECRET_PATTERNS:
        if pat.groups == 3 and "://" in pat.pattern:
            out = pat.sub(r"\1" + MASK + r"\3", out)
        elif pat.groups == 3:
            out = pat.sub(r"\1\2" + MASK, out)
        elif "Bearer" in pat.pattern:
            out = pat.sub("Bearer " + MASK, out)
        else:
            out = pat.sub(MASK, out)
    return out


def scrub_obj(value: Any) -> Any:
    """Recursively scrub secrets from strings inside dicts/lists."""
    if isinstance(value, str):
        return scrub_secrets(value)
    if isinstance(value, dict):
        return {k: scrub_obj(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub_obj(v) for v in value]
    return value


def truncate(text: str, cap: int = 65536) -> tuple[str, bool]:
    if len(text) <= cap:
        return text, False
    return text[:cap] + f"\n... [truncated at {cap} chars]", True


class UnsafePathError(ValueError):
    pass


def validate_relative_path(path: str) -> str:
    """Return a normalised POSIX relative path or raise UnsafePathError.

    Rejects absolute paths, drive letters, ``..`` escapes, NUL bytes and
    empty paths. This is the confinement rule for every artifact file,
    diff target and criterion path.
    """
    if not isinstance(path, str) or not path.strip():
        raise UnsafePathError("path must be a non-empty string")
    if "\x00" in path:
        raise UnsafePathError(f"path contains NUL byte: {path!r}")
    p = path.strip().replace("\\", "/")
    if p.startswith("/") or p.startswith("~"):
        raise UnsafePathError(f"absolute paths are not allowed: {path!r}")
    if re.match(r"^[A-Za-z]:", p):
        raise UnsafePathError(f"absolute paths are not allowed: {path!r}")
    parts: list[str] = []
    for part in PurePosixPath(p).parts:
        if part in ("", "."):
            continue
        if part == "..":
            raise UnsafePathError(f"path escapes the workspace: {path!r}")
        parts.append(part)
    if not parts:
        raise UnsafePathError(f"path must name a file: {path!r}")
    return "/".join(parts)


def path_matches_allowed(path: str, allowed: list[str]) -> bool:
    """True if ``path`` equals an allowed entry or lives under an allowed
    directory prefix. Entries may end with ``/`` or ``/*`` / ``/**``."""
    norm = path.replace("\\", "/").lstrip("./")
    for entry in allowed or []:
        e = str(entry).replace("\\", "/").strip().lstrip("./")
        if not e:
            continue
        if e.endswith("/**"):
            e = e[:-3]
        elif e.endswith("/*"):
            e = e[:-2]
        e = e.rstrip("/")
        if not e or e == ".":
            return True
        if norm == e or norm.startswith(e + "/"):
            return True
        # simple glob support, e.g. "src/*.py" or "*.md"
        if "*" in e:
            import fnmatch

            if fnmatch.fnmatch(norm, e) or fnmatch.fnmatch(norm, e.replace("**", "*")):
                return True
    return False
