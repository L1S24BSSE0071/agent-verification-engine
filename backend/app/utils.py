"""Shared helpers: ids, timestamps, secret scrubbing, path confinement."""
from __future__ import annotations

import fnmatch
import hashlib
import json
import math
import re
import uuid
from datetime import datetime, timezone
from itertools import islice
from pathlib import PurePosixPath
from typing import Any

MASK = "***REDACTED***"

# Hard bounds for evidence/details amplification: a check's JSON should
# stay well under 64 KiB no matter how large the submitted values are.
MAX_SCRUB_CHARS = 65536
MAX_DETAILS_JSON_BYTES = 49152
MAX_ALLOWED_PATHS = 200
MAX_GLOB_PATTERN_CHARS = 256
MAX_GLOB_STARS = 8
MAX_GLOB_PATH_CHARS = 1024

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
    re.compile(r"(?i)\b(Basic|Digest)\s+[A-Za-z0-9._\-+/=]{8,}"),
    re.compile(r"(?i)\b(cookie|set-cookie)(\s*[:=]\s*)([^\s;]+)"),
    re.compile(r"(?i)\b([A-Za-z0-9_]{0,40}(?:secret|password|passwd|api[_-]?key|token)[A-Za-z0-9_]{0,40})(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;}\]]+)"),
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
    """Mask anything that looks like a credential in evidence/output.

    Input is bounded to ``MAX_SCRUB_CHARS`` before any regex runs, so a
    multi-megabyte value cannot make scrubbing itself the bottleneck
    (callers that need a longer text truncate/summarize first)."""
    if not text:
        return text
    if len(text) > MAX_SCRUB_CHARS:
        text = text[:MAX_SCRUB_CHARS] + "\n... [truncated before scrubbing]"
    out = text
    for pat in _SECRET_PATTERNS:
        if pat.groups == 3 and "://" in pat.pattern:
            out = pat.sub(r"\1" + MASK + r"\3", out)
        elif pat.groups == 3:
            out = pat.sub(r"\1\2" + MASK, out)
        elif "Bearer" in pat.pattern:
            out = pat.sub("Bearer " + MASK, out)
        elif pat.groups == 1:
            out = pat.sub(r"\1 " + MASK, out)
        else:
            out = pat.sub(MASK, out)
    return out


def _short_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16]


def summarize_value(value: Any, *, max_str: int = 256, max_items: int = 20,
                    max_keys: int = 20, _depth: int = 0) -> Any:
    """Return ``value`` unchanged when small; otherwise a compact summary
    ``{truncated, type, length, sha256?, preview/items/entries}``.

    Used for embedding user-supplied values (state before/after, HTTP
    actual/expected) in details/evidence without amplifying them.
    Only the first ``max_items``/``max_keys`` entries are ever walked,
    so summarizing a huge container is O(preview), not O(container).
    Previews are *not* scrubbed here; scrubbing happens afterwards on
    the bounded result (see :func:`bound_details`)."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        if value.bit_length() <= 100:
            return value
        return {"truncated": True, "type": "int",
                "preview": str(value)[:64] if value.bit_length() < 10000
                else f"<{value.bit_length()}-bit integer>"}
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, str):
        if len(value) <= max_str:
            return value
        return {"truncated": True, "type": "str", "length": len(value),
                "sha256": _short_hash(value), "preview": value[:120]}
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if len(raw) <= max_str:
            return raw.decode("utf-8", "replace")
        return {"truncated": True, "type": "bytes", "length": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest()[:16],
                "preview": raw[:120].decode("utf-8", "replace")}
    if _depth >= 6:
        return {"truncated": True, "type": type(value).__name__,
                "preview": str(value)[:120]}
    if isinstance(value, (list, tuple)):
        items = [summarize_value(v, max_str=max_str, max_items=max_items,
                                 max_keys=max_keys, _depth=_depth + 1)
                 for v in value[:max_items]]
        if len(value) <= max_items:
            return items
        return {"truncated": True, "type": "list", "length": len(value),
                "items": items}
    if isinstance(value, dict):
        entries = {}
        for key in islice(value, max_keys):
            entries[str(key)[:128]] = summarize_value(
                value[key], max_str=max_str, max_items=max_items,
                max_keys=max_keys, _depth=_depth + 1)
        if len(value) <= max_keys:
            return entries
        return {"truncated": True, "type": "dict", "length": len(value),
                "entries": entries}
    return str(value)[:max_str]


# Keys that must survive truncation of a details dict: verdict logic and
# the inconclusive mapping read them.
_PRIORITY_KEYS = ("inconclusive", "contradiction", "invalid_input",
                  "timed_out", "budget_exceeded")


def _bound_value(value: Any, max_str: int, max_items: int, max_keys: int,
                 depth: int) -> Any:
    """Type-preserving bound: lists/dicts stay lists/dicts (capped),
    oversized strings become summary dicts."""
    if isinstance(value, str):
        return value if len(value) <= max_str else summarize_value(
            value, max_str=max_str)
    if value is None or isinstance(value, (bool, int)):
        return summarize_value(value) if isinstance(value, int) else value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if depth >= 8:
        return summarize_value(value, max_str=min(max_str, 128))
    if isinstance(value, (list, tuple)):
        return [_bound_value(v, max_str, max_items, max_keys, depth + 1)
                for v in value[:max_items]]
    if isinstance(value, dict):
        keys = list(islice(value, max_keys + len(_PRIORITY_KEYS) + 1))
        if len(value) > max_keys:
            priority = [k for k in _PRIORITY_KEYS if k in value]
            rest = [k for k in keys if k not in _PRIORITY_KEYS]
            keys = (priority + rest)[:max_keys]
            bounded = {str(k)[:128]: _bound_value(
                value[k], max_str, max_items, max_keys, depth + 1)
                for k in keys}
            bounded["__truncated_keys__"] = len(value) - len(keys)
            return bounded
        return {str(k)[:128]: _bound_value(
            value[k], max_str, max_items, max_keys, depth + 1)
            for k in keys}
    return summarize_value(value, max_str=max_str)


def scrub_obj(value: Any, _depth: int = 0) -> Any:
    """Recursively scrub secrets from strings inside dicts/lists.

    Bounded: oversized strings are summarized before scrubbing and
    containers/depth are capped, so this cannot amplify or hang on
    hostile details. Small values pass through unchanged."""
    if isinstance(value, str):
        if len(value) > 4096:
            value = summarize_value(value, max_str=512)
            return scrub_obj(value, _depth + 1)
        return scrub_secrets(value)
    if _depth >= 12:
        return summarize_value(value, max_str=128)
    if isinstance(value, dict):
        return {str(k)[:256]: scrub_obj(v, _depth + 1)
                for k, v in islice(value.items(), 200)}
    if isinstance(value, (list, tuple)):
        return [scrub_obj(v, _depth + 1) for v in value[:200]]
    return value


def bound_details(details: Any,
                  budget: int = MAX_DETAILS_JSON_BYTES) -> dict[str, Any]:
    """Bound + scrub a check ``details`` dict so its JSON is <= ``budget``
    bytes (best effort at the tightest level). Truncation happens
    *before* scrubbing, so scrub regexes only ever see bounded text."""
    if not isinstance(details, dict):
        details = {"value": summarize_value(details)}
    for max_str, max_items, max_keys in (
            (512, 50, 50), (256, 25, 30), (128, 12, 20), (64, 6, 12)):
        bounded = scrub_obj(_bound_value(details, max_str, max_items,
                                         max_keys, 0))
        try:
            size = len(json.dumps(bounded, default=str).encode("utf-8"))
        except (TypeError, ValueError):
            size = budget + 1
        if size <= budget:
            return bounded
    return bounded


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


class AllowedPaths:
    """Precompiled allowed-path matcher for diff-scope checks.

    Exact entries and directory prefixes are set lookups (a path's
    ancestors are checked, not every allowed entry), so matching is
    not a touched x allowed cross-product. Only glob entries
    (``src/*.py``, ``*.md``) fall back to fnmatch, with pattern/path
    length and star-count caps plus a total glob-attempt budget:
    exceeding the budget sets ``budget_exceeded`` and matches nothing
    further (fail closed; callers report inconclusive). Entries beyond
    ``MAX_ALLOWED_PATHS`` set ``too_many`` and are ignored.
    """

    def __init__(self, allowed: Any, glob_budget: int = 20000):
        self.exact: set[str] = set()
        self.prefixes: set[str] = set()
        self.globs: list[str] = []
        self.match_all = False
        self.too_many = False
        self.invalid_globs = 0
        self.glob_budget = glob_budget
        self.glob_attempts = 0
        self.budget_exceeded = False
        entries = allowed if isinstance(allowed, (list, tuple)) else []
        if len(entries) > MAX_ALLOWED_PATHS:
            self.too_many = True
            entries = entries[:MAX_ALLOWED_PATHS]
        for entry in entries:
            if not isinstance(entry, str) or len(entry) > 1024:
                self.invalid_globs += 1
                continue
            e = entry.replace("\\", "/").strip()
            while e.startswith("./"):
                e = e[2:]
            if not e:
                continue
            is_dir_glob = e.endswith("/**") or e.endswith("/*")
            if e.endswith("/**"):
                e = e[:-3]
            elif e.endswith("/*"):
                e = e[:-2]
            e = e.rstrip("/")
            if not e or e == ".":
                self.match_all = True
                continue
            if "*" in e or "?" in e or "[" in e:
                if is_dir_glob and "*" not in e and "?" not in e \
                        and "[" not in e:
                    self.prefixes.add(e)
                elif len(e) > MAX_GLOB_PATTERN_CHARS \
                        or e.count("*") > MAX_GLOB_STARS:
                    self.invalid_globs += 1  # too complex: never matches
                else:
                    self.globs.append(e)
            else:
                self.exact.add(e)
                self.prefixes.add(e)

    def matches(self, path: str) -> bool:
        if self.match_all:
            return True
        norm = str(path).replace("\\", "/")
        while norm.startswith("./"):
            norm = norm[2:]
        if norm in self.exact:
            return True
        # Directory-prefix: any ancestor of the path in the prefix set.
        parts = norm.split("/")
        for i in range(1, len(parts)):
            if "/".join(parts[:i]) in self.prefixes:
                return True
        if not self.globs or len(norm) > MAX_GLOB_PATH_CHARS:
            return False
        for pattern in self.globs:
            self.glob_attempts += 1
            if self.glob_attempts > self.glob_budget:
                self.budget_exceeded = True
                return False
            if fnmatch.fnmatch(norm, pattern) or \
                    fnmatch.fnmatch(norm, pattern.replace("**", "*")):
                return True
        return False


def path_matches_allowed(path: str, allowed: list[str]) -> bool:
    """True if ``path`` equals an allowed entry or lives under an allowed
    directory prefix. Entries may end with ``/`` or ``/*`` / ``/**``.
    For many paths, compile once with :class:`AllowedPaths`."""
    return AllowedPaths(allowed).matches(path)
