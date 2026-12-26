"""Deterministic criterion verifiers.

Every verifier returns a check dict:
  {criterion_id, kind, description, passed, required, contradiction,
   evidence, details}
``details.inconclusive=True`` means the check could not run (missing
network module, SSRF-blocked target, no test command, unknown kind) --
see ``app.verdict`` for how that affects the verdict.

Supported kinds: tests_pass, file_exists, file_contains, file_hash,
diff_scope, function_exists, http_status, http_json_path, state_diff,
network_policy, network_reachability, command_exit.
"""
from __future__ import annotations

import ast
import hashlib
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Iterator
from urllib.parse import urlparse

import httpx

from . import network_adapter
from .patch_apply import PatchError, diff_paths
from .sandbox import Workspace, materialize_workspace, run_command
from .utils import (
    AllowedPaths,
    UnsafePathError,
    bound_details,
    scrub_secrets,
    summarize_value,
    validate_relative_path,
)

# Amplification caps: a single check's JSON stays <64 KiB (evidence is
# capped at 8000 chars, details by bound_details) regardless of input.
MAX_STATE_ASSERTIONS = 100
MAX_ALLOWED_PATHS = 200
MAX_DEFINED_LISTED = 50
MAX_LISTED = 50

KINDS = [
    "tests_pass", "file_exists", "file_contains", "file_hash", "diff_scope",
    "function_exists", "http_status", "http_json_path", "state_diff",
    "network_policy", "network_reachability", "command_exit",
]


@dataclass
class VerifyOptions:
    use_docker: bool = False
    allow_private_targets: bool = False
    repeat: int = 1
    # Set by the runner when cancellation is requested; checked between
    # criteria and passed into command execution so a running command
    # is killed promptly instead of running to its timeout.
    cancel_event: Any = None


class VerificationCancelled(Exception):
    """Raised by run_checks when cancellation is requested mid-run."""


@dataclass
class CheckContext:
    artifacts: dict[str, Any]
    options: VerifyOptions
    _workspace_cm: Any = None
    _workspace: Workspace | None = None
    blast_radius: dict[str, Any] | None = None
    network_details: list[dict[str, Any]] = field(default_factory=list)

    def workspace(self) -> Workspace:
        if self._workspace is None:
            self._workspace_cm = materialize_workspace(
                self.artifacts.get("files") or {}, self.artifacts.get("diff")
            )
            self._workspace = self._workspace_cm.__enter__()
        return self._workspace

    @contextmanager
    def fresh_workspace(self) -> Iterator[Workspace]:
        """Isolated workspace for command execution (tests may write files)."""
        with materialize_workspace(
            self.artifacts.get("files") or {}, self.artifacts.get("diff")
        ) as ws:
            yield ws

    def close(self) -> None:
        if self._workspace_cm is not None:
            self._workspace_cm.__exit__(None, None, None)
            self._workspace_cm = None
            self._workspace = None


def _short(value: Any, cap: int = 300) -> str:
    """Bounded repr for evidence: large values become a summary
    (type/length/hash/preview), never their full text."""
    text = repr(summarize_value(value))
    return text if len(text) <= cap else text[:cap] + "..."


def _listed(items: list, cap: int = 10) -> str:
    shown = [_short(item, 120) for item in items[:cap]]
    if len(items) > cap:
        shown.append(f"+{len(items) - cap} more")
    return ", ".join(shown)


def _check(criterion: dict[str, Any], passed: bool, evidence: str,
           details: dict[str, Any] | None = None) -> dict[str, Any]:
    config = criterion.get("config") or {}
    if not isinstance(config, dict):
        config = {}
    criterion_id = criterion.get("id")
    return {
        "criterion_id": criterion_id if not isinstance(criterion_id, str)
        else criterion_id[:200],
        "kind": str(criterion.get("kind"))[:64]
        if criterion.get("kind") is not None else None,
        "description": str(criterion.get("description")
                           or criterion.get("kind") or "")[:500],
        "passed": bool(passed),
        # Strict booleans, fail closed: only a real False makes a check
        # optional (the string "false" must not silently do either).
        "required": criterion.get("required", True) is not False,
        "contradiction": criterion.get("contradiction") is True
        or config.get("contradiction") is True,
        # Truncate before scrubbing so scrub regexes see bounded input.
        "evidence": scrub_secrets(str(evidence)[:16000])[:8000],
        "details": bound_details(details or {}),
    }


def _inconclusive(criterion: dict[str, Any], evidence: str,
                  details: dict[str, Any] | None = None) -> dict[str, Any]:
    d = dict(details or {})
    d["inconclusive"] = True
    return _check(criterion, False, evidence, d)


def _cfg(criterion: dict[str, Any], *keys: str, default: Any = None) -> Any:
    config = criterion.get("config") or {}
    for key in keys:
        if config.get(key) is not None:
            return config[key]
    return default


def _strict_int(value: Any) -> int | None:
    """int value or None: bools and floats (even 1.0) are rejected."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and re.fullmatch(r"-?\d+", value.strip()):
        return int(value)
    return None


def _timeout_cfg(criterion, default: float, cap: float) -> float | None:
    raw = _cfg(criterion, "timeout_seconds", "timeout", default=default)
    if isinstance(raw, bool) or not isinstance(raw, (int, float, str)):
        return None
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return None
    if value != value or value in (float("inf"), float("-inf")) or value <= 0:
        return None
    # Fractional timeouts honoured; documented floor is 0.1s.
    return max(0.1, min(value, cap))


def _strict_eq(a: Any, b: Any, _depth: int = 0) -> bool:
    """Type-strict equality: True != 1 (bool only equals bool), while
    int/float still compare numerically; containers recurse."""
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if _depth > 200:
        return False
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(
            _strict_eq(a[k], b[k], _depth + 1) for k in a)
    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)):
        return len(a) == len(b) and all(
            _strict_eq(x, y, _depth + 1) for x, y in zip(a, b))
    if type(a) is not type(b) and not (
            isinstance(a, (int, float)) and isinstance(b, (int, float))):
        return False
    return a == b


# --------------------------------------------------------------------------
# File / code verifiers
# --------------------------------------------------------------------------

def _safe_path(criterion: dict[str, Any]) -> str:
    raw = _cfg(criterion, "path", "file", "filename")
    if not raw:
        raise UnsafePathError("criterion config has no path")
    return validate_relative_path(str(raw))


def verify_file_exists(criterion, ctx: CheckContext):
    try:
        path = _safe_path(criterion)
    except UnsafePathError as exc:
        return _check(criterion, False, f"invalid path: {exc}")
    ws = ctx.workspace()
    exists = ws.exists(path)
    return _check(
        criterion, exists,
        f"{path} {'exists' if exists else 'does not exist'} in the submitted artifacts"
        + (f" (diff applied: {ws.diff_applied})" if ctx.artifacts.get("diff") else ""),
        {"path": path, "diff_applied": ws.diff_applied, "diff_error": ws.diff_error},
    )


_REGEX_CHILD = (
    "import json,re,sys\n"
    "data=json.load(sys.stdin)\n"
    "found=re.search(data['pattern'],data['content'],re.MULTILINE) is not None\n"
    "sys.stdout.write('1' if found else '0')\n"
)


def _regex_search(pattern: str, content: str, timeout: float = 2.0):
    """Search in a subprocess so catastrophic backtracking can be
    killed (a thread cannot be: it holds the GIL). Returns
    True/False, or None on timeout/error."""
    # Scrubbed env (no inherited secrets/PYTHON*), isolated interpreter
    # (-I: no user site, no cwd on sys.path), safe cwd.
    env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
           "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
           "PYTHONDONTWRITEBYTECODE": "1"}
    try:
        proc = subprocess.Popen(
            [sys.executable, "-I", "-c", _REGEX_CHILD],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True,
            env=env, cwd=tempfile.gettempdir())
    except OSError:
        return None
    try:
        out, _ = proc.communicate(
            input=json.dumps({"pattern": pattern, "content": content}),
            timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        return None
    if proc.returncode != 0:
        return None
    return out.strip() == "1"


def verify_file_contains(criterion, ctx: CheckContext):
    try:
        path = _safe_path(criterion)
    except UnsafePathError as exc:
        return _check(criterion, False, f"invalid path: {exc}")
    needle = _cfg(criterion, "contains", "text", "needle", "substring", "pattern")
    if needle is None:
        return _inconclusive(criterion, "file_contains criterion has no 'contains' text")
    if not isinstance(needle, (str, int, float)) or isinstance(needle, bool):
        return _inconclusive(criterion, "file_contains 'contains' must be text")
    if str(needle) == "":
        return _inconclusive(
            criterion, "file_contains needle is empty; an empty needle "
                       "matches every file and proves nothing")
    content = ctx.workspace().read(path)
    if content is None:
        return _check(criterion, False, f"{path} does not exist, so it cannot contain the expected text",
                      {"path": path})
    if _cfg(criterion, "regex", default=False) is True:
        if len(str(needle)) > 1000:
            return _inconclusive(criterion, "regex pattern exceeds 1000 chars")
        try:
            re.compile(str(needle), re.MULTILINE)
        except re.error as exc:
            return _inconclusive(criterion, f"invalid regex: {exc}")
        truncated = len(content) > 200000
        found = _regex_search(str(needle), content[:200000])
        if found is None:
            return _inconclusive(
                criterion, "regex search timed out (possible catastrophic "
                           "backtracking); search process killed")
        if not found and truncated:
            return _inconclusive(
                criterion,
                f"regex not found in first 200000 chars of {path} but the "
                "file is larger; result would be based on truncated input",
                {"path": path, "truncated": True})
        how = "regex"
    else:
        found = str(needle) in content
        how = "text"
    return _check(
        criterion, found,
        f"{path} {'contains' if found else 'does not contain'} expected {how}: {str(needle)[:200]!r}",
        {"path": path, "needle": str(needle)[:500]},
    )


def verify_file_hash(criterion, ctx: CheckContext):
    try:
        path = _safe_path(criterion)
    except UnsafePathError as exc:
        return _check(criterion, False, f"invalid path: {exc}")
    expected = _cfg(criterion, "sha256", "hash", "expected_hash", "digest")
    if not expected:
        return _inconclusive(criterion, "file_hash criterion has no expected hash")
    algo = str(_cfg(criterion, "algorithm", default="sha256")).lower()
    if algo not in ("sha256", "sha1", "md5", "sha512"):
        return _inconclusive(
            criterion, f"unsupported hash algorithm: {algo[:50]!r}")
    raw = ctx.workspace().read_bytes(path)
    if raw is None:
        return _check(criterion, False, f"{path} does not exist", {"path": path})
    # Hash the exact bytes (CRLF preserved), not a re-encoded string.
    actual = hashlib.new(algo, raw).hexdigest()
    expected_text = str(expected)
    passed = actual.lower() == expected_text.strip().lower()
    return _check(
        criterion, passed,
        f"{path} {algo}={actual} {'matches' if passed else 'does not match'} "
        f"expected {_short(expected_text, 200)}",
        {"path": path, "algorithm": algo, "actual": actual,
         "expected": expected_text[:256],
         "expected_length": len(expected_text)},
    )


def _strip_comments_and_strings(content: str) -> str:
    """Blank out // and /* */ comments and '...'/"..."/`...` literals,
    preserving newlines (so ^-anchored patterns still line up)."""
    if not any(c in content for c in ("'", '"', "`", "/")):
        return content  # fast path: nothing to strip
    out: list[str] = []
    i, n = 0, len(content)
    while i < n:
        two = content[i:i + 2]
        if two == "//":
            while i < n and content[i] != "\n":
                out.append(" "); i += 1
        elif two == "/*":
            end = content.find("*/", i + 2)
            end = n if end == -1 else end + 2
            out.extend("\n" if c == "\n" else " " for c in content[i:end])
            i = end
        elif content[i] in ("'", '"', "`"):
            quote = content[i]
            out.append(" "); i += 1
            while i < n and content[i] != quote:
                if content[i] == "\\" and quote != "`":
                    out.append("  "); i += 2; continue
                out.append("\n" if content[i] == "\n" else " "); i += 1
            if i < n:
                out.append(" "); i += 1
        else:
            out.append(content[i]); i += 1
    return "".join(out)


def verify_function_exists(criterion, ctx: CheckContext):
    try:
        path = _safe_path(criterion)
    except UnsafePathError as exc:
        return _check(criterion, False, f"invalid path: {exc}")
    name = _cfg(criterion, "function", "name", "function_name", "symbol")
    if not name:
        return _inconclusive(criterion, "function_exists criterion has no function name")
    name = str(name)
    content = ctx.workspace().read(path)
    if content is None:
        return _check(criterion, False, f"{path} does not exist", {"path": path})
    if path.endswith(".py"):
        try:
            tree = ast.parse(content)
        except SyntaxError as exc:
            return _check(criterion, False, f"{path} is not valid Python: {exc}",
                          {"path": path})
        found: list[str] = []
        stack: list[tuple[ast.AST, str]] = [(tree, "")]
        while stack:
            node, prefix = stack.pop()
            children = list(ast.iter_child_nodes(node))
            for child in reversed(children):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    found.append(prefix + child.name)
                    stack.append((child, prefix + child.name + "."))
                elif isinstance(child, ast.ClassDef):
                    stack.append((child, prefix + child.name + "."))
                else:
                    stack.append((child, prefix))
        passed = name in found or any(f.endswith("." + name) for f in found)
        return _check(
            criterion, passed,
            f"function {name[:200]!r} {'found' if passed else 'not found'} "
            f"in {path} (defined: {_listed(found, 20) or 'none'}; "
            f"{len(found)} total)",
            {"path": path, "function": name[:200],
             "defined": found[:MAX_DEFINED_LISTED],
             "defined_count": len(found)},
        )
    # Other languages: linear token scan over common declaration
    # forms, after stripping comments and string literals so a
    # commented-out or quoted "function foo()" does not count.
    # (The old ^\\s*(modifiers|\\s)*Type name\\( regex was quadratic
    # on whitespace-heavy files: 512 KiB of spaces never finished.)
    truncated = len(content) > 4_000_000
    content = _strip_comments_and_strings(content[:4_000_000])
    bare = name.split(".")[-1]
    passed = _scan_function_definition(content, bare)
    if not passed and truncated:
        return _inconclusive(
            criterion,
            f"function {name[:200]!r} not found in first 4000000 chars "
            f"of {path} but the file is larger; result would be based "
            "on truncated input",
            {"path": path, "function": name[:200], "truncated": True})
    return _check(
        criterion, passed,
        f"function {name[:200]!r} {'found' if passed else 'not found'} "
        f"in {path} (token scan)",
        {"path": path, "function": name[:200]},
    )


_TOKEN_RE = re.compile(
    r"[A-Za-z_$][\w$]*|==|=>|:=|\.\.\.|\S")
_IDENT_RE = re.compile(r"[A-Za-z_$][\w$]*\Z")
_MODIFIERS = {"public", "private", "protected", "static", "async",
              "final", "virtual", "override", "abstract", "extern",
              "internal", "sealed", "unsafe", "partial", "inline",
              "constexpr", "friend", "explicit", "suspend", "operator"}


def _scan_function_definition(content: str, bare: str) -> bool:
    """Linear scan for a definition of ``bare`` in non-Python code.

    Recognises: ``def name``, ``function name(``, ``func name(``,
    ``func (recv) name(``, ``const|let|var name = [async] function|(``,
    ``name [:|=] [async] function|(``, and C/Java-style
    ``[modifiers] Type name(`` at the start of a line. One pass over
    tokens with bounded look-around; no backtracking regex."""
    if not _IDENT_RE.match(bare):
        return bare in content  # exotic name: literal presence only
    tokens = [(m.group(), m.start()) for m in _TOKEN_RE.finditer(content)]
    words = [t for t, _ in tokens]

    def at(i: int) -> str | None:
        return words[i] if 0 <= i < len(words) else None

    def is_ident(i: int) -> bool:
        word = at(i)
        return word is not None and bool(_IDENT_RE.match(word))

    def line_start(i: int) -> bool:
        """Only whitespace before token i on its line."""
        pos = tokens[i][1]
        nl = content.rfind("\n", 0, pos)
        return content[nl + 1:pos].strip() == ""

    for i, word in enumerate(words):
        if word != bare:
            continue
        prev, nxt = at(i - 1), at(i + 1)
        if prev == "def":
            return True
        if prev in ("function", "func") and nxt == "(":
            return True
        if prev == ")" and nxt == "(":
            # func (receiver) name( -- bounded search for the '('.
            depth = 0
            for j in range(i - 1, max(-1, i - 24), -1):
                if words[j] == ")":
                    depth += 1
                elif words[j] == "(":
                    depth -= 1
                    if depth == 0:
                        if at(j - 1) == "func":
                            return True
                        break
        if nxt in ("=", ":"):
            after = i + 2
            if at(after) == "async":
                after += 1
            if at(after) in ("function", "("):
                return True
        if prev in ("const", "let", "var") and nxt == "=":
            return True
        if nxt == "(" and (is_ident(i - 1) or prev in ("]", ">")):
            # [modifiers] Type name( at line start. Walk back over a
            # bounded run of modifier/type tokens.
            j = i - 1
            steps = 0
            while j >= 0 and steps < 16:
                if line_start(j):
                    return True
                if words[j] in _MODIFIERS or words[j] in (
                        "<", ">", "[", "]", ",", ".") or is_ident(j):
                    j -= 1
                    steps += 1
                    continue
                break
    return False


def verify_diff_scope(criterion, ctx: CheckContext):
    config = criterion.get("config") or {}
    diff = config.get("diff") if config.get("diff") is not None \
        else ctx.artifacts.get("diff")
    allowed = _cfg(criterion, "allowed_paths", "allowed")
    assumption = None
    if not allowed:
        allowed = ctx.artifacts.get("allowed_paths")
        if allowed:
            assumption = ("allowed_paths taken from artifacts "
                          "(agent-supplied), not from criterion config")
    if not allowed or not isinstance(allowed, (list, tuple)):
        return _inconclusive(criterion, "diff_scope criterion has no allowed_paths list")
    if len(allowed) > MAX_ALLOWED_PATHS:
        return _inconclusive(
            criterion,
            f"allowed_paths has {len(allowed)} entries; cap is "
            f"{MAX_ALLOWED_PATHS}, scope cannot be verified as stated",
            {"allowed_count": len(allowed)})
    matcher = AllowedPaths(list(allowed))
    if matcher.invalid_globs:
        return _inconclusive(
            criterion,
            f"{matcher.invalid_globs} allowed_paths glob(s) are too "
            "complex (length/star caps); scope cannot be verified",
            {"allowed_count": len(allowed)})
    allowed_listed = [str(a)[:256] for a in list(allowed)[:MAX_LISTED]]
    if diff is not None and not isinstance(diff, str):
        return _inconclusive(
            criterion, f"diff must be a string, got {type(diff).__name__}")
    if not (diff or "").strip():
        if config.get("allow_empty") is True:
            return _check(criterion, True,
                          "no diff submitted and criterion allows an empty diff",
                          {"allowed_paths": allowed_listed,
                           "allowed_count": len(allowed), "touched": []})
        return _inconclusive(
            criterion, "no diff submitted; diff scope cannot be verified "
                       "(set config.allow_empty=true if an empty diff is "
                       "the expected outcome)",
            {"allowed_paths": allowed_listed,
             "allowed_count": len(allowed), "touched": []})
    try:
        touched = diff_paths(diff)
    except PatchError as exc:
        return _check(criterion, False, f"diff could not be parsed: {exc}",
                      {"allowed_paths": allowed_listed,
                       "allowed_count": len(allowed)})
    violations = [p for p in touched if not matcher.matches(p)]
    if matcher.budget_exceeded:
        return _inconclusive(
            criterion,
            "diff-scope glob matching exceeded its work budget; "
            "scope cannot be verified",
            {"allowed_count": len(allowed), "touched_count": len(touched)})
    passed = not violations
    details = {"allowed_paths": allowed_listed,
               "allowed_count": len(allowed),
               "touched": touched[:MAX_LISTED],
               "touched_count": len(touched),
               "violations": violations[:MAX_LISTED],
               "violations_count": len(violations)}
    if assumption:
        details["assumption"] = assumption
    return _check(
        criterion, passed,
        f"diff touches {_listed(touched)} ({len(touched)} path(s)); "
        + ("all within allowed paths" if passed
           else f"out of scope: {_listed(violations)}")
        + (f" [{assumption}]" if assumption else ""),
        details,
    )


# --------------------------------------------------------------------------
# Command verifiers (tests_pass / command_exit)
# --------------------------------------------------------------------------

def _run_claim_command(criterion, ctx: CheckContext, command: str):
    timeout = _timeout_cfg(criterion, default=60, cap=300)
    if timeout is None:
        return "bad-timeout", None
    with ctx.fresh_workspace() as ws:
        if ws.diff_error:
            return None, ws
        result = run_command(command, ws.root, timeout=timeout,
                             use_docker=ctx.options.use_docker,
                             cancel_event=ctx.options.cancel_event)
        return result, ws


def verify_tests_pass(criterion, ctx: CheckContext):
    command = _cfg(criterion, "test_command", "command")
    assumption = None
    if not command:
        command = ctx.artifacts.get("test_command")
        if command:
            assumption = ("test command taken from artifacts "
                          "(agent-supplied), not from criterion config")
    if not command or not isinstance(command, str):
        return _inconclusive(
            criterion,
            "no test_command supplied (criterion config or artifacts.test_command)",
        )
    result, ws = _run_claim_command(criterion, ctx, command)
    if result == "bad-timeout":
        return _inconclusive(criterion, "invalid timeout_seconds in criterion config")
    if result is None:
        return _check(criterion, False,
                      f"diff could not be applied, tests not run: {ws.diff_error}",
                      {"diff_error": ws.diff_error, "command": str(command)[:2000]})
    if result.note and result.note.startswith("INFRA:"):
        return _inconclusive(criterion, result.note,
                             {"command": str(command)[:2000], "mode": result.mode})
    if result.cancelled:
        raise VerificationCancelled()
    passed = result.exit_code == 0 and not result.timed_out
    evidence = (
        f"test command {_short(command, 500)} exited {result.exit_code}"
        + (" (timed out)" if result.timed_out else "")
        + f" [{result.mode}]"
        + (f"; {result.note}" if result.note else "")
        + "\n--- output ---\n" + (result.combined_output or "(no output)")[-4000:]
    )
    return _check(criterion, passed, evidence, {
        "command": str(command)[:2000], "exit_code": result.exit_code,
        "timed_out": result.timed_out, "mode": result.mode, "note": result.note,
        "truncated": result.truncated, "diff_applied": ws.diff_applied,
        "assumption": assumption,
        "stdout_tail": result.stdout[-2000:], "stderr_tail": result.stderr[-2000:],
    })


def verify_command_exit(criterion, ctx: CheckContext):
    command = _cfg(criterion, "command")
    assumption = None
    if not command:
        command = ctx.artifacts.get("command")
        if command:
            assumption = ("command taken from artifacts (agent-supplied), "
                          "not from criterion config")
    if not command or not isinstance(command, str):
        return _inconclusive(criterion, "command_exit criterion has no command")
    expected = _strict_int(_cfg(
        criterion, "expected_exit_code", "expected_exit", "exit_code",
        default=0))
    if expected is None:
        return _inconclusive(
            criterion, "expected_exit_code must be an integer "
                       "(floats/booleans are not accepted)")
    result, ws = _run_claim_command(criterion, ctx, command)
    if result == "bad-timeout":
        return _inconclusive(criterion, "invalid timeout_seconds in criterion config")
    if result is None:
        return _check(criterion, False,
                      f"diff could not be applied, command not run: {ws.diff_error}",
                      {"diff_error": ws.diff_error, "command": str(command)[:2000]})
    if result.note and result.note.startswith("INFRA:"):
        return _inconclusive(criterion, result.note,
                             {"command": str(command)[:2000], "mode": result.mode})
    if result.cancelled:
        raise VerificationCancelled()
    passed = result.exit_code == expected and not result.timed_out
    stdout_contains = _cfg(criterion, "stdout_contains", "output_contains")
    if stdout_contains is not None and str(stdout_contains) == "":
        return _inconclusive(criterion, "stdout_contains is empty and proves nothing")
    if passed and stdout_contains:
        passed = str(stdout_contains) in result.combined_output
    evidence = (
        f"command {_short(command, 500)} exited {result.exit_code} (expected {expected})"
        + (" (timed out)" if result.timed_out else "")
        + f" [{result.mode}]"
        + (f"; {result.note}" if result.note else "")
        + "\n--- output ---\n" + (result.combined_output or "(no output)")[-4000:]
    )
    return _check(criterion, passed, evidence, {
        "command": str(command)[:2000], "exit_code": result.exit_code,
        "expected_exit_code": expected, "timed_out": result.timed_out,
        "mode": result.mode, "note": result.note, "truncated": result.truncated,
        "assumption": assumption,
        "stdout_tail": result.stdout[-2000:], "stderr_tail": result.stderr[-2000:],
    })


# --------------------------------------------------------------------------
# HTTP verifiers with SSRF guard
# --------------------------------------------------------------------------

def _resolve_url(criterion, ctx: CheckContext) -> str | None:
    url = _cfg(criterion, "url")
    if url:
        return str(url)
    path = _cfg(criterion, "path", "endpoint")
    base = _cfg(criterion, "base_url") or ctx.artifacts.get("base_url")
    if base and path:
        return str(base).rstrip("/") + "/" + str(path).lstrip("/")
    if base:
        return str(base)
    return None


def ssrf_block_reason(url: str) -> str | None:
    """Return a block reason if the URL targets a non-public address."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return f"unsupported URL scheme: {parsed.scheme or '(none)'}"
    if parsed.username or parsed.password:
        return "URLs with embedded credentials are not allowed"
    host = parsed.hostname
    if not host:
        return "URL has no host"
    # Shorthand numeric IP forms (127.1, 2130706433, 0x7f000001, 0177.0.0.1)
    # are parsed by resolvers but not by ipaddress; normalise via inet_aton.
    import struct as _struct
    try:
        packed = socket.inet_aton(host)
        candidate = ipaddress.ip_address(_struct.unpack(">I", packed)[0])
        if str(candidate) != host:
            if (candidate.is_private or candidate.is_loopback
                    or candidate.is_link_local or candidate.is_multicast
                    or candidate.is_reserved or candidate.is_unspecified):
                return f"host {host} is shorthand for non-public {candidate}"
    except (OSError, ValueError):
        pass
    if host.lower() in ("localhost",) or host.lower().endswith(".local"):
        return f"host {host} is loopback/local"
    ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    try:
        ips.append(ipaddress.ip_address(host))
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        except (socket.gaierror, UnicodeError) as exc:
            return f"DNS resolution failed for {host}: {exc}"
        for info in infos:
            try:
                ips.append(ipaddress.ip_address(info[4][0]))
            except ValueError:
                continue
        if not ips:
            return f"DNS resolution returned no addresses for {host}"
    for ip in ips:
        if not ip.is_global:
            return f"host {host} resolves to non-public address {ip}"
    return None


def _http_request(criterion, ctx: CheckContext):
    """Returns (response, url, error_check). Exactly one of response/error."""
    url = _resolve_url(criterion, ctx)
    if not url:
        return None, None, _inconclusive(
            criterion, "no URL supplied (config.url or base_url + path)")
    if len(url) > 4096:
        return None, url[:200], _inconclusive(
            criterion, "URL exceeds 4096 chars")
    if not ctx.options.allow_private_targets:
        reason = ssrf_block_reason(url)
        if reason:
            return None, url, _inconclusive(
                criterion,
                f"SSRF guard blocked request to {url}: {reason}. "
                "Re-run with allow_private_targets=true to check private targets.",
                {"url": url, "ssrf_blocked": True, "reason": reason},
            )
    method = str(_cfg(criterion, "method", default="GET")).upper()
    if method not in ("GET", "HEAD", "POST", "PUT", "PATCH"):
        return None, url, _inconclusive(
            criterion, f"HTTP method {method} is not allowed for verification")
    headers = _cfg(criterion, "headers", default={}) or {}
    if not isinstance(headers, dict):
        return None, url, _inconclusive(criterion, "headers must be an object")
    clean_headers: dict[str, str] = {}
    for key, value in headers.items():
        if not isinstance(key, str) or not isinstance(value, (str, int, float)) \
                or isinstance(value, bool):
            return None, url, _inconclusive(
                criterion, "header names/values must be text")
        if key.strip().lower() in ("host", "content-length",
                                     "transfer-encoding", "connection"):
            return None, url, _inconclusive(
                criterion, f"header {key!r} may not be overridden "
                           "(it would defeat the SSRF guard / framing)")
        if "\r" in key or "\n" in key or "\r" in str(value) or "\n" in str(value):
            return None, url, _inconclusive(
                criterion, "header contains CR/LF (header injection)")
        clean_headers[key] = str(value)
    body = _cfg(criterion, "body", "json")
    if body is not None and not isinstance(body, (dict, list, str)):
        return None, url, _inconclusive(
            criterion, "body must be a JSON object/array or a string")
    timeout = _timeout_cfg(criterion, default=10, cap=30)
    if timeout is None:
        return None, url, _inconclusive(
            criterion, "invalid timeout_seconds in criterion config")
    # iter_raw below does not decompress; ask for identity encoding.
    if not any(k.lower() == "accept-encoding" for k in clean_headers):
        clean_headers["Accept-Encoding"] = "identity"
    deadline = time.monotonic() + timeout
    try:
        # trust_env=False: never route through env proxies, which would
        # bypass the SSRF guard and make results environment-dependent.
        # Total deadline (not just per-read timeout) so a slow-drip
        # response cannot hold the worker past the timeout.
        with httpx.Client(timeout=httpx.Timeout(timeout, connect=min(timeout, 5.0)),
                          follow_redirects=False, trust_env=False) as client:
            with client.stream(
                    method, url, headers=clean_headers,
                    json=body if isinstance(body, (dict, list)) else None,
                    content=body if isinstance(body, str) else None,
            ) as streamed:
                chunks, total = [], 0
                # iter_raw yields as bytes arrive; iter_bytes would buffer
                # up to chunk_size and defeat the total deadline.
                def _chunks():
                    try:
                        yield from streamed.iter_raw()
                    except httpx.StreamConsumed:
                        yield streamed.content
                for chunk in _chunks():
                    if time.monotonic() > deadline:
                        return None, url, _check(
                            criterion, False,
                            f"request to {url} exceeded total deadline "
                            f"of {timeout:g}s (slow response)",
                            {"url": url, "timed_out": True})
                    if ctx.options.cancel_event is not None and \
                            ctx.options.cancel_event.is_set():
                        raise VerificationCancelled()
                    total += len(chunk)
                    if total > 1024 * 1024:
                        break
                    chunks.append(chunk)
                response = httpx.Response(
                    streamed.status_code, headers=streamed.headers,
                    content=b"".join(chunks), request=streamed.request)
        return response, url, None
    except VerificationCancelled:
        raise
    except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
        return None, url, _check(
            criterion, False, f"request to {url} failed: {type(exc).__name__}: {exc}",
            {"url": url, "error": str(exc)},
        )


def verify_http_status(criterion, ctx: CheckContext):
    response, url, error = _http_request(criterion, ctx)
    if error is not None:
        return error
    expected = _strict_int(_cfg(criterion, "expected_status", "status",
                                 "status_code", default=200))
    if expected is None or not (100 <= expected <= 599):
        return _inconclusive(criterion, "expected_status must be an HTTP status integer")
    passed = response.status_code == expected
    return _check(
        criterion, passed,
        f"{response.request.method} {url} -> {response.status_code} (expected {expected})",
        {"url": url, "status_code": response.status_code,
         "expected_status": expected,
         "body_tail": scrub_secrets((response.text or "")[:4000])[:1000]},
    )


def parse_json_path(expr: str) -> list[str | int]:
    """Parse '$.a.b[0].c', 'a.b.0' or 'a[0]' into key/index segments."""
    expr = str(expr).strip()
    if expr.startswith("$"):
        expr = expr[1:].lstrip(".")
    segments: list[str | int] = []
    for part in re.findall(r"[^.\[\]]+|\[\d+\]|\['[^']*'\]|\[\"[^\"]*\"\]", expr):
        if part.startswith("["):
            inner = part[1:-1].strip("'\"")
            segments.append(int(inner) if inner.isdigit() else inner)
        elif part.isdigit():
            segments.append(int(part))
        else:
            segments.append(part)
    return segments


def json_path_get(data: Any, expr: str) -> tuple[bool, Any]:
    current = data
    for seg in parse_json_path(expr):
        if isinstance(seg, int):
            if isinstance(current, dict) and str(seg) in current:
                current = current[str(seg)]  # $.0 on {"0": ...}
            elif isinstance(current, list) and -len(current) <= seg < len(current):
                current = current[seg]
            else:
                return False, None
        else:
            if isinstance(current, dict) and seg in current:
                current = current[seg]
            elif isinstance(current, list) and seg.isdigit() \
                    and int(seg) < len(current):
                current = current[int(seg)]
            else:
                return False, None
    return True, current


def verify_http_json_path(criterion, ctx: CheckContext):
    expr = _cfg(criterion, "json_path", "path_expr", "jsonpath")
    if expr is None and _cfg(criterion, "path") and _resolve_url(criterion, ctx) != _cfg(criterion, "path"):
        expr = None
    if expr is None:
        # 'path' doubles as JSON path only when a full url/base is present
        cfg = criterion.get("config") or {}
        if cfg.get("url") or cfg.get("base_url") or ctx.artifacts.get("base_url"):
            expr = cfg.get("path")
    if not expr:
        return _inconclusive(criterion, "http_json_path criterion has no json_path")
    if len(str(expr)) > 1000:
        return _inconclusive(criterion, "json_path expression exceeds 1000 chars")
    response, url, error = _http_request(criterion, ctx)
    if error is not None:
        return error
    expected_status = _strict_int(_cfg(
        criterion, "expected_status", "status", "status_code"))
    if expected_status is not None:
        if response.status_code != expected_status:
            return _check(
                criterion, False,
                f"{url} returned status {response.status_code} "
                f"(expected {expected_status}); JSON path not evaluated",
                {"url": url, "status_code": response.status_code,
                 "expected_status": expected_status})
    elif not (200 <= response.status_code < 300):
        return _check(
            criterion, False,
            f"{url} returned status {response.status_code}; a non-2xx "
            "response does not verify the claimed JSON state "
            "(set expected_status to assert a specific status)",
            {"url": url, "status_code": response.status_code})
    try:
        data = response.json()
    except (ValueError, json.JSONDecodeError):
        return _check(criterion, False,
                      f"{url} did not return JSON (status {response.status_code})",
                      {"url": url, "status_code": response.status_code,
                       "body_tail": scrub_secrets((response.text or "")[:4000])[:1000]})
    found, value = json_path_get(data, str(expr))
    has_expected = any(
        k in (criterion.get("config") or {})
        for k in ("expected", "equals", "value")
    )
    expected = _cfg(criterion, "expected", "equals", "value")
    if has_expected:
        passed = found and _strict_eq(value, expected)
        evidence = (
            f"{str(url)[:500]} JSON path {str(expr)[:200]} = {_short(value)} "
            f"({'matches' if passed else 'does not match'} "
            f"expected {_short(expected)})"
            if found else f"{str(url)[:500]} JSON path {str(expr)[:200]} "
                          f"not present (expected {_short(expected)})"
        )
    else:
        passed = found
        evidence = (f"{str(url)[:500]} JSON path {str(expr)[:200]} "
                    f"{'present: ' + _short(value, 200) if found else 'not present'}")
    return _check(criterion, passed, evidence,
                  {"url": str(url)[:2000], "json_path": str(expr)[:500],
                   "found": found,
                   "actual": summarize_value(value) if found else None,
                   "expected": summarize_value(expected)})


# --------------------------------------------------------------------------
# State diff
# --------------------------------------------------------------------------

def verify_state_diff(criterion, ctx: CheckContext):
    config = criterion.get("config") or {}
    before = config.get("state_before", config.get("before",
                        ctx.artifacts.get("state_before")))
    after = config.get("state_after", config.get("after",
                       ctx.artifacts.get("state_after")))
    if before is None or after is None:
        return _inconclusive(
            criterion, "state_diff needs state_before and state_after "
                       "(criterion config or artifacts)")
    assertions = config.get("assertions")
    if assertions is not None and not isinstance(assertions, list):
        return _inconclusive(criterion, "state_diff assertions must be a list")
    if assertions is not None and len(assertions) > MAX_STATE_ASSERTIONS:
        return _inconclusive(
            criterion,
            f"state_diff has {len(assertions)} assertions; cap is "
            f"{MAX_STATE_ASSERTIONS}, not evaluated as stated",
            {"assertions_count": len(assertions)})
    if not assertions:
        if config.get("path"):
            assertions = [{
                "path": config["path"],
                "expected": config.get("expected", config.get("equals")),
                "exists": config.get("exists"),
                "changed": config.get("changed"),
                "unchanged": config.get("unchanged"),
            }]
        else:
            return _inconclusive(criterion, "state_diff criterion has no assertions")
    results: list[dict[str, Any]] = []
    for assertion in assertions:
        if not isinstance(assertion, dict) or not assertion.get("path"):
            results.append({"assertion": summarize_value(assertion),
                            "passed": False,
                            "reason": "assertion has no path"})
            continue
        if len(str(assertion["path"])) > 1000:
            results.append({"path": str(assertion["path"])[:200],
                            "passed": False,
                            "reason": "assertion path exceeds 1000 chars"})
            continue
        path = str(assertion["path"])
        b_found, b_val = json_path_get(before, path)
        a_found, a_val = json_path_get(after, path)
        reasons: list[str] = []
        ok = True
        asserted = [k for k in ("expected", "equals", "exists", "changed",
                                 "unchanged", "before") if k in assertion
                    and assertion[k] is not None]
        if not asserted:
            ok = False
            reasons.append("assertion asserts nothing (no expected/exists/"
                           "changed/unchanged/before); vacuous assertions "
                           "do not pass")
        for flag in ("exists", "changed", "unchanged"):
            if flag in assertion and assertion[flag] is not None \
                    and not isinstance(assertion[flag], bool):
                ok = False
                reasons.append(f"{flag} must be a boolean")
        if "expected" in assertion or "equals" in assertion:
            expected = assertion.get("expected", assertion.get("equals"))
            if not a_found or not _strict_eq(a_val, expected):
                ok = False
                reasons.append(f"after={_short(a_val, 200)} != expected {_short(expected, 200)}")
        if isinstance(assertion.get("exists"), bool):
            if a_found != assertion["exists"]:
                ok = False
                reasons.append(f"exists={a_found}, expected {assertion['exists']}")
        if assertion.get("changed") is True:
            if b_found and a_found and _strict_eq(b_val, a_val):
                ok = False
                reasons.append(f"value unchanged ({_short(a_val, 200)})")
            elif not a_found:
                ok = False
                reasons.append("value missing after change")
        if assertion.get("unchanged") is True:
            if not b_found and not a_found:
                ok = False
                reasons.append("value absent before and after; "
                               "'unchanged' proves nothing")
            elif not (b_found == a_found and _strict_eq(b_val, a_val)):
                ok = False
                reasons.append(f"value changed {_short(b_val, 200)} -> {_short(a_val, 200)}")
        if "before" in assertion and not _strict_eq(b_val, assertion["before"]):
            ok = False
            reasons.append(f"before={_short(b_val, 200)} != {_short(assertion['before'], 200)}")
        results.append({
            "path": path, "passed": ok,
            "before": summarize_value(b_val) if b_found else None,
            "after": summarize_value(a_val) if a_found else None,
            "reasons": reasons,
        })
    passed = all(r["passed"] for r in results) and bool(results)
    summary = "; ".join(
        f"{r.get('path')}: {_short(r.get('before'), 200)} -> "
        f"{_short(r.get('after'), 200)}"
        + ("" if r["passed"] else f" FAILED ({', '.join(r.get('reasons') or [])})")
        for r in results[:20]
    )
    if len(results) > 20:
        summary += f"; +{len(results) - 20} more assertion(s)"
    return _check(criterion, passed, f"state assertions: {summary}",
                  {"assertions": results,
                   "assertions_count": len(results),
                   "assertions_passed": sum(1 for r in results if r["passed"])})


# --------------------------------------------------------------------------
# Network verifiers (delegate to app.network via the defensive adapter)
# --------------------------------------------------------------------------

def _network_inputs(criterion, ctx: CheckContext):
    config = criterion.get("config") or {}
    net = ctx.artifacts.get("network") or {}
    topology = config.get("topology") or net.get("topology")
    change = config.get("change")
    if change is None:
        change = net.get("change")
    if change is None and net.get("cli"):
        change = net["cli"]
    if change is None and config.get("cli"):
        change = config["cli"]
    policies = config.get("policies") or net.get("policies") or []
    return topology, change if change is not None else {}, policies


def _summarize_blast(blast: Any) -> dict[str, Any]:
    if not isinstance(blast, dict):
        return {}
    gained = blast.get("gained") or []
    lost = blast.get("lost") or []
    affected = blast.get("affected_nodes") or []
    return {
        "gained": gained[:MAX_LISTED] if isinstance(gained, list) else [],
        "gained_count": len(gained) if isinstance(gained, list) else 0,
        "lost": lost[:MAX_LISTED] if isinstance(lost, list) else [],
        "lost_count": len(lost) if isinstance(lost, list) else 0,
        "affected_nodes": affected[:MAX_LISTED]
        if isinstance(affected, list) else [],
        "affected_count": len(affected) if isinstance(affected, list) else 0,
        "risk_score": blast.get("risk_score"),
        "summary": str(blast.get("summary") or "")[:500],
    }


def _summarize_network_details(details: Any) -> dict[str, Any]:
    """Cap network details for embedding in a check: after_topology
    becomes counts, warnings/required_pairs are truncated with counts.
    (bound_details is the final backstop.)"""
    if not isinstance(details, dict):
        return {}
    out = dict(details)
    topo = out.get("after_topology")
    if isinstance(topo, dict) and "nodes" in topo:
        out["after_topology"] = {
            "summarized": True,
            "node_count": len(topo.get("nodes") or []),
            "link_count": len(topo.get("links") or []),
            "acl_rule_count": len(topo.get("acl_rules") or []),
            "route_count": len(topo.get("routes") or []),
            "vlan_count": len(topo.get("vlans") or []),
        }
    warnings = out.get("warnings")
    if isinstance(warnings, list):
        out["warnings"] = [str(w)[:300] for w in warnings[:20]]
        out["warnings_count"] = len(warnings)
    required = out.get("required_pairs")
    if isinstance(required, list) and len(required) > MAX_LISTED:
        out["required_pairs"] = required[:MAX_LISTED]
        out["required_pairs_count"] = len(required)
    return out


def _summarize_violations(violations: Any) -> list[dict[str, Any]]:
    if not isinstance(violations, list):
        return []
    return [{
        "policy_id": str(v.get("policy_id"))[:200],
        "description": str(v.get("description") or "")[:500],
        "evidence": str(v.get("evidence") or "")[:1000],
    } if isinstance(v, dict) else {"policy_id": "unknown",
                                    "description": _short(v, 200),
                                    "evidence": ""}
        for v in violations[:MAX_LISTED]]


def _network_check(criterion, ctx: CheckContext, policies_override=None):
    topology, change, policies = _network_inputs(criterion, ctx)
    if policies_override is not None:
        policies = policies_override
    if not topology:
        return _inconclusive(
            criterion,
            "no network topology supplied (artifacts.network.topology)")
    result = network_adapter.verify_network_change(topology, change, policies)
    if result.get("missing"):
        return _inconclusive(
            criterion,
            "network verification unavailable: app.network module is not "
            "installed, so this check could not run",
            {"network_missing": True})
    if result.get("error"):
        return _inconclusive(criterion, str(result["error"])[:2000],
                             {"network_error": str(result["error"])[:2000]})
    if isinstance(result.get("blast_radius"), dict):
        ctx.blast_radius = result["blast_radius"]
    details = result.get("details") if isinstance(
        result.get("details"), dict) else {}
    violations = result.get("violations") or []
    if details.get("invalid_input"):
        warnings = details.get("warnings") or []
        return _inconclusive(
            criterion,
            "network input contains invalid/unknown items, so the result "
            "cannot be trusted: "
            + "; ".join(str(w)[:300] for w in warnings[:5]),
            {"violations": _summarize_violations(violations),
             "violations_count": len(violations)
             if isinstance(violations, list) else 0,
             "blast_radius": _summarize_blast(result.get("blast_radius")),
             "network_details": _summarize_network_details(details)})
    ctx.network_details.append(_summarize_network_details(details))
    passed = bool(result.get("passed")) and not violations
    evidence_lines = [str(result.get("evidence")
                           or "network change evaluated")[:4000]]
    for v in violations[:20] if isinstance(violations, list) else []:
        if isinstance(v, dict):
            evidence_lines.append(
                f"violation [{str(v.get('policy_id'))[:200]}]: "
                f"{str(v.get('description') or '')[:500]}"
                + (f" -- {str(v.get('evidence'))[:1000]}"
                   if v.get("evidence") else ""))
    if isinstance(violations, list) and len(violations) > 20:
        evidence_lines.append(f"+{len(violations) - 20} more violation(s)")
    blast = result.get("blast_radius") or {}
    if isinstance(blast, dict) and blast.get("summary"):
        evidence_lines.append(f"blast radius: {str(blast['summary'])[:500]}")
    return _check(criterion, passed, "\n".join(evidence_lines), {
        "violations": _summarize_violations(violations),
        "violations_count": len(violations)
        if isinstance(violations, list) else 0,
        "blast_radius": _summarize_blast(blast),
        "before_reachable": result.get("before_reachable"),
        "after_reachable": result.get("after_reachable"),
        "network_details": _summarize_network_details(details),
    })


def verify_network_policy(criterion, ctx: CheckContext):
    _topology, _change, policies = _network_inputs(criterion, ctx)
    config = criterion.get("config") or {}
    single = config.get("policy")
    if isinstance(single, dict):
        policies = [single]
    wanted = config.get("policy_ids") or (
        [config["policy_id"]] if config.get("policy_id") else None)
    if isinstance(policies, list) and len(policies) > 1000:
        return _inconclusive(
            criterion, f"{len(policies)} policies supplied; cap is 200")
    if wanted:
        if isinstance(wanted, list) and len(wanted) > 200:
            return _inconclusive(criterion, "policy_ids exceeds 200 entries")
        wanted = [str(w)[:200] for w in wanted] if isinstance(wanted, list) else [str(wanted)[:200]]
        selected = [p for p in policies or []
                    if isinstance(p, dict) and str(p.get("id")) in wanted]
        if len(selected) != len(set(wanted)):
            return _inconclusive(
                criterion,
                f"policy_id(s) {_listed(wanted)} not found among supplied "
                f"policies {_listed([p.get('id') for p in policies or [] if isinstance(p, dict)])}")
        policies = selected
    if not policies:
        return _inconclusive(
            criterion, "network_policy criterion has no policies to evaluate")
    return _network_check(criterion, ctx, policies_override=policies)


def verify_network_reachability(criterion, ctx: CheckContext):
    src = _cfg(criterion, "src", "source", "from")
    dst = _cfg(criterion, "dst", "destination", "to")
    if not src or not dst:
        return _inconclusive(
            criterion, "network_reachability criterion needs src and dst")
    expected = _cfg(criterion, "expected_reachable", "reachable",
                    "should_be_reachable", default=True)
    if not isinstance(expected, bool):
        return _inconclusive(
            criterion, "expected_reachable must be a boolean")
    policy = {
        "id": str(_cfg(criterion, "policy_id", default="reachability-check")),
        "description": (
            f"{src} {'must' if expected else 'must not'} reach {dst}"
            + (f" on port {_cfg(criterion, 'port')}" if _cfg(criterion, "port") else "")
        ),
        "type": "required_path" if expected else "forbidden_path",
        "src": src,
        "dst": dst,
    }
    if _cfg(criterion, "port") is not None:
        policy["port"] = _cfg(criterion, "port")
    protocol = _cfg(criterion, "protocol", "proto")
    if protocol is not None:
        policy["protocol"] = protocol
    if _cfg(criterion, "icmp_type") is not None:
        policy["icmp_type"] = _cfg(criterion, "icmp_type")
    return _network_check(criterion, ctx, policies_override=[policy])


VERIFIERS = {
    "tests_pass": verify_tests_pass,
    "file_exists": verify_file_exists,
    "file_contains": verify_file_contains,
    "file_hash": verify_file_hash,
    "diff_scope": verify_diff_scope,
    "function_exists": verify_function_exists,
    "http_status": verify_http_status,
    "http_json_path": verify_http_json_path,
    "state_diff": verify_state_diff,
    "network_policy": verify_network_policy,
    "network_reachability": verify_network_reachability,
    "command_exit": verify_command_exit,
}


def run_checks(
    criteria: list[dict[str, Any]],
    artifacts: dict[str, Any] | None,
    options: VerifyOptions | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Run every criterion once. Returns (checks, blast_radius|None)."""
    ctx = CheckContext(artifacts=artifacts or {}, options=options or VerifyOptions())
    checks: list[dict[str, Any]] = []
    try:
        for criterion in criteria or []:
            if ctx.options.cancel_event is not None and \
                    ctx.options.cancel_event.is_set():
                raise VerificationCancelled()
            if not isinstance(criterion, dict):
                checks.append({
                    "criterion_id": None, "kind": None,
                    "description": "invalid criterion", "passed": False,
                    "required": True, "contradiction": False,
                    "evidence": "criterion is not an object",
                    "details": {"inconclusive": True},
                })
                continue
            fn = VERIFIERS.get(str(criterion.get("kind")))
            if fn is None:
                checks.append(_inconclusive(
                    criterion,
                    f"unknown criterion kind: {criterion.get('kind')!r}"))
                continue
            try:
                checks.append(fn(criterion, ctx))
            except VerificationCancelled:
                raise
            except Exception as exc:  # a verifier bug must not kill the run
                checks.append(_inconclusive(
                    criterion,
                    f"verifier error ({criterion.get('kind')}): "
                    f"{type(exc).__name__}: {exc}"))
    finally:
        ctx.close()
    return checks, ctx.blast_radius
