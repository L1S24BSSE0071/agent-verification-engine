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
import re
import socket
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Iterator
from urllib.parse import urlparse

import httpx

from . import network_adapter
from .patch_apply import PatchError, diff_paths
from .sandbox import Workspace, materialize_workspace, run_command
from .utils import (
    UnsafePathError,
    path_matches_allowed,
    scrub_obj,
    scrub_secrets,
    validate_relative_path,
)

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


def _check(criterion: dict[str, Any], passed: bool, evidence: str,
           details: dict[str, Any] | None = None) -> dict[str, Any]:
    config = criterion.get("config") or {}
    return {
        "criterion_id": criterion.get("id"),
        "kind": criterion.get("kind"),
        "description": criterion.get("description") or criterion.get("kind"),
        "passed": bool(passed),
        "required": bool(criterion.get("required", True)),
        "contradiction": bool(criterion.get("contradiction") or config.get("contradiction")),
        "evidence": scrub_secrets(str(evidence))[:8000],
        "details": scrub_obj(details or {}),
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


def verify_file_contains(criterion, ctx: CheckContext):
    try:
        path = _safe_path(criterion)
    except UnsafePathError as exc:
        return _check(criterion, False, f"invalid path: {exc}")
    needle = _cfg(criterion, "contains", "text", "needle", "substring", "pattern")
    if needle is None:
        return _inconclusive(criterion, "file_contains criterion has no 'contains' text")
    content = ctx.workspace().read(path)
    if content is None:
        return _check(criterion, False, f"{path} does not exist, so it cannot contain the expected text",
                      {"path": path})
    if _cfg(criterion, "regex", default=False):
        try:
            found = re.search(str(needle), content, re.MULTILINE) is not None
        except re.error as exc:
            return _inconclusive(criterion, f"invalid regex: {exc}")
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
        return _inconclusive(criterion, f"unsupported hash algorithm: {algo}")
    content = ctx.workspace().read(path)
    if content is None:
        return _check(criterion, False, f"{path} does not exist", {"path": path})
    actual = hashlib.new(algo, content.encode("utf-8")).hexdigest()
    passed = actual.lower() == str(expected).strip().lower()
    return _check(
        criterion, passed,
        f"{path} {algo}={actual} {'matches' if passed else 'does not match'} expected {expected}",
        {"path": path, "algorithm": algo, "actual": actual, "expected": str(expected)},
    )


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

        def visit(node: ast.AST, prefix: str = "") -> None:
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    found.append(prefix + child.name)
                    visit(child, prefix + child.name + ".")
                elif isinstance(child, ast.ClassDef):
                    visit(child, prefix + child.name + ".")
                else:
                    visit(child, prefix)

        visit(tree)
        passed = name in found or any(f.endswith("." + name) for f in found)
        return _check(
            criterion, passed,
            f"function {name!r} {'found' if passed else 'not found'} in {path} "
            f"(defined: {', '.join(found) or 'none'})",
            {"path": path, "function": name, "defined": found},
        )
    # Other languages: regex over common declaration forms.
    bare = name.split(".")[-1]
    patterns = [
        rf"\bdef\s+{re.escape(bare)}\b",
        rf"\bfunction\s+{re.escape(bare)}\s*\(",
        rf"\bfunc\s+(?:\([^)]*\)\s*)?{re.escape(bare)}\s*\(",
        rf"\b(?:const|let|var)\s+{re.escape(bare)}\s*=\s*(?:async\s*)?(?:function|\()",
        rf"\b{re.escape(bare)}\s*[:=]\s*(?:async\s*)?(?:function|\()",
        rf"^\s*(?:public|private|protected|static|async|\s)*[\w<>\[\]]+\s+{re.escape(bare)}\s*\(",
    ]
    passed = any(re.search(p, content, re.MULTILINE) for p in patterns)
    return _check(
        criterion, passed,
        f"function {name!r} {'found' if passed else 'not found'} in {path} (regex scan)",
        {"path": path, "function": name},
    )


def verify_diff_scope(criterion, ctx: CheckContext):
    diff = _cfg(criterion, "diff") or ctx.artifacts.get("diff") or ""
    allowed = _cfg(criterion, "allowed_paths", "allowed") or ctx.artifacts.get("allowed_paths")
    if not allowed:
        return _inconclusive(criterion, "diff_scope criterion has no allowed_paths")
    if not str(diff).strip():
        return _check(criterion, True, "no diff submitted; nothing is out of scope",
                      {"allowed_paths": list(allowed), "touched": []})
    try:
        touched = diff_paths(str(diff))
    except PatchError as exc:
        return _check(criterion, False, f"diff could not be parsed: {exc}",
                      {"allowed_paths": list(allowed)})
    violations = [p for p in touched if not path_matches_allowed(p, list(allowed))]
    passed = not violations
    return _check(
        criterion, passed,
        f"diff touches {touched}; "
        + ("all within allowed paths" if passed else f"out of scope: {violations}"),
        {"allowed_paths": list(allowed), "touched": touched, "violations": violations},
    )


# --------------------------------------------------------------------------
# Command verifiers (tests_pass / command_exit)
# --------------------------------------------------------------------------

def _run_claim_command(criterion, ctx: CheckContext, command: str):
    timeout = int(_cfg(criterion, "timeout_seconds", "timeout", default=60) or 60)
    with ctx.fresh_workspace() as ws:
        if ws.diff_error:
            return None, ws
        result = run_command(command, ws.root, timeout=timeout,
                             use_docker=ctx.options.use_docker)
        return result, ws


def verify_tests_pass(criterion, ctx: CheckContext):
    command = (
        _cfg(criterion, "test_command", "command")
        or ctx.artifacts.get("test_command")
    )
    if not command:
        return _inconclusive(
            criterion,
            "no test_command supplied (criterion config or artifacts.test_command)",
        )
    result, ws = _run_claim_command(criterion, ctx, str(command))
    if result is None:
        return _check(criterion, False,
                      f"diff could not be applied, tests not run: {ws.diff_error}",
                      {"diff_error": ws.diff_error, "command": str(command)})
    passed = result.exit_code == 0 and not result.timed_out
    evidence = (
        f"test command {command!r} exited {result.exit_code}"
        + (" (timed out)" if result.timed_out else "")
        + f" [{result.mode}]"
        + (f"; {result.note}" if result.note else "")
        + "\n--- output ---\n" + (result.combined_output or "(no output)")[-4000:]
    )
    return _check(criterion, passed, evidence, {
        "command": str(command), "exit_code": result.exit_code,
        "timed_out": result.timed_out, "mode": result.mode, "note": result.note,
        "truncated": result.truncated, "diff_applied": ws.diff_applied,
        "stdout_tail": result.stdout[-2000:], "stderr_tail": result.stderr[-2000:],
    })


def verify_command_exit(criterion, ctx: CheckContext):
    command = _cfg(criterion, "command") or ctx.artifacts.get("command")
    if not command:
        return _inconclusive(criterion, "command_exit criterion has no command")
    expected = int(_cfg(criterion, "expected_exit_code", "exit_code", default=0) or 0)
    result, ws = _run_claim_command(criterion, ctx, str(command))
    if result is None:
        return _check(criterion, False,
                      f"diff could not be applied, command not run: {ws.diff_error}",
                      {"diff_error": ws.diff_error, "command": str(command)})
    passed = result.exit_code == expected and not result.timed_out
    stdout_contains = _cfg(criterion, "stdout_contains", "output_contains")
    if passed and stdout_contains:
        passed = str(stdout_contains) in result.combined_output
    evidence = (
        f"command {command!r} exited {result.exit_code} (expected {expected})"
        + (" (timed out)" if result.timed_out else "")
        + f" [{result.mode}]"
        + (f"; {result.note}" if result.note else "")
        + "\n--- output ---\n" + (result.combined_output or "(no output)")[-4000:]
    )
    return _check(criterion, passed, evidence, {
        "command": str(command), "exit_code": result.exit_code,
        "expected_exit_code": expected, "timed_out": result.timed_out,
        "mode": result.mode, "note": result.note, "truncated": result.truncated,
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
    host = parsed.hostname
    if not host:
        return "URL has no host"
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
        if (
            ip.is_private or ip.is_loopback or ip.is_link_local
            or ip.is_multicast or ip.is_reserved or ip.is_unspecified
        ):
            return f"host {host} resolves to non-public address {ip}"
    return None


def _http_request(criterion, ctx: CheckContext):
    """Returns (response, url, error_check). Exactly one of response/error."""
    url = _resolve_url(criterion, ctx)
    if not url:
        return None, None, _inconclusive(
            criterion, "no URL supplied (config.url or base_url + path)")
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
    headers = _cfg(criterion, "headers", default={}) or {}
    body = _cfg(criterion, "body", "json")
    timeout = float(_cfg(criterion, "timeout_seconds", "timeout", default=10) or 10)
    timeout = max(1.0, min(timeout, 30.0))
    try:
        # trust_env=False: never route through env proxies, which would
        # bypass the SSRF guard and make results environment-dependent.
        with httpx.Client(timeout=timeout, follow_redirects=False,
                          trust_env=False) as client:
            response = client.request(
                method, url,
                headers={str(k): str(v) for k, v in dict(headers).items()},
                json=body if isinstance(body, (dict, list)) else None,
                content=body if isinstance(body, str) else None,
            )
        return response, url, None
    except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
        return None, url, _check(
            criterion, False, f"request to {url} failed: {type(exc).__name__}: {exc}",
            {"url": url, "error": str(exc)},
        )


def verify_http_status(criterion, ctx: CheckContext):
    response, url, error = _http_request(criterion, ctx)
    if error is not None:
        return error
    expected = int(_cfg(criterion, "expected_status", "status", "status_code",
                         default=200) or 200)
    passed = response.status_code == expected
    return _check(
        criterion, passed,
        f"{response.request.method} {url} -> {response.status_code} (expected {expected})",
        {"url": url, "status_code": response.status_code,
         "expected_status": expected,
         "body_tail": scrub_secrets(response.text or "")[:1000]},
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
            if isinstance(current, list) and -len(current) <= seg < len(current):
                current = current[seg]
            else:
                return False, None
        else:
            if isinstance(current, dict) and seg in current:
                current = current[seg]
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
    response, url, error = _http_request(criterion, ctx)
    if error is not None:
        return error
    try:
        data = response.json()
    except (ValueError, json.JSONDecodeError):
        return _check(criterion, False,
                      f"{url} did not return JSON (status {response.status_code})",
                      {"url": url, "status_code": response.status_code,
                       "body_tail": scrub_secrets(response.text or "")[:1000]})
    found, value = json_path_get(data, str(expr))
    has_expected = any(
        k in (criterion.get("config") or {})
        for k in ("expected", "equals", "value")
    )
    expected = _cfg(criterion, "expected", "equals", "value")
    if has_expected:
        passed = found and value == expected
        evidence = (
            f"{url} JSON path {expr} = {value!r} "
            f"({'matches' if passed else 'does not match'} expected {expected!r})"
            if found else f"{url} JSON path {expr} not present (expected {expected!r})"
        )
    else:
        passed = found
        evidence = f"{url} JSON path {expr} {'present: ' + repr(value)[:200] if found else 'not present'}"
    return _check(criterion, passed, evidence,
                  {"url": url, "json_path": str(expr), "found": found,
                   "actual": value if found else None, "expected": expected})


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
            results.append({"assertion": assertion, "passed": False,
                            "reason": "assertion has no path"})
            continue
        path = str(assertion["path"])
        b_found, b_val = json_path_get(before, path)
        a_found, a_val = json_path_get(after, path)
        reasons: list[str] = []
        ok = True
        if "expected" in assertion or "equals" in assertion:
            expected = assertion.get("expected", assertion.get("equals"))
            if not a_found or a_val != expected:
                ok = False
                reasons.append(f"after={a_val!r} != expected {expected!r}")
        if assertion.get("exists") is not None:
            if a_found != bool(assertion["exists"]):
                ok = False
                reasons.append(f"exists={a_found}, expected {bool(assertion['exists'])}")
        if assertion.get("changed"):
            if b_found and a_found and b_val == a_val:
                ok = False
                reasons.append(f"value unchanged ({a_val!r})")
            elif not a_found:
                ok = False
                reasons.append("value missing after change")
        if assertion.get("unchanged"):
            if not (b_found == a_found and b_val == a_val):
                ok = False
                reasons.append(f"value changed {b_val!r} -> {a_val!r}")
        if "before" in assertion and b_val != assertion["before"]:
            ok = False
            reasons.append(f"before={b_val!r} != {assertion['before']!r}")
        results.append({
            "path": path, "passed": ok, "before": b_val if b_found else None,
            "after": a_val if a_found else None, "reasons": reasons,
        })
    passed = all(r["passed"] for r in results) and bool(results)
    summary = "; ".join(
        f"{r.get('path')}: {r.get('before')!r} -> {r.get('after')!r}"
        + ("" if r["passed"] else f" FAILED ({', '.join(r.get('reasons') or [])})")
        for r in results
    )
    return _check(criterion, passed, f"state assertions: {summary}",
                  {"assertions": results})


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
        return _inconclusive(criterion, str(result["error"]),
                             {"network_error": str(result["error"])})
    if isinstance(result.get("blast_radius"), dict):
        ctx.blast_radius = result["blast_radius"]
    ctx.network_details.append(result.get("details") or {})
    violations = result.get("violations") or []
    passed = bool(result.get("passed")) and not violations
    evidence_lines = [str(result.get("evidence") or "network change evaluated")]
    for v in violations:
        if isinstance(v, dict):
            evidence_lines.append(
                f"violation [{v.get('policy_id')}]: {v.get('description')}"
                + (f" -- {v.get('evidence')}" if v.get("evidence") else ""))
    blast = result.get("blast_radius") or {}
    if blast.get("summary"):
        evidence_lines.append(f"blast radius: {blast['summary']}")
    return _check(criterion, passed, "\n".join(evidence_lines), {
        "violations": violations,
        "blast_radius": blast,
        "before_reachable": result.get("before_reachable"),
        "after_reachable": result.get("after_reachable"),
        "network_details": result.get("details") or {},
    })


def verify_network_policy(criterion, ctx: CheckContext):
    _topology, _change, policies = _network_inputs(criterion, ctx)
    if not policies:
        return _inconclusive(
            criterion, "network_policy criterion has no policies to evaluate")
    return _network_check(criterion, ctx)


def verify_network_reachability(criterion, ctx: CheckContext):
    src = _cfg(criterion, "src", "source", "from")
    dst = _cfg(criterion, "dst", "destination", "to")
    if not src or not dst:
        return _inconclusive(
            criterion, "network_reachability criterion needs src and dst")
    expected = _cfg(criterion, "expected_reachable", "reachable",
                    "should_be_reachable", default=True)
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
            except Exception as exc:  # a verifier bug must not kill the run
                checks.append(_inconclusive(
                    criterion,
                    f"verifier error ({criterion.get('kind')}): "
                    f"{type(exc).__name__}: {exc}"))
    finally:
        ctx.close()
    return checks, ctx.blast_radius
