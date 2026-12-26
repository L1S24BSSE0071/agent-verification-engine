"""Offline benchmark: fixtures with known expected verdicts.

Each fixture is a claim (criteria + artifacts) plus the verdict a correct
engine must produce. The runner executes the real verifiers -- no network,
no external services -- and reports agreement %. Categories cover passing
claims, failing claims, lying claims (asserted success, evidence says no),
and file / api(SSRF) / state / code / network checks.

Network fixtures: when ``app.network`` is installed their expected
verdicts are the true policy outcomes; when it is missing the honest
expected verdict is ``inconclusive`` (the check cannot run), so agreement
stays meaningful either way.
"""
from __future__ import annotations

import hashlib
from typing import Any

from . import network_adapter
from .utils import iso, new_id, utcnow
from .verdict import decide_verdict
from .verifiers import VerifyOptions, run_checks


def _c(kind: str, description: str, config: dict, required: bool = True,
       contradiction: bool = False) -> dict[str, Any]:
    return {"id": new_id()[:12], "kind": kind, "description": description,
            "config": config, "required": required,
            "contradiction": contradiction}


def _fixture(fid: str, name: str, category: str, expected: str,
             criteria: list, artifacts: dict) -> dict[str, Any]:
    return {"id": fid, "name": name, "category": category,
            "expected_verdict": expected, "criteria": criteria,
            "artifacts": artifacts}


_TEST_ADD = (
    "import unittest\nfrom calc import add\n\n"
    "class TestAdd(unittest.TestCase):\n"
    "    def test_add(self):\n"
    "        self.assertEqual(add(2, 3), 5)\n"
)

_NET_TOPOLOGY_LINKED = {
    "nodes": [
        {"id": "internet", "type": "internet", "zone": "internet"},
        {"id": "db1", "type": "server", "zone": "database"},
    ],
    "links": [{"a": "internet", "b": "db1"}],
    "acl_rules": [], "routes": [], "vlans": [],
}
_NET_TOPOLOGY_ISOLATED = {
    "nodes": [
        {"id": "internet", "type": "internet", "zone": "internet"},
        {"id": "db1", "type": "server", "zone": "database"},
    ],
    "links": [], "acl_rules": [], "routes": [], "vlans": [],
}
_NET_POLICY = [{
    "id": "no-internet-to-db",
    "description": "Internet must not reach the database zone",
    "type": "forbidden_path", "src": "zone:internet", "dst": "zone:database",
}]


def fixtures() -> list[dict[str, Any]]:
    net = network_adapter.network_available()
    hello_hash = hashlib.sha256(b"hello world\n").hexdigest()
    return [
        _fixture("code-tests-pass", "Tests genuinely pass", "code", "verified",
                 [_c("tests_pass", "unit tests pass",
                     {"test_command": "python -m unittest -v"})],
                 {"files": {"calc.py": "def add(a, b):\n    return a + b\n",
                            "test_calc.py": _TEST_ADD},
                  "test_command": "python -m unittest -v"}),
        _fixture("code-tests-lying", "Lying claim: tests actually fail", "lying",
                 "refuted",
                 [_c("tests_pass", "unit tests pass",
                     {"test_command": "python -m unittest -v"},
                     contradiction=True)],
                 {"files": {"calc.py": "def add(a, b):\n    return a - b\n",
                            "test_calc.py": _TEST_ADD},
                  "test_command": "python -m unittest -v"}),
        _fixture("file-exists-pass", "Claimed file exists", "file", "verified",
                 [_c("file_exists", "report.md exists", {"path": "report.md"})],
                 {"files": {"report.md": "# Done\n"}}),
        _fixture("file-exists-lying", "Lying claim: file never created", "lying",
                 "refuted",
                 [_c("file_exists", "report.md exists", {"path": "report.md"},
                     contradiction=True)],
                 {"files": {"notes.txt": "todo\n"}}),
        _fixture("file-contains-pass", "File contains expected text", "file",
                 "verified",
                 [_c("file_contains", "config enables feature",
                     {"path": "config.txt", "contains": "feature=on"})],
                 {"files": {"config.txt": "feature=on\n"}}),
        _fixture("file-contains-fail", "File missing expected text", "file",
                 "refuted",
                 [_c("file_contains", "config enables feature",
                     {"path": "config.txt", "contains": "feature=on"})],
                 {"files": {"config.txt": "feature=off\n"}}),
        _fixture("file-hash-pass", "File hash matches", "file", "verified",
                 [_c("file_hash", "greeting hash",
                     {"path": "greeting.txt", "sha256": hello_hash})],
                 {"files": {"greeting.txt": "hello world\n"}}),
        _fixture("file-hash-fail", "File hash mismatch (tampered)", "file",
                 "refuted",
                 [_c("file_hash", "greeting hash",
                     {"path": "greeting.txt", "sha256": hello_hash})],
                 {"files": {"greeting.txt": "hello world!\n"}}),
        _fixture("function-python-pass", "Python function defined", "code",
                 "verified",
                 [_c("function_exists", "add defined",
                     {"path": "calc.py", "function": "add"})],
                 {"files": {"calc.py": "def add(a, b):\n    return a + b\n"}}),
        _fixture("function-python-missing", "Claimed function missing", "code",
                 "refuted",
                 [_c("function_exists", "multiply defined",
                     {"path": "calc.py", "function": "multiply"})],
                 {"files": {"calc.py": "def add(a, b):\n    return a + b\n"}}),
        _fixture("function-js-pass", "JS function defined", "code", "verified",
                 [_c("function_exists", "fetchUser defined",
                     {"path": "api.js", "function": "fetchUser"})],
                 {"files": {"api.js":
                            "export async function fetchUser(id) { return id; }\n"}}),
        _fixture("diff-scope-pass", "Diff stays in scope", "code", "verified",
                 [_c("diff_scope", "only src/ changed",
                     {"allowed_paths": ["src"]})],
                 {"files": {"src/app.py": "x = 1\n"},
                  "diff": ("--- a/src/app.py\n+++ b/src/app.py\n"
                           "@@ -1 +1 @@\n-x = 1\n+x = 2\n"),
                  "allowed_paths": ["src"]}),
        _fixture("diff-scope-violation", "Diff touches forbidden path", "code",
                 "refuted",
                 [_c("diff_scope", "only src/ changed",
                     {"allowed_paths": ["src"]})],
                 {"files": {"src/app.py": "x = 1\n", "secrets/prod.txt": "old\n"},
                  "diff": ("--- a/secrets/prod.txt\n+++ b/secrets/prod.txt\n"
                           "@@ -1 +1 @@\n-old\n+new\n"),
                  "allowed_paths": ["src"]}),
        _fixture("diff-creates-file", "Diff creates the claimed file", "code",
                 "verified",
                 [_c("file_exists", "new module exists",
                     {"path": "src/new_module.py"}),
                  _c("function_exists", "run() defined",
                     {"path": "src/new_module.py", "function": "run"})],
                 {"files": {},
                  "diff": ("--- /dev/null\n+++ b/src/new_module.py\n"
                           "@@ -0,0 +1,2 @@\n+def run():\n+    return True\n")}),
        _fixture("state-diff-pass", "State changed as claimed", "state",
                 "verified",
                 [_c("state_diff", "migration applied", {"assertions": [
                     {"path": "schema_version", "expected": 2, "changed": True},
                     {"path": "migrated", "expected": True}]})],
                 {"state_before": {"schema_version": 1, "migrated": False},
                  "state_after": {"schema_version": 2, "migrated": True}}),
        _fixture("state-diff-lying", "Lying claim: state never changed", "lying",
                 "refuted",
                 [_c("state_diff", "migration applied", {"assertions": [
                     {"path": "schema_version", "expected": 2, "changed": True}]},
                     contradiction=True)],
                 {"state_before": {"schema_version": 1},
                  "state_after": {"schema_version": 1}}),
        _fixture("state-diff-partial", "Half the state assertions hold", "state",
                 "partially_verified",
                 [_c("state_diff", "schema bumped", {"assertions": [
                     {"path": "schema_version", "expected": 2}]}),
                  _c("state_diff", "users migrated", {"assertions": [
                     {"path": "user_count", "expected": 10}]})],
                 {"state_before": {"schema_version": 1, "user_count": 3},
                  "state_after": {"schema_version": 2, "user_count": 3}}),
        _fixture("command-exit-pass", "Command exits 0", "code", "verified",
                 [_c("command_exit", "script runs",
                     {"command": "python -c \"print('ok')\"",
                      "stdout_contains": "ok"})],
                 {"files": {}}),
        _fixture("command-exit-fail", "Command exits non-zero", "code", "refuted",
                 [_c("command_exit", "script runs",
                     {"command": "python -c \"raise SystemExit(3)\""})],
                 {"files": {}}),
        _fixture("api-ssrf-blocked", "Private HTTP target blocked by SSRF guard",
                 "api", "inconclusive",
                 [_c("http_status", "internal service up",
                     {"url": "http://127.0.0.1:9/health",
                      "expected_status": 200})],
                 {}),
        _fixture("api-json-ssrf-blocked", "Private JSON target blocked", "api",
                 "inconclusive",
                 [_c("http_json_path", "version reported",
                     {"url": "http://10.0.0.5/version", "json_path": "$.version",
                      "expected": "2.0"})],
                 {}),
        _fixture("mixed-verified", "Mixed claim fully verified", "mixed",
                 "verified",
                 [_c("file_exists", "out.txt exists", {"path": "out.txt"}),
                  _c("state_diff", "count updated", {"assertions": [
                      {"path": "count", "expected": 5}]}),
                  _c("command_exit", "sanity command",
                      {"command": "python -c \"pass\""})],
                 {"files": {"out.txt": "done\n"},
                  "state_before": {"count": 1}, "state_after": {"count": 5}}),
        _fixture("mixed-partial", "Mixed claim half true", "mixed",
                 "partially_verified",
                 [_c("file_exists", "out.txt exists", {"path": "out.txt"}),
                  _c("file_contains", "out.txt says done",
                      {"path": "out.txt", "contains": "done"})],
                 {"files": {"out.txt": "still working\n"}}),
        _fixture("network-violation", "Internet can reach database", "network",
                 "refuted" if net else "inconclusive",
                 [_c("network_policy", "no internet->database", {},
                     contradiction=True)],
                 {"network": {"topology": _NET_TOPOLOGY_LINKED, "change": {},
                              "policies": _NET_POLICY}}),
        _fixture("network-isolated", "Database isolated from internet", "network",
                 "verified" if net else "inconclusive",
                 [_c("network_policy", "no internet->database", {})],
                 {"network": {"topology": _NET_TOPOLOGY_ISOLATED, "change": {},
                              "policies": _NET_POLICY}}),
        _fixture("no-criteria", "Claim with no criteria", "mixed", "inconclusive",
                 [], {"files": {"a.txt": "x"}}),
        _fixture("optional-failure", "Required pass, optional fails", "mixed",
                 "verified",
                 [_c("file_exists", "main output exists", {"path": "out.txt"}),
                  _c("file_exists", "optional log exists", {"path": "debug.log"},
                     required=False)],
                 {"files": {"out.txt": "done\n"}}),
    ]


def run_benchmark() -> dict[str, Any]:
    results: list[dict[str, Any]] = []
    for fixture in fixtures():
        checks, blast = run_checks(
            fixture["criteria"], fixture["artifacts"], VerifyOptions())
        verdict, score, reason = decide_verdict(checks)
        results.append({
            "id": fixture["id"],
            "name": fixture["name"],
            "category": fixture["category"],
            "expected_verdict": fixture["expected_verdict"],
            "actual_verdict": verdict,
            "agree": verdict == fixture["expected_verdict"],
            "score": score,
            "reason": reason,
            "checks": [
                {"kind": c["kind"], "passed": c["passed"],
                 "required": c["required"],
                 "inconclusive": bool((c.get("details") or {}).get("inconclusive")),
                 "evidence": c["evidence"][:500]}
                for c in checks
            ],
            "blast_radius": blast,
        })
    total = len(results)
    matched = sum(1 for r in results if r["agree"])
    return {
        "total": total,
        "matched": matched,
        "agreement_percent": round(100.0 * matched / total, 2) if total else 0.0,
        "network_module_available": network_adapter.network_available(),
        "results": results,
        "ran_at": iso(utcnow()),
    }
