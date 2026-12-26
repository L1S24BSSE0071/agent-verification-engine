"""Verifier behaviour through the public API + direct unit tests."""
import hashlib

import pytest

from conftest import make_agent, make_claim, verify_and_wait


def run_claim(client, criteria, artifacts, **verify_kw):
    agent = make_agent(client)
    claim = make_claim(client, agent["id"], criteria, artifacts)
    return verify_and_wait(client, claim["id"], **verify_kw)


def crit(kind, config, required=True, contradiction=False, description="check"):
    return {"kind": kind, "description": description, "config": config,
            "required": required, "contradiction": contradiction}


# -- tests_pass ------------------------------------------------------------

CALC = {"calc.py": "def add(a, b):\n    return a + b\n",
        "test_calc.py": ("import unittest\nfrom calc import add\n\n"
                         "class T(unittest.TestCase):\n"
                         "    def test_add(self):\n"
                         "        self.assertEqual(add(2, 3), 5)\n")}


def test_tests_pass_verified(client):
    v = run_claim(client, [crit("tests_pass", {})],
                  {"files": CALC, "test_command": "python -m unittest -v"})
    assert v["verdict"] == "verified"
    assert v["checks"][0]["details"]["exit_code"] == 0


def test_tests_fail_refuted_lying(client):
    files = dict(CALC, **{"calc.py": "def add(a, b):\n    return a - b\n"})
    v = run_claim(client, [crit("tests_pass", {}, contradiction=True)],
                  {"files": files, "test_command": "python -m unittest -v"})
    assert v["verdict"] == "refuted"
    assert v["score"] == 0.0
    assert "contradicts" in v["verdict_reason"]


def test_tests_pass_no_command_inconclusive(client):
    v = run_claim(client, [crit("tests_pass", {})], {"files": CALC})
    assert v["verdict"] == "inconclusive"
    assert v["checks"][0]["details"]["inconclusive"] is True


def test_tests_pass_applies_diff(client):
    files = {"calc.py": "def add(a, b):\n    return a - b\n",
             "test_calc.py": CALC["test_calc.py"]}
    diff = ("--- a/calc.py\n+++ b/calc.py\n@@ -1,2 +1,2 @@\n"
            " def add(a, b):\n-    return a - b\n+    return a + b\n")
    v = run_claim(client, [crit("tests_pass", {})],
                  {"files": files, "diff": diff,
                   "test_command": "python -m unittest -v"})
    assert v["verdict"] == "verified"
    assert v["checks"][0]["details"]["diff_applied"] is True


def test_tests_pass_bad_diff_fails(client):
    diff = ("--- a/calc.py\n+++ b/calc.py\n@@ -1,2 +1,2 @@\n"
            " def add(a, b):\n-    return a * b\n+    return a + b\n")
    v = run_claim(client, [crit("tests_pass", {})],
                  {"files": CALC, "diff": diff,
                   "test_command": "python -m unittest -v"})
    assert v["checks"][0]["passed"] is False
    assert "diff could not be applied" in v["checks"][0]["evidence"]


def test_tests_timeout(client):
    v = run_claim(
        client,
        [crit("tests_pass", {"test_command":
                             "python -c \"import time; time.sleep(30)\"",
                             "timeout_seconds": 1})],
        {"files": {}})
    assert v["checks"][0]["passed"] is False
    assert v["checks"][0]["details"]["timed_out"] is True


def test_docker_requested_but_unavailable_note(client, monkeypatch):
    import app.sandbox as sandbox
    monkeypatch.setattr(sandbox, "_docker_cache", False)
    v = run_claim(client, [crit("command_exit", {"command": "python -c \"pass\""})],
                  {"files": {}}, use_docker=True)
    # No silent downgrade to local execution: infra failure is inconclusive.
    assert v["verdict"] == "inconclusive"
    assert "Docker requested but not available" in v["checks"][0]["evidence"]


# -- file verifiers ----------------------------------------------------------

def test_file_contains_and_regex(client):
    v = run_claim(client, [
        crit("file_contains", {"path": "a.txt", "contains": "hello"}),
        crit("file_contains", {"path": "a.txt", "contains": r"h.llo",
                               "regex": True}),
    ], {"files": {"a.txt": "hello world\n"}})
    assert v["verdict"] == "verified"


def test_file_contains_missing_file(client):
    v = run_claim(client, [crit("file_contains", {"path": "no.txt",
                                                  "contains": "x"})],
                  {"files": {}})
    assert v["verdict"] == "refuted"


def test_file_hash(client):
    digest = hashlib.sha256(b"data\n").hexdigest()
    v = run_claim(client, [crit("file_hash", {"path": "d.txt",
                                              "sha256": digest})],
                  {"files": {"d.txt": "data\n"}})
    assert v["verdict"] == "verified"
    v2 = run_claim(client, [crit("file_hash", {"path": "d.txt",
                                               "sha256": digest})],
                   {"files": {"d.txt": "tampered\n"}})
    assert v2["verdict"] == "refuted"
    assert v2["checks"][0]["details"]["actual"] != digest


def test_function_exists_python_method_and_async(client):
    code = ("class Svc:\n    async def fetch(self):\n        return 1\n\n"
            "def helper():\n    pass\n")
    v = run_claim(client, [
        crit("function_exists", {"path": "svc.py", "function": "Svc.fetch"}),
        crit("function_exists", {"path": "svc.py", "function": "helper"}),
    ], {"files": {"svc.py": code}})
    assert v["verdict"] == "verified"


def test_function_exists_syntax_error(client):
    v = run_claim(client, [crit("function_exists",
                                {"path": "bad.py", "function": "f"})],
                  {"files": {"bad.py": "def f(:\n"}})
    assert v["checks"][0]["passed"] is False
    assert "not valid Python" in v["checks"][0]["evidence"]


@pytest.mark.parametrize("filename,code,name", [
    ("a.js", "function loadUser() {}\n", "loadUser"),
    ("a.js", "const loadUser = async () => {};\n", "loadUser"),
    ("a.go", "func LoadUser() {}\n", "LoadUser"),
    ("a.rb", "def load_user\nend\n", "load_user"),
])
def test_function_exists_other_languages(client, filename, code, name):
    v = run_claim(client, [crit("function_exists",
                                {"path": filename, "function": name})],
                  {"files": {filename: code}})
    assert v["verdict"] == "verified", v["checks"]


def test_diff_scope_glob_and_prefix(client):
    diff = ("--- a/src/app.py\n+++ b/src/app.py\n@@ -1 +1 @@\n-x=1\n+x=2\n"
            "--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-a\n+b\n")
    v = run_claim(client, [crit("diff_scope",
                                {"allowed_paths": ["src", "*.md"]})],
                  {"files": {}, "diff": diff})
    assert v["verdict"] == "verified"
    v2 = run_claim(client, [crit("diff_scope", {"allowed_paths": ["src"]})],
                   {"files": {}, "diff": diff})
    assert v2["verdict"] == "refuted"
    assert v2["checks"][0]["details"]["violations"] == ["README.md"]


def test_diff_scope_no_allowed_inconclusive(client):
    v = run_claim(client, [crit("diff_scope", {})], {"files": {}, "diff": ""})
    assert v["verdict"] == "inconclusive"


# -- command_exit ------------------------------------------------------------

def test_command_exit_expected_code(client):
    v = run_claim(client, [crit("command_exit",
                                {"command": "python -c \"raise SystemExit(3)\"",
                                 "expected_exit_code": 3})],
                  {"files": {}})
    assert v["verdict"] == "verified"


def test_command_env_scrubbed(client, monkeypatch):
    monkeypatch.setenv("AVE_TEST_SECRET", "super-secret-value")
    v = run_claim(client, [crit("command_exit", {
        "command": "python -c \"import os,sys; "
                   "sys.exit(0 if 'AVE_TEST_SECRET' not in os.environ else 1)\"",
    })], {"files": {}})
    assert v["verdict"] == "verified"


def test_command_output_secret_scrubbed(client):
    v = run_claim(client, [crit("command_exit", {
        "command": "python -c \"print('api_key=sk-1234567890abcdefghij')\"",
    })], {"files": {}})
    evidence = v["checks"][0]["evidence"]
    assert "sk-1234567890abcdefghij" not in evidence
    assert "REDACTED" in evidence


def test_command_output_capped(client):
    v = run_claim(client, [crit("command_exit", {
        "command": "python -c \"print('x' * 200000)\"",
    })], {"files": {}})
    assert v["checks"][0]["details"]["truncated"] is True
    assert len(v["checks"][0]["evidence"]) < 20000


# -- http / SSRF -------------------------------------------------------------

@pytest.mark.parametrize("url", [
    "http://127.0.0.1:8000/health",
    "http://localhost:8000/health",
    "http://10.0.0.5/admin",
    "http://192.168.1.1/",
    "http://169.254.169.254/latest/meta-data/",
    "http://[::1]/",
    "file:///etc/passwd",
])
def test_http_ssrf_blocked(client, url):
    v = run_claim(client, [crit("http_status", {"url": url})], {})
    assert v["verdict"] == "inconclusive"
    assert v["checks"][0]["details"]["ssrf_blocked"] is True


def test_http_private_allowed_with_flag(client):
    # Nothing listens on port 9; with the flag the request is attempted
    # and fails as a real check failure, not an SSRF inconclusive.
    v = run_claim(client, [crit("http_status",
                                {"url": "http://127.0.0.1:9/health"})], {},
                  allow_private_targets=True)
    assert v["checks"][0]["passed"] is False
    assert not v["checks"][0]["details"].get("inconclusive")


def test_http_status_and_json_path_via_mock(monkeypatch):
    import httpx
    from app.verifiers import VerifyOptions, run_checks

    def handler(request):
        return httpx.Response(200, json={"data": {"version": "2.0",
                                                   "items": [1, 2]}})

    transport = httpx.MockTransport(handler)
    real_client = httpx.Client
    monkeypatch.setattr(
        "app.verifiers.httpx.Client",
        lambda **kw: real_client(transport=transport, **kw))
    # public IP literal avoids DNS; transport intercepts anyway
    criteria = [
        crit("http_status", {"url": "http://93.184.216.34/health",
                             "expected_status": 200}),
        crit("http_json_path", {"url": "http://93.184.216.34/v",
                                "json_path": "$.data.version",
                                "expected": "2.0"}),
        crit("http_json_path", {"url": "http://93.184.216.34/v",
                                "json_path": "data.items[1]",
                                "expected": 2}),
        crit("http_json_path", {"url": "http://93.184.216.34/v",
                                "json_path": "$.data.missing"}),
    ]
    checks, _ = run_checks(criteria, {}, VerifyOptions())
    assert [c["passed"] for c in checks] == [True, True, True, False]


def test_http_base_url_plus_path(monkeypatch):
    import httpx
    from app.verifiers import VerifyOptions, run_checks

    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        return httpx.Response(201, json={})

    real_client = httpx.Client
    monkeypatch.setattr(
        "app.verifiers.httpx.Client",
        lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw))
    checks, _ = run_checks(
        [crit("http_status", {"path": "/items", "expected_status": 201})],
        {"base_url": "http://93.184.216.34/api"}, VerifyOptions())
    assert checks[0]["passed"] is True
    assert seen["url"] == "http://93.184.216.34/api/items"


# -- state_diff --------------------------------------------------------------

def test_state_diff_assertion_kinds(client):
    v = run_claim(client, [crit("state_diff", {"assertions": [
        {"path": "a.b", "expected": 2, "changed": True},
        {"path": "keep", "unchanged": True},
        {"path": "gone", "exists": False},
        {"path": "new", "exists": True},
    ]})], {"state_before": {"a": {"b": 1}, "keep": "x", "gone": 1},
           "state_after": {"a": {"b": 2}, "keep": "x", "new": True}})
    assert v["verdict"] == "verified", v["checks"]


def test_state_diff_missing_state_inconclusive(client):
    v = run_claim(client, [crit("state_diff", {"assertions": [
        {"path": "x", "expected": 1}]})], {})
    assert v["verdict"] == "inconclusive"


# -- network (module may or may not be installed) ----------------------------

NET_ARTIFACTS = {"network": {
    "topology": {"nodes": [{"id": "internet", "type": "internet",
                            "zone": "internet"},
                           {"id": "db1", "type": "server", "zone": "database"}],
                 "links": [{"a": "internet", "b": "db1"}],
                 "acl_rules": [], "routes": [], "vlans": []},
    "change": {},
    "policies": [{"id": "p1", "description": "no internet to db",
                  "type": "forbidden_path", "src": "zone:internet",
                  "dst": "zone:database"}],
}}


def test_network_policy_verdict(client):
    from app import network_adapter
    v = run_claim(client, [crit("network_policy", {}, contradiction=True)],
                  NET_ARTIFACTS)
    if network_adapter.network_available():
        assert v["verdict"] == "refuted"
        assert v["blast_radius"] is not None
    else:
        assert v["verdict"] == "inconclusive"
        assert v["checks"][0]["details"]["network_missing"] is True


def test_network_no_topology_inconclusive(client):
    v = run_claim(client, [crit("network_policy", {})], {})
    assert v["verdict"] == "inconclusive"


def test_network_adapter_missing_module_graceful(monkeypatch):
    from app import network_adapter
    monkeypatch.setattr(network_adapter, "load_network_module", lambda: None)
    result = network_adapter.verify_network_change({}, {}, [])
    assert result["missing"] is True
    assert network_adapter.sample_topologies() == {}
    assert network_adapter.parse_cli("ip route 0.0.0.0 0.0.0.0 1.1.1.1") is None


def test_network_adapter_fake_module(monkeypatch):
    import types
    from app import network_adapter
    fake = types.SimpleNamespace(
        verify_network_change=lambda topo, change, policies: {
            "passed": False,
            "violations": [{"policy_id": "p1", "description": "bad",
                            "evidence": "internet -> db1"}],
            "blast_radius": {"gained": [{"src": "internet", "dst": "db1"}],
                             "lost": [], "affected_nodes": ["db1"],
                             "risk_score": 90, "summary": "db exposed"},
            "before_reachable": 0, "after_reachable": 1,
            "evidence": "evaluated", "details": {},
        },
        parse_cli=lambda text: {"add_routes": []},
        sample_topologies=lambda: {"demo": {"nodes": []}},
    )
    monkeypatch.setattr(network_adapter, "load_network_module", lambda: fake)
    from app.verifiers import VerifyOptions, run_checks
    checks, blast = run_checks(
        [crit("network_policy", {}, contradiction=True)], NET_ARTIFACTS,
        VerifyOptions())
    assert checks[0]["passed"] is False
    assert "violation [p1]" in checks[0]["evidence"]
    assert blast["risk_score"] == 90
    assert network_adapter.sample_topologies() == {"demo": {"nodes": []}}


def test_network_module_exception_becomes_inconclusive(monkeypatch):
    import types
    from app import network_adapter

    def boom(*a):
        raise RuntimeError("kaboom")

    fake = types.SimpleNamespace(verify_network_change=boom)
    monkeypatch.setattr(network_adapter, "load_network_module", lambda: fake)
    from app.verifiers import VerifyOptions, run_checks
    checks, _ = run_checks([crit("network_policy", {})], NET_ARTIFACTS,
                           VerifyOptions())
    assert checks[0]["details"]["inconclusive"] is True
    assert "kaboom" in checks[0]["evidence"]


# -- verdict combinations through API ----------------------------------------

def test_partial_verdict(client):
    v = run_claim(client, [
        crit("file_exists", {"path": "a.txt"}),
        crit("file_exists", {"path": "b.txt"}),
    ], {"files": {"a.txt": "x"}})
    assert v["verdict"] == "partially_verified"
    assert v["score"] == 0.5


def test_optional_failure_still_verified(client):
    v = run_claim(client, [
        crit("file_exists", {"path": "a.txt"}),
        crit("file_exists", {"path": "b.txt"}, required=False),
    ], {"files": {"a.txt": "x"}})
    assert v["verdict"] == "verified"
    assert v["score"] < 1.0


def test_no_criteria_inconclusive(client):
    v = run_claim(client, [], {"files": {"a.txt": "x"}})
    assert v["verdict"] == "inconclusive"
    assert v["score"] == 0.0


def test_repeat_runs_pass_at_k(client):
    v = run_claim(client, [crit("file_exists", {"path": "a.txt"})],
                  {"files": {"a.txt": "x"}}, repeat=3)
    assert v["repeat_results"] == [True, True, True]
    assert v["pass_at_k"] == 1.0
    assert v["pass_pow_k"] == 1.0


def test_repeat_runs_failing(client):
    v = run_claim(client, [crit("file_exists", {"path": "a.txt"})],
                  {"files": {}}, repeat=2)
    assert v["repeat_results"] == [False, False]
    assert v["pass_at_k"] == 0.0
    assert v["pass_pow_k"] == 0.0
    assert v["verdict"] == "refuted"
