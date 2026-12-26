"""Audit-4 batch-1 regressions: amplification caps, quadratic scans,
network budget, sandbox process-group/nproc/fractional timeout,
mixed CLI+structured changes, regex worker hardening, verdict defence.
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app import network_adapter, verifiers  # noqa: E402
from app.network import parse_cli, verify_network_change  # noqa: E402
from app.patch_apply import PatchError, diff_paths  # noqa: E402
from app.sandbox import run_command  # noqa: E402
from app.utils import AllowedPaths, bound_details, summarize_value  # noqa: E402
from app.verdict import compute_score, decide_verdict  # noqa: E402
from app.verifiers import run_checks  # noqa: E402


def one_check(criterion, artifacts=None):
    checks, _ = run_checks([criterion], artifacts or {})
    assert len(checks) == 1
    # Every check JSON stays well under 64 KiB.
    assert len(json.dumps(checks[0]).encode()) < 65536
    return checks[0]


def crit(kind, config):
    return {"id": "c1", "kind": kind, "description": kind, "config": config}


# ---------------------------------------------------------------- amplification

def test_state_diff_huge_values_summarized_and_bounded():
    big = "x" * 200_000
    check = one_check(crit("state_diff", {
        "state_before": {"a": big}, "state_after": {"a": big},
        "assertions": [{"path": "a", "expected": big}] * 50}))
    assert check["passed"] is True
    first = check["details"]["assertions"][0]
    assert first["before"]["truncated"] is True
    assert first["before"]["length"] == 200_000
    assert "sha256" in first["before"]
    assert check["details"]["assertions_count"] == 50


def test_state_diff_assertion_count_capped_inconclusive():
    check = one_check(crit("state_diff", {
        "state_before": {"a": 1}, "state_after": {"a": 1},
        "assertions": [{"path": "a", "expected": 1}] * 101}))
    assert check["details"]["inconclusive"] is True
    assert "cap" in check["evidence"]


def test_bound_details_scrubs_after_truncation():
    details = {"blob": "api_key=supersecretvalue " + "y" * 500_000,
               "items": [{"v": "z" * 10_000}] * 500}
    bounded = bound_details(details)
    assert len(json.dumps(bounded).encode()) <= 49152
    assert "supersecretvalue" not in json.dumps(bounded)


def test_summarize_value_containers():
    summary = summarize_value(list(range(10_000)))
    assert summary["truncated"] is True and summary["length"] == 10_000
    assert len(summary["items"]) == 20
    assert summarize_value({"a": 1}) == {"a": 1}


def test_file_hash_expected_truncated():
    check = one_check(
        crit("file_hash", {"path": "d.txt", "sha256": "a" * 100_000}),
        {"files": {"d.txt": "hello"}})
    assert check["passed"] is False
    assert check["details"]["expected_length"] == 100_000
    assert len(check["details"]["expected"]) <= 256


def test_function_exists_defined_list_capped():
    code = "\n".join(f"def fn{i}():\n    pass" for i in range(500))
    check = one_check(
        crit("function_exists", {"path": "m.py", "function": "fn499"}),
        {"files": {"m.py": code}})
    assert check["passed"] is True
    assert len(check["details"]["defined"]) == 50
    assert check["details"]["defined_count"] == 500


def test_diff_scope_lists_capped_with_counts():
    diff = "".join(
        f"--- a/src/f{i}.py\n+++ b/src/f{i}.py\n@@ -1 +1 @@\n-x\n+y\n"
        for i in range(200))
    check = one_check(
        crit("diff_scope", {"allowed_paths": ["src"]}),
        {"files": {}, "diff": diff})
    assert check["passed"] is True
    assert check["details"]["touched_count"] == 200
    assert len(check["details"]["touched"]) == 50


def test_diff_scope_allowed_count_capped():
    check = one_check(
        crit("diff_scope", {"allowed_paths": [f"d{i}" for i in range(201)]}),
        {"files": {}, "diff": "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n"})
    assert check["details"]["inconclusive"] is True


def test_network_details_summarized():
    nodes = [{"id": f"n{i}", "type": "host", "zone": "internal",
              "ip": f"10.0.0.{i + 1}"} for i in range(60)]
    links = [{"a": f"n{i}", "b": f"n{j}"}
             for i in range(60) for j in range(i + 1, 60)]
    rules = [{"id": f"r{i}", "src": "any", "dst": "any", "action": "deny",
              "protocol": "tcp", "port": 1000 + i} for i in range(500)]
    topology = {"nodes": nodes, "links": links, "acl_rules": rules,
                "routes": [], "vlans": []}
    result = verify_network_change(
        topology, {}, [{"id": "p", "type": "forbidden_path",
                        "src": "n0", "dst": "n59"}])
    assert result["details"]["after_topology"]["summarized"] is True
    assert result["details"]["after_topology"]["acl_rule_count"] == 500
    assert len(json.dumps(result["details"]).encode()) < 65536
    check = one_check(
        crit("network_policy", {"topology": topology, "policies": [
            {"id": "p", "type": "forbidden_path", "src": "n0", "dst": "n59"}]}))
    assert check["details"]["network_details"]["after_topology"][
        "summarized"] is True
    assert check["details"]["blast_radius"]["gained_count"] == 0


# ---------------------------------------------------------------- quadratic scans

def test_function_exists_whitespace_file_fast():
    content = " " * (512 * 1024)
    start = time.monotonic()
    check = one_check(
        crit("function_exists", {"path": "a.js", "function": "foo"}),
        {"files": {"a.js": content}})
    assert time.monotonic() - start < 2.0
    assert check["passed"] is False


def test_function_exists_token_scan_forms():
    cases = [
        ("function loadUser() {}\n", True),
        ("const loadUser = async () => {};\n", True),
        ("func (s *Svc) loadUser() {}\n", True),
        ("public static void loadUser() {}\n", True),
        ("x = loadUser();\n", False),
        ("obj.loadUser();\n", False),
    ]
    for code, expected in cases:
        check = one_check(
            crit("function_exists", {"path": "a.js", "function": "loadUser"}),
            {"files": {"a.js": code}})
        assert check["passed"] is expected, code


def test_diff_evil_header_fast():
    evil = "diff --git " + " ".join(["a/x"] + ["b/../evil"] * 8000) + "\n"
    assert len(evil) > 80_000
    start = time.monotonic()
    try:
        diff_paths(evil)
        raise AssertionError("evil header must not parse")
    except PatchError:
        pass
    assert time.monotonic() - start < 2.0


def test_diff_paths_dedupe_and_spaces():
    diff = ("diff --git a/my file.txt b/my file.txt\n"
            "--- a/my file.txt\n+++ b/my file.txt\n"
            "@@ -1 +1 @@\n-old\n+new\n"
            "--- a/my file.txt\n+++ b/my file.txt\n"
            "@@ -1 +1 @@\n-new\n+newer\n")
    assert diff_paths(diff) == ["my file.txt"]


def test_allowed_paths_fast_paths_and_glob_budget():
    matcher = AllowedPaths(["src", "docs/readme.md", "*.md"])
    assert matcher.matches("src/deep/app.py")
    assert matcher.matches("docs/readme.md")
    assert matcher.matches("notes/today.md")
    assert not matcher.matches("src2/app.py")
    evil = AllowedPaths(["*a" * 20])  # too many stars: never matches
    assert evil.invalid_globs == 1
    assert not evil.matches("a" * 500)
    budgeted = AllowedPaths(["*.py"], glob_budget=3)
    for i in range(10):
        budgeted.matches(f"f{i}.txt")
    assert budgeted.budget_exceeded is True


# ---------------------------------------------------------------- network budget/caps

def _complete_topology(rules, vlans=False):
    nodes = [{"id": f"n{i}", "type": "host", "zone": "internal",
              "ip": f"10.0.0.{i + 1}"} for i in range(60)]
    if vlans:
        for node in nodes:
            node["vlans"] = list(range(50))
    links = [{"a": f"n{i}", "b": f"n{j}"}
             for i in range(60) for j in range(i + 1, 60)]
    return {"nodes": nodes, "links": links, "acl_rules": rules,
            "routes": [], "vlans": []}


def test_network_benign_max_fast():
    rules = [{"id": f"r{i}", "src": "any", "dst": "any", "action": "deny",
              "protocol": "tcp", "port": 1000 + i} for i in range(500)]
    start = time.monotonic()
    result = verify_network_change(
        _complete_topology(rules), {},
        [{"id": "p", "type": "forbidden_path", "src": "n0", "dst": "n59"}])
    assert time.monotonic() - start < 5.0
    assert result["before_reachable"] == 60 * 59


def test_network_budget_exceeded_is_inconclusive():
    rules = [{"id": f"r{i}", "src": "any", "dst": "any", "action": "deny",
              "protocol": "tcp", "port": 1000 + i,
              "device": f"n{i % 60}"} for i in range(500)]
    topology = _complete_topology(rules, vlans=True)
    start = time.monotonic()
    result = verify_network_change(
        topology, {}, [{"id": "p", "type": "forbidden_path",
                        "src": "n0", "dst": "n59"}], time_budget=0.05)
    assert time.monotonic() - start < 5.0
    assert result["passed"] is False
    assert result["details"]["budget_exceeded"] is True
    assert result["details"]["invalid_input"] is True


def test_network_spec_and_vlan_caps_flagged():
    topology = {
        "nodes": [
            {"id": "a", "type": "host", "zone": "internal",
             "ip": "10.0.0.1", "vlans": list(range(500))},
            {"id": "b", "type": "host", "zone": "internal", "ip": "10.0.0.2"},
        ],
        "links": [{"a": "a", "b": "b"}],
        "acl_rules": [{"id": "r", "src": [f"n{i}" for i in range(100)],
                       "dst": "any", "action": "deny"}],
        "routes": [{"device": "a",
                    "dst_network": [f"10.0.{i}.0/24" for i in range(100)],
                    "next_hop": "b"}],
        "vlans": [],
    }
    result = verify_network_change(topology, {}, [])
    assert result["details"]["invalid_input"] is True
    assert result["details"]["warnings_count"] >= 2
    assert len(result["details"]["warnings"]) <= 20


def test_network_ops_many_fast_no_deepcopy_explosion():
    topology = _complete_topology([])
    ops = [{"op": "add_acl", "value": [
        {"id": f"x{i}", "src": "any", "dst": "any", "action": "deny",
         "protocol": "tcp", "port": 2000 + i}]} for i in range(400)]
    start = time.monotonic()
    verify_network_change(topology, {"ops": ops}, [])
    assert time.monotonic() - start < 5.0


def test_parse_cli_caps():
    change = parse_cli("x" * 100_000)
    assert change["unparsed"]
    change = parse_cli("\n".join(["access-list X deny ip any any"] * 3000))
    assert any("lines" in line for line in change["unparsed"])
    assert len(change["ops"]) <= 2000


# ---------------------------------------------------------------- mixed CLI

def _line_topology():
    return {
        "nodes": [
            {"id": "internet", "type": "internet", "zone": "internet",
             "ip": "203.0.113.1"},
            {"id": "fw", "type": "firewall", "zone": "dmz", "ip": "10.0.0.1"},
            {"id": "db", "type": "server", "zone": "database",
             "ip": "10.0.3.10"},
            {"id": "app", "type": "server", "zone": "internal",
             "ip": "10.0.2.10"},
        ],
        "links": [{"a": "internet", "b": "fw"}, {"a": "fw", "b": "db"},
                  {"a": "fw", "b": "app"}],
        "acl_rules": [], "routes": [], "vlans": [],
    }


def test_mixed_cli_and_structured_both_applied():
    # Structured denies internet->db; CLI denies internet->app.
    # Both must take effect (CLI last), neither silently ignored.
    change = {
        "add_acl": [{"id": "s1", "src": "internet", "dst": "database",
                     "action": "deny"}],
        "cli": "access-list X deny ip internet internal",
    }
    policies = [
        {"id": "no-db", "type": "forbidden_path",
         "src": "internet", "dst": "database"},
        {"id": "no-app", "type": "forbidden_path",
         "src": "internet", "dst": "internal"},
    ]
    result = network_adapter.verify_network_change(
        _line_topology(), change, policies)
    assert result["passed"] is True, result
    assert not result.get("error")


def test_mixed_cli_and_ops_both_applied():
    change = {
        "ops": [{"op": "add_acl", "value": [
            {"id": "s1", "src": "internet", "dst": "database",
             "action": "deny"}]}],
        "cli": "access-list X deny ip internet internal",
    }
    policies = [
        {"id": "no-db", "type": "forbidden_path",
         "src": "internet", "dst": "database"},
        {"id": "no-app", "type": "forbidden_path",
         "src": "internet", "dst": "internal"},
    ]
    result = network_adapter.verify_network_change(
        _line_topology(), change, policies)
    assert result["passed"] is True, result


def test_mixed_cli_non_string_inconclusive():
    result = network_adapter.verify_network_change(
        _line_topology(), {"add_acl": [], "cli": 123}, [])
    assert result.get("error")


# ---------------------------------------------------------------- sandbox

def test_sandbox_background_grandchild_killed(tmp_path):
    result = run_command("(sleep 0.4; touch marker) & echo done",
                         tmp_path, timeout=5)
    assert result.exit_code == 0
    time.sleep(0.8)
    assert not (tmp_path / "marker").exists()


def test_sandbox_fractional_timeout_honoured(tmp_path):
    start = time.monotonic()
    result = run_command("sleep 5", tmp_path, timeout=0.3)
    elapsed = time.monotonic() - start
    assert result.timed_out is True
    assert elapsed < 1.5  # not rounded up to 1s+ or truncated to 0


def test_sandbox_nproc_limit_set(tmp_path):
    if os.name != "posix":
        return
    result = run_command(
        f"{sys.executable} -c \"import resource;"
        "print(resource.getrlimit(resource.RLIMIT_NPROC)[0])\"",
        tmp_path, timeout=10)
    assert result.exit_code == 0, result.stderr
    assert int(result.stdout.strip()) <= 1024


# ---------------------------------------------------------------- regex worker

def test_regex_worker_scrubbed_env_isolated(monkeypatch):
    captured = {}
    real_popen = verifiers.subprocess.Popen

    def fake_popen(argv, **kwargs):
        captured["argv"] = argv
        captured.update(kwargs)
        return real_popen(argv, **kwargs)

    monkeypatch.setenv("AVE_TEST_SECRET", "should-not-leak")
    monkeypatch.setattr(verifiers.subprocess, "Popen", fake_popen)
    assert verifiers._regex_search("foo", "a foo b") is True
    assert "-I" in captured["argv"]
    assert "AVE_TEST_SECRET" not in captured["env"]
    assert captured["cwd"]


# ---------------------------------------------------------------- verdict defence

def test_decide_verdict_non_dict_details():
    checks = [
        {"passed": True, "required": True, "kind": "x", "details": "junk"},
        {"passed": False, "required": True, "kind": "y", "details": [1, 2]},
        {"passed": True, "required": False, "kind": "z", "details": None},
        "not-a-check",
        None,
    ]
    verdict, score, _reason = decide_verdict(checks)
    assert verdict in ("inconclusive", "partially_verified", "refuted")
    assert 0.0 <= score <= 1.0
    assert compute_score(checks) >= 0.0
    assert decide_verdict("junk")[0] == "inconclusive"
    assert decide_verdict(None)[0] == "inconclusive"
