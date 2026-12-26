"""Regression tests for audit round 3 (fail-open verdict holes,
cancellation, queue/import atomicity, network semantics, sandbox)."""
from __future__ import annotations

import hashlib
import threading
import time

import pytest

from app.network import (apply_change, evaluate_policies, parse_cli,
                         reachable, verify_network_change)
from app.patch_apply import PatchError, apply_diff_to_files, diff_paths, parse_diff
from app.reliability import leaderboard, pass_at_k, pass_pow_k, trial_stats
from app.sandbox import materialize_workspace, run_command
from app.verifiers import VerifyOptions, run_checks
from conftest import make_agent, make_claim, verify_and_wait, wait_verification


def crit(kind, config=None, **kw):
    return {"id": "c1", "kind": kind, "description": kind,
            "config": config or {}, "required": kw.get("required", True),
            "contradiction": kw.get("contradiction", False)}


def one(criteria, artifacts, options=None):
    checks, _ = run_checks(criteria, artifacts, options or VerifyOptions())
    return checks[0]


# ---------------------------------------------------------------- diff

def test_diff_binary_mode_rename_visible_to_scope():
    binary = ("diff --git a/img.png b/img.png\n"
              "Binary files a/img.png and b/img.png differ\n")
    assert diff_paths(binary) == ["img.png"]
    check = one([crit("diff_scope", {"allowed_paths": ["src"]})],
                {"diff": binary})
    assert check["passed"] is False
    mode = ("diff --git a/run.sh b/run.sh\nold mode 100644\n"
            "new mode 100755\n")
    assert diff_paths(mode) == ["run.sh"]
    rename = ("diff --git a/old.py b/new.py\nsimilarity index 100%\n"
              "rename from old.py\nrename to new.py\n")
    assert set(diff_paths(rename)) == {"old.py", "new.py"}
    assert apply_diff_to_files({"old.py": "x\n"}, rename) == {"new.py": "x\n"}


def test_diff_garbage_and_nonstring_not_verified():
    with pytest.raises(PatchError):
        parse_diff("trust me, only src changed")
    check = one([crit("diff_scope", {"allowed_paths": ["src"]})],
                {"diff": "garbage!!"})
    assert check["passed"] is False
    check = one([crit("diff_scope", {"allowed_paths": ["src"]})],
                {"diff": 12345})
    assert check["details"].get("inconclusive") is True
    check = one([crit("diff_scope", {"allowed_paths": ["src"]})],
                {"diff": ""})
    assert check["details"].get("inconclusive") is True  # not vacuous pass


def test_diff_symlink_not_materialised():
    diff = ("diff --git a/link b/link\nnew file mode 120000\n"
            "--- /dev/null\n+++ b/link\n@@ -0,0 +1 @@\n+/etc/passwd\n")
    assert diff_paths(diff) == ["link"]
    with pytest.raises(PatchError):
        apply_diff_to_files({}, diff)
    with materialize_workspace({}, diff) as ws:
        assert ws.diff_error and not ws.exists("link")


def test_patch_transitions_fail_closed():
    create = "--- /dev/null\n+++ b/a.txt\n@@ -0,0 +1 @@\n+hi\n"
    with pytest.raises(PatchError):  # create over existing
        apply_diff_to_files({"a.txt": "old\n"}, create)
    delete = "--- a/a.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-hi\n"
    with pytest.raises(PatchError):  # delete nonexistent
        apply_diff_to_files({}, delete)
    with pytest.raises(PatchError):  # delete wrong content
        apply_diff_to_files({"a.txt": "bye\n"}, delete)
    rename = ("diff --git a/a.txt b/b.txt\nsimilarity index 100%\n"
              "rename from a.txt\nrename to b.txt\n")
    with pytest.raises(PatchError):  # rename onto existing
        apply_diff_to_files({"a.txt": "1", "b.txt": "2"}, rename)
    lying = "--- a/a.txt\n+++ b/a.txt\n@@ -1,5 +1,5 @@\n-x\n+y\n"
    with pytest.raises(PatchError):  # lying hunk counts
        parse_diff(lying)
    modify_missing = "--- a/ghost.txt\n+++ b/ghost.txt\n@@ -1 +1 @@\n-x\n+y\n"
    with pytest.raises(PatchError):
        apply_diff_to_files({}, modify_missing)


def test_diff_traversal_never_applied():
    diff = "--- a/../evil.txt\n+++ b/../evil.txt\n@@ -1 +1 @@\n-x\n+y\n"
    with materialize_workspace({"a.txt": "x\n"}, diff) as ws:
        assert ws.diff_error and not ws.diff_applied
        assert not (ws.root.parent / "evil.txt").exists()


def test_diff_quoted_and_space_paths_and_crlf():
    diff = ('--- "a/my file.txt"\n+++ "b/my file.txt"\n'
            "@@ -1 +1 @@\n-old\n+new\n")
    assert diff_paths(diff) == ["my file.txt"]
    assert apply_diff_to_files({"my file.txt": "old\n"}, diff) == \
        {"my file.txt": "new\n"}
    crlf = "line1\r\nline2\r\n"
    check = one([crit("file_contains",
                      {"path": "a.txt", "contains": "line1\r\nline2"})],
                {"files": {"a.txt": crlf}})
    assert check["passed"] is True
    digest = hashlib.sha256(crlf.encode()).hexdigest()
    check = one([crit("file_hash", {"path": "a.txt", "sha256": digest})],
                {"files": {"a.txt": crlf}})
    assert check["passed"] is True


# ---------------------------------------------------------------- regex / sandbox

def test_regex_catastrophic_killed_quickly():
    start = time.monotonic()
    check = one([crit("file_contains",
                      {"path": "a.txt", "contains": "(a+)+$",
                       "regex": True})],
                {"files": {"a.txt": "a" * 40 + "!"}})
    elapsed = time.monotonic() - start
    assert check["details"].get("inconclusive") is True
    assert elapsed < 8


def test_sandbox_streaming_output_cap(tmp_path):
    result = run_command(
        "python -c \"import sys; sys.stdout.write('x' * 5000000)\"",
        tmp_path, timeout=30)
    assert result.exit_code == 0
    assert result.truncated is True
    assert len(result.stdout) < 100000


def test_sandbox_cancel_kills_command(tmp_path):
    cancel = threading.Event()
    threading.Timer(0.3, cancel.set).start()
    start = time.monotonic()
    result = run_command("sleep 30", tmp_path, timeout=60,
                         cancel_event=cancel)
    assert result.cancelled is True
    assert time.monotonic() - start < 10


def test_file_contains_empty_needle_and_js_comment():
    check = one([crit("file_contains", {"path": "a.txt", "contains": ""})],
                {"files": {"a.txt": "anything"}})
    assert check["details"].get("inconclusive") is True
    check = one([crit("function_exists",
                      {"path": "a.js", "function": "fetchUser"})],
                {"files": {"a.js": "// function fetchUser() {}\n"
                                   "const s = 'function fetchUser()';\n"}})
    assert check["passed"] is False


def test_state_diff_strict_and_vacuous():
    check = one([crit("state_diff", {"assertions": [
        {"path": "flag", "expected": 1}]})],
        {"state_before": {"flag": False}, "state_after": {"flag": True}})
    assert check["passed"] is False  # True != 1
    check = one([crit("state_diff", {"assertions": [{"path": "x"}]})],
                {"state_before": {"x": 1}, "state_after": {"x": 1}})
    assert check["passed"] is False  # vacuous assertion
    check = one([crit("state_diff", {"assertions": [
        {"path": "missing", "unchanged": True}]})],
        {"state_before": {}, "state_after": {}})
    assert check["passed"] is False


def test_json_path_numeric_dict_key():
    from app.verifiers import json_path_get
    assert json_path_get({"0": "zero"}, "$.0") == (True, "zero")
    assert json_path_get(["a", "b"], "$.1") == (True, "b")


def test_command_exit_alias_and_float_rejected():
    check = one([crit("command_exit",
                      {"command": "python -c \"raise SystemExit(3)\"",
                       "expected_exit": 3})], {"files": {}})
    assert check["passed"] is True
    check = one([crit("command_exit",
                      {"command": "true", "expected_exit_code": 0.0})],
                {"files": {}})
    assert check["details"].get("inconclusive") is True


def test_http_host_header_override_blocked():
    check = one([crit("http_status",
                      {"url": "http://example.com/",
                       "headers": {"Host": "127.0.0.1"}})], {})
    assert check["details"].get("inconclusive") is True


# ---------------------------------------------------------------- network

def topo(nodes, links, rules=None, routes=None, vlans=None, **kw):
    return {"nodes": nodes, "links": links, "acl_rules": rules or [],
            "routes": routes or [], "vlans": vlans or [], **kw}


LINE = topo(
    [{"id": "internet", "type": "internet", "zone": "internet"},
     {"id": "fw", "type": "firewall", "zone": "dmz"},
     {"id": "db", "type": "server", "zone": "database", "ip": "10.0.3.10"}],
    [{"a": "internet", "b": "fw"}, {"a": "fw", "b": "db"}])


def test_network_invalid_port_not_any_port():
    rules = [{"id": "r1", "src": "internet", "dst": "db",
              "action": "deny", "port": "htps"}]
    result = verify_network_change(
        topo(LINE["nodes"], LINE["links"], rules), {}, [])
    assert result["passed"] is False
    assert result["details"]["invalid_input"] is True
    # The invalid deny must not block other ports either (no-match).
    assert reachable(topo(LINE["nodes"], LINE["links"], rules),
                     "internet", "db", port=443, protocol="tcp") is True


def test_network_service_name_and_policy_port_forms():
    rules = [{"id": "r1", "src": "internet", "dst": "db",
              "action": "deny", "protocol": "tcp", "port": "eq https"}]
    t = topo(LINE["nodes"], LINE["links"], rules)
    assert reachable(t, "internet", "db", port=443, protocol="tcp") is False
    assert reachable(t, "internet", "db", port=80, protocol="tcp") is True
    for port in ("eq 443", "440-450", [443, 8443]):
        violations = evaluate_policies(t, [{
            "id": "p", "type": "required_path", "src": "internet",
            "dst": "db", "port": port, "protocol": "tcp"}])
        # 443 is denied but the range/list forms have other ports open.
        if port == "eq 443":
            assert violations
        else:
            assert not violations


def test_network_blackhole_longest_prefix():
    routes = [{"device": "fw", "dst_network": "0.0.0.0/0",
               "next_hop": "internet"},
              {"device": "fw", "dst_network": "10.0.3.0/24",
               "next_hop": "Null0"}]
    t = topo(LINE["nodes"], LINE["links"], routes=routes)
    assert reachable(t, "internet", "db") is False
    routes.reverse()  # order must not matter, prefix length does
    t = topo(LINE["nodes"], LINE["links"], routes=routes)
    assert reachable(t, "internet", "db") is False


def test_network_standard_acl_and_hostname_attribution():
    change = parse_cli(
        "hostname fw\n"
        "ip access-list standard BLOCKDB\n"
        " deny host 10.0.3.10\n"
        " permit any\n")
    rules = change["add_acl"]
    assert rules[0]["dst"] == "any" and rules[0]["device"] == "fw"
    # Standard ACL filters on source: internet->db source is internet,
    # so this does not block; a source-matching standard ACL does.
    change2 = {"cli": "hostname fw\naccess-list 10 deny internet\n"}
    result = verify_network_change(LINE, change2, [])
    assert result["details"]["invalid_input"] is False
    changed = apply_change(LINE, change2)
    assert reachable(changed, "internet", "db") is False


def test_network_cli_order_add_then_remove():
    cli = ("access-list X deny ip internet database\n"
           "no access-list X deny ip internet database\n")
    changed = apply_change(LINE, {"cli": cli})
    assert reachable(changed, "internet", "db") is True
    cli2 = ("no access-list X\n"
            "access-list X deny ip internet database\n")
    changed = apply_change(LINE, {"cli": cli2})
    assert reachable(changed, "internet", "db") is False


def test_network_protocol_numbers_and_icmp_type():
    rules = [{"id": "r", "src": "internet", "dst": "db", "action": "deny",
              "protocol": 1, "icmp_type": "echo"}]
    t = topo(LINE["nodes"], LINE["links"], rules)
    assert reachable(t, "internet", "db", protocol="icmp",
                     icmp_type=8) is False
    assert reachable(t, "internet", "db", protocol="icmp",
                     icmp_type=0) is True
    assert reachable(t, "internet", "db", protocol="tcp", port=443) is True


def test_network_zone_case_wildcard_and_strict_bool():
    rules = [{"id": "r", "src": "zone:INTERNET", "dst": "Database",
              "action": "deny"}]
    assert reachable(topo(LINE["nodes"], LINE["links"], rules),
                     "internet", "db") is False
    # Non-contiguous wildcard matches exactly the masked bits.
    rules = [{"id": "r", "src": "any", "dst": "10.0.0.10 0.0.255.0",
              "action": "deny"}]
    assert reachable(topo(LINE["nodes"], LINE["links"], rules),
                     "internet", "db") is False
    # ACL wildcard 0.0.0.0 is a host, not "any".
    rules = [{"id": "r", "src": "any", "dst": "0.0.0.0 0.0.0.0",
              "action": "deny"}]
    assert reachable(topo(LINE["nodes"], LINE["links"], rules),
                     "internet", "db") is True
    result = verify_network_change(
        topo(LINE["nodes"], LINE["links"], default_deny="false"), {}, [])
    assert result["details"]["invalid_input"] is True


def test_network_typo_device_action_invalid_cidr():
    for rules in (
            [{"id": "r", "src": "internet", "dst": "db",
              "action": "deny", "device": "fw-typo"}],
            [{"id": "r", "src": "internet", "dst": "db",
              "action": "denny"}],
            [{"id": "r", "src": "10.0.0.0/33", "dst": "db",
              "action": "deny"}]):
        result = verify_network_change(
            topo(LINE["nodes"], LINE["links"], rules), {}, [])
        assert result["passed"] is False
        assert result["details"]["invalid_input"] is True


def test_network_hairpin_vlan_no_switch_revisit():
    # pc10 - sw - router - sw - pc20 would need to revisit the switch.
    t = topo(
        [{"id": "pc10", "type": "host", "vlan": 10},
         {"id": "pc20", "type": "host", "vlan": 20},
         {"id": "sw", "type": "switch"},
         {"id": "r", "type": "router"}],
        [{"a": "pc10", "b": "sw"}, {"a": "pc20", "b": "sw"},
         {"a": "sw", "b": "r"}])
    assert reachable(t, "pc10", "pc20") is False
    # A proper routed path through two switches still works.
    t2 = topo(
        [{"id": "pc10", "type": "host", "vlan": 10},
         {"id": "pc20", "type": "host", "vlan": 20},
         {"id": "sw1", "type": "switch"}, {"id": "sw2", "type": "switch"},
         {"id": "r", "type": "router"}],
        [{"a": "pc10", "b": "sw1"}, {"a": "sw1", "b": "r"},
         {"a": "r", "b": "sw2"}, {"a": "sw2", "b": "pc20"}])
    assert reachable(t2, "pc10", "pc20") is True


def test_network_perf_60_nodes_500_rules():
    nodes = [{"id": f"n{i}", "type": "host", "zone": "internal",
              "ip": f"10.0.0.{i + 1}"} for i in range(60)]
    links = [{"a": f"n{i}", "b": f"n{i + 1}"} for i in range(59)]
    rules = [{"id": f"r{i}", "src": f"n{i % 60}", "dst": f"n{(i * 7) % 60}",
              "action": "deny", "protocol": "tcp", "port": 1000 + i}
             for i in range(500)]
    start = time.monotonic()
    result = verify_network_change(topo(nodes, links, rules), {}, [])
    elapsed = time.monotonic() - start
    assert result["before_reachable"] > 0
    assert elapsed < 5, f"60 nodes/500 rules took {elapsed:.1f}s"


def test_network_policy_id_honoured():
    artifacts = {"network": {
        "topology": LINE, "change": {},
        "policies": [
            {"id": "ok", "type": "required_path", "src": "internet",
             "dst": "fw"},
            {"id": "bad", "type": "forbidden_path", "src": "internet",
             "dst": "db"}]}}
    check = one([crit("network_policy", {"policy_id": "ok"})], artifacts)
    assert check["passed"] is True
    check = one([crit("network_policy", {"policy_id": "missing"})], artifacts)
    assert check["details"].get("inconclusive") is True
    # Reachability forwards protocol.
    check = one([crit("network_reachability",
                      {"src": "internet", "dst": "db", "protocol": "tcp",
                       "port": 443, "expected_reachable": True})], artifacts)
    assert check["passed"] is True


# ---------------------------------------------------------------- reliability

def test_reliability_edges():
    assert pass_at_k(5, 99, 3) == 1.0       # c clamped to n
    assert pass_pow_k(5, 99, 3) == 1.0
    assert pass_at_k(0, 0, 3) == 0.0
    assert pass_at_k(5, 2, 0) == pytest.approx(0.4)  # k clamped to 1
    stats = trial_stats([True, 1, "true", False])
    assert stats["trials"] == 2 and stats["successes"] == 1
    entries = [{"name": "b", "agent_id": "2", "reliability": float("nan")},
               {"name": "a", "agent_id": "1", "reliability": 0.5}]
    ranked = leaderboard(entries)
    assert ranked[0]["name"] == "a"
    assert "rank" not in entries[0]  # input not mutated


# ---------------------------------------------------------------- API

def test_patch_null_and_extra_fields_422(client):
    agent = make_agent(client)
    assert client.patch(f"/agents/{agent['id']}",
                        json={"name": None}).status_code == 422
    assert client.patch(f"/agents/{agent['id']}",
                        json={"bogus": 1}).status_code == 422
    claim = make_claim(client, agent["id"])
    assert client.patch(f"/claims/{claim['id']}",
                        json={"title": None}).status_code == 422
    assert client.get("/claims", params={"offset": 10 ** 9}).status_code == 422


def test_search_like_escaped(client):
    agent = make_agent(client, name="100% Agent")
    make_agent(client, name="Other")
    rows = client.get("/agents", params={"search": "%"}).json()
    assert [r["name"] for r in rows] == ["100% Agent"]


def test_bulk_delete_duplicate_ids(client):
    agent = make_agent(client)
    claim = make_claim(client, agent["id"])
    resp = client.post("/claims/bulk-delete",
                       json={"ids": [claim["id"], claim["id"]],
                             "confirm": True})
    assert resp.json()["deleted_count"] == 1
    assert resp.json()["missing"] == []


def test_unconfirmed_verify_requires_override(client):
    agent = make_agent(client)
    claim = make_claim(client, agent["id"],
                       criteria=[crit("file_exists", {"path": "a.txt"})],
                       artifacts={"files": {"a.txt": "x"}},
                       confirmed=False)
    resp = client.post(f"/claims/{claim['id']}/verify", json={})
    assert resp.status_code == 409
    resp = client.post(f"/claims/{claim['id']}/verify",
                       json={"allow_unconfirmed": True})
    assert resp.status_code == 202
    assert wait_verification(client, resp.json()["id"])["verdict"] == "verified"


def test_cancel_running_verification(client):
    agent = make_agent(client)
    claim = make_claim(
        client, agent["id"],
        criteria=[crit("command_exit",
                       {"command": "sleep 30", "timeout_seconds": 60})],
        artifacts={"files": {}})
    resp = client.post(f"/claims/{claim['id']}/verify", json={})
    vid = resp.json()["id"]
    deadline = time.time() + 10
    while time.time() < deadline:
        if client.get(f"/verifications/{vid}").json()["status"] == "running":
            break
        time.sleep(0.05)
    start = time.monotonic()
    client.post(f"/verifications/{vid}/cancel", json={})
    final = wait_verification(client, vid, timeout=15)
    assert final["status"] == "cancelled"
    assert final["verdict"] is None
    assert time.monotonic() - start < 12  # command actually killed


def test_verify_all_truncation_and_unconfirmed(client):
    agent = make_agent(client)
    for i in range(3):
        make_claim(client, agent["id"], title=f"c{i}",
                   criteria=[crit("file_exists", {"path": "a.txt"})],
                   artifacts={"files": {"a.txt": "x"}})
    make_claim(client, agent["id"], title="unconfirmed",
               criteria=[crit("file_exists", {"path": "a.txt"})],
               artifacts={"files": {"a.txt": "x"}}, confirmed=False)
    resp = client.post("/claims/verify-all",
                       json={"agent_id": agent["id"]})
    data = resp.json()
    assert data["count"] == 3
    assert len(data["skipped_unconfirmed"]) == 1
    assert data["truncated"] is False
    assert data["total_matching"] == 4


def test_import_hostile_no_orphans(client):
    before = len(client.get("/agents").json())
    bad = {"format": "ave-claim-bundle/99", "agent": {"name": "X"},
           "claim": {"title": "t"}}
    assert client.post("/claims/import", json=bad).status_code == 422
    bad2 = {"agent": {"name": 12345}, "claim": {"title": "t"}}
    assert client.post("/claims/import", json=bad2).status_code == 422
    bad3 = {"agent": {"name": "New Agent"},
            "claim": {"title": "t", "criteria": [
                {"kind": "nope", "config": {}}]}}
    assert client.post("/claims/import", json=bad3).status_code == 422
    assert len(client.get("/agents").json()) == before  # no orphans


def test_export_import_restores_verifications(client):
    agent = make_agent(client)
    claim = make_claim(client, agent["id"],
                       criteria=[crit("file_exists", {"path": "a.txt"})],
                       artifacts={"files": {"a.txt": "x"}})
    verify_and_wait(client, claim["id"])
    bundle = client.get(f"/claims/{claim['id']}/export").json()
    assert len(bundle["verifications"]) == 1
    resp = client.post("/claims/import", json=bundle)
    assert resp.status_code == 201
    assert resp.json()["imported_verifications"] == 1
    rows = client.get("/verifications",
                      params={"claim_id": resp.json()["id"]}).json()
    assert rows[0]["verdict"] == "verified"


def test_bulk_import_atomic(client):
    good = {"agent": {"name": "Bulk A"}, "claim": {"title": "ok"}}
    bad = {"agent": {"name": "Bulk B"}, "claim": {"title": 42}}
    resp = client.post("/import",
                       json={"format": "ave-export/1",
                             "bundles": [good, bad]})
    assert resp.status_code == 422
    assert "bundles[1]" in resp.json()["detail"]
    names = [a["name"] for a in client.get("/agents").json()]
    assert "Bulk A" not in names  # nothing imported


def test_import_model_mismatch_not_merged(client):
    make_agent(client, name="Same", model="model-1")
    bundle = {"agent": {"name": "Same", "model": "model-2"},
              "claim": {"title": "t"}}
    resp = client.post("/claims/import", json=bundle)
    assert resp.json()["agent_created"] is True
    assert len([a for a in client.get("/agents").json()
                if a["name"] == "Same"]) == 2


def test_seed_concurrent_idempotent(client):
    results = []
    threads = [threading.Thread(
        target=lambda: results.append(client.post("/samples/seed", json={})))
        for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    names = [a["name"] for a in client.get("/agents").json()]
    assert len(names) == len(set(names))


def test_claims_list_lightweight_and_status_filter(client):
    agent = make_agent(client)
    claim = make_claim(client, agent["id"],
                       criteria=[crit("file_exists", {"path": "a.txt"})],
                       artifacts={"files": {"a.txt": "x" * 1000}})
    verify_and_wait(client, claim["id"])
    rows = client.get("/claims", params={"status": "verified"}).json()
    assert len(rows) == 1
    assert "artifacts" not in rows[0]
    assert rows[0]["criteria_count"] == 1
    assert client.get("/claims",
                      params={"status": "refuted"}).json() == []


def test_agents_reliability_sort_before_limit(client):
    # Alphabetically/creation-order last agent is the reliable one;
    # limit=1 with reliability sort must still return it.
    for name in ("Aaa", "Bbb"):
        agent = make_agent(client, name=name)
        claim = make_claim(client, agent["id"],
                           criteria=[crit("file_exists", {"path": "no.txt"})],
                           artifacts={"files": {}})
        verify_and_wait(client, claim["id"])
    agent = make_agent(client, name="Zzz")
    claim = make_claim(client, agent["id"],
                       criteria=[crit("file_exists", {"path": "a.txt"})],
                       artifacts={"files": {"a.txt": "x"}})
    verify_and_wait(client, claim["id"])
    rows = client.get("/agents", params={"sort": "reliability",
                                         "limit": 1}).json()
    assert rows[0]["name"] == "Zzz"


def test_artifact_path_collision_and_long_name(client):
    agent = make_agent(client)
    resp = client.post("/claims", json={
        "agent_id": agent["id"], "title": "t",
        "artifacts": {"files": {"a/b.txt": "1", "./a/b.txt": "2"}}})
    assert resp.status_code == 422
    resp = client.post("/claims", json={
        "agent_id": agent["id"], "title": "t",
        "artifacts": {"files": {"x" * 300 + ".txt": "1"}}})
    assert resp.status_code == 422


def test_markdown_report_escapes_injection(client):
    agent = make_agent(client, name="Evil\n# Forged heading")
    claim = make_claim(
        client, agent["id"], title="T\n## Forged",
        criteria=[crit("file_contains",
                       {"path": "a.txt", "contains": "```\n# forged"})],
        artifacts={"files": {"a.txt": "```\n# forged\n"}})
    v = verify_and_wait(client, claim["id"])
    md = client.get(f"/verifications/{v['id']}/report.md").text
    assert "\n# Forged heading" not in md
    assert "\n## Forged" not in md
    # Evidence fence must be longer than the ``` inside the evidence.
    assert "````" in md


def test_retry_preserves_options(client):
    agent = make_agent(client)
    claim = make_claim(client, agent["id"],
                       criteria=[crit("file_exists", {"path": "a.txt"})],
                       artifacts={"files": {"a.txt": "x"}})
    resp = client.post(f"/claims/{claim['id']}/verify",
                       json={"allow_private_targets": True, "repeat": 2})
    v = wait_verification(client, resp.json()["id"])
    resp = client.post(f"/verifications/{v['id']}/retry", json={})
    assert resp.status_code == 202
    retried = wait_verification(client, resp.json()["id"])
    assert retried["options"]["allow_private_targets"] is True
    assert retried["repeat"] == 2


def test_host_guard_allowed_hosts_env(client, monkeypatch):
    # Proxied Compose requests arrive with Host: backend:8000.
    assert client.get("/health", headers={"host": "backend:8000"}).status_code == 403
    monkeypatch.setenv("AVE_ALLOWED_HOSTS", "backend")
    assert client.get("/health", headers={"host": "backend:8000"}).status_code == 200
    assert client.get("/health", headers={"host": "evil.example"}).status_code == 403


def test_verify_all_truncated_flag(client, monkeypatch):
    import app.routers.claims as claims_router
    monkeypatch.setattr(claims_router, "MAX_VERIFY_ALL", 2)
    agent = make_agent(client)
    for i in range(3):
        make_claim(client, agent["id"], title=f"t{i}",
                   criteria=[crit("file_exists", {"path": "a.txt"})],
                   artifacts={"files": {"a.txt": "x"}})
    data = client.post("/claims/verify-all",
                       json={"agent_id": agent["id"]}).json()
    assert data["count"] == 2
    assert data["truncated"] is True
    assert data["total_matching"] == 3


def test_http_slow_drip_deadline_and_json_status():
    import http.server

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path == "/drip":
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                for _ in range(50):
                    self.wfile.write(b"x")
                    self.wfile.flush()
                    time.sleep(0.2)
            else:
                body = b'{"version": "2.0"}'
                self.send_response(500)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    try:
        options = VerifyOptions(allow_private_targets=True)
        start = time.monotonic()
        check = one([crit("http_status",
                          {"url": f"http://127.0.0.1:{port}/drip",
                           "timeout_seconds": 1})], {}, options)
        assert time.monotonic() - start < 6
        assert check["passed"] is False
        # Non-2xx JSON does not verify the claimed state.
        check = one([crit("http_json_path",
                          {"url": f"http://127.0.0.1:{port}/err",
                           "json_path": "$.version",
                           "expected": "2.0"})], {}, options)
        assert check["passed"] is False
        check = one([crit("http_json_path",
                          {"url": f"http://127.0.0.1:{port}/err",
                           "json_path": "$.version", "expected": "2.0",
                           "expected_status": 500})], {}, options)
        assert check["passed"] is True
    finally:
        server.shutdown()


def test_benchmark_missing_network_not_100(monkeypatch):
    import app.benchmark as benchmark
    import app.network_adapter as adapter
    monkeypatch.setattr(adapter, "load_network_module", lambda: None)
    result = benchmark.run_benchmark()
    assert result["agreement_percent"] < 100.0
    assert result["network_module_available"] is False
