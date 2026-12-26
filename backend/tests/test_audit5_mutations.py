"""Audit-5 regressions (B1-B3, L1-L4) + mutation-killing value pins.

Expected values were probed against the implementation before being
pinned here; several are deliberately exact (not just sign/shape) so
that off-by-one or weight mutations in reliability, verdict, network
risk/specificity, interval arithmetic and diff-scope matching fail.
"""
import pytest
from fastapi.testclient import TestClient

from app.main import _content_length_exceeds
from app.network import (
    INVALID_PORT,
    _gained_weight,
    _port_intervals,
    _prepare,
    _risk_band,
    _risk_breakdown,
    _spec_specificity,
    _subtract_intervals,
    parse_cli,
    reachable,
)
from app.patch_apply import PatchError, apply_diff_to_files
from app.reliability import (
    agent_stats,
    leaderboard,
    pass_at_k,
    pass_pow_k,
    trial_stats,
)
from app.routers.misc import _database_scheme, redact_database_url
from app.utils import AllowedPaths
from app.verdict import compute_score, decide_verdict
from app.verifiers import CheckContext, VerifyOptions, verify_diff_scope
from conftest import make_agent, make_claim


# ---------------------------------------------------------------------------
# B1: zero-context pure insertion position
# ---------------------------------------------------------------------------

def test_b1_zero_context_insertion_after_line():
    diff = "--- a/a.txt\n+++ b/a.txt\n@@ -1,0 +2 @@\n+inserted\n"
    assert apply_diff_to_files({"a.txt": "one\ntwo\nthree\n"}, diff) == \
        {"a.txt": "one\ninserted\ntwo\nthree\n"}


def test_b1_zero_context_insertion_at_eof_and_start():
    eof = "--- a/a.txt\n+++ b/a.txt\n@@ -2,0 +3,2 @@\n+three\n+four\n"
    assert apply_diff_to_files({"a.txt": "one\ntwo\n"}, eof)["a.txt"] == \
        "one\ntwo\nthree\nfour\n"
    start = "--- a/a.txt\n+++ b/a.txt\n@@ -0,0 +1 @@\n+zero\n"
    assert apply_diff_to_files({"a.txt": "one\n"}, start)["a.txt"] == \
        "zero\none\n"


def test_b1_zero_context_insertion_wrong_new_start_rejected():
    # Inserting after line 1 lands at new line 2, not 1 or 3.
    for header in ("@@ -1,0 +1 @@", "@@ -1,0 +3 @@"):
        diff = f"--- a/a.txt\n+++ b/a.txt\n{header}\n+inserted\n"
        with pytest.raises(PatchError):
            apply_diff_to_files({"a.txt": "one\ntwo\n"}, diff)


def test_b1_insertion_then_later_hunk_offset():
    diff = ("--- a/a.txt\n+++ b/a.txt\n"
            "@@ -1,0 +2 @@\n+inserted\n"
            "@@ -3 +4 @@\n-three\n+THREE\n")
    assert apply_diff_to_files(
        {"a.txt": "one\ntwo\nthree\n"}, diff)["a.txt"] == \
        "one\ninserted\ntwo\nTHREE\n"


# ---------------------------------------------------------------------------
# B2: "\ No newline" applies only to the line it follows
# ---------------------------------------------------------------------------

def test_b2_no_newline_after_removed_keeps_context_newline():
    diff = ("--- a/a.txt\n+++ b/a.txt\n@@ -1,2 +1,2 @@\n"
            " keep\n-old\n\\ No newline at end of file\n+new\n")
    assert apply_diff_to_files({"a.txt": "keep\nold"}, diff)["a.txt"] == \
        "keep\nnew\n"


def test_b2_no_newline_after_removed_keeps_added_newline():
    diff = ("--- a/a.txt\n+++ b/a.txt\n@@ -1 +1,2 @@\n"
            "+added\n-old\n\\ No newline at end of file\n+new\n")
    assert apply_diff_to_files({"a.txt": "old"}, diff)["a.txt"] == \
        "added\nnew\n"


def test_b2_no_newline_after_removed_delete_last_line():
    diff = ("--- a/a.txt\n+++ b/a.txt\n@@ -1,2 +1 @@\n"
            " keep\n-old\n\\ No newline at end of file\n")
    assert apply_diff_to_files({"a.txt": "keep\nold"}, diff)["a.txt"] == \
        "keep\n"


def test_b2_no_newline_after_added_and_context_still_strips():
    added = ("--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n"
             "-old\n+new\n\\ No newline at end of file\n")
    assert apply_diff_to_files({"a.txt": "old\n"}, added)["a.txt"] == "new"
    context = ("--- a/a.txt\n+++ b/a.txt\n@@ -1,2 +1,2 @@\n"
               "-old\n+new\n keep\n\\ No newline at end of file\n")
    assert apply_diff_to_files(
        {"a.txt": "old\nkeep"}, context)["a.txt"] == "new\nkeep"


# ---------------------------------------------------------------------------
# B3: gt/lt/neq port operators
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("spec,expected", [
    ("gt 1024", [(1025, 65535)]),
    ("gt 0", [(1, 65535)]),
    ("gt https", [(444, 65535)]),
    ("lt 1024", [(0, 1023)]),
    ("lt 1", [(0, 0)]),
    ("lt https", [(0, 442)]),
    ("neq 22", [(0, 21), (23, 65535)]),
    ("neq 0", [(1, 65535)]),
    ("neq 65535", [(0, 65534)]),
    ("neq https", [(0, 442), (444, 65535)]),
    # Range/eq parsing still works after the reorder.
    ("8000-8010", [(8000, 8010)]),
    ("range 8000 8010", [(8000, 8010)]),
    ("eq 443", [(443, 443)]),
])
def test_b3_port_operator_intervals(spec, expected):
    assert _port_intervals(spec) == expected


@pytest.mark.parametrize("spec", [
    "gt 65535", "lt 0", "gt 99999", "lt 99999", "neq 99999",
    "gt abc", "lt abc", "neq abc", "gt", "lt", "neq", "gt -1",
    "8010-8000", "range 8010 8000",
])
def test_b3_port_operator_invalid_fails_closed(spec):
    assert _port_intervals(spec) is INVALID_PORT


def _topo(**kw):
    topo = {
        "nodes": [
            {"id": "a", "type": "host", "zone": "internal",
             "ip": "10.0.0.1"},
            {"id": "r", "type": "router", "zone": "internal"},
            {"id": "b", "type": "host", "zone": "database",
             "ip": "10.0.3.5"},
        ],
        "links": [{"a": "a", "b": "r"}, {"a": "r", "b": "b"}],
    }
    topo.update(kw)
    return topo


def test_b3_port_operators_reachability():
    deny_gt = _topo(acl_rules=[{"src": "a", "dst": "b", "action": "deny",
                                "protocol": "tcp", "port": "gt 1024"}])
    assert not reachable(deny_gt, "a", "b", port=1025, protocol="tcp")
    assert reachable(deny_gt, "a", "b", port=1024, protocol="tcp")
    deny_lt = _topo(acl_rules=[{"src": "a", "dst": "b", "action": "deny",
                                "protocol": "tcp", "port": "lt 1024"}])
    assert not reachable(deny_lt, "a", "b", port=1023, protocol="tcp")
    assert not reachable(deny_lt, "a", "b", port=0, protocol="tcp")
    assert reachable(deny_lt, "a", "b", port=1024, protocol="tcp")
    deny_neq = _topo(acl_rules=[{"src": "a", "dst": "b", "action": "deny",
                                 "protocol": "tcp", "port": "neq 22"}])
    assert reachable(deny_neq, "a", "b", port=22, protocol="tcp")
    assert not reachable(deny_neq, "a", "b", port=23, protocol="tcp")
    assert not reachable(deny_neq, "a", "b", port=21, protocol="tcp")


def test_b3_cli_gt_port_clause():
    change = parse_cli("access-list EDGE deny tcp any any gt 1024")
    (rule,) = change["add_acl"]
    assert rule["port"] == "gt 1024"
    assert _port_intervals(rule["port"]) == [(1025, 65535)]


# ---------------------------------------------------------------------------
# L1: CORS preflight vs API-key guard
# ---------------------------------------------------------------------------

def test_l1_preflight_exempt_but_plain_options_guarded(client, monkeypatch):
    monkeypatch.setenv("AVE_API_KEY", "secret-key")
    bare = TestClient(client.app, headers={"X-Requested-With": "fetch"})
    preflight = bare.options("/agents", headers={
        "Origin": "http://localhost:5173",
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type,x-requested-with",
    })
    assert preflight.status_code == 200
    assert preflight.headers["access-control-allow-origin"] == \
        "http://localhost:5173"
    # Non-preflight OPTIONS variants stay guarded.
    assert bare.options("/agents").status_code == 401
    assert bare.options("/agents", headers={
        "Origin": "http://localhost:5173"}).status_code == 401
    assert bare.options("/agents", headers={
        "Access-Control-Request-Method": "POST"}).status_code == 401
    # The actual request after a preflight still needs the key.
    assert bare.post("/agents", json={"name": "X"}, headers={
        "Origin": "http://localhost:5173"}).status_code == 401
    # A disallowed origin is CORS's call (400), not the key guard's.
    assert bare.options("/agents", headers={
        "Origin": "http://evil.example",
        "Access-Control-Request-Method": "POST"}).status_code == 400


# ---------------------------------------------------------------------------
# L2: /settings scheme leak + bare pass= masking
# ---------------------------------------------------------------------------

def test_l2_settings_malformed_database_url_no_leak(client, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "supersecretvalue")
    settings = client.get("/settings").json()
    assert settings["database"]["scheme"] == "unknown"
    assert "supersecretvalue" not in str(settings)


def test_l2_bare_pass_param_masked():
    url = redact_database_url(
        "postgresql://dbhost/ave?pass=shh&sslmode=require")
    assert "shh" not in url and "sslmode=require" in url
    url = redact_database_url(
        "postgresql://dbhost/ave?db_pass=shh&passphrase=shh2&compass=north")
    assert "shh" not in url and "compass=north" in url
    assert _database_scheme("postgresql+psycopg://h/db") == \
        "postgresql+psycopg"
    assert _database_scheme("hunter2:foo") == "unknown"
    assert redact_database_url("hunter2:foo") == "***REDACTED***"


def test_l2_settings_pass_param_masked(client, monkeypatch):
    monkeypatch.setenv(
        "DATABASE_URL", "postgresql://dbhost/ave?pass=shh&sslmode=require")
    settings = client.get("/settings").json()
    assert settings["database"]["scheme"] == "postgresql"
    assert "shh" not in settings["database"]["url"]


# ---------------------------------------------------------------------------
# L3: security headers
# ---------------------------------------------------------------------------

def test_l3_nosniff_everywhere_csp_only_on_downloads(client):
    for path in ("/health", "/agents", "/docs", "/openapi.json"):
        resp = client.get(path)
        assert resp.status_code == 200, path
        assert resp.headers["x-content-type-options"] == "nosniff", path
        assert "content-security-policy" not in resp.headers, path
    agent = make_agent(client)
    claim = make_claim(client, agent["id"])
    for path in ("/export", f"/agents/{agent['id']}/report",
                 f"/agents/{agent['id']}/report.md",
                 f"/claims/{claim['id']}/export"):
        resp = client.get(path)
        assert resp.status_code == 200, path
        assert resp.headers["x-content-type-options"] == "nosniff", path
        assert resp.headers["content-security-policy"] == \
            "default-src 'none'; sandbox", path


def test_l3_guard_rejection_also_has_nosniff(client, monkeypatch):
    monkeypatch.setenv("AVE_API_KEY", "secret-key")
    bare = TestClient(client.app)
    resp = bare.get("/agents")
    assert resp.status_code == 401
    assert resp.headers["x-content-type-options"] == "nosniff"
    resp = bare.get("/export")
    assert resp.status_code == 401
    assert resp.headers["content-security-policy"] == \
        "default-src 'none'; sandbox"


# ---------------------------------------------------------------------------
# L4: huge Content-Length digits
# ---------------------------------------------------------------------------

def test_l4_content_length_digit_guard():
    assert _content_length_exceeds("9" * 5000, 1024) is True
    assert _content_length_exceeds("0" * 5000 + "1", 1024) is False
    assert _content_length_exceeds("1024", 1024) is False
    assert _content_length_exceeds("1025", 1024) is True
    assert _content_length_exceeds("", 1024) is False
    assert _content_length_exceeds("abc", 1024) is False


def test_l4_huge_content_length_header_is_413_not_500(client):
    resp = client.post("/agents", content=b"{}", headers={
        "Content-Type": "application/json",
        "Content-Length": "9" * 5000})
    assert resp.status_code == 413


# ---------------------------------------------------------------------------
# Mutation pins: reliability
# ---------------------------------------------------------------------------

def test_pass_at_k_exact_values():
    # 1 - C(7,3)/C(10,3) = 1 - 35/120; 1 - C(3,3)/C(5,3) = 1 - 1/10.
    assert pass_at_k(10, 3, 3) == pytest.approx(0.7083333333333333)
    assert round(pass_at_k(10, 3, 3), 4) == 0.7083
    assert pass_at_k(5, 2, 3) == pytest.approx(0.9)
    assert pass_pow_k(10, 3, 3) == pytest.approx(1 / 120)
    assert pass_pow_k(5, 4, 2) == pytest.approx(0.6)


def test_pass_at_k_bool_handling():
    # Bools are corrupt counts, cleaned to 0 -- never 1.
    assert pass_at_k(True, True, True) == 0.0
    assert pass_at_k(10, True, 3) == 0.0
    # bool k cleans to 0, then clamps up to k=1: 3/10.
    assert pass_at_k(10, 3, True) == pytest.approx(0.3)


def test_trial_stats_reliability_and_k():
    stats = trial_stats([True, False, True, False, True, False, True])
    assert stats == {"trials": 7, "successes": 4, "k": 3,
                     "reliability": 0.5714, "pass_at_k": 0.9714,
                     "pass_pow_k": 0.1143}
    # k clamps to n; empty input is all zeros with k=0.
    assert trial_stats([True, False], k=5)["k"] == 2
    assert trial_stats([], k=3) == {"trials": 0, "successes": 0, "k": 0,
                                    "reliability": 0.0, "pass_at_k": 0.0,
                                    "pass_pow_k": 0.0}
    # Non-bool entries are not trials at all.
    assert trial_stats([1, 0, "true", True])["trials"] == 1


def test_agent_stats_partially_verified_failed_and_trials():
    stats = agent_stats(total_claims=4, verifications=[
        {"status": "completed", "verdict": "partially_verified",
         "score": 0.5},
        {"status": "completed", "verdict": "verified", "score": True},
        {"status": "completed", "verdict": "refuted", "score": 0.0,
         "repeat_results": [True, 1, "x", False, None]},
        {"status": "running", "verdict": "verified", "score": 1},
    ])
    # partially_verified counts as failed and as a failed trial;
    # bool score is excluded from the average ((0.5+0.0)/2);
    # repeat_results keeps only strict bools ([True, False]).
    assert stats["verified"] == 1
    assert stats["failed"] == 2
    assert stats["trials"] == 4
    assert stats["successes"] == 2
    assert stats["reliability"] == 0.5
    assert stats["average_score"] == 0.25


def test_leaderboard_tiebreak_order():
    entries = [
        {"name": "same", "agent_id": "b", "reliability": 0.8,
         "pass_pow_k": 0.5, "pass_at_k": 0.9, "verified": 10},
        {"name": "same", "agent_id": "a", "reliability": 0.8,
         "pass_pow_k": 0.5, "pass_at_k": 0.9, "verified": 10},
        {"name": "alpha", "agent_id": "z", "reliability": 0.8,
         "pass_pow_k": 0.5, "pass_at_k": 0.9, "verified": 10},
        {"name": "more-verified", "agent_id": "m", "reliability": 0.8,
         "pass_pow_k": 0.5, "pass_at_k": 0.9, "verified": 11},
        {"name": "higher-at", "agent_id": "h", "reliability": 0.8,
         "pass_pow_k": 0.5, "pass_at_k": 0.95, "verified": 0},
        {"name": "higher-pow", "agent_id": "p", "reliability": 0.8,
         "pass_pow_k": 0.6, "pass_at_k": 0, "verified": 0},
        {"name": "higher-rel", "agent_id": "r", "reliability": 0.9,
         "pass_pow_k": 0, "pass_at_k": 0, "verified": 0},
        {"name": "bool-rel", "agent_id": "bool", "reliability": True,
         "pass_pow_k": True, "pass_at_k": True, "verified": True},
    ]
    ranked = leaderboard(entries)
    # reliability > pass^k > pass@k > verified > name > agent_id;
    # bool stats rank as 0, so bool-rel is last despite True == 1.
    assert [(e["name"], e["agent_id"], e["rank"]) for e in ranked] == [
        ("higher-rel", "r", 1), ("higher-pow", "p", 2),
        ("higher-at", "h", 3), ("more-verified", "m", 4),
        ("alpha", "z", 5), ("same", "a", 6), ("same", "b", 7),
        ("bool-rel", "bool", 8),
    ]
    assert all("rank" not in e for e in entries)  # inputs not mutated


# ---------------------------------------------------------------------------
# Mutation pins: verdict
# ---------------------------------------------------------------------------

def test_verdict_details_contradiction_refutes():
    # Score 0.6 (>= 0.5) with a passing check would be
    # partially_verified; details.contradiction makes it refuted.
    verdict, score, reason = decide_verdict([
        {"passed": True, "required": True, "kind": "a"},
        {"passed": False, "required": True, "kind": "b",
         "details": {"contradiction": True}},
        {"passed": True, "required": False, "kind": "c"},
    ])
    assert (verdict, score) == ("refuted", 0.6)
    assert "contradicts" in reason


def test_verdict_non_dict_check_is_inconclusive():
    assert decide_verdict(["garbage"])[:2] == ("inconclusive", 0.0)
    verdict, score, _ = decide_verdict(
        [{"passed": True, "required": True}, "garbage"])
    assert (verdict, score) == ("inconclusive", 1.0)
    assert compute_score(["x"]) == 0.0


def test_verdict_optional_inconclusive():
    # No required checks: an inconclusive optional blocks "verified".
    assert decide_verdict([
        {"passed": True, "required": False},
        {"passed": False, "required": False,
         "details": {"inconclusive": True}},
    ])[:2] == ("inconclusive", 1.0)
    # Required checks all pass: inconclusive optional does not block.
    assert decide_verdict([
        {"passed": True, "required": True},
        {"passed": False, "required": False,
         "details": {"inconclusive": True}},
    ])[:2] == ("verified", 1.0)


def test_compute_score_default_required_weight():
    # Missing "required" defaults to required (weight 2, not 1):
    # 2/(2+1) and 1/(2+1), not 0.5 either way.
    assert compute_score([{"passed": True},
                          {"passed": False, "required": False}]) == 0.6667
    assert compute_score([{"passed": False},
                          {"passed": True, "required": False}]) == 0.3333


# ---------------------------------------------------------------------------
# Mutation pins: network intervals / blackhole / port 0 / icmp / self
# ---------------------------------------------------------------------------

def test_interval_subtract_off_by_ones():
    assert _subtract_intervals([(0, 65535)], [(22, 22)]) == \
        [(0, 21), (23, 65535)]
    assert _subtract_intervals([(10, 20)], [(10, 10)]) == [(11, 20)]
    assert _subtract_intervals([(10, 20)], [(20, 20)]) == [(10, 19)]
    assert _subtract_intervals([(10, 20)], [(0, 9)]) == [(10, 20)]
    assert _subtract_intervals([(10, 20)], [(21, 30)]) == [(10, 20)]
    assert _subtract_intervals([(10, 20)], [(15, 15), (17, 18)]) == \
        [(10, 14), (16, 16), (19, 20)]
    assert _subtract_intervals([(10, 20)], [(10, 20)]) == []


def test_blackhole_any_specificity():
    # Blackhole "any" alone blocks; a more specific normal route wins
    # over it; a more specific blackhole wins over a normal "any";
    # equal specificity blackhole wins.
    assert not reachable(_topo(routes=[
        {"device": "r", "dst_network": "any", "next_hop": "Null0"}]),
        "a", "b")
    assert reachable(_topo(routes=[
        {"device": "r", "dst_network": "any", "next_hop": "Null0"},
        {"device": "r", "dst_network": "database",
         "next_hop": "10.0.3.1"}]), "a", "b")
    assert not reachable(_topo(routes=[
        {"device": "r", "dst_network": "any", "next_hop": "10.0.0.254"},
        {"device": "r", "dst_network": "database",
         "next_hop": "discard"}]), "a", "b")
    assert not reachable(_topo(routes=[
        {"device": "r", "dst_network": "database",
         "next_hop": "10.0.3.1"},
        {"device": "r", "dst_network": "zone:database",
         "next_hop": "Null0"}]), "a", "b")


def test_port_zero_generic_query():
    deny0 = _topo(acl_rules=[{"src": "a", "dst": "b", "action": "deny",
                              "port": 0}])
    # Generic = reachable on at least one port: denying only port 0
    # does not remove the pair, but the specific port-0 flow is denied.
    assert reachable(deny0, "a", "b")
    assert not reachable(deny0, "a", "b", port=0, protocol="tcp")
    # Under default_deny, allowing only port 0 still makes the generic
    # pair reachable.
    assert reachable(_topo(default_deny=True, acl_rules=[
        {"src": "a", "dst": "b", "action": "allow", "port": 0}]), "a", "b")


def test_icmp_type_matching():
    topo = _topo(default_deny=True, acl_rules=[
        {"src": "a", "dst": "b", "action": "allow", "protocol": "icmp",
         "icmp_type": "echo"}])
    assert reachable(topo, "a", "b", protocol="icmp", icmp_type=8)
    assert reachable(topo, "a", "b", protocol="icmp", icmp_type="echo")
    assert not reachable(topo, "a", "b", protocol="icmp", icmp_type=0)
    assert reachable(topo, "a", "b", protocol="icmp")  # some type works
    assert not reachable(topo, "a", "b", protocol="tcp", port=443)


def test_src_equals_dst():
    assert reachable(_topo(), "a", "a")
    assert reachable(_topo(default_deny=True), "a", "a")
    assert not reachable(_topo(), "a", "missing")
    topo = _topo()
    topo["nodes"][0]["shutdown"] = True
    assert not reachable(topo, "a", "a")


# ---------------------------------------------------------------------------
# Mutation pins: risk bands / weights / caps, specificity
# ---------------------------------------------------------------------------

def test_risk_bands_boundaries():
    assert [(s, _risk_band(s)) for s in
            (0, 0.1, 9, 9.9, 10, 29, 30, 59, 60, 100)] == [
        (0, "none"), (0.1, "low"), (9, "low"), (9.9, "low"),
        (10, "medium"), (29, "medium"), (30, "high"), (59, "high"),
        (60, "critical"), (100, "critical")]


def test_gained_weights_exact():
    expected = {
        ("internet", "database"): 20, ("internet", "management"): 20,
        ("dmz", "database"): 16, ("dmz", "management"): 16,
        ("internet", "internal"): 12, ("dmz", "internal"): 8,
        ("internal", "management"): 6, ("internet", "dmz"): 4,
        ("internal", "internet"): 3, ("internal", "internal"): 1,
        ("internal", "dmz"): 2, ("database", "internal"): 2,
        ("", ""): 1,
    }
    for (src, dst), weight in expected.items():
        assert _gained_weight(src, dst) == weight, (src, dst)


def test_risk_breakdown_weights_and_caps():
    topo = {"nodes": [{"id": "a", "zone": "internet"},
                      {"id": "b", "zone": "database"}],
            "links": [{"a": "a", "b": "b"}]}
    ctx = _prepare(topo)
    # Violation points cap at +20 (5 each), however many there are.
    assert _risk_breakdown(ctx, ctx, [], [], set(), [{}] * 10) == {
        "gained_points": 0, "lost_points": 0, "lost_required_flows": 0,
        "violation_points": 20, "raw_total": 20, "risk_score": 20.0}
    # Lost required flow = 12, other lost = 2.
    assert _risk_breakdown(
        ctx, ctx, [], [("a", "b"), ("b", "a")], {("a", "b")}, []) == {
        "gained_points": 0, "lost_points": 14, "lost_required_flows": 1,
        "violation_points": 0, "raw_total": 14, "risk_score": 14.0}
    # Total risk_score caps at 100 while raw_total keeps counting.
    capped = _risk_breakdown(ctx, ctx, [("a", "b")] * 10, [("a", "b")],
                             {("a", "b")}, [{}] * 10)
    assert capped["gained_points"] == 200
    assert capped["raw_total"] == 232
    assert capped["risk_score"] == 100.0


def test_spec_specificity_zone_host_wildcard():
    node = {"id": "db1", "zone": "database", "ip": "10.0.3.5"}
    assert _spec_specificity("any", node) == 0
    assert _spec_specificity("zone:database", node) == 8
    assert _spec_specificity("database", node) == 8
    assert _spec_specificity({"zone": "database"}, node) == 8
    assert _spec_specificity("db1", node) == 64
    assert _spec_specificity({"node": "db1"}, node) == 64
    assert _spec_specificity("host 10.0.3.5", node) == 32
    assert _spec_specificity("10.0.3.0/24", node) == 24
    assert _spec_specificity("10.0.0.0/8", node) == 8
    # Wildcard forms: contiguous mask and non-contiguous Cisco wildcard.
    assert _spec_specificity("10.0.3.0 0.0.0.255", node) == 24
    assert _spec_specificity("10.0.3.5 0.0.0.0", node) == 32
    assert _spec_specificity("10.0.3.0 0.0.255.0", node) == 24
    assert _spec_specificity("10.0.0.0 0.255.0.255", node) == 16
    assert _spec_specificity("10.0.3.5 0.0.0.1", node) == 31


# ---------------------------------------------------------------------------
# Mutation pins: diff multi-hunk / partial deletion / diff scope
# ---------------------------------------------------------------------------

def test_diff_multi_hunk_offsets():
    orig = "".join(f"line{i}\n" for i in range(1, 21))
    grow = ("--- a/a.txt\n+++ b/a.txt\n"
            "@@ -2,3 +2,5 @@\n line2\n+added-a\n+added-b\n line3\n line4\n"
            "@@ -15,3 +17,3 @@\n line15\n-line16\n+LINE16\n line17\n")
    result = apply_diff_to_files({"a.txt": orig}, grow)["a.txt"]
    assert result.splitlines()[1:5] == \
        ["line2", "added-a", "added-b", "line3"]
    assert "LINE16" in result.splitlines()
    assert len(result.splitlines()) == 22
    shrink = ("--- a/a.txt\n+++ b/a.txt\n"
              "@@ -2,3 +2,1 @@\n line2\n-line3\n-line4\n"
              "@@ -15,3 +13,3 @@\n line15\n-line16\n+LINE16\n line17\n")
    result = apply_diff_to_files({"a.txt": orig}, shrink)["a.txt"]
    assert result.splitlines()[:3] == ["line1", "line2", "line5"]
    assert "LINE16" in result.splitlines()
    assert len(result.splitlines()) == 18


def test_diff_partial_deletion_rejected():
    partial = "--- a/a.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-one\n"
    with pytest.raises(PatchError):
        apply_diff_to_files({"a.txt": "one\ntwo\nthree\n"}, partial)
    whole = ("--- a/a.txt\n+++ /dev/null\n@@ -1,3 +0,0 @@\n"
             "-one\n-two\n-three\n")
    assert apply_diff_to_files(
        {"a.txt": "one\ntwo\nthree\n"}, whole) == {}


def _scope_check(config):
    criterion = {"id": "c1", "kind": "diff_scope",
                 "description": "scope", "required": True, "config": config}
    ctx = CheckContext(artifacts={}, options=VerifyOptions())
    return verify_diff_scope(criterion, ctx)


def test_allowed_dot_matches_all():
    matcher = AllowedPaths(["."])
    assert matcher.match_all is True
    assert matcher.matches("anything/deep.txt")
    assert matcher.matches("x")


def test_glob_budget_boundary():
    matcher = AllowedPaths(["src/*.py"], glob_budget=2)
    assert matcher.matches("src/a.py") and not matcher.budget_exceeded
    # Attempt exactly at the budget still counts as a match.
    assert matcher.matches("src/b.py") and not matcher.budget_exceeded
    assert matcher.glob_attempts == 2
    # One past the budget fails closed.
    assert not matcher.matches("src/c.py")
    assert matcher.budget_exceeded


def test_allow_empty_truthy_is_not_true():
    base = {"allowed_paths": ["src"], "diff": ""}
    assert _scope_check({**base, "allow_empty": True})["passed"] is True
    for truthy in (1, "true", "yes", [1]):
        result = _scope_check({**base, "allow_empty": truthy})
        assert result["passed"] is False
        assert result["details"].get("inconclusive") is True


def test_exactly_200_allowed_paths():
    allowed = [f"dir{i}/file.txt" for i in range(200)]
    diff = ("--- a/dir199/file.txt\n+++ b/dir199/file.txt\n"
            "@@ -1 +1 @@\n-old\n+new\n")
    result = _scope_check({"allowed_paths": allowed, "diff": diff})
    assert result["passed"] is True
    assert result["details"]["allowed_count"] == 200
    assert AllowedPaths(allowed).too_many is False
    result = _scope_check(
        {"allowed_paths": allowed + ["extra.txt"], "diff": diff})
    assert result["passed"] is False
    assert result["details"].get("inconclusive") is True
    assert AllowedPaths(allowed + ["extra.txt"]).too_many is True
