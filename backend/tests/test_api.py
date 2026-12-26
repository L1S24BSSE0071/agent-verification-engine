"""API surface: health, agents, claims CRUD, filters, bulk ops, reports."""
import pytest

from conftest import make_agent, make_claim, verify_and_wait

FILE_CRITERION = [{
    "kind": "file_exists", "description": "out exists",
    "config": {"path": "out.txt"}, "required": True,
}]


def test_health(client):
    data = client.get("/health").json()
    assert data["status"] == "ok"
    assert data["version"]
    caps = data["capabilities"]
    assert caps["queue"] == "in_process"
    assert isinstance(caps["docker"], bool)
    assert "tests_pass" in caps["verifiers"]
    assert caps["benchmark_fixtures"] >= 20


def test_root(client):
    data = client.get("/").json()
    assert data["name"] == "Agent Verification Engine"
    assert data["version"]


def test_cors_localhost(client):
    resp = client.get("/health", headers={"Origin": "http://localhost:5173"})
    assert resp.headers.get("access-control-allow-origin") == "http://localhost:5173"


def test_create_and_get_agent(client):
    agent = make_agent(client, model="m1", provider="p1", description="d")
    assert agent["model"] == "m1"
    assert agent["stats"]["total"] == 0
    assert agent["reliability"] == 0.0
    fetched = client.get(f"/agents/{agent['id']}").json()
    assert fetched["name"] == "Agent One"
    assert len(client.get("/agents").json()) == 1


def test_create_agent_validation(client):
    assert client.post("/agents", json={"name": ""}).status_code == 422
    assert client.post("/agents", json={}).status_code == 422


def test_get_missing_agent_404(client):
    assert client.get("/agents/nope").status_code == 404
    assert client.delete("/agents/nope").status_code == 404
    assert client.get("/agents/nope/report").status_code == 404
    assert client.get("/agents/nope/report.md").status_code == 404


def test_delete_agent_cascades(client):
    agent = make_agent(client)
    claim = make_claim(client, agent["id"], FILE_CRITERION, {"files": {"out.txt": "x"}})
    verify_and_wait(client, claim["id"])
    assert client.delete(f"/agents/{agent['id']}").json()["deleted"] is True
    assert client.get(f"/claims/{claim['id']}").status_code == 404
    assert client.get("/verifications").json() == []


def test_create_claim_missing_agent_404(client):
    resp = client.post("/claims", json={"agent_id": "nope", "title": "t"})
    assert resp.status_code == 404


def test_claim_defaults_and_status_pending(client):
    agent = make_agent(client)
    claim = make_claim(client, agent["id"], FILE_CRITERION, {"files": {"out.txt": "x"}})
    assert claim["status"] == "pending"
    assert claim["confirmed"] is True
    assert claim["criteria"][0]["id"]  # id auto-filled
    assert claim["agent_name"] == "Agent One"
    assert claim["verification_count"] == 0


def test_claim_unknown_kind_rejected(client):
    agent = make_agent(client)
    resp = client.post("/claims", json={
        "agent_id": agent["id"], "title": "t",
        "criteria": [{"kind": "telepathy", "description": "x", "config": {}}],
    })
    assert resp.status_code == 422


def test_claim_bad_claim_type_rejected(client):
    agent = make_agent(client)
    resp = client.post("/claims", json={
        "agent_id": agent["id"], "title": "t", "claim_type": "magic"})
    assert resp.status_code == 422


@pytest.mark.parametrize("path", ["../escape.txt", "/etc/passwd", "a/../../b",
                                  "C:\\windows\\x", "~/secret"])
def test_claim_artifact_path_escape_rejected(client, path):
    agent = make_agent(client)
    resp = client.post("/claims", json={
        "agent_id": agent["id"], "title": "t",
        "artifacts": {"files": {path: "x"}}})
    assert resp.status_code == 422


def test_claim_criterion_path_escape_rejected(client):
    agent = make_agent(client)
    resp = client.post("/claims", json={
        "agent_id": agent["id"], "title": "t",
        "criteria": [{"kind": "file_exists", "description": "x",
                      "config": {"path": "../etc/passwd"}}]})
    assert resp.status_code == 422


def test_claim_file_size_cap(client):
    agent = make_agent(client)
    resp = client.post("/claims", json={
        "agent_id": agent["id"], "title": "t",
        "artifacts": {"files": {"big.txt": "x" * (512 * 1024 + 1)}}})
    assert resp.status_code == 422


def test_claim_total_size_cap(client):
    agent = make_agent(client)
    files = {f"f{i}.txt": "x" * (512 * 1024) for i in range(5)}  # 2.5MB
    resp = client.post("/claims", json={
        "agent_id": agent["id"], "title": "t", "artifacts": {"files": files}})
    assert resp.status_code == 422


def test_claim_diff_size_cap(client):
    agent = make_agent(client)
    resp = client.post("/claims", json={
        "agent_id": agent["id"], "title": "t",
        "artifacts": {"diff": "+" + "x" * (512 * 1024)}})
    assert resp.status_code == 422


def test_claim_diff_escape_path_rejected(client):
    agent = make_agent(client)
    resp = client.post("/claims", json={
        "agent_id": agent["id"], "title": "t",
        "artifacts": {"diff": "--- a/../evil.txt\n+++ b/../evil.txt\n"
                              "@@ -1 +1 @@\n-a\n+b\n"}})
    assert resp.status_code == 422


def test_claim_topology_node_cap(client):
    agent = make_agent(client)
    nodes = [{"id": f"n{i}", "type": "host"} for i in range(61)]
    resp = client.post("/claims", json={
        "agent_id": agent["id"], "title": "t", "claim_type": "network",
        "artifacts": {"network": {"topology": {"nodes": nodes}}}})
    assert resp.status_code == 422


def test_list_claims_filters(client):
    a1 = make_agent(client, "A1")
    a2 = make_agent(client, "A2")
    c1 = make_claim(client, a1["id"], FILE_CRITERION, {"files": {"out.txt": "x"}},
                    title="Alpha task")
    make_claim(client, a2["id"], FILE_CRITERION, {"files": {}}, title="Beta task")
    assert len(client.get("/claims").json()) == 2
    assert len(client.get(f"/claims?agent_id={a1['id']}").json()) == 1
    assert len(client.get("/claims?search=alpha").json()) == 1
    assert len(client.get("/claims?status=pending").json()) == 2
    verify_and_wait(client, c1["id"])
    verified = client.get("/claims?status=verified").json()
    assert [c["id"] for c in verified] == [c1["id"]]
    assert client.get("/claims?status=refuted").json() == []


def test_confirm_claim(client):
    agent = make_agent(client)
    claim = make_claim(client, agent["id"], confirmed=False)
    assert claim["confirmed"] is False
    resp = client.post(f"/claims/{claim['id']}/confirm", json={})
    assert resp.json()["confirmed"] is True


def test_delete_claim(client):
    agent = make_agent(client)
    claim = make_claim(client, agent["id"])
    assert client.delete(f"/claims/{claim['id']}").json()["deleted"] is True
    assert client.get(f"/claims/{claim['id']}").status_code == 404
    assert client.delete(f"/claims/{claim['id']}").status_code == 404


def test_bulk_delete_requires_confirm(client):
    agent = make_agent(client)
    claim = make_claim(client, agent["id"])
    resp = client.post("/claims/bulk-delete", json={"ids": [claim["id"]]})
    assert resp.status_code == 400
    assert client.get(f"/claims/{claim['id']}").status_code == 200


def test_bulk_delete(client):
    agent = make_agent(client)
    c1 = make_claim(client, agent["id"], title="one")
    c2 = make_claim(client, agent["id"], title="two")
    resp = client.post("/claims/bulk-delete",
                       json={"ids": [c1["id"], c2["id"], "missing"],
                             "confirm": True})
    data = resp.json()
    assert data["deleted_count"] == 2
    assert data["missing"] == ["missing"]
    assert client.get("/claims").json() == []


def test_verify_missing_claim_404(client):
    assert client.post("/claims/nope/verify", json={}).status_code == 404


def test_verify_repeat_bounds(client):
    agent = make_agent(client)
    claim = make_claim(client, agent["id"], FILE_CRITERION, {"files": {"out.txt": "x"}})
    assert client.post(f"/claims/{claim['id']}/verify",
                       json={"repeat": 0}).status_code == 422
    assert client.post(f"/claims/{claim['id']}/verify",
                       json={"repeat": 99}).status_code == 422


def test_verify_all(client):
    agent = make_agent(client)
    make_claim(client, agent["id"], FILE_CRITERION, {"files": {"out.txt": "x"}},
               title="pass")
    make_claim(client, agent["id"], FILE_CRITERION, {"files": {}}, title="fail")
    other = make_agent(client, "Other")
    make_claim(client, other["id"], FILE_CRITERION, {"files": {"out.txt": "x"}},
               title="other")
    resp = client.post("/claims/verify-all", json={"agent_id": agent["id"]})
    assert resp.status_code == 202
    data = resp.json()
    assert data["count"] == 2
    from conftest import wait_verification
    verdicts = sorted(wait_verification(client, vid)["verdict"]
                      for vid in data["verification_ids"])
    assert verdicts == ["refuted", "verified"]


def test_verify_all_missing_agent_404(client):
    resp = client.post("/claims/verify-all", json={"agent_id": "nope"})
    assert resp.status_code == 404


def test_list_verifications_filters(client):
    agent = make_agent(client)
    claim = make_claim(client, agent["id"], FILE_CRITERION, {"files": {"out.txt": "x"}})
    v = verify_and_wait(client, claim["id"])
    assert len(client.get("/verifications").json()) == 1
    assert len(client.get(f"/verifications?claim_id={claim['id']}").json()) == 1
    assert len(client.get(f"/verifications?agent_id={agent['id']}").json()) == 1
    assert client.get("/verifications?claim_id=nope").json() == []
    assert client.get(f"/verifications/{v['id']}").json()["verdict"] == "verified"
    assert client.get("/verifications/nope").status_code == 404


def test_verification_shape_and_stages(client):
    agent = make_agent(client)
    claim = make_claim(client, agent["id"], FILE_CRITERION, {"files": {"out.txt": "x"}})
    v = verify_and_wait(client, claim["id"])
    for key in ("id", "claim_id", "agent_id", "status", "verdict", "score",
                "checks", "stages", "repeat_results", "pass_at_k",
                "pass_pow_k", "blast_radius", "created_at", "finished_at"):
        assert key in v, key
    assert v["status"] == "completed"
    assert v["score"] == 1.0
    stage_names = [s["name"] for s in v["stages"]]
    assert stage_names == ["queued", "preparing", "running_checks",
                           "scoring", "completed"]
    assert all(s["status"] == "completed" for s in v["stages"])
    assert all(s["started_at"] and s["finished_at"] for s in v["stages"])
    check = v["checks"][0]
    assert check["passed"] is True and check["required"] is True
    assert check["evidence"]


def test_agent_stats_after_verifications(client):
    agent = make_agent(client)
    good = make_claim(client, agent["id"], FILE_CRITERION,
                      {"files": {"out.txt": "x"}}, title="good")
    bad = make_claim(client, agent["id"], FILE_CRITERION, {"files": {}},
                     title="bad")
    verify_and_wait(client, good["id"])
    verify_and_wait(client, bad["id"])
    stats = client.get(f"/agents/{agent['id']}").json()["stats"]
    assert stats["total"] == 2
    assert stats["verified"] == 1
    assert stats["failed"] == 1
    assert stats["reliability"] == 0.5
    # n=2, c=1, k=2: pass@k = 1 (any), pass^k = 0 (not all)
    assert stats["pass_at_k"] == 1.0
    assert stats["pass_pow_k"] == 0.0


def test_leaderboard_ranking(client):
    reliable = make_agent(client, "Reliable")
    flaky = make_agent(client, "Flaky")
    c = make_claim(client, reliable["id"], FILE_CRITERION, {"files": {"out.txt": "x"}})
    verify_and_wait(client, c["id"])
    c2 = make_claim(client, flaky["id"], FILE_CRITERION, {"files": {}})
    verify_and_wait(client, c2["id"])
    board = client.get("/leaderboard").json()
    assert [e["name"] for e in board] == ["Reliable", "Flaky"]
    assert board[0]["rank"] == 1 and board[1]["rank"] == 2
    assert board[0]["reliability"] == 1.0


def test_verification_report_md(client):
    agent = make_agent(client)
    claim = make_claim(client, agent["id"], FILE_CRITERION, {"files": {"out.txt": "x"}},
                       title="Ship the file")
    v = verify_and_wait(client, claim["id"])
    resp = client.get(f"/verifications/{v['id']}/report.md")
    assert resp.status_code == 200
    assert "text/markdown" in resp.headers["content-type"]
    assert "Ship the file" in resp.text
    assert "verified" in resp.text
    assert "[PASS]" in resp.text


def test_agent_reports(client):
    agent = make_agent(client)
    claim = make_claim(client, agent["id"], FILE_CRITERION, {"files": {"out.txt": "x"}})
    verify_and_wait(client, claim["id"])
    report = client.get(f"/agents/{agent['id']}/report").json()
    assert report["agent"]["id"] == agent["id"]
    assert report["stats"]["verified"] == 1
    assert len(report["claims"]) == 1
    assert len(report["verifications"]) == 1
    md = client.get(f"/agents/{agent['id']}/report.md")
    assert "Agent report: Agent One" in md.text
    assert "Reliability" in md.text


def test_body_size_cap(client):
    resp = client.post("/agents", json={"name": "x" * (5 * 1024 * 1024)})
    assert resp.status_code in (413, 422)
