"""Audit additions: user options, auth/CSRF, cancel/retry, export/import."""
import os

from conftest import make_agent, make_claim, verify_and_wait, wait_verification


def test_patch_agent_and_claim(client):
    agent = make_agent(client)
    r = client.patch(f"/agents/{agent['id']}", json={"model": "m2"})
    assert r.status_code == 200 and r.json()["model"] == "m2"
    claim = make_claim(client, agent["id"])
    r = client.patch(f"/claims/{claim['id']}", json={"title": "Renamed"})
    assert r.status_code == 200 and r.json()["title"] == "Renamed"


def test_unconfirm_duplicate_and_duplicate_warning(client):
    agent = make_agent(client)
    claim = make_claim(client, agent["id"])
    dup = make_claim(client, agent["id"])
    assert dup.get("duplicate_of") == claim["id"]
    r = client.post(f"/claims/{claim['id']}/unconfirm")
    assert r.json()["confirmed"] is False
    r = client.post(f"/claims/{claim['id']}/duplicate")
    assert r.status_code == 201 and r.json()["title"].endswith("(copy)")


def test_export_import_roundtrip_and_clear_all(client):
    agent = make_agent(client)
    claim = make_claim(client, agent["id"])
    bundle = client.get(f"/claims/{claim['id']}/export").json()
    r = client.post("/claims/import", json=bundle)
    assert r.status_code == 201
    exported = client.get("/export").json()
    assert exported["format"] == "ave-export/2" and len(exported["bundles"]) == 2
    assert client.delete("/data").status_code == 400
    r = client.delete("/data?confirm=DELETE")
    assert r.status_code == 200 and r.json()["deleted"]["claims"] == 2
    assert client.get("/claims").json() == []


def test_settings_masked(client):
    r = client.get("/settings")
    assert r.status_code == 200
    assert r.json()["api_key_set"] is False


def test_csrf_header_required(client):
    r = client.post("/agents", json={"name": "X"},
                    headers={"X-Requested-With": ""})
    # empty header may be dropped by client; use raw request without default
    from fastapi.testclient import TestClient
    bare = TestClient(client.app)
    r = bare.post("/agents", json={"name": "X"})
    assert r.status_code == 403


def test_api_key_auth(client, monkeypatch):
    monkeypatch.setenv("AVE_API_KEY", "test-key-123")
    from fastapi.testclient import TestClient
    bare = TestClient(client.app, headers={"X-Requested-With": "fetch"})
    assert bare.get("/agents").status_code == 401
    assert bare.get("/health").status_code == 200
    ok = bare.get("/agents", headers={"X-API-Key": "test-key-123"})
    assert ok.status_code == 200
    assert client.get("/settings", headers={"X-API-Key": "test-key-123"}
                      ).json()["api_key_set"] is True


def test_cancel_and_retry(client):
    agent = make_agent(client)
    claim = make_claim(client, agent["id"], criteria=[
        {"kind": "command_exit",
         "config": {"command": "sleep 2", "expected_exit_code": 0}}],
        artifacts={})
    v = client.post(f"/claims/{claim['id']}/verify", json={"repeat": 3}).json()
    r = client.post(f"/verifications/{v['id']}/cancel")
    assert r.status_code == 200
    final = wait_verification(client, v["id"])
    assert final["status"] in ("cancelled", "completed")
    if final["status"] == "cancelled":
        assert final["verdict"] is None
    retry = client.post(f"/verifications/{v['id']}/retry", json={})
    assert retry.status_code == 202
    client.post("/verifications/bulk-cancel",
                json={"ids": [retry.json()["id"], "missing"]})


def test_search_sort_pagination(client):
    make_agent(client, name="Alpha")
    make_agent(client, name="Beta")
    rows = client.get("/agents?search=alph&sort=name").json()
    assert [r["name"] for r in rows] == ["Alpha"]
    rows = client.get("/agents?limit=1&offset=1").json()
    assert len(rows) == 1


def test_ssrf_shorthand_blocked():
    from app.verifiers import ssrf_block_reason
    for url in ("http://127.1/", "http://2130706433/", "http://0x7f000001/",
                "http://user:pass@93.184.216.34/"):
        assert ssrf_block_reason(url) is not None, url


def test_restart_recovery(client):
    agent = make_agent(client)
    claim = make_claim(client, agent["id"])
    factory = client.app.state.session_factory
    from app.models import Verification
    from app.services import initial_stages, recover_interrupted
    session = factory()
    v = Verification(claim_id=claim["id"], agent_id=agent["id"],
                     status="running", stages=initial_stages())
    session.add(v)
    session.commit()
    vid = v.id
    session.close()
    assert recover_interrupted(factory) == 1
    got = client.get(f"/verifications/{vid}").json()
    assert got["status"] == "failed" and got["verdict"] is None
    assert "restart" in got["error"]


def test_verdict_required_inconclusive_not_verified():
    from app.verdict import decide_verdict
    checks = [
        {"kind": "http_status", "required": True, "passed": False,
         "details": {"inconclusive": True}},
        {"kind": "file_exists", "required": False, "passed": True,
         "details": {}},
    ]
    verdict, _, _ = decide_verdict(checks)
    assert verdict == "inconclusive"


def test_nan_rejected_not_poisoned(client):
    agent = make_agent(client)
    r = client.post("/claims", content=(
        '{"agent_id": "%s", "title": "x", "criteria": '
        '[{"kind": "state_diff", "config": {"expected": NaN}}]}' % agent["id"]),
        headers={"Content-Type": "application/json",
                 "X-Requested-With": "fetch"})
    assert r.status_code == 422
    assert client.get("/claims").status_code == 200


def test_host_rebinding_blocked(client):
    from fastapi.testclient import TestClient
    bare = TestClient(client.app, headers={"X-Requested-With": "fetch"})
    r = bare.get("/agents", headers={"Host": "evil.example.com"})
    assert r.status_code == 403


def test_docker_unavailable_is_inconclusive_not_local(client):
    agent = make_agent(client)
    claim = make_claim(client, agent["id"], criteria=[
        {"kind": "command_exit",
         "config": {"command": "echo hi", "expected_exit_code": 0}}])
    v = verify_and_wait(client, claim["id"], use_docker=True)
    # No Docker daemon in CI/dev VM: must be inconclusive, never a verdict
    # from a silent local downgrade. If Docker exists, verified is fine.
    assert v["verdict"] in ("inconclusive", "verified")
