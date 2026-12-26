"""Audit batch 2 regressions: export/import v2, deep import
validation, timestamps, verify-all starvation, tiebreaks, API-key /
host / body-cap guards, Unicode search, performance bounds, bidi
stripping, and the aggregate verification budget."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from conftest import make_agent, make_claim, verify_and_wait, wait_verification

BIDI = "\u202e"


def crit(kind="file_exists", config=None):
    return {"kind": kind, "config": config or {"path": "a.txt"}}


def file_claim(client, agent_id, **kw):
    return make_claim(client, agent_id, criteria=[crit()],
                      artifacts={"files": {"a.txt": "x"}}, **kw)


def session_of(client):
    return client.app.state.session_factory()


def valid_bundle(**overrides):
    bundle = {
        "format": "ave-claim-bundle/2",
        "agent": {"name": "Bundle Agent", "model": "m1", "provider": "p1",
                  "description": "original description",
                  "created_at": "2020-01-02T03:04:05Z",
                  "updated_at": "2020-01-03T03:04:05Z"},
        "claim": {"title": "Bundled claim", "task_description": "t",
                  "claimed_outcome": "o", "claim_type": "file",
                  "criteria": [crit()],
                  "artifacts": {"files": {"a.txt": "x"}},
                  "confirmed": True,
                  "created_at": "2020-02-02T03:04:05Z",
                  "updated_at": "2020-02-03T03:04:05Z"},
        "verifications": [{
            "status": "completed", "verdict": "verified", "score": 1.0,
            "checks": [{"criterion_id": "c1", "kind": "file_exists",
                        "description": "a exists", "passed": True,
                        "required": True, "contradiction": False,
                        "evidence": "found", "details": {"path": "a.txt"}}],
            "stages": [
                {"name": "queued", "status": "completed",
                 "started_at": "2020-03-01T00:00:00Z",
                 "finished_at": "2020-03-01T00:00:01Z", "detail": None},
                {"name": "completed", "status": "completed",
                 "started_at": "2020-03-01T00:00:02Z",
                 "finished_at": "2020-03-01T00:00:03Z",
                 "detail": "verdict=verified"}],
            "repeat": 2, "repeat_results": [True, True],
            "pass_at_k": 1.0, "pass_pow_k": 1.0,
            "options": {"use_docker": False},
            "blast_radius": {"gained": [{"src": "a", "dst": "b"}],
                             "lost": [], "affected_nodes": ["a", "b"],
                             "risk_score": 12.5, "summary": "one flow"},
            "verdict_reason": "all checks passed", "error": None,
            "created_at": "2020-03-01T00:00:00Z",
            "finished_at": "2020-03-01T00:00:03Z",
        }],
    }
    bundle.update(overrides)
    return bundle


# ---------------------------------------------------------------------------
# Export / import v2
# ---------------------------------------------------------------------------

def test_export_v2_roundtrip_claimless_benchmark_timestamps(client):
    claimless = make_agent(client, name="Claimless", description="no claims")
    agent = make_agent(client, name="Worker", model="m1")
    claim = file_claim(client, agent["id"])
    v = verify_and_wait(client, claim["id"])
    assert v["verdict"] == "verified"
    # Pin deterministic timestamps, then export.
    from app.models import Agent, BenchmarkRun, Claim, Verification
    base = datetime(2019, 5, 4, 3, 2, 1, tzinfo=timezone.utc)
    session = session_of(client)
    session.get(Agent, claimless["id"]).created_at = base
    session.get(Agent, claimless["id"]).updated_at = base + timedelta(days=1)
    session.get(Claim, claim["id"]).created_at = base + timedelta(days=2)
    session.get(Claim, claim["id"]).updated_at = base + timedelta(days=3)
    row = session.get(Verification, v["id"])
    row.created_at = base + timedelta(days=4)
    row.finished_at = base + timedelta(days=4, seconds=30)
    session.add(BenchmarkRun(agreement_percent=96.3, total=27, matched=26,
                             results=[{"id": "f1", "agree": True}],
                             created_at=base + timedelta(days=5)))
    session.commit()
    session.close()

    exported = client.get("/export").json()
    assert exported["format"] == "ave-export/2"
    assert exported["counts"] == {"agents": 2, "bundles": 1,
                                  "benchmark_runs": 1}
    assert {a["name"] for a in exported["agents"]} == {"Claimless", "Worker"}
    assert exported["chunk"]["next_offset"] is None
    bundle = exported["bundles"][0]
    assert bundle["format"] == "ave-claim-bundle/2"
    assert bundle["claim"]["created_at"].startswith("2019-05-06")
    assert bundle["verifications"][0]["finished_at"].endswith("03:02:31Z")

    assert client.delete("/data?confirm=DELETE").status_code == 200
    assert client.get("/agents").json() == []
    result = client.post("/import", json=exported)
    assert result.status_code == 201, result.text
    body = result.json()
    assert body["imported"] == 1 and body["agents_imported"] == 2
    assert body["benchmark_runs_imported"] == 1
    assert body["warnings"] == []
    agents = {a["name"]: a for a in client.get("/agents").json()}
    assert agents["Claimless"]["description"] == "no claims"
    assert agents["Claimless"]["created_at"].startswith("2019-05-04")
    assert agents["Claimless"]["updated_at"].startswith("2019-05-05")
    claims = client.get("/claims").json()
    assert len(claims) == 1
    assert claims[0]["created_at"] == bundle["claim"]["created_at"]
    assert claims[0]["updated_at"] == bundle["claim"]["updated_at"]
    verifications = client.get(
        "/verifications", params={"include": "checks"}).json()
    assert len(verifications) == 1
    assert verifications[0]["created_at"] == \
        bundle["verifications"][0]["created_at"]
    assert verifications[0]["finished_at"] == \
        bundle["verifications"][0]["finished_at"]
    assert verifications[0]["checks"][0]["passed"] is True
    bench = client.get("/benchmark/results").json()
    assert bench["status"] == "completed" and bench["matched"] == 26


def test_export_chunking_and_reimport(client):
    agent = make_agent(client)
    for i in range(3):
        file_claim(client, agent["id"], title=f"c{i}")
    first = client.get("/export", params={"limit": 2}).json()
    assert len(first["bundles"]) == 2
    assert first["chunk"]["next_offset"] == 2
    assert len(first["agents"]) == 1
    second = client.get("/export", params={"offset": 2, "limit": 2}).json()
    assert len(second["bundles"]) == 1
    assert second["chunk"]["next_offset"] is None
    assert second["agents"] == [] and second["benchmark_runs"] == []
    assert client.get("/export", params={"limit": 5001}).status_code == 422
    client.delete("/data?confirm=DELETE")
    assert client.post("/import", json=first).status_code == 201
    assert client.post("/import", json=second).status_code == 201
    assert len(client.get("/claims").json()) == 3


def test_import_accepts_old_v1_and_bare_bundles(client):
    bundle = valid_bundle()
    del bundle["agent"]["created_at"], bundle["agent"]["updated_at"]
    del bundle["claim"]["created_at"], bundle["claim"]["updated_at"]
    bundle["format"] = "ave-claim-bundle/1"
    result = client.post("/import", json={"format": "ave-export/1",
                                          "bundles": [bundle]})
    assert result.status_code == 201, result.text
    result = client.post("/import", json={"bundles": [valid_bundle()]})
    assert result.status_code == 201, result.text
    assert client.post("/import", json={"format": "ave-export/9",
                                        "bundles": []}).status_code == 422
    assert client.post("/import", json={"bundles": [],
                                        "bogus": 1}).status_code == 422


def test_import_more_than_500_bundles_and_cap(client):
    bundles = [{"agent": {"name": "Bulk"}, "claim": {"title": f"t{i}"}}
               for i in range(501)]
    result = client.post("/import", json={"format": "ave-export/2",
                                          "bundles": bundles})
    assert result.status_code == 201, result.text
    assert result.json()["imported"] == 501
    too_many = [{"agent": {"name": "Bulk"}, "claim": {"title": "t"}}
                for _ in range(5001)]
    assert client.post("/import", json={"bundles": too_many}
                       ).status_code == 422


def test_import_body_over_general_cap(client):
    # ~4.8MB of artifacts across bundles: over the 4MiB general cap,
    # under the 64MiB import cap.
    bundles = [{
        "agent": {"name": "Big"},
        "claim": {"title": f"big{i}", "criteria": [crit()],
                  "artifacts": {"files": {"a.txt": "x" * 400_000}}},
    } for i in range(12)]
    result = client.post("/import", json={"bundles": bundles})
    assert result.status_code == 201, result.text[:200]
    # The same size to a non-import endpoint is 413.
    result = client.post("/agents", content=b'{"name": "' + b"x" * 5_000_000
                         + b'"}', headers={"Content-Type": "application/json"})
    assert result.status_code == 413


def test_import_total_verifications_cap(client, monkeypatch):
    import app.routers.misc as misc
    monkeypatch.setattr(misc, "MAX_IMPORT_TOTAL_VERIFICATIONS", 2)
    bundle = valid_bundle()
    bundle["verifications"] = bundle["verifications"] * 3
    result = client.post("/import", json={"bundles": [bundle]})
    assert result.status_code == 422
    assert "verifications" in result.json()["detail"]


def test_agent_description_mismatch_warns_and_keeps_existing(client):
    make_agent(client, name="Bundle Agent", model="m1", provider="p1",
               description="existing description")
    result = client.post("/claims/import", json=valid_bundle())
    assert result.status_code == 201, result.text
    assert any("different description" in w
               for w in result.json()["warnings"])
    agents = client.get("/agents", params={"search": "Bundle Agent"}).json()
    assert agents[0]["description"] == "existing description"
    # Bulk agents[] mismatch warns too.
    result = client.post("/import", json={
        "format": "ave-export/2",
        "agents": [{"name": "Bundle Agent", "model": "m1", "provider": "p1",
                    "description": "yet another"}],
        "bundles": []})
    assert result.status_code == 201
    assert result.json()["warnings"]
    assert result.json()["agents_created"] == 0


# ---------------------------------------------------------------------------
# Deep import validation
# ---------------------------------------------------------------------------

def _mutated(mutator):
    bundle = valid_bundle()
    mutator(bundle["verifications"][0])
    return bundle


@pytest.mark.parametrize("bundle", [
    _mutated(lambda v: v["checks"][0].update(details=[])),
    _mutated(lambda v: v["checks"][0].update(evidence="x" * 8001)),
    _mutated(lambda v: v["checks"][0].update(passed="yes")),
    _mutated(lambda v: v["checks"][0].update(kind=42)),
    _mutated(lambda v: v.update(checks="nope")),
    _mutated(lambda v: v.update(checks=[{"passed": True}] * 201)),
    _mutated(lambda v: v.update(stages="nope")),
    _mutated(lambda v: v.update(stages=["nope"])),
    _mutated(lambda v: v["stages"][0].update(status="bogus")),
    _mutated(lambda v: v["stages"][0].update(
        finished_at="2020-03-01T00:00:00Z",
        started_at="2020-03-01T00:00:05Z")),
    _mutated(lambda v: v["blast_radius"].update(
        gained=[{"src": 1, "dst": "b"}])),
    _mutated(lambda v: v["blast_radius"].update(risk_score=101)),
    _mutated(lambda v: v["blast_radius"].update(affected_nodes="ab")),
    _mutated(lambda v: v.update(blast_radius="nope")),
    _mutated(lambda v: v.update(options=[])),
    _mutated(lambda v: v.update(options={"use_docker": "yes"})),
    _mutated(lambda v: v.update(options={"surprise": True})),
    _mutated(lambda v: v.update(repeat=1)),  # repeat_results has 2
    _mutated(lambda v: v.update(repeat_results=[True] * 11, repeat=10)),
    _mutated(lambda v: v.update(status="cancelled")),
    _mutated(lambda v: v.update(status="failed")),
    _mutated(lambda v: v.update(status="queued")),
    _mutated(lambda v: v.update(verdict=None)),
    _mutated(lambda v: v.update(finished_at="2020-02-01T00:00:00Z")),
    _mutated(lambda v: v.update(created_at="not-a-date")),
    _mutated(lambda v: v.update(surprise_field=1)),
    _mutated(lambda v: v.update(score=2.0)),
])
def test_import_deep_validation_rejects(client, bundle):
    before_agents = len(client.get("/agents").json())
    result = client.post("/claims/import", json=bundle)
    assert result.status_code == 422, result.text
    # Nothing was written (no orphan agent/claim).
    assert len(client.get("/agents").json()) == before_agents
    assert client.get("/claims").json() == []


def test_import_timestamp_order_and_benchmark_validation(client):
    bundle = valid_bundle()
    bundle["claim"]["updated_at"] = "2019-01-01T00:00:00Z"
    assert client.post("/claims/import", json=bundle).status_code == 422
    bundle = valid_bundle()
    bundle["agent"]["created_at"] = "garbage"
    assert client.post("/claims/import", json=bundle).status_code == 422
    result = client.post("/import", json={
        "benchmark_runs": [{"agreement_percent": 50, "total": 2,
                            "matched": 3, "results": []}]})
    assert result.status_code == 422
    result = client.post("/import", json={
        "benchmark_runs": [{"agreement_percent": 50, "total": 2,
                            "matched": 1, "results": ["nope"]}]})
    assert result.status_code == 422


def test_import_queued_verification_becomes_failed_with_warning(client):
    bundle = valid_bundle()
    bundle["verifications"][0].update(status="running", verdict=None,
                                      finished_at=None)
    result = client.post("/claims/import", json=bundle)
    assert result.status_code == 201, result.text
    assert any("running" in w for w in result.json()["warnings"])
    rows = client.get("/verifications").json()
    assert rows[0]["status"] == "failed" and rows[0]["verdict"] is None
    assert rows[0]["created_at"].startswith("2020-03-01")


# ---------------------------------------------------------------------------
# Verify-all starvation / tiebreaks / retry guard
# ---------------------------------------------------------------------------

def test_verify_all_unconfirmed_do_not_starve_confirmed(client, monkeypatch):
    import app.routers.claims as claims_router
    monkeypatch.setattr(claims_router, "MAX_VERIFY_ALL", 2)
    agent = make_agent(client)
    unconfirmed = [file_claim(client, agent["id"], title=f"u{i}",
                              confirmed=False) for i in range(3)]
    confirmed = [file_claim(client, agent["id"], title=f"c{i}")
                 for i in range(2)]
    # Stagger creation so the unconfirmed claims really are first.
    from app.models import Claim
    session = session_of(client)
    base = datetime(2020, 1, 1, tzinfo=timezone.utc)
    for i, claim in enumerate(unconfirmed + confirmed):
        session.get(Claim, claim["id"]).created_at = base + timedelta(hours=i)
    session.commit()
    session.close()
    result = client.post("/claims/verify-all",
                         json={"agent_id": agent["id"]}).json()
    assert result["count"] == 2
    assert result["total_matching"] == 5
    assert result["eligible"] == 2
    assert result["skipped_unconfirmed_count"] == 3
    assert len(result["skipped_unconfirmed"]) == 2  # bounded sample
    assert result["truncated"] is False
    # One more confirmed claim: now eligible exceeds the cap.
    file_claim(client, agent["id"], title="c2")
    result = client.post("/claims/verify-all",
                         json={"agent_id": agent["id"]}).json()
    assert result["count"] == 2 and result["truncated"] is True
    assert result["eligible"] == 3
    assert result["skipped_unconfirmed_count"] == 3


def test_latest_verification_tiebreak_by_id(client):
    agent = make_agent(client)
    claim = file_claim(client, agent["id"])
    from app.models import Verification
    session = session_of(client)
    when = datetime(2020, 6, 1, tzinfo=timezone.utc)
    for vid, verdict in (("a" * 32, "verified"), ("b" * 32, "refuted")):
        session.add(Verification(
            id=vid, claim_id=claim["id"], agent_id=agent["id"],
            status="completed", verdict=verdict, score=0.5,
            checks=[], stages=[], repeat_results=[verdict == "verified"],
            created_at=when, finished_at=when))
    session.commit()
    session.close()
    rows = client.get("/verifications",
                      params={"claim_id": claim["id"]}).json()
    assert [r["id"] for r in rows] == ["b" * 32, "a" * 32]
    claims = client.get("/claims").json()
    assert claims[0]["status"] == "refuted"
    assert claims[0]["latest_verification_id"] == "b" * 32
    detail = client.get(f"/claims/{claim['id']}").json()
    assert detail["status"] == "refuted"


def test_retry_queued_or_running_is_409(client):
    agent = make_agent(client)
    claim = file_claim(client, agent["id"])
    from app.models import Verification
    session = session_of(client)
    for vid, status in (("c" * 32, "queued"), ("d" * 32, "running")):
        session.add(Verification(id=vid, claim_id=claim["id"],
                                 agent_id=agent["id"], status=status))
    session.commit()
    session.close()
    for vid in ("c" * 32, "d" * 32):
        result = client.post(f"/verifications/{vid}/retry", json={})
        assert result.status_code == 409, result.text


# ---------------------------------------------------------------------------
# Guards: API key, settings redaction, host, streaming body cap
# ---------------------------------------------------------------------------

def test_api_key_non_ascii_does_not_500(client, monkeypatch):
    monkeypatch.setenv("AVE_API_KEY", "kéy-123")
    bare = TestClient(client.app, headers={"X-Requested-With": "fetch"})
    assert bare.get("/agents",
                    headers={"X-API-Key": "kéy-wrong".encode("utf-8")}).status_code == 401
    assert bare.get("/agents",
                    headers={"X-API-Key": "kéy-123".encode("utf-8")}).status_code == 200
    assert bare.get("/agents").status_code == 401
    assert bare.get("/health").status_code == 200


def test_settings_redacts_database_url_credentials(client, monkeypatch):
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql://dbuser:dbpass@dbhost:5432/ave"
        "?password=querysecret&sslmode=require&api_key=keysecret")
    settings = client.get("/settings").json()
    url = settings["database"]["url"]
    for secret in ("dbuser", "dbpass", "querysecret", "keysecret"):
        assert secret not in url
    assert "dbhost" in url and "sslmode=require" in url
    assert settings["limits"]["max_import_body_bytes"] == 64 * 1024 * 1024
    assert settings["limits"]["max_import_bundles"] == 5000


def test_host_guard_parsing(client, monkeypatch):
    bare = TestClient(client.app, headers={"X-Requested-With": "fetch"})
    for host in ("localhost", "localhost:8000", "localhost.:8000",
                 "127.0.0.1:8000", "[::1]:8000",
                 "[::ffff:127.0.0.1]:8000", "app.localhost:5173"):
        assert bare.get("/health", headers={"host": host}
                        ).status_code == 200, host
    for host in ("evil.example", "evil.example:8000", "backend:8000",
                 "user@localhost", "::1", "localhost:99999",
                 "localhost:abc", "0.0.0.0", "[::]", ""):
        assert bare.get("/health", headers={"host": host}
                        ).status_code == 403, host
    monkeypatch.setenv("AVE_ALLOWED_HOSTS", "backend")
    assert bare.get("/health", headers={"host": "backend:8000"}
                    ).status_code == 200
    assert bare.get("/health", headers={"host": "backend.:8000"}
                    ).status_code == 200
    assert bare.get("/health", headers={"host": "evil.example"}
                    ).status_code == 403


def test_streaming_body_cap_chunked(client, monkeypatch):
    import app.main as main
    monkeypatch.setattr(main, "MAX_BODY_BYTES", 1024)
    monkeypatch.setattr(main, "MAX_IMPORT_BODY_BYTES", 1024)

    def chunks(payload: bytes, size=256):
        for i in range(0, len(payload), size):
            yield payload[i:i + size]

    headers = {"Content-Type": "application/json"}
    # Chunked (no Content-Length) over the cap -> 413 mid-stream.
    result = client.post("/agents", content=chunks(b'{"name": "'
                                                   + b"x" * 4096 + b'"}'),
                         headers=headers)
    assert result.status_code == 413
    result = client.post("/import", content=chunks(b'{"bundles": ['
                                                   + b" " * 4096 + b"] }"),
                         headers=headers)
    assert result.status_code == 413
    # Chunked under the cap still works.
    result = client.post("/agents", content=chunks(b'{"name": "Chunky"}'),
                         headers=headers)
    assert result.status_code == 201, result.text


# ---------------------------------------------------------------------------
# Unicode search
# ---------------------------------------------------------------------------

def test_search_case_insensitive_non_ascii(client):
    make_agent(client, name="Émile Ünïcode")
    make_agent(client, name="Straße Agent")
    agent = make_agent(client, name="Plain")
    file_claim(client, agent["id"], title="Ünïcode ÜMLÄUT claim")
    rows = client.get("/agents", params={"search": "émile"}).json()
    assert [r["name"] for r in rows] == ["Émile Ünïcode"]
    rows = client.get("/agents", params={"search": "ÉMILE"}).json()
    assert [r["name"] for r in rows] == ["Émile Ünïcode"]
    rows = client.get("/agents", params={"search": "strasse"}).json()
    assert [r["name"] for r in rows] == ["Straße Agent"]
    rows = client.get("/claims", params={"search": "ünïcode ümläut"}).json()
    assert len(rows) == 1
    rows = client.get("/claims", params={"search": "%"}).json()
    assert rows == []


# ---------------------------------------------------------------------------
# Performance bounds
# ---------------------------------------------------------------------------

def test_leaderboard_pagination_and_default_bound(client):
    from app.models import Agent
    session = session_of(client)
    for i in range(105):
        session.add(Agent(name=f"Agent {i:03d}"))
    session.commit()
    session.close()
    board = client.get("/leaderboard").json()
    assert len(board) == 100
    assert board[0]["rank"] == 1 and board[-1]["rank"] == 100
    page = client.get("/leaderboard",
                      params={"limit": 10, "offset": 100}).json()
    assert len(page) == 5 and page[0]["rank"] == 101
    assert client.get("/leaderboard",
                      params={"limit": 1001}).status_code == 422
    assert client.get("/leaderboard",
                      params={"limit": 0}).status_code == 422


def test_verifications_list_summary_and_include(client):
    agent = make_agent(client)
    claim = file_claim(client, agent["id"])
    verify_and_wait(client, claim["id"])
    rows = client.get("/verifications").json()
    assert "checks" not in rows[0] and "stages" not in rows[0]
    assert rows[0]["checks_omitted"] is True
    assert rows[0]["checks_count"] == 1
    assert "1 checks" in rows[0]["one_liner"]
    rows = client.get("/verifications",
                      params={"include": "checks,stages"}).json()
    assert rows[0]["checks"][0]["passed"] is True
    assert rows[0]["stages"]
    assert "blast_radius" not in rows[0]
    assert client.get("/verifications",
                      params={"include": "bogus"}).status_code == 422
    detail = client.get(f"/verifications/{rows[0]['id']}").json()
    assert detail["checks"] and detail["stages"]


def test_agent_report_pagination(client):
    agent = make_agent(client)
    for i in range(3):
        file_claim(client, agent["id"], title=f"report claim {i}")
    report = client.get(f"/agents/{agent['id']}/report",
                        params={"limit": 2}).json()
    assert len(report["claims"]) == 2
    assert report["pagination"]["claims_total"] == 3
    assert report["pagination"]["claims_truncated"] is True
    assert "artifacts" not in report["claims"][0]
    report = client.get(f"/agents/{agent['id']}/report",
                        params={"limit": 2, "offset": 2}).json()
    assert len(report["claims"]) == 1
    assert report["pagination"]["claims_truncated"] is False
    md = client.get(f"/agents/{agent['id']}/report.md",
                    params={"limit": 1}).text
    assert "more claim(s) not shown" in md


def test_benchmark_runs_pruned_to_last_50(client):
    from app.models import BenchmarkRun
    from app.routers.misc import _prune_benchmark_runs
    session = session_of(client)
    base = datetime(2020, 1, 1, tzinfo=timezone.utc)
    for i in range(55):
        session.add(BenchmarkRun(total=1, matched=1, results=[],
                                 created_at=base + timedelta(minutes=i)))
    session.commit()
    deleted = _prune_benchmark_runs(session)
    session.commit()
    remaining = session.query(BenchmarkRun).count()
    newest = session.query(BenchmarkRun).order_by(
        BenchmarkRun.created_at.desc()).first()
    session.close()
    assert deleted == 5 and remaining == 50
    assert newest.created_at.replace(tzinfo=timezone.utc) == \
        base + timedelta(minutes=54)


def test_agent_stats_aggregation(client):
    agent = make_agent(client)
    good = file_claim(client, agent["id"], title="good")
    bad = make_claim(client, agent["id"], title="bad", criteria=[crit()],
                     artifacts={"files": {}})
    verify_and_wait(client, good["id"], repeat=2)
    verify_and_wait(client, bad["id"])
    stats = client.get(f"/agents/{agent['id']}").json()["stats"]
    assert stats["total_claims"] == 2
    assert stats["completed_verifications"] == 2
    assert stats["verified"] == 1 and stats["failed"] == 1
    assert stats["trials"] == 3 and stats["successes"] == 2


# ---------------------------------------------------------------------------
# Bidi stripping / defensive reports
# ---------------------------------------------------------------------------

def test_bidi_controls_stripped_from_reports_and_one_liner(client):
    agent = make_agent(client, name=f"Evil{BIDI}name")
    claim = file_claim(client, agent["id"], title=f"T{BIDI}itle")
    v = verify_and_wait(client, claim["id"])
    md = client.get(f"/verifications/{v['id']}/report.md").text
    assert BIDI not in md
    md = client.get(f"/agents/{agent['id']}/report.md").text
    assert BIDI not in md
    # One-liner generation strips even corrupt stored verdicts.
    from app.models import Verification
    from app.services import verification_to_dict
    corrupt = Verification(status="completed", verdict=f"ver{BIDI}ified",
                           score=1.0, checks=[], repeat=1,
                           repeat_results=[True])
    assert BIDI not in verification_to_dict(corrupt)["one_liner"]


def test_reports_defensive_against_corrupt_json(client):
    agent = make_agent(client)
    claim = file_claim(client, agent["id"])
    from app.models import Verification
    session = session_of(client)
    session.add(Verification(
        id="e" * 32, claim_id=claim["id"], agent_id=agent["id"],
        status="completed", verdict="verified", score=1.0,
        checks=["junk", {"passed": True, "kind": "file_exists",
                         "description": "ok", "evidence": "e",
                         "details": "not-a-dict"}],
        stages=["junk", {"name": "queued", "status": "completed"}],
        blast_radius="not-a-dict", repeat_results="nope", repeat=1))
    session.commit()
    session.close()
    detail = client.get("/verifications/" + "e" * 32)
    assert detail.status_code == 200
    assert len(detail.json()["checks"]) == 1
    md = client.get("/verifications/" + "e" * 32 + "/report.md")
    assert md.status_code == 200 and "PASS" in md.text


# ---------------------------------------------------------------------------
# Aggregate verification budget
# ---------------------------------------------------------------------------

def test_verify_budget_zero_fails_fast(client, monkeypatch):
    monkeypatch.setenv("AVE_VERIFY_BUDGET_SECONDS", "0")
    agent = make_agent(client)
    claim = file_claim(client, agent["id"])
    result = client.post(f"/claims/{claim['id']}/verify", json={})
    v = wait_verification(client, result.json()["id"])
    assert v["status"] == "failed" and v["verdict"] is None
    assert "budget exceeded" in v["error"]


def test_verify_budget_interrupts_long_repeat(client, monkeypatch):
    monkeypatch.setenv("AVE_VERIFY_BUDGET_SECONDS", "0.05")
    agent = make_agent(client)
    claim = make_claim(
        client, agent["id"],
        criteria=[{"kind": "command_exit",
                   "config": {"command": "sleep 5",
                              "expected_exit_code": 0}}],
        artifacts={})
    result = client.post(f"/claims/{claim['id']}/verify",
                         json={"repeat": 3})
    v = wait_verification(client, result.json()["id"], timeout=20)
    assert v["status"] == "failed" and v["verdict"] is None
    assert "budget exceeded" in v["error"]
    assert len(v["repeat_results"]) < 3


def test_clear_all_counts_benchmark_runs(client):
    from app.models import BenchmarkRun
    agent = make_agent(client)
    file_claim(client, agent["id"])
    session = session_of(client)
    session.add(BenchmarkRun(total=1, matched=1, results=[]))
    session.commit()
    session.close()
    result = client.delete("/data?confirm=DELETE").json()
    assert result["deleted"] == {"verifications": 0, "claims": 1,
                                 "agents": 1, "benchmark_runs": 1}
    assert client.get("/export").json()["counts"] == {
        "agents": 0, "bundles": 0, "benchmark_runs": 0}
