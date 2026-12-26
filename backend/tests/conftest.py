import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.main import create_app  # noqa: E402


@pytest.fixture()
def client(tmp_path):
    app = create_app(f"sqlite:///{tmp_path / 'test.db'}", workers=2)
    with TestClient(app, headers={"X-Requested-With": "fetch"}) as c:
        yield c
    app.state.executor.shutdown(wait=True)


def make_agent(client, name="Agent One", **kw):
    resp = client.post("/agents", json={"name": name, **kw})
    assert resp.status_code == 201, resp.text
    return resp.json()


def make_claim(client, agent_id, criteria=None, artifacts=None, **kw):
    payload = {
        "agent_id": agent_id,
        "title": kw.pop("title", "Test claim"),
        "task_description": kw.pop("task_description", "do the thing"),
        "claimed_outcome": kw.pop("claimed_outcome", "thing done"),
        "claim_type": kw.pop("claim_type", "mixed"),
        "criteria": criteria or [],
        "artifacts": artifacts or {},
        "confirmed": kw.pop("confirmed", True),
        **kw,
    }
    resp = client.post("/claims", json=payload)
    assert resp.status_code == 201, resp.text
    return resp.json()


def wait_verification(client, verification_id, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        resp = client.get(f"/verifications/{verification_id}")
        assert resp.status_code == 200, resp.text
        data = resp.json()
        if data["status"] in ("completed", "failed", "cancelled"):
            return data
        time.sleep(0.05)
    raise AssertionError(f"verification {verification_id} did not finish")


def verify_and_wait(client, claim_id, **kw):
    resp = client.post(f"/claims/{claim_id}/verify", json=kw)
    assert resp.status_code == 202, resp.text
    return wait_verification(client, resp.json()["id"])
