import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from futurescope.auth.router import attach_auth
from futurescope.auth.hashing import hash_password
from futurescope.alerting.router import attach_alerting


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("FUTURESCOPE_ENV", "test")
    monkeypatch.setenv("FUTURESCOPE_DB", str(tmp_path / "g.db"))
    app = FastAPI()
    state = attach_auth(app)
    state.users.create_user("admin1", hash_password("password1234"), "admin")
    state.users.create_user("analyst1", hash_password("password1234"), "analyst")
    state.users.create_user("viewer1", hash_password("password1234"), "viewer")
    # scan source = the true-positive fixture (fires SCEN-2026-001 at 1.0)
    attach_alerting(app, state, scan_source_path="sample_data/acceptance/true_positive.jsonl")
    return TestClient(app)


def _auth(c, u):
    csrf = c.post("/api/auth/login", data={"username": u, "password": "password1234"}).json()["csrf_token"]
    return {"X-CSRF-Token": csrf}


def test_scan_creates_alert_then_list_and_summary(client):
    h = _auth(client, "admin1")
    r = client.post("/api/alerts/scan", headers=h)
    assert r.status_code == 200 and r.json()["created"] >= 1
    alerts = client.get("/api/alerts").json()
    assert len(alerts) >= 1 and any(a["scenario_id"] == "SCEN-2026-001" for a in alerts)
    summ = client.get("/api/alerts/summary").json()
    assert summ["open_count"] >= 1 and summ["max_alert_id"] >= 1


def test_ack_transitions_state(client):
    h = _auth(client, "admin1")
    client.post("/api/alerts/scan", headers=h)
    # find SCEN-2026-001 specifically
    alerts = client.get("/api/alerts").json()
    aid = next(a["id"] for a in alerts if a["scenario_id"] == "SCEN-2026-001")
    ha = _auth(client, "analyst1")
    r = client.post(f"/api/alerts/{aid}/ack", headers=ha)
    assert r.status_code == 200
    assert any(a["id"] == aid for a in client.get("/api/alerts", params={"state": "acknowledged"}).json())
    detail = client.get(f"/api/alerts/{aid}").json()
    assert any(e["event"] == "ack" for e in detail["events"])


def test_rbac_and_csrf(client):
    # viewer cannot list
    _auth(client, "viewer1")
    assert client.get("/api/alerts").status_code == 403
    # analyst cannot scan (admin only) or edit config
    ha = _auth(client, "analyst1")
    assert client.post("/api/alerts/scan", headers=ha).status_code == 403
    assert client.get("/api/alerts/config").status_code == 403
    # admin scan without CSRF -> 403
    client.post("/api/auth/login", data={"username": "admin1", "password": "password1234"})
    assert client.post("/api/alerts/scan").status_code == 403


def test_config_get_put_admin(client):
    h = _auth(client, "admin1")
    cfg = client.get("/api/alerts/config", headers=h).json()
    assert cfg["min_proximity"] == 0.6
    r = client.put("/api/alerts/config", json={**cfg, "min_proximity": 0.95}, headers=h)
    assert r.status_code == 200
    assert client.get("/api/alerts/config", headers=h).json()["min_proximity"] == 0.95


def test_ack_requires_csrf(client):
    h = _auth(client, "admin1")
    client.post("/api/alerts/scan", headers=h)
    alerts = client.get("/api/alerts").json()
    aid = alerts[0]["id"]
    client.post("/api/auth/login", data={"username": "analyst1", "password": "password1234"})
    assert client.post(f"/api/alerts/{aid}/ack").status_code == 403   # no CSRF header
