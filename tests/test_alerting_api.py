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


# ── FIX 1: validate alert config at the API boundary ────────────────────────

def test_put_config_min_proximity_out_of_range_returns_422(client):
    """min_proximity=999 must be rejected with 422, not silently accepted."""
    h = _auth(client, "admin1")
    cfg = client.get("/api/alerts/config", headers=h).json()
    r = client.put("/api/alerts/config", json={**cfg, "min_proximity": 999}, headers=h)
    assert r.status_code == 422, f"expected 422 but got {r.status_code}: {r.text}"


def test_put_config_negative_min_proximity_returns_422(client):
    """min_proximity=-5 must be rejected with 422."""
    h = _auth(client, "admin1")
    cfg = client.get("/api/alerts/config", headers=h).json()
    r = client.put("/api/alerts/config", json={**cfg, "min_proximity": -5}, headers=h)
    assert r.status_code == 422, f"expected 422 but got {r.status_code}: {r.text}"


def test_put_config_negative_auto_resolve_cycles_returns_422(client):
    """auto_resolve_cycles=-1 must be rejected with 422."""
    h = _auth(client, "admin1")
    cfg = client.get("/api/alerts/config", headers=h).json()
    r = client.put("/api/alerts/config", json={**cfg, "auto_resolve_cycles": -1}, headers=h)
    assert r.status_code == 422, f"expected 422 but got {r.status_code}: {r.text}"


def test_put_config_invalid_rule_min_severity_returns_422(client):
    """A rule with min_severity='EXTREME' (not a valid Severity) must be rejected with 422."""
    h = _auth(client, "admin1")
    cfg = client.get("/api/alerts/config", headers=h).json()
    bad_rules = [{"min_severity": "EXTREME", "min_proximity": None, "sinks": ["x"]}]
    r = client.put("/api/alerts/config", json={**cfg, "rules": bad_rules}, headers=h)
    assert r.status_code == 422, f"expected 422 but got {r.status_code}: {r.text}"


def test_put_config_rule_sinks_not_list_returns_422(client):
    """A rule with sinks='not-a-list' must be rejected with 422."""
    h = _auth(client, "admin1")
    cfg = client.get("/api/alerts/config", headers=h).json()
    bad_rules = [{"min_severity": None, "min_proximity": None, "sinks": "not-a-list"}]
    r = client.put("/api/alerts/config", json={**cfg, "rules": bad_rules}, headers=h)
    assert r.status_code == 422, f"expected 422 but got {r.status_code}: {r.text}"


def test_put_config_rule_min_proximity_out_of_range_returns_422(client):
    """A rule with min_proximity=1.5 must be rejected with 422."""
    h = _auth(client, "admin1")
    cfg = client.get("/api/alerts/config", headers=h).json()
    bad_rules = [{"min_severity": None, "min_proximity": 1.5, "sinks": ["x"]}]
    r = client.put("/api/alerts/config", json={**cfg, "rules": bad_rules}, headers=h)
    assert r.status_code == 422, f"expected 422 but got {r.status_code}: {r.text}"


def test_put_config_valid_config_still_200(client):
    """A fully valid config must still be accepted (200)."""
    h = _auth(client, "admin1")
    cfg = client.get("/api/alerts/config", headers=h).json()
    valid = {**cfg, "min_proximity": 0.8, "auto_resolve_cycles": 2,
             "rules": [{"min_severity": "HIGH", "min_proximity": 0.7, "sinks": ["slack"]}]}
    r = client.put("/api/alerts/config", json=valid, headers=h)
    assert r.status_code == 200, f"expected 200 but got {r.status_code}: {r.text}"


# ── NIT: 404 for unknown alert id ────────────────────────────────────────────

def test_get_unknown_alert_id_returns_404(client):
    """GET /api/alerts/doesnotexist must return 404."""
    _auth(client, "analyst1")
    r = client.get("/api/alerts/doesnotexist")
    assert r.status_code == 404, f"expected 404 but got {r.status_code}"


def test_ack_unknown_alert_id_returns_404(client):
    """POST /api/alerts/doesnotexist/ack (analyst+CSRF) must return 404."""
    ha = _auth(client, "analyst1")
    r = client.post("/api/alerts/doesnotexist/ack", headers=ha)
    assert r.status_code == 404, f"expected 404 but got {r.status_code}"
