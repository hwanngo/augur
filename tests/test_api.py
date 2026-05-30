import pytest
from fastapi.testclient import TestClient
from futurescope.api.app import create_app
from futurescope.auth.hashing import hash_password


@pytest.fixture
def client():
    app = create_app(log_paths=["sample_data/acceptance/demo.jsonl"])
    app.state.auth.users.create_user("t", hash_password("password1234"), "viewer")
    c = TestClient(app)
    c.post("/api/auth/login", data={"username": "t", "password": "password1234"})
    return c


def test_health():
    app = create_app(log_paths=["sample_data/acceptance/demo.jsonl"])
    assert TestClient(app).get("/api/health").json() == {"status": "ok"}


def test_detections_ranked(client):
    r = client.get("/api/detections")
    assert r.status_code == 200
    data = r.json()
    assert data[0]["scenario_id"] == "SCEN-2026-001"
    assert data[0]["proximity"] == 1.0
    assert "hunting_queries" in data[0]


def test_detections_min_proximity_param(client):
    r = client.get("/api/detections?min_proximity=0.9")
    ids = [d["scenario_id"] for d in r.json()]
    assert "SCEN-2026-009" not in ids  # 0.75 filtered out


def test_scenarios_and_topology_endpoints(client):
    assert len(client.get("/api/scenarios").json()) >= 100   # library grows over time
    assert "assets" in client.get("/api/topology").json()
