from fastapi.testclient import TestClient
from futurescope.api.app import create_app


def _client():
    app = create_app(log_paths=["sample_data/acceptance/demo.jsonl"])
    return TestClient(app)


def test_health():
    assert _client().get("/api/health").json() == {"status": "ok"}


def test_detections_ranked():
    r = _client().get("/api/detections")
    assert r.status_code == 200
    data = r.json()
    assert data[0]["scenario_id"] == "SCEN-2026-001"
    assert data[0]["proximity"] == 1.0
    assert "hunting_queries" in data[0]


def test_detections_min_proximity_param():
    r = _client().get("/api/detections?min_proximity=0.9")
    ids = [d["scenario_id"] for d in r.json()]
    assert "SCEN-2026-009" not in ids  # 0.75 filtered out


def test_scenarios_and_topology_endpoints():
    c = _client()
    assert len(c.get("/api/scenarios").json()) >= 100   # library grows over time
    assert "assets" in c.get("/api/topology").json()
