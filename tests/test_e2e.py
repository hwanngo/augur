from fastapi.testclient import TestClient
from futurescope.api.app import create_app


def test_full_pipeline_via_api():
    """logs -> normalize -> graph -> engine -> API -> ranked detections."""
    client = TestClient(create_app(log_paths=["sample_data/acceptance/demo.jsonl"]))
    data = client.get("/api/detections").json()
    by_id = {d["scenario_id"]: d for d in data}
    assert by_id["SCEN-2026-001"]["proximity"] == 1.0
    assert by_id["SCEN-2026-001"]["severity"] == "CRITICAL"
    assert by_id["SCEN-2026-009"]["proximity"] == 0.75
    # ranking: 1.0 before 0.75
    assert data[0]["proximity"] >= data[-1]["proximity"]
    # hunting queries present and copyable
    assert any(q.get("query") for q in by_id["SCEN-2026-001"]["hunting_queries"])
