from fastapi.testclient import TestClient
from futurescope.api.app import create_app


def test_dashboard_index_served():
    client = TestClient(create_app(log_paths=["sample_data/acceptance/demo.jsonl"]))
    r = client.get("/")
    assert r.status_code == 200
    assert "FutureScope" in r.text
    assert "app.js" in r.text
