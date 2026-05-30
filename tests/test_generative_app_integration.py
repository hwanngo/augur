from fastapi.testclient import TestClient
from futurescope.api.app import create_app


def test_app_mounts_generative_endpoints(tmp_path, monkeypatch):
    monkeypatch.setenv("FUTURESCOPE_ENV", "test")
    monkeypatch.setenv("FUTURESCOPE_DB", str(tmp_path / "app.db"))
    app = create_app(log_paths=["sample_data/acceptance/true_positive.jsonl"])
    c = TestClient(app)
    # unauthenticated => 401 (route exists and is auth-gated, not 404)
    assert c.get("/api/candidates").status_code == 401
