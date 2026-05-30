import pytest


@pytest.fixture(autouse=True)
def _auth_env(monkeypatch, tmp_path):
    monkeypatch.setenv("FUTURESCOPE_ENV", "test")
    monkeypatch.setenv("FUTURESCOPE_DB", str(tmp_path / "futurescope-test.db"))
