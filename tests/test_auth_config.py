import pytest
from futurescope.auth.config import load_config


def test_dev_generates_ephemeral_secret(monkeypatch):
    monkeypatch.delenv("FUTURESCOPE_SECRET_KEY", raising=False)
    monkeypatch.setenv("FUTURESCOPE_ENV", "dev")
    c = load_config()
    assert c.env == "dev" and c.secret_key and c.cookie_secure is False


def test_prod_without_secret_fails(monkeypatch):
    monkeypatch.setenv("FUTURESCOPE_ENV", "prod")
    monkeypatch.delenv("FUTURESCOPE_SECRET_KEY", raising=False)
    with pytest.raises(RuntimeError):
        load_config()


def test_prod_with_secret_is_secure(monkeypatch):
    monkeypatch.setenv("FUTURESCOPE_ENV", "prod")
    monkeypatch.setenv("FUTURESCOPE_SECRET_KEY", "x" * 32)
    c = load_config()
    assert c.cookie_secure is True and c.secret_key == "x" * 32


def test_invalid_env_rejected(monkeypatch):
    monkeypatch.setenv("FUTURESCOPE_ENV", "weird")
    with pytest.raises(RuntimeError):
        load_config()
