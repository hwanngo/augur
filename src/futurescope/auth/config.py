import os
import secrets
from dataclasses import dataclass

_VALID_ENVS = {"dev", "prod", "test"}


@dataclass(frozen=True)
class AuthConfig:
    env: str
    secret_key: str
    db_path: str
    cookie_secure: bool
    session_idle_seconds: int = 12 * 3600
    session_max_seconds: int = 7 * 24 * 3600
    rl_max_failures: int = 5
    rl_window_seconds: int = 15 * 60
    rl_lockout_seconds: int = 15 * 60
    min_password_len: int = 12


def load_config() -> AuthConfig:
    env = os.environ.get("FUTURESCOPE_ENV", "dev")
    if env not in _VALID_ENVS:
        raise RuntimeError(f"FUTURESCOPE_ENV must be one of {sorted(_VALID_ENVS)}, got {env!r}")
    secret = os.environ.get("FUTURESCOPE_SECRET_KEY")
    if not secret:
        if env == "prod":
            raise RuntimeError("FUTURESCOPE_SECRET_KEY is required when FUTURESCOPE_ENV=prod")
        secret = secrets.token_urlsafe(32)  # ephemeral; dev/test sessions don't survive restart
    # Secure cookies default to on in prod, but can be overridden (e.g. a prod stack
    # served over plain HTTP behind a TLS-terminating reverse proxy, or the bundled
    # docker compose demo on http://localhost).
    cookie_secure = env == "prod"
    override = os.environ.get("FUTURESCOPE_COOKIE_SECURE")
    if override is not None:
        cookie_secure = override.strip().lower() in ("1", "true", "yes", "on")
    return AuthConfig(
        env=env, secret_key=secret,
        db_path=os.environ.get("FUTURESCOPE_DB", "data/futurescope.db"),
        cookie_secure=cookie_secure,
    )
