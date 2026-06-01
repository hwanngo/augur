"""Shared auth policy helpers (password strength, etc.)."""
from fastapi import HTTPException, status

from augur.auth.config import load_config

_MINLEN = load_config().min_password_len   # 12
_MAXLEN = 1024   # argon2 hashing is CPU-bound; cap input to avoid a DoS vector


def check_password(password: str, username: str) -> None:
    """Raise HTTP 422 if the password violates the strength policy."""
    if len(password) < _MINLEN or username.lower() in password.lower():
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            f"password must be >= {_MINLEN} chars and not contain the username",
        )
    if len(password) > _MAXLEN:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            f"password must be <= {_MAXLEN} chars",
        )
