from fastapi import APIRouter, Depends, FastAPI, Form, HTTPException, Request, Response, status

from futurescope.auth.config import load_config
from futurescope.auth.deps import (COOKIE_NAME, AuthState, get_current_user, get_state, verify_csrf)
from futurescope.auth.hashing import hash_password, needs_rehash, verify_password
from futurescope.auth.ratelimit import RateLimiter
from futurescope.auth.store import connect

auth_router = APIRouter(prefix="/api/auth", tags=["auth"])

# Precomputed once: used to run an argon2 verify for unknown/disabled users so an
# attacker cannot distinguish "no such user" (fast) from "wrong password" (slow argon2).
_DUMMY_HASH = hash_password("timing-equalizer-not-a-real-account")


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "?"


@auth_router.post("/login")
def login(request: Request, response: Response, username: str = Form(...),
          password: str = Form(...), state: AuthState = Depends(get_state)):
    ip = _client_ip(request)
    if state.rl.is_locked(username):
        state.events.log("login_lockout", username=username, ip=ip)
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "too many attempts; try later")
    user = state.users.get_by_username(username)
    if user is None or user.disabled:
        verify_password(_DUMMY_HASH, password)   # equalize timing with a real argon2 verify
        ok = False
    else:
        ok = verify_password(user.password_hash, password)
    if not ok:
        state.rl.record_failure(username)
        state.events.log("login_failed", username=username, ip=ip)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid credentials")
    if needs_rehash(user.password_hash):
        state.users.set_password(user.id, hash_password(password))
    state.rl.reset(username)
    sess = state.sessions.create_session(user.id)
    state.events.log("login_ok", username=username, ip=ip)
    response.set_cookie(COOKIE_NAME, sess.id, httponly=True, samesite="strict",
                        secure=state.config.cookie_secure, path="/")
    return {"user": user.username, "role": user.role, "csrf_token": sess.csrf_token}


@auth_router.post("/logout")
def logout(request: Request, response: Response, _csrf: None = Depends(verify_csrf),
           user=Depends(get_current_user), state: AuthState = Depends(get_state)):
    sid = request.cookies.get(COOKIE_NAME)
    if sid:
        state.sessions.delete(sid)
    response.delete_cookie(COOKIE_NAME, path="/")
    state.events.log("logout", username=user.username, ip=_client_ip(request))
    return {"ok": True}


@auth_router.get("/me")
def me(user=Depends(get_current_user)):
    return {"id": user.id, "username": user.username, "role": user.role}


def attach_auth(app: FastAPI, *, rate_limiter: RateLimiter | None = None) -> AuthState:
    """Create the auth store, mount routers, bootstrap admin, return the AuthState."""
    from futurescope.auth.users_router import users_router  # Task 7
    from futurescope.auth.bootstrap import bootstrap_admin   # Task 7

    config = load_config()
    conn = connect(config.db_path)
    rl = rate_limiter or RateLimiter(config.rl_max_failures, config.rl_window_seconds,
                                     config.rl_lockout_seconds)
    state = AuthState(conn, config, rl)
    app.state.auth = state
    app.include_router(auth_router)
    app.include_router(users_router)
    bootstrap_admin(state)
    return state
