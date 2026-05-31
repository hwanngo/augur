import json
import os
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request, status
from pydantic import BaseModel, Field, field_validator

from futurescope.auth.deps import AuthState, get_state, require_role, verify_csrf
from futurescope.alerting.acfg import AlertConfigStore, build_sink_factory
from futurescope.alerting.config import AlertConfig
from futurescope.alerting.scan import run_scan
from futurescope.alerting.store import AlertStore
from futurescope.connectors import JsonlSource

_VALID_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}

alerting_router = APIRouter(prefix="/api/alerts", tags=["alerting"])


class _AlertingState:
    def __init__(self, store: AlertStore, config_store: AlertConfigStore, scan_source_path: str) -> None:
        self.alerts = store
        self.cfg = config_store
        self.scan_source_path = scan_source_path


def _astate(request: Request) -> _AlertingState:
    return request.app.state.alerting


def _ip(request: Request) -> str:
    return request.client.host if request.client else "?"


def _parse_window_seconds() -> float | None:
    """Read FUTURESCOPE_SCAN_WINDOW_SECONDS from env; return None if unset or <= 0."""
    raw = os.environ.get("FUTURESCOPE_SCAN_WINDOW_SECONDS", "0")
    try:
        value = float(raw)
    except (ValueError, TypeError):
        return None
    return value if value > 0 else None


def scan_state(astate, *, now, source=None) -> dict:
    """Run one scan cycle from the alerting state. Shared by POST /scan and the 3d monitor."""
    raw = astate.cfg.get()
    cfg = AlertConfig(min_proximity=raw["min_proximity"], auto_resolve_cycles=raw["auto_resolve_cycles"])
    src = source if source is not None else JsonlSource(astate.scan_source_path)
    window_seconds = _parse_window_seconds()
    return run_scan(astate.alerts, src, cfg, rules=raw.get("rules", []),
                    sink_factory=build_sink_factory(raw.get("sinks", {})), now=now,
                    window_seconds=window_seconds)


def _alert_view(a) -> dict:
    return {"id": a.id, "scenario_id": a.scenario_id, "scenario_name": a.scenario_name,
            "severity": a.severity, "affected_hosts": a.affected_hosts, "proximity": a.proximity,
            "band": a.band, "state": a.state, "first_seen": a.first_seen, "last_seen": a.last_seen,
            "count": a.count, "notified_band": a.notified_band, "created_at": a.created_at,
            "detection": json.loads(a.detection_json) if a.detection_json else {}}


class _ConfigBody(BaseModel):
    min_proximity: float = Field(ge=0.0, le=1.0)
    auto_resolve_cycles: int = Field(ge=0, default=0)
    rules: list = []
    sinks: dict = {}

    @field_validator("rules")
    @classmethod
    def _validate_rules(cls, rules: list) -> list:
        for i, rule in enumerate(rules):
            if not isinstance(rule, dict):
                raise ValueError(f"rule[{i}] must be a dict")
            min_sev = rule.get("min_severity")
            if min_sev is not None and min_sev not in _VALID_SEVERITIES:
                raise ValueError(
                    f"rule[{i}].min_severity {min_sev!r} must be one of {sorted(_VALID_SEVERITIES)} or null"
                )
            min_prox = rule.get("min_proximity")
            if min_prox is not None and not (0.0 <= min_prox <= 1.0):
                raise ValueError(
                    f"rule[{i}].min_proximity {min_prox!r} must be in [0.0, 1.0] or null"
                )
            sinks = rule.get("sinks")
            if sinks is not None and not isinstance(sinks, list):
                raise ValueError(f"rule[{i}].sinks must be a list")
        return rules


@alerting_router.get("")
def list_alerts(request: Request, state_f: str | None = Query(None, alias="state"),
                severity: str | None = Query(None), user=Depends(require_role("analyst"))):
    return [_alert_view(a) for a in _astate(request).alerts.list(state=state_f, severity=severity)]


@alerting_router.get("/summary")
def summary(request: Request, user=Depends(require_role("analyst"))):
    return _astate(request).alerts.summary()


@alerting_router.get("/config")
def get_config(request: Request, user=Depends(require_role("admin"))):
    return _astate(request).cfg.get()


@alerting_router.put("/config")
def put_config(body: _ConfigBody, request: Request, user=Depends(require_role("admin")),
               _csrf: None = Depends(verify_csrf), auth: AuthState = Depends(get_state)):
    _astate(request).cfg.put(body.model_dump())
    auth.events.log("alert_config_update", username=user.username, ip=_ip(request),
                    detail=f"min_proximity={body.min_proximity}")
    return {"status": "ok"}


@alerting_router.post("/scan")
def scan(request: Request, user=Depends(require_role("admin")),
         _csrf: None = Depends(verify_csrf), auth: AuthState = Depends(get_state)):
    st = _astate(request)
    counts = scan_state(st, now=datetime.now(timezone.utc))
    auth.events.log("alert_scan", username=user.username, ip=_ip(request),
                    detail=f"created={counts['created']} notified={counts['notified']}")
    return counts


@alerting_router.get("/{aid}")
def get_alert(aid: str, request: Request, user=Depends(require_role("analyst"))):
    st = _astate(request)
    a = st.alerts.get(aid)
    if a is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "alert not found")
    view = _alert_view(a)
    view["events"] = [{"ts": e.ts, "actor": e.actor, "event": e.event, "detail": e.detail}
                      for e in st.alerts.list_events(aid)]
    return view


@alerting_router.post("/{aid}/ack")
def ack(aid: str, request: Request, user=Depends(require_role("analyst")),
        _csrf: None = Depends(verify_csrf)):
    st = _astate(request)
    a = st.alerts.get(aid)
    if a is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "alert not found")
    st.alerts.set_state(aid, "acknowledged", actor=user.username)
    return {"status": "acknowledged", "id": aid}


def attach_alerting(app: FastAPI, state: AuthState, *, scan_source_path: str | None = None) -> _AlertingState:
    store = AlertStore(state.conn)
    config_store = AlertConfigStore(state.conn)
    src = scan_source_path or os.environ.get("FUTURESCOPE_LOGS", "sample_data/corpus/enterprise_day.jsonl")
    app.state.alerting = _AlertingState(store, config_store, src)
    app.include_router(alerting_router)
    return app.state.alerting
