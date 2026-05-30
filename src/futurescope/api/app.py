import os
from dataclasses import asdict
from pathlib import Path
from fastapi import FastAPI, Depends
from fastapi.staticfiles import StaticFiles
from futurescope.pipeline import build_backend, default_topology, default_scenarios
from futurescope.engine.runner import run_engine
from futurescope.auth.router import attach_auth
from futurescope.auth.deps import require_role

_WEB = Path(__file__).resolve().parent.parent / "web"


def create_app(log_paths: list[str] | None = None) -> FastAPI:
    log_paths = log_paths or [os.environ.get("FUTURESCOPE_LOGS", "sample_data/corpus/enterprise_day.jsonl")]
    topology = default_topology()
    scenarios = default_scenarios()
    backend = build_backend(log_paths, topology)

    # The loaded log feed is static, so the full ranked detection list never changes.
    # Compute it ONCE at startup and just filter per request — this keeps /api/detections
    # O(filter) instead of re-running the engine on every call (e.g. a dragged slider).
    all_detections = [_public(asdict(d)) for d in run_engine(backend, scenarios, min_proximity=0.0)]

    app = FastAPI(title="FutureScope")

    @app.get("/api/health")
    def health():
        return {"status": "ok"}

    @app.get("/api/detections")
    def detections(min_proximity: float = 0.30, _=Depends(require_role("viewer"))):
        return [d for d in all_detections if d["proximity"] >= min_proximity]

    @app.get("/api/scenarios")
    def list_scenarios(_=Depends(require_role("viewer"))):
        return [{"scenario_id": s.scenario_id, "name": s.name, "severity": s.severity.value,
                 "steps": s.step_count,
                 "mitre": [m.model_dump() for m in s.scenario_metadata.mitre_mappings]}
                for s in scenarios]

    @app.get("/api/topology")
    def topology_endpoint(_=Depends(require_role("viewer"))):
        return {"zones": [z.value for z in topology.zones],
                "assets": [a.model_dump() for a in topology.assets]}

    attach_auth(app)                      # mounts /api/auth + /api/users, sets app.state.auth
    if _WEB.exists():
        app.mount("/", StaticFiles(directory=str(_WEB), html=True), name="web")
    return app


def _public(d: dict) -> dict:
    return {k: v for k, v in d.items() if not k.startswith("_")}
