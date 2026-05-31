"""Per-window detections helper.

Mirrors `alerting.scan._detections_for`: read raws → normalize → sort by timestamp →
keep events within absolute [frm, to] bounds → build a fresh graph → run the engine.

Determinism (Invariant 1): the engine never sees "now". Bounds are absolute, injected
``datetime`` values resolved at the API layer. No wall-clock here.
"""
from dataclasses import asdict
from datetime import datetime

from augur.engine.runner import run_engine
from augur.graph.builder import build_graph
from augur.graph.networkx_backend import NetworkXBackend
from augur.ingest.jsonl import read_jsonl
from augur.normalize.ecs import normalize_events


def _public(d: dict) -> dict:
    return {k: v for k, v in d.items() if not k.startswith("_")}


def windowed_detections(log_paths, topology, scenarios, *, frm: datetime, to: datetime) -> list[dict]:
    """Compute the ranked detection list over events within [frm, to].

    Returns ``_public(asdict(d))`` dicts (private keys stripped), ranked exactly as the
    full pipeline ranks (proximity, severity, recency). ``min_proximity=0`` here — the
    caller applies any proximity floor after windowing.
    """
    raws: list[dict] = []
    for p in log_paths:
        raws.extend(read_jsonl(p))
    events = sorted(normalize_events(raws), key=lambda e: e.timestamp)
    events = [e for e in events if frm <= e.timestamp <= to]
    backend = NetworkXBackend()
    build_graph(events, topology, backend)
    return [_public(asdict(d)) for d in run_engine(backend, scenarios, min_proximity=0.0)]
