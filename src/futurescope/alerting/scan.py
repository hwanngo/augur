from datetime import datetime

from futurescope.alerting.config import AlertConfig
from futurescope.alerting.evaluator import _dedup_key, evaluate
from futurescope.alerting.notify import route_notifications
from futurescope.alerting.store import AlertStore, apply_evaluation
from futurescope.engine.runner import run_engine
from futurescope.graph.builder import build_graph
from futurescope.graph.networkx_backend import NetworkXBackend
from futurescope.normalize.ecs import normalize_events
from futurescope.pipeline import default_scenarios, default_topology


def _detections_for(source, scenarios, topology):
    raws = list(source.read())
    events = sorted(normalize_events(raws), key=lambda e: e.timestamp)
    backend = NetworkXBackend()
    build_graph(events, topology, backend)
    return run_engine(backend, scenarios, min_proximity=0.0)   # evaluator gates at alert threshold


def run_scan(store: AlertStore, source, config: AlertConfig, *, rules, sink_factory,
             now: datetime, scenarios=None, topology=None) -> dict:
    scenarios = scenarios if scenarios is not None else default_scenarios()
    topology = topology if topology is not None else default_topology()
    detections = _detections_for(source, scenarios, topology)
    existing = {a.dedup_key: a for a in store.list()}
    result = evaluate(detections, existing, config, now)
    counts = apply_evaluation(store, result)
    det_by_key = {_dedup_key(d): d for d in detections}
    pairs = [(a, det_by_key[a.dedup_key]) for a in (result.created + result.escalated)
             if a.dedup_key in det_by_key]
    counts["notified"] = route_notifications(pairs, rules, sink_factory)
    return counts
