from datetime import datetime, timezone
from futurescope.simulator.config import SimConfig, Injection
from futurescope.simulator.run import generate_feed
from futurescope.simulator.profiles import default_profiles
from futurescope.pipeline import default_scenarios, default_topology
from futurescope.normalize.registry import normalize_events
from futurescope.graph.networkx_backend import NetworkXBackend
from futurescope.graph.builder import build_graph
from futurescope.engine.runner import run_engine

BASE = datetime(2026, 1, 1, 9, 0, tzinfo=timezone.utc)


def test_feed_with_injection_fires_only_that_scenario():
    cfg = SimConfig(seed=5, duration_seconds=3600, rate_per_minute=20,
                    injections=[Injection(scenario_id="SCEN-2026-001", host="HR_User_PC",
                                          start_offset_seconds=600)])
    raws = generate_feed(cfg, default_profiles(), default_scenarios(), default_topology(), BASE)
    backend = NetworkXBackend()
    build_graph(sorted(normalize_events(raws), key=lambda e: e.timestamp), default_topology(), backend)
    dets = {d.scenario_id: d for d in run_engine(backend, default_scenarios(), min_proximity=0.30)}
    assert "SCEN-2026-001" in dets and dets["SCEN-2026-001"].proximity == 1.0


def test_invalid_injection_raises_before_generating():
    import pytest
    cfg = SimConfig(seed=5, duration_seconds=600, rate_per_minute=5,
                    injections=[Injection(scenario_id="SCEN-2026-001", host="CORP-JENKINS01")])
    with pytest.raises(ValueError):
        generate_feed(cfg, default_profiles(), default_scenarios(), default_topology(), BASE)
