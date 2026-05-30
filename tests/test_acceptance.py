import pytest
from futurescope.engine.runner import run_engine
from futurescope.pipeline import build_backend, default_topology, default_scenarios

SCN = default_scenarios()
TOPO = default_topology()


def _detections(path, min_proximity=0.30):
    backend = build_backend([path], TOPO)
    return {d.scenario_id: d for d in run_engine(backend, SCN, min_proximity=min_proximity)}


def test_true_positive_full_scenario():
    dets = _detections("sample_data/acceptance/true_positive.jsonl")
    assert "SCEN-2026-001" in dets
    assert dets["SCEN-2026-001"].proximity == 1.0
    assert dets["SCEN-2026-001"].affected_hosts == ["HR_User_PC"]


def test_partial_scenario_proximity():
    dets = _detections("sample_data/acceptance/partial.jsonl")
    assert dets["SCEN-2026-001"].proximity == 0.6


def test_benign_does_not_fire():
    dets = _detections("sample_data/acceptance/benign.jsonl")
    assert dets == {}  # nothing >= 0.30


def test_temporal_window_violation_is_partial_not_full():
    dets = _detections("sample_data/acceptance/temporal_violation.jsonl")
    assert dets["SCEN-2026-001"].proximity == 0.8  # step 5 suppressed by window


def test_spatial_constraint_suppresses_detection():
    dets = _detections("sample_data/acceptance/spatial_violation.jsonl")
    assert "SCEN-2026-001" not in dets  # DMZ host cannot anchor


def test_demo_feed_has_multiple_ranked_detections():
    dets = _detections("sample_data/acceptance/demo.jsonl")
    assert dets["SCEN-2026-001"].proximity == 1.0
    assert dets["SCEN-2026-009"].proximity == 0.75
