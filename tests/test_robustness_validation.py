import ast
from pathlib import Path

import pytest

from augur.generative.synth import synthesize_trace
from augur.metrics.mutations import drop_step, stretch_temporal, relocate_zone
from augur.pipeline import default_scenarios, default_topology


def _scenario(scenario_id: str):
    for s in default_scenarios():
        if s.scenario_id == scenario_id:
            return s
    raise AssertionError(f"scenario {scenario_id} not found")


# ── drop_step ────────────────────────────────────────────────────────────────
def test_drop_step_removes_exactly_step_k_events():
    topo = default_topology()
    sc = _scenario("SCEN-WIN-001")
    trace = synthesize_trace(sc, topo)
    assert trace is not None
    k = sc.step_count
    guid = f"syn-p{k}"
    before = [e for e in trace if e.get("process_guid") == guid]
    assert before, "synth should tag step-k events with process_guid syn-p{k}"

    mutated = drop_step(trace, sc, k)

    # exactly the step-k events are gone
    assert all(e.get("process_guid") != guid for e in mutated)
    # everything else preserved, in order
    expected_rest = [e for e in trace if e.get("process_guid") != guid]
    assert mutated == expected_rest
    # original is untouched (pure)
    assert any(e.get("process_guid") == guid for e in trace)


def test_drop_step_rejects_out_of_range():
    topo = default_topology()
    sc = _scenario("SCEN-WIN-001")
    trace = synthesize_trace(sc, topo)
    with pytest.raises(ValueError):
        drop_step(trace, sc, 0)
    with pytest.raises(ValueError):
        drop_step(trace, sc, sc.step_count + 1)


# ── stretch_temporal ─────────────────────────────────────────────────────────
def test_stretch_temporal_pushes_step_k_past_gate():
    from datetime import datetime

    topo = default_topology()
    sc = _scenario("SCEN-WIN-001")
    trace = synthesize_trace(sc, topo)
    k = sc.step_count
    assert k >= 2
    step = sc.attack_sequence_flow.steps[k - 1]
    max_delta = step.temporal_link.max_time_delta_seconds

    mutated = stretch_temporal(trace, sc, k)

    def ts_of(events, gk):
        evs = [e for e in events if e.get("process_guid") == f"syn-p{gk}"]
        assert evs
        return datetime.fromisoformat(evs[0]["timestamp"])

    prev_ts = ts_of(mutated, k - 1)
    k_ts = ts_of(mutated, k)
    delta = (k_ts - prev_ts).total_seconds()
    assert delta == max_delta + 1  # overshoot the gate by exactly 1s

    # step k-1 is unchanged vs the original
    assert ts_of(trace, k - 1) == ts_of(mutated, k - 1)


def test_stretch_temporal_rejects_step_1():
    topo = default_topology()
    sc = _scenario("SCEN-WIN-001")
    trace = synthesize_trace(sc, topo)
    with pytest.raises(ValueError):
        stretch_temporal(trace, sc, 1)


# ── relocate_zone ────────────────────────────────────────────────────────────
def test_relocate_zone_retargets_all_hosts_off_zone():
    topo = default_topology()
    sc = _scenario("SCEN-WIN-001")
    trace = synthesize_trace(sc, topo)
    applicable = set(sc.spatial_constraints.applicable_zones)

    mutated, host = relocate_zone(trace, sc, topo)
    assert host is not None
    # every event now points at the single off-zone host
    assert {e["host"] for e in mutated} == {host}
    # that host's zone is NOT applicable
    zone, _crit = topo.enrich(host)
    assert zone.value not in applicable
    # original untouched
    assert {e["host"] for e in trace} != {host} or len(trace) == 0


from augur.metrics.robustness import (
    expected_proximity, evaluate_mutation, detection_robustness,
    MUTATION_KINDS, HONESTY_NOTE,
)


# ── expected_proximity (spec-derived, no engine) ─────────────────────────────
def test_expected_proximity_drop_step():
    sc = _scenario("SCEN-WIN-001")
    n = sc.step_count
    assert expected_proximity(sc, "drop_step", n) == round((n - 1) / n, 4)
    assert expected_proximity(sc, "drop_step", 1) is None  # anchor removed


def test_expected_proximity_stretch_truncates_before_k():
    sc = _scenario("SCEN-WIN-001")
    n = sc.step_count
    # LOCKED convention: stretch step k => matched prefix k-1 => (k-1)/n
    assert expected_proximity(sc, "stretch_temporal", n) == round((n - 1) / n, 4)


def test_expected_proximity_relocate_is_none():
    sc = _scenario("SCEN-WIN-001")
    assert expected_proximity(sc, "relocate_zone", None) is None


# ── evaluate_mutation (drives the real read-only pipeline) ───────────────────
def test_evaluate_mutation_drop_last_step_truncates():
    topo = default_topology()
    sc = _scenario("SCEN-WIN-001")
    n = sc.step_count
    row = evaluate_mutation(sc, topo, "drop_step", n)
    assert row["scenario_id"] == "SCEN-WIN-001"
    assert row["kind"] == "drop_step"
    assert row["expected"] == round((n - 1) / n, 4)
    assert row["observed"] == round((n - 1) / n, 4)
    assert row["pass"] is True
    assert row["status"] == "detected_correctly"


def test_evaluate_mutation_stretch_last_step_truncates():
    topo = default_topology()
    sc = _scenario("SCEN-WIN-001")
    n = sc.step_count
    row = evaluate_mutation(sc, topo, "stretch_temporal", n)
    assert row["expected"] == round((n - 1) / n, 4)
    assert row["observed"] == round((n - 1) / n, 4)
    assert row["pass"] is True
    assert row["status"] == "detected_correctly"


def test_evaluate_mutation_relocate_vanishes():
    topo = default_topology()
    sc = _scenario("SCEN-WIN-001")
    row = evaluate_mutation(sc, topo, "relocate_zone", None)
    assert row["expected"] is None
    assert row["observed"] is None
    assert row["pass"] is True
    assert row["status"] == "rejected_correctly"
