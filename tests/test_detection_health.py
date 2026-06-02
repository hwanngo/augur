"""TDD: detection_health.compute_detection_health — pure, deterministic, corpus-time only.

Events are sourced via feed.load_normalized (for the corpus span) and detections via the
windowed_detections helper. Both are patched in tests to avoid touching disk / the engine.
"""
import ast
from datetime import datetime, timezone
from pathlib import Path

import pytest

from augur.api.detection_health import (
    compute_detection_health, HEALTH_STATES, SWEEP_BUCKETS, HONESTY_NOTE,
)
from augur.normalize.model import NormalizedEvent
from augur.topology.network import Topology
from augur.enums import Zone, Criticality, Severity
from augur.scenarios.schema import Scenario


# ── tiny in-memory topology ──────────────────────────────────────────────────
def _topo():
    return Topology(zones=[Zone.User_Endpoint], assets=[
        {"hostname": "HOST-A", "zone": Zone.User_Endpoint, "criticality": Criticality.CRITICAL,
         "os": "windows", "ip": "10.0.0.1"},
    ])


def _ev(ts):
    return NormalizedEvent(
        timestamp=datetime.fromisoformat(ts), kind="process_create", host="HOST-A",
        event_id="e", process_name="p.exe",
    )


def _scenario(scenario_id, *, name="S", severity="HIGH", os_family="windows",
              tactic="TA0002", technique="T1059", steps=2):
    """Build a minimal valid Scenario object for join/shape tests."""
    step_dicts = []
    for i in range(1, steps + 1):
        s = {"step_id": i, "name": f"step{i}",
             "matching_criteria": {"Node_Type": "Process", "process_name": {"equals": "p.exe"}}}
        if i > 1:
            s["temporal_link"] = {"previous_step": i - 1, "max_time_delta_seconds": 3600}
        step_dicts.append(s)
    return Scenario(
        scenario_metadata={"scenario_id": scenario_id, "name": name, "description": "d",
                           "severity": severity,
                           "mitre_mappings": [{"tactic": tactic, "technique": technique}],
                           "os_family": os_family},
        spatial_constraints={"applicable_zones": ["User_Endpoint"]},
        attack_sequence_flow={"steps": step_dicts},
        actionable_hunting_outputs={"validation_queries": [{"engine": "kql", "query": "x"}]},
    )


@pytest.fixture
def patched(monkeypatch):
    """Patch the two collaborators detection_health imports: load_normalized + windowed_detections.

    bag["events"]   -> list[NormalizedEvent] returned by load_normalized (for span).
    bag["windows"]  -> dict[str (to.isoformat()) -> list[public detection dict]] returned per call.
                       A missing bound returns [].
    """
    bag = {"events": [], "windows": {}}
    monkeypatch.setattr("augur.api.detection_health.load_normalized",
                        lambda _paths: list(bag["events"]))
    monkeypatch.setattr(
        "augur.api.detection_health.windowed_detections",
        lambda log_paths, topology, scenarios, *, frm, to: list(bag["windows"].get(to.isoformat(), [])),
    )
    return bag


def test_empty_feed_all_never(patched):
    scens = [_scenario("SCEN-WIN-001"), _scenario("SCEN-LNX-001")]
    out = compute_detection_health(["x.jsonl"], _topo(), scens)
    assert out["summary"]["scenarios_total"] == 2
    assert out["summary"]["by_state"] == {"FIRING": 0, "PARTIAL": 0, "SILENT": 0, "NEVER": 2}
    assert out["summary"]["corpus_span"] == {"from": None, "to": None}
    assert out["summary"]["sweep_buckets"] == SWEEP_BUCKETS
    assert out["summary"]["honesty_note"] == HONESTY_NOTE
    for row in out["scenarios"]:
        assert row["state"] == "NEVER"
        assert row["last_fired"] is None
        assert row["fire_count"] == 0
        assert row["max_proximity"] == 0.0
        assert row["affected_host_count"] == 0


def test_constants():
    assert HEALTH_STATES == ("FIRING", "PARTIAL", "SILENT", "NEVER")
    assert SWEEP_BUCKETS == 6
    assert "corpus" in HONESTY_NOTE.lower()
    assert "broken" in HONESTY_NOTE.lower()
