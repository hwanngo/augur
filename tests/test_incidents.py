"""TDD: incidents.cluster_incidents — pure, deterministic, corpus-time-only campaign clustering.

Consumes public detection dicts (the `_public` shape from windowed_detections), the scenario
library (for the technique join), and a live Topology (authoritative zone/criticality). NO engine,
NO networkx, NO graph backend, NO now(), NO randomness, NO persistence.
"""
import ast
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from augur.api.incidents import (
    cluster_incidents, _scenario_technique_map, _detection_window, _edges, _components,
    TEMPORAL_HORIZON_SECONDS, MAX_DETECTIONS, MAX_MEMBERS_LISTED, SEV_RANK, HONESTY_NOTE,
)
from augur.topology.network import Topology
from augur.enums import Zone, Criticality
from augur.scenarios.schema import Scenario


# ── tiny in-memory topology ──────────────────────────────────────────────────
def _topo():
    return Topology(zones=[Zone.User_Endpoint], assets=[
        {"hostname": "HOST-A", "zone": Zone.User_Endpoint, "criticality": Criticality.CRITICAL,
         "os": "windows", "ip": "10.0.0.1"},
        {"hostname": "HOST-B", "zone": Zone.User_Endpoint, "criticality": Criticality.LOW,
         "os": "windows", "ip": "10.0.0.2"},
    ])


def _scenario(scenario_id, *, name="S", severity="HIGH", os_family="windows",
              tactic="TA0002", technique="T1059", steps=2):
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


def _det(scenario_id, *, severity="HIGH", proximity=1.0, hosts=("HOST-A",),
         ts="2026-01-01T10:00:00+00:00", name="S"):
    """A public detection dict; matched_steps carry the timestamp (no _latest_ts in public dicts)."""
    return {
        "scenario_id": scenario_id, "name": name, "severity": severity,
        "proximity": proximity,
        "matched_steps": [{"step_id": 1, "name": "step1", "element_id": "e1",
                           "host": hosts[0], "timestamp": ts}],
        "missing_steps": [],
        "affected_hosts": list(hosts), "affected_zones": ["User_Endpoint"], "hunting_queries": [],
    }


# ── Task 1 tests ──────────────────────────────────────────────────────────────
def test_constants():
    assert TEMPORAL_HORIZON_SECONDS == 3600
    assert MAX_DETECTIONS == 500
    assert MAX_MEMBERS_LISTED == 50
    assert SEV_RANK == {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    assert "CORRELATION" in HONESTY_NOTE
    assert "campaign" in HONESTY_NOTE.lower()


def test_scenario_technique_map():
    scens = [_scenario("SCEN-WIN-001", technique="T1059"),
             _scenario("SCEN-LNX-001", technique="T1003")]
    m = _scenario_technique_map(scens)
    assert m["SCEN-WIN-001"] == frozenset({"T1059"})
    assert m["SCEN-LNX-001"] == frozenset({"T1003"})
    # frozenset so it is hashable / immutable
    assert isinstance(m["SCEN-WIN-001"], frozenset)
