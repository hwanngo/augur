"""Criteria cross-step overlap diagnostic — informational, NON-GATING.

Proves the drop_step intermediate/anchor precision signal is surfaced honestly
(not silently scoped away) AND that it never enters the robustness pass/fail gate.
Deterministic: fixed scenarios + topology + synth.
"""
from __future__ import annotations

from augur.metrics.report import build_report
from augur.metrics.robustness import (
    criteria_overlap_diagnostic,
    detection_robustness,
)
from augur.pipeline import default_scenarios, default_topology


def test_overlap_diagnostic_flags_known_divergences():
    scens = default_scenarios()
    topo = default_topology()
    d = criteria_overlap_diagnostic(scens, topo)

    by_id = {(r["scenario_id"], r["step_id"]): r for r in d["rows"]}

    # Anchor drop on SCEN-LNX-005: step 1 (bash/sh) is a superset of step 3 (bash),
    # so a surviving step-3 event re-anchors a 1-step prefix → 0.3333 (expected None).
    lnx = by_id[("SCEN-LNX-005", 1)]
    assert lnx["kind"] == "anchor"
    assert lnx["naive_expected"] is None
    assert lnx["observed"] == 0.3333

    # Intermediate drop on SCEN-MAC-001: step 2 ({sh,bash,curl}) is a superset of
    # step 3's curl, so the full chain still completes → 1.0 (naive oracle 0.3333).
    mac = by_id[("SCEN-MAC-001", 2)]
    assert mac["kind"] == "intermediate"
    assert mac["naive_expected"] == 0.3333
    assert mac["observed"] == 1.0


def test_overlap_diagnostic_is_deterministic():
    scens, topo = default_scenarios(), default_topology()
    assert criteria_overlap_diagnostic(scens, topo) == criteria_overlap_diagnostic(scens, topo)


def test_overlap_excluded_from_robustness_gate():
    """The diagnostic must NEVER affect the robustness pass/fail aggregate."""
    scens, topo = default_scenarios(), default_topology()
    rob = detection_robustness(scens, topo, all_steps=True)
    # Gate is clean despite the overlap findings existing.
    assert rob["aggregate"]["failed"] == 0
    # And the overlap diagnostic is a separate structure, not a robustness row.
    assert "criteria_overlap" not in rob


def test_report_includes_overlap_only_under_all_steps():
    from datetime import datetime, timezone

    scens, topo = default_scenarios(), default_topology()
    ts = datetime(2026, 6, 2, tzinfo=timezone.utc)

    plain = build_report(scens, topo, [], ts, all_steps=False)
    assert "criteria_overlap" not in plain

    deep = build_report(scens, topo, [], ts, all_steps=True)
    assert "criteria_overlap" in deep
    assert deep["criteria_overlap"]["flagged"] >= 2
    assert "NOT a gate failure" in deep["criteria_overlap"]["note"]
