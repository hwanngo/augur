import pytest
from futurescope.pipeline import default_scenarios
from futurescope.metrics.coverage import TACTIC_NAMES, mitre_coverage


def test_tactic_names_has_14_entries():
    assert len(TACTIC_NAMES) == 14
    assert TACTIC_NAMES["TA0001"] == "Initial Access"
    assert TACTIC_NAMES["TA0009"] == "Collection"
    assert TACTIC_NAMES["TA0042"] == "Resource Development"
    assert TACTIC_NAMES["TA0043"] == "Reconnaissance"


def test_mitre_coverage_real_library():
    scenarios = default_scenarios()
    cov = mitre_coverage(scenarios)

    assert cov["scenario_count"] == 106
    assert len(cov["tactics_covered"]) == 11
    assert "TA0009" in cov["tactics_missing"]
    assert "TA0042" in cov["tactics_missing"]
    assert "TA0043" in cov["tactics_missing"]
    assert len(cov["tactics_missing"]) == 3
    # coverage pct
    assert abs(cov["tactic_coverage_pct"] - 11 / 14) < 1e-6
    # sorted lists
    assert cov["tactics_covered"] == sorted(cov["tactics_covered"])
    assert cov["tactics_missing"] == sorted(cov["tactics_missing"])
    assert cov["techniques"] == sorted(cov["techniques"])
    # per_tactic sums to at most scenario_count (scenarios can have multiple tactics)
    assert sum(cov["per_tactic"].values()) >= cov["scenario_count"]


def test_mitre_coverage_empty():
    cov = mitre_coverage([])
    assert cov["scenario_count"] == 0
    assert cov["tactics_covered"] == []
    assert cov["techniques"] == []
    assert cov["tactic_coverage_pct"] == 0.0
    assert set(cov["tactics_missing"]) == set(TACTIC_NAMES.keys())
