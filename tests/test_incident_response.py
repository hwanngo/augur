"""TDD: incident consolidated response — pure fold over public incident dicts + build_playbook."""
import ast
from pathlib import Path

import pytest

from augur.api.incident_response import (
    HONESTY_NOTE,
    _validate,
    build_incident_response,
    build_all_incident_responses,
)
from augur.pipeline import default_scenarios, default_topology
from augur.response.playbook import build_playbook


@pytest.fixture(scope="module")
def scenarios():
    return default_scenarios()


@pytest.fixture(scope="module")
def topology():
    return default_topology()


def _inc(incident_id, member_ids, *, top_severity="HIGH", hosts=None):
    """Build a minimal public-incident-shaped dict for tests."""
    return {
        "incident_id": incident_id,
        "size": len(member_ids),
        "members": [{"scenario_id": sid, "name": sid, "severity": top_severity,
                     "proximity": 1.0, "affected_hosts": [], "latest_ts": None}
                    for sid in member_ids],
        "members_truncated": False,
        "hosts": hosts or [],
        "techniques": [],
        "first_ts": None, "last_ts": None,
        "top_severity": top_severity, "max_proximity": 1.0, "score": 1.0,
        "relations": [],
        "honesty_note": "incident note",
    }


def test_honesty_note_is_a_nonempty_standard_template_string():
    assert isinstance(HONESTY_NOTE, str)
    assert "STANDARD" in HONESTY_NOTE
    assert "NOT a bespoke" in HONESTY_NOTE


def test_validate_rejects_non_dict():
    with pytest.raises(ValueError):
        _validate("not a dict")


def test_validate_rejects_missing_incident_id():
    with pytest.raises(ValueError):
        _validate({"members": []})


def test_validate_rejects_missing_members():
    with pytest.raises(ValueError):
        _validate({"incident_id": "INC-0001"})


def test_validate_rejects_member_without_scenario_id():
    with pytest.raises(ValueError):
        _validate({"incident_id": "INC-0001", "members": [{"name": "x"}]})


def test_validate_accepts_well_formed_incident():
    inc = _inc("INC-0001", ["SCEN-WIN-001"])
    assert _validate(inc) is inc
