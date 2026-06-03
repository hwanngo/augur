"""replay_detection — pure helper that reads the precomputed dashboard detection list (no engine re-run).
Plus /api/drill replay-route + /api/scenarios synthesizable-field tests (added in later tasks)."""
from augur.api.drill import replay_detection


_FAKE_DETS = [
    {"scenario_id": "SCEN-REAL-WIN-T1548-002-001", "name": "UAC bypass", "severity": "HIGH",
     "proximity": 1.0, "affected_hosts": ["WORKSTATION5.theshire.local"],
     "affected_zones": ["User_Endpoint"], "matched_steps": [], "missing_steps": [],
     "hunting_queries": []},
    {"scenario_id": "SCEN-REAL-WIN-T1003-001", "name": "LSASS dump", "severity": "CRITICAL",
     "proximity": 1.0, "affected_hosts": ["WORKSTATION5.theshire.local"],
     "affected_zones": ["User_Endpoint"], "matched_steps": [], "missing_steps": [],
     "hunting_queries": []},
]


def test_replay_detection_returns_the_precomputed_detection():
    out = replay_detection("SCEN-REAL-WIN-T1548-002-001", "UAC bypass", _FAKE_DETS)
    assert out["mode"] == "replay"
    assert out["scenario_id"] == "SCEN-REAL-WIN-T1548-002-001"
    assert out["host"] is None                      # no host was chosen — the capture decided
    assert out["feed_summary"] is None              # nothing synthesized — honest absence
    assert out["detection"] is _FAKE_DETS[0]        # exact precomputed detection (no copy/re-run)
    assert out["replay_hosts"] == ["WORKSTATION5.theshire.local"]  # from detection.affected_hosts
    assert "Replayed against loaded real telemetry" in out["note"]
    assert "not present" not in out["note"]


def test_replay_detection_not_present_in_capture():
    out = replay_detection("SCEN-REAL-WIN-T1197-001", "BITS job", _FAKE_DETS)
    assert out["mode"] == "replay"
    assert out["detection"] is None
    assert out["replay_hosts"] == []
    assert out["host"] is None
    assert out["feed_summary"] is None
    assert "not present in the loaded capture" in out["note"]


def test_replay_detection_is_pure():
    a = replay_detection("SCEN-REAL-WIN-T1548-002-001", "UAC bypass", _FAKE_DETS)
    b = replay_detection("SCEN-REAL-WIN-T1548-002-001", "UAC bypass", _FAKE_DETS)
    assert a == b


import pytest
from fastapi.testclient import TestClient

from augur.api.app import create_app
from augur.auth.hashing import hash_password
from augur.pipeline import default_scenarios
from augur.scenarios.loader import load_scenarios
from augur.topology.network import load_topology

_OTRF_TOPOLOGY = "datasets/real/topology_otrf_theshire.yaml"


def _real_app(log_paths):
    """--real-style app: OTRF topology + default∪real scenarios (mirrors demo._real_app)."""
    topology = load_topology(_OTRF_TOPOLOGY)
    scenarios = default_scenarios() + load_scenarios("scenarios_real")
    return create_app(log_paths=log_paths, topology=topology, scenarios=scenarios)


def _login(app, role="analyst"):
    app.state.auth.users.create_user("u", hash_password("password1234"), role)
    c = TestClient(app)
    csrf = c.post("/api/auth/login",
                  data={"username": "u", "password": "password1234"}).json()["csrf_token"]
    return c, {"X-CSRF-Token": csrf}


def test_scenarios_synthesizable_field_normal_mode():
    app = create_app(log_paths=["sample_data/acceptance/demo_multi_os.jsonl"])
    c, _ = _login(app, role="viewer")
    rows = c.get("/api/scenarios").json()
    assert rows, "expected scenarios"
    # NORMAL mode: every scenario is synthesizable.
    assert all(r["synthesizable"] is True for r in rows)
    assert all(isinstance(r["synthesizable"], bool) for r in rows)


def test_scenarios_synthesizable_field_real_mode():
    app = _real_app(["sample_data/acceptance/demo_multi_os.jsonl"])
    c, _ = _login(app, role="viewer")
    rows = {r["scenario_id"]: r for r in c.get("/api/scenarios").json()}
    assert rows["SCEN-REAL-WIN-T1548-002-001"]["synthesizable"] is False  # non-synth real
    assert rows["SCEN-REAL-WIN-T1003-001"]["synthesizable"] is True       # synth real
    assert rows["SCEN-WIN-001"]["synthesizable"] is True                  # synthetic
