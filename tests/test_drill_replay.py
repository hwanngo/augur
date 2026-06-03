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
