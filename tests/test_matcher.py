from datetime import datetime, timezone, timedelta
from futurescope.engine.matcher import match_scenario, Candidate
from futurescope.graph.networkx_backend import NetworkXBackend
from futurescope.graph.builder import build_graph
from futurescope.normalize.ecs import normalize_events
from futurescope.topology.network import load_topology
from futurescope.scenarios.loader import load_scenario, load_scenarios

TOPO = load_topology("src/futurescope/topology/standard_topology.yaml")
SCN = {s.scenario_id: s for s in load_scenarios("scenarios")}


def _build(events):
    b = NetworkXBackend()
    evs = sorted(normalize_events(events), key=lambda e: e.timestamp)
    build_graph(evs, TOPO, b)
    return b


def _full_lsass_chain(host="HR_User_PC", t0="2026-05-01T10:00:00+00:00"):
    base = datetime.fromisoformat(t0)
    def iso(sec):
        return (base + timedelta(seconds=sec)).isoformat()
    return [
        {"timestamp": iso(0), "event_id": 1, "host": host, "process_guid": "p1",
         "process_name": "dropper.exe", "process_path": "C:\\Users\\a\\AppData\\Local\\Temp\\dropper.exe",
         "command_line": "powershell -nop -w hidden -enc AAAA", "parent_process_name": "explorer.exe"},
        {"timestamp": iso(10), "event_id": 1, "host": host, "process_guid": "p2",
         "process_name": "rundll32.exe", "process_path": "C:\\Windows\\System32\\rundll32.exe",
         "command_line": "rundll32 evil.dll,Start", "parent_process_guid": "p1", "parent_process_name": "dropper.exe"},
        {"timestamp": iso(30), "event_id": 7, "host": host, "process_guid": "p2",
         "image_loaded": "C:\\x\\evil.dll", "signed": False, "is_injected": True},
        {"timestamp": iso(60), "event_id": 7, "host": host, "process_guid": "p2",
         "image_loaded": "C:\\x\\evil2.dll", "signed": False, "is_injected": True, "api_hooking_detected": True},
        {"timestamp": iso(120), "event_id": "edr", "host": host, "process_guid": "p2",
         "behavior": "lsass_access", "target": "lsass.exe", "granted_access": "0x1410"},
    ]


def test_full_chain_matches_all_steps():
    b = _build(_full_lsass_chain())
    n, chain = match_scenario(SCN["SCEN-2026-001"], b)
    assert n == 5
    assert len(chain) == 5


def test_partial_chain_returns_prefix_length():
    b = _build(_full_lsass_chain()[:3])   # steps 1-3 present only
    n, _ = match_scenario(SCN["SCEN-2026-001"], b)
    assert n == 3


def test_temporal_window_violation_breaks_chain():
    evs = _full_lsass_chain()
    # push step-5 lsass far beyond the 300s window after step 4 (t=60s)
    evs[4]["timestamp"] = "2026-05-01T10:30:00+00:00"
    b = _build(evs)
    n, _ = match_scenario(SCN["SCEN-2026-001"], b)
    assert n == 4


def test_spatial_constraint_suppresses_anchor():
    # DMZ host (Web_Server_01) is not in applicable_zones -> no anchor
    b = _build(_full_lsass_chain(host="Web_Server_01"))
    n, _ = match_scenario(SCN["SCEN-2026-001"], b)
    assert n == 0


def test_unknown_host_cannot_anchor():
    b = _build(_full_lsass_chain(host="GHOST_HOST"))
    n, _ = match_scenario(SCN["SCEN-2026-001"], b)
    assert n == 0
