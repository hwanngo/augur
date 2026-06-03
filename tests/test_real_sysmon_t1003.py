"""End-to-end real-Sysmon T1003.001 LSASS-dump detection.

read fixture -> normalize via windows_sysmon_real -> build_graph (upsert live) -> run_engine over
scenarios_real/. The malicious powershell->lsass 0x1010 access (whose actor has NO preceding EID 1)
fires at proximity 1.0 CRITICAL on CORP-WKS-0421; the benign svchost 0x1000/0x2000 accesses produce
0 false positives.
"""
from augur.ingest.jsonl import read_jsonl
from augur.normalize.ecs import normalize_events
from augur.graph.builder import build_graph
from augur.graph.networkx_backend import NetworkXBackend
from augur.scenarios.loader import load_scenarios
from augur.engine.runner import run_engine
from augur.enums import Severity
from augur.pipeline import default_topology

FIXTURE = "tests/fixtures/real/lsass_dump_min.jsonl"


def _detections():
    events = sorted(normalize_events(read_jsonl(FIXTURE)), key=lambda e: e.timestamp)
    backend = NetworkXBackend()
    build_graph(events, default_topology(), backend)
    scenarios = load_scenarios("scenarios_real")
    return run_engine(backend, scenarios)


def test_fires_at_proximity_1_0_critical():
    dets = _detections()
    t1003 = [d for d in dets if d.scenario_id == "SCEN-REAL-WIN-T1003-001"]
    assert len(t1003) == 1, f"expected exactly one T1003 detection, got {dets}"
    d = t1003[0]
    assert d.proximity == 1.0
    assert d.severity == Severity.CRITICAL


def test_zero_false_positives_on_benign_svchost():
    # exactly one detection total — the malicious one; the two benign svchost accesses do not match
    dets = _detections()
    assert len(dets) == 1


def test_detection_is_on_the_malicious_host():
    dets = _detections()
    d = dets[0]
    # the detection's affected host(s) include CORP-WKS-0421
    hosts = {h.lower() for h in d.affected_hosts}
    assert "corp-wks-0421" in hosts
