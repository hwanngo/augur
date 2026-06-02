"""TDD: Sysmon EID 3 (NetworkConnect) → inert `network_connect` kind for windows_sysmon (Increment 3).

Round-trip + no-raise guard: the new EID normalizes cleanly (does NOT crash normalize_events) and the
synthetic snake_case dest_ip/dest_port (provenance: Sysmon DestinationIp/DestinationPort) are populated.
"""
from augur.normalize.windows_sysmon import normalize, _KIND_BY_EVENT
from augur.normalize.registry import normalize_events


def _netconn(ts="2026-01-01T09:00:01+00:00", host="HR_User_PC",
             dest_ip="203.0.113.10", dest_port=443):
    return {"source_type": "windows_sysmon", "event_id": 3, "timestamp": ts, "host": host,
            "process_guid": f"{host}:1001", "dest_ip": dest_ip, "dest_port": dest_port}


def test_eid3_mapped_in_kind_table():
    assert _KIND_BY_EVENT[3] == "network_connect"


def test_eid3_normalizes_without_raising():
    ev = normalize(_netconn())
    assert ev.kind == "network_connect"
    assert ev.dest_ip == "203.0.113.10"
    assert ev.dest_port == 443
    assert ev.host == "HR_User_PC"
    assert ev.process_guid == "HR_User_PC:1001"
    assert ev.os_family == "windows"


def test_eid3_missing_dest_fields_are_none():
    ev = normalize({"source_type": "windows_sysmon", "event_id": 3,
                    "timestamp": "2026-01-01T09:00:01+00:00", "host": "HR_User_PC"})
    assert ev.dest_ip is None and ev.dest_port is None


def test_mixed_corpus_including_eid3_loads():
    proc = {"source_type": "windows_sysmon", "event_id": 1, "timestamp": "2026-01-01T09:00:00+00:00",
            "host": "HR_User_PC", "process_guid": "HR_User_PC:1", "process_name": "chrome.exe",
            "process_path": "C:\\x\\chrome.exe", "command_line": "chrome.exe"}
    evs = normalize_events([proc, _netconn()])
    kinds = [e.kind for e in evs]
    assert "process_create" in kinds and "network_connect" in kinds


from datetime import datetime, timezone

from augur.simulator.emitters import emit
from augur.simulator.intents import EventIntent


def test_windows_emitter_network_connect_round_trips():
    intent = EventIntent(kind="network_connect", host="HR_User_PC",
                         timestamp=datetime(2026, 1, 1, 9, 0, 1, tzinfo=timezone.utc),
                         pid=1001, dest_ip="203.0.113.10", dest_port=443)
    raw = emit("windows", intent)
    assert raw["event_id"] == 3
    assert raw["dest_ip"] == "203.0.113.10" and raw["dest_port"] == 443
    assert raw["source_type"] == "windows_sysmon"
    ev = normalize(raw)
    assert ev.kind == "network_connect" and ev.dest_ip == "203.0.113.10" and ev.dest_port == 443
