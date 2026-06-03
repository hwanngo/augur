"""Unit tests for the real-Sysmon-field normalizer (source_type='windows_sysmon_real')."""
from datetime import timezone

from augur.normalize.windows_sysmon_real import normalize
from augur.normalize.registry import normalize_event, normalize_events


def _eid10_malicious():
    return {
        "source_type": "windows_sysmon_real",
        "event_id": 10,
        "@timestamp": "2026-06-03T10:00:05.123Z",
        "Hostname": "CORP-WKS-0421",
        "host": "WEC-FORWARDER-01",  # forwarder; MUST be ignored
        "ProcessGuid": "{guid-ps-1}",
        "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "TargetImage": "C:\\Windows\\System32\\lsass.exe",
        "GrantedAccess": "0x1010",
        "CallTrace": "C:\\Windows\\SYSTEM32\\ntdll.dll+9c534|...",
    }


def test_eid10_maps_to_behavior_with_target_and_access():
    ev = normalize(_eid10_malicious())
    assert ev is not None
    assert ev.kind == "behavior"
    assert ev.behavior == "ProcessAccess"
    assert ev.process_guid == "{guid-ps-1}"        # SOURCE process guid
    assert ev.target == "lsass.exe"                  # basename of TargetImage
    assert ev.granted_access == "0x1010"
    assert ev.reason == "C:\\Windows\\SYSTEM32\\ntdll.dll+9c534|..."
    assert ev.source_type == "windows_sysmon_real"
    assert ev.os_family == "windows"
    assert ev.raw_event_type == "10"


def test_host_uses_Hostname_not_forwarder_host():
    ev = normalize(_eid10_malicious())
    assert ev.host == "CORP-WKS-0421"


def test_timestamp_is_tz_aware_utc():
    ev = normalize(_eid10_malicious())
    assert ev.timestamp.tzinfo is not None
    assert ev.timestamp.utcoffset().total_seconds() == 0
    assert ev.timestamp.astimezone(timezone.utc).hour == 10


def test_timestamp_falls_back_to_UtcTime_when_no_at_timestamp():
    raw = _eid10_malicious()
    del raw["@timestamp"]
    raw["UtcTime"] = "2026-06-03 11:30:00.000"
    ev = normalize(raw)
    assert ev.timestamp.tzinfo is not None
    assert ev.timestamp.hour == 11 and ev.timestamp.minute == 30


def test_eid1_process_create_fields():
    raw = {
        "source_type": "windows_sysmon_real",
        "event_id": 1,
        "@timestamp": "2026-06-03T10:00:00.000Z",
        "Hostname": "CORP-WKS-0421",
        "ProcessGuid": "{guid-whoami}",
        "Image": "C:\\Windows\\System32\\whoami.exe",
        "CommandLine": "whoami /all",
        "ParentProcessGuid": "{guid-ps-1}",
        "ParentImage": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "IntegrityLevel": "High",
        "User": "CORP\\admin",
    }
    ev = normalize(raw)
    assert ev.kind == "process_create"
    assert ev.process_name == "C:\\Windows\\System32\\whoami.exe"
    assert ev.process_path == "C:\\Windows\\System32\\whoami.exe"
    assert ev.command_line == "whoami /all"
    assert ev.process_guid == "{guid-whoami}"
    assert ev.parent_process_guid == "{guid-ps-1}"
    assert ev.parent_process_name == "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    assert ev.integrity_level == "High"
    assert ev.user == "CORP\\admin"


def test_hashes_string_parses_to_dict():
    raw = {
        "source_type": "windows_sysmon_real",
        "event_id": 1,
        "@timestamp": "2026-06-03T10:00:00.000Z",
        "Hostname": "CORP-WKS-0421",
        "ProcessGuid": "{g}",
        "Image": "x.exe",
        "Hashes": "SHA1=AAA,MD5=BBB,SHA256=CCC",
    }
    ev = normalize(raw)
    assert ev.hashes == {"SHA1": "AAA", "MD5": "BBB", "SHA256": "CCC"}


def test_unmodeled_eid_returns_none():
    raw = {"source_type": "windows_sysmon_real", "event_id": 13,
           "@timestamp": "2026-06-03T10:00:00.000Z", "Hostname": "CORP-WKS-0421"}
    assert normalize(raw) is None


def test_registry_dispatches_and_skips_none():
    raws = [_eid10_malicious(),
            {"source_type": "windows_sysmon_real", "event_id": 13,
             "@timestamp": "2026-06-03T10:00:00.000Z", "Hostname": "CORP-WKS-0421"}]
    out = normalize_events(raws)
    assert len(out) == 1                  # EID 13 dropped
    assert out[0].kind == "behavior"
    # direct dispatch path
    assert normalize_event(_eid10_malicious()).kind == "behavior"
