"""Real-Sysmon-field normalizer (source_type='windows_sysmon_real').

Maps REAL Microsoft-Sysmon field names (Image, TargetImage, GrantedAccess, Hostname, Hashes-string,
@timestamp/UtcTime) onto the canonical NormalizedEvent — distinct from the synthetic legacy
`windows_sysmon` normalizer (which is the source_type=None default and stays byte-untouched).

Covers EID 1/3/7/10/22 ONLY — the bounded set the T1003.001 path needs. Unmodeled EIDs return None
(real captures carry many EIDs; normalize_events skips None). Broader EID coverage is deferred.
"""
from datetime import datetime, timezone

from augur.normalize.model import NormalizedEvent, _ext

_KIND_BY_EID = {1: "process_create", 7: "image_load", 3: "network_connect", 22: "dns_query", 10: "behavior"}


def _parse_ts(raw: dict) -> datetime:
    at = raw.get("@timestamp")
    if at:
        s = at[:-1] + "+00:00" if at.endswith("Z") else at
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    # fall back to Sysmon UtcTime: "YYYY-MM-DD HH:MM:SS.fff" (naive, UTC by Sysmon convention)
    dt = datetime.fromisoformat(raw["UtcTime"].replace(" ", "T"))
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def _parse_hashes(s) -> dict:
    if not s or not isinstance(s, str):
        return {}
    out: dict[str, str] = {}
    for part in s.split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _basename(path) -> str | None:
    if not path:
        return None
    return path.replace("/", "\\").split("\\")[-1]


def normalize(raw: dict) -> NormalizedEvent | None:
    eid = raw.get("EventID", raw.get("event_id"))   # real OTRF uses capital EventID; keep lowercase fallback
    kind = _KIND_BY_EID.get(eid)
    if kind is None:
        return None  # unmodeled EID — drop (do NOT raise; real captures are noisy)

    ts = _parse_ts(raw)
    host = raw.get("Hostname")  # NOT raw["host"] — that's the WEC forwarder
    common = dict(
        timestamp=ts, kind=kind, host=host, event_id=eid,
        source_type="windows_sysmon_real", os_family="windows", raw_event_type=str(eid),
    )

    if kind == "behavior":  # EID 10 ProcessAccess — actor is Source*, NOT ProcessGuid/Image (null here)
        src_image = raw.get("SourceImage")
        return NormalizedEvent(
            **common,
            process_guid=raw.get("SourceProcessGUID"),   # accessor guid (capital GUID); ProcessGuid is null on EID-10
            process_name=src_image,                      # so the if-absent upsert ProcessNode is shaped right
            process_path=src_image,
            behavior="ProcessAccess",
            target=_basename(raw.get("TargetImage")),    # lsass.exe
            granted_access=raw.get("GrantedAccess"),     # 0x1010
            reason=raw.get("CallTrace"),
        )

    if kind == "process_create":  # EID 1
        return NormalizedEvent(
            **common,
            process_guid=raw.get("ProcessGuid"),
            process_name=raw.get("Image"),
            process_path=raw.get("Image"),
            command_line=raw.get("CommandLine"),
            parent_process_guid=raw.get("ParentProcessGuid"),
            parent_process_name=raw.get("ParentImage"),
            integrity_level=raw.get("IntegrityLevel"),
            user=raw.get("User"),
            user_sid=raw.get("UserSid"),
            hashes=_parse_hashes(raw.get("Hashes")),
        )

    if kind == "image_load":  # EID 7
        image = raw.get("ImageLoaded")
        return NormalizedEvent(
            **common,
            process_guid=raw.get("ProcessGuid"),
            image_loaded=image, extension=_ext(image),
            signed=(raw.get("Signed") == "true") if raw.get("Signed") is not None else None,
            signature_vendor=raw.get("Signature"),
            hashes=_parse_hashes(raw.get("Hashes")),
        )

    if kind == "dns_query":  # EID 22
        return NormalizedEvent(**common, process_guid=raw.get("ProcessGuid"), domain=raw.get("QueryName"))

    # network_connect (EID 3)
    port = raw.get("DestinationPort")
    return NormalizedEvent(
        **common, process_guid=raw.get("ProcessGuid"),
        dest_ip=raw.get("DestinationIp"),
        dest_port=int(port) if port not in (None, "") else None,
    )


def normalize_real_sysmon(raw: dict) -> NormalizedEvent | None:
    """Committed explicit entry for REAL OTRF Sysmon (no source_type required).

    Real OTRF events carry `source_type: null`, so generic registry dispatch would route them to the
    legacy windows_sysmon path. Callers ingesting real Sysmon invoke THIS directly. Bounded to EID
    1/3/7/10/22; unmodeled EIDs (noise) return None.
    """
    return normalize(raw)


def normalize_real_sysmon_events(raws: list[dict]) -> list[NormalizedEvent]:
    """Explicit opt-in ingest path for real Sysmon: map normalize over raws, dropping None."""
    out: list[NormalizedEvent] = []
    for r in raws:
        ev = normalize_real_sysmon(r)
        if ev is not None:
            out.append(ev)
    return out
