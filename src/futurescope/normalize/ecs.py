from dataclasses import dataclass, field
from datetime import datetime
from pathlib import PurePosixPath, PureWindowsPath


def _ext(path: str | None) -> str | None:
    if not path:
        return None
    name = path.replace("/", "\\").split("\\")[-1]
    return ("." + name.rsplit(".", 1)[1].lower()) if "." in name else ""


@dataclass
class NormalizedEvent:
    timestamp: datetime
    kind: str                      # process_create | image_load | behavior
    host: str
    event_id: object
    user: str | None = None
    # process
    process_guid: str | None = None
    process_name: str | None = None
    process_path: str | None = None
    command_line: str | None = None
    parent_process_guid: str | None = None
    parent_process_name: str | None = None
    integrity_level: str | None = None
    user_sid: str | None = None
    hashes: dict = field(default_factory=dict)
    # image load
    image_loaded: str | None = None
    extension: str | None = None
    signed: bool | None = None
    signature_vendor: str | None = None
    is_injected: bool = False
    api_hooking_detected: bool = False
    hooked_functions: list = field(default_factory=list)
    # behavior
    behavior: str | None = None
    target: str | None = None
    granted_access: str | None = None
    reason: str | None = None


_KIND_BY_EVENT = {1: "process_create", 7: "image_load", "edr": "behavior"}


def normalize_event(raw: dict) -> NormalizedEvent:
    eid = raw.get("event_id")
    kind = _KIND_BY_EVENT.get(eid)
    if kind is None:
        raise ValueError(f"unknown event_id: {eid!r}")
    ts = datetime.fromisoformat(raw["timestamp"])
    return NormalizedEvent(
        timestamp=ts, kind=kind, host=raw["host"], event_id=eid, user=raw.get("user"),
        process_guid=raw.get("process_guid"), process_name=raw.get("process_name"),
        process_path=raw.get("process_path"), command_line=raw.get("command_line"),
        parent_process_guid=raw.get("parent_process_guid"),
        parent_process_name=raw.get("parent_process_name"),
        integrity_level=raw.get("integrity_level"), user_sid=raw.get("user_sid"),
        hashes=raw.get("hashes", {}),
        image_loaded=raw.get("image_loaded"), extension=_ext(raw.get("image_loaded")),
        signed=raw.get("signed"), signature_vendor=raw.get("signature_vendor"),
        is_injected=bool(raw.get("is_injected", False)),
        api_hooking_detected=bool(raw.get("api_hooking_detected", False)),
        hooked_functions=raw.get("hooked_functions", []),
        behavior=raw.get("behavior"), target=raw.get("target"),
        granted_access=raw.get("granted_access"), reason=raw.get("reason"),
    )


def normalize_events(raws: list[dict]) -> list[NormalizedEvent]:
    return [normalize_event(r) for r in raws]
