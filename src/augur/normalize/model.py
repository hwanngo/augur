from dataclasses import dataclass, field
from datetime import datetime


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
    # network (Increment 2: optional + inert; the matcher never reads this — domain is in no field map)
    domain: str | None = None
    # provenance (P1: optional + inert; the matcher never reads these)
    source_type: str | None = None
    os_family: str | None = None
    raw_event_type: str | None = None
