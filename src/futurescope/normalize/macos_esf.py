from datetime import datetime

from futurescope.normalize.model import NormalizedEvent, _ext


def _basename(path: str | None) -> str | None:
    if not path:
        return None
    return path.replace("\\", "/").rsplit("/", 1)[-1]


def normalize(raw: dict) -> NormalizedEvent | None:
    et = raw.get("event_type")
    host = raw["host"]
    if et not in ("ES_EVENT_TYPE_NOTIFY_EXEC", "ES_EVENT_TYPE_NOTIFY_MMAP"):
        return None
    ts = datetime.fromisoformat(raw["timestamp"])  # only parsed when event_type is known
    proc = raw.get("process", {}) or {}
    exe_path = (proc.get("executable", {}) or {}).get("path")
    token = proc.get("audit_token")
    ppid = proc.get("ppid")
    if et == "ES_EVENT_TYPE_NOTIFY_EXEC":
        args = ((raw.get("event", {}) or {}).get("exec", {}) or {}).get("args", [])
        return NormalizedEvent(
            timestamp=ts, kind="process_create", host=host, event_id=et, user=raw.get("user"),
            process_guid=token, process_name=_basename(exe_path), process_path=exe_path,
            command_line=" ".join(str(a) for a in args) if args else None,
            parent_process_guid=f"{host}:{ppid}" if ppid is not None else None,
            signed=proc.get("is_platform_binary"), signature_vendor=proc.get("signing_id"),
            source_type="macos_esf", os_family="macos", raw_event_type=et)
    if et == "ES_EVENT_TYPE_NOTIFY_MMAP":
        mmap = ((raw.get("event", {}) or {}).get("mmap", {}) or {})
        img = (mmap.get("source", {}) or {}).get("path")
        return NormalizedEvent(
            timestamp=ts, kind="image_load", host=host, event_id=et, process_guid=token,
            image_loaded=img, extension=_ext(img),
            signed=mmap.get("is_platform_binary", None) if "is_platform_binary" in mmap else None,
            source_type="macos_esf", os_family="macos", raw_event_type=et)
    return None                                      # unhandled ESF event -> drop
