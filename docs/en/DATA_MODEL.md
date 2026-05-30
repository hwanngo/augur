**English** | [Tiếng Việt](../vi/DATA_MODEL.md)

# FutureScope — Data Model

This document covers the raw log event schema (JSONL), the `NormalizedEvent` internal representation, the graph node and edge models, topology zones/assets/criticality, and the unknown-host fallback rule.

> **Data vs. scenario:** this doc describes the **data** — the *events* the engine searches through (your real logs, or the example `sample_data/*.jsonl` files). The *patterns* it hunts for are **scenarios** (see [SCENARIO_FORMAT.md](SCENARIO_FORMAT.md)). For a plain-language explanation of the difference, see [EXPLAINER.md](EXPLAINER.md#scenario-vs-sample-data--the-two-halves).

Related: [ARCHITECTURE.md](ARCHITECTURE.md) | [ENGINE.md](ENGINE.md)

---

## Raw Log Events (JSONL)

Each log file is JSON Lines format — one JSON object per line, blank lines skipped. The project supports three event types distinguished by the `event_id` field.

### Common fields (every event)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `timestamp` | string (ISO-8601 UTC) | yes | Event time, e.g. `"2026-05-01T10:00:00+00:00"` |
| `event_id` | int or string | yes | `1`, `7`, or `"edr"` |
| `host` | string | yes | Hostname of the source machine |
| `user` | string | no | Username associated with the event |
| `zone` | string | no | Informational only — ignored for constraint evaluation; topology is authoritative |

### EID 1 — Process Create

| Field | Type | Notes |
|-------|------|-------|
| `process_guid` | string | Unique process identifier (used as graph node id) |
| `process_name` | string | Image filename (e.g. `rundll32.exe`) |
| `process_path` | string | Full executable path |
| `command_line` | string | Full command line |
| `parent_process_guid` | string | Parent process guid (optional) |
| `parent_process_name` | string | Parent image filename (optional) |
| `hashes` | dict | e.g. `{"sha256": "abc123..."}` |
| `integrity_level` | string | e.g. `High`, `System` |
| `user_sid` | string | Windows SID of the running user |

### EID 7 — Image Load (DLL load)

| Field | Type | Notes |
|-------|------|-------|
| `process_guid` | string | Guid of the process loading the DLL |
| `image_loaded` | string | Full path to the loaded DLL |
| `signed` | bool | Whether the DLL is signed |
| `signature_status` | string | Informational (not mapped to graph) |
| `signature_vendor` | string | e.g. `Microsoft Windows` |
| `is_injected` | bool | Whether the DLL was injected (default `false` if absent) |
| `api_hooking_detected` | bool | Whether API hooking was detected (default `false` if absent) |
| `hooked_functions` | list of string | e.g. `["NtReadVirtualMemory"]` (default `[]` if absent) |

### EDR Behavioral Event (`event_id: "edr"`)

| Field | Type | Notes |
|-------|------|-------|
| `process_guid` | string | Guid of the process exhibiting the behavior |
| `behavior` | string | Behavior tag, e.g. `lsass_access`, `shadow_copy_delete`, `mass_file_rename`, `outbound_transfer`, `ransom_note_drop` |
| `target` | string | Target of the behavior, e.g. `lsass.exe` |
| `granted_access` | string | Access mask, e.g. `0x1410` |
| `reason` | string | Human-readable explanation |

---

## `NormalizedEvent` (`normalize/ecs.py`)

```python
@dataclass
class NormalizedEvent:
    timestamp: datetime           # parsed from ISO-8601; timezone-aware
    kind: str                     # "process_create" | "image_load" | "behavior"
    host: str                     # hostname, as-supplied
    event_id: object              # original event_id (int or str)
    user: str | None
    # process fields
    process_guid: str | None
    process_name: str | None
    process_path: str | None
    command_line: str | None
    parent_process_guid: str | None
    parent_process_name: str | None
    integrity_level: str | None
    user_sid: str | None
    hashes: dict                  # default {}
    # image load fields
    image_loaded: str | None
    extension: str | None         # computed by _ext(): lower-cased, dot-prefixed
    signed: bool | None
    signature_vendor: str | None
    is_injected: bool             # default False
    api_hooking_detected: bool    # default False
    hooked_functions: list        # default []
    # behavior fields
    behavior: str | None
    target: str | None
    granted_access: str | None
    reason: str | None
```

Fields not present in a given event type are `None` (or empty for collections). The `kind` field is set by `_KIND_BY_EVENT = {1: "process_create", 7: "image_load", "edr": "behavior"}`. Unknown `event_id` values raise `ValueError`.

`_ext(path)` normalises Windows-style paths (backslash or forward slash), extracts the last component, and returns `"." + extension.lower()` (e.g. `.dll`, `.exe`). Returns `""` if no dot is found; `None` if path is None.

---

## Graph Node Models (`graph/models.py`)

All node types are plain `@dataclass` objects (not pydantic).

### `HostNode`

```python
@dataclass
class HostNode:
    id: str              # hostname.lower() — stable graph key
    hostname: str        # original case
    ip: str              # from topology; "0.0.0.0" for unknown hosts
    os: str              # from topology; "unknown" for unknown hosts
    zone: Zone           # from topology.enrich(); Zone.Unknown for unknown hosts
    criticality: Criticality  # from topology.enrich(); Criticality.UNKNOWN for unknown hosts
    node_type: str = "Host"
```

### `ProcessNode`

```python
@dataclass
class ProcessNode:
    id: str              # = process_guid from the log event
    name: str | None
    path: str | None
    command_line: str | None
    parent_guid: str | None
    parent_process_name: str | None
    host: str            # hostname (original case), for fallback host resolution
    timestamp: datetime | None
    user_sid: str | None = None
    integrity_level: str | None = None
    hashes: dict = field(default_factory=dict)
    node_type: str = "Process"
```

### `FileNode`

```python
@dataclass
class FileNode:
    id: str              # "{process_guid}|{image_loaded}|{seq}" — unique per load event
    name: str | None     # filename without path
    path: str | None     # full DLL path
    extension: str | None  # lower-cased, dot-prefixed
    is_signed: bool | None
    is_injected: bool
    api_hooking_detected: bool
    host: str            # hostname, for fallback host resolution
    timestamp: datetime | None
    signature_vendor: str | None = None
    hooked_functions: list = field(default_factory=list)
    node_type: str = "File"
```

The `FileNode.id` includes a sequence counter (`seq`) because the same process may load the same DLL path multiple times; each load event produces a distinct node.

### `Edge`

```python
@dataclass
class Edge:
    src_id: str
    dst_id: str
    edge_type: str   # "SPAWNED" | "LOADED" | "EXHIBITED" | "RUNS_ON"
    timestamp: datetime
    attrs: dict = field(default_factory=dict)
```

---

## Edge Types

| Edge type | src → dst | Key `attrs` keys | Semantics |
|-----------|-----------|-----------------|-----------|
| `RUNS_ON` | ProcessNode → HostNode | (none) | Process runs on this host |
| `SPAWNED` | ProcessNode → ProcessNode | (none) | Parent spawned child |
| `LOADED` | ProcessNode → FileNode | `is_injected` | Process loaded this DLL |
| `EXHIBITED` | ProcessNode → ProcessNode (self-loop) | `behavior`, `target`, `granted_access`, `reason` | Process exhibited an EDR-detected behavior |

Every edge carries a `timestamp`. For `EXHIBITED` edges, the src and dst are the same node id (the process that exhibited the behavior).

### Host resolution (`host_of`)

The matcher needs the host of any element. The `NetworkXBackend.host_of(node_id)` algorithm:

1. If the node is a `HostNode`, return it directly.
2. If the node is a `ProcessNode`:
   a. Follow `RUNS_ON` edges from the node; return the first `HostNode` target.
   b. If no `RUNS_ON` edge, look up by `ProcessNode.host` (hostname string).
3. If the node is a `FileNode`:
   a. Follow incoming `LOADED` edges to find the loading process.
   b. Recursively call `host_of(process_id)`.
   c. If no `LOADED` edge, look up by `FileNode.host`.

---

## Topology (`topology/network.py` + `standard_topology.yaml`)

### Zones (enum `Zone`)

Valid zone values (as strings in YAML and scenario files):

| Value | Description |
|-------|-------------|
| `DMZ` | Demilitarised zone (internet-facing) |
| `Internal_Server` | Internal server segment |
| `User_Endpoint` | User workstation segment |
| `Cloud_SaaS` | Cloud and SaaS services |
| `Active_Directory` | AD infrastructure |
| `Unknown` | Synthetic — assigned to hosts not in topology (never satisfies any spatial constraint) |

### Asset fields (`topology/network.py::Asset`)

| Field | Type | Notes |
|-------|------|-------|
| `hostname` | str | Case-insensitive for lookup |
| `zone` | Zone | One of the five non-Unknown zones |
| `criticality` | Criticality | `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL` |
| `os` | str | Operating system string |
| `ip` | str | IP address |
| `role` | str or None | Optional role description |

### Criticality (enum `Criticality`)

Values: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`, `UNKNOWN`.

`UNKNOWN` is the synthetic value for hosts not in the topology. `critical_assets_only: true` in a scenario's `spatial_constraints` requires `criticality == CRITICAL`; `UNKNOWN` never satisfies this.

### Example assets from `standard_topology.yaml`

| Hostname | Zone | Criticality |
|----------|------|-------------|
| Web_Server_01 | DMZ | HIGH |
| Domain_Controller | Active_Directory | CRITICAL |
| File_Server_01 | Internal_Server | HIGH |
| HR_User_PC | User_Endpoint | MEDIUM |
| Finance_User_PC | User_Endpoint | MEDIUM |
| Jump_Host | Internal_Server | HIGH |

### Unknown-host fallback rule

If `topology.lookup(hostname)` returns `None`:

- `HostNode` is created with `zone=Zone.Unknown`, `criticality=Criticality.UNKNOWN`, `ip="0.0.0.0"`, `os="unknown"`.
- The spatial gate `_spatial_ok()` in `engine/matcher.py` rejects all hosts with `zone == Zone.Unknown` (it never equals any `applicable_zones` entry, which can only contain the five real zone strings).
- Events from unknown hosts are stored in the graph but cannot match any scenario step.
- This is what makes the `spatial_violation.jsonl` acceptance test deterministic: events placed on a DMZ host cannot satisfy the `["Internal_Server", "User_Endpoint"]` spatial constraint of SCEN-2026-001.
