**English** | [Tiếng Việt](../vi/API.md)

# FutureScope — REST API Reference

The FutureScope API is a FastAPI application defined in `src/futurescope/api/app.py`. It listens on port **8000** (default) at `http://127.0.0.1:8000` when started by `make demo` or `uvicorn`.

The static dashboard (`src/futurescope/web/`) is served at `/` by a `StaticFiles` mount with `html=True`.

Related: [ARCHITECTURE.md](ARCHITECTURE.md) | [ENGINE.md](ENGINE.md)

---

## Endpoints

### `GET /api/health`

Health check. Returns immediately without touching the graph or engine.

**Response** `200 OK`

```json
{"status": "ok"}
```

**curl example**

```bash
curl http://127.0.0.1:8000/api/health
```

---

### `GET /api/detections`

Run the matching and scoring engine against the in-memory graph and return ranked detections. The graph is built once at app startup; this endpoint re-runs the engine on each call with the requested threshold.

**Query parameters**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `min_proximity` | float | `0.30` | Minimum proximity ratio (0.0–1.0). Only detections with `proximity >= min_proximity` are returned. |

**Response** `200 OK` — JSON array of Detection objects, ranked by proximity descending → severity descending → most-recent matched event first.

**Detection object fields** (private fields starting with `_` are stripped before serialisation):

| Field | Type | Description |
|-------|------|-------------|
| `scenario_id` | string | e.g. `"SCEN-2026-001"` |
| `name` | string | Scenario name |
| `severity` | string | `"LOW"`, `"MEDIUM"`, `"HIGH"`, or `"CRITICAL"` |
| `proximity` | float | Matched prefix / total steps, rounded to 4 decimal places. e.g. `1.0`, `0.75`, `0.6` |
| `matched_steps` | array of MatchedStep | Steps that were satisfied, in order |
| `missing_steps` | array of MissingStep | Steps that were not satisfied |
| `affected_hosts` | array of string | Sorted unique hostnames of matched elements |
| `affected_zones` | array of string | Sorted unique zone values of matched elements |
| `hunting_queries` | array of HuntingQuery | KQL and/or Sigma queries from the scenario |

**MatchedStep object**

| Field | Type | Description |
|-------|------|-------------|
| `step_id` | int | Step number (1-based) |
| `name` | string | Step name from the scenario YAML |
| `element_id` | string | Graph node id or synthetic behavior id |
| `host` | string or null | Hostname of the matched element |
| `timestamp` | string or null | ISO-8601 timestamp of the matched element |

**MissingStep object**

| Field | Type | Description |
|-------|------|-------------|
| `step_id` | int | Step number |
| `name` | string | Step name |

**HuntingQuery object**

| Field | Type | Description |
|-------|------|-------------|
| `engine` | string | `"KQL"` or `"Sigma"` |
| `query` | string or null | Inline query text |
| `query_path` | string or null | Path to query file (alternative to inline text) |

**Example response** (from `sample_data/acceptance/demo.jsonl` at default threshold):

```json
[
  {
    "scenario_id": "SCEN-2026-001",
    "name": "Credential Theft via Malicious DLL Injection and LSASS Access",
    "severity": "CRITICAL",
    "proximity": 1.0,
    "matched_steps": [
      {
        "step_id": 1,
        "name": "Suspicious_Process_Spawn",
        "element_id": "p1",
        "host": "HR_User_PC",
        "timestamp": "2026-05-01T10:00:00+00:00"
      },
      {
        "step_id": 2,
        "name": "Child_Process_From_Dropper",
        "element_id": "p2",
        "host": "HR_User_PC",
        "timestamp": "2026-05-01T10:00:10+00:00"
      },
      {
        "step_id": 3,
        "name": "Malicious_DLL_Load",
        "element_id": "p2|C:\\Users\\alice\\AppData\\Local\\Temp\\evil.dll|0",
        "host": "HR_User_PC",
        "timestamp": "2026-05-01T10:00:30+00:00"
      },
      {
        "step_id": 4,
        "name": "API_Hooking",
        "element_id": "p2|C:\\Users\\alice\\AppData\\Local\\Temp\\evil2.dll|1",
        "host": "HR_User_PC",
        "timestamp": "2026-05-01T10:01:00+00:00"
      },
      {
        "step_id": 5,
        "name": "LSASS_Memory_Access",
        "element_id": "p2|EXH|0",
        "host": "HR_User_PC",
        "timestamp": "2026-05-01T10:02:00+00:00"
      }
    ],
    "missing_steps": [],
    "affected_hosts": ["HR_User_PC"],
    "affected_zones": ["User_Endpoint"],
    "hunting_queries": [
      {
        "engine": "KQL",
        "query": "DeviceProcessEvents | where FileName in~ ('rundll32.exe','regsvr32.exe') ...",
        "query_path": null
      },
      {
        "engine": "Sigma",
        "query": "title: LSASS Access via Injected DLL\ndetection:\n  ...",
        "query_path": null
      }
    ]
  },
  {
    "scenario_id": "SCEN-2026-009",
    "name": "Ransomware Staging via Shadow Copy Deletion and Mass File Rename",
    "severity": "CRITICAL",
    "proximity": 0.75,
    "matched_steps": [
      {"step_id": 1, "name": "Shadow_Copy_Delete_Command", "element_id": "r1", "host": "File_Server_01", "timestamp": "2026-05-01T11:00:00+00:00"},
      {"step_id": 2, "name": "Shadow_Copy_Delete_Behavior", "element_id": "r1|EXH|0", "host": "File_Server_01", "timestamp": "2026-05-01T11:00:20+00:00"},
      {"step_id": 3, "name": "Mass_File_Rename", "element_id": "r1|EXH|1", "host": "File_Server_01", "timestamp": "2026-05-01T11:02:00+00:00"}
    ],
    "missing_steps": [
      {"step_id": 4, "name": "Ransom_Note_Drop"}
    ],
    "affected_hosts": ["File_Server_01"],
    "affected_zones": ["Internal_Server"],
    "hunting_queries": [
      {
        "engine": "KQL",
        "query": "DeviceProcessEvents | where FileName == 'vssadmin.exe' ...",
        "query_path": null
      }
    ]
  }
]
```

**curl example**

```bash
# Default threshold (0.30)
curl "http://127.0.0.1:8000/api/detections"

# Lower threshold to see weak signals
curl "http://127.0.0.1:8000/api/detections?min_proximity=0.10"

# Only high-confidence matches
curl "http://127.0.0.1:8000/api/detections?min_proximity=0.80"
```

---

### `GET /api/scenarios`

Return the loaded scenario library metadata. Does not run the engine.

**Response** `200 OK` — JSON array of scenario summary objects.

| Field | Type | Description |
|-------|------|-------------|
| `scenario_id` | string | e.g. `"SCEN-2026-001"` |
| `name` | string | Scenario name |
| `severity` | string | `"LOW"`, `"MEDIUM"`, `"HIGH"`, or `"CRITICAL"` |
| `steps` | int | Total number of steps |
| `mitre` | array | List of `{"tactic": "...", "technique": "..."}` objects |

**Example response** (partial):

```json
[
  {
    "scenario_id": "SCEN-2026-001",
    "name": "Credential Theft via Malicious DLL Injection and LSASS Access",
    "severity": "CRITICAL",
    "steps": 5,
    "mitre": [
      {"tactic": "TA0003", "technique": "T1574"},
      {"tactic": "TA0006", "technique": "T1003"}
    ]
  },
  {
    "scenario_id": "SCEN-2026-009",
    "name": "Ransomware Staging via Shadow Copy Deletion and Mass File Rename",
    "severity": "CRITICAL",
    "steps": 4,
    "mitre": [
      {"tactic": "TA0040", "technique": "T1490"}
    ]
  }
]
```

**curl example**

```bash
curl http://127.0.0.1:8000/api/scenarios
```

---

### `GET /api/topology`

Return the standard topology (zones and assets). Does not run the engine.

**Response** `200 OK`

```json
{
  "zones": ["DMZ", "Internal_Server", "User_Endpoint", "Cloud_SaaS", "Active_Directory"],
  "assets": [
    {
      "hostname": "Web_Server_01",
      "zone": "DMZ",
      "criticality": "HIGH",
      "os": "Windows Server 2022",
      "ip": "10.0.1.10",
      "role": "public web server"
    }
  ]
}
```

**curl example**

```bash
curl http://127.0.0.1:8000/api/topology
```

---

## Static Dashboard

The vanilla-JS dashboard is served from `src/futurescope/web/` via FastAPI's `StaticFiles(html=True)` mount at `/`. Navigating to `http://127.0.0.1:8000` loads `index.html`, which loads `app.js`.

`app.js` fetches `/api/detections?min_proximity=<slider_value>` on load and whenever the min-proximity slider changes. Each detection is rendered as a card with:

- Severity badge and scenario name
- Proximity bar (percentage)
- Expandable step list (green checkmark = matched, grey circle = missing) with host and timestamp per step
- Copy-button KQL/Sigma hunting queries

No build step, no bundler, no node_modules required.

---

## App Startup and Log Paths

`create_app(log_paths=None)` in `api/app.py`:

- If `log_paths` is not supplied, it reads the `FUTURESCOPE_LOGS` environment variable, falling back to `"sample_data/acceptance/demo.jsonl"`.
- The graph is built once at startup (`build_backend(log_paths, topology)`). Subsequent `/api/detections` calls re-run the engine against the same graph.
- To load different log files, restart the server with `--logs` on the CLI or set `FUTURESCOPE_LOGS`.

**Example: load a custom log file**

```bash
uv run python -m futurescope.demo --logs /path/to/my_logs.jsonl
# or headless:
uv run python -m futurescope.demo --logs /path/to/my_logs.jsonl --no-serve
```
