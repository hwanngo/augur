**English** | [Tiếng Việt](../vi/ARCHITECTURE.md)

# FutureScope — Architecture

This document describes the full pipeline architecture, the `GraphBackend` abstraction, the temporal knowledge graph data model, design decisions, and the Phase 2 seam.

Related documents: [ENGINE.md](ENGINE.md) | [DATA_MODEL.md](DATA_MODEL.md) | [SCENARIO_FORMAT.md](SCENARIO_FORMAT.md) | [API.md](API.md)

---

## Pipeline Overview

FutureScope is a single-direction pipeline. Each stage is a focused module behind a clear interface; no stage calls back into a previous one.

```
sample_data/*.jsonl          (or any JSONL log path)
        │
        │  ingest/jsonl.py
        │  read_jsonl(path) → list[dict]
        │  Reads lines, skips blanks, raises IngestError(line=N) on bad JSON.
        ▼
list[dict]  (raw events)
        │
        │  normalize/ecs.py
        │  normalize_events(raws) → list[NormalizedEvent]
        │  Maps each raw dict to a stable internal dataclass (ECS-style field names).
        │  Pure function, no I/O, fully deterministic.
        ▼
list[NormalizedEvent]
        │
        │  graph/builder.py  +  topology/network.py
        │  build_graph(events, topology, backend) → None  (mutates backend)
        │  Iterates events sorted by timestamp.
        │  HostNode enriched from topology.enrich(hostname) — authoritative zone/criticality.
        │  Unknown hosts → zone=Unknown, criticality=UNKNOWN.
        ▼
GraphBackend  (temporal knowledge graph)
        │                    ┌─ NetworkXBackend  (default, in-memory, zero infra)
        │  graph/interface.py └─ Neo4jBackend    (opt-in, docker-compose)
        │
        │  engine/matcher.py
        │  match_scenario(scenario, backend) → (matched_len, list[Candidate])
        │  Longest-valid-prefix DFS; spatial + temporal + link_scope gates.
        ▼
(matched_len, chain)  per scenario
        │
        │  engine/scoring.py
        │  build_detection(scenario, matched_len, chain) → Detection
        │  rank(detections, min_proximity) → list[Detection]
        ▼
list[Detection]  (ranked, filtered by min_proximity)
        │
        │  api/app.py  (FastAPI)
        │  GET /api/detections  →  JSON list
        │  Static files mounted at /  (src/futurescope/web/)
        ▼
Web dashboard  (index.html + app.js, vanilla JS, no build step)
```

---

## Pipeline Stages — Module Responsibilities

### `ingest/jsonl.py`

- `read_jsonl(path)` reads a file line by line. Blank lines are skipped. Any malformed JSON raises `IngestError` with the line number. Returns `list[dict]`.
- No validation of event fields — that happens in `normalize/`.

### `normalize/ecs.py`

- `NormalizedEvent` is a `@dataclass` with ECS-style field names (`process_name`, `command_line`, `image_loaded`, `is_injected`, `behavior`, etc.).
- `normalize_event(raw)` dispatches on `event_id`: `1` → `process_create`, `7` → `image_load`, `"edr"` → `behavior`. Unknown event IDs raise `ValueError`.
- `_ext(path)` extracts the lower-cased dot-prefixed extension from a Windows or POSIX path.
- The function is pure (no I/O, no globals mutated); the same input always produces the same output.

### `topology/network.py`

- `load_topology(path)` reads `standard_topology.yaml` and validates it against the `Topology` pydantic model (`extra=forbid`).
- `Topology.enrich(hostname)` does a case-insensitive lookup and returns `(Zone, Criticality)`. Unknown hostname → `(Zone.Unknown, Criticality.UNKNOWN)`.
- Event-supplied `zone` fields are **ignored** at match time — topology is the only authoritative source.

### `graph/builder.py`

- `build_graph(events, topology, backend)` calls `backend.reset()` first, then iterates events in the order supplied (callers sort by `timestamp` in `pipeline.py`).
- For `process_create`: creates `ProcessNode`, adds `RUNS_ON` edge to host, and (if `parent_process_guid` present) adds `SPAWNED` edge from parent to child.
- For `image_load`: creates `FileNode` with a unique ID `{process_guid}|{image_loaded}|{seq}` (sequence number handles repeated loads of the same DLL by the same process), adds `LOADED` edge from process to file.
- For `behavior`: adds a self-referential `EXHIBITED` edge on the process node (src == dst == `process_guid`) carrying `behavior`, `target`, `granted_access`, `reason` in `attrs`.

### `engine/matcher.py` + `engine/criteria.py`

See [ENGINE.md](ENGINE.md) for the full algorithm. In brief:

- `_find_candidates(scenario, step, backend)` builds the candidate set for a step: runs `find_nodes` or `edges_from("EXHIBITED")` depending on whether it is a behavior step, filters by spatial constraints.
- `match_scenario(scenario, backend)` performs a deterministic DFS over sorted candidates to find the longest valid prefix. Returns `(matched_len, chain)`.

### `engine/scoring.py`

- `Detection` is a `@dataclass` with public fields (`scenario_id`, `name`, `severity`, `proximity`, `matched_steps`, `missing_steps`, `affected_hosts`, `affected_zones`, `hunting_queries`) and three private fields (`_latest_ts`, `_latest_ts_epoch`, `_severity_rank`) used only for sorting.
- `build_detection()` constructs a `Detection` from a scenario and matched chain.
- `rank(detections, min_proximity=0.30)` filters `proximity >= min_proximity` and sorts by `(-proximity, -_severity_rank, -_latest_ts_epoch)`.

### `engine/runner.py`

- `run_engine(backend, scenarios, min_proximity=0.30)` iterates all scenarios, calls `match_scenario`, calls `build_detection` for any non-zero match, then calls `rank`. One function call drives the full detection loop.

### `pipeline.py`

- `_select_backend()` checks `FUTURESCOPE_BACKEND` env var; returns `Neo4jBackend` if set to `"neo4j"`, otherwise `NetworkXBackend`.
- `build_backend(paths, topology, backend=None)` loads events from all paths, sorts by timestamp, calls `build_graph`.
- `default_topology()` / `default_scenarios()` load from the package's bundled `standard_topology.yaml` and the repo-level `scenarios/` directory.

### `api/app.py`

- `create_app(log_paths=None)` builds the graph once at startup and returns a FastAPI application. The graph is not rebuilt on each request.
- `_public(d)` strips any key starting with `_` from the `asdict(Detection)` output before returning JSON.
- Static files are mounted at `/` from `src/futurescope/web/` using `StaticFiles(html=True)`.

### `demo.py`

- `run_headless(log_paths, min_proximity)` prints the detection summary box to stdout.
- `main(argv)` parses CLI args (`--logs`, `--min-proximity`, `--no-serve`, `--port`), calls `run_headless`, then optionally starts `uvicorn`.

---

## GraphBackend Abstraction

### Interface (`graph/interface.py`)

```python
class GraphBackend(ABC):
    def add_host(self, host: HostNode) -> None
    def add_process(self, proc: ProcessNode) -> None
    def add_file(self, f: FileNode) -> None
    def add_edge(self, src_id: str, dst_id: str, edge_type: str,
                 timestamp: datetime, **attrs) -> None
    def find_nodes(self, node_type: str, predicate: Callable[[Node], bool]) -> list[Node]
    def edges_from(self, node_id: str, edge_type: str | None = None) -> list[Edge]
    def host_of(self, node_id: str) -> HostNode | None
    def get_node(self, node_id: str) -> Node | None
    def reset(self) -> None
```

The engine and builder depend **only** on this ABC. Swapping backends requires no engine changes.

**Ordering contract:** both `find_nodes` and `edges_from` must return their results sorted by `(timestamp, id)` to ensure deterministic DFS iteration. Both existing implementations satisfy this.

### `NetworkXBackend` (`graph/networkx_backend.py`)

- Wraps a `networkx.MultiDiGraph`.
- Nodes stored as graph nodes with `obj=<dataclass>` and `node_type=<str>` attributes.
- Edges stored with `edge_type`, `timestamp`, and `attrs` dict.
- `host_of(node_id)`:
  - For a `ProcessNode`: follows `RUNS_ON` edges; falls back to hostname lookup if no edge.
  - For a `FileNode`: follows incoming `LOADED` edges to find the loading process, then resolves that process's host.
- Default for all tests and `make demo`.

### `Neo4jBackend` (`graph/neo4j_backend.py`)

- Requires `uv sync --extra neo4j` to install the driver (`neo4j>=6.2.0`).
- Uses `MERGE` for idempotent node creation.
- Edges stored as named relationships (e.g. `MATCH (a)-[r:EXHIBITED {ts:$ts}]->(b)`).
- `host_of` uses Cypher path traversal: `MATCH (p {id:$id})-[:RUNS_ON]->(h:Host)`.
- `reset()` runs `MATCH (n) DETACH DELETE n`.
- Connection parameters: `NEO4J_URI` (default `bolt://localhost:7687`), `NEO4J_USER` (default `neo4j`), `NEO4J_PASSWORD` (default `futurescope`).
- Activated by `FUTURESCOPE_BACKEND=neo4j`. docker-compose provides Neo4j 5.26 on ports 7474/7687.
- **Never imported by the default test suite.** The two integration tests in `tests/test_neo4j_backend.py` are guarded by `FUTURESCOPE_NEO4J_TEST=1`.

---

## Temporal Knowledge Graph

### Node Types

| Type | Key fields | Created from |
|------|-----------|--------------|
| `HostNode` | `id` (hostname.lower()), `hostname`, `ip`, `os`, `zone`, `criticality` | `topology.enrich()` at first event for that host |
| `ProcessNode` | `id` (= `process_guid`), `name`, `path`, `command_line`, `parent_guid`, `parent_process_name`, `host`, `timestamp`, `user_sid`, `integrity_level`, `hashes` | EID 1 (process_create) |
| `FileNode` | `id` (`{process_guid}\|{image_loaded}\|{seq}`), `name`, `path`, `extension`, `is_signed`, `is_injected`, `api_hooking_detected`, `host`, `timestamp`, `signature_vendor`, `hooked_functions` | EID 7 (image_load) |

### Edge Types

| Edge type | Source → Target | Key attributes | Created from |
|-----------|----------------|----------------|--------------|
| `RUNS_ON` | ProcessNode → HostNode | (none beyond timestamp) | EID 1 |
| `SPAWNED` | ProcessNode (parent) → ProcessNode (child) | (none beyond timestamp) | EID 1 with `parent_process_guid` |
| `LOADED` | ProcessNode → FileNode | `is_injected` | EID 7 |
| `EXHIBITED` | ProcessNode → ProcessNode (self-loop) | `behavior`, `target`, `granted_access`, `reason` | EDR behavior event |

Every edge carries a `timestamp` (the event timestamp). This is the basis for all temporal window checks.

### Unknown-Host Fallback

If `topology.enrich(hostname)` finds no matching asset, the `HostNode` is created with `zone=Zone.Unknown` and `criticality=Criticality.UNKNOWN`. The spatial gate `_spatial_ok()` in the matcher rejects any host with `zone == Zone.Unknown` — it can never satisfy any scenario's `applicable_zones`. Events from unknown hosts are stored in the graph but can never satisfy scenario steps.

---

## Data Flow Diagram

```
JSONL files
    │
    │  (line N) {"event_id": 1, "host": "HR_User_PC", "process_guid": "p1", ...}
    ▼
NormalizedEvent(kind="process_create", host="HR_User_PC", process_guid="p1", ...)
    │
    │  topology.enrich("HR_User_PC") → (Zone.User_Endpoint, Criticality.MEDIUM)
    ▼
HostNode(id="hr_user_pc", zone=User_Endpoint, criticality=MEDIUM)
ProcessNode(id="p1", name="dropper.exe", path="C:\\...\\Temp\\dropper.exe", ...)
Edge(src="p1", dst="hr_user_pc", edge_type="RUNS_ON", timestamp=...)
    │
    │  scenario step: Node_Type=Process, ProcessPath={regex:...}, CommandLine={regex:...}
    │  applicable_zones: ["Internal_Server", "User_Endpoint"]
    ▼
Candidate(element_id="p1", timestamp=..., host=HostNode("HR_User_PC"))
    │
    │  DFS extends chain: step 2 candidates filtered by same_host + temporal window
    ▼
chain = [Candidate(p1), Candidate(p2), Candidate(file_id), ...]
    │
    │  proximity = len(chain) / total_steps
    ▼
Detection(scenario_id="SCEN-2026-001", proximity=1.0, matched_steps=[...], ...)
```

---

## Design Decisions

### NetworkX as the default graph backend

A persistent graph database (Neo4j, ArangoDB) would add operational overhead, require a running service for every test, and provide no benefit for the batch, single-run execution model of Phase 1. NetworkX provides a full in-memory multigraph with typed edges and is sufficient for the expected graph sizes (hundreds to low thousands of nodes per batch run). The `GraphBackend` ABC means the decision can be reversed later with zero engine changes.

### Determinism over performance

All candidate sets are sorted by `(timestamp, element_id)` before DFS iteration. This means the algorithm always produces the same chain for the same data — critical for a tool that must be auditable and reproducible. There is no randomness, no wall-clock reading, and no hash-based ordering anywhere in the engine.

### Longest-valid-prefix (not full subsequence)

The prefix model captures the kill-chain intuition: an attack progresses in stages; if stage 3 fails, stages 4 and 5 have not happened regardless of whether matching events exist in the log. This makes the proximity score semantically meaningful as "how far along the kill chain the attacker has progressed", and avoids false high scores from isolated matching events.

### Static vanilla-JS dashboard

No build step, no node_modules, no bundler. The dashboard is a single `index.html` + `app.js` mounted by FastAPI's `StaticFiles`. This keeps the demo runnable from a fresh `make install` with zero additional toolchain.

### Topology as authoritative ground truth

Event-supplied `zone` fields (which could be attacker-controlled or misconfigured) are ignored. Only `standard_topology.yaml` determines a host's zone and criticality. This makes spatial constraints robust to log manipulation.

### uv for dependency management

`uv` is deterministic, fast, and handles both venv creation and package installation in one command (`uv sync`). The `pyproject.toml` defines all deps; `uv.lock` (generated by uv) pins them. This ensures reproducible environments across machines and CI.

---

## Phase 2 Seam

**Status:** Documented only. No Phase 2 code exists in this repository.

### What Phase 2 would add

A generative LLM component that reads the existing scenario library (`scenarios/*.yaml`) and the standard topology (`standard_topology.yaml`) and synthesises *mutation scenarios* — schema-valid YAML files representing novel attack variants, permutations, or zero-day adaptations of known techniques.

### Where it plugs in

```
[LLM synthesis]
        │
        │  emits one or more schema-valid scenario YAML files
        ▼
scenarios/*.yaml   ←── SEAM: LLM writes here, loader reads here
        │
        │  scenarios/loader.py
        │  load_scenarios(directory)
        ▼
[existing deterministic engine, unchanged]
```

The seam is at the filesystem boundary between the YAML files and `load_scenarios()`. The LLM operates offline (not in the hot path); its outputs are validated by the same pydantic schema as hand-authored scenarios before the engine ever sees them. If the LLM emits invalid YAML or a schema violation, the loader raises `ValueError` — the engine never receives it.

### Why zero engine changes are needed

- Scenarios are already declarative data, not code.
- The engine consumes `list[Scenario]` objects, not filenames. It does not distinguish hand-authored from synthesised scenarios.
- Schema validation (`extra=forbid`, regex compilation, step ordering) acts as a type-safe firewall between LLM outputs and the engine.

### Design constraints for Phase 2 (not built, but intended)

- The LLM should run offline (batch mode) and write to a staging directory, not directly to `scenarios/`.
- A review step (human or automated) should validate synthesised scenarios before they are promoted to the live library.
- The detection results for the same logs must remain identical whether or not synthesised scenarios are present — the deterministic engine guarantees this.
