**English** | [Tiếng Việt](../vi/CONTRIBUTING.md)

# FutureScope — Contributing Guide

This document covers the development workflow, testing expectations, how to extend the scenario library, how to add new log sources or behavior markers, the opt-in Neo4j path, and commit conventions.

Related: [SCENARIO_FORMAT.md](SCENARIO_FORMAT.md) | [ARCHITECTURE.md](ARCHITECTURE.md) | [ENGINE.md](ENGINE.md)

---

## Prerequisites

- **Python 3.14 or later** (the project requires `>=3.14`)
- **uv** — the project's environment and dependency manager.

Install uv (if not already installed):

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

**Never use bare `pip` or `python -m venv`** for this project. All environment operations go through `uv`.

Optional, for Docker-based workflows:

- **Docker** with Compose v2 — for `make up` (full stack) or `make neo4j-local` (Neo4j-only)

---

## Setup

```bash
git clone <repo>
cd future-scope
make install   # = uv sync: creates .venv, installs project + dev dependencies
```

`uv sync` reads `pyproject.toml` and installs:
- Runtime deps: `pydantic`, `PyYAML`, `networkx`, `fastapi`, `uvicorn`
- Dev deps: `pytest`, `httpx`

The `neo4j` extra is NOT installed by default: `uv sync --extra neo4j` adds the Neo4j driver.

---

## Running Tests

```bash
make test                             # = uv run pytest -q
uv run pytest -q                      # same
uv run pytest -v                      # verbose output
uv run pytest -v tests/test_acceptance.py   # one file
uv run pytest -k "test_scoring"             # by keyword
```

Expected result: **146 passed, 2 skipped**. The 2 skipped are the Neo4j integration tests (see below).

### TDD Expectation

This project follows Test-Driven Development. Before implementing a new feature:

1. Write a failing test that describes the expected behaviour.
2. Run `uv run pytest -q` and confirm it fails for the right reason.
3. Implement the minimal code to make it pass.
4. Refactor if needed; keep the test green.

The acceptance tests in `tests/test_acceptance.py` are the ground truth for engine correctness. Do not change their assertions to match a broken implementation.

---

## Project Layout

```
future-scope/
├── pyproject.toml              # package metadata, deps, pytest config
├── Makefile                    # make install | test | engine | demo | neo4j-local | up | down | logs | clean
├── Dockerfile                  # App image (Python 3.14, uv, neo4j extra)
├── docker-compose.yml          # Full app + Neo4j 5.26 stack (persistent named volumes)
├── src/futurescope/            # all source code
│   ├── enums.py
│   ├── topology/
│   │   ├── network.py
│   │   └── standard_topology.yaml
│   ├── scenarios/
│   │   ├── schema.py
│   │   └── loader.py
│   ├── ingest/jsonl.py
│   ├── normalize/ecs.py
│   ├── graph/
│   │   ├── models.py
│   │   ├── interface.py
│   │   ├── networkx_backend.py
│   │   ├── neo4j_backend.py
│   │   └── builder.py
│   ├── engine/
│   │   ├── criteria.py
│   │   ├── matcher.py
│   │   ├── scoring.py
│   │   └── runner.py
│   ├── pipeline.py
│   ├── api/app.py
│   ├── web/
│   │   ├── index.html
│   │   └── app.js
│   └── demo.py
├── scenarios/                  # 100+ *.yaml scenario files across 10 ATT&CK category subfolders
│   ├── initial_access/         #   ~10 scenarios per category
│   ├── execution/
│   ├── persistence/
│   ├── privilege_escalation/
│   ├── defense_evasion/
│   ├── credential_access/
│   ├── discovery/
│   ├── lateral_movement/
│   ├── exfiltration/
│   └── impact/
├── sample_data/                # per-scenario TP/partial fixtures (by category) + enterprise_day.jsonl
├── tests/                      # pytest suite (flat, no subdirs)
└── docs/                       # spec, plan, SCENARIO_FORMAT, ARCHITECTURE, ENGINE, DATA_MODEL, API, CONTRIBUTING
```

---

## How to Add a Scenario

See [docs/SCENARIO_FORMAT.md](SCENARIO_FORMAT.md) for the full schema reference. Quick checklist:

1. **Copy** an existing file in the appropriate category subfolder: `cp scenarios/credential_access/lsass_dump.yaml scenarios/credential_access/my_scenario.yaml`
2. **Set a unique `scenario_id`**: use the format `SCEN-YYYY-NNN` where NNN is the next sequential number.
3. **Write ordered steps**:
   - Every step needs `matching_criteria` including `Node_Type` (`"Process"` or `"File"`).
   - Steps 2..N need a `temporal_link` with `previous_step == step_id - 1`, a `link_scope`, and `max_time_delta_seconds`.
   - Step IDs must be 1..N contiguous (no gaps).
4. **Add at least one MITRE mapping** (`tactic` + `technique`) and at least one `validation_query`.
5. **Validate**: `uv run pytest tests/test_scenario_library.py` — the loader validates all YAML files against the pydantic schema.
6. **Add sample data** if the scenario needs acceptance coverage:
   - Create `sample_data/tp_<id>.jsonl` with events that trigger all steps.
   - Add a test in `tests/test_acceptance.py`.
7. **Run the full suite**: `make test` — ensure 146+ pass, 2 skipped.

---

## How to Add a New Log Source

All event parsing is centralised in `normalize/ecs.py`.

1. **Add the new `event_id`** to `_KIND_BY_EVENT`:
   ```python
   _KIND_BY_EVENT = {1: "process_create", 7: "image_load", "edr": "behavior", "my_id": "my_kind"}
   ```

2. **Add new fields to `NormalizedEvent`** if the new source introduces attributes not already present.

3. **Extend `normalize_event()`** to map the new raw fields to `NormalizedEvent` fields for the new `kind`.

4. **Add graph construction logic** in `graph/builder.py` if the new kind creates new node or edge types. If it reuses existing types (e.g., another process event), add a branch in `build_graph`.

5. **Update `engine/criteria.py`** key maps if the new kind introduces attributes that should be matchable in scenario criteria (`PROCESS_KEY_MAP` or `FILE_KEY_MAP`).

6. **Write tests**: add normalisation tests in `tests/test_normalize.py` and builder tests in `tests/test_builder.py`.

---

## How to Add a New Behavior Marker

EDR behavior events are mapped to `EXHIBITED` self-loop edges on `ProcessNode`s. The `behavior` edge attribute carries a string tag (e.g., `"lsass_access"`, `"shadow_copy_delete"`).

To add a new behavior marker:

1. **Add sample events** using the new behavior string in the relevant `sample_data/*.jsonl` file.
2. **Reference it in a scenario** using `Behavior_Markers: ["my_new_behavior"]` in a step's `matching_criteria`.
3. No code change is needed unless you want a **new criterion key** beyond `Behavior_Markers`, `TargetProcess`, and `GrantedAccess`. If you do need a new key:
   - Add it to `BEHAVIOR_KEYS` in `engine/criteria.py`.
   - Add matching logic to `behavior_edge_matches()`.
   - Update [docs/SCENARIO_FORMAT.md](SCENARIO_FORMAT.md).

---

## Connectors (Sources & Sinks)

FutureScope ships a pluggable connector layer in `src/futurescope/connectors/`. It lets you wire any inbound log stream (a **Source**) to the engine and push detections to any number of outbound targets (a **Sink**), without touching the engine or pipeline.

### Architecture overview

| Concept | Interface | File |
|---------|-----------|------|
| `Source` | `read() -> Iterable[dict]` | `connectors/base.py` |
| `Sink` / `SinkBase` | `emit(Detection)`, `emit_all(list[Detection])` | `connectors/base.py` |
| Registry | `SOURCES`, `SINKS`, `get_source()`, `get_sink()` | `connectors/__init__.py` |
| Orchestrator | `run_hunt(source, sinks, *, min_proximity, …)` | `connectors/runner.py` |

`run_hunt` does: `source.read()` → `normalize_events` → `build_graph` → `run_engine` → fan detections to every sink. Each sink is isolated: one crashing sink is logged and does not block the others.

### Running a hunt from the CLI

```bash
make hunt
# equivalent to:
uv run python -m futurescope.hunt \
  --source jsonl --source-arg path=sample_data/corpus/enterprise_day.jsonl \
  --sink stdout --sink jsonl --sink-arg jsonl:path=out/detections.jsonl \
  --min-proximity 0.9
```

Available built-in sources: `jsonl`, `directory`, `stdin`.
Available built-in sinks: `stdout`, `jsonl`, `webhook`, `slack`.

Use `FUTURESCOPE_WEBHOOK_URL` / `FUTURESCOPE_SLACK_WEBHOOK_URL` to configure webhook URLs without command-line arguments.

### Add a Source

1. Create a class with a `read(self) -> Iterable[dict]` method returning raw log dicts (same format as JSONL input files).
2. Register it in `SOURCES` in `src/futurescope/connectors/__init__.py`:
   ```python
   SOURCES["mysource"] = MySource
   ```
3. Write tests in `tests/test_connectors.py` using a `tmp_path` fixture or `monkeypatch` — no real network connections.
4. Run `uv run pytest tests/test_connectors.py -q` — all green.

### Add a Sink

1. Subclass `SinkBase` from `futurescope.connectors.base` and implement `emit(self, detection: Detection) -> None`.
   - You get `emit_all()` and the context-manager lifecycle (`__enter__` / `__exit__` / `close()`) for free.
   - Override `close()` if you hold open resources (file handles, connections).
2. Register it in `SINKS` in `src/futurescope/connectors/__init__.py`:
   ```python
   SINKS["mysink"] = MySink
   ```
3. Write an infra-free test using the in-process `ThreadingHTTPServer` pattern in `tests/test_connectors.py` for network sinks, or `tmp_path` for file sinks. No external network calls.
4. Run `uv run pytest tests/test_connectors.py -q` — all green.

> See [docs/adr/0004-connector-layer.md](../adr/0004-connector-layer.md) for the design rationale and deferred roadmap items (SplunkSource, SentinelSource, JiraSink, CortexXsoarSink).

---

## Docker Workflows and Optional Neo4j Backend

### Full containerized stack (app + Neo4j)

```bash
make up    # docker compose up -d --build — builds app image, starts app + neo4j
make down  # docker compose down — stops containers, named volumes persist
make logs  # docker compose logs -f app — tail app logs
```

The compose setup starts two services on a dedicated `futurescope` bridge network:

- **app** — FastAPI + dashboard at **http://localhost:8000**, built from `Dockerfile` (Python 3.14, uv, `neo4j` extra), configured with `FUTURESCOPE_BACKEND=neo4j` and `NEO4J_URI=bolt://neo4j:7687`, depends on Neo4j healthy.
- **neo4j** — Neo4j 5.26 at port 7474 (browser) + 7687 (Bolt), named volumes `neo4j_data`/`neo4j_logs` for data persistence, credentials `neo4j`/`futurescope`.

Named volumes mean graph data survives `down`/`up` cycles. Use `docker compose down -v` only if you want to wipe data.

### Neo4j in Docker, engine running locally

```bash
# Install the Neo4j driver locally
uv sync --extra neo4j

# Start only Neo4j in Docker, run demo locally against it
make neo4j-local
# Equivalent to:
# docker compose up -d neo4j
# FUTURESCOPE_BACKEND=neo4j NEO4J_URI=bolt://localhost:7687 uv run --extra neo4j python -m futurescope.demo
```

Neo4j connection defaults: `bolt://localhost:7687`, user `neo4j`, password `futurescope` (as configured in `docker-compose.yml`). Override with env vars `NEO4J_URI`, `NEO4J_USER`, `NEO4J_PASSWORD`.

### Running the Neo4j integration tests

```bash
# With Neo4j running:
FUTURESCOPE_NEO4J_TEST=1 uv run pytest tests/test_neo4j_backend.py -v
```

These two tests are skipped in all other contexts. They must never be added to the default `make test` run.

---

## Commit Conventions

This project uses [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>(<optional scope>): <short description>

[optional body]
```

Types used in this repository:

| Type | When to use |
|------|-------------|
| `feat` | New feature or scenario |
| `fix` | Bug fix |
| `test` | Adding or fixing tests |
| `refactor` | Code restructure with no behaviour change |
| `docs` | Documentation changes only |
| `chore` | Build scripts, CI, tooling |

Examples:

```
feat(engine): add cross_host link_scope support to matcher
fix(normalize): handle missing is_injected field in EID 7 events
test(acceptance): add spatial_violation acceptance case
docs: add ENGINE.md deep-dive for matching algorithm
chore: bump pydantic to 2.13.4
```

Keep the short description under 72 characters. Use the body for context on *why* the change was made.

---

## Code Quality Notes

- **Pydantic models** (`scenarios/schema.py`, `topology/network.py`): all use `ConfigDict(extra="forbid")`. Do not change to `extra="allow"`.
- **Graph nodes** (`graph/models.py`): plain `@dataclass` objects. Keep them as dataclasses — the `asdict()` serialisation in `api/app.py` depends on this.
- **Enum string values**: `Zone`, `Severity`, `Criticality`, `LinkScope` are `str, Enum`. Their `.value` attributes are the canonical strings used in YAML, API responses, and spatial constraint checks.
- **Timestamps**: always `datetime` objects (timezone-aware). Never compare or sort raw ISO strings.
- **No `print()` in library code**: only `demo.py` prints to stdout.
- **Test file naming**: flat in `tests/`, prefixed with `test_`. No subdirectories.
