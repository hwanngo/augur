**English** | [Tiếng Việt](../vi/README.md)

# FutureScope


**Deterministic, AI-free proactive threat-hunting and risk-validation platform.**

FutureScope answers one question, deterministically and without any LLM: *"Is this disaster scenario plausibly already unfolding inside my organisation — and if so, exactly which one?"* It ingests raw endpoint logs (JSON Lines), normalises them to an ECS-style schema, and projects them onto a temporal knowledge graph enriched with a standard network topology. A library of pre-defined attack scenarios is then matched against the graph using a longest-valid-prefix subsequence algorithm that enforces both temporal windows and spatial (host-zone) constraints. Every match produces a ranked detection with a proximity score, a per-step trace, and copy-ready KQL/Sigma hunting queries — surfaced via a FastAPI JSON endpoint and a vanilla-JS dashboard.

No LLM calls, no probabilistic models, no inference black boxes. Every result is fully reproducible and explainable given the same logs and scenario files.

---

## Repo Purpose

SOC teams today face two compounding problems. The first is **alert fatigue**: conventional detection tools are optimised to generate as many signals as possible, burying analysts in noise and directing their attention almost entirely to the "near past" — triaging yesterday's events rather than hunting tomorrow's threats. The second is the absence of a **kill-chain validation lens**: even when suspicious events surface, there is no mechanism to automatically ask whether those events are early steps of a *specific, named* disaster scenario already in progress.

FutureScope is built to solve both problems simultaneously. Its core philosophy rejects the alert-maximiser model entirely. Instead of asking "does this event look suspicious?", it asks "is kill-chain pattern X already progressing inside this network, and how far along is the attacker?". Every detection is tied to a named, human-authored scenario; every proximity score is a direct measure of how many ordered kill-chain steps have been observed; every result comes with the exact steps matched, on which host, at which timestamp, and what evidence is still missing.

The mission brief defines a **dual-operation goal** for FutureScope:

- **Detection**: Given live or recent log data, surface which attack scenarios are actively unfolding, ranked by how far the kill-chain has progressed and by scenario severity.
- **Posture Assessment**: At any point — even with no active incident — the proximity scores across all scenarios give the organisation a quantitative read of its current exposure posture. A scenario sitting at 40% proximity is a hunting priority even if no alert has fired.

Phase 1 of the project delivers the fully deterministic, AI-free engine that grounds both operations. Phase 2 (documented, not yet built) adds a Generative AI layer that reads the static scenario library and topology and synthesises novel *mutation scenarios* as schema-valid YAML — feeding directly into the same engine with zero code changes. The deterministic baseline must exist and be proven accurate before the AI layer is added; that is the explicit order of the mission brief.

---

## Proof of Concept

### Engine output

Running `make engine` against the bundled `sample_data/acceptance/demo.jsonl` prints:

```
========================================================================
FutureScope — 2 scenario(s) matched (min_proximity=0.3)
========================================================================
[CRITICAL ] Credential Theft via Malicious DLL Injection and LSASS Access
           SCEN-2026-001 — 5/5 steps — 100% — hosts: HR_User_PC
[CRITICAL ] Ransomware Staging via Shadow Copy Deletion and Mass File Rename
           SCEN-2026-009 — 3/4 steps — 75% — hosts: File_Server_01
           missing: Ransom_Note_Drop
========================================================================
```

- **SCEN-2026-001** — all 5 kill-chain steps matched within their temporal windows on `HR_User_PC` (User_Endpoint zone). proximity = 100%.
- **SCEN-2026-009** — 3 of 4 steps matched on `File_Server_01` (Internal_Server zone); `Ransom_Note_Drop` was not observed. proximity = 75%.
- Benign `Finance_User_PC` activity (Chrome + Notepad, signed DLLs) produces **zero detections** — no scenario reaches the 0.30 threshold. The engine does not fire on noise.

### Test evidence

```
146 passed, 2 skipped
```

The 2 skipped tests are opt-in Neo4j integration tests (gated by `FUTURESCOPE_NEO4J_TEST=1`). The 146 passing tests cover the full acceptance surface: true-positive = 100% proximity, partial match = 60% (3/5 steps), benign data produces zero detections (FP guard), temporal-window violations suppress downstream steps without breaking earlier matches, and spatial-constraint mismatches (wrong host zone) correctly suppress the entire detection.


---

## How to Use

### Prerequisites

- **uv** — the project's environment and package manager. Install it with the official guide (macOS, Linux, or Windows — no prior setup needed):
  👉 **https://docs.astral.sh/uv/getting-started/installation/**

  ```bash
  # macOS / Linux
  curl -LsSf https://astral.sh/uv/install.sh | sh
  # Windows (PowerShell)
  powershell -c "irm https://astral.sh/uv/install.ps1 | iex"
  ```

- **Python 3.14+** — the project requires `>=3.14`. You don't need to install Python yourself; `uv` fetches it for you (see the guide):
  👉 **https://docs.astral.sh/uv/guides/install-python/**

  ```bash
  uv python install 3.14
  ```

**Never use bare `pip` or `python -m venv`** — the project is managed exclusively with `uv`.

### Setup

```bash
git clone <repo-url> future-scope
cd future-scope
make install     # runs: uv sync — creates venv, installs project + dev dependencies
```

### Run the engine (headless)

```bash
make engine
```

Runs the full pipeline against `sample_data/acceptance/demo.jsonl` and prints ranked detections to stdout, then exits. Useful for CI, scripting, or a quick sanity check.

### Run the full demo with dashboard

```bash
make demo
```

Starts the FastAPI server at **http://127.0.0.1:8000**, serving the realistic ~2,000-event "enterprise day" corpus (`sample_data/corpus/enterprise_day.jsonl`) so the console looks like a real SOC feed — about **23 detections, 11 at 100%**. (Use `make demo-min` to serve the crisp 2-attack sample instead.)

> The dashboard shows **detections** — scenarios matched against the *loaded log feed* — not the entire 104-scenario library. To hunt your own data, point `--logs` at your JSONL (see below).

The dashboard renders each matched scenario as a card containing:

- Scenario name, ID, severity badge, and affected host(s).
- A proximity bar (e.g. 75%) showing how far along the kill-chain the attacker is.
- A per-step breakdown — green for matched steps, grey for missing steps — each showing the host, timestamp, and matched evidence.
- Expandable, copyable **KQL** and **Sigma** hunting queries ready to paste into your SIEM.
- A min-proximity slider to lower the threshold and surface weaker signals.

### Point the engine at your own logs

```bash
uv run python -m futurescope.demo --logs path/to/your.jsonl --min-proximity 0.3
```

Add `--no-serve` to print results and exit without starting the web server.

Input logs must be **JSON Lines** (one JSON object per line). Each event should contain at minimum:

```json
{"timestamp": "2026-01-15T08:23:11Z", "hostname": "MY_HOST", "event_type": "process_create", "process_name": "cmd.exe", "process_path": "C:\\Windows\\System32\\cmd.exe", "command_line": "cmd.exe /c whoami", "parent_process_name": "explorer.exe"}
```

See [docs/DATA_MODEL.md](DATA_MODEL.md) for the full event schema, all supported `event_type` values, and the complete `NormalizedEvent` field reference.

### Query the API directly

```bash
curl http://127.0.0.1:8000/api/detections
curl "http://127.0.0.1:8000/api/detections?min_proximity=0.1"
```

See [docs/API.md](API.md) for the full REST endpoint reference and example responses.

### Add your own scenario

Drop a new YAML file in the appropriate `scenarios/<category>/` subfolder following the validated schema. No code changes required — the loader discovers all YAML files recursively.

See [docs/SCENARIO_FORMAT.md](SCENARIO_FORMAT.md) for the full schema reference, operator forms, `temporal_link` semantics, and a step-by-step checklist.

### Run with Docker (full stack)

Requires **Docker** with Compose v2.

```bash
make up    # build image + start the FastAPI app and Neo4j (detached)
make down  # stop containers (named volumes persist — data survives restarts)
make logs  # tail the app container logs
```

`make up` runs `docker compose up -d --build` and brings up two services:

- **app** — FastAPI + dashboard built from `Dockerfile` (Python 3.14, uv, `neo4j` extra), published on **http://localhost:8000**. Waits for Neo4j to be healthy before starting.
- **neo4j** — Neo4j 5.26, ports 7474 (browser) + 7687 (Bolt), named volumes `neo4j_data` and `neo4j_logs` so graph data persists across `down`/`up` cycles. Browser login: `neo4j` / `futurescope`.

Both services are on a dedicated `futurescope` bridge network with `restart: unless-stopped`.

`make down` runs `docker compose down` — containers stop but named volumes are retained.

To run Neo4j in Docker while keeping the engine/demo local:

```bash
make neo4j-local   # starts only the neo4j service in Docker, runs the demo locally against it
```

The scenario matching, scoring, and API are identical regardless of backend — only the graph storage layer changes. See [docs/ARCHITECTURE.md](ARCHITECTURE.md) for the full backend abstraction design.

`make demo`, `make test`, and all unit tests **never require Docker or Neo4j** — they use the NetworkX in-memory backend.

---

## Philosophy

FutureScope is **not** an alert-maximiser. Conventional threat-detection tools ask "does this event look suspicious?". FutureScope asks "is the kill-chain pattern already progressing?". It maintains a known-good topology, a vetted library of attack scenarios, and a scoring rule that measures how far along each scenario the evidence has progressed. An analyst sees exactly which steps matched, on which hosts, at which timestamps, and what evidence is still missing — turning hypothesis into a structured hunting checklist rather than a raw event dump.

---

## Features

- Strict kill-chain scenario library (104 scenarios across 10 ATT&CK categories, YAML, human-readable, version-controlled)
- Temporal knowledge graph with typed nodes and timestamped edges
- Longest-valid-prefix matcher: enforces step ordering, temporal windows, and host-zone spatial constraints
- Proximity score (0–100%) and missing-step inventory per detection
- Ready-to-run KQL and Sigma hunting queries per scenario
- FastAPI REST backend + vanilla-JS dashboard — no build step, no node_modules
- NetworkX in-memory graph (zero infra, default) with an opt-in Neo4j backend
- 100% deterministic: identical inputs always produce identical outputs
- Full test suite (146 pass, 2 skipped opt-in Neo4j tests), TDD throughout

---

## Architecture

Pipeline — one direction, each stage a focused module behind a clear interface:

```
sample_data/*.jsonl
        │
        ▼  ingest/jsonl.py        read_jsonl → list[dict]
        │
        ▼  normalize/ecs.py       normalize_events → list[NormalizedEvent]
        │
        ▼  graph/builder.py       build_graph → GraphBackend   <── topology enrichment
        │                                                            (zone / criticality)
        ▼  engine/matcher.py      match_scenario → (matched_len, chain)
        │
        ▼  engine/scoring.py      build_detection → Detection  →  rank()
        │
        ▼  api/app.py             FastAPI  /api/detections  →  dashboard
```

The graph layer is abstracted behind `GraphBackend` (ABC in `graph/interface.py`):

| Backend       | Module                          | When to use                   |
|---------------|---------------------------------|-------------------------------|
| **NetworkX**  | `graph/networkx_backend.py`     | Default — zero external deps  |
| **Neo4j**     | `graph/neo4j_backend.py`        | Opt-in via `FUTURESCOPE_BACKEND=neo4j` |

See [docs/ARCHITECTURE.md](ARCHITECTURE.md) for the full pipeline and design rationale.

---

## Quick Start

### Prerequisites

- Python 3.14+
- [uv](https://docs.astral.sh/uv/) — the project's environment manager. Install with:

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

### Install and run

```bash
make install     # uv sync — creates venv, installs project + dev dependencies
make test        # uv run pytest -q  — full suite (Neo4j tests auto-skipped)
make engine      # print ranked detections for sample_data/acceptance/demo.jsonl, then exit
make demo        # same print, then serve dashboard at http://127.0.0.1:8000
```

Direct equivalents (no make):

```bash
uv run pytest -q
uv run python -m futurescope.demo --no-serve
uv run python -m futurescope.demo
uv run python -m futurescope.demo --logs sample_data/acceptance/demo.jsonl --min-proximity 0.20
uv run python -m futurescope.demo --logs sample_data/corpus/enterprise_day.jsonl  # ~2k-event SOC-day corpus
```

**Never use bare `pip` or `python -m venv`** — the project is managed exclusively with `uv`.

---

## What the Demo Proves

Running `make engine` (or `make demo`) against `sample_data/acceptance/demo.jsonl` prints:

```
========================================================================
FutureScope — 2 scenario(s) matched (min_proximity=0.3)
========================================================================
[CRITICAL ] Credential Theft via Malicious DLL Injection and LSASS Access
           SCEN-2026-001 — 5/5 steps — 100% — hosts: HR_User_PC
[CRITICAL ] Ransomware Staging via Shadow Copy Deletion and Mass File Rename
           SCEN-2026-009 — 3/4 steps — 75% — hosts: File_Server_01
           missing: Ransom_Note_Drop
========================================================================
```

- **SCEN-2026-001** — all 5 steps matched within their temporal windows on `HR_User_PC` (User_Endpoint zone). proximity = 100%.
- **SCEN-2026-009** — 3 of 4 steps matched on `File_Server_01` (Internal_Server zone); `Ransom_Note_Drop` was not observed. proximity = 75%.
- Benign `Finance_User_PC` activity (Chrome + Notepad, signed DLLs) produces zero detections — no scenario reaches the 0.30 threshold.

The dashboard at `http://127.0.0.1:8000` renders each detection as a card with a proximity bar, per-step breakdown (green = matched, grey = missing), and copyable KQL/Sigma hunting queries. The min-proximity slider can be lowered to surface weak signals.

---

## How It Works

Each pipeline stage has a single responsibility:

| Stage | Module | What it does |
|-------|--------|--------------|
| Ingest | `ingest/jsonl.py` | Reads raw JSONL line-by-line; raises `IngestError` on malformed JSON with line number |
| Normalize | `normalize/ecs.py` | Maps each raw event dict to a `NormalizedEvent` dataclass using ECS-style field names |
| Graph build | `graph/builder.py` | Iterates normalised events in timestamp order; creates typed nodes and timestamped edges; enriches each `HostNode` with zone and criticality from the topology |
| Match | `engine/matcher.py` | For each scenario, runs a deterministic depth-first longest-valid-prefix search over candidate elements, enforcing spatial, temporal, and link-scope gates at each step |
| Score | `engine/scoring.py` | Computes `proximity = matched_len / total_steps`; filters by `min_proximity`; ranks by proximity → severity → recency |
| Serve | `api/app.py` | Exposes ranked detections as JSON; mounts static dashboard |

Details: [docs/ARCHITECTURE.md](ARCHITECTURE.md) | Engine deep-dive: [docs/ENGINE.md](ENGINE.md)

---

## Project Layout

| Path | Responsibility |
|------|----------------|
| `pyproject.toml` | Package metadata, deps (`pydantic`, `networkx`, `fastapi`, `uvicorn`, `PyYAML`), pytest config |
| `Makefile` | `install`, `test`, `engine`, `demo`, `neo4j-local`, `up`, `down`, `logs`, `clean` |
| `Dockerfile` | App image build (Python 3.14, uv, `neo4j` extra) |
| `docker-compose.yml` | Full app + Neo4j 5.26 stack with persistent named volumes |
| `src/futurescope/enums.py` | `Severity`, `Criticality`, `Zone`, `LinkScope`, `SEVERITY_RANK` |
| `src/futurescope/topology/network.py` + `standard_topology.yaml` | Topology model, `load_topology()`, `enrich()` |
| `src/futurescope/scenarios/schema.py` | Pydantic scenario object model (`extra=forbid` throughout) |
| `src/futurescope/scenarios/loader.py` | `load_scenario()` / `load_scenarios()` |
| `scenarios/<category>/*.yaml` | 104 scenario definitions across 10 ATT&CK category subfolders |
| `src/futurescope/ingest/jsonl.py` | `read_jsonl()`, `IngestError` |
| `src/futurescope/normalize/ecs.py` | `NormalizedEvent`, `normalize_event()`, `normalize_events()` |
| `src/futurescope/graph/models.py` | `HostNode`, `ProcessNode`, `FileNode`, `Edge` dataclasses |
| `src/futurescope/graph/interface.py` | `GraphBackend` ABC |
| `src/futurescope/graph/networkx_backend.py` | In-memory backend (default) |
| `src/futurescope/graph/neo4j_backend.py` | Neo4j Cypher adapter (opt-in) |
| `src/futurescope/graph/builder.py` | `build_graph()` — events + topology → graph |
| `src/futurescope/engine/criteria.py` | `match_value()`, `node_matches()`, `behavior_edge_matches()`, key maps |
| `src/futurescope/engine/matcher.py` | `match_scenario()` — longest-valid-prefix algorithm |
| `src/futurescope/engine/scoring.py` | `Detection`, `build_detection()`, `rank()` |
| `src/futurescope/engine/runner.py` | `run_engine()` — run all scenarios → ranked detections |
| `src/futurescope/pipeline.py` | `build_backend()`, `_select_backend()` convenience builders |
| `src/futurescope/api/app.py` | FastAPI app, `/api/*` endpoints, static mount |
| `src/futurescope/web/index.html` + `app.js` | Vanilla-JS dashboard |
| `src/futurescope/demo.py` | `run_headless()` + `main()` CLI entrypoint |
| `sample_data/*.jsonl` | Seeded test datasets: per-scenario TP/partial fixtures (organized by category) + `enterprise_day.jsonl` (~2k-event SOC-day corpus with 11 planted attacks) |
| `tests/` | pytest suite — 146 pass, 2 skipped |
| `docs/` | spec, plan, SCENARIO_FORMAT, ARCHITECTURE, ENGINE, DATA_MODEL, API, CONTRIBUTING |

---

## Scoring Rule

```
proximity = matched_prefix_length / total_steps
```

- Only a **contiguous prefix** of steps counts. If step 3 fails, steps 4 and 5 do not contribute even if they have matching events — the kill-chain must progress in order.
- Default report threshold: **0.30** (≥ 30% of steps matched in sequence). A 5-step scenario needs at least 2 steps (2/5 = 0.40 ≥ 0.30); a 3-step scenario needs 1 step (1/3 ≈ 0.33).
- Rankings: **proximity descending** → **severity descending** (CRITICAL > HIGH > MEDIUM > LOW) → **most-recent matched event first**.
- The threshold is configurable: `--min-proximity 0.10` on the CLI or `?min_proximity=0.10` on the API.

See [docs/ENGINE.md](ENGINE.md) for the full algorithm and a worked example.

---

## Scenario Library

The library now contains **104 scenarios** organized into 10 ATT&CK category subfolders (`scenarios/initial_access/`, `execution/`, `persistence/`, `privilege_escalation/`, `defense_evasion/`, `credential_access/`, `discovery/`, `lateral_movement/`, `exfiltration/`, `impact/`), with approximately 10 scenarios per category. Files use descriptive names; the `scenario_id` (SCEN-2026-NNN) is the canonical identifier.

The original 10 MVP scenarios that anchor the engine proof-of-concept:

| ID | Name | Severity | MITRE Tactics/Techniques |
|----|------|----------|--------------------------|
| SCEN-2026-001 | Credential Theft via Malicious DLL Injection and LSASS Access | CRITICAL | TA0003/T1574, TA0006/T1003 |
| SCEN-2026-002 | DCSync Directory Replication Credential Access | CRITICAL | TA0006/T1003.006 |
| SCEN-2026-003 | PsExec Lateral Movement via SMB | HIGH | TA0008/T1021.002 |
| SCEN-2026-004 | WMI Lateral Movement via Remote Execution | HIGH | TA0008/T1047 |
| SCEN-2026-005 | Registry Run Key and Scheduled Task Persistence | MEDIUM | TA0003/T1547.001 |
| SCEN-2026-006 | Malicious Windows Service Creation for Persistence | HIGH | TA0003/T1543.003 |
| SCEN-2026-007 | Unsigned DLL Sideloading via Trusted Application | HIGH | TA0005/T1574.002 |
| SCEN-2026-008 | Data Exfiltration via PowerShell Archive and Transfer | HIGH | TA0010/T1048 |
| SCEN-2026-009 | Ransomware Staging via Shadow Copy Deletion and Mass File Rename | CRITICAL | TA0040/T1490 |
| SCEN-2026-010 | Macro-Enabled Document Initial Access and Payload Drop | HIGH | TA0001/T1566.001 |

Steps per scenario range from 3 to 5. All scenarios are stored in `scenarios/<category>/` as validated YAML.

---

## Testing

```bash
make test          # uv run pytest -q
uv run pytest -q   # same
uv run pytest -v tests/test_acceptance.py   # acceptance tests only
```

The suite has **146 tests passing, 2 skipped** (the 2 skipped are Neo4j integration tests, gated by `FUTURESCOPE_NEO4J_TEST=1`). Key acceptance assertions proven by the test suite:

| Test | Assertion |
|------|-----------|
| `test_true_positive_full_scenario` | `sample_data/acceptance/true_positive.jsonl` → SCEN-2026-001 proximity == 1.0 on HR_User_PC |
| `test_partial_scenario_proximity` | `sample_data/acceptance/partial.jsonl` → SCEN-2026-001 proximity == 0.6 (3/5 steps) |
| `test_benign_does_not_fire` | `sample_data/acceptance/benign.jsonl` → zero detections ≥ 0.30 (FP guard) |
| `test_temporal_window_violation_is_partial_not_full` | Temporal violation → SCEN-2026-001 proximity == 0.8 (step 5 suppressed) |
| `test_spatial_constraint_suppresses_detection` | DMZ-zone host → SCEN-2026-001 not in detections |
| `test_demo_feed_has_multiple_ranked_detections` | demo.jsonl → SCEN-2026-001 at 1.0, SCEN-2026-009 at 0.75 |

See [docs/CONTRIBUTING.md](CONTRIBUTING.md) for development workflow.

---

## Run with Docker (full stack) / Optional Neo4j Backend

### Full containerized stack

```bash
make up    # docker compose up -d --build — app + Neo4j, both healthy
make down  # docker compose down — named volumes persist
make logs  # docker compose logs -f app
```

The compose setup brings up two services on a dedicated `futurescope` bridge network:

- **app** (http://localhost:8000) — FastAPI + dashboard, built from `Dockerfile` (Python 3.14, uv), `FUTURESCOPE_BACKEND=neo4j`, depends on Neo4j healthy, `restart: unless-stopped`.
- **neo4j** (http://localhost:7474 browser, bolt port 7687) — Neo4j 5.26, named volumes `neo4j_data`/`neo4j_logs` for data persistence, credentials `neo4j`/`futurescope`, `restart: unless-stopped`.

`GET http://localhost:8000/api/detections` returns detections computed via the Neo4j backend (verified: SCEN-2026-001 @ 1.0, SCEN-2026-009 @ 0.75).

### Neo4j in Docker, engine local

```bash
make neo4j-local
```

This starts only the neo4j service in Docker (`docker compose up -d neo4j`) and runs the engine/demo locally against it (`FUTURESCOPE_BACKEND=neo4j NEO4J_URI=bolt://localhost:7687 uv run --extra neo4j python -m futurescope.demo`). Sets `pipeline._select_backend()` to instantiate `Neo4jBackend` instead of the default `NetworkXBackend`. Scenario matching, scoring, and API output are identical — only the graph storage layer changes.

To install the Neo4j driver locally:

```bash
uv sync --extra neo4j
```

The default test suite **never requires Neo4j**. The two opt-in integration tests live in `tests/test_neo4j_backend.py` and are skipped unless `FUTURESCOPE_NEO4J_TEST=1`.

---

## Adding a Scenario

See [docs/SCENARIO_FORMAT.md](SCENARIO_FORMAT.md) for the full schema reference, operator forms, `temporal_link` semantics, and a step-by-step checklist for adding a new scenario to the library.

---

## Phase 2 Seam (documented, NOT implemented)

The Phase 1 engine is fully deterministic and AI-free. The Phase 2 seam is defined so the integration point is unambiguous.

**Intent:** A future LLM component reads the existing scenario library and topology and synthesises *mutation scenarios* — schema-valid YAML files representing novel or evolved attack variants. These synthesised files are injected upstream of the YAML loader with **zero changes to the engine**. The deterministic validation, matching, scoring, and API pipeline runs unchanged on synthesised scenarios exactly as it does on hand-authored ones.

**Why this design:** Keeping the LLM outside the hot path means detection results are always fully reproducible given the same logs and scenario files. The LLM enriches the scenario library offline; the engine that consumes it is stateless and auditable.

See [docs/ARCHITECTURE.md](ARCHITECTURE.md) for the Phase 2 seam in detail.

---

## Non-Goals (Phase 1)

No LLM/AI/generative scenarios; no auth/multi-tenancy/RBAC; no detection-history persistence (results are recomputed each run); no real-time/streaming ingest (batch only); no pluggable scoring strategies (one prefix formula); no PDF/reporting; no live force-directed graph visualisation (results table only); no real SIEM connectors; Neo4j is never required by a unit test.

---

## Documentation

| Document | Description |
|----------|-------------|
| [docs/EXPLAINER.md](EXPLAINER.md) | 🧸 Plain-language (ELI5) tour: how it works + how to add a scenario |
| [docs/ARCHITECTURE.md](ARCHITECTURE.md) | Pipeline stages, GraphBackend abstraction, data flow, design decisions, Phase 2 seam |
| [docs/ENGINE.md](ENGINE.md) | Matching algorithm, scoring formula, criteria operators, worked example |
| [docs/DATA_MODEL.md](DATA_MODEL.md) | Log event schema, NormalizedEvent, graph node/edge models, topology |
| [docs/API.md](API.md) | REST endpoint reference, example responses, curl examples |
| [docs/SCENARIO_FORMAT.md](SCENARIO_FORMAT.md) | Scenario YAML schema reference, operators, how to add a scenario |
| [docs/CONTRIBUTING.md](CONTRIBUTING.md) | Dev workflow, TDD expectations, adding log sources, commit conventions |
| [CLAUDE.md](../../CLAUDE.md) | AI assistant instructions for working in this codebase |
