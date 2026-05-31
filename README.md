# 🛰️ Augur

**Proactive Threat Hunting & Risk Validation** — a deterministic, AI-free (Phase 1) platform that answers one question:

> *"Is this disaster scenario plausibly already unfolding inside my organization — and if so, exactly which one?"*

It projects ingested security logs onto a **temporal knowledge graph** and scores how closely live activity matches a library of pre-defined attack scenarios, surfacing ranked matches with ready-to-run KQL/Sigma hunting queries.

---

## 📖 Documentation

Full documentation is available in **English** and **Tiếng Việt**:

| | English | Tiếng Việt |
|---|---------|-----------|
| **Start here** | [docs/en/README.md](docs/en/README.md) | [docs/vi/README.md](docs/vi/README.md) |
| 🧸 **Explained simply (ELI5)** | [docs/en/EXPLAINER.md](docs/en/EXPLAINER.md) | [docs/vi/EXPLAINER.md](docs/vi/EXPLAINER.md) |
| Architecture | [docs/en/ARCHITECTURE.md](docs/en/ARCHITECTURE.md) | [docs/vi/ARCHITECTURE.md](docs/vi/ARCHITECTURE.md) |
| Engine deep-dive | [docs/en/ENGINE.md](docs/en/ENGINE.md) | [docs/vi/ENGINE.md](docs/vi/ENGINE.md) |
| Data model | [docs/en/DATA_MODEL.md](docs/en/DATA_MODEL.md) | [docs/vi/DATA_MODEL.md](docs/vi/DATA_MODEL.md) |
| API reference | [docs/en/API.md](docs/en/API.md) | [docs/vi/API.md](docs/vi/API.md) |
| Scenario format | [docs/en/SCENARIO_FORMAT.md](docs/en/SCENARIO_FORMAT.md) | [docs/vi/SCENARIO_FORMAT.md](docs/vi/SCENARIO_FORMAT.md) |
| Contributing | [docs/en/CONTRIBUTING.md](docs/en/CONTRIBUTING.md) | [docs/vi/CONTRIBUTING.md](docs/vi/CONTRIBUTING.md) |
| 🔐 **Threat model** | [docs/en/THREAT_MODEL.md](docs/en/THREAT_MODEL.md) | — |

AI session guidance for this repo lives in [CLAUDE.md](CLAUDE.md).

---

## 🎯 What actually makes Augur different

The differentiator is small and specific: a **deterministic, longest-valid-prefix proximity engine**. Given
a temporal knowledge graph of activity and a library of ordered attack scenarios, it answers *"how much of
this kill chain is already present, and exactly which one?"* — as a contiguous-prefix `matched/total`
score gated by spatial, temporal, and host-relationship constraints. **No LLM, no randomness, no wall-clock**
in the scoring path; identical inputs always produce identical, explainable results.

Everything else in this repo — auth/RBAC, the connector layer, the generative scenario-authoring assist,
the alerting subsystem, the multi-OS log simulator, the web console — is **supporting platform** built
*around* that engine, with a hard invariant that none of it ever changes the engine's behavior.

---

## 🚀 Quick start

**New to this / don't code?** You only need two things, and `uv` handles both:

1. **Install `uv`** (the tool that runs everything) — follow the official guide:
   👉 https://docs.astral.sh/uv/getting-started/installation/
   (quick version: macOS/Linux `curl -LsSf https://astral.sh/uv/install.sh | sh` · Windows `powershell -c "irm https://astral.sh/uv/install.ps1 | iex"`)
2. **Install Python 3.14** — `uv` can do this for you:
   👉 https://docs.astral.sh/uv/guides/install-python/
   (quick version: `uv python install 3.14`)

Then, from the project folder:

```bash
make install   # uv sync — create venv + install deps
make test      # uv run pytest — full suite (146 passed, 2 Neo4j tests skipped)
make engine    # quick proof: prints the 2-attack sample detections
make demo      # serve dashboard on the realistic ~2k-event corpus → ~23 detections
               # at http://127.0.0.1:8000   (make demo-min = the small 2-attack feed)
```

> The dashboard shows **detections** (scenarios matched against the *loaded log feed*),
> not the whole 104-scenario library. `make demo` loads the enterprise-day corpus so you
> see a populated console; point `--logs` at your own JSONL to hunt your real data.

### 🐳 Run with Docker

Requires **Docker** with Compose v2.

```bash
cp .env.example .env     # fill in AUGUR_SECRET_KEY + AUGUR_ADMIN_PASSWORD
make up    # build image + start FastAPI app and Neo4j (detached)
make down  # stop containers (named volumes persist — users/data survive restarts)
```

- App + dashboard: **http://localhost:8000** (log in with the admin from your `.env`)
- Neo4j browser: **http://localhost:7474** (login: `neo4j` / `augur`)

This brings up the full containerized stack: the FastAPI app (Python 3.14, uv, Neo4j backend, **auth on**) and a persistent Neo4j 5.26 instance — all with named volumes. The auth **sqlite** store lives on the `fs_data` volume (users/sessions/audit survive restarts). `make demo` and `make test` remain infra-free on the NetworkX backend — no Docker required.

**Production:** the app **fails closed** without `AUGUR_SECRET_KEY`, and ships **no default admin password** (first admin = `AUGUR_ADMIN_USER`/`_PASSWORD`, created once). Put a **TLS-terminating reverse proxy** in front and set `AUGUR_COOKIE_SECURE=true` so session cookies are HTTPS-only. (You can also manage users on the box with `python -m augur.useradmin add|set-password|set-role|disable|list`.)

`make engine` proves the system end-to-end on seeded data:

```
[CRITICAL] Credential Theft via Malicious DLL Injection and LSASS Access
           SCEN-2026-001 — 5/5 steps — 100% — hosts: HR_User_PC
[CRITICAL] Ransomware Staging via Shadow Copy Deletion and Mass File Rename
           SCEN-2026-009 — 3/4 steps — 75% — hosts: File_Server_01
           missing: Ransom_Note_Drop
```

➡️ For the full story — purpose, proof of concept, how-to-use, scoring rule, scenario library, and the Phase 2 seam — read **[docs/en/README.md](docs/en/README.md)** (or **[docs/vi/README.md](docs/vi/README.md)**).

---

## 🧭 Highlights

**The core (the differentiator):**
- **Deterministic, debuggable, no-LLM engine** — longest-valid-prefix proximity scoring with spatial, temporal, and host-relationship constraints. Identical inputs → identical, explainable results.
- **106 schema-validated attack scenarios** across ATT&CK categories (incl. 2 native cross-OS scenarios), plus a **multi-OS normalizer** (Windows Sysmon, Linux auditd, macOS ESF) feeding one canonical event model.
- **Temporal knowledge graph** behind a `GraphBackend` interface — NetworkX (default, infra-free) and Neo4j (opt-in).

**The platform around it (built, each with zero engine change):**
- **Auth/RBAC** (argon2id, server-side sessions, CSRF, viewer/analyst/admin) + a **connector layer** (Source/Sink: Slack/Jira/Webhook/XSOAR/JSONL).
- **Generative scenario-authoring assist** (opt-in `[ai]` extra) — an LLM proposes *candidate* mutation scenarios behind a deterministic guardrail gauntlet + human approval; nothing auto-enters the library.
- **Alerting subsystem** — deduplicated, banded, lifecycle-tracked alerts; notify-over-Sinks; a read-only SOC inbox (badge + toast); an autonomous background monitor.
- **Multi-OS log simulator** — deterministic Windows/Linux/macOS feeds + attack injection, pluggable into the detector (a PoC stand-in for real telemetry).
- **React SOC console** (Vite + TS, en/vi i18n) served by FastAPI.
- **Eval/metrics harness** — MITRE coverage, false-positive rate, and per-scenario detectability (`python -m augur.metrics`).

See the [threat model](docs/en/THREAT_MODEL.md) for the platform's own security surfaces.

## 📊 Measured quality (and its honest limits)

Run `python -m augur.metrics` to (re)generate this report. Current numbers:

| Metric | Value | Honest caveat |
|--------|-------|---------------|
| **Scenario count** | 106 | — |
| **MITRE tactic coverage** | **11/14 (78.6%)**, 104 techniques | **Gaps: Collection (TA0009), Resource-Development (TA0042), Reconnaissance (TA0043)** are uncovered. |
| **False-positive rate** | **0.0** (0 / 3,600 benign events) | Measured against a *generated* multi-OS benign corpus — clean **by construction**. This is **not** evidence against real-world traffic; validating on a real public dataset is the outstanding credibility step. |
| **Detectability** | **50.9% (54/106)** synthesize a positive trace that fires at 1.0 | **52 scenarios are not auto-synthesizable** — their criteria use regexes/operators the trace synthesizer can't sample, so the injection PoC and the generative gauntlet's detectability gate can only auto-verify ~half the library. (They are not "undetectable" — they need hand-authored TP fixtures or a stronger regex sampler.) |

These are deliberately unflattering where the evidence is thin. The two highest-value follow-ups are
**(1)** validating false-positive/false-negative rates on real telemetry, and **(2)** raising detectability
coverage above ~51%.

## 📂 Layout

```
augur/
├── src/augur/   # engine · ingest · normalize (multi-OS) · graph · scenarios · topology
│                      # + connectors · auth · api · generative · alerting · simulator · metrics
├── scenarios/         # 106 *.yaml attack scenarios across ATT&CK category subfolders (+ cross_os/)
├── sample_data/       # per-scenario TP/partial fixtures + enterprise_day.jsonl corpus
├── frontend/          # React + Vite + TS SOC console (en/vi)
├── tests/             # pytest suite (infra-free by default)
├── docs/en · docs/vi  # bilingual documentation
├── CLAUDE.md          # AI session guidance
└── Makefile · pyproject.toml · Dockerfile · docker-compose.yml
```
