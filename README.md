# 🛰️ FutureScope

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

AI session guidance for this repo lives in [CLAUDE.md](CLAUDE.md).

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
cp .env.example .env     # fill in FUTURESCOPE_SECRET_KEY + FUTURESCOPE_ADMIN_PASSWORD
make up    # build image + start FastAPI app and Neo4j (detached)
make down  # stop containers (named volumes persist — users/data survive restarts)
```

- App + dashboard: **http://localhost:8000** (log in with the admin from your `.env`)
- Neo4j browser: **http://localhost:7474** (login: `neo4j` / `futurescope`)

This brings up the full containerized stack: the FastAPI app (Python 3.14, uv, Neo4j backend, **auth on**) and a persistent Neo4j 5.26 instance — all with named volumes. The auth **sqlite** store lives on the `fs_data` volume (users/sessions/audit survive restarts). `make demo` and `make test` remain infra-free on the NetworkX backend — no Docker required.

**Production:** the app **fails closed** without `FUTURESCOPE_SECRET_KEY`, and ships **no default admin password** (first admin = `FUTURESCOPE_ADMIN_USER`/`_PASSWORD`, created once). Put a **TLS-terminating reverse proxy** in front and set `FUTURESCOPE_COOKIE_SECURE=true` so session cookies are HTTPS-only. (You can also manage users on the box with `python -m futurescope.useradmin add|set-password|set-role|disable|list`.)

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

- **Deterministic, debuggable, no LLM** in Phase 1 — a fully controllable baseline.
- **Standard topology** + **104 schema-validated attack scenarios** across 10 ATT&CK categories spanning the kill chain.
- **Temporal knowledge graph** behind a `GraphBackend` interface — NetworkX (default, infra-free) and Neo4j (opt-in).
- **Longest-valid-prefix proximity scoring** with spatial, temporal, and host-relationship constraints.
- **FastAPI + vanilla-JS dashboard** with copyable KQL/Sigma queries.
- **Phase 2 seam documented** (not built): an LLM emits schema-valid mutation scenarios upstream of the loader, with zero engine changes.

## 📂 Layout

```
futurescope/
├── src/futurescope/   # engine, ingest, normalize, graph, api, web, demo
├── scenarios/         # 100+ *.yaml attack scenarios across 10 ATT&CK category subfolders
├── sample_data/       # per-scenario TP/partial fixtures + enterprise_day.jsonl corpus
├── tests/             # pytest suite
├── docs/en · docs/vi  # bilingual documentation
├── CLAUDE.md          # AI session guidance
└── Makefile · pyproject.toml · Dockerfile · docker-compose.yml
```
