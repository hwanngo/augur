# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Augur is pre-1.0: minor versions may include breaking changes to the API and configuration surface.

## [Unreleased]

### Added
- Frequency-stacking / least-frequency-of-occurrence rarity engine and `/stack` console page (`GET /api/rarity`).
- Production-readiness documentation: `docs/en/CONFIGURATION.md` (+ `docs/vi/` mirror) enumerating every
  environment variable, expanded `.env.example`, `SECURITY.md`, and the Vietnamese `THREAT_MODEL.md` mirror.
- Observability: Prometheus `GET /metrics` (request counts + latency), structured JSON logging
  (`AUGUR_LOG_FORMAT=json`, `AUGUR_LOG_LEVEL`), per-request access log, and `GET /api/ready` readiness probe.
- Operations: `augur.maintenance backup --out` (WAL-safe sqlite online backup) and schema version stamping
  (`PRAGMA user_version`) with a downgrade guard that refuses a DB written by a newer schema.

### Security
- Fixed an unauthenticated path-traversal in the SPA fallback; SSRF guard on sink URLs; per-IP login
  throttle + DB-backed (cross-worker, restart-persistent) rate limiting; strict security headers
  (CSP/HSTS/nosniff/frame-ancestors); pre-auth password-length cap.

### Changed
- The static log feed is read+normalized once (cached) instead of per request, removing a full-corpus
  recompute on windowed / IOC / rarity / timeline endpoints.

## [0.1.0]

Initial public platform release: a deterministic, AI-free proactive threat-hunting and risk-validation
engine, with a platform built *around* it that never changes the engine's behavior.

### Added
- **Engine** — JSONL ingestion → multi-OS normalization (Windows Sysmon, Linux auditd, macOS ESF) →
  temporal knowledge graph (NetworkX default, opt-in Neo4j backend) → deterministic longest-valid-prefix
  scenario matching → proximity-scored, ranked detections. Deterministic by construction (no wall-clock /
  randomness in the scoring path).
- **Scenario library** — 40 OS-prefixed scenarios across all 14 ATT&CK tactics, with a strict pydantic
  schema and a fully regenerable `sample_data/` tree.
- **API + console** — FastAPI app serving data and SOC-analyst routes (detections, host risk, coverage
  gaps, MITRE Navigator export, drill, momentum, handover, attack paths, campaign, timeline, IOC match /
  extract, pivot graph, rarity, playbook, Sigma export, scenarios, topology, metrics) and the React console.
- **Auth** — session-cookie auth with argon2id hashing, RBAC (viewer < analyst < admin), CSRF protection,
  rate-limit/lockout, fail-closed secret key, and env/CLI admin bootstrap.
- **Alerting** — stateful alerts with dedup, severity bands, lifecycle, notify-via-Sinks, a triage workflow,
  inbox UI, and an env-gated background monitor.
- **Hunts** — Hunt Hypothesis Workbench: saved hypotheses with live-recomputed evidence and as-of-verdict snapshots.
- **Generative (opt-in `[ai]` extra)** — LLM candidate scenarios behind a deterministic gauntlet
  (schema → dedup → FP-guard → detectability) plus human approval; never imported by the default path.
- **Simulator** — deterministic multi-OS log generator with profiles, emitters, baseline, injection, and realism.
- **Metrics & exports** — MITRE coverage / FP-rate / detectability reporting and Sigma rule export.
- **Connectors** — Source/Sink protocols with a `run_hunt` CLI (Jsonl/Directory/Stdin/Http sources;
  Stdout/JsonlFile/Webhook/Slack/Jira/CortexXsoar sinks).
- **Docs** — bilingual (English + Vietnamese) README, EXPLAINER, ARCHITECTURE, ENGINE, DATA_MODEL, API,
  SCENARIO_FORMAT, CONTRIBUTING, and THREAT_MODEL.

[Unreleased]: https://github.com/your-org/augur/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/your-org/augur/releases/tag/v0.1.0
