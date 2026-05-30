# 0002 — Modular monolith now, extract services on explicit triggers

- **Status:** Accepted
- **Date:** 2026-05-30

## Context

FutureScope is an integration product: the brief requires pulling logs from SIEM / EDR /
Firewall (inbound) and pushing hunting queries to the SOC / SOAR (outbound). That raises
the question of a microservices architecture where components interact with each other and
with external systems.

The current codebase is a **modular monolith**: a linear pipeline whose stages already sit
behind clean interfaces —

```
ingest → normalize → graph (behind GraphBackend ABC) → engine → api/dashboard
```

Each module is already a natural service boundary, so ~90% of the decoupling benefit is
present *without* the operational cost of a distributed system (service mesh, distributed
tracing, eventual consistency, multiplied deploy surface). Splitting now would be
speculative microservice sprawl.

## Decision

**Stay a modular monolith now, but treat it as service-ready.** Go microservices only when
an explicit **extraction trigger** fires — extract one module at a time, not on principle.

**Extraction triggers** (extract a module into its own service when ANY holds):

1. **Throughput** — ingestion exceeds what one process can sustain.
2. **Independent scaling** — a stage needs to scale horizontally on its own.
3. **Team boundaries** — separate ownership forms around a module.
4. **Polyglot need** — a Go/Rust rewrite of a hot path is justified (see [ADR-0001](0001-use-python.md)).
5. **Isolation** — Phase-2 generative LLM needs its own process / security / failure domain.

**Candidate service boundaries** (mapped to today's modules):

| Service | Today's module(s) | First trigger likely to fire |
|---------|-------------------|------------------------------|
| Collector / Ingestion | `ingest/`, `normalize/` | throughput (1) |
| Graph builder | `graph/builder.py` + backend | scaling (2) |
| Detection engine | `engine/`, `pipeline.py` | scaling (2) |
| API gateway / BFF | `api/app.py` | team (3) |
| Dashboard | `web/` | release cadence (3) |
| Phase-2 Generative | (new — the documented seam) | isolation (5) |

**Extraction order:** (1st) **Collector/Ingestion** → (2nd) **Phase-2 Generative** →
(3rd) **Detection engine** → others as their triggers fire.

```
   SIEM/EDR/Firewall ─► [Collector/Ingest] ─(bus)─► [Graph builder] ─► Neo4j
                                                            │
                                                            ▼
   Dashboard ◄─► [API/BFF] ◄─(gRPC)─ [Detection engine] ◄───┘
                     │
                     ▼  (outbound)            ┌───────────────────────────┐
        SOAR / Ticketing / ChatOps           │ Phase-2 Generative (later) │
                                             └───────────────────────────┘
```

Communication and external-integration specifics are in
[ADR-0003](0003-communication-and-data-patterns.md) and
[ADR-0004](0004-connector-layer.md).

## Consequences

- **Positive:** full decoupling benefit now at none of the distributed-systems cost; the
  path to microservices stays open and cheap because the seams already exist.
- **Positive:** triggers make extraction a data-driven decision, preventing premature
  splitting and the "distributed monolith" anti-pattern.
- **Negative:** the team must keep the seams clean (stable interfaces, no cross-stage
  reach-through) so extraction stays cheap; this is a standing discipline.
- **Neutral:** until a trigger fires, deployment stays a single artifact — simplest to run,
  test, and demo (`make demo`, `make up`).
