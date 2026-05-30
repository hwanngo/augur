# 0003 — Communication & data patterns for the distributed target

- **Status:** Accepted
- **Date:** 2026-05-30
- **Relates to:** [ADR-0002](0002-modular-monolith-then-extract.md)

## Context

[ADR-0002](0002-modular-monolith-then-extract.md) says services will be extracted on
triggers. When that happens, the services need agreed communication and data-ownership
patterns. Deciding the *shape* now (not the products) keeps extraction PRs small and
consistent, and lets the current monolith expose contract-shaped seams in advance.

The data flow has two distinct shapes:

- a **high-volume, one-way pipeline** (ingest → normalize → graph build), and
- **synchronous request/response** (API → engine → graph queries; dashboard → API).

## Decision

Record the following as the **target distributed design**, to be applied at extraction
time (not built now):

1. **Async pipeline = message bus.** Ingest → normalize → graph build communicate over a
   **log/stream bus** (Kafka / NATS / Redpanda — product chosen at extraction time) using a
   **[CloudEvents](https://cloudevents.io/) envelope** around the normalized (ECS-style)
   event. Rationale: decoupling, backpressure, replay, and fan-out to other subscribers.

2. **Internal request/response = gRPC.** The API/BFF ↔ detection engine ↔ graph-query
   calls use **gRPC** (typed contracts, low latency, streaming).

3. **Public/dashboard surface = REST.** The existing FastAPI JSON contract
   (`/api/detections`, `/api/scenarios`, `/api/topology`) and the static dashboard stay
   **REST** — no breaking change to the current external interface.

4. **Shared graph state = Neo4j.** Once the graph builder and engine are separate
   processes, **Neo4j** is the shared source of truth for the temporal knowledge graph.
   We do **not** adopt database-per-service or event-sourcing/CQRS — the engine is a
   batch reader over a single graph; shared graph state is the correct model here.

### Illustrative contract shape (not built now)

```
# CloudEvents envelope over the bus (one normalized event)
{ "specversion": "1.0", "type": "futurescope.event.normalized",
  "source": "collector/sysmon", "id": "...", "time": "2026-05-28T09:14:22Z",
  "data": { /* ECS-style NormalizedEvent */ } }

# gRPC (engine)
service DetectionEngine { rpc Run(RunRequest) returns (stream Detection); }
```

## Consequences

- **Positive:** each pattern matches its traffic shape (bus for high-volume one-way; gRPC
  for typed internal calls; REST for the stable external surface), avoiding one-size-fits-all.
- **Positive:** the external REST contract and Neo4j-as-shared-state mean extraction does
  not break existing consumers or require a data re-platforming.
- **Negative:** introduces a bus and gRPC toolchain *when extraction happens* — real
  operational surface, deferred until a trigger justifies it.
- **Deferred on purpose (YAGNI):** the specific broker, service mesh, auth/mTLS,
  observability stack, and per-service schemas are decided in the extraction PR that
  triggers, not here.
