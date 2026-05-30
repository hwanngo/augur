# 0004 — Pluggable connector layer (inbound Sources, outbound Sinks)

- **Status:** Accepted
- **Date:** 2026-05-30
- **Relates to:** [ADR-0002](0002-modular-monolith-then-extract.md)

## Context

FutureScope's value depends on **interacting with other systems**, and the mission brief
states this directly: pull logs from **SIEM / EDR / Firewall** (inbound) and push
ready-to-run hunting queries to the **SOC / SOAR / analysts** (outbound — "the analyst
just clicks Run").

External integration is therefore a **product requirement**, not a scaling concern. Unlike
service extraction ([ADR-0002](0002-modular-monolith-then-extract.md)), which is deferred
until triggers fire, the integration *seam* should exist now — it is cheap (two interfaces)
and it shapes how every connector is added later. Today the only input is a JSONL file
reader (`ingest/jsonl.py`) and the only output is the REST API + dashboard.

## Decision

Adopt a **pluggable connector layer** as a first-class concept, introduced **inside the
current monolith** (no service split required):

- An inbound **`Source`** interface — *pull/receive raw events* from an external system.
  The existing JSONL reader becomes the first `Source` implementation.
- An outbound **`Sink`** interface — *push a detection / finding / hunting query* to an
  external system.

Connectors are discovered/configured like the `GraphBackend` (selected by config/env), so
new vendors are added without touching the engine.

**Example connectors to target** (cited as the roadmap; **not** implemented by this ADR):

- Inbound `Source`: **Splunk**, **Microsoft Sentinel**, **Elastic**.
- Outbound `Sink`: **Slack** (ChatOps), **Jira** (ticketing), **Cortex XSOAR** (SOAR).

### Illustrative interface sketch (not built now)

```python
class Source(Protocol):
    def pull(self) -> Iterable[dict]: ...        # raw events → normalize → graph

class Sink(Protocol):
    def push(self, detection: Detection) -> None: ...   # e.g. open a ticket, post to Slack,
                                                        # hand the KQL/Sigma query to SOAR
```

Only the **decision and the interface shape** are recorded here. The first concrete
`Source` (JSONL) already exists; the first concrete `Sink` and any vendor SDKs are separate
implementation work.

## Consequences

- **Positive:** the brief's inbound/outbound integration requirement has a home in the
  design from day one; adding a vendor is a connector, not a core change.
- **Positive:** uniform with the existing `GraphBackend` substitution pattern — familiar,
  testable, and mockable (a fake `Source`/`Sink` in unit tests).
- **Negative:** a thin abstraction to maintain before its second implementation exists
  (accepted: the requirement is certain and the cost is two interfaces).
- **Deferred on purpose (YAGNI):** specific vendor SDKs, auth/secret handling, delivery
  guarantees, and retry/back-off policy are per-connector implementation concerns, decided
  when each connector is built.
