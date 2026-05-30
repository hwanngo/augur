# Architecture Decision Records

This directory records the significant architecture decisions for FutureScope using
[Michael Nygard's ADR format](https://cognitect.com/blog/2011/11/15/documenting-architecture-decisions.html)
(Title / Status / Context / Decision / Consequences).

Each record captures **one** decision so it can be superseded independently. To change a
decision, add a new ADR that supersedes the old one (don't edit the old one's substance).

## Index

| # | Title | Status |
|---|-------|--------|
| [0000](0000-record-architecture-decisions.md) | Record architecture decisions using ADRs | Accepted |
| [0001](0001-use-python.md) | Use Python as the primary implementation language | Accepted |
| [0002](0002-modular-monolith-then-extract.md) | Modular monolith now, extract services on explicit triggers | Accepted |
| [0003](0003-communication-and-data-patterns.md) | Communication & data patterns for the distributed target | Accepted |
| [0004](0004-connector-layer.md) | Pluggable connector layer (inbound Sources, outbound Sinks) | Accepted |

## Status values

`Proposed` → `Accepted` → `Deprecated` / `Superseded by ADR-NNNN`.
