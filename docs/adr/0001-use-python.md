# 0001 — Use Python as the primary implementation language

- **Status:** Accepted
- **Date:** 2026-05-30

## Context

FutureScope's engine, ingestion, normalization, graph build, and API are written in
Python. The question was raised whether a "more modern" or better-fitting language
(Go, Rust, TypeScript) should be used instead.

The factors that actually drive the choice for *this* domain:

- **Detection-engineering ecosystem.** Sigma, pySigma, MITRE ATT&CK tooling, ECS
  libraries, and KQL/Sigma compilation are Python-native. The product *emits* Sigma/KQL
  hunting queries and validates scenarios — squarely in Python's wheelhouse.
- **Phase 2 is LLM-driven.** The mission brief's Phase 2 is a generative model that reads
  the scenario library + topology to synthesize *mutation* scenarios. LLM orchestration,
  evaluation, and prompt tooling are Python-first.
- **The brief prescribes Python.** The original mission brief explicitly says to write the
  Phase-1 Pattern Matching Engine in Python.
- **Validation ergonomics.** Pydantic gives strict, declarative scenario schemas
  (`extra=forbid`, validated regexes, ordered steps) with little code.

The honest trade-off: **raw throughput at full SIEM ingest scale**. CPython's
single-thread / GIL limits the hot matching path versus Go or Rust.

## Decision

**Use Python** as the primary language for ingest, normalize, graph, engine, and API.

Where future performance demands it, do **not** rewrite the system. Keep stage boundaries
clean (already true — see [ADR-0002](0002-modular-monolith-then-extract.md)) so the hot
path can be offloaded later by either:

1. pushing graph matching down into **Cypher executed inside Neo4j**, or
2. extracting the high-volume **ingestion/normalization** stage into a **Go or Rust**
   service behind the existing event contract.

## Consequences

- **Positive:** maximal leverage of the security + AI ecosystems that this product
  depends on; fast iteration; the Phase-2 LLM path stays first-class.
- **Negative:** the CPU-bound matcher and high-volume ingest are slower than they would be
  in Go/Rust; at large scale this becomes a real (but bounded and mitigable) constraint.
- **Mitigation is pre-designed:** the `GraphBackend` interface and per-stage modules mean
  the throughput risk is confined to one or two extractable hot paths, not the whole system.
- **Revisit trigger:** benchmarks show Python ingestion/matching is the bottleneck at the
  target event rate → extract that stage per ADR-0002 (polyglot at the edge), don't migrate
  the whole codebase.
