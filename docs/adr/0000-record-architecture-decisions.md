# 0000 — Record architecture decisions using ADRs

- **Status:** Accepted
- **Date:** 2026-05-30

## Context

FutureScope has accumulated several load-bearing architecture choices (language,
deterministic engine, dual graph backend, the documented Phase-2 seam) and is now
facing forward-looking ones (language fit, microservices, external integration). These
decisions and their *reasons* need to live somewhere durable, close to the code, and
reviewable in pull requests — not in chat logs or a single sprawling design doc.

The repository already separates **durable** documentation (committed: `README`,
`docs/en/ARCHITECTURE.md`, etc.) from **transient/internal** artifacts (gitignored:
`spec.md`, `plan.md`, `COVERAGE.md`). Architecture decisions are durable.

## Decision

Record significant architecture decisions as **Architecture Decision Records (ADRs)** in
`docs/adr/`, one decision per file, using Michael Nygard's format
(Title / Status / Context / Decision / Consequences).

- Filenames: `NNNN-kebab-title.md`, monotonically numbered.
- ADRs are **committed to git** (they are durable records, not local-only artifacts).
- A decision is changed by adding a **new** ADR that supersedes the old one; the old
  record stays for history with its status updated to `Superseded by ADR-NNNN`.
- `docs/adr/README.md` holds the index.

## Consequences

- **Positive:** decisions and their rationale are versioned, diffable, and reviewable in
  PRs; new contributors (and AI sessions via `CLAUDE.md`) can read *why*, not just *what*.
- **Positive:** one-decision-per-file keeps records small and independently supersedable.
- **Negative:** a small discipline cost — non-trivial decisions must be written down.
- **Neutral:** ADRs are English-only (the standard for technical decision records); the
  bilingual policy continues to cover user-facing docs only.
