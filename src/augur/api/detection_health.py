"""Detection Health — per-scenario liveness over the loaded corpus (additive, read-only, deterministic).

HONESTY CONTRACT: Health is computed over THIS loaded corpus only. SILENT/NEVER means the scenario did
not fire in this data — NOT that the detection is broken in production. 'Last fired' is a corpus
timestamp, not wall-clock. Fire-count is the number of growing-window snapshots in which the scenario
reached any proximity (a coarse liveness signal, NOT an alert volume).

Pure module. Imports ONLY the already-blessed read-only `windowed_detections` wrapper (which itself runs
the engine) and the cached `load_normalized` feed loader. It NEVER imports run_engine / scoring / matcher /
any normalizer, never calls now()/utcnow(), and uses no randomness. A static AST test enforces this.
"""
from datetime import datetime, timezone

from augur.api.detections import windowed_detections
from augur.api.feed import load_normalized

HEALTH_STATES = ("FIRING", "PARTIAL", "SILENT", "NEVER")
SWEEP_BUCKETS = 6          # number of growing-window snapshots across the corpus span

HONESTY_NOTE = (
    "Health is computed over THIS loaded corpus only. SILENT/NEVER means the scenario did not fire "
    "in this data — NOT that the detection is broken in production. 'Last fired' is a corpus timestamp, "
    "not wall-clock. Fire-count is the number of growing-window snapshots in which the scenario reached "
    "any proximity, a coarse liveness signal, NOT an alert volume. No scoring change, no ML, no now()."
)

# sort priority so problems float to the top
_STATE_ORDER = {"NEVER": 0, "SILENT": 1, "PARTIAL": 2, "FIRING": 3}


def _aware(ts: datetime) -> datetime:
    """Force tz-aware (assume-UTC for naive source timestamps) so min/max never raise."""
    return ts if ts.tzinfo is not None else ts.replace(tzinfo=timezone.utc)


def _scenario_row(s) -> dict:
    return {
        "scenario_id": s.scenario_id,
        "name": s.name,
        "severity": s.severity.value,
        "os_family": s.os_family,
        "tactics": [m.tactic for m in s.scenario_metadata.mitre_mappings],
    }


def compute_detection_health(log_paths, topology, scenarios) -> dict:
    rows: list[dict] = []
    stamps = [_aware(e.timestamp) for e in load_normalized(log_paths)]

    if not stamps:
        # Empty feed: every scenario NEVER, null span, no engine run.
        for s in sorted(scenarios, key=lambda x: x.scenario_id):
            base = _scenario_row(s)
            base.update(state="NEVER", max_proximity=0.0, fire_count=0,
                        last_fired=None, affected_host_count=0)
            rows.append(base)
        by_state = {st: sum(1 for r in rows if r["state"] == st) for st in HEALTH_STATES}
        return {
            "summary": {
                "scenarios_total": len(rows),
                "by_state": by_state,
                "corpus_span": {"from": None, "to": None},
                "sweep_buckets": SWEEP_BUCKETS,
                "honesty_note": HONESTY_NOTE,
            },
            "scenarios": rows,
        }

    raise NotImplementedError  # filled in Task 2
