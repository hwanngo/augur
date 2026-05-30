import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from futurescope.engine.runner import run_engine
from futurescope.generative.synth import synthesize_trace
from futurescope.graph.builder import build_graph
from futurescope.graph.networkx_backend import NetworkXBackend
from futurescope.normalize.ecs import normalize_events
from futurescope.pipeline import default_topology
from futurescope.ingest.jsonl import read_jsonl
from futurescope.scenarios.schema import Scenario

# Resolve benign data relative to the repo root (src/futurescope/generative/gauntlet.py
# -> repo root is parents[3]) so the gauntlet works as library code, not just under a
# repo-root cwd. The benign corpus must contain NO attack chains (it is the FP oracle).
_ROOT = Path(__file__).resolve().parents[3]
_FP_THRESHOLD = 0.30
_BENIGN_PATHS = [_ROOT / "sample_data" / "acceptance" / "benign.jsonl"]


@dataclass
class GauntletResult:
    passed: bool
    scenario_id: str = ""
    reject_stage: str = ""          # "" | schema | dedup | fp_guard | detectability
    reason: str = ""
    plausibility: float = 0.0
    yaml: str = ""
    notes: list[str] = field(default_factory=list)


def _fingerprint(s: Scenario) -> tuple:
    steps = tuple(
        (st.matching_criteria.get("Node_Type"),
         tuple(sorted(k for k in st.matching_criteria if k != "Node_Type")),
         (st.temporal_link.link_scope.value if st.temporal_link else None))
        for st in s.attack_sequence_flow.steps)
    mitre = tuple(sorted(m.technique for m in s.scenario_metadata.mitre_mappings))
    return (steps, mitre)


def _next_gen_id(existing) -> str:
    used = {s.scenario_id for s in existing}
    i = 1
    while f"SCEN-GEN-{i:04d}" in used:
        i += 1
    return f"SCEN-GEN-{i:04d}"


def _plausibility(s: Scenario) -> tuple[float, list[str]]:
    notes, score = [], 1.0
    n = s.step_count
    if not (2 <= n <= 8):
        score -= 0.3; notes.append(f"unusual step count {n}")
    for st in s.attack_sequence_flow.steps:
        for k, v in st.matching_criteria.items():
            if isinstance(v, dict) and "regex" in v:
                if v["regex"] in (".*", ".+", "(?s).*"):
                    score -= 0.3; notes.append(f"over-broad regex on {k}")
                try:
                    re.compile(v["regex"])
                except re.error:
                    score -= 0.5; notes.append(f"bad regex on {k}")
    return max(0.0, score), notes


def run_gauntlet(candidate_yaml: str, existing: list[Scenario]) -> GauntletResult:
    # (a) schema
    try:
        data = yaml.safe_load(candidate_yaml)
        scenario = Scenario(**data)
    except Exception as exc:
        return GauntletResult(False, reject_stage="schema", reason=str(exc), yaml=candidate_yaml)

    # assign a fresh generated id (avoid collisions); keep category from any seed mapping later
    sid = _next_gen_id(existing)
    data["scenario_metadata"]["scenario_id"] = sid
    scenario = Scenario(**data)
    canonical_yaml = yaml.safe_dump(data, sort_keys=False)

    # (b) dedup
    fp = _fingerprint(scenario)
    if any(_fingerprint(e) == fp for e in existing):
        return GauntletResult(False, sid, "dedup", "structural duplicate of an existing scenario",
                              yaml=canonical_yaml)

    topo = default_topology()

    # (c) FP guard — must not fire on benign
    raws = []
    for p in _BENIGN_PATHS:
        raws.extend(read_jsonl(p))
    backend = NetworkXBackend()
    build_graph(sorted(normalize_events(raws), key=lambda e: e.timestamp), topo, backend)
    for d in run_engine(backend, [scenario], min_proximity=0.0):
        if d.proximity >= _FP_THRESHOLD:
            return GauntletResult(False, sid, "fp_guard",
                                  f"fires on benign at {d.proximity}", yaml=canonical_yaml)

    notes: list[str] = []
    # (d) detectability — synthesize a positive trace; must fully fire. Un-synthesizable -> soft flag.
    trace = synthesize_trace(scenario, topo)
    if trace is not None:
        b2 = NetworkXBackend()
        build_graph(sorted(normalize_events(trace), key=lambda e: e.timestamp), topo, b2)
        dets = {d.scenario_id: d for d in run_engine(b2, [scenario], min_proximity=0.0)}
        det = dets.get(scenario.scenario_id)
        if det is None or det.proximity < 1.0:
            return GauntletResult(False, sid, "detectability",
                                  "synthesized trace did not fully match", yaml=canonical_yaml)
    else:
        notes.append("not auto-synthesizable; reviewer should confirm detectability")

    # (e) plausibility (soft)
    score, pnotes = _plausibility(scenario)
    return GauntletResult(True, sid, plausibility=score, yaml=canonical_yaml, notes=notes + pnotes)
