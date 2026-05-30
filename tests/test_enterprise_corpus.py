"""The big 'enterprise day' corpus must surface every planted attack at 100%,
ranked above the partial/benign noise. Guards against regressions in realistic,
high-volume conditions (sample_data/corpus/enterprise_day.jsonl ~ 2k events)."""
from futurescope.pipeline import build_backend, default_topology, default_scenarios
from futurescope.engine.runner import run_engine

CORPUS = "sample_data/corpus/enterprise_day.jsonl"
PLANTED = {
    "SCEN-2026-001", "SCEN-2026-100", "SCEN-2026-120", "SCEN-2026-200", "SCEN-2026-140",
    "SCEN-2026-160", "SCEN-2026-184", "SCEN-2026-221", "SCEN-2026-240", "SCEN-2026-262",
    "SCEN-2026-280",
}


def test_corpus_surfaces_every_planted_attack_at_full_confidence():
    backend = build_backend([CORPUS], default_topology())
    ranked = run_engine(backend, default_scenarios(), min_proximity=0.30)
    dets = {d.scenario_id: d for d in ranked}
    for sid in PLANTED:
        assert sid in dets, f"{sid} not detected in enterprise corpus"
        assert dets[sid].proximity == 1.0, f"{sid} at {dets[sid].proximity}, expected 1.0"
    # the ranking puts a full-confidence detection first
    assert ranked[0].proximity == 1.0
