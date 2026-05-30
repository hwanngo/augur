from futurescope.generative.eval import evaluate
from futurescope.generative.fake import FakeScenarioGenerator
from futurescope.scenarios.loader import load_scenarios

EXISTING = load_scenarios("scenarios")
_REQUIRED_KEYS = {"schema_valid_rate", "fp_on_benign_rate", "detectability_rate",
                  "dedup_rate", "mitre_coverage", "yield"}


def test_eval_with_invalid_generator():
    """With include_invalid=True, schema_valid_rate < 1.0; fp_on_benign_rate == 0.0."""
    gen = FakeScenarioGenerator(include_invalid=True)
    seeds = ["SCEN-2026-001", "SCEN-2026-120"]
    report = evaluate(gen, seeds, EXISTING)
    assert set(report.keys()) >= _REQUIRED_KEYS
    assert report["schema_valid_rate"] < 1.0
    assert report["fp_on_benign_rate"] == 0.0


def test_eval_all_keys_present():
    """Clean generator: all metric keys present, fp_on_benign_rate == 0."""
    gen = FakeScenarioGenerator()
    report = evaluate(gen, ["SCEN-2026-001"], EXISTING)
    assert set(report.keys()) >= _REQUIRED_KEYS
    assert report["fp_on_benign_rate"] == 0.0
