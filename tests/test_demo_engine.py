from futurescope.demo import run_headless


def test_run_headless_prints_and_returns_detections(capsys):
    dets = run_headless(["sample_data/acceptance/demo.jsonl"], min_proximity=0.30)
    ids = [d.scenario_id for d in dets]
    assert "SCEN-2026-001" in ids
    out = capsys.readouterr().out
    assert "SCEN-2026-001" in out
    assert "100%" in out
