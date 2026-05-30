from futurescope.generate import main
from futurescope.scenarios.loader import load_scenarios


def test_cli_generates_and_reports(monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("FUTURESCOPE_AI_GENERATOR", "fake")
    monkeypatch.setenv("FUTURESCOPE_DB", str(tmp_path / "c.db"))
    main(["--seed", "SCEN-2026-001", "--n", "3"])
    out = capsys.readouterr().out
    assert "candidate" in out.lower()
    assert "SCEN-GEN-" in out
