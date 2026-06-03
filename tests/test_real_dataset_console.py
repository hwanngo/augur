"""Real-OTRF-dataset-in-the-console increment: tagging, byte-identical create_app defaults,
tagged-fixture fire smoke, and the IOC real_data honesty flag."""
import importlib
import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient


# ── Task 1: --tag mode in the fetcher ───────────────────────────────────────
def _load_fetcher():
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
    import fetch_real_datasets
    return importlib.reload(fetch_real_datasets)


def test_tag_jsonl_injects_source_type(tmp_path):
    fetcher = _load_fetcher()
    src = tmp_path / "input.jsonl"
    src.write_text(
        '{"EventID":10,"Hostname":"H1"}\n'
        '{"EventID":1,"Hostname":"H1","source_type":null}\n'
    )
    out = tmp_path / "tagged.jsonl"
    n = fetcher.tag_jsonl(src, out)
    assert n == 2
    rows = [json.loads(l) for l in out.read_text().splitlines() if l.strip()]
    assert all(r["source_type"] == "windows_sysmon_real" for r in rows)
    # other fields preserved
    assert rows[0]["EventID"] == 10 and rows[0]["Hostname"] == "H1"
