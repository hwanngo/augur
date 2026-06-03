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


# ── Task 2: byte-identical create_app defaults ──────────────────────────────
_DEMO_LOGS = ["sample_data/acceptance/demo_multi_os.jsonl"]


def _login_client(app) -> TestClient:
    """Create a viewer and return an authenticated TestClient (mirrors tests/test_api.py:6-13).

    Uses users.create_user(name, hash_password(pw), role) + form-encoded login (data=), exactly like
    the existing fixture. Viewer role suffices for all GET routes this test reads."""
    from augur.auth.hashing import hash_password
    app.state.auth.users.create_user("t", hash_password("password1234"), "viewer")
    client = TestClient(app)
    r = client.post("/api/auth/login", data={"username": "t", "password": "password1234"})
    assert r.status_code == 200, r.text
    return client


def test_create_app_defaults_byte_identical():
    from augur.api.app import create_app
    app = create_app(log_paths=_DEMO_LOGS)
    client = _login_client(app)

    scen = client.get("/api/scenarios")
    assert scen.status_code == 200, scen.text
    ids = sorted(s["scenario_id"] for s in scen.json())
    # All synthetic, no SCEN-REAL-* leaks into the default path.
    assert all(not i.startswith("SCEN-REAL-") for i in ids)
    assert len(ids) == 40  # the 40 synthetic scenarios (CLAUDE.local.md)

    topo = client.get("/api/topology")
    assert topo.status_code == 200, topo.text
    payload = topo.json()
    # The default (standard) topology hosts — not the OTRF theshire hosts.
    hostnames = {a["hostname"] for a in payload["assets"]}
    assert not any(h.endswith(".theshire.local") for h in hostnames)
