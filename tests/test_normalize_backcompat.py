from futurescope.ingest.jsonl import read_jsonl
from futurescope.normalize.registry import normalize_events as new_norm
from futurescope.normalize.windows_sysmon import normalize as win

import glob


def test_every_acceptance_fixture_normalizes_via_windows_path():
    for path in sorted(glob.glob("sample_data/acceptance/*.jsonl")):
        raws = list(read_jsonl(path))
        events = new_norm(raws)
        # all acceptance fixtures are Windows-Sysmon with no source_type -> windows path
        assert len(events) == len(raws)
        for raw, ev in zip(raws, events):
            assert ev.kind == win(raw).kind and ev.process_name == win(raw).process_name


def test_ecs_shim_still_exports_public_api():
    from futurescope.normalize.ecs import NormalizedEvent, normalize_event, normalize_events  # noqa: F401
    e = normalize_event({"timestamp": "2026-05-01T10:00:00+00:00", "event_id": 1, "host": "h"})
    assert isinstance(e, NormalizedEvent) and e.kind == "process_create"
