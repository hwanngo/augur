from futurescope.connectors.base import Source, Sink, SinkBase
from futurescope.engine.scoring import Detection


def _det(sid="SCEN-X", prox=1.0):
    return Detection(scenario_id=sid, name="n", severity="HIGH", proximity=prox,
                     matched_steps=[{"step_id": 1}], missing_steps=[], affected_hosts=["H"],
                     affected_zones=["Z"], hunting_queries=[])


def test_sinkbase_emit_all_loops_emit():
    seen = []
    class Rec(SinkBase):
        def emit(self, d): seen.append(d.scenario_id)
    Rec().emit_all([_det("A"), _det("B")])
    assert seen == ["A", "B"]


def test_sinkbase_is_context_manager():
    closed = []
    class Rec(SinkBase):
        def emit(self, d): pass
        def close(self): closed.append(True)
    with Rec() as r:
        assert r is not None
    assert closed == [True]


def test_protocols_are_runtime_checkable():
    class S:
        def read(self): return []
    class K(SinkBase):
        def emit(self, d): pass
    assert isinstance(S(), Source)
    assert isinstance(K(), Sink)


import io, json, pytest
from futurescope.connectors.sources import JsonlSource, DirectorySource, StdinSource
from futurescope.ingest.jsonl import IngestError


def test_jsonl_source_reads_same_as_read_jsonl(tmp_path):
    p = tmp_path / "a.jsonl"
    p.write_text('{"event_id":1,"host":"A"}\n{"event_id":7,"host":"B"}\n')
    assert [e["host"] for e in JsonlSource(str(p)).read()] == ["A", "B"]


def test_jsonl_source_propagates_ingest_error(tmp_path):
    p = tmp_path / "bad.jsonl"
    p.write_text("NOTJSON\n")
    with pytest.raises(IngestError):
        list(JsonlSource(str(p)).read())


def test_directory_source_concatenates_sorted(tmp_path):
    (tmp_path / "b.jsonl").write_text('{"event_id":1,"host":"B"}\n')
    (tmp_path / "a.jsonl").write_text('{"event_id":1,"host":"A"}\n')
    assert [e["host"] for e in DirectorySource(str(tmp_path)).read()] == ["A", "B"]


def test_stdin_source_parses_lines(monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO('{"event_id":1,"host":"A"}\n\n{"event_id":7,"host":"B"}\n'))
    assert [e["host"] for e in StdinSource().read()] == ["A", "B"]
