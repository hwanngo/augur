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
