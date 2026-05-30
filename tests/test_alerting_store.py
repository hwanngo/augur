import json
from futurescope.auth.store import connect
from futurescope.alerting.store import AlertStore, Alert, AlertEvent


def _alert(**kw):
    base = dict(dedup_key="SCEN-1|hostA", scenario_id="SCEN-1", scenario_name="Cred Theft",
                severity="CRITICAL", affected_hosts=["hostA"], proximity=0.6, band="WATCH",
                state="open", first_seen="2026-01-01T00:00:00+00:00", last_seen="2026-01-01T00:00:00+00:00",
                count=1, absent_cycles=0, notified_band="WATCH", detection_json="{}",
                created_at="2026-01-01T00:00:00+00:00", updated_at="2026-01-01T00:00:00+00:00")
    base.update(kw)
    return Alert(**base)


def test_create_get_by_key_and_id(tmp_path):
    s = AlertStore(connect(str(tmp_path / "a.db")))
    aid = s.create(_alert())
    assert s.get(aid).dedup_key == "SCEN-1|hostA"
    assert s.get_by_dedup_key("SCEN-1|hostA").id == aid
    assert s.get_by_dedup_key("nope") is None


def test_list_and_summary(tmp_path):
    s = AlertStore(connect(str(tmp_path / "a.db")))
    s.create(_alert(dedup_key="SCEN-1|hostA"))
    s.create(_alert(dedup_key="SCEN-2|hostB", scenario_id="SCEN-2", state="acknowledged"))
    assert {a.dedup_key for a in s.list()} == {"SCEN-1|hostA", "SCEN-2|hostB"}
    assert [a.dedup_key for a in s.list(state="open")] == ["SCEN-1|hostA"]
    summ = s.summary()
    assert summ["open_count"] == 1 and summ["acknowledged_count"] == 1
    assert summ["max_alert_id"] >= 1


def test_update_and_set_state_and_events(tmp_path):
    s = AlertStore(connect(str(tmp_path / "a.db")))
    aid = s.create(_alert())
    a = s.get(aid)
    a.proximity = 0.85; a.band = "HIGH"; a.count = 2; a.notified_band = "HIGH"
    s.update(a)
    assert s.get(aid).band == "HIGH" and s.get(aid).count == 2
    s.set_state(aid, "acknowledged", actor="alice")
    assert s.get(aid).state == "acknowledged"
    s.add_event(AlertEvent(alert_id=aid, ts="2026-01-01T00:00:01+00:00", actor="system",
                           event="created", detail="WATCH"))
    evs = s.list_events(aid)
    assert any(e.event == "created" for e in evs) and any(e.event == "ack" for e in evs)


def test_summary_max_alert_id_is_monotonic_rowid(tmp_path):
    """max_alert_id must be a true monotonic rowid (not COUNT), so it never decreases on delete."""
    s = AlertStore(connect(str(tmp_path / "a.db")))
    s.create(_alert(dedup_key="SCEN-1|hostA"))
    s.create(_alert(dedup_key="SCEN-2|hostB", scenario_id="SCEN-2"))
    assert s.summary()["max_alert_id"] == 2
    s.create(_alert(dedup_key="SCEN-3|hostC", scenario_id="SCEN-3"))
    assert s.summary()["max_alert_id"] == 3   # strictly increases


def test_affected_hosts_round_trips_as_json(tmp_path):
    s = AlertStore(connect(str(tmp_path / "a.db")))
    aid = s.create(_alert(affected_hosts=["h1", "h2"], detection_json=json.dumps({"matched_steps": []})))
    got = s.get(aid)
    assert got.affected_hosts == ["h1", "h2"]
    assert json.loads(got.detection_json) == {"matched_steps": []}
