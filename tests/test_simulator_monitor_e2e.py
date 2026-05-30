from datetime import datetime, timezone
from futurescope.simulator.config import SimConfig, Injection
from futurescope.simulator.run import generate_feed
from futurescope.simulator.stream import stream_feed
from futurescope.simulator.profiles import default_profiles
from futurescope.pipeline import default_scenarios, default_topology
from futurescope.connectors import DirectorySource
from futurescope.alerting.scan import run_scan
from futurescope.alerting.store import AlertStore
from futurescope.alerting.config import AlertConfig
from futurescope.auth.store import connect

BASE = datetime(2026, 1, 1, 9, 0, tzinfo=timezone.utc)
NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def test_generated_dropfeed_fires_an_alert_through_the_monitor_scan(tmp_path):
    # 1) generate a feed with an injected attack
    cfg = SimConfig(seed=11, duration_seconds=3600, rate_per_minute=15,
                    injections=[Injection(scenario_id="SCEN-2026-001", host="HR_User_PC",
                                          start_offset_seconds=300)])
    raws = generate_feed(cfg, default_profiles(), default_scenarios(), default_topology(), BASE)
    # 2) stream it to a directory drop-feed (no real sleep)
    feed_dir = tmp_path / "feed"
    stream_feed(str(feed_dir), raws, batch_size=40, interval=0, sleep_fn=lambda s: None)
    # 3) the 3d monitor's scan tick over a DirectorySource of that dir -> an alert fires
    store = AlertStore(connect(str(tmp_path / "alerts.db")))
    counts = run_scan(store, DirectorySource(str(feed_dir)),
                      AlertConfig(min_proximity=0.6, auto_resolve_cycles=0),
                      rules=[], sink_factory=dict().get, now=NOW)
    assert counts["created"] >= 1
    alerts = {a.scenario_id: a for a in store.list()}
    assert "SCEN-2026-001" in alerts and alerts["SCEN-2026-001"].band == "CONFIRMED"
