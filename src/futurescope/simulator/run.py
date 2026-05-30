from datetime import datetime

from futurescope.simulator.baseline import generate_baseline
from futurescope.simulator.inject import render_injection, validate_injection
from futurescope.simulator.timeline import merge


def generate_feed(config, profiles, scenarios, topology, base_time: datetime) -> list[dict]:
    """Benign baseline + validated attack injections, merged chronologically. Validates ALL injections
    BEFORE generating anything (fail loud)."""
    for inj in config.injections:
        validate_injection(inj, profiles, scenarios, topology)
    baseline = generate_baseline(profiles, config, base_time)
    injected = []
    for inj in config.injections:
        injected.extend(render_injection(inj, scenarios, topology, base_time))
    return merge(baseline, injected)
