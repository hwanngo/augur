from datetime import datetime, timedelta

from futurescope.generative.synth import synthesize_trace


def _scenario_map(scenarios):
    return {s.scenario_id: s for s in scenarios}


def validate_injection(inj, profiles, scenarios, topology) -> None:
    """Fail loud if an injection can't possibly fire (unknown scenario/host, wrong OS, wrong zone)."""
    scen = _scenario_map(scenarios)
    if inj.scenario_id not in scen:
        raise ValueError(f"unknown scenario_id: {inj.scenario_id}")
    prof = {p.host: p for p in profiles}.get(inj.host)
    if prof is None:
        raise ValueError(f"unknown host: {inj.host}")
    if prof.os_family != "windows":
        raise ValueError(
            f"v1 scenarios are Windows-only; cannot inject {inj.scenario_id} onto "
            f"{prof.os_family} host {inj.host} (cross-OS scenarios are a P5 stretch)")
    zone, _crit = topology.enrich(inj.host)
    applicable = scen[inj.scenario_id].spatial_constraints.applicable_zones
    if zone.value not in applicable:
        raise ValueError(
            f"host {inj.host} (zone {zone.value}) is not in scenario {inj.scenario_id} "
            f"applicable_zones {applicable}")


def render_injection(inj, scenarios, topology, base_time: datetime) -> list[dict]:
    """Synthesize the scenario's positive trace, retarget it to inj.host, offset to base+start_offset."""
    scenario = _scenario_map(scenarios)[inj.scenario_id]
    trace = synthesize_trace(scenario, topology)
    if trace is None:
        raise ValueError(f"scenario {inj.scenario_id} is not auto-synthesizable for injection")
    times = [datetime.fromisoformat(e["timestamp"]) for e in trace]
    delta = (base_time + timedelta(seconds=inj.start_offset_seconds)) - min(times)
    out: list[dict] = []
    for e in trace:
        ev = dict(e)
        ev["host"] = inj.host
        ev["timestamp"] = (datetime.fromisoformat(e["timestamp"]) + delta).isoformat()
        ev["source_type"] = "windows_sysmon"
        out.append(ev)
    return out
