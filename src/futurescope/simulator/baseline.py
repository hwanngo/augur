import random
from datetime import datetime, timedelta

from futurescope.simulator.emitters import emit
from futurescope.simulator.intents import EventIntent
from futurescope.simulator.profiles import BENIGN_CATALOG, MachineProfile


def generate_baseline(profiles: list[MachineProfile], config, base_time: datetime) -> list[dict]:
    """Deterministic benign process_create events across all profiles for the window. Seeded -> reproducible."""
    rng = random.Random(config.seed)
    total = max(1, (config.duration_seconds // 60) * config.rate_per_minute)
    raws: list[tuple[datetime, dict]] = []
    pid = 1000
    for _ in range(total):
        prof = rng.choice(profiles)
        proc = rng.choice(BENIGN_CATALOG[prof.os_family])
        offset = rng.randint(0, max(1, config.duration_seconds - 1))
        ts = base_time + timedelta(seconds=offset)
        pid += 1
        intent = EventIntent(
            kind="process_create", host=prof.host, timestamp=ts, pid=pid, ppid=1,
            user=rng.choice(prof.users), process_name=proc["name"], process_path=proc["path"],
            command_line=proc["name"], parent_process_name=proc["parent"])
        raws.append((ts, emit(prof.os_family, intent)))
    raws.sort(key=lambda x: (x[0], x[1].get("host", "")))
    return [r for _, r in raws]
