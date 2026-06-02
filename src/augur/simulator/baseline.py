import random
from datetime import datetime, timedelta

from augur.simulator.emitters import emit
from augur.simulator.intents import EventIntent
from augur.simulator.profiles import BENIGN_CATALOG, MachineProfile

# Obviously-benign queried domains for the synthetic Windows DNS stream (Increment 2).
BENIGN_DOMAINS = (
    "update.microsoft.com", "ctldl.windowsupdate.com", "settings-win.data.microsoft.com",
    "login.microsoftonline.com", "clients4.google.com", "edge.microsoft.com",
    "outlook.office365.com", "teams.microsoft.com", "fonts.googleapis.com", "ocsp.digicert.com",
)
# Fixed "known-bad-for-demo" domains so a hand-authored watchlist has a real hit. Synthetic, NOT a
# real-world reputation claim — see ioc.py HONESTY_NOTE.
DEMO_BAD_DOMAINS = (
    "evil-c2.example.com", "exfil.badactor.test", "beacon.malware-demo.net",
)

# Obviously-benign dest IPs for the synthetic Windows network-connection stream (Increment 3).
# RFC 5737 documentation ranges (TEST-NET-1/2/3) — IANA-reserved for examples, can NEVER route to a
# real host, so a synthetic "match" can never masquerade as real-world intel (see ioc.py HONESTY_NOTE).
BENIGN_IPS = (
    "192.0.2.10", "192.0.2.20", "192.0.2.30", "198.51.100.10", "198.51.100.20",
    "198.51.100.30", "203.0.113.20", "203.0.113.30", "203.0.113.40", "203.0.113.50",
)
# Fixed "known-bad-for-demo" dest IPs so a hand-authored watchlist has a real hit. 203.0.113.10 is
# ALREADY the canonical C2/exfil host in realism.py command lines. Synthetic, NOT a reputation claim.
DEMO_BAD_IPS = (
    "203.0.113.10",
)


def _windows_hosts(profiles: list[MachineProfile]) -> list[str]:
    return sorted(p.host for p in profiles if p.os_family == "windows")


def _dns_stream(profiles: list[MachineProfile], config, base_time: datetime) -> list[tuple[datetime, dict]]:
    """Deterministic benign + demo-bad DNS-query stream on Windows hosts only.

    Uses a SECOND seeded RNG (derived from config.seed) so the DNS stream is independent of the
    process-create stream and does not perturb existing fixtures' process events (Invariant 1 — no
    wall-clock, no unseeded randomness). Linux/macOS hosts never carry DNS (deferred — honest absence).
    """
    win_hosts = _windows_hosts(profiles)
    if not win_hosts:
        return []
    rng = random.Random(config.seed ^ 0x444E53)  # 'DNS' salt — independent, reproducible
    catalog = list(BENIGN_DOMAINS) + list(DEMO_BAD_DOMAINS)
    # ~one DNS query per minute per Windows host (deterministic count).
    per_host = max(1, config.duration_seconds // 60)
    out: list[tuple[datetime, dict]] = []
    pid = 9000
    for host in win_hosts:
        # Guarantee at least one demo-bad hit on the first Windows host so a watchlist always lands.
        forced = [DEMO_BAD_DOMAINS[0]] if host == win_hosts[0] else []
        for i in range(per_host):
            domain = forced[i] if i < len(forced) else rng.choice(catalog)
            offset = rng.randint(0, max(1, config.duration_seconds - 1))
            ts = base_time + timedelta(seconds=offset)
            pid += 1
            intent = EventIntent(kind="dns_query", host=host, timestamp=ts, pid=pid, domain=domain)
            out.append((ts, emit("windows", intent)))
    return out


def _netconn_stream(profiles: list[MachineProfile], config, base_time: datetime) -> list[tuple[datetime, dict]]:
    """Deterministic benign + demo-bad network-connection stream on Windows hosts only (Increment 3).

    Uses a THIRD seeded RNG (config.seed ^ 0x4E4554, 'NET') so the connection stream is independent of
    BOTH the process-create and DNS streams and does not perturb their fixtures (Invariant 1 — no
    wall-clock, no unseeded randomness). Linux/macOS hosts never carry connection events (deferred —
    honest absence). dest_ip uses RFC 5737 documentation ranges; dest_port is context-only (not matchable).
    """
    win_hosts = _windows_hosts(profiles)
    if not win_hosts:
        return []
    rng = random.Random(config.seed ^ 0x4E4554)  # 'NET' salt — independent, reproducible
    catalog = list(BENIGN_IPS) + list(DEMO_BAD_IPS)
    ports = (80, 443, 8080, 53)
    # ~one connection per minute per Windows host (deterministic count).
    per_host = max(1, config.duration_seconds // 60)
    out: list[tuple[datetime, dict]] = []
    pid = 9500
    for host in win_hosts:
        # Guarantee at least one demo-bad hit on the first Windows host so a watchlist always lands.
        forced = [DEMO_BAD_IPS[0]] if host == win_hosts[0] else []
        for i in range(per_host):
            dest_ip = forced[i] if i < len(forced) else rng.choice(catalog)
            dest_port = rng.choice(ports)
            offset = rng.randint(0, max(1, config.duration_seconds - 1))
            ts = base_time + timedelta(seconds=offset)
            pid += 1
            intent = EventIntent(kind="network_connect", host=host, timestamp=ts, pid=pid,
                                 dest_ip=dest_ip, dest_port=dest_port)
            out.append((ts, emit("windows", intent)))
    return out


def generate_baseline(profiles: list[MachineProfile], config, base_time: datetime) -> list[dict]:
    """Deterministic benign process_create events across all profiles for the window, PLUS a
    Windows-only synthetic dns_query stream AND a Windows-only synthetic network_connect stream.
    Seeded -> reproducible."""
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
    raws.extend(_dns_stream(profiles, config, base_time))
    raws.extend(_netconn_stream(profiles, config, base_time))
    raws.sort(key=lambda x: (x[0], x[1].get("host", "")))
    return [r for _, r in raws]
