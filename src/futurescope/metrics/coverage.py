"""MITRE ATT&CK tactic/technique coverage analysis."""
from __future__ import annotations

from futurescope.scenarios.schema import Scenario

TACTIC_NAMES: dict[str, str] = {
    "TA0001": "Initial Access",
    "TA0002": "Execution",
    "TA0003": "Persistence",
    "TA0004": "Privilege Escalation",
    "TA0005": "Defense Evasion",
    "TA0006": "Credential Access",
    "TA0007": "Discovery",
    "TA0008": "Lateral Movement",
    "TA0009": "Collection",
    "TA0010": "Exfiltration",
    "TA0011": "Command and Control",
    "TA0040": "Impact",
    "TA0042": "Resource Development",
    "TA0043": "Reconnaissance",
}

_TOTAL_TACTICS = len(TACTIC_NAMES)  # 14


def mitre_coverage(scenarios: list[Scenario]) -> dict:
    """Return MITRE ATT&CK coverage metrics for a list of scenarios."""
    tactics_seen: set[str] = set()
    techniques_seen: set[str] = set()
    per_tactic: dict[str, int] = {}

    for sc in scenarios:
        sc_tactics: set[str] = set()
        for m in sc.scenario_metadata.mitre_mappings:
            techniques_seen.add(m.technique)
            sc_tactics.add(m.tactic)
        for t in sc_tactics:
            tactics_seen.add(t)
            per_tactic[t] = per_tactic.get(t, 0) + 1

    tactics_covered = sorted(tactics_seen)
    tactics_missing = sorted(t for t in TACTIC_NAMES if t not in tactics_seen)
    coverage_pct = round(len(tactics_covered) / _TOTAL_TACTICS, 6) if scenarios else 0.0

    return {
        "scenario_count": len(scenarios),
        "tactics_covered": tactics_covered,
        "tactics_missing": tactics_missing,
        "techniques": sorted(techniques_seen),
        "per_tactic": per_tactic,
        "tactic_coverage_pct": coverage_pct,
    }
