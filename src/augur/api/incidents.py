"""Incident / Campaign Clustering — deterministic connected-components correlation over detections.

HONESTY CONTRACT (verbatim in HONESTY_NOTE, the API payload, and the UI panel): an "incident" is a
deterministic CORRELATION over THIS corpus — detections grouped because they share a host, share a
MITRE technique, or are adjacent in corpus time. It is NOT a confirmed adversary campaign, NOT a
causal attribution, and NOT a network-reachability or lateral-movement claim. Edges are same-corpus
only; temporal adjacency uses corpus time, never wall-clock. Singletons are honest one-member
incidents, not noise that was discarded.

Pure module. Consumes the already-computed public detection dicts (the `_public` shape from
windowed_detections), the scenario library (technique join, identical to ioc.py), and a live
Topology (authoritative zone/criticality). It NEVER imports run_engine / scoring / matcher / any
graph backend / networkx / any normalizer, never reads wall-clock time, and uses no randomness. A
static AST test enforces this.
"""
from datetime import datetime, timezone

# tunables — module constants, documented; deterministic, no env, no now()
TEMPORAL_HORIZON_SECONDS = 3600   # corpus-time gap within which two detections are "adjacent"
MAX_DETECTIONS = 500              # input cap (honest truncation flag if exceeded)
MAX_MEMBERS_LISTED = 50           # per-incident member cap in payload (honest *_truncated flag)

# string-keyed (the public detection dict carries severity as a string, e.g. "HIGH")
SEV_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

HONESTY_NOTE = (
    "An incident is a deterministic CORRELATION over THIS corpus — detections grouped because they "
    "share a host, share a MITRE technique, or are adjacent in corpus time. It is NOT a confirmed "
    "adversary campaign, NOT a causal attribution, and NOT a network-reachability or lateral-movement "
    "claim. Edges are same-corpus only; temporal adjacency uses corpus time, never wall-clock. "
    "Singletons are honest one-member incidents, not noise that was discarded."
)


def _scenario_technique_map(scenarios) -> dict[str, frozenset[str]]:
    """scenario_id -> frozenset of MITRE techniques (from scenario_metadata.mitre_mappings).

    Identical derivation to ioc.py (m.technique); the library is the source, the engine is never
    consulted. A scenario with no mappings maps to an empty frozenset.
    """
    out: dict[str, frozenset[str]] = {}
    for s in scenarios:
        techs = {m.technique for m in s.scenario_metadata.mitre_mappings}
        out[s.scenario_id] = frozenset(techs)
    return out
