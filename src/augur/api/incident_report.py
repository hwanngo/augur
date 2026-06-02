"""IR Post-Incident Report — pure fold of a clustered incident + its consolidated response into a
single, deterministic hand-off artifact (JSON body + Markdown export).

HONESTY CONTRACT (verbatim in HONESTY_NOTE, the API payload, the markdown footer, and the UI panel):
this report is a deterministic ASSEMBLY of an engine correlation (cluster_incidents) and a standard
tactic-derived response template (build_incident_response). Both upstream notes are lifted verbatim
and a "what this is NOT" line is appended. It is NOT a confirmed adversary campaign, NOT a causal
attribution, NOT a bespoke incident-response plan, and NOT a containment guarantee.

Pure module. Consumes the two already-computed public dicts (the cluster_incidents incident shape +
the build_incident_response response shape) and SELECTS / re-labels fields — no new computation, no
scoring, no engine, no graph, no normalizer, no networkx, no wall-clock, no randomness. A static AST
test enforces this. No non-stdlib import at all.
"""
from __future__ import annotations

HONESTY_NOTE = (
    "This report is a deterministic ASSEMBLY of an engine correlation and standard tactic-derived "
    "templates over THIS corpus. It is NOT a confirmed adversary campaign, NOT a causal attribution, "
    "NOT a bespoke incident-response plan, and NOT a containment guarantee. Every line is traceable "
    "to a detection, a topology fact, or a standard playbook — no narrative is invented."
)


def _validate(incident, response) -> tuple[str]:
    """Validate the two public dicts share an incident_id. Returns (incident_id,).

    Raises ValueError (-> 422 at the route) on a malformed pair."""
    if not isinstance(incident, dict):
        raise ValueError("incident must be a dict")
    if not isinstance(response, dict):
        raise ValueError("response must be a dict")
    inc_id = incident.get("incident_id")
    resp_id = response.get("incident_id")
    if not inc_id:
        raise ValueError("incident missing required key: 'incident_id'")
    if not resp_id:
        raise ValueError("response missing required key: 'incident_id'")
    if inc_id != resp_id:
        raise ValueError(
            f"incident_id mismatch: incident {inc_id!r} != response {resp_id!r}")
    return (inc_id,)


def build_incident_report(incident: dict, response: dict) -> dict:
    """Assemble one deterministic post-incident report by SELECTING fields already present in the
    two cached dicts. No recompute, no now(), no randomness. Raises ValueError on an id mismatch."""
    (incident_id,) = _validate(incident, response)

    header = {
        "incident_id": incident_id,
        "top_severity": incident.get("top_severity"),
        "max_proximity": incident.get("max_proximity"),
        "score": incident.get("score"),
        "member_count": incident.get("size"),
        "host_count": len(incident.get("hosts", [])),
        "technique_count": len(incident.get("techniques", [])),
        "first_ts": incident.get("first_ts"),
        "last_ts": incident.get("last_ts"),
        "relations": list(incident.get("relations", [])),
        "members_truncated": incident.get("members_truncated", False),
    }

    return {
        "incident_id": incident_id,
        "header": header,
        "affected_assets": list(incident.get("hosts", [])),
        "techniques": list(incident.get("techniques", [])),
        "detection_summary": list(incident.get("members", [])),
        "response": response,
        # both upstream notes carried verbatim for the markdown footer + the UI honesty panel
        "source_notes": {
            "incident": incident.get("honesty_note", ""),
            "response": response.get("honesty_note", ""),
        },
        "honesty_note": HONESTY_NOTE,
    }


def report_to_markdown(report: dict) -> str:  # noqa: D401 — placeholder, implemented in Task 2
    raise NotImplementedError
