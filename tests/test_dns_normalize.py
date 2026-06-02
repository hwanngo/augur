"""TDD: Sysmon EID 22 (DnsQuery) -> dns_query kind carrying an inert `domain` field (Increment 2).

A new event KIND must NOT crash windows_sysmon.normalize (it RAISES on unknown EIDs), and a mixed
corpus including EID 22 must load. `domain` is inert: the matcher never reads it.
"""
from datetime import datetime, timezone

from augur.normalize.model import NormalizedEvent


def test_normalized_event_has_inert_domain_field():
    ev = NormalizedEvent(
        timestamp=datetime(2026, 1, 1, 9, 0, tzinfo=timezone.utc),
        kind="dns_query", host="HR_User_PC", event_id=22, domain="update.microsoft.com",
    )
    assert ev.domain == "update.microsoft.com"


def test_normalized_event_domain_defaults_none():
    ev = NormalizedEvent(
        timestamp=datetime(2026, 1, 1, 9, 0, tzinfo=timezone.utc),
        kind="process_create", host="HR_User_PC", event_id=1,
    )
    assert ev.domain is None
