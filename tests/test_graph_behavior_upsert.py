"""Behavior-branch if-absent ProcessNode upsert.

A behavior event whose actor has NO preceding process_create (EID 1) — the real-data condition where
the actor process predates the capture window — must now still yield a Process node, so its EXHIBITED
edge attaches to a real node and the matcher can find it.
"""
from datetime import datetime, timezone

from augur.normalize.model import NormalizedEvent
from augur.graph.builder import build_graph
from augur.graph.networkx_backend import NetworkXBackend
from augur.graph.models import ProcessNode
from augur.pipeline import default_topology


def _ts(s):
    return datetime(2026, 6, 3, 10, 0, s, tzinfo=timezone.utc)


def _behavior_no_create(guid="{ps-orphan}"):
    return NormalizedEvent(
        timestamp=_ts(5), kind="behavior", host="CORP-WKS-0421", event_id=10,
        process_guid=guid, behavior="ProcessAccess", target="lsass.exe", granted_access="0x1010",
    )


def test_orphan_behavior_actor_gets_a_process_node():
    topo = default_topology()
    backend = NetworkXBackend()
    build_graph([_behavior_no_create()], topo, backend)

    node = backend.get_node("{ps-orphan}")
    assert isinstance(node, ProcessNode)
    assert node.host == "CORP-WKS-0421"
    assert node.name is None          # behavior event carries no source name
    assert node.timestamp == _ts(5)
    # the EXHIBITED self-edge exists and carries the access attrs
    edges = backend.edges_from("{ps-orphan}", "EXHIBITED")
    assert len(edges) == 1
    assert edges[0].attrs["target"] == "lsass.exe"
    assert edges[0].attrs["granted_access"] == "0x1010"
    # host_of resolves via name-fallback (no RUNS_ON edge) so topology owns the zone
    host = backend.host_of("{ps-orphan}")
    assert host is not None and host.hostname == "CORP-WKS-0421"
