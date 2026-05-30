from datetime import datetime, timezone
from futurescope.graph.networkx_backend import NetworkXBackend
from futurescope.graph.models import HostNode, ProcessNode, FileNode
from futurescope.enums import Zone, Criticality

T = datetime(2026, 5, 1, 10, 0, 0, tzinfo=timezone.utc)


def _backend():
    b = NetworkXBackend()
    b.add_host(HostNode(id="h", hostname="HR_User_PC", ip="1", os="o",
                        zone=Zone.User_Endpoint, criticality=Criticality.MEDIUM))
    b.add_process(ProcessNode(id="p1", name="evil.exe", path="C:\\t.exe", command_line="x",
                              parent_guid=None, parent_process_name=None, host="HR_User_PC", timestamp=T))
    b.add_file(FileNode(id="f1", name="x.dll", path="C:\\x.dll", extension=".dll", is_signed=False,
                        is_injected=True, api_hooking_detected=False, host="HR_User_PC", timestamp=T))
    b.add_edge("p1", "h", "RUNS_ON", T)
    b.add_edge("p1", "f1", "LOADED", T, is_injected=True)
    b.add_edge("p1", "p1", "EXHIBITED", T, behavior="lsass_access", target="lsass.exe", granted_access="0x1410")
    return b


def test_find_nodes_by_type_and_predicate():
    b = _backend()
    procs = b.find_nodes("Process", lambda n: n.name == "evil.exe")
    assert [p.id for p in procs] == ["p1"]
    files = b.find_nodes("File", lambda n: n.is_injected)
    assert [f.id for f in files] == ["f1"]


def test_edges_from_filtered():
    b = _backend()
    loaded = b.edges_from("p1", "LOADED")
    assert loaded[0].dst_id == "f1" and loaded[0].attrs["is_injected"] is True
    exhibited = b.edges_from("p1", "EXHIBITED")
    assert exhibited[0].attrs["behavior"] == "lsass_access"


def test_host_of_resolves_process_and_file():
    b = _backend()
    assert b.host_of("p1").hostname == "HR_User_PC"
    assert b.host_of("f1").hostname == "HR_User_PC"


def test_reset_clears():
    b = _backend()
    b.reset()
    assert b.find_nodes("Process", lambda n: True) == []
