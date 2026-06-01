from datetime import datetime
from typing import Callable
import networkx as nx
from augur.graph.interface import GraphBackend, Node
from augur.graph.models import HostNode, ProcessNode, FileNode, Edge


class NetworkXBackend(GraphBackend):
    def __init__(self) -> None:
        self._g = nx.MultiDiGraph()

    def _add_node(self, node: Node) -> None:
        self._g.add_node(node.id, obj=node, node_type=node.node_type)

    def add_host(self, host: HostNode) -> None:
        self._add_node(host)

    def add_process(self, proc: ProcessNode) -> None:
        self._add_node(proc)

    def add_file(self, f: FileNode) -> None:
        self._add_node(f)

    def add_edge(self, src_id, dst_id, edge_type, timestamp: datetime, **attrs) -> None:
        self._g.add_edge(src_id, dst_id, edge_type=edge_type, timestamp=timestamp, attrs=dict(attrs))

    def find_nodes(self, node_type: str, predicate: Callable[[Node], bool]) -> list[Node]:
        out = []
        for _id, data in self._g.nodes(data=True):
            if data.get("node_type") == node_type:
                obj = data["obj"]
                if predicate(obj):
                    out.append(obj)
        return sorted(out, key=lambda n: ((n.timestamp.timestamp() if getattr(n, "timestamp", None) else 0), n.id))

    def edges_from(self, node_id: str, edge_type: str | None = None) -> list[Edge]:
        out = []
        if node_id not in self._g:
            return out
        for _s, d, data in self._g.out_edges(node_id, data=True):
            if edge_type is None or data["edge_type"] == edge_type:
                out.append(Edge(src_id=node_id, dst_id=d, edge_type=data["edge_type"],
                                timestamp=data["timestamp"], attrs=data["attrs"]))
        return sorted(out, key=lambda e: (e.timestamp.timestamp(), e.dst_id))

    def edges_to(self, node_id: str, edge_type: str | None = None) -> list[Edge]:
        out = []
        if node_id not in self._g:
            return out
        for s, _d, data in self._g.in_edges(node_id, data=True):
            if edge_type is None or data["edge_type"] == edge_type:
                out.append(Edge(src_id=s, dst_id=node_id, edge_type=data["edge_type"],
                                timestamp=data["timestamp"], attrs=data["attrs"]))
        return sorted(out, key=lambda e: (e.timestamp.timestamp(), e.src_id))

    def host_of(self, node_id: str) -> HostNode | None:
        node = self.get_node(node_id)
        if isinstance(node, HostNode):
            return node
        if isinstance(node, ProcessNode):
            for e in self.edges_from(node_id, "RUNS_ON"):
                tgt = self.get_node(e.dst_id)
                if isinstance(tgt, HostNode):
                    return tgt
            # fallback: match by hostname attr
            return self._host_by_name(node.host)
        if isinstance(node, FileNode):
            # find process that LOADED this file
            for _s, _d, data in self._g.in_edges(node_id, data=True):
                if data["edge_type"] == "LOADED":
                    return self.host_of(_s)
            return self._host_by_name(node.host)
        return None

    def _host_by_name(self, hostname: str | None) -> HostNode | None:
        if not hostname:
            return None
        for h in self.find_nodes("Host", lambda n: n.hostname.lower() == hostname.lower()):
            return h
        return None

    def get_node(self, node_id: str) -> Node | None:
        if node_id in self._g:
            return self._g.nodes[node_id].get("obj")
        return None

    def reset(self) -> None:
        self._g.clear()
