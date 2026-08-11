"""Query API over posture NetworkX graphs."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import networkx as nx

from vepm.graph.model import EdgeKind


@dataclass(frozen=True)
class GraphNode:
    """Convenience view over a NetworkX node."""

    id: str
    kind: str
    attributes: dict[str, Any] = field(default_factory=dict)

    @property
    def name(self) -> str:
        return str(self.attributes.get("name") or self.id.split(":", 1)[-1])


class QueryEngine:
    """Run simple lookups and filters against a posture graph."""

    def __init__(self, graph: nx.DiGraph) -> None:
        self.graph = graph

    def get(self, node_id: str) -> GraphNode | None:
        if node_id not in self.graph:
            return None
        data = dict(self.graph.nodes[node_id])
        kind = str(data.pop("kind", ""))
        return GraphNode(id=node_id, kind=kind, attributes=data)

    def by_kind(self, kind: str) -> list[GraphNode]:
        return sorted(
            (
                GraphNode(
                    id=nid,
                    kind=str(data.get("kind", "")),
                    attributes={k: v for k, v in data.items() if k != "kind"},
                )
                for nid, data in self.graph.nodes(data=True)
                if data.get("kind") == kind
            ),
            key=lambda n: n.id,
        )

    def neighbors(self, node_id: str, *, edge_kind: str | EdgeKind | None = None) -> list[str]:
        if node_id not in self.graph:
            return []
        wanted = str(edge_kind) if edge_kind is not None else None
        result: list[str] = []
        for _, target, data in self.graph.out_edges(node_id, data=True):
            if wanted is not None and data.get("kind") != wanted:
                continue
            result.append(target)
        return sorted(result)

    def reachable(self, start: str, *, edge_kind: str | EdgeKind | None = None) -> list[str]:
        """Breadth-first reachability from ``start`` along outgoing edges."""
        if start not in self.graph:
            return []

        wanted = str(edge_kind) if edge_kind is not None else None
        seen: set[str] = {start}
        queue = [start]
        while queue:
            current = queue.pop(0)
            for _, target, data in self.graph.out_edges(current, data=True):
                if wanted is not None and data.get("kind") != wanted:
                    continue
                if target in seen:
                    continue
                seen.add(target)
                queue.append(target)
        seen.remove(start)
        return sorted(seen)

    def secrets_for(self, start: str) -> list[str]:
        """Secret nodes reachable from an identity/group via policies."""
        return [
            nid
            for nid in self.reachable(start)
            if self.graph.nodes[nid].get("kind") == "secret"
        ]
