"""Query API over posture graphs."""

from __future__ import annotations

from vepm.graph.model import Graph, Node


class QueryEngine:
    """Run simple lookups and filters against a posture graph."""

    def __init__(self, graph: Graph) -> None:
        self.graph = graph

    def get(self, node_id: str) -> Node | None:
        return self.graph.nodes.get(node_id)

    def by_kind(self, kind: str) -> list[Node]:
        return [node for node in self.graph.nodes.values() if node.kind == kind]

    def reachable(self, start: str, *, edge_kind: str | None = None) -> list[str]:
        """Breadth-first reachability from ``start`` along outgoing edges."""
        if start not in self.graph.nodes:
            return []

        seen: set[str] = {start}
        queue = [start]
        while queue:
            current = queue.pop(0)
            for neighbor in self.graph.neighbors(current, kind=edge_kind):
                if neighbor in seen:
                    continue
                seen.add(neighbor)
                queue.append(neighbor)
        seen.remove(start)
        return sorted(seen)
