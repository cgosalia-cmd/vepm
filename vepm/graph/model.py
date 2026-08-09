"""Core graph types for Vault posture entities and relationships."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Node:
    """A Vault entity (policy, mount, identity, etc.)."""

    id: str
    kind: str
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Edge:
    """A directed relationship between two nodes."""

    source: str
    target: str
    kind: str
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass
class Graph:
    """Directed multi-graph of Vault posture entities."""

    nodes: dict[str, Node] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)

    def add_node(self, node: Node) -> None:
        self.nodes[node.id] = node

    def add_edge(self, edge: Edge) -> None:
        if edge.source not in self.nodes or edge.target not in self.nodes:
            raise KeyError("edge endpoints must exist as nodes")
        self.edges.append(edge)

    def neighbors(self, node_id: str, *, kind: str | None = None) -> list[str]:
        result: list[str] = []
        for edge in self.edges:
            if edge.source != node_id:
                continue
            if kind is not None and edge.kind != kind:
                continue
            result.append(edge.target)
        return result
