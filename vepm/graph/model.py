"""Graph node/edge kinds and helpers for Vault posture DiGraphs."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

import networkx as nx


class NodeKind(StrEnum):
    """Kinds of nodes stored on the posture :class:`~networkx.DiGraph`."""

    ENTITY = "entity"
    GROUP = "group"
    POLICY = "policy"
    SECRET = "secret"


class EdgeKind(StrEnum):
    """Directed relationship types between posture nodes."""

    MEMBER_OF = "member_of"
    HAS_POLICY = "has_policy"
    GRANTS_ACCESS_TO = "grants_access_to"


def node_id(kind: NodeKind | str, name: str) -> str:
    """Stable node identifier, e.g. ``policy:dev-read``."""
    return f"{kind}:{name}"


def empty_posture_graph() -> nx.DiGraph:
    """Create a directed posture graph with standard graph attributes."""
    graph = nx.DiGraph()
    graph.graph["name"] = "vepm-posture"
    return graph


def add_node(
    graph: nx.DiGraph,
    *,
    kind: NodeKind,
    name: str,
    **attributes: Any,
) -> str:
    """Add (or update) a typed node and return its id."""
    nid = node_id(kind, name)
    data = {"kind": str(kind), "name": name, **attributes}
    if nid in graph:
        graph.nodes[nid].update(data)
    else:
        graph.add_node(nid, **data)
    return nid


def add_edge(
    graph: nx.DiGraph,
    source: str,
    target: str,
    *,
    kind: EdgeKind,
    **attributes: Any,
) -> None:
    """Add a typed edge; no-op if endpoints are missing."""
    if source not in graph or target not in graph:
        return

    existing = graph.get_edge_data(source, target)
    if existing is None:
        graph.add_edge(source, target, kind=str(kind), **attributes)
        return

    if existing.get("kind") != str(kind):
        return

    if kind is EdgeKind.GRANTS_ACCESS_TO:
        caps = list(
            dict.fromkeys(
                [
                    *list(existing.get("capabilities") or []),
                    *list(attributes.get("capabilities") or []),
                ]
            )
        )
        patterns = list(
            dict.fromkeys(
                [
                    *([existing["path_pattern"]] if existing.get("path_pattern") else []),
                    *([attributes["path_pattern"]] if attributes.get("path_pattern") else []),
                ]
            )
        )
        existing["capabilities"] = caps
        if patterns:
            existing["path_pattern"] = patterns[0]
            if len(patterns) > 1:
                existing["path_patterns"] = patterns
        return

    existing.update(attributes)


# Allowed (source_kind, target_kind) pairs for each edge type.
EDGE_DIRECTION_CONTRACT: dict[EdgeKind, frozenset[tuple[str, str]]] = {
    EdgeKind.MEMBER_OF: frozenset({(NodeKind.ENTITY, NodeKind.GROUP)}),
    EdgeKind.HAS_POLICY: frozenset(
        {
            (NodeKind.ENTITY, NodeKind.POLICY),
            (NodeKind.GROUP, NodeKind.POLICY),
        }
    ),
    EdgeKind.GRANTS_ACCESS_TO: frozenset({(NodeKind.POLICY, NodeKind.SECRET)}),
}


def validate_edge_directions(graph: nx.DiGraph) -> list[str]:
    """Return human-readable violations of edge-direction contracts.

    Expected directions (label reads naturally left → right):
      - ``member_of``: entity → group
      - ``has_policy``: entity|group → policy
      - ``grants_access_to``: policy → secret
    """
    violations: list[str] = []
    for source, target, data in graph.edges(data=True):
        kind_raw = data.get("kind")
        if kind_raw is None:
            violations.append(f"{source} → {target}: missing edge kind")
            continue
        try:
            kind = EdgeKind(str(kind_raw))
        except ValueError:
            violations.append(f"{source} → {target}: unknown edge kind {kind_raw!r}")
            continue

        source_kind = graph.nodes[source].get("kind")
        target_kind = graph.nodes[target].get("kind")
        allowed = EDGE_DIRECTION_CONTRACT[kind]
        pair = (str(source_kind), str(target_kind))
        if pair not in {(str(a), str(b)) for a, b in allowed}:
            violations.append(
                f"{kind}: {source} ({source_kind}) → {target} ({target_kind}); "
                f"expected source→target kinds in "
                f"{sorted((str(a), str(b)) for a, b in allowed)}"
            )
    return violations
