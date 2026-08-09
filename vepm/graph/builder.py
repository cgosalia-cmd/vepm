"""Build a posture graph from an extracted Vault snapshot."""

from __future__ import annotations

from typing import Any

from vepm.graph.model import Edge, Graph, Node


def build_graph(posture: dict[str, Any]) -> Graph:
    """Convert a posture snapshot into a directed entity graph."""
    graph = Graph()

    cluster_id = posture.get("address") or "vault"
    graph.add_node(
        Node(
            id=f"cluster:{cluster_id}",
            kind="cluster",
            attributes={"namespace": posture.get("namespace")},
        )
    )

    for policy in posture.get("policies") or []:
        name = policy.get("name") or "unnamed"
        node_id = f"policy:{name}"
        graph.add_node(
            Node(
                id=node_id,
                kind="policy",
                attributes={"rules": policy.get("rules", "")},
            )
        )
        graph.add_edge(
            Edge(
                source=f"cluster:{cluster_id}",
                target=node_id,
                kind="defines",
            )
        )

    for path, meta in (posture.get("auth_methods") or {}).items():
        node_id = f"auth:{path}"
        graph.add_node(
            Node(
                id=node_id,
                kind="auth_method",
                attributes=dict(meta) if isinstance(meta, dict) else {},
            )
        )
        graph.add_edge(
            Edge(
                source=f"cluster:{cluster_id}",
                target=node_id,
                kind="mounts",
            )
        )

    for path, meta in (posture.get("secret_engines") or {}).items():
        node_id = f"secrets:{path}"
        graph.add_node(
            Node(
                id=node_id,
                kind="secret_engine",
                attributes=dict(meta) if isinstance(meta, dict) else {},
            )
        )
        graph.add_edge(
            Edge(
                source=f"cluster:{cluster_id}",
                target=node_id,
                kind="mounts",
            )
        )

    return graph
