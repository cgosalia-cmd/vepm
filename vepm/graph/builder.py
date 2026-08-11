"""Build a NetworkX posture graph from a Vault snapshot."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

import networkx as nx

from vepm.extraction.vault_client import parse_policy_path_rules
from vepm.graph.model import (
    EdgeKind,
    NodeKind,
    add_edge,
    add_node,
    empty_posture_graph,
    node_id,
)
from vepm.models import (
    Capability,
    Identity,
    IdentityKind,
    Policy,
    PostureSnapshot,
    SecretPath,
)


def build_graph(posture: PostureSnapshot | dict[str, Any]) -> nx.DiGraph:
    """Build a :class:`~networkx.DiGraph` from a posture snapshot.

    Nodes
      - ``entity:*`` / ``group:*`` from identities
      - ``policy:*`` from ACL policies
      - ``secret:*`` from secret paths (KV and dynamic)

    Edges
      - ``member_of``: entity → group
      - ``has_policy``: entity|group → policy
      - ``grants_access_to``: policy → secret (ACL path match)
    """
    snapshot = _coerce_snapshot(posture)
    graph = empty_posture_graph()
    graph.graph.update(
        {
            "address": snapshot.address,
            "namespace": snapshot.namespace,
            "collected_at": snapshot.collected_at.isoformat(),
        }
    )

    policy_by_name = _add_policy_nodes(graph, snapshot.policies)
    _add_secret_nodes(graph, snapshot.secret_paths)
    _add_identity_nodes_and_edges(graph, snapshot.identities, policy_by_name)
    _add_grant_edges(graph, snapshot.policies, snapshot.secret_paths)
    return graph


def _coerce_snapshot(posture: PostureSnapshot | dict[str, Any]) -> PostureSnapshot:
    if isinstance(posture, PostureSnapshot):
        return posture
    if not isinstance(posture, dict):
        raise TypeError(f"posture must be PostureSnapshot or dict, got {type(posture)!r}")

    # Full snapshot dump (from LocalSnapshotStore / model_dump).
    if "collected_at" in posture:
        return PostureSnapshot.model_validate(posture)

    # Legacy scaffold dict used by early tests/CLI stubs.
    policies_raw = posture.get("policies") or []
    policies: list[Policy] = []
    for item in policies_raw:
        if isinstance(item, Policy):
            policies.append(item)
            continue
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "unnamed")
        rules = str(item.get("rules") or "")
        path_rules = item.get("path_rules")
        policy = Policy(
            name=name,
            rules=rules,
            path_rules=path_rules or parse_policy_path_rules(rules),
        )
        policies.append(policy)

    return PostureSnapshot(
        address=str(posture.get("address") or "vault"),
        namespace=posture.get("namespace"),
        collected_at=datetime.now(UTC),
        policies=policies,
        auth_methods=[],
        identities=[],
        secret_paths=[],
        database_roles=[],
    )


def _add_policy_nodes(graph: nx.DiGraph, policies: list[Policy]) -> dict[str, str]:
    by_name: dict[str, str] = {}
    for policy in policies:
        rules = list(policy.path_rules) or parse_policy_path_rules(policy.rules)
        nid = add_node(
            graph,
            kind=NodeKind.POLICY,
            name=policy.name,
            rules=policy.rules,
            is_wildcard=policy.is_wildcard,
            path_rules=[r.model_dump(mode="json") for r in rules],
        )
        by_name[policy.name] = nid
    return by_name


def _add_secret_nodes(graph: nx.DiGraph, secret_paths: list[SecretPath]) -> dict[str, str]:
    by_logical: dict[str, str] = {}
    for secret in secret_paths:
        logical = secret.logical_path
        nid = add_node(
            graph,
            kind=NodeKind.SECRET,
            name=logical,
            mount=secret.mount,
            path=secret.path,
            logical_path=logical,
            engine_type=str(secret.engine_type),
            secret_kind=str(secret.kind),
            role=secret.role,
            connection=secret.connection,
        )
        by_logical[logical] = nid
    return by_logical


def _add_identity_nodes_and_edges(
    graph: nx.DiGraph,
    identities: list[Identity],
    policy_by_name: dict[str, str],
) -> None:
    entities_by_id: dict[str, str] = {}
    entities_by_name: dict[str, str] = {}
    groups: list[tuple[str, Identity]] = []

    for identity in identities:
        if identity.kind is IdentityKind.GROUP:
            nid = add_node(
                graph,
                kind=NodeKind.GROUP,
                name=identity.name,
                vault_id=identity.id,
                metadata=dict(identity.metadata),
                group_type=identity.group_type,
                is_over_permissioned=identity.is_over_permissioned,
                policies=list(identity.policies),
            )
            groups.append((nid, identity))
        else:
            nid = add_node(
                graph,
                kind=NodeKind.ENTITY,
                name=identity.name,
                vault_id=identity.id,
                metadata=dict(identity.metadata),
                is_over_permissioned=identity.is_over_permissioned,
                policies=list(identity.policies),
                aliases=[a.model_dump(mode="json", exclude_computed_fields=True) for a in identity.aliases],
            )
            entities_by_name[identity.name] = nid
            if identity.id:
                entities_by_id[identity.id] = nid

        for policy_name in identity.policies:
            policy_nid = policy_by_name.get(policy_name)
            if policy_nid is None:
                # Policy referenced but not in snapshot — create a stub node.
                policy_nid = add_node(graph, kind=NodeKind.POLICY, name=policy_name)
                policy_by_name[policy_name] = policy_nid
            add_edge(graph, nid, policy_nid, kind=EdgeKind.HAS_POLICY)

    for group_nid, group in groups:
        member_nids: set[str] = set()
        for entity_id in group.member_entity_ids:
            if entity_id in entities_by_id:
                member_nids.add(entities_by_id[entity_id])
        for member_name in group.member_names:
            if member_name in entities_by_name:
                member_nids.add(entities_by_name[member_name])
        for entity_nid in member_nids:
            add_edge(graph, entity_nid, group_nid, kind=EdgeKind.MEMBER_OF)


def _add_grant_edges(
    graph: nx.DiGraph,
    policies: list[Policy],
    secret_paths: list[SecretPath],
) -> None:
    secrets = [(secret.logical_path, node_id(NodeKind.SECRET, secret.logical_path)) for secret in secret_paths]
    for policy in policies:
        policy_nid = node_id(NodeKind.POLICY, policy.name)
        if policy_nid not in graph:
            continue
        rules = list(policy.path_rules) or parse_policy_path_rules(policy.rules)
        for rule in rules:
            caps = [c for c in rule.capabilities if c is not Capability.DENY]
            if not caps and Capability.DENY in rule.capabilities:
                continue
            if not caps and not rule.capabilities:
                # Empty capability list — still treat as a matching grant pattern.
                caps = []
            for logical, secret_nid in secrets:
                if not vault_path_matches(rule.path, logical):
                    continue
                add_edge(
                    graph,
                    policy_nid,
                    secret_nid,
                    kind=EdgeKind.GRANTS_ACCESS_TO,
                    path_pattern=rule.path,
                    capabilities=[str(c) for c in (caps or rule.capabilities)],
                )


def vault_path_matches(pattern: str, path: str) -> bool:
    """Return True if a Vault ACL path ``pattern`` matches concrete ``path``.

    Vault wildcards:
      - ``+`` matches any characters within a single path segment (no ``/``)
      - ``*`` matches any characters including ``/``
    """
    if pattern == path:
        return True
    if pattern == "*":
        return True

    regex = _vault_pattern_to_regex(pattern)
    return regex.fullmatch(path) is not None


def _vault_pattern_to_regex(pattern: str) -> re.Pattern[str]:
    parts: list[str] = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "*":
            parts.append(".*")
        elif ch == "+":
            parts.append("[^/]*")
        else:
            parts.append(re.escape(ch))
        i += 1
    return re.compile("^" + "".join(parts) + "$")
