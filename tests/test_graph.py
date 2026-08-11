"""Graph build and query tests."""

from __future__ import annotations

from datetime import UTC, datetime

from vepm.graph.builder import build_graph, vault_path_matches
from vepm.graph.model import EdgeKind, NodeKind, validate_edge_directions
from vepm.models import (
    AuthMethod,
    AuthMethodType,
    Capability,
    Identity,
    IdentityKind,
    Policy,
    PolicyPathRule,
    PostureSnapshot,
    SecretEngineType,
    SecretKind,
    SecretPath,
)
from vepm.query.engine import QueryEngine


def _sample_snapshot() -> PostureSnapshot:
    return PostureSnapshot(
        address="https://vault.example.com",
        namespace="admin",
        collected_at=datetime(2026, 8, 10, 12, 0, tzinfo=UTC),
        policies=[
            Policy(
                name="prod-payments-read",
                rules="",
                path_rules=[
                    PolicyPathRule(
                        path="secret/prod/data/payments/*",
                        capabilities=[Capability.READ, Capability.LIST],
                    )
                ],
            ),
            Policy(
                name="dev-write",
                rules="",
                path_rules=[
                    PolicyPathRule(
                        path="secret/dev/data/*",
                        capabilities=[Capability.CREATE, Capability.READ, Capability.UPDATE],
                    )
                ],
            ),
            Policy(
                name="admin-superuser",
                rules='path "*" { capabilities = ["sudo"] }',
                path_rules=[
                    PolicyPathRule(path="*", capabilities=[Capability.SUDO]),
                ],
            ),
        ],
        auth_methods=[AuthMethod(path="userpass", type=AuthMethodType.USERPASS)],
        identities=[
            Identity(
                name="alice",
                kind=IdentityKind.ENTITY,
                id="ent-alice",
                policies=["dev-write"],
            ),
            Identity(
                name="bob",
                kind=IdentityKind.ENTITY,
                id="ent-bob",
                policies=["prod-payments-read"],
            ),
            Identity(
                name="developers",
                kind=IdentityKind.GROUP,
                id="grp-dev",
                policies=["dev-write"],
                member_entity_ids=["ent-alice"],
                member_names=["alice"],
            ),
        ],
        secret_paths=[
            SecretPath(
                mount="secret/prod",
                path="payments/stripe",
                engine_type=SecretEngineType.KV,
                kind=SecretKind.STATIC,
                version=2,
            ),
            SecretPath(
                mount="secret/dev",
                path="database/postgres",
                engine_type=SecretEngineType.KV,
                kind=SecretKind.STATIC,
                version=2,
            ),
        ],
    )


def test_vault_path_matches() -> None:
    assert vault_path_matches("secret/prod/data/payments/*", "secret/prod/data/payments/stripe")
    assert vault_path_matches("*", "database/creds/readonly")
    assert vault_path_matches("secret/+/data/*", "secret/dev/data/database/postgres")
    assert not vault_path_matches("secret/prod/data/payments/*", "secret/dev/data/x")


def test_build_graph_relationships() -> None:
    graph = build_graph(_sample_snapshot())

    assert graph.nodes["entity:alice"]["kind"] == NodeKind.ENTITY
    assert graph.nodes["group:developers"]["kind"] == NodeKind.GROUP
    assert "policy:prod-payments-read" in graph
    assert "secret:secret/prod/data/payments/stripe" in graph

    assert graph.has_edge("entity:alice", "group:developers")
    assert graph.edges["entity:alice", "group:developers"]["kind"] == EdgeKind.MEMBER_OF

    assert graph.has_edge("entity:alice", "policy:dev-write")
    assert graph.edges["entity:alice", "policy:dev-write"]["kind"] == EdgeKind.HAS_POLICY

    assert graph.has_edge("group:developers", "policy:dev-write")

    grant = graph.edges["policy:prod-payments-read", "secret:secret/prod/data/payments/stripe"]
    assert grant["kind"] == EdgeKind.GRANTS_ACCESS_TO
    assert "read" in grant["capabilities"]

    # Wildcard admin policy reaches every secret.
    assert graph.has_edge(
        "policy:admin-superuser",
        "secret:secret/prod/data/payments/stripe",
    )


def test_query_reachability_to_secrets() -> None:
    graph = build_graph(_sample_snapshot())
    query = QueryEngine(graph)

    assert [p.id for p in query.by_kind("policy")] == [
        "policy:admin-superuser",
        "policy:dev-write",
        "policy:prod-payments-read",
    ]

    # alice → policy:dev-write → secret/dev/... and alice → group → same policy
    secrets = query.secrets_for("entity:alice")
    assert "secret:secret/dev/data/database/postgres" in secrets
    assert "secret:secret/prod/data/payments/stripe" not in secrets

    bob_secrets = query.secrets_for("entity:bob")
    assert bob_secrets == ["secret:secret/prod/data/payments/stripe"]


def test_legacy_dict_posture_still_builds() -> None:
    posture = {
        "address": "https://vault.example.com",
        "namespace": "admin",
        "policies": [
            {"name": "app-read", "rules": 'path "secret/*" { capabilities = ["read"] }'}
        ],
        "auth_methods": {"userpass/": {"type": "userpass"}},
        "secret_engines": {"secret/": {"type": "kv"}},
    }
    graph = build_graph(posture)
    assert "policy:app-read" in graph
    assert graph.nodes["policy:app-read"]["kind"] == "policy"


def test_edge_directions_match_contract() -> None:
    graph = build_graph(_sample_snapshot())
    violations = validate_edge_directions(graph)
    assert violations == [], violations

    # Explicit inverted edges must be rejected by the contract checker.
    inverted = graph.copy()
    inverted.add_edge(
        "group:developers",
        "entity:alice",
        kind=EdgeKind.MEMBER_OF,
    )
    inverted.add_edge(
        "policy:dev-write",
        "entity:alice",
        kind=EdgeKind.HAS_POLICY,
    )
    inverted.add_edge(
        "secret:secret/dev/data/database/postgres",
        "policy:dev-write",
        kind=EdgeKind.GRANTS_ACCESS_TO,
    )
    bad = validate_edge_directions(inverted)
    assert any("member_of" in v and "group:developers" in v for v in bad)
    assert any("has_policy" in v and "policy:dev-write" in v for v in bad)
    assert any("grants_access_to" in v and "secret:" in v for v in bad)


def test_edge_directions_cover_every_edge_kind() -> None:
    graph = build_graph(_sample_snapshot())
    kinds = {data["kind"] for _, _, data in graph.edges(data=True)}
    assert kinds == {
        EdgeKind.MEMBER_OF,
        EdgeKind.HAS_POLICY,
        EdgeKind.GRANTS_ACCESS_TO,
    }
    for source, target, data in graph.edges(data=True):
        sk = graph.nodes[source]["kind"]
        tk = graph.nodes[target]["kind"]
        if data["kind"] == EdgeKind.MEMBER_OF:
            assert (sk, tk) == (NodeKind.ENTITY, NodeKind.GROUP)
        elif data["kind"] == EdgeKind.HAS_POLICY:
            assert sk in {NodeKind.ENTITY, NodeKind.GROUP}
            assert tk == NodeKind.POLICY
        elif data["kind"] == EdgeKind.GRANTS_ACCESS_TO:
            assert (sk, tk) == (NodeKind.POLICY, NodeKind.SECRET)
