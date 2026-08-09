"""Graph build and query tests."""

from vepm.graph.builder import build_graph
from vepm.query.engine import QueryEngine


def test_build_graph_from_posture() -> None:
    posture = {
        "address": "https://vault.example.com",
        "namespace": "admin",
        "policies": [{"name": "app-read", "rules": 'path "secret/*" { capabilities = ["read"] }'}],
        "auth_methods": {"userpass/": {"type": "userpass"}},
        "secret_engines": {"secret/": {"type": "kv"}},
    }
    graph = build_graph(posture)

    assert "cluster:https://vault.example.com" in graph.nodes
    assert "policy:app-read" in graph.nodes
    assert "auth:userpass/" in graph.nodes
    assert "secrets:secret/" in graph.nodes
    assert len(graph.edges) == 3


def test_query_by_kind_and_reachability() -> None:
    posture = {
        "address": "vault",
        "policies": [{"name": "ops", "rules": ""}],
        "auth_methods": {},
        "secret_engines": {},
    }
    graph = build_graph(posture)
    query = QueryEngine(graph)

    policies = query.by_kind("policy")
    assert [p.id for p in policies] == ["policy:ops"]
    assert query.reachable("cluster:vault") == ["policy:ops"]
