"""Risk scoring tests."""

from vepm.graph.builder import build_graph
from vepm.risk.scorer import score_graph


def test_score_empty_policies() -> None:
    graph = build_graph(
        {
            "address": "vault",
            "policies": [],
            "auth_methods": {},
            "secret_engines": {},
        }
    )
    findings = score_graph(graph)
    assert any(f.id == "no-policies" for f in findings)


def test_score_root_policy() -> None:
    graph = build_graph(
        {
            "address": "vault",
            "policies": [{"name": "root", "rules": ""}],
            "auth_methods": {},
            "secret_engines": {},
        }
    )
    findings = score_graph(graph)
    assert any(f.id == "root-policy-present" for f in findings)
