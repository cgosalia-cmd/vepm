"""Heuristic risk scoring for Vault posture graphs."""

from __future__ import annotations

from dataclasses import dataclass

from vepm.graph.model import Graph
from vepm.query.engine import QueryEngine


@dataclass(frozen=True)
class RiskFinding:
    """A single posture risk with severity and context."""

    id: str
    severity: str
    title: str
    detail: str
    node_ids: tuple[str, ...] = ()


def score_graph(graph: Graph) -> list[RiskFinding]:
    """Evaluate baseline risk checks against ``graph``.

    Current checks are intentionally minimal scaffolding:
    - empty posture (no policies)
    - presence of a root-like policy name
    """
    findings: list[RiskFinding] = []
    query = QueryEngine(graph)
    policies = query.by_kind("policy")

    if not policies:
        findings.append(
            RiskFinding(
                id="no-policies",
                severity="medium",
                title="No policies discovered",
                detail="The posture snapshot contains no ACL policies.",
            )
        )

    for policy in policies:
        name = policy.id.removeprefix("policy:")
        if name == "root":
            findings.append(
                RiskFinding(
                    id="root-policy-present",
                    severity="high",
                    title="Root policy present in snapshot",
                    detail="A policy named 'root' was collected; review usage carefully.",
                    node_ids=(policy.id,),
                )
            )

    return findings
