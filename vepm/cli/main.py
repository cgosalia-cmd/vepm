"""VEPM CLI entrypoint."""

from __future__ import annotations

import json
import sys
from importlib.metadata import PackageNotFoundError, version

import click

from vepm.extraction.client import VaultClient
from vepm.extraction.collector import collect_posture
from vepm.graph.builder import build_graph
from vepm.risk.scorer import score_graph


def _package_version() -> str:
    try:
        return version("vepm")
    except PackageNotFoundError:
        return "0.1.0"


@click.group()
@click.version_option(_package_version(), prog_name="vepm")
def cli() -> None:
    """Analyze HashiCorp Vault access policies for security risks."""


@cli.command("version")
def version_cmd() -> None:
    """Print the package version."""
    click.echo(_package_version())


@cli.command("analyze")
@click.option(
    "--address",
    default="http://127.0.0.1:8200",
    show_default=True,
    help="Vault server address.",
)
@click.option("--token", default=None, help="Vault token (optional for stubs).")
@click.option("--namespace", default=None, help="Vault namespace.")
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["text", "json"], case_sensitive=False),
    default="text",
    show_default=True,
)
def analyze_cmd(
    address: str,
    token: str | None,
    namespace: str | None,
    output_format: str,
) -> None:
    """Extract posture, build a graph, and emit risk findings."""
    client = VaultClient(address=address, token=token, namespace=namespace)
    posture = collect_posture(client)
    graph = build_graph(posture)
    findings = score_graph(graph)

    if output_format == "json":
        payload = [
            {
                "id": f.id,
                "severity": f.severity,
                "title": f.title,
                "detail": f.detail,
                "node_ids": list(f.node_ids),
            }
            for f in findings
        ]
        click.echo(json.dumps(payload, indent=2))
        return

    click.echo(f"Nodes: {len(graph.nodes)}  Edges: {len(graph.edges)}")
    if not findings:
        click.echo("No findings.")
        return
    for finding in findings:
        click.echo(f"[{finding.severity}] {finding.title}: {finding.detail}")


def main(argv: list[str] | None = None) -> int:
    """Programmatic entry used by tests."""
    try:
        cli.main(args=argv, standalone_mode=False)
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else (1 if code else 0)
    return 0


if __name__ == "__main__":
    sys.exit(main())
