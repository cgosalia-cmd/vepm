"""Collect Vault posture snapshots used to build the analysis graph."""

from __future__ import annotations

from typing import Any

from vepm.extraction.client import VaultClient


def collect_posture(client: VaultClient) -> dict[str, Any]:
    """Gather policies, auth methods, and mounts from ``client``.

    Returns a normalized posture document ready for graph construction.
    """
    return {
        "address": client.address,
        "namespace": client.namespace,
        "policies": [
            client.read_policy(name) for name in client.list_policies()
        ],
        "auth_methods": client.list_auth_methods(),
        "secret_engines": client.list_secret_engines(),
    }
