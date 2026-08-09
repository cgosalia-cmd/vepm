"""Thin wrapper around the Vault HTTP API via hvac."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass
class VaultClient:
    """Connection settings and read helpers for a Vault cluster."""

    address: str
    token: str | None = None
    namespace: str | None = None

    def list_policies(self) -> list[str]:
        """Return policy names. Stub until live Vault integration is wired."""
        return []

    def read_policy(self, name: str) -> dict[str, Any]:
        """Return ACL policy rules for ``name``."""
        return {"name": name, "rules": ""}

    def list_auth_methods(self) -> dict[str, Any]:
        """Return enabled auth methods keyed by mount path."""
        return {}

    def list_secret_engines(self) -> dict[str, Any]:
        """Return enabled secret engines keyed by mount path."""
        return {}
