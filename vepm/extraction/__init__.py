"""Vault data extraction: policies, identities, mounts, and auth methods."""

from vepm.extraction.client import VaultClient
from vepm.extraction.collector import collect_posture

__all__ = ["VaultClient", "collect_posture"]
