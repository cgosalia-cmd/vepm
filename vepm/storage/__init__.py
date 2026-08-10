"""Local (and later pluggable) persistence for posture snapshots."""

from vepm.storage.local import LocalSnapshotStore, vault_id_for

__all__ = ["LocalSnapshotStore", "vault_id_for"]
