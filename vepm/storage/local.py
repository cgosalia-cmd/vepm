"""Filesystem-backed posture snapshot store under ``~/.vepm`` (or ``VEPM_HOME``)."""

from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path

from vepm.models import PostureSnapshot

_SNAPSHOT_NAME_RE = re.compile(r"^\d{8}T\d{6}Z\.json$")


def default_data_dir() -> Path:
    """Root directory for VEPM local state."""
    override = os.environ.get("VEPM_HOME")
    if override:
        return Path(override).expanduser()
    return Path.home() / ".vepm"


def vault_id_for(address: str, namespace: str | None = None) -> str:
    """Stable short id for a Vault address (+ optional namespace)."""
    key = f"{address.rstrip('/')}|{namespace or ''}"
    return hashlib.sha256(key.encode()).hexdigest()[:12]


class LocalSnapshotStore:
    """Save/load :class:`PostureSnapshot` JSON files on disk.

    Layout::

        {root}/
          {vault_id}/
            snapshots/
              20260810T090600Z.json
            latest.json
    """

    def __init__(self, root: Path | str | None = None) -> None:
        self.root = Path(root) if root is not None else default_data_dir()

    def vault_dir(self, vault_id: str) -> Path:
        return self.root / vault_id

    def snapshots_dir(self, vault_id: str) -> Path:
        return self.vault_dir(vault_id) / "snapshots"

    def save(self, snapshot: PostureSnapshot, *, vault_id: str | None = None) -> Path:
        """Persist ``snapshot`` and update ``latest.json``. Returns the timestamped path."""
        vid = vault_id or vault_id_for(snapshot.address, snapshot.namespace)
        snap_dir = self.snapshots_dir(vid)
        snap_dir.mkdir(parents=True, exist_ok=True)
        self.root.mkdir(parents=True, exist_ok=True)
        _ensure_private_dir(self.root)
        _ensure_private_dir(self.vault_dir(vid))
        _ensure_private_dir(snap_dir)

        collected = snapshot.collected_at
        if collected.tzinfo is None:
            collected = collected.replace(tzinfo=UTC)
        else:
            collected = collected.astimezone(UTC)
        name = collected.strftime("%Y%m%dT%H%M%SZ") + ".json"
        path = snap_dir / name
        payload = snapshot.model_dump(mode="json", exclude_computed_fields=True)
        _write_json(path, payload)
        _write_json(self.vault_dir(vid) / "latest.json", payload)
        return path

    def load_latest(self, vault_id: str) -> PostureSnapshot | None:
        latest = self.vault_dir(vault_id) / "latest.json"
        if not latest.is_file():
            return None
        return self._read(latest)

    def list_snapshots(self, vault_id: str) -> list[str]:
        """Return snapshot filenames (newest last)."""
        snap_dir = self.snapshots_dir(vault_id)
        if not snap_dir.is_dir():
            return []
        names = [
            p.name
            for p in snap_dir.iterdir()
            if p.is_file() and _SNAPSHOT_NAME_RE.match(p.name)
        ]
        return sorted(names)

    def load(self, vault_id: str, snapshot_name: str) -> PostureSnapshot:
        """Load a specific snapshot by filename (with or without ``.json``)."""
        name = snapshot_name if snapshot_name.endswith(".json") else f"{snapshot_name}.json"
        path = self.snapshots_dir(vault_id) / name
        if not path.is_file():
            raise FileNotFoundError(f"Snapshot not found: {path}")
        return self._read(path)

    def _read(self, path: Path) -> PostureSnapshot:
        with path.open(encoding="utf-8") as fh:
            data = json.load(fh)
        return PostureSnapshot.model_validate(data)


def _write_json(path: Path, payload: dict) -> None:
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    path.write_text(text, encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass


def _ensure_private_dir(path: Path) -> None:
    try:
        path.chmod(0o700)
    except OSError:
        pass


def snapshot_timestamp() -> datetime:
    """UTC timestamp used when creating a new posture snapshot."""
    return datetime.now(UTC)
