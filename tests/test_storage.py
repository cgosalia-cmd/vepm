"""Tests for local posture snapshot persistence."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from vepm.models import (
    AuthMethod,
    AuthMethodType,
    Identity,
    IdentityKind,
    Policy,
    PostureSnapshot,
    SecretEngineType,
    SecretKind,
    SecretPath,
)
from vepm.storage.local import LocalSnapshotStore, vault_id_for


def _sample_snapshot() -> PostureSnapshot:
    return PostureSnapshot(
        address="http://127.0.0.1:8200",
        namespace=None,
        collected_at=datetime(2026, 8, 10, 9, 6, 0, tzinfo=UTC),
        policies=[Policy(name="dev-read", rules='path "secret/dev/*" { capabilities = ["read"] }')],
        auth_methods=[AuthMethod(path="userpass", type=AuthMethodType.USERPASS)],
        identities=[Identity(name="alice", kind=IdentityKind.ENTITY, policies=["dev-read"])],
        secret_paths=[
            SecretPath(
                mount="secret/prod",
                path="payments/stripe",
                engine_type=SecretEngineType.KV,
                kind=SecretKind.STATIC,
                version=2,
            )
        ],
    )


def test_vault_id_stable() -> None:
    assert vault_id_for("http://127.0.0.1:8200") == vault_id_for("http://127.0.0.1:8200/")
    assert vault_id_for("http://a", "ns1") != vault_id_for("http://a", "ns2")


def test_save_and_load_latest(tmp_path: Path) -> None:
    store = LocalSnapshotStore(tmp_path)
    snap = _sample_snapshot()
    path = store.save(snap)
    assert path.is_file()
    assert path.name == "20260810T090600Z.json"

    vid = vault_id_for(snap.address, snap.namespace)
    loaded = store.load_latest(vid)
    assert loaded is not None
    assert loaded.address == snap.address
    assert [p.name for p in loaded.policies] == ["dev-read"]
    assert loaded.secret_paths[0].logical_path == "secret/prod/data/payments/stripe"
    assert store.list_snapshots(vid) == ["20260810T090600Z.json"]
    assert store.load(vid, "20260810T090600Z").identities[0].name == "alice"
