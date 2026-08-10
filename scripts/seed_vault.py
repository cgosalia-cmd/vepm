#!/usr/bin/env python3
"""Seed a local Vault with realistic posture data for VEPM development.

Creates auth methods, ACL policies (wide and tight), KV-v2 mounts, sample
static secrets, a database secrets engine with dynamic credential roles, and
identity entities/groups — including an intentionally over-permissioned identity.

The database engine is configured with verify_connection=False so seeding works
without a live Postgres; roles and path patterns are still present for posture
modeling (credential minting will not succeed until a real DB is attached).

Usage:
  export VAULT_ADDR=http://127.0.0.1:8200
  export VAULT_TOKEN=root
  python scripts/seed_vault.py
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import hvac
from hvac.exceptions import InvalidPath, InvalidRequest

DEFAULT_ADDR = "http://127.0.0.1:8200"
DEFAULT_TOKEN = "root"

# ---------------------------------------------------------------------------
# Policies: mix of deliberately wide-open and tightly scoped ACLs
# ---------------------------------------------------------------------------

POLICIES: dict[str, str] = {
    # --- wide open / risky ---
    "admin-superuser": """\
path "*" {
  capabilities = ["create", "read", "update", "delete", "list", "sudo"]
}
""",
    "secrets-wildcard": """\
path "secret/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}
path "secret/dev/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}
path "secret/prod/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}
path "secret/staging/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}
path "secret/shared/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}
""",
    "sys-admin": """\
path "sys/*" {
  capabilities = ["create", "read", "update", "delete", "list", "sudo"]
}
""",
    "identity-admin": """\
path "identity/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}
path "sys/auth/*" {
  capabilities = ["create", "read", "update", "delete", "list", "sudo"]
}
""",
    "kv-root-write": """\
path "+/data/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}
path "+/metadata/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}
""",
    # --- environment / mount scoped ---
    "dev-read": """\
path "secret/dev/data/*" {
  capabilities = ["read", "list"]
}
path "secret/dev/metadata/*" {
  capabilities = ["read", "list"]
}
""",
    "dev-write": """\
path "secret/dev/data/*" {
  capabilities = ["create", "read", "update", "list"]
}
path "secret/dev/metadata/*" {
  capabilities = ["read", "list", "delete"]
}
""",
    "staging-read": """\
path "secret/staging/data/*" {
  capabilities = ["read", "list"]
}
path "secret/staging/metadata/*" {
  capabilities = ["read", "list"]
}
""",
    "staging-write": """\
path "secret/staging/data/*" {
  capabilities = ["create", "read", "update", "list"]
}
path "secret/staging/metadata/*" {
  capabilities = ["read", "list"]
}
""",
    "prod-read": """\
path "secret/prod/data/*" {
  capabilities = ["read", "list"]
}
path "secret/prod/metadata/*" {
  capabilities = ["read", "list"]
}
""",
    "prod-payments-read": """\
path "secret/prod/data/payments/*" {
  capabilities = ["read", "list"]
}
path "secret/prod/metadata/payments/*" {
  capabilities = ["list"]
}
""",
    "prod-payments-write": """\
path "secret/prod/data/payments/*" {
  capabilities = ["create", "read", "update", "list"]
}
path "secret/prod/metadata/payments/*" {
  capabilities = ["read", "list"]
}
""",
    "shared-read": """\
path "secret/shared/data/*" {
  capabilities = ["read", "list"]
}
path "secret/shared/metadata/*" {
  capabilities = ["read", "list"]
}
""",
    # --- app / persona scoped ---
    "app-api-read": """\
path "secret/prod/data/api/*" {
  capabilities = ["read"]
}
path "secret/staging/data/api/*" {
  capabilities = ["read"]
}
""",
    "app-worker-read": """\
path "secret/prod/data/worker/*" {
  capabilities = ["read"]
}
path "secret/dev/data/worker/*" {
  capabilities = ["read", "list"]
}
""",
    "ci-readonly": """\
path "secret/+/data/ci/*" {
  capabilities = ["read", "list"]
}
path "secret/+/metadata/ci/*" {
  capabilities = ["list"]
}
""",
    "db-creds-read": """\
path "secret/prod/data/database/*" {
  capabilities = ["read"]
}
path "secret/staging/data/database/*" {
  capabilities = ["read"]
}
""",
    # --- dynamic database credential paths ---
    "db-readonly-creds": """\
path "database/creds/readonly" {
  capabilities = ["read"]
}
path "database/roles/readonly" {
  capabilities = ["read"]
}
""",
    "db-readwrite-creds": """\
path "database/creds/readwrite" {
  capabilities = ["read"]
}
path "database/roles/readwrite" {
  capabilities = ["read"]
}
""",
    "db-payments-creds": """\
path "database/creds/payments-ro" {
  capabilities = ["read"]
}
path "database/roles/payments-ro" {
  capabilities = ["read"]
}
""",
    "db-creds-wildcard": """\
# Intentionally broad dynamic-cred access for risk findings.
path "database/creds/*" {
  capabilities = ["read", "list"]
}
path "database/roles/*" {
  capabilities = ["read", "list"]
}
""",
    "breakglass-ops": """\
# Intentionally broad "emergency" policy used by the over-permissioned identity.
path "secret/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}
path "database/creds/*" {
  capabilities = ["read", "list"]
}
path "sys/policies/*" {
  capabilities = ["read", "list"]
}
path "sys/auth" {
  capabilities = ["read", "list"]
}
path "identity/entity/*" {
  capabilities = ["read", "list"]
}
""",
}

KV_MOUNTS = (
    "secret/dev",
    "secret/prod",
    "secret/staging",
    "secret/shared",
)

SAMPLE_SECRETS: dict[str, dict[str, dict[str, str]]] = {
    "secret/dev": {
        "database/postgres": {"username": "dev_app", "password": "dev-only-password"},
        "worker/config": {"queue": "dev-jobs", "replicas": "1"},
        "ci/token": {"token": "ci-dev-token"},
    },
    "secret/staging": {
        "database/postgres": {"username": "stg_app", "password": "stg-password"},
        "api/config": {"base_url": "https://staging.example.com"},
        "ci/token": {"token": "ci-staging-token"},
    },
    "secret/prod": {
        "database/postgres": {"username": "prod_app", "password": "prod-password"},
        "payments/stripe": {"api_key": "sk_live_example"},
        "api/config": {"base_url": "https://api.example.com"},
        "worker/config": {"queue": "prod-jobs", "replicas": "3"},
        "ci/token": {"token": "ci-prod-token"},
    },
    "secret/shared": {
        "certs/ca": {"pem": "-----BEGIN CERTIFICATE-----\nSHARED-CA\n-----END CERTIFICATE-----"},
        "ci/shared": {"note": "shared ci material"},
    },
}

# Database secrets engine (dynamic creds). Connection is not verified at seed time.
DB_MOUNT = "database"
DB_CONNECTION_NAME = "postgres"
DB_CONNECTION_URL = (
    "postgresql://{{username}}:{{password}}@127.0.0.1:5432/vepm?sslmode=disable"
)
DB_ROLES: dict[str, dict[str, Any]] = {
    "readonly": {
        "default_ttl": "1h",
        "max_ttl": "24h",
        "creation_statements": [
            "CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' "
            "VALID UNTIL '{{expiration}}';",
            "GRANT SELECT ON ALL TABLES IN SCHEMA public TO \"{{name}}\";",
        ],
    },
    "readwrite": {
        "default_ttl": "30m",
        "max_ttl": "8h",
        "creation_statements": [
            "CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' "
            "VALID UNTIL '{{expiration}}';",
            "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public "
            "TO \"{{name}}\";",
        ],
    },
    "payments-ro": {
        "default_ttl": "15m",
        "max_ttl": "1h",
        "creation_statements": [
            "CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' "
            "VALID UNTIL '{{expiration}}';",
            "GRANT SELECT ON ALL TABLES IN SCHEMA public TO \"{{name}}\";",
        ],
    },
}


def _log(msg: str) -> None:
    print(msg)


def connect(addr: str, token: str) -> hvac.Client:
    client = hvac.Client(url=addr, token=token)
    if not client.is_authenticated():
        raise SystemExit(f"Vault auth failed for {addr} (check VAULT_TOKEN)")
    if client.sys.is_sealed():
        raise SystemExit("Vault is sealed; unseal before seeding")
    return client


def ensure_auth_method(client: hvac.Client, method_type: str, path: str) -> None:
    methods = client.sys.list_auth_methods().get("data", {})
    mount = path if path.endswith("/") else f"{path}/"
    if mount in methods:
        _log(f"  auth already enabled: {mount} ({method_type})")
        return
    client.sys.enable_auth_method(method_type=method_type, path=path)
    _log(f"  enabled auth: {mount} ({method_type})")


def ensure_kv_v2(client: hvac.Client, path: str) -> None:
    mounts = client.sys.list_mounted_secrets_engines().get("data", {})
    mount = path if path.endswith("/") else f"{path}/"
    if mount in mounts:
        _log(f"  kv-v2 already mounted: {mount}")
        return
    client.sys.enable_secrets_engine(
        backend_type="kv",
        path=path,
        options={"version": "2"},
    )
    _log(f"  mounted kv-v2: {mount}")


def _clear_conflicting_secret_mount(client: hvac.Client) -> None:
    """Remove bare `secret/` so nested mounts like `secret/dev` can be enabled."""
    mounts = client.sys.list_mounted_secrets_engines().get("data", {})
    if "secret/" not in mounts:
        return
    # Nested paths such as secret/dev collide with an existing secret/ mount.
    _log("  disabling conflicting mount secret/ (needed for secret/dev, secret/prod, ...)")
    client.sys.disable_secrets_engine(path="secret")


def write_policies(client: hvac.Client) -> None:
    _log(f"Writing {len(POLICIES)} policies...")
    for name, rules in POLICIES.items():
        client.sys.create_or_update_policy(name=name, policy=rules)
        _log(f"  policy: {name}")


def seed_kv_mounts(client: hvac.Client) -> None:
    _log("Ensuring KV-v2 mounts...")
    _clear_conflicting_secret_mount(client)
    for path in KV_MOUNTS:
        ensure_kv_v2(client, path)

    _log("Writing sample secrets...")
    for mount, secrets in SAMPLE_SECRETS.items():
        for secret_path, data in secrets.items():
            client.secrets.kv.v2.create_or_update_secret(
                path=secret_path,
                secret=data,
                mount_point=mount,
            )
            _log(f"  secret: {mount}/data/{secret_path}")


def ensure_database_mount(client: hvac.Client, path: str = DB_MOUNT) -> None:
    mounts = client.sys.list_mounted_secrets_engines().get("data", {})
    mount = path if path.endswith("/") else f"{path}/"
    if mount in mounts:
        _log(f"  database already mounted: {mount}")
        return
    client.sys.enable_secrets_engine(backend_type="database", path=path)
    _log(f"  mounted database: {mount}")


def seed_database_engine(client: hvac.Client) -> list[str]:
    """Mount database engine and create roles without requiring a live DB."""
    _log("Configuring database secrets engine (verify_connection=False)...")
    ensure_database_mount(client, DB_MOUNT)

    role_names = list(DB_ROLES)
    client.secrets.database.configure(
        name=DB_CONNECTION_NAME,
        plugin_name="postgresql-database-plugin",
        connection_url=DB_CONNECTION_URL,
        allowed_roles=role_names,
        username="vault",
        password="vault-password",
        verify_connection=False,
        mount_point=DB_MOUNT,
    )
    _log(f"  connection: {DB_CONNECTION_NAME} (verification skipped)")

    for role_name, spec in DB_ROLES.items():
        client.secrets.database.create_role(
            name=role_name,
            db_name=DB_CONNECTION_NAME,
            creation_statements=spec["creation_statements"],
            default_ttl=spec["default_ttl"],
            max_ttl=spec["max_ttl"],
            mount_point=DB_MOUNT,
        )
        _log(f"  db role: {role_name} -> {DB_MOUNT}/creds/{role_name}")
    return role_names


def seed_userpass(client: hvac.Client) -> None:
    _log("Configuring userpass auth...")
    ensure_auth_method(client, "userpass", "userpass")

    users = {
        "alice": {
            "password": "alice-password",
            "policies": ["dev-write", "shared-read"],
        },
        "bob": {
            "password": "bob-password",
            "policies": ["prod-payments-read", "staging-read", "db-payments-creds"],
        },
        "carol": {
            "password": "carol-password",
            "policies": ["ci-readonly", "shared-read"],
        },
        # Over-permissioned human login (also mirrored on an identity entity).
        "breakglass": {
            "password": "breakglass-password",
            "policies": ["admin-superuser", "secrets-wildcard", "breakglass-ops"],
        },
    }
    for username, spec in users.items():
        client.auth.userpass.create_or_update_user(
            username=username,
            password=spec["password"],
            policies=spec["policies"],
        )
        _log(f"  userpass user: {username} -> {', '.join(spec['policies'])}")


def seed_approle(client: hvac.Client) -> dict[str, dict[str, str]]:
    _log("Configuring AppRole auth...")
    ensure_auth_method(client, "approle", "approle")

    roles = {
        "api-service": {
            "token_policies": ["app-api-read", "shared-read"],
            "token_ttl": "1h",
            "token_max_ttl": "4h",
            "secret_id_ttl": "24h",
        },
        "worker-service": {
            "token_policies": ["app-worker-read", "dev-read"],
            "token_ttl": "1h",
            "token_max_ttl": "4h",
            "secret_id_ttl": "24h",
        },
        "payments-service": {
            "token_policies": ["prod-payments-read", "db-creds-read", "db-payments-creds"],
            "token_ttl": "30m",
            "token_max_ttl": "2h",
            "secret_id_ttl": "12h",
        },
        # Over-broad machine role for risk findings.
        "legacy-monolith": {
            "token_policies": ["secrets-wildcard", "kv-root-write", "db-creds-wildcard"],
            "token_ttl": "8h",
            "token_max_ttl": "24h",
            "secret_id_ttl": "168h",
        },
    }

    credentials: dict[str, dict[str, str]] = {}
    for role_name, spec in roles.items():
        client.auth.approle.create_or_update_approle(role_name=role_name, **spec)
        role_id = client.auth.approle.read_role_id(role_name=role_name)["data"]["role_id"]
        secret = client.auth.approle.generate_secret_id(role_name=role_name)
        secret_id = secret["data"]["secret_id"]
        credentials[role_name] = {"role_id": role_id, "secret_id": secret_id}
        _log(f"  approle: {role_name} -> {', '.join(spec['token_policies'])}")
    return credentials


def seed_token_roles(client: hvac.Client) -> None:
    """Configure named token roles on the built-in token auth method."""
    _log("Configuring token auth roles...")
    roles = {
        "ci-job": {
            "allowed_policies": ["ci-readonly", "shared-read"],
            "orphan": True,
            "renewable": True,
            "token_period": "30m",
        },
        "human-session": {
            "allowed_policies": ["dev-read", "staging-read", "shared-read"],
            "orphan": False,
            "renewable": True,
            "token_explicit_max_ttl": "8h",
        },
        "emergency-admin": {
            "allowed_policies": ["admin-superuser", "sys-admin", "breakglass-ops"],
            "orphan": True,
            "renewable": False,
            "token_explicit_max_ttl": "15m",
        },
    }
    for role_name, spec in roles.items():
        client.auth.token.create_or_update_role(role_name=role_name, **spec)
        _log(f"  token role: {role_name}")


def _openssl(*args: str) -> None:
    subprocess.run(["openssl", *args], check=True, capture_output=True)


def seed_cert_auth(client: hvac.Client) -> Path:
    """Enable cert auth with a locally generated CA (no external infra)."""
    _log("Configuring cert auth...")
    ensure_auth_method(client, "cert", "cert")

    cert_dir = Path(tempfile.mkdtemp(prefix="vepm-vault-cert-"))
    ca_key = cert_dir / "ca.key"
    ca_crt = cert_dir / "ca.crt"
    client_key = cert_dir / "client.key"
    client_csr = cert_dir / "client.csr"
    client_crt = cert_dir / "client.crt"

    _openssl(
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        str(ca_key),
        "-out",
        str(ca_crt),
        "-days",
        "3650",
        "-subj",
        "/CN=VEPM Local Vault CA",
    )
    _openssl(
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        str(client_key),
        "-out",
        str(client_csr),
        "-subj",
        "/CN=vepm-cert-client",
    )
    _openssl(
        "x509",
        "-req",
        "-in",
        str(client_csr),
        "-CA",
        str(ca_crt),
        "-CAkey",
        str(ca_key),
        "-CAcreateserial",
        "-out",
        str(client_crt),
        "-days",
        "365",
    )

    ca_pem = ca_crt.read_text()
    client.auth.cert.create_ca_certificate_role(
        name="vepm-client",
        certificate=ca_pem,
        token_policies=["shared-read", "ci-readonly"],
        token_ttl="1h",
        token_max_ttl="4h",
    )
    _log(f"  cert role: vepm-client (CA material under {cert_dir})")
    return cert_dir


def _auth_accessor(client: hvac.Client, mount_path: str) -> str:
    methods = client.sys.list_auth_methods().get("data", {})
    key = mount_path if mount_path.endswith("/") else f"{mount_path}/"
    return methods[key]["accessor"]


def _upsert_entity(
    client: hvac.Client,
    name: str,
    policies: list[str],
    metadata: dict[str, str] | None = None,
) -> str:
    client.secrets.identity.create_or_update_entity_by_name(
        name=name,
        policies=policies,
        metadata=metadata or {},
    )
    entity = client.secrets.identity.read_entity_by_name(name=name)
    return entity["data"]["id"]


def _ensure_entity_alias(
    client: hvac.Client,
    *,
    name: str,
    canonical_id: str,
    mount_accessor: str,
) -> None:
    """Create an entity alias if one with this name/accessor does not exist."""
    try:
        existing = client.secrets.identity.list_entity_aliases()
        keys = (existing or {}).get("data", {}).get("keys") or []
        for alias_id in keys:
            alias = client.secrets.identity.read_entity_alias(alias_id=alias_id)
            data = alias["data"]
            if data.get("name") == name and data.get("mount_accessor") == mount_accessor:
                if data.get("canonical_id") != canonical_id:
                    client.secrets.identity.update_entity_alias(
                        alias_id=alias_id,
                        name=name,
                        canonical_id=canonical_id,
                        mount_accessor=mount_accessor,
                    )
                return
    except InvalidPath:
        pass

    client.secrets.identity.create_or_update_entity_alias(
        name=name,
        canonical_id=canonical_id,
        mount_accessor=mount_accessor,
    )


def seed_identities(client: hvac.Client) -> None:
    _log("Creating identity entities and groups...")
    userpass_accessor = _auth_accessor(client, "userpass")

    entities: dict[str, dict[str, Any]] = {
        "alice": {
            "policies": ["dev-write", "shared-read"],
            "metadata": {"team": "platform", "role": "developer"},
            "alias": "alice",
        },
        "bob": {
            "policies": ["prod-payments-read", "staging-read", "db-payments-creds"],
            "metadata": {"team": "payments", "role": "engineer"},
            "alias": "bob",
        },
        "carol": {
            "policies": ["ci-readonly"],
            "metadata": {"team": "ci", "role": "automation"},
            "alias": "carol",
        },
        # Clearly over-permissioned identity for risk detection.
        "breakglass-admin": {
            "policies": [
                "admin-superuser",
                "secrets-wildcard",
                "sys-admin",
                "identity-admin",
                "breakglass-ops",
            ],
            "metadata": {
                "team": "security",
                "role": "breakglass",
                "risk": "over-permissioned",
            },
            "alias": "breakglass",
        },
    }

    entity_ids: dict[str, str] = {}
    for name, spec in entities.items():
        entity_id = _upsert_entity(
            client,
            name=name,
            policies=spec["policies"],
            metadata=spec["metadata"],
        )
        entity_ids[name] = entity_id
        _ensure_entity_alias(
            client,
            name=spec["alias"],
            canonical_id=entity_id,
            mount_accessor=userpass_accessor,
        )
        _log(f"  entity: {name} -> {', '.join(spec['policies'])}")

    groups = {
        "developers": {
            "policies": ["dev-read", "staging-read", "shared-read"],
            "members": ["alice", "carol"],
            "metadata": {"kind": "team"},
        },
        "payments-team": {
            "policies": ["prod-payments-read", "db-creds-read", "db-payments-creds"],
            "members": ["bob"],
            "metadata": {"kind": "team"},
        },
        "platform-admins": {
            # Group also over-scoped for analysis scenarios.
            "policies": [
                "admin-superuser",
                "sys-admin",
                "secrets-wildcard",
                "db-creds-wildcard",
            ],
            "members": ["breakglass-admin"],
            "metadata": {"kind": "admin", "risk": "over-permissioned"},
        },
    }

    for group_name, spec in groups.items():
        member_ids = [entity_ids[m] for m in spec["members"]]
        client.secrets.identity.create_or_update_group_by_name(
            name=group_name,
            group_type="internal",
            policies=spec["policies"],
            member_entity_ids=member_ids,
            metadata=spec["metadata"],
        )
        _log(
            f"  group: {group_name} members={','.join(spec['members'])} "
            f"policies={','.join(spec['policies'])}"
        )


def summarize(
    client: hvac.Client,
    approle_creds: dict[str, dict[str, str]],
    db_roles: list[str],
    *,
    show_creds: bool,
) -> None:
    policies = client.sys.list_policies()["data"]["policies"]
    auths = sorted(client.sys.list_auth_methods().get("data", {}))
    mounts = sorted(
        m
        for m in client.sys.list_mounted_secrets_engines().get("data", {})
        if m.startswith("secret") or m.startswith("database")
    )
    try:
        entities = client.secrets.identity.list_entities_by_name()["data"]["keys"]
    except (InvalidPath, InvalidRequest, KeyError):
        entities = []

    seeded = sorted(p for p in policies if p in POLICIES)
    _log("")
    _log("Seed complete.")
    _log(f"  policies ({len(seeded)} seeded): {', '.join(seeded)}")
    _log(f"  auth mounts: {', '.join(auths)}")
    _log(f"  secret mounts: {', '.join(mounts)}")
    if db_roles:
        paths = ", ".join(f"{DB_MOUNT}/creds/{r}" for r in db_roles)
        _log(f"  database roles: {', '.join(db_roles)} ({paths})")
    _log(f"  entities: {', '.join(entities)}")
    if show_creds and approle_creds:
        _log("  AppRole credentials (local only):")
        for role_name, creds in approle_creds.items():
            _log(f"    {role_name}: role_id={creds['role_id']} secret_id={creds['secret_id']}")
    elif approle_creds:
        _log("  AppRole roles created (re-run with --show-creds to print role/secret ids)")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--address",
        default=os.environ.get("VAULT_ADDR", DEFAULT_ADDR),
        help=f"Vault address (default: env VAULT_ADDR or {DEFAULT_ADDR})",
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("VAULT_TOKEN", DEFAULT_TOKEN),
        help="Vault token (default: env VAULT_TOKEN or root)",
    )
    parser.add_argument(
        "--show-creds",
        action="store_true",
        help="Print generated AppRole role_id/secret_id values.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    _log(f"Connecting to {args.address} ...")
    client = connect(args.address, args.token)

    write_policies(client)
    seed_kv_mounts(client)
    db_roles = seed_database_engine(client)
    seed_userpass(client)
    approle_creds = seed_approle(client)
    seed_token_roles(client)
    seed_cert_auth(client)
    seed_identities(client)
    summarize(client, approle_creds, db_roles, show_creds=args.show_creds)
    return 0


if __name__ == "__main__":
    sys.exit(main())
