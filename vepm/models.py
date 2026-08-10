"""Pydantic domain models for Vault posture entities.

Shapes mirror the local seed configuration in ``scripts/seed_vault.py``
(auth mounts, ACL policies, KV static paths, database dynamic cred paths,
and identity entities/groups).
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, computed_field


class Capability(StrEnum):
    """ACL capabilities that appear in Vault policy path rules."""

    CREATE = "create"
    READ = "read"
    UPDATE = "update"
    PATCH = "patch"
    DELETE = "delete"
    LIST = "list"
    SUDO = "sudo"
    DENY = "deny"


class AuthMethodType(StrEnum):
    """Auth backends used by the local Vault seed (no external IdP required)."""

    USERPASS = "userpass"
    APPROLE = "approle"
    TOKEN = "token"
    CERT = "cert"


class IdentityKind(StrEnum):
    """Vault identity object kinds."""

    ENTITY = "entity"
    GROUP = "group"


class SecretEngineType(StrEnum):
    """Secret engine types VEPM currently models."""

    KV = "kv"
    DATABASE = "database"


class SecretKind(StrEnum):
    """Whether a path yields a stored secret or ephemeral credentials."""

    STATIC = "static"
    DYNAMIC = "dynamic"


class PolicyPathRule(BaseModel):
    """One ``path \"...\" { capabilities = [...] }`` stanza from an ACL policy."""

    model_config = ConfigDict(extra="forbid")

    path: str = Field(..., description="Vault path pattern, e.g. secret/prod/data/*.")
    capabilities: list[Capability] = Field(default_factory=list)


class Policy(BaseModel):
    """Named ACL policy (raw HCL plus optional parsed path rules).

    Seed examples: ``admin-superuser``, ``prod-payments-read``, ``ci-readonly``.
    """

    model_config = ConfigDict(extra="forbid")

    name: str
    rules: str = Field("", description="Raw HCL policy document.")
    path_rules: list[PolicyPathRule] = Field(
        default_factory=list,
        description="Parsed path stanzas when available; empty if not yet parsed.",
    )

    @computed_field  # type: ignore[prop-decorator]
    @property
    def is_wildcard(self) -> bool:
        """True if any rule grants access on ``*`` or a broad ``secret/*`` path."""
        for rule in self.path_rules:
            if rule.path in {"*", "secret/*", "+/data/*", "+/metadata/*"}:
                return True
            if rule.path.endswith("/*") and rule.path.count("/") <= 1:
                return True
        return '"*"' in self.rules or 'path "*"' in self.rules


class AuthRole(BaseModel):
    """Role or user bound to an auth method mount.

    Covers userpass users, AppRole roles, token roles, and cert roles from the seed.
    """

    model_config = ConfigDict(extra="forbid")

    name: str
    policies: list[str] = Field(
        default_factory=list,
        description="Token/ACL policies attached to this role or user.",
    )
    token_ttl: str | None = None
    token_max_ttl: str | None = None
    secret_id_ttl: str | None = None
    orphan: bool | None = None
    renewable: bool | None = None
    metadata: dict[str, str] = Field(default_factory=dict)


class AuthMethod(BaseModel):
    """Enabled auth method mount (e.g. ``userpass/``, ``approle/``, ``cert/``)."""

    model_config = ConfigDict(extra="forbid")

    path: str = Field(..., description="Mount path without required trailing slash.")
    type: AuthMethodType
    accessor: str | None = None
    description: str | None = None
    roles: list[AuthRole] = Field(
        default_factory=list,
        description="Users/roles configured on this mount.",
    )
    options: dict[str, Any] = Field(default_factory=dict)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def mount_path(self) -> str:
        """Canonical mount key as returned by ``sys/auth`` (trailing slash)."""
        return self.path if self.path.endswith("/") else f"{self.path}/"


class EntityAlias(BaseModel):
    """Identity entity alias linking an auth principal to a canonical entity."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., description="Alias name on the auth mount (e.g. username).")
    mount_accessor: str
    mount_path: str | None = None
    mount_type: AuthMethodType | None = None
    alias_id: str | None = None


class Identity(BaseModel):
    """Vault identity entity or group and its attached policies.

    Seed examples: entities ``alice`` / ``breakglass-admin``, groups
    ``developers`` / ``platform-admins``.
    """

    model_config = ConfigDict(extra="forbid")

    name: str
    kind: IdentityKind = IdentityKind.ENTITY
    id: str | None = Field(None, description="Vault identity UUID when known.")
    policies: list[str] = Field(default_factory=list)
    metadata: dict[str, str] = Field(default_factory=dict)
    aliases: list[EntityAlias] = Field(
        default_factory=list,
        description="Auth aliases for entities; unused for groups.",
    )
    member_entity_ids: list[str] = Field(
        default_factory=list,
        description="Member entity IDs when kind is group.",
    )
    member_names: list[str] = Field(
        default_factory=list,
        description="Optional human-readable member names from seed/config.",
    )
    group_type: str | None = Field(
        None,
        description="Vault group type (``internal`` / ``external``); groups only.",
    )

    @computed_field  # type: ignore[prop-decorator]
    @property
    def is_over_permissioned(self) -> bool:
        """Heuristic used by the local seed's breakglass / admin scenarios."""
        if self.metadata.get("risk") == "over-permissioned":
            return True
        risky = {"admin-superuser", "secrets-wildcard", "sys-admin", "identity-admin"}
        return len(risky.intersection(self.policies)) >= 2


class DatabaseRole(BaseModel):
    """Role on a database secrets engine that mints dynamic credentials.

    Seed examples: ``readonly``, ``readwrite``, ``payments-ro`` on mount ``database/``.
    """

    model_config = ConfigDict(extra="forbid")

    name: str
    connection: str = Field(..., description="Database connection name, e.g. postgres.")
    default_ttl: str | None = None
    max_ttl: str | None = None
    creation_statements: list[str] = Field(default_factory=list)


class SecretPath(BaseModel):
    """A secret location under a mounted secrets engine.

    Static (KV-v2) seed example: mount ``secret/prod``, path ``payments/stripe``
    → ``secret/prod/data/payments/stripe``.

    Dynamic (database) seed example: mount ``database``, role ``readonly``
    → ``database/creds/readonly``.
    """

    model_config = ConfigDict(extra="forbid")

    mount: str = Field(..., description="Secrets engine mount, e.g. secret/prod or database.")
    path: str = Field(
        ...,
        description="Path within the mount (KV secret path, or role name for dynamic creds).",
    )
    engine_type: SecretEngineType = SecretEngineType.KV
    kind: SecretKind = SecretKind.STATIC
    version: int | None = Field(
        2,
        description="KV engine version when engine_type is kv; unused for database.",
    )
    role: str | None = Field(
        None,
        description="Database role name for dynamic credential paths.",
    )
    connection: str | None = Field(
        None,
        description="Database connection name when engine_type is database.",
    )
    keys: list[str] = Field(
        default_factory=list,
        description="Optional known data keys for static secrets (values are not stored).",
    )

    @computed_field  # type: ignore[prop-decorator]
    @property
    def mount_path(self) -> str:
        """Mount with trailing slash."""
        return self.mount if self.mount.endswith("/") else f"{self.mount}/"

    @computed_field  # type: ignore[prop-decorator]
    @property
    def logical_path(self) -> str:
        """API path used to read the secret or mint dynamic credentials."""
        mount = self.mount.rstrip("/")
        if self.engine_type is SecretEngineType.DATABASE or self.kind is SecretKind.DYNAMIC:
            role = self.role or self.path.lstrip("/")
            return f"{mount}/creds/{role}"
        secret = self.path.lstrip("/")
        if self.engine_type is SecretEngineType.KV and self.version == 2:
            return f"{mount}/data/{secret}"
        return f"{mount}/{secret}"


class PostureSnapshot(BaseModel):
    """Point-in-time Vault posture captured for analysis and local diffing."""

    model_config = ConfigDict(extra="forbid")

    address: str
    namespace: str | None = None
    collected_at: datetime
    policies: list[Policy] = Field(default_factory=list)
    auth_methods: list[AuthMethod] = Field(default_factory=list)
    identities: list[Identity] = Field(default_factory=list)
    secret_paths: list[SecretPath] = Field(default_factory=list)
    database_roles: list[DatabaseRole] = Field(default_factory=list)
    truncated: bool = Field(
        False,
        description="True when a crawl hit a safety cap (depth/paths) and may be incomplete.",
    )
    warnings: list[str] = Field(default_factory=list)
