"""hvac-backed Vault client that returns VEPM Pydantic posture models."""

from __future__ import annotations

import os
import re
from typing import Any

import hvac
from hvac.exceptions import InvalidPath, InvalidRequest

from vepm.models import (
    AuthMethod,
    AuthMethodType,
    AuthRole,
    Capability,
    EntityAlias,
    Identity,
    IdentityKind,
    Policy,
    PolicyPathRule,
)

# Matches ``path "..." { ... capabilities = [ ... ] ... }`` stanzas in ACL HCL.
_PATH_RULE_RE = re.compile(
    r'path\s+"([^"]+)"\s*\{(.*?)\n\}',
    re.DOTALL,
)
_CAPABILITIES_RE = re.compile(r"capabilities\s*=\s*\[([^\]]*)\]", re.DOTALL)
_CAPABILITY_ITEM_RE = re.compile(r'"([^"]+)"')


class VaultClient:
    """Thin wrapper around :class:`hvac.Client` for posture extraction.

    Pulls ACL policies (``sys/policies``), enabled auth mounts (``sys/auth``)
    plus their roles/users, and identity entities/groups (``identity``),
    returning the corresponding Pydantic models from :mod:`vepm.models`.
    """

    def __init__(
        self,
        address: str,
        token: str | None = None,
        namespace: str | None = None,
        *,
        client: hvac.Client | None = None,
    ) -> None:
        self.address = address.rstrip("/")
        self.token = token
        self.namespace = namespace
        if client is not None:
            self._client = client
        else:
            kwargs: dict[str, Any] = {"url": self.address}
            if token is not None:
                kwargs["token"] = token
            if namespace:
                kwargs["namespace"] = namespace
            self._client = hvac.Client(**kwargs)

    @classmethod
    def from_env(
        cls,
        *,
        address: str | None = None,
        token: str | None = None,
        namespace: str | None = None,
    ) -> VaultClient:
        """Build a client from explicit args or ``VAULT_*`` environment variables."""
        return cls(
            address=address or os.environ.get("VAULT_ADDR", "http://127.0.0.1:8200"),
            token=token if token is not None else os.environ.get("VAULT_TOKEN"),
            namespace=namespace if namespace is not None else os.environ.get("VAULT_NAMESPACE"),
        )

    @property
    def raw(self) -> hvac.Client:
        """Underlying hvac client (escape hatch for advanced callers)."""
        return self._client

    def is_authenticated(self) -> bool:
        return bool(self._client.is_authenticated())

    # ------------------------------------------------------------------
    # Public collectors
    # ------------------------------------------------------------------

    def list_policies(self) -> list[Policy]:
        """Return every ACL policy as a :class:`Policy` (with parsed path rules)."""
        names = self._list_keys(self._client.sys.list_policies, key="policies")
        policies: list[Policy] = []
        for name in sorted(names):
            response = self._client.sys.read_policy(name=name)
            data = _response_data(response)
            rules = data.get("rules") or ""
            policies.append(
                Policy(
                    name=data.get("name") or name,
                    rules=rules,
                    path_rules=parse_policy_path_rules(rules),
                )
            )
        return policies

    def list_auth_methods(self) -> list[AuthMethod]:
        """Return enabled auth mounts with nested roles/users."""
        response = self._client.sys.list_auth_methods()
        mounts = _response_data(response)
        methods: list[AuthMethod] = []
        for mount_key, meta in sorted(mounts.items()):
            method_type = _auth_method_type(meta.get("type"))
            if method_type is None:
                continue
            path = mount_key.rstrip("/")
            methods.append(
                AuthMethod(
                    path=path,
                    type=method_type,
                    accessor=meta.get("accessor"),
                    description=meta.get("description") or None,
                    roles=self._list_auth_roles(method_type, path),
                    options=dict(meta.get("options") or {}),
                )
            )
        return methods

    def list_identities(self) -> list[Identity]:
        """Return identity entities and groups as :class:`Identity` models."""
        entities = self._list_entities()
        id_to_name = {entity.id: entity.name for entity in entities if entity.id}
        groups = self._list_groups(id_to_name)
        return [*entities, *groups]

    def pull(self) -> tuple[list[Policy], list[AuthMethod], list[Identity]]:
        """Fetch policies, auth methods, and identities in one call."""
        return self.list_policies(), self.list_auth_methods(), self.list_identities()

    # ------------------------------------------------------------------
    # Auth role/user helpers
    # ------------------------------------------------------------------

    def _list_auth_roles(self, method_type: AuthMethodType, path: str) -> list[AuthRole]:
        if method_type is AuthMethodType.USERPASS:
            return self._list_userpass_roles(path)
        if method_type is AuthMethodType.APPROLE:
            return self._list_approle_roles(path)
        if method_type is AuthMethodType.TOKEN:
            return self._list_token_roles(path)
        if method_type is AuthMethodType.CERT:
            return self._list_cert_roles(path)
        return []

    def _list_userpass_roles(self, path: str) -> list[AuthRole]:
        names = self._safe_list(
            lambda: self._client.auth.userpass.list_user(mount_point=path)
        )
        roles: list[AuthRole] = []
        for name in sorted(names):
            data = _response_data(
                self._client.auth.userpass.read_user(username=name, mount_point=path)
            )
            roles.append(
                AuthRole(
                    name=name,
                    policies=_token_policies(data),
                    token_ttl=_duration_str(data.get("token_ttl")),
                    token_max_ttl=_duration_str(data.get("token_max_ttl")),
                )
            )
        return roles

    def _list_approle_roles(self, path: str) -> list[AuthRole]:
        names = self._safe_list(
            lambda: self._client.auth.approle.list_roles(mount_point=path)
        )
        roles: list[AuthRole] = []
        for name in sorted(names):
            data = _response_data(
                self._client.auth.approle.read_role(role_name=name, mount_point=path)
            )
            roles.append(
                AuthRole(
                    name=name,
                    policies=_token_policies(data),
                    token_ttl=_duration_str(data.get("token_ttl")),
                    token_max_ttl=_duration_str(data.get("token_max_ttl")),
                    secret_id_ttl=_duration_str(data.get("secret_id_ttl")),
                )
            )
        return roles

    def _list_token_roles(self, _path: str) -> list[AuthRole]:
        # Built-in token auth is always at ``auth/token``; hvac uses that mount.
        names = self._safe_list(self._client.auth.token.list_roles)
        roles: list[AuthRole] = []
        for name in sorted(names):
            data = _response_data(self._client.auth.token.read_role(role_name=name))
            policies = list(data.get("allowed_policies") or data.get("token_policies") or [])
            roles.append(
                AuthRole(
                    name=name,
                    policies=[str(p) for p in policies],
                    token_ttl=_duration_str(
                        data.get("token_explicit_max_ttl")
                        or data.get("explicit_max_ttl")
                        or data.get("token_ttl")
                    ),
                    token_max_ttl=_duration_str(data.get("token_max_ttl")),
                    orphan=data.get("orphan"),
                    renewable=data.get("renewable"),
                )
            )
        return roles

    def _list_cert_roles(self, path: str) -> list[AuthRole]:
        names = self._safe_list(
            lambda: self._client.auth.cert.list_certificate_roles(mount_point=path)
        )
        roles: list[AuthRole] = []
        for name in sorted(names):
            data = _response_data(
                self._client.auth.cert.read_ca_certificate_role(
                    name=name,
                    mount_point=path,
                )
            )
            roles.append(
                AuthRole(
                    name=name,
                    policies=_token_policies(data),
                    token_ttl=_duration_str(data.get("token_ttl")),
                    token_max_ttl=_duration_str(data.get("token_max_ttl")),
                )
            )
        return roles

    # ------------------------------------------------------------------
    # Identity helpers
    # ------------------------------------------------------------------

    def _list_entities(self) -> list[Identity]:
        names = self._safe_list(self._client.secrets.identity.list_entities_by_name)
        identities: list[Identity] = []
        for name in sorted(names):
            data = _response_data(
                self._client.secrets.identity.read_entity_by_name(name=name)
            )
            aliases = [
                EntityAlias(
                    name=alias.get("name") or "",
                    mount_accessor=alias.get("mount_accessor") or "",
                    mount_path=_strip_auth_prefix(alias.get("mount_path")),
                    mount_type=_auth_method_type(alias.get("mount_type")),
                    alias_id=alias.get("id"),
                )
                for alias in data.get("aliases") or []
                if alias.get("name") and alias.get("mount_accessor")
            ]
            metadata = {
                str(k): str(v) for k, v in (data.get("metadata") or {}).items()
            }
            identities.append(
                Identity(
                    name=data.get("name") or name,
                    kind=IdentityKind.ENTITY,
                    id=data.get("id"),
                    policies=[str(p) for p in data.get("policies") or []],
                    metadata=metadata,
                    aliases=aliases,
                )
            )
        return identities

    def _list_groups(self, id_to_name: dict[str, str]) -> list[Identity]:
        names = self._safe_list(self._client.secrets.identity.list_groups_by_name)
        identities: list[Identity] = []
        for name in sorted(names):
            data = _response_data(
                self._client.secrets.identity.read_group_by_name(name=name)
            )
            member_ids = [str(i) for i in data.get("member_entity_ids") or []]
            member_names = [
                id_to_name[member_id]
                for member_id in member_ids
                if member_id in id_to_name
            ]
            metadata = {
                str(k): str(v) for k, v in (data.get("metadata") or {}).items()
            }
            identities.append(
                Identity(
                    name=data.get("name") or name,
                    kind=IdentityKind.GROUP,
                    id=data.get("id"),
                    policies=[str(p) for p in data.get("policies") or []],
                    metadata=metadata,
                    member_entity_ids=member_ids,
                    member_names=member_names,
                    group_type=data.get("type"),
                )
            )
        return identities

    # ------------------------------------------------------------------
    # Low-level helpers
    # ------------------------------------------------------------------

    def _list_keys(self, list_fn: Any, *, key: str = "keys") -> list[str]:
        try:
            response = list_fn()
        except (InvalidPath, InvalidRequest):
            return []
        data = _response_data(response)
        # ``list_policies`` exposes both ``policies`` and ``keys``.
        values = data.get(key) or data.get("keys") or []
        return [str(v) for v in values]

    def _safe_list(self, list_fn: Any) -> list[str]:
        return self._list_keys(list_fn, key="keys")


def parse_policy_path_rules(rules: str) -> list[PolicyPathRule]:
    """Parse ``path \"...\" { capabilities = [...] }`` stanzas from ACL HCL."""
    if not rules:
        return []
    parsed: list[PolicyPathRule] = []
    for match in _PATH_RULE_RE.finditer(rules):
        path = match.group(1)
        body = match.group(2)
        caps_match = _CAPABILITIES_RE.search(body)
        capabilities: list[Capability] = []
        if caps_match:
            for item in _CAPABILITY_ITEM_RE.findall(caps_match.group(1)):
                try:
                    capabilities.append(Capability(item))
                except ValueError:
                    continue
        parsed.append(PolicyPathRule(path=path, capabilities=capabilities))
    return parsed


def _response_data(response: Any) -> dict[str, Any]:
    if not isinstance(response, dict):
        return {}
    data = response.get("data")
    if isinstance(data, dict):
        return data
    # Some older hvac helpers flatten ``data`` onto the top-level response.
    return {k: v for k, v in response.items() if k not in {"request_id", "lease_id", "renewable", "lease_duration", "wrap_info", "warnings", "auth", "mount_type"}}


def _auth_method_type(value: Any) -> AuthMethodType | None:
    if not value:
        return None
    try:
        return AuthMethodType(str(value))
    except ValueError:
        return None


def _token_policies(data: dict[str, Any]) -> list[str]:
    policies = data.get("token_policies") or data.get("policies") or []
    return [str(p) for p in policies]


def _duration_str(value: Any) -> str | None:
    if value is None or value == "" or value == 0 or value == "0":
        return None
    return str(value)


def _strip_auth_prefix(mount_path: Any) -> str | None:
    """Normalize ``auth/userpass/`` → ``userpass`` for :class:`EntityAlias`."""
    if not mount_path:
        return None
    path = str(mount_path).strip("/")
    if path.startswith("auth/"):
        path = path[len("auth/") :]
    return path or None
