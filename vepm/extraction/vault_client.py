"""hvac-backed Vault client that returns VEPM Pydantic posture models."""

from __future__ import annotations

import os
import re
import time
from collections import deque
from typing import Any

import hvac
from hvac.exceptions import InvalidPath, InvalidRequest

from vepm.models import (
    AuthMethod,
    AuthMethodType,
    AuthRole,
    Capability,
    DatabaseRole,
    EntityAlias,
    Identity,
    IdentityKind,
    Policy,
    PolicyPathRule,
    PostureSnapshot,
    SecretEngineType,
    SecretKind,
    SecretPath,
)
from vepm.storage.local import snapshot_timestamp

# Matches ``path "..." { ... capabilities = [ ... ] ... }`` stanzas in ACL HCL.
_PATH_RULE_RE = re.compile(
    r'path\s+"([^"]+)"\s*\{(.*?)\n\}',
    re.DOTALL,
)
_CAPABILITIES_RE = re.compile(r"capabilities\s*=\s*\[([^\]]*)\]", re.DOTALL)
_CAPABILITY_ITEM_RE = re.compile(r'"([^"]+)"')

# Conservative defaults so a large KV tree cannot stampede Vault.
DEFAULT_LIST_RATE = 5.0  # LIST calls per second (cluster-wide for this client)
DEFAULT_MAX_PATHS = 10_000
DEFAULT_MAX_DEPTH = 20


class _RateLimiter:
    """Simple spacing gate for Vault LIST calls."""

    def __init__(self, rate: float) -> None:
        self._min_interval = 0.0 if rate <= 0 else 1.0 / rate
        self._last = 0.0

    def wait(self) -> None:
        if self._min_interval <= 0:
            return
        now = time.monotonic()
        delay = self._min_interval - (now - self._last)
        if delay > 0:
            time.sleep(delay)
        self._last = time.monotonic()


class VaultClient:
    """Thin wrapper around :class:`hvac.Client` for posture extraction.

    Pulls ACL policies (``sys/policies``), enabled auth mounts (``sys/auth``),
    identity entities/groups (``identity``), KV-v2 secret paths (via rate-limited
    metadata LIST walks), and database dynamic roles.
    """

    def __init__(
        self,
        address: str,
        token: str | None = None,
        namespace: str | None = None,
        *,
        client: hvac.Client | None = None,
        list_rate: float = DEFAULT_LIST_RATE,
        max_paths: int = DEFAULT_MAX_PATHS,
        max_depth: int = DEFAULT_MAX_DEPTH,
    ) -> None:
        self.address = address.rstrip("/")
        self.token = token
        self.namespace = namespace
        self.list_rate = list_rate
        self.max_paths = max_paths
        self.max_depth = max_depth
        self._limiter = _RateLimiter(list_rate)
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
        list_rate: float = DEFAULT_LIST_RATE,
        max_paths: int = DEFAULT_MAX_PATHS,
        max_depth: int = DEFAULT_MAX_DEPTH,
    ) -> VaultClient:
        """Build a client from explicit args or ``VAULT_*`` environment variables."""
        return cls(
            address=address or os.environ.get("VAULT_ADDR", "http://127.0.0.1:8200"),
            token=token if token is not None else os.environ.get("VAULT_TOKEN"),
            namespace=namespace if namespace is not None else os.environ.get("VAULT_NAMESPACE"),
            list_rate=list_rate,
            max_paths=max_paths,
            max_depth=max_depth,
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

    def list_database_roles(self) -> list[DatabaseRole]:
        """Return roles on every mounted database secrets engine."""
        return [role for _mount, role in self._iter_database_roles()]

    def list_secret_paths(self) -> tuple[list[SecretPath], list[str]]:
        """Walk KV-v2 mounts and emit database dynamic credential paths.

        Returns ``(paths, warnings)``. Warnings are set when crawl caps truncate
        results. LIST calls are rate-limited; secret values are never read.
        """
        (paths, _roles), warnings = self._collect_secret_paths_once()
        return paths, warnings

    def pull(self) -> PostureSnapshot:
        """Fetch full posture (policies, auth, identity, secret paths) as a snapshot."""
        (secret_paths, database_roles), path_warnings = self._collect_secret_paths_once()
        warnings = list(path_warnings)
        truncated = any("truncated" in w.lower() for w in warnings)
        return PostureSnapshot(
            address=self.address,
            namespace=self.namespace,
            collected_at=snapshot_timestamp(),
            policies=self.list_policies(),
            auth_methods=self.list_auth_methods(),
            identities=self.list_identities(),
            secret_paths=secret_paths,
            database_roles=database_roles,
            truncated=truncated,
            warnings=warnings,
        )

    def _collect_secret_paths_once(
        self,
    ) -> tuple[tuple[list[SecretPath], list[DatabaseRole]], list[str]]:
        """Single pass over KV mounts + database roles for :meth:`pull`."""
        paths: list[SecretPath] = []
        warnings: list[str] = []

        for mount, meta in self._secret_mounts_of_type("kv"):
            options = meta.get("options") or {}
            version = int(options.get("version") or 1)
            if version != 2:
                warnings.append(f"skipping kv-v1 mount {mount}/ (only kv-v2 is walked)")
                continue
            mount_paths, mount_warnings = self._walk_kv_v2(mount)
            paths.extend(mount_paths)
            warnings.extend(mount_warnings)

        database_roles: list[DatabaseRole] = []
        for mount, role in self._iter_database_roles():
            database_roles.append(role)
            paths.append(
                SecretPath(
                    mount=mount,
                    path=role.name,
                    engine_type=SecretEngineType.DATABASE,
                    kind=SecretKind.DYNAMIC,
                    version=None,
                    role=role.name,
                    connection=role.connection or None,
                )
            )
        return (paths, database_roles), warnings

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
    # Mount / KV / database helpers
    # ------------------------------------------------------------------

    def _secret_mounts_of_type(self, engine_type: str) -> list[tuple[str, dict[str, Any]]]:
        response = self._client.sys.list_mounted_secrets_engines()
        mounts = _response_data(response)
        found: list[tuple[str, dict[str, Any]]] = []
        for mount_key, meta in sorted(mounts.items()):
            if (meta or {}).get("type") != engine_type:
                continue
            found.append((mount_key.rstrip("/"), dict(meta or {})))
        return found

    def _iter_database_roles(self) -> list[tuple[str, DatabaseRole]]:
        results: list[tuple[str, DatabaseRole]] = []
        for mount, _meta in self._secret_mounts_of_type("database"):
            names = self._safe_list(
                lambda m=mount: self._client.secrets.database.list_roles(mount_point=m)
            )
            for name in sorted(names):
                self._limiter.wait()
                data = _response_data(
                    self._client.secrets.database.read_role(name=name, mount_point=mount)
                )
                results.append(
                    (
                        mount,
                        DatabaseRole(
                            name=name,
                            connection=str(data.get("db_name") or ""),
                            default_ttl=_duration_str(data.get("default_ttl")),
                            max_ttl=_duration_str(data.get("max_ttl")),
                            creation_statements=[
                                str(s) for s in data.get("creation_statements") or []
                            ],
                        ),
                    )
                )
        return results

    def _walk_kv_v2(self, mount: str) -> tuple[list[SecretPath], list[str]]:
        """BFS metadata LIST walk under a KV-v2 mount (rate-limited, capped)."""
        paths: list[SecretPath] = []
        warnings: list[str] = []
        # queue entries: (relative_prefix, depth)
        queue: deque[tuple[str, int]] = deque([("", 0)])
        truncated = False

        while queue:
            if len(paths) >= self.max_paths:
                truncated = True
                break
            prefix, depth = queue.popleft()
            if depth > self.max_depth:
                truncated = True
                continue

            self._limiter.wait()
            try:
                response = self._client.secrets.kv.v2.list_secrets(
                    path=prefix,
                    mount_point=mount,
                )
            except (InvalidPath, InvalidRequest):
                continue

            keys = _response_data(response).get("keys") or []
            for key in keys:
                name = str(key)
                if name.endswith("/"):
                    child = name[:-1]
                    child_prefix = f"{prefix}/{child}" if prefix else child
                    if depth + 1 > self.max_depth:
                        truncated = True
                        continue
                    queue.append((child_prefix, depth + 1))
                    continue

                secret_path = f"{prefix}/{name}" if prefix else name
                paths.append(
                    SecretPath(
                        mount=mount,
                        path=secret_path,
                        engine_type=SecretEngineType.KV,
                        kind=SecretKind.STATIC,
                        version=2,
                    )
                )
                if len(paths) >= self.max_paths:
                    truncated = True
                    break

        if truncated:
            warnings.append(
                f"truncated KV walk on {mount}/ "
                f"(max_paths={self.max_paths}, max_depth={self.max_depth})"
            )
        return paths, warnings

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
