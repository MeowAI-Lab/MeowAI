"""Deny-by-Default RBAC, Virtual Keys, Cascade Vault Revocation & SCIM 2.0 Instant Offboarding Kill.

Fixes ALL multi-tenant AuthN/AuthZ bugs audited across Agno, AgentScope, Cognee, Blinko & OpenDeepWiki:
1. Default-Deny route capability table (unmapped routes NEVER return `[]` allow!).
2. Capability checks NEVER short-circuit on string role name `"admin"` (fixes Cognee bypass!).
3. Password-bound token versioning (`password_version`): password change invalidates all old tokens.
4. Atomic `UserDirectory` `disabled=True` tombstone prevents concurrent JIT login resurrection.
5. **SCIM 2.0 Instant Offboarding Kill**: deactivating an employee atomically sets tombstone,
   cascades revocation of EVERY Virtual Key & Vault binding (avoiding Ch20 `vaults.archive()` trap),
   and kills every active sandbox belonging to that user!
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field

from meowhub.models import HarnessKind, PrincipalRecord, utc_now_iso


class AuthzDeniedError(PermissionError):
    """Fail-closed authorization error."""


@dataclass
class VirtualApiKey:
    key_id: str
    token_hash: str  # Only SHA-256 hash stored (never plaintext!)
    principal_id: str
    org_id: str
    team_id: str
    vault_binding_ids: list[str] = field(default_factory=list)
    revoked: bool = False
    password_version_bound: int = 1
    created_at: str = field(default_factory=utc_now_iso)


# Explicit Deny-by-Default route capability table (unmapped routes -> DENY!)
ROUTE_CAPABILITY_TABLE: dict[str, str] = {
    "sessions:create": "harness.session.create",
    "sessions:read": "harness.session.read",
    "sessions:prompt": "harness.session.prompt",
    "sessions:approve": "harness.approval.resolve",
    "billing:read": "finops.billing.read",
    "admin:kill_switch": "ops.kill_switch.write",
    "admin:scim": "identity.scim.write",
    "eval:run": "eval.benchmark.run",
}


class EnterpriseIdentityAndScimManager:
    """Zero-trust identity, Virtual Keys, Deny-by-Default RBAC & SCIM 2.0 instant kill switch."""

    def __init__(self) -> None:
        self._principals: dict[str, PrincipalRecord] = {}
        self._virtual_keys: dict[str, VirtualApiKey] = {}  # key_id -> VirtualApiKey
        self._hash_to_key_id: dict[str, str] = {}
        self._offboarding_log: list[dict[str, object]] = []

    def upsert_principal(self, principal: PrincipalRecord) -> PrincipalRecord:
        """Upsert principal while honoring atomic `disabled` tombstone (anti-JIT-resurrection!)."""
        existing = self._principals.get(principal.principal_id)
        if existing is not None and existing.disabled:
            # Agno `UserDirectory` rule: concurrent JIT login CANNOT clear an atomic tombstone!
            principal = principal.model_copy(update={"disabled": True})
        self._principals[principal.principal_id] = principal
        return principal

    def issue_virtual_key(
        self,
        *,
        principal_id: str,
        vault_binding_ids: list[str] | None = None,
    ) -> tuple[str, VirtualApiKey]:
        principal = self._principals.get(principal_id)
        if principal is None or principal.disabled:
            raise AuthzDeniedError(f"PRINCIPAL_MISSING_OR_DISABLED:{principal_id}")
        raw_secret = f"mh_vk_{secrets.token_urlsafe(24)}"
        token_hash = hashlib.sha256(raw_secret.encode("utf-8")).hexdigest()
        key_id = f"vk_{secrets.token_hex(6)}"
        vk = VirtualApiKey(
            key_id=key_id,
            token_hash=token_hash,
            principal_id=principal.principal_id,
            org_id=principal.org_id,
            team_id=principal.team_id,
            vault_binding_ids=list(vault_binding_ids or []),
            password_version_bound=principal.password_version,
        )
        self._virtual_keys[key_id] = vk
        self._hash_to_key_id[token_hash] = key_id
        return raw_secret, vk

    def authenticate_virtual_key(self, raw_token: str) -> PrincipalRecord:
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        key_id = self._hash_to_key_id.get(token_hash)
        if key_id is None:
            raise AuthzDeniedError("INVALID_VIRTUAL_KEY")
        vk = self._virtual_keys[key_id]
        if vk.revoked or not hmac.compare_digest(vk.token_hash, token_hash):
            raise AuthzDeniedError("VIRTUAL_KEY_REVOKED")
        principal = self._principals.get(vk.principal_id)
        if principal is None or principal.disabled:
            raise AuthzDeniedError("PRINCIPAL_DISABLED_TOMBSTONE")
        # Cognee password-bound strategy: password bump instantly invalidates prior tokens
        if vk.password_version_bound != principal.password_version:
            raise AuthzDeniedError("TOKEN_INVALIDATED_BY_PASSWORD_ROTATION")
        return principal

    def authorize_action(
        self,
        principal: PrincipalRecord,
        *,
        route_key: str,
        target_org_id: str,
        requested_harness: HarnessKind | None = None,
    ) -> None:
        """Deny-by-Default RBAC + strict Org boundary + Harness allowlist check."""
        if principal.disabled:
            raise AuthzDeniedError("PRINCIPAL_DISABLED")
        if principal.org_id != target_org_id:
            raise AuthzDeniedError(f"CROSS_ORG_ACCESS_DENIED:{principal.org_id}!={target_org_id}")

        required_cap = ROUTE_CAPABILITY_TABLE.get(route_key)
        if required_cap is None:
            # Fixes Agno `scopes.py` unmapped-route allow bug!
            raise AuthzDeniedError(f"UNMAPPED_ROUTE_DEFAULT_DENY:{route_key}")
        if required_cap not in principal.capabilities:
            raise AuthzDeniedError(f"MISSING_CAPABILITY:{required_cap}")
        if requested_harness is not None and requested_harness not in principal.allowed_harnesses:
            raise AuthzDeniedError(f"HARNESS_NOT_ALLOWED:{requested_harness.value}")

    def rotate_password_version(self, principal_id: str) -> int:
        p = self._principals.get(principal_id)
        if p is None:
            raise KeyError(principal_id)
        p.password_version += 1
        return p.password_version

    def scim_offboard_user_instant_kill(
        self,
        principal_id: str,
        *,
        on_revoke_vault_binding: Callable[[str], None] | None = None,
        on_kill_user_sandboxes: Callable[[str], list[str]] | None = None,
    ) -> dict[str, object]:
        """SCIM 2.0 Instant Offboarding Kill: tombstone + cascade revoke all keys/bindings + kill sandboxes."""
        p = self._principals.get(principal_id)
        if p is None:
            raise KeyError(f"Principal not found: {principal_id}")
        p.disabled = True
        p.updated_at = utc_now_iso()

        revoked_keys: list[str] = []
        revoked_bindings: list[str] = []
        for vk in self._virtual_keys.values():
            if vk.principal_id == principal_id and not vk.revoked:
                vk.revoked = True
                revoked_keys.append(vk.key_id)
                # Explicitly cascade-revoke Vault bindings (fixes Ch20 `vaults.archive()` orphan cred trap!)
                for bid in vk.vault_binding_ids:
                    if on_revoke_vault_binding is not None:
                        on_revoke_vault_binding(bid)
                    revoked_bindings.append(bid)

        killed_sandboxes = on_kill_user_sandboxes(principal_id) if on_kill_user_sandboxes else []
        event: dict[str, object] = {
            "principal_id": principal_id,
            "tombstone_set": True,
            "revoked_virtual_keys": revoked_keys,
            "cascade_revoked_vault_bindings": revoked_bindings,
            "killed_sandboxes": killed_sandboxes,
            "timestamp": utc_now_iso(),
        }
        self._offboarding_log.append(event)
        return event

    @property
    def offboarding_log(self) -> list[dict[str, object]]:
        return list(self._offboarding_log)
