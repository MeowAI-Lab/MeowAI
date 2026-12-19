"""HITL L2 Approval, Stateless HMAC Challenge, JCS (RFC 8785) + Ed25519 Dual-Authority Receipts.

Implements:
- RFC 8785 JCS deterministic Canonical JSON serialization.
- Stateless HMAC-SHA256 UI approval challenge tokens.
- Out-of-band Pinned Key Registry (Fail-Closed on unknown/revoked/expired/wrong-role keys).
- Dual-Authority Ed25519 receipts (`human.approval.v1` + `agent.action.v1`).
- 5-Check Atomic `resume_approval`:
  1. Kill Switch check
  2. Capability Shedding check
  3. Dual-Authority Ed25519 + Pinned Key + expiry + payload binding verification
  4. Optimistic Lock (`expected_version`) conflict check
  5. Atomic `UNIQUE(tenant_id, idempotency_key)` deduplication
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from meowcore.crypto import canonicalize_jcs as _meowcore_jcs_str
from pydantic import BaseModel, ConfigDict, Field

from meowwiki.domain.context import RequestContext
from meowwiki.domain.errors import MeowWikiError, OptimisticLockConflictError
from meowwiki.security.kill_switch import RuntimeControlPlane


class ReceiptVerificationError(MeowWikiError):
    code = "RECEIPT_VERIFICATION_FAILED"

    def __init__(self, message: str) -> None:
        super().__init__(
            message,
            safe_public_message="Cryptographic approval receipt verification failed (Fail-Closed).",
        )


def canonicalize_jcs(payload: Any) -> bytes:
    """RFC 8785 JCS deterministic UTF-16 canonical JSON bytes via `meowcore.crypto`."""
    return _meowcore_jcs_str(payload).encode("utf-8")


def create_hmac_challenge(
    *,
    secret_key: bytes,
    ticket_id: str,
    tenant_id: str,
    payload_sha256: str,
    expires_at: datetime,
) -> str:
    """Create a stateless Canonical JSON + HMAC-SHA256 UI approval challenge token."""
    body = canonicalize_jcs(
        {
            "ticket_id": ticket_id,
            "tenant_id": tenant_id,
            "payload_sha256": payload_sha256,
            "expires_at": expires_at.isoformat(),
        }
    )
    sig = hmac.new(secret_key, body, hashlib.sha256).hexdigest()
    return f"{base64.urlsafe_b64encode(body).decode('ascii')}.{sig}"


def verify_hmac_challenge(
    token: str,
    *,
    secret_key: bytes,
    expected_ticket_id: str,
    expected_tenant_id: str,
    expected_payload_sha256: str,
    now: datetime | None = None,
) -> None:
    try:
        b64_body, sig = token.split(".", 1)
        body = base64.urlsafe_b64decode(b64_body.encode("ascii"))
    except Exception as exc:
        raise ReceiptVerificationError("Malformed HMAC challenge token.") from exc

    expected_sig = hmac.new(secret_key, body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        raise ReceiptVerificationError("HMAC challenge signature mismatch.")

    data = json.loads(body.decode("utf-8"))
    if (
        data.get("ticket_id") != expected_ticket_id
        or data.get("tenant_id") != expected_tenant_id
        or data.get("payload_sha256") != expected_payload_sha256
    ):
        raise ReceiptVerificationError("HMAC challenge binding mismatch.")

    expires_at = datetime.fromisoformat(data["expires_at"])
    if (now or datetime.now(UTC)) > expires_at:
        raise ReceiptVerificationError("HMAC challenge token has expired.")


@dataclass(frozen=True, slots=True)
class PinnedKeyRecord:
    key_id: str
    role: Literal["human_approver", "agent_executor"]
    public_key: Ed25519PublicKey
    expires_at: datetime | None = None
    revoked: bool = False


class PinnedKeyRegistry:
    """Out-of-band pinned Ed25519 public key registry (strictly Fail-Closed)."""

    def __init__(self) -> None:
        self._keys: dict[str, PinnedKeyRecord] = {}

    def register_key(
        self,
        *,
        key_id: str,
        role: Literal["human_approver", "agent_executor"],
        public_key: Ed25519PublicKey,
        expires_at: datetime | None = None,
        revoked: bool = False,
    ) -> None:
        self._keys[key_id] = PinnedKeyRecord(
            key_id=key_id,
            role=role,
            public_key=public_key,
            expires_at=expires_at,
            revoked=revoked,
        )

    def revoke_key(self, key_id: str) -> None:
        rec = self._keys.get(key_id)
        if rec is not None:
            self._keys[key_id] = PinnedKeyRecord(
                key_id=rec.key_id,
                role=rec.role,
                public_key=rec.public_key,
                expires_at=rec.expires_at,
                revoked=True,
            )

    def require_valid_key(
        self,
        key_id: str,
        *,
        expected_role: Literal["human_approver", "agent_executor"],
        now: datetime | None = None,
    ) -> Ed25519PublicKey:
        rec = self._keys.get(key_id)
        if rec is None:
            raise ReceiptVerificationError(f"Unknown key_id {key_id!r} not in PinnedKeyRegistry (Fail-Closed).")
        if rec.revoked:
            raise ReceiptVerificationError(f"Pinned key {key_id!r} has been revoked.")
        if rec.role != expected_role:
            raise ReceiptVerificationError(
                f"Key {key_id!r} role mismatch: expected {expected_role!r}, got {rec.role!r}."
            )
        if rec.expires_at is not None and (now or datetime.now(UTC)) > rec.expires_at:
            raise ReceiptVerificationError(f"Pinned key {key_id!r} has expired.")
        return rec.public_key


class SignedReceipt(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: Literal["human.approval.v1", "agent.action.v1"]
    key_id: str = Field(min_length=1)
    ticket_id: str = Field(min_length=1)
    tenant_id: str = Field(min_length=1)
    idempotency_key: str = Field(min_length=1)
    expected_version: int = Field(ge=1)
    payload_sha256: str = Field(min_length=64, max_length=64)
    issued_at: str
    expires_at: str
    signature_b64: str = Field(min_length=1)

    def signable_payload(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "key_id": self.key_id,
            "ticket_id": self.ticket_id,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "expected_version": self.expected_version,
            "payload_sha256": self.payload_sha256,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }


def sign_receipt(
    *,
    private_key: Ed25519PrivateKey,
    schema_version: Literal["human.approval.v1", "agent.action.v1"],
    key_id: str,
    ticket_id: str,
    tenant_id: str,
    idempotency_key: str,
    expected_version: int,
    payload_sha256: str,
    ttl_seconds: int = 900,
    now: datetime | None = None,
) -> SignedReceipt:
    issued = now or datetime.now(UTC)
    expires = issued + timedelta(seconds=ttl_seconds)
    unsigned = {
        "schema_version": schema_version,
        "key_id": key_id,
        "ticket_id": ticket_id,
        "tenant_id": tenant_id,
        "idempotency_key": idempotency_key,
        "expected_version": expected_version,
        "payload_sha256": payload_sha256,
        "issued_at": issued.isoformat(),
        "expires_at": expires.isoformat(),
    }
    sig_bytes = private_key.sign(canonicalize_jcs(unsigned))
    return SignedReceipt(
        schema_version=schema_version,
        key_id=key_id,
        ticket_id=ticket_id,
        tenant_id=tenant_id,
        idempotency_key=idempotency_key,
        expected_version=expected_version,
        payload_sha256=payload_sha256,
        issued_at=issued.isoformat(),
        expires_at=expires.isoformat(),
        signature_b64=base64.b64encode(sig_bytes).decode("ascii"),
    )


def verify_receipt(
    receipt: SignedReceipt,
    *,
    registry: PinnedKeyRegistry,
    expected_schema: Literal["human.approval.v1", "agent.action.v1"],
    expected_role: Literal["human_approver", "agent_executor"],
    ticket: ApprovalTicket,
    now: datetime | None = None,
) -> None:
    if receipt.schema_version != expected_schema:
        raise ReceiptVerificationError(
            f"Schema mismatch: expected {expected_schema!r}, got {receipt.schema_version!r}."
        )
    if (
        receipt.ticket_id != ticket.ticket_id
        or receipt.tenant_id != ticket.tenant_id
        or receipt.idempotency_key != ticket.idempotency_key
        or receipt.expected_version != ticket.expected_version
        or receipt.payload_sha256 != ticket.payload_sha256
    ):
        raise ReceiptVerificationError("Receipt payload binding does not match approval ticket.")

    ref_now = now or datetime.now(UTC)
    if ref_now > datetime.fromisoformat(receipt.expires_at):
        raise ReceiptVerificationError(f"Receipt {expected_schema!r} has expired.")

    pub = registry.require_valid_key(receipt.key_id, expected_role=expected_role, now=ref_now)
    try:
        sig_bytes = base64.b64decode(receipt.signature_b64.encode("ascii"))
        pub.verify(sig_bytes, canonicalize_jcs(receipt.signable_payload()))
    except (InvalidSignature, ValueError) as exc:
        raise ReceiptVerificationError(f"Invalid Ed25519 signature on {expected_schema!r}.") from exc


class ApprovalTicket(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ticket_id: str = Field(default_factory=lambda: f"apr_{uuid4().hex[:12]}")
    tenant_id: str
    idempotency_key: str
    target_resource_id: str
    expected_version: int = Field(ge=1)
    action_type: str
    payload: dict[str, Any]
    payload_sha256: str = ""
    status: Literal["PENDING", "EXECUTED", "REJECTED", "EXPIRED"] = "PENDING"
    expires_at: datetime
    execution_result: dict[str, Any] | None = None

    def model_post_init(self, __context: Any) -> None:
        if not self.payload_sha256:
            self.payload_sha256 = hashlib.sha256(canonicalize_jcs(self.payload)).hexdigest()


VersionGetter = Callable[[str, str], Awaitable[int]]
WriteExecutor = Callable[[ApprovalTicket], Awaitable[dict[str, Any]]]


class ApprovalManager:
    """Manages L2 HITL tickets and executes 5-check atomic resume_approval."""

    def __init__(
        self,
        *,
        registry: PinnedKeyRegistry,
        control_plane: RuntimeControlPlane,
    ) -> None:
        self._registry = registry
        self._control = control_plane
        self._lock = asyncio.Lock()
        self._tickets: dict[tuple[str, str], ApprovalTicket] = {}
        self._by_idempotency: dict[tuple[str, str], ApprovalTicket] = {}

    async def create_ticket(
        self,
        ctx: RequestContext,
        *,
        idempotency_key: str,
        target_resource_id: str,
        expected_version: int,
        action_type: str,
        payload: dict[str, Any],
        ttl_seconds: int = 900,
    ) -> ApprovalTicket:
        async with self._lock:
            existing = self._by_idempotency.get((ctx.tenant_id, idempotency_key))
            if existing is not None:
                return existing
            ticket = ApprovalTicket(
                tenant_id=ctx.tenant_id,
                idempotency_key=idempotency_key,
                target_resource_id=target_resource_id,
                expected_version=expected_version,
                action_type=action_type,
                payload=payload,
                expires_at=datetime.now(UTC) + timedelta(seconds=ttl_seconds),
            )
            self._tickets[(ctx.tenant_id, ticket.ticket_id)] = ticket
            self._by_idempotency[(ctx.tenant_id, idempotency_key)] = ticket
            return ticket

    async def resume_approval(
        self,
        ctx: RequestContext,
        *,
        ticket_id: str,
        human_receipt: SignedReceipt,
        agent_receipt: SignedReceipt,
        get_current_version: VersionGetter,
        execute_write: WriteExecutor,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Execute all 5 atomic checks before applying an L2 side-effect write."""
        # Check 1: Kill Switch NOT active
        self._control.assert_service_available()

        async with self._lock:
            ticket = self._tickets.get((ctx.tenant_id, ticket_id))
            if ticket is None:
                raise ReceiptVerificationError(f"Approval ticket {ticket_id!r} not found in tenant scope.")

            # Check 2: Target action/tool NOT shedded by Capability Shedding
            self._control.assert_tool_available(ticket.action_type)

            # Check 5 (fast idempotent replay): already executed -> return cached result without re-running!
            if ticket.status == "EXECUTED" and ticket.execution_result is not None:
                return {**ticket.execution_result, "deduplicated": True}

            ref_now = now or datetime.now(UTC)
            if ref_now > ticket.expires_at:
                ticket.status = "EXPIRED"
                raise ReceiptVerificationError(f"Approval ticket {ticket_id!r} has expired.")

            # Check 3: Dual-Authority Ed25519 + Pinned Key Registry verification (Fail-Closed)
            verify_receipt(
                human_receipt,
                registry=self._registry,
                expected_schema="human.approval.v1",
                expected_role="human_approver",
                ticket=ticket,
                now=ref_now,
            )
            verify_receipt(
                agent_receipt,
                registry=self._registry,
                expected_schema="agent.action.v1",
                expected_role="agent_executor",
                ticket=ticket,
                now=ref_now,
            )

            # Check 4: Optimistic Lock (`expected_version`) against authoritative source
            current_version = await get_current_version(ctx.tenant_id, ticket.target_resource_id)
            if current_version != ticket.expected_version:
                raise OptimisticLockConflictError(
                    f"Version conflict on {ticket.target_resource_id!r}: "
                    f"expected {ticket.expected_version}, actual {current_version}."
                )

            # Execute write atomically once under idempotency lock
            result = await execute_write(ticket)
            ticket.status = "EXECUTED"
            ticket.execution_result = dict(result)
            return {**result, "deduplicated": False}
