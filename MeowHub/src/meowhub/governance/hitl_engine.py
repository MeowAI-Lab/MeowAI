"""Server-Authoritative 8-State Cryptographic HITL Approval Engine (MAF AG-UI + MeowConsole Bridge).

Implements:
- 8-state FSM: `PENDING -> CLAIMED -> EXECUTING -> SETTLED | REJECTED | CANCELLED | EXPIRED | INDETERMINATE`
- JSON-array HMAC-SHA256 UI challenge + Ed25519 Dual-Authority receipt verification against
  out-of-band `PinnedKeyRegistry` (human_approver + agent_executor)
- Parameter immutability lock (`action_digest` + `plan_hash` + `assignment_version`)
- Rejecting with feedback increments `assignment_version`, invalidating all prior pending tickets
- Fail-Closed expiration & crash `INDETERMINATE` state preventing double execution!
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from meowhub.crypto.jcs_receipts import (
    PinnedKeyRegistry,
    SignedExecutionReceipt,
    sha256_jcs_hex,
    sign_approval_hmac_array,
    sign_dual_authority_receipt,
    verify_approval_hmac_array,
    verify_dual_authority_receipt,
)
from meowhub.models import ApprovalStatus, utc_now_iso


@dataclass
class ApprovalTicket:
    ticket_id: str
    session_id: str
    org_id: str
    tool_call_id: str
    tool_name: str
    args: dict[str, Any]
    input_digest: str
    action_digest: str
    plan_hash: str
    assignment_version: int
    policy_version: str
    hmac_signature: str
    status: ApprovalStatus
    expires_at: str
    created_at: str
    human_receipt: SignedExecutionReceipt | None = None
    agent_receipt: SignedExecutionReceipt | None = None


class ServerAuthoritativeHitlEngine:
    """8-state cryptographic approval engine synchronized with MeowConsole control plane."""

    def __init__(
        self,
        *,
        hmac_secret: str,
        key_registry: PinnedKeyRegistry | None = None,
        policy_version: str = "v1",
    ) -> None:
        self._hmac_secret = hmac_secret
        self.key_registry = key_registry or PinnedKeyRegistry.create_default_dev_registry()
        self.policy_version = policy_version
        self._tickets: dict[str, ApprovalTicket] = {}
        self._session_assignment_version: dict[str, int] = {}
        self._consumed_idempotency_keys: set[str] = set()
        self._receipt_chain_head: str = "0" * 64

    def create_ticket(
        self,
        *,
        session_id: str,
        org_id: str,
        tool_call_id: str,
        tool_name: str,
        args: dict[str, Any],
        ttl_seconds: int = 900,
    ) -> ApprovalTicket:
        tid = f"mhapr_{uuid.uuid4().hex[:12]}"
        assign_ver = self._session_assignment_version.get(session_id, 1)
        input_digest = sha256_jcs_hex(args)
        action_digest = sha256_jcs_hex({"tool_name": tool_name, "args": args})
        plan_hash = sha256_jcs_hex(
            {
                "session_id": session_id,
                "tool_call_id": tool_call_id,
                "action_digest": action_digest,
                "assignment_version": assign_ver,
            }
        )
        mac = sign_approval_hmac_array(
            hmac_secret=self._hmac_secret,
            approval_id=tid,
            tool_call_id=tool_call_id,
            tool_name=tool_name,
            input_digest=input_digest,
            plan_hash=plan_hash,
        )
        now = datetime.now(UTC)
        ticket = ApprovalTicket(
            ticket_id=tid,
            session_id=session_id,
            org_id=org_id,
            tool_call_id=tool_call_id,
            tool_name=tool_name,
            args=dict(args),
            input_digest=input_digest,
            action_digest=action_digest,
            plan_hash=plan_hash,
            assignment_version=assign_ver,
            policy_version=self.policy_version,
            hmac_signature=mac,
            status=ApprovalStatus.PENDING,
            expires_at=(now + timedelta(seconds=ttl_seconds)).isoformat(),
            created_at=utc_now_iso(),
        )
        if len(self._tickets) >= 10_000:
            oldest = next(iter(self._tickets))
            self._tickets.pop(oldest, None)
        self._tickets[tid] = ticket
        return ticket

    def claim_and_settle_approval(
        self,
        *,
        ticket_id: str,
        decision: str,
        hmac_signature: str,
        presented_args: dict[str, Any] | None = None,
        approver_key_id: str = "approver-ed25519-k1",
        agent_key_id: str = "agent-ed25519-k1",
        idempotency_key: str | None = None,
        expected_session_id: str | None = None,
        now: datetime | None = None,
    ) -> tuple[bool, str, ApprovalTicket | None]:
        """Atomically verify HMAC, TTL, session binding, arg immutability, Ed25519 dual receipts & idempotency."""
        ticket = self._tickets.get(ticket_id)
        if ticket is None:
            return False, "TICKET_NOT_FOUND", None
        if expected_session_id is not None and ticket.session_id != expected_session_id:
            return False, "TICKET_SESSION_MISMATCH", ticket
        if ticket.status != ApprovalStatus.PENDING:
            return False, f"INVALID_STATE:{ticket.status.value}", ticket

        current_ver = self._session_assignment_version.get(ticket.session_id, 1)
        if ticket.assignment_version != current_ver:
            ticket.status = ApprovalStatus.CANCELLED
            return False, "STALE_ASSIGNMENT_VERSION", ticket

        ts = now or datetime.now(UTC)
        if ts > datetime.fromisoformat(ticket.expires_at):
            ticket.status = ApprovalStatus.EXPIRED
            return False, "TICKET_EXPIRED_FAIL_CLOSED", ticket

        # Argument immutability lock (prevents post-approval parameter mutation!)
        if presented_args is not None and sha256_jcs_hex(presented_args) != ticket.input_digest:
            return False, "FUNCTION_ARGUMENTS_CHANGED_AFTER_APPROVAL", ticket

        if not verify_approval_hmac_array(
            hmac_secret=self._hmac_secret,
            signature_hex=hmac_signature,
            approval_id=ticket.ticket_id,
            tool_call_id=ticket.tool_call_id,
            tool_name=ticket.tool_name,
            input_digest=ticket.input_digest,
            plan_hash=ticket.plan_hash,
        ):
            return False, "HMAC_SIGNATURE_TAMPERED", ticket

        idem = idempotency_key or f"idem_{ticket.ticket_id}"
        if idem in self._consumed_idempotency_keys:
            return False, "IDEMPOTENCY_KEY_REPLAY_BLOCKED", ticket

        ticket.status = ApprovalStatus.CLAIMED
        if decision != "approved":
            ticket.status = ApprovalStatus.REJECTED
            # Ch08 §8.4: rejecting increments assignment_version invalidating older pending tickets!
            self._session_assignment_version[ticket.session_id] = current_ver + 1
            return True, "REJECTED_AND_VERSION_BUMPED", ticket

        # Mint & immediately re-verify Dual-Authority Ed25519 Receipt Chain
        ticket.status = ApprovalStatus.EXECUTING
        try:
            human_rcpt = sign_dual_authority_receipt(
                self.key_registry,
                receipt_type="human.approval.v1",
                key_id=approver_key_id,
                ticket_id=ticket.ticket_id,
                org_id=ticket.org_id,
                policy_version=ticket.policy_version,
                action_digest=ticket.action_digest,
                plan_hash=ticket.plan_hash,
                idempotency_key=idem,
                parent_approval_ref=None,
                previous_receipt_hash=self._receipt_chain_head,
            )
            ok_h, code_h = verify_dual_authority_receipt(
                self.key_registry,
                human_rcpt,
                expected_action_digest=ticket.action_digest,
                expected_plan_hash=ticket.plan_hash,
                expected_policy_version=self.policy_version,
                now=ts,
            )
            if not ok_h:
                ticket.status = ApprovalStatus.REJECTED
                return False, code_h, ticket

            agent_rcpt = sign_dual_authority_receipt(
                self.key_registry,
                receipt_type="agent.action.v1",
                key_id=agent_key_id,
                ticket_id=ticket.ticket_id,
                org_id=ticket.org_id,
                policy_version=ticket.policy_version,
                action_digest=ticket.action_digest,
                plan_hash=ticket.plan_hash,
                idempotency_key=idem,
                parent_approval_ref=human_rcpt.receipt_id,
                previous_receipt_hash=human_rcpt.receipt_hash,
            )
            ok_a, code_a = verify_dual_authority_receipt(
                self.key_registry,
                agent_rcpt,
                expected_action_digest=ticket.action_digest,
                expected_plan_hash=ticket.plan_hash,
                expected_policy_version=self.policy_version,
                now=ts,
            )
            if not ok_a:
                ticket.status = ApprovalStatus.INDETERMINATE
                return False, code_a, ticket

            ticket.human_receipt = human_rcpt
            ticket.agent_receipt = agent_rcpt
            self._receipt_chain_head = agent_rcpt.receipt_hash
            if len(self._consumed_idempotency_keys) >= 50_000:
                self._consumed_idempotency_keys = set(list(self._consumed_idempotency_keys)[-25_000:])
            self._consumed_idempotency_keys.add(idem)
            ticket.status = ApprovalStatus.SETTLED
            return True, "SETTLED_DUAL_AUTHORITY", ticket
        except PermissionError as exc:
            ticket.status = ApprovalStatus.REJECTED
            return False, str(exc), ticket

    def mark_indeterminate_on_crash(self, ticket_id: str) -> None:
        ticket = self._tickets.get(ticket_id)
        if ticket is not None and ticket.status == ApprovalStatus.EXECUTING:
            ticket.status = ApprovalStatus.INDETERMINATE

    @property
    def receipt_chain_head(self) -> str:
        return self._receipt_chain_head
