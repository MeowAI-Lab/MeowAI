"""Dual-Track Voice HITL Governance:
1. Tool-free `VoiceConsentVerifier` (Ch13 §13.2): distinguishes genuine consent vs counter-offers,
   hesitation, or rhetorical questions before L1/L2 actions.
2. Cryptographic L2/L3 Approval Bridge to `MeowConsole` (HMAC-SHA256 UI challenge over JCS RFC 8785
   + immutable `plan_hash` / `action_digest` + optional Ed25519 receipt verification), so high-risk
   voice writes pause with `bridge.status='approval'` while supervisors approve cryptographically.
"""

from __future__ import annotations

import hmac
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from meowcore.crypto import (
    b64url_decode as _b64url_decode,
)
from meowcore.crypto import (
    canonicalize_jcs as canonicalize_jcs,
)
from meowcore.crypto import (
    issue_hmac_ui_challenge,
    verify_hmac_ui_challenge,
)
from meowcore.crypto import (
    sha256_jcs_hex as sha256_canonical_hex,
)

__all__ = [
    "canonicalize_jcs",
    "sha256_canonical_hex",
    "VoiceConsentVerifier",
    "CryptoApprovalBridge",
]

from meowvoice.models import (
    ConsentVerdict,
    PendingApprovalRequest,
    RiskTier,
    VoiceConsentResult,
)


class VoiceConsentVerifier:
    """Independent tool-free consent verifier (Ch13 §13.2).

    NEVER possesses tool execution rights; strictly classifies whether a spoken utterance is an
    unconditional confirmation vs a counter-offer, hesitation, question, or refusal.
    """

    COUNTEROFFER_OR_REFUSAL_MARKERS = (
        "先等等",
        "等一下",
        "先问问",
        "多少钱",
        "能便宜",
        "便宜点",
        "打折",
        "再想想",
        "先别",
        "不要",
        "不用",
        "取消",
        "算了",
        "不太确定",
        "商量",
        "wait",
        "cancel",
        "how much",
        "discount",
        "hold on",
        "not yet",
    )

    EXPLICIT_CONFIRM_MARKERS = (
        "确认",
        "同意",
        "立刻发",
        "马上发",
        "就这样办",
        "提交吧",
        "批准",
        "没问题请执行",
        "好的确认",
        "是的确认",
        "yes confirm",
        "go ahead",
        "approved",
    )

    def verify(self, utterance: str, *, echo_brief_read_back: bool = True) -> VoiceConsentResult:
        """Fail-closed consent classification: any question/counter-offer MUST reject execution."""
        text = utterance.strip()
        lower = text.lower()
        if not text:
            return VoiceConsentResult(
                verdict=ConsentVerdict.AMBIGUOUS_NEED_CLARIFICATION,
                reason="Empty utterance cannot grant consent",
                quoted_utterance=text,
                requires_echo_brief=not echo_brief_read_back,
                verified_without_tools=True,
            )

        # Counter-offers, questions, or hesitation ALWAYS win over weak affirmative tokens ("好，但是多少钱？")
        if (
            "?" in text
            or "？" in text
            or any(m in lower for m in self.COUNTEROFFER_OR_REFUSAL_MARKERS)
        ):
            return VoiceConsentResult(
                verdict=ConsentVerdict.REJECTED_OR_COUNTEROFFER,
                reason="Utterance contains counter-offer, question, hesitation, or refusal; action blocked",
                quoted_utterance=text,
                requires_echo_brief=True,
                verified_without_tools=True,
            )

        if not echo_brief_read_back:
            return VoiceConsentResult(
                verdict=ConsentVerdict.AMBIGUOUS_NEED_CLARIFICATION,
                reason="Echo Brief read-back must occur before accepting spoken consent",
                quoted_utterance=text,
                requires_echo_brief=True,
                verified_without_tools=True,
            )

        if any(m in lower for m in self.EXPLICIT_CONFIRM_MARKERS):
            return VoiceConsentResult(
                verdict=ConsentVerdict.CONFIRMED_CONSENT,
                reason="Explicit unconditional spoken consent verified after Echo Brief",
                quoted_utterance=text,
                requires_echo_brief=False,
                verified_without_tools=True,
            )

        return VoiceConsentResult(
            verdict=ConsentVerdict.AMBIGUOUS_NEED_CLARIFICATION,
            reason="Weak or ambiguous reply (fail-closed); ask for explicit '确认执行'",
            quoted_utterance=text,
            requires_echo_brief=True,
            verified_without_tools=True,
        )


class CryptoApprovalBridge:
    """Issues & re-verifies MeowConsole-compatible HMAC-SHA256 / Ed25519 L2/L3 approval tickets."""

    def __init__(self, hmac_secret: str) -> None:
        self._hmac_secret = hmac_secret
        self._tickets: dict[str, PendingApprovalRequest] = {}
        self._pinned_approver_pubkeys: dict[str, Ed25519PublicKey] = {}

    def register_pinned_approver_pubkey(self, key_id: str, public_key: Ed25519PublicKey) -> None:
        self._pinned_approver_pubkeys[key_id] = public_key

    def create_approval_ticket(
        self,
        *,
        session_id: str,
        tenant_id: str,
        tool_call_id: str,
        tool_name: str,
        risk_tier: RiskTier,
        args: dict[str, Any],
        voice_prompt: str,
        ttl_seconds: int = 900,
    ) -> PendingApprovalRequest:
        ticket_id = f"apr_{uuid.uuid4().hex[:12]}"
        action_digest = sha256_canonical_hex({"tool_name": tool_name, "args": args})
        plan_hash = sha256_canonical_hex(
            {"session_id": session_id, "tool_call_id": tool_call_id, "action_digest": action_digest}
        )
        expires_at = (datetime.now(UTC) + timedelta(seconds=ttl_seconds)).isoformat()
        challenge_payload = {
            "ticketId": ticket_id,
            "tenantId": tenant_id,
            "actionDigest": action_digest,
            "expectedVersion": 1,
            "policyVersion": "v1",
            "expiresAt": expires_at,
            "nonce": secrets.token_hex(8),
        }
        challenge_str = issue_hmac_ui_challenge(challenge_payload, self._hmac_secret)
        ticket = PendingApprovalRequest(
            ticket_id=ticket_id,
            session_id=session_id,
            tenant_id=tenant_id,
            tool_call_id=tool_call_id,
            tool_name=tool_name,
            risk_tier=risk_tier,
            args=args,
            plan_hash=plan_hash,
            action_digest=action_digest,
            expected_version=1,
            policy_version="v1",
            hmac_challenge=challenge_str,
            expires_at=expires_at,
            voice_prompt=voice_prompt,
            status="pending",
        )
        if len(self._tickets) >= 10_000:
            self._tickets.pop(next(iter(self._tickets)), None)
        self._tickets[ticket_id] = ticket
        return ticket

    def expire_session_tickets(self, session_id: str) -> int:
        count = 0
        for t in self._tickets.values():
            if t.session_id == session_id and t.status == "pending":
                t.status = "expired"
                count += 1
        return count

    def verify_and_resolve(
        self,
        *,
        ticket_id: str,
        decision: str,
        hmac_challenge: str,
        expected_plan_hash: str | None = None,
        expected_session_id: str | None = None,
        approver_key_id: str | None = None,
        ed25519_signature_b64url: str | None = None,
        now_utc: datetime | None = None,
    ) -> tuple[bool, str, PendingApprovalRequest | None]:
        """Verify HMAC challenge, session binding, TTL, plan_hash immutability lock, and optional Ed25519 signature."""
        ticket = self._tickets.get(ticket_id)
        if ticket is None:
            return False, "APPROVAL_TICKET_NOT_FOUND", None
        if expected_session_id is not None and ticket.session_id != expected_session_id:
            return False, "APPROVAL_TICKET_SESSION_MISMATCH", ticket
        if ticket.status != "pending":
            return False, "APPROVAL_TICKET_ALREADY_RESOLVED", ticket

        if expected_plan_hash is not None and not hmac.compare_digest(
            expected_plan_hash, ticket.plan_hash
        ):
            return False, "PLAN_HASH_TAMPERED", ticket

        now = now_utc or datetime.now(UTC)
        ok_hmac, hmac_code, _ = verify_hmac_ui_challenge(
            hmac_challenge,
            self._hmac_secret,
            expected_ticket_id=ticket.ticket_id,
            expected_tenant_id=ticket.tenant_id,
            expected_action_digest=ticket.action_digest,
            now=now,
        )
        if not ok_hmac:
            if hmac_code == "TICKET_EXPIRED_FAIL_CLOSED":
                ticket.status = "expired"
            return False, hmac_code, ticket

        # Optional Ed25519 receipt verification using out-of-band pinned key registry
        if approver_key_id is not None or ed25519_signature_b64url is not None:
            if not approver_key_id or not ed25519_signature_b64url:
                return False, "ED25519_INCOMPLETE_RECEIPT", ticket
            pubkey = self._pinned_approver_pubkeys.get(approver_key_id)
            if pubkey is None:
                return False, "UNPINNED_APPROVER_KEY", ticket
            signed_msg = canonicalize_jcs(
                {
                    "ticket_id": ticket.ticket_id,
                    "plan_hash": ticket.plan_hash,
                    "action_digest": ticket.action_digest,
                    "decision": decision,
                }
            ).encode("utf-8")
            try:
                pubkey.verify(_b64url_decode(ed25519_signature_b64url), signed_msg)
            except (ValueError, InvalidSignature):
                return False, "ED25519_SIGNATURE_INVALID", ticket

        if decision == "approved":
            ticket.status = "approved"
            return True, "APPROVED", ticket
        ticket.status = "rejected"
        return True, "REJECTED", ticket

    def list_pending(self, session_id: str | None = None) -> list[PendingApprovalRequest]:
        return [
            t
            for t in self._tickets.values()
            if t.status == "pending" and (session_id is None or t.session_id == session_id)
        ]
