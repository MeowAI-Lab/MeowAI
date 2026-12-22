"""Shared Cryptographic Primitives: UTF-16 RFC 8785 JCS, HMAC-SHA256 UI Challenge & Array, Ed25519, AES-256-GCM.

Guaranteed byte-for-byte parity with `MeowConsole/src/server/crypto/jcs.ts` & `receipts.ts`:
1. `canonicalize_jcs`: UTF-16 code-unit key sort, rejects `NaN`/`Infinity`, normalizes `-0.0` -> `"0"`,
   normalizes integral floats (e.g. `1.0` -> `"1"`) to match ECMAScript `JSON.stringify` & RFC 8785.
2. `issue_hmac_ui_challenge` / `verify_hmac_ui_challenge`: exact stateless `<b64url(jcs)>.<hex_hmac>`
   wire contract matching `MeowConsole` HITL Approval Control Plane!
3. `sign_approval_hmac_array` / `verify_approval_hmac_array`: injective JSON-array HMAC-SHA256
   defeating `\\n` retupling collisions (Vercel AI SDK fix).
4. `Aes256GcmVaultCipher`: AEAD AES-256-GCM with random 96-bit CSPRNG nonce per secret (fixes CBC/static IV).
5. `PinnedKeyRegistry` + `SignedExecutionReceipt` + `sign_dual_authority_receipt` / `verify_dual_authority_receipt`:
   out-of-band key pinning separating `human_approver` vs `agent_executor` keys.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import os
import re
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KeyRole = Literal["human_approver", "agent_executor"]

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _format_es2015_number(value: float) -> str:
    """Exact RFC 8785 §3.2.2.3 (ECMAScript Number::toString) IEEE-754 double serialization."""
    if not math.isfinite(value):
        raise ValueError("JCS_NON_FINITE_NUMBER: NaN/Infinity forbidden in RFC 8785 JCS")
    if value == 0.0:
        return "0"
    sign = "-" if value < 0 else ""
    dec = Decimal(repr(abs(value)))
    tup = dec.as_tuple()
    assert isinstance(tup.exponent, int)
    digits = "".join(str(d) for d in tup.digits).rstrip("0")
    exp = tup.exponent + (len(tup.digits) - len(digits))
    k = len(digits)
    n = k + exp

    if k <= n <= 21:
        return sign + digits + ("0" * (n - k))
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + ("0" * (-n)) + digits
    mantissa = digits[0] if k == 1 else f"{digits[0]}.{digits[1:]}"
    e = n - 1
    e_sign = "+" if e > 0 else "-"
    return f"{sign}{mantissa}e{e_sign}{abs(e)}"


def canonicalize_jcs(value: Any) -> str:
    """RFC 8785 deterministic canonical JSON with UTF-16 code-unit key ordering."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return _format_es2015_number(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonicalize_jcs(item) for item in value) + "]"
    if isinstance(value, dict):
        for raw_k in value:
            if not isinstance(raw_k, str):
                raise TypeError(f"JCS_NON_STRING_DICT_KEY: {type(raw_k).__name__}")
        keys = sorted(
            value.keys(),
            key=lambda s: s.encode("utf-16-be"),
        )
        items = [
            f"{json.dumps(k, ensure_ascii=False)}:{canonicalize_jcs(value[k])}"
            for k in keys
        ]
        return "{" + ",".join(items) + "}"
    raise TypeError(f"JCS_UNSUPPORTED_TYPE: {type(value).__name__}")


def sha256_jcs_hex(value: Any) -> str:
    return hashlib.sha256(canonicalize_jcs(value).encode("utf-8")).hexdigest()


def b64url_encode(raw: bytes | str) -> str:
    data = raw.encode("utf-8") if isinstance(raw, str) else raw
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(encoded: str) -> bytes:
    if not _B64URL_RE.match(encoded):
        raise ValueError("INVALID_BASE64URL: padding or illegal character detected")
    pad = "=" * ((4 - len(encoded) % 4) % 4)
    return base64.urlsafe_b64decode(encoded + pad)


def issue_hmac_ui_challenge(payload: dict[str, Any], hmac_secret: str) -> str:
    """Issue stateless HMAC-SHA256 UI Challenge matching `MeowConsole/src/server/crypto/receipts.ts`."""
    encoded = b64url_encode(canonicalize_jcs(payload))
    mac = hmac.new(hmac_secret.encode("utf-8"), encoded.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{encoded}.{mac}"


def verify_hmac_ui_challenge(
    challenge: str,
    hmac_secret: str,
    *,
    expected_ticket_id: str | None = None,
    expected_tenant_id: str | None = None,
    expected_action_digest: str | None = None,
    expected_version: int | None = None,
    expected_policy_version: str | None = None,
    now: datetime | None = None,
) -> tuple[bool, str, dict[str, Any] | None]:
    """Verify stateless HMAC-SHA256 UI Challenge with constant-time MAC & fail-closed TTL checks."""
    parts = challenge.split(".")
    if len(parts) != 2:
        return False, "HMAC_CHALLENGE_TAMPERED", None
    encoded, mac_hex = parts
    if not _HEX64_RE.match(mac_hex):
        return False, "HMAC_CHALLENGE_TAMPERED", None
    expected_mac = hmac.new(
        hmac_secret.encode("utf-8"), encoded.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(mac_hex.lower(), expected_mac.lower()):
        return False, "HMAC_CHALLENGE_TAMPERED", None
    try:
        parsed_raw = json.loads(b64url_decode(encoded).decode("utf-8"))
    except Exception:
        return False, "HMAC_CHALLENGE_TAMPERED", None
    if not isinstance(parsed_raw, dict):
        return False, "HMAC_CHALLENGE_TAMPERED", None
    parsed: dict[str, Any] = parsed_raw

    ticket_val = parsed.get("ticketId", parsed.get("ticket_id"))
    tenant_val = parsed.get("tenantId", parsed.get("tenant_id"))
    digest_val = parsed.get("actionDigest", parsed.get("payload_sha256"))
    expires_at_raw = parsed.get("expiresAt", parsed.get("expires_at"))

    if expected_ticket_id is not None and ticket_val != expected_ticket_id:
        return False, "HMAC_CHALLENGE_TAMPERED", None
    if expected_tenant_id is not None and tenant_val != expected_tenant_id:
        return False, "HMAC_CHALLENGE_TAMPERED", None
    if expected_version is not None and parsed.get("expectedVersion") != expected_version:
        return False, "HMAC_CHALLENGE_TAMPERED", None
    if expected_action_digest is not None and digest_val != expected_action_digest:
        return False, "CONFUSED_DEPUTY_DIGEST_MISMATCH", None
    if expected_policy_version is not None and parsed.get("policyVersion") != expected_policy_version:
        return False, "STALE_POLICY_VERSION", None
    if isinstance(expires_at_raw, str):
        ts = now or datetime.now(UTC)
        try:
            exp = datetime.fromisoformat(expires_at_raw.replace("Z", "+00:00"))
        except ValueError:
            return False, "HMAC_CHALLENGE_TAMPERED", None
        if exp.tzinfo is None:
            return False, "HMAC_CHALLENGE_TAMPERED", None
        if ts > exp:
            return False, "TICKET_EXPIRED_FAIL_CLOSED", None
    elif expires_at_raw is not None:
        return False, "HMAC_CHALLENGE_TAMPERED", None
    return True, "VERIFIED", parsed


def sign_approval_hmac_array(
    *,
    hmac_secret: str,
    approval_id: str,
    tool_call_id: str,
    tool_name: str,
    input_digest: str,
    plan_hash: str,
    domain_tag: str = "meowhub-tool-approval-v2",
) -> str:
    """Injective JSON-array HMAC-SHA256 (fixes `\\n` retupling collisions)."""
    payload = canonicalize_jcs(
        [
            domain_tag,
            approval_id,
            tool_call_id,
            tool_name,
            input_digest,
            plan_hash,
        ]
    )
    return hmac.new(hmac_secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_approval_hmac_array(
    *,
    hmac_secret: str,
    signature_hex: str,
    approval_id: str,
    tool_call_id: str,
    tool_name: str,
    input_digest: str,
    plan_hash: str,
    domain_tag: str = "meowhub-tool-approval-v2",
) -> bool:
    expected = sign_approval_hmac_array(
        hmac_secret=hmac_secret,
        approval_id=approval_id,
        tool_call_id=tool_call_id,
        tool_name=tool_name,
        input_digest=input_digest,
        plan_hash=plan_hash,
        domain_tag=domain_tag,
    )
    return hmac.compare_digest(signature_hex.lower(), expected.lower())


class Aes256GcmVaultCipher:
    """AEAD AES-256-GCM cipher with random 96-bit CSPRNG nonce per secret."""

    def __init__(self, key_32_bytes: bytes) -> None:
        if len(key_32_bytes) != 32 or key_32_bytes == b"\x00" * 32:
            raise ValueError("AES-256-GCM requires a non-zero 32-byte master key")
        self._aead = AESGCM(key_32_bytes)

    def encrypt(self, plaintext: str, *, aad: str = "") -> str:
        nonce = os.urandom(12)
        ct = self._aead.encrypt(nonce, plaintext.encode("utf-8"), aad.encode("utf-8") or None)
        return f"v1.{b64url_encode(nonce)}.{b64url_encode(ct)}"

    def decrypt(self, ciphertext: str, *, aad: str = "") -> str:
        parts = ciphertext.split(".")
        if len(parts) != 3 or parts[0] != "v1":
            raise ValueError("Malformed AES-256-GCM envelope")
        nonce = b64url_decode(parts[1])
        ct = b64url_decode(parts[2])
        raw = self._aead.decrypt(nonce, ct, aad.encode("utf-8") or None)
        return raw.decode("utf-8")


@dataclass
class PinnedKeyEntry:
    key_id: str
    role: KeyRole
    public_key: Ed25519PublicKey
    private_key: Ed25519PrivateKey | None = None
    revoked: bool = False
    expires_at: datetime = field(default_factory=lambda: datetime.now(UTC) + timedelta(days=365))


class PinnedKeyRegistry:
    """Out-of-Band Trusted Key Registry separating approver vs executor keys (Ch14 §14.4)."""

    def __init__(self) -> None:
        self._keys: dict[str, PinnedKeyEntry] = {}

    def register(self, entry: PinnedKeyEntry) -> None:
        self._keys[entry.key_id] = entry

    def revoke(self, key_id: str) -> None:
        if key_id in self._keys:
            self._keys[key_id].revoked = True

    def get_verified_public_key(
        self,
        key_id: str,
        expected_role: KeyRole,
        *,
        now: datetime | None = None,
    ) -> Ed25519PublicKey | None:
        entry = self._keys.get(key_id)
        if entry is None or entry.role != expected_role or entry.revoked:
            return None
        ts = now or datetime.now(UTC)
        if ts > entry.expires_at:
            return None
        return entry.public_key

    def get_signing_private_key(
        self,
        key_id: str,
        expected_role: KeyRole,
        *,
        now: datetime | None = None,
    ) -> Ed25519PrivateKey:
        entry = self._keys.get(key_id)
        if entry is None or entry.role != expected_role or entry.revoked or entry.private_key is None:
            raise PermissionError(f"UNPINNED_OR_REVOKED_KEY:{key_id}")
        ts = now or datetime.now(UTC)
        if ts > entry.expires_at:
            raise PermissionError(f"EXPIRED_SIGNING_KEY:{key_id}")
        return entry.private_key

    @classmethod
    def create_default_dev_registry(cls) -> PinnedKeyRegistry:
        reg = cls()
        approver_priv = Ed25519PrivateKey.generate()
        agent_priv = Ed25519PrivateKey.generate()
        reg.register(
            PinnedKeyEntry(
                key_id="approver-ed25519-k1",
                role="human_approver",
                public_key=approver_priv.public_key(),
                private_key=approver_priv,
            )
        )
        reg.register(
            PinnedKeyEntry(
                key_id="agent-ed25519-k1",
                role="agent_executor",
                public_key=agent_priv.public_key(),
                private_key=agent_priv,
            )
        )
        return reg


@dataclass(frozen=True)
class SignedExecutionReceipt:
    receipt_type: Literal["human.approval.v1", "agent.action.v1"]
    receipt_id: str
    key_id: str
    ticket_id: str
    org_id: str
    policy_version: str
    action_digest: str
    plan_hash: str
    idempotency_key: str
    parent_approval_ref: str | None
    previous_receipt_hash: str
    issued_at: str
    expires_at: str
    signature_b64url: str
    receipt_hash: str


def sign_dual_authority_receipt(
    registry: PinnedKeyRegistry,
    *,
    receipt_type: Literal["human.approval.v1", "agent.action.v1"],
    key_id: str,
    ticket_id: str,
    org_id: str,
    policy_version: str,
    action_digest: str,
    plan_hash: str,
    idempotency_key: str,
    parent_approval_ref: str | None,
    previous_receipt_hash: str,
    ttl_seconds: int = 900,
) -> SignedExecutionReceipt:
    role: KeyRole = "human_approver" if receipt_type == "human.approval.v1" else "agent_executor"
    priv = registry.get_signing_private_key(key_id, role)
    now = datetime.now(UTC)
    unsigned = {
        "receipt_type": receipt_type,
        "receipt_id": f"rcpt_{uuid.uuid4().hex[:14]}",
        "key_id": key_id,
        "ticket_id": ticket_id,
        "org_id": org_id,
        "policy_version": policy_version,
        "action_digest": action_digest,
        "plan_hash": plan_hash,
        "idempotency_key": idempotency_key,
        "parent_approval_ref": parent_approval_ref,
        "previous_receipt_hash": previous_receipt_hash,
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(seconds=ttl_seconds)).isoformat(),
    }
    canonical = canonicalize_jcs(unsigned).encode("utf-8")
    sig = b64url_encode(priv.sign(canonical))
    rcpt_hash = sha256_jcs_hex({**unsigned, "signature_b64url": sig})
    return SignedExecutionReceipt(
        receipt_type=receipt_type,
        receipt_id=str(unsigned["receipt_id"]),
        key_id=key_id,
        ticket_id=ticket_id,
        org_id=org_id,
        policy_version=policy_version,
        action_digest=action_digest,
        plan_hash=plan_hash,
        idempotency_key=idempotency_key,
        parent_approval_ref=parent_approval_ref,
        previous_receipt_hash=previous_receipt_hash,
        issued_at=str(unsigned["issued_at"]),
        expires_at=str(unsigned["expires_at"]),
        signature_b64url=sig,
        receipt_hash=rcpt_hash,
    )


def verify_dual_authority_receipt(
    registry: PinnedKeyRegistry,
    receipt: SignedExecutionReceipt,
    *,
    expected_action_digest: str,
    expected_plan_hash: str,
    expected_policy_version: str,
    now: datetime | None = None,
) -> tuple[bool, str]:
    """Verify Ed25519 receipt strictly against Out-of-Band PinnedKeyRegistry."""
    role: KeyRole = (
        "human_approver" if receipt.receipt_type == "human.approval.v1" else "agent_executor"
    )
    ts = now or datetime.now(UTC)
    if receipt.policy_version != expected_policy_version:
        return False, "STALE_POLICY_VERSION"
    try:
        exp_dt = datetime.fromisoformat(receipt.expires_at.replace("Z", "+00:00"))
    except ValueError:
        return False, "RECEIPT_MALFORMED_EXPIRES_AT"
    if exp_dt.tzinfo is None:
        return False, "RECEIPT_MALFORMED_EXPIRES_AT"
    if ts > exp_dt:
        return False, "RECEIPT_EXPIRED_FAIL_CLOSED"
    if not hmac.compare_digest(receipt.action_digest, expected_action_digest):
        return False, "CONFUSED_DEPUTY_ACTION_DIGEST_MISMATCH"
    if not hmac.compare_digest(receipt.plan_hash, expected_plan_hash):
        return False, "PLAN_HASH_TAMPERED"

    pub = registry.get_verified_public_key(receipt.key_id, role, now=ts)
    if pub is None:
        return False, "UNPINNED_OR_REVOKED_KEY"

    unsigned = {
        "receipt_type": receipt.receipt_type,
        "receipt_id": receipt.receipt_id,
        "key_id": receipt.key_id,
        "ticket_id": receipt.ticket_id,
        "org_id": receipt.org_id,
        "policy_version": receipt.policy_version,
        "action_digest": receipt.action_digest,
        "plan_hash": receipt.plan_hash,
        "idempotency_key": receipt.idempotency_key,
        "parent_approval_ref": receipt.parent_approval_ref,
        "previous_receipt_hash": receipt.previous_receipt_hash,
        "issued_at": receipt.issued_at,
        "expires_at": receipt.expires_at,
    }
    try:
        pub.verify(b64url_decode(receipt.signature_b64url), canonicalize_jcs(unsigned).encode("utf-8"))
    except (ValueError, InvalidSignature):
        return False, "ED25519_SIGNATURE_INVALID"
    expected_receipt_hash = sha256_jcs_hex({**unsigned, "signature_b64url": receipt.signature_b64url})
    if not hmac.compare_digest(receipt.receipt_hash, expected_receipt_hash):
        return False, "RECEIPT_HASH_TAMPERED"
    return True, "VERIFIED"
