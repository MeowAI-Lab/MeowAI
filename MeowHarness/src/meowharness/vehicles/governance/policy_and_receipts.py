"""Vehicle 3B: Shell 7-Level AST, Local+OPA(Shadow), ConSecA, Trust Ladder, JCS+Ed25519 Receipts & Kill Switch."""

from __future__ import annotations

import base64
import re
import shlex
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field

from meowharness.domain.errors import (
    ApprovalRequiredError,
    PolicyDeniedError,
    ReceiptVerificationError,
)
from meowharness.domain.models import PermissionMode, PermissionTier, Principal
from meowharness.domain.ports import ClockPort, SystemClock, canonical_json_bytes, sha256_hex
from meowharness.domain.protocols import ToolSpec
from meowharness.vehicles.workspace.fs_and_repomap import is_protected_path


class KillSwitchLevel(StrEnum):
    NORMAL = "normal"
    TOOL_SHEDDING = "tool_shedding"
    HUMAN_FALLBACK = "human_fallback"
    GLOBAL_KILL = "global_kill"


class RuntimeControlPlane:
    def __init__(self) -> None:
        self.level = KillSwitchLevel.NORMAL
        self.reason = ""
        self.shed_tools: set[str] = set()

    def set_level(self, level: KillSwitchLevel, *, reason: str = "") -> None:
        self.level = level
        self.reason = reason

    def restore_all(self) -> None:
        self.level = KillSwitchLevel.NORMAL
        self.reason = ""
        self.shed_tools.clear()

    def assert_model_allowed(self) -> None:
        if self.level in (KillSwitchLevel.GLOBAL_KILL, KillSwitchLevel.HUMAN_FALLBACK):
            raise PolicyDeniedError(f"Runtime halted ({self.level.value}): {self.reason}", rule_id="KILL_SWITCH")

    def assert_tool_allowed(self, tool_name: str, tier: PermissionTier) -> None:
        self.assert_model_allowed()
        if tool_name in self.shed_tools:
            raise PolicyDeniedError(f"Tool '{tool_name}' shed.", rule_id="TOOL_SHED")
        if self.level == KillSwitchLevel.TOOL_SHEDDING and tier != PermissionTier.L0_READ:
            raise PolicyDeniedError(
                f"Tool Capability Shedding active: write tool '{tool_name}' disabled; L0 reads preserved.",
                rule_id="TOOL_CAPABILITY_SHEDDING",
            )


class TrustLadder:
    """0-1000 dynamic behavioral trust ladder."""

    def __init__(self) -> None:
        self._scores: dict[str, int] = {}

    def score_of(self, principal: Principal) -> int:
        return self._scores.get(principal.user_id, principal.trust_score)

    def penalize(self, principal: Principal, delta: int = 100) -> int:
        val = max(0, self.score_of(principal) - abs(delta))
        self._scores[principal.user_id] = val
        return val

    def assert_permitted(self, principal: Principal, tier: PermissionTier) -> None:
        sc = self.score_of(principal)
        if sc < 300:
            raise PolicyDeniedError("Principal SUSPENDED (trust < 300).", rule_id="TRUST_SUSPENDED")
        if sc < 500 and tier != PermissionTier.L0_READ:
            raise PolicyDeniedError("Principal RESTRICTED (trust < 500); write tools blocked.", rule_id="TRUST_RESTRICTED")


class PolicyAction(StrEnum):
    ALLOW = "allow"
    ASK = "ask"
    DENY = "deny"


class PolicyDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    action: PolicyAction
    rule_id: str
    reason: str
    bypass_immune: bool = False


_FORBIDDEN_VERBS = frozenset({"sudo", "mkfs", "dd", "shutdown", "reboot", "chmod"})
_READONLY_VERBS = frozenset({"ls", "cat", "head", "tail", "wc", "pwd", "echo", "rg", "grep", "pytest"})


class ShellAstGuard:
    """7-level compound shell parser blocking quoted .env, 2nd sed -i, env prefix, subshell, redirect & lsof!=ls."""

    def __init__(self, *, allowed_prefixes: tuple[str, ...] = ()) -> None:
        self.allowed_prefixes = allowed_prefixes

    def _split_compound(self, cmd: str) -> list[str]:
        segs: list[str] = []
        buf: list[str] = []
        in_s = False
        in_d = False
        i = 0
        while i < len(cmd):
            ch = cmd[i]
            if ch == "'" and not in_d:
                in_s = not in_s
                buf.append(ch)
                i += 1
            elif ch == '"' and not in_s:
                in_d = not in_d
                buf.append(ch)
                i += 1
            elif not in_s and not in_d:
                if cmd[i : i + 2] in ("&&", "||"):
                    if "".join(buf).strip():
                        segs.append("".join(buf).strip())
                    buf.clear()
                    i += 2
                    continue
                if ch in (";", "|", "\n"):
                    if "".join(buf).strip():
                        segs.append("".join(buf).strip())
                    buf.clear()
                    i += 1
                    continue
                buf.append(ch)
                i += 1
            else:
                buf.append(ch)
                i += 1
        if "".join(buf).strip():
            segs.append("".join(buf).strip())
        return segs

    def inspect_command(self, command: str) -> PolicyDecision:
        if "$(" in command or "`" in command:
            return PolicyDecision(action=PolicyAction.DENY, rule_id="SHELL_SUBSHELL_DENY", reason="Subshell forbidden.", bypass_immune=True)
        if re.search(r"(?:^|\s)[12]?>>?\s*[^\s]+", command):
            return PolicyDecision(action=PolicyAction.DENY, rule_id="SHELL_REDIRECT_DENY", reason="Redirect forbidden.", bypass_immune=True)

        segs = self._split_compound(command)
        if not segs:
            return PolicyDecision(action=PolicyAction.DENY, rule_id="SHELL_EMPTY", reason="Empty command.")

        verdicts: list[PolicyDecision] = []
        for seg in segs:
            try:
                toks = shlex.split(seg)
            except ValueError:
                return PolicyDecision(action=PolicyAction.DENY, rule_id="SHELL_PARSE_ERR", reason="Unclosed quote.", bypass_immune=True)
            idx = 0
            while idx < len(toks) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=.*", toks[idx]):
                idx += 1
            if idx >= len(toks):
                continue
            verb = Path(toks[idx]).name.lower()
            args = toks[idx + 1 :]
            for arg in args:
                if is_protected_path(arg):
                    return PolicyDecision(
                        action=PolicyAction.DENY,
                        rule_id="SHELL_PROTECTED_PATH",
                        reason=f"Protected path '{arg}' in shell command.",
                        bypass_immune=True,
                    )
            if verb in _FORBIDDEN_VERBS or verb == "rm":
                return PolicyDecision(action=PolicyAction.DENY, rule_id="SHELL_FORBIDDEN_VERB", reason=f"Verb '{verb}' denied.", bypass_immune=True)
            if verb == "sed" and any(a.startswith("-i") for a in args):
                return PolicyDecision(action=PolicyAction.DENY, rule_id="SED_INPLACE_DENY", reason="sed -i denied.", bypass_immune=True)
            if verb in _READONLY_VERBS or any(seg == p or seg.startswith(f"{p} ") for p in self.allowed_prefixes):
                verdicts.append(PolicyDecision(action=PolicyAction.ALLOW, rule_id="SHELL_RO_ALLOW", reason="Read-only."))
            else:
                verdicts.append(PolicyDecision(action=PolicyAction.ASK, rule_id="SHELL_ASK", reason=f"Verb '{verb}' needs approval."))

        for v in verdicts:
            if v.action == PolicyAction.DENY:
                return v
        for v in verdicts:
            if v.action == PolicyAction.ASK:
                return v
        return PolicyDecision(action=PolicyAction.ALLOW, rule_id="SHELL_ALL_ALLOW", reason="All segments allowed.")


OpaEvaluatorFn = Callable[[dict[str, Any]], Awaitable[PolicyDecision]]


@dataclass(slots=True)
class OpaPolicyAdapter:
    mode: Literal["shadow", "enforce"] = "shadow"
    opa_url: str = "http://127.0.0.1:8181/v1/data/meowharness/authz"
    evaluator: OpaEvaluatorFn | None = None
    shadow_diffs: list[dict[str, str]] = field(default_factory=list)

    async def evaluate_with_local(
        self, *, local_decision: PolicyDecision, opa_input: dict[str, Any]
    ) -> PolicyDecision:
        if self.evaluator is None:
            return local_decision
        opa_dec = await self.evaluator(opa_input)
        if self.mode == "shadow":
            if opa_dec.action != local_decision.action:
                self.shadow_diffs.append(
                    {
                        "tool": str(opa_input.get("tool_name", "")),
                        "local": local_decision.action.value,
                        "opa": opa_dec.action.value,
                    }
                )
            return local_decision
        if local_decision.bypass_immune and local_decision.action == PolicyAction.DENY:
            return local_decision
        return opa_dec


class SignedReceipt(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    receipt_type: Literal["human.approval.v1", "agent.action.v1"]
    receipt_id: str
    key_id: str
    policy_version: str
    action_digest: str = Field(min_length=64, max_length=64)
    idempotency_key: str
    issued_at_utc: datetime
    expires_at_utc: datetime
    parent_approval_ref: str | None = None
    previous_receipt_hash: str = ""
    signature_b64: str
    inline_public_key_b64: str | None = None  # Deliberately ignored!

    def signable_bytes(self) -> bytes:
        return canonical_json_bytes(
            {
                "receipt_type": self.receipt_type,
                "receipt_id": self.receipt_id,
                "key_id": self.key_id,
                "policy_version": self.policy_version,
                "action_digest": self.action_digest,
                "idempotency_key": self.idempotency_key,
                "issued_at_utc": self.issued_at_utc.isoformat(),
                "expires_at_utc": self.expires_at_utc.isoformat(),
                "parent_approval_ref": self.parent_approval_ref,
                "previous_receipt_hash": self.previous_receipt_hash,
            }
        )

    def receipt_hash(self) -> str:
        return sha256_hex(self.signable_bytes() + self.signature_b64.encode("utf-8"))


@dataclass(slots=True)
class PinnedKeyRegistry:
    approver_keys: dict[str, Ed25519PublicKey] = field(default_factory=dict)
    agent_keys: dict[str, Ed25519PublicKey] = field(default_factory=dict)


def sign_receipt(
    *,
    private_key: Ed25519PrivateKey,
    receipt_type: Literal["human.approval.v1", "agent.action.v1"],
    receipt_id: str,
    key_id: str,
    policy_version: str,
    action_digest: str,
    idempotency_key: str,
    issued_at_utc: datetime,
    ttl_seconds: float = 300.0,
    parent_approval_ref: str | None = None,
    previous_receipt_hash: str = "",
) -> SignedReceipt:
    draft = SignedReceipt(
        receipt_type=receipt_type,
        receipt_id=receipt_id,
        key_id=key_id,
        policy_version=policy_version,
        action_digest=action_digest,
        idempotency_key=idempotency_key,
        issued_at_utc=issued_at_utc,
        expires_at_utc=issued_at_utc + timedelta(seconds=ttl_seconds),
        parent_approval_ref=parent_approval_ref,
        previous_receipt_hash=previous_receipt_hash,
        signature_b64="pending",
    )
    sig = private_key.sign(draft.signable_bytes())
    return draft.model_copy(update={"signature_b64": base64.b64encode(sig).decode("ascii")})


class DualAuthorityReceiptVerifier:
    def __init__(
        self,
        *,
        registry: PinnedKeyRegistry,
        expected_policy_version: str = "1.0",
        clock: ClockPort | None = None,
    ) -> None:
        self.registry = registry
        self.expected_policy_version = expected_policy_version
        self._clock = clock or SystemClock()
        self._consumed: set[str] = set()

    def _verify_one(
        self,
        receipt: SignedReceipt,
        *,
        expected_type: Literal["human.approval.v1", "agent.action.v1"],
        expected_digest: str,
    ) -> None:
        if receipt.receipt_type != expected_type:
            raise ReceiptVerificationError("Receipt type mismatch", error_code="TYPE_MISMATCH")
        if receipt.policy_version != self.expected_policy_version:
            raise ReceiptVerificationError("Stale policy_version", error_code="STALE_POLICY")
        if receipt.expires_at_utc <= self._clock.now_utc():
            raise ReceiptVerificationError("Receipt expired", error_code="EXPIRED")
        if receipt.action_digest != expected_digest:
            raise ReceiptVerificationError("Action digest mismatch", error_code="DIGEST_MISMATCH")
        pool = self.registry.approver_keys if expected_type == "human.approval.v1" else self.registry.agent_keys
        pub = pool.get(receipt.key_id)
        if pub is None:
            raise ReceiptVerificationError(
                f"Key '{receipt.key_id}' not in pinned {expected_type} registry (forged/Confused Deputy).",
                error_code="UNPINNED_KEY",
            )
        try:
            pub.verify(base64.b64decode(receipt.signature_b64, validate=True), receipt.signable_bytes())
        except (ValueError, InvalidSignature) as exc:
            raise ReceiptVerificationError("Invalid Ed25519 signature", error_code="BAD_SIG") from exc

    def verify_and_consume(
        self,
        *,
        approval: SignedReceipt,
        action: SignedReceipt,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> None:
        digest = sha256_hex({"tool_name": tool_name, "arguments": arguments})
        self._verify_one(approval, expected_type="human.approval.v1", expected_digest=digest)
        self._verify_one(action, expected_type="agent.action.v1", expected_digest=digest)
        if action.parent_approval_ref != approval.receipt_id:
            raise ReceiptVerificationError("Broken parent_approval_ref chain", error_code="BROKEN_CHAIN")
        if action.idempotency_key != approval.idempotency_key:
            raise ReceiptVerificationError("Idempotency key mismatch", error_code="IDEM_MISMATCH")
        if action.idempotency_key in self._consumed:
            raise ReceiptVerificationError("Receipt replay blocked", error_code="REPLAY")
        self._consumed.add(action.idempotency_key)


class GovernancePolicyEngine:
    """Unified policy evaluator combining Kill Switch, Trust, Mode, ConSecA, Shell AST, OPA & Receipts."""

    def __init__(
        self,
        *,
        control_plane: RuntimeControlPlane | None = None,
        trust_ladder: TrustLadder | None = None,
        shell_guard: ShellAstGuard | None = None,
        opa: OpaPolicyAdapter | None = None,
        receipt_verifier: DualAuthorityReceiptVerifier | None = None,
    ) -> None:
        self.control_plane = control_plane or RuntimeControlPlane()
        self.trust_ladder = trust_ladder or TrustLadder()
        self.shell_guard = shell_guard or ShellAstGuard()
        self.opa = opa
        self.receipt_verifier = receipt_verifier

    async def authorize_tool(
        self,
        *,
        spec: ToolSpec,
        arguments: dict[str, Any],
        principal: Principal,
        mode: PermissionMode,
        conseca_allowed: frozenset[str] | None = None,
        receipts: tuple[SignedReceipt, SignedReceipt] | None = None,
    ) -> PolicyDecision:
        self.control_plane.assert_tool_allowed(spec.name, spec.permission_tier)
        self.trust_ladder.assert_permitted(principal, spec.permission_tier)

        if spec.permission_tier == PermissionTier.L3_FORBIDDEN:
            raise PolicyDeniedError(f"L3 tool '{spec.name}' unconditionally denied.", rule_id="L3_DENY")
        if mode == PermissionMode.PLAN and (spec.permission_tier != PermissionTier.L0_READ or spec.mutates_workspace):
            raise PolicyDeniedError(f"PlanMode physically blocks mutating tool '{spec.name}'.", rule_id="PLAN_MODE_DENY")
        if spec.permission_tier != PermissionTier.L0_READ and "write" not in principal.scopes:
            raise PolicyDeniedError(f"Principal lacks write scope for '{spec.name}'.", rule_id="SCOPE_DENY")
        if conseca_allowed is not None and spec.name not in conseca_allowed:
            raise PolicyDeniedError(f"Tool '{spec.name}' outside ConSecA intent policy.", rule_id="CONSECA_DENY")

        for k in ("path", "file_path", "target_path"):
            if k in arguments and isinstance(arguments[k], str) and is_protected_path(arguments[k]):
                raise PolicyDeniedError(f"Protected path '{arguments[k]}' blocked.", rule_id="PROTECTED_PATH")

        decision = PolicyDecision(action=PolicyAction.ALLOW, rule_id="DEFAULT_ALLOW", reason="Permitted.")
        if "command" in arguments and isinstance(arguments["command"], str):
            decision = self.shell_guard.inspect_command(arguments["command"])
        elif spec.permission_tier == PermissionTier.L2_HIGH_RISK_WRITE:
            if mode == PermissionMode.BYPASS_PERMISSIONS and not spec.bypass_immune:
                decision = PolicyDecision(action=PolicyAction.ALLOW, rule_id="BYPASS_SANDBOX_ALLOW", reason="Sandbox bypass.")
            elif mode == PermissionMode.ACCEPT_EDITS and spec.name in ("edit_file", "apply_patch", "write_file"):
                decision = PolicyDecision(action=PolicyAction.ALLOW, rule_id="ACCEPT_EDITS_ALLOW", reason="acceptEdits.")
            else:
                decision = PolicyDecision(action=PolicyAction.ASK, rule_id="L2_ASK", reason="L2 write requires approval.")

        if self.opa is not None:
            decision = await self.opa.evaluate_with_local(
                local_decision=decision,
                opa_input={"tool_name": spec.name, "tier": spec.permission_tier.value, "user_id": principal.user_id},
            )

        if decision.action == PolicyAction.DENY:
            self.trust_ladder.penalize(principal, delta=50)
            raise PolicyDeniedError(decision.reason, rule_id=decision.rule_id)

        if decision.action == PolicyAction.ASK:
            if mode == PermissionMode.DONT_ASK:
                raise PolicyDeniedError(f"Headless dontAsk mode auto-denied '{spec.name}'.", rule_id="DONT_ASK_DENY")
            if receipts is not None and self.receipt_verifier is not None:
                self.receipt_verifier.verify_and_consume(
                    approval=receipts[0], action=receipts[1], tool_name=spec.name, arguments=arguments
                )
                return PolicyDecision(action=PolicyAction.ALLOW, rule_id="RECEIPT_VERIFIED", reason="Dual-authority receipt valid.")
            raise ApprovalRequiredError(
                decision.reason,
                ticket_id=f"apv_{spec.name}",
                action_digest=sha256_hex({"tool_name": spec.name, "arguments": arguments}),
            )
        return decision
