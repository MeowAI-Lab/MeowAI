"""Slot 4: OPA (Local + HTTP/Shadow), Shell AST, 0-1000 Trust Ladder, JCS+Ed25519 Receipts & Kill Switch."""

from __future__ import annotations

import base64
import json
import re
import shlex
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum
from fnmatch import fnmatch
from pathlib import Path
from typing import Any, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import BaseModel, ConfigDict, Field

from meowflow.domain.errors import (
    ApprovalRequiredError,
    PolicyDeniedError,
    ReceiptVerificationError,
)
from meowflow.domain.models import PermissionTier, Principal
from meowflow.domain.ports import (
    ClockPort,
    SystemClock,
    canonical_json_bytes,
    sha256_hex,
)
from meowflow.harness.bus import BaseCapability
from meowflow.harness.context import ModelRequest, RunContext, ToolExecutionRequest


class KillSwitchLevel(StrEnum):
    """3-tier dynamic runtime kill controls."""

    NORMAL = "normal"
    TOOL_SHEDDING = "tool_shedding"  # hot-disable L1/L2 writes; keep L0 reads alive
    HUMAN_FALLBACK = "human_fallback"  # degrade to static/human
    GLOBAL_KILL = "global_kill"  # immediate full stop


class RuntimeControlPlane:
    """Thread/async-safe 3-tier Kill Switch and Tool Capability Shedding controller."""

    def __init__(self) -> None:
        self.level: KillSwitchLevel = KillSwitchLevel.NORMAL
        self.shed_tools: set[str] = set()
        self.reason: str = ""

    def set_level(self, level: KillSwitchLevel, *, reason: str = "") -> None:
        self.level = level
        self.reason = reason

    def shed_tool(self, tool_name: str) -> None:
        self.shed_tools.add(tool_name)

    def restore_all(self) -> None:
        self.level = KillSwitchLevel.NORMAL
        self.shed_tools.clear()
        self.reason = ""

    def assert_model_allowed(self) -> None:
        if self.level == KillSwitchLevel.GLOBAL_KILL:
            raise PolicyDeniedError(
                f"Global Kill Switch active: {self.reason or 'emergency halt'}",
                rule_id="GLOBAL_KILL_SWITCH",
            )
        if self.level == KillSwitchLevel.HUMAN_FALLBACK:
            raise PolicyDeniedError(
                f"Human fallback mode active: {self.reason or 'routed to human operator'}",
                rule_id="HUMAN_FALLBACK_ACTIVE",
            )

    def assert_tool_allowed(self, tool_name: str, tier: PermissionTier) -> None:
        self.assert_model_allowed()
        if tool_name in self.shed_tools:
            raise PolicyDeniedError(
                f"Tool '{tool_name}' is currently shed by RuntimeControlPlane",
                rule_id="TOOL_SHED",
            )
        if self.level == KillSwitchLevel.TOOL_SHEDDING and tier != PermissionTier.L0_READ:
            raise PolicyDeniedError(
                f"Tool Capability Shedding active: write tool '{tool_name}' ({tier.value}) disabled; L0 reads remain available.",
                rule_id="TOOL_CAPABILITY_SHEDDING",
            )


class TrustBand(StrEnum):
    TRUSTED = "trusted"  # 900-1000
    STANDARD = "standard"  # 700-899
    PROBATION = "probation"  # 500-699
    RESTRICTED = "restricted"  # 300-499
    SUSPENDED = "suspended"  # <300


class TrustLadder:
    """Dynamic 0-1000 behavioral trust score restricting write privileges upon violations."""

    def __init__(self, initial_scores: dict[str, int] | None = None) -> None:
        self._scores: dict[str, int] = dict(initial_scores or {})

    def score_of(self, principal: Principal) -> int:
        return self._scores.get(principal.user_id, principal.trust_score)

    def band_of(self, principal: Principal) -> TrustBand:
        score = self.score_of(principal)
        if score >= 900:
            return TrustBand.TRUSTED
        if score >= 700:
            return TrustBand.STANDARD
        if score >= 500:
            return TrustBand.PROBATION
        if score >= 300:
            return TrustBand.RESTRICTED
        return TrustBand.SUSPENDED

    def penalize(self, principal: Principal, delta: int = 100) -> int:
        next_score = max(0, self.score_of(principal) - abs(delta))
        self._scores[principal.user_id] = next_score
        return next_score

    def reward(self, principal: Principal, delta: int = 20) -> int:
        next_score = min(1000, self.score_of(principal) + abs(delta))
        self._scores[principal.user_id] = next_score
        return next_score

    def assert_permitted(self, principal: Principal, tier: PermissionTier) -> None:
        band = self.band_of(principal)
        if band == TrustBand.SUSPENDED:
            raise PolicyDeniedError(
                f"Principal '{principal.user_id}' trust score < 300 (SUSPENDED)",
                rule_id="TRUST_SUSPENDED",
            )
        if band == TrustBand.RESTRICTED and tier != PermissionTier.L0_READ:
            raise PolicyDeniedError(
                f"Principal '{principal.user_id}' is RESTRICTED (score={self.score_of(principal)}); write tools blocked.",
                rule_id="TRUST_RESTRICTED",
            )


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


_PROTECTED_GLOBS: tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.pem",
    "id_rsa*",
    ".git",
    ".git/*",
    "**/.git/**",
)

_FORBIDDEN_VERBS: frozenset[str] = frozenset({"sudo", "mkfs", "dd", "shutdown", "reboot", "chmod"})
_DESTRUCTIVE_VERBS: frozenset[str] = frozenset({"rm", "del", "rmdir", "sed"})
_READONLY_VERBS: frozenset[str] = frozenset({"ls", "cat", "head", "tail", "wc", "pwd", "echo", "rg", "grep"})


def assert_path_contained(root: Path, candidate: str | Path) -> Path:
    """Canonical symlink-resolving path containment check (never uses vulnerable str.startswith)."""
    root_resolved = root.resolve()
    cand_path = Path(candidate)
    resolved = (cand_path if cand_path.is_absolute() else root_resolved / cand_path).resolve()
    if not resolved.is_relative_to(root_resolved):
        raise PolicyDeniedError(
            f"Path traversal blocked: '{candidate}' escapes workspace root",
            rule_id="PATH_ESCAPE_DENY",
        )
    return resolved


def is_protected_path(path_text: str, extra_globs: tuple[str, ...] = ()) -> bool:
    normalized = path_text.strip().strip("\"'").replace("\\", "/")
    basename = Path(normalized).name
    for glob in (*_PROTECTED_GLOBS, *extra_globs):
        if fnmatch(normalized, glob) or fnmatch(basename, glob) or "/.git/" in f"/{normalized}/":
            return True
    return False


class ShellAstGuard:
    """Structural compound-command parser blocking quoted-path, 2nd-sed, subshell & redirect bypasses."""

    def __init__(self, *, allowed_prefixes: tuple[str, ...] = ()) -> None:
        self.allowed_prefixes = allowed_prefixes

    def split_compound_segments(self, command: str) -> list[str]:
        """Split compound shell command on ;, &&, ||, |, newline while preserving quotes."""
        segments: list[str] = []
        buf: list[str] = []
        in_single = False
        in_double = False
        i = 0
        n = len(command)
        while i < n:
            ch = command[i]
            if ch == "'" and not in_double:
                in_single = not in_single
                buf.append(ch)
                i += 1
            elif ch == '"' and not in_single:
                in_double = not in_double
                buf.append(ch)
                i += 1
            elif not in_single and not in_double:
                two = command[i : i + 2]
                if two in ("&&", "||"):
                    seg = "".join(buf).strip()
                    if seg:
                        segments.append(seg)
                    buf.clear()
                    i += 2
                    continue
                if ch in (";", "|", "\n"):
                    seg = "".join(buf).strip()
                    if seg:
                        segments.append(seg)
                    buf.clear()
                    i += 1
                    continue
                buf.append(ch)
                i += 1
            else:
                buf.append(ch)
                i += 1
        tail = "".join(buf).strip()
        if tail:
            segments.append(tail)
        return segments

    def inspect_command(self, command: str) -> PolicyDecision:
        if "$(" in command or "`" in command:
            return PolicyDecision(
                action=PolicyAction.DENY,
                rule_id="SHELL_SUBSHELL_DENY",
                reason="Command substitution ($(...) or backticks) is forbidden.",
                bypass_immune=True,
            )
        if re.search(r"(?:^|\s)[12]?>>?\s*[^\s]+", command):
            return PolicyDecision(
                action=PolicyAction.DENY,
                rule_id="SHELL_REDIRECT_DENY",
                reason="Output shell redirection is forbidden; use controlled workspace write tools.",
                bypass_immune=True,
            )

        segments = self.split_compound_segments(command)
        if not segments:
            return PolicyDecision(
                action=PolicyAction.DENY,
                rule_id="SHELL_EMPTY",
                reason="Empty command rejected.",
            )

        verdicts: list[PolicyDecision] = []
        for seg in segments:
            try:
                tokens = shlex.split(seg)
            except ValueError:
                return PolicyDecision(
                    action=PolicyAction.DENY,
                    rule_id="SHELL_PARSE_ERROR",
                    reason="Malformed/unclosed shell quotes rejected fail-closed.",
                    bypass_immune=True,
                )
            if not tokens:
                continue
            # Skip leading env assignments like FOO=1 rm -rf /
            idx = 0
            while idx < len(tokens) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=.*", tokens[idx]):
                idx += 1
            if idx >= len(tokens):
                continue
            verb = Path(tokens[idx]).name.lower()
            args = tokens[idx + 1 :]

            # Protected path inspection on ALL unquoted & quoted arguments!
            for arg in args:
                if is_protected_path(arg):
                    return PolicyDecision(
                        action=PolicyAction.DENY,
                        rule_id="PROTECTED_PATH_IN_SHELL",
                        reason=f"Shell command references protected path '{arg}'.",
                        bypass_immune=True,
                    )

            if verb in _FORBIDDEN_VERBS:
                return PolicyDecision(
                    action=PolicyAction.DENY,
                    rule_id="FORBIDDEN_SHELL_VERB",
                    reason=f"Forbidden privileged/destructive verb '{verb}'.",
                    bypass_immune=True,
                )
            if verb == "sed" and any(a.startswith("-i") for a in args):
                return PolicyDecision(
                    action=PolicyAction.DENY,
                    rule_id="SED_INPLACE_DENY",
                    reason="In-place 'sed -i' bypasses controlled file editor.",
                    bypass_immune=True,
                )
            if verb == "rm":
                return PolicyDecision(
                    action=PolicyAction.DENY,
                    rule_id="SHELL_RM_DENY",
                    reason="Shell 'rm' is forbidden; use controlled workspace delete with approval.",
                    bypass_immune=True,
                )
            if verb in _DESTRUCTIVE_VERBS:
                verdicts.append(
                    PolicyDecision(
                        action=PolicyAction.ASK,
                        rule_id="SHELL_MUTATING_ASK",
                        reason=f"Potentially mutating verb '{verb}' requires explicit approval.",
                    )
                )
            elif verb in _READONLY_VERBS or any(
                seg == pref or seg.startswith(f"{pref} ") for pref in self.allowed_prefixes
            ):
                verdicts.append(
                    PolicyDecision(
                        action=PolicyAction.ALLOW,
                        rule_id="SHELL_READONLY_ALLOW",
                        reason=f"Read-only verb '{verb}' allowed.",
                    )
                )
            else:
                verdicts.append(
                    PolicyDecision(
                        action=PolicyAction.ASK,
                        rule_id="SHELL_UNKNOWN_VERB_ASK",
                        reason=f"Unclassified shell verb '{verb}' defaults to ASK (fail-closed).",
                    )
                )

        # Compound aggregation rule: ANY DENY -> DENY; ANY ASK -> ASK; ALL ALLOW -> ALLOW.
        for v in verdicts:
            if v.action == PolicyAction.DENY:
                return v
        for v in verdicts:
            if v.action == PolicyAction.ASK:
                return v
        return PolicyDecision(
            action=PolicyAction.ALLOW,
            rule_id="SHELL_ALL_ALLOW",
            reason="All compound segments permitted.",
        )


class LocalRulePolicyEngine:
    """Zero-external-dependency deterministic policy engine (deny > ask > allow + ConSecA + non-interactive)."""

    def __init__(
        self,
        *,
        shell_guard: ShellAstGuard | None = None,
        deny_tools: frozenset[str] = frozenset({"drop_table", "flush_all", "delete_tenant"}),
        ask_tools: frozenset[str] = frozenset(
            {"approve_project_discount", "commit_project_order", "issue_refund"}
        ),
        interactive: bool = True,
        workspace_root: Path | None = None,
    ) -> None:
        self.shell_guard = shell_guard or ShellAstGuard()
        self.deny_tools = set(deny_tools)
        self.ask_tools = set(ask_tools)
        self.interactive = interactive
        self.workspace_root = workspace_root

    @classmethod
    def from_hook_config(
        cls,
        config_path: Path,
        *,
        interactive: bool = True,
        workspace_root: Path | None = None,
    ) -> LocalRulePolicyEngine:
        raw = json.loads(config_path.read_text(encoding="utf-8"))
        ask_tools: set[str] = set()
        deny_tools: set[str] = set()
        for rule in raw.get("rules", []):
            action = rule.get("action")
            for t in rule.get("tool_names", []):
                if action == "ask":
                    ask_tools.add(str(t))
                elif action == "deny":
                    deny_tools.add(str(t))
        return cls(
            deny_tools=frozenset(deny_tools),
            ask_tools=frozenset(ask_tools),
            interactive=interactive,
            workspace_root=workspace_root,
        )

    def evaluate(
        self,
        *,
        tool_req: ToolExecutionRequest,
        principal: Principal,
        conseca_allowed_tools: frozenset[str] | None = None,
    ) -> PolicyDecision:
        name = tool_req.call.name
        tier = tool_req.spec.permission_tier
        args = tool_req.call.arguments

        # 1. Hard L3 / explicit deny gate
        if tier == PermissionTier.L3_FORBIDDEN or name in self.deny_tools:
            return PolicyDecision(
                action=PolicyAction.DENY,
                rule_id="L3_FORBIDDEN_DENY",
                reason=f"Tool '{name}' is unconditionally denied.",
                bypass_immune=True,
            )

        # 2. Effective Perms = User Perms ∩ Agent Toolset (viewer cannot execute write tools)
        if tier != PermissionTier.L0_READ and "write" not in principal.scopes and "admin" not in principal.roles:
            return PolicyDecision(
                action=PolicyAction.DENY,
                rule_id="SCOPE_INTERSECTION_DENY",
                reason=f"Principal '{principal.user_id}' lacks write scope for '{name}'.",
                bypass_immune=True,
            )

        # 3. ConSecA dynamic least-privilege intent filter
        if conseca_allowed_tools is not None and name not in conseca_allowed_tools:
            return PolicyDecision(
                action=PolicyAction.DENY,
                rule_id="CONSECA_INTENT_DENY",
                reason=f"Tool '{name}' is outside ConSecA per-turn least-privilege policy.",
            )

        # 4. Path & protected-file guard across arguments
        for key in ("path", "file_path", "target_path"):
            if key in args and isinstance(args[key], str):
                if is_protected_path(args[key]):
                    return PolicyDecision(
                        action=PolicyAction.DENY,
                        rule_id="PROTECTED_PATH_DENY",
                        reason=f"Protected path '{args[key]}' cannot be accessed.",
                        bypass_immune=True,
                    )
                if self.workspace_root is not None:
                    assert_path_contained(self.workspace_root, args[key])

        # 5. Shell AST guard for any shell/exec command arguments
        if "command" in args and isinstance(args["command"], str):
            shell_decision = self.shell_guard.inspect_command(args["command"])
            if shell_decision.action != PolicyAction.ALLOW:
                if shell_decision.action == PolicyAction.ASK and not self.interactive:
                    return PolicyDecision(
                        action=PolicyAction.DENY,
                        rule_id="NON_INTERACTIVE_AUTO_DENY",
                        reason=f"Non-interactive run auto-denied ASK: {shell_decision.reason}",
                    )
                return shell_decision

        # 6. L2 / ASK gate (non-interactive auto-denies instead of blocking on stdin!)
        if tier == PermissionTier.L2_HIGH_RISK_WRITE or name in self.ask_tools:
            if not self.interactive:
                return PolicyDecision(
                    action=PolicyAction.DENY,
                    rule_id="NON_INTERACTIVE_L2_DENY",
                    reason=f"Non-interactive run cannot approve L2 tool '{name}' without pre-signed receipt.",
                )
            return PolicyDecision(
                action=PolicyAction.ASK,
                rule_id="L2_APPROVAL_REQUIRED",
                reason=f"High-risk tool '{name}' requires dual-authority approval receipt.",
            )

        return PolicyDecision(
            action=PolicyAction.ALLOW,
            rule_id="LOCAL_POLICY_ALLOW",
            reason=f"Tool '{name}' permitted.",
        )


OpaEvaluatorFn = Callable[[dict[str, Any]], Awaitable[PolicyDecision]]


@dataclass(slots=True)
class OpaShadowDiff:
    tool_name: str
    local_action: PolicyAction
    opa_action: PolicyAction
    opa_rule_id: str


class OpaHttpPolicyAdapter:
    """Standard OPA HTTP/Rego policy adapter supporting both 'shadow' comparison and 'enforce'."""

    def __init__(
        self,
        *,
        mode: Literal["shadow", "enforce"] = "shadow",
        opa_url: str = "http://127.0.0.1:8181/v1/data/meowflow/authz",
        evaluator: OpaEvaluatorFn | None = None,
    ) -> None:
        self.mode = mode
        self.opa_url = opa_url
        self._evaluator = evaluator
        self.shadow_diffs: list[OpaShadowDiff] = []

    async def evaluate_with_local(
        self,
        *,
        ctx: RunContext[Any],
        local_decision: PolicyDecision,
        opa_input: dict[str, Any],
    ) -> PolicyDecision:
        if self._evaluator is None:
            return local_decision
        opa_decision = await self._evaluator(opa_input)
        if self.mode == "shadow":
            if opa_decision.action != local_decision.action:
                diff = OpaShadowDiff(
                    tool_name=str(opa_input.get("tool_name", "")),
                    local_action=local_decision.action,
                    opa_action=opa_decision.action,
                    opa_rule_id=opa_decision.rule_id,
                )
                self.shadow_diffs.append(diff)
                ctx.emit_event(
                    "opa_shadow_diff",
                    {
                        "tool_name": diff.tool_name,
                        "local_action": diff.local_action.value,
                        "opa_action": diff.opa_action.value,
                        "opa_rule_id": diff.opa_rule_id,
                    },
                )
            return local_decision
        # In enforce mode, bypass_immune local DENY still wins!
        if local_decision.bypass_immune and local_decision.action == PolicyAction.DENY:
            return local_decision
        return opa_decision


class SignedReceipt(BaseModel):
    """IETF draft-farley-acta-signed-receipts JCS (RFC 8785) + Ed25519 (RFC 8032) receipt."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    receipt_type: Literal["human.approval.v1", "agent.action.v1"]
    receipt_id: str = Field(min_length=1)
    key_id: str = Field(min_length=1)
    policy_version: str = Field(min_length=1)
    action_digest: str = Field(min_length=64, max_length=64)
    idempotency_key: str = Field(min_length=1)
    issued_at_utc: datetime
    expires_at_utc: datetime
    parent_approval_ref: str | None = None
    previous_receipt_hash: str = ""
    signature_b64: str = Field(min_length=1)
    # Explicitly ignored by verifier to prove immunity against forged inline keys!
    inline_public_key_b64: str | None = None

    def canonical_signable_bytes(self) -> bytes:
        payload = {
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
        return canonical_json_bytes(payload)

    def receipt_hash(self) -> str:
        return sha256_hex(self.canonical_signable_bytes() + self.signature_b64.encode("utf-8"))


@dataclass(slots=True)
class PinnedKeyRegistry:
    """Out-of-band Pinned Key Registry separating APPROVER_KEYS from AGENT_KEYS."""

    approver_keys: dict[str, Ed25519PublicKey] = field(default_factory=dict)
    agent_keys: dict[str, Ed25519PublicKey] = field(default_factory=dict)

    def register_approver_key(self, key_id: str, public_key: Ed25519PublicKey) -> None:
        self.approver_keys[key_id] = public_key

    def register_agent_key(self, key_id: str, public_key: Ed25519PublicKey) -> None:
        self.agent_keys[key_id] = public_key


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
    unsigned = SignedReceipt(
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
    sig = private_key.sign(unsigned.canonical_signable_bytes())
    return unsigned.model_copy(update={"signature_b64": base64.b64encode(sig).decode("ascii")})


class DualAuthorityReceiptVerifier:
    """Verifies dual-authority Ed25519 chains strictly against out-of-band PinnedKeyRegistry."""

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
        self._consumed_idempotency_keys: set[str] = set()

    def _verify_single(
        self,
        receipt: SignedReceipt,
        *,
        expected_type: Literal["human.approval.v1", "agent.action.v1"],
        expected_action_digest: str,
    ) -> None:
        if receipt.receipt_type != expected_type:
            raise ReceiptVerificationError(
                f"Expected receipt_type='{expected_type}', got '{receipt.receipt_type}'",
                error_code="RECEIPT_TYPE_MISMATCH",
            )
        if receipt.policy_version != self.expected_policy_version:
            raise ReceiptVerificationError(
                f"Stale policy_version '{receipt.policy_version}' != '{self.expected_policy_version}'",
                error_code="STALE_POLICY_VERSION",
            )
        now = self._clock.now_utc()
        if receipt.expires_at_utc <= now:
            raise ReceiptVerificationError(
                f"Receipt '{receipt.receipt_id}' expired at {receipt.expires_at_utc.isoformat()}",
                error_code="RECEIPT_EXPIRED",
            )
        if receipt.action_digest != expected_action_digest:
            raise ReceiptVerificationError(
                "Action digest substitution detected: receipt digest does not match execution payload.",
                error_code="ACTION_DIGEST_MISMATCH",
            )
        # Strict trust anchor: ONLY look up pinned registry matching role (blocks Confused Deputy & forged inline keys!)
        key_pool = (
            self.registry.approver_keys
            if expected_type == "human.approval.v1"
            else self.registry.agent_keys
        )
        pinned_key = key_pool.get(receipt.key_id)
        if pinned_key is None:
            raise ReceiptVerificationError(
                f"Key '{receipt.key_id}' is not pinned in {expected_type} registry (forged or Confused Deputy rejected).",
                error_code="UNPINNED_OR_CONFUSED_KEY",
            )
        try:
            sig_bytes = base64.b64decode(receipt.signature_b64, validate=True)
            pinned_key.verify(sig_bytes, receipt.canonical_signable_bytes())
        except (ValueError, InvalidSignature) as exc:
            raise ReceiptVerificationError(
                f"Ed25519 signature verification failed for receipt '{receipt.receipt_id}'",
                error_code="INVALID_SIGNATURE",
            ) from exc

    def verify_and_consume_pair(
        self,
        *,
        approval_receipt: SignedReceipt,
        action_receipt: SignedReceipt,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> None:
        expected_digest = sha256_hex({"tool_name": tool_name, "arguments": arguments})
        self._verify_single(
            approval_receipt,
            expected_type="human.approval.v1",
            expected_action_digest=expected_digest,
        )
        self._verify_single(
            action_receipt,
            expected_type="agent.action.v1",
            expected_action_digest=expected_digest,
        )
        if action_receipt.parent_approval_ref != approval_receipt.receipt_id:
            raise ReceiptVerificationError(
                "agent.action.v1 parent_approval_ref does not match human.approval.v1 receipt_id",
                error_code="BROKEN_APPROVAL_CHAIN",
            )
        if action_receipt.idempotency_key != approval_receipt.idempotency_key:
            raise ReceiptVerificationError(
                "Idempotency key mismatch between approval and action receipts",
                error_code="IDEMPOTENCY_KEY_MISMATCH",
            )
        if action_receipt.idempotency_key in self._consumed_idempotency_keys:
            raise ReceiptVerificationError(
                f"Receipt idempotency_key '{action_receipt.idempotency_key}' already consumed (replay blocked).",
                error_code="RECEIPT_REPLAY",
            )
        self._consumed_idempotency_keys.add(action_receipt.idempotency_key)


class PolicyAuthzCapability(BaseCapability):
    """Slot 4: Unified Kill Switch, Trust Ladder, Local+OPA(Shadow/Enforce), Shell AST & Dual-Authority Gate."""

    capability_id = "policy_authz"
    runs_after = ("security_guardrails",)
    runs_before = ("context_compaction", "budget_and_loop")

    def __init__(
        self,
        *,
        control_plane: RuntimeControlPlane | None = None,
        trust_ladder: TrustLadder | None = None,
        local_engine: LocalRulePolicyEngine | None = None,
        opa_adapter: OpaHttpPolicyAdapter | None = None,
        receipt_verifier: DualAuthorityReceiptVerifier | None = None,
    ) -> None:
        self.control_plane = control_plane or RuntimeControlPlane()
        self.trust_ladder = trust_ladder or TrustLadder()
        self.local_engine = local_engine or LocalRulePolicyEngine()
        self.opa_adapter = opa_adapter
        self.receipt_verifier = receipt_verifier

    async def on_before_model_request(
        self,
        ctx: RunContext[Any],
        request: ModelRequest,
    ) -> ModelRequest:
        del ctx
        self.control_plane.assert_model_allowed()
        return request

    async def on_permission_and_hitl(
        self,
        ctx: RunContext[Any],
        tool_req: ToolExecutionRequest,
    ) -> ToolExecutionRequest:
        """Enforced identically on initial run AND resume_approval (closes TOCTOU)."""
        name = tool_req.call.name
        tier = tool_req.spec.permission_tier

        self.control_plane.assert_tool_allowed(name, tier)
        self.trust_ladder.assert_permitted(ctx.principal, tier)

        conseca_raw = ctx.metadata.get("conseca_allowed_tools")
        conseca_set = frozenset(conseca_raw) if conseca_raw is not None else None
        decision = self.local_engine.evaluate(
            tool_req=tool_req,
            principal=ctx.principal,
            conseca_allowed_tools=conseca_set,
        )

        if self.opa_adapter is not None:
            decision = await self.opa_adapter.evaluate_with_local(
                ctx=ctx,
                local_decision=decision,
                opa_input={
                    "tenant_id": ctx.principal.tenant_id,
                    "user_id": ctx.principal.user_id,
                    "roles": list(ctx.principal.roles),
                    "scopes": list(ctx.principal.scopes),
                    "tool_name": name,
                    "permission_tier": tier.value,
                    "surface": tool_req.surface,
                    "arguments": tool_req.call.arguments,
                },
            )

        if decision.action == PolicyAction.DENY:
            self.trust_ladder.penalize(ctx.principal, delta=50)
            ctx.emit_event(
                "policy_denied",
                {"tool_name": name, "rule_id": decision.rule_id, "surface": tool_req.surface},
            )
            raise PolicyDeniedError(decision.reason, rule_id=decision.rule_id)

        if decision.action == PolicyAction.ASK:
            approval_receipt = tool_req.metadata.get("approval_receipt")
            action_receipt = tool_req.metadata.get("action_receipt")
            if (
                self.receipt_verifier is not None
                and isinstance(approval_receipt, SignedReceipt)
                and isinstance(action_receipt, SignedReceipt)
            ):
                self.receipt_verifier.verify_and_consume_pair(
                    approval_receipt=approval_receipt,
                    action_receipt=action_receipt,
                    tool_name=name,
                    arguments=tool_req.call.arguments,
                )
                ctx.emit_event(
                    "dual_authority_receipt_verified",
                    {"tool_name": name, "approval_id": approval_receipt.receipt_id},
                )
                return tool_req

            digest = sha256_hex({"tool_name": name, "arguments": tool_req.call.arguments})
            ticket_id = ctx.env.id_gen.next_id("apv")
            ctx.emit_event("approval_requested", {"tool_name": name, "ticket_id": ticket_id})
            raise ApprovalRequiredError(
                decision.reason,
                ticket_id=ticket_id,
                action_digest=digest,
            )

        return tool_req
