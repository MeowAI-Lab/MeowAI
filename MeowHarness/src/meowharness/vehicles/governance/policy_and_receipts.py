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
from meowcore.governance import StandardKillSwitchController, StandardKillSwitchLevel
from meowcore.shell_guard import ShellAstGuard as _CoreShellAstGuard
from meowcore.shell_guard import ShellDecision as _CoreShellDecision
from meowcore.tombstone_store import SqliteTombstoneRecordStore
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
    """Kill Switch & Tool Shedding plane backed by `meowcore.governance.StandardKillSwitchController`."""

    _TO_STD: dict[KillSwitchLevel, StandardKillSwitchLevel] = {
        KillSwitchLevel.NORMAL: StandardKillSwitchLevel.NORMAL,
        KillSwitchLevel.TOOL_SHEDDING: StandardKillSwitchLevel.TOOL_SHEDDING,
        KillSwitchLevel.HUMAN_FALLBACK: StandardKillSwitchLevel.DEGRADED_READ_ONLY,
        KillSwitchLevel.GLOBAL_KILL: StandardKillSwitchLevel.GLOBAL_KILL,
    }

    def __init__(self) -> None:
        self.level = KillSwitchLevel.NORMAL
        self.reason = ""
        self.shed_tools: set[str] = set()
        self.shed_lanes: set[str] = set()
        self._controller = StandardKillSwitchController()

    @property
    def standard_level(self) -> StandardKillSwitchLevel:
        return self._TO_STD[self.level]

    def set_level(
        self,
        level: KillSwitchLevel,
        *,
        reason: str = "",
        shed_lanes: list[str] | None = None,
    ) -> None:
        self.level = level
        self.reason = reason
        if shed_lanes is not None:
            self.shed_lanes = {s.strip() for s in shed_lanes if s and s.strip()}
        self._controller.update(level=self._TO_STD[level], reason=reason, shed_lanes=shed_lanes)

    def restore_all(self) -> None:
        self.level = KillSwitchLevel.NORMAL
        self.reason = ""
        self.shed_tools.clear()
        self.shed_lanes.clear()
        self._controller.update(level=StandardKillSwitchLevel.NORMAL, reason="restore_all")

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
    """0-1000 dynamic behavioral trust ladder (scoped by (tenant_id, user_id))."""

    def __init__(self) -> None:
        self._scores: dict[tuple[str, str], int] = {}

    def _key(self, principal: Principal) -> tuple[str, str]:
        return (principal.tenant_id, principal.user_id)

    def score_of(self, principal: Principal) -> int:
        return self._scores.get(self._key(principal), principal.trust_score)

    def penalize(self, principal: Principal, delta: int = 100) -> int:
        val = max(0, self.score_of(principal) - abs(delta))
        self._scores[self._key(principal)] = val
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


_FORBIDDEN_VERBS = frozenset({"sudo", "mkfs", "dd", "shutdown", "reboot", "chmod", "chown", "rm", "eval", "sh", "bash", "zsh", "dash"})
_READONLY_VERBS = frozenset({"ls", "cat", "head", "tail", "wc", "pwd", "echo", "rg", "grep", "pytest"})
_SAFE_ENV_PREFIX_VARS = frozenset({"LANG", "LC_ALL", "LC_CTYPE", "TZ", "NO_COLOR", "TERM"})
_WRAPPER_VERBS = frozenset({"env", "exec", "nice", "timeout", "stdbuf", "nohup", "command", "builtin"})
_SED_BUNDLED_INPLACE_RE = re.compile(r"^-[a-zA-Z]*i")
_UNQUOTED_SHELL_META_RE = re.compile(r"[<>`{}*?\[\]()]|\$\(|\$'|\$[A-Za-z_@{*#?0-9!]")


class ShellAstGuard:
    """Hardened compound shell parser blocking subshells, redirects, env-prefix injection, wrappers, globs & bypasses."""

    def __init__(self, *, allowed_prefixes: tuple[str, ...] = ()) -> None:
        self.allowed_prefixes = allowed_prefixes

    def _split_compound(self, cmd: str) -> list[str]:
        segs: list[str] = []
        buf: list[str] = []
        in_s = False
        in_d = False
        i = 0
        n = len(cmd)
        while i < n:
            ch = cmd[i]
            if ch == "\\" and not in_s:
                buf.append(ch)
                if i + 1 < n:
                    buf.append(cmd[i + 1])
                    i += 2
                else:
                    i += 1
                continue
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
                if ch in (";", "|", "&", "\n", "\r"):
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

    @staticmethod
    def _has_forbidden_syntax(cmd: str) -> tuple[bool, str, str]:
        """Scan outside single quotes for dangerous shell syntax (redirects, process sub, braces, vars, globs, subshells)."""
        in_s = False
        in_d = False
        i = 0
        n = len(cmd)
        while i < n:
            ch = cmd[i]
            if ch == "\\" and not in_s:
                i += 2
                continue
            if ch == "'" and not in_d:
                in_s = not in_s
                i += 1
                continue
            if ch == '"' and not in_s:
                in_d = not in_d
                i += 1
                continue
            if not in_s:
                two = cmd[i : i + 2]
                if two == "$(" or ch == "`":
                    return True, "SHELL_SUBSHELL_DENY", "Subshell substitution forbidden."
                if two == "$'":
                    return True, "SHELL_ANSIC_DENY", "ANSI-C $'...' quoting forbidden."
                if ch == "$" and i + 1 < n and (cmd[i + 1].isalnum() or cmd[i + 1] in "_@{*#?!"):
                    return True, "SHELL_VAR_EXPANSION_DENY", "Shell variable expansion forbidden."
            if not in_s and not in_d:
                two = cmd[i : i + 2]
                if two in ("<(", ">("):
                    return True, "SHELL_PROCSUB_DENY", "Process substitution forbidden."
                if ch in (">", "<"):
                    return True, "SHELL_REDIRECT_DENY", "Shell redirection forbidden."
                if ch in ("(", ")"):
                    return True, "SHELL_SUBSHELL_DENY", "Subshell grouping (...) forbidden."
                if ch in ("{", "}"):
                    return True, "SHELL_BRACE_DENY", "Brace expansion forbidden."
                if ch in ("*", "?", "["):
                    return True, "SHELL_GLOB_DENY", "Unquoted glob expansion forbidden."
            i += 1
        return False, "", ""

    @staticmethod
    def _unwrap_wrappers(toks: list[str], start_idx: int) -> tuple[int, PolicyDecision | None]:
        """Unwrap command wrappers (env, exec, nice, timeout, stdbuf, nohup, command, builtin)."""
        idx = start_idx
        while idx < len(toks):
            verb = Path(toks[idx]).name.lower()
            if verb not in _WRAPPER_VERBS:
                break
            idx += 1
            if verb == "env":
                while idx < len(toks):
                    t = toks[idx]
                    if t == "--":
                        idx += 1
                        break
                    if t.startswith("-"):
                        # Options like -u VAR, -C DIR, -S CMD, or bundled -iS
                        if t in ("-u", "-C", "-S", "--unset", "--chdir", "--split-string"):
                            idx += 2
                            continue
                        if "S" in t[1:] and not t.startswith("--"):
                            # -iS "cmd ..." splits argument; treat as bypass attempt
                            return idx, PolicyDecision(
                                action=PolicyAction.DENY,
                                rule_id="SHELL_WRAPPER_DENY",
                                reason="env -S split-string wrapper forbidden.",
                                bypass_immune=True,
                            )
                        idx += 1
                        continue
                    if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t):
                        var_name = t.split("=", 1)[0]
                        if var_name not in _SAFE_ENV_PREFIX_VARS:
                            return idx, PolicyDecision(
                                action=PolicyAction.DENY,
                                rule_id="SHELL_ENV_INJECT_DENY",
                                reason=f"Environment variable override '{var_name}=' forbidden.",
                                bypass_immune=True,
                            )
                        idx += 1
                        continue
                    break
            elif verb == "exec":
                while idx < len(toks):
                    t = toks[idx]
                    if t == "--":
                        idx += 1
                        break
                    if t == "-a":
                        idx += 2
                        continue
                    if t.startswith("-"):
                        idx += 1
                        continue
                    break
            elif verb == "nice":
                while idx < len(toks):
                    t = toks[idx]
                    if t == "--":
                        idx += 1
                        break
                    if t in ("-n", "--adjustment"):
                        idx += 2
                        continue
                    if t.startswith("-"):
                        idx += 1
                        continue
                    break
            elif verb == "timeout":
                while idx < len(toks) and toks[idx].startswith("-"):
                    t = toks[idx]
                    if t == "--":
                        idx += 1
                        break
                    if t in ("-k", "-s", "--kill-after", "--signal"):
                        idx += 2
                        continue
                    idx += 1
                if idx < len(toks):
                    idx += 1  # duration argument
            elif verb == "stdbuf":
                while idx < len(toks) and toks[idx].startswith("-"):
                    t = toks[idx]
                    if t == "--":
                        idx += 1
                        break
                    if t in ("-i", "-o", "-e", "--input", "--output", "--error"):
                        idx += 2
                        continue
                    idx += 1
            elif verb in ("nohup", "command", "builtin"):
                while idx < len(toks) and toks[idx].startswith("-"):
                    t = toks[idx]
                    if t == "--":
                        idx += 1
                        break
                    idx += 1
        return idx, None

    def inspect_command(self, command: str) -> PolicyDecision:
        # Delegate shared destructive git/shell checks (`git reset --hard`, `git checkout --`, `git clean -f`) to MeowCore
        core_res = _CoreShellAstGuard().evaluate(command)
        if core_res.decision == _CoreShellDecision.DENY and core_res.reason in (
            "DESTRUCTIVE_GIT_RESET_HARD",
            "DESTRUCTIVE_GIT_CHECKOUT_DISCARD",
            "DESTRUCTIVE_GIT_CLEAN_FD",
        ):
            return PolicyDecision(
                action=PolicyAction.DENY,
                rule_id=core_res.reason,
                reason=core_res.reason,
                bypass_immune=True,
            )
        bad, rule_id, reason = self._has_forbidden_syntax(command)
        if bad:
            return PolicyDecision(action=PolicyAction.DENY, rule_id=rule_id, reason=reason, bypass_immune=True)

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
                var_name = toks[idx].split("=", 1)[0]
                if var_name not in _SAFE_ENV_PREFIX_VARS:
                    return PolicyDecision(
                        action=PolicyAction.DENY,
                        rule_id="SHELL_ENV_INJECT_DENY",
                        reason=f"Environment variable prefix '{var_name}=' forbidden.",
                        bypass_immune=True,
                    )
                idx += 1
            idx, wrapper_deny = self._unwrap_wrappers(toks, idx)
            if wrapper_deny is not None:
                return wrapper_deny
            if idx >= len(toks):
                return PolicyDecision(
                    action=PolicyAction.DENY,
                    rule_id="SHELL_EMPTY_SEG",
                    reason="Assignment-only or empty wrapper segment forbidden.",
                    bypass_immune=True,
                )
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
            if verb in _FORBIDDEN_VERBS:
                return PolicyDecision(action=PolicyAction.DENY, rule_id="SHELL_FORBIDDEN_VERB", reason=f"Verb '{verb}' denied.", bypass_immune=True)
            if verb == "rg" and any(
                a == "--pre" or a.startswith("--pre=") or a == "--pre-glob" or a.startswith("--pre-glob=")
                for a in args
            ):
                return PolicyDecision(
                    action=PolicyAction.DENY,
                    rule_id="RG_PRE_EXEC_DENY",
                    reason="rg --pre/--pre-glob arbitrary command execution denied.",
                    bypass_immune=True,
                )
            if verb == "sed" and any(
                a == "--in-place"
                or a.startswith("--in-place=")
                or a.startswith("-i")
                or _SED_BUNDLED_INPLACE_RE.match(a)
                for a in args
            ):
                return PolicyDecision(action=PolicyAction.DENY, rule_id="SED_INPLACE_DENY", reason="sed in-place edit denied.", bypass_immune=True)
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
                if len(self.shadow_diffs) >= 1000:
                    del self.shadow_diffs[: len(self.shadow_diffs) - 999]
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
        sqlite_path: str | Path | None = None,
        backing_store: SqliteTombstoneRecordStore | None = None,
    ) -> None:
        self.registry = registry
        self.expected_policy_version = expected_policy_version
        self._clock = clock or SystemClock()
        self._consumed: set[str] = set()
        self._owns_store = backing_store is None and sqlite_path is not None
        self._store: SqliteTombstoneRecordStore | None = (
            backing_store
            if backing_store is not None
            else (SqliteTombstoneRecordStore(sqlite_path) if sqlite_path is not None else None)
        )

    def close(self) -> None:
        if self._owns_store and self._store is not None:
            self._store.close()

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
        if self._store is not None and not self._store.mark_dedup_once(
            namespace="dual_authority_receipts",
            marker_id=action.idempotency_key,
        ):
            self._consumed.add(action.idempotency_key)
            raise ReceiptVerificationError("Receipt replay blocked (persistent tombstone)", error_code="REPLAY")
        self._consumed.add(action.idempotency_key)
        if len(self._consumed) > 50_000:
            # Bound memory while preserving recent replay protection
            self._consumed = set(list(self._consumed)[-25_000:])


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
        if spec.permission_tier == PermissionTier.L2_HIGH_RISK_WRITE and decision.action != PolicyAction.DENY:
            if mode == PermissionMode.BYPASS_PERMISSIONS and not spec.bypass_immune:
                l2_decision = PolicyDecision(action=PolicyAction.ALLOW, rule_id="BYPASS_SANDBOX_ALLOW", reason="Sandbox bypass.")
            elif mode == PermissionMode.ACCEPT_EDITS and spec.name in ("edit_file", "apply_patch", "write_file"):
                l2_decision = PolicyDecision(action=PolicyAction.ALLOW, rule_id="ACCEPT_EDITS_ALLOW", reason="acceptEdits.")
            else:
                l2_decision = PolicyDecision(action=PolicyAction.ASK, rule_id="L2_ASK", reason="L2 write requires approval.")
            # Strictest precedence: DENY > ASK > ALLOW; never let args["command"] bypass L2 approval!
            if l2_decision.action == PolicyAction.ASK and decision.action == PolicyAction.ALLOW:
                decision = l2_decision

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
