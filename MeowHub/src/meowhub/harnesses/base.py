"""Unified `HarnessV1` Contract, 6-Tier Permission Matrix, 8-Tool Superset Check & Cursor `doReadHistory`.

Combines Vercel AI SDK `@ai-sdk/harness` (`HarnessV1`) + OpenHands 7-frame WS protocol:
- Solves Vercel's 0/11 `doReadHistory` gap by backing every session with durable cursor-indexed frames.
- Enforces Ed25519 bridge challenge-response handshake BEFORE sending `start`/`resume` (`bridge-hello`).
- Supports lossless 750s Serverless time-slicing (`do_suspend_turn` -> `do_continue_turn`).
- Enforces Enterprise Managed Hard Locks (`disable_bypass_permissions_mode`, `disable_auto_mode`).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from meowhub.config import ManagedHardLocks
from meowhub.crypto.bridge_auth import HostBridgeKeyPair, SandboxBridgeAuthenticator
from meowhub.models import (
    CommonToolName,
    FrameType,
    HarnessEventFrame,
    HarnessKind,
    UnifiedPermissionTier,
)
from meowhub.sandbox.base import RestrictedSandboxView


class HarnessCapabilityError(RuntimeError):
    """Raised when a harness violates Managed Hard Locks, bridge auth, or tool superset checks."""


# Canonical required input keys for the 8 Vercel HarnessV1 common tools
STANDARD_TOOL_REQUIRED_FIELDS: dict[CommonToolName, set[str]] = {
    CommonToolName.READ: {"path"},
    CommonToolName.WRITE: {"path", "content"},
    CommonToolName.EDIT: {"path", "old_text", "new_text"},
    CommonToolName.BASH: {"command"},
    CommonToolName.GREP: {"pattern"},
    CommonToolName.GLOB: {"pattern"},
    CommonToolName.WEB_SEARCH: {"query"},
    CommonToolName.ASK_USER_QUESTIONS: {"question"},
}


def validate_common_tool_superset(
    common_name: CommonToolName,
    adapter_accepted_fields: set[str],
) -> None:
    """Enforce Vercel `commonTool()` compile-time/runtime SupersetCheck invariant."""
    required = STANDARD_TOOL_REQUIRED_FIELDS[common_name]
    missing = required - adapter_accepted_fields
    if missing:
        raise HarnessCapabilityError(
            f"Adapter schema for {common_name.value} missing standard fields: {sorted(missing)}"
        )


PERMISSION_MODE_CROSS_MAP: dict[HarnessKind, dict[UnifiedPermissionTier, dict[str, Any]]] = {
    HarnessKind.CLAUDE_CODE: {
        UnifiedPermissionTier.READ_ONLY_PLAN: {"permission_mode": "plan"},
        UnifiedPermissionTier.STRICT_ASK: {"permission_mode": "default"},
        UnifiedPermissionTier.RISKY_CONFIRM: {"permission_mode": "acceptEdits"},
        UnifiedPermissionTier.HEADLESS_FAIL_CLOSED: {"permission_mode": "dontAsk", "hook_on_failure": "block"},
        UnifiedPermissionTier.SANDBOXED_AUTO: {"permission_mode": "bypassPermissions"},
        UnifiedPermissionTier.BREAK_GLASS_ADMIN: {"permission_mode": "default", "dual_sign_required": True},
    },
    HarnessKind.CODEX: {
        UnifiedPermissionTier.READ_ONLY_PLAN: {"ask_for_approval": "untrusted", "sandbox_policy": "read-only"},
        UnifiedPermissionTier.STRICT_ASK: {"ask_for_approval": "untrusted", "sandbox_policy": "workspace-write"},
        UnifiedPermissionTier.RISKY_CONFIRM: {"ask_for_approval": "on-request", "sandbox_policy": "workspace-write"},
        UnifiedPermissionTier.HEADLESS_FAIL_CLOSED: {"ask_for_approval": "on-request", "reject_without_approver": True},
        UnifiedPermissionTier.SANDBOXED_AUTO: {"ask_for_approval": "never", "sandbox_policy": "workspace-write"},
        UnifiedPermissionTier.BREAK_GLASS_ADMIN: {"ask_for_approval": "untrusted", "dual_sign_required": True},
    },
    HarnessKind.GEMINI_CLI: {
        UnifiedPermissionTier.READ_ONLY_PLAN: {"approval_mode": "plan"},
        UnifiedPermissionTier.STRICT_ASK: {"approval_mode": "default"},
        UnifiedPermissionTier.RISKY_CONFIRM: {"approval_mode": "autoEdit", "toml_policy_tier": 5},
        UnifiedPermissionTier.HEADLESS_FAIL_CLOSED: {"approval_mode": "default", "headless_deny_ask": True},
        UnifiedPermissionTier.SANDBOXED_AUTO: {"approval_mode": "yolo"},
        UnifiedPermissionTier.BREAK_GLASS_ADMIN: {"approval_mode": "default", "dual_sign_required": True},
    },
    HarnessKind.ACP_OPENHANDS: {
        UnifiedPermissionTier.READ_ONLY_PLAN: {"confirmation_policy": "AlwaysConfirm", "read_only": True},
        UnifiedPermissionTier.STRICT_ASK: {"confirmation_policy": "AlwaysConfirm"},
        UnifiedPermissionTier.RISKY_CONFIRM: {"confirmation_policy": "ConfirmRisky", "threshold": "HIGH"},
        UnifiedPermissionTier.HEADLESS_FAIL_CLOSED: {"confirmation_policy": "ConfirmRisky", "fail_without_client": True},
        UnifiedPermissionTier.SANDBOXED_AUTO: {"confirmation_policy": "NeverConfirm"},
        UnifiedPermissionTier.BREAK_GLASS_ADMIN: {"confirmation_policy": "AlwaysConfirm", "dual_sign_required": True},
    },
    HarnessKind.MEOW_HARNESS: {
        UnifiedPermissionTier.READ_ONLY_PLAN: {"mode": "plan"},
        UnifiedPermissionTier.STRICT_ASK: {"mode": "default"},
        UnifiedPermissionTier.RISKY_CONFIRM: {"mode": "acceptEdits"},
        UnifiedPermissionTier.HEADLESS_FAIL_CLOSED: {"mode": "dontAsk"},
        UnifiedPermissionTier.SANDBOXED_AUTO: {"mode": "bypassPermissions"},
        UnifiedPermissionTier.BREAK_GLASS_ADMIN: {"mode": "default", "dual_sign_required": True},
    },
    HarnessKind.MEOW_FLOW: {
        UnifiedPermissionTier.READ_ONLY_PLAN: {"write_nodes_enabled": False},
        UnifiedPermissionTier.STRICT_ASK: {"hitl_all_writes": True},
        UnifiedPermissionTier.RISKY_CONFIRM: {"hitl_high_risk": True},
        UnifiedPermissionTier.HEADLESS_FAIL_CLOSED: {"hitl_fail_closed": True},
        UnifiedPermissionTier.SANDBOXED_AUTO: {"hitl_all_writes": False},
        UnifiedPermissionTier.BREAK_GLASS_ADMIN: {"hitl_dual_sign": True},
    },
    HarnessKind.SCRIPTED: {
        tier: {"permission_tier": tier.value} for tier in UnifiedPermissionTier
    },
}


def resolve_native_permission_config(
    *,
    harness_kind: HarnessKind,
    requested_tier: UnifiedPermissionTier,
    managed_locks: ManagedHardLocks,
) -> dict[str, Any]:
    """Translate unified permission tier while strictly enforcing Managed Hard Locks."""
    if requested_tier == UnifiedPermissionTier.SANDBOXED_AUTO and managed_locks.disable_bypass_permissions_mode:
        raise HarnessCapabilityError(
            "MANAGED_HARD_LOCK: disable_bypass_permissions_mode=True forbids SANDBOXED_AUTO / bypassPermissions"
        )
    if managed_locks.disable_auto_mode and requested_tier in (
        UnifiedPermissionTier.SANDBOXED_AUTO,
        UnifiedPermissionTier.RISKY_CONFIRM,
    ):
        raise HarnessCapabilityError(
            f"MANAGED_HARD_LOCK: disable_auto_mode=True forbids {requested_tier.value}"
        )
    return dict(PERMISSION_MODE_CROSS_MAP[harness_kind][requested_tier])


@dataclass
class HarnessSessionHandle:
    session_id: str
    harness_kind: HarnessKind
    permission_tier: UnifiedPermissionTier
    native_permission_config: dict[str, Any]
    restricted_sandbox: RestrictedSandboxView
    bridge_authenticated: bool = False
    bridge_hello_received: bool = False
    suspended_at_seq: int | None = None
    history: list[HarnessEventFrame] = field(default_factory=list)
    _seq: int = 0
    active_model: str = ""
    extra_meta: dict[str, Any] = field(default_factory=dict)

    def emit(
        self,
        frame_type: FrameType,
        payload: dict[str, Any],
        *,
        attempt: int = 1,
    ) -> HarnessEventFrame:
        self._seq += 1
        frame = HarnessEventFrame(
            seq=self._seq,
            session_id=self.session_id,
            frame_type=frame_type,
            attempt=attempt,
            payload=payload,
        )
        self.history.append(frame)
        return frame

    def do_read_history(self, *, since_seq: int = 0) -> list[HarnessEventFrame]:
        """Cursor-based lossless history read (fills Vercel's 0/11 adapter gap!)."""
        return [ev for ev in self.history if ev.seq > since_seq]

    def do_suspend_turn(self) -> int:
        """Freeze turn at exact monotonic seq cursor for 750s Serverless slicing."""
        frame = self.emit("sync", {"from_seq": self._seq, "through_seq": self._seq + 1, "suspended": True})
        self.suspended_at_seq = frame.seq
        return frame.seq

    def do_continue_turn(self) -> list[HarnessEventFrame]:
        """Losslessly resume after suspended cursor without re-sending prompt."""
        cursor = self.suspended_at_seq or 0
        self.suspended_at_seq = None
        return self.do_read_history(since_seq=cursor)


class BaseHarnessV1Adapter(ABC):
    """Abstract HarnessV1 adapter with mandatory Ed25519 bridge handshake."""

    specification_version: str = "harness-v1"
    harness_kind: HarnessKind
    supports_builtin_approvals: bool = True
    supports_manual_compaction: bool = True
    supports_lossless_suspend: bool = True
    builtin_tool_map: dict[CommonToolName, str]

    def handshake_ed25519_bridge(
        self,
        *,
        host_keypair: HostBridgeKeyPair,
        handle: HarnessSessionHandle,
    ) -> None:
        """Execute Ed25519 challenge-response before any `start`/`resume` command crosses bridge."""
        sandbox_auth = SandboxBridgeAuthenticator(
            session_id=handle.session_id,
            public_key_b64url=host_keypair.public_key_b64url,
        )
        nonce = sandbox_auth.issue_challenge()
        sig = host_keypair.sign_bridge_challenge(nonce)
        if not sandbox_auth.verify_host_response(sig):
            raise HarnessCapabilityError("BRIDGE_ED25519_HANDSHAKE_FAILED")
        handle.bridge_authenticated = True
        handle.bridge_hello_received = True
        handle.emit(
            "sync",
            {
                "event": "bridge-hello",
                "specification_version": self.specification_version,
                "harness_kind": self.harness_kind.value,
                "auth_scheme": "ed25519-challenge-response",
            },
        )

    @abstractmethod
    async def do_start(
        self,
        *,
        session_id: str,
        permission_tier: UnifiedPermissionTier,
        managed_locks: ManagedHardLocks,
        restricted_sandbox: RestrictedSandboxView,
        host_keypair: HostBridgeKeyPair,
        model_id: str,
        trusted_rules_prompt: str,
    ) -> HarnessSessionHandle: ...

    @abstractmethod
    async def do_prompt_turn(
        self,
        handle: HarnessSessionHandle,
        *,
        prompt: str,
    ) -> list[HarnessEventFrame]: ...

    async def do_compact(
        self,
        handle: HarnessSessionHandle,
        *,
        custom_instructions: str = "",
    ) -> HarnessEventFrame:
        if not self.supports_manual_compaction:
            raise HarnessCapabilityError(f"{self.harness_kind.value} does not support manual compaction")
        return handle.emit(
            "compaction",
            {
                "trigger": "manual",
                "summary": f"Compacted {len(handle.history)} events ({custom_instructions or 'default'})",
                "tokens_before": max(1000, len(handle.history) * 240),
                "tokens_after": max(300, len(handle.history) * 70),
            },
        )
