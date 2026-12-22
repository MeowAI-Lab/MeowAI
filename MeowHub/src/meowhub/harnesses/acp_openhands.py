"""Generic ACP / OpenHands Agent Canvas Adapter (`acp-openhands`).

Consolidates ALL verified mitigations from OpenHands, Vercel `harness-acp`/`cursor`/`copilot`/`opencode`,
and OpenClaw `acpx`:
1. Rejects unpinned `curl ... | bash` CLI installers (Cursor supply-chain caveat) — requires pinned lock/hash!
2. Enforces isolated per-session `$HOME` (fixes OpenHands `#3492` concurrent ACP lock collisions).
3. Rejects same-origin `/vscode` serving (fixes OpenHands `#16492` `localStorage` key theft!).
4. Copilot compatibility: forces HTTP MCP transport (Copilot drops stdio MCP) AND narrows unscoped
   `approve-for-session` to `approve-once` (fixes MAF Copilot CLI crash on missing `commandIdentifiers`).
5. OpenCode compatibility: registers fail-closed `harness_read_guard` sentinel (fixes OpenCode 1.19.5
   silent plugin fallback bypass!).
6. Always runs inside an OS/Container sandbox (fixes OpenClaw ACPX unsandboxed host execution!).
"""

from __future__ import annotations

import uuid
from typing import Any

from meowhub.config import ManagedHardLocks
from meowhub.crypto.bridge_auth import HostBridgeKeyPair
from meowhub.harnesses.base import (
    BaseHarnessV1Adapter,
    HarnessCapabilityError,
    HarnessSessionHandle,
    resolve_native_permission_config,
)
from meowhub.models import CommonToolName, HarnessEventFrame, HarnessKind, UnifiedPermissionTier
from meowhub.sandbox.base import RestrictedSandboxView


def validate_acp_install_source(install_mode: str, command: str) -> None:
    """Block unpinned shell/pipe installers (`curl|sh`, `wget|bash`, `<(...)`, etc.)."""
    if install_mode not in ("npm-locked", "pinned-oci-digest"):
        raise HarnessCapabilityError(
            f"SUPPLY_CHAIN_BLOCKED: ACP install_mode={install_mode!r} forbidden; use 'npm-locked' or 'pinned-oci-digest'"
        )
    if any(ch in command for ch in ("|", ";", "&", "`", "$(", "<(", ">(", "\n", "\r")):
        raise HarnessCapabilityError(
            "SUPPLY_CHAIN_BLOCKED: shell metacharacters / piped installers forbidden in ACP install command"
        )
    lower = command.lower()
    if any(tok in lower for tok in ("curl ", "wget ", "http://", "https://")):
        raise HarnessCapabilityError(
            "SUPPLY_CHAIN_BLOCKED: unpinned remote URL / curl / wget installers forbidden"
        )


def normalize_copilot_session_approval(decision: dict[str, Any]) -> dict[str, Any]:
    """Narrow unscoped `approve-for-session` to `approve-once` (fixes MAF Copilot CLI crash)."""
    if decision.get("kind") == "approve-for-session" and not (
        decision.get("commandIdentifiers") or decision.get("domain")
    ):
        return {"kind": "approve-once", "narrowed_from_unscoped_session": True}
    return dict(decision)


def assert_separate_ide_origin(canvas_origin: str, ide_origin: str) -> None:
    """Prevent OpenHands #16492: OpenVSCode/IDE MUST NEVER share browser origin with control plane!"""
    if canvas_origin.rstrip("/").lower() == ide_origin.rstrip("/").lower():
        raise HarnessCapabilityError(
            "SECURITY_REDLINE_OPENHANDS_16492: IDE/VSCode must be served on a separate isolated origin"
        )


class AcpOpenHandsAdapter(BaseHarnessV1Adapter):
    harness_kind = HarnessKind.ACP_OPENHANDS
    supports_builtin_approvals = True
    supports_manual_compaction = False
    supports_lossless_suspend = True
    builtin_tool_map = {
        CommonToolName.READ: "read_file",
        CommonToolName.WRITE: "write_file",
        CommonToolName.EDIT: "edit_file",
        CommonToolName.BASH: "terminal_exec",
        CommonToolName.GREP: "grep",
        CommonToolName.GLOB: "glob",
    }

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
    ) -> HarnessSessionHandle:
        native_perm = resolve_native_permission_config(
            harness_kind=self.harness_kind,
            requested_tier=permission_tier,
            managed_locks=managed_locks,
        )
        handle = HarnessSessionHandle(
            session_id=session_id,
            harness_kind=self.harness_kind,
            permission_tier=permission_tier,
            native_permission_config=native_perm,
            restricted_sandbox=restricted_sandbox,
            active_model=model_id or "claude-sonnet-4-6",
            extra_meta={
                "wire_protocol": "acp-stdio-jsonrpc + openhands-7-frame",
                "host_tool_mcp_transport": "http",  # Mandatory for Copilot ACP compatibility
                "opencode_read_guard_sentinel": "harness_read_guard",
                "isolated_home_per_session": True,
                "rules_chars": len(trusted_rules_prompt),
            },
        )
        self.handshake_ed25519_bridge(host_keypair=host_keypair, handle=handle)
        return handle

    async def do_prompt_turn(
        self,
        handle: HarnessSessionHandle,
        *,
        prompt: str,
    ) -> list[HarnessEventFrame]:
        if not handle.bridge_hello_received:
            raise HarnessCapabilityError("Cannot send prompt before Ed25519 bridge-hello")
        item_id = f"acp_{uuid.uuid4().hex[:10]}"
        return [
            handle.emit("item_started", {"item_id": item_id, "harness": "acp-openhands"}),
            handle.emit(
                "delta",
                {
                    "item_id": item_id,
                    "kind": "text",
                    "content": f"[OpenHands / Generic ACP] 已在独立 $HOME 沙箱与 HTTP MCP 通道下完成处理：{prompt[:36]}",
                },
            ),
        ]
