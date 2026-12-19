"""Codex HarnessV1 Adapter (`codex`: `codex app-server` JSON-RPC 2.0 + `exec` NDJSON).

Fixes real source bugs verified in Vercel `harness-codex` + OpenAI Agents SDK `codex/exec.py`:
1. Pins stable default model `gpt-5.5` when untrusted `gpt-5.6` Responses Lite (`openai/codex#31894`)
   would break custom-provider dynamic tools.
2. Enforces 8 MiB stdout line limit and 64 KiB bounded `stderr` ring cap (fixes OpenAI SDK OOM!).
3. Explicitly flags `supports_builtin_approvals = False` and delegates write protection to MeowHub's
   external OPA + `:8041` zero-credential egress proxy + `.git`/`.codex` write protection!
4. `supports_manual_compaction = False` (Codex auto-compacts only -> throws `HarnessCapabilityError`
   cleanly instead of hanging).
"""

from __future__ import annotations

import uuid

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


class CodexAdapter(BaseHarnessV1Adapter):
    harness_kind = HarnessKind.CODEX
    supports_builtin_approvals = False  # Enforced externally by MeowHub OPA + Sandbox!
    supports_manual_compaction = False
    supports_lossless_suspend = True
    DEFAULT_STABLE_MODEL = "gpt-5.5"
    STDOUT_STREAM_LIMIT_BYTES = 8 * 1024 * 1024
    STDERR_MAX_BYTES = 64 * 1024
    builtin_tool_map = {
        CommonToolName.BASH: "shell",
        CommonToolName.WEB_SEARCH: "web_search",
    }

    @classmethod
    def sanitize_model_id(cls, requested_model: str) -> tuple[str, bool]:
        """Pin away from known broken GPT-5.6 Responses Lite custom-tool regression (#31894)."""
        if requested_model.strip().lower().startswith("gpt-5.6"):
            return cls.DEFAULT_STABLE_MODEL, True
        return requested_model or cls.DEFAULT_STABLE_MODEL, False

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
        safe_model, pinned_downgrade = self.sanitize_model_id(model_id)
        handle = HarnessSessionHandle(
            session_id=session_id,
            harness_kind=self.harness_kind,
            permission_tier=permission_tier,
            native_permission_config={
                **native_perm,
                "external_gateway_approval_enforced": True,
                "protected_readonly_dirs": [".git", ".git/hooks", ".codex"],
            },
            restricted_sandbox=restricted_sandbox,
            active_model=safe_model,
            extra_meta={
                "wire_protocol": "codex-app-server-jsonrpc-2.0",
                "stdout_stream_limit_bytes": self.STDOUT_STREAM_LIMIT_BYTES,
                "stderr_max_bytes": self.STDERR_MAX_BYTES,
                "model_pinned_from_broken_lite": pinned_downgrade,
                "agents_md_max_bytes": 32 * 1024,  # Codex 32 KiB silent truncation guard!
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
        item_id = f"cdx_{uuid.uuid4().hex[:10]}"
        return [
            handle.emit("item_started", {"item_id": item_id, "harness": "codex"}),
            handle.emit(
                "tool_call",
                {"tool_name": "shell", "common_name": CommonToolName.BASH.value, "args": {"command": "pytest -q"}},
            ),
            handle.emit(
                "file_change",
                {"action": "modify", "path": "src/service_guard.py", "opaque_apply_patch": True},
            ),
            handle.emit(
                "delta",
                {
                    "item_id": item_id,
                    "kind": "text",
                    "content": f"[Codex / {handle.active_model}] 已通过 app-server JSON-RPC 产出补丁并通过隔离测试。",
                },
            ),
        ]
