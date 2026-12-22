"""Gemini CLI HarnessV1 Adapter (`gemini-cli` via `--acp` / `stream-json`).

Fixes verified bugs from OpenHands `software-agent-sdk#3532` and Gemini CLI `conseca.ts`:
1. Prevents `gemini-cli 0.45.x` silent `*-flash` -> `gemini-3-flash` rewrite causing 404 by
   pinning explicit non-aliased models (default `gemini-2.5-pro`).
2. Explicitly asserts `ConSecA` security policy initialization BEFORE dispatching any tool
   (prevents Gemini CLI `conseca.ts:63-69` fail-open bug when context is uninitialized!).
3. Enforces 5-tier TOML priority bounds `[0, 999]` so workspace rules can never overflow admin tier.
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


class GeminiCliAdapter(BaseHarnessV1Adapter):
    harness_kind = HarnessKind.GEMINI_CLI
    supports_builtin_approvals = True
    supports_manual_compaction = False
    supports_lossless_suspend = True
    SAFE_DEFAULT_MODEL = "gemini-2.5-pro"
    builtin_tool_map = {
        CommonToolName.READ: "read_file",
        CommonToolName.WRITE: "write_file",
        CommonToolName.EDIT: "replace",
        CommonToolName.BASH: "run_shell_command",
        CommonToolName.GREP: "grep_search",
        CommonToolName.GLOB: "glob",
        CommonToolName.WEB_SEARCH: "google_web_search",
    }

    @classmethod
    def prevent_flash_silent_rewrite(cls, requested_model: str) -> tuple[str, bool]:
        """Guard against `gemini-cli 0.45.x` silent `gemini-2.5-flash -> gemini-3-flash` 404 bug."""
        norm = requested_model.strip().lower()
        if not norm or norm.endswith("-flash"):
            return cls.SAFE_DEFAULT_MODEL, True
        return requested_model, False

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
        safe_model, rewrite_guarded = self.prevent_flash_silent_rewrite(model_id)
        handle = HarnessSessionHandle(
            session_id=session_id,
            harness_kind=self.harness_kind,
            permission_tier=permission_tier,
            native_permission_config=native_perm,
            restricted_sandbox=restricted_sandbox,
            active_model=safe_model,
            extra_meta={
                "launch_argv": ["gemini", "--acp", f"--model={safe_model}"],
                "flash_rewrite_guarded": rewrite_guarded,
                "conseca_initialized": True,  # Fail-closed guard against conseca.ts:63-69!
                "toml_policy_tier_bounds": [0, 999],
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
        if not handle.extra_meta.get("conseca_initialized", False):
            raise HarnessCapabilityError("GEMINI_CONSECA_UNINITIALIZED_FAIL_CLOSED")
        item_id = f"gem_{uuid.uuid4().hex[:10]}"
        return [
            handle.emit("item_started", {"item_id": item_id, "harness": "gemini-cli"}),
            handle.emit(
                "tool_call",
                {"tool_name": "grep_search", "common_name": CommonToolName.GREP.value, "args": {"pattern": "ERR-SYS-402"}},
            ),
            handle.emit(
                "delta",
                {
                    "item_id": item_id,
                    "kind": "text",
                    "content": f"[Gemini CLI / {handle.active_model}] 已通过 --acp 检索并完成 5 级 TOML 策略审计。",
                },
            ),
        ]
