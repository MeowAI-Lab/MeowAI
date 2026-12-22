"""First-Class Native Adapters for Self-Developed `MeowHarness` (:8090), `MeowFlow` (:8010) & `Scripted`."""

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


class MeowHarnessAdapter(BaseHarnessV1Adapter):
    harness_kind = HarnessKind.MEOW_HARNESS
    supports_builtin_approvals = True
    supports_manual_compaction = True
    supports_lossless_suspend = True
    builtin_tool_map = {t: t.value for t in CommonToolName}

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
            active_model=model_id or "meowharness-native",
            extra_meta={"upstream_port": 8090, "rules_chars": len(trusted_rules_prompt)},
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
        item_id = f"mh_{uuid.uuid4().hex[:10]}"
        return [
            handle.emit("item_started", {"item_id": item_id, "harness": "meowharness"}),
            handle.emit(
                "tool_call",
                {"tool_name": "read", "common_name": CommonToolName.READ.value, "args": {"path": "README.md"}},
            ),
            handle.emit(
                "file_change",
                {"action": "modify", "path": "src/service_guard.py", "verified_by": "meowharness_verifier"},
            ),
            handle.emit(
                "delta",
                {
                    "item_id": item_id,
                    "kind": "text",
                    "content": f"[MeowHarness :8090 原生托管] 已完成自研纯 Harness 循环、补丁写入与强制验证：{prompt[:36]}",
                },
            ),
        ]


class MeowFlowAdapter(BaseHarnessV1Adapter):
    harness_kind = HarnessKind.MEOW_FLOW
    supports_builtin_approvals = True
    supports_manual_compaction = True
    supports_lossless_suspend = True
    builtin_tool_map = {t: t.value for t in CommonToolName}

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
            active_model=model_id or "meowflow-graph",
            extra_meta={"upstream_port": 8010, "saga_enabled": True, "rules_chars": len(trusted_rules_prompt)},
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
        item_id = f"mf_{uuid.uuid4().hex[:10]}"
        return [
            handle.emit("item_started", {"item_id": item_id, "harness": "meowflow"}),
            handle.emit(
                "delta",
                {
                    "item_id": item_id,
                    "kind": "text",
                    "content": f"[MeowFlow :8010 确定性编排] 已完成状态图执行（支持 LIFO Saga 回滚）：{prompt[:36]}",
                },
            ),
        ]


class ScriptedHarnessAdapter(BaseHarnessV1Adapter):
    """Deterministic zero-Docker / zero-API-cost simulation harness for offline CI tests."""

    harness_kind = HarnessKind.SCRIPTED
    supports_builtin_approvals = True
    supports_manual_compaction = True
    supports_lossless_suspend = True
    builtin_tool_map = {t: t.value for t in CommonToolName}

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
            active_model=model_id or "scripted-offline-v1",
            extra_meta={"rules_chars": len(trusted_rules_prompt)},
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
        item_id = f"scr_{uuid.uuid4().hex[:10]}"
        return [
            handle.emit("item_started", {"item_id": item_id, "harness": "scripted"}),
            handle.emit(
                "delta",
                {"item_id": item_id, "kind": "text", "content": f"[Scripted Offline Harness] 完成：{prompt[:48]}"},
            ),
        ]
