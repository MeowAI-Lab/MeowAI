"""Wave C (C-03 / HU-01 修正版): Parametrized HarnessV1 Contract Suite Across All 7 Adapters."""

from __future__ import annotations

from pathlib import Path

import pytest

from meowhub.config import ManagedHardLocks
from meowhub.crypto.bridge_auth import create_bridge_auth_keypair
from meowhub.harnesses import ADAPTER_REGISTRY, HarnessCapabilityError
from meowhub.models import HarnessKind, UnifiedPermissionTier
from meowhub.sandbox import create_local_isolated_sandbox


def test_c03_adapter_registry_covers_all_7_harness_kinds() -> None:
    assert len(ADAPTER_REGISTRY) == 7
    assert set(ADAPTER_REGISTRY.keys()) == set(HarnessKind)


@pytest.mark.asyncio
@pytest.mark.parametrize("harness_kind", list(HarnessKind))
async def test_c03_all_7_adapters_satisfy_harness_v1_contract(
    harness_kind: HarnessKind,
    tmp_path: Path,
) -> None:
    """Verify Ed25519 bridge auth, Managed Hard Locks, turn execution, cursor history & lossless suspend across all 7 adapters."""
    adapter = ADAPTER_REGISTRY[harness_kind]
    assert adapter.specification_version == "harness-v1"
    assert adapter.harness_kind == harness_kind

    session_id = f"sess_ok_{harness_kind.value}"
    keypair = create_bridge_auth_keypair(session_id)
    sbx, _env = create_local_isolated_sandbox(
        session_id=session_id,
        egress_proxy_url="http://127.0.0.1:8041",
        bridge_public_key_env=keypair.sandbox_env_fragment(),
        placeholders={"OPENAI_API_KEY": "placeholder-key"},
        base_dir=str(tmp_path / f"sbx_{harness_kind.value}"),
    )
    restricted = sbx.restricted()
    locks = ManagedHardLocks(disable_bypass_permissions_mode=True)

    # 1. Managed Hard Lock MUST block SANDBOXED_AUTO on EVERY adapter
    with pytest.raises(HarnessCapabilityError, match="MANAGED_HARD_LOCK"):
        await adapter.do_start(
            session_id=f"sess_blocked_{harness_kind.value}",
            permission_tier=UnifiedPermissionTier.SANDBOXED_AUTO,
            managed_locks=locks,
            restricted_sandbox=restricted,
            host_keypair=create_bridge_auth_keypair(f"sess_blocked_{harness_kind.value}"),
            model_id="scripted-offline-v1",
            trusted_rules_prompt="Respect strict enterprise sandbox policy.",
        )

    # 2. Normal STRICT_ASK start completes Ed25519 bridge-hello handshake
    handle = await adapter.do_start(
        session_id=session_id,
        permission_tier=UnifiedPermissionTier.STRICT_ASK,
        managed_locks=locks,
        restricted_sandbox=restricted,
        host_keypair=keypair,
        model_id="scripted-offline-v1",
        trusted_rules_prompt="Respect strict enterprise sandbox policy.",
    )
    assert handle.bridge_authenticated is True
    assert handle.bridge_hello_received is True
    assert len(handle.history) >= 1
    assert handle.history[0].payload.get("event") == "bridge-hello"

    # 3. Prompt turn emits monotonic frames & cursor-based do_read_history works
    before_seq = handle.history[-1].seq
    frames = await adapter.do_prompt_turn(handle, prompt="Inspect repository status safely.")
    assert len(frames) >= 1
    replayed = handle.do_read_history(since_seq=before_seq)
    assert len(replayed) == len(frames)
    assert [f.seq for f in replayed] == [f.seq for f in frames]

    # 4. Lossless 750s Serverless suspend -> continue cursor preservation
    cursor = handle.do_suspend_turn()
    assert cursor >= frames[-1].seq
    assert handle.suspended_at_seq == cursor
    resumed = handle.do_continue_turn()
    assert handle.suspended_at_seq is None
    assert resumed == []

    # 5. Manual compaction obeys adapter capability flag cleanly
    if adapter.supports_manual_compaction:
        cmp_frame = await adapter.do_compact(handle, custom_instructions="preserve exact IDs")
        assert cmp_frame.frame_type == "compaction"
    else:
        with pytest.raises(HarnessCapabilityError):
            await adapter.do_compact(handle)
