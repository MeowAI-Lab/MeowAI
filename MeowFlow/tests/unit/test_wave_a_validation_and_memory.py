"""Wave A unit tests for MeowFlow: A-05 CapabilityBus schema validation + A-06 durable DualTimelineMemoryStore."""

from __future__ import annotations

from pathlib import Path

import pytest

from meowflow.domain.errors import TerminalBusinessError, ToolResultEnvelope
from meowflow.domain.models import PermissionTier, Principal, ToolCall, ToolResult
from meowflow.domain.protocols import ToolSpec
from meowflow.harness.bus import CapabilityBus
from meowflow.harness.context import RunContext, ToolExecutionRequest
from meowflow.harness.extensions.memory_slot import (
    DualTimelineMemoryStore,
    ErrPreviouslyForgotten,
)


@pytest.mark.asyncio
async def test_a05_flow_capability_bus_rejects_invalid_args_before_execution() -> None:
    bus = CapabilityBus()
    spec = ToolSpec(
        name="lookup_item",
        description="Look up item by exact code and limit.",
        input_schema={
            "type": "object",
            "properties": {
                "code": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1},
            },
            "required": ["code", "limit"],
            "additionalProperties": False,
        },
        permission_tier=PermissionTier.L0_READ,
    )
    ctx = RunContext(run_id="r1", thread_id="th1", principal=Principal(tenant_id="t1", user_id="u1"), deps={})
    executed = 0

    async def _terminal(_c: RunContext[object], _r: ToolExecutionRequest) -> ToolResult:
        nonlocal executed
        executed += 1
        return ToolResult(call_id="c1", tool_name="lookup_item", envelope=ToolResultEnvelope.success({"ok": True}))

    bad_req = ToolExecutionRequest(
        call=ToolCall(call_id="c_bad", name="lookup_item", arguments={"code": "X-1", "limit": True}),
        spec=spec,
    )
    res = await bus.execute_tool_call(ctx, bad_req, _terminal)
    assert res.is_error is True
    assert res.envelope.error_code == "INVALID_ARGUMENTS"
    assert executed == 0

    ok_req = ToolExecutionRequest(
        call=ToolCall(call_id="c_ok", name="lookup_item", arguments={"code": "X-1", "limit": 5}),
        spec=spec,
    )
    ok_res = await bus.execute_tool_call(ctx, ok_req, _terminal)
    assert ok_res.is_error is False
    assert executed == 1


def test_a06_flow_dual_timeline_memory_store_persists_across_restarts(tmp_path: Path) -> None:
    db_file = tmp_path / "flow_mem.db"
    principal = Principal(tenant_id="t1", user_id="u1")

    m1 = DualTimelineMemoryStore(sqlite_path=db_file)
    try:
        with pytest.raises(TerminalBusinessError):
            m1.upsert(principal=principal, memory_id="bad", content="secret AKIA1234567890ABCDEF")
        m1.upsert(principal=principal, memory_id="pref_1", content="Always attach summary table.", human_locked=True)
        m1.upsert(principal=principal, memory_id="drop_1", content="Temporary legacy note.")
        assert m1.forget(principal=principal, memory_id="drop_1") is True
    finally:
        m1.close()

    m2 = DualTimelineMemoryStore(sqlite_path=db_file)
    try:
        recalled = m2.recall(principal=principal)
        assert [r.memory_id for r in recalled] == ["pref_1"]
        with pytest.raises(ErrPreviouslyForgotten):
            m2.upsert(principal=principal, memory_id="drop_2", content="Temporary legacy note.")
    finally:
        m2.close()
