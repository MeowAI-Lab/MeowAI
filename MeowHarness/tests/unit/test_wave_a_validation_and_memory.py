"""Wave A unit tests for MeowHarness: A-05 tool schema validation + A-06 durable memory & hook tombstones."""

from __future__ import annotations

from pathlib import Path

import pytest

from meowharness.core.loop import PureHarnessLoop
from meowharness.domain.errors import TerminalBusinessError, ToolResultEnvelope
from meowharness.domain.models import PermissionMode, PermissionTier, Principal, ToolCall
from meowharness.domain.protocols import ToolSpec
from meowharness.testing.scripted import ScriptedLLM, ScriptedTool
from meowharness.vehicles.extensibility.skills_mcp_rag import (
    DualTimelineMemoryStore,
    ErrPreviouslyForgotten,
)
from meowharness.vehicles.governance.hooks_and_plan import (
    HookEngine,
    HookEvent,
    HookOutcome,
    PlanModeController,
)
from meowharness.vehicles.governance.policy_and_receipts import GovernancePolicyEngine


@pytest.mark.asyncio
async def test_a05_harness_rejects_invalid_tool_args_with_zero_side_effects() -> None:
    side_effects = 0

    def _handler(args: dict[str, object], principal: Principal, key: str | None) -> ToolResultEnvelope:
        nonlocal side_effects
        del args, principal, key
        side_effects += 1
        return ToolResultEnvelope.success({"executed": True})

    strict_tool = ScriptedTool(
        ToolSpec(
            name="write_note",
            description="Write a note with exact integer count.",
            input_schema={
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "count": {"type": "integer", "minimum": 1},
                },
                "required": ["title", "count"],
                "additionalProperties": False,
            },
            permission_tier=PermissionTier.L0_READ,
        ),
        handler=_handler,
    )
    loop = PureHarnessLoop(
        llm=ScriptedLLM([]),
        tools=[strict_tool],
        plan_mode=PlanModeController(mode=PermissionMode.DEFAULT),
        policy=GovernancePolicyEngine(),
    )
    principal = Principal(tenant_id="t1", user_id="u1")

    for bad_args in (
        {"title": "ok", "count": True},  # bool masquerading as int
        {"title": "missing_count"},
        {"title": "ok", "count": 2, "extra": "forbid"},
        {"_raw": '{"title": "cut off string...'},
    ):
        tr = await loop.execute_governed_tool(
            ToolCall(call_id="c_bad", name="write_note", arguments=bad_args),
            strict_tool,
            principal,
        )
        assert tr.is_error is True
        assert tr.envelope.error_code == "INVALID_ARGUMENTS"
    assert side_effects == 0

    ok_tr = await loop.execute_governed_tool(
        ToolCall(call_id="c_ok", name="write_note", arguments={"title": "ok", "count": 2}),
        strict_tool,
        principal,
    )
    assert ok_tr.is_error is False
    assert side_effects == 1


@pytest.mark.asyncio
async def test_a06_harness_memory_and_hook_tombstones_survive_restart(tmp_path: Path) -> None:
    db_file = tmp_path / "harness_mem.db"
    principal = Principal(tenant_id="t1", user_id="u1")

    mem1 = DualTimelineMemoryStore(sqlite_path=db_file)
    try:
        with pytest.raises(TerminalBusinessError):
            mem1.upsert(principal=principal, memory_id="sec", content="key is sk-1234567890abcdef123456")
        rec = mem1.upsert(
            principal=principal,
            memory_id="m_keep",
            content="User prefers concise bullet summaries.",
            human_locked=True,
        )
        assert rec is not None
        mem1.upsert(principal=principal, memory_id="m_forget", content="Old address 42 Elm St.")
        assert mem1.forget(principal=principal, memory_id="m_forget") is True
    finally:
        mem1.close()

    # Reopen from disk — survives restart & tombstone blocks resurrection
    mem2 = DualTimelineMemoryStore(sqlite_path=db_file)
    try:
        recalled = mem2.recall(principal=principal)
        assert [r.memory_id for r in recalled] == ["m_keep"]
        assert recalled[0].human_locked is True
        with pytest.raises(ErrPreviouslyForgotten):
            mem2.upsert(principal=principal, memory_id="m_new", content="Old address 42 Elm St.")
    finally:
        mem2.close()

    # Durable HookEngine POST_TOOL_USE tombstone across restarts
    hook_db = tmp_path / "hooks.db"
    fires: list[str] = []

    h1 = HookEngine(sqlite_path=hook_db)
    h1.register(
        hook_id="audit",
        event=HookEvent.POST_TOOL_USE,
        handler=lambda p: (fires.append("h1"), HookOutcome(exit_code=0))[1],
    )
    await h1.dispatch(HookEvent.POST_TOOL_USE, {"tool": "edit"}, dedup_call_id="call_99")
    h1.close()
    assert fires == ["h1"]

    h2 = HookEngine(sqlite_path=hook_db)
    h2.register(
        hook_id="audit",
        event=HookEvent.POST_TOOL_USE,
        handler=lambda p: (fires.append("h2"), HookOutcome(exit_code=0))[1],
    )
    await h2.dispatch(HookEvent.POST_TOOL_USE, {"tool": "edit"}, dedup_call_id="call_99")
    h2.close()
    assert fires == ["h1"]  # Never double-fired after restart!
