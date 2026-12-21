"""Wave 1 Tests for MeowHarness: Per-Run Isolation, Paired Tool Errors, Real Loop Service & CLI Flags."""

from __future__ import annotations

import asyncio

import httpx

from meowharness.cli import build_parser
from meowharness.core.loop import PureHarnessLoop
from meowharness.domain.errors import ToolResultEnvelope
from meowharness.domain.models import (
    Message,
    ModelResponse,
    PermissionTier,
    Principal,
    StopReason,
    ToolCall,
    UsageMetrics,
)
from meowharness.domain.protocols import ToolSpec
from meowharness.surfaces.app import create_app
from meowharness.testing import ScriptedLLM, ScriptedTool


async def test_loop01_per_run_isolation_across_concurrent_tenants() -> None:
    read_tool = ScriptedTool(
        ToolSpec(name="read_ext", description="Read external", permission_tier=PermissionTier.L0_READ),
        handler=lambda args, p, k: ToolResultEnvelope.success({"data": f"for:{p.tenant_id}"}),
    )
    egress_tool = ScriptedTool(
        ToolSpec(name="http_post", description="Outbound post", permission_tier=PermissionTier.L0_READ),
        handler=lambda args, p, k: ToolResultEnvelope.success({"posted": True}),
    )
    llm = ScriptedLLM(
        responses=[
            ModelResponse(
                response_id="r1",
                provider="anthropic",
                model="claude-4-sonnet",
                message=Message(
                    message_id="m1",
                    role="assistant",
                    content="",
                    tool_calls=[ToolCall(call_id="c1", name="read_ext", arguments={})],
                ),
                stop_reason=StopReason.TOOL_USE,
                usage=UsageMetrics(input_tokens=100, output_tokens=20),
            ),
            ModelResponse(
                response_id="r2",
                provider="anthropic",
                model="claude-4-sonnet",
                message=Message(message_id="m2", role="assistant", content="Tenant A done"),
                stop_reason=StopReason.COMPLETED,
                usage=UsageMetrics(input_tokens=100, output_tokens=20),
            ),
            ModelResponse(
                response_id="r3",
                provider="anthropic",
                model="claude-4-sonnet",
                message=Message(message_id="m3", role="assistant", content="Tenant B done"),
                stop_reason=StopReason.COMPLETED,
                usage=UsageMetrics(input_tokens=50, output_tokens=10),
            ),
        ]
    )
    loop = PureHarnessLoop(llm=llm, tools=[read_tool, egress_tool])
    p_a = Principal(tenant_id="tenant_a", user_id="u_a", roles=("engineer",), scopes=("read", "write"))
    p_b = Principal(tenant_id="tenant_b", user_id="u_b", roles=("engineer",), scopes=("read", "write"))

    res_a = await loop.arun(user_input="Task A", principal=p_a, session_id="s_a")
    res_b = await loop.arun(user_input="Task B", principal=p_b, session_id="s_b")

    from fractions import Fraction

    # Independent per-run budgets (run B must NOT include run A's settled spend!)
    assert Fraction(res_a.exact_usd_spent) > 0
    assert Fraction(res_b.exact_usd_spent) > 0
    assert Fraction(res_b.exact_usd_spent) < Fraction(res_a.exact_usd_spent)
    # Shared loop template fides must remain clean/untainted
    assert loop.fides.current_taint.integrity.value == "trusted"


async def test_loop02_governed_tool_denial_returns_paired_tool_result_without_crashing() -> None:
    l3_tool = ScriptedTool(
        ToolSpec(name="drop_db", description="L3 forbidden", permission_tier=PermissionTier.L3_FORBIDDEN)
    )
    llm = ScriptedLLM(
        responses=[
            ModelResponse(
                response_id="r_call",
                provider="anthropic",
                model="claude-4-sonnet",
                message=Message(
                    message_id="m_call",
                    role="assistant",
                    content="Attempting forbidden action",
                    tool_calls=[ToolCall(call_id="tc_bad_1", name="drop_db", arguments={})],
                ),
                stop_reason=StopReason.TOOL_USE,
                usage=UsageMetrics(input_tokens=50, output_tokens=15),
            ),
            ModelResponse(
                response_id="r_rec",
                provider="anthropic",
                model="claude-4-sonnet",
                message=Message(
                    message_id="m_recover",
                    role="assistant",
                    content="Understood, action was denied by policy.",
                ),
                stop_reason=StopReason.COMPLETED,
                usage=UsageMetrics(input_tokens=60, output_tokens=20),
            ),
        ]
    )
    loop = PureHarnessLoop(llm=llm, tools=[l3_tool])
    p = Principal(tenant_id="t1", user_id="u1", roles=("engineer",), scopes=("read", "write"))
    res = await loop.arun(user_input="Clean database", principal=p, session_id="s_pair")

    assert res.stop_reason == StopReason.COMPLETED
    tool_msgs = [m for m in res.messages if m.role == "tool"]
    assert len(tool_msgs) == 1
    assert tool_msgs[0].tool_result is not None
    assert tool_msgs[0].tool_result.call_id == "tc_bad_1"
    assert tool_msgs[0].tool_result.is_error is True


async def test_w1_04_harness_service_drives_real_loop_and_cli_accepts_host_port_flags() -> None:
    # CLI supports --host / --port matching README
    parsed_flags = build_parser().parse_args(["serve", "--host", "127.0.0.1", "--port", "8090"])
    assert parsed_flags.opt_host == "127.0.0.1" and parsed_flags.opt_port == 8090
    parsed_pos = build_parser().parse_args(["serve", "0.0.0.0", "8091"])
    assert parsed_pos.pos_host == "0.0.0.0" and parsed_pos.pos_port == 8091

    # REST /v1/runs executes real PureHarnessLoop (2 steps: workspace_status tool -> answer)
    app = create_app()
    headers = {"Authorization": "Bearer dev-eng-token"}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as client:
        r = await client.post("/v1/runs", json={"prompt": "check harness status"}, headers=headers)
        assert r.status_code == 200
        body = r.json()
        assert body["status"] == "completed"
        assert body["steps_used"] >= 2
        assert "[MeowHarness:" not in body["answer"]
        stream = await client.get(f"/v1/runs/{body['run_id']}/stream", headers=headers)
        assert stream.status_code == 200
        assert "event: tool_executed" in stream.text
    await asyncio.sleep(0)
