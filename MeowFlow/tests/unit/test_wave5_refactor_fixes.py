"""Wave 5 refactor verification tests for MeowFlow (Option B hardening + P0 fixes)."""

from __future__ import annotations

import inspect
from typing import Any

import pytest

from meowflow.domain.errors import TransientInfraError
from meowflow.domain.models import (
    Message,
    ModelResponse,
    Principal,
    StopReason,
    ToolCall,
    ToolResult,
    UsageMetrics,
)
from meowflow.domain.protocols import ToolSpec
from meowflow.graph.durable.dbos_pg import PsycopgDbosStore
from meowflow.graph.engine import (
    END,
    START,
    NodeCachePolicy,
    NodeContext,
    NodeRetryPolicy,
    NodeTimeoutPolicy,
    StateGraph,
)
from meowflow.graph.hitl import InterruptSignal
from meowflow.graph.state import LastValue, StateSchema
from meowflow.harness.bus import CapabilityBus
from meowflow.harness.capabilities.gateway_resilience import ResilienceAndGatewayCapability
from meowflow.harness.context import ModelRequest, RunContext, ToolExecutionRequest


def test_dbos_pg_on_conflict_matches_tenant_composite_keys() -> None:
    save_src = inspect.getsource(PsycopgDbosStore.save_checkpoint_record)
    outbox_src = inspect.getsource(PsycopgDbosStore.record_outbox_once)
    assert "ON CONFLICT (tenant_id, thread_id, checkpoint_id)" in save_src
    assert "ON CONFLICT (tenant_id, idempotency_key)" in outbox_src


@pytest.mark.asyncio
async def test_capability_bus_propagates_interrupt_signal() -> None:
    bus = CapabilityBus([])
    ctx: RunContext[None] = RunContext(
        run_id="r1",
        thread_id="t1",
        principal=Principal(tenant_id="t", user_id="u"),
        deps=None,
    )
    req = ToolExecutionRequest(
        call=ToolCall(call_id="c1", name="approve_me", arguments={}),
        spec=ToolSpec(name="approve_me", description="d", input_schema={"type": "object", "properties": {}, "required": [], "additionalProperties": False}),
    )

    async def _raise_interrupt(_c: RunContext[Any], _r: ToolExecutionRequest) -> ToolResult:
        raise InterruptSignal(ticket_id="tk1", action_digest="abc", payload={})

    with pytest.raises(InterruptSignal):
        await bus.execute_tool_call(ctx, req, _raise_interrupt)


@pytest.mark.asyncio
async def test_gateway_resilience_refusal_bidirectional_fallback_and_router() -> None:
    cap = ResilienceAndGatewayCapability(fallback_target=("backup", "backup-model"))
    ctx: RunContext[None] = RunContext(
        run_id="r2",
        thread_id="t2",
        principal=Principal(tenant_id="t", user_id="u"),
        deps=None,
        metadata={"enable_auto_route": True},
    )
    req = ModelRequest(
        model="primary-model",
        provider="primary",
        messages=[Message(message_id="m1", role="user", content="hello")],
    )
    req = await cap.on_before_model_request(ctx, req)
    assert "route_decision" in ctx.metadata

    calls: list[str] = []

    async def _next(_c: RunContext[Any], r: ModelRequest) -> ModelResponse:
        calls.append(r.model)
        if r.model == "primary-model":
            return ModelResponse(
                response_id="resp_1",
                message=Message(message_id="m2", role="assistant", content="refused"),
                stop_reason=StopReason.REFUSAL,
                usage=UsageMetrics(input_tokens=10, output_tokens=5),
                provider=r.provider,
                model=r.model,
            )
        return ModelResponse(
            response_id="resp_2",
            message=Message(message_id="m3", role="assistant", content="ok from fallback"),
            stop_reason=StopReason.COMPLETED,
            usage=UsageMetrics(input_tokens=10, output_tokens=5),
            provider=r.provider,
            model=r.model,
        )

    res = await cap.wrap_model_call(ctx, req, _next)
    assert calls == ["primary-model", "backup-model"]
    assert res.stop_reason == StopReason.COMPLETED


@pytest.mark.asyncio
async def test_state_graph_node_retry_timeout_and_cache_policies() -> None:
    schema = StateSchema([LastValue("val")])
    graph = StateGraph(schema)
    attempts = {"count": 0}

    async def flaky_node(state: dict[str, Any], _ctx: NodeContext) -> dict[str, Any]:
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise TransientInfraError("transient blip", status_code=503)
        return {"val": int(state.get("val", 0)) + 10}

    graph.add_node(
        "flaky",
        flaky_node,
        retry_policy=NodeRetryPolicy(max_attempts=3, backoff_seconds=0.0),
        timeout_policy=NodeTimeoutPolicy(timeout_seconds=5.0),
        cache_policy=NodeCachePolicy(enabled=True),
    )
    graph.add_edge(START, "flaky")
    graph.add_edge("flaky", END)
    compiled = graph.compile()
    r1 = await compiled.ainvoke({"val": 5}, thread_id="th1")
    r2 = await compiled.ainvoke({"val": 5}, thread_id="th2")
    assert r1.state["val"] == 15
    assert r2.state["val"] == 15
    assert attempts["count"] == 2  # 2nd run served from node cache
