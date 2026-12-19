"""H2 tests: Layered Compaction, Prompt Cache Monitor, Exact Fraction USD Budget, DoomLoop & Resilience."""

from __future__ import annotations

from fractions import Fraction

import pytest

from meowharness.domain import (
    BudgetExceededError,
    CircuitOpenError,
    FrozenClock,
    LoopDetectedError,
    Message,
    ModelResponse,
    ReasoningBlock,
    SeededRng,
    StopReason,
    TerminalBusinessError,
    ToolCall,
    ToolResult,
    ToolResultEnvelope,
    TransientInfraError,
    UnpricedModelError,
    UsageMetrics,
)
from meowharness.vehicles.context import (
    ContextCompactionEngine,
    build_provider_cache_hints,
    encode_toon_rows,
    project_tool_pair_closure,
    truncate_to_last_compaction,
)
from meowharness.vehicles.resilience import (
    BudgetWindowLimits,
    DoomLoopDetector,
    GatewayResilienceEngine,
    ModelPricingRegistry,
    ModelSlot,
    ModelSlotRegistry,
    PerRunBudgetController,
    SevenTierRouter,
    ToolCircuitBreaker,
    clean_for_cross_provider_fallback,
    has_unterminated_string,
    safe_json_repair,
)


@pytest.mark.unit
def test_compaction_bfs_pairs_spill_cache_monitor_and_toon() -> None:
    assert encode_toon_rows([{"a": 1, "b": 2}]) == "a|b\n1|2"
    msgs = [
        Message(message_id="s0", role="system", content="Pinned safety rules", pinned=True),
        Message(message_id="u0", role="user", content="Fix PROTO-2 clamp"),
        Message(message_id="a1", role="assistant", tool_calls=(ToolCall(call_id="c1", name="read", arguments={}),)),
        Message(
            message_id="t1", role="tool", content="data 1",
            tool_result=ToolResult(call_id="c1", tool_name="read", envelope=ToolResultEnvelope.success({"v": 1})),
        ),
        Message(message_id="a2", role="assistant", tool_calls=(ToolCall(call_id="c2", name="read", arguments={}),)),
        Message(
            message_id="t2", role="tool", content="data 2",
            tool_result=ToolResult(call_id="c2", tool_name="read", envelope=ToolResultEnvelope.success({"v": 2})),
        ),
        Message(message_id="u_last", role="user", content="Continue"),
    ]
    assert 5 in build_provider_cache_hints(provider="bedrock", messages=msgs)["cache_point_indices"]

    projected = project_tool_pair_closure(msgs, target_count=5)
    assert {tc.call_id for m in projected for tc in m.tool_calls} == {
        m.tool_result.call_id for m in projected if m.tool_result
    }

    eng = ContextCompactionEngine(max_single_tool_chars=50)
    spilled = eng.spill_tool_result_if_oversized(
        ToolResult(call_id="c_big", tool_name="grep", envelope=ToolResultEnvelope.success({"blob": "X" * 200}))
    )
    assert "sha256" in spilled.envelope.data

    # Prefix stability & cache hit-rate drop detection
    assert eng.cache_monitor.check_prefix(system_text="sys_v1", sorted_tool_names=("a", "b")) is False
    assert eng.cache_monitor.check_prefix(system_text="sys_v2", sorted_tool_names=("a", "b")) is True
    eng.calibrate_after_response(100, UsageMetrics(input_tokens=100, output_tokens=10, cache_read_tokens=900))
    alert = eng.calibrate_after_response(100, UsageMetrics(input_tokens=800, output_tokens=10, cache_read_tokens=100))
    assert alert is not None and alert["kind"] == "cache_hit_drop"

    compacted = eng.compact_history_sidecar(msgs, summary_id="s1")
    summary = next(m for m in compacted if m.message_id.startswith("compact_summary_"))
    assert "<original_question>Fix PROTO-2 clamp</original_question>" in summary.content
    assert len(truncate_to_last_compaction([*msgs[:4], summary, msgs[-1]])) == 3


@pytest.mark.unit
async def test_exact_fraction_budget_fail_closed_doom_loop_and_gateway_recovery() -> None:
    reg = ModelPricingRegistry.default()
    with pytest.raises(UnpricedModelError):
        reg.get("unknown-model")
    # Reasoning tokens MUST NOT be double-counted!
    cost = reg.get("frontier-default").calculate_cost(
        UsageMetrics(input_tokens=1_000_000, output_tokens=1_000_000, reasoning_tokens=700_000)
    )
    assert cost == Fraction(18, 1)

    ctrl = PerRunBudgetController(pricing=reg, limits=BudgetWindowLimits(run_usd=Fraction(1, 100)))
    res = await ctrl.reserve(
        reservation_id="r1",
        model="frontier-default",
        estimated_input_tokens=100,
        max_output_tokens=100,
        window_keys={"run": "run:1"},
    )
    await ctrl.block_fail_closed(res, "timeout")
    assert ctrl.blocked is True and ctrl.locked_hold_usd == res.reserved_usd
    with pytest.raises(BudgetExceededError):
        ctrl.check_4d()

    dl = DoomLoopDetector()
    dl.observe_tool(tool_name="read", arguments={"p": "a"}, is_error=False)
    dl.observe_tool(tool_name="read", arguments={"p": "a"}, is_error=False)
    assert dl.observe_tool(tool_name="read", arguments={"p": "a"}, is_error=False) is not None
    dl.observe_tool(tool_name="read", arguments={"p": "a"}, is_error=False)
    with pytest.raises(LoopDetectedError):
        dl.observe_tool(tool_name="read", arguments={"p": "a"}, is_error=False)

    # 5 model slots + safe JSON repair + 7-tier router + cross-provider fallback + circuit breaker
    slots = ModelSlotRegistry()
    with pytest.raises(ValueError, match="EMBEDDING"):
        slots.bind(ModelSlot.EMBEDDING, "ds", "r1", is_reasoning=True)
    assert has_unterminated_string('{"a": "cut') is True
    with pytest.raises(ValueError, match="unterminated"):
        safe_json_repair('{"a": "cut')
    assert safe_json_repair('{"expr": "\\alpha"}') == {"expr": "\\alpha"}

    model, review = SevenTierRouter().route(query="x", classifier_scores=[("a", 0.52), ("b", 0.45)])
    assert model == "frontier-default" and review is True

    m_rb = Message(
        message_id="m1", role="assistant", content="hi",
        reasoning_blocks=(ReasoningBlock(provider="anthropic", signature="sig"),),
    )
    c_msgs, c_opts = clean_for_cross_provider_fallback(
        messages=[m_rb], provider_options={"cache_control": {"type": "ephemeral"}, "keep": 1}, target_provider="openai"
    )
    assert "cache_control" not in c_opts and c_opts["keep"] == 1 and c_msgs[0].reasoning_blocks == ()

    # 2x 529 triggers failover; TerminalBusinessError never retried
    gw = GatewayResilienceEngine(rng=SeededRng(1))
    seen_models: list[str] = []

    async def _call(m: str, ms: list[Message], opts: dict[str, object], mx: int) -> ModelResponse:
        del ms, opts, mx
        seen_models.append(m)
        if len(seen_models) <= 2:
            raise TransientInfraError("overloaded", status_code=529)
        return ModelResponse(
            response_id="ok", model=m, provider="openai",
            message=Message(message_id="okm", role="assistant", content="ok"),
            stop_reason=StopReason.COMPLETED,
        )

    out = await gw.execute_with_recovery(
        model="frontier-default", messages=[m_rb], provider_options={"cache_control": True}, max_tokens=256, call_fn=_call
    )
    assert out.model == "fallback-frontier"

    with pytest.raises(TerminalBusinessError):
        async def _term(m: str, ms: list[Message], opts: dict[str, object], mx: int) -> ModelResponse:
            del m, ms, opts, mx
            raise TerminalBusinessError("OOS")

        await gw.execute_with_recovery(
            model="frontier-default", messages=[], provider_options={}, max_tokens=100, call_fn=_term
        )

    clk = FrozenClock()
    cb = ToolCircuitBreaker(threshold=3, cooldown_seconds=300.0, clock=clk)
    cb.record("erp", failed=True)
    cb.record("erp", failed=True)
    assert cb.record("erp", failed=True) is True
    with pytest.raises(CircuitOpenError):
        cb.assert_closed("erp")
    clk.advance(301.0)
    cb.assert_closed("erp")
