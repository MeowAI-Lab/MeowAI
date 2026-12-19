"""Phase 2 unit & integration tests: CapabilityBus, Context Compaction, Exact USD Budget, Gateway & Bounded AgentLoop."""

from __future__ import annotations

import asyncio
from fractions import Fraction
from typing import Any

import pytest

from meowflow.domain import (
    BudgetExceededError,
    CircuitOpenError,
    DeterministicEnv,
    FrozenClock,
    LoopDetectedError,
    Message,
    ModelResponse,
    Principal,
    ReasoningBlock,
    SeededRng,
    StopReason,
    TerminalBusinessError,
    ToolCall,
    ToolResultEnvelope,
    ToolSpec,
    TransientInfraError,
    UnpricedModelError,
    UsageMetrics,
)
from meowflow.graph import END, START, LastValue, StateGraph, StateSchema
from meowflow.harness import (
    BaseCapability,
    BoundedAgentLoop,
    BudgetWindowLimits,
    CapabilityBus,
    ContextCompactionCapability,
    DegradationLevel,
    DoomLoopDetector,
    DualBucketRateLimiter,
    ExactBudgetAndLoopGuardCapability,
    FiveWindowBudgetStore,
    HookTimeoutError,
    ModelPricingRegistry,
    ModelRequest,
    ModelSlot,
    ModelSlotEntry,
    ModelSlotRegistry,
    PerRunBudgetController,
    ResilienceAndGatewayCapability,
    ResolvedRunOptions,
    RunContext,
    SevenTierModelRouter,
    StopGateDecision,
    ToolCircuitBreaker,
    build_provider_cache_hints,
    encode_toon_rows,
    has_unterminated_string,
    project_tool_pair_closure,
    resolve_capability_order,
    safe_json_repair,
    strip_provider_specific_state_for_fallback,
    truncate_to_last_compaction,
)
from meowflow.testing import ScriptedLLM, ScriptedTool


def _make_ctx(
    *,
    max_steps: int = 5,
    wrap_up_on_limit: bool = True,
    stop_hook_block_cap: int = 2,
    clock: FrozenClock | None = None,
) -> RunContext[dict[str, Any]]:
    env = DeterministicEnv.deterministic(namespace="p2")
    if clock is not None:
        env.clock = clock
    return RunContext(
        run_id="run_p2",
        thread_id="th_p2",
        principal=Principal(tenant_id="tenant_default", user_id="eng_1", roles=("engineer",)),
        deps={"env": "test"},
        options=ResolvedRunOptions(
            model="frontier-default",
            max_steps=max_steps,
            max_tokens=512,
            wrap_up_on_limit=wrap_up_on_limit,
            stop_hook_block_cap=stop_hook_block_cap,
        ),
        env=env,
    )


@pytest.mark.unit
async def test_capability_bus_topological_sort_merge_cycle_and_timeout() -> None:
    class CapA(BaseCapability):
        capability_id = "cap_a"
        runs_before = ("cap_b",)

    class CapB(BaseCapability):
        capability_id = "cap_b"
        runs_before = ("cap_c",)

    class CapC(BaseCapability):
        capability_id = "cap_c"

    # Pass intentionally scrambled order -> topological sort fixes it automatically!
    bus = CapabilityBus([CapC(), CapA(), CapB(), CapC()])
    assert bus.capability_ids == ("cap_a", "cap_b", "cap_c")

    class CycleX(BaseCapability):
        capability_id = "x"
        runs_before = ("y",)

    class CycleY(BaseCapability):
        capability_id = "y"
        runs_before = ("x",)

    with pytest.raises(ValueError, match="Cyclic capability ordering"):
        resolve_capability_order([CycleX(), CycleY()])

    class SlowHookCap(BaseCapability):
        capability_id = "slow"
        hook_timeout_seconds = 0.02
        on_failure = "block"

        async def on_run_start(
            self,
            ctx: RunContext[Any],
            messages: list[Message],
        ) -> list[Message]:
            del ctx
            await asyncio.sleep(0.2)
            return messages

    slow_bus = CapabilityBus([SlowHookCap()])
    with pytest.raises(HookTimeoutError):
        await slow_bus.run_start(_make_ctx(), [])


@pytest.mark.unit
async def test_context_compaction_bfs_pairs_spill_cache_hints_and_toon() -> None:
    # 1. TOON compact table & Bedrock tool cachePoint
    toon = encode_toon_rows([{"item": "ITEM-1", "v": 36}, {"item": "ITEM-2", "v": 30}])
    assert toon == "item|v\nITEM-1|36\nITEM-2|30"

    msgs = [
        Message(message_id="s0", role="system", content="Pinned system policy", pinned=True),
        Message(message_id="u0", role="user", content="Original enterprise question"),
        Message(
            message_id="a1",
            role="assistant",
            tool_calls=(ToolCall(call_id="c1", name="lookup", arguments={}),),
        ),
        Message(
            message_id="t1",
            role="tool",
            content="result 1",
            tool_result=None
            if False
            else __import__("meowflow.domain", fromlist=["ToolResult"]).ToolResult(
                call_id="c1",
                tool_name="lookup",
                envelope=ToolResultEnvelope.success({"v": 1}),
            ),
        ),
        Message(
            message_id="a2",
            role="assistant",
            tool_calls=(ToolCall(call_id="c2", name="lookup", arguments={}),),
        ),
        Message(
            message_id="t2",
            role="tool",
            content="result 2",
            tool_result=__import__("meowflow.domain", fromlist=["ToolResult"]).ToolResult(
                call_id="c2",
                tool_name="lookup",
                envelope=ToolResultEnvelope.success({"v": 2}),
            ),
        ),
        Message(message_id="u_last", role="user", content="Final follow-up"),
    ]
    bedrock_hints = build_provider_cache_hints(provider="bedrock", messages=msgs)
    assert 5 in bedrock_hints["cache_point_indices"]  # last tool message indexed!

    # 2. BFS tool-pair closure projection never leaves an orphan tool_call or tool_result!
    projected = project_tool_pair_closure(msgs, target_count=5)
    call_ids = {tc.call_id for m in projected for tc in m.tool_calls}
    result_ids = {m.tool_result.call_id for m in projected if m.tool_result is not None}
    assert call_ids == result_ids
    assert any(m.message_id == "u0" for m in projected)
    assert any(m.message_id == "u_last" for m in projected)

    # 3. Non-destructive compaction pins <original_question> and safety constraints + anti-413 truncate
    ctx = _make_ctx()
    comp = ContextCompactionCapability(max_single_tool_chars=120, context_token_watermark=50)
    compacted = comp.compact_history_non_destructive(ctx=ctx, messages=msgs)
    summary = next(m for m in compacted if m.message_id.startswith("compact_summary_"))
    assert "<original_question>Original enterprise question</original_question>" in summary.content
    truncated = truncate_to_last_compaction([*msgs[:4], summary, msgs[-1]])
    assert truncated[0].role == "system"
    assert any(m.message_id == summary.message_id for m in truncated)
    assert len(truncated) == 3

    # 4. Large tool output spills to SHA-256 SpillStore
    tool = ScriptedTool(
        ToolSpec(name="big_read", description="Returns big payload"),
        outcomes=[ToolResultEnvelope.success({"blob": "Z" * 500})],
    )
    bus = CapabilityBus([comp])
    llm = ScriptedLLM(
        [
            ModelResponse(
                response_id="r1",
                model="frontier-default",
                provider="anthropic",
                message=Message(
                    message_id="m1",
                    role="assistant",
                    tool_calls=(ToolCall(call_id="c_big", name="big_read", arguments={}),),
                ),
                stop_reason=StopReason.TOOL_USE,
                usage=UsageMetrics(input_tokens=100, output_tokens=20, cache_read_tokens=900),
            ),
            ModelResponse(
                response_id="r2",
                model="frontier-default",
                provider="anthropic",
                message=Message(message_id="m2", role="assistant", content="Done."),
                stop_reason=StopReason.COMPLETED,
                usage=UsageMetrics(input_tokens=800, output_tokens=20, cache_read_tokens=100),
            ),
        ],
        provider_name="anthropic",
    )
    loop = BoundedAgentLoop(llm=llm, tools=[tool], bus=bus)
    outcome = await loop.arun(user_input="Read huge spec", ctx=ctx)
    assert outcome.stop_reason == StopReason.COMPLETED
    spilled_evts = [e for e in outcome.events if e.event_type == "tool_result_spilled"]
    assert len(spilled_evts) == 1
    digest = str(spilled_evts[0].payload["sha256"])
    assert "ZZZZ" in comp.spill_store.read_range(digest)
    # Cache health drop (90% -> 11%) detected!
    assert len(comp.cache_health.alerts) == 1


@pytest.mark.unit
async def test_exact_fraction_budget_no_reasoning_double_count_fail_closed_and_doom_loop() -> None:
    registry = ModelPricingRegistry.default()
    with pytest.raises(UnpricedModelError):
        registry.get("mystery-unpriced-model")

    # Verify exact rational pricing NEVER double-counts reasoning_tokens
    price = registry.get("frontier-default")
    usage = UsageMetrics(
        input_tokens=1_000_000,
        output_tokens=1_000_000,
        reasoning_tokens=800_000,
        cache_read_tokens=0,
        cache_write_tokens=0,
    )
    # $3/1M input + $15/1M output = exact Fraction(18, 1) (NOT $30!)
    assert price.calculate_cost(usage) == Fraction(18, 1)

    # Verify Fail-Closed hold lock on provider exception (hold is RETAINED, never released!)
    store = FiveWindowBudgetStore(BudgetWindowLimits(run_usd=Fraction(1, 100)))  # $0.01 cap
    controller = PerRunBudgetController(
        pricing=registry,
        store=store,
        max_cost_usd=Fraction(1, 100),
        max_steps=5,
    )
    budget_cap = ExactBudgetAndLoopGuardCapability(controller=controller)
    ctx = _make_ctx()
    llm = ScriptedLLM([RuntimeError("network drop mid-billing")])
    loop = BoundedAgentLoop(llm=llm, bus=CapabilityBus([budget_cap]))

    with pytest.raises(RuntimeError, match="network drop"):
        await loop.arun(user_input="hello", ctx=ctx)

    assert controller.blocked is True
    assert controller.locked_hold_usd > Fraction(0)
    assert store.held_usd(f"run:{ctx.run_id}") == controller.locked_hold_usd
    with pytest.raises(BudgetExceededError, match="locked fail-closed"):
        controller.check_4d_limits()

    # Verify Doom-Loop detector: 3 repeats -> soft warning, 5 repeats -> LoopDetectedError
    detector = DoomLoopDetector()
    assert detector.observe_tool_call(tool_name="search", arguments={"q": "x"}, is_error=False) is None
    assert detector.observe_tool_call(tool_name="search", arguments={"q": "x"}, is_error=False) is None
    warn = detector.observe_tool_call(tool_name="search", arguments={"q": "x"}, is_error=False)
    assert warn is not None
    assert detector.observe_tool_call(tool_name="search", arguments={"q": "x"}, is_error=False) is not None
    with pytest.raises(LoopDetectedError):
        detector.observe_tool_call(tool_name="search", arguments={"q": "x"}, is_error=False)


@pytest.mark.unit
async def test_gateway_failover_strips_cache_headers_router_slots_json_repair_and_circuit_breaker() -> None:
    # 1. 5 Model Slots isolation
    slots = ModelSlotRegistry()
    with pytest.raises(ValueError, match="Cannot bind reasoning model"):
        slots.bind(
            ModelSlotEntry(
                slot=ModelSlot.EMBEDDING,
                provider="deepseek",
                model="deepseek-r1",
                is_reasoning_model=True,
            )
        )
    slots.bind(ModelSlotEntry(slot=ModelSlot.EMBEDDING, provider="bge", model="bge-m3"))
    assert slots.get(ModelSlot.EMBEDDING).model == "bge-m3"

    # 2. safe_json_repair refuses truncated string literals!
    assert has_unterminated_string('{"path": "a.py", "content": "half written') is True
    with pytest.raises(ValueError, match="unterminated string"):
        safe_json_repair('{"path": "a.py", "content": "half written')
    assert safe_json_repair('```json\n{"formula": "\\alpha"}\n```') == {"formula": "\\alpha"}

    # 3. 7-Tier Router with conflict gate (<0.15 margin -> human_review)
    router = SevenTierModelRouter()
    ambiguous = router.route(
        query="Need special discount",
        classifier_scores=[("approve", 0.52), ("reject", 0.45)],
    )
    assert ambiguous.requires_human_review is True
    degraded = router.route(query="anything", degradation_level=DegradationLevel.L1_SMALL)
    assert degraded.target_model == "small-default"

    # 4. Cross-provider fallback on 2x 529 strips cache_control & foreign reasoning blocks!
    orig_req = ModelRequest(
        model="frontier-default",
        provider="anthropic",
        messages=[
            Message(
                message_id="m_r",
                role="assistant",
                content="thinking",
                reasoning_blocks=(
                    ReasoningBlock(provider="anthropic", text="...", signature="sig_123"),
                ),
            )
        ],
        provider_options={"cache_control": {"type": "ephemeral"}, "custom_tag": "keep"},
    )
    cleaned = strip_provider_specific_state_for_fallback(
        orig_req, target_provider="openai", target_model="fallback-frontier"
    )
    assert "cache_control" not in cleaned.provider_options
    assert cleaned.provider_options["custom_tag"] == "keep"
    assert cleaned.messages[0].reasoning_blocks == ()

    # End-to-end 2x 529 failover + never retry TerminalBusinessError
    clock = FrozenClock()
    gateway = ResilienceAndGatewayCapability(
        max_transient_retries=3,
        base_backoff_seconds=0.0,
        fallback_target=("openai", "fallback-frontier"),
        rate_limiter=DualBucketRateLimiter(clock=clock),
        circuit_breaker=ToolCircuitBreaker(failure_threshold=3, cooldown_seconds=300.0, clock=clock),
        rng=SeededRng(7),
    )
    ctx = _make_ctx(clock=clock)
    llm = ScriptedLLM(
        [
            TransientInfraError("overloaded 1", status_code=529),
            TransientInfraError("overloaded 2", status_code=529),
            ModelResponse(
                response_id="r_fb",
                model="fallback-frontier",
                provider="openai",
                message=Message(message_id="m_fb", role="assistant", content="Recovered on fallback"),
                stop_reason=StopReason.COMPLETED,
                usage=UsageMetrics(input_tokens=50, output_tokens=10),
            ),
        ],
        provider_name="anthropic",
    )
    comp = ContextCompactionCapability()
    bus = CapabilityBus([comp, gateway])
    loop = BoundedAgentLoop(llm=llm, bus=bus)
    outcome = await loop.arun(user_input="Check enterprise SLA", ctx=ctx)
    assert outcome.stop_reason == StopReason.COMPLETED
    assert outcome.final_message is not None
    assert outcome.final_message.content == "Recovered on fallback"
    # Verify fallback call had provider-specific cache hints stripped
    last_call = llm.recorded_calls[-1]
    assert last_call.model == "fallback-frontier"
    assert "cache_breakpoints" not in last_call.metadata["provider_options"]

    # TerminalBusinessError must NEVER be retried
    term_llm = ScriptedLLM([TerminalBusinessError("Out of stock")])
    term_loop = BoundedAgentLoop(llm=term_llm, bus=CapabilityBus([gateway]))
    with pytest.raises(TerminalBusinessError):
        await term_loop.arun(user_input="buy", ctx=_make_ctx(clock=clock))
    assert len(term_llm.recorded_calls) == 1

    # 5. Tool Circuit Breaker trips after 3 consecutive failures for 300s
    cb = gateway.circuit_breaker
    assert cb.record_failure("erp_lookup") is False
    assert cb.record_failure("erp_lookup") is False
    assert cb.record_failure("erp_lookup") is True
    with pytest.raises(CircuitOpenError):
        cb.assert_closed("erp_lookup")
    clock.advance(301.0)
    cb.assert_closed("erp_lookup")  # cooled down!


@pytest.mark.unit
async def test_bounded_loop_steer_stop_gate_cap_wrap_up_and_graph_mount() -> None:
    # 1. StopGate cap prevents infinite veto loops and returns honest LOOP_DETECTED/limit
    class AlwaysVetoStopGate(BaseCapability):
        capability_id = "strict_verifier"

        async def on_stop_gate(
            self,
            ctx: RunContext[Any],
            messages: list[Message],
            response: ModelResponse,
        ) -> StopGateDecision:
            del ctx, messages, response
            return StopGateDecision(action="continue", nudge_message="Run tests again")

    veto_llm = ScriptedLLM(
        [
            ModelResponse(
                response_id=f"r{i}",
                model="frontier-default",
                provider="scripted",
                message=Message(message_id=f"m{i}", role="assistant", content=f"draft {i}"),
                stop_reason=StopReason.COMPLETED,
                usage=UsageMetrics(input_tokens=20, output_tokens=5),
            )
            for i in range(5)
        ]
    )
    veto_loop = BoundedAgentLoop(llm=veto_llm, bus=CapabilityBus([AlwaysVetoStopGate()]))
    veto_res = await veto_loop.arun(
        user_input="Fix bug", ctx=_make_ctx(max_steps=5, stop_hook_block_cap=2)
    )
    assert veto_res.stop_reason == StopReason.LOOP_DETECTED
    assert veto_res.metadata["stop_gate_status"] == "limit"

    # 2. Interactive Steer + WrapUpAtLimits + mounting BoundedAgentLoop inside Phase 1 StateGraph
    ctx = _make_ctx(max_steps=1, wrap_up_on_limit=True)
    ctx.scope.enqueue_steer("Focus only on PROTO-2 modules")
    tool = ScriptedTool(ToolSpec(name="search_kb", description="Search enterprise KB"))
    steer_llm = ScriptedLLM(
        [
            ModelResponse(
                response_id="r1",
                model="frontier-default",
                provider="scripted",
                message=Message(
                    message_id="m1",
                    role="assistant",
                    tool_calls=(ToolCall(call_id="c1", name="search_kb", arguments={}),),
                ),
                stop_reason=StopReason.TOOL_USE,
                usage=UsageMetrics(input_tokens=30, output_tokens=10),
            ),
            ModelResponse(
                response_id="r2",
                model="frontier-default",
                provider="scripted",
                message=Message(message_id="m2", role="assistant", content="PROTO-2 summary."),
                stop_reason=StopReason.COMPLETED,
                usage=UsageMetrics(input_tokens=40, output_tokens=10),
            ),
        ]
    )
    steer_loop = BoundedAgentLoop(llm=steer_llm, tools=[tool])
    wrap_outcome = await steer_loop.arun(user_input="Check enterprise", ctx=ctx)
    assert wrap_outcome.stop_reason == StopReason.BUDGET_EXCEEDED
    assert wrap_outcome.final_message is not None
    assert wrap_outcome.final_message.content == "PROTO-2 summary."
    assert steer_llm.recorded_calls[-1].tool_choice == "none"
    assert any("PROTO-2" in m.content for m in steer_llm.recorded_calls[0].messages)

    # Mount inside outer StateGraph (Outer Deterministic -> Inner Bounded Agent)
    g_llm = ScriptedLLM(
        [
            ModelResponse(
                response_id="rg1",
                model="frontier-default",
                provider="scripted",
                message=Message(message_id="mg1", role="assistant", content="Approved recommendation"),
                stop_reason=StopReason.COMPLETED,
                usage=UsageMetrics(input_tokens=20, output_tokens=8),
            )
        ]
    )
    inner = BoundedAgentLoop(llm=g_llm)
    schema = StateSchema(
        [LastValue("query", ""), LastValue("agent_answer", ""), LastValue("agent_stop_reason", "")]
    )
    g = StateGraph(schema)
    g.add_node(
        "agent_node",
        inner.as_graph_node(principal=ctx.principal, options=ResolvedRunOptions(max_steps=3)),
    )
    g.add_edge(START, "agent_node").add_edge("agent_node", END)
    compiled = g.compile(env=DeterministicEnv.deterministic(namespace="mount"))
    g_res = await compiled.ainvoke({"query": "Recommend mall hardware_module"}, thread_id="g_t1")
    assert g_res.status == "completed"
    assert g_res.state["agent_answer"] == "Approved recommendation"
