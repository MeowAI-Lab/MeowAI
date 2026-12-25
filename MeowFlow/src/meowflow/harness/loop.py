"""Bounded inner AgentLoop (<=3-5 steps, has_tool_use truth, Steer/Abort, StopGate & Graph adapter)."""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from typing import Any

from pydantic import BaseModel

from meowflow.domain.errors import ToolResultEnvelope
from meowflow.domain.models import (
    Message,
    ModelResponse,
    PermissionTier,
    Principal,
    StopReason,
    ToolCall,
    ToolResult,
    UsageMetrics,
    has_tool_use,
)
from meowflow.domain.ports import DeterministicEnv
from meowflow.domain.protocols import LLMProviderProtocol, ToolProtocol, ToolSpec
from meowflow.graph.engine import NodeContext, NodeFn
from meowflow.harness.bus import CapabilityBus
from meowflow.harness.context import (
    AgentRunOutcome,
    ModelRequest,
    ResolvedRunOptions,
    RunContext,
    ToolExecutionRequest,
)


def _sum_usage(left: UsageMetrics, right: UsageMetrics) -> UsageMetrics:
    return UsageMetrics(
        input_tokens=left.input_tokens + right.input_tokens,
        output_tokens=left.output_tokens + right.output_tokens,
        reasoning_tokens=left.reasoning_tokens + right.reasoning_tokens,
        cache_read_tokens=left.cache_read_tokens + right.cache_read_tokens,
        cache_write_tokens=left.cache_write_tokens + right.cache_write_tokens,
        iterations=left.iterations + right.iterations,
    )


class BoundedAgentLoop:
    """Native async inner AgentLoop wired to CapabilityBus and bounded against the 5-layer cliff."""

    def __init__(
        self,
        *,
        llm: LLMProviderProtocol,
        tools: Sequence[ToolProtocol] = (),
        bus: CapabilityBus | None = None,
        system_prompt: str = "You are a disciplined enterprise assistant.",
    ) -> None:
        self._llm = llm
        self._tool_map: dict[str, ToolProtocol] = {}
        for tool in tools:
            if tool.spec.name in self._tool_map:
                raise ValueError(f"Duplicate tool registration '{tool.spec.name}'")
            self._tool_map[tool.spec.name] = tool
        # Stably sorted immutable tuple preserves Prompt Cache across turns.
        self._tool_specs: tuple[ToolSpec, ...] = tuple(
            self._tool_map[name].spec for name in sorted(self._tool_map.keys())
        )
        self._bus = bus or CapabilityBus()
        self._base_system_prompt = system_prompt

    @property
    def bus(self) -> CapabilityBus:
        return self._bus

    async def _terminal_model_call(
        self,
        ctx: RunContext[Any],
        request: ModelRequest,
    ) -> ModelResponse:
        del ctx
        return await self._llm.generate(
            model=request.model,
            messages=request.messages,
            tools=request.tools,
            allowed_tools=request.allowed_tools,
            tool_choice=request.tool_choice,
            max_tokens=request.max_tokens,
            temperature=request.temperature,
            metadata={**request.metadata, "provider_options": request.provider_options},
        )

    async def _execute_single_tool(
        self,
        ctx: RunContext[Any],
        call: ToolCall,
    ) -> ToolResult:
        tool = self._tool_map.get(call.name)
        if tool is None:
            available = ", ".join(sorted(self._tool_map.keys())) or "(none)"
            return ToolResult(
                call_id=call.call_id,
                tool_name=call.name,
                envelope=ToolResultEnvelope.failure(
                    error_code="UNKNOWN_TOOL",
                    hint=f"Tool '{call.name}' does not exist. Choose from: {available}.",
                ),
                is_error=True,
            )

        idem_key = call.arguments.get("idempotency_key")
        tool_req = ToolExecutionRequest(
            call=call,
            spec=tool.spec,
            idempotency_key=str(idem_key) if idem_key is not None else None,
            surface="tool",
        )

        async def _terminal_exec(
            run_ctx: RunContext[Any],
            req: ToolExecutionRequest,
        ) -> ToolResult:
            env = await tool.execute(
                arguments=req.call.arguments,
                principal=run_ctx.principal,
                idempotency_key=req.idempotency_key,
            )
            return ToolResult(
                call_id=req.call.call_id,
                tool_name=req.call.name,
                envelope=env,
                is_error=not env.ok,
            )

        return await self._bus.execute_tool_call(ctx, tool_req, _terminal_exec)

    async def _execute_tool_batch(
        self,
        ctx: RunContext[Any],
        tool_calls: Sequence[ToolCall],
    ) -> list[ToolResult]:
        """Run pure L0 reads in parallel if enabled, inserting a serial barrier for writes."""
        if not ctx.options.parallel_tool_calls or len(tool_calls) <= 1:
            return [await self._execute_single_tool(ctx, tc) for tc in tool_calls]

        results: list[ToolResult] = []
        read_batch: list[ToolCall] = []

        async def _flush_reads() -> None:
            if not read_batch:
                return
            batch_res = await asyncio.gather(
                *[self._execute_single_tool(ctx, tc) for tc in read_batch]
            )
            results.extend(batch_res)
            read_batch.clear()

        for tc in tool_calls:
            tool = self._tool_map.get(tc.name)
            if tool is not None and tool.spec.permission_tier == PermissionTier.L0_READ:
                read_batch.append(tc)
            else:
                await _flush_reads()
                results.append(await self._execute_single_tool(ctx, tc))
        await _flush_reads()
        return results

    async def arun(
        self,
        *,
        user_input: str,
        ctx: RunContext[Any],
        prior_messages: Sequence[Message] = (),
        response_format: type[BaseModel] | dict[str, Any] | None = None,
    ) -> AgentRunOutcome:
        if response_format is not None:
            ctx.metadata["response_format"] = response_format
        messages: list[Message] = list(prior_messages)
        if not any(m.role == "system" for m in messages):
            sys_prompt = await self._bus.build_system_prompt(ctx, self._base_system_prompt)
            messages.insert(
                0,
                Message(
                    message_id=ctx.env.id_gen.next_id("sys"),
                    role="system",
                    content=sys_prompt,
                    pinned=True,
                ),
            )
        messages.append(
            Message(
                message_id=ctx.env.id_gen.next_id("usr"),
                role="user",
                content=user_input,
            )
        )
        messages = await self._bus.run_start(ctx, messages)
        messages = await self._bus.run_input(ctx, messages)

        total_usage = UsageMetrics()
        last_response: ModelResponse | None = None
        steps_used = 0
        pause_turns = 0
        stop_gate_blocks = 0

        while steps_used < ctx.options.max_steps:
            if ctx.scope.is_aborted():
                return AgentRunOutcome(
                    run_id=ctx.run_id,
                    thread_id=ctx.thread_id,
                    stop_reason=StopReason.ABORTED,
                    steps_used=steps_used,
                    final_message=last_response.message if last_response else None,
                    messages=messages,
                    total_usage=total_usage,
                    events=list(ctx.scope.events),
                    metadata=dict(ctx.metadata),
                    last_response=last_response,
                )

            # Interactive steering: inject queued user instructions via input guardrails!
            steers = ctx.scope.drain_steers()
            if steers:
                steer_msgs = [
                    Message(
                        message_id=ctx.env.id_gen.next_id("steer"),
                        role="user",
                        content=f"<steer_instruction>{st}</steer_instruction>",
                    )
                    for st in steers
                ]
                sanitized_steers = await self._bus.run_input(ctx, steer_msgs)
                messages.extend(sanitized_steers)
                for st in steers:
                    ctx.emit_event("steer_injected", {"text": st})

            ctx.step = steps_used
            req = ModelRequest(
                model=ctx.options.model,
                provider=self._llm.provider_name,
                messages=list(messages),
                tools=self._tool_specs,
                allowed_tools=ctx.options.allowed_tools,
                tool_choice="auto",
                max_tokens=ctx.options.max_tokens,
                temperature=ctx.options.temperature,
                response_format=response_format or ctx.metadata.get("response_format"),
            )
            response = await self._bus.execute_model_call(ctx, req, self._terminal_model_call)
            steps_used += 1
            last_response = response
            total_usage = _sum_usage(total_usage, response.usage)
            messages.append(response.message)

            if response.stop_reason == StopReason.REFUSAL:
                return AgentRunOutcome(
                    run_id=ctx.run_id,
                    thread_id=ctx.thread_id,
                    stop_reason=StopReason.REFUSAL,
                    steps_used=steps_used,
                    final_message=response.message,
                    messages=messages,
                    total_usage=total_usage,
                    events=list(ctx.scope.events),
                    metadata=dict(ctx.metadata),
                    last_response=response,
                )

            if response.stop_reason == StopReason.PAUSE_TURN and not has_tool_use(response):
                pause_turns += 1
                if pause_turns <= ctx.options.pause_turn_cap:
                    continue
                return AgentRunOutcome(
                    run_id=ctx.run_id,
                    thread_id=ctx.thread_id,
                    stop_reason=StopReason.PAUSE_TURN,
                    steps_used=steps_used,
                    final_message=response.message,
                    messages=messages,
                    total_usage=total_usage,
                    events=list(ctx.scope.events),
                    metadata={**ctx.metadata, "pause_turn_cap_reached": True},
                    last_response=response,
                )

            # SOLE continuation truth: actual tool_calls presence (never trust bare stop_reason!).
            if has_tool_use(response):
                tool_results = await self._execute_tool_batch(ctx, response.message.tool_calls)
                for tr in tool_results:
                    messages.append(
                        Message(
                            message_id=ctx.env.id_gen.next_id("tr"),
                            role="tool",
                            content=tr.envelope.model_dump_json(),
                            tool_result=tr,
                            taint=tr.taint,
                        )
                    )
                continue

            # No tool calls -> evaluate stop gates (with stop_hook_block_cap anti-loop guard!)
            gate_decision = await self._bus.evaluate_stop_gates(ctx, messages, response)
            if gate_decision.action == "limit":
                return AgentRunOutcome(
                    run_id=ctx.run_id,
                    thread_id=ctx.thread_id,
                    stop_reason=StopReason.BUDGET_EXCEEDED,
                    steps_used=steps_used,
                    final_message=response.message,
                    messages=messages,
                    total_usage=total_usage,
                    events=list(ctx.scope.events),
                    metadata={**ctx.metadata, "stop_gate_status": "limit"},
                    last_response=response,
                )
            if gate_decision.action == "continue":
                stop_gate_blocks += 1
                if stop_gate_blocks > ctx.options.stop_hook_block_cap:
                    return AgentRunOutcome(
                        run_id=ctx.run_id,
                        thread_id=ctx.thread_id,
                        stop_reason=StopReason.LOOP_DETECTED,
                        steps_used=steps_used,
                        final_message=response.message,
                        messages=messages,
                        total_usage=total_usage,
                        events=list(ctx.scope.events),
                        metadata={**ctx.metadata, "stop_gate_status": "limit"},
                        last_response=response,
                    )
                if gate_decision.reason.startswith("verifier_rework"):
                    # Prune superseded failed assistant draft + prior verifier nudge to prevent reflection inflation
                    if messages and messages[-1].message_id == response.message.message_id:
                        messages.pop()
                    if messages and messages[-1].message_id.startswith("nudge_"):
                        messages.pop()
                messages.append(
                    Message(
                        message_id=ctx.env.id_gen.next_id("nudge"),
                        role="user",
                        content=gate_decision.nudge_message or "Please complete the remaining verification steps.",
                    )
                )
                continue

            return AgentRunOutcome(
                run_id=ctx.run_id,
                thread_id=ctx.thread_id,
                stop_reason=StopReason.COMPLETED,
                steps_used=steps_used,
                final_message=response.message,
                messages=messages,
                total_usage=total_usage,
                events=list(ctx.scope.events),
                metadata=dict(ctx.metadata),
                parsed_output=ctx.metadata.get("parsed_output"),
                last_response=response,
            )

        # Max steps exhausted -> optional 1 final tool_choice="none" wrap-up turn
        if ctx.options.wrap_up_on_limit:
            messages.append(
                Message(
                    message_id=ctx.env.id_gen.next_id("wrap"),
                    role="user",
                    content="<system-reminder>Step budget reached. Summarize verified findings without calling tools.</system-reminder>",
                )
            )
            wrap_req = ModelRequest(
                model=ctx.options.model,
                provider=self._llm.provider_name,
                messages=list(messages),
                tools=self._tool_specs,
                allowed_tools=(),
                tool_choice="none",
                max_tokens=ctx.options.max_tokens,
                temperature=ctx.options.temperature,
            )
            wrap_resp = await self._bus.execute_model_call(ctx, wrap_req, self._terminal_model_call)
            total_usage = _sum_usage(total_usage, wrap_resp.usage)
            messages.append(wrap_resp.message)
            last_response = wrap_resp

        return AgentRunOutcome(
            run_id=ctx.run_id,
            thread_id=ctx.thread_id,
            stop_reason=StopReason.BUDGET_EXCEEDED,
            steps_used=steps_used,
            final_message=last_response.message if last_response else None,
            messages=messages,
            total_usage=total_usage,
            events=list(ctx.scope.events),
            metadata={**ctx.metadata, "wrapped_up_at_limit": ctx.options.wrap_up_on_limit},
            last_response=last_response,
        )

    def as_graph_node(
        self,
        *,
        input_key: str = "query",
        output_key: str = "agent_answer",
        principal: Principal,
        deps: Any = None,
        options: ResolvedRunOptions | None = None,
    ) -> NodeFn:
        """Mount this bounded AgentLoop directly as a node inside an outer StateGraph."""

        async def _node(state: dict[str, Any], node_ctx: NodeContext) -> dict[str, Any]:
            run_ctx = RunContext(
                run_id=node_ctx.run_id,
                thread_id=node_ctx.thread_id,
                principal=principal,
                deps=deps,
                options=options or ResolvedRunOptions(),
                env=node_ctx.env if isinstance(node_ctx.env, DeterministicEnv) else DeterministicEnv(),
            )
            outcome = await self.arun(user_input=str(state.get(input_key, "")), ctx=run_ctx)
            return {
                output_key: outcome.final_message.content if outcome.final_message else "",
                "agent_stop_reason": outcome.stop_reason.value,
                "agent_steps_used": outcome.steps_used,
            }

        return _node
