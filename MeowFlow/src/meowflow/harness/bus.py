"""Orthogonal CapabilityBus: topological sort, same-ID merge, 10-stage onion spine & timeout isolation."""

from __future__ import annotations

import asyncio
from collections import defaultdict
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import replace
from typing import Any, Literal

from meowcore.tool_validation import ToolArgumentValidator

from meowflow.domain.errors import ErrorClass, MeowFlowError, ToolResultEnvelope
from meowflow.domain.models import Message, ModelResponse, ToolResult
from meowflow.graph.hitl import InterruptSignal
from meowflow.harness.context import (
    ModelRequest,
    RunContext,
    StopGateDecision,
    ToolExecutionRequest,
)


class HookTimeoutError(MeowFlowError):
    """Raised when a capability hook exceeds its configured timeout in fail-closed mode."""

    def __init__(self, capability_id: str, hook_name: str, timeout_seconds: float) -> None:
        super().__init__(
            f"Capability '{capability_id}' hook '{hook_name}' timed out after {timeout_seconds}s",
            error_class=ErrorClass.FATAL_SECURITY,
            error_code="HOOK_TIMEOUT",
            hint="Inspect hung capability hook or increase hook_timeout_seconds intentionally.",
            retryable=False,
        )


ModelCallNext = Callable[[RunContext[Any], ModelRequest], Awaitable[ModelResponse]]
ToolCallNext = Callable[[RunContext[Any], ToolExecutionRequest], Awaitable[ToolResult]]


class BaseCapability:
    """Base class for all pluggable middle-layer Harness capabilities."""

    capability_id: str = "base"
    runs_before: tuple[str, ...] = ()
    runs_after: tuple[str, ...] = ()
    hook_timeout_seconds: float = 5.0
    on_failure: Literal["block", "warn"] = "block"

    def merge(self, other: BaseCapability) -> BaseCapability:
        """Override to merge duplicate capability_id registrations instead of replacing."""
        return other

    async def on_run_start(
        self,
        ctx: RunContext[Any],
        messages: list[Message],
    ) -> list[Message]:
        del ctx
        return messages

    async def on_input(
        self,
        ctx: RunContext[Any],
        messages: list[Message],
    ) -> list[Message]:
        del ctx
        return messages

    async def on_system_prompt(
        self,
        ctx: RunContext[Any],
        system_prompt: str,
    ) -> str:
        del ctx
        return system_prompt

    async def on_before_model_request(
        self,
        ctx: RunContext[Any],
        request: ModelRequest,
    ) -> ModelRequest:
        del ctx
        return request

    async def wrap_model_call(
        self,
        ctx: RunContext[Any],
        request: ModelRequest,
        call_next: ModelCallNext,
    ) -> ModelResponse:
        return await call_next(ctx, request)

    async def on_after_model_response(
        self,
        ctx: RunContext[Any],
        request: ModelRequest,
        response: ModelResponse,
    ) -> ModelResponse:
        del ctx, request
        return response

    async def on_permission_and_hitl(
        self,
        ctx: RunContext[Any],
        tool_req: ToolExecutionRequest,
    ) -> ToolExecutionRequest:
        del ctx
        return tool_req

    async def wrap_tool_execute(
        self,
        ctx: RunContext[Any],
        tool_req: ToolExecutionRequest,
        call_next: ToolCallNext,
    ) -> ToolResult:
        return await call_next(ctx, tool_req)

    async def on_after_tool_result(
        self,
        ctx: RunContext[Any],
        tool_req: ToolExecutionRequest,
        result: ToolResult,
    ) -> ToolResult:
        del ctx, tool_req
        return result

    async def on_stop_gate(
        self,
        ctx: RunContext[Any],
        messages: list[Message],
        response: ModelResponse,
    ) -> StopGateDecision:
        del ctx, messages, response
        return StopGateDecision(action="allow")


def resolve_capability_order(capabilities: Sequence[BaseCapability]) -> tuple[BaseCapability, ...]:
    """Merge duplicate IDs and topologically sort capabilities by runs_before / runs_after."""
    merged: dict[str, BaseCapability] = {}
    insertion_order: list[str] = []
    for cap in capabilities:
        cid = cap.capability_id
        if cid in merged:
            merged[cid] = merged[cid].merge(cap)
        else:
            merged[cid] = cap
            insertion_order.append(cid)

    indegree: dict[str, int] = {cid: 0 for cid in insertion_order}
    adjacency: dict[str, set[str]] = defaultdict(set)

    for cid, cap in merged.items():
        for target in cap.runs_before:
            if target in merged and target != cid and target not in adjacency[cid]:
                adjacency[cid].add(target)
                indegree[target] += 1
        for dep in cap.runs_after:
            if dep in merged and dep != cid and cid not in adjacency[dep]:
                adjacency[dep].add(cid)
                indegree[cid] += 1

    # Deterministic tie-breaking by original registration order then lexical ID
    rank = {cid: idx for idx, cid in enumerate(insertion_order)}
    ready = sorted((cid for cid, deg in indegree.items() if deg == 0), key=lambda x: (rank[x], x))
    ordered: list[BaseCapability] = []

    while ready:
        current = ready.pop(0)
        ordered.append(merged[current])
        for nxt in sorted(adjacency[current], key=lambda x: (rank[x], x)):
            indegree[nxt] -= 1
            if indegree[nxt] == 0:
                ready.append(nxt)
        ready.sort(key=lambda x: (rank[x], x))

    if len(ordered) != len(merged):
        unresolved = sorted(cid for cid, deg in indegree.items() if deg > 0)
        raise ValueError(f"Cyclic capability ordering detected among: {unresolved}")
    return tuple(ordered)


class CapabilityBus:
    """Single mandatory enforcement spine for LLM requests, tools, PTC, subagents, skills & GUI."""

    def __init__(self, capabilities: Sequence[BaseCapability] = ()) -> None:
        self._capabilities: tuple[BaseCapability, ...] = resolve_capability_order(capabilities)

    @property
    def capabilities(self) -> tuple[BaseCapability, ...]:
        return self._capabilities

    @property
    def capability_ids(self) -> tuple[str, ...]:
        return tuple(c.capability_id for c in self._capabilities)

    def get(self, capability_id: str) -> BaseCapability | None:
        for cap in self._capabilities:
            if cap.capability_id == capability_id:
                return cap
        return None

    async def _run_with_timeout(
        self,
        *,
        cap: BaseCapability,
        hook_name: str,
        coro: Awaitable[Any],
        ctx: RunContext[Any],
        fallback: Any,
    ) -> Any:
        try:
            return await asyncio.wait_for(coro, timeout=cap.hook_timeout_seconds)
        except TimeoutError as exc:
            err = HookTimeoutError(cap.capability_id, hook_name, cap.hook_timeout_seconds)
            ctx.emit_event(
                "hook_timeout",
                {"capability_id": cap.capability_id, "hook": hook_name, "mode": cap.on_failure},
            )
            if cap.on_failure == "block":
                raise err from exc
            return fallback

    async def run_start(self, ctx: RunContext[Any], messages: list[Message]) -> list[Message]:
        cur = list(messages)
        for cap in self._capabilities:
            cur = await self._run_with_timeout(
                cap=cap,
                hook_name="on_run_start",
                coro=cap.on_run_start(ctx, cur),
                ctx=ctx,
                fallback=cur,
            )
        return cur

    async def run_input(self, ctx: RunContext[Any], messages: list[Message]) -> list[Message]:
        cur = list(messages)
        for cap in self._capabilities:
            cur = await self._run_with_timeout(
                cap=cap,
                hook_name="on_input",
                coro=cap.on_input(ctx, cur),
                ctx=ctx,
                fallback=cur,
            )
        return cur

    async def build_system_prompt(self, ctx: RunContext[Any], base_prompt: str) -> str:
        prompt = base_prompt
        for cap in self._capabilities:
            prompt = await self._run_with_timeout(
                cap=cap,
                hook_name="on_system_prompt",
                coro=cap.on_system_prompt(ctx, prompt),
                ctx=ctx,
                fallback=prompt,
            )
        return prompt

    async def execute_model_call(
        self,
        ctx: RunContext[Any],
        request: ModelRequest,
        terminal_call: ModelCallNext,
    ) -> ModelResponse:
        req = request
        for cap in self._capabilities:
            req = await self._run_with_timeout(
                cap=cap,
                hook_name="on_before_model_request",
                coro=cap.on_before_model_request(ctx, req),
                ctx=ctx,
                fallback=req,
            )

        chain: ModelCallNext = terminal_call
        for cap in reversed(self._capabilities):
            prev_chain = chain

            async def _wrapped(
                c: RunContext[Any],
                r: ModelRequest,
                *,
                _cap: BaseCapability = cap,
                _nxt: ModelCallNext = prev_chain,
            ) -> ModelResponse:
                return await _cap.wrap_model_call(c, r, _nxt)

            chain = _wrapped

        response = await chain(ctx, req)

        # Post-response hooks run in reverse onion order
        for cap in reversed(self._capabilities):
            response = await self._run_with_timeout(
                cap=cap,
                hook_name="on_after_model_response",
                coro=cap.on_after_model_response(ctx, req, response),
                ctx=ctx,
                fallback=response,
            )
        return response

    async def execute_tool_call(
        self,
        ctx: RunContext[Any],
        tool_req: ToolExecutionRequest,
        terminal_exec: ToolCallNext,
    ) -> ToolResult:
        """Single mandatory spine: EVERY tool / PTC / subagent / skill / GUI call MUST pass here."""
        # Wave A-05: Strict server-side argument validation BEFORE permission/HITL or execution
        schema = tool_req.spec.input_schema
        enforce_schema = (
            schema
            if (schema.get("properties") or schema.get("required") or "additionalProperties" in schema)
            else None
        )
        val = ToolArgumentValidator.validate(enforce_schema, tool_req.call.arguments)
        if not val.ok:
            return ToolResult(
                call_id=tool_req.call.call_id,
                tool_name=tool_req.call.name,
                envelope=ToolResultEnvelope.failure(
                    error_code=val.error_code or "INVALID_ARGUMENTS",
                    hint=val.hint or "Fix tool arguments to match the declared JSON Schema.",
                ),
                is_error=True,
            )
        req = (
            replace(tool_req, call=tool_req.call.model_copy(update={"arguments": val.arguments}))
            if val.arguments != tool_req.call.arguments
            else tool_req
        )
        for cap in self._capabilities:
            req = await self._run_with_timeout(
                cap=cap,
                hook_name="on_permission_and_hitl",
                coro=cap.on_permission_and_hitl(ctx, req),
                ctx=ctx,
                fallback=req,
            )

        chain: ToolCallNext = terminal_exec
        for cap in reversed(self._capabilities):
            prev_chain = chain

            async def _wrapped(
                c: RunContext[Any],
                r: ToolExecutionRequest,
                *,
                _cap: BaseCapability = cap,
                _nxt: ToolCallNext = prev_chain,
            ) -> ToolResult:
                return await _cap.wrap_tool_execute(c, r, _nxt)

            chain = _wrapped

        try:
            result = await chain(ctx, req)
        except (MeowFlowError, InterruptSignal):
            raise
        except Exception as exc:  # noqa: BLE001
            result = ToolResult(
                call_id=req.call.call_id,
                tool_name=req.call.name,
                envelope=ToolResultEnvelope.failure(
                    error_code="TOOL_EXECUTION_ERROR",
                    hint=f"Tool '{req.call.name}' raised {type(exc).__name__}: adjust arguments or try another tool.",
                ),
                is_error=True,
            )

        for cap in reversed(self._capabilities):
            result = await self._run_with_timeout(
                cap=cap,
                hook_name="on_after_tool_result",
                coro=cap.on_after_tool_result(ctx, req, result),
                ctx=ctx,
                fallback=result,
            )
        return result

    async def evaluate_stop_gates(
        self,
        ctx: RunContext[Any],
        messages: list[Message],
        response: ModelResponse,
    ) -> StopGateDecision:
        for cap in self._capabilities:
            decision: StopGateDecision = await self._run_with_timeout(
                cap=cap,
                hook_name="on_stop_gate",
                coro=cap.on_stop_gate(ctx, messages, response),
                ctx=ctx,
                fallback=StopGateDecision(action="allow"),
            )
            if decision.action != "allow":
                return decision
        return StopGateDecision(action="allow")
