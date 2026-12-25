"""Unified tool governance dispatch spine (Hooks, Schema Validation, FIDES, Policy, Receipts, OTel, DoomLoop)."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any

from meowcore.tool_validation import ToolArgumentValidator

from meowharness.domain.errors import (
    ApprovalRequiredError,
    BudgetExceededError,
    HookBlockedError,
    LoopDetectedError,
    MeowHarnessError,
    PolicyDeniedError,
    ToolResultEnvelope,
)
from meowharness.domain.models import (
    PermissionTier,
    Principal,
    ToolCall,
    ToolResult,
)
from meowharness.domain.protocols import ExecutionSurface, ToolProtocol
from meowharness.vehicles.context.compaction import ContextCompactionEngine
from meowharness.vehicles.governance.fides_and_pii import FidesGuard
from meowharness.vehicles.governance.hooks_and_plan import (
    HookEngine,
    HookEvent,
    PlanModeController,
    escape_hook_context,
)
from meowharness.vehicles.governance.policy_and_receipts import (
    GovernancePolicyEngine,
    SignedReceipt,
)
from meowharness.vehicles.observability.otel import (
    GenAISpan,
    OTelGenAIRecorder,
    parse_or_mint_traceparent,
    sanitize_metric_label,
)
from meowharness.vehicles.resilience.budget_and_gateway import (
    DoomLoopDetector,
    ToolCircuitBreaker,
)


@dataclass(slots=True)
class ToolDispatchOutcome:
    result: ToolResult
    hook_contexts: tuple[str, ...] = ()
    soft_loop_warning: str | None = None


async def dispatch_governed_tool(
    *,
    call: ToolCall,
    tool: ToolProtocol,
    principal: Principal,
    surface: ExecutionSurface,
    idempotency_key: str | None,
    hooks: HookEngine,
    plan_mode: PlanModeController,
    policy: GovernancePolicyEngine,
    fides_guard: FidesGuard,
    compaction: ContextCompactionEngine,
    circuit_breaker: ToolCircuitBreaker,
    doom_guard: DoomLoopDetector,
    otel: OTelGenAIRecorder,
    receipts: tuple[SignedReceipt, SignedReceipt] | None = None,
    human_response_override: str | None = None,
    trace_seed: str = "tool",
) -> ToolDispatchOutcome:
    """SINGLE MANDATORY SPINE: Tool, PTC, Subagent, Skill & Browser ALL pass through here."""
    circuit_breaker.assert_closed(tool.spec.name)
    hook_contexts: list[str] = []

    if human_response_override is not None:
        cleaned_reply = human_response_override.strip()
        if not cleaned_reply:
            raise PolicyDeniedError(
                "Decision 'respond' requires non-empty human_response_override.",
                rule_id="HUMAN_RESPONSE_REQUIRED",
            )
        return ToolDispatchOutcome(
            result=ToolResult(
                call_id=call.call_id,
                tool_name=tool.spec.name,
                envelope=ToolResultEnvelope.success(
                    {
                        "responded_by_human": True,
                        "tool_executed": False,
                        "response_text": cleaned_reply,
                    },
                    idempotency_key=idempotency_key,
                ),
                is_error=False,
            )
        )

    schema = tool.spec.input_schema
    enforce_schema = schema if schema else None
    val = ToolArgumentValidator.validate(enforce_schema, call.arguments)
    if not val.ok:
        invalid_tr = ToolResult(
            call_id=call.call_id,
            tool_name=tool.spec.name,
            envelope=ToolResultEnvelope.failure(
                error_code=val.error_code or "INVALID_ARGUMENTS",
                hint=val.hint or "Fix tool arguments to match the tool JSON Schema.",
            ),
            is_error=True,
        )
        soft_warn = doom_guard.observe_tool(
            tool_name=tool.spec.name, arguments=call.arguments, is_error=True
        )
        await hooks.dispatch(
            HookEvent.POST_TOOL_USE_FAILURE,
            {"tool_name": tool.spec.name, "error_code": invalid_tr.envelope.error_code, "surface": surface},
        )
        return ToolDispatchOutcome(result=invalid_tr, soft_loop_warning=soft_warn)

    validated_args = dict(val.arguments)
    pre_outcomes = await hooks.dispatch(
        HookEvent.PRE_TOOL_USE,
        {"tool_name": tool.spec.name, "arguments": validated_args, "surface": surface},
    )
    for oc in pre_outcomes:
        if oc.additional_context:
            hook_contexts.append(f"<hook_context>{escape_hook_context(oc.additional_context)}</hook_context>")
        if oc.updated_input is not None:
            reval = ToolArgumentValidator.validate(enforce_schema, oc.updated_input)
            if not reval.ok:
                raise PolicyDeniedError(
                    reval.hint or "Hook updated_input violated tool schema.",
                    rule_id="HOOK_UPDATED_INPUT_INVALID",
                )
            validated_args = dict(reval.arguments)
        if oc.defer:
            await hooks.dispatch(
                HookEvent.PERMISSION_REQUEST,
                {"tool_name": tool.spec.name, "arguments": validated_args, "reason": "hook_defer"},
            )
            raise ApprovalRequiredError(
                f"Tool '{tool.spec.name}' deferred for human approval by PRE_TOOL_USE hook.",
                ticket_id=f"defer_{call.call_id}",
                action_digest=f"{tool.spec.name}:{call.call_id}",
            )

    fides_guard.assert_tool_safe(tool_name=tool.spec.name, arguments=validated_args)
    try:
        await policy.authorize_tool(
            spec=tool.spec,
            arguments=validated_args,
            principal=principal,
            mode=plan_mode.mode,
            receipts=receipts,
        )
    except ApprovalRequiredError:
        await hooks.dispatch(
            HookEvent.PERMISSION_REQUEST,
            {"tool_name": tool.spec.name, "arguments": validated_args, "tier": tool.spec.permission_tier.value},
        )
        raise

    tid, sid, _ = parse_or_mint_traceparent(None, seed_key=f"{trace_seed}:{call.call_id}")
    try:
        env = await asyncio.wait_for(
            tool.execute(
                arguments=validated_args,
                principal=principal,
                idempotency_key=idempotency_key,
            ),
            timeout=tool.spec.timeout_seconds,
        )
        tr = ToolResult(call_id=call.call_id, tool_name=tool.spec.name, envelope=env, is_error=not env.ok)
    except TimeoutError:
        tr = ToolResult(
            call_id=call.call_id,
            tool_name=tool.spec.name,
            envelope=ToolResultEnvelope.failure(
                error_code="TOOL_TIMEOUT",
                hint=f"Tool '{tool.spec.name}' timed out after {tool.spec.timeout_seconds}s.",
            ),
            is_error=True,
        )
    except Exception as exc:  # noqa: BLE001
        tr = ToolResult(
            call_id=call.call_id,
            tool_name=tool.spec.name,
            envelope=ToolResultEnvelope.failure(
                error_code="TOOL_RUNTIME_ERROR",
                hint=f"{type(exc).__name__}: {exc}",
            ),
            is_error=True,
        )

    circuit_breaker.record(tool.spec.name, failed=tr.is_error)
    tr = fides_guard.sanitize_tool_result(tr)
    tr = compaction.spill_tool_result_if_oversized(tr)
    soft_warn = doom_guard.observe_tool(
        tool_name=tool.spec.name, arguments=call.arguments, is_error=tr.is_error
    )

    otel.record(
        GenAISpan(
            trace_id=tid,
            span_id=sid,
            operation_name="execute_tool",
            status="ERROR" if tr.is_error else "OK",
            attributes={
                "gen_ai.tool.name": sanitize_metric_label(
                    tool.spec.name, allowlist=otel.allowed_tools | {tool.spec.name}
                ),
                "surface": surface,
                "ok": tr.envelope.ok,
            },
        )
    )
    if tr.is_error:
        fail_ocs = await hooks.dispatch(
            HookEvent.POST_TOOL_USE_FAILURE,
            {"tool_name": tool.spec.name, "error_code": tr.envelope.error_code, "surface": surface},
        )
        for oc in fail_ocs:
            if oc.additional_context:
                hook_contexts.append(f"<hook_context>{escape_hook_context(oc.additional_context)}</hook_context>")
    post_ocs = await hooks.dispatch(
        HookEvent.POST_TOOL_USE,
        {"tool_name": tool.spec.name, "ok": tr.envelope.ok, "surface": surface},
        dedup_call_id=call.call_id,
    )
    for oc in post_ocs:
        if oc.additional_context:
            hook_contexts.append(f"<hook_context>{escape_hook_context(oc.additional_context)}</hook_context>")

    return ToolDispatchOutcome(
        result=tr,
        hook_contexts=tuple(hook_contexts),
        soft_loop_warning=soft_warn,
    )


async def execute_tool_batch_with_barrier(
    *,
    tool_calls: tuple[ToolCall, ...],
    tool_map: dict[str, ToolProtocol],
    principal: Principal,
    parallel_reads: bool,
    receipts_by_tool: dict[str, tuple[SignedReceipt, SignedReceipt]] | None,
    dispatch_one: Any,
) -> tuple[list[ToolResult], bool, list[str]]:
    """Run L0 read-only tools concurrently while inserting a strict serial barrier before write tools."""
    results: list[ToolResult] = []
    injected_notes: list[str] = []
    workspace_mutated = False
    read_batch: list[tuple[ToolCall, ToolProtocol]] = []

    async def _paired(tc: ToolCall, t_obj: ToolProtocol) -> ToolDispatchOutcome:
        try:
            pair = receipts_by_tool.get(tc.name) if receipts_by_tool else None
            out: ToolDispatchOutcome = await dispatch_one(
                tc, t_obj, principal, tc.arguments.get("idempotency_key"), pair
            )
            return out
        except (ApprovalRequiredError, LoopDetectedError, BudgetExceededError):
            raise
        except (PolicyDeniedError, HookBlockedError, MeowHarnessError) as exc:
            err_code = getattr(exc, "error_code", type(exc).__name__.upper())
            return ToolDispatchOutcome(
                result=ToolResult(
                    call_id=tc.call_id,
                    tool_name=t_obj.spec.name,
                    envelope=ToolResultEnvelope.failure(error_code=str(err_code), hint=str(exc)),
                    is_error=True,
                )
            )

    async def _flush_reads() -> None:
        nonlocal workspace_mutated
        if not read_batch:
            return
        snap = list(read_batch)
        read_batch.clear()
        outs = await asyncio.gather(*[_paired(tc, t_obj) for tc, t_obj in snap])
        for (_, t_obj), out in zip(snap, outs, strict=True):
            if t_obj.spec.mutates_workspace and out.result.envelope.ok:
                workspace_mutated = True
            results.append(out.result)
            injected_notes.extend(out.hook_contexts)
            if out.soft_loop_warning:
                injected_notes.append(out.soft_loop_warning)

    for tc in tool_calls:
        t_obj = tool_map.get(tc.name)
        if t_obj is None:
            await _flush_reads()
            results.append(
                ToolResult(
                    call_id=tc.call_id,
                    tool_name=tc.name,
                    envelope=ToolResultEnvelope.failure(
                        error_code="UNKNOWN_TOOL",
                        hint=f"Tool '{tc.name}' not found. Available: {sorted(tool_map.keys())}",
                    ),
                    is_error=True,
                )
            )
            continue
        if parallel_reads and t_obj.spec.permission_tier == PermissionTier.L0_READ:
            read_batch.append((tc, t_obj))
        else:
            await _flush_reads()
            out = await _paired(tc, t_obj)
            if t_obj.spec.mutates_workspace and out.result.envelope.ok:
                workspace_mutated = True
            results.append(out.result)
            injected_notes.extend(out.hook_contexts)
            if out.soft_loop_warning:
                injected_notes.append(out.soft_loop_warning)
    await _flush_reads()
    return results, workspace_mutated, injected_notes
