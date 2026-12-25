"""Pure Harness Minimal Native `while` Main Loop (Zero Graph Frameworks, ~150-LOC loop spine)."""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from meowharness.core.dispatch import (
    ToolDispatchOutcome,
    dispatch_governed_tool,
    execute_tool_batch_with_barrier,
)
from meowharness.core.recovery import RecoveryState, add_usage, reactive_emergency_compact
from meowharness.core.session import LiveTurnControl
from meowharness.core.transcript import EventSourcedTranscriptStore
from meowharness.domain.errors import (
    ApprovalRequiredError,
    BudgetExceededError,
    HookBlockedError,
    LoopDetectedError,
    ToolResultEnvelope,
)
from meowharness.domain.models import (
    Message,
    ModelResponse,
    Principal,
    RunEvent,
    StopReason,
    ToolCall,
    ToolResult,
    UsageMetrics,
    VerifierStatus,
    has_tool_use,
)
from meowharness.domain.ports import DeterministicEnv
from meowharness.domain.protocols import (
    ExecutionSurface,
    LLMProviderProtocol,
    ToolProtocol,
    ToolSpec,
    VerifierProtocol,
)
from meowharness.vehicles.context.compaction import (
    ContextCompactionEngine,
    SystemPromptPreset,
    build_provider_cache_hints,
)
from meowharness.vehicles.extensibility.skills_mcp_rag import ModelContextHandleRegistry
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
    per_anext_span,
    sanitize_metric_label,
)
from meowharness.vehicles.resilience.budget_and_gateway import (
    DoomLoopDetector,
    GatewayResilienceEngine,
    PerRunBudgetController,
    ToolCircuitBreaker,
)

__all__ = ["HarnessRunResult", "LiveTurnControl", "PureHarnessLoop"]


class HarnessRunResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    session_id: str
    stop_reason: StopReason
    steps_used: int
    workspace_mutated: bool
    verifier_status: VerifierStatus | None = None
    final_answer: str = ""
    messages: list[Message] = Field(default_factory=list)
    total_usage: UsageMetrics = Field(default_factory=UsageMetrics)
    exact_usd_spent: str = "0"
    events: list[RunEvent] = Field(default_factory=list)


class PureHarnessLoop:
    """Zero-graph-framework minimal async `while` loop surrounded by 8 Heavy Outer Vehicles."""

    def __init__(
        self,
        *,
        llm: LLMProviderProtocol,
        tools: Sequence[ToolProtocol] = (),
        system_preset: SystemPromptPreset | None = None,
        compaction: ContextCompactionEngine | None = None,
        budget: PerRunBudgetController | None = None,
        resilience: GatewayResilienceEngine | None = None,
        doom_loop: DoomLoopDetector | None = None,
        circuit_breaker: ToolCircuitBreaker | None = None,
        hooks: HookEngine | None = None,
        plan_mode: PlanModeController | None = None,
        policy: GovernancePolicyEngine | None = None,
        fides: FidesGuard | None = None,
        verifier: VerifierProtocol | None = None,
        otel: OTelGenAIRecorder | None = None,
        evidence_registry: ModelContextHandleRegistry | None = None,
        transcript: EventSourcedTranscriptStore | None = None,
        env: DeterministicEnv | None = None,
    ) -> None:
        self.llm = llm
        self.tool_map: dict[str, ToolProtocol] = {t.spec.name: t for t in tools}
        self.system_preset = system_preset or SystemPromptPreset.freeze(
            "You are MeowHarness, a disciplined pure-harness engineering agent."
        )
        self.compaction = compaction or ContextCompactionEngine()
        self.budget = budget or PerRunBudgetController()
        self.resilience = resilience or GatewayResilienceEngine()
        self.doom_loop = doom_loop or DoomLoopDetector()
        self.circuit_breaker = circuit_breaker or ToolCircuitBreaker()
        self.hooks = hooks or HookEngine()
        self.plan_mode = plan_mode or PlanModeController()
        self.policy = policy or GovernancePolicyEngine()
        self.fides = fides or FidesGuard()
        self.verifier = verifier
        self.otel = otel or OTelGenAIRecorder(allowed_tools=frozenset(self.tool_map.keys()))
        self.evidence_registry = evidence_registry
        self.transcript = transcript
        self.env = env or DeterministicEnv.deterministic(namespace="loop")

    async def execute_governed_tool(
        self,
        call: ToolCall,
        tool: ToolProtocol,
        principal: Principal,
        surface: ExecutionSurface = "tool",
        idempotency_key: str | None = None,
        *,
        receipts: tuple[SignedReceipt, SignedReceipt] | None = None,
        human_response_override: str | None = None,
        run_fides: FidesGuard | None = None,
        run_doom_loop: DoomLoopDetector | None = None,
    ) -> ToolResult:
        """SINGLE MANDATORY SPINE: Tool, PTC, Subagent, Skill & Browser ALL pass through here."""
        outcome = await dispatch_governed_tool(
            call=call,
            tool=tool,
            principal=principal,
            surface=surface,
            idempotency_key=idempotency_key,
            hooks=self.hooks,
            plan_mode=self.plan_mode,
            policy=self.policy,
            fides_guard=run_fides or self.fides,
            compaction=self.compaction,
            circuit_breaker=self.circuit_breaker,
            doom_guard=run_doom_loop or self.doom_loop,
            otel=self.otel,
            receipts=receipts,
            human_response_override=human_response_override,
        )
        return outcome.result

    async def _log_msg(self, session_id: str, tenant_id: str, msg: Message) -> None:
        if self.transcript is not None:
            await asyncio.to_thread(
                self.transcript.append, session_id=session_id, tenant_id=tenant_id, message=msg
            )

    async def _append_orphan_results(
        self,
        *,
        messages: list[Message],
        response: ModelResponse,
        done_ids: set[str],
        reason_code: str,
        reason_hint: str,
        session_id: str,
        tenant_id: str,
    ) -> None:
        for tc in response.message.tool_calls:
            if tc.call_id in done_ids:
                continue
            tr = ToolResult(
                call_id=tc.call_id,
                tool_name=tc.name,
                envelope=ToolResultEnvelope.failure(error_code=reason_code, hint=reason_hint),
                is_error=True,
            )
            t_m = Message(
                message_id=self.env.id_gen.next_id("tr"),
                role="tool",
                content=tr.envelope.model_dump_json(),
                tool_result=tr,
                taint=tr.taint,
            )
            messages.append(t_m)
            await self._log_msg(session_id, tenant_id, t_m)

    async def arun(
        self,
        *,
        user_input: str,
        principal: Principal,
        session_id: str = "sess_default",
        max_steps: int = 10,
        max_tokens: int = 1024,
        parallel_reads: bool = True,
        control: LiveTurnControl | None = None,
        verifier_context: dict[str, Any] | None = None,
        receipts_by_tool: dict[str, tuple[SignedReceipt, SignedReceipt]] | None = None,
        prior_messages: Sequence[Message] | None = None,
    ) -> HarnessRunResult:
        ctrl = control or LiveTurnControl()
        run_id = self.env.id_gen.next_id("run")
        run_budget = self.budget.spawn_run_controller()
        # Sync max_steps with PerRunBudgetController so 90% wrap-up fires BEFORE loop exhaustion!
        run_budget.max_steps = min(run_budget.max_steps, max_steps)
        run_doom = DoomLoopDetector(
            soft_repeat=self.doom_loop.soft_repeat,
            hard_repeat=self.doom_loop.hard_repeat,
            mistake_hitl=self.doom_loop.mistake_hitl,
        )
        run_fides = FidesGuard(
            pii=self.fides.pii,
            scrubber=self.fides.scrubber,
            canary=self.fides.canary,
            egress_tools=self.fides.egress_tools,
        )
        recovery = RecoveryState()
        self.hooks.reset_for_run()
        self.compaction.reset_run_state()
        if callable(getattr(self.verifier, "reset_for_run", None)):
            self.verifier.reset_for_run()  # type: ignore[union-attr]

        events: list[RunEvent] = []
        workspace_mutated = False
        total_usage = UsageMetrics(iterations=0)
        last_verifier_status: VerifierStatus | None = None
        root_tid, root_sid, _ = parse_or_mint_traceparent(None, seed_key=f"agent:{run_id}")

        def _emit(kind: str, payload: dict[str, Any]) -> None:
            events.append(
                RunEvent(
                    seq=len(events) + 1,
                    run_id=run_id,
                    event_type=kind,
                    timestamp_utc=self.env.clock.now_utc(),
                    payload=payload,
                )
            )

        def _finish(stop_reason: StopReason, *, v_status: VerifierStatus | None = None) -> HarnessRunResult:
            self.otel.record(
                GenAISpan(
                    trace_id=root_tid,
                    span_id=root_sid,
                    operation_name="invoke_agent",
                    status="OK" if stop_reason == StopReason.COMPLETED else "ERROR",
                    attributes={"session_id": session_id, "stop_reason": stop_reason.value, "steps": steps_used},
                )
            )
            return HarnessRunResult(
                run_id=run_id,
                session_id=session_id,
                stop_reason=stop_reason,
                steps_used=steps_used,
                workspace_mutated=workspace_mutated,
                verifier_status=v_status if v_status is not None else last_verifier_status,
                final_answer=final_answer,
                messages=messages,
                total_usage=total_usage,
                exact_usd_spent=str(run_budget.settled_usd),
                events=events,
            )

        start_ocs = await self.hooks.dispatch(HookEvent.SESSION_START, {"session_id": session_id, "run_id": run_id})
        safe_user = run_fides.inspect_user_input(user_input)
        prompt_ocs = await self.hooks.dispatch(HookEvent.USER_PROMPT_SUBMIT, {"text": safe_user})

        messages: list[Message] = [
            Message(
                message_id=self.env.id_gen.next_id("sys"),
                role="system",
                content=self.system_preset.static_instructions,
                pinned=True,
            ),
        ]
        for pm in prior_messages or ():
            if pm.role != "system":
                messages.append(pm.model_copy(deep=True))
        hook_additions = [
            f"<hook_context>{escape_hook_context(oc.additional_context)}</hook_context>"
            for oc in (*start_ocs, *prompt_ocs)
            if oc.additional_context
        ]
        user_body = "\n".join([safe_user, *hook_additions]) if hook_additions else safe_user
        messages.append(Message(message_id=self.env.id_gen.next_id("usr"), role="user", content=user_body))
        for m in messages:
            await self._log_msg(session_id, principal.tenant_id, m)

        steps_used = 0
        pause_turns = 0
        final_answer = ""

        try:
            # === TRANSPARENT NATIVE `while` MAIN LOOP ===
            while steps_used < max_steps:
                if ctrl.abort_event.is_set():
                    return _finish(StopReason.ABORTED)

                for steer_msg in ctrl.drain_steers():
                    messages.append(
                        Message(
                            message_id=self.env.id_gen.next_id("steer"),
                            role="user",
                            content=f"<steer>{run_fides.inspect_user_input(steer_msg)}</steer>",
                        )
                    )
                    _emit("steer_injected", {"text": steer_msg})

                self.policy.control_plane.assert_model_allowed()
                all_specs = tuple(self.tool_map[k].spec for k in sorted(self.tool_map.keys()))
                active_specs: tuple[ToolSpec, ...] = self.plan_mode.filter_tools_for_mode(all_specs)
                active_model = self.plan_mode.active_model()

                if self.compaction.will_compact(messages):
                    await self.hooks.dispatch(HookEvent.PRE_COMPACT, {"message_count": len(messages), "step": steps_used})
                prepared = self.compaction.prepare_messages(
                    messages=messages,
                    step=steps_used,
                    sorted_tool_names=tuple(t.name for t in active_specs),
                    summary_id=f"{run_id}_{steps_used}",
                )
                est_in = self.compaction.estimate_tokens(prepared)
                tool_choice = "none" if run_budget.is_in_wrap_up_window() else "auto"
                cache_hints = build_provider_cache_hints(
                    provider=self.llm.provider_name,
                    messages=prepared,
                    prompt_cache_key=f"{principal.tenant_id}:{session_id}",
                )
                win_keys = {
                    "run": f"run:{run_id}",
                    "session": f"session:{session_id}",
                    "day": f"day:{principal.tenant_id}:{self.env.clock.now_utc().strftime('%Y-%m-%d')}",
                    "month": f"month:{principal.tenant_id}:{self.env.clock.now_utc().strftime('%Y-%m')}",
                    "total": f"total:{principal.tenant_id}",
                }
                res = await run_budget.reserve(
                    reservation_id=self.env.id_gen.next_id("res"),
                    model=active_model,
                    estimated_input_tokens=est_in,
                    max_output_tokens=max_tokens,
                    window_keys=win_keys,
                )
                trace_id, span_id, _ = parse_or_mint_traceparent(None, seed_key=f"{run_id}:{steps_used}")
                extra_reservations: list[Any] = []

                async def _raw_call(
                    m_name: str,
                    m_msgs: list[Message],
                    m_opts: dict[str, Any],
                    m_max: int,
                    *,
                    _specs: tuple[ToolSpec, ...] = active_specs,
                    _tc: str = tool_choice,
                ) -> ModelResponse:
                    return await self.llm.generate(
                        model=m_name, messages=m_msgs, tools=_specs, tool_choice=_tc,
                        max_tokens=m_max, metadata={"provider_options": m_opts},
                    )

                async def _on_retry_reserve(
                    r_model: str,
                    r_max: int,
                    *,
                    _est: int = est_in,
                    _wk: dict[str, str] = win_keys,
                    _extra: list[Any] = extra_reservations,
                ) -> None:
                    _extra.append(
                        await run_budget.reserve(
                            reservation_id=self.env.id_gen.next_id("res"),
                            model=r_model, estimated_input_tokens=_est, max_output_tokens=r_max, window_keys=_wk,
                        )
                    )

                def _on_prompt_too_long(cur_msgs: list[Message], *, _step: int = steps_used) -> list[Message]:
                    recovery.reactive_compactions += 1
                    _emit("reactive_compact_triggered", {"step": _step})
                    return reactive_emergency_compact(self.compaction, cur_msgs, summary_id=f"{run_id}_{_step}")

                try:
                    async with per_anext_span(span_id):
                        response = await self.resilience.execute_with_recovery(
                            model=active_model,
                            messages=prepared,
                            provider_options=cache_hints,
                            max_tokens=max_tokens,
                            call_fn=_raw_call,
                            on_retry_reserve=_on_retry_reserve,
                            on_prompt_too_long=_on_prompt_too_long,
                        )
                except Exception as exc:
                    await run_budget.block_fail_closed(res, f"Model call failed: {exc}")
                    for ex_r in extra_reservations:
                        await run_budget.block_fail_closed(ex_r, f"Retry model call failed: {exc}")
                    self.otel.record(
                        GenAISpan(
                            trace_id=trace_id, span_id=span_id, operation_name="chat", status="ERROR",
                            attributes={"gen_ai.request.model": sanitize_metric_label(active_model, allowlist=self.otel.allowed_models)},
                        )
                    )
                    raise

                actual_usd = await run_budget.settle(res, response.usage, actual_model=response.model)
                for ex_r in extra_reservations:
                    await run_budget.settle(ex_r, UsageMetrics(iterations=0))
                self.compaction.calibrate_after_response(est_in, response.usage)
                response = run_fides.guard_model_output(response)
                if self.evidence_registry is not None and response.message.content:
                    cleaned_txt, viols = self.evidence_registry.verify_citations(response.message.content)
                    if viols:
                        _emit("citation_violations", {"violations": viols})
                        response = response.model_copy(
                            update={"message": response.message.model_copy(update={"content": cleaned_txt})}
                        )
                self.otel.record(
                    GenAISpan(
                        trace_id=trace_id, span_id=span_id, operation_name="chat", status="OK",
                        cost_usd=str(actual_usd),
                        attributes={
                            "gen_ai.request.model": sanitize_metric_label(response.model, allowlist=self.otel.allowed_models),
                            "gen_ai.response.finish_reason": response.stop_reason.value,
                        },
                    )
                )
                steps_used += 1
                total_usage = add_usage(total_usage, response.usage)
                messages.append(response.message)
                final_answer = response.message.content
                await self._log_msg(session_id, principal.tenant_id, response.message)

                if response.stop_reason == StopReason.REFUSAL:
                    return _finish(StopReason.REFUSAL)
                if response.stop_reason == StopReason.PAUSE_TURN and not has_tool_use(response):
                    pause_turns += 1
                    if pause_turns <= 5:
                        continue
                    break

                # SOLE continuation truth: has_tool_use(response)
                if has_tool_use(response):
                    async def _dispatch_one(
                        tc: ToolCall,
                        t_obj: ToolProtocol,
                        p: Principal,
                        idem: str | None,
                        pair: tuple[SignedReceipt, SignedReceipt] | None,
                        *,
                        _step: int = steps_used,
                    ) -> ToolDispatchOutcome:
                        return await dispatch_governed_tool(
                            call=tc, tool=t_obj, principal=p, surface="tool", idempotency_key=idem,
                            hooks=self.hooks, plan_mode=self.plan_mode, policy=self.policy,
                            fides_guard=run_fides, compaction=self.compaction,
                            circuit_breaker=self.circuit_breaker, doom_guard=run_doom, otel=self.otel,
                            receipts=pair, trace_seed=f"{run_id}:{_step}",
                        )

                    try:
                        tool_results, batch_mutated, injected_notes = await execute_tool_batch_with_barrier(
                            tool_calls=response.message.tool_calls,
                            tool_map=self.tool_map,
                            principal=principal,
                            parallel_reads=parallel_reads,
                            receipts_by_tool=receipts_by_tool,
                            dispatch_one=_dispatch_one,
                        )
                        workspace_mutated = workspace_mutated or batch_mutated
                    except (ApprovalRequiredError, LoopDetectedError, BudgetExceededError) as exc:
                        ev_map = {
                            ApprovalRequiredError: ("approval_required", StopReason.REQUIRES_ACTION, "APPROVAL_REQUIRED"),
                            LoopDetectedError: ("loop_detected", StopReason.LOOP_DETECTED, "LOOP_DETECTED"),
                            BudgetExceededError: ("budget_exceeded", StopReason.BUDGET_EXCEEDED, "BUDGET_EXCEEDED"),
                        }
                        ev_name, sr, err_code = ev_map[type(exc)]
                        payload_d: dict[str, Any] = {"reason": str(exc)}
                        if isinstance(exc, ApprovalRequiredError):
                            payload_d.update({"ticket_id": exc.ticket_id, "action_digest": exc.action_digest})
                        _emit(ev_name, payload_d)
                        await self._append_orphan_results(
                            messages=messages, response=response, done_ids=set(),
                            reason_code=err_code, reason_hint=str(exc),
                            session_id=session_id, tenant_id=principal.tenant_id,
                        )
                        final_answer = str(exc)
                        return _finish(sr)
                    except BaseException:
                        await self._append_orphan_results(
                            messages=messages, response=response, done_ids=set(),
                            reason_code="TURN_INTERRUPTED", reason_hint="Tool execution interrupted.",
                            session_id=session_id, tenant_id=principal.tenant_id,
                        )
                        raise

                    for tr in tool_results:
                        _emit("tool_executed", {"tool": tr.tool_name, "ok": tr.envelope.ok, "call_id": tr.call_id})
                        t_msg = Message(
                            message_id=self.env.id_gen.next_id("tr"),
                            role="tool",
                            content=tr.envelope.model_dump_json(),
                            tool_result=tr,
                            taint=tr.taint,
                        )
                        messages.append(t_msg)
                        await self._log_msg(session_id, principal.tenant_id, t_msg)
                    for note in injected_notes:
                        n_msg = Message(message_id=self.env.id_gen.next_id("note"), role="user", content=note)
                        messages.append(n_msg)
                    continue

                # No tool calls -> Mandatory Stop Hook + External Ground-Truth Verifier Gate!
                try:
                    stop_ocs = await self.hooks.dispatch(HookEvent.STOP, {"workspace_mutated": workspace_mutated})
                    for oc in stop_ocs:
                        if oc.additional_context:
                            messages.append(
                                Message(
                                    message_id=self.env.id_gen.next_id("hk"),
                                    role="user",
                                    content=f"<hook_context>{escape_hook_context(oc.additional_context)}</hook_context>",
                                )
                            )
                except HookBlockedError as exc:
                    if self.hooks.stop_blocks_count > self.hooks.stop_hook_block_cap:
                        return _finish(StopReason.VERIFIER_LIMIT, v_status=VerifierStatus.LIMIT)
                    messages.append(Message(message_id=self.env.id_gen.next_id("hk"), role="user", content=exc.stderr_feedback))
                    continue

                if self.verifier is not None:
                    v_res = await self.verifier.verify(
                        workspace_mutated=workspace_mutated,
                        messages=messages,
                        context=dict(verifier_context or {}),
                    )
                    last_verifier_status = v_res.status
                    _emit("verifier_checked", {"status": v_res.status.value, "passed": v_res.passed, "summary": v_res.summary})
                    if not v_res.passed:
                        if v_res.status in (VerifierStatus.LIMIT, VerifierStatus.FAILED, VerifierStatus.ERROR):
                            return _finish(StopReason.VERIFIER_LIMIT, v_status=v_res.status)
                        messages.append(
                            Message(
                                message_id=self.env.id_gen.next_id("ver"),
                                role="user",
                                content=v_res.feedback_prompt or f"Verification failed: {v_res.summary}",
                            )
                        )
                        continue

                self.otel.completed_tasks += 1
                return _finish(StopReason.COMPLETED, v_status=last_verifier_status or VerifierStatus.ALLOW)

            return _finish(StopReason.BUDGET_EXCEEDED)
        finally:
            await self.hooks.dispatch(HookEvent.SESSION_END, {"session_id": session_id, "run_id": run_id, "steps": steps_used})
            self.otel.force_flush()
