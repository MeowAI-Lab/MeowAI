"""Pure Harness Minimal Native `while` Main Loop (~200 LOC, Zero Graph Frameworks)."""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from meowcore.tool_validation import ToolArgumentValidator
from pydantic import BaseModel, ConfigDict, Field

from meowharness.core.transcript import EventSourcedTranscriptStore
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
    Message,
    ModelResponse,
    PermissionTier,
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
from meowharness.vehicles.governance.hooks_and_plan import HookEngine, HookEvent, PlanModeController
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


@dataclass(slots=True)
class LiveTurnControl:
    """Dual-track interruption: Hard abort() vs Mid-Reasoning interactive steer()."""

    abort_event: asyncio.Event = field(default_factory=asyncio.Event)
    steer_queue: asyncio.Queue[str] = field(default_factory=asyncio.Queue)

    def abort(self) -> None:
        self.abort_event.set()

    def steer(self, instruction: str) -> None:
        self.steer_queue.put_nowait(instruction)

    def drain_steers(self) -> list[str]:
        out: list[str] = []
        while not self.steer_queue.empty():
            out.append(self.steer_queue.get_nowait())
        return out


def _add_usage(a: UsageMetrics, b: UsageMetrics) -> UsageMetrics:
    return UsageMetrics(
        input_tokens=a.input_tokens + b.input_tokens,
        output_tokens=a.output_tokens + b.output_tokens,
        reasoning_tokens=a.reasoning_tokens + b.reasoning_tokens,
        cache_read_tokens=a.cache_read_tokens + b.cache_read_tokens,
        cache_write_tokens=a.cache_write_tokens + b.cache_write_tokens,
        iterations=a.iterations + b.iterations,
    )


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

    def _new_run_budget(self) -> PerRunBudgetController:
        """Create a per-run budget controller isolating per-run counters while sharing session/day/month/total spend."""
        return self.budget.spawn_run_controller()

    def _new_run_doom_loop(self) -> DoomLoopDetector:
        """Create an isolated per-run doom-loop detector."""
        return DoomLoopDetector(
            soft_repeat=self.doom_loop.soft_repeat,
            hard_repeat=self.doom_loop.hard_repeat,
            mistake_hitl=self.doom_loop.mistake_hitl,
        )

    def _new_run_fides(self) -> FidesGuard:
        """Create an isolated per-run Fides information-flow taint guard (zero cross-tenant taint leakage)."""
        return FidesGuard(
            pii=self.fides.pii,
            scrubber=self.fides.scrubber,
            canary=self.fides.canary,
            egress_tools=self.fides.egress_tools,
        )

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
        fides_guard = run_fides or self.fides
        doom_guard = run_doom_loop or self.doom_loop
        self.circuit_breaker.assert_closed(tool.spec.name)

        # Wave C-06: 4th HITL decision `respond` — human directly answers and SKIPS risky tool execution!
        if human_response_override is not None:
            cleaned_reply = human_response_override.strip()
            if not cleaned_reply:
                raise PolicyDeniedError(
                    "Decision 'respond' requires non-empty human_response_override.",
                    rule_id="HUMAN_RESPONSE_REQUIRED",
                )
            return ToolResult(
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

        # Wave A-05: Strict server-side JSON Schema argument validation BEFORE authz or execution
        # NEVER skip validation when `properties` is empty (`additionalProperties: False` must hold!).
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
            doom_guard.observe_tool(
                tool_name=tool.spec.name, arguments=call.arguments, is_error=True
            )
            return invalid_tr

        validated_args = dict(val.arguments)
        # Run PRE_TOOL_USE hooks BEFORE policy receipt consumption so blocked hooks never burn Ed25519 receipts
        pre_outcomes = await self.hooks.dispatch(
            HookEvent.PRE_TOOL_USE,
            {"tool_name": tool.spec.name, "arguments": validated_args, "surface": surface},
        )
        for oc in pre_outcomes:
            if oc.updated_input is not None:
                reval = ToolArgumentValidator.validate(enforce_schema, oc.updated_input)
                if not reval.ok:
                    raise PolicyDeniedError(
                        reval.hint or "Hook updated_input violated tool schema.",
                        rule_id="HOOK_UPDATED_INPUT_INVALID",
                    )
                validated_args = dict(reval.arguments)
            if oc.defer:
                raise ApprovalRequiredError(
                    f"Tool '{tool.spec.name}' deferred for human approval by PRE_TOOL_USE hook.",
                    ticket_id=f"defer_{call.call_id}",
                    action_digest=f"{tool.spec.name}:{call.call_id}",
                )

        fides_guard.assert_tool_safe(tool_name=tool.spec.name, arguments=validated_args)
        await self.policy.authorize_tool(
            spec=tool.spec,
            arguments=validated_args,
            principal=principal,
            mode=self.plan_mode.mode,
            receipts=receipts,
        )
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

        self.circuit_breaker.record(tool.spec.name, failed=tr.is_error)
        tr = fides_guard.sanitize_tool_result(tr)
        tr = self.compaction.spill_tool_result_if_oversized(tr)
        doom_guard.observe_tool(
            tool_name=tool.spec.name, arguments=call.arguments, is_error=tr.is_error
        )
        await self.hooks.dispatch(
            HookEvent.POST_TOOL_USE,
            {"tool_name": tool.spec.name, "ok": tr.envelope.ok, "surface": surface},
            dedup_call_id=call.call_id,
        )
        return tr

    async def _execute_tool_paired(
        self,
        call: ToolCall,
        tool: ToolProtocol,
        principal: Principal,
        *,
        idempotency_key: str | None = None,
        receipts: tuple[SignedReceipt, SignedReceipt] | None = None,
        run_fides: FidesGuard,
        run_doom_loop: DoomLoopDetector,
    ) -> ToolResult:
        """Execute a governed tool inside arun(), converting governance/loop denials into paired ToolResults."""
        try:
            return await self.execute_governed_tool(
                call,
                tool,
                principal,
                "tool",
                idempotency_key,
                receipts=receipts,
                run_fides=run_fides,
                run_doom_loop=run_doom_loop,
            )
        except (ApprovalRequiredError, LoopDetectedError, BudgetExceededError):
            raise
        except (PolicyDeniedError, HookBlockedError, MeowHarnessError) as exc:
            err_code = getattr(exc, "error_code", type(exc).__name__.upper())
            return ToolResult(
                call_id=call.call_id,
                tool_name=tool.spec.name,
                envelope=ToolResultEnvelope.failure(
                    error_code=str(err_code),
                    hint=str(exc),
                ),
                is_error=True,
            )

    async def _flush_read_batch(
        self,
        read_batch: list[tuple[ToolCall, ToolProtocol]],
        tool_results: list[ToolResult],
        principal: Principal,
        *,
        run_fides: FidesGuard,
        run_doom_loop: DoomLoopDetector,
        receipts_by_tool: dict[str, tuple[SignedReceipt, SignedReceipt]] | None = None,
    ) -> bool:
        if not read_batch:
            return False
        batch_snapshot = list(read_batch)
        read_batch.clear()
        batch_out = await asyncio.gather(
            *[
                self._execute_tool_paired(
                    tc,
                    t_obj,
                    principal,
                    idempotency_key=tc.arguments.get("idempotency_key"),
                    receipts=receipts_by_tool.get(tc.name) if receipts_by_tool else None,
                    run_fides=run_fides,
                    run_doom_loop=run_doom_loop,
                )
                for tc, t_obj in batch_snapshot
            ]
        )
        mutated = False
        for (_, t_obj), tr in zip(batch_snapshot, batch_out, strict=True):
            if t_obj.spec.mutates_workspace and tr.envelope.ok:
                mutated = True
            tool_results.append(tr)
        return mutated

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
        run_budget = self._new_run_budget()
        run_doom_loop = self._new_run_doom_loop()
        run_fides = self._new_run_fides()
        self.hooks.reset_for_run()
        self.compaction.reset_run_state()
        reset_ver = getattr(self.verifier, "reset_for_run", None)
        if callable(reset_ver):
            reset_ver()
        events: list[RunEvent] = []
        workspace_mutated = False
        total_usage = UsageMetrics(iterations=0)
        last_verifier_status: VerifierStatus | None = None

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

        await self.hooks.dispatch(HookEvent.SESSION_START, {"session_id": session_id, "run_id": run_id})
        safe_user = run_fides.inspect_user_input(user_input)
        await self.hooks.dispatch(HookEvent.USER_PROMPT_SUBMIT, {"text": safe_user})

        messages: list[Message] = [
            Message(
                message_id=self.env.id_gen.next_id("sys"),
                role="system",
                content=self.system_preset.static_instructions,
                pinned=True,
            ),
        ]
        if prior_messages:
            for pm in prior_messages:
                if pm.role != "system":
                    messages.append(pm.model_copy(deep=True))
        messages.append(
            Message(
                message_id=self.env.id_gen.next_id("usr"),
                role="user",
                content=safe_user,
            )
        )
        if self.transcript is not None:
            for m in messages:
                await asyncio.to_thread(
                    self.transcript.append,
                    session_id=session_id,
                    tenant_id=principal.tenant_id,
                    message=m,
                )

        steps_used = 0
        pause_turns = 0
        final_answer = ""

        # === MINIMAL NATIVE `while` MAIN LOOP ===
        while steps_used < max_steps:
            if ctrl.abort_event.is_set():
                return HarnessRunResult(
                    run_id=run_id, session_id=session_id, stop_reason=StopReason.ABORTED,
                    steps_used=steps_used, workspace_mutated=workspace_mutated,
                    final_answer=final_answer, messages=messages, total_usage=total_usage,
                    exact_usd_spent=str(run_budget.settled_usd), events=events,
                )

            for steer_msg in ctrl.drain_steers():
                m_steer = Message(
                    message_id=self.env.id_gen.next_id("steer"),
                    role="user",
                    content=f"<steer>{run_fides.inspect_user_input(steer_msg)}</steer>",
                )
                messages.append(m_steer)
                _emit("steer_injected", {"text": steer_msg})

            self.policy.control_plane.assert_model_allowed()
            all_specs = tuple(self.tool_map[k].spec for k in sorted(self.tool_map.keys()))
            active_specs: tuple[ToolSpec, ...] = self.plan_mode.filter_tools_for_mode(all_specs)
            active_model = self.plan_mode.active_model()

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
                    model=m_name,
                    messages=m_msgs,
                    tools=_specs,
                    tool_choice=_tc,
                    max_tokens=m_max,
                    metadata={"provider_options": m_opts},
                )

            extra_reservations: list[Any] = []

            async def _on_retry_reserve(
                retry_model: str,
                retry_max: int,
                *,
                _est_in: int = est_in,
                _win_keys: dict[str, str] = win_keys,
                _extra: list[Any] = extra_reservations,
            ) -> None:
                extra_res = await run_budget.reserve(
                    reservation_id=self.env.id_gen.next_id("res"),
                    model=retry_model,
                    estimated_input_tokens=_est_in,
                    max_output_tokens=retry_max,
                    window_keys=_win_keys,
                )
                _extra.append(extra_res)

            try:
                async with per_anext_span(span_id):
                    response = await self.resilience.execute_with_recovery(
                        model=active_model,
                        messages=prepared,
                        provider_options=cache_hints,
                        max_tokens=max_tokens,
                        call_fn=_raw_call,
                        on_retry_reserve=_on_retry_reserve,
                    )
            except Exception as exc:
                await run_budget.block_fail_closed(res, f"Model call failed: {exc}")
                for extra_r in extra_reservations:
                    await run_budget.block_fail_closed(extra_r, f"Retry model call failed: {exc}")
                self.otel.record(
                    GenAISpan(
                        trace_id=trace_id,
                        span_id=span_id,
                        operation_name="chat",
                        status="ERROR",
                        attributes={"gen_ai.request.model": sanitize_metric_label(active_model, allowlist=self.otel.allowed_models)},
                    )
                )
                raise

            actual_usd = await run_budget.settle(res, response.usage, actual_model=response.model)
            for extra_r in extra_reservations:
                # Release incremental retry holds cleanly (usage already accumulated in response.usage)
                await run_budget.settle(extra_r, UsageMetrics(iterations=0))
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
                    trace_id=trace_id,
                    span_id=span_id,
                    operation_name="chat",
                    status="OK",
                    cost_usd=str(actual_usd),
                    attributes={
                        "gen_ai.request.model": sanitize_metric_label(response.model, allowlist=self.otel.allowed_models),
                        "gen_ai.response.finish_reason": response.stop_reason.value,
                    },
                )
            )
            steps_used += 1
            total_usage = _add_usage(total_usage, response.usage)
            messages.append(response.message)
            final_answer = response.message.content
            if self.transcript is not None:
                await asyncio.to_thread(
                    self.transcript.append,
                    session_id=session_id,
                    tenant_id=principal.tenant_id,
                    message=response.message,
                )

            if response.stop_reason == StopReason.REFUSAL:
                return HarnessRunResult(
                    run_id=run_id, session_id=session_id, stop_reason=StopReason.REFUSAL,
                    steps_used=steps_used, workspace_mutated=workspace_mutated,
                    final_answer=final_answer, messages=messages, total_usage=total_usage,
                    exact_usd_spent=str(run_budget.settled_usd), events=events,
                )

            if response.stop_reason == StopReason.PAUSE_TURN and not has_tool_use(response):
                pause_turns += 1
                if pause_turns <= 5:
                    continue
                break

            # SOLE continuation truth: has_tool_use(response)
            if has_tool_use(response):
                tool_results: list[ToolResult] = []
                read_batch: list[tuple[ToolCall, ToolProtocol]] = []

                async def _append_orphan_results(
                    reason_code: str,
                    reason_hint: str,
                    *,
                    _tool_results: list[ToolResult] = tool_results,
                    _response: ModelResponse = response,
                ) -> None:
                    done_ids = {tr.call_id for tr in _tool_results}
                    for tc_rem in _response.message.tool_calls:
                        if tc_rem.call_id not in done_ids:
                            _tool_results.append(
                                ToolResult(
                                    call_id=tc_rem.call_id,
                                    tool_name=tc_rem.name,
                                    envelope=ToolResultEnvelope.failure(
                                        error_code=reason_code,
                                        hint=reason_hint,
                                    ),
                                    is_error=True,
                                )
                            )
                    for tr_item in _tool_results:
                        t_m = Message(
                            message_id=self.env.id_gen.next_id("tr"),
                            role="tool",
                            content=tr_item.envelope.model_dump_json(),
                            tool_result=tr_item,
                            taint=tr_item.taint,
                        )
                        messages.append(t_m)
                        if self.transcript is not None:
                            await asyncio.to_thread(
                                self.transcript.append,
                                session_id=session_id,
                                tenant_id=principal.tenant_id,
                                message=t_m,
                            )

                try:
                    for tc in response.message.tool_calls:
                        tool_obj = self.tool_map.get(tc.name)
                        if tool_obj is None:
                            if await self._flush_read_batch(
                                read_batch,
                                tool_results,
                                principal,
                                run_fides=run_fides,
                                run_doom_loop=run_doom_loop,
                                receipts_by_tool=receipts_by_tool,
                            ):
                                workspace_mutated = True
                            tool_results.append(
                                ToolResult(
                                    call_id=tc.call_id,
                                    tool_name=tc.name,
                                    envelope=ToolResultEnvelope.failure(
                                        error_code="UNKNOWN_TOOL",
                                        hint=f"Tool '{tc.name}' not found. Available: {sorted(self.tool_map.keys())}",
                                    ),
                                    is_error=True,
                                )
                            )
                            continue
                        if parallel_reads and tool_obj.spec.permission_tier == PermissionTier.L0_READ:
                            read_batch.append((tc, tool_obj))
                        else:
                            if await self._flush_read_batch(
                                read_batch,
                                tool_results,
                                principal,
                                run_fides=run_fides,
                                run_doom_loop=run_doom_loop,
                                receipts_by_tool=receipts_by_tool,
                            ):
                                workspace_mutated = True
                            pair = receipts_by_tool.get(tc.name) if receipts_by_tool else None
                            tr = await self._execute_tool_paired(
                                tc,
                                tool_obj,
                                principal,
                                idempotency_key=tc.arguments.get("idempotency_key"),
                                receipts=pair,
                                run_fides=run_fides,
                                run_doom_loop=run_doom_loop,
                            )
                            if tool_obj.spec.mutates_workspace and tr.envelope.ok:
                                workspace_mutated = True
                            tool_results.append(tr)
                    if await self._flush_read_batch(
                        read_batch,
                        tool_results,
                        principal,
                        run_fides=run_fides,
                        run_doom_loop=run_doom_loop,
                        receipts_by_tool=receipts_by_tool,
                    ):
                        workspace_mutated = True
                except ApprovalRequiredError as exc:
                    _emit(
                        "approval_required",
                        {
                            "ticket_id": exc.ticket_id,
                            "action_digest": exc.action_digest,
                            "reason": str(exc),
                        },
                    )
                    await _append_orphan_results("APPROVAL_REQUIRED", str(exc))
                    return HarnessRunResult(
                        run_id=run_id, session_id=session_id, stop_reason=StopReason.REQUIRES_ACTION,
                        steps_used=steps_used, workspace_mutated=workspace_mutated,
                        final_answer=str(exc), messages=messages, total_usage=total_usage,
                        exact_usd_spent=str(run_budget.settled_usd), events=events,
                    )
                except LoopDetectedError as exc:
                    _emit("loop_detected", {"reason": str(exc)})
                    await _append_orphan_results("LOOP_DETECTED", str(exc))
                    return HarnessRunResult(
                        run_id=run_id, session_id=session_id, stop_reason=StopReason.LOOP_DETECTED,
                        steps_used=steps_used, workspace_mutated=workspace_mutated,
                        final_answer=str(exc), messages=messages, total_usage=total_usage,
                        exact_usd_spent=str(run_budget.settled_usd), events=events,
                    )
                except BudgetExceededError as exc:
                    _emit("budget_exceeded", {"reason": str(exc)})
                    await _append_orphan_results("BUDGET_EXCEEDED", str(exc))
                    return HarnessRunResult(
                        run_id=run_id, session_id=session_id, stop_reason=StopReason.BUDGET_EXCEEDED,
                        steps_used=steps_used, workspace_mutated=workspace_mutated,
                        final_answer=str(exc), messages=messages, total_usage=total_usage,
                        exact_usd_spent=str(run_budget.settled_usd), events=events,
                    )
                except BaseException:
                    await _append_orphan_results("TURN_INTERRUPTED", "Tool execution interrupted before completion.")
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
                    if self.transcript is not None:
                        await asyncio.to_thread(
                            self.transcript.append,
                            session_id=session_id,
                            tenant_id=principal.tenant_id,
                            message=t_msg,
                        )
                continue

            # No tool calls -> Mandatory Stop Hook + External Ground-Truth Verifier Gate!
            try:
                await self.hooks.dispatch(HookEvent.STOP, {"workspace_mutated": workspace_mutated})
            except HookBlockedError as exc:
                if self.hooks.stop_blocks_count > self.hooks.stop_hook_block_cap:
                    return HarnessRunResult(
                        run_id=run_id, session_id=session_id, stop_reason=StopReason.VERIFIER_LIMIT,
                        steps_used=steps_used, workspace_mutated=workspace_mutated,
                        verifier_status=VerifierStatus.LIMIT, final_answer=final_answer,
                        messages=messages, total_usage=total_usage,
                        exact_usd_spent=str(run_budget.settled_usd), events=events,
                    )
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
                        return HarnessRunResult(
                            run_id=run_id, session_id=session_id, stop_reason=StopReason.VERIFIER_LIMIT,
                            steps_used=steps_used, workspace_mutated=workspace_mutated,
                            verifier_status=v_res.status, final_answer=final_answer,
                            messages=messages, total_usage=total_usage,
                            exact_usd_spent=str(run_budget.settled_usd), events=events,
                        )
                    messages.append(
                        Message(
                            message_id=self.env.id_gen.next_id("ver"),
                            role="user",
                            content=v_res.feedback_prompt or f"Verification failed: {v_res.summary}",
                        )
                    )
                    continue

            self.otel.completed_tasks += 1
            return HarnessRunResult(
                run_id=run_id, session_id=session_id, stop_reason=StopReason.COMPLETED,
                steps_used=steps_used, workspace_mutated=workspace_mutated,
                verifier_status=last_verifier_status or VerifierStatus.ALLOW,
                final_answer=final_answer, messages=messages, total_usage=total_usage,
                exact_usd_spent=str(run_budget.settled_usd), events=events,
            )

        return HarnessRunResult(
            run_id=run_id, session_id=session_id, stop_reason=StopReason.BUDGET_EXCEEDED,
            steps_used=steps_used, workspace_mutated=workspace_mutated,
            verifier_status=last_verifier_status, final_answer=final_answer,
            messages=messages, total_usage=total_usage,
            exact_usd_spent=str(run_budget.settled_usd), events=events,
        )
