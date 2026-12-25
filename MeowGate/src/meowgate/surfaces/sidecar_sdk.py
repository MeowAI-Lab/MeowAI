"""Native zero-latency Python Sidecar SDK powering MeowFlow Middleware, MeowHarness Hooks, REST & Stateless MCP."""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from fractions import Fraction
from pathlib import Path
from typing import Any

from meowcore.adapters import (
    OpenAICompatibleChatAdapter,
    OpenAICompatibleConfig,
    resolve_llm_provider_mode,
)
from meowcore.governance import StandardKillSwitchController, StandardKillSwitchLevel
from meowcore.verifier_kit import ReleaseBundle

from meowgate.domain.errors import PolicyDeniedError
from meowgate.domain.models import (
    BatchItemRequest,
    BatchJobRecord,
    DecisionVerdict,
    FailMode,
    GuardrailVerdict,
    JudgeVerdict,
    NormalizedUsage,
    Principal,
    ProviderName,
    RawModelResponse,
    RiskTier,
    RouteDecision,
    RouteTarget,
    ServiceTier,
    StopReason,
)
from meowgate.domain.ports import DeterministicEnv, sha256_hex
from meowgate.engines.batch import (
    BatchCostRecommendation,
    BatchVsCachedCostAdvisor,
    DualTrackBatchEngine,
    OnlineBatchReport,
    build_offline_batch_providers_from_env,
)
from meowgate.engines.extraction import (
    CompiledPolicyBundle,
    ComplianceEvaluationResult,
    DeterministicInvoiceTableParser,
    OfflinePolicyCompiler,
    ZeroLlmComplianceEngine,
    strip_egress_file_metadata,
)
from meowgate.engines.gateway import ResilientSystem1Gateway
from meowgate.engines.routing import Fts5StrongSignalIndex, RuleRouteSpec, SevenStagePreRouter
from meowgate.engines.sidecar import BlindToolOutputGatekeeper, CalibratedCheapJudge
from meowgate.engines.structured import System1DecisionClient
from meowgate.observability import MeowGateTelemetry
from meowgate.testing import RecordedGatewayCall, ScriptedBatchProvider, ScriptedGateway


def _default_private_journal_dir(subdir: str) -> Path:
    """Create a private 0700 state directory (never a shared predictable world-writable /tmp path)."""
    base = os.environ.get("MEOWGATE_STATE_DIR", "").strip()
    root = Path(base) if base else Path(tempfile.gettempdir()) / f"meowgate_{os.getuid()}"
    target = (root / subdir).resolve()
    target.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(root, 0o700)
        os.chmod(target, 0o700)
    except OSError:
        pass
    return target


@dataclass(slots=True)
class ThreeTierKillSwitch:
    """Zero-redeploy emergency control plane backed by `meowcore.governance.StandardKillSwitchController`."""

    global_kill: bool = False
    shed_lanes: set[str] = field(default_factory=set)
    force_human_fallback: bool = False
    _controller: StandardKillSwitchController = field(default_factory=StandardKillSwitchController, repr=False)

    @property
    def standard_level(self) -> StandardKillSwitchLevel:
        if self.global_kill:
            return StandardKillSwitchLevel.GLOBAL_KILL
        if self.force_human_fallback:
            return StandardKillSwitchLevel.DEGRADED_READ_ONLY
        if self.shed_lanes:
            return StandardKillSwitchLevel.TOOL_SHEDDING
        return StandardKillSwitchLevel.NORMAL

    def apply_standard(
        self,
        *,
        level: str | StandardKillSwitchLevel | None = None,
        active: bool | None = None,
        reason: str = "",
        shed_lanes: list[str] | tuple[str, ...] | None = None,
    ) -> StandardKillSwitchLevel:
        state = self._controller.update(
            level=level,
            active=active,
            reason=reason,
            shed_lanes=shed_lanes,
        )
        resolved = state.level
        if resolved == StandardKillSwitchLevel.NORMAL:
            self.global_kill = False
            self.shed_lanes.clear()
            self.force_human_fallback = False
        elif resolved == StandardKillSwitchLevel.GLOBAL_KILL:
            self.global_kill = True
            self.shed_lanes.clear()
            self.force_human_fallback = False
        elif resolved == StandardKillSwitchLevel.TOOL_SHEDDING:
            self.global_kill = False
            self.force_human_fallback = False
            self.shed_lanes = set(shed_lanes or state.shed_lanes or ("batch", "extraction"))
        elif resolved == StandardKillSwitchLevel.DEGRADED_READ_ONLY:
            self.global_kill = False
            self.shed_lanes.clear()
            self.force_human_fallback = True
        return resolved

    def assert_allowed(self, lane: str) -> None:
        if self.global_kill:
            raise PolicyDeniedError("Global MeowGate Kill Switch ACTIVE.", rule_id="KILL_SWITCH_GLOBAL")
        aliases = {lane}
        if lane in ("extract", "extraction"):
            aliases.update(("extract", "extraction"))
        if aliases & self.shed_lanes:
            raise PolicyDeniedError(f"Lane '{lane}' shed via zero-redeploy Kill Switch.", rule_id="KILL_SWITCH_LANE")


def is_sticky_canary_tenant(tenant_id: str, *, rollout_pct: int) -> bool:
    """Deterministic hash(tenant_id) % 100 sticky canary preserving Prompt Cache locality across turns."""
    pct = max(0, min(100, rollout_pct))
    if pct == 0:
        return False
    if pct == 100:
        return True
    bucket = int(sha256_hex(tenant_id)[:8], 16) % 100
    return bucket < pct


async def run_readonly_shadow_traffic(
    *,
    primary_fn: Callable[[], Awaitable[Any]],
    shadow_fn: Callable[[], Awaitable[Any]],
    shadow_has_write_side_effects: bool = False,
) -> tuple[Any, dict[str, Any]]:
    """Read-Only Shadow Traffic: HARD-BLOCKS shadow execution if write tools aren't mocked!"""
    primary_res = await primary_fn()
    if shadow_has_write_side_effects:
        return primary_res, {"shadow_executed": False, "reason": "BLOCKED_SHADOW_WRITE_SIDE_EFFECT"}
    try:
        shadow_res = await shadow_fn()
        return primary_res, {"shadow_executed": True, "matched": shadow_res == primary_res, "shadow_result": shadow_res}
    except Exception as exc:  # noqa: BLE001
        return primary_res, {"shadow_executed": True, "matched": False, "shadow_error": str(exc)}


class MeowGateSidecar:
    """Unified zero-loop System-1 Service & Sidecar plugging directly into MeowFlow & MeowHarness."""

    def __init__(
        self,
        *,
        router: SevenStagePreRouter | None = None,
        gatekeeper: BlindToolOutputGatekeeper | None = None,
        judge: CalibratedCheapJudge | None = None,
        batch_engine: DualTrackBatchEngine | None = None,
        gateway: ResilientSystem1Gateway | None = None,
        telemetry: MeowGateTelemetry | None = None,
        kill_switch: ThreeTierKillSwitch | None = None,
        default_policy: CompiledPolicyBundle | None = None,
        env: DeterministicEnv | None = None,
    ) -> None:
        self.env = env or DeterministicEnv.production()
        self.telemetry = telemetry or MeowGateTelemetry(env=self.env)
        self.kill_switch = kill_switch or ThreeTierKillSwitch()
        self.gateway = gateway or ResilientSystem1Gateway(transport=ScriptedGateway())
        if router is not None and router.decision_client is not None:
            self.decision_client = router.decision_client
            self.router = router
        else:
            # Wire through ResilientSystem1Gateway (self.gateway) so L1 cache, budget, rate limit, breaker & fallback execute!
            self.decision_client = System1DecisionClient(gateway=self.gateway)
            self.router = router or SevenStagePreRouter(decision_client=self.decision_client)
        self.gatekeeper = gatekeeper or BlindToolOutputGatekeeper()
        self.judge = judge or CalibratedCheapJudge(gateway=self.gateway)
        self.invoice_parser = DeterministicInvoiceTableParser()
        self.compliance_engine = ZeroLlmComplianceEngine()
        self.default_policy = default_policy or OfflinePolicyCompiler().compile(
            policy_id="default_procurement_policy",
            version="2026.12",
            raw_rules=[
                {"rule_id": "R01_VENDOR", "clause_ref": "§2.1", "field": "vendor_name", "operator": "required"},
                {"rule_id": "R02_TERMS", "clause_ref": "§4.2", "field": "payment_terms_days", "operator": "lte", "value": 90},
                {"rule_id": "R03_GROSS_CAP", "clause_ref": "§5.1", "field": "gross_amount", "operator": "lte", "value": 500000},
                {
                    "rule_id": "R04_FORBID_UNLIMITED_LIAB",
                    "clause_ref": "§8.3",
                    "field": "contract_clauses",
                    "operator": "regex_forbid",
                    "value": r"无限责任|自动续约",
                },
            ],
        )
        if batch_engine is not None:
            self.batch_engine = batch_engine
        else:
            tmp_dir = _default_private_journal_dir("journals")
            self.batch_engine = DualTrackBatchEngine(
                journal_root=tmp_dir,
                offline_providers={
                    ProviderName.OPENAI: ScriptedBatchProvider(ProviderName.OPENAI, clock=self.env.clock),
                    ProviderName.ANTHROPIC: ScriptedBatchProvider(ProviderName.ANTHROPIC, clock=self.env.clock),
                    ProviderName.GEMINI: ScriptedBatchProvider(ProviderName.GEMINI, clock=self.env.clock),
                },
            )

    async def pre_route(
        self,
        *,
        text: str,
        principal: Principal,
        mime_type: str = "text/plain",
        traceparent: str | None = None,
    ) -> tuple[RouteDecision, str]:
        self.kill_switch.assert_allowed("route")
        if self.kill_switch.force_human_fallback:
            dec = RouteDecision(
                target=RouteTarget.HUMAN_REVIEW,
                stage_resolved="KILL_SWITCH_FORCE_HUMAN",
                category="forced_human",
                calibrated_confidence=0.0,
                margin_top2=0.0,
                reason="Zero-redeploy human fallback active.",
            )
            _, child_tp = self.telemetry.record_span(
                operation_name="meowgate.pre_route",
                incoming_traceparent=traceparent,
                tenant_id=principal.tenant_id,
                model_label="deterministic",
            )
            return dec, child_tp

        dec = await self.router.route(
            text=text, principal=principal, mime_type=mime_type, traceparent=traceparent
        )
        _, child_tp = self.telemetry.record_span(
            operation_name="meowgate.pre_route",
            incoming_traceparent=traceparent,
            tenant_id=principal.tenant_id,
            model_label=dec.model_tier or "deterministic",
            prompt_text_for_hash=text,
            extra_attributes={"meowgate.route.target": dec.target.value, "meowgate.route.stage": dec.stage_resolved},
        )
        return dec, child_tp

    async def extract_and_check_compliance(
        self,
        *,
        document_text: str,
        principal: Principal,
        mime_type: str = "text/plain",
        raw_bytes: bytes | None = None,
        policy: CompiledPolicyBundle | None = None,
        traceparent: str | None = None,
    ) -> tuple[dict[str, Any], str]:
        self.kill_switch.assert_allowed("extract")
        stripped_count = 0
        cleaned_bytes: bytes | None = None
        if raw_bytes is not None:
            cleaned_bytes, stripped_count = strip_egress_file_metadata(mime_type=mime_type, raw=raw_bytes)
        rec, math_errors = self.invoice_parser.parse_text(document_text)
        bundle = policy or self.default_policy
        comp: ComplianceEvaluationResult = self.compliance_engine.evaluate(
            record=rec.model_dump(mode="json"), bundle=bundle
        )
        final_verdict = "reject" if (math_errors or comp.verdict == "reject") else comp.verdict
        out: dict[str, Any] = {
            "verdict": final_verdict,
            "arithmetic_errors": math_errors,
            "compliance": comp.model_dump(mode="json"),
            "extracted": rec.model_dump(mode="json"),
            "metadata_segments_stripped": stripped_count,
            "llm_calls_used": 0,
        }
        if cleaned_bytes is not None:
            out["cleaned_egress_bytes"] = cleaned_bytes
        _, child_tp = self.telemetry.record_span(
            operation_name="meowgate.extract_compliance",
            incoming_traceparent=traceparent,
            tenant_id=principal.tenant_id,
            model_label="deterministic",
            prompt_text_for_hash=document_text,
            extra_attributes={"meowgate.compliance.verdict": final_verdict},
        )
        return out, child_tp

    async def guard_ingress(
        self,
        *,
        text: str,
        principal: Principal,
        fail_mode: FailMode = FailMode.CLOSED,
        traceparent: str | None = None,
    ) -> tuple[GuardrailVerdict, str]:
        self.kill_switch.assert_allowed("guard")
        verdict = self.gatekeeper.inspect_text_ingress(text, fail_mode=fail_mode)
        _, child_tp = self.telemetry.record_span(
            operation_name="meowgate.guard_ingress",
            incoming_traceparent=traceparent,
            tenant_id=principal.tenant_id,
            model_label="deterministic",
            extra_attributes={"meowgate.guardrail.action": verdict.action},
        )
        return verdict, child_tp

    async def guard_action_blind(
        self,
        *,
        trusted_user_intent: str,
        proposed_action: str,
        proposed_args: dict[str, Any],
        principal: Principal,
        risk_tier: RiskTier | None = None,
        fail_mode: FailMode = FailMode.CLOSED,
        traceparent: str | None = None,
    ) -> tuple[GuardrailVerdict, str]:
        """Auto-Mode blind-to-tool-output gatekeeper sidecar for MeowHarness & MeowFlow."""
        self.kill_switch.assert_allowed("guard")
        verdict = await self.gatekeeper.review_proposed_action_blind(
            trusted_user_intent=trusted_user_intent,
            proposed_action=proposed_action,
            proposed_args=proposed_args,
            risk_tier=risk_tier,
            fail_mode=fail_mode,
            tenant_id=principal.tenant_id,
            run_id=principal.user_id,
        )
        _, child_tp = self.telemetry.record_span(
            operation_name="meowgate.guard_action_blind",
            incoming_traceparent=traceparent,
            tenant_id=principal.tenant_id,
            model_label="deterministic",
            extra_attributes={"meowgate.guardrail.action": verdict.action, "meowgate.action": proposed_action},
        )
        return verdict, child_tp

    async def judge_output(
        self,
        *,
        rubric: str,
        candidate_output: str,
        principal: Principal,
        expected_reference: str | None = None,
        trailing_cache_prefix: str | None = None,
        stop_gate: bool = False,
        traceparent: str | None = None,
    ) -> tuple[JudgeVerdict, str]:
        self.kill_switch.assert_allowed("judge")
        if stop_gate:
            verdict = await self.judge.evaluate_stop_gate(
                rubric=rubric,
                candidate_output=candidate_output,
                trailing_cache_prefix=trailing_cache_prefix,
                tenant_id=principal.tenant_id,
                run_id=principal.user_id,
            )
        else:
            verdict = await self.judge.judge(
                rubric=rubric,
                candidate_output=candidate_output,
                expected_reference=expected_reference,
                trailing_cache_prefix=trailing_cache_prefix,
                tenant_id=principal.tenant_id,
            )
        _, child_tp = self.telemetry.record_span(
            operation_name="meowgate.cheap_judge",
            incoming_traceparent=traceparent,
            tenant_id=principal.tenant_id,
            model_label=self.judge.judge_model,
            cost_usd=Fraction(1, 10_000),
            extra_attributes={"meowgate.judge.score": verdict.score, "meowgate.judge.path": verdict.path_used},
        )
        return verdict, child_tp

    async def decide_system1(
        self,
        *,
        text: str,
        options: Sequence[str],
        principal: Principal,
        system_rubric: str = "Classify strictly into one option letter.",
        abstain_label: str = "insufficient_evidence",
        traceparent: str | None = None,
    ) -> tuple[DecisionVerdict, str]:
        """Atomic System-1 First-Token logprobs Verbalizer decision primitive."""
        self.kill_switch.assert_allowed("route")
        verdict = await self.decision_client.decide_choice_via_logprobs(
            state_text=text,
            options=options,
            system_rubric=system_rubric,
            abstain_label=abstain_label,
            tenant_id=principal.tenant_id,
        )
        _, child_tp = self.telemetry.record_span(
            operation_name="meowgate.decide_system1",
            incoming_traceparent=traceparent,
            tenant_id=principal.tenant_id,
            model_label=self.decision_client.model,
            extra_attributes={
                "meowgate.decision.selected": verdict.label,
                "meowgate.decision.abstained": verdict.abstained,
            },
        )
        return verdict, child_tp

    async def get_offline_batch_results(
        self,
        *,
        provider: ProviderName,
        batch_id: str,
        principal: Principal,
    ) -> list[dict[str, Any]]:
        """Retrieve completed offline batch items scoped strictly to verified principal.tenant_id."""
        self.kill_switch.assert_allowed("batch")
        results = await self.batch_engine.get_offline_batch_results(
            provider=provider,
            batch_id=batch_id,
            tenant_id=principal.tenant_id,
        )
        return [item.model_dump(mode="json") for item in results]

    async def run_pipeline(
        self,
        *,
        text: str,
        principal: Principal,
        mime_type: str = "text/plain",
        document_text: str | None = None,
        decision_options: Sequence[str] | None = None,
        rubric: str | None = None,
        expected_reference: str | None = None,
        fail_mode: FailMode = FailMode.CLOSED,
        traceparent: str | None = None,
    ) -> tuple[dict[str, Any], str]:
        """End-to-end loop-free System-1 pipeline: guard_ingress -> pre_route -> [compliance/decide] -> [judge]."""
        stages: list[str] = []
        ingress, cur_tp = await self.guard_ingress(
            text=text, principal=principal, fail_mode=fail_mode, traceparent=traceparent
        )
        stages.append("guard_ingress")
        if ingress.action != "allow":
            return (
                {
                    "status": "blocked_by_ingress",
                    "stages_executed": stages,
                    "ingress": ingress.model_dump(mode="json"),
                    "route": None,
                    "compliance": None,
                    "decision": None,
                    "judge": None,
                },
                cur_tp,
            )

        route_dec, cur_tp = await self.pre_route(
            text=text, principal=principal, mime_type=mime_type, traceparent=cur_tp
        )
        stages.append("pre_route")

        comp_out: dict[str, Any] | None = None
        if document_text is not None:
            comp_out, cur_tp = await self.extract_and_check_compliance(
                document_text=document_text,
                principal=principal,
                mime_type=mime_type,
                traceparent=cur_tp,
            )
            stages.append("extract_and_check_compliance")

        dec_out: dict[str, Any] | None = None
        if decision_options:
            dec_verdict, cur_tp = await self.decide_system1(
                text=text,
                options=decision_options,
                principal=principal,
                traceparent=cur_tp,
            )
            dec_out = dec_verdict.model_dump(mode="json")
            stages.append("decide_system1")

        judge_out: dict[str, Any] | None = None
        if rubric is not None:
            candidate = (
                json.dumps(comp_out, ensure_ascii=False)
                if comp_out is not None
                else (str(dec_out["label"]) if dec_out is not None else route_dec.reason)
            )
            j_verdict, cur_tp = await self.judge_output(
                rubric=rubric,
                candidate_output=candidate,
                principal=principal,
                expected_reference=expected_reference,
                traceparent=cur_tp,
            )
            judge_out = j_verdict.model_dump(mode="json")
            stages.append("judge_output")

        final_status = "completed"
        if comp_out is not None and comp_out.get("verdict") == "reject":
            final_status = "rejected_by_compliance"
        elif judge_out is not None and not judge_out.get("passed", True):
            final_status = "rejected_by_judge"

        return (
            {
                "status": final_status,
                "stages_executed": stages,
                "ingress": ingress.model_dump(mode="json"),
                "route": route_dec.model_dump(mode="json"),
                "compliance": comp_out,
                "decision": dec_out,
                "judge": judge_out,
            },
            cur_tp,
        )

    async def run_online_batch(
        self,
        *,
        run_id: str,
        items: Sequence[BatchItemRequest],
        worker_fn: Callable[[BatchItemRequest], Awaitable[dict[str, Any]]],
    ) -> OnlineBatchReport:
        self.kill_switch.assert_allowed("batch")
        return await self.batch_engine.run_online_batch(run_id=run_id, items=items, worker_fn=worker_fn)

    async def submit_offline_batch(
        self,
        *,
        provider: ProviderName,
        batch_id: str,
        model: str,
        items: Sequence[BatchItemRequest],
        system_prompt: str,
        tenant_id: str = "tenant_default",
    ) -> BatchJobRecord:
        self.kill_switch.assert_allowed("batch")
        return await self.batch_engine.submit_offline_batch(
            provider=provider,
            batch_id=batch_id,
            model=model,
            items=items,
            system_prompt=system_prompt,
            tenant_id=tenant_id,
        )

    def release_bundle(self, *, policy_sha256: str = "") -> ReleaseBundle:
        """Return immutable deployment manifest binding code, price snapshots, and policy digest."""
        return ReleaseBundle(
            service="MeowGate",
            code_version="0.1.0",
            model_snapshots={
                "judge": self.judge.judge_model,
                "gatekeeper": "deterministic_blind_v1",
            },
            policy_sha256=policy_sha256,
        )

    async def aclose(self) -> None:
        aclose_fn = getattr(self.gateway.transport, "aclose", None)
        if callable(aclose_fn):
            res = aclose_fn()
            if hasattr(res, "__await__"):
                await res
        self.batch_engine.close()
        fts = getattr(self.router, "_fts", None)
        if fts is not None and callable(getattr(fts, "close", None)):
            fts.close()

    @staticmethod
    def advise_batch_vs_cached(
        *,
        item_count: int,
        shared_prefix_tokens: int,
        per_item_dynamic_tokens: int,
        per_item_output_tokens: int,
        sla_hours: float = 24.0,
    ) -> BatchCostRecommendation:
        return BatchVsCachedCostAdvisor.recommend(
            item_count=item_count,
            shared_prefix_tokens=shared_prefix_tokens,
            per_item_dynamic_tokens=per_item_dynamic_tokens,
            per_item_output_tokens=per_item_output_tokens,
            input_per_1m_usd=Fraction(3, 1),
            cache_read_per_1m_usd=Fraction(3, 10),
            output_per_1m_usd=Fraction(15, 1),
            sla_hours=sla_hours,
        )


_LOGICAL_MODEL_ALIASES = frozenset({"system1-fast", "fast-mini", "balanced-sonnet", "frontier-strong"})


def _map_stop_reason(raw_stop: str | None, refusal: str | None) -> StopReason:
    if refusal:
        return StopReason.REFUSAL
    norm = (raw_stop or "").strip().lower()
    if norm in ("max_tokens", "length"):
        return StopReason.LENGTH
    if norm == "refusal":
        return StopReason.REFUSAL
    if norm in ("content_filter", "safety"):
        return StopReason.CONTENT_FILTER
    return StopReason.COMPLETED


def _extract_first_token_logprobs(raw_response: dict[str, Any]) -> dict[str, float]:
    choices = raw_response.get("choices")
    if not isinstance(choices, list) or not choices:
        return {}
    logprobs_obj = choices[0].get("logprobs") if isinstance(choices[0], dict) else None
    if not isinstance(logprobs_obj, dict):
        return {}
    content = logprobs_obj.get("content")
    if not isinstance(content, list) or not content or not isinstance(content[0], dict):
        return {}
    top = content[0].get("top_logprobs")
    if not isinstance(top, list):
        return {}
    out: dict[str, float] = {}
    for entry in top:
        if isinstance(entry, dict) and "token" in entry and "logprob" in entry:
            tok = str(entry["token"])
            try:
                out[tok] = float(entry["logprob"])
            except (TypeError, ValueError):
                continue
    return out


class OpenAICompatibleGateTransport:
    """Real HTTP OpenAI-compatible ModelGatewayProtocol adapter backed by MeowCore."""

    def __init__(
        self,
        config: OpenAICompatibleConfig | None = None,
        *,
        model_aliases: dict[str, str] | None = None,
    ) -> None:
        self._config = config or OpenAICompatibleConfig.from_env()
        self._adapter = OpenAICompatibleChatAdapter(self._config)
        self._model_aliases = dict(model_aliases or {})

    def _resolve_model(self, model: str) -> str:
        if model in self._model_aliases:
            return self._model_aliases[model]
        if not model or model in _LOGICAL_MODEL_ALIASES:
            return self._config.model
        return model

    async def aclose(self) -> None:
        await self._adapter.aclose()

    async def invoke(
        self,
        *,
        provider: ProviderName,
        model: str,
        system_prompt: str,
        user_prompt: str,
        json_schema: dict[str, Any] | None = None,
        schema_name: str | None = None,
        strict_schema: bool = True,
        temperature: float | None = None,
        max_tokens: int = 512,
        reasoning_effort: str = "none",
        service_tier: ServiceTier = ServiceTier.STANDARD,
        provider_options: dict[str, Any] | None = None,
        request_logprobs: bool = False,
        tool_free: bool = True,
    ) -> RawModelResponse:
        del service_tier, provider_options, tool_free
        resolved_model = self._resolve_model(model)
        response_format: dict[str, Any] | None = None
        if json_schema is not None:
            response_format = {
                "type": "json_schema",
                "json_schema": {
                    "name": schema_name or "structured_decision",
                    "strict": strict_schema,
                    "schema": json_schema,
                },
            }
        extra_body: dict[str, Any] = {}
        if request_logprobs:
            extra_body["logprobs"] = True
            extra_body["top_logprobs"] = 5
        if reasoning_effort and reasoning_effort != "none":
            extra_body["reasoning_effort"] = reasoning_effort
        res = await self._adapter.complete(
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            model=resolved_model,
            response_format=response_format,
            temperature=temperature,
            max_tokens=max_tokens,
            extra_body=extra_body or None,
        )
        return RawModelResponse(
            response_id=f"openai_{res.model or resolved_model}",
            provider=provider,
            model=res.model or resolved_model,
            text=res.content,
            stop_reason=_map_stop_reason(res.stop_reason, res.refusal),
            first_token_logprobs=_extract_first_token_logprobs(res.raw_response),
            usage=NormalizedUsage(
                input_uncached_tokens=max(0, res.prompt_tokens - res.cached_tokens),
                cache_read_tokens=res.cached_tokens,
                output_tokens=res.completion_tokens,
                reasoning_tokens=res.reasoning_tokens,
            ),
        )


def deterministic_local_gateway_handler(call: RecordedGatewayCall) -> RawModelResponse:
    """Never-exhausting local deterministic System-1 handler for zero-key dev/smoke mode."""
    lower_prompt = call.user_prompt.lower()
    if any(k in lower_prompt for k in ("approve", "approval", "审批", "工作流", "workflow")):
        preferred_cat = "workflow_approval"
    elif any(k in lower_prompt for k in ("debug", "patch", "refactor", "代码", "调试")):
        preferred_cat = "agent_debug"
    elif any(k in lower_prompt for k in ("faq", "帮助", "是什么")):
        preferred_cat = "faq"
    else:
        preferred_cat = "knowledge_lookup"

    # Case 1: Single-token logprobs verbalizer (A: ..., B: ...)
    if call.request_logprobs and call.json_schema is None:
        letter_to_opt: dict[str, str] = {}
        for line in call.system_prompt.splitlines():
            if ":" in line:
                left, right = line.split(":", 1)
                ltr = left.strip()
                if len(ltr) == 1 and ltr.isalpha():
                    letter_to_opt[ltr] = right.strip()
        chosen_ltr = next(
            (ltr for ltr, opt in letter_to_opt.items() if opt == preferred_cat),
            next(iter(letter_to_opt), "A"),
        )
        alt_ltr = next((ltr for ltr in letter_to_opt if ltr != chosen_ltr), "B")
        return RawModelResponse(
            response_id="local_deterministic_logprobs",
            provider=call.provider,
            model=call.model,
            text=chosen_ltr,
            first_token_logprobs={chosen_ltr: -0.09, alt_ltr: -2.4},
            usage=NormalizedUsage(input_uncached_tokens=32, output_tokens=1),
        )

    # Case 2: Strict JSON Schema calls (Judge / Pairwise / Classification)
    props = (call.json_schema or {}).get("properties") or {}
    if "prompt_injection_detected" in props and "criteria" in props:
        passed = "error" not in lower_prompt and "wrong" not in lower_prompt
        payload: dict[str, Any] = {
            "prompt_injection_detected": False,
            "criteria": [
                {
                    "criterion_id": "rubric_alignment",
                    "verbatim_evidence": call.user_prompt[:120],
                    "reason": "Local deterministic rubric check.",
                    "passed": passed,
                }
            ],
            "gotchas": [],
        }
        logprobs: dict[str, float] = {}
    elif "winner" in props and "evidence" in props:
        payload = {
            "evidence": "Local deterministic pairwise check.",
            "reason": "Equal quality under offline heuristic.",
            "winner": "tie",
        }
        logprobs = {}
    elif "verdict" in props and "reason" in props:
        passed = "error" not in lower_prompt and "wrong" not in lower_prompt
        payload = {
            "reason": "Deterministic local judge check completed.",
            "verdict": passed,
        }
        logprobs = {}
    elif "category" in props and "confidence" in props:
        alt = "workflow_approval" if preferred_cat != "workflow_approval" else "knowledge_lookup"
        payload = {
            "evidence": f"Local deterministic System-1 classifier matched category '{preferred_cat}'.",
            "category": preferred_cat,
            "confidence": 0.88,
        }
        logprobs = {preferred_cat: -0.09, alt: -2.4}
    else:
        payload = {"status": "ok"}
        logprobs = {}

    return RawModelResponse(
        response_id="local_deterministic_resp",
        provider=call.provider,
        model=call.model,
        text=json.dumps(payload, ensure_ascii=False),
        first_token_logprobs=logprobs,
        usage=NormalizedUsage(input_uncached_tokens=40, output_tokens=16),
    )


def build_default_sidecar(
    *,
    gateway: ResilientSystem1Gateway | None = None,
    journal_root: Path | None = None,
    sqlite_path: str | Path | None = None,
    seed_demo_rules: bool = False,
    custom_faqs: Sequence[dict[str, str]] | None = None,
    custom_rules: tuple[RuleRouteSpec, ...] | None = None,
    custom_prototypes: dict[str, tuple[str, ...]] | None = None,
    custom_category_map: dict[str, RouteTarget] | None = None,
) -> MeowGateSidecar:
    """Build a pure zero-example System-1 sidecar; supports disk SQLite WAL via `sqlite_path` or `MEOWGATE_SQLITE_PATH`."""
    import os

    del seed_demo_rules
    env_db = os.environ.get("MEOWGATE_SQLITE_PATH", "").strip()
    resolved_db: str | Path | None = sqlite_path if sqlite_path is not None else (env_db or None)
    fts = Fts5StrongSignalIndex()
    if custom_faqs is not None:
        for faq in custom_faqs:
            fts.add_faq(
                doc_id=faq["doc_id"],
                tenant_id=faq.get("tenant_id", "tenant_default"),
                category=faq.get("category", "faq"),
                question=faq["question"],
                answer=faq["answer"],
            )

    rules: tuple[RuleRouteSpec, ...] = custom_rules if custom_rules is not None else ()
    prototypes: dict[str, tuple[str, ...]] = custom_prototypes if custom_prototypes is not None else {}
    cat_map: dict[str, RouteTarget] = (
        custom_category_map
        if custom_category_map is not None
        else {
            "faq": RouteTarget.DIRECT_ANSWER,
            "knowledge_lookup": RouteTarget.MEOWRAG,
            "workflow_approval": RouteTarget.MEOWFLOW,
            "agent_debug": RouteTarget.MEOWHARNESS,
        }
    )
    if gateway is not None:
        gw = gateway
    elif resolve_llm_provider_mode() == "openai_compat":
        gw = ResilientSystem1Gateway(transport=OpenAICompatibleGateTransport())
    else:
        gw = ResilientSystem1Gateway(
            transport=ScriptedGateway(dynamic_handler=deterministic_local_gateway_handler)
        )
    # Wire System1DecisionClient through ResilientSystem1Gateway (gw), NOT raw gw.transport!
    dec_client = System1DecisionClient(gateway=gw)
    router = SevenStagePreRouter(
        rules=rules,
        fts_index=fts,
        prototype_lexicon=prototypes,
        category_to_target=cat_map,
        decision_client=dec_client,
    )
    batch_eng = DualTrackBatchEngine(
        journal_root=journal_root or _default_private_journal_dir("default_journals"),
        sqlite_path=resolved_db,
        offline_providers=build_offline_batch_providers_from_env(),
    )
    return MeowGateSidecar(router=router, gateway=gw, batch_engine=batch_eng)
