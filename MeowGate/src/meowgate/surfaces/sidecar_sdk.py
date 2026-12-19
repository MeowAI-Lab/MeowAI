"""Native zero-latency Python Sidecar SDK powering MeowFlow Middleware, MeowHarness Hooks, REST & Stateless MCP."""

from __future__ import annotations

import tempfile
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from fractions import Fraction
from pathlib import Path
from typing import Any

from meowgate.domain.errors import PolicyDeniedError
from meowgate.domain.models import (
    BatchItemRequest,
    BatchJobRecord,
    FailMode,
    GuardrailVerdict,
    JudgeVerdict,
    Principal,
    ProviderName,
    RiskTier,
    RouteDecision,
    RouteTarget,
)
from meowgate.domain.ports import DeterministicEnv, sha256_hex
from meowgate.engines.batch import (
    BatchCostRecommendation,
    BatchVsCachedCostAdvisor,
    DualTrackBatchEngine,
    OnlineBatchReport,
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
from meowgate.testing import ScriptedBatchProvider, ScriptedGateway


@dataclass(slots=True)
class ThreeTierKillSwitch:
    """Zero-redeploy emergency control plane: Global Kill, Per-Lane Shedding, Force Human Fallback."""

    global_kill: bool = False
    shed_lanes: set[str] = field(default_factory=set)
    force_human_fallback: bool = False

    def assert_allowed(self, lane: str) -> None:
        if self.global_kill:
            raise PolicyDeniedError("Global MeowGate Kill Switch ACTIVE.", rule_id="KILL_SWITCH_GLOBAL")
        if lane in self.shed_lanes:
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
        self.env = env or DeterministicEnv.deterministic(namespace="gate")
        self.telemetry = telemetry or MeowGateTelemetry(env=self.env)
        self.kill_switch = kill_switch or ThreeTierKillSwitch()
        self.gateway = gateway or ResilientSystem1Gateway(transport=ScriptedGateway())
        if router is not None and router.decision_client is not None:
            self.decision_client = router.decision_client
            self.router = router
        else:
            self.decision_client = System1DecisionClient(gateway=self.gateway.transport)
            self.router = router or SevenStagePreRouter(decision_client=self.decision_client)
        self.gatekeeper = gatekeeper or BlindToolOutputGatekeeper()
        self.judge = judge or CalibratedCheapJudge(gateway=self.gateway.transport)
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
            tmp_dir = Path(tempfile.gettempdir()) / "meowgate_journals"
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

        dec = await self.router.route(text=text, principal=principal, mime_type=mime_type)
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
        if raw_bytes is not None:
            _, stripped_count = strip_egress_file_metadata(mime_type=mime_type, raw=raw_bytes)
        rec, math_errors = self.invoice_parser.parse_text(document_text)
        bundle = policy or self.default_policy
        comp: ComplianceEvaluationResult = self.compliance_engine.evaluate(
            record=rec.model_dump(mode="json"), bundle=bundle
        )
        final_verdict = "reject" if (math_errors or comp.verdict == "reject") else comp.verdict
        out = {
            "verdict": final_verdict,
            "arithmetic_errors": math_errors,
            "compliance": comp.model_dump(mode="json"),
            "extracted": rec.model_dump(mode="json"),
            "metadata_segments_stripped": stripped_count,
            "llm_calls_used": 0,
        }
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
            )
        else:
            verdict = await self.judge.judge(
                rubric=rubric,
                candidate_output=candidate_output,
                expected_reference=expected_reference,
                trailing_cache_prefix=trailing_cache_prefix,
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
    ) -> BatchJobRecord:
        self.kill_switch.assert_allowed("batch")
        return await self.batch_engine.submit_offline_batch(
            provider=provider,
            batch_id=batch_id,
            model=model,
            items=items,
            system_prompt=system_prompt,
        )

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


def build_default_sidecar(
    *,
    gateway: ResilientSystem1Gateway | None = None,
    journal_root: Path | None = None,
    seed_demo_rules: bool = False,
    custom_faqs: Sequence[dict[str, str]] | None = None,
    custom_rules: tuple[RuleRouteSpec, ...] | None = None,
    custom_prototypes: dict[str, tuple[str, ...]] | None = None,
    custom_category_map: dict[str, RouteTarget] | None = None,
) -> MeowGateSidecar:
    """Build a pure zero-example System-1 sidecar; domain FAQs/rules/prototypes are injected explicitly."""
    del seed_demo_rules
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
    gw = gateway or ResilientSystem1Gateway(transport=ScriptedGateway())
    dec_client = System1DecisionClient(gateway=gw.transport)
    router = SevenStagePreRouter(
        rules=rules,
        fts_index=fts,
        prototype_lexicon=prototypes,
        category_to_target=cat_map,
        decision_client=dec_client,
    )
    batch_eng = DualTrackBatchEngine(
        journal_root=journal_root or (Path(tempfile.gettempdir()) / "meowgate_default_journals"),
        offline_providers={
            ProviderName.OPENAI: ScriptedBatchProvider(ProviderName.OPENAI),
            ProviderName.ANTHROPIC: ScriptedBatchProvider(ProviderName.ANTHROPIC),
            ProviderName.GEMINI: ScriptedBatchProvider(ProviderName.GEMINI),
        },
    )
    return MeowGateSidecar(router=router, gateway=gw, batch_engine=batch_eng)
