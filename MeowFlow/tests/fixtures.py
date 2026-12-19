"""Abstract domain-neutral test fixtures for MeowFlow unit and E2E workflow tests."""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import ROUND_HALF_UP, Decimal
from fractions import Fraction
from typing import Any, Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import BaseModel, ConfigDict, Field

from meowflow.domain import (
    ApprovalDecisionType,
    DeterministicEnv,
    Message,
    ModelResponse,
    PermissionTier,
    Principal,
    SandboxRuntimeProtocol,
    StopReason,
    ToolCall,
    UsageMetrics,
    sha256_hex,
)
from meowflow.graph import (
    END,
    START,
    Command,
    CompiledGraph,
    DeltaChannel,
    DurableExecutionBackend,
    EffectLedger,
    IdempotencyOutbox,
    LastValue,
    NodeContext,
    ResumeCommand,
    SagaOrchestrator,
    SQLiteCheckpointer,
    StateGraph,
    StateSchema,
)
from meowflow.harness import (
    BoundedAgentLoop,
    CapabilityBus,
    ContextCompactionCapability,
    DualAuthorityReceiptVerifier,
    ExactBudgetAndLoopGuardCapability,
    LocalRulePolicyEngine,
    ObservabilityCapability,
    PerRunBudgetController,
    PinnedKeyRegistry,
    PolicyAuthzCapability,
    ResilienceAndGatewayCapability,
    ResolvedRunOptions,
    RunContext,
    RuntimeControlPlane,
    SecurityGuardrailCapability,
    SignedReceipt,
    sign_receipt,
)
from meowflow.harness.extensions import (
    EvidenceItem,
    KnowledgeEvidenceCapability,
    MeowRagEvidenceConnector,
    MeowRagSearchTool,
    ModelContextHandleRegistry,
)
from meowflow.testing import ScriptedLLM
from meowflow.workspace import NoSandboxBackend


class FixtureCatalogItem(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    item_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    unit_list_price: Decimal = Field(gt=Decimal("0"))
    min_floor_price: Decimal = Field(gt=Decimal("0"))
    stock_qty: int = Field(ge=0)


class FixtureOrderRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: str = Field(min_length=1)
    tenant_id: str = Field(min_length=1)
    account_name: str = Field(min_length=1)
    item_id: str = Field(min_length=1)
    quantity: int = Field(gt=0)


class FixtureDiscountDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    discount_pct: Decimal
    verdict: Literal["auto_approve_l1", "require_dual_approval_l2", "hard_reject_margin"]
    reason: str


def build_test_catalog() -> dict[str, FixtureCatalogItem]:
    items = (
        FixtureCatalogItem(
            item_id="ITEM-100",
            name="Standard Unit 100",
            unit_list_price=Decimal("260.00"),
            min_floor_price=Decimal("182.00"),
            stock_qty=1200,
        ),
        FixtureCatalogItem(
            item_id="ITEM-200",
            name="Standard Unit 200",
            unit_list_price=Decimal("320.00"),
            min_floor_price=Decimal("224.00"),
            stock_qty=640,
        ),
    )
    return {item.item_id: item for item in items}


def evaluate_test_discount_guardrail(
    *,
    item: FixtureCatalogItem,
    requested_unit_price: Decimal,
) -> FixtureDiscountDecision:
    if requested_unit_price > item.unit_list_price:
        return FixtureDiscountDecision(
            discount_pct=Decimal("0.00"),
            verdict="auto_approve_l1",
            reason="Requested price is at or above list price.",
        )

    discount_pct = (
        (item.unit_list_price - requested_unit_price) / item.unit_list_price * Decimal("100")
    ).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)

    if discount_pct > Decimal("30.00") or requested_unit_price < item.min_floor_price:
        return FixtureDiscountDecision(
            discount_pct=discount_pct,
            verdict="hard_reject_margin",
            reason=f"Discount {discount_pct}% breaches policy floor {item.min_floor_price}.",
        )
    if discount_pct > Decimal("10.00"):
        return FixtureDiscountDecision(
            discount_pct=discount_pct,
            verdict="require_dual_approval_l2",
            reason=f"Discount {discount_pct}% exceeds 10% L1 band; L2 dual-authority required.",
        )
    return FixtureDiscountDecision(
        discount_pct=discount_pct,
        verdict="auto_approve_l1",
        reason=f"Discount {discount_pct}% is within L1 autonomous band.",
    )


@dataclass(slots=True)
class FixtureWorkflowHarness:
    compiled_graph: CompiledGraph
    runtime: DurableExecutionBackend
    outbox: IdempotencyOutbox
    effect_ledger: EffectLedger
    control_plane: RuntimeControlPlane
    budget_controller: PerRunBudgetController
    observability: ObservabilityCapability
    receipt_verifier: DualAuthorityReceiptVerifier
    approver_private_key: Ed25519PrivateKey
    agent_private_key: Ed25519PrivateKey
    env: DeterministicEnv
    catalog: dict[str, FixtureCatalogItem]
    reserved_stock: dict[str, int] = field(default_factory=dict)
    committed_orders: dict[str, dict[str, Any]] = field(default_factory=dict)
    saga_history: list[list[str]] = field(default_factory=list)

    def sign_l2_receipt_pair(
        self,
        *,
        request_id: str,
        item_id: str,
        unit_price: str,
        idempotency_key: str,
    ) -> tuple[SignedReceipt, SignedReceipt]:
        tool_name = "approve_order_discount"
        args = {"request_id": request_id, "item_id": item_id, "unit_price": unit_price}
        digest = sha256_hex({"tool_name": tool_name, "arguments": args})
        approval = sign_receipt(
            private_key=self.approver_private_key,
            receipt_type="human.approval.v1",
            receipt_id=self.env.id_gen.next_id("apv"),
            key_id="test_director_key",
            policy_version="1.0",
            action_digest=digest,
            idempotency_key=idempotency_key,
            issued_at_utc=self.env.clock.now_utc(),
        )
        action = sign_receipt(
            private_key=self.agent_private_key,
            receipt_type="agent.action.v1",
            receipt_id=self.env.id_gen.next_id("act"),
            key_id="test_agent_key",
            policy_version="1.0",
            action_digest=digest,
            idempotency_key=idempotency_key,
            issued_at_utc=self.env.clock.now_utc(),
            parent_approval_ref=approval.receipt_id,
            previous_receipt_hash=approval.receipt_hash(),
        )
        return approval, action


def build_test_approval_workflow(
    *,
    runtime: DurableExecutionBackend | None = None,
    sandbox: SandboxRuntimeProtocol | None = None,
    simulate_downstream_failure: bool = False,
    env: DeterministicEnv | None = None,
) -> FixtureWorkflowHarness:
    det_env = env or DeterministicEnv.deterministic(namespace="test_flow")
    durable = runtime or SQLiteCheckpointer(":memory:", clock=det_env.clock)
    outbox = IdempotencyOutbox(clock=det_env.clock)
    effect_ledger = EffectLedger(clock=det_env.clock)
    control_plane = RuntimeControlPlane()
    catalog = build_test_catalog()
    reserved_stock: dict[str, int] = {}
    committed_orders: dict[str, dict[str, Any]] = {}
    saga_history: list[list[str]] = []

    approver_priv = Ed25519PrivateKey.generate()
    agent_priv = Ed25519PrivateKey.generate()
    key_registry = PinnedKeyRegistry()
    key_registry.register_approver_key("test_director_key", approver_priv.public_key())
    key_registry.register_agent_key("test_agent_key", agent_priv.public_key())
    receipt_verifier = DualAuthorityReceiptVerifier(
        registry=key_registry,
        expected_policy_version="1.0",
        clock=det_env.clock,
    )

    budget_controller = PerRunBudgetController(
        clock=det_env.clock,
        max_steps=5,
        max_cost_usd=Fraction(5, 1),
    )
    observability = ObservabilityCapability(
        allowed_tools=frozenset({"kb_search_evidence"}),
        billing_side="SERVER",
        content_mode="metadata_only",
    )
    evidence_registry = ModelContextHandleRegistry()

    async def _kb_evidence(query: str, principal: Principal, top_k: int) -> list[EvidenceItem]:
        del query, top_k
        return [
            EvidenceItem(
                evidence_id="kb-doc-item-100",
                tenant_id=principal.tenant_id,
                acl_roles=("public",),
                source_uri="raw/item_100_policy.md",
                locator="L1-L5",
                verbatim_text="ITEM-100 standard unit conforms to PROTO-2 SLA policy.",
                score=0.96,
            )
        ]

    kb_tool = MeowRagSearchTool(
        connector=MeowRagEvidenceConnector(backend_fn=_kb_evidence),
        registry=evidence_registry,
    )

    bus = CapabilityBus(
        [
            SecurityGuardrailCapability(),
            PolicyAuthzCapability(
                control_plane=control_plane,
                local_engine=LocalRulePolicyEngine(interactive=True),
                receipt_verifier=receipt_verifier,
            ),
            ContextCompactionCapability(),
            ExactBudgetAndLoopGuardCapability(controller=budget_controller),
            observability,
            ResilienceAndGatewayCapability(base_backoff_seconds=0.0, rng=det_env.rng),
            KnowledgeEvidenceCapability(registry=evidence_registry),
        ]
    )

    active_sandbox = sandbox or NoSandboxBackend()

    schema = StateSchema(
        [
            LastValue("request", {}),
            LastValue("requested_unit_price", "240.00"),
            LastValue("idempotency_key", ""),
            LastValue("discount_verdict", ""),
            LastValue("discount_pct", "0.00"),
            LastValue("research_brief", ""),
            LastValue("approval_status", "pending"),
            LastValue("approved_unit_price", ""),
            LastValue("order_result", {}),
            DeltaChannel("audit_trail", snapshot_frequency=5),
        ]
    )

    def validate_and_guardrail(state: dict[str, Any], ctx: NodeContext) -> Command:
        del ctx
        req = FixtureOrderRequest.model_validate(state["request"])
        item = catalog[req.item_id]
        req_price = Decimal(str(state["requested_unit_price"]))
        decision = evaluate_test_discount_guardrail(item=item, requested_unit_price=req_price)
        if decision.verdict == "hard_reject_margin":
            return Command(
                update={
                    "discount_verdict": decision.verdict,
                    "discount_pct": str(decision.discount_pct),
                    "approval_status": "hard_rejected",
                    "order_result": {"committed": False, "reason": decision.reason},
                    "audit_trail": [f"hard_rejected:{decision.discount_pct}%"],
                },
                goto=END,
            )
        return Command(
            update={
                "discount_verdict": decision.verdict,
                "discount_pct": str(decision.discount_pct),
                "approved_unit_price": str(req_price),
                "audit_trail": [f"guardrail:{decision.verdict}:{decision.discount_pct}%"],
            },
            goto="research_and_verify",
        )

    async def research_and_verify(state: dict[str, Any], ctx: NodeContext) -> Command:
        req = FixtureOrderRequest.model_validate(state["request"])
        await active_sandbox.reset()
        try:
            await active_sandbox.step({"type": "verify_request", "item_id": req.item_id})
        finally:
            await active_sandbox.close()

        principal = Principal(
            tenant_id=req.tenant_id,
            user_id="operator_alice",
            roles=("operator",),
            scopes=("read", "write"),
        )
        llm = ScriptedLLM(
            [
                ModelResponse(
                    response_id=ctx.env.id_gen.next_id("r"),
                    model="frontier-default",
                    provider="scripted",
                    message=Message(
                        message_id=ctx.env.id_gen.next_id("m"),
                        role="assistant",
                        tool_calls=(
                            ToolCall(
                                call_id=ctx.env.id_gen.next_id("tc"),
                                name="kb_search_evidence",
                                arguments={"query": req.item_id, "top_k": 3},
                            ),
                        ),
                    ),
                    stop_reason=StopReason.TOOL_USE,
                    usage=UsageMetrics(input_tokens=120, output_tokens=30, reasoning_tokens=10),
                ),
                ModelResponse(
                    response_id=ctx.env.id_gen.next_id("r"),
                    model="frontier-default",
                    provider="scripted",
                    message=Message(
                        message_id=ctx.env.id_gen.next_id("m"),
                        role="assistant",
                        content=f"Account {req.account_name} verified {req.item_id} [chunk://1].",
                    ),
                    stop_reason=StopReason.COMPLETED,
                    usage=UsageMetrics(input_tokens=180, output_tokens=45, cache_read_tokens=100),
                ),
            ]
        )
        inner = BoundedAgentLoop(llm=llm, tools=[kb_tool], bus=bus)
        run_ctx = RunContext(
            run_id=ctx.run_id,
            thread_id=ctx.thread_id,
            principal=principal,
            deps={"catalog": catalog},
            options=ResolvedRunOptions(model="frontier-default", max_steps=3),
            env=det_env,
        )
        outcome = await inner.arun(
            user_input=f"Verify policy evidence for {req.item_id} on {req.request_id}",
            ctx=run_ctx,
        )
        observability.completed_tasks += 1
        next_node = (
            "l2_approval_gate"
            if state["discount_verdict"] == "require_dual_approval_l2"
            else "commit_and_reconcile"
        )
        return Command(
            update={
                "research_brief": outcome.final_message.content if outcome.final_message else "",
                "approval_status": (
                    "awaiting_l2" if next_node == "l2_approval_gate" else "auto_approved_l1"
                ),
                "audit_trail": ["verified"],
            },
            goto=next_node,
        )

    def l2_approval_gate(state: dict[str, Any], ctx: NodeContext) -> Command:
        req = FixtureOrderRequest.model_validate(state["request"])
        cmd = ctx.interrupt(
            {
                "request_id": req.request_id,
                "item_id": req.item_id,
                "requested_unit_price": state["approved_unit_price"],
                "discount_pct": state["discount_pct"],
            }
        )
        if cmd.decision == ApprovalDecisionType.REJECT:
            return Command(
                update={
                    "approval_status": "rejected_by_human",
                    "order_result": {"committed": False, "reason": cmd.reason or "Rejected"},
                    "audit_trail": ["l2_rejected"],
                },
                goto=END,
            )

        final_price = str(
            cmd.edited_arguments["unit_price"]
            if (cmd.decision == ApprovalDecisionType.EDIT and cmd.edited_arguments)
            else state["approved_unit_price"]
        )
        if cmd.edited_arguments and "approval_receipt" in cmd.edited_arguments:
            approval_r = SignedReceipt.model_validate(cmd.edited_arguments["approval_receipt"])
            action_r = SignedReceipt.model_validate(cmd.edited_arguments["action_receipt"])
            receipt_verifier.verify_and_consume_pair(
                approval_receipt=approval_r,
                action_receipt=action_r,
                tool_name="approve_order_discount",
                arguments={
                    "request_id": req.request_id,
                    "item_id": req.item_id,
                    "unit_price": final_price,
                },
            )
        return Command(
            update={
                "approval_status": "approved_l2",
                "approved_unit_price": final_price,
                "audit_trail": [f"l2_approved:{final_price}"],
            },
            goto="commit_and_reconcile",
        )

    async def commit_and_reconcile(state: dict[str, Any], ctx: NodeContext) -> Command:
        control_plane.assert_tool_allowed("commit_order", PermissionTier.L2_HIGH_RISK_WRITE)
        req = FixtureOrderRequest.model_validate(state["request"])
        idem_key = str(state["idempotency_key"] or f"order:{req.request_id}")
        unit_price = str(state["approved_unit_price"])
        payload = {
            "request_id": req.request_id,
            "item_id": req.item_id,
            "quantity": req.quantity,
            "unit_price": unit_price,
        }
        digest = sha256_hex(payload)
        effect = ctx.record_side_effect(
            tool_name="commit_order",
            idempotency_key=idem_key,
            arguments=payload,
        )
        saga = SagaOrchestrator(run_id=ctx.run_id, clock=det_env.clock)

        def _commit_with_saga() -> dict[str, Any]:
            reserved_stock[req.item_id] = reserved_stock.get(req.item_id, 0) + req.quantity
            saga.register(
                "release_stock_reservation",
                lambda _k: reserved_stock.__setitem__(
                    req.item_id, max(0, reserved_stock.get(req.item_id, 0) - req.quantity)
                ),
            )
            if simulate_downstream_failure:
                raise RuntimeError("Downstream booking timeout")
            order_id = ctx.env.id_gen.next_id("ord")
            order = {"order_id": order_id, "committed": True, **payload}
            committed_orders[idem_key] = order
            return order

        try:
            order_res, was_duplicate = await outbox.execute_once(
                idempotency_key=idem_key,
                action_digest=digest,
                fn=_commit_with_saga,
            )
            effect_ledger.mark_committed(effect.effect_id, result_summary=order_res)
            return Command(
                update={
                    "order_result": {**order_res, "idempotent_replay": was_duplicate},
                    "audit_trail": [f"committed:{order_res['order_id']}:dup={was_duplicate}"],
                },
                goto=END,
            )
        except Exception as exc:  # noqa: BLE001
            compensated = await saga.compensate_all()
            saga_history.append(compensated)
            effect_ledger.mark_compensated(effect.effect_id)
            return Command(
                update={
                    "order_result": {
                        "committed": False,
                        "compensated_steps": compensated,
                        "error": str(exc),
                    },
                    "audit_trail": [f"saga_compensated:{','.join(compensated)}"],
                },
                goto=END,
            )

    graph = StateGraph(schema)
    graph.add_node("validate_and_guardrail", validate_and_guardrail)
    graph.add_node("research_and_verify", research_and_verify)
    graph.add_node("l2_approval_gate", l2_approval_gate)
    graph.add_node("commit_and_reconcile", commit_and_reconcile)
    graph.add_edge(START, "validate_and_guardrail")
    compiled = graph.compile(runtime=durable, env=det_env, effect_ledger=effect_ledger)

    return FixtureWorkflowHarness(
        compiled_graph=compiled,
        runtime=durable,
        outbox=outbox,
        effect_ledger=effect_ledger,
        control_plane=control_plane,
        budget_controller=budget_controller,
        observability=observability,
        receipt_verifier=receipt_verifier,
        approver_private_key=approver_priv,
        agent_private_key=agent_priv,
        env=det_env,
        catalog=catalog,
        reserved_stock=reserved_stock,
        committed_orders=committed_orders,
        saga_history=saga_history,
    )


async def run_test_l2_approval_roundtrip() -> dict[str, Any]:
    harness = build_test_approval_workflow()
    req = FixtureOrderRequest(
        request_id="req_test_001",
        tenant_id="tenant_default",
        account_name="Tenant Alpha",
        item_id="ITEM-100",
        quantity=400,
    )
    paused = await harness.compiled_graph.ainvoke(
        {
            "request": req.model_dump(mode="json"),
            "requested_unit_price": "210.00",
            "idempotency_key": "idem_test_l2_001",
        },
        thread_id="test_thread_1",
    )
    assert paused.pending_interrupt is not None
    ticket_id = str(paused.pending_interrupt["ticket_id"])
    approval_r, action_r = harness.sign_l2_receipt_pair(
        request_id=req.request_id,
        item_id=req.item_id,
        unit_price="210.00",
        idempotency_key="idem_test_l2_001",
    )
    completed = await harness.compiled_graph.aresume(
        ResumeCommand(
            ticket_id=ticket_id,
            decision=ApprovalDecisionType.APPROVE,
            approver_id="approver_1",
            edited_arguments={
                "unit_price": "210.00",
                "approval_receipt": approval_r.model_dump(mode="json"),
                "action_receipt": action_r.model_dump(mode="json"),
            },
        ),
        thread_id="test_thread_1",
    )
    return {
        "status": completed.status,
        "discount_pct": completed.state["discount_pct"],
        "research_brief": completed.state["research_brief"],
        "order_result": completed.state["order_result"],
        "exact_usd_spent": str(harness.budget_controller.settled_usd),
        "audit_trail": completed.state["audit_trail"],
    }
