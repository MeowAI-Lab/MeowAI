"""Wave 5 P2 capabilities, 7-slot strict onion stack, Option B RuntimeContext, and 4 mandatory fault drills."""

from __future__ import annotations

import json
from datetime import timedelta
from fractions import Fraction
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from meowcore.otel_exporter import OtlpHttpSpanExporter
from meowcore.sandbox_protocol import SandboxExecResult
from pydantic import BaseModel, ConfigDict

from meowflow.domain.errors import BudgetExceededError, LoopDetectedError, TransientInfraError
from meowflow.domain.models import (
    ApprovalDecisionType,
    Message,
    ModelResponse,
    Principal,
    StopReason,
    UsageMetrics,
)
from meowflow.domain.ports import DeterministicEnv, FrozenClock
from meowflow.domain.protocols import (
    OptimisticVersionedRecord,
    SandboxRuntimeProtocol,
    check_optimistic_version,
)
from meowflow.graph.durable.base import DurableExecutionBackend
from meowflow.graph.durable.dbos_pg import PostgresVectorStore, PsycopgDbosStore
from meowflow.graph.durable.sqlite_journal import SQLiteCheckpointer
from meowflow.graph.durable.temporal_adapter import TemporalLiveRuntimeBridge
from meowflow.graph.engine import END, START, NodeContext, RuntimeContext, StateGraph
from meowflow.graph.fencing import IdempotencyOutbox, SagaOrchestrator
from meowflow.graph.hitl import ResumeCommand
from meowflow.graph.state import LastValue, StateSchema, Topic
from meowflow.harness.bus import CapabilityBus
from meowflow.harness.capabilities import (
    ContextCompactionCapability,
    DoomLoopDetector,
    ExactBudgetAndLoopGuardCapability,
    ObservabilityCapability,
    OpaHttpPolicyAdapter,
    PerRunBudgetController,
    PolicyAction,
    PolicyAuthzCapability,
    PolicyDecision,
    ResilienceAndGatewayCapability,
    SecurityGuardrailCapability,
    ShellAstGuard,
    StructuredVerifierCapability,
)
from meowflow.harness.context import ResolvedRunOptions, RunContext
from meowflow.harness.loop import BoundedAgentLoop
from meowflow.testing import ScriptedLLM
from meowflow.transports.app import create_app
from meowflow.transports.service import MeowFlowService
from meowflow.transports.triggers import DurableStreamQueue
from meowflow.workspace.backends import CloudSandboxBackendAdapter


class _StructuredReport(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: str
    total: int


@pytest.mark.unit
async def test_seven_slot_strict_onion_order_and_real_otel_cost() -> None:
    otel = ObservabilityCapability()
    budget = ExactBudgetAndLoopGuardCapability()
    sec = SecurityGuardrailCapability()
    comp = ContextCompactionCapability()
    gw = ResilienceAndGatewayCapability(base_backoff_seconds=0.0)
    pol = PolicyAuthzCapability()
    ver = StructuredVerifierCapability()

    # Pass scrambled order; topological sort MUST lock exact 7-slot onion spine!
    bus = CapabilityBus([ver, pol, gw, comp, sec, budget, otel])
    assert bus.capability_ids == (
        "observability",
        "budget_and_loop",
        "security_guardrails",
        "context_compaction",
        "gateway_resilience",
        "policy_authz",
        "verifier_gate",
    )

    llm = ScriptedLLM(
        [
            ModelResponse(
                response_id="r1",
                model="frontier-default",
                provider="scripted",
                message=Message(message_id="m1", role="assistant", content="done"),
                stop_reason=StopReason.COMPLETED,
                usage=UsageMetrics(input_tokens=1000, output_tokens=500),
            )
        ]
    )
    loop = BoundedAgentLoop(llm=llm, bus=bus)
    ctx: RunContext[Any] = RunContext(
        run_id="run_onion",
        thread_id="th_onion",
        principal=Principal(tenant_id="t1", user_id="u1", roles=("admin",), scopes=("read", "write")),
        deps=None,
    )
    out = await loop.arun(user_input="check", ctx=ctx)
    assert out.stop_reason == StopReason.COMPLETED
    # OTel MUST receive real settled non-zero USD cost from Budget!
    assert otel.total_billed_usd > Fraction(0)

    # Export OTLP bridge pushes kept spans (cost > 0 / forced high sample rate)
    otel.tail_sampler.normal_sample_rate = 1.0
    posted: list[int] = []

    async def _otlp_handler(req: httpx.Request) -> httpx.Response:
        posted.append(len(req.content))
        return httpx.Response(200, json={"partialSuccess": {}})

    res = await otel.export_to_otlp(OtlpHttpSpanExporter(transport=httpx.MockTransport(_otlp_handler)))
    assert res["exported"] >= 1 and len(posted) == 1


@pytest.mark.unit
async def test_slot7_structured_verifier_response_format_and_read_after_write() -> None:
    db_state = {"committed_total": 42}

    def _raw_check(_ctx: RunContext[Any], _resp: ModelResponse, parsed: Any) -> tuple[bool, str, str]:
        if isinstance(parsed, _StructuredReport) and parsed.total != db_state["committed_total"]:
            return False, f"total={parsed.total} != db({db_state['committed_total']})", "Query authoritative total=42"
        return True, "", ""

    verifier = StructuredVerifierCapability(
        response_model=_StructuredReport,
        read_after_write_verifier=_raw_check,
        max_rework_turns=3,
    )
    llm = ScriptedLLM(
        [
            # Turn 1: bad JSON -> rejected + pruned
            ModelResponse(
                response_id="r1",
                model="frontier-default",
                provider="scripted",
                message=Message(message_id="m1", role="assistant", content="not json"),
                stop_reason=StopReason.COMPLETED,
                usage=UsageMetrics(input_tokens=50, output_tokens=10),
            ),
            # Turn 2: valid JSON, wrong total vs authoritative DB -> rejected + pruned
            ModelResponse(
                response_id="r2",
                model="frontier-default",
                provider="scripted",
                message=Message(message_id="m2", role="assistant", content='{"status":"ok","total":99}'),
                stop_reason=StopReason.COMPLETED,
                usage=UsageMetrics(input_tokens=50, output_tokens=10),
            ),
            # Turn 3: exact match!
            ModelResponse(
                response_id="r3",
                model="frontier-default",
                provider="scripted",
                message=Message(message_id="m3", role="assistant", content='{"status":"ok","total":42}'),
                stop_reason=StopReason.COMPLETED,
                usage=UsageMetrics(input_tokens=50, output_tokens=10),
            ),
        ]
    )
    loop = BoundedAgentLoop(llm=llm, bus=CapabilityBus([verifier]))
    ctx: RunContext[Any] = RunContext(
        run_id="r_ver",
        thread_id="t_ver",
        principal=Principal(tenant_id="t1", user_id="u1"),
        deps=None,
        options=ResolvedRunOptions(max_steps=5),
    )
    outcome = await loop.arun(user_input="emit report", ctx=ctx, response_format=_StructuredReport)
    assert outcome.stop_reason == StopReason.COMPLETED
    assert isinstance(outcome.parsed_output, _StructuredReport)
    assert outcome.parsed_output.total == 42
    # Failed drafts m1 and m2 were pruned from messages to avoid reflection inflation!
    msg_ids = [m.message_id for m in outcome.messages]
    assert "m1" not in msg_ids and "m2" not in msg_ids and "m3" in msg_ids


@pytest.mark.unit
async def test_option_b_runtime_context_defer_node_pg16_protocol_opa_http_and_sandbox(tmp_path: Path) -> None:
    # 1. RuntimeContext + defer=True fan-in node + TemporalLiveRuntimeBridge binding
    stream_log: list[tuple[str, dict[str, Any]]] = []
    schema = StateSchema([Topic("order", accumulate=True)])
    g = StateGraph(schema)

    async def _branch_a(_s: dict[str, Any], ctx: NodeContext) -> dict[str, Any]:
        ctx.heartbeat("a_50pct")
        assert ctx.runtime_context is not None and ctx.runtime_context.tenant_id == "tenant_rt"
        return {"order": ["a"]}

    async def _branch_b(_s: dict[str, Any], _ctx: NodeContext) -> dict[str, Any]:
        return {"order": ["b"]}

    async def _fan_in(_s: dict[str, Any], _ctx: NodeContext) -> dict[str, Any]:
        return {"order": ["fan_in"]}

    g.add_node("a", _branch_a)
    g.add_node("b", _branch_b)
    g.add_node("fan_in", _fan_in, defer=True)
    g.add_edge(START, "a")
    g.add_edge(START, "b")
    g.add_edge("a", "fan_in")
    g.add_edge("b", "fan_in")
    g.add_edge("fan_in", END)
    compiled = g.compile()

    rt_ctx = RuntimeContext(
        tenant_id="tenant_rt",
        stream_writer=lambda ev, p: stream_log.append((ev, p)),
    )
    res = await compiled.ainvoke({}, thread_id="th_defer", runtime_context=rt_ctx)
    assert res.status == "completed"
    assert res.state["order"][-1] == "fan_in"
    assert any(ev == "node_heartbeat" for ev, _ in stream_log)
    t_binding = compiled.bind_temporal_bridge(TemporalLiveRuntimeBridge())
    assert t_binding["topology_hash"] == compiled.topology_hash

    # 2. PsycopgDbosStore satisfies full DurableExecutionBackend Protocol & PostgresVectorStore enforces tenant isolation
    pg_store = PsycopgDbosStore("postgresql://localhost/test")
    assert isinstance(pg_store, DurableExecutionBackend)
    vec = PostgresVectorStore()
    await vec.put(verified_tenant_id="t_a", namespace="mem", key="k1", value={"secret": "A"}, embedding=(1.0, 0.0))
    await vec.put(verified_tenant_id="t_b", namespace="mem", key="k2", value={"secret": "B"}, embedding=(1.0, 0.0))
    hits_a = await vec.search(verified_tenant_id="t_a", namespace="mem", query_embedding=(1.0, 0.0))
    assert len(hits_a) == 1 and hits_a[0]["value"]["secret"] == "A"

    # 3. OpaHttpPolicyAdapter real httpx transport + ShellAstGuard tightening destructive git
    async def _opa_handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        allow = body["input"]["tool_name"] != "wire_transfer"
        return httpx.Response(200, json={"result": {"action": "allow" if allow else "deny", "rule_id": "OPA_REGO"}})

    opa = OpaHttpPolicyAdapter(mode="enforce", http_transport=httpx.MockTransport(_opa_handler))
    ctx: RunContext[Any] = RunContext(run_id="r", thread_id="t", principal=Principal(tenant_id="t1", user_id="u1"), deps=None)
    dec = await opa.evaluate_with_local(
        ctx=ctx,
        local_decision=PolicyDecision(action=PolicyAction.ALLOW, rule_id="L", reason="ok"),
        opa_input={"tool_name": "wire_transfer"},
    )
    assert dec.action == PolicyAction.DENY and dec.rule_id == "OPA_REGO"
    assert ShellAstGuard().inspect_command("git reset --hard HEAD~1").action == PolicyAction.DENY

    # 4. SandboxRuntimeProtocol.export_artifact + CloudSandboxBackendAdapter (E2B/Modal/Docker bridge)
    (tmp_path / "artifact.txt").write_bytes(b"hello-artifact")

    class _FakeCloudProvider:
        backend_name = "e2b_cloud"

        def __init__(self) -> None:
            self.closed = False

        async def reset(self) -> dict[str, Any]:
            return {"status": "ready"}

        async def close(self) -> None:
            self.closed = True

        async def exec(self, command: str, *, timeout_seconds: float = 30.0) -> SandboxExecResult:
            del timeout_seconds
            return SandboxExecResult(exit_code=0, stdout=command, stderr="")

        async def export_artifact(self, path: str) -> bytes:
            return (tmp_path / path).read_bytes()

    fake_cloud = _FakeCloudProvider()
    adapter = CloudSandboxBackendAdapter(fake_cloud)
    assert isinstance(adapter, SandboxRuntimeProtocol)
    async with adapter:
        assert await adapter.export_artifact("artifact.txt") == b"hello-artifact"
    assert fake_cloud.closed is True


@pytest.mark.unit
async def test_four_mandatory_fault_drills(tmp_path: Path) -> None:
    # --- Drill 1: Interrupt + Process Restart -> prior node 0 reruns, downstream idempotent write strictly 1x ---
    db_file = tmp_path / "drill1.db"
    counts = {"step1": 0, "write": 0}
    outbox = IdempotencyOutbox()

    def _build_graph() -> Any:
        schema = StateSchema([LastValue("approved", False), LastValue("written", False)])
        g = StateGraph(schema)

        async def _s1(_s: dict[str, Any], _ctx: NodeContext) -> dict[str, Any]:
            counts["step1"] += 1
            return {}

        async def _gate(_s: dict[str, Any], ctx: NodeContext) -> dict[str, Any]:
            cmd = ctx.interrupt({"action": "commit_ledger"})
            return {"approved": cmd.decision == ApprovalDecisionType.APPROVE}

        async def _write(s: dict[str, Any], ctx: NodeContext) -> dict[str, Any]:
            if not s["approved"]:
                return {"written": False}

            def _do_write() -> dict[str, Any]:
                counts["write"] += 1
                return {"ok": True}

            await outbox.execute_once(idempotency_key=f"{ctx.thread_id}:commit", action_digest="d1", fn=_do_write)
            # Duplicate call with same key must NOT increment counts["write"]!
            await outbox.execute_once(idempotency_key=f"{ctx.thread_id}:commit", action_digest="d1", fn=_do_write)
            return {"written": True}

        g.add_node("s1", _s1)
        g.add_node("gate", _gate)
        g.add_node("write", _write)
        g.add_edge(START, "s1")
        g.add_edge("s1", "gate")
        g.add_edge("gate", "write")
        g.add_edge("write", END)
        return g.compile(runtime=SQLiteCheckpointer(db_file))

    g1 = _build_graph()
    r_int = await g1.ainvoke({}, thread_id="th_drill1")
    assert r_int.status == "interrupted" and counts["step1"] == 1
    assert r_int.pending_interrupt is not None
    # Simulate process restart with fresh graph instance on same disk SQLite DB
    g2 = _build_graph()
    r_done = await g2.aresume(
        ResumeCommand(ticket_id=str(r_int.pending_interrupt["ticket_id"]), decision=ApprovalDecisionType.APPROVE),
        thread_id="th_drill1",
    )
    assert r_done.status == "completed" and r_done.state["written"] is True
    assert counts["step1"] == 1 and counts["write"] == 1

    # --- Drill 2: TOCTOU / Optimistic Version Conflict during approval pause ---
    entity = OptimisticVersionedRecord(entity_id="rec_1", version=2, payload={"amount": 200})
    conflict = check_optimistic_version(record=entity, expected_version=1)
    assert conflict is not None and conflict.ok is False and conflict.error_code == "CONFLICT"

    # --- Drill 3: Alternating A-B-A-B-A-B Doom-Loop & Provider Timeout -> Fraction Budget Fail-Closed Lock ---
    det = DoomLoopDetector(soft_repeat_threshold=2, hard_repeat_threshold=4)
    det.observe_tool_call(tool_name="read_a", arguments={"id": 1}, is_error=False)
    det.observe_tool_call(tool_name="read_b", arguments={"id": 2}, is_error=False)
    det.observe_tool_call(tool_name="read_a", arguments={"id": 1}, is_error=False)
    warn = det.observe_tool_call(tool_name="read_b", arguments={"id": 2}, is_error=False)
    assert warn is not None and "Alternating" in warn
    det.observe_tool_call(tool_name="read_a", arguments={"id": 1}, is_error=False)
    with pytest.raises(LoopDetectedError):
        det.observe_tool_call(tool_name="read_b", arguments={"id": 2}, is_error=False)

    ctrl = PerRunBudgetController(max_cost_usd=Fraction(1, 1))
    b_cap = ExactBudgetAndLoopGuardCapability(controller=ctrl)
    failing_llm = ScriptedLLM([TransientInfraError("timeout", status_code=504)])
    b_loop = BoundedAgentLoop(llm=failing_llm, bus=CapabilityBus([b_cap]))
    b_ctx: RunContext[Any] = RunContext(run_id="r_lock", thread_id="t_lock", principal=Principal(tenant_id="t1", user_id="u1"), deps=None)
    with pytest.raises(TransientInfraError):
        await b_loop.arun(user_input="fail", ctx=b_ctx)
    assert ctrl.blocked is True and ctrl.locked_hold_usd > Fraction(0)
    with pytest.raises(BudgetExceededError):
        ctrl.check_4d_limits()

    # --- Drill 4: External downstream write failure -> LIFO Idempotent Saga compensation ---
    comp_order: list[str] = []
    saga = SagaOrchestrator(run_id="run_saga_drill")
    saga.register("reserve_inventory", lambda _k: comp_order.append("comp_inventory") or None)
    saga.register("lock_credit", lambda _k: comp_order.append("comp_credit") or None)
    await saga.compensate_all()
    assert comp_order == ["comp_credit", "comp_inventory"]


@pytest.mark.unit
async def test_hybrid_api_triggers_sla_shadow_canary_and_redis_streams() -> None:
    clock = FrozenClock()
    svc = MeowFlowService(env=DeterministicEnv(clock=clock))
    assert svc.capability_bus.capability_ids[0] == "observability"
    assert svc.capability_bus.capability_ids[-1] == "verifier_gate"
    assert svc.release_bundle().service == "MeowFlow"
    assert svc.is_sticky_canary_tenant("tenant_x", rollout_pct=100) is True
    assert svc.is_sticky_canary_tenant("tenant_x", rollout_pct=0) is False

    # Read-only shadow blocks write side effects
    p_rec, shadow_info = await svc.run_readonly_shadow_workflow(
        principal=Principal(tenant_id="tenant_default", user_id="alice", roles=("sales",), scopes=("read", "write")),
        query="hello shadow",
        shadow_graph=svc._workflow_graph,
        shadow_has_write_side_effects=True,
    )
    assert p_rec.status == "completed"
    assert shadow_info["shadow_executed"] is False

    app = create_app(svc)
    headers = {"Authorization": "Bearer dev-sales-token"}
    with TestClient(app) as client:
        r_wf = client.post("/api/workflows/default/runs", json={"query": "named workflow run"}, headers=headers)
        assert r_wf.status_code == 200
        run_id = r_wf.json()["run_id"]

        r_sse = client.get(f"/v1/runs/{run_id}/stream?stream_mode=messages", headers=headers)
        assert r_sse.status_code == 200
        assert "token_delta" in r_sse.text

        # Webhook HMAC trigger + dedup
        raw_body = b'{"event":"ticket_created"}'
        sig = svc.webhook_verifier.sign(raw_body)
        wh_headers = {
            "X-MeowFlow-Signature": sig,
            "X-MeowFlow-Turn-Id": "t1",
            "X-MeowFlow-Call-Id": "c1",
        }
        assert client.post("/v1/triggers/webhook", content=raw_body, headers=wh_headers).json()["accepted"] is True
        assert client.post("/v1/triggers/webhook", content=raw_body, headers=wh_headers).json()["deduplicated"] is True

        # Cron dual guard (dry_run ok, L2 denied)
        assert client.post("/v1/triggers/cron", json={"job_id": "nightly", "tier": "L0_READ", "dry_run": True}, headers=headers).status_code == 200
        assert client.post("/v1/triggers/cron", json={"job_id": "bad", "tier": "L2_HIGH_RISK_WRITE", "dry_run": True}, headers=headers).status_code == 403

        # SLA timer auto-cancels pending HITL interrupt at T+24h Fail-Closed
        r_hitl = client.post("/v1/runs", json={"query": "requires_approval high risk"}, headers=headers)
        assert r_hitl.json()["status"] == "interrupted"
        hitl_id = r_hitl.json()["run_id"]
        clock.advance(timedelta(hours=25).total_seconds())
        sla_actions = svc.evaluate_sla_timers()
        assert any(a["action"] == "fail_closed_cancel" for a in sla_actions)
        assert svc._runs[hitl_id].status == "aborted"

    # DurableStreamQueue async Redis Streams mock
    class _FakeRedis:
        def __init__(self) -> None:
            self.streams: dict[str, list[tuple[str, dict[str, str]]]] = {}
            self.acked: list[str] = []

        async def xgroup_create(self, *_args: Any, **_kwargs: Any) -> None:
            return None

        async def xadd(self, stream: str, fields: dict[str, str]) -> str:
            eid = f"{len(self.streams.get(stream, [])) + 1}-0"
            self.streams.setdefault(stream, []).append((eid, fields))
            return eid

        async def xreadgroup(self, *_args: Any, **_kwargs: Any) -> list[Any]:
            return [("meowflow:events", list(self.streams.get("meowflow:events", [])))]

        async def xack(self, _stream: str, _group: str, entry_id: str) -> int:
            self.acked.append(entry_id)
            return 1

    fake_r = _FakeRedis()
    q = DurableStreamQueue(redis_client=fake_r)
    await q.ensure_redis_group()
    assert await q.apublish(event_id="e1", payload={"x": 1}) == "1-0"
    msgs = await q.aread_group()
    assert len(msgs) == 1 and msgs[0].event_id == "e1"
    await q.aack(event_id="e1", redis_entry_id="1-0")
    assert fake_r.acked == ["1-0"]
