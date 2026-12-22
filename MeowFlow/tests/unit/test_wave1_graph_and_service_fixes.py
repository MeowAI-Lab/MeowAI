"""Wave 1 Tests for MeowFlow: 6 Graph/Fencing Correctness Bugs + Real StateGraph REST Service."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx
import pytest

from meowflow.domain.errors import WorkflowBlockedError
from meowflow.domain.models import ApprovalDecisionType
from meowflow.domain.ports import DeterministicEnv, FrozenClock
from meowflow.graph.durable import SQLiteCheckpointer
from meowflow.graph.engine import (
    END,
    START,
    Command,
    DoubleTextingStrategy,
    InterruptSignal,
    NodeContext,
    ResumeCommand,
    Send,
    StateGraph,
)
from meowflow.graph.fencing import GenerationFence, IdempotencyOutbox
from meowflow.graph.state import LastValue, StateSchema, Topic
from meowflow.transports.app import create_app


async def test_flow01_parallel_interrupt_preserves_sibling_writes() -> None:
    schema = StateSchema([Topic("log", accumulate=True), LastValue("done", False)])
    g = StateGraph(schema)

    def branch_ok(_state: dict[str, Any], _ctx: NodeContext) -> dict[str, Any]:
        return {"log": ["sibling_written"]}

    def branch_gate(_state: dict[str, Any], ctx: NodeContext) -> dict[str, Any]:
        if ctx.resume_command is None:
            raise InterruptSignal(ticket_id="tkt_par_1", action_digest="dig_1", payload={"k": "v"})
        return {"log": [f"gate_{ctx.resume_command.decision.value}"]}

    def finalize(state: dict[str, Any], _ctx: NodeContext) -> dict[str, Any]:
        return {"done": True, "log": [f"final_count={len(state['log'])}"]}

    g.add_node("branch_ok", branch_ok)
    g.add_node("branch_gate", branch_gate)
    g.add_node("finalize", finalize)
    g.add_edge(START, "branch_ok")
    g.add_edge(START, "branch_gate")
    g.add_edge("branch_ok", "finalize")
    g.add_edge("branch_gate", "finalize")
    g.add_edge("finalize", END)

    compiled = g.compile(env=DeterministicEnv.deterministic(namespace="flow01"))
    r1 = await compiled.ainvoke({}, thread_id="th_par_1")
    assert r1.status == "interrupted"
    assert "sibling_written" in r1.state["log"]

    r2 = await compiled.aresume(
        ResumeCommand(ticket_id="tkt_par_1", decision=ApprovalDecisionType.APPROVE, approver_id="adm"),
        thread_id="th_par_1",
    )
    assert r2.status == "completed"
    assert "sibling_written" in r2.state["log"]
    assert "gate_approve" in r2.state["log"]
    assert r2.state["done"] is True


async def test_flow02_crash_recovery_preserves_send_payload_and_cached_gotos() -> None:
    schema = StateSchema([Topic("items", accumulate=True), LastValue("stage", "")])
    g = StateGraph(schema)
    crash_once = {"armed": True}

    def fan_out(_state: dict[str, Any], _ctx: NodeContext) -> Command:
        return Command(
            update={"stage": "fanned"},
            goto=[
                Send(node="worker", payload={"item": "A"}, task_id="send_A"),
                Send(node="worker", payload={"item": "B"}, task_id="send_B"),
            ],
        )

    def worker(_state: dict[str, Any], ctx: NodeContext) -> Command:
        assert ctx.send_payload is not None, "Send payload lost on recovery!"
        item = str(ctx.send_payload["item"])
        if item == "B" and crash_once["armed"]:
            crash_once["armed"] = False
            raise RuntimeError("Simulated crash on branch B")
        return Command(update={"items": [item]}, goto="sink")

    def sink(state: dict[str, Any], _ctx: NodeContext) -> dict[str, Any]:
        return {"stage": f"sink:{','.join(sorted(state['items']))}"}

    g.add_node("fan_out", fan_out)
    g.add_node("worker", worker)
    g.add_node("sink", sink)
    g.add_edge(START, "fan_out")
    g.add_edge("sink", END)

    env = DeterministicEnv.deterministic(namespace="flow02")
    rt = SQLiteCheckpointer(":memory:", clock=env.clock)
    compiled = g.compile(runtime=rt, env=env)

    with pytest.raises(RuntimeError, match="Simulated crash"):
        await compiled.ainvoke({}, thread_id="th_send_1")

    # Recovering from checkpoint MUST preserve Send payloads AND cached goto="sink" from branch A!
    recovered = await compiled.ainvoke({}, thread_id="th_send_1")
    assert recovered.status == "completed"
    assert sorted(recovered.state["items"]) == ["A", "B"]
    assert recovered.state["stage"] == "sink:A,B"


async def test_flow03_subgraph_interrupt_propagates_and_resumes() -> None:
    child_schema = StateSchema([LastValue("val", ""), LastValue("child_done", False)])
    cg = StateGraph(child_schema)

    def child_gate(state: dict[str, Any], ctx: NodeContext) -> dict[str, Any]:
        if ctx.resume_command is None:
            raise InterruptSignal(ticket_id="tkt_sub_1", action_digest="sub_dig", payload={"v": state["val"]})
        return {"child_done": True, "val": f"{state['val']}:{ctx.resume_command.decision.value}"}

    cg.add_node("child_gate", child_gate)
    cg.add_edge(START, "child_gate")
    cg.add_edge("child_gate", END)
    env = DeterministicEnv.deterministic(namespace="flow03")
    child_compiled = cg.compile(env=env)

    parent_schema = StateSchema([LastValue("input_val", ""), LastValue("output_val", "")])
    pg = StateGraph(parent_schema)
    pg.add_subgraph(
        "nested",
        child_compiled,
        input_mapper=lambda s: {"val": s["input_val"]},
        output_mapper=lambda _p, c: {"output_val": c["val"]},
    )
    pg.add_edge(START, "nested")
    pg.add_edge("nested", END)
    parent_compiled = pg.compile(env=env)

    r1 = await parent_compiled.ainvoke({"input_val": "hello"}, thread_id="th_sub_parent")
    assert r1.status == "interrupted"
    assert r1.pending_interrupt is not None and r1.pending_interrupt["ticket_id"] == "tkt_sub_1"

    r2 = await parent_compiled.aresume(
        ResumeCommand(ticket_id="tkt_sub_1", decision=ApprovalDecisionType.APPROVE, approver_id="adm"),
        thread_id="th_sub_parent",
    )
    assert r2.status == "completed"
    assert r2.state["output_val"] == "hello:approve"


async def test_flow05_double_texting_reject_is_atomic_and_flow06_fence_expiry_and_outbox_race() -> None:
    # FLOW-05: Concurrent REJECT race
    schema = StateSchema([LastValue("val", "")])
    g = StateGraph(schema)
    started = asyncio.Event()
    release = asyncio.Event()

    async def slow_node(state: dict[str, Any], _ctx: NodeContext) -> dict[str, Any]:
        started.set()
        await release.wait()
        return {"val": f"ok:{state['val']}"}

    g.add_node("slow", slow_node)
    g.add_edge(START, "slow")
    g.add_edge("slow", END)
    compiled = g.compile(env=DeterministicEnv.deterministic(namespace="flow05"))

    t1 = asyncio.create_task(
        compiled.ainvoke({"val": "1"}, thread_id="th_race", double_texting=DoubleTextingStrategy.REJECT)
    )
    await started.wait()
    with pytest.raises(WorkflowBlockedError, match="Double texting rejected"):
        await compiled.ainvoke({"val": "2"}, thread_id="th_race", double_texting=DoubleTextingStrategy.REJECT)
    release.set()
    res1 = await t1
    assert res1.state["val"] == "ok:1"

    # FLOW-06: Expired generation lease rejected by assert_valid
    clock = FrozenClock()
    fence = GenerationFence(clock=clock, lease_ttl_seconds=10.0)
    gen = fence.acquire(thread_id="th_lease", owner_id="w1")
    fence.assert_valid(thread_id="th_lease", owner_id="w1", generation=gen)
    clock.advance(15.0)
    with pytest.raises(WorkflowBlockedError, match="Expired generation lease"):
        fence.assert_valid(thread_id="th_lease", owner_id="w1", generation=gen)

    # A-05: IdempotencyOutbox executes fn() at most once under concurrent identical keys
    outbox = IdempotencyOutbox(clock=clock)
    calls = {"count": 0}

    async def _slow_side_effect() -> dict[str, Any]:
        calls["count"] += 1
        await asyncio.sleep(0.05)
        return {"order_id": "ord_1"}

    r_a, r_b = await asyncio.gather(
        outbox.execute_once(idempotency_key="k1", action_digest="d1", fn=_slow_side_effect),
        outbox.execute_once(idempotency_key="k1", action_digest="d1", fn=_slow_side_effect),
    )
    assert calls["count"] == 1
    assert {r_a[1], r_b[1]} == {False, True}


async def test_w1_03_meowflow_rest_drives_real_stategraph_and_hitl_resume() -> None:
    app = create_app()
    headers = {"Authorization": "Bearer dev-sales-token"}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as client:
        # Non-approval run executes intake -> execute -> END
        r1 = await client.post("/v1/runs", json={"query": "summarize status"}, headers=headers)
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["status"] == "completed"
        assert d1["checkpoint_id"] is not None
        assert "intake" in d1["executed_nodes"] and "execute:local" in d1["executed_nodes"]

        # Approval run interrupts at approval_gate & resumes cleanly via POST /v1/runs/{run_id}/resume
        r2 = await client.post("/v1/runs", json={"query": "请发起审批更新配置"}, headers=headers)
        assert r2.status_code == 200
        d2 = r2.json()
        assert d2["status"] == "interrupted"
        assert d2["pending_interrupt"] is not None
        ticket_id = d2["pending_interrupt"]["ticket_id"]

        # Self-approval / non-approver must be blocked (SoD + RBAC); distinct admin/approver succeeds!
        r_self = await client.post(
            f"/v1/runs/{d2['run_id']}/resume",
            json={"ticket_id": ticket_id, "decision": "approved", "reason": "self"},
            headers=headers,
        )
        assert r_self.status_code == 403

        admin_headers = {"Authorization": "Bearer dev-admin-token"}
        r3 = await client.post(
            f"/v1/runs/{d2['run_id']}/resume",
            json={"ticket_id": ticket_id, "decision": "approved", "reason": "LGTM"},
            headers=admin_headers,
        )
        assert r3.status_code == 200
        d3 = r3.json()
        assert d3["status"] == "completed"
        assert "approval_gate:approve" in d3["executed_nodes"]
