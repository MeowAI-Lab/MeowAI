"""Phase 1 unit tests: State Channels, Pregel Graph, HITL, Crash Recovery, Fencing, Saga & SLA."""

from __future__ import annotations

import asyncio
import operator
from pathlib import Path
from typing import Any

import pytest

from meowflow.domain import (
    ApprovalIndeterminateError,
    DeterministicEnv,
    FrozenClock,
    WorkflowBlockedError,
)
from meowflow.graph import (
    DBOS_PG16_SCHEMA_SQL,
    END,
    START,
    AnyValue,
    BinaryOperatorAggregate,
    BlobOffloadStore,
    ChannelConflictError,
    Command,
    DBOSPostgresRuntime,
    DeltaChannel,
    DoubleTextingStrategy,
    EffectLedger,
    EphemeralValue,
    GenerationFence,
    IdempotencyOutbox,
    LastValue,
    MessageLogChannel,
    NamedBarrierValue,
    NodeContext,
    Overwrite,
    RemoveItem,
    SagaOrchestrator,
    Send,
    SlaAction,
    SlaTimerEvaluator,
    SQLiteCheckpointer,
    StateGraph,
    StateSchema,
    TemporalDurableRuntime,
    Topic,
    UntrackedValue,
    WorkflowJournal,
    ZeroSideEffectGateViolationError,
    journal_entry_key,
    pg_advisory_lock_key,
    step,
    workflow,
)


@pytest.mark.unit
def test_all_nine_channels_and_blob_offload() -> None:
    offload = BlobOffloadStore(threshold_bytes=64)
    schema = StateSchema(
        [
            LastValue("status", "init"),
            AnyValue("hint", ""),
            BinaryOperatorAggregate("total", operator.add, lambda: 0),
            EphemeralValue("flash", None),
            UntrackedValue("secret_handle", "volatile"),
            Topic("events", accumulate=True),
            NamedBarrierValue("fan_in", {"branch_a", "branch_b"}),
            MessageLogChannel("messages"),
            DeltaChannel("audit_log", snapshot_frequency=2),
        ],
        offload_store=offload,
    )
    st = schema.initial_state()

    with pytest.raises(ChannelConflictError):
        schema.apply_writes(st, {"status": ["a", "b"]})

    st = schema.apply_writes(
        st,
        {
            "status": ["running"],
            "hint": ["h1", "h2"],
            "total": [10, 25],
            "flash": ["once"],
            "secret_handle": ["ephemeral_token"],
            "events": ["e1", "e2"],
            "fan_in": ["branch_a"],
            "messages": [
                {"id": "m1", "text": "hello"},
                {"id": "m2", "text": "remove me"},
            ],
            "audit_log": ["a1"],
        },
    )
    assert st["status"] == "running"
    assert st["hint"] == "h2"
    assert st["total"] == 35
    assert st["fan_in"]["ready"] is False

    # Overwrite escape hatch + RemoveItem + barrier completion + ephemeral reset
    st = schema.apply_writes(
        st,
        {
            "total": [Overwrite(100)],
            "fan_in": ["branch_b"],
            "messages": [RemoveItem("m2"), {"id": "m1", "text": "updated"}],
            "hint": ["X" * 120],
        },
    )
    assert st["total"] == 100
    assert st["fan_in"]["ready"] is True
    assert st["messages"] == [{"id": "m1", "text": "updated"}]

    persisted = schema.serialize_for_checkpoint(st)
    assert "secret_handle" not in persisted  # UntrackedValue excluded
    assert persisted["hint"]["__meowflow_offload__"] is True
    restored = schema.restore_from_checkpoint(persisted)
    assert restored["hint"] == "X" * 120

    after_step = schema.finalize_superstep(st)
    assert after_step["flash"] is None
    assert after_step["fan_in"]["ready"] is False


@pytest.mark.unit
async def test_functional_workflow_send_fanout_and_subgraph() -> None:
    env = DeterministicEnv.deterministic(namespace="fanout")

    # 1. Functional @workflow / @step
    wf_schema = StateSchema([LastValue("val", 1)])

    @step("double")
    def double_step(state: dict[str, Any], ctx: NodeContext) -> dict[str, Any]:
        del ctx
        return {"val": state["val"] * 2}

    @step("add_ten")
    def add_ten_step(state: dict[str, Any], ctx: NodeContext) -> dict[str, Any]:
        del ctx
        return {"val": state["val"] + 10}

    sub_compiled = workflow([double_step, add_ten_step], schema=wf_schema, env=env)

    # 2. Parent graph with Send() Map-Reduce fan-out + Subgraph isolation
    parent_schema = StateSchema(
        [
            LastValue("skus", []),
            BinaryOperatorAggregate("scores", operator.add, list),
            LastValue("sub_output", 0),
        ]
    )

    def dispatcher(state: dict[str, Any], ctx: NodeContext) -> Command:
        del ctx
        sends = [
            Send("score_sku", {"sku": sku}, task_id=f"exec_{sku}")
            for sku in state["skus"]
        ]
        return Command(goto=sends)

    def score_sku(state: dict[str, Any], ctx: NodeContext) -> dict[str, Any]:
        del state
        assert ctx.send_payload is not None
        sku = str(ctx.send_payload["sku"])
        ctx.emit_event("scored", {"sku": sku})
        return {"scores": [{"executor_id": ctx.task_id, "sku": sku}]}

    parent = StateGraph(parent_schema)
    parent.add_node("dispatcher", dispatcher)
    parent.add_node("score_sku", score_sku)
    parent.add_subgraph(
        "calc_sub",
        sub_compiled,
        input_mapper=lambda s: {"val": len(s["scores"])},
        output_mapper=lambda s, sub: {"sub_output": sub["val"]},
    )
    parent.add_edge(START, "dispatcher")
    parent.add_edge("score_sku", "calc_sub")
    parent.add_edge("calc_sub", END)
    compiled = parent.compile(env=env)

    res = await compiled.ainvoke(
        {"skus": ["ITEM-100", "ITEM-200"]},
        thread_id="parent_1",
    )
    assert res.status == "completed"
    assert len(res.state["scores"]) == 2
    assert {s["executor_id"] for s in res.state["scores"]} == {
        "exec_ITEM-100",
        "exec_ITEM-200",
    }
    # Verify streaming events carry explicit executor_id attribution (never list index)
    scored_evts = [e for e in res.events if e.event_type == "scored"]
    assert {e.payload["executor_id"] for e in scored_evts} == {
        "exec_ITEM-100",
        "exec_ITEM-200",
    }
    assert res.state["sub_output"] == 14  # 2 * 2 + 10


@pytest.mark.unit
async def test_interrupt_forbids_prior_side_effect_in_gate_node() -> None:
    env = DeterministicEnv.deterministic(namespace="gate")
    schema = StateSchema([LastValue("x", 0)])

    def bad_gate_node(state: dict[str, Any], ctx: NodeContext) -> dict[str, Any]:
        ctx.record_side_effect(
            tool_name="charge_card",
            idempotency_key="idem_bad_1",
            arguments={"amount": 100},
        )
        # Violates zero-side-effect gate invariant!
        ctx.interrupt({"confirm": True})
        return state

    g = StateGraph(schema)
    g.add_node("bad_gate", bad_gate_node)
    g.add_edge(START, "bad_gate")
    g.add_edge("bad_gate", END)
    compiled = g.compile(env=env)

    with pytest.raises(ZeroSideEffectGateViolationError):
        await compiled.ainvoke({}, thread_id="bad_t1")


@pytest.mark.unit
async def test_mid_superstep_crash_skips_completed_branch_via_put_writes() -> None:
    env = DeterministicEnv.deterministic(namespace="crash")
    runtime = SQLiteCheckpointer(":memory:", clock=env.clock)
    branch_a_runs = 0
    branch_b_runs = 0
    fail_b_once = True

    schema = StateSchema([BinaryOperatorAggregate("done", operator.add, list)])

    def branch_a(state: dict[str, Any], ctx: NodeContext) -> dict[str, Any]:
        nonlocal branch_a_runs
        del state, ctx
        branch_a_runs += 1
        return {"done": ["A"]}

    def branch_b(state: dict[str, Any], ctx: NodeContext) -> dict[str, Any]:
        nonlocal branch_b_runs, fail_b_once
        del state, ctx
        branch_b_runs += 1
        if fail_b_once:
            fail_b_once = False
            raise RuntimeError("transient worker crash in branch B")
        return {"done": ["B"]}

    g = StateGraph(schema)
    g.add_node("branch_a", branch_a)
    g.add_node("branch_b", branch_b)
    g.add_edge(START, "branch_a")
    g.add_edge(START, "branch_b")
    g.add_edge("branch_a", END)
    g.add_edge("branch_b", END)
    compiled = g.compile(runtime=runtime, env=env)

    with pytest.raises(RuntimeError, match="transient worker crash"):
        await compiled.ainvoke({}, thread_id="crash_t1")
    assert branch_a_runs == 1
    assert branch_b_runs == 1

    # Re-invoke recovers from checkpoint and SKIPS branch_a via persisted put_writes!
    recovered = await compiled.ainvoke({}, thread_id="crash_t1")
    assert recovered.status == "completed"
    assert sorted(recovered.state["done"]) == ["A", "B"]
    assert branch_a_runs == 1  # NOT re-executed!
    assert branch_b_runs == 2
    runtime.close()


@pytest.mark.unit
async def test_time_travel_topology_drift_and_delta_channel_reconstruction() -> None:
    env = DeterministicEnv.deterministic(namespace="tt")
    runtime = SQLiteCheckpointer(":memory:", clock=env.clock)
    schema = StateSchema([LastValue("step_n", 0), DeltaChannel("trail", snapshot_frequency=2)])

    def n1(state: dict[str, Any], ctx: NodeContext) -> dict[str, Any]:
        del ctx
        return {"step_n": state["step_n"] + 1, "trail": ["n1"]}

    def n2(state: dict[str, Any], ctx: NodeContext) -> dict[str, Any]:
        del ctx
        return {"step_n": state["step_n"] + 1, "trail": ["n2"]}

    def n3(state: dict[str, Any], ctx: NodeContext) -> dict[str, Any]:
        del ctx
        return {"step_n": state["step_n"] + 1, "trail": ["n3"]}

    g = StateGraph(schema)
    g.add_node("n1", n1).add_node("n2", n2).add_node("n3", n3)
    g.add_edge(START, "n1").add_edge("n1", "n2").add_edge("n2", "n3").add_edge("n3", END)
    compiled = g.compile(runtime=runtime, env=env)

    res = await compiled.ainvoke({}, thread_id="tt_1")
    assert res.state["trail"] == ["n1", "n2", "n3"]
    history = await runtime.list_history(thread_id="tt_1")
    # Step 1 checkpoint stored lightweight __delta_ref__ (since snapshot_frequency=2)
    step1_cp = next(cp for cp in history if cp.step == 1)
    assert step1_cp.state["trail"]["__delta_ref__"] is True

    # Time-travel back to step 1 and patch state
    replayed = await compiled.atime_travel(
        thread_id="tt_1",
        checkpoint_id=step1_cp.checkpoint_id,
        state_patch={"step_n": 10},
    )
    assert replayed.status == "completed"
    assert replayed.state["step_n"] == 12
    assert replayed.state["trail"] == ["n1", "n2", "n3"]

    # Mutated topology must reject time-travel against old snapshot
    drifted = StateGraph(schema)
    drifted.add_node("n1", n1).add_node("n_changed", n2)
    drifted.add_edge(START, "n1").add_edge("n1", "n_changed").add_edge("n_changed", END)
    drifted_compiled = drifted.compile(runtime=runtime, env=env)

    with pytest.raises(WorkflowBlockedError, match="topology drifted"):
        await drifted_compiled.atime_travel(thread_id="tt_1", checkpoint_id=step1_cp.checkpoint_id)
    runtime.close()


@pytest.mark.unit
async def test_double_texting_reject_and_enqueue() -> None:
    env = DeterministicEnv.deterministic(namespace="dt")
    entered = asyncio.Event()
    release = asyncio.Event()
    schema = StateSchema([BinaryOperatorAggregate("runs", operator.add, list)])

    async def slow_node(state: dict[str, Any], ctx: NodeContext) -> dict[str, Any]:
        del state
        entered.set()
        await release.wait()
        return {"runs": [ctx.run_id]}

    g = StateGraph(schema)
    g.add_node("slow", slow_node)
    g.add_edge(START, "slow").add_edge("slow", END)
    compiled = g.compile(env=env)

    first_task = asyncio.create_task(compiled.ainvoke({}, thread_id="dt_1"))
    await entered.wait()

    with pytest.raises(WorkflowBlockedError, match="Double texting rejected"):
        await compiled.ainvoke(
            {}, thread_id="dt_1", double_texting=DoubleTextingStrategy.REJECT
        )

    enqueued_task = asyncio.create_task(
        compiled.ainvoke({}, thread_id="dt_1", double_texting=DoubleTextingStrategy.ENQUEUE)
    )
    release.set()
    r1 = await first_task
    r2 = await enqueued_task
    assert len(r1.state["runs"]) == 1
    assert len(r2.state["runs"]) == 2


@pytest.mark.unit
async def test_fencing_outbox_lifo_saga_sla_and_workflow_journal(tmp_path: Path) -> None:
    clock = FrozenClock()

    # 1. EffectLedger & RecoveryInspection
    ledger = EffectLedger(clock=clock)
    rec = ledger.begin_effect(
        effect_id="eff_1",
        run_id="run_1",
        thread_id="th_1",
        step=2,
        tool_name="commit_order",
        idempotency_key="idem_1",
        arguments={"qty": 100},
    )
    with pytest.raises(ApprovalIndeterminateError):
        ledger.assert_safe_to_advance("th_1")
    ledger.mark_committed(rec.effect_id, result_summary={"order_id": "ORD-1"})
    ledger.assert_safe_to_advance("th_1")

    # 2. IdempotencyOutbox
    outbox = IdempotencyOutbox(clock=clock)
    calls = 0

    def _commit() -> dict[str, Any]:
        nonlocal calls
        calls += 1
        return {"order_id": "ORD-1", "calls": calls}

    res1, dup1 = await outbox.execute_once(idempotency_key="k1", action_digest="d1", fn=_commit)
    res2, dup2 = await outbox.execute_once(idempotency_key="k1", action_digest="d1", fn=_commit)
    assert dup1 is False and dup2 is True and res1 == res2 and calls == 1
    with pytest.raises(WorkflowBlockedError, match="conflicting payload digest"):
        await outbox.execute_once(idempotency_key="k1", action_digest="d_tampered", fn=_commit)

    # 3. LIFO SagaOrchestrator + reconciliation queue on failure
    saga = SagaOrchestrator(run_id="run_saga", clock=clock)
    order: list[str] = []
    saga.register("reserve_stock", lambda key: order.append(f"comp:{key}"))
    saga.register("lock_discount", lambda key: (_ for _ in ()).throw(RuntimeError("ERP timeout")))
    saga.register("create_invoice", lambda key: order.append(f"comp:{key}"))
    compensated = await saga.compensate_all()
    assert compensated == ["create_invoice", "reserve_stock"]
    assert order == [
        "comp:run_saga:comp_create_invoice",
        "comp:run_saga:comp_reserve_stock",
    ]
    assert len(saga.reconciliation_queue) == 1
    assert saga.reconciliation_queue[0].step_name == "lock_discount"

    # 4. GenerationFence
    fence = GenerationFence(clock=clock, lease_ttl_seconds=10.0)
    g1 = fence.acquire(thread_id="th_1", owner_id="pod_a")
    with pytest.raises(WorkflowBlockedError, match="actively owned"):
        fence.acquire(thread_id="th_1", owner_id="pod_b")
    clock.advance(11.0)
    g2 = fence.acquire(thread_id="th_1", owner_id="pod_b")
    assert g2 == g1 + 1
    with pytest.raises(WorkflowBlockedError, match="Stale generation fence"):
        fence.assert_valid(thread_id="th_1", owner_id="pod_a", generation=g1)

    # 5. Deterministic SLA timers (T+4h remind -> T+12h escalate -> T+24h fail-closed cancel)
    sla_clock = FrozenClock()
    sla = SlaTimerEvaluator(clock=sla_clock)
    sla.register_ticket("tkt_1")
    assert sla.evaluate("tkt_1") == SlaAction.NONE
    sla_clock.advance(4 * 3600)
    assert sla.evaluate("tkt_1") == SlaAction.REMIND
    assert sla.evaluate("tkt_1") == SlaAction.NONE  # no duplicate remind
    sla_clock.advance(8 * 3600)
    assert sla.evaluate("tkt_1") == SlaAction.ESCALATE
    sla_clock.advance(12 * 3600)
    assert sla.evaluate("tkt_1") == SlaAction.FAIL_CLOSED_CANCEL

    # 6. Cross-process WorkflowJournal exclusive lock + SHA-256 entry key + atomic snapshot
    key_a = journal_entry_key(kind="activity", label="fetch_item", payload={"item_id": "ITEM-100"})
    key_b = journal_entry_key(kind="activity", label="fetch_item", payload={"item_id": "ITEM-100"})
    assert key_a == key_b and len(key_a) == 64

    j1 = WorkflowJournal(tmp_path / "journals", "run_j1")
    j2 = WorkflowJournal(tmp_path / "journals", "run_j1")
    with j1:
        with pytest.raises(WorkflowBlockedError, match="Concurrent resume blocked"):
            j2.acquire_exclusive_lock()
        j1.append_result(key=key_a, result={"price": 260})
        j1.write_atomic_snapshot({"step": 3, "done": True})
    assert j2.load_entries() == {key_a: {"price": 260}}
    assert j2.read_snapshot() == {"step": 3, "done": True}

    # 7. DBOS PG16 schema & Temporal Signals/Heartbeats sanity
    assert "ENABLE ROW LEVEL SECURITY" in DBOS_PG16_SCHEMA_SQL
    assert pg_advisory_lock_key("th_1") == pg_advisory_lock_key("th_1")
    dbos = DBOSPostgresRuntime(clock=clock)
    assert "meowflow_outbox_idempotency" in dbos.schema_sql

    temporal = TemporalDurableRuntime(clock=clock)
    temporal.heartbeat_tracker.heartbeat("act_1", "page_42")
    assert temporal.heartbeat_tracker.latest_cursor("act_1") == "page_42"
    await temporal.deliver_signal(
        thread_id="th_1", signal_name="hitl_approved", payload={"approver": "alice"}
    )
    sigs = await temporal.drain_signals(thread_id="th_1")
    assert len(sigs) == 1 and sigs[0]["signal_name"] == "hitl_approved"
