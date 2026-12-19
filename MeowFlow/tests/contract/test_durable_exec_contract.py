"""Cross-engine DurableExecutionBackend conformance suite (SQLite / DBOS-PG / Temporal)."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from meowflow.domain import ApprovalDecisionType, DeterministicEnv, WorkflowBlockedError
from meowflow.graph import (
    END,
    START,
    CheckpointRecord,
    DBOSPostgresRuntime,
    DeltaChannel,
    DurableExecutionBackend,
    LastValue,
    NodeContext,
    PendingWriteRecord,
    ResumeCommand,
    SQLiteCheckpointer,
    StateGraph,
    StateSchema,
    TemporalDurableRuntime,
)


@pytest.fixture(params=["sqlite_memory", "sqlite_file", "dbos_postgres", "temporal"])
def durable_backend(
    request: pytest.FixtureRequest,
    tmp_path: Path,
) -> Iterator[DurableExecutionBackend]:
    env = DeterministicEnv.deterministic(namespace="contract")
    kind = str(request.param)
    if kind == "sqlite_memory":
        backend = SQLiteCheckpointer(":memory:", clock=env.clock)
        yield backend
        backend.close()
    elif kind == "sqlite_file":
        backend = SQLiteCheckpointer(tmp_path / "checkpoints.sqlite3", clock=env.clock)
        yield backend
        backend.close()
    elif kind == "dbos_postgres":
        yield DBOSPostgresRuntime(clock=env.clock)
    else:
        yield TemporalDurableRuntime(clock=env.clock)


@pytest.mark.contract
async def test_checkpoint_crud_writes_deltas_and_patches(
    durable_backend: DurableExecutionBackend,
) -> None:
    env = DeterministicEnv.deterministic(namespace="c1")
    assert isinstance(durable_backend, DurableExecutionBackend)

    cp1 = CheckpointRecord(
        thread_id="t1",
        checkpoint_id="cp_01",
        parent_checkpoint_id=None,
        step=0,
        state={"count": 1},
        next_nodes=("step_b",),
        topology_hash="topo_abc",
        generation=1,
        created_at_utc=env.clock.now_utc(),
    )
    cp2 = CheckpointRecord(
        thread_id="t1",
        checkpoint_id="cp_02",
        parent_checkpoint_id="cp_01",
        step=1,
        state={"count": 2},
        next_nodes=(),
        topology_hash="topo_abc",
        generation=1,
        created_at_utc=env.clock.now_utc(),
    )
    await durable_backend.save_checkpoint_record(cp1)
    await durable_backend.save_checkpoint_record(cp2)

    latest = await durable_backend.load_latest_record(thread_id="t1")
    assert latest is not None and latest.checkpoint_id == "cp_02"
    history = await durable_backend.list_history(thread_id="t1")
    assert [c.checkpoint_id for c in history] == ["cp_01", "cp_02"]

    await durable_backend.put_writes(
        PendingWriteRecord(
            thread_id="t1",
            checkpoint_id="cp_01",
            task_id="task_a",
            node_name="branch_a",
            writes={"out": "ok"},
            created_at_utc=env.clock.now_utc(),
        )
    )
    writes = await durable_backend.load_writes(thread_id="t1", checkpoint_id="cp_01")
    assert len(writes) == 1 and writes[0].writes == {"out": "ok"}

    await durable_backend.append_delta(
        thread_id="t1", channel_name="events", step=1, delta_items=["e1"]
    )
    await durable_backend.append_delta(
        thread_id="t1", channel_name="events", step=2, delta_items=["e2"]
    )
    deltas = await durable_backend.load_deltas(
        thread_id="t1", channel_name="events", after_step=1
    )
    assert deltas == [(2, ["e2"])]

    assert await durable_backend.has_patch(thread_id="t1", change_id="v2_tax") is False
    assert await durable_backend.record_patch(thread_id="t1", change_id="v2_tax") is True
    assert await durable_backend.record_patch(thread_id="t1", change_id="v2_tax") is False
    assert await durable_backend.has_patch(thread_id="t1", change_id="v2_tax") is True


@pytest.mark.contract
async def test_copy_thread_fork_and_blocked_lineage_guard(
    durable_backend: DurableExecutionBackend,
) -> None:
    env = DeterministicEnv.deterministic(namespace="c2")
    for idx in range(1, 4):
        await durable_backend.save_checkpoint_record(
            CheckpointRecord(
                thread_id="src",
                checkpoint_id=f"cp_{idx}",
                parent_checkpoint_id=f"cp_{idx - 1}" if idx > 1 else None,
                step=idx,
                state={"step_val": idx},
                topology_hash="topo_1",
                created_at_utc=env.clock.now_utc(),
            )
        )

    forked_tip = await durable_backend.copy_thread(
        source_thread_id="src",
        target_thread_id="fork_at_2",
        up_to_checkpoint_id="cp_2",
    )
    fork_history = await durable_backend.list_history(thread_id="fork_at_2")
    assert len(fork_history) == 2
    assert fork_history[-1].checkpoint_id == forked_tip
    assert fork_history[-1].state == {"step_val": 2}

    await durable_backend.mark_lineage_blocked(thread_id="src", reason="uncertain external charge")
    blocked, reason = await durable_backend.is_lineage_blocked(thread_id="src")
    assert blocked is True and "uncertain" in reason
    with pytest.raises(WorkflowBlockedError):
        await durable_backend.copy_thread(source_thread_id="src", target_thread_id="should_fail")


@pytest.mark.contract
async def test_graph_interrupt_resume_parity_across_all_backends(
    durable_backend: DurableExecutionBackend,
) -> None:
    env = DeterministicEnv.deterministic(namespace="c3")
    schema = StateSchema(
        [
            LastValue("price", 210),
            LastValue("approved", False),
            DeltaChannel("log", snapshot_frequency=2),
        ]
    )

    def prepare(state: dict[str, Any], ctx: NodeContext) -> dict[str, Any]:
        del ctx
        return {"log": [f"prepared:{state['price']}"]}

    def approval_gate(state: dict[str, Any], ctx: NodeContext) -> dict[str, Any]:
        cmd = ctx.interrupt({"price": state["price"]})
        if cmd.decision == ApprovalDecisionType.EDIT and cmd.edited_arguments:
            new_price = int(cmd.edited_arguments["price"])
            return {"price": new_price, "approved": True, "log": [f"edited:{new_price}"]}
        return {"approved": cmd.decision == ApprovalDecisionType.APPROVE, "log": ["approved"]}

    def commit(state: dict[str, Any], ctx: NodeContext) -> dict[str, Any]:
        del ctx
        return {"log": [f"committed:{state['price']}:{state['approved']}"]}

    graph = StateGraph(schema)
    graph.add_node("prepare", prepare)
    graph.add_node("approval_gate", approval_gate)
    graph.add_node("commit", commit)
    graph.add_edge(START, "prepare")
    graph.add_edge("prepare", "approval_gate")
    graph.add_edge("approval_gate", "commit")
    graph.add_edge("commit", END)
    compiled = graph.compile(runtime=durable_backend, env=env)

    paused = await compiled.ainvoke({"price": 210}, thread_id="workflow_t1")
    assert paused.status == "interrupted"
    assert paused.pending_interrupt is not None
    ticket_id = str(paused.pending_interrupt["ticket_id"])

    resumed = await compiled.aresume(
        ResumeCommand(
            ticket_id=ticket_id,
            decision=ApprovalDecisionType.EDIT,
            approver_id="sales_director",
            edited_arguments={"price": 225},
        ),
        thread_id="workflow_t1",
    )
    assert resumed.status == "completed"
    assert resumed.state["price"] == 225
    assert resumed.state["approved"] is True
    assert resumed.state["log"] == ["prepared:210", "edited:225", "committed:225:True"]
