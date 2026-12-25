"""Pregel Superstep StateGraph, @workflow/@step facade, Send fan-out, Subgraph & Double Texting."""

from __future__ import annotations

import asyncio
import copy
import inspect
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Generic, TypeVar

from pydantic import BaseModel, ConfigDict, Field

from meowflow.domain.errors import MeowFlowError, TransientInfraError, WorkflowBlockedError
from meowflow.domain.models import RunEvent
from meowflow.domain.ports import DeterministicEnv, sha256_hex
from meowflow.graph.durable.base import (
    CheckpointRecord,
    DurabilityMode,
    DurableExecutionBackend,
    PendingWriteRecord,
)
from meowflow.graph.durable.sqlite_journal import SQLiteCheckpointer
from meowflow.graph.fencing import EffectLedger, GenerationFence, ToolEffectRecord
from meowflow.graph.hitl import (
    InterruptSignal,
    ResumeCommand,
    TimeTravelGuard,
    ZeroSideEffectGateViolationError,
)
from meowflow.graph.state import DeltaChannel, DeltaSnapshot, Overwrite, RemoveItem, StateSchema

START = "__start__"
END = "__end__"


class DoubleTextingStrategy(StrEnum):
    """4 concurrency strategies when a new request arrives on an actively running thread."""

    REJECT = "reject"
    INTERRUPT = "interrupt"
    ROLLBACK = "rollback"
    ENQUEUE = "enqueue"


@dataclass(frozen=True, slots=True)
class Send:
    """Dynamic Map-Reduce fan-out task targeting a node with an explicit payload & executor ID."""

    node: str
    payload: dict[str, Any]
    task_id: str | None = None


@dataclass(frozen=True, slots=True)
class Command:
    """Explicit node return directive combining state updates with dynamic routing / Send fan-out."""

    update: dict[str, Any] = field(default_factory=dict)
    goto: str | Sequence[str | Send] | None = None


class GraphRunResult(BaseModel):
    """Structured outcome returned by CompiledGraph.ainvoke / aresume / atime_travel."""

    model_config = ConfigDict(extra="forbid")

    thread_id: str
    run_id: str
    status: str  # "completed" | "interrupted" | "aborted"
    step: int
    checkpoint_id: str
    state: dict[str, Any]
    pending_interrupt: dict[str, Any] | None = None
    events: list[RunEvent] = Field(default_factory=list)


NodeFn = Callable[
    [dict[str, Any], "NodeContext"],
    Awaitable[dict[str, Any] | Command | None] | dict[str, Any] | Command | None,
]
RouterFn = Callable[[dict[str, Any]], str | Sequence[str | Send]]


ContextT = TypeVar("ContextT")


@dataclass(frozen=True, slots=True)
class RuntimeContext(Generic[ContextT]):
    """Read-only static outer runtime context (Option B `Runtime[ContextT]`), isolated from mutable State."""

    tenant_id: str = "tenant_default"
    principal: Any = None
    store: Any = None
    stream_writer: Callable[[str, dict[str, Any]], None] | None = None
    deps: ContextT | None = None


@dataclass(slots=True)
class NodeContext:
    """Per-node deterministic execution context injected by the Pregel superstep engine."""

    thread_id: str
    run_id: str
    step: int
    generation: int
    node_name: str
    task_id: str
    env: DeterministicEnv
    runtime: DurableExecutionBackend
    effect_ledger: EffectLedger
    resume_command: ResumeCommand | None = None
    send_payload: dict[str, Any] | None = None
    runtime_context: RuntimeContext[Any] | None = None
    _events: list[RunEvent] = field(default_factory=list)
    _side_effects_in_node: int = 0
    _heartbeats: list[str] = field(default_factory=list)

    def heartbeat(self, cursor: str) -> None:
        """Record activity/node heartbeat cursor for long-running supersteps."""
        self._heartbeats.append(cursor)
        self.emit_event("node_heartbeat", {"cursor": cursor})

    def emit_event(self, event_type: str, payload: dict[str, Any] | None = None) -> RunEvent:
        evt = RunEvent(
            seq=len(self._events) + 1,
            run_id=self.run_id,
            event_type=event_type,
            timestamp_utc=self.env.clock.now_utc(),
            payload={
                "executor_id": self.task_id,
                "node_name": self.node_name,
                **(payload or {}),
            },
        )
        self._events.append(evt)
        if self.runtime_context is not None and self.runtime_context.stream_writer is not None:
            self.runtime_context.stream_writer(event_type, dict(evt.payload))
        return evt

    def record_side_effect(
        self,
        *,
        tool_name: str,
        idempotency_key: str,
        arguments: dict[str, Any],
    ) -> ToolEffectRecord:
        self._side_effects_in_node += 1
        effect_id = self.env.id_gen.next_id("eff")
        return self.effect_ledger.begin_effect(
            effect_id=effect_id,
            run_id=self.run_id,
            thread_id=self.thread_id,
            step=self.step,
            tool_name=tool_name,
            idempotency_key=idempotency_key,
            arguments=arguments,
        )

    def interrupt(
        self,
        payload: dict[str, Any],
        *,
        action_digest: str | None = None,
    ) -> ResumeCommand:
        """Pause execution at a zero-side-effect gate node; return ResumeCommand on resume."""
        if self._side_effects_in_node > 0:
            raise ZeroSideEffectGateViolationError(self.node_name, self._side_effects_in_node)
        if self.resume_command is not None:
            cmd = self.resume_command
            self.resume_command = None
            return cmd
        digest = action_digest or sha256_hex(payload)
        ticket_id = self.env.id_gen.next_id("int")
        raise InterruptSignal(payload=dict(payload), ticket_id=ticket_id, action_digest=digest)

    async def patched(self, change_id: str) -> bool:
        """Temporal-style replay-safe version marker."""
        if await self.runtime.has_patch(thread_id=self.thread_id, change_id=change_id):
            return True
        await self.runtime.record_patch(thread_id=self.thread_id, change_id=change_id)
        return True


@dataclass(slots=True)
class _ActiveThreadRun:
    run_id: str
    cancel_event: asyncio.Event
    done_event: asyncio.Event
    rollback_checkpoint_id: str | None = None


@dataclass(frozen=True, slots=True)
class NodeRetryPolicy:
    """Node-level transient retry policy (Option B hardening): retries transient errors only."""

    max_attempts: int = 1
    backoff_seconds: float = 0.0


@dataclass(frozen=True, slots=True)
class NodeTimeoutPolicy:
    """Node-level wall-clock execution timeout."""

    timeout_seconds: float = 60.0


@dataclass(frozen=True, slots=True)
class NodeCachePolicy:
    """Node-level deterministic output cache (for pure/static analysis nodes only)."""

    enabled: bool = True


class StateGraph:
    """Declarative deterministic state graph builder compiling to Pregel superstep execution."""

    def __init__(self, schema: StateSchema) -> None:
        self._schema = schema
        self._nodes: dict[str, NodeFn] = {}
        self._edges: dict[str, list[str]] = {}
        self._conditional_edges: dict[str, RouterFn] = {}
        self._node_caches: dict[str, dict[str, Any]] = {}
        self._deferred_nodes: set[str] = set()

    def add_node(
        self,
        name: str,
        fn: NodeFn,
        *,
        retry_policy: NodeRetryPolicy | None = None,
        timeout_policy: NodeTimeoutPolicy | None = None,
        cache_policy: NodeCachePolicy | None = None,
        defer: bool = False,
    ) -> StateGraph:
        if name in (START, END):
            raise ValueError(f"Reserved node name '{name}'")
        if name in self._nodes:
            raise ValueError(f"Node '{name}' already registered")
        if defer:
            self._deferred_nodes.add(name)
        if retry_policy is None and timeout_policy is None and cache_policy is None:
            self._nodes[name] = fn
            return self

        node_cache = self._node_caches.setdefault(name, {})

        async def _governed_node(state: dict[str, Any], ctx: NodeContext) -> Any:
            cache_key: str | None = None
            if cache_policy is not None and cache_policy.enabled:
                cache_key = sha256_hex(state)
                if cache_key in node_cache:
                    return copy.deepcopy(node_cache[cache_key])

            attempts = max(1, retry_policy.max_attempts) if retry_policy is not None else 1
            for attempt in range(1, attempts + 1):
                try:
                    raw = fn(state, ctx)
                    if inspect.isawaitable(raw):
                        if timeout_policy is not None:
                            out = await asyncio.wait_for(raw, timeout=timeout_policy.timeout_seconds)
                        else:
                            out = await raw
                    else:
                        out = raw
                    if cache_key is not None:
                        node_cache[cache_key] = copy.deepcopy(out)
                    return out
                except TransientInfraError:
                    if attempt >= attempts:
                        raise
                    if retry_policy is not None and retry_policy.backoff_seconds > 0:
                        await asyncio.sleep(retry_policy.backoff_seconds * attempt)
            return {}

        self._nodes[name] = _governed_node
        return self

    def add_edge(self, source: str, target: str) -> StateGraph:
        if source != START and source not in self._nodes:
            raise KeyError(f"Unknown source node '{source}'")
        if target != END and target not in self._nodes:
            raise KeyError(f"Unknown target node '{target}'")
        self._edges.setdefault(source, []).append(target)
        return self

    def add_conditional_edges(self, source: str, router: RouterFn) -> StateGraph:
        if source != START and source not in self._nodes:
            raise KeyError(f"Unknown source node '{source}'")
        self._conditional_edges[source] = router
        return self

    def add_subgraph(
        self,
        name: str,
        subgraph: CompiledGraph,
        *,
        input_mapper: Callable[[dict[str, Any]], dict[str, Any]],
        output_mapper: Callable[[dict[str, Any], dict[str, Any]], dict[str, Any]],
    ) -> StateGraph:
        """Mount a compiled child graph with strict private state isolation."""

        async def _run_subgraph(state: dict[str, Any], ctx: NodeContext) -> dict[str, Any]:
            sub_thread = f"{ctx.thread_id}::sub::{name}::{ctx.step}::{ctx.task_id}"
            if ctx.resume_command is not None:
                sub_result = await subgraph.aresume(ctx.resume_command, thread_id=sub_thread)
            else:
                child_input = input_mapper(copy.deepcopy(state))
                sub_result = await subgraph.ainvoke(child_input, thread_id=sub_thread)
            # FLOW-03: Never swallow child HITL interrupt or abort; propagate to parent graph!
            if sub_result.status == "interrupted" and sub_result.pending_interrupt is not None:
                raise InterruptSignal(
                    ticket_id=str(sub_result.pending_interrupt["ticket_id"]),
                    action_digest=str(sub_result.pending_interrupt["action_digest"]),
                    payload=dict(sub_result.pending_interrupt.get("payload", {})),
                )
            if sub_result.status == "aborted":
                raise WorkflowBlockedError(f"Child subgraph '{name}' was aborted.")
            return output_mapper(copy.deepcopy(state), sub_result.state)

        return self.add_node(name, _run_subgraph)

    def compile(
        self,
        *,
        runtime: DurableExecutionBackend | None = None,
        env: DeterministicEnv | None = None,
        durability: DurabilityMode = DurabilityMode.SYNC,
        effect_ledger: EffectLedger | None = None,
        generation_fence: GenerationFence | None = None,
    ) -> CompiledGraph:
        if START not in self._edges and START not in self._conditional_edges:
            raise ValueError("StateGraph must define at least one edge from START")
        resolved_env = env or DeterministicEnv()
        resolved_runtime = runtime or SQLiteCheckpointer(":memory:", clock=resolved_env.clock)
        return CompiledGraph(
            schema=self._schema,
            nodes=dict(self._nodes),
            edges={k: list(v) for k, v in self._edges.items()},
            conditional_edges=dict(self._conditional_edges),
            runtime=resolved_runtime,
            env=resolved_env,
            durability=durability,
            effect_ledger=effect_ledger or EffectLedger(clock=resolved_env.clock),
            generation_fence=generation_fence or GenerationFence(clock=resolved_env.clock),
            deferred_nodes=frozenset(self._deferred_nodes),
        )


@dataclass(slots=True)
class _ScheduledTask:
    task_id: str
    node_name: str
    send_payload: dict[str, Any] | None = None


class CompiledGraph:
    """Durable Pregel superstep runtime with partial-write replay, HITL, Time-Travel & Fork."""

    def __init__(
        self,
        *,
        schema: StateSchema,
        nodes: dict[str, NodeFn],
        edges: dict[str, list[str]],
        conditional_edges: dict[str, RouterFn],
        runtime: DurableExecutionBackend,
        env: DeterministicEnv,
        durability: DurabilityMode,
        effect_ledger: EffectLedger,
        generation_fence: GenerationFence,
        deferred_nodes: frozenset[str] = frozenset(),
    ) -> None:
        self._schema = schema
        self._nodes = nodes
        self._edges = edges
        self._conditional_edges = conditional_edges
        self._runtime = runtime
        self._env = env
        self._durability = durability
        self._effect_ledger = effect_ledger
        self._generation_fence = generation_fence
        self._deferred_nodes = deferred_nodes
        self._active_runs: dict[str, _ActiveThreadRun] = {}
        self._thread_locks: dict[str, asyncio.Lock] = {}
        self._admission_locks: dict[str, asyncio.Lock] = {}

        flat_edges = [(src, dst) for src, dsts in edges.items() for dst in dsts]
        self.topology_hash = TimeTravelGuard.compute_topology_hash(
            nodes=list(nodes.keys()),
            edges=flat_edges,
            conditional_sources=list(conditional_edges.keys()),
        )

    @property
    def runtime(self) -> DurableExecutionBackend:
        return self._runtime

    @property
    def effect_ledger(self) -> EffectLedger:
        return self._effect_ledger

    def _get_lock(self, thread_id: str) -> asyncio.Lock:
        lock = self._thread_locks.get(thread_id)
        if lock is None:
            lock = asyncio.Lock()
            self._thread_locks[thread_id] = lock
        return lock

    def _get_admission_lock(self, thread_id: str) -> asyncio.Lock:
        lock = self._admission_locks.get(thread_id)
        if lock is None:
            lock = asyncio.Lock()
            self._admission_locks[thread_id] = lock
        return lock

    @staticmethod
    def _serialize_tasks(tasks: Sequence[_ScheduledTask]) -> list[dict[str, Any]]:
        return [
            {
                "task_id": t.task_id,
                "node_name": t.node_name,
                "send_payload": copy.deepcopy(t.send_payload),
            }
            for t in tasks
        ]

    @staticmethod
    def _deserialize_tasks(
        checkpoint: CheckpointRecord,
        *,
        step_override: int | None = None,
    ) -> list[_ScheduledTask]:
        raw_meta = checkpoint.state.get("__meowflow_scheduled_tasks__")
        if isinstance(raw_meta, list) and raw_meta:
            out: list[_ScheduledTask] = []
            for item in raw_meta:
                if isinstance(item, dict) and "node_name" in item:
                    out.append(
                        _ScheduledTask(
                            task_id=str(item["task_id"]),
                            node_name=str(item["node_name"]),
                            send_payload=(
                                copy.deepcopy(item["send_payload"])
                                if isinstance(item.get("send_payload"), dict)
                                else None
                            ),
                        )
                    )
            if out:
                return out
        step_num = checkpoint.step if step_override is None else step_override
        return [
            _ScheduledTask(task_id=f"step{step_num}:{n}", node_name=n)
            for n in checkpoint.next_nodes
        ]

    @staticmethod
    def _serialize_gotos(gotos: Sequence[str | Send]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for g in gotos:
            if isinstance(g, Send):
                out.append(
                    {
                        "kind": "send",
                        "node": g.node,
                        "payload": copy.deepcopy(g.payload),
                        "task_id": g.task_id,
                    }
                )
            else:
                out.append({"kind": "node", "node": str(g)})
        return out

    @staticmethod
    def _deserialize_gotos(raw: Any) -> list[str | Send]:
        if not isinstance(raw, list):
            return []
        out: list[str | Send] = []
        for item in raw:
            if not isinstance(item, dict):
                continue
            if item.get("kind") == "send":
                out.append(
                    Send(
                        node=str(item["node"]),
                        payload=dict(item.get("payload") or {}),
                        task_id=str(item["task_id"]) if item.get("task_id") else None,
                    )
                )
            elif "node" in item:
                out.append(str(item["node"]))
        return out

    async def _reconstruct_state(
        self,
        *,
        thread_id: str,
        checkpoint: CheckpointRecord,
    ) -> dict[str, Any]:
        clean_state = {
            k: v for k, v in checkpoint.state.items() if k != "__meowflow_scheduled_tasks__"
        }
        restored = self._schema.restore_from_checkpoint(clean_state)
        for ch_name, ch in self._schema.channels.items():
            if not isinstance(ch, DeltaChannel):
                continue
            raw_val = restored.get(ch_name)
            if isinstance(raw_val, dict) and raw_val.get("__delta_ref__") is True:
                base_step = int(raw_val["base_step"])
                base_items = tuple(raw_val.get("base_snapshot", []))
                deltas_with_steps = await self._runtime.load_deltas(
                    thread_id=thread_id,
                    channel_name=ch_name,
                    after_step=base_step,
                )
                delta_batches = [
                    items for step_num, items in deltas_with_steps if step_num <= checkpoint.step
                ]
                restored[ch_name] = DeltaChannel.reconstruct_from_deltas(
                    DeltaSnapshot(step=base_step, items=base_items),
                    delta_batches,
                )
        return restored

    async def _persist_checkpoint(
        self,
        *,
        thread_id: str,
        checkpoint_id: str,
        parent_checkpoint_id: str | None,
        step: int,
        state: dict[str, Any],
        next_nodes: tuple[str, ...],
        pending_interrupt: dict[str, Any] | None,
        generation: int,
        delta_writes: dict[str, list[Any]],
        base_snapshots: dict[str, tuple[int, list[Any]]],
        scheduled_tasks: Sequence[_ScheduledTask] | None = None,
    ) -> CheckpointRecord:
        serialized = self._schema.serialize_for_checkpoint(state)
        if scheduled_tasks:
            serialized["__meowflow_scheduled_tasks__"] = self._serialize_tasks(scheduled_tasks)
        for ch_name, ch in self._schema.channels.items():
            if not isinstance(ch, DeltaChannel):
                continue
            step_delta = delta_writes.get(ch_name)
            if step_delta:
                await self._runtime.append_delta(
                    thread_id=thread_id,
                    channel_name=ch_name,
                    step=step,
                    delta_items=step_delta,
                )
            if step == 0 or (step % ch.snapshot_frequency == 0):
                full_list = list(state.get(ch_name, []))
                base_snapshots[ch_name] = (step, copy.deepcopy(full_list))
                serialized[ch_name] = full_list
            else:
                base_step, base_items = base_snapshots.get(ch_name, (0, []))
                serialized[ch_name] = {
                    "__delta_ref__": True,
                    "base_step": base_step,
                    "base_snapshot": copy.deepcopy(base_items),
                }

        record = CheckpointRecord(
            thread_id=thread_id,
            checkpoint_id=checkpoint_id,
            parent_checkpoint_id=parent_checkpoint_id,
            step=step,
            state=serialized,
            next_nodes=next_nodes,
            topology_hash=self.topology_hash,
            pending_interrupt=pending_interrupt,
            generation=generation,
            created_at_utc=self._env.clock.now_utc(),
        )
        await self._runtime.save_checkpoint_record(record)
        return record

    def _resolve_next_tasks(
        self,
        *,
        completed_nodes: Sequence[str],
        explicit_gotos: Sequence[str | Send],
        state: dict[str, Any],
        step: int,
    ) -> list[_ScheduledTask]:
        targets: list[str | Send] = list(explicit_gotos)
        if not targets:
            for node_name in completed_nodes:
                if node_name in self._conditional_edges:
                    routed = self._conditional_edges[node_name](copy.deepcopy(state))
                    if isinstance(routed, (str, Send)):
                        targets.append(routed)
                    else:
                        targets.extend(routed)
                elif node_name in self._edges:
                    targets.extend(self._edges[node_name])

        scheduled: list[_ScheduledTask] = []
        seen_static: set[str] = set()
        for idx, target in enumerate(targets):
            if isinstance(target, Send):
                if target.node == END:
                    continue
                if target.node not in self._nodes:
                    raise KeyError(f"Send targeted unknown node '{target.node}'")
                tid = target.task_id or f"step{step}:{target.node}:send_{idx}:{sha256_hex(target.payload)[:8]}"
                scheduled.append(
                    _ScheduledTask(task_id=tid, node_name=target.node, send_payload=dict(target.payload))
                )
            else:
                if target == END or target in seen_static:
                    continue
                if target not in self._nodes:
                    raise KeyError(f"Edge targeted unknown node '{target}'")
                seen_static.add(target)
                scheduled.append(_ScheduledTask(task_id=f"step{step}:{target}", node_name=target))
        return scheduled

    async def ainvoke(
        self,
        input_state: dict[str, Any] | None = None,
        *,
        thread_id: str,
        owner_id: str = "worker_1",
        recursion_limit: int = 25,
        double_texting: DoubleTextingStrategy = DoubleTextingStrategy.REJECT,
        runtime_context: RuntimeContext[Any] | None = None,
    ) -> GraphRunResult:
        # FLOW-05: Atomic Double-Texting admission check + reservation under per-thread admission lock!
        rollback_target: str | None = None
        reserved_active: _ActiveThreadRun | None = None
        while True:
            wait_target: _ActiveThreadRun | None = None
            async with self._get_admission_lock(thread_id):
                existing = self._active_runs.get(thread_id)
                if existing is not None and not existing.done_event.is_set():
                    if double_texting == DoubleTextingStrategy.REJECT:
                        raise WorkflowBlockedError(
                            f"Double texting rejected: thread '{thread_id}' already running ({existing.run_id})"
                        )
                    if double_texting == DoubleTextingStrategy.INTERRUPT:
                        existing.cancel_event.set()
                        wait_target = existing
                    elif double_texting == DoubleTextingStrategy.ROLLBACK:
                        rollback_target = existing.rollback_checkpoint_id
                        existing.cancel_event.set()
                        wait_target = existing
                    elif double_texting == DoubleTextingStrategy.ENQUEUE:
                        wait_target = existing
                else:
                    reserved_active = _ActiveThreadRun(
                        run_id=self._env.id_gen.next_id("run"),
                        cancel_event=asyncio.Event(),
                        done_event=asyncio.Event(),
                        rollback_checkpoint_id=rollback_target,
                    )
                    self._active_runs[thread_id] = reserved_active
                    break
            if wait_target is not None:
                await wait_target.done_event.wait()

        assert reserved_active is not None
        try:
            async with self._get_lock(thread_id):
                blocked, reason = await self._runtime.is_lineage_blocked(thread_id=thread_id)
                if blocked:
                    raise WorkflowBlockedError(f"Thread '{thread_id}' lineage blocked: {reason}")
                self._effect_ledger.assert_safe_to_advance(thread_id)

                latest = (
                    await self._runtime.load_checkpoint_record(
                        thread_id=thread_id, checkpoint_id=rollback_target
                    )
                    if rollback_target
                    else await self._runtime.load_latest_record(thread_id=thread_id)
                )
                if latest is not None and latest.next_nodes and latest.pending_interrupt is None:
                    # Resume mid-run crash recovery from latest checkpoint (preserving Send payloads!)
                    state = await self._reconstruct_state(thread_id=thread_id, checkpoint=latest)
                    if input_state:
                        state = self._schema.apply_writes(
                            state, {k: [v] for k, v in input_state.items()}
                        )
                    start_tasks = self._deserialize_tasks(latest)
                    return await self._execute_loop(
                        thread_id=thread_id,
                        owner_id=owner_id,
                        state=state,
                        tasks=start_tasks,
                        start_step=latest.step,
                        parent_checkpoint_id=latest.checkpoint_id,
                        recursion_limit=recursion_limit,
                        resume_command=None,
                        recover_checkpoint_id=latest.checkpoint_id,
                        pre_reserved_active=reserved_active,
                        runtime_context=runtime_context,
                    )

                base_state = (
                    await self._reconstruct_state(thread_id=thread_id, checkpoint=latest)
                    if latest is not None
                    else self._schema.initial_state()
                )
                state = (
                    self._schema.apply_writes(base_state, {k: [v] for k, v in input_state.items()})
                    if input_state
                    else base_state
                )
                initial_step = (latest.step + 1) if latest is not None else 0
                start_tasks = self._resolve_next_tasks(
                    completed_nodes=[START],
                    explicit_gotos=[],
                    state=state,
                    step=initial_step,
                )
                return await self._execute_loop(
                    thread_id=thread_id,
                    owner_id=owner_id,
                    state=state,
                    tasks=start_tasks,
                    start_step=initial_step,
                    parent_checkpoint_id=latest.checkpoint_id if latest is not None else None,
                    recursion_limit=recursion_limit,
                    resume_command=None,
                    recover_checkpoint_id=None,
                    pre_reserved_active=reserved_active,
                    runtime_context=runtime_context,
                )
        except BaseException:
            reserved_active.done_event.set()
            if self._active_runs.get(thread_id) is reserved_active:
                self._active_runs.pop(thread_id, None)
            raise

    async def aresume(
        self,
        resume_command: ResumeCommand,
        *,
        thread_id: str,
        owner_id: str = "worker_1",
        recursion_limit: int = 25,
        runtime_context: RuntimeContext[Any] | None = None,
    ) -> GraphRunResult:
        async with self._get_lock(thread_id):
            blocked, reason = await self._runtime.is_lineage_blocked(thread_id=thread_id)
            if blocked:
                raise WorkflowBlockedError(f"Thread '{thread_id}' lineage blocked: {reason}")
            self._effect_ledger.assert_safe_to_advance(thread_id)

            latest = await self._runtime.load_latest_record(thread_id=thread_id)
            if latest is None or latest.pending_interrupt is None:
                raise WorkflowBlockedError(f"Thread '{thread_id}' has no pending interrupt to resume")
            if latest.pending_interrupt.get("ticket_id") != resume_command.ticket_id:
                raise WorkflowBlockedError(
                    f"Resume ticket mismatch: expected {latest.pending_interrupt.get('ticket_id')}, "
                    f"got {resume_command.ticket_id}"
                )

            state = await self._reconstruct_state(thread_id=thread_id, checkpoint=latest)
            restored_tasks = self._deserialize_tasks(latest)
            if restored_tasks:
                start_tasks = restored_tasks
            else:
                gate_node = str(latest.pending_interrupt["node_name"])
                start_tasks = [_ScheduledTask(task_id=f"step{latest.step}:{gate_node}", node_name=gate_node)]
            sibling_completed = [
                str(n) for n in (latest.pending_interrupt.get("sibling_completed_nodes") or [])
            ]
            sibling_gotos = self._deserialize_gotos(latest.pending_interrupt.get("sibling_gotos"))
            return await self._execute_loop(
                thread_id=thread_id,
                owner_id=owner_id,
                state=state,
                tasks=start_tasks,
                start_step=latest.step,
                parent_checkpoint_id=latest.checkpoint_id,
                recursion_limit=recursion_limit,
                resume_command=resume_command,
                recover_checkpoint_id=None,
                carried_completed_nodes=sibling_completed,
                carried_gotos=sibling_gotos,
                runtime_context=runtime_context,
            )

    async def atime_travel(
        self,
        *,
        thread_id: str,
        checkpoint_id: str,
        state_patch: dict[str, Any] | None = None,
        owner_id: str = "worker_1",
        recursion_limit: int = 25,
    ) -> GraphRunResult:
        async with self._get_lock(thread_id):
            blocked, _ = await self._runtime.is_lineage_blocked(thread_id=thread_id)
            self._effect_ledger.assert_safe_to_advance(thread_id)
            record = await self._runtime.load_checkpoint_record(
                thread_id=thread_id,
                checkpoint_id=checkpoint_id,
            )
            if record is None:
                raise KeyError(f"Checkpoint '{checkpoint_id}' not found in thread '{thread_id}'")
            TimeTravelGuard.assert_time_travel_matches_snapshot(
                current_topology_hash=self.topology_hash,
                snapshot_topology_hash=record.topology_hash,
                lineage_blocked=blocked,
                thread_id=thread_id,
            )
            state = await self._reconstruct_state(thread_id=thread_id, checkpoint=record)
            if state_patch:
                state = self._schema.apply_writes(
                    state, {k: [v] for k, v in state_patch.items()}
                )
            restored_tasks = self._deserialize_tasks(record)
            if restored_tasks:
                start_tasks = restored_tasks
            elif record.next_nodes:
                start_tasks = [
                    _ScheduledTask(task_id=f"step{record.step + 1}:{n}", node_name=n)
                    for n in record.next_nodes
                ]
            else:
                start_tasks = self._resolve_next_tasks(
                    completed_nodes=[START],
                    explicit_gotos=[],
                    state=state,
                    step=record.step + 1,
                )
            return await self._execute_loop(
                thread_id=thread_id,
                owner_id=owner_id,
                state=state,
                tasks=start_tasks,
                start_step=record.step + 1,
                parent_checkpoint_id=record.checkpoint_id,
                recursion_limit=recursion_limit,
                resume_command=None,
                recover_checkpoint_id=None,
            )

    async def afork(
        self,
        *,
        source_thread_id: str,
        target_thread_id: str,
        up_to_checkpoint_id: str | None = None,
    ) -> str:
        self._effect_ledger.assert_safe_to_advance(source_thread_id)
        return await self._runtime.copy_thread(
            source_thread_id=source_thread_id,
            target_thread_id=target_thread_id,
            up_to_checkpoint_id=up_to_checkpoint_id,
        )

    async def _execute_loop(
        self,
        *,
        thread_id: str,
        owner_id: str,
        state: dict[str, Any],
        tasks: list[_ScheduledTask],
        start_step: int,
        parent_checkpoint_id: str | None,
        recursion_limit: int,
        resume_command: ResumeCommand | None,
        recover_checkpoint_id: str | None,
        pre_reserved_active: _ActiveThreadRun | None = None,
        carried_completed_nodes: list[str] | None = None,
        carried_gotos: list[str | Send] | None = None,
        runtime_context: RuntimeContext[Any] | None = None,
    ) -> GraphRunResult:
        if pre_reserved_active is not None:
            active = pre_reserved_active
            active.rollback_checkpoint_id = parent_checkpoint_id
            run_id = active.run_id
        else:
            run_id = self._env.id_gen.next_id("run")
            active = _ActiveThreadRun(
                run_id=run_id,
                cancel_event=asyncio.Event(),
                done_event=asyncio.Event(),
                rollback_checkpoint_id=parent_checkpoint_id,
            )
            self._active_runs[thread_id] = active
        generation = self._generation_fence.acquire(thread_id=thread_id, owner_id=owner_id)
        events: list[RunEvent] = []
        # Seed base_snapshots from current restored state so resume/recovery never resets DeltaChannel base to []!
        base_snapshots: dict[str, tuple[int, list[Any]]] = {
            ch_name: (start_step, copy.deepcopy(list(state.get(ch_name, []))))
            for ch_name, ch in self._schema.channels.items()
            if isinstance(ch, DeltaChannel)
        }
        accumulated_exit_deltas: dict[str, list[Any]] = {}
        current_cp_id = parent_checkpoint_id or self._env.id_gen.next_id("cp")
        step = start_step
        pending_resume = resume_command
        pending_carried_nodes = list(carried_completed_nodes or [])
        pending_carried_gotos = list(carried_gotos or [])
        deferred_queue: list[_ScheduledTask] = []
        steps_executed = 0

        try:
            # Persist initial pre-superstep checkpoint if starting fresh so mid-step writes have an anchor.
            if parent_checkpoint_id is None:
                await self._persist_checkpoint(
                    thread_id=thread_id,
                    checkpoint_id=current_cp_id,
                    parent_checkpoint_id=None,
                    step=step,
                    state=state,
                    next_nodes=tuple(t.node_name for t in tasks),
                    pending_interrupt=None,
                    generation=generation,
                    delta_writes={},
                    base_snapshots=base_snapshots,
                    scheduled_tasks=tasks,
                )

            while tasks:
                if active.cancel_event.is_set():
                    return GraphRunResult(
                        thread_id=thread_id,
                        run_id=run_id,
                        status="aborted",
                        step=step,
                        checkpoint_id=current_cp_id,
                        state=copy.deepcopy(state),
                        events=events,
                    )
                if steps_executed >= recursion_limit:
                    raise MeowFlowError(
                        f"Graph exceeded recursion_limit={recursion_limit} on thread '{thread_id}'",
                        error_code="RECURSION_LIMIT_EXCEEDED",
                        hint="Inspect cyclic edges or increase recursion_limit intentionally.",
                    )

                self._generation_fence.assert_valid(
                    thread_id=thread_id, owner_id=owner_id, generation=generation
                )
                step_anchor_cp = recover_checkpoint_id or current_cp_id
                prior_by_task: dict[str, PendingWriteRecord] = {}
                if recover_checkpoint_id is not None:
                    # Load partial writes persisted before a prior crash to skip already-finished branches.
                    prior_writes = await self._runtime.load_writes(
                        thread_id=thread_id,
                        checkpoint_id=recover_checkpoint_id,
                    )
                    prior_by_task = {w.task_id: w for w in prior_writes}
                    recover_checkpoint_id = None

                async def _run_single(
                    task: _ScheduledTask,
                    *,
                    anchor_cp: str = step_anchor_cp,
                    step_num: int = step,
                    res_cmd: ResumeCommand | None = pending_resume,
                    cached_writes: dict[str, PendingWriteRecord] = prior_by_task,
                    step_state: dict[str, Any] = state,
                ) -> tuple[_ScheduledTask, dict[str, Any], list[str | Send]]:
                    if task.task_id in cached_writes:
                        cached = cached_writes[task.task_id]
                        cached_payload = copy.deepcopy(cached.writes)
                        raw_gotos = cached_payload.pop("__meowflow_gotos__", None)
                        return task, cached_payload, self._deserialize_gotos(raw_gotos)
                    node_fn = self._nodes[task.node_name]
                    ctx = NodeContext(
                        thread_id=thread_id,
                        run_id=run_id,
                        step=step_num,
                        generation=generation,
                        node_name=task.node_name,
                        task_id=task.task_id,
                        env=self._env,
                        runtime=self._runtime,
                        effect_ledger=self._effect_ledger,
                        resume_command=res_cmd,
                        send_payload=task.send_payload,
                        runtime_context=runtime_context,
                        _events=events,
                    )
                    ctx.emit_event("node_started", {"step": step_num})
                    raw_out = node_fn(copy.deepcopy(step_state), ctx)
                    out = await raw_out if inspect.isawaitable(raw_out) else raw_out
                    writes: dict[str, Any] = {}
                    gotos: list[str | Send] = []
                    if isinstance(out, Command):
                        writes = dict(out.update)
                        if isinstance(out.goto, (str, Send)):
                            gotos = [out.goto]
                        elif out.goto is not None:
                            gotos = list(out.goto)
                    elif isinstance(out, dict):
                        writes = dict(out)
                    def _encode_write_val(v: Any) -> Any:
                        if isinstance(v, Overwrite):
                            return {"__overwrite__": True, "value": copy.deepcopy(v.value)}
                        if isinstance(v, RemoveItem):
                            return {"__remove__": True, "item_id": v.item_id}
                        return copy.deepcopy(v)

                    persisted_writes = {k: _encode_write_val(v) for k, v in writes.items()}
                    if gotos:
                        persisted_writes["__meowflow_gotos__"] = self._serialize_gotos(gotos)
                    await self._runtime.put_writes(
                        PendingWriteRecord(
                            thread_id=thread_id,
                            checkpoint_id=anchor_cp,
                            task_id=task.task_id,
                            node_name=task.node_name,
                            writes=persisted_writes,
                            created_at_utc=self._env.clock.now_utc(),
                        )
                    )
                    ctx.emit_event("node_completed", {"step": step_num})
                    return task, writes, gotos

                pending_resume = None
                results = await asyncio.gather(
                    *[_run_single(t) for t in tasks],
                    return_exceptions=True,
                )

                # Surface InterruptSignal or real errors after all sibling writes have flushed.
                interrupt_hits: list[tuple[_ScheduledTask, InterruptSignal]] = []
                first_error: BaseException | None = None
                writes_by_channel: dict[str, list[Any]] = {}
                delta_writes: dict[str, list[Any]] = {}
                explicit_gotos: list[str | Send] = []
                completed_nodes: list[str] = []

                for task_obj, item in zip(tasks, results, strict=True):
                    if isinstance(item, InterruptSignal):
                        interrupt_hits.append((task_obj, item))
                    elif isinstance(item, BaseException):
                        if first_error is None:
                            first_error = item
                    else:
                        done_task, node_writes, node_gotos = item
                        completed_nodes.append(done_task.node_name)
                        explicit_gotos.extend(node_gotos)
                        for ch_name, val in node_writes.items():
                            writes_by_channel.setdefault(ch_name, []).append(val)
                            if isinstance(self._schema.channels.get(ch_name), DeltaChannel):
                                if isinstance(val, Overwrite):
                                    batch: list[Any] = [{"__overwrite__": True, "value": copy.deepcopy(val.value)}]
                                elif isinstance(val, RemoveItem):
                                    batch = [{"__remove__": True, "item_id": val.item_id}]
                                elif isinstance(val, list):
                                    batch = val
                                else:
                                    batch = [val]
                                delta_writes.setdefault(ch_name, []).extend(batch)

                if first_error is not None:
                    raise first_error

                if interrupt_hits:
                    # FLOW-01: Preserve completed sibling writes & ALL parallel interrupted tasks!
                    int_task, sig = interrupt_hits[0]
                    interrupted_tasks = [t for t, _ in interrupt_hits]
                    interrupted_state = (
                        self._schema.apply_writes(state, writes_by_channel)
                        if writes_by_channel
                        else state
                    )
                    interrupt_cp = self._env.id_gen.next_id("cp")
                    pending_int: dict[str, Any] = {
                        "ticket_id": sig.ticket_id,
                        "action_digest": sig.action_digest,
                        "node_name": int_task.node_name,
                        "payload": sig.payload,
                        "sibling_completed_nodes": list(completed_nodes),
                        "sibling_gotos": self._serialize_gotos(explicit_gotos),
                        "all_interrupts": [
                            {
                                "ticket_id": s.ticket_id,
                                "action_digest": s.action_digest,
                                "node_name": t.node_name,
                                "payload": s.payload,
                            }
                            for t, s in interrupt_hits
                        ],
                    }
                    await self._persist_checkpoint(
                        thread_id=thread_id,
                        checkpoint_id=interrupt_cp,
                        parent_checkpoint_id=current_cp_id,
                        step=step,
                        state=interrupted_state,
                        next_nodes=tuple(t.node_name for t in interrupted_tasks),
                        pending_interrupt=pending_int,
                        generation=generation,
                        delta_writes=delta_writes,
                        base_snapshots=base_snapshots,
                        scheduled_tasks=interrupted_tasks,
                    )
                    return GraphRunResult(
                        thread_id=thread_id,
                        run_id=run_id,
                        status="interrupted",
                        step=step,
                        checkpoint_id=interrupt_cp,
                        state=copy.deepcopy(interrupted_state),
                        pending_interrupt=pending_int,
                        events=events,
                    )

                state = self._schema.apply_writes(state, writes_by_channel)
                if pending_carried_nodes:
                    completed_nodes = pending_carried_nodes + completed_nodes
                    pending_carried_nodes = []
                if pending_carried_gotos:
                    explicit_gotos = pending_carried_gotos + explicit_gotos
                    pending_carried_gotos = []
                step += 1
                steps_executed += 1
                raw_next_tasks = self._resolve_next_tasks(
                    completed_nodes=completed_nodes,
                    explicit_gotos=explicit_gotos,
                    state=state,
                    step=step,
                )
                immediate_tasks: list[_ScheduledTask] = []
                for nt in raw_next_tasks:
                    if nt.node_name in self._deferred_nodes:
                        if not any(dt.node_name == nt.node_name for dt in deferred_queue):
                            deferred_queue.append(nt)
                    else:
                        immediate_tasks.append(nt)
                if immediate_tasks:
                    next_tasks = immediate_tasks
                elif deferred_queue:
                    next_tasks = list(deferred_queue)
                    deferred_queue.clear()
                else:
                    next_tasks = []
                state = self._schema.finalize_superstep(state)

                next_cp_id = self._env.id_gen.next_id("cp")
                if self._durability == DurabilityMode.EXIT and next_tasks:
                    # Accumulate deltas across skipped intermediate steps so EXIT mode never loses DeltaChannel items!
                    for ch_name, items in delta_writes.items():
                        accumulated_exit_deltas.setdefault(ch_name, []).extend(items)
                else:
                    flush_deltas = delta_writes
                    if accumulated_exit_deltas:
                        flush_deltas = {k: list(v) for k, v in accumulated_exit_deltas.items()}
                        for ch_name, items in delta_writes.items():
                            flush_deltas.setdefault(ch_name, []).extend(items)
                        accumulated_exit_deltas.clear()
                    await self._persist_checkpoint(
                        thread_id=thread_id,
                        checkpoint_id=next_cp_id,
                        parent_checkpoint_id=current_cp_id,
                        step=step,
                        state=state,
                        next_nodes=tuple(t.node_name for t in next_tasks),
                        pending_interrupt=None,
                        generation=generation,
                        delta_writes=flush_deltas,
                        base_snapshots=base_snapshots,
                        scheduled_tasks=next_tasks,
                    )
                    current_cp_id = next_cp_id
                tasks = next_tasks

            return GraphRunResult(
                thread_id=thread_id,
                run_id=run_id,
                status="completed",
                step=step,
                checkpoint_id=current_cp_id,
                state=copy.deepcopy(state),
                events=events,
            )
        finally:
            self._generation_fence.release(
                thread_id=thread_id, owner_id=owner_id, generation=generation
            )
            active.done_event.set()
            if self._active_runs.get(thread_id) is active:
                self._active_runs.pop(thread_id, None)

    def bind_temporal_bridge(self, bridge: Any) -> dict[str, Any]:
        """Bind this compiled graph to a `TemporalLiveRuntimeBridge` for live worker dispatch."""
        timeout_kwargs = bridge.build_activity_timeout_kwargs()
        return {
            "topology_hash": self.topology_hash,
            "task_queue": bridge.config.task_queue,
            "namespace": bridge.config.namespace,
            "activity_timeouts": timeout_kwargs,
            "runner": self.ainvoke,
            "resumer": self.aresume,
        }


_STEP_REGISTRY: dict[int, str] = {}


def step(name: str | None = None) -> Callable[[NodeFn], NodeFn]:
    """Functional @step decorator tagging a workflow step for compilation into StateGraph."""

    def _decorator(fn: NodeFn) -> NodeFn:
        _STEP_REGISTRY[id(fn)] = name or str(getattr(fn, "__name__", "step"))
        return fn

    return _decorator


def workflow(
    steps: Sequence[NodeFn],
    *,
    schema: StateSchema,
    runtime: DurableExecutionBackend | None = None,
    env: DeterministicEnv | None = None,
    durability: DurabilityMode = DurabilityMode.SYNC,
) -> CompiledGraph:
    """Compile an ordered sequence of @step functions onto the exact same Pregel StateGraph."""
    if not steps:
        raise ValueError("workflow() requires at least one step function")
    graph = StateGraph(schema)
    prev = START
    for idx, fn in enumerate(steps):
        step_name = _STEP_REGISTRY.get(id(fn), getattr(fn, "__name__", f"step_{idx}"))
        graph.add_node(step_name, fn)
        graph.add_edge(prev, step_name)
        prev = step_name
    graph.add_edge(prev, END)
    return graph.compile(runtime=runtime, env=env, durability=durability)
