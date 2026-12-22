"""Temporal Durable Execution Adapter (Activity heartbeats, 3-level timeouts, Signals & patched())."""

from __future__ import annotations

import copy
import importlib
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from meowflow.domain.errors import WorkflowBlockedError
from meowflow.domain.ports import ClockPort, SystemClock
from meowflow.graph.durable.base import CheckpointRecord, PendingWriteRecord


class TemporalActivityPolicy(BaseModel):
    """Temporal 3-level timeout policy separating single attempt, schedule, and heartbeat."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    start_to_close_seconds: float = Field(default=60.0, gt=0.0)
    schedule_to_close_seconds: float = Field(default=300.0, gt=0.0)
    heartbeat_timeout_seconds: float = Field(default=15.0, gt=0.0)
    max_attempts: int = Field(default=3, ge=1)


@dataclass(slots=True)
class HeartbeatEntry:
    activity_id: str
    cursor: str
    recorded_at_utc: datetime


@dataclass(slots=True)
class ActivityHeartbeatTracker:
    """Tracks Temporal activity.heartbeat(cursor) progress for long-running streaming/batch tasks."""

    clock: ClockPort = field(default_factory=SystemClock)
    heartbeats: list[HeartbeatEntry] = field(default_factory=list)

    def heartbeat(self, activity_id: str, cursor: str) -> HeartbeatEntry:
        entry = HeartbeatEntry(
            activity_id=activity_id,
            cursor=cursor,
            recorded_at_utc=self.clock.now_utc(),
        )
        self.heartbeats.append(entry)
        return entry

    def latest_cursor(self, activity_id: str) -> str | None:
        for item in reversed(self.heartbeats):
            if item.activity_id == activity_id:
                return item.cursor
        return None


class TemporalDurableRuntime:
    """Temporal-aligned DurableExecutionBackend with workflow.patched(), Signals & offline parity.

    Uses lazy optional `temporalio` integration so production workers connect directly to a
    Temporal cluster while local dev & CI run the exact same contract suite with zero Docker.
    """

    def __init__(
        self,
        *,
        namespace: str = "meowflow",
        task_queue: str = "meowflow-workflows",
        activity_policy: TemporalActivityPolicy | None = None,
        clock: ClockPort | None = None,
    ) -> None:
        self._namespace = namespace
        self._task_queue = task_queue
        self._activity_policy = activity_policy or TemporalActivityPolicy()
        self._clock = clock or SystemClock()
        self.heartbeat_tracker = ActivityHeartbeatTracker(clock=self._clock)
        self._checkpoints: dict[str, list[CheckpointRecord]] = {}
        self._writes: dict[tuple[str, str], dict[str, PendingWriteRecord]] = {}
        self._deltas: dict[tuple[str, str], list[tuple[int, list[Any]]]] = {}
        self._blocked: dict[str, str] = {}
        self._patches: dict[str, set[str]] = {}
        self._signals: dict[str, list[dict[str, Any]]] = {}

    @property
    def backend_name(self) -> str:
        return "temporal"

    @property
    def namespace(self) -> str:
        return self._namespace

    @property
    def task_queue(self) -> str:
        return self._task_queue

    @property
    def activity_policy(self) -> TemporalActivityPolicy:
        return self._activity_policy

    async def deliver_signal(self, *, thread_id: str, signal_name: str, payload: dict[str, Any]) -> None:
        """Buffer an external Temporal Signal (e.g., async HITL approval) for deterministic wakeup."""
        self._signals.setdefault(thread_id, []).append(
            {
                "signal_name": signal_name,
                "payload": copy.deepcopy(payload),
                "delivered_at_utc": self._clock.now_utc().isoformat(),
            }
        )

    async def drain_signals(self, *, thread_id: str) -> list[dict[str, Any]]:
        signals = self._signals.pop(thread_id, [])
        return copy.deepcopy(signals)

    async def save_checkpoint(
        self,
        *,
        thread_id: str,
        checkpoint_id: str,
        step: int,
        state: dict[str, Any],
        parent_checkpoint_id: str | None = None,
    ) -> None:
        await self.save_checkpoint_record(
            CheckpointRecord(
                thread_id=thread_id,
                checkpoint_id=checkpoint_id,
                parent_checkpoint_id=parent_checkpoint_id,
                step=step,
                state=copy.deepcopy(state),
                created_at_utc=self._clock.now_utc(),
            )
        )

    async def load_latest_checkpoint(self, *, thread_id: str) -> dict[str, Any] | None:
        rec = await self.load_latest_record(thread_id=thread_id)
        return copy.deepcopy(rec.state) if rec is not None else None

    async def save_checkpoint_record(self, record: CheckpointRecord) -> None:
        bucket = self._checkpoints.setdefault(record.thread_id, [])
        bucket = [c for c in bucket if c.checkpoint_id != record.checkpoint_id]
        bucket.append(record.model_copy(deep=True))
        self._checkpoints[record.thread_id] = bucket

    async def load_latest_record(self, *, thread_id: str) -> CheckpointRecord | None:
        bucket = self._checkpoints.get(thread_id)
        if not bucket:
            return None
        return bucket[-1].model_copy(deep=True)

    async def load_checkpoint_record(
        self,
        *,
        thread_id: str,
        checkpoint_id: str,
    ) -> CheckpointRecord | None:
        for rec in self._checkpoints.get(thread_id, []):
            if rec.checkpoint_id == checkpoint_id:
                return rec.model_copy(deep=True)
        return None

    async def list_history(self, *, thread_id: str) -> list[CheckpointRecord]:
        return [rec.model_copy(deep=True) for rec in self._checkpoints.get(thread_id, [])]

    async def put_writes(self, record: PendingWriteRecord) -> None:
        bucket = self._writes.setdefault((record.thread_id, record.checkpoint_id), {})
        bucket[record.task_id] = record.model_copy(deep=True)

    async def load_writes(
        self,
        *,
        thread_id: str,
        checkpoint_id: str,
    ) -> list[PendingWriteRecord]:
        bucket = self._writes.get((thread_id, checkpoint_id), {})
        return [bucket[k].model_copy(deep=True) for k in sorted(bucket.keys())]

    async def append_delta(
        self,
        *,
        thread_id: str,
        channel_name: str,
        step: int,
        delta_items: list[Any],
    ) -> None:
        self._deltas.setdefault((thread_id, channel_name), []).append(
            (step, copy.deepcopy(delta_items))
        )

    async def load_deltas(
        self,
        *,
        thread_id: str,
        channel_name: str,
        after_step: int = -1,
    ) -> list[tuple[int, list[Any]]]:
        rows = self._deltas.get((thread_id, channel_name), [])
        return [(step, copy.deepcopy(items)) for step, items in rows if step > after_step]

    async def copy_thread(
        self,
        *,
        source_thread_id: str,
        target_thread_id: str,
        up_to_checkpoint_id: str | None = None,
    ) -> str:
        if source_thread_id in self._blocked:
            raise WorkflowBlockedError(
                f"Cannot fork blocked thread '{source_thread_id}': {self._blocked[source_thread_id]}"
            )
        source = self._checkpoints.get(source_thread_id)
        if not source:
            raise KeyError(f"Source thread '{source_thread_id}' has no checkpoints")

        selected: list[CheckpointRecord] = []
        found = up_to_checkpoint_id is None
        for rec in source:
            selected.append(rec)
            if up_to_checkpoint_id is not None and rec.checkpoint_id == up_to_checkpoint_id:
                found = True
                break
        if not found:
            raise KeyError(
                f"Checkpoint '{up_to_checkpoint_id}' not found in thread '{source_thread_id}'"
            )

        id_map: dict[str, str] = {}
        copied: list[CheckpointRecord] = []
        for idx, rec in enumerate(selected, start=1):
            new_cp = f"{target_thread_id}_cp_{idx:04d}"
            id_map[rec.checkpoint_id] = new_cp
            new_parent = (
                id_map.get(rec.parent_checkpoint_id) if rec.parent_checkpoint_id is not None else None
            )
            copied.append(
                rec.model_copy(
                    deep=True,
                    update={
                        "thread_id": target_thread_id,
                        "checkpoint_id": new_cp,
                        "parent_checkpoint_id": new_parent,
                        "generation": 1,
                    },
                )
            )
        self._checkpoints[target_thread_id] = copied

        max_step = selected[-1].step
        for (tid, ch_name), items in list(self._deltas.items()):
            if tid == source_thread_id:
                self._deltas[(target_thread_id, ch_name)] = [
                    (step, copy.deepcopy(delta)) for step, delta in items if step <= max_step
                ]
        if source_thread_id in self._patches:
            self._patches[target_thread_id] = set(self._patches[source_thread_id])
        return copied[-1].checkpoint_id

    async def mark_lineage_blocked(self, *, thread_id: str, reason: str) -> None:
        self._blocked[thread_id] = reason

    async def is_lineage_blocked(self, *, thread_id: str) -> tuple[bool, str]:
        if thread_id in self._blocked:
            return True, self._blocked[thread_id]
        return False, ""

    async def record_patch(self, *, thread_id: str, change_id: str) -> bool:
        bucket = self._patches.setdefault(thread_id, set())
        if change_id in bucket:
            return False
        bucket.add(change_id)
        return True

    async def has_patch(self, *, thread_id: str, change_id: str) -> bool:
        return change_id in self._patches.get(thread_id, set())


@dataclass(frozen=True, slots=True)
class TemporalWorkerConfig:
    """Production Temporal cluster connection & worker configuration."""

    target_host: str = "127.0.0.1:7233"
    namespace: str = "meowflow"
    task_queue: str = "meowflow-workflows"
    activity_policy: TemporalActivityPolicy = field(default_factory=TemporalActivityPolicy)


class TemporalLiveRuntimeBridge:
    """Wave 4 P11: Lazy-imported `temporalio` Client/Worker bridge (activate via `uv sync --extra temporal`)."""

    def __init__(self, config: TemporalWorkerConfig | None = None) -> None:
        self.config = config or TemporalWorkerConfig()
        self._client: Any = None

    @staticmethod
    def _import_temporalio() -> tuple[Any, Any, Any]:
        try:
            client_mod = importlib.import_module("temporalio.client")
            worker_mod = importlib.import_module("temporalio.worker")
            common_mod = importlib.import_module("temporalio.common")
        except ImportError as exc:
            raise RuntimeError(
                "temporalio is required for TemporalLiveRuntimeBridge. "
                "Install via `uv sync --extra temporal` in MeowFlow."
            ) from exc
        return client_mod, worker_mod, common_mod

    def build_activity_timeout_kwargs(self) -> dict[str, Any]:
        """Return standard Temporal 3-level timeout kwargs + RetryPolicy for `workflow.execute_activity(...)`."""
        p = self.config.activity_policy
        retry_policy: Any
        try:
            _, _, common_mod = self._import_temporalio()
            retry_policy = common_mod.RetryPolicy(maximum_attempts=p.max_attempts)
        except RuntimeError:
            retry_policy = {"maximum_attempts": p.max_attempts}
        return {
            "start_to_close_timeout": timedelta(seconds=p.start_to_close_seconds),
            "schedule_to_close_timeout": timedelta(seconds=p.schedule_to_close_seconds),
            "heartbeat_timeout": timedelta(seconds=p.heartbeat_timeout_seconds),
            "retry_policy": retry_policy,
        }

    async def connect(self) -> Any:
        client_mod, _, _ = self._import_temporalio()
        self._client = await client_mod.Client.connect(
            self.config.target_host,
            namespace=self.config.namespace,
        )
        return self._client

    def build_worker(
        self,
        *,
        workflows: Sequence[type[Any]],
        activities: Sequence[Any],
        client: Any | None = None,
    ) -> Any:
        _, worker_mod, _ = self._import_temporalio()
        active_client = client if client is not None else self._client
        if active_client is None:
            raise RuntimeError("Temporal client is not connected. Call `await bridge.connect()` first.")
        return worker_mod.Worker(
            active_client,
            task_queue=self.config.task_queue,
            workflows=list(workflows),
            activities=list(activities),
        )

    async def start_workflow(
        self,
        workflow: Any,
        arg: Any,
        *,
        workflow_id: str,
        client: Any | None = None,
    ) -> Any:
        active_client = client if client is not None else self._client
        if active_client is None:
            active_client = await self.connect()
        return await active_client.start_workflow(
            workflow,
            arg,
            id=workflow_id,
            task_queue=self.config.task_queue,
        )

    async def signal_workflow(
        self,
        *,
        workflow_id: str,
        signal_name: str,
        payload: dict[str, Any],
        client: Any | None = None,
    ) -> None:
        active_client = client if client is not None else self._client
        if active_client is None:
            active_client = await self.connect()
        handle = active_client.get_workflow_handle(workflow_id)
        await handle.signal(signal_name, payload)
