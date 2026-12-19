"""Unified DurableExecutionBackend protocol shared across SQLite, DBOS-PG, and Temporal."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field


class DurabilityMode(StrEnum):
    """3 checkpoint flush durability modes matching LangGraph semantics."""

    SYNC = "sync"
    ASYNC = "async"
    EXIT = "exit"


class CheckpointRecord(BaseModel):
    """Immutable durable checkpoint persisted after every committed superstep."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    thread_id: str
    checkpoint_id: str
    parent_checkpoint_id: str | None = None
    step: int = Field(ge=0)
    state: dict[str, Any]
    next_nodes: tuple[str, ...] = ()
    topology_hash: str = ""
    pending_interrupt: dict[str, Any] | None = None
    generation: int = Field(default=1, ge=1)
    created_at_utc: datetime


class PendingWriteRecord(BaseModel):
    """Per-branch completed write persisted mid-superstep to skip finished work on crash replay."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    thread_id: str
    checkpoint_id: str
    task_id: str
    node_name: str
    writes: dict[str, Any]
    created_at_utc: datetime


@runtime_checkable
class DurableExecutionBackend(Protocol):
    """Contract implemented identically by SQLiteCheckpointer, DBOSPostgresRuntime, and TemporalDurableRuntime."""

    @property
    def backend_name(self) -> str: ...

    async def save_checkpoint(
        self,
        *,
        thread_id: str,
        checkpoint_id: str,
        step: int,
        state: dict[str, Any],
        parent_checkpoint_id: str | None = None,
    ) -> None: ...

    async def load_latest_checkpoint(
        self,
        *,
        thread_id: str,
    ) -> dict[str, Any] | None: ...

    async def save_checkpoint_record(self, record: CheckpointRecord) -> None: ...

    async def load_latest_record(self, *, thread_id: str) -> CheckpointRecord | None: ...

    async def load_checkpoint_record(
        self,
        *,
        thread_id: str,
        checkpoint_id: str,
    ) -> CheckpointRecord | None: ...

    async def list_history(self, *, thread_id: str) -> list[CheckpointRecord]: ...

    async def put_writes(self, record: PendingWriteRecord) -> None: ...

    async def load_writes(
        self,
        *,
        thread_id: str,
        checkpoint_id: str,
    ) -> list[PendingWriteRecord]: ...

    async def append_delta(
        self,
        *,
        thread_id: str,
        channel_name: str,
        step: int,
        delta_items: list[Any],
    ) -> None: ...

    async def load_deltas(
        self,
        *,
        thread_id: str,
        channel_name: str,
        after_step: int = -1,
    ) -> list[tuple[int, list[Any]]]: ...

    async def copy_thread(
        self,
        *,
        source_thread_id: str,
        target_thread_id: str,
        up_to_checkpoint_id: str | None = None,
    ) -> str: ...

    async def mark_lineage_blocked(self, *, thread_id: str, reason: str) -> None: ...

    async def is_lineage_blocked(self, *, thread_id: str) -> tuple[bool, str]: ...

    async def record_patch(self, *, thread_id: str, change_id: str) -> bool: ...

    async def has_patch(self, *, thread_id: str, change_id: str) -> bool: ...
