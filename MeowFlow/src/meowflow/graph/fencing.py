"""Side-effect fencing: ToolEffectRecord, Outbox Effectively-Once, LIFO Saga, Generation Fence & SLA timers."""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from meowflow.domain.errors import (
    ApprovalIndeterminateError,
    WorkflowBlockedError,
)
from meowflow.domain.ports import ClockPort, SystemClock, sha256_hex


class ToolEffectStatus(StrEnum):
    """Explicit lifecycle state separating uncertain crash facts from confirmed commits."""

    PENDING_UNCERTAIN = "pending_uncertain"
    COMMITTED = "committed"
    FAILED_CLEAN = "failed_clean"
    COMPENSATED = "compensated"


class ToolEffectRecord(BaseModel):
    """Durable side-effect ledger entry preventing blind double-writes on replay."""

    model_config = ConfigDict(extra="forbid")

    effect_id: str
    run_id: str
    thread_id: str
    step: int
    tool_name: str
    idempotency_key: str
    action_digest: str
    status: ToolEffectStatus = ToolEffectStatus.PENDING_UNCERTAIN
    result_summary: dict[str, Any] | None = None
    recorded_at_utc: datetime


class RecoveryInspection(BaseModel):
    """Separates observed crash facts from whether automatic replay is safe."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    thread_id: str
    safe_to_auto_replay: bool
    uncertain_effect_ids: tuple[str, ...] = ()
    committed_effect_ids: tuple[str, ...] = ()
    reason: str = ""


class EffectLedger:
    """In-memory / injectable ledger tracking side effects for recovery inspection."""

    def __init__(self, *, clock: ClockPort | None = None) -> None:
        self._clock = clock or SystemClock()
        self._records: dict[str, ToolEffectRecord] = {}

    def begin_effect(
        self,
        *,
        effect_id: str,
        run_id: str,
        thread_id: str,
        step: int,
        tool_name: str,
        idempotency_key: str,
        arguments: dict[str, Any],
    ) -> ToolEffectRecord:
        record = ToolEffectRecord(
            effect_id=effect_id,
            run_id=run_id,
            thread_id=thread_id,
            step=step,
            tool_name=tool_name,
            idempotency_key=idempotency_key,
            action_digest=sha256_hex({"tool_name": tool_name, "arguments": arguments}),
            status=ToolEffectStatus.PENDING_UNCERTAIN,
            recorded_at_utc=self._clock.now_utc(),
        )
        self._records[effect_id] = record
        return record

    def mark_committed(
        self,
        effect_id: str,
        *,
        result_summary: dict[str, Any] | None = None,
    ) -> ToolEffectRecord:
        rec = self._records[effect_id]
        rec.status = ToolEffectStatus.COMMITTED
        rec.result_summary = dict(result_summary or {})
        return rec

    def mark_failed_clean(self, effect_id: str) -> ToolEffectRecord:
        rec = self._records[effect_id]
        rec.status = ToolEffectStatus.FAILED_CLEAN
        return rec

    def mark_compensated(self, effect_id: str) -> ToolEffectRecord:
        rec = self._records[effect_id]
        rec.status = ToolEffectStatus.COMPENSATED
        return rec

    def inspect_recovery(self, thread_id: str) -> RecoveryInspection:
        thread_records = [r for r in self._records.values() if r.thread_id == thread_id]
        uncertain = tuple(
            r.effect_id
            for r in thread_records
            if r.status == ToolEffectStatus.PENDING_UNCERTAIN
        )
        committed = tuple(
            r.effect_id
            for r in thread_records
            if r.status == ToolEffectStatus.COMMITTED
        )
        if uncertain:
            return RecoveryInspection(
                thread_id=thread_id,
                safe_to_auto_replay=False,
                uncertain_effect_ids=uncertain,
                committed_effect_ids=committed,
                reason=(
                    f"Thread '{thread_id}' has {len(uncertain)} uncertain side effect(s); "
                    "automatic replay forbidden to prevent duplicate external mutations."
                ),
            )
        return RecoveryInspection(
            thread_id=thread_id,
            safe_to_auto_replay=True,
            uncertain_effect_ids=(),
            committed_effect_ids=committed,
            reason="All recorded side effects are resolved; safe to resume.",
        )

    def assert_safe_to_advance(self, thread_id: str) -> None:
        inspection = self.inspect_recovery(thread_id)
        if not inspection.safe_to_auto_replay:
            raise ApprovalIndeterminateError(inspection.reason)


class IdempotencyOutbox:
    """Effectively-Once = At-Least-Once + UNIQUE(idempotency_key) atomic store."""

    def __init__(self, *, clock: ClockPort | None = None) -> None:
        self._clock = clock or SystemClock()
        self._committed: dict[str, dict[str, Any]] = {}
        self._key_locks: dict[str, asyncio.Lock] = {}

    def has_key(self, idempotency_key: str) -> bool:
        return idempotency_key in self._committed

    def get_result(self, idempotency_key: str) -> dict[str, Any] | None:
        entry = self._committed.get(idempotency_key)
        return dict(entry["result"]) if entry is not None else None

    async def execute_once(
        self,
        *,
        idempotency_key: str,
        action_digest: str,
        fn: Callable[[], Awaitable[dict[str, Any]] | dict[str, Any]],
    ) -> tuple[dict[str, Any], bool]:
        """Run `fn` at most once per idempotency_key (serialized in-flight); reject digest mismatches."""
        key_lock = self._key_locks.setdefault(idempotency_key, asyncio.Lock())
        async with key_lock:
            existing = self._committed.get(idempotency_key)
            if existing is not None:
                if existing["action_digest"] != action_digest:
                    raise WorkflowBlockedError(
                        f"Idempotency key '{idempotency_key}' reused with conflicting payload digest"
                    )
                return dict(existing["result"]), True

            raw = fn()
            result = await raw if inspect.isawaitable(raw) else raw
            self._committed[idempotency_key] = {
                "action_digest": action_digest,
                "result": dict(result),
                "committed_at_utc": self._clock.now_utc().isoformat(),
            }
            return dict(result), False


@dataclass(slots=True)
class SagaStep:
    step_name: str
    compensate: Callable[[str], Awaitable[None] | None]


@dataclass(slots=True)
class ReconciliationItem:
    run_id: str
    step_name: str
    compensation_key: str
    error: str
    recorded_at_utc: datetime


class SagaOrchestrator:
    """Cross-service LIFO idempotent Saga compensator with human reconciliation queue."""

    def __init__(self, *, run_id: str, clock: ClockPort | None = None) -> None:
        self._run_id = run_id
        self._clock = clock or SystemClock()
        self._stack: list[SagaStep] = []
        self._executed_keys: set[str] = set()
        self.compensated_steps: list[str] = []
        self.reconciliation_queue: list[ReconciliationItem] = []

    def register(
        self,
        step_name: str,
        compensate: Callable[[str], Awaitable[None] | None],
    ) -> None:
        self._stack.append(SagaStep(step_name=step_name, compensate=compensate))

    async def compensate_all(self) -> list[str]:
        """Run compensations in strict LIFO order with idempotent keys; route failures to queue."""
        executed_now: list[str] = []
        while self._stack:
            step = self._stack.pop()
            comp_key = f"{self._run_id}:comp_{step.step_name}"
            if comp_key in self._executed_keys:
                continue
            try:
                outcome = step.compensate(comp_key)
                if inspect.isawaitable(outcome):
                    await outcome
                self._executed_keys.add(comp_key)
                self.compensated_steps.append(step.step_name)
                executed_now.append(step.step_name)
            except Exception as exc:  # noqa: BLE001
                self.reconciliation_queue.append(
                    ReconciliationItem(
                        run_id=self._run_id,
                        step_name=step.step_name,
                        compensation_key=comp_key,
                        error=str(exc),
                        recorded_at_utc=self._clock.now_utc(),
                    )
                )
        return executed_now


@dataclass(slots=True)
class LeaseRecord:
    thread_id: str
    owner_id: str
    generation: int
    expires_at_utc: datetime


class GenerationFence:
    """Monotonic generation token & lease ownership preventing multi-replica split-brain writes."""

    def __init__(self, *, clock: ClockPort | None = None, lease_ttl_seconds: float = 30.0) -> None:
        self._clock = clock or SystemClock()
        self._lease_ttl_seconds = lease_ttl_seconds
        self._leases: dict[str, LeaseRecord] = {}
        self._last_generation: dict[str, int] = {}

    def acquire(self, *, thread_id: str, owner_id: str) -> int:
        now = self._clock.now_utc()
        existing = self._leases.get(thread_id)
        if existing is not None and existing.owner_id != owner_id and existing.expires_at_utc > now:
            raise WorkflowBlockedError(
                f"Thread '{thread_id}' is actively owned by '{existing.owner_id}' "
                f"(generation={existing.generation}) until {existing.expires_at_utc.isoformat()}"
            )
        prev_gen = max(
            existing.generation if existing is not None else 0,
            self._last_generation.get(thread_id, 0),
        )
        next_gen = prev_gen + 1
        self._last_generation[thread_id] = next_gen
        self._leases[thread_id] = LeaseRecord(
            thread_id=thread_id,
            owner_id=owner_id,
            generation=next_gen,
            expires_at_utc=now + timedelta(seconds=self._lease_ttl_seconds),
        )
        return next_gen

    def renew(self, *, thread_id: str, owner_id: str, generation: int) -> None:
        self.assert_valid(thread_id=thread_id, owner_id=owner_id, generation=generation)
        self._leases[thread_id].expires_at_utc = self._clock.now_utc() + timedelta(
            seconds=self._lease_ttl_seconds
        )

    def assert_valid(self, *, thread_id: str, owner_id: str, generation: int) -> None:
        current = self._leases.get(thread_id)
        if current is None:
            raise WorkflowBlockedError(f"No active generation lease for thread '{thread_id}'")
        if current.owner_id != owner_id or current.generation != generation:
            raise WorkflowBlockedError(
                f"Stale generation fence for thread '{thread_id}': "
                f"got ({owner_id}, gen={generation}), active is ({current.owner_id}, gen={current.generation})"
            )
        now = self._clock.now_utc()
        if current.expires_at_utc <= now:
            raise WorkflowBlockedError(
                f"Expired generation lease for thread '{thread_id}': "
                f"expired at {current.expires_at_utc.isoformat()} <= {now.isoformat()}"
            )

    def release(self, *, thread_id: str, owner_id: str, generation: int) -> None:
        current = self._leases.get(thread_id)
        if current is not None and current.owner_id == owner_id and current.generation == generation:
            self._leases.pop(thread_id, None)


class SlaAction(StrEnum):
    NONE = "none"
    REMIND = "remind"
    ESCALATE = "escalate"
    FAIL_CLOSED_CANCEL = "fail_closed_cancel"


class SlaTimerPolicy(BaseModel):
    """Standard HITL approval inbox SLA schedule (T+4h / T+12h / T+24h Fail-Closed)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    remind_after_hours: float = Field(default=4.0, gt=0.0)
    escalate_after_hours: float = Field(default=12.0, gt=0.0)
    cancel_after_hours: float = Field(default=24.0, gt=0.0)


@dataclass(slots=True)
class SlaTicketState:
    ticket_id: str
    created_at_utc: datetime
    reminded: bool = False
    escalated: bool = False
    cancelled: bool = False


class SlaTimerEvaluator:
    """Deterministic ClockPort-driven HITL SLA evaluator (T+4h remind, T+12h escalate, T+24h cancel)."""

    def __init__(
        self,
        *,
        policy: SlaTimerPolicy | None = None,
        clock: ClockPort | None = None,
    ) -> None:
        self._policy = policy or SlaTimerPolicy()
        self._clock = clock or SystemClock()
        self._tickets: dict[str, SlaTicketState] = {}

    def register_ticket(self, ticket_id: str) -> SlaTicketState:
        state = SlaTicketState(ticket_id=ticket_id, created_at_utc=self._clock.now_utc())
        self._tickets[ticket_id] = state
        return state

    def evaluate(self, ticket_id: str) -> SlaAction:
        state = self._tickets[ticket_id]
        if state.cancelled:
            return SlaAction.NONE
        elapsed_hours = (self._clock.now_utc() - state.created_at_utc).total_seconds() / 3600.0
        if elapsed_hours >= self._policy.cancel_after_hours:
            state.cancelled = True
            return SlaAction.FAIL_CLOSED_CANCEL
        if elapsed_hours >= self._policy.escalate_after_hours and not state.escalated:
            state.escalated = True
            return SlaAction.ESCALATE
        if elapsed_hours >= self._policy.remind_after_hours and not state.reminded:
            state.reminded = True
            return SlaAction.REMIND
        return SlaAction.NONE
