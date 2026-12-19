"""3-Level Ops Kill Switch & Pydantic AI Crash-Safe Side-Effect Ledger (`ToolEffectRecord`)."""

from __future__ import annotations

from dataclasses import dataclass

from meowhub.models import KillSwitchLevel, ToolEffectRecord


@dataclass
class HubKillSwitchState:
    level: KillSwitchLevel = KillSwitchLevel.NORMAL
    reason: str = "normal_operation"
    updated_by: str = "system"

    def allow_high_risk_writes(self) -> bool:
        return self.level == KillSwitchLevel.NORMAL

    def allow_new_sandboxes(self) -> bool:
        return self.level in (KillSwitchLevel.NORMAL, KillSwitchLevel.DEGRADED_READ_ONLY)

    def allow_any_execution(self) -> bool:
        return self.level != KillSwitchLevel.GLOBAL_KILL


class HubKillSwitchController:
    def __init__(self) -> None:
        self._state = HubKillSwitchState()

    def set_level(self, level: KillSwitchLevel, reason: str, updated_by: str = "ops") -> HubKillSwitchState:
        self._state = HubKillSwitchState(level=level, reason=reason, updated_by=updated_by)
        return self._state

    @property
    def state(self) -> HubKillSwitchState:
        return self._state


class CrashSafeToolEffectLedger:
    """Tracks external side-effects so interrupted `started` calls become `unknown_after_crash`."""

    def __init__(self) -> None:
        self._records: dict[str, ToolEffectRecord] = {}

    def record_started(
        self,
        *,
        tool_call_id: str,
        session_id: str,
        tool_name: str,
        idempotency_key: str,
    ) -> ToolEffectRecord:
        rec = ToolEffectRecord(
            tool_call_id=tool_call_id,
            session_id=session_id,
            tool_name=tool_name,
            idempotency_key=idempotency_key,
            state="started",
        )
        self._records[tool_call_id] = rec
        return rec

    def record_completed(self, tool_call_id: str) -> None:
        if tool_call_id in self._records:
            self._records[tool_call_id].state = "completed"

    def record_failed(self, tool_call_id: str) -> None:
        if tool_call_id in self._records:
            self._records[tool_call_id].state = "failed"

    def reconcile_after_crash(self, session_id: str) -> list[ToolEffectRecord]:
        """Flag every in-flight `started` side-effect as `unknown_after_crash` to gate replay."""
        unresolved: list[ToolEffectRecord] = []
        for rec in self._records.values():
            if rec.session_id == session_id and rec.state == "started":
                rec.state = "unknown_after_crash"
                unresolved.append(rec)
        return unresolved

    def list_unresolved(self, session_id: str) -> list[ToolEffectRecord]:
        return [
            r
            for r in self._records.values()
            if r.session_id == session_id and r.state in ("started", "unknown_after_crash")
        ]
