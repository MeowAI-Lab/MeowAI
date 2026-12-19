"""External Dialog State Tracker (DST) + Persist-First Monotonic Revision + Silent Session Rotation.

Implements Ch05 §5.3 & Ch13 §13.2:
- Persists `current_intent`, `entity_id`, `verified_slots`, `consent_records`, `pci_recording_paused`
  outside the LLM context window (memory in zero-Docker mode; Redis-ready interface in prod).
- Enforces **Persist-First Monotonic Revision**: `bump_revision()` MUST persist before querying
  any slow-brain backend action so stale replies are guaranteed discarded.
- Supports silent session rotation on turn gaps for >30m/60m enterprise calls without losing state.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass

from meowvoice.models import DialogStateTracker, utc_now_iso


@dataclass(frozen=True)
class RotationDecision:
    rotated: bool
    new_rotation_count: int
    carryover_system_prompt: str


class ExternalDstStore:
    """Authoritative external Dialog State Tracker with monotonic revision persistence."""

    def __init__(self, rotation_minutes: int = 30) -> None:
        self.rotation_seconds = max(60, rotation_minutes * 60)
        self._states: dict[str, DialogStateTracker] = {}
        self._session_started_at: dict[str, float] = {}
        self._lock = asyncio.Lock()

    async def get_or_create(
        self,
        session_id: str,
        *,
        tenant_id: str = "org-default",
    ) -> DialogStateTracker:
        async with self._lock:
            existing = self._states.get(session_id)
            if existing is None:
                existing = DialogStateTracker(session_id=session_id, tenant_id=tenant_id)
                self._states[session_id] = existing
                self._session_started_at[session_id] = time.monotonic()
            return existing.model_copy(deep=True)

    async def persist_revision_bump(self, session_id: str) -> int:
        """Persist monotonic revision BEFORE dispatching any backend/tool call (Ch13 §13.2 rule)."""
        async with self._lock:
            state = self._states.get(session_id)
            if state is None:
                state = DialogStateTracker(session_id=session_id)
                self._states[session_id] = state
                self._session_started_at[session_id] = time.monotonic()
            state.revision += 1
            state.updated_at = utc_now_iso()
            return state.revision

    async def current_revision(self, session_id: str) -> int:
        async with self._lock:
            state = self._states.get(session_id)
            return state.revision if state is not None else 0

    async def update_slots(
        self,
        session_id: str,
        *,
        current_intent: str | None = None,
        entity_id: str | None = None,
        slots: dict[str, object] | None = None,
        consent_record: str | None = None,
        recording_consented: bool | None = None,
        pci_recording_paused: bool | None = None,
    ) -> DialogStateTracker:
        async with self._lock:
            state = self._states.get(session_id)
            if state is None:
                state = DialogStateTracker(session_id=session_id)
                self._states[session_id] = state
                self._session_started_at[session_id] = time.monotonic()
            if current_intent is not None:
                state.current_intent = current_intent
            if entity_id is not None:
                state.entity_id = entity_id
            if slots:
                state.verified_slots.update(slots)
            if consent_record is not None:
                state.consent_records.append(consent_record)
            if recording_consented is not None:
                state.recording_consented = recording_consented
            if pci_recording_paused is not None:
                state.pci_recording_paused = pci_recording_paused
            state.updated_at = utc_now_iso()
            return state.model_copy(deep=True)

    async def maybe_rotate_session_on_turn_gap(
        self,
        session_id: str,
        *,
        elapsed_override_s: float | None = None,
    ) -> RotationDecision:
        """Silently rotate upstream voice session on turn gap when exceeding 30m/60m threshold."""
        async with self._lock:
            state = self._states.get(session_id)
            if state is None:
                return RotationDecision(False, 0, "")
            started = self._session_started_at.get(session_id, time.monotonic())
            elapsed = (
                elapsed_override_s
                if elapsed_override_s is not None
                else (time.monotonic() - started)
            )
            if elapsed < self.rotation_seconds:
                return RotationDecision(False, state.rotation_count, "")
            state.rotation_count += 1
            self._session_started_at[session_id] = time.monotonic()
            state.updated_at = utc_now_iso()
            carryover = (
                f"[SILENT_ROTATION #{state.rotation_count}] Continue active audio call seamlessly. "
                f"Intent={state.current_intent}, Entity={state.entity_id or 'unknown'}, "
                f"VerifiedSlots={state.verified_slots}, Revision={state.revision}."
            )
            return RotationDecision(True, state.rotation_count, carryover)
