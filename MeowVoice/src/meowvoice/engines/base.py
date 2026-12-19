"""Core Realtime Engine Contracts, Stability-Window ReconnectPolicy & ResponseCreateSequencer.

Explicitly fixes:
- Google ADK infinite zero-backoff reconnect spin-loop (combines Pydantic AI `ReconnectPolicy`
  session-wide `max_reconnects=50` + OpenClaw `RECONNECT_STABLE_RESET_MS=30s` stability reset)
- Google ADK `go_away(handle=None)` wiping conversation (retains local state & rebuilds cleanly)
- OpenAI Agents SDK concurrent `response.create` collisions (`ResponseCreateSequencer`)
- Pydantic AI infinite-tool-loop guardrail (forbids session-global `tool_choice="required"`)
- LangGraph `_SeenEventIds` reconnect duplicate-event suppression
"""

from __future__ import annotations

import asyncio
import random
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

from meowvoice.models import AudioChunk, AudioFormat


class RealtimeEngineError(RuntimeError):
    """Base error for realtime voice engine failures."""


class ReconnectExhaustedError(RealtimeEngineError):
    """Raised when consecutive or session-wide reconnection limits are exhausted."""


@dataclass
class ReconnectPolicy:
    """Bounded exponential backoff + jitter + 30s stability window (fixes ADK reconnect loop)."""

    max_attempts: int = 3
    max_reconnects: int = 50
    base_delay_s: float = 0.5
    max_delay_s: float = 30.0
    stable_reset_ms: int = 30_000
    jitter: bool = True

    _consecutive_attempts: int = field(default=0, init=False)
    _total_session_reconnects: int = field(default=0, init=False)
    _connected_since_ms: float | None = field(default=None, init=False)

    def mark_connected(self, now_ms: float) -> None:
        self._connected_since_ms = now_ms

    def maybe_reset_after_stable_window(self, now_ms: float) -> bool:
        """Reset consecutive counter ONLY after continuous stability >= 30s (OpenClaw rule)."""
        if self._connected_since_ms is None:
            return False
        if (now_ms - self._connected_since_ms) >= self.stable_reset_ms:
            self._consecutive_attempts = 0
            return True
        return False

    def next_backoff_seconds(self, now_ms: float) -> float:
        """Compute bounded backoff delay; raises `ReconnectExhaustedError` when cap is reached."""
        # Check whether the prior connection actually survived past stability window
        self.maybe_reset_after_stable_window(now_ms)
        self._connected_since_ms = None

        if self._total_session_reconnects >= self.max_reconnects:
            raise ReconnectExhaustedError(
                f"Session-wide max_reconnects ({self.max_reconnects}) exhausted"
            )
        if self._consecutive_attempts >= self.max_attempts:
            raise ReconnectExhaustedError(
                f"Consecutive reconnect max_attempts ({self.max_attempts}) exhausted"
            )

        attempt_idx = self._consecutive_attempts
        self._consecutive_attempts += 1
        self._total_session_reconnects += 1

        delay: float = min(self.max_delay_s, self.base_delay_s * float(2**attempt_idx))
        if self.jitter:
            # Deterministic bounded jitter [0.75x, 1.0x] to prevent thundering herd
            delay *= 0.75 + (random.random() * 0.25)
        return float(round(delay, 4))

    def handle_go_away(self, resumption_handle: str | None) -> Literal["resume", "local_rebuild"]:
        """Handle upstream `go_away` cleanly — NEVER wipe conversation when `handle=None`!"""
        if resumption_handle and resumption_handle.strip():
            return "resume"
        return "local_rebuild"

    @property
    def total_session_reconnects(self) -> int:
        return self._total_session_reconnects

    @property
    def consecutive_attempts(self) -> int:
        return self._consecutive_attempts


class SeenEventDeduplicator:
    """Bounded event-ID dedup window preventing duplicate audio/tool replay across reconnects."""

    def __init__(self, maxlen: int = 2048) -> None:
        self._queue: deque[str] = deque()
        self._set: set[str] = set()
        self._maxlen = maxlen

    def mark_and_is_new(self, event_id: str) -> bool:
        if not event_id:
            return True
        if event_id in self._set:
            return False
        self._set.add(event_id)
        self._queue.append(event_id)
        while len(self._queue) > self._maxlen:
            oldest = self._queue.popleft()
            self._set.discard(oldest)
        return True


class ResponseCreateSequencer:
    """Serializes upstream `response.create` dispatches to prevent OpenAI SDK collisions."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._active_response_id: str | None = None
        self._pending_reasons: deque[str] = deque()
        self._dispatched_count: int = 0

    async def request_response(self, reason: str) -> tuple[bool, str]:
        """Return `(dispatched_now, response_id_or_queued_status)`."""
        async with self._lock:
            if self._active_response_id is not None:
                self._pending_reasons.append(reason)
                return False, f"queued:{len(self._pending_reasons)}"
            self._dispatched_count += 1
            resp_id = f"resp_{self._dispatched_count:04d}"
            self._active_response_id = resp_id
            return True, resp_id

    async def complete_or_cancel_active(self) -> tuple[str | None, str | None]:
        """Clear active response and immediately pop next queued `response.create` if any."""
        async with self._lock:
            self._active_response_id = None
            if not self._pending_reasons:
                return None, None
            next_reason = self._pending_reasons.popleft()
            self._dispatched_count += 1
            resp_id = f"resp_{self._dispatched_count:04d}"
            self._active_response_id = resp_id
            return resp_id, next_reason

    @property
    def active_response_id(self) -> str | None:
        return self._active_response_id


def validate_realtime_tool_choice(tool_choice: str) -> None:
    """Reject global `tool_choice='required'` which causes infinite voice tool loops (Pydantic AI)."""
    if tool_choice.strip().lower() == "required":
        raise RealtimeEngineError(
            "CONFIG GUARDRAIL: Session-scoped tool_choice='required' is forbidden in realtime voice "
            "(causes infinite tool-calling loops after every tool return)."
        )


@dataclass
class EngineTurnOutput:
    item_id: str
    content_index: int
    text: str
    audio_chunks: list[AudioChunk]
    audit_user_transcript: str
    audit_assistant_transcript: str
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    effort_level: Literal["low", "medium", "high"] = "low"
    engine_kind: str = "s2s_native"
    llm_ttft_ms: float = 180.0
    tts_ttfa_ms: float = 95.0


class RealtimeVoiceEngine(Protocol):
    """Unified provider-agnostic realtime voice engine contract."""

    async def process_turn(
        self,
        *,
        session_id: str,
        user_text: str,
        user_audio: bytes,
        audio_format: AudioFormat,
        effort_level: Literal["low", "medium", "high"] = "low",
        revision: int = 1,
    ) -> EngineTurnOutput: ...

    async def cancel_and_truncate(
        self,
        *,
        item_id: str,
        content_index: int,
        audio_end_ms: float,
    ) -> dict[str, Any]: ...
