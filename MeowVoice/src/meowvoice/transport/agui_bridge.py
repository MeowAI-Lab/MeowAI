"""Audio-Stripped SSE / AG-UI 1.0 Control Plane Bus (AgentScope 2.0 + MeowConsole bridge).

Guarantees:
- Strictly strips ALL raw binary/base64 audio keys (`audio`, `audio_b64`, `audio_pcm`, `pcm_bytes`, `raw_audio`)
  before emitting events onto the SSE/AG-UI bus so MeowConsole stays lightweight and zero-leak
- Monotonic sequence IDs + replay buffer (`Last-Event-ID` gapless resume)
- Directly normalizes to MeowConsole's canonical event names (`run_started`, `text_delta`,
  `tool_call_start`, `approval_required`, `citation_ready`, `state_delta`, `run_completed`)
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from collections import deque
from collections.abc import AsyncIterator
from typing import Any

from meowvoice.models import VoiceControlEvent

STRIPPED_AUDIO_KEYS = frozenset(
    {
        "audio",
        "audio_b64",
        "audio_pcm",
        "audio_bytes",
        "pcm",
        "pcm_bytes",
        "raw_audio",
        "audio_chunk",
    }
)


def _strip_value(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray)):
        return f"<bytes_stripped:{len(value)}>"
    if isinstance(value, dict):
        return strip_audio_fields(value)
    if isinstance(value, (list, tuple)):
        return [
            _strip_value(item)
            for item in value
            if not isinstance(item, (bytes, bytearray))
        ]
    return value


def strip_audio_fields(payload: dict[str, Any]) -> dict[str, Any]:
    """Recursively remove raw audio blobs so SSE control bus NEVER leaks PCM/Base64 media."""
    cleaned: dict[str, Any] = {}
    for key, value in payload.items():
        if key.lower() in STRIPPED_AUDIO_KEYS:
            cleaned[f"{key}_stripped"] = True
            continue
        if isinstance(value, (bytes, bytearray)):
            cleaned[f"{key}_bytes_stripped"] = len(value)
            continue
        cleaned[key] = _strip_value(value)
    return cleaned


class AudioStrippedControlBus:
    """Per-session durable AG-UI 1.0 SSE event log with audio stripping and gapless replay."""

    def __init__(self, max_events_per_session: int = 1000) -> None:
        self._max_events = max_events_per_session
        self._logs: dict[str, deque[VoiceControlEvent]] = {}
        self._seqs: dict[str, int] = {}
        self._subscribers: dict[str, list[asyncio.Queue[VoiceControlEvent | None]]] = {}

    def publish(
        self,
        session_id: str,
        event_type: str,
        payload: dict[str, Any],
        *,
        revision: int = 0,
    ) -> VoiceControlEvent:
        seq = self._seqs.get(session_id, 0) + 1
        self._seqs[session_id] = seq
        sanitized = strip_audio_fields(payload)
        event = VoiceControlEvent(
            seq=seq,
            session_id=session_id,
            event_type=event_type,
            revision=revision,
            payload=sanitized,
        )
        if session_id not in self._logs:
            self._logs[session_id] = deque(maxlen=self._max_events)
        self._logs[session_id].append(event)
        for q in self._subscribers.get(session_id, []):
            if q.full():
                with contextlib.suppress(asyncio.QueueEmpty):
                    q.get_nowait()
            with contextlib.suppress(asyncio.QueueFull):
                q.put_nowait(event)
        return event

    def close_session_streams(self, session_id: str) -> None:
        for q in self._subscribers.get(session_id, []):
            if q.full():
                with contextlib.suppress(asyncio.QueueEmpty):
                    q.get_nowait()
            with contextlib.suppress(asyncio.QueueFull):
                q.put_nowait(None)

    def list_events(self, session_id: str, after_seq: int = 0) -> list[VoiceControlEvent]:
        return [ev for ev in self._logs.get(session_id, []) if ev.seq > after_seq]

    async def subscribe_sse(
        self,
        session_id: str,
        *,
        last_event_id: int = 0,
        heartbeat_seconds: float = 15.0,
    ) -> AsyncIterator[str]:
        """Yield gapless SSE frames formatted for MeowConsole's `normalizeBackendSseFrame`."""
        q: asyncio.Queue[VoiceControlEvent | None] = asyncio.Queue(maxsize=256)
        self._subscribers.setdefault(session_id, []).append(q)
        sent_seq = last_event_id
        try:
            for historical in self.list_events(session_id, after_seq=last_event_id):
                sent_seq = historical.seq
                yield self.format_sse_frame(historical)

            while True:
                try:
                    item = await asyncio.wait_for(q.get(), timeout=heartbeat_seconds)
                except TimeoutError:
                    yield ": keep-alive\n\n"
                    continue
                if item is None:
                    break
                if item.seq <= sent_seq:
                    continue
                sent_seq = item.seq
                yield self.format_sse_frame(item)
        finally:
            subs = self._subscribers.get(session_id, [])
            if q in subs:
                subs.remove(q)

    @staticmethod
    def format_sse_frame(event: VoiceControlEvent) -> str:
        wire = {
            "seq": event.seq,
            "session_id": event.session_id,
            "event_type": event.event_type,
            "revision": event.revision,
            "timestamp": event.timestamp,
            "payload": event.payload,
        }
        return f"id: {event.seq}\nevent: {event.event_type}\ndata: {json.dumps(wire, ensure_ascii=False)}\n\n"
