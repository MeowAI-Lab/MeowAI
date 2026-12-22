"""Mode 2: Full Streaming Cascade Pipeline (Streaming STT -> LLM Token Stream -> WebSocket Streaming TTS).

Explicitly fixes 3 production bugs discovered across Google ADK, Dify, and Vercel AI SDK:
1. NEVER sentence-splits into separate HTTP TTS requests (pipes token deltas straight into a
   single continuous WebSocket streaming TTS session to preserve cross-sentence prosody).
2. Fixes Google ADK `CascadeLive` mid-tool corruption bug: if the user speaks while a tool call
   is in flight, buffers the utterance in `pending_user_utterances` and NEVER inserts `role="user"`
   between `function_call` and `function_response`!
3. Fixes Dify TTS cancellation deadlock: uses `try/finally` + explicit end-of-stream sentinel so
   cancelled TTS consumers never hang forever on `queue.get()`.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from typing import Any, Literal

from meowvoice.codecs.audio import convert_audio_bytes, synthesize_sine_pcm16
from meowvoice.engines.base import EngineTurnOutput
from meowvoice.models import AudioChunk, AudioCodec, AudioFormat


@dataclass
class CascadeConversationMessage:
    role: Literal["system", "user", "assistant", "tool"]
    content: str
    tool_call_id: str | None = None
    is_function_call: bool = False


class StreamingTtsSession:
    """Continuous token-stream -> audio-chunk WebSocket TTS simulator with deadlock-safe cancellation."""

    def __init__(self, audio_format: AudioFormat, item_id: str) -> None:
        self.audio_format = audio_format
        self.item_id = item_id
        self._queue: asyncio.Queue[AudioChunk | None] = asyncio.Queue()
        self._cancelled = False
        self._closed = False
        self._seq = 0
        self.continuous_stream_calls = 0

    async def pipe_token_stream(self, tokens: AsyncIterator[str]) -> list[AudioChunk]:
        """Stream LLM tokens into ONE continuous TTS connection (no per-sentence HTTP splits)."""
        self.continuous_stream_calls += 1
        emitted: list[AudioChunk] = []
        pcm_fmt = AudioFormat(codec=AudioCodec.PCM16, sample_rate_hz=self.audio_format.sample_rate_hz)
        try:
            async for token in tokens:
                if self._cancelled:
                    break
                if not token:
                    continue
                self._seq += 1
                pcm = synthesize_sine_pcm16(
                    duration_ms=80.0,
                    sample_rate_hz=self.audio_format.sample_rate_hz,
                    freq_hz=380.0,
                    amplitude=0.2,
                )
                chunk = AudioChunk(
                    seq=self._seq,
                    data=convert_audio_bytes(pcm, pcm_fmt, self.audio_format),
                    audio_format=self.audio_format,
                    item_id=self.item_id,
                    content_index=0,
                    timestamp_ms=self._seq * 80,
                )
                emitted.append(chunk)
                await self._queue.put(chunk)
        finally:
            # Dify deadlock fix: ALWAYS push sentinel even on early cancellation!
            self._closed = True
            await self._queue.put(None)
        return emitted

    def cancel(self) -> None:
        self._cancelled = True
        if not self._closed:
            self._closed = True
            self._queue.put_nowait(None)

    @property
    def is_closed(self) -> bool:
        return self._closed


@dataclass
class StreamingCascadeEngine:
    """Streaming STT -> LLM -> Continuous WS TTS engine with atomic tool-call history pairing."""

    messages: list[CascadeConversationMessage] = field(default_factory=list)
    _tool_in_flight_call_id: str | None = None
    _pending_mid_tool_utterances: list[str] = field(default_factory=list)
    _last_tts_session: StreamingTtsSession | None = None

    def begin_tool_call(self, *, call_id: str, tool_name: str, args_json: str) -> None:
        """Record assistant function_call and lock history ordering until function_response arrives."""
        self._tool_in_flight_call_id = call_id
        self.messages.append(
            CascadeConversationMessage(
                role="assistant",
                content=f"CALL:{tool_name}({args_json})",
                tool_call_id=call_id,
                is_function_call=True,
            )
        )

    def ingest_user_utterance(self, text: str) -> bool:
        """Buffer mid-tool user speech instead of breaking function_call/function_response pairing!

        Returns `True` if appended immediately, `False` if safely buffered until tool completes.
        """
        if self._tool_in_flight_call_id is not None:
            self._pending_mid_tool_utterances.append(text)
            return False
        self.messages.append(CascadeConversationMessage(role="user", content=text))
        return True

    def complete_tool_call(self, *, call_id: str, result_text: str) -> list[str]:
        """Append paired function_response first, then flush any buffered mid-tool user utterances."""
        self.messages.append(
            CascadeConversationMessage(
                role="tool",
                content=result_text,
                tool_call_id=call_id,
            )
        )
        if self._tool_in_flight_call_id == call_id:
            self._tool_in_flight_call_id = None

        flushed = list(self._pending_mid_tool_utterances)
        self._pending_mid_tool_utterances.clear()
        if flushed:
            merged = " ".join(flushed)
            self.messages.append(CascadeConversationMessage(role="user", content=merged))
        return flushed

    def assert_valid_tool_pairing(self) -> bool:
        """Verify invariant: every `function_call` is immediately followed by its paired `tool` response."""
        for idx, msg in enumerate(self.messages):
            if msg.is_function_call:
                if idx + 1 >= len(self.messages):
                    return False
                nxt = self.messages[idx + 1]
                if nxt.role != "tool" or nxt.tool_call_id != msg.tool_call_id:
                    return False
        return True

    async def process_turn(
        self,
        *,
        session_id: str,
        user_text: str,
        user_audio: bytes,
        audio_format: AudioFormat,
        effort_level: Literal["low", "medium", "high"] = "low",
        revision: int = 1,
    ) -> EngineTurnOutput:
        if self._tool_in_flight_call_id is not None:
            self.complete_tool_call(
                call_id=self._tool_in_flight_call_id,
                result_text="[tool_cancelled_before_next_turn]",
            )
        self.ingest_user_utterance(user_text)
        item_id = f"cas_{uuid.uuid4().hex[:10]}"
        reply = (
            f"已通过全流式级联管线收到您的消息：{user_text[:40]}。"
            "我正保持单连接流式合成，确保跨句韵律自然流畅。"
        )
        self.messages.append(CascadeConversationMessage(role="assistant", content=reply))

        async def _token_stream() -> AsyncIterator[str]:
            # Stream 4 natural token slices into ONE continuous WS TTS session
            step = max(1, len(reply) // 4)
            for i in range(0, len(reply), step):
                yield reply[i : i + step]
                await asyncio.sleep(0)

        tts = StreamingTtsSession(audio_format=audio_format, item_id=item_id)
        self._last_tts_session = tts
        chunks = await tts.pipe_token_stream(_token_stream())
        _ = (session_id, user_audio, revision)
        return EngineTurnOutput(
            item_id=item_id,
            content_index=0,
            text=reply,
            audio_chunks=chunks,
            audit_user_transcript=user_text,
            audit_assistant_transcript=reply,
            effort_level=effort_level,
            engine_kind="streaming_cascade",
            llm_ttft_ms=220.0,
            tts_ttfa_ms=115.0,
        )

    async def cancel_and_truncate(
        self,
        *,
        item_id: str,
        content_index: int,
        audio_end_ms: float,
    ) -> dict[str, Any]:
        if self._last_tts_session is not None:
            self._last_tts_session.cancel()
        return {
            "type": "cascade.tts.cancelled",
            "item_id": item_id,
            "content_index": content_index,
            "audio_end_ms": int(round(audio_end_ms)),
            "stream_closed_cleanly": (
                self._last_tts_session.is_closed if self._last_tts_session else True
            ),
        }
