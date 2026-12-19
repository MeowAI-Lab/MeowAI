"""Dual-Mode Exact Playback Accounting & Barge-In Truncation Tracker.

Fixes real source bugs across OpenAI Agents SDK, Vercel AI SDK, OpenClaw, and AgentScope:
- Tracks explicit `(item_id, content_index)` instead of hardcoding `contentIndex: 0` (Vercel bug)
- Uses negotiated `AudioFormat` per item (prevents OpenAI SDK 6x G.711 duration mismatch!)
- Browser AudioWorklet calibration: `rendered_ms - (base_latency_s + output_latency_s) * 1000`
- Telephony `RealtimeAudioPacer`: injects carrier `mark` every 160ms & advances cursor only on mark ack
- Validates strict invariant `0 <= audio_end_ms <= server_sent_ms`
- `stop_playback()` atomically clears `scheduled_item` (fixes Vercel stale `scheduledItem` bug)
- Immediately garbage-collects completed/cancelled items (fixes OpenAI SDK `_states` unbounded leak!)
- Applies 30ms linear fade-out tail on barge-in flush (AgentScope anti-pop)
"""

from __future__ import annotations

from dataclasses import dataclass, field

from meowvoice.codecs.audio import apply_linear_fade_out_pcm16
from meowvoice.models import AudioCodec, AudioFormat, PlaybackTruncationRecord
from meowvoice.playback.truncation import WordTimestamp, truncate_transcript_cjk_safe


@dataclass
class _ItemPlaybackState:
    item_id: str
    content_index: int
    audio_format: AudioFormat
    server_sent_bytes: int = 0
    server_sent_ms: float = 0.0
    client_played_ms: float = 0.0
    full_text: str = ""
    word_timestamps: list[WordTimestamp] = field(default_factory=list)
    marks_sent: dict[str, float] = field(default_factory=dict)  # mark_id -> cumulative ms
    last_mark_at_ms: float = 0.0
    mark_counter: int = 0
    last_pcm_tail: bytes = b""


class PlaybackTracker:
    """Authoritative playback clock and barge-in truncation engine."""

    def __init__(self, carrier_mark_interval_ms: int = 160, fade_out_ms: int = 30) -> None:
        self.carrier_mark_interval_ms = carrier_mark_interval_ms
        self.fade_out_ms = fade_out_ms
        self._items: dict[str, _ItemPlaybackState] = {}
        self._active_item_id: str | None = None
        self._is_playing: bool = False
        self._is_provisionally_paused: bool = False
        self._truncation_history: list[PlaybackTruncationRecord] = []

    def register_sent_audio(
        self,
        *,
        item_id: str,
        content_index: int,
        audio_bytes: bytes,
        audio_format: AudioFormat,
        transcript_delta: str = "",
        word_timestamps: list[WordTimestamp] | None = None,
    ) -> list[str]:
        """Record outbound audio bytes; returns any 160ms telephony carrier mark IDs to emit."""
        state = self._items.get(item_id)
        if state is None:
            state = _ItemPlaybackState(
                item_id=item_id,
                content_index=content_index,
                audio_format=audio_format,
            )
            self._items[item_id] = state
        else:
            state.content_index = content_index
            state.audio_format = audio_format

        state.server_sent_bytes += len(audio_bytes)
        state.server_sent_ms = state.audio_format.ms_for_bytes(state.server_sent_bytes)
        if transcript_delta:
            state.full_text += transcript_delta
        if word_timestamps:
            state.word_timestamps.extend(word_timestamps)
        if audio_format.codec == AudioCodec.PCM16 and audio_bytes:
            # Retain only enough tail samples for a 30ms fade-out
            fade_bytes = audio_format.bytes_for_ms(self.fade_out_ms)
            state.last_pcm_tail = (state.last_pcm_tail + audio_bytes)[-fade_bytes:]

        self._active_item_id = item_id
        self._is_playing = True
        self._is_provisionally_paused = False

        # Emit carrier marks every 160ms for exact telephony playback accounting
        emitted_marks: list[str] = []
        while (state.server_sent_ms - state.last_mark_at_ms) >= self.carrier_mark_interval_ms:
            state.last_mark_at_ms += self.carrier_mark_interval_ms
            state.mark_counter += 1
            mark_id = f"{item_id}:m{state.mark_counter}"
            state.marks_sent[mark_id] = min(state.server_sent_ms, state.last_mark_at_ms)
            emitted_marks.append(mark_id)
        return emitted_marks

    def report_browser_worklet_cursor(
        self,
        *,
        item_id: str,
        rendered_samples: int,
        sample_rate_hz: int,
        base_latency_s: float = 0.0,
        output_latency_s: float = 0.0,
    ) -> float:
        """Calibrate browser AudioWorklet playback position minus audio hardware latency."""
        state = self._items.get(item_id)
        if state is None:
            return 0.0
        rendered_ms = (rendered_samples / max(1, sample_rate_hz)) * 1000.0
        hardware_latency_ms = max(0.0, (base_latency_s + output_latency_s) * 1000.0)
        calibrated = max(0.0, min(state.server_sent_ms, rendered_ms - hardware_latency_ms))
        state.client_played_ms = round(calibrated, 3)
        return state.client_played_ms

    def acknowledge_carrier_mark(self, mark_id: str) -> float:
        """Advance telephony played clock when carrier echoes back a 160ms mark."""
        item_id = mark_id.split(":", 1)[0]
        state = self._items.get(item_id)
        if state is None:
            return 0.0
        mark_ms = state.marks_sent.get(mark_id)
        if mark_ms is None:
            return state.client_played_ms
        state.client_played_ms = round(max(state.client_played_ms, min(state.server_sent_ms, mark_ms)), 3)
        return state.client_played_ms

    def provisional_pause(self) -> None:
        if self._is_playing:
            self._is_provisionally_paused = True

    def resume_from_provisional_pause(self) -> None:
        self._is_provisionally_paused = False

    def complete_item(self, item_id: str) -> None:
        """Garbage-collect finished playback item immediately (prevents `_states` memory leak)."""
        self._items.pop(item_id, None)
        if self._active_item_id == item_id:
            self._active_item_id = None
            self._is_playing = False
            self._is_provisionally_paused = False

    def commit_barge_in_truncation(
        self,
        *,
        revision: int,
        item_id: str | None = None,
    ) -> tuple[PlaybackTruncationRecord | None, bytes]:
        """Stop playback atomically, apply 30ms fade-out tail, compute bounded `audio_end_ms`, and GC."""
        target_id = item_id or self._active_item_id
        if target_id is None or target_id not in self._items:
            self.stop_playback()
            return None, b""

        state = self._items[target_id]
        # Strict invariant: 0 <= audio_end_ms <= server_sent_ms
        audio_end_ms = round(max(0.0, min(state.server_sent_ms, state.client_played_ms)), 3)
        heard_text, tail = truncate_transcript_cjk_safe(
            state.full_text,
            audio_end_ms=audio_end_ms,
            total_audio_ms=state.server_sent_ms,
            word_timestamps=state.word_timestamps or None,
        )
        fade_tail = (
            apply_linear_fade_out_pcm16(
                state.last_pcm_tail,
                state.audio_format.sample_rate_hz,
                fade_ms=self.fade_out_ms,
            )
            if state.last_pcm_tail
            else b""
        )
        record = PlaybackTruncationRecord(
            item_id=state.item_id,
            content_index=state.content_index,
            server_sent_ms=round(state.server_sent_ms, 3),
            audio_end_ms=audio_end_ms,
            full_text=state.full_text,
            heard_text=heard_text,
            truncated_tail=tail,
            revision=revision,
        )
        self._truncation_history.append(record)
        # Atomic stop & GC (fixes Vercel stale scheduledItem + OpenAI SDK _states leak)
        self._items.pop(target_id, None)
        self.stop_playback()
        return record, fade_tail

    def stop_playback(self) -> None:
        """Atomically clear active scheduled item and playback flags."""
        self._active_item_id = None
        self._is_playing = False
        self._is_provisionally_paused = False

    @property
    def is_playing(self) -> bool:
        return self._is_playing and not self._is_provisionally_paused

    @property
    def active_item_id(self) -> str | None:
        return self._active_item_id

    @property
    def tracked_item_count(self) -> int:
        return len(self._items)

    @property
    def truncation_history(self) -> list[PlaybackTruncationRecord]:
        return list(self._truncation_history)
