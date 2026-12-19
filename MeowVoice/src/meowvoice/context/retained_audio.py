"""Bounded Retained Audio Budget (Pydantic AI `_retained_audio.py` + Codex 64 MiB cap).

Solves LlamaIndex OOM audio chunk leak while handling mismatched input/output sample rates
with exact integer cross-weights (`2 * input_rate * output_rate`) so floating-point drift never
occurs. Evicts oldest WAV/PCM raw audio bytes while ALWAYS preserving transcripts.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass


@dataclass
class RetainedAudioEntry:
    item_id: str
    direction: str  # "input" | "output"
    sample_rate_hz: int
    bytes_per_sample: int
    transcript: str
    audio_bytes: bytes | None  # Evicted to None when budget is exceeded


class RetainedAudioBudget:
    """Enforces BOTH 64 MiB byte cap AND exact integer cross-sample-rate duration cap."""

    def __init__(
        self,
        *,
        max_bytes: int = 64 * 1024 * 1024,
        max_seconds: int = 180,
        input_sample_rate_hz: int = 16000,
        output_sample_rate_hz: int = 24000,
    ) -> None:
        self.max_bytes = max_bytes
        self.max_seconds = max_seconds
        self.input_sample_rate_hz = input_sample_rate_hz
        self.output_sample_rate_hz = output_sample_rate_hz

        # Exact integer cross-weight denominator: 2 * in_rate * out_rate
        self._weight_unit = 2 * input_sample_rate_hz * output_sample_rate_hz
        self._max_weighted_budget = max_seconds * self._weight_unit
        self._current_bytes = 0
        self._current_weighted = 0
        self._entries: deque[RetainedAudioEntry] = deque()
        self._evicted_audio_count = 0

    def _entry_weight(self, byte_len: int, sample_rate_hz: int, bytes_per_sample: int) -> int:
        # seconds * (2 * in_rate * out_rate) = (byte_len / (bytes_per_sample * rate)) * weight_unit
        denom = max(1, bytes_per_sample * sample_rate_hz)
        return (byte_len * self._weight_unit) // denom

    def append(
        self,
        *,
        item_id: str,
        direction: str,
        audio_bytes: bytes,
        sample_rate_hz: int,
        bytes_per_sample: int = 2,
        transcript: str = "",
    ) -> RetainedAudioEntry:
        entry = RetainedAudioEntry(
            item_id=item_id,
            direction=direction,
            sample_rate_hz=sample_rate_hz,
            bytes_per_sample=bytes_per_sample,
            transcript=transcript,
            audio_bytes=audio_bytes,
        )
        self._entries.append(entry)
        self._current_bytes += len(audio_bytes)
        self._current_weighted += self._entry_weight(len(audio_bytes), sample_rate_hz, bytes_per_sample)
        self._evict_oldest_audio_only()
        return entry

    def _evict_oldest_audio_only(self) -> None:
        """Evict raw bytes from oldest entries while keeping every transcript intact."""
        for entry in self._entries:
            if (
                self._current_bytes <= self.max_bytes
                and self._current_weighted <= self._max_weighted_budget
            ):
                break
            if entry.audio_bytes is None:
                continue
            byte_len = len(entry.audio_bytes)
            self._current_bytes = max(0, self._current_bytes - byte_len)
            self._current_weighted = max(
                0,
                self._current_weighted
                - self._entry_weight(byte_len, entry.sample_rate_hz, entry.bytes_per_sample),
            )
            entry.audio_bytes = None  # Transcript stays intact!
            self._evicted_audio_count += 1

    @property
    def current_bytes(self) -> int:
        return self._current_bytes

    @property
    def current_seconds(self) -> float:
        return round(self._current_weighted / max(1, self._weight_unit), 3)

    @property
    def evicted_audio_count(self) -> int:
        return self._evicted_audio_count

    @property
    def all_transcripts(self) -> list[str]:
        return [e.transcript for e in self._entries if e.transcript]
