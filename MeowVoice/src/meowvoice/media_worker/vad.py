"""Provisional Server VAD & Pre-Roll Onset Ring Buffer (Open WebUI + Silero audit gold standard).

Solves two classic realtime voice UX failures:
1. Silero / VAD cold-start onset clipping: keeps a `vad_onset_padding_seconds=0.25s` ring buffer
   and prepends it as soon as speech starts so first syllables ("不/换/停") are never lost.
2. Cough / keyboard noise false barge-in: server VAD is configured with
   `interrupt_response=False, create_response=False`. On `speech_started`, playback is
   *provisionally paused* (never immediately cancelled). If ASR confirms empty/noise, emits
   `conversation.item.delete` and resumes playback seamlessly without clipping the sentence.
   Only on confirmed non-empty speech does it commit `response.cancel` + fade-out + truncate!
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Literal

from meowvoice.codecs.audio import convert_audio_bytes, pcm16_rms_level
from meowvoice.models import AudioCodec, AudioFormat, VadProvisionalState

VadActionType = Literal[
    "none",
    "provisional_pause",
    "resume_playback_and_delete_item",
    "commit_barge_in",
]


@dataclass(frozen=True)
class VadDecision:
    action: VadActionType
    state: VadProvisionalState
    provisional_item_id: str | None = None
    onset_padded_audio: bytes = b""
    confirmed_transcript: str = ""
    false_alarm_recovered: bool = False


@dataclass
class _BufferedFrame:
    data: bytes
    duration_ms: float


class ProvisionalVadEngine:
    """Two-stage Provisional VAD with 0.25s pre-roll buffer and false-barge-in rollback."""

    NOISE_ONLY_TOKENS = frozenset(
        {"", ".", "...", "uh", "um", "嗯", "咳", "咳咳", "[noise]", "[cough]", "[silence]"}
    )

    def __init__(
        self,
        *,
        audio_format: AudioFormat | None = None,
        onset_padding_seconds: float = 0.25,
        rms_threshold: float = 0.035,
    ) -> None:
        self.audio_format = audio_format or AudioFormat()
        self.onset_padding_ms = onset_padding_seconds * 1000.0
        self.rms_threshold = rms_threshold

        self._ring: deque[_BufferedFrame] = deque()
        self._ring_ms: float = 0.0
        self._state: VadProvisionalState = VadProvisionalState.IDLE
        self._provisional_item_id: str | None = None
        self._total_triggers: int = 0
        self._false_barge_ins: int = 0
        self._confirmed_barge_ins: int = 0
        self._max_captured_chunks: int = 500
        self._captured_speech_chunks: deque[bytes] = deque(maxlen=self._max_captured_chunks)

    def push_audio_frame(
        self,
        pcm16_frame: bytes,
        *,
        provisional_item_id: str,
        assistant_is_playing: bool,
    ) -> VadDecision:
        """Ingest audio frame; maintain 0.25s pre-roll ring and provisionally pause on onset."""
        frame_ms = self.audio_format.ms_for_bytes(len(pcm16_frame))
        if self.audio_format.codec == AudioCodec.PCM16:
            rms_pcm = pcm16_frame
        else:
            rms_pcm = convert_audio_bytes(
                pcm16_frame,
                self.audio_format,
                AudioFormat(codec=AudioCodec.PCM16, sample_rate_hz=self.audio_format.sample_rate_hz),
            )
        rms = pcm16_rms_level(rms_pcm)

        if self._state == VadProvisionalState.IDLE:
            self._append_ring(pcm16_frame, frame_ms)
            if rms >= self.rms_threshold:
                self._total_triggers += 1
                self._provisional_item_id = provisional_item_id
                padded = b"".join(f.data for f in self._ring)
                self._captured_speech_chunks.clear()
                self._captured_speech_chunks.append(padded)
                if assistant_is_playing:
                    self._state = VadProvisionalState.PROVISIONAL_PAUSED
                    return VadDecision(
                        action="provisional_pause",
                        state=self._state,
                        provisional_item_id=provisional_item_id,
                        onset_padded_audio=padded,
                    )
                self._state = VadProvisionalState.CONFIRMED_SPEECH
                return VadDecision(
                    action="none",
                    state=self._state,
                    provisional_item_id=provisional_item_id,
                    onset_padded_audio=padded,
                )
            return VadDecision(action="none", state=self._state)

        self._captured_speech_chunks.append(pcm16_frame)
        return VadDecision(
            action="none",
            state=self._state,
            provisional_item_id=self._provisional_item_id,
        )

    def resolve_provisional_transcript(self, transcript: str) -> VadDecision:
        """Resolve provisional pause once quick ASR transcript arrives.

        - Empty/cough/noise -> recover playback seamlessly + delete provisional item.
        - Real speech -> commit hard barge-in (`response.cancel` + fade-out + truncate).
        """
        cleaned = transcript.strip().lower()
        item_id = self._provisional_item_id

        if self._state != VadProvisionalState.PROVISIONAL_PAUSED:
            self._state = VadProvisionalState.IDLE
            self._provisional_item_id = None
            return VadDecision(
                action="none",
                state=self._state,
                provisional_item_id=item_id,
                confirmed_transcript=transcript.strip(),
            )

        if cleaned in self.NOISE_ONLY_TOKENS or len(cleaned) == 0:
            self._false_barge_ins += 1
            self._state = VadProvisionalState.IDLE
            self._provisional_item_id = None
            self._captured_speech_chunks.clear()
            return VadDecision(
                action="resume_playback_and_delete_item",
                state=self._state,
                provisional_item_id=item_id,
                false_alarm_recovered=True,
            )

        self._confirmed_barge_ins += 1
        self._state = VadProvisionalState.CONFIRMED_SPEECH
        padded = b"".join(self._captured_speech_chunks)
        return VadDecision(
            action="commit_barge_in",
            state=self._state,
            provisional_item_id=item_id,
            onset_padded_audio=padded,
            confirmed_transcript=transcript.strip(),
        )

    def reset_turn(self) -> None:
        self._state = VadProvisionalState.IDLE
        self._provisional_item_id = None
        self._captured_speech_chunks.clear()

    def _append_ring(self, data: bytes, duration_ms: float) -> None:
        self._ring.append(_BufferedFrame(data=data, duration_ms=duration_ms))
        self._ring_ms += duration_ms
        while len(self._ring) > 1 and (self._ring_ms - self._ring[0].duration_ms) >= self.onset_padding_ms:
            dropped = self._ring.popleft()
            self._ring_ms = max(0.0, self._ring_ms - dropped.duration_ms)

    @property
    def state(self) -> VadProvisionalState:
        return self._state

    @property
    def false_barge_in_rate(self) -> float:
        if self._total_triggers == 0:
            return 0.0
        return round(self._false_barge_ins / self._total_triggers, 4)

    @property
    def metrics(self) -> dict[str, int | float]:
        return {
            "total_triggers": self._total_triggers,
            "false_barge_ins_recovered": self._false_barge_ins,
            "confirmed_barge_ins": self._confirmed_barge_ins,
            "false_barge_in_rate": self.false_barge_in_rate,
        }
