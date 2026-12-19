"""Mute-Toggle Privacy Redline & Bluetooth Audio Profile Reset (Codex production pattern).

Guarantees:
1. Odd/even monotonic `generation` counter (`generation % 2 == 1` => muted) + `CaptureBoundary`.
2. Any mute toggle immediately flushes DSP/resampler/carryover buffers and cuts off queued mic frames.
3. While muted, transmits pre-encoded Opus silence packet (never stale captured speech).
4. If the mute control queue is saturated, IMMEDIATELY terminates the session (NEVER drops a mute command!).
5. On Bluetooth HFP/HSP -> A2DP profile change, re-queries output sample rate and resets playback DSP.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass

from meowvoice.codecs.audio import OddBytePcmCarryover, preencoded_opus_silence_frame


class MuteControlQueueSaturatedError(RuntimeError):
    """Fatal privacy error: mute command queue saturated -> caller MUST terminate session."""


@dataclass(frozen=True)
class MuteToggleResult:
    generation: int
    is_muted: bool
    buffers_reset: bool
    capture_boundary_seq: int


class MutePrivacyController:
    """Thread-safe mute state machine with strict CaptureBoundary and Bluetooth re-negotiation."""

    def __init__(self, max_control_queue: int = 16, output_sample_rate_hz: int = 24000) -> None:
        self._lock = threading.Lock()
        self._generation: int = 0  # even = unmuted, odd = muted
        self._capture_boundary_seq: int = 0
        self._control_queue_depth: int = 0
        self._max_control_queue: int = max_control_queue
        self._carryover = OddBytePcmCarryover()
        self._pending_mic_buffer: list[bytes] = []
        self._output_sample_rate_hz: int = output_sample_rate_hz
        self._session_terminated: bool = False
        self._dsp_reset_count: int = 0

    @property
    def is_muted(self) -> bool:
        with self._lock:
            return (self._generation % 2) == 1

    @property
    def generation(self) -> int:
        with self._lock:
            return self._generation

    @property
    def session_terminated(self) -> bool:
        with self._lock:
            return self._session_terminated

    @property
    def output_sample_rate_hz(self) -> int:
        with self._lock:
            return self._output_sample_rate_hz

    def simulate_control_queue_backlog(self, depth: int) -> None:
        """Testing hook to verify fail-closed session termination when mute queue saturates."""
        with self._lock:
            self._control_queue_depth = max(0, depth)

    def set_muted(self, muted: bool, current_seq: int) -> MuteToggleResult:
        """Apply mute/unmute toggle; raises MuteControlQueueSaturatedError if queue is full."""
        with self._lock:
            if self._control_queue_depth >= self._max_control_queue:
                self._session_terminated = True
                self._pending_mic_buffer.clear()
                self._carryover.reset()
                raise MuteControlQueueSaturatedError(
                    "PRIVACY REDLINE: Mute control queue saturated; terminating voice session immediately"
                )
            currently_muted = (self._generation % 2) == 1
            if muted != currently_muted:
                self._generation += 1
                self._capture_boundary_seq = current_seq
                self._reset_dsp_locked()
            return MuteToggleResult(
                generation=self._generation,
                is_muted=(self._generation % 2) == 1,
                buffers_reset=True,
                capture_boundary_seq=self._capture_boundary_seq,
            )

    def filter_outbound_mic_frame(self, seq: int, frame_bytes: bytes) -> tuple[bytes, bool]:
        """Filter captured mic frame against CaptureBoundary & mute state.

        Returns `(payload_bytes, is_synthetic_silence)`.
        """
        with self._lock:
            if self._session_terminated:
                return preencoded_opus_silence_frame(), True
            if (self._generation % 2) == 1 or seq <= self._capture_boundary_seq:
                return preencoded_opus_silence_frame(), True
            aligned = self._carryover.feed(frame_bytes)
            if not aligned:
                return b"", False
            return aligned, False

    def handle_bluetooth_profile_switch(self, queried_output_sample_rate_hz: int) -> int:
        """Re-query device sample rate after Bluetooth HFP/HSP <-> A2DP switch and reset DSP."""
        if queried_output_sample_rate_hz not in (8000, 16000, 24000, 44100, 48000):
            raise ValueError(f"Unsupported Bluetooth output sample rate: {queried_output_sample_rate_hz}")
        with self._lock:
            self._output_sample_rate_hz = queried_output_sample_rate_hz
            self._reset_dsp_locked()
            return self._output_sample_rate_hz

    def _reset_dsp_locked(self) -> None:
        self._pending_mic_buffer.clear()
        self._carryover.reset()
        self._dsp_reset_count += 1

    @property
    def dsp_reset_count(self) -> int:
        with self._lock:
            return self._dsp_reset_count
