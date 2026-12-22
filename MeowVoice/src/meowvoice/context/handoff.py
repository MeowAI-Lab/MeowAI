"""Two-Phase Immutable Voice <-> Text Handoff (Codex + Goose audit pattern).

Guarantees:
1. Four-state handoff lifecycle: `prepare -> reserve -> bind_to_turn -> commit`
   (prevents double-claimed transcripts and post-reconnect attestation inheritance).
2. Monotonic `offset_ms` watermark (Goose pattern) so replayed or out-of-order audio segments
   are never injected twice.
3. Strict view separation: `.user_only()` clean transcript for display vs `.agent_only()`
   structured metadata/carryover for backend agent orchestration.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Literal

HandoffPhase = Literal["prepared", "reserved", "bound", "committed", "aborted"]


class HandoffStateError(RuntimeError):
    """Raised when a Voice<->Text handoff violates two-phase state or monotonic watermark rules."""


@dataclass
class VoiceTranscriptSegment:
    segment_id: str
    offset_ms: int
    speaker: Literal["user", "assistant"]
    text: str
    confidence: float = 0.98
    agent_metadata: dict[str, object] = field(default_factory=dict)


@dataclass
class HandoffTicket:
    handoff_id: str
    session_id: str
    phase: HandoffPhase
    watermark_start_ms: int
    watermark_end_ms: int
    segments: list[VoiceTranscriptSegment]
    bound_turn_id: str | None = None
    attestation_nonce: str = field(default_factory=lambda: uuid.uuid4().hex[:12])

    def user_only(self) -> list[dict[str, object]]:
        """Clean human-readable transcript view for MeowConsole / agent UI."""
        return [
            {
                "segment_id": s.segment_id,
                "offset_ms": s.offset_ms,
                "speaker": s.speaker,
                "text": s.text,
            }
            for s in self.segments
        ]

    def agent_only(self) -> dict[str, object]:
        """Structured backend carryover payload (never echoes raw private attestations across reconnects)."""
        return {
            "handoff_id": self.handoff_id,
            "session_id": self.session_id,
            "bound_turn_id": self.bound_turn_id,
            "watermark_range_ms": [self.watermark_start_ms, self.watermark_end_ms],
            "segments": [
                {
                    "speaker": s.speaker,
                    "text": s.text,
                    "confidence": s.confidence,
                    "metadata": s.agent_metadata,
                }
                for s in self.segments
            ],
        }


class TwoPhaseVoiceTextHandoff:
    """Manages immutable two-phase handoffs from voice transcripts to text workflows."""

    def __init__(self, session_id: str) -> None:
        self.session_id = session_id
        self._committed_watermark_ms: int = -1
        self._segments: list[VoiceTranscriptSegment] = []
        self._tickets: dict[str, HandoffTicket] = {}
        self._active_reserved_id: str | None = None

    def append_segment(
        self,
        *,
        offset_ms: int,
        speaker: Literal["user", "assistant"],
        text: str,
        confidence: float = 0.98,
        agent_metadata: dict[str, object] | None = None,
    ) -> VoiceTranscriptSegment | None:
        """Append transcript segment enforcing monotonic `offset_ms` watermark."""
        if offset_ms <= self._committed_watermark_ms:
            return None  # Already committed -> deduplicate
        if self._segments and offset_ms <= self._segments[-1].offset_ms:
            return None  # Non-monotonic replay -> ignore safely
        seg = VoiceTranscriptSegment(
            segment_id=f"seg_{uuid.uuid4().hex[:8]}",
            offset_ms=offset_ms,
            speaker=speaker,
            text=text,
            confidence=confidence,
            agent_metadata=dict(agent_metadata or {}),
        )
        self._segments.append(seg)
        return seg

    def prepare(self) -> HandoffTicket:
        unclaimed = [s for s in self._segments if s.offset_ms > self._committed_watermark_ms]
        if not unclaimed:
            raise HandoffStateError("No uncommitted voice segments available to prepare")
        ticket = HandoffTicket(
            handoff_id=f"ho_{uuid.uuid4().hex[:10]}",
            session_id=self.session_id,
            phase="prepared",
            watermark_start_ms=unclaimed[0].offset_ms,
            watermark_end_ms=unclaimed[-1].offset_ms,
            segments=list(unclaimed),
        )
        self._tickets[ticket.handoff_id] = ticket
        return ticket

    def reserve(self, handoff_id: str) -> HandoffTicket:
        if self._active_reserved_id is not None and self._active_reserved_id != handoff_id:
            raise HandoffStateError(
                f"Another handoff {self._active_reserved_id} is already reserved (prevents double-claim)"
            )
        ticket = self._require(handoff_id, expected_phase="prepared")
        ticket.phase = "reserved"
        self._active_reserved_id = handoff_id
        return ticket

    def bind_to_turn(self, handoff_id: str, turn_id: str) -> HandoffTicket:
        ticket = self._require(handoff_id, expected_phase="reserved")
        ticket.bound_turn_id = turn_id
        ticket.phase = "bound"
        return ticket

    def commit(self, handoff_id: str) -> HandoffTicket:
        ticket = self._require(handoff_id, expected_phase="bound")
        if ticket.watermark_start_ms <= self._committed_watermark_ms:
            ticket.phase = "aborted"
            if self._active_reserved_id == handoff_id:
                self._active_reserved_id = None
            raise HandoffStateError(
                f"Handoff {handoff_id} overlaps already committed watermark {self._committed_watermark_ms}"
            )
        ticket.phase = "committed"
        self._committed_watermark_ms = max(self._committed_watermark_ms, ticket.watermark_end_ms)
        if self._active_reserved_id == handoff_id:
            self._active_reserved_id = None
        return ticket

    def invalidate_on_reconnect(self) -> int:
        """Abort any uncommitted reserved tickets on transport reconnect (no stale attestation inheritance)."""
        aborted = 0
        for ticket in self._tickets.values():
            if ticket.phase in ("prepared", "reserved", "bound"):
                ticket.phase = "aborted"
                aborted += 1
        self._active_reserved_id = None
        return aborted

    def _require(self, handoff_id: str, expected_phase: HandoffPhase) -> HandoffTicket:
        ticket = self._tickets.get(handoff_id)
        if ticket is None:
            raise HandoffStateError(f"Unknown handoff_id: {handoff_id}")
        if ticket.phase != expected_phase:
            raise HandoffStateError(
                f"Handoff {handoff_id} expected phase={expected_phase!r}, actual={ticket.phase!r}"
            )
        return ticket

    @property
    def committed_watermark_ms(self) -> int:
        return self._committed_watermark_ms
