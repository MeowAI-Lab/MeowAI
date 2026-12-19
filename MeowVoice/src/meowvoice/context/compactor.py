"""Anti-Mute Audio Context Compactor (Ch05 §5.3 + Codex `compact_audio.rs` audit).

Critical Invariants:
1. Retains raw audio ONLY for the last 1-2 turns (audio costs ~10x text tokens).
2. Replaces compacted historical turns with ultra-short structured summaries STRICTLY as
   `role="system"` messages — NEVER `role="assistant"` (injecting text-only summaries as
   `assistant` causes native S2S voice models to go MUTE and fall back to text-only output!).
3. Sawtooth compaction (`retention_ratio=0.7`) preserves prefix cache stability better than
   sliding per-turn trimming.
4. When historical turns are edited or compacted, retires downstream `reasoning_summary` items
   to prevent broken reasoning chains (Codex `compact_audio.rs` invariant).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from meowvoice.models import CompactionTurn


@dataclass(frozen=True)
class CompactionResult:
    compacted: bool
    compacted_turns_count: int
    summary_role: str
    retired_reasoning_items: int
    audio_bytes_freed: int
    active_turns: list[CompactionTurn]


class AntiMuteAudioCompactor:
    """Compacts long audio histories while upholding the SYSTEM-role anti-mute invariant."""

    def __init__(
        self,
        *,
        retain_raw_audio_turns: int = 2,
        retention_ratio: float = 0.7,
        max_turns_before_compact: int = 10,
    ) -> None:
        self.retain_raw_audio_turns = max(1, retain_raw_audio_turns)
        self.retention_ratio = max(0.3, min(0.9, retention_ratio))
        self.max_turns_before_compact = max(4, max_turns_before_compact)

    def strip_old_raw_audio(self, turns: list[CompactionTurn]) -> int:
        """Keep raw audio only for the latest `retain_raw_audio_turns` turns; returns freed bytes."""
        audio_turn_indices = [i for i, t in enumerate(turns) if t.has_raw_audio]
        if len(audio_turn_indices) <= self.retain_raw_audio_turns:
            return 0
        to_strip = audio_turn_indices[: -self.retain_raw_audio_turns]
        freed = 0
        for idx in to_strip:
            freed += turns[idx].audio_bytes
            turns[idx] = turns[idx].model_copy(update={"has_raw_audio": False, "audio_bytes": 0})
        return freed

    def compact_if_needed(
        self,
        turns: list[CompactionTurn],
        *,
        force: bool = False,
    ) -> CompactionResult:
        """Run sawtooth compaction when turns exceed threshold or `force=True`."""
        working = list(turns)
        freed = self.strip_old_raw_audio(working)

        if not force and len(working) <= self.max_turns_before_compact:
            return CompactionResult(
                compacted=freed > 0,
                compacted_turns_count=0,
                summary_role="system",
                retired_reasoning_items=0,
                audio_bytes_freed=freed,
                active_turns=working,
            )

        keep_count = max(self.retain_raw_audio_turns, int(len(working) * self.retention_ratio))
        split_at = max(1, len(working) - keep_count)
        older = working[:split_at]
        recent = working[split_at:]

        # Retire downstream reasoning summaries on history rewrite (Codex invariant)
        retired_reasoning = 0
        sanitized_recent: list[CompactionTurn] = []
        for t in recent:
            if t.reasoning_summary is not None:
                retired_reasoning += 1
                sanitized_recent.append(t.model_copy(update={"reasoning_summary": None}))
            else:
                sanitized_recent.append(t)

        # Build concise factual summary strictly under role="system" (ANTI-MUTE INVARIANT)
        summary_lines = [
            f"- [{t.role}] {t.text[:140]}"
            for t in older
            if t.text.strip()
        ]
        summary_body = (
            "[VOICE_COMPACTED_CONTEXT] Earlier call facts (speak naturally in audio; "
            "do NOT switch to text-only):\n"
            + "\n".join(summary_lines[-8:])
        )
        freed += sum(t.audio_bytes for t in older)
        summary_turn = CompactionTurn(
            turn_id=f"sys_cmp_{uuid.uuid4().hex[:8]}",
            role="system",  # HARD INVARIANT: NEVER "assistant"!
            text=summary_body,
            has_raw_audio=False,
            audio_bytes=0,
        )
        assert summary_turn.role == "system", "ANTI-MUTE INVARIANT VIOLATION: summary must be system role"

        return CompactionResult(
            compacted=True,
            compacted_turns_count=len(older),
            summary_role="system",
            retired_reasoning_items=retired_reasoning,
            audio_bytes_freed=freed,
            active_turns=[summary_turn, *sanitized_recent],
        )
