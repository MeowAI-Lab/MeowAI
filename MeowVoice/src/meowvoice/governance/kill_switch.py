"""3-Level Ops Kill Switch & Counter-Intuitive Voice SLA Governor (Ch17 §17.1-17.2 + Ch20 §20.2)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from meowvoice.models import KillSwitchLevel, LatencyWaterfall


@dataclass
class KillSwitchState:
    level: KillSwitchLevel = KillSwitchLevel.NORMAL
    reason: str = "normal_operation"
    updated_by: str = "system"

    def allow_video_or_avatar(self) -> bool:
        return self.level == KillSwitchLevel.NORMAL

    def allow_outbound_or_l2_writes(self) -> bool:
        return self.level in (KillSwitchLevel.NORMAL, KillSwitchLevel.DEGRADED_AUDIO_ONLY)

    def allow_inbound_ai_voice(self) -> bool:
        return self.level != KillSwitchLevel.GLOBAL_KILL


class OpsKillSwitchController:
    """Manages 3-level runtime capability shedding synchronized with MeowConsole Ops Panel."""

    def __init__(self) -> None:
        self._state = KillSwitchState()

    def set_level(self, level: KillSwitchLevel, reason: str, updated_by: str = "ops") -> KillSwitchState:
        self._state = KillSwitchState(level=level, reason=reason, updated_by=updated_by)
        return self._state

    @property
    def state(self) -> KillSwitchState:
        return self._state


class VoiceSlaGovernor:
    """Enforces Ch17 §17.1-17.2 counter-intuitive Phone Voice SLA:
    - Optimizes `p90 TTFT` WITHOUT first-turn heavy Prefetch (avoids 0.65s -> 0.92s degradation!)
    - Preserves reasoning accuracy (never disables Thinking -> avoids -24pp collapse);
      dynamically switches message-level `output_config.effort` to preserve KV Cache!
    - Evaluates every turn against the 800ms conversational threshold.
    """

    COMPLEX_TROUBLESHOOT_HINTS = (
        "err-sys",
        "402",
        "故障",
        "异常",
        "审批",
        "政策",
        "赔偿",
        "合同",
        "方案",
        "预算",
    )

    def __init__(self, target_e2e_ms: int = 800, enable_first_turn_prefetch: bool = False) -> None:
        self.target_e2e_ms = target_e2e_ms
        self.enable_first_turn_prefetch = enable_first_turn_prefetch
        self._waterfalls: list[LatencyWaterfall] = []

    def choose_message_effort(self, utterance: str) -> Literal["low", "medium", "high"]:
        """Choose per-message effort while keeping top-level prompt cache immutable."""
        lower = utterance.lower()
        if any(h in lower for h in self.COMPLEX_TROUBLESHOOT_HINTS):
            return "medium"
        return "low"

    def should_run_first_turn_heavy_prefetch(self) -> bool:
        """MUST stay False for realtime voice calls (Ch17 §17.1 p90 TTFT empirical rule)."""
        return self.enable_first_turn_prefetch

    def record_turn_waterfall(
        self,
        *,
        turn_id: str,
        vad_endpointing_ms: float,
        stt_ms: float,
        rag_wiki_tool_ms: float,
        llm_ttft_ms: float,
        tts_ttfa_ms: float,
        transport_jitter_ms: float,
    ) -> LatencyWaterfall:
        e2e = round(
            vad_endpointing_ms
            + stt_ms
            + rag_wiki_tool_ms
            + llm_ttft_ms
            + tts_ttfa_ms
            + transport_jitter_ms,
            2,
        )
        wf = LatencyWaterfall(
            turn_id=turn_id,
            vad_endpointing_ms=round(vad_endpointing_ms, 2),
            stt_ms=round(stt_ms, 2),
            rag_wiki_tool_ms=round(rag_wiki_tool_ms, 2),
            llm_ttft_ms=round(llm_ttft_ms, 2),
            tts_ttfa_ms=round(tts_ttfa_ms, 2),
            transport_jitter_ms=round(transport_jitter_ms, 2),
            e2e_turn_latency_ms=e2e,
            within_800ms_sla=(e2e <= self.target_e2e_ms),
        )
        self._waterfalls.append(wf)
        return wf

    def p90_e2e_ms(self) -> float:
        if not self._waterfalls:
            return 0.0
        ordered = sorted(w.e2e_turn_latency_ms for w in self._waterfalls)
        idx = min(len(ordered) - 1, int(0.9 * (len(ordered) - 1)))
        return ordered[idx]

    @property
    def waterfalls(self) -> list[LatencyWaterfall]:
        return list(self._waterfalls)
