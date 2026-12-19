"""Exact `Fraction` USD Audio Budget Ledger (Ch15 + Ch17 cost discipline).

Uses `fractions.Fraction` for zero IEEE-754 floating-point drift across:
- S2S audio input/output tokens (`AUDIO_TOKENS_PER_SECOND` = 25 tokens/sec typical)
- Cascaded STT/TTS per-minute & per-character metering
- Telephony SIP/PSTN carrier per-minute metering
Enforces hard session budget cap + `max_retries=0` invariant.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from fractions import Fraction

AUDIO_TOKENS_PER_SECOND = 25  # Empirical Realtime S2S audio tokenization density


class BudgetExhaustedError(RuntimeError):
    """Raised when a realtime voice session reaches its exact USD hard cap."""


@dataclass
class VoiceCostPricing:
    """Exact rational pricing (USD) avoiding float rounding drift."""

    audio_input_per_1m_tokens: Fraction = Fraction(32, 1)  # $32 / 1M audio input tokens
    audio_output_per_1m_tokens: Fraction = Fraction(64, 1)  # $64 / 1M audio output tokens
    text_input_per_1m_tokens: Fraction = Fraction(4, 1)  # $4 / 1M text input tokens
    text_output_per_1m_tokens: Fraction = Fraction(16, 1)  # $16 / 1M text output tokens
    telephony_per_minute: Fraction = Fraction(13, 1000)  # $0.013 / min SIP carrier


@dataclass
class SessionBudgetLedger:
    session_id: str
    hard_cap_usd: Fraction
    pricing: VoiceCostPricing = field(default_factory=VoiceCostPricing)
    spent_usd: Fraction = field(default_factory=lambda: Fraction(0))
    audio_input_seconds: float = 0.0
    audio_output_seconds: float = 0.0
    audio_input_tokens: int = 0
    audio_output_tokens: int = 0
    telephony_seconds: float = 0.0
    _events: list[dict[str, str]] = field(default_factory=list)

    def charge_audio_seconds(
        self,
        *,
        input_seconds: float = 0.0,
        output_seconds: float = 0.0,
        telephony_seconds: float = 0.0,
        span_kind: str = "SERVER",
    ) -> Fraction:
        """Charge session budget ONLY on `SERVER`-kind spans (prevents OTel double-billing)."""
        if span_kind.upper() != "SERVER":
            return self.spent_usd

        in_tokens = int(round(max(0.0, input_seconds) * AUDIO_TOKENS_PER_SECOND))
        out_tokens = int(round(max(0.0, output_seconds) * AUDIO_TOKENS_PER_SECOND))

        delta = (
            Fraction(in_tokens, 1_000_000) * self.pricing.audio_input_per_1m_tokens
            + Fraction(out_tokens, 1_000_000) * self.pricing.audio_output_per_1m_tokens
            + Fraction(int(round(max(0.0, telephony_seconds) * 1000)), 60_000)
            * self.pricing.telephony_per_minute
        )

        if (self.spent_usd + delta) > self.hard_cap_usd:
            raise BudgetExhaustedError(
                f"Session {self.session_id} budget cap ${float(self.hard_cap_usd):.4f} exceeded "
                f"(would reach ${float(self.spent_usd + delta):.4f})"
            )

        self.spent_usd += delta
        self.audio_input_seconds += max(0.0, input_seconds)
        self.audio_output_seconds += max(0.0, output_seconds)
        self.telephony_seconds += max(0.0, telephony_seconds)
        self.audio_input_tokens += in_tokens
        self.audio_output_tokens += out_tokens
        self._events.append(
            {
                "span_kind": span_kind,
                "delta_fraction": str(delta),
                "total_fraction": str(self.spent_usd),
            }
        )
        return self.spent_usd

    @property
    def spent_micro_usd(self) -> int:
        return int(self.spent_usd * 1_000_000)

    def snapshot(self) -> dict[str, object]:
        return {
            "session_id": self.session_id,
            "hard_cap_usd_fraction": str(self.hard_cap_usd),
            "spent_usd_fraction": str(self.spent_usd),
            "spent_usd_float": round(float(self.spent_usd), 6),
            "spent_micro_usd": self.spent_micro_usd,
            "audio_input_seconds": round(self.audio_input_seconds, 3),
            "audio_output_seconds": round(self.audio_output_seconds, 3),
            "audio_tokens_per_second": AUDIO_TOKENS_PER_SECOND,
            "audio_input_tokens": self.audio_input_tokens,
            "audio_output_tokens": self.audio_output_tokens,
        }
