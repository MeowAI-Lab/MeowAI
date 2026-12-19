"""Privacy-Safe OTel Voice Waterfall Telemetry (Ch15 + AgentScope audit fix).

Enforces 3 strict OpenTelemetry invariants:
1. `StatusCode.UNSET` is NEVER treated as an error (only explicit `ERROR` counts as failed).
2. Billing/cost accounting runs strictly on `SERVER` spans (never double-counted on `CLIENT`/`INTERNAL`).
3. `metadata_only` privacy firewall: strips any raw/base64 audio blobs before recording span
   attributes (prevents AgentScope base64 audio span bloat & voice privacy leak!).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any, Literal

from meowvoice.models import LatencyWaterfall, utc_now_iso
from meowvoice.transport.agui_bridge import strip_audio_fields

SpanKind = Literal["SERVER", "CLIENT", "INTERNAL"]
SpanStatus = Literal["UNSET", "OK", "ERROR"]


@dataclass
class VoiceSpanRecord:
    span_id: str
    trace_id: str
    name: str
    kind: SpanKind
    status: SpanStatus
    attributes: dict[str, Any]
    started_at: str = field(default_factory=utc_now_iso)

    @property
    def is_error(self) -> bool:
        # Strict OTel rule: UNSET != error!
        return self.status == "ERROR"

    @property
    def is_billable(self) -> bool:
        return self.kind == "SERVER"


class VoiceTelemetryCollector:
    """In-memory / OTel-compatible privacy-safe span and waterfall collector."""

    def __init__(self, privacy_mode: str = "metadata_only") -> None:
        if privacy_mode != "metadata_only":
            raise ValueError("VoiceTelemetryCollector requires privacy_mode='metadata_only'")
        self.privacy_mode = privacy_mode
        self._spans: list[VoiceSpanRecord] = []

    def record_span(
        self,
        *,
        name: str,
        trace_id: str,
        kind: SpanKind = "SERVER",
        status: SpanStatus = "UNSET",
        attributes: dict[str, Any] | None = None,
    ) -> VoiceSpanRecord:
        sanitized = strip_audio_fields(dict(attributes or {}))
        sanitized["meowvoice.privacy_mode"] = self.privacy_mode
        rec = VoiceSpanRecord(
            span_id=f"sp_{uuid.uuid4().hex[:12]}",
            trace_id=trace_id,
            name=name,
            kind=kind,
            status=status,
            attributes=sanitized,
        )
        self._spans.append(rec)
        return rec

    def record_waterfall_span(
        self,
        *,
        trace_id: str,
        session_id: str,
        waterfall: LatencyWaterfall,
    ) -> VoiceSpanRecord:
        return self.record_span(
            name="meowvoice.turn.waterfall",
            trace_id=trace_id,
            kind="SERVER",
            status="UNSET",
            attributes={
                "session.id": session_id,
                "turn.id": waterfall.turn_id,
                "voice.vad_endpointing_ms": waterfall.vad_endpointing_ms,
                "voice.stt_ms": waterfall.stt_ms,
                "voice.rag_wiki_tool_ms": waterfall.rag_wiki_tool_ms,
                "voice.llm_ttft_ms": waterfall.llm_ttft_ms,
                "voice.tts_ttfa_ms": waterfall.tts_ttfa_ms,
                "voice.transport_jitter_ms": waterfall.transport_jitter_ms,
                "voice.e2e_turn_latency_ms": waterfall.e2e_turn_latency_ms,
                "voice.within_800ms_sla": waterfall.within_800ms_sla,
            },
        )

    @property
    def spans(self) -> list[VoiceSpanRecord]:
        return list(self._spans)

    @property
    def error_count(self) -> int:
        return sum(1 for s in self._spans if s.is_error)

    @property
    def billable_span_count(self) -> int:
        return sum(1 for s in self._spans if s.is_billable)
