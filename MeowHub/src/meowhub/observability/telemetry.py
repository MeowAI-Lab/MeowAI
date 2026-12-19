"""OTel GenAI Privacy-Safe Telemetry & `ReattachedTrace` backed by `meowcore.observability`."""

from __future__ import annotations

from meowcore.observability import (
    MeowSpanRecord,
    MeowTelemetryCollector,
    SpanKind,
    SpanStatus,
    TraceStateSnapshot,
)

HubSpanRecord = MeowSpanRecord


class HubTelemetryCollector(MeowTelemetryCollector):
    """MeowHub telemetry collector inheriting shared MeowCore privacy-safe OTel invariants."""

    def __init__(self, privacy_mode: str = "metadata_only") -> None:
        super().__init__(privacy_mode=privacy_mode, attr_prefix="meowhub")


__all__ = [
    "SpanKind",
    "SpanStatus",
    "TraceStateSnapshot",
    "HubSpanRecord",
    "HubTelemetryCollector",
]
