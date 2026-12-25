"""Vehicle 8: OTel GenAI SemConv enforcing all 7 anti-pitfall invariants, Tail Sampling & $/completed task."""

from __future__ import annotations

import contextvars
import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Any, Literal

from meowcore.observability import (
    MeowSpanRecord,
    format_w3c_traceparent,
    parse_w3c_traceparent,
)
from meowcore.observability import (
    sanitize_metric_label as _core_sanitize_metric_label,
)
from meowcore.otel_exporter import OtlpHttpSpanExporter
from pydantic import BaseModel, ConfigDict, Field

from meowharness.domain.errors import scrub_text_secrets
from meowharness.domain.models import StopReason
from meowharness.domain.ports import RngPort, SystemRng, sha256_hex

_ACTIVE_SPAN: contextvars.ContextVar[str | None] = contextvars.ContextVar("mh_span", default=None)
_B64_RE = re.compile(r"(?:data:[^;]+;base64,)?[A-Za-z0-9+/]{120,}={0,2}")


def sanitize_metric_label(raw: str, *, allowlist: frozenset[str]) -> str:
    return _core_sanitize_metric_label(raw, allowlist=allowlist, fallback="unknown_hallucinated")


def parse_or_mint_traceparent(traceparent: str | None, *, seed_key: str) -> tuple[str, str, str]:
    parsed = parse_w3c_traceparent(traceparent)
    if parsed is not None:
        tid, sid = parsed
        return tid, sid, format_w3c_traceparent(tid, sid)
    d = sha256_hex(seed_key)
    return d[:32], d[32:48], format_w3c_traceparent(d[:32], d[32:48])


def redact_telemetry(val: Any, *, content_mode: Literal["metadata_only", "full"]) -> Any:
    if isinstance(val, str):
        clean = scrub_text_secrets(_B64_RE.sub("[BASE64_REDACTED]", val))
        if content_mode == "metadata_only" and len(clean) > 128:
            return f"[REDACTED len={len(clean)} sha256={sha256_hex(clean)[:12]}]"
        return clean
    if isinstance(val, dict):
        return {str(k): redact_telemetry(v, content_mode=content_mode) for k, v in val.items()}
    if isinstance(val, list):
        return [redact_telemetry(v, content_mode=content_mode) for v in val]
    if isinstance(val, tuple):
        return tuple(redact_telemetry(v, content_mode=content_mode) for v in val)
    return val


class GenAISpan(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    trace_id: str
    span_id: str
    operation_name: Literal["invoke_agent", "chat", "execute_tool"]
    status: Literal["OK", "UNSET", "ERROR"] = "OK"
    is_streaming: bool = False
    billing_side: Literal["SERVER", "CLIENT"] = "SERVER"
    duration_ms: float = 0.0
    cost_usd: str = "0"
    attributes: dict[str, Any] = Field(default_factory=dict)


def should_alert_span(span: GenAISpan) -> bool:
    if span.status == "ERROR":
        return True
    return bool(span.attributes.get("gen_ai.response.finish_reason") == StopReason.MAX_TOKENS.value)


@asynccontextmanager
async def per_anext_span(span_id: str) -> AsyncIterator[str]:
    tok = _ACTIVE_SPAN.set(span_id)
    try:
        yield span_id
    finally:
        _ACTIVE_SPAN.reset(tok)


def active_span_id() -> str | None:
    return _ACTIVE_SPAN.get()


@dataclass(slots=True)
class TailSampler:
    normal_rate: float = 0.10
    slow_ms: float = 5000.0
    high_cost_usd: Fraction = Fraction(1, 2)
    rng: RngPort = field(default_factory=SystemRng)

    def keep(self, spans: list[GenAISpan]) -> bool:
        for s in spans:
            if should_alert_span(s) or s.duration_ms >= self.slow_ms or Fraction(s.cost_usd) >= self.high_cost_usd:
                return True
        return self.rng.random() < self.normal_rate


class OTelGenAIRecorder:
    def __init__(
        self,
        *,
        allowed_models: frozenset[str] = frozenset(
            {"frontier-default", "plan-reasoner", "act-coder", "small-default", "fallback-frontier", "system1-jev"}
        ),
        allowed_tools: frozenset[str] = frozenset(),
        billing_side: Literal["SERVER", "CLIENT"] = "SERVER",
        content_mode: Literal["metadata_only", "full"] = "metadata_only",
        sampler: TailSampler | None = None,
    ) -> None:
        self.allowed_models = allowed_models
        self.allowed_tools = allowed_tools
        self.billing_side = billing_side
        self.content_mode = content_mode
        self.sampler = sampler or TailSampler()
        self.spans: list[GenAISpan] = []
        self.flushed: list[GenAISpan] = []
        self._replay_keys: set[str] = set()
        self.total_billed_usd: Fraction = Fraction(0)
        self.completed_tasks: int = 0

    def record(self, span: GenAISpan, *, replay_key: str | None = None) -> bool:
        if replay_key is not None:
            if replay_key in self._replay_keys:
                return False
            if len(self._replay_keys) >= 50_000:
                self._replay_keys = set(list(self._replay_keys)[-25_000:])
            self._replay_keys.add(replay_key)
        if span.billing_side != self.billing_side:
            span = span.model_copy(update={"cost_usd": "0"})
        else:
            self.total_billed_usd += Fraction(span.cost_usd)
        if len(self.spans) >= 10_000:
            del self.spans[: len(self.spans) - 9_999]
        self.spans.append(span)
        return True

    def force_flush(self) -> list[GenAISpan]:
        if not self.spans:
            return []
        kept = list(self.spans) if self.sampler.keep(self.spans) else []
        self.flushed.extend(kept)
        if len(self.flushed) > 10_000:
            del self.flushed[: len(self.flushed) - 10_000]
        self.spans.clear()
        return kept

    @property
    def usd_per_completed_task(self) -> Fraction:
        return self.total_billed_usd / Fraction(self.completed_tasks) if self.completed_tasks > 0 else Fraction(0)

    async def export_to_otlp(self, exporter: OtlpHttpSpanExporter) -> dict[str, Any]:
        """Export sampled/flushed GenAI spans through `meowcore.otel_exporter.OtlpHttpSpanExporter`."""
        kept = self.force_flush()
        source = kept if kept else list(self.flushed)
        core_spans = [
            MeowSpanRecord(
                span_id=s.span_id,
                trace_id=s.trace_id,
                name=s.operation_name,
                kind=s.billing_side,
                status=s.status,
                attributes={**s.attributes, "meowharness.cost_usd": s.cost_usd, "meowharness.duration_ms": s.duration_ms},
            )
            for s in source
        ]
        return await exporter.export_spans(core_spans)
