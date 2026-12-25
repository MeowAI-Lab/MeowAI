"""Observability: W3C traceparent child-span stitching, single-side cost accounting, tail sampling & $/1000 items."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Any, Literal

from meowcore.observability import (
    MeowSpanRecord,
    compute_unit_economics,
    format_w3c_traceparent,
    parse_w3c_traceparent,
    sanitize_metric_label,
)
from meowcore.otel_exporter import OtlpHttpSpanExporter

from meowgate.domain.ports import DeterministicEnv, sha256_hex

__all__ = [
    "GenAISpanRecord",
    "MeowGateTelemetry",
    "TailBasedSampler",
    "format_w3c_traceparent",
    "parse_w3c_traceparent",
    "sanitize_metric_label",
]


@dataclass(frozen=True, slots=True)
class GenAISpanRecord:
    trace_id: str
    span_id: str
    parent_span_id: str | None
    span_kind: Literal["SERVER", "CLIENT"]
    operation_name: str
    status: Literal["OK", "ERROR", "UNSET"]
    duration_ms: float
    cost_usd: str
    attributes: dict[str, Any]
    content_mode: Literal["metadata_only", "scrubbed"] = "metadata_only"


@dataclass(slots=True)
class TailBasedSampler:
    """Retains 100% errors/truncations/guardrail blocks/low-scores/slow traces; base-samples normal traffic."""

    base_sample_rate: float = 0.10
    slow_ms_threshold: float = 2000.0

    def should_keep(self, span: GenAISpanRecord, *, rng_unit: float) -> bool:
        # Streaming UNSET is normal — alert/keep ONLY on ERROR, truncation, guardrail deny, low score, or slow!
        if span.status == "ERROR":
            return True
        attrs = span.attributes
        if attrs.get("gen_ai.response.finish_reason") == "length":
            return True
        if attrs.get("meowgate.guardrail.action") == "deny":
            return True
        score = attrs.get("meowgate.judge.score")
        if isinstance(score, (int, float)) and score < 0.5:
            return True
        if span.duration_ms >= self.slow_ms_threshold:
            return True
        return rng_unit < self.base_sample_rate


@dataclass(slots=True)
class MeowGateTelemetry:
    """100% metrics aggregation + single-side SERVER cost accounting + W3C traceparent child-span propagation."""

    env: DeterministicEnv = field(default_factory=DeterministicEnv.production)
    sampler: TailBasedSampler = field(default_factory=TailBasedSampler)
    content_mode: Literal["metadata_only", "scrubbed"] = "metadata_only"
    allowed_models: frozenset[str] = frozenset(
        {
            "system1-fast",
            "fast-mini",
            "balanced-sonnet",
            "frontier-strong",
            "deterministic",
            "zero_llm_fts5",
            "encoder_prototype",
            "zero_llm_meowwiki_probe",
        }
    )
    _buffer: deque[GenAISpanRecord] = field(default_factory=lambda: deque(maxlen=4096))
    exported_spans: deque[GenAISpanRecord] = field(default_factory=lambda: deque(maxlen=4096))
    # 100% aggregated metrics (NEVER sampled!)
    total_requests: int = 0
    zero_llm_requests: int = 0
    completed_items: int = 0
    error_count: int = 0
    total_server_cost_usd: Fraction = Fraction(0)
    flushed_batches: int = 0

    def record_span(
        self,
        *,
        operation_name: str,
        span_kind: Literal["SERVER", "CLIENT"] = "SERVER",
        incoming_traceparent: str | None = None,
        status: Literal["OK", "ERROR", "UNSET"] = "OK",
        duration_ms: float = 1.0,
        cost_usd: Fraction = Fraction(0),
        model_label: str = "deterministic",
        tenant_id: str = "default",
        cache_hit: bool = False,
        extra_attributes: dict[str, Any] | None = None,
        prompt_text_for_hash: str | None = None,
    ) -> tuple[GenAISpanRecord, str]:
        parsed = parse_w3c_traceparent(incoming_traceparent)
        if parsed is not None:
            trace_id, parent_span_id = parsed
        else:
            trace_id = sha256_hex(self.env.id_gen.next_id("tr"))[:32]
            parent_span_id = None
        span_id = sha256_hex(self.env.id_gen.next_id("sp"))[:16]

        safe_model = sanitize_metric_label(model_label, allowlist=self.allowed_models)
        attrs: dict[str, Any] = {
            "gen_ai.operation.name": operation_name,
            "gen_ai.request.model": safe_model,
            "tenant.id": tenant_id,
            "cache.hit": cache_hit,
        }
        if prompt_text_for_hash is not None:
            # Default metadata_only: log SHA-256 hash & length ONLY — zero plaintext prompt!
            attrs["prompt.sha256"] = sha256_hex(prompt_text_for_hash)[:16]
            attrs["prompt.chars"] = len(prompt_text_for_hash)
        if extra_attributes:
            for k, v in extra_attributes.items():
                if self.content_mode == "metadata_only" and k in ("prompt", "raw_input", "raw_output"):
                    continue
                attrs[k] = v

        # Single-side cost accounting (SERVER-only): prevents 2x CLIENT+SERVER double billing!
        if span_kind == "SERVER":
            self.total_requests += 1
            if safe_model in ("deterministic", "zero_llm_fts5", "encoder_prototype", "zero_llm_meowwiki_probe"):
                self.zero_llm_requests += 1
            if status == "ERROR":
                self.error_count += 1
            else:
                self.completed_items += 1
            self.total_server_cost_usd += cost_usd

        rec = GenAISpanRecord(
            trace_id=trace_id,
            span_id=span_id,
            parent_span_id=parent_span_id,
            span_kind=span_kind,
            operation_name=operation_name,
            status=status,
            duration_ms=round(duration_ms, 3),
            cost_usd=str(cost_usd) if span_kind == "SERVER" else "0",
            attributes=attrs,
            content_mode=self.content_mode,
        )
        if self.sampler.should_keep(rec, rng_unit=self.env.rng.random()):
            self._buffer.append(rec)
        return rec, format_w3c_traceparent(trace_id, span_id)

    def flush(self) -> int:
        """Mandatory explicit flush for short-lived CLI/batch/serverless jobs."""
        count = len(self._buffer)
        if count > 0:
            self.exported_spans.extend(self._buffer)
            self._buffer.clear()
            self.flushed_batches += 1
        return count

    async def export_to_otlp(self, exporter: OtlpHttpSpanExporter) -> dict[str, Any]:
        """Bridge buffered spans to `meowcore.otel_exporter.OtlpHttpSpanExporter`."""
        self.flush()
        core_spans = [
            MeowSpanRecord(
                span_id=sp.span_id,
                trace_id=sp.trace_id,
                name=sp.operation_name,
                kind=sp.span_kind,
                status=sp.status,
                attributes={**sp.attributes, "meowgate.cost_usd": sp.cost_usd, "meowgate.duration_ms": sp.duration_ms},
                parent_span_id=sp.parent_span_id,
            )
            for sp in self.exported_spans
        ]
        return await exporter.export_spans(core_spans)

    def unit_economics_snapshot(self) -> dict[str, Any]:
        return compute_unit_economics(
            total_requests=self.total_requests,
            completed_items=self.completed_items,
            zero_llm_requests=self.zero_llm_requests,
            error_count=self.error_count,
            total_server_cost_usd=self.total_server_cost_usd,
        )
