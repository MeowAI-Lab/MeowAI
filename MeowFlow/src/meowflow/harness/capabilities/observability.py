"""Slot 6: OTel GenAI SemConv Observability enforcing all 7 anti-pitfall production invariants."""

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

from meowflow.domain.errors import scrub_text_secrets
from meowflow.domain.models import ModelResponse, StopReason, ToolResult
from meowflow.domain.ports import RngPort, SeededRng, sha256_hex
from meowflow.harness.bus import BaseCapability, ModelCallNext, ToolCallNext
from meowflow.harness.context import ModelRequest, RunContext, ToolExecutionRequest

_CURRENT_SPAN_ID: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "meowflow_current_span_id",
    default=None,
)
_BASE64_BLOB_RE = re.compile(r"(?:data:[^;]+;base64,)?[A-Za-z0-9+/]{120,}={0,2}")
_TRACEPARENT_RE = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")


def sanitize_metric_label(
    raw_value: str,
    *,
    allowlist: frozenset[str],
    fallback: str = "unknown_hallucinated",
) -> str:
    """MaybeHallucinated guard delegated to `meowcore.observability.sanitize_metric_label`."""
    return _core_sanitize_metric_label(raw_value, allowlist=allowlist, fallback=fallback)


def parse_or_mint_traceparent(traceparent: str | None, *, seed_key: str) -> tuple[str, str, str]:
    """Parse W3C traceparent via `meowcore.observability` or deterministically derive for replay."""
    parsed = parse_w3c_traceparent(traceparent)
    if parsed is not None:
        trace_id, span_id = parsed
        return trace_id, span_id, format_w3c_traceparent(trace_id, span_id)
    digest = sha256_hex(seed_key)
    trace_id = digest[:32]
    span_id = digest[32:48]
    return trace_id, span_id, format_w3c_traceparent(trace_id, span_id)


def redact_telemetry_value(value: Any, *, content_mode: Literal["metadata_only", "full"]) -> Any:
    """Default metadata_only + Base64/credential redaction for ZDR-safe telemetry."""
    if isinstance(value, str):
        cleaned = _BASE64_BLOB_RE.sub("[BASE64_REDACTED]", value)
        cleaned = scrub_text_secrets(cleaned)
        if content_mode == "metadata_only" and len(cleaned) > 128:
            return f"[REDACTED_CONTENT len={len(cleaned)} sha256={sha256_hex(cleaned)[:12]}]"
        return cleaned
    if isinstance(value, dict):
        return {
            str(k): redact_telemetry_value(v, content_mode=content_mode)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact_telemetry_value(v, content_mode=content_mode) for v in value]
    if isinstance(value, tuple):
        return tuple(redact_telemetry_value(v, content_mode=content_mode) for v in value)
    return value


class GenAISpan(BaseModel):
    """OTel GenAI SemConv (gen_ai.*) span record."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    trace_id: str
    span_id: str
    parent_span_id: str | None = None
    operation_name: Literal["invoke_agent", "chat", "execute_tool", "embeddings"]
    status: Literal["OK", "UNSET", "ERROR"] = "OK"
    is_streaming: bool = False
    billing_side: Literal["SERVER", "CLIENT"] = "SERVER"
    attributes: dict[str, Any] = Field(default_factory=dict)
    duration_ms: float = 0.0
    cost_usd: str = "0"


def should_alert_span(span: GenAISpan) -> bool:
    """Invariant 3: Streaming UNSET spans are NORMAL; alert ONLY on ERROR or stop_reason=max_tokens."""
    if span.status == "ERROR":
        return True
    return bool(span.attributes.get("gen_ai.response.finish_reason") == StopReason.MAX_TOKENS.value)


@asynccontextmanager
async def per_anext_span_context(span_id: str) -> AsyncIterator[str]:
    """Invariant 5: Async-generator safe per-chunk attach/detach avoiding cross-Task context bleed."""
    token = _CURRENT_SPAN_ID.set(span_id)
    try:
        yield span_id
    finally:
        _CURRENT_SPAN_ID.reset(token)


def current_active_span_id() -> str | None:
    return _CURRENT_SPAN_ID.get()


@dataclass(slots=True)
class TailSampler:
    """Invariant 7: 100% metrics + tail-based trace sampling (100% anomalies, 5-20% normal)."""

    normal_sample_rate: float = 0.10
    slow_threshold_ms: float = 5000.0
    high_cost_usd: Fraction = Fraction(1, 2)
    rng: RngPort = field(default_factory=lambda: SeededRng(99))

    def should_keep_trace(self, spans: list[GenAISpan]) -> bool:
        for span in spans:
            if should_alert_span(span):
                return True
            if span.attributes.get("policy_blocked") is True:
                return True
            if span.duration_ms >= self.slow_threshold_ms:
                return True
            if Fraction(span.cost_usd) >= self.high_cost_usd:
                return True
        return self.rng.random() < self.normal_sample_rate


@dataclass(slots=True)
class UnitEconomicsSnapshot:
    total_cost_usd: Fraction
    completed_tasks: int

    @property
    def usd_per_completed_task(self) -> Fraction:
        if self.completed_tasks <= 0:
            return Fraction(0)
        return self.total_cost_usd / Fraction(self.completed_tasks)


class ObservabilityCapability(BaseCapability):
    """Slot 1 (Outermost): OTel GenAI recorder enforcing all 7 production observability invariants."""

    capability_id = "observability"
    runs_before = (
        "budget_and_loop",
        "security_guardrails",
        "context_compaction",
        "gateway_resilience",
        "policy_authz",
        "verifier_gate",
    )

    def __init__(
        self,
        *,
        allowed_tools: frozenset[str] = frozenset(),
        allowed_models: frozenset[str] = frozenset(
            {"frontier-default", "small-default", "fallback-frontier", "mock-frontier", "system1-jev"}
        ),
        billing_side: Literal["SERVER", "CLIENT"] = "SERVER",
        content_mode: Literal["metadata_only", "full"] = "metadata_only",
        tail_sampler: TailSampler | None = None,
    ) -> None:
        self.allowed_tools = allowed_tools
        self.allowed_models = allowed_models
        self.billing_side = billing_side
        self.content_mode = content_mode
        self.tail_sampler = tail_sampler or TailSampler()
        self.recorded_spans: list[GenAISpan] = []
        self.flushed_spans: list[GenAISpan] = []
        self.metric_counters: dict[str, int] = {}
        self._seen_replay_keys: set[str] = set()
        self._billed_sides_seen: set[str] = set()
        self.total_billed_usd: Fraction = Fraction(0)
        self.completed_tasks: int = 0
        self._span_seq: int = 0

    def _increment_metric(self, metric_key: str, amount: int = 1) -> None:
        self.metric_counters[metric_key] = self.metric_counters.get(metric_key, 0) + amount

    def record_span(
        self,
        span: GenAISpan,
        *,
        replay_key: str | None = None,
    ) -> bool:
        """Record span with durable replay deduplication & single-side billing enforcement."""
        if replay_key is not None:
            if replay_key in self._seen_replay_keys:
                return False  # Invariant 1: ReplaySafeSpanFilter suppresses duplicate replay telemetry!
            self._seen_replay_keys.add(replay_key)

        if span.billing_side != self.billing_side:
            # Invariant 4: Bill ONE side only (SERVER or CLIENT, never sum both!)
            span = span.model_copy(update={"cost_usd": "0"})
        else:
            self._billed_sides_seen.add(span.billing_side)
            self.total_billed_usd += Fraction(span.cost_usd)

        self.recorded_spans.append(span)
        self._increment_metric(f"span.{span.operation_name}.{span.status.lower()}")
        return True

    def force_flush(self) -> list[GenAISpan]:
        """Serverless/short-script synchronous flush applying tail-based sampling."""
        if not self.recorded_spans:
            return []
        kept = list(self.recorded_spans) if self.tail_sampler.should_keep_trace(self.recorded_spans) else []
        self.flushed_spans.extend(kept)
        self.recorded_spans.clear()
        return kept

    def unit_economics(self) -> UnitEconomicsSnapshot:
        return UnitEconomicsSnapshot(
            total_cost_usd=self.total_billed_usd,
            completed_tasks=self.completed_tasks,
        )

    async def wrap_model_call(
        self,
        ctx: RunContext[Any],
        request: ModelRequest,
        call_next: ModelCallNext,
    ) -> ModelResponse:
        self._span_seq += 1
        trace_id, _, _ = parse_or_mint_traceparent(
            ctx.metadata.get("traceparent"),
            seed_key=f"{ctx.thread_id}:{ctx.run_id}:chat:{ctx.step}",
        )
        span_id = sha256_hex(f"{ctx.thread_id}:{ctx.run_id}:chat:{ctx.step}:{self._span_seq}")[:16]
        ctx.metadata["traceparent"] = f"00-{trace_id}-{span_id}-01"
        safe_model = sanitize_metric_label(request.model, allowlist=self.allowed_models)
        t0 = ctx.env.clock.monotonic_seconds()
        replay_key = f"{ctx.thread_id}:chat:{ctx.step}"

        async with per_anext_span_context(span_id):
            try:
                response = await call_next(ctx, request)
            except Exception as exc:
                duration_ms = (ctx.env.clock.monotonic_seconds() - t0) * 1000.0
                # Never drop failed retry traces!
                self.record_span(
                    GenAISpan(
                        trace_id=trace_id,
                        span_id=span_id,
                        operation_name="chat",
                        status="ERROR",
                        billing_side=self.billing_side,
                        duration_ms=duration_ms,
                        attributes={
                            "gen_ai.provider.name": request.provider,
                            "gen_ai.request.model": safe_model,
                            "error.type": type(exc).__name__,
                            "error.message": redact_telemetry_value(
                                str(exc), content_mode=self.content_mode
                            ),
                        },
                    ),
                    replay_key=replay_key,
                )
                raise

        duration_ms = (ctx.env.clock.monotonic_seconds() - t0) * 1000.0
        is_streaming = bool(request.metadata.get("streaming", False))
        span_status: Literal["OK", "UNSET", "ERROR"] = "UNSET" if is_streaming else "OK"
        attrs: dict[str, Any] = {
            "gen_ai.provider.name": response.provider,
            "gen_ai.request.model": safe_model,
            "gen_ai.usage.input_tokens": response.usage.input_tokens,
            "gen_ai.usage.output_tokens": response.usage.output_tokens,
            "gen_ai.usage.cache_read_tokens": response.usage.cache_read_tokens,
            "gen_ai.response.finish_reason": response.stop_reason.value,
            "tenant.id": ctx.principal.tenant_id,
            "content_mode": self.content_mode,
        }
        if self.content_mode == "full":
            attrs["gen_ai.response.preview"] = redact_telemetry_value(
                response.message.content, content_mode="full"
            )
        else:
            attrs["gen_ai.response.chars"] = len(response.message.content)

        self.record_span(
            GenAISpan(
                trace_id=trace_id,
                span_id=span_id,
                operation_name="chat",
                status=span_status,
                is_streaming=is_streaming,
                billing_side=self.billing_side,
                duration_ms=duration_ms,
                cost_usd=str(ctx.metadata.get("last_model_cost_usd", "0")),
                attributes=attrs,
            ),
            replay_key=replay_key,
        )
        return response

    async def wrap_tool_execute(
        self,
        ctx: RunContext[Any],
        tool_req: ToolExecutionRequest,
        call_next: ToolCallNext,
    ) -> ToolResult:
        trace_id, span_id, _ = parse_or_mint_traceparent(
            ctx.metadata.get("traceparent"),
            seed_key=f"{ctx.thread_id}:{ctx.run_id}:tool:{tool_req.call.call_id}",
        )
        effective_allowlist = self.allowed_tools | {tool_req.spec.name}
        safe_tool = sanitize_metric_label(tool_req.call.name, allowlist=effective_allowlist)
        t0 = ctx.env.clock.monotonic_seconds()

        async with per_anext_span_context(span_id):
            result = await call_next(ctx, tool_req)

        duration_ms = (ctx.env.clock.monotonic_seconds() - t0) * 1000.0
        self.record_span(
            GenAISpan(
                trace_id=trace_id,
                span_id=span_id,
                parent_span_id=current_active_span_id(),
                operation_name="execute_tool",
                status="ERROR" if result.is_error else "OK",
                billing_side=self.billing_side,
                duration_ms=duration_ms,
                attributes={
                    "gen_ai.tool.name": safe_tool,
                    "surface": tool_req.surface,
                    "ok": result.envelope.ok,
                    "content_mode": self.content_mode,
                },
            )
        )
        return result

    async def export_to_otlp(self, exporter: OtlpHttpSpanExporter) -> dict[str, Any]:
        """Bridge buffered/flushed spans to `meowcore.otel_exporter.OtlpHttpSpanExporter`."""
        kept = self.force_flush()
        source = kept if kept else list(self.flushed_spans)
        core_spans = [
            MeowSpanRecord(
                span_id=sp.span_id,
                trace_id=sp.trace_id,
                name=sp.operation_name,
                kind=sp.billing_side,
                status=sp.status,
                attributes={**sp.attributes, "meowflow.cost_usd": sp.cost_usd, "meowflow.duration_ms": sp.duration_ms},
                parent_span_id=sp.parent_span_id,
            )
            for sp in source
        ]
        return await exporter.export_spans(core_spans)
