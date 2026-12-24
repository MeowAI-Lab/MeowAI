"""OTel GenAI Semantic Conventions Telemetry with Five Production Guardrails (Ch 15 / Ch 17).

Guardrails enforced:
1. `MaybeHallucinated` high-cardinality label guard (unregistered tool/route names fold to `_unregistered_`).
2. Single-side billing: ONLY `span_kind == "SERVER"` spans record token & USD cost metrics (no 2x client+server billing).
3. Streaming `UNSET` status exemption for normal client-initiated disconnects/cancellations.
4. Default `content_mode = "metadata_only"` — never exports raw prompts/answers to third-party SaaS by default.
5. Tail-based sampling: 100% retention on errors, refusals, citation failures, or high-cost/slow traces;
   tracks `$/completed task` and p50/p90 TTLT & TTFT.
"""

from __future__ import annotations

import hashlib
import math
from collections import deque
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Any, Literal

from meowrag.domain.models import TokenUsage

ContentExportMode = Literal["metadata_only", "redacted_sample"]
SpanKindType = Literal["SERVER", "CLIENT", "INTERNAL"]
SpanStatusType = Literal["OK", "ERROR", "UNSET"]

REGISTERED_TOOL_LABELS: frozenset[str] = frozenset(
    {
        "kb_search",
        "kb_outline",
        "kb_fetch",
        "kb_grep",
        "kb_ask",
        "kb_sql_query",
        "kb_graph_global",
        "track0_sql",
        "wiki_map",
        "wiki_search",
        "wiki_read_page",
        "wiki_read_raw",
        "wiki_query",
        "wiki_lint",
        "wiki_ingest_source",
        "wiki_propose_edit",
        "wiki_file_back",
    }
)
REGISTERED_ROUTE_LABELS: frozenset[str] = frozenset(
    {
        "faq_cache_hit",
        "track0_sql",
        "fast_grep_rag",
        "direct_rag",
        "clarify_or_deep",
        "agentic_rag",
        "wiki_standalone",
    }
)
REGISTERED_WIKI_OPS: frozenset[str] = frozenset(
    {"ingest", "query", "lint", "dream", "file_back", "retract", "edit", "rollback"}
)


def sanitize_metric_label(value: str, *, allowed: frozenset[str]) -> str:
    """`MaybeHallucinated` label guard: prevents Prometheus/OTel high-cardinality explosion."""
    cleaned = value.strip()
    return cleaned if cleaned in allowed else "_unregistered_"


@dataclass(frozen=True, slots=True)
class GenAISpanRecord:
    trace_id: str
    run_id: str
    tenant_id: str
    operation_name: str
    span_kind: SpanKindType
    status: SpanStatusType
    attributes: dict[str, Any]
    ttlt_ms: float = 0.0
    ttft_ms: float = 0.0
    cost_usd: Fraction = Fraction(0)
    completed_task: bool = False
    refused: bool = False
    citation_failed: bool = False


class GenAITelemetryRecorder:
    """Lightweight OTel GenAI Semantic Convention recorder with strict billing & privacy guards."""

    def __init__(
        self,
        *,
        content_mode: ContentExportMode = "metadata_only",
        high_cost_threshold_usd: Fraction | str = Fraction("0.05"),
        high_latency_ms: float = 5000.0,
        normal_sample_rate: float = 0.10,
    ) -> None:
        self._content_mode = content_mode
        self._high_cost = Fraction(high_cost_threshold_usd)
        self._high_latency_ms = high_latency_ms
        self._normal_sample_rate = normal_sample_rate
        self._spans: deque[GenAISpanRecord] = deque(maxlen=10_000)
        self._total_billed_usd: Fraction = Fraction(0)
        self._completed_tasks: int = 0

    @property
    def spans(self) -> list[GenAISpanRecord]:
        return list(self._spans)

    @property
    def total_billed_usd(self) -> Fraction:
        return self._total_billed_usd

    @property
    def cost_per_completed_task(self) -> Fraction:
        """Primary business metric: `$/completed task` (Ch 17)."""
        if self._completed_tasks == 0:
            return Fraction(0)
        return self._total_billed_usd / self._completed_tasks

    def record_span(
        self,
        *,
        trace_id: str,
        run_id: str,
        tenant_id: str,
        operation_name: str,
        span_kind: SpanKindType,
        model_id: str = "",
        route: str = "agentic_rag",
        tool_name: str | None = None,
        usage: TokenUsage | None = None,
        cost_usd: Fraction = Fraction(0),
        ttlt_ms: float = 0.0,
        ttft_ms: float = 0.0,
        prompt_text: str | None = None,
        answer_text: str | None = None,
        completed_task: bool = False,
        refused: bool = False,
        citation_failed: bool = False,
        stream_client_cancelled: bool = False,
        error_code: str | None = None,
    ) -> GenAISpanRecord:
        # Streaming UNSET exemption: client-initiated stream cancel is NOT an error alert
        status: SpanStatusType
        if stream_client_cancelled:
            status = "UNSET"
        elif error_code:
            status = "ERROR"
        else:
            status = "OK"

        attrs: dict[str, Any] = {
            "gen_ai.operation.name": operation_name,
            "gen_ai.request.model": model_id,
            "meowrag.tenant_id": tenant_id,
            "meowrag.route": sanitize_metric_label(route, allowed=REGISTERED_ROUTE_LABELS),
            "meowrag.content_mode": self._content_mode,
        }
        if tool_name is not None:
            attrs["meowrag.tool.name"] = sanitize_metric_label(
                tool_name, allowed=REGISTERED_TOOL_LABELS
            )
        if error_code:
            attrs["error.type"] = error_code

        # Single-side billing: ONLY SERVER spans record billable token/cost metrics!
        billed_cost = Fraction(0)
        if span_kind == "SERVER":
            if usage is not None:
                attrs["gen_ai.usage.input_tokens"] = usage.input_tokens
                attrs["gen_ai.usage.output_tokens"] = usage.billable_output_tokens
                attrs["gen_ai.usage.cache_read_input_tokens"] = usage.cache_read_input_tokens
                attrs["gen_ai.usage.reasoning_tokens"] = usage.reasoning_tokens
            billed_cost = cost_usd
            self._total_billed_usd += billed_cost
            if completed_task:
                self._completed_tasks += 1

        # Privacy guardrail: default metadata_only exports ONLY hashes/lengths, NEVER raw text
        if prompt_text is not None:
            attrs["meowrag.prompt.chars"] = len(prompt_text)
            attrs["meowrag.prompt.sha256"] = hashlib.sha256(prompt_text.encode("utf-8")).hexdigest()[:16]
            if self._content_mode == "redacted_sample":
                attrs["gen_ai.prompt.sample"] = prompt_text[:256]
        if answer_text is not None:
            attrs["meowrag.answer.chars"] = len(answer_text)
            attrs["meowrag.answer.sha256"] = hashlib.sha256(answer_text.encode("utf-8")).hexdigest()[:16]
            if self._content_mode == "redacted_sample":
                attrs["gen_ai.completion.sample"] = answer_text[:256]

        rec = GenAISpanRecord(
            trace_id=trace_id,
            run_id=run_id,
            tenant_id=tenant_id,
            operation_name=operation_name,
            span_kind=span_kind,
            status=status,
            attributes=attrs,
            ttlt_ms=ttlt_ms,
            ttft_ms=ttft_ms,
            cost_usd=billed_cost,
            completed_task=completed_task,
            refused=refused,
            citation_failed=citation_failed,
        )
        self._spans.append(rec)
        return rec

    def should_tail_sample(self, span: GenAISpanRecord) -> bool:
        """Tail-based sampling: 100% retain error/refused/citation-fail/high-cost/slow spans."""
        if (
            span.status == "ERROR"
            or span.refused
            or span.citation_failed
            or span.cost_usd >= self._high_cost
            or span.ttlt_ms >= self._high_latency_ms
        ):
            return True
        # Deterministic hash bucket for normal fast traces
        bucket = int(hashlib.sha256(span.trace_id.encode("utf-8")).hexdigest()[:8], 16) / 0xFFFFFFFF
        return bucket < self._normal_sample_rate

    def latency_percentiles(self) -> dict[str, float]:
        ttlts = sorted(s.ttlt_ms for s in self._spans if s.span_kind == "SERVER" and s.ttlt_ms > 0)
        ttfts = sorted(s.ttft_ms for s in self._spans if s.span_kind == "SERVER" and s.ttft_ms > 0)

        def _pct(vals: list[float], p: float) -> float:
            if not vals:
                return 0.0
            idx = max(0, min(len(vals) - 1, math.ceil(p * len(vals)) - 1))
            return vals[idx]

        return {
            "p50_ttlt_ms": _pct(ttlts, 0.50),
            "p90_ttlt_ms": _pct(ttlts, 0.90),
            "p95_ttlt_ms": _pct(ttlts, 0.95),
            "p99_ttlt_ms": _pct(ttlts, 0.99),
            "p50_ttft_ms": _pct(ttfts, 0.50),
            "p90_ttft_ms": _pct(ttfts, 0.90),
            "p95_ttft_ms": _pct(ttfts, 0.95),
            "p99_ttft_ms": _pct(ttfts, 0.99),
        }

    def summary(self, *, tenant_id: str | None = None) -> dict[str, Any]:
        """Return operational telemetry snapshot (optionally scoped to a single tenant)."""
        server_spans = [
            s
            for s in self._spans
            if s.span_kind == "SERVER" and (tenant_id is None or s.tenant_id == tenant_id)
        ]
        total = len(server_spans)
        refused_cnt = sum(1 for s in server_spans if s.refused)
        cit_fail_cnt = sum(1 for s in server_spans if s.citation_failed)
        faq_hits = sum(
            1 for s in server_spans if s.attributes.get("meowrag.route") == "faq_cache_hit"
        )
        tail_sampled = sum(1 for s in server_spans if self.should_tail_sample(s))
        completed = sum(1 for s in server_spans if s.completed_task)
        billed = sum((s.cost_usd for s in server_spans), Fraction(0))
        cost_per_task = (billed / completed) if completed > 0 else Fraction(0)
        return {
            "tenant_id": tenant_id or "all",
            "total_server_spans": total,
            "completed_tasks": completed,
            "refusal_rate": round(refused_cnt / total, 4) if total else 0.0,
            "citation_failure_rate": round(cit_fail_cnt / total, 4) if total else 0.0,
            "faq_cache_hit_rate": round(faq_hits / total, 4) if total else 0.0,
            "tail_sampled_count": tail_sampled,
            "total_billed_usd": str(billed),
            "cost_per_completed_task": str(cost_per_task),
            "latency_percentiles": self.latency_percentiles(),
        }

    def record_wiki_span(
        self,
        *,
        trace_id: str,
        run_id: str,
        tenant_id: str,
        wiki_operation: str,
        span_kind: SpanKindType = "SERVER",
        hop_count: int = 0,
        defect_count: int = 0,
        anti_shrink_blocked: bool = False,
        bm25_short_circuit: bool = False,
        cost_usd: Fraction = Fraction(0),
        ttlt_ms: float = 0.0,
        completed_task: bool = True,
        refused: bool = False,
    ) -> GenAISpanRecord:
        """Emit OTel GenAI span enriched with Wiki-specific business slices."""
        span = self.record_span(
            trace_id=trace_id,
            run_id=run_id,
            tenant_id=tenant_id,
            operation_name=f"wiki.{sanitize_metric_label(wiki_operation, allowed=REGISTERED_WIKI_OPS)}",
            span_kind=span_kind,
            route="wiki_standalone",
            cost_usd=cost_usd,
            ttlt_ms=ttlt_ms,
            completed_task=completed_task,
            refused=refused,
        )
        span.attributes["wiki.operation"] = sanitize_metric_label(
            wiki_operation, allowed=REGISTERED_WIKI_OPS
        )
        span.attributes["wiki.hop_count"] = hop_count
        span.attributes["wiki.lint.defect_count"] = defect_count
        span.attributes["wiki.anti_shrink_blocked"] = anti_shrink_blocked
        span.attributes["wiki.bm25_short_circuit"] = bm25_short_circuit
        return span


@dataclass
class AuditFinding:
    stage: Literal["stage1_structural", "stage2_anomaly"]
    severity: Literal["HIGH", "MEDIUM", "LOW"]
    code: str
    run_id: str
    detail: str


@dataclass
class SecurityAuditReport:
    total_records_scanned: int
    findings: list[AuditFinding] = field(default_factory=list)

    @property
    def high_severity_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "HIGH")

    @property
    def passed(self) -> bool:
        return self.high_severity_count == 0
