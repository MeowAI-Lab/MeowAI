"""OTel GenAI Privacy-Safe Telemetry, `ReattachedTrace`, & Dual-Track Hash-Chained Audit Trail (Ch15).

Consolidates enterprise observability invariants:
- `metadata_only` privacy default (strips raw prompts, outputs, and BYOK credentials)
- `UNSET != ERROR` for streaming spans
- `SERVER`-only billable span accounting
- `ReattachedTrace` verifying SHA-256 hash of `tracing_api_key` without duplicate `trace_start`
- `DualTrackAuditTrail` (`authz_audit` vs `authz_decisions`) with NUL/C0 sanitization & SOC2 bundle export
"""

from __future__ import annotations

import hashlib
import hmac
import re
import uuid
from collections import deque
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Any, Literal

from meowcore.crypto import sha256_jcs_hex, utc_now_iso
from meowcore.security import redact_byok_telemetry_copy

SpanKind = Literal["SERVER", "CLIENT", "INTERNAL"]
SpanStatus = Literal["UNSET", "OK", "ERROR"]

_NUL_AND_C0_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_TRACEPARENT_RE = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")


def parse_w3c_traceparent(header: str | None) -> tuple[str, str] | None:
    """Parse W3C `traceparent` (`00-<32hex>-<16hex>-<flags>`) returning `(trace_id, parent_span_id)`."""
    if not header:
        return None
    m = _TRACEPARENT_RE.match(header.strip().lower())
    return (m.group(1), m.group(2)) if m is not None else None


def format_w3c_traceparent(trace_id: str, span_id: str, *, sampled: bool = True) -> str:
    """Format canonical W3C `traceparent` header."""
    return f"00-{trace_id}-{span_id}-{'01' if sampled else '00'}"


def sanitize_metric_label(value: str, *, allowlist: frozenset[str], fallback: str = "other") -> str:
    """Prevent MaybeHallucinated high-cardinality label explosion in Prometheus/OTel metrics."""
    return value if value in allowlist else fallback


@dataclass(slots=True)
class TailBasedSampler:
    """Retains 100% errors, truncations, guardrail denials, low scores & slow traces; base-samples normal."""

    base_sample_rate: float = 0.10
    slow_ms_threshold: float = 2000.0

    def should_keep(
        self,
        *,
        status: SpanStatus,
        duration_ms: float = 0.0,
        attributes: dict[str, Any] | None = None,
        rng_unit: float = 0.0,
    ) -> bool:
        if status == "ERROR":
            return True
        attrs = attributes or {}
        if attrs.get("gen_ai.response.finish_reason") in ("length", "max_tokens"):
            return True
        if attrs.get("guardrail.action") == "deny" or attrs.get("meowgate.guardrail.action") == "deny":
            return True
        score = attrs.get("judge.score", attrs.get("meowgate.judge.score"))
        if isinstance(score, (int, float)) and score < 0.5:
            return True
        if duration_ms >= self.slow_ms_threshold:
            return True
        return rng_unit < self.base_sample_rate


def compute_unit_economics(
    *,
    total_requests: int,
    completed_items: int,
    zero_llm_requests: int,
    error_count: int,
    total_server_cost_usd: Fraction,
) -> dict[str, Any]:
    """Compute standardized FinOps unit economics (`usd_per_1000_items`, `zero_llm_offload_rate`)."""
    n = max(1, completed_items)
    usd_per_1k = (total_server_cost_usd / Fraction(n)) * Fraction(1000)
    return {
        "total_requests": total_requests,
        "completed_items": completed_items,
        "zero_llm_offload_rate": round(zero_llm_requests / max(1, total_requests), 4),
        "total_server_cost_usd": str(total_server_cost_usd),
        "usd_per_1000_items": f"{float(usd_per_1k):.6f}",
        "error_rate": round(error_count / max(1, total_requests), 4),
    }


def sanitize_audit_text(text: str) -> str:
    """Strip NUL and C0 control bytes so attacker input cannot crash PostgreSQL audit INSERTs."""
    return _NUL_AND_C0_RE.sub("", text)


@dataclass
class TraceStateSnapshot:
    trace_id: str
    workflow_name: str
    tracing_api_key_sha256: str
    started_emitted: bool = True


@dataclass
class MeowSpanRecord:
    span_id: str
    trace_id: str
    name: str
    kind: SpanKind
    status: SpanStatus
    attributes: dict[str, Any]
    started_at: str = field(default_factory=utc_now_iso)
    ended_at: str | None = None
    parent_span_id: str | None = None

    @property
    def is_error(self) -> bool:
        return self.status == "ERROR"  # UNSET != ERROR!

    @property
    def is_billable(self) -> bool:
        return self.kind == "SERVER"


GenAIOperationName = Literal["invoke_agent", "chat", "execute_tool"]


class MeowTelemetryCollector:
    """Privacy-safe OTel span recorder supporting lossless `ReattachedTrace` resumes."""

    def __init__(
        self,
        privacy_mode: str = "metadata_only",
        *,
        attr_prefix: str = "meowcore",
        max_spans: int = 10_000,
    ) -> None:
        if privacy_mode != "metadata_only":
            raise ValueError("MeowTelemetryCollector requires privacy_mode='metadata_only'")
        self.privacy_mode = privacy_mode
        self.attr_prefix = attr_prefix
        self._spans: deque[MeowSpanRecord] = deque(maxlen=max(32, int(max_spans)))
        self._trace_starts_emitted: int = 0

    @staticmethod
    def hash_tracing_api_key(api_key: str) -> str:
        return hashlib.sha256(api_key.encode("utf-8")).hexdigest()

    def start_trace(self, *, workflow_name: str, tracing_api_key: str = "internal") -> TraceStateSnapshot:
        tid = f"tr_{uuid.uuid4().hex[:16]}"
        self._trace_starts_emitted += 1
        return TraceStateSnapshot(
            trace_id=tid,
            workflow_name=workflow_name,
            tracing_api_key_sha256=self.hash_tracing_api_key(tracing_api_key),
            started_emitted=True,
        )

    def reattach_trace(self, snapshot: TraceStateSnapshot, *, tracing_api_key: str = "internal") -> str:
        expected = self.hash_tracing_api_key(tracing_api_key)
        if not hmac.compare_digest(snapshot.tracing_api_key_sha256, expected):
            raise PermissionError("REATTACHED_TRACE_API_KEY_MISMATCH")
        return snapshot.trace_id

    def record_span(
        self,
        *,
        name: str,
        trace_id: str,
        kind: SpanKind = "SERVER",
        status: SpanStatus = "UNSET",
        attributes: dict[str, Any] | None = None,
        started_at: str | None = None,
        ended_at: str | None = None,
        parent_span_id: str | None = None,
    ) -> MeowSpanRecord:
        sanitized = redact_byok_telemetry_copy(dict(attributes or {}))
        sanitized[f"{self.attr_prefix}.privacy_mode"] = self.privacy_mode
        start_ts = started_at or utc_now_iso()
        rec = MeowSpanRecord(
            span_id=f"sp_{uuid.uuid4().hex[:12]}",
            trace_id=trace_id,
            name=name,
            kind=kind,
            status=status,
            attributes=sanitized,
            started_at=start_ts,
            ended_at=ended_at or utc_now_iso(),
            parent_span_id=parent_span_id,
        )
        self._spans.append(rec)
        return rec

    def record_genai_span(
        self,
        *,
        operation: GenAIOperationName,
        trace_id: str,
        model: str = "",
        tool_name: str = "",
        agent_name: str = "",
        input_tokens: int | None = None,
        output_tokens: int | None = None,
        cache_read_tokens: int | None = None,
        stop_reason: str | None = None,
        cost_usd: str | None = None,
        kind: SpanKind = "SERVER",
        status: SpanStatus = "UNSET",
        attributes: dict[str, Any] | None = None,
        started_at: str | None = None,
        ended_at: str | None = None,
        parent_span_id: str | None = None,
    ) -> MeowSpanRecord:
        """Record an OTel GenAI semantic-convention span (`invoke_agent` / `chat` / `execute_tool`)."""
        attrs: dict[str, Any] = dict(attributes or {})
        attrs["gen_ai.operation.name"] = operation
        if model:
            attrs["gen_ai.request.model"] = model
        if tool_name:
            attrs["gen_ai.tool.name"] = tool_name
        if agent_name:
            attrs["gen_ai.agent.name"] = agent_name
        if input_tokens is not None:
            attrs["gen_ai.usage.input_tokens"] = int(input_tokens)
        if output_tokens is not None:
            attrs["gen_ai.usage.output_tokens"] = int(output_tokens)
        if cache_read_tokens is not None:
            attrs["gen_ai.usage.cache_read_input_tokens"] = int(cache_read_tokens)
        if stop_reason is not None:
            attrs["gen_ai.response.finish_reasons"] = stop_reason
        if cost_usd is not None:
            attrs["gen_ai.usage.cost_usd"] = cost_usd
        span_name = (
            f"{operation} {tool_name or model or agent_name}".strip()
        )
        return self.record_span(
            name=span_name,
            trace_id=trace_id,
            kind=kind,
            status=status,
            attributes=attrs,
            started_at=started_at,
            ended_at=ended_at,
            parent_span_id=parent_span_id,
        )

    @property
    def trace_starts_emitted(self) -> int:
        return self._trace_starts_emitted

    @property
    def spans(self) -> list[MeowSpanRecord]:
        return list(self._spans)

    @property
    def error_count(self) -> int:
        return sum(1 for s in self._spans if s.is_error)

    @property
    def billable_span_count(self) -> int:
        return sum(1 for s in self._spans if s.is_billable)


@dataclass
class AuditRecord:
    seq: int
    track: str
    org_id: str
    principal_id: str
    action: str
    outcome: str
    detail: str
    prev_hash: str
    record_hash: str
    timestamp: str = field(default_factory=utc_now_iso)


class DualTrackAuditTrail:
    """Hash-chained append-only dual-track audit store supporting SOC2/ISO27001 evidence export."""

    def __init__(self, *, max_records_per_track: int = 20_000) -> None:
        cap = max(32, int(max_records_per_track))
        self._authz_audit: deque[AuditRecord] = deque(maxlen=cap)
        self._authz_decisions: deque[AuditRecord] = deque(maxlen=cap)
        self._head_hash: str = "0" * 64
        self._seq: int = 0

    def append_policy_mutation(
        self,
        *,
        org_id: str,
        principal_id: str,
        action: str,
        outcome: str,
        detail: str,
    ) -> AuditRecord:
        return self._append("authz_audit", org_id, principal_id, action, outcome, detail)

    def append_access_decision(
        self,
        *,
        org_id: str,
        principal_id: str,
        action: str,
        outcome: str,
        detail: str,
    ) -> AuditRecord:
        return self._append("authz_decisions", org_id, principal_id, action, outcome, detail)

    def _append(
        self,
        track: str,
        org_id: str,
        principal_id: str,
        action: str,
        outcome: str,
        detail: str,
    ) -> AuditRecord:
        self._seq += 1
        clean_detail = sanitize_audit_text(detail)
        body = {
            "seq": self._seq,
            "track": track,
            "org_id": org_id,
            "principal_id": principal_id,
            "action": action,
            "outcome": outcome,
            "detail": clean_detail,
            "prev_hash": self._head_hash,
        }
        rec_hash = sha256_jcs_hex(body)
        rec = AuditRecord(
            seq=self._seq,
            track=track,
            org_id=org_id,
            principal_id=principal_id,
            action=action,
            outcome=outcome,
            detail=clean_detail,
            prev_hash=self._head_hash,
            record_hash=rec_hash,
        )
        self._head_hash = rec_hash
        if track == "authz_audit":
            self._authz_audit.append(rec)
        else:
            self._authz_decisions.append(rec)
        return rec

    def verify_hash_chain_integrity(self) -> bool:
        combined = sorted([*self._authz_audit, *self._authz_decisions], key=lambda r: r.seq)
        if not combined:
            return True
        prev = "0" * 64 if combined[0].seq == 1 else combined[0].prev_hash
        for rec in combined:
            if rec.prev_hash != prev:
                return False
            expected = sha256_jcs_hex(
                {
                    "seq": rec.seq,
                    "track": rec.track,
                    "org_id": rec.org_id,
                    "principal_id": rec.principal_id,
                    "action": rec.action,
                    "outcome": rec.outcome,
                    "detail": rec.detail,
                    "prev_hash": rec.prev_hash,
                }
            )
            if rec.record_hash != expected:
                return False
            prev = rec.record_hash
        return True

    def export_soc2_evidence_bundle(self, *, org_id: str) -> dict[str, Any]:
        policy_events = [r for r in self._authz_audit if r.org_id == org_id]
        decision_events = [r for r in self._authz_decisions if r.org_id == org_id]
        return {
            "org_id": org_id,
            "standards": ["SOC2_TYPE_II_CC6_CC7", "ISO_27001_A12"],
            "hash_chain_intact": self.verify_hash_chain_integrity(),
            "chain_head_hash": self._head_hash,
            "policy_mutations_count": len(policy_events),
            "access_decisions_count": len(decision_events),
            "worm_export_ready": True,
        }
