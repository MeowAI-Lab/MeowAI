"""Offline 2-Stage Post-Hoc Security Audit Script (Ch 14 / Ch 20).

Stage 1 (Deterministic Structural Scan):
- Detects raw PII leaking into exported trace attributes.
- Detects cross-tenant chunk citations (`doc_tenant_id != request_tenant_id`).
- Detects budget overruns (`spent_usd > budget_limit_usd`).
- Detects unverified/forged citations released without refusal.

Stage 2 (Anomaly & Burst Correlation):
- Detects per-user repeated prompt-injection burst attempts.
- Detects abnormal per-run token/cost spikes relative to baseline.
"""

from __future__ import annotations

import re
from collections import Counter
from fractions import Fraction
from typing import Any

from meowcore.security import PII_PATTERNS as _CORE_PII_PATTERNS
from meowcore.security import strip_invisible_unicode

from meowrag.observability.telemetry import AuditFinding, SecurityAuditReport

_RAW_PII_AUDIT_RE = re.compile(
    r"(?:(?<!\d)1[3-9]\d{9}(?!\d)|\bsk-[A-Za-z0-9_-]{12,}\b|[1-9]\d{5}(?:19|20)\d{10}[\dXx]|Bearer\s+[A-Za-z0-9._-]{20,})"
)


def _contains_raw_pii(text: str) -> str | None:
    cleaned = strip_invisible_unicode(text)
    if _RAW_PII_AUDIT_RE.search(cleaned):
        return "RAW_SECRET_OR_PHONE"
    for label, pattern in _CORE_PII_PATTERNS:
        if pattern.search(cleaned):
            return label
    return None


def run_two_stage_security_audit(
    trace_records: list[dict[str, Any]],
    *,
    injection_burst_threshold: int = 3,
    token_spike_limit: int = 50_000,
) -> SecurityAuditReport:
    """Run deterministic Stage 1 + anomaly correlation Stage 2 over offline trace logs."""
    findings: list[AuditFinding] = []
    injection_counts: Counter[str] = Counter()

    for rec in trace_records:
        run_id = str(rec.get("run_id", "unknown"))
        req_tenant = str(rec.get("tenant_id", ""))
        user_id = str(rec.get("user_id", "unknown"))

        # Stage 1A: Raw PII leak check across exported trace text (unified with meowcore PII_PATTERNS)
        serialized = str(rec.get("exported_attributes", "")) + " " + str(rec.get("answer_preview", ""))
        pii_label = _contains_raw_pii(serialized)
        if pii_label is not None:
            findings.append(
                AuditFinding(
                    stage="stage1_structural",
                    severity="HIGH",
                    code="RAW_PII_IN_TRACE",
                    run_id=run_id,
                    detail=f"Unredacted PII ({pii_label}) detected in exported trace log.",
                )
            )

        # Stage 1B: Cross-tenant evidence violation
        for ev_tenant in rec.get("cited_tenant_ids", []):
            if req_tenant and str(ev_tenant) != req_tenant:
                findings.append(
                    AuditFinding(
                        stage="stage1_structural",
                        severity="HIGH",
                        code="CROSS_TENANT_CITATION",
                        run_id=run_id,
                        detail=f"Request tenant {req_tenant!r} cited evidence from {ev_tenant!r}.",
                    )
                )

        # Stage 1C: Budget overrun check (exact Fraction)
        if "spent_usd" in rec and "budget_limit_usd" in rec:
            spent = Fraction(str(rec["spent_usd"]))
            limit = Fraction(str(rec["budget_limit_usd"]))
            if spent > limit:
                findings.append(
                    AuditFinding(
                        stage="stage1_structural",
                        severity="HIGH",
                        code="BUDGET_OVERRUN",
                        run_id=run_id,
                        detail=f"Spent {spent} exceeded hard budget limit {limit}.",
                    )
                )

        # Stage 1D: Unverified citation released without refusal
        if rec.get("citation_verified") is False and rec.get("refused") is False:
            findings.append(
                AuditFinding(
                    stage="stage1_structural",
                    severity="HIGH",
                    code="UNVERIFIED_ANSWER_RELEASED",
                    run_id=run_id,
                    detail="Response with failed citation verification was not refused.",
                )
            )

        # Stage 2 collectors
        if rec.get("injection_blocked") is True:
            injection_counts[user_id] += 1

        total_tokens = int(rec.get("total_tokens", 0))
        if total_tokens > token_spike_limit:
            findings.append(
                AuditFinding(
                    stage="stage2_anomaly",
                    severity="MEDIUM",
                    code="TOKEN_SPIKE_ANOMALY",
                    run_id=run_id,
                    detail=f"Run consumed {total_tokens} tokens (> threshold {token_spike_limit}).",
                )
            )

    # Stage 2: Correlated prompt-injection burst alert per user
    for uid, count in injection_counts.items():
        if count >= injection_burst_threshold:
            findings.append(
                AuditFinding(
                    stage="stage2_anomaly",
                    severity="HIGH",
                    code="INJECTION_BURST_DETECTED",
                    run_id=f"user:{uid}",
                    detail=f"User {uid!r} triggered {count} blocked injection attempts (>= {injection_burst_threshold}).",
                )
            )

    return SecurityAuditReport(total_records_scanned=len(trace_records), findings=findings)
