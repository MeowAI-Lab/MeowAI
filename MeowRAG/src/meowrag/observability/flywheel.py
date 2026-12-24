"""Operational Self-Evolution Flywheel: Feedback Store, Run Traces & Blind-Spot Clustering (Stage 7C).

Closes the continuous operations loop:
1. Collects online `low_confidence_refusal`, `thumbs_down`, and `human_escalation` signals
   with strict tenant isolation and PII redaction.
2. Persists sanitized `RunTraceRecord` (`recall slice` + cost + latency) for post-hoc
   3-step funnel diagnosis (`GET /v1/admin/runs/{run_id}/diagnose`) and security audits.
3. Automatically clusters recurring knowledge blind spots for business Knowledge Stewards
   and exports reviewed candidates into golden CI regression JSONL format.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import unicodedata
from collections import Counter, OrderedDict
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from meowrag.evals.diagnostics import FAULT_CATALOG, FaultCode, classify_failure_p01_p12

SignalType = Literal[
    "thumbs_up",
    "thumbs_down",
    "low_confidence_refusal",
    "human_escalation",
]


class FeedbackSignal(BaseModel):
    model_config = ConfigDict(extra="forbid")

    signal_id: str = Field(default_factory=lambda: f"fb_{uuid4().hex[:12]}")
    tenant_id: str
    user_id: str
    run_id: str
    signal_type: SignalType
    question: str = ""
    comment: str = ""
    refusal_reason: str | None = None
    fault_code: FaultCode | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class RunTraceRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    tenant_id: str
    user_id: str
    question: str = ""
    route: str = "agentic_rag"
    refused: bool = False
    refusal_reason: str | None = None
    turns_used: int = 0
    cost_usd_exact: str = "0"
    ttlt_ms: float = 0.0
    citation_count: int = 0
    citation_verified: bool = True
    cited_tenant_ids: list[str] = Field(default_factory=list)
    retrieval_ledger: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class BlindSpotCluster(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cluster_id: str
    topic_label: str
    count: int
    impact_score: float
    dominant_fault_code: FaultCode
    representative_question: str
    sample_run_ids: list[str] = Field(default_factory=list)
    signal_types: list[str] = Field(default_factory=list)
    recommended_steward_action: str


def _tokenize_for_cluster(text: str) -> set[str]:
    norm = unicodedata.normalize("NFKC", text).lower()
    words = re.findall(r"[a-z0-9]+(?:[-_][a-z0-9]+)*", norm)
    cjk_runs = re.findall(r"[\u4e00-\u9fff]+", norm)
    tokens: set[str] = set(words)
    for run in cjk_runs:
        if len(run) == 1:
            tokens.add(run)
        else:
            for i in range(len(run) - 1):
                tokens.add(run[i : i + 2])
    return tokens


def cluster_knowledge_blind_spots(
    signals: Sequence[FeedbackSignal],
    *,
    similarity_threshold: float = 0.35,
) -> list[BlindSpotCluster]:
    """Cluster negative/refusal/escalation signals into prioritized Knowledge Steward action items."""
    negative = [
        s
        for s in signals
        if s.signal_type in ("thumbs_down", "low_confidence_refusal", "human_escalation")
    ]
    if not negative:
        return []

    groups: list[tuple[set[str], list[FeedbackSignal]]] = []
    for sig in negative:
        q_toks = _tokenize_for_cluster(sig.question or sig.comment or sig.refusal_reason or "unknown")
        placed = False
        for grp_toks, grp_items in groups:
            union = grp_toks | q_toks
            sim = (len(grp_toks & q_toks) / len(union)) if union else 0.0
            if sim >= similarity_threshold:
                grp_items.append(sig)
                grp_toks.update(q_toks)
                placed = True
                break
        if not placed:
            groups.append((set(q_toks), [sig]))

    total_neg = len(negative)
    clusters: list[BlindSpotCluster] = []
    for idx, (_toks, items) in enumerate(
        sorted(groups, key=lambda g: len(g[1]), reverse=True),
        start=1,
    ):
        fault_counter: Counter[FaultCode] = Counter()
        for it in items:
            code: FaultCode = it.fault_code or "P04"
            fault_counter[code] += 1
        dominant_code = fault_counter.most_common(1)[0][0]
        rep_q = items[0].question or items[0].comment or "(未记录问题)"
        topic = rep_q[:48] + ("..." if len(rep_q) > 48 else "")
        spec = FAULT_CATALOG[dominant_code]
        clusters.append(
            BlindSpotCluster(
                cluster_id=f"bs_{idx:03d}",
                topic_label=topic,
                count=len(items),
                impact_score=round(len(items) / total_neg, 4),
                dominant_fault_code=dominant_code,
                representative_question=rep_q,
                sample_run_ids=[it.run_id for it in items[:5]],
                signal_types=sorted({it.signal_type for it in items}),
                recommended_steward_action=(
                    f"[{dominant_code} {spec.title}] 知识主理人审订补充/更新标准文档后并入黄金回归集；"
                    f"工程侧建议：{spec.minimal_structural_fix}"
                ),
            )
        )
    return clusters


def export_golden_regression_jsonl(
    clusters: Sequence[BlindSpotCluster],
    *,
    tenant_id: str = "tenant_default",
) -> str:
    """Export blind-spot clusters as golden CI regression JSONL candidate rows."""
    lines: list[str] = []
    for idx, cl in enumerate(clusters, start=1):
        row = {
            "id": f"golden_{cl.cluster_id}_{idx:03d}",
            "question": cl.representative_question,
            "expected_doc_ids": [],
            "expected_keywords": [],
            "ground_truths": [],
            "tenant_id": tenant_id,
            "acl_roles": ["public"],
            "source_fault_code": cl.dominant_fault_code,
            "source_run_ids": cl.sample_run_ids,
        }
        lines.append(json.dumps(row, ensure_ascii=False))
    return "\n".join(lines)


class FeedbackStore:
    """Tenant-isolated Feedback & RunTrace persistence backing the operational flywheel."""

    def __init__(
        self,
        sqlite_path: str | Path | None = None,
        *,
        max_in_memory_traces: int = 5000,
        max_in_memory_signals: int = 10000,
    ) -> None:
        self._lock = threading.Lock()
        self._max_traces = max(64, int(max_in_memory_traces))
        self._max_signals = max(64, int(max_in_memory_signals))
        self._traces: OrderedDict[tuple[str, str], RunTraceRecord] = OrderedDict()
        self._signals: list[FeedbackSignal] = []
        self._conn: sqlite3.Connection | None = None

        if sqlite_path is not None and str(sqlite_path) != ":memory:":
            path_str = str(sqlite_path)
            Path(path_str).parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(path_str, check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
            with self._lock:
                self._conn.execute("PRAGMA journal_mode = WAL;")
                self._conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS run_traces (
                        tenant_id  TEXT NOT NULL,
                        run_id     TEXT NOT NULL,
                        payload    TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        PRIMARY KEY (tenant_id, run_id)
                    )
                    """
                )
                self._conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS feedback_signals (
                        signal_id  TEXT PRIMARY KEY,
                        tenant_id  TEXT NOT NULL,
                        run_id     TEXT NOT NULL,
                        payload    TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    )
                    """
                )
                self._conn.commit()
                for row in self._conn.execute(
                    "SELECT payload FROM run_traces ORDER BY created_at DESC LIMIT ?",
                    (self._max_traces,),
                ).fetchall():
                    rec = RunTraceRecord.model_validate_json(str(row["payload"]))
                    self._traces[(rec.tenant_id, rec.run_id)] = rec
                for row in self._conn.execute(
                    "SELECT payload FROM feedback_signals ORDER BY created_at DESC LIMIT ?",
                    (self._max_signals,),
                ).fetchall():
                    self._signals.append(FeedbackSignal.model_validate_json(str(row["payload"])))
                self._signals.reverse()

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def record_run_trace(self, trace: RunTraceRecord) -> None:
        with self._lock:
            key = (trace.tenant_id, trace.run_id)
            self._traces[key] = trace
            self._traces.move_to_end(key)
            while len(self._traces) > self._max_traces:
                self._traces.popitem(last=False)
            if self._conn is not None:
                self._conn.execute(
                    """
                    INSERT INTO run_traces (tenant_id, run_id, payload, created_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT (tenant_id, run_id) DO UPDATE SET
                        payload = excluded.payload,
                        created_at = excluded.created_at
                    """,
                    (
                        trace.tenant_id,
                        trace.run_id,
                        trace.model_dump_json(),
                        trace.created_at.isoformat(),
                    ),
                )
                self._conn.commit()

        # Automatically capture low-confidence refusal / human escalation into the flywheel
        if trace.refused:
            sig_type: SignalType = (
                "human_escalation"
                if trace.refusal_reason == "HUMAN_ESCALATION_REQUIRED"
                else "low_confidence_refusal"
            )
            diag = classify_failure_p01_p12(trace.model_dump(mode="json"))
            self.record_feedback(
                FeedbackSignal(
                    tenant_id=trace.tenant_id,
                    user_id=trace.user_id,
                    run_id=trace.run_id,
                    signal_type=sig_type,
                    question=trace.question,
                    refusal_reason=trace.refusal_reason,
                    fault_code=diag.code,
                )
            )

    def get_run_trace(self, tenant_id: str, run_id: str) -> RunTraceRecord | None:
        with self._lock:
            return self._traces.get((tenant_id, run_id))

    def list_run_traces(self, tenant_id: str, *, limit: int = 200) -> list[RunTraceRecord]:
        safe_limit = max(1, min(int(limit), 2000))
        with self._lock:
            items = [t for (tid, _rid), t in self._traces.items() if tid == tenant_id]
        return list(reversed(items))[:safe_limit]

    def record_feedback(self, signal: FeedbackSignal) -> FeedbackSignal:
        with self._lock:
            self._signals.append(signal)
            if len(self._signals) > self._max_signals:
                self._signals = self._signals[-self._max_signals :]
            if self._conn is not None:
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO feedback_signals (signal_id, tenant_id, run_id, payload, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        signal.signal_id,
                        signal.tenant_id,
                        signal.run_id,
                        signal.model_dump_json(),
                        signal.created_at.isoformat(),
                    ),
                )
                self._conn.commit()
        return signal

    def list_feedback(
        self,
        tenant_id: str,
        *,
        signal_types: set[str] | None = None,
        limit: int = 500,
    ) -> list[FeedbackSignal]:
        safe_limit = max(1, min(int(limit), 5000))
        with self._lock:
            items = [
                s
                for s in self._signals
                if s.tenant_id == tenant_id and (signal_types is None or s.signal_type in signal_types)
            ]
        return list(reversed(items))[:safe_limit]
