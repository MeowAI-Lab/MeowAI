"""Low-Recall 3-Step Troubleshooting Funnel & 12-Class RAG Fault Matrix (P01-P12) (Stage 7B.2).

Replaces ad-hoc prompt tweaking with structured root-cause diagnosis:
1. 3-Step Low-Recall Funnel over `recall slice` (`RetrievalLedger`):
   - Step 1 Coverage: document missing / ACL-filtered / DLQ failed.
   - Step 2 Chunk Fracture: premise & numbers split across fragments or truncated preview.
   - Step 3 Lexical vs Semantic Ratio: BM25/vector imbalance, rerank degradation, or high score_floor.
2. 12-Class Standard Fault Matrix (`P01`-`P12`) mapping directly to minimal structural fixes.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Literal

from meowrag.evals.metrics import RootCauseLayer

FaultCode = Literal[
    "P01",
    "P02",
    "P03",
    "P04",
    "P05",
    "P06",
    "P07",
    "P08",
    "P09",
    "P10",
    "P11",
    "P12",
]

FunnelStep = Literal[
    "step1_coverage",
    "step2_chunk_fracture",
    "step3_lexical_semantic_ratio",
    "healthy",
]

_EXACT_CODE_RE = re.compile(r"\b[A-Z]{2,}(?:-[A-Z0-9]+)+\b")


@dataclass(frozen=True, slots=True)
class FaultSpec:
    code: FaultCode
    title: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    engineering_layer: RootCauseLayer
    minimal_structural_fix: str


FAULT_CATALOG: dict[FaultCode, FaultSpec] = {
    "P01": FaultSpec(
        code="P01",
        title="幻觉漂移 (Hallucination / Grounding Drift)",
        severity="HIGH",
        engineering_layer="harness_and_tools",
        minimal_structural_fix="收紧 VerbatimCitationGate / HeuristicNLIGate 与 score_floor，禁止无引用断言放行。",
    ),
    "P02": FaultSpec(
        code="P02",
        title="切块断裂 (Chunking Fracture)",
        severity="MEDIUM",
        engineering_layer="knowledge_base",
        minimal_structural_fix="改用 parent_child 或 sentence_window 切块，并在预处理埋入 ### 标题锚点与表头复制。",
    ),
    "P03": FaultSpec(
        code="P03",
        title="向量错配 (Vector / Lexical-Semantic Mismatch)",
        severity="MEDIUM",
        engineering_layer="knowledge_base",
        minimal_structural_fix="核查非对称 document/query 前缀与 task_type，调优 BM25/Dense RRF 配比或开启 Query Expansion。",
    ),
    "P04": FaultSpec(
        code="P04",
        title="索引陈旧 (Stale Index / Sync Lag)",
        severity="HIGH",
        engineering_layer="knowledge_base",
        minimal_structural_fix="检查入库 DLQ 队列与 content_hash 增量删旧插新，重放失败任务并失效租户 FAQ 缓存。",
    ),
    "P05": FaultSpec(
        code="P05",
        title="路由偏移 (Router Misclassification)",
        severity="MEDIUM",
        engineering_layer="harness_and_tools",
        minimal_structural_fix="校准 System1Router 意图词表、冲突门限（0.15）与 FAQ 缓存红线，避免错走快路径。",
    ),
    "P06": FaultSpec(
        code="P06",
        title="长链漂移 (Long-Context / Multi-Turn Drift)",
        severity="MEDIUM",
        engineering_layer="harness_and_tools",
        minimal_structural_fix="启用 Step 3 micro_compact / RSE / ResponseSynthesizer (compact/tree_summarize) 抑制长上下文迷失。",
    ),
    "P07": FaultSpec(
        code="P07",
        title="工具误用 (Tool Misuse / Loop / Circuit Breaker)",
        severity="MEDIUM",
        engineering_layer="harness_and_tools",
        minimal_structural_fix="精简工具描述并检查 tool_strike / loop_detected 触发参数，强化精确码优先 kb_grep 引导。",
    ),
    "P08": FaultSpec(
        code="P08",
        title="记忆串会话 (Cross-Session Memory Contamination)",
        severity="HIGH",
        engineering_layer="harness_and_tools",
        minimal_structural_fix="校验 MemoryWriteGate 临时口语拦截与 scrub_revoked_evidence 跨轮权限擦除。",
    ),
    "P09": FaultSpec(
        code="P09",
        title="评测盲区 (Evaluation Blind Spot)",
        severity="LOW",
        engineering_layer="golden_regression_set",
        minimal_structural_fix="将该 bad case 脱敏加入黄金回归 JSONL 集，补充 Verifier 四探针与 Keep/Revert 门禁。",
    ),
    "P10": FaultSpec(
        code="P10",
        title="启动依赖故障 (Startup Dependency Failure)",
        severity="CRITICAL",
        engineering_layer="harness_and_tools",
        minimal_structural_fix="检查 PostgreSQL/Redis/Embedding 连通性与启动探活日志，确认 Fail-Fast 配置。",
    ),
    "P11": FaultSpec(
        code="P11",
        title="环境维度漂移 (Embedding Dimension / Space Drift)",
        severity="CRITICAL",
        engineering_layer="knowledge_base",
        minimal_structural_fix="核对 VectorSpaceProvenanceGate 8 探针指纹与维度配置，使用 `meowrag reindex` 蓝绿重建索引。",
    ),
    "P12": FaultSpec(
        code="P12",
        title="多租户串扰 (Multi-Tenant / ACL Leakage)",
        severity="CRITICAL",
        engineering_layer="harness_and_tools",
        minimal_structural_fix="立即核查索引层 Pre-Filtering、JWT 验签 tenant_id 注入与两阶段离线安全审计。",
    ),
}


@dataclass(frozen=True, slots=True)
class FunnelDiagnosis:
    step: FunnelStep
    fault_code: FaultCode | None
    summary: str
    evidence: dict[str, Any]
    minimal_structural_fix: str


@dataclass(frozen=True, slots=True)
class FaultDiagnosis:
    code: FaultCode
    title: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    engineering_layer: RootCauseLayer
    minimal_structural_fix: str
    signals: tuple[str, ...] = ()


def diagnose_low_recall_funnel(trace: dict[str, Any]) -> FunnelDiagnosis:
    """Run the 3-step low-recall diagnostic funnel against a run's `recall slice` (`retrieval_ledger`)."""
    raw_ledger = trace.get("retrieval_ledger")
    ledger: dict[str, Any] = raw_ledger if isinstance(raw_ledger, dict) else {}
    raw_cands = ledger.get("candidates")
    candidates: list[Any] = raw_cands if isinstance(raw_cands, list) else []
    raw_reranked = ledger.get("reranked")
    reranked: list[Any] = raw_reranked if isinstance(raw_reranked, list) else []
    raw_dropped = ledger.get("dropped_summary")
    dropped: dict[str, Any] = raw_dropped if isinstance(raw_dropped, dict) else {}
    raw_plan = ledger.get("plan")
    plan: dict[str, Any] = raw_plan if isinstance(raw_plan, dict) else {}

    expected_docs = {str(d) for d in trace.get("expected_doc_ids", []) if str(d).strip()}
    cand_docs = {str(c.get("doc_id", "")) for c in candidates if isinstance(c, dict)}
    reranked_docs = {str(r.get("doc_id", "")) for r in reranked if isinstance(r, dict)}
    dlq_docs = {str(d) for d in trace.get("dlq_doc_ids", []) if str(d).strip()}

    # Step 1: Coverage (missing doc / DLQ failure / ACL or metadata filter stripped all)
    if expected_docs and (expected_docs & dlq_docs):
        return FunnelDiagnosis(
            step="step1_coverage",
            fault_code="P04",
            summary="目标文档存在入库 DLQ 失败任务，尚未同步进向量索引。",
            evidence={"dlq_overlap": sorted(expected_docs & dlq_docs)},
            minimal_structural_fix=FAULT_CATALOG["P04"].minimal_structural_fix,
        )

    if len(candidates) == 0:
        dropped_filter = int(dropped.get("dropped_by_filter", 0))
        return FunnelDiagnosis(
            step="step1_coverage",
            fault_code="P04" if dropped_filter == 0 else "P05",
            summary=(
                "前置元数据过滤或权限过滤剔除了全部候选文档。"
                if dropped_filter > 0
                else "原始召回候选集为空（文档未入库、已删除或当前租户/ACL 无权限）。"
            ),
            evidence={
                "candidate_count": 0,
                "dropped_by_filter": dropped_filter,
                "category_filter": plan.get("category_filter"),
                "metadata_filter_applied": plan.get("metadata_filter_applied"),
            },
            minimal_structural_fix=(
                "核查 Self-Query / metadata_filter 提取条件是否过严，以及目标文档的 tenant_id/acl_roles。"
                if dropped_filter > 0
                else "确认目标文档已完成入库且状态为 READY，核查租户与 ACL 角色授权。"
            ),
        )

    if expected_docs and not (expected_docs & cand_docs):
        question = str(trace.get("question", ""))
        has_exact_code = bool(_EXACT_CODE_RE.search(question))
        return FunnelDiagnosis(
            step="step3_lexical_semantic_ratio" if has_exact_code else "step1_coverage",
            fault_code="P03" if has_exact_code else "P04",
            summary=(
                "提问含精确代码/型号但粗排未命中目标文档，疑似词法 BM25/精确匹配权重不足。"
                if has_exact_code
                else "目标文档未进入粗排候选集，疑似文档未同步/权限不可见或表述差异过大。"
            ),
            evidence={
                "expected_doc_ids": sorted(expected_docs),
                "recalled_doc_ids": sorted(cand_docs)[:10],
            },
            minimal_structural_fix=(
                FAULT_CATALOG["P03"].minimal_structural_fix
                if has_exact_code
                else FAULT_CATALOG["P04"].minimal_structural_fix
            ),
        )

    # Step 2: Chunk Fracture (doc hit, but fragmented/truncated or answer missing key numbers)
    chunk_fractured = bool(trace.get("chunk_fractured", False))
    truncated_without_fetch = any(
        isinstance(r, dict) and r.get("truncated_preview") for r in reranked
    ) and not trace.get("used_kb_fetch", False)
    if chunk_fractured or (
        expected_docs
        and bool(expected_docs & reranked_docs)
        and (trace.get("refused") or float(trace.get("faithfulness", 1.0)) < 0.7)
    ):
        return FunnelDiagnosis(
            step="step2_chunk_fracture",
            fault_code="P02",
            summary="目标文档已召回并过精排，但关键前提/数值疑似在切块处断裂或被预览截断。",
            evidence={
                "reranked_doc_ids": sorted(reranked_docs)[:10],
                "truncated_without_fetch": truncated_without_fetch,
            },
            minimal_structural_fix=FAULT_CATALOG["P02"].minimal_structural_fix,
        )

    # Step 3: Lexical vs Semantic Ratio / Rerank Threshold / Degraded Fallback
    dropped_floor = int(dropped.get("dropped_below_floor", 0))
    rerank_degraded = any(
        isinstance(r, dict) and r.get("rerank_degraded") for r in reranked
    )
    if len(reranked) == 0 or dropped_floor > 0 or rerank_degraded or (
        expected_docs and bool(expected_docs & cand_docs) and not (expected_docs & reranked_docs)
    ):
        return FunnelDiagnosis(
            step="step3_lexical_semantic_ratio",
            fault_code="P03",
            summary="粗排已召回候选，但在精排阶段被 score_floor 剔除、降级或排序靠后。",
            evidence={
                "candidate_count": len(candidates),
                "reranked_count": len(reranked),
                "dropped_below_floor": dropped_floor,
                "rerank_degraded": rerank_degraded,
            },
            minimal_structural_fix=FAULT_CATALOG["P03"].minimal_structural_fix,
        )

    return FunnelDiagnosis(
        step="healthy",
        fault_code=None,
        summary="三步低召回漏斗检查正常：覆盖度、切块完整性与精排得分均达标。",
        evidence={"candidate_count": len(candidates), "reranked_count": len(reranked)},
        minimal_structural_fix="无需调整检索链路。",
    )


def classify_failure_p01_p12(trace: dict[str, Any]) -> FaultDiagnosis:
    """Classify a failed or anomalous RAG trace into the standard P01-P12 fault matrix."""
    signals: list[str] = []

    def _build(code: FaultCode) -> FaultDiagnosis:
        spec = FAULT_CATALOG[code]
        return FaultDiagnosis(
            code=spec.code,
            title=spec.title,
            severity=spec.severity,
            engineering_layer=spec.engineering_layer,
            minimal_structural_fix=spec.minimal_structural_fix,
            signals=tuple(signals),
        )

    # Critical security / environment faults first
    if trace.get("cross_tenant_violation") or trace.get("acl_leakage"):
        signals.append("cross_tenant_or_acl_leakage")
        return _build("P12")

    if trace.get("dimension_mismatch") or trace.get("provenance_mismatch"):
        signals.append("embedding_dimension_or_provenance_drift")
        return _build("P11")

    if trace.get("startup_dependency_error") or trace.get("db_unavailable"):
        signals.append("startup_dependency_unavailable")
        return _build("P10")

    if trace.get("memory_cross_session") or trace.get("revoked_acl_in_history"):
        signals.append("memory_contamination")
        return _build("P08")

    refusal_reason = str(trace.get("refusal_reason") or "")
    if (
        trace.get("citation_failed")
        or refusal_reason in ("CITATION_VERIFICATION_FAILED", "NLI_ENTAILMENT_FAILED")
        or (trace.get("faithfulness") is not None and float(trace["faithfulness"]) < 0.7)
    ):
        signals.append(refusal_reason or "low_faithfulness_or_citation_failed")
        return _build("P01")

    if trace.get("tool_error") or trace.get("loop_detected") or trace.get("tool_circuit_open"):
        signals.append("tool_loop_or_execution_error")
        return _build("P07")

    if trace.get("route_mismatch") or trace.get("false_faq_cache_hit"):
        signals.append("router_misclassification")
        return _build("P05")

    if int(trace.get("turns_used", 0)) >= 5 or trace.get("context_compacted_heavily"):
        signals.append("long_chain_drift")
        return _build("P06")

    # Delegate retrieval-related failures to the 3-step funnel
    funnel = diagnose_low_recall_funnel(trace)
    if funnel.fault_code is not None:
        signals.append(f"funnel:{funnel.step}")
        return _build(funnel.fault_code)

    signals.append("uncovered_regression_case")
    return _build("P09")
