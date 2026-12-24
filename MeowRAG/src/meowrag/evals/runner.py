"""Unified Offline Golden Dataset Evaluation Runner & RAGAS JSONL Exporter (Stage 7D).

Evaluates a `ServiceContainer` end-to-end against a domain JSONL dataset and reports:
- Retrieval 4 metrics: Recall@K, Precision@K, MRR, NDCG@K (never Accuracy!)
- Generation RAG Triad: Faithfulness, Answer Relevance, Context Precision
- RGB 4-dimension robustness (when `rgb_category` is annotated)
- ARES-style 95% confidence intervals (Wilson & normal mean CI)
- P01-P12 fault distribution over failed cases
- Keep/Revert regression ratchet decision against optional baseline metrics
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from meowrag.domain.context import RequestContext
from meowrag.domain.models import QueryRequest
from meowrag.evals.diagnostics import FaultCode, classify_failure_p01_p12
from meowrag.evals.metrics import (
    RGBCaseResult,
    RGBCategory,
    answer_relevance_score,
    context_precision_score,
    evaluate_keep_revert_ratchet,
    evaluate_rgb_robustness,
    faithfulness_score,
    mean_confidence_interval,
    mrr,
    ndcg_at_k,
    precision_at_k,
    recall_at_k,
    wilson_confidence_interval,
)
from meowrag.transports.container import ServiceContainer


class GoldenEvalCase(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str = Field(min_length=1)
    question: str = Field(min_length=1)
    expected_doc_ids: list[str] = Field(default_factory=list)
    expected_keywords: list[str] = Field(default_factory=list)
    ground_truths: list[str] = Field(default_factory=list)
    expected_refusal: bool = False
    rgb_category: RGBCategory | None = None
    tenant_id: str = "tenant_default"
    acl_roles: list[str] = Field(default_factory=lambda: ["public"])


class GoldenCaseOutcome(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    question: str
    answer: str
    refused: bool
    passed: bool
    recall_at_k: float
    precision_at_k: float
    mrr: float
    ndcg_at_k: float
    faithfulness: float
    answer_relevance: float
    context_precision: float
    cost_usd: float
    fault_code: FaultCode | None = None
    ragas_record: dict[str, Any] = Field(default_factory=dict)


class GoldenEvalReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total_cases: int
    passed_cases: int
    pass_rate: float
    pass_rate_ci_95: dict[str, float]
    retrieval_metrics: dict[str, float]
    rag_triad: dict[str, Any]
    rgb_robustness: dict[str, float]
    fault_distribution_p01_p12: dict[str, int]
    avg_cost_per_task: float
    ratchet_decision: Literal["KEEP", "REVERT", "NO_BASELINE"]
    outcomes: list[GoldenCaseOutcome] = Field(default_factory=list)


def load_golden_dataset(path: str | Path) -> list[GoldenEvalCase]:
    """Load golden evaluation cases from a JSONL file."""
    cases: list[GoldenEvalCase] = []
    with Path(path).open("r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            stripped = raw.strip()
            if not stripped:
                continue
            obj = json.loads(stripped)
            if "id" not in obj:
                obj["id"] = f"case_{line_no:04d}"
            cases.append(GoldenEvalCase.model_validate(obj))
    return cases


def export_ragas_jsonl(report: GoldenEvalReport, output_path: str | Path) -> int:
    """Export evaluation outcomes in RAGAS-compatible JSONL format (`question`, `answer`, `contexts`, `ground_truths`)."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as fh:
        for outcome in report.outcomes:
            fh.write(json.dumps(outcome.ragas_record, ensure_ascii=False) + "\n")
    return len(report.outcomes)


async def run_golden_evaluation(
    container: ServiceContainer,
    cases: Sequence[GoldenEvalCase],
    *,
    top_k: int = 5,
    baseline_pass_rate: float | None = None,
    baseline_cost_per_task: float | None = None,
) -> GoldenEvalReport:
    """Execute end-to-end offline evaluation over `cases` and compute full Stage 7 metrics."""
    outcomes: list[GoldenCaseOutcome] = []
    rgb_results: list[RGBCaseResult] = []
    fault_counts: Counter[str] = Counter()

    for case in cases:
        ctx = RequestContext(
            tenant_id=case.tenant_id,
            user_id="eval_runner",
            acl_roles=frozenset(case.acl_roles or ["public"]),
        )
        resp = await container.execute_query(
            ctx,
            QueryRequest(question=case.question, mode="auto", top_k=top_k),
        )

        # Extract ordered retrieved doc_ids and contexts from ledger + citations
        ledger: dict[str, Any] = resp.retrieval_ledger if isinstance(resp.retrieval_ledger, dict) else {}
        raw_reranked = ledger.get("reranked")
        reranked: list[Any] = raw_reranked if isinstance(raw_reranked, list) else []
        retrieved_doc_ids: list[str] = []
        for item in reranked:
            if isinstance(item, dict) and item.get("doc_id"):
                d_id = str(item["doc_id"])
                if d_id not in retrieved_doc_ids:
                    retrieved_doc_ids.append(d_id)
        for cit in resp.citations:
            if cit.doc_id not in retrieved_doc_ids:
                retrieved_doc_ids.append(cit.doc_id)

        contexts = [c.verbatim_quote for c in resp.citations]
        relevant_set = set(case.expected_doc_ids)

        r_at_k = recall_at_k(retrieved_doc_ids, relevant_set, top_k) if relevant_set else (1.0 if case.expected_refusal else 0.0)
        p_at_k = precision_at_k(retrieved_doc_ids, relevant_set, top_k) if relevant_set else 0.0
        mrr_val = mrr(retrieved_doc_ids, relevant_set) if relevant_set else 0.0
        ndcg_val = ndcg_at_k(retrieved_doc_ids, relevant_set, top_k) if relevant_set else 0.0

        faith = (
            faithfulness_score(resp.answer, contexts).score
            if not resp.refused
            else (1.0 if case.expected_refusal else 0.0)
        )
        ans_rel = answer_relevance_score(case.question, resp.answer, refused=resp.refused).score
        ref_kws = case.expected_keywords or case.ground_truths
        ctx_prec = (
            context_precision_score(contexts, reference_keywords=ref_kws).score
            if contexts and ref_kws
            else (1.0 if contexts and not ref_kws else 0.0)
        )

        if case.expected_refusal:
            passed = resp.refused
        else:
            kw_ok = (
                all(kw.lower() in resp.answer.lower() for kw in case.expected_keywords)
                if case.expected_keywords
                else True
            )
            doc_ok = (r_at_k > 0.0) if relevant_set else True
            passed = (not resp.refused) and doc_ok and kw_ok and faith >= 0.7

        if case.rgb_category is not None:
            rgb_results.append(RGBCaseResult(category=case.rgb_category, passed=passed))

        fault_code: FaultCode | None = None
        if not passed:
            diag = classify_failure_p01_p12(
                {
                    "question": case.question,
                    "expected_doc_ids": case.expected_doc_ids,
                    "refused": resp.refused,
                    "refusal_reason": resp.refusal_reason,
                    "turns_used": resp.turns_used,
                    "faithfulness": faith,
                    "retrieval_ledger": ledger,
                }
            )
            fault_code = diag.code
            fault_counts[diag.code] += 1

        try:
            cost_val = float(resp.cost_usd_exact)
        except ValueError:
            cost_val = 0.0

        outcomes.append(
            GoldenCaseOutcome(
                case_id=case.id,
                question=case.question,
                answer=resp.answer,
                refused=resp.refused,
                passed=passed,
                recall_at_k=round(r_at_k, 4),
                precision_at_k=round(p_at_k, 4),
                mrr=round(mrr_val, 4),
                ndcg_at_k=round(ndcg_val, 4),
                faithfulness=round(faith, 4),
                answer_relevance=round(ans_rel, 4),
                context_precision=round(ctx_prec, 4),
                cost_usd=cost_val,
                fault_code=fault_code,
                ragas_record={
                    "question": case.question,
                    "answer": resp.answer,
                    "contexts": contexts,
                    "ground_truths": case.ground_truths or case.expected_keywords,
                },
            )
        )

    total = len(outcomes)
    passed_cnt = sum(1 for o in outcomes if o.passed)
    pass_ci = wilson_confidence_interval(passed_cnt, total)
    faith_ci = mean_confidence_interval([o.faithfulness for o in outcomes])
    rel_ci = mean_confidence_interval([o.answer_relevance for o in outcomes])
    ctx_ci = mean_confidence_interval([o.context_precision for o in outcomes])

    def _avg(vals: list[float]) -> float:
        return round(sum(vals) / len(vals), 4) if vals else 0.0

    avg_cost = round(sum(o.cost_usd for o in outcomes) / total, 6) if total else 0.0
    ratchet: Literal["KEEP", "REVERT", "NO_BASELINE"] = "NO_BASELINE"
    if baseline_pass_rate is not None:
        ratchet = evaluate_keep_revert_ratchet(
            baseline_pass_pow_k=baseline_pass_rate,
            candidate_pass_pow_k=pass_ci.mean,
            baseline_cost_per_task=baseline_cost_per_task or 0.0,
            candidate_cost_per_task=avg_cost,
        )

    return GoldenEvalReport(
        total_cases=total,
        passed_cases=passed_cnt,
        pass_rate=pass_ci.mean,
        pass_rate_ci_95={"mean": pass_ci.mean, "lower": pass_ci.lower, "upper": pass_ci.upper},
        retrieval_metrics={
            f"recall_at_{top_k}": _avg([o.recall_at_k for o in outcomes]),
            f"precision_at_{top_k}": _avg([o.precision_at_k for o in outcomes]),
            "mrr": _avg([o.mrr for o in outcomes]),
            f"ndcg_at_{top_k}": _avg([o.ndcg_at_k for o in outcomes]),
        },
        rag_triad={
            "faithfulness": {"mean": faith_ci.mean, "lower": faith_ci.lower, "upper": faith_ci.upper},
            "answer_relevance": {"mean": rel_ci.mean, "lower": rel_ci.lower, "upper": rel_ci.upper},
            "context_precision": {"mean": ctx_ci.mean, "lower": ctx_ci.lower, "upper": ctx_ci.upper},
        },
        rgb_robustness=evaluate_rgb_robustness(rgb_results),
        fault_distribution_p01_p12=dict(fault_counts),
        avg_cost_per_task=avg_cost,
        ratchet_decision=ratchet,
        outcomes=outcomes,
    )
