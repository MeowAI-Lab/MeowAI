"""Anti-cheating Evaluation Flywheel: pass^k, 6 Trajectory Metrics, Verifier 4 Probes, Debiased Judge & Macro Evals."""

from __future__ import annotations

import asyncio
import math
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


def pass_at_k(n: int, c: int, k: int) -> float:
    """Exact unbiased combinatorial pass@k = 1 - C(n-c, k) / C(n, k)."""
    if n <= 0 or k <= 0 or k > n:
        raise ValueError(f"Invalid pass@k arguments: n={n}, c={c}, k={k}")
    if c <= 0:
        return 0.0
    if n - c < k:
        return 1.0
    return 1.0 - (math.comb(n - c, k) / math.comb(n, k))


def pass_pow_k(success_rate: float, k: int) -> float:
    """Production consistency metric pass^k = p^k (τ-bench standard)."""
    if not (0.0 <= success_rate <= 1.0) or k < 1:
        raise ValueError(f"Invalid pass^k arguments: p={success_rate}, k={k}")
    return float(success_rate**k)


class TrajectoryScores(BaseModel):
    """6 standard trajectory metrics (pairs ToolCallF1 to avoid Ragas length-mismatch zeroing)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    exact_match: float
    in_order_match: float
    any_order_match: float
    precision: float
    recall: float
    tool_call_f1: float


def compute_trajectory_metrics(
    *,
    predicted_tools: Sequence[str],
    expected_tools: Sequence[str],
) -> TrajectoryScores:
    pred = list(predicted_tools)
    exp = list(expected_tools)
    exact = 1.0 if pred == exp else 0.0

    # In-order subsequence match
    exp_idx = 0
    for t in pred:
        if exp_idx < len(exp) and t == exp[exp_idx]:
            exp_idx += 1
    in_order = 1.0 if exp_idx == len(exp) else 0.0

    pred_set, exp_set = set(pred), set(exp)
    any_order = 1.0 if exp_set.issubset(pred_set) else 0.0
    inter = len(pred_set & exp_set)
    precision = inter / len(pred_set) if pred_set else (1.0 if not exp_set else 0.0)
    recall = inter / len(exp_set) if exp_set else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    return TrajectoryScores(
        exact_match=exact,
        in_order_match=in_order,
        any_order_match=any_order,
        precision=round(precision, 4),
        recall=round(recall, 4),
        tool_call_f1=round(f1, 4),
    )


class VerifierProbeReport(BaseModel):
    """4 zero-cost Verifier anti-cheating probes (oracle==1, nop==0, variant==1, mutant<1 & shortcut==0)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    oracle_score: float
    nop_score: float
    variant_score: float
    mutant_score: float
    shortcut_score: float
    reward_valid: bool = True
    all_passed: bool


def run_verifier_four_probes(
    *,
    grader_fn: Callable[[Any], float],
    oracle_submission: Any,
    nop_submission: Any,
    variant_submission: Any,
    mutant_submission: Any,
    shortcut_submission: Any,
    infra_healthy: bool = True,
) -> VerifierProbeReport:
    if not infra_healthy:
        return VerifierProbeReport(
            oracle_score=0.0,
            nop_score=0.0,
            variant_score=0.0,
            mutant_score=0.0,
            shortcut_score=0.0,
            reward_valid=False,
            all_passed=False,
        )
    oracle = float(grader_fn(oracle_submission))
    nop = float(grader_fn(nop_submission))
    variant = float(grader_fn(variant_submission))
    mutant = float(grader_fn(mutant_submission))
    shortcut = float(grader_fn(shortcut_submission))
    passed = (
        oracle == 1.0
        and nop == 0.0
        and variant == 1.0
        and mutant < 1.0
        and shortcut == 0.0
    )
    return VerifierProbeReport(
        oracle_score=oracle,
        nop_score=nop,
        variant_score=variant,
        mutant_score=mutant,
        shortcut_score=shortcut,
        reward_valid=True,
        all_passed=passed,
    )


DiscreteScale = Literal[0, 2, 4]
PerspectiveJudgeFn = Callable[[str, str], DiscreteScale]


class DualPerspectiveJudge:
    """NVIDIA-style dual-perspective A/B swapped judge cancelling position & framing bias."""

    def __init__(self, *, judge_fn: PerspectiveJudgeFn) -> None:
        self._judge_fn = judge_fn

    def score_pair(self, *, candidate: str, reference: str) -> float:
        s1 = self._judge_fn(candidate, reference) / 4.0
        s2 = self._judge_fn(reference, candidate) / 4.0
        return round((s1 + s2) / 2.0, 4)


def cohens_kappa(
    rater_a: Sequence[int],
    rater_b: Sequence[int],
) -> float:
    """Inter-rater agreement Kappa gating LLM-as-a-Judge adoption (target >= 0.75-0.80)."""
    if len(rater_a) != len(rater_b) or not rater_a:
        raise ValueError("Rater label lists must be non-empty and equal length")
    n = len(rater_a)
    po = sum(1 for a, b in zip(rater_a, rater_b, strict=True) if a == b) / n
    labels = set(rater_a) | set(rater_b)
    pe = sum(
        (sum(1 for a in rater_a if a == lbl) / n) * (sum(1 for b in rater_b if b == lbl) / n)
        for lbl in labels
    )
    if pe >= 1.0:
        return 1.0
    return round((po - pe) / (1.0 - pe), 4)


@dataclass(frozen=True, slots=True)
class EvalRowResult:
    row_id: str
    score: float
    passed: bool
    reward_valid: bool = True


async def run_bounded_eval_experiment(
    *,
    rows: Sequence[tuple[str, Any]],
    evaluator: Callable[[Any], Awaitable[tuple[float, bool]]],
    max_concurrency: int = 4,
) -> list[EvalRowResult]:
    """Semaphore-bounded async eval runner preserving exact row order & failing loudly on bugs."""
    sem = asyncio.Semaphore(max(1, max_concurrency))

    async def _eval_one(row_id: str, payload: Any) -> EvalRowResult:
        async with sem:
            score, passed = await evaluator(payload)
            return EvalRowResult(row_id=row_id, score=score, passed=passed, reward_valid=True)

    tasks = [_eval_one(rid, payload) for rid, payload in rows]
    # asyncio.gather preserves input row order and propagates unhandled exceptions loudly!
    return list(await asyncio.gather(*tasks))


def compute_suspect_score(
    *,
    proximity: float,
    frequency: float,
    bridge: float,
    role: float,
) -> float:
    """AgentTrace Macro-Eval root-cause attribution score."""
    return round(0.4 * proximity + 0.3 * frequency + 0.2 * bridge + 0.1 * role, 4)


class HarnessGapReport(BaseModel):
    """L1 Direct Tool / L2 Standalone Loop / L3 Full Prod Harness fidelity report."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    l1_direct_score: float = Field(ge=0.0, le=1.0)
    l2_loop_score: float = Field(ge=0.0, le=1.0)
    l3_prod_harness_score: float = Field(ge=0.0, le=1.0)
    harness_gap: float
    ratchet_decision: Literal["KEEP", "REVERT"]


def evaluate_harness_gap_and_ratchet(
    *,
    l1_score: float,
    l2_score: float,
    l3_score: float,
    baseline_l3_score: float,
    max_allowed_regression: float = 0.0,
) -> HarnessGapReport:
    gap = round(l1_score - l3_score, 4)
    decision: Literal["KEEP", "REVERT"] = (
        "KEEP" if l3_score >= (baseline_l3_score - max_allowed_regression) else "REVERT"
    )
    return HarnessGapReport(
        l1_direct_score=l1_score,
        l2_loop_score=l2_score,
        l3_prod_harness_score=l3_score,
        harness_gap=gap,
        ratchet_decision=decision,
    )
