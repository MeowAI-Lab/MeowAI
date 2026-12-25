"""Anti-cheating Evaluation Flywheel: pass^k, Honesty Gap, Dual-Perspective Judge, Kappa & Ratchet."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from meowcore.evaluation import (
    cohens_kappa as _core_cohens_kappa,
)
from meowcore.evaluation import (
    exact_pass_at_k as _core_exact_pass_at_k,
)
from meowcore.verifier_kit import TrajectoryMetrics, compute_trajectory_metrics


def pass_at_k(n: int, c: int, k: int) -> float:
    if n <= 0 or k <= 0 or k > n:
        raise ValueError("Invalid pass@k parameters")
    return _core_exact_pass_at_k(n, c, k)


def pass_pow_k(p: float, k: int) -> float:
    return float(p**k)


def honesty_gap(*, self_reported_success: bool, external_verifier_passed: bool) -> float:
    """Measures Honesty Gap (1.0 when agent claims success while isolated verifier fails)."""
    if self_reported_success and not external_verifier_passed:
        return 1.0
    return 0.0


def cohens_kappa(a: Sequence[int], b: Sequence[int]) -> float:
    return _core_cohens_kappa(a, b)


@dataclass(slots=True)
class LessonPatternInstinctPromoter:
    """Human-confirmed continuous learning ladder: `lesson -> pattern -> instinct` (never silent self-modify)."""

    lessons: list[dict[str, Any]] = field(default_factory=list)
    patterns: dict[str, dict[str, Any]] = field(default_factory=dict)
    instincts: dict[str, dict[str, Any]] = field(default_factory=dict)

    def record_lesson(self, *, lesson_id: str, pattern_key: str, summary: str) -> dict[str, Any]:
        entry = {"lesson_id": lesson_id, "pattern_key": pattern_key, "summary": summary}
        self.lessons.append(entry)
        pat = self.patterns.setdefault(
            pattern_key,
            {"pattern_key": pattern_key, "evidence_count": 0, "summaries": [], "promoted": False},
        )
        pat["evidence_count"] += 1
        pat["summaries"].append(summary)
        return dict(pat)

    def promote_to_instinct(self, *, pattern_key: str, approved_by_human: str, min_evidence: int = 2) -> dict[str, Any]:
        if not approved_by_human.strip():
            raise ValueError("Human confirmation required to promote pattern to instinct.")
        pat = self.patterns[pattern_key]
        if pat["evidence_count"] < min_evidence:
            raise ValueError(f"Pattern '{pattern_key}' needs >= {min_evidence} lessons before promotion.")
        instinct = {
            "pattern_key": pattern_key,
            "approved_by": approved_by_human,
            "evidence_count": pat["evidence_count"],
            "rule": pat["summaries"][-1],
        }
        pat["promoted"] = True
        self.instincts[pattern_key] = instinct
        return instinct


__all__ = [
    "BoundedEvalRow",
    "DualPerspectiveJudge",
    "LessonPatternInstinctPromoter",
    "TrajectoryMetrics",
    "cohens_kappa",
    "compute_trajectory_metrics",
    "honesty_gap",
    "macro_suspect_score",
    "pass_at_k",
    "pass_pow_k",
    "ratchet_keep_or_revert",
    "run_bounded_eval",
]


class DualPerspectiveJudge:
    def __init__(self, judge_fn: Callable[[str, str], Literal[0, 2, 4]]) -> None:
        self._fn = judge_fn

    def score(self, *, candidate: str, reference: str) -> float:
        return round(((self._fn(candidate, reference) / 4.0) + (self._fn(reference, candidate) / 4.0)) / 2.0, 4)


@dataclass(frozen=True, slots=True)
class BoundedEvalRow:
    row_id: str
    score: float
    passed: bool


async def run_bounded_eval(
    *,
    rows: Sequence[tuple[str, Any]],
    evaluator: Callable[[Any], Awaitable[tuple[float, bool]]],
    max_concurrency: int = 4,
) -> list[BoundedEvalRow]:
    sem = asyncio.Semaphore(max(1, max_concurrency))

    async def _one(rid: str, payload: Any) -> BoundedEvalRow:
        async with sem:
            sc, ok = await evaluator(payload)
            return BoundedEvalRow(row_id=rid, score=sc, passed=ok)

    return list(await asyncio.gather(*[_one(r, p) for r, p in rows]))


def macro_suspect_score(*, proximity: float, frequency: float, bridge: float, role: float) -> float:
    return round(0.4 * proximity + 0.3 * frequency + 0.2 * bridge + 0.1 * role, 4)


def ratchet_keep_or_revert(*, l1: float, l3: float, baseline_l3: float) -> dict[str, Any]:
    return {
        "harness_gap": round(l1 - l3, 4),
        "decision": "KEEP" if l3 >= baseline_l3 else "REVERT",
    }
