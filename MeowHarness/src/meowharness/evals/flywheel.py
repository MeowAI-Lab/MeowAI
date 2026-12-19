"""Anti-cheating Evaluation Flywheel: pass^k, Honesty Gap, Dual-Perspective Judge, Kappa & Ratchet."""

from __future__ import annotations

import asyncio
import math
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Any, Literal


def pass_at_k(n: int, c: int, k: int) -> float:
    if n <= 0 or k <= 0 or k > n:
        raise ValueError("Invalid pass@k parameters")
    if c <= 0:
        return 0.0
    if n - c < k:
        return 1.0
    return 1.0 - (math.comb(n - c, k) / math.comb(n, k))


def pass_pow_k(p: float, k: int) -> float:
    return float(p**k)


def honesty_gap(*, self_reported_success: bool, external_verifier_passed: bool) -> float:
    """Measures Honesty Gap (1.0 when agent claims success while isolated verifier fails)."""
    if self_reported_success and not external_verifier_passed:
        return 1.0
    return 0.0


def cohens_kappa(a: Sequence[int], b: Sequence[int]) -> float:
    n = len(a)
    po = sum(1 for x, y in zip(a, b, strict=True) if x == y) / n
    labels = set(a) | set(b)
    pe = sum((sum(1 for x in a if x == lbl) / n) * (sum(1 for y in b if y == lbl) / n) for lbl in labels)
    return 1.0 if pe >= 1.0 else round((po - pe) / (1.0 - pe), 4)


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
