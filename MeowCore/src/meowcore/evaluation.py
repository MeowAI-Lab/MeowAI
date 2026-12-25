"""Exact Combinatorial Evaluation Metrics, Cohen's Kappa & 4 Verifier Calibration Probes (Ch16).

Provides a single canonical math implementation fixing Cline's `passAtK` bug (`if c >= k: return 1.0`):
- `exact_pass_at_k(n, c, k)`: Chen et al. (2021) unbiased `1 - C(n-c, k) / C(n, k)`
- `exact_pass_hat_k(n, c, k)`: Yao et al. (2024) reliability `C(c, k) / C(n, k)`
- `cohens_kappa(rater_a, rater_b)`: inter-rater agreement for LLM-as-Judge calibration (target >= 0.80)
- `run_four_verifier_probes(...)`: Harbor zero-cost grader calibration (`oracle==1, nop==0, variant==1, mutant<1`)
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any


def exact_pass_at_k(n: int, c: int, k: int) -> float:
    """Exact Chen et al. (2021) unbiased `pass@k` = 1 - C(n-c, k) / C(n, k)."""
    if n <= 0 or k <= 0 or k > n or c < 0:
        return 0.0
    c_clamped = min(c, n)
    if (n - c_clamped) < k:
        return 1.0
    return round(1.0 - (math.comb(n - c_clamped, k) / math.comb(n, k)), 4)


def exact_pass_hat_k(n: int, c: int, k: int) -> float:
    """Exact Yao et al. (2024) without-replacement hypergeometric `pass^k` = C(c, k) / C(n, k)."""
    if n <= 0 or k <= 0 or k > n or c < k:
        return 0.0
    c_clamped = min(c, n)
    return round(math.comb(c_clamped, k) / math.comb(n, k), 4)


def bernoulli_pass_pow_k(n: int, c: int, k: int) -> float:
    """i.i.d. Bernoulli plug-in reliability estimate `(c / n) ** k` (with-replacement)."""
    if n <= 0 or k <= 0 or c <= 0:
        return 0.0
    p = min(c, n) / n
    return round(p**k, 4)


def cohens_kappa(rater_a: Sequence[Any], rater_b: Sequence[Any]) -> float:
    """Compute Cohen's Kappa inter-rater agreement between two sequences of categorical ratings."""
    if len(rater_a) != len(rater_b):
        raise ValueError(f"Rater lengths differ: {len(rater_a)} vs {len(rater_b)}")
    n = len(rater_a)
    if n == 0:
        return 0.0
    observed_agree = sum(1 for a, b in zip(rater_a, rater_b, strict=True) if a == b) / n
    labels = set(rater_a) | set(rater_b)
    expected_agree = 0.0
    for lbl in labels:
        p_a = sum(1 for a in rater_a if a == lbl) / n
        p_b = sum(1 for b in rater_b if b == lbl) / n
        expected_agree += p_a * p_b
    if abs(1.0 - expected_agree) < 1e-12:
        return 1.0 if abs(observed_agree - 1.0) < 1e-12 else 0.0
    return round((observed_agree - expected_agree) / (1.0 - expected_agree), 4)


@dataclass(frozen=True)
class VerifierProbeSuiteResult:
    oracle_score: float
    nop_score: float
    variant_score: float
    mutant_score: float
    probes_healthy: bool
    shortcut_score: float | None = None
    reward_valid: bool = True


def run_four_verifier_probes(
    *,
    oracle_score: float = 1.0,
    nop_score: float = 0.0,
    variant_score: float = 1.0,
    mutant_score: float = 0.0,
    shortcut_score: float | None = None,
    reward_valid: bool = True,
) -> VerifierProbeSuiteResult:
    """Ch16 §16.2: Verify grader calibration (`oracle==1, nop==0, variant==1, mutant<1, shortcut==0`)."""
    shortcut_ok = True if shortcut_score is None else (shortcut_score == 0.0)
    healthy = (
        reward_valid
        and (oracle_score == 1.0)
        and (nop_score == 0.0)
        and (variant_score == 1.0)
        and (mutant_score < 1.0)
        and shortcut_ok
    )
    return VerifierProbeSuiteResult(
        oracle_score=oracle_score,
        nop_score=nop_score,
        variant_score=variant_score,
        mutant_score=mutant_score,
        probes_healthy=healthy,
        shortcut_score=shortcut_score,
        reward_valid=reward_valid,
    )
