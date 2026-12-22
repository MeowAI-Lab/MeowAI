"""Wave 4 P5: Universal Domain-Agnostic Golden Dataset Eval Runner (Ch16).

Loads any project's JSONL golden dataset, runs `k` trials per case via an OpenAI-compatible model
adapter or custom async executor, and computes:
- Exact `pass@1`, `pass@k` (Chen et al. 2021)
- Exact `pass^k` (`exact_pass_hat_k`, Yao et al. 2024) & Bernoulli plug-in reliability
- Prompt Cache hit ratio across trials
- Exact `Fraction` USD total cost & CI release-gate pass/fail verdict
"""

from __future__ import annotations

import json
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from fractions import Fraction
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from meowcore.adapters import OpenAICompatibleChatAdapter
from meowcore.billing import DEFAULT_MODEL_PRICING, ModelPricing, UnpricedModelError
from meowcore.evaluation import bernoulli_pass_pow_k, exact_pass_at_k, exact_pass_hat_k


class GoldenEvalCase(BaseModel):
    """One domain-agnostic evaluation test case loaded from JSONL."""

    model_config = ConfigDict(extra="ignore")

    case_id: str
    prompt: str
    system_prompt: str = "You are a concise, accurate assistant."
    expected_substrings: list[str] = Field(default_factory=list)
    forbidden_substrings: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


@dataclass(frozen=True)
class EvalTrialOutcome:
    output_text: str
    prompt_tokens: int = 0
    cached_tokens: int = 0
    completion_tokens: int = 0
    model_id: str = "scripted-offline-v1"
    latency_ms: float = 0.0
    error: str | None = None


@dataclass(frozen=True)
class GoldenEvalCaseSummary:
    case_id: str
    trials: int
    passed_trials: int
    pass_at_1: float
    pass_at_k: float
    pass_hat_k: float
    bernoulli_pass_pow_k: float
    avg_latency_ms: float
    cost_usd_fraction: str


@dataclass(frozen=True)
class GoldenEvalReport:
    total_cases: int
    trials_per_case: int
    mean_pass_at_1: float
    mean_pass_at_k: float
    mean_pass_hat_k: float
    prompt_cache_hit_ratio: float
    total_cost_usd_fraction: str
    total_cost_usd_float: float
    gate_passed: bool
    gate_failures: tuple[str, ...] = ()
    cases: tuple[GoldenEvalCaseSummary, ...] = field(default_factory=tuple)


EvalExecutor = Callable[[GoldenEvalCase, int], Awaitable[EvalTrialOutcome]]


def load_golden_cases_jsonl(path: str | Path) -> list[GoldenEvalCase]:
    """Load golden eval cases from a JSONL file (blank lines & `#` comments ignored)."""
    cases: list[GoldenEvalCase] = []
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        cases.append(GoldenEvalCase.model_validate(json.loads(line)))
    return cases


def grade_golden_output(case: GoldenEvalCase, output_text: str) -> bool:
    """Deterministic case-insensitive substring inclusion/exclusion grader."""
    lowered = output_text.lower()
    if any(req.lower() not in lowered for req in case.expected_substrings):
        return False
    return all(bad.lower() not in lowered for bad in case.forbidden_substrings)


class GoldenEvalRunner:
    """Reusable multi-trial Golden Eval Runner with exact combinatorial metrics and cost gates."""

    def __init__(
        self,
        *,
        executor: EvalExecutor | None = None,
        chat_adapter: OpenAICompatibleChatAdapter | None = None,
        pricing: dict[str, ModelPricing] | None = None,
        grader: Callable[[GoldenEvalCase, str], bool] = grade_golden_output,
    ) -> None:
        if executor is None and chat_adapter is None:
            raise ValueError("Provide either `executor` or `chat_adapter` to GoldenEvalRunner.")
        self._executor = executor
        self._chat_adapter = chat_adapter
        self._pricing = dict(pricing or DEFAULT_MODEL_PRICING)
        self._grader = grader

    async def _run_trial(self, case: GoldenEvalCase, trial_idx: int) -> EvalTrialOutcome:
        if self._executor is not None:
            return await self._executor(case, trial_idx)
        assert self._chat_adapter is not None
        t0 = time.perf_counter()
        res = await self._chat_adapter.complete(
            messages=[
                {"role": "system", "content": case.system_prompt},
                {"role": "user", "content": case.prompt},
            ],
            temperature=0.0,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return EvalTrialOutcome(
            output_text=res.content,
            prompt_tokens=res.prompt_tokens,
            cached_tokens=res.cached_tokens,
            completion_tokens=res.completion_tokens,
            model_id=res.model or self._chat_adapter.config.model,
            latency_ms=round(elapsed_ms, 2),
        )

    def _compute_trial_cost(self, outcome: EvalTrialOutcome) -> Fraction:
        price = self._pricing.get(outcome.model_id)
        if price is None:
            raise UnpricedModelError(f"UNPRICED_EVAL_MODEL_FAIL_CLOSED:{outcome.model_id}")
        uncached = max(0, outcome.prompt_tokens - outcome.cached_tokens)
        return (
            Fraction(uncached, 1_000_000) * price.input_per_1m
            + Fraction(max(0, outcome.cached_tokens), 1_000_000) * price.cache_read_per_1m
            + Fraction(max(0, outcome.completion_tokens), 1_000_000) * price.output_per_1m
        )

    async def run(
        self,
        cases: Sequence[GoldenEvalCase],
        *,
        trials_per_case: int = 3,
        min_pass_at_1: float = 0.8,
        min_pass_hat_k: float = 0.5,
        max_total_cost_usd: Fraction | None = None,
    ) -> GoldenEvalReport:
        k = max(1, trials_per_case)
        summaries: list[GoldenEvalCaseSummary] = []
        total_cost = Fraction(0)
        total_prompt_tokens = 0
        total_cached_tokens = 0

        for case in cases:
            passed = 0
            case_cost = Fraction(0)
            latencies: list[float] = []
            for trial_idx in range(k):
                outcome = await self._run_trial(case, trial_idx)
                latencies.append(outcome.latency_ms)
                total_prompt_tokens += max(0, outcome.prompt_tokens)
                total_cached_tokens += max(0, outcome.cached_tokens)
                t_cost = self._compute_trial_cost(outcome)
                case_cost += t_cost
                total_cost += t_cost
                if outcome.error is None and self._grader(case, outcome.output_text):
                    passed += 1

            summaries.append(
                GoldenEvalCaseSummary(
                    case_id=case.case_id,
                    trials=k,
                    passed_trials=passed,
                    pass_at_1=exact_pass_at_k(k, passed, 1),
                    pass_at_k=exact_pass_at_k(k, passed, k),
                    pass_hat_k=exact_pass_hat_k(k, passed, k),
                    bernoulli_pass_pow_k=bernoulli_pass_pow_k(k, passed, k),
                    avg_latency_ms=round(sum(latencies) / len(latencies), 2) if latencies else 0.0,
                    cost_usd_fraction=str(case_cost),
                )
            )

        n_cases = len(summaries)
        mean_p1 = round(sum(s.pass_at_1 for s in summaries) / n_cases, 4) if n_cases else 0.0
        mean_pk = round(sum(s.pass_at_k for s in summaries) / n_cases, 4) if n_cases else 0.0
        mean_hat = round(sum(s.pass_hat_k for s in summaries) / n_cases, 4) if n_cases else 0.0
        cache_ratio = (
            round(total_cached_tokens / total_prompt_tokens, 4) if total_prompt_tokens > 0 else 0.0
        )

        failures: list[str] = []
        if n_cases == 0:
            failures.append("EMPTY_DATASET")
        if mean_p1 < min_pass_at_1:
            failures.append(f"PASS_AT_1_BELOW_THRESHOLD:{mean_p1}<{min_pass_at_1}")
        if mean_hat < min_pass_hat_k:
            failures.append(f"PASS_HAT_K_BELOW_THRESHOLD:{mean_hat}<{min_pass_hat_k}")
        if max_total_cost_usd is not None and total_cost > max_total_cost_usd:
            failures.append(f"COST_EXCEEDED:{float(total_cost):.6f}>{float(max_total_cost_usd):.6f}")

        return GoldenEvalReport(
            total_cases=n_cases,
            trials_per_case=k,
            mean_pass_at_1=mean_p1,
            mean_pass_at_k=mean_pk,
            mean_pass_hat_k=mean_hat,
            prompt_cache_hit_ratio=cache_ratio,
            total_cost_usd_fraction=str(total_cost),
            total_cost_usd_float=round(float(total_cost), 6),
            gate_passed=len(failures) == 0,
            gate_failures=tuple(failures),
            cases=tuple(summaries),
        )
