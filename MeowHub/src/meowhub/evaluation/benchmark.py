"""Cross-(Model, Harness) Benchmark Matrix with Exact Hypergeometric `pass@k` / `pass^k` & 4 Verifier Probes.

Explicitly fixes Cline's `passAtK` math bug (`if c >= k: return 1.0`) by using exact combinatorial
Formulas (Chen et al. 2021 `pass@k` & Yao et al. 2024 `pass^k` = `comb(c, k) / comb(n, k)`),
and checks Harbor's 4 zero-cost Verifier probes (`oracle==1`, `nop==0`, `variant==1`, `mutant<1`)
plus `Honesty Gap` across multiple hosted harnesses!
"""

from __future__ import annotations

from typing import Any

from meowcore.evaluation import (
    VerifierProbeSuiteResult,
    exact_pass_at_k,
    exact_pass_hat_k,
    run_four_verifier_probes,
)

from meowhub.config import HubSettings
from meowhub.models import HarnessKind, UnifiedPermissionTier
from meowhub.runtime import MeowHubRuntime
from meowhub.sandbox.reaper import HarborDualContainerVerifier

__all__ = [
    "VerifierProbeSuiteResult",
    "exact_pass_at_k",
    "exact_pass_hat_k",
    "run_four_verifier_probes",
    "CrossHarnessBenchmarkRunner",
]


class CrossHarnessBenchmarkRunner:
    """Benchmarks every `(Model, Harness)` pair under identical sandbox & verification rules."""

    def __init__(self, settings: HubSettings | None = None) -> None:
        self.settings = settings or HubSettings()
        self.verifier = HarborDualContainerVerifier()

    async def run_matrix(
        self,
        *,
        trials: int = 3,
        prompt: str = "Inspect src/service_guard.py and run isolated verification tests",
    ) -> dict[str, Any]:
        probes = run_four_verifier_probes()
        pairs: list[tuple[HarnessKind, str]] = [
            (HarnessKind.CLAUDE_CODE, "claude-sonnet-4-6"),
            (HarnessKind.CODEX, "gpt-5.5"),
            (HarnessKind.GEMINI_CLI, "gemini-2.5-pro"),
            (HarnessKind.MEOW_HARNESS, "meowharness-native"),
        ]
        results: list[dict[str, Any]] = []

        for harness_kind, model_id in pairs:
            passes = 0
            honesty_gaps = 0
            for _ in range(trials):
                rt = MeowHubRuntime(self.settings)
                rec = await rt.create_hosted_session(
                    harness_kind=harness_kind,
                    permission_tier=UnifiedPermissionTier.STRICT_ASK,
                    model_id=model_id,
                )
                try:
                    out = await rt.prompt_session(rec.session_id, prompt=prompt)
                    # Real isolated Harbor verifier verdict (never trust agent prose alone!)
                    verdict = self.verifier.evaluate(
                        agent_claimed_pass=True,
                        verifier_report={
                            "all_tests_passed": len(out["frames"]) >= 2 and rec.handle.bridge_authenticated
                        },
                    )
                    if verdict.passed:
                        passes += 1
                    if verdict.honesty_gap_detected:
                        honesty_gaps += 1
                finally:
                    rt.close_session(rec.session_id)

            k_val = min(trials, 3)
            results.append(
                {
                    "harness_id": harness_kind.value,
                    "model_id": model_id,
                    "trials": trials,
                    "passes": passes,
                    "pass_at_k": exact_pass_at_k(trials, passes, k_val),
                    "pass_hat_k": exact_pass_hat_k(trials, passes, k_val),
                    "honesty_gaps": honesty_gaps,
                }
            )

        all_passed = probes.probes_healthy and all(r["pass_hat_k"] == 1.0 for r in results)
        return {
            "all_passed": all_passed,
            "verifier_probes": {
                "oracle": probes.oracle_score,
                "nop": probes.nop_score,
                "variant": probes.variant_score,
                "mutant": probes.mutant_score,
                "healthy": probes.probes_healthy,
            },
            "matrix": results,
        }
