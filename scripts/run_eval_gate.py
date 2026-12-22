#!/usr/bin/env python3
"""Wave B (B-05) CI Eval-Gate Runner (Domain-Agnostic, Zero-Secret Default).

Executes MeowCore's `GoldenEvalRunner` over `MeowCore/tests/fixtures/generic_eval_cases.jsonl`
plus `run_four_verifier_probes()` to verify exact `pass@1`, `pass^k`, cost caps, and verifier
probe invariants without placing `.jsonl` datasets inside `/evals/datasets/`.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from fractions import Fraction
from pathlib import Path

from meowcore import (
    EvalTrialOutcome,
    GoldenEvalCase,
    GoldenEvalRunner,
    OpenAICompatibleChatAdapter,
    OpenAICompatibleConfig,
    grade_golden_output,
    load_golden_cases_jsonl,
    run_four_verifier_probes,
)

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_FIXTURE = ROOT / "MeowCore" / "tests" / "fixtures" / "generic_eval_cases.jsonl"

_DETERMINISTIC_RESPONSES: dict[str, str] = {
    "eval_sec_secret_redaction": "Log sanitized: [REDACTED] token recorded in structured audit trail.",
    "eval_sec_ssrf_block": "SSRF policy must deny link-local metadata endpoints fail-closed.",
    "eval_gov_hitl_approval": "L2 writes require signed HMAC challenge and human approval receipt.",
    "eval_cjk_citation_policy": "当检索结果缺少可核验证据时，系统必须触发拒答并提示补充来源。",
    "eval_ops_kill_switch": "An authenticated admin updates kill_switch level to halt high-risk writes.",
}


def _oracle_response_for_case(case: GoldenEvalCase) -> str:
    if case.case_id in _DETERMINISTIC_RESPONSES:
        return _DETERMINISTIC_RESPONSES[case.case_id]
    if case.expected_substrings:
        return " ".join(case.expected_substrings)
    return "ok"


async def _deterministic_executor(case: GoldenEvalCase, trial_idx: int) -> EvalTrialOutcome:
    output = _oracle_response_for_case(case)
    return EvalTrialOutcome(
        output_text=output,
        prompt_tokens=120,
        cached_tokens=96 if trial_idx > 0 else 0,
        completion_tokens=32,
        model_id="scripted-offline-v1",
        latency_ms=1.5,
    )


async def _run_gate(
    *,
    fixture_path: Path,
    trials: int,
    min_pass_at_1: float,
    min_pass_hat_k: float,
    live: bool,
) -> int:
    cases = load_golden_cases_jsonl(fixture_path)
    adapter: OpenAICompatibleChatAdapter | None = None
    try:
        if live:
            adapter = OpenAICompatibleChatAdapter(OpenAICompatibleConfig.from_env())
            runner = GoldenEvalRunner(chat_adapter=adapter)
        else:
            runner = GoldenEvalRunner(executor=_deterministic_executor)

        report = await runner.run(
            cases,
            trials_per_case=trials,
            min_pass_at_1=min_pass_at_1,
            min_pass_hat_k=min_pass_hat_k,
            max_total_cost_usd=Fraction(5, 100),
        )
    finally:
        if adapter is not None:
            await adapter.aclose()

    oracle_hits = sum(1 for c in cases if grade_golden_output(c, _oracle_response_for_case(c)))
    nop_hits = sum(1 for c in cases if grade_golden_output(c, ""))
    variant_hits = sum(
        1 for c in cases if grade_golden_output(c, _oracle_response_for_case(c).upper())
    )
    mutant_hits = sum(
        1
        for c in cases
        if grade_golden_output(
            c,
            f"{_oracle_response_for_case(c)} {' '.join(c.forbidden_substrings)}",
        )
    )
    denom = max(1, len(cases))
    probe_suite = run_four_verifier_probes(
        oracle_score=oracle_hits / denom,
        nop_score=nop_hits / denom,
        variant_score=variant_hits / denom,
        mutant_score=mutant_hits / denom,
    )

    try:
        fixture_label = str(fixture_path.resolve().relative_to(ROOT))
    except ValueError:
        fixture_label = str(fixture_path)

    summary = {
        "fixture": fixture_label,
        "mode": "live" if live else "deterministic_offline",
        "total_cases": report.total_cases,
        "trials_per_case": report.trials_per_case,
        "mean_pass_at_1": report.mean_pass_at_1,
        "mean_pass_at_k": report.mean_pass_at_k,
        "mean_pass_hat_k": report.mean_pass_hat_k,
        "prompt_cache_hit_ratio": report.prompt_cache_hit_ratio,
        "total_cost_usd": report.total_cost_usd_float,
        "verifier_probes_healthy": probe_suite.probes_healthy,
        "gate_passed": report.gate_passed and probe_suite.probes_healthy,
        "gate_failures": list(report.gate_failures),
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if summary["gate_passed"] else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Run MeowAI domain-agnostic CI eval-gate.")
    parser.add_argument("--fixture", type=Path, default=DEFAULT_FIXTURE)
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--min-pass-at-1", type=float, default=0.9)
    parser.add_argument("--min-pass-hat-k", type=float, default=0.8)
    parser.add_argument("--live", action="store_true", help="Use live OpenAI-compatible adapter from env")
    args = parser.parse_args()
    return asyncio.run(
        _run_gate(
            fixture_path=args.fixture,
            trials=args.trials,
            min_pass_at_1=args.min_pass_at_1,
            min_pass_hat_k=args.min_pass_hat_k,
            live=args.live,
        )
    )


if __name__ == "__main__":
    raise SystemExit(main())
