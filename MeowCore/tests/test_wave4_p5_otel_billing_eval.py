"""Wave 4 P5 unit tests: OTLP/HTTP Span Exporter, SQLite WAL FinOps Store, Golden Eval Runner."""

from __future__ import annotations

import json
from fractions import Fraction
from pathlib import Path

import httpx
import pytest

from meowcore import (
    BillingAttribution,
    BudgetExceededError,
    EvalTrialOutcome,
    GoldenEvalCase,
    GoldenEvalRunner,
    MeowTelemetryCollector,
    OtlpHttpSpanExporter,
    SqliteTeamFinOpsStore,
    TeamBudgetPolicy,
    load_golden_cases_jsonl,
)


@pytest.mark.asyncio
async def test_otlp_http_span_exporter_redacts_secrets_and_posts_v1_traces() -> None:
    captured: list[tuple[str, dict[str, str], dict[str, object]]] = []

    def _handler(req: httpx.Request) -> httpx.Response:
        captured.append(
            (str(req.url), dict(req.headers), json.loads(req.content.decode("utf-8")))
        )
        return httpx.Response(200, json={"partialSuccess": {}})

    collector = MeowTelemetryCollector(privacy_mode="metadata_only")
    trace = collector.start_trace(workflow_name="wf_export")
    collector.record_span(
        name="meow.llm.call",
        trace_id=trace.trace_id,
        kind="SERVER",
        status="OK",
        attributes={
            "api_key": "sk-secret-must-not-leak",
            "model": "gpt-4o-mini",
            "tokens": 120,
        },
    )

    exporter = OtlpHttpSpanExporter(
        endpoint="http://otel-collector:4318",
        service_name="meow-test",
        headers={"X-API-Key": "ingest-token"},
        transport=httpx.MockTransport(_handler),
    )
    res = await exporter.export_spans(collector.spans)
    assert res["exported"] == 1
    assert len(captured) == 1
    url, headers, body = captured[0]
    assert url == "http://otel-collector:4318/v1/traces"
    assert headers.get("x-api-key") == "ingest-token"
    assert "sk-secret-must-not-leak" not in json.dumps(body)


def test_sqlite_team_finops_store_persists_exact_fractions_and_enforces_budget(tmp_path: Path) -> None:
    db_file = tmp_path / "finops.db"
    attr = BillingAttribution(org_id="org-a", team_id="team-1", model_id="claude-sonnet-4-6")

    store1 = SqliteTeamFinOpsStore(db_file)
    try:
        store1.set_team_budget(
            TeamBudgetPolicy(
                org_id="org-a",
                team_id="team-1",
                monthly_hard_cap_usd=Fraction(1, 10),  # $0.10 cap
                soft_warn_ratio=Fraction(1, 2),
            )
        )
        # 10,000 uncached input ($0.03) + 2,000 output ($0.03) = $0.06 (>= 50% soft warn)
        entry, warn, downgrade = store1.record_llm_usage(
            attribution=attr,
            input_uncached_tokens=10_000,
            output_tokens=2_000,
            dedup_token="dedup-1",
        )
        assert entry is not None
        assert entry.cost_usd == Fraction(6, 100)
        assert warn is True
        assert downgrade == "gemini-2.5-pro"

        # Idempotent dedup retry does not double-charge
        dup_entry, _, _ = store1.record_llm_usage(
            attribution=attr,
            input_uncached_tokens=10_000,
            output_tokens=2_000,
            dedup_token="dedup-1",
        )
        assert dup_entry is not None
        assert store1.get_team_spend("org-a", "team-1") == Fraction(6, 100)
    finally:
        store1.close()

    # Reopen from disk — exact Fraction survives restart and blocks next $0.06 charge (> $0.10 cap)
    store2 = SqliteTeamFinOpsStore(db_file)
    try:
        assert store2.get_team_spend("org-a", "team-1") == Fraction(6, 100)
        with pytest.raises(BudgetExceededError):
            store2.record_llm_usage(
                attribution=attr,
                input_uncached_tokens=10_000,
                output_tokens=2_000,
                dedup_token="dedup-2",
            )
        report = store2.chargeback_report(org_id="org-a")
        assert report["total_usd_fraction"] == "3/50"
        assert report["entries_count"] == 1
    finally:
        store2.close()


@pytest.mark.asyncio
async def test_golden_eval_runner_computes_exact_pass_metrics_and_gates(tmp_path: Path) -> None:
    ds_file = tmp_path / "golden.jsonl"
    ds_file.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "case_id": "c1",
                        "prompt": "Return OK token",
                        "expected_substrings": ["ok"],
                        "forbidden_substrings": ["error"],
                    }
                ),
                json.dumps(
                    {
                        "case_id": "c2",
                        "prompt": "Return exact code",
                        "expected_substrings": ["200"],
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    cases = load_golden_cases_jsonl(ds_file)
    assert len(cases) == 2

    async def _exec(case: GoldenEvalCase, trial_idx: int) -> EvalTrialOutcome:
        if case.case_id == "c1":
            # Passes 3/3 trials
            return EvalTrialOutcome(
                output_text="Status: OK",
                prompt_tokens=1000,
                cached_tokens=800,
                completion_tokens=100,
                model_id="scripted-offline-v1",
                latency_ms=12.5,
            )
        # c2 passes 2/3 trials -> pass@1 = 0.6667, pass^3 = 0.0
        return EvalTrialOutcome(
            output_text="HTTP 200" if trial_idx < 2 else "HTTP 500",
            prompt_tokens=1000,
            cached_tokens=500,
            completion_tokens=100,
            model_id="scripted-offline-v1",
            latency_ms=15.0,
        )

    runner = GoldenEvalRunner(executor=_exec)
    report = await runner.run(cases, trials_per_case=3, min_pass_at_1=0.8, min_pass_hat_k=0.5)
    assert report.total_cases == 2
    assert report.mean_pass_at_1 == pytest.approx(0.8334, abs=1e-3)
    assert report.mean_pass_hat_k == 0.5
    assert report.prompt_cache_hit_ratio == 0.65
    assert report.gate_passed is True
    assert Fraction(report.total_cost_usd_fraction) > 0
