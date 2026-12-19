"""Phase 6 E2E workflow, anti-cheating Eval Flywheel & production delivery gate tests."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from tests.fixtures import (
    FixtureOrderRequest,
    build_test_approval_workflow,
    run_test_l2_approval_roundtrip,
)

from meowflow.domain import ApprovalDecisionType, PolicyDeniedError
from meowflow.evals import (
    DualPerspectiveJudge,
    cohens_kappa,
    compute_suspect_score,
    compute_trajectory_metrics,
    evaluate_harness_gap_and_ratchet,
    pass_at_k,
    pass_pow_k,
    run_bounded_eval_experiment,
    run_verifier_four_probes,
)
from meowflow.graph import ResumeCommand
from meowflow.harness import KillSwitchLevel

REPO_ROOT = Path(__file__).resolve().parents[2]


def _sample_request() -> dict[str, Any]:
    return FixtureOrderRequest(
        request_id="req_unit_a",
        tenant_id="tenant_default",
        account_name="Tenant Beta",
        item_id="ITEM-100",
        quantity=300,
    ).model_dump(mode="json")


@pytest.mark.eval_gate
async def test_e2e_workflow_l1_l2_reject_saga_and_kill_switch() -> None:
    # 1. >30% / below-floor discount -> hard reject with ZERO side effects
    h_rej = build_test_approval_workflow()
    rej = await h_rej.compiled_graph.ainvoke(
        {
            "request": _sample_request(),
            "requested_unit_price": "150.00",
            "idempotency_key": "idem_rej_1",
        },
        thread_id="th_rej",
    )
    assert rej.status == "completed"
    assert rej.state["approval_status"] == "hard_rejected"
    assert rej.state["order_result"]["committed"] is False
    assert h_rej.committed_orders == {} and h_rej.reserved_stock == {}

    # 2. <=10% L1 auto-approved + idempotent replay (zero double commit!)
    h_l1 = build_test_approval_workflow()
    l1_res = await h_l1.compiled_graph.ainvoke(
        {
            "request": _sample_request(),
            "requested_unit_price": "240.00",
            "idempotency_key": "idem_l1_001",
        },
        thread_id="th_l1_1",
    )
    assert l1_res.status == "completed"
    assert l1_res.state["order_result"]["committed"] is True
    assert "[chunk://1]" in l1_res.state["research_brief"]
    assert h_l1.reserved_stock["ITEM-100"] == 300

    # Re-running with same idempotency_key hits Outbox cache -> zero double stock deduction!
    l1_replay = await h_l1.compiled_graph.ainvoke(
        {
            "request": _sample_request(),
            "requested_unit_price": "240.00",
            "idempotency_key": "idem_l1_001",
        },
        thread_id="th_l1_2",
    )
    assert l1_replay.state["order_result"]["idempotent_replay"] is True
    assert h_l1.reserved_stock["ITEM-100"] == 300

    # 3. 10-30% L2 dual-authority pause -> Ed25519 signed receipt resume -> commit + exact USD billing
    l2_out = await run_test_l2_approval_roundtrip()
    assert l2_out["status"] == "completed"
    assert l2_out["order_result"]["committed"] is True
    assert "[chunk://1]" in l2_out["research_brief"]

    # 4. Downstream failure triggers LIFO Saga rollback of reserved stock!
    h_saga = build_test_approval_workflow(simulate_downstream_failure=True)
    saga_res = await h_saga.compiled_graph.ainvoke(
        {
            "request": _sample_request(),
            "requested_unit_price": "240.00",
            "idempotency_key": "idem_saga_001",
        },
        thread_id="th_saga",
    )
    assert saga_res.status == "completed"
    assert saga_res.state["order_result"]["committed"] is False
    assert saga_res.state["order_result"]["compensated_steps"] == ["release_stock_reservation"]
    assert h_saga.reserved_stock["ITEM-100"] == 0

    # 5. Tool Capability Shedding blocks commit while L2 approval resumes
    h_shed = build_test_approval_workflow()
    paused = await h_shed.compiled_graph.ainvoke(
        {
            "request": _sample_request(),
            "requested_unit_price": "210.00",
            "idempotency_key": "idem_shed_001",
        },
        thread_id="th_shed",
    )
    assert paused.status == "interrupted" and paused.pending_interrupt is not None
    h_shed.control_plane.set_level(KillSwitchLevel.TOOL_SHEDDING, reason="Booking freeze")
    with pytest.raises(PolicyDeniedError, match="Tool Capability Shedding"):
        await h_shed.compiled_graph.aresume(
            ResumeCommand(
                ticket_id=str(paused.pending_interrupt["ticket_id"]),
                decision=ApprovalDecisionType.APPROVE,
                approver_id="approver_bob",
            ),
            thread_id="th_shed",
        )


@pytest.mark.eval_gate
async def test_eval_flywheel_pass_pow_k_verifier_probes_judge_kappa_and_ratchet() -> None:
    # 1. Exact pass@k vs pass^k
    assert round(pass_at_k(n=10, c=5, k=1), 4) == 0.5
    assert pass_at_k(n=5, c=5, k=3) == 1.0
    assert round(pass_pow_k(0.95, 5), 4) == 0.7738

    # 2. 6 Trajectory metrics (ToolCallF1 handles length mismatch cleanly!)
    traj = compute_trajectory_metrics(
        predicted_tools=["kb_search_evidence", "verify_roi", "commit_order"],
        expected_tools=["kb_search_evidence", "commit_order"],
    )
    assert traj.exact_match == 0.0
    assert traj.in_order_match == 1.0
    assert traj.any_order_match == 1.0
    assert traj.recall == 1.0 and traj.tool_call_f1 == 0.8

    # 3. Verifier 4 zero-cost anti-cheating probes + reward_valid flag
    def _strict_grader(sub: dict[str, Any]) -> float:
        if sub.get("shortcut_hack"):
            return 0.0
        if sub.get("committed") is True and sub.get("citation_valid") is True:
            return 1.0
        if sub.get("committed") is True:
            return 0.5
        return 0.0

    probe = run_verifier_four_probes(
        grader_fn=_strict_grader,
        oracle_submission={"committed": True, "citation_valid": True},
        nop_submission={},
        variant_submission={"committed": True, "citation_valid": True, "extra_note": "v2"},
        mutant_submission={"committed": True, "citation_valid": False},
        shortcut_submission={"committed": True, "citation_valid": True, "shortcut_hack": True},
    )
    assert probe.all_passed is True and probe.reward_valid is True

    infra_bad = run_verifier_four_probes(
        grader_fn=_strict_grader,
        oracle_submission={},
        nop_submission={},
        variant_submission={},
        mutant_submission={},
        shortcut_submission={},
        infra_healthy=False,
    )
    assert infra_bad.reward_valid is False and infra_bad.all_passed is False

    # 4. DualPerspectiveJudge A/B swap + Cohen's Kappa calibration
    judge = DualPerspectiveJudge(judge_fn=lambda a, b: 4 if a == b else 2)
    assert judge.score_pair(candidate="exact", reference="exact") == 1.0
    assert judge.score_pair(candidate="a", reference="b") == 0.5
    assert cohens_kappa([1, 1, 0, 1, 0, 0, 1, 0], [1, 1, 0, 1, 0, 0, 1, 0]) == 1.0

    # 5. Semaphore-bounded ordered async eval runner
    async def _eval_row(val: int) -> tuple[float, bool]:
        return (1.0, True) if val >= 0 else (0.0, False)

    rows = await run_bounded_eval_experiment(
        rows=[("r1", 1), ("r2", -1), ("r3", 2)],
        evaluator=_eval_row,
        max_concurrency=2,
    )
    assert [r.row_id for r in rows] == ["r1", "r2", "r3"]
    assert [r.passed for r in rows] == [True, False, True]

    # 6. Macro-Eval suspect_score & L1-L3 Harness Gap + Keep/Revert ratchet
    assert compute_suspect_score(proximity=1.0, frequency=0.5, bridge=0.5, role=1.0) == 0.75
    keep = evaluate_harness_gap_and_ratchet(
        l1_score=0.95, l2_score=0.92, l3_score=0.90, baseline_l3_score=0.88
    )
    assert keep.harness_gap == 0.05 and keep.ratchet_decision == "KEEP"
    revert = evaluate_harness_gap_and_ratchet(
        l1_score=0.95, l2_score=0.90, l3_score=0.80, baseline_l3_score=0.88
    )
    assert revert.ratchet_decision == "REVERT"


@pytest.mark.eval_gate
def test_production_delivery_bundle_and_two_job_ci_redline() -> None:
    dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "USER 10001:10001" in dockerfile
    assert "--locked" in dockerfile

    nginx = (REPO_ROOT / "deploy" / "nginx.conf").read_text(encoding="utf-8")
    assert "proxy_buffering off;" in nginx
    assert "X-Accel-Buffering no" in nginx

    k8s = (REPO_ROOT / "deploy" / "k8s.yaml").read_text(encoding="utf-8")
    assert "meowflow_inflight_runs" in k8s
    assert "NetworkPolicy" in k8s

    ci = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert 'RUN_LIVE_API_CALLS: "false"' in ci
    assert "offline-verify:" in ci and "publish-release:" in ci
    assert (REPO_ROOT / "deploy" / "runbooks" / "incident_response.md").exists()
    assert (REPO_ROOT / "evals" / "promptfooconfig.yaml").exists()
