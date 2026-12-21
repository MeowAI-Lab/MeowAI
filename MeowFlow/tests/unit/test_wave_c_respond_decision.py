"""Wave C (C-06) Tests: End-to-End 4th HITL Decision `respond` Skipping Tool Execution in MeowFlow."""

from __future__ import annotations

from fastapi.testclient import TestClient

from meowflow.transports.app import create_app


def test_c06_flow_respond_decision_skips_tool_and_returns_human_answer() -> None:
    """C-06: Resuming an interrupted MeowFlow run with `respond` returns human answer directly and skips execution."""
    app = create_app()
    auth = {"Authorization": "Bearer dev-sales-token"}
    with TestClient(app) as client:
        # 1. Start workflow that triggers approval_gate interrupt
        start = client.post(
            "/v1/runs",
            json={"query": "Please initiate requires_approval deployment ticket"},
            headers=auth,
        )
        assert start.status_code == 200
        run_data = start.json()
        assert run_data["status"] == "interrupted"
        run_id = run_data["run_id"]
        ticket_id = run_data["pending_interrupt"]["ticket_id"]

        # 2. Empty response_text MUST fail closed (403)
        empty_resp = client.post(
            f"/v1/runs/{run_id}/resume",
            json={"ticket_id": ticket_id, "decision": "respond", "response_text": "   "},
            headers=auth,
        )
        assert empty_resp.status_code == 403

        # 3. Valid `respond` decision completes run with exact human answer & skipped-tool trace
        ok_resp = client.post(
            f"/v1/runs/{run_id}/resume",
            json={
                "ticket_id": ticket_id,
                "decision": "respond",
                "response_text": "Operator verified manually: no automated mutation required.",
            },
            headers=auth,
        )
        assert ok_resp.status_code == 200
        resumed = ok_resp.json()
        assert resumed["status"] == "completed"
        assert resumed["answer"] == "Operator verified manually: no automated mutation required."
        assert "approval_gate:respond" in resumed["executed_nodes"]
        assert "execute:human_responded_skipped_tool" in resumed["executed_nodes"]
