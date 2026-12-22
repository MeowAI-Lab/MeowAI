"""Wave C (C-06) Tests: End-to-End 4th HITL Decision `respond` Skipping Tool Execution in MeowHarness."""

from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient

from meowharness.core.loop import PureHarnessLoop
from meowharness.domain.errors import ToolResultEnvelope
from meowharness.domain.models import PermissionTier, Principal, ToolCall
from meowharness.domain.protocols import ToolSpec
from meowharness.surfaces.app import create_app
from meowharness.surfaces.service import _DeterministicLocalHarnessLLM


class _CountingRiskyTool:
    spec = ToolSpec(
        name="deploy_release",
        description="High-risk production release mutation",
        permission_tier=PermissionTier.L2_HIGH_RISK_WRITE,
        mutates_workspace=True,
        input_schema={
            "type": "object",
            "properties": {"release_id": {"type": "string"}},
            "required": ["release_id"],
            "additionalProperties": False,
        },
    )

    def __init__(self) -> None:
        self.side_effect_calls = 0

    async def execute(
        self,
        *,
        arguments: dict[str, Any],
        principal: Principal,
        idempotency_key: str | None = None,
    ) -> ToolResultEnvelope:
        del arguments, principal, idempotency_key
        self.side_effect_calls += 1
        return ToolResultEnvelope.success({"deployed": True})


@pytest.mark.asyncio
async def test_c06_harness_loop_respond_skips_risky_tool_with_zero_side_effects() -> None:
    """C-06: execute_governed_tool with human_response_override returns human reply and invokes tool 0 times."""
    loop = PureHarnessLoop(llm=_DeterministicLocalHarnessLLM())
    tool = _CountingRiskyTool()
    principal = Principal(tenant_id="t1", user_id="u1", roles=("engineer",), scopes=("read", "write"))
    call = ToolCall(call_id="c_resp_1", name="deploy_release", arguments={"release_id": "rel_1"})

    tr = await loop.execute_governed_tool(
        call,
        tool,
        principal,
        human_response_override="Human operator handled release out-of-band; skip tool.",
    )
    assert tr.is_error is False
    assert tool.side_effect_calls == 0
    assert tr.envelope.data["responded_by_human"] is True
    assert tr.envelope.data["tool_executed"] is False
    assert "skip tool" in tr.envelope.data["response_text"]


def test_c06_harness_rest_resume_respond_endpoint() -> None:
    """C-06: POST /v1/runs/{run_id}/resume enforces awaiting_approval, RBAC, SoD, ticket binding, and `respond`."""
    from meowharness.surfaces.service import MeowHarnessService

    svc = MeowHarnessService()
    app = create_app(svc)
    eng_auth = {"Authorization": "Bearer dev-eng-token"}
    admin_auth = {"Authorization": "Bearer dev-admin-token"}
    with TestClient(app) as client:
        start = client.post("/v1/runs", json={"prompt": "Inspect workspace"}, headers=eng_auth)
        assert start.status_code == 200
        run_id = start.json()["run_id"]

        # Register an awaiting_approval ticket initiated by eng_alice
        svc.register_pending_approval(
            run_id=run_id,
            tenant_id="tenant_default",
            initiator_id="eng_alice",
            ticket_id="tkt_1",
            action_digest="a" * 64,
            reason="L2 approval required",
        )

        # Initiator self-approval / non-approver role rejected
        self_bad = client.post(
            f"/v1/runs/{run_id}/resume",
            json={"ticket_id": "tkt_1", "decision": "respond", "response_text": "self"},
            headers=eng_auth,
        )
        assert self_bad.status_code == 403

        # Empty response_text rejected even for admin approver
        bad = client.post(
            f"/v1/runs/{run_id}/resume",
            json={"ticket_id": "tkt_1", "decision": "respond", "response_text": ""},
            headers=admin_auth,
        )
        assert bad.status_code == 403

        ok = client.post(
            f"/v1/runs/{run_id}/resume",
            json={
                "ticket_id": "tkt_1",
                "decision": "respond",
                "response_text": "Direct human response bypassing high-risk tool.",
                "action_digest": "a" * 64,
            },
            headers=admin_auth,
        )
        assert ok.status_code == 200
        assert ok.json()["answer"] == "Direct human response bypassing high-risk tool."
        assert ok.json()["status"] == "completed"
