"""Dual-mode (End-to-End + Atomic Component) contract tests across MeowGate SDK, REST, MCP & CLI."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from meowcore.http_ops import MCP_PRINCIPAL_CTX

import meowgate
from meowgate import (
    BlindToolOutputGatekeeper,
    CalibratedCheapJudge,
    DualTrackBatchEngine,
    MeowGateSidecar,
    Principal,
    SevenStagePreRouter,
    System1DecisionClient,
    ZeroLlmComplianceEngine,
    build_default_sidecar,
    create_app,
    create_stateless_mcp_server,
)
from meowgate.cli import main as cli_main
from meowgate.surfaces.rest_and_a2a import issue_gate_bearer_token


def _principal() -> Principal:
    return Principal(tenant_id="tenant_dual", user_id="u_dual", roles=("engineer",), scopes=("read", "write"))


@pytest.mark.asyncio
async def test_meowgate_sdk_top_level_exports_and_pipeline() -> None:
    assert meowgate.__version__ == "0.1.0"
    assert all(
        cls is not None
        for cls in (
            MeowGateSidecar,
            SevenStagePreRouter,
            ZeroLlmComplianceEngine,
            BlindToolOutputGatekeeper,
            CalibratedCheapJudge,
            DualTrackBatchEngine,
            System1DecisionClient,
        )
    )
    sc = build_default_sidecar()
    try:
        out, tp = await sc.run_pipeline(
            text="Check policy status for standard procurement request",
            principal=_principal(),
            decision_options=["approve", "escalate"],
            rubric="Check clarity",
        )
        assert tp.startswith("00-")
        assert out["status"] in ("completed", "rejected_by_judge")
        assert out["stages_executed"] == ["guard_ingress", "pre_route", "decide_system1", "judge_output"]
        assert out["decision"] is not None
        assert out["judge"] is not None
    finally:
        await sc.aclose()


@pytest.mark.asyncio
async def test_meowgate_rest_dual_mode_endpoints_and_auth() -> None:
    sc = build_default_sidecar()
    app = create_app(sc)
    tok = issue_gate_bearer_token(tenant_id="tenant_dual", user_id="u_dual")
    headers = {"Authorization": f"Bearer {tok}"}

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://localhost") as client:
        # Unauthenticated fails closed with 401
        r_unauth = await client.post("/v1/pipeline", json={"text": "hello"})
        assert r_unauth.status_code == 401

        # End-to-end /v1/pipeline
        r_pipe = await client.post(
            "/v1/pipeline",
            headers=headers,
            json={
                "text": "Classify incoming support ticket",
                "decision_options": ["faq", "escalate"],
                "rubric": "Verify routing clarity",
            },
        )
        assert r_pipe.status_code == 200
        body = r_pipe.json()
        assert body["stages_executed"] == ["guard_ingress", "pre_route", "decide_system1", "judge_output"]
        assert "traceparent" in r_pipe.headers

        # Atomic /v1/decide
        r_dec = await client.post(
            "/v1/decide",
            headers=headers,
            json={"text": "Need billing receipt", "options": ["billing", "support"]},
        )
        assert r_dec.status_code == 200
        assert "label" in r_dec.json()

        # Atomic /v1/batches/online
        r_on = await client.post(
            "/v1/batches/online",
            headers=headers,
            json={
                "run_id": "rb_1",
                "items": [{"item_id": "i1", "payload": {"text": "Check status"}}],
            },
        )
        assert r_on.status_code == 200
        assert r_on.json()["succeeded"] == 1

        # Atomic /v1/batches/advise
        r_adv = await client.post(
            "/v1/batches/advise",
            headers=headers,
            json={
                "item_count": 500,
                "shared_prefix_tokens": 3000,
                "per_item_dynamic_tokens": 300,
                "per_item_output_tokens": 150,
                "sla_hours": 24.0,
            },
        )
        assert r_adv.status_code == 200
        assert r_adv.json()["recommended_track"] in ("offline_batch_50pct", "online_cached_micro_batch")
    await sc.aclose()


@pytest.mark.asyncio
async def test_meowgate_mcp_dual_mode_tools() -> None:
    sc = build_default_sidecar()
    mcp = create_stateless_mcp_server(sc, allow_stdio_default=False)
    tools = await mcp.list_tools()
    tool_names = {t.name for t in tools}
    assert {
        "meowgate_run_pipeline",
        "meowgate_route",
        "meowgate_extract_compliance",
        "meowgate_guard_ingress",
        "meowgate_guard_action",
        "meowgate_judge_output",
        "meowgate_decide",
        "meowgate_batch_cost_advisor",
        "meowgate_submit_batch",
        "meowgate_get_batch_results",
    }.issubset(tool_names)

    tok = MCP_PRINCIPAL_CTX.set(_principal())
    try:
        res_pipe = await mcp.call_tool("meowgate_run_pipeline", {"text": "Check status", "decision_options": ["a", "b"]})
        pipe_data: dict[str, Any] = res_pipe.structured_content or {}
        assert "stages_executed" in pipe_data

        res_ing = await mcp.call_tool("meowgate_guard_ingress", {"text": "Clean enterprise query"})
        assert (res_ing.structured_content or {})["verdict"]["action"] == "allow"

        res_dec = await mcp.call_tool("meowgate_decide", {"text": "Reset password", "options": ["auth", "other"]})
        assert "label" in (res_dec.structured_content or {})["verdict"]

        res_sub = await mcp.call_tool(
            "meowgate_submit_batch",
            {"batch_id": "b_mcp_1", "items": [{"item_id": "m1", "payload": {"text": "hello"}}]},
        )
        assert (res_sub.structured_content or {})["batch_id"] == "b_mcp_1"

        res_get = await mcp.call_tool("meowgate_get_batch_results", {"batch_id": "b_mcp_1"})
        assert (res_get.structured_content or {})["batch_id"] == "b_mcp_1"
    finally:
        MCP_PRINCIPAL_CTX.reset(tok)
        await sc.aclose()


def test_meowgate_cli_dual_mode_commands(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["pipeline", "Routine operational status check"]) == 0
    out_p = json.loads(capsys.readouterr().out)
    assert out_p["status"] == "completed"

    assert cli_main(["guard", "ingress", "Normal request"]) == 0
    out_g = json.loads(capsys.readouterr().out)
    assert out_g["verdict"]["action"] == "allow"

    assert (
        cli_main(
            [
                "guard",
                "action",
                "--intent",
                "Read status",
                "--action",
                "read_status",
                "--args",
                "{}",
                "--risk-tier",
                "low",
            ]
        )
        == 0
    )
    capsys.readouterr()

    assert cli_main(["decide", "Need refund status", "--options", "refund,general"]) == 0
    out_d = json.loads(capsys.readouterr().out)
    assert "label" in out_d["verdict"]

    assert cli_main(["batch", "advise", "--items", "200"]) == 0
    out_b = json.loads(capsys.readouterr().out)
    assert "recommended_track" in out_b

    # Extraction compliance command works offline
    rc_ext = cli_main(["extract", "Vendor: ExampleCorp\nPayment Terms: 30 days\nTotal: 1000.00"])
    out_e = json.loads(capsys.readouterr().out)
    assert rc_ext in (0, 1) and "verdict" in out_e
