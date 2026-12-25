"""Wave 5 Sidecar HTTP/MCP contract & MeowCore delegation verification tests for MeowGate."""

from __future__ import annotations

from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from meowcore.otel_exporter import OtlpHttpSpanExporter

from meowgate.domain.errors import TransientInfraError
from meowgate.domain.models import Principal
from meowgate.engines.sidecar.cheap_judge import CalibratedCheapJudge
from meowgate.surfaces.app import create_app
from meowgate.surfaces.mcp_server import create_stateless_mcp_server
from meowgate.surfaces.rest_and_a2a import (
    DEFAULT_DEV_GATE_ADMIN_TOKEN,
    DEFAULT_DEV_GATE_HMAC_SECRET,
    issue_gate_bearer_token,
)
from meowgate.surfaces.sidecar_sdk import build_default_sidecar


def test_sidecar_http_contracts_traceparent_and_release_bundle() -> None:
    sc = build_default_sidecar()
    bundle = sc.release_bundle(policy_sha256="abc123")
    assert bundle.service == "MeowGate" and bundle.policy_sha256 == "abc123"

    app = create_app(
        sc,
        auth_hmac_secret=DEFAULT_DEV_GATE_HMAC_SECRET,
        admin_bearer_token=DEFAULT_DEV_GATE_ADMIN_TOKEN,
    )
    token = issue_gate_bearer_token(
        tenant_id="tenant_sidecar",
        user_id="caller_flow",
        scopes=("route", "guard", "judge"),
        secret=DEFAULT_DEV_GATE_HMAC_SECRET,
    )
    tp = f"00-{'a' * 32}-{'b' * 16}-01"
    headers = {"Authorization": f"Bearer {token}", "traceparent": tp}

    with TestClient(app) as client:
        r_health = client.get("/v1/health")
        assert r_health.status_code == 200
        assert r_health.json()["release_bundle"]["service"] == "MeowGate"

        r_route = client.post("/v1/route", json={"text": "reset password"}, headers=headers)
        assert r_route.status_code == 200
        assert r_route.headers.get("traceparent", "").startswith(f"00-{'a' * 32}-")

        # Zero Token Passthrough: mismatched X-Audience must fail closed with HTTP 403!
        r_bad_aud = client.post(
            "/v1/route",
            json={"text": "reset password"},
            headers={**headers, "X-Audience": "meowflow"},
        )
        assert r_bad_aud.status_code == 403

        r_guard = client.post(
            "/v1/guard/action",
            json={
                "trusted_user_intent": "read config",
                "proposed_action": "read_file",
                "proposed_args": {"path": "README.md"},
                "risk_tier": "low",
            },
            headers=headers,
        )
        assert r_guard.status_code == 200
        assert r_guard.json()["blind_to_tool_output"] is True

        r_judge = client.post(
            "/v1/judge",
            json={
                "rubric": "Must include ok",
                "candidate_output": "ok",
            },
            headers=headers,
        )
        assert r_judge.status_code == 200
        assert r_judge.json()["reward_valid"] is True

        # Kill Switch backed by StandardKillSwitchController
        r_ks = client.post(
            "/v1/admin/kill-switch",
            json={"level": "degraded_read_only", "reason": "drill"},
            headers={"Authorization": f"Bearer {DEFAULT_DEV_GATE_ADMIN_TOKEN}"},
        )
        assert r_ks.status_code == 200
        assert r_ks.json()["force_human_fallback"] is True
        r_forced = client.post("/v1/route", json={"text": "reset password"}, headers=headers)
        assert r_forced.status_code == 200
        assert r_forced.json()["target"] == "human_review"

        r_ks_reset = client.post(
            "/v1/admin/kill-switch",
            json={"level": "normal", "reason": "clear"},
            headers={"Authorization": f"Bearer {DEFAULT_DEV_GATE_ADMIN_TOKEN}"},
        )
        assert r_ks_reset.status_code == 200
        assert r_ks_reset.json()["active"] is False


@pytest.mark.asyncio
async def test_meowgate_telemetry_otlp_export_bridge() -> None:
    sc = build_default_sidecar()
    # TailBasedSampler deterministically keeps ERROR / slow (>2000ms) spans at 100%
    sc.telemetry.record_span(operation_name="route", status="ERROR", duration_ms=2500.0)
    posted: list[dict[str, object]] = []

    async def _handler(req: httpx.Request) -> httpx.Response:
        posted.append({"url": str(req.url), "len": len(req.content)})
        return httpx.Response(200, json={"partialSuccess": {}})

    exporter = OtlpHttpSpanExporter(transport=httpx.MockTransport(_handler))
    res = await sc.telemetry.export_to_otlp(exporter)
    assert res["exported"] >= 1 and len(posted) == 1


@pytest.mark.asyncio
async def test_cheap_judge_marks_reward_invalid_on_infra_fault() -> None:
    class _FailingJudgeGw:
        async def invoke(self, **_kwargs: Any) -> Any:
            raise TransientInfraError("judge timeout", status_code=504)

    judge = CalibratedCheapJudge(gateway=_FailingJudgeGw())  # type: ignore[arg-type]
    verdict = await judge.judge(
        rubric="Must be accurate",
        candidate_output="answer",
        fail_soft_on_judge_error=True,
    )
    assert verdict.passed is False
    assert verdict.reward_valid is False


@pytest.mark.asyncio
async def test_mcp_sidecar_enforces_principal_and_executes_stdio() -> None:
    sc = build_default_sidecar()
    mcp_http = create_stateless_mcp_server(sc, allow_stdio_default=False)
    tools = await mcp_http.list_tools()
    tool_names = {t.name for t in tools}
    assert {"meowgate_route", "meowgate_guard_action", "meowgate_judge_output"}.issubset(tool_names)

    # Without HTTP principal context, fail-closed must reject invocation
    with pytest.raises(Exception):  # noqa: B017
        await mcp_http.call_tool("meowgate_route", {"text": "hello"})

    # Stdio mode allows local default principal
    mcp_stdio = create_stateless_mcp_server(sc, allow_stdio_default=True)
    res = await mcp_stdio.call_tool("meowgate_route", {"text": "workflow approval request"})
    assert res is not None
    dec, _ = await sc.pre_route(
        text="hello",
        principal=Principal(tenant_id="t1", user_id="u1"),
    )
    assert dec.target is not None
