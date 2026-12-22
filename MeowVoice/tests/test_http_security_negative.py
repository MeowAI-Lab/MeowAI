"""Wave 2 (W2-04): HTTP security negative tests for MeowVoice."""

from __future__ import annotations

from fastapi.testclient import TestClient

from meowvoice.api.app import create_app


def test_http_security_negative_kill_switch_and_telephony_webhook() -> None:
    app = create_app()
    with TestClient(app) as client:
        # 1. Anonymous & non-admin kill-switch -> 401 / 403
        assert client.post("/v1/admin/kill-switch", json={"level": "global_kill"}).status_code == 401
        assert (
            client.post(
                "/v1/admin/kill-switch",
                json={"level": "global_kill"},
                headers={"Authorization": "Bearer meowvoice-dev-token"},
            ).status_code
            == 403
        )

        # 2. Unknown kill-switch level -> fail-closed 422 (NEVER silently reset to normal!)
        bad = client.post(
            "/v1/admin/kill-switch",
            json={"level": "emergency_stop_invalid"},
            headers={"Authorization": "Bearer meowvoice-dev-admin-token"},
        )
        assert bad.status_code == 422

        # 3. Forged Twilio webhook signature -> 403
        bad_hook = client.post(
            "/v1/telephony/twilio/webhook",
            data={"CallSid": "CA_forged_1", "From": "+15550001111"},
            headers={"X-Twilio-Signature": "forged_invalid_sig"},
        )
        assert bad_hook.status_code == 403


def test_wave_b_metrics_and_tenant_rate_limit_429() -> None:
    app = create_app(rate_limit_rpm=2)
    hdrs = {"Authorization": "Bearer meowvoice-dev-token", "X-Tenant-Id": "rl-v1"}
    with TestClient(app) as client:
        for _ in range(2):
            assert client.get("/v1/sessions", headers=hdrs).status_code == 200
        throttled = client.get("/v1/sessions", headers=hdrs)
        assert throttled.status_code == 429
        assert int(throttled.headers["retry-after"]) >= 1
        metrics = client.get("/metrics")
        assert metrics.status_code == 200
        assert "meow_kill_switch_active" in metrics.text
        assert "meow_rate_limit_rejected_total" in metrics.text


def test_wave_c_mcp_unauthenticated_401() -> None:
    app = create_app()
    with TestClient(app) as client:
        anon = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert anon.status_code == 401
        assert "www-authenticate" in anon.headers
        forged = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            headers={"Authorization": "Bearer wrong-voice-token"},
        )
        assert forged.status_code == 401
