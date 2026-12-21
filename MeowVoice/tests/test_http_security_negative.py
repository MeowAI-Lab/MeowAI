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
