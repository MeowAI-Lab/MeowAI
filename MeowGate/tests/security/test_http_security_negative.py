"""Wave 2 (W2-04): HTTP security negative tests for MeowGate."""

from __future__ import annotations

from fastapi.testclient import TestClient

from meowgate.surfaces.app import create_app
from meowgate.surfaces.rest_and_a2a import DEFAULT_DEV_GATE_ADMIN_TOKEN, issue_gate_bearer_token


def test_http_security_negative_host_auth_forged_bearer_and_kill_switch() -> None:
    app = create_app()
    user_tok = issue_gate_bearer_token(tenant_id="tenant_a", user_id="u1", roles=("engineer",))
    with TestClient(app) as client:
        # 1. Untrusted Host -> 403 DNS Rebinding Guard
        assert client.get("/healthz", headers={"Host": "evil.attacker.example"}).status_code == 403

        # 2. Anonymous or forged unsigned Bearer -> 401
        assert client.post("/v1/route", json={"text": "hello"}).status_code == 401
        assert (
            client.post(
                "/v1/route",
                json={"text": "hello"},
                headers={"Authorization": "Bearer tenant:t2:admin"},
            ).status_code
            == 401
        )

        # 3. Anonymous & non-admin kill-switch -> 401 / 403
        assert client.post("/v1/admin/kill-switch", json={"level": "global_kill"}).status_code == 401
        assert (
            client.post(
                "/v1/admin/kill-switch",
                json={"level": "global_kill"},
                headers={"Authorization": f"Bearer {user_tok}"},
            ).status_code
            == 403
        )

        # 4. Invalid kill-switch enum -> fail-closed 422
        assert (
            client.post(
                "/v1/admin/kill-switch",
                json={"level": "bogus_level"},
                headers={"Authorization": f"Bearer {DEFAULT_DEV_GATE_ADMIN_TOKEN}"},
            ).status_code
            == 422
        )
