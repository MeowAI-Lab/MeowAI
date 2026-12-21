"""Wave 2 (W2-04): HTTP security negative tests for MeowFlow."""

from __future__ import annotations

from fastapi.testclient import TestClient

from meowflow.transports.app import create_app


def test_http_security_negative_host_auth_aud_and_kill_switch() -> None:
    app = create_app()
    with TestClient(app) as client:
        # 1. Untrusted Host -> 403 DNS Rebinding Guard
        assert client.get("/healthz", headers={"Host": "evil.attacker.example"}).status_code == 403

        # 2. Anonymous run & wrong RFC 8707 audience -> 401/403
        assert client.post("/v1/runs", json={"query": "hi"}).status_code in (401, 403)
        assert (
            client.post(
                "/v1/runs",
                json={"query": "hi"},
                headers={"Authorization": "Bearer wrong-aud-token"},
            ).status_code
            in (401, 403)
        )

        # 3. Anonymous & non-admin kill-switch -> 401/403
        assert client.post("/v1/admin/kill-switch", json={"level": "global_kill"}).status_code in (401, 403)
        assert (
            client.post(
                "/v1/admin/kill-switch",
                json={"level": "global_kill"},
                headers={"Authorization": "Bearer dev-sales-token"},
            ).status_code
            == 403
        )

        # 4. Invalid kill-switch enum -> fail-closed 422
        assert (
            client.post(
                "/v1/admin/kill-switch",
                json={"level": "bogus_level"},
                headers={"Authorization": "Bearer dev-admin-token"},
            ).status_code
            in (400, 422)
        )
