"""Wave 2 (W2-04): HTTP security negative tests for MeowHarness."""

from __future__ import annotations

from fastapi.testclient import TestClient

from meowharness.surfaces.app import create_app


def test_http_security_negative_host_auth_aud_and_kill_switch() -> None:
    app = create_app()
    with TestClient(app) as client:
        assert client.get("/healthz", headers={"Host": "evil.attacker.example"}).status_code == 403
        assert client.post("/v1/runs", json={"prompt": "hi"}).status_code in (401, 403)
        assert (
            client.post(
                "/v1/runs",
                json={"prompt": "hi"},
                headers={"Authorization": "Bearer bad-aud-token"},
            ).status_code
            in (401, 403)
        )
        assert client.post("/v1/admin/kill-switch", json={"level": "global_kill"}).status_code in (401, 403)
        assert (
            client.post(
                "/v1/admin/kill-switch",
                json={"level": "global_kill"},
                headers={"Authorization": "Bearer dev-eng-token"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/v1/admin/kill-switch",
                json={"level": "not_a_real_level"},
                headers={"Authorization": "Bearer dev-admin-token"},
            ).status_code
            in (400, 422)
        )
