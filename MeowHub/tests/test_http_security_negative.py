"""Wave 2 (W2-04): HTTP security negative tests for MeowHub."""

from __future__ import annotations

from fastapi.testclient import TestClient

from meowhub.api.control_app import create_control_app


def test_http_security_negative_kill_switch_and_scim() -> None:
    app = create_control_app()
    with TestClient(app) as client:
        # 1. Anonymous & invalid-token kill-switch -> 401 / 403
        assert client.post("/v1/admin/kill-switch", json={"level": "global_kill"}).status_code == 401
        assert (
            client.post(
                "/v1/admin/kill-switch",
                json={"level": "global_kill"},
                headers={"Authorization": "Bearer wrong-token"},
            ).status_code
            in (401, 403)
        )

        # 2. Unknown kill-switch level -> fail-closed 422
        assert (
            client.post(
                "/v1/admin/kill-switch",
                json={"level": "emergency_stop_unknown"},
                headers={"Authorization": "Bearer meowhub-dev-admin-token"},
            ).status_code
            == 422
        )

        # 3. Anonymous or wrong SCIM offboard token -> 401 / 403
        assert client.post("/v1/scim/users/usr_1/offboard").status_code == 401
        assert (
            client.post(
                "/v1/scim/users/usr_1/offboard",
                headers={"Authorization": "Bearer wrong-scim"},
            ).status_code
            == 403
        )


def test_wave_b_metrics_and_tenant_rate_limit_429() -> None:
    app = create_control_app(rate_limit_rpm=2)
    adm = {"Authorization": "Bearer meowhub-dev-admin-token", "X-Tenant-Id": "rl-h1"}
    with TestClient(app) as client:
        for _ in range(2):
            assert client.get("/v1/sessions", headers=adm).status_code == 200
        throttled = client.get("/v1/sessions", headers=adm)
        assert throttled.status_code == 429
        assert int(throttled.headers["retry-after"]) >= 1
        metrics = client.get("/metrics")
        assert metrics.status_code == 200
        assert "meow_kill_switch_active" in metrics.text
        assert "meow_rate_limit_rejected_total" in metrics.text


def test_wave_c_mcp_unauthenticated_401() -> None:
    app = create_control_app()
    with TestClient(app) as client:
        anon = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert anon.status_code == 401
        assert "www-authenticate" in anon.headers
        forged = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            headers={"Authorization": "Bearer wrong-hub-token"},
        )
        assert forged.status_code == 401
