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
            == 403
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

        # 3. Anonymous or wrong SCIM offboard token -> 403
        assert client.post("/v1/scim/users/usr_1/offboard").status_code == 403
        assert (
            client.post(
                "/v1/scim/users/usr_1/offboard",
                headers={"Authorization": "Bearer wrong-scim"},
            ).status_code
            == 403
        )
