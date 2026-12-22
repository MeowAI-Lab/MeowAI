"""Wave 2 (W2-04): HTTP security negative tests for MeowGate."""

from __future__ import annotations

from fastapi.testclient import TestClient

from meowgate.surfaces.app import create_app
from meowgate.surfaces.rest_and_a2a import DEFAULT_DEV_GATE_ADMIN_TOKEN, issue_gate_bearer_token


def test_http_security_negative_host_auth_forged_bearer_and_kill_switch() -> None:
    app = create_app()
    user_tok = issue_gate_bearer_token(tenant_id="tenant_a", user_id="u1", roles=("engineer",))
    with TestClient(app) as client:
        # 1. Untrusted Host -> 403 DNS Rebinding Guard on API routes (health probes exempt for Kubelet Pod-IP)
        assert client.get("/.well-known/agent-card.json", headers={"Host": "evil.attacker.example"}).status_code == 403
        assert client.get("/healthz", headers={"Host": "10.244.0.15:8095"}).status_code == 200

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


def test_wave_b_metrics_and_tenant_rate_limit_429() -> None:
    app = create_app(rate_limit_rpm=2)
    with TestClient(app) as client:
        for _ in range(2):
            client.post("/v1/route", json={"text": "hello"}, headers={"X-Tenant-Id": "rl-g1"})
        throttled = client.post("/v1/route", json={"text": "hello"}, headers={"X-Tenant-Id": "rl-g1"})
        assert throttled.status_code == 429
        assert int(throttled.headers["retry-after"]) >= 1
        prom = client.get("/metrics")
        assert prom.status_code == 200
        assert "meow_kill_switch_active" in prom.text
        assert "meow_rate_limit_rejected_total" in prom.text
        # Legacy JSON alias requires Bearer auth
        assert client.get("/v1/metrics").status_code == 401
        user_tok = issue_gate_bearer_token(tenant_id="rl-g1", user_id="u1", roles=("engineer",))
        legacy = client.get("/v1/metrics", headers={"Authorization": f"Bearer {user_tok}"})
        assert legacy.status_code == 200
        assert "unit_economics" in legacy.json()


def test_wave_c_mcp_unauthenticated_401() -> None:
    app = create_app()
    with TestClient(app) as client:
        anon = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert anon.status_code == 401
        assert "www-authenticate" in anon.headers
        forged = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            headers={"Authorization": "Bearer unsigned-forged-token"},
        )
        assert forged.status_code == 401
