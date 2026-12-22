"""Wave 2 (W2-04): HTTP security negative tests for MeowFlow."""

from __future__ import annotations

from fastapi.testclient import TestClient

from meowflow.transports.app import create_app


def test_http_security_negative_host_auth_aud_and_kill_switch() -> None:
    app = create_app()
    with TestClient(app) as client:
        # 1. Untrusted Host -> 403 DNS Rebinding Guard on API routes (health probes exempt for Kubelet Pod-IP)
        assert client.get("/.well-known/agent-card.json", headers={"Host": "evil.attacker.example"}).status_code == 403
        assert client.get("/healthz", headers={"Host": "10.244.0.15:8010"}).status_code == 200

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


def test_wave_b_metrics_and_tenant_rate_limit_429() -> None:
    app = create_app(rate_limit_rpm=2)
    with TestClient(app) as client:
        for _ in range(2):
            client.post("/v1/runs", json={"query": "q"}, headers={"X-Tenant-Id": "rl-f1"})
        throttled = client.post("/v1/runs", json={"query": "q"}, headers={"X-Tenant-Id": "rl-f1"})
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
            headers={"Authorization": "Bearer invalid-token"},
        )
        assert forged.status_code == 401
        wrong_aud = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            headers={"Authorization": "Bearer wrong-aud-token"},
        )
        assert wrong_aud.status_code == 403
