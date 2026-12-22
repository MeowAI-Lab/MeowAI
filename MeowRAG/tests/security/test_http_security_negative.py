"""Wave 2 (W2-04): HTTP security negative tests for MeowRAG."""

from __future__ import annotations

import httpx
import pytest

from meowrag.transports.app import create_app
from meowrag.transports.auth import issue_dev_jwt
from meowrag.transports.container import ServiceContainer


@pytest.mark.regression
@pytest.mark.asyncio
async def test_http_security_negative_auth_idor_host_and_kill_switch() -> None:
    container = await ServiceContainer.create_local_offline()
    app = create_app(container)
    user_a_tok = issue_dev_jwt(tenant_id="tenant_a", user_id="alice", acl_roles=["public"])
    user_b_tok = issue_dev_jwt(tenant_id="tenant_b", user_id="bob", acl_roles=["public"])
    admin_tok = issue_dev_jwt(tenant_id="tenant_a", user_id="ops_admin", acl_roles=["public", "admin"])

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            # 1. Untrusted Host header -> 403 DNS Rebinding Guard on API routes (/healthz exempt for K8s Pod-IP probes)
            pod_health = await client.get("/healthz", headers={"Host": "10.244.0.15:8000"})
            assert pod_health.status_code == 200
            evil_host = await client.get("/v1/documents", headers={"Host": "evil.attacker.example"})
            assert evil_host.status_code == 403

            # 2. Anonymous protected query -> 401
            anon_q = await client.post("/v1/query", json={"question": "secret?"})
            assert anon_q.status_code == 401

            # 3. Anonymous & non-admin kill-switch -> 401 / 403
            anon_ks = await client.post("/v1/admin/kill-switch", json={"level": "global_kill"})
            assert anon_ks.status_code == 401
            non_admin_ks = await client.post(
                "/v1/admin/kill-switch",
                json={"level": "global_kill"},
                headers={"Authorization": f"Bearer {user_a_tok}"},
            )
            assert non_admin_ks.status_code == 403

            # 4. Unknown kill-switch level -> fail-closed 422
            bad_ks = await client.post(
                "/v1/admin/kill-switch",
                json={"level": "emergency_stop_unknown"},
                headers={"Authorization": f"Bearer {admin_tok}"},
            )
            assert bad_ks.status_code in (400, 422)

            # 5. Cross-tenant run replay IDOR -> 403/404
            qa = await client.post(
                "/v1/query",
                json={"question": "hello"},
                headers={"Authorization": f"Bearer {user_a_tok}"},
            )
            run_id = qa.json()["run_id"]
            idor = await client.get(
                f"/v1/runs/{run_id}/events",
                headers={"Authorization": f"Bearer {user_b_tok}"},
            )
            assert idor.status_code in (403, 404)
    finally:
        await container.shutdown()


@pytest.mark.regression
@pytest.mark.asyncio
async def test_wave_b_metrics_and_tenant_rate_limit_429() -> None:
    container = await ServiceContainer.create_local_offline()
    app = create_app(container, rate_limit_rpm=2)
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            for _ in range(2):
                r = await client.post("/v1/query", json={"question": "q"}, headers={"X-Tenant-Id": "rl-t1"})
                assert r.status_code == 401
            throttled = await client.post("/v1/query", json={"question": "q"}, headers={"X-Tenant-Id": "rl-t1"})
            assert throttled.status_code == 429
            assert int(throttled.headers["retry-after"]) >= 1
            metrics = await client.get("/metrics")
            assert metrics.status_code == 200
            assert "meow_kill_switch_active" in metrics.text
            assert "meow_rate_limit_rejected_total" in metrics.text
    finally:
        await container.shutdown()
