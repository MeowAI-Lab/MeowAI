"""Wave 2 (W2-04): HTTP security negative tests for MeowWiki."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from meowwiki.transports.app import create_wiki_only_app
from meowwiki.transports.auth import issue_dev_jwt
from meowwiki.wiki.service import WikiService


@pytest.mark.integration
@pytest.mark.asyncio
async def test_http_security_negative_auth_kill_switch_and_vault_traversal(tmp_path: Path) -> None:
    svc = await WikiService.create_standalone()
    app = create_wiki_only_app(svc, vault_export_root=tmp_path / "vault_root")
    user_tok = issue_dev_jwt(tenant_id="tenant_a", user_id="reader", acl_roles=["public"])
    admin_tok = issue_dev_jwt(tenant_id="tenant_a", user_id="admin_1", acl_roles=["public", "admin"])

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            # 1. K8s liveness probes (/healthz) allow Pod-IP Host, while API routes reject untrusted Host -> 403
            probe_host = await client.get("/healthz", headers={"Host": "10.244.0.15:8090"})
            assert probe_host.status_code == 200
            evil_host = await client.get("/.well-known/agent.json", headers={"Host": "evil.attacker.example"})
            assert evil_host.status_code == 403

            # 2. Anonymous source upload & kill-switch -> 401
            assert (
                await client.post(
                    "/v1/wiki/sources",
                    json={"source_id": "s1", "title": "x", "content": "y"},
                )
            ).status_code == 401
            assert (
                await client.post("/v1/admin/kill-switch", json={"level": "global_kill"})
            ).status_code == 401

            # 3. Non-admin kill-switch -> 403
            assert (
                await client.post(
                    "/v1/admin/kill-switch",
                    json={"level": "global_kill"},
                    headers={"Authorization": f"Bearer {user_tok}"},
                )
            ).status_code == 403

            # 4. Path traversal on vault export -> 400/403
            for bad_dir in ("../outside", "/tmp/evil_escape"):
                res = await client.post(
                    "/v1/wiki/export/obsidian-vault",
                    json={"vault_dir": bad_dir},
                    headers={"Authorization": f"Bearer {admin_tok}"},
                )
                assert res.status_code in (400, 403)

            # 5. Unknown kill-switch level -> fail-closed 422
            bad_ks = await client.post(
                "/v1/admin/kill-switch",
                json={"level": "unknown_ks_level"},
                headers={"Authorization": f"Bearer {admin_tok}"},
            )
            assert bad_ks.status_code in (400, 422)
    finally:
        await svc.shutdown()


@pytest.mark.integration
@pytest.mark.asyncio
async def test_wave_b_metrics_and_tenant_rate_limit_429() -> None:
    svc = await WikiService.create_standalone()
    app = create_wiki_only_app(svc, rate_limit_rpm=2)
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            for _ in range(2):
                await client.post("/v1/wiki/sources", json={"source_id": "s", "title": "t", "content": "c"}, headers={"X-Tenant-Id": "rl-w1"})
            throttled = await client.post("/v1/wiki/sources", json={"source_id": "s", "title": "t", "content": "c"}, headers={"X-Tenant-Id": "rl-w1"})
            assert throttled.status_code == 429
            assert int(throttled.headers["retry-after"]) >= 1
            metrics = await client.get("/metrics")
            assert metrics.status_code == 200
            assert "meow_kill_switch_active" in metrics.text
            assert "meow_rate_limit_rejected_total" in metrics.text
    finally:
        await svc.shutdown()


@pytest.mark.integration
@pytest.mark.asyncio
async def test_wave_c_mcp_unauthenticated_401() -> None:
    svc = await WikiService.create_standalone()
    app = create_wiki_only_app(svc)
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            anon = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            assert anon.status_code == 401
            assert "www-authenticate" in anon.headers
            forged = await client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                headers={"Authorization": "Bearer forged.invalid.jwt"},
            )
            assert forged.status_code == 401
    finally:
        await svc.shutdown()
