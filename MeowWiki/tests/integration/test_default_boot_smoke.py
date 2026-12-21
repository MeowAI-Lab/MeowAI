"""Wave 2 (W2-04): Default boot smoke test for MeowWiki (zero injected fakes)."""

from __future__ import annotations

import httpx
import pytest
from meowcore.config_base import MeowBaseSettings

from meowwiki.config import WikiSettings
from meowwiki.transports.app import create_wiki_only_app
from meowwiki.transports.auth import issue_dev_jwt
from meowwiki.wiki.service import WikiService


@pytest.mark.integration
@pytest.mark.asyncio
async def test_default_boot_smoke_health_docker_host_and_ingest_query() -> None:
    assert isinstance(WikiSettings(), MeowBaseSettings)
    svc = await WikiService.create_standalone()
    app = create_wiki_only_app(svc)
    tok = issue_dev_jwt(
        tenant_id="tenant_smoke",
        user_id="editor",
        acl_roles=["public", "engineer", "admin"],
    )
    headers = {"Authorization": f"Bearer {tok}"}

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://meowwiki:8020"
        ) as client:
            hz = await client.get("/healthz")
            assert hz.status_code == 200
            rz = await client.get("/readyz")
            assert rz.status_code == 200
            assert rz.json()["ready"] is True

            ing = await client.post(
                "/v1/wiki/sources",
                json={
                    "source_id": "src_smoke_1",
                    "title": "Smoke Spec",
                    "content": "# Smoke Spec\nStandard smoke entity content.",
                    "category": "spec",
                    "acl_roles": ["public"],
                    "auto_compile": True,
                },
                headers=headers,
            )
            assert ing.status_code == 201
            q = await client.post(
                "/v1/wiki/query",
                json={"question": "Smoke Spec"},
                headers=headers,
            )
            assert q.status_code == 200
    finally:
        await svc.shutdown()
