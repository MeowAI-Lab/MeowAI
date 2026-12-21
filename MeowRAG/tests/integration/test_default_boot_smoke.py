"""Wave 2 (W2-04): Default boot smoke test for MeowRAG (zero injected fakes)."""

from __future__ import annotations

import httpx
import pytest
from meowcore.config_base import MeowBaseSettings

from meowrag.cli import build_parser
from meowrag.config import RAGSettings
from meowrag.transports.app import create_app
from meowrag.transports.auth import issue_dev_jwt
from meowrag.transports.container import ServiceContainer


@pytest.mark.regression
@pytest.mark.asyncio
async def test_default_boot_smoke_health_docker_host_and_cli() -> None:
    """Default ServiceContainer + create_app boots cleanly, accepts Docker service Host, and indexes/queries."""
    assert isinstance(RAGSettings(), MeowBaseSettings)
    container = await ServiceContainer.create_local_offline()
    app = create_app(container)
    token = issue_dev_jwt(tenant_id="tenant_smoke", user_id="u1", acl_roles=["public", "ops"])
    headers = {"Authorization": f"Bearer {token}"}

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://meowrag:8000"
        ) as client:
            # Docker inter-container Host header MUST NOT return 403 (W2-01)
            hz = await client.get("/healthz")
            assert hz.status_code == 200
            rz = await client.get("/readyz")
            assert rz.status_code == 200
            assert rz.json()["ready"] is True

            up = await client.post(
                "/v1/documents",
                json={
                    "doc_id": "smoke_1",
                    "title": "Smoke Guide",
                    "content": "# Smoke\nDefault boot smoke verified.",
                    "category": "ops",
                    "acl_roles": ["public"],
                },
                headers=headers,
            )
            assert up.status_code in (200, 202)
            q = await client.post(
                "/v1/query",
                json={"question": "What does Smoke Guide say?", "top_k": 3},
                headers=headers,
            )
            assert q.status_code == 200
            assert "run_id" in q.json()
    finally:
        await container.shutdown()

    # CLI option parsing smoke (--host / --port / --sqlite-path)
    ns = build_parser().parse_args(["serve", "--host", "0.0.0.0", "--port", "8000", "--sqlite-path", "/tmp/r.db"])
    assert ns.command == "serve"
    assert ns.host == "0.0.0.0"
    assert ns.port == 8000
    assert ns.sqlite_path == "/tmp/r.db"
