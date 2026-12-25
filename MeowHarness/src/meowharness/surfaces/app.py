"""Unified FastAPI + FastMCP ASGI app sharing one lifespan & pure-ASGI DNS Rebinding Guard."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from meowcore.config_base import resolve_allowed_hosts
from meowcore.http_ops import (
    DnsRebindingGuardMiddleware,
    MCPBearerAuthMiddleware,
    install_standard_http_governance,
)
from meowcore.protocol import StreamingBodyLimitMiddleware

from meowharness.config import HarnessSettings
from meowharness.surfaces.mcp_server import build_mcp_server
from meowharness.surfaces.rest_sse import build_rest_router
from meowharness.surfaces.service import MeowHarnessService

__all__ = ["DnsRebindingGuardMiddleware", "create_app"]


def create_app(
    service: MeowHarnessService | None = None,
    *,
    allowed_hosts: frozenset[str] | None = None,
    rate_limit_rpm: int | None = None,
    settings: HarnessSettings | None = None,
    max_body_bytes: int = 2_000_000,
) -> FastAPI:
    resolved_settings = settings or (service.settings if service is not None else HarnessSettings())
    svc = service or MeowHarnessService(settings=resolved_settings)
    effective_hosts = (
        allowed_hosts if allowed_hosts is not None else resolve_allowed_hosts("meowharness")
    )
    mcp = build_mcp_server(svc, stdio_mode=False)
    mcp_app = mcp.http_app(path="/")

    @asynccontextmanager
    async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
        del app
        async with mcp_app.lifespan(mcp_app):
            yield
        await svc.aclose()

    app = FastAPI(title="MeowHarness Pure-Harness Service", version="0.1.0", lifespan=_lifespan)
    app.add_middleware(StreamingBodyLimitMiddleware, max_body_bytes=max_body_bytes)
    app.add_middleware(
        MCPBearerAuthMiddleware,
        verifier=svc.oauth.verify,
        require_auth=True,
    )
    app.include_router(build_rest_router(svc))
    app.mount("/mcp", mcp_app)
    install_standard_http_governance(
        app,
        service_name="MeowHarness",
        max_requests_per_minute=rate_limit_rpm,
        redis_url=resolved_settings.redis_url,
        kill_switch_provider=lambda: svc.control_plane.level.value,
        environment=svc.environment,
        allowed_hosts=effective_hosts,
    )
    return app
