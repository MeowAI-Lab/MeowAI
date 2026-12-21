"""Unified FastAPI + FastMCP ASGI app sharing one lifespan & DNS Rebinding Guard."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request, Response
from meowcore.config_base import resolve_allowed_hosts
from meowcore.http_ops import MCPBearerAuthMiddleware, install_standard_http_governance
from starlette.middleware.base import BaseHTTPMiddleware

from meowharness.surfaces.mcp_server import build_mcp_server
from meowharness.surfaces.rest_sse import build_rest_router
from meowharness.surfaces.service import MeowHarnessService


class DnsRebindingGuardMiddleware(BaseHTTPMiddleware):
    def __init__(self, app: Any, allowed_hosts: frozenset[str]) -> None:
        super().__init__(app)
        self._allowed = allowed_hosts

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        host = request.headers.get("host", "").split(":")[0].strip().lower()
        if host and host not in self._allowed:
            return Response(content=f"Forbidden Host '{host}'", status_code=403)
        resp: Response = await call_next(request)
        return resp


def create_app(
    service: MeowHarnessService | None = None,
    *,
    allowed_hosts: frozenset[str] | None = None,
    rate_limit_rpm: int | None = None,
) -> FastAPI:
    svc = service or MeowHarnessService()
    effective_hosts = (
        allowed_hosts if allowed_hosts is not None else resolve_allowed_hosts("meowharness")
    )
    mcp = build_mcp_server(svc)
    mcp_app = mcp.http_app(path="/")

    @asynccontextmanager
    async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
        del app
        async with mcp_app.lifespan(mcp_app):
            yield
        await svc.aclose()

    app = FastAPI(title="MeowHarness Pure-Harness Service", version="0.1.0", lifespan=_lifespan)
    app.add_middleware(DnsRebindingGuardMiddleware, allowed_hosts=effective_hosts)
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
        kill_switch_provider=lambda: svc.control_plane.level.value,
    )
    return app
