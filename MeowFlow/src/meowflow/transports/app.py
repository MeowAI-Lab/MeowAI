"""Unified FastAPI + FastMCP ASGI app sharing a single lifespan & DNS Rebinding Guard."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request, Response
from meowcore.config_base import resolve_allowed_hosts
from meowcore.http_ops import MCPBearerAuthMiddleware, install_standard_http_governance
from starlette.middleware.base import BaseHTTPMiddleware

from meowflow.transports.mcp_server import build_mcp_server
from meowflow.transports.rest_sse import build_rest_router
from meowflow.transports.service import MeowFlowService


class DnsRebindingGuardMiddleware(BaseHTTPMiddleware):
    """Reject untrusted Host headers to defend local/internal MCP & REST endpoints from DNS rebinding."""

    def __init__(self, app: Any, allowed_hosts: frozenset[str]) -> None:
        super().__init__(app)
        self._allowed_hosts = allowed_hosts

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        raw_host = request.headers.get("host", "").split(":")[0].strip().lower()
        if raw_host and raw_host not in self._allowed_hosts:
            return Response(
                content=f"Forbidden Host header '{raw_host}' (DNS Rebinding Guard)",
                status_code=403,
            )
        response: Response = await call_next(request)
        return response


def create_app(
    service: MeowFlowService | None = None,
    *,
    allowed_hosts: frozenset[str] | None = None,
    rate_limit_rpm: int | None = None,
) -> FastAPI:
    svc = service or MeowFlowService()
    effective_hosts = (
        allowed_hosts if allowed_hosts is not None else resolve_allowed_hosts("meowflow")
    )
    mcp = build_mcp_server(svc)
    mcp_http_app = mcp.http_app(path="/")

    @asynccontextmanager
    async def _shared_lifespan(app: FastAPI) -> AsyncIterator[None]:
        del app
        async with mcp_http_app.lifespan(mcp_http_app):
            yield
        await svc.aclose()

    app = FastAPI(
        title="MeowFlow Orchestration + Harness Service",
        version="0.1.0",
        lifespan=_shared_lifespan,
    )
    app.add_middleware(DnsRebindingGuardMiddleware, allowed_hosts=effective_hosts)
    app.add_middleware(
        MCPBearerAuthMiddleware,
        verifier=svc.oauth_config.verify_bearer,
        require_auth=True,
    )
    app.include_router(build_rest_router(svc))
    app.mount("/mcp", mcp_http_app)
    install_standard_http_governance(
        app,
        service_name="MeowFlow",
        max_requests_per_minute=rate_limit_rpm,
        kill_switch_provider=lambda: svc.control_plane.level.value,
    )
    return app
