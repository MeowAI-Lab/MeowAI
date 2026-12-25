"""Unified FastAPI + FastMCP ASGI app sharing a single lifespan & DNS Rebinding Guard."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from meowcore.config_base import resolve_allowed_hosts, resolve_strict_environment
from meowcore.http_ops import (
    DnsRebindingGuardMiddleware,
    MCPBearerAuthMiddleware,
    install_standard_http_governance,
)
from meowcore.protocol import StreamingBodyLimitMiddleware

from meowflow.domain.errors import (
    BudgetExceededError,
    MeowFlowError,
    PolicyDeniedError,
    TransientInfraError,
    WorkflowBlockedError,
)
from meowflow.transports.mcp_server import build_mcp_server
from meowflow.transports.rest_sse import build_rest_router
from meowflow.transports.service import MeowFlowService

__all__ = ["DnsRebindingGuardMiddleware", "create_app"]


_StreamingBodyLimitMiddleware = StreamingBodyLimitMiddleware


def create_app(
    service: MeowFlowService | None = None,
    *,
    allowed_hosts: frozenset[str] | None = None,
    rate_limit_rpm: int | None = None,
    environment: str | None = None,
    max_body_bytes: int = 2_000_000,
) -> FastAPI:
    svc = service or MeowFlowService(environment=environment)
    resolved_env = resolve_strict_environment("MEOWFLOW", explicit=environment or svc.environment)
    effective_hosts = (
        allowed_hosts if allowed_hosts is not None else resolve_allowed_hosts("meowflow")
    )
    mcp = build_mcp_server(svc, allow_stdio_default=False)
    mcp_http_app = mcp.http_app(path="/", stateless_http=True)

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

    @app.exception_handler(MeowFlowError)
    async def _handle_meowflow_error(_request: Request, exc: MeowFlowError) -> JSONResponse:
        if isinstance(exc, WorkflowBlockedError):
            status = 409
        elif isinstance(exc, PolicyDeniedError):
            status = 403
        elif isinstance(exc, BudgetExceededError):
            status = 402
        elif isinstance(exc, TransientInfraError):
            status = exc.status_code or 503
        else:
            status = 400
        return JSONResponse(status_code=status, content={"code": exc.error_code, "detail": str(exc)})

    app.add_middleware(_StreamingBodyLimitMiddleware, max_body_bytes=max_body_bytes)
    app.add_middleware(
        MCPBearerAuthMiddleware,
        verifier=svc.oauth_config.verify_bearer,
        require_auth=True,
    )
    app.include_router(build_rest_router(svc))
    app.mount("/mcp", mcp_http_app)
    # install_standard_http_governance registers MeowCore DnsRebindingGuardMiddleware OUTERMOST!
    install_standard_http_governance(
        app,
        service_name="MeowFlow",
        max_requests_per_minute=rate_limit_rpm,
        redis_url=os.environ.get("MEOWFLOW_REDIS_URL") or os.environ.get("REDIS_URL"),
        environment=resolved_env,
        allowed_hosts=effective_hosts,
        kill_switch_provider=lambda: svc.control_plane.level.value,
    )
    return app
