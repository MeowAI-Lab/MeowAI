"""Unified FastAPI + FastMCP ASGI app sharing a single lifespan & DNS Rebinding Guard."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from meowcore.config_base import resolve_allowed_hosts, resolve_strict_environment
from meowcore.http_ops import (
    DnsRebindingGuardMiddleware,
    MCPBearerAuthMiddleware,
    install_standard_http_governance,
)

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


class _BodyLimitExceeded(Exception):
    pass


class _StreamingBodyLimitMiddleware:
    """Pure ASGI body size limiter enforcing max_body_bytes even for Transfer-Encoding: chunked."""

    def __init__(self, app: Any, *, max_body_bytes: int = 2_000_000) -> None:
        self.app = app
        self._max_bytes = max(1, max_body_bytes)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        for k, v in scope.get("headers") or ():
            if isinstance(k, bytes) and isinstance(v, bytes) and k.lower() == b"content-length":
                raw_len = v.decode("latin1").strip()
                if raw_len.isdigit() and int(raw_len) > self._max_bytes:
                    await self._send_413(send)
                    return

        received = 0
        exceeded = False

        async def _guarded_receive() -> dict[str, Any]:
            nonlocal received, exceeded
            msg = await receive()
            if msg.get("type") == "http.request":
                chunk = msg.get("body") or b""
                received += len(chunk)
                if received > self._max_bytes:
                    exceeded = True
                    raise _BodyLimitExceeded()
            return dict(msg)

        try:
            await self.app(scope, _guarded_receive, send)
        except _BodyLimitExceeded:
            if exceeded:
                await self._send_413(send)

    async def _send_413(self, send: Any) -> None:
        body = json.dumps({"detail": f"Payload exceeds max body limit ({self._max_bytes} bytes)."}).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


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
        environment=resolved_env,
        allowed_hosts=effective_hosts,
        kill_switch_provider=lambda: svc.control_plane.level.value,
    )
    return app
