"""Unified ASGI Application mounting REST + SSE/JSONL + A2A + Stateless MCP (with DNS-Rebinding & Mcp-Method headers)."""

from __future__ import annotations

import json
import os
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from meowcore.config_base import resolve_allowed_hosts, resolve_strict_environment
from meowcore.http_ops import MCPBearerAuthMiddleware, install_standard_http_governance
from meowcore.protocol import verify_signed_bearer_token

from meowgate.domain.errors import MeowGateError
from meowgate.surfaces.mcp_server import create_stateless_mcp_server
from meowgate.surfaces.rest_and_a2a import DEFAULT_DEV_GATE_HMAC_SECRET, build_rest_router
from meowgate.surfaces.sidecar_sdk import MeowGateSidecar, build_default_sidecar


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


class _BodyLimitExceeded(Exception):
    pass


def create_app(
    sidecar: MeowGateSidecar | None = None,
    *,
    allowed_hosts: frozenset[str] | None = None,
    auth_hmac_secret: str | None = None,
    admin_bearer_token: str | None = None,
    environment: str | None = None,
    rate_limit_rpm: int | None = None,
    max_body_bytes: int = 2_000_000,
) -> FastAPI:
    sc = sidecar or build_default_sidecar()
    resolved_env = resolve_strict_environment("MEOWGATE", explicit=environment)
    effective_hosts = (
        allowed_hosts if allowed_hosts is not None else resolve_allowed_hosts("meowgate")
    )
    mcp_server = create_stateless_mcp_server(sc, allow_stdio_default=False)
    mcp_asgi = mcp_server.http_app(path="/", stateless_http=True)

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        async with mcp_asgi.lifespan(mcp_asgi):
            yield
        await sc.aclose()

    app = FastAPI(
        title="MeowGate",
        version="0.1.0",
        description="Lightweight Loop-Free System-1 Decision, Extraction, Batch & Sidecar Service",
        lifespan=_lifespan,
    )

    @app.exception_handler(MeowGateError)
    async def _handle_meowgate_error(_request: Request, exc: MeowGateError) -> JSONResponse:
        status = exc.status_code if isinstance(exc.status_code, int) and 400 <= exc.status_code < 600 else 400
        return JSONResponse(
            status_code=status,
            content={"code": exc.error_code, "detail": str(exc)},
        )

    @app.middleware("http")
    async def _mcp_header_echo(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        resp = await call_next(request)
        if request.url.path.startswith("/mcp"):
            # Expose Mcp-Method / Mcp-Name echo headers for gateway observability/rate-limiting (2026-07-28 spec)
            for hdr in ("mcp-method", "mcp-name"):
                val = request.headers.get(hdr)
                if val:
                    resp.headers[f"X-Observed-{hdr}"] = val
        return resp

    app.include_router(
        build_rest_router(
            sc,
            max_body_bytes=max_body_bytes,
            auth_hmac_secret=auth_hmac_secret,
            admin_bearer_token=admin_bearer_token,
            environment=resolved_env,
        )
    )
    resolved_mcp_secret = auth_hmac_secret or os.environ.get(
        "MEOWGATE_HMAC_SECRET", DEFAULT_DEV_GATE_HMAC_SECRET
    )
    app.add_middleware(_StreamingBodyLimitMiddleware, max_body_bytes=max_body_bytes)
    app.add_middleware(
        MCPBearerAuthMiddleware,
        verifier=lambda auth: verify_signed_bearer_token(
            auth, secret=resolved_mcp_secret, expected_audience="meowgate"
        ),
        require_auth=True,
    )
    app.mount("/mcp", mcp_asgi)
    # install_standard_http_governance registers DnsRebindingGuardMiddleware LAST (outermost)!
    install_standard_http_governance(
        app,
        service_name="MeowGate",
        max_requests_per_minute=rate_limit_rpm,
        environment=resolved_env,
        allowed_hosts=effective_hosts,
        kill_switch_provider=lambda: (
            "global_kill"
            if sc.kill_switch.global_kill
            else (
                "degraded_read_only"
                if sc.kill_switch.force_human_fallback
                else ("tool_shedding" if sc.kill_switch.shed_lanes else "normal")
            )
        ),
    )
    app.state.sidecar = sc
    app.state.mcp_server = mcp_server
    return app
