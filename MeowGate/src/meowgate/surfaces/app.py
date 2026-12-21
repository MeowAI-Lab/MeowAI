"""Unified ASGI Application mounting REST + SSE/JSONL + A2A + Stateless MCP (with DNS-Rebinding & Mcp-Method headers)."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from meowcore.config_base import resolve_allowed_hosts
from meowcore.http_ops import MCPBearerAuthMiddleware, install_standard_http_governance
from meowcore.protocol import verify_signed_bearer_token

from meowgate.surfaces.mcp_server import create_stateless_mcp_server
from meowgate.surfaces.rest_and_a2a import DEFAULT_DEV_GATE_HMAC_SECRET, build_rest_router
from meowgate.surfaces.sidecar_sdk import MeowGateSidecar, build_default_sidecar


def create_app(
    sidecar: MeowGateSidecar | None = None,
    *,
    allowed_hosts: frozenset[str] | None = None,
    auth_hmac_secret: str | None = None,
    admin_bearer_token: str | None = None,
    environment: str | None = None,
    rate_limit_rpm: int | None = None,
) -> FastAPI:
    sc = sidecar or build_default_sidecar()
    effective_hosts = (
        allowed_hosts if allowed_hosts is not None else resolve_allowed_hosts("meowgate")
    )
    mcp_server = create_stateless_mcp_server(sc)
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

    @app.middleware("http")
    async def _dns_rebinding_and_mcp_header_guard(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        host_hdr = (request.headers.get("host") or "").split(":")[0].lower()
        if effective_hosts and host_hdr and host_hdr not in effective_hosts:
            return JSONResponse(status_code=403, content={"detail": f"Host '{host_hdr}' blocked (DNS rebinding guard)."})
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
            auth_hmac_secret=auth_hmac_secret,
            admin_bearer_token=admin_bearer_token,
            environment=environment,
        )
    )
    resolved_mcp_secret = auth_hmac_secret or os.environ.get(
        "MEOWGATE_HMAC_SECRET", DEFAULT_DEV_GATE_HMAC_SECRET
    )
    app.add_middleware(
        MCPBearerAuthMiddleware,
        verifier=lambda auth: verify_signed_bearer_token(
            auth, secret=resolved_mcp_secret, expected_audience="meowgate"
        ),
        require_auth=True,
    )
    app.mount("/mcp", mcp_asgi)
    install_standard_http_governance(
        app,
        service_name="MeowGate",
        max_requests_per_minute=rate_limit_rpm,
        kill_switch_provider=lambda: (
            "global_kill"
            if sc.kill_switch.global_kill
            else ("tool_shedding" if sc.kill_switch.shed_lanes else "normal")
        ),
    )
    app.state.sidecar = sc
    app.state.mcp_server = mcp_server
    return app
