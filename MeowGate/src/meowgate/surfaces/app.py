"""Unified ASGI Application mounting REST + SSE/JSONL + A2A + Stateless MCP (with DNS-Rebinding & Mcp-Method headers)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from meowcore.config_base import resolve_allowed_hosts

from meowgate.surfaces.mcp_server import create_stateless_mcp_server
from meowgate.surfaces.rest_and_a2a import build_rest_router
from meowgate.surfaces.sidecar_sdk import MeowGateSidecar, build_default_sidecar


def create_app(
    sidecar: MeowGateSidecar | None = None,
    *,
    allowed_hosts: frozenset[str] | None = None,
    auth_hmac_secret: str | None = None,
    admin_bearer_token: str | None = None,
    environment: str | None = None,
) -> FastAPI:
    sc = sidecar or build_default_sidecar()
    effective_hosts = (
        allowed_hosts if allowed_hosts is not None else resolve_allowed_hosts("meowgate")
    )
    mcp_server = create_stateless_mcp_server(sc)
    mcp_asgi = mcp_server.http_app(path="/", stateless_http=True)

    app = FastAPI(
        title="MeowGate",
        version="0.1.0",
        description="Lightweight Loop-Free System-1 Decision, Extraction, Batch & Sidecar Service",
        lifespan=mcp_asgi.lifespan,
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
    app.mount("/mcp", mcp_asgi)
    app.state.sidecar = sc
    app.state.mcp_server = mcp_server
    return app
