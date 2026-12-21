"""Unified Dual-Protocol ASGI Application (FastAPI REST+SSE + FastMCP Streamable HTTP `/mcp`).

Shares a single `ServiceContainer` and manages FastMCP's sub-application lifespan
cleanly inside FastAPI's `lifespan` via `contextlib.AsyncExitStack`.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from meowcore.http_ops import install_standard_http_governance
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response

from meowrag import __version__
from meowrag.domain.context import bind_request_context
from meowrag.domain.errors import (
    AuthContextError,
    BudgetBlockedError,
    BudgetExceededError,
    KillSwitchActiveError,
    MeowRAGError,
    OptimisticLockConflictError,
    PromptInjectionBlockedError,
    TenantAccessDeniedError,
    ToolSheddedError,
)
from meowrag.security.approval import ReceiptVerificationError
from meowrag.transports.auth import (
    DEFAULT_RESOURCE_AUD,
    BearerAuthVerifier,
    DNSRebindingGuardMiddleware,
)
from meowrag.transports.container import ServiceContainer
from meowrag.transports.mcp.server import build_mcp_server
from meowrag.transports.rest.router import build_rest_router


class MCPBearerBindingMiddleware(BaseHTTPMiddleware):
    """Binds verified JWT RequestContext on `/mcp` requests with zero Token Passthrough."""

    def __init__(self, app: Any, *, auth_verifier: BearerAuthVerifier, require_auth: bool = True) -> None:
        super().__init__(app)
        self._verifier = auth_verifier
        self._require_auth = require_auth

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if not request.url.path.startswith("/mcp"):
            return await call_next(request)

        auth_header = request.headers.get("authorization")
        if not auth_header:
            if not self._require_auth:
                return await call_next(request)
            return JSONResponse(
                status_code=401,
                content={
                    "error": "AUTH_CONTEXT_MISSING",
                    "message": "Bearer token required for /mcp.",
                },
                headers={
                    "WWW-Authenticate": 'Bearer resource_metadata="/.well-known/oauth-protected-resource"'
                },
            )

        try:
            ctx = self._verifier.verify_authorization_header(auth_header)
        except AuthContextError as exc:
            return JSONResponse(
                status_code=401,
                content={"error": exc.code, "message": exc.safe_public_message},
            )

        with bind_request_context(ctx):
            response = await call_next(request)
        response.headers.setdefault("Cache-Control", "private, no-store")
        return response


def _status_code_for_error(exc: MeowRAGError) -> int:
    if isinstance(exc, AuthContextError):
        return 401
    if isinstance(
        exc,
        (TenantAccessDeniedError, PromptInjectionBlockedError, ReceiptVerificationError),
    ):
        return 403
    if isinstance(exc, OptimisticLockConflictError):
        return 409
    if isinstance(exc, (BudgetExceededError, BudgetBlockedError)):
        return 429
    if isinstance(exc, (KillSwitchActiveError, ToolSheddedError)):
        return 503
    return 500


def create_app(
    container: ServiceContainer,
    *,
    auth_verifier: BearerAuthVerifier | None = None,
    resource_url: str = DEFAULT_RESOURCE_AUD,
    allowed_hosts: set[str] | None = None,
    allowed_origins: set[str] | None = None,
    require_mcp_auth: bool = True,
    stateless_mcp_http: bool = True,
    rate_limit_rpm: int | None = None,
) -> FastAPI:
    """Create unified FastAPI + FastMCP ASGI app for pure Enterprise Agentic RAG.

    Note: Standalone Enterprise LLM Wiki now lives in the decoupled `MeowWiki` service
    (`:8020`) and connects to MeowRAG via `RemoteWikiHotBrainClient` when configured.
    """
    verifier = auth_verifier or BearerAuthVerifier(expected_audience=resource_url)
    mcp_server = build_mcp_server(container)
    mcp_http_app = mcp_server.http_app(
        path="/",
        stateless_http=stateless_mcp_http,
        transport="streamable-http",
    )

    @asynccontextmanager
    async def unified_lifespan(_app: FastAPI) -> AsyncIterator[None]:
        async with AsyncExitStack() as stack:
            if hasattr(mcp_http_app, "lifespan") and mcp_http_app.lifespan is not None:
                await stack.enter_async_context(mcp_http_app.lifespan(mcp_http_app))
            yield
        await container.shutdown()

    app = FastAPI(
        title="MeowRAG Enterprise Knowledge Retrieval & Agentic RAG",
        version=__version__,
        lifespan=unified_lifespan,
    )

    # Store references for introspection & tests
    app.state.container = container
    app.state.mcp_server = mcp_server

    # Middleware order: DNS-Rebinding guard -> MCP Bearer context binder
    app.add_middleware(
        MCPBearerBindingMiddleware,
        auth_verifier=verifier,
        require_auth=require_mcp_auth,
    )
    app.add_middleware(
        DNSRebindingGuardMiddleware,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
    )

    # Sanitized global domain error handler (NEVER leaks internal tracebacks or __context__)
    @app.exception_handler(MeowRAGError)
    async def handle_domain_error(_request: Request, exc: MeowRAGError) -> JSONResponse:
        return JSONResponse(
            status_code=_status_code_for_error(exc),
            content={"error": exc.code, "message": exc.safe_public_message},
        )

    rest_router = build_rest_router(
        container=container,
        auth_verifier=verifier,
        resource_url=resource_url,
    )
    app.include_router(rest_router)
    app.mount("/mcp", mcp_http_app)
    install_standard_http_governance(
        app,
        service_name="MeowRAG",
        max_requests_per_minute=rate_limit_rpm,
        kill_switch_provider=lambda: "global_kill" if container.control_plane.kill_switch_active else "normal",
    )
    return app
