"""Standalone MeowWiki Dual-Protocol ASGI App (REST+SSE :8020 + Stateless MCP /mcp + A2A Card + OAuth 9728/8707)."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from meowcore.governance import StandardKillSwitchLevel, normalize_kill_switch_level
from meowcore.http_ops import install_standard_http_governance
from meowcore.protocol import KillSwitchPayload
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response

from meowwiki import __version__
from meowwiki.domain.context import bind_request_context
from meowwiki.domain.errors import (
    AuthContextError,
    KillSwitchActiveError,
    MeowWikiError,
    OptimisticLockConflictError,
    PromptInjectionBlockedError,
    TenantAccessDeniedError,
    ToolSheddedError,
)
from meowwiki.security.approval import ReceiptVerificationError
from meowwiki.transports.auth import (
    DEFAULT_RESOURCE_AUD,
    BearerAuthVerifier,
    DNSRebindingGuardMiddleware,
    build_protected_resource_metadata,
)
from meowwiki.transports.mcp.wiki_server import build_standalone_wiki_mcp_server
from meowwiki.transports.rest.wiki_router import build_wiki_rest_router
from meowwiki.wiki.multi_view import PollutedSessionWritebackError
from meowwiki.wiki.service import WikiService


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
                content={"error": "AUTH_CONTEXT_MISSING", "message": "Bearer token required for /mcp."},
                headers={"WWW-Authenticate": 'Bearer resource_metadata="/.well-known/oauth-protected-resource"'},
            )
        try:
            ctx = self._verifier.verify_authorization_header(auth_header)
        except AuthContextError as exc:
            return JSONResponse(status_code=401, content={"error": exc.code, "message": exc.safe_public_message})
        with bind_request_context(ctx):
            response = await call_next(request)
        response.headers.setdefault("Cache-Control", "private, no-store")
        return response


class PreBodyLimitMiddleware(BaseHTTPMiddleware):
    """Rejects oversized HTTP payloads before reading body into memory (OOM DoS guard)."""

    def __init__(self, app: Any, *, max_body_bytes: int = 2_000_000) -> None:
        super().__init__(app)
        self._max = max_body_bytes

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        raw_len = request.headers.get("content-length")
        if raw_len is not None and raw_len.isdigit() and int(raw_len) > self._max:
            return JSONResponse(status_code=413, content={"error": "PAYLOAD_TOO_LARGE", "max_bytes": self._max})
        return await call_next(request)


def _status_code_for_error(exc: MeowWikiError) -> int:
    if isinstance(exc, AuthContextError):
        return 401
    if isinstance(
        exc,
        (
            TenantAccessDeniedError,
            PromptInjectionBlockedError,
            ReceiptVerificationError,
            PollutedSessionWritebackError,
        ),
    ):
        return 403
    if isinstance(exc, OptimisticLockConflictError):
        return 409
    if isinstance(exc, (KillSwitchActiveError, ToolSheddedError)):
        return 503
    return 400


def create_wiki_only_app(
    wiki_service: WikiService,
    *,
    allow_wiki_write: bool = False,
    auth_verifier: BearerAuthVerifier | None = None,
    resource_url: str = DEFAULT_RESOURCE_AUD,
    allowed_hosts: set[str] | None = None,
    allowed_origins: set[str] | None = None,
    require_mcp_auth: bool = True,
    stateless_mcp_http: bool = True,
    max_body_bytes: int = 2_000_000,
    vault_export_root: Path | None = None,
    rate_limit_rpm: int | None = None,
) -> FastAPI:
    """Create 100% standalone Enterprise LLM Wiki ASGI app (REST + Stateless MCP + A2A + OAuth 9728)."""
    verifier = auth_verifier or BearerAuthVerifier(expected_audience=resource_url)
    mcp_server = build_standalone_wiki_mcp_server(wiki_service, allow_wiki_write=allow_wiki_write)
    mcp_http_app = mcp_server.http_app(
        path="/",
        stateless_http=stateless_mcp_http,
        transport="streamable-http",
    )

    @asynccontextmanager
    async def wiki_lifespan(_app: FastAPI) -> AsyncIterator[None]:
        async with AsyncExitStack() as stack:
            if hasattr(mcp_http_app, "lifespan") and mcp_http_app.lifespan is not None:
                await stack.enter_async_context(mcp_http_app.lifespan(mcp_http_app))
            yield
        await wiki_service.shutdown()

    app = FastAPI(
        title="MeowWiki Standalone Enterprise LLM Wiki",
        version=__version__,
        lifespan=wiki_lifespan,
    )
    app.state.wiki_service = wiki_service
    app.state.mcp_server = mcp_server

    app.add_middleware(PreBodyLimitMiddleware, max_body_bytes=max_body_bytes)
    app.add_middleware(MCPBearerBindingMiddleware, auth_verifier=verifier, require_auth=require_mcp_auth)
    app.add_middleware(
        DNSRebindingGuardMiddleware,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
    )

    @app.exception_handler(MeowWikiError)
    async def handle_meowwiki_error(_request: Request, exc: MeowWikiError) -> JSONResponse:
        return JSONResponse(
            status_code=_status_code_for_error(exc),
            content={
                "error": exc.code,
                "message": exc.safe_public_message,
                "recoverable_hint": exc.recoverable_hint,
            },
        )

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "MeowWiki",
            "version": __version__,
            "mode": "wiki-only",
            "allow_wiki_write": allow_wiki_write,
            "kill_switch": wiki_service.control_plane.kill_switch_level,
            "kill_switch_active": wiki_service.control_plane.kill_switch_active,
        }

    @app.get("/readyz")
    async def readyz() -> dict[str, Any]:
        return {
            "status": "ready" if wiki_service.ready else "draining",
            "ready": wiki_service.ready,
            "service": "MeowWiki",
            "version": __version__,
            "kill_switch": wiki_service.control_plane.kill_switch_level,
        }

    @app.post("/v1/admin/kill-switch")
    async def set_kill_switch(
        req: KillSwitchPayload,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        ctx = verifier.verify_authorization_header(authorization)
        if "admin" not in ctx.acl_roles:
            raise HTTPException(status_code=403, detail="ADMIN_ROLE_REQUIRED")
        try:
            resolved = normalize_kill_switch_level(level=req.level, active=req.active)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        wiki_service.control_plane.apply_standard_level(resolved, reason=req.reason)
        return {
            "ok": True,
            "service": "MeowWiki",
            "level": resolved.value,
            "active": resolved != StandardKillSwitchLevel.NORMAL,
            "kill_switch_active": wiki_service.control_plane.kill_switch_active,
            "reason": wiki_service.control_plane.kill_switch_reason or f"set_{resolved.value}",
            "updated_by": ctx.user_id,
        }

    @app.get("/.well-known/oauth-protected-resource")
    async def oauth_protected_resource() -> dict[str, Any]:
        return build_protected_resource_metadata(resource_url=resource_url)

    @app.get("/.well-known/agent-card.json")
    async def a2a_agent_card() -> dict[str, Any]:
        return {
            "name": "MeowWiki",
            "version": __version__,
            "protocol": "a2a/1.0",
            "capabilities": [
                "wiki_search",
                "wiki_probe_0llm",
                "wiki_query",
                "wiki_proposals",
                "wiki_saga_rollback",
                "wiki_multi_view",
                "wiki_skill_export",
            ],
            "authentication": {"schemes": ["Bearer"], "credentials_location": "header_only"},
        }

    app.include_router(
        build_wiki_rest_router(
            wiki_service=wiki_service,
            auth_verifier=verifier,
            vault_export_root=vault_export_root,
        )
    )
    app.mount("/mcp", mcp_http_app)
    install_standard_http_governance(
        app,
        service_name="MeowWiki",
        max_requests_per_minute=rate_limit_rpm,
        kill_switch_provider=lambda: wiki_service.control_plane.kill_switch_level,
    )
    return app
