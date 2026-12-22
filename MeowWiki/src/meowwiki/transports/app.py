"""Standalone MeowWiki Dual-Protocol ASGI App (REST+SSE :8020 + Stateless MCP /mcp + A2A Card + OAuth 9728/8707)."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from meowcore.config_base import resolve_allowed_hosts, resolve_strict_environment
from meowcore.governance import StandardKillSwitchLevel, normalize_kill_switch_level
from meowcore.http_ops import install_standard_http_governance
from meowcore.protocol import KillSwitchPayload
from pydantic import BaseModel, ConfigDict, Field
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


class _SheddingPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool_name: str = Field(min_length=1, max_length=64)
    shed: bool


class _OriginAllowlistMiddleware:
    """Pure-ASGI Origin allowlist guard blocking cross-origin DNS-rebinding/CSRF requests."""

    def __init__(self, app: Any, *, allowed_origins: list[str]) -> None:
        self.app = app
        self._allowed = frozenset(o.strip().lower().rstrip("/") for o in allowed_origins if o and o.strip())

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or "*" in self._allowed:
            await self.app(scope, receive, send)
            return
        origin = ""
        for k, v in scope.get("headers") or ():
            if isinstance(k, bytes) and isinstance(v, bytes) and k.lower() == b"origin":
                origin = v.decode("latin1").strip().lower().rstrip("/")
                break
        if origin and origin not in self._allowed:
            import json as _json

            body = _json.dumps({"error": "ORIGIN_BLOCKED", "message": "Disallowed Origin header."}).encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": 403,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode("ascii")),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return
        await self.app(scope, receive, send)


class PreBodyLimitMiddleware:
    """Pure-ASGI payload byte cap enforcing `max_body_bytes` on BOTH Content-Length and chunked streams."""

    def __init__(self, app: Any, *, max_body_bytes: int = 2_000_000) -> None:
        self.app = app
        self._max = max_body_bytes

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        import json as _json

        async def _send_413() -> None:
            body = _json.dumps({"error": "PAYLOAD_TOO_LARGE", "max_bytes": self._max}).encode("utf-8")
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

        for k, v in scope.get("headers") or ():
            if isinstance(k, bytes) and isinstance(v, bytes) and k.lower() == b"content-length":
                raw_len = v.decode("latin1").strip()
                if raw_len.isdigit() and int(raw_len) > self._max:
                    await _send_413()
                    return
                break

        total_read = 0
        exceeded = False

        async def _limited_receive() -> dict[str, Any]:
            nonlocal total_read, exceeded
            msg = await receive()
            if msg.get("type") == "http.request":
                chunk = msg.get("body") or b""
                total_read += len(chunk)
                if total_read > self._max:
                    exceeded = True
                    raise _PayloadTooLargeInternal()
            return dict(msg)

        try:
            await self.app(scope, _limited_receive, send)
        except _PayloadTooLargeInternal:
            if exceeded:
                await _send_413()


class _PayloadTooLargeInternal(Exception):
    pass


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
    allowed_hosts: set[str] | frozenset[str] | None = None,
    allowed_origins: set[str] | list[str] | None = None,
    require_mcp_auth: bool = True,
    stateless_mcp_http: bool = True,
    max_body_bytes: int = 2_000_000,
    vault_export_root: Path | None = None,
    rate_limit_rpm: int | None = None,
    environment: str | None = None,
    jwt_secret: str | None = None,
    cors_allow_credentials: bool = True,
) -> FastAPI:
    """Create 100% standalone Enterprise LLM Wiki ASGI app (REST + Stateless MCP + A2A + OAuth 9728)."""
    resolved_env = resolve_strict_environment("MEOWWIKI", explicit=environment)
    verifier = auth_verifier or BearerAuthVerifier(
        secret=jwt_secret,
        expected_audience=resource_url,
        environment=resolved_env,
    )
    effective_hosts = (
        frozenset(allowed_hosts)
        if allowed_hosts is not None
        else resolve_allowed_hosts("meowwiki", extra_hosts=("meowwiki-api",))
    )
    cors_origins = (
        sorted(allowed_origins)
        if allowed_origins is not None
        else [
            "http://127.0.0.1:3000",
            "http://localhost:3000",
            "http://meowconsole:3000",
            "http://localhost:8020",
            "http://meowwiki:8020",
            "https://meowwiki.local",
        ]
    )
    if cors_allow_credentials and "*" in cors_origins:
        raise ValueError("FAIL_CLOSED_CORS_VIOLATION: wildcard '*' cannot be combined with allow_credentials=True")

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
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials=cors_allow_credentials,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-Id", "X-Idempotency-Key", "traceparent"],
    )
    app.add_middleware(_OriginAllowlistMiddleware, allowed_origins=cors_origins)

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
    async def readyz() -> Response:
        is_ready = wiki_service.ready and not wiki_service.control_plane.kill_switch_active
        payload = {
            "status": "ready" if is_ready else ("killed" if wiki_service.control_plane.kill_switch_active else "draining"),
            "ready": is_ready,
            "service": "MeowWiki",
            "version": __version__,
            "kill_switch": wiki_service.control_plane.kill_switch_level,
            "shedded_tools": sorted(wiki_service.control_plane.shedded_tools),
        }
        return JSONResponse(status_code=200 if is_ready else 503, content=payload)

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
        wiki_service.control_plane.apply_standard_level(
            resolved,
            reason=req.reason,
            shed_lanes=req.shed_lanes,
        )
        return {
            "ok": True,
            "service": "MeowWiki",
            "level": resolved.value,
            "active": resolved != StandardKillSwitchLevel.NORMAL,
            "kill_switch_active": wiki_service.control_plane.kill_switch_active,
            "shedded_tools": sorted(wiki_service.control_plane.shedded_tools),
            "reason": wiki_service.control_plane.kill_switch_reason or f"set_{resolved.value}",
            "updated_by": req.updated_by or ctx.user_id,
        }

    @app.post("/v1/admin/shedding")
    async def toggle_shedding(
        req: _SheddingPayload,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        ctx = verifier.verify_authorization_header(authorization)
        if "admin" not in ctx.acl_roles:
            raise HTTPException(status_code=403, detail="ADMIN_ROLE_REQUIRED")
        if req.shed:
            wiki_service.control_plane.shed_tool(req.tool_name)
        else:
            wiki_service.control_plane.restore_tool(req.tool_name)
        return {"shedded_tools": sorted(wiki_service.control_plane.shedded_tools)}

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
        environment=resolved_env,
        allowed_hosts=effective_hosts,
    )
    return app
