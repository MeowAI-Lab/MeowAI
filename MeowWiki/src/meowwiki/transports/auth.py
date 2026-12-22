"""OAuth 2.1 / JWT Bearer Verification, RFC 9728 Metadata, RFC 8707 `aud` Check & DNS-Rebinding Guard.

Security invariants enforced (Ch 7 / Ch 14 / Ch 22):
- Validates RFC 8707 `aud` audience claim on every JWT/OAuth Bearer token.
- NEVER passes raw upstream Bearer tokens through to downstream stores or tools (No Token Passthrough).
- Exposes RFC 9728 `/.well-known/oauth-protected-resource` discovery document.
- Blocks DNS-Rebinding attacks by validating `Host` and `Origin` against explicit allowlists.
"""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from fastapi import Request
from fastapi.responses import JSONResponse
from meowcore.config_base import (
    is_dev_environment,
    resolve_allowed_hosts,
    resolve_strict_environment,
    validate_production_secret,
)
from meowcore.http_ops import DEFAULT_HOST_GUARD_EXEMPT_PATHS, parse_http_host_header
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response

from meowwiki.domain.context import RequestContext
from meowwiki.domain.errors import AuthContextError

DEFAULT_DEV_JWT_SECRET = "meowwiki-dev-only-hmac-secret-change-in-production-32b"
DEFAULT_RESOURCE_AUD = "https://meowwiki.local/api"


def build_protected_resource_metadata(
    *,
    resource_url: str = DEFAULT_RESOURCE_AUD,
    authorization_servers: list[str] | None = None,
    scopes_supported: list[str] | None = None,
) -> dict[str, Any]:
    """RFC 9728 OAuth 2.0 Protected Resource Metadata document."""
    return {
        "resource": resource_url,
        "authorization_servers": authorization_servers or ["https://auth.example.internal"],
        "bearer_methods_supported": ["header"],
        "scopes_supported": scopes_supported or ["kb:read", "kb:write", "kb:admin"],
        "resource_documentation": f"{resource_url}/docs",
    }


def issue_dev_jwt(
    *,
    tenant_id: str,
    user_id: str,
    acl_roles: list[str] | None = None,
    audience: str = DEFAULT_RESOURCE_AUD,
    secret: str = DEFAULT_DEV_JWT_SECRET,
    ttl_seconds: int = 3600,
) -> str:
    """Issue a signed HS256 JWT for local dev & integration tests."""
    now = datetime.now(UTC)
    payload = {
        "sub": user_id,
        "tenant_id": tenant_id,
        "acl_roles": acl_roles or ["public"],
        "aud": audience,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl_seconds)).timestamp()),
    }
    return str(jwt.encode(payload, secret, algorithm="HS256"))


class BearerAuthVerifier:
    """Verifies JWT Bearer tokens with strict RFC 8707 `aud` checking & zero Token Passthrough."""

    def __init__(
        self,
        *,
        secret: str | None = None,
        expected_audience: str = DEFAULT_RESOURCE_AUD,
        algorithms: tuple[str, ...] = ("HS256",),
        environment: str | None = None,
    ) -> None:
        resolved_env = resolve_strict_environment("MEOWWIKI", explicit=environment)
        env_secret = os.environ.get("MEOWWIKI_JWT_SECRET", "").strip()
        resolved_secret = (secret if secret is not None else env_secret).strip()
        if not resolved_secret:
            if is_dev_environment(resolved_env):
                resolved_secret = DEFAULT_DEV_JWT_SECRET
            else:
                raise RuntimeError(
                    f"FAIL_CLOSED_AUTH: MEOWWIKI_JWT_SECRET must be configured in '{resolved_env}'."
                )
        if not is_dev_environment(resolved_env):
            if resolved_secret == DEFAULT_DEV_JWT_SECRET:
                raise RuntimeError(
                    f"FAIL_CLOSED_AUTH: hardcoded dev JWT secret is forbidden in '{resolved_env}'."
                )
            validate_production_secret(
                resolved_secret,
                field_name="MEOWWIKI_JWT_SECRET",
                environment=resolved_env,
                min_length=32,
            )
        self._secret = resolved_secret
        self._expected_audience = expected_audience
        self._algorithms = list(algorithms)
        self._environment = resolved_env

    def verify_authorization_header(self, authorization: str | None) -> RequestContext:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise AuthContextError("Missing Bearer Authorization header.")
        raw_token = authorization.split(" ", 1)[1].strip()
        if not raw_token:
            raise AuthContextError("Empty Bearer token.")

        try:
            claims = jwt.decode(
                raw_token,
                self._secret,
                algorithms=self._algorithms,
                audience=self._expected_audience,
                options={"require": ["sub", "exp", "aud", "tenant_id"]},
            )
        except jwt.InvalidAudienceError as exc:
            raise AuthContextError("Token audience (RFC 8707 aud) mismatch.") from exc
        except jwt.PyJWTError as exc:
            raise AuthContextError(f"Invalid Bearer token: {type(exc).__name__}") from exc

        roles = claims.get("acl_roles") or ["public"]
        if not isinstance(roles, list) or not all(isinstance(r, str) for r in roles):
            raise AuthContextError("Malformed acl_roles claim.")

        # Raw Bearer token is discarded here — NEVER attached to RequestContext (No Token Passthrough!)
        return RequestContext(
            tenant_id=str(claims["tenant_id"]),
            user_id=str(claims["sub"]),
            acl_roles=frozenset(roles),
        )


class DNSRebindingGuardMiddleware(BaseHTTPMiddleware):
    """Blocks DNS-Rebinding attacks by validating Host and Origin headers (Ch 7 / MCP Security)."""

    def __init__(
        self,
        app: Any,
        *,
        allowed_hosts: set[str] | None = None,
        allowed_origins: set[str] | None = None,
    ) -> None:
        super().__init__(app)
        self._allowed_hosts = (
            set(allowed_hosts)
            if allowed_hosts is not None
            else set(resolve_allowed_hosts("meowwiki"))
        )
        self._allowed_origins = allowed_origins or {
            "http://localhost:3000",
            "http://127.0.0.1:3000",
            "http://meowconsole:3000",
            "http://localhost:8020",
            "http://meowwiki:8020",
            "https://meowwiki.local",
        }

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if request.url.path in DEFAULT_HOST_GUARD_EXEMPT_PATHS:
            return await call_next(request)

        parsed_host = parse_http_host_header(request.headers.get("host"))
        if parsed_host is None or parsed_host not in self._allowed_hosts:
            return JSONResponse(
                status_code=403,
                content={"error": "DNS_REBINDING_BLOCKED", "message": "Forbidden or malformed Host header."},
            )

        origin_header = (request.headers.get("origin") or "").strip().lower()
        if origin_header and origin_header not in self._allowed_origins:
            return JSONResponse(
                status_code=403,
                content={"error": "ORIGIN_BLOCKED", "message": "Disallowed Origin header."},
            )

        return await call_next(request)
