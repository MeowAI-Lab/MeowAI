"""Cross-Template Wire Protocol Helpers: AG-UI 1.0 SSE Framing, Standard Error Envelope, Ops Routes.

Standardizes API surface across all 7 Python backends while remaining 100% backward-compatible:
- `GET /healthz` returning canonical `{status, service, kill_switch, version}`
- `POST /v1/admin/kill-switch` accepting BOTH `{level, reason}` AND legacy `{active: bool}`
- `format_agui_sse(event_type, payload, seq=...)` for unified AG-UI 1.0 SSE streaming
- `parse_org_and_trace_headers(headers)` for consistent `X-Org-Id` / `X-Tenant-Id` / `traceparent`
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from collections.abc import Callable, Mapping
from typing import Any

from pydantic import BaseModel, Field

from meowcore.crypto import b64url_decode, b64url_encode, canonicalize_jcs, utc_now_iso
from meowcore.governance import StandardKillSwitchController, StandardKillSwitchLevel
from meowcore.http_ops import MeowMetricsRegistry, mount_metrics_route


class BearerAuthError(PermissionError):
    """Raised when signed Bearer authentication or admin authorization fails."""

    def __init__(self, code: str, message: str, *, status_code: int = 401) -> None:
        super().__init__(message)
        self.code = code
        self.status_code = status_code


class SignedBearerClaims(BaseModel):
    tenant_id: str
    user_id: str
    roles: tuple[str, ...] = ("engineer",)
    scopes: tuple[str, ...] = ("read", "write")
    audience: str = "meow"
    exp: int | None = None


def issue_signed_bearer_token(
    *,
    secret: str,
    tenant_id: str,
    user_id: str,
    roles: tuple[str, ...] = ("engineer",),
    scopes: tuple[str, ...] = ("read", "write"),
    audience: str = "meow",
    ttl_seconds: int = 3600,
    now_ts: int | None = None,
) -> str:
    """Issue a compact HMAC-SHA256 signed Bearer token (`v1.<payload_b64>.<sig_b64>`)."""
    if not secret:
        raise ValueError("Signing secret must not be empty")
    now = int(time.time()) if now_ts is None else now_ts
    payload = {
        "tenant_id": tenant_id,
        "user_id": user_id,
        "roles": list(roles),
        "scopes": list(scopes),
        "audience": audience,
        "exp": now + ttl_seconds,
    }
    payload_b64 = b64url_encode(canonicalize_jcs(payload).encode("utf-8"))
    sig = hmac.new(secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).digest()
    return f"v1.{payload_b64}.{b64url_encode(sig)}"


def verify_signed_bearer_token(
    authorization: str | None,
    *,
    secret: str,
    expected_audience: str | None = None,
    now_ts: int | None = None,
) -> SignedBearerClaims:
    """Fail-closed constant-time HMAC-SHA256 verification for Bearer tokens."""
    if not secret or not secret.strip():
        raise BearerAuthError("AUTH_SECRET_MISCONFIGURED", "Token signing secret is empty", status_code=401)
    if not authorization or not authorization.startswith("Bearer "):
        raise BearerAuthError("MISSING_BEARER_TOKEN", "Missing Bearer Authorization header", status_code=401)
    raw_token = authorization.removeprefix("Bearer ").strip()
    parts = raw_token.split(".")
    if len(parts) != 3 or parts[0] != "v1":
        raise BearerAuthError("INVALID_TOKEN_FORMAT", "Unsupported or unsigned Bearer token", status_code=401)
    _, payload_b64, sig_b64 = parts
    expected_sig = b64url_encode(
        hmac.new(secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).digest()
    )
    if not hmac.compare_digest(sig_b64, expected_sig):
        raise BearerAuthError("INVALID_TOKEN_SIGNATURE", "Bearer token signature mismatch", status_code=401)
    try:
        data = json.loads(b64url_decode(payload_b64).decode("utf-8"))
        claims = SignedBearerClaims.model_validate(data)
    except Exception as exc:
        raise BearerAuthError("MALFORMED_TOKEN_CLAIMS", "Malformed Bearer token payload", status_code=401) from exc

    now = int(time.time()) if now_ts is None else now_ts
    if claims.exp is not None and now >= claims.exp:
        raise BearerAuthError("TOKEN_EXPIRED", "Bearer token has expired", status_code=401)
    if expected_audience is not None and claims.audience != expected_audience:
        raise BearerAuthError(
            "OAUTH_AUD_MISMATCH",
            f"Token audience '{claims.audience}' does not match '{expected_audience}'",
            status_code=403,
        )
    return claims


def make_bearer_admin_dependency(
    *,
    admin_token: str | None = None,
    hmac_secret: str | None = None,
    expected_audience: str | None = None,
) -> Callable[..., Any]:
    """Create a FastAPI dependency enforcing fail-closed admin Bearer auth."""
    from fastapi import Header, HTTPException

    async def _require_admin(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="ADMIN_BEARER_TOKEN_REQUIRED")
        raw = authorization.removeprefix("Bearer ").strip()
        if admin_token and hmac.compare_digest(raw, admin_token):
            return {"principal": "admin_static_token", "roles": ("admin",)}
        if hmac_secret:
            try:
                claims = verify_signed_bearer_token(
                    authorization,
                    secret=hmac_secret,
                    expected_audience=expected_audience,
                )
            except BearerAuthError as exc:
                raise HTTPException(status_code=exc.status_code, detail=exc.code) from exc
            if "admin" not in claims.roles:
                raise HTTPException(status_code=403, detail="ADMIN_ROLE_REQUIRED")
            return {"principal": claims.user_id, "tenant_id": claims.tenant_id, "roles": claims.roles}
        raise HTTPException(status_code=403, detail="INVALID_ADMIN_BEARER_TOKEN")

    return _require_admin


class MeowErrorEnvelope(BaseModel):
    code: str
    message: str
    request_id: str | None = None
    retryable: bool = False
    trace_id: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class KillSwitchPayload(BaseModel):
    level: str | None = None
    active: bool | None = None
    reason: str = ""
    updated_by: str = "ops"
    shed_lanes: list[str] | None = None


def format_agui_sse(
    event_type: str,
    payload: dict[str, Any],
    *,
    seq: int | None = None,
) -> str:
    """Format a standardized AG-UI 1.0 Server-Sent Event frame with optional sequence ID."""
    frame = {
        "type": event_type,
        "timestamp": utc_now_iso(),
        **payload,
    }
    if seq is not None:
        frame["seq"] = seq
    lines: list[str] = []
    if seq is not None:
        lines.append(f"id: {seq}")
    lines.append(f"event: {event_type}")
    lines.append(f"data: {json.dumps(frame, ensure_ascii=False)}")
    return "\n".join(lines) + "\n\n"


def parse_org_and_trace_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Extract normalized tenant/org & W3C traceparent headers case-insensitively."""
    lower = {k.lower(): v for k, v in headers.items()}
    org_id = lower.get("x-org-id") or lower.get("x-tenant-id") or "org-default"
    traceparent = lower.get("traceparent") or ""
    request_id = lower.get("x-request-id") or ""
    return {
        "org_id": org_id,
        "tenant_id": org_id,
        "traceparent": traceparent,
        "request_id": request_id,
    }


def mount_standard_ops_routes(
    app: Any,
    *,
    service_name: str,
    version: str = "0.1.0",
    kill_switch: StandardKillSwitchController | None = None,
    mount_healthz: bool = True,
    mount_readyz: bool = True,
    mount_metrics: bool = True,
    mount_kill_switch: bool = True,
    metrics_registry: MeowMetricsRegistry | None = None,
    metrics_bearer_token: str | None = None,
    admin_dependency: Callable[..., Any] | None = None,
    admin_bearer_token: str | None = None,
    admin_hmac_secret: str | None = None,
    extra_health_provider: Callable[[], dict[str, Any]] | None = None,
    readiness_probe: Callable[[], bool] | None = None,
    environment: str | None = None,
) -> StandardKillSwitchController:
    """Mount standardized `GET /healthz`, `GET /readyz`, `GET /metrics`, and admin-authenticated `POST /v1/admin/kill-switch`.

    Fail-closed: `POST /v1/admin/kill-switch` ALWAYS requires admin authentication via
    `admin_dependency`, `admin_bearer_token`, or `admin_hmac_secret`. If none are supplied,
    requests are rejected with HTTP 401/403.
    """
    from fastapi import Depends, HTTPException
    from fastapi.responses import JSONResponse

    controller = kill_switch or StandardKillSwitchController()
    existing_paths: set[tuple[str, str]] = set()
    for route in getattr(app, "routes", []):
        path = getattr(route, "path", None)
        raw_methods: object = getattr(route, "methods", None)
        if isinstance(path, str) and isinstance(raw_methods, (set, frozenset, list, tuple)):
            for m in raw_methods:
                if isinstance(m, str):
                    existing_paths.add((m.upper(), path))

    if mount_healthz and ("GET", "/healthz") not in existing_paths:
        async def _meowcore_healthz() -> dict[str, Any]:
            extra = extra_health_provider() if extra_health_provider is not None else {}
            return {
                "status": "ok",
                "service": service_name,
                "version": version,
                "kill_switch": controller.state.level.value,
                **extra,
            }

        app.add_api_route("/healthz", _meowcore_healthz, methods=["GET"])

    if mount_readyz and ("GET", "/readyz") not in existing_paths:
        async def _meowcore_readyz() -> Any:
            probe_ready = readiness_probe() if readiness_probe is not None else True
            ready = probe_ready and controller.state.level != StandardKillSwitchLevel.GLOBAL_KILL
            payload = {
                "status": "ready" if ready else "draining",
                "ready": ready,
                "service": service_name,
                "version": version,
                "kill_switch": controller.state.level.value,
                "shed_lanes": list(controller.state.shed_lanes),
            }
            if not ready:
                return JSONResponse(status_code=503, content=payload)
            return payload

        app.add_api_route("/readyz", _meowcore_readyz, methods=["GET"])

    if mount_kill_switch and ("POST", "/v1/admin/kill-switch") not in existing_paths:
        resolved_admin_dep = admin_dependency or make_bearer_admin_dependency(
            admin_token=admin_bearer_token,
            hmac_secret=admin_hmac_secret,
        )

        async def _meowcore_set_kill_switch(req: KillSwitchPayload) -> dict[str, Any]:
            try:
                state = controller.update(
                    level=req.level,
                    active=req.active,
                    reason=req.reason,
                    updated_by=req.updated_by,
                    shed_lanes=req.shed_lanes,
                )
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
            return {
                "ok": True,
                "service": service_name,
                **state.to_dict(),
            }

        app.add_api_route(
            "/v1/admin/kill-switch",
            _meowcore_set_kill_switch,
            methods=["POST"],
            dependencies=[Depends(resolved_admin_dep)],
        )

    if mount_metrics:
        mount_metrics_route(
            app,
            service_name=service_name,
            metrics_registry=metrics_registry,
            kill_switch_provider=lambda: controller.state.level.value,
            metrics_bearer_token=metrics_bearer_token,
            environment=environment,
        )

    return controller


def sse_response_headers() -> dict[str, str]:
    """Standard anti-buffering headers for SSE / AG-UI / NDJSON streaming responses."""
    return {
        "Cache-Control": "no-cache, no-transform",
        "Connection": "keep-alive",
        "X-Accel-Buffering": "no",
    }


def format_sse_heartbeat() -> str:
    """Standard 15-20s SSE comment keepalive frame."""
    return ": ping\n\n"


class StreamingBodyLimitMiddleware:
    """Pure-ASGI streaming request-body byte cap defending against Content-Length & chunked-encoding 413 DoS."""

    def __init__(self, app: Any, *, max_body_bytes: int = 2 * 1024 * 1024) -> None:
        self.app = app
        self.max_body_bytes = max(1024, int(max_body_bytes))

    @staticmethod
    async def _send_413(send: Any) -> None:
        payload = b'{"code":"PAYLOAD_TOO_LARGE","message":"Request body exceeded limit","retryable":false}'
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(payload)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": payload, "more_body": False})

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        # 1. Pre-body Content-Length fast-fail
        for k, v in scope.get("headers") or ():
            if k.lower() == b"content-length":
                raw = v.decode("ascii", errors="ignore").strip()
                if raw.isdigit() and int(raw) > self.max_body_bytes:
                    await self._send_413(send)
                    return

        total = 0
        exceeded = False
        sent_413 = False

        async def _limited_receive() -> dict[str, Any]:
            nonlocal total, exceeded
            msg = await receive()
            if msg.get("type") == "http.request":
                body = msg.get("body") or b""
                total += len(body)
                if total > self.max_body_bytes:
                    exceeded = True
                    raise _BodyTooLargeError()
            return dict(msg)

        async def _guarded_send(message: dict[str, Any]) -> None:
            nonlocal sent_413
            if exceeded:
                if not sent_413:
                    sent_413 = True
                    await self._send_413(send)
                return
            await send(message)

        try:
            await self.app(scope, _limited_receive, _guarded_send)
        except _BodyTooLargeError:
            if not sent_413:
                sent_413 = True
                await self._send_413(send)


class _BodyTooLargeError(Exception):
    pass
