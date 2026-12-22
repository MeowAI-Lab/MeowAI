"""Layer-0 HTTP Governance Primitives: Tenant Rate Limiting, Redacting JSON Logs & Prometheus Metrics.

Provides cross-template operational foundations (ADR-001 compliant — zero business domain logic):
- `MeowMetricsRegistry`: Zero-dependency thread-safe Prometheus text-format (`0.0.4`) exporter.
- `configure_runtime_logging`: Single-line JSON structured logging with automatic secret/PII redaction.
- `TenantRateLimiter` & `make_tenant_rate_limit_dependency`: Reuses `AtomicBoundedRateLimiter`
  (with optional async Redis atomic counter when `redis_url` / `redis_client` is provided) to enforce
  per-`(tenant, route, method)` 429 throttling with `Retry-After` across REST, `/mcp`, and WebSocket handshakes.
- `TenantRateLimitAndMetricsMiddleware` & `install_standard_http_governance`: Pure ASGI middleware
  compatible with streaming SSE, mounted FastMCP sub-apps, and WebSockets.
"""

from __future__ import annotations

import importlib
import inspect
import ipaddress
import json
import logging
import os
import re
import sys
import threading
import time
from collections.abc import Awaitable, Callable, Iterable, Mapping
from contextlib import AbstractContextManager, nullcontext
from contextvars import ContextVar
from typing import Any

from meowcore.billing import AtomicBoundedRateLimiter, RateLimitVerdict
from meowcore.config_base import (
    is_dev_environment,
    resolve_strict_environment,
    validate_production_secret,
)
from meowcore.crypto import utc_now_iso
from meowcore.security import (
    EightEncodingStreamRedactor,
    FailClosedPiiRedactor,
    scrub_urls_for_logs,
)
from meowcore.tombstone_store import contains_plaintext_credential

_LOGGER = logging.getLogger(__name__)

PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"

MCP_PRINCIPAL_CTX: ContextVar[Any] = ContextVar("meowcore_mcp_principal", default=None)


def get_mcp_principal() -> Any:
    """Return the verified MCP principal bound by `MCPBearerAuthMiddleware` for the active request."""
    return MCP_PRINCIPAL_CTX.get()


DEFAULT_HOST_GUARD_EXEMPT_PATHS: frozenset[str] = frozenset(
    {
        "/healthz",
        "/readyz",
        "/v1/health",
    }
)

_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def parse_http_host_header(raw_host: str | None) -> str | None:
    """Strict RFC 3986 `host[:port]` parser for HTTP `Host` headers.

    Handles bracketed IPv6 (`[::1]:8000`), rejects `[localhost]evil.com`, `localhost:80@evil.com`,
    non-numeric ports, empty host (`:443`), and control/whitespace characters.
    """
    if raw_host is None:
        return None
    s = raw_host.strip()
    if not s or any(ch.isspace() or ord(ch) < 32 or ch in "@/?#\\" for ch in s):
        return None
    if s.startswith("["):
        end_idx = s.find("]")
        if end_idx <= 1:
            return None
        ipv6_str = s[1:end_idx]
        rest = s[end_idx + 1 :]
        try:
            ipaddress.IPv6Address(ipv6_str)
        except ValueError:
            return None
        if rest:
            if not rest.startswith(":"):
                return None
            port_str = rest[1:]
            if not port_str.isdigit() or not (1 <= int(port_str) <= 65535):
                return None
        return ipv6_str.lower()
    if "[" in s or "]" in s:
        return None
    if ":" in s:
        parts = s.split(":")
        if len(parts) != 2:
            return None
        host_part, port_str = parts
        if not port_str.isdigit() or not (1 <= int(port_str) <= 65535):
            return None
    else:
        host_part = s
    host_part = host_part.lower().rstrip(".")
    if not host_part:
        return None
    # Allow IPv4 literal or valid DNS labels
    try:
        ipaddress.IPv4Address(host_part)
        return host_part
    except ValueError:
        pass
    labels = host_part.split(".")
    if any(not _HOSTNAME_LABEL_RE.match(lbl) for lbl in labels):
        return None
    return host_part


class DnsRebindingGuardMiddleware:
    """Pure-ASGI DNS-rebinding `Host` allowlist guard (exempts K8s `/healthz` & `/readyz`, fails closed)."""

    def __init__(
        self,
        app: Any,
        *,
        allowed_hosts: Iterable[str],
        exempt_paths: frozenset[str] = DEFAULT_HOST_GUARD_EXEMPT_PATHS,
    ) -> None:
        self.app = app
        self._allowed_hosts: frozenset[str] = frozenset(
            h.strip().lower().rstrip(".") for h in allowed_hosts if h and h.strip()
        )
        self._exempt_paths = exempt_paths

    @staticmethod
    def _extract_host_header(scope: Mapping[str, Any]) -> str | None:
        for k, v in scope.get("headers") or ():
            if isinstance(k, bytes) and isinstance(v, bytes) and k.lower() == b"host":
                return v.decode("latin1")
        return None

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        scope_type = scope.get("type")
        if scope_type not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        path = str(scope.get("path") or "/")
        if path in self._exempt_paths:
            await self.app(scope, receive, send)
            return

        parsed_host = parse_http_host_header(self._extract_host_header(scope))
        if not self._allowed_hosts or parsed_host is None or parsed_host not in self._allowed_hosts:
            if scope_type == "websocket":
                await send({"type": "websocket.close", "code": 4403, "reason": "DNS_REBINDING_BLOCKED"})
                return
            body = json.dumps(
                {
                    "error": "DNS_REBINDING_BLOCKED",
                    "message": "Forbidden or malformed Host header.",
                }
            ).encode("utf-8")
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

DEFAULT_EXEMPT_OPS_PATHS: frozenset[str] = frozenset(
    {
        "/healthz",
        "/health",
        "/v1/health",
        "/readyz",
        "/metrics",
        "/v1/metrics",
        "/.well-known/oauth-protected-resource",
        "/.well-known/agent-card.json",
    }
)

_SENSITIVE_LOG_KEYS: frozenset[str] = frozenset(
    {
        "authorization",
        "api_key",
        "apikey",
        "password",
        "passwd",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "client_secret",
        "cookie",
        "set-cookie",
        "private_key",
        "hmac_secret",
    }
)

_DYNAMIC_SEGMENT_RE = re.compile(
    r"^(?:[0-9a-fA-F]{8,}|[0-9]+|(?:run|sess|doc|req|job|batch|tkt|usr|call|prop|rev|trace)_[A-Za-z0-9_-]{4,})$"
)
_BEARER_INLINE_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE)


def normalize_route_bucket(path: str) -> str:
    """Collapse high-cardinality ID segments in URL paths for safe metrics & rate-limit keys."""
    raw = (path or "/").split("?", 1)[0].strip()
    if not raw.startswith("/"):
        raw = "/" + raw
    if raw == "/mcp" or raw.startswith("/mcp/"):
        return "/mcp"
    parts = [p for p in raw.split("/") if p]
    normalized: list[str] = []
    for seg in parts:
        if _DYNAMIC_SEGMENT_RE.match(seg):
            normalized.append(":id")
        else:
            normalized.append(seg.lower())
    return "/" + "/".join(normalized)


def _escape_prom_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _format_prom_labels(labels: Mapping[str, str]) -> str:
    if not labels:
        return ""
    pairs = [f'{k}="{_escape_prom_label(str(v))}"' for k, v in sorted(labels.items())]
    return "{" + ",".join(pairs) + "}"


class MeowMetricsRegistry:
    """Zero-dependency thread-safe Prometheus text-format (0.0.4) counter and gauge registry."""

    def __init__(self, *, service_name: str = "meow-service", max_series: int = 2000) -> None:
        self.service_name = service_name
        self._max_series = max(32, int(max_series))
        self._lock = threading.Lock()
        self._types: dict[str, str] = {
            "meow_http_requests_total": "counter",
            "meow_http_errors_total": "counter",
            "meow_rate_limit_rejected_total": "counter",
            "meow_llm_calls_total": "counter",
            "meow_tool_calls_total": "counter",
            "meow_budget_usd_total": "counter",
            "meow_kill_switch_active": "gauge",
        }
        self._help: dict[str, str] = {
            "meow_http_requests_total": "Total HTTP requests processed by the service.",
            "meow_http_errors_total": "Total HTTP requests resulting in 4xx or 5xx responses.",
            "meow_rate_limit_rejected_total": "Total requests rejected by tenant rate limiter (HTTP 429 / WS 4429).",
            "meow_llm_calls_total": "Total model adapter calls executed by the service.",
            "meow_tool_calls_total": "Total tool executions dispatched by the service.",
            "meow_budget_usd_total": "Cumulative LLM and compute spend in USD.",
            "meow_kill_switch_active": "1 when service kill switch is active (non-normal), else 0.",
        }
        self._values: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}

    def inc(
        self,
        name: str,
        amount: float = 1.0,
        *,
        labels: Mapping[str, str] | None = None,
        help_text: str = "",
    ) -> None:
        lbl_items = tuple(sorted((str(k), str(v)) for k, v in (labels or {}).items()))
        with self._lock:
            self._types.setdefault(name, "counter")
            if help_text:
                self._help.setdefault(name, help_text)
            key = (name, lbl_items)
            if key not in self._values and len(self._values) >= self._max_series:
                key = (name, (("overflow", "true"), ("service", self.service_name)))
            self._values[key] = self._values.get(key, 0.0) + float(amount)

    def set_gauge(
        self,
        name: str,
        value: float,
        *,
        labels: Mapping[str, str] | None = None,
        help_text: str = "",
    ) -> None:
        lbl_items = tuple(sorted((str(k), str(v)) for k, v in (labels or {}).items()))
        with self._lock:
            self._types[name] = "gauge"
            if help_text:
                self._help.setdefault(name, help_text)
            key = (name, lbl_items)
            if key not in self._values and len(self._values) >= self._max_series:
                return
            self._values[key] = float(value)

    def snapshot(self) -> dict[str, list[dict[str, Any]]]:
        with self._lock:
            out: dict[str, list[dict[str, Any]]] = {}
            for (name, lbl_items), val in sorted(self._values.items()):
                out.setdefault(name, []).append({"labels": dict(lbl_items), "value": val})
            return out

    def render_prometheus_text(
        self,
        *,
        kill_switch_level: str | None = None,
        extra_gauges: Iterable[tuple[str, str, Mapping[str, str], float]] = (),
    ) -> str:
        """Render all registered counters/gauges in strict Prometheus text exposition format 0.0.4."""
        lines: list[str] = []
        with self._lock:
            grouped: dict[str, list[tuple[tuple[tuple[str, str], ...], float]]] = {}
            for (name, lbl_items), val in sorted(self._values.items()):
                grouped.setdefault(name, []).append((lbl_items, val))
            types_copy = dict(self._types)
            help_copy = dict(self._help)

        if kill_switch_level is not None:
            norm_lv = kill_switch_level.strip().lower() or "normal"
            active_val = 0.0 if norm_lv == "normal" else 1.0
            ks_labels = (("level", norm_lv), ("service", self.service_name))
            grouped["meow_kill_switch_active"] = [(ks_labels, active_val)]
            types_copy["meow_kill_switch_active"] = "gauge"
            help_copy.setdefault(
                "meow_kill_switch_active",
                "1 when service kill switch is active (non-normal), else 0.",
            )

        for g_name, g_help, g_labels, g_val in extra_gauges:
            types_copy[g_name] = "gauge"
            if g_help:
                help_copy.setdefault(g_name, g_help)
            lbl_tuple = tuple(sorted((str(k), str(v)) for k, v in g_labels.items()))
            grouped.setdefault(g_name, []).append((lbl_tuple, float(g_val)))

        for metric_name in sorted(grouped):
            help_line = help_copy.get(metric_name)
            if help_line:
                lines.append(f"# HELP {metric_name} {help_line}")
            lines.append(f"# TYPE {metric_name} {types_copy.get(metric_name, 'counter')}")
            for lbl_items, val in grouped[metric_name]:
                rendered_val = f"{int(val)}" if val.is_integer() else f"{val:.6f}".rstrip("0").rstrip(".")
                lines.append(f"{metric_name}{_format_prom_labels(dict(lbl_items))} {rendered_val}")

        return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Redacting JSON Structured Logging (B-04)
# ---------------------------------------------------------------------------


def redact_log_text(
    text: str,
    *,
    pii_redactor: FailClosedPiiRedactor | None = None,
    secret_redactor: EightEncodingStreamRedactor | None = None,
) -> str:
    """Scrub URL query secrets, Bearer tokens, API keys, and PII from log text fail-closed."""
    pii = pii_redactor or FailClosedPiiRedactor()
    sec = secret_redactor or EightEncodingStreamRedactor()
    cleaned = scrub_urls_for_logs(text)
    cleaned = _BEARER_INLINE_RE.sub("Bearer [REDACTED_TOKEN]", cleaned)
    cleaned, _ = sec.redact_text(cleaned)
    cleaned = pii.redact(cleaned).redacted_text
    if contains_plaintext_credential(cleaned):
        cleaned = "[REDACTED_CREDENTIAL_PAYLOAD]"
    return cleaned


def _redact_extra_value(
    key: str,
    value: Any,
    *,
    pii_redactor: FailClosedPiiRedactor,
    secret_redactor: EightEncodingStreamRedactor,
) -> Any:
    if key.strip().lower() in _SENSITIVE_LOG_KEYS:
        return "[REDACTED]"
    if isinstance(value, str):
        return redact_log_text(value, pii_redactor=pii_redactor, secret_redactor=secret_redactor)
    if isinstance(value, dict):
        return {
            str(k): _redact_extra_value(
                str(k),
                v,
                pii_redactor=pii_redactor,
                secret_redactor=secret_redactor,
            )
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [
            _redact_extra_value(key, item, pii_redactor=pii_redactor, secret_redactor=secret_redactor)
            for item in value
        ]
    return value


class RedactingJsonLogFormatter(logging.Formatter):
    """Single-line JSON log formatter applying automatic secret, URL-query, and PII redaction."""

    _STANDARD_RECORD_ATTRS = frozenset(
        {
            "name",
            "msg",
            "args",
            "levelname",
            "levelno",
            "pathname",
            "filename",
            "module",
            "exc_info",
            "exc_text",
            "stack_info",
            "lineno",
            "funcName",
            "created",
            "msecs",
            "relativeCreated",
            "thread",
            "threadName",
            "processName",
            "process",
            "message",
            "asctime",
            "taskName",
        }
    )

    def __init__(
        self,
        *,
        service_name: str,
        secrets_to_guard: Iterable[str] = (),
    ) -> None:
        super().__init__()
        self.service_name = service_name
        self._pii = FailClosedPiiRedactor()
        self._secret = EightEncodingStreamRedactor(list(secrets_to_guard))

    def format(self, record: logging.LogRecord) -> str:
        raw_message = record.getMessage()
        entry: dict[str, Any] = {
            "timestamp": utc_now_iso(),
            "level": record.levelname,
            "service": self.service_name,
            "logger": record.name,
            "message": redact_log_text(
                raw_message,
                pii_redactor=self._pii,
                secret_redactor=self._secret,
            ),
        }
        for key, val in record.__dict__.items():
            if key in self._STANDARD_RECORD_ATTRS or key.startswith("_"):
                continue
            entry[key] = _redact_extra_value(
                key,
                val,
                pii_redactor=self._pii,
                secret_redactor=self._secret,
            )
        if record.exc_info:
            entry["exception"] = redact_log_text(
                self.formatException(record.exc_info),
                pii_redactor=self._pii,
                secret_redactor=self._secret,
            )
        return json.dumps(entry, ensure_ascii=False, default=str)


def configure_runtime_logging(
    service_name: str,
    *,
    level: int = logging.INFO,
    stream: Any | None = None,
    logger_name: str | None = None,
    secrets_to_guard: Iterable[str] = (),
    force: bool = False,
) -> logging.Logger:
    """Configure a structured redacting JSON logger for any Meow backend or worker."""
    target = logging.getLogger(logger_name) if logger_name is not None else logging.getLogger()
    if force:
        target.handlers.clear()
    if not target.handlers or force:
        handler = logging.StreamHandler(stream or sys.stderr)
        handler.setFormatter(
            RedactingJsonLogFormatter(
                service_name=service_name,
                secrets_to_guard=secrets_to_guard,
            )
        )
        target.addHandler(handler)
    target.setLevel(level)
    return target


# ---------------------------------------------------------------------------
# Unified Tenant Rate Limiting (B-02: Local AtomicBoundedRateLimiter + Optional Redis)
# ---------------------------------------------------------------------------

_REDIS_FIXED_WINDOW_LUA = """
local current = redis.call('INCR', KEYS[1])
if current == 1 then
    redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
end
local ttl = redis.call('TTL', KEYS[1])
return {current, ttl}
"""


class TenantRateLimiter:
    """Tenant + route rate limiter reusing `AtomicBoundedRateLimiter` with optional Redis atomic backend."""

    def __init__(
        self,
        *,
        max_requests_per_minute: int = 300,
        max_tracked_keys: int = 10_000,
        redis_url: str | None = None,
        redis_client: Any | None = None,
        key_prefix: str = "meow:rl",
    ) -> None:
        self.max_requests_per_minute = max(1, int(max_requests_per_minute))
        self._local = AtomicBoundedRateLimiter(
            max_requests_per_minute=self.max_requests_per_minute,
            max_tracked_keys=max_tracked_keys,
        )
        self._key_prefix = key_prefix
        self._redis_client: Any | None = redis_client
        self._owns_redis_client: bool = False
        if self._redis_client is None and redis_url:
            try:
                redis_asyncio = importlib.import_module("redis.asyncio")
                self._redis_client = redis_asyncio.from_url(redis_url, decode_responses=True)
                self._owns_redis_client = True
            except Exception as exc:
                _LOGGER.warning(
                    "REDIS_RATE_LIMITER_UNAVAILABLE: redis_url configured but redis.asyncio failed to initialize (%s); "
                    "falling back to local bounded AtomicBoundedRateLimiter.",
                    exc,
                )
                self._redis_client = None

    @property
    def uses_redis(self) -> bool:
        return self._redis_client is not None

    async def aclose(self) -> None:
        """Close the async Redis client pool if owned by this rate limiter."""
        client = self._redis_client
        if client is not None and self._owns_redis_client:
            close_fn = getattr(client, "aclose", None) or getattr(client, "close", None)
            if callable(close_fn):
                res = close_fn()
                if inspect.isawaitable(res):
                    await res
        self._redis_client = None
        self._owns_redis_client = False

    async def check(
        self,
        tenant_id: str,
        route: str,
        method: str = "POST",
        *,
        now_ts: float | None = None,
    ) -> RateLimitVerdict:
        norm_tenant = (tenant_id or "anonymous").strip().lower() or "anonymous"
        norm_route = normalize_route_bucket(route)
        bucket_key = f"{norm_tenant}:{method.upper()}:{norm_route}"

        if self._redis_client is not None:
            minute_slot = int((time.time() if now_ts is None else now_ts) // 60)
            redis_key = f"{self._key_prefix}:{bucket_key}:{minute_slot}"
            try:
                res = await self._redis_client.eval(_REDIS_FIXED_WINDOW_LUA, 1, redis_key, 60)
                count = int(res[0])
                ttl = max(1, int(res[1])) if len(res) > 1 and int(res[1]) > 0 else 60
                if count > self.max_requests_per_minute:
                    return RateLimitVerdict(
                        allowed=False,
                        retry_after_seconds=float(ttl),
                        remaining=0,
                        reason="REDIS_RPM_LIMIT_EXCEEDED",
                    )
                return RateLimitVerdict(
                    allowed=True,
                    retry_after_seconds=0.0,
                    remaining=max(0, self.max_requests_per_minute - count),
                    reason="OK",
                )
            except Exception:
                # Fail-closed fallback onto bounded local limiter rather than failing open
                return self._local.check_and_consume(bucket_key, now_ts=now_ts)

        return self._local.check_and_consume(bucket_key, now_ts=now_ts)


def extract_rate_limit_tenant(headers: Mapping[str, str], client_host: str | None = None) -> str:
    """Resolve pre-auth rate-limit key strictly by peer IP (never trusting unverified client headers)."""
    del headers
    return f"ip:{(client_host or 'local').strip() or 'local'}"


def make_tenant_rate_limit_dependency(
    *,
    limiter: TenantRateLimiter | None = None,
    max_requests_per_minute: int = 300,
    redis_url: str | None = None,
    metrics: MeowMetricsRegistry | None = None,
    service_name: str = "meow-service",
) -> Callable[..., Awaitable[RateLimitVerdict]]:
    """Create a FastAPI dependency enforcing per-(tenant, route) 429 rate limiting with `Retry-After`."""
    from fastapi import HTTPException, Request

    resolved_limiter = limiter or TenantRateLimiter(
        max_requests_per_minute=max_requests_per_minute,
        redis_url=redis_url,
    )

    async def _enforce_rate_limit(request: Any) -> RateLimitVerdict:
        client_host = request.client.host if request.client else "local"
        tenant_id = getattr(request.state, "tenant_id", None) or extract_rate_limit_tenant(
            request.headers,
            client_host=client_host,
        )
        route_bucket = normalize_route_bucket(request.url.path)
        verdict = await resolved_limiter.check(tenant_id, route_bucket, request.method)
        if not verdict.allowed:
            if metrics is not None:
                metrics.inc(
                    "meow_rate_limit_rejected_total",
                    labels={
                        "service": service_name,
                        "route": route_bucket,
                        "reason": verdict.reason,
                    },
                )
            retry_after = str(max(1, int(verdict.retry_after_seconds + 0.999)))
            raise HTTPException(
                status_code=429,
                detail={
                    "code": "RATE_LIMIT_EXCEEDED",
                    "message": "Tenant rate limit exceeded; retry after cooldown.",
                    "reason": verdict.reason,
                    "retry_after_seconds": verdict.retry_after_seconds,
                },
                headers={
                    "Retry-After": retry_after,
                    "X-RateLimit-Remaining": "0",
                },
            )
        return verdict

    # FastAPI resolves stringified future annotations against module globals; bind Request explicitly
    # so optional fastapi import remains lazy while FastAPI injects the Request object reliably.
    _enforce_rate_limit.__annotations__["request"] = Request
    return _enforce_rate_limit


class TenantRateLimitAndMetricsMiddleware:
    """Pure ASGI middleware enforcing tenant rate limits (HTTP, /mcp, WS) & recording Prometheus counters."""

    def __init__(
        self,
        app: Any,
        *,
        service_name: str,
        limiter: TenantRateLimiter,
        metrics: MeowMetricsRegistry,
        exempt_paths: frozenset[str] = DEFAULT_EXEMPT_OPS_PATHS,
    ) -> None:
        self.app = app
        self.service_name = service_name
        self.limiter = limiter
        self.metrics = metrics
        self.exempt_paths = exempt_paths

    @staticmethod
    def _headers_from_scope(scope: Mapping[str, Any]) -> dict[str, str]:
        raw_headers = scope.get("headers") or ()
        out: dict[str, str] = {}
        for k, v in raw_headers:
            if isinstance(k, bytes) and isinstance(v, bytes):
                out[k.decode("latin1").lower()] = v.decode("latin1")
        return out

    @staticmethod
    def _preauth_rate_bucket(path: str) -> str:
        """Coarse pre-auth bucket preventing 404-path fuzzing from bypassing RPM or saturating the table."""
        raw = (path or "/").split("?", 1)[0].strip()
        if raw == "/mcp" or raw.startswith("/mcp/"):
            return "/mcp"
        parts = [p.lower() for p in raw.split("/") if p]
        if not parts:
            return "/"
        if parts[0] == "v1" and len(parts) >= 2:
            return f"/v1/{parts[1]}"
        return f"/{parts[0]}"

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        scope_type = scope.get("type")
        if scope_type not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path") or "/")
        preauth_bucket = self._preauth_rate_bucket(path)
        client = scope.get("client")
        client_host = str(client[0]) if isinstance(client, (tuple, list)) and client else "local"
        peer_key = f"ip:{client_host.strip() or 'local'}"

        if scope_type == "websocket":
            verdict = await self.limiter.check(peer_key, preauth_bucket, "WS")
            if not verdict.allowed:
                self.metrics.inc(
                    "meow_rate_limit_rejected_total",
                    labels={
                        "service": self.service_name,
                        "route": preauth_bucket,
                        "reason": verdict.reason,
                    },
                )
                await send({"type": "websocket.close", "code": 4429, "reason": "RATE_LIMIT_EXCEEDED"})
                return
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method") or "GET").upper()
        remaining_hdr: str | None = None
        if path not in self.exempt_paths:
            verdict = await self.limiter.check(peer_key, preauth_bucket, method)
            if not verdict.allowed:
                self.metrics.inc(
                    "meow_rate_limit_rejected_total",
                    labels={
                        "service": self.service_name,
                        "route": preauth_bucket,
                        "reason": verdict.reason,
                    },
                )
                self.metrics.inc(
                    "meow_http_requests_total",
                    labels={
                        "service": self.service_name,
                        "method": method,
                        "route": preauth_bucket,
                        "status": "429",
                    },
                )
                self.metrics.inc(
                    "meow_http_errors_total",
                    labels={
                        "service": self.service_name,
                        "method": method,
                        "route": preauth_bucket,
                        "status": "429",
                    },
                )
                retry_after = str(max(1, int(verdict.retry_after_seconds + 0.999)))
                body = json.dumps(
                    {
                        "code": "RATE_LIMIT_EXCEEDED",
                        "message": "Rate limit exceeded; retry after cooldown.",
                        "reason": verdict.reason,
                        "retry_after_seconds": verdict.retry_after_seconds,
                    }
                ).encode("utf-8")
                await send(
                    {
                        "type": "http.response.start",
                        "status": 429,
                        "headers": [
                            (b"content-type", b"application/json"),
                            (b"retry-after", retry_after.encode("ascii")),
                            (b"x-ratelimit-remaining", b"0"),
                            (b"content-length", str(len(body)).encode("ascii")),
                        ],
                    }
                )
                await send({"type": "http.response.body", "body": body})
                return
            remaining_hdr = str(verdict.remaining)

        captured_status = 500

        async def _send_wrapper(message: dict[str, Any]) -> None:
            nonlocal captured_status
            if message.get("type") == "http.response.start":
                captured_status = int(message.get("status", 200))
                if remaining_hdr is not None:
                    raw_hdrs = list(message.get("headers") or [])
                    raw_hdrs.append((b"x-ratelimit-remaining", remaining_hdr.encode("ascii")))
                    message = {**message, "headers": raw_hdrs}
            await send(message)

        try:
            await self.app(scope, receive, _send_wrapper)
        finally:
            status_str = str(captured_status)
            route_obj = scope.get("route")
            matched_path = getattr(route_obj, "path", None)
            if isinstance(matched_path, str) and matched_path:
                metric_route = matched_path
            elif path == "/mcp" or path.startswith("/mcp/"):
                metric_route = "/mcp"
            elif captured_status == 404:
                metric_route = "__unmatched__"
            else:
                metric_route = normalize_route_bucket(path)
            self.metrics.inc(
                "meow_http_requests_total",
                labels={
                    "service": self.service_name,
                    "method": method,
                    "route": metric_route,
                    "status": status_str,
                },
            )
            if captured_status >= 400:
                self.metrics.inc(
                    "meow_http_errors_total",
                    labels={
                        "service": self.service_name,
                        "method": method,
                        "route": metric_route,
                        "status": status_str,
                    },
                )


class MCPBearerAuthMiddleware:
    """Pure ASGI fail-closed Bearer auth guard for mounted `/mcp` endpoints (RFC 9728 WWW-Authenticate)."""

    def __init__(
        self,
        app: Any,
        *,
        verifier: Callable[[str | None], Any],
        require_auth: bool = True,
        mcp_prefix: str = "/mcp",
        resource_metadata_path: str = "/.well-known/oauth-protected-resource",
        context_binder: Callable[[Any], AbstractContextManager[Any]] | None = None,
    ) -> None:
        self.app = app
        self._verifier = verifier
        self._require_auth = require_auth
        self._prefix = mcp_prefix.rstrip("/") or "/mcp"
        self._resource_metadata = resource_metadata_path
        self._context_binder = context_binder

    @staticmethod
    def _extract_auth_header(scope: Mapping[str, Any]) -> str | None:
        for k, v in scope.get("headers") or ():
            if isinstance(k, bytes) and isinstance(v, bytes) and k.lower() == b"authorization":
                return v.decode("latin1")
        return None

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        path = str(scope.get("path") or "")
        if not (path == self._prefix or path.startswith(self._prefix + "/")):
            await self.app(scope, receive, send)
            return

        auth_header = self._extract_auth_header(scope)
        if not auth_header:
            if not self._require_auth:
                await self.app(scope, receive, send)
                return
            body = json.dumps(
                {"error": "AUTH_CONTEXT_MISSING", "message": "Bearer token required for /mcp."}
            ).encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": 401,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (
                            b"www-authenticate",
                            f'Bearer resource_metadata="{self._resource_metadata}"'.encode("ascii"),
                        ),
                        (b"cache-control", b"private, no-store"),
                        (b"content-length", str(len(body)).encode("ascii")),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return

        try:
            verified = self._verifier(auth_header)
            if inspect.isawaitable(verified):
                principal = await verified
            else:
                principal = verified
        except Exception as exc:
            err_code = str(getattr(exc, "code", None) or getattr(exc, "error_code", None) or "AUTH_INVALID")
            status = int(getattr(exc, "status_code", 403 if "AUD_MISMATCH" in err_code else 401))
            if status not in (401, 403):
                status = 401
            body = json.dumps({"error": err_code, "message": "Unauthorized MCP Bearer token."}).encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": status,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (
                            b"www-authenticate",
                            f'Bearer resource_metadata="{self._resource_metadata}"'.encode("ascii"),
                        ),
                        (b"cache-control", b"private, no-store"),
                        (b"content-length", str(len(body)).encode("ascii")),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return

        state = scope.setdefault("state", {})
        if isinstance(state, dict):
            state["mcp_principal"] = principal

        ctx_token = MCP_PRINCIPAL_CTX.set(principal)
        cm = self._context_binder(principal) if self._context_binder is not None else nullcontext()
        try:
            with cm:
                await self.app(scope, receive, send)
        finally:
            MCP_PRINCIPAL_CTX.reset(ctx_token)


def mount_metrics_route(
    app: Any,
    *,
    service_name: str,
    metrics_registry: MeowMetricsRegistry | None = None,
    kill_switch_provider: Callable[[], str] | None = None,
    extra_gauges_provider: Callable[[], Iterable[tuple[str, str, Mapping[str, str], float]]] | None = None,
    metrics_bearer_token: str | None = None,
    environment: str | None = None,
) -> MeowMetricsRegistry:
    """Mount standardized `GET /metrics` (`text/plain; version=0.0.4`) on a FastAPI app.

    Fail-closed outside dev: rejects requests with HTTP 503 if `MEOW_METRICS_BEARER_TOKEN` is unset or weak.
    """
    import hmac as _hmac

    from fastapi import Header, HTTPException, Response

    registry = metrics_registry or getattr(app.state, "metrics_registry", None) or MeowMetricsRegistry(
        service_name=service_name
    )
    app.state.metrics_registry = registry

    existing_paths: set[tuple[str, str]] = set()
    for route in getattr(app, "routes", []):
        path = getattr(route, "path", None)
        raw_methods: object = getattr(route, "methods", None)
        if isinstance(path, str) and isinstance(raw_methods, (set, frozenset, list, tuple)):
            for m in raw_methods:
                if isinstance(m, str):
                    existing_paths.add((m.upper(), path))

    if ("GET", "/metrics") in existing_paths:
        return registry

    expected_token = (
        metrics_bearer_token
        if metrics_bearer_token is not None
        else os.environ.get("MEOW_METRICS_BEARER_TOKEN", "").strip()
    )
    resolved_env = resolve_strict_environment(explicit=environment)
    non_dev = not is_dev_environment(resolved_env)
    token_misconfigured = False
    if non_dev:
        if not expected_token:
            token_misconfigured = True
        else:
            try:
                validate_production_secret(
                    expected_token,
                    field_name="MEOW_METRICS_BEARER_TOKEN",
                    environment=resolved_env,
                    min_length=24,
                )
            except ValueError:
                token_misconfigured = True

    async def _meowcore_metrics(authorization: str | None = Header(default=None)) -> Response:
        if non_dev and token_misconfigured:
            raise HTTPException(
                status_code=503,
                detail="METRICS_BEARER_TOKEN_NOT_CONFIGURED_FAIL_CLOSED",
            )
        if expected_token or non_dev:
            if not authorization or not authorization.startswith("Bearer "):
                raise HTTPException(status_code=401, detail="METRICS_BEARER_TOKEN_REQUIRED")
            provided = authorization.removeprefix("Bearer ").strip()
            if not _hmac.compare_digest(provided, expected_token):
                raise HTTPException(status_code=403, detail="INVALID_METRICS_BEARER_TOKEN")
        ks_level = kill_switch_provider() if kill_switch_provider is not None else "normal"
        extra = extra_gauges_provider() if extra_gauges_provider is not None else ()
        body = registry.render_prometheus_text(kill_switch_level=ks_level, extra_gauges=extra)
        return Response(content=body, media_type=PROMETHEUS_CONTENT_TYPE)

    app.add_api_route("/metrics", _meowcore_metrics, methods=["GET"])
    return registry


def install_standard_http_governance(
    app: Any,
    *,
    service_name: str,
    max_requests_per_minute: int | None = None,
    redis_url: str | None = None,
    redis_client: Any | None = None,
    metrics_registry: MeowMetricsRegistry | None = None,
    kill_switch_provider: Callable[[], str] | None = None,
    extra_gauges_provider: Callable[[], Iterable[tuple[str, str, Mapping[str, str], float]]] | None = None,
    metrics_bearer_token: str | None = None,
    mount_metrics: bool = True,
    exempt_paths: frozenset[str] = DEFAULT_EXEMPT_OPS_PATHS,
    environment: str | None = None,
    allowed_hosts: frozenset[str] | None = None,
) -> tuple[TenantRateLimiter, MeowMetricsRegistry]:
    """One-call governance bootstrapper installing rate limiting, optional DNS-rebinding guard, and `/metrics`."""
    if max_requests_per_minute is None:
        raw_rpm = os.environ.get("MEOW_RATE_LIMIT_RPM", "").strip()
        resolved_rpm = int(raw_rpm) if raw_rpm.isdigit() and int(raw_rpm) > 0 else 300
    else:
        resolved_rpm = max(1, int(max_requests_per_minute))

    resolved_redis_url = redis_url if redis_url is not None else (os.environ.get("REDIS_URL", "").strip() or None)
    registry = metrics_registry or getattr(app.state, "metrics_registry", None) or MeowMetricsRegistry(
        service_name=service_name
    )
    limiter = TenantRateLimiter(
        max_requests_per_minute=resolved_rpm,
        redis_url=resolved_redis_url,
        redis_client=redis_client,
    )
    app.state.metrics_registry = registry
    app.state.rate_limiter = limiter

    app.add_middleware(
        TenantRateLimitAndMetricsMiddleware,
        service_name=service_name,
        limiter=limiter,
        metrics=registry,
        exempt_paths=exempt_paths,
    )
    if allowed_hosts is not None:
        # Registered LAST so Starlette LIFO executes DnsRebindingGuardMiddleware OUTERMOST.
        app.add_middleware(
            DnsRebindingGuardMiddleware,
            allowed_hosts=allowed_hosts,
        )
    if mount_metrics:
        mount_metrics_route(
            app,
            service_name=service_name,
            metrics_registry=registry,
            kill_switch_provider=kill_switch_provider,
            extra_gauges_provider=extra_gauges_provider,
            metrics_bearer_token=metrics_bearer_token,
            environment=environment,
        )
    return limiter, registry
