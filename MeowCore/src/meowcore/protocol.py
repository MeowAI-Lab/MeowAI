"""Cross-Template Wire Protocol Helpers: AG-UI 1.0 SSE Framing, Standard Error Envelope, Ops Routes.

Standardizes API surface across all 7 Python backends while remaining 100% backward-compatible:
- `GET /healthz` returning canonical `{status, service, kill_switch, version}`
- `POST /v1/admin/kill-switch` accepting BOTH `{level, reason}` AND legacy `{active: bool}`
- `format_agui_sse(event_type, payload, seq=...)` for unified AG-UI 1.0 SSE streaming
- `parse_org_and_trace_headers(headers)` for consistent `X-Org-Id` / `X-Tenant-Id` / `traceparent`
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from typing import Any

from pydantic import BaseModel, Field

from meowcore.crypto import utc_now_iso
from meowcore.governance import StandardKillSwitchController


class MeowErrorEnvelope(BaseModel):
    code: str
    message: str
    retryable: bool = False
    trace_id: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class KillSwitchPayload(BaseModel):
    level: str | None = None
    active: bool | None = None
    reason: str = ""
    updated_by: str = "ops"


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
    mount_kill_switch: bool = True,
    extra_health_provider: Callable[[], dict[str, Any]] | None = None,
) -> StandardKillSwitchController:
    """Mount standardized `GET /healthz` and `POST /v1/admin/kill-switch` onto any FastAPI app.

    Checks existing routes first so it never clashes with existing custom endpoints.
    """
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

    if mount_kill_switch and ("POST", "/v1/admin/kill-switch") not in existing_paths:
        async def _meowcore_set_kill_switch(req: KillSwitchPayload) -> dict[str, Any]:
            state = controller.update(
                level=req.level,
                active=req.active,
                reason=req.reason,
                updated_by=req.updated_by,
            )
            return {
                "ok": True,
                "service": service_name,
                **state.to_dict(),
            }

        app.add_api_route("/v1/admin/kill-switch", _meowcore_set_kill_switch, methods=["POST"])

    return controller
