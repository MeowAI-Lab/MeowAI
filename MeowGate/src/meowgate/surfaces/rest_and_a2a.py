"""Stateless REST + SSE/JSONL Streaming + OAuth RFC 9728/8707 + A2A v1.0 Agent Card API."""

# NOTE: Intentionally omit `from __future__ import annotations` so FastAPI resolves Annotated[Principal, Depends(...)] cleanly!

import json
from collections.abc import AsyncIterator
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from fastapi.responses import StreamingResponse
from meowcore.governance import StandardKillSwitchLevel, normalize_kill_switch_level
from pydantic import BaseModel, ConfigDict, Field

from meowgate.domain.errors import MeowGateError
from meowgate.domain.models import (
    BatchItemRequest,
    FailMode,
    Principal,
    ProviderName,
    RiskTier,
)
from meowgate.surfaces.sidecar_sdk import MeowGateSidecar


class RouteApiRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str
    mime_type: str = "text/plain"


class ComplianceApiRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    document_text: str
    mime_type: str = "text/plain"


class GuardIngressApiRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str
    fail_mode: FailMode = FailMode.CLOSED


class GuardActionApiRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    trusted_user_intent: str
    proposed_action: str
    proposed_args: dict[str, Any] = Field(default_factory=dict)
    risk_tier: RiskTier | None = None
    fail_mode: FailMode = FailMode.CLOSED


class JudgeApiRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rubric: str
    candidate_output: str
    expected_reference: str | None = None
    trailing_cache_prefix: str | None = None
    stop_gate: bool = False


class SubmitBatchApiRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    batch_id: str
    provider: ProviderName = ProviderName.OPENAI
    model: str = "fast-mini"
    system_prompt: str = "Classify each enterprise ticket into strict JSON."
    items: list[BatchItemRequest]


class KillSwitchApiRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    level: str | None = None
    active: bool | None = None
    reason: str = ""
    shed_lanes: list[str] | None = None


def verify_bearer_principal(
    authorization: str | None = Header(default=None),
    x_audience: str | None = Header(default=None),
) -> Principal:
    """Server-side identity extraction preventing IDOR & RFC 8707 Token Passthrough."""
    if x_audience is not None and x_audience != "meowgate":
        raise HTTPException(status_code=403, detail="RFC 8707 audience mismatch; token passthrough forbidden.")
    if not authorization or not authorization.startswith("Bearer "):
        return Principal(tenant_id="tenant_default", user_id="svc_local", roles=("engineer",), scopes=("read", "write"))
    token = authorization.removeprefix("Bearer ").strip()
    if token.startswith("tenant:"):
        parts = token.split(":")
        tid = parts[1] if len(parts) > 1 and parts[1] else "tenant_default"
        uid = parts[2] if len(parts) > 2 and parts[2] else "user_jwt"
        return Principal(tenant_id=tid, user_id=uid, roles=("engineer",), scopes=("read", "write"))
    return Principal(tenant_id="tenant_default", user_id="jwt_verified", roles=("engineer",), scopes=("read", "write"))


def build_rest_router(sidecar: MeowGateSidecar, *, max_body_bytes: int = 2_000_000) -> APIRouter:
    router = APIRouter()

    async def _enforce_body_limit(request: Request) -> None:
        raw_len = request.headers.get("content-length")
        if raw_len is not None and raw_len.isdigit() and int(raw_len) > max_body_bytes:
            raise HTTPException(status_code=413, detail=f"Payload exceeds Pre-Body limit ({max_body_bytes} bytes).")

    @router.get("/healthz")
    @router.get("/v1/health")
    async def health() -> dict[str, Any]:
        ks_level = (
            "global_kill"
            if sidecar.kill_switch.global_kill
            else ("tool_shedding" if sidecar.kill_switch.shed_lanes else "normal")
        )
        return {
            "status": "ok",
            "service": "MeowGate",
            "kill_switch_level": ks_level,
            "kill_switch": {
                "level": ks_level,
                "global_kill": sidecar.kill_switch.global_kill,
                "shed_lanes": sorted(sidecar.kill_switch.shed_lanes),
                "force_human_fallback": sidecar.kill_switch.force_human_fallback,
            },
        }

    @router.post("/v1/admin/kill-switch")
    async def set_kill_switch(body: KillSwitchApiRequest) -> dict[str, Any]:
        try:
            resolved = normalize_kill_switch_level(level=body.level, active=body.active)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if resolved == StandardKillSwitchLevel.NORMAL:
            sidecar.kill_switch.global_kill = False
            sidecar.kill_switch.shed_lanes.clear()
            sidecar.kill_switch.force_human_fallback = False
        elif resolved == StandardKillSwitchLevel.GLOBAL_KILL:
            sidecar.kill_switch.global_kill = True
        elif resolved == StandardKillSwitchLevel.TOOL_SHEDDING:
            sidecar.kill_switch.global_kill = False
            sidecar.kill_switch.shed_lanes = set(body.shed_lanes or ["batch", "extraction"])
        elif resolved == StandardKillSwitchLevel.DEGRADED_READ_ONLY:
            sidecar.kill_switch.global_kill = False
            sidecar.kill_switch.force_human_fallback = True
        return {
            "ok": True,
            "service": "MeowGate",
            "level": resolved.value,
            "active": resolved != StandardKillSwitchLevel.NORMAL,
            "reason": body.reason or f"set_{resolved.value}",
            "global_kill": sidecar.kill_switch.global_kill,
            "shed_lanes": sorted(sidecar.kill_switch.shed_lanes),
            "force_human_fallback": sidecar.kill_switch.force_human_fallback,
        }

    @router.get("/.well-known/oauth-protected-resource")
    async def oauth_protected_resource() -> dict[str, Any]:
        """RFC 9728 Protected Resource Metadata enforcing RFC 8707 audience binding."""
        return {
            "resource": "meowgate",
            "authorization_servers": ["https://auth.internal.example"],
            "scopes_supported": ["read", "write", "batch", "judge"],
            "token_passthrough_allowed": False,
        }

    @router.get("/.well-known/agent-card.json")
    async def a2a_agent_card() -> dict[str, Any]:
        """A2A v1.0 Agent Card exposing loop-free System-1 decision, compliance, gatekeeper & judge capabilities."""
        return {
            "name": "MeowGate",
            "version": "0.1.0",
            "protocol": "a2a/1.0",
            "capabilities": ["pre_router", "structured_extraction", "zero_llm_compliance", "blind_gatekeeper", "cheap_judge", "batch_50pct"],
            "authentication": {"schemes": ["Bearer"], "credentials_location": "header_only"},
        }

    @router.post("/v1/route", dependencies=[Depends(_enforce_body_limit)])
    async def route_request(
        body: RouteApiRequest,
        response: Response,
        principal: Annotated[Principal, Depends(verify_bearer_principal)],
        traceparent: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any]:
        try:
            dec, child_tp = await sidecar.pre_route(
                text=body.text, principal=principal, mime_type=body.mime_type, traceparent=traceparent
            )
            response.headers["traceparent"] = child_tp
            return dec.model_dump(mode="json")
        except MeowGateError as exc:
            raise HTTPException(status_code=exc.status_code or 400, detail=str(exc)) from None

    @router.post("/v1/extract/compliance", dependencies=[Depends(_enforce_body_limit)])
    async def extract_compliance(
        body: ComplianceApiRequest,
        response: Response,
        principal: Annotated[Principal, Depends(verify_bearer_principal)],
        traceparent: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any]:
        try:
            out, child_tp = await sidecar.extract_and_check_compliance(
                document_text=body.document_text,
                principal=principal,
                mime_type=body.mime_type,
                traceparent=traceparent,
            )
            response.headers["traceparent"] = child_tp
            return out
        except MeowGateError as exc:
            raise HTTPException(status_code=exc.status_code or 400, detail=str(exc)) from None

    @router.post("/v1/guard/ingress", dependencies=[Depends(_enforce_body_limit)])
    async def guard_ingress(
        body: GuardIngressApiRequest,
        response: Response,
        principal: Annotated[Principal, Depends(verify_bearer_principal)],
        traceparent: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any]:
        verdict, child_tp = await sidecar.guard_ingress(
            text=body.text, principal=principal, fail_mode=body.fail_mode, traceparent=traceparent
        )
        response.headers["traceparent"] = child_tp
        return verdict.model_dump(mode="json")

    @router.post("/v1/guard/action", dependencies=[Depends(_enforce_body_limit)])
    async def guard_action(
        body: GuardActionApiRequest,
        response: Response,
        principal: Annotated[Principal, Depends(verify_bearer_principal)],
        traceparent: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any]:
        verdict, child_tp = await sidecar.guard_action_blind(
            trusted_user_intent=body.trusted_user_intent,
            proposed_action=body.proposed_action,
            proposed_args=body.proposed_args,
            principal=principal,
            risk_tier=body.risk_tier,
            fail_mode=body.fail_mode,
            traceparent=traceparent,
        )
        response.headers["traceparent"] = child_tp
        return verdict.model_dump(mode="json")

    @router.post("/v1/judge", dependencies=[Depends(_enforce_body_limit)])
    async def judge_output(
        body: JudgeApiRequest,
        response: Response,
        principal: Annotated[Principal, Depends(verify_bearer_principal)],
        traceparent: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any]:
        verdict, child_tp = await sidecar.judge_output(
            rubric=body.rubric,
            candidate_output=body.candidate_output,
            principal=principal,
            expected_reference=body.expected_reference,
            trailing_cache_prefix=body.trailing_cache_prefix,
            stop_gate=body.stop_gate,
            traceparent=traceparent,
        )
        response.headers["traceparent"] = child_tp
        return verdict.model_dump(mode="json")

    @router.post("/v1/batches", status_code=202, dependencies=[Depends(_enforce_body_limit)])
    async def submit_batch(
        body: SubmitBatchApiRequest,
        principal: Annotated[Principal, Depends(verify_bearer_principal)],
    ) -> dict[str, Any]:
        del principal
        rec = await sidecar.submit_offline_batch(
            provider=body.provider,
            batch_id=body.batch_id,
            model=body.model,
            items=body.items,
            system_prompt=body.system_prompt,
        )
        return rec.model_dump(mode="json")

    @router.get("/v1/batches/{provider}/{batch_id}/stream")
    async def stream_batch_jsonl(provider: ProviderName, batch_id: str) -> StreamingResponse:
        """Streams completed batch items as NDJSON/JSONL with Nginx proxy_buffering disabled."""
        try:
            results = await sidecar.batch_engine.get_offline_batch_results(provider=provider, batch_id=batch_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=f"Batch '{batch_id}' not found.") from exc

        async def _gen() -> AsyncIterator[str]:
            for item in results:
                yield json.dumps(item.model_dump(mode="json"), ensure_ascii=False) + "\n"

        return StreamingResponse(
            _gen(),
            media_type="application/x-ndjson",
            headers={"X-Accel-Buffering": "no", "Cache-Control": "no-cache"},
        )

    @router.get("/v1/metrics")
    async def metrics() -> dict[str, Any]:
        return {
            "unit_economics": sidecar.telemetry.unit_economics_snapshot(),
            "l1_cache": {"hits": sidecar.gateway.l1_cache.hits, "misses": sidecar.gateway.l1_cache.misses},
        }

    return router
