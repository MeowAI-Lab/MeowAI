"""Stateless REST + SSE/JSONL Streaming + OAuth RFC 9728/8707 + A2A v1.0 Agent Card API."""

# NOTE: Intentionally omit `from __future__ import annotations` so FastAPI resolves Annotated[Principal, Depends(...)] cleanly!

import json
import os
from collections.abc import AsyncIterator, Callable
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from meowcore.config_base import resolve_strict_environment, validate_production_secret
from meowcore.governance import StandardKillSwitchLevel
from meowcore.protocol import (
    BearerAuthError,
    KillSwitchPayload,
    issue_signed_bearer_token,
    make_bearer_admin_dependency,
    verify_signed_bearer_token,
)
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


class DecideApiRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str
    options: list[str] = Field(min_length=1)
    system_rubric: str = "Classify strictly into one option letter."
    abstain_label: str = "insufficient_evidence"


class OnlineBatchApiRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    items: list[BatchItemRequest]


class BatchAdviseApiRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    item_count: int = Field(ge=1)
    shared_prefix_tokens: int = Field(ge=0)
    per_item_dynamic_tokens: int = Field(ge=0)
    per_item_output_tokens: int = Field(ge=0)
    sla_hours: float = Field(default=24.0, gt=0.0)


class PipelineApiRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str
    mime_type: str = "text/plain"
    document_text: str | None = None
    decision_options: list[str] | None = None
    rubric: str | None = None
    expected_reference: str | None = None
    fail_mode: FailMode = FailMode.CLOSED


class KillSwitchApiRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    level: str | None = None
    active: bool | None = None
    reason: str = ""
    shed_lanes: list[str] | None = None


DEFAULT_DEV_GATE_HMAC_SECRET = "meowgate-dev-hmac-secret-must-be-32bytes-min!"
DEFAULT_DEV_GATE_ADMIN_TOKEN = "meowgate-dev-admin-token"


def issue_gate_bearer_token(
    *,
    secret: str = DEFAULT_DEV_GATE_HMAC_SECRET,
    tenant_id: str = "tenant_default",
    user_id: str = "usr_default",
    roles: tuple[str, ...] = ("engineer",),
    scopes: tuple[str, ...] = ("read", "write"),
    audience: str = "meowgate",
    ttl_seconds: int = 3600,
) -> str:
    """Issue an HMAC-SHA256 signed Bearer token accepted by MeowGate."""
    return issue_signed_bearer_token(
        secret=secret,
        tenant_id=tenant_id,
        user_id=user_id,
        roles=roles,
        scopes=scopes,
        audience=audience,
        ttl_seconds=ttl_seconds,
    )


def build_bearer_verifier(
    *,
    hmac_secret: str = DEFAULT_DEV_GATE_HMAC_SECRET,
    expected_audience: str = "meowgate",
) -> Callable[..., Principal]:
    """Build a fail-closed HMAC-SHA256 Bearer verifier preventing unsigned/forged identities."""

    def verify_bearer_principal(
        authorization: str | None = Header(default=None),
        x_audience: str | None = Header(default=None),
    ) -> Principal:
        if x_audience is not None and x_audience != expected_audience:
            raise HTTPException(
                status_code=403,
                detail="RFC 8707 audience mismatch; token passthrough forbidden.",
            )
        try:
            claims = verify_signed_bearer_token(
                authorization,
                secret=hmac_secret,
                expected_audience=expected_audience,
            )
        except BearerAuthError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.code) from exc
        return Principal(
            tenant_id=claims.tenant_id,
            user_id=claims.user_id,
            roles=claims.roles,
            scopes=claims.scopes,
        )

    return verify_bearer_principal


def verify_bearer_principal(
    authorization: str | None = Header(default=None),
    x_audience: str | None = Header(default=None),
) -> Principal:
    """Default signed Bearer verifier (delegates to HMAC-SHA256 verification; NEVER trusts unsigned tokens)."""
    secret = os.environ.get("MEOWGATE_HMAC_SECRET", DEFAULT_DEV_GATE_HMAC_SECRET)
    return build_bearer_verifier(hmac_secret=secret)(
        authorization=authorization,
        x_audience=x_audience,
    )


def build_rest_router(
    sidecar: MeowGateSidecar,
    *,
    max_body_bytes: int = 2_000_000,
    auth_hmac_secret: str | None = None,
    admin_bearer_token: str | None = None,
    environment: str | None = None,
) -> APIRouter:
    router = APIRouter()
    resolved_env = resolve_strict_environment("MEOWGATE", explicit=environment)
    resolved_secret = auth_hmac_secret or os.environ.get("MEOWGATE_HMAC_SECRET", DEFAULT_DEV_GATE_HMAC_SECRET)
    resolved_admin_token = admin_bearer_token or os.environ.get(
        "MEOWGATE_ADMIN_TOKEN", DEFAULT_DEV_GATE_ADMIN_TOKEN
    )
    validate_production_secret(resolved_secret, field_name="MEOWGATE_HMAC_SECRET", environment=resolved_env)
    validate_production_secret(
        resolved_admin_token,
        field_name="MEOWGATE_ADMIN_TOKEN",
        environment=resolved_env,
        min_length=24,
    )
    auth_dep = build_bearer_verifier(hmac_secret=resolved_secret)
    admin_dep = make_bearer_admin_dependency(
        admin_token=resolved_admin_token,
        hmac_secret=resolved_secret,
        expected_audience="meowgate",
    )

    AuthPrincipal = Annotated[Principal, Depends(auth_dep)]
    AdminPrincipal = Annotated[dict[str, Any], Depends(admin_dep)]

    async def _enforce_body_limit(request: Request) -> None:
        raw_len = request.headers.get("content-length")
        if raw_len is not None and raw_len.isdigit() and int(raw_len) > max_body_bytes:
            raise HTTPException(status_code=413, detail=f"Payload exceeds Pre-Body limit ({max_body_bytes} bytes).")

    @router.get("/healthz")
    @router.get("/v1/health")
    async def health() -> dict[str, Any]:
        ks_level = sidecar.kill_switch.standard_level.value
        return {
            "status": "ok",
            "service": "MeowGate",
            "kill_switch": ks_level,
            "kill_switch_level": ks_level,
            "kill_switch_detail": {
                "level": ks_level,
                "global_kill": sidecar.kill_switch.global_kill,
                "shed_lanes": sorted(sidecar.kill_switch.shed_lanes),
                "force_human_fallback": sidecar.kill_switch.force_human_fallback,
            },
            "release_bundle": sidecar.release_bundle().model_dump(mode="json"),
        }

    @router.get("/readyz")
    async def readyz() -> Response:
        if sidecar.kill_switch.global_kill:
            return JSONResponse(
                status_code=503,
                content={
                    "status": "not_ready",
                    "ready": False,
                    "service": "MeowGate",
                    "kill_switch": "global_kill",
                },
            )
        ks_level = sidecar.kill_switch.standard_level.value
        return JSONResponse(
            status_code=200,
            content={
                "status": "ready",
                "ready": True,
                "service": "MeowGate",
                "kill_switch": ks_level,
            },
        )

    @router.post("/v1/admin/kill-switch")
    async def set_kill_switch(body: KillSwitchPayload, _admin: AdminPrincipal) -> dict[str, Any]:
        try:
            resolved = sidecar.kill_switch.apply_standard(
                level=body.level,
                active=body.active,
                reason=body.reason,
                shed_lanes=body.shed_lanes,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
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
        principal: AuthPrincipal,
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
        principal: AuthPrincipal,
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
        principal: AuthPrincipal,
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
        principal: AuthPrincipal,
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
        principal: AuthPrincipal,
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

    @router.post("/v1/pipeline", dependencies=[Depends(_enforce_body_limit)])
    async def run_pipeline(
        body: PipelineApiRequest,
        response: Response,
        principal: AuthPrincipal,
        traceparent: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any]:
        """End-to-end loop-free System-1 composite pipeline: ingress -> route -> [extract/decide] -> [judge]."""
        try:
            out, child_tp = await sidecar.run_pipeline(
                text=body.text,
                principal=principal,
                mime_type=body.mime_type,
                document_text=body.document_text,
                decision_options=body.decision_options,
                rubric=body.rubric,
                expected_reference=body.expected_reference,
                fail_mode=body.fail_mode,
                traceparent=traceparent,
            )
            response.headers["traceparent"] = child_tp
            return out
        except MeowGateError as exc:
            raise HTTPException(status_code=exc.status_code or 400, detail=str(exc)) from None

    @router.post("/v1/decide", dependencies=[Depends(_enforce_body_limit)])
    async def decide_system1(
        body: DecideApiRequest,
        response: Response,
        principal: AuthPrincipal,
        traceparent: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any]:
        """Atomic System-1 First-Token logprobs Verbalizer decision endpoint."""
        try:
            verdict, child_tp = await sidecar.decide_system1(
                text=body.text,
                options=body.options,
                principal=principal,
                system_rubric=body.system_rubric,
                abstain_label=body.abstain_label,
                traceparent=traceparent,
            )
            response.headers["traceparent"] = child_tp
            return verdict.model_dump(mode="json")
        except MeowGateError as exc:
            raise HTTPException(status_code=exc.status_code or 400, detail=str(exc)) from None

    @router.post("/v1/batches/online", dependencies=[Depends(_enforce_body_limit)])
    async def run_online_batch(
        body: OnlineBatchApiRequest,
        principal: AuthPrincipal,
    ) -> dict[str, Any]:
        """Atomic online micro-batch executing each item through the governed Pre-Router."""
        async def _worker(item: BatchItemRequest) -> dict[str, Any]:
            raw_text = str(
                item.payload.get("text")
                or item.payload.get("query")
                or json.dumps(item.payload, ensure_ascii=False)
            )
            dec, _ = await sidecar.pre_route(text=raw_text, principal=principal)
            return dec.model_dump(mode="json")

        try:
            report = await sidecar.run_online_batch(
                run_id=f"{principal.tenant_id}_{body.run_id}",
                items=body.items,
                worker_fn=_worker,
            )
            return {
                "run_id": report.run_id,
                "total_items": report.total_items,
                "succeeded": report.succeeded,
                "failed": report.failed,
                "resumed_from_journal": report.resumed_from_journal,
                "results": [r.model_dump(mode="json") for r in report.results],
                "dlq_items": [r.model_dump(mode="json") for r in report.dlq_items],
            }
        except MeowGateError as exc:
            raise HTTPException(status_code=exc.status_code or 400, detail=str(exc)) from None

    @router.post("/v1/batches/advise", dependencies=[Depends(_enforce_body_limit)])
    async def advise_batch_cost(
        body: BatchAdviseApiRequest,
        _principal: AuthPrincipal,
    ) -> dict[str, Any]:
        rec = sidecar.advise_batch_vs_cached(
            item_count=body.item_count,
            shared_prefix_tokens=body.shared_prefix_tokens,
            per_item_dynamic_tokens=body.per_item_dynamic_tokens,
            per_item_output_tokens=body.per_item_output_tokens,
            sla_hours=body.sla_hours,
        )
        return {
            "recommended_track": rec.recommended_track,
            "online_cached_usd": str(rec.online_cached_usd),
            "offline_batch_usd": str(rec.offline_batch_usd),
            "reason": rec.reason,
        }

    @router.post("/v1/batches", status_code=202, dependencies=[Depends(_enforce_body_limit)])
    async def submit_batch(
        body: SubmitBatchApiRequest,
        principal: AuthPrincipal,
    ) -> dict[str, Any]:
        rec = await sidecar.submit_offline_batch(
            provider=body.provider,
            batch_id=body.batch_id,
            model=body.model,
            items=body.items,
            system_prompt=body.system_prompt,
            tenant_id=principal.tenant_id,
        )
        return rec.model_dump(mode="json")

    @router.get("/v1/batches/{provider}/{batch_id}/stream")
    async def stream_batch_jsonl(
        provider: ProviderName,
        batch_id: str,
        principal: AuthPrincipal,
    ) -> StreamingResponse:
        """Streams completed batch items as NDJSON/JSONL scoped strictly to verified principal.tenant_id."""
        try:
            results = await sidecar.batch_engine.get_offline_batch_results(
                provider=provider,
                batch_id=batch_id,
                tenant_id=principal.tenant_id,
            )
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
    async def metrics(_principal: AuthPrincipal) -> dict[str, Any]:
        return {
            "unit_economics": sidecar.telemetry.unit_economics_snapshot(),
            "l1_cache": {"hits": sidecar.gateway.l1_cache.hits, "misses": sidecar.gateway.l1_cache.misses},
        }

    return router
