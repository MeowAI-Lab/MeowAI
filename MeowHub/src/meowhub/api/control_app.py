"""FastAPI Multi-Harness Unified Control Plane (:8040).

Exposes:
- `GET  /healthz`                                   (probed by MeowConsole Ops Panel)
- `POST /v1/sessions`                               (launch any of 7 HarnessV1 adapters in zero-cred sandbox)
- `GET  /v1/sessions`                               (list hosted sessions across harnesses)
- `GET  /v1/sessions/{session_id}/history`          (cursor-based `doReadHistory` — solves Vercel 0/11 gap!)
- `GET  /v1/sessions/{session_id}/stream`           (AG-UI 1.0 SSE stream for MeowConsole)
- `POST /v1/sessions/{session_id}/prompt`           (execute turn with 2-phase Fraction reservation)
- `POST /v1/sessions/{session_id}/suspend`          (750s Serverless slice freeze cursor)
- `POST /v1/sessions/{session_id}/approve`          (8-state HMAC + Ed25519 Dual-Authority HITL settlement)
- `POST /v1/sessions/{session_id}/abort`            (destroy gateway-owned sandbox & revoke bindings)
- `POST /v1/scim/users/{principal_id}/offboard`     (SCIM 2.0 instant offboarding kill!)
- `GET  /v1/billing/chargeback`                     (7-dim LLM + Sandbox TCO FinOps report)
- `GET  /v1/audit/soc2-evidence`                    (Dual-track tamper-evident SOC2/ISO27001 bundle)
- `POST /v1/admin/kill-switch`                      (3-level Kill Switch matching MeowConsole protocol)
- `POST /v1/eval/benchmark`                         (Cross-(Model, Harness) pass^k benchmark gate)
"""

from __future__ import annotations

import hmac as _hmac
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
from typing import Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from meowcore.config_base import resolve_allowed_hosts, resolve_strict_environment
from meowcore.governance import StandardKillSwitchLevel, normalize_kill_switch_level
from meowcore.http_ops import MCPBearerAuthMiddleware, install_standard_http_governance
from meowcore.protocol import (
    BearerAuthError,
    KillSwitchPayload,
    verify_signed_bearer_token,
)
from pydantic import BaseModel, ConfigDict, Field

from meowhub import __version__
from meowhub.billing.ledger import BudgetExceededError
from meowhub.config import HubSettings, RuntimeProfile
from meowhub.evaluation import CrossHarnessBenchmarkRunner
from meowhub.governance.auth_scim import AuthzDeniedError
from meowhub.harnesses import HarnessCapabilityError
from meowhub.models import (
    HarnessKind,
    KillSwitchLevel,
    PrincipalRecord,
    SandboxBackendKind,
    UnifiedPermissionTier,
)
from meowhub.runtime import MeowHubRuntime


class CreateHostedSessionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    principal_id: str = "usr_lead_eng"
    org_id: str = "org-default"
    team_id: str = "platform-team"
    project_id: str = "default-project"
    harness_kind: HarnessKind = HarnessKind.CLAUDE_CODE
    permission_tier: UnifiedPermissionTier = UnifiedPermissionTier.STRICT_ASK
    model_id: str = ""
    sandbox_backend: SandboxBackendKind = SandboxBackendKind.LOCAL_ISOLATED
    prompt: str | None = None  # Compatible with MeowConsole 2-step adapter!
    query: str | None = None


class PromptRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    prompt: str
    trigger_prod_release_approval: bool = False


class ApproveHitlRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ticket_id: str
    decision: Literal["approved", "rejected"]
    hmac_signature: str
    presented_args: dict[str, Any] | None = None


_HUB_KS_MAP: dict[StandardKillSwitchLevel, KillSwitchLevel] = {
    StandardKillSwitchLevel.NORMAL: KillSwitchLevel.NORMAL,
    StandardKillSwitchLevel.DEGRADED_READ_ONLY: KillSwitchLevel.DEGRADED_READ_ONLY,
    StandardKillSwitchLevel.TOOL_SHEDDING: KillSwitchLevel.SHED_WRITES_AND_NEW_SANDBOX,
    StandardKillSwitchLevel.GLOBAL_KILL: KillSwitchLevel.GLOBAL_KILL,
}


class BenchmarkRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    trials: int = Field(default=3, ge=1, le=10)


class _VerifiedCaller:
    __slots__ = ("principal_id", "org_id", "team_id", "roles", "is_admin", "principal_record")

    def __init__(
        self,
        *,
        principal_id: str,
        org_id: str,
        team_id: str,
        roles: tuple[str, ...],
        is_admin: bool,
        principal_record: PrincipalRecord | None = None,
    ) -> None:
        self.principal_id = principal_id
        self.org_id = org_id
        self.team_id = team_id
        self.roles = roles
        self.is_admin = is_admin
        self.principal_record = principal_record


def create_control_app(
    runtime: MeowHubRuntime | None = None,
    *,
    rate_limit_rpm: int | None = None,
    allowed_hosts: frozenset[str] | None = None,
) -> FastAPI:
    from meowhub.api.mcp_server import build_mcp_server

    rt = runtime or MeowHubRuntime(HubSettings())
    effective_env = resolve_strict_environment(
        "MEOWHUB",
        explicit="production" if rt.settings.profile == RuntimeProfile.PRODUCTION else rt.settings.environment,
    )
    mcp_server = build_mcp_server(rt, stdio_mode=False)
    mcp_http_app = mcp_server.http_app(path="/", stateless_http=True, transport="streamable-http")

    @asynccontextmanager
    async def _hub_lifespan(_app: FastAPI) -> AsyncIterator[None]:
        async with AsyncExitStack() as stack:
            if hasattr(mcp_http_app, "lifespan") and mcp_http_app.lifespan is not None:
                await stack.enter_async_context(mcp_http_app.lifespan(mcp_http_app))
            yield

    app = FastAPI(
        title="MeowHub Multi-Harness Unified Hosting Gateway",
        version=__version__,
        lifespan=_hub_lifespan,
    )
    app.state.runtime = rt
    app.state.mcp_server = mcp_server

    def _authenticate_bearer(auth: str | None) -> _VerifiedCaller:
        if not auth or not auth.startswith("Bearer "):
            raise BearerAuthError("AUTH_CONTEXT_MISSING", "Missing Bearer token", status_code=401)
        raw = auth.removeprefix("Bearer ").strip()
        if not raw:
            raise BearerAuthError("AUTH_CONTEXT_MISSING", "Empty Bearer token", status_code=401)
        # 1. Static admin bearer token
        if _hmac.compare_digest(raw, rt.settings.admin_bearer_token):
            return _VerifiedCaller(
                principal_id="usr_ops_eng",
                org_id="org-default",
                team_id="cloud-ops-team",
                roles=("admin", "approver"),
                is_admin=True,
                principal_record=rt.identity._principals.get("usr_ops_eng"),
            )
        # 2. Virtual API Key (`mh_vk_*`)
        if raw.startswith("mh_vk_"):
            try:
                p_rec = rt.identity.authenticate_virtual_key(raw)
            except AuthzDeniedError as exc:
                raise BearerAuthError(str(exc), "Invalid or revoked Virtual API Key", status_code=401) from exc
            is_adm = "ops.kill_switch.write" in p_rec.capabilities
            return _VerifiedCaller(
                principal_id=p_rec.principal_id,
                org_id=p_rec.org_id,
                team_id=p_rec.team_id,
                roles=("admin",) if is_adm else ("engineer",),
                is_admin=is_adm,
                principal_record=p_rec,
            )
        # 3. Signed v1.* Bearer token (tries bearer_hmac_secret, then hmac_signing_secret)
        secrets_to_try = [rt.settings.effective_bearer_hmac_secret]
        if rt.settings.hmac_signing_secret not in secrets_to_try:
            secrets_to_try.append(rt.settings.hmac_signing_secret)
        last_err: BearerAuthError | None = None
        for sec in secrets_to_try:
            try:
                claims = verify_signed_bearer_token(auth, secret=sec, expected_audience="meowhub")
                jwt_rec = rt.identity._principals.get(claims.user_id)
                is_adm = "admin" in claims.roles
                return _VerifiedCaller(
                    principal_id=claims.user_id,
                    org_id=claims.tenant_id,
                    team_id=jwt_rec.team_id if jwt_rec else "platform-team",
                    roles=claims.roles,
                    is_admin=is_adm,
                    principal_record=jwt_rec,
                )
            except BearerAuthError as exc:
                last_err = exc
        raise last_err or BearerAuthError("INVALID_BEARER_TOKEN", "Invalid Bearer token", status_code=401)

    def _require_caller(authorization: str | None = Header(default=None)) -> _VerifiedCaller:
        try:
            return _authenticate_bearer(authorization)
        except BearerAuthError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.code) from exc

    caller_dep: Any = Depends(_require_caller)

    def _require_admin(caller: _VerifiedCaller = caller_dep) -> _VerifiedCaller:
        if not caller.is_admin:
            raise HTTPException(status_code=403, detail="ADMIN_ROLE_REQUIRED")
        return caller

    admin_dep: Any = Depends(_require_admin)

    def _authorize_route(
        caller: _VerifiedCaller,
        *,
        route_key: str,
        target_org_id: str,
        requested_harness: HarnessKind | None = None,
    ) -> None:
        if caller.org_id != target_org_id:
            raise HTTPException(
                status_code=403,
                detail=f"CROSS_ORG_ACCESS_DENIED:{caller.org_id}!={target_org_id}",
            )
        if caller.is_admin:
            return
        if caller.principal_record is not None:
            try:
                rt.identity.authorize_action(
                    caller.principal_record,
                    route_key=route_key,
                    target_org_id=target_org_id,
                    requested_harness=requested_harness,
                )
            except AuthzDeniedError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc

    def _verify_mcp_bearer(auth: str | None) -> dict[str, Any]:
        caller = _authenticate_bearer(auth)
        return {
            "principal_id": caller.principal_id,
            "org_id": caller.org_id,
            "team_id": caller.team_id,
            "roles": list(caller.roles),
            "is_admin": caller.is_admin,
        }

    app.add_middleware(MCPBearerAuthMiddleware, verifier=_verify_mcp_bearer, require_auth=True)

    # Explicit non-wildcard CORS allowlist (never `*` with credentials!)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=rt.settings.cors_allowed_origins,
        allow_credentials=rt.settings.cors_allow_credentials,
        allow_methods=["GET", "POST", "PUT", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "X-Org-Id", "Last-Event-ID"],
    )

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": rt.settings.service_name,
            "version": __version__,
            "profile": rt.settings.profile.value,
            "egress_proxy_port": rt.settings.egress_proxy_port,
            "kill_switch": rt.kill_switch.state.level.value,
            "zero_data_retention": rt.settings.zero_data_retention,
            "inference_geo": rt.settings.inference_geo,
            "supported_harnesses": [h.value for h in HarnessKind],
            "siblings": rt.mcp_gateway.sibling_urls(),
        }

    @app.post("/v1/sessions")
    async def create_session(
        req: CreateHostedSessionRequest,
        caller: _VerifiedCaller = caller_dep,
    ) -> dict[str, Any]:
        effective_org = caller.org_id
        if req.org_id and req.org_id != effective_org:
            raise HTTPException(
                status_code=403,
                detail=f"CROSS_ORG_ACCESS_DENIED:{effective_org}!={req.org_id}",
            )
        effective_principal = (
            req.principal_id
            if (caller.is_admin and req.principal_id in rt.identity._principals)
            else caller.principal_id
        )
        # Ensure JWT-authenticated callers have a principal record in identity manager for their org
        if effective_principal not in rt.identity._principals:
            rt.identity.upsert_principal(
                PrincipalRecord(
                    principal_id=effective_principal,
                    org_id=effective_org,
                    team_id=req.team_id or caller.team_id,
                    kind="human",
                    capabilities=[
                        "harness.session.create",
                        "harness.session.read",
                        "harness.session.prompt",
                        "harness.approval.resolve",
                        "finops.billing.read",
                    ],
                    allowed_harnesses=list(HarnessKind),
                )
            )
        _authorize_route(
            caller,
            route_key="sessions:create",
            target_org_id=effective_org,
            requested_harness=req.harness_kind,
        )
        try:
            rec = await rt.create_hosted_session(
                principal_id=effective_principal,
                org_id=effective_org,
                team_id=req.team_id,
                project_id=req.project_id,
                harness_kind=req.harness_kind,
                permission_tier=req.permission_tier,
                model_id=req.model_id,
                sandbox_backend=req.sandbox_backend,
            )
        except (PermissionError, HarnessCapabilityError) as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

        initial_turn: dict[str, Any] | None = None
        initial_prompt = req.prompt or req.query
        if initial_prompt:
            try:
                initial_turn = await rt.prompt_session(rec.session_id, prompt=initial_prompt)
            except BudgetExceededError as exc:
                rt.close_session(rec.session_id)
                raise HTTPException(status_code=429, detail=str(exc)) from exc
            except PermissionError as exc:
                rt.close_session(rec.session_id)
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            except RuntimeError as exc:
                rt.close_session(rec.session_id)
                raise HTTPException(status_code=503, detail=str(exc)) from exc

        return {
            "run_id": rec.session_id,  # Alias for MeowConsole 2-step adapter
            "session": rt.summarize_session(rec.session_id).model_dump(),
            "stream_url": f"/v1/sessions/{rec.session_id}/stream",
            "history_url": f"/v1/sessions/{rec.session_id}/history",
            "initial_turn": initial_turn,
        }

    @app.get("/v1/sessions")
    async def list_sessions(caller: _VerifiedCaller = caller_dep) -> dict[str, Any]:
        _authorize_route(caller, route_key="sessions:read", target_org_id=caller.org_id)
        return {
            "sessions": [
                s.model_dump()
                for s in rt.list_sessions()
                if s.attribution.org_id == caller.org_id
            ]
        }

    @app.get("/v1/sessions/{session_id}/history")
    async def read_history(
        session_id: str,
        since_seq: int = 0,
        caller: _VerifiedCaller = caller_dep,
    ) -> dict[str, Any]:
        try:
            rec = rt._require_session(session_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        _authorize_route(caller, route_key="sessions:read", target_org_id=rec.attribution.org_id)
        frames = rt.read_history(session_id, since_seq=since_seq)
        return {"session_id": session_id, "since_seq": since_seq, "frames": [f.model_dump() for f in frames]}

    @app.get("/v1/sessions/{session_id}/stream")
    async def stream_session(
        session_id: str,
        last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
        caller: _VerifiedCaller = caller_dep,
    ) -> Response:
        try:
            rec = rt._require_session(session_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        _authorize_route(caller, route_key="sessions:read", target_org_id=rec.attribution.org_id)
        after_seq = int(last_event_id) if (last_event_id and last_event_id.isdigit()) else 0
        sse_body = rt.format_agui_sse(session_id, after_seq=after_seq)
        return Response(
            content=sse_body,
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.post("/v1/sessions/{session_id}/prompt")
    async def prompt_session(
        session_id: str,
        req: PromptRequest,
        caller: _VerifiedCaller = caller_dep,
    ) -> dict[str, Any]:
        try:
            rec = rt._require_session(session_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        _authorize_route(caller, route_key="sessions:prompt", target_org_id=rec.attribution.org_id)
        try:
            return await rt.prompt_session(
                session_id,
                prompt=req.prompt,
                trigger_prod_release_approval=req.trigger_prod_release_approval,
            )
        except BudgetExceededError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.post("/v1/sessions/{session_id}/suspend")
    async def suspend_session(
        session_id: str,
        caller: _VerifiedCaller = caller_dep,
    ) -> dict[str, Any]:
        try:
            rec = rt._require_session(session_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        _authorize_route(caller, route_key="sessions:prompt", target_org_id=rec.attribution.org_id)
        if rec.status in ("killed", "closed"):
            raise HTTPException(status_code=409, detail=f"SESSION_TERMINAL_STATE:{rec.status}")
        cursor = rec.handle.do_suspend_turn()
        rec.status = "suspended"
        return {"session_id": session_id, "suspended_cursor_seq": cursor}

    @app.post("/v1/sessions/{session_id}/approve")
    async def approve_ticket(
        session_id: str,
        req: ApproveHitlRequest,
        caller: _VerifiedCaller = caller_dep,
    ) -> dict[str, Any]:
        try:
            rec = rt._require_session(session_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        _authorize_route(caller, route_key="sessions:approve", target_org_id=rec.attribution.org_id)
        res = rt.resolve_hitl_approval(
            session_id,
            ticket_id=req.ticket_id,
            decision=req.decision,
            hmac_signature=req.hmac_signature,
            presented_args=req.presented_args,
            approver_id=caller.principal_id,
        )
        if not res.get("ok"):
            raise HTTPException(status_code=403, detail=res.get("code", "APPROVAL_DENIED"))
        return res

    @app.post("/v1/sessions/{session_id}/abort")
    async def abort_session(
        session_id: str,
        caller: _VerifiedCaller = caller_dep,
    ) -> dict[str, Any]:
        try:
            rec = rt._require_session(session_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        _authorize_route(caller, route_key="sessions:prompt", target_org_id=rec.attribution.org_id)
        summary = rt.close_session(session_id)
        return {"aborted": True, "session": summary.model_dump()}

    @app.post("/v1/scim/users/{principal_id}/offboard")
    async def scim_offboard(
        principal_id: str,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="SCIM_BEARER_TOKEN_REQUIRED")
        token = authorization.removeprefix("Bearer ").strip()
        if not _hmac.compare_digest(token, rt.settings.scim_bearer_token):
            raise HTTPException(status_code=403, detail="INVALID_SCIM_BEARER_TOKEN")
        try:
            return rt.scim_offboard_user(principal_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/v1/billing/chargeback")
    async def billing_chargeback(
        org_id: str | None = None,
        caller: _VerifiedCaller = caller_dep,
    ) -> dict[str, Any]:
        target_org = org_id or caller.org_id
        _authorize_route(caller, route_key="billing:read", target_org_id=target_org)
        return rt.finops.chargeback_report(org_id=target_org)

    @app.get("/v1/audit/soc2-evidence")
    async def soc2_evidence(
        org_id: str | None = None,
        caller: _VerifiedCaller = caller_dep,
    ) -> dict[str, Any]:
        target_org = org_id or caller.org_id
        _authorize_route(caller, route_key="billing:read", target_org_id=target_org)
        return rt.audit.export_soc2_evidence_bundle(org_id=target_org)

    @app.get("/readyz")
    async def readyz() -> Any:
        ready = rt.kill_switch.state.level != KillSwitchLevel.GLOBAL_KILL
        payload = {
            "status": "ready" if ready else "draining",
            "ready": ready,
            "service": rt.settings.service_name,
            "version": __version__,
            "kill_switch": rt.kill_switch.state.level.value,
        }
        if not ready:
            return JSONResponse(status_code=503, content=payload)
        return payload

    @app.post("/v1/admin/kill-switch", dependencies=[Depends(_require_admin)])
    async def set_kill_switch(req: KillSwitchPayload) -> dict[str, Any]:
        try:
            std_lv = normalize_kill_switch_level(level=req.level, active=req.active)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        lv = _HUB_KS_MAP[std_lv]
        st = rt.kill_switch.set_level(lv, reason=req.reason or "ops_console")
        return {
            "level": st.level.value,
            "reason": st.reason,
            "allow_high_risk_writes": st.allow_high_risk_writes(),
            "allow_new_sandboxes": st.allow_new_sandboxes(),
            "allow_any_execution": st.allow_any_execution(),
            "shed_lanes": list(req.shed_lanes or []),
        }

    @app.post("/v1/eval/benchmark")
    async def run_benchmark(
        req: BenchmarkRequest,
        caller: _VerifiedCaller = admin_dep,
    ) -> dict[str, Any]:
        _authorize_route(caller, route_key="eval:run", target_org_id=caller.org_id)
        return await CrossHarnessBenchmarkRunner(rt.settings).run_matrix(trials=req.trials)

    app.mount("/mcp", mcp_http_app)
    effective_hosts = (
        allowed_hosts if allowed_hosts is not None else resolve_allowed_hosts("meowhub")
    )
    install_standard_http_governance(
        app,
        service_name=rt.settings.service_name,
        max_requests_per_minute=rate_limit_rpm,
        redis_url=rt.settings.redis_url,
        kill_switch_provider=lambda: rt.kill_switch.state.level.value,
        environment=effective_env,
        allowed_hosts=effective_hosts,
    )
    return app
