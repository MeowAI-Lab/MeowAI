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

from typing import Any, Literal

from fastapi import FastAPI, Header, HTTPException, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from meowhub import __version__
from meowhub.config import HubSettings
from meowhub.evaluation import CrossHarnessBenchmarkRunner
from meowhub.harnesses import HarnessCapabilityError
from meowhub.models import HarnessKind, KillSwitchLevel, SandboxBackendKind, UnifiedPermissionTier
from meowhub.runtime import MeowHubRuntime


class CreateHostedSessionRequest(BaseModel):
    principal_id: str = "usr_lead_eng"
    org_id: str = "org-default"
    team_id: str = "platform-team"
    project_id: str = "bus-gateway-v3"
    harness_kind: HarnessKind = HarnessKind.CLAUDE_CODE
    permission_tier: UnifiedPermissionTier = UnifiedPermissionTier.STRICT_ASK
    model_id: str = ""
    sandbox_backend: SandboxBackendKind = SandboxBackendKind.LOCAL_ISOLATED
    prompt: str | None = None  # Compatible with MeowConsole 2-step adapter!
    query: str | None = None


class PromptRequest(BaseModel):
    prompt: str
    trigger_prod_release_approval: bool = False


class ApproveHitlRequest(BaseModel):
    ticket_id: str
    decision: Literal["approved", "rejected"]
    hmac_signature: str
    presented_args: dict[str, Any] | None = None


class KillSwitchRequest(BaseModel):
    level: str = "normal"
    reason: str = "ops_console"


class BenchmarkRequest(BaseModel):
    trials: int = Field(default=3, ge=1, le=10)


def _normalize_ks(raw: str) -> KillSwitchLevel:
    mapping = {
        "normal": KillSwitchLevel.NORMAL,
        "degraded": KillSwitchLevel.DEGRADED_READ_ONLY,
        "degraded_read_only": KillSwitchLevel.DEGRADED_READ_ONLY,
        "read_only": KillSwitchLevel.SHED_WRITES_AND_NEW_SANDBOX,
        "shed_writes_and_new_sandbox": KillSwitchLevel.SHED_WRITES_AND_NEW_SANDBOX,
        "global_kill": KillSwitchLevel.GLOBAL_KILL,
    }
    return mapping.get(raw.lower(), KillSwitchLevel.NORMAL)


def create_control_app(runtime: MeowHubRuntime | None = None) -> FastAPI:
    rt = runtime or MeowHubRuntime(HubSettings())
    app = FastAPI(title="MeowHub Multi-Harness Unified Hosting Gateway", version=__version__)
    app.state.runtime = rt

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
    async def create_session(req: CreateHostedSessionRequest) -> dict[str, Any]:
        try:
            rec = await rt.create_hosted_session(
                principal_id=req.principal_id,
                org_id=req.org_id,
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
            initial_turn = await rt.prompt_session(rec.session_id, prompt=initial_prompt)

        return {
            "run_id": rec.session_id,  # Alias for MeowConsole 2-step adapter
            "session": rt.summarize_session(rec.session_id).model_dump(),
            "stream_url": f"/v1/sessions/{rec.session_id}/stream",
            "history_url": f"/v1/sessions/{rec.session_id}/history",
            "initial_turn": initial_turn,
        }

    @app.get("/v1/sessions")
    async def list_sessions() -> dict[str, Any]:
        return {"sessions": [s.model_dump() for s in rt.list_sessions()]}

    @app.get("/v1/sessions/{session_id}/history")
    async def read_history(session_id: str, since_seq: int = 0) -> dict[str, Any]:
        try:
            frames = rt.read_history(session_id, since_seq=since_seq)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return {"session_id": session_id, "since_seq": since_seq, "frames": [f.model_dump() for f in frames]}

    @app.get("/v1/sessions/{session_id}/stream")
    async def stream_session(
        session_id: str,
        last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
    ) -> Response:
        try:
            after_seq = int(last_event_id) if (last_event_id and last_event_id.isdigit()) else 0
            sse_body = rt.format_agui_sse(session_id, after_seq=after_seq)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return Response(
            content=sse_body,
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.post("/v1/sessions/{session_id}/prompt")
    async def prompt_session(session_id: str, req: PromptRequest) -> dict[str, Any]:
        try:
            return await rt.prompt_session(
                session_id,
                prompt=req.prompt,
                trigger_prod_release_approval=req.trigger_prod_release_approval,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc

    @app.post("/v1/sessions/{session_id}/suspend")
    async def suspend_session(session_id: str) -> dict[str, Any]:
        try:
            rec = rt._require_session(session_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        cursor = rec.handle.do_suspend_turn()
        rec.status = "suspended"
        return {"session_id": session_id, "suspended_cursor_seq": cursor}

    @app.post("/v1/sessions/{session_id}/approve")
    async def approve_ticket(session_id: str, req: ApproveHitlRequest) -> dict[str, Any]:
        try:
            res = rt.resolve_hitl_approval(
                session_id,
                ticket_id=req.ticket_id,
                decision=req.decision,
                hmac_signature=req.hmac_signature,
                presented_args=req.presented_args,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        if not res.get("ok"):
            raise HTTPException(status_code=403, detail=res.get("code", "APPROVAL_DENIED"))
        return res

    @app.post("/v1/sessions/{session_id}/abort")
    async def abort_session(session_id: str) -> dict[str, Any]:
        try:
            summary = rt.close_session(session_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return {"aborted": True, "session": summary.model_dump()}

    @app.post("/v1/scim/users/{principal_id}/offboard")
    async def scim_offboard(
        principal_id: str,
        authorization: str = Header(default=""),
    ) -> dict[str, Any]:
        token = authorization.removeprefix("Bearer ").strip()
        if token != rt.settings.scim_bearer_token:
            raise HTTPException(status_code=403, detail="INVALID_SCIM_BEARER_TOKEN")
        try:
            return rt.scim_offboard_user(principal_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/v1/billing/chargeback")
    async def billing_chargeback(org_id: str | None = None) -> dict[str, Any]:
        return rt.finops.chargeback_report(org_id=org_id)

    @app.get("/v1/audit/soc2-evidence")
    async def soc2_evidence(org_id: str = "org-default") -> dict[str, Any]:
        return rt.audit.export_soc2_evidence_bundle(org_id=org_id)

    @app.post("/v1/admin/kill-switch")
    async def set_kill_switch(req: KillSwitchRequest) -> dict[str, Any]:
        lv = _normalize_ks(req.level)
        st = rt.kill_switch.set_level(lv, reason=req.reason)
        return {
            "level": st.level.value,
            "reason": st.reason,
            "allow_high_risk_writes": st.allow_high_risk_writes(),
            "allow_new_sandboxes": st.allow_new_sandboxes(),
            "allow_any_execution": st.allow_any_execution(),
        }

    @app.post("/v1/eval/benchmark")
    async def run_benchmark(req: BenchmarkRequest) -> dict[str, Any]:
        return await CrossHarnessBenchmarkRunner(rt.settings).run_matrix(trials=req.trials)

    return app
