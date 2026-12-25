"""FastAPI REST + SSE/AG-UI + ACP + OAuth RFC 9728 router (omits future annotations for Depends)."""

import json
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException
from fastapi.responses import JSONResponse, StreamingResponse
from meowcore.governance import StandardKillSwitchLevel, normalize_kill_switch_level
from meowcore.protocol import KillSwitchPayload, format_sse_heartbeat, sse_response_headers
from pydantic import BaseModel, ConfigDict

from meowharness.domain.errors import BudgetExceededError, LoopDetectedError, PolicyDeniedError
from meowharness.domain.models import PermissionMode, PermissionTier, Principal
from meowharness.surfaces.service import MeowHarnessService
from meowharness.vehicles.governance.policy_and_receipts import KillSwitchLevel


class StartBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    prompt: str
    session_id: str | None = None
    mode: PermissionMode = PermissionMode.PLAN
    max_steps: int = 6


class RewindSessionBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: Literal["both", "conversation_only", "code_only", "summarize_from_here"] = "conversation_only"
    up_to_message_id: str | None = None
    checkpoint_id: str | None = None
    summary_text: str | None = None


class HarnessPolicyCheckBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tool_name: str
    arguments: dict[str, Any] = {}
    mode: PermissionMode = PermissionMode.PLAN
    permission_tier: PermissionTier = PermissionTier.L0_READ
    mutates_workspace: bool = False


class HarnessVerifyBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    workspace_mutated: bool = True
    messages: list[dict[str, Any]] = []
    context: dict[str, Any] = {}


class HarnessCompactBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    messages: list[dict[str, Any]]
    force_summarize: bool = False


class SteerBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    instruction: str


class ResumeRunBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ticket_id: str
    decision: Literal["approve", "approved", "reject", "rejected", "respond"]
    reason: str = ""
    response_text: str | None = None
    action_digest: str | None = None


_HARNESS_KS_MAP: dict[StandardKillSwitchLevel, KillSwitchLevel] = {
    StandardKillSwitchLevel.NORMAL: KillSwitchLevel.NORMAL,
    StandardKillSwitchLevel.TOOL_SHEDDING: KillSwitchLevel.TOOL_SHEDDING,
    StandardKillSwitchLevel.DEGRADED_READ_ONLY: KillSwitchLevel.HUMAN_FALLBACK,
    StandardKillSwitchLevel.GLOBAL_KILL: KillSwitchLevel.GLOBAL_KILL,
}


def build_rest_router(service: MeowHarnessService) -> APIRouter:
    router = APIRouter()

    def _auth(authorization: Annotated[str | None, Header()] = None) -> Principal:
        try:
            return service.oauth.verify(authorization)
        except PolicyDeniedError as exc:
            code = 403 if exc.error_code == "OAUTH_AUD_MISMATCH" else 401
            raise HTTPException(status_code=code, detail=str(exc)) from exc

    AuthPrincipal = Annotated[Principal, Depends(_auth)]

    @router.get("/healthz")
    @router.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "MeowHarness",
            "kill_switch": service.control_plane.level.value,
            "release_bundle": service.release_bundle().model_dump(mode="json"),
        }

    @router.get("/readyz")
    async def readyz() -> Any:
        ready = service.control_plane.level != KillSwitchLevel.GLOBAL_KILL
        payload = {
            "status": "ready" if ready else "draining",
            "ready": ready,
            "service": "MeowHarness",
            "kill_switch": service.control_plane.level.value,
            "shed_lanes": sorted(service.control_plane.shed_lanes),
        }
        if not ready:
            return JSONResponse(status_code=503, content=payload)
        return payload

    @router.get("/.well-known/oauth-protected-resource")
    async def oauth_meta() -> dict[str, Any]:
        return service.oauth.metadata()

    @router.get("/acp/manifest")
    async def acp_manifest() -> dict[str, Any]:
        return service.acp_manifest()

    @router.post("/v1/runs")
    async def start_run(body: StartBody, principal: AuthPrincipal) -> dict[str, Any]:
        try:
            rv = await service.astart_run(
                principal=principal,
                prompt=body.prompt,
                session_id=body.session_id,
                mode=body.mode,
                max_steps=body.max_steps,
            )
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except BudgetExceededError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except LoopDetectedError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return rv.model_dump(mode="json")

    @router.get("/v1/runs/{run_id}")
    async def get_run(run_id: str, principal: AuthPrincipal) -> dict[str, Any]:
        try:
            return service.get_run(principal=principal, run_id=run_id).model_dump(mode="json")
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @router.get("/v1/runs/{run_id}/stream")
    async def stream_run(
        run_id: str,
        principal: AuthPrincipal,
        last_event_id: Annotated[str | None, Header(alias="Last-Event-ID")] = None,
    ) -> StreamingResponse:
        after = int(last_event_id) if (last_event_id and last_event_id.isdigit()) else 0
        try:
            evts = service.events_after(principal=principal, run_id=run_id, last_seq=after)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        async def _gen() -> Any:
            yield format_sse_heartbeat()
            for e in evts:
                yield f"id: {e.seq}\nevent: {e.event_type}\ndata: {json.dumps(e.model_dump(mode='json'), ensure_ascii=False)}\n\n"

        return StreamingResponse(
            _gen(),
            media_type="text/event-stream",
            headers=sse_response_headers(),
        )

    @router.post("/v1/runs/{run_id}/steer")
    async def steer(run_id: str, body: SteerBody, principal: AuthPrincipal) -> dict[str, Any]:
        try:
            return service.steer(principal=principal, run_id=run_id, text=body.instruction).model_dump(mode="json")
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @router.post("/v1/runs/{run_id}/abort")
    async def abort(run_id: str, principal: AuthPrincipal) -> dict[str, Any]:
        try:
            return service.abort(principal=principal, run_id=run_id).model_dump(mode="json")
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @router.post("/v1/runs/{run_id}/resume")
    async def resume_run(run_id: str, body: ResumeRunBody, principal: AuthPrincipal) -> dict[str, Any]:
        try:
            return service.resume_run(
                principal=principal,
                run_id=run_id,
                ticket_id=body.ticket_id,
                decision=body.decision,
                reason=body.reason,
                response_text=body.response_text,
                action_digest=body.action_digest,
            ).model_dump(mode="json")
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @router.get("/v1/sessions")
    async def list_sessions(principal: AuthPrincipal) -> list[dict[str, Any]]:
        return [s.model_dump(mode="json") for s in service.list_sessions(principal=principal)]

    @router.post("/v1/sessions/{session_id}/fork")
    async def fork_session(session_id: str, principal: AuthPrincipal) -> dict[str, Any]:
        try:
            return service.fork_session(principal=principal, source_id=session_id).model_dump(mode="json")
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @router.post("/v1/sessions/{session_id}/rewind")
    async def rewind_session(
        session_id: str,
        body: RewindSessionBody,
        principal: AuthPrincipal,
    ) -> dict[str, Any]:
        try:
            return await service.arewind_session(
                principal=principal,
                session_id=session_id,
                mode=body.mode,
                up_to_message_id=body.up_to_message_id,
                checkpoint_id=body.checkpoint_id,
                summary_text=body.summary_text,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @router.get("/v1/components")
    async def list_components(_principal: AuthPrincipal) -> dict[str, Any]:
        return service.list_components()

    @router.post("/v1/components/policy-check")
    async def component_policy_check(
        body: HarnessPolicyCheckBody,
        principal: AuthPrincipal,
    ) -> dict[str, Any]:
        return await service.component_policy_check(
            principal=principal,
            tool_name=body.tool_name,
            arguments=body.arguments,
            mode=body.mode,
            permission_tier=body.permission_tier,
            mutates_workspace=body.mutates_workspace,
        )

    @router.post("/v1/components/verify")
    async def component_verify(
        body: HarnessVerifyBody,
        principal: AuthPrincipal,
    ) -> dict[str, Any]:
        try:
            return await service.component_verify(
                principal=principal,
                workspace_mutated=body.workspace_mutated,
                messages=body.messages,
                context=body.context,
            )
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @router.post("/v1/components/compact")
    async def component_compact(
        body: HarnessCompactBody,
        principal: AuthPrincipal,
    ) -> dict[str, Any]:
        try:
            return service.component_compact(
                principal=principal,
                messages=body.messages,
                force_summarize=body.force_summarize,
            )
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @router.get("/v1/components/skills")
    async def component_list_skills(principal: AuthPrincipal) -> dict[str, Any]:
        try:
            return service.component_list_skills(principal=principal)
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @router.post("/v1/components/skills/{name}/activate")
    async def component_activate_skill(name: str, principal: AuthPrincipal) -> dict[str, Any]:
        try:
            return service.component_activate_skill(principal=principal, name=name)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @router.get("/v1/components/repomap")
    async def component_repo_map(principal: AuthPrincipal, max_tokens: int = 1024) -> dict[str, Any]:
        try:
            return await service.component_repo_map(principal=principal, max_map_tokens=max_tokens)
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @router.get("/v1/components/garden")
    async def component_doc_gardening(principal: AuthPrincipal) -> dict[str, Any]:
        try:
            return service.component_doc_gardening(principal=principal)
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @router.post("/v1/admin/kill-switch")
    async def set_kill(body: KillSwitchPayload, principal: AuthPrincipal) -> dict[str, Any]:
        try:
            std_lv = normalize_kill_switch_level(level=body.level, active=body.active)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        try:
            return service.set_kill_switch(
                principal=principal,
                level=_HARNESS_KS_MAP[std_lv],
                reason=body.reason,
                shed_lanes=body.shed_lanes,
            )
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    return router
