"""FastAPI REST + SSE/AG-UI + ACP + OAuth RFC 9728 router (omits future annotations for Depends)."""

import json
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException
from fastapi.responses import JSONResponse, StreamingResponse
from meowcore.governance import StandardKillSwitchLevel, normalize_kill_switch_level
from meowcore.protocol import KillSwitchPayload
from pydantic import BaseModel, ConfigDict

from meowharness.domain.errors import BudgetExceededError, LoopDetectedError, PolicyDeniedError
from meowharness.domain.models import PermissionMode, Principal
from meowharness.surfaces.service import MeowHarnessService
from meowharness.vehicles.governance.policy_and_receipts import KillSwitchLevel


class StartBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    prompt: str
    session_id: str | None = None
    mode: PermissionMode = PermissionMode.PLAN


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
    async def health() -> dict[str, str]:
        return {
            "status": "ok",
            "service": "MeowHarness",
            "kill_switch": service.control_plane.level.value,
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
                principal=principal, prompt=body.prompt, session_id=body.session_id, mode=body.mode
            )
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except BudgetExceededError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except LoopDetectedError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return rv.model_dump(mode="json")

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
            yield ": ping\n\n"
            for e in evts:
                yield f"id: {e.seq}\nevent: {e.event_type}\ndata: {json.dumps(e.model_dump(mode='json'), ensure_ascii=False)}\n\n"

        return StreamingResponse(
            _gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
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
