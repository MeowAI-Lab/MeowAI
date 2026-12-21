"""Thin REST API + SSE / AG-UI Router backed by shared ServiceContainer.

Zero domain logic lives here; all retrieval, security, budget, memory, and control
plane operations delegate directly to `ServiceContainer`.
"""

import json
from collections.abc import AsyncIterator
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from meowcore.governance import StandardKillSwitchLevel, normalize_kill_switch_level
from pydantic import BaseModel, ConfigDict, Field

from meowrag.domain.context import RequestContext
from meowrag.domain.errors import TenantAccessDeniedError
from meowrag.domain.models import QueryRequest, QueryResponse
from meowrag.ingestion.worker import IngestionJob
from meowrag.memory.store import MemoryScope
from meowrag.transports.auth import BearerAuthVerifier, build_protected_resource_metadata
from meowrag.transports.container import ServiceContainer, SessionTurn


class RESTQueryPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    question: str = Field(min_length=1, max_length=8000)
    mode: Literal["auto", "fast", "deep"] = "auto"
    top_k: int = Field(default=6, ge=1, le=20)
    category_filter: str | None = None
    session_id: str | None = None


class DocumentUploadPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    doc_id: str = Field(min_length=1, max_length=128)
    title: str = Field(min_length=1, max_length=256)
    content: str = Field(min_length=1)
    filename: str | None = Field(default=None, min_length=1, max_length=256)
    category: str = "general"
    acl_roles: list[str] = Field(default_factory=lambda: ["public"])


class MemoryWritePayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scope: MemoryScope = "user:"
    key: str = "default"
    content: str = Field(min_length=1, max_length=2000)


class SteerPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    instruction: str = Field(min_length=1, max_length=2000)


class ForkSessionPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    up_to_turn: int | None = Field(default=None, ge=0)


class KillSwitchPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    active: bool | None = None
    level: str | None = None
    reason: str = ""


class SheddingPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool_name: str = Field(min_length=1, max_length=64)
    shed: bool


def _format_sse_frame(event_type: str, data: dict[str, Any], *, event_id: int | None = None) -> str:
    lines: list[str] = []
    if event_id is not None:
        lines.append(f"id: {event_id}")
    lines.append(f"event: {event_type}")
    lines.append(f"data: {json.dumps(data, ensure_ascii=False)}")
    return "\n".join(lines) + "\n\n"


def build_rest_router(
    *,
    container: ServiceContainer,
    auth_verifier: BearerAuthVerifier,
    resource_url: str = "https://meowrag.local/api",
) -> APIRouter:
    router = APIRouter()

    def get_auth_ctx(authorization: Annotated[str | None, Header()] = None) -> RequestContext:
        return auth_verifier.verify_authorization_header(authorization)

    def require_admin(ctx: Annotated[RequestContext, Depends(get_auth_ctx)]) -> RequestContext:
        if "admin" not in ctx.acl_roles:
            raise TenantAccessDeniedError("Admin role required.")
        return ctx

    AuthCtx = Annotated[RequestContext, Depends(get_auth_ctx)]
    AdminCtx = Annotated[RequestContext, Depends(require_admin)]

    # ------------------------------------------------------------------
    # Discovery & Health
    # ------------------------------------------------------------------
    @router.get("/.well-known/oauth-protected-resource")
    async def oauth_protected_resource_metadata() -> dict[str, Any]:
        return build_protected_resource_metadata(resource_url=resource_url)

    @router.get("/healthz")
    async def healthz() -> dict[str, str]:
        ks = "global_kill" if container.control_plane.kill_switch_active else "normal"
        return {"status": "ok", "service": "MeowRAG", "kill_switch": ks}

    @router.get("/readyz")
    async def readyz() -> Response:
        payload = container.build_health_payload()
        code = 200 if container.ready else 503
        return JSONResponse(status_code=code, content=payload)

    # ------------------------------------------------------------------
    # Query (Sync & SSE/AG-UI Streaming with Last-Event-ID)
    # ------------------------------------------------------------------
    @router.post("/v1/query", response_model=QueryResponse)
    async def query_sync(
        body: RESTQueryPayload,
        response: Response,
        ctx: AuthCtx,
    ) -> QueryResponse:
        response.headers["Cache-Control"] = "private, no-store"
        req = QueryRequest(
            question=body.question,
            mode=body.mode,
            top_k=body.top_k,
            category_filter=body.category_filter,
        )
        result = await container.execute_query(ctx, req)
        if body.session_id:
            container.sessions.append_turn(
                ctx,
                body.session_id,
                SessionTurn(
                    question=body.question,
                    answer=result.answer,
                    citations=result.citations,
                    run_id=result.run_id,
                ),
            )
        return result

    @router.post("/v1/query/stream")
    async def query_stream(
        body: RESTQueryPayload,
        request: Request,
        ctx: AuthCtx,
    ) -> StreamingResponse:
        req = QueryRequest(
            question=body.question,
            mode=body.mode,
            top_k=body.top_k,
            category_filter=body.category_filter,
        )

        container.active_runs.register_owner(ctx.run_id, tenant_id=ctx.tenant_id, user_id=ctx.user_id)

        async def event_generator() -> AsyncIterator[str]:
            # Emit keepalive comment first and structured semantic frames
            yield ": ping\n\n"
            ev_plan = await container.event_store.append(
                ctx.run_id,
                "plan_updated",
                {"question_len": len(body.question), "mode": body.mode},
            )
            yield _format_sse_frame(ev_plan.event_type, ev_plan.payload, event_id=ev_plan.seq)

            if await request.is_disconnected() or container.active_runs.is_aborted(ctx.run_id):
                return

            result = await container.execute_query(ctx, req, emit_completed=False)
            # Replay newly recorded harness events (tool calls, citation verification, etc.)
            replayed = await container.event_store.replay_since(ctx.run_id, last_seq=ev_plan.seq)
            for ev in replayed:
                if ev.event_type == "completed":
                    continue
                yield _format_sse_frame(ev.event_type, ev.payload, event_id=ev.seq)

            # Emit verified citations frame
            if result.citations:
                ev_cit = await container.event_store.append(
                    ctx.run_id,
                    "citation_ready",
                    {"citations": [c.model_dump() for c in result.citations]},
                )
                yield _format_sse_frame(ev_cit.event_type, ev_cit.payload, event_id=ev_cit.seq)

            # Redact answer for human UI (Fail-Closed PII) and stream answer delta
            redacted_ui = await container.pii_gateway.redact_for_human_ui(result.answer)
            ev_delta = await container.event_store.append(
                ctx.run_id,
                "token_delta",
                {"delta": redacted_ui.redacted_text},
            )
            yield _format_sse_frame(ev_delta.event_type, ev_delta.payload, event_id=ev_delta.seq)

            # A-07: Persist stream session turn so GET /v1/sessions reflects streamed conversations!
            if body.session_id:
                container.sessions.append_turn(
                    ctx,
                    body.session_id,
                    SessionTurn(
                        question=body.question,
                        answer=redacted_ui.redacted_text,
                        citations=result.citations,
                        run_id=result.run_id,
                    ),
                )

            ev_done = await container.event_store.append(
                ctx.run_id,
                "completed",
                {
                    "run_id": result.run_id,
                    "refused": result.refused,
                    "turns_used": result.turns_used,
                    "cost_usd_exact": result.cost_usd_exact,
                },
            )
            yield _format_sse_frame(ev_done.event_type, ev_done.payload, event_id=ev_done.seq)

        return StreamingResponse(
            event_generator(),
            media_type="text/event-stream; charset=utf-8",
            headers={
                "Cache-Control": "no-cache, no-transform, private",
                "X-Accel-Buffering": "no",
                "Connection": "keep-alive",
            },
        )

    @router.get("/v1/runs/{run_id}/events")
    async def replay_run_events(
        run_id: str,
        ctx: AuthCtx,
        last_event_id: Annotated[str | None, Header(alias="Last-Event-ID")] = None,
    ) -> StreamingResponse:
        """Resume SSE stream cleanly from `Last-Event-ID` backed by EventStore (tenant-isolated)."""
        if not container.active_runs.can_access(run_id, ctx):
            raise HTTPException(status_code=404, detail="Run not found or access denied.")
        since_seq = int(last_event_id) if (last_event_id and last_event_id.isdigit()) else 0
        events = await container.event_store.replay_since(run_id, last_seq=since_seq)

        async def replay_gen() -> AsyncIterator[str]:
            for ev in events:
                yield _format_sse_frame(ev.event_type, ev.payload, event_id=ev.seq)

        return StreamingResponse(
            replay_gen(),
            media_type="text/event-stream; charset=utf-8",
            headers={
                "Cache-Control": "no-cache, no-transform, private",
                "X-Accel-Buffering": "no",
            },
        )

    @router.post("/v1/runs/{run_id}/cancel")
    async def cancel_run(run_id: str, ctx: AuthCtx) -> dict[str, Any]:
        if not container.active_runs.can_access(run_id, ctx):
            raise HTTPException(status_code=404, detail="Run not found or access denied.")
        container.active_runs.request_abort(run_id)
        return {"run_id": run_id, "aborted": True}

    @router.post("/v1/runs/{run_id}/steer")
    async def steer_run(
        run_id: str,
        body: SteerPayload,
        ctx: AuthCtx,
    ) -> dict[str, Any]:
        if not container.active_runs.can_access(run_id, ctx):
            raise HTTPException(status_code=404, detail="Run not found or access denied.")
        queued = container.active_runs.push_steer(run_id, body.instruction)
        return {"run_id": run_id, "queued_steers": queued}

    # ------------------------------------------------------------------
    # Documents & Incremental Ingestion
    # ------------------------------------------------------------------
    @router.get("/v1/documents")
    async def list_documents(
        ctx: AuthCtx,
        category: str | None = None,
    ) -> dict[str, Any]:
        docs = await container.doc_store.list_documents(ctx, category=category)
        return {
            "documents": [
                {
                    "doc_id": d.doc_id,
                    "title": d.title,
                    "category": d.category,
                    "version": d.version,
                    "status": d.status.value,
                }
                for d in docs
            ]
        }

    @router.post("/v1/documents", status_code=202)
    async def ingest_document(
        body: DocumentUploadPayload,
        ctx: AuthCtx,
    ) -> dict[str, Any]:
        resolved_filename = body.filename or f"{body.doc_id}.md"
        job = IngestionJob(
            tenant_id=ctx.tenant_id,
            doc_id=body.doc_id,
            title=body.title,
            filename=resolved_filename,
            raw_bytes=body.content.encode("utf-8"),
            category=body.category,
            acl_roles=frozenset(body.acl_roles),
        )
        container.ingestion_queue.enqueue(job)
        # RAG-04: Process THIS job directly so another tenant's queued head job is never returned!
        result = await container.ingestion_worker.process_job(job.job_id)
        return {"job_id": job.job_id, "result": result}

    @router.delete("/v1/documents/{doc_id}")
    async def delete_document(doc_id: str, ctx: AuthCtx) -> dict[str, Any]:
        deleted = await container.doc_store.delete_document(ctx, doc_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Document not found or access denied.")
        return {"doc_id": doc_id, "deleted": True}

    # ------------------------------------------------------------------
    # Session Browser & Lossless `fork_session`
    # ------------------------------------------------------------------
    @router.get("/v1/sessions")
    async def list_sessions(
        ctx: AuthCtx,
        limit: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        sessions = container.sessions.list_sessions(ctx, limit=limit, offset=offset)
        return {"sessions": [s.model_dump(mode="json") for s in sessions]}

    @router.post("/v1/sessions/{session_id}/fork")
    async def fork_session(
        session_id: str,
        body: ForkSessionPayload,
        ctx: AuthCtx,
    ) -> dict[str, Any]:
        forked = container.sessions.fork_session(ctx, session_id, up_to_turn=body.up_to_turn)
        if forked is None:
            raise HTTPException(status_code=404, detail="Session not found.")
        return forked.model_dump(mode="json")

    # ------------------------------------------------------------------
    # Memory & Physical Right-to-be-Forgotten
    # ------------------------------------------------------------------
    @router.get("/v1/memories")
    async def list_memories(
        ctx: AuthCtx,
        query: str = "",
    ) -> dict[str, Any]:
        recs = await container.memory_store.query_memories(ctx, query=query)
        return {"memories": [r.model_dump(mode="json") for r in recs]}

    @router.post("/v1/memories")
    async def write_memory(
        body: MemoryWritePayload,
        ctx: AuthCtx,
    ) -> dict[str, Any]:
        rec = await container.memory_store.upsert_memory(
            ctx,
            scope=body.scope,
            key=body.key,
            content=body.content,
        )
        if rec is None:
            return {"stored": False, "reason": "Blocked by temporary-phrase write gate."}
        return {"stored": True, "memory": rec.model_dump(mode="json")}

    @router.post("/v1/memories/forget")
    async def forget_memories(ctx: AuthCtx) -> dict[str, Any]:
        receipt = await container.memory_store.forget_owner(ctx)
        return receipt.model_dump(mode="json")

    # ------------------------------------------------------------------
    # Admin Runtime Stop-Loss Controls (Kill Switch & Capability Shedding)
    # ------------------------------------------------------------------
    @router.post("/v1/admin/kill-switch")
    async def toggle_kill_switch(
        body: KillSwitchPayload,
        _admin: AdminCtx,
    ) -> dict[str, Any]:
        try:
            resolved = normalize_kill_switch_level(level=body.level, active=body.active)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if resolved != StandardKillSwitchLevel.NORMAL:
            container.control_plane.activate_kill_switch(body.reason or resolved.value)
        else:
            container.control_plane.deactivate_kill_switch()
        return {
            "level": resolved.value,
            "active": container.control_plane.kill_switch_active,
            "kill_switch_active": container.control_plane.kill_switch_active,
            "reason": container.control_plane.kill_switch_reason,
        }

    @router.post("/v1/admin/shedding")
    async def toggle_shedding(
        body: SheddingPayload,
        _admin: AdminCtx,
    ) -> dict[str, Any]:
        if body.shed:
            container.control_plane.shed_tool(body.tool_name)
        else:
            container.control_plane.restore_tool(body.tool_name)
        return {"shedded_tools": sorted(container.control_plane.shedded_tools)}

    return router
