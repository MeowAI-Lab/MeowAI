"""Thin REST API + SSE / AG-UI Router backed by shared ServiceContainer.

Zero domain logic lives here; all retrieval, security, budget, memory, and control
plane operations delegate directly to `ServiceContainer`.
"""

import asyncio
import json
import logging
from collections.abc import AsyncIterator
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from meowcore.governance import StandardKillSwitchLevel, normalize_kill_switch_level
from pydantic import BaseModel, ConfigDict, Field

from meowrag.domain.context import RequestContext
from meowrag.domain.errors import MeowRAGError, TenantAccessDeniedError
from meowrag.domain.models import QueryRequest, QueryResponse
from meowrag.ingestion.worker import IngestionJob
from meowrag.memory.store import MemoryScope
from meowrag.transports.auth import BearerAuthVerifier, build_protected_resource_metadata
from meowrag.transports.container import ServiceContainer, SessionTurn

_LOGGER = logging.getLogger(__name__)

_WRITE_ROLES: frozenset[str] = frozenset(
    {"admin", "kb:write", "writer", "editor", "steward", "engineer", "ops"}
)


class RESTQueryPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    question: str = Field(min_length=1, max_length=8000)
    mode: Literal["auto", "fast", "deep"] = "auto"
    top_k: int = Field(default=6, ge=1, le=20)
    category_filter: str | None = None
    metadata_filter: dict[str, Any] | None = None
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
    shed_lanes: list[str] | None = None
    updated_by: str | None = None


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

    def require_writer(ctx: Annotated[RequestContext, Depends(get_auth_ctx)]) -> RequestContext:
        if not (ctx.acl_roles & _WRITE_ROLES):
            raise TenantAccessDeniedError("Write role required for document mutation.")
        return ctx

    AuthCtx = Annotated[RequestContext, Depends(get_auth_ctx)]
    AdminCtx = Annotated[RequestContext, Depends(require_admin)]
    WriterCtx = Annotated[RequestContext, Depends(require_writer)]

    async def _get_existing_doc_unfiltered(tenant_id: str, doc_id: str) -> Any | None:
        fn = getattr(container.doc_store, "get_document_unfiltered", None)
        if callable(fn):
            res = fn(tenant_id, doc_id)
            return await res if asyncio.iscoroutine(res) else res
        return None

    # ------------------------------------------------------------------
    # Discovery & Health
    # ------------------------------------------------------------------
    @router.get("/.well-known/oauth-protected-resource")
    async def oauth_protected_resource_metadata() -> dict[str, Any]:
        return build_protected_resource_metadata(resource_url=resource_url)

    @router.get("/healthz")
    async def healthz() -> dict[str, str]:
        ks = (
            "global_kill"
            if container.control_plane.kill_switch_active
            else ("tool_shedding" if container.control_plane.shedded_tools else "normal")
        )
        return {"status": "ok", "service": "MeowRAG", "kill_switch": ks}

    @router.get("/readyz")
    async def readyz() -> Response:
        payload = container.build_health_payload()
        is_ready = container.ready and not container.control_plane.kill_switch_active
        code = 200 if is_ready else 503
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
            metadata_filter=body.metadata_filter,
        )
        result = await container.execute_query(ctx, req)
        redacted_ans = (await container.pii_gateway.redact_for_human_ui(result.answer)).redacted_text
        redacted_cits = [
            c.model_copy(
                update={
                    "verbatim_quote": (
                        await container.pii_gateway.redact_for_human_ui(c.verbatim_quote)
                    ).redacted_text
                }
            )
            for c in result.citations
        ]
        safe_result = result.model_copy(update={"answer": redacted_ans, "citations": redacted_cits})
        if body.session_id:
            await container.sessions.append_turn_async(
                ctx,
                body.session_id,
                SessionTurn(
                    question=body.question,
                    answer=safe_result.answer,
                    citations=safe_result.citations,
                    run_id=safe_result.run_id,
                ),
            )
        return safe_result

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
            metadata_filter=body.metadata_filter,
        )

        container.active_runs.register_owner(ctx.run_id, tenant_id=ctx.tenant_id, user_id=ctx.user_id)

        async def event_generator() -> AsyncIterator[str]:
            container.inflight_sse_connections += 1
            try:
                # Emit keepalive comment first and immediate run_started with pre-allocated run_id
                yield ": ping\n\n"
                ev_start = await container.event_store.append(
                    ctx.run_id,
                    "run_started",
                    {"run_id": ctx.run_id, "tenant_id": ctx.tenant_id, "mode": body.mode},
                )
                yield _format_sse_frame(ev_start.event_type, ev_start.payload, event_id=ev_start.seq)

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
                    if ev.event_type in ("completed", "run_started"):
                        continue
                    yield _format_sse_frame(ev.event_type, ev.payload, event_id=ev.seq)

                # Redact citations & answer for human UI (Fail-Closed PII)
                redacted_cits = [
                    c.model_copy(
                        update={
                            "verbatim_quote": (
                                await container.pii_gateway.redact_for_human_ui(c.verbatim_quote)
                            ).redacted_text
                        }
                    )
                    for c in result.citations
                ]
                if redacted_cits:
                    ev_cit = await container.event_store.append(
                        ctx.run_id,
                        "citation_ready",
                        {"citations": [c.model_dump() for c in redacted_cits]},
                    )
                    yield _format_sse_frame(ev_cit.event_type, ev_cit.payload, event_id=ev_cit.seq)

                redacted_ui = await container.pii_gateway.redact_for_human_ui(result.answer)
                ev_delta = await container.event_store.append(
                    ctx.run_id,
                    "token_delta",
                    {"delta": redacted_ui.redacted_text},
                )
                yield _format_sse_frame(ev_delta.event_type, ev_delta.payload, event_id=ev_delta.seq)

                # A-07: Persist stream session turn so GET /v1/sessions reflects streamed conversations!
                if body.session_id:
                    await container.sessions.append_turn_async(
                        ctx,
                        body.session_id,
                        SessionTurn(
                            question=body.question,
                            answer=redacted_ui.redacted_text,
                            citations=redacted_cits,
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
            except asyncio.CancelledError:
                return
            except MeowRAGError as exc:
                _LOGGER.warning("SSE query domain error run_id=%s code=%s", ctx.run_id, exc.code)
                yield _format_sse_frame(
                    "error",
                    {"run_id": ctx.run_id, "error": exc.code, "message": exc.safe_public_message},
                )
            except Exception:
                _LOGGER.exception("Unhandled SSE query error run_id=%s", ctx.run_id)
                yield _format_sse_frame(
                    "error",
                    {"run_id": ctx.run_id, "error": "INTERNAL_ERROR", "message": "Stream execution failed."},
                )
            finally:
                container.inflight_sse_connections = max(0, container.inflight_sse_connections - 1)

        return StreamingResponse(
            event_generator(),
            media_type="text/event-stream; charset=utf-8",
            headers={
                "Cache-Control": "no-cache, no-transform, private",
                "X-Accel-Buffering": "no",
                "Connection": "keep-alive",
                "X-Meow-Run-Id": ctx.run_id,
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
        ctx: WriterCtx,
    ) -> dict[str, Any]:
        requested_roles = frozenset(r.strip() for r in body.acl_roles if r.strip())
        if not requested_roles:
            raise HTTPException(status_code=400, detail="acl_roles must not be empty.")
        if "admin" not in ctx.acl_roles and not requested_roles.issubset(ctx.acl_roles):
            raise TenantAccessDeniedError("Cannot assign ACL roles not held by caller.")

        existing_doc = await _get_existing_doc_unfiltered(ctx.tenant_id, body.doc_id)
        if (
            existing_doc is not None
            and "admin" not in ctx.acl_roles
            and not existing_doc.acl_roles.issubset(ctx.acl_roles)
        ):
            raise TenantAccessDeniedError("Cannot overwrite restricted document outside caller ACL roles.")

        resolved_filename = body.filename or f"{body.doc_id}.md"
        job = IngestionJob(
            tenant_id=ctx.tenant_id,
            doc_id=body.doc_id,
            title=body.title,
            filename=resolved_filename,
            raw_bytes=body.content.encode("utf-8"),
            category=body.category,
            acl_roles=requested_roles,
            max_attempts=1,
        )
        container.ingestion_queue.enqueue(job)
        # RAG-04: Process THIS job directly so another tenant's queued head job is never returned!
        result = await container.ingestion_worker.process_job(job.job_id)
        if isinstance(result, dict):
            if "error" in result:
                _LOGGER.warning("Document ingestion failed doc_id=%s detail=%s", body.doc_id, result["error"])
                result = {**result, "error": "INGESTION_FAILED"}
            elif result.get("action") == "indexed":
                container.router.invalidate_tenant(ctx.tenant_id)
                aux = container.plugins.graph_or_tree_retriever
                if aux is not None and hasattr(aux, "index_document"):
                    from meowrag.ingestion.chunking import chunk_markdown_document
                    from meowrag.integrations.wiki_client import RemoteWikiHotBrainClient

                    if not isinstance(aux, RemoteWikiHotBrainClient):
                        saved_doc = await container.doc_store.get_document(ctx, body.doc_id)
                        if saved_doc is not None:
                            await aux.index_document(ctx, saved_doc, chunk_markdown_document(saved_doc))
        return {"job_id": job.job_id, "result": result}

    @router.delete("/v1/documents/{doc_id}")
    async def delete_document(doc_id: str, ctx: WriterCtx) -> dict[str, Any]:
        existing_doc = await _get_existing_doc_unfiltered(ctx.tenant_id, doc_id)
        if (
            existing_doc is not None
            and "admin" not in ctx.acl_roles
            and not existing_doc.acl_roles.issubset(ctx.acl_roles)
        ):
            raise TenantAccessDeniedError("Cannot delete restricted document outside caller ACL roles.")
        deleted = await container.doc_store.delete_document(ctx, doc_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Document not found or access denied.")
        container.router.invalidate_tenant(ctx.tenant_id)
        aux = container.plugins.graph_or_tree_retriever
        if aux is not None and hasattr(aux, "remove_document"):
            rm_res = aux.remove_document(ctx.tenant_id, doc_id)
            if asyncio.iscoroutine(rm_res):
                await rm_res
        return {"doc_id": doc_id, "deleted": True}

    # ------------------------------------------------------------------
    # Session Browser & Lossless `fork_session`
    # ------------------------------------------------------------------
    @router.get("/v1/sessions")
    async def list_sessions(
        ctx: AuthCtx,
        limit: int = Query(default=20, ge=1, le=100),
        offset: int = Query(default=0, ge=0, le=10000),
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
        if body.scope == "app:" and "admin" not in ctx.acl_roles:
            raise TenantAccessDeniedError("Admin role required to write tenant-wide app: memories.")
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
        if resolved == StandardKillSwitchLevel.TOOL_SHEDDING:
            container.control_plane.deactivate_kill_switch()
            for lane in body.shed_lanes or []:
                if lane.strip():
                    container.control_plane.shed_tool(lane.strip())
        elif resolved != StandardKillSwitchLevel.NORMAL:
            container.control_plane.activate_kill_switch(body.reason or resolved.value)
        else:
            container.control_plane.deactivate_kill_switch()
            if body.shed_lanes is not None:
                container.control_plane.shedded_tools.clear()
        return {
            "level": resolved.value,
            "active": container.control_plane.kill_switch_active,
            "kill_switch_active": container.control_plane.kill_switch_active,
            "reason": container.control_plane.kill_switch_reason,
            "shedded_tools": sorted(container.control_plane.shedded_tools),
            "updated_by": body.updated_by or _admin.user_id,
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
