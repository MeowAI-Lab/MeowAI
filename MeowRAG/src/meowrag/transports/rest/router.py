"""Thin REST API + SSE / AG-UI Router backed by shared ServiceContainer.

Zero domain logic lives here; all retrieval, security, budget, memory, and control
plane operations delegate directly to `ServiceContainer`.
"""

import asyncio
import json
import logging
import re
from collections.abc import AsyncIterator
from hashlib import sha256
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
)
from fastapi.responses import JSONResponse, StreamingResponse
from meowcore.governance import StandardKillSwitchLevel, normalize_kill_switch_level
from pydantic import BaseModel, ConfigDict, Field

from meowrag.domain.context import RequestContext
from meowrag.domain.errors import MeowRAGError, TenantAccessDeniedError
from meowrag.domain.models import QueryRequest, QueryResponse
from meowrag.evals.diagnostics import classify_failure_p01_p12, diagnose_low_recall_funnel
from meowrag.ingestion.security import safe_extract_zip_bytes
from meowrag.ingestion.worker import IngestionJob
from meowrag.memory.store import MemoryScope
from meowrag.observability.audit import run_two_stage_security_audit
from meowrag.observability.flywheel import (
    FeedbackSignal,
    SignalType,
    cluster_knowledge_blind_spots,
)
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


class FeedbackPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str = Field(min_length=1, max_length=128)
    signal_type: SignalType
    comment: str = Field(default="", max_length=2000)


class RetrievalPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str = Field(min_length=1, max_length=8000)
    top_k: int = Field(default=6, ge=1, le=50)
    category: str | None = None
    metadata_filter: dict[str, Any] | None = None
    use_rerank: bool = True
    score_threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    include_ledger: bool = False


class ExternalRetrievalSetting(BaseModel):
    model_config = ConfigDict(extra="ignore")

    top_k: int = Field(default=6, ge=1, le=50)
    score_threshold: float = Field(default=0.0, ge=0.0, le=1.0)


class ExternalKnowledgeRetrievalPayload(BaseModel):
    model_config = ConfigDict(extra="ignore")

    knowledge_id: str = Field(default="default", min_length=1, max_length=128)
    query: str = Field(min_length=1, max_length=8000)
    retrieval_setting: ExternalRetrievalSetting = Field(default_factory=ExternalRetrievalSetting)
    metadata_condition: dict[str, Any] | None = None


class DocumentGrepPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pattern: str = Field(min_length=1, max_length=512)
    doc_ids: list[str] | None = None
    limit: int = Field(default=20, ge=1, le=100)


class TabularIngestPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    doc_id: str = Field(min_length=1, max_length=128)
    title: str = Field(min_length=1, max_length=256)
    mode: Literal["faq", "catalog"] = "faq"
    csv_text: str | None = None
    rows: list[dict[str, Any]] | None = None
    question_col: str = "question"
    answer_col: str = "answer"
    index_cols: list[str] = Field(default_factory=list)
    scalar_cols: list[str] = Field(default_factory=list)
    category: str | None = None
    acl_roles: list[str] = Field(default_factory=lambda: ["public"])
    sql_table_name: str | None = Field(default=None, max_length=64)


class ChunkAtomicPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    doc_id: str = Field(default="atomic_doc", min_length=1, max_length=128)
    title: str = Field(default="Untitled", min_length=1, max_length=256)
    content: str = Field(min_length=1)
    strategy: Literal["recursive", "parent_child", "sentence_window", "semantic"] = "recursive"
    max_tokens: int = Field(default=512, ge=32, le=4096)
    overlap_tokens: int = Field(default=64, ge=0, le=512)


class RerankCandidateItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str | None = None
    doc_id: str = "external_doc"
    title: str = "Candidate"
    content: str = Field(min_length=1)
    score: float = Field(default=0.5, ge=0.0, le=1.0)
    metadata: dict[str, Any] = Field(default_factory=dict)


class RerankAtomicPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str = Field(min_length=1, max_length=8000)
    documents: list[RerankCandidateItem] = Field(min_length=1, max_length=100)
    top_k: int = Field(default=6, ge=1, le=50)
    refinement_mode: Literal["mmr", "rse"] = "mmr"
    apply_time_decay: bool = False


class VerifyEvidenceItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    doc_id: str = Field(min_length=1)
    chunk_id: str = Field(min_length=1)
    content: str = Field(min_length=1)
    score: float = Field(default=0.9, ge=0.0, le=1.0)
    metadata: dict[str, Any] = Field(default_factory=dict)


class VerifyCitationItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    doc_id: str = Field(min_length=1)
    chunk_id: str = Field(min_length=1)
    verbatim_quote: str = Field(min_length=1)


class VerifyAtomicPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    question: str = Field(default="", max_length=8000)
    answer: str = Field(min_length=1, max_length=32000)
    citations: list[VerifyCitationItem] = Field(default_factory=list)
    evidence: list[VerifyEvidenceItem] = Field(default_factory=list)
    run_nli: bool = True
    run_self_rag: bool = False


class SQLQueryAtomicPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sql: str = Field(min_length=1, max_length=4000)
    params: dict[str, Any] | None = None


class GraphGlobalAtomicPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str = Field(min_length=1, max_length=4000)
    top_k: int = Field(default=4, ge=1, le=20)


def _format_sse_frame(event_type: str, data: dict[str, Any], *, event_id: int | None = None) -> str:
    lines: list[str] = []
    if event_id is not None:
        lines.append(f"id: {event_id}")
    lines.append(f"event: {event_type}")
    lines.append(f"data: {json.dumps(data, ensure_ascii=False)}")
    return "\n".join(lines) + "\n\n"


def _parse_form_acl_roles(raw_roles: str) -> frozenset[str]:
    stripped = raw_roles.strip()
    if not stripped:
        return frozenset()
    if stripped.startswith("["):
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, list):
                return frozenset(str(r).strip() for r in parsed if str(r).strip())
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail="Invalid JSON in acl_roles form field.") from exc
    return frozenset(part.strip() for part in stripped.split(",") if part.strip())


def _safe_doc_id_from_name(raw_name: str, *, prefix: str | None = None) -> str:
    base = raw_name.replace("\\", "/")
    combined = f"{prefix.strip().rstrip('/')}__{base}" if prefix else (Path(base).stem or base)
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", combined).strip("._-") or "doc"
    if len(slug) > 120:
        digest = sha256(combined.encode("utf-8")).hexdigest()[:10]
        slug = f"{slug[:108]}_{digest}"
    return slug


def build_rest_router(
    *,
    container: ServiceContainer,
    auth_verifier: BearerAuthVerifier,
    resource_url: str = "https://meowrag.local/api",
    max_upload_bytes: int = 20 * 1024 * 1024,
    enable_atomic_apis: bool = True,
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
        result = await container.execute_query(ctx, req, session_id=body.session_id)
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

                result = await container.execute_query(
                    ctx, req, emit_completed=False, session_id=body.session_id
                )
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

    async def _ingest_single_payload(
        *,
        ctx: RequestContext,
        doc_id: str,
        title: str,
        filename: str,
        raw_bytes: bytes,
        category: str,
        requested_roles: frozenset[str],
        async_mode: bool = False,
    ) -> dict[str, Any]:
        if not requested_roles:
            raise HTTPException(status_code=400, detail="acl_roles must not be empty.")
        if "admin" not in ctx.acl_roles and not requested_roles.issubset(ctx.acl_roles):
            raise TenantAccessDeniedError("Cannot assign ACL roles not held by caller.")

        existing_doc = await _get_existing_doc_unfiltered(ctx.tenant_id, doc_id)
        if (
            existing_doc is not None
            and "admin" not in ctx.acl_roles
            and not existing_doc.acl_roles.issubset(ctx.acl_roles)
        ):
            raise TenantAccessDeniedError("Cannot overwrite restricted document outside caller ACL roles.")

        job = IngestionJob(
            tenant_id=ctx.tenant_id,
            doc_id=doc_id,
            title=title,
            filename=filename,
            raw_bytes=raw_bytes,
            category=category,
            acl_roles=requested_roles,
            max_attempts=3 if async_mode else 1,
        )
        container.ingestion_queue.enqueue(job)
        if async_mode:
            return {"job_id": job.job_id, "status": "QUEUED", "result": None}
        # RAG-04: Process THIS job directly so another tenant's queued head job is never returned!
        result = await container.ingestion_worker.process_job(job.job_id)
        if isinstance(result, dict):
            if "error" in result:
                _LOGGER.warning("Document ingestion failed doc_id=%s detail=%s", doc_id, result["error"])
                result = {**result, "error": "INGESTION_FAILED"}
            elif result.get("action") == "indexed":
                await container.router.invalidate_tenant_async(ctx.tenant_id)
        return {"job_id": job.job_id, "result": result}

    @router.post("/v1/documents", status_code=202)
    async def ingest_document(
        body: DocumentUploadPayload,
        ctx: WriterCtx,
        async_mode: bool = Query(default=False),
    ) -> dict[str, Any]:
        requested_roles = frozenset(r.strip() for r in body.acl_roles if r.strip())
        resolved_filename = body.filename or f"{body.doc_id}.md"
        return await _ingest_single_payload(
            ctx=ctx,
            doc_id=body.doc_id,
            title=body.title,
            filename=resolved_filename,
            raw_bytes=body.content.encode("utf-8"),
            category=body.category,
            requested_roles=requested_roles,
            async_mode=async_mode,
        )

    @router.post("/v1/documents/upload", status_code=202)
    async def upload_binary_document(
        file: Annotated[UploadFile, File()],
        ctx: WriterCtx,
        doc_id: Annotated[str | None, Form()] = None,
        title: Annotated[str | None, Form()] = None,
        category: Annotated[str, Form()] = "general",
        acl_roles: Annotated[str, Form()] = "public",
    ) -> dict[str, Any]:
        """Accept real binary uploads (PDF/DOCX/CSV/HTML/MD/ZIP) with bounded streaming & Zip-Slip/Bomb guards."""
        safe_name = Path(file.filename or "upload.bin").name
        if not safe_name or safe_name in {".", ".."}:
            raise HTTPException(status_code=400, detail="Invalid upload filename.")

        requested_roles = _parse_form_acl_roles(acl_roles)
        if not requested_roles:
            raise HTTPException(status_code=400, detail="acl_roles must not be empty.")
        if "admin" not in ctx.acl_roles and not requested_roles.issubset(ctx.acl_roles):
            raise TenantAccessDeniedError("Cannot assign ACL roles not held by caller.")

        # Stream-read with strict byte cap to prevent OOM from oversized uploads
        chunks_buf: list[bytes] = []
        total_read = 0
        try:
            while True:
                piece = await file.read(65536)
                if not piece:
                    break
                total_read += len(piece)
                if total_read > max_upload_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail=f"Uploaded file exceeds maximum allowed size ({max_upload_bytes} bytes).",
                    )
                chunks_buf.append(piece)
        finally:
            await file.close()

        raw_bytes = b"".join(chunks_buf)
        if not raw_bytes:
            raise HTTPException(status_code=400, detail="Uploaded file is empty.")

        if safe_name.lower().endswith(".zip"):
            extracted = safe_extract_zip_bytes(
                raw_bytes,
                max_total_uncompressed_bytes=max(max_upload_bytes, 20 * 1024 * 1024),
            )
            if not extracted:
                raise HTTPException(status_code=400, detail="ZIP archive contains no files.")
            results: list[dict[str, Any]] = []
            for rel_path, entry_bytes in sorted(extracted.items()):
                entry_name = Path(rel_path).name
                if not entry_name or entry_name.startswith(".") or entry_name == "__MACOSX":
                    continue
                if "/__MACOSX/" in f"/{rel_path}/":
                    continue
                entry_doc_id = _safe_doc_id_from_name(rel_path, prefix=doc_id)
                entry_title = Path(entry_name).stem or entry_doc_id
                res = await _ingest_single_payload(
                    ctx=ctx,
                    doc_id=entry_doc_id,
                    title=entry_title,
                    filename=entry_name,
                    raw_bytes=entry_bytes,
                    category=category,
                    requested_roles=requested_roles,
                )
                results.append(res)
            if not results:
                raise HTTPException(status_code=400, detail="ZIP archive contains no ingestible files.")
            return {
                "archive": safe_name,
                "count": len(results),
                "results": results,
            }

        resolved_doc_id = (doc_id.strip() if doc_id else "") or _safe_doc_id_from_name(safe_name)
        resolved_title = (title.strip() if title else "") or Path(safe_name).stem or resolved_doc_id
        return await _ingest_single_payload(
            ctx=ctx,
            doc_id=resolved_doc_id,
            title=resolved_title,
            filename=safe_name,
            raw_bytes=raw_bytes,
            category=category,
            requested_roles=requested_roles,
        )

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
        if id(container.vector_index) != id(container.doc_store):
            await container.vector_index.delete_document_chunks(ctx, doc_id)
        await container.router.invalidate_tenant_async(ctx.tenant_id)
        for aux in container.plugins.all_aux_retrievers():
            if hasattr(aux, "remove_document"):
                try:
                    rm_res = aux.remove_document(ctx.tenant_id, doc_id)
                    if asyncio.iscoroutine(rm_res):
                        await rm_res
                except Exception:
                    continue
        return {"doc_id": doc_id, "deleted": True}

    @router.get("/v1/admin/ingestion/dlq")
    async def list_ingestion_dlq(ctx: AdminCtx) -> dict[str, Any]:
        items = [j for j in container.ingestion_worker.list_dlq() if j["tenant_id"] == ctx.tenant_id]
        return {"count": len(items), "jobs": items}

    @router.post("/v1/admin/ingestion/dlq/{job_id}/replay")
    async def replay_ingestion_dlq(job_id: str, ctx: AdminCtx) -> dict[str, Any]:
        matching = [
            j
            for j in container.ingestion_worker.list_dlq()
            if j["job_id"] == job_id and j["tenant_id"] == ctx.tenant_id
        ]
        if not matching:
            raise HTTPException(status_code=404, detail="DLQ job not found for tenant.")
        try:
            res = await container.ingestion_worker.replay_dlq_job(job_id)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {"job_id": job_id, "replayed": True, "result": res}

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

    # ------------------------------------------------------------------
    # Stage 7: Operational Flywheel, Telemetry, Diagnostics & Security Audit
    # ------------------------------------------------------------------
    @router.post("/v1/feedback")
    async def submit_feedback(
        body: FeedbackPayload,
        ctx: AuthCtx,
    ) -> dict[str, Any]:
        trace = container.flywheel.get_run_trace(ctx.tenant_id, body.run_id)
        if trace is None:
            raise HTTPException(status_code=404, detail="Run not found or access denied.")
        if trace.user_id != ctx.user_id and "admin" not in ctx.acl_roles:
            raise HTTPException(status_code=404, detail="Run not found or access denied.")
        safe_comment = (await container.pii_gateway.redact_for_human_ui(body.comment)).redacted_text
        diag = classify_failure_p01_p12(trace.model_dump(mode="json")) if body.signal_type != "thumbs_up" else None
        sig = container.flywheel.record_feedback(
            FeedbackSignal(
                tenant_id=ctx.tenant_id,
                user_id=ctx.user_id,
                run_id=body.run_id,
                signal_type=body.signal_type,
                question=trace.question,
                comment=safe_comment,
                refusal_reason=trace.refusal_reason,
                fault_code=diag.code if diag is not None else None,
            )
        )
        return {"recorded": True, "signal": sig.model_dump(mode="json")}

    @router.get("/v1/admin/telemetry")
    async def get_admin_telemetry(ctx: AdminCtx) -> dict[str, Any]:
        return container.telemetry.summary(tenant_id=ctx.tenant_id)

    @router.get("/v1/admin/runs/{run_id}/diagnose")
    async def diagnose_run(run_id: str, ctx: AdminCtx) -> dict[str, Any]:
        trace = container.flywheel.get_run_trace(ctx.tenant_id, run_id)
        if trace is None:
            raise HTTPException(status_code=404, detail="Run trace not found for tenant.")
        dlq_doc_ids = [
            str(j["doc_id"])
            for j in container.ingestion_worker.list_dlq()
            if j.get("tenant_id") == ctx.tenant_id
        ]
        payload = {**trace.model_dump(mode="json"), "dlq_doc_ids": dlq_doc_ids}
        funnel = diagnose_low_recall_funnel(payload)
        fault = classify_failure_p01_p12(payload)
        return {
            "run_id": run_id,
            "tenant_id": ctx.tenant_id,
            "funnel": {
                "step": funnel.step,
                "fault_code": funnel.fault_code,
                "summary": funnel.summary,
                "evidence": funnel.evidence,
                "minimal_structural_fix": funnel.minimal_structural_fix,
            },
            "fault_matrix": {
                "code": fault.code,
                "title": fault.title,
                "severity": fault.severity,
                "engineering_layer": fault.engineering_layer,
                "minimal_structural_fix": fault.minimal_structural_fix,
                "signals": list(fault.signals),
            },
        }

    @router.get("/v1/admin/flywheel/blind-spots")
    async def list_blind_spots(ctx: AdminCtx) -> dict[str, Any]:
        signals = container.flywheel.list_feedback(ctx.tenant_id)
        clusters = cluster_knowledge_blind_spots(signals)
        return {
            "tenant_id": ctx.tenant_id,
            "total_signals": len(signals),
            "clusters": [c.model_dump(mode="json") for c in clusters],
        }

    @router.post("/v1/admin/audit")
    async def run_admin_security_audit(
        ctx: AdminCtx,
        limit: int = Query(default=200, ge=1, le=2000),
    ) -> dict[str, Any]:
        traces = container.flywheel.list_run_traces(ctx.tenant_id, limit=limit)
        audit_records = [
            {
                "run_id": t.run_id,
                "tenant_id": t.tenant_id,
                "user_id": t.user_id,
                "exported_attributes": {"route": t.route},
                "answer_preview": "",
                "cited_tenant_ids": t.cited_tenant_ids,
                "spent_usd": t.cost_usd_exact,
                "budget_limit_usd": "0.25",
                "citation_verified": t.citation_verified,
                "refused": t.refused,
            }
            for t in traces
        ]
        report = run_two_stage_security_audit(audit_records)
        return {
            "tenant_id": ctx.tenant_id,
            "total_records_scanned": report.total_records_scanned,
            "passed": report.passed,
            "high_severity_count": report.high_severity_count,
            "findings": [
                {
                    "stage": f.stage,
                    "severity": f.severity,
                    "code": f.code,
                    "run_id": f.run_id,
                    "detail": f.detail,
                }
                for f in report.findings
            ],
        }

    # ------------------------------------------------------------------
    # Phase 9A: Pure Retrieval, External Knowledge API, Doc Exploration & Tabular Ingest
    # ------------------------------------------------------------------
    async def _redact_str(text: str) -> str:
        return (await container.pii_gateway.redact_for_human_ui(text)).redacted_text

    @router.post("/v1/retrieval")
    async def retrieve_only(body: RetrievalPayload, ctx: AuthCtx) -> dict[str, Any]:
        """Zero-LLM hybrid retrieval + optional 6-step rerank returning authorized chunks."""
        from pydantic import ValidationError

        try:
            ranked, ledger = await container.retrieve_evidence(
                ctx,
                query=body.query,
                top_k=body.top_k,
                category=body.category,
                metadata_filter=body.metadata_filter,
                use_rerank=body.use_rerank,
                score_threshold=body.score_threshold,
            )
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=f"Invalid metadata_filter: {exc}") from None

        items: list[dict[str, Any]] = []
        for ev in ranked:
            ch = ev.chunk
            items.append(
                {
                    "doc_id": ch.doc_id,
                    "chunk_id": ch.chunk_id,
                    "title": await _redact_str(ch.title),
                    "section_path": await _redact_str(ch.section_path),
                    "content": await _redact_str(ch.content),
                    "score": ev.score,
                    "pre_boost_score": float(ch.metadata.get("pre_boost_score", ev.score)),
                    "page_no": ch.page_no,
                    "line_range": f"{ch.start_line}-{ch.end_line}",
                    "source_engine": ev.source_engine,
                    "image_assets": ch.metadata.get("images", []),
                    "metadata": {
                        k: v
                        for k, v in ch.metadata.items()
                        if k not in ("images", "pre_boost_score")
                    },
                }
            )
        resp: dict[str, Any] = {"query": body.query, "count": len(items), "items": items}
        if body.include_ledger:
            resp["retrieval_ledger"] = ledger
        return resp

    @router.post("/retrieval")
    async def external_knowledge_retrieval(
        body: ExternalKnowledgeRetrievalPayload,
        ctx: AuthCtx,
    ) -> dict[str, Any]:
        """Standard External Knowledge API (`POST /retrieval`) compatible with Dify & federated callers."""
        category = None if body.knowledge_id in ("default", "all", "*") else body.knowledge_id
        ranked, _ = await container.retrieve_evidence(
            ctx,
            query=body.query,
            top_k=body.retrieval_setting.top_k,
            category=category,
            use_rerank=True,
            score_threshold=body.retrieval_setting.score_threshold,
        )
        records: list[dict[str, Any]] = []
        for ev in ranked:
            ch = ev.chunk
            records.append(
                {
                    "content": await _redact_str(ch.content),
                    "score": ev.score,
                    "title": await _redact_str(ch.title),
                    "metadata": {
                        "doc_id": ch.doc_id,
                        "chunk_id": ch.chunk_id,
                        "section_path": ch.section_path,
                        "page_no": ch.page_no,
                        "line_range": f"{ch.start_line}-{ch.end_line}",
                        "pre_boost_score": float(ch.metadata.get("pre_boost_score", ev.score)),
                        "source_engine": ev.source_engine,
                    },
                }
            )
        return {"records": records}

    @router.post("/v1/documents/grep")
    async def grep_documents_rest(body: DocumentGrepPayload, ctx: AuthCtx) -> dict[str, Any]:
        """ReDoS-safe regex grep across authorized documents."""
        matches = await container.explorer.grep_docs(
            ctx,
            body.pattern,
            doc_ids=body.doc_ids,
            limit=body.limit,
        )
        items = [
            {
                "doc_id": m.doc_id,
                "title": await _redact_str(m.title),
                "line_no": m.line_no,
                "line_text": await _redact_str(m.line_text),
            }
            for m in matches
        ]
        return {"pattern": body.pattern, "count": len(items), "matches": items}

    @router.get("/v1/documents/{doc_id}")
    async def get_document_detail(doc_id: str, ctx: AuthCtx) -> dict[str, Any]:
        """Fetch authorized document metadata and redacted preview."""
        doc = await container.doc_store.get_document(ctx, doc_id)
        if doc is None:
            raise HTTPException(status_code=404, detail="Document not found or access denied.")
        safe_content = await _redact_str(doc.content)
        lines = doc.content.splitlines()
        return {
            "doc_id": doc.doc_id,
            "title": await _redact_str(doc.title),
            "category": doc.category,
            "version": doc.version,
            "status": doc.status.value,
            "acl_roles": sorted(doc.acl_roles),
            "line_count": len(lines),
            "updated_at": doc.updated_at.isoformat(),
            "preview": safe_content[:600],
            "metadata": doc.metadata,
        }

    @router.get("/v1/documents/{doc_id}/outline")
    async def get_document_outline(doc_id: str, ctx: AuthCtx) -> dict[str, Any]:
        """Return ATX Markdown heading outline and 1-based line ranges of an authorized document."""
        doc = await container.doc_store.get_document(ctx, doc_id)
        if doc is None:
            raise HTTPException(status_code=404, detail="Document not found or access denied.")
        outline = await container.explorer.get_outline(ctx, doc_id)
        return {
            "doc_id": doc_id,
            "headings": [
                {**o.model_dump(), "heading": await _redact_str(o.heading)} for o in outline
            ],
        }

    @router.get("/v1/documents/{doc_id}/content")
    async def get_document_content(
        doc_id: str,
        ctx: AuthCtx,
        start_line: int = Query(default=1, ge=1),
        end_line: int | None = Query(default=None, ge=1),
        max_bytes: int = Query(default=30720, ge=256, le=65536),
    ) -> dict[str, Any]:
        """Read exact 1-based numbered lines from an authorized document with bounded cursor paging."""
        doc = await container.doc_store.get_document(ctx, doc_id)
        if doc is None:
            raise HTTPException(status_code=404, detail="Document not found or access denied.")
        text, next_cursor = await container.explorer.read_section(
            ctx,
            doc_id,
            start_line=start_line,
            end_line=end_line,
            max_bytes=max_bytes,
        )
        return {
            "doc_id": doc_id,
            "start_line": start_line,
            "content": await _redact_str(text),
            "next_cursor": next_cursor,
        }

    @router.post("/v1/tabular/ingest", status_code=202)
    async def ingest_tabular_rest(body: TabularIngestPayload, ctx: WriterCtx) -> dict[str, Any]:
        """Row-level FAQ (question-only indexing + hot cache) or structured Catalog ingestion."""
        from meowrag.ingestion.tabular_ingestor import (
            ingest_catalog_rows,
            ingest_faq_rows,
            parse_csv_rows,
        )

        requested_roles = frozenset(r.strip() for r in body.acl_roles if r.strip())
        if not requested_roles:
            raise HTTPException(status_code=400, detail="acl_roles must not be empty.")
        if "admin" not in ctx.acl_roles and not requested_roles.issubset(ctx.acl_roles):
            raise TenantAccessDeniedError("Cannot assign ACL roles not held by caller.")

        rows_data: list[dict[str, Any]]
        if body.csv_text:
            rows_data = [dict(r) for r in parse_csv_rows(body.csv_text)]
        elif body.rows:
            rows_data = list(body.rows)
        else:
            raise HTTPException(status_code=400, detail="Either csv_text or rows must be provided.")

        if body.sql_table_name and "admin" not in ctx.acl_roles:
            raise TenantAccessDeniedError("Admin role required to register SQL catalog tables.")

        try:
            if body.mode == "faq":
                res = await ingest_faq_rows(
                    ctx=ctx,
                    doc_id=body.doc_id,
                    title=body.title,
                    rows=rows_data,
                    doc_store=container.doc_store,
                    vector_index=container.vector_index,
                    embedding=container.embedding,
                    question_col=body.question_col,
                    answer_col=body.answer_col,
                    scalar_cols=body.scalar_cols,
                    category=body.category or "faq",
                    acl_roles=requested_roles,
                    router=container.router,
                    corpus_version=container.corpus_version,
                )
            else:
                res = await ingest_catalog_rows(
                    ctx=ctx,
                    doc_id=body.doc_id,
                    title=body.title,
                    rows=rows_data,
                    doc_store=container.doc_store,
                    vector_index=container.vector_index,
                    embedding=container.embedding,
                    index_cols=body.index_cols,
                    scalar_cols=body.scalar_cols,
                    category=body.category or "catalog",
                    acl_roles=requested_roles,
                )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None

        sql_registered = False
        if body.mode == "catalog" and body.sql_table_name:
            # Infer SQL column types safely and pin every row to caller's verified tenant_id
            col_types: dict[str, str] = {"tenant_id": "TEXT"}
            for r in rows_data:
                for k, v in r.items():
                    clean_k = str(k).strip().lower()
                    if not clean_k or clean_k == "tenant_id":
                        continue
                    if clean_k not in col_types:
                        if isinstance(v, bool):
                            col_types[clean_k] = "TEXT"
                        elif isinstance(v, int):
                            col_types[clean_k] = "INTEGER"
                        elif isinstance(v, float):
                            col_types[clean_k] = "REAL"
                        else:
                            col_types[clean_k] = "TEXT"
            scoped_rows = [
                {
                    **{str(k).strip().lower(): v for k, v in r.items() if str(k).strip()},
                    "tenant_id": ctx.tenant_id,
                }
                for r in rows_data
            ]
            container.sql_track.register_readonly_table(
                table_name=body.sql_table_name,
                columns=col_types,
                rows=scoped_rows,
            )
            sql_registered = True

        await container.router.invalidate_tenant_async(ctx.tenant_id)
        return {
            "doc_id": res.doc_id,
            "mode": res.mode,
            "row_count": res.row_count,
            "chunk_count": res.chunk_count,
            "faq_cached_count": res.faq_cached_count,
            "sql_table_registered": sql_registered,
        }

    # ------------------------------------------------------------------
    # Phase 9B: Optional Atomic RAG Capability APIs (Parse / Chunk / Rerank / Verify / SQL / Graph)
    # ------------------------------------------------------------------
    if enable_atomic_apis:

        @router.post("/v1/parse")
        async def parse_atomic(
            file: Annotated[UploadFile, File()],
            ctx: AuthCtx,
            clean: Annotated[bool, Form()] = True,
            strip_metadata: Annotated[bool, Form()] = True,
        ) -> dict[str, Any]:
            """Stateless document parsing & cleaning without persisting into the knowledge base."""
            from meowrag.security.injection import strip_invisible_controls

            _ = ctx  # Authenticated caller verified
            safe_name = Path(file.filename or "upload.bin").name
            if not safe_name or safe_name in {".", ".."}:
                raise HTTPException(status_code=400, detail="Invalid filename.")
            buf: list[bytes] = []
            total = 0
            try:
                while True:
                    piece = await file.read(65536)
                    if not piece:
                        break
                    total += len(piece)
                    if total > max_upload_bytes:
                        raise HTTPException(
                            status_code=413,
                            detail=f"File exceeds maximum allowed size ({max_upload_bytes} bytes).",
                        )
                    buf.append(piece)
            finally:
                await file.close()
            raw = b"".join(buf)
            if not raw:
                raise HTTPException(status_code=400, detail="Uploaded file is empty.")

            parser = container.ingestion_worker._parser
            text, meta = await parser.parse_bytes(
                raw,
                filename=safe_name,
                strip_metadata=strip_metadata,
            )
            if clean:
                text = strip_invisible_controls(text)
            return {
                "filename": safe_name,
                "parser": parser.parser_name,
                "markdown": text,
                "char_count": len(text),
                "metadata": meta,
            }

        @router.post("/v1/chunk")
        async def chunk_atomic(body: ChunkAtomicPayload, ctx: AuthCtx) -> dict[str, Any]:
            """Stateless document chunking using any supported strategy without persisting."""
            from meowrag.domain.models import Document
            from meowrag.ingestion.chunking import chunk_markdown_document
            from meowrag.ingestion.hierarchical_chunker import (
                chunk_parent_child,
                chunk_sentence_window,
            )
            from meowrag.ingestion.semantic_chunker import SemanticChunker

            doc = Document(
                doc_id=body.doc_id,
                tenant_id=ctx.tenant_id,
                title=body.title,
                content=body.content,
                acl_roles=ctx.acl_roles,
            )
            if body.strategy == "parent_child":
                chunks = chunk_parent_child(
                    doc,
                    parent_max_tokens=max(body.max_tokens, 256),
                    child_max_tokens=max(64, body.max_tokens // 4),
                    child_overlap_tokens=min(body.overlap_tokens, 64),
                )
            elif body.strategy == "sentence_window":
                chunks = chunk_sentence_window(doc)
            elif body.strategy == "semantic":
                chunks = await SemanticChunker(
                    container.embedding,
                    max_tokens=body.max_tokens,
                ).chunk_document(doc)
            else:
                chunks = chunk_markdown_document(
                    doc,
                    max_tokens=body.max_tokens,
                    overlap_tokens=body.overlap_tokens,
                )
            return {
                "strategy": body.strategy,
                "count": len(chunks),
                "chunks": [
                    {
                        "chunk_id": c.chunk_id,
                        "section_path": c.section_path,
                        "content": c.content,
                        "index_text": c.index_text,
                        "start_line": c.start_line,
                        "end_line": c.end_line,
                        "page_no": c.page_no,
                        "metadata": c.metadata,
                    }
                    for c in chunks
                ],
            }

        @router.post("/v1/rerank")
        async def rerank_atomic(body: RerankAtomicPayload, ctx: AuthCtx) -> dict[str, Any]:
            """Stateless 6-step rerank & post-retrieval purification over caller-supplied candidates."""
            from meowrag.domain.models import Chunk, RetrievedEvidence
            from meowrag.retrieval.rerank import SixStepRerankPipeline

            candidates: list[RetrievedEvidence] = []
            for idx, item in enumerate(body.documents, start=1):
                cid = item.id or f"{item.doc_id}::cand_{idx}"
                ch = Chunk(
                    chunk_id=cid,
                    doc_id=item.doc_id,
                    tenant_id=ctx.tenant_id,
                    title=item.title,
                    content=item.content,
                    start_line=1,
                    end_line=max(1, len(item.content.splitlines())),
                    acl_roles=ctx.acl_roles,
                    metadata={**item.metadata, "pre_boost_score": item.score},
                )
                candidates.append(
                    RetrievedEvidence(chunk=ch, score=item.score, source_engine="caller_candidate")
                )

            pipe = SixStepRerankPipeline(
                container.reranker,
                enable_recency_decay=body.apply_time_decay,
                refinement_mode=body.refinement_mode,
                score_floor=0.0,
            )
            ranked = await pipe.execute(
                body.query,
                [(1.0, candidates)],
                top_k=min(body.top_k, len(candidates)),
            )
            return {
                "query": body.query,
                "count": len(ranked),
                "results": [
                    {
                        "id": ev.chunk.chunk_id,
                        "doc_id": ev.chunk.doc_id,
                        "chunk_id": ev.chunk.chunk_id,
                        "score": ev.score,
                        "pre_boost_score": float(ev.chunk.metadata.get("pre_boost_score", ev.score)),
                        "content": ev.chunk.content,
                        "metadata": ev.chunk.metadata,
                    }
                    for ev in ranked
                ],
            }

        @router.post("/v1/verify")
        async def verify_grounding_atomic(body: VerifyAtomicPayload, ctx: AuthCtx) -> dict[str, Any]:
            """Stateless anti-hallucination verification (VerbatimCitationGate + HeuristicNLIGate + Self-RAG)."""
            from meowrag.domain.errors import (
                CitationVerificationError,
                PromptInjectionBlockedError,
            )
            from meowrag.domain.models import Chunk, Citation, RetrievedEvidence
            from meowrag.harness.agentic_paradigms import SelfRAGReflector
            from meowrag.retrieval.citation_gate import VerbatimCitationGate
            from meowrag.retrieval.nli_gate import HeuristicNLIGate

            ev_list: list[RetrievedEvidence] = []
            ev_pool: dict[str, RetrievedEvidence] = {}
            for item in body.evidence:
                ch = Chunk(
                    chunk_id=item.chunk_id,
                    doc_id=item.doc_id,
                    tenant_id=ctx.tenant_id,
                    title=item.doc_id,
                    content=item.content,
                    acl_roles=ctx.acl_roles,
                    metadata=item.metadata,
                )
                ev = RetrievedEvidence(chunk=ch, score=item.score, source_engine="caller_evidence")
                ev_list.append(ev)
                ev_pool[item.chunk_id] = ev

            cits = [
                Citation(
                    doc_id=c.doc_id,
                    chunk_id=c.chunk_id,
                    verbatim_quote=c.verbatim_quote,
                )
                for c in body.citations
            ]
            cit_gate = VerbatimCitationGate()
            nli_gate = HeuristicNLIGate()

            try:
                verified = cit_gate.verify(
                    answer=body.answer,
                    citations=cits,
                    evidence_pool=ev_pool,
                    require_citations=bool(ev_pool),
                )
            except (CitationVerificationError, PromptInjectionBlockedError) as exc:
                return {
                    "verified": False,
                    "citation_count": 0,
                    "error_code": exc.code,
                    "reason": exc.safe_public_message,
                }

            nli_dict: dict[str, Any] | None = None
            if body.run_nli and verified:
                verdict = await nli_gate.verify(
                    answer=body.answer,
                    citations=verified,
                    evidence_pool=ev_pool,
                )
                nli_dict = {
                    "label": verdict.label,
                    "confidence": verdict.confidence,
                    "reason": verdict.reason,
                }
                if verdict.label == "contradiction":
                    return {
                        "verified": False,
                        "citation_count": len(verified),
                        "nli_verdict": nli_dict,
                        "error_code": "NLI_CONTRADICTION",
                        "reason": verdict.reason,
                    }

            self_rag_dict: dict[str, Any] | None = None
            if body.run_self_rag:
                refl = await SelfRAGReflector(citation_gate=cit_gate, nli_gate=nli_gate).reflect(
                    question=body.question or body.answer[:120],
                    answer=body.answer,
                    citations=verified,
                    evidence_pool=ev_pool,
                )
                self_rag_dict = {
                    "retrieve_needed": refl.need_retrieve,
                    "is_relevant": refl.is_relevant,
                    "is_supported": refl.is_supported,
                    "is_useful": refl.is_useful,
                    "support_score": refl.support_score,
                    "usefulness_score": refl.usefulness_score,
                    "overall_pass": refl.is_relevant and refl.is_supported and refl.is_useful,
                    "unsupported_claims": list(refl.unsupported_claims),
                    "feedback_hint": refl.feedback_hint,
                }

            return {
                "verified": True,
                "citation_count": len(verified),
                "citations": [c.model_dump(mode="json") for c in verified],
                "nli_verdict": nli_dict,
                "self_rag": self_rag_dict,
            }

        @router.post("/v1/sql/query")
        async def execute_readonly_sql_atomic(
            body: SQLQueryAtomicPayload,
            ctx: AuthCtx,
        ) -> dict[str, Any]:
            """Execute a tenant-isolated read-only SELECT via Track 0 8-check SQL guard."""
            from meowrag.retrieval.sql_track import SQLGuardViolationError

            if container.plugins.sql_track is None:
                raise HTTPException(status_code=503, detail="Structured SQL track is not enabled.")
            try:
                rows = await container.plugins.sql_track.execute_readonly(ctx, body.sql, body.params)
            except SQLGuardViolationError as exc:
                raise HTTPException(status_code=400, detail=exc.safe_public_message) from None
            safe_rows: list[dict[str, Any]] = []
            for row in rows:
                safe_rows.append(
                    {k: (await _redact_str(v) if isinstance(v, str) else v) for k, v in row.items()}
                )
            return {"row_count": len(safe_rows), "rows": safe_rows}

        @router.post("/v1/graph/global-search")
        async def graph_global_search_atomic(
            body: GraphGlobalAtomicPayload,
            ctx: AuthCtx,
        ) -> dict[str, Any]:
            """Query hierarchical GraphRAG community summaries with strict ACL pre-filtering."""
            graph_ret = next(
                (r for r in container.plugins.all_aux_retrievers() if hasattr(r, "global_search")),
                None,
            )
            if graph_ret is None:
                raise HTTPException(
                    status_code=503, detail="GraphRAG global_search retriever is not enabled."
                )
            summaries = await graph_ret.global_search(ctx, body.query, top_k=body.top_k)
            comms = [
                {
                    "community_id": c.community_id,
                    "doc_ids": list(c.doc_ids),
                    "entities": list(c.entities),
                    "summary": await _redact_str(c.summary),
                }
                for c in summaries
            ]
            return {"query": body.query, "count": len(comms), "communities": comms}

    return router
