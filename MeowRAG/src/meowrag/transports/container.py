"""Shared zero-lock-in ServiceContainer, SessionStore (with fork_session), and Abort/Steer registry.

Both REST+SSE and Standard MCP Server share a single ServiceContainer instance
so retrieval, budget, security, memory, and control-plane state are 100% unified.
"""

from __future__ import annotations

import asyncio
import os
import sqlite3
import threading
import time
from collections import OrderedDict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from meowrag.data.seeding import DEFAULT_TENANT_ID, seed_documents
from meowrag.domain.context import RequestContext
from meowrag.domain.errors import TenantAccessDeniedError
from meowrag.domain.models import Citation, Document, QueryRequest, QueryResponse
from meowrag.domain.protocols import (
    BlobSpillStore,
    DocumentStore,
    EmbeddingProvider,
    EventStore,
    ModelProvider,
    RerankerProvider,
    VectorIndex,
)
from meowrag.gateway.mock_provider import (
    MockEmbeddingProvider,
    MockLLMProvider,
    MockRerankerProvider,
)
from meowrag.harness.loop import AgenticRAGHarness
from meowrag.harness.router import System1Router
from meowrag.ingestion.chunking import chunk_markdown_document
from meowrag.ingestion.parsers import build_document_parser_from_env
from meowrag.ingestion.worker import IngestionWorker, TenantIsolatedTaskQueue
from meowrag.integrations.ontology_client import RemoteOntologyClient
from meowrag.integrations.wiki_client import RemoteWikiHotBrainClient
from meowrag.memory.store import PersistentMemoryStore
from meowrag.observability.flywheel import FeedbackStore, RunTraceRecord
from meowrag.observability.telemetry import GenAITelemetryRecorder
from meowrag.plugins import OptionalPluginRegistry
from meowrag.retrieval.explorer import SafeDocumentExplorer
from meowrag.retrieval.rerank import SixStepRerankPipeline
from meowrag.retrieval.sql_track import SafeReadOnlySQLTrack
from meowrag.security.approval import ApprovalManager, PinnedKeyRegistry
from meowrag.security.kill_switch import RuntimeControlPlane
from meowrag.security.pii import DualEndPIIGateway
from meowrag.storage.adapters.graph_rag import LightweightGraphRAGRetriever
from meowrag.storage.adapters.page_index import PageIndexTreeRetriever
from meowrag.storage.memory_store import (
    InMemoryBlobSpillStore,
    InMemoryEventStore,
    InMemoryKnowledgeStore,
)
from meowrag.storage.sqlite_store import SQLiteKnowledgeStore


class SessionTurn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    turn_id: str = Field(default_factory=lambda: f"turn_{uuid4().hex[:10]}")
    question: str
    answer: str
    citations: list[Citation] = Field(default_factory=list)
    run_id: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class SessionRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str = Field(default_factory=lambda: f"sess_{uuid4().hex[:12]}")
    tenant_id: str
    owner_id: str
    title: str = "新会话"
    parent_session_id: str | None = None
    forked_at_turn: int | None = None
    deleted: bool = False
    turns: list[SessionTurn] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class SessionStore:
    """Tenant-scoped Session Browser store (in-memory or disk SQLite WAL) with lossless `fork_session`."""

    def __init__(self, sqlite_path: str | Path | None = None) -> None:
        self._lock = threading.Lock()
        self._sessions: dict[tuple[str, str], SessionRecord] = {}
        self._conn: sqlite3.Connection | None = None
        if sqlite_path is not None:
            path_str = str(sqlite_path)
            if path_str != ":memory:":
                Path(path_str).parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(path_str, check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
            with self._lock:
                if path_str != ":memory:":
                    self._conn.execute("PRAGMA journal_mode = WAL;")
                self._conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS sessions (
                        tenant_id   TEXT NOT NULL,
                        session_id  TEXT NOT NULL,
                        payload     TEXT NOT NULL,
                        updated_at  TEXT NOT NULL,
                        PRIMARY KEY (tenant_id, session_id)
                    )
                    """
                )
                self._conn.commit()
                for row in self._conn.execute("SELECT payload FROM sessions").fetchall():
                    rec = SessionRecord.model_validate_json(str(row["payload"]))
                    self._sessions[(rec.tenant_id, rec.session_id)] = rec

    def _persist(self, rec: SessionRecord) -> None:
        if self._conn is None:
            return
        self._conn.execute(
            """
            INSERT INTO sessions (tenant_id, session_id, payload, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT (tenant_id, session_id) DO UPDATE SET
                payload = excluded.payload,
                updated_at = excluded.updated_at
            """,
            (
                rec.tenant_id,
                rec.session_id,
                rec.model_dump_json(),
                rec.updated_at.isoformat(),
            ),
        )
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def get_or_create(self, ctx: RequestContext, session_id: str | None = None, *, title: str = "新会话") -> SessionRecord:
        with self._lock:
            if session_id:
                existing = self._sessions.get((ctx.tenant_id, session_id))
                if existing is not None:
                    if existing.owner_id != ctx.user_id or existing.deleted:
                        raise TenantAccessDeniedError("Session belongs to another user or is unavailable.")
                    return existing
            rec = SessionRecord(
                session_id=session_id or f"sess_{uuid4().hex[:12]}",
                tenant_id=ctx.tenant_id,
                owner_id=ctx.user_id,
                title=title[:80],
            )
            self._sessions[(ctx.tenant_id, rec.session_id)] = rec
            self._persist(rec)
            return rec

    def append_turn(self, ctx: RequestContext, session_id: str, turn: SessionTurn) -> SessionRecord:
        with self._lock:
            existing = self._sessions.get((ctx.tenant_id, session_id))
            if existing is not None:
                if existing.owner_id != ctx.user_id or existing.deleted:
                    raise TenantAccessDeniedError("Session belongs to another user or is unavailable.")
                rec = existing
            else:
                rec = SessionRecord(
                    session_id=session_id,
                    tenant_id=ctx.tenant_id,
                    owner_id=ctx.user_id,
                    title=turn.question[:40],
                )
                self._sessions[(ctx.tenant_id, rec.session_id)] = rec
            rec.turns.append(turn)
            rec.updated_at = datetime.now(UTC)
            self._persist(rec)
            return rec

    async def append_turn_async(self, ctx: RequestContext, session_id: str, turn: SessionTurn) -> SessionRecord:
        return await asyncio.to_thread(self.append_turn, ctx, session_id, turn)

    def list_sessions(self, ctx: RequestContext, *, limit: int = 20, offset: int = 0) -> list[SessionRecord]:
        safe_limit = max(1, min(int(limit), 100))
        safe_offset = max(0, int(offset))
        with self._lock:
            items = [
                s
                for s in self._sessions.values()
                if s.tenant_id == ctx.tenant_id and s.owner_id == ctx.user_id and not s.deleted
            ]
        items.sort(key=lambda s: s.updated_at, reverse=True)
        return items[safe_offset : safe_offset + safe_limit]

    def get_session(self, ctx: RequestContext, session_id: str) -> SessionRecord | None:
        with self._lock:
            rec = self._sessions.get((ctx.tenant_id, session_id))
            if rec is None or rec.deleted or rec.owner_id != ctx.user_id:
                return None
            return rec

    async def get_authorized_history(
        self,
        ctx: RequestContext,
        session_id: str,
        doc_store: DocumentStore,
        *,
        max_turns: int = 4,
    ) -> list[tuple[str, str]]:
        """Return recent `(question, answer)` turns after scrubbing any revoked-ACL document references."""
        rec = self.get_session(ctx, session_id)
        if rec is None or not rec.turns:
            return []
        recent = rec.turns[-max(1, int(max_turns)) :]
        referenced_doc_ids = {
            cit.doc_id for turn in recent for cit in turn.citations if cit.doc_id
        }
        revoked: set[str] = set()
        for doc_id in referenced_doc_ids:
            if await doc_store.get_document(ctx, doc_id) is None:
                revoked.add(doc_id)

        if not revoked:
            return [(t.question, t.answer) for t in recent]

        from meowrag.domain.models import Message
        from meowrag.security.injection import scrub_revoked_evidence

        history: list[tuple[str, str]] = []
        for turn in recent:
            turn_revoked = {c.doc_id for c in turn.citations if c.doc_id in revoked}
            msg_list = [
                Message(role="user", content=turn.question),
                Message(role="assistant", content=turn.answer),
            ]
            scrubbed = scrub_revoked_evidence(msg_list, revoked_doc_ids=revoked)
            ans_text = scrubbed[1].content
            if turn_revoked and ans_text == turn.answer:
                ans_text = "[EVIDENCE_SCRUBBED: Access to referenced document was revoked.]"
            history.append((scrubbed[0].content, ans_text))
        return history

    def fork_session(self, ctx: RequestContext, session_id: str, *, up_to_turn: int | None = None) -> SessionRecord | None:
        """Lossless `fork_session` branching without mutating the source session."""
        with self._lock:
            src = self._sessions.get((ctx.tenant_id, session_id))
            if src is None or src.deleted or src.owner_id != ctx.user_id:
                return None
            cut = len(src.turns) if up_to_turn is None else max(0, min(len(src.turns), up_to_turn))
            forked = SessionRecord(
                tenant_id=ctx.tenant_id,
                owner_id=ctx.user_id,
                title=f"{src.title} (分支)",
                parent_session_id=src.session_id,
                forked_at_turn=cut,
                turns=[t.model_copy(deep=True) for t in src.turns[:cut]],
            )
            self._sessions[(ctx.tenant_id, forked.session_id)] = forked
            self._persist(forked)
            return forked


class ActiveRunRegistry:
    """Tracks in-flight runs for dual-track Hard Abort & Interactive Steer (Ch 18)."""

    def __init__(self, *, max_owners: int = 10_000, continuation_ttl_seconds: float = 600.0) -> None:
        self._max_owners = max(100, int(max_owners))
        self._continuation_ttl = max(30.0, float(continuation_ttl_seconds))
        self._cancelled: set[str] = set()
        self._steer_queues: dict[str, list[str]] = {}
        # token -> (task, tenant_id, user_id, created_at_monotonic)
        self._continuation_tasks: dict[str, tuple[asyncio.Task[QueryResponse], str, str, float]] = {}
        self._run_owners: OrderedDict[str, tuple[str, str]] = OrderedDict()

    def _sweep_expired_tasks(self) -> None:
        now = time.monotonic()
        expired = [
            tok
            for tok, (_task, _tid, _uid, created) in self._continuation_tasks.items()
            if (now - created) > self._continuation_ttl
        ]
        for tok in expired:
            entry = self._continuation_tasks.pop(tok, None)
            if entry is not None and not entry[0].done():
                entry[0].cancel()

    def register_owner(self, run_id: str, *, tenant_id: str, user_id: str) -> None:
        if run_id in self._run_owners:
            self._run_owners.move_to_end(run_id)
            return
        self._run_owners[run_id] = (tenant_id, user_id)
        while len(self._run_owners) > self._max_owners:
            evicted_id, _ = self._run_owners.popitem(last=False)
            self._cancelled.discard(evicted_id)
            self._steer_queues.pop(evicted_id, None)

    def can_access(self, run_id: str, ctx: RequestContext) -> bool:
        """Fail-closed run ownership check preventing cross-tenant IDOR on replay/cancel/steer."""
        owner = self._run_owners.get(run_id)
        if owner is None:
            return False
        owner_tenant, owner_user = owner
        if owner_tenant != ctx.tenant_id:
            return False
        return owner_user == ctx.user_id or "admin" in ctx.acl_roles

    def request_abort(self, run_id: str) -> None:
        self._cancelled.add(run_id)
        entry = self._continuation_tasks.get(run_id)
        if entry is not None and not entry[0].done():
            entry[0].cancel()

    def is_aborted(self, run_id: str) -> bool:
        return run_id in self._cancelled

    def push_steer(self, run_id: str, instruction: str) -> int:
        q = self._steer_queues.setdefault(run_id, [])
        if len(q) >= 32:
            q.pop(0)
        q.append(instruction)
        return len(q)

    def drain_steers(self, run_id: str) -> list[str]:
        return self._steer_queues.pop(run_id, [])

    def cleanup_run(self, run_id: str) -> None:
        self._steer_queues.pop(run_id, None)
        self._cancelled.discard(run_id)

    def register_task(
        self,
        token: str,
        task: asyncio.Task[QueryResponse],
        *,
        tenant_id: str = "",
        user_id: str = "",
    ) -> None:
        self._sweep_expired_tasks()
        self._continuation_tasks[token] = (task, tenant_id, user_id, time.monotonic())

    def get_task(
        self,
        token: str,
        *,
        ctx: RequestContext | None = None,
    ) -> asyncio.Task[QueryResponse] | None:
        self._sweep_expired_tasks()
        entry = self._continuation_tasks.get(token)
        if entry is None:
            return None
        task, tenant_id, user_id, _created = entry
        if ctx is not None and (tenant_id != ctx.tenant_id or user_id != ctx.user_id):
            return None
        return task

    def pop_task(self, token: str) -> asyncio.Task[QueryResponse] | None:
        entry = self._continuation_tasks.pop(token, None)
        return entry[0] if entry is not None else None


class ServiceContainer:
    """Unified dependency container shared by REST+SSE and Standard MCP Server."""

    def __init__(
        self,
        *,
        doc_store: DocumentStore,
        vector_index: VectorIndex,
        spill_store: BlobSpillStore,
        event_store: EventStore,
        llm: ModelProvider,
        embedding: EmbeddingProvider,
        reranker: RerankerProvider,
        memory_store: PersistentMemoryStore,
        control_plane: RuntimeControlPlane,
        approval_manager: ApprovalManager,
        sql_track: SafeReadOnlySQLTrack,
        plugins: OptionalPluginRegistry,
        default_mcp_ctx: RequestContext | None = None,
        mcp_chunk_timeout_seconds: float = 50.0,
        session_store: SessionStore | None = None,
        feedback_store: FeedbackStore | None = None,
        telemetry_recorder: GenAITelemetryRecorder | None = None,
        query_planner: Any | None = None,
        rerank_pipeline: SixStepRerankPipeline | None = None,
        faq_cache_threshold: float = 0.93,
        faq_cache_ttl_seconds: int = 3600,
        enable_pre_llm_refusal_gate: bool = False,
        enable_nli_gate: bool = True,
        synthesis_mode: Literal["stuff", "refine", "compact", "tree_summarize", "auto"] = "stuff",
        strict_xml_fence_all_tools: bool = False,
        allowed_egress_domains: tuple[str, ...] = (),
    ) -> None:
        self.doc_store = doc_store
        self.vector_index = vector_index
        self.spill_store = spill_store
        self.event_store = event_store
        self.llm = llm
        self.embedding = embedding
        self.reranker = reranker
        self.memory_store = memory_store
        self.control_plane = control_plane
        self.approval_manager = approval_manager
        self.sql_track = sql_track
        self.plugins = plugins
        self.pii_gateway = DualEndPIIGateway()
        self.router = System1Router(
            faq_threshold=faq_cache_threshold,
            local_ttl_seconds=faq_cache_ttl_seconds,
            redis_ttl_seconds=faq_cache_ttl_seconds,
        )
        self.explorer = SafeDocumentExplorer(doc_store)
        self.rerank_pipeline = rerank_pipeline or SixStepRerankPipeline(reranker)
        self.sessions = session_store or SessionStore()
        self.telemetry = telemetry_recorder or GenAITelemetryRecorder()
        self.flywheel = feedback_store or FeedbackStore()
        self.active_runs = ActiveRunRegistry()
        self.ingestion_queue = TenantIsolatedTaskQueue()
        local_aux_indexers = [
            r
            for r in plugins.all_aux_retrievers()
            if not isinstance(r, (RemoteWikiHotBrainClient, RemoteOntologyClient))
        ]
        self.ingestion_worker = IngestionWorker(
            queue=self.ingestion_queue,
            parser=plugins.heavy_document_parser or build_document_parser_from_env(),
            embedding=embedding,
            doc_store=doc_store,
            vector_index=vector_index,
            aux_indexers=local_aux_indexers,
        )
        from meowrag.retrieval.citation_gate import VerbatimCitationGate

        self.harness = AgenticRAGHarness(
            llm=llm,
            embedding=embedding,
            reranker=reranker,
            doc_store=doc_store,
            vector_index=vector_index,
            spill_store=spill_store,
            event_store=event_store,
            citation_gate=VerbatimCitationGate(allowed_egress_domains=allowed_egress_domains),
            enable_nli_gate=enable_nli_gate,
            enable_pre_llm_refusal_gate=enable_pre_llm_refusal_gate,
            synthesis_mode=synthesis_mode,
            strict_xml_fence_all_tools=strict_xml_fence_all_tools,
            plugins=plugins,
            control_plane=control_plane,
            active_runs=self.active_runs,
            query_planner=query_planner,
            rerank_pipeline=self.rerank_pipeline,
        )
        self.default_mcp_ctx = default_mcp_ctx or RequestContext(
            tenant_id=DEFAULT_TENANT_ID,
            user_id="mcp_client",
            acl_roles=frozenset({"public", "engineer", "support"}),
        )
        self.mcp_chunk_timeout_seconds = mcp_chunk_timeout_seconds
        self.ready: bool = True
        self.corpus_version: str = "v1"
        self.inflight_sse_connections: int = 0
        self._deferred_pg_ensure_schema: bool = False
        self._deferred_redis_url: str | None = None
        self._started: bool = False

    async def verify_vector_provenance(self) -> float | None:
        """Persist or verify 8-probe VectorSpaceFingerprint on startup to block silent embedding model swaps."""
        get_kv = getattr(self.doc_store, "get_meta_kv", None)
        set_kv = getattr(self.doc_store, "set_meta_kv", None)
        if not callable(get_kv) or not callable(set_kv):
            return None

        from meowrag.ingestion.embedding_guard import (
            VectorSpaceFingerprint,
            VectorSpaceProvenanceGate,
        )

        key = "vector_space_provenance_v1"
        gate = VectorSpaceProvenanceGate()
        raw_res = get_kv(key)
        raw = await raw_res if hasattr(raw_res, "__await__") else raw_res
        if raw is None:
            fp = await gate.capture_fingerprint(self.embedding)
            save_res = set_kv(key, fp.to_json())
            if hasattr(save_res, "__await__"):
                await save_res
            return 1.0
        baseline = VectorSpaceFingerprint.from_json(str(raw))
        return await gate.verify_compatible(self.embedding, baseline)

    async def startup(self) -> None:
        """Open deferred async resources (PG16 pool / Redis8 client) & verify vector provenance inside lifespan."""
        if self._started:
            return
        if hasattr(self.doc_store, "open") and getattr(self.doc_store, "_pool", None) is None:
            try:
                await self.doc_store.open()
                if self._deferred_pg_ensure_schema and hasattr(self.doc_store, "ensure_schema"):
                    await self.doc_store.ensure_schema()
            except Exception:
                if hasattr(self.doc_store, "close"):
                    await self.doc_store.close()
                raise
        if self._deferred_redis_url:
            from meowrag.storage.redis.streams import RedisEventStore

            redis_store = RedisEventStore.from_url(self._deferred_redis_url)
            self.event_store = redis_store
            self.harness._event_store = redis_store
            self._deferred_redis_url = None
        from meowrag.ingestion.embedding_guard import validate_embedding_provider

        await validate_embedding_provider(self.embedding)
        await self.verify_vector_provenance()
        self._started = True

    @classmethod
    async def create_local_offline(
        cls,
        *,
        storage_mode: Literal["memory", "sqlite"] | None = None,
        sqlite_path: str | Path | None = None,
        initial_documents: list[Document] | None = None,
        initial_sku_rows: list[dict[str, Any]] | None = None,
        llm: ModelProvider | None = None,
        mcp_chunk_timeout_seconds: float = 50.0,
        aux_retriever: Literal["none", "graph_rag", "page_index", "wiki_hot_brain"] = "none",
        remote_wiki_client: RemoteWikiHotBrainClient | None = None,
        wiki_base_url: str | None = None,
        wiki_service_token: str | None = None,
        ontology_base_url: str | None = None,
    ) -> ServiceContainer:
        """Build a zero-Docker, zero-API-cost container (supports disk SQLite WAL via `sqlite_path` or `MEOWRAG_SQLITE_PATH`)."""
        env_sqlite = os.environ.get("MEOWRAG_SQLITE_PATH", "").strip()
        effective_sqlite = sqlite_path if sqlite_path is not None else (env_sqlite or ":memory:")
        effective_mode: Literal["memory", "sqlite"]
        if storage_mode is not None:
            effective_mode = storage_mode
        elif sqlite_path is not None or env_sqlite:
            effective_mode = "sqlite"
        else:
            effective_mode = "memory"

        doc_store: DocumentStore
        vector_index: VectorIndex
        event_store: EventStore
        session_store: SessionStore
        memory_db_path: str | Path = ":memory:"
        if effective_mode == "sqlite":
            sq = SQLiteKnowledgeStore(effective_sqlite)
            doc_store = sq
            vector_index = sq
            event_store = sq
            session_store = SessionStore(sqlite_path=effective_sqlite)
            memory_db_path = effective_sqlite
        else:
            mem = InMemoryKnowledgeStore()
            doc_store = mem
            vector_index = mem
            event_store = InMemoryEventStore()
            session_store = SessionStore()

        embedding: EmbeddingProvider
        reranker: RerankerProvider
        model: ModelProvider
        from meowcore.adapters import OpenAICompatibleConfig, resolve_llm_provider_mode

        if llm is not None:
            model = llm
            embedding = MockEmbeddingProvider()
            reranker = MockRerankerProvider()
        elif resolve_llm_provider_mode() == "openai_compat":
            from meowrag.gateway.openai_compat import (
                HttpRAGReranker,
                OpenAICompatibleRAGEmbedding,
                OpenAICompatibleRAGModel,
            )

            cfg = OpenAICompatibleConfig.from_env()
            model = OpenAICompatibleRAGModel(cfg)
            embedding = OpenAICompatibleRAGEmbedding(cfg)
            reranker = HttpRAGReranker(cfg) if cfg.rerank_base_url else MockRerankerProvider()
        else:
            model = MockLLMProvider()
            embedding = MockEmbeddingProvider()
            reranker = MockRerankerProvider()
        control = RuntimeControlPlane()
        sql_track = SafeReadOnlySQLTrack(seed_rows=initial_sku_rows or [])
        aux: Any = None
        if aux_retriever == "graph_rag":
            aux = LightweightGraphRAGRetriever()
        elif aux_retriever == "page_index":
            aux = PageIndexTreeRetriever()
        elif aux_retriever == "wiki_hot_brain":
            aux = remote_wiki_client or RemoteWikiHotBrainClient(
                wiki_base_url=wiki_base_url,
                service_token=wiki_service_token,
            )
        onto_client: RemoteOntologyClient | None = None
        onto_url = (
            ontology_base_url
            or os.environ.get("MEOWONTOLOGY_URL")
            or os.environ.get("MEOWRAG_MEOWONTOLOGY_URL")
            or ""
        ).strip()
        if onto_url:
            onto_client = RemoteOntologyClient(
                ontology_base_url=onto_url,
                ontology_jwt_secret=os.environ.get("MEOWONTOLOGY_JWT_SECRET") or None,
            )
        plugins = OptionalPluginRegistry(
            wiki_compiler=None,
            graph_or_tree_retriever=aux,
            ontology_client=onto_client,
            heavy_document_parser=build_document_parser_from_env(),
            sql_track=sql_track,
        )
        container = cls(
            doc_store=doc_store,
            vector_index=vector_index,
            spill_store=InMemoryBlobSpillStore(),
            event_store=event_store,
            llm=model,
            embedding=embedding,
            reranker=reranker,
            memory_store=PersistentMemoryStore(memory_db_path),
            control_plane=control,
            approval_manager=ApprovalManager(registry=PinnedKeyRegistry(), control_plane=control),
            sql_track=sql_track,
            plugins=plugins,
            mcp_chunk_timeout_seconds=mcp_chunk_timeout_seconds,
            session_store=session_store,
            feedback_store=FeedbackStore(memory_db_path if effective_mode == "sqlite" else None),
        )
        docs_to_seed: list[Document] = list(initial_documents) if initial_documents is not None else []
        if docs_to_seed:
            await seed_documents(
                doc_store=container.doc_store,
                vector_index=container.vector_index,
                embedding=container.embedding,
                documents=docs_to_seed,
            )
            if aux is not None and not isinstance(aux, RemoteWikiHotBrainClient):
                for doc in docs_to_seed:
                    doc_ctx = RequestContext(
                        tenant_id=doc.tenant_id,
                        user_id="system_seeder",
                        acl_roles=doc.acl_roles | {"public"},
                    )
                    await aux.index_document(doc_ctx, doc, chunk_markdown_document(doc))
        return container

    @classmethod
    def create_deferred_from_settings(
        cls,
        settings: Any | None = None,
        *,
        aux_retriever: Literal["none", "graph_rag", "page_index", "wiki_hot_brain"] | None = None,
        ensure_pg_schema: bool = False,
    ) -> ServiceContainer:
        """Synchronously build a PG16+Redis8 container whose async pools open inside FastAPI lifespan."""
        from meowcore.adapters import OpenAICompatibleConfig, resolve_llm_provider_mode

        from meowrag.config import RAGSettings
        from meowrag.storage.postgres.store import PostgresKnowledgeStore

        cfg = settings if settings is not None else RAGSettings()
        if not cfg.database_url:
            raise ValueError("create_deferred_from_settings requires DATABASE_URL.")
        effective_aux: Literal["none", "graph_rag", "page_index", "wiki_hot_brain"] = (
            aux_retriever
            if aux_retriever is not None
            else ("wiki_hot_brain" if cfg.meowwiki_url else "none")
        )
        pg = PostgresKnowledgeStore(cfg.database_url)
        model: ModelProvider
        embedding: EmbeddingProvider
        reranker: RerankerProvider
        if resolve_llm_provider_mode() == "openai_compat":
            from meowrag.gateway.openai_compat import (
                HttpRAGReranker,
                OpenAICompatibleRAGEmbedding,
                OpenAICompatibleRAGModel,
            )

            llm_cfg = OpenAICompatibleConfig.from_env()
            model = OpenAICompatibleRAGModel(llm_cfg)
            embedding = OpenAICompatibleRAGEmbedding(
                llm_cfg,
                dimension=cfg.embedding_dimension,
                query_instruction=cfg.embedding_query_instruction,
                document_instruction=cfg.embedding_document_instruction,
                task_type_mode=cfg.embedding_task_type_mode,
            )
            reranker = HttpRAGReranker(llm_cfg) if llm_cfg.rerank_base_url else MockRerankerProvider()
        else:
            model = MockLLMProvider()
            embedding = MockEmbeddingProvider()
            reranker = MockRerankerProvider()

        control = RuntimeControlPlane()
        sql_track = SafeReadOnlySQLTrack(seed_rows=[])
        aux: Any = None
        if effective_aux == "graph_rag":
            aux = LightweightGraphRAGRetriever()
        elif effective_aux == "page_index":
            aux = PageIndexTreeRetriever()
        elif effective_aux == "wiki_hot_brain" and cfg.meowwiki_url:
            aux = RemoteWikiHotBrainClient(
                wiki_base_url=cfg.meowwiki_url,
                wiki_jwt_secret=os.environ.get("MEOWWIKI_JWT_SECRET") or None,
            )
        onto_client: RemoteOntologyClient | None = None
        onto_url = (
            cfg.meowontology_url
            or os.environ.get("MEOWONTOLOGY_URL")
            or os.environ.get("MEOWRAG_MEOWONTOLOGY_URL")
            or ""
        ).strip()
        if onto_url:
            onto_client = RemoteOntologyClient(
                ontology_base_url=onto_url,
                ontology_jwt_secret=os.environ.get("MEOWONTOLOGY_JWT_SECRET") or None,
            )
        plugins = OptionalPluginRegistry(
            wiki_compiler=None,
            graph_or_tree_retriever=aux,
            ontology_client=onto_client,
            heavy_document_parser=build_document_parser_from_env(),
            sql_track=sql_track,
        )
        spill_store: BlobSpillStore
        if cfg.spill_dir:
            from meowrag.storage.blob.local_blob import LocalFileBlobSpillStore

            spill_store = LocalFileBlobSpillStore(cfg.spill_dir)
        else:
            spill_store = InMemoryBlobSpillStore()

        from meowrag.retrieval.query_intelligence import QueryPlanner
        from meowrag.retrieval.query_transform import QueryRewriter, SelfQueryExtractor

        planner = QueryPlanner(
            rewriter=QueryRewriter(),
            self_query_extractor=SelfQueryExtractor() if cfg.enable_self_query else None,
            enable_self_query=cfg.enable_self_query,
        )
        rerank_pipe = SixStepRerankPipeline(
            reranker,
            rerank_candidate_pool=cfg.rerank_candidate_pool,
            enable_pre_rerank_dedup=cfg.enable_pre_rerank_dedup,
            refinement_mode=cfg.post_retrieval_refinement,
            max_chunks_per_doc=cfg.max_chunks_per_doc,
            enable_contextual_compression=cfg.enable_contextual_compression,
            compression_trigger_tokens=cfg.compression_trigger_tokens,
        )
        state_sqlite = str(Path(cfg.state_dir) / "state.db") if cfg.state_dir else ":memory:"
        container = cls(
            doc_store=pg,
            vector_index=pg,
            spill_store=spill_store,
            event_store=InMemoryEventStore(),
            llm=model,
            embedding=embedding,
            reranker=reranker,
            memory_store=PersistentMemoryStore(state_sqlite),
            control_plane=control,
            approval_manager=ApprovalManager(registry=PinnedKeyRegistry(), control_plane=control),
            sql_track=sql_track,
            plugins=plugins,
            session_store=SessionStore(sqlite_path=state_sqlite if cfg.state_dir else None),
            feedback_store=FeedbackStore(state_sqlite if cfg.state_dir else None),
            query_planner=planner,
            rerank_pipeline=rerank_pipe,
            faq_cache_threshold=cfg.faq_cache_threshold,
            faq_cache_ttl_seconds=cfg.faq_cache_ttl_seconds,
            enable_pre_llm_refusal_gate=cfg.enable_pre_llm_refusal_gate,
            enable_nli_gate=cfg.enable_nli_faithfulness_gate,
            synthesis_mode=cfg.synthesis_mode,
            strict_xml_fence_all_tools=cfg.strict_xml_fence_all_tools,
            allowed_egress_domains=tuple(
                d.strip() for d in cfg.allowed_egress_domains.split(",") if d.strip()
            ),
        )
        container._deferred_pg_ensure_schema = ensure_pg_schema
        container._deferred_redis_url = cfg.redis_url or None
        return container

    @classmethod
    async def create_from_settings(
        cls,
        settings: Any | None = None,
        *,
        aux_retriever: Literal["none", "graph_rag", "page_index", "wiki_hot_brain"] | None = None,
        ensure_pg_schema: bool = False,
    ) -> ServiceContainer:
        """Production-ready factory: auto-selects PG16+Redis8 when DATABASE_URL/REDIS_URL are set, else SQLite/Memory."""
        from meowrag.config import RAGSettings

        cfg = settings if settings is not None else RAGSettings()
        effective_aux: Literal["none", "graph_rag", "page_index", "wiki_hot_brain"] = (
            aux_retriever
            if aux_retriever is not None
            else ("wiki_hot_brain" if cfg.meowwiki_url else "none")
        )

        if cfg.database_url:
            container = cls.create_deferred_from_settings(
                cfg,
                aux_retriever=effective_aux,
                ensure_pg_schema=ensure_pg_schema,
            )
            try:
                await container.startup()
            except Exception:
                await container.shutdown()
                raise
            return container

        return await cls.create_local_offline(
            storage_mode="sqlite" if cfg.sqlite_path else "memory",
            sqlite_path=cfg.sqlite_path or ":memory:",
            aux_retriever=effective_aux,
            wiki_base_url=cfg.meowwiki_url,
        )

    async def execute_query(
        self,
        ctx: RequestContext,
        req: QueryRequest,
        *,
        emit_completed: bool = True,
        session_id: str | None = None,
        is_personalized: bool = False,
        conversation_history: list[tuple[str, str]] | None = None,
    ) -> QueryResponse:
        """Unified query execution shared by REST sync, REST SSE, and MCP `kb_ask`."""
        from fractions import Fraction

        from meowrag.security.injection import assert_no_direct_injection

        self.control_plane.assert_service_available()
        # Stage 4: Always run direct injection / BiDi guard BEFORE FAQ cache short-circuit!
        assert_no_direct_injection(req.question)
        self.active_runs.register_owner(ctx.run_id, tenant_id=ctx.tenant_id, user_id=ctx.user_id)
        t0 = time.monotonic()

        history: list[tuple[str, str]] = list(conversation_history or [])
        if session_id and not history:
            history = await self.sessions.get_authorized_history(ctx, session_id, self.doc_store)
        effective_personalized = is_personalized or bool(session_id) or bool(history)

        route = await self.router.route_async(
            ctx,
            req.question,
            corpus_version=self.corpus_version,
            is_personalized=effective_personalized,
            category_filter=req.category_filter,
            metadata_filter=req.metadata_filter,
        )

        # 0-Token Entity-Guarded Public FAQ Short-Circuit
        if route.route == "faq_cache_hit" and route.matched_faq is not None:
            await self.event_store.append(ctx.run_id, "plan_updated", {"route": "faq_cache_hit"})
            if emit_completed:
                await self.event_store.append(ctx.run_id, "completed", {"turns_used": 0, "refused": False})
            events = await self.event_store.replay_since(ctx.run_id, 0)
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            faq_resp = QueryResponse(
                run_id=ctx.run_id,
                answer=route.matched_faq.answer,
                citations=list(route.matched_faq.citations),
                refused=False,
                route="faq_cache_hit",
                turns_used=0,
                cost_usd_exact="0",
                evidence_count=len(route.matched_faq.citations),
                events=events,
                retrieval_ledger={"plan": {"route": "faq_cache_hit", "route_reason": route.reason}},
            )
            self.telemetry.record_span(
                trace_id=ctx.run_id,
                run_id=ctx.run_id,
                tenant_id=ctx.tenant_id,
                operation_name="query.faq_short_circuit",
                span_kind="SERVER",
                route="faq_cache_hit",
                cost_usd=Fraction(0),
                ttlt_ms=elapsed_ms,
                completed_task=True,
                refused=False,
            )
            safe_q = (await self.pii_gateway.redact_for_human_ui(req.question)).redacted_text
            self.flywheel.record_run_trace(
                RunTraceRecord(
                    run_id=ctx.run_id,
                    tenant_id=ctx.tenant_id,
                    user_id=ctx.user_id,
                    question=safe_q,
                    route="faq_cache_hit",
                    refused=False,
                    turns_used=0,
                    cost_usd_exact="0",
                    ttlt_ms=round(elapsed_ms, 2),
                    citation_count=len(faq_resp.citations),
                    citation_verified=True,
                    cited_tenant_ids=[ctx.tenant_id],
                    retrieval_ledger=faq_resp.retrieval_ledger,
                )
            )
            return faq_resp

        from meowrag.domain.context import bind_request_context

        try:
            with bind_request_context(ctx):
                resp = await self.harness.run(
                    req,
                    emit_completed=emit_completed,
                    route_decision=route,
                    conversation_history=history,
                )
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            cit_failed = resp.refusal_reason in (
                "CITATION_VERIFICATION_FAILED",
                "NLI_ENTAILMENT_FAILED",
            )
            self.telemetry.record_span(
                trace_id=ctx.run_id,
                run_id=ctx.run_id,
                tenant_id=ctx.tenant_id,
                operation_name="query.harness",
                span_kind="SERVER",
                model_id=self.llm.model_id,
                route=resp.route,
                cost_usd=Fraction(resp.cost_usd_exact),
                ttlt_ms=elapsed_ms,
                completed_task=not resp.refused,
                refused=resp.refused,
                citation_failed=cit_failed,
            )
            safe_q = (await self.pii_gateway.redact_for_human_ui(req.question)).redacted_text
            self.flywheel.record_run_trace(
                RunTraceRecord(
                    run_id=ctx.run_id,
                    tenant_id=ctx.tenant_id,
                    user_id=ctx.user_id,
                    question=safe_q,
                    route=resp.route,
                    refused=resp.refused,
                    refusal_reason=resp.refusal_reason,
                    turns_used=resp.turns_used,
                    cost_usd_exact=resp.cost_usd_exact,
                    ttlt_ms=round(elapsed_ms, 2),
                    citation_count=len(resp.citations),
                    citation_verified=not cit_failed,
                    cited_tenant_ids=[ctx.tenant_id] if resp.citations else [],
                    retrieval_ledger=resp.retrieval_ledger,
                )
            )
            return resp
        finally:
            self.active_runs.cleanup_run(ctx.run_id)

    async def retrieve_evidence(
        self,
        ctx: RequestContext,
        *,
        query: str,
        top_k: int = 6,
        category: str | None = None,
        metadata_filter: dict[str, Any] | None = None,
        use_rerank: bool = True,
        score_threshold: float | None = None,
    ) -> tuple[list[Any], dict[str, Any]]:
        """Zero-LLM multi-channel hybrid retrieval + optional 6-step rerank shared by REST/MCP/CLI."""
        from meowrag.ingestion.hierarchical_chunker import expand_retrieved_context
        from meowrag.retrieval.query_intelligence import (
            ChunkHandleRegistry,
            FilterGroup,
            RetrievalLedger,
            evaluate_filter_ast,
        )
        from meowrag.retrieval.query_transform import merge_filter_groups

        self.control_plane.assert_service_available()
        safe_k = max(1, min(int(top_k), 50))
        explicit_filter = (
            FilterGroup.model_validate(metadata_filter) if metadata_filter is not None else None
        )
        plan = await self.harness._query_planner.plan(query)
        extracted_filter = (
            FilterGroup.model_validate(plan.extracted_filter)
            if plan.extracted_filter is not None
            else None
        )
        effective_filter = merge_filter_groups(explicit_filter, extracted_filter)
        effective_category = category if category is not None else plan.extracted_category

        ledger = RetrievalLedger(plan=plan.model_dump(mode="json"))
        ledger.record_prompt_digest(query)
        registry = ChunkHandleRegistry()

        retrieval_queries = plan.build_retrieval_queries()
        q_vecs = await self.embedding.embed(retrieval_queries, role="query")
        per_branch_k = max(safe_k * 3, 15)

        branch_results = await asyncio.gather(
            *(
                self.vector_index.search_hybrid(
                    ctx,
                    sq,
                    q_vec,
                    top_k=per_branch_k,
                    category=effective_category,
                    metadata_filter=effective_filter,
                )
                for sq, q_vec in zip(retrieval_queries, q_vecs, strict=True)
            )
        )
        channels: list[tuple[float, list[Any]]] = []
        for idx, cands in enumerate(branch_results):
            filtered = (
                [e for e in cands if evaluate_filter_ast(e, effective_filter)]
                if effective_filter is not None
                else list(cands)
            )
            if filtered:
                filtered = expand_retrieved_context(filtered)
                ledger.record_candidates(filtered, channel=f"hybrid_sq{idx}")
                channels.append((1.0 if idx == 0 else 0.8, filtered))

        aux_retrievers = self.plugins.all_aux_retrievers()
        if aux_retrievers:
            aux_results = await asyncio.gather(
                *(
                    self.harness._call_aux_retriever(
                        r,
                        ctx,
                        retrieval_queries[0] if retrieval_queries else query,
                        top_k=safe_k,
                        category=effective_category,
                        metadata_filter=effective_filter,
                    )
                    for r in aux_retrievers
                ),
                return_exceptions=True,
            )
            for retriever, aux_res in zip(aux_retrievers, aux_results, strict=True):
                if isinstance(aux_res, BaseException):
                    continue
                filtered_aux = list(aux_res)
                if effective_category is not None:
                    filtered_aux = [
                        e
                        for e in filtered_aux
                        if str(e.chunk.metadata.get("category", "")) == effective_category
                    ]
                if effective_filter is not None:
                    filtered_aux = [
                        e for e in filtered_aux if evaluate_filter_ast(e, effective_filter)
                    ]
                if filtered_aux:
                    ch_name = getattr(retriever, "engine_name", "aux")
                    ch_weight = float(getattr(retriever, "channel_weight", 0.7))
                    ledger.record_candidates(filtered_aux, channel=f"aux:{ch_name}")
                    channels.append((ch_weight, filtered_aux))

        if not channels:
            return [], ledger.model_dump(mode="json")

        if use_rerank:
            ranked = await self.rerank_pipeline.execute(query, channels, top_k=safe_k)
        else:
            from meowrag.retrieval.rerank import rrf_fuse

            ranked = rrf_fuse(channels, rrf_k=60)[:safe_k]

        if score_threshold is not None and score_threshold > 0.0:
            ranked = [
                e
                for e in ranked
                if float(e.chunk.metadata.get("pre_boost_score", e.score)) >= score_threshold
            ]

        ledger.record_reranked(ranked, registry=registry)
        return ranked, ledger.model_dump(mode="json")

    async def shutdown(self) -> None:
        self.ready = False
        self.sessions.close()
        self.flywheel.close()
        self.memory_store.close()
        self.sql_track.close()
        if isinstance(self.doc_store, SQLiteKnowledgeStore):
            self.doc_store.close()
        elif hasattr(self.doc_store, "close"):
            res = self.doc_store.close()
            if asyncio.iscoroutine(res):
                await res
        ev_obj: Any = self.event_store
        if hasattr(ev_obj, "close") and ev_obj is not self.doc_store:
            ev_res = ev_obj.close()
            if asyncio.iscoroutine(ev_res):
                await ev_res
        for adapter in (self.llm, self.embedding, self.reranker):
            aclose_fn = getattr(adapter, "aclose", None)
            if callable(aclose_fn):
                res = aclose_fn()
                if asyncio.iscoroutine(res):
                    await res

    def build_health_payload(self) -> dict[str, Any]:
        ks = (
            "global_kill"
            if self.control_plane.kill_switch_active
            else ("tool_shedding" if self.control_plane.shedded_tools else "normal")
        )
        is_ready = self.ready and not self.control_plane.kill_switch_active
        return {
            "status": "ready" if is_ready else ("killed" if self.control_plane.kill_switch_active else "draining"),
            "ready": is_ready,
            "service": "MeowRAG",
            "kill_switch": ks,
            "kill_switch_active": self.control_plane.kill_switch_active,
            "shedded_tools": sorted(self.control_plane.shedded_tools),
        }
