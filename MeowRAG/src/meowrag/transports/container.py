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
from meowrag.integrations.wiki_client import RemoteWikiHotBrainClient
from meowrag.memory.store import PersistentMemoryStore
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
        self.router = System1Router()
        self.explorer = SafeDocumentExplorer(doc_store)
        self.rerank_pipeline = SixStepRerankPipeline(reranker)
        self.sessions = session_store or SessionStore()
        self.active_runs = ActiveRunRegistry()
        self.ingestion_queue = TenantIsolatedTaskQueue()
        self.ingestion_worker = IngestionWorker(
            queue=self.ingestion_queue,
            parser=plugins.heavy_document_parser or build_document_parser_from_env(),
            embedding=embedding,
            doc_store=doc_store,
            vector_index=vector_index,
        )
        self.harness = AgenticRAGHarness(
            llm=llm,
            embedding=embedding,
            reranker=reranker,
            doc_store=doc_store,
            vector_index=vector_index,
            spill_store=spill_store,
            event_store=event_store,
            plugins=plugins,
            control_plane=control_plane,
            active_runs=self.active_runs,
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

    async def startup(self) -> None:
        """Open deferred async resources (PG16 pool / Redis8 client) inside FastAPI's active event loop."""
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
        plugins = OptionalPluginRegistry(
            wiki_compiler=None,
            graph_or_tree_retriever=aux,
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
            embedding = OpenAICompatibleRAGEmbedding(llm_cfg)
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
        plugins = OptionalPluginRegistry(
            wiki_compiler=None,
            graph_or_tree_retriever=aux,
            heavy_document_parser=build_document_parser_from_env(),
            sql_track=sql_track,
        )
        container = cls(
            doc_store=pg,
            vector_index=pg,
            spill_store=InMemoryBlobSpillStore(),
            event_store=InMemoryEventStore(),
            llm=model,
            embedding=embedding,
            reranker=reranker,
            memory_store=PersistentMemoryStore(":memory:"),
            control_plane=control,
            approval_manager=ApprovalManager(registry=PinnedKeyRegistry(), control_plane=control),
            sql_track=sql_track,
            plugins=plugins,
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
    ) -> QueryResponse:
        """Unified query execution shared by REST sync, REST SSE, and MCP `kb_ask`."""
        self.control_plane.assert_service_available()
        self.active_runs.register_owner(ctx.run_id, tenant_id=ctx.tenant_id, user_id=ctx.user_id)
        route = self.router.route(
            ctx,
            req.question,
            corpus_version=self.corpus_version,
            category_filter=req.category_filter,
            metadata_filter=req.metadata_filter,
        )

        # 0-Token Entity-Guarded Public FAQ Short-Circuit
        if route.route == "faq_cache_hit" and route.matched_faq is not None:
            await self.event_store.append(ctx.run_id, "plan_updated", {"route": "faq_cache_hit"})
            if emit_completed:
                await self.event_store.append(ctx.run_id, "completed", {"turns_used": 0, "refused": False})
            events = await self.event_store.replay_since(ctx.run_id, 0)
            return QueryResponse(
                run_id=ctx.run_id,
                answer=route.matched_faq.answer,
                citations=list(route.matched_faq.citations),
                refused=False,
                route="faq_cache_hit",
                turns_used=0,
                cost_usd_exact="0",
                evidence_count=len(route.matched_faq.citations),
                events=events,
            )

        from meowrag.domain.context import bind_request_context

        try:
            with bind_request_context(ctx):
                return await self.harness.run(req, emit_completed=emit_completed)
        finally:
            self.active_runs.cleanup_run(ctx.run_id)

    async def shutdown(self) -> None:
        self.ready = False
        self.sessions.close()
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
