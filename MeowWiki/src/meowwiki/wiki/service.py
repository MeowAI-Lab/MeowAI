"""Unified Standalone Zero-RAG `WikiService` Facade.

Runs 100% independently of VectorIndex, EmbeddingProvider, and Hybrid RAG, while
also plugging seamlessly into `ServiceContainer` for `hybrid` dual-track mode.
"""

from __future__ import annotations

import asyncio
import difflib
from pathlib import Path
from typing import Any

from meowwiki.data import DEFAULT_TENANT_ID
from meowwiki.domain.context import RequestContext
from meowwiki.domain.errors import OptimisticLockConflictError
from meowwiki.security.approval import (
    ApprovalManager,
    ApprovalTicket,
    PinnedKeyRegistry,
    SignedReceipt,
)
from meowwiki.security.kill_switch import RuntimeControlPlane
from meowwiki.wiki.dreaming import WikiDreamingEngine
from meowwiki.wiki.ingest import WikiIngestEngine
from meowwiki.wiki.linter import WikiLinter
from meowwiki.wiki.models import (
    RawSource,
    WikiPageRecord,
    WikiReviewItem,
    assert_human_locked_blocks_intact,
)
from meowwiki.wiki.query_engine import WikiQueryEngine, WikiQueryResponse
from meowwiki.wiki.search import WikiSearchEngine
from meowwiki.wiki.store import SQLiteWikiStore
from meowwiki.wiki.vault import ObsidianVaultSync


class WikiService:
    """Self-contained Enterprise LLM Wiki service (zero vector/embedding dependencies)."""

    def __init__(
        self,
        *,
        store: SQLiteWikiStore,
        control_plane: RuntimeControlPlane | None = None,
        approval_manager: ApprovalManager | None = None,
        default_mcp_ctx: RequestContext | None = None,
        mcp_chunk_timeout_seconds: float = 50.0,
    ) -> None:
        self.store = store
        self.control_plane = control_plane or RuntimeControlPlane()
        self.approval_manager = approval_manager or ApprovalManager(
            registry=PinnedKeyRegistry(),
            control_plane=self.control_plane,
        )
        self.ingest_engine = WikiIngestEngine(store)
        self.search_engine = WikiSearchEngine(store)
        self.query_engine = WikiQueryEngine(store=store, search_engine=self.search_engine)
        self.linter = WikiLinter(store)
        self.dreamer = WikiDreamingEngine(store)
        self.vault_sync = ObsidianVaultSync(store)
        self.default_mcp_ctx = default_mcp_ctx or RequestContext(
            tenant_id=DEFAULT_TENANT_ID,
            user_id="mcp_wiki_client",
            acl_roles=frozenset({"public", "engineer", "support"}),
        )
        self.mcp_chunk_timeout_seconds = mcp_chunk_timeout_seconds
        self._continuation_tasks: dict[str, asyncio.Task[WikiQueryResponse]] = {}
        self.ready: bool = True

    @classmethod
    async def create_standalone(
        cls,
        *,
        db_path: str | Path = ":memory:",
        initial_documents: list[Any] | None = None,
        control_plane: RuntimeControlPlane | None = None,
        approval_manager: ApprovalManager | None = None,
        mcp_chunk_timeout_seconds: float = 50.0,
    ) -> WikiService:
        """Create a 100% standalone zero-vector WikiService (empty by default; inject docs explicitly)."""
        store = SQLiteWikiStore(db_path)
        svc = cls(
            store=store,
            control_plane=control_plane,
            approval_manager=approval_manager,
            mcp_chunk_timeout_seconds=mcp_chunk_timeout_seconds,
        )
        for doc in initial_documents or ():
            doc_ctx = RequestContext(
                tenant_id=doc.tenant_id,
                user_id="wiki_seeder",
                acl_roles=doc.acl_roles | {"public"},
            )
            raw = RawSource(
                source_id=doc.doc_id,
                tenant_id=doc.tenant_id,
                title=doc.title,
                rel_path=f"raw/sources/{doc.doc_id}.md",
                category=doc.category,
                content=doc.content,
                acl_roles=doc.acl_roles,
            )
            await svc.ingest_engine.ingest_source(doc_ctx, raw)
        return svc

    async def propose_edit(
        self,
        ctx: RequestContext,
        *,
        slug: str,
        expected_version: int,
        patch_body: str,
        reason: str,
        idempotency_key: str,
    ) -> dict[str, Any]:
        """Create an L2 approval ticket + HITL review item for a Wiki page edit (NEVER writes directly)."""
        self.control_plane.assert_tool_available("wiki_propose_edit")
        page = await self.store.get_page(ctx, slug)
        if page is None:
            raise ValueError(f"Wiki page '{slug}' not found or access denied.")
        if page.frontmatter.version != expected_version:
            raise OptimisticLockConflictError(
                f"Wiki page '{slug}' version conflict: expected {expected_version}, actual {page.frontmatter.version}."
            )
        # Validate human-locked blocks BEFORE even creating an agent edit proposal!
        assert_human_locked_blocks_intact(
            slug=slug,
            existing_markdown=page.body,
            candidate_markdown=patch_body,
            allow_human_override=False,
        )

        diff_lines = list(
            difflib.unified_diff(
                page.body.splitlines(),
                patch_body.splitlines(),
                fromfile=f"a/{slug}@v{expected_version}",
                tofile=f"b/{slug}@proposed",
                lineterm="",
            )
        )
        diff_text = "\n".join(diff_lines)[:4000]
        backlinks = await self.store.get_backlinks(ctx, slug)

        ticket: ApprovalTicket = await self.approval_manager.create_ticket(
            ctx,
            idempotency_key=idempotency_key,
            target_resource_id=slug,
            expected_version=expected_version,
            action_type="wiki_propose_edit",
            payload={
                "slug": slug,
                "patch_body": patch_body,
                "reason": reason,
                "blast_radius_backlinks": backlinks,
            },
        )
        review = await self.store.create_review(
            WikiReviewItem(
                tenant_id=ctx.tenant_id,
                kind="edit_proposal",
                slug=slug,
                severity="MEDIUM",
                summary=f"L2 Wiki 编辑提案 ({ticket.ticket_id}): {reason[:120]}",
                diff_preview=diff_text,
            )
        )
        return {
            "ticket_id": ticket.ticket_id,
            "review_id": review.review_id,
            "slug": slug,
            "expected_version": expected_version,
            "payload_sha256": ticket.payload_sha256,
            "blast_radius_backlinks": backlinks,
            "diff_preview": diff_text,
            "status": ticket.status,
        }

    async def resume_approved_edit(
        self,
        ctx: RequestContext,
        *,
        ticket_id: str,
        human_receipt: SignedReceipt,
        agent_receipt: SignedReceipt,
    ) -> dict[str, Any]:
        """Run all 5 atomic JCS+Ed25519 checks before applying an L2 Wiki edit ticket."""

        async def _get_current_version(_tenant: str, slug: str) -> int:
            page = await self.store.get_page(ctx, slug)
            if page is None:
                return 0
            return page.frontmatter.version

        async def _execute(ticket: ApprovalTicket) -> dict[str, Any]:
            return await self.apply_approved_edit(ctx, ticket)

        return await self.approval_manager.resume_approval(
            ctx,
            ticket_id=ticket_id,
            human_receipt=human_receipt,
            agent_receipt=agent_receipt,
            get_current_version=_get_current_version,
            execute_write=_execute,
        )

    async def apply_approved_edit(
        self,
        ctx: RequestContext,
        ticket: ApprovalTicket,
    ) -> dict[str, Any]:
        """Apply an already-verified L2 approval ticket atomically to SQLiteWikiStore."""
        slug = str(ticket.payload["slug"])
        patch_body = str(ticket.payload["patch_body"])
        reason = str(ticket.payload.get("reason", "approved_edit"))
        page = await self.store.get_page(ctx, slug)
        if page is None:
            raise ValueError(f"Wiki page '{slug}' not found.")
        updated = WikiPageRecord(frontmatter=page.frontmatter, body=patch_body)
        saved = await self.store.save_page(
            updated,
            expected_version=ticket.expected_version,
            reason=f"l2_approved:{ticket.ticket_id}:{reason}",
            author_id=ctx.user_id,
        )
        return {
            "applied": True,
            "slug": saved.frontmatter.slug,
            "new_version": saved.frontmatter.version,
        }

    def register_query_task(self, token: str, task: asyncio.Task[WikiQueryResponse]) -> None:
        self._continuation_tasks[token] = task

    def get_query_task(self, token: str) -> asyncio.Task[WikiQueryResponse] | None:
        return self._continuation_tasks.get(token)

    def pop_query_task(self, token: str) -> asyncio.Task[WikiQueryResponse] | None:
        return self._continuation_tasks.pop(token, None)

    async def shutdown(self) -> None:
        self.ready = False
        self.store.close()
