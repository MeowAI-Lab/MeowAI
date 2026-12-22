"""Standalone `/v1/wiki/*` FastAPI REST Router (100% Zero-RAG, Zero-Vector Dependency).

External systems can ingest raw sources, compile, browse index/sub-index/DocMap,
read pages/revisions/backlinks, search (FTS5 + 4-signal graph), query, file-back,
propose L2 edits, lint/autofix, run nightly dreaming, and export `SKILL.md` ZIP or
Obsidian vaults without initializing any Vector DB or Embedding model.
"""

import logging
import os
import tempfile
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Response
from meowcore.security import SandboxSecurityError, resolve_contained_path
from pydantic import BaseModel, ConfigDict, Field, StrictBool

from meowwiki.domain.context import RequestContext
from meowwiki.domain.errors import TenantAccessDeniedError
from meowwiki.security.approval import SignedReceipt
from meowwiki.transports.auth import BearerAuthVerifier
from meowwiki.wiki.models import RawSource, WikiPageRecord, parse_wiki_markdown
from meowwiki.wiki.multi_view import (
    WikiMultiViewCompiler,
    WikiViewKind,
    assert_clean_writeback_session,
)
from meowwiki.wiki.raw_store import safe_utf8_filename
from meowwiki.wiki.service import WikiService
from meowwiki.wiki.skill_exporter import export_wiki_skill_zip

_LOGGER = logging.getLogger(__name__)
_WIKI_WRITE_ROLES: frozenset[str] = frozenset(
    {"admin", "wiki:write", "writer", "editor", "steward", "engineer", "ops"}
)


class WikiRawSourcePayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_id: str = Field(min_length=1, max_length=128)
    title: str = Field(min_length=1, max_length=256)
    content: str = Field(min_length=1)
    category: str = "general"
    acl_roles: list[str] = Field(default_factory=lambda: ["public"])
    auto_compile: bool = True


class WikiSearchPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str = Field(min_length=1, max_length=2000)
    top_k: int = Field(default=8, ge=1, le=20)
    page_type: str | None = None
    tag: str | None = None
    enable_graph_expansion: bool = True


class WikiQueryPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    question: str = Field(min_length=1, max_length=4000)
    top_k: int = Field(default=5, ge=1, le=12)
    page_type: str | None = None


class WikiFileBackPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=200)
    question: str = Field(min_length=1, max_length=2000)
    answer: str = Field(min_length=1, max_length=16000)
    source_slugs: list[str] = Field(default_factory=list)
    auto_publish: bool = False


class WikiProposeEditPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    slug: str = Field(min_length=1, max_length=200)
    expected_version: int = Field(ge=1)
    patch_body: str = Field(min_length=1)
    reason: str = Field(min_length=1, max_length=500)
    idempotency_key: str = Field(min_length=1, max_length=128)


class WikiResumeApprovalPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    human_receipt: SignedReceipt
    agent_receipt: SignedReceipt


class WikiRollbackPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_version: int = Field(ge=1)


class WikiAutoFixPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    create_stubs_for_broken_links: bool = True


class WikiDreamPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_notes: list[str] = Field(default_factory=list)
    biz_date: str | None = None
    dry_run: bool = True


class WikiSkillExportPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    skill_name: str = Field(
        default="enterprise-wiki-kb",
        min_length=1,
        max_length=64,
        pattern=r"^[A-Za-z0-9_-]{1,64}$",
    )
    description_scope: str = Field(
        default="Querying compiled enterprise Wiki pages, product entities, SOPs, and verified raw sources.",
        max_length=512,
    )


class WikiVaultExportPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    vault_dir: str = Field(min_length=1, max_length=512)


class SessionTracePayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str = Field(min_length=1, max_length=128)
    title: str | None = Field(default=None, min_length=1, max_length=256)
    content: str = Field(min_length=1)
    thread_polluted: StrictBool = False
    verifier_passed: StrictBool = False
    origin: str = Field(default="external_agent", min_length=1, max_length=64)


class SagaRollbackPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    slug: str = Field(min_length=1, max_length=200)


def build_wiki_rest_router(
    *,
    wiki_service: WikiService,
    auth_verifier: BearerAuthVerifier,
    vault_export_root: Path | None = None,
) -> APIRouter:
    router = APIRouter(prefix="/v1/wiki", tags=["wiki"])
    export_root = (
        vault_export_root
        or Path(
            os.environ.get(
                "MEOWWIKI_VAULT_EXPORT_ROOT",
                str(Path(tempfile.gettempdir()) / "meowwiki_vault_exports"),
            )
        )
    ).resolve()

    def get_auth_ctx(authorization: Annotated[str | None, Header()] = None) -> RequestContext:
        return auth_verifier.verify_authorization_header(authorization)

    def require_writer(ctx: Annotated[RequestContext, Depends(get_auth_ctx)]) -> RequestContext:
        if not (ctx.acl_roles & _WIKI_WRITE_ROLES):
            raise TenantAccessDeniedError("Write role required for Wiki mutation.")
        return ctx

    def require_admin(ctx: Annotated[RequestContext, Depends(get_auth_ctx)]) -> RequestContext:
        if "admin" not in ctx.acl_roles:
            raise TenantAccessDeniedError("Admin role required.")
        return ctx

    AuthCtx = Annotated[RequestContext, Depends(get_auth_ctx)]
    WriterCtx = Annotated[RequestContext, Depends(require_writer)]
    AdminCtx = Annotated[RequestContext, Depends(require_admin)]

    # ------------------------------------------------------------------
    # Immutable `raw/` Sources & Fan-Out Compilation
    # ------------------------------------------------------------------
    @router.post("/sources", status_code=201)
    async def upload_raw_source(
        body: WikiRawSourcePayload,
        response: Response,
        ctx: WriterCtx,
    ) -> dict[str, Any]:
        wiki_service.control_plane.assert_service_available()
        requested_roles = frozenset(r.strip() for r in body.acl_roles if r.strip())
        if not requested_roles:
            raise HTTPException(status_code=400, detail="acl_roles must not be empty.")
        if "admin" not in ctx.acl_roles and not requested_roles.issubset(ctx.acl_roles):
            raise TenantAccessDeniedError("Cannot assign ACL roles not held by caller.")

        response.headers["Cache-Control"] = "private, no-store"
        fname = safe_utf8_filename(body.source_id, suffix=".md")
        raw = RawSource(
            source_id=body.source_id,
            tenant_id=ctx.tenant_id,
            title=body.title,
            rel_path=f"raw/sources/{fname}",
            category=body.category,
            content=body.content,
            acl_roles=requested_roles,
        )
        if body.auto_compile:
            compiled = await wiki_service.ingest_engine.ingest_source(ctx, raw)
            return {"source_id": raw.source_id, "rel_path": raw.rel_path, "compile": compiled}
        _, changed = await wiki_service.store.put_raw_source(raw, caller_ctx=ctx)
        return {"source_id": raw.source_id, "rel_path": raw.rel_path, "changed": changed}

    @router.get("/sources")
    async def list_raw_sources(ctx: AuthCtx, category: str | None = None) -> dict[str, Any]:
        sources = await wiki_service.store.list_raw_sources(ctx, category=category)
        return {
            "sources": [
                {
                    "source_id": s.source_id,
                    "title": s.title,
                    "rel_path": s.rel_path,
                    "category": s.category,
                    "content_hash": s.content_hash,
                }
                for s in sources
            ]
        }

    @router.get("/sources/{source_id}")
    async def get_raw_source(
        source_id: str,
        ctx: AuthCtx,
        start_line: int = 1,
        end_line: int | None = None,
    ) -> dict[str, Any]:
        src = await wiki_service.store.get_raw_source(ctx, source_id)
        if src is None:
            raise HTTPException(status_code=404, detail="Raw source not found or access denied.")
        text, next_cursor = await wiki_service.store.read_raw_lines(
            ctx, source_id, start_line=start_line, end_line=end_line
        )
        return {
            "source_id": src.source_id,
            "title": src.title,
            "rel_path": src.rel_path,
            "content": text,
            "next_cursor": next_cursor,
        }

    @router.delete("/sources/{source_id}")
    async def retract_raw_source(source_id: str, ctx: WriterCtx) -> dict[str, Any]:
        wiki_service.control_plane.assert_service_available()
        res = await wiki_service.ingest_engine.retract_source(ctx, source_id)
        if not res["retracted"]:
            raise HTTPException(status_code=404, detail="Raw source not found or access denied.")
        return res

    @router.post("/compile/{source_id}")
    async def compile_raw_source(
        source_id: str,
        ctx: WriterCtx,
        force: bool = True,
    ) -> dict[str, Any]:
        wiki_service.control_plane.assert_service_available()
        src = await wiki_service.store.get_raw_source(ctx, source_id)
        if src is None:
            raise HTTPException(status_code=404, detail="Raw source not found or access denied.")
        return await wiki_service.ingest_engine.ingest_source(ctx, src, force_recompile=force)

    # ------------------------------------------------------------------
    # Navigation: Index, Sub-Index, PageRank DocMap, Changelog
    # ------------------------------------------------------------------
    @router.get("/index")
    async def get_wiki_index(ctx: AuthCtx) -> dict[str, Any]:
        return {"index_markdown": await wiki_service.store.render_index_md(ctx)}

    @router.get("/sub-index/{domain}")
    async def get_wiki_sub_index(domain: str, ctx: AuthCtx) -> dict[str, Any]:
        return {"domain": domain, "markdown": await wiki_service.store.render_sub_index_md(ctx, domain)}

    @router.get("/docmap")
    async def get_wiki_docmap(ctx: AuthCtx) -> dict[str, Any]:
        return await wiki_service.search_engine.build_docmap(ctx)

    @router.get("/log")
    async def get_wiki_log(
        ctx: AuthCtx,
        limit: int = Query(default=50, ge=1, le=200),
    ) -> dict[str, Any]:
        return {"log_markdown": await wiki_service.store.render_log_md(ctx, limit=limit)}

    # ------------------------------------------------------------------
    # Pages, Backlinks, Revisions & 1-Click Rollback
    # ------------------------------------------------------------------
    @router.get("/pages")
    async def list_wiki_pages(
        ctx: AuthCtx,
        page_type: str | None = None,
        tag: str | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        pages = await wiki_service.store.list_pages(ctx, page_type=page_type, tag=tag, status=status)
        return {
            "pages": [
                {
                    "slug": p.frontmatter.slug,
                    "title": p.frontmatter.title,
                    "type": p.frontmatter.type,
                    "status": p.frontmatter.status,
                    "summary": p.frontmatter.summary,
                    "version": p.frontmatter.version,
                    "line_count": p.line_count,
                }
                for p in pages
            ]
        }

    @router.get("/revisions/{slug:path}")
    async def list_page_revisions(slug: str, ctx: AuthCtx) -> dict[str, Any]:
        revs = await wiki_service.store.list_revisions(ctx, slug)
        if not revs:
            raise HTTPException(status_code=404, detail="Wiki page not found or access denied.")
        return {
            "slug": slug,
            "revisions": [
                {
                    "revision_id": r.revision_id,
                    "version": r.version,
                    "reason": r.reason,
                    "author_id": r.author_id,
                    "created_at": r.created_at.isoformat(),
                }
                for r in revs
            ],
        }

    @router.post("/rollback/{slug:path}")
    async def rollback_wiki_page(
        slug: str,
        body: WikiRollbackPayload,
        ctx: AdminCtx,
    ) -> dict[str, Any]:
        wiki_service.control_plane.assert_service_available()
        try:
            restored = await wiki_service.store.rollback_page(
                ctx,
                slug,
                target_version=body.target_version,
                allow_human_override=False,
            )
        except ValueError:
            _LOGGER.warning("Rollback revision not found slug=%s target=%s", slug, body.target_version)
            raise HTTPException(status_code=404, detail="Target revision not found or access denied.") from None
        return {
            "slug": restored.frontmatter.slug,
            "new_version": restored.frontmatter.version,
            "rolled_back_to": body.target_version,
        }

    @router.get("/pages/{slug:path}")
    async def read_wiki_page(
        slug: str,
        ctx: AuthCtx,
        start_line: int = 1,
        end_line: int | None = None,
    ) -> dict[str, Any]:
        page = await wiki_service.store.get_page(ctx, slug)
        if page is None:
            suggestions = await wiki_service.search_engine.find_similar_slugs(ctx, slug)
            raise HTTPException(
                status_code=404,
                detail={"message": "Wiki page not found or access denied.", "similar_slugs": suggestions},
            )
        numbered, next_cursor = await wiki_service.store.read_page_lines(
            ctx, slug, start_line=start_line, end_line=end_line
        )
        backlinks = await wiki_service.store.get_backlinks(ctx, slug)
        return {
            "slug": page.frontmatter.slug,
            "frontmatter": page.frontmatter.to_yaml_dict(),
            "body": page.body,
            "markdown": page.markdown,
            "content": numbered,
            "numbered_content": numbered,
            "next_cursor": next_cursor,
            "outlinks": page.wikilinks,
            "backlinks": backlinks,
            "line_count": page.line_count,
        }

    # ------------------------------------------------------------------
    # Standalone Zero-Vector Search, 3-Tier Query & `file-back`
    # ------------------------------------------------------------------
    @router.post("/search")
    async def search_wiki(body: WikiSearchPayload, ctx: AuthCtx) -> dict[str, Any]:
        wiki_service.control_plane.assert_service_available()
        res = await wiki_service.search_engine.search(
            ctx,
            body.query,
            top_k=body.top_k,
            page_type=body.page_type,
            tag=body.tag,
            enable_graph_expansion=body.enable_graph_expansion,
        )
        return {
            "query": res.query,
            "bm25_short_circuit": res.bm25_short_circuit,
            "expanded_graph_slugs": res.expanded_graph_slugs,
            "hits": [
                {
                    "slug": h.page.frontmatter.slug,
                    "title": h.page.frontmatter.title,
                    "type": h.page.frontmatter.type,
                    "status": h.page.frontmatter.status,
                    "score": h.score,
                    "matched_via": h.matched_via,
                    "snippet": h.snippet,
                }
                for h in res.hits
            ],
        }

    @router.post("/query")
    async def query_wiki(body: WikiQueryPayload, response: Response, ctx: AuthCtx) -> dict[str, Any]:
        wiki_service.control_plane.assert_service_available()
        response.headers["Cache-Control"] = "private, no-store"
        res = await wiki_service.query_engine.query(
            ctx, body.question, top_k=body.top_k, page_type=body.page_type
        )
        return res.model_dump(mode="json")

    @router.post("/file-back")
    async def file_back_wiki(body: WikiFileBackPayload, ctx: WriterCtx) -> dict[str, Any]:
        wiki_service.control_plane.assert_service_available()
        if body.auto_publish and "admin" not in ctx.acl_roles:
            raise TenantAccessDeniedError("Admin role required for auto_publish=True.")
        return await wiki_service.query_engine.file_back(
            ctx,
            title=body.title,
            question=body.question,
            answer=body.answer,
            source_slugs=body.source_slugs,
            auto_publish=body.auto_publish,
        )

    # ------------------------------------------------------------------
    # L2 Edit Proposals, HITL Reviews, Linter, AutoFix & Dreaming
    # ------------------------------------------------------------------
    @router.post("/propose-edit")
    async def propose_wiki_edit(body: WikiProposeEditPayload, ctx: WriterCtx) -> dict[str, Any]:
        wiki_service.control_plane.assert_service_available()
        try:
            return await wiki_service.propose_edit(
                ctx,
                slug=body.slug,
                expected_version=body.expected_version,
                patch_body=body.patch_body,
                reason=body.reason,
                idempotency_key=body.idempotency_key,
            )
        except ValueError:
            _LOGGER.warning("Propose-edit target not found slug=%s", body.slug)
            raise HTTPException(status_code=404, detail="Wiki page not found or access denied.") from None

    @router.post("/approvals/{ticket_id}/resume")
    async def resume_wiki_approval(
        ticket_id: str,
        body: WikiResumeApprovalPayload,
        ctx: WriterCtx,
    ) -> dict[str, Any]:
        """5-check atomic L2 approval resume (Kill Switch, Shedding, JCS+Ed25519, Optimistic Lock, Idempotency)."""
        return await wiki_service.resume_approved_edit(
            ctx,
            ticket_id=ticket_id,
            human_receipt=body.human_receipt,
            agent_receipt=body.agent_receipt,
        )

    @router.get("/reviews")
    async def list_wiki_reviews(ctx: AuthCtx, status: str | None = "open") -> dict[str, Any]:
        items = await wiki_service.store.list_reviews(ctx, status=status)
        return {"reviews": [i.model_dump(mode="json") for i in items]}

    @router.post("/lint")
    async def lint_wiki(ctx: AuthCtx) -> dict[str, Any]:
        report = await wiki_service.linter.run_lint(ctx)
        data = report.model_dump(mode="json")
        data["prompt_messages"] = [iss.prompt_message for iss in report.issues]
        return data

    @router.post("/lint/autofix")
    async def autofix_wiki(body: WikiAutoFixPayload, ctx: WriterCtx) -> dict[str, Any]:
        wiki_service.control_plane.assert_service_available()
        return await wiki_service.linter.auto_fix(
            ctx, create_stubs_for_broken_links=body.create_stubs_for_broken_links
        )

    @router.post("/dream")
    async def run_wiki_dream(body: WikiDreamPayload, ctx: WriterCtx) -> dict[str, Any]:
        wiki_service.control_plane.assert_service_available()
        return await wiki_service.dreamer.run_nightly_dream(
            ctx,
            session_notes=body.session_notes,
            biz_date=body.biz_date,
            dry_run=body.dry_run,
        )

    # ------------------------------------------------------------------
    # Reverse Exports: Portable `SKILL.md` ZIP & Obsidian Markdown Vault
    # ------------------------------------------------------------------
    @router.post("/export/skill-pack")
    async def export_skill_pack(body: WikiSkillExportPayload, ctx: AuthCtx) -> Response:
        zip_bytes, meta = await export_wiki_skill_zip(
            ctx,
            store=wiki_service.store,
            search_engine=wiki_service.search_engine,
            skill_name=body.skill_name,
            description_scope=body.description_scope,
        )
        return Response(
            content=zip_bytes,
            media_type="application/zip",
            headers={
                "Content-Disposition": f'attachment; filename="{body.skill_name}.zip"',
                "Cache-Control": "private, no-store",
                "X-Wiki-Pages-Included": str(meta["pages_included"]),
            },
        )

    @router.post("/export/obsidian-vault")
    async def export_obsidian_vault(body: WikiVaultExportPayload, ctx: AuthCtx) -> dict[str, Any]:
        wiki_service.control_plane.assert_service_available()
        if "admin" not in ctx.acl_roles:
            raise HTTPException(status_code=403, detail="ADMIN_ROLE_REQUIRED")
        raw_target = body.vault_dir.strip()
        if not raw_target or raw_target.startswith(("/", "\\")) or Path(raw_target).is_absolute():
            raise HTTPException(
                status_code=400,
                detail="VAULT_EXPORT_PATH_MUST_BE_RELATIVE_SUBDIR",
            )
        export_root.mkdir(parents=True, exist_ok=True)
        try:
            safe_dir = resolve_contained_path(export_root, raw_target)
        except SandboxSecurityError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return await wiki_service.vault_sync.export_vault(ctx, safe_dir)

    # ------------------------------------------------------------------
    # Cross-Template Contracts: MeowGate /probe, Multi-View, MeowHarness ASI06 Gate & MeowFlow Saga Rollback
    # ------------------------------------------------------------------
    @router.post("/probe")
    async def probe_wiki_shortcut(body: dict[str, Any], ctx: AuthCtx) -> dict[str, Any]:
        """0-LLM absolute-scale strong-signal probe for MeowGate L1 short-circuit."""
        query = str(body.get("query", "")).strip()
        return await wiki_service.search_engine.absolute_hybrid_probe(ctx, query)

    @router.get("/views/{view_kind}")
    async def get_compiled_view(view_kind: WikiViewKind, ctx: AuthCtx) -> dict[str, Any]:
        """RAGFlow-style multi-view compiler (mindmap / timeline / cards / claims / index_tree)."""
        pages = await wiki_service.store.list_pages(ctx)
        return WikiMultiViewCompiler().compile_view(view_kind=view_kind, pages=pages)

    @router.post("/raw/sessions")
    async def ingest_agent_session_trace(body: SessionTracePayload, ctx: WriterCtx) -> dict[str, Any]:
        """Pollution-guarded write-back endpoint for MeowHarness / external Agents (anti-ASI06, StrictBool)."""
        wiki_service.control_plane.assert_service_available()
        assert_clean_writeback_session(
            thread_polluted=body.thread_polluted,
            verifier_passed=body.verifier_passed,
            origin=body.origin,
        )
        non_pub_caller = ctx.acl_roles - {"public"}
        safe_acl = frozenset(non_pub_caller) if non_pub_caller else frozenset({"public"})
        raw = RawSource(
            source_id=f"session_{body.session_id}",
            tenant_id=ctx.tenant_id,
            title=body.title or f"Postmortem {body.session_id}",
            rel_path=f"raw/sessions/{safe_utf8_filename(body.session_id)}.md",
            category="postmortem",
            content=body.content,
            acl_roles=safe_acl,
        )
        res = await wiki_service.ingest_engine.ingest_source(ctx, raw)
        return {"accepted": True, "session_id": body.session_id, "ingest": res}

    @router.post("/revisions/{version}/rollback")
    async def rollback_page_revision(
        version: int,
        body: SagaRollbackPayload,
        ctx: AdminCtx,
    ) -> dict[str, Any]:
        """Idempotent LIFO Saga rollback endpoint for MeowFlow compensation (never downgrades ACL or wipes locked blocks)."""
        wiki_service.control_plane.assert_service_available()
        slug = body.slug.strip()
        revs = await wiki_service.store.list_revisions(ctx, slug)
        target = next((r for r in revs if r.version == version), None)
        if target is None:
            raise HTTPException(status_code=404, detail="Target revision not found or access denied.")
        current = await wiki_service.store.get_page(ctx, slug)
        if current is None:
            raise HTTPException(status_code=404, detail="Wiki page not found or access denied.")
        target_fm, target_body = parse_wiki_markdown(target.markdown)
        if not ctx.can_access_roles(frozenset(target_fm.acl_roles)):
            raise TenantAccessDeniedError("Cannot rollback to a revision outside caller ACL roles.")
        # Never downgrade ACL: preserve target revision's ACL (or restrict if either side is non-public)
        cur_acl = set(current.frontmatter.acl_roles)
        tgt_acl = set(target_fm.acl_roles)
        if "public" not in tgt_acl:
            restored_acl = sorted(tgt_acl)
        elif "public" not in cur_acl:
            restored_acl = sorted(cur_acl)
        else:
            restored_acl = sorted(tgt_acl)
        restored_fm = current.frontmatter.model_copy(
            update={"summary": target_fm.summary, "acl_roles": restored_acl}
        )
        # Construct fresh WikiPageRecord so `markdown` is rendered from `target_body` BEFORE locked-block check!
        restored = WikiPageRecord(frontmatter=restored_fm, body=target_body)
        saved = await wiki_service.store.save_page(
            restored,
            reason=f"saga_rollback_to_v{version}",
            author_id=ctx.user_id,
            expected_version=current.frontmatter.version,
            allow_human_override=False,
            caller_ctx=ctx,
        )
        return {
            "rolled_back": True,
            "slug": slug,
            "restored_from_version": version,
            "new_version": saved.frontmatter.version,
        }

    return router
