"""Standard Enterprise LLM Wiki MCP Server (`wiki-only` standalone OR mounted in `hybrid`).

Production MCP invariants enforced (Ch 07 / Ch 14 / Ch 22):
- Key rules placed in the first 512 chars of `instructions`.
- Default read-only surface: 6 high-leverage read-only tools (`read_only_hint=True`).
- 3 controlled write tools (`wiki_ingest_source`, `wiki_propose_edit`, `wiki_file_back`)
  are registered ONLY when `allow_wiki_write=True` and route edits through L2 proposals/drafts.
- UTF-8 binary-search byte cap (`<=32KB`) + 50s chunked continuation cursor on `wiki_query`.
- Exposes `wiki://index`, `wiki://log`, `wiki://sub-index/{domain}`, `wiki://page/{slug*}`,
  `wiki://raw/{source_id}` Resources/Templates and 4 reusable Wiki Prompts.
"""

from __future__ import annotations

import asyncio
from typing import Any, Literal
from uuid import uuid4

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError

from meowwiki import __version__
from meowwiki.domain.context import RequestContext, get_request_context
from meowwiki.domain.errors import MeowWikiError
from meowwiki.transports.mcp.server import READONLY_ANNOTATIONS, truncate_utf8_bytes
from meowwiki.wiki.models import RawSource
from meowwiki.wiki.raw_store import safe_utf8_filename
from meowwiki.wiki.service import WikiService

WIKI_MCP_CORE_INSTRUCTIONS = (
    "MeowRAG Standalone Enterprise LLM Wiki (Zero-Vector Knowledge-as-Code). "
    "RULES: 1) Call wiki_map first to orient via index/DocMap before reading pages. "
    "2) Use wiki_search + wiki_read_page and follow [[wikilinks]] 1-2 hops; verify exact specs/clauses "
    "via wiki_read_raw. 3) Preserve [src] vs [inferred]; flag status=contested or stale pages. "
    "4) NEVER attempt to edit raw/ or <!-- human-locked --> blocks. 5) Tenant/ACL isolation is server-enforced."
)

WRITE_PROPOSAL_ANNOTATIONS: dict[str, Any] = {
    "readOnlyHint": False,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}


def register_wiki_mcp(
    mcp: FastMCP,
    wiki_service: WikiService,
    *,
    allow_wiki_write: bool = False,
    max_response_bytes: int = 32768,
) -> None:
    """Register standalone Wiki MCP tools, resources, templates, and prompts onto `mcp`."""

    def _active_ctx() -> RequestContext:
        return get_request_context() or wiki_service.default_mcp_ctx

    # ------------------------------------------------------------------
    # 6 Default Read-Only Wiki Tools (Zero Vector / Zero RAG!)
    # ------------------------------------------------------------------
    @mcp.tool(annotations=READONLY_ANNOTATIONS)
    async def wiki_map(
        domain: str | None = None,
        include_pagerank: bool = True,
    ) -> dict[str, Any]:
        """Inspect authorized Wiki index, domain sub-index, and Personalized PageRank DocMap."""
        try:
            wiki_service.control_plane.assert_tool_available("wiki_map")
            ctx = _active_ctx()
            index_md = (
                await wiki_service.store.render_sub_index_md(ctx, domain)
                if domain
                else await wiki_service.store.render_index_md(ctx)
            )
            safe_index, truncated = truncate_utf8_bytes(index_md, max_bytes=max_response_bytes // 2)
            payload: dict[str, Any] = {
                "domain": domain or "root",
                "index_markdown": safe_index,
                "truncated": truncated,
            }
            if include_pagerank:
                docmap = await wiki_service.search_engine.build_docmap(ctx)
                payload["docmap"] = docmap
            return payload
        except MeowWikiError as exc:
            raise ToolError(exc.safe_public_message) from None

    @mcp.tool(annotations=READONLY_ANNOTATIONS)
    async def wiki_search(
        query: str,
        page_type: str | None = None,
        tag: str | None = None,
        top_k: int = 8,
        response_format: Literal["concise", "detailed"] = "concise",
    ) -> dict[str, Any]:
        """Zero-vector CJK FTS5 BM25 + 4-signal [[wikilinks]] 2-hop graph search over Wiki pages."""
        try:
            wiki_service.control_plane.assert_tool_available("wiki_search")
            ctx = _active_ctx()
            safe_k = max(1, min(top_k, 15))
            res = await wiki_service.search_engine.search(
                ctx, query, top_k=safe_k, page_type=page_type, tag=tag
            )
            items: list[dict[str, Any]] = []
            for hit in res.hits:
                text = hit.snippet if response_format == "concise" else hit.page.body
                safe_text, _ = truncate_utf8_bytes(
                    text, max_bytes=500 if response_format == "concise" else 3000
                )
                items.append(
                    {
                        "slug": hit.page.frontmatter.slug,
                        "title": hit.page.frontmatter.title,
                        "type": hit.page.frontmatter.type,
                        "status": hit.page.frontmatter.status,
                        "score": hit.score,
                        "matched_via": hit.matched_via,
                        "sources": hit.page.frontmatter.sources,
                        "content": safe_text,
                    }
                )
            out: dict[str, Any] = {
                "query": query,
                "bm25_short_circuit": res.bm25_short_circuit,
                "expanded_graph_slugs": res.expanded_graph_slugs,
                "count": len(items),
                "items": items,
            }
            if not items:
                out["similar_slugs"] = await wiki_service.search_engine.find_similar_slugs(ctx, query)
            return out
        except MeowWikiError as exc:
            raise ToolError(exc.safe_public_message) from None

    @mcp.tool(annotations=READONLY_ANNOTATIONS)
    async def wiki_read_page(
        slug: str,
        start_line: int = 1,
        end_line: int | None = None,
    ) -> dict[str, Any]:
        """Read an authorized Wiki page with 1-based line numbers, outlinks, ACL-safe backlinks & sources."""
        try:
            wiki_service.control_plane.assert_tool_available("wiki_read_page")
            ctx = _active_ctx()
            page = await wiki_service.store.get_page(ctx, slug)
            if page is None:
                suggestions = await wiki_service.search_engine.find_similar_slugs(ctx, slug)
                return {
                    "found": False,
                    "slug": slug,
                    "error": "Wiki page not found or access denied.",
                    "similar_slugs": suggestions,
                }
            numbered, next_cursor = await wiki_service.store.read_page_lines(
                ctx,
                slug,
                start_line=max(1, start_line),
                end_line=end_line,
                max_bytes=min(30720, max_response_bytes),
            )
            safe_text, truncated = truncate_utf8_bytes(numbered, max_bytes=max_response_bytes)
            backlinks = await wiki_service.store.get_backlinks(ctx, slug)
            return {
                "found": True,
                "slug": page.frontmatter.slug,
                "title": page.frontmatter.title,
                "type": page.frontmatter.type,
                "status": page.frontmatter.status,
                "version": page.frontmatter.version,
                "sources": page.frontmatter.sources,
                "outlinks": page.wikilinks,
                "backlinks": backlinks,
                "content": safe_text,
                "truncated": truncated or (next_cursor is not None),
                "next_cursor": next_cursor,
            }
        except MeowWikiError as exc:
            raise ToolError(exc.safe_public_message) from None

    @mcp.tool(annotations=READONLY_ANNOTATIONS)
    async def wiki_read_raw(
        source_id: str,
        start_line: int = 1,
        end_line: int | None = None,
    ) -> dict[str, Any]:
        """L3 primary-source anchoring: read immutable `raw/sources/` lines to verify exact figures/clauses."""
        try:
            wiki_service.control_plane.assert_tool_available("wiki_read_raw")
            ctx = _active_ctx()
            src = await wiki_service.store.get_raw_source(ctx, source_id)
            if src is None:
                return {"found": False, "source_id": source_id, "error": "Raw source not found or access denied."}
            text, next_cursor = await wiki_service.store.read_raw_lines(
                ctx,
                source_id,
                start_line=max(1, start_line),
                end_line=end_line,
                max_bytes=min(30720, max_response_bytes),
            )
            safe_text, truncated = truncate_utf8_bytes(text, max_bytes=max_response_bytes)
            return {
                "found": True,
                "source_id": src.source_id,
                "title": src.title,
                "rel_path": src.rel_path,
                "content": safe_text,
                "truncated": truncated or (next_cursor is not None),
                "next_cursor": next_cursor,
            }
        except MeowWikiError as exc:
            raise ToolError(exc.safe_public_message) from None

    @mcp.tool(annotations=READONLY_ANNOTATIONS)
    async def wiki_query(
        question: str,
        continuation_token: str | None = None,
    ) -> dict[str, Any]:
        """Run standalone 3-tier zero-vector Wiki Q&A with verbatim citation gate & 50s continuation."""
        try:
            wiki_service.control_plane.assert_tool_available("wiki_query")
            ctx = _active_ctx()
            timeout_s = wiki_service.mcp_chunk_timeout_seconds

            if continuation_token:
                task = wiki_service.get_query_task(continuation_token)
                if task is None:
                    raise ToolError("Unknown or expired continuation_token.")
                token = continuation_token
            else:
                token = f"wcont_{uuid4().hex[:12]}"
                task = asyncio.create_task(wiki_service.query_engine.query(ctx, question))
                wiki_service.register_query_task(token, task)

            try:
                res = await asyncio.wait_for(asyncio.shield(task), timeout=timeout_s)
            except TimeoutError:
                return {
                    "status": "in_progress",
                    "continuation_token": token,
                    "hint": "Wiki query is still running; call wiki_query again with this continuation_token.",
                }

            wiki_service.pop_query_task(token)
            safe_ans, truncated = truncate_utf8_bytes(res.answer, max_bytes=max_response_bytes)
            return {
                "status": "completed",
                "run_id": res.run_id,
                "answer": safe_ans,
                "truncated": truncated,
                "refused": res.refused,
                "refusal_reason": res.refusal_reason,
                "hop_count": res.hop_count,
                "bm25_short_circuit": res.bm25_short_circuit,
                "consulted_slugs": res.consulted_slugs,
                "raw_sources_checked": res.raw_sources_checked,
                "needs_human_verification": res.needs_human_verification,
                "verification_warnings": res.verification_warnings,
                "citations": [c.model_dump() for c in res.citations],
            }
        except MeowWikiError as exc:
            raise ToolError(exc.safe_public_message) from None

    @mcp.tool(annotations=READONLY_ANNOTATIONS)
    async def wiki_lint() -> dict[str, Any]:
        """Run 0-Token structural & contradiction Wiki lint with 3-part self-healing prompt messages."""
        try:
            wiki_service.control_plane.assert_tool_available("wiki_lint")
            ctx = _active_ctx()
            report = await wiki_service.linter.run_lint(ctx)
            data = report.model_dump(mode="json")
            data["prompt_messages"] = [iss.prompt_message for iss in report.issues]
            return data
        except MeowWikiError as exc:
            raise ToolError(exc.safe_public_message) from None

    # ------------------------------------------------------------------
    # 3 Gated Write Tools (ONLY registered when `allow_wiki_write=True`)
    # ------------------------------------------------------------------
    if allow_wiki_write:

        @mcp.tool(annotations=WRITE_PROPOSAL_ANNOTATIONS)
        async def wiki_ingest_source(
            source_id: str,
            title: str,
            content: str,
            category: str = "general",
            idempotency_key: str = "",
        ) -> dict[str, Any]:
            """Ingest a new immutable `raw/` source and run 5-step fan-out compilation."""
            try:
                wiki_service.control_plane.assert_tool_available("wiki_ingest_source")
                ctx = _active_ctx()
                fname = safe_utf8_filename(source_id, suffix=".md")
                raw = RawSource(
                    source_id=source_id,
                    tenant_id=ctx.tenant_id,
                    title=title,
                    rel_path=f"raw/sources/{fname}",
                    category=category,
                    content=content,
                    acl_roles=ctx.acl_roles,
                    metadata={"idempotency_key": idempotency_key},
                )
                return await wiki_service.ingest_engine.ingest_source(ctx, raw)
            except MeowWikiError as exc:
                raise ToolError(exc.safe_public_message) from None

        @mcp.tool(annotations=WRITE_PROPOSAL_ANNOTATIONS)
        async def wiki_propose_edit(
            slug: str,
            expected_version: int,
            patch_body: str,
            reason: str,
            idempotency_key: str,
        ) -> dict[str, Any]:
            """Submit an L2 approval edit proposal (with Diff & blast radius; NEVER mutates raw/ or locked blocks)."""
            try:
                ctx = _active_ctx()
                return await wiki_service.propose_edit(
                    ctx,
                    slug=slug,
                    expected_version=expected_version,
                    patch_body=patch_body,
                    reason=reason,
                    idempotency_key=idempotency_key,
                )
            except (MeowWikiError, ValueError) as exc:
                msg = exc.safe_public_message if isinstance(exc, MeowWikiError) else str(exc)
                raise ToolError(msg) from None

        @mcp.tool(annotations=WRITE_PROPOSAL_ANNOTATIONS)
        async def wiki_file_back(
            title: str,
            question: str,
            answer: str,
            source_slugs: list[str],
        ) -> dict[str, Any]:
            """File a verified high-value Q&A synthesis into `wiki/syntheses/` as a draft review proposal."""
            try:
                wiki_service.control_plane.assert_tool_available("wiki_file_back")
                ctx = _active_ctx()
                return await wiki_service.query_engine.file_back(
                    ctx,
                    title=title,
                    question=question,
                    answer=answer,
                    source_slugs=source_slugs,
                    auto_publish=False,
                )
            except MeowWikiError as exc:
                raise ToolError(exc.safe_public_message) from None

    # ------------------------------------------------------------------
    # MCP Resources & Resource Templates (`wiki://...`)
    # ------------------------------------------------------------------
    @mcp.resource("wiki://index")
    async def wiki_index_resource() -> str:
        """ACL-filtered root `index.md` catalog of authorized Wiki pages."""
        ctx = _active_ctx()
        text, _ = truncate_utf8_bytes(
            await wiki_service.store.render_index_md(ctx), max_bytes=max_response_bytes
        )
        return text

    @mcp.resource("wiki://log")
    async def wiki_log_resource() -> str:
        """Recent episodic `log.md` entries for this tenant."""
        ctx = _active_ctx()
        text, _ = truncate_utf8_bytes(
            await wiki_service.store.render_log_md(ctx, limit=50), max_bytes=max_response_bytes
        )
        return text

    @mcp.resource("wiki://sub-index/{domain}")
    async def wiki_sub_index_resource(domain: str) -> str:
        """Domain-scoped `sub-index/<domain>.md` catalog."""
        ctx = _active_ctx()
        text, _ = truncate_utf8_bytes(
            await wiki_service.store.render_sub_index_md(ctx, domain), max_bytes=max_response_bytes
        )
        return text

    @mcp.resource("wiki://page/{slug*}")
    async def wiki_page_resource(slug: str) -> str:
        """Read an authorized compiled Wiki page by slug."""
        ctx = _active_ctx()
        page = await wiki_service.store.get_page(ctx, slug.strip("/"))
        if page is None:
            return f"Wiki page '{slug}' not found or access denied."
        text, _ = truncate_utf8_bytes(page.markdown, max_bytes=max_response_bytes)
        return text

    @mcp.resource("wiki://raw/{source_id}")
    async def wiki_raw_resource(source_id: str) -> str:
        """Read an authorized immutable `raw/sources/` document."""
        ctx = _active_ctx()
        src = await wiki_service.store.get_raw_source(ctx, source_id)
        if src is None:
            return f"Raw source '{source_id}' not found or access denied."
        text, _ = truncate_utf8_bytes(src.content, max_bytes=max_response_bytes)
        return text

    # ------------------------------------------------------------------
    # 4 Reusable Wiki MCP Prompts
    # ------------------------------------------------------------------
    @mcp.prompt()
    def wiki_ingest(source_title: str) -> str:
        """Guided workflow for safely ingesting a new source into Knowledge-as-Code Wiki."""
        return (
            f"请将新资料《{source_title}》规范编入企业 LLM Wiki：\n"
            "1. 先调用 wiki_map 检查现有实体与概念页避免重复建页；\n"
            "2. 严格区分 [src: raw/...] 与 [inferred]，若与既有参数冲突必须标 `status: contested` 而非静默覆盖；\n"
            "3. 编译完成后调用 wiki_lint 确认零断链与零超长页。"
        )

    @mcp.prompt()
    def wiki_synthesis(topic: str) -> str:
        """Guided 3-tier progressive Wiki synthesis workflow without vector RAG."""
        return (
            f"请围绕主题【{topic}】执行纯 Wiki 三阶渐进综合调研：\n"
            "1. 调用 wiki_map 与 wiki_search 锁定 3-5 篇核心页面；\n"
            "2. 调用 wiki_read_page 并沿 [[wikilinks]] 扩展 1-2 跳关联页；\n"
            "3. 对关键技术参数与质保条款调用 wiki_read_raw 核对原文并附逐字引用。"
        )

    @mcp.prompt()
    def wiki_audit() -> str:
        """Run structural & contradiction health audit over the enterprise Wiki."""
        return (
            "请调用 wiki_lint 执行企业 Wiki 健康检查，按严重级别（HIGH -> MEDIUM -> LOW）"
            "整理断链、跨页冲突、超长页与过期页，并给出基于三段式提示的修复计划。"
        )

    @mcp.prompt()
    def wiki_gap_research(domain: str = "entities") -> str:
        """Identify Knowledge Gaps (wanted red links & thin stubs) for targeted documentation."""
        return (
            f"请调用 wiki_map(domain='{domain}') 与 wiki_lint，结合 wanted_pages 排行与孤页列表，"
            "输出当前知识体系最紧缺的 5 个待补录专题及建议原始资料清单。"
        )


def build_standalone_wiki_mcp_server(
    wiki_service: WikiService,
    *,
    allow_wiki_write: bool = False,
    max_response_bytes: int = 32768,
) -> FastMCP:
    """Build a 100% standalone Zero-RAG FastMCP Server exposing ONLY Wiki tools/resources/prompts."""
    mcp = FastMCP(
        name="meowrag-enterprise-wiki",
        version=__version__,
        instructions=WIKI_MCP_CORE_INSTRUCTIONS,
        mask_error_details=True,
        cache_ttl=60,
        cache_scope="private",
        strict_input_validation=True,
    )
    register_wiki_mcp(
        mcp,
        wiki_service,
        allow_wiki_write=allow_wiki_write,
        max_response_bytes=max_response_bytes,
    )
    return mcp
