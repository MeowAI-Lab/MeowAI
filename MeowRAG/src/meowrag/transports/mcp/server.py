"""Standard FastMCP Server sharing ServiceContainer (Streamable HTTP `/mcp` & Stdio).

Production MCP invariants enforced (Ch 7 / Ch 14 / Ch 22):
- Key rules placed in the first 512 characters of `instructions`.
- `mask_error_details=True`, `cache_scope="private"`, `strict_input_validation=True`.
- Minimal high-leverage read-only tools with honest `ToolAnnotations`.
- UTF-8 binary-search byte cap (`<=32KB`) preventing broken CJK bytes or context overflow.
- 50-second chunked continuation cursor (`continuation_token`) on `kb_ask` preventing
  60-second MCP client hard timeouts.
- Sanitized `ToolError` on domain/security failures (never leaks tracebacks or `__context__`).
"""

from __future__ import annotations

import asyncio
from typing import Any, Literal
from uuid import uuid4

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError

from meowrag import __version__
from meowrag.domain.context import RequestContext, get_request_context
from meowrag.domain.errors import MeowRAGError
from meowrag.domain.models import QueryRequest
from meowrag.transports.container import ServiceContainer

# Core instructions intentionally concise (< 512 chars) so clients never truncate rules.
MCP_CORE_INSTRUCTIONS = (
    "MeowRAG Enterprise Knowledge Base. "
    "RULES: 1) Always retrieve before answering; never invent specs, SKU prices, or warranties. "
    "2) Use kb_grep for exact error codes/identifiers (e.g. ERR-SYS-402, ITEM-100), kb_search for policies, "
    "and kb_outline+kb_fetch for long SOPs. 3) Cite exact doc_id, chunk_id, and verbatim_quote. "
    "4) Refuse when evidence is insufficient. 5) Tenant/ACL isolation is enforced server-side."
)

READONLY_ANNOTATIONS: dict[str, Any] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}


def truncate_utf8_bytes(text: str, *, max_bytes: int = 32768) -> tuple[str, bool]:
    """Binary-search UTF-8 safe byte cap — never splits a multi-byte CJK character."""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text, False
    lo, hi = 0, len(text)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if len(text[:mid].encode("utf-8")) <= max_bytes:
            lo = mid
        else:
            hi = mid - 1
    return text[:lo], True


def build_mcp_server(
    container: ServiceContainer,
    *,
    max_response_bytes: int = 32768,
) -> FastMCP:
    """Create a standard FastMCP server wired directly to the shared ServiceContainer."""
    mcp = FastMCP(
        name="meowrag-enterprise-kb",
        version=__version__,
        instructions=MCP_CORE_INSTRUCTIONS,
        mask_error_details=True,
        cache_ttl=60,
        cache_scope="private",
        strict_input_validation=True,
    )

    def _active_ctx() -> RequestContext:
        # Prefer per-request verified HTTP auth context; fall back to configured Stdio context.
        return get_request_context() or container.default_mcp_ctx

    @mcp.tool(annotations=READONLY_ANNOTATIONS)
    async def kb_search(
        query: str,
        top_k: int = 6,
        category: str | None = None,
        response_format: Literal["concise", "detailed"] = "concise",
    ) -> dict[str, Any]:
        """Hybrid search (BM25 + Dense + 6-Step Rerank) over authorized enterprise knowledge base."""
        try:
            container.control_plane.assert_tool_available("kb_search")
            ctx = _active_ctx()
            safe_k = max(1, min(top_k, 12))
            q_vecs = await container.embedding.embed([query], role="query")
            candidates = await container.vector_index.search_hybrid(
                ctx, query, q_vecs[0], top_k=max(safe_k * 3, 15), category=category
            )
            ranked = await container.rerank_pipeline.execute(
                query, [(1.0, candidates)], top_k=safe_k
            )
            items: list[dict[str, Any]] = []
            budget_bytes = max_response_bytes
            for ev in ranked:
                raw_text = ev.chunk.content
                if response_format == "concise":
                    raw_text, _ = truncate_utf8_bytes(raw_text, max_bytes=600)
                else:
                    raw_text, _ = truncate_utf8_bytes(raw_text, max_bytes=min(4096, budget_bytes))
                budget_bytes = max(256, budget_bytes - len(raw_text.encode("utf-8")))
                items.append(
                    {
                        "doc_id": ev.chunk.doc_id,
                        "chunk_id": ev.chunk.chunk_id,
                        "title": ev.chunk.title,
                        "section_path": ev.chunk.section_path,
                        "score": ev.score,
                        "artifact_hash": ev.artifact_hash,
                        "line_range": f"{ev.chunk.start_line}-{ev.chunk.end_line}",
                        "content": raw_text,
                    }
                )
            return {
                "query": query,
                "response_format": response_format,
                "count": len(items),
                "items": items,
            }
        except MeowRAGError as exc:
            raise ToolError(exc.safe_public_message) from None

    @mcp.tool(annotations=READONLY_ANNOTATIONS)
    async def kb_outline(doc_id: str) -> dict[str, Any]:
        """Get ATX heading outline and 1-based line ranges of an authorized document."""
        try:
            container.control_plane.assert_tool_available("kb_outline")
            ctx = _active_ctx()
            outline = await container.explorer.get_outline(ctx, doc_id)
            return {
                "doc_id": doc_id,
                "headings": [o.model_dump() for o in outline],
            }
        except MeowRAGError as exc:
            raise ToolError(exc.safe_public_message) from None

    @mcp.tool(annotations=READONLY_ANNOTATIONS)
    async def kb_fetch(
        doc_id: str,
        start_line: int = 1,
        end_line: int | None = None,
    ) -> dict[str, Any]:
        """Read exact 1-based numbered lines from an authorized document (UTF-8 <=32KB cursor)."""
        try:
            container.control_plane.assert_tool_available("kb_fetch")
            ctx = _active_ctx()
            text, next_cursor = await container.explorer.read_section(
                ctx,
                doc_id,
                start_line=max(1, start_line),
                end_line=end_line,
                max_bytes=min(30720, max_response_bytes),
            )
            safe_text, truncated = truncate_utf8_bytes(text, max_bytes=max_response_bytes)
            return {
                "doc_id": doc_id,
                "content": safe_text,
                "truncated": truncated or (next_cursor is not None),
                "next_cursor": next_cursor,
            }
        except MeowRAGError as exc:
            raise ToolError(exc.safe_public_message) from None

    @mcp.tool(annotations=READONLY_ANNOTATIONS)
    async def kb_grep(
        pattern: str,
        doc_ids: list[str] | None = None,
        limit: int = 15,
    ) -> dict[str, Any]:
        """RE2 / ReDoS-safe regex search across authorized documents for exact error codes or SKUs."""
        try:
            container.control_plane.assert_tool_available("kb_grep")
            ctx = _active_ctx()
            matches = await container.explorer.grep_docs(
                ctx, pattern, doc_ids=doc_ids, limit=max(1, min(limit, 30))
            )
            return {
                "pattern": pattern,
                "count": len(matches),
                "matches": [m.model_dump() for m in matches],
            }
        except MeowRAGError as exc:
            raise ToolError(exc.safe_public_message) from None

    @mcp.tool(annotations=READONLY_ANNOTATIONS)
    async def kb_ask(
        question: str,
        mode: Literal["auto", "fast", "deep"] = "auto",
        continuation_token: str | None = None,
    ) -> dict[str, Any]:
        """Run full Agentic RAG with verbatim citation verification and 50s anti-timeout continuation."""
        try:
            container.control_plane.assert_tool_available("kb_ask")
            ctx = _active_ctx()
            timeout_s = container.mcp_chunk_timeout_seconds

            if continuation_token:
                task = container.active_runs.get_task(continuation_token)
                if task is None:
                    raise ToolError("Unknown or expired continuation_token.")
                token = continuation_token
            else:
                token = f"cont_{uuid4().hex[:12]}"
                req = QueryRequest(question=question, mode=mode)
                task = asyncio.create_task(container.execute_query(ctx, req))
                container.active_runs.register_task(token, task)

            try:
                result = await asyncio.wait_for(asyncio.shield(task), timeout=timeout_s)
            except TimeoutError:
                # 50s chunked continuation prevents 60s MCP client hard disconnects!
                return {
                    "status": "in_progress",
                    "continuation_token": token,
                    "hint": "Query is still running; call kb_ask again with this continuation_token.",
                }

            container.active_runs.pop_task(token)
            safe_answer, truncated = truncate_utf8_bytes(result.answer, max_bytes=max_response_bytes)
            return {
                "status": "completed",
                "run_id": result.run_id,
                "answer": safe_answer,
                "truncated": truncated,
                "refused": result.refused,
                "refusal_reason": result.refusal_reason,
                "turns_used": result.turns_used,
                "cost_usd_exact": result.cost_usd_exact,
                "citations": [c.model_dump() for c in result.citations],
            }
        except MeowRAGError as exc:
            raise ToolError(exc.safe_public_message) from None

    # ------------------------------------------------------------------
    # MCP Resources & Prompts
    # ------------------------------------------------------------------
    @mcp.resource("kb://docs/{doc_id}")
    async def read_kb_doc_resource(doc_id: str) -> str:
        """Read an authorized knowledge base document via MCP Resource URI."""
        ctx = _active_ctx()
        doc = await container.doc_store.get_document(ctx, doc_id)
        if doc is None:
            return f"Document '{doc_id}' not found or access denied."
        text, _ = truncate_utf8_bytes(doc.content, max_bytes=max_response_bytes)
        return text

    @mcp.prompt()
    def compliance_audit(project_type: str = "general_policy") -> str:
        """Reusable prompt template for auditing enterprise specification & SLA compliance rules."""
        return (
            f"请针对【{project_type}】执行合规与规范核查：\n"
            "1. 先调用 kb_search 查询对应场景的制度规范、技术指标与约束边界；\n"
            "2. 调用 kb_search 查询服务条款与 SLA 违约条件；\n"
            "3. 输出每项核查结论并附带原文逐字引用（doc_id、chunk_id、verbatim_quote）。"
        )

    @mcp.prompt()
    def error_code_diagnosis(error_code: str) -> str:
        """Reusable prompt template for rapid on-site error code troubleshooting."""
        return (
            f"现场设备系统报故障码 {error_code}。\n"
            f"请先调用 kb_grep(pattern='{error_code}') 精准定位故障手册条目，"
            "再使用 kb_fetch 读取完整排查步骤并给出按优先级排列的现场处理清单（附原文引用）。"
        )

    return mcp
