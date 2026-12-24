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
import json
import secrets
from typing import Any, Literal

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


def _cap_json_payload(payload: dict[str, Any], *, max_bytes: int, list_key: str | None = None) -> dict[str, Any]:
    """Ensure total serialized JSON response never exceeds `max_bytes` UTF-8 bytes."""
    encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if len(encoded) <= max_bytes:
        return payload
    out = dict(payload)
    if list_key and isinstance(out.get(list_key), list):
        items = list(out[list_key])
        while items and len(json.dumps({**out, list_key: items}, ensure_ascii=False).encode("utf-8")) > max_bytes:
            items.pop()
        out[list_key] = items
        if "count" in out:
            out["count"] = len(items)
        out["truncated"] = True
        return out
    for text_key in ("content", "answer"):
        if isinstance(out.get(text_key), str):
            overhead = len(json.dumps({**out, text_key: ""}, ensure_ascii=False).encode("utf-8"))
            avail = max(64, max_bytes - overhead - 32)
            out[text_key], _ = truncate_utf8_bytes(out[text_key], max_bytes=avail)
            out["truncated"] = True
            return out
    return out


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

    async def _redact(text: str) -> str:
        return (await container.pii_gateway.redact_for_human_ui(text)).redacted_text

    @mcp.tool(annotations=READONLY_ANNOTATIONS)
    async def kb_search(
        query: str,
        top_k: int = 6,
        category: str | None = None,
        metadata_filter: dict[str, Any] | None = None,
        response_format: Literal["concise", "detailed"] = "concise",
    ) -> dict[str, Any]:
        """Hybrid search (BM25 + Dense + Multi-Query RAG-Fusion + 6-Step Rerank) over authorized enterprise KB."""
        try:
            from pydantic import ValidationError

            from meowrag.retrieval.query_intelligence import FilterGroup, evaluate_filter_ast
            from meowrag.retrieval.query_transform import merge_filter_groups

            container.control_plane.assert_tool_available("kb_search")
            ctx = _active_ctx()
            safe_k = max(1, min(top_k, 12))
            try:
                explicit_filter = (
                    FilterGroup.model_validate(metadata_filter) if metadata_filter is not None else None
                )
            except ValidationError as exc:
                raise ToolError(f"Invalid metadata_filter: {exc}") from None

            plan = await container.harness._query_planner.plan(query)
            extracted_filter = (
                FilterGroup.model_validate(plan.extracted_filter)
                if plan.extracted_filter is not None
                else None
            )
            effective_filter = merge_filter_groups(explicit_filter, extracted_filter)
            effective_category = category if category is not None else plan.extracted_category

            retrieval_queries = plan.build_retrieval_queries()
            q_vecs = await container.embedding.embed(retrieval_queries, role="query")
            per_branch_k = max(safe_k * 3, 15)
            branch_results = await asyncio.gather(
                *(
                    container.vector_index.search_hybrid(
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
                    channels.append((1.0 if idx == 0 else 0.8, filtered))

            aux_retrievers = container.plugins.all_aux_retrievers()
            if aux_retrievers:
                aux_results = await asyncio.gather(
                    *(
                        container.harness._call_aux_retriever(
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
                            e for e in filtered_aux if str(e.chunk.metadata.get("category", "")) == effective_category
                        ]
                    if effective_filter is not None:
                        filtered_aux = [e for e in filtered_aux if evaluate_filter_ast(e, effective_filter)]
                    if filtered_aux:
                        channels.append((float(getattr(retriever, "channel_weight", 0.7)), filtered_aux))

            ranked = await container.rerank_pipeline.execute(query, channels, top_k=safe_k)
            items: list[dict[str, Any]] = []
            budget_bytes = max_response_bytes
            for ev in ranked:
                raw_text = await _redact(ev.chunk.content)
                if response_format == "concise":
                    raw_text, _ = truncate_utf8_bytes(raw_text, max_bytes=600)
                else:
                    raw_text, _ = truncate_utf8_bytes(raw_text, max_bytes=min(4096, budget_bytes))
                budget_bytes = max(256, budget_bytes - len(raw_text.encode("utf-8")))
                items.append(
                    {
                        "doc_id": ev.chunk.doc_id,
                        "chunk_id": ev.chunk.chunk_id,
                        "title": await _redact(ev.chunk.title),
                        "section_path": await _redact(ev.chunk.section_path),
                        "score": ev.score,
                        "artifact_hash": ev.artifact_hash,
                        "line_range": f"{ev.chunk.start_line}-{ev.chunk.end_line}",
                        "content": raw_text,
                    }
                )
            return _cap_json_payload(
                {
                    "query": query,
                    "response_format": response_format,
                    "count": len(items),
                    "items": items,
                },
                max_bytes=max_response_bytes,
                list_key="items",
            )
        except MeowRAGError as exc:
            raise ToolError(exc.safe_public_message) from None

    @mcp.tool(annotations=READONLY_ANNOTATIONS)
    async def kb_outline(doc_id: str) -> dict[str, Any]:
        """Get ATX heading outline and 1-based line ranges of an authorized document."""
        try:
            container.control_plane.assert_tool_available("kb_outline")
            ctx = _active_ctx()
            outline = await container.explorer.get_outline(ctx, doc_id)
            headings = [
                {**o.model_dump(), "heading": await _redact(o.heading)}
                for o in outline
            ]
            return _cap_json_payload(
                {"doc_id": doc_id, "headings": headings},
                max_bytes=max_response_bytes,
                list_key="headings",
            )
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
            redacted = await _redact(text)
            safe_text, truncated = truncate_utf8_bytes(redacted, max_bytes=max(256, max_response_bytes - 512))
            return _cap_json_payload(
                {
                    "doc_id": doc_id,
                    "content": safe_text,
                    "truncated": truncated or (next_cursor is not None),
                    "next_cursor": next_cursor,
                },
                max_bytes=max_response_bytes,
            )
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
            redacted_matches = [
                {
                    **m.model_dump(),
                    "title": await _redact(m.title),
                    "line_text": await _redact(m.line_text),
                }
                for m in matches
            ]
            return _cap_json_payload(
                {
                    "pattern": pattern,
                    "count": len(redacted_matches),
                    "matches": redacted_matches,
                },
                max_bytes=max_response_bytes,
                list_key="matches",
            )
        except MeowRAGError as exc:
            raise ToolError(exc.safe_public_message) from None

    @mcp.tool(annotations=READONLY_ANNOTATIONS)
    async def kb_ask(
        question: str,
        mode: Literal["auto", "fast", "deep"] = "auto",
        category_filter: str | None = None,
        metadata_filter: dict[str, Any] | None = None,
        continuation_token: str | None = None,
    ) -> dict[str, Any]:
        """Run full Agentic RAG with verbatim citation verification and 50s anti-timeout continuation."""
        try:
            container.control_plane.assert_tool_available("kb_ask")
            ctx = _active_ctx()
            timeout_s = container.mcp_chunk_timeout_seconds

            if continuation_token:
                task = container.active_runs.get_task(continuation_token, ctx=ctx)
                if task is None:
                    raise ToolError("Unknown, unauthorized, or expired continuation_token.")
                token = continuation_token
            else:
                token = f"cont_{secrets.token_urlsafe(32)}"
                req = QueryRequest(
                    question=question,
                    mode=mode,
                    category_filter=category_filter,
                    metadata_filter=metadata_filter,
                )
                task = asyncio.create_task(container.execute_query(ctx, req))
                container.active_runs.register_task(
                    token,
                    task,
                    tenant_id=ctx.tenant_id,
                    user_id=ctx.user_id,
                )

            in_progress = False
            try:
                result = await asyncio.wait_for(asyncio.shield(task), timeout=timeout_s)
            except TimeoutError:
                in_progress = True
                # 50s chunked continuation prevents 60s MCP client hard disconnects!
                return {
                    "status": "in_progress",
                    "continuation_token": token,
                    "hint": "Query is still running; call kb_ask again with this continuation_token.",
                }
            finally:
                if not in_progress and task.done():
                    container.active_runs.pop_task(token)

            redacted_answer = await _redact(result.answer)
            safe_answer, truncated = truncate_utf8_bytes(
                redacted_answer,
                max_bytes=max(256, max_response_bytes - 2048),
            )
            redacted_citations = [
                {
                    **c.model_dump(),
                    "verbatim_quote": await _redact(c.verbatim_quote),
                }
                for c in result.citations
            ]
            return _cap_json_payload(
                {
                    "status": "completed",
                    "run_id": result.run_id,
                    "answer": safe_answer,
                    "truncated": truncated,
                    "refused": result.refused,
                    "refusal_reason": result.refusal_reason,
                    "turns_used": result.turns_used,
                    "cost_usd_exact": result.cost_usd_exact,
                    "citations": redacted_citations,
                },
                max_bytes=max_response_bytes,
                list_key="citations",
            )
        except MeowRAGError as exc:
            raise ToolError(exc.safe_public_message) from None

    # ------------------------------------------------------------------
    # Conditional Specialized Tools (Phase 9B: SQL Track & GraphRAG Global)
    # ------------------------------------------------------------------
    if container.plugins.sql_track is not None:

        @mcp.tool(annotations=READONLY_ANNOTATIONS)
        async def kb_sql_query(
            sql: str,
            params: dict[str, Any] | None = None,
        ) -> dict[str, Any]:
            """Execute a single tenant-isolated read-only SELECT query (with explicit columns & LIMIT <= 100)."""
            try:
                container.control_plane.assert_tool_available("kb_sql_query")
                ctx = _active_ctx()
                assert container.plugins.sql_track is not None
                rows = await container.plugins.sql_track.execute_readonly(ctx, sql, params)
                safe_rows: list[dict[str, Any]] = []
                for row in rows:
                    clean_row: dict[str, Any] = {}
                    for k, v in row.items():
                        clean_row[k] = await _redact(v) if isinstance(v, str) else v
                    safe_rows.append(clean_row)
                return _cap_json_payload(
                    {"row_count": len(safe_rows), "rows": safe_rows},
                    max_bytes=max_response_bytes,
                    list_key="rows",
                )
            except MeowRAGError as exc:
                raise ToolError(exc.safe_public_message) from None

    if any(hasattr(r, "global_search") for r in container.plugins.all_aux_retrievers()):

        @mcp.tool(annotations=READONLY_ANNOTATIONS)
        async def kb_graph_global(
            query: str,
            top_k: int = 4,
        ) -> dict[str, Any]:
            """Query hierarchical GraphRAG community summaries for cross-document global synthesis."""
            try:
                container.control_plane.assert_tool_available("kb_graph_global")
                ctx = _active_ctx()
                graph_ret = next(
                    (r for r in container.plugins.all_aux_retrievers() if hasattr(r, "global_search")),
                    None,
                )
                if graph_ret is None:
                    raise ToolError("GraphRAG global_search retriever is not enabled.")
                summaries = await graph_ret.global_search(ctx, query, top_k=max(1, min(top_k, 10)))
                comms = [
                    {
                        "community_id": c.community_id,
                        "doc_ids": list(c.doc_ids),
                        "entities": list(c.entities),
                        "summary": await _redact(c.summary),
                    }
                    for c in summaries
                ]
                return _cap_json_payload(
                    {"query": query, "count": len(comms), "communities": comms},
                    max_bytes=max_response_bytes,
                    list_key="communities",
                )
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
        redacted = await _redact(doc.content)
        text, _ = truncate_utf8_bytes(redacted, max_bytes=max_response_bytes)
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
