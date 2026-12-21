"""Wave 4 (P1, P2, P3, P7): Tests for External Parsers, PG/Settings Factory, Wiki HTTP Bridge, GraphRAG & PageIndex."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from meowrag.config import RAGSettings
from meowrag.domain.context import RequestContext
from meowrag.domain.models import Chunk, Document
from meowrag.ingestion.parsers import (
    DoclingDocumentParser,
    HybridDocumentParser,
    RemoteMinerUHttpParser,
    build_document_parser_from_env,
)
from meowrag.integrations.wiki_client import RemoteWikiHotBrainClient
from meowrag.storage.adapters.graph_rag import LightweightGraphRAGRetriever
from meowrag.storage.adapters.page_index import PageIndexTreeRetriever
from meowrag.transports.container import ServiceContainer


@pytest.mark.unit
@pytest.mark.asyncio
async def test_p1_mineru_http_parser_and_docx_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    """P1: RemoteMinerUHttpParser parses via HTTP; missing python-docx/docling fails closed clearly."""
    seen: list[str] = []

    def _mineru_handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        assert request.headers.get("authorization") == "Bearer mineru-key"
        return httpx.Response(
            200,
            json={
                "markdown": "# Parsed Catalog\n\n| Metric | Value |\n| --- | --- |\n| SLA | 99.9% |",
                "page_count": 3,
            },
        )

    parser = RemoteMinerUHttpParser(
        "https://mineru.internal:9009",
        api_key="mineru-key",
        allow_private_endpoint=True,
        transport=httpx.MockTransport(_mineru_handler),
    )
    md, meta = await parser.parse_bytes(b"%PDF-1.7 mock pdf content", filename="spec.pdf")
    assert seen == ["https://mineru.internal:9009/file_parse"]
    assert "| SLA | 99.9% |" in md
    assert meta["route"] == "mineru_remote_http"
    assert meta["page_count"] == 3

    # Binary DOCX ZIP fails closed when python-docx is absent
    hybrid = HybridDocumentParser()
    try:
        import docx  # type: ignore[import-not-found]  # noqa: F401
    except ImportError:
        with pytest.raises(ValueError, match="DOCX_PARSER_UNAVAILABLE"):
            await hybrid.parse_bytes(b"PK\x03\x04fake-docx", filename="policy.docx")

    # Docling parser fails closed when docling extra is absent
    try:
        import docling  # type: ignore[import-not-found]  # noqa: F401
    except ImportError:
        with pytest.raises(ValueError, match="DOCLING_PARSER_UNAVAILABLE"):
            await DoclingDocumentParser().parse_bytes(b"%PDF-1.4", filename="report.pdf")

    monkeypatch.setenv("MEOWRAG_PARSER_MODE", "mineru")
    monkeypatch.setenv("MEOWRAG_MINERU_URL", "http://127.0.0.1:9009")
    built = build_document_parser_from_env()
    assert isinstance(built, RemoteMinerUHttpParser)


@pytest.mark.unit
@pytest.mark.asyncio
async def test_p2_settings_factory_and_pg_schema_has_index_text(tmp_path: Path) -> None:
    """P2: ServiceContainer.create_from_settings wires SQLite & PG schema includes index_text + RLS."""
    db_file = tmp_path / "rag_settings.db"
    cfg = RAGSettings(sqlite_path=str(db_file), meowwiki_url="http://meowwiki:8020")
    container = await ServiceContainer.create_from_settings(cfg)
    try:
        assert isinstance(container.plugins.graph_or_tree_retriever, RemoteWikiHotBrainClient)
    finally:
        await container.shutdown()

    schema_sql = _read_pg_schema_sql()
    assert "index_text" in schema_sql
    assert "ROW LEVEL SECURITY" in schema_sql


def _read_pg_schema_sql() -> str:
    return (
        Path(__file__).resolve().parents[2]
        / "src"
        / "meowrag"
        / "storage"
        / "postgres"
        / "schema.sql"
    ).read_text(encoding="utf-8")


@pytest.mark.unit
@pytest.mark.asyncio
async def test_p3_remote_wiki_http_bridge_mints_aud_jwt_and_promotes() -> None:
    """P3: RemoteWikiHotBrainClient mints audience-bound JWT, retrieves hits & promotes file-back over HTTP."""
    captured: list[tuple[str, str, dict[str, object]]] = []

    def _wiki_handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization", "")
        body = json.loads(request.content.decode("utf-8"))
        captured.append((request.url.path, auth, body))
        if request.url.path == "/v1/wiki/search":
            return httpx.Response(
                200,
                json={
                    "hits": [
                        {
                            "slug": "entities/sla-guide",
                            "version": 2,
                            "title": "SLA Guide",
                            "type": "entity",
                            "score": 0.85,
                            "snippet": "Target uptime is 99.95%.",
                            "line_count": 12,
                        }
                    ]
                },
            )
        if request.url.path == "/v1/wiki/raw/sessions":
            return httpx.Response(201, json={"promoted": True, "source_id": "raw_sess_1"})
        return httpx.Response(404)

    client = RemoteWikiHotBrainClient(
        wiki_base_url="http://meowwiki:8020",
        wiki_jwt_secret="meowwiki-dev-only-hmac-secret-change-in-production-32b",
        transport=httpx.MockTransport(_wiki_handler),
    )
    ctx = RequestContext(tenant_id="tenant_a", user_id="eng_1", acl_roles=frozenset({"public", "ops"}))

    hits = await client.retrieve(ctx, "SLA uptime", top_k=4)
    assert len(hits) == 1
    assert hits[0].chunk.metadata["pre_boost_score"] == 0.85
    assert captured[0][0] == "/v1/wiki/search"
    assert captured[0][1].startswith("Bearer ")

    res = await client.promote_rag_evidence_to_wiki(
        ctx,
        title="Verified SLA Synthesis",
        body_markdown="Uptime target is 99.95%.",
        source_refs=[{"doc_id": "d1"}],
        idempotency_key="idem_1",
    )
    assert res["promoted"] is True
    assert captured[1][0] == "/v1/wiki/raw/sessions"


@pytest.mark.unit
@pytest.mark.asyncio
async def test_p7_graphrag_communities_and_pageindex_nested_tree_beam_search() -> None:
    """P7: GraphRAG builds ACL-isolated community summaries; PageIndex navigates multi-level nested tree."""
    ctx = RequestContext(tenant_id="t1", user_id="u1", acl_roles=frozenset({"public", "ops"}))
    secret_ctx = RequestContext(tenant_id="t1", user_id="u2", acl_roles=frozenset({"public"}))

    graph = LightweightGraphRAGRetriever()
    doc1 = Document(
        doc_id="d1",
        tenant_id="t1",
        title="Gateway Spec",
        content="# Gateway Spec\nERR-API-503 happens when OAuth2 token refresh times out.",
        acl_roles=frozenset({"ops"}),
    )
    ch1 = Chunk(
        chunk_id="c1",
        doc_id="d1",
        tenant_id="t1",
        title="Gateway Spec",
        section_path="Gateway Spec › Auth › OAuth2 Timeout",
        content="ERR-API-503 happens when OAuth2 token refresh times out.",
        acl_roles=frozenset({"ops"}),
    )
    ch2 = Chunk(
        chunk_id="c2",
        doc_id="d1",
        tenant_id="t1",
        title="Gateway Spec",
        section_path="Gateway Spec › Recovery › Backoff",
        content="When ERR-API-503 occurs, retry with bounded jitter and check TLS handshake.",
        acl_roles=frozenset({"ops"}),
    )
    await graph.index_document(ctx, doc1, [ch1, ch2])

    comms = await graph.global_search(ctx, "ERR-API-503 TLS", top_k=3)
    assert len(comms) >= 1
    assert "ERR-API-503" in comms[0].entities
    # Unauthorized role MUST NOT see ops-only community summary!
    assert await graph.global_search(secret_ctx, "ERR-API-503 TLS", top_k=3) == []

    # PageIndex multi-level tree + optional LLM branch selector
    selector_called: list[str] = []

    async def _branch_selector(query: str, branches: list[dict[str, str]]) -> list[str]:
        selector_called.append(query)
        return [b["node_id"] for b in branches if "Auth" in b["title"]]

    tree = PageIndexTreeRetriever(beam_width=2, llm_branch_selector=_branch_selector)
    await tree.index_document(ctx, doc1, [ch1, ch2])
    outline = tree.dump_tree_outline(ctx, "d1")
    assert outline is not None
    assert len(outline["children"]) == 2  # Auth and Recovery top-level branches
    assert outline["children"][0]["children"][0]["title"] in ("OAuth2 Timeout", "Backoff")

    hits = await tree.retrieve(ctx, "OAuth2 token refresh timeout", top_k=2)
    assert selector_called == ["OAuth2 token refresh timeout"]
    assert hits and hits[0].chunk.chunk_id == "c1"
