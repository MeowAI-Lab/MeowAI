"""Track B Remediation Regression Tests for MeowRAG (P0-04, P0-10..P0-16, RAG-P1-01..21)."""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest
from fastmcp import Client
from meowcore.adapters import OpenAICompatibleConfig

from meowrag.domain.context import RequestContext, bind_request_context
from meowrag.domain.models import (
    Chunk,
    Document,
    LLMRequest,
    LLMResponse,
    Message,
    RetrievedEvidence,
    ToolCall,
    ToolDefinition,
)
from meowrag.gateway.budget import RunBudgetController
from meowrag.gateway.mock_provider import MockLLMProvider
from meowrag.gateway.openai_compat import OpenAICompatibleRAGEmbedding, OpenAICompatibleRAGModel
from meowrag.memory.store import PersistentMemoryStore
from meowrag.retrieval.citation_gate import VerbatimCitationGate
from meowrag.retrieval.explorer import UnsafeRegexError, validate_safe_regex
from meowrag.retrieval.rerank import SixStepRerankPipeline
from meowrag.retrieval.sql_track import SafeReadOnlySQLTrack, SQLGuardViolationError
from meowrag.security.pii import DualEndPIIGateway
from meowrag.storage.memory_store import InMemoryKnowledgeStore
from meowrag.storage.sqlite_store import SQLiteKnowledgeStore
from meowrag.transports.app import create_app
from meowrag.transports.auth import DEFAULT_DEV_JWT_SECRET, BearerAuthVerifier, issue_dev_jwt
from meowrag.transports.container import ServiceContainer
from meowrag.transports.mcp.server import build_mcp_server


@pytest.mark.unit
def test_p0_10_bearer_auth_fails_closed_in_production() -> None:
    with pytest.raises(RuntimeError, match="FAIL_CLOSED_AUTH"):
        BearerAuthVerifier(secret="", environment="production")
    with pytest.raises(RuntimeError, match="FAIL_CLOSED_AUTH"):
        BearerAuthVerifier(secret=DEFAULT_DEV_JWT_SECRET, environment="production")
    with pytest.raises(ValueError, match="FAIL_CLOSED_SECRET_VIOLATION"):
        BearerAuthVerifier(secret="short", environment="production")

    strong = "K9x!pQ7#mZ2$vL8@nR4^wT6&yB3*cF5%hJ1+dG0="
    verifier = BearerAuthVerifier(secret=strong, environment="production")
    tok = issue_dev_jwt(tenant_id="t1", user_id="u1", acl_roles=["public"], secret=strong)
    ctx = verifier.verify_authorization_header(f"Bearer {tok}")
    assert ctx.tenant_id == "t1" and ctx.user_id == "u1"


@pytest.mark.unit
@pytest.mark.asyncio
async def test_p0_11_sql_track_blocks_bypasses_and_preserves_literals() -> None:
    track = SafeReadOnlySQLTrack(
        seed_rows=[
            {"tenant_id": "t1", "sku": "ITEM-1", "name": "FROM sku_catalog", "category": "cat", "list_price_cny": 100.0, "stock_qty": 5, "warranty_years": 2},
            {"tenant_id": "t2", "sku": "ITEM-2", "name": "Secret", "category": "cat", "list_price_cny": 999.0, "stock_qty": 1, "warranty_years": 5},
        ]
    )
    ctx = RequestContext(tenant_id="t1", user_id="u1", acl_roles=frozenset({"public"}))
    try:
        for bad_sql in [
            "SELECT tenant_id, sku FROM sku_catalog WHERE 1=0 UNION ALL SELECT tenant_id, sku FROM (sku_catalog) LIMIT 100",
            "SELECT sku FROM (sku_catalog) LIMIT 10",
            "SELECT 1, * FROM sku_catalog LIMIT 10",
            "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt) SELECT x FROM sku_catalog LIMIT 10",
            "SELECT sku FROM (SELECT sku FROM sku_catalog LIMIT 1)",
        ]:
            with pytest.raises(SQLGuardViolationError):
                await track.execute_readonly(ctx, bad_sql)

        # String literal containing 'FROM sku_catalog' must NOT be corrupted by table rewriter
        rows = await track.execute_readonly(
            ctx,
            "SELECT sku, name FROM sku_catalog WHERE name = 'FROM sku_catalog' LIMIT 10",
        )
        assert len(rows) == 1
        assert rows[0]["sku"] == "ITEM-1"
    finally:
        track.close()


@pytest.mark.regression
@pytest.mark.asyncio
async def test_p0_13_write_rbac_and_chunk_collision_guards() -> None:
    container = await ServiceContainer.create_local_offline(storage_mode="sqlite", sqlite_path=":memory:")
    app = create_app(container)
    pub_tok = issue_dev_jwt(tenant_id="t1", user_id="reader", acl_roles=["public"])
    fin_writer_tok = issue_dev_jwt(tenant_id="t1", user_id="fin", acl_roles=["public", "finance", "writer"])
    eng_writer_tok = issue_dev_jwt(tenant_id="t1", user_id="eng", acl_roles=["public", "engineer", "writer"])

    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as client:
            # Public read-only user cannot upload
            r1 = await client.post(
                "/v1/documents",
                json={"doc_id": "d1", "title": "T", "content": "# Hi\nbody", "acl_roles": ["public"]},
                headers={"Authorization": f"Bearer {pub_tok}"},
            )
            assert r1.status_code == 403

            # Finance writer creates restricted doc
            r2 = await client.post(
                "/v1/documents",
                json={"doc_id": "doc_fin", "title": "Fin", "content": "# Fin\nsecret margin", "acl_roles": ["finance"]},
                headers={"Authorization": f"Bearer {fin_writer_tok}"},
            )
            assert r2.status_code == 202

            # Engineer writer CANNOT overwrite finance doc with public ACL
            r3 = await client.post(
                "/v1/documents",
                json={"doc_id": "doc_fin", "title": "Pwn", "content": "# Pwn\noverwritten", "acl_roles": ["public"]},
                headers={"Authorization": f"Bearer {eng_writer_tok}"},
            )
            assert r3.status_code == 403

            # Public read-only user cannot delete
            r4 = await client.delete("/v1/documents/doc_fin", headers={"Authorization": f"Bearer {pub_tok}"})
            assert r4.status_code == 403

        # SQLite & Memory chunk_id cross-doc collision rejected
        sq = SQLiteKnowledgeStore(":memory:")
        doc_a = Document(doc_id="doc_a", tenant_id="t1", title="A", content="aaa")
        doc_b = Document(doc_id="doc_b", tenant_id="t1", title="B", content="bbb")
        ch_a = Chunk(chunk_id="shared_cid", doc_id="doc_a", tenant_id="t1", content="aaa")
        ch_b = Chunk(chunk_id="shared_cid", doc_id="doc_b", tenant_id="t1", content="bbb")
        await sq.upsert_document(doc_a, [ch_a])
        await sq.upsert_document(doc_b, [])
        with pytest.raises(ValueError, match="Cross-document chunk_id collision"):
            await sq.upsert_chunks([ch_b])
        sq.close()

        mem = InMemoryKnowledgeStore()
        ch_a2 = Chunk(chunk_id="cid_2", doc_id="doc_a", tenant_id="t1", content="aaa2")
        await mem.upsert_document(doc_a, [ch_a, ch_a2])
        await mem.upsert_chunks([ch_a.model_copy(update={"content": "aaa_updated"})])
        assert len(mem._chunks[("t1", "doc_a")]) == 2
        with pytest.raises(ValueError, match="Cross-document chunk_id collision"):
            await mem.upsert_chunks([ch_b])
    finally:
        await container.shutdown()


@pytest.mark.unit
@pytest.mark.asyncio
async def test_p0_14_openai_compat_tool_calls_citations_cache_and_dim_guard() -> None:
    captured_payloads: list[dict[str, object]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_payloads.append(body)
        if request.url.path.endswith("/chat/completions"):
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": 'Answer [doc_1#c_1: "exact verbatim quote"]',
                            },
                            "finish_reason": "length",
                        }
                    ],
                    "usage": {"prompt_tokens": 50, "completion_tokens": 10},
                },
            )
        if request.url.path.endswith("/embeddings"):
            return httpx.Response(200, json={"data": [{"index": 0, "embedding": [0.1, 0.2]}]})
        return httpx.Response(404)

    transport = httpx.MockTransport(_handler)
    cfg = OpenAICompatibleConfig(base_url="https://llm.local/v1", api_key="k", model="gpt-4o-mini")
    model = OpenAICompatibleRAGModel(cfg, transport=transport)
    req = LLMRequest(
        model_id="gpt-4o-mini",
        messages=[
            Message(role="user", content="hi"),
            Message(
                role="assistant",
                content="",
                tool_calls=[ToolCall(call_id="tc_1", name="kb_search", arguments={"query": "x"})],
            ),
            Message(role="tool", content="result", tool_call_id="tc_1", tool_name="kb_search"),
        ],
        tools=[
            ToolDefinition(name="kb_search", description="search", input_schema={"type": "object"}),
            ToolDefinition(name="kb_grep", description="grep", input_schema={"type": "object"}),
        ],
        allowed_tools=["kb_search"],
        prompt_cache_key="meowrag:v1:t1",
    )
    resp = await model.generate(req)
    assert resp.status == "incomplete"
    assert len(resp.citations) == 1
    assert resp.citations[0].doc_id == "doc_1"
    # Assistant tool_calls serialized + wire_tools kept byte-stable (both tools sent!) + prompt_cache_key forwarded
    sent = captured_payloads[0]
    msgs = sent["messages"]
    assert isinstance(msgs, list)
    assert "tool_calls" in msgs[1]
    assert len(sent["tools"]) == 2  # type: ignore[arg-type]
    assert sent["prompt_cache_key"] == "meowrag:v1:t1"

    emb = OpenAICompatibleRAGEmbedding(cfg, dimension=1536, transport=transport)
    with pytest.raises(ValueError, match="EMBEDDING_DIMENSION_MISMATCH"):
        await emb.embed(["hello"], role="query")
    assert emb.dimension == 1536


@pytest.mark.regression
@pytest.mark.asyncio
async def test_p0_15_mcp_continuation_token_entropy_and_tenant_binding() -> None:
    class SlowLLM(MockLLMProvider):
        async def generate(self, request: LLMRequest) -> LLMResponse:
            await asyncio.sleep(0.08)
            return await super().generate(request)

    container = await ServiceContainer.create_local_offline(llm=SlowLLM(), mcp_chunk_timeout_seconds=0.02)
    mcp = build_mcp_server(container)
    ctx_a = RequestContext(tenant_id="tenant_a", user_id="alice", acl_roles=frozenset({"public"}))
    ctx_b = RequestContext(tenant_id="tenant_b", user_id="bob", acl_roles=frozenset({"public"}))
    try:
        async with Client(mcp) as client:
            with bind_request_context(ctx_a):
                first = await client.call_tool("kb_ask", {"question": "test"})
                assert first.data["status"] == "in_progress"
                tok = first.data["continuation_token"]
                assert len(tok) >= 40  # 256-bit urlsafe token

            # Cross-tenant theft attempt MUST fail
            with bind_request_context(ctx_b), pytest.raises(Exception, match="Unknown, unauthorized, or expired"):
                await client.call_tool("kb_ask", {"question": "steal", "continuation_token": tok})
    finally:
        await container.shutdown()


@pytest.mark.regression
@pytest.mark.asyncio
async def test_p1_regex_pii_killswitch_stream_rerank_and_budget() -> None:
    # RAG-P1-2: ReDoS patterns rejected
    for evil in ["((a)+)+b", "(a|aa)+b", "(a{1,5})+b", ".*.*.*X"]:
        with pytest.raises(UnsafeRegexError):
            validate_safe_regex(evil)

    # RAG-P1-6: Exfiltration image variants blocked
    gate = VerbatimCitationGate()
    for exfil in [
        "![x](//evil.example/a)",
        "![x](<https://evil.example/a>)",
        "![x][ref]",
        '<img src="https://evil.example/a">',
    ]:
        with pytest.raises(Exception, match="Blocked external Markdown image"):
            gate.verify(answer=exfil, citations=[], evidence_pool={}, require_citations=False)

    # RAG-P1-7: Multi-turn PII counter never collides
    pii = DualEndPIIGateway()
    r1 = await pii.redact_for_llm("a 13800138000 b 13900139000")
    r2 = await pii.redact_for_llm("c 13700137000", existing_map=r1.placeholder_map)
    assert "<PHONE_3>" in r2.redacted_text
    assert r2.placeholder_map["<PHONE_2>"] == "13900139000"

    # RAG-P1-8: forget_owner preserves app: memories & non-admin cannot write app:
    mem_store = PersistentMemoryStore(":memory:")
    admin_ctx = RequestContext(tenant_id="t1", user_id="admin_1", acl_roles=frozenset({"public", "admin"}))
    pub_ctx = RequestContext(tenant_id="t1", user_id="pub_1", acl_roles=frozenset({"public"}))
    with pytest.raises(Exception, match="Admin role required"):
        await mem_store.upsert_memory(pub_ctx, scope="app:", key="k", content="Tenant wide rule")
    await mem_store.upsert_memory(admin_ctx, scope="app:", key="k", content="Tenant wide rule")
    await mem_store.upsert_memory(admin_ctx, scope="user:", key="p", content="Personal preference")
    await mem_store.forget_owner(admin_ctx)
    remaining = await mem_store.query_memories(admin_ctx, scopes=("app:", "user:"))
    assert len(remaining) == 1 and remaining[0].scope == "app:"
    mem_store.close()

    # RAG-P1-13: NaN pre_boost_score cannot bypass score floor
    ch = Chunk(chunk_id="c1", doc_id="d1", tenant_id="t1", content="hello", metadata={"pre_boost_score": float("nan")})
    ev = RetrievedEvidence(chunk=ch, score=0.95)
    assert SixStepRerankPipeline._effective_floor_score(ev) == 0.0

    # RAG-P1-14: CancelledError locks budget fail-closed
    class CancelProvider:
        model_id = "m1"

        async def generate(self, request: LLMRequest) -> LLMResponse:
            raise asyncio.CancelledError()

    budget = RunBudgetController()
    with pytest.raises(asyncio.CancelledError):
        await budget.execute_guarded(CancelProvider(), LLMRequest(model_id="m1", messages=[Message(role="user", content="hi")]))
    assert budget.is_blocked is True
    assert budget.block_reason == "cancelled_fail_closed"

    # RAG-P1-10 & P1-11: KillSwitch shed_lanes / tool_shedding / readyz 503 / stream X-Meow-Run-Id
    container = await ServiceContainer.create_local_offline()
    app = create_app(container)
    admin_tok = issue_dev_jwt(tenant_id="t1", user_id="adm", acl_roles=["public", "admin"])
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as client:
            ks1 = await client.post(
                "/v1/admin/kill-switch",
                json={"level": "tool_shedding", "shed_lanes": ["kb_grep"], "updated_by": "console_ops"},
                headers={"Authorization": f"Bearer {admin_tok}"},
            )
            assert ks1.status_code == 200
            assert ks1.json()["kill_switch_active"] is False
            assert "kb_grep" in ks1.json()["shedded_tools"]
            assert (await client.get("/readyz")).status_code == 200

            ks2 = await client.post(
                "/v1/admin/kill-switch",
                json={"level": "global_kill", "reason": "incident"},
                headers={"Authorization": f"Bearer {admin_tok}"},
            )
            assert ks2.status_code == 200
            assert (await client.get("/readyz")).status_code == 503

            # Stream returns X-Meow-Run-Id and emits safe event: error under GLOBAL_KILL instead of crashing ASGI
            stream_resp = await client.post(
                "/v1/query/stream",
                json={"question": "test"},
                headers={"Authorization": f"Bearer {admin_tok}"},
            )
            assert stream_resp.status_code == 200
            assert stream_resp.headers.get("X-Meow-Run-Id")
            assert "event: error" in stream_resp.text
    finally:
        await container.shutdown()
