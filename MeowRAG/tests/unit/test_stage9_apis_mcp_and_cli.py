"""Stage 9 (Phase 9A-9C) offline unit & HTTP security tests:
- Phase 9A: Pure retrieval (/v1/retrieval, /retrieval), document exploration (/v1/documents/{id},
  /outline, /content, /grep), and tabular/FAQ ingestion (/v1/tabular/ingest) with tenant/ACL isolation.
- Phase 9B: Atomic RAG capability APIs (/v1/parse, /v1/chunk, /v1/rerank, /v1/verify, /v1/sql/query,
  /v1/graph/global-search), enable_atomic_apis toggle, and conditional MCP tools (kb_sql_query, kb_graph_global).
- Phase 9C: CLI subcommands (ingest, query --search-only, doctor, export-training) and serve/mcp-stdio flags.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from meowrag.cli import build_parser
from meowrag.cli import main as cli_main
from meowrag.domain.context import RequestContext, bind_request_context
from meowrag.domain.models import Document
from meowrag.observability.flywheel import FeedbackStore, RunTraceRecord
from meowrag.transports.app import create_app
from meowrag.transports.auth import issue_dev_jwt
from meowrag.transports.container import ServiceContainer
from meowrag.transports.mcp.server import build_mcp_server

TEST_SECRET = "stage9-test-jwt-secret-minimum-32-bytes!!"


def _auth_header(
    *,
    tenant_id: str = "tenant_a",
    user_id: str = "u1",
    roles: list[str] | None = None,
) -> dict[str, str]:
    tok = issue_dev_jwt(
        tenant_id=tenant_id,
        user_id=user_id,
        acl_roles=roles or ["public"],
        secret=TEST_SECRET,
    )
    return {"Authorization": f"Bearer {tok}"}


@pytest.mark.unit
async def test_phase9a_retrieval_doc_exploration_and_tabular_ingest() -> None:
    docs = [
        Document(
            doc_id="doc_ops",
            tenant_id="tenant_a",
            title="Operations Handbook",
            category="ops",
            content=(
                "# Operations Handbook\n\n"
                "## Fault Codes\n"
                "ERR-SYS-402 表示总线欠压告警，请立即检查 24V 供电模块并联系值班电话 13812345678。\n\n"
                "## Maintenance\n"
                "每季度执行一次控制器固件巡检。\n"
            ),
            acl_roles=frozenset({"public"}),
        ),
        Document(
            doc_id="doc_secret",
            tenant_id="tenant_a",
            title="Restricted Spec",
            category="ops",
            content="# Restricted\n内部机密口令 SECRET-999。\n",
            acl_roles=frozenset({"admin"}),
        ),
        Document(
            doc_id="doc_other_tenant",
            tenant_id="tenant_b",
            title="Other Tenant Handbook",
            category="ops",
            content="# Other\nERR-SYS-402 另一租户专属内容。\n",
            acl_roles=frozenset({"public"}),
        ),
    ]
    container = await ServiceContainer.create_local_offline(initial_documents=docs)
    app = create_app(container, jwt_secret=TEST_SECRET)
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        pub_h = _auth_header(tenant_id="tenant_a", user_id="guest", roles=["public"])
        writer_h = _auth_header(tenant_id="tenant_a", user_id="editor1", roles=["writer", "public"])
        admin_h = _auth_header(tenant_id="tenant_a", user_id="adm1", roles=["admin", "public"])

        # Unauthenticated request rejected fail-closed
        assert (await client.post("/v1/retrieval", json={"query": "ERR-SYS-402"})).status_code == 401

        # 1. Pure retrieval (/v1/retrieval) respects tenant + ACL + PII redaction
        r_ret = await client.post(
            "/v1/retrieval",
            headers=pub_h,
            json={"query": "ERR-SYS-402 欠压", "top_k": 5, "include_ledger": True},
        )
        assert r_ret.status_code == 200
        body = r_ret.json()
        assert body["count"] >= 1
        assert body["items"][0]["doc_id"] == "doc_ops"
        assert "13812345678" not in body["items"][0]["content"]
        assert all(i["doc_id"] not in ("doc_secret", "doc_other_tenant") for i in body["items"])
        assert "retrieval_ledger" in body

        # 2. Standard External Knowledge API (/retrieval)
        r_ext = await client.post(
            "/retrieval",
            headers=pub_h,
            json={
                "knowledge_id": "ops",
                "query": "ERR-SYS-402",
                "retrieval_setting": {"top_k": 3, "score_threshold": 0.0},
            },
        )
        assert r_ext.status_code == 200
        recs = r_ext.json()["records"]
        assert len(recs) >= 1 and recs[0]["metadata"]["doc_id"] == "doc_ops"

        # 3. Document exploration endpoints (/v1/documents/{id}, /outline, /content, /grep)
        assert (await client.get("/v1/documents/doc_secret", headers=pub_h)).status_code == 404
        assert (await client.get("/v1/documents/doc_other_tenant", headers=pub_h)).status_code == 404

        r_doc = await client.get("/v1/documents/doc_ops", headers=pub_h)
        assert r_doc.status_code == 200 and r_doc.json()["doc_id"] == "doc_ops"
        assert "13812345678" not in r_doc.json()["preview"]

        r_out = await client.get("/v1/documents/doc_ops/outline", headers=pub_h)
        assert r_out.status_code == 200
        headings = [h["heading"] for h in r_out.json()["headings"]]
        assert "Fault Codes" in headings and "Maintenance" in headings

        r_cnt = await client.get("/v1/documents/doc_ops/content?start_line=1&end_line=6", headers=pub_h)
        assert r_cnt.status_code == 200 and "ERR-SYS-402" in r_cnt.json()["content"]
        assert "13812345678" not in r_cnt.json()["content"]

        r_grep = await client.post(
            "/v1/documents/grep",
            headers=pub_h,
            json={"pattern": "ERR-SYS-402", "limit": 10},
        )
        assert r_grep.status_code == 200
        assert r_grep.json()["count"] == 1
        assert r_grep.json()["matches"][0]["doc_id"] == "doc_ops"

        # 4. Tabular / FAQ ingest endpoint (/v1/tabular/ingest)
        csv_faq = "question,answer,region\n如何重置控制器？,长按面板 RESET 键 5 秒完成重启。,华东\n"
        r_faq = await client.post(
            "/v1/tabular/ingest",
            headers=writer_h,
            json={
                "doc_id": "faq_ctrl",
                "title": "Controller FAQ",
                "mode": "faq",
                "csv_text": csv_faq,
                "acl_roles": ["public"],
            },
        )
        assert r_faq.status_code == 202
        assert r_faq.json()["row_count"] == 1 and r_faq.json()["faq_cached_count"] == 1

        # Non-admin CANNOT register SQL catalog tables (403)
        r_denied_sql = await client.post(
            "/v1/tabular/ingest",
            headers=writer_h,
            json={
                "doc_id": "cat_parts",
                "title": "Parts Catalog",
                "mode": "catalog",
                "rows": [{"sku": "SKU-900", "price": 120.5}],
                "sql_table_name": "parts_catalog",
            },
        )
        assert r_denied_sql.status_code == 403

        # Admin CAN register SQL catalog table and query it via /v1/sql/query
        r_cat = await client.post(
            "/v1/tabular/ingest",
            headers=admin_h,
            json={
                "doc_id": "cat_parts",
                "title": "Parts Catalog",
                "mode": "catalog",
                "rows": [{"sku": "SKU-900", "price": 120.5}],
                "sql_table_name": "parts_catalog",
            },
        )
        assert r_cat.status_code == 202 and r_cat.json()["sql_table_registered"] is True

        r_sql = await client.post(
            "/v1/sql/query",
            headers=pub_h,
            json={"sql": "SELECT sku, price FROM parts_catalog LIMIT 10"},
        )
        assert r_sql.status_code == 200
        assert r_sql.json()["rows"] == [{"sku": "SKU-900", "price": 120.5}]

        # Cross-tenant sees 0 rows on the same table!
        other_h = _auth_header(tenant_id="tenant_b", user_id="u_b", roles=["public"])
        r_sql_b = await client.post(
            "/v1/sql/query",
            headers=other_h,
            json={"sql": "SELECT sku, price FROM parts_catalog LIMIT 10"},
        )
        assert r_sql_b.status_code == 200 and r_sql_b.json()["rows"] == []

    await container.shutdown()


@pytest.mark.unit
async def test_phase9b_atomic_apis_toggle_and_conditional_mcp_tools() -> None:
    docs = [
        Document(
            doc_id="doc_topo",
            tenant_id="tenant_a",
            title="Topology",
            category="ops",
            content="核心控制器 CTL-02 通过 PROTO-CAN 连接传感器 ERR-SYS-402 与 MOD-A1。",
            acl_roles=frozenset({"public"}),
        )
    ]
    container = await ServiceContainer.create_local_offline(
        initial_documents=docs,
        initial_sku_rows=[
            {
                "tenant_id": "tenant_a",
                "sku": "SKU-100",
                "name": "Controller Module",
                "category": "hardware",
                "list_price_cny": 880.0,
                "stock_qty": 12,
                "warranty_years": 3,
            }
        ],
        aux_retriever="graph_rag",
    )
    app = create_app(container, jwt_secret=TEST_SECRET, max_upload_bytes=1024)
    transport = httpx.ASGITransport(app=app)
    h = _auth_header(tenant_id="tenant_a", user_id="u1", roles=["public"])

    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. /v1/parse (HTML cleaning + 413 cap)
        html_bytes = "<html><body><h1>Spec</h1><p>Voltage is 24V.\u200b</p></body></html>".encode("utf-8")
        r_parse = await client.post(
            "/v1/parse",
            headers=h,
            files={"file": ("spec.html", html_bytes, "text/html")},
            data={"clean": "true"},
        )
        assert r_parse.status_code == 200
        assert "# Spec" in r_parse.json()["markdown"]
        assert "\u200b" not in r_parse.json()["markdown"]

        r_big = await client.post(
            "/v1/parse",
            headers=h,
            files={"file": ("big.txt", b"A" * 2048, "text/plain")},
        )
        assert r_big.status_code == 413

        # 2. /v1/chunk across strategies
        r_chunk = await client.post(
            "/v1/chunk",
            headers=h,
            json={
                "doc_id": "d_chunk",
                "title": "Guide",
                "content": "# Section A\n第一段说明系统配置。\n\n## Section B\n第二段说明验收标准。",
                "strategy": "parent_child",
                "max_tokens": 256,
            },
        )
        assert r_chunk.status_code == 200 and r_chunk.json()["count"] >= 1

        # 3. /v1/rerank
        r_rr = await client.post(
            "/v1/rerank",
            headers=h,
            json={
                "query": "CTL-02 电压异常",
                "documents": [
                    {"id": "c1", "content": "行政食堂菜单更新通知。", "score": 0.6},
                    {"id": "c2", "content": "核心控制器 CTL-02 电压异常排查步骤。", "score": 0.7},
                ],
                "top_k": 2,
            },
        )
        assert r_rr.status_code == 200 and r_rr.json()["count"] == 2

        # 4. /v1/verify (pass + forged quote reject + NLI numeric contradiction reject)
        r_ok = await client.post(
            "/v1/verify",
            headers=h,
            json={
                "question": "CTL-02 欠压阈值是多少？",
                "answer": "核心控制器 CTL-02 欠压阈值为 21V。",
                "citations": [
                    {
                        "doc_id": "d1",
                        "chunk_id": "d1::c1",
                        "verbatim_quote": "核心控制器 CTL-02 欠压阈值为 21V",
                    }
                ],
                "evidence": [
                    {
                        "doc_id": "d1",
                        "chunk_id": "d1::c1",
                        "content": "核心控制器 CTL-02 欠压阈值为 21V，低于该值触发保护。",
                    }
                ],
                "run_nli": True,
                "run_self_rag": True,
            },
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["verified"] is True
        assert r_ok.json()["self_rag"]["overall_pass"] is True

        r_bad = await client.post(
            "/v1/verify",
            headers=h,
            json={
                "question": "保修几年？",
                "answer": "保修 10 年。",
                "citations": [{"doc_id": "d1", "chunk_id": "d1::c1", "verbatim_quote": "标准质保 3 年"}],
                "evidence": [{"doc_id": "d1", "chunk_id": "d1::c1", "content": "标准质保 3 年。"}],
                "run_nli": True,
            },
        )
        assert r_bad.status_code == 200 and r_bad.json()["verified"] is False

        # 5. /v1/sql/query guard rejects dangerous SQL (400)
        r_sql_bad = await client.post(
            "/v1/sql/query",
            headers=h,
            json={"sql": "SELECT * FROM sku_catalog LIMIT 5"},
        )
        assert r_sql_bad.status_code == 400

        # 6. /v1/graph/global-search returns GraphRAG communities
        r_graph = await client.post(
            "/v1/graph/global-search",
            headers=h,
            json={"query": "CTL-02", "top_k": 3},
        )
        assert r_graph.status_code == 200 and r_graph.json()["count"] >= 1

    # 7. enable_atomic_apis=False hides atomic endpoints cleanly (404)
    app_no_atomic = create_app(container, jwt_secret=TEST_SECRET, enable_atomic_apis=False)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_no_atomic), base_url="http://testserver"
    ) as client_off:
        assert (
            await client_off.post(
                "/v1/chunk",
                headers=h,
                json={"content": "hello"},
            )
        ).status_code == 404

    # 8. Conditional MCP tools (kb_sql_query & kb_graph_global) registered and functional
    mcp = build_mcp_server(container)
    tools = await mcp.list_tools()
    tool_names = {t.name for t in tools}
    assert {"kb_search", "kb_outline", "kb_fetch", "kb_grep", "kb_ask", "kb_sql_query", "kb_graph_global"}.issubset(
        tool_names
    )
    ctx = RequestContext(tenant_id="tenant_a", user_id="u1", acl_roles=frozenset({"public"}))
    with bind_request_context(ctx):
        sql_res = await mcp.call_tool("kb_sql_query", {"sql": "SELECT sku, stock_qty FROM sku_catalog LIMIT 5"})
        sql_txt = str(getattr(sql_res, "content", sql_res))
        assert "SKU-100" in sql_txt
        g_res = await mcp.call_tool("kb_graph_global", {"query": "CTL-02", "top_k": 3})
        g_txt = str(getattr(g_res, "content", g_res))
        assert "CTL-02" in g_txt

    await container.shutdown()


@pytest.mark.unit
def test_phase9c_cli_ingest_query_doctor_export_and_flags(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Verify serve & mcp-stdio accept --ontology-url and --aux-retriever
    parser = build_parser()
    ns_serve = parser.parse_args(
        ["serve", "--ontology-url", "http://127.0.0.1:8050", "--aux-retriever", "graph_rag"]
    )
    assert ns_serve.ontology_url == "http://127.0.0.1:8050"
    assert ns_serve.aux_retriever == "graph_rag"
    ns_mcp = parser.parse_args(
        ["mcp-stdio", "--ontology-url", "http://127.0.0.1:8050", "--aux-retriever", "page_index"]
    )
    assert ns_mcp.ontology_url == "http://127.0.0.1:8050" and ns_mcp.aux_retriever == "page_index"

    db_path = tmp_path / "cli_kb.db"
    src_dir = tmp_path / "corpus"
    src_dir.mkdir()
    (src_dir / "policy.md").write_text(
        "# Warranty Policy\n标准模块提供 3 年质保，故障码 ERR-CLI-77 请先断电重启。\n",
        encoding="utf-8",
    )

    # 1. meowrag ingest (directory)
    cli_main(["ingest", "--path", str(src_dir), "--sqlite-path", str(db_path), "--category", "policy"])
    ingest_out: dict[str, Any] = json.loads(capsys.readouterr().out)
    assert ingest_out["indexed"] == 1 and ingest_out["failed"] == 0

    # 2. meowrag query --search-only
    cli_main(["query", "ERR-CLI-77 质保", "--sqlite-path", str(db_path), "--search-only", "--top-k", "3"])
    q_out: dict[str, Any] = json.loads(capsys.readouterr().out)
    assert q_out["mode"] == "search_only" and q_out["count"] >= 1
    assert "ERR-CLI-77" in q_out["items"][0]["content"]

    # 3. meowrag doctor
    cli_main(["doctor", "--sqlite-path", str(db_path)])
    doc_out: dict[str, Any] = json.loads(capsys.readouterr().out)
    assert doc_out["healthy"] is True
    assert {c["name"] for c in doc_out["checks"]} >= {"embedding_ping", "vector_provenance", "storage"}

    # 4. meowrag export-training (search_r1 from SQLite run traces + raft from JSONL)
    fb = FeedbackStore(db_path)
    fb.record_run_trace(
        RunTraceRecord(
            run_id="run_cli_1",
            tenant_id="tenant_default",
            user_id="u1",
            question="ERR-CLI-77 处理步骤",
            refused=False,
            citation_count=1,
            citation_verified=True,
            retrieval_ledger={"plan": {"sub_queries": ["ERR-CLI-77"]}, "reranked": [{"doc_id": "policy", "chunk_id": "c1", "score": 0.9}]},
        )
    )
    fb.close()

    sr1_out = tmp_path / "search_r1.jsonl"
    cli_main(["export-training", "--mode", "search_r1", "--sqlite-path", str(db_path), "--output", str(sr1_out)])
    exp1 = json.loads(capsys.readouterr().out)
    assert exp1["count"] == 1
    assert "<search>ERR-CLI-77</search>" in sr1_out.read_text(encoding="utf-8")

    raft_in = tmp_path / "raft_in.jsonl"
    raft_in.write_text(
        json.dumps(
            {
                "question": "标准模块质保几年？",
                "oracle_doc_id": "policy",
                "oracle_chunk_id": "policy::c1",
                "oracle_passage": "标准模块提供 3 年质保。",
                "distractor_passages": ["常规机柜额定输入电压为 220V。"],
                "answer": "3 年",
                "verbatim_quote": "标准模块提供 3 年质保",
            },
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    raft_out = tmp_path / "raft_out.jsonl"
    cli_main(
        [
            "export-training",
            "--mode",
            "raft",
            "--input-jsonl",
            str(raft_in),
            "--output",
            str(raft_out),
            "--oracle-prob",
            "1.0",
        ]
    )
    exp2 = json.loads(capsys.readouterr().out)
    assert exp2["count"] == 1
    assert "##begin_quote##" in raft_out.read_text(encoding="utf-8")
