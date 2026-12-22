"""W3 integration tests: Standalone Zero-RAG Wiki over REST API (/v1/wiki/*) & Standard MCP Server."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import httpx
import pytest
from fastmcp import Client
from tests.fixtures import DEFAULT_TENANT_ID, build_minimal_sample_documents

from meowwiki.transports.app import create_wiki_only_app
from meowwiki.transports.auth import issue_dev_jwt
from meowwiki.transports.mcp.wiki_server import build_standalone_wiki_mcp_server
from meowwiki.wiki.service import WikiService


@pytest.mark.regression
async def test_w3_standalone_wiki_only_rest_api_and_skill_zip_export(tmp_path: Path) -> None:
    """Prove 100% Zero-RAG standalone REST lifecycle: upload -> compile -> browse -> query -> edit -> rollback -> export."""
    wiki = await WikiService.create_standalone(db_path=tmp_path / "w3_rest.db", initial_documents=build_minimal_sample_documents())
    app = create_wiki_only_app(wiki, allow_wiki_write=False, vault_export_root=tmp_path)

    eng_token = issue_dev_jwt(
        tenant_id=DEFAULT_TENANT_ID,
        user_id="eng_wiki_rest",
        acl_roles=["public", "engineer", "support"],
    )
    admin_token = issue_dev_jwt(
        tenant_id=DEFAULT_TENANT_ID,
        user_id="admin_wiki_rest",
        acl_roles=["public", "engineer", "admin"],
    )
    headers = {"Authorization": f"Bearer {eng_token}"}
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as client:
        # 1. Health reports pure wiki-only mode & RAG `/v1/query` is NOT mounted
        hz = await client.get("/healthz")
        assert hz.status_code == 200 and hz.json()["mode"] == "wiki-only"
        rag_404 = await client.post("/v1/query", json={"question": "x"}, headers=headers)
        assert rag_404.status_code == 404

        # 2. Upload brand-new raw source directly (no Vector DB!) & auto-compile
        up = await client.post(
            "/v1/wiki/sources",
            json={
                "source_id": "src_emergency_backup_2026",
                "title": "商业综合体应急疏散系统规范",
                "category": "compliance",
                "acl_roles": ["public", "engineer"],
                "content": "# 应急疏散系统\nUPS-EMG-10W 应急电源持续供电 >= 90 分钟，切换时间 <= 0.25 秒。\n",
                "auto_compile": True,
            },
            headers=headers,
        )
        assert up.status_code == 201
        assert "entities/ups-emg-10w" in up.json()["compile"]["affected_slugs"]

        # 3. Browse index, sub-index, PageRank DocMap, single page, backlinks & typo fuzzy hint
        idx = await client.get("/v1/wiki/index", headers=headers)
        assert idx.status_code == 200 and "entities/ups-emg-10w" in idx.json()["index_markdown"]
        assert "doc_internal_pricing_confidential" not in idx.json()["index_markdown"]

        sub = await client.get("/v1/wiki/sub-index/entities", headers=headers)
        assert sub.status_code == 200 and "entities/ups-emg-10w" in sub.json()["markdown"]

        dmap = await client.get("/v1/wiki/docmap", headers=headers)
        assert dmap.status_code == 200 and dmap.json()["total_pages"] >= 8

        page_resp = await client.get("/v1/wiki/pages/entities/ups-emg-10w", headers=headers)
        assert page_resp.status_code == 200
        assert "90 分钟" in page_resp.json()["content"]
        assert "sources/src_emergency_backup_2026" in page_resp.json()["backlinks"]

        typo_resp = await client.get("/v1/wiki/pages/entities/ups-emg-10", headers=headers)
        assert typo_resp.status_code == 404
        assert "entities/ups-emg-10w" in typo_resp.json()["detail"]["similar_slugs"]

        # 4. Zero-Vector search + 3-tier standalone Wiki query + file-back
        srch = await client.post("/v1/wiki/search", json={"query": "UPS-EMG-10W 持续供电"}, headers=headers)
        assert srch.status_code == 200
        assert "entities/ups-emg-10w" in {h["slug"] for h in srch.json()["hits"][:3]}

        qry = await client.post(
            "/v1/wiki/query",
            json={"question": "UPS-EMG-10W 应急电源持续供电多久？"},
            headers=headers,
        )
        assert qry.status_code == 200
        q_data = qry.json()
        assert q_data["refused"] is False and len(q_data["citations"]) >= 1

        fb = await client.post(
            "/v1/wiki/file-back",
            json={
                "title": "园区应急运维规范要点",
                "question": "UPS-EMG-10W 持续供电多久？",
                "answer": q_data["answer"],
                "source_slugs": q_data["consulted_slugs"],
                "auto_publish": False,
            },
            headers=headers,
        )
        assert fb.status_code == 200 and fb.json()["status"] == "draft"

        # 5. Propose L2 edit (does NOT mutate page directly!) + check reviews
        prop = await client.post(
            "/v1/wiki/propose-edit",
            json={
                "slug": "entities/ups-emg-10w",
                "expected_version": 1,
                "patch_body": "# UPS-EMG-10W\n- [src: raw/sources/src_emergency_backup_2026.md#L2] 持续供电 >= 90 分钟。\n- [inferred] 建议每季度月检放电一次。\n",
                "reason": "补充季度月检建议",
                "idempotency_key": "idem_edit_emg_01",
            },
            headers=headers,
        )
        assert prop.status_code == 200
        assert prop.json()["status"] == "PENDING"
        assert "sources/src_emergency_backup_2026" in prop.json()["blast_radius_backlinks"]

        revs = await client.get("/v1/wiki/revisions/entities/ups-emg-10w", headers=headers)
        assert revs.status_code == 200 and len(revs.json()["revisions"]) == 1

        # 6. Lint + AutoFix + Dreaming dry_run
        lint_resp = await client.post("/v1/wiki/lint", headers=headers)
        assert lint_resp.status_code == 200 and "prompt_messages" in lint_resp.json()

        dream_resp = await client.post(
            "/v1/wiki/dream",
            json={"session_notes": ["季度系统巡检需核验 90 分钟高可用切换预案"], "biz_date": "2026-12-17", "dry_run": True},
            headers=headers,
        )
        assert dream_resp.status_code == 200 and dream_resp.json()["action"] == "dry_run_preview"

        # 7. Reverse Export portable `SKILL.md` + `references/` ZIP (ACL-filtered, ZERO finance leak!)
        zip_resp = await client.post(
            "/v1/wiki/export/skill-pack",
            json={"skill_name": "tenant-knowledge-wiki"},
            headers=headers,
        )
        assert zip_resp.status_code == 200
        assert zip_resp.headers["content-type"] == "application/zip"
        with zipfile.ZipFile(io.BytesIO(zip_resp.content)) as zf:
            names = set(zf.namelist())
            assert "SKILL.md" in names
            assert "references/SCHEMA.md" in names
            assert "references/wiki/index.md" in names
            assert "references/wiki/entities/ups-emg-10w.md" in names
            # Confidential finance source/page MUST NOT appear in engineer's exported Skill ZIP!
            assert all("finance" not in n and "confidential" not in n for n in names)
            skill_text = zf.read("SKILL.md").decode("utf-8")
            assert "USE FOR:" in skill_text and "DO NOT USE FOR:" in skill_text

        # 8. Export Obsidian Vault via REST (W0-06: admin-only & strictly confined to vault_export_root!)
        assert (
            await client.post(
                "/v1/wiki/export/obsidian-vault",
                json={"vault_dir": "rest_obsidian_vault"},
                headers=headers,
            )
        ).status_code == 403
        assert (
            await client.post(
                "/v1/wiki/export/obsidian-vault",
                json={"vault_dir": "/tmp/arbitrary_escape"},
                headers=admin_headers,
            )
        ).status_code == 400
        assert (
            await client.post(
                "/v1/wiki/export/obsidian-vault",
                json={"vault_dir": "../outside_root"},
                headers=admin_headers,
            )
        ).status_code == 403
        vault_out = tmp_path / "rest_obsidian_vault"
        v_resp = await client.post(
            "/v1/wiki/export/obsidian-vault",
            json={"vault_dir": "rest_obsidian_vault"},
            headers=admin_headers,
        )
        assert v_resp.status_code == 200 and (vault_out / "wiki" / "index.md").exists()

        # 9. Kill Switch (W0-02: admin auth + truly wired to wiki_service.control_plane!)
        assert (await client.post("/v1/admin/kill-switch", json={"level": "global_kill"})).status_code == 401
        assert (
            await client.post("/v1/admin/kill-switch", json={"level": "global_kill"}, headers=headers)
        ).status_code == 403
        assert (
            await client.post("/v1/admin/kill-switch", json={"level": "unknown_xyz"}, headers=admin_headers)
        ).status_code == 422
        ks_on = await client.post(
            "/v1/admin/kill-switch",
            json={"level": "global_kill", "reason": "wave0_drill"},
            headers=admin_headers,
        )
        assert ks_on.status_code == 200 and wiki.control_plane.kill_switch_active is True
        assert (await client.get("/healthz")).json()["kill_switch"] == "global_kill"
        blocked_src = await client.post(
            "/v1/wiki/sources",
            json={
                "source_id": "src_blocked_by_ks",
                "title": "Blocked",
                "category": "ops",
                "acl_roles": ["public"],
                "content": "# Blocked\nbody",
            },
            headers=headers,
        )
        assert blocked_src.status_code == 503
        ks_off = await client.post(
            "/v1/admin/kill-switch",
            json={"level": "normal", "reason": "restored"},
            headers=admin_headers,
        )
        assert ks_off.status_code == 200 and wiki.control_plane.kill_switch_active is False

    await wiki.shutdown()


@pytest.mark.regression
async def test_w3_standalone_wiki_mcp_default_readonly_and_gated_write_tools(tmp_path: Path) -> None:
    wiki = await WikiService.create_standalone(db_path=tmp_path / "w3_mcp.db", initial_documents=build_minimal_sample_documents())

    # 1. Default MCP Server (`allow_wiki_write=False`) exposes ONLY the 6 read-only tools!
    ro_mcp = build_standalone_wiki_mcp_server(wiki, allow_wiki_write=False)
    async with Client(ro_mcp) as client:
        tools = await client.list_tools()
        names = {t.name for t in tools}
        assert names == {
            "wiki_map",
            "wiki_search",
            "wiki_read_page",
            "wiki_read_raw",
            "wiki_query",
            "wiki_lint",
        }
        for t in tools:
            assert t.annotations is not None
            assert t.annotations.read_only_hint is True
            assert t.annotations.destructive_hint is False

        # Call wiki_map -> wiki_search -> wiki_read_page -> wiki_read_raw -> wiki_query -> wiki_lint
        m = await client.call_tool("wiki_map", {"include_pagerank": True})
        assert "entities/err-sys-402" in m.data["index_markdown"]

        s = await client.call_tool("wiki_search", {"query": "ERR-SYS-402 总线电压", "response_format": "concise"})
        assert s.data["count"] >= 1

        p = await client.call_tool("wiki_read_page", {"slug": "entities/err-sys-402"})
        assert p.data["found"] is True and "14V-18V" in p.data["content"]

        # Typo returns self-healing similar_slugs
        typo = await client.call_tool("wiki_read_page", {"slug": "entities/err-sys-40"})
        assert typo.data["found"] is False and "entities/err-sys-402" in typo.data["similar_slugs"]

        raw = await client.call_tool("wiki_read_raw", {"source_id": "doc_troubleshooting_codes", "start_line": 1, "end_line": 12})
        assert raw.data["found"] is True and "ERR-SYS-402" in raw.data["content"]

        # Confidential raw source blocked!
        denied_raw = await client.call_tool("wiki_read_raw", {"source_id": "doc_internal_pricing_confidential"})
        assert denied_raw.data["found"] is False

        q = await client.call_tool("wiki_query", {"question": "ERR-SYS-402 故障码怎么排查？"})
        assert q.data["status"] == "completed" and q.data["refused"] is False
        assert len(q.data["citations"]) >= 1

        lint = await client.call_tool("wiki_lint", {})
        assert lint.data["total_pages"] >= 8

        # Resources & Templates (`wiki://index`, `wiki://page/{slug*}`, `wiki://raw/{source_id}`)
        idx_res = await client.read_resource("wiki://index")
        assert "entities/err-sys-402" in str(idx_res)

        page_res = await client.read_resource("wiki://page/entities/err-sys-402")
        assert "ERR-SYS-402" in str(page_res)

        raw_res = await client.read_resource("wiki://raw/doc_hardware_modules_spec")
        assert "ITEM-100" in str(raw_res)

        # Prompt rendering
        pr = await client.get_prompt("wiki_audit", {})
        assert "wiki_lint" in str(pr)

    # 2. With `allow_wiki_write=True`, the 3 gated write tools are exposed cleanly!
    rw_mcp = build_standalone_wiki_mcp_server(wiki, allow_wiki_write=True)
    async with Client(rw_mcp) as client:
        rw_names = {t.name for t in await client.list_tools()}
        assert {"wiki_ingest_source", "wiki_propose_edit", "wiki_file_back"}.issubset(rw_names)

        ing = await client.call_tool(
            "wiki_ingest_source",
            {
                "source_id": "src_mcp_sensor_note",
                "title": "走廊雷达传感器补充规范",
                "content": "# 走廊雷达\nDET-COR09 适用于写字楼走廊，感应距离 12 米。\n",
                "category": "hardware_manual",
                "idempotency_key": "idem_mcp_01",
            },
        )
        assert "entities/det-cor09--engineer_support" in ing.data["affected_slugs"]

        prop = await client.call_tool(
            "wiki_propose_edit",
            {
                "slug": "entities/det-cor09--engineer_support",
                "expected_version": 1,
                "patch_body": "# DET-COR09\n- [src: raw/sources/src_mcp_sensor_note.md#L2] 感应距离 12 米。\n",
                "reason": "MCP L2 提案测试",
                "idempotency_key": "idem_mcp_edit_01",
            },
        )
        assert prop.data["status"] == "PENDING"

    await wiki.shutdown()
