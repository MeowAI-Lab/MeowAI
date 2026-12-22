"""Track B regression tests covering MeowWiki P0-17..P0-25, Wiki-P1, and Wiki-P2 remediations."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from meowwiki.client.wiki_client import MeowWikiClient
from meowwiki.domain.context import RequestContext
from meowwiki.domain.errors import TenantAccessDeniedError
from meowwiki.integrations.rag_fallback import RemoteRagFallbackClient
from meowwiki.retrieval.explorer import UnsafeRegexError, validate_safe_regex
from meowwiki.transports.app import create_wiki_only_app
from meowwiki.transports.auth import (
    DEFAULT_RESOURCE_AUD,
    BearerAuthVerifier,
    issue_dev_jwt,
)
from meowwiki.transports.mcp.wiki_server import build_standalone_wiki_mcp_server
from meowwiki.wiki.models import (
    RawSource,
    WikiFrontmatter,
    WikiPageRecord,
    WikiSchemaError,
    parse_wiki_markdown,
)
from meowwiki.wiki.service import WikiService

DEFAULT_TENANT_ID = "tenant_default"


@pytest.mark.security
async def test_p0_17_revision_acl_and_saga_rollback_protects_human_locks_and_acl(
    tmp_path: Path,
) -> None:
    """P0-17: list_revisions filters every revision's ACL; rollback requires admin, preserves human locks & ACL."""
    wiki = await WikiService.create_standalone(db_path=tmp_path / "p0_17.db")
    admin_ctx = RequestContext(
        tenant_id=DEFAULT_TENANT_ID,
        user_id="admin1",
        acl_roles=frozenset({"public", "finance", "admin"}),
    )
    pub_ctx = RequestContext(
        tenant_id=DEFAULT_TENANT_ID,
        user_id="pub1",
        acl_roles=frozenset({"public"}),
    )
    app = create_wiki_only_app(wiki, allow_wiki_write=True)
    pub_tok = issue_dev_jwt(
        tenant_id=DEFAULT_TENANT_ID, user_id="pub1", acl_roles=["public"]
    )
    admin_tok = issue_dev_jwt(
        tenant_id=DEFAULT_TENANT_ID,
        user_id="admin1",
        acl_roles=["public", "finance", "admin"],
    )

    try:
        # v1: restricted finance page
        fm_v1 = WikiFrontmatter(
            id="pg_sec_1",
            slug="topics/sec-policy",
            title="Finance Secret",
            type="concept",
            summary="Secret v1",
            tenant_id=DEFAULT_TENANT_ID,
            acl_roles=["finance"],
        )
        p_v1 = WikiPageRecord(
            frontmatter=fm_v1,
            body="# Secret\n- Confidential margin 42%\n",
        )
        await wiki.store.save_page(p_v1, reason="v1", author_id="admin1", caller_ctx=admin_ctx)

        # v2: later opened to public, with a human-locked block
        fm_v2 = fm_v1.model_copy(update={"acl_roles": ["public", "finance"]})
        p_v2 = WikiPageRecord(
            frontmatter=fm_v2,
            body="# Public\n<!-- human-locked: start -->\nDO NOT ERASE\n<!-- human-locked: end -->\n",
        )
        await wiki.store.save_page(p_v2, reason="v2", author_id="admin1", caller_ctx=admin_ctx)

        # Public user MUST NOT see restricted v1 revision!
        pub_revs = await wiki.store.list_revisions(pub_ctx, "topics/sec-policy")
        assert [r.version for r in pub_revs] == [2]

        # Admin sees both revisions
        admin_revs = await wiki.store.list_revisions(admin_ctx, "topics/sec-policy")
        assert [r.version for r in admin_revs] == [2, 1]

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://localhost"
        ) as client:
            # Non-admin rollback -> 403
            r_deny = await client.post(
                "/v1/wiki/revisions/1/rollback",
                json={"slug": "topics/sec-policy"},
                headers={"Authorization": f"Bearer {pub_tok}"},
            )
            assert r_deny.status_code == 403

            # Admin rollback to v1 MUST fail because v1 drops v2's human-locked block!
            r_lock = await client.post(
                "/v1/wiki/revisions/1/rollback",
                json={"slug": "topics/sec-policy"},
                headers={"Authorization": f"Bearer {admin_tok}"},
            )
            assert r_lock.status_code == 400
    finally:
        await wiki.shutdown()


@pytest.mark.security
async def test_p0_18_no_public_acl_downgrade_on_fileback_dream_sessions_and_retract(
    tmp_path: Path,
) -> None:
    """P0-18: file_back, dream, raw/sessions, and retract_source never downgrade restricted ACLs to public."""
    wiki = await WikiService.create_standalone(db_path=tmp_path / "p0_18.db")
    fin_ctx = RequestContext(
        tenant_id=DEFAULT_TENANT_ID,
        user_id="fin_writer",
        acl_roles=frozenset({"finance", "writer"}),
    )
    pub_ctx = RequestContext(
        tenant_id=DEFAULT_TENANT_ID,
        user_id="pub_reader",
        acl_roles=frozenset({"public"}),
    )
    try:
        # 1. file_back by finance-only user must NOT produce public page
        fb = await wiki.query_engine.file_back(
            fin_ctx,
            title="Finance Q&A for 13800138000",
            question="What is margin for 13800138000?",
            answer="Margin is confidential.",
            source_slugs=[],
        )
        fb_page = await wiki.store.get_page(fin_ctx, fb["slug"])
        assert fb_page is not None
        assert "public" not in fb_page.frontmatter.acl_roles
        assert "finance" in fb_page.frontmatter.acl_roles
        # Wiki-P1-5: PII redacted from title and body
        assert "13800138000" not in fb_page.frontmatter.title
        assert "13800138000" not in fb_page.body
        assert await wiki.store.get_page(pub_ctx, fb["slug"]) is None

        # 2. run_nightly_dream by finance-only user must NOT produce public page
        dream = await wiki.dreamer.run_nightly_dream(
            fin_ctx,
            session_notes=["Finance close checklist"],
            biz_date="2026-12-20",
            dry_run=False,
        )
        assert dream["action"] == "draft_pr_created"
        dream_slug = dream.get("proposed_slug") or dream.get("slug") or "syntheses/dream-2026-12-20"
        assert isinstance(dream_slug, str)
        dream_page = await wiki.store.get_page(fin_ctx, dream_slug)
        assert dream_page is not None and "public" not in dream_page.frontmatter.acl_roles
        assert await wiki.store.get_page(pub_ctx, dream_slug) is None

        # 3. retract_source uses surviving contributions only (no union with retracted public source)
        raw_pub = RawSource(
            source_id="src_pub_1",
            tenant_id=DEFAULT_TENANT_ID,
            title="Public Spec",
            rel_path="raw/sources/src_pub_1.md",
            category="spec",
            content="# Spec\nDEV-900 supports 100W.\n",
            acl_roles=frozenset({"public", "finance"}),
        )
        raw_fin = RawSource(
            source_id="src_fin_1",
            tenant_id=DEFAULT_TENANT_ID,
            title="Finance Spec",
            rel_path="raw/sources/src_fin_1.md",
            category="spec",
            content="# Finance\nDEV-900 margin is 35%.\n",
            acl_roles=frozenset({"finance"}),
        )
        both_ctx = RequestContext(
            tenant_id=DEFAULT_TENANT_ID,
            user_id="fin_admin",
            acl_roles=frozenset({"public", "finance", "admin"}),
        )
        await wiki.ingest_engine.ingest_source(both_ctx, raw_pub)
        await wiki.ingest_engine.ingest_source(both_ctx, raw_fin)
        # Retract public source -> restricted finance page remains inaccessible to public
        await wiki.ingest_engine.retract_source(both_ctx, "src_pub_1")
        assert await wiki.store.get_page(pub_ctx, "entities/dev-900--finance") is None
    finally:
        await wiki.shutdown()


@pytest.mark.security
async def test_p0_19_p0_21_write_rbac_and_strict_bool_sessions(tmp_path: Path) -> None:
    """P0-19 & P0-21: Read-only public callers blocked on mutations; StrictBool rejects string 'false'."""
    wiki = await WikiService.create_standalone(db_path=tmp_path / "p0_19.db")
    app = create_wiki_only_app(wiki, allow_wiki_write=True)
    ro_tok = issue_dev_jwt(
        tenant_id=DEFAULT_TENANT_ID, user_id="reader", acl_roles=["public"]
    )
    wr_tok = issue_dev_jwt(
        tenant_id=DEFAULT_TENANT_ID, user_id="writer", acl_roles=["public", "engineer"]
    )
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://localhost"
        ) as client:
            # Read-only caller blocked on source upload -> 403
            r_ro = await client.post(
                "/v1/wiki/sources",
                json={"source_id": "s1", "title": "T", "content": "C", "acl_roles": ["public"]},
                headers={"Authorization": f"Bearer {ro_tok}"},
            )
            assert r_ro.status_code == 403

            # Writer cannot mint roles they don't hold -> 403
            r_esc = await client.post(
                "/v1/wiki/sources",
                json={"source_id": "s2", "title": "T", "content": "C", "acl_roles": ["finance"]},
                headers={"Authorization": f"Bearer {wr_tok}"},
            )
            assert r_esc.status_code == 403

            # P0-21: StrictBool rejects "false" string for verifier_passed / thread_polluted -> 422!
            r_str = await client.post(
                "/v1/wiki/raw/sessions",
                json={
                    "session_id": "sess_str_bypass",
                    "title": "Bypass attempt",
                    "content": "bad",
                    "thread_polluted": "false",
                    "verifier_passed": "false",
                },
                headers={"Authorization": f"Bearer {wr_tok}"},
            )
            assert r_str.status_code == 422
    finally:
        await wiki.shutdown()


@pytest.mark.security
async def test_p0_20_bearer_auth_fails_closed_outside_dev(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P0-20: BearerAuthVerifier refuses to initialize in production without strong secret."""
    monkeypatch.setenv("MEOWWIKI_ENV", "production")
    monkeypatch.delenv("MEOWWIKI_JWT_SECRET", raising=False)
    with pytest.raises(RuntimeError, match="production|secret|fail-closed"):
        BearerAuthVerifier(secret=None, environment="production")


@pytest.mark.security
async def test_p0_22_p0_23_p0_24_fallback_sdk_and_mcp_continuation_idor(
    tmp_path: Path,
) -> None:
    """P0-22 (caller-scoped JWT), P0-23 (SDK propose_edit/commit_proposal), P0-24 (MCP continuation IDOR)."""
    wiki = await WikiService.create_standalone(db_path=tmp_path / "p0_23.db")
    verifier = BearerAuthVerifier(expected_audience=DEFAULT_RESOURCE_AUD)
    app = create_wiki_only_app(wiki, allow_wiki_write=True, auth_verifier=verifier)
    admin_tok = issue_dev_jwt(
        tenant_id=DEFAULT_TENANT_ID,
        user_id="admin_sdk",
        acl_roles=["public", "engineer", "admin"],
        audience=DEFAULT_RESOURCE_AUD,
    )
    try:
        # P0-22: RemoteRagFallbackClient mints caller-scoped JWT with caller's tenant & roles
        captured_headers: dict[str, str] = {}

        def _handler(request: httpx.Request) -> httpx.Response:
            captured_headers.update(dict(request.headers))
            return httpx.Response(200, json={"citations": []})

        rag_client = RemoteRagFallbackClient(
            rag_base_url="http://127.0.0.1:8000",
            rag_jwt_secret="test-signing-secret-for-unit-only-32chars!",
            allow_private_network=True,
            transport=httpx.MockTransport(_handler),
        )
        caller = RequestContext(
            tenant_id="tenant_isolated",
            user_id="alice",
            acl_roles=frozenset({"public", "support"}),
        )
        await rag_client.fallback_if_needed(caller, query="test", wiki_top_score=0.1)
        assert "authorization" in captured_headers
        assert captured_headers["authorization"].startswith("Bearer ")

        # P0-23: MeowWikiClient propose_edit & commit_proposal hit live routes cleanly (no 404!)
        sdk = MeowWikiClient(
            base_url="http://127.0.0.1:8020",
            bearer_token=admin_tok,
            transport=httpx.ASGITransport(app=app),
        )
        src_ctx = RequestContext(
            tenant_id=DEFAULT_TENANT_ID,
            user_id="admin_sdk",
            acl_roles=frozenset({"public", "engineer", "admin"}),
        )
        await wiki.ingest_engine.ingest_source(
            src_ctx,
            RawSource(
                source_id="src_sdk_01",
                tenant_id=DEFAULT_TENANT_ID,
                title="SDK Page",
                rel_path="raw/sources/src_sdk_01.md",
                category="ops",
                content="# SDK\nMOD-777 operates at 24V.\n",
                acl_roles=frozenset({"public", "engineer"}),
            ),
        )
        prop = await sdk.propose_edit(
            slug="entities/mod-777",
            expected_version=1,
            proposed_body="# MOD-777\n- [src: raw/sources/src_sdk_01.md#L2] 24V verified.\n",
            reason="SDK contract test",
            idempotency_key="idem_sdk_prop_01",
        )
        assert prop["status"] == "PENDING"
        # commit_proposal hits /v1/wiki/approvals/{ticket_id}/resume (never 404; fails closed 403/400 on dummy receipts)
        with pytest.raises(httpx.HTTPStatusError) as commit_exc:
            await sdk.commit_proposal(
                ticket_id=prop["ticket_id"],
                human_receipt={"ticket_id": prop["ticket_id"], "signature": "invalid"},
                agent_receipt={"ticket_id": prop["ticket_id"], "signature": "invalid"},
            )
        assert commit_exc.value.response.status_code in {400, 403, 422}

        # P0-24: MCP wiki_query continuation_token rejects cross-tenant IDOR
        mcp = build_standalone_wiki_mcp_server(wiki, allow_wiki_write=False)
        async with Client(mcp) as mcp_client:
            with pytest.raises(ToolError, match="Unknown, unauthorized, or expired continuation_token"):
                await mcp_client.call_tool(
                    "wiki_query",
                    {"question": "x", "continuation_token": "forged_token_from_other_tenant"},
                )
    finally:
        await wiki.shutdown()


@pytest.mark.security
async def test_wiki_p1_p2_regressions(tmp_path: Path) -> None:
    """Wiki-P1-1..15 & P2-2: /readyz 503 under kill switch, /log limit clamp, clean page body, edges, ReDoS, YAML alias bomb, skill_name."""
    wiki = await WikiService.create_standalone(db_path=tmp_path / "p1_p2.db")
    app = create_wiki_only_app(wiki, allow_wiki_write=True)
    eng_tok = issue_dev_jwt(
        tenant_id=DEFAULT_TENANT_ID, user_id="eng1", acl_roles=["public", "engineer"]
    )
    admin_tok = issue_dev_jwt(
        tenant_id=DEFAULT_TENANT_ID, user_id="adm1", acl_roles=["public", "engineer", "admin"]
    )
    try:
        # 1. YAML flow-sequence alias bomb blocked at parser level
        bomb = "---\nid: x\nslug: topics/x\ntitle: X\ntype: topic\nsummary: s\ntags: [&a [1,2], *a, *a]\n---\n# X\n"
        with pytest.raises(WikiSchemaError, match="anchor|alias"):
            parse_wiki_markdown(bomb)

        # 2. ReDoS pattern rejected
        with pytest.raises(UnsafeRegexError):
            validate_safe_regex(r"(a+)+$")
        with pytest.raises(UnsafeRegexError):
            validate_safe_regex(r"a.*b.*c")

        # 3. SQLite FTS search rejects corrupted non-array JSON acl_roles safely
        eng_ctx = RequestContext(
            tenant_id=DEFAULT_TENANT_ID,
            user_id="eng1",
            acl_roles=frozenset({"public", "engineer"}),
        )
        await wiki.ingest_engine.ingest_source(
            eng_ctx,
            RawSource(
                source_id="src_clean_01",
                tenant_id=DEFAULT_TENANT_ID,
                title="Clean Page",
                rel_path="raw/sources/src_clean_01.md",
                category="ops",
                content="# Clean\nUNIT-505 nominal 12V.\n",
                acl_roles=frozenset({"public", "engineer"}),
            ),
        )
        # Corrupt one row's acl_roles to a JSON scalar string to ensure json_type='array' blocks crash/bypass
        conn = sqlite3.connect(tmp_path / "p1_p2.db")
        try:
            conn.execute(
                "UPDATE wiki_pages SET acl_roles = ? WHERE slug = ?",
                (json.dumps("public"), "sources/src_clean_01"),
            )
            conn.commit()
        finally:
            conn.close()
        hits = await wiki.store.fts_search(eng_ctx, "UNIT-505")
        assert all(p.frontmatter.slug != "sources/src_clean_01" for p, _score in hits)

        # 4. Cross-ACL overwrite blocked in store.put_raw_source
        fin_ctx = RequestContext(
            tenant_id=DEFAULT_TENANT_ID,
            user_id="fin1",
            acl_roles=frozenset({"finance", "admin"}),
        )
        await wiki.store.put_raw_source(
            RawSource(
                source_id="src_secret_ow",
                tenant_id=DEFAULT_TENANT_ID,
                title="Secret",
                rel_path="raw/sources/src_secret_ow.md",
                category="finance",
                content="secret",
                acl_roles=frozenset({"finance"}),
            ),
            caller_ctx=fin_ctx,
        )
        with pytest.raises(TenantAccessDeniedError):
            await wiki.store.put_raw_source(
                RawSource(
                    source_id="src_secret_ow",
                    tenant_id=DEFAULT_TENANT_ID,
                    title="Hijacked",
                    rel_path="raw/sources/src_secret_ow.md",
                    category="finance",
                    content="hijacked",
                    acl_roles=frozenset({"public"}),
                ),
                caller_ctx=eng_ctx,
            )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://localhost"
        ) as client:
            # 5. GET /v1/wiki/pages/{slug} exposes clean body & full markdown
            p_resp = await client.get(
                "/v1/wiki/pages/entities/unit-505",
                headers={"Authorization": f"Bearer {eng_tok}"},
            )
            assert p_resp.status_code == 200
            p_json: dict[str, Any] = p_resp.json()
            assert "body" in p_json and "markdown" in p_json
            assert not p_json["body"].startswith("---")

            # 6. GET /v1/wiki/docmap exposes top-level edges list
            dm = await client.get(
                "/v1/wiki/docmap",
                headers={"Authorization": f"Bearer {eng_tok}"},
            )
            assert dm.status_code == 200 and isinstance(dm.json().get("edges"), list)

            # 7. GET /v1/wiki/log clamps invalid limit (-1 -> 422)
            bad_log = await client.get(
                "/v1/wiki/log?limit=-1",
                headers={"Authorization": f"Bearer {eng_tok}"},
            )
            assert bad_log.status_code == 422

            # 8. skill_name injection rejected (422)
            bad_skill = await client.post(
                "/v1/wiki/export/skill-pack",
                json={"skill_name": "evil\nname: injected"},
                headers={"Authorization": f"Bearer {eng_tok}"},
            )
            assert bad_skill.status_code == 422

            # 9. /readyz returns 503 under GLOBAL_KILL
            await client.post(
                "/v1/admin/kill-switch",
                json={"level": "global_kill", "reason": "drill"},
                headers={"Authorization": f"Bearer {admin_tok}"},
            )
            rz = await client.get("/readyz")
            assert rz.status_code == 503
    finally:
        await wiki.shutdown()
