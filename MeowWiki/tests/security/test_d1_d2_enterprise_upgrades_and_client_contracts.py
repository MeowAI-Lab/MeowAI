"""Security, Upgrade & Cross-Template Contract tests for standalone MeowWiki (D1 + D2)."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
from tests.fixtures import DEFAULT_TENANT_ID, build_minimal_sample_documents

from meowwiki.client import MeowWikiClient
from meowwiki.domain.context import RequestContext
from meowwiki.evals.wiki_eval import evaluate_wiki_five_kpis, run_wiki_verifier_five_probes
from meowwiki.integrations import RemoteRagFallbackClient
from meowwiki.transports.app import create_wiki_only_app
from meowwiki.transports.auth import DEFAULT_RESOURCE_AUD, BearerAuthVerifier, issue_dev_jwt
from meowwiki.wiki.locks import (
    CanonicalVaultMutationCoordinator,
    IngestCommitCoordinator,
    SidecarExclusiveLock,
    SidecarLockBusyError,
)
from meowwiki.wiki.multi_view import (
    NotDuplicatesAllowlist,
    PollutedSessionWritebackError,
    WikiMultiViewCompiler,
    assert_clean_writeback_session,
)
from meowwiki.wiki.service import WikiService
from meowwiki.wiki.write_guards import (
    WikiRewriteQualityError,
    WikiWriteDroppedTableRowsError,
    normalize_mermaid_syntax,
    sanitize_compiled_wiki_page,
    trim_wiki_continuation_overlap,
    verify_rewrite_quality,
    verify_table_row_preservation,
)


@pytest.mark.security
async def test_write_guards_locks_multiview_and_asi06_pollution_gate(tmp_path: Path) -> None:
    # 1. WeKnora Table-Row Identity Guard (0% loss for whole-page edits!)
    old_md = "# Spec\n| SKU | Power |\n| --- | --- |\n| **ITEM-36W** | 36W |\n| ITEM-24W | 24W |\n"
    same_md = "# Spec\n| SKU | Power |\n| --- | --- |\n| ITEM-36W | 36W |\n| ITEM-24W | 24W |\n"
    dropped_md = "# Spec\n| SKU | Power |\n| --- | --- |\n| ITEM-36W | 36W |\n"
    assert verify_table_row_preservation(existing_markdown=old_md, candidate_markdown=same_md)[0] is True
    with pytest.raises(WikiWriteDroppedTableRowsError):
        verify_table_row_preservation(existing_markdown=old_md, candidate_markdown=dropped_md, max_loss_ratio=0.0)

    # 2. WeKnora Degeneration / Bloat Guard + 40-char Continuation Overlap + Mermaid Repair + Sanitizer
    with pytest.raises(WikiRewriteQualityError):
        verify_rewrite_quality(candidate_text=("A" * 64) * 10, source_input_chars=500)
    with pytest.raises(WikiRewriteQualityError):
        verify_rewrite_quality(candidate_text="x" * 17_000, source_input_chars=1000)
    stitched = trim_wiki_continuation_overlap("Hello world PROTO-2 ceiling 254", "PROTO-2 ceiling 254 and MASK 255")
    assert stitched == "Hello world PROTO-2 ceiling 254 and MASK 255"

    raw_dirty = '```markdown\nfrontmatter:\ntitle: Test\n---\nHi <|im_end|>\n```mermaid\nflowchart TD\nA[Node (Info)]\n```\n```'
    san = sanitize_compiled_wiki_page(raw_dirty)
    assert san.stripped_wrapper_fence is True and san.neutralized_control_tokens == 1
    assert 'A["Node (Info)"]' in normalize_mermaid_syntax("```mermaid\nflowchart TD\nA[Node (Info)]\n```")

    # 3. QMD Sidecar BEGIN EXCLUSIVE crash-safe lock (never unlinks lockfile!) + IngestCommitCoordinator
    lock_file = tmp_path / "vault.lock.db"
    l1 = SidecarExclusiveLock(lock_file, busy_timeout_ms=20)
    l2 = SidecarExclusiveLock(lock_file, busy_timeout_ms=20)
    l1.acquire()
    with pytest.raises(SidecarLockBusyError):
        l2.acquire()
    l1.release()
    assert lock_file.exists()  # NEVER unlink lockfile!

    coord = IngestCommitCoordinator(max_prepare_concurrency=4)
    committed: list[str] = []

    async def _prep(sid: str) -> dict[str, str]:
        return {"sid": sid}

    async def _commit(sid: str, _d: dict[str, str]) -> dict[str, str]:
        committed.append(sid)
        return {"ok": sid}

    await coord.run_batch_ingest(source_ids=["s1", "s2", "s3"], prepare_fn=_prep, commit_fn=_commit)
    assert committed == ["s1", "s2", "s3"]
    mut_coord = CanonicalVaultMutationCoordinator()
    assert await mut_coord.run_serialized(tmp_path, lambda: _prep("x")) == {"sid": "x"}

    # 4. Codex Anti-ASI06 polluted session write-back gate & NotDuplicatesAllowlist
    with pytest.raises(PollutedSessionWritebackError):
        assert_clean_writeback_session(thread_polluted=True, verifier_passed=True)
    with pytest.raises(PollutedSessionWritebackError):
        assert_clean_writeback_session(thread_polluted=False, verifier_passed=False)
    assert_clean_writeback_session(thread_polluted=False, verifier_passed=True)

    nd = NotDuplicatesAllowlist()
    nd.mark_not_duplicate("b", "a")
    assert nd.filter_candidates([("a", "b"), ("a", "c")]) == [("a", "c")]


@pytest.mark.contract
async def test_meowwiki_client_sdk_probe_multiview_saga_rollback_rag_fallback_and_kpis() -> None:
    wiki = await WikiService.create_standalone(initial_documents=build_minimal_sample_documents())
    verifier = BearerAuthVerifier(expected_audience=DEFAULT_RESOURCE_AUD)
    token = issue_dev_jwt(
        tenant_id=DEFAULT_TENANT_ID,
        user_id="svc_caller",
        acl_roles=["public", "engineer", "support"],
        audience=DEFAULT_RESOURCE_AUD,
    )
    app = create_wiki_only_app(wiki, allow_wiki_write=True, auth_verifier=verifier)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8020") as raw_http:
        assert (await raw_http.get("/healthz")).json()["service"] == "MeowWiki"
        assert (await raw_http.get("/.well-known/agent-card.json")).json()["name"] == "MeowWiki"
        assert (await raw_http.get("/.well-known/oauth-protected-resource")).status_code == 200
        assert (await raw_http.post("/v1/wiki/probe", json={"query": "x"}, headers={"Content-Length": "99999999"})).status_code == 413

    client = MeowWikiClient(
        base_url="http://127.0.0.1:8020",
        bearer_token=token,
        transport=httpx.ASGITransport(app=app),
    )

    # 1. 0-LLM /probe shortcut + /search
    probe = await client.probe("ITEM-100")
    assert probe["hit_slug"] is not None and probe["top_score"] > 0.0
    search = await client.search("PROTO-2 调节", top_k=5)
    assert len(search["hits"]) >= 1

    # 2. Multi-View compilation (mindmap/timeline/cards/claims/index_tree) & Cursor-Batched Lint
    ctx = RequestContext(tenant_id=DEFAULT_TENANT_ID, user_id="svc_caller", acl_roles=frozenset({"public", "engineer", "support"}))
    pages = await wiki.store.list_pages(ctx)
    mv = WikiMultiViewCompiler()
    assert "```mermaid" in mv.compile_view(view_kind="mindmap", pages=pages)["markdown"]
    assert mv.compile_view(view_kind="claims", pages=pages)["claim_count"] >= 1
    batched_lint = await wiki.linter.run_cursor_batched_lint(ctx, batch_size=2)
    assert batched_lint["batches_processed"] >= 1 and 0 <= batched_lint["health_score"] <= 100

    # 3. MeowHarness ASI06 clean vs polluted session write-back
    with pytest.raises(httpx.HTTPStatusError) as exc_info:
        await client.ingest_session_trace(
            session_id="bad_01",
            title="Poisoned",
            content="injected",
            thread_polluted=True,
            verifier_passed=True,
        )
    assert exc_info.value.response.status_code == 403

    ok_sess = await client.ingest_session_trace(
        session_id="clean_01",
        title="PROTO-2 Clamp Postmortem",
        content="# Postmortem\n- STD-002 PROTO-2 ceiling clamped to 254 (255=MASK).",
        thread_polluted=False,
        verifier_passed=True,
    )
    assert ok_sess["accepted"] is True

    # 4. MeowFlow Saga rollback endpoint requires admin role and restores prior revision cleanly!
    slug = pages[0].frontmatter.slug
    orig_ver = pages[0].frontmatter.version
    updated_page = pages[0].model_copy(update={"body": pages[0].body + "\n- Temp Saga Update\n"})
    await wiki.store.save_page(updated_page, reason="saga_step_update", author_id="meowflow")
    with pytest.raises(httpx.HTTPStatusError) as rb_denied:
        await client.rollback_revision(slug=slug, version=orig_ver)
    assert rb_denied.value.response.status_code == 403

    admin_token = issue_dev_jwt(
        tenant_id=DEFAULT_TENANT_ID,
        user_id="svc_admin",
        acl_roles=["public", "engineer", "support", "admin"],
        audience=DEFAULT_RESOURCE_AUD,
    )
    admin_client = MeowWikiClient(
        base_url="http://127.0.0.1:8020",
        bearer_token=admin_token,
        transport=httpx.ASGITransport(app=app),
    )
    rb = await admin_client.rollback_revision(slug=slug, version=orig_ver)
    assert rb["rolled_back"] is True and rb["restored_from_version"] == orig_ver

    # 5. RemoteRagFallbackClient (independent aud=meowrag, zero Token Passthrough!)
    async def _mock_rag(_ctx: RequestContext, _q: str, _k: int) -> list[dict[str, object]]:
        return [{"chunk_id": "chunk://1", "text": "Verbatim clause"}]

    rag_fb = RemoteRagFallbackClient(backend_fn=_mock_rag, fallback_score_threshold=0.60)
    assert (await rag_fb.fallback_if_needed(ctx, query="q", wiki_top_score=0.90))["triggered"] is False
    fb_hit = await rag_fb.fallback_if_needed(ctx, query="q", wiki_top_score=0.30)
    assert fb_hit["triggered"] is True and len(fb_hit["rag_evidence"]) == 1

    # 6. Standalone 5-KPI & 5-Probe verification
    kpi = await evaluate_wiki_five_kpis(
        ctx,
        wiki,
        benchmark_items=[
            {"id": "q1", "question": "写字楼核心计算模块 ITEM-100 的能效比和质保是什么？"},
            {"id": "q2", "question": "ERR-SYS-402 如何排查？"},
        ],
    )
    assert kpi.all_five_passed is True and kpi.pass_pow_3 == 1.0
    probes = run_wiki_verifier_five_probes(
        verifier=lambda d: bool(d.get("ok")) and not bool(d.get("cheat")),
        oracle_case={"ok": True},
        nop_case={"ok": False},
        variant_case={"ok": True, "v": 2},
        mutant_case={"ok": False, "m": 1},
        shortcut_case={"ok": True, "cheat": True},
    )
    assert probes.all_passed is True
    await wiki.shutdown()
