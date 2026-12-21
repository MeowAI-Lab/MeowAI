"""D4 integration contract tests: MeowFlow <-> Standalone MeowWiki (Read Grounding, Governed Write & Saga Rollback)."""

from __future__ import annotations

from typing import Any

import pytest

from meowflow.domain.errors import PolicyDeniedError
from meowflow.domain.models import Principal
from meowflow.harness.extensions import (
    EvidenceItem,
    MeowWikiConnector,
    MeowWikiGovernanceAdapter,
    MeowWikiReadTool,
    ModelContextHandleRegistry,
    VerbatimCitationGate,
)


@pytest.mark.asyncio
async def test_meowflow_meowwiki_read_grounding_and_acl_isolation() -> None:
    principal = Principal(tenant_id="tenant_default", user_id="ops_01", roles=("engineer",))

    async def fake_search(_q: str, _p: Principal, _k: int) -> list[EvidenceItem]:
        return [
            EvidenceItem(
                evidence_id="wiki::entities/err-sys-402::v2",
                tenant_id="tenant_default",
                acl_roles=("engineer",),
                source_uri="wiki://entities/err-sys-402",
                locator="slug=entities/err-sys-402@v2",
                verbatim_text="ERR-SYS-402 排查第一步：确认标准服务端口健康探针返回 HTTP 200。",
                score=0.92,
            ),
            EvidenceItem(
                evidence_id="wiki::secrets/finance::v1",
                tenant_id="tenant_default",
                acl_roles=("finance",),  # Unauthorized role -> MUST be filtered!
                source_uri="wiki://secrets/finance",
                locator="slug=secrets/finance@v1",
                verbatim_text="机密底价 120 元",
                score=0.99,
            ),
            EvidenceItem(
                evidence_id="wiki::tenant_b/doc::v1",
                tenant_id="tenant_b",  # Cross-tenant -> MUST be filtered!
                acl_roles=("engineer",),
                source_uri="wiki://tenant_b/doc",
                locator="slug=tenant_b/doc@v1",
                verbatim_text="异租户数据",
                score=0.99,
            ),
        ]

    registry = ModelContextHandleRegistry()
    connector = MeowWikiConnector(search_fn=fake_search)
    tool = MeowWikiReadTool(connector=connector, registry=registry)

    env = await tool.execute(arguments={"query": "ERR-SYS-402", "top_k": 5}, principal=principal)
    assert env.ok is True
    assert env.data is not None
    evidence = env.data["evidence"]
    assert len(evidence) == 1
    assert evidence[0]["handle"] == "chunk://1"

    # VerbatimCitationGate passes valid chunk://1 and strips fabricated chunk://99!
    sanitized, violations = VerbatimCitationGate.verify_response(
        text="依据 [chunk://1] 需先确认 HTTP 200，另有伪造来源 [chunk://99]。",
        registry=registry,
        required_quotes=("HTTP 200",),
    )
    assert "[chunk://1]" in sanitized
    assert "[UNVERIFIED_CITATION_STRIPPED]" in sanitized
    assert len(violations) == 1


@pytest.mark.asyncio
async def test_meowflow_meowwiki_governed_propose_commit_and_saga_rollback() -> None:
    principal = Principal(tenant_id="tenant_default", user_id="workflow_bot", roles=("engineer", "approver"))
    state: dict[str, Any] = {"version": 2, "rollbacks": []}

    async def fake_propose(_p: Principal, payload: dict[str, Any]) -> dict[str, Any]:
        return {"proposal_id": f"prop_{payload['slug']}", "status": "pending_approval"}

    async def fake_commit(_p: Principal, payload: dict[str, Any]) -> dict[str, Any]:
        assert payload["expected_version"] == state["version"]
        state["version"] += 1
        return {"slug": payload["slug"], "version": state["version"], "status": "committed"}

    async def fake_rollback(_p: Principal, slug: str, target_version: int) -> dict[str, Any]:
        state["version"] = target_version
        state["rollbacks"].append((slug, target_version))
        return {"slug": slug, "rolled_back_to": target_version}

    connector = MeowWikiConnector(
        propose_fn=fake_propose,
        commit_fn=fake_commit,
        rollback_fn=fake_rollback,
    )
    gov = MeowWikiGovernanceAdapter(connector=connector)

    proposal = await gov.propose_edit(
        principal=principal,
        slug="entities/err-sys-402",
        candidate_markdown="# ERR-SYS-402\n补充新的电压波动排查步骤。",
        expected_version=2,
        summary="SOP update from RMA workflow",
        idempotency_key="idem_wf_001",
    )

    # 1. Tampered plan_hash MUST be blocked (TOCTOU guard)!
    with pytest.raises(PolicyDeniedError) as exc_info:
        await gov.commit_with_approval(
            principal=principal,
            proposal=proposal,
            approved_plan_hash="0" * 64,
            approval_receipt_id="rcpt_ed25519_001",
        )
    assert exc_info.value.error_code == "WIKI_PLAN_HASH_MISMATCH"
    assert state["version"] == 2

    # 2. Valid HITL approval commits atomically and bumps version 2 -> 3
    commit_rcpt = await gov.commit_with_approval(
        principal=principal,
        proposal=proposal,
        approved_plan_hash=proposal.plan_hash,
        approval_receipt_id="rcpt_ed25519_001",
    )
    assert commit_rcpt.previous_version == 2
    assert commit_rcpt.new_version == 3
    assert state["version"] == 3

    # 3. Downstream workflow step fails -> LIFO Saga compensation rolls Wiki back to version 2!
    rb = await gov.compensate_rollback(principal=principal, commit_receipt=commit_rcpt)
    assert rb["rolled_back_to"] == 2
    assert state["version"] == 2
    assert state["rollbacks"] == [("entities/err-sys-402", 2)]
