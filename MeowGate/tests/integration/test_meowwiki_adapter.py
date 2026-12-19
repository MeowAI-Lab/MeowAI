"""D4 integration contract tests: MeowGate Pre-Router <-> Standalone MeowWiki `/v1/wiki/probe`."""

from __future__ import annotations

from typing import Any

import pytest

from meowgate.domain.models import Principal, RouteTarget
from meowgate.engines.routing import RemoteMeowWikiProbeAdapter, SevenStagePreRouter


@pytest.mark.asyncio
async def test_meowgate_meowwiki_0llm_probe_shortcut_concept_route_and_graceful_fallback() -> None:
    principal = Principal(tenant_id="tenant_default", user_id="support_01", roles=("support",))

    # 1. Strong-signal hit (top>=0.85, gap>=0.15, cov>=0.80) -> 0-LLM DIRECT_ANSWER!
    async def strong_probe(_p: Principal, _q: str) -> dict[str, Any]:
        return {
            "shortcut_eligible": True,
            "top_score": 0.94,
            "score_gap": 0.32,
            "coverage": 0.91,
            "top_slug": "entities/err-sys-402",
            "top_title": "ERR-SYS-402 排查卡",
            "top_snippet": "核对 PROTO-2 链路配置与超时阈值，排查连接中断。",
            "version": 4,
        }

    router_strong = SevenStagePreRouter(
        wiki_probe_adapter=RemoteMeowWikiProbeAdapter(probe_fn=strong_probe),
    )
    decision = await router_strong.route(text="ERR-SYS-402 怎么排查？", principal=principal)
    assert decision.target == RouteTarget.DIRECT_ANSWER
    assert decision.stage_resolved == "L1_meowwiki_0llm_probe"
    assert decision.direct_payload is not None
    assert decision.direct_payload["slug"] == "entities/err-sys-402"
    assert router_strong.metrics.zero_llm_hits == 1

    # 2. Concept-level hit (not shortcut-eligible, score >= 0.55) -> RouteTarget.MEOWWIKI!
    async def concept_probe(_p: Principal, _q: str) -> dict[str, Any]:
        return {
            "shortcut_eligible": False,
            "top_score": 0.68,
            "score_gap": 0.08,
            "coverage": 0.60,
            "top_slug": "concepts/proto2-architecture",
            "top_title": "PROTO-2 架构总览",
            "top_snippet": "系统级架构概述与协议选型对比...",
            "version": 2,
        }

    router_concept = SevenStagePreRouter(
        wiki_probe_adapter=RemoteMeowWikiProbeAdapter(probe_fn=concept_probe),
    )
    concept_dec = await router_concept.route(text="对比 PROTO-2 与 gRPC 架构差异", principal=principal)
    assert concept_dec.target == RouteTarget.MEOWWIKI
    assert concept_dec.stage_resolved == "L1b_meowwiki_concept_route"
    assert router_concept.metrics.zero_llm_hits == 1

    # 3. External MeowWiki outage -> graceful skip (`degraded_calls == 1`) & fallthrough to prototype router!
    async def unreachable_probe(_p: Principal, _q: str) -> dict[str, Any]:
        raise ConnectionError("MeowWiki :8020 unreachable")

    degraded_adapter = RemoteMeowWikiProbeAdapter(probe_fn=unreachable_probe)
    router_fallback = SevenStagePreRouter(
        wiki_probe_adapter=degraded_adapter,
        prototype_lexicon={"rma_workflow": ("退换货", "审批", "RMA", "工单")},
        category_to_target={"rma_workflow": RouteTarget.MEOWFLOW},
    )
    fallback_dec = await router_fallback.route(text="请帮我走 RMA 退换货 工单 审批", principal=principal)
    assert degraded_adapter.degraded_calls == 1
    assert fallback_dec.target == RouteTarget.MEOWFLOW
    assert fallback_dec.stage_resolved == "L2_prototype_router"
