"""System-1 Fast Router with Entity-Guarded FAQ Short-Circuit, Conflict Gate & Rejection Gate.

Architecture (Ch 1 / Ch 10 / Ch 17):
- Intercepts 60-80% of deterministic/simple queries before spending multi-turn LLM tokens.
- Semantic FAQ short-circuit ONLY for non-personalized public read-only FAQs (`score >= 0.93`)
  protected by: tenant_id + corpus_version + exact entity/SKU/code guard!
- Top-1 / Top-2 conflict gate (`gap < 0.15` -> `clarify_or_deep`).
- 3-tier rejection gate (`top1 < 0.40` -> `agentic_rag`).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

from meowrag.domain.context import RequestContext
from meowrag.domain.models import Citation
from meowrag.gateway.mock_provider import _tokenize_cjk_and_words

RouteDecisionType = Literal[
    "faq_cache_hit",
    "track0_sql",
    "fast_grep_rag",
    "direct_rag",
    "clarify_or_deep",
    "agentic_rag",
]

_ENTITY_CODE_RE = re.compile(r"[A-Z]{2,}(?:-[A-Z0-9]+)+")
_ERROR_CODE_RE = re.compile(r"\bERR-[A-Z0-9]+-\d+\b")
_SQL_KEYWORDS_RE = re.compile(r"(?:价格|多少钱|标价|库存|现货|剩余数量|有货吗|单价|list_price|stock)")


@dataclass(frozen=True, slots=True)
class FAQCacheEntry:
    tenant_id: str
    corpus_version: str
    canonical_question: str
    answer: str
    citations: tuple[Citation, ...]
    entities: frozenset[str] = field(default_factory=frozenset)


@dataclass(frozen=True, slots=True)
class RouteDecision:
    route: RouteDecisionType
    confidence: float
    reason: str
    matched_faq: FAQCacheEntry | None = None
    intent_scores: dict[str, float] = field(default_factory=dict)


_INTENT_LEXICONS: dict[str, tuple[str, ...]] = {
    "track0_sql": ("价格", "单价", "标价", "库存", "现货", "数量", "报价", "多少钱"),
    "fast_grep_rag": ("故障码", "报错", "err", "异常", "排查", "超时", "离线"),
    "direct_rag": ("政策", "条款", "规范", "参数", "指标", "sla", "手册", "配置", "流程", "接口"),
    "agentic_rag": ("对比", "方案", "综合", "多区域", "预算", "选型建议", "同时", "并且", "比较"),
}


class System1Router:
    """Fast zero-LLM layered router with conflict gating and entity-guarded FAQ cache."""

    def __init__(
        self,
        *,
        faq_threshold: float = 0.93,
        conflict_gap_threshold: float = 0.15,
        rejection_floor: float = 0.40,
    ) -> None:
        self._faq_threshold = faq_threshold
        self._conflict_gap = conflict_gap_threshold
        self._rejection_floor = rejection_floor
        self._faq_cache: list[FAQCacheEntry] = []

    def register_public_faq(
        self,
        *,
        tenant_id: str,
        corpus_version: str,
        canonical_question: str,
        answer: str,
        citations: list[Citation],
    ) -> None:
        entities = frozenset(_ENTITY_CODE_RE.findall(canonical_question))
        self._faq_cache.append(
            FAQCacheEntry(
                tenant_id=tenant_id,
                corpus_version=corpus_version,
                canonical_question=canonical_question,
                answer=answer,
                citations=tuple(citations),
                entities=entities,
            )
        )

    def invalidate_tenant(self, tenant_id: str) -> None:
        self._faq_cache = [e for e in self._faq_cache if e.tenant_id != tenant_id]

    def route(
        self,
        ctx: RequestContext,
        question: str,
        *,
        corpus_version: str = "v1",
        is_personalized: bool = False,
        category_filter: str | None = None,
        metadata_filter: dict[str, object] | None = None,
    ) -> RouteDecision:
        q_entities = frozenset(_ENTITY_CODE_RE.findall(question))
        q_tokens = set(_tokenize_cjk_and_words(question))

        # Layer 0: Entity-guarded, tenant-isolated, version-pinned public FAQ short-circuit
        # Bypass FAQ cache whenever category_filter or metadata_filter is specified so filtered queries never leak!
        if (
            not is_personalized
            and category_filter is None
            and metadata_filter is None
            and self._faq_cache
        ):
            best_entry: FAQCacheEntry | None = None
            best_sim = 0.0
            for entry in self._faq_cache:
                if entry.tenant_id != ctx.tenant_id or entry.corpus_version != corpus_version:
                    continue
                # Entity Guard: exact SKU / error codes MUST match identically!
                if entry.entities != q_entities:
                    continue
                e_tokens = set(_tokenize_cjk_and_words(entry.canonical_question))
                sim = (len(q_tokens & e_tokens) / len(q_tokens | e_tokens)) if (q_tokens or e_tokens) else 0.0
                if sim > best_sim:
                    best_sim = sim
                    best_entry = entry
            if best_entry is not None and best_sim >= self._faq_threshold:
                return RouteDecision(
                    route="faq_cache_hit",
                    confidence=round(best_sim, 4),
                    reason="entity_guarded_public_faq_short_circuit",
                    matched_faq=best_entry,
                )

        # Layer 1: High-precision deterministic rules (exact error codes / SQL catalog queries)
        has_error_code = bool(_ERROR_CODE_RE.search(question))
        has_sql_kw = bool(_SQL_KEYWORDS_RE.search(question))
        if has_error_code and not has_sql_kw:
            return RouteDecision(route="fast_grep_rag", confidence=0.98, reason="exact_error_code_rule")
        if has_sql_kw and not has_error_code and "对比" not in question and "改造方案" not in question:
            return RouteDecision(route="track0_sql", confidence=0.95, reason="structured_price_stock_rule")

        # Layer 2: Lightweight intent scoring with Top-1/Top-2 Conflict Gate & Rejection Floor
        scores: dict[str, float] = {}
        lowered = question.lower()
        for intent, kws in _INTENT_LEXICONS.items():
            hits = sum(1 for kw in kws if kw in lowered)
            scores[intent] = min(1.0, hits / 2.0)

        ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)
        top1_intent, top1_score = ranked[0]
        top2_score = ranked[1][1] if len(ranked) > 1 else 0.0

        # 3-Tier Rejection Gate
        if top1_score < self._rejection_floor:
            return RouteDecision(
                route="agentic_rag",
                confidence=round(top1_score, 4),
                reason="below_rejection_floor_escalate_to_agentic",
                intent_scores=scores,
            )

        # Top-1 / Top-2 Conflict Gate
        if (top1_score - top2_score) < self._conflict_gap:
            return RouteDecision(
                route="clarify_or_deep",
                confidence=round(top1_score, 4),
                reason=f"top1_top2_conflict_gap_{top1_score - top2_score:.2f}",
                intent_scores=scores,
            )

        return RouteDecision(
            route=top1_intent,  # type: ignore[arg-type]
            confidence=round(top1_score, 4),
            reason="system1_lightweight_intent_match",
            intent_scores=scores,
        )
