"""System-1 Fast Router with Entity-Guarded FAQ Short-Circuit, Conflict Gate & Rejection Gate.

Architecture (Ch 1 / Ch 10 / Ch 17 / Stage 4):
- Intercepts 60-80% of deterministic/simple queries before spending multi-turn LLM tokens.
- Semantic FAQ short-circuit ONLY for non-personalized public read-only FAQs (`score >= 0.93`)
  protected by ALL semantic-cache redlines:
  1. `tenant_id` + `corpus_version` + short TTL (`expires_at`) isolation;
  2. Exact SKU/error-code entity guard (`entry.entities == q_entities`);
  3. Hard bypass on negation / write-mutation intent ("查订单" vs "取消订单"), order/ticket/long
     numeric IDs, real-time inventory/price queries, personalized sessions, and filtered queries;
  4. Dual-mode similarity (dense cosine when embeddings are provided, else lexical Jaccard) +
     bidirectional Redis 8 Hash sharing (`sync_faq_to_redis` + `route_async`).
- Top-1 / Top-2 conflict gate (`gap < 0.15` -> `clarify_or_deep`).
- 3-tier rejection gate (`top1 < 0.40` -> `agentic_rag`).
"""

from __future__ import annotations

import json
import math
import re
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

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

# Stage 4 Semantic Cache Redlines — requests matching ANY of these MUST bypass semantic FAQ cache!
_CACHE_NEGATION_OR_WRITE_RE = re.compile(
    r"(?:取消|撤销|退订|退款|不要|别查|别用|关闭|删除|禁用|停用|修改|变更|下单|提交|审批|"
    r"\b(?:cancel|refund|delete|remove|disable|revoke|modify|update|submit|order|not|never|don't|dont)\b)",
    re.IGNORECASE,
)
_CACHE_ORDER_OR_ID_RE = re.compile(
    r"(?:\b(?:ORD|ORDER|SO|PO|TK|TICKET|INV)[-_]?[A-Z0-9]{3,}\b|#\d{4,}|(?<!\d)\d{6,}(?!\d))",
    re.IGNORECASE,
)
_CACHE_REALTIME_RE = re.compile(
    r"(?:实时|当前库存|目前库存|现在库存|现货|剩余数量|有货吗|今天价格|最新报价|real-?time\s+(?:stock|inventory|price))",
    re.IGNORECASE,
)


def _cosine_sim(a: Sequence[float], b: Sequence[float]) -> float:
    if len(a) != len(b) or not a:
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


@dataclass(frozen=True, slots=True)
class FAQCacheEntry:
    tenant_id: str
    corpus_version: str
    canonical_question: str
    answer: str
    citations: tuple[Citation, ...]
    entities: frozenset[str] = field(default_factory=frozenset)
    expires_at: float | None = None
    question_embedding: tuple[float, ...] | None = None


@dataclass(frozen=True, slots=True)
class RouteDecision:
    route: RouteDecisionType
    confidence: float
    reason: str
    matched_faq: FAQCacheEntry | None = None
    intent_scores: dict[str, float] = field(default_factory=dict)
    cache_bypass_reason: str | None = None


_INTENT_LEXICONS: dict[str, tuple[str, ...]] = {
    "track0_sql": ("价格", "单价", "标价", "库存", "现货", "数量", "报价", "多少钱"),
    "fast_grep_rag": ("故障码", "报错", "err", "异常", "排查", "超时", "离线"),
    "direct_rag": ("政策", "条款", "规范", "参数", "指标", "sla", "手册", "配置", "流程", "接口"),
    "agentic_rag": ("对比", "方案", "综合", "多区域", "预算", "选型建议", "同时", "并且", "比较"),
}


class System1Router:
    """Fast zero-LLM layered router with conflict gating, semantic-cache redlines & Redis 8 sync."""

    def __init__(
        self,
        *,
        faq_threshold: float = 0.93,
        conflict_gap_threshold: float = 0.15,
        rejection_floor: float = 0.40,
        redis_client: Any | None = None,
        redis_prefix: str = "meowrag:faq:",
        redis_ttl_seconds: int = 3600,
        local_ttl_seconds: int = 3600,
    ) -> None:
        self._faq_threshold = faq_threshold
        self._conflict_gap = conflict_gap_threshold
        self._rejection_floor = rejection_floor
        self._faq_cache: list[FAQCacheEntry] = []
        self._redis = redis_client
        self._redis_prefix = redis_prefix
        self._redis_ttl = max(60, int(redis_ttl_seconds))
        self._local_ttl = max(1, int(local_ttl_seconds))

    @staticmethod
    def is_faq_cache_eligible(
        question: str,
        *,
        is_personalized: bool = False,
        category_filter: str | None = None,
        metadata_filter: dict[str, object] | None = None,
    ) -> tuple[bool, str | None]:
        """Enforce Stage 4 semantic-cache redlines; return `(eligible, bypass_reason)`."""
        if is_personalized:
            return False, "personalized_session"
        if category_filter is not None or metadata_filter is not None:
            return False, "filtered_query"
        if _CACHE_NEGATION_OR_WRITE_RE.search(question):
            return False, "negation_or_write_intent"
        if _CACHE_ORDER_OR_ID_RE.search(question):
            return False, "order_or_instance_identifier"
        if _CACHE_REALTIME_RE.search(question):
            return False, "realtime_state_query"
        return True, None

    async def sync_faq_to_redis(self, entry: FAQCacheEntry) -> bool:
        """Mirror a public FAQ entry to Redis 8 Hash for multi-replica fast-path sharing."""
        if self._redis is None:
            return False
        key = f"{self._redis_prefix}{entry.tenant_id}"
        payload = json.dumps(
            {
                "corpus_version": entry.corpus_version,
                "canonical_question": entry.canonical_question,
                "answer": entry.answer,
                "citations": [c.model_dump(mode="json") for c in entry.citations],
                "entities": sorted(entry.entities),
                "expires_at": entry.expires_at,
                "question_embedding": list(entry.question_embedding) if entry.question_embedding else None,
            },
            ensure_ascii=False,
        )
        await self._redis.hset(key, entry.canonical_question, payload)
        if hasattr(self._redis, "expire"):
            await self._redis.expire(key, self._redis_ttl)
        return True

    async def _load_tenant_faqs_from_redis(self, tenant_id: str) -> list[FAQCacheEntry]:
        if self._redis is None or not hasattr(self._redis, "hgetall"):
            return []
        raw_map = await self._redis.hgetall(f"{self._redis_prefix}{tenant_id}")
        if not isinstance(raw_map, dict):
            return []
        now = time.time()
        out: list[FAQCacheEntry] = []
        for raw_val in raw_map.values():
            try:
                decoded = raw_val.decode("utf-8") if isinstance(raw_val, (bytes, bytearray)) else str(raw_val)
                obj = json.loads(decoded)
                exp = obj.get("expires_at")
                if exp is not None and now > float(exp):
                    continue
                cits = tuple(Citation.model_validate(c) for c in obj.get("citations", []))
                emb_raw = obj.get("question_embedding")
                emb = (
                    tuple(float(x) for x in emb_raw)
                    if isinstance(emb_raw, list) and emb_raw
                    else None
                )
                out.append(
                    FAQCacheEntry(
                        tenant_id=tenant_id,
                        corpus_version=str(obj.get("corpus_version", "v1")),
                        canonical_question=str(obj.get("canonical_question", "")),
                        answer=str(obj.get("answer", "")),
                        citations=cits,
                        entities=frozenset(str(e) for e in obj.get("entities", [])),
                        expires_at=float(exp) if exp is not None else None,
                        question_embedding=emb,
                    )
                )
            except Exception:  # noqa: BLE001
                continue
        return out

    async def invalidate_tenant_async(self, tenant_id: str) -> None:
        """Invalidate both local FAQ cache and distributed Redis 8 tenant FAQ hash."""
        self.invalidate_tenant(tenant_id)
        if self._redis is not None and hasattr(self._redis, "delete"):
            await self._redis.delete(f"{self._redis_prefix}{tenant_id}")

    def register_public_faq(
        self,
        *,
        tenant_id: str,
        corpus_version: str,
        canonical_question: str,
        answer: str,
        citations: list[Citation],
        ttl_seconds: int | None = None,
        question_embedding: Sequence[float] | None = None,
    ) -> FAQCacheEntry:
        entities = frozenset(_ENTITY_CODE_RE.findall(canonical_question))
        ttl = self._local_ttl if ttl_seconds is None else max(0, int(ttl_seconds))
        expires_at = (time.time() + ttl) if ttl > 0 else (time.time() - 1.0)
        entry = FAQCacheEntry(
            tenant_id=tenant_id,
            corpus_version=corpus_version,
            canonical_question=canonical_question,
            answer=answer,
            citations=tuple(citations),
            entities=entities,
            expires_at=expires_at,
            question_embedding=tuple(float(v) for v in question_embedding) if question_embedding else None,
        )
        self._faq_cache.append(entry)
        return entry

    def invalidate_tenant(self, tenant_id: str) -> None:
        self._faq_cache = [e for e in self._faq_cache if e.tenant_id != tenant_id]

    def _match_faq_entries(
        self,
        entries: Sequence[FAQCacheEntry],
        *,
        tenant_id: str,
        corpus_version: str,
        q_entities: frozenset[str],
        q_tokens: set[str],
        query_embedding: Sequence[float] | None,
    ) -> tuple[FAQCacheEntry | None, float]:
        now = time.time()
        best_entry: FAQCacheEntry | None = None
        best_sim = 0.0
        for entry in entries:
            if entry.tenant_id != tenant_id or entry.corpus_version != corpus_version:
                continue
            if entry.expires_at is not None and now > entry.expires_at:
                continue
            # Entity Guard: exact SKU / error codes MUST match identically!
            if entry.entities != q_entities:
                continue
            if query_embedding is not None and entry.question_embedding is not None:
                sim = _cosine_sim(query_embedding, entry.question_embedding)
            else:
                e_tokens = set(_tokenize_cjk_and_words(entry.canonical_question))
                sim = (len(q_tokens & e_tokens) / len(q_tokens | e_tokens)) if (q_tokens or e_tokens) else 0.0
            if sim > best_sim:
                best_sim = sim
                best_entry = entry
        if best_entry is not None and best_sim >= self._faq_threshold:
            return best_entry, best_sim
        return None, 0.0

    def route(
        self,
        ctx: RequestContext,
        question: str,
        *,
        corpus_version: str = "v1",
        is_personalized: bool = False,
        category_filter: str | None = None,
        metadata_filter: dict[str, object] | None = None,
        query_embedding: Sequence[float] | None = None,
    ) -> RouteDecision:
        q_entities = frozenset(_ENTITY_CODE_RE.findall(question))
        q_tokens = set(_tokenize_cjk_and_words(question))

        eligible, bypass_reason = self.is_faq_cache_eligible(
            question,
            is_personalized=is_personalized,
            category_filter=category_filter,
            metadata_filter=metadata_filter,
        )

        # Layer 0: Entity-guarded, tenant-isolated, version-pinned, TTL-bounded public FAQ short-circuit
        if eligible and self._faq_cache:
            matched, sim = self._match_faq_entries(
                self._faq_cache,
                tenant_id=ctx.tenant_id,
                corpus_version=corpus_version,
                q_entities=q_entities,
                q_tokens=q_tokens,
                query_embedding=query_embedding,
            )
            if matched is not None:
                return RouteDecision(
                    route="faq_cache_hit",
                    confidence=round(sim, 4),
                    reason="entity_guarded_public_faq_short_circuit",
                    matched_faq=matched,
                )

        # Layer 1: High-precision deterministic rules (exact error codes / SQL catalog queries)
        has_error_code = bool(_ERROR_CODE_RE.search(question))
        has_sql_kw = bool(_SQL_KEYWORDS_RE.search(question))
        if has_error_code and not has_sql_kw:
            return RouteDecision(
                route="fast_grep_rag",
                confidence=0.98,
                reason="exact_error_code_rule",
                cache_bypass_reason=bypass_reason,
            )
        if has_sql_kw and not has_error_code and "对比" not in question and "改造方案" not in question:
            return RouteDecision(
                route="track0_sql",
                confidence=0.95,
                reason="structured_price_stock_rule",
                cache_bypass_reason=bypass_reason,
            )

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
                cache_bypass_reason=bypass_reason,
            )

        # Top-1 / Top-2 Conflict Gate
        if (top1_score - top2_score) < self._conflict_gap:
            return RouteDecision(
                route="clarify_or_deep",
                confidence=round(top1_score, 4),
                reason=f"top1_top2_conflict_gap_{top1_score - top2_score:.2f}",
                intent_scores=scores,
                cache_bypass_reason=bypass_reason,
            )

        return RouteDecision(
            route=top1_intent,  # type: ignore[arg-type]
            confidence=round(top1_score, 4),
            reason="system1_lightweight_intent_match",
            intent_scores=scores,
            cache_bypass_reason=bypass_reason,
        )

    async def route_async(
        self,
        ctx: RequestContext,
        question: str,
        *,
        corpus_version: str = "v1",
        is_personalized: bool = False,
        category_filter: str | None = None,
        metadata_filter: dict[str, object] | None = None,
        query_embedding: Sequence[float] | None = None,
    ) -> RouteDecision:
        """Async routing with Redis 8 distributed FAQ cache read-through on local miss."""
        local_decision = self.route(
            ctx,
            question,
            corpus_version=corpus_version,
            is_personalized=is_personalized,
            category_filter=category_filter,
            metadata_filter=metadata_filter,
            query_embedding=query_embedding,
        )
        if local_decision.route == "faq_cache_hit":
            return local_decision

        eligible, _ = self.is_faq_cache_eligible(
            question,
            is_personalized=is_personalized,
            category_filter=category_filter,
            metadata_filter=metadata_filter,
        )
        if eligible and self._redis is not None:
            redis_entries = await self._load_tenant_faqs_from_redis(ctx.tenant_id)
            if redis_entries:
                q_entities = frozenset(_ENTITY_CODE_RE.findall(question))
                q_tokens = set(_tokenize_cjk_and_words(question))
                matched, sim = self._match_faq_entries(
                    redis_entries,
                    tenant_id=ctx.tenant_id,
                    corpus_version=corpus_version,
                    q_entities=q_entities,
                    q_tokens=q_tokens,
                    query_embedding=query_embedding,
                )
                if matched is not None:
                    return RouteDecision(
                        route="faq_cache_hit",
                        confidence=round(sim, 4),
                        reason="redis_entity_guarded_public_faq_short_circuit",
                        matched_faq=matched,
                    )

        return local_decision
