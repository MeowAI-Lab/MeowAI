"""Stage 4 (Phase 4B): Online Query Transformation, Self-Query Extraction & Guarded HyDE.

Provides four composable, zero-dependency Pre-Retrieval transformations with
0-LLM deterministic defaults and optional async LLM hooks:
1. `QueryRewriter`: Colloquial cleanup, typo/synonym normalization, and multi-turn coreference resolution.
2. `QueryExpander`: Controlled domain synonym expansion for lexical/hybrid recall coverage.
3. `SelfQueryExtractor`: Natural-language -> parameterized `FilterGroup` extraction with strict
   monotonic `AND` tightening (`merge_filter_groups`).
4. `HyDEGenerator`: Opt-in hypothetical answer generation for conceptual queries with hard
   guardrails blocking exact codes, SKUs, price/stock lookups, and fine-tuned retriever misuse.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass

from meowrag.retrieval.query_intelligence import FilterGroup, FilterPredicate

LLMRewriteHook = Callable[[str, Sequence[tuple[str, str]]], Awaitable[str]]
LLMSelfQueryHook = Callable[[str], Awaitable[FilterGroup | None]]
LLMHyDEHook = Callable[[str], Awaitable[str]]

_PRONOUN_RE = re.compile(
    r"(?:^|[\s，,。?？])(?:它|它们|这个|那个|该产品|该型号|该政策|上述|前者|后者|上面提到的|"
    r"it|its|they|this|that|those|the\s+above|the\s+former)(?:$|[\s，,。?？的之])",
    re.IGNORECASE,
)
_FILLER_PREFIX_RE = re.compile(
    r"^(?:请问|麻烦问一下|帮我查一下|帮忙看看|能不能告诉我|我想问下|please\s+tell\s+me|can\s+you\s+tell\s+me)\s*[，,：:]?\s*",
    re.IGNORECASE,
)
_EXACT_CODE_RE = re.compile(r"\b[A-Za-z]{2,8}-[A-Za-z0-9]{1,8}(?:-[A-Za-z0-9]{1,8})?\b")
_PRICE_STOCK_RE = re.compile(r"(?:价格|多少钱|标价|库存|现货|剩余数量|单价|list_price|stock)", re.IGNORECASE)
_CONCEPTUAL_HINTS_RE = re.compile(
    r"(?:什么是|原理|区别|为什么|如何设计|最佳实践|架构|机制|概念|解释|介绍|"
    r"what\s+is|how\s+does|why\s+does|explain|architecture|principle|best\s+practice|overview)",
    re.IGNORECASE,
)

# Self-Query deterministic patterns
_YEAR_AFTER_RE = re.compile(
    r"(?:(?:20\d{2})\s*年\s*(?:以后|之后|以来|起)|(?:after|since)\s+(20\d{2})(?:-(\d{2})-(\d{2}))?)",
    re.IGNORECASE,
)
_YEAR_BEFORE_RE = re.compile(
    r"(?:(?:20\d{2})\s*年\s*(?:以前|之前)|(?:before|until)\s+(20\d{2})(?:-(\d{2})-(\d{2}))?)",
    re.IGNORECASE,
)
_EXACT_YEAR_RE = re.compile(r"(?<!\d)(20\d{2})\s*(?:年|版)(?!\s*(?:以后|之后|以来|起|以前|之前))")
_VERSION_RE = re.compile(r"\b[vV](\d+(?:\.\d+){1,2})\b")
_PRICE_LTE_RE = re.compile(
    r"(?:价格|预算|费用|单价)?\s*(?:低于|不超过|小于|以内|under|below|<=)\s*[¥￥$]?\s*(\d+(?:\.\d+)?)\s*(?:元|块|cny|usd)?",
    re.IGNORECASE,
)
_PRICE_GTE_RE = re.compile(
    r"(?:价格|预算|费用|单价)?\s*(?:高于|不低于|大于|超过|以上|above|over|>=)\s*[¥￥$]?\s*(\d+(?:\.\d+)?)\s*(?:元|块|cny|usd)?",
    re.IGNORECASE,
)

DEFAULT_REGION_ALIASES: dict[str, str] = {
    "华东": "华东",
    "华东区": "华东",
    "华北": "华北",
    "华北区": "华北",
    "华南": "华南",
    "华南区": "华南",
    "西南": "西南",
    "西南区": "西南",
    "海外": "海外",
    "北美": "北美",
    "欧洲": "欧洲",
    "亚太": "亚太",
}


class QueryRewriter:
    """Rewrites colloquial, typo-laden, or multi-turn pronoun queries into standalone canonical queries."""

    def __init__(
        self,
        *,
        normalization_map: Mapping[str, str] | None = None,
        llm_rewrite_hook: LLMRewriteHook | None = None,
    ) -> None:
        self._norm_map: dict[str, str] = dict(normalization_map or {})
        self._llm_hook = llm_rewrite_hook

    def _normalize_deterministic(self, query: str) -> str:
        text = " ".join(query.strip().split())
        text = _FILLER_PREFIX_RE.sub("", text).strip()
        for src, dst in self._norm_map.items():
            if src and src in text:
                text = text.replace(src, dst)
        return " ".join(text.split())

    def _resolve_coreference_zero_llm(
        self,
        query: str,
        history: Sequence[tuple[str, str]],
    ) -> str:
        if not history or not _PRONOUN_RE.search(query):
            return query
        last_q, last_a = history[-1]
        # Prefer exact entity codes from the last turn; otherwise extract the leading topic phrase
        codes = _EXACT_CODE_RE.findall(f"{last_q} {last_a}")
        if codes:
            anchor = codes[0]
            if anchor not in query:
                return f"{anchor} {query}"
            return query
        topic = _FILLER_PREFIX_RE.sub("", last_q.strip()).strip("？?。！! ")
        if topic and len(topic) <= 48 and topic not in query:
            return f"关于「{topic}」：{query}"
        return query

    async def rewrite(
        self,
        query: str,
        *,
        conversation_history: Sequence[tuple[str, str]] = (),
    ) -> str:
        base = self._normalize_deterministic(query)
        if not base:
            return query.strip()
        if self._llm_hook is not None and (conversation_history or _PRONOUN_RE.search(base)):
            try:
                rewritten = (await self._llm_hook(base, conversation_history)).strip()
                if rewritten:
                    return " ".join(rewritten.split())
            except Exception:  # noqa: BLE001
                pass
        return self._resolve_coreference_zero_llm(base, conversation_history)


class QueryExpander:
    """Controlled domain synonym expansion generating bounded lexical/bilingual variants."""

    def __init__(
        self,
        *,
        synonyms: Mapping[str, Sequence[str]] | None = None,
        max_expansions: int = 2,
    ) -> None:
        self._max_expansions = max(0, int(max_expansions))
        self._lookup: dict[str, list[str]] = {}
        for canonical, alts in (synonyms or {}).items():
            group = [canonical.strip(), *[a.strip() for a in alts if a.strip()]]
            deduped = list(dict.fromkeys(g for g in group if g))
            for term in deduped:
                others = [g for g in deduped if g.lower() != term.lower()]
                if others:
                    self._lookup[term] = others

    def expand(self, query: str) -> list[str]:
        if self._max_expansions == 0 or not self._lookup:
            return []
        normalized = " ".join(query.strip().split())
        lowered = normalized.lower()
        expansions: list[str] = []
        for term, alts in self._lookup.items():
            if term.lower() in lowered:
                for alt in alts:
                    if alt.lower() in lowered:
                        continue
                    variant = re.sub(re.escape(term), alt, normalized, count=1, flags=re.IGNORECASE)
                    if variant != normalized and variant not in expansions:
                        expansions.append(variant)
                    if len(expansions) >= self._max_expansions:
                        return expansions
        return expansions


@dataclass(frozen=True, slots=True)
class SelfQueryResult:
    extracted_filter: FilterGroup | None
    extracted_category: str | None = None
    signals: tuple[str, ...] = ()


def merge_filter_groups(
    explicit_filter: FilterGroup | None,
    extracted_filter: FilterGroup | None,
) -> FilterGroup | None:
    """Monotonic AND merge: Self-Query filters can ONLY tighten explicit filters, NEVER relax them."""
    if explicit_filter is None:
        return extracted_filter
    if extracted_filter is None:
        return explicit_filter
    if not extracted_filter.predicates and not extracted_filter.groups:
        return explicit_filter
    if not explicit_filter.predicates and not explicit_filter.groups:
        return extracted_filter
    return FilterGroup(logic="AND", groups=[explicit_filter, extracted_filter])


class SelfQueryExtractor:
    """Extracts structured hard-filter predicates (`updated_at`, `attr.region`, `attr.version`, `attr.price`, `category`)."""

    def __init__(
        self,
        *,
        region_aliases: Mapping[str, str] | None = None,
        category_keywords: Mapping[str, Sequence[str]] | None = None,
        llm_extractor_hook: LLMSelfQueryHook | None = None,
    ) -> None:
        self._regions: dict[str, str] = dict(
            region_aliases if region_aliases is not None else DEFAULT_REGION_ALIASES
        )
        self._category_keywords: dict[str, tuple[str, ...]] = {
            cat: tuple(kws) for cat, kws in (category_keywords or {}).items()
        }
        self._llm_hook = llm_extractor_hook

    def extract_zero_llm(self, query: str) -> SelfQueryResult:
        predicates: list[FilterPredicate] = []
        signals: list[str] = []
        extracted_category: str | None = None

        # 1. Temporal predicates -> `updated_at`
        after_m = _YEAR_AFTER_RE.search(query)
        if after_m:
            year_match = re.search(r"(20\d{2})", after_m.group(0))
            if year_match:
                yr = year_match.group(1)
                mo = after_m.group(2) or "01"
                dy = after_m.group(3) or "01"
                iso_val = f"{yr}-{mo}-{dy}T00:00:00+00:00"
                predicates.append(FilterPredicate(field="updated_at", op="gte", value=iso_val))
                signals.append(f"updated_at>={yr}-{mo}-{dy}")

        before_m = _YEAR_BEFORE_RE.search(query)
        if before_m:
            year_match = re.search(r"(20\d{2})", before_m.group(0))
            if year_match:
                yr = year_match.group(1)
                mo = before_m.group(2) or "12"
                dy = before_m.group(3) or "31"
                iso_val = f"{yr}-{mo}-{dy}T23:59:59+00:00"
                predicates.append(FilterPredicate(field="updated_at", op="lte", value=iso_val))
                signals.append(f"updated_at<={yr}-{mo}-{dy}")

        if not after_m and not before_m:
            yr_m = _EXACT_YEAR_RE.search(query)
            if yr_m:
                yr = yr_m.group(1)
                predicates.append(
                    FilterPredicate(field="updated_at", op="gte", value=f"{yr}-01-01T00:00:00+00:00")
                )
                predicates.append(
                    FilterPredicate(field="updated_at", op="lte", value=f"{yr}-12-31T23:59:59+00:00")
                )
                signals.append(f"year={yr}")

        # 2. Region -> `attr.region`
        for alias in sorted(self._regions.keys(), key=len, reverse=True):
            if alias in query:
                canonical_region = self._regions[alias]
                predicates.append(FilterPredicate(field="attr.region", op="eq", value=canonical_region))
                signals.append(f"region={canonical_region}")
                break

        # 3. Version -> `attr.version`
        ver_m = _VERSION_RE.search(query)
        if ver_m:
            ver_str = f"v{ver_m.group(1)}"
            predicates.append(FilterPredicate(field="attr.version", op="eq", value=ver_str))
            signals.append(f"version={ver_str}")

        # 4. Price bounds -> `attr.price`
        lte_m = _PRICE_LTE_RE.search(query)
        if lte_m:
            val = float(lte_m.group(1))
            predicates.append(FilterPredicate(field="attr.price", op="lte", value=val))
            signals.append(f"price<={val}")

        gte_m = _PRICE_GTE_RE.search(query)
        if gte_m:
            val = float(gte_m.group(1))
            predicates.append(FilterPredicate(field="attr.price", op="gte", value=val))
            signals.append(f"price>={val}")

        # 5. Optional allowlisted category mapping
        lowered = query.lower()
        for cat, kws in self._category_keywords.items():
            if any(kw.lower() in lowered for kw in kws):
                extracted_category = cat
                signals.append(f"category={cat}")
                break

        filt = FilterGroup(logic="AND", predicates=predicates) if predicates else None
        return SelfQueryResult(
            extracted_filter=filt,
            extracted_category=extracted_category,
            signals=tuple(signals),
        )

    async def extract(self, query: str) -> SelfQueryResult:
        det = self.extract_zero_llm(query)
        if self._llm_hook is not None:
            try:
                llm_filt = await self._llm_hook(query)
                merged = merge_filter_groups(det.extracted_filter, llm_filt)
                return SelfQueryResult(
                    extracted_filter=merged,
                    extracted_category=det.extracted_category,
                    signals=(*det.signals, "llm_self_query") if llm_filt is not None else det.signals,
                )
            except Exception:  # noqa: BLE001
                pass
        return det


class HyDEGenerator:
    """Opt-in Hypothetical Document Embeddings (HyDE) generator with strict anti-hallucination guardrails.

    Automatically skips HyDE when:
    - `enabled=False` or no LLM hook is configured;
    - `disable_for_finetuned_retriever=True` (domain fine-tuned bi-encoders often degrade with small-LLM HyDE);
    - Query contains exact identifiers/error codes/SKUs or price/stock lookups;
    - Query is too short or non-conceptual.
    """

    def __init__(
        self,
        *,
        llm_hyde_hook: LLMHyDEHook | None = None,
        enabled: bool = False,
        disable_for_finetuned_retriever: bool = False,
        channel_weight: float = 0.65,
        max_doc_chars: int = 600,
    ) -> None:
        self._llm_hook = llm_hyde_hook
        self.enabled = enabled
        self.disable_for_finetuned_retriever = disable_for_finetuned_retriever
        self.channel_weight = max(0.1, min(1.0, float(channel_weight)))
        self._max_doc_chars = max(120, int(max_doc_chars))

    def should_apply(self, query: str, *, exact_codes: Sequence[str] = ()) -> tuple[bool, str]:
        if not self.enabled:
            return False, "hyde_disabled"
        if self.disable_for_finetuned_retriever:
            return False, "disabled_for_finetuned_retriever"
        if self._llm_hook is None:
            return False, "no_hyde_llm_hook"
        cleaned = query.strip()
        if len(cleaned) < 8:
            return False, "query_too_short"
        if exact_codes or _EXACT_CODE_RE.search(cleaned):
            return False, "blocked_exact_code_query"
        if _PRICE_STOCK_RE.search(cleaned):
            return False, "blocked_structured_lookup"
        if not _CONCEPTUAL_HINTS_RE.search(cleaned):
            return False, "not_conceptual_query"
        return True, "eligible_conceptual_query"

    async def generate(self, query: str, *, exact_codes: Sequence[str] = ()) -> str | None:
        ok, _reason = self.should_apply(query, exact_codes=exact_codes)
        if not ok or self._llm_hook is None:
            return None
        try:
            hypothetical = (await self._llm_hook(query)).strip()
            if not hypothetical:
                return None
            return hypothetical[: self._max_doc_chars]
        except Exception:  # noqa: BLE001
            return None
