"""Engine 5A: 3-tier caching (L1 Content-Hash, L2 Prompt Cache w/ _cache_off & 15-RPM sharding, L3 Guarded Semantic) & 3s Coalescing."""

from __future__ import annotations

import asyncio
import copy
import math
import re
from collections import OrderedDict, deque
from collections.abc import Callable, Coroutine
from dataclasses import dataclass, field
from typing import Any

from meowgate.domain.models import NormalizedUsage, ProviderName
from meowgate.domain.ports import ClockPort, SystemClock, sha256_hex


@dataclass(slots=True)
class _L1Entry:
    value: Any
    expires_mono: float


class ExactContentHashCache:
    """L1 bounded LRU cache keyed by SHA-256(tenant, model, prompt_ver, schema, input, params) with deep-copy isolation."""

    def __init__(self, *, max_entries: int = 4096, clock: ClockPort | None = None) -> None:
        self._max = max(1, max_entries)
        self._clock = clock or SystemClock()
        self._store: OrderedDict[str, _L1Entry] = OrderedDict()
        self.hits = 0
        self.misses = 0

    @staticmethod
    def build_key(
        *,
        tenant_id: str,
        model_id: str,
        prompt_version: str,
        schema_hash: str,
        normalized_input: Any,
        decoding_params: dict[str, Any] | None = None,
    ) -> str:
        return sha256_hex(
            {
                "tenant_id": tenant_id,
                "model_id": model_id,
                "prompt_version": prompt_version,
                "schema_hash": schema_hash,
                "input": normalized_input,
                "params": decoding_params or {},
            }
        )

    def get(self, key: str) -> Any | None:
        now = self._clock.monotonic_seconds()
        entry = self._store.get(key)
        if entry is None:
            self.misses += 1
            return None
        if now > entry.expires_mono:
            self._store.pop(key, None)
            self.misses += 1
            return None
        self._store.move_to_end(key)
        self.hits += 1
        return copy.deepcopy(entry.value)

    def set(self, key: str, value: Any, *, ttl_seconds: float = 300.0) -> None:
        if value is None:
            return
        now = self._clock.monotonic_seconds()
        self._store[key] = _L1Entry(value=copy.deepcopy(value), expires_mono=now + max(1.0, ttl_seconds))
        self._store.move_to_end(key)
        while len(self._store) > self._max:
            self._store.popitem(last=False)

    def invalidate_all(self) -> int:
        n = len(self._store)
        self._store.clear()
        return n


@dataclass(slots=True)
class PromptCachePolicyManager:
    """L2 Server-Side Prompt Cache discipline: pricing-aware _cache_off, 15-RPM sharding, provider hints & cliff alert."""

    cliff_drop_threshold: float = 0.15
    max_alerts: int = 256
    max_scopes: int = 1024
    last_prefix_hash: str | None = None
    last_hit_ratio: float | None = None
    alerts: deque[dict[str, Any]] = field(default_factory=lambda: deque(maxlen=256))
    _scope_prefix: OrderedDict[str, str] = field(default_factory=OrderedDict)
    _scope_ratio: OrderedDict[str, float] = field(default_factory=OrderedDict)

    @staticmethod
    def should_enable_explicit_cache_write(
        *,
        expected_reuse_count: int,
        prefix_tokens: int,
        write_multiplier: float = 1.25,
        min_cacheable_tokens: int = 1024,
    ) -> bool:
        """Pricing-aware `_cache_off` switch preventing the +14% one-shot explicit-cache anti-pattern."""
        if prefix_tokens < min_cacheable_tokens:
            return False
        return not (write_multiplier > 1.0 and expected_reuse_count < 2)

    @staticmethod
    def should_inline_full_rubric(*, rule_count: int, estimated_rpm: float, total_rubric_tokens: int) -> bool:
        """Avoids the 87%->1% Progressive Disclosure Cache Paradox on high-QPS bounded System-1 rulebooks."""
        return rule_count <= 50 and total_rubric_tokens <= 12_000 and estimated_rpm >= 5.0

    @staticmethod
    def compute_sharded_cache_key(
        *,
        base_key: str,
        estimated_rpm: float,
        routing_hint: str = "",
        rpm_per_bucket: float = 15.0,
    ) -> str:
        """Shards `prompt_cache_key` above ~15 RPM to avoid cold-replica spillover."""
        buckets = max(1, math.ceil(estimated_rpm / max(1.0, rpm_per_bucket)))
        if buckets == 1:
            return base_key
        slot = int(sha256_hex(f"{base_key}:{routing_hint}")[:8], 16) % buckets
        return f"{base_key}:b{slot}"

    @staticmethod
    def build_provider_cache_hints(
        *,
        provider: ProviderName,
        cache_key: str,
        enable_explicit_write: bool,
        use_1h_ttl: bool = False,
    ) -> dict[str, Any]:
        hints: dict[str, Any] = {"prompt_cache_key": cache_key}
        if not enable_explicit_write:
            hints["explicit_cache_write"] = False
            return hints
        if provider == ProviderName.ANTHROPIC:
            # 1h breakpoint MUST precede 5m breakpoint per Anthropic ordering invariant
            hints["cache_breakpoints"] = (
                [{"ttl": "1h", "slot": "system"}, {"ttl": "5m", "slot": "examples"}]
                if use_1h_ttl
                else [{"ttl": "5m", "slot": "system"}]
            )
            hints["bedrock_tool_node_cache_point"] = True
        elif provider == ProviderName.OPENAI:
            hints["prompt_cache_retention"] = "24h"
        elif provider == ProviderName.LOCAL:
            hints["qwen_filler_block"] = " "
        return hints

    def audit_turn(
        self,
        *,
        system_prefix: str,
        usage: NormalizedUsage,
        scope_key: str = "default",
    ) -> dict[str, Any] | None:
        fp = sha256_hex(system_prefix)
        prev = self._scope_prefix.get(scope_key)
        self._scope_prefix[scope_key] = fp
        self._scope_prefix.move_to_end(scope_key)
        while len(self._scope_prefix) > self.max_scopes:
            self._scope_prefix.popitem(last=False)
        if scope_key == "default":
            self.last_prefix_hash = fp
        if prev is not None and fp != prev:
            alert = {"kind": "prefix_mutation", "scope": scope_key, "previous": prev[:12], "current": fp[:12]}
            self.alerts.append(alert)
            return alert
        if usage.full_input_tokens <= 0:
            return None
        ratio = usage.cache_hit_ratio
        prev_ratio = self._scope_ratio.get(scope_key)
        self._scope_ratio[scope_key] = ratio
        self._scope_ratio.move_to_end(scope_key)
        while len(self._scope_ratio) > self.max_scopes:
            self._scope_ratio.popitem(last=False)
        if scope_key == "default":
            self.last_hit_ratio = ratio
        if prev_ratio is not None and (prev_ratio - ratio) > self.cliff_drop_threshold:
            cliff_alert: dict[str, Any] = {
                "kind": "cache_hit_cliff",
                "scope": scope_key,
                "previous_ratio": round(prev_ratio, 4),
                "current_ratio": round(ratio, 4),
            }
            self.alerts.append(cliff_alert)
            return cliff_alert
        return None


_ENTITY_ID_RE = re.compile(r"(?:\b[A-Z]{2,5}-\d{2,}\b|\b\d{4,}\b|订单\s*\d+|SKU\s*[A-Za-z0-9-]+)", re.IGNORECASE)
_NEGATION_WORDS = (
    "不能",
    "不要",
    "取消",
    "退货",
    "退款",
    "拒绝",
    "禁用",
    "不是",
    "无法",
    "not ",
    "don't",
    "cancel",
    "refund",
    "disable",
    "never",
)
_VOLATILE_WORDS = ("价格", "报价", "库存", "余额", "状态", "发货", "物流", "price", "stock", "balance", "status")
_TOKEN_RE = re.compile(r"[a-z0-9_]+|[\u4e00-\u9fff]", re.IGNORECASE)


def _tokenize_cjk_and_word(text: str) -> set[str]:
    raw = _TOKEN_RE.findall(text.lower())
    out = set(raw)
    cjk_only = [t for t in raw if len(t) == 1 and "\u4e00" <= t <= "\u9fff"]
    for i in range(len(cjk_only) - 1):
        out.add(cjk_only[i] + cjk_only[i + 1])
    return out


@dataclass(slots=True)
class _SemanticEntry:
    tenant_id: str
    acl_roles: frozenset[str]
    data_version: str
    query_text: str
    tokens: set[str]
    entities: frozenset[str]
    response: Any
    expires_mono: float


class RestrictedSemanticCache:
    """L3 Semantic Cache — OFF by default; strictly read-only public FAQ with Entity/Negation/Volatile/Tenant guards."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        similarity_threshold: float = 0.93,
        max_entries: int = 2048,
        clock: ClockPort | None = None,
    ) -> None:
        self.enabled = enabled
        self.similarity_threshold = similarity_threshold
        self._max = max(1, max_entries)
        self._clock = clock or SystemClock()
        self._entries: list[_SemanticEntry] = []

    @staticmethod
    def is_eligible(query: str) -> tuple[bool, str]:
        low = query.lower()
        if _ENTITY_ID_RE.search(query) is not None:
            return False, "entity_id_present"
        if any(w in low for w in _NEGATION_WORDS):
            return False, "negation_or_write_word_present"
        if any(w in low for w in _VOLATILE_WORDS):
            return False, "volatile_realtime_fact_forbidden"
        return True, "eligible"

    @staticmethod
    def _extract_subject_nouns(query: str) -> frozenset[str]:
        # Guard against near-synonym confusion across distinct entity nouns (e.g. invoice vs contract).
        nouns = re.findall(r"(?:键盘|鼠标|发票|合同|工单|账户|节点|服务|订单|审批|[A-Z]{2,}\d*)", query)
        return frozenset(n.lower() for n in nouns)

    def put(
        self,
        *,
        tenant_id: str,
        acl_roles: tuple[str, ...],
        data_version: str,
        query: str,
        response: Any,
        ttl_seconds: float = 300.0,
    ) -> bool:
        if not self.enabled or response is None:
            return False
        ok, _ = self.is_eligible(query)
        if not ok:
            return False
        now = self._clock.monotonic_seconds()
        self._entries.append(
            _SemanticEntry(
                tenant_id=tenant_id,
                acl_roles=frozenset(acl_roles),
                data_version=data_version,
                query_text=query,
                tokens=_tokenize_cjk_and_word(query),
                entities=self._extract_subject_nouns(query),
                response=copy.deepcopy(response),
                expires_mono=now + max(1.0, ttl_seconds),
            )
        )
        if len(self._entries) > self._max:
            self._entries = self._entries[-self._max :]
        return True

    def lookup(
        self,
        *,
        tenant_id: str,
        acl_roles: tuple[str, ...],
        data_version: str,
        query: str,
    ) -> tuple[Any | None, str]:
        if not self.enabled:
            return None, "disabled"
        ok, reason = self.is_eligible(query)
        if not ok:
            return None, f"bypassed:{reason}"
        now = self._clock.monotonic_seconds()
        q_tokens = _tokenize_cjk_and_word(query)
        q_entities = self._extract_subject_nouns(query)
        caller_roles = frozenset(acl_roles)
        best_sim = 0.0
        best_resp: Any | None = None

        for ent in self._entries:
            if now > ent.expires_mono:
                continue
            # Mandatory tenant + ACL + data_version pre-filter!
            if ent.tenant_id != tenant_id or ent.data_version != data_version:
                continue
            if ent.acl_roles and not (ent.acl_roles & caller_roles):
                continue
            # Entity guard: distinct subject nouns MUST match!
            if ent.entities != q_entities:
                continue
            union = q_tokens | ent.tokens
            sim = (len(q_tokens & ent.tokens) / len(union)) if union else 0.0
            if sim >= self.similarity_threshold and sim > best_sim:
                best_sim = sim
                best_resp = ent.response
        if best_resp is not None:
            return copy.deepcopy(best_resp), f"hit:{best_sim:.4f}"
        return None, "miss"


class RequestCoalescer:
    """~3s in-flight burst deduplicator coalescing identical concurrent queries onto one upstream call."""

    def __init__(self) -> None:
        self._inflight: dict[str, asyncio.Task[Any]] = {}
        self._waiters: dict[str, int] = {}
        self.coalesced_count = 0

    async def run(self, key: str, coro_factory: Callable[[], Coroutine[Any, Any, Any]]) -> Any:
        existing = self._inflight.get(key)
        if existing is not None:
            self.coalesced_count += 1
            self._waiters[key] = self._waiters.get(key, 0) + 1
            try:
                return copy.deepcopy(await asyncio.shield(existing))
            finally:
                rem = self._waiters.get(key, 1) - 1
                if rem <= 0:
                    self._waiters.pop(key, None)
                    if existing.done():
                        self._inflight.pop(key, None)
                else:
                    self._waiters[key] = rem

        task: asyncio.Task[Any] = asyncio.create_task(coro_factory())
        self._inflight[key] = task
        self._waiters[key] = 1

        def _cleanup(_t: asyncio.Task[Any]) -> None:
            if self._inflight.get(key) is _t:
                self._inflight.pop(key, None)

        task.add_done_callback(_cleanup)
        try:
            # Shield the leader too so cancelling the leader does NOT abort followers!
            res = await asyncio.shield(task)
            return copy.deepcopy(res)
        finally:
            rem = self._waiters.get(key, 1) - 1
            if rem <= 0:
                self._waiters.pop(key, None)
                if not task.done():
                    task.cancel()
            else:
                self._waiters[key] = rem
