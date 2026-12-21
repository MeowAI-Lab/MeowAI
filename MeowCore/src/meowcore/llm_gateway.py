"""Unified Cross-Provider Model Router with Prompt Cache Protection & Verbatim Reasoning Passback.

Implements Ch02 + Ch05 §5.4 + Ch20 §20.2 + LangChain `ModelFallbackMiddleware`:
1. Preserves encrypted reasoning blocks verbatim (`thinking`/`signature`, `encrypted_content`, `thought_signature`).
2. Strips provider-specific headers/markers (`cache-control`, `x-session-affinity`, `anthropic-beta`) when
   failing over to a different provider so fallback never cascades into HTTP 400.
3. Protects Prompt Cache: freezes static `tools` array (sub-setting via `allowed_tools`), generates
   sharded `prompt_cache_key` (15 RPM shard affinity) & Prefix-Aware cluster replica routing.
4. Enforces `zero_data_retention` and `inference_geo` pinning on every request.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

_PROVIDER_SPECIFIC_HEADERS_TO_STRIP: dict[str, set[str]] = {
    "anthropic": {"x-session-affinity", "x-openai-organization"},
    "openai": {"anthropic-beta", "x-session-affinity"},
    "gemini": {"anthropic-beta", "x-session-affinity"},
    "vllm_local": {"anthropic-beta"},
}


@dataclass(frozen=True)
class RoutedModelPlan:
    provider: str
    model_id: str
    prompt_cache_key: str
    prefix_affinity_replica: int
    headers: dict[str, str]
    preserved_reasoning_blocks: list[dict[str, Any]]
    stripped_incompatible_fields: list[str]
    zdr_enforced: bool
    inference_geo: str
    allowed_tools_subset: list[str] = field(default_factory=list)


class UnifiedModelRouter:
    """Routes multi-template model calls with cache affinity, failover hygiene & compliance pinning."""

    def __init__(
        self,
        *,
        zdr_enforced: bool = True,
        inference_geo: str = "cn-shanghai",
        vllm_replica_count: int = 4,
    ) -> None:
        self.zdr_enforced = zdr_enforced
        self.inference_geo = inference_geo
        self.vllm_replica_count = max(1, vllm_replica_count)
        self._org_shard_counters: dict[str, int] = {}

    def build_prompt_cache_key(
        self,
        *,
        org_id: str,
        system_prefix: str,
        frozen_tool_names: list[str],
        rpm_shard_bucket: int = 0,
    ) -> str:
        """Compute deterministic sharded `prompt_cache_key` (respects ~15 RPM affinity cap)."""
        canonical = f"{org_id}|{system_prefix}|{','.join(sorted(frozen_tool_names))}"
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:20]
        return f"pck_{digest}_s{rpm_shard_bucket % 4}"

    def prepare_request(
        self,
        *,
        org_id: str,
        target_provider: str,
        model_id: str,
        system_prefix: str,
        frozen_tools: list[str],
        allowed_tools_subset: list[str] | None = None,
        incoming_headers: dict[str, str] | None = None,
        reasoning_blocks: list[dict[str, Any]] | None = None,
        is_cross_provider_fallback: bool = False,
        rpm_shard_bucket: int | None = None,
        shard_key: str | None = None,
    ) -> RoutedModelPlan:
        """Prepare provider-safe request preserving reasoning blocks & stripping foreign fallback headers."""
        headers = dict(incoming_headers or {})
        stripped: list[str] = []

        forbidden = _PROVIDER_SPECIFIC_HEADERS_TO_STRIP.get(target_provider.lower(), set())
        for hk in list(headers.keys()):
            if hk.lower() in forbidden or (
                is_cross_provider_fallback
                and hk.lower() in ("cache-control", "cache_control", "x-session-affinity", "anthropic-beta")
            ):
                headers.pop(hk, None)
                stripped.append(hk)

        preserved: list[dict[str, Any]] = []
        for blk in reasoning_blocks or []:
            blk_provider = str(blk.get("provider", target_provider)).lower()
            if is_cross_provider_fallback and blk_provider != target_provider.lower():
                stripped.append(f"foreign_reasoning:{blk_provider}")
                continue
            preserved.append(dict(blk))

        if rpm_shard_bucket is not None:
            resolved_shard = rpm_shard_bucket
        elif shard_key is not None:
            resolved_shard = int(hashlib.sha256(shard_key.encode("utf-8")).hexdigest()[:8], 16) % 4
        else:
            resolved_shard = self._org_shard_counters.get(org_id, 0)
            self._org_shard_counters[org_id] = (resolved_shard + 1) % 4

        cache_key = self.build_prompt_cache_key(
            org_id=org_id,
            system_prefix=system_prefix,
            frozen_tool_names=frozen_tools,
            rpm_shard_bucket=resolved_shard,
        )
        replica = int(hashlib.sha256(cache_key.encode()).hexdigest()[:8], 16) % self.vllm_replica_count

        headers["X-Inference-Geo"] = self.inference_geo
        if self.zdr_enforced:
            headers["X-Zero-Data-Retention"] = "true"

        return RoutedModelPlan(
            provider=target_provider,
            model_id=model_id,
            prompt_cache_key=cache_key,
            prefix_affinity_replica=replica,
            headers=headers,
            preserved_reasoning_blocks=preserved,
            stripped_incompatible_fields=stripped,
            zdr_enforced=self.zdr_enforced,
            inference_geo=self.inference_geo,
            allowed_tools_subset=list(allowed_tools_subset or frozen_tools),
        )
