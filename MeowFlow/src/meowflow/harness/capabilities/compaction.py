"""Slot 1: Context Engineering, Prompt Cache Stability, Sawtooth Cleanup & 4-Step BFS Compaction."""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from meowcore.cache_monitor import ArtifactOffloader, PromptCachePolicyManager
from meowcore.compaction import (
    build_structured_compaction_summary,
    estimate_messages_tokens_cjk,
)

from meowflow.domain.errors import ToolResultEnvelope
from meowflow.domain.models import Message, ModelResponse, ToolResult, UsageMetrics
from meowflow.domain.ports import sha256_hex
from meowflow.harness.bus import BaseCapability
from meowflow.harness.context import ModelRequest, RunContext, ToolExecutionRequest


def slice_unicode_safe(text: str, max_chars: int) -> str:
    """Slice text strictly on Unicode codepoint boundaries (never splits UTF-8/surrogates)."""
    if max_chars <= 0:
        return ""
    if len(text) <= max_chars:
        return text
    return text[:max_chars]


def encode_toon_rows(rows: Sequence[dict[str, Any]]) -> str:
    """Encode homogeneous dict rows into compact TOON pipe-delimited table format."""
    if not rows:
        return ""
    headers = sorted({k for row in rows for k in row})
    lines = ["|".join(headers)]
    for row in rows:
        lines.append("|".join(str(row.get(h, "")).replace("\n", " ") for h in headers))
    return "\n".join(lines)


def build_provider_cache_hints(
    *,
    provider: str,
    messages: Sequence[Message],
    prompt_cache_key: str | None = None,
) -> dict[str, Any]:
    """Build cross-provider prompt cache hints avoiding known Bedrock & Qwen pitfalls."""
    hints: dict[str, Any] = {}
    if prompt_cache_key:
        hints["prompt_cache_key"] = prompt_cache_key
    lower = provider.lower()
    if lower == "anthropic":
        hints["cache_breakpoints"] = ["system", "tools", "prefix_anchor"]
        hints["ttl_order"] = ["1h", "5m"]
    elif lower == "bedrock":
        # Pitfall fix: Bedrock needs cachePoint on last tool message too, not user-only.
        last_tool_idx = max(
            (i for i, m in enumerate(messages) if m.role == "tool"),
            default=None,
        )
        hints["cache_point_indices"] = [idx for idx in (0, last_tool_idx) if idx is not None]
    elif lower == "qwen":
        hints["single_chunk_filler"] = " "
    elif lower == "openai":
        hints["prompt_cache_retention"] = "24h"
    return hints


@dataclass(slots=True)
class SpillStore:
    """SHA-256 content-addressed memory/disk spill store backed by `meowcore.cache_monitor.ArtifactOffloader`."""

    base_dir: Path | None = None
    ttl_seconds: float = 3600.0
    _blobs: dict[str, str] = field(default_factory=dict)
    _offloader: ArtifactOffloader | None = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.base_dir is not None:
            self._offloader = ArtifactOffloader(
                self.base_dir,
                char_threshold=100,
                ttl_seconds=self.ttl_seconds,
            )

    def spill(self, content: str, *, preview_chars: int = 2000) -> dict[str, Any]:
        digest = sha256_hex(content)
        self._blobs[digest] = content
        preview = slice_unicode_safe(content, preview_chars)
        disk_path: str | None = None
        if self._offloader is not None:
            _, art = self._offloader.offload_if_oversized(content, prefix="spill")
            if art is not None:
                disk_path = str(art.path)
        result: dict[str, Any] = {
            "persisted_output": f"<persisted-output sha256=\"{digest}\" chars=\"{len(content)}\">",
            "sha256": digest,
            "total_chars": len(content),
            "preview": preview,
        }
        if disk_path is not None:
            result["disk_path"] = disk_path
        return result

    def sweep_expired(self, *, now_epoch: float | None = None) -> int:
        if self._offloader is None:
            return 0
        return self._offloader.sweep_expired(now_epoch=now_epoch)

    def read_range(self, digest: str, *, start_line: int = 1, limit_lines: int = 100) -> str:
        raw = self._blobs[digest]
        if sha256_hex(raw) != digest:
            raise ValueError(f"Spill blob integrity mismatch for {digest}")
        lines = raw.splitlines()
        start_idx = max(0, start_line - 1)
        return "\n".join(lines[start_idx : start_idx + max(1, limit_lines)])


@dataclass(slots=True)
class CacheHealthMonitor:
    """Monitors prompt cache hit rate via `meowcore.cache_monitor.PromptCachePolicyManager`."""

    drop_threshold: float = 0.20
    last_hit_ratio: float | None = None
    alerts: list[dict[str, Any]] = field(default_factory=list)
    _manager: PromptCachePolicyManager = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._manager = PromptCachePolicyManager(cliff_drop_threshold=self.drop_threshold)

    def record(self, usage: UsageMetrics, *, prefix_text: str = "") -> dict[str, Any] | None:
        full_in = usage.full_context_tokens
        if full_in <= 0:
            return None
        prev_ratio = self.last_hit_ratio
        audit = self._manager.audit_turn(
            serialized_prefix=prefix_text,
            input_tokens=max(0, full_in - usage.cache_read_tokens),
            cache_read_tokens=usage.cache_read_tokens,
        )
        ratio = usage.cache_read_tokens / full_in
        alert: dict[str, Any] | None = None
        if audit.hit_cliff_alert and prev_ratio is not None:
            alert = {
                "previous_hit_ratio": round(prev_ratio, 4),
                "current_hit_ratio": round(ratio, 4),
                "drop": round(prev_ratio - ratio, 4),
            }
            self.alerts.append(alert)
        self.last_hit_ratio = ratio
        return alert


@dataclass(frozen=True, slots=True)
class CompactionSidecar:
    """Non-destructive compaction snapshot keyed by v2 SHA-256 prefix fingerprint."""

    prefix_fingerprint: str
    cutoff_message_id: str
    summary_message: Message
    original_message_count: int


def _atomic_message_components(messages: Sequence[Message]) -> list[list[int]]:
    """Group assistant tool_calls and their paired tool_result messages into atomic BFS closures."""
    n = len(messages)
    call_id_to_indices: dict[str, list[int]] = {}
    for idx, msg in enumerate(messages):
        for tc in msg.tool_calls:
            call_id_to_indices.setdefault(tc.call_id, []).append(idx)
        if msg.tool_result is not None:
            call_id_to_indices.setdefault(msg.tool_result.call_id, []).append(idx)

    adj: list[set[int]] = [set() for _ in range(n)]
    for indices in call_id_to_indices.values():
        for a in indices:
            for b in indices:
                if a != b:
                    adj[a].add(b)

    visited: set[int] = set()
    components: list[list[int]] = []
    for i in range(n):
        if i in visited:
            continue
        queue = [i]
        comp: list[int] = []
        visited.add(i)
        while queue:
            cur = queue.pop(0)
            comp.append(cur)
            for nb in sorted(adj[cur]):
                if nb not in visited:
                    visited.add(nb)
                    queue.append(nb)
        components.append(sorted(comp))
    return components


def project_tool_pair_closure(
    messages: Sequence[Message],
    *,
    target_count: int,
) -> list[Message]:
    """4-phase BFS tool-pair closure projection preserving system, pinned, first/last user & pairs."""
    if len(messages) <= target_count:
        return list(messages)

    first_user_idx = next((i for i, m in enumerate(messages) if m.role == "user"), None)
    last_user_idx = max((i for i, m in enumerate(messages) if m.role == "user"), default=None)

    protected_indices: set[int] = set()
    for idx, msg in enumerate(messages):
        if msg.role in ("system", "developer") or msg.pinned:
            protected_indices.add(idx)
    if first_user_idx is not None:
        protected_indices.add(first_user_idx)
    if last_user_idx is not None:
        protected_indices.add(last_user_idx)

    components = _atomic_message_components(messages)
    keep_indices: set[int] = set()
    droppable_components: list[list[int]] = []

    for comp in components:
        if any(idx in protected_indices for idx in comp):
            keep_indices.update(comp)
        else:
            droppable_components.append(comp)

    # Keep newest droppable components from the live tail until target_count is reached.
    for comp in reversed(droppable_components):
        if len(keep_indices) + len(comp) <= target_count or not keep_indices:
            keep_indices.update(comp)

    return [messages[i] for i in sorted(keep_indices)]


def truncate_to_last_compaction(messages: Sequence[Message]) -> list[Message]:
    """Keep system prefix + messages from the latest compaction boundary onward (prevents HTTP 413)."""
    if not messages:
        return []
    last_boundary = max(
        (
            i
            for i, m in enumerate(messages)
            if m.message_id.startswith("compact_summary_")
        ),
        default=None,
    )
    if last_boundary is None:
        return list(messages)
    prefix = [m for m in messages[:last_boundary] if m.role in ("system", "developer") or m.pinned]
    return prefix + list(messages[last_boundary:])


def compute_v2_prefix_fingerprint(messages: Sequence[Message]) -> str:
    """Stable SHA-256 prefix fingerprint stripping volatile IDs to prevent summary-of-summary drift."""
    stable_payload = [
        {
            "role": m.role,
            "content": m.content,
            "tool_calls": [tc.name for tc in m.tool_calls],
            "tool_name": m.tool_result.tool_name if m.tool_result else None,
        }
        for m in messages
    ]
    return sha256_hex(stable_payload)


class ContextCompactionCapability(BaseCapability):
    """Slot 4: Prefix Cache lock, Sawtooth batching, Spill-to-Disk, BFS Snip & Non-Destructive Summary."""

    capability_id = "context_compaction"
    runs_after = ("observability", "budget_and_loop", "security_guardrails")
    runs_before = ("gateway_resilience", "policy_authz", "verifier_gate")

    def __init__(
        self,
        *,
        max_single_tool_chars: int = 30_000,
        max_batch_tool_chars: int = 200_000,
        snip_trigger_messages: int = 50,
        snip_target_messages: int = 30,
        keep_recent_results: int = 3,
        context_token_watermark: int = 80_000,
        sawtooth_clear_every: int = 5,
        sawtooth_stale_bytes: int = 65_536,
        spill_store: SpillStore | None = None,
    ) -> None:
        self.max_single_tool_chars = max_single_tool_chars
        self.max_batch_tool_chars = max_batch_tool_chars
        self.snip_trigger_messages = snip_trigger_messages
        self.snip_target_messages = snip_target_messages
        self.keep_recent_results = keep_recent_results
        self.context_token_watermark = context_token_watermark
        self.sawtooth_clear_every = max(1, sawtooth_clear_every)
        self.sawtooth_stale_bytes = sawtooth_stale_bytes
        self.spill_store = spill_store or SpillStore()
        self.cache_health = CacheHealthMonitor()
        self.sidecars: dict[str, CompactionSidecar] = {}
        self._underestimate_factor: float = 1.0
        self._stale_bytes_accumulated: int = 0
        self._last_observed_full_tokens: int = 0

    @property
    def underestimate_factor(self) -> float:
        return self._underestimate_factor

    def estimate_tokens(self, messages: Sequence[Message]) -> int:
        return estimate_messages_tokens_cjk(messages, underestimate_factor=self._underestimate_factor)

    def calibrate_estimator(self, estimated_tokens: int, actual_full_tokens: int) -> None:
        if estimated_tokens > 0 and actual_full_tokens > 0:
            ratio = actual_full_tokens / estimated_tokens
            self._underestimate_factor = min(4.0, max(1.0, ratio))
        self._last_observed_full_tokens = actual_full_tokens

    def _micro_compact_tool_results(self, messages: list[Message]) -> list[Message]:
        """Fold older bulky tool results while keeping the latest keep_recent_results intact."""
        tool_indices = [i for i, m in enumerate(messages) if m.role == "tool"]
        if len(tool_indices) <= self.keep_recent_results:
            return messages
        fold_targets = set(tool_indices[: -self.keep_recent_results])
        updated: list[Message] = []
        for idx, msg in enumerate(messages):
            if idx in fold_targets and msg.tool_result is not None and len(msg.content) > 160:
                spilled = self.spill_store.spill(msg.content, preview_chars=120)
                folded_env = ToolResultEnvelope.success(
                    {"compacted_handle": spilled["sha256"], "preview": spilled["preview"]},
                    truncated=True,
                )
                updated.append(
                    msg.model_copy(
                        update={
                            "content": f"[micro-compacted tool output sha256={spilled['sha256'][:12]}]",
                            "tool_result": msg.tool_result.model_copy(
                                update={"envelope": folded_env}
                            ),
                        }
                    )
                )
            else:
                updated.append(msg)
        return updated

    def compact_history_non_destructive(
        self,
        *,
        ctx: RunContext[Any],
        messages: Sequence[Message],
    ) -> list[Message]:
        """Create/reuse a non-destructive sidecar summary pinning <original_question> & safety rules."""
        prefix_fp = compute_v2_prefix_fingerprint(messages)
        if prefix_fp in self.sidecars:
            sidecar = self.sidecars[prefix_fp]
        else:
            structured = build_structured_compaction_summary(messages)
            summary_msg = Message(
                message_id=f"compact_summary_{ctx.env.id_gen.next_id('cmp')}",
                role="developer",
                content=structured.render_xml(),
                pinned=False,
            )
            sidecar = CompactionSidecar(
                prefix_fingerprint=prefix_fp,
                cutoff_message_id=messages[-1].message_id if messages else "",
                summary_message=summary_msg,
                original_message_count=len(messages),
            )
            self.sidecars[prefix_fp] = sidecar

        system_prefix = [m for m in messages if m.role == "system"]
        pinned_keep = [m for m in messages if m.pinned and m.role != "system"]
        # Keep the latest live user turn after summary boundary
        tail_user = [m for m in messages[-2:] if m.role == "user" and not m.pinned]
        return [*system_prefix, *pinned_keep, sidecar.summary_message, *tail_user]

    def unload_completed_skills(self, messages: list[Message]) -> list[Message]:
        """Unload bulky loaded SKILL.md bodies once skill execution is complete."""
        cleaned: list[Message] = []
        for msg in messages:
            if (
                msg.role == "tool"
                and msg.tool_result is not None
                and msg.tool_result.tool_name in ("skill_read", "load_skill")
                and len(msg.content) > 512
            ):
                cleaned.append(
                    msg.model_copy(
                        update={"content": f"[unloaded completed skill body: {msg.message_id}]"}
                    )
                )
            else:
                cleaned.append(msg)
        return cleaned

    async def on_before_model_request(
        self,
        ctx: RunContext[Any],
        request: ModelRequest,
    ) -> ModelRequest:
        # 1. Lock stable sorted tool definitions to preserve prefix KV cache!
        if request.tools:
            request.tools = tuple(sorted(request.tools, key=lambda t: t.name))

        # 2. Enforce anti-413 truncation to latest compaction boundary
        msgs = truncate_to_last_compaction(request.messages)

        # 3. Sawtooth batched cleanup (only rewrite on periodic/byte threshold to protect KV cache)
        if ctx.step > 0 and (
            ctx.step % self.sawtooth_clear_every == 0
            or self._stale_bytes_accumulated >= self.sawtooth_stale_bytes
        ):
            msgs = self.unload_completed_skills(msgs)
            msgs = self._micro_compact_tool_results(msgs)
            self._stale_bytes_accumulated = 0

        # 4. Hysteresis snip_compact with BFS tool-pair closure protection
        if len(msgs) >= self.snip_trigger_messages:
            msgs = project_tool_pair_closure(msgs, target_count=self.snip_target_messages)
            ctx.emit_event(
                "context_snip_compacted",
                {"resulting_messages": len(msgs)},
            )

        # 5. Full-context watermark compaction check (counts input + cache_read + cache_write!)
        est = max(self.estimate_tokens(msgs), self._last_observed_full_tokens)
        if est >= self.context_token_watermark and len(msgs) > 4:
            msgs = self.compact_history_non_destructive(ctx=ctx, messages=msgs)
            self._last_observed_full_tokens = self.estimate_tokens(msgs)
            ctx.emit_event("context_history_compacted", {"resulting_messages": len(msgs)})

        request.messages = msgs
        request.provider_options.update(
            build_provider_cache_hints(
                provider=request.provider,
                messages=request.messages,
                prompt_cache_key=ctx.metadata.get("prompt_cache_key"),
            )
        )
        return request

    async def on_after_model_response(
        self,
        ctx: RunContext[Any],
        request: ModelRequest,
        response: ModelResponse,
    ) -> ModelResponse:
        est = self.estimate_tokens(request.messages)
        self.calibrate_estimator(est, response.usage.full_context_tokens)
        alert = self.cache_health.record(response.usage)
        if alert is not None:
            ctx.emit_event("prompt_cache_health_drop", alert)
        return response

    async def on_after_tool_result(
        self,
        ctx: RunContext[Any],
        tool_req: ToolExecutionRequest,
        result: ToolResult,
    ) -> ToolResult:
        del tool_req
        serialized = json.dumps(result.envelope.model_dump(mode="json"), ensure_ascii=False)
        if len(serialized) > self.max_single_tool_chars:
            spilled = self.spill_store.spill(serialized, preview_chars=2000)
            self._stale_bytes_accumulated += len(serialized.encode("utf-8"))
            ctx.emit_event(
                "tool_result_spilled",
                {"tool_name": result.tool_name, "sha256": spilled["sha256"], "chars": len(serialized)},
            )
            if not result.envelope.ok:
                spilled_env = ToolResultEnvelope.failure(
                    error_code=result.envelope.error_code or "TOOL_ERROR_SPILLED",
                    hint=result.envelope.hint or "Tool returned a large error payload; inspect spilled artifact.",
                    data=spilled,
                    idempotency_key=result.envelope.idempotency_key,
                )
            else:
                spilled_env = ToolResultEnvelope.success(
                    spilled,
                    truncated=True,
                    idempotency_key=result.envelope.idempotency_key,
                )
            return result.model_copy(update={"envelope": spilled_env})
        return result
