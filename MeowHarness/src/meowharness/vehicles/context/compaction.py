"""Vehicle 2: Layered Compaction, Sawtooth Cleanup, BFS Tool-Pair Closure & Prompt Cache Stability Monitor."""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Any

from meowcore.compaction import (
    build_structured_compaction_summary,
    estimate_messages_tokens_cjk,
)

from meowharness.domain.errors import ToolResultEnvelope
from meowharness.domain.models import Message, ToolResult, UsageMetrics
from meowharness.domain.ports import sha256_hex


def slice_unicode_safe(text: str, max_chars: int) -> str:
    return "" if max_chars <= 0 else text[:max_chars]


def encode_toon_rows(rows: Sequence[dict[str, Any]]) -> str:
    if not rows:
        return ""
    headers = sorted({k for r in rows for k in r})
    lines = ["|".join(headers)]
    for row in rows:
        lines.append("|".join(str(row.get(h, "")).replace("\n", " ") for h in headers))
    return "\n".join(lines)


@dataclass(frozen=True, slots=True)
class SystemPromptPreset:
    """Freezes immutable static prefix across sessions (ClaudeAgentSDK exclude_dynamic_sections)."""

    static_instructions: str
    exclude_dynamic_sections: bool = True
    snapshot_hash: str = ""

    @classmethod
    def freeze(cls, instructions: str) -> SystemPromptPreset:
        return cls(
            static_instructions=instructions,
            exclude_dynamic_sections=True,
            snapshot_hash=sha256_hex(instructions),
        )


def build_provider_cache_hints(
    *,
    provider: str,
    messages: Sequence[Message],
    prompt_cache_key: str | None = None,
) -> dict[str, Any]:
    hints: dict[str, Any] = {}
    if prompt_cache_key:
        hints["prompt_cache_key"] = prompt_cache_key
    low = provider.lower()
    if low == "anthropic":
        hints["cache_breakpoints"] = ["system", "tools", "repomap"]
        hints["ttl_order"] = ["1h", "5m"]
    elif low == "bedrock":
        last_tool_idx = max((i for i, m in enumerate(messages) if m.role == "tool"), default=None)
        hints["cache_point_indices"] = [i for i in (0, last_tool_idx) if i is not None]
    elif low == "qwen":
        hints["single_chunk_filler"] = " "
    elif low == "openai":
        hints["prompt_cache_retention"] = "24h"
    return hints


@dataclass(slots=True)
class CacheHealthMonitor:
    """Audits prefix stability (startsRequestSeries), hit-rate cliffs, and cold-cache reheat cost."""

    drop_threshold: float = 0.20
    last_prefix_hash: str | None = None
    last_hit_ratio: float | None = None
    prefix_breaks: int = 0
    alerts: list[dict[str, Any]] = field(default_factory=list)

    def check_prefix(self, *, system_text: str, sorted_tool_names: tuple[str, ...]) -> bool:
        fp = sha256_hex({"system": system_text, "tools": list(sorted_tool_names)})
        prev = self.last_prefix_hash
        broke = prev is not None and fp != prev
        if prev is not None and broke:
            self.prefix_breaks += 1
            self.alerts.append({"kind": "prefix_mutation", "previous": prev[:12], "current": fp[:12]})
        self.last_prefix_hash = fp
        return broke

    def record_usage(self, usage: UsageMetrics) -> dict[str, Any] | None:
        full_in = usage.full_context_tokens
        if full_in <= 0:
            return None
        ratio = usage.cache_read_tokens / full_in
        alert: dict[str, Any] | None = None
        if self.last_hit_ratio is not None and (self.last_hit_ratio - ratio) >= self.drop_threshold:
            alert = {
                "kind": "cache_hit_drop",
                "previous_hit_ratio": round(self.last_hit_ratio, 4),
                "current_hit_ratio": round(ratio, 4),
                "drop": round(self.last_hit_ratio - ratio, 4),
            }
            self.alerts.append(alert)
        self.last_hit_ratio = ratio
        return alert

    @staticmethod
    def estimate_reheat_cost_usd(
        *,
        prefix_tokens: int,
        cache_write_per_m_usd: Fraction = Fraction(15, 4),
    ) -> Fraction:
        return Fraction(max(0, prefix_tokens)) * cache_write_per_m_usd / Fraction(1_000_000)


@dataclass(slots=True)
class SpillStore:
    _blobs: dict[str, str] = field(default_factory=dict)

    def spill(self, content: str, *, preview_chars: int = 2000) -> dict[str, Any]:
        digest = sha256_hex(content)
        self._blobs[digest] = content
        return {
            "persisted_output": f'<persisted-output sha256="{digest}" chars="{len(content)}">',
            "sha256": digest,
            "total_chars": len(content),
            "preview": slice_unicode_safe(content, preview_chars),
        }

    def read_range(self, digest: str, *, start_line: int = 1, limit_lines: int = 100) -> str:
        raw = self._blobs[digest]
        if sha256_hex(raw) != digest:
            raise ValueError(f"Spill integrity mismatch for {digest}")
        lines = raw.splitlines()
        s = max(0, start_line - 1)
        return "\n".join(lines[s : s + max(1, limit_lines)])


@dataclass(frozen=True, slots=True)
class CompactionSidecar:
    prefix_fingerprint: str
    summary_message: Message
    original_count: int


def _bfs_tool_components(messages: Sequence[Message]) -> list[list[int]]:
    n = len(messages)
    by_call: dict[str, list[int]] = {}
    for idx, msg in enumerate(messages):
        for tc in msg.tool_calls:
            by_call.setdefault(tc.call_id, []).append(idx)
        if msg.tool_result is not None:
            by_call.setdefault(msg.tool_result.call_id, []).append(idx)
    adj: list[set[int]] = [set() for _ in range(n)]
    for idxs in by_call.values():
        for a in idxs:
            for b in idxs:
                if a != b:
                    adj[a].add(b)
    visited: set[int] = set()
    comps: list[list[int]] = []
    for i in range(n):
        if i in visited:
            continue
        q = [i]
        comp: list[int] = []
        visited.add(i)
        while q:
            cur = q.pop(0)
            comp.append(cur)
            for nb in sorted(adj[cur]):
                if nb not in visited:
                    visited.add(nb)
                    q.append(nb)
        comps.append(sorted(comp))
    return comps


def project_tool_pair_closure(messages: Sequence[Message], *, target_count: int) -> list[Message]:
    """4-phase BFS tool-pair closure preserving system, pinned, first/last user & atomic tool pairs."""
    if len(messages) <= target_count:
        return list(messages)
    first_user = next((i for i, m in enumerate(messages) if m.role == "user"), None)
    last_user = max((i for i, m in enumerate(messages) if m.role == "user"), default=None)
    protected: set[int] = {
        i for i, m in enumerate(messages) if m.role in ("system", "developer") or m.pinned
    }
    if first_user is not None:
        protected.add(first_user)
    if last_user is not None:
        protected.add(last_user)

    keep: set[int] = set()
    droppable: list[list[int]] = []
    for comp in _bfs_tool_components(messages):
        if any(i in protected for i in comp):
            keep.update(comp)
        else:
            droppable.append(comp)
    for comp in reversed(droppable):
        if len(keep) + len(comp) <= target_count or not keep:
            keep.update(comp)
    return [messages[i] for i in sorted(keep)]


def truncate_to_last_compaction(messages: Sequence[Message]) -> list[Message]:
    """Anti-413 32MB guard: slice from latest compaction boundary while keeping pinned system rules."""
    last_idx = max(
        (i for i, m in enumerate(messages) if m.message_id.startswith("compact_summary_")),
        default=None,
    )
    if last_idx is None:
        return list(messages)
    prefix = [m for m in messages[:last_idx] if m.role in ("system", "developer") or m.pinned]
    return prefix + list(messages[last_idx:])


class ContextCompactionEngine:
    """Vehicle 2: Sawtooth batching, 4-step compaction, SpillStore & Prompt Cache stability monitor."""

    def __init__(
        self,
        *,
        max_single_tool_chars: int = 30_000,
        snip_trigger_messages: int = 50,
        snip_target_messages: int = 30,
        keep_recent_results: int = 3,
        context_token_watermark: int = 80_000,
        sawtooth_clear_every: int = 5,
        sawtooth_stale_bytes: int = 65_536,
    ) -> None:
        self.max_single_tool_chars = max_single_tool_chars
        self.snip_trigger_messages = snip_trigger_messages
        self.snip_target_messages = snip_target_messages
        self.keep_recent_results = keep_recent_results
        self.context_token_watermark = context_token_watermark
        self.sawtooth_clear_every = max(1, sawtooth_clear_every)
        self.sawtooth_stale_bytes = sawtooth_stale_bytes
        self.spill_store = SpillStore()
        self.cache_monitor = CacheHealthMonitor()
        self.sidecars: dict[str, CompactionSidecar] = {}
        self.underestimate_factor: float = 1.0
        self._last_full_tokens: int = 0
        self._stale_bytes: int = 0

    def estimate_tokens(self, messages: Sequence[Message]) -> int:
        return estimate_messages_tokens_cjk(messages, underestimate_factor=self.underestimate_factor)

    def calibrate_after_response(self, estimated: int, usage: UsageMetrics) -> dict[str, Any] | None:
        actual = usage.full_context_tokens
        if estimated > 0 and actual > 0:
            self.underestimate_factor = min(4.0, max(1.0, actual / estimated))
        self._last_full_tokens = actual
        return self.cache_monitor.record_usage(usage)

    def reset_run_state(self) -> None:
        """Reset per-run token/stale-byte watermarks so prior runs never leak into new runs."""
        self._last_full_tokens = 0
        self._stale_bytes = 0

    def spill_tool_result_if_oversized(self, result: ToolResult) -> ToolResult:
        raw = json.dumps(result.envelope.model_dump(mode="json"), ensure_ascii=False)
        if len(raw) <= self.max_single_tool_chars:
            return result
        spilled = self.spill_store.spill(raw, preview_chars=2000)
        self._stale_bytes += len(raw.encode("utf-8"))
        if result.is_error or not result.envelope.ok:
            new_env = result.envelope.model_copy(
                update={
                    "ok": False,
                    "status": "error",
                    "data": spilled,
                    "truncated": True,
                    "error_code": result.envelope.error_code or "TOOL_ERROR",
                }
            )
            return result.model_copy(update={"envelope": new_env, "is_error": True})
        return result.model_copy(
            update={
                "envelope": ToolResultEnvelope.success(
                    spilled, truncated=True, idempotency_key=result.envelope.idempotency_key
                )
            }
        )

    def _micro_compact(self, messages: list[Message]) -> list[Message]:
        tool_idxs = [i for i, m in enumerate(messages) if m.role == "tool"]
        if len(tool_idxs) <= self.keep_recent_results:
            return messages
        fold = set(tool_idxs[: -self.keep_recent_results])
        out: list[Message] = []
        for idx, msg in enumerate(messages):
            if idx in fold and msg.tool_result is not None and len(msg.content) > 160:
                spilled = self.spill_store.spill(msg.content, preview_chars=120)
                out.append(
                    msg.model_copy(
                        update={"content": f"[micro-compacted sha256={spilled['sha256'][:12]}]"}
                    )
                )
            else:
                out.append(msg)
        return out

    def compact_history_sidecar(self, messages: Sequence[Message], *, summary_id: str) -> list[Message]:
        fp = sha256_hex([(m.role, m.content) for m in messages])
        if fp not in self.sidecars:
            structured = build_structured_compaction_summary(messages)
            self.sidecars[fp] = CompactionSidecar(
                prefix_fingerprint=fp,
                summary_message=Message(
                    message_id=f"compact_summary_{summary_id}",
                    role="developer",
                    content=structured.render_xml(),
                ),
                original_count=len(messages),
            )
        sidecar = self.sidecars[fp]
        sys_prefix = [m for m in messages if m.role == "system"]
        pinned_keep = [m for m in messages if m.pinned and m.role != "system"]
        # Keep only unpinned trailing user messages (never sever assistant(tool_calls)/tool pairs)
        tail_user = [
            m for m in messages[-2:]
            if m.role == "user" and not m.pinned and not m.tool_calls and m.tool_result is None
        ]
        return [*sys_prefix, *pinned_keep, sidecar.summary_message, *tail_user]

    def prepare_messages(
        self,
        *,
        messages: Sequence[Message],
        step: int,
        sorted_tool_names: tuple[str, ...],
        summary_id: str,
    ) -> list[Message]:
        sys_text = "\n".join(m.content for m in messages if m.role == "system")
        self.cache_monitor.check_prefix(system_text=sys_text, sorted_tool_names=sorted_tool_names)

        cur = truncate_to_last_compaction(messages)
        if step > 0 and (step % self.sawtooth_clear_every == 0 or self._stale_bytes >= self.sawtooth_stale_bytes):
            cur = self._micro_compact(cur)
            self._stale_bytes = 0
        if len(cur) >= self.snip_trigger_messages:
            cur = project_tool_pair_closure(cur, target_count=self.snip_target_messages)
        est = max(self.estimate_tokens(cur), self._last_full_tokens)
        if est >= self.context_token_watermark and len(cur) > 4:
            cur = self.compact_history_sidecar(cur, summary_id=summary_id)
            self._last_full_tokens = self.estimate_tokens(cur)
        return cur
