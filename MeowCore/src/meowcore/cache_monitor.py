"""M3: Prompt Cache Stability Monitor, Artifact Offloader, Hysteresis Compaction & Request Coalescing.

Provides the shared deterministic-first context & cache engineering primitives:
- `compute_real_context_watermark()`: `input_tokens + cache_read_input_tokens + cache_write_tokens`
- `PromptCachePolicyManager`: consecutive byte-level `PrefixDiffWatcher`, hit-ratio cliff alerts,
  `_cache_off` switch, 15-RPM sharded cache keys, and 4-vendor cache hints.
- `ArtifactOffloader`: disk-backed `.task_outputs/` spilling with head/tail preview & TTL sweep.
- `project_tool_pair_closure()` + `HysteresisCompactionController`: 50->30 hysteresis snip, exclusive
  `"x"`-mode `.transcripts/*.jsonl` archiving, sawtooth micro-compact, `truncate_to_last_compaction()`,
  L1 non-compressible redline preservation, and anti-recursive-summary guard.
- `ExactContentHashCache` & `RequestCoalescer` (`asyncio.shield` in-flight dedup).
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Coroutine, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any


def compute_real_context_watermark(
    *,
    input_tokens: int,
    cache_read_input_tokens: int = 0,
    cache_write_input_tokens: int = 0,
) -> int:
    """True context watermark combining uncached + cache_read + cache_write tokens."""
    return max(0, input_tokens) + max(0, cache_read_input_tokens) + max(0, cache_write_input_tokens)


@dataclass(frozen=True)
class CacheTurnAudit:
    turn_index: int
    prefix_sha256: str
    prefix_mutated: bool
    first_diff_byte: int | None
    hit_ratio: float
    hit_cliff_alert: bool


class PromptCachePolicyManager:
    """Monitors Prompt Cache prefix byte stability and hit-ratio cliffs across consecutive turns."""

    def __init__(
        self,
        *,
        cliff_drop_threshold: float = 0.15,
        cache_off: bool = False,
        rpm_shard_count: int = 4,
    ) -> None:
        self.cliff_drop_threshold = cliff_drop_threshold
        self.cache_off = cache_off
        self.rpm_shard_count = max(1, rpm_shard_count)
        self._prev_prefix_bytes: bytes | None = None
        self._prev_prefix_hash: str | None = None
        self._prev_hit_ratio: float | None = None
        self._turn_idx: int = 0
        self.prefix_breaks: int = 0
        self.cliff_alerts: int = 0

    def build_sharded_cache_key(self, *, tenant_id: str, prefix_bytes: bytes, shard_seed: str = "") -> str:
        digest = hashlib.sha256(tenant_id.encode("utf-8") + b"|" + prefix_bytes).hexdigest()[:20]
        shard = (
            int(hashlib.sha256(shard_seed.encode("utf-8")).hexdigest()[:8], 16) % self.rpm_shard_count
            if shard_seed
            else 0
        )
        return f"pck_{digest}_s{shard}"

    def build_provider_cache_hints(self, provider: str, *, cache_key: str = "") -> dict[str, Any]:
        if self.cache_off:
            return {}
        p = provider.strip().lower()
        if p == "anthropic":
            return {"cache_control": {"type": "ephemeral"}}
        if p == "openai":
            return {"prompt_cache_key": cache_key} if cache_key else {}
        if p == "bedrock":
            return {"cachePoint": {"type": "default"}}
        if p == "qwen":
            return {"enable_prefix_cache": True}
        return {}

    def audit_turn(
        self,
        *,
        serialized_prefix: bytes | str,
        input_tokens: int,
        cache_read_tokens: int,
    ) -> CacheTurnAudit:
        """Compare consecutive serialized prefix bytes and track cache hit-ratio cliffs."""
        self._turn_idx += 1
        raw = serialized_prefix.encode("utf-8") if isinstance(serialized_prefix, str) else serialized_prefix
        digest = hashlib.sha256(raw).hexdigest()
        mutated = False
        first_diff: int | None = None
        if self._prev_prefix_bytes is not None and digest != self._prev_prefix_hash:
            mutated = True
            self.prefix_breaks += 1
            limit = min(len(self._prev_prefix_bytes), len(raw))
            first_diff = limit
            for i in range(limit):
                if self._prev_prefix_bytes[i] != raw[i]:
                    first_diff = i
                    break

        denom = max(0, input_tokens) + max(0, cache_read_tokens)
        hit_ratio = round(max(0, cache_read_tokens) / denom, 4) if denom > 0 else 0.0
        cliff = False
        if (
            self._prev_hit_ratio is not None
            and (self._prev_hit_ratio - hit_ratio) >= self.cliff_drop_threshold
        ):
            cliff = True
            self.cliff_alerts += 1

        self._prev_prefix_bytes = raw
        self._prev_prefix_hash = digest
        self._prev_hit_ratio = hit_ratio
        return CacheTurnAudit(
            turn_index=self._turn_idx,
            prefix_sha256=digest,
            prefix_mutated=mutated,
            first_diff_byte=first_diff,
            hit_ratio=hit_ratio,
            hit_cliff_alert=cliff,
        )


@dataclass(frozen=True)
class OffloadedArtifact:
    path: Path
    sha256: str
    total_chars: int
    preview: str


class ArtifactOffloader:
    """Disk-backed `.task_outputs/` offloader with head/tail preview pointers and TTL sweep."""

    def __init__(
        self,
        base_dir: Path,
        *,
        char_threshold: int = 30_000,
        preview_head: int = 1_000,
        preview_tail: int = 1_000,
        ttl_seconds: float = 3600.0,
    ) -> None:
        self.base_dir = base_dir
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.char_threshold = max(100, char_threshold)
        self.preview_head = max(50, preview_head)
        self.preview_tail = max(50, preview_tail)
        self.ttl_seconds = max(1.0, ttl_seconds)

    def offload_if_oversized(self, content: str, *, prefix: str = "tool_out") -> tuple[str, OffloadedArtifact | None]:
        if len(content) <= self.char_threshold:
            return content, None
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()[:16]
        target = self.base_dir / f"{prefix}_{digest}.log"
        target.write_text(content, encoding="utf-8")
        preview = (
            f"{content[:self.preview_head]}\n"
            f"... [OFFLOADED {len(content)} chars -> {target}] ...\n"
            f"{content[-self.preview_tail:]}"
        )
        return preview, OffloadedArtifact(
            path=target,
            sha256=digest,
            total_chars=len(content),
            preview=preview,
        )

    def sweep_expired(self, *, now_epoch: float | None = None) -> int:
        now = time.time() if now_epoch is None else now_epoch
        removed = 0
        for p in self.base_dir.glob("*.log"):
            try:
                if (now - p.stat().st_mtime) > self.ttl_seconds:
                    p.unlink(missing_ok=True)
                    removed += 1
            except OSError:
                continue
        return removed


def project_tool_pair_closure(messages: Sequence[dict[str, Any]], keep_indices: set[int]) -> list[int]:
    """Expand `keep_indices` via BFS so no `tool_calls` assistant message is separated from its `tool` results."""
    id_to_assistant: dict[str, int] = {}
    id_to_tool_results: dict[str, list[int]] = {}
    idx_to_ids: dict[int, set[str]] = {}

    for i, msg in enumerate(messages):
        role = str(msg.get("role", ""))
        if role == "assistant":
            for tc in msg.get("tool_calls") or []:
                if isinstance(tc, dict):
                    cid = str(tc.get("id") or tc.get("call_id") or "")
                    if cid:
                        id_to_assistant[cid] = i
                        idx_to_ids.setdefault(i, set()).add(cid)
        elif role == "tool":
            cid = str(msg.get("tool_call_id") or msg.get("call_id") or "")
            if cid:
                id_to_tool_results.setdefault(cid, []).append(i)
                idx_to_ids.setdefault(i, set()).add(cid)

    closed = set(keep_indices)
    queue: deque[int] = deque(keep_indices)
    while queue:
        cur = queue.popleft()
        for cid in idx_to_ids.get(cur, set()):
            a_idx = id_to_assistant.get(cid)
            if a_idx is not None and a_idx not in closed:
                closed.add(a_idx)
                queue.append(a_idx)
            for t_idx in id_to_tool_results.get(cid, []):
                if t_idx not in closed:
                    closed.add(t_idx)
                    queue.append(t_idx)
    return sorted(i for i in closed if 0 <= i < len(messages))


def truncate_to_last_compaction(messages: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """Client-side anti-413 guard: drop pre-boundary turns while keeping L1 system/pinned messages."""
    last_boundary = -1
    for idx, msg in enumerate(messages):
        if msg.get("is_compaction_boundary") or "<compaction_summary" in str(msg.get("content", "")):
            last_boundary = idx
    if last_boundary <= 0:
        return [dict(m) for m in messages]
    preserved_l1 = [
        dict(m)
        for i, m in enumerate(messages[:last_boundary])
        if str(m.get("role", "")) == "system" or bool(m.get("pinned", False))
    ]
    return preserved_l1 + [dict(m) for m in messages[last_boundary:]]


class HysteresisCompactionController:
    """Deterministic-first compaction: hysteresis snip (50->30), exclusive 'x' archive & sawtooth micro-compact."""

    def __init__(
        self,
        *,
        trigger_messages: int = 50,
        target_messages: int = 30,
        keep_recent_results: int = 3,
        transcripts_dir: Path | None = None,
    ) -> None:
        self.trigger_messages = max(6, trigger_messages)
        self.target_messages = max(4, min(target_messages, self.trigger_messages - 2))
        self.keep_recent_results = max(1, keep_recent_results)
        self.transcripts_dir = transcripts_dir

    def micro_compact_tool_results(self, messages: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
        """Sawtooth batch clearing: keep recent N tool results & replace older read-only tool outputs."""
        tool_indices = [i for i, m in enumerate(messages) if str(m.get("role", "")) == "tool"]
        if len(tool_indices) <= self.keep_recent_results:
            return [dict(m) for m in messages]
        to_compact = set(tool_indices[: -self.keep_recent_results])
        out: list[dict[str, Any]] = []
        for i, m in enumerate(messages):
            copy_m = dict(m)
            if i in to_compact and not copy_m.get("pinned", False) and not copy_m.get("unseen", False):
                raw_len = len(str(copy_m.get("content", "")))
                if raw_len > 200:
                    copy_m["content"] = f"[MICRO_COMPACTED_TOOL_RESULT original_chars={raw_len}]"
            out.append(copy_m)
        return out

    def snip_with_hysteresis(
        self,
        messages: Sequence[dict[str, Any]],
        *,
        session_id: str = "session",
    ) -> tuple[list[dict[str, Any]], Path | None]:
        """Trigger only at `trigger_messages` and cut back to `target_messages` preserving tool pairs & L1."""
        if len(messages) < self.trigger_messages:
            return [dict(m) for m in messages], None
        keep: set[int] = set()
        for i, m in enumerate(messages):
            if str(m.get("role", "")) == "system" or bool(m.get("pinned", False)):
                keep.add(i)
        tail_start = max(0, len(messages) - self.target_messages)
        keep.update(range(tail_start, len(messages)))
        closed_indices = project_tool_pair_closure(messages, keep)
        snipped = [messages[i] for i in range(len(messages)) if i not in set(closed_indices)]
        archive_path: Path | None = None
        if snipped and self.transcripts_dir is not None:
            self.transcripts_dir.mkdir(parents=True, exist_ok=True)
            ts = int(time.time() * 1000)
            seq = 0
            while True:
                candidate = self.transcripts_dir / f"{session_id}_{ts}_{seq}.jsonl"
                try:
                    with candidate.open("x", encoding="utf-8") as fh:
                        for row in snipped:
                            fh.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
                    archive_path = candidate
                    break
                except FileExistsError:
                    seq += 1
        return [dict(messages[i]) for i in closed_indices], archive_path


class ExactContentHashCache:
    """Bounded LRU exact-match cache returning deep copies to prevent cross-caller mutation."""

    def __init__(self, *, max_entries: int = 1024) -> None:
        self._max = max(1, max_entries)
        self._store: OrderedDict[str, Any] = OrderedDict()

    def get(self, key: str) -> Any | None:
        if key not in self._store:
            return None
        self._store.move_to_end(key)
        return copy.deepcopy(self._store[key])

    def set(self, key: str, value: Any) -> None:
        self._store[key] = copy.deepcopy(value)
        self._store.move_to_end(key)
        while len(self._store) > self._max:
            self._store.popitem(last=False)


class RequestCoalescer:
    """Coalesces identical concurrent in-flight async calls using `asyncio.shield`."""

    def __init__(self) -> None:
        self._inflight: dict[str, asyncio.Task[Any]] = {}

    async def execute(self, key: str, factory: Callable[[], Coroutine[Any, Any, Any]]) -> Any:
        task = self._inflight.get(key)
        if task is None or task.done():
            task = asyncio.create_task(factory())
            self._inflight[key] = task

            def _cleanup(_t: asyncio.Task[Any], k: str = key) -> None:
                if self._inflight.get(k) is _t:
                    self._inflight.pop(k, None)

            task.add_done_callback(_cleanup)
        return copy.deepcopy(await asyncio.shield(task))
