"""4-Step Deterministic-First Context Compaction (Ch 5 / Ch 17 / Ch 22 / Stage 6D).

1. Spill >30KB tool outputs to TTL BlobSpillStore (keep pointer + preview).
2. Micro-compact (`micro_compact_tool_history`) older large tool retrieval payloads down to
   compact `chunk_id` / `handle` pointers at the 65% soft watermark before dropping turns.
3. Sawtooth `snip_compact` (80% high watermark -> 50% low watermark) strictly preserving
   pinned L1 system prompts AND atomic `(assistant tool_calls, tool results)` pairs!
4. Structured read-only summary checkpoint (`truncate_to_last_compaction`).
"""

from __future__ import annotations

import json
from uuid import uuid4

from meowrag.domain.models import Message
from meowrag.domain.protocols import BlobSpillStore


def estimate_text_tokens(text: str) -> int:
    """CJK-aware fast deterministic token estimator (~1.5 tok/CJK char, ~0.35 tok/ASCII char)."""
    if not text:
        return 0
    cjk = sum(1 for ch in text if "\u4e00" <= ch <= "\u9fff")
    other = len(text) - cjk
    return max(1, int(cjk * 1.5 + other * 0.35))


def estimate_message_tokens(msg: Message) -> int:
    """Fast conservative CJK-aware token estimate including tool_calls and thinking_blocks."""
    total = estimate_text_tokens(msg.content)
    for tc in msg.tool_calls:
        total += estimate_text_tokens(tc.name) + estimate_text_tokens(
            json.dumps(tc.arguments, ensure_ascii=False)
        )
    for tb in msg.thinking_blocks:
        total += estimate_text_tokens(json.dumps(tb, ensure_ascii=False))
    return max(4, total + 4)


async def spill_large_tool_output(
    *,
    tool_name: str,
    content: str,
    spill_store: BlobSpillStore,
    threshold_bytes: int = 30720,
    preview_chars: int = 1200,
) -> tuple[str, bool, str | None]:
    """Step 1: Offload tool outputs exceeding 30KB to TTL blob storage."""
    encoded = content.encode("utf-8")
    if len(encoded) <= threshold_bytes:
        return content, False, None

    key = f"{tool_name}_{uuid4().hex[:12]}.txt"
    uri = await spill_store.put_spill(key, content)
    preview = content[:preview_chars]
    stub = json.dumps(
        {
            "spilled": True,
            "spill_uri": uri,
            "original_bytes": len(encoded),
            "preview": preview,
            "note": "Output exceeded 30KB and was offloaded to TTL blob storage.",
        },
        ensure_ascii=False,
    )
    return stub, True, uri


def micro_compact_tool_history(
    messages: list[Message],
    *,
    context_limit_tokens: int,
    observed_context_tokens: int | None = None,
    soft_watermark: float = 0.65,
    keep_recent_tool_messages: int = 2,
    min_compact_chars: int = 600,
) -> list[Message]:
    """Step 3: Compact older bulky retrieval tool messages to compact handle/chunk_id pointers.

    Triggered at the 65% soft watermark so older tool bodies are slimmed before Sawtooth
    has to drop whole conversation turns. Never mutates pinned messages or recent tool turns.
    """
    estimated_total = sum(estimate_message_tokens(m) for m in messages)
    current_tokens = max(observed_context_tokens or 0, estimated_total)
    if current_tokens < int(context_limit_tokens * soft_watermark):
        return list(messages)

    tool_indices = [i for i, m in enumerate(messages) if m.role == "tool"]
    if len(tool_indices) <= keep_recent_tool_messages:
        return list(messages)
    compactable = set(tool_indices[:-keep_recent_tool_messages])

    out: list[Message] = []
    for idx, msg in enumerate(messages):
        if idx not in compactable or len(msg.content) < min_compact_chars:
            out.append(msg)
            continue
        compact_stub = _try_compact_tool_json(msg.content, tool_name=msg.tool_name or "tool")
        if compact_stub is None:
            out.append(msg)
            continue
        out.append(
            msg.model_copy(
                update={
                    "content": compact_stub,
                    "metadata": {**msg.metadata, "micro_compacted": True},
                }
            )
        )
    return out


def _try_compact_tool_json(raw: str, *, tool_name: str) -> str | None:
    stripped = raw.strip()
    if stripped.startswith("<untrusted_"):
        lines = stripped.splitlines()
        if len(lines) >= 3:
            stripped = "\n".join(lines[1:-1]).strip()
    if not stripped.startswith("{"):
        return None
    try:
        payload = json.loads(stripped)
    except (ValueError, TypeError):
        return None
    if not isinstance(payload, dict) or payload.get("micro_compacted"):
        return None

    items = payload.get("items") or payload.get("matches") or []
    if not isinstance(items, list) or not items:
        return None
    pointers: list[dict[str, object]] = []
    for it in items:
        if not isinstance(it, dict):
            continue
        ptr: dict[str, object] = {}
        for k in ("handle", "doc_id", "chunk_id", "score", "line_range", "page_no"):
            if k in it and it[k] is not None:
                ptr[k] = it[k]
        if ptr:
            pointers.append(ptr)
    if not pointers:
        return None
    return json.dumps(
        {
            "micro_compacted": True,
            "tool": tool_name,
            "count": len(pointers),
            "pointers": pointers,
            "note": "Older tool payload micro-compacted to chunk pointers; use kb_fetch(handle) if needed.",
        },
        ensure_ascii=False,
    )


def _group_atomic_units(messages: list[Message]) -> list[list[Message]]:
    """Group messages so (assistant with tool_calls + following tool results) are NEVER split."""
    units: list[list[Message]] = []
    i = 0
    while i < len(messages):
        msg = messages[i]
        if msg.role == "assistant" and msg.tool_calls:
            group = [msg]
            expected_ids = {tc.call_id for tc in msg.tool_calls}
            j = i + 1
            while j < len(messages) and messages[j].role == "tool":
                group.append(messages[j])
                if messages[j].tool_call_id in expected_ids:
                    expected_ids.discard(messages[j].tool_call_id)
                j += 1
            units.append(group)
            i = j
        else:
            units.append([msg])
            i += 1
    return units


def sawtooth_snip_compact(
    messages: list[Message],
    *,
    context_limit_tokens: int,
    observed_context_tokens: int | None = None,
    high_watermark: float = 0.80,
    low_watermark: float = 0.50,
) -> list[Message]:
    """Step 2: Sawtooth compaction dropping oldest unpinned atomic units from high -> low watermark.

    - Uses `observed_context_tokens` (which MUST equal `input_tokens + cache_read_input_tokens`)
      when available, falling back to deterministic message estimation.
    - NEVER removes `pinned=True` L1 system prompts or the latest user message.
    - NEVER splits `(assistant tool_calls, tool results)` pairs!
    """
    estimated_total = sum(estimate_message_tokens(m) for m in messages)
    current_tokens = max(observed_context_tokens or 0, estimated_total)
    if current_tokens < int(context_limit_tokens * high_watermark):
        return list(messages)

    target_tokens = int(context_limit_tokens * low_watermark)
    units = _group_atomic_units(messages)

    # Protect pinned system prefix and the most recent 2 units (latest question/exchange)
    pinned_prefix: list[list[Message]] = []
    droppable: list[list[Message]] = []
    protected_tail: list[list[Message]] = []

    idx = 0
    while idx < len(units) and all(m.pinned or m.role == "system" for m in units[idx]):
        pinned_prefix.append(units[idx])
        idx += 1

    remaining = units[idx:]
    if len(remaining) <= 2:
        return list(messages)

    droppable = remaining[:-2]
    protected_tail = remaining[-2:]

    running_tokens = current_tokens
    kept_middle: list[list[Message]] = list(droppable)
    while kept_middle and running_tokens > target_tokens:
        dropped = kept_middle.pop(0)
        running_tokens -= sum(estimate_message_tokens(m) for m in dropped)

    compacted: list[Message] = []
    for grp in (*pinned_prefix, *kept_middle, *protected_tail):
        compacted.extend(grp)
    return compacted


def truncate_to_last_compaction(messages: list[Message]) -> list[Message]:
    """Step 4 helper: keep pinned L1 system messages plus everything from last summary checkpoint."""
    pinned = [m for m in messages if m.pinned or m.role == "system"]
    last_cp_idx = -1
    for i, m in enumerate(messages):
        if m.compaction_checkpoint:
            last_cp_idx = i
    if last_cp_idx == -1:
        return list(messages)
    tail = [m for m in messages[last_cp_idx:] if not (m.pinned or m.role == "system")]
    return pinned + tail
