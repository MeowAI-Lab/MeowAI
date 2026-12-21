"""Wave C-01: Shared CJK-Aware Token Estimator & Structured Compaction Summary Builder (ADR-001 Layer-0).

Consolidates context-compaction primitives shared by `MeowHarness` and `MeowFlow` without coupling
`MeowCore` to either template's domain `Message` schema (operates on duck-typed attributes or dicts).
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

from pydantic import BaseModel, Field

from meowcore.text_search import estimate_cjk_aware_tokens

_EXACT_ID_RE = re.compile(
    r"(?:"
    r"chunk://\d+|"
    r"sha256=[0-9a-fA-F]{8,64}|"
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b|"
    r"\b(?:run|sess|doc|apr|tkt|ord|sku|job|batch|call|msg|rev|prop|trace|usr|tenant)_[A-Za-z0-9_-]{3,40}\b|"
    r"\b[A-Z]{2,8}-[A-Z0-9]{1,8}(?:-[A-Z0-9]{1,8})?\b"
    r")"
)
_ARTIFACT_PATH_RE = re.compile(
    r"(?:(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+\.(?:py|ts|tsx|js|json|jsonl|sql|md|yml|yaml|toml|txt|csv|pdf|docx))"
)
_CONSTRAINT_HINTS = ("MUST", "NEVER", "DO NOT", "FORBIDDEN", "必须", "严禁", "禁止", "不可", "约束")


def _msg_field(msg: Any, name: str, default: Any = None) -> Any:
    if isinstance(msg, Mapping):
        return msg.get(name, default)
    return getattr(msg, name, default)


def _slice_safe(text: str, max_chars: int) -> str:
    return "" if max_chars <= 0 else text[:max_chars]


def extract_exact_identifiers(text: str, *, max_items: int = 32) -> list[str]:
    """Extract exact IDs, handles (`chunk://N`), UUIDs, codes, and digests verbatim."""
    seen: list[str] = []
    for match in _EXACT_ID_RE.finditer(text):
        val = match.group(0)
        if val not in seen:
            seen.append(val)
            if len(seen) >= max_items:
                break
    return seen


def extract_artifact_paths(text: str, *, max_items: int = 24) -> list[str]:
    """Extract referenced repository/workspace file paths and spilled artifact markers."""
    seen: list[str] = []
    for match in _ARTIFACT_PATH_RE.finditer(text):
        val = match.group(0)
        if val not in seen:
            seen.append(val)
            if len(seen) >= max_items:
                break
    return seen


def estimate_messages_tokens_cjk(
    messages: Sequence[Any],
    *,
    underestimate_factor: float = 1.0,
) -> int:
    """CJK-aware token estimator across message contents and tool calls (prevents 2.5x Chinese drift)."""
    total = 0
    for msg in messages:
        content = str(_msg_field(msg, "content", "") or "")
        total += 4  # per-message role/framing overhead
        if content:
            total += estimate_cjk_aware_tokens(content)
        tool_calls = _msg_field(msg, "tool_calls", None) or ()
        for tc in tool_calls:
            tc_name = str(_msg_field(tc, "name", "") or "")
            tc_args = _msg_field(tc, "arguments", None)
            args_str = json.dumps(tc_args, ensure_ascii=False, default=str) if tc_args is not None else ""
            total += estimate_cjk_aware_tokens(f"{tc_name} {args_str}")
    return max(1, int(max(1, total) * max(1.0, float(underestimate_factor))))


class StructuredCompactionSummary(BaseModel):
    """Structured 5-section compaction summary preventing goal/constraint/ID drift."""

    goal: str = ""
    hard_constraints: list[str] = Field(default_factory=list)
    decisions: list[str] = Field(default_factory=list)
    artifacts: list[str] = Field(default_factory=list)
    exact_ids: list[str] = Field(default_factory=list)

    def render_xml(self) -> str:
        """Render canonical read-only XML summary preserving `<original_question>` compatibility."""
        lines: list[str] = [
            f"<original_question>{self.goal}</original_question>",
            '<compaction_summary read_only="true">',
            f"<goal>{self.goal}</goal>",
            "<hard_constraints>",
        ]
        if self.hard_constraints:
            lines.extend(f"- {item}" for item in self.hard_constraints)
        else:
            lines.append("- (none)")
        lines.append("</hard_constraints>")
        lines.append("<decisions>")
        if self.decisions:
            lines.extend(f"- {item}" for item in self.decisions)
        else:
            lines.append("- (none)")
        lines.append("</decisions>")
        lines.append("<artifacts>")
        if self.artifacts:
            lines.extend(f"- {item}" for item in self.artifacts)
        else:
            lines.append("- (none)")
        lines.append("</artifacts>")
        lines.append("<exact_ids>")
        if self.exact_ids:
            lines.extend(f"- {item}" for item in self.exact_ids)
        else:
            lines.append("- (none)")
        lines.append("</exact_ids>")
        lines.append("</compaction_summary>")
        return "\n".join(lines)


def build_structured_compaction_summary(
    messages: Sequence[Any],
    *,
    max_item_chars: int = 240,
) -> StructuredCompactionSummary:
    """Distill a message sequence into `<goal>/<hard_constraints>/<decisions>/<artifacts>/<exact_ids>`."""
    goal = ""
    hard_constraints: list[str] = []
    decisions: list[str] = []
    artifacts: list[str] = []
    exact_ids: list[str] = []

    def _append_unique(target: list[str], value: str, *, limit: int) -> None:
        cleaned = value.strip()
        if cleaned and cleaned not in target and len(target) < limit:
            target.append(cleaned)

    for msg in messages:
        role = str(_msg_field(msg, "role", "") or "").lower()
        content = str(_msg_field(msg, "content", "") or "")
        pinned = bool(_msg_field(msg, "pinned", False))

        if not goal and role == "user" and content.strip():
            goal = _slice_safe(content.strip(), max_item_chars * 2)

        if pinned and role != "system" and content.strip():
            _append_unique(hard_constraints, f"PINNED_SAFETY: {_slice_safe(content, max_item_chars)}", limit=16)
        elif role in ("system", "developer", "user") and content:
            for line in content.splitlines():
                stripped = line.strip()
                if stripped and any(tok in stripped or tok in stripped.upper() for tok in _CONSTRAINT_HINTS):
                    _append_unique(hard_constraints, _slice_safe(stripped, max_item_chars), limit=16)

        for found_id in extract_exact_identifiers(content):
            _append_unique(exact_ids, found_id, limit=32)
        for path in extract_artifact_paths(content):
            _append_unique(artifacts, path, limit=24)

        tool_calls = _msg_field(msg, "tool_calls", None) or ()
        for tc in tool_calls:
            tc_name = str(_msg_field(tc, "name", "") or "")
            tc_id = str(_msg_field(tc, "call_id", "") or "")
            tc_args = _msg_field(tc, "arguments", None)
            if tc_id:
                _append_unique(exact_ids, tc_id, limit=32)
            if isinstance(tc_args, Mapping):
                args_text = json.dumps(tc_args, ensure_ascii=False, default=str)
                for found_id in extract_exact_identifiers(args_text):
                    _append_unique(exact_ids, found_id, limit=32)
                for path in extract_artifact_paths(args_text):
                    _append_unique(artifacts, path, limit=24)
            if tc_name:
                _append_unique(artifacts, f"tool:{tc_name}", limit=24)

    for msg in messages[-6:]:
        role = str(_msg_field(msg, "role", "") or "").lower()
        content = str(_msg_field(msg, "content", "") or "").strip()
        if content and role in ("assistant", "user"):
            _append_unique(decisions, f"[{role}] {_slice_safe(content, max_item_chars)}", limit=8)

    return StructuredCompactionSummary(
        goal=goal,
        hard_constraints=hard_constraints,
        decisions=decisions,
        artifacts=artifacts,
        exact_ids=exact_ids,
    )
