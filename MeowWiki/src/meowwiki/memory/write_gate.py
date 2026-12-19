"""Multi-language temporary-phrase write gate & PII scrubber for long-term memory (Ch 6)."""

from __future__ import annotations

import re
from dataclasses import dataclass

from meowwiki.security.pii import DualEndPIIGateway

_TEMP_PHRASE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:今天临时|临时查一下|临时问一下|随便测一下|帮我测试一次|仅本次有效|只查这一次)"),
    re.compile(r"\b(?:just\s+for\s+today|temporary\s+test|one[- ]?off\s+check|only\s+this\s+once)\b", re.IGNORECASE),
)


@dataclass(frozen=True, slots=True)
class WriteGateDecision:
    allowed: bool
    cleaned_content: str
    reason: str | None = None


class MemoryWriteGate:
    """Blocks ephemeral utterances and redacts PII (Fail-Closed) before persisting long-term memory."""

    def __init__(self, pii_gateway: DualEndPIIGateway | None = None) -> None:
        self._pii = pii_gateway or DualEndPIIGateway()

    async def evaluate(self, content: str, *, scope: str) -> WriteGateDecision:
        stripped = content.strip()
        if not stripped:
            return WriteGateDecision(allowed=False, cleaned_content="", reason="EMPTY_CONTENT")

        # Only enforce temporary-phrase blocking on durable scopes (`user:` / `app:`)
        if scope in ("user:", "app:"):
            for pat in _TEMP_PHRASE_PATTERNS:
                m = pat.search(stripped)
                if m:
                    return WriteGateDecision(
                        allowed=False,
                        cleaned_content="",
                        reason=f"EPHEMERAL_PHRASE_BLOCKED:{m.group(0)}",
                    )

        # Always run Fail-Closed PII redaction before writing to any memory store
        redacted = await self._pii.redact_for_llm(stripped)
        return WriteGateDecision(allowed=True, cleaned_content=redacted.redacted_text)
