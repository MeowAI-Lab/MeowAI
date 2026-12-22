"""Dual-End Fail-Closed PII Redaction Gateway (Ch 14 / Ch 22).

- LLM-side redaction: replaces raw PII with deterministic session placeholders
  (`<PHONE_1>`, `<IDCARD_1>`, `<EMAIL_1>`, `<SECRET_1>`) so external LLM providers
  never see raw sensitive values.
- Human-reviewer UI redaction: masks sensitive values irreversibly (`138****5678`)
  so support/approval operators cannot view unauthorized customer PII.
- Strict Fail-Closed: if any custom redactor/NER hook raises an exception or times out,
  blocks the request with `PIIRedactionFailedError` rather than releasing cleartext!
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from meowcore.security import PII_PATTERNS as _PII_PATTERNS
from meowcore.security import strip_invisible_unicode

from meowwiki.domain.errors import MeowWikiError


class PIIRedactionFailedError(MeowWikiError):
    code = "PII_REDACTION_FAILED_CLOSED"

    def __init__(self, message: str = "PII redaction service failed; request blocked (Fail-Closed).") -> None:
        super().__init__(
            message,
            safe_public_message="Security redaction check failed; request cannot proceed.",
        )


CustomNERHook = Callable[[str], Awaitable[str]]


@dataclass
class RedactionResult:
    redacted_text: str
    redacted_count: int
    placeholder_map: dict[str, str] = field(default_factory=dict)


class DualEndPIIGateway:
    """Fail-Closed PII redaction gateway for both LLM egress and Human UI surfaces."""

    def __init__(
        self,
        *,
        custom_ner_hook: CustomNERHook | None = None,
        hook_timeout_seconds: float = 2.0,
    ) -> None:
        self._custom_ner_hook = custom_ner_hook
        self._hook_timeout_seconds = hook_timeout_seconds

    async def redact_for_llm(
        self,
        text: str,
        *,
        existing_map: dict[str, str] | None = None,
    ) -> RedactionResult:
        """Deterministic session placeholder redaction before sending text to any LLM."""
        try:
            mapping = dict(existing_map or {})
            reverse_map = {v: k for k, v in mapping.items()}
            counters: dict[str, int] = {}
            for placeholder in mapping:
                inner = placeholder.strip("<>")
                if "_" in inner:
                    tag, idx_str = inner.rsplit("_", 1)
                    try:
                        idx_val = int(idx_str)
                    except ValueError:
                        idx_val = 1
                else:
                    tag, idx_val = inner, 1
                counters[tag] = max(counters.get(tag, 0), idx_val)

            count = 0
            out = strip_invisible_unicode(text)
            for label, pattern in _PII_PATTERNS:
                def _replace(match: re.Match[str], lbl: str = label) -> str:
                    nonlocal count
                    raw = match.group(0)
                    count += 1
                    if raw in reverse_map:
                        return reverse_map[raw]
                    counters[lbl] = counters.get(lbl, 0) + 1
                    token = f"<{lbl}_{counters[lbl]}>"
                    mapping[token] = raw
                    reverse_map[raw] = token
                    return token

                out = pattern.sub(_replace, out)

            if self._custom_ner_hook is not None:
                out = await asyncio.wait_for(
                    self._custom_ner_hook(out),
                    timeout=self._hook_timeout_seconds,
                )
            return RedactionResult(redacted_text=out, redacted_count=count, placeholder_map=mapping)
        except Exception as exc:
            # STRICT FAIL-CLOSED: never pass cleartext through when redactor fails!
            raise PIIRedactionFailedError(f"LLM-side PII redactor failed: {type(exc).__name__}") from exc

    async def redact_for_human_ui(self, text: str) -> RedactionResult:
        """Irreversible masking for human reviewer / support UI (prevents operator PII exposure)."""
        try:
            count = 0
            out = strip_invisible_unicode(text)
            for label, pattern in _PII_PATTERNS:
                def _mask(match: re.Match[str], lbl: str = label) -> str:
                    nonlocal count
                    raw = match.group(0)
                    count += 1
                    if lbl == "PHONE" and len(raw) == 11:
                        return f"{raw[:3]}****{raw[-4:]}"
                    if lbl == "EMAIL":
                        local, domain = raw.split("@", 1)
                        return f"{local[:2]}***@{domain}"
                    if lbl in ("IDCARD", "BANKCARD") and len(raw) >= 8:
                        return f"{raw[:4]}********{raw[-4:]}"
                    return f"[REDACTED_{lbl}]"

                out = pattern.sub(_mask, out)

            if self._custom_ner_hook is not None:
                out = await asyncio.wait_for(
                    self._custom_ner_hook(out),
                    timeout=self._hook_timeout_seconds,
                )
            return RedactionResult(redacted_text=out, redacted_count=count)
        except Exception as exc:
            raise PIIRedactionFailedError(f"Human-UI PII redactor failed: {type(exc).__name__}") from exc
