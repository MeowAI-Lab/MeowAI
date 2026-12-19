"""Shared MCP annotations & UTF-8 safe byte truncation helper."""

from __future__ import annotations

from typing import Any

READONLY_ANNOTATIONS: dict[str, Any] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}


def truncate_utf8_bytes(text: str, *, max_bytes: int = 32768) -> tuple[str, bool]:
    """Binary-search UTF-8 safe byte cap — never splits a multi-byte CJK character."""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text, False
    lo, hi = 0, len(text)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if len(text[:mid].encode("utf-8")) <= max_bytes:
            lo = mid
        else:
            hi = mid - 1
    return text[:lo], True
