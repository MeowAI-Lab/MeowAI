"""ModelContext Handle Boundary (`wiki://N` / `raw://N`) preventing UUID leaks & handle forgery (WeKnora).

Maps internal slugs/IDs into short opaque per-run handles before passing context to an LLM,
resolves valid handles deterministically, and strips any forged/orphan handles before execution.
"""

from __future__ import annotations

import re

_HANDLE_RE = re.compile(r"\b(?:wiki|raw)://(\d+)\b")


class ModelContextHandleRegistry:
    """Per-run opaque handle table enforcing Fail-Closed handle resolution."""

    def __init__(self) -> None:
        self._wiki_to_handle: dict[str, str] = {}
        self._handle_to_wiki: dict[str, str] = {}
        self._raw_to_handle: dict[str, str] = {}
        self._handle_to_raw: dict[str, str] = {}

    def register_wiki_slug(self, slug: str) -> str:
        existing = self._wiki_to_handle.get(slug)
        if existing is not None:
            return existing
        handle = f"wiki://{len(self._wiki_to_handle) + 1}"
        self._wiki_to_handle[slug] = handle
        self._handle_to_wiki[handle] = slug
        return handle

    def register_raw_source(self, source_id: str) -> str:
        existing = self._raw_to_handle.get(source_id)
        if existing is not None:
            return existing
        handle = f"raw://{len(self._raw_to_handle) + 1}"
        self._raw_to_handle[source_id] = handle
        self._handle_to_raw[handle] = source_id
        return handle

    def resolve_wiki(self, handle: str) -> str | None:
        return self._handle_to_wiki.get(handle)

    def resolve_raw(self, handle: str) -> str | None:
        return self._handle_to_raw.get(handle)

    def strip_orphan_handles(self, text: str) -> tuple[str, list[str]]:
        """Remove any unregistered/hallucinated `wiki://N` or `raw://N` handles from LLM output."""
        orphans: list[str] = []

        def _check(match: re.Match[str]) -> str:
            token = match.group(0)
            if token in self._handle_to_wiki or token in self._handle_to_raw:
                return token
            orphans.append(token)
            return "[REMOVED_INVALID_HANDLE]"

        cleaned = _HANDLE_RE.sub(_check, text)
        return cleaned, orphans
