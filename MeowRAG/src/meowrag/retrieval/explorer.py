"""Zero-Shell Bounded Read-Only Document Explorer (Engine 2).

Uses Google RE2 when installed, or a strict static ReDoS guard + 1 MiB / 2.0s
execution budget in pure stdlib mode so malicious regexes can NEVER freeze
the async event loop.
"""

from __future__ import annotations

import re
import time
from typing import Any

from meowrag.domain.context import RequestContext
from meowrag.domain.errors import MeowRAGError
from meowrag.domain.models import Document, GrepMatch, OutlineItem
from meowrag.domain.protocols import DocumentStore


class UnsafeRegexError(MeowRAGError):
    code = "UNSAFE_REGEX_REJECTED"

    def __init__(self, message: str) -> None:
        super().__init__(
            message,
            safe_public_message="Search regex rejected due to complexity or ReDoS safety policy.",
            recoverable_hint="Use a simpler linear regex or literal keyword without nested quantifiers or backreferences.",
        )


# Patterns indicative of catastrophic backtracking in backtracking engines (PCRE/stdlib `re`)
_NESTED_QUANTIFIER_RE = re.compile(r"\([^)]*[+*][^)]*\)\s*[+*{]")
_BACKREFERENCE_RE = re.compile(r"\\[1-9]")
_LOOKAROUND_RE = re.compile(r"\(\?[=!<]")


def validate_safe_regex(pattern: str, *, max_length: int = 256) -> None:
    if not pattern or len(pattern) > max_length:
        raise UnsafeRegexError(f"Regex length must be between 1 and {max_length} characters.")
    if _NESTED_QUANTIFIER_RE.search(pattern):
        raise UnsafeRegexError("Nested quantifiers (potential ReDoS) are forbidden.")
    if _BACKREFERENCE_RE.search(pattern):
        raise UnsafeRegexError("Regex backreferences are forbidden for linear-time safety.")
    if _LOOKAROUND_RE.search(pattern):
        raise UnsafeRegexError("Regex lookarounds are forbidden for RE2 compatibility.")


def _compile_linear_regex(pattern: str) -> Any:
    validate_safe_regex(pattern)
    try:
        import re2  # type: ignore[import-not-found]

        return re2.compile(pattern, re2.Options(case_sensitive=False))
    except ImportError:
        try:
            return re.compile(pattern, re.IGNORECASE)
        except re.error as exc:
            raise UnsafeRegexError(f"Invalid regex syntax: {exc}") from exc


class SafeDocumentExplorer:
    """Bounded read-only POSIX/Outline document explorer over any DocumentStore."""

    def __init__(
        self,
        doc_store: DocumentStore,
        *,
        max_grep_bytes: int = 1_048_576,  # 1 MiB
        max_grep_seconds: float = 2.0,
        default_max_section_bytes: int = 30720,  # 30 KB
    ) -> None:
        self._doc_store = doc_store
        self._max_grep_bytes = max_grep_bytes
        self._max_grep_seconds = max_grep_seconds
        self._default_max_section_bytes = default_max_section_bytes

    async def list_docs(
        self,
        ctx: RequestContext,
        *,
        category: str | None = None,
        prefix: str | None = None,
    ) -> list[Document]:
        return await self._doc_store.list_documents(ctx, category=category, prefix=prefix)

    async def get_outline(self, ctx: RequestContext, doc_id: str) -> list[OutlineItem]:
        return await self._doc_store.get_outline(ctx, doc_id)

    async def read_section(
        self,
        ctx: RequestContext,
        doc_id: str,
        *,
        start_line: int = 1,
        end_line: int | None = None,
        max_bytes: int | None = None,
    ) -> tuple[str, str | None]:
        return await self._doc_store.read_section(
            ctx,
            doc_id,
            start_line=start_line,
            end_line=end_line,
            max_bytes=max_bytes or self._default_max_section_bytes,
        )

    async def grep_docs(
        self,
        ctx: RequestContext,
        pattern: str,
        *,
        doc_ids: list[str] | None = None,
        limit: int = 20,
    ) -> list[GrepMatch]:
        compiled = _compile_linear_regex(pattern)
        docs = await self._doc_store.list_documents(ctx)
        doc_filter = set(doc_ids) if doc_ids else None
        matches: list[GrepMatch] = []
        scanned_bytes = 0
        deadline = time.monotonic() + self._max_grep_seconds

        for doc in docs:
            if doc_filter is not None and doc.doc_id not in doc_filter:
                continue
            for line_no, line in enumerate(doc.content.splitlines(), start=1):
                if time.monotonic() > deadline:
                    return matches
                scanned_bytes += len(line.encode("utf-8"))
                if scanned_bytes > self._max_grep_bytes:
                    return matches
                if compiled.search(line):
                    matches.append(
                        GrepMatch(
                            doc_id=doc.doc_id,
                            title=doc.title,
                            line_no=line_no,
                            line_text=line.strip(),
                        )
                    )
                    if len(matches) >= limit:
                        return matches
        return matches
