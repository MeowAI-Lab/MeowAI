"""Wave A-03: Shared Zero-Extension CJK + Exact-Code Search Tokenizer for PG16 & SQLite FTS5.

Generates space-separated ASCII words, exact hyphenated codes (normalized `-` -> `_` so FTS5 never
treats `-` as boolean NOT), and CJK bigrams/unigrams so vanilla PostgreSQL `to_tsvector('simple', ...)`
and SQLite FTS5 achieve high Chinese & bilingual recall with zero custom C extensions.
"""

from __future__ import annotations

import re

_HYPHEN_CODE_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)+")
_ALNUM_WORD_RE = re.compile(r"[a-z0-9_]+")
_CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff]+")


def build_cjk_search_tokens(text: str, *, include_unigrams: bool = True) -> str:
    """Emit space-separated lowercase ASCII words, exact codes, and CJK bigrams (+ optional unigrams)."""
    lowered = text.lower()
    tokens: list[str] = []

    for code in _HYPHEN_CODE_RE.findall(lowered):
        tokens.append(code.replace("-", "_"))
        tokens.extend(code.split("-"))

    for word in _ALNUM_WORD_RE.findall(lowered):
        if len(word) >= 2:
            tokens.append(word)

    for run in _CJK_RUN_RE.findall(lowered):
        if len(run) == 1:
            tokens.append(run)
        else:
            for i in range(len(run) - 1):
                tokens.append(run[i : i + 2])
            if include_unigrams:
                tokens.extend(run)

    return " ".join(tokens)


def extract_cjk_query_tokens(query: str, *, max_tokens: int = 48) -> list[str]:
    """Extract deduplicated high-precision search tokens (exact codes, ASCII words, CJK bigrams)."""
    lowered = query.lower()
    seen: list[str] = []

    def _add(tok: str) -> None:
        if tok and tok not in seen and len(seen) < max_tokens:
            seen.append(tok)

    for code in _HYPHEN_CODE_RE.findall(lowered):
        _add(code.replace("-", "_"))
    for word in _ALNUM_WORD_RE.findall(lowered):
        if len(word) >= 2:
            _add(word)
    for run in _CJK_RUN_RE.findall(lowered):
        if len(run) >= 2:
            for i in range(len(run) - 1):
                _add(run[i : i + 2])
        else:
            _add(run)
    return seen


def build_fts5_match_expr(query: str, *, max_tokens: int = 48) -> str:
    """Build a safe quoted SQLite FTS5 OR-query expression from CJK + ASCII tokens."""
    tokens = extract_cjk_query_tokens(query, max_tokens=max_tokens)
    if not tokens:
        return ""
    return " OR ".join(f'"{t}"' for t in tokens)


def estimate_cjk_aware_tokens(text: str) -> int:
    """Fast CJK-aware token estimator (~1 token/CJK char, ~1 token per 4 non-CJK chars)."""
    if not text:
        return 0
    cjk_chars = sum(1 for ch in text if "\u4e00" <= ch <= "\u9fff")
    other_chars = len(text) - cjk_chars
    return max(1, cjk_chars + (other_chars + 3) // 4)
