"""ReDoS-safe linear regex validator for MeowWiki grep operations."""

from __future__ import annotations

import re

from meowwiki.domain.errors import MeowWikiError


class UnsafeRegexError(MeowWikiError):
    code = "UNSAFE_REGEX_REJECTED"

    def __init__(self, message: str) -> None:
        super().__init__(
            message,
            safe_public_message="Search regex rejected due to complexity or ReDoS safety policy.",
            recoverable_hint="Use a simpler linear regex or literal keyword without nested quantifiers or backreferences.",
        )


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
