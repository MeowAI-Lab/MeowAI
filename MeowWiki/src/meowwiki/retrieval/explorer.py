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


_NESTED_QUANTIFIER_RE = re.compile(r"\([^)]*[+*?{][^)]*\)\s*[+*{]")
_BACKREFERENCE_RE = re.compile(r"\\[1-9]")
_LOOKAROUND_RE = re.compile(r"\(\?[=!<]")
_MULTI_WILDCARD_RE = re.compile(r"(?:\.\*|\.\+).*?(?:\.\*|\.\+)")


def _has_quantified_complex_group(pattern: str) -> bool:
    stack: list[dict[str, bool]] = []
    i = 0
    n = len(pattern)
    in_char_class = False
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "[" and not in_char_class:
            in_char_class = True
            i += 1
            continue
        if ch == "]" and in_char_class:
            in_char_class = False
            i += 1
            continue
        if in_char_class:
            i += 1
            continue
        if ch == "(":
            stack.append({"has_quant": False, "has_alt": False, "has_nested_group": False})
            if len(stack) >= 2:
                stack[-2]["has_nested_group"] = True
        elif ch == "|":
            if stack:
                stack[-1]["has_alt"] = True
        elif ch in ("+", "*", "?", "{"):
            if stack:
                stack[-1]["has_quant"] = True
        elif ch == ")" and stack:
            frame = stack.pop()
            next_i = i + 1
            while next_i < n and pattern[next_i].isspace():
                next_i += 1
            is_quantified = next_i < n and pattern[next_i] in ("+", "*", "{")
            if is_quantified and (frame["has_quant"] or frame["has_alt"] or frame["has_nested_group"]):
                return True
            if stack and (frame["has_quant"] or is_quantified):
                stack[-1]["has_quant"] = True
        i += 1
    return False


def validate_safe_regex(pattern: str, *, max_length: int = 256) -> None:
    if not pattern or len(pattern) > max_length:
        raise UnsafeRegexError(f"Regex length must be between 1 and {max_length} characters.")
    if _NESTED_QUANTIFIER_RE.search(pattern) or _has_quantified_complex_group(pattern):
        raise UnsafeRegexError("Nested quantifiers or quantified alternations (potential ReDoS) are forbidden.")
    if _MULTI_WILDCARD_RE.search(pattern):
        raise UnsafeRegexError("Multiple unbounded wildcard quantifiers (e.g. `.*.*`) are forbidden.")
    if _BACKREFERENCE_RE.search(pattern):
        raise UnsafeRegexError("Regex backreferences are forbidden for linear-time safety.")
    if _LOOKAROUND_RE.search(pattern):
        raise UnsafeRegexError("Regex lookarounds are forbidden for RE2 compatibility.")
