"""Enterprise Wiki Write Quality Guards (WeKnora Row/Degeneration/Bloat + OpenDeepWiki Mermaid + LLMWiki Sanitizer)."""

from __future__ import annotations

import re
from dataclasses import dataclass

from meowwiki.domain.errors import MeowWikiError

_ZERO_WIDTH_CTRL_RE = re.compile(r"<\|(?:im_start|im_end|eot_id|endoftext|system)\|>")
_OUTER_FENCE_RE = re.compile(r"^\s*```(?:markdown|md|yaml)?\s*\n(.*?)\n```\s*$", re.DOTALL | re.IGNORECASE)
_MERMAID_BLOCK_RE = re.compile(r"```mermaid\s*\n(.*?)```", re.DOTALL)
_UNQUOTED_NODE_RE = re.compile(r"(\b[A-Za-z0-9_]+)\[([^\]\"\n]*[\(\):][^\]\"\n]*)\]")


class WikiWriteDroppedTableRowsError(MeowWikiError):
    """Raised when an LLM rewrite silently drops Markdown table rows (WeKnora wiki_write_row_guard)."""

    code = "WIKI_DROPPED_TABLE_ROWS"

    def __init__(self, dropped_keys: list[str], loss_ratio: float) -> None:
        super().__init__(
            f"Wiki write refused: dropped {len(dropped_keys)} table rows ({loss_ratio:.1%}): {dropped_keys[:5]}"
        )
        self.dropped_keys = dropped_keys
        self.loss_ratio = loss_ratio


class WikiRewriteQualityError(MeowWikiError):
    """Raised when LLM output exhibits looping degeneration or abnormal bloat (WeKnora wiki_rewrite_quality)."""

    code = "WIKI_REWRITE_QUALITY_FAIL"

    def __init__(self, reason: str) -> None:
        super().__init__(f"Wiki write refused by quality guard: {reason}")


def _normalize_row_key(cell: str) -> str:
    cleaned = cell.strip().replace("\u3000", " ")
    cleaned = re.sub(r"[*_`~]", "", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned)
    return cleaned.strip().lower()


def extract_markdown_table_row_keys(markdown: str) -> list[str]:
    """Extracts normalized first-cell row identities from GFM Markdown tables (excluding header/separator rows)."""
    keys: list[str] = []
    lines = markdown.splitlines()
    in_fence = False
    i = 0
    while i < len(lines):
        stripped = lines[i].strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            i += 1
            continue
        if not in_fence and stripped.startswith("|") and stripped.endswith("|") and i + 1 < len(lines):
            sep = lines[i + 1].strip()
            if sep.startswith("|") and re.fullmatch(r"[\|\s:\-]+", sep):
                # Skip header (i) and separator (i+1), parse body rows
                j = i + 2
                while j < len(lines):
                    row = lines[j].strip()
                    if not (row.startswith("|") and row.endswith("|")):
                        break
                    cells = [c.strip() for c in row.strip("|").split("|")]
                    if cells:
                        nk = _normalize_row_key(cells[0])
                        if nk:
                            keys.append(nk)
                    j += 1
                i = j
                continue
        i += 1
    return keys


def verify_table_row_preservation(
    *,
    existing_markdown: str,
    candidate_markdown: str,
    max_loss_ratio: float = 0.0,
) -> tuple[bool, list[str], float]:
    """Enforces 0% table-row loss on whole-page edits (or <=20% for explicit ingest dedup)."""
    old_keys = extract_markdown_table_row_keys(existing_markdown)
    if not old_keys:
        return True, [], 0.0
    new_key_set = set(extract_markdown_table_row_keys(candidate_markdown))
    dropped = [k for k in old_keys if k not in new_key_set]
    loss_ratio = len(dropped) / len(old_keys)
    if loss_ratio > max_loss_ratio:
        raise WikiWriteDroppedTableRowsError(dropped, loss_ratio)
    return True, dropped, loss_ratio


def verify_rewrite_quality(
    *,
    candidate_text: str,
    source_input_chars: int,
    max_bloat_chars: int = 16_000,
    max_bloat_multiplier: float = 4.0,
) -> None:
    """Blocks LLM degeneration (64-char looping blocks, repeated sentences) & abnormal bloat before disk write."""
    if not candidate_text.strip():
        raise WikiRewriteQualityError("empty_output")

    # 1. Abnormal bloat guard (>16,000 chars AND >4x total source input)
    if source_input_chars > 0 and len(candidate_text) > max_bloat_chars and len(candidate_text) > source_input_chars * max_bloat_multiplier:
        raise WikiRewriteQualityError(
            f"abnormal_bloat: output={len(candidate_text)} chars > {max_bloat_multiplier}x input={source_input_chars}"
        )

    # 2. 64-char repeating block check on long lines (>=512 chars)
    for line in candidate_text.splitlines():
        if len(line) >= 512:
            block = line[:64]
            occurrences = line.count(block)
            if occurrences * 64 > len(line) * 0.5:
                raise WikiRewriteQualityError(f"repeating_64char_block: repeated {occurrences}x")

    # 3. Looping short lines guard (>=200 chars total & repeated lines >=25% of non-empty lines)
    non_empty = [ln.strip() for ln in candidate_text.splitlines() if len(ln.strip()) >= 12]
    if len(candidate_text) >= 200 and len(non_empty) >= 8:
        unique_ratio = len(set(non_empty)) / len(non_empty)
        if unique_ratio < 0.5:
            raise WikiRewriteQualityError(f"looping_lines: unique_ratio={unique_ratio:.2f}")


def trim_wiki_continuation_overlap(prefix: str, continuation: str, *, window: int = 40) -> str:
    """Removes duplicated boundary text when stitching chunked continuations (WeKnora 40-char overlap check)."""
    if not prefix or not continuation:
        return prefix + continuation
    max_k = min(window, len(prefix), len(continuation))
    for k in range(max_k, 7, -1):
        if prefix.endswith(continuation[:k]):
            return prefix + continuation[k:]
    return prefix + continuation


def normalize_mermaid_syntax(markdown: str) -> str:
    """Deterministic Mermaid normalizer quoting labels with ()/: characters (OpenDeepWiki MermaidMarkdownNormalizer)."""

    def _fix_block(match: re.Match[str]) -> str:
        body = match.group(1)
        fixed_body = _UNQUOTED_NODE_RE.sub(lambda m: f'{m.group(1)}["{m.group(2)}"]', body)
        return f"```mermaid\n{fixed_body}```"

    return _MERMAID_BLOCK_RE.sub(_fix_block, markdown)


@dataclass(frozen=True, slots=True)
class SanitizedPageResult:
    content: str
    stripped_wrapper_fence: bool
    neutralized_control_tokens: int


def sanitize_compiled_wiki_page(raw_markdown: str) -> SanitizedPageResult:
    """LLMWiki ingest-sanitize + SurfSense control-token breaker + Mermaid syntax repair."""
    working = raw_markdown.strip()
    stripped_fence = False
    m = _OUTER_FENCE_RE.match(working)
    if m is not None:
        working = m.group(1).strip()
        stripped_fence = True
    if working.startswith("frontmatter:\n"):
        working = "---\n" + working.removeprefix("frontmatter:\n")
    working, ctrl_count = _ZERO_WIDTH_CTRL_RE.subn(lambda match: match.group(0)[:2] + "\u200b" + match.group(0)[2:], working)
    working = normalize_mermaid_syntax(working)
    return SanitizedPageResult(
        content=working,
        stripped_wrapper_fence=stripped_fence,
        neutralized_control_tokens=ctrl_count,
    )
