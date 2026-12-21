"""Wave A-02: Fence-Aware, CJK Token-Aware Recursive Markdown Chunking & Embedding Fail-Fast Probe.

Preserves atomic code fences and Markdown tables whenever they fit within budget, and recursively
splits oversized blocks instead of emitting unbounded chunks:
- Oversized prose: line breaks -> CJK/Latin sentence boundaries -> overlapping sliding window.
- Oversized fenced code blocks: line-level chunks preserving opening language fence & closing fence.
- Oversized Markdown tables: row-level chunks repeating header + separator row in every chunk.
- Keeps verbatim `Chunk.content` separate from contextual `Chunk.index_text` so verbatim citations stay exact.
"""

from __future__ import annotations

import math
import re

from meowcore.text_search import estimate_cjk_aware_tokens

from meowrag.domain.errors import EmbeddingDimensionMismatchError
from meowrag.domain.models import Chunk, Document
from meowrag.domain.protocols import EmbeddingProvider

_SENTENCE_SPLIT_RE = re.compile(r"(?<=[。！？!?；;])|(?<=[.!?])\s+")
_TABLE_SEP_RE = re.compile(r"^\s*\|?(?:\s*:?-{3,}:?\s*\|)+\s*:?-{3,}:?\s*\|?\s*$")


async def validate_embedding_provider(provider: EmbeddingProvider) -> None:
    """Startup 'ping' dimension Fail-Fast probe + finiteness check (Ch 6/22)."""
    vecs = await provider.embed(["ping"], role="query")
    if len(vecs) != 1 or len(vecs[0]) != provider.dimension:
        actual = len(vecs[0]) if vecs else 0
        raise EmbeddingDimensionMismatchError(
            f"Embedding provider '{provider.model_id}' returned dimension {actual}, "
            f"expected {provider.dimension}."
        )
    if not all(math.isfinite(v) for v in vecs[0]):
        raise EmbeddingDimensionMismatchError(
            f"Embedding provider '{provider.model_id}' produced non-finite values on ping."
        )


def _measure_units(text: str, *, use_tokens: bool) -> int:
    return estimate_cjk_aware_tokens(text) if use_tokens else len(text)


def _slice_hard_window(
    text: str,
    *,
    budget: int,
    overlap: int,
    use_tokens: bool,
) -> list[str]:
    """Slice contiguous text with zero natural separators into bounded overlapping windows."""
    if _measure_units(text, use_tokens=use_tokens) <= budget:
        return [text]
    out: list[str] = []
    n = len(text)
    pos = 0
    safe_budget = max(1, budget)
    safe_overlap = max(0, min(overlap, safe_budget // 2))

    while pos < n:
        # Find longest prefix starting at pos fitting within safe_budget
        lo, hi = 1, n - pos
        best = 1
        while lo <= hi:
            mid = (lo + hi) // 2
            if _measure_units(text[pos : pos + mid], use_tokens=use_tokens) <= safe_budget:
                best = mid
                lo = mid + 1
            else:
                hi = mid - 1
        piece = text[pos : pos + best]
        out.append(piece)
        if pos + best >= n:
            break
        if safe_overlap > 0:
            # Walk back from end of piece until overlap fits
            ov_len = 0
            for k in range(1, best):
                if _measure_units(piece[-k:], use_tokens=use_tokens) <= safe_overlap:
                    ov_len = k
                else:
                    break
            step = max(1, best - ov_len)
        else:
            step = best
        pos += step
    return out


def _split_oversized_code_fence(
    section_path: str,
    start_line: int,
    text: str,
    *,
    budget: int,
    use_tokens: bool,
) -> list[tuple[str, int, int, str]]:
    lines = text.splitlines()
    if len(lines) < 3:
        return [(section_path, start_line, start_line + max(0, len(lines) - 1), text)]
    open_fence = lines[0]
    close_fence = lines[-1] if lines[-1].strip().startswith("```") else "```"
    body_lines = lines[1:-1] if lines[-1].strip().startswith("```") else lines[1:]
    wrapper_cost = _measure_units(f"{open_fence}\n\n{close_fence}", use_tokens=use_tokens)
    inner_budget = max(16, budget - wrapper_cost)

    out: list[tuple[str, int, int, str]] = []
    buf: list[str] = []
    chunk_start = start_line
    for idx, line in enumerate(body_lines, start=1):
        cand_lines = [*buf, line]
        if buf and _measure_units("\n".join(cand_lines), use_tokens=use_tokens) > inner_budget:
            chunk_text = "\n".join([open_fence, *buf, close_fence])
            out.append((section_path, chunk_start, start_line + idx - 1, chunk_text))
            buf = []
            chunk_start = start_line + idx
        if _measure_units(line, use_tokens=use_tokens) > inner_budget:
            if buf:
                out.append(
                    (section_path, chunk_start, start_line + idx - 1, "\n".join([open_fence, *buf, close_fence]))
                )
                buf = []
            for seg in _slice_hard_window(line, budget=inner_budget, overlap=0, use_tokens=use_tokens):
                out.append(
                    (section_path, start_line + idx, start_line + idx, "\n".join([open_fence, seg, close_fence]))
                )
            chunk_start = start_line + idx + 1
        else:
            buf.append(line)
    if buf:
        out.append((section_path, chunk_start, start_line + len(lines) - 1, "\n".join([open_fence, *buf, close_fence])))
    return out


def _split_oversized_table(
    section_path: str,
    start_line: int,
    text: str,
    *,
    budget: int,
    use_tokens: bool,
) -> list[tuple[str, int, int, str]]:
    lines = text.splitlines()
    if len(lines) < 3 or not _TABLE_SEP_RE.match(lines[1]):
        return []
    header = lines[0]
    sep = lines[1]
    body_rows = lines[2:]
    header_prefix = f"{header}\n{sep}"
    header_cost = _measure_units(header_prefix + "\n", use_tokens=use_tokens)
    row_budget = max(16, budget - header_cost)

    out: list[tuple[str, int, int, str]] = []
    buf: list[str] = []
    chunk_start = start_line
    for idx, row in enumerate(body_rows, start=2):
        cand = "\n".join([*buf, row])
        if buf and _measure_units(cand, use_tokens=use_tokens) > row_budget:
            out.append((section_path, chunk_start, start_line + idx - 1, "\n".join([header, sep, *buf])))
            buf = []
            chunk_start = start_line + idx
        buf.append(row)
    if buf:
        out.append((section_path, chunk_start, start_line + len(lines) - 1, "\n".join([header, sep, *buf])))
    return out


def _split_oversized_prose(
    section_path: str,
    start_line: int,
    end_line: int,
    text: str,
    *,
    budget: int,
    overlap: int,
    use_tokens: bool,
) -> list[tuple[str, int, int, str]]:
    # Step 1: Split by lines if multi-line block
    lines = text.splitlines()
    if len(lines) > 1:
        line_chunks: list[tuple[str, int, int, str]] = []
        buf: list[str] = []
        buf_start = start_line
        for offset, ln in enumerate(lines):
            ln_no = start_line + offset
            if _measure_units(ln, use_tokens=use_tokens) > budget:
                if buf:
                    line_chunks.append((section_path, buf_start, ln_no - 1, "\n".join(buf)))
                    buf = []
                line_chunks.extend(
                    _split_oversized_prose(
                        section_path,
                        ln_no,
                        ln_no,
                        ln,
                        budget=budget,
                        overlap=overlap,
                        use_tokens=use_tokens,
                    )
                )
                buf_start = ln_no + 1
                continue
            cand = "\n".join([*buf, ln])
            if buf and _measure_units(cand, use_tokens=use_tokens) > budget:
                line_chunks.append((section_path, buf_start, ln_no - 1, "\n".join(buf)))
                buf = [ln]
                buf_start = ln_no
            else:
                if not buf:
                    buf_start = ln_no
                buf.append(ln)
        if buf:
            line_chunks.append((section_path, buf_start, end_line, "\n".join(buf)))
        return line_chunks

    # Step 2: Single long line -> split by CJK/Latin sentence punctuation, then hard window fallback
    raw_sents = [s for s in _SENTENCE_SPLIT_RE.split(text) if s]
    units: list[str] = []
    for s in raw_sents:
        if _measure_units(s, use_tokens=use_tokens) <= budget:
            units.append(s)
        else:
            units.extend(_slice_hard_window(s, budget=budget, overlap=overlap, use_tokens=use_tokens))

    if len(units) == 1:
        return [(section_path, start_line, end_line, units[0])]

    packed: list[tuple[str, int, int, str]] = []
    cur = ""
    for u in units:
        if not cur:
            cur = u
        elif _measure_units(cur + u, use_tokens=use_tokens) <= budget:
            cur = cur + u
        else:
            packed.append((section_path, start_line, end_line, cur))
            cur = u
    if cur:
        packed.append((section_path, start_line, end_line, cur))
    return packed


def _normalize_block_to_budget(
    section_path: str,
    start_line: int,
    end_line: int,
    text: str,
    *,
    budget: int,
    overlap: int,
    use_tokens: bool,
) -> list[tuple[str, int, int, str]]:
    if _measure_units(text, use_tokens=use_tokens) <= budget:
        return [(section_path, start_line, end_line, text)]
    stripped = text.lstrip()
    if stripped.startswith("```"):
        return _split_oversized_code_fence(section_path, start_line, text, budget=budget, use_tokens=use_tokens)
    table_parts = _split_oversized_table(section_path, start_line, text, budget=budget, use_tokens=use_tokens)
    if table_parts:
        return table_parts
    return _split_oversized_prose(
        section_path,
        start_line,
        end_line,
        text,
        budget=budget,
        overlap=overlap,
        use_tokens=use_tokens,
    )


def chunk_markdown_document(
    doc: Document,
    *,
    max_chars: int = 420,
    max_tokens: int | None = None,
    overlap_tokens: int = 0,
) -> list[Chunk]:
    """Fence-aware, CJK token-aware recursive Markdown chunker preserving verbatim citations.

    - Keeps fenced code blocks and Markdown tables intact when within budget.
    - Recursively splits oversized blocks (prose/code/tables) so no single block exceeds budget.
    - Separates verbatim `content` from contextual breadcrumb `index_text`.
    """
    lines = doc.content.splitlines()
    if not lines:
        return []

    use_tokens = max_tokens is not None
    budget = max(32, max_tokens if max_tokens is not None else max_chars)
    overlap = max(0, overlap_tokens)

    # Group lines into atomic blocks (headings, fenced code, tables, paragraphs)
    raw_blocks: list[tuple[str, int, int, str]] = []
    heading_stack: list[tuple[int, str]] = []
    cur_lines: list[str] = []
    cur_start = 1
    in_fence = False

    def current_section_path() -> str:
        if not heading_stack:
            return doc.title
        return " › ".join([doc.title, *(h for _, h in heading_stack)])

    def flush_block(end_line: int) -> None:
        nonlocal cur_lines
        if not cur_lines:
            return
        text = "\n".join(cur_lines).strip()
        if text:
            raw_blocks.append((current_section_path(), cur_start, end_line, text))
        cur_lines = []

    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("```"):
            if not cur_lines:
                cur_start = line_no
            cur_lines.append(line)
            in_fence = not in_fence
            if not in_fence:
                flush_block(line_no)
            continue

        if in_fence:
            cur_lines.append(line)
            continue

        heading_match = re.match(r"^(#{1,6})\s+(.+?)\s*$", line)
        if heading_match:
            flush_block(line_no - 1)
            level = len(heading_match.group(1))
            heading_text = heading_match.group(2)
            while heading_stack and heading_stack[-1][0] >= level:
                heading_stack.pop()
            heading_stack.append((level, heading_text))
            cur_start = line_no
            cur_lines = [line]
            continue

        if not stripped:
            flush_block(line_no - 1)
            continue

        if not cur_lines:
            cur_start = line_no
        cur_lines.append(line)

    flush_block(len(lines))

    # Recursively split any atomic block that itself exceeds the budget
    blocks: list[tuple[str, int, int, str]] = []
    for section_path, start_line, end_line, text in raw_blocks:
        blocks.extend(
            _normalize_block_to_budget(
                section_path,
                start_line,
                end_line,
                text,
                budget=budget,
                overlap=overlap,
                use_tokens=use_tokens,
            )
        )

    # Pack adjacent blocks under same section up to budget
    chunks: list[Chunk] = []
    buf_texts: list[str] = []
    buf_section = ""
    buf_start = 1
    buf_end = 1

    def emit_chunk() -> None:
        nonlocal buf_texts
        if not buf_texts:
            return
        idx = len(chunks) + 1
        body = "\n\n".join(buf_texts)
        contextual_index_text = f"[上下文路径: {buf_section}]\n{body}"
        chunks.append(
            Chunk(
                chunk_id=f"{doc.doc_id}::c{idx:03d}",
                doc_id=doc.doc_id,
                tenant_id=doc.tenant_id,
                title=doc.title,
                section_path=buf_section,
                content=body,
                index_text=contextual_index_text,
                start_line=buf_start,
                end_line=buf_end,
                acl_roles=doc.acl_roles,
                updated_at=doc.updated_at,
                taint_level=doc.taint_level,
                metadata=dict(doc.metadata),
            )
        )
        buf_texts = []

    for section_path, start_line, end_line, text in blocks:
        candidate = "\n\n".join([*buf_texts, text]) if buf_texts else text
        if buf_texts and (
            section_path != buf_section
            or _measure_units(candidate, use_tokens=use_tokens) > budget
        ):
            emit_chunk()
        if not buf_texts:
            buf_section = section_path
            buf_start = start_line
        buf_texts.append(text)
        buf_end = end_line

    emit_chunk()
    return chunks
