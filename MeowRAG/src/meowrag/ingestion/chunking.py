"""Wave A-02: Fence-Aware, CJK Token-Aware Recursive Markdown Chunking & Embedding Fail-Fast Probe.

Preserves atomic code fences and Markdown tables whenever they fit within budget, and recursively
splits oversized blocks instead of emitting unbounded chunks:
- Oversized prose: line breaks -> CJK/Latin sentence boundaries -> overlapping sliding window.
- Oversized fenced code blocks: line-level chunks preserving opening language fence & closing fence.
- Oversized Markdown tables: row-level chunks repeating header + separator row in every chunk.
- Keeps verbatim `Chunk.content` separate from contextual `Chunk.index_text` so verbatim citations stay exact.
"""

from __future__ import annotations

import ast
import re

from meowcore.text_search import estimate_cjk_aware_tokens

from meowrag.domain.models import Chunk, Document
from meowrag.ingestion.embedding_guard import validate_embedding_provider

__all__ = ["chunk_markdown_document", "validate_embedding_provider"]

_SENTENCE_SPLIT_RE = re.compile(r"(?<=[。！？!?；;])|(?<=[.!?])\s+")
_COMMA_SPLIT_RE = re.compile(r"(?<=[，、])|(?<=,)\s+")
_TABLE_SEP_RE = re.compile(r"^\s*\|?(?:\s*:?-{3,}:?\s*\|)+\s*:?-{3,}:?\s*\|?\s*$")
_PAGE_MARKER_RE = re.compile(r"^\s*<!--\s*page:(\d+)\s*-->\s*$", re.IGNORECASE)
_TABLE_UNIT_RE = re.compile(
    r"^\s*[（(]?\s*(?:单位|计量单位|金额单位|Unit|Units)\s*[:：]\s*\S+.*$",
    re.IGNORECASE,
)
_STEP_LINE_RE = re.compile(r"^\s*(?:(\d+)[.、)）]\s+\S|(?:步骤|Step)\s*(\d+)\s*[:：.、\s]\s*\S)", re.IGNORECASE)
_HTML_TABLE_OPEN_RE = re.compile(r"<table\b[^>]*>", re.IGNORECASE)
_HTML_TABLE_CLOSE_RE = re.compile(r"</table>", re.IGNORECASE)
_HTML_THEAD_RE = re.compile(r"<thead\b[^>]*>.*?</thead>", re.IGNORECASE | re.DOTALL)
_HTML_TR_RE = re.compile(r"<tr\b[^>]*>.*?</tr>", re.IGNORECASE | re.DOTALL)
_LATEX_BEGIN_RE = re.compile(r"^\s*\\begin\{(equation|align|gather|multline|eqnarray)\*?\}")
_LATEX_END_RE = re.compile(r"\\end\{(equation|align|gather|multline|eqnarray)\*?\}\s*$")
_PYTHON_FENCE_RE = re.compile(r"^```(?:python|py)\b", re.IGNORECASE)


def _extract_step_number(line: str) -> int | None:
    m = _STEP_LINE_RE.match(line)
    if not m:
        return None
    raw = m.group(1) or m.group(2)
    return int(raw) if raw is not None else None


def _is_markdown_table_start(lines: list[str], idx: int) -> bool:
    return idx + 1 < len(lines) and "|" in lines[idx] and bool(_TABLE_SEP_RE.match(lines[idx + 1]))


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


def _split_python_code_ast(
    section_path: str,
    start_line: int,
    open_fence: str,
    body_lines: list[str],
    close_fence: str,
    *,
    budget: int,
    use_tokens: bool,
) -> list[tuple[str, int, int, str]] | None:
    """Split Python code along top-level AST function/class boundaries with strict overlap=0."""
    source = "\n".join(body_lines)
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None
    if not tree.body:
        return None

    wrapper_cost = _measure_units(f"{open_fence}\n\n{close_fence}", use_tokens=use_tokens)
    inner_budget = max(16, budget - wrapper_cost)

    # Build contiguous top-level segments (preserving comments/imports between nodes)
    segments: list[tuple[int, int]] = []
    prev_end = 0
    for node in tree.body:
        node_start = max(prev_end + 1, getattr(node, "lineno", prev_end + 1))
        # Include decorators if present
        decorators = getattr(node, "decorator_list", None) or []
        if decorators:
            first_dec = min(getattr(d, "lineno", node_start) for d in decorators)
            node_start = max(prev_end + 1, min(node_start, first_dec))
        node_end = max(node_start, getattr(node, "end_lineno", node_start) or node_start)
        if node_start > prev_end + 1:
            gap_lines = body_lines[prev_end : node_start - 1]
            if any(ln.strip() for ln in gap_lines):
                segments.append((prev_end + 1, node_start - 1))
        segments.append((node_start, node_end))
        prev_end = node_end
    if prev_end < len(body_lines) and any(ln.strip() for ln in body_lines[prev_end:]):
        segments.append((prev_end + 1, len(body_lines)))

    if len(segments) <= 1:
        return None

    out: list[tuple[str, int, int, str]] = []
    buf_segs: list[tuple[int, int]] = []

    def _flush_segs() -> None:
        if not buf_segs:
            return
        s_line = buf_segs[0][0]
        e_line = buf_segs[-1][1]
        snippet = "\n".join(body_lines[s_line - 1 : e_line])
        out.append(
            (section_path, start_line + s_line, start_line + e_line, f"{open_fence}\n{snippet}\n{close_fence}")
        )
        buf_segs.clear()

    for seg_start, seg_end in segments:
        seg_text = "\n".join(body_lines[seg_start - 1 : seg_end])
        if _measure_units(seg_text, use_tokens=use_tokens) > inner_budget:
            _flush_segs()
            # Fallback to line-level split for this single oversized AST node (still overlap=0)
            sub = _split_oversized_code_fence_lines(
                section_path,
                start_line + seg_start - 1,
                open_fence,
                body_lines[seg_start - 1 : seg_end],
                close_fence,
                budget=budget,
                use_tokens=use_tokens,
            )
            out.extend(sub)
            continue
        if buf_segs:
            cand_text = "\n".join(body_lines[buf_segs[0][0] - 1 : seg_end])
            if _measure_units(cand_text, use_tokens=use_tokens) > inner_budget:
                _flush_segs()
        buf_segs.append((seg_start, seg_end))

    _flush_segs()
    return out


def _split_oversized_code_fence_lines(
    section_path: str,
    start_line: int,
    open_fence: str,
    body_lines: list[str],
    close_fence: str,
    *,
    budget: int,
    use_tokens: bool,
) -> list[tuple[str, int, int, str]]:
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
        out.append(
            (section_path, chunk_start, start_line + len(body_lines), "\n".join([open_fence, *buf, close_fence]))
        )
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

    if _PYTHON_FENCE_RE.match(open_fence.strip()):
        ast_chunks = _split_python_code_ast(
            section_path,
            start_line,
            open_fence,
            body_lines,
            close_fence,
            budget=budget,
            use_tokens=use_tokens,
        )
        if ast_chunks:
            return ast_chunks

    return _split_oversized_code_fence_lines(
        section_path,
        start_line,
        open_fence,
        body_lines,
        close_fence,
        budget=budget,
        use_tokens=use_tokens,
    )


def _split_oversized_latex_block(
    section_path: str,
    start_line: int,
    end_line: int,
    text: str,
    *,
    budget: int,
    use_tokens: bool,
) -> list[tuple[str, int, int, str]]:
    """Split oversized LaTeX math block strictly with overlap=0."""
    lines = text.splitlines()
    if len(lines) <= 1:
        return [
            (section_path, start_line, end_line, seg)
            for seg in _slice_hard_window(text, budget=budget, overlap=0, use_tokens=use_tokens)
        ]
    out: list[tuple[str, int, int, str]] = []
    buf: list[str] = []
    buf_start = start_line
    for offset, ln in enumerate(lines):
        ln_no = start_line + offset
        cand = "\n".join([*buf, ln])
        if buf and _measure_units(cand, use_tokens=use_tokens) > budget:
            out.append((section_path, buf_start, ln_no - 1, "\n".join(buf)))
            buf = [ln]
            buf_start = ln_no
        else:
            if not buf:
                buf_start = ln_no
            buf.append(ln)
    if buf:
        out.append((section_path, buf_start, end_line, "\n".join(buf)))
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
    unit_line: str | None = None
    header_idx = 0
    if (
        len(lines) >= 4
        and _TABLE_UNIT_RE.match(lines[0])
        and _TABLE_SEP_RE.match(lines[2])
    ):
        unit_line = lines[0]
        header_idx = 1
    elif len(lines) < 3 or not _TABLE_SEP_RE.match(lines[1]):
        return []

    header = lines[header_idx]
    sep = lines[header_idx + 1]
    body_rows = lines[header_idx + 2 :]
    prefix_lines = [unit_line, header, sep] if unit_line is not None else [header, sep]
    header_prefix = "\n".join(prefix_lines)
    header_cost = _measure_units(header_prefix + "\n", use_tokens=use_tokens)
    row_budget = max(16, budget - header_cost)

    out: list[tuple[str, int, int, str]] = []
    buf: list[str] = []
    chunk_start = start_line
    body_start_offset = header_idx + 2
    for idx, row in enumerate(body_rows, start=body_start_offset):
        cand = "\n".join([*buf, row])
        if buf and _measure_units(cand, use_tokens=use_tokens) > row_budget:
            out.append((section_path, chunk_start, start_line + idx - 1, "\n".join([*prefix_lines, *buf])))
            buf = []
            chunk_start = start_line + idx
        buf.append(row)
    if buf:
        out.append((section_path, chunk_start, start_line + len(lines) - 1, "\n".join([*prefix_lines, *buf])))
    return out


def _split_oversized_html_table(
    section_path: str,
    start_line: int,
    end_line: int,
    text: str,
    *,
    budget: int,
    use_tokens: bool,
) -> list[tuple[str, int, int, str]]:
    """Split oversized HTML <table> blocks by <tr> boundaries while repeating optional unit line and <thead>."""
    open_match = _HTML_TABLE_OPEN_RE.search(text)
    if open_match is None or not _HTML_TABLE_CLOSE_RE.search(text):
        return []

    leading = text[: open_match.start()].strip()
    table_open = open_match.group(0)
    thead_match = _HTML_THEAD_RE.search(text)
    thead_html = thead_match.group(0) if thead_match is not None else ""
    body_search_start = thead_match.end() if thead_match is not None else open_match.end()
    close_match = _HTML_TABLE_CLOSE_RE.search(text, body_search_start)
    if close_match is None:
        return []

    rows = [m.group(0).strip() for m in _HTML_TR_RE.finditer(text[body_search_start : close_match.start()])]
    if not rows:
        return [(section_path, start_line, end_line, text)]

    # If no explicit <thead>, treat first <tr> containing <th> as repeating header row
    header_prefix_rows = thead_html
    data_rows = rows
    if not header_prefix_rows and "<th" in rows[0].lower() and len(rows) > 1:
        header_prefix_rows = rows[0]
        data_rows = rows[1:]

    prefix_parts = [p for p in (leading, table_open, header_prefix_rows) if p]
    wrapper_prefix = "\n".join(prefix_parts)
    wrapper_suffix = "</table>"
    wrapper_cost = _measure_units(f"{wrapper_prefix}\n\n{wrapper_suffix}", use_tokens=use_tokens)
    row_budget = max(32, budget - wrapper_cost)

    out: list[tuple[str, int, int, str]] = []
    buf: list[str] = []
    for row in data_rows:
        cand = "\n".join([*buf, row])
        if buf and _measure_units(cand, use_tokens=use_tokens) > row_budget:
            out.append((section_path, start_line, end_line, f"{wrapper_prefix}\n" + "\n".join(buf) + f"\n{wrapper_suffix}"))
            buf = []
        buf.append(row)
    if buf:
        out.append((section_path, start_line, end_line, f"{wrapper_prefix}\n" + "\n".join(buf) + f"\n{wrapper_suffix}"))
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

    # Step 2: Single long line -> CJK/Latin sentence punctuation -> CJK/Latin comma -> hard window
    raw_sents = [s for s in _SENTENCE_SPLIT_RE.split(text) if s]
    units: list[str] = []
    for s in raw_sents:
        if _measure_units(s, use_tokens=use_tokens) <= budget:
            units.append(s)
        else:
            clauses = [c for c in _COMMA_SPLIT_RE.split(s) if c]
            for clause in clauses:
                if _measure_units(clause, use_tokens=use_tokens) <= budget:
                    units.append(clause)
                else:
                    units.extend(_slice_hard_window(clause, budget=budget, overlap=overlap, use_tokens=use_tokens))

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


def _is_latex_block_text(text: str) -> bool:
    stripped = text.strip()
    if stripped.startswith("$$") and stripped.endswith("$$") and len(stripped) >= 4:
        return True
    return bool(_LATEX_BEGIN_RE.match(stripped) and _LATEX_END_RE.search(stripped))


def _is_no_overlap_block(text: str) -> bool:
    """Code fences, tables, and LaTeX blocks MUST NEVER receive inter-chunk overlap."""
    stripped = text.lstrip()
    if stripped.startswith("```"):
        return True
    if _is_table_block_text(stripped):
        return True
    return _is_latex_block_text(stripped)


def _extract_overlap_tail(text: str, *, overlap: int, use_tokens: bool) -> str:
    """Extract clean sentence/clause suffix from previous prose chunk for inter-chunk overlap."""
    if overlap <= 0 or not text or _is_no_overlap_block(text):
        return ""
    sents = [s.strip() for s in _SENTENCE_SPLIT_RE.split(text) if s.strip()]
    if not sents:
        return ""
    picked: list[str] = []
    for s in reversed(sents):
        cand = " ".join([s, *picked]) if picked else s
        if _measure_units(cand, use_tokens=use_tokens) <= overlap:
            picked.insert(0, s)
        else:
            break
    if picked:
        return " ".join(picked)
    # Fallback: take clean trailing characters without splitting Unicode codepoints
    tail = sents[-1]
    lo, hi = 1, len(tail)
    best = 0
    while lo <= hi:
        mid = (lo + hi) // 2
        if _measure_units(tail[-mid:], use_tokens=use_tokens) <= overlap:
            best = mid
            lo = mid + 1
        else:
            hi = mid - 1
    return tail[-best:].strip() if best > 0 else ""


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
    if _is_latex_block_text(stripped):
        return _split_oversized_latex_block(
            section_path, start_line, end_line, text, budget=budget, use_tokens=use_tokens
        )
    if _HTML_TABLE_OPEN_RE.search(stripped) and _HTML_TABLE_CLOSE_RE.search(stripped):
        html_parts = _split_oversized_html_table(
            section_path,
            start_line,
            end_line,
            text,
            budget=budget,
            use_tokens=use_tokens,
        )
        if html_parts:
            return html_parts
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


def _is_table_block_text(text: str) -> bool:
    lines = text.splitlines()
    if len(lines) >= 2 and _TABLE_SEP_RE.match(lines[1]):
        return True
    return bool(_HTML_TABLE_OPEN_RE.search(text) and _HTML_TABLE_CLOSE_RE.search(text))


def _last_step_number(lines: list[str]) -> int | None:
    for ln in reversed(lines):
        step = _extract_step_number(ln)
        if step is not None:
            return step
    return None


def chunk_markdown_document(
    doc: Document,
    *,
    max_chars: int = 420,
    max_tokens: int | None = None,
    overlap_tokens: int = 0,
    split_on_page_boundary: bool = True,
) -> list[Chunk]:
    """Fence-aware, CJK token-aware recursive Markdown chunker preserving verbatim citations.

    - Extracts `<!-- page:N -->` comments into `Chunk.page_no` without polluting `Chunk.content`.
    - Keeps fenced code blocks (AST-aware for Python), LaTeX math blocks, HTML/Markdown tables,
      and contiguous numbered steps intact when within budget, with strict `overlap=0` on code/LaTeX/tables.
    - Supports inter-chunk prose overlap when `overlap_tokens > 0` without corrupting code/LaTeX/tables.
    - Separates verbatim `content` from contextual breadcrumb `index_text`.
    """
    lines = doc.content.splitlines()
    if not lines:
        return []

    use_tokens = max_tokens is not None
    budget = max(32, max_tokens if max_tokens is not None else max_chars)
    overlap = max(0, min(overlap_tokens, budget // 2))

    # Group lines into atomic blocks: (section_path, start_line, end_line, text, page_no)
    raw_blocks: list[tuple[str, int, int, str, int | None]] = []
    heading_stack: list[tuple[int, str]] = []
    cur_lines: list[str] = []
    cur_start = 1
    current_page: int | None = None
    in_fence = False
    in_html_table = False
    in_latex_dollar = False
    in_latex_env = False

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
            raw_blocks.append((current_section_path(), cur_start, end_line, text, current_page))
        cur_lines = []

    total_lines = len(lines)
    for idx0, line in enumerate(lines):
        line_no = idx0 + 1
        stripped = line.strip()

        if stripped.startswith("```") and not in_html_table and not in_latex_dollar and not in_latex_env:
            if not in_fence and cur_lines:
                flush_block(line_no - 1)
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

        if in_latex_dollar:
            cur_lines.append(line)
            if stripped.endswith("$$"):
                in_latex_dollar = False
                flush_block(line_no)
            continue

        if in_latex_env:
            cur_lines.append(line)
            if _LATEX_END_RE.search(stripped):
                in_latex_env = False
                flush_block(line_no)
            continue

        if in_html_table:
            cur_lines.append(line)
            if _HTML_TABLE_CLOSE_RE.search(line):
                in_html_table = False
                flush_block(line_no)
            continue

        page_match = _PAGE_MARKER_RE.match(stripped)
        if page_match:
            flush_block(line_no - 1)
            current_page = int(page_match.group(1))
            continue

        if stripped.startswith("$$"):
            flush_block(line_no - 1)
            cur_start = line_no
            cur_lines = [line]
            if len(stripped) > 2 and stripped.endswith("$$"):
                flush_block(line_no)
            else:
                in_latex_dollar = True
            continue

        if _LATEX_BEGIN_RE.match(stripped):
            flush_block(line_no - 1)
            cur_start = line_no
            cur_lines = [line]
            if _LATEX_END_RE.search(stripped):
                flush_block(line_no)
            else:
                in_latex_env = True
            continue

        if _HTML_TABLE_OPEN_RE.search(stripped):
            flush_block(line_no - 1)
            cur_start = line_no
            cur_lines = [line]
            if _HTML_TABLE_CLOSE_RE.search(stripped):
                flush_block(line_no)
            else:
                in_html_table = True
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

        # Flush before a Markdown table starts so table headers/rows stay a clean atomic block
        # (unless cur_lines is a single table unit line, which stays attached to the table!)
        if (
            cur_lines
            and _is_markdown_table_start(lines, idx0)
            and not (len(cur_lines) == 1 and _TABLE_UNIT_RE.match(cur_lines[0]))
        ):
            flush_block(line_no - 1)

        if not stripped:
            # Keep contiguous numbered procedural steps atomic across blank lines when next step follows immediately
            last_step = _last_step_number(cur_lines) if cur_lines else None
            if last_step is not None:
                look = idx0 + 1
                while look < total_lines and not lines[look].strip():
                    look += 1
                if look < total_lines:
                    nxt = lines[look]
                    nxt_step = _extract_step_number(nxt)
                    if nxt_step is not None and nxt_step == last_step + 1 and not _PAGE_MARKER_RE.match(nxt.strip()):
                        cur_lines.append(line)
                        continue
            flush_block(line_no - 1)
            continue

        if not cur_lines:
            cur_start = line_no
        cur_lines.append(line)

    flush_block(total_lines)

    # Bind a standalone preceding unit line (e.g. `单位：万元`) to an immediately following table in the same section/page
    merged_raw_blocks: list[tuple[str, int, int, str, int | None]] = []
    for blk in raw_blocks:
        section_path, start_line, end_line, text, page_no = blk
        if (
            merged_raw_blocks
            and _is_table_block_text(text)
            and merged_raw_blocks[-1][0] == section_path
            and merged_raw_blocks[-1][4] == page_no
            and "\n" not in merged_raw_blocks[-1][3]
            and _TABLE_UNIT_RE.match(merged_raw_blocks[-1][3])
        ):
            prev_sec, prev_start, _prev_end, prev_unit, prev_page = merged_raw_blocks.pop()
            merged_raw_blocks.append((prev_sec, prev_start, end_line, f"{prev_unit}\n{text}", prev_page))
        else:
            merged_raw_blocks.append(blk)

    # Recursively split any atomic block that itself exceeds the budget
    blocks: list[tuple[str, int, int, str, int | None]] = []
    for section_path, start_line, end_line, text, page_no in merged_raw_blocks:
        for b_sec, b_start, b_end, b_text in _normalize_block_to_budget(
            section_path,
            start_line,
            end_line,
            text,
            budget=budget,
            overlap=overlap,
            use_tokens=use_tokens,
        ):
            blocks.append((b_sec, b_start, b_end, b_text, page_no))

    # Pack adjacent blocks under same section (& optionally same page) up to budget
    chunks: list[Chunk] = []
    buf_texts: list[str] = []
    buf_section = ""
    buf_start = 1
    buf_end = 1
    buf_page: int | None = None
    buf_page_end: int | None = None

    def emit_chunk() -> None:
        nonlocal buf_texts
        if not buf_texts:
            return
        idx = len(chunks) + 1
        body = "\n\n".join(buf_texts)
        contextual_index_text = f"[上下文路径: {buf_section}]\n{body}"
        ch_meta = dict(doc.metadata)
        if buf_page is not None and buf_page_end is not None and buf_page_end != buf_page:
            ch_meta["page_end"] = buf_page_end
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
                page_no=buf_page,
                acl_roles=doc.acl_roles,
                updated_at=doc.updated_at,
                taint_level=doc.taint_level,
                metadata=ch_meta,
            )
        )
        buf_texts = []

    for section_path, start_line, end_line, text, page_no in blocks:
        candidate = "\n\n".join([*buf_texts, text]) if buf_texts else text
        page_changed = split_on_page_boundary and (page_no != buf_page)
        if buf_texts and (
            section_path != buf_section
            or page_changed
            or _measure_units(candidate, use_tokens=use_tokens) > budget
        ):
            prev_last_block = buf_texts[-1]
            prev_section = buf_section
            emit_chunk()
            # Apply inter-chunk prose overlap ONLY within same section and NEVER on code/table/LaTeX
            if (
                overlap > 0
                and section_path == prev_section
                and not _is_no_overlap_block(prev_last_block)
                and not _is_no_overlap_block(text)
            ):
                tail = _extract_overlap_tail(prev_last_block, overlap=overlap, use_tokens=use_tokens)
                if tail and _measure_units(f"{tail}\n\n{text}", use_tokens=use_tokens) <= budget:
                    buf_section = section_path
                    buf_start = start_line
                    buf_page = page_no
                    buf_page_end = page_no
                    buf_texts = [tail]

        if not buf_texts:
            buf_section = section_path
            buf_start = start_line
            buf_page = page_no
            buf_page_end = page_no
        elif page_no is not None:
            buf_page_end = page_no
        buf_texts.append(text)
        buf_end = end_line

    emit_chunk()
    return chunks
