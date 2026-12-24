"""Phase B1: Standalone Document Cleaner & Structured Format Converters.

Zero heavy dependencies (Python stdlib ONLY):
- `clean_html_to_markdown`: HTMLParser-based converter preserving headings, code fences,
  lists, simple Markdown tables, AND merged-cell HTML `<table>` (rowspan/colspan).
- `clean_paginated_pages`: Cross-page repeating header/footer detector, standalone page-number
  & watermark stripper, and optional ToC / copyright page filter.
- `parse_latex_source`: Source-first `.tex` converter preserving sections and math formulas.
"""

from __future__ import annotations

import re
from collections import Counter
from html.parser import HTMLParser
from typing import Any

# Standalone page number patterns (e.g. "3", "- 3 -", "第 3 页", "第3页 共20页", "Page 3 of 20", "3 / 20")
_PAGE_NUMBER_LINE_RE = re.compile(
    r"^\s*(?:"
    r"[-—–~·•\s]*\d{1,5}[-—–~·•\s]*"
    r"|第\s*\d{1,5}\s*页(?:\s*[/／共]\s*(?:共\s*)?\d{1,5}\s*页?)?"
    r"|Page\s+\d{1,5}(?:\s*(?:of|/)\s*\d{1,5})?"
    r"|\d{1,5}\s*/\s*\d{1,5}"
    r")\s*$",
    re.IGNORECASE,
)

# Standalone watermark lines
_WATERMARK_LINE_RE = re.compile(
    r"^\s*(?:"
    r"机密|绝密|秘密|内部资料|内部文件|仅供内部使用|严禁外传|草稿|样本|水印"
    r"|CONFIDENTIAL|INTERNAL\s+USE\s+ONLY|DO\s+NOT\s+DISTRIBUTE|DRAFT|WATERMARK"
    r")\s*$",
    re.IGNORECASE,
)

_TOC_ENTRY_RE = re.compile(r"^.+?(?:\.{3,}|…{2,}|·{3,})\s*\d{1,5}\s*$")
_COPYRIGHT_RE = re.compile(
    r"(?:版权所有|All\s+Rights\s+Reserved|Copyright\s*[©(c)]|ISBN\s*[:：]?\s*[0-9X-]{10,})",
    re.IGNORECASE,
)
_DIGIT_NORM_RE = re.compile(r"\d+")


def _normalize_header_footer_key(line: str) -> str:
    """Normalize digits & whitespace so repeating headers/footers with changing page numbers cluster together."""
    return re.sub(r"\s+", " ", _DIGIT_NORM_RE.sub("#", line.strip())).lower()


def _is_toc_page(text: str) -> bool:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        return False
    toc_hits = sum(1 for ln in lines if _TOC_ENTRY_RE.match(ln))
    if toc_hits >= 3:
        return True
    first_lines = " ".join(lines[:3]).lower()
    return ("目录" in first_lines or "table of contents" in first_lines) and toc_hits >= 2


def _is_copyright_page(text: str) -> bool:
    stripped = text.strip()
    if not stripped or len(stripped) > 800:
        return False
    return bool(_COPYRIGHT_RE.search(stripped)) and len(stripped.splitlines()) <= 20


def clean_paginated_pages(
    pages: list[tuple[int, str]],
    *,
    strip_headers_footers: bool = True,
    strip_page_numbers: bool = True,
    strip_watermarks: bool = True,
    drop_toc_and_copyright: bool = False,
    min_pages_for_repeat_detection: int = 3,
    repeat_ratio_threshold: float = 0.6,
) -> tuple[list[tuple[int, str]], dict[str, Any]]:
    """Clean cross-page repeating headers/footers, page numbers, watermarks, and optional ToC/copyright pages."""
    if not pages:
        return [], {
            "removed_headers_footers": 0,
            "removed_page_numbers": 0,
            "removed_watermarks": 0,
            "dropped_pages": [],
        }

    top_counts: Counter[str] = Counter()
    bottom_counts: Counter[str] = Counter()
    split_pages: list[tuple[int, list[str]]] = []
    for page_no, text in pages:
        lines = [ln.rstrip() for ln in text.splitlines()]
        non_empty = [ln.strip() for ln in lines if ln.strip()]
        split_pages.append((page_no, lines))
        if strip_headers_footers and len(pages) >= min_pages_for_repeat_detection:
            for cand in non_empty[:2]:
                if len(cand) <= 120:
                    top_counts[_normalize_header_footer_key(cand)] += 1
            for cand in non_empty[-2:]:
                if len(cand) <= 120:
                    bottom_counts[_normalize_header_footer_key(cand)] += 1

    min_hits = max(2, int(len(pages) * repeat_ratio_threshold + 0.9999))
    repeating_tops = {k for k, v in top_counts.items() if v >= min_hits}
    repeating_bottoms = {k for k, v in bottom_counts.items() if v >= min_hits}

    cleaned_pages: list[tuple[int, str]] = []
    removed_hf = 0
    removed_pn = 0
    removed_wm = 0
    dropped_pages: list[int] = []

    for page_no, lines in split_pages:
        raw_joined = "\n".join(lines).strip()
        if drop_toc_and_copyright and (_is_toc_page(raw_joined) or _is_copyright_page(raw_joined)):
            dropped_pages.append(page_no)
            continue

        non_empty_indices = [i for i, ln in enumerate(lines) if ln.strip()]
        top_edge = set(non_empty_indices[:2])
        bottom_edge = set(non_empty_indices[-2:])

        out_lines: list[str] = []
        for idx, ln in enumerate(lines):
            s = ln.strip()
            if not s:
                out_lines.append("")
                continue
            if strip_watermarks and _WATERMARK_LINE_RE.match(s):
                removed_wm += 1
                continue
            if strip_page_numbers and _PAGE_NUMBER_LINE_RE.match(s):
                removed_pn += 1
                continue
            if strip_headers_footers and len(s) <= 120:
                norm_k = _normalize_header_footer_key(s)
                if (idx in top_edge and norm_k in repeating_tops) or (
                    idx in bottom_edge and norm_k in repeating_bottoms
                ):
                    removed_hf += 1
                    continue
            out_lines.append(ln)

        cleaned_text = re.sub(r"\n{3,}", "\n\n", "\n".join(out_lines)).strip()
        cleaned_pages.append((page_no, cleaned_text))

    return cleaned_pages, {
        "removed_headers_footers": removed_hf,
        "removed_page_numbers": removed_pn,
        "removed_watermarks": removed_wm,
        "dropped_pages": dropped_pages,
    }


class _StructuredHTMLToMarkdownParser(HTMLParser):
    """Stdlib HTMLParser preserving headings, lists, code blocks, Markdown tables, and merged HTML tables."""

    _SKIP_TAGS = frozenset({"script", "style", "noscript", "svg", "head"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._blocks: list[str] = []
        self._buf: list[str] = []
        self._heading_level: int | None = None
        self._in_pre = False
        self._list_stack: list[tuple[str, int]] = []  # (tag, counter)
        self._in_li = False

        # Table state
        self._in_table = False
        self._table_has_span = False
        self._table_rows: list[list[tuple[str, str, int, int]]] = []  # [(tag, text, rowspan, colspan)]
        self._cur_row: list[tuple[str, str, int, int]] = []
        self._in_cell = False
        self._cell_tag = "td"
        self._cell_rowspan = 1
        self._cell_colspan = 1
        self._cell_buf: list[str] = []

    def _flush_buf(self) -> None:
        text = "".join(self._buf)
        self._buf = []
        if self._in_pre:
            cleaned = text.strip("\n")
            if cleaned:
                self._blocks.append(f"```\n{cleaned}\n```")
            return
        normalized = re.sub(r"[ \t]+", " ", text).strip()
        if not normalized:
            return
        if self._heading_level is not None:
            self._blocks.append(f"{'#' * self._heading_level} {normalized}")
        elif self._in_li and self._list_stack:
            kind, count = self._list_stack[-1]
            prefix = f"{count}. " if kind == "ol" else "- "
            self._blocks.append(f"{prefix}{normalized}")
        else:
            self._blocks.append(normalized)

    def _flush_table(self) -> None:
        rows = [r for r in self._table_rows if any(c[1].strip() for c in r)]
        self._table_rows = []
        if not rows:
            return
        if self._table_has_span:
            # Preserve merged-cell tables as clean HTML <table> (Markdown cannot express rowspan/colspan)
            html_lines = ["<table>"]
            for r_idx, row in enumerate(rows):
                cells_html: list[str] = []
                for tag, txt, rs, cs in row:
                    attrs = ""
                    if rs > 1:
                        attrs += f' rowspan="{rs}"'
                    if cs > 1:
                        attrs += f' colspan="{cs}"'
                    cells_html.append(f"<{tag}{attrs}>{txt.strip()}</{tag}>")
                tr_html = "<tr>" + "".join(cells_html) + "</tr>"
                if r_idx == 0 and all(c[0] == "th" for c in row):
                    html_lines.append(f"<thead>{tr_html}</thead>")
                else:
                    html_lines.append(tr_html)
            html_lines.append("</table>")
            self._blocks.append("\n".join(html_lines))
        else:
            hdr = [c[1].strip().replace("\n", " ") for c in rows[0]]
            md_lines = [
                "| " + " | ".join(hdr) + " |",
                "| " + " | ".join("---" for _ in hdr) + " |",
            ]
            for row in rows[1:]:
                vals = [c[1].strip().replace("\n", " ") for c in row]
                padded = vals + [""] * max(0, len(hdr) - len(vals))
                md_lines.append("| " + " | ".join(padded[: len(hdr)]) + " |")
            self._blocks.append("\n".join(md_lines))

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in self._SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return

        if t == "table":
            self._flush_buf()
            self._in_table = True
            self._table_has_span = False
            self._table_rows = []
            return
        if self._in_table:
            if t == "tr":
                self._cur_row = []
            elif t in ("td", "th"):
                self._in_cell = True
                self._cell_tag = t
                attr_map = {k.lower(): (v or "") for k, v in attrs}
                try:
                    self._cell_rowspan = max(1, int(attr_map.get("rowspan", "1") or "1"))
                except ValueError:
                    self._cell_rowspan = 1
                try:
                    self._cell_colspan = max(1, int(attr_map.get("colspan", "1") or "1"))
                except ValueError:
                    self._cell_colspan = 1
                if self._cell_rowspan > 1 or self._cell_colspan > 1:
                    self._table_has_span = True
                self._cell_buf = []
            elif t == "br" and self._in_cell:
                self._cell_buf.append(" ")
            return

        if t in ("h1", "h2", "h3", "h4", "h5", "h6"):
            self._flush_buf()
            self._heading_level = int(t[1])
        elif t == "pre":
            self._flush_buf()
            self._in_pre = True
        elif t in ("ul", "ol"):
            self._flush_buf()
            self._list_stack.append((t, 0))
        elif t == "li":
            self._flush_buf()
            if self._list_stack:
                kind, count = self._list_stack[-1]
                self._list_stack[-1] = (kind, count + 1)
            self._in_li = True
        elif t in ("p", "div", "section", "article", "blockquote"):
            self._flush_buf()
        elif t == "br":
            self._buf.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in self._SKIP_TAGS:
            self._skip_depth = max(0, self._skip_depth - 1)
            return
        if self._skip_depth > 0:
            return

        if t == "table" and self._in_table:
            self._flush_table()
            self._in_table = False
            return
        if self._in_table:
            if t in ("td", "th") and self._in_cell:
                cell_text = re.sub(r"\s+", " ", "".join(self._cell_buf)).strip()
                self._cur_row.append((self._cell_tag, cell_text, self._cell_rowspan, self._cell_colspan))
                self._in_cell = False
                self._cell_buf = []
            elif t == "tr":
                if self._cur_row:
                    self._table_rows.append(self._cur_row)
                self._cur_row = []
            return

        if t in ("h1", "h2", "h3", "h4", "h5", "h6"):
            self._flush_buf()
            self._heading_level = None
        elif t == "pre":
            self._flush_buf()
            self._in_pre = False
        elif t == "li":
            self._flush_buf()
            self._in_li = False
        elif t in ("ul", "ol"):
            self._flush_buf()
            if self._list_stack:
                self._list_stack.pop()
        elif t in ("p", "div", "section", "article", "blockquote"):
            self._flush_buf()

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        if self._in_table:
            if self._in_cell:
                self._cell_buf.append(data)
            return
        self._buf.append(data)

    def render(self) -> str:
        self._flush_buf()
        return "\n\n".join(self._blocks).strip()


def clean_html_to_markdown(raw_html: str) -> str:
    """Convert HTML to structured Markdown, preserving code blocks, lists, and merged HTML tables."""
    parser = _StructuredHTMLToMarkdownParser()
    parser.feed(raw_html)
    parser.close()
    return parser.render()


_TEX_COMMENT_RE = re.compile(r"(?<!\\)%.*$")
_TEX_BEGIN_DOC_RE = re.compile(r"\\begin\{document\}", re.IGNORECASE)
_TEX_END_DOC_RE = re.compile(r"\\end\{document\}", re.IGNORECASE)
_TEX_TITLE_RE = re.compile(r"\\title\*?\{([^{}]*)\}")
_TEX_SECTION_RE = re.compile(r"\\(chapter|section|subsection|subsubsection)\*?\{([^{}]*)\}")
_TEX_INLINE_FMT_RE = re.compile(r"\\(?:textbf|textit|emph|texttt|underline)\{([^{}]*)\}")


def parse_latex_source(raw_tex: str) -> str:
    """Source-first LaTeX (`.tex`) parser: preserves headings, prose, and math without PDF/OCR loss."""
    lines = [_TEX_COMMENT_RE.sub("", ln) for ln in raw_tex.splitlines()]
    text = "\n".join(lines)

    title_match = _TEX_TITLE_RE.search(text)
    title_line = f"# {title_match.group(1).strip()}" if title_match and title_match.group(1).strip() else ""

    begin_m = _TEX_BEGIN_DOC_RE.search(text)
    if begin_m:
        text = text[begin_m.end() :]
    end_m = _TEX_END_DOC_RE.search(text)
    if end_m:
        text = text[: end_m.start()]

    def _sec_repl(m: re.Match[str]) -> str:
        kind = m.group(1).lower()
        heading = m.group(2).strip()
        lvl = {"chapter": 1, "section": 2, "subsection": 3, "subsubsection": 4}.get(kind, 2)
        return f"\n\n{'#' * lvl} {heading}\n\n"

    text = _TEX_SECTION_RE.sub(_sec_repl, text)
    text = _TEX_INLINE_FMT_RE.sub(r"\1", text)
    text = re.sub(r"\\(?:maketitle|tableofcontents|newpage|clearpage|noindent)\b", "", text)
    text = re.sub(r"\\(?:label|ref|cite)\{[^{}]*\}", "", text)
    text = re.sub(r"\\begin\{(?:itemize|enumerate|abstract)\}", "", text)
    text = re.sub(r"\\end\{(?:itemize|enumerate|abstract)\}", "", text)
    text = re.sub(r"^\s*\\item\s+", "- ", text, flags=re.MULTILINE)
    text = re.sub(r"\n{3,}", "\n\n", text).strip()

    if title_line and not text.startswith("# "):
        return f"{title_line}\n\n{text}".strip()
    return text
