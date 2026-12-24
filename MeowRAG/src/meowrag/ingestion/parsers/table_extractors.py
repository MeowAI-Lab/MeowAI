"""Phase B3: Pluggable Complex Table Extractors (PyMuPDF default, optional pdfplumber lattice/stream, HTML merged-cell formatter)."""

from __future__ import annotations

import html
import importlib
import io
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable


@dataclass(frozen=True, slots=True)
class ExtractedTable:
    """Normalized table extraction result with optional page bounding box `(x0, y0, x1, y1)`."""

    content: str
    bbox: tuple[float, float, float, float] | None = None
    is_html: bool = False
    strategy: str = "markdown"


@dataclass(frozen=True, slots=True)
class MergedTableCell:
    """Cell descriptor for complex/scanned tables supporting `rowspan` and `colspan` (e.g. SPLERGE output)."""

    text: str
    rowspan: int = 1
    colspan: int = 1
    is_header: bool = False


def rows_to_markdown_table(rows: list[list[str]]) -> str:
    """Format a 2D cell matrix into a normalized Markdown pipe table."""
    clean_rows = [
        [str(cell or "").strip().replace("\n", " ") for cell in r]
        for r in rows
        if any(str(cell or "").strip() for cell in r)
    ]
    if not clean_rows:
        return ""
    hdr = clean_rows[0]
    md_lines = [
        "| " + " | ".join(hdr) + " |",
        "| " + " | ".join("---" for _ in hdr) + " |",
    ]
    for r in clean_rows[1:]:
        padded = r + [""] * max(0, len(hdr) - len(r))
        md_lines.append("| " + " | ".join(padded[: len(hdr)]) + " |")
    return "\n".join(md_lines)


def format_merged_cells_html(
    grid_rows: list[list[MergedTableCell]],
    *,
    unit_line: str | None = None,
) -> str:
    """Render a merged-cell grid (with rowspan/colspan) as clean HTML `<table>` preserved intact by chunking."""
    non_empty = [r for r in grid_rows if r]
    if not non_empty:
        return ""

    header_rows: list[list[MergedTableCell]] = []
    body_rows: list[list[MergedTableCell]] = []
    for row in non_empty:
        if not body_rows and all(c.is_header for c in row):
            header_rows.append(row)
        else:
            body_rows.append(row)

    def _render_row(row: list[MergedTableCell]) -> str:
        parts: list[str] = []
        for cell in row:
            tag = "th" if cell.is_header else "td"
            attrs = ""
            if cell.rowspan > 1:
                attrs += f' rowspan="{cell.rowspan}"'
            if cell.colspan > 1:
                attrs += f' colspan="{cell.colspan}"'
            safe_txt = html.escape(cell.text.strip())
            parts.append(f"<{tag}{attrs}>{safe_txt}</{tag}>")
        return "<tr>" + "".join(parts) + "</tr>"

    lines: list[str] = []
    if unit_line and unit_line.strip():
        lines.append(unit_line.strip())
    lines.append("<table>")
    if header_rows:
        lines.append("<thead>" + "".join(_render_row(r) for r in header_rows) + "</thead>")
    for row in body_rows:
        lines.append(_render_row(row))
    lines.append("</table>")
    return "\n".join(lines)


@runtime_checkable
class TableExtractorProtocol(Protocol):
    """Pluggable PDF page-level table extractor."""

    extractor_name: str

    def extract_page_tables(
        self,
        page: Any,
        *,
        pdf_bytes: bytes | None = None,
        page_index: int = 0,
    ) -> list[ExtractedTable]: ...


class PyMuPDFTableExtractor:
    """Default zero-extra-dependency table extractor backed by PyMuPDF `page.find_tables()`."""

    extractor_name = "pymupdf_find_tables"

    def extract_page_tables(
        self,
        page: Any,
        *,
        pdf_bytes: bytes | None = None,
        page_index: int = 0,
    ) -> list[ExtractedTable]:
        del pdf_bytes, page_index
        if not hasattr(page, "find_tables"):
            return []
        out: list[ExtractedTable] = []
        try:
            finder = page.find_tables()
            for tbl in getattr(finder, "tables", []):
                raw_rows = tbl.extract() or []
                md = rows_to_markdown_table(raw_rows)
                if not md:
                    continue
                raw_bbox = getattr(tbl, "bbox", None)
                bbox: tuple[float, float, float, float] | None = None
                if raw_bbox is not None and len(raw_bbox) == 4:
                    bbox = (
                        float(raw_bbox[0]),
                        float(raw_bbox[1]),
                        float(raw_bbox[2]),
                        float(raw_bbox[3]),
                    )
                out.append(ExtractedTable(content=md, bbox=bbox, is_html=False, strategy="pymupdf"))
        except Exception:
            return []
        return out


class PdfPlumberTableExtractor:
    """Optional Route-1 native PDF table extractor auto-selecting `lattice` (bordered) vs `stream` (borderless)."""

    extractor_name = "pdfplumber_auto_lattice_stream"

    def __init__(self, *, min_lines_for_lattice: int = 4) -> None:
        self._min_lines_for_lattice = max(1, int(min_lines_for_lattice))

    def extract_page_tables(
        self,
        page: Any,
        *,
        pdf_bytes: bytes | None = None,
        page_index: int = 0,
    ) -> list[ExtractedTable]:
        del page
        if pdf_bytes is None:
            return []
        try:
            pdfplumber = importlib.import_module("pdfplumber")
        except ImportError as exc:
            raise ValueError(
                "PDFPLUMBER_UNAVAILABLE: pdfplumber is required for PdfPlumberTableExtractor."
            ) from exc

        out: list[ExtractedTable] = []
        with pdfplumber.open(io.BytesIO(pdf_bytes)) as pdf:
            if page_index < 0 or page_index >= len(pdf.pages):
                return []
            p = pdf.pages[page_index]
            line_count = len(getattr(p, "lines", []) or []) + len(getattr(p, "rects", []) or [])
            strategy = "lattice" if line_count >= self._min_lines_for_lattice else "stream"
            settings = (
                {"vertical_strategy": "lines", "horizontal_strategy": "lines"}
                if strategy == "lattice"
                else {"vertical_strategy": "text", "horizontal_strategy": "text"}
            )
            found = p.find_tables(table_settings=settings) if hasattr(p, "find_tables") else []
            for tbl in found:
                raw_rows = tbl.extract() or []
                md = rows_to_markdown_table(raw_rows)
                if not md:
                    continue
                raw_bbox = getattr(tbl, "bbox", None)
                bbox: tuple[float, float, float, float] | None = None
                if raw_bbox is not None and len(raw_bbox) == 4:
                    bbox = (
                        float(raw_bbox[0]),
                        float(raw_bbox[1]),
                        float(raw_bbox[2]),
                        float(raw_bbox[3]),
                    )
                out.append(ExtractedTable(content=md, bbox=bbox, is_html=False, strategy=f"pdfplumber_{strategy}"))
        return out
