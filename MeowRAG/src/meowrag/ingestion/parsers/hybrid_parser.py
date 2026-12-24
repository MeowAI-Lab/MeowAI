"""Runnable Optional Module #3: Hybrid Page-Level Document Parser (DocumentParserProtocol & StreamingDocumentParserProtocol).

Supports:
- Outbound metadata/EXIF stripping before external VLM/OCR calls.
- Dual-metric page-level PDF probe (`char_count` + `image_area_ratio`): fast digital extraction
  via PyMuPDF (`fitz`) when installed, routing scanned or image-heavy pages to `vlm_ocr_hook`.
- Lightweight layout restoration: font-size heading clustering (H1/H2/H3), two-column Δx reordering,
  pluggable table extractors with bbox deduplication, and cross-page header/footer/watermark cleaning.
- Source-first format support: `.md`, `.txt`, `.html`, `.csv`, `.tex`, `.docx`, `.pptx`, `.pdf`.
- Per-page graceful degradation (`ContentStatus.PARTIAL`) and OOM-safe streaming (`iter_parse_pages` & `lazy_load_directory`).
"""

from __future__ import annotations

import asyncio
import csv
import importlib
import io
import re
import statistics
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from pathlib import Path
from typing import Any

from meowrag.domain.models import ContentStatus, ParsedPage
from meowrag.ingestion.cleaner import (
    clean_html_to_markdown,
    clean_paginated_pages,
    parse_latex_source,
)
from meowrag.ingestion.parsers.table_extractors import (
    PyMuPDFTableExtractor,
    TableExtractorProtocol,
    rows_to_markdown_table,
)
from meowrag.ingestion.security import strip_document_metadata

VLMPageOCRHook = Callable[[bytes, int], Awaitable[str]]
PptxToPdfHook = Callable[[bytes], Awaitable[bytes]]

_DOCX_CHAPTER_RE = re.compile(r"^第[一二三四五六七八九十百千0-9]+[章节篇部](?:\s|$)")
_DOCX_CN_SECTION_RE = re.compile(r"^[一二三四五六七八九十]+[、.．]\s*\S")
_DOCX_NUM_H2_RE = re.compile(r"^\d+\.\d+\s+\S")
_DOCX_NUM_H3_RE = re.compile(r"^\d+\.\d+\.\d+(?:\.\d+)*\s+\S")
_DOCX_STEP_TITLE_RE = re.compile(r"^(?:步骤\s*\d+|Step\s+\d+)\s*[:：.、\s]\s*\S", re.IGNORECASE)
_TERMINAL_SENTENCE_PUNCT = ("。", "！", "？", "；", ".", "!", "?", ";")


def _infer_docx_heading_level(para: Any, text: str) -> int | None:
    """Resolve explicit Word Heading style OR infer implicit heading anchors to prevent lost section hierarchy."""
    style_name = str(getattr(getattr(para, "style", None), "name", "") or "").strip()
    lower_style = style_name.lower()
    if lower_style.startswith("heading") or style_name.startswith("标题"):
        digits = "".join(ch for ch in style_name if ch.isdigit())
        return max(1, min(6, int(digits))) if digits else 1

    if len(text) > 80 or text.endswith(_TERMINAL_SENTENCE_PUNCT):
        return None
    if _DOCX_CHAPTER_RE.match(text) or _DOCX_CN_SECTION_RE.match(text):
        return 2
    if _DOCX_NUM_H3_RE.match(text):
        return 4
    if _DOCX_NUM_H2_RE.match(text):
        return 3

    runs = list(getattr(para, "runs", []) or [])
    non_empty_runs = [r for r in runs if str(getattr(r, "text", "") or "").strip()]
    if non_empty_runs:
        all_bold = all(bool(getattr(r, "bold", False)) for r in non_empty_runs)
        if all_bold and _DOCX_STEP_TITLE_RE.match(text):
            return 3
        max_pt = 0.0
        for r in non_empty_runs:
            font = getattr(r, "font", None)
            size = getattr(font, "size", None)
            pt = getattr(size, "pt", None)
            if isinstance(pt, (int, float)) and pt > max_pt:
                max_pt = float(pt)
        if all_bold and max_pt >= 13.0 and len(text) <= 60:
            return 2 if max_pt >= 16.0 else 3
    return None


def _bbox_covered_by_any(
    block_bbox: tuple[float, float, float, float],
    table_bboxes: list[tuple[float, float, float, float]],
    *,
    min_overlap_ratio: float = 0.5,
) -> bool:
    """Return True if a text block substantially overlaps any extracted table bounding box."""
    bx0, by0, bx1, by1 = block_bbox
    b_area = max(0.0, bx1 - bx0) * max(0.0, by1 - by0)
    if b_area <= 0.0:
        return False
    for tx0, ty0, tx1, ty1 in table_bboxes:
        ix0 = max(bx0, tx0)
        iy0 = max(by0, ty0)
        ix1 = min(bx1, tx1)
        iy1 = min(by1, ty1)
        if ix1 <= ix0 or iy1 <= iy0:
            continue
        inter_area = (ix1 - ix0) * (iy1 - iy0)
        if (inter_area / b_area) >= min_overlap_ratio:
            return True
    return False


def compute_page_image_area_ratio(page: Any) -> float:
    """Compute fraction of page area covered by embedded images (for dual-metric PDF probe)."""
    rect = getattr(page, "rect", None)
    if rect is None:
        return 0.0
    width = float(getattr(rect, "width", 0.0) or 0.0)
    height = float(getattr(rect, "height", 0.0) or 0.0)
    page_area = width * height
    if page_area <= 0.0:
        return 0.0

    if not hasattr(page, "get_image_info"):
        return 0.0
    try:
        infos = page.get_image_info(xrefs=True)
    except TypeError:
        try:
            infos = page.get_image_info()
        except Exception:
            return 0.0
    except Exception:
        return 0.0

    total_img_area = 0.0
    for info in infos or []:
        bbox = info.get("bbox") if isinstance(info, dict) else None
        if bbox is not None and len(bbox) == 4:
            iw = max(0.0, float(bbox[2]) - float(bbox[0]))
            ih = max(0.0, float(bbox[3]) - float(bbox[1]))
            total_img_area += iw * ih
    return min(1.0, total_img_area / page_area)


def reorder_multicolumn_blocks(
    blocks: list[tuple[float, float, float, float, str]],
    *,
    page_width: float,
) -> list[tuple[float, float, float, float, str]]:
    """Detect two-column pages via horizontal Δx separation and reorder: top full -> left col -> right col -> bottom full."""
    if len(blocks) < 4 or page_width <= 0.0:
        return sorted(blocks, key=lambda b: (round(b[1], 1), round(b[0], 1)))

    mid_x = page_width / 2.0
    margin = page_width * 0.06
    narrow_threshold = page_width * 0.56

    left_col: list[tuple[float, float, float, float, str]] = []
    right_col: list[tuple[float, float, float, float, str]] = []
    full_width: list[tuple[float, float, float, float, str]] = []

    for blk in blocks:
        x0, _y0, x1, _y1, _txt = blk
        w = max(0.0, x1 - x0)
        if w <= narrow_threshold and x1 <= mid_x + margin:
            left_col.append(blk)
        elif w <= narrow_threshold and x0 >= mid_x - margin:
            right_col.append(blk)
        else:
            full_width.append(blk)

    # Confirm genuine two-column layout: both columns populated AND distinct horizontal offset Δx
    if len(left_col) < 2 or len(right_col) < 2:
        return sorted(blocks, key=lambda b: (round(b[1], 1), round(b[0], 1)))

    avg_left_x = sum(b[0] for b in left_col) / len(left_col)
    avg_right_x = sum(b[0] for b in right_col) / len(right_col)
    if (avg_right_x - avg_left_x) < page_width * 0.25:
        return sorted(blocks, key=lambda b: (round(b[1], 1), round(b[0], 1)))

    col_top_y = min(b[1] for b in (*left_col, *right_col))
    col_bottom_y = max(b[3] for b in (*left_col, *right_col))

    top_full = sorted([b for b in full_width if b[3] <= col_top_y + 10.0], key=lambda b: (round(b[1], 1), round(b[0], 1)))
    bottom_full = sorted([b for b in full_width if b[1] >= col_bottom_y - 10.0], key=lambda b: (round(b[1], 1), round(b[0], 1)))
    mid_full = sorted(
        [b for b in full_width if b not in top_full and b not in bottom_full],
        key=lambda b: (round(b[1], 1), round(b[0], 1)),
    )

    left_sorted = sorted(left_col, key=lambda b: (round(b[1], 1), round(b[0], 1)))
    right_sorted = sorted(right_col, key=lambda b: (round(b[1], 1), round(b[0], 1)))
    return [*top_full, *left_sorted, *right_sorted, *mid_full, *bottom_full]


def infer_heading_from_font_size(text: str, *, max_pt: float, body_median_pt: float) -> str:
    """Cluster short non-sentence lines with significantly larger font size into Markdown H1/H2/H3 headings."""
    stripped = text.strip()
    if (
        not stripped
        or "\n" in stripped
        or stripped.startswith("#")
        or len(stripped) > 80
        or stripped.endswith(_TERMINAL_SENTENCE_PUNCT)
        or body_median_pt <= 0.0
    ):
        return text
    ratio = max_pt / body_median_pt
    if ratio >= 1.45:
        return f"# {stripped}"
    if ratio >= 1.25:
        return f"## {stripped}"
    if ratio >= 1.12:
        return f"### {stripped}"
    return text


def _import_fitz() -> Any:
    import importlib

    return importlib.import_module("fitz")


def _csv_to_markdown_table(raw_csv: str) -> str:
    reader = list(csv.reader(io.StringIO(raw_csv)))
    if not reader:
        return ""
    return rows_to_markdown_table(reader)


class HybridDocumentParser:
    """Implements DocumentParserProtocol & StreamingDocumentParserProtocol with layout restoration & noise cleaning."""

    def __init__(
        self,
        *,
        parser_name: str = "hybrid_page_probe_v2",
        min_digital_chars_per_page: int = 40,
        max_image_area_ratio: float = 0.65,
        vlm_ocr_hook: VLMPageOCRHook | None = None,
        pptx_to_pdf_hook: PptxToPdfHook | None = None,
        table_extractor: TableExtractorProtocol | None = None,
        clean_noise: bool = True,
        drop_toc_and_copyright: bool = False,
    ) -> None:
        self.parser_name = parser_name
        self._min_digital_chars = min_digital_chars_per_page
        self._max_image_area_ratio = max_image_area_ratio
        self._vlm_ocr_hook = vlm_ocr_hook
        self._pptx_to_pdf_hook = pptx_to_pdf_hook
        self._table_extractor: TableExtractorProtocol = table_extractor or PyMuPDFTableExtractor()
        self._clean_noise = clean_noise
        self._drop_toc_and_copyright = drop_toc_and_copyright

    async def parse_bytes(
        self,
        raw_bytes: bytes,
        *,
        filename: str,
        strip_metadata: bool = True,
    ) -> tuple[str, dict[str, Any]]:
        meta: dict[str, Any] = {
            "parser": self.parser_name,
            "filename": filename,
            "metadata_stripped": False,
            "failed_pages": [],
            "status": ContentStatus.READY.value,
        }
        payload = raw_bytes
        if strip_metadata:
            payload, strip_info = strip_document_metadata(raw_bytes, filename=filename)
            meta["metadata_stripped"] = strip_info["stripped"]

        lower = filename.lower()
        if lower.endswith((".md", ".markdown", ".txt")):
            return payload.decode("utf-8", errors="replace").strip(), meta

        if lower.endswith((".html", ".htm")):
            meta["route"] = "html_structured"
            return clean_html_to_markdown(payload.decode("utf-8", errors="replace")), meta

        if lower.endswith(".csv"):
            meta["route"] = "csv_markdown_table"
            return _csv_to_markdown_table(payload.decode("utf-8", errors="replace")), meta

        if lower.endswith(".tex"):
            meta["route"] = "latex_source_direct"
            return parse_latex_source(payload.decode("utf-8", errors="replace")), meta

        if lower.endswith(".docx"):
            return await asyncio.to_thread(self._parse_docx_bytes, payload, meta)

        if lower.endswith(".pptx"):
            if self._pptx_to_pdf_hook is not None:
                pdf_bytes = await self._pptx_to_pdf_hook(payload)
                meta["converted_from"] = "pptx"
                return await self._parse_pdf_pages(pdf_bytes, meta)
            return await asyncio.to_thread(self._parse_pptx_bytes, payload, meta)

        if lower.endswith(".pdf"):
            return await self._parse_pdf_pages(payload, meta)

        # Fallback UTF-8 text decode
        return payload.decode("utf-8", errors="replace").strip(), meta

    async def iter_parse_pages(
        self,
        raw_bytes: bytes,
        *,
        filename: str,
        strip_metadata: bool = True,
    ) -> AsyncIterator[ParsedPage]:
        """OOM-safe streaming generator yielding one `ParsedPage` at a time and releasing page objects immediately."""
        lower = filename.lower()
        if not lower.endswith(".pdf"):
            text, meta = await self.parse_bytes(raw_bytes, filename=filename, strip_metadata=strip_metadata)
            yield ParsedPage(page_no=1, text=text, route=str(meta.get("route", "digital")), metadata=meta)
            return

        payload = raw_bytes
        if strip_metadata:
            payload, _ = strip_document_metadata(raw_bytes, filename=filename)

        try:
            fitz = _import_fitz()
        except ImportError as exc:
            if self._vlm_ocr_hook is not None:
                ocr_text = await self._vlm_ocr_hook(payload, 1)
                yield ParsedPage(page_no=1, text=ocr_text.strip(), route="pdf_vlm_ocr")
                return
            if payload.lstrip().startswith(b"%PDF") or b"\x00" in payload[:1024]:
                raise ValueError(
                    "PDF_PARSER_UNAVAILABLE: PyMuPDF (fitz) or vlm_ocr_hook is required to parse binary PDF documents."
                ) from exc
            yield ParsedPage(page_no=1, text=payload.decode("utf-8").strip(), route="pdf_fallback_utf8_text")
            return

        doc = await asyncio.to_thread(fitz.open, stream=payload, filetype="pdf")
        try:
            page_count = len(doc)
            for idx in range(page_count):
                entry = await asyncio.to_thread(
                    self._extract_single_pdf_page_sync,
                    doc,
                    idx,
                    pdf_bytes=payload,
                    render_for_ocr=self._vlm_ocr_hook is not None,
                    body_median_pt=0.0,
                )
                page_no = int(entry["page_no"])
                if entry.get("failed"):
                    yield ParsedPage(page_no=page_no, text="", route="failed", failed=True)
                    continue
                if entry.get("needs_ocr") and self._vlm_ocr_hook is not None:
                    try:
                        ocr_text = await self._vlm_ocr_hook(entry["png_bytes"], page_no)
                        yield ParsedPage(
                            page_no=page_no,
                            text=ocr_text.strip(),
                            route="vlm_ocr",
                            image_area_ratio=float(entry.get("image_area_ratio", 0.0)),
                        )
                    except Exception:
                        yield ParsedPage(page_no=page_no, text="", route="failed", failed=True)
                else:
                    yield ParsedPage(
                        page_no=page_no,
                        text=str(entry.get("text") or ""),
                        route="digital",
                        image_area_ratio=float(entry.get("image_area_ratio", 0.0)),
                    )
        finally:
            await asyncio.to_thread(doc.close)

    def _parse_pptx_bytes(self, pptx_bytes: bytes, meta: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        try:
            presentation_cls = importlib.import_module("pptx").Presentation
        except ImportError as exc:
            if pptx_bytes.startswith(b"PK\x03\x04"):
                raise ValueError(
                    "PPTX_PARSER_UNAVAILABLE: python-pptx or pptx_to_pdf_hook is required to parse binary .pptx files."
                ) from exc
            meta["route"] = "pptx_fallback_utf8_text"
            return pptx_bytes.decode("utf-8").strip(), meta

        prs = presentation_cls(io.BytesIO(pptx_bytes))
        slides_out: list[str] = []
        for idx, slide in enumerate(prs.slides, start=1):
            parts: list[str] = []
            for shape in slide.shapes:
                if getattr(shape, "has_text_frame", False):
                    txt = str(shape.text_frame.text or "").strip()
                    if txt:
                        is_title = shape == getattr(slide.shapes, "title", None)
                        parts.append(f"## {txt}" if is_title else txt)
                elif getattr(shape, "has_table", False):
                    rows = [
                        [str(cell.text or "").strip().replace("\n", " ") for cell in row.cells]
                        for row in shape.table.rows
                    ]
                    md_tbl = rows_to_markdown_table(rows)
                    if md_tbl:
                        parts.append(md_tbl)
            if parts:
                slides_out.append(f"<!-- page:{idx} -->\n" + "\n\n".join(parts))
        meta["route"] = "pptx_python_pptx"
        meta["slide_count"] = len(prs.slides)
        return "\n\n".join(slides_out).strip(), meta

    def _parse_docx_bytes(self, docx_bytes: bytes, meta: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        import importlib

        try:
            docx: Any = importlib.import_module("docx")
        except ImportError as exc:
            if docx_bytes.startswith(b"PK\x03\x04"):
                raise ValueError(
                    "DOCX_PARSER_UNAVAILABLE: python-docx is required to parse binary .docx files. "
                    "Install via `uv sync --extra pdf`."
                ) from exc
            meta["route"] = "docx_fallback_utf8_text"
            return docx_bytes.decode("utf-8").strip(), meta

        document = docx.Document(io.BytesIO(docx_bytes))
        blocks: list[str] = []

        def _format_para(para: Any) -> str:
            txt = str(getattr(para, "text", "") or "").strip()
            if not txt:
                return ""
            level = _infer_docx_heading_level(para, txt)
            if level is not None:
                return f"{'#' * level} {txt}"
            return txt

        def _format_table(tbl: Any) -> str:
            rows = [
                [str(getattr(cell, "text", "") or "").strip().replace("\n", " ") for cell in row.cells]
                for row in getattr(tbl, "rows", [])
            ]
            return rows_to_markdown_table(rows)

        # Preserve authentic document reading order by walking <w:body> children (<w:p> and <w:tbl> interleaved)
        body_el = getattr(getattr(document, "element", None), "body", None)
        paragraphs = list(getattr(document, "paragraphs", []) or [])
        tables = list(getattr(document, "tables", []) or [])
        if body_el is not None:
            para_by_el = {
                id(getattr(p, "_element", None)): p
                for p in paragraphs
                if getattr(p, "_element", None) is not None
            }
            tbl_by_el = {
                id(getattr(t, "_element", None)): t
                for t in tables
                if getattr(t, "_element", None) is not None
            }
            seen_paras: set[int] = set()
            seen_tbls: set[int] = set()
            for child in body_el:
                cid = id(child)
                if cid in para_by_el:
                    seen_paras.add(cid)
                    formatted = _format_para(para_by_el[cid])
                    if formatted:
                        blocks.append(formatted)
                elif cid in tbl_by_el:
                    seen_tbls.add(cid)
                    md_tbl = _format_table(tbl_by_el[cid])
                    if md_tbl:
                        blocks.append(md_tbl)
            for p in paragraphs:
                el = getattr(p, "_element", None)
                if el is None or id(el) not in seen_paras:
                    formatted = _format_para(p)
                    if formatted:
                        blocks.append(formatted)
            for t in tables:
                el = getattr(t, "_element", None)
                if el is None or id(el) not in seen_tbls:
                    md_tbl = _format_table(t)
                    if md_tbl:
                        blocks.append(md_tbl)
        else:
            for para in paragraphs:
                formatted = _format_para(para)
                if formatted:
                    blocks.append(formatted)
            for tbl in tables:
                md_tbl = _format_table(tbl)
                if md_tbl:
                    blocks.append(md_tbl)

        meta["route"] = "docx_python_docx"
        meta["table_count"] = len(tables)
        return "\n\n".join(blocks).strip(), meta

    def _extract_dict_blocks_with_font(
        self,
        page: Any,
        *,
        table_bboxes: list[tuple[float, float, float, float]],
    ) -> list[tuple[float, float, float, float, str, float]] | None:
        """Extract text blocks with max font size from `page.get_text('dict')` if supported."""
        try:
            raw_dict = page.get_text("dict")
        except Exception:
            return None
        if not isinstance(raw_dict, dict) or not isinstance(raw_dict.get("blocks"), list):
            return None

        out: list[tuple[float, float, float, float, str, float]] = []
        for blk in raw_dict["blocks"]:
            if not isinstance(blk, dict) or int(blk.get("type", 0)) != 0:
                continue
            raw_bbox = blk.get("bbox")
            if raw_bbox is None or len(raw_bbox) != 4:
                continue
            bbox = (float(raw_bbox[0]), float(raw_bbox[1]), float(raw_bbox[2]), float(raw_bbox[3]))
            if table_bboxes and _bbox_covered_by_any(bbox, table_bboxes):
                continue
            line_texts: list[str] = []
            max_pt = 0.0
            for ln in blk.get("lines") or []:
                spans = ln.get("spans") or []
                span_txt = "".join(str(sp.get("text") or "") for sp in spans).strip()
                if span_txt:
                    line_texts.append(span_txt)
                for sp in spans:
                    sz = sp.get("size")
                    if isinstance(sz, (int, float)) and float(sz) > max_pt:
                        max_pt = float(sz)
            joined = "\n".join(line_texts).strip()
            if joined:
                out.append((bbox[0], bbox[1], bbox[2], bbox[3], joined, max_pt))
        return out

    def _extract_single_pdf_page_sync(
        self,
        doc: Any,
        idx: int,
        *,
        pdf_bytes: bytes,
        render_for_ocr: bool,
        body_median_pt: float,
    ) -> dict[str, Any]:
        page_no = idx + 1
        try:
            page = doc[idx]
            rect = getattr(page, "rect", None)
            page_width = float(getattr(rect, "width", 0.0) or 0.0) if rect is not None else 0.0
            image_ratio = compute_page_image_area_ratio(page)

            extracted_tables = self._table_extractor.extract_page_tables(
                page,
                pdf_bytes=pdf_bytes,
                page_index=idx,
            )
            table_bboxes = [t.bbox for t in extracted_tables if t.bbox is not None]
            table_items: list[tuple[float, float, float, float, str]] = [
                (
                    t.bbox[0] if t.bbox else 0.0,
                    t.bbox[1] if t.bbox else (1e9 + i),
                    t.bbox[2] if t.bbox else page_width,
                    t.bbox[3] if t.bbox else (1e9 + i + 1),
                    t.content,
                )
                for i, t in enumerate(extracted_tables)
            ]

            extracted = ""
            dict_blocks = self._extract_dict_blocks_with_font(page, table_bboxes=table_bboxes)
            if dict_blocks is not None and dict_blocks:
                local_median = body_median_pt
                if local_median <= 0.0:
                    pts = [b[5] for b in dict_blocks if b[5] > 0.0]
                    local_median = statistics.median(pts) if pts else 0.0
                text_items: list[tuple[float, float, float, float, str]] = [
                    (
                        b[0],
                        b[1],
                        b[2],
                        b[3],
                        infer_heading_from_font_size(b[4], max_pt=b[5], body_median_pt=local_median),
                    )
                    for b in dict_blocks
                ]
                ordered = reorder_multicolumn_blocks([*text_items, *table_items], page_width=page_width)
                extracted = "\n\n".join(item[4] for item in ordered).strip()
            else:
                block_items: list[tuple[float, float, float, float, str]] = []
                used_blocks = False
                if table_bboxes or page_width > 0.0:
                    try:
                        raw_blocks = page.get_text("blocks")
                        if isinstance(raw_blocks, list):
                            used_blocks = True
                            for blk in raw_blocks:
                                if len(blk) < 5:
                                    continue
                                blk_type = int(blk[6]) if len(blk) >= 7 else 0
                                if blk_type != 0:
                                    continue
                                blk_text = str(blk[4] or "").strip()
                                if not blk_text:
                                    continue
                                blk_bbox = (float(blk[0]), float(blk[1]), float(blk[2]), float(blk[3]))
                                if table_bboxes and _bbox_covered_by_any(blk_bbox, table_bboxes):
                                    continue
                                block_items.append((blk_bbox[0], blk_bbox[1], blk_bbox[2], blk_bbox[3], blk_text))
                    except Exception:
                        used_blocks = False

                if used_blocks and (block_items or table_items):
                    ordered = reorder_multicolumn_blocks([*block_items, *table_items], page_width=page_width)
                    extracted = "\n\n".join(item[4] for item in ordered).strip()
                else:
                    plain = str(page.get_text("text")).strip()
                    if table_items:
                        tbl_joined = "\n\n".join(item[4] for item in table_items)
                        extracted = f"{plain}\n\n{tbl_joined}".strip() if plain else tbl_joined
                    else:
                        extracted = plain

            low_text = len(extracted) < self._min_digital_chars
            image_heavy = image_ratio >= self._max_image_area_ratio
            needs_ocr = (low_text or image_heavy) and render_for_ocr
            png_bytes: bytes | None = None
            if needs_ocr:
                pix = page.get_pixmap(dpi=150)
                png_bytes = bytes(pix.tobytes("png"))

            return {
                "page_no": page_no,
                "text": extracted,
                "needs_ocr": needs_ocr,
                "image_routed": image_heavy and not low_text and needs_ocr,
                "image_area_ratio": round(image_ratio, 4),
                "png_bytes": png_bytes,
                "failed": False,
            }
        except Exception:
            return {"page_no": page_no, "failed": True}

    def _extract_pdf_pages_sync(
        self,
        pdf_bytes: bytes,
        *,
        render_for_ocr: bool,
    ) -> list[dict[str, Any]]:
        """Run CPU-intensive PyMuPDF extraction, layout restoration & table deduplication off the async loop."""
        fitz = _import_fitz()

        doc = fitz.open(stream=pdf_bytes, filetype="pdf")
        page_entries: list[dict[str, Any]] = []
        try:
            # Sample body median font size across first few pages for consistent H1/H2/H3 clustering
            sampled_pts: list[float] = []
            for idx in range(min(len(doc), 5)):
                try:
                    raw_d = doc[idx].get_text("dict")
                    if isinstance(raw_d, dict):
                        for blk in raw_d.get("blocks") or []:
                            if isinstance(blk, dict) and int(blk.get("type", 0)) == 0:
                                for ln in blk.get("lines") or []:
                                    for sp in ln.get("spans") or []:
                                        sz = sp.get("size")
                                        if isinstance(sz, (int, float)) and float(sz) > 0:
                                            sampled_pts.append(float(sz))
                except Exception:
                    continue
            body_median_pt = statistics.median(sampled_pts) if sampled_pts else 0.0

            for idx in range(len(doc)):
                page_entries.append(
                    self._extract_single_pdf_page_sync(
                        doc,
                        idx,
                        pdf_bytes=pdf_bytes,
                        render_for_ocr=render_for_ocr,
                        body_median_pt=body_median_pt,
                    )
                )
        finally:
            doc.close()
        return page_entries

    async def _parse_pdf_pages(self, pdf_bytes: bytes, meta: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        try:
            _import_fitz()
        except ImportError as exc:
            if self._vlm_ocr_hook is not None:
                text = await self._vlm_ocr_hook(pdf_bytes, 1)
                meta["route"] = "pdf_vlm_ocr"
                return text, meta
            # RAG-02 Fail-Closed: NEVER decode raw binary PDF bytes with errors="ignore"!
            if pdf_bytes.lstrip().startswith(b"%PDF") or b"\x00" in pdf_bytes[:1024]:
                raise ValueError(
                    "PDF_PARSER_UNAVAILABLE: PyMuPDF (fitz) or vlm_ocr_hook is required to parse binary PDF documents."
                ) from exc
            text = pdf_bytes.decode("utf-8").strip()
            meta["route"] = "pdf_fallback_utf8_text"
            return text, meta

        page_entries = await asyncio.to_thread(
            self._extract_pdf_pages_sync,
            pdf_bytes,
            render_for_ocr=self._vlm_ocr_hook is not None,
        )

        raw_pages: list[tuple[int, str]] = []
        digital_pages = 0
        vlm_pages = 0
        image_routed_pages = 0
        failed_pages: list[int] = []

        for entry in page_entries:
            page_no = int(entry["page_no"])
            if entry.get("failed"):
                failed_pages.append(page_no)
                continue
            if entry.get("needs_ocr") and self._vlm_ocr_hook is not None:
                try:
                    png_bytes = entry["png_bytes"]
                    ocr_text = await self._vlm_ocr_hook(png_bytes, page_no)
                    vlm_pages += 1
                    if entry.get("image_routed"):
                        image_routed_pages += 1
                    raw_pages.append((page_no, ocr_text.strip()))
                except Exception:
                    failed_pages.append(page_no)
            else:
                digital_pages += 1
                raw_pages.append((page_no, str(entry.get("text") or "")))

        if self._clean_noise and raw_pages:
            raw_pages, clean_stats = clean_paginated_pages(
                raw_pages,
                drop_toc_and_copyright=self._drop_toc_and_copyright,
            )
            meta["noise_cleaning"] = clean_stats

        page_outputs = [
            f"<!-- page:{page_no} -->\n{txt}"
            for page_no, txt in raw_pages
            if txt.strip()
        ]

        meta["digital_pages"] = digital_pages
        meta["vlm_pages"] = vlm_pages
        meta["image_routed_pages"] = image_routed_pages
        meta["failed_pages"] = failed_pages
        if failed_pages:
            meta["status"] = (
                ContentStatus.PARTIAL.value if page_outputs else ContentStatus.FAILED.value
            )
        return "\n\n".join(page_outputs), meta


def lazy_load_directory(
    root_dir: str | Path,
    *,
    extensions: tuple[str, ...] = (".md", ".txt", ".csv", ".html", ".tex"),
) -> Iterator[tuple[str, bytes]]:
    """Generator streaming files one by one instead of reading entire corpus into RAM."""
    base = Path(root_dir)
    for path in sorted(base.rglob("*")):
        if path.is_file() and path.suffix.lower() in extensions:
            yield path.name, path.read_bytes()
