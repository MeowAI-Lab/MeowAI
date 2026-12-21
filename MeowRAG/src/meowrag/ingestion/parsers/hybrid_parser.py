"""Runnable Optional Module #3: Hybrid Page-Level Document Parser (DocumentParserProtocol).

Supports:
- Outbound metadata/EXIF stripping before external VLM/OCR calls.
- Page-level PDF probe: fast digital extraction via PyMuPDF (`fitz`) when installed,
  routing scanned/low-text pages to a configurable VLM/OCR/Docling/MinerU callback.
- Per-page graceful degradation returning `ContentStatus.PARTIAL` when individual pages fail.
- Zero-dependency local support for Markdown, plain text, CSV/TSV tables, and HTML.
- Streaming `lazy_load_files` generator to avoid loading giant corpora into RAM at once.
"""

from __future__ import annotations

import csv
import html
import io
import re
from collections.abc import Awaitable, Callable, Iterator
from pathlib import Path
from typing import Any

from meowrag.domain.models import ContentStatus
from meowrag.ingestion.security import strip_document_metadata

VLMPageOCRHook = Callable[[bytes, int], Awaitable[str]]


def _html_to_markdown(raw_html: str) -> str:
    text = re.sub(r"(?is)<(script|style).*?>.*?</\1>", "", raw_html)
    text = re.sub(r"(?i)<h([1-6])[^>]*>(.*?)</h\1>", lambda m: f"\n{'#' * int(m.group(1))} {m.group(2)}\n", text)
    text = re.sub(r"(?i)<(br|p|div|li|tr)[^>]*>", "\n", text)
    text = re.sub(r"<[^>]+>", " ", text)
    text = html.unescape(text)
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in text.splitlines()]
    return "\n".join(ln for ln in lines if ln)


def _csv_to_markdown_table(raw_csv: str) -> str:
    reader = list(csv.reader(io.StringIO(raw_csv)))
    if not reader:
        return ""
    header = reader[0]
    lines = [
        "| " + " | ".join(h.strip() for h in header) + " |",
        "| " + " | ".join("---" for _ in header) + " |",
    ]
    for row in reader[1:]:
        padded = row + [""] * max(0, len(header) - len(row))
        lines.append("| " + " | ".join(c.strip() for c in padded[: len(header)]) + " |")
    return "\n".join(lines)


class HybridDocumentParser:
    """Implements DocumentParserProtocol with page-level probing and partial-page degradation."""

    def __init__(
        self,
        *,
        parser_name: str = "hybrid_page_probe_v1",
        min_digital_chars_per_page: int = 40,
        vlm_ocr_hook: VLMPageOCRHook | None = None,
    ) -> None:
        self.parser_name = parser_name
        self._min_digital_chars = min_digital_chars_per_page
        self._vlm_ocr_hook = vlm_ocr_hook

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
            return _html_to_markdown(payload.decode("utf-8", errors="replace")), meta

        if lower.endswith(".csv"):
            return _csv_to_markdown_table(payload.decode("utf-8", errors="replace")), meta

        if lower.endswith(".docx"):
            return self._parse_docx_bytes(payload, meta)

        if lower.endswith(".pdf"):
            return await self._parse_pdf_pages(payload, meta)

        # Fallback UTF-8 text decode
        return payload.decode("utf-8", errors="replace").strip(), meta

    def _parse_docx_bytes(self, docx_bytes: bytes, meta: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        try:
            import docx  # type: ignore[import-not-found]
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
        for para in document.paragraphs:
            txt = para.text.strip()
            if not txt:
                continue
            style_name = str(getattr(para.style, "name", "") or "").lower()
            if style_name.startswith("heading"):
                digits = "".join(ch for ch in style_name if ch.isdigit())
                level = max(1, min(6, int(digits))) if digits else 1
                blocks.append(f"{'#' * level} {txt}")
            else:
                blocks.append(txt)
        for tbl in document.tables:
            rows = [[cell.text.strip().replace("\n", " ") for cell in row.cells] for row in tbl.rows]
            if rows:
                hdr = rows[0]
                md_lines = [
                    "| " + " | ".join(hdr) + " |",
                    "| " + " | ".join("---" for _ in hdr) + " |",
                ]
                for r in rows[1:]:
                    padded = r + [""] * max(0, len(hdr) - len(r))
                    md_lines.append("| " + " | ".join(padded[: len(hdr)]) + " |")
                blocks.append("\n".join(md_lines))
        meta["route"] = "docx_python_docx"
        meta["table_count"] = len(document.tables)
        return "\n\n".join(blocks).strip(), meta

    async def _parse_pdf_pages(self, pdf_bytes: bytes, meta: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        try:
            import fitz  # type: ignore[import-not-found]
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

        doc = fitz.open(stream=pdf_bytes, filetype="pdf")
        page_outputs: list[str] = []
        digital_pages = 0
        vlm_pages = 0
        failed_pages: list[int] = []

        try:
            for idx in range(len(doc)):
                page_no = idx + 1
                try:
                    page = doc[idx]
                    extracted = str(page.get_text("text")).strip()
                    table_blocks: list[str] = []
                    if hasattr(page, "find_tables"):
                        try:
                            finder = page.find_tables()
                            for tbl in getattr(finder, "tables", []):
                                raw_rows = tbl.extract() or []
                                clean_rows = [
                                    [str(cell or "").strip().replace("\n", " ") for cell in r]
                                    for r in raw_rows
                                    if any(str(cell or "").strip() for cell in r)
                                ]
                                if clean_rows:
                                    hdr = clean_rows[0]
                                    tlines = [
                                        "| " + " | ".join(hdr) + " |",
                                        "| " + " | ".join("---" for _ in hdr) + " |",
                                    ]
                                    for r in clean_rows[1:]:
                                        padded = r + [""] * max(0, len(hdr) - len(r))
                                        tlines.append("| " + " | ".join(padded[: len(hdr)]) + " |")
                                    table_blocks.append("\n".join(tlines))
                        except Exception:
                            table_blocks = []
                    if table_blocks:
                        extracted = f"{extracted}\n\n" + "\n\n".join(table_blocks) if extracted else "\n\n".join(table_blocks)
                    if len(extracted) >= self._min_digital_chars:
                        digital_pages += 1
                        page_outputs.append(f"<!-- page:{page_no} -->\n{extracted}")
                    elif self._vlm_ocr_hook is not None:
                        vlm_pages += 1
                        pix = page.get_pixmap(dpi=150)
                        ocr_text = await self._vlm_ocr_hook(pix.tobytes("png"), page_no)
                        page_outputs.append(f"<!-- page:{page_no} -->\n{ocr_text.strip()}")
                    else:
                        digital_pages += 1
                        page_outputs.append(f"<!-- page:{page_no} -->\n{extracted}")
                except Exception:
                    failed_pages.append(page_no)
        finally:
            doc.close()

        meta["digital_pages"] = digital_pages
        meta["vlm_pages"] = vlm_pages
        meta["failed_pages"] = failed_pages
        if failed_pages:
            meta["status"] = (
                ContentStatus.PARTIAL.value if page_outputs else ContentStatus.FAILED.value
            )
        return "\n\n".join(p for p in page_outputs if p.strip()), meta


def lazy_load_directory(root_dir: str | Path, *, extensions: tuple[str, ...] = (".md", ".txt", ".csv", ".html")) -> Iterator[tuple[str, bytes]]:
    """Generator streaming files one by one instead of reading entire corpus into RAM."""
    base = Path(root_dir)
    for path in sorted(base.rglob("*")):
        if path.is_file() and path.suffix.lower() in extensions:
            yield path.name, path.read_bytes()
