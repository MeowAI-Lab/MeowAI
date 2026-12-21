"""Fence-aware Contextual Markdown Chunking & Embedding Dimension Fail-Fast Probe.

Prevents splitting inside Markdown code fences or tables, attaches "Title > Section"
contextual breadcrumbs, and validates embedding dimensions & finiteness upfront.
"""

from __future__ import annotations

import math
import re

from meowrag.domain.errors import EmbeddingDimensionMismatchError
from meowrag.domain.models import Chunk, Document
from meowrag.domain.protocols import EmbeddingProvider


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


def chunk_markdown_document(
    doc: Document,
    *,
    max_chars: int = 420,
) -> list[Chunk]:
    """Fence-aware Markdown chunker preserving headings, code blocks, and tables.

    Never splits inside ``` code fences or contiguous Markdown tables; injects
    contextual breadcrumb prefix `"Title › Heading"` into each chunk.
    """
    lines = doc.content.splitlines()
    if not lines:
        return []

    # Group lines into atomic blocks (headings, fenced code, tables, paragraphs)
    blocks: list[tuple[str, int, int, str]] = []  # (section_path, start_line, end_line, text)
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
            blocks.append((current_section_path(), cur_start, end_line, text))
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

        # Keep table rows contiguous; flush on blank line outside tables/fences
        if not stripped:
            flush_block(line_no - 1)
            continue

        if not cur_lines:
            cur_start = line_no
        cur_lines.append(line)

    flush_block(len(lines))

    # Pack adjacent blocks under same section up to max_chars without splitting atomic blocks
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
        cur_len = sum(len(t) for t in buf_texts)
        if buf_texts and (section_path != buf_section or cur_len + len(text) > max_chars):
            emit_chunk()
        if not buf_texts:
            buf_section = section_path
            buf_start = start_line
        buf_texts.append(text)
        buf_end = end_line

    emit_chunk()
    return chunks
