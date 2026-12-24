"""Phase C1: Heterogeneous Tabular & FAQ Row-Level Ingestor.

Implements specialized ingestion for tabular & FAQ corpora:
- **FAQ mode**: Splits row-by-row; sets `Chunk.index_text` STRICTLY to the question column
  so long answers never dilute short-query vector similarity, while keeping full Q&A in
  `Chunk.content` for verbatim citation and optionally warming `System1Router` public FAQ cache.
- **Catalog / Structured Table mode**: Splits row-by-row, parses numeric/string scalar columns
  into `Chunk.metadata["attrs"]` for parameterized scalar pre-filtering (`attr.<col>`).
"""

from __future__ import annotations

import csv
import io
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from meowrag.domain.context import RequestContext
from meowrag.domain.models import Chunk, Citation, Document, compute_sha256
from meowrag.domain.protocols import DocumentStore, EmbeddingProvider, VectorIndex
from meowrag.harness.router import System1Router
from meowrag.ingestion.embedding_guard import validate_finite_vectors


def _coerce_scalar(raw: Any) -> str | int | float:
    if isinstance(raw, bool):
        return str(raw).lower()
    if isinstance(raw, (int, float)):
        return raw
    text = str(raw if raw is not None else "").strip()
    if not text:
        return ""
    try:
        if "." not in text and "e" not in text.lower():
            return int(text)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        return text


def parse_csv_rows(raw_csv: str | bytes) -> list[dict[str, str]]:
    """Parse UTF-8 CSV content into a list of stripped key-value row dicts."""
    text = raw_csv.decode("utf-8-sig", errors="replace") if isinstance(raw_csv, bytes) else raw_csv.lstrip("\ufeff")
    reader = csv.DictReader(io.StringIO(text))
    rows: list[dict[str, str]] = []
    for row in reader:
        cleaned = {str(k).strip(): str(v or "").strip() for k, v in row.items() if k is not None and str(k).strip()}
        if any(cleaned.values()):
            rows.append(cleaned)
    return rows


@dataclass(frozen=True, slots=True)
class TabularIngestResult:
    doc_id: str
    mode: str
    row_count: int
    chunk_count: int
    faq_cached_count: int = 0


async def ingest_faq_rows(
    *,
    ctx: RequestContext,
    doc_id: str,
    title: str,
    rows: Sequence[dict[str, Any]],
    doc_store: DocumentStore,
    vector_index: VectorIndex,
    embedding: EmbeddingProvider,
    question_col: str = "question",
    answer_col: str = "answer",
    scalar_cols: Sequence[str] = (),
    category: str = "faq",
    acl_roles: frozenset[str] | None = None,
    router: System1Router | None = None,
    corpus_version: str = "v1",
) -> TabularIngestResult:
    """Ingest FAQ rows: embed ONLY the question column (`index_text`), preserve full Q&A in `content`."""
    effective_roles = acl_roles if acl_roles is not None else frozenset({"public"})
    valid_rows: list[tuple[str, str, dict[str, str | int | float]]] = []

    for row in rows:
        q = str(row.get(question_col, "") or "").strip()
        a = str(row.get(answer_col, "") or "").strip()
        if not q or not a:
            continue
        attrs: dict[str, str | int | float] = {}
        cols_to_extract = list(scalar_cols) if scalar_cols else [
            k for k in row if k not in (question_col, answer_col)
        ]
        for col in cols_to_extract:
            if col in row and str(row[col]).strip():
                attrs[col] = _coerce_scalar(row[col])
        valid_rows.append((q, a, attrs))

    if not valid_rows:
        raise ValueError("FAQ ingestion received zero valid question/answer rows.")

    # Embed ONLY the question column so long answers never dilute short-query similarity!
    question_texts = [q for q, _, _ in valid_rows]
    vectors = await embedding.embed(question_texts, role="document")
    await validate_finite_vectors(vectors, expected_dim=embedding.dimension)

    doc_lines: list[str] = [f"# {title}"]
    chunks: list[Chunk] = []
    faq_cached = 0
    is_public_faq = "public" in effective_roles

    for idx, ((q, a, attrs), vec) in enumerate(zip(valid_rows, vectors, strict=True), start=1):
        start_line = len(doc_lines) + 1
        row_body = f"Q: {q}\nA: {a}"
        doc_lines.append(f"## FAQ-{idx:04d}\n{row_body}")
        end_line = start_line + 2
        chunk_id = f"{doc_id}::faq{idx:04d}"
        meta: dict[str, Any] = {
            "category": category,
            "corpus_kind": "faq",
            "question": q,
            "attrs": attrs,
        }
        chunks.append(
            Chunk(
                chunk_id=chunk_id,
                doc_id=doc_id,
                tenant_id=ctx.tenant_id,
                title=title,
                section_path=f"{title} › FAQ-{idx:04d}",
                content=row_body,
                index_text=q,  # Question-only vectorization!
                start_line=start_line,
                end_line=end_line,
                acl_roles=effective_roles,
                embedding=vec,
                metadata=meta,
            )
        )
        if router is not None and is_public_faq:
            router.register_public_faq(
                tenant_id=ctx.tenant_id,
                corpus_version=corpus_version,
                canonical_question=q,
                answer=a,
                citations=[
                    Citation(
                        doc_id=doc_id,
                        chunk_id=chunk_id,
                        verbatim_quote=a[:160],
                        line_range=f"{start_line}-{end_line}",
                    )
                ],
            )
            faq_cached += 1

    full_content = "\n\n".join(doc_lines)
    doc = Document(
        doc_id=doc_id,
        tenant_id=ctx.tenant_id,
        title=title,
        category=category,
        content=full_content,
        acl_roles=effective_roles,
        content_hash=compute_sha256(full_content),
        metadata={"corpus_kind": "faq", "row_count": len(valid_rows)},
    )
    await doc_store.upsert_document(doc, chunks)
    await vector_index.upsert_chunks(chunks)
    return TabularIngestResult(
        doc_id=doc_id,
        mode="faq_question_only",
        row_count=len(valid_rows),
        chunk_count=len(chunks),
        faq_cached_count=faq_cached,
    )


async def ingest_catalog_rows(
    *,
    ctx: RequestContext,
    doc_id: str,
    title: str,
    rows: Sequence[dict[str, Any]],
    doc_store: DocumentStore,
    vector_index: VectorIndex,
    embedding: EmbeddingProvider,
    index_cols: Sequence[str] = (),
    scalar_cols: Sequence[str] = (),
    category: str = "catalog",
    acl_roles: frozenset[str] | None = None,
) -> TabularIngestResult:
    """Ingest structured catalog/table rows with per-row chunks & typed scalar `metadata.attrs`."""
    effective_roles = acl_roles if acl_roles is not None else frozenset({"public"})
    cleaned_rows = [
        {str(k).strip(): v for k, v in r.items() if str(k).strip()}
        for r in rows
        if any(str(v or "").strip() for v in r.values())
    ]
    if not cleaned_rows:
        raise ValueError("Catalog ingestion received zero non-empty rows.")

    embed_texts: list[str] = []
    row_bodies: list[str] = []
    row_attrs: list[dict[str, str | int | float]] = []

    for row in cleaned_rows:
        attrs: dict[str, str | int | float] = {}
        s_cols = list(scalar_cols) if scalar_cols else list(row.keys())
        for col in s_cols:
            if col in row and str(row[col] if row[col] is not None else "").strip():
                attrs[col] = _coerce_scalar(row[col])
        row_attrs.append(attrs)

        body = " | ".join(f"{k}: {v}" for k, v in row.items() if str(v if v is not None else "").strip())
        row_bodies.append(body)

        if index_cols:
            idx_text = " ".join(
                str(row[c]).strip() for c in index_cols if c in row and str(row[c] or "").strip()
            )
            embed_texts.append(idx_text or body)
        else:
            embed_texts.append(body)

    vectors = await embedding.embed(embed_texts, role="document")
    await validate_finite_vectors(vectors, expected_dim=embedding.dimension)

    doc_lines = [f"# {title}"]
    chunks: list[Chunk] = []
    for idx, (body, idx_text, attrs, vec) in enumerate(
        zip(row_bodies, embed_texts, row_attrs, vectors, strict=True), start=1
    ):
        line_no = idx + 1
        doc_lines.append(body)
        chunks.append(
            Chunk(
                chunk_id=f"{doc_id}::row{idx:04d}",
                doc_id=doc_id,
                tenant_id=ctx.tenant_id,
                title=title,
                section_path=f"{title} › Row-{idx:04d}",
                content=body,
                index_text=idx_text,
                start_line=line_no,
                end_line=line_no,
                acl_roles=effective_roles,
                embedding=vec,
                metadata={"category": category, "corpus_kind": "catalog", "attrs": attrs},
            )
        )

    full_content = "\n".join(doc_lines)
    doc = Document(
        doc_id=doc_id,
        tenant_id=ctx.tenant_id,
        title=title,
        category=category,
        content=full_content,
        acl_roles=effective_roles,
        content_hash=compute_sha256(full_content),
        metadata={"corpus_kind": "catalog", "row_count": len(cleaned_rows)},
    )
    await doc_store.upsert_document(doc, chunks)
    await vector_index.upsert_chunks(chunks)
    return TabularIngestResult(
        doc_id=doc_id,
        mode="catalog_row_scalar",
        row_count=len(cleaned_rows),
        chunk_count=len(chunks),
    )
