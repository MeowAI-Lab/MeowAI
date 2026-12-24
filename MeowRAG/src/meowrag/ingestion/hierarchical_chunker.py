"""Stage 2B: Hierarchical Parent-Child Chunking, Sentence-Window & Context Expansion.

Provides:
- `chunk_parent_child`: Indexes fine-grained child chunks (~128-192 tokens) linked via
  `parent_chunk_id` to full parent blocks (512-1024 tokens) for high-precision matching
  with complete context delivery.
- `chunk_sentence_window`: Indexes individual sentences while attaching a contiguous
  `+-N` sentence window (`window_content`) for lightweight context expansion.
- `expand_retrieved_context`: Deduplicates & folds retrieved child / multi-vector /
  sentence-window hits back to their authorized full parent or window text before reranking
  and LLM generation while preserving `VerbatimCitationGate` exact substring fidelity.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from meowcore.text_search import estimate_cjk_aware_tokens

from meowrag.domain.models import Chunk, Document, RetrievedEvidence
from meowrag.ingestion.chunking import chunk_markdown_document

_SENT_SPLIT_RE = re.compile(r"(?<=[。！？!?；;])|(?<=[.!?])\s+")


def chunk_parent_child(
    doc: Document,
    *,
    parent_max_tokens: int = 768,
    child_max_tokens: int = 160,
    child_overlap_tokens: int = 24,
    split_on_page_boundary: bool = True,
) -> list[Chunk]:
    """Two-level Parent-Child chunking: fine child chunks for indexing, full parent text for delivery."""
    safe_parent = max(128, int(parent_max_tokens))
    safe_child = max(48, min(int(child_max_tokens), safe_parent // 2))
    safe_overlap = max(0, min(int(child_overlap_tokens), safe_child // 2))

    parents = chunk_markdown_document(
        doc,
        max_tokens=safe_parent,
        overlap_tokens=0,
        split_on_page_boundary=split_on_page_boundary,
    )
    children: list[Chunk] = []

    for p_idx, parent in enumerate(parents, start=1):
        parent_id = f"{doc.doc_id}::p{p_idx:03d}"
        # Re-chunk the parent body into fine-grained child chunks
        sub_doc = Document(
            doc_id=parent_id,
            tenant_id=doc.tenant_id,
            title=doc.title,
            category=doc.category,
            content=parent.content,
            acl_roles=doc.acl_roles,
            version=doc.version,
            updated_at=doc.updated_at,
            taint_level=doc.taint_level,
            metadata=dict(parent.metadata),
        )
        raw_children = chunk_markdown_document(
            sub_doc,
            max_tokens=safe_child,
            overlap_tokens=safe_overlap,
            split_on_page_boundary=False,
        )
        for c_idx, ch in enumerate(raw_children, start=1):
            meta = dict(parent.metadata)
            meta.update(
                {
                    "chunk_strategy": "parent_child",
                    "parent_chunk_id": parent_id,
                    "parent_content": parent.content,
                    "parent_start_line": parent.start_line,
                    "parent_end_line": parent.end_line,
                }
            )
            children.append(
                Chunk(
                    chunk_id=f"{parent_id}::ch{c_idx:03d}",
                    doc_id=doc.doc_id,
                    tenant_id=doc.tenant_id,
                    parent_chunk_id=parent_id,
                    title=doc.title,
                    section_path=parent.section_path,
                    content=ch.content,
                    index_text=f"[上下文路径: {parent.section_path}]\n{ch.content}",
                    start_line=parent.start_line + max(0, ch.start_line - 1),
                    end_line=min(parent.end_line, parent.start_line + max(0, ch.end_line - 1)),
                    page_no=parent.page_no,
                    acl_roles=doc.acl_roles,
                    updated_at=doc.updated_at,
                    taint_level=doc.taint_level,
                    metadata=meta,
                )
            )
    return children


def chunk_sentence_window(
    doc: Document,
    *,
    window_sentences: int = 2,
    max_section_tokens: int = 1024,
) -> list[Chunk]:
    """Sentence-Window chunking: index single sentences, deliver +-N surrounding sentences on hit."""
    win = max(1, int(window_sentences))
    base_sections = chunk_markdown_document(
        doc,
        max_tokens=max(256, int(max_section_tokens)),
        overlap_tokens=0,
        split_on_page_boundary=True,
    )
    out: list[Chunk] = []
    seq = 0

    for sec in base_sections:
        # Preserve atomic code/table blocks as-is without sentence splitting
        stripped = sec.content.lstrip()
        if stripped.startswith("```") or "<table" in stripped.lower() or stripped.startswith("|"):
            seq += 1
            meta = dict(sec.metadata)
            meta["chunk_strategy"] = "sentence_window"
            out.append(sec.model_copy(update={"chunk_id": f"{doc.doc_id}::sw{seq:04d}", "metadata": meta}))
            continue

        # Split section into clean sentences preserving original substrings
        raw_sents = [s.strip() for s in _SENT_SPLIT_RE.split(sec.content) if s.strip()]
        if len(raw_sents) <= 1:
            seq += 1
            meta = dict(sec.metadata)
            meta["chunk_strategy"] = "sentence_window"
            out.append(sec.model_copy(update={"chunk_id": f"{doc.doc_id}::sw{seq:04d}", "metadata": meta}))
            continue

        for idx, sent in enumerate(raw_sents):
            if estimate_cjk_aware_tokens(sent) < 2 and len(raw_sents) > 1:
                continue
            seq += 1
            lo = max(0, idx - win)
            hi = min(len(raw_sents), idx + win + 1)
            # Extract verbatim slice from sec.content spanning raw_sents[lo]..raw_sents[hi-1]
            start_pos = sec.content.find(raw_sents[lo])
            end_anchor = raw_sents[hi - 1]
            end_pos = sec.content.find(end_anchor, max(0, start_pos))
            if start_pos >= 0 and end_pos >= start_pos:
                window_text = sec.content[start_pos : end_pos + len(end_anchor)]
            else:
                window_text = " ".join(raw_sents[lo:hi])

            meta = dict(sec.metadata)
            meta.update(
                {
                    "chunk_strategy": "sentence_window",
                    "window_content": window_text,
                    "window_start_line": sec.start_line,
                    "window_end_line": sec.end_line,
                    "sentence_index": idx,
                    "window_radius": win,
                }
            )
            out.append(
                Chunk(
                    chunk_id=f"{doc.doc_id}::sw{seq:04d}",
                    doc_id=doc.doc_id,
                    tenant_id=doc.tenant_id,
                    title=doc.title,
                    section_path=sec.section_path,
                    content=sent,
                    index_text=f"[上下文路径: {sec.section_path}]\n{sent}",
                    start_line=sec.start_line,
                    end_line=sec.end_line,
                    page_no=sec.page_no,
                    acl_roles=doc.acl_roles,
                    updated_at=doc.updated_at,
                    taint_level=doc.taint_level,
                    metadata=meta,
                )
            )
    return out


def expand_retrieved_context(evidences: Sequence[RetrievedEvidence]) -> list[RetrievedEvidence]:
    """Expand & deduplicate Parent-Child, Multi-Vector (Q2P/Summary), and Sentence-Window hits.

    - Multiple child or multi-vector hits pointing to the same `parent_chunk_id` are folded
      into ONE evidence item carrying the highest score and the full `parent_content`.
    - Sentence-Window hits replace `content` with the contiguous verbatim `window_content`.
    - Plain recursive chunks pass through untouched.
    """
    folded: list[RetrievedEvidence] = []
    seen_parent_pos: dict[tuple[str, str], int] = {}

    for ev in evidences:
        ch = ev.chunk
        meta = ch.metadata
        parent_id = ch.parent_chunk_id or (
            str(meta["parent_chunk_id"]) if isinstance(meta.get("parent_chunk_id"), str) else None
        )
        parent_content = meta.get("parent_content")
        window_content = meta.get("window_content")

        if parent_id and isinstance(parent_content, str) and parent_content.strip():
            dedup_key = (ch.tenant_id, parent_id)
            p_start = int(meta.get("parent_start_line", ch.start_line))
            p_end = int(meta.get("parent_end_line", ch.end_line))
            new_meta = dict(meta)
            new_meta["context_expanded"] = True
            new_meta["matched_child_chunk_id"] = ch.chunk_id
            expanded_chunk = ch.model_copy(
                update={
                    "chunk_id": parent_id,
                    "content": parent_content,
                    "start_line": max(1, p_start),
                    "end_line": max(1, p_end),
                    "metadata": new_meta,
                }
            )
            expanded_ev = RetrievedEvidence(
                chunk=expanded_chunk,
                score=ev.score,
                source_engine=ev.source_engine,
            )
            if dedup_key in seen_parent_pos:
                pos = seen_parent_pos[dedup_key]
                if expanded_ev.score > folded[pos].score:
                    folded[pos] = expanded_ev
            else:
                seen_parent_pos[dedup_key] = len(folded)
                folded.append(expanded_ev)
            continue

        if isinstance(window_content, str) and window_content.strip():
            w_start = int(meta.get("window_start_line", ch.start_line))
            w_end = int(meta.get("window_end_line", ch.end_line))
            new_meta = dict(meta)
            new_meta["context_expanded"] = True
            expanded_chunk = ch.model_copy(
                update={
                    "content": window_content,
                    "start_line": max(1, w_start),
                    "end_line": max(1, w_end),
                    "metadata": new_meta,
                }
            )
            folded.append(
                RetrievedEvidence(
                    chunk=expanded_chunk,
                    score=ev.score,
                    source_engine=ev.source_engine,
                )
            )
            continue

        folded.append(ev)

    folded.sort(key=lambda e: e.score, reverse=True)
    return folded
