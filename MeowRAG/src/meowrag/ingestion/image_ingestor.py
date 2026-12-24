"""Phase D3: Document Image Ingestion (Dual-Route) & Hot/Cold Tiered Image Library.

Supports:
- **Route 1 (Production-First)**: Extract embedded images from PDF/DOCX -> optional CV
  preprocess hook (deskew / red-seal removal) -> EXIF/XMP stripping -> store in `MediaAssetStore`
  -> VLM rich caption + OCR text -> embed as text chunks with structured `ImageAssetRef`
  attached in `Chunk.metadata["images"]` (preserves `VerbatimCitationGate` anti-exfiltration).
- **Route 2 (Cross-Modal Native)**: Optional `MultimodalEmbeddingProvider` (CLIP/SigLIP/GME)
  supporting text-to-image (`search_by_text`) and image-to-image (`search_by_image`).
- **Hot/Cold Tiered Image Library (`TieredImageLibrary`)**:
  - `hot_curated`: Pre-annotated official diagrams / SOP step images served at millisecond latency (0 live VLM).
  - `long_tail`: On-demand live VLM fallback or cross-modal vector search, strictly tenant & ACL pre-filtered.
"""

from __future__ import annotations

import asyncio
import importlib
import io
import zipfile
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
from typing import Any, Literal

from meowrag.domain.context import RequestContext
from meowrag.domain.models import Chunk, Document, ImageAssetRef, RetrievedEvidence, compute_sha256
from meowrag.domain.protocols import (
    DocumentStore,
    EmbeddingProvider,
    MediaAssetStore,
    MultimodalEmbeddingProvider,
    VectorIndex,
)
from meowrag.ingestion.embedding_guard import validate_finite_vectors
from meowrag.ingestion.security import strip_document_metadata
from meowrag.storage.memory_store import _cosine_similarity

VLMImageDescriber = Callable[[bytes, str, int | None], Awaitable[str]]
ImagePreprocessHook = Callable[[bytes, str], Awaitable[bytes]]

_EXT_TO_MIME: dict[str, str] = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".gif": "image/gif",
}


@dataclass(frozen=True, slots=True)
class ExtractedImage:
    filename: str
    data: bytes
    mime_type: str = "image/png"
    page_no: int | None = None
    caption_hint: str = ""


def extract_docx_images(
    docx_bytes: bytes,
    *,
    max_images: int = 50,
    max_single_image_bytes: int = 10 * 1024 * 1024,
) -> list[ExtractedImage]:
    """Safely extract embedded `word/media/*` images from a DOCX archive (zero extra deps)."""
    out: list[ExtractedImage] = []
    try:
        with zipfile.ZipFile(io.BytesIO(docx_bytes), "r") as zf:
            for info in zf.infolist():
                if len(out) >= max_images or info.is_dir():
                    continue
                norm = info.filename.replace("\\", "/")
                if not norm.lower().startswith("word/media/"):
                    continue
                name = Path(norm).name
                ext = Path(name).suffix.lower()
                if ext not in _EXT_TO_MIME:
                    continue
                if info.file_size > max_single_image_bytes:
                    continue
                raw = zf.read(info.filename)
                if len(raw) > max_single_image_bytes or not raw:
                    continue
                out.append(
                    ExtractedImage(
                        filename=name,
                        data=raw,
                        mime_type=_EXT_TO_MIME[ext],
                        page_no=None,
                    )
                )
    except zipfile.BadZipFile:
        return []
    return out


def _extract_pdf_images_sync(pdf_bytes: bytes, *, max_images: int = 50) -> list[ExtractedImage]:
    fitz = importlib.import_module("fitz")

    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    out: list[ExtractedImage] = []
    seen_xrefs: set[int] = set()
    try:
        for idx in range(len(doc)):
            if len(out) >= max_images:
                break
            page = doc[idx]
            page_no = idx + 1
            for img_info in page.get_images(full=True):
                if len(out) >= max_images:
                    break
                xref = int(img_info[0])
                if xref in seen_xrefs:
                    continue
                seen_xrefs.add(xref)
                extracted = doc.extract_image(xref)
                if not isinstance(extracted, dict):
                    continue
                img_bytes = extracted.get("image")
                ext_raw = str(extracted.get("ext") or "png").lower().lstrip(".")
                if not isinstance(img_bytes, (bytes, bytearray)) or not img_bytes:
                    continue
                ext = f".{ext_raw}"
                mime = _EXT_TO_MIME.get(ext, f"image/{ext_raw}")
                out.append(
                    ExtractedImage(
                        filename=f"page_{page_no}_img_{xref}{ext}",
                        data=bytes(img_bytes),
                        mime_type=mime,
                        page_no=page_no,
                    )
                )
    finally:
        doc.close()
    return out


async def extract_pdf_images(pdf_bytes: bytes, *, max_images: int = 50) -> list[ExtractedImage]:
    """Extract embedded images from PDF pages via PyMuPDF off the event loop."""
    return await asyncio.to_thread(_extract_pdf_images_sync, pdf_bytes, max_images=max_images)


@dataclass(frozen=True, slots=True)
class ImageIngestResult:
    doc_id: str
    image_count: int
    assets: list[ImageAssetRef]


async def ingest_document_images(
    *,
    ctx: RequestContext,
    doc_id: str,
    title: str,
    images: Sequence[ExtractedImage],
    media_store: MediaAssetStore,
    vlm_describer: VLMImageDescriber,
    doc_store: DocumentStore,
    vector_index: VectorIndex,
    embedding: EmbeddingProvider,
    preprocess_hook: ImagePreprocessHook | None = None,
    category: str = "diagram",
    acl_roles: frozenset[str] | None = None,
    tier: Literal["hot_curated", "long_tail"] = "long_tail",
) -> ImageIngestResult:
    """Route-1 image ingestion: preprocess -> EXIF strip -> MediaAssetStore -> VLM caption -> text vector chunks."""
    if not images:
        raise ValueError("No images provided for image ingestion.")

    effective_roles = acl_roles if acl_roles is not None else frozenset({"public"})
    assets: list[ImageAssetRef] = []
    captions: list[str] = []

    for idx, img in enumerate(images, start=1):
        img_bytes = img.data
        if preprocess_hook is not None:
            img_bytes = await preprocess_hook(img_bytes, img.filename)
        img_bytes, _ = strip_document_metadata(img_bytes, filename=img.filename)

        digest = sha256(img_bytes).hexdigest()[:12]
        ext = Path(img.filename).suffix.lower() or ".png"
        asset_id = f"{doc_id}_img{idx:03d}_{digest}{ext}"
        asset_uri, image_url = await media_store.put_asset(
            ctx.tenant_id,
            asset_id,
            img_bytes,
            mime_type=img.mime_type,
            metadata={"doc_id": doc_id, "page_no": img.page_no, "tier": tier},
        )
        description = (await vlm_describer(img_bytes, img.filename, img.page_no)).strip()
        if not description:
            description = img.caption_hint or f"Image {img.filename}"

        captions.append(description)
        assets.append(
            ImageAssetRef(
                asset_id=asset_id,
                asset_uri=asset_uri,
                image_url=image_url,
                mime_type=img.mime_type,
                page_no=img.page_no,
                caption=description,
                tier=tier,
            )
        )

    vectors = await embedding.embed(captions, role="document")
    await validate_finite_vectors(vectors, expected_dim=embedding.dimension)

    doc_lines: list[str] = [f"# {title}"]
    chunks: list[Chunk] = []
    for idx, (asset, caption, vec) in enumerate(zip(assets, captions, vectors, strict=True), start=1):
        start_line = len(doc_lines) + 1
        body = f"[图片资产 {asset.asset_id}] {caption}"
        doc_lines.append(body)
        chunks.append(
            Chunk(
                chunk_id=f"{doc_id}::img{idx:03d}",
                doc_id=doc_id,
                tenant_id=ctx.tenant_id,
                title=title,
                section_path=f"{title} › Image-{idx:03d}",
                content=body,
                index_text=caption,
                start_line=start_line,
                end_line=start_line,
                page_no=asset.page_no,
                acl_roles=effective_roles,
                embedding=vec,
                metadata={
                    "category": category,
                    "corpus_kind": "image",
                    "tier": tier,
                    "images": [asset.model_dump(mode="json")],
                },
            )
        )

    full_content = "\n\n".join(doc_lines)
    doc = Document(
        doc_id=doc_id,
        tenant_id=ctx.tenant_id,
        title=title,
        category=category,
        content=full_content,
        acl_roles=effective_roles,
        content_hash=compute_sha256(full_content),
        metadata={"corpus_kind": "image", "image_count": len(assets)},
    )
    await doc_store.upsert_document(doc, chunks)
    await vector_index.upsert_chunks(chunks)
    return ImageIngestResult(doc_id=doc_id, image_count=len(assets), assets=assets)


@dataclass(slots=True)
class _IndexedImageRecord:
    tenant_id: str
    doc_id: str
    title: str
    acl_roles: frozenset[str]
    asset: ImageAssetRef
    caption: str
    text_embedding: list[float] | None = None
    modal_embedding: list[float] | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


class TieredImageLibrary:
    """Hot/Cold Tiered Image Library implementing `GraphOrTreeRetrieverProtocol` + Route-2 cross-modal search."""

    def __init__(
        self,
        *,
        media_store: MediaAssetStore,
        text_embedding: EmbeddingProvider,
        multimodal_embedding: MultimodalEmbeddingProvider | None = None,
        live_vlm_describer: VLMImageDescriber | None = None,
        hot_hit_threshold: float = 0.35,
        engine_name: str = "tiered_image_library",
        channel_weight: float = 0.65,
    ) -> None:
        self._media_store = media_store
        self._text_embedding = text_embedding
        self._multimodal_embedding = multimodal_embedding
        self._live_vlm_describer = live_vlm_describer
        self._hot_hit_threshold = hot_hit_threshold
        self.engine_name = engine_name
        self.channel_weight = channel_weight
        self.live_vlm_calls = 0
        self._records: dict[tuple[str, str], _IndexedImageRecord] = {}

    async def register_hot_image(
        self,
        ctx: RequestContext,
        *,
        doc_id: str,
        title: str,
        filename: str,
        data: bytes,
        caption: str,
        mime_type: str = "image/png",
        page_no: int | None = None,
        acl_roles: frozenset[str] | None = None,
    ) -> ImageAssetRef:
        """Pre-annotate & index a high-frequency official/step diagram into the hot tier (0 live VLM at query time)."""
        cleaned, _ = strip_document_metadata(data, filename=filename)
        roles = acl_roles if acl_roles is not None else frozenset({"public"})
        digest = sha256(cleaned).hexdigest()[:12]
        ext = Path(filename).suffix.lower() or ".png"
        asset_id = f"hot_{doc_id}_{digest}{ext}"
        asset_uri, image_url = await self._media_store.put_asset(
            ctx.tenant_id,
            asset_id,
            cleaned,
            mime_type=mime_type,
            metadata={"doc_id": doc_id, "tier": "hot_curated"},
        )
        text_vec = (await self._text_embedding.embed([caption], role="document"))[0]
        modal_vec: list[float] | None = None
        if self._multimodal_embedding is not None:
            modal_vec = (await self._multimodal_embedding.embed_image([cleaned]))[0]

        ref = ImageAssetRef(
            asset_id=asset_id,
            asset_uri=asset_uri,
            image_url=image_url,
            mime_type=mime_type,
            page_no=page_no,
            caption=caption,
            tier="hot_curated",
        )
        self._records[(ctx.tenant_id, asset_id)] = _IndexedImageRecord(
            tenant_id=ctx.tenant_id,
            doc_id=doc_id,
            title=title,
            acl_roles=roles,
            asset=ref,
            caption=caption,
            text_embedding=text_vec,
            modal_embedding=modal_vec,
        )
        return ref

    async def register_long_tail_image(
        self,
        ctx: RequestContext,
        *,
        doc_id: str,
        title: str,
        filename: str,
        data: bytes,
        caption: str = "",
        mime_type: str = "image/png",
        page_no: int | None = None,
        acl_roles: frozenset[str] | None = None,
    ) -> ImageAssetRef:
        """Store a long-tail image in the cold tier (optionally indexed via Route-2 cross-modal vector or lazy VLM)."""
        cleaned, _ = strip_document_metadata(data, filename=filename)
        roles = acl_roles if acl_roles is not None else frozenset({"public"})
        digest = sha256(cleaned).hexdigest()[:12]
        ext = Path(filename).suffix.lower() or ".png"
        asset_id = f"cold_{doc_id}_{digest}{ext}"
        asset_uri, image_url = await self._media_store.put_asset(
            ctx.tenant_id,
            asset_id,
            cleaned,
            mime_type=mime_type,
            metadata={"doc_id": doc_id, "tier": "long_tail"},
        )
        text_vec = (await self._text_embedding.embed([caption], role="document"))[0] if caption.strip() else None
        modal_vec: list[float] | None = None
        if self._multimodal_embedding is not None:
            modal_vec = (await self._multimodal_embedding.embed_image([cleaned]))[0]

        ref = ImageAssetRef(
            asset_id=asset_id,
            asset_uri=asset_uri,
            image_url=image_url,
            mime_type=mime_type,
            page_no=page_no,
            caption=caption,
            tier="long_tail",
        )
        self._records[(ctx.tenant_id, asset_id)] = _IndexedImageRecord(
            tenant_id=ctx.tenant_id,
            doc_id=doc_id,
            title=title,
            acl_roles=roles,
            asset=ref,
            caption=caption,
            text_embedding=text_vec,
            modal_embedding=modal_vec,
        )
        return ref

    async def index_document(
        self,
        ctx: RequestContext,
        doc: Document,
        chunks: list[Chunk],
    ) -> None:
        del ctx, doc, chunks
        return None

    def _record_to_evidence(self, rec: _IndexedImageRecord, score: float) -> RetrievedEvidence:
        clamped = round(max(0.0, min(1.0, score)), 6)
        ch = Chunk(
            chunk_id=f"img::{rec.asset.asset_id}",
            doc_id=rec.doc_id,
            tenant_id=rec.tenant_id,
            title=rec.title,
            section_path=f"ImageLibrary › {rec.asset.tier} › {rec.title}",
            content=f"[图片 {rec.asset.asset_id}] {rec.caption}",
            index_text=rec.caption,
            start_line=1,
            end_line=1,
            page_no=rec.asset.page_no,
            acl_roles=rec.acl_roles,
            metadata={
                "category": "diagram",
                "tier": rec.asset.tier,
                "pre_boost_score": clamped,
                "images": [rec.asset.model_dump(mode="json")],
            },
        )
        return RetrievedEvidence(chunk=ch, score=clamped, source_engine=self.engine_name)

    def _authorized_records(self, ctx: RequestContext, *, tier: str | None = None) -> list[_IndexedImageRecord]:
        out: list[_IndexedImageRecord] = []
        for rec in self._records.values():
            if rec.tenant_id != ctx.tenant_id:
                continue
            if not ctx.can_access_roles(rec.acl_roles):
                continue
            if tier is not None and rec.asset.tier != tier:
                continue
            out.append(rec)
        return out

    async def search_by_image(
        self,
        ctx: RequestContext,
        query_image: bytes,
        *,
        top_k: int = 5,
    ) -> list[RetrievedEvidence]:
        """Route-2 image-to-image retrieval backed by `MultimodalEmbeddingProvider` (CLIP/SigLIP/GME)."""
        if self._multimodal_embedding is None:
            raise ValueError("MULTIMODAL_EMBEDDING_UNAVAILABLE: MultimodalEmbeddingProvider is required for search_by_image.")
        q_vec = (await self._multimodal_embedding.embed_image([query_image]))[0]
        scored: list[tuple[float, _IndexedImageRecord]] = []
        for rec in self._authorized_records(ctx):
            if rec.modal_embedding is not None:
                scored.append((_cosine_similarity(q_vec, rec.modal_embedding), rec))
        scored.sort(key=lambda item: item[0], reverse=True)
        return [self._record_to_evidence(rec, score) for score, rec in scored[:top_k] if score > 0.0]

    async def retrieve(
        self,
        ctx: RequestContext,
        query: str,
        *,
        top_k: int = 6,
    ) -> list[RetrievedEvidence]:
        """Tiered retrieval: millisecond hot-curated search first; escalate to cold long-tail only if needed."""
        q_text_vec = (await self._text_embedding.embed([query], role="query"))[0]
        q_modal_vec: list[float] | None = None
        if self._multimodal_embedding is not None:
            q_modal_vec = (await self._multimodal_embedding.embed_text([query]))[0]

        def _score_rec(rec: _IndexedImageRecord) -> float:
            best = 0.0
            if rec.text_embedding is not None:
                best = max(best, _cosine_similarity(q_text_vec, rec.text_embedding))
            if q_modal_vec is not None and rec.modal_embedding is not None:
                best = max(best, _cosine_similarity(q_modal_vec, rec.modal_embedding))
            return best

        # Stage 1: Hot curated diagrams (millisecond hit, 0 live VLM calls)
        hot_scored = sorted(
            ((_score_rec(r), r) for r in self._authorized_records(ctx, tier="hot_curated")),
            key=lambda x: x[0],
            reverse=True,
        )
        strong_hot = [(s, r) for s, r in hot_scored if s >= self._hot_hit_threshold]
        if strong_hot:
            return [self._record_to_evidence(r, s) for s, r in strong_hot[:top_k]]

        # Stage 2: Cold long-tail images (lazy VLM captioning on unannotated assets if configured)
        cold_records = self._authorized_records(ctx, tier="long_tail")
        if self._live_vlm_describer is not None:
            for rec in cold_records:
                if not rec.caption.strip():
                    stored = await self._media_store.get_asset(ctx.tenant_id, rec.asset.asset_id)
                    if stored is not None:
                        raw_bytes, _mime = stored
                        self.live_vlm_calls += 1
                        desc = (
                            await self._live_vlm_describer(raw_bytes, rec.asset.asset_id, rec.asset.page_no)
                        ).strip()
                        if desc:
                            rec.caption = desc
                            rec.asset = rec.asset.model_copy(update={"caption": desc})
                            rec.text_embedding = (
                                await self._text_embedding.embed([desc], role="document")
                            )[0]

        all_scored = sorted(
            ((_score_rec(r), r) for r in [*self._authorized_records(ctx, tier="hot_curated"), *cold_records]),
            key=lambda x: x[0],
            reverse=True,
        )
        return [self._record_to_evidence(r, s) for s, r in all_scored[:top_k] if s > 0.0]
