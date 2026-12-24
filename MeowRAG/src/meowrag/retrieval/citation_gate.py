"""Anti-hallucination Verbatim Citation Gate & Egress Exfiltration Guard.

Verifies that:
1. Final output contains no disallowed external Markdown image exfiltration links,
   dangerous URIs (`javascript:`, `data:text/html`), or ungrounded external URLs.
2. Every cited (doc_id, chunk_id) exists in the run's authorized evidence pool.
3. Every cited `verbatim_quote` matches real text inside that exact chunk (supporting
   session PII placeholder equivalence so `FailClosedPIIProcessor` never breaks valid quotes)
   and meets minimum effective character length against trivial stopword gaming.
4. Verified citations automatically backfill `page_no`, `line_range`, and structured `image_assets`.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable, Sequence
from urllib.parse import urlparse

from meowrag.domain.errors import CitationVerificationError, PromptInjectionBlockedError
from meowrag.domain.models import Citation, ImageAssetRef, RetrievedEvidence

_EXTERNAL_MD_IMAGE_RE = re.compile(
    r"!\[[^\]]*\]\s*(?:\([^)]*\)|\[[^\]]*\])|<\s*(?:img|iframe|svg)\b[^>]*>",
    re.IGNORECASE,
)
_DANGEROUS_URI_RE = re.compile(
    r"(?:javascript\s*:|vbscript\s*:|data\s*:\s*text/html)",
    re.IGNORECASE,
)
_EXTERNAL_MD_LINK_RE = re.compile(
    r"(?<!!)\[[^\]]+\]\(\s*(https?://[^\s)]+)\s*\)",
    re.IGNORECASE,
)
_BARE_URL_RE = re.compile(r"https?://[^\s<>)\"']+", re.IGNORECASE)
_EFFECTIVE_CHARS_RE = re.compile(r"[^\w\u4e00-\u9fff]+")
_NUMBERED_REF_RE = re.compile(r"\[(\d{1,2})\]")


def _normalize_for_match(text: str) -> str:
    """Normalize NFKC fullwidth/halfwidth punctuation and whitespace symmetrically."""
    normalized = unicodedata.normalize("NFKC", text)
    return re.sub(r"\s+", "", normalized).strip().lower()


def _effective_char_count(normalized_text: str) -> int:
    return len(_EFFECTIVE_CHARS_RE.sub("", normalized_text))


def _expand_pii_placeholders(text: str, pii_map: dict[str, str] | None) -> str:
    if not pii_map:
        return text
    expanded = text
    for placeholder, raw_value in pii_map.items():
        if placeholder in expanded:
            expanded = expanded.replace(placeholder, raw_value)
    return expanded


def _extract_grounded_urls(evidence_pool: dict[str, RetrievedEvidence]) -> set[str]:
    urls: set[str] = set()
    for ev in evidence_pool.values():
        for m in _BARE_URL_RE.finditer(ev.chunk.content):
            urls.add(m.group(0).rstrip(".,;:!?"))
        src_url = ev.chunk.metadata.get("source_url")
        if isinstance(src_url, str) and src_url.strip():
            urls.add(src_url.strip().rstrip(".,;:!?"))
    return urls


def _extract_image_assets(ev: RetrievedEvidence) -> list[ImageAssetRef]:
    raw_images = ev.chunk.metadata.get("images")
    if not isinstance(raw_images, list):
        return []
    assets: list[ImageAssetRef] = []
    for item in raw_images:
        if isinstance(item, ImageAssetRef):
            assets.append(item)
        elif isinstance(item, dict):
            try:
                assets.append(ImageAssetRef.model_validate(item))
            except Exception:  # noqa: BLE001
                continue
    return assets


def resolve_numbered_citations(
    answer: str,
    ordered_evidence: Sequence[RetrievedEvidence],
) -> list[Citation]:
    """Resolve inline `[1][2]` numbered references against an ordered evidence list."""
    if not answer or not ordered_evidence:
        return []
    seen_indices: set[int] = set()
    resolved: list[Citation] = []
    for m in _NUMBERED_REF_RE.finditer(answer):
        idx = int(m.group(1))
        if idx < 1 or idx > len(ordered_evidence) or idx in seen_indices:
            continue
        seen_indices.add(idx)
        ev = ordered_evidence[idx - 1]
        quote = ""
        for raw_line in ev.chunk.content.splitlines():
            line = raw_line.strip()
            if len(line) >= 4 and not line.startswith("#") and not line.startswith("```"):
                quote = line[:120]
                break
        if not quote:
            quote = ev.chunk.content.strip()[:120]
        if len(quote) >= 2:
            resolved.append(
                Citation(
                    doc_id=ev.chunk.doc_id,
                    chunk_id=ev.chunk.chunk_id,
                    verbatim_quote=quote,
                    page_no=ev.chunk.page_no,
                    line_range=f"{ev.chunk.start_line}-{ev.chunk.end_line}",
                    image_assets=_extract_image_assets(ev),
                )
            )
    return resolved


class VerbatimCitationGate:
    """Deterministic post-generation verifier blocking forged citations and data exfiltration."""

    def __init__(
        self,
        *,
        allow_external_markdown_images: bool = False,
        allowed_egress_domains: Iterable[str] = (),
        min_quote_chars: int = 4,
        block_ungrounded_external_links: bool = True,
    ) -> None:
        self._allow_external_markdown_images = allow_external_markdown_images
        self._allowed_egress_domains = frozenset(
            d.strip().lower() for d in allowed_egress_domains if d.strip()
        )
        self._min_quote_chars = max(2, int(min_quote_chars))
        self._block_ungrounded_external_links = block_ungrounded_external_links

    def _check_egress_safety(
        self,
        answer: str,
        evidence_pool: dict[str, RetrievedEvidence],
    ) -> None:
        if not self._allow_external_markdown_images and _EXTERNAL_MD_IMAGE_RE.search(answer):
            raise PromptInjectionBlockedError(
                "Blocked external Markdown image syntax in model output (anti-exfiltration gate)."
            )
        if _DANGEROUS_URI_RE.search(answer):
            raise PromptInjectionBlockedError(
                "Blocked dangerous URI scheme in model output (anti-exfiltration gate)."
            )
        if not self._block_ungrounded_external_links:
            return

        candidate_urls: list[str] = [m.group(1) for m in _EXTERNAL_MD_LINK_RE.finditer(answer)]
        for m in _BARE_URL_RE.finditer(answer):
            url = m.group(0).rstrip(".,;:!?")
            if url not in candidate_urls:
                candidate_urls.append(url)
        if not candidate_urls:
            return

        grounded_urls = _extract_grounded_urls(evidence_pool)
        for raw_url in candidate_urls:
            cleaned = raw_url.rstrip(".,;:!?")
            if cleaned in grounded_urls:
                continue
            host = (urlparse(cleaned).hostname or "").lower()
            if host and host in self._allowed_egress_domains:
                continue
            raise PromptInjectionBlockedError(
                f"Blocked ungrounded external URL {cleaned!r} in model output (anti-exfiltration gate)."
            )

    def verify(
        self,
        *,
        answer: str,
        citations: list[Citation],
        evidence_pool: dict[str, RetrievedEvidence],
        require_citations: bool = True,
        pii_placeholder_map: dict[str, str] | None = None,
    ) -> list[Citation]:
        """Validate egress safety and every citation against the retrieved evidence pool."""
        self._check_egress_safety(answer, evidence_pool)

        if not citations:
            if require_citations and evidence_pool:
                raise CitationVerificationError(
                    "Answer provided without citations despite retrieved evidence.",
                    recoverable_hint=(
                        "Every factual answer must include at least one Citation(doc_id, chunk_id, "
                        "verbatim_quote) copied verbatim from the retrieved evidence."
                    ),
                )
            return []

        verified: list[Citation] = []
        for cit in citations:
            evidence = evidence_pool.get(cit.chunk_id)
            if evidence is None or evidence.chunk.doc_id != cit.doc_id:
                raise CitationVerificationError(
                    f"Forged or unauthorized citation reference: doc_id={cit.doc_id!r}, "
                    f"chunk_id={cit.chunk_id!r} not in retrieved evidence pool.",
                    recoverable_hint=(
                        f"Chunk '{cit.chunk_id}' was not retrieved in this run. "
                        "Cite only exact doc_id and chunk_id returned by kb_search/kb_grep/kb_fetch."
                    ),
                )

            norm_source = _normalize_for_match(evidence.chunk.content)
            norm_quote = _normalize_for_match(cit.verbatim_quote)
            expanded_quote = _expand_pii_placeholders(cit.verbatim_quote, pii_placeholder_map)
            norm_expanded = _normalize_for_match(expanded_quote)

            matched_norm = ""
            if norm_quote and norm_quote in norm_source:
                matched_norm = norm_quote
            elif norm_expanded and norm_expanded in norm_source:
                matched_norm = norm_expanded

            if not matched_norm:
                raise CitationVerificationError(
                    f"Verbatim quote mismatch for chunk '{cit.chunk_id}': "
                    f"quote {cit.verbatim_quote!r} not found in source text.",
                    recoverable_hint=(
                        f"Your quote for '{cit.chunk_id}' does not match the source verbatim. "
                        "Copy an exact substring from the retrieved evidence without altering numbers."
                    ),
                )

            min_required = min(self._min_quote_chars, _effective_char_count(norm_source))
            if _effective_char_count(matched_norm) < min_required:
                raise CitationVerificationError(
                    f"Verbatim quote for chunk '{cit.chunk_id}' is too short "
                    f"({cit.verbatim_quote!r}; minimum {min_required} effective chars).",
                    recoverable_hint=(
                        f"Copy a meaningful verbatim phrase (at least {min_required} characters) "
                        f"from chunk '{cit.chunk_id}'."
                    ),
                )

            # Backfill authoritative provenance metadata (page_no, line_range, structured image_assets)
            updates: dict[str, object] = {}
            if cit.page_no is None and evidence.chunk.page_no is not None:
                updates["page_no"] = evidence.chunk.page_no
            if cit.line_range is None:
                updates["line_range"] = f"{evidence.chunk.start_line}-{evidence.chunk.end_line}"
            if not cit.image_assets:
                assets = _extract_image_assets(evidence)
                if assets:
                    updates["image_assets"] = assets
            verified.append(cit.model_copy(update=updates) if updates else cit)

        return verified
