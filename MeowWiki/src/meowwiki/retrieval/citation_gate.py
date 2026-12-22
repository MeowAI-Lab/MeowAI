"""Anti-hallucination Verbatim Citation Gate & Egress Exfiltration Guard.

Verifies that:
1. Every cited (doc_id, chunk_id) exists in the run's authorized evidence pool.
2. Every cited `verbatim_quote` matches real text inside that exact chunk.
3. Final output contains no disallowed external Markdown image exfiltration links.
"""

from __future__ import annotations

import re
import unicodedata

from meowwiki.domain.errors import CitationVerificationError, PromptInjectionBlockedError
from meowwiki.domain.models import Citation, RetrievedEvidence

_EXTERNAL_MD_IMAGE_RE = re.compile(
    r"!\[[^\]]*\]\s*(?:\([^)]*\)|\[[^\]]*\])|<\s*(?:img|iframe|svg)\b[^>]*>",
    re.IGNORECASE,
)


def _normalize_for_match(text: str) -> str:
    """Normalize NFKC fullwidth/halfwidth punctuation and whitespace symmetrically."""
    normalized = unicodedata.normalize("NFKC", text)
    return re.sub(r"\s+", "", normalized).strip().lower()


class VerbatimCitationGate:
    """Deterministic post-generation verifier blocking forged citations and image exfiltration."""

    def __init__(self, *, allow_external_markdown_images: bool = False) -> None:
        self._allow_external_markdown_images = allow_external_markdown_images

    def verify(
        self,
        *,
        answer: str,
        citations: list[Citation],
        evidence_pool: dict[str, RetrievedEvidence],
        require_citations: bool = True,
    ) -> list[Citation]:
        """Validate egress safety and every citation against the retrieved evidence pool."""
        if not self._allow_external_markdown_images and _EXTERNAL_MD_IMAGE_RE.search(answer):
            raise PromptInjectionBlockedError(
                "Blocked external Markdown image syntax in model output (anti-exfiltration gate)."
            )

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

            norm_quote = _normalize_for_match(cit.verbatim_quote)
            norm_source = _normalize_for_match(evidence.chunk.content)
            if not norm_quote or norm_quote not in norm_source:
                raise CitationVerificationError(
                    f"Verbatim quote mismatch for chunk '{cit.chunk_id}': "
                    f"quote {cit.verbatim_quote!r} not found in source text.",
                    recoverable_hint=(
                        f"Your quote for '{cit.chunk_id}' does not match the source verbatim. "
                        "Copy an exact substring from the retrieved evidence without altering numbers."
                    ),
                )
            verified.append(cit)

        return verified
