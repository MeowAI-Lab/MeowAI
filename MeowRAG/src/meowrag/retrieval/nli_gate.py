"""Post-Citation Lightweight NLI Faithfulness & Entailment Gate (Stage 6B.2).

Complements `VerbatimCitationGate`:
- `VerbatimCitationGate` proves that cited quotes exist verbatim in retrieved chunks.
- `HeuristicNLIGate` (with optional pluggable `NLIEntailmentProvider` for DeBERTa/BGE-NLI)
  verifies that the generated answer itself does NOT contradict or fabricate numbers/codes
  or flip negation polarity relative to the cited evidence.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal, Protocol, runtime_checkable

from meowrag.domain.errors import CitationVerificationError
from meowrag.domain.models import Citation, RetrievedEvidence

NLILabel = Literal["entailed", "neutral", "contradiction"]

_INLINE_CIT_TAG_RE = re.compile(
    r"\[[A-Za-z0-9_.:/-]+#[A-Za-z0-9_.:/-]+\s*:\s*[\"“][^\"”\n]{2,500}[\"”]\]"
    r"|\[[A-Za-z0-9_.:/-]+/[A-Za-z0-9_.:/-]+\]"
    r"|\[\d{1,2}\]"
)
_PII_PLACEHOLDER_RE = re.compile(r"<[A-Z_]+_\d+>")
_LIST_MARKER_RE = re.compile(r"(?:^|\n)\s*\d+[.)、]\s*")
_QUANT_NUM_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(\d+(?:\.\d+)?)\s*(?:年|个月|月|天|日|小时|分钟|秒|元|万|亿|%|％|倍|次|件|台|套|米|厘米|毫米|kg|g|w|kw|v|a|hz|ms|mb|gb|tb|ops|years?|months?|days?|hours?|usd|cny)?(?![A-Za-z0-9_.-])",
    re.IGNORECASE,
)
_EXACT_CODE_RE = re.compile(r"\b(?:[A-Z]{2,}(?:-[A-Z0-9]+)+)\b")

_NEGATION_RE = re.compile(
    r"(?:不支持|不保修|不允许|不可|不能|禁止|严禁|切勿|免责|不予|不含|不包括|无权|不得|"
    r"\b(?:cannot|can't|not\s+supported|not\s+covered|prohibited|forbidden|excluded|does\s+not\s+(?:cover|support|allow))\b)",
    re.IGNORECASE,
)
_STRONG_AFFIRM_RE = re.compile(
    r"(?:免费保修|无条件|全额赔付|完全支持|允许|支持|保修|覆盖|包含|"
    r"\b(?:unconditional|fully\s+covered|supported|allowed|covered|included)\b)",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class NLIVerdict:
    label: NLILabel
    confidence: float
    reason: str = ""


@runtime_checkable
class NLIEntailmentProvider(Protocol):
    """Optional pluggable NLI model (DeBERTa-NLI / BGE-NLI / HTTP entailment verifier)."""

    async def verify_entailment(self, premise: str, hypothesis: str) -> NLIVerdict: ...


def _strip_answer_scaffolding(answer: str) -> str:
    cleaned = _INLINE_CIT_TAG_RE.sub(" ", answer)
    cleaned = _PII_PLACEHOLDER_RE.sub(" ", cleaned)
    cleaned = _LIST_MARKER_RE.sub("\n", cleaned)
    return unicodedata.normalize("NFKC", cleaned).strip()


def _extract_numeric_tokens(text: str) -> set[str]:
    norm = unicodedata.normalize("NFKC", text)
    out: set[str] = set()
    for m in _QUANT_NUM_RE.finditer(norm):
        raw_num = m.group(1)
        # Canonicalize e.g. "5.0" -> "5" while keeping decimals like "3.5"
        if "." in raw_num:
            raw_num = raw_num.rstrip("0").rstrip(".") or "0"
        out.add(raw_num)
    return out


class HeuristicNLIGate:
    """Zero-dependency deterministic faithfulness verifier with optional async NLI provider hook."""

    def __init__(
        self,
        *,
        provider: NLIEntailmentProvider | None = None,
        strict_entailment: bool = False,
        check_numeric_grounding: bool = True,
        check_polarity_flip: bool = True,
    ) -> None:
        self._provider = provider
        self._strict_entailment = strict_entailment
        self._check_numeric_grounding = check_numeric_grounding
        self._check_polarity_flip = check_polarity_flip

    async def verify(
        self,
        *,
        answer: str,
        citations: Sequence[Citation],
        evidence_pool: dict[str, RetrievedEvidence],
        pii_placeholder_map: dict[str, str] | None = None,
    ) -> NLIVerdict:
        if not citations or not evidence_pool:
            return NLIVerdict(label="neutral", confidence=0.5, reason="no_citations_to_check")

        cited_chunks = [
            evidence_pool[c.chunk_id].chunk
            for c in citations
            if c.chunk_id in evidence_pool
        ]
        if not cited_chunks:
            return NLIVerdict(label="contradiction", confidence=0.95, reason="cited_chunks_missing")

        premise_parts = [ch.content for ch in cited_chunks]
        if pii_placeholder_map:
            premise_parts.extend(pii_placeholder_map.keys())
            premise_parts.extend(pii_placeholder_map.values())
        premise = unicodedata.normalize("NFKC", "\n".join(premise_parts))
        clean_answer = _strip_answer_scaffolding(answer)
        if not clean_answer:
            return NLIVerdict(label="entailed", confidence=0.8, reason="empty_assertion_body")

        # 1. Exact code & numeric grounding check (blocks fabricated numbers/years/prices/codes)
        if self._check_numeric_grounding:
            premise_codes = {m.group(0).upper() for m in _EXACT_CODE_RE.finditer(premise)}
            answer_codes = {m.group(0).upper() for m in _EXACT_CODE_RE.finditer(clean_answer)}
            ungrounded_codes = answer_codes - premise_codes
            if ungrounded_codes:
                sample = sorted(ungrounded_codes)[0]
                return NLIVerdict(
                    label="contradiction",
                    confidence=0.94,
                    reason=f"Ungrounded entity/error code {sample!r} not present in cited evidence.",
                )

            premise_nums = _extract_numeric_tokens(premise)
            answer_nums = _extract_numeric_tokens(clean_answer)
            ungrounded_nums = answer_nums - premise_nums
            if ungrounded_nums:
                sample_num = sorted(ungrounded_nums)[0]
                return NLIVerdict(
                    label="contradiction",
                    confidence=0.92,
                    reason=f"Ungrounded numeric value {sample_num!r} not present in cited evidence.",
                )

        # 2. Negation / polarity flip check (blocks affirming prohibited/excluded clauses)
        if self._check_polarity_flip:
            premise_has_neg = bool(_NEGATION_RE.search(premise))
            answer_has_neg = bool(_NEGATION_RE.search(clean_answer))
            if premise_has_neg and not answer_has_neg and _STRONG_AFFIRM_RE.search(clean_answer):
                return NLIVerdict(
                    label="contradiction",
                    confidence=0.88,
                    reason="Polarity flip: answer affirms a condition negated/prohibited by cited evidence.",
                )
            if answer_has_neg and not premise_has_neg and _STRONG_AFFIRM_RE.search(premise):
                return NLIVerdict(
                    label="contradiction",
                    confidence=0.86,
                    reason="Polarity flip: answer negates a condition affirmed by cited evidence.",
                )

        # 3. Optional external/local async NLI entailment provider
        if self._provider is not None:
            return await self._provider.verify_entailment(premise, clean_answer)

        return NLIVerdict(
            label="entailed",
            confidence=0.85,
            reason="numeric_and_polarity_faithfulness_verified",
        )

    async def assert_faithful(
        self,
        *,
        answer: str,
        citations: Sequence[Citation],
        evidence_pool: dict[str, RetrievedEvidence],
        pii_placeholder_map: dict[str, str] | None = None,
    ) -> NLIVerdict:
        verdict = await self.verify(
            answer=answer,
            citations=citations,
            evidence_pool=evidence_pool,
            pii_placeholder_map=pii_placeholder_map,
        )
        failed = verdict.label == "contradiction" or (
            self._strict_entailment and verdict.label != "entailed"
        )
        if failed:
            err = CitationVerificationError(
                f"NLI faithfulness verification failed ({verdict.label}): {verdict.reason}",
                recoverable_hint=(
                    "Your answer contradicts or introduces ungrounded numbers/polarity beyond the cited "
                    "evidence. State only facts strictly entailed by the verbatim source text."
                ),
            )
            err.code = "NLI_ENTAILMENT_FAILED"
            raise err
        return verdict
