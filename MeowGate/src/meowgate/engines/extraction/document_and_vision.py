"""Engine 1A: Deterministic-first document routing, Path A absolute-pixel crop, EXIF/PDF strip & invoice math."""

from __future__ import annotations

import contextlib
import math
import re
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from meowgate.domain.errors import PolicyDeniedError, TerminalBusinessError

ExtractionTier = Literal["flash_text", "basic_table_ocr", "vlm_crop", "vlm_full_page"]

_SOFT_BLOCK_PATTERNS = (
    re.compile(r"\bcaptcha\b", re.IGNORECASE),
    re.compile(r"\bcloudflare\b", re.IGNORECASE),
    re.compile(r"\baccess\s+denied\b", re.IGNORECASE),
    re.compile(r"\bverify\s+you\s+are\s+human\b", re.IGNORECASE),
    re.compile(r"\b403\s+forbidden\b", re.IGNORECASE),
)

_PDF_META_KEY_RE = re.compile(rb"/(Author|Creator|Producer|Subject|Keywords|Title)\s*(?:\((?:\\.|[^\\()])*\)|<[0-9A-Fa-f\s]*>)")
_PDF_XMP_RE = re.compile(rb"<x:xmpmeta\b[^>]*>.*?</x:xmpmeta>", re.DOTALL | re.IGNORECASE)
_PDF_ANNOT_RE = re.compile(rb"/Annots\s*\[[^\]]*\]")


def normalize_mime_type(mime_type: str) -> str:
    """Strip MIME parameters (e.g. `; charset=binary`) and lowercase."""
    return mime_type.split(";", 1)[0].strip().lower()


def is_real_success(text: str) -> tuple[bool, str]:
    """Content-level soft-block scanner (NEVER blindly trust HTTP 200 or COMPLETED)."""
    stripped = text.strip()
    if not stripped:
        return False, "empty_payload"
    for pat in _SOFT_BLOCK_PATTERNS:
        m = pat.search(stripped)
        if m is not None:
            return False, f"soft_block_matched:{m.group(0).lower()}"
    return True, "ok"


@dataclass(frozen=True, slots=True)
class PageProbeResult:
    page_index: int
    tier: ExtractionTier
    text_chars: int
    image_area_ratio: float
    has_merged_financial_table: bool
    reason: str


class MimeAndPageCostRouter:
    """Deterministic MIME + page text/image probe skipping OCR/VLM on clean digital pages (~90% savings)."""

    def route_document(
        self,
        *,
        mime_type: str,
        page_probes: list[tuple[int, float, bool]] | None = None,
    ) -> list[PageProbeResult]:
        """page_probes entries: (text_chars, image_area_ratio, has_merged_financial_table)."""
        low = normalize_mime_type(mime_type)
        if low in ("text/plain", "text/markdown", "text/csv", "application/json"):
            return [PageProbeResult(0, "flash_text", 1, 0.0, False, "native_text_mime")]
        if low.startswith("image/"):
            return [PageProbeResult(0, "vlm_crop", 0, 1.0, False, "raw_image_mime")]

        results: list[PageProbeResult] = []
        for idx, (chars, img_ratio, merged_tbl) in enumerate(page_probes or [(500, 0.05, False)]):
            if merged_tbl:
                results.append(
                    PageProbeResult(idx, "vlm_full_page", chars, img_ratio, True, "cross_col_merged_table_png")
                )
            elif chars >= 80 and img_ratio < 0.35:
                results.append(PageProbeResult(idx, "flash_text", chars, img_ratio, False, "digital_pdf_skip_ocr"))
            elif chars >= 20 and img_ratio < 0.70:
                results.append(PageProbeResult(idx, "basic_table_ocr", chars, img_ratio, False, "hybrid_local_ocr"))
            else:
                results.append(PageProbeResult(idx, "vlm_crop", chars, img_ratio, False, "scanned_sparse_vlm_crop"))
        return results


def estimate_vit_tokens(width: int, height: int, *, patch_size: int = 28) -> int:
    """Claude/ViT patch token math: ceil(W/P) * ceil(H/P) (attention compute scales O((HW)^2/P^4))."""
    if width <= 0 or height <= 0 or patch_size <= 0:
        raise ValueError("width, height, and patch_size must be positive")
    return math.ceil(width / patch_size) * math.ceil(height / patch_size)


def compute_server_resized_size(
    width: int,
    height: int,
    *,
    max_edge: int = 1568,
    max_tokens: int = 1568,
    patch_size: int = 28,
) -> tuple[int, int]:
    """Exact client-side pre-resize binary search matching server limits 1:1 to prevent coordinate drift."""
    if width <= 0 or height <= 0:
        raise ValueError("Image dimensions must be positive")
    if max(width, height) <= max_edge and estimate_vit_tokens(width, height, patch_size=patch_size) <= max_tokens:
        return (width, height)

    lo = 0.01
    hi = min(1.0, max_edge / max(width, height))
    best = (max(1, int(width * lo)), max(1, int(height * lo)))
    for _ in range(30):
        mid = (lo + hi) / 2.0
        w = max(1, int(round(width * mid)))
        h = max(1, int(round(height * mid)))
        if max(w, h) <= max_edge and estimate_vit_tokens(w, h, patch_size=patch_size) <= max_tokens:
            best = (w, h)
            lo = mid
        else:
            hi = mid
    return best


def map_crop_to_original(
    *,
    crop_box_abs: tuple[int | float, int | float, int | float, int | float],
    resized_dims: tuple[int, int],
    original_dims: tuple[int, int],
) -> tuple[int, int, int, int]:
    """Maps Path-A absolute pixel crop coords back to original HD image.

    HARD INVARIANT: REJECTS 0-1 normalized float coords to prevent silent visual grounding drift!
    """
    x1, y1, x2, y2 = crop_box_abs
    if any(isinstance(v, bool) for v in crop_box_abs):
        raise TerminalBusinessError("Crop coordinates cannot be booleans.", error_code="INVALID_CROP_COORDS")
    if any(not math.isfinite(float(v)) for v in crop_box_abs):
        raise TerminalBusinessError("Crop coordinates must be finite numbers.", error_code="INVALID_CROP_COORDS")
    if all(isinstance(v, float) and 0.0 <= v <= 1.0 for v in crop_box_abs) and (x2 <= 1.0 and y2 <= 1.0):
        raise TerminalBusinessError(
            "Normalized [0,1] float crop coordinates are FORBIDDEN; use absolute pixels aligned to resized_dims.",
            error_code="NORMALIZED_COORDS_FORBIDDEN",
        )
    if x2 <= x1 or y2 <= y1:
        raise TerminalBusinessError("Crop box must satisfy x2 > x1 and y2 > y1.", error_code="INVALID_CROP_BOX")

    rw, rh = resized_dims
    ow, oh = original_dims
    if rw <= 0 or rh <= 0 or ow <= 0 or oh <= 0:
        raise TerminalBusinessError("Image dimensions must be strictly positive.", error_code="INVALID_IMAGE_DIMS")
    sx = ow / rw
    sy = oh / rh
    ox1 = max(0, min(ow - 1, int(round(x1 * sx))))
    oy1 = max(0, min(oh - 1, int(round(y1 * sy))))
    ox2 = max(ox1 + 1, min(ow, int(round(x2 * sx))))
    oy2 = max(oy1 + 1, min(oh, int(round(y2 * sy))))
    return (ox1, oy1, ox2, oy2)


def inject_vlm_placeholder_text(user_text: str) -> str:
    """Prevents OpenAI-compatible VLM endpoints returning HTTP 400 on pure-image empty user text."""
    return user_text if user_text.strip() else "Inspect the attached image and return the requested structured output."


def strip_jpeg_exif_and_comments(raw: bytes) -> tuple[bytes, int]:
    """Deterministic binary JPEG APP1(EXIF/XMP)/APP13(IPTC)/COM stripper (fail-closed on malformed segments)."""
    if len(raw) < 4 or raw[:2] != b"\xff\xd8":
        return raw, 0
    out = bytearray(b"\xff\xd8")
    idx = 2
    stripped = 0
    n = len(raw)
    while idx < n:
        if raw[idx] != 0xFF:
            raise PolicyDeniedError(
                "Malformed JPEG byte stream (expected 0xFF marker); refusing unstripped egress.",
                rule_id="MALFORMED_JPEG_EGRESS_BLOCK",
            )
        while idx < n and raw[idx] == 0xFF:
            idx += 1
        if idx >= n:
            raise PolicyDeniedError(
                "Truncated JPEG marker; refusing unstripped egress.",
                rule_id="MALFORMED_JPEG_EGRESS_BLOCK",
            )
        marker = raw[idx]
        idx += 1
        if marker == 0xD9:  # EOI
            out.extend(b"\xff\xd9")
            break
        if marker == 0xDA:  # SOS -> copy rest verbatim
            out.extend(b"\xff\xda")
            out.extend(raw[idx:])
            break
        # Standalone markers without length field (TEM 0x01, RST0..RST7 0xD0..0xD7)
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            out.append(0xFF)
            out.append(marker)
            continue
        if idx + 2 > n:
            raise PolicyDeniedError(
                "Truncated JPEG segment length; refusing unstripped egress.",
                rule_id="MALFORMED_JPEG_EGRESS_BLOCK",
            )
        seg_len = int.from_bytes(raw[idx : idx + 2], "big")
        if seg_len < 2 or idx + seg_len > n:
            raise PolicyDeniedError(
                f"Invalid JPEG segment length {seg_len}; refusing unstripped egress.",
                rule_id="MALFORMED_JPEG_EGRESS_BLOCK",
            )
        seg_end = idx + seg_len
        if marker in (0xE1, 0xED, 0xFE):  # APP1 EXIF/XMP, APP13 IPTC, COM comment
            stripped += 1
        else:
            out.append(0xFF)
            out.append(marker)
            out.extend(raw[idx:seg_end])
        idx = seg_end
    return bytes(out), stripped


def _strip_balanced_pdf_meta(raw: bytes) -> tuple[bytes, int]:
    """Strip PDF metadata keys with balanced/escaped parentheses or hex strings."""
    keys = (b"/Author", b"/Creator", b"/Producer", b"/Subject", b"/Keywords", b"/Title")
    out = bytearray()
    idx = 0
    n = len(raw)
    count = 0
    while idx < n:
        matched_key: bytes | None = None
        if raw[idx : idx + 1] == b"/":
            for k in keys:
                if raw.startswith(k, idx):
                    after = idx + len(k)
                    if after < n and raw[after : after + 1] in (b" ", b"\t", b"\r", b"\n", b"(", b"<"):
                        matched_key = k
                        break
        if matched_key is None:
            out.append(raw[idx])
            idx += 1
            continue
        j = idx + len(matched_key)
        while j < n and raw[j : j + 1] in (b" ", b"\t", b"\r", b"\n"):
            j += 1
        if j < n and raw[j : j + 1] == b"(":
            depth = 1
            j += 1
            while j < n and depth > 0:
                b_ch = raw[j : j + 1]
                if b_ch == b"\\" and j + 1 < n:
                    j += 2
                    continue
                if b_ch == b"(":
                    depth += 1
                elif b_ch == b")":
                    depth -= 1
                j += 1
            out.extend(matched_key + b"()")
            count += 1
            idx = j
        elif j < n and raw[j : j + 1] == b"<" and raw[j : j + 2] != b"<<":
            end_hex = raw.find(b">", j + 1)
            if end_hex != -1:
                out.extend(matched_key + b"()")
                count += 1
                idx = end_hex + 1
            else:
                out.append(raw[idx])
                idx += 1
        else:
            out.append(raw[idx])
            idx += 1
    return bytes(out), count


def strip_pdf_metadata_annotations(raw: bytes) -> tuple[bytes, int]:
    """Strips plaintext/hex/nested-paren PDF metadata, XMP streams, and /Annots before cloud upload."""
    if not raw.startswith(b"%PDF"):
        return raw, 0
    cleaned, count = _strip_balanced_pdf_meta(raw)
    cleaned2, xmp_n = _PDF_XMP_RE.subn(b"", cleaned)
    cleaned3, ann_n = _PDF_ANNOT_RE.subn(b"/Annots []", cleaned2)
    return cleaned3, count + xmp_n + ann_n


def strip_egress_file_metadata(*, mime_type: str, raw: bytes) -> tuple[bytes, int]:
    """Mandatory egress metadata scrubber blocking EXIF GPS, PDF comments, and DICOM PII headers."""
    low = normalize_mime_type(mime_type)
    # Magic-byte sniffing prevents MIME-parameter or spoofing bypasses!
    is_dicom_magic = len(raw) >= 132 and raw[128:132] == b"DICM"
    if low == "application/dicom" or is_dicom_magic:
        raise PolicyDeniedError(
            "Raw DICOM headers contain protected patient PII; convert to stripped bitmap first.",
            rule_id="DICOM_EGRESS_BLOCK",
        )
    if low in ("image/jpeg", "image/jpg") or raw[:2] == b"\xff\xd8":
        return strip_jpeg_exif_and_comments(raw)
    if low == "application/pdf" or raw.startswith(b"%PDF"):
        return strip_pdf_metadata_annotations(raw)
    return raw, 0


class InvoiceLineItem(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    sku: str
    description: str
    quantity: int
    unit_price: Decimal
    subtotal: Decimal


class ParsedInvoiceRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    invoice_id: str | None = None
    vendor_name: str | None = None
    buyer_name: str | None = None
    currency: str = "CNY"
    lines: tuple[InvoiceLineItem, ...] = ()
    net_amount: Decimal | None = None
    tax_rate: Decimal | None = None
    tax_amount: Decimal | None = None
    gross_amount: Decimal | None = None
    payment_terms_days: int | None = None
    contract_clauses: tuple[str, ...] = ()


_KV_PATTERNS: dict[str, re.Pattern[str]] = {
    "invoice_id": re.compile(r"(?:发票号|Invoice\s*ID|合同编号)\s*[:：]\s*([A-Za-z0-9_-]+)", re.IGNORECASE),
    "vendor_name": re.compile(r"(?:卖方|供应商|Vendor)\s*[:：]\s*([^\n]+)", re.IGNORECASE),
    "buyer_name": re.compile(r"(?:买方|采购方|Buyer)\s*[:：]\s*([^\n]+)", re.IGNORECASE),
    "tax_rate": re.compile(r"(?:税率|Tax\s*Rate)\s*[:：]\s*([0-9.]+)\s*%?", re.IGNORECASE),
    "tax_amount": re.compile(r"(?:税额|Tax\s*Amount)\s*[:：]\s*[¥$]?\s*([0-9.,]+)", re.IGNORECASE),
    "net_amount": re.compile(r"(?:不含税合计|未税金额|Net\s*Amount)\s*[:：]\s*[¥$]?\s*([0-9.,]+)", re.IGNORECASE),
    "gross_amount": re.compile(r"(?:价税合计|总金额|Gross\s*Amount)\s*[:：]\s*[¥$]?\s*([0-9.,]+)", re.IGNORECASE),
    "payment_terms_days": re.compile(r"(?:账期|付款周期|Payment\s*Terms)\s*[:：]\s*(\d+)\s*(?:天|days?)?", re.IGNORECASE),
}
_TABLE_LINE_RE = re.compile(
    r"^\|\s*([A-Za-z0-9_-]+)\s*\|\s*([^|]+?)\s*\|\s*(\d+)\s*\|\s*([0-9.,]+)\s*\|\s*([0-9.,]+)\s*\|$"
)


def _to_dec(raw: str) -> Decimal:
    return Decimal(raw.replace(",", "").strip())


class DeterministicInvoiceTableParser:
    """0-LLM deterministic extractor + exact Decimal arithmetic reconciliation (Neuro-Symbolic Track 1)."""

    def parse_text(self, text: str) -> tuple[ParsedInvoiceRecord, list[str]]:
        ok, soft_reason = is_real_success(text)
        if not ok:
            return ParsedInvoiceRecord(), [f"SOFT_BLOCK:{soft_reason}"]

        extracted: dict[str, Any] = {}
        for field_name, pat in _KV_PATTERNS.items():
            m = pat.search(text)
            if m is not None:
                val = m.group(1).strip()
                if field_name in ("tax_amount", "net_amount", "gross_amount"):
                    with contextlib.suppress(InvalidOperation):
                        extracted[field_name] = _to_dec(val)
                elif field_name == "tax_rate":
                    with contextlib.suppress(InvalidOperation):
                        d = _to_dec(val)
                        extracted[field_name] = d / Decimal("100") if d > Decimal("1") else d
                elif field_name == "payment_terms_days":
                    extracted[field_name] = int(val)
                else:
                    extracted[field_name] = val

        lines: list[InvoiceLineItem] = []
        parse_errors: list[str] = []
        for raw_line in text.splitlines():
            m = _TABLE_LINE_RE.match(raw_line.strip())
            if m is not None:
                try:
                    up = _to_dec(m.group(4))
                    sub = _to_dec(m.group(5))
                    if not (up.is_finite() and sub.is_finite()):
                        raise InvalidOperation("Non-finite table numeric value")
                except InvalidOperation:
                    parse_errors.append(f"MALFORMED_TABLE_NUMBER[{m.group(1).strip()}]")
                    continue
                lines.append(
                    InvoiceLineItem(
                        sku=m.group(1).strip(),
                        description=m.group(2).strip(),
                        quantity=int(m.group(3)),
                        unit_price=up,
                        subtotal=sub,
                    )
                )

        clauses = tuple(
            ln.strip()
            for ln in text.splitlines()
            if any(k in ln for k in ("违约", "质保", "验收", "自动续约", "无限责任", "penalty", "warranty"))
        )
        rec = ParsedInvoiceRecord(
            invoice_id=extracted.get("invoice_id"),
            vendor_name=extracted.get("vendor_name"),
            buyer_name=extracted.get("buyer_name"),
            lines=tuple(lines),
            net_amount=extracted.get("net_amount"),
            tax_rate=extracted.get("tax_rate"),
            tax_amount=extracted.get("tax_amount"),
            gross_amount=extracted.get("gross_amount"),
            payment_terms_days=extracted.get("payment_terms_days"),
            contract_clauses=clauses,
        )
        errors = parse_errors + self.verify_arithmetic(rec)
        return rec, errors

    @staticmethod
    def verify_arithmetic(rec: ParsedInvoiceRecord) -> list[str]:
        """Track-1 deterministic math check: unit_price * qty == subtotal and net + tax == gross."""
        errors: list[str] = []
        line_sum = Decimal("0")
        for idx, ln in enumerate(rec.lines):
            expected = (ln.unit_price * Decimal(ln.quantity)).quantize(Decimal("0.01"))
            if abs(expected - ln.subtotal) > Decimal("0.01"):
                errors.append(
                    f"LINE_MATH_MISMATCH[{idx}:{ln.sku}]: {ln.unit_price} * {ln.quantity} = {expected} != {ln.subtotal}"
                )
            line_sum += ln.subtotal
        if rec.lines and rec.net_amount is not None and abs(line_sum - rec.net_amount) > Decimal("0.01"):
            errors.append(f"NET_SUM_MISMATCH: sum(lines)={line_sum} != net_amount={rec.net_amount}")
        if rec.net_amount is not None and rec.tax_amount is not None and rec.gross_amount is not None:
            expected_gross = (rec.net_amount + rec.tax_amount).quantize(Decimal("0.01"))
            if abs(expected_gross - rec.gross_amount) > Decimal("0.01"):
                errors.append(
                    f"GROSS_MATH_MISMATCH: net({rec.net_amount}) + tax({rec.tax_amount}) = {expected_gross} != gross({rec.gross_amount})"
                )
        return errors
