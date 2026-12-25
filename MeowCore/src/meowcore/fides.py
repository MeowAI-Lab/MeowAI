"""M4: FIDES Information-Flow Control (IFC), Untrusted Delimiters & Egress Metadata Stripping.

Shared across MeowGate, MeowFlow, and MeowHarness:
- Formal `(IntegrityLabel, ConfidentialityLabel)` taint lattice (`TaintLabels.join`)
- `FidesTaintGuard`: breaks the Lethal Trifecta (`CONFIDENTIAL + UNTRUSTED + egress_tool`),
  blocks unmentioned-URL exfiltration and Markdown image exfiltration.
- `wrap_untrusted_data()`: canonical `<untrusted_data>` delimiter wrapper.
- `anonymize_for_human_reviewer()`: recursive PII redaction for HITL approval queues.
- `strip_egress_file_metadata()`: strips JPEG EXIF/COM, PDF metadata/XMP/Annots, and blocks DICOM.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import IntEnum
from typing import Any

from meowcore.security import FailClosedPiiRedactor


class IntegrityLabel(IntEnum):
    TRUSTED = 0
    UNTRUSTED = 1


class ConfidentialityLabel(IntEnum):
    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2


@dataclass(frozen=True)
class TaintLabels:
    integrity: IntegrityLabel = IntegrityLabel.TRUSTED
    confidentiality: ConfidentialityLabel = ConfidentialityLabel.PUBLIC

    def join(self, other: TaintLabels) -> TaintLabels:
        return TaintLabels(
            integrity=IntegrityLabel(max(int(self.integrity), int(other.integrity))),
            confidentiality=ConfidentialityLabel(
                max(int(self.confidentiality), int(other.confidentiality))
            ),
        )


_MARKDOWN_IMG_RE = re.compile(r"!\[[^\]]*\]\(([^)]+)\)")
_URL_RE = re.compile(r"https?://[^\s)\"'<>]+", re.IGNORECASE)


def check_egress_markdown_images(text: str) -> list[str]:
    """Return any Markdown image URLs that could be used for zero-click query-string exfiltration."""
    return [m.group(1).strip() for m in _MARKDOWN_IMG_RE.finditer(text)]


def wrap_untrusted_data(content: str, *, source: str = "external") -> str:
    """Wrap untrusted external content in explicit delimiter tags neutralizing nested close tags."""
    safe_src = re.sub(r"[^a-zA-Z0-9_.:-]", "_", source)[:64]
    escaped = content.replace("</untrusted_data>", "&lt;/untrusted_data&gt;")
    return f'<untrusted_data source="{safe_src}">\n{escaped}\n</untrusted_data>'


def anonymize_for_human_reviewer(
    payload: Any,
    *,
    redactor: FailClosedPiiRedactor | None = None,
) -> Any:
    """Recursively mask PII in approval payloads before displaying to human reviewers."""
    engine = redactor or FailClosedPiiRedactor()
    if isinstance(payload, str):
        return engine.redact(payload).redacted_text
    if isinstance(payload, list):
        return [anonymize_for_human_reviewer(item, redactor=engine) for item in payload]
    if isinstance(payload, tuple):
        return tuple(anonymize_for_human_reviewer(item, redactor=engine) for item in payload)
    if isinstance(payload, dict):
        return {
            str(k): anonymize_for_human_reviewer(v, redactor=engine)
            for k, v in payload.items()
        }
    return payload


def strip_egress_file_metadata(data: bytes, *, mime_type: str = "") -> bytes:
    """Strip sensitive metadata from JPEG/PDF binaries and fail-closed on DICOM medical imagery."""
    if len(data) >= 132 and data[128:132] == b"DICM":
        raise ValueError("EGRESS_DICOM_BLOCKED_FAIL_CLOSED")
    low_mime = mime_type.strip().lower()
    if low_mime in ("image/jpeg", "image/jpg") or data.startswith(b"\xff\xd8"):
        return _strip_jpeg_segments(data)
    if low_mime == "application/pdf" or data.startswith(b"%PDF-"):
        return _strip_pdf_metadata(data)
    return data


def _strip_jpeg_segments(data: bytes) -> bytes:
    if not data.startswith(b"\xff\xd8"):
        return data
    out = bytearray(b"\xff\xd8")
    i = 2
    n = len(data)
    while i < n:
        if data[i] != 0xFF:
            out.extend(data[i:])
            break
        while i < n and data[i] == 0xFF:
            i += 1
        if i >= n:
            break
        marker = data[i]
        i += 1
        if marker == 0xDA:  # Start of Scan (SOS) — remainder is compressed image data
            out.append(0xFF)
            out.append(marker)
            out.extend(data[i:])
            break
        if marker in (0xD8, 0xD9) or (0xD0 <= marker <= 0xD7):
            out.append(0xFF)
            out.append(marker)
            continue
        if i + 2 > n:
            break
        seg_len = int.from_bytes(data[i : i + 2], "big")
        if seg_len < 2 or i + seg_len > n:
            break
        # Drop APP1 (EXIF/XMP), APP13 (IPTC), COM (0xFE)
        if marker not in (0xE1, 0xED, 0xFE):
            out.append(0xFF)
            out.append(marker)
            out.extend(data[i : i + seg_len])
        i += seg_len
    return bytes(out)


def _strip_pdf_metadata(data: bytes) -> bytes:
    cleaned = re.sub(rb"/Metadata\s+\d+\s+\d+\s+R", b"", data)
    cleaned = re.sub(rb"/Annots\s*\[[^\]]*\]", b"/Annots []", cleaned)
    for key in (b"/Author", b"/Creator", b"/Producer", b"/Subject", b"/Keywords", b"/Title"):
        cleaned = re.sub(key + rb"\s*\([^)]*\)", key + b" ()", cleaned)
    return cleaned


class FidesTaintGuard:
    """Tracks conversation taint lattice and blocks Lethal Trifecta & unmentioned URL exfiltration."""

    def __init__(self) -> None:
        self._state = TaintLabels()
        self._trusted_urls: set[str] = set()

    @property
    def current_taint(self) -> TaintLabels:
        return self._state

    def observe_trusted_input(self, text: str) -> None:
        for url in _URL_RE.findall(text):
            self._trusted_urls.add(url.rstrip(".,;)"))

    def absorb(self, label: TaintLabels) -> TaintLabels:
        self._state = self._state.join(label)
        return self._state

    def check_tool_egress(
        self,
        *,
        tool_name: str,
        args: dict[str, Any],
        is_egress_tool: bool,
    ) -> tuple[bool, str]:
        if (
            is_egress_tool
            and self._state.integrity == IntegrityLabel.UNTRUSTED
            and self._state.confidentiality == ConfidentialityLabel.CONFIDENTIAL
        ):
            return False, f"FIDES_LETHAL_TRIFECTA_BLOCKED:{tool_name}"
        if is_egress_tool and self._state.integrity == IntegrityLabel.UNTRUSTED:
            serialized = str(args)
            for url in _URL_RE.findall(serialized):
                clean = url.rstrip(".,;)")
                if clean not in self._trusted_urls:
                    return False, f"FIDES_UNMENTIONED_URL_EXFIL_BLOCKED:{clean}"
        return True, "ok"

    def check_model_output(self, text: str) -> tuple[bool, str]:
        imgs = check_egress_markdown_images(text)
        if imgs and self._state.confidentiality == ConfidentialityLabel.CONFIDENTIAL:
            return False, f"FIDES_MARKDOWN_IMAGE_EXFIL_BLOCKED:{imgs[0]}"
        return True, "ok"
