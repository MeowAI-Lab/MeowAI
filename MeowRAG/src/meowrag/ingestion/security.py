"""Ingestion security gates: DNS-Pinning SSRF, Zip-Slip/Bomb, and outbound metadata stripping."""

from __future__ import annotations

import importlib
import io
import re
import socket
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import PurePosixPath

from meowcore.security import (
    SsrfBlockedError,
)
from meowcore.security import (
    is_forbidden_ip as _core_is_forbidden_ip,
)
from meowcore.security import (
    validate_url_ssrf as _core_validate_url_ssrf,
)

from meowrag.domain.errors import MeowRAGError


class IngestionSecurityError(MeowRAGError):
    code = "INGESTION_SECURITY_VIOLATION"

    def __init__(self, message: str) -> None:
        super().__init__(
            message,
            safe_public_message="Uploaded document or URL rejected by ingestion security policy.",
        )


@dataclass(frozen=True, slots=True)
class PinnedURLTarget:
    url: str
    hostname: str
    port: int
    pinned_ip: str


def _is_forbidden_ip(ip_str: str) -> bool:
    bad, _ = _core_is_forbidden_ip(ip_str)
    return bad


def _default_dns_resolver(hostname: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        addr = info[4][0]
        if isinstance(addr, str) and addr not in ips:
            ips.append(addr)
    return ips


def validate_url_ssrf(
    url: str,
    *,
    allowed_hosts: set[str] | None = None,
    resolver: Callable[[str, int], list[str]] = _default_dns_resolver,
) -> PinnedURLTarget:
    """Validate URL against SSRF via unified `meowcore.security.validate_url_ssrf`."""
    try:
        pinned = _core_validate_url_ssrf(url, allowed_hosts=allowed_hosts, resolver=resolver)
    except SsrfBlockedError as exc:
        raise IngestionSecurityError(str(exc)) from exc
    return PinnedURLTarget(
        url=url,
        hostname=pinned.hostname,
        port=pinned.port,
        pinned_ip=pinned.pinned_ip,
    )


def safe_extract_zip_bytes(
    raw_zip: bytes,
    *,
    max_files: int = 100,
    max_total_uncompressed_bytes: int = 20 * 1024 * 1024,
    max_single_file_bytes: int = 5 * 1024 * 1024,
    max_compression_ratio: float = 50.0,
) -> dict[str, bytes]:
    """Extract ZIP in memory with strict Zip-Slip and Zip-Bomb protections."""
    extracted: dict[str, bytes] = {}
    total_bytes = 0

    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_zip))
    except zipfile.BadZipFile as exc:
        raise IngestionSecurityError("Invalid or corrupted ZIP archive.") from exc

    with zf:
        infos = zf.infolist()
        if len(infos) > max_files:
            raise IngestionSecurityError(f"ZIP exceeds maximum file count ({max_files}).")

        for info in infos:
            if info.is_dir():
                continue

            # Zip-Slip path traversal & absolute path check
            if "\\" in info.filename or info.filename.startswith("/"):
                raise IngestionSecurityError(f"Zip-Slip blocked unsafe path: {info.filename!r}")
            posix = PurePosixPath(info.filename)
            if ".." in posix.parts or posix.is_absolute():
                raise IngestionSecurityError(f"Zip-Slip blocked traversal path: {info.filename!r}")

            # Symlink check (Unix mode 0o120000)
            unix_mode = info.external_attr >> 16
            if (unix_mode & 0o170000) == 0o120000:
                raise IngestionSecurityError(f"Symlink entry blocked in ZIP: {info.filename!r}")

            # Declared size & ratio pre-check
            if info.file_size > max_single_file_bytes:
                raise IngestionSecurityError(
                    f"ZIP entry {info.filename!r} exceeds single file limit ({max_single_file_bytes} bytes)."
                )
            if info.compress_size > 0 and (info.file_size / info.compress_size) > max_compression_ratio:
                raise IngestionSecurityError(
                    f"Zip-Bomb detected: abnormal compression ratio on {info.filename!r}."
                )

            # Bounded streaming read (never trust zip header file_size blindly!)
            chunks: list[bytes] = []
            read_so_far = 0
            with zf.open(info, "r") as stream:
                while True:
                    block = stream.read(65536)
                    if not block:
                        break
                    read_so_far += len(block)
                    if read_so_far > max_single_file_bytes:
                        raise IngestionSecurityError(
                            f"Zip-Bomb detected: actual stream exceeds limit for {info.filename!r}."
                        )
                    total_bytes += len(block)
                    if total_bytes > max_total_uncompressed_bytes:
                        raise IngestionSecurityError(
                            f"Zip-Bomb detected: total extracted bytes exceed {max_total_uncompressed_bytes}."
                        )
                    chunks.append(block)

            extracted[str(posix)] = b"".join(chunks)

    return extracted


_SENSITIVE_PDF_META_RE = re.compile(
    rb"/(Author|Creator|Producer|Title|Subject|Keywords)(\s*)(?:(\()((?:\\.|[^()\\])*)(\))|(<)([0-9A-Fa-f\s]*)(>))",
    re.IGNORECASE,
)
_XMP_PACKET_RE = re.compile(rb"<x:xmpmeta\b.*?</x:xmpmeta>", re.IGNORECASE | re.DOTALL)


def _blank_pdf_meta_preserve_len(match: re.Match[bytes]) -> bytes:
    """Blank sensitive PDF metadata values in-place with equal-length bytes so xref offsets stay intact."""
    key = match.group(1)
    ws = match.group(2)
    if match.group(3) is not None:
        inner = match.group(4)
        return b"/" + key + ws + b"(" + (b" " * len(inner)) + b")"
    hex_inner = match.group(7)
    # Replace hex payload with equal-length ASCII space hex pairs ('20') or spaces
    even_len = (len(hex_inner) // 2) * 2
    replacement = (b"20" * (even_len // 2)) + (b" " * (len(hex_inner) - even_len))
    return b"/" + key + ws + b"<" + replacement + b">"


def _blank_xmp_preserve_len(match: re.Match[bytes]) -> bytes:
    return b" " * len(match.group(0))


def strip_document_metadata(raw_bytes: bytes, *, filename: str) -> tuple[bytes, dict[str, bool]]:
    """Strip sensitive author/EXIF/XMP/docProps metadata BEFORE sending files to external VLM/OCR."""
    lower = filename.lower()
    stripped_info = {"stripped": False}

    if lower.endswith(".pdf"):
        cleaned = raw_bytes
        try:
            fitz = importlib.import_module("fitz")

            doc = fitz.open(stream=raw_bytes, filetype="pdf")
            try:
                if doc.metadata or doc.get_xml_metadata():
                    doc.set_metadata({})
                    if hasattr(doc, "del_xml_metadata"):
                        doc.del_xml_metadata()
                    cleaned = bytes(doc.tobytes())
                    stripped_info["stripped"] = True
            finally:
                doc.close()
        except Exception:
            cleaned = _SENSITIVE_PDF_META_RE.sub(_blank_pdf_meta_preserve_len, raw_bytes)
            cleaned = _XMP_PACKET_RE.sub(_blank_xmp_preserve_len, cleaned)
            stripped_info["stripped"] = cleaned != raw_bytes
        return cleaned, stripped_info

    if lower.endswith(".docx"):
        try:
            buf_in = io.BytesIO(raw_bytes)
            buf_out = io.BytesIO()
            removed_any = False
            with zipfile.ZipFile(buf_in, "r") as zin, zipfile.ZipFile(buf_out, "w", zipfile.ZIP_DEFLATED) as zout:
                for info in zin.infolist():
                    norm_name = info.filename.replace("\\", "/").lower()
                    if norm_name.startswith("docprops/") and norm_name.endswith(".xml"):
                        removed_any = True
                        continue
                    zout.writestr(info, zin.read(info.filename))
            if removed_any:
                stripped_info["stripped"] = True
                return buf_out.getvalue(), stripped_info
        except zipfile.BadZipFile:
            pass
        return raw_bytes, stripped_info

    if lower.endswith((".jpg", ".jpeg")) and raw_bytes.startswith(b"\xff\xd8"):
        # Strip APP1 (EXIF / XMP: 0xFFE1) & COM (0xFFFE) JPEG segments safely, handling 0xFF fill bytes
        out = bytearray(b"\xff\xd8")
        idx = 2
        n = len(raw_bytes)
        while idx < n:
            if raw_bytes[idx] != 0xFF:
                out.extend(raw_bytes[idx:])
                break
            marker_start = idx
            while idx < n and raw_bytes[idx] == 0xFF:
                idx += 1
            if idx >= n:
                out.extend(raw_bytes[marker_start:])
                break
            marker = raw_bytes[idx]
            idx += 1
            if marker == 0xDA:  # Start of Scan (image payload)
                out.extend(raw_bytes[marker_start:])
                break
            if marker == 0xD9 or (0xD0 <= marker <= 0xD7) or marker == 0x01:
                out.extend(raw_bytes[marker_start:idx])
                continue
            if idx + 2 > n:
                out.extend(raw_bytes[marker_start:])
                break
            seg_len = int.from_bytes(raw_bytes[idx : idx + 2], "big")
            if seg_len < 2 or idx + seg_len > n:
                out.extend(raw_bytes[marker_start:])
                break
            seg_end = idx + seg_len
            if marker in (0xE1, 0xFE):  # EXIF/XMP or Comment
                stripped_info["stripped"] = True
            else:
                out.extend(b"\xff" + bytes([marker]) + raw_bytes[idx:seg_end])
            idx = seg_end
        return bytes(out), stripped_info

    if lower.endswith((".md", ".txt")):
        text = raw_bytes.decode("utf-8", errors="replace")
        # Remove author/email frontmatter lines if present
        cleaned_text = re.sub(
            r"(?im)^(author|email|creator|internal_reviewer)\s*:.*$",
            "",
            text,
        )
        stripped_info["stripped"] = cleaned_text != text
        return cleaned_text.encode("utf-8"), stripped_info

    return raw_bytes, stripped_info
