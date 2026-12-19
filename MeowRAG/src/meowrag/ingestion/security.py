"""Ingestion security gates: DNS-Pinning SSRF, Zip-Slip/Bomb, and outbound metadata stripping."""

from __future__ import annotations

import io
import ipaddress
import re
import socket
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import PurePosixPath
from urllib.parse import urlparse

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
    ip = ipaddress.ip_address(ip_str)
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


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
    """Validate URL against SSRF and return DNS-pinned public IP.

    Blocks non-http(s) schemes, embedded credentials, private/loopback/link-local
    (e.g. 169.254.169.254 metadata) IPv4/IPv6 addresses, and DNS-rebinding drift
    by requiring downstream HTTP clients to connect directly to `pinned_ip`.
    """
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise IngestionSecurityError(f"Unsupported URL scheme: {parsed.scheme!r}")
    if parsed.username or parsed.password:
        raise IngestionSecurityError("Credentials in URL are forbidden.")
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise IngestionSecurityError("URL hostname is empty.")
    if allowed_hosts is not None and hostname not in allowed_hosts:
        raise IngestionSecurityError(f"Hostname {hostname!r} not in SSRF allowlist.")

    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    # Check literal IP first
    try:
        ipaddress.ip_address(hostname)
        resolved_ips = [hostname]
    except ValueError:
        try:
            resolved_ips = resolver(hostname, port)
        except Exception as exc:
            raise IngestionSecurityError(f"DNS resolution failed for {hostname!r}.") from exc

    if not resolved_ips:
        raise IngestionSecurityError(f"No IP addresses resolved for {hostname!r}.")

    for ip_str in resolved_ips:
        if _is_forbidden_ip(ip_str):
            raise IngestionSecurityError(f"SSRF blocked: {hostname!r} resolves to forbidden IP {ip_str}.")

    return PinnedURLTarget(url=url, hostname=hostname, port=port, pinned_ip=resolved_ips[0])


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
    rb"/(Author|Creator|Producer|Title|Subject|Keywords)\s*\([^)]*\)",
    re.IGNORECASE,
)


def strip_document_metadata(raw_bytes: bytes, *, filename: str) -> tuple[bytes, dict[str, bool]]:
    """Strip sensitive author/EXIF/comment metadata BEFORE sending files to external VLM/OCR."""
    lower = filename.lower()
    stripped_info = {"stripped": False}

    if lower.endswith(".pdf"):
        cleaned = _SENSITIVE_PDF_META_RE.sub(rb"/\1 ()", raw_bytes)
        stripped_info["stripped"] = cleaned != raw_bytes
        return cleaned, stripped_info

    if lower.endswith((".jpg", ".jpeg")) and raw_bytes.startswith(b"\xff\xd8"):
        # Strip APP1 (EXIF / XMP: 0xFFE1) & COM (0xFFFE) JPEG segments safely
        out = bytearray(b"\xff\xd8")
        idx = 2
        n = len(raw_bytes)
        while idx + 4 <= n and raw_bytes[idx] == 0xFF:
            marker = raw_bytes[idx + 1]
            if marker == 0xDA:  # Start of Scan (image payload)
                out.extend(raw_bytes[idx:])
                break
            seg_len = int.from_bytes(raw_bytes[idx + 2 : idx + 4], "big")
            if seg_len < 2 or idx + 2 + seg_len > n:
                out.extend(raw_bytes[idx:])
                break
            if marker in (0xE1, 0xFE):  # EXIF/XMP or Comment
                stripped_info["stripped"] = True
            else:
                out.extend(raw_bytes[idx : idx + 2 + seg_len])
            idx += 2 + seg_len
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
