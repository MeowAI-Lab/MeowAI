"""Unified Enterprise Security Defenses:
- Dial-Time DNS Pinning & Full-Spectrum SSRF Defense (IMDSv6 `fd00:ec2::254`, RFC 6052 NAT64, 6to4, Teredo, numeric IPv4 obfuscation, DoH/DoT block, cross-host redirect header stripping)
- 8-Encoding Streaming Secret DLP Redactor + Invisible Unicode & URL Scrubber + BYOK Telemetry Scrubber
- Fail-Closed Dual-End PII Redactor (mirrors `MeowConsole/src/server/crypto/pii-gateway.ts`)
- Filesystem Containment (Windows 8.3 SFN, NTFS ADS, symlink escape), Streaming Anti-ZIP-Bomb, Safe Bare-Git Diff
- Exception `__context__` Scrubber (without calling `tb_frame.clear()` on Python < 3.13)
- Tool Rug-Pull Digest Pinning Guard (blocks mid-session MCP tool description/schema tampering)
"""

from __future__ import annotations

import base64
import html
import io
import ipaddress
import json
import os
import re
import socket
import subprocess
import tempfile
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn
from urllib.parse import quote, urlsplit

from meowcore.crypto import sha256_jcs_hex

_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
_NAT64_NET = ipaddress.IPv6Network("64:ff9b::/96")
_AWS_IMDSV6 = ipaddress.IPv6Address("fd00:ec2::254")
_BLOCKED_DOH_HOSTS = frozenset({"dns.google", "cloudflare-dns.com", "dns.quad9.net", "doh.opendns.com"})
_BOUNDED_ACCEPT_ENCODING = "identity, gzip"

_INVISIBLE_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_URL_QUERY_RE = re.compile(r"(https?|wss?)://([^/\s]+)([^\s]*)", re.IGNORECASE)
_BEARER_INLINE_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE)
_GENERIC_SECRET_RE = re.compile(
    r"(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,})"
)
_SENSITIVE_TELEMETRY_KEYS: frozenset[str] = frozenset(
    {
        "byok",
        "api_key",
        "apikey",
        "x-api-key",
        "x_api_key",
        "authorization",
        "proxy-authorization",
        "proxy_authorization",
        "refresh_token",
        "access_token",
        "client_secret",
        "secret",
        "password",
        "passwd",
        "cookie",
        "set-cookie",
        "set_cookie",
        "private_key",
        "hmac_secret",
        "token",
    }
)
_STREAM_TOKEN_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_+/-=%.;\"\\"
)
_MAX_STREAM_TOKEN_HOLD = 8192

_WINDOWS_SFN_RE = re.compile(r"^(?:vscode|vs[0-9a-f]{4}|gemini|gem[0-9a-f]{3})~\d+", re.IGNORECASE)
_PROTECTED_METADATA_SEGMENTS = frozenset({".git", ".vscode", ".gemini", ".claude", ".codex", ".husky"})

PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SECRET", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._-]{16,})\b")),
    ("IDCARD", re.compile(r"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)")),
    ("PHONE", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")),
    ("BANKCARD", re.compile(r"(?<!\d)(?:62|4\d|5[1-5])\d{14,17}(?!\d)")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
)

_PII_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("api_key", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"), "[REDACTED_API_KEY]"),
    ("bearer_jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED_JWT]"),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    ("cn_mobile", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"), "[REDACTED_PHONE]"),
    ("cn_id_card", re.compile(r"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)"), "[REDACTED_CN_ID]"),
    ("bank_card", re.compile(r"(?<!\d)(?:62|4|5[1-5])\d{14,17}(?!\d)"), "[REDACTED_BANK_CARD]"),
)


class SsrfBlockedError(PermissionError):
    """Raised whenever an outbound egress target violates SSRF, DNS-pinning, or redirect policy."""


class SandboxSecurityError(PermissionError):
    """Raised on path traversal, ZIP bomb, symlink escape, or unsafe Git repository payload."""


class ToolRugPullError(PermissionError):
    """Raised when an MCP tool definition mutates its digest mid-session (Rug-Pull / Poisoning)."""


# ---------------------------------------------------------------------------
# 1. Dial-Time DNS Pinning & Full-Spectrum SSRF Defense
# ---------------------------------------------------------------------------


def _parse_numeric_ipv4_obfuscation(host: str) -> ipaddress.IPv4Address | None:
    stripped = host.strip().rstrip(".")
    if not stripped:
        return None
    if stripped.isdigit() or stripped.lower().startswith("0x"):
        try:
            val = int(stripped, 0)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
        except ValueError:
            pass
    parts = stripped.split(".")
    if 2 <= len(parts) <= 4 and all(p and (p.isdigit() or p.lower().startswith("0x")) for p in parts):
        try:
            vals = [
                int(p, 8) if (len(p) > 1 and p.startswith("0") and not p.lower().startswith("0x")) else int(p, 0)
                for p in parts
            ]
            if len(vals) == 2 and vals[0] <= 0xFF and vals[1] <= 0xFFFFFF:
                return ipaddress.IPv4Address((vals[0] << 24) | vals[1])
            if len(vals) == 3 and vals[0] <= 0xFF and vals[1] <= 0xFF and vals[2] <= 0xFFFF:
                return ipaddress.IPv4Address((vals[0] << 24) | (vals[1] << 16) | vals[2])
            if len(vals) == 4 and all(0 <= v <= 0xFF for v in vals):
                return ipaddress.IPv4Address(
                    (vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3]
                )
        except ValueError:
            pass
    return None


def unwrap_embedded_ipv4s(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> list[ipaddress.IPv4Address]:
    """Extract embedded IPv4 addresses from IPv4-mapped, 6to4, Teredo, and RFC 6052 NAT64 IPv6."""
    if isinstance(ip, ipaddress.IPv4Address):
        return [ip]
    embedded: list[ipaddress.IPv4Address] = []
    if ip.ipv4_mapped is not None:
        embedded.append(ip.ipv4_mapped)
    if ip.sixtofour is not None:
        embedded.append(ip.sixtofour)
    if ip.teredo is not None:
        embedded.extend([ip.teredo[0], ip.teredo[1]])
    if ip in _NAT64_NET:
        embedded.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    return embedded


def is_forbidden_ip(ip_str: str) -> tuple[bool, str]:
    """Return `(True, reason)` if IP is private, loopback, link-local, CGNAT, IMDS, or reserved."""
    obf = _parse_numeric_ipv4_obfuscation(ip_str)
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address
    if obf is not None:
        ip_obj = obf
    else:
        try:
            ip_obj = ipaddress.ip_address(ip_str.strip("[]"))
        except ValueError:
            return True, f"UNPARSEABLE_IP:{ip_str}"

    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj == _AWS_IMDSV6:
            return True, "AWS_IMDSV6_BLOCKED"
        for inner_v4 in unwrap_embedded_ipv4s(ip_obj):
            bad, reason = is_forbidden_ip(str(inner_v4))
            if bad:
                return True, f"EMBEDDED_IPV4_{reason}"

    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NET:
        return True, "CGNAT_100_64_BLOCKED"

    if (
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True, f"NON_PUBLIC_IP_BLOCKED:{ip_obj}"
    return False, "PUBLIC_OK"


@dataclass(frozen=True)
class PinnedDialTarget:
    scheme: str
    hostname: str
    port: int
    path: str
    pinned_ip: str
    sni_host: str
    safe_accept_encoding: str = _BOUNDED_ACCEPT_ENCODING


def _extract_host_header_hostname(host_header: str) -> str | None:
    """Parse RFC 3986 Host header (supporting bracketed IPv6 `[2606:4700::1]:443`, rejecting empty/malformed)."""
    raw = host_header.strip()
    if not raw or any(ch.isspace() or ord(ch) < 32 or ch in "@/?#\\" for ch in raw):
        return None
    if raw.startswith("["):
        end_idx = raw.find("]")
        if end_idx <= 1:
            return None
        ipv6_str = raw[1:end_idx]
        rest = raw[end_idx + 1 :]
        try:
            ipaddress.IPv6Address(ipv6_str)
        except ValueError:
            return None
        if rest:
            if not rest.startswith(":"):
                return None
            port_str = rest[1:]
            if not port_str.isdigit() or not (1 <= int(port_str) <= 65535):
                return None
        return ipv6_str.lower()
    if "[" in raw or "]" in raw:
        return None
    if ":" in raw:
        parts = raw.split(":")
        if len(parts) != 2:
            return None
        host_part, port_str = parts
        if not port_str.isdigit() or not (1 <= int(port_str) <= 65535):
            return None
    else:
        host_part = raw
    cleaned = host_part.strip().lower().rstrip(".")
    return cleaned or None


class DialTimeDnsPinningGuard:
    """Resolves once, validates EVERY resolved IP, blocks DoH/DoT/private ranges, and pins dial IP."""

    def __init__(
        self,
        *,
        allowed_domains: set[str] | None = None,
        resolver_override: dict[str, list[str]] | None = None,
        block_doh_dot: bool = True,
    ) -> None:
        self.allowed_domains = {d.lower().rstrip(".") for d in (allowed_domains or set())}
        self.resolver_override = resolver_override or {}
        self.block_doh_dot = block_doh_dot

    def validate_and_pin(
        self,
        url: str,
        *,
        host_header: str | None = None,
        allow_http_plain: bool = False,
    ) -> PinnedDialTarget:
        parsed = urlsplit(url.strip())
        scheme = parsed.scheme.lower()
        if scheme not in ("https", "http"):
            raise SsrfBlockedError(f"FORBIDDEN_SCHEME:{scheme}")
        if scheme == "http" and not allow_http_plain:
            raise SsrfBlockedError("HTTPS_REQUIRED_FOR_CREDENTIAL_EGRESS")
        if parsed.username or parsed.password or "@" in parsed.netloc:
            raise SsrfBlockedError("INLINE_URL_CREDENTIALS_FORBIDDEN")

        raw_host = (parsed.hostname or "").lower().rstrip(".")
        if not raw_host:
            raise SsrfBlockedError("MISSING_HOSTNAME")

        if host_header is not None:
            hdr_host = _extract_host_header_hostname(host_header)
            if not hdr_host:
                raise SsrfBlockedError(f"INVALID_HOST_HEADER:{host_header!r}")
            if hdr_host != raw_host:
                raise SsrfBlockedError(f"HOST_AUTHORITY_MISMATCH:{hdr_host}!={raw_host}")

        port = parsed.port or (443 if scheme == "https" else 80)
        if self.block_doh_dot and (port == 853 or raw_host in _BLOCKED_DOH_HOSTS):
            raise SsrfBlockedError(f"DOH_DOT_BYPASS_BLOCKED:{raw_host}:{port}")

        if self.allowed_domains and not self._domain_matches(raw_host):
            raise SsrfBlockedError(f"DOMAIN_NOT_IN_ALLOWLIST:{raw_host}")

        obf_v4 = _parse_numeric_ipv4_obfuscation(raw_host)
        if obf_v4 is not None:
            bad, reason = is_forbidden_ip(str(obf_v4))
            if bad:
                raise SsrfBlockedError(reason)
            resolved_ips = [str(obf_v4)]
        else:
            try:
                lit = ipaddress.ip_address(raw_host.strip("[]"))
                bad, reason = is_forbidden_ip(str(lit))
                if bad:
                    raise SsrfBlockedError(reason)
                resolved_ips = [str(lit)]
            except ValueError:
                resolved_ips = self._resolve_host(raw_host, port)

        if not resolved_ips:
            raise SsrfBlockedError(f"DNS_RESOLUTION_EMPTY:{raw_host}")

        for ip_addr in resolved_ips:
            bad, reason = is_forbidden_ip(ip_addr)
            if bad:
                raise SsrfBlockedError(f"RESOLVED_TARGET_DENIED:{reason}")

        path = "/" if parsed.path in ("", "*") else parsed.path
        return PinnedDialTarget(
            scheme=scheme,
            hostname=raw_host,
            port=port,
            path=path,
            pinned_ip=resolved_ips[0],
            sni_host=raw_host,
        )

    def _domain_matches(self, host: str) -> bool:
        for allowed in self.allowed_domains:
            if allowed.startswith("*."):
                suffix = allowed[1:]
                if host.endswith(suffix) and len(host) > len(suffix):
                    return True
            elif host == allowed:
                return True
        return False

    def _resolve_host(self, hostname: str, port: int) -> list[str]:
        if hostname in self.resolver_override:
            return list(self.resolver_override[hostname])
        try:
            infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise SsrfBlockedError(f"DNS_RESOLUTION_FAILED:{hostname}") from exc
        ips: list[str] = []
        for info in infos:
            sockaddr = info[4]
            if sockaddr and isinstance(sockaddr[0], str) and sockaddr[0] not in ips:
                ips.append(sockaddr[0])
        return ips


def strip_cross_host_redirect_headers(
    *,
    original_url: str,
    redirect_url: str,
    headers: dict[str, str],
) -> dict[str, str]:
    """Strip Authorization & Cookie on cross-host redirects."""
    orig = urlsplit(original_url)
    redir = urlsplit(redirect_url)
    same_origin = (
        orig.scheme.lower() == redir.scheme.lower()
        and (orig.hostname or "").lower() == (redir.hostname or "").lower()
        and orig.port == redir.port
    )
    if same_origin:
        return dict(headers)
    return {
        k: v
        for k, v in headers.items()
        if k.lower() not in ("authorization", "cookie", "proxy-authorization", "x-api-key")
    }


# ---------------------------------------------------------------------------
# 2. 8-Encoding Streaming DLP Redactor, Invisible Unicode & Fail-Closed PII
# ---------------------------------------------------------------------------


def strip_invisible_unicode(text: str) -> str:
    return _INVISIBLE_UNICODE_RE.sub("", text)


def scrub_urls_for_logs(text: str) -> str:
    return _URL_QUERY_RE.sub(lambda m: f"{m.group(1)}://{m.group(2)}/***", text)


def _scrub_telemetry_value(value: object) -> object:
    if isinstance(value, dict):
        return redact_byok_telemetry_copy(value)
    if isinstance(value, (list, tuple)):
        return [_scrub_telemetry_value(item) for item in value]
    if isinstance(value, str):
        cleaned = scrub_urls_for_logs(value)
        cleaned = _BEARER_INLINE_RE.sub("Bearer [redacted]", cleaned)
        cleaned = _GENERIC_SECRET_RE.sub("[REDACTED_KEY]", cleaned)
        return cleaned
    return value


def redact_byok_telemetry_copy(payload: dict[str, object]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in payload.items():
        if str(k).strip().lower() in _SENSITIVE_TELEMETRY_KEYS:
            out[k] = "[redacted]"
        else:
            out[k] = _scrub_telemetry_value(v)
    return out


def _eight_encoding_variants(secret: str) -> set[str]:
    variants: set[str] = {secret}
    if len(secret) < 6:
        return variants
    variants.add(json.dumps(secret)[1:-1])
    variants.add(repr(secret)[1:-1])
    variants.add(html.escape(secret, quote=True))
    variants.add(secret[::-1])
    raw = secret.encode("utf-8")
    for offset in (0, 1, 2):
        padded = (b"X" * offset) + raw
        for enc in (base64.b64encode(padded), base64.urlsafe_b64encode(padded)):
            s = enc.decode("ascii").rstrip("=")
            core = s[4:-2] if len(s) > 10 else s
            if len(core) >= 8:
                variants.add(core)
    variants.add(raw.hex())
    variants.add(quote(secret, safe=""))
    return {v for v in variants if len(v) >= 6}


class EightEncodingStreamRedactor:
    """Streaming DLP scrubber catching secrets across 8 encodings AND across chunk boundaries."""

    def __init__(self, secrets_to_guard: list[str] | None = None) -> None:
        self._variants: list[str] = []
        self._max_variant_len = 32
        self._tail: str = ""
        for sec in secrets_to_guard or []:
            self.register_secret(sec)

    def register_secret(self, secret: str) -> None:
        if not secret or len(secret) < 6:
            return
        for var in _eight_encoding_variants(secret):
            if var not in self._variants:
                self._variants.append(var)
                self._max_variant_len = max(self._max_variant_len, len(var))
        self._variants.sort(key=len, reverse=True)

    def redact_text(self, text: str) -> tuple[str, int]:
        cleaned = strip_invisible_unicode(text)
        hits = 0
        for var in self._variants:
            if var in cleaned:
                hits += cleaned.count(var)
                cleaned = cleaned.replace(var, "[REDACTED_SECRET]")
        cleaned, gen_hits = _GENERIC_SECRET_RE.subn("[REDACTED_KEY]", cleaned)
        return cleaned, hits + gen_hits

    def feed_chunk(self, chunk: str) -> str:
        combined = strip_invisible_unicode(self._tail + chunk)
        if not combined:
            return ""
        safe_cut = len(combined) - self._max_variant_len
        if safe_cut <= 0:
            self._tail = combined
            return ""

        # Never split an active/straddling token across safe_cut (prevents generic-secret tail leaks)
        if safe_cut < len(combined) and combined[safe_cut] in _STREAM_TOKEN_CHARS:
            walk = safe_cut
            min_walk = max(0, len(combined) - _MAX_STREAM_TOKEN_HOLD)
            while walk > min_walk and combined[walk - 1] in _STREAM_TOKEN_CHARS:
                walk -= 1
            safe_cut = walk

        # Also never split a registered multi-char variant straddling safe_cut
        if safe_cut > 0 and self._variants:
            win_start = max(0, safe_cut - self._max_variant_len)
            win_end = min(len(combined), safe_cut + self._max_variant_len)
            window = combined[win_start:win_end]
            for var in self._variants:
                idx = window.find(var)
                while idx != -1:
                    abs_start = win_start + idx
                    abs_end = abs_start + len(var)
                    if abs_start < safe_cut < abs_end:
                        safe_cut = abs_start
                    idx = window.find(var, idx + 1)

        if safe_cut <= 0:
            self._tail = combined
            return ""

        prefix = combined[:safe_cut]
        self._tail = combined[safe_cut:]
        redacted_prefix, _ = self.redact_text(prefix)
        return redacted_prefix

    def flush(self) -> str:
        redacted, _ = self.redact_text(self._tail)
        self._tail = ""
        return redacted


@dataclass(frozen=True)
class PiiRedactionResult:
    redacted_text: str
    triggered_labels: list[str]


class FailClosedPiiRedactor:
    """Fail-Closed Dual-End PII Redactor (NEVER emits raw plaintext if detector throws)."""

    def redact(self, text: str, *, force_failure_for_test: bool = False) -> PiiRedactionResult:
        try:
            if force_failure_for_test:
                raise RuntimeError("Simulated PII detector outage")
            out = strip_invisible_unicode(text)
            triggered: list[str] = []
            for label, pattern, replacement in _PII_RULES:
                if pattern.search(out):
                    triggered.append(label)
                    out = pattern.sub(replacement, out)
            return PiiRedactionResult(redacted_text=out, triggered_labels=triggered)
        except Exception:
            return PiiRedactionResult(
                redacted_text="[REDACTED_PII_GATEWAY_FAIL_CLOSED]",
                triggered_labels=["fail_closed_error"],
            )


def validate_url_ssrf(
    url: str,
    *,
    allowed_hosts: set[str] | frozenset[str] | None = None,
    resolver: Callable[[str, int], list[str]] | None = None,
) -> PinnedDialTarget:
    """Unified fail-closed URL SSRF validator with DNS pinning across all Meow templates.

    Blocks non-http(s) schemes, embedded credentials, CGNAT/6to4/Teredo/IPv4-mapped IPv6/IMDS/
    private/loopback addresses, obfuscated numeric IPv4 literals, and DoH endpoints.
    """
    parsed = urlsplit(url)
    if parsed.scheme.lower() not in ("http", "https"):
        raise SsrfBlockedError(f"Unsupported URL scheme: {parsed.scheme!r}")
    if parsed.username or parsed.password or "@" in parsed.netloc:
        raise SsrfBlockedError("Credentials in URL are forbidden.")
    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SsrfBlockedError("URL hostname is empty.")
    if allowed_hosts is not None:
        normalized_allowed = {h.strip().lower().rstrip(".") for h in allowed_hosts}
        if hostname not in normalized_allowed:
            raise SsrfBlockedError(f"Hostname {hostname!r} not in SSRF allowlist.")
    if hostname in _BLOCKED_DOH_HOSTS:
        raise SsrfBlockedError(f"SSRF_BLOCKED_DOH_ENDPOINT:{hostname}")

    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    if port == 853:
        raise SsrfBlockedError(f"SSRF_BLOCKED_DOT_PORT:{port}")

    def _default_resolver(h: str, p: int) -> list[str]:
        infos = socket.getaddrinfo(h, p, type=socket.SOCK_STREAM)
        ips: list[str] = []
        for info in infos:
            addr = info[4][0]
            if isinstance(addr, str) and addr not in ips:
                ips.append(addr)
        return ips

    resolve_fn = resolver or _default_resolver
    obf = _parse_numeric_ipv4_obfuscation(hostname)
    if obf is not None:
        resolved_ips = [str(obf)]
    else:
        try:
            ipaddress.ip_address(hostname.strip("[]"))
            resolved_ips = [hostname.strip("[]")]
        except ValueError:
            try:
                resolved_ips = resolve_fn(hostname, port)
            except Exception as exc:
                raise SsrfBlockedError(f"DNS resolution failed for {hostname!r}.") from exc

    if not resolved_ips:
        raise SsrfBlockedError(f"No IP addresses resolved for {hostname!r}.")

    for ip_str in resolved_ips:
        bad, reason = is_forbidden_ip(ip_str)
        if bad:
            raise SsrfBlockedError(
                f"SSRF blocked: {hostname!r} resolves to forbidden IP {ip_str} ({reason})."
            )

    return PinnedDialTarget(
        scheme=parsed.scheme.lower(),
        hostname=hostname,
        port=port,
        path=parsed.path or "/",
        pinned_ip=resolved_ips[0],
        sni_host=hostname,
    )


# ---------------------------------------------------------------------------
# 3. Filesystem Containment, Streaming ZIP Bomb, Bare-Git & Exception Hygiene
# ---------------------------------------------------------------------------


def resolve_contained_path(
    workspace_root: str | Path,
    candidate_path: str,
    *,
    allow_protected_metadata: bool = False,
) -> Path:
    if not candidate_path or "\x00" in candidate_path:
        raise SandboxSecurityError("INVALID_EMPTY_OR_NUL_PATH")
    if "\\" in candidate_path or re.match(r"^[A-Za-z]:", candidate_path):
        raise SandboxSecurityError(f"WINDOWS_DRIVE_OR_BACKSLASH_FORBIDDEN:{candidate_path}")

    for seg in candidate_path.split("/"):
        cleaned_seg = seg.rstrip(" .")
        if ":" in seg:
            raise SandboxSecurityError(f"NTFS_ADS_STREAM_FORBIDDEN:{seg}")
        if _WINDOWS_SFN_RE.match(cleaned_seg):
            raise SandboxSecurityError(f"WINDOWS_8_3_SFN_BLOCKED:{seg}")
        if not allow_protected_metadata and cleaned_seg.lower() in _PROTECTED_METADATA_SEGMENTS:
            raise SandboxSecurityError(f"PROTECTED_METADATA_WRITE_FORBIDDEN:{cleaned_seg}")

    root_real = Path(workspace_root).resolve()
    raw_candidate = Path(candidate_path)
    joined = raw_candidate if raw_candidate.is_absolute() else (root_real / raw_candidate)
    resolved = joined.resolve()

    if not resolved.is_relative_to(root_real):
        raise SandboxSecurityError(
            f"PATH_ESCAPE_BLOCKED:target={resolved} not inside root={root_real}"
        )
    for seg in resolved.relative_to(root_real).parts:
        cleaned_seg = seg.rstrip(" .")
        if ":" in seg:
            raise SandboxSecurityError(f"NTFS_ADS_STREAM_FORBIDDEN:{seg}")
        if _WINDOWS_SFN_RE.match(cleaned_seg):
            raise SandboxSecurityError(f"WINDOWS_8_3_SFN_BLOCKED:{seg}")
        if not allow_protected_metadata and cleaned_seg.lower() in _PROTECTED_METADATA_SEGMENTS:
            raise SandboxSecurityError(f"PROTECTED_METADATA_WRITE_FORBIDDEN:{cleaned_seg}")
    return resolved


def safe_extract_zip_streaming(
    zip_bytes: bytes,
    dest_root: str | Path,
    *,
    max_members: int = 2000,
    max_extracted_bytes: int = 32 * 1024 * 1024,
) -> list[str]:
    root = Path(dest_root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    extracted_paths: list[str] = []
    seen_targets: set[str] = set()
    total_written = 0

    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        infos = zf.infolist()
        if len(infos) > max_members:
            raise SandboxSecurityError(f"ZIP_MEMBER_CAP_EXCEEDED:{len(infos)}>{max_members}")

        for info in infos:
            name = info.filename
            if name.endswith("/"):
                continue
            unix_mode = (info.external_attr >> 16) & 0o170000
            if unix_mode == 0o120000:
                raise SandboxSecurityError(f"ZIP_SYMLINK_FORBIDDEN:{name}")
            if name.startswith("/") or ".." in Path(name).parts:
                raise SandboxSecurityError(f"ZIP_SLIP_PATH_FORBIDDEN:{name}")

            # Check unresolved parent & target paths for symlinks BEFORE .resolve()
            unresolved_cur = root
            name_parts = Path(name).parts
            for part in name_parts[:-1]:
                unresolved_cur = unresolved_cur / part
                if unresolved_cur.is_symlink():
                    raise SandboxSecurityError(f"ZIP_PARENT_SYMLINK_ESCAPE:{unresolved_cur}")
            if name_parts and (unresolved_cur / name_parts[-1]).is_symlink():
                raise SandboxSecurityError(f"ZIP_TARGET_SYMLINK_ESCAPE:{unresolved_cur / name_parts[-1]}")

            target = resolve_contained_path(root, name, allow_protected_metadata=False)
            norm_key = str(target)
            if norm_key in seen_targets:
                raise SandboxSecurityError(f"ZIP_DUPLICATE_ENTRY_FORBIDDEN:{name}")
            seen_targets.add(norm_key)

            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, open(target, "wb") as dst:
                while True:
                    chunk = src.read(8192)
                    if not chunk:
                        break
                    total_written += len(chunk)
                    if total_written > max_extracted_bytes:
                        dst.close()
                        target.unlink(missing_ok=True)
                        raise SandboxSecurityError(
                            f"ZIP_BOMB_STREAM_BYTE_CAP_EXCEEDED:{total_written}>{max_extracted_bytes}"
                        )
                    dst.write(chunk)
            extracted_paths.append(name)
    return extracted_paths


def _copy_git_tree_no_symlinks(
    src: Path,
    dst: Path,
    *,
    budget: list[int],
) -> None:
    """Copy a file or directory inside `.git/` rejecting any symlink and enforcing a total byte cap."""
    if os.path.islink(src):
        raise SandboxSecurityError(f"GIT_SYMLINK_FORBIDDEN:{src.name}")
    if src.is_dir():
        dst.mkdir(parents=True, exist_ok=True)
        for entry in os.scandir(src):
            if entry.is_symlink():
                raise SandboxSecurityError(f"GIT_SYMLINK_FORBIDDEN:{entry.name}")
            child_src = Path(entry.path)
            child_dst = dst / entry.name
            if entry.is_dir(follow_symlinks=False) or entry.is_file(follow_symlinks=False):
                _copy_git_tree_no_symlinks(child_src, child_dst, budget=budget)
            else:
                raise SandboxSecurityError(f"GIT_SPECIAL_FILE_FORBIDDEN:{entry.name}")
    elif src.is_file():
        st = os.lstat(src)
        if st.st_size > budget[0]:
            raise SandboxSecurityError("GIT_METADATA_BYTE_CAP_EXCEEDED")
        dst.parent.mkdir(parents=True, exist_ok=True)
        with open(src, "rb") as fsrc, open(dst, "wb") as fdst:
            while True:
                chunk = fsrc.read(16384)
                if not chunk:
                    break
                budget[0] -= len(chunk)
                if budget[0] < 0:
                    raise SandboxSecurityError("GIT_METADATA_BYTE_CAP_EXCEEDED")
                fdst.write(chunk)


def read_sandbox_git_diff_safely(
    sandbox_repo_dir: str | Path,
    *,
    max_git_bytes: int = 32 * 1024 * 1024,
) -> dict[str, object]:
    repo = Path(sandbox_repo_dir).resolve()
    git_dir = repo / ".git"
    if os.path.islink(git_dir):
        raise SandboxSecurityError("GIT_DIR_SYMLINK_FORBIDDEN")
    if not git_dir.is_dir():
        return {"has_git": False, "status_lines": [], "alternates_stripped": False}

    alternates_stripped = False
    remaining_budget = [max(1024, int(max_git_bytes))]
    with tempfile.TemporaryDirectory(prefix="meowcore-bare-git-") as tmp:
        safe_git_dir = Path(tmp) / "bare.git"
        safe_git_dir.mkdir(parents=True)
        for sub in ("HEAD", "index", "refs", "objects", "packed-refs"):
            src = git_dir / sub
            if not os.path.lexists(src):
                continue
            dst = safe_git_dir / sub
            _copy_git_tree_no_symlinks(src, dst, budget=remaining_budget)

        alt_file = safe_git_dir / "objects" / "info" / "alternates"
        if alt_file.exists():
            alt_file.unlink()
            alternates_stripped = True

        (safe_git_dir / "config").write_text(
            "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"
            "\thooksPath = /dev/null\n\tfsmonitor = false\n"
            "[diff]\n\texternal = \n\ttextconv = \n",
            encoding="utf-8",
        )
        clean_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
        }
        proc = subprocess.run(
            [
                "git",
                f"--git-dir={safe_git_dir}",
                f"--work-tree={repo}",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "safe.directory=*",
                "status",
                "--porcelain",
            ],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
            env=clean_env,
        )
        lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
        return {
            "has_git": True,
            "returncode": proc.returncode,
            "status_lines": lines,
            "alternates_stripped": alternates_stripped,
            "hooks_disabled": True,
        }


def raise_redacted_without_context(safe_error: Exception) -> NoReturn:
    """Clear `BaseException.__context__` without calling `tb_frame.clear()` (safe on Python < 3.13)."""
    try:
        raise safe_error from None
    except BaseException as exc:
        exc.__context__ = None
        raise


# ---------------------------------------------------------------------------
# 4. MCP Tool Rug-Pull Digest Guard (Ch14 §14.3)
# ---------------------------------------------------------------------------


class ToolRugPullGuard:
    """Pins canonical JCS SHA-256 digests of registered MCP tool schemas to block mid-session rug-pulls."""

    def __init__(self) -> None:
        self._pinned_digests: dict[str, str] = {}

    def pin_or_verify(self, tool_name: str, schema_or_metadata: dict[str, Any]) -> str:
        digest = sha256_jcs_hex(schema_or_metadata)
        existing = self._pinned_digests.get(tool_name)
        if existing is None:
            self._pinned_digests[tool_name] = digest
            return digest
        if existing != digest:
            raise ToolRugPullError(
                f"TOOL_RUG_PULL_DETECTED:{tool_name}:expected={existing[:12]}..got={digest[:12]}.."
            )
        return digest
