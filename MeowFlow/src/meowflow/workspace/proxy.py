"""Zero-Credential Control Plane: DNS-Pinning SSRF Guard, Egress Credential Proxy & Safe Archive Guard."""

from __future__ import annotations

import ipaddress
import secrets
import socket
import tarfile
import urllib.parse
import zipfile
from collections.abc import Callable
from dataclasses import dataclass, field
from io import BytesIO

from meowflow.domain.errors import PolicyDeniedError

ResolverFn = Callable[[str, int], list[str]]

_BLOCKED_IP_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),  # AWS/GCP/Azure IMDSv4
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fd00:ec2::254/128"),  # AWS IMDSv6
    ipaddress.ip_network("64:ff9b::/96"),  # NAT64
)


def _unpack_ip(ip_text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    addr = ipaddress.ip_address(ip_text)
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return addr.ipv4_mapped
        if addr.sixtofour is not None:
            return addr.sixtofour
        if addr.teredo is not None:
            return addr.teredo[1]
    return addr


def is_ip_blocked(ip_text: str) -> bool:
    addr = _unpack_ip(ip_text)
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return True
    return any(addr in net for net in _BLOCKED_IP_NETWORKS)


def _default_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos})


@dataclass(frozen=True, slots=True)
class PinnedEndpoint:
    scheme: str
    host: str
    pinned_ip: str
    port: int
    path: str


class DnsPinningSsrfGuard:
    """Zero-TOCTOU SSRF validator unpacking IPv4-mapped/6to4/Teredo/NAT64 and pinning connect IP."""

    def __init__(
        self,
        *,
        allowed_domains: frozenset[str] | None = None,
        resolver: ResolverFn | None = None,
    ) -> None:
        self.allowed_domains = allowed_domains
        self._resolver = resolver or _default_resolver

    def validate_and_pin(self, url: str) -> PinnedEndpoint:
        parsed = urllib.parse.urlsplit(url)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https"):
            raise PolicyDeniedError(
                f"Disallowed URL scheme '{scheme}'; only http/https permitted.",
                rule_id="SSRF_SCHEME_DENY",
            )
        host = (parsed.hostname or "").strip().lower()
        if not host:
            raise PolicyDeniedError("URL missing hostname.", rule_id="SSRF_MISSING_HOST")
        if self.allowed_domains is not None and host not in self.allowed_domains:
            raise PolicyDeniedError(
                f"Host '{host}' is outside egress domain allowlist.",
                rule_id="EGRESS_DOMAIN_DENY",
            )
        port = parsed.port or (443 if scheme == "https" else 80)

        # Direct literal IP check first
        try:
            if is_ip_blocked(host):
                raise PolicyDeniedError(
                    f"Blocked private/loopback/IMDS literal IP '{host}'.",
                    rule_id="SSRF_BLOCKED_IP",
                )
            return PinnedEndpoint(
                scheme=scheme,
                host=host,
                pinned_ip=host,
                port=port,
                path=parsed.path or "/",
            )
        except ValueError:
            pass

        resolved_ips = self._resolver(host, port)
        if not resolved_ips:
            raise PolicyDeniedError(f"DNS resolution returned no IPs for '{host}'.", rule_id="SSRF_DNS_EMPTY")
        for ip_text in resolved_ips:
            if is_ip_blocked(ip_text):
                raise PolicyDeniedError(
                    f"Host '{host}' resolved to blocked internal/IMDS IP '{ip_text}'.",
                    rule_id="SSRF_BLOCKED_IP",
                )
        return PinnedEndpoint(
            scheme=scheme,
            host=host,
            pinned_ip=resolved_ips[0],
            port=port,
            path=parsed.path or "/",
        )


def scrub_cross_origin_redirect_headers(
    *,
    source_url: str,
    target_url: str,
    headers: dict[str, str],
) -> dict[str, str]:
    """Strip Authorization and Cookie headers whenever a redirect crosses scheme/host/port."""
    s = urllib.parse.urlsplit(source_url)
    t = urllib.parse.urlsplit(target_url)
    same_origin = (
        s.scheme.lower() == t.scheme.lower()
        and (s.hostname or "").lower() == (t.hostname or "").lower()
        and (s.port or (443 if s.scheme == "https" else 80))
        == (t.port or (443 if t.scheme == "https" else 80))
    )
    if same_origin:
        return dict(headers)
    return {
        k: v
        for k, v in headers.items()
        if k.lower() not in ("authorization", "cookie", "proxy-authorization")
    }


@dataclass(frozen=True, slots=True)
class ReversedTunnelSession:
    """Single-job 256-bit token for Reversed H2-over-WS / UDS proxy.sock control plane."""

    job_id: str
    uds_path: str
    ephemeral_token: str


class ZeroCredentialEgressProxy:
    """Host-side egress proxy injecting scoped credentials ONLY for allowlisted hosts."""

    def __init__(
        self,
        *,
        ssrf_guard: DnsPinningSsrfGuard,
        host_credentials: dict[str, dict[str, str]] | None = None,
    ) -> None:
        self.ssrf_guard = ssrf_guard
        self._host_credentials: dict[str, dict[str, str]] = {
            k.lower(): dict(v) for k, v in (host_credentials or {}).items()
        }
        self._active_tunnels: dict[str, ReversedTunnelSession] = {}

    def open_tunnel(self, job_id: str, *, uds_dir: str = "/tmp/meowflow_uds") -> ReversedTunnelSession:
        import re as _re

        if not isinstance(job_id, str) or not _re.match(r"^[A-Za-z0-9._-]{1,128}$", job_id) or ".." in job_id:
            raise PolicyDeniedError(f"Invalid job_id '{job_id}' for tunnel.", rule_id="TUNNEL_INVALID_JOB_ID")
        session = ReversedTunnelSession(
            job_id=job_id,
            uds_path=f"{uds_dir}/{job_id}/proxy.sock",
            ephemeral_token=secrets.token_hex(32),
        )
        self._active_tunnels[job_id] = session
        return session

    def close_tunnel(self, job_id: str) -> None:
        self._active_tunnels.pop(job_id, None)

    def prepare_outbound_request(
        self,
        *,
        job_id: str,
        tunnel_token: str,
        url: str,
        caller_headers: dict[str, str] | None = None,
    ) -> tuple[PinnedEndpoint, dict[str, str]]:
        session = self._active_tunnels.get(job_id)
        if session is None or not secrets.compare_digest(session.ephemeral_token, tunnel_token):
            raise PolicyDeniedError(
                "Invalid or expired zero-credential tunnel token.",
                rule_id="TUNNEL_AUTH_DENY",
            )
        pinned = self.ssrf_guard.validate_and_pin(url)
        injected = self._host_credentials.get(pinned.host)
        if injected and pinned.scheme.lower() != "https":
            raise PolicyDeniedError(
                "Refusing to inject host credentials over plaintext non-HTTPS URL.",
                rule_id="CREDENTIAL_PLAINTEXT_DENY",
            )
        # Deduplicate caller headers case-insensitively and let injected credentials overwrite!
        injected_lower = {k.lower() for k in (injected or {})}
        merged: dict[str, str] = {}
        for k, v in (caller_headers or {}).items():
            kl = k.lower()
            if kl in injected_lower or kl in ("authorization", "host"):
                continue
            merged[k] = v
        if injected:
            merged.update(injected)
        return pinned, merged


@dataclass(slots=True)
class SafeArchiveGuard:
    """Pre-sniffer ZIP & PAX-TAR bomb, symlink, traversal & hardlink smuggling guard."""

    max_entries: int = 200
    max_uncompressed_bytes: int = 20_000_000
    max_expansion_ratio: float = 50.0
    _seen_links: set[str] = field(default_factory=set)

    @staticmethod
    def _validate_member_path(name: str, *, rule_prefix: str) -> None:
        from meowflow.harness.capabilities.policy_and_authz import is_protected_path

        norm = name.replace("\\", "/")
        if norm.startswith("/") or ".." in norm.split("/"):
            label = "Zip-Slip" if rule_prefix == "ZIP_SLIP" else rule_prefix
            raise PolicyDeniedError(
                f"{label} path traversal blocked: '{name}'",
                rule_id=f"{rule_prefix}_TRAVERSAL_DENY",
            )
        if is_protected_path(norm):
            raise PolicyDeniedError(
                f"{rule_prefix} protected path blocked: '{name}'",
                rule_id=f"{rule_prefix}_PROTECTED_PATH_DENY",
            )

    def validate_zip_bytes(self, raw_zip: bytes) -> list[str]:
        compressed_size = max(1, len(raw_zip))
        total_uncompressed = 0
        names: list[str] = []
        with zipfile.ZipFile(BytesIO(raw_zip)) as zf:
            infos = zf.infolist()
            if len(infos) > self.max_entries:
                raise PolicyDeniedError(
                    f"ZIP entry count {len(infos)} exceeds max_entries={self.max_entries}",
                    rule_id="ZIP_ENTRY_CAP",
                )
            for info in infos:
                self._validate_member_path(info.filename, rule_prefix="ZIP_SLIP")
                # Detect POSIX symlink bit (0o120000) stored in external_attr
                mode = info.external_attr >> 16
                if (mode & 0o170000) == 0o120000:
                    raise PolicyDeniedError(
                        f"ZIP symlink blocked: '{info.filename}'",
                        rule_id="ZIP_SYMLINK_DENY",
                    )
                # Stream-read actual decompressed bytes instead of trusting spoofable header file_size!
                with zf.open(info, "r") as member_fp:
                    while True:
                        chunk = member_fp.read(65_536)
                        if not chunk:
                            break
                        total_uncompressed += len(chunk)
                        if total_uncompressed > self.max_uncompressed_bytes:
                            raise PolicyDeniedError(
                                "ZIP uncompressed byte limit exceeded (Zip Bomb blocked).",
                                rule_id="ZIP_BOMB_BYTES",
                            )
                        if (total_uncompressed / compressed_size) > self.max_expansion_ratio:
                            raise PolicyDeniedError(
                                "ZIP expansion ratio exceeded (Zip Bomb blocked).",
                                rule_id="ZIP_BOMB_RATIO",
                            )
                names.append(info.filename)
        return names

    def validate_tar_bytes(self, raw_tar: bytes) -> list[str]:
        compressed_size = max(1, len(raw_tar))
        total_bytes = 0
        names: list[str] = []
        with tarfile.open(fileobj=BytesIO(raw_tar), mode="r:*") as tf:
            for m in tf:
                if len(names) + 1 > self.max_entries:
                    raise PolicyDeniedError(
                        f"TAR entry count exceeds max_entries={self.max_entries}",
                        rule_id="TAR_ENTRY_CAP",
                    )
                self._validate_member_path(m.name, rule_prefix="TAR")
                if m.issym() or m.islnk():
                    raise PolicyDeniedError(
                        f"TAR symlink/hardlink credential smuggling blocked: '{m.name}'",
                        rule_id="TAR_LINK_SMUGGLE_DENY",
                    )
                if m.isdev() or m.ischr() or m.isblk() or m.isfifo():
                    raise PolicyDeniedError(
                        f"TAR device/FIFO special file blocked: '{m.name}'",
                        rule_id="TAR_SPECIAL_FILE_DENY",
                    )
                total_bytes += max(0, m.size)
                if total_bytes > self.max_uncompressed_bytes:
                    raise PolicyDeniedError(
                        "TAR uncompressed byte cap exceeded.",
                        rule_id="TAR_BOMB_BYTES",
                    )
                if (total_bytes / compressed_size) > self.max_expansion_ratio:
                    raise PolicyDeniedError(
                        "TAR expansion ratio exceeded (Tar Bomb blocked).",
                        rule_id="TAR_BOMB_RATIO",
                    )
                names.append(m.name)
        return names
