"""Zero-Credential Placeholder-Swap Broker, AWS SigV4 Proxy Re-Signing & RFC 8693 Token Exchange.

Synthesizes Codex `credential_broker.rs` / `secret_substitution.rs` / `aws_sigv4.rs` +
Vercel `sandbox-credential-brokering.ts` + Dify `destination_fields` + Goose OIDC per-`jti` quota:
- Sandbox NEVER receives real API keys, GitHub PATs, or AWS secrets; ONLY opaque placeholders
  `meowhc_<43-char-base64url>`.
- Proxy swaps placeholders strictly on matching `(allowed_host, allowed_path_prefix, allowed_methods, https:443)`.
- Body substitution strictly enforces <= 16 MiB, <= 32 bindings, and FAILS CLOSED on:
  * Compressed bodies (`content-encoding` != identity)
  * Chunk trailers (`trailer` header present)
  * Pre-signed digest headers (`content-md5`, `x-amz-content-sha256`, `x-amz-checksum-*`)
  * `OPTIONS *` requests (rewritten to `/` so wildcard cannot borrow narrower prefix hooks!)
- `destination_fields` rule: changing target host/endpoint forces credential reset (Dify SSRF defense).
- RFC 8693 short-lived token broker enforces 5-15m TTL, `aud`/`act`, scope narrowing & per-`jti` call cap.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import secrets
import time
import urllib.parse
from dataclasses import dataclass

from meowhub.crypto.jcs_receipts import b64url_encode


class CredentialBrokerError(PermissionError):
    """Fail-closed error raised on unauthorized or unsafe credential brokering attempt."""


_FORBIDDEN_BODY_SUB_HEADERS = frozenset(
    {
        "content-md5",
        "x-amz-content-sha256",
        "trailer",
    }
)


def generate_credential_placeholder() -> str:
    """Generate a 43-char base64url non-secret placeholder (`meowhc_<43>`)."""
    return f"meowhc_{b64url_encode(secrets.token_bytes(32))}"


@dataclass
class ScopedCredentialBinding:
    binding_id: str
    placeholder: str
    real_secret: str
    allowed_host: str
    allowed_path_prefix: str = "/"
    allowed_methods: frozenset[str] = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})
    allow_body_substitution: bool = False
    aws_region: str | None = None
    aws_service: str | None = None
    aws_access_key_id: str | None = None
    revoked: bool = False


@dataclass
class BrokeredRequestOutput:
    method: str
    host: str
    path: str
    headers: dict[str, str]
    body: bytes
    injected_binding_ids: list[str]
    sigv4_resigned: bool = False


@dataclass
class ScopedExchangeToken:
    jti: str
    subject: str
    actor_agent: str
    audience: str
    scopes: list[str]
    issued_at: float
    expires_at: float
    max_requests: int = 200
    used_requests: int = 0


class ZeroCredentialBroker:
    """Boundary credential injector keeping all real secrets strictly outside sandboxes."""

    def __init__(
        self,
        *,
        max_body_bytes: int = 16 * 1024 * 1024,
        max_bindings: int = 32,
    ) -> None:
        self.max_body_bytes = max_body_bytes
        self.max_bindings = max_bindings
        self._bindings: dict[str, ScopedCredentialBinding] = {}
        self._revoked_tombstones: set[str] = set()
        self._exchanged_tokens: dict[str, ScopedExchangeToken] = {}
        self._audit_decisions: list[dict[str, object]] = []

    def _record_audit(self, entry: dict[str, object]) -> None:
        if len(self._audit_decisions) >= 10_000:
            del self._audit_decisions[: len(self._audit_decisions) - 9_999]
        self._audit_decisions.append(entry)

    def register_binding(
        self,
        *,
        binding_id: str,
        real_secret: str,
        allowed_host: str,
        allowed_path_prefix: str = "/",
        allowed_methods: set[str] | None = None,
        allow_body_substitution: bool = False,
        aws_region: str | None = None,
        aws_service: str | None = None,
        aws_access_key_id: str | None = None,
    ) -> ScopedCredentialBinding:
        # Count ONLY active (non-revoked) bindings against max_bindings so closed sessions never exhaust slots!
        active_count = sum(1 for b in self._bindings.values() if not b.revoked)
        existing = self._bindings.get(binding_id)
        if active_count >= self.max_bindings and (existing is None or existing.revoked):
            raise CredentialBrokerError(f"MAX_CREDENTIAL_BINDINGS_EXCEEDED:{self.max_bindings}")
        if len(real_secret.encode("utf-8")) > 64 * 1024:
            raise CredentialBrokerError("SECRET_EXCEEDS_64KIB_LIMIT")
        # Reject partial AWS SigV4 configs & forbid body substitution on SigV4 bindings (prevents plaintext AWS key leak!)
        sigv4_fields = (aws_region, aws_service, aws_access_key_id)
        if any(sigv4_fields) and not all(sigv4_fields):
            raise CredentialBrokerError(
                "AWS_SIGV4_PARTIAL_CONFIG_FORBIDDEN: aws_region, aws_service, and aws_access_key_id must all be set"
            )
        if all(sigv4_fields) and allow_body_substitution:
            raise CredentialBrokerError(
                "AWS_SIGV4_BODY_SUBSTITUTION_FORBIDDEN: cannot substitute AWS secret key into request body"
            )
        placeholder = generate_credential_placeholder()
        binding = ScopedCredentialBinding(
            binding_id=binding_id,
            placeholder=placeholder,
            real_secret=real_secret,
            allowed_host=allowed_host.lower().rstrip("."),
            allowed_path_prefix=allowed_path_prefix or "/",
            allowed_methods=frozenset(
                m.upper() for m in (allowed_methods or {"GET", "POST", "PUT", "PATCH", "DELETE"})
            ),
            allow_body_substitution=allow_body_substitution,
            aws_region=aws_region,
            aws_service=aws_service,
            aws_access_key_id=aws_access_key_id,
        )
        self._bindings[binding_id] = binding
        return binding

    def update_binding_destination(self, binding_id: str, new_allowed_host: str) -> None:
        """Dify `destination_fields` defense: mutating target host IMMEDIATELY clears/revokes secret!"""
        existing = self._bindings.get(binding_id)
        if existing is None:
            return
        if existing.allowed_host != new_allowed_host.lower().rstrip("."):
            existing.real_secret = ""
            existing.revoked = True
            existing.allowed_host = new_allowed_host.lower().rstrip(".")
            self._record_audit(
                {
                    "event": "destination_changed_credential_wiped",
                    "binding_id": binding_id,
                    "new_host": existing.allowed_host,
                }
            )

    def revoke_binding(self, binding_id: str) -> bool:
        b = self._bindings.pop(binding_id, None)
        if b is not None:
            b.real_secret = ""
            b.revoked = True
            if len(self._revoked_tombstones) >= 20_000:
                self._revoked_tombstones = set(list(self._revoked_tombstones)[-10_000:])
            self._revoked_tombstones.add(binding_id)
            return True
        return False

    def transform_outbound_request(
        self,
        *,
        method: str,
        host: str,
        path: str,
        port: int,
        headers: dict[str, str],
        body: bytes = b"",
    ) -> BrokeredRequestOutput:
        """Substitute authorized placeholders at proxy egress boundary (strict Fail-Closed checks)."""
        norm_method = method.upper()
        norm_host = host.lower().rstrip(".")
        # Codex `mitm.rs:153`: rewrite `OPTIONS *` -> `/` so wildcard cannot borrow prefix hooks
        norm_path = "/" if (norm_method == "OPTIONS" and path == "*") else (path or "/")

        out_headers = dict(headers)
        out_body = body
        injected_ids: list[str] = []
        sigv4_resigned = False

        # Reject duplicate security-sensitive headers case-insensitively
        _dup_sensitive = frozenset({"content-encoding", "host", "authorization", "content-length"})
        seen_lower: set[str] = set()
        for hk in out_headers:
            low_k = hk.lower()
            if low_k in _dup_sensitive and low_k in seen_lower:
                raise CredentialBrokerError(f"DUPLICATE_SENSITIVE_HEADER_REJECTED:{low_k}")
            seen_lower.add(low_k)

        lower_hdr_map = {k.lower(): v for k, v in out_headers.items()}
        content_encoding = lower_hdr_map.get("content-encoding", "identity").strip().lower()
        body_mutated = False

        for binding in self._bindings.values():
            if binding.revoked or not binding.real_secret:
                continue
            ph = binding.placeholder
            ph_bytes = ph.encode("utf-8")
            in_headers = any(ph in v for v in out_headers.values())
            in_body = ph_bytes in out_body

            if not in_headers and not in_body:
                continue

            # Strictly verify 4-tuple: (https:443, host, path_prefix, method)
            if port != 443:
                raise CredentialBrokerError(f"CREDENTIAL_INJECTION_REQUIRES_HTTPS_443:port={port}")
            if norm_host != binding.allowed_host:
                raise CredentialBrokerError(
                    f"PLACEHOLDER_EXFIL_BLOCKED:binding={binding.binding_id}:host={norm_host}"
                )
            if not norm_path.startswith(binding.allowed_path_prefix):
                raise CredentialBrokerError(
                    f"PLACEHOLDER_PATH_SCOPE_DENIED:binding={binding.binding_id}:path={norm_path}"
                )
            if norm_method not in binding.allowed_methods:
                raise CredentialBrokerError(
                    f"PLACEHOLDER_METHOD_DENIED:binding={binding.binding_id}:method={norm_method}"
                )

            is_sigv4 = bool(binding.aws_region and binding.aws_service and binding.aws_access_key_id)
            if is_sigv4:
                if in_body:
                    raise CredentialBrokerError(
                        f"AWS_SIGV4_BODY_SUBSTITUTION_FORBIDDEN:binding={binding.binding_id}"
                    )
                if "STREAMING-AWS4-HMAC-SHA256-PAYLOAD" in lower_hdr_map.get("x-amz-content-sha256", ""):
                    raise CredentialBrokerError("AWS_SIGV4_STREAMING_PAYLOAD_UNSUPPORTED_FAIL_CLOSED")
                # NEVER substitute raw AWS secret into headers; strip placeholder/Authorization case-insensitively!
                for hk in [k for k, v in out_headers.items() if k.lower() == "authorization" or ph in v]:
                    out_headers.pop(hk, None)
                assert binding.aws_region and binding.aws_service and binding.aws_access_key_id
                out_headers.update(
                    self._compute_aws_sigv4_headers(
                        method=norm_method,
                        host=norm_host,
                        path=norm_path,
                        body=out_body,
                        access_key=binding.aws_access_key_id,
                        secret_key=binding.real_secret,
                        region=binding.aws_region,
                        service=binding.aws_service,
                    )
                )
                injected_ids.append(binding.binding_id)
                sigv4_resigned = True
                continue

            if in_headers:
                for hk, hv in list(out_headers.items()):
                    if ph in hv:
                        out_headers[hk] = hv.replace(ph, binding.real_secret)
                injected_ids.append(binding.binding_id)

            if in_body:
                if not binding.allow_body_substitution:
                    raise CredentialBrokerError(
                        f"BODY_SUBSTITUTION_NOT_ALLOWED:binding={binding.binding_id}"
                    )
                if len(out_body) > self.max_body_bytes:
                    raise CredentialBrokerError("BODY_SUBSTITUTION_EXCEEDS_16MIB_LIMIT")
                if content_encoding not in ("", "identity"):
                    raise CredentialBrokerError(
                        f"BODY_SUB_REJECTED_COMPRESSED:{content_encoding}"
                    )
                for hname in lower_hdr_map:
                    if hname in _FORBIDDEN_BODY_SUB_HEADERS or hname.startswith("x-amz-checksum-"):
                        raise CredentialBrokerError(f"BODY_SUB_REJECTED_SIGNED_DIGEST:{hname}")
                out_body = out_body.replace(ph_bytes, binding.real_secret.encode("utf-8"))
                body_mutated = True
                if binding.binding_id not in injected_ids:
                    injected_ids.append(binding.binding_id)

        if body_mutated:
            for hk in [k for k in out_headers if k.lower() == "content-length"]:
                out_headers.pop(hk, None)
            out_headers["Content-Length"] = str(len(out_body))

        self._record_audit(
            {
                "event": "egress_transformed",
                "host": norm_host,
                "path": norm_path,
                "method": norm_method,
                "injected_bindings": injected_ids,
                "sigv4_resigned": sigv4_resigned,
            }
        )
        return BrokeredRequestOutput(
            method=norm_method,
            host=norm_host,
            path=norm_path,
            headers=out_headers,
            body=out_body,
            injected_binding_ids=injected_ids,
            sigv4_resigned=sigv4_resigned,
        )

    def exchange_rfc8693_scoped_token(
        self,
        *,
        subject: str,
        actor_agent: str,
        audience: str,
        parent_scopes: set[str],
        requested_scopes: set[str],
        ttl_seconds: int = 600,
        max_requests: int = 200,
    ) -> ScopedExchangeToken:
        """RFC 8693 short-lived token exchange (5-15m TTL, monotonic scope narrowing, per-jti cap)."""
        if not (300 <= ttl_seconds <= 900):
            raise CredentialBrokerError("RFC8693_TTL_MUST_BE_BETWEEN_300_AND_900_SECONDS")
        # Monotonic delegation scope narrowing: child scopes MUST be subset of parent scopes!
        narrowed = sorted(parent_scopes.intersection(requested_scopes))
        if not narrowed:
            raise CredentialBrokerError("RFC8693_EMPTY_INTERSECTION_SCOPE_DENIED")
        now = time.time()
        tok = ScopedExchangeToken(
            jti=f"jti_{secrets.token_hex(12)}",
            subject=subject,
            actor_agent=actor_agent,
            audience=audience,
            scopes=narrowed,
            issued_at=now,
            expires_at=now + ttl_seconds,
            max_requests=max_requests,
        )
        if len(self._exchanged_tokens) >= 10_000:
            oldest = next(iter(self._exchanged_tokens))
            self._exchanged_tokens.pop(oldest, None)
        self._exchanged_tokens[tok.jti] = tok
        return tok

    def consume_exchanged_token(self, jti: str, *, expected_audience: str, now_ts: float | None = None) -> bool:
        """Enforce expiry, audience binding, and Goose-style atomic per-`jti` request cap."""
        tok = self._exchanged_tokens.get(jti)
        if tok is None:
            return False
        now = time.time() if now_ts is None else now_ts
        if now > tok.expires_at or tok.audience != expected_audience:
            return False
        if tok.used_requests >= tok.max_requests:
            return False
        tok.used_requests += 1
        return True

    @staticmethod
    def _compute_aws_sigv4_headers(
        *,
        method: str,
        host: str,
        path: str,
        body: bytes,
        access_key: str,
        secret_key: str,
        region: str,
        service: str,
    ) -> dict[str, str]:
        now = dt.datetime.now(dt.UTC)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")
        payload_hash = hashlib.sha256(body).hexdigest()
        parsed_uri = urllib.parse.urlsplit(path)
        canonical_uri = parsed_uri.path or "/"
        query_pairs = sorted(
            (
                urllib.parse.quote(k, safe="-_.~"),
                urllib.parse.quote(v, safe="-_.~"),
            )
            for k, v in urllib.parse.parse_qsl(parsed_uri.query, keep_blank_values=True)
        )
        canonical_query = "&".join(f"{k}={v}" for k, v in query_pairs)
        canonical_headers = (
            f"host:{host}\n"
            f"x-amz-content-sha256:{payload_hash}\n"
            f"x-amz-date:{amz_date}\n"
        )
        signed_headers = "host;x-amz-content-sha256;x-amz-date"
        canonical_request = (
            f"{method}\n{canonical_uri}\n{canonical_query}\n"
            f"{canonical_headers}\n{signed_headers}\n{payload_hash}"
        )
        credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
        string_to_sign = (
            f"AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n"
            f"{hashlib.sha256(canonical_request.encode('utf-8')).hexdigest()}"
        )

        def _sign(key: bytes, msg: str) -> bytes:
            return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

        k_date = _sign(("AWS4" + secret_key).encode("utf-8"), date_stamp)
        k_region = _sign(k_date, region)
        k_service = _sign(k_region, service)
        k_signing = _sign(k_service, "aws4_request")
        signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
        return {
            "x-amz-date": amz_date,
            "x-amz-content-sha256": payload_hash,
            "Authorization": (
                f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
                f"SignedHeaders={signed_headers}, Signature={signature}"
            ),
        }

    @property
    def audit_decisions(self) -> list[dict[str, object]]:
        return list(self._audit_decisions)
