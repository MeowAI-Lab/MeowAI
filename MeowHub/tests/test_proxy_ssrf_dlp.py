"""Security tests for :8041 Zero-Credential Egress Proxy, Dial-Time DNS Pinning, SigV4 & 8-Enc DLP."""

from __future__ import annotations

import base64
from urllib.parse import quote

import pytest
from pydantic import ValidationError

from meowhub.config import HubSettings
from meowhub.proxy import (
    CredentialBrokerError,
    DialTimeDnsPinningGuard,
    EightEncodingStreamRedactor,
    SsrfBlockedError,
    ZeroCredentialBroker,
    is_forbidden_ip,
    redact_byok_telemetry_copy,
    scrub_urls_for_logs,
    strip_cross_host_redirect_headers,
    strip_invisible_unicode,
)


@pytest.mark.security
def test_config_fail_closed_security_redlines() -> None:
    with pytest.raises(ValidationError):
        HubSettings(hmac_signing_secret="short")
    with pytest.raises(ValidationError):
        HubSettings(vault_master_key_hex="00" * 32)
    with pytest.raises(ValidationError):
        HubSettings(cors_allowed_origins=["*"], cors_allow_credentials=True)
    with pytest.raises(ValidationError):
        HubSettings(inner_llm_max_retries=2)
    with pytest.raises(ValidationError):
        HubSettings(proxy_allow_redirects=True)


@pytest.mark.security
def test_dial_time_dns_pinning_ssrf_ipv6_nat64_imdsv6_and_redirects() -> None:
    # Unwraps IPv4-mapped, NAT64 RFC 6052, 6to4, hex/dec obfuscated IPv4, CGNAT, IMDSv6
    for bad_ip in (
        "127.0.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "0x7f000001",
        "2130706433",
        "0177.0.0.1",
        "::ffff:169.254.169.254",
        "64:ff9b::169.254.169.254",
        "fd00:ec2::254",
    ):
        blocked, _ = is_forbidden_ip(bad_ip)
        assert blocked is True, f"Expected forbidden IP: {bad_ip}"

    guard = DialTimeDnsPinningGuard(
        allowed_domains={"api.github.com", "rebind.test"},
        resolver_override={
            "api.github.com": ["140.82.121.6"],
            "rebind.test": ["140.82.121.6", "10.0.0.5"],  # dual-A-record rebinding!
        },
    )
    # Normalizes trailing DNS root dot identically
    pinned = guard.validate_and_pin("https://api.github.com./repos/org-default")
    assert pinned.pinned_ip == "140.82.121.6" and pinned.hostname == "api.github.com"

    # Blocks dual-A-record DNS rebinding, DoH bypass, Host header mismatch, inline creds
    with pytest.raises(SsrfBlockedError):
        guard.validate_and_pin("https://rebind.test/x")
    with pytest.raises(SsrfBlockedError):
        guard.validate_and_pin("https://dns.google/dns-query")
    with pytest.raises(SsrfBlockedError):
        guard.validate_and_pin("https://api.github.com/repos", host_header="evil.tld")
    with pytest.raises(SsrfBlockedError):
        guard.validate_and_pin("https://user:pass@api.github.com/repos")

    # Cross-host redirect strips Authorization & Cookie (anti-GHSA-565j)
    hdrs = {"Authorization": "Bearer secret", "Cookie": "sid=1", "Accept": "application/json"}
    stripped = strip_cross_host_redirect_headers(
        original_url="https://api.github.com/a",
        redirect_url="https://attacker.tld/b",
        headers=hdrs,
    )
    assert "Authorization" not in stripped and "Cookie" not in stripped and stripped["Accept"] == "application/json"


@pytest.mark.security
def test_placeholder_swap_body_fail_closed_options_sigv4_rfc8693_and_destination_reset() -> None:
    broker = ZeroCredentialBroker()
    b = broker.register_binding(
        binding_id="gh1",
        real_secret="ghp_SuperSecretToken1234567890",
        allowed_host="api.github.com",
        allowed_path_prefix="/repos/org-default/",
        allowed_methods={"GET", "POST", "OPTIONS"},
        allow_body_substitution=True,
    )
    assert b.placeholder.startswith("meowhc_") and b.real_secret not in b.placeholder

    # Legit header + body injection on HTTPS:443
    res = broker.transform_outbound_request(
        method="POST",
        host="api.github.com",
        path="/repos/org-default/fw",
        port=443,
        headers={"Authorization": f"Bearer {b.placeholder}"},
        body=f"tok={b.placeholder}".encode(),
    )
    assert res.headers["Authorization"] == "Bearer ghp_SuperSecretToken1234567890"
    assert res.body == b"tok=ghp_SuperSecretToken1234567890"

    # OPTIONS * rewritten to `/` cannot borrow `/repos/org-default/` prefix!
    with pytest.raises(CredentialBrokerError):
        broker.transform_outbound_request(
            method="OPTIONS",
            host="api.github.com",
            path="*",
            port=443,
            headers={"Authorization": f"Bearer {b.placeholder}"},
        )

    # Compressed body & pre-signed digest headers FAIL CLOSED
    with pytest.raises(CredentialBrokerError):
        broker.transform_outbound_request(
            method="POST",
            host="api.github.com",
            path="/repos/org-default/fw",
            port=443,
            headers={"Content-Encoding": "gzip"},
            body=b.placeholder.encode(),
        )
    with pytest.raises(CredentialBrokerError):
        broker.transform_outbound_request(
            method="POST",
            host="api.github.com",
            path="/repos/org-default/fw",
            port=443,
            headers={"Content-MD5": "deadbeef"},
            body=b.placeholder.encode(),
        )

    # AWS SigV4 Proxy Re-Signing
    s3_b = broker.register_binding(
        binding_id="aws1",
        real_secret="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        allowed_host="s3.cn-shanghai.amazonaws.com",
        allowed_path_prefix="/org-default-artifacts/",
        aws_region="cn-shanghai",
        aws_service="s3",
        aws_access_key_id="AKIAIOSFODNN7EXAMPLE",
    )
    s3_out = broker.transform_outbound_request(
        method="GET",
        host="s3.cn-shanghai.amazonaws.com",
        path="/org-default-artifacts/fw.bin",
        port=443,
        headers={"X-Placeholder": s3_b.placeholder},
    )
    assert s3_out.sigv4_resigned is True and "AWS4-HMAC-SHA256" in s3_out.headers["Authorization"]

    # Dify `destination_fields`: changing host immediately wipes secret!
    broker.update_binding_destination("gh1", "evil.attacker.tld")
    out_after_wipe = broker.transform_outbound_request(
        method="GET",
        host="evil.attacker.tld",
        path="/repos/org-default/fw",
        port=443,
        headers={"Authorization": f"Bearer {b.placeholder}"},
    )
    assert out_after_wipe.injected_binding_ids == []

    # RFC 8693 monotonic scope narrowing + Goose per-`jti` request cap
    tok = broker.exchange_rfc8693_scoped_token(
        subject="usr_lin",
        actor_agent="claude-code",
        audience="https://mcp.org-default.internal",
        parent_scopes={"repo:read", "wiki:read"},
        requested_scopes={"repo:read", "admin:delete"},
        ttl_seconds=600,
        max_requests=2,
    )
    assert tok.scopes == ["repo:read"]
    assert broker.consume_exchanged_token(tok.jti, expected_audience="https://mcp.org-default.internal") is True
    assert broker.consume_exchanged_token(tok.jti, expected_audience="https://mcp.org-default.internal") is True
    assert broker.consume_exchanged_token(tok.jti, expected_audience="https://mcp.org-default.internal") is False


@pytest.mark.security
def test_eight_encoding_streaming_dlp_and_log_scrubbers() -> None:
    secret = "TopSecretPlatformKey987654"
    dlp = EightEncodingStreamRedactor([secret])

    # Catch raw, reversed, base64 (offset 1!), hex, URL-encoded, AND split across chunks!
    b64_off1 = base64.b64encode(b"A" + secret.encode()).decode()
    hex_enc = secret.encode().hex()
    url_enc = quote(secret, safe="")
    rev_enc = secret[::-1]
    for sample in (secret, rev_enc, b64_off1, hex_enc, url_enc):
        cleaned, hits = dlp.redact_text(f"payload={sample}")
        assert hits >= 1 and secret not in cleaned and sample not in cleaned

    # Split secret mid-stream across two pipe chunks
    part1 = dlp.feed_chunk("prefix_" + secret[:10])
    part2 = dlp.feed_chunk(secret[10:] + "_suffix")
    tail = dlp.flush()
    full_stream = part1 + part2 + tail
    assert secret not in full_stream and "[REDACTED_SECRET]" in full_stream

    assert strip_invisible_unicode("sk-\u200b123\ufeff") == "sk-123"
    assert scrub_urls_for_logs("https://api.github.com/repo?token=abc") == "https://api.github.com/***"
    redacted_byok = redact_byok_telemetry_copy({"provider": "openai", "byok": {"api_key": "sk-secret"}})
    assert redacted_byok["byok"] == "[redacted]"
