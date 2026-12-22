"""Independent Zero-Credential Outbound Egress Proxy FastAPI Server (:8041)."""

from __future__ import annotations

import hmac
import os
import secrets
import urllib.parse
from typing import Any

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException
from meowcore.config_base import resolve_allowed_hosts
from meowcore.http_ops import DnsRebindingGuardMiddleware
from pydantic import BaseModel, ConfigDict, Field

from meowhub import __version__
from meowhub.config import ProxySettings
from meowhub.proxy.credential_broker import CredentialBrokerError, ZeroCredentialBroker
from meowhub.proxy.dlp_redactor import EightEncodingStreamRedactor, scrub_urls_for_logs
from meowhub.proxy.ssrf_dns import DialTimeDnsPinningGuard, SsrfBlockedError

_SCRUBBED_RESP_HEADERS = frozenset({"authorization", "proxy-authorization", "set-cookie"})
_MAX_UPSTREAM_RESPONSE_BYTES = 16 * 1024 * 1024  # 16 MiB stream cap


class RegisterBindingRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    binding_id: str
    real_secret: str
    allowed_host: str
    allowed_path_prefix: str = "/"
    allowed_methods: list[str] = Field(default_factory=lambda: ["GET", "POST"])
    allow_body_substitution: bool = False
    aws_region: str | None = None
    aws_service: str | None = None
    aws_access_key_id: str | None = None


class ForwardEgressRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    method: str = "POST"
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    body_text: str = ""
    simulate_upstream_response: str | None = None  # Used ONLY in zero-Docker offline simulate mode
    timeout_seconds: float = Field(default=30.0, gt=0.0, le=120.0)


def create_egress_proxy_app(
    *,
    dns_guard: DialTimeDnsPinningGuard | None = None,
    broker: ZeroCredentialBroker | None = None,
    redactor: EightEncodingStreamRedactor | None = None,
    http_transport: httpx.AsyncBaseTransport | None = None,
    live_forward: bool | None = None,
    settings: ProxySettings | None = None,
    control_token: str | None = None,
    allowed_hosts: frozenset[str] | None = None,
    require_tunnel_token: bool = False,
) -> FastAPI:
    cfg = settings or ProxySettings()
    guard = dns_guard or DialTimeDnsPinningGuard(
        allowed_domains={
            "api.openai.com",
            "api.anthropic.com",
            "generativelanguage.googleapis.com",
            "api.github.com",
            "s3.cn-shanghai.amazonaws.com",
        },
        resolver_override={
            "api.openai.com": ["104.18.7.192"],
            "api.anthropic.com": ["160.79.104.10"],
            "generativelanguage.googleapis.com": ["142.250.72.202"],
            "api.github.com": ["140.82.121.6"],
            "s3.cn-shanghai.amazonaws.com": ["52.219.88.10"],
        },
    )
    cred_broker = broker or ZeroCredentialBroker(
        max_body_bytes=cfg.proxy_max_body_sub_bytes,
        max_bindings=cfg.proxy_max_bindings,
    )
    dlp = redactor or EightEncodingStreamRedactor()
    env_mode = os.environ.get("MEOWHUB_PROXY_FORWARD_MODE", cfg.proxy_forward_mode).strip().lower()
    use_live_http = (
        live_forward
        if live_forward is not None
        else (http_transport is not None or env_mode == "live")
    )
    effective_control_token = control_token or cfg.proxy_control_token
    tunnel_tokens: dict[str, str] = {}

    def _require_control_auth(authorization: str | None = Header(default=None)) -> None:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="PROXY_CONTROL_TOKEN_REQUIRED")
        raw = authorization.removeprefix("Bearer ").strip()
        if not hmac.compare_digest(raw, effective_control_token):
            raise HTTPException(status_code=403, detail="INVALID_PROXY_CONTROL_TOKEN")

    def _require_tunnel_auth(
        x_meowhub_tunnel_token: str | None = Header(default=None, alias="X-MeowHub-Tunnel-Token"),
        authorization: str | None = Header(default=None),
    ) -> None:
        if not require_tunnel_token and not tunnel_tokens:
            return
        candidate = (x_meowhub_tunnel_token or "").strip()
        if not candidate and authorization and authorization.startswith("Bearer "):
            candidate = authorization.removeprefix("Bearer ").strip()
        if not candidate:
            raise HTTPException(status_code=401, detail="PROXY_TUNNEL_TOKEN_REQUIRED")
        if hmac.compare_digest(candidate, effective_control_token):
            return
        if not any(hmac.compare_digest(candidate, tok) for tok in tunnel_tokens.values()):
            raise HTTPException(status_code=403, detail="INVALID_PROXY_TUNNEL_TOKEN")

    app = FastAPI(title="MeowHub Zero-Credential Outbound Egress Proxy", version=__version__)
    effective_hosts = (
        allowed_hosts
        if allowed_hosts is not None
        else resolve_allowed_hosts("meowhub-proxy", extra_hosts=("meowhub",))
    )
    app.add_middleware(DnsRebindingGuardMiddleware, allowed_hosts=effective_hosts)
    app.state.dns_guard = guard
    app.state.broker = cred_broker
    app.state.dlp = dlp
    app.state.live_forward = use_live_http
    app.state.control_token = effective_control_token
    app.state.tunnel_tokens = tunnel_tokens

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "meowhub-egress-proxy",
            "version": __version__,
            "allow_redirects": False,
            "live_forward": use_live_http,
            "allowed_domains_count": len(guard.allowed_domains),
        }

    @app.get("/readyz")
    async def readyz() -> dict[str, Any]:
        return {
            "status": "ready",
            "ready": True,
            "service": "meowhub-egress-proxy",
            "version": __version__,
            "live_forward": use_live_http,
        }

    @app.post("/proxy/bindings", dependencies=[Depends(_require_control_auth)])
    async def register_binding(req: RegisterBindingRequest) -> dict[str, Any]:
        try:
            b = cred_broker.register_binding(
                binding_id=req.binding_id,
                real_secret=req.real_secret,
                allowed_host=req.allowed_host,
                allowed_path_prefix=req.allowed_path_prefix,
                allowed_methods=set(req.allowed_methods),
                allow_body_substitution=req.allow_body_substitution,
                aws_region=req.aws_region,
                aws_service=req.aws_service,
                aws_access_key_id=req.aws_access_key_id,
            )
            dlp.register_secret(req.real_secret)
        except CredentialBrokerError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        tunnel_tok = secrets.token_urlsafe(32)
        tunnel_tokens[b.binding_id] = tunnel_tok
        # NEVER return real_secret; ONLY return the opaque non-secret placeholder & scoped tunnel token!
        return {
            "binding_id": b.binding_id,
            "placeholder": b.placeholder,
            "tunnel_token": tunnel_tok,
            "allowed_host": b.allowed_host,
            "allowed_path_prefix": b.allowed_path_prefix,
        }

    @app.delete("/proxy/bindings/{binding_id}", dependencies=[Depends(_require_control_auth)])
    async def revoke_binding(binding_id: str) -> dict[str, Any]:
        revoked = cred_broker.revoke_binding(binding_id)
        tunnel_tokens.pop(binding_id, None)
        return {"binding_id": binding_id, "revoked": revoked}

    @app.post("/proxy/forward", dependencies=[Depends(_require_tunnel_auth)])
    async def forward_egress(req: ForwardEgressRequest) -> dict[str, Any]:
        if use_live_http and req.simulate_upstream_response is not None:
            raise HTTPException(
                status_code=400,
                detail="SIMULATE_UPSTREAM_RESPONSE_FORBIDDEN_IN_LIVE_MODE",
            )
        try:
            pinned = guard.validate_and_pin(
                req.url,
                host_header=req.headers.get("Host") or req.headers.get("host"),
                allow_http_plain=False,
            )
            transformed = cred_broker.transform_outbound_request(
                method=req.method,
                host=pinned.hostname,
                path=pinned.path,
                port=pinned.port,
                headers=req.headers,
                body=req.body_text.encode("utf-8"),
            )
        except (SsrfBlockedError, CredentialBrokerError) as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

        status_code = 200
        upstream_forwarded = False
        safe_resp_headers: dict[str, str] = {}

        if req.simulate_upstream_response is not None:
            raw_response = req.simulate_upstream_response
        elif use_live_http:
            # Strip ALL case-variants of Accept-Encoding & Host before setting pinned values!
            outbound_headers = {
                k: v
                for k, v in transformed.headers.items()
                if k.lower() not in ("accept-encoding", "host")
            }
            outbound_headers["Accept-Encoding"] = pinned.safe_accept_encoding
            outbound_headers["Host"] = (
                pinned.hostname
                if (pinned.scheme == "https" and pinned.port == 443) or (pinned.scheme == "http" and pinned.port == 80)
                else f"{pinned.hostname}:{pinned.port}"
            )
            # Dial pinned IP directly with explicit TLS SNI hostname to eliminate DNS-rebinding TOCTOU!
            if http_transport is None:
                parsed = urllib.parse.urlsplit(req.url)
                ip_host = f"[{pinned.pinned_ip}]" if ":" in pinned.pinned_ip else pinned.pinned_ip
                target_url = urllib.parse.urlunsplit(
                    (parsed.scheme, f"{ip_host}:{pinned.port}", parsed.path or "/", parsed.query, "")
                )
                req_extensions: dict[str, Any] = {"sni_hostname": pinned.hostname.encode("ascii")}
            else:
                target_url = req.url
                req_extensions = {}

            try:
                async with (
                    httpx.AsyncClient(
                        timeout=req.timeout_seconds,
                        follow_redirects=False,
                        transport=http_transport,
                    ) as client,
                    client.stream(
                        method=transformed.method,
                        url=target_url,
                        headers=outbound_headers,
                        content=transformed.body,
                        extensions=req_extensions,
                    ) as upstream_resp,
                ):
                        if 300 <= upstream_resp.status_code < 400:
                            raise HTTPException(
                                status_code=403,
                                detail=f"UPSTREAM_REDIRECT_BLOCKED_FAIL_CLOSED:{upstream_resp.status_code}",
                            )
                        status_code = upstream_resp.status_code
                        chunks = bytearray()
                        async for chunk in upstream_resp.aiter_bytes(65536):
                            if len(chunks) + len(chunk) > _MAX_UPSTREAM_RESPONSE_BYTES:
                                raise HTTPException(
                                    status_code=502,
                                    detail="UPSTREAM_RESPONSE_EXCEEDS_16MIB_CAP",
                                )
                            chunks.extend(chunk)
                        raw_response = chunks.decode("utf-8", errors="replace")
                        upstream_forwarded = True
                        for hk, hv in upstream_resp.headers.items():
                            if hk.lower() not in _SCRUBBED_RESP_HEADERS:
                                scrubbed_hv, _ = dlp.redact_text(hv)
                                safe_resp_headers[hk] = scrubbed_hv
            except HTTPException:
                raise
            except httpx.HTTPError as exc:
                raise HTTPException(
                    status_code=502,
                    detail=f"UPSTREAM_EGRESS_ERROR: {type(exc).__name__}",
                ) from exc
        else:
            raw_response = (
                f"OK upstream={pinned.hostname}({pinned.pinned_ip}) path={transformed.path}"
            )

        scrubbed_resp, redactions = dlp.redact_text(raw_response)
        return {
            "status_code": status_code,
            "upstream_forwarded": upstream_forwarded,
            "pinned_ip": pinned.pinned_ip,
            "sni_host": pinned.sni_host,
            "rewritten_path": transformed.path,
            "injected_binding_ids": transformed.injected_binding_ids,
            "sigv4_resigned": transformed.sigv4_resigned,
            "accept_encoding_enforced": pinned.safe_accept_encoding,
            "scrubbed_url_log": scrub_urls_for_logs(req.url),
            "dlp_redactions": redactions,
            "response_headers": safe_resp_headers,
            "response_body": scrubbed_resp,
        }

    @app.get("/proxy/audit", dependencies=[Depends(_require_control_auth)])
    async def get_audit() -> dict[str, Any]:
        return {"decisions": cred_broker.audit_decisions}

    return app
