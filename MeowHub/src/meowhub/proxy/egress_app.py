"""Independent Zero-Credential Outbound Egress Proxy FastAPI Server (:8041)."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from meowhub import __version__
from meowhub.proxy.credential_broker import CredentialBrokerError, ZeroCredentialBroker
from meowhub.proxy.dlp_redactor import EightEncodingStreamRedactor, scrub_urls_for_logs
from meowhub.proxy.ssrf_dns import DialTimeDnsPinningGuard, SsrfBlockedError


class RegisterBindingRequest(BaseModel):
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
    method: str = "POST"
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    body_text: str = ""
    simulate_upstream_response: str | None = None  # Used in zero-Docker offline mode


def create_egress_proxy_app(
    *,
    dns_guard: DialTimeDnsPinningGuard | None = None,
    broker: ZeroCredentialBroker | None = None,
    redactor: EightEncodingStreamRedactor | None = None,
) -> FastAPI:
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
    cred_broker = broker or ZeroCredentialBroker()
    dlp = redactor or EightEncodingStreamRedactor()

    app = FastAPI(title="MeowHub Zero-Credential Outbound Egress Proxy", version=__version__)
    app.state.dns_guard = guard
    app.state.broker = cred_broker
    app.state.dlp = dlp

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "meowhub-egress-proxy",
            "version": __version__,
            "allow_redirects": False,
            "allowed_domains_count": len(guard.allowed_domains),
        }

    @app.post("/proxy/bindings")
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
        # NEVER return real_secret; ONLY return the opaque non-secret placeholder!
        return {
            "binding_id": b.binding_id,
            "placeholder": b.placeholder,
            "allowed_host": b.allowed_host,
            "allowed_path_prefix": b.allowed_path_prefix,
        }

    @app.post("/proxy/forward")
    async def forward_egress(req: ForwardEgressRequest) -> dict[str, Any]:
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

        raw_response = req.simulate_upstream_response or (
            f"OK upstream={pinned.hostname}({pinned.pinned_ip}) path={transformed.path}"
        )
        scrubbed_resp, redactions = dlp.redact_text(raw_response)
        return {
            "status_code": 200,
            "pinned_ip": pinned.pinned_ip,
            "sni_host": pinned.sni_host,
            "rewritten_path": transformed.path,
            "injected_binding_ids": transformed.injected_binding_ids,
            "sigv4_resigned": transformed.sigv4_resigned,
            "accept_encoding_enforced": pinned.safe_accept_encoding,
            "scrubbed_url_log": scrub_urls_for_logs(req.url),
            "dlp_redactions": redactions,
            "response_body": scrubbed_resp,
        }

    @app.get("/proxy/audit")
    async def get_audit() -> dict[str, Any]:
        return {"decisions": cred_broker.audit_decisions}

    return app
