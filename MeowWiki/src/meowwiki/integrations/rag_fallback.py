"""Loose-coupled Remote MeowRAG Evidence Fallback Client (independent `aud=meowrag`, zero Token Passthrough)."""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from meowcore.security import validate_url_ssrf

from meowwiki.domain.context import RequestContext
from meowwiki.transports.auth import issue_dev_jwt

RagRetrieveBackend = Callable[[RequestContext, str, int], Awaitable[list[dict[str, Any]]]]


@dataclass(slots=True)
class RemoteRagFallbackClient:
    """Invokes external MeowRAG `/v1/query` ONLY when MeowWiki hits low-score/contested/open-question."""

    rag_base_url: str | None = None
    service_token: str | None = None  # Static fallback ONLY if rag_jwt_secret is unset (never caller token!)
    rag_jwt_secret: str | None = None
    rag_audience: str = "https://meowrag.local/api"
    backend_fn: RagRetrieveBackend | None = None
    fallback_score_threshold: float = 0.55
    allow_private_network: bool = False
    transport: Any | None = None
    _consecutive_failures: int = field(default=0, init=False, repr=False)
    _circuit_open_until: float = field(default=0.0, init=False, repr=False)

    def _build_auth_headers(self, ctx: RequestContext) -> dict[str, str]:
        headers: dict[str, str] = {"X-Audience": "meowrag", "Accept": "application/json"}
        if self.rag_jwt_secret:
            scoped_tok = issue_dev_jwt(
                tenant_id=ctx.tenant_id,
                user_id=ctx.user_id,
                acl_roles=sorted(ctx.acl_roles),
                audience=self.rag_audience,
                secret=self.rag_jwt_secret,
                ttl_seconds=120,
            )
            headers["Authorization"] = f"Bearer {scoped_tok}"
        elif self.service_token:
            headers["Authorization"] = f"Bearer {self.service_token}"
        return headers

    async def fallback_if_needed(
        self,
        ctx: RequestContext,
        *,
        query: str,
        wiki_top_score: float,
        wiki_contested: bool = False,
        verify_verbatim: bool = False,
        top_k: int = 4,
    ) -> dict[str, Any]:
        needs_fallback = verify_verbatim or wiki_contested or (wiki_top_score < self.fallback_score_threshold)
        if not needs_fallback:
            return {"triggered": False, "reason": "wiki_sufficient", "rag_evidence": []}

        if self.backend_fn is not None:
            hits = await self.backend_fn(ctx, query, top_k)
            return {"triggered": True, "reason": "remote_rag_l3_evidence", "rag_evidence": hits}

        if self.rag_base_url:
            if time.monotonic() < self._circuit_open_until:
                return {"triggered": False, "reason": "rag_fallback_circuit_open", "rag_evidence": []}
            target_url = f"{self.rag_base_url.rstrip('/')}/v1/query"
            if not self.allow_private_network and self.transport is None:
                validate_url_ssrf(target_url)

            import httpx

            headers = self._build_auth_headers(ctx)
            try:
                async with httpx.AsyncClient(
                    timeout=10.0,
                    transport=self.transport,
                    follow_redirects=False,
                ) as client:
                    resp = await client.post(
                        target_url,
                        json={"question": query, "top_k": top_k},
                        headers=headers,
                    )
                    resp.raise_for_status()
                    self._consecutive_failures = 0
                    self._circuit_open_until = 0.0
                    return {"triggered": True, "reason": "http_meowrag_fallback", "rag_evidence": resp.json()}
            except Exception:
                self._consecutive_failures += 1
                if self._consecutive_failures >= 3:
                    self._circuit_open_until = time.monotonic() + 30.0
                return {"triggered": False, "reason": "rag_fallback_degraded", "rag_evidence": []}

        return {"triggered": False, "reason": "rag_fallback_not_configured", "rag_evidence": []}
