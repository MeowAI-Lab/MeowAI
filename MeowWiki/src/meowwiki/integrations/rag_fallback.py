"""Loose-coupled Remote MeowRAG Evidence Fallback Client (independent `aud=meowrag`, zero Token Passthrough)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from meowwiki.domain.context import RequestContext

RagRetrieveBackend = Callable[[RequestContext, str, int], Awaitable[list[dict[str, Any]]]]


@dataclass(slots=True)
class RemoteRagFallbackClient:
    """Invokes external MeowRAG `/v1/retrieve` ONLY when MeowWiki hits low-score/contested/open-question."""

    rag_base_url: str | None = None
    service_token: str | None = None  # Independent aud=meowrag service credential (NEVER caller token!)
    backend_fn: RagRetrieveBackend | None = None
    fallback_score_threshold: float = 0.55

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
            import httpx

            headers: dict[str, str] = {"X-Audience": "meowrag"}
            if self.service_token:
                headers["Authorization"] = f"Bearer {self.service_token}"
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(
                    f"{self.rag_base_url.rstrip('/')}/v1/query",
                    json={"question": query, "top_k": top_k},
                    headers=headers,
                )
                resp.raise_for_status()
                return {"triggered": True, "reason": "http_meowrag_fallback", "rag_evidence": resp.json()}

        return {"triggered": False, "reason": "rag_fallback_not_configured", "rag_evidence": []}
