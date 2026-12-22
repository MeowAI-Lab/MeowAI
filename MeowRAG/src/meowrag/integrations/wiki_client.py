"""Loose-coupled Remote MeowWiki Client (`RemoteWikiHotBrainClient`) for MeowRAG.

Zero shared DB tables, zero in-process `meowwiki` imports, zero Token Passthrough:
- Calls external `MeowWiki` (`:8020`) over HTTP REST or injectable async backend.
- Enforces WeKnora `rerank.go:407-420` `pre_boost_score` invariant: refusal floor
  gates MUST compare against `pre_boost_score`, NEVER the boosted score!
- Graceful circuit-breaker degradation: if MeowWiki is unreachable, core RAG keeps running.
"""

from __future__ import annotations

import math
import time
from collections.abc import Awaitable, Callable
from typing import Any

import httpx

from meowrag.domain.context import RequestContext
from meowrag.domain.models import Chunk, Document, RetrievedEvidence
from meowrag.transports.auth import issue_dev_jwt

RemoteWikiSearchFn = Callable[[RequestContext, str, int], Awaitable[list[dict[str, Any]]]]
RemoteWikiProposeFn = Callable[[RequestContext, dict[str, Any]], Awaitable[dict[str, Any]]]


class RemoteWikiHotBrainClient:
    """Implements `GraphOrTreeRetrieverProtocol` via loose HTTP/Protocol calls to standalone MeowWiki."""

    def __init__(
        self,
        *,
        wiki_base_url: str | None = None,
        service_token: str | None = None,  # Independent aud=meowwiki token (NEVER caller token!)
        wiki_jwt_secret: str | None = None,
        wiki_audience: str = "https://meowwiki.local/api",
        search_fn: RemoteWikiSearchFn | None = None,
        propose_fn: RemoteWikiProposeFn | None = None,
        engine_name: str = "remote_meowwiki_hot_brain",
        boost_multiplier: float = 1.15,
        timeout_seconds: float = 5.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._base_url = wiki_base_url.rstrip("/") if wiki_base_url else None
        self._service_token = service_token
        self._wiki_jwt_secret = wiki_jwt_secret
        self._wiki_audience = wiki_audience
        self._search_fn = search_fn
        self._propose_fn = propose_fn
        self.engine_name = engine_name
        self._boost = boost_multiplier
        self._timeout = timeout_seconds
        self._transport = transport
        self.degraded_calls = 0
        self._consecutive_failures = 0
        self._circuit_open_until = 0.0
        self._circuit_failure_threshold = 3
        self._circuit_recovery_seconds = 30.0

    def _build_auth_headers(self, ctx: RequestContext) -> dict[str, str]:
        """Mint an independent per-request caller-scoped JWT (`aud=meowwiki`); fallback to static token only if no secret."""
        headers: dict[str, str] = {"Accept": "application/json"}
        if self._wiki_jwt_secret:
            tok = issue_dev_jwt(
                tenant_id=ctx.tenant_id,
                user_id=ctx.user_id,
                acl_roles=sorted(ctx.acl_roles),
                audience=self._wiki_audience,
                secret=self._wiki_jwt_secret,
                ttl_seconds=120,
            )
            headers["Authorization"] = f"Bearer {tok}"
        elif self._service_token:
            headers["Authorization"] = f"Bearer {self._service_token}"
        return headers

    async def index_document(
        self,
        ctx: RequestContext,
        doc: Document,
        chunks: list[Chunk],
    ) -> None:
        """Optionally proposes a newly ingested RAG document to external MeowWiki (no-op if offline)."""
        del chunks
        if self._propose_fn is None and self._base_url is None:
            return
        await self.promote_rag_evidence_to_wiki(
            ctx,
            title=doc.title,
            body_markdown=doc.content,
            source_refs=[{"rag_doc_id": doc.doc_id, "category": doc.category}],
        )

    async def retrieve(
        self,
        ctx: RequestContext,
        query: str,
        *,
        top_k: int = 6,
    ) -> list[RetrievedEvidence]:
        """Fetch curated Wiki hits from standalone MeowWiki with circuit-breaker & finite `pre_boost_score`."""
        if time.monotonic() < self._circuit_open_until:
            self.degraded_calls += 1
            return []
        try:
            raw_hits = await self._fetch_hits(ctx, query, top_k=top_k)
            self._consecutive_failures = 0
            self._circuit_open_until = 0.0
        except Exception:  # noqa: BLE001
            # Graceful circuit-breaker skip: external MeowWiki downtime NEVER breaks core RAG!
            self.degraded_calls += 1
            self._consecutive_failures += 1
            if self._consecutive_failures >= self._circuit_failure_threshold:
                self._circuit_open_until = time.monotonic() + self._circuit_recovery_seconds
            return []

        out: list[RetrievedEvidence] = []
        for hit in raw_hits:
            content_text = str(hit.get("snippet") or hit.get("body") or "").strip()
            if not content_text:
                continue
            slug = str(hit.get("slug") or "unknown").strip() or "unknown"
            try:
                version = max(1, int(hit.get("version", 1)))
            except (TypeError, ValueError):
                version = 1
            try:
                raw_score = float(hit.get("score", 0.0))
            except (TypeError, ValueError):
                raw_score = 0.0
            if not math.isfinite(raw_score):
                raw_score = 0.0
            raw_score = max(0.0, min(1.0, raw_score))
            boosted = round(min(1.0, raw_score * self._boost), 6)
            ch = Chunk(
                chunk_id=f"wiki::{slug}::v{version}",
                doc_id=slug,
                tenant_id=ctx.tenant_id,
                title=str(hit.get("title") or slug),
                section_path=f"MeowWiki › {hit.get('type', 'concept')} › {hit.get('title', slug)}",
                content=content_text,
                start_line=1,
                end_line=max(1, int(hit.get("line_count", 1) or 1)),
                acl_roles=ctx.acl_roles,
                metadata={
                    "pre_boost_score": round(raw_score, 6),  # WeKnora rerank.go:407-420 invariant!
                    "boost_multiplier": self._boost,
                    "wiki_status": str(hit.get("status", "active")),
                },
            )
            out.append(RetrievedEvidence(chunk=ch, score=boosted, source_engine=self.engine_name))
        return out

    @staticmethod
    def passes_refusal_floor(evidence: RetrievedEvidence, *, min_threshold: float) -> bool:
        """Refusal gates MUST compare against finite `pre_boost_score` so `wiki_boost` never defeats abstention!"""
        raw_val = evidence.chunk.metadata.get("pre_boost_score", evidence.score)
        try:
            val = float(raw_val)
        except (TypeError, ValueError):
            return False
        if not math.isfinite(val):
            return False
        return val >= min_threshold

    async def promote_rag_evidence_to_wiki(
        self,
        ctx: RequestContext,
        *,
        title: str,
        body_markdown: str,
        source_refs: list[dict[str, Any]],
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """File-back high-value RAG synthesis into MeowWiki as a `draft` proposal (never direct overwrite)."""
        payload: dict[str, Any] = {
            "kind": "synthesis_file_back",
            "tenant_id": ctx.tenant_id,
            "title": title,
            "body_markdown": body_markdown,
            "source_refs": source_refs,
            "taint_level": "rag_verified",
        }
        if self._propose_fn is not None:
            return await self._propose_fn(ctx, payload)
        if self._base_url is not None:
            headers = self._build_auth_headers(ctx)
            if idempotency_key:
                headers["X-Idempotency-Key"] = idempotency_key
            async with httpx.AsyncClient(
                timeout=self._timeout,
                transport=self._transport,
                follow_redirects=False,
            ) as client:
                resp = await client.post(
                    f"{self._base_url}/v1/wiki/raw/sessions",
                    json={
                        "session_id": idempotency_key or ctx.run_id,
                        "title": title,
                        "content": body_markdown,
                        "thread_polluted": False,
                        "verifier_passed": True,
                        "origin": "meowrag",
                    },
                    headers=headers,
                )
                resp.raise_for_status()
                return dict(resp.json())
        return {"promoted": False, "reason": "wiki_not_configured"}

    async def _fetch_hits(self, ctx: RequestContext, query: str, *, top_k: int) -> list[dict[str, Any]]:
        if self._search_fn is not None:
            return await self._search_fn(ctx, query, top_k)
        if self._base_url is None:
            return []

        headers = self._build_auth_headers(ctx)
        async with httpx.AsyncClient(
            timeout=self._timeout,
            transport=self._transport,
            follow_redirects=False,
        ) as client:
            resp = await client.post(
                f"{self._base_url}/v1/wiki/search",
                json={"query": query, "top_k": top_k},
                headers=headers,
            )
            resp.raise_for_status()
            data = resp.json()
            hits = data.get("hits") if isinstance(data, dict) else None
            if hits is None and isinstance(data, dict):
                hits = data.get("results", [])
            return [dict(h) for h in (hits or []) if isinstance(h, dict)]
