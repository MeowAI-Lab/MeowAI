"""Zero-lock-in MeowWikiClient SDK for MeowRAG, MeowGate, MeowFlow & MeowHarness (HTTP + ASGI/In-Memory)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx


@dataclass(slots=True)
class MeowWikiClient:
    """Thin async protocol client calling MeowWiki with independent aud=meowwiki token & W3C traceparent."""

    base_url: str = "http://127.0.0.1:8020"
    bearer_token: str | None = None
    transport: httpx.AsyncBaseTransport | None = None
    timeout_seconds: float = 15.0

    def _headers(
        self,
        *,
        traceparent: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, str]:
        hdrs: dict[str, str] = {"Accept": "application/json"}
        if self.bearer_token:
            hdrs["Authorization"] = f"Bearer {self.bearer_token}"
        if traceparent:
            hdrs["traceparent"] = traceparent
        if idempotency_key:
            hdrs["X-Idempotency-Key"] = idempotency_key
        return hdrs

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self.base_url.rstrip("/"),
            transport=self.transport,
            timeout=self.timeout_seconds,
        )

    async def probe(self, query: str, *, traceparent: str | None = None) -> dict[str, Any]:
        async with self._client() as c:
            r = await c.post("/v1/wiki/probe", json={"query": query}, headers=self._headers(traceparent=traceparent))
            r.raise_for_status()
            return dict(r.json())

    async def search(self, query: str, *, top_k: int = 6, traceparent: str | None = None) -> dict[str, Any]:
        async with self._client() as c:
            r = await c.post(
                "/v1/wiki/search",
                json={"query": query, "top_k": top_k},
                headers=self._headers(traceparent=traceparent),
            )
            r.raise_for_status()
            return dict(r.json())

    async def get_page(self, slug: str, *, traceparent: str | None = None) -> dict[str, Any]:
        async with self._client() as c:
            r = await c.get(f"/v1/wiki/pages/{slug}", headers=self._headers(traceparent=traceparent))
            r.raise_for_status()
            return dict(r.json())

    async def propose_edit(
        self,
        *,
        slug: str,
        proposed_body: str,
        reason: str,
        expected_version: int = 1,
        idempotency_key: str | None = None,
        traceparent: str | None = None,
    ) -> dict[str, Any]:
        from uuid import uuid4

        idem = idempotency_key or f"prop_{uuid4().hex[:12]}"
        async with self._client() as c:
            r = await c.post(
                "/v1/wiki/propose-edit",
                json={
                    "slug": slug,
                    "expected_version": expected_version,
                    "patch_body": proposed_body,
                    "reason": reason,
                    "idempotency_key": idem,
                },
                headers=self._headers(traceparent=traceparent, idempotency_key=idem),
            )
            r.raise_for_status()
            return dict(r.json())

    async def commit_proposal(
        self,
        *,
        ticket_id: str,
        human_receipt: dict[str, Any],
        agent_receipt: dict[str, Any],
        idempotency_key: str | None = None,
        traceparent: str | None = None,
    ) -> dict[str, Any]:
        async with self._client() as c:
            r = await c.post(
                f"/v1/wiki/approvals/{ticket_id}/resume",
                json={"human_receipt": human_receipt, "agent_receipt": agent_receipt},
                headers=self._headers(traceparent=traceparent, idempotency_key=idempotency_key),
            )
            r.raise_for_status()
            return dict(r.json())

    async def rollback_revision(
        self,
        *,
        slug: str,
        version: int,
        idempotency_key: str | None = None,
        traceparent: str | None = None,
    ) -> dict[str, Any]:
        async with self._client() as c:
            r = await c.post(
                f"/v1/wiki/revisions/{version}/rollback",
                json={"slug": slug},
                headers=self._headers(traceparent=traceparent, idempotency_key=idempotency_key),
            )
            r.raise_for_status()
            return dict(r.json())

    async def export_skill_pack(self, *, skill_name: str, description_scope: str) -> bytes:
        async with self._client() as c:
            r = await c.post(
                "/v1/wiki/export/skill-pack",
                json={"skill_name": skill_name, "description_scope": description_scope},
                headers=self._headers(),
            )
            r.raise_for_status()
            return r.content

    async def ingest_session_trace(
        self,
        *,
        session_id: str,
        title: str,
        content: str,
        thread_polluted: bool,
        verifier_passed: bool,
        origin: str = "meowharness",
    ) -> dict[str, Any]:
        async with self._client() as c:
            r = await c.post(
                "/v1/wiki/raw/sessions",
                json={
                    "session_id": session_id,
                    "title": title,
                    "content": content,
                    "thread_polluted": thread_polluted,
                    "verifier_passed": verifier_passed,
                    "origin": origin,
                },
                headers=self._headers(),
            )
            r.raise_for_status()
            return dict(r.json())
