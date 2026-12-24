"""Loose-Coupled Remote MeowOntology Client (`RemoteOntologyClient`) for MeowRAG (Phase 8D).

Zero shared DB tables, zero in-process `meowontology` hard imports, zero Token Passthrough:
- Calls standalone `MeowOntology` (`:8050`) over HTTP REST or injectable async backend.
- Implements `GraphOrTreeRetrieverProtocol` so ontology objects, directed links, triggered
  causal rules, and bound actions flow seamlessly into `SixStepRerankPipeline`.
- Exposes `fetch_schema_hints()` for zero-hallucination Text2SQL and `validate_action()` for
  pre-flight L1/L2 action checks.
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

OntologySearchFn = Callable[[RequestContext, str, int], Awaitable[list[dict[str, Any]]]]
OntologySchemaFn = Callable[[RequestContext], Awaitable[dict[str, Any]]]
OntologyActionValidateFn = Callable[[RequestContext, str, str, dict[str, Any]], Awaitable[dict[str, Any]]]


class RemoteOntologyClient:
    """Loose-coupled client for standalone `MeowOntology` (`:8050`) with circuit-breaker degradation."""

    def __init__(
        self,
        *,
        ontology_base_url: str | None = None,
        service_token: str | None = None,
        ontology_jwt_secret: str | None = None,
        ontology_audience: str = "https://meowontology.local/api",
        search_fn: OntologySearchFn | None = None,
        schema_fn: OntologySchemaFn | None = None,
        validate_action_fn: OntologyActionValidateFn | None = None,
        engine_name: str = "remote_meowontology",
        channel_weight: float = 0.9,
        timeout_seconds: float = 5.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._base_url = ontology_base_url.rstrip("/") if ontology_base_url else None
        self._service_token = service_token
        self._jwt_secret = ontology_jwt_secret
        self._audience = ontology_audience
        self._search_fn = search_fn
        self._schema_fn = schema_fn
        self._validate_action_fn = validate_action_fn
        self.engine_name = engine_name
        self.channel_weight = channel_weight
        self._timeout = timeout_seconds
        self._transport = transport
        self.degraded_calls = 0
        self._consecutive_failures = 0
        self._circuit_open_until = 0.0
        self._circuit_failure_threshold = 3
        self._circuit_recovery_seconds = 30.0

    def _build_auth_headers(self, ctx: RequestContext) -> dict[str, str]:
        headers: dict[str, str] = {"Accept": "application/json"}
        if self._jwt_secret:
            tok = issue_dev_jwt(
                tenant_id=ctx.tenant_id,
                user_id=ctx.user_id,
                acl_roles=sorted(ctx.acl_roles),
                audience=self._audience,
                secret=self._jwt_secret,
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
        """Read-only RAG client: ontology authoring is governed by standalone MeowOntology."""
        del ctx, doc, chunks

    async def retrieve(
        self,
        ctx: RequestContext,
        query: str,
        *,
        top_k: int = 6,
    ) -> list[RetrievedEvidence]:
        """Query standalone MeowOntology for authorized objects, links, causal rules & actions."""
        if time.monotonic() < self._circuit_open_until:
            self.degraded_calls += 1
            return []
        try:
            raw_hits = await self._fetch_hits(ctx, query, top_k=top_k)
            self._consecutive_failures = 0
            self._circuit_open_until = 0.0
        except Exception:  # noqa: BLE001
            self.degraded_calls += 1
            self._consecutive_failures += 1
            if self._consecutive_failures >= self._circuit_failure_threshold:
                self._circuit_open_until = time.monotonic() + self._circuit_recovery_seconds
            return []

        out: list[RetrievedEvidence] = []
        for hit in raw_hits:
            summary = str(hit.get("summary") or "").strip()
            if not summary:
                continue
            obj_id = str(hit.get("object_id") or "unknown").strip() or "unknown"
            type_name = str(hit.get("type_name") or "Entity")
            display = str(hit.get("display_name") or obj_id)
            try:
                score = float(hit.get("score", 0.0))
            except (TypeError, ValueError):
                score = 0.0
            if not math.isfinite(score):
                score = 0.0
            score = max(0.0, min(1.0, score))
            ch = Chunk(
                chunk_id=f"ontology::{type_name}::{obj_id}",
                doc_id=f"ontology_{obj_id}",
                tenant_id=ctx.tenant_id,
                title=f"{type_name}: {display}",
                section_path=f"MeowOntology › {type_name} › {display}",
                content=summary,
                start_line=1,
                end_line=1,
                acl_roles=ctx.acl_roles,
                metadata={
                    "pre_boost_score": round(score, 6),
                    "ontology_type": type_name,
                    "ontology_object_id": obj_id,
                    "available_actions": hit.get("available_actions", []),
                    "triggered_rules": hit.get("triggered_rules", []),
                },
            )
            out.append(RetrievedEvidence(chunk=ch, score=round(score, 6), source_engine=self.engine_name))
        return out

    async def fetch_schema_hints(self, ctx: RequestContext) -> dict[str, Any]:
        """Fetch SQL table/column & ER link hints from MeowOntology to ground Text2SQL."""
        if self._schema_fn is not None:
            return await self._schema_fn(ctx)
        if self._base_url is None:
            return {"tables": [], "er_links": []}
        headers = self._build_auth_headers(ctx)
        async with httpx.AsyncClient(
            timeout=self._timeout,
            transport=self._transport,
            follow_redirects=False,
        ) as client:
            resp = await client.get(f"{self._base_url}/v1/ontology/schema-hints", headers=headers)
            resp.raise_for_status()
            return dict(resp.json())

    async def validate_action(
        self,
        ctx: RequestContext,
        *,
        action_name: str,
        target_object_id: str,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Pre-flight validate an ontology action before invoking L2 HITL approval."""
        payload_params = dict(params or {})
        if self._validate_action_fn is not None:
            return await self._validate_action_fn(ctx, action_name, target_object_id, payload_params)
        if self._base_url is None:
            return {"allowed": False, "reason": "ontology_not_configured", "requires_hitl_approval": True}
        headers = self._build_auth_headers(ctx)
        async with httpx.AsyncClient(
            timeout=self._timeout,
            transport=self._transport,
            follow_redirects=False,
        ) as client:
            resp = await client.post(
                f"{self._base_url}/v1/ontology/actions/validate",
                json={
                    "action_name": action_name,
                    "target_object_id": target_object_id,
                    "params": payload_params,
                },
                headers=headers,
            )
            resp.raise_for_status()
            return dict(resp.json())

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
                f"{self._base_url}/v1/ontology/search",
                json={"query": query, "top_k": top_k},
                headers=headers,
            )
            resp.raise_for_status()
            data = resp.json()
            hits = data.get("hits", []) if isinstance(data, dict) else []
            return [dict(h) for h in hits if isinstance(h, dict)]
