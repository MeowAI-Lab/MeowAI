"""Phase C3: Standard External Knowledge API Federated Client (`POST /retrieval`).

Zero-migration federated retrieval over existing enterprise ES / Milvus / Dify / Cloud KBs:
- Implements `GraphOrTreeRetrieverProtocol` so multiple external KBs run concurrently in
  `AgenticRAGHarness` and merge cleanly into `SixStepRerankPipeline`.
- Follows the standard External Knowledge API (`POST {base_url}/retrieval`) request/response contract:
    Request:  {"knowledge_id": "...", "query": "...", "retrieval_setting": {"top_k": 6, "score_threshold": 0.2}}
    Response: {"records": [{"content": "...", "score": 0.87, "title": "...", "metadata": {...}}]}
- Security & resilience guardrails:
  - DNS-Pinning SSRF check (`validate_url_ssrf`) with `follow_redirects=False` (private endpoints opt-in).
  - Independent service API Key (NEVER passes through caller user JWTs).
  - Circuit-breaker graceful degradation (external outage never breaks core RAG).
  - Preserves finite `pre_boost_score` so score-floor abstention cannot be bypassed.
"""

from __future__ import annotations

import math
import time
from hashlib import sha256
from typing import Any

import httpx

from meowrag.domain.context import RequestContext
from meowrag.domain.models import Chunk, Document, RetrievedEvidence
from meowrag.ingestion.security import validate_url_ssrf


class ExternalKnowledgeAPIClient:
    """Standard External Knowledge API (`POST /retrieval`) federated retriever."""

    def __init__(
        self,
        *,
        base_url: str,
        knowledge_id: str,
        api_key: str | None = None,
        endpoint_path: str = "/retrieval",
        engine_name: str | None = None,
        score_threshold: float = 0.0,
        channel_weight: float = 0.7,
        timeout_seconds: float = 5.0,
        allow_private_endpoint: bool = False,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._knowledge_id = knowledge_id
        self._api_key = api_key
        self._endpoint_path = "/" + endpoint_path.lstrip("/")
        self.engine_name = engine_name or f"external_kb:{knowledge_id}"
        self._score_threshold = float(score_threshold)
        self.channel_weight = float(channel_weight)
        self._timeout = float(timeout_seconds)
        self._allow_private = allow_private_endpoint
        self._transport = transport

        self.degraded_calls = 0
        self._consecutive_failures = 0
        self._circuit_open_until = 0.0
        self._circuit_failure_threshold = 3
        self._circuit_recovery_seconds = 30.0

    async def index_document(
        self,
        ctx: RequestContext,
        doc: Document,
        chunks: list[Chunk],
    ) -> None:
        """Read-only zero-migration federation: external KBs own their own indexing lifecycle."""
        del ctx, doc, chunks
        return None

    async def retrieve(
        self,
        ctx: RequestContext,
        query: str,
        *,
        top_k: int = 6,
        category: str | None = None,
        metadata_filter: Any | None = None,
    ) -> list[RetrievedEvidence]:
        """Query external KB via `POST /retrieval` with SSRF check, ACL/filter pushdown, circuit breaker & `pre_boost_score`."""
        from meowrag.retrieval.query_intelligence import FilterGroup, evaluate_filter_ast

        active_filter = metadata_filter if isinstance(metadata_filter, FilterGroup) else None
        if time.monotonic() < self._circuit_open_until:
            self.degraded_calls += 1
            return []

        target_url = f"{self._base_url}{self._endpoint_path}"
        if not self._allow_private and self._transport is None:
            validate_url_ssrf(target_url)

        headers: dict[str, str] = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "X-Meow-Tenant-Id": ctx.tenant_id,
            "X-Meow-Acl-Roles": ",".join(sorted(ctx.acl_roles)),
        }
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"

        payload: dict[str, Any] = {
            "knowledge_id": self._knowledge_id,
            "query": query,
            "retrieval_setting": {
                "top_k": max(1, int(top_k)),
                "score_threshold": self._score_threshold,
            },
        }
        conditions: list[dict[str, Any]] = []
        if category is not None:
            conditions.append({"name": "category", "comparison_operator": "is", "value": category})
        if active_filter is not None:
            for pred in active_filter.predicates:
                conditions.append(
                    {
                        "name": pred.field,
                        "comparison_operator": pred.op,
                        "value": pred.value,
                    }
                )
        if conditions:
            payload["metadata_condition"] = {
                "logical_operator": "and" if (active_filter is None or active_filter.logic == "AND") else "or",
                "conditions": conditions,
            }

        try:
            async with httpx.AsyncClient(
                timeout=self._timeout,
                transport=self._transport,
                follow_redirects=False,
            ) as client:
                resp = await client.post(target_url, json=payload, headers=headers)
                resp.raise_for_status()
                data = resp.json()
            self._consecutive_failures = 0
            self._circuit_open_until = 0.0
        except Exception:  # noqa: BLE001
            self.degraded_calls += 1
            self._consecutive_failures += 1
            if self._consecutive_failures >= self._circuit_failure_threshold:
                self._circuit_open_until = time.monotonic() + self._circuit_recovery_seconds
            return []

        records = data.get("records", []) if isinstance(data, dict) else []
        out: list[RetrievedEvidence] = []
        for idx, rec in enumerate(records, start=1):
            if not isinstance(rec, dict):
                continue
            content = str(rec.get("content") or "").strip()
            if not content:
                continue
            try:
                raw_score = float(rec.get("score", 0.0))
            except (TypeError, ValueError):
                raw_score = 0.0
            if not math.isfinite(raw_score):
                raw_score = 0.0
            raw_score = max(0.0, min(1.0, raw_score))
            if raw_score < self._score_threshold:
                continue

            title = str(rec.get("title") or f"{self._knowledge_id}#{idx}").strip()
            meta_val = rec.get("metadata")
            raw_meta: dict[str, Any] = meta_val if isinstance(meta_val, dict) else {}
            # Fail-closed verification if external record declares acl_roles or category
            rec_acl_raw = raw_meta.get("acl_roles")
            if isinstance(rec_acl_raw, list):
                rec_acl = frozenset(str(r) for r in rec_acl_raw if str(r).strip())
                if rec_acl and not ctx.can_access_roles(rec_acl):
                    continue
            else:
                rec_acl = ctx.acl_roles
            if category is not None and "category" in raw_meta and str(raw_meta["category"]) != category:
                continue

            doc_id = str(raw_meta.get("doc_id") or raw_meta.get("path") or f"ext::{self._knowledge_id}::{idx}")
            digest = sha256(f"{doc_id}:{content}".encode()).hexdigest()[:10]
            chunk_id = str(raw_meta.get("chunk_id") or f"ext::{self._knowledge_id}::{digest}")
            page_raw = raw_meta.get("page_no")
            page_no = int(page_raw) if isinstance(page_raw, int) and page_raw >= 1 else None

            merged_meta: dict[str, Any] = {
                **raw_meta,
                "pre_boost_score": round(raw_score, 6),
                "external_knowledge_id": self._knowledge_id,
            }
            ch = Chunk(
                chunk_id=chunk_id,
                doc_id=doc_id,
                tenant_id=ctx.tenant_id,
                title=title,
                section_path=f"ExternalKB › {self._knowledge_id} › {title}",
                content=content,
                start_line=1,
                end_line=max(1, len(content.splitlines())),
                page_no=page_no,
                acl_roles=rec_acl,
                metadata=merged_meta,
            )
            ev = RetrievedEvidence(chunk=ch, score=round(raw_score, 6), source_engine=self.engine_name)
            if active_filter is not None and not evaluate_filter_ast(ev, active_filter):
                continue
            out.append(ev)
        return out
