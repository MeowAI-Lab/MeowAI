"""Extension Slot 5: Loose-coupled MeowWiki Connector (Read Grounding + Governed Write + Saga Rollback).

Zero cross-package imports, zero Token Passthrough (independent `aud=meowwiki` service token),
W3C `traceparent` propagation, `ModelContextHandleRegistry` + `VerbatimCitationGate` on reads,
and `propose -> HITL plan_hash -> commit -> LIFO Saga rollback_revision` on writes.
"""

from __future__ import annotations

import hashlib
from collections.abc import Awaitable, Callable
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from meowflow.domain.errors import PolicyDeniedError, ToolResultEnvelope
from meowflow.domain.models import Principal
from meowflow.domain.protocols import ToolSpec
from meowflow.harness.extensions.knowledge_mcp_slot import (
    EvidenceItem,
    ModelContextHandleRegistry,
)

WikiSearchFn = Callable[[str, Principal, int], Awaitable[list[EvidenceItem]]]
WikiProposeFn = Callable[[Principal, dict[str, Any]], Awaitable[dict[str, Any]]]
WikiCommitFn = Callable[[Principal, dict[str, Any]], Awaitable[dict[str, Any]]]
WikiRollbackFn = Callable[[Principal, str, int], Awaitable[dict[str, Any]]]


class WikiProposalReceipt(BaseModel):
    """Frozen HITL approval anchor produced by `propose_edit` before any Wiki mutation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    proposal_id: str
    slug: str
    expected_version: int = Field(ge=0)
    plan_hash: str
    idempotency_key: str


class WikiCommitReceipt(BaseModel):
    """Committed Wiki revision receipt carrying rollback pointer for LIFO Saga compensation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    proposal_id: str
    slug: str
    previous_version: int = Field(ge=0)
    new_version: int = Field(ge=1)
    approval_receipt_id: str
    rolled_back: bool = False


class MeowWikiConnector:
    """Zero-coupling adapter connecting MeowFlow to external standalone MeowWiki (`:8020`)."""

    def __init__(
        self,
        *,
        wiki_base_url: str | None = None,
        service_token: str | None = None,  # Independent aud=meowwiki token (zero Token Passthrough)
        search_fn: WikiSearchFn | None = None,
        propose_fn: WikiProposeFn | None = None,
        commit_fn: WikiCommitFn | None = None,
        rollback_fn: WikiRollbackFn | None = None,
        timeout_seconds: float = 5.0,
    ) -> None:
        self._base_url = wiki_base_url.rstrip("/") if wiki_base_url else None
        self._service_token = service_token
        self._search_fn = search_fn
        self._propose_fn = propose_fn
        self._commit_fn = commit_fn
        self._rollback_fn = rollback_fn
        self._timeout = timeout_seconds

    async def search_evidence(
        self,
        *,
        query: str,
        principal: Principal,
        top_k: int = 5,
        traceparent: str | None = None,
    ) -> list[EvidenceItem]:
        """Search external MeowWiki with defense-in-depth tenant + ACL filtering."""
        if self._search_fn is not None:
            raw_items = await self._search_fn(query, principal, top_k)
        elif self._base_url is not None:
            import httpx

            headers = self._headers(principal=principal, traceparent=traceparent)
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.post(
                    f"{self._base_url}/v1/wiki/search",
                    json={
                        "query": query,
                        "top_k": top_k,
                        "tenant_id": principal.tenant_id,
                        "user_id": principal.user_id,
                        "roles": list(principal.roles),
                    },
                    headers=headers,
                )
                resp.raise_for_status()
                hits = resp.json().get("hits", [])
            # Preserve remote tenant_id & acl_roles verbatim (fail closed to empty/deny if omitted!)
            raw_items = [
                EvidenceItem(
                    evidence_id=f"wiki::{h['slug']}::v{h.get('version', 1)}",
                    tenant_id=str(h.get("tenant_id") or ""),
                    acl_roles=tuple(str(r) for r in (h.get("acl_roles") or ())),
                    source_uri=f"wiki://{h['slug']}",
                    locator=f"slug={h['slug']}@v{h.get('version', 1)}",
                    verbatim_text=str(h.get("snippet") or h.get("title") or ""),
                    score=max(0.0, float(h.get("score", 0.0))),
                )
                for h in hits
                if isinstance(h, dict) and "slug" in h
            ]
        else:
            raw_items = []

        principal_roles = set(principal.roles) | {"public"}
        filtered = [
            it
            for it in raw_items
            if it.tenant_id == principal.tenant_id and bool(set(it.acl_roles) & principal_roles)
        ]
        return sorted(filtered, key=lambda x: x.score, reverse=True)[:top_k]

    async def propose_remote(
        self,
        principal: Principal,
        payload: dict[str, Any],
        *,
        traceparent: str | None = None,
    ) -> dict[str, Any]:
        if self._propose_fn is not None:
            return await self._propose_fn(principal, payload)
        if self._base_url is not None:
            import httpx

            headers = self._headers(
                principal=principal,
                traceparent=traceparent,
                idempotency_key=str(payload.get("idempotency_key", "")),
            )
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.post(
                    f"{self._base_url}/v1/wiki/pages/propose",
                    json=payload,
                    headers=headers,
                )
                resp.raise_for_status()
                return dict(resp.json())
        raise PolicyDeniedError("MeowWiki write backend is not configured.", rule_id="WIKI_WRITE_UNCONFIGURED")

    async def commit_remote(
        self,
        principal: Principal,
        payload: dict[str, Any],
        *,
        traceparent: str | None = None,
    ) -> dict[str, Any]:
        if self._commit_fn is not None:
            return await self._commit_fn(principal, payload)
        if self._base_url is not None:
            import httpx

            pid = str(payload["proposal_id"])
            headers = self._headers(
                principal=principal,
                traceparent=traceparent,
                idempotency_key=str(payload.get("idempotency_key", "")),
            )
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.post(
                    f"{self._base_url}/v1/wiki/approvals/{pid}/resume",
                    json=payload,
                    headers=headers,
                )
                resp.raise_for_status()
                return dict(resp.json())
        raise PolicyDeniedError("MeowWiki commit backend is not configured.", rule_id="WIKI_COMMIT_UNCONFIGURED")

    async def rollback_remote(
        self,
        principal: Principal,
        slug: str,
        target_version: int,
        *,
        traceparent: str | None = None,
    ) -> dict[str, Any]:
        if self._rollback_fn is not None:
            return await self._rollback_fn(principal, slug, target_version)
        if self._base_url is not None:
            import httpx

            headers = self._headers(principal=principal, traceparent=traceparent)
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.post(
                    f"{self._base_url}/v1/wiki/revisions/{target_version}/rollback",
                    json={"slug": slug},
                    headers=headers,
                )
                resp.raise_for_status()
                return dict(resp.json())
        raise PolicyDeniedError("MeowWiki rollback backend is not configured.", rule_id="WIKI_ROLLBACK_UNCONFIGURED")

    def _headers(
        self,
        *,
        principal: Principal | None = None,
        traceparent: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, str]:
        headers: dict[str, str] = {"Accept": "application/json"}
        if principal is not None:
            headers["X-Tenant-Id"] = principal.tenant_id
            headers["X-User-Id"] = principal.user_id
            headers["X-Roles"] = ",".join(principal.roles)
        if self._service_token:
            headers["Authorization"] = f"Bearer {self._service_token}"
        if traceparent:
            headers["traceparent"] = traceparent
        if idempotency_key:
            headers["X-Idempotency-Key"] = idempotency_key
        return headers


class MeowWikiReadTool:
    """Read-only ToolProtocol mounting external MeowWiki via opaque `chunk://N` handles."""

    def __init__(
        self,
        *,
        connector: MeowWikiConnector,
        registry: ModelContextHandleRegistry,
    ) -> None:
        self._connector = connector
        self._registry = registry
        self._spec = ToolSpec(
            name="wiki_search_evidence",
            description="Search standalone MeowWiki curated pages and return verbatim evidence handles.",
            input_schema={
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "top_k": {"type": "integer"},
                },
                "required": ["query", "top_k"],
                "additionalProperties": False,
            },
            strict=True,
        )

    @property
    def spec(self) -> ToolSpec:
        return self._spec

    async def execute(
        self,
        *,
        arguments: dict[str, Any],
        principal: Principal,
        idempotency_key: str | None = None,
    ) -> ToolResultEnvelope:
        query = str(arguments["query"])
        top_k = max(1, min(20, int(arguments.get("top_k", 5))))
        items = await self._connector.search_evidence(query=query, principal=principal, top_k=top_k)
        payload = [
            {
                "handle": self._registry.register(item),
                "locator": item.locator,
                "score": round(item.score, 4),
                "verbatim_text": item.verbatim_text,
            }
            for item in items
        ]
        return ToolResultEnvelope.success({"evidence": payload}, idempotency_key=idempotency_key)


class MeowWikiGovernanceAdapter:
    """Deterministic `propose -> HITL plan_hash -> commit -> LIFO Saga rollback` workflow adapter."""

    def __init__(self, *, connector: MeowWikiConnector) -> None:
        self._connector = connector

    @staticmethod
    def compute_plan_hash(
        *,
        slug: str,
        candidate_markdown: str,
        expected_version: int,
    ) -> str:
        raw = f"{slug}\n{expected_version}\n{candidate_markdown}".encode()
        return hashlib.sha256(raw).hexdigest()

    async def propose_edit(
        self,
        *,
        principal: Principal,
        slug: str,
        candidate_markdown: str,
        expected_version: int,
        summary: str,
        idempotency_key: str,
        traceparent: str | None = None,
    ) -> WikiProposalReceipt:
        plan_hash = self.compute_plan_hash(
            slug=slug,
            candidate_markdown=candidate_markdown,
            expected_version=expected_version,
        )
        res = await self._connector.propose_remote(
            principal,
            {
                "slug": slug,
                "candidate_markdown": candidate_markdown,
                "expected_version": expected_version,
                "summary": summary,
                "plan_hash": plan_hash,
                "idempotency_key": idempotency_key,
            },
            traceparent=traceparent,
        )
        return WikiProposalReceipt(
            proposal_id=str(res["proposal_id"]),
            slug=slug,
            expected_version=expected_version,
            plan_hash=plan_hash,
            idempotency_key=idempotency_key,
        )

    async def commit_with_approval(
        self,
        *,
        principal: Principal,
        proposal: WikiProposalReceipt,
        approved_plan_hash: str,
        approval_receipt_id: str,
        traceparent: str | None = None,
    ) -> WikiCommitReceipt:
        if approved_plan_hash != proposal.plan_hash:
            raise PolicyDeniedError(
                "Wiki commit rejected: approved plan_hash does not match proposed edit (TOCTOU guard).",
                rule_id="WIKI_PLAN_HASH_MISMATCH",
            )
        if not approval_receipt_id.strip():
            raise PolicyDeniedError(
                "Wiki commit rejected: missing cryptographic approval receipt.",
                rule_id="WIKI_APPROVAL_MISSING",
            )
        res = await self._connector.commit_remote(
            principal,
            {
                "proposal_id": proposal.proposal_id,
                "slug": proposal.slug,
                "expected_version": proposal.expected_version,
                "plan_hash": proposal.plan_hash,
                "approval_receipt_id": approval_receipt_id,
                "idempotency_key": proposal.idempotency_key,
            },
            traceparent=traceparent,
        )
        return WikiCommitReceipt(
            proposal_id=proposal.proposal_id,
            slug=proposal.slug,
            previous_version=proposal.expected_version,
            new_version=int(res.get("version", proposal.expected_version + 1)),
            approval_receipt_id=approval_receipt_id,
        )

    async def compensate_rollback(
        self,
        *,
        principal: Principal,
        commit_receipt: WikiCommitReceipt,
        traceparent: str | None = None,
    ) -> dict[str, Any]:
        """LIFO Saga compensation handler rolling back MeowWiki to `previous_version`."""
        return await self._connector.rollback_remote(
            principal,
            commit_receipt.slug,
            commit_receipt.previous_version,
            traceparent=traceparent,
        )
