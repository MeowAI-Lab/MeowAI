"""Loose-coupled MeowWiki 0-LLM `/v1/wiki/probe` Adapter for MeowGate Pre-Router.

Zero cross-package imports, zero Token Passthrough (uses dedicated `aud=meowwiki`
service credentials), W3C `traceparent` forwarding, and graceful degradation when
external MeowWiki (`:8020`) is unreachable.
"""

from __future__ import annotations

import math
from collections.abc import Awaitable, Callable
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from meowgate.domain.models import Principal, RouteDecision, RouteTarget

WikiProbeFn = Callable[[Principal, str], Awaitable[dict[str, Any]]]


class WikiProbeOutcome(BaseModel):
    """Typed SurfSense-calibrated `/v1/wiki/probe` response from standalone MeowWiki."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    shortcut_eligible: bool
    top_score: float = Field(ge=0.0, le=1.0)
    score_gap: float = Field(ge=0.0, le=1.0)
    coverage: float = Field(ge=0.0, le=1.0)
    top_slug: str | None = None
    top_title: str | None = None
    top_snippet: str | None = None
    version: int = 1


class RemoteMeowWikiProbeAdapter:
    """Calls external MeowWiki `POST /v1/wiki/probe` for 0-LLM direct hits or `MEOWWIKI` routing."""

    def __init__(
        self,
        *,
        wiki_base_url: str | None = None,
        service_token: str | None = None,
        probe_fn: WikiProbeFn | None = None,
        concept_route_threshold: float = 0.55,
        timeout_seconds: float = 2.5,
    ) -> None:
        self._base_url = wiki_base_url.rstrip("/") if wiki_base_url else None
        self._service_token = service_token
        self._probe_fn = probe_fn
        self._concept_threshold = concept_route_threshold
        self._timeout = timeout_seconds
        self.degraded_calls = 0

    async def probe(
        self,
        *,
        principal: Principal,
        query: str,
        traceparent: str | None = None,
    ) -> WikiProbeOutcome | None:
        """Query MeowWiki `/v1/wiki/probe`; returns `None` on timeout/outage (graceful skip)."""
        try:
            raw = await self._call_remote(principal, query, traceparent=traceparent)
            if not raw or not isinstance(raw, dict):
                return None

            def _unit_float(key: str) -> float:
                v = raw.get(key, 0.0)
                if isinstance(v, bool):
                    raise ValueError(f"Boolean not allowed for {key}")
                f = float(v)
                if not math.isfinite(f):
                    raise ValueError(f"Non-finite float for {key}")
                return max(0.0, min(1.0, f))

            return WikiProbeOutcome(
                shortcut_eligible=bool(raw.get("shortcut_eligible", False)),
                top_score=_unit_float("top_score"),
                score_gap=_unit_float("score_gap"),
                coverage=_unit_float("coverage"),
                top_slug=str(raw["top_slug"]) if raw.get("top_slug") else None,
                top_title=str(raw["top_title"]) if raw.get("top_title") else None,
                top_snippet=str(raw["top_snippet"]) if raw.get("top_snippet") else None,
                version=int(raw.get("version", 1)),
            )
        except Exception:  # noqa: BLE001
            self.degraded_calls += 1
            return None

    async def evaluate_route(
        self,
        *,
        principal: Principal,
        query: str,
        traceparent: str | None = None,
    ) -> RouteDecision | None:
        """Translate MeowWiki probe scores into a 0-LLM DIRECT_ANSWER or `RouteTarget.MEOWWIKI`."""
        outcome = await self.probe(principal=principal, query=query, traceparent=traceparent)
        if outcome is None or outcome.top_slug is None:
            return None

        if outcome.shortcut_eligible and outcome.top_snippet:
            return RouteDecision(
                target=RouteTarget.DIRECT_ANSWER,
                stage_resolved="L1_meowwiki_0llm_probe",
                category="wiki_direct_hit",
                calibrated_confidence=round(outcome.top_score, 4),
                margin_top2=round(outcome.score_gap, 4),
                reason=(
                    f"MeowWiki /v1/wiki/probe 0-LLM shortcut matched '{outcome.top_slug}' "
                    f"(score={outcome.top_score:.2f}, gap={outcome.score_gap:.2f}, cov={outcome.coverage:.2f})."
                ),
                model_tier="zero_llm_meowwiki_probe",
                direct_payload={
                    "slug": outcome.top_slug,
                    "title": outcome.top_title or outcome.top_slug,
                    "version": outcome.version,
                    "answer": outcome.top_snippet,
                    "source": "meowwiki",
                },
            )

        if outcome.top_score >= self._concept_threshold:
            return RouteDecision(
                target=RouteTarget.MEOWWIKI,
                stage_resolved="L1b_meowwiki_concept_route",
                category="wiki_knowledge_query",
                calibrated_confidence=round(outcome.top_score, 4),
                margin_top2=round(outcome.score_gap, 4),
                reason=(
                    f"MeowWiki concept index matched '{outcome.top_slug}' "
                    f"(score={outcome.top_score:.2f}); delegating to standalone MeowWiki."
                ),
                model_tier="zero_llm_meowwiki_probe",
                direct_payload={
                    "candidate_slug": outcome.top_slug,
                    "candidate_title": outcome.top_title or outcome.top_slug,
                },
            )
        return None

    async def _call_remote(
        self,
        principal: Principal,
        query: str,
        *,
        traceparent: str | None = None,
    ) -> dict[str, Any]:
        if self._probe_fn is not None:
            return await self._probe_fn(principal, query)
        if self._base_url is None:
            return {}
        import httpx

        headers: dict[str, str] = {
            "Accept": "application/json",
            "X-Tenant-Id": principal.tenant_id,
            "X-User-Id": principal.user_id,
            "X-Roles": ",".join(principal.roles),
        }
        if self._service_token:
            headers["Authorization"] = f"Bearer {self._service_token}"
        if traceparent:
            headers["traceparent"] = traceparent
        async with httpx.AsyncClient(timeout=self._timeout) as client:
            resp = await client.post(
                f"{self._base_url}/v1/wiki/probe",
                json={
                    "query": query,
                    "tenant_id": principal.tenant_id,
                    "user_id": principal.user_id,
                    "roles": list(principal.roles),
                },
                headers=headers,
            )
            resp.raise_for_status()
            return dict(resp.json())
