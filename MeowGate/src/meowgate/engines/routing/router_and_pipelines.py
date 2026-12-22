"""Engine 3: 7-Stage Pre-Router, FTS5 Strong-Signal Short-Circuit, Calibration, Escalation & Loop-Free Micro-Pipelines."""

from __future__ import annotations

import asyncio
import math
import re
import sqlite3
from collections import Counter
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Any

from meowgate.domain.errors import TerminalBusinessError
from meowgate.domain.models import (
    EscalationPayload,
    Principal,
    RouteDecision,
    RouteTarget,
)
from meowgate.engines.routing.wiki_probe_adapter import RemoteMeowWikiProbeAdapter
from meowgate.engines.structured.system1_primitives import System1DecisionClient

_WORD_OR_CJK_RE = re.compile(r"[a-z0-9_]+|[\u4e00-\u9fff]", re.IGNORECASE)


def _fts_tokenize(text: str) -> str:
    raw = _WORD_OR_CJK_RE.findall(text.lower())
    out = list(raw)
    cjk = [t for t in raw if len(t) == 1 and "\u4e00" <= t <= "\u9fff"]
    for i in range(len(cjk) - 1):
        out.append(cjk[i] + cjk[i + 1])
    return " ".join(out)


class Fts5StrongSignalIndex:
    """Zero-LLM SQLite FTS5 BM25 index with tenant pre-filter & QMD (top>=0.85, gap>=0.15) short-circuit."""

    def __init__(self) -> None:
        self._conn = sqlite3.connect(":memory:", check_same_thread=False)
        self._conn.execute(
            "CREATE VIRTUAL TABLE faq_fts USING fts5(doc_id UNINDEXED, tenant_id UNINDEXED, category UNINDEXED, answer UNINDEXED, tokens)"
        )
        self._conn.commit()

    def add_faq(self, *, doc_id: str, tenant_id: str, category: str, question: str, answer: str) -> None:
        self._conn.execute(
            "INSERT INTO faq_fts(doc_id, tenant_id, category, answer, tokens) VALUES (?, ?, ?, ?, ?)",
            (doc_id, tenant_id, category, answer, _fts_tokenize(question)),
        )
        self._conn.commit()

    def search_strong_signal(
        self,
        *,
        tenant_id: str,
        query: str,
        top_threshold: float = 0.85,
        gap_threshold: float = 0.15,
    ) -> dict[str, Any] | None:
        toks = [t for t in _fts_tokenize(query).split() if t]
        if not toks:
            return None
        match_expr = " OR ".join(f'"{t}"' for t in dict.fromkeys(toks))
        rows = self._conn.execute(
            "SELECT doc_id, category, answer, bm25(faq_fts) AS rank, tokens FROM faq_fts "
            "WHERE tenant_id = ? AND faq_fts MATCH ? ORDER BY rank LIMIT 5",
            (tenant_id, match_expr),
        ).fetchall()
        if not rows:
            return None
        q_set = set(toks)
        scored: list[tuple[float, str, str, str]] = []
        for doc_id, cat, ans, _rank, doc_toks in rows:
            d_set = set(str(doc_toks).split())
            inter = len(q_set & d_set)
            # Combine query coverage + Jaccard stability -> calibrated [0, 1] absolute scale
            cov = inter / max(1, len(q_set))
            jac = inter / max(1, len(q_set | d_set))
            score = round(0.65 * cov + 0.35 * jac, 4)
            scored.append((score, str(doc_id), str(cat), str(ans)))
        scored.sort(key=lambda x: x[0], reverse=True)
        top_score, doc_id, cat, ans = scored[0]
        second_score = scored[1][0] if len(scored) > 1 else 0.0
        gap = round(top_score - second_score, 4)
        if top_score >= top_threshold and gap >= gap_threshold:
            return {
                "doc_id": doc_id,
                "category": cat,
                "answer": ans,
                "score": top_score,
                "gap": gap,
            }
        return None

    def close(self) -> None:
        self._conn.close()


@dataclass(frozen=True, slots=True)
class RuleRouteSpec:
    rule_id: str
    pattern: re.Pattern[str]
    category: str
    target: RouteTarget
    direct_payload: dict[str, Any] | None = None


@dataclass(slots=True)
class RouterAuditMetrics:
    total_routed: int = 0
    zero_llm_hits: int = 0
    false_non_escalations: int = 0  # 该升未升
    false_escalations: int = 0      # 不该升却升


class SevenStagePreRouter:
    """7-stage deterministic-before-neural Pre-Router feeding MeowGate / MeowRAG / MeowFlow / MeowHarness / Human."""

    def __init__(
        self,
        *,
        rules: Sequence[RuleRouteSpec] = (),
        fts_index: Fts5StrongSignalIndex | None = None,
        wiki_probe_adapter: RemoteMeowWikiProbeAdapter | None = None,
        prototype_lexicon: dict[str, tuple[str, ...]] | None = None,
        category_to_target: dict[str, RouteTarget] | None = None,
        decision_client: System1DecisionClient | None = None,
        high_conf_threshold: float = 0.70,
        low_conf_threshold: float = 0.40,
        conflict_margin_threshold: float = 0.15,
    ) -> None:
        self._rules = tuple(rules)
        self._fts = fts_index
        self._wiki_probe = wiki_probe_adapter
        self._prototypes = dict(prototype_lexicon or {})
        self._cat_map = dict(category_to_target or {})
        self.decision_client = decision_client
        self.high_conf_threshold = high_conf_threshold
        self.low_conf_threshold = low_conf_threshold
        self.conflict_margin_threshold = conflict_margin_threshold
        self.metrics = RouterAuditMetrics()

    async def route(
        self,
        *,
        text: str,
        principal: Principal,
        mime_type: str = "text/plain",
        allowed_categories: Sequence[str] = (),
        traceparent: str | None = None,
    ) -> RouteDecision:
        self.metrics.total_routed += 1
        stripped = text.strip()
        norm_mime = mime_type.split(";", 1)[0].strip().lower()

        # Stage 0: Deterministic MIME & Regex Rule Pre-Router (0 LLM, microseconds)
        if norm_mime.startswith("image/") or norm_mime == "application/pdf":
            self.metrics.zero_llm_hits += 1
            return RouteDecision(
                target=RouteTarget.DIRECT_ANSWER,
                stage_resolved="L0_mime_router",
                category="document_extraction",
                calibrated_confidence=1.0,
                margin_top2=1.0,
                reason=f"Routed directly to deterministic-first extraction pipeline for MIME '{mime_type}'.",
                model_tier="deterministic",
            )
        for rule in self._rules:
            if rule.pattern.search(stripped) is not None:
                self.metrics.zero_llm_hits += 1
                return RouteDecision(
                    target=rule.target,
                    stage_resolved=f"L0_rule:{rule.rule_id}",
                    category=rule.category,
                    calibrated_confidence=1.0,
                    margin_top2=1.0,
                    reason=f"Matched deterministic rule '{rule.rule_id}'.",
                    model_tier="deterministic",
                    direct_payload=rule.direct_payload,
                )

        # Stage 1: Exact FAQ / FTS5 BM25 Strong-Signal Short-Circuit (0 LLM!)
        if self._fts is not None:
            hit = self._fts.search_strong_signal(tenant_id=principal.tenant_id, query=stripped)
            if hit is not None:
                self.metrics.zero_llm_hits += 1
                return RouteDecision(
                    target=RouteTarget.DIRECT_ANSWER,
                    stage_resolved="L1_fts5_strong_signal",
                    category=str(hit["category"]),
                    calibrated_confidence=float(hit["score"]),
                    margin_top2=float(hit["gap"]),
                    reason=f"QMD-style FTS5 strong-signal short-circuit (score={hit['score']}, gap={hit['gap']}).",
                    model_tier="zero_llm_fts5",
                    direct_payload={"doc_id": hit["doc_id"], "answer": hit["answer"]},
                )

        # Stage 1b: Optional Standalone MeowWiki 0-LLM `/v1/wiki/probe` Short-Circuit / Concept Route
        if self._wiki_probe is not None:
            wiki_decision = await self._wiki_probe.evaluate_route(
                principal=principal, query=stripped, traceparent=traceparent
            )
            if wiki_decision is not None:
                self.metrics.zero_llm_hits += 1
                return wiki_decision

        # Stage 2: Fast Lexical/Embedding Prototype Classifier (0 LLM, ms!)
        if self._prototypes:
            q_toks = set(_fts_tokenize(stripped).split())
            scores: list[tuple[float, str]] = []
            for cat, kws in self._prototypes.items():
                matched_kws = sum(1 for kw in kws if kw.lower() in stripped.lower())
                kw_toks = set(_fts_tokenize(" ".join(kws)).split())
                overlap = len(q_toks & kw_toks)
                if overlap > 0 or matched_kws > 0:
                    cos_sc = overlap / math.sqrt(max(1, len(q_toks)) * max(1, len(kw_toks)))
                    kw_sc = min(0.95, 0.55 + 0.15 * matched_kws) if matched_kws >= 2 else 0.0
                    sc = round(min(0.99, max(cos_sc * 1.4, kw_sc)), 4)
                    scores.append((sc, cat))
            if scores:
                scores.sort(reverse=True)
                top_s, top_c = scores[0]
                sec_s = scores[1][0] if len(scores) > 1 else 0.0
                margin = round(top_s - sec_s, 4)
                if top_s >= 0.75 and margin >= self.conflict_margin_threshold:
                    self.metrics.zero_llm_hits += 1
                    tgt = self._cat_map.get(top_c, RouteTarget.MEOWRAG)
                    return RouteDecision(
                        target=tgt,
                        stage_resolved="L2_prototype_router",
                        category=top_c,
                        calibrated_confidence=top_s,
                        margin_top2=margin,
                        reason=f"Prototype semantic router hit '{top_c}' (score={top_s}, margin={margin}).",
                        model_tier="encoder_prototype",
                    )

        # Stage 3: System-1 Non-Generative Decision Model + Temperature Scaling + Conflict Gate
        if self.decision_client is not None:
            cats = list(allowed_categories) or list(self._cat_map.keys()) or ["faq", "workflow", "debug"]
            # Pass low_conf_threshold & min_margin=0.0 so medium-band / conflict-band reach the MEOWFLOW branch!
            verdict = await self.decision_client.decide_choice_via_logprobs(
                state_text=stripped,
                options=cats,
                abstain_label="insufficient_evidence",
                min_confidence=self.low_conf_threshold,
                min_margin=0.0,
                tenant_id=principal.tenant_id,
            )
            cal_p = verdict.calibrated_probability
            margin = verdict.margin_top2

            # Low confidence (<0.40) or explicit abstention -> Human Review with 3-element escalation!
            if verdict.label == "insufficient_evidence" or cal_p < self.low_conf_threshold:
                return RouteDecision(
                    target=RouteTarget.HUMAN_REVIEW,
                    stage_resolved="L3_system1_low_conf_escalate",
                    category="insufficient_evidence",
                    calibrated_confidence=cal_p,
                    margin_top2=margin,
                    reason=f"Calibrated confidence {cal_p:.3f} below floor or abstained; escalating to human.",
                    model_tier=verdict.model_used,
                    escalation=EscalationPayload(
                        verified_facts=(f"tenant={principal.tenant_id}", f"calibrated_prob={cal_p:.3f}"),
                        blocker="Ambiguous or out-of-distribution request below safe auto-routing threshold.",
                        options=("Route to MeowFlow support ticket workflow", "Assign directly to human specialist"),
                        anonymized=True,
                    ),
                )

            # Conflict Gate (Top-1 - Top-2 < 0.15) OR medium confidence band -> Clarify / Escalate to MeowFlow!
            if margin < self.conflict_margin_threshold or cal_p < self.high_conf_threshold:
                return RouteDecision(
                    target=RouteTarget.MEOWFLOW,
                    stage_resolved="L3_system1_conflict_or_medium_band",
                    category=verdict.label,
                    calibrated_confidence=cal_p,
                    margin_top2=margin,
                    reason=f"Conflict/medium band (cal={cal_p:.3f}, margin={margin:.3f}); triggering clarification/MeowFlow.",
                    model_tier=verdict.model_used,
                    effort="low",
                    requires_clarification=(margin < self.conflict_margin_threshold),
                )

            target = self._cat_map.get(verdict.label, RouteTarget.MEOWRAG)
            effort: Any = "high" if target == RouteTarget.MEOWHARNESS else ("low" if target == RouteTarget.MEOWFLOW else "none")
            return RouteDecision(
                target=target,
                stage_resolved="L3_system1_calibrated",
                category=verdict.label,
                calibrated_confidence=cal_p,
                margin_top2=margin,
                reason=verdict.reason,
                model_tier=verdict.model_used,
                effort=effort,
            )

        # Safe fallback: never fail open to autonomous write loops!
        return RouteDecision(
            target=RouteTarget.HUMAN_REVIEW,
            stage_resolved="L6_default_safe_fallback",
            category="unclassified",
            calibrated_confidence=0.0,
            margin_top2=0.0,
            reason="No matching rule or System-1 backend configured; routing safely to human review.",
            escalation=EscalationPayload(
                verified_facts=(f"tenant={principal.tenant_id}",),
                blocker="No router stage resolved request.",
                options=("Configure System-1 classifier", "Handle manually"),
            ),
        )


async def run_verifier_cascade(
    *,
    fast_fn: Callable[[], Awaitable[dict[str, Any]]],
    strong_fn: Callable[[], Awaitable[dict[str, Any]]],
    deterministic_verifier: Callable[[dict[str, Any]], tuple[bool, str]],
) -> tuple[dict[str, Any], str, bool]:
    """Stage 5 Verifier-Driven Compute Cascade: try fast/low first -> escalate to strong ONLY on verifier fail."""
    fast_out = await fast_fn()
    ok, _ = deterministic_verifier(fast_out)
    if ok:
        return fast_out, "fast_tier", False
    strong_out = await strong_fn()
    ok2, reason2 = deterministic_verifier(strong_out)
    if not ok2:
        raise TerminalBusinessError(
            f"Both fast and strong cascade tiers failed deterministic verification: {reason2}",
            error_code="CASCADE_VERIFIER_FAILED",
        )
    return strong_out, "strong_escalated", True


@dataclass(frozen=True, slots=True)
class ParallelBranchSpec:
    branch_id: str
    fn: Callable[[], Awaitable[Any]]
    required: bool = True


async def run_parallel_sectioning(branches: Sequence[ParallelBranchSpec]) -> dict[str, dict[str, Any]]:
    """Loop-free parallel fan-out keyed by branch_id (NEVER list index) with required/optional degradation."""

    async def _run_one(spec: ParallelBranchSpec) -> tuple[str, Any, Exception | None]:
        try:
            return spec.branch_id, await spec.fn(), None
        except Exception as exc:  # noqa: BLE001
            return spec.branch_id, None, exc

    raw = await asyncio.gather(*[_run_one(b) for b in branches])
    spec_map = {b.branch_id: b for b in branches}
    results: dict[str, dict[str, Any]] = {}
    for bid, val, err in raw:
        if err is None:
            results[bid] = {"status": "OK", "data": val}
        elif spec_map[bid].required:
            raise TerminalBusinessError(
                f"Required parallel branch '{bid}' failed: {err}",
                error_code="REQUIRED_BRANCH_FAILED",
            ) from err
        else:
            results[bid] = {"status": "DEGRADED", "data": None, "error": str(err)}
    return results


async def run_self_consistency_vote(
    *,
    sample_fn: Callable[[int, float], Awaitable[str]],
    n: int = 3,
    temperature: float = 0.7,
) -> dict[str, Any]:
    """Majority voting explicitly blocking temperature==0.0 (which produces N identical copies!)."""
    if temperature <= 0.0:
        raise TerminalBusinessError(
            "Self-Consistency voting with temperature<=0.0 is forbidden (pure waste of N identical calls).",
            error_code="ZERO_TEMP_VOTING_FORBIDDEN",
        )
    if n < 2:
        raise TerminalBusinessError("Voting requires n >= 2 samples.", error_code="INVALID_VOTE_N")
    # Capture loop variable explicitly (i=i) avoiding Python closure late-binding bug!
    votes = await asyncio.gather(*[sample_fn(i, temperature) for i in range(n)])
    counts = Counter(votes)
    winner, win_count = counts.most_common(1)[0]
    return {
        "winner": winner,
        "agreement_ratio": round(win_count / n, 4),
        "votes": list(votes),
        "unanimous": win_count == n,
    }


async def run_two_phase_skeptic(
    *,
    items: Sequence[dict[str, Any]],
    verify_fn: Callable[[dict[str, Any]], Awaitable[dict[str, Any]]],
    skeptic_fn: Callable[[dict[str, Any]], Awaitable[dict[str, Any]]],
    suspicious_predicate: Callable[[dict[str, Any]], bool],
) -> list[dict[str, Any]]:
    """2-Phase Verify -> 0-Token Filter -> Fresh-Context Skeptic defeating single-pass confirmation bias."""
    phase1 = await asyncio.gather(*[verify_fn(it) for it in items])
    # 0-token pure-Python filter: ONLY suspicious/confirmed items wake fresh-context Skeptic!
    final: list[dict[str, Any]] = []
    for res in phase1:
        if suspicious_predicate(res):
            challenged = await skeptic_fn(res)
            final.append(challenged)
        else:
            final.append(res)
    return final


async def run_single_shot_rag_lookup(
    *,
    query: str,
    principal: Principal,
    retriever_fn: Callable[[str, str, tuple[str, ...]], Awaitable[list[dict[str, Any]]]],
    generator_fn: Callable[[str, list[dict[str, Any]]], Awaitable[dict[str, Any]]],
    min_preflight_score: float = 0.55,
) -> dict[str, Any]:
    """0-Loop production single-shot RAG: JWT tenant pre-filter -> CRAG 0-LLM refusal -> verbatim citation check."""
    # Anti-IDOR: ALWAYS pass verified JWT principal.tenant_id & roles to index pre-filter!
    hits = await retriever_fn(query, principal.tenant_id, principal.roles)
    if not hits or max(float(h.get("score", 0.0)) for h in hits) < min_preflight_score:
        return {
            "answered": False,
            "refusal_reason": "insufficient_evidence_preflight",
            "llm_calls": 0,
            "citations": [],
        }
    ans = await generator_fn(query, hits)
    valid_chunks = {str(h["chunk_id"]): str(h["text"]) for h in hits}
    citations = ans.get("citations")
    if not isinstance(citations, list) or len(citations) < 1:
        return {
            "answered": False,
            "refusal_reason": "citation_grounding_failed:missing_citations",
            "llm_calls": 1,
            "citations": [],
        }
    for cite in citations:
        if not isinstance(cite, dict):
            return {
                "answered": False,
                "refusal_reason": "citation_grounding_failed:malformed_citation",
                "llm_calls": 1,
                "citations": [],
            }
        cid = str(cite.get("chunk_id", ""))
        quote = str(cite.get("quote", "")).strip()
        if cid not in valid_chunks or not quote or quote not in valid_chunks[cid]:
            return {
                "answered": False,
                "refusal_reason": f"citation_grounding_failed:{cid}",
                "llm_calls": 1,
                "citations": [],
            }
    return {
        "answered": True,
        "answer": ans.get("answer", ""),
        "llm_calls": 1,
        "citations": citations,
    }
