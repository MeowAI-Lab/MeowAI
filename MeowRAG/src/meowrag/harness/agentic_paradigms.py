"""Advanced Agentic RAG Paradigms: CRAG, Self-RAG, Dual-Trigger FLARE & TC-RAG Stack (Phase 8C).

All 4 paradigms are cleanly decoupled, zero-dependency, pure-async components that enforce
MeowRAG's hard hop caps, Prompt Cache hygiene, and citation/NLI guardrails:
1. `CRAGController`: Explicit Correct / Ambiguous / Incorrect evaluator + strip refinement + fallback.
2. `SelfRAGReflector`: 4-axis explicit reflection (`need_retrieve`, `is_relevant`, `is_supported`, `is_useful`).
3. `ActiveFLARERetriever`: Dual-trigger lookahead active retrieval (token `logprobs` OR sentence-level
   uncertainty / ungrounded entity detection when commercial LLMs omit `logprobs`).
4. `TCRAGExecutionStack`: Stack-based execution frames (`push_frame` / `commit_frame` / `pop_dirty_frame`)
   that roll back polluted/failed tool trajectories cleanly out of `messages`.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from meowrag.domain.context import RequestContext
from meowrag.domain.models import Citation, Message, RetrievedEvidence
from meowrag.evals.metrics import answer_relevance_score, faithfulness_score, split_atomic_claims
from meowrag.retrieval.citation_gate import VerbatimCitationGate
from meowrag.retrieval.nli_gate import HeuristicNLIGate
from meowrag.retrieval.query_transform import QueryRewriter

CRAGGrade = Literal["CORRECT", "AMBIGUOUS", "INCORRECT"]
FallbackRetrieverFn = Callable[[RequestContext, str, int], Awaitable[list[RetrievedEvidence]]]

_SENTENCE_SPLIT_RE = re.compile(r"(?<=[。！？!?;；\n])+")
_UNCERTAIN_CUE_RE = re.compile(
    r"(?:不确定|可能|大概|似乎|未确认|待核实|据推测|不明确|"
    r"\b(?:uncertain|maybe|probably|might\s+be|unconfirmed|approx|roughly|unknown)\b)",
    re.IGNORECASE,
)
_EXACT_ENTITY_RE = re.compile(r"\b[A-Z]{2,}(?:-[A-Z0-9]+)+\b")


def _query_terms(text: str) -> set[str]:
    low = text.lower()
    words = re.findall(r"[a-z0-9]+(?:[-_][a-z0-9]+)*", low)
    cjk_runs = re.findall(r"[\u4e00-\u9fff]+", low)
    out = set(words)
    for run in cjk_runs:
        if len(run) == 1:
            out.add(run)
        else:
            for i in range(len(run) - 1):
                out.add(run[i : i + 2])
    return out


# ---------------------------------------------------------------------------
# 1. Corrective RAG (CRAG) Explicit Evaluator + Knowledge Strip Refinement
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CRAGOutcome:
    grade: CRAGGrade
    evidence: list[RetrievedEvidence]
    refined_strips: list[str]
    corrective_query: str | None = None
    used_fallback: bool = False


class CRAGController:
    """Explicit 3-way Corrective RAG state machine (`CORRECT` / `AMBIGUOUS` / `INCORRECT`)."""

    def __init__(
        self,
        *,
        correct_threshold: float = 0.65,
        ambiguous_threshold: float = 0.25,
        rewriter: QueryRewriter | None = None,
        fallback_retriever: FallbackRetrieverFn | None = None,
    ) -> None:
        self._correct_threshold = float(correct_threshold)
        self._ambiguous_threshold = float(ambiguous_threshold)
        self._rewriter = rewriter or QueryRewriter()
        self._fallback_retriever = fallback_retriever

    def grade(self, evidence: Sequence[RetrievedEvidence]) -> CRAGGrade:
        if not evidence:
            return "INCORRECT"
        top_score = max(float(ev.score) for ev in evidence)
        if top_score >= self._correct_threshold:
            return "CORRECT"
        if top_score >= self._ambiguous_threshold:
            return "AMBIGUOUS"
        return "INCORRECT"

    @staticmethod
    def refine_knowledge_strips(
        query: str,
        evidence: Sequence[RetrievedEvidence],
        *,
        max_strips_per_chunk: int = 3,
    ) -> list[str]:
        """Decompose chunks into knowledge strips and keep only query-relevant strips."""
        q_terms = _query_terms(query)
        strips: list[str] = []
        for ev in evidence:
            raw_sents = [s.strip() for s in _SENTENCE_SPLIT_RE.split(ev.chunk.content) if s.strip()]
            scored: list[tuple[float, str]] = []
            for sent in raw_sents:
                s_terms = _query_terms(sent)
                ov = (len(q_terms & s_terms) / len(q_terms)) if q_terms else 0.0
                if ov > 0.0 or len(raw_sents) == 1:
                    scored.append((ov, sent))
            scored.sort(key=lambda pair: pair[0], reverse=True)
            for _, sent in scored[:max_strips_per_chunk]:
                if sent not in strips:
                    strips.append(sent)
        return strips

    async def evaluate_and_correct(
        self,
        ctx: RequestContext,
        query: str,
        initial_evidence: Sequence[RetrievedEvidence],
        *,
        top_k: int = 6,
    ) -> CRAGOutcome:
        grade = self.grade(initial_evidence)
        if grade == "CORRECT":
            ev_list = list(initial_evidence[:top_k])
            return CRAGOutcome(
                grade="CORRECT",
                evidence=ev_list,
                refined_strips=self.refine_knowledge_strips(query, ev_list),
            )

        rewritten = await self._rewriter.rewrite(query)
        corrective_q = rewritten or query
        fallback_items: list[RetrievedEvidence] = []
        used_fallback = False
        if self._fallback_retriever is not None:
            fallback_items = await self._fallback_retriever(ctx, corrective_q, top_k)
            used_fallback = True

        if grade == "AMBIGUOUS":
            merged: dict[str, RetrievedEvidence] = {
                ev.chunk.chunk_id: ev for ev in initial_evidence if ev.score >= self._ambiguous_threshold
            }
            for ev in fallback_items:
                prev = merged.get(ev.chunk.chunk_id)
                if prev is None or ev.score > prev.score:
                    merged[ev.chunk.chunk_id] = ev
            combined = sorted(merged.values(), key=lambda e: e.score, reverse=True)[:top_k]
            return CRAGOutcome(
                grade="AMBIGUOUS",
                evidence=combined,
                refined_strips=self.refine_knowledge_strips(query, combined),
                corrective_query=corrective_q,
                used_fallback=used_fallback,
            )

        # INCORRECT: discard noisy local hits and rely strictly on corrective fallback
        clean_fallback = sorted(fallback_items, key=lambda e: e.score, reverse=True)[:top_k]
        return CRAGOutcome(
            grade="INCORRECT",
            evidence=clean_fallback,
            refined_strips=self.refine_knowledge_strips(corrective_q, clean_fallback),
            corrective_query=corrective_q,
            used_fallback=used_fallback,
        )


# ---------------------------------------------------------------------------
# 2. Self-RAG Explicit 4-Axis Reflector
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SelfRAGReflection:
    need_retrieve: bool
    is_relevant: bool
    is_supported: bool
    is_useful: bool
    support_score: float
    usefulness_score: float
    unsupported_claims: tuple[str, ...] = ()
    feedback_hint: str = ""


class SelfRAGReflector:
    """Deterministic 4-axis Self-RAG reflector (`[Retrieve]` / `[ISREL]` / `[ISSUP]` / `[ISUSE]`)."""

    def __init__(
        self,
        *,
        citation_gate: VerbatimCitationGate | None = None,
        nli_gate: HeuristicNLIGate | None = None,
        min_support_score: float = 0.75,
        min_usefulness_score: float = 0.30,
    ) -> None:
        self._citation_gate = citation_gate or VerbatimCitationGate()
        self._nli_gate = nli_gate or HeuristicNLIGate()
        self._min_support = min_support_score
        self._min_useful = min_usefulness_score

    @staticmethod
    def should_retrieve(question: str) -> bool:
        """Heuristic `[Retrieve]` decision: factual/enterprise queries require retrieval; pure greetings do not."""
        q = question.strip().lower()
        return not (len(q) <= 4 and q in {"hi", "hello", "你好", "您好", "谢谢", "thanks"})

    async def reflect(
        self,
        *,
        question: str,
        answer: str,
        citations: Sequence[Citation],
        evidence_pool: dict[str, RetrievedEvidence],
    ) -> SelfRAGReflection:
        need_ret = self.should_retrieve(question)
        contexts = [ev.chunk.content for ev in evidence_pool.values()]
        is_relevant = bool(evidence_pool) and max((ev.score for ev in evidence_pool.values()), default=0.0) >= 0.2

        faith = faithfulness_score(answer, contexts)
        rel = answer_relevance_score(question, answer)

        gate_ok = True
        hint = ""
        try:
            verified = self._citation_gate.verify(
                answer=answer,
                citations=list(citations),
                evidence_pool=evidence_pool,
                require_citations=bool(evidence_pool),
            )
            if verified:
                await self._nli_gate.assert_faithful(
                    answer=answer,
                    citations=verified,
                    evidence_pool=evidence_pool,
                )
        except Exception as exc:  # noqa: BLE001
            gate_ok = False
            hint = str(exc)

        is_supported = gate_ok and faith.score >= self._min_support
        is_useful = rel.score >= self._min_useful
        if not is_supported and not hint:
            hint = f"Unsupported claims detected: {list(faith.unsupported_claims[:2])}"
        elif not is_useful and not hint:
            hint = "Answer relevance too low; directly address the user's question."

        return SelfRAGReflection(
            need_retrieve=need_ret,
            is_relevant=is_relevant,
            is_supported=is_supported,
            is_useful=is_useful,
            support_score=faith.score,
            usefulness_score=rel.score,
            unsupported_claims=faith.unsupported_claims,
            feedback_hint=hint,
        )


# ---------------------------------------------------------------------------
# 3. Dual-Trigger FLARE (Forward-Looking Active Retrieval)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FLARETrigger:
    trigger_type: Literal["low_logprob", "sentence_uncertainty", "ungrounded_entity"]
    span_text: str
    lookahead_query: str


@dataclass(frozen=True, slots=True)
class FLAREResult:
    triggers: list[FLARETrigger]
    retrieved_evidence: list[RetrievedEvidence]
    retrieval_calls: int


class ActiveFLARERetriever:
    """Dual-trigger FLARE controller working with BOTH logprob-enabled and commercial logprob-free LLMs."""

    def __init__(
        self,
        *,
        logprob_threshold: float = -0.7,
        max_active_retrievals: int = 3,
    ) -> None:
        self._logprob_threshold = float(logprob_threshold)
        self._max_active_retrievals = max(1, int(max_active_retrievals))

    def detect_triggers(
        self,
        *,
        draft_text: str,
        existing_evidence: Sequence[RetrievedEvidence] = (),
        token_logprobs: Sequence[tuple[str, float]] | None = None,
    ) -> list[FLARETrigger]:
        triggers: list[FLARETrigger] = []

        # Trigger 1: Exact token logprob drop (when model provider exposes logprobs)
        if token_logprobs:
            low_tokens = [tok.strip() for tok, lp in token_logprobs if lp < self._logprob_threshold and tok.strip()]
            if low_tokens:
                span = " ".join(low_tokens[:12])
                triggers.append(
                    FLARETrigger(
                        trigger_type="low_logprob",
                        span_text=span,
                        lookahead_query=span,
                    )
                )

        # Trigger 2 (Commercial LLM fallback): sentence-level uncertainty cues or ungrounded entities
        grounded_text = "\n".join(ev.chunk.content for ev in existing_evidence).lower()
        for sent in split_atomic_claims(draft_text):
            if _UNCERTAIN_CUE_RE.search(sent):
                triggers.append(
                    FLARETrigger(
                        trigger_type="sentence_uncertainty",
                        span_text=sent,
                        lookahead_query=_UNCERTAIN_CUE_RE.sub("", sent).strip() or sent,
                    )
                )
                continue
            for m in _EXACT_ENTITY_RE.finditer(sent):
                code = m.group(0)
                if code.lower() not in grounded_text:
                    triggers.append(
                        FLARETrigger(
                            trigger_type="ungrounded_entity",
                            span_text=sent,
                            lookahead_query=f"{code} {sent[:80]}",
                        )
                    )
                    break

        return triggers[: self._max_active_retrievals]

    async def active_retrieve(
        self,
        ctx: RequestContext,
        *,
        draft_text: str,
        retriever_fn: FallbackRetrieverFn,
        existing_evidence: Sequence[RetrievedEvidence] = (),
        token_logprobs: Sequence[tuple[str, float]] | None = None,
        top_k: int = 4,
    ) -> FLAREResult:
        triggers = self.detect_triggers(
            draft_text=draft_text,
            existing_evidence=existing_evidence,
            token_logprobs=token_logprobs,
        )
        collected: dict[str, RetrievedEvidence] = {}
        calls = 0
        for trig in triggers[: self._max_active_retrievals]:
            calls += 1
            hits = await retriever_fn(ctx, trig.lookahead_query, top_k)
            for ev in hits:
                prev = collected.get(ev.chunk.chunk_id)
                if prev is None or ev.score > prev.score:
                    collected[ev.chunk.chunk_id] = ev
        ordered = sorted(collected.values(), key=lambda e: e.score, reverse=True)
        return FLAREResult(triggers=triggers, retrieved_evidence=ordered, retrieval_calls=calls)


# ---------------------------------------------------------------------------
# 4. TC-RAG Stack-Based Execution Frames (Pop Dirty Context on Failure)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ExecutionFrame:
    frame_id: str
    goal: str
    message_start_idx: int


@dataclass
class TCRAGExecutionStack:
    """Stack-based execution memory popping polluted/failed sub-trajectories cleanly out of context."""

    frames: list[ExecutionFrame] = field(default_factory=list)
    popped_summaries: list[dict[str, Any]] = field(default_factory=list)

    def push_frame(self, messages: list[Message], *, frame_id: str, goal: str) -> ExecutionFrame:
        frame = ExecutionFrame(frame_id=frame_id, goal=goal, message_start_idx=len(messages))
        self.frames.append(frame)
        return frame

    def commit_frame(self, frame_id: str | None = None) -> ExecutionFrame | None:
        if not self.frames:
            return None
        if frame_id is None:
            return self.frames.pop()
        for i in range(len(self.frames) - 1, -1, -1):
            if self.frames[i].frame_id == frame_id:
                return self.frames.pop(i)
        return None

    def pop_dirty_frame(
        self,
        messages: list[Message],
        *,
        reason: str,
        frame_id: str | None = None,
        append_compact_note: bool = True,
    ) -> tuple[list[Message], int]:
        """Roll back `messages` to the frame's checkpoint, purging dirty tool errors/dead ends."""
        frame = self.commit_frame(frame_id)
        if frame is None:
            return list(messages), 0
        cut = max(0, min(len(messages), frame.message_start_idx))
        # Never strip pinned L1 system messages
        prefix = [m for m in messages[:cut]]
        dropped_count = len(messages) - len(prefix)
        self.popped_summaries.append(
            {
                "frame_id": frame.frame_id,
                "goal": frame.goal,
                "reason": reason,
                "dropped_messages": dropped_count,
            }
        )
        if append_compact_note:
            prefix.append(
                Message(
                    role="user",
                    content=(
                        f"[TC-RAG 回溯清理] 子步骤 '{frame.goal}' 因 {reason} 已出栈清理 "
                        f"（丢弃 {dropped_count} 条脏上下文），请改换查询条件或工具继续。"
                    ),
                    metadata={"tc_rag_popped": True, "frame_id": frame.frame_id},
                )
            )
        return prefix, dropped_count
