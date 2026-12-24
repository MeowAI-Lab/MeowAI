"""Deterministic offline Mock providers for zero-cost local dev & CI regression."""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Callable
from typing import Literal

from meowrag.domain.models import (
    Citation,
    LLMRequest,
    LLMResponse,
    RetrievedEvidence,
    TokenUsage,
    ToolCall,
)


def _tokenize_cjk_and_words(text: str) -> list[str]:
    """Tokenize mixed Chinese (unigrams + bigrams) and alphanumeric codes/words."""
    lowered = text.lower()
    words = re.findall(r"[a-z0-9]+(?:[-_][a-z0-9]+)*", lowered)
    cjk_runs = re.findall(r"[\u4e00-\u9fff]+", lowered)
    tokens: list[str] = list(words)
    for run in cjk_runs:
        if len(run) == 1:
            tokens.append(run)
        else:
            tokens.extend(run[i : i + 2] for i in range(len(run) - 1))
            tokens.extend(list(run))
    return tokens


class MockEmbeddingProvider:
    """Deterministic 64-dim hashing embedding with explicit asymmetric document/query roles."""

    def __init__(self, *, model_id: str = "mock-embed-64d-v1", dimension: int = 64) -> None:
        self.model_id = model_id
        self.dimension = dimension
        self.role_history: list[str] = []

    async def embed(
        self,
        texts: list[str],
        *,
        role: Literal["document", "query"],
    ) -> list[list[float]]:
        if role not in ("document", "query"):
            raise ValueError(f"Invalid asymmetric embedding role: {role!r}")
        self.role_history.append(role)
        vectors: list[list[float]] = []
        for text in texts:
            vec = [0.0] * self.dimension
            tokens = _tokenize_cjk_and_words(text)
            if not tokens:
                vec[0] = 1.0
            else:
                for tok in tokens:
                    digest = hashlib.sha256(tok.encode("utf-8")).digest()
                    idx = int.from_bytes(digest[:2], "big") % self.dimension
                    sign = 1.0 if (digest[2] % 2 == 0) else -1.0
                    vec[idx] += sign
            norm = math.sqrt(sum(v * v for v in vec)) or 1.0
            vectors.append([v / norm for v in vec])
        return vectors


_MOCK_EXACT_SYMBOL_RE = re.compile(
    r"(?:\b[A-Z]{2,}(?:-[A-Z0-9]+)+\b|\b(?:ORD|ERR|SKU|ITEM|TK)[-_]?[A-Z0-9]{2,}\b|\bv\d+(?:\.\d+){1,2}\b)",
    re.IGNORECASE,
)
_MOCK_NEGATION_RE = re.compile(
    r"(?:不能|不可|禁止|切勿|严禁|危害|风险|缺点|\b(?:cannot|can't|avoid|prohibit|never|not|risk|harm)\b)",
    re.IGNORECASE,
)
_MOCK_POSITIVE_ONLY_RE = re.compile(
    r"(?:好处|优点|推荐|益处|最佳|\b(?:benefit|advantage|recommend|great\s+for)\b)",
    re.IGNORECASE,
)


class MockRerankerProvider:
    """Deterministic lexical-overlap + exact-symbol boost + polarity-aware offline reranker."""

    def __init__(self, *, model_id: str = "mock-rerank-v1") -> None:
        self.model_id = model_id

    async def rerank(
        self,
        query: str,
        items: list[RetrievedEvidence],
        *,
        top_k: int,
    ) -> list[RetrievedEvidence]:
        q_tokens = set(_tokenize_cjk_and_words(query))
        exact_codes = [m.group(0).lower() for m in _MOCK_EXACT_SYMBOL_RE.finditer(query)]
        query_has_negation = bool(_MOCK_NEGATION_RE.search(query))
        scored: list[RetrievedEvidence] = []
        for item in items:
            full_text = f"{item.chunk.title} {item.chunk.content}"
            full_lower = full_text.lower()
            c_tokens = set(_tokenize_cjk_and_words(full_text))
            overlap = len(q_tokens & c_tokens) / max(1, len(q_tokens))
            code_boost = 0.35 if any(code in full_lower for code in exact_codes) else 0.0
            # Mild polarity conflict penalty simulating Cross-Encoder negation awareness
            polarity_penalty = 0.0
            if (
                query_has_negation
                and _MOCK_POSITIVE_ONLY_RE.search(full_text)
                and not _MOCK_NEGATION_RE.search(full_text)
            ):
                polarity_penalty = 0.25
            combined = max(0.0, min(1.0, 0.45 * item.score + 0.55 * overlap + code_boost - polarity_penalty))
            scored.append(
                item.model_copy(
                    update={"score": round(combined, 6), "source_engine": f"{item.source_engine}+rerank"}
                )
            )
        scored.sort(key=lambda e: e.score, reverse=True)
        return scored[:top_k]


class MockLLMProvider:
    """Deterministic offline LLM simulator supporting tool calls, citations, and fault injection.

    By default:
    - Turn 1 (no tool messages yet): issues a `kb_grep` (if an exact code like ERR-SYS-402
      or ITEM-100 is present) or `kb_search` tool call.
    - Turn 2+ (tool results present): extracts a real verbatim quote from the top retrieved
      evidence chunk and returns a grounded answer with exact Citation metadata.
    - Custom `scripted_handler` can override responses for fault/attack/forged-citation tests.
    """

    def __init__(
        self,
        *,
        model_id: str = "mock-enterprise-v1",
        scripted_handler: Callable[[LLMRequest, int], LLMResponse] | None = None,
    ) -> None:
        self.model_id = model_id
        self.scripted_handler = scripted_handler
        self.call_count = 0
        self.recorded_requests: list[LLMRequest] = []

    async def generate(self, request: LLMRequest) -> LLMResponse:
        self.call_count += 1
        self.recorded_requests.append(request)

        if self.scripted_handler is not None:
            return self.scripted_handler(request, self.call_count)

        user_messages = [m for m in request.messages if m.role == "user"]
        tool_messages = [m for m in request.messages if m.role == "tool"]
        question = user_messages[-1].content if user_messages else ""

        # If we have no tool results yet and tool calling is allowed, call search/grep first.
        if not tool_messages and request.tool_choice != "none" and request.tools:
            allowed = set(request.allowed_tools) if request.allowed_tools is not None else {t.name for t in request.tools}
            exact_codes = re.findall(r"[A-Z]{2,}(?:-[A-Z0-9]+)+", question)
            if exact_codes and "kb_grep" in allowed:
                call = ToolCall(
                    call_id=f"call_{self.call_count}",
                    name="kb_grep",
                    arguments={"pattern": exact_codes[0], "limit": 10},
                )
            elif "kb_search" in allowed:
                call = ToolCall(
                    call_id=f"call_{self.call_count}",
                    name="kb_search",
                    arguments={"query": question, "top_k": 5},
                )
            else:
                call = None

            if call is not None:
                return LLMResponse(
                    content="",
                    tool_calls=[call],
                    stop_reason="tool_use",
                    status="completed",
                    usage=TokenUsage(
                        input_tokens=180,
                        cache_read_input_tokens=320,
                        output_tokens=48,
                        reasoning_tokens=12,
                    ),
                    model_id=self.model_id,
                    thinking_blocks=[{"type": "thinking", "signature": "sig_mock_turn1", "thinking": "retrieve_first"}],
                )

        # Synthesize grounded answer from tool JSON payloads (handles both plain JSON & XML-fenced JSON)
        citations: list[Citation] = []
        snippets: list[str] = []
        for tm in reversed(tool_messages):
            raw_body = tm.content.strip()
            if raw_body.startswith("<untrusted_"):
                inner_lines = raw_body.splitlines()
                if len(inner_lines) >= 3:
                    raw_body = "\n".join(inner_lines[1:-1]).strip()
            try:
                payload = json.loads(raw_body)
            except json.JSONDecodeError:
                continue
            items = payload.get("items") or payload.get("matches") or []
            for item in items[:2]:
                doc_id = item.get("doc_id")
                chunk_id = item.get("chunk_id")
                text = item.get("content") or item.get("line_text") or ""
                if doc_id and chunk_id and text:
                    quote = self._pick_verbatim_quote(text)
                    citations.append(
                        Citation(
                            doc_id=doc_id,
                            chunk_id=chunk_id,
                            verbatim_quote=quote,
                            page_no=item.get("page_no"),
                            line_range=item.get("line_range"),
                        )
                    )
                    snippets.append(f"[{doc_id}/{chunk_id}] {quote}")
            if citations:
                break

        if not citations:
            return LLMResponse(
                content="知识库中未检索到与该问题充分匹配的已授权依据，无法确认答案。",
                tool_calls=[],
                stop_reason="end_turn",
                status="completed",
                usage=TokenUsage(
                    input_tokens=220,
                    cache_read_input_tokens=320,
                    output_tokens=42,
                    reasoning_tokens=10,
                ),
                model_id=self.model_id,
            )

        answer = "根据已授权知识库证据：\n" + "\n".join(f"- {s}" for s in snippets)
        return LLMResponse(
            content=answer,
            tool_calls=[],
            stop_reason="end_turn",
            status="completed",
            usage=TokenUsage(
                input_tokens=260,
                cache_read_input_tokens=320,
                output_tokens=96,
                reasoning_tokens=24,
            ),
            model_id=self.model_id,
            citations=citations,
        )

    @staticmethod
    def _pick_verbatim_quote(text: str) -> str:
        """Select a clean non-empty verbatim line from evidence text."""
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if len(line) >= 8 and not line.startswith("#") and not line.startswith("```"):
                return line[:120]
        return text.strip()[:120]
