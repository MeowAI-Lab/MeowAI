"""Real OpenAI-Compatible Model, Embedding & Rerank Providers for MeowRAG (backed by MeowCore)."""

from __future__ import annotations

import json
import re
from typing import Any, Literal

import httpx
from meowcore.adapters import (
    HttpRerankAdapter,
    OpenAICompatibleChatAdapter,
    OpenAICompatibleConfig,
    OpenAICompatibleEmbeddingAdapter,
)

from meowrag.domain.models import (
    Citation,
    LLMRequest,
    LLMResponse,
    RetrievedEvidence,
    TokenUsage,
    ToolCall,
)

_INLINE_CITATION_RE = re.compile(
    r"\[([A-Za-z0-9_.:/-]+)#([A-Za-z0-9_.:/-]+)\s*:\s*[\"“]([^\"”\n]{2,500})[\"”]\]"
)


def _extract_citations_from_text(content: str) -> list[Citation]:
    """Extract structured citations from JSON `citations` block or inline `[doc_id#chunk_id: "quote"]` tags."""
    if not content:
        return []
    citations: list[Citation] = []
    # 1. Try JSON block if the model returned structured JSON with `citations`
    stripped = content.strip()
    if stripped.startswith("{") and '"citations"' in stripped:
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict) and isinstance(obj.get("citations"), list):
                for item in obj["citations"]:
                    if isinstance(item, dict) and item.get("doc_id") and item.get("chunk_id") and item.get("verbatim_quote"):
                        citations.append(
                            Citation(
                                doc_id=str(item["doc_id"]),
                                chunk_id=str(item["chunk_id"]),
                                verbatim_quote=str(item["verbatim_quote"]),
                            )
                        )
                if citations:
                    return citations
        except (ValueError, TypeError):
            pass
    # 2. Inline citation tag extraction
    for m in _INLINE_CITATION_RE.finditer(content):
        citations.append(
            Citation(
                doc_id=m.group(1),
                chunk_id=m.group(2),
                verbatim_quote=m.group(3),
            )
        )
    return citations


def _map_finish_reason_to_status(
    finish_reason: str | None,
    refusal: str | None,
) -> Literal["completed", "incomplete", "refusal", "error"]:
    if refusal:
        return "refusal"
    norm = (finish_reason or "stop").strip().lower()
    if norm in ("stop", "tool_calls", "function_call", "end_turn"):
        return "completed"
    if norm in ("length", "max_tokens", "incomplete"):
        return "incomplete"
    if norm in ("content_filter", "refusal"):
        return "refusal"
    return "error"


class OpenAICompatibleRAGModel:
    """Implements `ModelProvider` using MeowCore's zero-retry OpenAI-compatible HTTP adapter."""

    def __init__(
        self,
        config: OpenAICompatibleConfig | None = None,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._cfg = config or OpenAICompatibleConfig.from_env()
        self.model_id = self._cfg.model
        self._adapter = OpenAICompatibleChatAdapter(self._cfg, transport=transport)

    async def generate(self, request: LLMRequest) -> LLMResponse:
        wire_msgs: list[dict[str, Any]] = []
        for msg in request.messages:
            entry: dict[str, Any] = {"role": msg.role, "content": msg.content}
            if msg.role == "assistant" and msg.tool_calls:
                entry["tool_calls"] = [
                    {
                        "id": tc.call_id,
                        "type": "function",
                        "function": {
                            "name": tc.name,
                            "arguments": json.dumps(tc.arguments, ensure_ascii=False),
                        },
                    }
                    for tc in msg.tool_calls
                ]
            if msg.tool_call_id:
                entry["tool_call_id"] = msg.tool_call_id
            wire_msgs.append(entry)

        # Keep wire_tools byte-stable across turns for KV Prompt Cache!
        # Enforce allowed_tools without mutating the tools array.
        wire_tools: list[dict[str, Any]] = [
            {
                "type": "function",
                "function": {
                    "name": tool.name,
                    "description": tool.description,
                    "parameters": tool.input_schema,
                },
            }
            for tool in request.tools
        ]
        extra_body: dict[str, Any] | None = None
        if request.prompt_cache_key:
            extra_body = {"prompt_cache_key": request.prompt_cache_key}

        res = await self._adapter.complete(
            messages=wire_msgs,
            model=request.model_id or self.model_id,
            tools=wire_tools or None,
            tool_choice=request.tool_choice if wire_tools else None,
            temperature=request.temperature,
            max_tokens=request.max_output_tokens,
            extra_body=extra_body,
        )
        allowed = set(request.allowed_tools) if request.allowed_tools is not None else None
        calls = [
            ToolCall(call_id=tc.call_id, name=tc.name, arguments=tc.arguments)
            for tc in res.tool_calls
            if allowed is None or tc.name in allowed
        ]
        status = _map_finish_reason_to_status(res.finish_reason, res.refusal)
        citations = _extract_citations_from_text(res.content) if not calls else []
        return LLMResponse(
            content=res.content,
            tool_calls=calls,
            stop_reason="tool_use" if calls else (res.finish_reason or "end_turn"),
            status=status,
            model_id=res.model or request.model_id or self.model_id,
            citations=citations,
            usage=TokenUsage(
                input_tokens=max(0, res.prompt_tokens - res.cached_tokens),
                cache_read_input_tokens=res.cached_tokens,
                output_tokens=res.completion_tokens,
                reasoning_tokens=res.reasoning_tokens,
            ),
        )

    async def aclose(self) -> None:
        await self._adapter.aclose()


class OpenAICompatibleRAGEmbedding:
    """Implements `EmbeddingProvider` using MeowCore's OpenAI-compatible `/embeddings` adapter."""

    def __init__(
        self,
        config: OpenAICompatibleConfig | None = None,
        *,
        dimension: int = 1536,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._cfg = config or OpenAICompatibleConfig.from_env()
        self.model_id = self._cfg.embedding_model
        self.dimension = dimension
        self._adapter = OpenAICompatibleEmbeddingAdapter(self._cfg, transport=transport)

    async def embed(
        self,
        texts: list[str],
        *,
        role: Literal["document", "query"],
    ) -> list[list[float]]:
        del role
        vecs = await self._adapter.embed(texts, model=self.model_id)
        for v in vecs:
            if len(v) != self.dimension:
                raise ValueError(
                    f"EMBEDDING_DIMENSION_MISMATCH: expected {self.dimension}, got {len(v)} "
                    f"from model {self.model_id!r}."
                )
        return vecs

    async def aclose(self) -> None:
        await self._adapter.aclose()


class HttpRAGReranker:
    """Implements `RerankerProvider` using MeowCore's `/rerank` HTTP adapter."""

    def __init__(
        self,
        config: OpenAICompatibleConfig | None = None,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._cfg = config or OpenAICompatibleConfig.from_env()
        self.model_id = self._cfg.rerank_model
        self._adapter = HttpRerankAdapter(self._cfg, transport=transport)

    async def rerank(
        self,
        query: str,
        items: list[RetrievedEvidence],
        *,
        top_k: int,
    ) -> list[RetrievedEvidence]:
        if not items:
            return []
        docs = [it.chunk.index_text or it.chunk.content for it in items]
        ranked = await self._adapter.rerank(query, docs, top_n=top_k, model=self.model_id)
        out: list[RetrievedEvidence] = []
        for idx, score in ranked[:top_k]:
            if 0 <= idx < len(items):
                out.append(items[idx].model_copy(update={"score": score}))
        return out

    async def aclose(self) -> None:
        await self._adapter.aclose()
