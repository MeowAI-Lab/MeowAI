"""Real OpenAI-Compatible Model, Embedding & Rerank Providers for MeowRAG (backed by MeowCore)."""

from __future__ import annotations

from typing import Any, Literal

import httpx
from meowcore.adapters import (
    HttpRerankAdapter,
    OpenAICompatibleChatAdapter,
    OpenAICompatibleConfig,
    OpenAICompatibleEmbeddingAdapter,
)

from meowrag.domain.models import (
    LLMRequest,
    LLMResponse,
    RetrievedEvidence,
    TokenUsage,
    ToolCall,
)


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
            if msg.tool_call_id:
                entry["tool_call_id"] = msg.tool_call_id
            wire_msgs.append(entry)

        allowed = set(request.allowed_tools) if request.allowed_tools else None
        wire_tools: list[dict[str, Any]] = []
        for tool in request.tools:
            if allowed is not None and tool.name not in allowed:
                continue
            wire_tools.append(
                {
                    "type": "function",
                    "function": {
                        "name": tool.name,
                        "description": tool.description,
                        "parameters": tool.input_schema,
                    },
                }
            )

        res = await self._adapter.complete(
            messages=wire_msgs,
            model=request.model_id or self.model_id,
            tools=wire_tools or None,
            tool_choice=request.tool_choice if wire_tools else None,
            temperature=request.temperature,
            max_tokens=request.max_output_tokens,
        )
        calls = [
            ToolCall(call_id=tc.call_id, name=tc.name, arguments=tc.arguments)
            for tc in res.tool_calls
        ]
        return LLMResponse(
            content=res.content,
            tool_calls=calls,
            stop_reason="tool_use" if calls else "end_turn",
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
        if vecs:
            self.dimension = len(vecs[0])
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
