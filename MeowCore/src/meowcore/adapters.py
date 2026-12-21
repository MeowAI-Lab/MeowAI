"""Unified Real HTTP OpenAI-Compatible Model Adapters (Chat, Embedding, Rerank).

Enforces Meow enterprise invariants:
- `inner_llm_max_retries == 0`: NO hidden SDK retry loops that multiply bills under outer orchestrators.
- Explicit provider switching via `MEOW_LLM_PROVIDER=scripted|openai_compat` (defaults to `scripted`
  for zero-key offline local dev, switches seamlessly to real OpenAI-compatible endpoints when configured).
- Exact token usage extraction (including prompt cache hits and reasoning tokens).
- Injectable `httpx.AsyncBaseTransport` for 100% deterministic offline contract tests.
"""

from __future__ import annotations

import json
import os
from collections.abc import AsyncIterator, Sequence
from typing import Any, Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field


class ModelAdapterError(RuntimeError):
    """Raised when an OpenAI-compatible HTTP model or reranker call fails."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class OpenAICompatibleConfig(BaseModel):
    """Configuration for any OpenAI-compatible API endpoint (OpenAI, DeepSeek, Qwen, vLLM, LiteLLM)."""

    model_config = ConfigDict(extra="ignore")

    base_url: str = Field(default="https://api.openai.com/v1")
    api_key: str = Field(default="")
    model: str = Field(default="gpt-4o-mini")
    embedding_model: str = Field(default="text-embedding-3-small")
    rerank_base_url: str | None = Field(default=None)
    rerank_model: str = Field(default="bge-reranker-v2-m3")
    timeout_seconds: float = Field(default=60.0, gt=0.0)
    extra_headers: dict[str, str] = Field(default_factory=dict)

    @classmethod
    def from_env(cls, *, prefix: str = "MEOW_LLM_") -> OpenAICompatibleConfig:
        base_url = os.environ.get(f"{prefix}BASE_URL") or os.environ.get(
            "OPENAI_BASE_URL", "https://api.openai.com/v1"
        )
        api_key = os.environ.get(f"{prefix}API_KEY") or os.environ.get("OPENAI_API_KEY", "")
        model = os.environ.get(f"{prefix}MODEL", "gpt-4o-mini")
        embedding_model = os.environ.get(f"{prefix}EMBEDDING_MODEL", "text-embedding-3-small")
        rerank_base_url = os.environ.get(f"{prefix}RERANK_BASE_URL")
        rerank_model = os.environ.get(f"{prefix}RERANK_MODEL", "bge-reranker-v2-m3")
        raw_timeout = os.environ.get(f"{prefix}TIMEOUT_SECONDS", "60")
        return cls(
            base_url=base_url.rstrip("/"),
            api_key=api_key,
            model=model,
            embedding_model=embedding_model,
            rerank_base_url=rerank_base_url.rstrip("/") if rerank_base_url else None,
            rerank_model=rerank_model,
            timeout_seconds=float(raw_timeout),
        )


def resolve_llm_provider_mode(env_var: str = "MEOW_LLM_PROVIDER") -> Literal["scripted", "openai_compat"]:
    """Resolve provider mode cleanly: explicit env wins, else `openai_compat` if API key set, else `scripted`."""
    explicit = os.environ.get(env_var, "").strip().lower()
    if explicit in ("openai", "openai_compat", "openai-compatible", "http"):
        return "openai_compat"
    if explicit in ("scripted", "mock", "local"):
        return "scripted"
    if os.environ.get("MEOW_LLM_API_KEY") or os.environ.get("OPENAI_API_KEY"):
        return "openai_compat"
    return "scripted"


class ChatToolCall(BaseModel):
    model_config = ConfigDict(extra="ignore")

    call_id: str
    name: str
    arguments: dict[str, Any] = Field(default_factory=dict)


class ChatCompletionResult(BaseModel):
    model_config = ConfigDict(extra="ignore")

    content: str = ""
    tool_calls: list[ChatToolCall] = Field(default_factory=list)
    finish_reason: str = "stop"
    model: str = ""
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cached_tokens: int = 0
    reasoning_tokens: int = 0
    raw_response: dict[str, Any] = Field(default_factory=dict)


class OpenAICompatibleChatAdapter:
    """Zero-retry async HTTP client for `/chat/completions` (non-streaming + SSE streaming)."""

    def __init__(
        self,
        config: OpenAICompatibleConfig,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.config = config
        self._transport = transport

    def _headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            **self.config.extra_headers,
        }
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"
        return headers

    def _build_client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self.config.base_url.rstrip("/"),
            headers=self._headers(),
            timeout=self.config.timeout_seconds,
            transport=self._transport,
        )

    async def complete(
        self,
        messages: Sequence[dict[str, Any]],
        *,
        model: str | None = None,
        tools: Sequence[dict[str, Any]] | None = None,
        tool_choice: str | dict[str, Any] | None = None,
        response_format: dict[str, Any] | None = None,
        temperature: float = 0.0,
        max_tokens: int | None = None,
        extra_body: dict[str, Any] | None = None,
    ) -> ChatCompletionResult:
        payload: dict[str, Any] = {
            "model": model or self.config.model,
            "messages": list(messages),
            "temperature": temperature,
            "stream": False,
        }
        if tools:
            payload["tools"] = list(tools)
        if tool_choice is not None:
            payload["tool_choice"] = tool_choice
        if response_format is not None:
            payload["response_format"] = response_format
        if max_tokens is not None:
            payload["max_tokens"] = max_tokens
        if extra_body:
            payload.update(extra_body)

        async with self._build_client() as client:
            resp = await client.post("/chat/completions", json=payload)
        if resp.status_code >= 400:
            raise ModelAdapterError(
                f"Chat completion HTTP {resp.status_code}: {resp.text[:300]}",
                status_code=resp.status_code,
            )
        data = resp.json()
        choices = data.get("choices") or []
        if not choices:
            raise ModelAdapterError("Chat completion returned empty choices list")
        choice0 = choices[0]
        msg = choice0.get("message") or {}
        parsed_calls: list[ChatToolCall] = []
        for raw_tc in msg.get("tool_calls") or []:
            fn = raw_tc.get("function") or {}
            raw_args = fn.get("arguments", "{}")
            if isinstance(raw_args, str):
                try:
                    parsed_args = json.loads(raw_args) if raw_args.strip() else {}
                except json.JSONDecodeError:
                    parsed_args = {"_raw": raw_args}
            elif isinstance(raw_args, dict):
                parsed_args = raw_args
            else:
                parsed_args = {}
            parsed_calls.append(
                ChatToolCall(
                    call_id=str(raw_tc.get("id") or "call_0"),
                    name=str(fn.get("name") or ""),
                    arguments=parsed_args,
                )
            )
        usage = data.get("usage") or {}
        prompt_details = usage.get("prompt_tokens_details") or {}
        comp_details = usage.get("completion_tokens_details") or {}
        return ChatCompletionResult(
            content=str(msg.get("content") or ""),
            tool_calls=parsed_calls,
            finish_reason=str(choice0.get("finish_reason") or "stop"),
            model=str(data.get("model") or payload["model"]),
            prompt_tokens=int(usage.get("prompt_tokens") or 0),
            completion_tokens=int(usage.get("completion_tokens") or 0),
            cached_tokens=int(prompt_details.get("cached_tokens") or 0),
            reasoning_tokens=int(comp_details.get("reasoning_tokens") or 0),
            raw_response=data,
        )

    async def stream(
        self,
        messages: Sequence[dict[str, Any]],
        *,
        model: str | None = None,
        temperature: float = 0.0,
        max_tokens: int | None = None,
    ) -> AsyncIterator[dict[str, Any]]:
        """Stream OpenAI SSE delta chunks (`data: {...}`) cleanly until `[DONE]`."""
        payload: dict[str, Any] = {
            "model": model or self.config.model,
            "messages": list(messages),
            "temperature": temperature,
            "stream": True,
            "stream_options": {"include_usage": True},
        }
        if max_tokens is not None:
            payload["max_tokens"] = max_tokens

        async with (
            self._build_client() as client,
            client.stream("POST", "/chat/completions", json=payload) as resp,
        ):
            if resp.status_code >= 400:
                body = (await resp.aread()).decode("utf-8", errors="replace")
                raise ModelAdapterError(
                    f"Streaming chat HTTP {resp.status_code}: {body[:300]}",
                    status_code=resp.status_code,
                )
            async for line in resp.aiter_lines():
                stripped = line.strip()
                if not stripped or not stripped.startswith("data:"):
                    continue
                raw_data = stripped.removeprefix("data:").strip()
                if raw_data == "[DONE]":
                    break
                yield dict(json.loads(raw_data))


class OpenAICompatibleEmbeddingAdapter:
    """Zero-retry async HTTP client for `/embeddings` preserving exact input ordering."""

    def __init__(
        self,
        config: OpenAICompatibleConfig,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.config = config
        self._transport = transport

    async def embed(
        self,
        texts: Sequence[str],
        *,
        model: str | None = None,
    ) -> list[list[float]]:
        if not texts:
            return []
        headers = {"Content-Type": "application/json", **self.config.extra_headers}
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"
        payload = {
            "model": model or self.config.embedding_model,
            "input": list(texts),
        }
        async with httpx.AsyncClient(
            base_url=self.config.base_url.rstrip("/"),
            headers=headers,
            timeout=self.config.timeout_seconds,
            transport=self._transport,
        ) as client:
            resp = await client.post("/embeddings", json=payload)
        if resp.status_code >= 400:
            raise ModelAdapterError(
                f"Embedding HTTP {resp.status_code}: {resp.text[:300]}",
                status_code=resp.status_code,
            )
        items = sorted(resp.json().get("data") or [], key=lambda x: int(x.get("index", 0)))
        return [[float(v) for v in item["embedding"]] for item in items]


class HttpRerankAdapter:
    """Zero-retry async HTTP client for standard `/rerank` endpoints (Cohere/Jina/vLLM/TEI)."""

    def __init__(
        self,
        config: OpenAICompatibleConfig,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.config = config
        self._transport = transport

    async def rerank(
        self,
        query: str,
        documents: Sequence[str],
        *,
        top_n: int | None = None,
        model: str | None = None,
    ) -> list[tuple[int, float]]:
        if not documents:
            return []
        base = (self.config.rerank_base_url or self.config.base_url).rstrip("/")
        headers = {"Content-Type": "application/json", **self.config.extra_headers}
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"
        payload: dict[str, Any] = {
            "model": model or self.config.rerank_model,
            "query": query,
            "documents": list(documents),
        }
        if top_n is not None:
            payload["top_n"] = top_n
        async with httpx.AsyncClient(
            base_url=base,
            headers=headers,
            timeout=self.config.timeout_seconds,
            transport=self._transport,
        ) as client:
            resp = await client.post("/rerank", json=payload)
        if resp.status_code >= 400:
            raise ModelAdapterError(
                f"Rerank HTTP {resp.status_code}: {resp.text[:300]}",
                status_code=resp.status_code,
            )
        results = resp.json().get("results") or []
        ranked = [
            (int(item["index"]), float(item["relevance_score"]))
            for item in results
        ]
        ranked.sort(key=lambda pair: pair[1], reverse=True)
        return ranked
