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

from meowcore.tool_validation import repair_tool_json_bounded

NormalizedStopReason = Literal[
    "stop",
    "max_tokens",
    "tool_calls",
    "pause_turn",
    "requires_action",
    "refusal",
    "content_filter",
    "unknown",
]


def validate_pinned_model_id(model_id: str) -> str:
    """Reject floating `:latest` / `-latest` model aliases in production pinning mode."""
    cleaned = model_id.strip()
    lowered = cleaned.lower()
    if not cleaned:
        raise ValueError("MODEL_ID_EMPTY")
    if lowered == "latest" or lowered.endswith(":latest") or lowered.endswith("-latest"):
        raise ValueError(f"FLOATING_MODEL_ALIAS_FORBIDDEN:{model_id}")
    return cleaned


class ReasoningBlock(BaseModel):
    """Provider-tagged reasoning/thinking block preserved for verbatim multi-turn passback."""

    model_config = ConfigDict(extra="ignore")

    provider: str = "openai_compat"
    kind: Literal["reasoning_content", "thinking", "thought_signature", "summary"] = "reasoning_content"
    text: str = ""
    signature: str | None = None


def normalize_finish_reason(
    raw: str | None,
    *,
    has_tool_calls: bool = False,
    has_refusal: bool = False,
) -> NormalizedStopReason:
    """Normalize heterogeneous vendor finish_reason values onto a strict canonical enum."""
    if has_refusal:
        return "refusal"
    norm = (raw or "").strip().lower()
    if norm in ("length", "max_tokens"):
        return "max_tokens"
    if norm in ("pause_turn", "paused"):
        return "pause_turn"
    if norm in ("requires_action", "approval_required"):
        return "requires_action"
    if norm in ("content_filter", "safety", "recitation"):
        return "content_filter"
    if norm == "refusal":
        return "refusal"
    if has_tool_calls or norm in ("tool_calls", "tool_use", "function_call"):
        return "tool_calls"
    if norm in ("", "stop", "end_turn", "completed"):
        return "stop"
    return "unknown"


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
    connect_timeout_seconds: float = Field(default=10.0, gt=0.0)
    write_timeout_seconds: float = Field(default=15.0, gt=0.0)
    pool_timeout_seconds: float = Field(default=10.0, gt=0.0)
    max_connections: int = Field(default=100, ge=1)
    max_keepalive_connections: int = Field(default=20, ge=0)
    keepalive_expiry_seconds: float = Field(default=30.0, gt=0.0)
    extra_headers: dict[str, str] = Field(default_factory=dict)
    enforce_pinned_model_snapshot: bool = Field(default=False)

    def build_httpx_timeout(self) -> httpx.Timeout:
        return httpx.Timeout(
            connect=self.connect_timeout_seconds,
            read=self.timeout_seconds,
            write=self.write_timeout_seconds,
            pool=self.pool_timeout_seconds,
        )

    def build_httpx_limits(self) -> httpx.Limits:
        return httpx.Limits(
            max_connections=self.max_connections,
            max_keepalive_connections=self.max_keepalive_connections,
            keepalive_expiry=self.keepalive_expiry_seconds,
        )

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
    raw_arguments: str | None = None
    malformed_json: bool = False
    repaired_json: bool = False


class ChatCompletionResult(BaseModel):
    model_config = ConfigDict(extra="ignore")

    content: str = ""
    tool_calls: list[ChatToolCall] = Field(default_factory=list)
    reasoning_blocks: list[ReasoningBlock] = Field(default_factory=list)
    refusal: str | None = None
    finish_reason: str = "stop"
    stop_reason: NormalizedStopReason = "stop"
    model: str = ""
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cached_tokens: int = 0
    reasoning_tokens: int = 0
    raw_response: dict[str, Any] = Field(default_factory=dict)


def format_assistant_message_with_reasoning(
    result: ChatCompletionResult,
    *,
    target_provider: str = "openai_compat",
) -> dict[str, Any]:
    """Build assistant message preserving same-provider reasoning blocks while stripping foreign ones."""
    msg: dict[str, Any] = {"role": "assistant", "content": result.content}
    same_provider_blocks = [b for b in result.reasoning_blocks if b.provider == target_provider]
    reasoning_texts = [
        b.text for b in same_provider_blocks if b.kind in ("reasoning_content", "thinking") and b.text
    ]
    if reasoning_texts:
        msg["reasoning_content"] = "\n".join(reasoning_texts)
    sig = next((b.signature for b in same_provider_blocks if b.signature), None)
    if sig:
        msg["thought_signature"] = sig
    if result.tool_calls:
        msg["tool_calls"] = [
            {
                "id": tc.call_id,
                "type": "function",
                "function": {
                    "name": tc.name,
                    "arguments": json.dumps(tc.arguments, ensure_ascii=False),
                },
            }
            for tc in result.tool_calls
        ]
    return msg


class _PooledHttpAdapter:
    """Shared lazy-initialized `httpx.AsyncClient` connection pool with layered timeouts and `aclose()`."""

    def __init__(
        self,
        config: OpenAICompatibleConfig,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.config = config
        self._transport = transport
        self._client: httpx.AsyncClient | None = None

    def _base_url(self) -> str:
        return self.config.base_url.rstrip("/")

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
            base_url=self._base_url(),
            headers=self._headers(),
            timeout=self.config.build_httpx_timeout(),
            limits=self.config.build_httpx_limits(),
            transport=self._transport,
        )

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = self._build_client()
        return self._client

    async def aclose(self) -> None:
        """Close the shared connection pool cleanly during service lifespan shutdown."""
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()
        self._client = None

    async def __aenter__(self) -> Any:
        self._get_client()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.aclose()


def _is_reasoning_model(model_name: str) -> bool:
    norm = model_name.strip().lower()
    return (
        norm.startswith(("o1", "o3", "o4", "gpt-5"))
        or "/o1" in norm
        or "/o3" in norm
        or "/gpt-5" in norm
    )


class OpenAICompatibleChatAdapter(_PooledHttpAdapter):
    """Zero-retry pooled async HTTP client for `/chat/completions` (non-streaming + SSE streaming)."""

    async def complete(
        self,
        messages: Sequence[dict[str, Any]],
        *,
        model: str | None = None,
        tools: Sequence[dict[str, Any]] | None = None,
        tool_choice: str | dict[str, Any] | None = None,
        response_format: dict[str, Any] | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
        extra_body: dict[str, Any] | None = None,
    ) -> ChatCompletionResult:
        target_model = model or self.config.model
        if self.config.enforce_pinned_model_snapshot:
            validate_pinned_model_id(target_model)
        payload: dict[str, Any] = {
            "model": target_model,
            "messages": list(messages),
            "stream": False,
        }
        if temperature is not None and not _is_reasoning_model(target_model):
            payload["temperature"] = temperature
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

        client = self._get_client()
        resp = await client.post("/chat/completions", json=payload)
        if not (200 <= resp.status_code < 300):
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
            malformed = False
            repaired = False
            raw_arg_text: str | None = None
            if raw_args is None:
                parsed_args: dict[str, Any] = {}
                repaired = True
            elif isinstance(raw_args, str):
                raw_arg_text = raw_args
                maybe_dict, did_repair = repair_tool_json_bounded(raw_args)
                if maybe_dict is None:
                    parsed_args = {}
                    malformed = True
                else:
                    parsed_args = maybe_dict
                    repaired = did_repair
            elif isinstance(raw_args, dict):
                parsed_args = dict(raw_args)
            else:
                parsed_args = {}
                malformed = True
            parsed_calls.append(
                ChatToolCall(
                    call_id=str(raw_tc.get("id") or "call_0"),
                    name=str(fn.get("name") or ""),
                    arguments=parsed_args,
                    raw_arguments=raw_arg_text,
                    malformed_json=malformed,
                    repaired_json=repaired,
                )
            )

        # Extract reasoning/thinking blocks & thought signatures verbatim for multi-turn passback
        reasoning_blocks: list[ReasoningBlock] = []
        raw_rc = msg.get("reasoning_content") or msg.get("reasoning")
        if isinstance(raw_rc, str) and raw_rc:
            reasoning_blocks.append(
                ReasoningBlock(
                    provider="openai_compat",
                    kind="reasoning_content",
                    text=raw_rc,
                    signature=str(msg["thought_signature"]) if msg.get("thought_signature") else None,
                )
            )
        elif msg.get("thought_signature"):
            reasoning_blocks.append(
                ReasoningBlock(
                    provider="openai_compat",
                    kind="thought_signature",
                    signature=str(msg["thought_signature"]),
                )
            )
        raw_content = msg.get("content")
        text_content = ""
        if isinstance(raw_content, list):
            text_parts: list[str] = []
            for blk in raw_content:
                if not isinstance(blk, dict):
                    continue
                btype = str(blk.get("type", "")).lower()
                if btype in ("thinking", "reasoning", "reasoning_content"):
                    reasoning_blocks.append(
                        ReasoningBlock(
                            provider="openai_compat",
                            kind="thinking",
                            text=str(blk.get("thinking") or blk.get("text") or ""),
                            signature=str(blk["signature"]) if blk.get("signature") else None,
                        )
                    )
                elif btype == "text":
                    text_parts.append(str(blk.get("text") or ""))
            text_content = "\n".join(p for p in text_parts if p)
        else:
            text_content = str(raw_content or "")

        refusal_raw = msg.get("refusal")
        refusal = str(refusal_raw) if isinstance(refusal_raw, str) and refusal_raw.strip() else None
        raw_finish = str(choice0.get("finish_reason") or "stop")
        norm_stop = normalize_finish_reason(
            raw_finish,
            has_tool_calls=bool(parsed_calls),
            has_refusal=refusal is not None,
        )

        usage = data.get("usage") or {}
        prompt_details = usage.get("prompt_tokens_details") or {}
        comp_details = usage.get("completion_tokens_details") or {}
        prompt_tokens = int(usage.get("prompt_tokens") or usage.get("input_tokens") or 0)
        completion_tokens = int(usage.get("completion_tokens") or usage.get("output_tokens") or 0)
        cached_tokens = int(
            prompt_details.get("cached_tokens")
            or usage.get("cache_read_input_tokens")
            or 0
        )
        reasoning_tokens = int(comp_details.get("reasoning_tokens") or 0)
        raw_iterations = usage.get("iterations")
        if isinstance(raw_iterations, list) and raw_iterations:
            iter_prompt = sum(
                int(it.get("prompt_tokens") or it.get("input_tokens") or 0)
                for it in raw_iterations
                if isinstance(it, dict)
            )
            iter_comp = sum(
                int(it.get("completion_tokens") or it.get("output_tokens") or 0)
                for it in raw_iterations
                if isinstance(it, dict)
            )
            iter_cached = sum(
                int(
                    (it.get("prompt_tokens_details") or {}).get("cached_tokens")
                    or it.get("cache_read_input_tokens")
                    or 0
                )
                for it in raw_iterations
                if isinstance(it, dict)
            )
            iter_reason = sum(
                int((it.get("completion_tokens_details") or {}).get("reasoning_tokens") or 0)
                for it in raw_iterations
                if isinstance(it, dict)
            )
            prompt_tokens = max(prompt_tokens, iter_prompt)
            completion_tokens = max(completion_tokens, iter_comp)
            cached_tokens = max(cached_tokens, iter_cached)
            reasoning_tokens = max(reasoning_tokens, iter_reason)
        return ChatCompletionResult(
            content=text_content,
            tool_calls=parsed_calls,
            reasoning_blocks=reasoning_blocks,
            refusal=refusal,
            finish_reason=raw_finish,
            stop_reason=norm_stop,
            model=str(data.get("model") or payload["model"]),
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            cached_tokens=cached_tokens,
            reasoning_tokens=reasoning_tokens,
            raw_response=data,
        )

    async def stream(
        self,
        messages: Sequence[dict[str, Any]],
        *,
        model: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
    ) -> AsyncIterator[dict[str, Any]]:
        """Stream OpenAI SSE delta chunks (`data: {...}`) cleanly until `[DONE]`."""
        target_model = model or self.config.model
        if self.config.enforce_pinned_model_snapshot:
            validate_pinned_model_id(target_model)
        payload: dict[str, Any] = {
            "model": target_model,
            "messages": list(messages),
            "stream": True,
            "stream_options": {"include_usage": True},
        }
        if temperature is not None and not _is_reasoning_model(target_model):
            payload["temperature"] = temperature
        if max_tokens is not None:
            payload["max_tokens"] = max_tokens

        client = self._get_client()
        async with client.stream("POST", "/chat/completions", json=payload) as resp:
            if not (200 <= resp.status_code < 300):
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
                if not raw_data:
                    continue
                if raw_data == "[DONE]":
                    break
                yield dict(json.loads(raw_data))


class OpenAICompatibleEmbeddingAdapter(_PooledHttpAdapter):
    """Zero-retry pooled async HTTP client for `/embeddings` preserving exact input ordering."""

    async def embed(
        self,
        texts: Sequence[str],
        *,
        model: str | None = None,
    ) -> list[list[float]]:
        if not texts:
            return []
        payload = {
            "model": model or self.config.embedding_model,
            "input": list(texts),
        }
        client = self._get_client()
        resp = await client.post("/embeddings", json=payload)
        if not (200 <= resp.status_code < 300):
            raise ModelAdapterError(
                f"Embedding HTTP {resp.status_code}: {resp.text[:300]}",
                status_code=resp.status_code,
            )
        items = sorted(resp.json().get("data") or [], key=lambda x: int(x.get("index", 0)))
        return [[float(v) for v in item["embedding"]] for item in items]


class HttpRerankAdapter(_PooledHttpAdapter):
    """Zero-retry pooled async HTTP client for standard `/rerank` endpoints (Cohere/Jina/vLLM/TEI)."""

    def _base_url(self) -> str:
        return (self.config.rerank_base_url or self.config.base_url).rstrip("/")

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
        payload: dict[str, Any] = {
            "model": model or self.config.rerank_model,
            "query": query,
            "documents": list(documents),
        }
        if top_n is not None:
            payload["top_n"] = top_n
        client = self._get_client()
        resp = await client.post("/rerank", json=payload)
        if not (200 <= resp.status_code < 300):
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
