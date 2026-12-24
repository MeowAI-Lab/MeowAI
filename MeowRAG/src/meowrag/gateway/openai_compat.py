"""Real OpenAI-Compatible Model, Embedding & Rerank Providers for MeowRAG (backed by MeowCore)."""

from __future__ import annotations

import json
import math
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
_JSON_FENCE_RE = re.compile(r"^```(?:json)?\s*\n(.*?)\n```\s*$", re.DOTALL | re.IGNORECASE)


def _extract_answer_and_citations(content: str) -> tuple[str, list[Citation]]:
    """Extract clean answer text and structured citations from JSON or inline citation tags."""
    if not content:
        return "", []
    citations: list[Citation] = []
    stripped = content.strip()
    fence_m = _JSON_FENCE_RE.match(stripped)
    candidate_json = fence_m.group(1).strip() if fence_m else stripped
    if candidate_json.startswith("{") and '"citations"' in candidate_json:
        try:
            obj = json.loads(candidate_json)
            if isinstance(obj, dict) and isinstance(obj.get("citations"), list):
                for item in obj["citations"]:
                    if (
                        isinstance(item, dict)
                        and item.get("doc_id")
                        and item.get("chunk_id")
                        and item.get("verbatim_quote")
                    ):
                        citations.append(
                            Citation(
                                doc_id=str(item["doc_id"]),
                                chunk_id=str(item["chunk_id"]),
                                verbatim_quote=str(item["verbatim_quote"]),
                            )
                        )
                unpacked_answer = str(obj["answer"]) if isinstance(obj.get("answer"), str) else content
                if citations or isinstance(obj.get("answer"), str):
                    return unpacked_answer, citations
        except (ValueError, TypeError):
            pass
    for m in _INLINE_CITATION_RE.finditer(content):
        citations.append(
            Citation(
                doc_id=m.group(1),
                chunk_id=m.group(2),
                verbatim_quote=m.group(3),
            )
        )
    return content, citations


def _extract_citations_from_text(content: str) -> list[Citation]:
    """Backward-compatible wrapper returning extracted citations from text."""
    _, citations = _extract_answer_and_citations(content)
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
        citations: list[Citation]
        if calls:
            clean_content, citations = res.content, []
        else:
            clean_content, citations = _extract_answer_and_citations(res.content)
        return LLMResponse(
            content=clean_content,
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
    """Implements `EmbeddingProvider` using MeowCore's OpenAI-compatible `/embeddings` adapter.

    Supports 3 asymmetric retrieval protocols:
    - `prefix`: prepends `query_instruction` / `document_instruction` (BGE/E5/Qwen-Embedding)
    - `gemini_task_type`: sends `task_type: RETRIEVAL_QUERY | RETRIEVAL_DOCUMENT` in JSON body
    - `input_type`: sends `input_type: search_query | search_document` in JSON body (Cohere/Voyage/Jina)
    Plus automatic batching and per-item character truncation.
    """

    def __init__(
        self,
        config: OpenAICompatibleConfig | None = None,
        *,
        dimension: int = 1536,
        query_instruction: str = "",
        document_instruction: str = "",
        task_type_mode: Literal["prefix", "gemini_task_type", "input_type"] = "prefix",
        batch_size: int = 64,
        max_input_chars: int = 8192,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._cfg = config or OpenAICompatibleConfig.from_env()
        self.model_id = self._cfg.embedding_model
        self.dimension = dimension
        self._query_instruction = query_instruction
        self._document_instruction = document_instruction
        self._task_type_mode = task_type_mode
        self._batch_size = max(1, int(batch_size))
        self._max_input_chars = max(64, int(max_input_chars))
        self._adapter = OpenAICompatibleEmbeddingAdapter(self._cfg, transport=transport)

    async def _embed_batch_with_extra(
        self,
        batch: list[str],
        extra_fields: dict[str, Any],
    ) -> list[list[float]]:
        if not extra_fields:
            return await self._adapter.embed(batch, model=self.model_id)
        payload: dict[str, Any] = {
            "model": self.model_id,
            "input": batch,
            **extra_fields,
        }
        client = self._adapter._get_client()
        resp = await client.post("/embeddings", json=payload)
        if not (200 <= resp.status_code < 300):
            raise RuntimeError(f"Embedding HTTP {resp.status_code}: {resp.text[:300]}")
        items = sorted(resp.json().get("data") or [], key=lambda x: int(x.get("index", 0)))
        return [[float(v) for v in item["embedding"]] for item in items]

    async def embed(
        self,
        texts: list[str],
        *,
        role: Literal["document", "query"],
    ) -> list[list[float]]:
        if not texts:
            return []
        extra_fields: dict[str, Any] = {}
        if self._task_type_mode == "gemini_task_type":
            extra_fields["task_type"] = "RETRIEVAL_QUERY" if role == "query" else "RETRIEVAL_DOCUMENT"
            prepared = [t[: self._max_input_chars] for t in texts]
        elif self._task_type_mode == "input_type":
            extra_fields["input_type"] = "search_query" if role == "query" else "search_document"
            prepared = [t[: self._max_input_chars] for t in texts]
        else:
            prefix = self._query_instruction if role == "query" else self._document_instruction
            prepared = [
                (f"{prefix}{t}" if prefix else t)[: self._max_input_chars]
                for t in texts
            ]
        all_vecs: list[list[float]] = []
        for start in range(0, len(prepared), self._batch_size):
            batch = prepared[start : start + self._batch_size]
            vecs = await self._embed_batch_with_extra(batch, extra_fields)
            for v in vecs:
                if len(v) != self.dimension:
                    raise ValueError(
                        f"EMBEDDING_DIMENSION_MISMATCH: expected {self.dimension}, got {len(v)} "
                        f"from model {self.model_id!r}."
                    )
            all_vecs.extend(vecs)
        return all_vecs

    async def aclose(self) -> None:
        await self._adapter.aclose()


class HttpRAGReranker:
    """Implements `RerankerProvider` using MeowCore's `/rerank` HTTP adapter.

    Stage 5A.2 upgrades:
    - Feeds full chunk body (`title + section_path + content`, truncated safely) by default
      so Cross-Encoders never lose answer semantics on FAQ/Q2P chunks whose `index_text`
      contains only a short question or summary.
    - Guards against non-finite scores and optionally normalizes unbounded raw logits
      (e.g., BGE/BCE logits outside `[0, 1]`) via Sigmoid into `(0, 1)`.
    """

    def __init__(
        self,
        config: OpenAICompatibleConfig | None = None,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        use_index_text: bool = False,
        max_doc_chars: int = 2048,
        normalize_logits: bool = True,
    ) -> None:
        self._cfg = config or OpenAICompatibleConfig.from_env()
        self.model_id = self._cfg.rerank_model
        self._adapter = HttpRerankAdapter(self._cfg, transport=transport)
        self._use_index_text = use_index_text
        self._max_doc_chars = max(128, int(max_doc_chars))
        self._normalize_logits = normalize_logits

    def _format_doc_for_rerank(self, ev: RetrievedEvidence) -> str:
        ch = ev.chunk
        if self._use_index_text and ch.index_text:
            return ch.index_text[: self._max_doc_chars]
        header_parts = [p for p in (ch.title.strip(), ch.section_path.strip()) if p]
        header = " | ".join(dict.fromkeys(header_parts))
        body = f"{header}\n{ch.content}" if header else ch.content
        return body[: self._max_doc_chars]

    @staticmethod
    def _sigmoid(x: float) -> float:
        if x >= 0.0:
            z = math.exp(-min(x, 60.0))
            return 1.0 / (1.0 + z)
        z = math.exp(max(x, -60.0))
        return z / (1.0 + z)

    async def rerank(
        self,
        query: str,
        items: list[RetrievedEvidence],
        *,
        top_k: int,
    ) -> list[RetrievedEvidence]:
        if not items:
            return []
        docs = [self._format_doc_for_rerank(it) for it in items]
        ranked = await self._adapter.rerank(query, docs, top_n=top_k, model=self.model_id)
        finite_scores = [float(s) for _, s in ranked if math.isfinite(float(s))]
        needs_sigmoid = self._normalize_logits and any(s < 0.0 or s > 1.0 for s in finite_scores)

        out: list[RetrievedEvidence] = []
        for idx, raw_score in ranked[:top_k]:
            if 0 <= idx < len(items):
                val = float(raw_score)
                if not math.isfinite(val):
                    val = 0.0
                elif needs_sigmoid:
                    val = self._sigmoid(val)
                val = round(max(0.0, min(1.0, val)), 6)
                out.append(items[idx].model_copy(update={"score": val}))
        return out

    async def aclose(self) -> None:
        await self._adapter.aclose()
