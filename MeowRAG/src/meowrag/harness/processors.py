"""Composable Capability / Processor Pipeline & ProviderHistoryCompat (Ch 9 / PydanticAI / Mastra)."""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from typing import Any, Protocol

from meowrag.domain.models import LLMRequest, Message, TaintLevel
from meowrag.security.injection import (
    assert_no_direct_injection,
    fence_untrusted_evidence,
    inject_json_data_boundary,
    strip_invisible_controls,
)
from meowrag.security.pii import DualEndPIIGateway

VENDOR_PRIVATE_METADATA_KEYS: frozenset[str] = frozenset(
    {"cache_control", "prompt_cache_key", "anthropic_beta", "openai_reasoning_encrypted"}
)


class RequestProcessor(Protocol):
    name: str

    async def process_request(self, request: LLMRequest, state: dict[str, Any]) -> LLMRequest: ...


class UnicodeAndInjectionProcessor:
    """Normalizes user inputs, blocks direct injections, and applies cache-stable Nonce fencing to tool data.

    Stage 6A.1 invariants:
    - Caches a per-`tool_call_id` 128-bit Nonce in `state["tool_nonces"]` so re-running
      `run_before_model` on subsequent turns produces 100% byte-identical prefixes (zero KV Prompt Cache busting).
    - Idempotent: messages already marked `metadata["fenced"] = True` are never double-wrapped.
    - Zero-trust boundaries: `UNTRUSTED` always gets XML `<untrusted_document_data>` fencing;
      `TRUSTED` JSON payloads receive `_data_boundary` (or full XML `<untrusted_context>` when
      `strict_xml_fence_all_tools=True` or non-JSON).
    """

    name = "unicode_and_injection"

    def __init__(self, *, strict_xml_fence_all_tools: bool = False) -> None:
        self._strict_xml_fence_all_tools = strict_xml_fence_all_tools

    async def process_request(self, request: LLMRequest, state: dict[str, Any]) -> LLMRequest:
        tool_nonces: dict[str, str] = state.setdefault("tool_nonces", {})
        updated: list[Message] = []
        for idx, msg in enumerate(request.messages):
            if msg.role == "user":
                # Skip re-checking harness-injected pre-fenced context blocks
                if msg.metadata.get("fenced") is True:
                    updated.append(msg)
                    continue
                safe = assert_no_direct_injection(msg.content)
                updated.append(msg.model_copy(update={"content": safe}))
            elif msg.role == "tool":
                if msg.metadata.get("fenced") is True:
                    updated.append(msg)
                    continue
                taint = TaintLevel(msg.metadata.get("taint", TaintLevel.TRUSTED.value))
                chunk_id = str(msg.metadata.get("chunk_id", msg.tool_call_id or f"tool_{idx}"))
                nonce_key = msg.tool_call_id or f"tool_pos_{idx}"
                stable_nonce = tool_nonces.get(nonce_key)
                if stable_nonce is None:
                    stable_nonce = secrets.token_hex(16)
                    tool_nonces[nonce_key] = stable_nonce

                cleaned = strip_invisible_controls(msg.content)
                if taint == TaintLevel.UNTRUSTED or self._strict_xml_fence_all_tools:
                    fenced = fence_untrusted_evidence(
                        cleaned,
                        chunk_id=chunk_id,
                        taint_level=taint,
                        nonce=stable_nonce,
                        fence_trusted=self._strict_xml_fence_all_tools,
                    )
                else:
                    json_enveloped = inject_json_data_boundary(cleaned, nonce=stable_nonce)
                    if json_enveloped is not None:
                        fenced = json_enveloped
                    else:
                        fenced = fence_untrusted_evidence(
                            cleaned,
                            chunk_id=chunk_id,
                            taint_level=taint,
                            nonce=stable_nonce,
                            fence_trusted=True,
                        )
                updated.append(
                    msg.model_copy(
                        update={
                            "content": fenced,
                            "metadata": {
                                **msg.metadata,
                                "fenced": True,
                                "fence_nonce": stable_nonce,
                            },
                        }
                    )
                )
            else:
                updated.append(msg)
        return request.model_copy(update={"messages": updated})


class FailClosedPIIProcessor:
    """Redacts PII from outgoing user/tool messages before they reach external LLMs."""

    name = "fail_closed_pii"

    def __init__(self, pii_gateway: DualEndPIIGateway | None = None) -> None:
        self._pii = pii_gateway or DualEndPIIGateway()

    async def process_request(self, request: LLMRequest, state: dict[str, Any]) -> LLMRequest:
        placeholder_map: dict[str, str] = dict(state.get("pii_map", {}))
        updated: list[Message] = []
        for msg in request.messages:
            if msg.role in ("user", "tool", "assistant") and msg.content:
                res = await self._pii.redact_for_llm(msg.content, existing_map=placeholder_map)
                placeholder_map = res.placeholder_map
                updated.append(msg.model_copy(update={"content": res.redacted_text}))
            else:
                updated.append(msg)
        state["pii_map"] = placeholder_map
        return request.model_copy(update={"messages": updated})


class ProviderHistoryCompatProcessor:
    """Normalizes message history across provider failovers without corrupting thinking blocks.

    - Same provider: preserves encrypted `thinking_blocks` verbatim.
    - Cross-provider failover (`state["provider_switched"] = True`): strips vendor-specific
      private metadata & incompatible encrypted thinking blocks, and drops any incomplete
      dangling tool_calls / orphaned tool results so failover NEVER returns HTTP 400.
    """

    name = "provider_history_compat"

    async def process_request(self, request: LLMRequest, state: dict[str, Any]) -> LLMRequest:
        switched = bool(state.get("provider_switched", False))
        # Collect tool_call_ids that actually have a matching tool result message
        answered_call_ids: set[str] = {
            msg.tool_call_id
            for msg in request.messages
            if msg.role == "tool" and msg.tool_call_id
        }
        cleaned: list[Message] = []
        valid_call_ids: set[str] = set()

        for msg in request.messages:
            meta = {
                k: v for k, v in msg.metadata.items() if not (switched and k in VENDOR_PRIVATE_METADATA_KEYS)
            }
            if msg.role == "assistant":
                # Drop dangling assistant.tool_calls that lack a matching tool result (prevents HTTP 400)
                matched_calls = [tc for tc in msg.tool_calls if tc.call_id in answered_call_ids]
                for tc in matched_calls:
                    valid_call_ids.add(tc.call_id)
                thinking = [] if switched else list(msg.thinking_blocks)
                cleaned.append(
                    msg.model_copy(
                        update={
                            "tool_calls": matched_calls,
                            "thinking_blocks": thinking,
                            "metadata": meta,
                        }
                    )
                )
            elif msg.role == "tool":
                # Drop orphaned tool results whose assistant tool_call is absent
                if msg.tool_call_id and msg.tool_call_id not in valid_call_ids:
                    continue
                cleaned.append(msg.model_copy(update={"metadata": meta}))
            else:
                cleaned.append(msg.model_copy(update={"metadata": meta}))

        return request.model_copy(
            update={
                "messages": cleaned,
                "prompt_cache_key": None if switched else request.prompt_cache_key,
            }
        )


@dataclass
class ProcessorPipeline:
    processors: list[RequestProcessor] = field(default_factory=list)

    async def run_before_model(self, request: LLMRequest, state: dict[str, Any]) -> LLMRequest:
        current = request
        for proc in self.processors:
            current = await proc.process_request(current, state)
        return current
