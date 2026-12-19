"""Extension Slot 1: Zero-coupling MeowRAG / Knowledge Evidence Slot + Handles + VerbatimCitationGate."""

from __future__ import annotations

import math
import re
import unicodedata
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from meowflow.domain.errors import PolicyDeniedError, ToolResultEnvelope
from meowflow.domain.models import ModelResponse, Principal
from meowflow.domain.protocols import ToolSpec
from meowflow.harness.bus import BaseCapability
from meowflow.harness.context import ModelRequest, RunContext

_CITATION_HANDLE_RE = re.compile(r"\[\s*(chunk://\d+)\s*\]")


class EvidenceItem(BaseModel):
    """Raw evidence record enforcing Retrieve-Evidence vs Synthesize-Answer separation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence_id: str
    tenant_id: str
    acl_roles: tuple[str, ...] = ("public",)
    source_uri: str
    locator: str
    verbatim_text: str
    score: float = Field(ge=0.0)


@dataclass(slots=True)
class ModelContextHandleRegistry:
    """Bidirectional opaque handle boundary (chunk://N) preventing UUID probing & existence leaks."""

    _handle_to_real: dict[str, EvidenceItem] = field(default_factory=dict)
    _real_to_handle: dict[str, str] = field(default_factory=dict)
    _seq: int = 0

    def register(self, item: EvidenceItem) -> str:
        if item.evidence_id in self._real_to_handle:
            return self._real_to_handle[item.evidence_id]
        self._seq += 1
        handle = f"chunk://{self._seq}"
        self._handle_to_real[handle] = item
        self._real_to_handle[item.evidence_id] = handle
        return handle

    def resolve(self, handle: str) -> EvidenceItem:
        if handle not in self._handle_to_real:
            raise PolicyDeniedError(
                f"Unknown or unauthorized evidence handle '{handle}' (fail-closed).",
                rule_id="UNKNOWN_EVIDENCE_HANDLE",
            )
        return self._handle_to_real[handle]

    def served_handles(self) -> frozenset[str]:
        return frozenset(self._handle_to_real.keys())


def _cosine_similarity(a: Sequence[float], b: Sequence[float]) -> float:
    if len(a) != len(b) or not a:
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


class VectorSpaceProvenanceGate:
    """8-sample cosine probe blocking silent zero-recall after same-dimension embedding model swaps."""

    def __init__(
        self,
        *,
        pass_threshold: float = 0.95,
        fail_threshold: float = 0.70,
    ) -> None:
        self.pass_threshold = pass_threshold
        self.fail_threshold = fail_threshold

    def verify_probe(
        self,
        *,
        expected_vectors: Sequence[Sequence[float]],
        actual_vectors: Sequence[Sequence[float]],
    ) -> tuple[str, float]:
        if len(expected_vectors) != len(actual_vectors) or not expected_vectors:
            raise ValueError("Vector provenance probe requires non-empty equal-length sample sets")
        avg_cos = sum(
            _cosine_similarity(e, a) for e, a in zip(expected_vectors, actual_vectors, strict=True)
        ) / len(expected_vectors)
        if avg_cos < self.fail_threshold:
            raise PolicyDeniedError(
                f"Vector space provenance mismatch (avg cosine={avg_cos:.3f} < {self.fail_threshold}); refusing mount.",
                rule_id="VECTOR_SPACE_MISMATCH",
            )
        if avg_cos < self.pass_threshold:
            return "warn_drift", avg_cos
        return "pass", avg_cos


def _normalize_nfkc(text: str) -> str:
    return re.sub(r"\s+", " ", unicodedata.normalize("NFKC", text)).strip().lower()


class VerbatimCitationGate:
    """Deterministic post-LLM citation verifier stripping fabricated handles and checking verbatim quotes."""

    @staticmethod
    def verify_response(
        *,
        text: str,
        registry: ModelContextHandleRegistry,
        required_quotes: Sequence[str] = (),
    ) -> tuple[str, list[str]]:
        violations: list[str] = []
        served = registry.served_handles()

        def _check_handle(match: re.Match[str]) -> str:
            handle = match.group(1)
            if handle not in served:
                violations.append(f"Fabricated citation handle: {handle}")
                return "[UNVERIFIED_CITATION_STRIPPED]"
            return match.group(0)

        sanitized = _CITATION_HANDLE_RE.sub(_check_handle, text)

        if required_quotes:
            corpus = "\n".join(
                _normalize_nfkc(registry.resolve(h).verbatim_text) for h in sorted(served)
            )
            for quote in required_quotes:
                if _normalize_nfkc(quote) not in corpus:
                    violations.append(f"Unverified verbatim quote: {quote[:60]}")

        return sanitized, violations


EvidenceBackendFn = Callable[[str, Principal, int], Awaitable[list[EvidenceItem]]]


class MeowRagEvidenceConnector:
    """Zero-coupling adapter mounting external MeowRAG (or any RAG/Wiki MCP/REST) as evidence-only."""

    def __init__(
        self,
        *,
        backend_fn: EvidenceBackendFn,
        endpoint_url: str = "http://127.0.0.1:8000/v1/retrieve",
        read_only: bool = True,
    ) -> None:
        self._backend_fn = backend_fn
        self.endpoint_url = endpoint_url
        self.read_only = read_only
        self.session_rebuilds = 0

    async def retrieve_evidence(
        self,
        *,
        query: str,
        principal: Principal,
        top_k: int = 5,
    ) -> list[EvidenceItem]:
        """Enforce tenant + role ACL Pre-Filtering and return ONLY raw evidence (never opaque LLM answers)."""
        raw_items = await self._backend_fn(query, principal, top_k)
        principal_roles = set(principal.roles) | {"public"}
        # Defense-in-depth double check: tenant + ACL match (never leak cross-tenant rows)
        filtered = [
            item
            for item in raw_items
            if item.tenant_id == principal.tenant_id
            and bool(set(item.acl_roles) & principal_roles)
        ]
        return sorted(filtered, key=lambda x: x.score, reverse=True)[:top_k]


class MeowRagSearchTool:
    """Read-only ToolProtocol exposing MeowRAG evidence via opaque chunk:// handles."""

    def __init__(
        self,
        *,
        connector: MeowRagEvidenceConnector,
        registry: ModelContextHandleRegistry,
    ) -> None:
        self._connector = connector
        self._registry = registry
        self._spec = ToolSpec(
            name="kb_search_evidence",
            description="Search external MeowRAG/Wiki knowledge base and return raw verbatim evidence handles.",
            input_schema={
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "top_k": {"type": "integer"},
                },
                "required": ["query", "top_k"],
                "additionalProperties": False,
            },
            strict=True,
        )

    @property
    def spec(self) -> ToolSpec:
        return self._spec

    async def execute(
        self,
        *,
        arguments: dict[str, Any],
        principal: Principal,
        idempotency_key: str | None = None,
    ) -> ToolResultEnvelope:
        query = str(arguments["query"])
        top_k = max(1, min(20, int(arguments.get("top_k", 5))))
        items = await self._connector.retrieve_evidence(
            query=query, principal=principal, top_k=top_k
        )
        payload = [
            {
                "handle": self._registry.register(item),
                "locator": item.locator,
                "score": round(item.score, 4),
                "verbatim_text": item.verbatim_text,
            }
            for item in items
        ]
        return ToolResultEnvelope.success({"evidence": payload}, idempotency_key=idempotency_key)


class KnowledgeEvidenceCapability(BaseCapability):
    """Enforces VerbatimCitationGate over all model outputs referencing served evidence handles."""

    capability_id = "knowledge_evidence"
    runs_after = ("security_guardrails",)

    def __init__(self, *, registry: ModelContextHandleRegistry) -> None:
        self.registry = registry

    async def on_after_model_response(
        self,
        ctx: RunContext[Any],
        request: ModelRequest,
        response: ModelResponse,
    ) -> ModelResponse:
        del request
        sanitized, violations = VerbatimCitationGate.verify_response(
            text=response.message.content,
            registry=self.registry,
        )
        if violations:
            ctx.emit_event("citation_gate_violations", {"violations": violations})
            return response.model_copy(
                update={"message": response.message.model_copy(update={"content": sanitized})}
            )
        return response
