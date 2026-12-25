"""Core abstract Protocols defining the 3-layer MeowFlow architecture boundaries."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, model_validator

from meowflow.domain.errors import ToolResultEnvelope
from meowflow.domain.models import (
    ApprovalResolution,
    Message,
    ModelResponse,
    PermissionTier,
    Principal,
)


def _validate_strict_schema_node(schema: dict[str, Any], depth: int = 0) -> None:
    """Enforce OpenAI/Anthropic Strict JSON Schema subset invariants."""
    if depth > 5:
        raise ValueError("Strict JSON Schema nesting depth cannot exceed 5 levels")
    node_type = schema.get("type")
    if node_type == "object":
        if schema.get("additionalProperties") is not False:
            raise ValueError("Strict JSON Schema object must set additionalProperties=False")
        props = schema.get("properties", {})
        required = set(schema.get("required", []))
        if not isinstance(props, dict):
            raise ValueError("Schema 'properties' must be a dict")
        missing = set(props.keys()) - required
        if missing:
            raise ValueError(
                f"Strict JSON Schema requires all object properties in 'required'; missing {sorted(missing)}"
            )
        for child in props.values():
            if isinstance(child, dict):
                _validate_strict_schema_node(child, depth + 1)
    elif node_type == "array":
        items = schema.get("items")
        if isinstance(items, dict):
            _validate_strict_schema_node(items, depth + 1)
    for variant_key in ("anyOf", "oneOf"):
        variants = schema.get(variant_key)
        if isinstance(variants, list):
            for variant in variants:
                if isinstance(variant, dict):
                    _validate_strict_schema_node(variant, depth + 1)


class ToolSpec(BaseModel):
    """Immutable declarative tool contract validated at registration time."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(min_length=1, max_length=64)
    description: str = Field(min_length=1)
    input_schema: dict[str, Any] = Field(
        default_factory=lambda: {
            "type": "object",
            "properties": {},
            "required": [],
            "additionalProperties": False,
        }
    )
    strict: bool = True
    permission_tier: PermissionTier = PermissionTier.L0_READ
    bypass_immune: bool = False
    idempotent: bool = True
    defer_loading: bool = False
    timeout_seconds: float = Field(default=30.0, gt=0.0)

    @model_validator(mode="after")
    def _validate_strict_schema(self) -> ToolSpec:
        if self.strict:
            _validate_strict_schema_node(self.input_schema)
        return self


@runtime_checkable
class LLMProviderProtocol(Protocol):
    """Provider-agnostic async LLM contract (underlying SDK must run with max_retries=0)."""

    @property
    def provider_name(self) -> str: ...

    async def count_input_tokens(
        self,
        *,
        model: str,
        messages: Sequence[Message],
        tools: Sequence[ToolSpec] = (),
    ) -> int: ...

    async def generate(
        self,
        *,
        model: str,
        messages: Sequence[Message],
        tools: Sequence[ToolSpec] = (),
        allowed_tools: Sequence[str] | None = None,
        tool_choice: str = "auto",
        max_tokens: int = 1024,
        temperature: float | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> ModelResponse: ...


@runtime_checkable
class ToolProtocol(Protocol):
    """Single atomic tool executable only through the middle-layer CapabilityBus."""

    @property
    def spec(self) -> ToolSpec: ...

    async def execute(
        self,
        *,
        arguments: dict[str, Any],
        principal: Principal,
        idempotency_key: str | None = None,
    ) -> ToolResultEnvelope: ...


@runtime_checkable
class DurableRuntimeProtocol(Protocol):
    """Outer durable execution engine port (SQLite+Journal / DBOS-PG / Temporal)."""

    async def save_checkpoint(
        self,
        *,
        thread_id: str,
        checkpoint_id: str,
        step: int,
        state: dict[str, Any],
        parent_checkpoint_id: str | None = None,
    ) -> None: ...

    async def load_latest_checkpoint(
        self,
        *,
        thread_id: str,
    ) -> dict[str, Any] | None: ...

    async def copy_thread(
        self,
        *,
        source_thread_id: str,
        target_thread_id: str,
        up_to_checkpoint_id: str | None = None,
    ) -> str: ...


@runtime_checkable
class CapabilityProtocol(Protocol):
    """Middle-layer pluggable Harness capability with declarative topological ordering."""

    @property
    def capability_id(self) -> str: ...

    @property
    def runs_before(self) -> tuple[str, ...]: ...

    @property
    def runs_after(self) -> tuple[str, ...]: ...


@runtime_checkable
class WorkspaceFilesystemProtocol(Protocol):
    """Bottom-layer controlled virtual filesystem interface."""

    async def ls(self, path: str = ".") -> list[str]: ...

    async def read_file(
        self,
        path: str,
        *,
        offset_line: int = 1,
        limit_lines: int = 200,
    ) -> str: ...

    async def write_file(
        self,
        path: str,
        content: str,
        *,
        expected_mtime_ms: int | None = None,
    ) -> dict[str, Any]: ...

    async def edit_file(
        self,
        path: str,
        old_text: str,
        new_text: str,
        *,
        expected_mtime_ms: int | None = None,
    ) -> dict[str, Any]: ...

    async def delete(self, path: str) -> bool: ...

    async def glob(self, pattern: str) -> list[str]: ...

    async def grep(self, pattern: str, *, path: str = ".") -> list[dict[str, Any]]: ...


@runtime_checkable
class SandboxRuntimeProtocol(Protocol):
    """Bottom-layer zero-secret compute sandbox port (OpenEnv 4 primitives + argv exec)."""

    @property
    def backend_name(self) -> str: ...

    async def reset(self) -> dict[str, Any]: ...

    async def step(self, action: dict[str, Any]) -> dict[str, Any]: ...

    async def state(self) -> dict[str, Any]: ...

    async def close(self) -> None: ...

    async def exec_shell(
        self,
        argv: Sequence[str],
        *,
        cwd: str = ".",
        timeout_seconds: float = 30.0,
    ) -> dict[str, Any]: ...

    async def export_artifact(self, path: str) -> bytes: ...


class OptimisticVersionedRecord(BaseModel):
    """Domain-neutral entity contract supporting optimistic concurrency (`expected_version`)."""

    model_config = ConfigDict(extra="forbid")

    entity_id: str
    version: int = Field(default=1, ge=1)
    payload: dict[str, Any] = Field(default_factory=dict)


def check_optimistic_version(
    *,
    record: OptimisticVersionedRecord,
    expected_version: int,
) -> ToolResultEnvelope | None:
    """Return structured `CONFLICT` ToolResultEnvelope if entity version drifted; None if safe."""
    if record.version != expected_version:
        return ToolResultEnvelope.failure(
            error_code="CONFLICT",
            hint=(
                f"Optimistic lock mismatch on entity '{record.entity_id}': "
                f"expected_version={expected_version}, current_version={record.version}. "
                "Re-read latest entity state before retrying mutation."
            ),
            data={"entity_id": record.entity_id, "current_version": record.version},
        )
    return None


@runtime_checkable
class ApprovalBrokerProtocol(Protocol):
    """Durable HITL approval broker interface."""

    async def request_approval(
        self,
        *,
        run_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        action_digest: str,
        principal: Principal,
    ) -> str: ...

    async def resolve_approval(
        self,
        *,
        ticket_id: str,
        resolution: ApprovalResolution,
    ) -> ApprovalResolution: ...
