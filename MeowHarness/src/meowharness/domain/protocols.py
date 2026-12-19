"""Core zero-framework Protocols for MeowHarness (Strict ToolSpec, LLM, Tool, Workspace, Sandbox, Verifier)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, model_validator

from meowharness.domain.errors import ToolResultEnvelope
from meowharness.domain.models import (
    Message,
    ModelResponse,
    PermissionTier,
    Principal,
    VerifierStatus,
)


def _check_strict_schema(schema: dict[str, Any], depth: int = 0) -> None:
    if depth > 5:
        raise ValueError("Strict JSON Schema nesting depth cannot exceed 5")
    if schema.get("type") == "object":
        if schema.get("additionalProperties") is not False:
            raise ValueError("Strict JSON Schema object must set additionalProperties=False")
        props = schema.get("properties", {})
        req = set(schema.get("required", []))
        missing = set(props.keys()) - req
        if missing:
            raise ValueError(f"Strict JSON Schema missing required keys: {sorted(missing)}")
        for child in props.values():
            if isinstance(child, dict):
                _check_strict_schema(child, depth + 1)


class ToolSpec(BaseModel):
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
    mutates_workspace: bool = False
    timeout_seconds: float = Field(default=30.0, gt=0.0)

    @model_validator(mode="after")
    def _validate(self) -> ToolSpec:
        if self.strict:
            _check_strict_schema(self.input_schema)
        return self


class VerifierResult(BaseModel):
    """Structured external ground-truth Verifier verdict (Linter = Prompt 3-part feedback)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: VerifierStatus
    passed: bool
    summary: str
    feedback_prompt: str = ""
    evidence: dict[str, Any] = Field(default_factory=dict)


@runtime_checkable
class LLMProviderProtocol(Protocol):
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
class WorkspaceFilesystemProtocol(Protocol):
    async def ls(self, path: str = ".") -> list[str]: ...
    async def read_file(self, path: str, *, offset_line: int = 1, limit_lines: int = 200) -> str: ...
    async def write_file(
        self, path: str, content: str, *, expected_mtime_ms: int | None = None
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
    @property
    def backend_name(self) -> str: ...
    async def reset(self) -> dict[str, Any]: ...
    async def step(self, action: dict[str, Any]) -> dict[str, Any]: ...
    async def state(self) -> dict[str, Any]: ...
    async def close(self) -> None: ...
    async def exec_shell(
        self, argv: Sequence[str], *, cwd: str = ".", timeout_seconds: float = 30.0
    ) -> dict[str, Any]: ...


@runtime_checkable
class VerifierProtocol(Protocol):
    async def verify(
        self,
        *,
        workspace_mutated: bool,
        messages: Sequence[Message],
        context: dict[str, Any],
    ) -> VerifierResult: ...


ExecutionSurface = Literal["tool", "ptc", "subagent", "skill", "browser"]
