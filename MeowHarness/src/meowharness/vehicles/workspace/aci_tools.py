"""Built-in Native ACI ToolProtocol Suite (Read/Edit/ApplyPatch/Glob/Grep/Shell/TodoWrite)."""

from __future__ import annotations

import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from meowharness.domain.errors import ToolResultEnvelope
from meowharness.domain.models import PermissionTier, Principal
from meowharness.domain.protocols import SandboxRuntimeProtocol, ToolProtocol, ToolSpec
from meowharness.vehicles.workspace.fs_and_repomap import LocalWorkspaceFS, ModelAwareEditRouter


class ReadFileTool:
    def __init__(self, fs: LocalWorkspaceFS) -> None:
        self._fs = fs
        self.spec = ToolSpec(
            name="read_file",
            description="Read lines from a workspace file with mtime tracking for Read-before-Write.",
            input_schema={
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "offset_line": {"type": "integer", "minimum": 1},
                    "limit_lines": {"type": "integer", "minimum": 1, "maximum": 500},
                },
                "required": ["path"],
                "additionalProperties": False,
            },
            strict=False,
            permission_tier=PermissionTier.L0_READ,
            mutates_workspace=False,
        )

    async def execute(
        self,
        *,
        arguments: dict[str, Any],
        principal: Principal,
        idempotency_key: str | None = None,
    ) -> ToolResultEnvelope:
        del principal
        content = await self._fs.read_file(
            str(arguments["path"]),
            offset_line=int(arguments.get("offset_line", 1)),
            limit_lines=int(arguments.get("limit_lines", 200)),
        )
        return ToolResultEnvelope.success({"content": content}, idempotency_key=idempotency_key)


class EditFileTool:
    def __init__(self, fs: LocalWorkspaceFS) -> None:
        self._fs = fs
        self.spec = ToolSpec(
            name="edit_file",
            description="Apply a unique search-and-replace edit to an already-read workspace file.",
            input_schema={
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "old_text": {"type": "string"},
                    "new_text": {"type": "string"},
                },
                "required": ["path", "old_text", "new_text"],
                "additionalProperties": False,
            },
            strict=True,
            permission_tier=PermissionTier.L1_REVERSIBLE_WRITE,
            mutates_workspace=True,
        )

    async def execute(
        self,
        *,
        arguments: dict[str, Any],
        principal: Principal,
        idempotency_key: str | None = None,
    ) -> ToolResultEnvelope:
        del principal
        out = await self._fs.edit_file(
            str(arguments["path"]),
            str(arguments["old_text"]),
            str(arguments["new_text"]),
        )
        return ToolResultEnvelope.success(out, idempotency_key=idempotency_key)


class ApplyPatchTool:
    def __init__(self, fs: LocalWorkspaceFS) -> None:
        self._fs = fs
        self.spec = ToolSpec(
            name="apply_patch",
            description="Apply a Unified Diff patch to an already-read workspace file.",
            input_schema={
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "unified_diff": {"type": "string"},
                },
                "required": ["path", "unified_diff"],
                "additionalProperties": False,
            },
            strict=True,
            permission_tier=PermissionTier.L1_REVERSIBLE_WRITE,
            mutates_workspace=True,
        )

    async def execute(
        self,
        *,
        arguments: dict[str, Any],
        principal: Principal,
        idempotency_key: str | None = None,
    ) -> ToolResultEnvelope:
        del principal
        out = await self._fs.apply_patch(str(arguments["path"]), str(arguments["unified_diff"]))
        return ToolResultEnvelope.success(out, idempotency_key=idempotency_key)


class GlobTool:
    def __init__(self, fs: LocalWorkspaceFS) -> None:
        self._fs = fs
        self.spec = ToolSpec(
            name="glob_files",
            description="List files matching a glob pattern inside the workspace.",
            input_schema={
                "type": "object",
                "properties": {"pattern": {"type": "string"}},
                "required": ["pattern"],
                "additionalProperties": False,
            },
            strict=True,
            permission_tier=PermissionTier.L0_READ,
            mutates_workspace=False,
        )

    async def execute(
        self,
        *,
        arguments: dict[str, Any],
        principal: Principal,
        idempotency_key: str | None = None,
    ) -> ToolResultEnvelope:
        del principal
        files = await self._fs.glob(str(arguments["pattern"]))
        return ToolResultEnvelope.success({"files": files}, idempotency_key=idempotency_key)


class GrepTool:
    def __init__(self, fs: LocalWorkspaceFS) -> None:
        self._fs = fs
        self.spec = ToolSpec(
            name="grep_search",
            description="Search workspace files using ripgrep (`rg`) or safe regex fallback.",
            input_schema={
                "type": "object",
                "properties": {
                    "pattern": {"type": "string"},
                    "path": {"type": "string"},
                },
                "required": ["pattern"],
                "additionalProperties": False,
            },
            strict=False,
            permission_tier=PermissionTier.L0_READ,
            mutates_workspace=False,
        )

    async def execute(
        self,
        *,
        arguments: dict[str, Any],
        principal: Principal,
        idempotency_key: str | None = None,
    ) -> ToolResultEnvelope:
        del principal
        hits = await self._fs.rg_search(str(arguments["pattern"]), path=str(arguments.get("path", ".")))
        return ToolResultEnvelope.success({"hits": hits}, idempotency_key=idempotency_key)


class ShellExecTool:
    def __init__(self, sandbox: SandboxRuntimeProtocol) -> None:
        self._sandbox = sandbox
        self.spec = ToolSpec(
            name="run_shell",
            description="Execute a governed command inside the isolated compute sandbox.",
            input_schema={
                "type": "object",
                "properties": {
                    "command": {"type": "string"},
                    "cwd": {"type": "string"},
                },
                "required": ["command"],
                "additionalProperties": False,
            },
            strict=False,
            permission_tier=PermissionTier.L2_HIGH_RISK_WRITE,
            mutates_workspace=True,
        )

    async def execute(
        self,
        *,
        arguments: dict[str, Any],
        principal: Principal,
        idempotency_key: str | None = None,
    ) -> ToolResultEnvelope:
        del principal
        argv = shlex.split(str(arguments["command"]))
        out = await self._sandbox.exec_shell(argv, cwd=str(arguments.get("cwd", ".")))
        ok = int(out.get("exit_code", 1)) == 0
        if not ok:
            return ToolResultEnvelope.failure(
                error_code="SHELL_NONZERO_EXIT",
                hint=f"Command exited with code {out.get('exit_code')}: {str(out.get('stderr', ''))[:200]}",
                data=out,
                idempotency_key=idempotency_key,
            )
        return ToolResultEnvelope.success(out, idempotency_key=idempotency_key)


@dataclass(slots=True)
class TodoItem:
    id: str
    content: str
    status: str = "pending"


@dataclass(slots=True)
class TodoWriteTool:
    """Externalizes working plan/checklist out of context window to survive compaction."""

    todos: list[TodoItem] = field(default_factory=list)
    spec: ToolSpec = field(
        default_factory=lambda: ToolSpec(
            name="todo_write",
            description="Persist and update the structured task checklist (prevents mid-run goal drift).",
            input_schema={
                "type": "object",
                "properties": {
                    "items": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": {"type": "string"},
                                "content": {"type": "string"},
                                "status": {"type": "string", "enum": ["pending", "in_progress", "completed"]},
                            },
                            "required": ["id", "content", "status"],
                            "additionalProperties": False,
                        },
                    }
                },
                "required": ["items"],
                "additionalProperties": False,
            },
            strict=True,
            permission_tier=PermissionTier.L0_READ,
            mutates_workspace=False,
        )
    )

    def render_recap(self) -> str:
        if not self.todos:
            return ""
        lines = [f"- [{it.status}] {it.id}: {it.content}" for it in self.todos]
        return "<todo_recap>\n" + "\n".join(lines) + "\n</todo_recap>"

    async def execute(
        self,
        *,
        arguments: dict[str, Any],
        principal: Principal,
        idempotency_key: str | None = None,
    ) -> ToolResultEnvelope:
        del principal
        raw_items = arguments.get("items") or []
        self.todos = [
            TodoItem(id=str(x["id"]), content=str(x["content"]), status=str(x["status"]))
            for x in raw_items
            if isinstance(x, dict)
        ]
        return ToolResultEnvelope.success(
            {"count": len(self.todos), "recap": self.render_recap()},
            idempotency_key=idempotency_key,
        )


def build_builtin_aci_tools(
    workspace_root: Path,
    *,
    model_name: str = "claude-sonnet",
    sandbox: SandboxRuntimeProtocol | None = None,
) -> tuple[ToolProtocol, ...]:
    """Build full native ACI toolset respecting ModelAwareEditRouter mutual exclusion."""
    fs = LocalWorkspaceFS(workspace_root)
    edit_choice = ModelAwareEditRouter.select_edit_tool(model_name)
    edit_tool: ToolProtocol = ApplyPatchTool(fs) if edit_choice == "apply_patch" else EditFileTool(fs)
    tools: list[ToolProtocol] = [
        ReadFileTool(fs),
        edit_tool,
        GlobTool(fs),
        GrepTool(fs),
        TodoWriteTool(),
    ]
    if sandbox is not None:
        tools.append(ShellExecTool(sandbox))
    ModelAwareEditRouter.assert_mutually_exclusive({t.spec.name for t in tools})
    return tuple(tools)
