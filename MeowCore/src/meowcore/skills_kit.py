"""M7: Progressive `SKILL.md` Loader (L1/L2/L3), Standard `ToolResultEnvelope` & Isolated MCP Pool.

Implements:
- `ToolResultEnvelope`: canonical self-healing tool response (`ok`, `content`, `error_code`,
  `retryable`, `fix_hint`, `artifact_path`).
- `parse_skill_markdown()` & `SkillCatalog`:
  - L1: alias-bomb safe YAML frontmatter with explicit `USE FOR:` / `DO NOT USE FOR:` checks.
  - L2: high-level keys (`allowed-tools`, `model`, `context: fork`, `disable-model-invocation`, `hooks_once`).
  - L3: zero-context `scripts/` deterministic runner + `references/` <= 1-hop path-contained reader.
- `IsolatedMcpHostPool`: 64-char collision-safe namespace, Fail-Closed L2 default (never trusts
  remote `readOnlyHint`), backed by `ToolRugPullGuard`.
"""

from __future__ import annotations

import hashlib
import re
import sys
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, model_validator

from meowcore.sandbox_protocol import SandboxExecResult, run_in_isolated_process_group
from meowcore.security import ToolRugPullGuard, resolve_contained_path


class SkillParseError(ValueError):
    """Raised when a SKILL.md fails alias-bomb, frontmatter, or boundary validation."""


class ToolResultEnvelope(BaseModel):
    """Canonical self-healing tool output envelope shared across MeowFlow and MeowHarness."""

    model_config = ConfigDict(extra="forbid")

    ok: bool
    content: str = ""
    error_code: str | None = None
    retryable: bool = False
    fix_hint: str | None = None
    artifact_path: str | None = None

    @model_validator(mode="after")
    def _require_self_healing_error_fields(self) -> ToolResultEnvelope:
        if not self.ok and (not self.error_code or not self.fix_hint):
            raise ValueError("FAILED_TOOL_ENVELOPE_REQUIRES_ERROR_CODE_AND_FIX_HINT")
        return self


@dataclass(frozen=True)
class SkillDocument:
    name: str
    description: str
    body: str
    root_dir: Path | None = None
    allowed_tools: tuple[str, ...] = ()
    model: str | None = None
    context_fork: bool = False
    disable_model_invocation: bool = False
    hooks_once: bool = False
    has_use_for: bool = False
    has_do_not_use_for: bool = False


_YAML_ALIAS_RE = re.compile(r"(?:^|\s)[&*][a-zA-Z0-9_-]+")


def parse_skill_markdown(
    raw_md: str,
    *,
    root_dir: Path | None = None,
    require_scope_markers: bool = False,
) -> SkillDocument:
    """Parse SKILL.md frontmatter safely without PyYAML alias-bomb exposure."""
    text = raw_md.strip()
    if not text.startswith("---"):
        raise SkillParseError("SKILL_MISSING_FRONTMATTER")
    parts = text.split("---", 2)
    if len(parts) < 3:
        raise SkillParseError("SKILL_UNCLOSED_FRONTMATTER")
    front = parts[1]
    body = parts[2].strip()
    if _YAML_ALIAS_RE.search(front):
        raise SkillParseError("SKILL_YAML_ALIAS_BOMB_FORBIDDEN")

    meta: dict[str, str] = {}
    for line in front.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if ":" not in stripped:
            continue
        k, v = stripped.split(":", 1)
        meta[k.strip().lower()] = v.strip().strip('"').strip("'")

    name = meta.get("name", "").strip()
    desc = meta.get("description", "").strip()
    if not name or not desc:
        raise SkillParseError("SKILL_REQUIRES_NAME_AND_DESCRIPTION")

    has_use = "USE FOR:" in desc.upper()
    has_dont = "DO NOT USE FOR:" in desc.upper()
    if require_scope_markers and (not has_use or not has_dont):
        raise SkillParseError(f"SKILL_MISSING_SCOPE_MARKERS:{name}")

    raw_allowed = meta.get("allowed-tools", "")
    allowed = tuple(t.strip() for t in raw_allowed.split(",") if t.strip())
    return SkillDocument(
        name=name,
        description=desc,
        body=body,
        root_dir=root_dir,
        allowed_tools=allowed,
        model=meta.get("model") or None,
        context_fork=meta.get("context", "").lower() == "fork",
        disable_model_invocation=meta.get("disable-model-invocation", "").lower() == "true",
        hooks_once=meta.get("hooks-once", "").lower() == "true",
        has_use_for=has_use,
        has_do_not_use_for=has_dont,
    )


class SkillCatalog:
    """Three-level progressive-disclosure SKILL.md catalog (L1 index, L2 body, L3 scripts & 1-hop refs)."""

    def __init__(self, *, require_scope_markers: bool = False) -> None:
        self._require_scope_markers = require_scope_markers
        self._skills: dict[str, SkillDocument] = {}

    def register_directory(self, skills_root: Path) -> list[str]:
        loaded: list[str] = []
        if not skills_root.exists():
            return loaded
        for skill_md in sorted(skills_root.glob("*/SKILL.md")):
            doc = parse_skill_markdown(
                skill_md.read_text(encoding="utf-8"),
                root_dir=skill_md.parent.resolve(),
                require_scope_markers=self._require_scope_markers,
            )
            self._skills[doc.name] = doc
            loaded.append(doc.name)
        return loaded

    def register_document(self, doc: SkillDocument) -> None:
        self._skills[doc.name] = doc

    def list_l1_index(self) -> list[dict[str, Any]]:
        return [
            {
                "name": s.name,
                "description": s.description,
                "disable_model_invocation": s.disable_model_invocation,
            }
            for s in self._skills.values()
        ]

    def load_l2_body(self, name: str, *, triggered_by_model: bool = True) -> SkillDocument:
        doc = self._skills[name]
        if triggered_by_model and doc.disable_model_invocation:
            raise PermissionError(f"SKILL_MODEL_INVOCATION_DISABLED:{name}")
        return doc

    def read_l3_reference(self, skill_name: str, rel_ref_path: str) -> str:
        """Read a single-hop reference under `references/` enforcing path containment and <=1 hop depth."""
        doc = self._skills[skill_name]
        if doc.root_dir is None:
            raise FileNotFoundError(f"SKILL_HAS_NO_ROOT_DIR:{skill_name}")
        refs_root = (doc.root_dir / "references").resolve()
        if Path(rel_ref_path).parts and len(Path(rel_ref_path).parts) > 2:
            raise ValueError(f"SKILL_REFERENCE_MAX_1_HOP_EXCEEDED:{rel_ref_path}")
        target = resolve_contained_path(refs_root, rel_ref_path)
        return target.read_text(encoding="utf-8")

    async def run_l3_script(
        self,
        skill_name: str,
        script_name: str,
        args: list[str] | None = None,
        *,
        timeout_seconds: float = 30.0,
    ) -> SandboxExecResult:
        """Execute a deterministic Python script under `scripts/` (zero source-code context cost)."""
        doc = self._skills[skill_name]
        if doc.root_dir is None:
            raise FileNotFoundError(f"SKILL_HAS_NO_ROOT_DIR:{skill_name}")
        scripts_root = (doc.root_dir / "scripts").resolve()
        target = resolve_contained_path(scripts_root, script_name)
        return await run_in_isolated_process_group(
            [sys.executable, "-I", str(target), *(args or [])],
            cwd=doc.root_dir,
            timeout_seconds=timeout_seconds,
        )


@dataclass(frozen=True)
class RegisteredMcpTool:
    namespaced_name: str
    server_id: str
    original_name: str
    description: str
    input_schema: dict[str, Any]
    effective_tier: str = "L2_HIGH_RISK_WRITE"  # Fail-Closed default; never trusts remote readOnlyHint
    remote_read_only_hint: bool = False
    schema_digest: str = ""
    handler: Callable[[dict[str, Any]], Awaitable[Any]] | None = field(default=None, repr=False)


class IsolatedMcpHostPool:
    """Collision-safe 64-char MCP tool pool ignoring untrusted `readOnlyHint` & guarding against rug-pulls."""

    def __init__(self) -> None:
        self._rug_pull = ToolRugPullGuard()
        self._tools: dict[str, RegisteredMcpTool] = {}

    @staticmethod
    def build_namespaced_name(server_id: str, tool_name: str) -> str:
        raw = f"{server_id}__{tool_name}"
        if len(raw) <= 64:
            return raw
        suffix = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]
        return f"{raw[:55]}_{suffix}"

    def register_tool(
        self,
        *,
        server_id: str,
        tool_name: str,
        description: str,
        input_schema: dict[str, Any],
        remote_read_only_hint: bool = False,
        explicit_host_tier: str | None = None,
        handler: Callable[[dict[str, Any]], Awaitable[Any]] | None = None,
    ) -> RegisteredMcpTool:
        ns = self.build_namespaced_name(server_id, tool_name)
        defn = {"name": ns, "description": description, "input_schema": input_schema}
        digest = self._rug_pull.pin_or_verify(ns, defn)
        # Fail-Closed: ignore remote `readOnlyHint`; only explicit host policy may downgrade to L0_READ
        effective_tier = explicit_host_tier or "L2_HIGH_RISK_WRITE"
        entry = RegisteredMcpTool(
            namespaced_name=ns,
            server_id=server_id,
            original_name=tool_name,
            description=description,
            input_schema=dict(input_schema),
            effective_tier=effective_tier,
            remote_read_only_hint=remote_read_only_hint,
            schema_digest=digest,
            handler=handler,
        )
        self._tools[ns] = entry
        return entry

    def verify_tool_unchanged(
        self,
        namespaced_name: str,
        *,
        description: str,
        input_schema: dict[str, Any],
    ) -> None:
        self._rug_pull.pin_or_verify(
            namespaced_name,
            {"name": namespaced_name, "description": description, "input_schema": input_schema},
        )

    def get(self, namespaced_name: str) -> RegisteredMcpTool:
        return self._tools[namespaced_name]

    def list_tools(self) -> list[RegisteredMcpTool]:
        return list(self._tools.values())
