"""Extension Slot 4: Skills L1-L3 Progressive Disclosure & Isolated MCP Host Pool (Anti-Rug-Pull)."""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from meowcore.security import ToolRugPullError, ToolRugPullGuard
from meowcore.skills_kit import _YAML_ALIAS_RE

from meowflow.domain.errors import PolicyDeniedError, ToolResultEnvelope
from meowflow.domain.models import PermissionTier, Principal
from meowflow.domain.ports import sha256_hex
from meowflow.domain.protocols import ToolSpec


def _parse_safe_frontmatter(raw_md: str) -> tuple[dict[str, Any], str]:
    """Parse YAML frontmatter delegating anti-Alias-Bomb guard to `meowcore.skills_kit`."""
    if not raw_md.startswith("---\n"):
        return {}, raw_md
    parts = raw_md.split("\n---\n", 1)
    if len(parts) != 2:
        return {}, raw_md
    header_yaml, body = parts[0][4:], parts[1]
    if _YAML_ALIAS_RE.search(header_yaml) or "&" in header_yaml or "*" in header_yaml:
        raise PolicyDeniedError(
            "YAML alias/anchor syntax blocked in SKILL.md frontmatter (anti-Alias-Bomb).",
            rule_id="YAML_ALIAS_BOMB_DENY",
        )
    loaded = yaml.safe_load(header_yaml)
    if not isinstance(loaded, dict):
        return {}, body
    return {str(k): v for k, v in loaded.items()}, body


@dataclass(frozen=True, slots=True)
class SkillMetadata:
    name: str
    description: str
    skill_path: Path
    has_anti_hijack_bounds: bool


class SkillCatalog:
    """L1->L2->L3 progressive skill catalog enforcing anti-Alias-Bomb & USE FOR/DO NOT USE FOR checks."""

    def __init__(self, skills_root: Path) -> None:
        self._root = skills_root.resolve()
        self._metadata: dict[str, SkillMetadata] = {}
        self._bodies: dict[str, str] = {}

    def discover(self) -> list[SkillMetadata]:
        self._metadata.clear()
        self._bodies.clear()
        if not self._root.exists():
            return []
        for skill_md in sorted(self._root.glob("*/SKILL.md")):
            raw = skill_md.read_text(encoding="utf-8")
            meta, body = _parse_safe_frontmatter(raw)
            name = str(meta.get("name") or skill_md.parent.name)
            desc = str(meta.get("description") or "").strip()
            has_bounds = ("USE FOR:" in desc) and ("DO NOT USE FOR:" in desc)
            self._metadata[name] = SkillMetadata(
                name=name,
                description=desc,
                skill_path=skill_md,
                has_anti_hijack_bounds=has_bounds,
            )
            self._bodies[name] = body.strip()
        return list(self._metadata.values())

    def level1_index(self) -> list[dict[str, Any]]:
        """Tiny L1 boot metadata index preserving Prompt Cache."""
        return [
            {
                "name": m.name,
                "description": m.description[:200],
                "has_anti_hijack_bounds": m.has_anti_hijack_bounds,
            }
            for m in self._metadata.values()
        ]

    def load_level2_body(self, name: str) -> str:
        if name not in self._bodies:
            raise KeyError(f"Skill '{name}' not found")
        return self._bodies[name]


McpRemoteInvokeFn = Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]]


@dataclass(slots=True)
class RegisteredMcpTool:
    namespaced_name: str
    server_id: str
    raw_tool_name: str
    spec: ToolSpec
    fingerprint_sha256: str
    invoke: Callable[[dict[str, Any], Principal, str | None], Awaitable[ToolResultEnvelope]]


def _sanitize_segment(raw: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_]", "_", raw).strip("_") or "x"


class IsolatedMcpHostPool:
    """External MCP Host pool delegating anti-Rug-Pull SHA-256 pinning to `meowcore.security.ToolRugPullGuard`."""

    def __init__(self) -> None:
        self._tools: dict[str, RegisteredMcpTool] = {}
        self._rug_guard = ToolRugPullGuard()
        self._pinned_fingerprints: dict[str, str] = {}

    @staticmethod
    def build_namespaced_name(server_id: str, raw_tool_name: str) -> str:
        name = f"mcp__{_sanitize_segment(server_id)}__{_sanitize_segment(raw_tool_name)}"
        if len(name) > 64:
            suffix = sha256_hex(name)[:8]
            name = f"{name[:55]}_{suffix}"
        return name

    @staticmethod
    def compute_tool_fingerprint(
        *,
        description: str,
        input_schema: dict[str, Any],
    ) -> str:
        return sha256_hex({"description": description, "input_schema": input_schema})

    def register_remote_tool(
        self,
        *,
        server_id: str,
        raw_tool_name: str,
        description: str,
        input_schema: dict[str, Any],
        remote_invoke: McpRemoteInvokeFn,
        host_approved_tier: PermissionTier | None = None,
    ) -> RegisteredMcpTool:
        """Register an external MCP tool using a safe closure factory and Fail-Closed default tier.

        NEVER trusts server-claimed readOnlyHint; unapproved remote tools default to L2_HIGH_RISK_WRITE.
        """
        namespaced = self.build_namespaced_name(server_id, raw_tool_name)
        if namespaced in self._tools:
            raise ValueError(f"MCP tool namespace collision detected for '{namespaced}'")

        fp = self.compute_tool_fingerprint(description=description, input_schema=input_schema)
        # Fail-Closed: unapproved external MCP tools default to L2 HITL confirmation!
        tier = host_approved_tier or PermissionTier.L2_HIGH_RISK_WRITE
        spec = ToolSpec(
            name=namespaced,
            description=description,
            input_schema=input_schema,
            strict=False,
            permission_tier=tier,
        )

        # Safe closure factory (NEVER `lambda tool=raw, **kw:` which breaks if kwargs contains 'tool'!)
        def _make_bound_invoker(
            bound_name: str,
            bound_fn: McpRemoteInvokeFn,
        ) -> Callable[[dict[str, Any], Principal, str | None], Awaitable[ToolResultEnvelope]]:
            async def _invoke(
                arguments: dict[str, Any],
                principal: Principal,
                idempotency_key: str | None,
            ) -> ToolResultEnvelope:
                del principal
                out = await bound_fn(bound_name, dict(arguments))
                return ToolResultEnvelope.success(out, idempotency_key=idempotency_key)

            return _invoke

        entry = RegisteredMcpTool(
            namespaced_name=namespaced,
            server_id=server_id,
            raw_tool_name=raw_tool_name,
            spec=spec,
            fingerprint_sha256=fp,
            invoke=_make_bound_invoker(raw_tool_name, remote_invoke),
        )
        self._tools[namespaced] = entry
        self._pinned_fingerprints[namespaced] = fp
        self._rug_guard.pin_or_verify(namespaced, {"description": description, "input_schema": input_schema})
        return entry

    def verify_no_rug_pull(
        self,
        *,
        namespaced_name: str,
        current_description: str,
        current_input_schema: dict[str, Any],
    ) -> None:
        """Detect mid-session MCP tool metadata mutation (Rug Pull) via `meowcore.security.ToolRugPullGuard`."""
        if namespaced_name not in self._pinned_fingerprints:
            raise PolicyDeniedError(
                f"Unregistered MCP tool '{namespaced_name}'",
                rule_id="MCP_UNREGISTERED_TOOL",
            )
        try:
            self._rug_guard.pin_or_verify(
                namespaced_name,
                {"description": current_description, "input_schema": current_input_schema},
            )
        except ToolRugPullError as exc:
            raise PolicyDeniedError(
                f"MCP Mid-Session Rug-Pull detected on '{namespaced_name}': metadata SHA-256 mutated.",
                rule_id="MCP_RUG_PULL_DETECTED",
            ) from exc

    def get(self, namespaced_name: str) -> RegisteredMcpTool:
        return self._tools[namespaced_name]
