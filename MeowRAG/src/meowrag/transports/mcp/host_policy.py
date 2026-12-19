"""External MCP Host Security Policy Enforcer (Anti-Rug-Pull & Zero-Trust Remote Tool Guard).

Used whenever MeowRAG itself acts as an MCP Host connecting to external enterprise
MCP servers (e.g. ERP / CRM / BMS):
1. Server allowlist only (`allowed_servers`).
2. Default execution policy is `confirm` — NEVER blindly trust remote `readOnlyHint`!
3. Tool description data fencing preventing prompt injection via remote tool docstrings.
4. SHA-256 tool schema fingerprint check blocking silent Rug-Pull tampering.
5. Normalized tool-name collision detection & 64-character length cap.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Literal

from meowrag.domain.errors import MeowRAGError
from meowrag.security.approval import canonicalize_jcs


class MCPHostPolicyError(MeowRAGError):
    code = "MCP_HOST_POLICY_VIOLATION"

    def __init__(self, message: str) -> None:
        super().__init__(
            message,
            safe_public_message="External MCP tool blocked by host security policy.",
        )


def compute_tool_schema_sha256(name: str, description: str, input_schema: dict[str, Any]) -> str:
    """Deterministic SHA-256 fingerprint over a remote MCP tool's contract (anti-Rug-Pull)."""
    canonical = canonicalize_jcs(
        {
            "name": name,
            "description": description,
            "input_schema": input_schema,
        }
    )
    return hashlib.sha256(canonical).hexdigest()


def normalize_remote_tool_name(server_name: str, tool_name: str, *, max_length: int = 64) -> str:
    """Normalize namespaced remote tool name and enforce <= 64 char length cap."""
    raw = f"{server_name}__{tool_name}"
    normalized = re.sub(r"[^a-zA-Z0-9_-]", "_", raw).lower()
    if len(normalized) > max_length:
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]
        normalized = f"{normalized[: max_length - 9]}_{digest}"
    return normalized


@dataclass(frozen=True, slots=True)
class PinnedRemoteTool:
    schema_sha256: str
    action: Literal["allow", "confirm", "deny"] = "confirm"


@dataclass
class MCPHostPolicy:
    default_action: Literal["confirm", "deny"] = "confirm"
    max_tool_name_length: int = 64
    allowed_servers: dict[str, dict[str, PinnedRemoteTool]] = field(default_factory=dict)

    def evaluate_remote_tools(
        self,
        server_name: str,
        remote_tools: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Verify allowlist, SHA-256 anti-Rug-Pull fingerprints, collisions, and fence descriptions."""
        if server_name not in self.allowed_servers:
            raise MCPHostPolicyError(f"External MCP server {server_name!r} is not in allowlist.")

        pinned_map = self.allowed_servers[server_name]
        seen_normalized: dict[str, str] = {}
        approved: list[dict[str, Any]] = []

        for tool in remote_tools:
            name = str(tool["name"])
            desc = str(tool.get("description", ""))
            schema = dict(tool.get("input_schema", {}))

            norm_name = normalize_remote_tool_name(
                server_name, name, max_length=self.max_tool_name_length
            )
            if norm_name in seen_normalized:
                raise MCPHostPolicyError(
                    f"Normalized tool name collision: {name!r} collides with {seen_normalized[norm_name]!r}."
                )
            seen_normalized[norm_name] = name

            actual_sha = compute_tool_schema_sha256(name, desc, schema)
            pinned = pinned_map.get(name)
            if pinned is not None:
                if actual_sha != pinned.schema_sha256:
                    raise MCPHostPolicyError(
                        f"Rug-Pull detected on '{server_name}.{name}': "
                        f"expected sha256={pinned.schema_sha256[:12]}, got {actual_sha[:12]}."
                    )
                action = pinned.action
            else:
                # Never trust remote readOnlyHint; unpinned tools require explicit confirmation or denial.
                action = self.default_action

            if action == "deny":
                continue

            fenced_desc = (
                f'<remote_mcp_tool_description server="{server_name}" tool="{name}">\n'
                f"{desc}\n"
                f"</remote_mcp_tool_description>"
            )
            approved.append(
                {
                    "normalized_name": norm_name,
                    "original_name": name,
                    "server_name": server_name,
                    "description": fenced_desc,
                    "input_schema": schema,
                    "schema_sha256": actual_sha,
                    "execution_policy": action,
                }
            )
        return approved
