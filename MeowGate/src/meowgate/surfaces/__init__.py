"""Multi-protocol surfaces: Python Native Sidecar SDK, REST/SSE/JSONL, A2A & Stateless MCP."""

from meowgate.surfaces.app import create_app
from meowgate.surfaces.mcp_server import create_stateless_mcp_server
from meowgate.surfaces.sidecar_sdk import (
    MeowGateSidecar,
    ThreeTierKillSwitch,
    build_default_sidecar,
    is_sticky_canary_tenant,
    run_readonly_shadow_traffic,
)

__all__ = [
    "MeowGateSidecar",
    "ThreeTierKillSwitch",
    "build_default_sidecar",
    "create_app",
    "create_stateless_mcp_server",
    "is_sticky_canary_tenant",
    "run_readonly_shadow_traffic",
]
