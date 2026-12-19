"""Multi-surface thin adapters: REST+SSE/AG-UI, ACP, FastMCP & Optional Browser/Vision slot."""

from __future__ import annotations

from meowharness.surfaces.app import DnsRebindingGuardMiddleware, create_app
from meowharness.surfaces.browser_slot import (
    DualCdpDomainGuard,
    crop_absolute_pixel_box,
    is_real_browser_success,
    truncate_ax_tree_80_20,
)
from meowharness.surfaces.mcp_server import build_mcp_server
from meowharness.surfaces.rest_sse import build_rest_router
from meowharness.surfaces.service import MeowHarnessService, OAuthConfig, RunView, SessionView

__all__ = [
    "DnsRebindingGuardMiddleware",
    "DualCdpDomainGuard",
    "MeowHarnessService",
    "OAuthConfig",
    "RunView",
    "SessionView",
    "build_mcp_server",
    "build_rest_router",
    "create_app",
    "crop_absolute_pixel_box",
    "is_real_browser_success",
    "truncate_ax_tree_80_20",
]
