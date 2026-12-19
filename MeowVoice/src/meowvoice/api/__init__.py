"""FastAPI and FastMCP entrypoints for MeowVoice."""

from meowvoice.api.app import create_app
from meowvoice.api.mcp_server import build_mcp_server

__all__ = ["build_mcp_server", "create_app"]
