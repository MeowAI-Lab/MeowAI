"""MeowFlow CLI: info, unified REST+MCP HTTP server & pure-stderr MCP Stdio."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections.abc import Sequence

from meowflow import __version__


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="meowflow",
        description="MeowFlow: Enterprise Orchestration + Pluggable Harness Service Template",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("info", help="Print MeowFlow architecture info")

    serve_p = sub.add_parser("serve", help="Start unified REST+SSE/AG-UI + FastMCP HTTP server")
    serve_p.add_argument("host", nargs="?", default="127.0.0.1")
    serve_p.add_argument("port", nargs="?", type=int, default=8010)

    sub.add_parser("mcp-stdio", help="Start FastMCP over Stdio (all logs strictly on stderr)")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "info":
        summary = {
            "name": "MeowFlow",
            "version": __version__,
            "mode": "pure_template",
            "layers": {
                "outer": "Deterministic State Graph + 3-Tier Durable Runtime (SQLite+Journal / DBOS-PG / Temporal)",
                "middle": "Topological CapabilityBus (Compaction / Exact USD Budget / OPA+Receipts / FIDES+PII / OTel / Gateway)",
                "bottom": "Optional Unified Workspace / 5-Tier Zero-Secret Sandbox",
            },
        }
        sys.stdout.write(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
        return 0

    if args.command == "serve":
        import uvicorn

        from meowflow.transports import MeowFlowService, create_app

        app = create_app(MeowFlowService())
        uvicorn.run(app, host=str(args.host), port=int(args.port))
        return 0

    if args.command == "mcp-stdio":
        # Stdio zero-stdout-pollution invariant: route all logging strictly to stderr!
        logging.basicConfig(stream=sys.stderr, level=logging.INFO)
        from meowflow.transports import MeowFlowService, build_mcp_server

        mcp = build_mcp_server(MeowFlowService())
        mcp.run(transport="stdio")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
