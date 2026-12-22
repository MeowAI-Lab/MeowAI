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
    serve_p.add_argument("pos_host", nargs="?", default=None)
    serve_p.add_argument("pos_port", nargs="?", type=int, default=None)
    serve_p.add_argument("--host", default=None)
    serve_p.add_argument("--port", type=int, default=None)
    serve_p.add_argument(
        "--sqlite-path",
        default=None,
        help="Disk SQLite WAL persistence path (default: $MEOWFLOW_SQLITE_PATH or .meowflow_state.db)",
    )

    mcp_p = sub.add_parser("mcp-stdio", help="Start FastMCP over Stdio (all logs strictly on stderr)")
    mcp_p.add_argument("--sqlite-path", default=None)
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
        from meowcore.config_base import assert_single_worker_for_sqlite
        from meowcore.http_ops import configure_runtime_logging

        from meowflow.config import FlowSettings
        from meowflow.transports import MeowFlowService, create_app

        configure_runtime_logging("MeowFlow", level=logging.INFO, stream=sys.stderr)
        settings = FlowSettings()
        host = str(args.host or args.pos_host or settings.host)
        port = int(args.port if args.port is not None else (args.pos_port if args.pos_port is not None else settings.port))
        db_path = args.sqlite_path or settings.sqlite_path or ".meowflow_state.db"
        # MeowFlowService currently opens SQLite WAL; keep single-worker guard active!
        assert_single_worker_for_sqlite(database_url=None, sqlite_path=db_path)
        svc = MeowFlowService(
            sqlite_path=db_path,
            environment=settings.environment,
            hmac_secret=settings.hmac_secret,
        )
        app = create_app(svc, environment=settings.environment)
        uvicorn.run(app, host=host, port=port)
        return 0

    if args.command == "mcp-stdio":
        from meowcore.config_base import assert_single_worker_for_sqlite
        from meowcore.http_ops import configure_runtime_logging

        # Stdio zero-stdout-pollution invariant: route all logging strictly to stderr!
        configure_runtime_logging("MeowFlow", level=logging.INFO, stream=sys.stderr, force=True)
        from meowflow.config import FlowSettings
        from meowflow.transports import MeowFlowService, build_mcp_server

        settings = FlowSettings()
        db_path = args.sqlite_path or settings.sqlite_path or ".meowflow_state.db"
        assert_single_worker_for_sqlite(database_url=None, sqlite_path=db_path)
        mcp = build_mcp_server(
            MeowFlowService(
                sqlite_path=db_path,
                environment=settings.environment,
                hmac_secret=settings.hmac_secret,
            ),
            allow_stdio_default=True,
        )
        mcp.run(transport="stdio")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
