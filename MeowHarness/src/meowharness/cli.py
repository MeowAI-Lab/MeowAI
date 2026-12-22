"""MeowHarness CLI: info, headless `-p`, unified HTTP server & pure-stderr MCP Stdio."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections.abc import Sequence

from meowharness import __version__
from meowharness.domain import PermissionMode, Principal
from meowharness.surfaces import MeowHarnessService


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="meowharness", description="MeowHarness: Pure Harness Service Template")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("info", help="Print MeowHarness architecture summary")

    run_p = sub.add_parser("run", help="Headless single-shot CLI (-p, never reads stdin)")
    run_p.add_argument("-p", "--prompt", required=True)
    run_p.add_argument("--output-format", choices=["json", "text"], default="json")
    run_p.add_argument("--permission-mode", choices=[m.value for m in PermissionMode], default="dontAsk")

    serve_p = sub.add_parser("serve", help="Start unified REST+SSE/AG-UI + ACP + FastMCP HTTP server (:8090)")
    serve_p.add_argument("--host", dest="opt_host", default=None, help="Bind host (default 127.0.0.1)")
    serve_p.add_argument("--port", dest="opt_port", type=int, default=None, help="Bind port (default 8090)")
    serve_p.add_argument("--sqlite-path", default=None, help="Disk SQLite WAL persistence path")
    serve_p.add_argument("pos_host", nargs="?", default=None)
    serve_p.add_argument("pos_port", nargs="?", type=int, default=None)

    mcp_p = sub.add_parser("mcp-stdio", help="Start FastMCP over Stdio (all logs strictly on stderr)")
    mcp_p.add_argument("--sqlite-path", default=None)
    return p


def main(argv: Sequence[str] | None = None) -> int:
    import os

    args = build_parser().parse_args(argv)
    if args.command == "info":
        payload = {
            "name": "MeowHarness",
            "version": __version__,
            "mode": "pure_template",
            "architecture": "0-Graph-Framework Minimal While Loop + 8 Heavy Outer Vehicles",
            "surfaces": ["CLI/Headless -p", "REST+SSE/AG-UI", "ACP", "FastMCP HTTP/Stdio", "Optional Daemon"],
        }
        sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
        return 0

    if args.command == "run":
        svc = MeowHarnessService()
        principal = Principal(tenant_id="tenant_default", user_id="headless_ci", roles=("engineer",), scopes=("read",))
        rv = svc.start_run(
            principal=principal,
            prompt=str(args.prompt),
            mode=PermissionMode(str(args.permission_mode)),
        )
        if args.output_format == "json":
            sys.stdout.write(json.dumps(rv.model_dump(mode="json"), ensure_ascii=False, indent=2) + "\n")
        else:
            sys.stdout.write(rv.answer + "\n")
        return 0

    if args.command == "serve":
        import uvicorn
        from meowcore.config_base import assert_single_worker_for_sqlite
        from meowcore.http_ops import configure_runtime_logging

        from meowharness.config import HarnessSettings
        from meowharness.surfaces import create_app

        settings = HarnessSettings()
        configure_runtime_logging("MeowHarness", level=logging.INFO, stream=sys.stderr)
        host = str(args.opt_host or args.pos_host or settings.host or "127.0.0.1")
        port = int(args.opt_port if args.opt_port is not None else (args.pos_port if args.pos_port is not None else settings.port))
        db_path = args.sqlite_path or settings.sqlite_path or os.environ.get("MEOWHARNESS_SQLITE_PATH") or ".meowharness_state.db"
        # MeowHarness persists solely to SQLite; never allow DATABASE_URL to bypass multi-worker SQLite guard
        assert_single_worker_for_sqlite(database_url=None, sqlite_path=db_path)
        uvicorn.run(create_app(MeowHarnessService(sqlite_path=db_path, settings=settings), settings=settings), host=host, port=port)
        return 0

    if args.command == "mcp-stdio":
        from meowcore.config_base import assert_single_worker_for_sqlite
        from meowcore.http_ops import configure_runtime_logging

        from meowharness.config import HarnessSettings
        from meowharness.surfaces import build_mcp_server

        settings = HarnessSettings()
        configure_runtime_logging("MeowHarness", level=logging.INFO, stream=sys.stderr, force=True)
        db_path = args.sqlite_path or settings.sqlite_path or os.environ.get("MEOWHARNESS_SQLITE_PATH") or ".meowharness_state.db"
        assert_single_worker_for_sqlite(database_url=None, sqlite_path=db_path)
        build_mcp_server(MeowHarnessService(sqlite_path=db_path, settings=settings), stdio_mode=True).run(transport="stdio")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
