"""MeowGate CLI: info, route, serve & zero-stdout-pollution mcp-stdio."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from collections.abc import Sequence

from meowgate.domain.models import Principal
from meowgate.surfaces import build_default_sidecar, create_app, create_stateless_mcp_server


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="meowgate", description="MeowGate System-1 Decision & Batch Service CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("info", help="Show MeowGate architecture and surfaces.")

    p_route = sub.add_parser("route", help="Route a single query through the 7-stage Pre-Router.")
    p_route.add_argument("text", help="Input ticket or query text.")
    p_route.add_argument("--tenant-id", default="tenant_default")

    p_serve = sub.add_parser("serve", help="Start REST + SSE/JSONL + A2A + Stateless MCP server.")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8095)
    p_serve.add_argument("--sqlite-path", default=None, help="Disk SQLite WAL persistence path")

    p_mcp = sub.add_parser("mcp-stdio", help="Run Stateless MCP server over stdio (zero stdout log pollution).")
    p_mcp.add_argument("--sqlite-path", default=None)

    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.cmd == "info":
        print(
            json.dumps(
                {
                    "name": "MeowGate",
                    "version": "0.1.0",
                    "mode": "pure_template",
                    "architecture": "Loop-Free System-1 Decision, Extraction & 50% Batch Engine + Pre-Router / Gatekeeper / Cheap Judge Sidecar",
                    "surfaces": ["Python Sidecar SDK", "REST+SSE/JSONL", "Stateless MCP (2026-07-28 HTTP & Stdio)", "A2A v1.0", "CLI"],
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0

    if args.cmd == "route":
        sc = build_default_sidecar()
        principal = Principal(tenant_id=args.tenant_id, user_id="cli_user", roles=("engineer",), scopes=("read", "write"))
        dec, tp = asyncio.run(sc.pre_route(text=args.text, principal=principal))
        sc.telemetry.flush()
        print(json.dumps({"traceparent": tp, "decision": dec.model_dump(mode="json")}, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "serve":
        import os

        import uvicorn
        from meowcore.config_base import assert_single_worker_for_sqlite
        from meowcore.http_ops import configure_runtime_logging

        configure_runtime_logging("MeowGate", stream=sys.stderr)
        db_path = args.sqlite_path or os.environ.get("MEOWGATE_SQLITE_PATH") or ".meowgate_state.db"
        assert_single_worker_for_sqlite(database_url=os.environ.get("DATABASE_URL"), sqlite_path=db_path)
        uvicorn.run(create_app(build_default_sidecar(sqlite_path=db_path)), host=args.host, port=args.port)
        return 0

    if args.cmd == "mcp-stdio":
        import os

        from meowcore.http_ops import configure_runtime_logging

        # CRITICAL INVARIANT: zero stdout pollution in stdio mode!
        configure_runtime_logging("MeowGate", stream=sys.stderr, force=True)
        print("Starting MeowGate Stateless MCP stdio server...", file=sys.stderr)
        db_path = args.sqlite_path or os.environ.get("MEOWGATE_SQLITE_PATH") or ".meowgate_state.db"
        mcp = create_stateless_mcp_server(build_default_sidecar(sqlite_path=db_path))
        mcp.run(transport="stdio")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
