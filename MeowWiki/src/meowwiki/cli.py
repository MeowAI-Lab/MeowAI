"""MeowWiki CLI: info, serve (:8020) & zero-stdout-pollution mcp-stdio (zero bundled domain corpus)."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from collections.abc import Sequence

from meowwiki import __version__
from meowwiki.wiki.service import WikiService


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="meowwiki", description="MeowWiki Pure Standalone Enterprise LLM Wiki CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("info", help="Show MeowWiki standalone architecture and surfaces.")

    p_serve = sub.add_parser("serve", help="Start standalone REST+SSE + Stateless MCP HTTP server (:8020).")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8020)
    p_serve.add_argument("--allow-wiki-write", action="store_true")

    p_mcp = sub.add_parser("mcp-stdio", help="Run standalone Stateless MCP server over stdio (zero stdout pollution).")
    p_mcp.add_argument("--allow-wiki-write", action="store_true")

    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.cmd == "info":
        print(
            json.dumps(
                {
                    "name": "MeowWiki",
                    "version": __version__,
                    "default_port": 8020,
                    "architecture": "Standalone Zero-RAG Enterprise LLM Wiki (SQLite WAL+FTS5 / PG16 + Obsidian Vault + 4-Signal Graph + 3-Layer Merge + 2-Stage Lint + SKILL.md Export)",
                    "surfaces": ["REST+SSE", "Stateless MCP (HTTP & Stdio)", "A2A v1.0", "MeowWikiClient SDK", "CLI"],
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0

    if args.cmd == "serve":
        import os

        import uvicorn
        from meowcore.config_base import assert_single_worker_for_sqlite
        from meowcore.http_ops import configure_runtime_logging

        from meowwiki.transports.app import create_wiki_only_app

        configure_runtime_logging("MeowWiki", level=logging.INFO, stream=sys.stderr)
        assert_single_worker_for_sqlite(
            database_url=os.environ.get("DATABASE_URL"),
            sqlite_path=os.environ.get("MEOWWIKI_SQLITE_PATH") or ".meowwiki_state.db",
        )
        wiki_svc = asyncio.run(WikiService.create_standalone())
        app = create_wiki_only_app(wiki_svc, allow_wiki_write=args.allow_wiki_write)
        uvicorn.run(app, host=args.host, port=args.port, log_level="info")
        return 0

    if args.cmd == "mcp-stdio":
        from meowcore.http_ops import configure_runtime_logging

        configure_runtime_logging("MeowWiki", level=logging.INFO, stream=sys.stderr, force=True)
        from meowwiki.transports.mcp.wiki_server import build_standalone_wiki_mcp_server

        wiki_svc = asyncio.run(WikiService.create_standalone())
        mcp = build_standalone_wiki_mcp_server(wiki_svc, allow_wiki_write=args.allow_wiki_write)
        mcp.run(transport="stdio")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
