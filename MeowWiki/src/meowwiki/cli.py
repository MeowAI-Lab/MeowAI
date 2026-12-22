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
    p_serve.add_argument("pos_host", nargs="?", default=None)
    p_serve.add_argument("pos_port", nargs="?", type=int, default=None)
    p_serve.add_argument("--host", default=None)
    p_serve.add_argument("--port", type=int, default=None)
    p_serve.add_argument("--sqlite-path", default=None)
    p_serve.add_argument("--allow-wiki-write", action="store_true")

    p_mcp = sub.add_parser("mcp-stdio", help="Run standalone Stateless MCP server over stdio (zero stdout pollution).")
    p_mcp.add_argument("--sqlite-path", default=None)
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
        from pathlib import Path

        import uvicorn
        from meowcore.config_base import (
            assert_single_worker_for_sqlite,
            is_dev_environment,
            resolve_strict_environment,
        )
        from meowcore.http_ops import configure_runtime_logging

        from meowwiki.config import WikiSettings
        from meowwiki.transports.app import create_wiki_only_app

        cfg = WikiSettings()
        resolved_env = resolve_strict_environment("MEOWWIKI", explicit=cfg.environment)
        resolved_host = args.host or args.pos_host or cfg.host
        resolved_port = (
            args.port
            if args.port is not None
            else (args.pos_port if args.pos_port is not None else cfg.port)
        )
        resolved_db = (
            args.sqlite_path
            or cfg.sqlite_path
            or os.environ.get("MEOWWIKI_SQLITE_PATH")
            or ".meowwiki_state.db"
        )
        resolved_jwt_secret = cfg.jwt_secret or (
            cfg.hmac_secret if not is_dev_environment(resolved_env) else None
        )

        configure_runtime_logging("MeowWiki", level=logging.INFO, stream=sys.stderr)
        # SQLite is active -> pass database_url=None so multi-worker guard is ALWAYS enforced!
        assert_single_worker_for_sqlite(database_url=None, sqlite_path=resolved_db)
        wiki_svc = asyncio.run(WikiService.create_standalone(db_path=resolved_db))
        app = create_wiki_only_app(
            wiki_svc,
            allow_wiki_write=args.allow_wiki_write,
            environment=resolved_env,
            jwt_secret=resolved_jwt_secret,
            allowed_origins=cfg.cors_allowed_origins,
            cors_allow_credentials=cfg.cors_allow_credentials,
            vault_export_root=Path(cfg.vault_export_root) if cfg.vault_export_root else None,
        )
        uvicorn.run(app, host=resolved_host, port=resolved_port, log_level="info")
        return 0

    if args.cmd == "mcp-stdio":
        import os

        from meowcore.http_ops import configure_runtime_logging

        configure_runtime_logging("MeowWiki", level=logging.INFO, stream=sys.stderr, force=True)
        from meowwiki.transports.mcp.wiki_server import build_standalone_wiki_mcp_server

        resolved_db = args.sqlite_path or os.environ.get("MEOWWIKI_SQLITE_PATH") or ".meowwiki_state.db"
        wiki_svc = asyncio.run(WikiService.create_standalone(db_path=resolved_db))
        mcp = build_standalone_wiki_mcp_server(wiki_svc, allow_wiki_write=args.allow_wiki_write)
        mcp.run(transport="stdio")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
