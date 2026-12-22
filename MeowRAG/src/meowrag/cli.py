"""CLI entrypoint (`meowrag serve` | `meowrag mcp-stdio` | `meowrag version`).

Pure Enterprise Agentic RAG service CLI (zero bundled business corpus).
Connect to standalone `MeowWiki` (`:8020`) via `--wiki-url http://127.0.0.1:8020`.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys

from meowrag import __version__
from meowrag.transports.container import ServiceContainer


def _run_serve(
    host: str | None = None,
    port: int | None = None,
    *,
    wiki_url: str | None = None,
    sqlite_path: str | None = None,
) -> None:
    import os

    import uvicorn
    from meowcore.config_base import (
        assert_single_worker_for_sqlite,
        is_dev_environment,
        resolve_strict_environment,
    )

    from meowrag.config import RAGSettings
    from meowrag.transports.app import create_app

    cfg = RAGSettings()
    resolved_env = resolve_strict_environment("MEOWRAG", explicit=cfg.environment)
    resolved_host = host or cfg.host
    resolved_port = port if port is not None else cfg.port
    resolved_wiki = wiki_url or cfg.meowwiki_url
    resolved_jwt_secret = cfg.jwt_secret or (
        cfg.hmac_secret if not is_dev_environment(resolved_env) else None
    )

    if cfg.database_url and not sqlite_path:
        # Defer async PG16/Redis8 pool opening into FastAPI lifespan on Uvicorn's active event loop!
        container = ServiceContainer.create_deferred_from_settings(
            cfg.model_copy(update={"meowwiki_url": resolved_wiki}),
            ensure_pg_schema=True,
        )
    else:
        resolved_db = sqlite_path or cfg.sqlite_path or os.environ.get("MEOWRAG_SQLITE_PATH") or ".meowrag_state.db"
        # Pass database_url=None so the SQLite single-worker guard is ALWAYS enforced on the SQLite branch!
        assert_single_worker_for_sqlite(database_url=None, sqlite_path=resolved_db)
        container = asyncio.run(
            ServiceContainer.create_local_offline(
                storage_mode="sqlite",
                sqlite_path=resolved_db,
                aux_retriever="wiki_hot_brain" if resolved_wiki else "none",
                wiki_base_url=resolved_wiki,
            )
        )
    from meowcore.http_ops import configure_runtime_logging

    configure_runtime_logging("MeowRAG", level=logging.INFO, stream=sys.stderr)
    app = create_app(
        container,
        environment=resolved_env,
        jwt_secret=resolved_jwt_secret,
        allowed_origins=cfg.cors_allowed_origins,
        cors_allow_credentials=cfg.cors_allow_credentials,
    )
    uvicorn.run(app, host=resolved_host, port=resolved_port, log_level="info")


def _run_mcp_stdio(*, wiki_url: str | None = None, sqlite_path: str | None = None) -> None:
    import os

    from meowcore.http_ops import configure_runtime_logging

    # CRITICAL for MCP Stdio: route ALL structured JSON logs to stderr so stdout carries pure JSON-RPC only!
    configure_runtime_logging("MeowRAG", level=logging.INFO, stream=sys.stderr, force=True)
    from meowrag.transports.mcp.server import build_mcp_server

    resolved_db = sqlite_path or os.environ.get("MEOWRAG_SQLITE_PATH") or ".meowrag_state.db"
    container = asyncio.run(
        ServiceContainer.create_local_offline(
            storage_mode="sqlite",
            sqlite_path=resolved_db,
            aux_retriever="wiki_hot_brain" if wiki_url else "none",
            wiki_base_url=wiki_url,
        )
    )
    mcp = build_mcp_server(container)
    mcp.run(transport="stdio")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="meowrag",
        description="MeowRAG Pure Enterprise Knowledge Retrieval & Agentic RAG CLI",
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("version", help="Print MeowRAG version")

    p_serve = sub.add_parser("serve", help="Run unified HTTP REST + SSE + MCP server (empty KB)")
    p_serve.add_argument("pos_host", nargs="?", default=None)
    p_serve.add_argument("pos_port", nargs="?", type=int, default=None)
    p_serve.add_argument("--host", default=None)
    p_serve.add_argument("--port", type=int, default=None)
    p_serve.add_argument(
        "--sqlite-path",
        default=None,
        help="Disk SQLite WAL persistence path (default: $MEOWRAG_SQLITE_PATH or .meowrag_state.db)",
    )
    p_serve.add_argument(
        "--wiki-url",
        default=None,
        help="Optional external MeowWiki base URL (e.g., http://127.0.0.1:8020) for Hot-Brain channel",
    )

    p_mcp = sub.add_parser("mcp-stdio", help="Run standard MCP Stdio server (logs to stderr only)")
    p_mcp.add_argument("--sqlite-path", default=None)
    p_mcp.add_argument(
        "--wiki-url",
        default=None,
        help="Optional external MeowWiki base URL for Hot-Brain channel",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    ns = parser.parse_args(argv)
    if not ns.command or ns.command == "version":
        print(f"meowrag {__version__}")
        return
    if ns.command == "serve":
        host = ns.host or ns.pos_host
        port = ns.port if ns.port is not None else ns.pos_port
        _run_serve(host, port, wiki_url=ns.wiki_url, sqlite_path=ns.sqlite_path)
        return
    if ns.command == "mcp-stdio":
        _run_mcp_stdio(wiki_url=ns.wiki_url, sqlite_path=ns.sqlite_path)
        return


if __name__ == "__main__":
    main()
