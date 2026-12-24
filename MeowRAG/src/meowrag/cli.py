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

    p_reindex = sub.add_parser(
        "reindex",
        help="Blue-green full corpus reindex into a fresh SQLite store under the active EmbeddingProvider",
    )
    p_reindex.add_argument("--source-sqlite", required=True, help="Source SQLite DB path")
    p_reindex.add_argument("--target-sqlite", required=True, help="Target fresh SQLite DB path")
    p_reindex.add_argument("--tenant-id", default="tenant_default")
    p_reindex.add_argument(
        "--chunk-strategy",
        default="recursive",
        choices=("recursive", "parent_child", "sentence_window", "semantic"),
    )
    p_reindex.add_argument("--dry-run", action="store_true")

    p_eval = sub.add_parser(
        "eval",
        help="Run offline golden JSONL evaluation (Retrieval 4 metrics + RAG Triad + RGB + Keep/Revert ratchet)",
    )
    p_eval.add_argument("--dataset", required=True, help="Path to golden JSONL evaluation dataset")
    p_eval.add_argument("--sqlite-path", default=None, help="Optional SQLite DB path for target KB")
    p_eval.add_argument("--top-k", type=int, default=5)
    p_eval.add_argument("--baseline-pass-rate", type=float, default=None)
    p_eval.add_argument("--baseline-cost", type=float, default=None)
    p_eval.add_argument("--export-ragas", default=None, help="Optional output path for RAGAS JSONL export")
    return parser


def _run_reindex(
    *,
    source_sqlite: str,
    target_sqlite: str,
    tenant_id: str,
    chunk_strategy: str,
    dry_run: bool,
) -> None:
    import json

    from meowcore.adapters import OpenAICompatibleConfig, resolve_llm_provider_mode

    from meowrag.config import RAGSettings
    from meowrag.domain.context import RequestContext
    from meowrag.domain.protocols import EmbeddingProvider
    from meowrag.gateway.mock_provider import MockEmbeddingProvider
    from meowrag.ingestion.reindex import reindex_corpus
    from meowrag.storage.sqlite_store import SQLiteKnowledgeStore

    cfg = RAGSettings()
    embedding: EmbeddingProvider
    if resolve_llm_provider_mode() == "openai_compat":
        from meowrag.gateway.openai_compat import OpenAICompatibleRAGEmbedding

        embedding = OpenAICompatibleRAGEmbedding(
            OpenAICompatibleConfig.from_env(),
            dimension=cfg.embedding_dimension,
            query_instruction=cfg.embedding_query_instruction,
            document_instruction=cfg.embedding_document_instruction,
            task_type_mode=cfg.embedding_task_type_mode,
        )
    else:
        embedding = MockEmbeddingProvider()

    src = SQLiteKnowledgeStore(source_sqlite)
    dst = SQLiteKnowledgeStore(target_sqlite)
    ctx = RequestContext(tenant_id=tenant_id, user_id="cli_reindex", acl_roles=frozenset({"admin", "public"}))
    try:
        report = asyncio.run(
            reindex_corpus(
                ctx=ctx,
                source_doc_store=src,
                target_doc_store=dst,
                target_vector_index=dst,
                new_embedding=embedding,
                chunk_strategy=chunk_strategy,  # type: ignore[arg-type]
                dry_run=dry_run,
            )
        )
        print(
            json.dumps(
                {
                    "tenant_id": report.tenant_id,
                    "embedding_model_id": report.embedding_model_id,
                    "docs_total": report.docs_total,
                    "docs_reindexed": report.docs_reindexed,
                    "docs_failed": report.docs_failed,
                    "chunks_written": report.chunks_written,
                    "provenance_updated": report.provenance_updated,
                    "dry_run": report.dry_run,
                },
                ensure_ascii=False,
            )
        )
    finally:
        src.close()
        dst.close()


def _run_eval(
    *,
    dataset: str,
    sqlite_path: str | None,
    top_k: int,
    baseline_pass_rate: float | None,
    baseline_cost: float | None,
    export_ragas: str | None,
) -> int:
    import json

    from meowrag.evals.runner import (
        export_ragas_jsonl,
        load_golden_dataset,
        run_golden_evaluation,
    )

    async def _exec() -> int:
        container = await ServiceContainer.create_local_offline(
            storage_mode="sqlite" if sqlite_path else "memory",
            sqlite_path=sqlite_path or ":memory:",
        )
        try:
            cases = load_golden_dataset(dataset)
            report = await run_golden_evaluation(
                container,
                cases,
                top_k=top_k,
                baseline_pass_rate=baseline_pass_rate,
                baseline_cost_per_task=baseline_cost,
            )
            if export_ragas:
                export_ragas_jsonl(report, export_ragas)
            print(
                json.dumps(
                    report.model_dump(mode="json", exclude={"outcomes"}),
                    ensure_ascii=False,
                    indent=2,
                )
            )
            return 1 if report.ratchet_decision == "REVERT" else 0
        finally:
            await container.shutdown()

    return asyncio.run(_exec())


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
    if ns.command == "reindex":
        _run_reindex(
            source_sqlite=ns.source_sqlite,
            target_sqlite=ns.target_sqlite,
            tenant_id=ns.tenant_id,
            chunk_strategy=ns.chunk_strategy,
            dry_run=bool(ns.dry_run),
        )
        return
    if ns.command == "eval":
        exit_code = _run_eval(
            dataset=ns.dataset,
            sqlite_path=ns.sqlite_path,
            top_k=ns.top_k,
            baseline_pass_rate=ns.baseline_pass_rate,
            baseline_cost=ns.baseline_cost,
            export_ragas=ns.export_ragas,
        )
        if exit_code != 0:
            raise SystemExit(exit_code)
        return


if __name__ == "__main__":
    main()
