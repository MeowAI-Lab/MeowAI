"""CLI entrypoint (`meowrag serve` | `mcp-stdio` | `ingest` | `query` | `doctor` | `reindex` | `eval` | `export-training` | `version`).

Pure Enterprise Agentic RAG service CLI (zero bundled business corpus).
Connect to standalone `MeowWiki` (`:8020`) via `--wiki-url` and `MeowOntology` (`:8050`) via `--ontology-url`.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any, Literal

from meowrag import __version__
from meowrag.transports.container import ServiceContainer

AuxKind = Literal["none", "graph_rag", "page_index", "wiki_hot_brain"]


def _resolve_aux_kind(explicit: str | None, wiki_url: str | None) -> AuxKind:
    if explicit in ("none", "graph_rag", "page_index", "wiki_hot_brain"):
        return explicit  # type: ignore[return-value]
    return "wiki_hot_brain" if wiki_url else "none"


def _run_serve(
    host: str | None = None,
    port: int | None = None,
    *,
    wiki_url: str | None = None,
    ontology_url: str | None = None,
    aux_retriever: str | None = None,
    sqlite_path: str | None = None,
) -> None:
    import uvicorn
    from meowcore.config_base import (
        assert_single_worker_for_sqlite,
        is_dev_environment,
        resolve_strict_environment,
    )
    from meowcore.http_ops import configure_runtime_logging

    from meowrag.config import RAGSettings
    from meowrag.transports.app import create_app

    cfg = RAGSettings()
    resolved_env = resolve_strict_environment("MEOWRAG", explicit=cfg.environment)
    resolved_host = host or cfg.host
    resolved_port = port if port is not None else cfg.port
    resolved_wiki = wiki_url or cfg.meowwiki_url
    resolved_onto = ontology_url or cfg.meowontology_url
    resolved_aux = _resolve_aux_kind(aux_retriever, resolved_wiki)
    resolved_jwt_secret = cfg.jwt_secret or (
        cfg.hmac_secret if not is_dev_environment(resolved_env) else None
    )

    if cfg.database_url and not sqlite_path:
        container = ServiceContainer.create_deferred_from_settings(
            cfg.model_copy(
                update={
                    "meowwiki_url": resolved_wiki,
                    "meowontology_url": resolved_onto,
                }
            ),
            aux_retriever=resolved_aux,
            ensure_pg_schema=True,
        )
    else:
        resolved_db = (
            sqlite_path
            or cfg.sqlite_path
            or os.environ.get("MEOWRAG_SQLITE_PATH")
            or ".meowrag_state.db"
        )
        assert_single_worker_for_sqlite(database_url=None, sqlite_path=resolved_db)
        container = asyncio.run(
            ServiceContainer.create_local_offline(
                storage_mode="sqlite",
                sqlite_path=resolved_db,
                aux_retriever=resolved_aux,
                wiki_base_url=resolved_wiki,
                ontology_base_url=resolved_onto,
            )
        )

    configure_runtime_logging("MeowRAG", level=logging.INFO, stream=sys.stderr)
    app = create_app(
        container,
        environment=resolved_env,
        jwt_secret=resolved_jwt_secret,
        allowed_origins=cfg.cors_allowed_origins,
        cors_allow_credentials=cfg.cors_allow_credentials,
        enable_atomic_apis=cfg.enable_atomic_apis,
    )
    uvicorn.run(app, host=resolved_host, port=resolved_port, log_level="info")


def _run_mcp_stdio(
    *,
    wiki_url: str | None = None,
    ontology_url: str | None = None,
    aux_retriever: str | None = None,
    sqlite_path: str | None = None,
) -> None:
    from meowcore.http_ops import configure_runtime_logging

    # CRITICAL for MCP Stdio: route ALL structured JSON logs to stderr so stdout carries pure JSON-RPC only!
    configure_runtime_logging("MeowRAG", level=logging.INFO, stream=sys.stderr, force=True)
    from meowrag.config import RAGSettings
    from meowrag.transports.mcp.server import build_mcp_server

    cfg = RAGSettings()
    resolved_db = sqlite_path or os.environ.get("MEOWRAG_SQLITE_PATH") or ".meowrag_state.db"
    resolved_wiki = wiki_url or cfg.meowwiki_url
    resolved_onto = ontology_url or cfg.meowontology_url
    resolved_aux = _resolve_aux_kind(aux_retriever, resolved_wiki)
    container = asyncio.run(
        ServiceContainer.create_local_offline(
            storage_mode="sqlite",
            sqlite_path=resolved_db,
            aux_retriever=resolved_aux,
            wiki_base_url=resolved_wiki,
            ontology_base_url=resolved_onto,
        )
    )
    mcp = build_mcp_server(container)
    mcp.run(transport="stdio")


def _run_ingest(
    *,
    input_path: str,
    sqlite_path: str,
    tenant_id: str,
    category: str,
    acl_roles_csv: str,
    tabular_mode: Literal["none", "faq", "catalog"],
    question_col: str,
    answer_col: str,
) -> int:
    from meowrag.domain.context import RequestContext
    from meowrag.ingestion.tabular_ingestor import (
        ingest_catalog_rows,
        ingest_faq_rows,
        parse_csv_rows,
    )
    from meowrag.ingestion.worker import IngestionJob

    target = Path(input_path)
    if not target.exists():
        print(json.dumps({"error": f"Path not found: {input_path}"}, ensure_ascii=False), file=sys.stderr)
        return 1

    roles = frozenset(r.strip() for r in acl_roles_csv.split(",") if r.strip()) or frozenset({"public"})
    files: list[Path] = (
        [target]
        if target.is_file()
        else sorted(p for p in target.rglob("*") if p.is_file() and not p.name.startswith("."))
    )

    async def _exec() -> dict[str, Any]:
        container = await ServiceContainer.create_local_offline(
            storage_mode="sqlite",
            sqlite_path=sqlite_path,
        )
        ctx = RequestContext(tenant_id=tenant_id, user_id="cli_ingest", acl_roles=roles | {"admin"})
        indexed = 0
        skipped = 0
        failed = 0
        results: list[dict[str, Any]] = []
        try:
            for fp in files:
                raw = fp.read_bytes()
                doc_id = fp.stem or fp.name
                try:
                    if tabular_mode in ("faq", "catalog") and fp.suffix.lower() in (".csv", ".tsv", ".jsonl"):
                        if fp.suffix.lower() == ".jsonl":
                            rows = [
                                json.loads(line)
                                for line in raw.decode("utf-8-sig").splitlines()
                                if line.strip()
                            ]
                        else:
                            rows = [dict(r) for r in parse_csv_rows(raw)]
                        if tabular_mode == "faq":
                            tres = await ingest_faq_rows(
                                ctx=ctx,
                                doc_id=doc_id,
                                title=fp.stem,
                                rows=rows,
                                doc_store=container.doc_store,
                                vector_index=container.vector_index,
                                embedding=container.embedding,
                                question_col=question_col,
                                answer_col=answer_col,
                                category=category,
                                acl_roles=roles,
                                router=container.router,
                            )
                        else:
                            tres = await ingest_catalog_rows(
                                ctx=ctx,
                                doc_id=doc_id,
                                title=fp.stem,
                                rows=rows,
                                doc_store=container.doc_store,
                                vector_index=container.vector_index,
                                embedding=container.embedding,
                                category=category,
                                acl_roles=roles,
                            )
                        indexed += 1
                        results.append(
                            {
                                "file": str(fp),
                                "doc_id": tres.doc_id,
                                "action": tres.mode,
                                "chunks": tres.chunk_count,
                            }
                        )
                    else:
                        job = IngestionJob(
                            tenant_id=tenant_id,
                            doc_id=doc_id,
                            title=fp.stem or fp.name,
                            filename=fp.name,
                            raw_bytes=raw,
                            category=category,
                            acl_roles=roles,
                            max_attempts=1,
                        )
                        container.ingestion_queue.enqueue(job)
                        jres = await container.ingestion_worker.process_job(job.job_id)
                        if isinstance(jres, dict) and jres.get("action") == "indexed":
                            indexed += 1
                        elif isinstance(jres, dict) and jres.get("action") == "skipped_unchanged":
                            skipped += 1
                        else:
                            failed += 1
                        results.append({"file": str(fp), "doc_id": doc_id, "result": jres})
                except Exception as exc:  # noqa: BLE001
                    failed += 1
                    results.append({"file": str(fp), "doc_id": doc_id, "error": str(exc)})
            return {
                "sqlite_path": sqlite_path,
                "tenant_id": tenant_id,
                "files_total": len(files),
                "indexed": indexed,
                "skipped": skipped,
                "failed": failed,
                "results": results,
            }
        finally:
            await container.shutdown()

    summary = asyncio.run(_exec())
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 1 if summary["failed"] > 0 and summary["indexed"] == 0 else 0


def _run_query(
    *,
    question: str,
    sqlite_path: str,
    tenant_id: str,
    acl_roles_csv: str,
    top_k: int,
    category: str | None,
    search_only: bool,
) -> int:
    from meowrag.domain.context import RequestContext
    from meowrag.domain.models import QueryRequest

    roles = frozenset(r.strip() for r in acl_roles_csv.split(",") if r.strip()) or frozenset({"public"})

    async def _exec() -> dict[str, Any]:
        container = await ServiceContainer.create_local_offline(
            storage_mode="sqlite",
            sqlite_path=sqlite_path,
        )
        ctx = RequestContext(tenant_id=tenant_id, user_id="cli_query", acl_roles=roles)
        try:
            if search_only:
                items, ledger = await container.retrieve_evidence(
                    ctx,
                    query=question,
                    top_k=top_k,
                    category=category,
                )
                return {
                    "mode": "search_only",
                    "query": question,
                    "count": len(items),
                    "items": [
                        {
                            "doc_id": e.chunk.doc_id,
                            "chunk_id": e.chunk.chunk_id,
                            "score": e.score,
                            "page_no": e.chunk.page_no,
                            "line_range": f"{e.chunk.start_line}-{e.chunk.end_line}",
                            "content": e.chunk.content,
                        }
                        for e in items
                    ],
                    "retrieval_ledger": ledger,
                }
            resp = await container.execute_query(
                ctx,
                QueryRequest(question=question, top_k=top_k, category_filter=category),
            )
            return resp.model_dump(mode="json")
        finally:
            await container.shutdown()

    out = asyncio.run(_exec())
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def _run_doctor(
    *,
    sqlite_path: str | None,
    wiki_url: str | None,
    ontology_url: str | None,
    check_remote: bool,
) -> int:
    from meowrag.config import RAGSettings
    from meowrag.ingestion.embedding_guard import validate_embedding_provider

    cfg = RAGSettings()
    resolved_db = sqlite_path or cfg.sqlite_path or ":memory:"
    resolved_wiki = wiki_url or cfg.meowwiki_url
    resolved_onto = ontology_url or cfg.meowontology_url

    async def _exec() -> dict[str, Any]:
        checks: list[dict[str, Any]] = []
        healthy = True
        container = await ServiceContainer.create_local_offline(
            storage_mode="sqlite" if resolved_db != ":memory:" else "memory",
            sqlite_path=resolved_db,
            wiki_base_url=resolved_wiki,
            ontology_base_url=resolved_onto,
        )
        try:
            # 1. Embedding ping + dimension check
            try:
                await validate_embedding_provider(container.embedding)
                checks.append(
                    {
                        "name": "embedding_ping",
                        "ok": True,
                        "model_id": container.embedding.model_id,
                        "dimension": container.embedding.dimension,
                    }
                )
            except Exception as exc:  # noqa: BLE001
                healthy = False
                checks.append({"name": "embedding_ping", "ok": False, "error": str(exc)})

            # 2. Vector space provenance check
            try:
                drift = await container.verify_vector_provenance()
                checks.append({"name": "vector_provenance", "ok": True, "min_cosine": drift})
            except Exception as exc:  # noqa: BLE001
                healthy = False
                checks.append({"name": "vector_provenance", "ok": False, "error": str(exc)})

            # 3. Storage check
            checks.append(
                {
                    "name": "storage",
                    "ok": True,
                    "backend": type(container.doc_store).__name__,
                    "sqlite_path": resolved_db,
                }
            )

            # 4. Optional remote health checks
            if check_remote:
                import httpx

                async with httpx.AsyncClient(timeout=3.0) as client:
                    for name, url in (("meowwiki", resolved_wiki), ("meowontology", resolved_onto)):
                        if not url:
                            continue
                        try:
                            r = await client.get(f"{url.rstrip('/')}/healthz")
                            ok = r.status_code == 200
                            if not ok:
                                healthy = False
                            checks.append({"name": name, "ok": ok, "status_code": r.status_code, "url": url})
                        except Exception as exc:  # noqa: BLE001
                            healthy = False
                            checks.append({"name": name, "ok": False, "url": url, "error": str(exc)})
            return {"healthy": healthy, "version": __version__, "checks": checks}
        finally:
            await container.shutdown()

    report = asyncio.run(_exec())
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["healthy"] else 1


def _run_export_training(
    *,
    mode: Literal["search_r1", "raft"],
    output_path: str,
    sqlite_path: str | None,
    input_jsonl: str | None,
    tenant_id: str,
    oracle_prob: float,
    limit: int,
) -> int:
    from meowrag.evals.training_export import (
        RAFTInputItem,
        build_raft_dataset,
        build_search_r1_trajectories,
        export_jsonl_records,
    )
    from meowrag.observability.flywheel import FeedbackStore

    out_file = Path(output_path)
    out_file.parent.mkdir(parents=True, exist_ok=True)

    if mode == "search_r1":
        if not sqlite_path:
            print(json.dumps({"error": "--sqlite-path is required for search_r1 export"}), file=sys.stderr)
            return 1
        store = FeedbackStore(sqlite_path)
        try:
            traces = store.list_run_traces(tenant_id, limit=limit)
        finally:
            store.close()
        trajs = build_search_r1_trajectories(traces)
        records = [t.to_jsonl_dict() for t in trajs]
        written = export_jsonl_records(records, out_file)
        print(json.dumps({"mode": "search_r1", "count": written, "output": str(out_file)}, ensure_ascii=False))
        return 0

    if not input_jsonl:
        print(json.dumps({"error": "--input-jsonl is required for raft export"}), file=sys.stderr)
        return 1
    from meowrag.domain.models import Chunk

    raw_lines = [
        json.loads(line)
        for line in Path(input_jsonl).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    items: list[RAFTInputItem] = []
    corpus: list[Chunk] = []
    for idx, row in enumerate(raw_lines, start=1):
        cid = str(row.get("oracle_chunk_id") or f"oracle_{idx}")
        did = str(row.get("oracle_doc_id") or f"doc_{idx}")
        items.append(
            RAFTInputItem(
                question=str(row["question"]),
                oracle_chunk_id=cid,
                answer=str(row["answer"]),
                verbatim_quote=str(row.get("verbatim_quote") or row["answer"]),
            )
        )
        if row.get("oracle_passage"):
            corpus.append(
                Chunk(
                    chunk_id=cid,
                    doc_id=did,
                    tenant_id=tenant_id,
                    content=str(row["oracle_passage"]),
                )
            )
        for d_idx, dist in enumerate(row.get("distractor_passages", []), start=1):
            corpus.append(
                Chunk(
                    chunk_id=f"{cid}_dist_{d_idx}",
                    doc_id=f"dist_{idx}_{d_idx}",
                    tenant_id=tenant_id,
                    content=str(dist),
                )
            )
    samples = build_raft_dataset(items, corpus, oracle_prob=oracle_prob)
    records = [s.to_jsonl_dict() for s in samples]
    written = export_jsonl_records(records, out_file)
    print(json.dumps({"mode": "raft", "count": written, "output": str(out_file)}, ensure_ascii=False))
    return 0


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
    p_serve.add_argument(
        "--ontology-url",
        default=None,
        help="Optional external MeowOntology base URL (e.g., http://127.0.0.1:8050)",
    )
    p_serve.add_argument(
        "--aux-retriever",
        default=None,
        choices=("none", "graph_rag", "page_index", "wiki_hot_brain"),
        help="Auxiliary retrieval engine to mount (default: wiki_hot_brain if --wiki-url set, else none)",
    )

    p_mcp = sub.add_parser("mcp-stdio", help="Run standard MCP Stdio server (logs to stderr only)")
    p_mcp.add_argument("--sqlite-path", default=None)
    p_mcp.add_argument("--wiki-url", default=None)
    p_mcp.add_argument("--ontology-url", default=None)
    p_mcp.add_argument(
        "--aux-retriever",
        default=None,
        choices=("none", "graph_rag", "page_index", "wiki_hot_brain"),
    )

    p_ingest = sub.add_parser("ingest", help="Offline batch ingest files, directories, or CSV/FAQ tables into SQLite")
    p_ingest.add_argument("--path", required=True, help="File or directory path to ingest")
    p_ingest.add_argument("--sqlite-path", default=".meowrag_state.db")
    p_ingest.add_argument("--tenant-id", default="tenant_default")
    p_ingest.add_argument("--category", default="general")
    p_ingest.add_argument("--acl-roles", default="public", help="Comma-separated ACL roles")
    p_ingest.add_argument("--tabular-mode", default="none", choices=("none", "faq", "catalog"))
    p_ingest.add_argument("--question-col", default="question")
    p_ingest.add_argument("--answer-col", default="answer")

    p_query = sub.add_parser("query", help="Run offline retrieval or full RAG query against a local SQLite KB")
    p_query.add_argument("question", help="Natural language question or search query")
    p_query.add_argument("--sqlite-path", default=".meowrag_state.db")
    p_query.add_argument("--tenant-id", default="tenant_default")
    p_query.add_argument("--acl-roles", default="public")
    p_query.add_argument("--top-k", type=int, default=5)
    p_query.add_argument("--category", default=None)
    p_query.add_argument("--search-only", action="store_true", help="Return ranked chunks without calling LLM")

    p_doc = sub.add_parser("doctor", help="Check config, embedding ping/dim, provenance, storage & remote services")
    p_doc.add_argument("--sqlite-path", default=None)
    p_doc.add_argument("--wiki-url", default=None)
    p_doc.add_argument("--ontology-url", default=None)
    p_doc.add_argument("--check-remote", action="store_true")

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

    p_exp = sub.add_parser(
        "export-training",
        help="Export Search-R1 RL trajectories or RAFT open-book SFT JSONL datasets offline",
    )
    p_exp.add_argument("--mode", required=True, choices=("search_r1", "raft"))
    p_exp.add_argument("--output", required=True, help="Output JSONL file path")
    p_exp.add_argument("--sqlite-path", default=None, help="SQLite DB path containing run traces (for search_r1)")
    p_exp.add_argument("--input-jsonl", default=None, help="Input JSONL file (for raft)")
    p_exp.add_argument("--tenant-id", default="tenant_default")
    p_exp.add_argument("--oracle-prob", type=float, default=0.8)
    p_exp.add_argument("--limit", type=int, default=500)
    return parser


def _run_reindex(
    *,
    source_sqlite: str,
    target_sqlite: str,
    tenant_id: str,
    chunk_strategy: str,
    dry_run: bool,
) -> None:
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
        _run_serve(
            host,
            port,
            wiki_url=ns.wiki_url,
            ontology_url=ns.ontology_url,
            aux_retriever=ns.aux_retriever,
            sqlite_path=ns.sqlite_path,
        )
        return
    if ns.command == "mcp-stdio":
        _run_mcp_stdio(
            wiki_url=ns.wiki_url,
            ontology_url=ns.ontology_url,
            aux_retriever=ns.aux_retriever,
            sqlite_path=ns.sqlite_path,
        )
        return
    if ns.command == "ingest":
        code = _run_ingest(
            input_path=ns.path,
            sqlite_path=ns.sqlite_path,
            tenant_id=ns.tenant_id,
            category=ns.category,
            acl_roles_csv=ns.acl_roles,
            tabular_mode=ns.tabular_mode,
            question_col=ns.question_col,
            answer_col=ns.answer_col,
        )
        if code != 0:
            raise SystemExit(code)
        return
    if ns.command == "query":
        code = _run_query(
            question=ns.question,
            sqlite_path=ns.sqlite_path,
            tenant_id=ns.tenant_id,
            acl_roles_csv=ns.acl_roles,
            top_k=ns.top_k,
            category=ns.category,
            search_only=bool(ns.search_only),
        )
        if code != 0:
            raise SystemExit(code)
        return
    if ns.command == "doctor":
        code = _run_doctor(
            sqlite_path=ns.sqlite_path,
            wiki_url=ns.wiki_url,
            ontology_url=ns.ontology_url,
            check_remote=bool(ns.check_remote),
        )
        if code != 0:
            raise SystemExit(code)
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
    if ns.command == "export-training":
        code = _run_export_training(
            mode=ns.mode,
            output_path=ns.output,
            sqlite_path=ns.sqlite_path,
            input_jsonl=ns.input_jsonl,
            tenant_id=ns.tenant_id,
            oracle_prob=ns.oracle_prob,
            limit=ns.limit,
        )
        if code != 0:
            raise SystemExit(code)
        return


if __name__ == "__main__":
    main()
