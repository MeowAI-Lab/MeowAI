"""Offline unit & integration tests for Stage 3 (Phase 3A-3D): Embedding, Storage & Incremental Sync."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal

import httpx
import pytest
from fastapi.testclient import TestClient

from meowrag.data.seeding import DEFAULT_TENANT_ID
from meowrag.domain.context import RequestContext
from meowrag.domain.errors import VectorSpaceProvenanceError
from meowrag.domain.models import Chunk, Citation, Document
from meowrag.evals.metrics import mine_simans_hard_negatives
from meowrag.gateway.mock_provider import MockEmbeddingProvider
from meowrag.gateway.openai_compat import OpenAICompatibleConfig, OpenAICompatibleRAGEmbedding
from meowrag.harness.router import FAQCacheEntry, System1Router
from meowrag.ingestion.embedding_guard import (
    VectorSpaceProvenanceGate,
    assert_not_generative_embedding_model,
    validate_embedding_provider,
)
from meowrag.ingestion.reindex import reindex_corpus
from meowrag.ingestion.worker import IngestionJob, IngestionWorker, TenantIsolatedTaskQueue
from meowrag.plugins import OptionalPluginRegistry
from meowrag.storage.adapters.page_index import PageIndexTreeRetriever
from meowrag.storage.blob.media_store import InMemoryMediaAssetStore
from meowrag.storage.blob.s3_blob import S3BlobSpillStore, S3MediaAssetStore
from meowrag.storage.memory_store import InMemoryKnowledgeStore
from meowrag.storage.redis.streams import RedisStreamIngestionQueue
from meowrag.storage.sqlite_store import SQLiteKnowledgeStore
from meowrag.transports.app import create_app
from meowrag.transports.auth import DEFAULT_DEV_JWT_SECRET, issue_dev_jwt
from meowrag.transports.container import ServiceContainer


@pytest.mark.unit
async def test_phase3a_generative_model_guard_anisotropy_collapse_and_startup_ping() -> None:
    with pytest.raises(VectorSpaceProvenanceError, match="generative/reasoning"):
        assert_not_generative_embedding_model("deepseek-r1")
    with pytest.raises(VectorSpaceProvenanceError, match="generative/reasoning"):
        assert_not_generative_embedding_model("gpt-4o")
    # Dedicated embedding models pass
    assert_not_generative_embedding_model("text-embedding-3-small")
    assert_not_generative_embedding_model("BAAI/bge-m3")

    class CollapsedBertPoolerEmbedder:
        model_id = "bert-base-raw-pooler"
        dimension = 8

        async def embed(self, texts: list[str], *, role: Literal["document", "query"]) -> list[list[float]]:
            del role
            # Almost identical vectors across unrelated topics -> off-diag cosine ~0.999
            return [[1.0, 0.01 * i, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0] for i, _ in enumerate(texts)]

    gate = VectorSpaceProvenanceGate(max_offdiag_mean_cosine=0.88)
    with pytest.raises(VectorSpaceProvenanceError, match="Anisotropic"):
        await gate.capture_fingerprint(CollapsedBertPoolerEmbedder())

    # ServiceContainer.startup() runs validate_embedding_provider unconditionally even on minimal store
    class BrokenDimEmbedder:
        model_id = "text-embedding-broken"
        dimension = 32

        async def embed(self, texts: list[str], *, role: Literal["document", "query"]) -> list[list[float]]:
            del role
            return [[0.1] * 8 for _ in texts]

    with pytest.raises(Exception, match="dimension"):
        await validate_embedding_provider(BrokenDimEmbedder())  # type: ignore[arg-type]


@pytest.mark.unit
async def test_phase3c_native_asymmetric_task_type_and_input_type_modes() -> None:
    captured_bodies: list[dict[str, Any]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_bodies.append(body)
        data = [{"index": i, "embedding": [0.5, 0.5, 0.5, 0.5]} for i in range(len(body["input"]))]
        return httpx.Response(200, json={"data": data})

    cfg = OpenAICompatibleConfig(
        api_key="test-key",
        base_url="https://api.example.test/v1",
        embedding_model="gemini-embedding-001",
    )
    gem = OpenAICompatibleRAGEmbedding(
        cfg,
        dimension=4,
        task_type_mode="gemini_task_type",
        transport=httpx.MockTransport(_handler),
    )
    cohere = OpenAICompatibleRAGEmbedding(
        cfg,
        dimension=4,
        task_type_mode="input_type",
        transport=httpx.MockTransport(_handler),
    )
    try:
        await gem.embed(["doc text"], role="document")
        await gem.embed(["query text"], role="query")
        await cohere.embed(["doc text"], role="document")
        await cohere.embed(["query text"], role="query")
        assert captured_bodies[0]["task_type"] == "RETRIEVAL_DOCUMENT"
        assert captured_bodies[1]["task_type"] == "RETRIEVAL_QUERY"
        assert captured_bodies[2]["input_type"] == "search_document"
        assert captured_bodies[3]["input_type"] == "search_query"
    finally:
        await gem.aclose()
        await cohere.aclose()


@pytest.mark.unit
async def test_phase3c_sqlite_float32_blob_backcompat_and_raw_score_metadata(tmp_path: Path) -> None:
    db_path = tmp_path / "vec_blob.db"
    embedder = MockEmbeddingProvider(dimension=16)
    ctx = RequestContext(tenant_id=DEFAULT_TENANT_ID, user_id="u1", acl_roles=frozenset({"public"}))

    # Write with binary float32 BLOB
    store_bin = SQLiteKnowledgeStore(db_path, binary_embeddings=True)
    try:
        doc = Document(
            doc_id="doc_blob",
            tenant_id=DEFAULT_TENANT_ID,
            title="紧凑向量测试",
            content="PROTO-2 总线电压标准范围 14V-18V。",
        )
        vec = (await embedder.embed([doc.content], role="document"))[0]
        ch = Chunk(
            chunk_id="doc_blob::c1",
            doc_id=doc.doc_id,
            tenant_id=DEFAULT_TENANT_ID,
            title=doc.title,
            content=doc.content,
            index_text=doc.content,
            embedding=vec,
        )
        await store_bin.upsert_document(doc, [ch])

        # Verify raw SQLite column stores compact 64-byte BLOB (16 * 4 bytes)
        raw_cell = store_bin._conn.execute("SELECT embedding FROM chunks WHERE chunk_id = 'doc_blob::c1'").fetchone()[0]
        assert isinstance(raw_cell, bytes)
        assert len(raw_cell) == 16 * 4

        # Also insert a legacy JSON text embedding row and verify seamless backward-compatible read
        legacy_vec = [0.25] * 16
        store_bin._conn.execute(
            "UPDATE chunks SET embedding = ? WHERE chunk_id = 'doc_blob::c1'",
            (json.dumps(legacy_vec),),
        )
        store_bin._conn.commit()
        loaded_legacy = await store_bin.get_document_chunks(ctx, "doc_blob")
        assert loaded_legacy[0].embedding == legacy_vec

        # Rewrite binary and check raw_dense_cosine / raw_lexical_score in search_hybrid metadata
        await store_bin.upsert_document(doc, [ch])
        q_vec = (await embedder.embed(["PROTO-2 总线电压"], role="query"))[0]
        hits = await store_bin.search_hybrid(ctx, "PROTO-2 总线电压", q_vec, top_k=3)
        assert len(hits) == 1
        assert "raw_dense_cosine" in hits[0].chunk.metadata
        assert "raw_lexical_score" in hits[0].chunk.metadata
    finally:
        store_bin.close()


@pytest.mark.unit
async def test_phase3b_redis_stream_mq_s3_blob_and_redis_faq_sync() -> None:
    class FakeAsyncRedis:
        def __init__(self) -> None:
            self.streams: dict[str, list[tuple[bytes, dict[bytes, bytes]]]] = {}
            self.pending: list[tuple[bytes, dict[bytes, bytes]]] = []
            self.acked: list[str] = []
            self.hashes: dict[str, dict[str, str]] = {}
            self.seq = 0

        async def xgroup_create(self, name: str, groupname: str, id: str = "0", mkstream: bool = False) -> None:
            del groupname, id, mkstream
            self.streams.setdefault(name, [])

        async def xadd(self, name: str, fields: dict[str, str], **kwargs: Any) -> bytes:
            del kwargs
            self.seq += 1
            eid = f"{self.seq}-0".encode()
            encoded = {k.encode(): v.encode() for k, v in fields.items()}
            self.streams.setdefault(name, []).append((eid, encoded))
            return eid

        async def xreadgroup(self, group: str, consumer: str, streams: dict[str, str], count: int = 1, block: int = 0) -> list[Any]:
            del group, consumer, block
            key = next(iter(streams.keys()))
            entries = self.streams.get(key, [])[:count]
            self.streams[key] = self.streams.get(key, [])[count:]
            self.pending.extend(entries)
            return [(key.encode(), entries)] if entries else []

        async def xautoclaim(self, name: str, group: str, consumer: str, min_idle_time: int, start_id: str = "0-0", count: int = 10) -> tuple[bytes, list[Any], list[Any]]:
            del name, group, consumer, min_idle_time, start_id
            claimed = self.pending[:count]
            return b"0-0", claimed, []

        async def xack(self, name: str, group: str, entry_id: str) -> int:
            del name, group
            self.acked.append(entry_id)
            self.pending = [p for p in self.pending if p[0].decode() != entry_id]
            return 1

        async def xrange(self, name: str, min: str = "-", max: str = "+", count: int = 50) -> list[Any]:
            del min, max
            return self.streams.get(name, [])[:count]

        async def hset(self, key: str, field: str, val: str) -> int:
            self.hashes.setdefault(key, {})[field] = val
            return 1

        async def expire(self, key: str, ttl: int) -> bool:
            del key, ttl
            return True

        async def delete(self, key: str) -> int:
            return 1 if self.hashes.pop(key, None) is not None else 0

    fake_redis = FakeAsyncRedis()
    mq = RedisStreamIngestionQueue(fake_redis)
    await mq.ensure_group()
    eid = await mq.enqueue({"doc_id": "doc_mq_1", "tenant_id": DEFAULT_TENANT_ID})
    leased = await mq.lease_batch(count=1)
    assert len(leased) == 1 and leased[0][0] == eid
    reclaimed = await mq.claim_stale(min_idle_ms=1000)
    assert len(reclaimed) == 1
    await mq.move_to_dlq(eid, {"doc_id": "doc_mq_1"}, error="ParseError")
    dlq_items = await mq.list_dlq()
    assert len(dlq_items) == 1 and dlq_items[0]["error"] == "ParseError"

    # Redis FAQ mirror + async invalidation
    router = System1Router(redis_client=fake_redis)
    entry = FAQCacheEntry(
        tenant_id=DEFAULT_TENANT_ID,
        corpus_version="v1",
        canonical_question="质保几年？",
        answer="五年质保。",
        citations=(Citation(doc_id="d1", chunk_id="c1", verbatim_quote="五年质保"),),
    )
    assert await router.sync_faq_to_redis(entry) is True
    assert f"meowrag:faq:{DEFAULT_TENANT_ID}" in fake_redis.hashes
    await router.invalidate_tenant_async(DEFAULT_TENANT_ID)
    assert f"meowrag:faq:{DEFAULT_TENANT_ID}" not in fake_redis.hashes

    # S3/MinIO BlobSpillStore & MediaAssetStore via Mock S3 client
    class FakeS3Client:
        def __init__(self) -> None:
            self.objects: dict[tuple[str, str], dict[str, Any]] = {}

        def put_object(self, **kwargs: Any) -> dict[str, Any]:
            self.objects[(kwargs["Bucket"], kwargs["Key"])] = {
                "Body": kwargs["Body"],
                "ContentType": kwargs.get("ContentType", "application/octet-stream"),
            }
            return {"ETag": "mock"}

        def get_object(self, **kwargs: Any) -> dict[str, Any]:
            key = (kwargs["Bucket"], kwargs["Key"])
            if key not in self.objects:
                raise KeyError("NoSuchKey")
            return self.objects[key]

        def delete_object(self, **kwargs: Any) -> dict[str, Any]:
            self.objects.pop((kwargs["Bucket"], kwargs["Key"]), None)
            return {}

    fake_s3 = FakeS3Client()
    spill = S3BlobSpillStore(fake_s3, bucket="meowrag-bucket")
    uri = await spill.put_spill("spill_1", "large tool output payload", ttl_seconds=60)
    assert uri.startswith("spill://s3/meowrag-bucket/")
    assert await spill.get_spill(uri) == "large tool output payload"

    media = S3MediaAssetStore(fake_s3, bucket="meowrag-bucket", public_base_url="https://minio.local/m")
    m_uri, m_url = await media.put_asset("tenant_a", "fig1.png", b"\x89PNG\r\n", mime_type="image/png")
    assert m_uri.startswith("media://s3/meowrag-bucket/")
    assert m_url == "https://minio.local/m/tenant_a/fig1.png"
    loaded_media = await media.get_asset("tenant_a", "fig1.png")
    assert loaded_media == (b"\x89PNG\r\n", "image/png")
    assert await media.delete_asset("tenant_a", "fig1.png") is True
    assert await media.get_asset("tenant_a", "fig1.png") is None


@pytest.mark.unit
async def test_phase3b_dlq_spill_alert_replay_and_rest_async_and_delete_cleanup() -> None:
    alerts: list[str] = []
    should_fail = True

    class FlakyParser:
        parser_name = "flaky"

        async def parse_bytes(
            self, raw_bytes: bytes, *, filename: str, strip_metadata: bool = True
        ) -> tuple[str, dict[str, Any]]:
            del filename, strip_metadata
            if should_fail:
                raise RuntimeError("Transient OCR outage")
            return raw_bytes.decode("utf-8"), {"status": "READY"}

    store = InMemoryKnowledgeStore()
    queue = TenantIsolatedTaskQueue()
    dlq_blob = InMemoryMediaAssetStore()
    worker = IngestionWorker(
        queue=queue,
        parser=FlakyParser(),
        embedding=MockEmbeddingProvider(dimension=32),
        doc_store=store,
        vector_index=store,
        dlq_blob_store=dlq_blob,
        on_dlq_alert=lambda j: alerts.append(j.job_id),
    )

    job = IngestionJob(
        tenant_id=DEFAULT_TENANT_ID,
        doc_id="doc_flaky",
        title="Flaky Doc",
        filename="flaky.md",
        raw_bytes=b"# Recovered\nContent recovered from DLQ replay.",
        max_attempts=1,
    )
    queue.enqueue(job)
    failed_res = await worker.process_job(job.job_id)
    assert failed_res is not None and failed_res["action"] == "dlq"
    assert failed_res["replayable"] is True
    assert alerts == [job.job_id]
    assert job.raw_bytes == b""  # Freed from memory to prevent OOM

    # Fix parser and replay from DLQ
    should_fail = False
    replayed = await worker.replay_dlq_job(job.job_id)
    assert replayed is not None and replayed["action"] == "indexed"
    assert worker.list_dlq() == []

    # REST async_mode + admin DLQ endpoints + DELETE cleans federated local tree
    tree = PageIndexTreeRetriever()
    container = await ServiceContainer.create_local_offline()
    container.plugins = OptionalPluginRegistry(
        graph_or_tree_retriever=container.plugins.graph_or_tree_retriever,
        federated_retrievers=[tree],
        heavy_document_parser=container.plugins.heavy_document_parser,
        sql_track=container.plugins.sql_track,
    )
    container.ingestion_worker._aux_indexers.append(tree)
    app = create_app(container)

    admin_tok = issue_dev_jwt(
        tenant_id=DEFAULT_TENANT_ID,
        user_id="u_adm",
        acl_roles=["public", "engineer", "admin"],
        secret=DEFAULT_DEV_JWT_SECRET,
    )
    hdrs = {"authorization": f"Bearer {admin_tok}", "host": "localhost"}

    with TestClient(app) as client:
        # async_mode=true returns QUEUED immediately
        r_async = client.post(
            "/v1/documents?async_mode=true",
            headers=hdrs,
            json={"doc_id": "doc_async_1", "title": "Async Doc", "content": "# Async\nQueued body."},
        )
        assert r_async.status_code == 202
        assert r_async.json()["status"] == "QUEUED"

        # Normal sync ingest + DELETE cleans federated tree
        r_sync = client.post(
            "/v1/documents",
            headers=hdrs,
            json={"doc_id": "doc_del_1", "title": "To Delete", "content": "# Del\nGW-03 temporary info."},
        )
        assert r_sync.status_code == 202
        r_del = client.delete("/v1/documents/doc_del_1", headers=hdrs)
        assert r_del.status_code == 200
        ctx = RequestContext(tenant_id=DEFAULT_TENANT_ID, user_id="u_adm", acl_roles=frozenset({"admin", "public"}))
        assert await tree.retrieve(ctx, "GW-03 temporary") == []

        # Admin DLQ listing endpoint
        r_dlq = client.get("/v1/admin/ingestion/dlq", headers=hdrs)
        assert r_dlq.status_code == 200
        assert r_dlq.json()["count"] == 0


@pytest.mark.unit
async def test_phase3d_blue_green_reindex_and_simans_hard_negatives(tmp_path: Path) -> None:
    src = SQLiteKnowledgeStore(tmp_path / "v1.db")
    dst = SQLiteKnowledgeStore(tmp_path / "v2.db")
    ctx = RequestContext(tenant_id=DEFAULT_TENANT_ID, user_id="admin", acl_roles=frozenset({"admin", "public"}))
    old_emb = MockEmbeddingProvider(model_id="embed-v1", dimension=32)
    new_emb = MockEmbeddingProvider(model_id="embed-v2", dimension=64)

    try:
        doc = Document(
            doc_id="doc_migrate_1",
            tenant_id=DEFAULT_TENANT_ID,
            title="迁移手册",
            content="## 1. 蓝绿切换\n先全量重刷目标库再原子切换读流量。",
        )
        v1_vec = (await old_emb.embed([doc.content], role="document"))[0]
        await src.upsert_document(
            doc,
            [
                Chunk(
                    chunk_id="doc_migrate_1::c1",
                    doc_id=doc.doc_id,
                    tenant_id=DEFAULT_TENANT_ID,
                    title=doc.title,
                    content=doc.content,
                    index_text=doc.content,
                    embedding=v1_vec,
                )
            ],
        )

        # Dry run writes nothing
        dry = await reindex_corpus(
            ctx=ctx,
            source_doc_store=src,
            target_doc_store=dst,
            target_vector_index=dst,
            new_embedding=new_emb,
            dry_run=True,
        )
        assert dry.dry_run is True and dry.docs_reindexed == 1 and dry.provenance_updated is False
        assert await dst.get_document(ctx, "doc_migrate_1") is None

        # Real blue-green reindex writes 64-dim vectors and updates provenance baseline
        rep = await reindex_corpus(
            ctx=ctx,
            source_doc_store=src,
            target_doc_store=dst,
            target_vector_index=dst,
            new_embedding=new_emb,
        )
        assert rep.docs_reindexed == 1 and rep.docs_failed == 0 and rep.provenance_updated is True
        migrated_chunks = await dst.get_document_chunks(ctx, "doc_migrate_1")
        assert migrated_chunks and migrated_chunks[0].embedding is not None
        assert len(migrated_chunks[0].embedding) == 64
        assert await dst.get_meta_kv("vector_space_provenance_v1") is not None
    finally:
        src.close()
        dst.close()

    # SimANS transition-band hard negative mining excludes top false-negatives and low easy-negatives
    triplet = mine_simans_hard_negatives(
        query="PROTO-2 最大布线长度是多少？",
        positive_id="c_pos",
        positive_text="单总线最长敷设距离 300 米。",
        candidates=[
            ("c_pos", "单总线最长敷设距离 300 米。", 1.0),
            ("c_false_neg", "总线敷设距离不得超过 300m。", 0.94),  # > 0.85 excluded
            ("c_hard_1", "总线推荐采用 2x1.5mm² 阻燃护套线。", 0.60),  # in [0.25, 0.85]
            ("c_hard_2", "网关最大管理 200 个无线节点。", 0.45),  # in [0.25, 0.85]
            ("c_easy_neg", "公司食堂午餐供应时间。", 0.08),  # < 0.25 excluded
        ],
    )
    assert triplet.hard_negative_ids == ("c_hard_1", "c_hard_2")
