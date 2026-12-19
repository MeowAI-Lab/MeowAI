
"""Phase 1 unit & security tests: SSRF, Zip-Slip/Bomb, EXIF, Provenance, 6-Step Rerank, RE2, Track 0 SQL."""

from __future__ import annotations

import io
import zipfile
from datetime import UTC, datetime, timedelta

import pytest
from tests.fixtures import DEFAULT_TENANT_ID, SAMPLE_SKU_CATALOG, seed_minimal_sample_kb

from meowrag.domain.context import RequestContext
from meowrag.domain.errors import VectorSpaceProvenanceError
from meowrag.domain.models import Chunk, RetrievedEvidence
from meowrag.domain.protocols import StructuredSQLTrackProtocol
from meowrag.gateway.mock_provider import MockEmbeddingProvider, MockRerankerProvider
from meowrag.ingestion.embedding_guard import VectorSpaceProvenanceGate
from meowrag.ingestion.parsers.hybrid_parser import HybridDocumentParser
from meowrag.ingestion.security import (
    IngestionSecurityError,
    safe_extract_zip_bytes,
    strip_document_metadata,
    validate_url_ssrf,
)
from meowrag.retrieval.explorer import SafeDocumentExplorer, UnsafeRegexError
from meowrag.retrieval.rerank import SixStepRerankPipeline, long_context_reorder
from meowrag.retrieval.sql_track import SafeReadOnlySQLTrack, SQLGuardViolationError
from meowrag.storage.memory_store import InMemoryKnowledgeStore


@pytest.mark.unit
def test_ssrf_dns_pinning_blocks_private_and_metadata_ips() -> None:
    def fake_resolver(host: str, _port: int) -> list[str]:
        mapping = {
            "docs.example.internal": ["93.184.216.34"],
            "rebind.evil.example": ["169.254.169.254"],
            "internal.corp": ["10.0.1.5"],
        }
        return mapping.get(host, [])

    pinned = validate_url_ssrf("https://docs.example.internal/spec.pdf", resolver=fake_resolver)
    assert pinned.pinned_ip == "93.184.216.34"

    for bad_url in [
        "http://127.0.0.1:8000/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/secret",
        "https://rebind.evil.example/doc.pdf",
        "https://internal.corp/spec.pdf",
        "file:///etc/passwd",
        "https://user:pass@docs.example.internal/spec.pdf",
    ]:
        with pytest.raises(IngestionSecurityError):
            validate_url_ssrf(bad_url, resolver=fake_resolver)


@pytest.mark.unit
def test_zip_slip_zip_bomb_and_metadata_stripping() -> None:
    # 1. Zip-Slip traversal
    buf_slip = io.BytesIO()
    with zipfile.ZipFile(buf_slip, "w") as zf:
        zf.writestr("../../etc/evil.txt", b"pwn")
    with pytest.raises(IngestionSecurityError, match="Zip-Slip"):
        safe_extract_zip_bytes(buf_slip.getvalue())

    # 2. Zip-Bomb high compression ratio
    buf_bomb = io.BytesIO()
    with zipfile.ZipFile(buf_bomb, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("zeros.txt", b"0" * 200_000)
    with pytest.raises(IngestionSecurityError, match="Zip-Bomb"):
        safe_extract_zip_bytes(buf_bomb.getvalue(), max_compression_ratio=20.0)

    # 3. Clean ZIP succeeds
    buf_ok = io.BytesIO()
    with zipfile.ZipFile(buf_ok, "w") as zf:
        zf.writestr("specs/led.md", b"# LED\n145 ops/W")
    extracted = safe_extract_zip_bytes(buf_ok.getvalue())
    assert "specs/led.md" in extracted

    # 4. Outbound metadata stripping (PDF Author & JPEG EXIF APP1)
    pdf_raw = b"%PDF-1.4\n/Author (Zhang San) /Creator (InternalTool)\ncontent"
    cleaned_pdf, info_pdf = strip_document_metadata(pdf_raw, filename="spec.pdf")
    assert info_pdf["stripped"] is True
    assert b"Zhang San" not in cleaned_pdf

    # Minimal JPEG with APP1 EXIF segment (0xFFE1) + SOS (0xFFDA)
    exif_payload = b"Exif\x00\x00GPS_SECRET"
    app1 = b"\xff\xe1" + (len(exif_payload) + 2).to_bytes(2, "big") + exif_payload
    jpeg_raw = b"\xff\xd8" + app1 + b"\xff\xda\x00\x02img\xff\xd9"
    cleaned_jpg, info_jpg = strip_document_metadata(jpeg_raw, filename="site.jpg")
    assert info_jpg["stripped"] is True
    assert b"GPS_SECRET" not in cleaned_jpg


@pytest.mark.unit
async def test_vector_space_provenance_gate_blocks_silent_model_swap() -> None:
    gate = VectorSpaceProvenanceGate(min_avg_cosine=0.98)
    emb_v1 = MockEmbeddingProvider(model_id="embed-v1", dimension=64)
    baseline = await gate.capture_fingerprint(emb_v1)

    # Same model space passes with cosine ~ 1.0
    sim = await gate.verify_compatible(emb_v1, baseline)
    assert sim >= 0.999

    # Different model producing shifted/incompatible embeddings MUST fail closed
    class IncompatibleEmbedding:
        model_id = "embed-v2-different-space"
        dimension = 64

        async def embed(self, texts: list[str], *, role: str) -> list[list[float]]:
            return [[1.0 if i == (idx % 64) else 0.0 for i in range(64)] for idx, _ in enumerate(texts)]

    with pytest.raises(VectorSpaceProvenanceError):
        await gate.verify_compatible(IncompatibleEmbedding(), baseline)  # type: ignore[arg-type]


@pytest.mark.unit
async def test_hybrid_parser_csv_and_html() -> None:
    parser = HybridDocumentParser()
    md_csv, _ = await parser.parse_bytes("型号,功率\nITEM-100,36W".encode(), filename="sku.csv")
    assert "| 型号 | 功率 |" in md_csv and "ITEM-100" in md_csv

    md_html, _ = await parser.parse_bytes(
        "<html><body><script>alert(1)</script><h1>系统手册</h1><p>能效比 145 ops/W</p></body></html>".encode(),
        filename="manual.html",
    )
    assert "alert(1)" not in md_html
    assert "# 系统手册" in md_html and "145 ops/W" in md_html


@pytest.mark.unit
async def test_six_step_rerank_recency_before_cut_and_long_context_reorder() -> None:
    now = datetime(2026, 12, 17, tzinfo=UTC)
    old_chunk = Chunk(
        chunk_id="old::c1",
        doc_id="old",
        tenant_id=DEFAULT_TENANT_ID,
        title="2020 质保政策",
        content="商用 模块化硬件质保政策规定提供 3 年质保。",
        updated_at=now - timedelta(days=2000),
    )
    new_chunk = Chunk(
        chunk_id="new::c1",
        doc_id="new",
        tenant_id=DEFAULT_TENANT_ID,
        title="2026 质保政策",
        content="商用 模块化硬件质保政策规定提供 5 年质保。",
        updated_at=now - timedelta(days=5),
    )
    ev_old = RetrievedEvidence(chunk=old_chunk, score=0.90)
    ev_new = RetrievedEvidence(chunk=new_chunk, score=0.90)

    pipeline = SixStepRerankPipeline(
        MockRerankerProvider(),
        recency_half_life_days=365.0,
        score_floor=0.10,
        enable_long_context_reorder=False,
    )
    ranked = await pipeline.execute("商用 模块化硬件质保政策", [(1.0, [ev_old, ev_new])], top_k=1, now=now)
    assert len(ranked) == 1
    assert ranked[0].chunk.chunk_id == "new::c1"  # Newer policy beats stale policy BEFORE Top-1 cut!

    # LongContextReorder puts top scores at start & end, lower in middle
    items = [
        RetrievedEvidence(
            chunk=Chunk(chunk_id=f"c{i}", doc_id="d", tenant_id="t", content=f"text {i}"),
            score=1.0 - i * 0.1,
        )
        for i in range(6)
    ]
    reordered = long_context_reorder(items)
    assert [e.chunk.chunk_id for e in reordered] == ["c0", "c2", "c4", "c5", "c3", "c1"]


@pytest.mark.unit
async def test_safe_explorer_blocks_redos_patterns() -> None:
    store = InMemoryKnowledgeStore()
    await seed_minimal_sample_kb(doc_store=store, vector_index=store, embedding=MockEmbeddingProvider())
    explorer = SafeDocumentExplorer(store)
    ctx = RequestContext(tenant_id=DEFAULT_TENANT_ID, user_id="u1", acl_roles=frozenset({"public", "engineer"}))

    for bad_pattern in ["(a+)+$", r"(\w+)\1", "(?=ERR-BUS)", "x" * 300]:
        with pytest.raises(UnsafeRegexError):
            await explorer.grep_docs(ctx, bad_pattern)

    hits = await explorer.grep_docs(ctx, r"ERR-SYS-\d+")
    assert len(hits) >= 1 and hits[0].doc_id == "doc_troubleshooting_codes"


@pytest.mark.unit
async def test_track0_sql_eight_checks_and_tenant_isolation() -> None:
    sql_track = SafeReadOnlySQLTrack(seed_rows=SAMPLE_SKU_CATALOG)
    assert isinstance(sql_track, StructuredSQLTrackProtocol)

    ctx_tenant = RequestContext(tenant_id=DEFAULT_TENANT_ID, user_id="sales_1")
    ctx_other = RequestContext(tenant_id="tenant_partner_b", user_id="other_1")

    # 1. Valid deterministic SKU query returns exact structured numbers
    rows = await sql_track.execute_readonly(
        ctx_tenant,
        "SELECT sku, name, list_price_cny, stock_qty FROM sku_catalog WHERE category = :cat ORDER BY list_price_cny DESC LIMIT 5",
        {"cat": "hardware_module"},
    )
    assert len(rows) == 3
    assert rows[0]["sku"] == "ITEM-100"
    assert rows[0]["list_price_cny"] == 320.0
    assert rows[0]["stock_qty"] == 1480

    # 2. Another tenant running the exact same query gets 0 rows (mandatory server-side tenant scope!)
    rows_other = await sql_track.execute_readonly(
        ctx_other,
        "SELECT sku, list_price_cny FROM sku_catalog LIMIT 10",
    )
    assert rows_other == []

    # 3. All 8 static SQL guard attacks MUST be blocked
    bad_queries = [
        "SELECT sku FROM sku_catalog LIMIT 5; DROP TABLE sku_catalog;",  # Check 1 stacked
        "SELECT sku FROM sku_catalog -- comment\n LIMIT 5",             # Check 1 comment
        "UPDATE sku_catalog SET list_price_cny = 1 LIMIT 5",            # Check 2/3 DML
        "DELETE FROM sku_catalog WHERE sku = 'ITEM-100'",        # Check 2/3 DML
        "PRAGMA table_info(sku_catalog)",                               # Check 2/3 admin
        "SELECT name FROM sqlite_master LIMIT 5",                       # Check 4/5 system catalog
        "SELECT sku FROM secret_payroll LIMIT 5",                       # Check 5 table whitelist
        "SELECT * FROM sku_catalog LIMIT 5",                            # Check 6 SELECT *
        "SELECT sku FROM sku_catalog",                                  # Check 7 missing LIMIT
        "SELECT sku FROM sku_catalog LIMIT 500",                        # Check 7 LIMIT > 100
    ]
    for q in bad_queries:
        with pytest.raises(SQLGuardViolationError):
            await sql_track.execute_readonly(ctx_tenant, q)

    sql_track.close()
