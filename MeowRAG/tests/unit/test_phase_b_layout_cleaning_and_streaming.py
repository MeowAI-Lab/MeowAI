"""Phase B unit & integration tests: cleaner, dual-metric PDF probe, two-column reorder, table extractors, streaming & provenance."""

from __future__ import annotations

import sys
import types
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest

from meowrag.domain.errors import VectorSpaceProvenanceError
from meowrag.domain.models import Document
from meowrag.domain.protocols import StreamingDocumentParserProtocol
from meowrag.gateway.mock_provider import MockEmbeddingProvider
from meowrag.ingestion.chunking import chunk_markdown_document
from meowrag.ingestion.cleaner import (
    clean_html_to_markdown,
    clean_paginated_pages,
    parse_latex_source,
)
from meowrag.ingestion.parsers.hybrid_parser import (
    HybridDocumentParser,
    reorder_multicolumn_blocks,
)
from meowrag.ingestion.parsers.table_extractors import (
    MergedTableCell,
    PdfPlumberTableExtractor,
    format_merged_cells_html,
)
from meowrag.ingestion.worker import IngestionJob, IngestionWorker, TenantIsolatedTaskQueue
from meowrag.storage.sqlite_store import SQLiteKnowledgeStore
from meowrag.transports.container import ServiceContainer


@pytest.mark.unit
def test_phase_b1_cleaner_html_paginated_noise_and_latex() -> None:
    """B1: Structured HTML conversion, cross-page header/footer/watermark stripping, and TeX direct parsing."""
    # 1. HTML keeps code fences, lists, regular Markdown tables, AND merged HTML tables
    raw_html = """
    <html><head><style>.x{color:red}</style></head><body>
    <script>evil()</script>
    <h1>安装手册</h1>
    <ul><li>检查电源</li><li>连接网线</li></ul>
    <pre><code>meowrag serve 0.0.0.0 8000</code></pre>
    <table><tr><th>型号</th><th>功率</th></tr><tr><td>A1</td><td>36W</td></tr></table>
    <table>
      <tr><th rowspan="2">区域</th><th colspan="2">季度</th></tr>
      <tr><td>华北</td><td>100</td><td>120</td></tr>
    </table>
    </body></html>
    """
    md = clean_html_to_markdown(raw_html)
    assert "evil()" not in md
    assert "# 安装手册" in md
    assert "- 检查电源" in md and "- 连接网线" in md
    assert "```\nmeowrag serve 0.0.0.0 8000\n```" in md
    assert "| 型号 | 功率 |" in md and "| A1 | 36W |" in md
    assert 'rowspan="2"' in md and 'colspan="2"' in md and "<table>" in md

    # 2. Cross-page repeating header/footer, page numbers, watermarks, ToC & copyright filtering
    pages = [
        (1, "版权所有 © 2026 示例科技有限公司\nISBN 978-7-111-12345-6\nAll Rights Reserved"),
        (2, "目录\n第一章 概述 ......... 3\n第二章 架构 ......... 4\n第三章 运维 ......... 5"),
        (3, "某企业技术白皮书 V2\n机密\n正文第三页：核心服务采用零框架架构。\n- 3 -\n第 3 页 共 5 页"),
        (4, "某企业技术白皮书 V2\nCONFIDENTIAL\n正文第四页：混合检索结合 BM25 与向量。\nPage 4 of 5\n第 4 页 共 5 页"),
        (5, "某企业技术白皮书 V2\n正文第五页：逐字引用门禁防止幻觉。\n5 / 5\n第 5 页 共 5 页"),
    ]
    cleaned, stats = clean_paginated_pages(pages, drop_toc_and_copyright=True)
    assert stats["dropped_pages"] == [1, 2]
    assert stats["removed_headers_footers"] >= 3
    assert stats["removed_watermarks"] == 2
    assert stats["removed_page_numbers"] >= 3
    assert len(cleaned) == 3
    for _pno, txt in cleaned:
        assert "某企业技术白皮书 V2" not in txt
        assert "机密" not in txt and "CONFIDENTIAL" not in txt
        assert "Page 4 of 5" not in txt
    assert "核心服务采用零框架架构" in cleaned[0][1]

    # 3. Source-first LaTeX `.tex` parser
    raw_tex = r"""
    \documentclass{article}
    \title{Agentic RAG Architecture}
    \begin{document}
    % secret comment to strip
    \section{Retrieval}
    Formula $E = mc^2$ and \textbf{RRF} fusion.
    \subsection{Rerank}
    \item Cross-encoder stage
    \end{document}
    """
    tex_md = parse_latex_source(raw_tex)
    assert "secret comment" not in tex_md
    assert "# Agentic RAG Architecture" in tex_md
    assert "## Retrieval" in tex_md
    assert "### Rerank" in tex_md
    assert "$E = mc^2$" in tex_md
    assert "- Cross-encoder stage" in tex_md


@pytest.mark.unit
async def test_phase_b2_dual_probe_two_column_font_headings_and_pptx_source_first() -> None:
    """B2: Image-area ratio routes image-heavy pages to VLM; two-column Δx & font-size headings restore layout."""
    # 1. Pure two-column reordering test (page width = 600)
    raw_blocks = [
        (40.0, 20.0, 560.0, 50.0, "全宽标题"),
        (320.0, 80.0, 560.0, 120.0, "右栏第一段"),
        (40.0, 80.0, 280.0, 120.0, "左栏第一段"),
        (320.0, 140.0, 560.0, 180.0, "右栏第二段"),
        (40.0, 140.0, 280.0, 180.0, "左栏第二段"),
        (40.0, 220.0, 560.0, 250.0, "全宽页尾"),
    ]
    ordered = reorder_multicolumn_blocks(raw_blocks, page_width=600.0)
    assert [b[4] for b in ordered] == [
        "全宽标题",
        "左栏第一段",
        "左栏第二段",
        "右栏第一段",
        "右栏第二段",
        "全宽页尾",
    ]

    # 2. Dual-metric probe (image area ratio >= 0.65 routes to VLM even with >=40 digital chars) + font clustering
    class _FakeFontAndTwoColPage:
        rect = SimpleNamespace(width=600.0, height=800.0)

        def get_image_info(self, xrefs: bool = True) -> list[dict[str, Any]]:
            return []

        def find_tables(self) -> Any:
            return SimpleNamespace(tables=[])

        def get_text(self, mode: str = "text") -> Any:
            if mode == "dict":
                return {
                    "blocks": [
                        {
                            "type": 0,
                            "bbox": (40.0, 20.0, 560.0, 50.0),
                            "lines": [{"spans": [{"text": "系统架构白皮书", "size": 18.0}]}],
                        },
                        {
                            "type": 0,
                            "bbox": (40.0, 70.0, 280.0, 95.0),
                            "lines": [{"spans": [{"text": "核心模块说明", "size": 13.5}]}],
                        },
                        {
                            "type": 0,
                            "bbox": (40.0, 100.0, 280.0, 140.0),
                            "lines": [{"spans": [{"text": "左栏正文内容，采用标准 10pt 字体展示。", "size": 10.0}]}],
                        },
                        {
                            "type": 0,
                            "bbox": (320.0, 70.0, 560.0, 110.0),
                            "lines": [{"spans": [{"text": "右栏第一段正文内容，同样使用 10pt 字体。", "size": 10.0}]}],
                        },
                        {
                            "type": 0,
                            "bbox": (320.0, 120.0, 560.0, 160.0),
                            "lines": [{"spans": [{"text": "右栏第二段正文内容，验证双栏不会横读。", "size": 10.0}]}],
                        },
                    ]
                }
            return "fallback"

    class _FakeImageHeavyPage:
        rect = SimpleNamespace(width=600.0, height=800.0)

        def get_image_info(self, xrefs: bool = True) -> list[dict[str, Any]]:
            # Covers 500x750 / (600x800) = 78.1% of page area (> 65% threshold)
            return [{"bbox": (50.0, 25.0, 550.0, 775.0)}]

        def find_tables(self) -> Any:
            return SimpleNamespace(tables=[])

        def get_text(self, mode: str = "text") -> Any:
            if mode == "dict":
                return {"blocks": []}
            return "页面角落自带超过四十个字符的页眉和图注说明文字，但主体是一张密密麻麻的扫描架构截图。"

        def get_pixmap(self, dpi: int = 150) -> Any:
            return SimpleNamespace(tobytes=lambda _fmt: b"\x89PNG-heavy-image")

    class _FakePDF:
        def __init__(self) -> None:
            self._pages: list[Any] = [_FakeFontAndTwoColPage(), _FakeImageHeavyPage()]

        def __len__(self) -> int:
            return len(self._pages)

        def __getitem__(self, idx: int) -> Any:
            return self._pages[idx]

        def close(self) -> None:
            return None

    fake_fitz = types.ModuleType("fitz")
    fake_fitz.open = lambda **_kwargs: _FakePDF()  # type: ignore[attr-defined]

    async def _ocr_hook(png: bytes, page_no: int) -> str:
        assert png == b"\x89PNG-heavy-image" and page_no == 2
        return "VLM 解析架构图：入口网关 -> 检索精排 -> 引用门禁。"

    parser = HybridDocumentParser(
        min_digital_chars_per_page=20,
        max_image_area_ratio=0.65,
        vlm_ocr_hook=_ocr_hook,
        clean_noise=False,
    )
    with patch.dict(sys.modules, {"fitz": fake_fitz}):
        text, meta = await parser.parse_bytes(b"%PDF-1.7\nbody", filename="arch.pdf", strip_metadata=False)

    assert meta["digital_pages"] == 1
    assert meta["vlm_pages"] == 1
    assert meta["image_routed_pages"] == 1
    assert "# 系统架构白皮书" in text
    assert "## 核心模块说明" in text
    assert text.index("左栏正文内容") < text.index("右栏第一段正文内容") < text.index("右栏第二段正文内容")
    assert "VLM 解析架构图" in text

    # 3. PPTX source-first hook converts PPTX -> PDF pipeline; missing python-pptx fails closed on binary ZIP
    converted_called = False

    async def _pptx_to_pdf(raw: bytes) -> bytes:
        nonlocal converted_called
        converted_called = True
        return b"%PDF-1.7\nconverted"

    parser_ppt = HybridDocumentParser(vlm_ocr_hook=_ocr_hook, pptx_to_pdf_hook=_pptx_to_pdf)
    with patch.dict(sys.modules, {"fitz": fake_fitz}):
        ppt_md, ppt_meta = await parser_ppt.parse_bytes(b"PK\x03\x04pptx", filename="deck.pptx", strip_metadata=False)
    assert converted_called is True
    assert ppt_meta["converted_from"] == "pptx"
    assert "系统架构白皮书" in ppt_md

    parser_no_hook = HybridDocumentParser()
    with patch.dict(sys.modules, {"pptx": None}), pytest.raises(ValueError, match="PPTX_PARSER_UNAVAILABLE"):
        await parser_no_hook.parse_bytes(b"PK\x03\x04binary-pptx", filename="deck.pptx", strip_metadata=False)


@pytest.mark.unit
def test_phase_b3_table_extractors_merged_html_and_pdfplumber_auto_strategy() -> None:
    """B3: Merged-cell HTML formatter preserves rowspan/colspan; PdfPlumber auto-selects lattice vs stream."""
    html_tbl = format_merged_cells_html(
        [
            [
                MergedTableCell("产品线", rowspan=2, is_header=True),
                MergedTableCell("2026营收", colspan=2, is_header=True),
            ],
            [MergedTableCell("核心网关"), MergedTableCell("1200"), MergedTableCell("1500")],
        ],
        unit_line="单位：万元",
    )
    assert html_tbl.startswith("单位：万元\n<table>")
    assert 'rowspan="2"' in html_tbl and 'colspan="2"' in html_tbl
    doc = Document(doc_id="merged_tbl", tenant_id="t1", title="财报", content=html_tbl)
    chunks = chunk_markdown_document(doc, max_chars=500)
    assert len(chunks) == 1 and 'rowspan="2"' in chunks[0].content

    # Mock pdfplumber: page 0 has 8 lines -> lattice; page 1 has 0 lines -> stream
    seen_strategies: list[dict[str, str]] = []

    class _FakePlumberTable:
        bbox = (10.0, 20.0, 300.0, 100.0)

        def extract(self) -> list[list[str]]:
            return [["列A", "列B"], ["值1", "值2"]]

    class _FakePlumberPage:
        def __init__(self, n_lines: int) -> None:
            self.lines = [object()] * n_lines
            self.rects: list[Any] = []

        def find_tables(self, table_settings: dict[str, str]) -> list[Any]:
            seen_strategies.append(table_settings)
            return [_FakePlumberTable()]

    class _FakePlumberCtx:
        pages = [_FakePlumberPage(8), _FakePlumberPage(0)]

        def __enter__(self) -> Any:
            return self

        def __exit__(self, *_args: Any) -> None:
            return None

    fake_plumber = types.ModuleType("pdfplumber")
    fake_plumber.open = lambda _bio: _FakePlumberCtx()  # type: ignore[attr-defined]

    extractor = PdfPlumberTableExtractor(min_lines_for_lattice=4)
    with patch.dict(sys.modules, {"pdfplumber": fake_plumber}):
        t_lattice = extractor.extract_page_tables(None, pdf_bytes=b"%PDF", page_index=0)
        t_stream = extractor.extract_page_tables(None, pdf_bytes=b"%PDF", page_index=1)

    assert t_lattice[0].strategy == "pdfplumber_lattice"
    assert t_stream[0].strategy == "pdfplumber_stream"
    assert seen_strategies[0]["vertical_strategy"] == "lines"
    assert seen_strategies[1]["vertical_strategy"] == "text"


@pytest.mark.unit
async def test_phase_b4_streaming_pages_persistent_chunk_reuse_and_startup_provenance(tmp_path: Path) -> None:
    """B4: Streaming iter_parse_pages, restart-surviving chunk embedding reuse, and startup provenance gate."""
    # 1. StreamingDocumentParserProtocol conformance
    parser = HybridDocumentParser()
    assert isinstance(parser, StreamingDocumentParserProtocol)
    streamed = [
        p async for p in parser.iter_parse_pages(b"# Title\nBody text.", filename="doc.md", strip_metadata=False)
    ]
    assert len(streamed) == 1 and streamed[0].page_no == 1 and "Body text." in streamed[0].text

    # 2. Persistent chunk-level embedding reuse survives process restart (new SQLiteKnowledgeStore & IngestionWorker!)
    db_file = tmp_path / "phase_b4.db"

    class _CountingEmbedding(MockEmbeddingProvider):
        def __init__(self, *, model_id: str = "mock-embed-v1") -> None:
            super().__init__(model_id=model_id, dimension=64)
            self.embed_text_count = 0

        async def embed(self, texts: list[str], *, role: str) -> list[list[float]]:  # type: ignore[override]
            self.embed_text_count += len(texts)
            return await super().embed(texts, role=role)  # type: ignore[arg-type]

    # Process run #1: ingest 2-section doc
    store1 = SQLiteKnowledgeStore(db_file)
    emb1 = _CountingEmbedding()
    q1 = TenantIsolatedTaskQueue()
    w1 = IngestionWorker(queue=q1, parser=parser, embedding=emb1, doc_store=store1, vector_index=store1)
    doc_v1 = "# 第一节\n\n第一段固定不变的内容。\n\n# 第二节\n\n第二段原始版本。"
    j1 = IngestionJob(tenant_id="t1", doc_id="doc_persist", title="手册", filename="m.md", raw_bytes=doc_v1.encode())
    q1.enqueue(j1)
    r1 = await w1.process_job(j1.job_id)
    assert r1 is not None and r1["action"] == "indexed" and r1["embedded_chunks"] == 2
    store1.close()

    # Process run #2 (simulated restart with EMPTY in-memory cache): edit only section 2
    store2 = SQLiteKnowledgeStore(db_file)
    emb2 = _CountingEmbedding()
    q2 = TenantIsolatedTaskQueue()
    w2 = IngestionWorker(queue=q2, parser=parser, embedding=emb2, doc_store=store2, vector_index=store2)
    doc_v2 = "# 第一节\n\n第一段固定不变的内容。\n\n# 第二节\n\n第二段已经更新为新版本。"
    j2 = IngestionJob(tenant_id="t1", doc_id="doc_persist", title="手册", filename="m.md", raw_bytes=doc_v2.encode())
    q2.enqueue(j2)
    r2 = await w2.process_job(j2.job_id)
    assert r2 is not None and r2["action"] == "indexed"
    assert r2["reused_chunk_embeddings"] == 1
    assert r2["embedded_chunks"] == 1
    assert emb2.embed_text_count == 1
    store2.close()

    # 3. Startup VectorSpaceProvenanceGate persists baseline and fails closed on silent model swap
    prov_db = tmp_path / "provenance.db"
    c1 = await ServiceContainer.create_local_offline(storage_mode="sqlite", sqlite_path=prov_db)
    await c1.startup()
    await c1.shutdown()

    # Restart with same compatible embedding -> passes
    c2 = await ServiceContainer.create_local_offline(storage_mode="sqlite", sqlite_path=prov_db)
    await c2.startup()
    await c2.shutdown()

    # Restart with silently swapped incompatible embedding -> MUST fail closed!
    c3 = await ServiceContainer.create_local_offline(storage_mode="sqlite", sqlite_path=prov_db)

    class _DriftedEmbedding:
        model_id = "silently-swapped-embed-v9"
        dimension = 64

        async def embed(self, texts: list[str], *, role: str) -> list[list[float]]:
            return [[1.0 if i == (idx % 64) else 0.0 for i in range(64)] for idx, _ in enumerate(texts)]

    c3.embedding = _DriftedEmbedding()  # type: ignore[assignment]
    try:
        with pytest.raises(VectorSpaceProvenanceError):
            await c3.startup()
    finally:
        await c3.shutdown()
