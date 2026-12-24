"""Document parsers (Optional Module #3: PyMuPDF/DOCX hybrid probe + Table Extractors + Docling + Remote MinerU HTTP)."""

from meowrag.ingestion.parsers.external_parsers import (
    DoclingDocumentParser,
    RemoteMinerUHttpParser,
    build_document_parser_from_env,
)
from meowrag.ingestion.parsers.hybrid_parser import (
    HybridDocumentParser,
    PptxToPdfHook,
    VLMPageOCRHook,
    compute_page_image_area_ratio,
    infer_heading_from_font_size,
    lazy_load_directory,
    reorder_multicolumn_blocks,
)
from meowrag.ingestion.parsers.table_extractors import (
    ExtractedTable,
    MergedTableCell,
    PdfPlumberTableExtractor,
    PyMuPDFTableExtractor,
    TableExtractorProtocol,
    format_merged_cells_html,
    rows_to_markdown_table,
)

__all__ = [
    "DoclingDocumentParser",
    "ExtractedTable",
    "HybridDocumentParser",
    "MergedTableCell",
    "PdfPlumberTableExtractor",
    "PptxToPdfHook",
    "PyMuPDFTableExtractor",
    "RemoteMinerUHttpParser",
    "TableExtractorProtocol",
    "VLMPageOCRHook",
    "build_document_parser_from_env",
    "compute_page_image_area_ratio",
    "format_merged_cells_html",
    "infer_heading_from_font_size",
    "lazy_load_directory",
    "reorder_multicolumn_blocks",
    "rows_to_markdown_table",
]
