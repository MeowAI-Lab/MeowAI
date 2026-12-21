"""Document parsers (Optional Module #3: PyMuPDF/DOCX hybrid probe + Docling + Remote MinerU HTTP)."""

from meowrag.ingestion.parsers.external_parsers import (
    DoclingDocumentParser,
    RemoteMinerUHttpParser,
    build_document_parser_from_env,
)
from meowrag.ingestion.parsers.hybrid_parser import (
    HybridDocumentParser,
    VLMPageOCRHook,
    lazy_load_directory,
)

__all__ = [
    "DoclingDocumentParser",
    "HybridDocumentParser",
    "RemoteMinerUHttpParser",
    "VLMPageOCRHook",
    "build_document_parser_from_env",
    "lazy_load_directory",
]
