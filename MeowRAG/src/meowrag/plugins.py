"""Plugin registry for the 4 optional enhancement modules (Protocol-verified)."""

from __future__ import annotations

from dataclasses import dataclass

from meowrag.domain.protocols import (
    DocumentParserProtocol,
    GraphOrTreeRetrieverProtocol,
    StructuredSQLTrackProtocol,
    WikiCompilerProtocol,
)


@dataclass
class OptionalPluginRegistry:
    """Holds optional pluggable modules without introducing hard dependencies in core."""

    wiki_compiler: WikiCompilerProtocol | None = None
    graph_or_tree_retriever: GraphOrTreeRetrieverProtocol | None = None
    heavy_document_parser: DocumentParserProtocol | None = None
    sql_track: StructuredSQLTrackProtocol | None = None
