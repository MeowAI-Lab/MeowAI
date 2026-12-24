"""Plugin registry for the 4 optional enhancement modules (Protocol-verified)."""

from __future__ import annotations

from dataclasses import dataclass, field

from meowrag.domain.protocols import (
    DocumentParserProtocol,
    GraphOrTreeRetrieverProtocol,
    OntologyClientProtocol,
    StructuredSQLTrackProtocol,
    WikiCompilerProtocol,
)


@dataclass
class OptionalPluginRegistry:
    """Holds optional pluggable modules without introducing hard dependencies in core."""

    wiki_compiler: WikiCompilerProtocol | None = None
    graph_or_tree_retriever: GraphOrTreeRetrieverProtocol | None = None
    ontology_client: OntologyClientProtocol | None = None
    federated_retrievers: list[GraphOrTreeRetrieverProtocol] = field(default_factory=list)
    heavy_document_parser: DocumentParserProtocol | None = None
    sql_track: StructuredSQLTrackProtocol | None = None

    def all_aux_retrievers(self) -> list[GraphOrTreeRetrieverProtocol]:
        """Return deduplicated ordered list of primary auxiliary, ontology, and federated retrievers."""
        out: list[GraphOrTreeRetrieverProtocol] = []
        seen_ids: set[int] = set()
        if self.graph_or_tree_retriever is not None:
            out.append(self.graph_or_tree_retriever)
            seen_ids.add(id(self.graph_or_tree_retriever))
        if self.ontology_client is not None and id(self.ontology_client) not in seen_ids:
            out.append(self.ontology_client)
            seen_ids.add(id(self.ontology_client))
        for r in self.federated_retrievers:
            if id(r) not in seen_ids:
                out.append(r)
                seen_ids.add(id(r))
        return out
