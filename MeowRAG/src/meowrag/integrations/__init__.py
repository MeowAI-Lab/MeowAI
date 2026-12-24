"""MeowRAG loose external service integrations (MeowWiki Hot-Brain & External Knowledge API Federation)."""

from meowrag.integrations.external_kb import ExternalKnowledgeAPIClient
from meowrag.integrations.wiki_client import RemoteWikiHotBrainClient

__all__ = [
    "ExternalKnowledgeAPIClient",
    "RemoteWikiHotBrainClient",
]
