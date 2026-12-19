"""Unified 7-Sibling Template Hub & Enterprise MCP Gateway (w/ Cross-Turn ACL Revocation Erasure).

Connects MeowHub (:8040/:8041) cleanly to all 7 sibling enterprise templates:
- MeowRAG (:8000) & MeowWiki (:8020) via Enterprise MCP Gateway (with Dify's
  `without_historical_knowledge_evidence` cross-turn erasure when a doc/KB ACL is revoked!)
- MeowFlow (:8010) & MeowHarness (:8090) as native hosted harnesses
- MeowGate (:8095) as System-1 injection/compliance pre-screener
- MeowVoice (:8030) for shared team billing & model routing
- MeowConsole (:3000/:3001) as unified interactive & cryptographic HITL control plane
"""

from __future__ import annotations

from dataclasses import dataclass

from meowhub.config import HubSettings
from meowhub.governance.fides_taint import ToolRugPullGuard


@dataclass
class KnowledgeChunkEvidence:
    doc_id: str
    tenant_id: str
    source: str  # "meowwiki" | "meowrag"
    text: str


class EnterpriseMcpKnowledgeGateway:
    """Shared MCP Gateway enforcing pre-retrieval ACL, Rug-Pull pinning & cross-turn revocation erasure."""

    def __init__(self, settings: HubSettings) -> None:
        self.settings = settings
        self.rug_pull_guard = ToolRugPullGuard()
        self._revoked_doc_ids: set[str] = set()
        self._pinned_tools = self.rug_pull_guard.pin_catalog(
            [
                {
                    "name": "mcp__meowwiki__query",
                    "description": "Read-only query to MeowWiki hot-brain knowledge pages",
                    "input_schema": {"type": "object", "properties": {"question": {"type": "string"}}},
                },
                {
                    "name": "mcp__meowrag__retrieve",
                    "description": "Tenant-scoped retrieval against MeowRAG with refusal threshold",
                    "input_schema": {"type": "object", "properties": {"question": {"type": "string"}}},
                },
            ]
        )

    def revoke_document_acl(self, doc_id: str) -> None:
        """Mark a document ACL revoked so subsequent turns erase prior historical evidence (Dify rule!)."""
        self._revoked_doc_ids.add(doc_id)

    def strip_revoked_historical_evidence(
        self,
        history_evidence: list[KnowledgeChunkEvidence],
    ) -> list[KnowledgeChunkEvidence]:
        """Dify `without_historical_knowledge_evidence`: prevent leakage after ACL revocation."""
        return [ev for ev in history_evidence if ev.doc_id not in self._revoked_doc_ids]

    def query_enterprise_knowledge(
        self,
        *,
        tenant_id: str,
        question: str,
    ) -> list[KnowledgeChunkEvidence]:
        """Deterministic offline MeowWiki + MeowRAG knowledge injection with pre-retrieval ACL."""
        candidates = [
            KnowledgeChunkEvidence(
                doc_id="wiki/runbooks/err-sys-402",
                tenant_id="org-default",
                source="meowwiki",
                text="ERR-SYS-402: Service guard threshold alert; isolate affected worker pool and inspect logs.",
            ),
            KnowledgeChunkEvidence(
                doc_id="rag/security/prod-release-policy",
                tenant_id="org-default",
                source="meowrag",
                text="Production release policy: all L2 production deployments require dual-authority cryptographic approval.",
            ),
        ]
        _ = question
        return [
            c
            for c in candidates
            if c.tenant_id == tenant_id and c.doc_id not in self._revoked_doc_ids
        ]

    def sibling_urls(self) -> dict[str, str]:
        return {
            "meowrag": self.settings.meowrag_url,
            "meowflow": self.settings.meowflow_url,
            "meowwiki": self.settings.meowwiki_url,
            "meowvoice": self.settings.meowvoice_url,
            "meowharness": self.settings.meowharness_url,
            "meowgate": self.settings.meowgate_url,
            "meowconsole": self.settings.meowconsole_url,
        }
