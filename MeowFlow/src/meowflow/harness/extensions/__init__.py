"""4 Optional Pluggable Business Extension Slots (Knowledge/MeowRAG, Memory, Multi-Agent, Skills/MCP)."""

from __future__ import annotations

from meowflow.harness.extensions.customization_slot import (
    IsolatedMcpHostPool,
    RegisteredMcpTool,
    SkillCatalog,
    SkillMetadata,
)
from meowflow.harness.extensions.knowledge_mcp_slot import (
    EvidenceItem,
    KnowledgeEvidenceCapability,
    MeowRagEvidenceConnector,
    MeowRagSearchTool,
    ModelContextHandleRegistry,
    VectorSpaceProvenanceGate,
    VerbatimCitationGate,
)
from meowflow.harness.extensions.memory_slot import (
    ConsolidationConflict,
    DualTimelineMemoryStore,
    ErrPreviouslyForgotten,
    MemoryRecord,
)
from meowflow.harness.extensions.multi_agent_slot import (
    BlindPanelOutcome,
    BlindReviewPanel,
    ForkedSubagentContext,
    HostOwnedMailbox,
    KvPreservingForkSubagent,
    ReviewerPosition,
    TaskDag,
    TaskNode,
)
from meowflow.harness.extensions.wiki_slot import (
    MeowWikiConnector,
    MeowWikiGovernanceAdapter,
    MeowWikiReadTool,
    WikiCommitReceipt,
    WikiProposalReceipt,
)

__all__ = [
    "BlindPanelOutcome",
    "BlindReviewPanel",
    "ConsolidationConflict",
    "DualTimelineMemoryStore",
    "ErrPreviouslyForgotten",
    "EvidenceItem",
    "ForkedSubagentContext",
    "HostOwnedMailbox",
    "IsolatedMcpHostPool",
    "KnowledgeEvidenceCapability",
    "KvPreservingForkSubagent",
    "MemoryRecord",
    "MeowRagEvidenceConnector",
    "MeowRagSearchTool",
    "MeowWikiConnector",
    "MeowWikiGovernanceAdapter",
    "MeowWikiReadTool",
    "ModelContextHandleRegistry",
    "RegisteredMcpTool",
    "ReviewerPosition",
    "SkillCatalog",
    "SkillMetadata",
    "TaskDag",
    "TaskNode",
    "VectorSpaceProvenanceGate",
    "VerbatimCitationGate",
    "WikiCommitReceipt",
    "WikiProposalReceipt",
]
