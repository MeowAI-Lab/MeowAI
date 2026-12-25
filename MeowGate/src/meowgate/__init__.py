"""MeowGate: Lightweight Loop-Free System-1 Decision, Extraction, Batch & Sidecar Service Template."""

from __future__ import annotations

from meowgate.domain.models import (
    BatchItemRequest,
    FailMode,
    Principal,
    ProviderName,
    RiskTier,
    RouteDecision,
    RouteTarget,
)
from meowgate.engines.batch import BatchVsCachedCostAdvisor, DualTrackBatchEngine
from meowgate.engines.extraction import DeterministicInvoiceTableParser, ZeroLlmComplianceEngine
from meowgate.engines.gateway import ResilientSystem1Gateway
from meowgate.engines.routing import SevenStagePreRouter
from meowgate.engines.sidecar import BlindToolOutputGatekeeper, CalibratedCheapJudge
from meowgate.engines.structured import System1DecisionClient
from meowgate.surfaces import (
    MeowGateSidecar,
    build_default_sidecar,
    create_app,
    create_stateless_mcp_server,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "BatchItemRequest",
    "BatchVsCachedCostAdvisor",
    "BlindToolOutputGatekeeper",
    "CalibratedCheapJudge",
    "DeterministicInvoiceTableParser",
    "DualTrackBatchEngine",
    "FailMode",
    "MeowGateSidecar",
    "Principal",
    "ProviderName",
    "ResilientSystem1Gateway",
    "RiskTier",
    "RouteDecision",
    "RouteTarget",
    "SevenStagePreRouter",
    "System1DecisionClient",
    "ZeroLlmComplianceEngine",
    "build_default_sidecar",
    "create_app",
    "create_stateless_mcp_server",
]
